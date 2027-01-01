//! Bounded unified hunks over the redacted before and after images.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::ops::Range;
use std::sync::Arc;

use super::{escaped_control, Image, SecretRedactor, COVERAGE};

const FILE_LINES: usize = 400;
const COMMAND_LINES: usize = 2000;
const LINE_CHARS: usize = 500;
const LCS_CELLS: usize = 4_000_000;
const CONTEXT: usize = 3;
// The emitter and attach/TUI readers accept complete NDJSON lines (the 64 KiB
// limit is for input frames). Bound the reply separately, including file labels.
const REPLY_BYTES: usize = 512 * 1024;
const FOOTER_BYTES: usize = 512;
const NO_NEWLINE: &str = "\\ No newline at end of file";

pub(super) struct Reply {
    text: String,
    masked_notes: Vec<(usize, String)>,
    remaining: usize,
    hidden: usize,
    hidden_files: usize,
    shown: usize,
    skipped: usize,
}

impl Reply {
    pub(super) fn new(turn: u32) -> Self {
        Self {
            text: format!("Turn {turn}\n"),
            masked_notes: Vec::new(),
            remaining: COMMAND_LINES,
            hidden: 0,
            hidden_files: 0,
            shown: 0,
            skipped: 0,
        }
    }

    fn push(&mut self, line: &str, reserve: usize) -> bool {
        if self.text.len() + line.len() + 1 > REPLY_BYTES - FOOTER_BYTES - reserve {
            return false;
        }
        self.text.push_str(line);
        self.text.push('\n');
        true
    }

    pub(super) fn file(
        &mut self,
        label: &str,
        images: Result<(Option<Arc<Image>>, Image), String>,
        redactor: &SecretRedactor,
    ) {
        let (before, after) = match images {
            Ok(images) => images,
            Err(reason) => {
                self.skip(label, &reason);
                return;
            }
        };
        let kind = if before.is_none() {
            "created"
        } else {
            "edited"
        };
        let old = before.as_ref().map_or(&[][..], |image| &image.bytes);
        let new = after.bytes.as_ref();
        let mode = before
            .as_ref()
            .filter(|image| image.mode != after.mode)
            .map_or(String::new(), |image| {
                format!(", mode {:o} -> {:o}", image.mode, after.mode)
            });
        let mut header = format!("  {label}: {kind}");
        let Some((old_text, new_text)) = text(old).zip(text(new)) else {
            let _ = write!(
                header,
                ", binary file, {} -> {} bytes{mode}",
                old.len(),
                new.len()
            );
            self.header(&header);
            return;
        };
        if old == new {
            self.header(&format!("{header} +0 -0{mode}"));
            return;
        }
        // Redact whole images before diff markers, escaping, or any cuts. This
        // also means +A -D describes the redacted text, not the original bytes.
        let a = redactor.redact_for_display_json(old_text);
        let b = redactor.redact_for_display_json(new_text);
        if a == b {
            self.header(&format!(
                "{header} +0 -0{mode}, changed only in masked values"
            ));
            return;
        }
        // Repeated masks can grow an image. Never index a redacted result larger
        // than the recorder's input bound; do not fall back to unmasked text.
        if a.len().max(b.len()) > super::FILE_LIMIT {
            self.skip(label, "redacted text is too large to show");
            return;
        }
        let a = Lines::new(&a);
        let b = Lines::new(&b);
        let edits = edits(&a, &b);
        let added: usize = edits.iter().map(|e| e.new.len()).sum();
        let removed: usize = edits.iter().map(|e| e.old.len()).sum();
        let _ = write!(header, " +{added} -{removed}{mode}");
        let show = self.header(&header);
        if show && before.is_some() && !redactor.has_multiline_labels() {
            let mut note = String::new();
            append_masked_note(&mut note, (&a, &b), (old_text, new_text), &edits);
            if !note.is_empty() {
                // The command display redacts each whole line with one_line_safe.
                let expected = format!("{}{note}", redactor.one_line_safe(&header));
                header.push_str(&note);
                if redactor.one_line_safe(&header) == expected {
                    self.masked_notes.push((self.text.len() - 1, note));
                }
            }
        }
        let mut left = if show {
            FILE_LINES.min(self.remaining)
        } else {
            0
        };
        let mut hidden = 0;
        for group in edits.chunk_by(|a, b| b.old.start - a.old.end <= 2 * CONTEXT) {
            let hunk = Hunk::new(group, &a, &b);
            let shown = if left == 0 { 0 } else { hunk.show(self, left) };
            hidden += hunk.len() - shown;
            left -= shown;
            self.remaining -= shown;
            if hidden > 0 {
                left = 0;
            }
        }
        if hidden != 0 && !(show && self.push(&format!("  … {hidden} diff lines not shown"), 0)) {
            self.hidden += hidden;
        }
    }

    fn skip(&mut self, label: &str, reason: &str) {
        self.skipped += 1;
        if !self.push(&format!("  {label}: {reason}"), 0) {
            self.hidden_files += 1;
        }
    }

    fn header(&mut self, header: &str) -> bool {
        if self.push(header, 80) {
            self.shown += 1;
            true
        } else {
            self.hidden_files += 1;
            false
        }
    }

    pub(super) fn finish(mut self) -> (&'static str, String) {
        if self.hidden != 0 {
            let _ = writeln!(self.text, "… {} more diff lines not shown", self.hidden);
        }
        if self.hidden_files != 0 {
            let _ = writeln!(
                self.text,
                "… {} file summaries not shown",
                self.hidden_files
            );
        }
        self.text.push_str(COVERAGE);
        let code = if self.shown == 0 {
            "refused"
        } else if self.skipped + self.hidden_files != 0 {
            "partial"
        } else {
            "ok"
        };
        // Notes spend only the space left after the complete unadorned reply.
        let mut space = REPLY_BYTES.saturating_sub(self.text.len());
        let mut text = String::new();
        let mut start = 0;
        for (end, note) in self.masked_notes {
            if note.len() <= space {
                text.push_str(&self.text[start..end]);
                text.push_str(&note);
                start = end;
                space -= note.len();
            }
        }
        if start != 0 {
            text.push_str(&self.text[start..]);
            self.text = text;
        }
        (code, self.text)
    }
}

fn text(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes)
        .ok()
        .filter(|s| !s.contains('\0'))
}

// Store offsets rather than one fat slice per line. Even an image made entirely
// of newlines needs just one offset per input byte.
struct Lines<'a> {
    text: &'a str,
    ends: Vec<u32>,
}

impl<'a> Lines<'a> {
    fn new(text: &'a str) -> Self {
        // Images (including redacted images) are at most FILE_LIMIT bytes.
        let mut ends = Vec::with_capacity(text.bytes().filter(|&b| b == b'\n').count() + 2);
        ends.push(0);
        ends.extend(text.split_inclusive('\n').scan(0, |end, line| {
            *end += line.len() as u32;
            Some(*end)
        }));
        Self { text, ends }
    }

    fn len(&self) -> usize {
        self.ends.len() - 1
    }

    fn at(&self, i: usize) -> &'a str {
        &self.text[self.ends[i] as usize..self.ends[i + 1] as usize]
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Edit {
    old: Range<usize>,
    new: Range<usize>,
}

fn edits(a: &Lines<'_>, b: &Lines<'_>) -> Vec<Edit> {
    let start = (0..a.len().min(b.len()))
        .take_while(|&i| a.at(i) == b.at(i))
        .count();
    let (mut x, mut y) = (a.len(), b.len());
    while x > start && y > start && a.at(x - 1) == b.at(y - 1) {
        x -= 1;
        y -= 1;
    }
    let (m, n) = (x - start, y - start);
    if m == 0 && n == 0 {
        return vec![];
    }
    let stride = n + 1;
    if m == 0 || n == 0 || (m + 1).saturating_mul(stride) > LCS_CELLS {
        return vec![Edit {
            old: start..x,
            new: start..y,
        }];
    }
    // Intern only the bounded middle: a cell compares integers, not potentially
    // megabyte-long lines with a long shared prefix.
    let mut ids = HashMap::new();
    let mut id = |line| {
        let next = ids.len();
        *ids.entry(line).or_insert(next)
    };
    let old: Vec<_> = (start..x).map(|i| id(a.at(i))).collect();
    let new: Vec<_> = (start..y).map(|i| id(b.at(i))).collect();
    let mut dp = vec![0u32; (m + 1) * stride];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            let k = i * stride + j;
            dp[k] = if old[i] == new[j] {
                1 + dp[k + stride + 1]
            } else {
                dp[k + stride].max(dp[k + 1])
            };
        }
    }
    let (mut i, mut j, mut prev_i, mut prev_j) = (0, 0, 0, 0);
    let mut edits = Vec::new();
    loop {
        if i == m || j == n {
            (i, j) = (m, n);
        } else if old[i] != new[j] {
            let k = i * stride + j;
            if dp[k + stride] >= dp[k + 1] {
                i += 1;
            } else {
                j += 1;
            }
            continue;
        }
        if (prev_i, prev_j) != (i, j) {
            edits.push(Edit {
                old: start + prev_i..start + i,
                new: start + prev_j..start + j,
            });
        }
        if i == m || j == n {
            break;
        }
        i += 1;
        j += 1;
        (prev_i, prev_j) = (i, j);
    }
    edits
}

const SOME_MASKED: &str = ", some lines changed only in masked values";

fn append_masked_note(
    header: &mut String,
    (a, b): (&Lines<'_>, &Lines<'_>),
    (old, new): (&str, &str),
    edits: &[Edit],
) {
    let body = |i| a.at(i).lines().next().unwrap();
    let keep_unique = |rows: &mut HashMap<&str, u8>| {
        if !rows.is_empty() {
            for row in a.text.lines().chain(b.text.lines()) {
                if let Some(n) = rows.get_mut(row) {
                    *n = (*n + 1).min(3);
                }
            }
            // Every candidate came from a match, so two means once per image.
            rows.retain(|_, n| *n == 2);
        }
    };
    let aligned = |raw: &str, shown: &Lines<'_>| {
        raw.bytes().filter(|&c| c == b'\n').count()
            == shown.len() - usize::from(!shown.text.is_empty() && !shown.text.ends_with('\n'))
    };
    if !aligned(old, a) || !aligned(new, b) {
        // Isolate the matched block by stripping the unmasked rest.
        fn strip<'a>(raw: &'a str, shown: &Lines<'_>, i: usize, head: bool) -> Option<&'a str> {
            let (left, right) = shown.text.split_at(shown.ends[i] as usize);
            let rest = if head { right } else { left };
            if rest.contains("[REDACTED:") {
                None
            } else if head {
                raw.strip_suffix(rest)
            } else {
                raw.strip_prefix(rest)
            }
        }
        let certain_block = |rows: Range<usize>, x: usize, y: usize, head| {
            if rows.is_empty()
                || !strip(old, a, x, head)
                    .zip(strip(new, b, y, head))
                    .is_some_and(|(old, new)| old != new)
            {
                return false;
            }
            let mut masks: HashMap<_, _> = rows
                .map(body)
                .filter(|row| row.contains("[REDACTED:"))
                .map(|row| (row, 0))
                .collect();
            let count = masks.len();
            keep_unique(&mut masks);
            count != 0 && masks.len() == count
        };
        let (first, last) = (edits.first().unwrap(), edits.last().unwrap());
        if certain_block(0..first.old.start, first.old.start, first.new.start, true)
            || certain_block(last.old.end..a.len(), last.old.end, last.new.end, false)
        {
            header.push_str(SOME_MASKED);
        }
        return;
    }
    let (mut old_lines, mut new_lines) = (old.split_inclusive('\n'), new.split_inclusive('\n'));
    let mut candidates = HashMap::new();
    let (mut x, mut count) = (0, 0);
    for (i, j, next_x, next_y) in edits
        .iter()
        .map(|e| (e.old.start, e.new.start, e.old.end, e.new.end))
        .chain(std::iter::once((a.len(), b.len(), a.len(), b.len())))
    {
        for row in (x..i).filter(|_| old_lines.next() != new_lines.next()) {
            count += 1;
            candidates.insert(body(row), 0);
        }
        old_lines.by_ref().take(next_x - i).for_each(drop);
        new_lines.by_ref().take(next_y - j).for_each(drop);
        x = next_x;
    }
    keep_unique(&mut candidates);
    match candidates.len() {
        0 => (),
        n if n != count => header.push_str(SOME_MASKED),
        1 => header.push_str(", 1 more line changed only in masked values"),
        _ => {
            let _ = write!(header, ", {count} more lines changed only in masked values");
        }
    }
}

struct Hunk<'a> {
    edits: &'a [Edit],
    a: &'a Lines<'a>,
    b: &'a Lines<'a>,
    old: Range<usize>,
    new: Range<usize>,
}

impl<'a> Hunk<'a> {
    fn new(edits: &'a [Edit], a: &'a Lines<'a>, b: &'a Lines<'a>) -> Self {
        let first = &edits[0];
        let last = edits.last().unwrap();
        Self {
            edits,
            a,
            b,
            old: first.old.start.saturating_sub(CONTEXT)..(last.old.end + CONTEXT).min(a.len()),
            new: first.new.start.saturating_sub(CONTEXT)..(last.new.end + CONTEXT).min(b.len()),
        }
    }

    fn len(&self) -> usize {
        let added: usize = self.edits.iter().map(|e| e.new.len()).sum();
        let old_marker =
            !self.old.is_empty() && self.old.end == self.a.len() && !self.a.text.ends_with('\n');
        let new_marker =
            !self.new.is_empty() && self.new.end == self.b.len() && !self.b.text.ends_with('\n');
        let shared_marker =
            old_marker && new_marker && self.old.end > self.edits.last().unwrap().old.end;
        1 + self.old.len()
            + added
            + usize::from(old_marker)
            + usize::from(new_marker && !shared_marker)
    }

    fn show(&self, reply: &mut Reply, limit: usize) -> usize {
        let line_number = |r: &Range<usize>| r.start + usize::from(!r.is_empty());
        let header = format!(
            "@@ -{},{} +{},{} @@",
            line_number(&self.old),
            self.old.len(),
            line_number(&self.new),
            self.new.len()
        );
        if !reply.push(&header, 80) {
            return 0;
        }
        let mut used = 1;
        let mut emit = |marker, lines: &Lines<'_>, range: Range<usize>| {
            for i in range {
                if used == limit {
                    return false;
                }
                let raw = lines.at(i);
                let line = raw.strip_suffix('\n');
                let rendered = render_line(marker, line.unwrap_or(raw));
                if !reply.push(&rendered, 80) {
                    return false;
                }
                used += 1;
                if line.is_none() {
                    if used == limit || !reply.push(NO_NEWLINE, 80) {
                        return false;
                    }
                    used += 1;
                }
            }
            true
        };
        let mut old = self.old.start;
        for edit in self.edits {
            if !emit(' ', self.a, old..edit.old.start)
                || !emit('-', self.a, edit.old.clone())
                || !emit('+', self.b, edit.new.clone())
            {
                return used;
            }
            old = edit.old.end;
        }
        emit(' ', self.a, old..self.old.end);
        used
    }
}

fn render_line(marker: char, text: &str) -> String {
    let mut used = 0;
    let mut cut = text.len();
    let mut truncated = false;
    for (i, ch) in text.char_indices() {
        let width = match ch {
            '\\' => 2,
            ch if escaped_control(ch) => ch.escape_debug().count(),
            _ => 1,
        };
        if used + width > LINE_CHARS {
            truncated = true;
            cut = i;
            break;
        }
        used += width;
    }
    if truncated {
        if let Some(start) = mask_marker_start_before(text, cut) {
            cut = start;
        }
    }
    let mut line = String::from(marker);
    for ch in text[..cut].chars() {
        match ch {
            '\\' => line.push_str("\\\\"),
            ch if escaped_control(ch) => line.extend(ch.escape_debug()),
            ch => line.push(ch),
        }
    }
    if truncated {
        line.push_str(" …[line truncated]");
        if text.ends_with('\r') {
            line.push_str("\\r");
        }
    }
    line
}

/// The start of a redactor marker (`[REDACTED:<label>]`) that `cut` falls inside, so a
/// line cut never shows part of a marker.
fn mask_marker_start_before(text: &str, cut: usize) -> Option<usize> {
    const PREFIX: &str = "[REDACTED:";
    let mut from = 0;
    while let Some(at) = text[from..].find(PREFIX) {
        let start = from + at;
        if start >= cut {
            return None;
        }
        let body = start + PREFIX.len();
        let end = text[body..].find(']').map_or(text.len(), |i| body + i + 1);
        if cut < end {
            return Some(start);
        }
        from = end;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(bytes: &[u8], mode: u32) -> Image {
        Image {
            bytes: bytes.into(),
            mode,
        }
    }

    fn show(old: Option<&[u8]>, new: &[u8], mode: u32, r: &SecretRedactor) -> String {
        let mut reply = Reply::new(1);
        reply.file(
            "\"file\"",
            Ok((old.map(|b| Arc::new(image(b, 0o644))), image(new, mode))),
            r,
        );
        let (code, text) = reply.finish();
        assert_eq!(code, "ok");
        text
    }

    #[test]
    fn empty_mode_only_binary_and_line_endings() {
        let r = SecretRedactor::new(&HashMap::new());
        assert!(show(None, b"", 0o644, &r).contains("created +0 -0\n"));
        assert!(
            show(Some(b"text\n"), b"text\n", 0o755, &r).contains("edited +0 -0, mode 644 -> 755\n")
        );
        for (a, b) in [(b"\0".as_slice(), b"plain".as_slice()), (b"plain", b"\xff")] {
            let text = show(Some(a), b, 0o644, &r);
            assert!(text.contains(&format!("binary file, {} -> {} bytes", a.len(), b.len())));
            assert!(!text.contains("plain") && !text.contains("@@"));
        }
        let text = show(Some(b"line\r\n"), b"line\n", 0o644, &r);
        assert!(text.contains("@@ -1,1 +1,1 @@\n-line\\r\n+line\n"));
        let long = "a".repeat(LINE_CHARS + 1);
        assert!(render_line('-', &format!("{long}\r")).ends_with("[line truncated]\\r"));
        assert!(render_line('+', &long).ends_with("[line truncated]"));
        for (a, b, count) in [
            ("old", "new\n", 1),
            ("old\n", "new", 1),
            ("old", "new", 2),
            ("old\nlast", "new\nlast", 1),
        ] {
            let text = show(Some(a.as_bytes()), b.as_bytes(), 0o644, &r);
            assert_eq!(text.matches(NO_NEWLINE).count(), count, "{text}");
        }
        let text = show(Some(b"only\n"), b"", 0o644, &r);
        assert!(text.contains("@@ -1,1 +0,0 @@\n-only\n"));
    }

    #[test]
    fn invisible_line_is_cut_once_after_escaping_on_a_whole_escape() {
        let invisible = "\u{E0001}".repeat(LINE_CHARS);
        let escaped = render_line('+', &invisible);
        assert!(
            escaped.len() <= 4096,
            "escaped line grew past the reply line cap: {}",
            escaped.len()
        );
        assert!(escaped.ends_with(" …[line truncated]"));
        assert_eq!(escaped.matches("line truncated").count(), 1);
        let boundary = format!("{}{}", "a".repeat(LINE_CHARS - 1), '\u{E0001}');
        let cut = render_line('+', &boundary);
        assert!(!cut.contains("\\u{"), "an escape was split: {cut}");
        assert!(cut.ends_with(" …[line truncated]"), "{cut}");
    }

    #[test]
    fn truncation_never_cuts_inside_a_redaction_marker() {
        let secret = "made-up-secret-value";
        let key = "MADE_UP_LONG_KEY";
        let r = SecretRedactor::new(&HashMap::from([(key.into(), secret.into())]));
        let marker = format!("[REDACTED:{key}]");
        assert_eq!(
            r.redact_for_display_json(&format!("x{secret}y")),
            format!("x{marker}y")
        );
        for start in (LINE_CHARS - 12)..LINE_CHARS {
            let prefix = "a".repeat(start);
            let redacted = r.redact_for_display_json(&format!("{prefix}{secret}"));
            assert!(redacted.starts_with(&format!("{prefix}{marker}")));
            let cut = render_line('+', &redacted);
            assert_eq!(cut, format!("+{prefix} …[line truncated]"), "{start}");
            assert!(!cut.contains("[RED"), "a marker was split: {cut}");
        }
    }

    #[test]
    fn redacted_text_too_large_to_show_is_skipped() {
        let key = format!("MADE_UP_LABEL_{}", "X".repeat(200));
        let secret = "madeupsecret";
        let r = SecretRedactor::new(&HashMap::from([(key, secret.to_string())]));
        let new = format!("{secret}\n").repeat(50_000);
        assert!(new.len() < super::super::FILE_LIMIT);
        let mut reply = Reply::new(1);
        reply.file(
            "\"secret-file\"",
            Ok((None, image(new.as_bytes(), 0o644))),
            &r,
        );
        let (code, text) = reply.finish();
        assert_eq!(code, "refused");
        assert!(
            text.contains("\"secret-file\": redacted text is too large to show"),
            "{text}"
        );
        assert!(!text.contains(secret));
    }

    #[test]
    fn redacts_whole_images_before_context_markers_and_cuts() {
        let secret = "dummy fixture value";
        let r = SecretRedactor::new(&HashMap::from([("TEST".into(), secret.into())]));
        let pad = "ก".repeat(495);
        let old = format!("context={secret}\n{secret} old\nfixture\n");
        let new = format!("context={secret}\n{secret} new\n{pad}{secret}\n\u{1b}[31mไทย\u{202e}\n");
        let text = show(Some(old.as_bytes()), new.as_bytes(), 0o644, &r);
        for expected in [
            " context=[REDACTED:TEST]",
            "-[REDACTED:TEST] old",
            "+[REDACTED:TEST] new",
            "…[line truncated]",
            "+\\u{1b}[31mไทย\\u{202e}",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in {text}");
        }
        assert!(!text.contains("dummy") && !text.contains('\u{1b}') && !text.contains('\u{202e}'));
        assert!(text.contains(&pad));
        let split = show(Some(b"dummy fixture\n value\n"), b"other\n", 0o644, &r);
        assert!(
            split.contains("[REDACTED:TEST]")
                && !split.contains("dummy fixture")
                && !split.contains(" value")
        );
        let key = |body| {
            format!(
                "-----BEGIN {}-----\n{body}\n-----END {}-----\n",
                "PRIVATE KEY", "PRIVATE KEY"
            )
        };
        let a = key("fixture-body-a");
        let b = key("fixture-body-b");
        let masked = show(Some(a.as_bytes()), b.as_bytes(), 0o644, &r);
        assert!(masked.contains("changed only in masked values") && !masked.contains("@@"));
        let created = show(None, a.as_bytes(), 0o644, &r);
        assert!(created.contains("[REDACTED:private-key]") && !created.contains("fixture-body-a"));
    }

    struct MaskedFixture(SecretRedactor);

    impl MaskedFixture {
        const OLD: &str = "syntheticfixture";
        const NEW: &str = "synthetic\tfixture";

        fn new() -> Self {
            Self(SecretRedactor::new(&HashMap::from([(
                "TEST".into(),
                Self::OLD.into(),
            )])))
        }

        fn diff(&self, old: Option<&str>, new: &str) -> String {
            let text = show(old.map(str::as_bytes), new.as_bytes(), 0o644, &self.0);
            assert!(
                !text.contains("synthetic") && !text.contains("fixture"),
                "masked fixture text escaped"
            );
            text
        }
    }

    const MASKED_NOTE: &str = ", 1 more line changed only in masked values";
    const FILE_HEADER: &str = "  \"file\": edited +1 -1\n";
    const FILE_HUNK: &str = "@@ -1,2 +1,2 @@\n [REDACTED:TEST]\n-before\n+after\n";
    const LATER_HEADER: &str =
        "  \"later-file-with-a-long-name-that-fills-the-budget\": created +0 -0\n";

    fn masked_edit(reply: &mut Reply, label: &str, hidden_change: bool, f: &MaskedFixture) {
        let old = format!("{}\nbefore\n", MaskedFixture::OLD);
        let value = if hidden_change {
            MaskedFixture::NEW
        } else {
            MaskedFixture::OLD
        };
        let new = format!("{value}\nafter\n");
        reply.file(
            label,
            Ok((
                Some(Arc::new(image(old.as_bytes(), 0o644))),
                image(new.as_bytes(), 0o644),
            )),
            &f.0,
        );
    }

    fn check_masked_note_collision(label: &str, value: &str) {
        let f = MaskedFixture(SecretRedactor::new(&HashMap::from([
            ("TEST".into(), MaskedFixture::OLD.into()),
            (label.into(), value.into()),
        ])));
        let displayed_header = |hidden_change| {
            let mut reply = Reply::new(1);
            masked_edit(&mut reply, "\"file\"", hidden_change, &f);
            let (_, text) = reply.finish();
            f.0.one_line_safe(text.lines().nth(1).unwrap())
        };
        let bare = displayed_header(false);
        assert_eq!(bare, FILE_HEADER.trim_end());
        assert_eq!(displayed_header(true), bare);
    }

    #[test]
    fn masked_note_does_not_mask_both_counts() {
        check_masked_note_collision("AUX", "edited +1 -1, 1 more line");
    }

    #[test]
    fn masked_note_does_not_mask_removed_count() {
        check_masked_note_collision("COLLISION", "-1, 1 more line");
    }

    #[test]
    fn masked_only_header_keeps_main_file_selection_at_cap() {
        let f = MaskedFixture::new();
        let mut reply = Reply::new(1);
        let pad = format!("{}\n", "ก".repeat(500)).repeat(348)
            + &format!("{}{}\n", "ก".repeat(292), "x".repeat(20));
        reply.file("\"pad\"", Ok((None, image(pad.as_bytes(), 0o644))), &f.0);
        reply.file(
            "\"file\"",
            Ok((
                Some(Arc::new(image(b"syntheticfixture\n", 0o644))),
                image(b"synthetic\tfixture\n", 0o644),
            )),
            &f.0,
        );
        reply.file("\"z\"", Ok((None, image(b"", 0o644))), &f.0);
        let (code, text) = reply.finish();
        assert_eq!(code, "partial");
        let headers: Vec<_> = text
            .lines()
            .filter(|line| line.starts_with("  \""))
            .collect();
        assert_eq!(
            headers,
            ["  \"pad\": created +349 -0", "  \"z\": created +0 -0"]
        );
    }

    fn check_masked_note_priority(headroom: usize, ending: &str, later: bool) {
        // Earlier notes consume the space freed by the unused footer reserve.
        let spare =
            FOOTER_BYTES + 80 + headroom - COVERAGE.len() - FILE_HEADER.len() - ending.len();
        let earlier = spare / MASKED_NOTE.len();
        let f = MaskedFixture::new();
        let render = |hidden_change| {
            let mut reply = Reply::new(1);
            for i in 0..earlier {
                masked_edit(&mut reply, &format!("\"early{i}\""), true, &f);
            }
            let pad = REPLY_BYTES - FOOTER_BYTES - 80 - headroom - reply.text.len() - 1;
            assert!(reply.push(&"x".repeat(pad), 80));
            masked_edit(&mut reply, "\"file\"", hidden_change, &f);
            if later {
                reply.file(
                    "\"later-file-with-a-long-name-that-fills-the-budget\"",
                    Ok((None, image(b"", 0o644))),
                    &f.0,
                );
            }
            reply.finish()
        };
        let control = render(false);
        assert_eq!(control.0, "ok");
        let (_, tail) = control.1.split_once(&"x".repeat(32)).unwrap();
        assert_eq!(
            tail.trim_start_matches('x').trim_start_matches('\n'),
            format!("{FILE_HEADER}{ending}{COVERAGE}")
        );
        let actual = render(true);
        assert_eq!(actual.0, control.0, "the note displaced a file summary");
        assert!(actual.1 == control.1, "the note displaced visible output");
    }

    #[test]
    fn masked_note_does_not_displace_its_hunk() {
        check_masked_note_priority(FILE_HEADER.len() + FILE_HUNK.len(), FILE_HUNK, false);
    }

    #[test]
    fn masked_note_does_not_displace_its_summary() {
        check_masked_note_priority(FILE_HEADER.len(), "  … 4 diff lines not shown\n", false);
    }

    #[test]
    fn masked_note_does_not_displace_a_later_file() {
        check_masked_note_priority(
            FILE_HEADER.len() + FILE_HUNK.len() + LATER_HEADER.len(),
            &format!("{FILE_HUNK}{LATER_HEADER}"),
            true,
        );
    }

    #[test]
    fn masked_notes_use_only_final_space_in_file_order() {
        let f = MaskedFixture::new();
        let fits = (FOOTER_BYTES - COVERAGE.len()).div_ceil(MASKED_NOTE.len());
        let render = |hidden_change| {
            let mut reply = Reply::new(1);
            for i in 0..fits + 2 {
                masked_edit(&mut reply, &format!("\"file{i}\""), hidden_change, &f);
            }
            reply
        };
        let room = render(true).finish().1;
        assert_eq!(
            room.matches(&format!(" -1{MASKED_NOTE}\n@@")).count(),
            fits + 2
        );

        let bare_len = render(false).finish().1.len();
        let mut reply = render(true);
        let pad = REPLY_BYTES - bare_len - fits * MASKED_NOTE.len() - 1;
        assert!(reply.push(&"x".repeat(pad), 0), "notes displaced padding");
        let (code, text) = reply.finish();
        assert_eq!(code, "ok");
        assert_eq!(text.len(), REPLY_BYTES);
        assert_eq!(text.matches(MASKED_NOTE).count(), fits);
        for i in 0..fits + 2 {
            let note = if i < fits { MASKED_NOTE } else { "" };
            assert!(text.contains(&format!("  \"file{i}\": edited +1 -1{note}\n@@")));
        }
    }

    #[test]
    fn masked_only_lines_before_between_and_after_hunks() {
        let (old_value, new_value) = (MaskedFixture::OLD, MaskedFixture::NEW);
        let f = MaskedFixture::new();
        let context = |i| format!("context {i}\n").repeat(8);
        let file = |first: &str, middle: &str, last: &str, visible: &str| {
            format!(
                "first={first}\n{}first {visible}\n{}{middle}\n{}second {visible}\n{}last={last}\n",
                context(1),
                context(2),
                context(3),
                context(4)
            )
        };
        let old = file(old_value, old_value, old_value, "before");
        for (first, middle, last, note) in [
            (
                new_value,
                old_value,
                old_value,
                "1 more line changed only in masked values",
            ),
            (
                old_value,
                new_value,
                new_value,
                "2 more lines changed only in masked values",
            ),
        ] {
            let new = file(first, middle, last, "after");
            let text = f.diff(Some(&old), &new);
            assert!(text.contains(&format!("edited +2 -2, {note}\n")));
            assert_eq!(text.lines().filter(|l| l.starts_with("@@")).count(), 2);
        }
    }

    #[test]
    fn masked_only_lines_use_matched_indexes_after_insertions() {
        let f = MaskedFixture::new();
        let old = format!("before\n{}\r\nlast before\n", MaskedFixture::OLD);
        let new = format!(
            "insertion\nextra\nafter\n{}\r\nlast after\n",
            MaskedFixture::NEW
        );
        let text = f.diff(Some(&old), &new);
        assert!(text.contains("edited +4 -2, 1 more line changed only in masked values\n"));
        assert!(text.contains(" [REDACTED:TEST]\\r\n"));
        assert!(!text.contains("+[REDACTED:") && !text.contains("-[REDACTED:"));
    }

    #[test]
    fn no_masked_only_note_for_unchanged_or_created_lines() {
        let f = MaskedFixture::new();
        let old = format!("before\n{}\n", MaskedFixture::OLD);
        let new = format!("after\n{}\n", MaskedFixture::OLD);
        assert!(f.diff(Some(&old), &new).contains("edited +1 -1\n"));
        assert!(f.diff(None, &new).contains("created +2 -0\n"));
    }

    #[test]
    fn multiline_masked_only_change_with_visible_edit() {
        let f = MaskedFixture::new();
        let a = "synthetic\nfixture";
        for b in ["synthetic\r\nfixture", MaskedFixture::OLD] {
            let old = format!("before\n{a}\n");
            let new = format!("after\n{b}\n");
            let text = f.diff(Some(&old), &new);
            assert!(text.contains("edited +1 -1, some lines changed only in masked values\n"));
        }
        let old = format!("{a}\nbefore\n");
        let new = format!("{a}\nafter\n");
        assert!(f.diff(Some(&old), &new).contains("edited +1 -1\n"));
    }

    #[test]
    fn shifted_duplicate_masks_do_not_count_a_false_pair_on_delete() {
        let f = MaskedFixture::new();
        let old = format!(
            "top\nmask={}\nmask={}\nbottom\n",
            MaskedFixture::OLD,
            MaskedFixture::NEW
        );
        let new = format!("top\nmask={}\nbottom\n", MaskedFixture::NEW);
        assert!(f.diff(Some(&old), &new).contains("edited +0 -1\n"));
    }

    #[test]
    fn shifted_duplicate_masks_do_not_count_a_false_pair_on_insert() {
        let f = MaskedFixture::new();
        let old = format!("top\nmask={}\nbottom\n", MaskedFixture::NEW);
        let new = format!(
            "top\nmask={}\nmask={}\nbottom\n",
            MaskedFixture::OLD,
            MaskedFixture::NEW
        );
        assert!(f.diff(Some(&old), &new).contains("edited +1 -0\n"));
    }

    #[test]
    fn a_shift_with_both_certain_and_uncertain_pairs_gets_no_number() {
        let f = MaskedFixture::new();
        let (a, b) = (MaskedFixture::OLD, MaskedFixture::NEW);
        let old = format!("top\nmask={a}\nmask={b}\nbottom\nunique={a}\n");
        let new = format!("top\nmask={b}\nbottom\nunique={b}\n");
        assert!(f
            .diff(Some(&old), &new)
            .contains("edited +0 -1, some lines changed only in masked values\n"));
    }

    #[test]
    fn balanced_edit_does_not_count_a_deleted_duplicate() {
        let f = MaskedFixture::new();
        let (a, b) = (MaskedFixture::OLD, MaskedFixture::NEW);
        let old = format!("mask={a}\nmask={b}\ntail\n");
        let new = format!("mask={b}\ninserted\ntail\n");
        assert!(f.diff(Some(&old), &new).contains("edited +1 -1\n"));
    }

    #[test]
    fn balanced_fallback_does_not_count_a_deleted_duplicate() {
        let f = MaskedFixture::new();
        let (a, b) = (MaskedFixture::OLD, MaskedFixture::NEW);
        let plain = "plain\n".repeat(2_000);
        let old = format!("mask={a}\nmask={b}\n{plain}");
        let new = format!("mask={b}\n{plain}inserted\n");
        let text = f.diff(Some(&old), &new);
        assert!(text.contains("edited +2001 -2001\n"));
    }

    fn duplicate_with_different_endings(ending: &str, reverse: bool) {
        let f = MaskedFixture::new();
        let (a, b) = (MaskedFixture::OLD, MaskedFixture::NEW);
        let duplicate = format!("é={a}{ending}é={b}");
        let single = format!("é={b}{ending}");
        let (old, new, header) = if reverse {
            (&single, &duplicate, "edited +1 -0\n")
        } else {
            (&duplicate, &single, "edited +0 -1\n")
        };
        let text = f.diff(Some(old), new);
        assert!(text.contains(header), "{text}");
    }

    #[test]
    fn deleting_a_duplicate_and_adding_a_final_lf_proves_nothing() {
        duplicate_with_different_endings("\n", false);
    }

    #[test]
    fn inserting_a_duplicate_and_removing_a_final_lf_proves_nothing() {
        duplicate_with_different_endings("\n", true);
    }

    #[test]
    fn deleting_a_duplicate_and_adding_a_final_crlf_proves_nothing() {
        duplicate_with_different_endings("\r\n", false);
    }

    #[test]
    fn inserting_a_duplicate_and_removing_a_final_crlf_proves_nothing() {
        duplicate_with_different_endings("\r\n", true);
    }

    #[test]
    fn duplicate_masks_without_a_shift_prove_nothing() {
        let f = MaskedFixture::new();
        let (a, b) = (MaskedFixture::OLD, MaskedFixture::NEW);
        let old = format!("mask={a}\nbefore\nmask={b}\n");
        let new = format!("mask={b}\nafter\nmask={a}\n");
        assert!(f.diff(Some(&old), &new).contains("edited +1 -1\n"));
        // An equal total can still have a shift: these two extra edits are separate.
        let old = format!("drop\ntop\nmask={a}\nbefore\nmask={b}\nbottom\n");
        let new = format!("top\nmask={b}\nafter\nmask={a}\nbottom\ninsert\n");
        assert!(f.diff(Some(&old), &new).contains("edited +2 -2\n"));
    }

    #[test]
    fn a_shift_in_a_multiline_diff_does_not_prove_a_change_in_reordered_duplicates() {
        let f = MaskedFixture::new();
        let (a, b) = ("synthetic\nfixture", "synthetic\r\nfixture");
        let old = format!("before\nmask={a}\nmask={b}\n");
        let new = format!("after\nextra\nmask={b}\nmask={a}\n");
        assert!(f.diff(Some(&old), &new).contains("edited +2 -1\n"));

        let new = format!("after\nextra\nmask={b}\nmask={a}\n");
        let old = format!("before\nmask={b}\nmask={b}\n");
        // Two duplicate mask rows still cannot prove which original this edit retained.
        assert!(f.diff(Some(&old), &new).contains("edited +2 -1\n"));

        let old = format!("before\nmask={a}\n");
        let new = format!("after\nextra\nmask={b}\n");
        assert!(f
            .diff(Some(&old), &new)
            .contains("edited +2 -1, some lines changed only in masked values\n"));
    }

    #[test]
    fn shifted_head_with_one_unique_mask_row_gets_an_unnumbered_note() {
        let f = MaskedFixture::new();
        let old = "top\nmask=synthetic\nfixture\nanchor\nbefore\n";
        let new = "top\nmask=synthetic\r\nfixture\nanchor\nafter\nextra\n";
        assert!(f
            .diff(Some(old), new)
            .contains("edited +2 -1, some lines changed only in masked values\n"));
    }

    #[test]
    fn balanced_head_with_repeated_mask_rows_proves_nothing() {
        let f = MaskedFixture::new();
        let (a, b) = ("synthetic\nfixture", "synthetic\r\nfixture");
        let old = format!("top\nmask={a}\nmask={b}\nanchor\nbefore\n");
        let new = format!("top\nmask={b}\nmask={a}\nanchor\nafter\n");
        assert!(f.diff(Some(&old), &new).contains("edited +1 -1\n"));
    }

    #[test]
    fn seeded_repeated_masks_agree_with_an_oracle_from_the_rendered_patch() {
        let f = MaskedFixture::new();
        let mut seed = 0x740d1ffu32;
        let mut next = || {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            (seed >> 16) as usize
        };
        let (a, b) = (MaskedFixture::OLD, MaskedFixture::NEW);
        let mut outcomes = [0; 3];
        for trial in 0..512 {
            let rows = |values: &[usize]| {
                values
                    .iter()
                    .map(|&v| ["mask", "mask", "unique", "unique", "plain", "other"][v])
                    .collect::<Vec<_>>()
            };
            let raw = |values: &[usize], terminated: bool| {
                let mut text = values
                    .iter()
                    .map(|&v| match v {
                        0 => format!("mask={a}\n"),
                        1 => format!("mask={b}\n"),
                        2 => format!("unique={a}\n"),
                        3 => format!("unique={b}\n"),
                        4 => "plain\n".into(),
                        _ => "other\n".into(),
                    })
                    .collect::<String>();
                if !terminated {
                    text.pop();
                }
                text
            };
            let mut old = [vec![0, 1], (0..next() % 13).map(|_| next() % 6).collect()].concat();
            let mut new = old.clone();
            // Balance a deletion of the first duplicate with a nearby insertion.
            if trial % 3 == 0 {
                new.remove(0);
                new.insert(1, 5);
            } else if trial % 3 == 1 {
                new.insert(0, 5);
            }
            old.push(4);
            new.push(5);
            if trial % 2 == 0 {
                old.push(1);
                new.push(1);
            }
            // Only retained mask rows can be mutated; count those edits directly.
            let mut changed = 0;
            for v in &mut new {
                if *v < 4 && next() % 2 == 0 {
                    *v ^= 1;
                    changed += 1;
                }
            }
            let text = f.diff(
                Some(&raw(&old, next() % 2 == 0)),
                &raw(&new, next() % 2 == 0),
            );
            let mut pairs = Vec::new();
            let (mut i, mut j) = (0, 0);
            let advance = |i: &mut usize, j: &mut usize, end, pairs: &mut Vec<_>| {
                while *i < end {
                    pairs.push((*i, *j));
                    *i += 1;
                    *j += 1;
                }
            };
            for line in text.lines().skip(2) {
                if let Some(hunk) = line.strip_prefix("@@ -") {
                    let (before, after) = hunk.split_once(" +").unwrap();
                    let start = |side: &str| {
                        let (row, size) = side.split_once(',').unwrap();
                        row.parse::<usize>().unwrap()
                            - usize::from(!size.starts_with("0 ") && size != "0")
                    };
                    advance(&mut i, &mut j, start(before), &mut pairs);
                    assert_eq!(j, start(after));
                } else if line.starts_with('+') {
                    j += 1;
                } else if line.starts_with('-') {
                    i += 1;
                } else if line.starts_with(' ') {
                    let end = i + 1;
                    advance(&mut i, &mut j, end, &mut pairs);
                }
            }
            advance(&mut i, &mut j, old.len(), &mut pairs);
            assert_eq!((i, j), (old.len(), new.len()));
            // Fixture row IDs describe the displayed body, independent of its ending.
            let (old_display, new_display) = (rows(&old), rows(&new));
            let mut certain = 0usize;
            let mut uncertain = 0usize;
            for (i, j) in pairs {
                let row = old_display[i];
                assert_eq!(row, new_display[j]);
                if old[i] != new[j] {
                    let once = |rows: &[&str]| rows.iter().filter(|&&r| r == row).count() == 1;
                    if once(&old_display) && once(&new_display) {
                        certain += 1;
                    } else {
                        uncertain += 1;
                    }
                }
            }
            let expected = match (certain, uncertain) {
                (0, _) => {
                    outcomes[0] += 1;
                    String::new()
                }
                (_, 1..) => {
                    outcomes[1] += 1;
                    "some lines changed only in masked values".into()
                }
                (1, 0) => {
                    outcomes[2] += 1;
                    MASKED_NOTE[2..].into()
                }
                (n, 0) => {
                    outcomes[2] += 1;
                    format!("{n} more lines changed only in masked values")
                }
            };
            let header = text.lines().nth(1).unwrap();
            let note = header.split_once(", ").map_or("", |(_, note)| note);
            let claimed = match note.split_whitespace().next() {
                None => 0,
                Some("some") => 1,
                Some(n) => n.parse::<usize>().unwrap(),
            };
            assert!(
                claimed <= changed,
                "trial {trial}: {changed} changes\n{text}"
            );
            assert_eq!(note, expected, "trial {trial}: {old:?} -> {new:?}\n{text}");
        }
        assert!(outcomes.into_iter().all(|count| count > 0), "{outcomes:?}");
    }

    #[test]
    fn masked_only_note_with_cut_hunks_and_bounded_fallback() {
        let f = MaskedFixture::new();
        let file = |word, value| {
            format!(
                "first={value}\n{}last={value}\n",
                format!("{word}\nshared {value}\n").repeat(1_100)
            )
        };
        let text = f.diff(
            Some(&file("before", MaskedFixture::OLD)),
            &file("after", MaskedFixture::NEW),
        );
        assert!(text.contains("edited +2199 -2199, some lines changed only in masked values\n"));
        assert!(text.contains("4002 diff lines not shown"));
    }

    #[test]
    fn hunks_join_only_when_their_contexts_touch() {
        let r = SecretRedactor::new(&HashMap::new());
        let old: String = (0..18).map(|n| format!("line {n}\n")).collect();
        let first = old.replace("line 1\n", "first\n");
        let near = first.replace("line 8\n", "second\n");
        let far = first.replace("line 9\n", "second\n");
        let near = show(Some(old.as_bytes()), near.as_bytes(), 0o644, &r);
        let far = show(Some(old.as_bytes()), far.as_bytes(), 0o644, &r);
        assert_eq!(near.lines().filter(|l| l.starts_with("@@")).count(), 1);
        assert!(near.contains("@@ -1,12 +1,12 @@"));
        assert_eq!(far.lines().filter(|l| l.starts_with("@@")).count(), 2);
        assert!(far.contains("@@ -7,7 +7,7 @@"));
        assert!(!far.contains(" line 5\n"));
    }

    #[test]
    fn file_and_command_limits_count_hidden_diff_lines() {
        let r = SecretRedactor::new(&HashMap::new());
        let bytes = b"row\n".repeat(500);
        let mut reply = Reply::new(1);
        for i in 0..6 {
            reply.file(&format!("\"f{i}\""), Ok((None, image(&bytes, 0o644))), &r);
        }
        let (_, text) = reply.finish();
        assert_eq!(
            text.lines()
                .filter(|l| l.starts_with("@@") || l.starts_with('+'))
                .count(),
            COMMAND_LINES
        );
        assert_eq!(text.matches("101 diff lines not shown").count(), 5);
        assert_eq!(text.matches("501 diff lines not shown").count(), 1);
        assert_eq!(text.matches("+row\n").count(), 5 * (FILE_LINES - 1));
    }

    #[test]
    fn byte_budget_counts_omitted_hunk_lines_and_keeps_coverage() {
        let r = SecretRedactor::new(&HashMap::new());
        let bytes = format!("{}\n", "ก".repeat(LINE_CHARS)).repeat(500);
        let mut reply = Reply::new(1);
        reply.file(
            "\"large reply\"",
            Ok((None, image(bytes.as_bytes(), 0o644))),
            &r,
        );
        let (code, text) = reply.finish();
        assert_eq!(code, "ok");
        let shown = text
            .lines()
            .filter(|l| l.starts_with("@@") || l.starts_with('+'))
            .count();
        assert!(shown < FILE_LINES);
        assert!(text.contains(&format!("{} diff lines not shown", 501 - shown)));
        assert!(text.len() <= REPLY_BYTES);
        assert!(text.ends_with(COVERAGE));
    }

    #[test]
    fn oversized_middle_uses_one_replacement_and_long_lines_are_interned() {
        let a = "old\nshared\n".repeat(700_000);
        let b = "new\nshared\n".repeat(700_000);
        let (a, b) = (Lines::new(&a), Lines::new(&b));
        assert!(a.len() * b.len() > LCS_CELLS);
        assert_eq!(
            edits(&a, &b),
            [Edit {
                old: 0..a.len() - 1,
                new: 0..b.len() - 1
            }]
        );
        let a = format!("{}old\n", "x".repeat(super::super::FILE_LIMIT - 4));
        let b = format!("{}new\n", "x".repeat(super::super::FILE_LIMIT - 4));
        assert_eq!(
            edits(&Lines::new(&a), &Lines::new(&b)),
            [Edit {
                old: 0..1,
                new: 0..1
            }]
        );
    }

    #[test]
    fn applying_generated_unified_hunks_yields_the_new_text() {
        fn apply(mut old: Vec<String>, patch: &str) -> String {
            let mut offset = 0;
            let mut at = 0;
            let mut lines = patch.lines().peekable();
            while let Some(line) = lines.next() {
                if let Some(header) = line.strip_prefix("@@ -") {
                    let (start, rest) = header.split_once(',').unwrap();
                    let count = rest.split_once(' ').unwrap().0.parse::<usize>().unwrap();
                    at = (start.parse::<usize>().unwrap() - usize::from(count != 0))
                        .checked_add_signed(offset)
                        .unwrap();
                } else if let Some(marker) = line
                    .as_bytes()
                    .first()
                    .filter(|m| matches!(m, b' ' | b'-' | b'+'))
                {
                    let expected = &line[1..];
                    let no_newline = lines.next_if_eq(&NO_NEWLINE).is_some();
                    if *marker != b'+' {
                        assert_eq!(old[at].strip_suffix('\n').unwrap_or(&old[at]), expected);
                        assert_eq!(old[at].ends_with('\n'), !no_newline);
                    }
                    match marker {
                        b'-' => {
                            old.remove(at);
                            offset -= 1;
                        }
                        b'+' => {
                            old.insert(
                                at,
                                format!("{expected}{}", if no_newline { "" } else { "\n" }),
                            );
                            at += 1;
                            offset += 1;
                        }
                        _ => at += 1,
                    }
                }
            }
            old.concat()
        }
        let r = SecretRedactor::new(&HashMap::new());
        let mut seed = 17u32;
        let mut next = || {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            seed >> 16
        };
        for _ in 0..240 {
            let mut generate = || {
                let mut text = (0..next() % 26)
                    .map(|_| ["a\n", "b\n", "c\n", "\n"][next() as usize % 4])
                    .collect::<String>();
                if next() % 2 == 0 {
                    text.pop();
                }
                text
            };
            let (a, b) = (generate(), generate());
            let reply = show(Some(a.as_bytes()), b.as_bytes(), 0o644, &r);
            let patch = reply
                .split_once('\n')
                .unwrap()
                .1
                .split_once('\n')
                .unwrap()
                .1
                .strip_suffix(COVERAGE)
                .unwrap();
            assert_eq!(
                apply(a.split_inclusive('\n').map(str::to_owned).collect(), patch),
                b,
                "{a:?}\n{reply}"
            );
        }
    }
}
