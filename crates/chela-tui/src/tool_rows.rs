//! Hold quiet calls until their results and the next transcript boundary are known.

use crate::events::{self, Logical};
use ratatui::text::Span;
use serde_json::Value;

const MAX_ROWS: usize = 200;
const MAX_BYTES: usize = 64 * 1024;
const NOTICE_BYTES: usize = 48;
const GROUP_BYTES: usize = 1024 * 1024;
const GROUP_CALLS: usize = 256;

fn row_bytes(row: &Logical) -> usize {
    row.iter().map(|span| span.content.len()).sum()
}

// Give short outputs what they need, then split the rest evenly.
fn shares(sizes: impl Iterator<Item = usize>, mut budget: usize) -> (usize, usize) {
    let mut sorted: Vec<_> = sizes.collect();
    sorted.sort_unstable();
    for (i, size) in sorted.iter().enumerate() {
        let left = sorted.len() - i;
        if *size > budget / left {
            return (budget / left, budget % left);
        }
        budget -= size;
    }
    (usize::MAX, 0)
}

fn take_share(size: usize, (cap, extra): &mut (usize, usize)) -> usize {
    let bonus = usize::from(size > *cap && *extra > 0);
    *extra -= bonus;
    size.min(*cap + bonus)
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Read,
    Search,
    Shell,
}

fn kind(name: &str) -> Option<Kind> {
    Some(match name {
        "read_file" | "read_files" => Kind::Read,
        "glob_search" | "grep_search" => Kind::Search,
        "bash" => Kind::Shell,
        _ => return None,
    })
}

// Match chela-policy's input check. Bash results use an optional boolean instead.
pub fn confinement_override(doc: &Value, is_result: bool) -> bool {
    let disabled = doc.get("dangerouslyDisableSandbox");
    match disabled {
        None | Some(Value::Bool(false)) => {}
        Some(Value::Null) if is_result => {}
        Some(_) => return true,
    }
    !is_result
        && doc
            .get("filesystemMode")
            .is_some_and(|mode| mode != "workspace-only")
}

/// A cache stub for a read or search call, and how many calls it counts as.
/// Only a successful result whose plain text starts with the kernel notice for this
/// tool counts: a failed call is never one, and the same text inside JSON file content
/// is an object result, not this notice.
pub fn cache_hit_count(name: &str, result: &Value, doc: &Value) -> Option<usize> {
    if !matches!(kind(name), Some(Kind::Read | Kind::Search))
        || doc.is_object()
        || result["is_error"].as_bool() != Some(false)
        || (!result["status"].is_null() && result["status"]["code"] != "ok")
    {
        return None;
    }
    let out = result["output"].as_str()?;
    let tail = out.strip_prefix("[chela: identical to an earlier ")?;
    if let Some(after) = tail.strip_prefix('`') {
        let tool = after.split('`').next()?;
        if tool != name {
            return None;
        }
    }
    let n = if name == "read_files" {
        read_files_stub_count(out).unwrap_or(1)
    } else {
        1
    };
    Some(n)
}

fn read_files_stub_count(text: &str) -> Option<usize> {
    let rest = text.split_once("files=")?.1;
    if !rest.starts_with('[') {
        return None;
    }
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for (i, c) in rest.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '[' | '{' => depth += 1,
            ']' | '}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    let files: Vec<Value> = serde_json::from_str(&rest[..=i]).ok()?;
                    return Some(files.len().max(1));
                }
            }
            _ => {}
        }
    }
    None
}

pub fn quiet_count(name: &str, result: &Value, doc: &Value, diff: bool) -> Option<usize> {
    if result["is_error"].as_bool() != Some(false)
        || (!result["status"].is_null() && result["status"]["code"] != "ok")
        || diff
    {
        return None;
    }
    if let Some(n) = cache_hit_count(name, result, doc) {
        return Some(n);
    }
    // The kernel cuts long output in the middle, which leaves no JSON object.
    if !doc.is_object() || doc["truncated"] == true {
        return None;
    }
    match name {
        "bash"
            if !doc["stdout"].is_string()
                || !doc["returnCodeInterpretation"].is_null()
                || doc["interrupted"] == true
                || doc["outputTruncated"] == true
                || confinement_override(doc, true)
                || !doc["backgroundTaskId"].is_null() =>
        {
            None
        }
        // Set only when results were left out. A `skipped` count (binary files) or a line
        // range the model asked for is normal work and stays quiet.
        "grep_search" if !doc["appliedLimit"].is_null() => None,
        "read_files" => {
            let files = doc["results"].as_array()?;
            (!files.is_empty()
                && files.iter().all(|file| {
                    file["content"].is_string()
                        && file["truncated"] != true
                        && file["error"].is_null()
                }))
            .then_some(files.len())
        }
        _ => kind(name).map(|_| 1),
    }
}

struct Call {
    row: Logical,
    output: Vec<Logical>,
    total: usize,
}

#[derive(Default)]
struct Run {
    counts: Vec<(Kind, usize)>,
    calls: Vec<Call>,
    stderr: usize,
}

impl Run {
    fn count(&mut self, kind: Kind, n: usize) {
        if let Some((_, count)) = self.counts.iter_mut().find(|(k, _)| *k == kind) {
            *count += n;
        } else {
            self.counts.push((kind, n));
        }
    }

    fn append(&mut self, other: Run) {
        for (kind, n) in other.counts {
            self.count(kind, n);
        }
        self.calls.extend(other.calls);
        self.stderr += other.stderr;
    }

    fn print(self, rows: &mut Vec<Logical>, last_output: &mut Option<Vec<Logical>>) {
        let mut text = self
            .counts
            .iter()
            .map(|(kind, n)| {
                let (verb, noun) = match kind {
                    Kind::Read => ("read", "file"),
                    Kind::Search => ("searched", "time"),
                    Kind::Shell => ("ran", "shell command"),
                };
                let mut part = format!("{verb} {n} {noun}{}", if *n == 1 { "" } else { "s" });
                if *kind == Kind::Shell && self.stderr > 0 {
                    part.push_str(&format!(" ({} wrote to stderr)", self.stderr));
                }
                part
            })
            .collect::<Vec<_>>()
            .join(", ");
        text[..1].make_ascii_uppercase();
        rows.push(vec![Span::styled(text, events::dim())]);
        *last_output = Some(self.expansion());
    }

    fn expansion(self) -> Vec<Logical> {
        let mut row_share = shares(
            self.calls.iter().map(|call| call.total),
            MAX_ROWS.saturating_sub(self.calls.len()),
        );
        let reserved: usize = self.calls.iter().map(|call| row_bytes(&call.row)).sum();
        let mut byte_share = shares(
            self.calls
                .iter()
                .map(|call| call.output.iter().map(row_bytes).sum()),
            MAX_BYTES.saturating_sub(reserved + NOTICE_BYTES * self.calls.len()),
        );
        let mut rows = Vec::new();
        let mut spare_bytes = 0;
        for Call { row, output, total } in self.calls {
            let share = take_share(total, &mut row_share);
            let limit = share.saturating_sub(usize::from(share < total));
            let mut bytes =
                spare_bytes + take_share(output.iter().map(row_bytes).sum(), &mut byte_share);
            rows.push(row);
            let start = rows.len();
            for line in output.into_iter().take(limit) {
                let Some(left) = bytes.checked_sub(row_bytes(&line)) else {
                    break;
                };
                bytes = left;
                rows.push(line);
            }
            spare_bytes = bytes;
            let omitted = total - (rows.len() - start);
            if omitted > 0 {
                let noun = if omitted == 1 { "row" } else { "rows" };
                let notice = Span::styled(
                    format!("    {omitted} more {noun} not shown"),
                    events::dim(),
                );
                if share == 0 {
                    rows[start - 1].push(notice);
                } else {
                    rows.push(vec![notice]);
                }
            }
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn incomplete_results_are_not_quiet() {
        for (name, doc) in [
            ("bash", json!({"stdout":"partial","outputTruncated":true})),
            (
                "read_files",
                json!({"results":[{"content":"ok"},{"content":"partial","truncated":true}]}),
            ),
            (
                "read_files",
                json!({"results":[{"content":"ok"},{"content":"partial","error":"unreadable"}]}),
            ),
            ("glob_search", json!({"filenames":["a"],"truncated":true})),
        ] {
            assert_eq!(
                quiet_count(name, &json!({"is_error":false,"output":doc}), &doc, false),
                None,
                "{name}: {doc}"
            );
        }
    }

    #[test]
    fn output_that_is_no_json_object_is_not_quiet() {
        let cut = "{\"type\":\"text\",\"file\":{\"content\":\"a\n\n[chela: tool output truncated — 5 of 9 chars dropped from the middle]\n\nb\"}}";
        assert!(serde_json::from_str::<Value>(cut).is_err());
        for name in [
            "read_file",
            "read_files",
            "grep_search",
            "glob_search",
            "bash",
        ] {
            let result = json!({"is_error":false,"output":cut});
            assert_eq!(
                quiet_count(name, &result, &Value::Null, false),
                None,
                "{name}"
            );
        }
    }

    #[test]
    fn only_a_search_cut_by_its_limit_is_not_quiet() {
        for (name, doc, expected) in [
            (
                "grep_search",
                json!({"filenames":["a"],"appliedLimit":1}),
                None,
            ),
            (
                "grep_search",
                json!({"filenames":["a"],"appliedLimit":null,"skipped":0}),
                Some(1),
            ),
            (
                "grep_search",
                json!({"filenames":["a"],"appliedLimit":null,"skipped":1}),
                Some(1),
            ),
            (
                "read_file",
                json!({"type":"text","file":{"numLines":1,"startLine":1,"totalLines":2,"content":"partial"}}),
                Some(1),
            ),
            (
                "read_file",
                json!({"type":"text","file":{"numLines":1,"startLine":1,"totalLines":1,"content":"complete"}}),
                Some(1),
            ),
        ] {
            assert_eq!(
                quiet_count(name, &json!({"is_error":false,"output":doc}), &doc, false),
                expected,
                "{name}: {doc}"
            );
        }
    }

    #[test]
    fn tool_row_review_group_byte_count_saturates() {
        let mut group = Group {
            output_bytes: usize::MAX,
            ..Group::default()
        };
        group.call("s".into(), "bash", vec![Span::raw("command")]);
        group.complete("s", 1, vec![vec![Span::raw("output")]], 1, false);
        assert_eq!(group.output_bytes, GROUP_BYTES);
        let [Entry::Done(run)] = group.entries.as_slice() else {
            panic!("expected one run")
        };
        assert!(run.calls[0].output.is_empty());
    }

    #[test]
    fn only_explicit_success_is_quiet() {
        for result in [
            json!({"output":"text"}),
            json!({"output":"text","is_error":"false"}),
            json!({"output":"text","is_error":null}),
        ] {
            assert_eq!(
                quiet_count("read_file", &result, &Value::Null, false),
                None,
                "{result}"
            );
        }
    }

    #[test]
    fn group_stops_retaining_output_at_one_mib() {
        let mut group = Group::default();
        for _ in 0..16 {
            group.call("s".into(), "bash", vec![Span::raw("command")]);
            group.complete(
                "s",
                1,
                vec![vec![Span::raw("x".repeat(4096))]; 16],
                16,
                false,
            );
        }
        group.call("s".into(), "bash", vec![Span::raw("later")]);
        group.complete("s", 1, vec![vec![Span::raw("small")]; 2], 2, false);
        let [Entry::Done(run)] = group.entries.as_slice() else {
            panic!("expected one run")
        };
        assert_eq!(run.calls[15].output.len(), 16);
        assert_eq!(run.calls[16].total, 2);
        assert!(run.calls[16].output.is_empty());
        let mut expanded = None;
        group.flush(&mut expanded, &mut None);
        let rows = expanded.unwrap();
        assert_eq!(rows[rows.len() - 2][0].content, "later");
        assert_eq!(rows[rows.len() - 1][0].content, "    2 more rows not shown");
    }
}

enum Entry {
    Open {
        id: String,
        kind: Kind,
        row: Logical,
    },
    Done(Run),
}

#[derive(Default)]
pub struct Group {
    entries: Vec<Entry>,
    output_bytes: usize,
    finished: usize,
}

impl Group {
    pub fn is_open(&self) -> bool {
        !self.entries.is_empty()
    }

    fn position(&self, id: &str) -> Option<usize> {
        self.entries
            .iter()
            .position(|entry| matches!(entry, Entry::Open { id: open, .. } if open == id))
    }

    pub fn has_call(&self, id: &str) -> bool {
        self.position(id).is_some()
    }

    pub fn call(&mut self, id: String, name: &str, mut row: Logical) -> Option<Logical> {
        if let Some(kind) = kind(name).filter(|_| !id.is_empty()) {
            for span in &mut row {
                span.content = events::bound(&span.content).into();
            }
            self.entries.push(Entry::Open { id, kind, row });
            None
        } else {
            Some(row)
        }
    }

    pub fn complete(
        &mut self,
        id: &str,
        n: usize,
        mut output: Vec<Logical>,
        total: usize,
        stderr: bool,
    ) -> bool {
        let mut keep = 0;
        for row in &output {
            let bytes = self.output_bytes.saturating_add(row_bytes(row));
            if bytes > GROUP_BYTES {
                self.output_bytes = GROUP_BYTES;
                break;
            }
            self.output_bytes = bytes;
            keep += 1;
        }
        output.truncate(keep);
        output.shrink_to_fit();
        self.finished += 1;
        let at = self.position(id).expect("held call");
        let Entry::Open { kind, row, .. } = self.entries.remove(at) else {
            unreachable!()
        };
        let mut run = Run::default();
        run.count(kind, n);
        run.stderr = usize::from(stderr);
        run.calls.push(Call { row, output, total });
        // Keep call order even when results arrive in another order. Fold adjacent
        // runs so only an unfinished call can split the summary.
        if matches!(self.entries.get(at), Some(Entry::Done(_))) {
            if let Entry::Done(next) = self.entries.remove(at) {
                run.append(next);
            }
        }
        match at
            .checked_sub(1)
            .and_then(|prev| self.entries.get_mut(prev))
        {
            Some(Entry::Done(prev)) => prev.append(run),
            _ => self.entries.insert(at, Entry::Done(run)),
        }
        self.finished == GROUP_CALLS
    }

    pub fn flush(
        &mut self,
        last_output: &mut Option<Vec<Logical>>,
        diff: &mut Option<Vec<Logical>>,
    ) -> Vec<Logical> {
        let mut rows = Vec::new();
        self.output_bytes = 0;
        self.finished = 0;
        for entry in self.entries.drain(..) {
            match entry {
                Entry::Open { row, .. } => rows.push(row),
                Entry::Done(run) => {
                    *diff = None;
                    run.print(&mut rows, last_output);
                }
            }
        }
        rows
    }
}
