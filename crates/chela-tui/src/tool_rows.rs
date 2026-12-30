//! Hold quiet calls until their results and the next transcript boundary are known.

use crate::events::{self, Logical};
use ratatui::text::Span;
use serde_json::Value;

const MAX_ROWS: usize = 200;
const MAX_BYTES: usize = 64 * 1024;
const NOTICE_BYTES: usize = 48;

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

pub fn quiet_count(name: &str, result: &Value, doc: &Value, diff: bool) -> Option<usize> {
    if result["is_error"] == true
        || result["output"].is_null()
        || (!result["status"].is_null() && result["status"]["code"] != "ok")
        || diff
    {
        return None;
    }
    match name {
        "bash"
            if !doc["stdout"].is_string()
                || !doc["returnCodeInterpretation"].is_null()
                || doc["interrupted"] == true
                || !doc["backgroundTaskId"].is_null() =>
        {
            None
        }
        "read_files" => {
            let files = doc["results"].as_array()?;
            (!files.is_empty() && files.iter().all(|file| file["content"].is_string()))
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
                format!("{verb} {n} {noun}{}", if *n == 1 { "" } else { "s" })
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
                let notice =
                    Span::styled(format!("    {omitted} more rows not shown"), events::dim());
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

enum Entry {
    Open {
        id: String,
        kind: Kind,
        row: Logical,
    },
    Done(Run),
}

#[derive(Default)]
pub struct Group(Vec<Entry>);

impl Group {
    pub fn is_open(&self) -> bool {
        !self.0.is_empty()
    }

    fn position(&self, id: &str) -> Option<usize> {
        self.0
            .iter()
            .position(|entry| matches!(entry, Entry::Open { id: open, .. } if open == id))
    }

    pub fn has_call(&self, id: &str) -> bool {
        self.position(id).is_some()
    }

    pub fn call(&mut self, id: String, name: &str, row: Logical) -> Option<Logical> {
        if let Some(kind) = kind(name).filter(|_| !id.is_empty()) {
            self.0.push(Entry::Open { id, kind, row });
            None
        } else {
            Some(row)
        }
    }

    pub fn complete(&mut self, id: &str, n: usize, output: Vec<Logical>, total: usize) {
        let at = self.position(id).expect("held call");
        let Entry::Open { kind, row, .. } = self.0.remove(at) else {
            unreachable!()
        };
        let mut run = Run::default();
        run.count(kind, n);
        run.calls.push(Call { row, output, total });
        // Keep call order even when results arrive in another order. Fold adjacent
        // runs so only an unfinished call can split the summary.
        if matches!(self.0.get(at), Some(Entry::Done(_))) {
            if let Entry::Done(next) = self.0.remove(at) {
                run.append(next);
            }
        }
        match at.checked_sub(1).and_then(|prev| self.0.get_mut(prev)) {
            Some(Entry::Done(prev)) => prev.append(run),
            _ => self.0.insert(at, Entry::Done(run)),
        }
    }

    pub fn flush(
        &mut self,
        last_output: &mut Option<Vec<Logical>>,
        diff: &mut Option<Vec<Logical>>,
    ) -> Vec<Logical> {
        let mut rows = Vec::new();
        for entry in self.0.drain(..) {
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
