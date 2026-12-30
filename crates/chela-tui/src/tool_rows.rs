//! Hold quiet calls until their results and the next transcript boundary are known.

use crate::events::{self, Logical};
use ratatui::text::Span;
use serde_json::Value;

const MAX_ROWS: usize = 200;
const MAX_BYTES: usize = 64 * 1024;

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

#[derive(Default)]
struct Run {
    counts: Vec<(Kind, usize)>,
    rows: Vec<Logical>,
    bytes: usize,
    omitted: usize,
}

impl Run {
    fn count(&mut self, kind: Kind, n: usize) {
        if let Some((_, count)) = self.counts.iter_mut().find(|(k, _)| *k == kind) {
            *count += n;
        } else {
            self.counts.push((kind, n));
        }
    }

    fn keep(&mut self, rows: impl IntoIterator<Item = Logical>) {
        for row in rows {
            let bytes: usize = row.iter().map(|span| span.content.len()).sum();
            // Keep a prefix, reserving space for the omission row.
            if self.omitted != 0
                || self.rows.len() >= MAX_ROWS - 1
                || self.bytes + bytes > MAX_BYTES - 80
            {
                self.omitted += 1;
            } else {
                self.bytes += bytes;
                self.rows.push(row);
            }
        }
    }

    fn append(&mut self, other: Run) {
        for (kind, n) in other.counts {
            self.count(kind, n);
        }
        self.keep(other.rows);
        self.omitted += other.omitted;
    }

    fn print(mut self, rows: &mut Vec<Logical>, last_output: &mut Option<Vec<Logical>>) {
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
        if self.omitted > 0 {
            self.rows.push(vec![Span::styled(
                format!("    {} more rows not shown", self.omitted),
                events::dim(),
            )]);
        }
        *last_output = Some(self.rows);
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

    pub fn complete(&mut self, id: &str, n: usize, output: Vec<Logical>) {
        let at = self.position(id).expect("held call");
        let Entry::Open { kind, row, .. } = self.0.remove(at) else {
            unreachable!()
        };
        let mut run = Run::default();
        run.count(kind, n);
        run.keep(std::iter::once(row).chain(output));
        // Keep call order even when results arrive in another order. Fold adjacent
        // runs so a long sequence of successes does not grow the buffer.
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
