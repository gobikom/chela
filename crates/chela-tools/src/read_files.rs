//! `read_files` — batch file reader (#594).
//!
//! Reads up to 10 files in a single tool call with a combined 32K char output
//! cap. Each path goes through `read_file_fingerprinted` independently, so
//! confinement is enforced per-path. Partial failure: one bad file does not
//! abort the batch.

use serde::Deserialize;
use serde_json::{json, Value};

use crate::file_ops::{read_file_fingerprinted_with_ctx, ConfinementContext};

const MAX_FILES: usize = 10;
const MAX_TOTAL_CHARS: usize = 24_000;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadFilesInput {
    files: Vec<FileEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileEntry {
    path: String,
    offset: Option<usize>,
    limit: Option<usize>,
}

fn floor_char_boundary(s: &str, index: usize) -> usize {
    if index >= s.len() {
        s.len()
    } else {
        let mut i = index;
        while i > 0 && !s.is_char_boundary(i) {
            i -= 1;
        }
        i
    }
}

pub(crate) fn run_read_files(
    input: ReadFilesInput,
    ctx: &ConfinementContext,
    redactor: Option<&chela_context::redactor::SecretRedactor>,
    background: Option<&crate::subagent::Background>,
) -> Result<String, String> {
    if input.files.is_empty() {
        return Err("read_files: files array must not be empty".to_string());
    }
    if input.files.len() > MAX_FILES {
        return Err(format!(
            "read_files: max {MAX_FILES} files per call, got {}",
            input.files.len()
        ));
    }

    let mut results: Vec<Value> = Vec::with_capacity(input.files.len());
    let mut total_chars: usize = 0;

    for entry in &input.files {
        if total_chars >= MAX_TOTAL_CHARS {
            results.push(json!({
                "path": entry.path,
                "error": format!("skipped: total output cap ({MAX_TOTAL_CHARS} chars) reached")
            }));
            continue;
        }

        match read_file_fingerprinted_with_ctx(&entry.path, entry.offset, entry.limit, ctx) {
            Ok((output, _witness)) => {
                let lines = output.file.num_lines;
                let remaining = MAX_TOTAL_CHARS.saturating_sub(total_chars);
                let mut content = output.file.content;
                let mut marks = Vec::new();
                // chela#601: this cut comes before the one the caller masks for, so a
                // registered value across it is masked here, while it is still whole.
                if let Some(redactor) = redactor.filter(|_| content.len() > remaining) {
                    (content, marks) = redactor.redact_marked(&content);
                }
                let truncated = content.len() > remaining;
                let content_slice = if truncated {
                    let end = floor_char_boundary(&content, remaining);
                    let inside = marks.iter().find(|m| m.start < end && end < m.end);
                    &content[..inside.map_or(end, |m| m.start)]
                } else {
                    content.as_str()
                };
                total_chars += content_slice.len();
                results.push(json!({
                    "path": entry.path,
                    "content": content_slice,
                    "lines": lines,
                    "truncated": truncated,
                }));
            }
            Err(err) => {
                crate::emit_tool_path_note(
                    background,
                    format!("[read_files] {}: {}", entry.path, err),
                );
                results.push(json!({
                    "path": entry.path,
                    "error": err.to_string(),
                }));
            }
        }
    }

    // I1: if every file errored, return Err so the kernel sets is_error=true.
    let all_failed = results.iter().all(|r| r.get("error").is_some());
    if all_failed {
        return Err(format!(
            "read_files: all {} files failed — {}",
            results.len(),
            results
                .iter()
                .filter_map(|r| r.get("error").and_then(|e| e.as_str()))
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }

    serde_json::to_string(&json!({ "results": results }))
        .map_err(|e| format!("serialization error: {e}"))
}
