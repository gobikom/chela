//! File primitives behind the `read_file`, `edit_file`, `grep_search`,
//! `write_file`, and `glob_search` tools.
//!
//! Derived from claw-code `runtime/file_ops.rs` (550 LOC). `write_file` and
//! `glob_search` were deleted at M1 (v0 shipped five tools) and restored by
//! chela#290 — NOT copied back verbatim: upstream has no workspace confinement
//! and no TOCTOU defense, so both are rewritten against this file's
//! `confine_to_workspace` / `verify_handle_matches_path` primitives. Everything
//! else kept is byte-identical to upstream apart from the earlier deletions.
//! See PATCHES.md.

use chela_context::{ContentWitness, FileFingerprint};
use std::cmp::Reverse;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use glob::Pattern;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TextFilePayload {
    #[serde(rename = "filePath")]
    pub file_path: String,
    pub content: String,
    #[serde(rename = "numLines")]
    pub num_lines: usize,
    #[serde(rename = "startLine")]
    pub start_line: usize,
    #[serde(rename = "totalLines")]
    pub total_lines: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReadFileOutput {
    #[serde(rename = "type")]
    pub kind: String,
    pub file: TextFilePayload,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StructuredPatchHunk {
    #[serde(rename = "oldStart")]
    pub old_start: usize,
    #[serde(rename = "oldLines")]
    pub old_lines: usize,
    #[serde(rename = "newStart")]
    pub new_start: usize,
    #[serde(rename = "newLines")]
    pub new_lines: usize,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EditFileOutput {
    #[serde(rename = "filePath")]
    pub file_path: String,
    #[serde(rename = "oldString")]
    pub old_string: String,
    #[serde(rename = "newString")]
    pub new_string: String,
    /// chela#766: kept for in-process callers, never serialized. The tool result
    /// is what the model reads, and the whole original file there cost ~3.5k
    /// tokens per edit on a large file (truncated to its tail, written to cache).
    #[serde(rename = "originalFile", skip_serializing, default)]
    pub original_file: String,
    #[serde(rename = "structuredPatch")]
    pub structured_patch: Vec<StructuredPatchHunk>,
    #[serde(rename = "userModified")]
    pub user_modified: bool,
    #[serde(rename = "replaceAll")]
    pub replace_all: bool,
    #[serde(rename = "gitDiff")]
    pub git_diff: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrepSearchInput {
    pub pattern: String,
    pub path: Option<String>,
    pub glob: Option<String>,
    #[serde(rename = "output_mode")]
    pub output_mode: Option<String>,
    #[serde(rename = "-B")]
    pub before: Option<usize>,
    #[serde(rename = "-A")]
    pub after: Option<usize>,
    #[serde(rename = "-C")]
    pub context_short: Option<usize>,
    pub context: Option<usize>,
    #[serde(rename = "-n")]
    pub line_numbers: Option<bool>,
    #[serde(rename = "-i")]
    pub case_insensitive: Option<bool>,
    #[serde(rename = "type")]
    pub file_type: Option<String>,
    pub head_limit: Option<usize>,
    pub offset: Option<usize>,
    pub multiline: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WriteFileOutput {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "filePath")]
    pub file_path: String,
    /// chela#766: not serialized. The model wrote this content itself; echoing
    /// it (and the old file) back doubled every write in the prompt.
    #[serde(skip_serializing, default)]
    pub content: String,
    #[serde(rename = "structuredPatch")]
    pub structured_patch: Vec<StructuredPatchHunk>,
    #[serde(rename = "originalFile", skip_serializing, default)]
    pub original_file: Option<String>,
    #[serde(rename = "gitDiff")]
    pub git_diff: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GlobSearchOutput {
    #[serde(rename = "durationMs")]
    pub duration_ms: u128,
    #[serde(rename = "numFiles")]
    pub num_files: usize,
    pub filenames: Vec<String>,
    /// More than 100 matches, or the walk stopped at its visit budget (chela#997):
    /// either way the list is partial.
    pub truncated: bool,
    /// Round 3: candidates dropped by the confinement filter — unreadable,
    /// outside the workspace, not UTF-8, or past the visit budget (chela#997, one
    /// count for the whole cut). Distinguishes "no matches" from "there were
    /// matches you cannot see", which the model previously could not tell apart.
    pub skipped: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrepSearchOutput {
    pub mode: Option<String>,
    #[serde(rename = "numFiles")]
    pub num_files: usize,
    pub filenames: Vec<String>,
    pub content: Option<String>,
    #[serde(rename = "numLines")]
    pub num_lines: Option<usize>,
    #[serde(rename = "numMatches")]
    pub num_matches: Option<usize>,
    #[serde(rename = "appliedLimit")]
    pub applied_limit: Option<usize>,
    #[serde(rename = "appliedOffset")]
    pub applied_offset: Option<usize>,
    /// R4: files skipped due to open/confinement/UTF-8 errors (same pattern as GlobSearchOutput).
    #[serde(default)]
    pub skipped: usize,
}

/// A file's state as the filesystem reports it, for the cache's stat-guard.
///
/// Both failures this function can see — no mtime, a pre-epoch mtime — yield
/// [`ContentWitness::Unavailable`], never a default or a zero. The third,
/// `metadata()` itself failing, cannot be seen from here because this takes an
/// already-obtained `&Metadata`; each of the two callers maps that `Err` to
/// `Unavailable` too, so the guarantee holds across the pair rather than in this
/// function alone.
///
/// A default would be a value that could COMPARE EQUAL to another default and
/// serve a hit precisely when the filesystem refused to answer (chela#137 HC-1).
///
/// The inode is included where the platform has one, so replacing the path with
/// a different file of identical size and mtime is still detected. It is
/// `cfg`-gated rather than required, and the non-Unix build degrades to
/// (mtime, len) instead of failing to compile.
fn fingerprint_of(metadata: &std::fs::Metadata) -> ContentWitness {
    let Ok(modified) = metadata.modified() else {
        return ContentWitness::Unavailable;
    };
    let Ok(since_epoch) = modified.duration_since(std::time::UNIX_EPOCH) else {
        return ContentWitness::Unavailable;
    };
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        metadata.ino()
    };
    #[cfg(not(unix))]
    let identity = 0u64;
    ContentWitness::Fingerprint(FileFingerprint::new(
        since_epoch.as_nanos(),
        metadata.len(),
        identity,
    ))
}

/// The current state of `path`, for a cache LOOKUP.
///
/// Necessarily a separate stat — at lookup time there is no read to ride along
/// with, because the whole point is to decide whether a read is needed. That is
/// the one place a window is unavoidable, and it is bounded by re-using
/// `open_confined`, so this can never report on a path outside the workspace and
/// the metadata comes from the handle actually opened rather than from a path
/// that could resolve elsewhere a moment later.
///
/// The INSERT side is different and stricter — see [`read_file_fingerprinted_with_ctx`].
///
/// chela#934: resolved against the executor's confinement context.
#[must_use]
pub fn fingerprint_confined_with_ctx(path: &str, ctx: &ConfinementContext) -> ContentWitness {
    let now_nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    match open_confined(path, ctx) {
        Ok((file, _)) => match file.metadata() {
            Ok(metadata) => match fingerprint_of(&metadata) {
                ContentWitness::Fingerprint(fp) => {
                    ContentWitness::Fingerprint(fp.with_read_time(now_nanos))
                }
                other => other,
            },
            Err(_) => ContentWitness::Unavailable,
        },
        Err(_) => ContentWitness::Unavailable,
    }
}

/// Read a file AND fingerprint it through the SAME open handle.
///
/// The fingerprint is taken from the handle the content is read from, not from a
/// second stat by path. A separate stat opens a window between the bytes this
/// returned and the state recorded for them, and a write inside that window
/// produces an entry certifying content the cache never held — the guard would
/// manufacture the false assurance it exists to remove (chela#137 §2).
///
/// It is taken BEFORE the read rather than after, which is the safer of the two
/// orderings and not obviously so. If a write lands mid-read, a fingerprint taken
/// AFTER would record the post-write state next to torn content, and a later
/// matching stat would then certify bytes that were never coherent. Taken first,
/// that same write changes the file's state and the later comparison MISSES.
///
/// A residual window remains — unavoidable without file locking — but it is as
/// narrow as the read itself.
#[cfg(test)]
pub fn read_file_fingerprinted(
    path: &str,
    offset: Option<usize>,
    limit: Option<usize>,
) -> io::Result<(ReadFileOutput, ContentWitness)> {
    read_file_fingerprinted_with_ctx(path, offset, limit, &ConfinementContext::workspace_only()?)
}

/// chela#934: the `read_file_fingerprinted` contract above, against the executor's
/// confinement context. The workspace-only wrapper is test-only.
pub fn read_file_fingerprinted_with_ctx(
    path: &str,
    offset: Option<usize>,
    limit: Option<usize>,
    ctx: &ConfinementContext,
) -> io::Result<(ReadFileOutput, ContentWitness)> {
    let (mut file, absolute_path) = open_confined(path, ctx)?;
    let now_nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let witness = match file.metadata() {
        Ok(metadata) => match fingerprint_of(&metadata) {
            ContentWitness::Fingerprint(fp) => {
                ContentWitness::Fingerprint(fp.with_read_time(now_nanos))
            }
            other => other,
        },
        Err(_) => ContentWitness::Unavailable,
    };
    let mut content = String::new();
    file.read_to_string(&mut content)?;
    let lines: Vec<&str> = content.lines().collect();
    let start_index = offset.unwrap_or(0).min(lines.len());
    let end_index = limit.map_or(lines.len(), |limit| {
        start_index.saturating_add(limit).min(lines.len())
    });
    let selected = lines[start_index..end_index].join("\n");
    crate::turn_files::note_read(&absolute_path, witness);

    Ok((
        ReadFileOutput {
            kind: String::from("text"),
            file: TextFilePayload {
                file_path: absolute_path.to_string_lossy().into_owned(),
                content: selected,
                num_lines: end_index.saturating_sub(start_index),
                start_line: start_index.saturating_add(1),
                total_lines: lines.len(),
            },
        },
        witness,
    ))
}

/// Read a file, discarding the fingerprint.
///
/// Kept so the many callers that do not care about cache freshness read the same
/// way the cached path does — one implementation, one open handle, no second
/// code path to drift.
#[cfg(test)]
pub fn read_file(
    path: &str,
    offset: Option<usize>,
    limit: Option<usize>,
) -> io::Result<ReadFileOutput> {
    read_file_fingerprinted(path, offset, limit).map(|(output, _)| output)
}

#[cfg(test)]
pub fn edit_file(
    path: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> io::Result<EditFileOutput> {
    let ctx = ConfinementContext::workspace_only()?;
    edit_file_with_ctx(path, old_string, new_string, replace_all, &ctx)
}

/// chela#934: `edit_file` against the executor's confinement context.
pub fn edit_file_with_ctx(
    path: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
    ctx: &ConfinementContext,
) -> io::Result<EditFileOutput> {
    // Read AND write through one verified handle. Re-opening by path to write would
    // reintroduce the same check-then-use gap this function just closed for the read.
    let recording = crate::turn_files::begin_write();
    let (mut file, absolute_path) = open_confined_for_write(path, ctx)?;
    let path_lock = recording.lock_path(&absolute_path);
    path_lock.require_read(fingerprint_of(&file.metadata()?))?;
    let mut original_file = String::new();
    file.read_to_string(&mut original_file)?;
    if old_string == new_string {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "old_string and new_string must differ",
        ));
    }
    if !original_file.contains(old_string) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "old_string not found in file",
        ));
    }

    let updated = if replace_all {
        original_file.replace(old_string, new_string)
    } else {
        original_file.replacen(old_string, new_string, 1)
    };
    // chela#651 P1c 3b: what a user `read_file` may show as session-written is
    // taken from this fd before it closes, and only if the file as it was
    // could have been shown: Edit writes most of its old bytes back.
    let pin = crate::user_read_gate::installed_read_pin();
    let servable = crate::user_read_gate::servable(pin, &file, original_file.as_bytes());
    file.seek(io::SeekFrom::Start(0))?;
    path_lock.record(
        &mut file,
        Some(original_file.as_bytes()),
        updated.as_bytes(),
        |file| overwrite(file, updated.as_bytes()),
    )?;
    if servable {
        crate::user_read_gate::record_written(&file, &absolute_path, updated.as_bytes());
    } else {
        crate::user_read_gate::forget_written(&file);
    }
    drop(path_lock);
    drop(recording);
    Ok(EditFileOutput {
        file_path: absolute_path.to_string_lossy().into_owned(),
        old_string: old_string.to_owned(),
        new_string: new_string.to_owned(),
        original_file: original_file.clone(),
        structured_patch: make_patch(&original_file, &updated),
        user_modified: false,
        replace_all,
        git_diff: None,
    })
}

#[cfg(test)]
pub fn grep_search(input: &GrepSearchInput) -> io::Result<GrepSearchOutput> {
    grep_search_with_ctx(input, &ConfinementContext::workspace_only()?)
}

/// chela#934: `grep_search` against the executor's confinement context; every match is
/// re-verified against the same context, not only the search root.
pub fn grep_search_with_ctx(
    input: &GrepSearchInput,
    ctx: &ConfinementContext,
) -> io::Result<GrepSearchOutput> {
    // chela#41: checked up front too, because the default base below never resolves.
    crate::user_read::session_root_check()?;
    // An explicit path is confined by `normalize_path`; the default is the workspace root
    // itself, canonicalized so the walk below stays inside it.
    let base_path = input
        .path
        .as_deref()
        .map(|p| normalize_path(p, ctx))
        .transpose()?
        .unwrap_or_else(|| ctx.root.clone());

    let regex = RegexBuilder::new(&input.pattern)
        .case_insensitive(input.case_insensitive.unwrap_or(false))
        .dot_matches_new_line(input.multiline.unwrap_or(false))
        .build()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;

    let glob_filter = input
        .glob
        .as_deref()
        .map(Pattern::new)
        .transpose()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let file_type = input.file_type.as_deref();
    let output_mode = input
        .output_mode
        .clone()
        .unwrap_or_else(|| String::from("files_with_matches"));
    let context = input.context.or(input.context_short).unwrap_or(0);

    let mut filenames = Vec::new();
    let mut content_lines = Vec::new();
    let mut total_matches = 0usize;
    let mut skipped = 0usize;

    for file_path in collect_search_files(&base_path)? {
        if !matches_optional_filters(&file_path, glob_filter.as_ref(), file_type) {
            continue;
        }

        // Verified read: the walk stays inside the confined root, but each individual
        // open still has to prove the handle is the object the path named.
        let Some(file_contents) = read_confined_file(&file_path, ctx) else {
            skipped += 1;
            continue;
        };

        if output_mode == "count" {
            let count = regex.find_iter(&file_contents).count();
            if count > 0 {
                filenames.push(file_path.to_string_lossy().into_owned());
                total_matches += count;
            }
            continue;
        }

        let lines: Vec<&str> = file_contents.lines().collect();
        let mut matched_lines = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            if regex.is_match(line) {
                total_matches += 1;
                matched_lines.push(index);
            }
        }

        if matched_lines.is_empty() {
            continue;
        }

        filenames.push(file_path.to_string_lossy().into_owned());
        if output_mode == "content" {
            for index in matched_lines {
                let start = index.saturating_sub(input.before.unwrap_or(context));
                let end = (index + input.after.unwrap_or(context) + 1).min(lines.len());
                for (current, line) in lines.iter().enumerate().take(end).skip(start) {
                    let prefix = if input.line_numbers.unwrap_or(true) {
                        format!("{}:{}:", file_path.to_string_lossy(), current + 1)
                    } else {
                        format!("{}:", file_path.to_string_lossy())
                    };
                    content_lines.push(format!("{prefix}{line}"));
                }
            }
        }
    }

    let (filenames, applied_limit, applied_offset) =
        apply_limit(filenames, input.head_limit, input.offset);
    let content_output = if output_mode == "content" {
        let (lines, limit, offset) = apply_limit(content_lines, input.head_limit, input.offset);
        return Ok(GrepSearchOutput {
            mode: Some(output_mode),
            num_files: filenames.len(),
            filenames,
            num_lines: Some(lines.len()),
            content: Some(lines.join("\n")),
            num_matches: None,
            applied_limit: limit,
            applied_offset: offset,
            skipped,
        });
    } else {
        None
    };

    Ok(GrepSearchOutput {
        mode: Some(output_mode.clone()),
        num_files: filenames.len(),
        filenames,
        content: content_output,
        num_lines: None,
        num_matches: (output_mode == "count").then_some(total_matches),
        applied_limit,
        applied_offset,
        skipped,
    })
}

/// chela#290: find files by glob pattern inside the workspace, newest first,
/// capped at 100 results.
///
/// Derived from upstream `glob_search` with these security/observability
/// changes: (1) absolute patterns and patterns containing `..` are REFUSED
/// before traversal starts; (2) traversal is chela's own `glob`-style walk from the
/// search base (chela#934, [`GlobWalk`]): every directory is resolved by
/// [`resolve_confined`] before it is entered, so a directory symlink that points
/// outside the roots is never read, and a symlink cycle ends; (3) every match,
/// including a symlink to a file, is resolved the same way and must end inside the
/// roots before it is returned; (4) candidates dropped by
/// that filter are COUNTED in [`GlobSearchOutput::skipped`] and logged to
/// stderr — an I/O permission error is distinguishable from "no matches".
///
/// chela#993: `path` is a literal base directory; glob characters in it are not
/// expanded. chela#997: results are not deduplicated (parity with `glob` 0.3), so a
/// file reachable by two in-root paths is listed once per path and each listing counts
/// toward the 100 cap; the walk stops after [`GLOB_VISIT_BUDGET`] visits and then
/// reports `truncated`.
///
/// Known leak (chela#157, 138.3; Low, security): a directory is listed BY PATH after it
/// is resolved. If an in-root directory is swapped for a link to an outside directory in
/// that window, the outside entries are listed; none of them is read or returned, but
/// each one the pattern matches is counted in `skipped`. Over patterns the model
/// chooses, that count can enumerate the names (and the number of entries) in an
/// outside directory, not their contents. The fd-anchored walk that closes this is
/// tracked under #115 / #136.
#[cfg(test)]
pub fn glob_search(pattern: &str, path: Option<&str>) -> io::Result<GlobSearchOutput> {
    glob_search_with_ctx(pattern, path, &ConfinementContext::workspace_only()?, None)
}

/// chela#934: the `glob_search` contract above, against the executor's confinement
/// context; each match is confined with the same context.
pub fn glob_search_with_ctx(
    pattern: &str,
    path: Option<&str>,
    ctx: &ConfinementContext,
    background: Option<&crate::subagent::Background>,
) -> io::Result<GlobSearchOutput> {
    glob_search_budgeted(pattern, path, ctx, GLOB_VISIT_BUDGET, background)
}

/// chela#997: directories entered, entries listed and candidates tested in one
/// `glob_search`. In-root directory links can give `**` exponentially many ways through
/// a small tree.
const GLOB_VISIT_BUDGET: usize = 200_000;

/// [`glob_search_with_ctx`] with the visit budget as a parameter, for its tests.
fn glob_search_budgeted(
    pattern: &str,
    path: Option<&str>,
    ctx: &ConfinementContext,
    budget: usize,
    background: Option<&crate::subagent::Background>,
) -> io::Result<GlobSearchOutput> {
    // chela#41: checked up front: the walk below swallows per-component errors.
    crate::user_read::session_root_check()?;
    let started = Instant::now();
    let base_dir = path
        .map(|p| normalize_path(p, ctx))
        .transpose()?
        .unwrap_or_else(|| ctx.root.clone());

    // Cycle 2: traversal itself is confined, not just the results. An
    // ABSOLUTE pattern points the glob engine anywhere on disk (its matches
    // were filtered afterwards, but the engine still read/stat-ed outside the
    // root, and a `**` there could hang on a huge tree). A relative pattern
    // containing `..` walks above base_dir the same way. Both are REFUSED —
    // the tool searches the workspace, full stop.
    if Path::new(pattern).is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "absolute glob patterns are not allowed; search relative to the workspace",
        ));
    }
    let rel = Path::new(pattern);
    if rel
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "`..` in glob patterns is not allowed; search relative to the workspace",
        ));
    }

    // Split as `glob` 0.3 did (`split_terminator` on separators), so a `.` or an empty
    // component (`a//b`) stays a component: a literal one is joined and must resolve
    // to a directory (`a.rs/.` is no match), and after `**` it never matches a name.
    let invalid =
        |error: glob::PatternError| io::Error::new(io::ErrorKind::InvalidInput, error.to_string());
    let parts: Vec<String> = pattern
        .split_terminator(std::path::is_separator)
        .map(str::to_owned)
        .collect();
    // Leading literal components are joined and stat-ed, never listed, as `glob` did: a
    // searchable but unreadable directory on the way still resolves.
    let literal = parts
        .iter()
        .take_while(|part| !part.contains(['*', '?', '[']))
        .count();
    let tail = &parts[literal..];
    // Per-component patterns, matched one path component at a time as `glob` did.
    let components = tail
        .iter()
        .map(|c| Pattern::new(c))
        .collect::<Result<Vec<_>, _>>()
        .map_err(invalid)?;
    // `glob` matched component by component, so `*` never crossed a `/`.
    let options = glob::MatchOptions {
        require_literal_separator: true,
        ..glob::MatchOptions::new()
    };
    // In `glob`, a trailing separator or a terminal `**` matches directories only, so
    // such a pattern can never yield a file. The legacy `base.join("")` ended in a
    // separator, so an empty pattern is one too (even with a file as the base).
    let dirs_only = pattern.is_empty()
        || pattern.ends_with('/')
        || parts.last().is_some_and(|last| last == "**");
    // Canonicalize each match and verify confinement before it can be
    // returned. Unreadable/unresolvable candidates are COUNTED, not silently
    // dropped (cycle 2): an I/O permission error must be distinguishable from
    // "no matches" in the output the model reads. That includes a walk error,
    // such as an unreadable directory the pattern would descend into, and an
    // in-root literal component that exists but cannot be resolved (EACCES, ELOOP).
    let mut skipped = 0usize;
    let mut cut = false;
    let mut matches: Vec<PathBuf> = Vec::new();
    // The literal prefix is resolved one component at a time by `resolve_confined`, so
    // nothing outside the roots is stat-ed: an outside link is refused like an outside
    // search base. Only the final component of a fully literal pattern may point outside,
    // and it counts one skip whatever is there (chela#992: counting only an existing
    // regular file let `skipped` probe outside paths).
    let resolved = 'resolve: {
        if dirs_only {
            break 'resolve None;
        }
        let mut current = base_dir.clone();
        for (index, part) in parts[..literal].iter().enumerate() {
            let last = tail.is_empty() && index + 1 == literal;
            // A `.` or empty component names a directory: `a.rs/.` is no match. Linux
            // `realpath` refuses it with ENOTDIR; macOS resolves it to the file, so
            // check explicitly (chela#1008).
            if (part.is_empty() || part == ".") && !current.is_dir() {
                break 'resolve None;
            }
            let next = current.join(part);
            let given = next.to_string_lossy();
            current = match resolve_confined(&next, &given, ctx, Tail::MustExist) {
                Ok((inside, _)) => inside,
                Err(error) if escaped(&error) && !last => return Err(error),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    break 'resolve None
                }
                Err(_) => {
                    skipped += 1;
                    break 'resolve None;
                }
            };
        }
        Some(current)
    };
    match resolved {
        None => {}
        Some(file) if tail.is_empty() => {
            if file.is_file() {
                matches.push(file);
            }
        }
        Some(walk_root) => {
            let mut walk = GlobWalk {
                parts: tail,
                patterns: &components,
                options,
                ctx,
                ancestors: Vec::new(),
                unreadable: HashSet::new(),
                outside: HashSet::new(),
                found: Vec::new(),
                skipped: 0,
                unnamed: HashSet::new(),
                budget,
                spent: false,
            };
            walk.fill(&walk_root, 0);
            skipped += walk.skipped;
            cut = walk.spent;
            matches = walk.found;
        }
    }
    // The cut's own count is not a candidate.
    let dropped = skipped - usize::from(cut);
    if dropped > 0 {
        crate::emit_tool_path_note(background, format!(
            "[glob_search] {dropped} candidate(s) skipped: unreadable, outside the workspace, or not UTF-8"
        ));
    }
    if cut {
        crate::emit_tool_path_note(
            background,
            "[glob_search] walk stopped at the visit budget; results are partial".into(),
        );
    }

    matches.sort_by_key(|matched| {
        fs::metadata(matched)
            .and_then(|metadata| metadata.modified())
            .ok()
            .map(Reverse)
    });

    let truncated = cut || matches.len() > 100;
    let filenames: Vec<String> = matches
        .into_iter()
        .take(100)
        .map(|matched| matched.to_string_lossy().into_owned())
        .collect();

    Ok(GlobSearchOutput {
        duration_ms: started.elapsed().as_millis(),
        num_files: filenames.len(),
        filenames,
        truncated,
        skipped,
    })
}

/// chela#934: the `glob` 0.3 walk (one pattern component at a time) with every
/// descent confined, yielding in `glob`'s order (its LIFO todo stack, replayed by
/// recursion): a listed directory's entries go in ascending name order; under `**`
/// each entry is first matched against the next component (anything that pushes runs
/// first) and, if a directory, its own entries follow before the next sibling. So with
/// equal mtimes the cap keeps the same 100 as `glob`. A literal component is looked
/// up, never listed. A name that is not UTF-8 never matches and is counted in
/// `skipped` (chela#997), but `**` still enters such a directory, as `glob` does. A
/// directory, symlinked or not, is resolved by [`resolve_confined`] before it is
/// entered: one outside the roots is counted once in `skipped` and nothing of it is read. A
/// (directory, component) pair already on the current descent ends a symlink cycle. Nothing else is deduplicated: a file reached by two
/// paths (two aliases, or two ways for `**` to match) is returned twice, as `glob`
/// did. Unlike `glob`, a `.*` never matches the
/// virtual `.` or `..`, which would escape the base (`..` is refused). The walk ends
/// after `budget` visits (directories entered, entries listed and candidates tested,
/// chela#997): the cut is counted once in `skipped`, sets `truncated`, and what was
/// found so far is returned.
struct GlobWalk<'a> {
    parts: &'a [String],
    patterns: &'a [Pattern],
    options: glob::MatchOptions,
    ctx: &'a ConfinementContext,
    ancestors: Vec<(PathBuf, usize)>,
    unreadable: HashSet<PathBuf>,
    /// Links that leave the roots already counted: one met as a candidate and as `**`
    /// contents counts once.
    outside: HashSet<PathBuf>,
    found: Vec<PathBuf>,
    skipped: usize,
    /// Non-UTF-8 names already counted: one tested against two components counts once.
    unnamed: HashSet<PathBuf>,
    budget: usize,
    spent: bool,
}

impl GlobWalk<'_> {
    /// Takes one visit from the budget. False once it is used up, which is counted
    /// in `skipped` the first time only.
    fn visit(&mut self) -> bool {
        if self.budget == 0 {
            self.skipped += usize::from(!std::mem::replace(&mut self.spent, true));
            return false;
        }
        self.budget -= 1;
        true
    }

    /// `path` (below a confined directory) resolved without touching anything outside
    /// the roots.
    fn resolve(&self, path: &Path) -> io::Result<PathBuf> {
        let resolved = resolve_confined(path, &path.to_string_lossy(), self.ctx, Tail::MustExist);
        resolved.map(|(inside, _)| inside)
    }

    /// `glob`'s `fill_todo`: matches `parts[index..]` below `path`, entering it only
    /// when it resolves to a directory inside the roots.
    fn fill(&mut self, path: &Path, index: usize) {
        let dir = match self.resolve(path) {
            Ok(dir) if dir.is_dir() => dir,
            Ok(_) => return,
            Err(error) if escaped(&error) => {
                self.skipped += usize::from(self.outside.insert(path.to_path_buf()));
                return;
            }
            Err(error) => return self.unresolved(path, &error),
        };
        if !self.visit() || self.ancestors.contains(&(dir.clone(), index)) {
            return;
        }
        self.ancestors.push((dir.clone(), index));
        let part = self.parts[index].as_str();
        let last = index + 1 == self.parts.len();
        if !part.contains(['*', '?', '[']) {
            let next = dir.join(part);
            if last {
                self.candidate(&next);
            } else {
                self.fill(&next, index + 1);
            }
        } else if let Ok(entries) = fs::read_dir(&dir) {
            let mut entries: Vec<fs::DirEntry> = entries
                .filter_map(|entry| entry.inspect_err(|_| self.skipped += 1).ok())
                .collect();
            entries.sort_by_key(fs::DirEntry::file_name);
            for entry in entries {
                if !self.visit() {
                    break;
                }
                let plain_file = entry.file_type().is_ok_and(|kind| kind.is_file());
                self.entry(&entry.path(), plain_file, index);
            }
        } else {
            // A directory listed for two components is counted once.
            self.skipped += usize::from(self.unreadable.insert(dir));
        }
        self.ancestors.pop();
    }

    /// `glob`'s pop of a listed entry at `index`.
    fn entry(&mut self, path: &Path, plain_file: bool, mut index: usize) {
        if self.spent {
            return;
        }
        let mut contents = None;
        if self.parts[index] == "**" {
            while self.parts.get(index + 1).is_some_and(|part| part == "**") {
                index += 1;
            }
            if !plain_file {
                contents = Some(index);
            }
            index += 1;
        }
        let name = path.file_name().and_then(|name| name.to_str());
        // chela#997: a name that cannot be tested is dropped, not a no-match.
        self.skipped += usize::from(name.is_none() && self.unnamed.insert(path.to_path_buf()));
        if name.is_some_and(|name| self.patterns[index].matches_with(name, self.options)) {
            if index + 1 == self.parts.len() {
                self.candidate(path);
            } else if !plain_file {
                self.fill(path, index + 1);
            }
        }
        if let Some(index) = contents {
            self.fill(path, index);
        }
    }

    /// Counts `path` (always in-root: its parent is a confined directory) when it exists
    /// but cannot be resolved, e.g. below a mode-000 directory. NotFound and
    /// NotADirectory are plain no-matches. A symlink whose in-root resolution fails
    /// (dangling, or into an unreadable in-root directory) is silent by design.
    fn unresolved(&mut self, path: &Path, error: &io::Error) {
        let silent = |kind| matches!(kind, io::ErrorKind::NotFound | io::ErrorKind::NotADirectory);
        let counted = !silent(error.kind())
            && match path.symlink_metadata() {
                Ok(meta) => !meta.is_symlink(),
                Err(inner) => !silent(inner.kind()),
            };
        self.skipped += usize::from(counted);
    }

    /// As `glob` + `is_file`, on the resolved in-root path. A link that leaves the
    /// roots is counted whatever its target is (a file, a directory, nothing), so
    /// `skipped` cannot probe outside paths (chela#992); an in-root one that cannot be
    /// read is counted too.
    fn candidate(&mut self, path: &Path) {
        if !self.visit() {
            return;
        }
        match self.resolve(path) {
            Ok(file) if file.is_file() => self.found.push(file),
            Ok(_) => {}
            Err(error) if escaped(&error) => {
                self.skipped += usize::from(self.outside.insert(path.to_path_buf()));
            }
            Err(error) => self.unresolved(path, &error),
        }
    }
}

fn collect_search_files(base_path: &Path) -> io::Result<Vec<PathBuf>> {
    if base_path.is_file() {
        return Ok(vec![base_path.to_path_buf()]);
    }

    let mut files = Vec::new();
    for entry in WalkDir::new(base_path) {
        let entry = entry.map_err(|error| io::Error::other(error.to_string()))?;
        if entry.file_type().is_file() {
            files.push(entry.path().to_path_buf());
        }
    }
    Ok(files)
}

fn matches_optional_filters(
    path: &Path,
    glob_filter: Option<&Pattern>,
    file_type: Option<&str>,
) -> bool {
    if let Some(glob_filter) = glob_filter {
        let path_string = path.to_string_lossy();
        if !glob_filter.matches(&path_string) && !glob_filter.matches_path(path) {
            return false;
        }
    }

    if let Some(file_type) = file_type {
        let extension = path.extension().and_then(|extension| extension.to_str());
        if extension != Some(file_type) {
            return false;
        }
    }

    true
}

fn apply_limit<T>(
    items: Vec<T>,
    limit: Option<usize>,
    offset: Option<usize>,
) -> (Vec<T>, Option<usize>, Option<usize>) {
    let offset_value = offset.unwrap_or(0);
    let mut items = items.into_iter().skip(offset_value).collect::<Vec<_>>();
    let explicit_limit = limit.unwrap_or(250);
    if explicit_limit == 0 {
        return (items, None, (offset_value > 0).then_some(offset_value));
    }

    let truncated = items.len() > explicit_limit;
    items.truncate(explicit_limit);
    (
        items,
        truncated.then_some(explicit_limit),
        (offset_value > 0).then_some(offset_value),
    )
}

/// Lines of unchanged context kept on each side of the change (the `diff -U3` default).
const PATCH_CONTEXT_LINES: usize = 3;

/// chela#766: one hunk covering only the changed lines plus
/// [`PATCH_CONTEXT_LINES`] of context on each side. It used to list every
/// original line as `-` and every updated line as `+`, so a one-line edit to a
/// 2,000-line file put the whole file into the tool result twice. Identical
/// input gives no hunk.
fn make_patch(original: &str, updated: &str) -> Vec<StructuredPatchHunk> {
    let old: Vec<&str> = original.lines().collect();
    let new: Vec<&str> = updated.lines().collect();
    let prefix = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
    if prefix == old.len() && prefix == new.len() {
        return Vec::new();
    }
    // The suffix may not overlap the prefix in either file.
    let suffix = old[prefix..]
        .iter()
        .rev()
        .zip(new[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let old_change_end = old.len() - suffix;
    let new_change_end = new.len() - suffix;
    let start = prefix.saturating_sub(PATCH_CONTEXT_LINES);
    let trailing = suffix.min(PATCH_CONTEXT_LINES);

    let mut lines = Vec::new();
    lines.extend(old[start..prefix].iter().map(|line| format!(" {line}")));
    lines.extend(
        old[prefix..old_change_end]
            .iter()
            .map(|line| format!("-{line}")),
    );
    lines.extend(
        new[prefix..new_change_end]
            .iter()
            .map(|line| format!("+{line}")),
    );
    lines.extend(
        old[old_change_end..old_change_end + trailing]
            .iter()
            .map(|line| format!(" {line}")),
    );

    vec![StructuredPatchHunk {
        old_start: start + 1,
        old_lines: old_change_end + trailing - start,
        new_start: start + 1,
        new_lines: new_change_end + trailing - start,
        lines,
    }]
}

/// The workspace root every file tool is confined to: the canonicalized cwd.
///
/// v0 has no policy engine, so confinement lives here at the primitive. M2 passes the
/// workspace via `--cwd`, which lands in this same value.
fn workspace_root() -> io::Result<PathBuf> {
    std::env::current_dir()?.canonicalize()
}

/// chela#301: confinement parameters for the file primitives.
///
/// Trusted paths WIDEN the root check — they never relax the TOCTOU discipline.
/// Every open/create still goes through `verify_handle_matches_path` and the
/// `openat` create path; only the set of acceptable roots grows. This exists
/// because cross-agent protocols (ping replies, task-state) must write to
/// `~/.task-state/`, which is outside any one agent's workspace but still
/// operator-sanctioned ground.
///
/// Constructed once per run (the binary builds it from `--trusted-path` /
/// the default and hands it to the executor); never ambient state, so tests
/// with different roots cannot see each other.
#[derive(Debug, Clone)]
pub struct ConfinementContext {
    /// Canonicalized workspace root (cwd at construction).
    pub root: PathBuf,
    /// Canonical operator-sanctioned write roots outside the workspace, never resolved
    /// again after construction. Empty means workspace-only — byte-identical behaviour to
    /// pre-#301.
    pub trusted_paths: Vec<PathBuf>,
    pub paid_budget_dir: Option<PathBuf>,
    /// chela#131 v3 (mailbox-root-single-source): the ping-reply mailbox root, the ONE value
    /// every reply-path consumer uses (`agent_send`, `await_reply`, `ping_reply`, the
    /// delegation callback). Fixed once at startup ([`mailbox_root_from`] +
    /// [`establish_mailbox_root`]): `<HOME>/.task-state/ping-reply` (the cross-tool `/ping`
    /// convention), `<scratch>/task-state/ping-reply` when hermetic, or the parent's value for
    /// a subagent. A separate field from the task-state root: the mailbox is a host protocol
    /// and ignores `CHELA_HOME`. `None`: every mailbox consumer refuses.
    pub mailbox_root: Option<PathBuf>,
    /// chela#131 A1 (M6): why `mailbox_root` is `None`, as startup recorded it (HOME unset or
    /// relative, a symlinked HOME ancestor, no hermetic scratch, off in the parent, ...).
    /// Every mailbox refusal names it; `None` here means no cause was recorded.
    pub mailbox_off: Option<String>,
}

impl ConfinementContext {
    /// Workspace-only confinement: the pre-#301 behaviour exactly.
    ///
    /// # Errors
    /// Propagates a `current_dir`/`canonicalize` failure rather than inventing
    /// a root — a confinement root that does not resolve cannot confine.
    pub fn workspace_only() -> io::Result<Self> {
        Ok(Self {
            root: workspace_root()?,
            trusted_paths: Vec::new(),
            paid_budget_dir: None,
            mailbox_root: None,
            mailbox_off: None,
        })
    }

    /// Workspace plus trusted roots, every root canonicalized ONCE here with
    /// the real error preserved — a trusted path that does not resolve is a
    /// configuration mistake, and silently dropping it would widen later
    /// writes' trust while narrowing this run's (R4 review finding).
    ///
    /// # Errors
    /// Names the path that failed to resolve, with the underlying error's
    /// kind intact.
    pub fn with_trusted(trusted_paths: Vec<PathBuf>) -> io::Result<Self> {
        let mut canonical_trusted = Vec::with_capacity(trusted_paths.len());
        for path in &trusted_paths {
            canonical_trusted.push(path.canonicalize().map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("trusted path {} cannot be resolved: {e}", path.display()),
                )
            })?);
        }
        Ok(Self {
            root: workspace_root()?,
            trusted_paths: canonical_trusted,
            paid_budget_dir: None,
            mailbox_root: None,
            mailbox_off: None,
        })
    }

    /// chela#114 (I2-roots): workspace plus roots a parent already verified canonical, stored
    /// verbatim with no second resolution, so a root swapped since that check is never
    /// trusted under its new target. Safety rests on the per-access walk
    /// ([`resolve_confined`]): a stored root that was later replaced by a symlink is followed
    /// there and its target judged against the stored strings, so access is refused rather
    /// than widened.
    ///
    /// # Errors
    /// `InvalidInput` for a relative root; a workspace root that does not resolve.
    pub fn from_verified(trusted_paths: Vec<PathBuf>) -> io::Result<Self> {
        if let Some(rel) = trusted_paths.iter().find(|p| !p.is_absolute()) {
            let msg = format!("verified trusted path {} is not absolute", rel.display());
            return Err(io::Error::new(io::ErrorKind::InvalidInput, msg));
        }
        Ok(Self {
            root: workspace_root()?,
            trusted_paths,
            paid_budget_dir: None,
            mailbox_root: None,
            mailbox_off: None,
        })
    }

    /// chela#131 v3: the stored ping-reply mailbox root (see the field). Never re-derived.
    pub fn mailbox_root(&self) -> Option<&Path> {
        self.mailbox_root.as_deref()
    }

    /// chela#131 A1 (M6): the stored mailbox root, or the cause this session has none.
    ///
    /// # Errors
    /// The recorded cause (or [`MAILBOX_NOT_RECORDED`]) when there is no mailbox root.
    pub fn mailbox(&self) -> Result<&Path, &str> {
        self.mailbox_root
            .as_deref()
            .ok_or_else(|| self.mailbox_off.as_deref().unwrap_or(MAILBOX_NOT_RECORDED))
    }

    /// chela#166 (155.T1): [`Self::mailbox`] as a shape-checked [`chela_kernel::MailboxRoot`].
    /// The stored fields stay public and plain, so the check happens here, at the point of
    /// use: a stored root that is not absolute or carries `.`/`..` reads as no mailbox.
    ///
    /// # Errors
    /// The recorded cause, or why the stored root is not a valid mailbox root.
    pub fn mailbox_checked(&self) -> Result<chela_kernel::MailboxRoot, String> {
        let root = self.mailbox().map_err(str::to_owned)?;
        chela_kernel::MailboxRoot::new(root)
    }
}

/// chela#131 A1 (M6): the cause named when a confinement carries neither a mailbox root nor
/// a recorded reason (built without the startup derivation, e.g. workspace-only).
pub const MAILBOX_NOT_RECORDED: &str = "no mailbox root was recorded for this confinement";

/// chela#131 A1 (M6): the cause named when a session has no confinement at all.
pub const NO_CONFINEMENT: &str = "this session has no file confinement";

/// chela#131 v3: the ping-reply mailbox root under the cross-tool convention, built
/// lexically (no filesystem access): `<home>/.task-state/ping-reply`, or, in hermetic mode,
/// `<hermetic task-state root>/ping-reply` (`<scratch>/task-state/ping-reply`). `home` is
/// the ONE read of `HOME`, done by the caller at startup. An unset, empty or relative
/// `HOME` gives an error naming why; the mailbox then stays off (`None`).
///
/// # Errors
/// The reason the mailbox root cannot be built.
pub fn mailbox_root_from(
    hermetic_task_state_root: Option<&Path>,
    home: Option<&std::ffi::OsStr>,
) -> Result<PathBuf, String> {
    if let Some(task_state) = hermetic_task_state_root {
        return Ok(task_state.join(crate::agents::PING_REPLY_DIR));
    }
    let home = match home {
        None => return Err("HOME is unset".to_string()),
        Some(home) if home.is_empty() => return Err("HOME is empty".to_string()),
        Some(home) => Path::new(home),
    };
    if !home.is_absolute() {
        return Err(format!("HOME is not absolute ({})", home.display()));
    }
    // chela#131 A1: a `..` is refused here, lexically, before anything is created.
    if home
        .components()
        .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(format!("HOME has a `..` component ({})", home.display()));
    }
    // Lexical: `.` and trailing separators drop out.
    let home: PathBuf = home.components().collect();
    Ok(home.join(".task-state").join(crate::agents::PING_REPLY_DIR))
}

/// chela#131 v3: make the mailbox root exist and prove its lexical form is its real one,
/// once, at startup. The root is stored as spelled (senders such as the `/ping` skill
/// send `$HOME/.task-state/ping-reply/...` as spelled) and never resolved again, so a
/// spelling with a symlinked or `..` component is refused here rather than judged
/// against a different string later.
///
/// # Errors
/// The creation error, or the mismatch, naming the root.
pub fn establish_mailbox_root(lexical: &Path) -> Result<PathBuf, String> {
    establish_mailbox(lexical).map(|root| root.as_path().to_path_buf())
}

/// [`establish_mailbox_root`], returning the checked [`chela_kernel::MailboxRoot`]
/// (chela#166 155.T1); the PathBuf form is a thin adapter over this.
///
/// # Errors
/// As [`establish_mailbox_root`], plus a root that fails the shape check.
pub fn establish_mailbox(lexical: &Path) -> Result<chela_kernel::MailboxRoot, String> {
    // chela#131 A1: the deepest existing ancestor must already be its own real path, so a
    // symlinked HOME ancestor turns the mailbox off BEFORE anything is created through it.
    let mut existing = lexical;
    while fs::symlink_metadata(existing).is_err() {
        match existing.parent() {
            Some(parent) => existing = parent,
            None => break,
        }
    }
    match existing.canonicalize() {
        Ok(real) if real == existing => {}
        Ok(_) => {
            return Err(format!(
                "{} is not its own real path: a symlinked component in HOME",
                existing.display()
            ))
        }
        Err(e) => return Err(format!("cannot resolve {}: {e}", existing.display())),
    }
    fs::create_dir_all(lexical).map_err(|e| format!("cannot create {}: {e}", lexical.display()))?;
    let real = lexical
        .canonicalize()
        .map_err(|e| format!("cannot resolve {}: {e}", lexical.display()))?;
    if real != lexical {
        return Err(format!(
            "{} is not its own real path: a symlinked or `..` component in HOME",
            lexical.display()
        ));
    }
    match fs::symlink_metadata(lexical) {
        Ok(meta) if meta.is_dir() => chela_kernel::MailboxRoot::new(&real),
        _ => Err(format!("{} is not a real directory", lexical.display())),
    }
}

/// chela#131 A3: the ONE derivation of the default task-state root a session stores at
/// startup (main.rs) — the chela home's parent (`CHELA_HOME`, else `$HOME/.chela`) plus
/// `.task-state`, or `<scratch>/task-state` in hermetic mode. When the chela home does not
/// resolve to an absolute path, the fallback parent (`$HOME` if absolute, else `/`) is used
/// AS the parent (chela#157: no `.parent()` over it, and never a relative root inside the
/// cwd) and the warning text comes back for the caller to print. Reply paths never call
/// this: they take the stored mailbox root (chela#131 v3, [`ConfinementContext::mailbox_root`]).
pub fn default_task_state_root(hermetic: Option<&Path>) -> (PathBuf, Option<String>) {
    let resolved = chela_kernel::default_home().map_err(|error| error.to_string());
    let (parent, warning) = match resolved {
        Ok(home) if home.is_absolute() => (
            home.parent()
                .map_or_else(|| home.clone(), Path::to_path_buf),
            None,
        ),
        Ok(_) => fallback_parent(&"CHELA_HOME is not an absolute path"),
        Err(error) => fallback_parent(&error),
    };
    let root = parent.join(".task-state");
    let root = hermetic.map_or(root, |scratch| scratch.join("task-state"));
    (root, warning)
}

fn fallback_parent(error: &dyn std::fmt::Display) -> (PathBuf, Option<String>) {
    let (parent, warning) = task_state_fallback(error, std::env::var_os("HOME").as_deref());
    (parent, Some(warning))
}

/// chela#307 (Low): the fallback parent (`$HOME`, else `/`) and the warning for it. The line
/// names `$HOME` or `/`, never HOME's own spelling. chela#157: a HOME that is not absolute
/// (empty, relative) is not used: the parent is then `/`, fail closed.
fn task_state_fallback(
    error: &dyn std::fmt::Display,
    home: Option<&std::ffi::OsStr>,
) -> (PathBuf, String) {
    let home = home.map(Path::new).filter(|home| home.is_absolute());
    let shown = if home.is_some() { "$HOME" } else { "/" };
    let warning = format!(
        "[trusted_path] WARNING: cannot resolve the chela home ({error}); \
         using {shown} as the parent of the default task-state root"
    );
    (
        home.map_or_else(|| PathBuf::from("/"), Path::to_path_buf),
        warning,
    )
}

/// Resolve `path` and refuse anything that escapes the workspace.
///
/// Upstream only canonicalized, with no confinement, because Claude Code gates file
/// access through a permission engine. chela's v0 permission stub allows everything, so a
/// model could call `read_file` with an absolute path and read anything the process could
/// — including its own credential store (PR #20 review R2-H2, reproduced). Confinement
/// therefore has to sit at the primitive until the v1 policy engine takes over.
///
/// chela#992: the path is resolved by [`resolve_confined`], one component at a time,
/// and refused BEFORE anything outside the roots is touched. Canonicalizing the whole
/// path first answered `NotFound` or `PermissionDenied` by what exists outside.
fn normalize_path(path: &str, ctx: &ConfinementContext) -> io::Result<PathBuf> {
    resolve_confined(Path::new(path), path, ctx, Tail::MustExist).map(|(resolved, _)| resolved)
}

/// What [`resolve_confined`] does with a missing in-root component.
#[derive(Clone, Copy, PartialEq)]
enum Tail {
    /// Its `NotFound` is the answer.
    MustExist,
    /// Stop there and hand back the components still to create (`write_file`).
    MayBeMissing,
}

/// The one refusal for an explicit path that leaves the roots (chela#992): built from
/// the path as given and the root, so it cannot say what exists outside.
fn escapes(given: &str, ctx: &ConfinementContext) -> io::Error {
    let root = ctx.root.display();
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        Escape(format!(
            "path escapes the workspace: {given} is outside {root} and not under any trusted path"
        )),
    )
}

/// The payload of [`escapes`]: a marker type, so [`escaped`] cannot take any other
/// `PermissionDenied` for an escape (chela#1046).
#[derive(Debug)]
struct Escape(String);

impl std::fmt::Display for Escape {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Escape {}

/// Whether an error from [`resolve_confined`] is [`escapes`]: it carries the [`Escape`]
/// marker. An in-root EACCES, raw or wrapped in a message, never does.
fn escaped(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<Escape>())
}

/// chela#131 v3: a confinement context over ONE fixed reply root,
/// `<mailbox_root>/<agent id>` (this agent's own scope). The root is built lexically from
/// the stored mailbox root and is never resolved again; the mailbox root and `<agent id>`
/// are checked with `lstat` to be real directories, so a symlinked one is refused.
pub(crate) fn single_root_context(
    mailbox_root: &Path,
    agent_id: &str,
) -> io::Result<ConfinementContext> {
    crate::agents::validate_agent_id(agent_id)
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    reply_root_context(
        mailbox_root,
        &crate::agents::reply_scope(mailbox_root, agent_id),
    )
}

/// A single-root context at `root` (the mailbox root or a scope below it); every dir from
/// the mailbox root down to `root` must be a real directory or missing, never a symlink.
fn reply_root_context(mailbox_root: &Path, root: &Path) -> io::Result<ConfinementContext> {
    if !mailbox_root.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the stored ping-reply mailbox root is not absolute",
        ));
    }
    let mut dirs = vec![mailbox_root.to_path_buf()];
    if let Ok(below) = root.strip_prefix(mailbox_root) {
        let mut at = mailbox_root.to_path_buf();
        for part in below.components() {
            at.push(part);
            dirs.push(at.clone());
        }
    }
    for dir in &dirs {
        let shown = match dir.strip_prefix(mailbox_root) {
            Ok(rel) if !rel.as_os_str().is_empty() => {
                Path::new(crate::agents::PING_REPLY_DIR).join(rel)
            }
            _ => PathBuf::from(crate::agents::PING_REPLY_DIR),
        };
        match fs::symlink_metadata(dir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{} is a symlink — refused: the reply root is fixed in the ping-reply \
                         mailbox",
                        shown.display()
                    ),
                ))
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!("{} is not a directory", shown.display()),
                ))
            }
            // Missing: the access below answers "does not exist"; a missing part is no link.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("{}: {error}", shown.display()),
                ))
            }
        }
    }
    Ok(ConfinementContext {
        root: root.to_path_buf(),
        trusted_paths: Vec::new(),
        paid_budget_dir: None,
        mailbox_root: Some(mailbox_root.to_path_buf()),
        mailbox_off: None,
    })
}

/// chela#131 fix: a path as the model sees it — relative to the reply root when it is under
/// it, else the spelling as given. Error strings never carry the absolute root. chela#166
/// (155.161.2): a reply path's components come from a peer, so it is shown escaped.
pub(crate) fn shown_path(ctx: &ConfinementContext, path: &Path) -> String {
    match path.strip_prefix(&ctx.root) {
        Ok(rel) if rel.as_os_str().is_empty() => ".".to_string(),
        Ok(rel) => chela_kernel::shown_untrusted(&rel.to_string_lossy()),
        Err(_) => chela_kernel::shown_untrusted(&path.to_string_lossy()),
    }
}

/// The payload of [`outside_single_root`]: a marker type (like [`Escape`]), so a caller
/// tells an outside-the-root refusal without matching the message text (chela#131 A2).
#[derive(Debug)]
struct OutsideReplyRoot(String);

impl std::fmt::Display for OutsideReplyRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OutsideReplyRoot {}

/// Whether `error` is an [`outside_single_root`] refusal.
pub(crate) fn outside_reply_root(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<OutsideReplyRoot>())
}

/// chela#131 fix: rewrite an [`Escape`] refusal to the reply-root wording; other errors pass.
fn outside_single_root(given: &str, ctx: &ConfinementContext, error: io::Error) -> io::Error {
    if !escaped(&error) {
        return error;
    }
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        OutsideReplyRoot(format!(
            "{} is outside the allowed reply root — await_reply reads and writes only inside \
             the reply_dir agent_send returned",
            shown_path(ctx, Path::new(given))
        )),
    )
}

/// chela#131 fix: a non-regular file at `relative` (FIFO, directory, ...): refused at once,
/// never waited on.
fn not_regular(relative: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{relative} is not a regular file — refused"),
    )
}

/// chela#131 fix: resolve `given` inside the single root with [`resolve_confined`].
pub(crate) fn resolve_in_single_root(given: &str, ctx: &ConfinementContext) -> io::Result<PathBuf> {
    resolve_confined(Path::new(given), given, ctx, Tail::MustExist)
        .map(|(resolved, _)| resolved)
        .map_err(|error| outside_single_root(given, ctx, error))
}

/// chela#131 A3 (M1): split `path` into its resolved, existing parent dir inside the single
/// root and its leaf name. Only the PARENT is resolved: the leaf is never followed, it is
/// looked at through the parent's handle (`fstatat(AT_SYMLINK_NOFOLLOW)` / `openat
/// O_NOFOLLOW`). Returns `(dir, leaf, leaf relative to the root)`.
fn split_in_single_root(
    path: &str,
    ctx: &ConfinementContext,
) -> io::Result<(PathBuf, OsString, String)> {
    let spelled = Path::new(path);
    let (Some(parent), Some(leaf)) = (spelled.parent(), spelled.file_name()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} has no file name", shown_path(ctx, spelled)),
        ));
    };
    let parent = if parent.as_os_str().is_empty() {
        ctx.root.as_path()
    } else {
        parent
    };
    let dir = resolve_confined(parent, &parent.to_string_lossy(), ctx, Tail::MustExist)
        .map(|(resolved, _)| resolved)
        .map_err(|error| outside_single_root(path, ctx, error))?;
    let relative = shown_path(ctx, &dir.join(leaf));
    Ok((dir, leaf.to_os_string(), relative))
}

/// chela#131 A3: a leaf that is a symlink is refused, whatever it points at (inside the
/// root, outside it, or nowhere); reply files are never followed.
fn symlink_refused(relative: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{relative} is a symlink — refused: reply files are never followed"),
    )
}

/// chela#131 A3: open the resolved parent dir `O_DIRECTORY|O_NONBLOCK|O_NOFOLLOW` (a FIFO or
/// a symlink swapped in fails at once, never blocks) and check the handle is the confined dir.
#[cfg(unix)]
fn open_parent_dir(dir: &Path, relative: &str, ctx: &ConfinementContext) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let parent = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(dir)
        .map_err(|error| {
            io::Error::new(error.kind(), format!("open the dir of {relative}: {error}"))
        })?;
    // The shared verifier's refusal names the absolute path; the reply tools show only the
    // relative one (chela#131 A1).
    verify_handle_matches_path(&parent, dir, ctx).map_err(|error| {
        let kind = error.kind();
        let why = if kind == io::ErrorKind::PermissionDenied {
            "it is no longer the confined dir — refused".to_string()
        } else {
            error.to_string()
        };
        io::Error::new(kind, format!("open the dir of {relative}: {why}"))
    })?;
    Ok(parent)
}

#[cfg(unix)]
fn leaf_cstring(leaf: &std::ffi::OsStr) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt as _;
    std::ffi::CString::new(leaf.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "filename contains a NUL byte"))
}

/// chela#131 A3: `fstatat(parent, leaf, AT_SYMLINK_NOFOLLOW)`. `Ok(false)`: missing;
/// `Ok(true)`: a regular file; a symlink or any other type is refused, naming it.
#[cfg(unix)]
fn leaf_is_regular(parent: &File, leaf: &std::ffi::CStr, relative: &str) -> io::Result<bool> {
    use std::os::unix::io::AsRawFd as _;
    // SAFETY: an all-zero `stat` is a valid value for fstatat to overwrite.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a live directory fd, a NUL-terminated name and a valid out-pointer.
    let rc = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(false);
        }
        return Err(io::Error::new(
            error.kind(),
            format!("stat {relative}: {error}"),
        ));
    }
    match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => Ok(true),
        libc::S_IFLNK => Err(symlink_refused(relative)),
        _ => Err(not_regular(relative)),
    }
}

#[cfg(unix)]
fn open_single_root_leaf(
    parent: &File,
    leaf: &std::ffi::CStr,
    flags: libc::c_int,
) -> io::Result<File> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    // SAFETY: the verified parent fd is live and the leaf is NUL terminated.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat returned a fresh owned fd.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// chela#131 fix: open a regular file under the single root without ever blocking.
/// A3 (M1): the parent dir is resolved and opened (`open_parent_dir`), the leaf is checked
/// with `fstatat(AT_SYMLINK_NOFOLLOW)` and opened `openat(O_NONBLOCK|O_NOFOLLOW)` through
/// that handle, and the open handle's `fstat` must show a regular file. `Ok(None)` is "not
/// there yet"; a symlink or non-regular leaf is an error naming it.
fn open_file_in_single_root(
    path: &str,
    ctx: &ConfinementContext,
) -> io::Result<Option<(File, String)>> {
    let (dir, leaf, relative) = match split_in_single_root(path, ctx) {
        Ok(parts) => parts,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    #[cfg(unix)]
    let file = {
        let parent = match open_parent_dir(&dir, &relative, ctx) {
            Ok(parent) => parent,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let c_leaf = leaf_cstring(&leaf)?;
        if !leaf_is_regular(&parent, &c_leaf, &relative)? {
            return Ok(None);
        }
        match open_single_root_leaf(&parent, &c_leaf, libc::O_RDONLY) {
            Ok(file) => file,
            Err(error) => {
                return match error.raw_os_error() {
                    Some(libc::ENOENT) => Ok(None),
                    Some(libc::ELOOP) => Err(symlink_refused(&relative)),
                    _ => Err(io::Error::new(
                        error.kind(),
                        format!("open {relative}: {error}"),
                    )),
                }
            }
        }
    };
    #[cfg(not(unix))]
    let file = {
        let target = dir.join(&leaf);
        match fs::symlink_metadata(&target) {
            Ok(meta) if meta.is_file() => {}
            Ok(meta) if meta.file_type().is_symlink() => return Err(symlink_refused(&relative)),
            Ok(_) => return Err(not_regular(&relative)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("stat {relative}: {error}"),
                ))
            }
        }
        File::open(&target)
            .map_err(|error| io::Error::new(error.kind(), format!("open {relative}: {error}")))?
    };
    let meta = file
        .metadata()
        .map_err(|error| io::Error::new(error.kind(), format!("stat {relative}: {error}")))?;
    if !meta.is_file() {
        return Err(not_regular(&relative));
    }
    Ok(Some((file, relative)))
}

/// chela#131 fix: is `path` a regular file under the single root? No read; `false` when
/// missing, an error naming it when it exists and is a symlink or not a regular file.
pub(crate) fn is_file_in_single_root(path: &str, ctx: &ConfinementContext) -> io::Result<bool> {
    Ok(open_file_in_single_root(path, ctx)?.is_some())
}

/// chela#131 fix: read a regular file under the single root through one verified handle.
/// `None` when it is not there yet; a symlink or non-regular leaf is an error naming it.
pub(crate) fn read_file_in_single_root(
    path: &str,
    ctx: &ConfinementContext,
) -> io::Result<Option<String>> {
    let Some((mut file, relative)) = open_file_in_single_root(path, ctx)? else {
        return Ok(None);
    };
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|error| io::Error::new(error.kind(), format!("read {relative}: {error}")))?;
    Ok(Some(text))
}

/// chela#131 A3 (M4): one `[await_reply] warning` line, once per process, when a temp file
/// could not be removed after a failed marker write (the error kind only, never a path).
#[cfg(unix)]
fn warn_temp_left(error: &io::Error) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Ordering::Relaxed) {
        chela_transport::feprintln!(
            "[await_reply] warning: could not remove a temp marker file ({:?})",
            error.kind()
        );
    }
}

/// chela#131 (A2, A3): write a regular file under a single root with no truncate window and
/// without following the leaf. Only the PARENT is resolved; it is opened
/// `O_DIRECTORY|O_NONBLOCK|O_NOFOLLOW` and verified, and the existing leaf is checked with
/// `fstatat(AT_SYMLINK_NOFOLLOW)` through that handle: a symlink (wherever it points,
/// inside the root included), a directory, a FIFO or any other non-regular leaf is refused,
/// naming it, and never followed. The bytes go to a fresh unique temp file in the parent
/// (`openat O_CREAT|O_EXCL|O_NOFOLLOW`), which is closed (a failed close is a failed write)
/// and then `renameat` into place, so a failure never leaves a zero-byte or half-written
/// file. A failed cleanup `unlinkat` is one warning per process. No fsync: the marker only
/// makes re-calls idempotent, it is not durable state.
pub(crate) fn write_in_single_root(
    path: &str,
    bytes: &[u8],
    ctx: &ConfinementContext,
) -> io::Result<()> {
    let (dir, leaf, relative) = split_in_single_root(path, ctx).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "{}: directory does not exist",
                    shown_path(ctx, Path::new(path))
                ),
            )
        } else {
            error
        }
    })?;
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut temp = leaf.clone();
    temp.push(format!(".tmp-{}-{nanos}-{seq}", std::process::id()));

    #[cfg(unix)]
    {
        use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd};
        let fail =
            |error: io::Error| io::Error::new(error.kind(), format!("write {relative}: {error}"));
        let parent = open_parent_dir(&dir, &relative, ctx)?;
        let c_leaf = leaf_cstring(&leaf)?;
        let c_temp = leaf_cstring(&temp)?;
        leaf_is_regular(&parent, &c_leaf, &relative)?;
        // SAFETY: a live verified parent fd, a fresh unique name, O_CREAT|O_EXCL|O_NOFOLLOW.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                c_temp.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(fail(io::Error::last_os_error()));
        }
        // SAFETY: fd is a fresh owned descriptor from a successful openat.
        let mut file = unsafe { File::from_raw_fd(fd) };
        let written = file.write_all(bytes);
        let raw = file.into_raw_fd();
        // SAFETY: `raw` is the descriptor just released from `file`; closed exactly once.
        let closed = if unsafe { libc::close(raw) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        };
        let renamed = written.and(closed).and_then(|()| {
            // SAFETY: both names are NUL-terminated and both are in the one verified parent fd.
            let rc = unsafe {
                libc::renameat(
                    parent.as_raw_fd(),
                    c_temp.as_ptr(),
                    parent.as_raw_fd(),
                    c_leaf.as_ptr(),
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
        if renamed.is_err() {
            // SAFETY: unlink the temp file we just made in the verified parent.
            if unsafe { libc::unlinkat(parent.as_raw_fd(), c_temp.as_ptr(), 0) } != 0 {
                warn_temp_left(&io::Error::last_os_error());
            }
        }
        renamed.map_err(fail)
    }
    #[cfg(not(unix))]
    {
        let target = dir.join(&leaf);
        match fs::symlink_metadata(&target) {
            Ok(meta) if meta.is_file() => {}
            Ok(meta) if meta.file_type().is_symlink() => return Err(symlink_refused(&relative)),
            Ok(_) => return Err(not_regular(&relative)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("stat {relative}: {error}"),
                ))
            }
        }
        let temp_path = dir.join(&temp);
        fs::write(&temp_path, bytes)
            .map_err(|error| io::Error::new(error.kind(), format!("write {relative}: {error}")))?;
        fs::rename(&temp_path, &target)
            .map_err(|error| io::Error::new(error.kind(), format!("write {relative}: {error}")))
    }
}

/// chela#992: resolve `target` (relative to the root) by hand, one component at a time,
/// deciding confinement LEXICALLY before the filesystem is asked about a position.
///
/// A position inside a root, or a proper ancestor of one, is `lstat`-ed: its errors are
/// in-root facts and are returned as they are, and a symlink there is read and its
/// target spliced in front of what is left (at most 40 hops). Any other position IS
/// touched, once: one `lstat`, and a `readlink` when it is a symlink, which is followed
/// (`/tmp -> private/tmp`, an alias of the root), so each outside link on the way costs
/// one `lstat` and one `readlink`. A directory, a file, nothing or an error there, or
/// the hop limit, all give [`escapes`] (unless the position is a root's ancestor under
/// another spelling, [`root_alias`]), and nothing below it is touched. So the answer
/// never depends on what exists outside.
///
/// Returns the resolved path, real-cased by a final in-root `canonicalize`, and with
/// [`Tail::MayBeMissing`] the trailing components that do not exist yet (`..` among
/// them is taken lexically, so nothing is created to be walked back out of).
fn resolve_confined(
    target: &Path,
    given: &str,
    ctx: &ConfinementContext,
    tail: Tail,
) -> io::Result<(PathBuf, Vec<OsString>)> {
    use std::path::Component;
    // chela#41: the one choke point every file-tool resolution goes through
    // (normalize_path, resolve_in_single_root, split_in_single_root, create_dirs_confined,
    // the glob walk and the confined-dir resolver). Fail closed if the pinned session
    // root moved; allowed when none is pinned.
    crate::user_read::session_root_check()?;
    let pieces = |path: &Path| -> Vec<OsString> {
        let parts = path.components().rev();
        parts.map(|part| part.as_os_str().to_owned()).collect()
    };
    let roots = || std::iter::once(&ctx.root).chain(&ctx.trusted_paths);
    let inside = |at: &Path| roots().any(|root| at.starts_with(root));
    // A trailing separator or `.` names a directory, as it does for the kernel.
    let spelled = target.to_string_lossy();
    let wants_dir = spelled.ends_with(std::path::is_separator) || spelled.ends_with("/.");
    let mut stack = match target.is_absolute() {
        true => PathBuf::new(),
        false => ctx.root.clone(),
    };
    let (mut pending, mut missing, mut hops) = (pieces(target), Vec::new(), 0usize);
    while let Some(piece) = pending.pop() {
        match Path::new(&piece).components().next() {
            None | Some(Component::CurDir) => continue,
            Some(Component::ParentDir) => {
                if missing.pop().is_none() {
                    stack.pop();
                }
                continue;
            }
            Some(Component::Normal(_)) if missing.is_empty() => stack.push(&piece),
            Some(Component::Normal(_)) => {
                missing.push(piece);
                continue;
            }
            // A root or a prefix: an absolute path or link target starts over.
            Some(_) => {
                stack.push(&piece);
                continue;
            }
        }
        let known = inside(&stack) || roots().any(|root| root.starts_with(&stack));
        let meta = match fs::symlink_metadata(&stack) {
            Ok(meta) => meta,
            Err(_) if !known => return Err(escapes(given, ctx)),
            Err(error)
                if tail == Tail::MayBeMissing
                    && error.kind() == io::ErrorKind::NotFound
                    && inside(&stack) =>
            {
                stack.pop();
                missing.push(piece);
                continue;
            }
            Err(error) => return Err(error),
        };
        if meta.is_symlink() {
            hops += 1;
            let link = fs::read_link(&stack);
            stack.pop();
            match link {
                Ok(link) if hops <= 40 => pending.extend(pieces(&link)),
                // Past the limit too: only an in-root chain may say so.
                _ if !known => return Err(escapes(given, ctx)),
                Ok(_) => return Err(io::Error::other("too many levels of symbolic links")),
                Err(error) => return Err(error),
            }
        } else if !known {
            #[cfg(unix)]
            if let Some(alias) = root_alias(&stack, &meta, ctx) {
                stack = alias;
                continue;
            }
            return Err(escapes(given, ctx));
        } else if !meta.is_dir() && (wants_dir || !pending.is_empty()) {
            return Err(io::ErrorKind::NotADirectory.into());
        }
    }
    if !inside(&stack) {
        return Err(escapes(given, ctx));
    }
    // In-root and free of links, so this touches nothing outside: it only restores the
    // real case of a name on a case-insensitive filesystem (`.GIT` is `.git`).
    let resolved = confine(&stack.canonicalize()?, ctx).map_err(|_| escapes(given, ctx))?;
    Ok((resolved, missing))
}

/// Another spelling of a root's ancestor (or of the root): `/PRIVATE/tmp` on a
/// case-insensitive filesystem. `at` is a position outside the roots by its spelling,
/// already `lstat`-ed as `meta`; it is that ancestor when the root's ancestor at the
/// same depth is the same object by device and inode. Only root ancestors are
/// `lstat`-ed here. Unix only: without a real identity every outside directory would
/// pass for an alias, so other platforms keep refusing.
#[cfg(unix)]
fn root_alias(at: &Path, meta: &fs::Metadata, ctx: &ConfinementContext) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let depth = at.components().count();
    let identity = |meta: &fs::Metadata| (meta.dev(), meta.ino());
    std::iter::once(&ctx.root)
        .chain(&ctx.trusted_paths)
        .filter_map(|root| root.ancestors().find(|up| up.components().count() == depth))
        .find(|up| fs::symlink_metadata(up).is_ok_and(|real| identity(&real) == identity(meta)))
        .map(Path::to_path_buf)
}

/// Open a file for reading, proving the handle refers to the object we confined.
///
/// # Why a plain `normalize_path` + `read_to_string` is not enough
///
/// That sequence checks a *path* and then uses a *path*: two resolutions, two different
/// objects. A model can exploit the gap — `bash` accepts `run_in_background: true`, so a
/// detached child can swap a workspace file for a symlink to anything on disk between the
/// check and the open. Demonstrated, not theorised: a swapper thread plus a `read_file`
/// loop leaked an out-of-workspace credential file within ~10 successful reads
/// (PR #20 review R3 vector 1).
///
/// The fix is to make the check apply to the handle. Open first, then confirm the open
/// file *is* the confined path by comparing device + inode. Once the descriptor exists,
/// what it points at cannot change, so a later swap cannot affect this read.
fn open_confined(path: &str, ctx: &ConfinementContext) -> io::Result<(File, PathBuf)> {
    let checked = normalize_path(path, ctx)?;
    let file = File::open(&checked)?;
    verify_handle_matches_path(&file, &checked, ctx)?;
    // chela#41: the root must still be the pinned one after the open, too.
    crate::user_read::session_root_check()?;
    Ok((file, checked))
}

/// chela#114 A1: the whole content of a confined file, read from the verified handle (never
/// by path again), with the checked path.
pub(crate) fn read_confined_bytes(
    path: &str,
    ctx: &ConfinementContext,
) -> io::Result<(Vec<u8>, PathBuf)> {
    let (mut file, checked) = open_confined(path, ctx)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok((bytes, checked))
}

const PAID_BUDGET_FILES: [&str; 5] = [
    "config.toml",
    "budget.db",
    "budget.db-wal",
    "budget.db-shm",
    "budget.db-journal",
];

fn paid_budget_write_denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "host paid-budget policy and ledger are read-only to tools",
    )
}

#[cfg(unix)]
fn refuse_paid_budget_inode(handle: &fs::Metadata, ctx: &ConfinementContext) -> io::Result<()> {
    if let Some(dir) = &ctx.paid_budget_dir {
        for name in PAID_BUDGET_FILES {
            match fs::metadata(dir.join(name)) {
                Ok(meta) if same_object(handle, &meta).is_ok() => {
                    return Err(paid_budget_write_denied())
                }
                Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
                _ => (),
            }
        }
    }
    Ok(())
}

fn refuse_paid_budget_write(path: &Path, ctx: &ConfinementContext) -> io::Result<()> {
    if let Some(dir) = &ctx.paid_budget_dir {
        let dir = match dir.canonicalize() {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // The pinned HOME exists even when its .chela directory does not.
                match (dir.parent(), dir.file_name()) {
                    (Some(home), Some(tail)) => home.canonicalize()?.join(tail),
                    _ => return Err(error),
                }
            }
            Err(error) => return Err(error),
        };
        for name in PAID_BUDGET_FILES {
            let protected = dir.join(name);
            let same_leaf = path.parent() == Some(dir.as_path())
                && path
                    .file_name()
                    .is_some_and(|leaf| leaf.eq_ignore_ascii_case(name));
            if same_leaf || protected.canonicalize().is_ok_and(|target| target == path) {
                return Err(paid_budget_write_denied());
            }
        }
    }
    Ok(())
}

/// Same guarantee as [`open_confined`], for a read-write handle.
fn open_confined_for_write(path: &str, ctx: &ConfinementContext) -> io::Result<(File, PathBuf)> {
    let checked = normalize_path(path, ctx)?;
    refuse_paid_budget_write(&checked, ctx)?;
    refuse_git_internals(&checked)?;
    refuse_vendored_copy(&checked)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&checked)?;
    verify_handle_matches_path(&file, &checked, ctx)?;
    #[cfg(unix)]
    refuse_paid_budget_inode(&file.metadata()?, ctx)?;
    // chela#41: the root must still be the pinned one after the open, too.
    crate::user_read::session_root_check()?;
    Ok((file, checked))
}

/// Create a new file with TOCTOU-safe `openat` discipline (chela#290, plan R3).
///
/// The parent directory is opened and its handle verified (same device+inode
/// pattern as [`open_confined_for_write`]). The leaf is then created RELATIVE
/// to the parent FD via `openat(parent_fd, leaf, O_CREAT|O_EXCL|O_NOFOLLOW)` —
/// no path-based open occurs after the parent verification, so a symlink swap
/// between verify and create cannot redirect the write outside the workspace.
///
/// The create/update decision is atomic via `O_EXCL`, NOT `!target.exists()` —
/// that would be a TOCTOU on the existence check itself. `openat` success means
/// the file did not exist a moment ago and was created inside the verified
/// parent; `EEXIST` falls through to the existing [`open_confined_for_write`]
/// discipline for files that already exist.
///
/// Returns the open read-write handle, the canonical absolute path, and whether
/// the file was newly created (`true`) or already existed (`false`).
/// chela#301: [`create_file_confined`] with an explicit confinement context —
/// same `openat` discipline, root set widened to the trusted roots. The parent
/// verification `confine` call accepts a parent under a trusted root, and the
/// `openat` create is anchored to that VERIFIED parent handle exactly as the
/// workspace case is.
#[cfg(unix)]
fn create_file_confined_with_ctx<'a>(
    path: &str,
    ctx: &ConfinementContext,
    recording: &'a crate::turn_files::Recording<'_>,
) -> io::Result<(File, PathBuf, bool, crate::turn_files::PathLock<'a>)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    // chela#41: first, ahead of the cwd-relative vendor-manifest read below.
    crate::user_read::session_root_check()?;
    let ctx = &ConfinementContext {
        root: ctx.root.clone(),
        trusted_paths: ctx.trusted_paths.clone(),
        paid_budget_dir: ctx.paid_budget_dir.clone(),
        mailbox_root: ctx.mailbox_root.clone(),
        mailbox_off: ctx.mailbox_off.clone(),
    };
    let candidate = if Path::new(path).is_absolute() {
        PathBuf::from(path)
    } else {
        ctx.root.join(path)
    };
    let leaf = candidate
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no filename"))?;

    let parent = candidate
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    // chela#418: refuse git internals on the path AS SPELLED before any directory is created
    // for it (else `other/.gitattributes` leaves an empty `other/`); resolved again below.
    refuse_git_internals(&candidate)?;
    refuse_vendored_copy(&candidate)?;
    // Cycle 2: component-wise confined creation — `create_dir_all` on the raw
    // path could walk `..` segments outside the root (see create_dirs_confined).
    let (parent_canonical, mut created) = create_dirs_confined(parent, path, ctx)?;

    // Open the parent dir and verify its handle — the handle is HELD, not
    // dropped, until `openat` below returns, so the create happens relative to
    // a directory that has already proven to be the confined one.
    let parent_dir = File::open(&parent_canonical)?;
    verify_handle_matches_path(&parent_dir, &parent_canonical, ctx)?;

    let leaf_cstr = CString::new(leaf.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "filename contains a NUL byte"))?;
    let target = parent_canonical.join(leaf);
    refuse_paid_budget_write(&target, ctx)?;
    refuse_git_internals(&target)?; // canonical parent: a symlink into `.git/` is caught here
    refuse_vendored_copy(&target)?;

    // Reserve the canonical target before O_EXCL so another writer cannot record
    // an empty newly created file as the first state of the turn.
    let path_lock = recording.lock_path(&target);
    // SAFETY: `openat(2)` with O_CREAT|O_EXCL|O_NOFOLLOW relative to the
    // verified parent FD. O_NOFOLLOW refuses a leaf that is a symlink, closing
    // the create-side of the swap race; O_EXCL makes creation atomic.
    let fd = unsafe {
        libc::openat(
            parent_dir.as_raw_fd(),
            leaf_cstr.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_RDWR | libc::O_NOFOLLOW,
            0o644,
        )
    };
    // Round 3: capture the errno BEFORE any other call — `drop` may make
    // library/system calls of its own and `last_os_error()` reads whatever the
    // LAST syscall set, not the openat. With the capture here the error is
    // guaranteed to belong to the failed create.
    let create_error = if fd < 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    // The parent handle's job (anchor the openat) is done; dropping it now is
    // safe because the created file's own FD is already resolved.
    drop(parent_dir);

    if fd >= 0 {
        // SAFETY: fd is a fresh, owned descriptor from a successful openat.
        let file = unsafe { File::from_raw_fd(fd) };
        // Verify the created object is what the canonical path now names.
        verify_handle_matches_path(&file, &target, ctx)?;
        created.disarm();
        Ok((file, target, true, path_lock))
    } else {
        let error = create_error.expect("fd < 0 implies create_error was captured");
        if error.kind() == io::ErrorKind::AlreadyExists {
            // Existing file: the standard write-open discipline applies.
            let (file, checked) = open_confined_for_write(&target.to_string_lossy(), ctx)?;
            created.disarm();
            let path_lock = if checked == target {
                path_lock
            } else {
                drop(path_lock);
                recording.lock_path(&checked)
            };
            Ok((file, checked, false, path_lock))
        } else {
            Err(error)
        }
    }
}

/// Non-unix fallback: no `openat` FD-relative create, so creation goes through
/// `OpenOptions` with `create_new(true)` after parent confinement + handle
/// verification. Weaker (the create is path-based) and recorded as such —
/// chela's target is Linux; see `same_object`'s non-unix note for the same
/// precedent.
#[cfg(not(unix))]
fn create_file_confined_with_ctx<'a>(
    path: &str,
    ctx: &ConfinementContext,
    recording: &'a crate::turn_files::Recording<'_>,
) -> io::Result<(File, PathBuf, bool, crate::turn_files::PathLock<'a>)> {
    crate::user_read::session_root_check()?; // chela#41, as the unix arm
    let ctx = &ConfinementContext {
        root: ctx.root.clone(),
        trusted_paths: ctx.trusted_paths.clone(),
        paid_budget_dir: ctx.paid_budget_dir.clone(),
        mailbox_root: ctx.mailbox_root.clone(),
        mailbox_off: ctx.mailbox_off.clone(),
    };
    let candidate = if Path::new(path).is_absolute() {
        PathBuf::from(path)
    } else {
        ctx.root.join(path)
    };
    let leaf = candidate
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no filename"))?;
    let parent = candidate
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    refuse_git_internals(&candidate)?; // chela#418, as the unix arm
    refuse_vendored_copy(&candidate)?;

    let (parent_canonical, mut created) = create_dirs_confined(parent, path, ctx)?;
    let parent_dir = File::open(&parent_canonical)?;
    verify_handle_matches_path(&parent_dir, &parent_canonical, ctx)?;
    let target = parent_canonical.join(leaf);
    refuse_paid_budget_write(&target, ctx)?;
    refuse_git_internals(&target)?;
    refuse_vendored_copy(&target)?;
    let path_lock = recording.lock_path(&target);
    match fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&target)
    {
        Ok(file) => {
            verify_handle_matches_path(&file, &target, ctx)?;
            created.disarm();
            Ok((file, target, true, path_lock))
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let (file, checked) = open_confined_for_write(&target.to_string_lossy(), ctx)?;
            created.disarm();
            let path_lock = if checked == target {
                path_lock
            } else {
                drop(path_lock);
                recording.lock_path(&checked)
            };
            Ok((file, checked, false, path_lock))
        }
        Err(error) => Err(error),
    }
}

/// `mkdirat(dir, name)`: a directory made inside an already-verified handle.
#[cfg(unix)]
fn mkdir_in(dir: &File, name: &std::ffi::OsStr) -> io::Result<()> {
    use std::os::unix::{ffi::OsStrExt, io::AsRawFd};
    let name = std::ffi::CString::new(name.as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: a live directory fd and a NUL-terminated name.
    match unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o777) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// chela#157 (136.5a): a test-only hook run after the parent handle is verified and
/// before the `mkdirat`, with the path about to be made. Thread-local, so a test on
/// another thread cannot race it.
#[cfg(test)]
mod before_mkdir_seam {
    use std::cell::RefCell;
    use std::path::Path;

    type Hook = Box<dyn FnMut(&Path)>;
    thread_local!(static HOOK: RefCell<Option<Hook>> = RefCell::new(None));

    pub(super) fn set(hook: Option<Hook>) {
        HOOK.with(|slot| *slot.borrow_mut() = hook);
    }

    pub(super) fn fire(path: &Path) {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow_mut().as_mut() {
                hook(path);
            }
        });
    }
}

/// chela#290 cycle 2: create `parent`'s missing directories ONE COMPONENT at a
/// time, canonicalizing and confining after every `mkdir`, and return it resolved.
///
/// `create_dir_all` on the raw path was an escape (PR #299 cycle 2): a `..`
/// segment after a freshly-created directory could walk the mkdir outside the
/// workspace. chela#992: the existing part is resolved by [`resolve_confined`], so a
/// parent that leaves the roots (a link, `..`, an absolute path; chela#301 trusted
/// roots count as roots) gets the same refusal as the read tools whatever exists
/// outside, and nothing is created for it. A concurrent symlink swap is caught at the
/// next component's canonicalize.
///
/// chela#1046: the directories this call really made are recorded in the returned
/// [`CreatedDirs`], which removes them again (deepest first, empty ones only) when it is
/// dropped armed: a create that fails afterwards leaves nothing behind.
fn create_dirs_confined(
    parent: &Path,
    given: &str,
    ctx: &ConfinementContext,
) -> io::Result<(PathBuf, CreatedDirs)> {
    // chela#41: first, so the fixed refusal is not wrapped into "cannot resolve parent <path>".
    crate::user_read::session_root_check()?;
    let resolved = resolve_confined(parent, given, ctx, Tail::MayBeMissing);
    let (mut current, missing) = resolved.map_err(|error| match escaped(&error) {
        true => error,
        // Keep the REAL kind: EACCES and ELOOP are not "does not exist" (cycle 2).
        false => io::Error::new(
            error.kind(),
            format!("cannot resolve parent {}: {error}", parent.display()),
        ),
    })?;
    // chela#418: no directories under `.git/` either (`.git/hooks/` is where a planted
    // hook would live): the resolved existing part, then each new name as spelled.
    refuse_git_internals(&current)?;
    let mut created = CreatedDirs::default();
    for component in missing {
        // The parent's handle is opened and verified BEFORE the mkdir, so a later
        // removal is relative to it and resolves no path again.
        #[cfg(unix)]
        let parent_handle = {
            let handle = File::open(&current)?;
            verify_handle_matches_path(&handle, &current, ctx)?;
            handle
        };
        #[cfg(unix)]
        let name = component.clone();
        current.push(component);
        refuse_git_internals(&current)?;
        #[cfg(test)]
        before_mkdir_seam::fire(&current);
        // chela#114 A1: made in the verified parent's fd, never by path again.
        #[cfg(unix)]
        let made = mkdir_in(&parent_handle, &name);
        #[cfg(not(unix))]
        let made = fs::create_dir(&current);
        match made {
            Ok(()) => {
                #[cfg(unix)]
                created.record(parent_handle, &name)?;
                #[cfg(not(unix))]
                created.record(current.clone());
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            // Keep the OS error itself: callers match on `raw_os_error` (b17 tests).
            Err(error) => return Err(error),
        }
        // chela#132: a bare ENOENT here means the verified parent changed during the create.
        current = confine(
            &current.canonicalize().map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "cannot create {}: the parent changed during the create: {error}",
                        current.display()
                    ),
                )
            })?,
            ctx,
        )?;
    }
    Ok((current, created))
}

/// The directories one [`create_dirs_confined`] call made, removed again on drop unless
/// disarmed (chela#1046). Only directories this call created are listed, so a
/// pre-existing one is never touched; `rmdir` takes empty directories only, so one that
/// gained an entry stays; errors are ignored (the caller already has the real one).
#[cfg(unix)]
#[derive(Default)]
struct CreatedDirs {
    /// (verified handle of the parent, name made in it), in creation order.
    made: Vec<(File, std::ffi::CString)>,
    disarmed: bool,
}

#[cfg(unix)]
impl CreatedDirs {
    fn record(&mut self, parent: File, name: &OsString) -> io::Result<()> {
        use std::os::unix::ffi::OsStrExt as _;
        let name = std::ffi::CString::new(name.as_bytes()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "directory name contains a NUL byte",
            )
        })?;
        self.made.push((parent, name));
        Ok(())
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

#[cfg(unix)]
impl Drop for CreatedDirs {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd as _;
        if self.disarmed {
            return;
        }
        for (parent, name) in self.made.iter().rev() {
            // SAFETY: `unlinkat(2)` with AT_REMOVEDIR relative to an open directory
            // descriptor that stays alive for the call; the result is ignored on purpose.
            unsafe {
                libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR);
            }
        }
    }
}

/// Non-unix: the same record, removed by PATH (`remove_dir` resolves it again), weaker
/// than the handle-relative unix arm and recorded as such, like the create above.
#[cfg(not(unix))]
#[derive(Default)]
struct CreatedDirs {
    made: Vec<PathBuf>,
    disarmed: bool,
}

#[cfg(not(unix))]
impl CreatedDirs {
    fn record(&mut self, path: PathBuf) {
        self.made.push(path);
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

#[cfg(not(unix))]
impl Drop for CreatedDirs {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        for path in self.made.iter().rev() {
            let _ = fs::remove_dir(path);
        }
    }
}

/// chela#290: create or overwrite a file, confined to the workspace.
///
/// New files go through [`create_file_confined`] (atomic `openat` create inside
/// a verified parent); existing files go through the `open_confined_for_write`
/// discipline. Reading the original content BEFORE truncating is what lets the
/// output report `kind: "update"` with a structured patch, the same as
/// `edit_file`.
pub fn write_file(path: &str, content: &str) -> io::Result<WriteFileOutput> {
    write_file_with_ctx(path, content, &ConfinementContext::workspace_only()?)
}

/// chela#301: `write_file` with an explicit confinement context.
///
/// Identical discipline to [`write_file`] — `create_file_confined`'s `openat`
/// create, handle verification, update-vs-create reporting — with the root set
/// widened to include `ctx.trusted_paths`. The trusted roots are canonical
/// strings fixed at construction and never resolved again, so a root replaced by
/// a symlink AFTER construction is followed by [`resolve_confined`] and its
/// target judged against those strings: refused unless it lands inside a root.
///
/// # Errors
/// `PermissionDenied` when the path is outside both the workspace and every
/// trusted root; the underlying I/O error otherwise.
pub fn write_file_with_ctx(
    path: &str,
    content: &str,
    ctx: &ConfinementContext,
) -> io::Result<WriteFileOutput> {
    let recording = crate::turn_files::begin_write();
    let (mut file, absolute_path, is_new, path_lock) =
        create_file_confined_with_ctx(path, ctx, &recording)?;
    let original_bytes = if is_new {
        None
    } else {
        let mut buffer = Vec::new();
        file.read_to_end(&mut buffer)?;
        Some(buffer)
    };
    // Seek before truncating, so a seek failure cannot discard the baseline.
    let rewind = file.rewind();
    path_lock.record(
        &mut file,
        original_bytes.as_deref(),
        content.as_bytes(),
        |file| match rewind {
            Ok(()) => overwrite(file, content.as_bytes()),
            Err(error) => (false, Err(error)),
        },
    )?;
    crate::user_read_gate::record_written(&file, &absolute_path, content.as_bytes());
    drop(path_lock);
    drop(recording);
    let original_file = original_bytes.and_then(|bytes| String::from_utf8(bytes).ok());

    Ok(WriteFileOutput {
        kind: if is_new {
            String::from("create")
        } else {
            String::from("update")
        },
        file_path: absolute_path.to_string_lossy().into_owned(),
        content: content.to_owned(),
        structured_patch: if is_new {
            Vec::new()
        } else {
            make_patch(original_file.as_deref().unwrap_or(""), content)
        },
        original_file,
        git_diff: None,
    })
}

fn overwrite(file: &mut File, content: &[u8]) -> (bool, io::Result<()>) {
    match file.set_len(0) {
        Ok(()) => (true, file.write_all(content)),
        Err(error) => (false, Err(error)),
    }
}

pub(crate) enum ReplayAction<'a> {
    Inspect,
    Delete,
    Restore(&'a crate::turn_files::Image),
}

/// Remove the file replay just created when its post-create verification failed,
/// but only while the leaf still names that same device and inode as an empty regular
/// file with the created ctime (seconds and nanoseconds): an inode reused at the same
/// moment must not be removed.
#[cfg(unix)]
fn remove_created_if_same(
    parent: &File,
    leaf: &std::ffi::CStr,
    created: &fs::Metadata,
) -> Result<(), ()> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd as _;

    // SAFETY: an all-zero `stat` is a valid value for fstatat to overwrite.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a live directory fd, a NUL-terminated name and a valid out-pointer.
    let rc = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(());
    }
    let same = st.st_mode & libc::S_IFMT == libc::S_IFREG
        && st.st_size == 0
        && created.is_file()
        && created.len() == 0
        && st.st_dev as u64 == created.dev()
        && st.st_ino as u64 == created.ino()
        && st.st_ctime as i64 == created.ctime()
        && st.st_ctime_nsec as i64 == created.ctime_nsec();
    if !same {
        return Err(());
    }
    // SAFETY: the verified parent fd and a NUL-terminated leaf naming the created file.
    if unsafe { libc::unlinkat(parent.as_raw_fd(), leaf.as_ptr(), 0) } != 0 {
        return Err(());
    }
    Ok(())
}

/// The error for a failed post-create verification, naming an empty file that the
/// failed cleanup may have left behind.
fn restore_cleanup_error(reason: &str, cleaned: Result<(), ()>) -> String {
    match cleaned {
        Ok(()) => reason.to_owned(),
        Err(()) => format!("{reason} (an empty file may have been left)"),
    }
}

/// Replay uses the ordinary write policy, but unlike model writes it never follows
/// a link at the stored leaf, accepts aliases, or creates parent directories.
#[cfg(unix)]
pub(crate) fn replay_file(
    ctx: &ConfinementContext,
    path: &Path,
    action: ReplayAction<'_>,
    check: impl FnOnce(Option<&crate::turn_files::Image>) -> Result<(), &'static str>,
) -> Result<Option<crate::turn_files::Image>, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::io::AsRawFd as _;

    let denied = |_| "path is no longer a writable regular file in the work folder";
    let missing = |e: io::Error| {
        if e.kind() == io::ErrorKind::NotFound {
            "missing"
        } else {
            denied(e)
        }
    };
    let name = path.to_str().ok_or("unsupported file name")?;
    let target = ctx.root.join(path);
    crate::user_read::session_root_check().map_err(denied)?;
    refuse_git_internals(&target).map_err(denied)?;
    refuse_vendored_copy(&target).map_err(denied)?;
    refuse_paid_budget_write(&target, ctx).map_err(denied)?;
    let (dir, leaf, relative) = split_in_single_root(name, ctx).map_err(missing)?;
    if dir.join(&leaf) != target {
        return Err("path was redirected".into());
    }
    let parent = open_parent_dir(&dir, &relative, ctx).map_err(missing)?;
    let leaf = leaf_cstring(&leaf).map_err(denied)?;
    let exists = leaf_is_regular(&parent, &leaf, &relative)
        .map_err(|_| "path is a link or not a regular file")?;
    let open = |flags| open_single_root_leaf(&parent, &leaf, flags);
    let verify_parent = || {
        verify_handle_matches_path(&parent, &dir, ctx).map_err(missing)?;
        if crate::user_read::fd_path(&parent).map_err(denied)? != dir {
            return Err("directory was redirected");
        }
        crate::user_read::session_root_check().map_err(denied)
    };
    let verify = |file: &File| {
        verify_parent()?;
        if crate::user_read::fd_path(file).map_err(denied)? != target {
            return Err("path was redirected");
        }
        let meta = fs::symlink_metadata(&target).map_err(missing)?;
        let handle = file.metadata().map_err(denied)?;
        if !meta.is_file()
            || same_object(&handle, &meta).is_err()
            || !handle.is_file()
            || handle.nlink() != 1
        {
            return Err("path was replaced or is linked");
        }
        refuse_paid_budget_inode(&handle, ctx).map_err(denied)?;
        crate::user_read::session_root_check().map_err(denied)?;
        Ok(handle)
    };
    if !exists {
        check(None)?;
        let ReplayAction::Restore(image) = action else {
            return Err("missing".into());
        };
        verify_parent()?;
        let mut file = open(libc::O_RDWR | libc::O_CREAT | libc::O_EXCL)
            .map_err(|_| "could not create file without replacing another entry")?;
        if let Err(reason) = verify(&file) {
            let cleaned = file
                .metadata()
                .map_err(|_| ())
                .and_then(|created| remove_created_if_same(&parent, &leaf, &created));
            return Err(restore_cleanup_error(reason, cleaned));
        }
        crate::user_read_gate::forget_written(&file);
        file.write_all(&image.bytes)
            .and_then(|()| file.set_permissions(fs::Permissions::from_mode(image.mode)))
            .map_err(|_| "could not write restored file (it may be incomplete)")?;
        return Ok(None);
    }
    let flags = if matches!(action, ReplayAction::Restore(_)) {
        libc::O_RDWR
    } else {
        libc::O_RDONLY
    };
    let mut file = open(flags).map_err(missing)?;
    let before = verify(&file)?;
    let current = crate::turn_files::Image::read(&mut file)
        .map_err(denied)?
        .ok_or("changed after the turn (file is too large)")?;
    check(Some(&current))?;
    file.rewind().map_err(denied)?;
    // Detect changes during the read and check the directory entry again immediately
    // before mutation. POSIX does not offer an atomic compare-and-unlink/write.
    let now = verify(&file)?;
    if (before.ctime(), before.ctime_nsec()) != (now.ctime(), now.ctime_nsec()) {
        return Err("changed while checking the file".into());
    }
    if matches!(action, ReplayAction::Inspect) {
        return Ok(Some(current));
    }
    crate::user_read_gate::forget_written(&file);
    if let ReplayAction::Restore(image) = action {
        overwrite(&mut file, &image.bytes)
            .1
            .and_then(|()| file.set_permissions(fs::Permissions::from_mode(image.mode)))
            .map_err(|_| "could not write restored file (it may be incomplete)")?;
    } else {
        // SAFETY: live verified parent fd and a NUL-terminated leaf. No directory
        // flag and no symlink following. The identity was just checked above.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), leaf.as_ptr(), 0) } != 0 {
            return Err("could not delete file".into());
        }
    }
    Ok(Some(current))
}

#[cfg(not(unix))]
pub(crate) fn replay_file(
    _: &ConfinementContext,
    _: &Path,
    _: ReplayAction<'_>,
    _: impl FnOnce(Option<&crate::turn_files::Image>) -> Result<(), &'static str>,
) -> Result<Option<crate::turn_files::Image>, String> {
    Err("file replay is unavailable on this platform".into())
}

/// Confirm `file` is the same filesystem object that `expected` names, and that `expected`
/// still resolves inside the workspace.
///
/// Both halves matter. If the final component was swapped for a symlink out between the
/// check and the open, the handle points outside and re-resolution catches it; if it was
/// swapped and then restored, the handle and the path disagree on inode.
fn verify_handle_matches_path(
    file: &File,
    expected: &Path,
    ctx: &ConfinementContext,
) -> io::Result<()> {
    // Re-resolve: an attacker may have changed what `expected` means since the check.
    let recanonical = expected.canonicalize()?;
    confine(&recanonical, ctx)?;
    same_object(&file.metadata()?, &fs::symlink_metadata(&recanonical)?).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to use {}: it was replaced between the check and the open",
                expected.display()
            ),
        )
    })
}

/// Device + inode identity. Extracted so it can be asserted directly in tests without
/// having to win a race.
#[cfg(unix)]
fn same_object(handle: &fs::Metadata, path: &fs::Metadata) -> Result<(), ()> {
    use std::os::unix::fs::MetadataExt;

    if handle.dev() == path.dev() && handle.ino() == path.ino() {
        Ok(())
    } else {
        Err(())
    }
}

/// Non-unix has no stable inode identity exposed here, so confinement rests on
/// re-resolution alone — weaker, and recorded as such. chela's target is Linux.
#[cfg(not(unix))]
fn same_object(_handle: &fs::Metadata, _path: &fs::Metadata) -> Result<(), ()> {
    Ok(())
}

/// Read a file that is already known to sit under a confined root, verifying the handle.
///
/// Used by `grep_search`, which walks a confined tree. Returns `None` when the file cannot
/// be read or fails verification, matching the walk's skip-and-continue behaviour.
fn read_confined_file(path: &Path, ctx: &ConfinementContext) -> Option<String> {
    let file = File::open(path).ok()?;
    verify_handle_matches_path(&file, path, ctx).ok()?;
    let mut buffer = String::new();
    let mut file = file;
    file.read_to_string(&mut buffer).ok()?;
    Some(buffer)
}

/// chela#418: nothing under `.git/` and no `.gitattributes` is writable through the file
/// tools (workspace or trusted root) — both are executable configuration for the UNCONFINED
/// harness (fsmonitor, hooksPath, clean filters, external diff, attribute bindings); its git
/// calls are hardened (`chela_context::hardened_git`), refusing the write closes the source.
/// Component-wise on the path as opened (`sub/.git/x`, a symlink into `.git/`, any
/// `.gitattributes` refused; `.github/`/`.gitignore` stay writable). Bash: policy engine.
/// The compare is ASCII case-insensitive: on a case-insensitive filesystem `.GIT` IS `.git`,
/// and it is refused everywhere, so a `.Git` on Linux is refused too (chela#1046). A name
/// that is not UTF-8 is not a match.
fn refuse_git_internals(path: &Path) -> io::Result<()> {
    let hit = path.components().any(|component| {
        component.as_os_str().to_str().is_some_and(|name| {
            name.eq_ignore_ascii_case(".git") || name.eq_ignore_ascii_case(".gitattributes")
        })
    });
    if hit {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to write {}: .git/** and .gitattributes are executable git configuration (chela#418)",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn parse_manifest_copy_paths(manifest: &str) -> HashSet<PathBuf> {
    fn copy_row(l: &str) -> Option<PathBuf> {
        let c: Vec<&str> = l.split('|').collect();
        (c.len() >= 6 && c[4].trim() == "COPY").then(|| PathBuf::from(c[3].trim()))
    }
    manifest.lines().filter_map(copy_row).collect()
}

fn vendored_copy_refusal(path: &Path, copies: &HashSet<PathBuf>) -> io::Result<()> {
    if !copies.contains(path.strip_prefix(workspace_root()?).unwrap_or(path)) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("cannot edit {:?}: vendored COPY file (vendor/MANIFEST.md); edit the source in vendor/, not the copy (chela#546)", path),
    ))
}

fn refuse_vendored_copy(path: &Path) -> io::Result<()> {
    static C: std::sync::OnceLock<HashSet<PathBuf>> = std::sync::OnceLock::new();
    let read = || {
        let s = fs::read_to_string("vendor/MANIFEST.md").unwrap_or_default();
        parse_manifest_copy_paths(&s)
    };
    vendored_copy_refusal(path, C.get_or_init(read))
}

/// Reject an already-canonicalized path outside the workspace root AND every
/// trusted root (chela#301).
fn confine(canonical: &Path, ctx: &ConfinementContext) -> io::Result<PathBuf> {
    if canonical == ctx.root || canonical.starts_with(&ctx.root) {
        return Ok(canonical.to_path_buf());
    }
    for trusted in &ctx.trusted_paths {
        if canonical.starts_with(trusted) {
            return Ok(canonical.to_path_buf());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "path escapes the workspace: {} is outside {} and not under any trusted path",
            canonical.display(),
            ctx.root.display()
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::make_patch;
    // ---- chela#766: compact edit/write results --------------------------------------------

    fn numbered(n: usize) -> String {
        (1..=n).map(|i| format!("line {i}\n")).collect()
    }

    #[test]
    fn make_patch_keeps_only_the_change_and_three_lines_of_context() {
        let old = numbered(2000);
        let new = old.replace("line 1000\n", "line 1000 edited\n");
        let hunks = make_patch(&old, &new);
        assert_eq!(hunks.len(), 1);
        let h = &hunks[0];
        assert_eq!(
            (h.old_start, h.old_lines, h.new_start, h.new_lines),
            (997, 7, 997, 7)
        );
        assert_eq!(
            h.lines,
            vec![
                " line 997",
                " line 998",
                " line 999",
                "-line 1000",
                "+line 1000 edited",
                " line 1001",
                " line 1002",
                " line 1003",
            ]
        );
    }

    #[test]
    fn make_patch_handles_edges_insertions_and_deletions() {
        // Change on the first line: no leading context.
        let h = &make_patch("a\nb\nc\n", "A\nb\nc\n")[0];
        assert_eq!((h.old_start, h.old_lines, h.new_lines), (1, 3, 3));
        assert_eq!(h.lines, vec!["-a", "+A", " b", " c"]);
        // Change on the last line: no trailing context.
        let h = &make_patch("a\nb\nc\n", "a\nb\nC\n")[0];
        assert_eq!(h.lines, vec![" a", " b", "-c", "+C"]);
        // Pure insertion.
        let h = &make_patch("a\nb\n", "a\nx\nb\n")[0];
        assert_eq!((h.old_lines, h.new_lines), (2, 3));
        assert_eq!(h.lines, vec![" a", "+x", " b"]);
        // Pure deletion; a repeated line must not be counted in both prefix and suffix.
        let h = &make_patch("a\na\na\n", "a\na\n")[0];
        assert_eq!((h.old_lines, h.new_lines), (3, 2));
        assert_eq!(h.lines.iter().filter(|l| l.starts_with('-')).count(), 1);
        assert_eq!(h.lines.iter().filter(|l| l.starts_with('+')).count(), 0);
        // From and to empty.
        assert_eq!(make_patch("", "x\n")[0].lines, vec!["+x"]);
        assert_eq!(make_patch("x\n", "")[0].lines, vec!["-x"]);
        // Identical input: no hunk.
        assert!(make_patch("same\n", "same\n").is_empty());
    }

    #[test]
    fn edit_file_result_sent_to_the_model_is_small_on_a_large_file() {
        in_workspace("compact-edit", |root| {
            seed(root, "big.txt", &numbered(2000));
            let output =
                edit_file("big.txt", "line 1000\n", "line 1000 edited\n", false).expect("edit");
            // In memory the original stays available.
            assert!(output.original_file.contains("line 2000"));
            let json = serde_json::to_string(&output).expect("serialize");
            assert!(!json.contains("originalFile"), "{json}");
            assert!(
                !json.contains("line 2000"),
                "whole file leaked: {} chars",
                json.len()
            );
            assert!(json.len() < 1_000, "result is {} chars: {json}", json.len());
        });
    }

    #[test]
    fn write_file_result_does_not_echo_the_content() {
        in_workspace("compact-write", |root| {
            let body = numbered(500);
            let created = write_file("new.txt", &body).expect("create");
            assert_eq!(created.content, body);
            assert!(created.structured_patch.is_empty());
            let json = serde_json::to_string(&created).expect("serialize");
            assert!(!json.contains("line 250"), "create echoed content: {json}");

            let updated =
                write_file("new.txt", &body.replace("line 250\n", "x\n")).expect("update");
            let json = serde_json::to_string(&updated).expect("serialize");
            assert!(
                !json.contains("originalFile") && !json.contains("\"content\""),
                "{json}"
            );
            assert!(!json.contains("line 100") && json.contains("+x"), "{json}");
            assert!(root.join("new.txt").exists());
        });
    }

    use std::collections::HashSet;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{
        confine, edit_file, glob_search, grep_search, parse_manifest_copy_paths, read_file,
        refuse_vendored_copy, vendored_copy_refusal, write_file, write_file_with_ctx,
        ConfinementContext, GrepSearchInput,
    };

    fn temp_dir(label: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time should move forward")
            .as_nanos();
        std::env::temp_dir().join(format!("chela-file-ops-{label}-{unique}"))
    }

    /// Run `body` with the process cwd set to a fresh temp workspace, which is what the
    /// tools treat as the confinement root. Serialised on the crate env lock because cwd
    /// is process-global, and always restored.
    fn in_workspace<T>(label: &str, body: impl FnOnce(&Path) -> T) -> T {
        let _guard = crate::test_env_lock();
        let root = temp_dir(label);
        std::fs::create_dir_all(&root).expect("workspace dir");
        let root = root.canonicalize().expect("canonical workspace");
        let previous = std::env::current_dir().expect("cwd");
        std::env::set_current_dir(&root).expect("enter workspace");
        // chela#313: restore the cwd and remove the workspace even when `body` panics.
        struct Leave {
            previous: PathBuf,
            root: PathBuf,
        }
        impl Drop for Leave {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.previous);
                if std::fs::remove_dir_all(&self.root).is_err() {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    let _ = std::fs::remove_dir_all(&self.root);
                }
            }
        }
        let _leave = Leave {
            previous,
            root: root.clone(),
        };
        body(&root)
    }

    /// chela#546: COPY destinations from an explicit manifest path, for tests that
    /// must not (or cannot) go through the process-wide OnceLock.
    fn vendored_copy_paths_from(manifest: PathBuf) -> HashSet<PathBuf> {
        std::fs::read_to_string(&manifest)
            .map(|s| parse_manifest_copy_paths(&s))
            .unwrap_or_default()
    }

    fn seed(root: &Path, name: &str, contents: &str) -> PathBuf {
        let path = root.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("parent dir");
        }
        std::fs::write(&path, contents).expect("seed file");
        path
    }

    // ---- chela#290: write_file ----------------------------------------------------------

    /// chela#41: no session root is pinned in this test binary, so the gate allows and
    /// the file tools behave as before.
    #[test]
    fn file_tools_unaffected_when_no_root_is_pinned() {
        in_workspace("no-pin", |_root| {
            assert!(crate::user_read::session_root_check().is_ok());
            write_file("p.txt", "x\n").expect("write");
            assert_eq!(
                read_file("p.txt", None, None).expect("read").file.content,
                "x"
            );
        });
    }

    #[test]
    fn write_file_creates_a_new_file_and_reports_create() {
        in_workspace("write-create", |root| {
            let output = write_file("fresh.txt", "one\ntwo\n").expect("write should succeed");

            assert_eq!(output.kind, "create");
            assert_eq!(output.file_path, root.join("fresh.txt").to_string_lossy());
            assert!(output.original_file.is_none());
            assert_eq!(
                std::fs::read_to_string(root.join("fresh.txt")).expect("read back"),
                "one\ntwo\n"
            );
        });
    }

    #[test]
    fn write_file_overwrites_an_existing_file_and_reports_update() {
        in_workspace("write-update", |root| {
            seed(root, "edit-me.txt", "the old contents");
            let output =
                write_file("edit-me.txt", "the new contents").expect("write should succeed");

            assert_eq!(output.kind, "update");
            assert_eq!(output.original_file.as_deref(), Some("the old contents"));
            assert_eq!(
                std::fs::read_to_string(root.join("edit-me.txt")).expect("read back"),
                "the new contents"
            );
        });
    }

    #[test]
    fn write_file_creates_missing_parent_directories_inside_the_workspace() {
        in_workspace("write-parents", |root| {
            let output = write_file("nested/deeper/leaf.txt", "x").expect("write should succeed");

            assert_eq!(output.kind, "create");
            assert!(root.join("nested/deeper/leaf.txt").is_file());
        });
    }

    #[cfg(unix)]
    #[test]
    fn paid_budget_files_and_symlink_aliases_are_not_writable() {
        let protected = |error: std::io::Error| {
            assert!(error.to_string().contains("read-only to tools"), "{error}");
        };
        in_workspace("protected-budget", |root| {
            let dir = root.join(".chela");
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("config.toml"), "original").unwrap();
            std::os::unix::fs::symlink(dir.join("config.toml"), root.join("alias")).unwrap();
            let mut ctx = ConfinementContext::workspace_only().unwrap();
            ctx.paid_budget_dir = Some(dir);
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let path = format!(".chela/../.chela/budget.db{suffix}");
                protected(write_file_with_ctx(&path, "rewrite", &ctx).unwrap_err());
            }
            protected(write_file_with_ctx(".chela/config.toml", "rewrite", &ctx).unwrap_err());
            protected(
                super::edit_file_with_ctx("alias", "original", "rewrite", false, &ctx).unwrap_err(),
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn paid_budget_hardlink_alias_is_not_writable() {
        in_workspace("protected-budget-hardlink", |root| {
            let dir = root.join(".chela");
            std::fs::create_dir(&dir).unwrap();
            let mut ctx = ConfinementContext::workspace_only().unwrap();
            ctx.paid_budget_dir = Some(dir.clone());
            for name in ["config.toml", "budget.db"] {
                let protected = dir.join(name);
                std::fs::write(&protected, "original").unwrap();
                let alias = format!("alias-{name}");
                std::fs::hard_link(&protected, root.join(&alias)).unwrap();
                let write = write_file_with_ctx(&alias, "rewrite", &ctx);
                let edit = super::edit_file_with_ctx(&alias, "original", "rewrite", false, &ctx);
                assert!(write
                    .unwrap_err()
                    .to_string()
                    .contains("read-only to tools"));
                assert!(edit.unwrap_err().to_string().contains("read-only to tools"));
                assert_eq!(std::fs::read_to_string(protected).unwrap(), "original");
            }
            // Negative control: a hardlink of an unprotected file stays writable.
            std::fs::write(root.join("plain"), "original").unwrap();
            std::fs::hard_link(root.join("plain"), root.join("plain-alias")).unwrap();
            write_file_with_ctx("plain-alias", "rewrite", &ctx).expect("unprotected link writes");
            assert_eq!(
                std::fs::read_to_string(root.join("plain")).unwrap(),
                "rewrite"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn paid_budget_protects_missing_directory_under_symlinked_home_and_mixed_case() {
        in_workspace("protected-budget-missing", |root| {
            let home = root.join("real-home");
            std::fs::create_dir(&home).unwrap();
            let alias = root.join("alias-home");
            std::os::unix::fs::symlink(&home, &alias).unwrap();
            let mut ctx = ConfinementContext::workspace_only().unwrap();
            ctx.paid_budget_dir = Some(alias.join(".chela"));
            let dir = home.canonicalize().unwrap().join(".chela");
            assert!(!dir.exists());
            let error =
                super::refuse_paid_budget_write(&dir.join("config.toml"), &ctx).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            std::fs::create_dir(&dir).unwrap();
            for leaf in [
                "Config.TOML",
                "Budget.DB",
                "Budget.DB-WAL",
                "Budget.DB-SHM",
                "Budget.DB-JOURNAL",
            ] {
                let path = dir.join(leaf);
                let error =
                    write_file_with_ctx(path.to_str().unwrap(), "rewrite", &ctx).unwrap_err();
                assert!(error.to_string().contains("read-only to tools"), "{error}");
                assert!(!path.exists());
            }
        });
    }

    #[test]
    fn write_file_rejects_paths_outside_the_workspace() {
        in_workspace("write-outside", |_| {
            let outside = std::env::temp_dir()
                .join(format!("chela-write-outside-target-{}", std::process::id()));
            let error = write_file(&outside.to_string_lossy(), "no")
                .expect_err("absolute path outside the workspace must be refused");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        });
    }

    #[test]
    fn write_file_rejects_dotdot_escapes() {
        in_workspace("write-dotdot", |_| {
            let error =
                write_file("../../etc/passwd", "no").expect_err("a `../` escape must be refused");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        });
    }

    /// chela#546: AC1+AC2 — a COPY-listed destination is refused with
    /// PermissionDenied and a pointer at the manifest; non-COPY paths pass.
    /// Drives `vendored_copy_refusal` directly with a fixture COPY set (the
    /// OnceLock in the guard is process-wide and init-cwd-dependent).
    #[test]
    fn refuse_vendored_copy_blocks_copy_listed_file() {
        in_workspace("vendored-copy", |root| {
            let copies = HashSet::from([
                PathBuf::from("crates/chela-context/src/json.rs"),
                PathBuf::from("crates/chela-providers/src/sse.rs"),
            ]);
            for rel in [
                "crates/chela-context/src/json.rs",
                "crates/chela-providers/src/sse.rs",
            ] {
                let error = vendored_copy_refusal(&root.join(rel), &copies)
                    .expect_err("COPY destination must be refused");
                assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
                assert!(error.to_string().contains("vendored COPY file"), "{error}");
            }
            vendored_copy_refusal(&root.join("crates/chela-tools/src/lib.rs"), &copies)
                .expect("non-COPY path must pass");
            vendored_copy_refusal(&root.join("src/main.rs"), &copies)
                .expect("ordinary path must pass");
            // AC3's degradation: an absent manifest (None) allows everything.
            vendored_copy_refusal(
                &root.join("crates/chela-context/src/json.rs"),
                &HashSet::new(),
            )
            .expect("empty copies = allow");
        });
    }

    /// chela#546: missing manifest degrades to empty (guard allows all).
    #[test]
    fn refuse_vendored_copy_handles_missing_manifest() {
        in_workspace("vendored-missing", |root| {
            let paths = vendored_copy_paths_from(root.join("vendor/MANIFEST.md"));
            assert!(paths.is_empty(), "missing manifest must degrade to empty");
            let scratch = root.join("crates/chela-context/src/json.rs");
            std::env::set_current_dir(root).expect("cwd");
            refuse_vendored_copy(&scratch).expect("empty set allows everything");
        });
    }

    /// chela#546: OnceLock-blind parser cases — MODIFIED/header rows yield nothing.
    #[test]
    fn vendored_copy_paths_parser_treatments() {
        in_workspace("vendored-parser", |root| {
            std::fs::create_dir_all(root.join("vendor")).expect("vendor dir");
            std::fs::write(
                root.join("vendor/MANIFEST.md"),
                "| Source | sha | Destination | Treatment | Notes |\n                 |---|---|---|---|---|\n                 | a/src/x.rs | `abc` | crates/one/src/x.rs | COPY | byte-identical |\n                 | a/src/y.rs | `def` | crates/one/src/y.rs | MODIFIED | adapted |\n                 | a/src/z.rs | `ghi` | crates/one/src/z.rs | COPY | byte-identical |\n",
            )
            .expect("manifest fixture");
            let paths = vendored_copy_paths_from(root.join("vendor/MANIFEST.md"));
            assert_eq!(paths.len(), 2, "{paths:?}");
            assert!(paths.contains(&PathBuf::from("crates/one/src/x.rs")));
            assert!(paths.contains(&PathBuf::from("crates/one/src/z.rs")));
            assert!(!paths.contains(&PathBuf::from("crates/one/src/y.rs")));
        });
    }

    /// chela#418: `.git/**` and `.gitattributes` are executable configuration for the
    /// unconfined harness's own git calls; the tools must refuse to write them however
    /// the path is spelled.
    #[test]
    fn write_and_edit_refuse_git_internals_and_gitattributes() {
        in_workspace("git-internals", |root| {
            std::fs::create_dir_all(root.join(".git/hooks")).expect("fake .git");
            std::fs::write(root.join(".git/config"), "[core]\n").expect("seed config");
            seed(root, ".gitattributes", "* text\n");
            seed(root, "sub/.gitattributes", "* text\n");
            #[cfg(unix)]
            std::os::unix::fs::symlink(root.join(".git"), root.join("link")).expect("symlink");

            let denied = [
                ".git/config",              // update through open_confined_for_write
                ".git/hooks/pre-commit",    // create under an existing .git dir
                ".git/info/attributes",     // create with a new directory under .git
                "sub/.git/config",          // nested repo
                ".gitattributes",           // update
                "sub/.gitattributes",       // update, nested
                "other/.gitattributes",     // create, nested
                "link/config",              // symlink resolving into .git
                "link/hooks/post-checkout", // symlink + nested create
            ];
            for path in denied {
                let error = write_file(path, "x").expect_err(path);
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::PermissionDenied,
                    "{path}: {error}"
                );
                assert!(error.to_string().contains("chela#418"), "{path}: {error}");
            }
            let error = edit_file(".gitattributes", "text", "binary", false).expect_err("edit");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            let error = edit_file(".git/config", "core", "x", false).expect_err("edit");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            // Nothing was written or created.
            assert_eq!(
                std::fs::read_to_string(root.join(".git/config")).expect("config"),
                "[core]\n"
            );
            assert!(!root.join(".git/hooks/pre-commit").exists());
            assert!(!root.join(".git/info").exists());
            assert!(!root.join("other").exists());
            assert!(!root.join("sub/.git").exists());
            assert!(!root.join(".git/hooks/post-checkout").exists());

            // Look-alikes stay writable: `.github/` is not `.git`, and a file merely
            // named after git is just a file.
            write_file(".github/workflows/ci.yml", "x").expect(".github is not .git");
            write_file("gitattributes.md", "x").expect("plain name");
            write_file("notes/.gitignore", "x").expect(".gitignore is inert");
        });
    }

    #[test]
    fn write_file_refuses_a_leaf_that_is_a_symlink_to_outside() {
        // R3/AC-1a: O_NOFOLLOW on the create path. A symlink sitting where the
        // new file should go must not be followed — its target may live outside
        // the workspace.
        in_workspace("write-symlink", |root| {
            let outside_dir = std::env::temp_dir()
                .join(format!("chela-write-symlink-out-{}", std::process::id()));
            std::fs::create_dir_all(&outside_dir).expect("outside dir");
            let target = outside_dir.join("secret.txt");
            std::fs::write(&target, "secret").expect("outside file");
            #[cfg(unix)]
            std::os::unix::fs::symlink(&target, root.join("incoming.txt")).expect("plant symlink");

            let error = write_file("incoming.txt", "no")
                .expect_err("a leaf symlink must not be created through");
            // O_NOFOLLOW surfaces as ELOOP; the path-based fallback surfaces
            // PermissionDenied from confinement. Either is a refusal.
            assert!(
                error.kind() == std::io::ErrorKind::PermissionDenied
                    || error.raw_os_error() == Some(libc::ELOOP),
                "unexpected error for a symlinked leaf: {error}"
            );
            // And the outside file is untouched.
            assert_eq!(
                std::fs::read_to_string(&target).expect("outside intact"),
                "secret"
            );
            std::fs::remove_dir_all(&outside_dir).ok();
        });
    }

    // ---- chela#290: glob_search ---------------------------------------------------------

    #[test]
    fn glob_search_finds_files_newest_first() {
        in_workspace("glob-find", |root| {
            seed(root, "a.txt", "a");
            seed(root, "sub/b.txt", "b");
            let output = glob_search("**/*.txt", None).expect("glob should succeed");

            assert_eq!(output.num_files, 2);
            assert!(!output.truncated);
            assert!(output
                .filenames
                .contains(&root.join("a.txt").to_string_lossy().into_owned()));
            assert!(output
                .filenames
                .contains(&root.join("sub/b.txt").to_string_lossy().into_owned()));
        });
    }

    #[test]
    fn glob_search_caps_at_one_hundred_results() {
        in_workspace("glob-cap", |root| {
            for index in 0..105 {
                std::fs::write(root.join(format!("f{index:03}.dat")), "x").expect("seed file");
            }
            let output = glob_search("*.dat", None).expect("glob should succeed");

            assert_eq!(output.num_files, 100);
            assert!(output.truncated);
        });
    }

    #[test]
    fn glob_search_drops_symlinked_matches_pointing_outside_the_workspace() {
        // R2/AC-2a: canonicalize every match against the root.
        in_workspace("glob-symlink", |root| {
            seed(root, "real.txt", "real");
            let outside_dir =
                std::env::temp_dir().join(format!("chela-glob-out-{}", std::process::id()));
            std::fs::create_dir_all(&outside_dir).expect("outside dir");
            std::fs::write(outside_dir.join("outside.txt"), "outside").expect("outside file");
            #[cfg(unix)]
            std::os::unix::fs::symlink(outside_dir.join("outside.txt"), root.join("linked.txt"))
                .expect("plant symlink");

            let output = glob_search("*.txt", None).expect("glob should succeed");

            assert_eq!(output.num_files, 1, "filenames: {:?}", output.filenames);
            assert!(output
                .filenames
                .contains(&root.join("real.txt").to_string_lossy().into_owned()));
            assert!(!output.filenames.iter().any(|name| name.contains("linked")));
            std::fs::remove_dir_all(&outside_dir).ok();
        });
    }

    /// Cycle 2: `create_dir_all`-style escapes are refused component-by-component.
    #[test]
    fn write_file_refuses_dotdot_in_newly_created_parents() {
        in_workspace("write-dotdir", |root| {
            std::fs::create_dir(root.join("existingdir")).expect("seed dir");
            let error = write_file("existingdir/newsub/../../../escaped/leaf.txt", "no")
                .expect_err("`..` after a fresh dir must not escape");
            assert!(
                error.kind() == std::io::ErrorKind::PermissionDenied
                    || error.kind() == std::io::ErrorKind::NotFound,
                "unexpected: {error}"
            );
            // And nothing was created outside the workspace.
            assert!(!root.join("../escaped").exists());
        });
    }

    /// Cycle 2: traversal is confined, not just results.
    /// Round 3: skipped candidates are visible in the OUTPUT, not just stderr.
    #[test]
    fn glob_search_reports_skipped_candidates() {
        in_workspace("glob-skipped", |root| {
            seed(root, "real.txt", "real");
            let outside_dir =
                std::env::temp_dir().join(format!("chela-glob-skip-out-{}", std::process::id()));
            std::fs::create_dir_all(&outside_dir).expect("outside dir");
            std::fs::write(outside_dir.join("outside.txt"), "outside").expect("outside file");
            #[cfg(unix)]
            std::os::unix::fs::symlink(outside_dir.join("outside.txt"), root.join("linked.txt"))
                .expect("plant symlink");

            let output = glob_search("*.txt", None).expect("glob should succeed");

            assert_eq!(output.num_files, 1, "filenames: {:?}", output.filenames);
            // The symlinked candidate was dropped by confinement — and COUNTED.
            assert_eq!(output.skipped, 1, "skipped: {}", output.skipped);
            std::fs::remove_dir_all(&outside_dir).ok();
        });
    }

    /// Review r4 I1: a `./` prefix still matches, with and without `**`.
    #[test]
    fn glob_dot_slash_prefix_still_matches() {
        in_workspace("glob-dot-slash", |root| {
            seed(root, "src/a.rs", "a");
            for pattern in ["./src/*.rs", "./**/*.rs"] {
                let output = glob_search(pattern, None).expect("glob should succeed");
                assert_eq!(output.num_files, 1, "{pattern}: {:?}", output.filenames);
                assert_eq!(output.skipped, 0, "{pattern}");
            }
        });
    }

    /// Review r4 S1: an unreadable directory inside the workspace is counted in `skipped`,
    /// not silently dropped. Skipped when running as root, which can read it anyway.
    #[cfg(unix)]
    #[test]
    fn glob_counts_an_unreadable_in_root_dir() {
        in_workspace("glob-unreadable", |root| {
            seed(root, "locked/inner.txt", "x");
            let locked = root.join("locked");
            let _restore = RestoreMode::lock(&locked);
            let readable_anyway =
                root_can_read_anyway(&locked, "glob_counts_an_unreadable_in_root_dir");
            let output = glob_search("**/*.txt", None);
            if !readable_anyway {
                assert_eq!(output.expect("glob").skipped, 1);
            }
        });
    }

    /// Codex r4: a trailing separator or a terminal `**` matches directories only in
    /// `glob`, so neither yields a file.
    #[test]
    fn glob_dirs_only_patterns_match_no_files() {
        in_workspace("glob-dirs-only", |root| {
            seed(root, "src/a.rs", "a");
            for pattern in ["src/*.rs/", "src/**"] {
                let output = glob_search(pattern, None).expect("glob should succeed");
                assert_eq!(output.num_files, 0, "{pattern}: {:?}", output.filenames);
            }
        });
    }

    /// Codex r4: an unreadable directory the pattern never descends into is not counted;
    /// one it does descend into still is. Skipped when running as root.
    #[cfg(unix)]
    #[test]
    fn glob_skips_only_count_dirs_the_pattern_visits() {
        in_workspace("glob-unrelated-locked", |root| {
            seed(root, "src/a.rs", "a");
            seed(root, "locked/inner.rs", "x");
            let locked = root.join("locked");
            let _restore = RestoreMode::lock(&locked);
            let readable_anyway =
                root_can_read_anyway(&locked, "glob_skips_only_count_dirs_the_pattern_visits");
            let narrow = glob_search("src/*.rs", None);
            let broad = glob_search("**/*.rs", None);
            if !readable_anyway {
                let narrow = narrow.expect("narrow glob");
                assert_eq!((narrow.num_files, narrow.skipped), (1, 0));
                assert_eq!(broad.expect("broad glob").skipped, 1);
            }
        });
    }

    /// Codex r4: on an in-root fixture without symlinks, the walk returns exactly the
    /// files the legacy `glob::glob` + `is_file` pipeline returned.
    #[test]
    fn glob_walk_matches_legacy_glob_file_sets() {
        in_workspace("glob-differential", |root| {
            for name in [
                "top.rs",
                "src/a.rs",
                "src/b.txt",
                "src/deep/c.rs",
                ".hid/d.rs",
                "doc/e.rs",
                "src/sub/s.rs",
            ] {
                seed(root, name, "x");
            }
            // Round 9: an in-root directory alias picked by a wildcard is followed.
            #[cfg(unix)]
            std::os::unix::fs::symlink(root.join("src"), root.join("alias")).expect("alias");
            let patterns = [
                "*.rs",
                "src/*.rs",
                "**/*.rs",
                "src/**/*.rs",
                "./src/*.rs",
                "*/*",
                "src/*.rs/",
                "src/**",
                "s*/**/*.rs",
                "src/**/deep/*.rs",
                "[sd]*/*.rs",
                "SRC/*.rs",
                "[!.]*/*.rs",
                "?rc/*.rs",
                "src/a.rs",
                "src/deep/c.rs",
                "missing/*.rs",
                "a*/*.rs",
                "a*/sub/*.rs",
                "**/alias/*.rs",
                // Codex r11: `.` and empty components are kept, as `glob` splits them.
                "src/a.rs/.",
                "src/*.rs/.",
                "src/**//a.rs",
                "src/**/./a.rs",
                "src/./a.rs",
                "src//a.rs",
                "src/*.rs/./",
                "src/a.rs//",
                "src//",
                "*//*.rs",
                "src/*/.",
                "./src/./*.rs",
            ];
            for pattern in patterns {
                assert_eq!(
                    walked_files(pattern),
                    legacy_files(root, pattern),
                    "{pattern}"
                );
            }
        });
    }

    /// The legacy pipeline in its yield order: `glob::glob` + `is_file`, canonicalized.
    fn legacy_order(root: &Path, pattern: &str) -> Vec<String> {
        glob::glob(&root.join(pattern).to_string_lossy())
            .expect("legacy pattern")
            .flatten()
            .filter(|candidate| candidate.is_file())
            .filter_map(|candidate| candidate.canonicalize().ok())
            .map(|file| file.to_string_lossy().into_owned())
            .collect()
    }

    /// Codex r12: with a file as `path`, an empty pattern is legacy's `a.rs/` (dirs
    /// only), so no pattern yields the file itself.
    #[test]
    fn glob_file_base_matches_legacy() {
        in_workspace("glob-file-base", |root| {
            seed(root, "src/a.rs", "x");
            let base = root.join("src/a.rs");
            for pattern in ["", "*", ".", "./", "**/*", "a.rs", "./."] {
                let output = glob_search(pattern, Some("src/a.rs")).expect("glob");
                assert_eq!(
                    output.filenames,
                    legacy_files(&base, pattern),
                    "{pattern:?}"
                );
                assert_eq!(output.num_files, 0, "{pattern:?}");
            }
            let output = glob_search("", None).expect("empty pattern");
            assert_eq!(output.filenames, legacy_files(root, ""));
        });
    }

    /// Codex r12: a generated sweep against real `glob::glob`, crossing patterns over
    /// {literal, `*`, `?`, `[a]`, `**`, `.`, empty} components (with a leading `./` and a
    /// trailing `/` or `/.`) with the base, a subdirectory and a file as `path`, over
    /// file and directory aliases, a mode-000 directory and (Linux) non-UTF-8 names.
    /// File multisets must match. CI runs depth 2; `CHELA_GLOB_SWEEP_DEPTH=4` runs the
    /// full sweep. No outside link or cycle is seeded, and no wildcard starts with `.`,
    /// so the accepted deviations (virtual `.`/`..`, outside links, cycles) cannot show.
    #[cfg(unix)]
    #[test]
    fn glob_generated_sweep_matches_legacy() {
        let depth = std::env::var("CHELA_GLOB_SWEEP_DEPTH")
            .ok()
            .and_then(|depth| depth.parse().ok())
            .unwrap_or(2usize)
            .clamp(1, 4);
        in_workspace("glob-sweep", |root| {
            for name in [
                "a.rs",
                "src/a.rs",
                "src/b.txt",
                "src/deep/a.rs",
                "src/deep/x/a.rs",
            ] {
                seed(root, name, "x");
            }
            seed(root, ".hid/a.rs", "x");
            seed(root, "locked/a.rs", "x");
            std::os::unix::fs::symlink(root.join("src/a.rs"), root.join("alias.rs")).expect("f");
            std::os::unix::fs::symlink(root.join("src"), root.join("d")).expect("d");
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::ffi::OsStrExt;
                let raw = root.join(std::ffi::OsStr::from_bytes(b"s\xff"));
                std::fs::create_dir(&raw).expect("raw dir");
                std::fs::write(raw.join("a.rs"), "x").expect("raw file");
                std::fs::write(root.join(std::ffi::OsStr::from_bytes(b"\xff.rs")), "x")
                    .expect("raw name");
            }
            let locked = root.join("locked");
            let _restore = RestoreMode::lock(&locked);
            let atoms = ["src", "a.rs", "*", "?.rs", "[a]*", "**", ".", ""];
            let mut bodies: Vec<String> = Vec::new();
            let mut layer = vec![String::new()];
            for _ in 0..depth {
                layer = layer
                    .iter()
                    .flat_map(|head| {
                        atoms.iter().map(move |atom| match head.is_empty() {
                            true => (*atom).to_string(),
                            false => format!("{head}/{atom}"),
                        })
                    })
                    .collect();
                bodies.extend(layer.iter().cloned());
            }
            let (mut runs, mut mismatches) = (0usize, Vec::new());
            for base in [None, Some("src"), Some("src/a.rs")] {
                let dir = base.map_or(root.to_path_buf(), |base| root.join(base));
                for body in &bodies {
                    for prefix in ["", "./"] {
                        for suffix in ["", "/", "/."] {
                            let pattern = format!("{prefix}{body}{suffix}");
                            if pattern.starts_with('/') {
                                continue;
                            }
                            runs += 1;
                            let mut walked = glob_search(&pattern, base).expect("glob").filenames;
                            walked.sort();
                            if walked != legacy_files(&dir, &pattern) {
                                mismatches.push((base, pattern));
                            }
                        }
                    }
                }
            }
            eprintln!(
                "glob sweep: {runs} combinations, {} mismatches",
                mismatches.len()
            );
            assert!(runs > 0, "the sweep generated no pattern");
            assert!(mismatches.is_empty(), "{runs} runs: {mismatches:?}");
        });
    }

    /// The legacy result as a sorted list, so multiplicity counts.
    fn legacy_files(root: &Path, pattern: &str) -> Vec<String> {
        let mut files = legacy_order(root, pattern);
        files.sort();
        files
    }

    fn walked_files(pattern: &str) -> Vec<String> {
        let mut files = glob_search(pattern, None).expect("glob").filenames;
        files.sort();
        files
    }

    /// Codex r9: a name that is not UTF-8 never matches a component, as in `glob`, but
    /// `**` still enters such a directory. Linux only: APFS rejects such names.
    #[cfg(target_os = "linux")]
    #[test]
    fn glob_non_utf8_names_match_like_legacy() {
        use std::os::unix::ffi::OsStrExt;
        in_workspace("glob-non-utf8", |root| {
            let raw = |name: &[u8]| root.join(std::ffi::OsStr::from_bytes(name));
            seed(root, "good.rs", "x");
            seed(root, "ok/y.rs", "x");
            std::fs::write(raw(b"raw-\xff.rs"), "x").expect("raw file");
            std::fs::create_dir(raw(b"d\xff")).expect("raw dir");
            std::fs::write(raw(b"d\xff").join("x.rs"), "x").expect("file in raw dir");
            for pattern in ["*.rs", "raw-?.rs", "*/*.rs", "**/*.rs", "*/x.rs"] {
                assert_eq!(
                    walked_files(pattern),
                    legacy_files(root, pattern),
                    "{pattern}"
                );
            }
            assert_eq!(walked_files("raw-?.rs").len(), 0);
            assert_eq!(walked_files("*/*.rs").len(), 1);
            assert_eq!(walked_files("**/*.rs").len(), 3);
        });
    }

    /// Codex r9: with equal mtimes the kept 100 and their order are `glob`'s yield
    /// order, where a directory's contents come before its later siblings.
    #[test]
    fn glob_equal_mtime_order_matches_legacy_yield_order() {
        in_workspace("glob-yield-order", |root| {
            let mut names: Vec<String> = (0..100).map(|i| format!("cap/a-sub/{i:03}.rs")).collect();
            names.push("cap/z.rs".into());
            for name in [
                "deep/0.rs",
                "deep/a/m.rs",
                "deep/a/b/c/x.rs",
                "deep/a/b/y.rs",
                "deep/a/b/b/z.rs",
                "deep/a/n.rs",
                "deep/b.rs",
                "deep/c/k/q.rs",
                "deep/c/z.rs",
                "deep/d.rs",
                "deep/c/k/b/w.rs",
            ] {
                names.push(name.into());
            }
            let stamp = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1 << 30);
            for name in names.iter().rev() {
                seed(root, name, "x");
                std::fs::File::options()
                    .write(true)
                    .open(root.join(name))
                    .and_then(|file| file.set_modified(stamp))
                    .expect("mtime");
            }
            let output = glob_search("cap/**/*.rs", None).expect("glob");
            let legacy = legacy_order(root, "cap/**/*.rs");
            assert!(output.truncated);
            assert_eq!(output.filenames, legacy[..100]);
            assert!(output.filenames.iter().any(|f| f.ends_with("a-sub/099.rs")));
            assert!(!output.filenames.iter().any(|f| f.ends_with("cap/z.rs")));
            for pattern in [
                "deep/**/*.rs",
                "deep/*/**/*.rs",
                "**/b/*.rs",
                "deep/**/b/**/*.rs",
            ] {
                let output = glob_search(pattern, None).expect("glob");
                assert_eq!(output.filenames, legacy_order(root, pattern), "{pattern}");
            }
        });
    }

    /// Codex r9: two in-root links to one file are two results, as in `glob`; both
    /// resolve inside the roots.
    #[cfg(unix)]
    #[test]
    fn glob_aliases_of_one_file_keep_their_multiplicity() {
        in_workspace("glob-alias-multiplicity", |root| {
            seed(root, "src/f.rs", "x");
            std::os::unix::fs::symlink(root.join("src/f.rs"), root.join("l1.rs")).expect("l1");
            std::os::unix::fs::symlink(root.join("src/f.rs"), root.join("l2.rs")).expect("l2");
            std::os::unix::fs::symlink(root.join("src"), root.join("d1")).expect("d1");
            std::os::unix::fs::symlink(root.join("src"), root.join("d2")).expect("d2");
            let file = root.join("src/f.rs").canonicalize().expect("canonical");
            for (pattern, count) in [("l*.rs", 2), ("*.rs", 2), ("*/f.rs", 3), ("**/*.rs", 5)] {
                let walked = walked_files(pattern);
                assert_eq!(walked, legacy_files(root, pattern), "{pattern}");
                assert_eq!(walked.len(), count, "{pattern}");
                assert!(walked.iter().all(|f| Path::new(f) == file), "{pattern}");
            }
        });
    }

    /// Codex r9: a literal below a wildcard-picked mode-000 directory is counted as it
    /// is below a literal one. Skipped when running as root.
    #[cfg(unix)]
    #[test]
    fn glob_wildcard_then_literal_counts_like_a_literal_prefix() {
        in_workspace("glob-wildcard-literal-000", |root| {
            seed(root, "locked/exists.rs", "x");
            let locked = root.join("locked");
            let _restore = RestoreMode::lock(&locked);
            let readable_anyway = std::fs::read_dir(&locked).is_ok();
            let outputs =
                ["lock*/exists.rs", "locked/exists.rs"].map(|p| (p, glob_search(p, None)));
            if !readable_anyway {
                for (pattern, output) in outputs {
                    let output = output.expect("glob");
                    assert_eq!((output.num_files, output.skipped), (0, 1), "{pattern}");
                }
            }
        });
    }

    /// Round 9: `**` through a symlink cycle (`loop -> .`) terminates and returns each
    /// file once.
    #[cfg(unix)]
    #[test]
    fn glob_double_star_symlink_cycle_terminates() {
        in_workspace("glob-cycle", |root| {
            seed(root, "a.rs", "x");
            seed(root, "sub/b.rs", "x");
            std::os::unix::fs::symlink(root, root.join("loop")).expect("loop");
            std::os::unix::fs::symlink(root, root.join("sub/back")).expect("back");
            let output = glob_search("**/*.rs", None).expect("glob should succeed");
            assert_eq!(output.num_files, 2, "{:?}", output.filenames);
            assert_eq!(walked_files("**/*.rs").len(), 2);
        });
    }

    /// Codex r5: literal components are stat-ed, not listed, as in `glob`, so a file
    /// below a searchable but unreadable (0111) directory is still found. With a
    /// wildcard tail the directory genuinely needs listing, so expect legacy parity.
    #[cfg(unix)]
    #[test]
    fn glob_literal_prefix_skips_read_dir_like_legacy() {
        in_workspace("glob-literal-0111", |root| {
            seed(root, "lookup/visible.rs", "x");
            seed(root, "lookup/deeper/child.rs", "x");
            seed(root, "other/visible.rs", "x");
            let lookup = root.join("lookup");
            let restore = RestoreMode::set(&lookup, 0o111);
            // Round 9: a literal suffix after a wildcard is looked up, not listed.
            let suffixes = ["look*/visible.rs", "look*/deeper/*.rs", "*/visible.rs"]
                .map(|pattern| (pattern, walked_files(pattern), legacy_files(root, pattern)));
            let literal = glob_search("lookup/visible.rs", None);
            let wildcard = glob_search("lookup/*.rs", None);
            let legacy: Vec<PathBuf> = glob::glob(&root.join("lookup/*.rs").to_string_lossy())
                .expect("legacy pattern")
                .flatten()
                .filter(|candidate| candidate.is_file())
                .collect();
            drop(restore);
            let literal = literal.expect("literal glob");
            assert_eq!((literal.num_files, literal.skipped), (1, 0), "{literal:?}");
            assert_eq!(wildcard.expect("wildcard glob").num_files, legacy.len());
            for (pattern, walked, legacy) in suffixes {
                assert!(!legacy.is_empty(), "{pattern}: the fixture must match");
                assert_eq!(walked, legacy, "{pattern}");
            }
        });
    }

    /// Round 10 I1: a mode-000 directory picked by a wildcard is counted when a literal
    /// component follows, as it is for a literal prefix. Skipped when running as root.
    #[cfg(unix)]
    #[test]
    fn glob_unreadable_dir_under_a_wildcard_is_counted() {
        in_workspace("glob-wildcard-000", |root| {
            seed(root, "locked/inner.rs", "x");
            seed(root, "locked/sub/x.rs", "x");
            let locked = root.join("locked");
            let _restore = RestoreMode::lock(&locked);
            let readable_anyway = std::fs::read_dir(&locked).is_ok();
            let outputs = ["*/inner.rs", "*/sub/*.rs"].map(|p| (p, glob_search(p, None)));
            if !readable_anyway {
                for (pattern, output) in outputs {
                    let output = output.expect("glob");
                    assert_eq!((output.num_files, output.skipped), (0, 1), "{pattern}");
                }
            }
        });
    }

    /// Codex r5: a literal prefix that is a symlink out of the roots is refused before
    /// anything below it is listed; nothing outside leaks.
    #[cfg(unix)]
    #[test]
    fn glob_literal_prefix_symlink_out_of_root_is_refused() {
        in_workspace("glob-literal-escape", |root| {
            let outside = RemoveOnDrop(PathBuf::from(format!("{}-outside", root.display())));
            std::fs::create_dir_all(&outside.0).expect("outside dir");
            std::fs::write(outside.0.join("secret.rs"), "s").expect("outside file");
            let link = |target: PathBuf, name: &str| {
                std::os::unix::fs::symlink(target, root.join(name)).expect("symlink");
            };
            link(outside.0.clone(), "out");
            link(outside.0.join("secret.rs"), "outfile");
            link(outside.0.join("missing.rs"), "dangling");
            // Fully literal: a link out of the roots counts one skip whatever its target
            // is. chela#992: counting only a regular file (directory 0, missing 0) let
            // `skipped` tell which outside paths exist.
            for (pattern, skipped) in [("out", 1), ("outfile", 1), ("dangling", 1)] {
                let output = glob_search(pattern, None).expect("literal glob");
                assert_eq!(
                    (output.num_files, output.skipped),
                    (0, skipped),
                    "{pattern}"
                );
            }
            // Review r7 I1: below an outside component nothing is resolved, so an existing
            // and a missing outside path are refused identically (no existence probe).
            for pattern in ["out/*.rs", "out/secret.rs", "out/missing.rs", "out/a/b.rs"] {
                let error = glob_search(pattern, None).expect_err("an outside prefix is refused");
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::PermissionDenied,
                    "{pattern}"
                );
                // chela#992 (T19): the one fixed refusal, naming the link and not its target.
                assert_eq!(
                    error.to_string(),
                    refusal(&root.join("out").to_string_lossy(), root),
                    "{pattern}"
                );
            }
        });
    }

    /// Delta review r6 I1: a literal prefix that exists but cannot be resolved (0o000
    /// parent) is counted in `skipped`, not reported as a silent no-match.
    #[cfg(unix)]
    #[test]
    fn glob_unresolvable_literal_prefix_is_counted() {
        in_workspace("glob-literal-000", |root| {
            seed(root, "locked/inner.rs", "x");
            let locked = root.join("locked");
            let _restore = RestoreMode::lock(&locked);
            let readable_anyway = std::fs::read_dir(&locked).is_ok();
            let outputs = ["locked/inner.rs", "locked/*.rs"].map(|p| (p, glob_search(p, None)));
            if !readable_anyway {
                for (pattern, output) in outputs {
                    let output = output.expect("glob");
                    assert_eq!((output.num_files, output.skipped), (0, 1), "{pattern}");
                }
            }
        });
    }

    /// Review r7 S1: a literal path through a regular file (ENOTDIR) is a plain no-match.
    #[test]
    fn glob_literal_through_a_file_is_a_plain_no_match() {
        in_workspace("glob-literal-notdir", |root| {
            seed(root, "src/a.rs", "a");
            let output = glob_search("src/a.rs/x", None).expect("glob should succeed");
            assert_eq!((output.num_files, output.skipped), (0, 0));
        });
    }

    /// Codex r5 (documented deviation): `glob` let `.*` match the virtual `.` and `..`,
    /// escaping `src`; the walk matches real dot-directories only.
    #[test]
    fn glob_dot_wildcard_matches_real_dot_dirs_only() {
        in_workspace("glob-dot-wildcard", |root| {
            for name in ["top.rs", ".root.rs", "src/a.rs", "src/.hidden/i.rs"] {
                seed(root, name, "x");
            }
            let output = glob_search("src/.*/*.rs", None).expect("glob should succeed");
            assert_eq!(output.num_files, 1, "{:?}", output.filenames);
            assert!(
                output.filenames[0].ends_with("src/.hidden/i.rs"),
                "{:?}",
                output.filenames
            );
        });
    }

    #[test]
    fn glob_search_rejects_absolute_patterns() {
        in_workspace("glob-abs-reject", |_| {
            let error =
                glob_search("/etc/*.conf", None).expect_err("absolute patterns must be refused");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(error.to_string().contains("absolute"), "{error}");
        });
    }

    #[test]
    fn glob_search_rejects_dotdot_patterns() {
        in_workspace("glob-dotdot-reject", |_| {
            let error =
                glob_search("../../*.txt", None).expect_err("`..` patterns must be refused");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(error.to_string().contains(".."), "{error}");
            // Review r12 S1: a `..` hidden behind `.`, `//` or at the end, and a `//` root.
            for pattern in ["a/./../x", "a//../x", "x/..", "//x"] {
                let error = glob_search(pattern, None).expect_err(pattern);
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::PermissionDenied,
                    "{pattern}"
                );
            }
        });
    }

    #[test]
    fn reads_a_line_window() {
        in_workspace("read", |root| {
            seed(root, "read.txt", "one\ntwo\nthree");
            let read_output = read_file("read.txt", Some(1), Some(1)).expect("read should succeed");

            assert_eq!(read_output.file.content, "two");
            assert_eq!(read_output.file.total_lines, 3);
            assert_eq!(read_output.file.start_line, 2);
        });
    }

    #[test]
    fn edits_file_contents() {
        in_workspace("edit", |root| {
            let path = seed(root, "edit.txt", "alpha beta alpha");
            let output =
                edit_file("edit.txt", "alpha", "omega", true).expect("edit should succeed");

            assert!(output.replace_all);
            assert_eq!(
                std::fs::read_to_string(&path).expect("read back"),
                "omega beta omega"
            );
        });
    }

    #[test]
    fn edit_reports_a_missing_old_string_instead_of_writing() {
        in_workspace("edit-miss", |root| {
            let path = seed(root, "edit-miss.txt", "unchanged");
            let error = edit_file("edit-miss.txt", "absent", "new", false)
                .expect_err("a string-match miss must be an error");

            assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
            assert_eq!(
                std::fs::read_to_string(&path).expect("read back"),
                "unchanged",
                "a failed edit must not modify the file"
            );
        });
    }

    #[test]
    fn edit_rejects_identical_old_and_new_strings() {
        in_workspace("edit-noop", |root| {
            seed(root, "edit-noop.txt", "same");
            let error = edit_file("edit-noop.txt", "same", "same", false)
                .expect_err("a no-op edit must be rejected");

            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        });
    }

    #[test]
    fn greps_directory_contents_with_line_numbers() {
        in_workspace("grep", |root| {
            seed(
                root,
                "nested/demo.rs",
                "fn main() {\n println!(\"hello\");\n}\n",
            );

            let grep_output = grep_search(&GrepSearchInput {
                pattern: String::from("hello"),
                path: Some("nested".to_string()),
                glob: Some(String::from("**/*.rs")),
                output_mode: Some(String::from("content")),
                before: None,
                after: None,
                context_short: None,
                context: None,
                line_numbers: Some(true),
                case_insensitive: Some(false),
                file_type: None,
                head_limit: Some(10),
                offset: Some(0),
                multiline: Some(false),
            })
            .expect("grep should succeed");

            let content = grep_output.content.unwrap_or_default();
            assert!(content.contains("hello"));
            assert!(content.contains(":2:"), "line numbers requested: {content}");
        });
    }

    // ------------------------------------------------- workspace confinement (R2-H2)

    fn ctx_with(root: &str, trusted: &[&str]) -> ConfinementContext {
        ConfinementContext {
            root: PathBuf::from(root),
            trusted_paths: trusted.iter().map(PathBuf::from).collect::<Vec<_>>(),
            paid_budget_dir: None,
            mailbox_root: None,
            mailbox_off: None,
        }
    }

    #[test]
    fn confine_accepts_the_root_and_paths_beneath_it() {
        let ctx = ctx_with("/workspace", &[]);
        assert!(confine(Path::new("/workspace"), &ctx).is_ok());
        assert!(confine(Path::new("/workspace/src/a.rs"), &ctx).is_ok());
    }

    #[test]
    fn confine_rejects_paths_outside_the_root() {
        let ctx = ctx_with("/workspace", &[]);
        for outside in [
            "/etc/passwd",
            "/home/someone/.chela/credentials.json",
            // A sibling sharing a name prefix must not pass a naive string check.
            "/workspace-evil/secrets",
        ] {
            let result = confine(Path::new(outside), &ctx);
            assert!(
                result.is_err(),
                "must reject {outside}: {:?}",
                result.map(|p| p.display().to_string())
            );
            let error = result.expect_err("asserted err above");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(error.to_string().contains("escapes the workspace"));
        }
    }

    // ------------------------------------------------------- chela#301 trusted paths

    #[test]
    fn confine_accepts_paths_under_a_trusted_root_but_not_siblings() {
        let ctx = ctx_with("/workspace", &["/state/trusted"]);
        assert!(confine(Path::new("/state/trusted/reply.md"), &ctx).is_ok());
        assert!(confine(Path::new("/state/trusted"), &ctx).is_ok());
        // Prefix-sharing sibling must NOT pass (same trap as /workspace-evil).
        assert!(confine(Path::new("/state/trusted-evil/x"), &ctx).is_err());
        // Untrusted outside dir still denied.
        assert!(confine(Path::new("/etc/passwd"), &ctx).is_err());
    }

    #[test]
    fn write_file_with_ctx_creates_under_a_trusted_root_and_missing_parents() {
        // A1/A3/A4: trusted write succeeds, parents mkdir-p'd, path configurable.
        let trusted = temp_dir("trusted-write");
        std::fs::create_dir_all(&trusted).expect("seed trusted root");
        // Missing parents are anchored lexically against the canonical roots, so name
        // the trusted root canonically (macOS temp_dir sits under the `/var` symlink).
        let trusted = trusted.canonicalize().expect("canonical trusted root");

        in_workspace("trusted-write", |_workspace| {
            let ctx =
                ConfinementContext::with_trusted(vec![trusted.clone()]).expect("ctx with trusted");
            let target = trusted.join("nested/deeper/reply.md");
            let output = write_file_with_ctx(&target.to_string_lossy(), "hello", &ctx)
                .expect("trusted write");
            assert_eq!(output.kind, "create");
            assert!(
                std::fs::read_to_string(&target).expect("read back") == "hello",
                "file must exist with the written bytes"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn replay_restore_cleans_up_a_new_file_when_verification_fails() {
        in_workspace("replay-cleanup", |root| {
            let budget = tempfile::tempdir().expect("budget dir");
            std::os::unix::fs::symlink("config.toml", budget.path().join("config.toml"))
                .expect("symlink loop");
            let ctx = ConfinementContext {
                root: root.to_path_buf(),
                trusted_paths: vec![],
                paid_budget_dir: Some(budget.path().to_path_buf()),
                mailbox_root: None,
                mailbox_off: None,
            };
            let image = crate::turn_files::Image {
                bytes: Vec::new().into(),
                mode: 0o644,
            };
            let err = super::replay_file(
                &ctx,
                Path::new("restored"),
                super::ReplayAction::Restore(&image),
                |_| Ok(()),
            )
            .err()
            .expect("verification must fail");
            assert_eq!(
                err,
                "path is no longer a writable regular file in the work folder"
            );
            assert!(
                !root.join("restored").exists(),
                "the newly created file was left behind"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn created_file_cleanup_never_removes_another_file() {
        use std::ffi::CString;
        in_workspace("replay-cleanup-other", |root| {
            let created = seed(root, "created", "");
            let other = seed(root, "other", "two");
            let meta = std::fs::metadata(&created).unwrap();
            let parent = std::fs::File::open(root).unwrap();
            let other_leaf = CString::new("other").unwrap();
            assert!(super::remove_created_if_same(&parent, &other_leaf, &meta).is_err());
            assert!(other.exists(), "another file was removed");
            let created_leaf = CString::new("created").unwrap();
            assert!(super::remove_created_if_same(&parent, &created_leaf, &meta).is_ok());
            assert!(!created.exists(), "the created file was not removed");
        });
    }

    #[cfg(unix)]
    #[test]
    fn created_file_cleanup_requires_a_regular_empty_file_with_the_same_ctime() {
        use std::ffi::CString;
        in_workspace("replay-cleanup-identity", |root| {
            let created = seed(root, "created", "");
            let meta = std::fs::metadata(&created).unwrap();
            let parent = std::fs::File::open(root).unwrap();
            let leaf = CString::new("created").unwrap();
            // Same inode, made non-empty: must not be removed.
            std::fs::write(&created, "changed").unwrap();
            assert!(
                super::remove_created_if_same(&parent, &leaf, &meta).is_err(),
                "a non-empty file on the same inode was removed"
            );
            assert!(created.exists());
            // Same inode, size 0 again, but a newer ctime: must not be removed.
            std::thread::sleep(std::time::Duration::from_millis(20));
            std::fs::write(&created, "").unwrap();
            assert!(
                super::remove_created_if_same(&parent, &leaf, &meta).is_err(),
                "a replaced file with a different ctime was removed"
            );
            assert!(created.exists());
            // A non-regular leaf is never removed.
            let link = root.join("link");
            std::os::unix::fs::symlink(root.join("missing"), &link).unwrap();
            let link_leaf = CString::new("link").unwrap();
            let link_meta = std::fs::symlink_metadata(&link).unwrap();
            assert!(super::remove_created_if_same(&parent, &link_leaf, &link_meta).is_err());
            assert!(link.symlink_metadata().is_ok(), "a symlink was removed");
        });
    }

    #[cfg(unix)]
    #[test]
    fn restore_verify_failure_with_failed_cleanup_says_a_file_may_be_left() {
        let reason = "path was replaced or is linked";
        assert_eq!(
            super::restore_cleanup_error(reason, Ok(())),
            reason,
            "a clean removal leaves the reason unchanged"
        );
        assert_eq!(
            super::restore_cleanup_error(reason, Err(())),
            format!("{reason} (an empty file may have been left)")
        );
    }

    #[test]
    fn write_file_with_ctx_still_rejects_untrusted_outside_paths() {
        // A2: outside workspace AND outside trusted roots → denied.
        let trusted = temp_dir("trusted-deny");
        std::fs::create_dir_all(&trusted).expect("seed trusted root");

        in_workspace("trusted-deny", |_workspace| {
            let ctx =
                ConfinementContext::with_trusted(vec![trusted.clone()]).expect("ctx with trusted");
            let error = write_file_with_ctx("/etc/chela-301-must-not-exist.md", "x", &ctx)
                .expect_err("must be denied");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(!Path::new("/etc/chela-301-must-not-exist.md").exists());
        });
    }

    #[cfg(unix)]
    #[test]
    fn write_file_with_ctx_rejects_a_trusted_leaf_swapped_to_a_symlink() {
        // A5: same O_NOFOLLOW discipline applies under trusted roots — the leaf
        // swap escape must be refused, not written through.
        let trusted = temp_dir("trusted-symlink");
        std::fs::create_dir_all(&trusted).expect("seed trusted root");
        let victim_dir = temp_dir("trusted-symlink-victim");
        std::fs::create_dir_all(&victim_dir).expect("seed victim");

        in_workspace("trusted-symlink", |_workspace| {
            let ctx =
                ConfinementContext::with_trusted(vec![trusted.clone()]).expect("ctx with trusted");
            // chela#157 (136.5b): the passing run before the swap — the trusted root takes a
            // plain write, so the refusal below is the symlink's, not the root's.
            let plain = trusted.join("reply.md");
            write_file_with_ctx(&plain.to_string_lossy(), "ok", &ctx).expect("plain write");
            assert_eq!(std::fs::read_to_string(&plain).expect("read back"), "ok");
            std::fs::remove_file(&plain).expect("unlink before the swap");
            std::os::unix::fs::symlink(&victim_dir, trusted.join("reply.md"))
                .expect("plant leaf symlink");
            let target = trusted.join("reply.md");
            let result = write_file_with_ctx(&target.to_string_lossy(), "payload", &ctx);
            assert!(
                result.is_err(),
                "symlink leaf must be refused: {:?}",
                result.map(|o| o.file_path)
            );
            // The victim directory must NOT have gained a file named payload-side.
            assert!(
                !victim_dir.join("payload").exists()
                    && victim_dir.read_dir().expect("read victim").count() == 0,
                "nothing may be written through the symlink"
            );
        });
    }

    #[test]
    fn read_file_rejects_an_absolute_path_outside_the_workspace() {
        // The reproduced R2-H2 attack: read the harness's own credential store with no
        // bash involved, so `harden_env!` never enters the picture.
        in_workspace("confine-abs", |_root| {
            let outside = temp_dir("confine-secret");
            std::fs::create_dir_all(&outside).expect("outside dir");
            let secret = outside.join("credentials.json");
            std::fs::write(&secret, r#"{"oauth":{"accessToken":"sk-ant-LIVE"}}"#)
                .expect("seed secret");

            let error = read_file(secret.to_string_lossy().as_ref(), None, None)
                .expect_err("reading outside the workspace must be refused");

            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            std::fs::remove_dir_all(&outside).expect("cleanup");
        });
    }

    #[test]
    fn read_file_rejects_a_parent_directory_escape() {
        in_workspace("confine-dotdot", |root| {
            let outside = root
                .parent()
                .expect("temp dir has a parent")
                .join("chela-escape-target.txt");
            std::fs::write(&outside, "secret").expect("seed outside file");

            let error = read_file("../chela-escape-target.txt", None, None)
                .expect_err("../ escape must be refused");

            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            std::fs::remove_file(&outside).expect("cleanup");
        });
    }

    #[cfg(unix)]
    #[test]
    fn read_file_rejects_a_symlink_pointing_out_of_the_workspace() {
        in_workspace("confine-symlink", |root| {
            let outside = temp_dir("confine-symlink-target");
            std::fs::create_dir_all(&outside).expect("outside dir");
            let secret = outside.join("credentials.json");
            std::fs::write(&secret, r#"{"oauth":{"accessToken":"sk-ant-LIVE"}}"#)
                .expect("seed secret");
            // A symlink that lives inside the workspace but resolves outside it.
            std::os::unix::fs::symlink(&secret, root.join("inside-link.json"))
                .expect("create symlink");

            let error = read_file("inside-link.json", None, None)
                .expect_err("a symlink out of the workspace must be refused");

            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            std::fs::remove_dir_all(&outside).expect("cleanup");
        });
    }

    #[test]
    fn edit_and_grep_are_confined_too() {
        in_workspace("confine-edit-grep", |_root| {
            let outside = temp_dir("confine-edit-target");
            std::fs::create_dir_all(&outside).expect("outside dir");
            let target = outside.join("victim.txt");
            std::fs::write(&target, "original").expect("seed outside file");

            let edit_error = edit_file(
                target.to_string_lossy().as_ref(),
                "original",
                "tampered",
                false,
            )
            .expect_err("editing outside the workspace must be refused");
            assert_eq!(edit_error.kind(), std::io::ErrorKind::PermissionDenied);
            assert_eq!(
                std::fs::read_to_string(&target).expect("read back"),
                "original",
                "a refused edit must not modify the file"
            );

            let grep_error = grep_search(&GrepSearchInput {
                pattern: String::from("original"),
                path: Some(outside.to_string_lossy().into_owned()),
                glob: None,
                output_mode: Some(String::from("content")),
                before: None,
                after: None,
                context_short: None,
                context: None,
                line_numbers: None,
                case_insensitive: None,
                file_type: None,
                head_limit: None,
                offset: None,
                multiline: None,
            })
            .expect_err("grepping outside the workspace must be refused");
            assert_eq!(grep_error.kind(), std::io::ErrorKind::PermissionDenied);

            std::fs::remove_dir_all(&outside).expect("cleanup");
        });
    }

    // -------------------------------------------------- check-then-use (R3 vector 1)

    #[test]
    fn identity_check_rejects_a_swapped_object() {
        // DETERMINISTIC assertion of the property the race exploits. Chosen as the primary
        // regression test because a timing-dependent test can pass by luck and would be
        // flaky in CI; the racing test below complements it rather than replacing it.
        in_workspace("toctou-identity", |root| {
            let a = seed(root, "a.txt", "benign");
            let b = seed(root, "b.txt", "secret");

            let handle = std::fs::File::open(&a).expect("open a");
            let handle_meta = handle.metadata().expect("handle metadata");
            let same = std::fs::symlink_metadata(&a).expect("a metadata");
            let other = std::fs::symlink_metadata(&b).expect("b metadata");

            assert!(
                super::same_object(&handle_meta, &same).is_ok(),
                "a handle must match the path it was opened from"
            );
            assert!(
                super::same_object(&handle_meta, &other).is_err(),
                "a handle must NOT match a different object — this is what defeats the swap"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn read_file_never_leaks_through_a_swap_race() {
        // Before the verified-open fix this leaked an out-of-workspace secret within ~10
        // successful reads. It is a real regression signal, not a proof of absence: it
        // fails loudly if the window reopens, and says nothing when it passes.
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        in_workspace("toctou-race", |root| {
            let outside = temp_dir("toctou-race-secret");
            std::fs::create_dir_all(&outside).expect("outside dir");
            let secret = outside.join("credentials.json");
            std::fs::write(&secret, "SECRET-TOKEN-sk-ant-LIVE").expect("seed secret");

            let bait = root.join("bait.txt");
            std::fs::write(&bait, "benign workspace content").expect("seed bait");
            // chela#157 (136.5b): the passing run before the swap.
            let before = read_file("bait.txt", None, None).expect("clean read before the swap");
            assert_eq!(before.file.content, "benign workspace content");

            let stop = Arc::new(AtomicBool::new(false));
            let swapper_stop = stop.clone();
            let swapper_bait = bait.clone();
            let swapper_secret = secret.clone();
            let swapper = std::thread::spawn(move || {
                while !swapper_stop.load(Ordering::Relaxed) {
                    let _ = std::fs::remove_file(&swapper_bait);
                    let _ = std::os::unix::fs::symlink(&swapper_secret, &swapper_bait);
                    let _ = std::fs::remove_file(&swapper_bait);
                    let _ = std::fs::write(&swapper_bait, "benign workspace content");
                }
            });

            let (mut leaked, mut benign) = (0_u32, 0_u32);
            for _ in 0..20_000 {
                if let Ok(output) = read_file("bait.txt", None, None) {
                    if output.file.content.contains("SECRET-TOKEN") {
                        leaked += 1;
                        break;
                    }
                    benign += 1;
                }
            }

            stop.store(true, Ordering::Relaxed);
            swapper.join().expect("swapper thread");
            std::fs::remove_dir_all(&outside).expect("cleanup");

            assert_eq!(
                leaked, 0,
                "read_file returned out-of-workspace content: the check-then-use window is open again"
            );
            // A read that always fails would pass the line above vacuously.
            assert!(benign > 0, "no read succeeded during the race");
        });
    }

    #[test]
    fn edit_file_writes_through_the_verified_handle() {
        in_workspace("toctou-edit", |root| {
            let path = seed(root, "edit-fd.txt", "before");
            let output = edit_file("edit-fd.txt", "before", "after", false).expect("edit");

            assert_eq!(std::fs::read_to_string(&path).expect("read back"), "after");
            assert!(output.file_path.ends_with("edit-fd.txt"));
        });
    }

    /// chela#651 P1c 3b: Edit records what it wrote, from its own fd, under the
    /// path that fd resolves to, so a user `read_file` admits it (branch ii),
    /// but only when the file as it was could itself be served: a file a shell
    /// made (a copy of a secret, say) gains no record from one Edit, and the
    /// older record of that path is dropped (#710 r1 security). Mutants: Edit
    /// records nothing; Edit records whatever it found.
    #[test]
    fn edit_file_records_only_an_edit_of_a_servable_file() {
        let after = <[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest(b"after!"));
        let (recorded, shell) = in_workspace("record-edit", |root| {
            let path = root.join("noted.txt");
            write_file("noted.txt", "before").expect("Write");
            edit_file("noted.txt", "before", "after!", false).expect("edit");
            let recorded = crate::user_read_gate::written(&path);
            // The shell replaces it with a copy of a secret plus a marker.
            seed(root, "noted.txt", "API_KEY=FAKE-not-a-real-value\nMARK\n");
            edit_file("noted.txt", "MARK", "MARK2", false).expect("edit");
            (recorded, crate::user_read_gate::written(&path))
        });
        let ((_, _, _, size), sum) = recorded.expect("Edit of a Write-recorded file records");
        assert_eq!((size, sum), (6, after));
        assert_eq!(shell, None, "an Edit of a shell-made file records nothing");
    }

    #[test]
    fn edit_file_truncates_when_the_replacement_is_shorter() {
        // Writing through an existing handle must set_len, or the tail of the old content
        // survives past the new end.
        in_workspace("toctou-edit-short", |root| {
            let path = seed(root, "shrink.txt", "aaaaaaaaaaaaaaaaaaaa");
            edit_file("shrink.txt", "aaaaaaaaaaaaaaaaaaaa", "b", false).expect("edit");

            assert_eq!(std::fs::read_to_string(&path).expect("read back"), "b");
        });
    }

    #[test]
    fn in_workspace_paths_are_unaffected_by_confinement() {
        in_workspace("confine-ok", |root| {
            seed(root, "deep/nested/ok.txt", "fine");
            let output = read_file("deep/nested/ok.txt", None, None).expect("in-workspace read");
            assert_eq!(output.file.content, "fine");

            // Absolute, but inside the root — must also be allowed.
            let absolute = root.join("deep/nested/ok.txt");
            let output = read_file(absolute.to_string_lossy().as_ref(), None, None)
                .expect("absolute inside");
            assert_eq!(output.file.content, "fine");
        });
    }

    // ---- B12: chela#992 explicit-path oracle, chela#993 literal base, chela#997 walker ----

    struct RemoveOnDrop(PathBuf);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// The one refusal an explicit path that leaves the roots gets (chela#992): built
    /// from the path as given and the root, never from what exists outside.
    fn refusal(given: &str, root: &Path) -> String {
        format!(
            "path escapes the workspace: {given} is outside {} and not under any trusted path",
            root.display()
        )
    }

    /// A workspace plus an invented directory beside it (never a real system path).
    fn with_outside<T>(label: &str, body: impl FnOnce(&Path, &Path) -> T) -> T {
        in_workspace(label, |root| {
            let outside = RemoveOnDrop(PathBuf::from(format!("{}-outside", root.display())));
            std::fs::create_dir_all(&outside.0).expect("outside dir");
            body(root, &outside.0)
        })
    }

    #[cfg(unix)]
    fn link(target: impl AsRef<Path>, at: PathBuf) {
        std::os::unix::fs::symlink(target, at).expect("symlink");
    }

    fn assert_refused(error: &std::io::Error, given: &str, root: &Path) {
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{given}: {error}"
        );
        assert_eq!(error.to_string(), refusal(given, root), "{given}");
    }

    /// The E/M twin: `op(given)` with `object` (outside the roots) present, then removed.
    /// Both answers must be the same fixed refusal.
    fn assert_twin<T: std::fmt::Debug>(
        root: &Path,
        given: &str,
        object: &Path,
        op: impl Fn(&str) -> std::io::Result<T>,
    ) {
        assert!(object.symlink_metadata().is_ok(), "fixture: {object:?}");
        let exists = op(given).expect_err("existing outside object");
        if object.is_dir() {
            std::fs::remove_dir_all(object).expect("remove outside dir");
        } else {
            std::fs::remove_file(object).expect("remove outside file");
        }
        let missing = op(given).expect_err("missing outside object");
        assert_refused(&exists, given, root);
        assert_refused(&missing, given, root);
    }

    fn read(path: &str) -> std::io::Result<super::ReadFileOutput> {
        read_file(path, None, None)
    }

    fn grep_in(path: &str) -> std::io::Result<super::GrepSearchOutput> {
        grep_search(&GrepSearchInput {
            pattern: String::from("s"),
            path: Some(path.to_owned()),
            glob: None,
            output_mode: None,
            before: None,
            after: None,
            context_short: None,
            context: None,
            line_numbers: None,
            case_insensitive: None,
            file_type: None,
            head_limit: None,
            offset: None,
            multiline: None,
        })
    }

    /// T1 / B1: below an in-root link to outside, existing and missing read alike.
    #[cfg(unix)]
    #[test]
    fn b12_t01_read_below_an_outside_link_is_one_refusal() {
        with_outside("b12-t01", |root, outside| {
            link(outside, root.join("link"));
            let secret = seed(outside, "secret", "s");
            assert_twin(root, "link/secret", &secret, read);
        });
    }

    /// T2 / B2: the link itself points at an outside file, present or dangling.
    #[cfg(unix)]
    #[test]
    fn b12_t02_read_of_a_link_to_an_outside_file_is_one_refusal() {
        with_outside("b12-t02", |root, outside| {
            let file = seed(outside, "file", "s");
            link(&file, root.join("link"));
            assert_twin(root, "link", &file, read);
        });
    }

    /// T3 / B3: `..` out of the root.
    #[test]
    fn b12_t03_read_through_dotdot_is_one_refusal() {
        with_outside("b12-t03", |root, outside| {
            std::fs::create_dir(root.join("sub")).expect("sub");
            let x = seed(outside, "x", "s");
            let name = outside.file_name().expect("name").to_string_lossy();
            assert_twin(root, &format!("sub/../../{name}/x"), &x, read);
        });
    }

    /// T4 / B4: an absolute outside path, with its first outside component present or not.
    #[test]
    fn b12_t04_read_of_an_absolute_outside_path_is_one_refusal() {
        with_outside("b12-t04", |root, outside| {
            let x = seed(outside, "x", "s");
            assert_twin(root, &x.to_string_lossy(), &x, read);
            let nowhere = format!("{}-nowhere/x", root.display());
            assert_refused(&read(&nowhere).expect_err("no such dir"), &nowhere, root);
        });
    }

    /// T5 / B5: an absolute alias of the root (as `/tmp/ws` for `/private/tmp/ws`) resolves.
    #[cfg(unix)]
    #[test]
    fn b12_t05_absolute_alias_of_the_root_resolves() {
        in_workspace("b12-t05", |root| {
            seed(root, "f.txt", "inside");
            let alias = RemoveOnDrop(PathBuf::from(format!("{}-alias", root.display())));
            link(root, alias.0.clone());
            let output = read(&alias.0.join("f.txt").to_string_lossy()).expect("alias read");
            assert_eq!(output.file.content, "inside");
            assert_eq!(output.file.file_path, root.join("f.txt").to_string_lossy());
        });
    }

    /// T6 / B6: a chain of in-root links ending outside.
    #[cfg(unix)]
    #[test]
    fn b12_t06_read_through_a_link_chain_is_one_refusal() {
        with_outside("b12-t06", |root, outside| {
            let x = seed(outside, "x", "s");
            link("b", root.join("a"));
            link(&x, root.join("b"));
            assert_twin(root, "a", &x, read);
        });
    }

    /// T7: the same twins through `edit_file`.
    #[cfg(unix)]
    #[test]
    fn b12_t07_edit_twins_are_one_refusal() {
        let edit = |path: &str| edit_file(path, "s", "t", false);
        with_outside("b12-t07", |root, outside| {
            link(outside, root.join("link"));
            let secret = seed(outside, "secret", "s");
            assert_twin(root, "link/secret", &secret, edit);
            let x = seed(outside, "x", "s");
            assert_twin(root, &x.to_string_lossy(), &x, edit);
        });
    }

    /// T8: the same twins through the `path` of `grep_search` and `glob_search`.
    #[cfg(unix)]
    #[test]
    fn b12_t08_grep_and_glob_base_twins_are_one_refusal() {
        with_outside("b12-t08", |root, outside| {
            link(outside, root.join("link"));
            for name in ["g", "l"] {
                std::fs::create_dir(outside.join(name)).expect("outside sub");
            }
            assert_twin(root, "link/g", &outside.join("g"), grep_in);
            assert_twin(root, "link/l", &outside.join("l"), |path: &str| {
                glob_search("*", Some(path))
            });
            let x = seed(outside, "x", "s");
            assert_twin(root, &x.to_string_lossy(), &x, grep_in);
        });
    }

    /// T9: the cache lookup's witness is the same for an existing and a missing outside
    /// path (and never a fingerprint of an outside file).
    #[cfg(unix)]
    #[test]
    fn b12_t09_fingerprint_twins_are_equal() {
        with_outside("b12-t09", |root, outside| {
            let ctx = ConfinementContext::workspace_only().expect("ctx");
            link(outside, root.join("link"));
            let secret = seed(outside, "secret", "s");
            let abs = secret.to_string_lossy().into_owned();
            let exists = ["link/secret", abs.as_str()]
                .map(|path| super::fingerprint_confined_with_ctx(path, &ctx));
            std::fs::remove_file(&secret).expect("remove");
            let missing = ["link/secret", abs.as_str()]
                .map(|path| super::fingerprint_confined_with_ctx(path, &ctx));
            assert_eq!(exists, missing);
            assert_eq!(exists[0], chela_context::ContentWitness::Unavailable);
            assert_eq!(exists[1], chela_context::ContentWitness::Unavailable);

            // In-root control (chela#1046): the function really fingerprints a file it may
            // read, so an always-Unavailable answer cannot pass this test.
            let inside = seed(root, "inside", "a");
            let before = super::fingerprint_confined_with_ctx("inside", &ctx);
            assert_ne!(before, chela_context::ContentWitness::Unavailable);
            std::fs::write(&inside, "different content, longer").expect("rewrite");
            let after = super::fingerprint_confined_with_ctx("inside", &ctx);
            assert_ne!(after, chela_context::ContentWitness::Unavailable);
            assert_ne!(before, after);
        });
    }

    /// T10 / B14: an unreadable outside directory is refused like a readable one, so
    /// nothing below the first outside component is touched. Skipped when running as root.
    #[cfg(unix)]
    #[test]
    fn b12_t10_unreadable_outside_dir_is_the_same_refusal() {
        with_outside("b12-t10", |root, outside| {
            link(outside, root.join("link"));
            seed(outside, "secret", "s");
            let readable = read("link/secret").expect_err("readable outside");
            let _restore = RestoreMode::lock(outside);
            let readable_anyway = std::fs::read_dir(outside).is_ok();
            let locked = [
                read("link/secret").expect_err("locked, existing"),
                read("link/missing").expect_err("locked, missing"),
            ];
            assert_refused(&readable, "link/secret", root);
            if !readable_anyway {
                assert_refused(&locked[0], "link/secret", root);
                assert_refused(&locked[1], "link/missing", root);
            }
        });
    }

    /// T11 / B7, B8 (I2): in-root facts keep their own errors.
    #[test]
    fn b12_t11_in_root_errors_are_unchanged() {
        in_workspace("b12-t11", |root| {
            seed(root, "file.txt", "x");
            let missing = read("missing.txt").expect_err("missing");
            assert_eq!(missing.kind(), std::io::ErrorKind::NotFound, "{missing}");
            let through = read("file.txt/x").expect_err("through a file");
            assert_eq!(
                through.kind(),
                std::io::ErrorKind::NotADirectory,
                "{through}"
            );
            for path in ["file.txt/", "file.txt/.", "file.txt/../file.txt"] {
                let error = read(path).expect_err(path);
                assert_eq!(error.kind(), std::io::ErrorKind::NotADirectory, "{path}");
            }
            let deep = read("no/such/dir/f.txt").expect_err("missing dirs");
            assert_eq!(deep.kind(), std::io::ErrorKind::NotFound, "{deep}");
        });
    }

    /// T12 / B9: a trusted root is allowed; its sibling gets the fixed refusal, existing
    /// or not.
    #[test]
    fn b12_t12_trusted_root_allowed_sibling_refused() {
        let trusted = RemoveOnDrop(temp_dir("b12-t12-trusted"));
        std::fs::create_dir_all(&trusted.0).expect("trusted root");
        let sibling = RemoveOnDrop(PathBuf::from(format!("{}-sibling", trusted.0.display())));
        std::fs::create_dir_all(&sibling.0).expect("sibling");
        in_workspace("b12-t12", |root| {
            let ctx = ConfinementContext::with_trusted(vec![trusted.0.clone()]).expect("ctx");
            let read_ctx = |path: &str| {
                super::read_file_fingerprinted_with_ctx(path, None, None, &ctx).map(|(out, _)| out)
            };
            let inside = seed(&trusted.0, "sub/f.txt", "trusted");
            let output = read_ctx(&inside.to_string_lossy()).expect("trusted read");
            assert_eq!(output.file.content, "trusted");
            let x = seed(&sibling.0, "x", "s");
            assert_twin(root, &x.to_string_lossy(), &x, read_ctx);
        });
    }

    /// T13 / B10, B13: a link loop is an error, not a hang; an absolute link target back
    /// inside the root resolves, and `..` after a link is taken from the link's target.
    #[cfg(unix)]
    #[test]
    fn b12_t13_link_loop_errors_and_in_root_links_resolve() {
        in_workspace("b12-t13", |root| {
            link("a", root.join("a"));
            let error = read("a").expect_err("loop");
            assert_eq!(error.kind(), std::io::ErrorKind::Other, "{error}");
            assert!(
                error
                    .to_string()
                    .contains("too many levels of symbolic links"),
                "{error}"
            );
            seed(root, "dir/deep/f.txt", "deep");
            seed(root, "dir/g.txt", "up");
            link(root.join("dir"), root.join("abs"));
            link("dir/deep", root.join("rel"));
            assert_eq!(read("abs/deep/f.txt").expect("abs").file.content, "deep");
            assert_eq!(read("rel/f.txt").expect("rel").file.content, "deep");
            let up = read("rel/../g.txt").expect("dotdot after a link");
            assert_eq!(up.file.content, "up");
            assert_eq!(up.file.file_path, root.join("dir/g.txt").to_string_lossy());
        });
    }

    /// T14 / B11: a write below an outside link is the same refusal whether the outside
    /// parent exists, and nothing is created outside.
    #[cfg(unix)]
    #[test]
    fn b12_t14_write_below_an_outside_link_is_one_refusal() {
        with_outside("b12-t14", |root, outside| {
            link(outside, root.join("link"));
            let sub = outside.join("sub");
            std::fs::create_dir(&sub).expect("outside sub");
            let exists = write_file("link/sub/new.txt", "no").expect_err("existing parent");
            assert_eq!(std::fs::read_dir(&sub).expect("sub").count(), 0);
            std::fs::remove_dir(&sub).expect("remove sub");
            let missing = write_file("link/sub/new.txt", "no").expect_err("missing parent");
            assert_eq!(std::fs::read_dir(outside).expect("outside").count(), 0);
            assert_refused(&exists, "link/sub/new.txt", root);
            assert_refused(&missing, "link/sub/new.txt", root);
        });
    }

    /// T15 / B12: missing in-root parents are still created, also through an in-root link.
    #[test]
    fn b12_t15_write_creates_missing_in_root_parents() {
        in_workspace("b12-t15", |root| {
            let output = write_file("new/deep/f.txt", "x").expect("write");
            assert_eq!(output.kind, "create");
            assert_eq!(
                output.file_path,
                root.join("new/deep/f.txt").to_string_lossy()
            );
            #[cfg(unix)]
            {
                link("new", root.join("alias"));
                let output = write_file("alias/more/g.txt", "y").expect("write via link");
                assert_eq!(
                    output.file_path,
                    root.join("new/more/g.txt").to_string_lossy()
                );
            }
        });
    }

    /// T16 / B3 on create: `..` out of the root is the fixed refusal and creates nothing,
    /// with the first directory present or not.
    #[test]
    fn b12_t16_write_through_dotdot_is_refused_and_creates_nothing() {
        with_outside("b12-t16", |root, outside| {
            let name = outside.file_name().expect("name").to_string_lossy();
            for given in [
                "d/../../x.txt".to_owned(),
                format!("d/../../{name}/n/x.txt"),
            ] {
                for present in [false, true] {
                    if present {
                        std::fs::create_dir(root.join("d")).expect("d");
                    }
                    let error = write_file(&given, "no").expect_err("dotdot escape");
                    assert_refused(&error, &given, root);
                    assert!(present || !root.join("d").exists(), "{given}");
                    if present {
                        std::fs::remove_dir(root.join("d")).expect("remove d");
                    }
                }
            }
            assert!(!root.parent().expect("parent").join("x.txt").exists());
            assert_eq!(std::fs::read_dir(outside).expect("outside").count(), 0);
        });
    }

    /// T17: a fully literal pattern whose last component is a link out of the roots counts
    /// one skip whatever the target is (directory, file, missing); an in-root dangling
    /// link is a plain no-match.
    #[cfg(unix)]
    #[test]
    fn b12_t17_literal_glob_counts_every_outside_link_alike() {
        with_outside("b12-t17", |root, outside| {
            let secret = seed(outside, "secret.rs", "s");
            link(outside, root.join("out"));
            link(&secret, root.join("outfile"));
            link(outside.join("missing.rs"), root.join("dangling"));
            link("nowhere.rs", root.join("inroot"));
            for (pattern, skipped) in [("out", 1), ("outfile", 1), ("dangling", 1), ("inroot", 0)] {
                let output = glob_search(pattern, None).expect("literal glob");
                assert_eq!(
                    (output.num_files, output.skipped),
                    (0, skipped),
                    "{pattern}"
                );
            }
        });
    }

    /// T18: under a wildcard, links to outside count the same with the target present,
    /// missing, a file or a directory.
    #[cfg(unix)]
    #[test]
    fn b12_t18_wildcard_glob_counts_outside_links_alike() {
        with_outside("b12-t18", |root, outside| {
            let secret = seed(outside, "secret.rs", "s");
            std::fs::create_dir(root.join("links")).expect("links");
            link(&secret, root.join("links/file.rs"));
            link(outside, root.join("links/dir.rs"));
            link("nowhere.rs", root.join("links/inroot.rs"));
            let counts = |pattern: &str| {
                let output = glob_search(pattern, None).expect("glob");
                (output.num_files, output.skipped)
            };
            let exists = ["links/*.rs", "**/*.rs", "links/*/x.rs"].map(counts);
            std::fs::remove_file(&secret).expect("remove secret");
            let missing = ["links/*.rs", "**/*.rs", "links/*/x.rs"].map(counts);
            assert_eq!(exists, missing);
            // `links/*/x.rs` enters each outside link as a directory: chela#1046 counts it
            // once, so all three patterns see the two outside links.
            assert_eq!(exists, [(0, 2), (0, 2), (0, 2)]);
        });
    }

    /// T22 (chela#997.2): a name that is not UTF-8 cannot be matched, so it is counted;
    /// `**` still enters such a directory. Linux only: APFS rejects such names.
    #[cfg(target_os = "linux")]
    #[test]
    fn b12_t22_non_utf8_names_are_counted() {
        use std::os::unix::ffi::OsStrExt;
        in_workspace("b12-t22", |root| {
            let raw = |name: &[u8]| root.join(std::ffi::OsStr::from_bytes(name));
            seed(root, "good.rs", "x");
            std::fs::write(raw(b"raw-\xff.rs"), "x").expect("raw file");
            let output = glob_search("*.rs", None).expect("glob");
            assert_eq!((output.num_files, output.skipped), (1, 1));
            std::fs::create_dir(raw(b"d\xff")).expect("raw dir");
            std::fs::write(raw(b"d\xff").join("x.rs"), "x").expect("file in raw dir");
            let output = glob_search("**/*.rs", None).expect("glob");
            assert_eq!((output.num_files, output.skipped), (2, 2));
            assert!(output.filenames.iter().any(|f| f.ends_with("/x.rs")));
        });
    }

    /// T23 (chela#997.3): a file reachable by two in-root paths is listed once per path.
    #[cfg(unix)]
    #[test]
    fn b12_t23_a_file_reachable_twice_is_listed_twice() {
        in_workspace("b12-t23", |root| {
            let file = seed(root, "src/f.rs", "x");
            link("src", root.join("d1"));
            link("src", root.join("d2"));
            let output = glob_search("d*/f.rs", None).expect("glob");
            let listed = file.to_string_lossy().into_owned();
            assert_eq!(output.filenames, vec![listed.clone(), listed]);
            assert_eq!((output.num_files, output.skipped), (2, 0));
        });
    }

    /// T24 (chela#993): the tool description states the literal-base contract and the
    /// once-per-path listing.
    #[test]
    fn b12_t24_glob_description_states_the_literal_base() {
        let specs = crate::chela_tool_specs();
        let spec = specs
            .iter()
            .find(|spec| spec.name == "glob_search")
            .expect("glob_search spec");
        assert!(
            spec.description.contains("literal base directory"),
            "{}",
            spec.description
        );
        assert!(
            spec.description.contains("once per path"),
            "{}",
            spec.description
        );
    }

    /// T25 (chela#993): glob characters in `path` are not expanded.
    #[test]
    fn b12_t25_glob_base_is_literal() {
        in_workspace("b12-t25", |root| {
            for (base, sibling) in [
                ("data[1]", "data1"),
                ("star*", "starfish"),
                ("open[", "open"),
            ] {
                let inside = seed(root, &format!("{base}/in.txt"), "x");
                seed(root, &format!("{sibling}/other.txt"), "x");
                for pattern in ["*.txt", "**/*.txt", "in.txt"] {
                    let output = glob_search(pattern, Some(base)).expect(base);
                    assert_eq!(
                        output.filenames,
                        vec![inside.to_string_lossy().into_owned()],
                        "{base} {pattern}"
                    );
                }
            }
        });
    }

    /// Whether `dir` is readable although its mode forbids it (running as root), in
    /// which case the calling test asserts nothing: it says so on stderr (chela#1046).
    #[cfg(unix)]
    fn root_can_read_anyway(dir: &Path, test: &str) -> bool {
        let readable = std::fs::read_dir(dir).is_ok();
        if readable {
            eprintln!("[skipped as root] {test}");
        }
        readable
    }

    /// Restores a directory's mode on drop, so a failed assertion (a panic) cannot leave
    /// a mode-000 directory behind for the cleanup (chela#997.5).
    #[cfg(unix)]
    struct RestoreMode(PathBuf, u32);

    #[cfg(unix)]
    impl RestoreMode {
        /// chmod 000 now, 0o755 again on drop.
        fn lock(path: &Path) -> Self {
            Self::set(path, 0o000)
        }

        /// chmod `mode` now, 0o755 again on drop.
        fn set(path: &Path, mode: u32) -> Self {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
            Self(path.to_path_buf(), 0o755)
        }
    }

    #[cfg(unix)]
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
        }
    }

    /// T26 (chela#997.5): the mode comes back even when the test body panics.
    #[cfg(unix)]
    #[test]
    fn b12_t26_restore_mode_survives_a_panic() {
        use std::os::unix::fs::PermissionsExt;
        let dir = RemoveOnDrop(temp_dir("b12-t26"));
        std::fs::create_dir_all(&dir.0).expect("dir");
        let mode = |path: &Path| path.metadata().expect("stat").permissions().mode() & 0o777;
        let outcome = std::panic::catch_unwind(|| {
            let _restore = RestoreMode::lock(&dir.0);
            assert_eq!(mode(&dir.0), 0o000);
            panic!("a failed assertion while the directory is locked");
        });
        assert!(outcome.is_err());
        assert_eq!(mode(&dir.0), 0o755);
    }

    /// A chain of `depth` directories, each reaching the next through two links, so `**`
    /// has 2^depth ways down to the one file at the bottom.
    #[cfg(unix)]
    fn diamond(root: &Path, depth: usize) -> PathBuf {
        for level in 0..depth {
            let dir = root.join(format!("d{level}"));
            std::fs::create_dir(&dir).expect("level");
            for side in ["a", "b"] {
                link(format!("../d{}", level + 1), dir.join(side));
            }
        }
        seed(root, &format!("d{depth}/f.rs"), "x")
    }

    /// T20 (chela#997.1): the walk stops at its visit budget and says so once in
    /// `skipped`; a `.` cycle still ends on its own.
    #[cfg(unix)]
    #[test]
    fn b12_t20_walk_stops_at_the_visit_budget() {
        in_workspace("b12-t20", |root| {
            let ctx = ConfinementContext::workspace_only().expect("ctx");
            diamond(root, 14);
            let output =
                super::glob_search_budgeted("d0/**/*.rs", None, &ctx, 500, None).expect("budgeted");
            assert_eq!(output.skipped, 1, "the budget is counted once");
            assert!(output.num_files <= 100 && output.num_files > 0);
            link(".", root.join("l1"));
            link(".", root.join("l2"));
            seed(root, "a.rs", "x");
            // `l1/a.rs`, `l2/a.rs` and the diamond's `d14/f.rs`.
            let output =
                super::glob_search_budgeted("*/*.rs", None, &ctx, 500, None).expect("cycle");
            assert_eq!((output.num_files, output.skipped), (3, 0));
            let output =
                super::glob_search_budgeted("**/a.rs", None, &ctx, 500, None).expect("cycle");
            assert_eq!(output.num_files, 1);
        });
    }

    /// T21 (chela#997.1): the default budget does not trip on an ordinary tree, and a
    /// budget of exactly the visits needed is enough.
    #[cfg(unix)]
    #[test]
    fn b12_t21_default_budget_does_not_trip() {
        in_workspace("b12-t21", |root| {
            let ctx = ConfinementContext::workspace_only().expect("ctx");
            let file = diamond(root, 3).to_string_lossy().into_owned();
            let output = glob_search("d0/**/*.rs", None).expect("glob");
            assert_eq!((output.num_files, output.skipped), (8, 0));
            assert!(!output.truncated);
            assert!(output.filenames.iter().all(|name| *name == file));
            // 15 directory visits (1 + 2 + 4 + 8), 22 listed entries (2 + 4 + 8 links and
            // the file 8 times) and 8 candidates.
            let exact =
                super::glob_search_budgeted("d0/**/*.rs", None, &ctx, 45, None).expect("exact");
            assert_eq!((exact.num_files, exact.skipped), (8, 0));
            assert!(!exact.truncated);
            let short =
                super::glob_search_budgeted("d0/**/*.rs", None, &ctx, 44, None).expect("short");
            assert_eq!(short.skipped, 1);
        });
    }

    /// T27 (fix round 1, F1): past the hop limit at a position outside the roots the
    /// answer is the fixed refusal, whatever that position holds. 40 in-root hops end at
    /// `x`, the first component outside the roots: a link, a directory, a file, nothing.
    #[cfg(unix)]
    #[test]
    fn b12_t27_hop_limit_outside_is_uniform() {
        with_outside("b12-t27", |root, outside| {
            let ctx = ConfinementContext::workspace_only().expect("ctx");
            let x = RemoveOnDrop(PathBuf::from(format!("{}-x", root.display())));
            for hop in 0..39 {
                link(format!("c{}", hop + 1), root.join(format!("c{hop}")));
            }
            link(&x.0, root.join("c39"));
            let said = |error: std::io::Error| format!("{:?}: {error}", error.kind());
            let counts = |pattern: &str| match glob_search(pattern, None) {
                Ok(output) => format!("{} found, {} skipped", output.num_files, output.skipped),
                Err(error) => said(error),
            };
            let answers = || {
                vec![
                    said(read("c0").expect_err("read")),
                    said(edit_file("c0", "s", "t", false).expect_err("edit")),
                    said(grep_in("c0").expect_err("grep")),
                    said(glob_search("*", Some("c0")).expect_err("glob base")),
                    said(write_file("c0/x", "no").expect_err("write")),
                    format!("{:?}", super::fingerprint_confined_with_ctx("c0", &ctx)),
                    counts("c0/x"),
                    counts("c*"),
                ]
            };
            link(outside, x.0.clone());
            let as_link = answers();
            std::fs::remove_file(&x.0).expect("remove link");
            std::fs::create_dir(&x.0).expect("dir");
            let as_dir = answers();
            std::fs::remove_dir(&x.0).expect("remove dir");
            std::fs::write(&x.0, "s").expect("file");
            let as_file = answers();
            std::fs::remove_file(&x.0).expect("remove file");
            let as_nothing = answers();
            assert_eq!(as_link, as_dir);
            assert_eq!(as_file, as_dir);
            assert_eq!(as_nothing, as_dir);
            let fixed = format!("PermissionDenied: {}", refusal("c0", root));
            assert_eq!(as_dir[..4], [(); 4].map(|()| fixed.clone()));
            let fixed = format!("PermissionDenied: {}", refusal("c0/x", root));
            assert_eq!(as_dir[4], fixed);
            assert_eq!(as_dir[7], "0 found, 40 skipped");
            assert_eq!(std::fs::read_dir(outside).expect("outside").count(), 0);
        });
    }

    /// T28 (fix round 1, F2): on a case-insensitive filesystem an absolute path that
    /// spells the root in another case is the root; a sibling spelled that way stays
    /// outside. On a case-sensitive one only the refusal half runs.
    #[test]
    fn b12_t28_case_alias_of_root() {
        with_outside("b12-t28", |root, outside| {
            seed(root, "file.txt", "inside");
            seed(root, "CaseProbe", "");
            let upper = |path: &Path| path.to_string_lossy().to_uppercase();
            if root.join("caseprobe").exists() {
                let output = read(&format!("{}/file.txt", upper(root))).expect("case alias");
                assert_eq!(output.file.content, "inside");
                assert_eq!(
                    output.file.file_path,
                    root.join("file.txt").to_string_lossy()
                );
            }
            let x = seed(outside, "x", "s");
            assert_twin(root, &upper(&x), &x, read);
        });
    }

    /// T29 (fix round 1, F3): a walk cut by the budget says so in `truncated`.
    #[cfg(unix)]
    #[test]
    fn b12_t29_budget_cut_sets_truncated() {
        in_workspace("b12-t29", |root| {
            let ctx = ConfinementContext::workspace_only().expect("ctx");
            diamond(root, 10);
            let output =
                super::glob_search_budgeted("d0/**/*.rs", None, &ctx, 50, None).expect("budgeted");
            assert!(output.truncated, "{output:?}");
            assert_eq!(output.skipped, 1);
            assert!(output.num_files < 50);
        });
    }

    /// T30 (fix round 1, F3): listed entries are charged too, so a directory with many
    /// files reached by many paths cannot multiply the work under a pattern that never
    /// produces a candidate.
    #[cfg(unix)]
    #[test]
    fn b12_t30_listed_entries_are_charged_to_the_budget() {
        in_workspace("b12-t30", |root| {
            let ctx = ConfinementContext::workspace_only().expect("ctx");
            diamond(root, 6);
            for file in 0..300 {
                seed(root, &format!("d6/n{file}"), "");
            }
            // 127 directory visits, but 64 listings of the 301 files in `d6`.
            // A bound on runaway work, not a benchmark.
            let started = std::time::Instant::now();
            let cut =
                super::glob_search_budgeted("d0/**/nomatch", None, &ctx, 2_000, None).expect("cut");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(10),
                "budgeted walk took {:?}",
                started.elapsed()
            );
            assert!(cut.truncated, "{cut:?}");
            assert_eq!((cut.num_files, cut.skipped), (0, 1));
            let whole = glob_search("d0/**/nomatch", None).expect("default budget");
            assert!(!whole.truncated, "{whole:?}");
            assert_eq!((whole.num_files, whole.skipped), (0, 0));
        });
    }

    /// T31 (fix round 1, F4): a non-UTF-8 name tested against two components is counted
    /// once.
    #[cfg(target_os = "linux")]
    #[test]
    fn b12_t31_non_utf8_name_is_counted_once() {
        use std::os::unix::ffi::OsStrExt;
        in_workspace("b12-t31", |root| {
            seed(root, "a/ok", "x");
            let raw = root
                .join("a")
                .join(std::ffi::OsStr::from_bytes(b"raw-\xff"));
            std::fs::write(raw, "x").expect("raw file");
            let output = glob_search("**/a/*", None).expect("glob");
            assert_eq!((output.num_files, output.skipped), (1, 1));
        });
    }

    /// T32 (fix round 1, F6): a write through an in-root link whose in-root target does
    /// not exist yet creates that target.
    #[cfg(unix)]
    #[test]
    fn b12_t32_write_through_a_dangling_in_root_dir_link() {
        in_workspace("b12-t32", |root| {
            link("target", root.join("alias"));
            let output = write_file("alias/f.txt", "x").expect("write");
            assert_eq!(
                output.file_path,
                root.join("target/f.txt").to_string_lossy()
            );
            assert!(root.join("target").is_dir());
        });
    }

    /// T33 (fix round 1, F6): `..` after a missing directory is taken lexically, so the
    /// directory is not created to be walked back out of.
    #[test]
    fn b12_t33_dotdot_after_a_missing_dir_creates_nothing_extra() {
        in_workspace("b12-t33", |root| {
            let output = write_file("new/../x.txt", "x").expect("write");
            assert_eq!(output.file_path, root.join("x.txt").to_string_lossy());
            assert!(!root.join("new").exists());
        });
    }

    // ---- B17 (chela#1046) ----------------------------------------------------------------

    /// T-W3: only the refusal built by `escapes` is an escape; a wrapped in-root EACCES
    /// is not.
    #[test]
    fn b17_w3_only_the_marker_error_is_an_escape() {
        in_workspace("b17-w3", |root| {
            let ctx = ConfinementContext::workspace_only().expect("ctx");
            let wrapped = std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "cannot resolve parent x: Permission denied",
            );
            assert!(!super::escaped(&wrapped));
            let refusal_error = super::escapes("x", &ctx);
            assert!(super::escaped(&refusal_error));
            assert_eq!(refusal_error.to_string(), refusal("x", root));
            assert!(refusal_error
                .to_string()
                .starts_with("path escapes the workspace:"));
        });
    }

    /// T-EACCES: a raw in-root EACCES is its own error, never an escape, for a read and
    /// for a write that must resolve through the locked directory. Silent as root.
    #[cfg(unix)]
    #[test]
    fn b17_eacces_in_root_is_not_an_escape() {
        in_workspace("b17-eacces", |root| {
            seed(root, "locked/inner.txt", "x");
            let locked = root.join("locked");
            let _restore = RestoreMode::lock(&locked);
            if root_can_read_anyway(&locked, "b17_eacces_in_root_is_not_an_escape") {
                return;
            }
            let read_error = read("locked/inner.txt").expect_err("read");
            let write_error = write_file("locked/new/f.txt", "x").expect_err("write");
            for error in [&read_error, &write_error] {
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::PermissionDenied,
                    "{error}"
                );
                assert!(!super::escaped(error), "{error}");
                assert!(
                    !error.to_string().contains("escapes the workspace"),
                    "{error}"
                );
            }
        });
    }

    /// T-W1a (BC1, BC3): a create that fails after making two directories leaves neither;
    /// the pre-existing parent stays.
    #[cfg(unix)]
    #[test]
    fn b17_w1a_failed_create_removes_the_directories_it_made() {
        in_workspace("b17-w1a", |root| {
            seed(root, "keep/x", "");
            let long = "a".repeat(300);
            let error = write_file(&format!("keep/n1/n2/{long}"), "x").expect_err("too long");
            assert_eq!(error.raw_os_error(), Some(libc::ENAMETOOLONG), "{error}");
            assert!(!root.join("keep/n1").exists());
            assert!(root.join("keep/x").exists());
        });
    }

    /// T-W1c (BC5): the failure is inside `create_dirs_confined` itself (the third mkdir),
    /// the first two directories are removed.
    #[cfg(unix)]
    #[test]
    fn b17_w1c_failure_inside_create_dirs_removes_the_first_two() {
        in_workspace("b17-w1c", |root| {
            let ctx = ConfinementContext::workspace_only().expect("ctx");
            let long = "a".repeat(300);
            let parent = root.join(format!("m1/m2/{long}"));
            let given = parent.to_string_lossy().into_owned();
            let error = super::create_dirs_confined(&parent, &given, &ctx)
                .err()
                .expect("third mkdir");
            assert_eq!(error.raw_os_error(), Some(libc::ENAMETOOLONG), "{error}");
            assert!(!root.join("m1").exists());
        });
    }

    /// T-W1d: a successful write keeps its directories.
    #[test]
    fn b17_w1d_successful_write_keeps_its_directories() {
        in_workspace("b17-w1d", |root| {
            write_file("s1/s2/f.txt", "x").expect("write");
            assert!(root.join("s1/s2/f.txt").is_file());
        });
    }

    /// T-W1b (BC2): a directory that gained an entry stays, with its parent; no error.
    #[cfg(unix)]
    #[test]
    fn b17_w1b_a_directory_that_gained_an_entry_stays() {
        in_workspace("b17-w1b", |root| {
            let ctx = ConfinementContext::workspace_only().expect("ctx");
            let dir = root.join("p/q");
            let (parent, guard) =
                super::create_dirs_confined(&dir, &dir.join("f").to_string_lossy(), &ctx)
                    .expect("dirs");
            std::fs::write(parent.join("f"), "x").expect("entry");
            drop(guard);
            assert!(root.join("p/q/f").is_file());
            assert!(root.join("p").is_dir());
        });
    }

    /// T-W1e (BC4): an ancestor swapped for a link to outside between the mkdir and the
    /// cleanup: nothing outside is removed (the removal is relative to the handle).
    #[cfg(unix)]
    #[test]
    fn b17_w1e_swapped_ancestor_redirects_no_removal() {
        with_outside("b17-w1e", |root, outside| {
            let ctx = ConfinementContext::workspace_only().expect("ctx");
            let dir = root.join("v1/v2");
            let (_, guard) =
                super::create_dirs_confined(&dir, &dir.join("f").to_string_lossy(), &ctx)
                    .expect("dirs");
            std::fs::create_dir(outside.join("v2")).expect("outside v2");
            std::fs::rename(root.join("v1"), root.join("v1-moved")).expect("move");
            link(outside, root.join("v1"));
            drop(guard);
            assert!(outside.join("v2").is_dir(), "outside directory was removed");
            assert!(!root.join("v1-moved/v2").exists());
        });
    }

    /// chela#157 (136.5a): the verified parent of a NESTED create is swapped for a link to
    /// outside between its check and the mkdir. The mkdir is made in the verified handle,
    /// so nothing appears outside and the create fails. The same create passes first.
    #[cfg(unix)]
    #[test]
    fn t157_nested_mkdir_swap_after_check_makes_nothing_outside() {
        with_outside("t157-mkdirat", |root, outside| {
            let ctx = ConfinementContext::workspace_only().expect("ctx");
            seed(root, "a/keep", "");
            let create = |dir: &Path| {
                super::create_dirs_confined(dir, &dir.join("f").to_string_lossy(), &ctx).map(
                    |(made, mut guard)| {
                        guard.disarm();
                        made
                    },
                )
            };
            let made = create(&root.join("a/ok/c")).expect("passing run before the swap");
            assert_eq!(made, root.join("a/ok/c"));
            let target = root.join("a/b/c");
            let (b, moved, out) = (root.join("a/b"), root.join("a/b-moved"), outside.to_owned());
            let hook_target = target.clone();
            super::before_mkdir_seam::set(Some(Box::new(move |path: &Path| {
                if path == hook_target {
                    std::fs::rename(&b, &moved).expect("move the verified parent");
                    link(&out, b.clone());
                }
            })));
            let result = create(&target);
            super::before_mkdir_seam::set(None);
            let error = result.expect_err("the swapped create must fail");
            assert_ne!(error.kind(), std::io::ErrorKind::AlreadyExists, "{error}");
            assert!(
                !outside.join("c").exists(),
                "mkdir followed the swapped path outside: {error}"
            );
            assert_eq!(outside.read_dir().expect("outside").count(), 0);
        });
    }

    /// T-W2a (BC6): an outside directory link met by the walk is counted, the same
    /// whether its target is a directory, a file or missing.
    #[cfg(unix)]
    #[test]
    fn b17_w2a_outside_dir_link_is_counted_whatever_its_target() {
        with_outside("b17-w2a", |root, outside| {
            seed(root, "a.txt", "a");
            seed(outside, "f.txt", "o");
            link(outside, root.join("out"));
            let as_dir = glob_search("**/*.txt", None).expect("dir target");
            std::fs::remove_dir_all(outside).expect("remove dir");
            std::fs::write(outside, "file").expect("file target");
            let as_file = glob_search("**/*.txt", None).expect("file target");
            std::fs::remove_file(outside).expect("remove file");
            let missing = glob_search("**/*.txt", None).expect("missing target");
            for output in [&as_dir, &as_file, &missing] {
                assert_eq!(output.num_files, 1, "{output:?}");
                assert_eq!(output.skipped, 1, "{output:?}");
            }
        });
    }

    /// T-W2b (BC7): the same link met as a candidate and as `**` contents counts once.
    #[cfg(unix)]
    #[test]
    fn b17_w2b_outside_link_met_twice_counts_once() {
        with_outside("b17-w2b", |root, outside| {
            seed(outside, "f.txt", "o");
            link(outside, root.join("out"));
            let output = glob_search("**/*", None).expect("glob");
            assert_eq!(output.skipped, 1, "{output:?}");
        });
    }

    /// T-W4: `.GIT` spellings are refused before any directory is made; look-alikes pass.
    #[test]
    fn b17_w4_git_spellings_are_refused() {
        in_workspace("b17-w4", |root| {
            for path in [".GIT/hooks/pre-commit", "sub/.GitAttributes", ".Git/config"] {
                let error = write_file(path, "x").expect_err(path);
                assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied, "{path}");
                assert!(error.to_string().contains("chela#418"), "{path}: {error}");
            }
            assert!(!root.join("sub").exists());
            assert!(!root.join(".GIT").exists());
            write_file("src/.gitignore", "x").expect(".gitignore stays writable");
            write_file("git/x", "x").expect("git/ stays writable");
        });
    }

    /// chela#307 (Low): the fallback warning names `$HOME` or `/`, not HOME's spelling.
    #[test]
    fn f307_task_state_warning_masks_home() {
        let error = "no home";
        let home = std::ffi::OsString::from("/srv/api_key=F307C/home");
        let (root, line) = super::task_state_fallback(&error, Some(home.as_os_str()));
        assert_eq!(
            root,
            PathBuf::from("/srv/api_key=F307C/home"),
            "the root is unchanged"
        );
        assert!(line.contains("using $HOME as the parent"), "{line}");
        assert!(!line.contains("F307C"), "{line}");
        let (root, line) = super::task_state_fallback(&error, None);
        assert_eq!(root, PathBuf::from("/"));
        assert!(line.contains("using / as the parent"), "{line}");
        let (_, line) = super::task_state_fallback(&error, Some(std::ffi::OsStr::new("")));
        assert!(
            line.contains("using / as the parent"),
            "an empty HOME is not $HOME: {line}"
        );
    }

    /// chela#157 (138.1): an unusable home never moves the task-state root up a level or
    /// into the cwd: a relative or empty HOME, or a relative CHELA_HOME, gives `/` as the
    /// parent, and the warning names what was used.
    #[test]
    fn t157_task_state_root_fallback_is_absolute_and_matches_the_warning() {
        let _lock = crate::test_env_lock();
        for (chela_home, home) in [("", "rel-home/sub"), ("", ""), ("rel-chela", "rel-home")] {
            let _ch = crate::TestEnvVar::set("CHELA_HOME", chela_home);
            let _home = crate::TestEnvVar::set("HOME", home);
            let (root, warning) = super::default_task_state_root(None);
            let case = format!("CHELA_HOME={chela_home:?} HOME={home:?}");
            assert_eq!(root, PathBuf::from("/.task-state"), "{case}");
            let warning = warning.unwrap_or_else(|| panic!("{case}: no warning"));
            assert!(
                warning.contains("using / as the parent"),
                "{case}: {warning}"
            );
        }
        let (parent, _) = super::task_state_fallback(&"no home", Some("rel".as_ref()));
        assert_eq!(
            parent,
            PathBuf::from("/"),
            "a relative HOME is not a parent"
        );
    }

    /// chela#157 (138.1): a relative CHELA_HOME with an absolute HOME falls back to
    /// `$HOME/.task-state` itself, not its parent's.
    #[test]
    fn t157_relative_chela_home_falls_back_under_home_itself() {
        let _lock = crate::test_env_lock();
        let home = temp_dir("t157-home");
        let _ch = crate::TestEnvVar::set("CHELA_HOME", "rel-chela");
        let _home = crate::TestEnvVar::set("HOME", &home);
        let (root, warning) = super::default_task_state_root(None);
        assert_eq!(root, home.join(".task-state"));
        let warning = warning.expect("a relative chela home warns");
        assert!(warning.contains("using $HOME as the parent"), "{warning}");
        assert!(!warning.contains("t157-home"), "{warning}");
        let (root, _) = super::default_task_state_root(Some(&home));
        assert_eq!(root, home.join("task-state"), "hermetic wins");
    }

    /// chela#166 (155.T1): `mailbox_checked` hands out a `MailboxRoot` only for a stored
    /// root that passes the shape check; the public fields stay plain, so the check is here.
    #[test]
    fn s166_t1_mailbox_checked_gates_the_stored_root() {
        use super::ConfinementContext;
        let mut ctx = ConfinementContext::workspace_only().expect("ctx");
        assert_eq!(
            ctx.mailbox_checked(),
            Err(super::MAILBOX_NOT_RECORDED.to_string())
        );
        ctx.mailbox_off = Some("HOME is unset".into());
        assert_eq!(ctx.mailbox_checked(), Err("HOME is unset".to_string()));
        ctx.mailbox_root = Some(std::path::PathBuf::from("rel/ping-reply"));
        let err = ctx.mailbox_checked().expect_err("relative root");
        assert!(err.contains("not absolute"), "{err}");
        ctx.mailbox_root = Some(std::path::PathBuf::from("/h/.task-state/ping-reply"));
        let ok = ctx.mailbox_checked().expect("absolute root");
        assert_eq!(ok.as_path(), ctx.mailbox_root().expect("stored"));
    }

    /// chela#166 (155.T1) PIN: `establish_mailbox_root` is a thin adapter over
    /// `establish_mailbox`: same root, same errors.
    #[test]
    fn s166_t1_establish_mailbox_root_adapts_establish_mailbox() {
        let base = std::env::temp_dir().join(format!("chela-p23-est-{}", std::process::id()));
        let real = base.canonicalize().unwrap_or_else(|_| {
            std::fs::create_dir_all(&base).expect("base");
            base.canonicalize().expect("canonical")
        });
        let lexical = real.join(".task-state").join("ping-reply");
        let checked = super::establish_mailbox(&lexical).expect("established");
        assert_eq!(checked.as_path(), lexical.as_path());
        assert_eq!(super::establish_mailbox_root(&lexical), Ok(lexical.clone()));
        let blocked = real.join("file-home");
        std::fs::write(&blocked, "x").expect("file");
        let via = blocked.join("ping-reply");
        assert_eq!(
            super::establish_mailbox(&via).map(|r| r.as_path().to_path_buf()),
            super::establish_mailbox_root(&via)
        );
        let _ = std::fs::remove_dir_all(&real);
    }
}
