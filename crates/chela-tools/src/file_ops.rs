//! File primitives behind the `read_file`, `edit_file`, and `grep_search` tools.
//!
//! Derived from claw-code `runtime/file_ops.rs` (550 LOC). `write_file` and
//! `glob_search` are DELETED — v0 ships five tools (read/edit/bash/grep/done)
//! and neither is one of them. Everything kept is byte-identical to upstream
//! apart from the deletions. See PATCHES.md.

use chela_context::{ContentWitness, FileFingerprint};
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};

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
    #[serde(rename = "originalFile")]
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
/// The INSERT side is different and stricter — see [`read_file_fingerprinted`].
#[must_use]
pub fn fingerprint_confined(path: &str) -> ContentWitness {
    let now_nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    match open_confined(path) {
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
pub fn read_file_fingerprinted(
    path: &str,
    offset: Option<usize>,
    limit: Option<usize>,
) -> io::Result<(ReadFileOutput, ContentWitness)> {
    let (mut file, absolute_path) = open_confined(path)?;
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
pub fn read_file(
    path: &str,
    offset: Option<usize>,
    limit: Option<usize>,
) -> io::Result<ReadFileOutput> {
    read_file_fingerprinted(path, offset, limit).map(|(output, _)| output)
}

pub fn edit_file(
    path: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> io::Result<EditFileOutput> {
    // Read AND write through one verified handle. Re-opening by path to write would
    // reintroduce the same check-then-use gap this function just closed for the read.
    let (mut file, absolute_path) = open_confined_for_write(path)?;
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
    file.seek(io::SeekFrom::Start(0))?;
    file.set_len(0)?;
    file.write_all(updated.as_bytes())?;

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

pub fn grep_search(input: &GrepSearchInput) -> io::Result<GrepSearchOutput> {
    // An explicit path is confined by `normalize_path`; the default is the workspace root
    // itself, canonicalized so the walk below stays inside it.
    let base_path = input
        .path
        .as_deref()
        .map(normalize_path)
        .transpose()?
        .map_or_else(workspace_root, Ok)?;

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

    for file_path in collect_search_files(&base_path)? {
        if !matches_optional_filters(&file_path, glob_filter.as_ref(), file_type) {
            continue;
        }

        // Verified read: the walk stays inside the confined root, but each individual
        // open still has to prove the handle is the object the path named.
        let Some(file_contents) = read_confined_file(&file_path) else {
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
    })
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

fn make_patch(original: &str, updated: &str) -> Vec<StructuredPatchHunk> {
    let mut lines = Vec::new();
    for line in original.lines() {
        lines.push(format!("-{line}"));
    }
    for line in updated.lines() {
        lines.push(format!("+{line}"));
    }

    vec![StructuredPatchHunk {
        old_start: 1,
        old_lines: original.lines().count(),
        new_start: 1,
        new_lines: updated.lines().count(),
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

/// Resolve `path` and refuse anything that escapes the workspace.
///
/// Upstream only canonicalized, with no confinement, because Claude Code gates file
/// access through a permission engine. chela's v0 permission stub allows everything, so a
/// model could call `read_file` with an absolute path and read anything the process could
/// — including its own credential store (PR #20 review R2-H2, reproduced). Confinement
/// therefore has to sit at the primitive until the v1 policy engine takes over.
///
/// Canonicalizing before the check is what makes `../` escapes and out-of-workspace
/// symlinks fail closed: both resolve to a real path outside the root.
fn normalize_path(path: &str) -> io::Result<PathBuf> {
    let root = workspace_root()?;
    let candidate = if Path::new(path).is_absolute() {
        PathBuf::from(path)
    } else {
        root.join(path)
    };
    confine_to_workspace(&candidate.canonicalize()?, &root)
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
fn open_confined(path: &str) -> io::Result<(File, PathBuf)> {
    let checked = normalize_path(path)?;
    let file = File::open(&checked)?;
    verify_handle_matches_path(&file, &checked)?;
    Ok((file, checked))
}

/// Same guarantee as [`open_confined`], for a read-write handle.
fn open_confined_for_write(path: &str) -> io::Result<(File, PathBuf)> {
    let checked = normalize_path(path)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&checked)?;
    verify_handle_matches_path(&file, &checked)?;
    Ok((file, checked))
}

/// Confirm `file` is the same filesystem object that `expected` names, and that `expected`
/// still resolves inside the workspace.
///
/// Both halves matter. If the final component was swapped for a symlink out between the
/// check and the open, the handle points outside and re-resolution catches it; if it was
/// swapped and then restored, the handle and the path disagree on inode.
fn verify_handle_matches_path(file: &File, expected: &Path) -> io::Result<()> {
    // Re-resolve: an attacker may have changed what `expected` means since the check.
    let root = workspace_root()?;
    let recanonical = expected.canonicalize()?;
    confine_to_workspace(&recanonical, &root)?;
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
fn read_confined_file(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    verify_handle_matches_path(&file, path).ok()?;
    let mut buffer = String::new();
    let mut file = file;
    file.read_to_string(&mut buffer).ok()?;
    Some(buffer)
}

/// Reject a already-canonicalized path that lies outside `root`.
fn confine_to_workspace(canonical: &Path, root: &Path) -> io::Result<PathBuf> {
    if canonical == root || canonical.starts_with(root) {
        return Ok(canonical.to_path_buf());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "path escapes the workspace: {} is outside {}",
            canonical.display(),
            root.display()
        ),
    ))
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{confine_to_workspace, edit_file, grep_search, read_file, GrepSearchInput};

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

        let outcome = body(&root);

        std::env::set_current_dir(previous).expect("restore cwd");
        if std::fs::remove_dir_all(&root).is_err() {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let _ = std::fs::remove_dir_all(&root);
        }
        outcome
    }

    fn seed(root: &Path, name: &str, contents: &str) -> PathBuf {
        let path = root.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("parent dir");
        }
        std::fs::write(&path, contents).expect("seed file");
        path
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

    #[test]
    fn confine_accepts_the_root_and_paths_beneath_it() {
        let root = Path::new("/workspace");
        assert!(confine_to_workspace(root, root).is_ok());
        assert!(confine_to_workspace(Path::new("/workspace/src/a.rs"), root).is_ok());
    }

    #[test]
    fn confine_rejects_paths_outside_the_root() {
        let root = Path::new("/workspace");
        for outside in [
            "/etc/passwd",
            "/home/someone/.chela/credentials.json",
            // A sibling sharing a name prefix must not pass a naive string check.
            "/workspace-evil/secrets",
        ] {
            let error =
                confine_to_workspace(Path::new(outside), root).expect_err("must reject {outside}");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(error.to_string().contains("escapes the workspace"));
        }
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

            let mut leaked = 0_u32;
            for _ in 0..20_000 {
                if let Ok(output) = read_file("bait.txt", None, None) {
                    if output.file.content.contains("SECRET-TOKEN") {
                        leaked += 1;
                        break;
                    }
                }
            }

            stop.store(true, Ordering::Relaxed);
            swapper.join().expect("swapper thread");
            std::fs::remove_dir_all(&outside).expect("cleanup");

            assert_eq!(
                leaked, 0,
                "read_file returned out-of-workspace content: the check-then-use window is open again"
            );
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
}
