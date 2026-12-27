//! chela#865: the `transcript_path` a compaction hook receives.
//!
//! The fleet PreCompact gate reads `transcript_path` to save the last
//! user/assistant text turns before compaction rewrites history. Claude Code
//! hands it its own transcript; chela has none on disk, so this module writes
//! a short-lived snapshot in Claude Code's JSONL shape for one compaction
//! attempt:
//!
//! ```text
//! {"type":"user","message":{"role":"user","content":[{"type":"text","text":"…"}]}}
//! ```
//!
//! - Only text blocks of user and assistant messages are written. Tool-use
//!   and tool-result blocks and system messages never are, because tool
//!   output is where secrets live. User-role text the harness itself injects
//!   (a previous compaction summary, background-agent notices, PostCompact
//!   output) is text, so it is written.
//! - The snapshot is bounded: the last [`MAX_MESSAGES`] messages, each text
//!   capped at [`MAX_TEXT_BYTES`], the whole file at most [`MAX_FILE_BYTES`],
//!   whole lines only.
//! - It is private: mode 0600, in a 0700 directory owned by this user,
//!   created with `O_EXCL | O_NOFOLLOW`, under a name unique to this attempt.
//! - It does not outlive the attempt: [`SnapshotGuard`] unlinks it on drop,
//!   which covers every return path of `compact_with`, and also an unwind.
//!   A process killed mid-hook cannot run the guard, so every write first
//!   sweeps snapshots older than [`STALE_SECS`] from the directory.
//!
//! Every failure degrades to "no transcript" (the hook sees `""`) and is
//! returned as `Err(reason)` so the caller reports it (chela#986 R1: the
//! `compact_transcript_unavailable` notice). A snapshot is never a reason to
//! block or fail a compaction.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use chela_context::{ContentBlock, ConversationMessage, MessageRole};

/// Most recent messages considered. The gate keeps the last 16 turns.
pub const MAX_MESSAGES: usize = 64;
/// Cap on one text block, cut at a char boundary. The gate keeps 1500 chars.
pub const MAX_TEXT_BYTES: usize = 16 * 1024;
/// Cap on the whole file. Oldest lines are dropped first; lines are never split.
pub const MAX_FILE_BYTES: usize = 256 * 1024;

/// A leftover snapshot older than this is swept on the next write. No hook
/// runs this long, so a live attempt's file is never swept.
pub const STALE_SECS: u64 = 24 * 60 * 60;

/// Owns one snapshot file and removes it on drop.
#[derive(Debug)]
pub struct SnapshotGuard {
    path: String,
}

impl SnapshotGuard {
    /// The absolute path handed to the hook as `transcript_path`.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl Drop for SnapshotGuard {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                chela_transport::feprintln!(
                    "[chela] WARNING: could not remove compact transcript {}: {e}",
                    self.path
                );
            }
        }
    }
}

/// The JSONL lines the snapshot holds, oldest first, already bounded.
/// Empty when the recent messages hold no user/assistant text.
#[must_use]
pub fn snapshot_lines(messages: &[ConversationMessage]) -> Vec<String> {
    let start = messages.len().saturating_sub(MAX_MESSAGES);
    let mut lines: Vec<String> = Vec::new();
    let mut total = 0usize;
    for msg in messages[start..].iter().rev() {
        let role = match msg.role {
            MessageRole::User => "user",
            MessageRole::Assistant => "assistant",
            MessageRole::System | MessageRole::Tool => continue,
        };
        let content: Vec<serde_json::Value> = msg
            .blocks
            .iter()
            .filter_map(|b| match b {
                ContentBlock::Text { text } if !text.trim().is_empty() => {
                    Some(serde_json::json!({"type": "text", "text": cap_text(text)}))
                }
                ContentBlock::Text { .. }
                | ContentBlock::Reasoning { .. }
                | ContentBlock::ToolUse { .. }
                | ContentBlock::ToolResult { .. }
                | ContentBlock::Image(_) => None,
            })
            .collect();
        if content.is_empty() {
            continue;
        }
        let line = serde_json::json!({
            "type": role,
            "message": {"role": role, "content": content},
        })
        .to_string();
        if total + line.len() + 1 > MAX_FILE_BYTES {
            break;
        }
        total += line.len() + 1;
        lines.push(line);
    }
    lines.reverse();
    lines
}

fn cap_text(text: &str) -> &str {
    if text.len() <= MAX_TEXT_BYTES {
        return text;
    }
    let mut end = MAX_TEXT_BYTES;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// `[A-Za-z0-9._-]`, at most 64 chars, never empty: the session id is
/// chela's own, but it still goes into a file name.
fn file_stem(session_id: &str) -> String {
    let s: String = session_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    if s.is_empty() || s.chars().all(|c| c == '.') {
        "session".to_string()
    } else {
        s
    }
}

/// Write the snapshot for one compaction attempt. `Ok(None)`: nothing to
/// write (no user/assistant text). `Err(reason)`: the write failed and the
/// hooks get `transcript_path=""`; the caller reports it. Never panics.
pub fn write_snapshot(
    dir: &Path,
    session_id: &str,
    messages: &[ConversationMessage],
) -> Result<Option<SnapshotGuard>, String> {
    let lines = snapshot_lines(messages);
    if lines.is_empty() {
        return Ok(None);
    }
    write_lines(dir, session_id, &lines)
        .map(Some)
        .map_err(|e| format!("not written under {}: {e}", dir.display()))
}

/// Remove `*.jsonl` regular files older than [`STALE_SECS`] — left behind by
/// a process that died before its guard ran. Best effort: an entry that
/// cannot be read or removed is left for the next sweep.
fn sweep_stale(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let old = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age.as_secs() > STALE_SECS);
        if meta.is_file() && old {
            if let Err(e) = std::fs::remove_file(&path) {
                chela_transport::feprintln!(
                    "[chela] WARNING: could not sweep stale compact transcript {}: {e}",
                    path.display()
                );
            }
        }
    }
}

fn write_lines(dir: &Path, session_id: &str, lines: &[String]) -> std::io::Result<SnapshotGuard> {
    private_dir(dir)?;
    sweep_stale(dir);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let path: PathBuf = dir.join(format!(
        "{}-{}-{nanos}.jsonl",
        file_stem(session_id),
        std::process::id()
    ));
    let Some(path_str) = path.to_str().map(str::to_string) else {
        return Err(std::io::Error::other("path is not UTF-8"));
    };
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&path)?;
    // The guard exists from here on, so a failed write still removes the file.
    let guard = SnapshotGuard { path: path_str };
    let mut body = lines.join("\n");
    body.push('\n');
    file.write_all(body.as_bytes())?;
    file.flush()?;
    Ok(guard)
}

/// Create `dir` (0700) if missing; refuse a symlink, a non-directory, or a
/// directory another user owns; tighten our own directory to 0700.
fn private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(std::io::Error::other("not a real directory (symlink?)"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: geteuid has no preconditions and cannot fail.
        let me = unsafe { libc::geteuid() };
        if meta.uid() != me {
            return Err(std::io::Error::other("directory is owned by another user"));
        }
        if meta.mode() & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool_use() -> ConversationMessage {
        ConversationMessage::assistant(vec![ContentBlock::ToolUse {
            id: "t1".into(),
            name: "bash".into(),
            input: "{\"command\":\"cat secret\"}".into(),
        }])
    }

    fn sample() -> Vec<ConversationMessage> {
        vec![
            ConversationMessage::system_text("system prompt"),
            ConversationMessage::user_text("hello there"),
            tool_use(),
            ConversationMessage::assistant(vec![ContentBlock::Text {
                text: "hi, done".into(),
            }]),
        ]
    }

    /// The fleet gate's parser (prp-framework psak-precompact.sh / goko
    /// precompact.sh), ported line for line: a line counts as a turn when
    /// `type` is user/assistant, its text blocks joined by `\n` are non-empty
    /// after strip, and the text does not start with `<`.
    fn gate_turns(file: &str) -> Vec<(String, String)> {
        let mut turns = Vec::new();
        for line in file.lines() {
            let Ok(d) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            let role = d["type"].as_str().unwrap_or("").to_string();
            let c = &d["message"]["content"];
            let text = if let Some(s) = c.as_str() {
                s.to_string()
            } else if let Some(arr) = c.as_array() {
                arr.iter()
                    .filter(|x| x["type"] == "text")
                    .map(|x| x["text"].as_str().unwrap_or(""))
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                String::new()
            };
            let text = text.trim().to_string();
            if (role == "user" || role == "assistant") && !text.is_empty() && !text.starts_with('<')
            {
                turns.push((role, text));
            }
        }
        turns
    }

    #[test]
    fn snapshot_parses_with_the_gate_autosave_logic() {
        let dir = tempfile::tempdir().unwrap();
        let guard = write_snapshot(dir.path(), "s-1", &sample())
            .unwrap()
            .expect("written");
        let body = std::fs::read_to_string(guard.path()).unwrap();
        let turns = gate_turns(&body);
        assert_eq!(
            turns,
            vec![
                ("user".to_string(), "hello there".to_string()),
                ("assistant".to_string(), "hi, done".to_string())
            ]
        );
    }

    #[test]
    fn line_shape_is_byte_exact() {
        let lines = snapshot_lines(&[ConversationMessage::user_text("a \"q\"")]);
        assert_eq!(
            lines,
            vec![
                r#"{"message":{"content":[{"text":"a \"q\"","type":"text"}],"role":"user"},"type":"user"}"#
                    .to_string()
            ]
        );
    }

    #[test]
    fn tool_blocks_are_excluded() {
        let lines = snapshot_lines(&sample());
        let all = lines.join("\n");
        assert!(
            !all.contains("secret") && !all.contains("tool_use"),
            "{all}"
        );
        assert!(!all.contains("system prompt"), "{all}");
        assert_eq!(lines.len(), 2);
    }

    #[test]
    fn bounded_to_last_64_messages_and_256_kib() {
        let many: Vec<_> = (0..200)
            .map(|i| ConversationMessage::user_text(format!("msg {i}")))
            .collect();
        let lines = snapshot_lines(&many);
        assert_eq!(lines.len(), MAX_MESSAGES);
        assert!(lines[0].contains("msg 136") && lines[63].contains("msg 199"));

        let big: Vec<_> = (0..40)
            .map(|i| ConversationMessage::user_text(format!("{i}{}", "é".repeat(20_000))))
            .collect();
        let lines = snapshot_lines(&big);
        let bytes: usize = lines.iter().map(|l| l.len() + 1).sum();
        assert!(bytes <= MAX_FILE_BYTES, "{bytes}");
        assert!(!lines.is_empty());
        for l in &lines {
            serde_json::from_str::<serde_json::Value>(l).expect("whole line");
        }
        assert!(lines.last().unwrap().contains("\"39"), "newest kept");
    }

    #[test]
    fn empty_or_tool_only_session_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(write_snapshot(dir.path(), "s", &[]).unwrap().is_none());
        assert!(write_snapshot(dir.path(), "s", &[tool_use()])
            .unwrap()
            .is_none());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn file_is_0600_in_a_0700_dir_and_removed_on_drop() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("compact-transcripts");
        let guard = write_snapshot(&dir, "../../etc/passwd", &sample())
            .unwrap()
            .expect("written");
        let path = PathBuf::from(guard.path());
        assert_eq!(path.parent().unwrap(), dir);
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("....etcpasswd-"), "{name}");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir), 0o700);
        drop(guard);
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_too_open_dir_is_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("t");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _g = write_snapshot(&dir, "s", &sample())
            .unwrap()
            .expect("written");
        let m = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_dir() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = write_snapshot(&link, "s", &sample()).expect_err("refused");
        assert!(err.contains("not a real directory"), "{err}");
        assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0);
    }

    #[test]
    fn two_attempts_get_distinct_files() {
        let dir = tempfile::tempdir().unwrap();
        let a = write_snapshot(dir.path(), "s", &sample()).unwrap().unwrap();
        let b = write_snapshot(dir.path(), "s", &sample()).unwrap().unwrap();
        assert_ne!(a.path(), b.path());
    }

    /// chela#986 R1: a file a killed process left behind is swept on the
    /// next write; a fresh one and a non-snapshot file are kept.
    #[test]
    fn stale_leftovers_are_swept_on_the_next_write() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("s-1-1.jsonl");
        let fresh = dir.path().join("s-2-2.jsonl");
        let other = dir.path().join("keep.txt");
        for p in [&old, &fresh, &other] {
            std::fs::write(p, "x").unwrap();
        }
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(STALE_SECS + 60);
        for p in [&old, &other] {
            std::fs::File::options()
                .write(true)
                .open(p)
                .unwrap()
                .set_modified(past)
                .unwrap();
        }
        let _g = write_snapshot(dir.path(), "s", &sample())
            .unwrap()
            .expect("written");
        assert!(!old.exists(), "stale snapshot swept");
        assert!(fresh.exists(), "a live attempt's file is kept");
        assert!(other.exists(), "only *.jsonl is swept");
    }

    #[test]
    fn file_stem_never_empty_or_dots_only() {
        assert_eq!(file_stem(""), "session");
        assert_eq!(file_stem(".."), "session");
        assert_eq!(file_stem("ab/c d"), "abcd");
    }
}
