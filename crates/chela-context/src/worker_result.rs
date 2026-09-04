//! chela#412 Phase 1 — `WorkerResult` schema, atomic file write, size caps.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

pub const WORKER_RESULT_SCHEMA: u32 = 1;

pub const SUMMARY_MAX: usize = 500;
pub const DECISIONS_MAX: usize = 5;
pub const PENDING_MAX: usize = 10;
pub const ITEM_MAX: usize = 120;

pub const BRANCH_MAX: usize = 200;
pub const HEAD_MAX: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerStatus {
    Completed,
    Stopped,
    Failed,
    ContextExhausted,
    Error,
}

impl WorkerStatus {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
            Self::ContextExhausted => "context_exhausted",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitState {
    pub branch: String,
    pub head: String,
    pub dirty: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CostSummary {
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub usd: Option<f64>,
}

impl CostSummary {
    pub const ZERO: Self = Self {
        input_tokens: 0,
        output_tokens: 0,
        usd: None,
    };
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkerResult {
    pub schema: u32,
    pub task_id: String,
    pub session_id: Option<String>,
    pub status: WorkerStatus,
    pub exit_reason: String,
    pub exit_code: i32,
    pub summary: String,
    pub artifacts: Vec<String>,
    pub decisions: Vec<String>,
    pub pending: Vec<String>,
    pub git: Option<GitState>,
    pub chain_depth: u32,
    pub context_pct_at_exit: u8,
    pub cost: CostSummary,
    pub duration_secs: f64,
    pub truncated: bool,
    pub persisted: bool,
}

pub fn truncate_at_char_boundary(s: &str, max: usize) -> (&str, bool) {
    if s.chars().count() <= max {
        return (s, false);
    }
    let end = s.char_indices().nth(max).map_or(s.len(), |(idx, _)| idx);
    (&s[..end], true)
}

fn cap_vec(v: &mut Vec<String>, max_len: usize, max_item: usize) -> bool {
    let mut cut = v.len() > max_len;
    v.truncate(max_len);
    for item in v.iter_mut() {
        let (s, c) = truncate_at_char_boundary(item, max_item);
        if c {
            *item = s.to_string();
            cut = true;
        }
    }
    cut
}

fn sanitize_git_field(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'))
        .collect()
}

pub struct NewResult<'a> {
    pub status: WorkerStatus,
    pub exit_reason: &'a str,
    pub exit_code: i32,
    pub summary: String,
    pub session_id: Option<String>,
    pub pending: Vec<String>,
    pub ctx_pct: u8,
    pub cost: CostSummary,
    pub duration_secs: f64,
    pub prompt: &'a str,
    pub cwd: &'a str,
}

impl WorkerResult {
    #[must_use]
    pub fn new_capped(r: NewResult<'_>) -> Self {
        Self {
            schema: WORKER_RESULT_SCHEMA,
            task_id: task_id_for(r.prompt, r.cwd),
            session_id: r.session_id,
            status: r.status,
            exit_reason: r.exit_reason.to_string(),
            exit_code: r.exit_code,
            summary: r.summary,
            artifacts: vec![],
            decisions: vec![],
            pending: r.pending,
            git: git_state_from_cwd(&std::env::current_dir().unwrap_or_default()),
            chain_depth: 0,
            context_pct_at_exit: r.ctx_pct,
            cost: r.cost,
            duration_secs: r.duration_secs,
            truncated: false,
            persisted: false,
        }
        .capped()
    }

    #[must_use]
    pub fn capped(mut self) -> Self {
        let (s, cut) = truncate_at_char_boundary(&self.summary, SUMMARY_MAX);
        if cut {
            self.summary = s.to_string();
            self.truncated = true;
        }

        if cap_vec(&mut self.decisions, DECISIONS_MAX, ITEM_MAX) {
            self.truncated = true;
        }
        if cap_vec(&mut self.pending, PENDING_MAX, ITEM_MAX) {
            self.truncated = true;
        }

        if let Some(ref mut git) = self.git {
            let sanitized_branch = sanitize_git_field(&git.branch);
            let (s, cut) = truncate_at_char_boundary(&sanitized_branch, BRANCH_MAX);
            if cut || sanitized_branch.len() != git.branch.len() {
                self.truncated = true;
            }
            git.branch = s.to_string();

            let sanitized_head = sanitize_git_field(&git.head);
            let (s, cut) = truncate_at_char_boundary(&sanitized_head, HEAD_MAX);
            if cut || sanitized_head.len() != git.head.len() {
                self.truncated = true;
            }
            git.head = s.to_string();
        }

        self
    }

    pub fn to_json_string(&self) -> std::io::Result<String> {
        serde_json::to_string_pretty(self).map_err(std::io::Error::other)
    }

    pub fn write_atomic(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write;
        let json = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        let file_name = path
            .file_name()
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no file name")
            })?
            .to_string_lossy();
        let tmp = path.with_file_name(format!("{file_name}.{}.tmp", std::process::id()));

        let create_and_write = |p: &Path| -> std::io::Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(p)?;
            f.write_all(json.as_bytes())?;
            drop(f);
            std::fs::rename(p, path)
        };

        match create_and_write(&tmp) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = std::fs::remove_file(&tmp);
                create_and_write(&tmp).inspect_err(|_| {
                    let _ = std::fs::remove_file(&tmp);
                })
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }
}

pub fn git_state_from_cwd(cwd: &std::path::Path) -> Option<GitState> {
    let mut dir = std::fs::canonicalize(cwd).ok()?;
    while !dir.join(".git").exists() {
        if !dir.pop() {
            return None;
        }
    }
    let sd_arg = format!("safe.directory={}", dir.to_string_lossy());
    let run = |a: &[&str]| -> Option<String> {
        let o = std::process::Command::new("git")
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                &sd_arg,
                "--no-optional-locks",
            ])
            .args(a)
            .current_dir(cwd)
            .output()
            .ok()?;
        o.status
            .success()
            .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    Some(GitState {
        branch: run(&["rev-parse", "--abbrev-ref", "HEAD"])?,
        head: run(&["rev-parse", "--short", "HEAD"])?,
        dirty: None,
    })
}

pub fn task_id_for(prompt: &str, cwd: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prompt.as_bytes());
    hasher.update(b"\0");
    hasher.update(cwd.as_bytes());
    let digest = hasher.finalize();
    digest[..6]
        .iter()
        .fold(String::with_capacity(12), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_result() -> WorkerResult {
        WorkerResult {
            schema: WORKER_RESULT_SCHEMA,
            task_id: "abc123def456".to_string(),
            session_id: Some("s_test".to_string()),
            status: WorkerStatus::Completed,
            exit_reason: "done".to_string(),
            exit_code: 0,
            summary: "short summary".to_string(),
            artifacts: vec![],
            decisions: vec![],
            pending: vec![],
            git: Some(GitState {
                branch: "main".to_string(),
                head: "abc123f".to_string(),
                dirty: None,
            }),
            chain_depth: 0,
            context_pct_at_exit: 30,
            cost: CostSummary {
                input_tokens: 100,
                output_tokens: 50,
                usd: Some(0.01),
            },
            duration_secs: 10.0,
            truncated: false,
            persisted: false,
        }
    }

    #[test]
    fn caps_truncate_and_set_flag() {
        let mut r = sample_result();
        r.summary = "x".repeat(600);
        r.decisions = vec!["d".repeat(200); 7];
        r.pending = vec!["p".repeat(200); 15];

        let capped = r.capped();
        assert!(capped.truncated);
        assert!(capped.summary.chars().count() <= SUMMARY_MAX);
        assert!(capped.decisions.len() <= DECISIONS_MAX);
        assert!(capped.pending.len() <= PENDING_MAX);
        for d in &capped.decisions {
            assert!(d.chars().count() <= ITEM_MAX);
        }
        for p in &capped.pending {
            assert!(p.chars().count() <= ITEM_MAX);
        }
    }

    #[test]
    fn no_truncation_when_under_limits() {
        let r = sample_result();
        let capped = r.clone().capped();
        assert!(!capped.truncated);
        assert_eq!(r.summary, capped.summary);
    }

    #[test]
    fn git_branch_capped_and_sanitized() {
        let mut r = sample_result();
        let long_dirty_branch: String = std::iter::repeat_with(|| "a/<b> c\nd")
            .flat_map(|s| s.chars())
            .take(4000)
            .collect();
        r.git = Some(GitState {
            branch: long_dirty_branch,
            head: "abc".to_string(),
            dirty: None,
        });

        let capped = r.capped();
        assert!(capped.truncated);
        let git = capped.git.unwrap();
        assert!(git.branch.chars().count() <= BRANCH_MAX);
        assert!(git
            .branch
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-')));
    }

    #[test]
    fn git_branch_all_disallowed_chars_becomes_empty() {
        let mut r = sample_result();
        r.git = Some(GitState {
            branch: "\u{1F600}\u{0001}\u{0002}".to_string(),
            head: "abc".to_string(),
            dirty: None,
        });

        let capped = r.capped();
        assert!(capped.truncated);
        let git = capped.git.unwrap();
        assert_eq!(git.branch, "");
    }

    #[test]
    fn task_id_deterministic_and_12_hex() {
        let id1 = task_id_for("hello", "/tmp");
        let id2 = task_id_for("hello", "/tmp");
        assert_eq!(id1, id2);
        assert_eq!(id1.len(), 12);
        assert!(id1.chars().all(|c| c.is_ascii_hexdigit()));

        let id3 = task_id_for("different", "/tmp");
        assert_ne!(id1, id3);
    }

    #[test]
    fn write_atomic_round_trip_and_no_tmp_residue() {
        let dir = std::env::temp_dir().join(format!("chela-wr-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("result.json");

        let r = sample_result();
        r.write_atomic(&path).unwrap();

        let content = std::fs::read_to_string(&path).unwrap();
        let loaded: WorkerResult = serde_json::from_str(&content).unwrap();
        assert_eq!(loaded, r);

        let tmp_files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(tmp_files.is_empty(), "tmp files should be cleaned up");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_file_mode_is_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("chela-wr-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("result.json");

        sample_result().write_atomic(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "file mode should be 0600, got {mode:o}");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_symlink_at_tmp_path_not_followed() {
        let dir = std::env::temp_dir().join(format!("chela-wr-symlink-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("result.json");
        let target = dir.join("should_not_be_written");
        std::fs::write(&target, "original").unwrap();

        let tmp_name = format!("result.json.{}.tmp", std::process::id());
        let tmp_path = dir.join(&tmp_name);
        std::os::unix::fs::symlink(&target, &tmp_path).unwrap();

        sample_result().write_atomic(&path).unwrap();

        let target_content = std::fs::read_to_string(&target).unwrap();
        assert_eq!(
            target_content, "original",
            "symlink target should not be modified"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_atomic_missing_parent_dir_errors() {
        let path = std::path::PathBuf::from("/nonexistent-dir-chela-test/result.json");
        let err = sample_result().write_atomic(&path);
        assert!(err.is_err());
        assert!(
            !std::path::Path::new("/nonexistent-dir-chela-test").exists(),
            "should not create parent directory"
        );
    }

    #[test]
    fn utf8_multibyte_summary_truncates_on_char_boundary() {
        let mut r = sample_result();
        r.summary = "日本語".repeat(200);
        let capped = r.capped();
        assert!(capped.truncated);
        assert!(capped.summary.chars().count() <= SUMMARY_MAX);
        assert!(capped.summary.is_char_boundary(capped.summary.len()));
    }

    #[test]
    fn pending_overflow_truncates_and_sets_flag() {
        let mut r = sample_result();
        r.pending = (0..15).map(|i| format!("item-{i}")).collect();
        let capped = r.capped();
        assert!(
            capped.truncated,
            "truncated flag should be set when pending overflow"
        );
        assert_eq!(capped.pending.len(), PENDING_MAX);
    }
}
