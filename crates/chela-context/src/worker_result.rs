//! chela#412 Phase 1 — `WorkerResult` schema, atomic file write, size caps.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

pub const WORKER_RESULT_SCHEMA: u32 = 1;

/// Pins the parent directory's inode at validation time so a TOCTOU swap
/// between `validate_result_path` (startup) and `write_atomic` (end of run)
/// is detected. The fd keeps the original directory reachable even if the
/// path is unlinked; `verify` compares dev+ino of the fd against the
/// current path to detect replacement. (chela#421 item 1)
#[cfg(unix)]
#[derive(Debug)]
pub struct ParentDirGuard {
    #[allow(dead_code)] // held for Drop: keeps the fd alive so the pinned inode stays reachable
    dir: std::fs::File,
    expected_dev: u64,
    expected_ino: u64,
    parent_path: std::path::PathBuf,
}

#[cfg(unix)]
impl ParentDirGuard {
    pub fn open(parent: &std::path::Path) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::OpenOptionsExt;
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)?;
        let m = dir.metadata()?;
        Ok(Self {
            dir,
            expected_dev: m.dev(),
            expected_ino: m.ino(),
            parent_path: parent.to_path_buf(),
        })
    }

    /// Returns Ok(()) if the parent path still resolves to the same inode
    /// that was pinned at validation time. Returns Err if the directory was
    /// replaced, moved, or is no longer stat-able.
    pub fn verify(&self) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let current = std::fs::metadata(&self.parent_path).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!(
                    "--result parent {} gone since validation: {e}",
                    self.parent_path.display()
                ),
            )
        })?;
        if current.dev() != self.expected_dev || current.ino() != self.expected_ino {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "--result parent {} was replaced since validation \
                     (expected dev:ino {}:{}, found {}:{})",
                    self.parent_path.display(),
                    self.expected_dev,
                    self.expected_ino,
                    current.dev(),
                    current.ino()
                ),
            ));
        }
        Ok(())
    }
}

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
    Migrated,
    Blocked,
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
            Self::Migrated => "migrated",
            Self::Blocked => "blocked",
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
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cache_creation_tokens: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cache_read_tokens: u32,
    /// chela#880: `None` when calls were made and none could be priced — unknown, never $0.
    pub usd: Option<f64>,
    /// chela#880: calls whose model has no pricing; with `usage_missing_calls` > 0, `usd` and
    /// the token sums cover only part of the spend.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub unpriced_calls: u32,
    /// chela#880: calls that carried no usage block, so their tokens are in no sum.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub usage_missing_calls: u32,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

impl CostSummary {
    /// No call was made: exactly $0 (chela#880 R1), the shape every zero-call result has —
    /// a startup failure and a turn that failed before any request alike. `null` is
    /// reserved for calls made and none priced.
    pub const ZERO: Self = Self {
        input_tokens: 0,
        output_tokens: 0,
        cache_creation_tokens: 0,
        cache_read_tokens: 0,
        usd: Some(0.0),
        unpriced_calls: 0,
        usage_missing_calls: 0,
    };
}

pub const IRREVERSIBLE_REQUEST_MAX: usize = 8;
const IRREVERSIBLE_COMMAND_MAX: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrreversibleRequest {
    pub tool: String,
    pub action: String,
    pub command: String,
    #[serde(default)]
    pub approvable: bool,
    #[serde(default)]
    pub unapprovable_reason: Option<String>,
}

impl IrreversibleRequest {
    /// Insert up to the report cap, merging observations by displayed command identity.
    /// When either observation is not approvable, retain that restriction.
    pub fn record(self, requests: &mut Vec<Self>) -> bool {
        if let Some(prior) = requests
            .iter_mut()
            .find(|r| r.tool == self.tool && r.action == self.action && r.command == self.command)
        {
            if !self.approvable {
                *prior = self;
            }
        } else if requests.len() < IRREVERSIBLE_REQUEST_MAX {
            requests.push(self);
        } else {
            return false;
        }
        true
    }

    /// Call only after redaction, so the cap cannot retain a partial secret.
    pub fn cap_command(&mut self) -> bool {
        if self.command.len() <= IRREVERSIBLE_COMMAND_MAX {
            return false;
        }
        let mut end = IRREVERSIBLE_COMMAND_MAX;
        while !self.command.is_char_boundary(end) {
            end -= 1;
        }
        self.command.truncate(end);
        self.approvable = false;
        self.unapprovable_reason = Some("command_too_long".into());
        true
    }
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
    #[serde(default)]
    pub irreversible_requests: Vec<IrreversibleRequest>,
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
            irreversible_requests: Vec::new(),
            pending: r.pending,
            // chela#162 (Q5): no git state when the cwd is unknown; never an empty-path guess.
            git: std::env::current_dir()
                .ok()
                .and_then(|cwd| git_state_from_cwd(&cwd)),
            chain_depth: 0,
            context_pct_at_exit: r.ctx_pct,
            cost: r.cost,
            duration_secs: r.duration_secs,
            truncated: false,
            persisted: false,
        }
        .capped()
    }

    /// Cap general result fields. The supervisor validates and caps irreversible reports
    /// separately, since redaction and validation must see the original wire data.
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
        self.write_atomic_with(path, &mut tmp_suffix)
    }

    /// [`write_atomic`](Self::write_atomic) with the tmp-name suffix source injected, so
    /// tests can force a collision at the REAL name and pin what the retry does.
    fn write_atomic_with(
        &self,
        path: &Path,
        next_suffix: &mut dyn FnMut() -> String,
    ) -> std::io::Result<()> {
        use std::io::Write;
        let json = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        let file_name = path
            .file_name()
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no file name")
            })?
            .to_string_lossy();
        // chela#421: the tmp name carries 32 random bits, so a peer sharing the result
        // directory cannot pre-create it and force the create_new below to fail (a
        // `<name>.<pid>.tmp` scheme was predictable). One retry with a FRESH name covers
        // the astronomically unlikely collision. Only a file WE created is ever removed:
        // an AlreadyExists means create_new opened nothing, so that path is a peer's.
        let tmp_for = |suffix: String| {
            path.with_file_name(format!("{file_name}.{}.{suffix}.tmp", std::process::id()))
        };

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

        // NotFound is the common case: the open itself failed and nothing was ever created.
        let remove_own = |p: &Path| match std::fs::remove_file(p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                chela_transport::feprintln!(
                    "[chela] WARNING: leaked tmp result file {}: {e}",
                    p.display()
                );
            }
            _ => {}
        };
        let tmp = tmp_for(next_suffix());
        match create_and_write(&tmp) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let retry = tmp_for(next_suffix());
                create_and_write(&retry).inspect_err(|e| {
                    if e.kind() != std::io::ErrorKind::AlreadyExists {
                        remove_own(&retry);
                    }
                })
            }
            Err(e) => {
                remove_own(&tmp);
                Err(e)
            }
        }
    }
}

/// Eight lowercase hex chars a peer cannot predict. `RandomState` is keyed from the OS RNG
/// via std's `hashmap_random_keys` (`getrandom`, with std's own urandom fallback — no
/// hand-rolled weaker path here); the per-process counter keeps consecutive draws distinct.
fn tmp_suffix() -> String {
    use std::hash::{BuildHasher as _, Hash as _, Hasher as _};
    use std::sync::atomic::{AtomicU64, Ordering};
    static DRAW: AtomicU64 = AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    DRAW.fetch_add(1, Ordering::Relaxed).hash(&mut h);
    std::process::id().hash(&mut h);
    format!("{:08x}", h.finish() as u32)
}

pub fn git_state_from_cwd(cwd: &std::path::Path) -> Option<GitState> {
    let dir = crate::git_cmd::repo_top_level(cwd)?;
    let run = |a: &[&str]| -> Option<String> {
        let o = crate::git_cmd::hardened_git(&dir)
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

    #[test]
    fn p5c2b2a_t15_old_result_defaults_requests() {
        let mut old = serde_json::to_value(sample_result()).unwrap();
        old.as_object_mut().unwrap().remove("irreversible_requests");
        let decoded: WorkerResult = serde_json::from_value(old).unwrap();
        assert_eq!(
            serde_json::to_value(decoded).unwrap()["irreversible_requests"],
            serde_json::json!([])
        );
    }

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
            irreversible_requests: Vec::new(),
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
                cache_creation_tokens: 0,
                cache_read_tokens: 0,
                usd: Some(0.01),
                ..CostSummary::ZERO
            },
            duration_secs: 10.0,
            truncated: false,
            persisted: false,
        }
    }

    /// chela#880: the counters appear only when non-zero (an exact result's JSON is unchanged)
    /// and default to 0 when a pre-#880 result file is read.
    #[test]
    fn cost_summary_counters_skip_zero_and_default() {
        let exact = serde_json::to_value(sample_result().cost).unwrap();
        assert!(exact.get("unpriced_calls").is_none(), "{exact}");
        assert!(exact.get("usage_missing_calls").is_none(), "{exact}");
        let partial = CostSummary {
            unpriced_calls: 2,
            usage_missing_calls: 1,
            usd: None,
            ..CostSummary::ZERO
        };
        let json = serde_json::to_value(&partial).unwrap();
        assert_eq!(
            (
                json["unpriced_calls"].as_u64(),
                json["usage_missing_calls"].as_u64()
            ),
            (Some(2), Some(1))
        );
        assert!(json["usd"].is_null(), "unknown is null, not 0: {json}");
        let none = serde_json::to_value(CostSummary::ZERO).unwrap();
        assert_eq!(
            none["usd"].as_f64(),
            Some(0.0),
            "no call: exact $0, not null"
        );
        let old: CostSummary =
            serde_json::from_str(r#"{"input_tokens":1,"output_tokens":2,"usd":0.5}"#).unwrap();
        assert_eq!((old.unpriced_calls, old.usage_missing_calls), (0, 0));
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

    /// chela#421: the old predictable `<name>.<pid>.tmp` is never used any more, so a peer's
    /// file or symlink planted there neither blocks the write nor is touched. (The
    /// symlink-refusal property itself is pinned by the forced-collision test below.)
    #[cfg(unix)]
    #[test]
    fn write_atomic_ignores_a_peer_planted_predictable_tmp_name() {
        let dir = std::env::temp_dir().join(format!("chela-wr-planted-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("result.json");
        let target = dir.join("should_not_be_written");
        std::fs::write(&target, "original").unwrap();
        let planted_file = dir.join(format!("result.json.{}.tmp", std::process::id()));
        std::fs::write(&planted_file, "peer").unwrap();
        let planted_link = dir.join(format!("result.json.{}.link.tmp", std::process::id()));
        std::os::unix::fs::symlink(&target, &planted_link).unwrap();

        sample_result().write_atomic(&path).unwrap();

        assert_eq!(std::fs::read_to_string(&target).unwrap(), "original");
        assert_eq!(std::fs::read_to_string(&planted_file).unwrap(), "peer");
        assert!(std::fs::symlink_metadata(&planted_link)
            .unwrap()
            .file_type()
            .is_symlink());
        let loaded: WorkerResult =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(loaded, sample_result());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// chela#421: the retry path, forced through the suffix seam. A collision at the REAL
    /// name — a peer's file, or a symlink to something we must not touch — is survived by
    /// retrying with the next name, and the peer's entry is neither written through nor
    /// removed. Two collisions in a row are an error, still with nothing of the peer's
    /// removed.
    #[cfg(unix)]
    #[test]
    fn write_atomic_retries_a_collision_at_the_real_name_and_never_removes_a_peer_file() {
        let dir = std::env::temp_dir().join(format!("chela-wr-collide-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("result.json");
        let pid = std::process::id();
        let at = |s: &str| dir.join(format!("result.json.{pid}.{s}.tmp"));
        let target = dir.join("should_not_be_written");
        std::fs::write(&target, "original").unwrap();
        std::os::unix::fs::symlink(&target, at("aaaaaaaa")).unwrap();
        std::fs::write(at("bbbbbbbb"), "peer").unwrap();

        // First name is the planted symlink: create_new refuses it, the retry (a FRESH name)
        // succeeds. A retry that reused the first name would collide again and fail here.
        let mut seq = vec!["aaaaaaaa", "cccccccc"].into_iter().map(String::from);
        sample_result()
            .write_atomic_with(&path, &mut || seq.next().unwrap())
            .unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "original");
        assert!(std::fs::symlink_metadata(at("aaaaaaaa"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(!at("cccccccc").exists(), "our own tmp must be renamed away");

        // Both names taken: an error, and the peer's file and symlink are untouched.
        let mut seq = vec!["aaaaaaaa", "bbbbbbbb"].into_iter().map(String::from);
        let err = sample_result()
            .write_atomic_with(&path, &mut || seq.next().unwrap())
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(at("bbbbbbbb")).unwrap(), "peer");
        assert!(std::fs::symlink_metadata(at("aaaaaaaa"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "original");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tmp_suffix_is_eight_hex_chars_and_varies() {
        let a = super::tmp_suffix();
        let b = super::tmp_suffix();
        for s in [&a, &b] {
            assert_eq!(s.len(), 8, "{s}");
            assert!(
                s.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "{s}"
            );
        }
        assert_ne!(a, b, "two suffixes in a row must not repeat");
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

    #[cfg(unix)]
    fn unique_test_dir(label: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("chela-guard-test-{label}-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn parent_dir_guard_verify_succeeds_on_untouched_dir() {
        let dir = unique_test_dir("ok");
        let guard = ParentDirGuard::open(&dir).unwrap();
        assert!(guard.verify().is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn parent_dir_guard_verify_detects_replacement() {
        let root = unique_test_dir("swap");
        let parent = root.join("result-parent");
        std::fs::create_dir(&parent).unwrap();
        let guard = ParentDirGuard::open(&parent).unwrap();
        let stash = root.join("stash");
        std::fs::rename(&parent, &stash).unwrap();
        std::fs::create_dir(&parent).unwrap();
        let err = guard.verify().unwrap_err();
        assert!(
            err.to_string().contains("replaced since validation"),
            "expected replacement detection, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn parent_dir_guard_verify_detects_deletion() {
        let root = unique_test_dir("del");
        let parent = root.join("result-parent");
        std::fs::create_dir(&parent).unwrap();
        let guard = ParentDirGuard::open(&parent).unwrap();
        std::fs::remove_dir(&parent).unwrap();
        assert!(guard.verify().is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
