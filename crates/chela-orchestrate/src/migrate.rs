//! chela#412 Phase 2 — migration decision logic, progress guard, and WIP commit.
//!
//! Pure control-flow: no LLM calls, no network. The supervisor calls these to
//! decide whether a session should be continued in a fresh worker.

use std::collections::BTreeSet;
use std::path::Path;

/// Configuration for compact-then-migrate behaviour.
#[derive(Debug, Clone)]
pub struct MigrateConfig {
    /// Context percentage at or above which migration is considered.
    pub migrate_threshold_pct: u8,
    /// Maximum allowed chain depth (session continuations). 0-indexed:
    /// depth >= max_chain_depth → refuse.
    pub max_chain_depth: u32,
}

impl Default for MigrateConfig {
    fn default() -> Self {
        Self {
            migrate_threshold_pct: 85,
            max_chain_depth: 5,
        }
    }
}

/// The outcome of a migration decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrateDecision {
    /// Context is below threshold and not exhausted — keep going.
    NoMigration,
    /// Context is at/above threshold or exhausted, depth is within limits — migrate.
    Migrate,
    /// Chain depth has reached the configured maximum — stop.
    DepthExceeded,
    /// Progress guard failed — the worker made no measurable progress.
    Blocked(String),
}

/// A snapshot of progress indicators at a point in time. Used by `should_migrate`
/// to detect stuck sessions via [`progress_guard`].
#[derive(Debug, Clone)]
pub struct ProgressSnapshot {
    pub pending: BTreeSet<String>,
    pub head: Option<String>,
}

/// Decide whether a session should migrate to a fresh worker.
///
/// Migration is triggered when the context is exhausted or at/above threshold,
/// AND the chain depth hasn't been exceeded, AND the progress guard passes (if
/// snapshots are provided).
pub fn should_migrate(
    context_pct: u8,
    exhausted: bool,
    chain_depth: u32,
    config: &MigrateConfig,
    prior_state: Option<&ProgressSnapshot>,
    current_state: Option<&ProgressSnapshot>,
) -> MigrateDecision {
    if !exhausted && context_pct < config.migrate_threshold_pct {
        return MigrateDecision::NoMigration;
    }
    if chain_depth >= config.max_chain_depth {
        return MigrateDecision::DepthExceeded;
    }
    // Progress guard: if we have both snapshots, check for progress.
    if let (Some(prior), Some(current)) = (prior_state, current_state) {
        if !progress_guard(&current.pending, &current.head, &prior.pending, &prior.head) {
            return MigrateDecision::Blocked("no progress since last migration".to_string());
        }
    }
    MigrateDecision::Migrate
}

/// Check whether the worker made progress since the prior session.
///
/// Progress is defined as: the set of pending item IDs changed, OR the git HEAD
/// changed. If neither changed, the worker is considered stuck.
///
/// Returns `true` if progress was made.
pub fn progress_guard(
    current_pending: &BTreeSet<String>,
    current_head: &Option<String>,
    prior_pending: &BTreeSet<String>,
    prior_head: &Option<String>,
) -> bool {
    current_pending != prior_pending || current_head != prior_head
}

/// Result of a WIP commit attempt.
#[derive(Debug, Clone)]
pub struct WipCommitResult {
    /// The SHA of the WIP commit, or the current HEAD if nothing was committed.
    /// `None` when cwd is not inside a git repository.
    pub sha: Option<String>,
    /// Whether a WIP commit was actually created.
    pub committed: bool,
    /// Error message if git add or commit failed.
    pub error: Option<String>,
}

/// Create a WIP (work-in-progress) commit of all changes in `cwd`, or return
/// the current HEAD SHA if there is nothing to commit. Returns `sha: None` when
/// `cwd` is not inside a git repository.
///
/// Uses [`chela_context::git_cmd::hardened_git`] for all git operations.
pub fn wip_commit(cwd: &Path, session_id: &str) -> WipCommitResult {
    wip_commit_if(
        chela_policy::process_registry::process_tree_supervision_supported(),
        cwd,
        session_id,
    )
}

/// chela#1178 T4: the pre-spawn gate. Where the OS cannot supervise the process tree no
/// git is spawned and the checkpoint is refused with a message, never skipped silently.
fn wip_commit_if(supported: bool, cwd: &Path, session_id: &str) -> WipCommitResult {
    if !supported {
        return WipCommitResult {
            sha: None,
            committed: false,
            error: Some("WIP commit is unsupported on this OS (chela#1178 T4)".to_string()),
        };
    }
    let Some(top_level) = chela_context::git_cmd::repo_top_level(cwd) else {
        return WipCommitResult {
            sha: None,
            committed: false,
            error: None,
        };
    };

    let run = |args: &[&str]| -> Option<String> {
        let output = chela_context::git_cmd::hardened_git(&top_level)
            .args(args)
            .current_dir(cwd)
            .output()
            .ok()?;
        output
            .status
            .success()
            .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
    };

    // Stage everything.
    match chela_context::git_cmd::hardened_git(&top_level)
        .args(["add", "-A"])
        .current_dir(cwd)
        .output()
    {
        Ok(o) if !o.status.success() => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            chela_transport::feprintln!("[chela] WARNING: git add -A failed: {stderr}");
            return WipCommitResult {
                sha: run(&["rev-parse", "HEAD"]),
                committed: false,
                error: Some(format!("git add failed: {stderr}")),
            };
        }
        Err(e) => {
            chela_transport::feprintln!("[chela] WARNING: git add -A spawn failed: {e}");
            return WipCommitResult {
                sha: run(&["rev-parse", "HEAD"]),
                committed: false,
                error: Some(format!("git add spawn failed: {e}")),
            };
        }
        _ => {}
    }

    // Check if there are staged changes.
    let has_staged = chela_context::git_cmd::hardened_git(&top_level)
        .args(["diff", "--cached", "--quiet"])
        .current_dir(cwd)
        .output()
        .map(|o| !o.status.success()) // exit 1 = there are diffs
        .unwrap_or(false);

    if has_staged {
        let msg = format!("chela: WIP migration checkpoint [session {session_id}]");
        match chela_context::git_cmd::hardened_git(&top_level)
            .args(["commit", "-m", &msg, "--no-verify"])
            .current_dir(cwd)
            .output()
        {
            Ok(o) if !o.status.success() => {
                let stderr = String::from_utf8_lossy(&o.stderr);
                chela_transport::feprintln!("[chela] WARNING: git commit failed: {stderr}");
                return WipCommitResult {
                    sha: run(&["rev-parse", "HEAD"]),
                    committed: false,
                    error: Some(format!("git commit failed: {stderr}")),
                };
            }
            Err(e) => {
                chela_transport::feprintln!("[chela] WARNING: git commit spawn failed: {e}");
                return WipCommitResult {
                    sha: run(&["rev-parse", "HEAD"]),
                    committed: false,
                    error: Some(format!("git commit spawn failed: {e}")),
                };
            }
            _ => {}
        }
    }

    // Return current HEAD as the SHA (whether we committed or not).
    let sha = run(&["rev-parse", "HEAD"]);
    WipCommitResult {
        sha,
        committed: has_staged,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    /// chela#1178 T4: an unsupported OS refuses before any git spawn, with a message.
    #[test]
    fn wip_commit_refuses_when_unsupported() {
        let dir = std::env::temp_dir();
        let r = super::wip_commit_if(false, &dir, "s");
        assert!(r.sha.is_none() && !r.committed);
        assert!(r
            .error
            .expect("refusal message")
            .contains("unsupported on this OS"));
    }

    use super::*;

    #[test]
    fn below_threshold_no_migration() {
        let cfg = MigrateConfig::default();
        assert_eq!(
            should_migrate(50, false, 0, &cfg, None, None),
            MigrateDecision::NoMigration
        );
    }

    #[test]
    fn at_threshold_migrate() {
        let cfg = MigrateConfig::default();
        assert_eq!(
            should_migrate(85, false, 0, &cfg, None, None),
            MigrateDecision::Migrate
        );
    }

    #[test]
    fn exhausted_below_threshold_migrate() {
        let cfg = MigrateConfig::default();
        assert_eq!(
            should_migrate(50, true, 0, &cfg, None, None),
            MigrateDecision::Migrate
        );
    }

    #[test]
    fn depth_exceeded() {
        let cfg = MigrateConfig::default();
        assert_eq!(
            should_migrate(90, true, 5, &cfg, None, None),
            MigrateDecision::DepthExceeded
        );
    }

    #[test]
    fn progress_guard_blocks_stuck_session() {
        let cfg = MigrateConfig::default();
        let pending: BTreeSet<String> = ["a".to_string()].into();
        let head = Some("abc123".to_string());
        let prior = ProgressSnapshot {
            pending: pending.clone(),
            head: head.clone(),
        };
        let current = ProgressSnapshot { pending, head };
        assert_eq!(
            should_migrate(90, true, 0, &cfg, Some(&prior), Some(&current)),
            MigrateDecision::Blocked("no progress since last migration".to_string())
        );
    }

    #[test]
    fn progress_guard_passes_with_progress() {
        let cfg = MigrateConfig::default();
        let prior = ProgressSnapshot {
            pending: ["a".to_string()].into(),
            head: Some("abc123".to_string()),
        };
        let current = ProgressSnapshot {
            pending: ["b".to_string()].into(),
            head: Some("abc123".to_string()),
        };
        assert_eq!(
            should_migrate(90, true, 0, &cfg, Some(&prior), Some(&current)),
            MigrateDecision::Migrate
        );
    }

    #[test]
    fn progress_guard_same_state_blocked() {
        let pending: BTreeSet<String> = ["a".to_string()].into();
        let head = Some("abc123".to_string());
        assert!(!progress_guard(&pending, &head, &pending, &head));
    }

    #[test]
    fn progress_guard_different_pending_ok() {
        let prior: BTreeSet<String> = ["a".to_string()].into();
        let current: BTreeSet<String> = ["b".to_string()].into();
        let head = Some("abc123".to_string());
        assert!(progress_guard(&current, &head, &prior, &head));
    }

    #[test]
    fn progress_guard_different_head_ok() {
        let pending: BTreeSet<String> = ["a".to_string()].into();
        let prior_head = Some("abc123".to_string());
        let current_head = Some("def456".to_string());
        assert!(progress_guard(
            &pending,
            &current_head,
            &pending,
            &prior_head
        ));
    }
}
