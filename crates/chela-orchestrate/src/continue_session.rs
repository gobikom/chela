//! chela#412 Phase 2 — session continuation: load a prior (migrated) session's
//! context and seed a new session from it.

use std::fmt;

use chela_context::store::SessionStore;
use chela_context::TaskState;

/// Everything the caller needs to launch a continuation session.
#[derive(Debug, Clone)]
pub struct ContinueSetup {
    /// System-context text to inject (handoff summary + task-state digest).
    pub system_context: String,
    /// Restored task state from the prior session (if any).
    pub task_state: Option<TaskState>,
    /// How deep in the continuation chain this session is.
    pub chain_depth: u32,
    /// The new session's ID.
    pub session_id: String,
    /// The new session's owner token.
    pub owner_token: String,
}

/// Errors that can occur during continuation setup.
#[derive(Debug)]
pub enum ContinueError {
    /// The prior session was not found in the store.
    NotFound(String),
    /// The working directory's HEAD does not match the handoff commit SHA.
    HeadMismatch { expected: String, actual: String },
    /// The HEAD check cannot run on this OS (no supervised git), so the handoff commit
    /// cannot be verified. A refusal, never a silent skip (chela#1214).
    HeadUnverifiable { expected: String },
    /// A handoff commit exists but the cwd's git HEAD could not be read (not a repo, git
    /// failed, cwd unresolved). A refusal, never a silent skip (chela#1223).
    HeadUnreadable { expected: String, cwd: String },
    /// Chain depth would exceed the configured maximum.
    DepthExceeded { current_depth: u32, max_depth: u32 },
    /// A store error occurred.
    Store(chela_context::StoreError),
}

impl fmt::Display for ContinueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(id) => write!(f, "session {id} not found"),
            Self::HeadMismatch { expected, actual } => {
                write!(
                    f,
                    "git HEAD mismatch: handoff recorded {expected}, cwd is at {actual}"
                )
            }
            Self::HeadUnverifiable { expected } => write!(
                f,
                "cannot verify the git HEAD against handoff commit {expected}: \
                 process-tree supervision is unsupported on this OS"
            ),
            Self::HeadUnreadable { expected, cwd } => write!(
                f,
                "cannot read the git HEAD in {cwd} to verify handoff commit {expected}: \
                 run from inside the repository at that commit, or start a fresh run \
                 without --continue"
            ),
            Self::DepthExceeded {
                current_depth,
                max_depth,
            } => {
                write!(
                    f,
                    "chain depth {current_depth} would exceed max {max_depth}"
                )
            }
            Self::Store(e) => write!(f, "store error: {e}"),
        }
    }
}

impl std::error::Error for ContinueError {}

impl From<chela_context::StoreError> for ContinueError {
    fn from(e: chela_context::StoreError) -> Self {
        Self::Store(e)
    }
}

/// Load the prior session's context and create a new continuation session.
///
/// Steps:
/// 1. Load `ContinueContext` from the store.
/// 2. If `handoff_commit_sha` is `Some`, `verify_handoff_head` (fails closed).
/// 3. If `chain_depth + 1 >= max_chain_depth`, error.
/// 4. Create a new session row linked to the parent.
/// 5. Build a system-context string from the handoff summary + task state.
/// 6. Return `ContinueSetup`.
pub fn seed_from_prior(
    store: &SessionStore,
    prior_id: &str,
    model: &str,
    cwd: &str,
    max_chain_depth: u32,
) -> Result<ContinueSetup, ContinueError> {
    let ctx = store.load_for_continue(prior_id)?.require_no_goal()?;

    // Verify git HEAD matches the handoff commit SHA (when present).
    if let Some(ref expected_sha) = ctx.handoff_commit_sha {
        verify_handoff_head(
            chela_policy::process_registry::process_tree_supervision_supported(),
            expected_sha,
            std::path::Path::new(cwd),
        )?;
    }

    // Check chain depth.
    let new_depth = ctx.chain_depth + 1;
    if new_depth >= max_chain_depth {
        return Err(ContinueError::DepthExceeded {
            current_depth: new_depth,
            max_depth: max_chain_depth,
        });
    }

    // Create the continuation session row.
    let (session_id, owner_token) =
        store.create_continued_session(prior_id, ctx.chain_depth, model, cwd)?;

    // Build the system context string.
    let mut system_context = String::new();
    system_context.push_str("## Continuation Context\n\n");
    system_context.push_str(&format!(
        "This is a continuation of session `{prior_id}` (chain depth {new_depth}).\n\n"
    ));

    if let Some(ref summary) = ctx.handoff_summary {
        system_context.push_str("### Prior Session Summary\n\n");
        system_context.push_str(summary);
        system_context.push('\n');
    }

    if let Some(ref state) = ctx.task_state {
        system_context.push_str("\n### Restored Task State\n\n");
        system_context.push_str(&format!("**Goal:** {}\n", state.goal));
        if !state.plan.is_empty() {
            system_context.push_str("**Plan:**\n");
            for (i, step) in state.plan.iter().enumerate() {
                system_context.push_str(&format!("  {}. {step}\n", i + 1));
            }
        }
        if !state.acceptance_criteria.is_empty() {
            system_context.push_str("**Acceptance Criteria:**\n");
            for ac in &state.acceptance_criteria {
                let status = match ac.status {
                    chela_context::AcStatus::Pending => "[ ]",
                    chela_context::AcStatus::Passed => "[x]",
                    chela_context::AcStatus::Failed => "[!]",
                };
                system_context.push_str(&format!("  {status} {}: {}\n", ac.id, ac.description));
            }
        }
        system_context.push_str(&format!("**Phase:** {:?}\n", state.phase));
    }

    Ok(ContinueSetup {
        system_context,
        task_state: ctx.task_state,
        chain_depth: new_depth,
        session_id,
        owner_token,
    })
}

/// chela#1178 T4 (chela#1214): the HEAD check needs a supervised git. Where the OS cannot
/// supervise the process tree it is refused, visibly, because skipping it would resume a
/// continuation against a different commit than the handoff recorded. `verify_handoff_head`
/// calls this before any git spawn. `supported` is a parameter so a test can drive the
/// refusal on Linux.
pub fn require_head_check_supported(
    supported: bool,
    expected_sha: &str,
) -> Result<(), ContinueError> {
    if supported {
        Ok(())
    } else {
        Err(ContinueError::HeadUnverifiable {
            expected: expected_sha.to_string(),
        })
    }
}

/// chela#1223: the one HEAD check both continue entry points (`seed_from_prior` and the
/// one-shot `--continue` path in the binary) run when a handoff SHA exists. Fails closed.
pub fn verify_handoff_head(
    supported: bool,
    expected_sha: &str,
    cwd: &std::path::Path,
) -> Result<(), ContinueError> {
    require_head_check_supported(supported, expected_sha)?;
    let Some(actual) = git_head(supported, cwd) else {
        return Err(ContinueError::HeadUnreadable {
            expected: expected_sha.to_string(),
            cwd: cwd.display().to_string(),
        });
    };
    if actual.starts_with(expected_sha) || expected_sha.starts_with(&actual) {
        return Ok(());
    }
    Err(ContinueError::HeadMismatch {
        expected: expected_sha.to_string(),
        actual,
    })
}

#[cfg(test)]
thread_local! {
    /// git spawns attempted on this thread (pre-spawn gate test).
    static GIT_SPAWNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// chela#1178 T4: the pre-spawn gate (chela#1214), a second layer behind
/// `require_head_check_supported`; `verify_handoff_head` is the one caller. Where the OS
/// cannot supervise the process tree git is not spawned. `None` = the head is unreadable.
fn git_head(supported: bool, cwd_path: &std::path::Path) -> Option<String> {
    if !supported {
        return None;
    }
    #[cfg(test)]
    GIT_SPAWNS.with(|n| n.set(n.get() + 1));
    chela_context::repo_top_level(cwd_path)
        .and_then(|top| {
            let output = chela_context::hardened_git(&top)
                .args(["rev-parse", "HEAD"])
                .current_dir(cwd_path)
                .output()
                .ok()?;
            output
                .status
                .success()
                .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
        })
        .filter(|head| !head.is_empty())
}

#[cfg(test)]
mod gate_tests {
    use super::*;

    /// chela#1214: an unsupported OS spawns no git; the positive control shows the
    /// counter moves when supported.
    #[test]
    fn git_head_refuses_before_spawn_when_unsupported() {
        let cwd = std::env::current_dir().expect("cwd");
        let before = GIT_SPAWNS.with(std::cell::Cell::get);
        assert_eq!(git_head(false, &cwd), None);
        assert_eq!(GIT_SPAWNS.with(std::cell::Cell::get), before);
        let _ = git_head(true, &cwd);
        assert!(GIT_SPAWNS.with(std::cell::Cell::get) > before);
    }

    /// chela#1214: an unverifiable head is refused with a message, not skipped; a
    /// supported OS passes (positive control).
    #[test]
    fn head_check_is_refused_when_unsupported() {
        let refused = require_head_check_supported(false, "abc123");
        assert!(matches!(
            refused,
            Err(ContinueError::HeadUnverifiable { ref expected }) if expected == "abc123"
        ));
        assert!(refused
            .unwrap_err()
            .to_string()
            .contains("unsupported on this OS"));
        assert!(require_head_check_supported(true, "abc123").is_ok());
    }

    /// A fresh scratch dir under the temp dir, removed on drop (every path, panic included).
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new(label: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let dir = std::env::temp_dir()
                .join(format!("chela-head-{label}-{}-{nanos}", std::process::id()));
            std::fs::create_dir(&dir).expect("fresh scratch dir");
            Self(dir)
        }
        fn git(&self, args: &[&str]) -> String {
            let out = std::process::Command::new("git")
                .args([
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(args)
                .current_dir(&self.0)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .output()
                .expect("git runs");
            assert!(out.status.success(), "git {args:?} failed");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// chela#1223 M3: a handoff SHA with an unreadable head (not a repo) is refused, not skipped.
    #[test]
    fn verify_handoff_head_refuses_an_unreadable_head() {
        let dir = Scratch::new("unreadable");
        assert_eq!(chela_context::repo_top_level(&dir.0), None);
        let err = verify_handoff_head(true, "abc123", &dir.0).unwrap_err();
        let shown = dir.0.display().to_string();
        assert!(matches!(
            &err,
            ContinueError::HeadUnreadable { expected, cwd } if expected == "abc123" && cwd == &shown
        ));
        assert_eq!(
            err.to_string(),
            format!(
                "cannot read the git HEAD in {shown} to verify handoff commit abc123: run from \
                 inside the repository at that commit, or start a fresh run without --continue"
            )
        );
    }

    /// chela#1223 M3: a readable head matches by prefix and a different commit is refused.
    #[test]
    fn verify_handoff_head_matches_by_prefix_and_refuses_a_mismatch() {
        let dir = Scratch::new("repo");
        dir.git(&["init", "--quiet"]);
        dir.git(&["config", "user.email", "t@example.com"]);
        dir.git(&["config", "user.name", "t"]);
        dir.git(&["commit", "--allow-empty", "--quiet", "-m", "init"]);
        let sha = dir.git(&["rev-parse", "HEAD"]);
        assert_eq!(sha.len(), 40);
        let ok = verify_handoff_head(true, &sha[..12], &dir.0).map_err(|e| e.to_string());
        assert_eq!(ok, Ok(()));
        let longer = format!("{sha}ff");
        let ok = verify_handoff_head(true, &longer, &dir.0).map_err(|e| e.to_string());
        assert_eq!(ok, Ok(()));
        let err = verify_handoff_head(true, "0000000", &dir.0).unwrap_err();
        assert!(matches!(
            &err,
            ContinueError::HeadMismatch { expected, actual } if expected == "0000000" && actual == &sha
        ));
    }

    /// chela#1214 via chela#1223: the shared check refuses before any git spawn when unsupported.
    #[test]
    fn verify_handoff_head_unsupported_spawns_no_git() {
        let cwd = std::env::current_dir().expect("cwd");
        let before = GIT_SPAWNS.with(std::cell::Cell::get);
        assert!(matches!(
            verify_handoff_head(false, "abc123", &cwd),
            Err(ContinueError::HeadUnverifiable { ref expected }) if expected == "abc123"
        ));
        assert_eq!(GIT_SPAWNS.with(std::cell::Cell::get), before);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // SESSION-SELECT-FAILCLOSED (G2): this path cannot carry a goal, so it refuses one.
    #[test]
    fn seed_from_prior_refuses_a_parent_goal() {
        let dir = std::env::temp_dir().join(format!("chela-seed-goal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sessions.db");
        let cwd = "/tmp/chela-seed-goal";
        let mut parent = SessionStore::open_or_create(&path, "m", cwd).unwrap();
        let id = parent.session_id().to_string();
        assert!(seed_from_prior(&parent, &id, "m", cwd, 5).is_ok());
        parent.set_goal("keep me", "operator").unwrap();
        let err = seed_from_prior(&parent, &id, "m", cwd, 5).expect_err("goal must refuse");
        assert!(err.to_string().contains("goal"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
