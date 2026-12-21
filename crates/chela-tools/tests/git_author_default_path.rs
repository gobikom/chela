//! chela#210: `git.author` must reach a bash child through the executor's public entry
//! point when NO `--sandbox` preset is set (the default). The preset arm was wired and the
//! default arm silently dropped the author, so the feature did nothing out of the box.
//!
//! Own test binary: the cwd is process-global and the tests run serialized under one lock.

#![cfg(unix)]

mod common;

use chela_kernel::{config::GitAuthor, ToolExecutor};
use chela_tools::ChelaToolExecutor;
use common::{lock, scratch, Cleanup};
use std::path::Path;
use std::process::Command;

fn git(ws: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(ws)
        .args(args)
        .output()
        .expect("git runs")
}

fn repo(name: &str, identity: bool) -> (std::path::PathBuf, Cleanup) {
    let ws = scratch(name);
    std::env::set_current_dir(&ws).expect("cwd");
    assert!(git(&ws, &["init", "-q"]).status.success());
    if identity {
        git(&ws, &["config", "user.name", "Op"]);
        git(&ws, &["config", "user.email", "op@example.invalid"]);
    }
    (ws.clone(), Cleanup(vec![ws]))
}

fn executor() -> ChelaToolExecutor {
    ChelaToolExecutor::new().with_git_author(Some(
        GitAuthor::parse("chela <chela@example.invalid>").unwrap(),
    ))
}

#[test]
fn default_path_commit_is_authored_by_config_and_committed_by_repo_identity() {
    let _guard = lock();
    let (ws, _cleanup) = repo("fu210-default-ok", true);
    let result = executor()
        .execute(
            "bash",
            r#"{"command":"git commit --allow-empty -qm t && git log -1 --format='%an <%ae>|%cn <%ce>'"}"#,
        )
        .expect("bash runs");
    assert!(
        result.contains("chela <chela@example.invalid>|Op <op@example.invalid>"),
        "{result}"
    );
    let log = git(&ws, &["log", "-1", "--format=%an <%ae>|%cn <%ce>"]);
    assert_eq!(
        String::from_utf8_lossy(&log.stdout).trim(),
        "chela <chela@example.invalid>|Op <op@example.invalid>"
    );
}

#[test]
fn default_path_without_repo_identity_refuses_the_commit() {
    let _guard = lock();
    let (ws, _cleanup) = repo("fu210-default-refuse", false);
    // Whether the failing command is an Err or an Ok with a non-zero exit, no commit exists.
    let _ = executor().execute("bash", r#"{"command":"git commit --allow-empty -qm t"}"#);
    assert!(
        !git(&ws, &["rev-parse", "--verify", "HEAD"])
            .status
            .success(),
        "a commit was created with no committer identity"
    );
}
