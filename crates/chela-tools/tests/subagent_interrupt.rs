//! chela#750 review F2: in session mode the process-wide interrupt token is installed AFTER
//! the runtime (and so the `agent` tool's context) is built. The runner must read it when it
//! waits, not capture it at build time, or an interrupt never reaches the subagent and the
//! call blocks until its stall limit.
//!
//! Its own test binary: the session token is process-wide and first-install-wins.

// The fake subagent is a `/bin/sh` script: unix only (chela#1178 T4).
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use chela_kernel::interrupt::{install_session_token, CancellationToken};
use chela_tools::agent_defs::AgentRegistry;
use chela_tools::subagent::SubagentContext;

fn scratch() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("chela-750-intr-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("proj/.claude/agents")).expect("dirs");
    std::fs::write(
        dir.join("proj/.claude/agents/rev.md"),
        "---\nname: rev\ndescription: d\n---\nYou review.",
    )
    .expect("definition");
    let bin = dir.join("fake-chela");
    std::fs::write(&bin, "#!/bin/sh\nsleep 30\n").expect("script");
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    dir
}

#[test]
fn a_session_token_installed_after_the_context_was_built_still_kills_the_subagent() {
    let dir = scratch();
    // Built FIRST, with no token of its own: the order `main` uses in session mode.
    let ctx = SubagentContext {
        chela_bin: dir.join("fake-chela"),
        parent_model: "claude-sonnet-5".to_string(),
        parent_agent_id: "parent".to_string(),
        enabled: ["read_file"].iter().map(ToString::to_string).collect(),
        passthrough: Vec::new(),
        registry: AgentRegistry::discover(&dir.join("proj"), None),
        stall: Duration::from_secs(4),
        caller_timeout_floor: chela_tools::subagent::caller_timeout_floor(None),
        logs_dir: None,
        cancel: None,
        on_note: None,
        background: Default::default(),
        budget: None,
        approval_tools: Default::default(),
        attendance: None,
    };
    let token = CancellationToken::new();
    assert!(
        install_session_token(&token),
        "this binary installs one token"
    );
    let canceller = token.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        canceller.cancel();
    });
    let started = Instant::now();
    let error = ctx
        .run_blocking(
            "toolu_1",
            r#"{"subagent_type":"rev","description":"d","prompt":"p"}"#,
        )
        .expect_err("cancelled")
        .to_string();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        error, "interrupted",
        "an interrupt, not the 4 s stall limit"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}
