//! chela#750 review F2: in session mode the process-wide interrupt token is installed AFTER
//! the runtime (and so the `agent` tool's context) is built. The runner must read it when it
//! waits, not capture it at build time, or an interrupt never reaches the subagent and the
//! call blocks until its stall limit.
//!
//! Its own test binary: the session token is process-wide and first-install-wins.

// The fake subagent is a `/bin/sh` script: unix only (chela#1178 T4).
#![cfg(unix)]

use std::path::PathBuf;
use std::time::{Duration, Instant};

use chela_kernel::capability::{Capabilities, Ceiling, PolicyLevel};
use chela_kernel::interrupt::{install_session_token, CancellationToken};
use chela_tools::agent_defs::{chela_tool_name, AgentRegistry};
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
    exec_support::write_executable(&bin, "#!/bin/sh\nsleep 30\n");
    dir
}

/// The parent's ceiling: `read_file` only, no trusted root, the fake chela approved.
fn ceiling(bin: PathBuf) -> Ceiling {
    let caps = Capabilities {
        tools: ["read_file".to_string()].into(),
        policy: PolicyLevel::AllowAll,
        policy_explicit: false,
        profile: None,
        trusted_paths: vec![],
        task_state_root: None,
        ping_reply_root: None,
        sandbox: None,
        gh_flags: vec![],
        tmux_flags: vec![],
        approval_tools: Default::default(),
        attended: false,
        subscription_auth: false,
        session_id: None,
    };
    let ceiling = Ceiling::new(caps, chela_tool_name);
    ceiling.with_programs(&[bin]).expect("absolute")
}

#[test]
fn a_session_token_installed_after_the_context_was_built_still_kills_the_subagent() {
    let dir = scratch();
    // Built FIRST, with no token of its own: the order `main` uses in session mode.
    let ctx = SubagentContext {
        chela_bin: dir.join("fake-chela"),
        parent_model: "claude-sonnet-5".to_string(),
        parent_agent_id: "parent".to_string(),
        ceiling: ceiling(dir.join("fake-chela")),
        registry: AgentRegistry::discover(&dir.join("proj"), None),
        stall: Duration::from_secs(4),
        caller_timeout_floor: chela_tools::subagent::caller_timeout_floor(None),
        logs_dir: None,
        cancel: None,
        on_note: None,
        background: Default::default(),
        budget: None,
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
        .expect_err("cancelled");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(error.to_string(), "interrupted");
    assert!(error.credit_stop().is_none());
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
