//! chela#626: a startup (`build_runtime`) failure is never silent — and a clean stop is.
//!
//! In text mode the event emitter is log-only, so a startup failure used to exit with a code
//! and print nothing at all. Now `❌ startup failed (exit code N): [code] message` goes to
//! stderr. Stream-json is unchanged: the cause travels as an `error` event (then `turn_end`)
//! on stdout, and no `❌` line is printed. `--sessions` stops through the same channel with exit 0 and must
//! print no failure line (a review of PR #648 caught a stray `❌ ` there).
#![cfg(unix)]

use std::path::Path;
use std::process::{Command, Output};

fn chela(root: &Path, args: &[&str]) -> Output {
    chela_with(root, args, &[])
}

fn chela_with(root: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let _ = std::fs::remove_dir_all(root);
    for dir in ["home", "out"] {
        std::fs::create_dir_all(root.join(dir)).expect("create sandbox");
    }
    // --result refuses a parent others can write to; a umask may leave it group-writable.
    let private = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700);
    std::fs::set_permissions(root.join("out"), private).expect("chmod out");
    let out = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(args)
        .current_dir(root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("home"))
        // A credential shape so startup reaches the code under test; nothing is called.
        .env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .envs(env.iter().copied())
        .output()
        .expect("spawn chela");
    let _ = std::fs::remove_dir_all(root);
    out
}

fn bad_cwd(format: &str) -> Output {
    let root =
        std::env::temp_dir().join(format!("chela-626-startup-{format}-{}", std::process::id()));
    let missing = root.join("does-not-exist");
    let missing = missing.to_str().expect("utf-8 temp path");
    chela(
        &root,
        &["-p", "hi", "--output-format", format, "--cwd", missing],
    )
}

#[test]
fn text_mode_startup_failure_names_its_cause_on_stderr() {
    let out = bad_cwd("text");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(
        err.contains("❌ startup failed (exit code 10): [bad_cwd]")
            && err.contains("does-not-exist"),
        "stderr:\n{err}"
    );
}

#[test]
fn stream_json_startup_failure_is_an_event_not_stderr() {
    let out = bad_cwd("stream-json");
    let (stdout, err) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(stdout.contains(r#""code":"bad_cwd""#), "stdout:\n{stdout}");
    assert!(
        !err.contains("bad_cwd") && !err.contains('❌'),
        "stderr:\n{err}"
    );
}

// `--sessions` lists and exits 0 through build_runtime's Err channel: no failure line.
#[test]
fn text_mode_sessions_listing_prints_no_failure_line() {
    let root = std::env::temp_dir().join(format!("chela-626-sessions-{}", std::process::id()));
    let out = chela(&root, &["--sessions", "--output-format", "text"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
    assert!(
        !err.contains('❌'),
        "stray failure marker on a clean exit:\n{err}"
    );
}

// An unusable `--result` path (here: an existing directory) fails before build_runtime —
// the same text-mode silence, named the same way.
#[test]
fn text_mode_bad_result_path_names_its_cause_on_stderr() {
    let root = std::env::temp_dir().join(format!("chela-626-result-{}", std::process::id()));
    let target = root.join("home");
    let target = target.to_str().expect("utf-8 temp path");
    let out = chela(
        &root,
        &["-p", "hi", "--output-format", "text", "--result", target],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(
        err.contains("❌ startup failed (exit code 10): [result_path]"),
        "stderr:\n{err}"
    );
}

// With `--result`, a startup failure names its cause on stderr AND in the result's summary
// (it used to say only "see stream error event", which text mode never shows).
#[test]
fn startup_failure_cause_reaches_the_result_summary() {
    let root = std::env::temp_dir().join(format!("chela-626-summary-{}", std::process::id()));
    let (missing, result) = (root.join("does-not-exist"), root.join("out/r.json"));
    let args = [
        "-p",
        "hi",
        "--output-format",
        "text",
        "--cwd",
        missing.to_str().expect("utf-8"),
        "--result",
        result.to_str().expect("utf-8"),
    ];
    // Read the result before `chela` cleans the sandbox: run it by hand here.
    let _ = std::fs::remove_dir_all(&root);
    for dir in ["home", "out"] {
        std::fs::create_dir_all(root.join(dir)).expect("create sandbox");
    }
    // --result refuses a parent others can write to; a umask may leave it group-writable.
    let private = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700);
    std::fs::set_permissions(root.join("out"), private).expect("chmod out");
    let out = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(args)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("home"))
        .env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .output()
        .expect("spawn chela");
    let written = std::fs::read_to_string(&result).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&root);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(err.contains("[bad_cwd]"), "stderr:\n{err}");
    let value = serde_json::from_str::<serde_json::Value>(&written).unwrap_or_default();
    let summary = value["summary"].as_str().unwrap_or_default();
    assert!(summary.contains("[bad_cwd]"), "result: {written}");
    // chela#880 R1: no call was made, so the cost is the zero-call shape, exact $0 — the
    // same as a turn that failed before any request (usage_events.rs).
    assert_eq!(
        value["cost"]["usd"].as_f64(),
        Some(0.0),
        "result: {written}"
    );
}

/// chela#43 P3-b1b A1: a subagent (the kernel renders `CHELA_SUBAGENT`) refuses a trusted root
/// that is not canonical before any tool or model call: its parent checked the canonical form,
/// so one that resolves elsewhere now was swapped after that check.
#[test]
fn subagent_refuses_a_non_canonical_trusted_path() {
    let roots = std::env::temp_dir().join(format!("chela-a1-roots-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&roots);
    std::fs::create_dir_all(roots.join("real")).expect("real root");
    std::os::unix::fs::symlink(roots.join("real"), roots.join("link")).expect("link");
    let link = roots.join("link").display().to_string();
    let args = [
        "-p",
        "hi",
        "--output-format",
        "text",
        "--trusted-path",
        &link,
    ];
    // The default root as its parent made and renders it (a subagent creates none, A1).
    std::fs::create_dir_all(roots.join("base/chela-home")).expect("chela home");
    std::fs::create_dir_all(roots.join("base/.task-state")).expect("default root");
    let base = roots.canonicalize().expect("canonical").join("base");
    let (home, ts) = (base.join("chela-home"), base.join(".task-state"));
    let (home, ts) = (home.to_str().expect("utf-8"), ts.to_str().expect("utf-8"));
    let env = [
        ("CHELA_SUBAGENT", "1"),
        ("CHELA_HOME", home),
        ("CHELA_SUBAGENT_TASK_STATE_ROOT", ts),
    ];
    let out = chela_with(&roots.join("run"), &args, &env);
    let _ = std::fs::remove_dir_all(&roots);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(
        err.contains("[trusted_path]") && err.contains("not canonical") && err.contains(&link),
        "stderr:\n{err}"
    );
}

/// chela#114 B4 (I2-roots): `ln -s / ~/.task-state` after the parent rendered its default root.
/// The child resolves its own default to `/`, not the rendered string, and refuses to start
/// (exit 10, `[trusted_path]`) before any tool or model call; `/` is never trusted.
#[test]
fn default_root_swapped_to_symlink_refused() {
    let roots = std::env::temp_dir().join(format!("chela-114-swap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&roots);
    std::fs::create_dir_all(roots.join("base/chela-home")).expect("chela home");
    std::os::unix::fs::symlink("/", roots.join("base/.task-state")).expect("swap");
    let base = roots.canonicalize().expect("canonical").join("base");
    let (home, ts) = (base.join("chela-home"), base.join(".task-state"));
    let env = [
        ("CHELA_SUBAGENT", "1"),
        ("CHELA_HOME", home.to_str().expect("utf-8")),
        (
            "CHELA_SUBAGENT_TASK_STATE_ROOT",
            ts.to_str().expect("utf-8"),
        ),
    ];
    let args = ["-p", "hi", "--output-format", "text"];
    let out = chela_with(&roots.join("run"), &args, &env);
    let _ = std::fs::remove_dir_all(&roots);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(
        err.contains("[trusted_path]") && err.contains("moved or became a symlink"),
        "stderr:\n{err}"
    );
}

/// chela#114 A1: a subagent creates nothing under an unverified default root. Its parent made
/// and checked the root, so one missing here is refused (exit 10) and is not created.
#[test]
fn subagent_creates_no_default_root_before_the_check() {
    let roots = std::env::temp_dir().join(format!("chela-114-nocreate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&roots);
    std::fs::create_dir_all(roots.join("base/chela-home")).expect("chela home");
    let base = roots.canonicalize().expect("canonical").join("base");
    let (home, ts) = (base.join("chela-home"), base.join(".task-state"));
    let env = [
        ("CHELA_SUBAGENT", "1"),
        ("CHELA_HOME", home.to_str().expect("utf-8")),
        (
            "CHELA_SUBAGENT_TASK_STATE_ROOT",
            ts.to_str().expect("utf-8"),
        ),
    ];
    let args = ["-p", "hi", "--output-format", "text"];
    let out = chela_with(&roots.join("run"), &args, &env);
    let created = ts.exists();
    let _ = std::fs::remove_dir_all(&roots);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(
        err.contains("[trusted_path]") && err.contains("does not resolve (entity not found)"),
        "stderr:\n{err}"
    );
    assert!(!created, "the unverified default root was created");
}
