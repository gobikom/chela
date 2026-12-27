//! chela#651 P1b: `--approval-channel` hardens the kernel before anything else runs.
//!
//! Invariant: a session that offers the human channel is not dumpable, so a same-uid
//! process (an MCP server, a provider, a tool) cannot read the session key from
//! `/proc/<kernel>/mem`, `environ` or a core dump. Linux marks a non-dumpable
//! process's `/proc/<pid>` entries as owned by root, which is what this test checks.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};

/// 32 zero bytes, base64: a fixed session key; no frame is signed with it here.
const AUTH_INIT: &str =
    r#"{"type":"auth_init","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#;

/// Start a framed session, wait for `process_start`, and return the owner uid of
/// the kernel's `/proc/<pid>/environ` while it is running, plus our own uid.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // only Linux-gated tests use it (chela#1008)
fn proc_owner(extra: &[&str]) -> (u32, u32) {
    let root = std::env::temp_dir().join(format!(
        "chela-651-approval-{}-{}",
        extra.len(),
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home")).expect("create sandbox");
    let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(["--interactive", "--input-format", "stream-json"])
        .args(extra)
        .current_dir(&root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("home"))
        .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
        .env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn chela");
    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(stdin, "{AUTH_INIT}").expect("write auth_init");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let started = lines
        .by_ref()
        .map_while(Result::ok)
        .any(|line| line.contains(r#""type":"process_start""#));
    assert!(started, "the session never reached process_start");
    let owner = std::fs::metadata(format!("/proc/{}/environ", child.id()))
        .expect("stat /proc/<pid>/environ")
        .uid();
    let ours = std::fs::metadata("/proc/self/environ")
        .expect("stat /proc/self/environ")
        .uid();
    drop(stdin);
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&root);
    (owner, ours)
}

/// Verified by: with the flag the kernel's /proc entries are root-owned (not
/// dumpable); without it they belong to the invoking user, so the check is not
/// vacuous on this host.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE); checks /proc ownership.
#[cfg(target_os = "linux")]
#[test]
fn the_approval_channel_makes_the_kernel_non_dumpable() {
    let (plain, ours) = proc_owner(&[]);
    assert_eq!(
        plain, ours,
        "control: a plain framed session stays dumpable"
    );
    let (hardened, _) = proc_owner(&["--approval-channel"]);
    assert_eq!(
        hardened, 0,
        "--approval-channel must make the kernel non-dumpable"
    );
}

/// The flag on a non-framed session is a usage error (exit 10) naming the rule.
#[test]
fn the_approval_channel_without_framed_input_is_a_usage_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(["--interactive", "--approval-channel"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .stdin(Stdio::null())
        .output()
        .expect("run chela");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(10), "stdout:\n{stdout}");
    assert!(
        stdout.contains(r#""code":"usage""#)
            && stdout.contains("--approval-channel requires --input-format"),
        "stdout:\n{stdout}"
    );
}

/// chela#1008: off Linux a framed session asking for the human channel is refused before
/// `process_start` unless the build is protected (macOS hardened runtime, chela#609) —
/// the channel is never offered unhardened.
#[cfg(not(target_os = "linux"))]
#[test]
fn the_approval_channel_is_refused_unprotected_off_linux() {
    let root = std::env::temp_dir().join(format!("chela-1008-approval-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home")).expect("create sandbox");
    let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args([
            "--interactive",
            "--input-format",
            "stream-json",
            "--approval-channel",
        ])
        .current_dir(&root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("home"))
        .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
        .env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn chela");
    let mut stdin = child.stdin.take().expect("stdin");
    let _ = writeln!(stdin, "{AUTH_INIT}");
    drop(stdin);
    let out = child.wait_with_output().expect("wait chela");
    let _ = std::fs::remove_dir_all(&root);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_ne!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.contains(r#""type":"process_start""#),
        "an unhardened channel must never start: {stdout}"
    );
    // chela#609: macOS offers it, but not to the unsigned build a test runs.
    let why = if cfg!(target_os = "macos") {
        "--approval-channel refused: this chela is not signed with hardened runtime"
    } else {
        "--approval-channel refused: it requires Linux"
    };
    assert!(
        format!("{stdout}{stderr}").contains(why),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
}
