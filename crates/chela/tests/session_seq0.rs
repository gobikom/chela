//! chela#678 Invariant: seq 0 of every framed session is `process_start`.
//!
//! The runtime build can emit events before the session announces itself: the non-fatal
//! `policy_waived` (allow-all with a credential present) and `mcp_init_failed`, or the
//! fatal cause of a startup failure. Those events used to take seq 0. Now they are held
//! and written right after `process_start` (ordering, never renumbering).
#![cfg(unix)]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// 32 zero bytes, base64: a fixed session key; no frame is ever signed with it here.
const AUTH_INIT: &str =
    r#"{"type":"auth_init","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#;

/// Run a framed session that receives only `auth_init` and then EOF, and return its
/// stdout events as JSON values.
fn framed_session(root: &Path, args: &[&str]) -> Vec<serde_json::Value> {
    let _ = std::fs::remove_dir_all(root);
    std::fs::create_dir_all(root.join("home")).expect("create sandbox");
    let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(["--interactive", "--input-format", "stream-json"])
        .args(args)
        .current_dir(root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("home"))
        .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
        // A credential shape: it makes `has_credentials` true, so an explicit
        // `--policy allow-all` emits `policy_waived` during the runtime build.
        // Nothing is called — no prompt is ever sent.
        .env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn chela");
    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(stdin, "{AUTH_INIT}").expect("write auth_init");
    drop(stdin);
    let out = child.wait_with_output().expect("wait chela");
    let _ = std::fs::remove_dir_all(root);
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}")))
        .collect()
}

fn sandbox(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("chela-678-{name}-{}", std::process::id()))
}

fn seq_and_kind(events: &[serde_json::Value]) -> Vec<(u64, String)> {
    events
        .iter()
        .map(|v| {
            let kind = v["code"].as_str().or(v["type"].as_str()).expect("type");
            (v["seq"].as_u64().expect("seq"), kind.to_string())
        })
        .collect()
}

/// Verified by: `--policy allow-all` with a credential forces `policy_waived` during the
/// build; it must come right after `process_start`, never before it.
#[test]
fn policy_waived_follows_process_start_at_seq_0() {
    let events = framed_session(&sandbox("waived"), &["--policy", "allow-all"]);
    let shape = seq_and_kind(&events);
    assert_eq!(
        shape.first(),
        Some(&(0, "process_start".to_string())),
        "events: {shape:?}"
    );
    assert_eq!(events[0]["provider"], "anthropic");
    assert_eq!(
        shape.get(1),
        Some(&(1, "policy_waived".to_string())),
        "the held startup event follows process_start: {shape:?}"
    );
    assert_eq!(
        events.last().map(|v| v["type"].as_str()),
        Some(Some("process_end")),
        "events: {shape:?}"
    );
}

/// A startup failure is a session too: `process_start` (with only what was asked for),
/// then the fatal cause, then `process_end` with reason `startup_failed`.
#[test]
fn startup_failure_still_starts_with_process_start() {
    let root = sandbox("badcwd");
    let missing = root.join("does-not-exist");
    let missing = missing.to_str().expect("utf-8 temp path").to_string();
    let requested_model = "chatgpt-codex/gpt-5.5";
    let events = framed_session(&root, &["--model", requested_model, "--cwd", &missing]);
    let shape = seq_and_kind(&events);
    assert_eq!(
        shape.first(),
        Some(&(0, "process_start".to_string())),
        "events: {shape:?}"
    );
    assert_eq!(
        shape.get(1),
        Some(&(1, "bad_cwd".to_string())),
        "the held fatal cause follows process_start: {shape:?}"
    );
    assert_eq!(events[0]["model"], requested_model, "events: {events:?}");
    assert_eq!(events[0]["provider"], "codex", "events: {events:?}");
    let last = events.last().expect("events");
    assert_eq!(last["type"], "process_end", "events: {shape:?}");
    assert_eq!(last["reason"], "startup_failed", "events: {shape:?}");
}

/// chela#678 review r1: the build's `fail()` only queues its error during the hold, so
/// the startup-failure exit must re-check delivery after the flush. A startup failure
/// (no provider credential: exit 3) whose stdout cannot be written exits fail-closed (10).
#[test]
fn startup_failure_on_a_dead_stdout_exits_fail_closed() {
    let root = sandbox("devfull");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home")).expect("create sandbox");
    #[cfg(target_os = "linux")]
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("open /dev/full");
    // No /dev/full off Linux (chela#1008): a regular file under RLIMIT_FSIZE=0 (below)
    // fails every write the same way, with EFBIG instead of ENOSPC.
    #[cfg(not(target_os = "linux"))]
    let full = std::fs::File::create(root.join("stdout")).expect("stdout file");
    let mut command = Command::new(env!("CARGO_BIN_EXE_chela"));
    command
        .args(["--interactive", "--input-format", "stream-json"])
        .args(["--model", "gpt-5.5"])
        .current_dir(&root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("home"))
        .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
        .stdin(Stdio::piped())
        .stdout(full);
    #[cfg(not(target_os = "linux"))]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: setrlimit and signal are async-signal-safe between fork and exec.
        unsafe {
            command.pre_exec(|| {
                let limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: libc::RLIM_INFINITY,
                };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // An over-limit write then returns EFBIG instead of killing the process.
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                Ok(())
            });
        }
    }
    let mut child = command.stderr(Stdio::piped()).spawn().expect("spawn chela");
    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(stdin, "{AUTH_INIT}").expect("write auth_init");
    drop(stdin);
    let out = child.wait_with_output().expect("wait chela");
    let _ = std::fs::remove_dir_all(&root);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("StartupFailed") && err.contains("event delivery also failed"),
        "stderr:\n{err}"
    );
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
}
