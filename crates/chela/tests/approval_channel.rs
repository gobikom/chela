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

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(dead_code)]
mod common;

/// Drive the binary without a provider request. A missing TMPDIR prevents the sandbox probe.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn channel_chat(
    marker: Option<&str>,
    credentials: bool,
    probe: bool,
    args: &[&str],
    frames: &[serde_json::Value],
) -> Vec<serde_json::Value> {
    use chela_transport::session_spool::input::{parse_auth_init_line, sign_frame};
    use serde_json::json;

    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("scratch");
    let path = |name| root.path().join(name);
    for dir in ["home", "chela-home", "ws", "tmp"] {
        std::fs::create_dir(path(dir)).expect("fixture directory");
    }
    let mut command = Command::new(common::chela_bin(true));
    command
        .args([
            "--interactive",
            "--input-format",
            "stream-json",
            "--approval-channel",
        ])
        .args(args)
        .current_dir(path("ws"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", path("home"))
        .env("CHELA_HOME", path("chela-home"))
        .env("CLAUDE_CONFIG_HOME", path("no-claude-store"))
        .env("TMPDIR", path(if probe { "tmp" } else { "missing" }))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(marker) = marker {
        command.env("CHELA_TERMINAL_CHAT", marker);
    }
    if credentials {
        command
            .env("CHELA_MODEL", "claude-opus-5")
            .env("ANTHROPIC_API_KEY", "sk-ant-mock");
    } else {
        command
            .env("CHELA_MODEL", "gpt-5.5")
            .env("OPENAI_API_KEY", "sk-mock");
    }
    let mut child = command.spawn().expect("spawn chela");
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let line = line.expect("read event");
            let event = serde_json::from_str::<serde_json::Value>(&line).expect(&line);
            if tx.send(event).is_err() {
                break;
            }
        }
    });
    let key = parse_auth_init_line(AUTH_INIT).expect("session key");
    let send = |stdin: &mut std::process::ChildStdin, mut frame: serde_json::Value, n| {
        frame["epoch"] = json!(0);
        frame["n"] = json!(n);
        writeln!(stdin, "{}", sign_frame(&key, &frame)).expect("send frame");
    };
    writeln!(stdin, "{AUTH_INIT}").expect("auth_init");
    let mut events = Vec::new();
    for (i, frame) in frames.iter().enumerate() {
        send(&mut stdin, frame.clone(), i + 1);
        let (kind, field, value) = if frame["type"] == "command" {
            ("command_reply", "command", &frame["name"])
        } else {
            ("user_shell_result", "id", &frame["id"])
        };
        loop {
            let event = match rx.recv_timeout(std::time::Duration::from_secs(60)) {
                Ok(event) => event,
                Err(error) => {
                    let _ = child.kill();
                    let out = child.wait_with_output().expect("reap chela");
                    panic!(
                        "waiting for {kind}: {error}; {events:#?}\n{}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                }
            };
            let found = event["type"] == kind && event[field] == *value;
            events.push(event);
            if found {
                break;
            }
        }
    }
    // Ending earlier would discard queued work.
    send(
        &mut stdin,
        json!({"type": "end", "id": "end"}),
        frames.len() + 1,
    );
    drop(stdin);
    let out = child.wait_with_output().expect("wait chela");
    reader.join().expect("event reader");
    events.extend(rx);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{events:#?}\nstderr:\n{stderr}");
    assert!(!path("ws/ran.marker").exists(), "command ran: {events:#?}");
    events
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn terminal_channel_defaults_without_restricting_slash_commands() {
    use serde_json::json;

    let frames = [
        json!({"type": "command", "id": "t1", "name": "tasks", "args": "list"}),
        json!({"type": "command", "id": "o1", "name": "orchestrate", "args": "status"}),
    ];
    for (marker, args, default, sandbox, restricted) in [
        (Some("1"), &[][..], true, "workspace-write", false),
        (None, &[][..], false, "", false),
        (
            Some("1"),
            &["--sandbox", "workspace-write"],
            false,
            "workspace-write",
            true,
        ),
        (
            Some("1"),
            &["--sandbox", "danger-full-access"],
            false,
            "danger-full-access",
            true,
        ),
        (Some("1"), &["--policy", "allow-all"], false, "", true),
    ] {
        let events = channel_chat(marker, true, true, args, &frames);
        let start = &events[0];
        assert_eq!(start["type"], "process_start", "{events:#?}");
        assert_eq!(
            start["sandbox_default"].as_bool().unwrap_or(false),
            default,
            "{start}"
        );
        assert_eq!(start["sandbox"].as_str().unwrap_or(""), sandbox, "{start}");
        let notice = events.iter().find(|e| e["code"] == "sandbox_default");
        assert_eq!(
            notice.is_some(),
            default && start["confinement_active"] == true,
            "{events:#?}"
        );
        if let Some(notice) = notice {
            assert!(notice["message"].as_str().unwrap().contains(
                "To opt out, start with --sandbox danger-full-access or --policy allow-all."
            ));
        }
        for (name, expected) in [
            ("tasks", "0 tasks"),
            ("orchestrate", "no batch was started"),
        ] {
            let reply = events
                .iter()
                .find(|e| e["type"] == "command_reply" && e["command"] == name)
                .expect("command reply");
            let lines = reply["lines"].to_string();
            assert!(
                lines.contains(if restricted {
                    "runs with CLI restrictions"
                } else {
                    expected
                }),
                "{reply}"
            );
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn terminal_channel_refuses_shell_when_the_default_cannot_start() {
    use serde_json::json;

    let shell = json!({"type": "user_shell", "id": "s1", "command": "echo ran > ran.marker"});
    for mode in ["ask", "auto"] {
        for credentials in [false, true] {
            let events = channel_chat(
                Some("1"),
                credentials,
                false,
                &["--approval-commands", mode],
                std::slice::from_ref(&shell),
            );
            let start = &events[0];
            assert_eq!(
                start["confinement_active"], false,
                "{mode} / {credentials}: {start}"
            );
            assert_eq!(
                start["sandbox"], "workspace-write",
                "{mode} / {credentials}: {start}"
            );
            assert_eq!(start["sandbox_default"], true, "{start}");
            assert!(
                events.iter().any(|e| e["code"] == "sandbox_unavailable"),
                "{events:#?}"
            );
            assert!(
                !events
                    .iter()
                    .any(|e| e["code"] == "sandbox_default" || e["code"] == "commands_unconfined"),
                "{events:#?}"
            );
            let result = events
                .iter()
                .find(|e| e["type"] == "user_shell_result")
                .expect("shell result");
            assert!(result["exit_code"].is_null(), "{result}");
            if credentials {
                assert_eq!(result["blocked"], "headless.bash-capability", "{result}");
                assert!(events.iter().any(|e| e["code"] == "bash_unavailable"
                    && e["message"].as_str().unwrap().contains("Could not start the sandbox: filesystem confinement is not available here")), "{events:#?}");
            } else {
                assert!(
                    result["output"]
                        .as_str()
                        .unwrap()
                        .contains("requires filesystem confinement"),
                    "{result}"
                );
            }
        }
    }
}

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
