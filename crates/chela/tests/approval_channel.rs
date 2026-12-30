//! chela#651 P1b: `--approval-channel` hardens the kernel before anything else runs.
//!
//! Invariant: a session that offers the human channel is not dumpable, so a same-uid
//! process (an MCP server, a provider, a tool) cannot read the session key from
//! `/proc/<kernel>/mem`, `environ` or a core dump. Linux marks a non-dumpable
//! process's `/proc/<pid>` entries as owned by root, which is what this test checks.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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
    downgrade: bool,
    args: &[&str],
    frames: &[serde_json::Value],
) -> Vec<serde_json::Value> {
    let (events, stderr) =
        channel_chat_output(marker, credentials, probe, downgrade, args, frames, |_| {});
    assert_sandbox_stderr(&stderr, probe, downgrade);
    events
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn channel_chat_output(
    marker: Option<&str>,
    credentials: bool,
    probe: bool,
    downgrade: bool,
    args: &[&str],
    frames: &[serde_json::Value],
    setup: impl FnOnce(&mut Command),
) -> (Vec<serde_json::Value>, String) {
    use chela_transport::session_spool::input::{parse_auth_init_line, sign_frame};
    use serde_json::json;

    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("scratch");
    let path = |name| root.path().join(name);
    for dir in ["home", "chela-home", "ws", "tmp"] {
        std::fs::create_dir(path(dir)).expect("fixture directory");
    }
    if downgrade {
        std::fs::create_dir_all(path("home/.config/chela/secrets.json")).unwrap();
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
    setup(&mut command);
    let mut child = command.spawn().expect("spawn chela");
    let mut stderr = child.stderr.take().expect("stderr");
    let drain = std::thread::spawn(move || {
        let mut text = String::new();
        stderr.read_to_string(&mut text).expect("stderr");
        text
    });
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
        let (kind, field, value) = match frame["type"].as_str() {
            Some("command") => ("command_reply", "command", &frame["name"]),
            Some("prompt") => ("turn_end", "type", &serde_json::Value::from("turn_end")),
            _ => ("user_shell_result", "id", &frame["id"]),
        };
        loop {
            let event = match rx.recv_timeout(std::time::Duration::from_secs(60)) {
                Ok(event) => event,
                Err(error) => {
                    let _ = child.kill();
                    child.wait().expect("reap chela");
                    panic!(
                        "waiting for {kind}: {error}; {events:#?}\n{}",
                        drain.join().unwrap()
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
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll chela") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait().expect("reap chela");
            panic!("chela did not exit; {events:#?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    reader.join().expect("event reader");
    let stderr = drain.join().expect("stderr reader");
    events.extend(rx);
    assert!(status.success(), "{events:#?}\nstderr:\n{stderr}");
    assert!(!path("ws/ran.marker").exists(), "command ran: {events:#?}");
    (events, stderr)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn assert_sandbox_stderr(stderr: &str, probe: bool, downgrade: bool) {
    if downgrade {
        assert!(!stderr.contains("secrets.json"), "{stderr}");
        assert_eq!(
            stderr.contains("WARNING: the secrets config failed to load"),
            !probe,
            "{stderr}"
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn terminal_channel_defaults_without_restricting_slash_commands() {
    use serde_json::json;

    let frames = [
        json!({"type": "command", "id": "t1", "name": "tasks", "args": "list"}),
        json!({"type": "command", "id": "o1", "name": "orchestrate", "args": "status"}),
    ];
    let supported = sandbox_supported();
    for (marker, args, default, sandbox, restricted, credentials) in [
        (Some("1"), &[][..], true, "workspace-write", false, true),
        (Some("1"), &[][..], true, "workspace-write", false, false),
        (None, &[][..], false, "", false, true),
        (
            Some("1"),
            &["--sandbox", "workspace-write"],
            false,
            "workspace-write",
            true,
            true,
        ),
        (
            Some("1"),
            &["--sandbox", "danger-full-access"],
            false,
            "danger-full-access",
            true,
            true,
        ),
        (Some("1"), &["--policy", "allow-all"], false, "", true, true),
    ] {
        let events = channel_chat(marker, credentials, true, false, args, &frames);
        let start = &events[0];
        assert_eq!(start["type"], "process_start", "{events:#?}");
        assert_eq!(
            start["sandbox_default"].as_bool().unwrap_or(false),
            default,
            "{start}"
        );
        assert_eq!(start["sandbox"].as_str().unwrap_or(""), sandbox, "{start}");
        let notice = events.iter().find(|e| e["code"] == "sandbox_default");
        if default && supported {
            assert_eq!(start["confinement_active"], true, "{start}");
            assert_eq!(start["bash"], "confined", "{start}");
        } else if default {
            eprintln!("skipping confinement assertions: no filesystem sandbox");
        }
        assert_eq!(notice.is_some(), default && supported, "{events:#?}");
        if let Some(notice) = notice {
            assert!(!notice["message"].to_string().contains("danger-full-access"));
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
fn terminal_channel_reports_unavailable_or_downgraded_sandbox() {
    for (probe, downgrade) in [(false, false), (false, true), (true, true)] {
        if probe && !sandbox_supported() {
            eprintln!("skipping downgrade row: no filesystem sandbox");
            continue;
        }
        for credentials in [false, true] {
            let frame = serde_json::json!({"type":"user_shell","id":"s1","command":"echo ran > ran.marker"});
            let frames = if probe {
                &[][..]
            } else {
                std::slice::from_ref(&frame)
            };
            let events = channel_chat(Some("1"), credentials, probe, downgrade, &[], frames);
            let start = &events[0];
            assert_eq!(start["sandbox_default"], true, "{start}");
            assert_eq!(start["sandbox"], "workspace-write", "{start}");
            assert_eq!(start["confinement_active"], false, "{start}");
            let off = "Commands are off. To opt out, start with --policy allow-all.";
            let (bash, code, message) = if probe {
                let (bash, effect) = if credentials {
                    ("off", off)
                } else {
                    (
                        "confined",
                        "Commands still run inside the sandbox but can read those files.",
                    )
                };
                (bash, "sandbox_confinement_downgraded", format!("The sandbox cannot protect credential and secret files: the secrets config failed to load. {effect}"))
            } else {
                ("off", "bash_unavailable", format!("Could not start the sandbox: filesystem confinement is not available here. {off}"))
            };
            assert_eq!(start["bash"], bash, "{start}");
            let notices: Vec<_> = events
                .iter()
                .filter(|e| {
                    let code = e["code"].as_str().unwrap_or_default();
                    code.starts_with("sandbox_")
                        || matches!(code, "bash_unavailable" | "commands_unconfined")
                })
                .collect();
            assert_eq!(notices.len(), 1, "{events:#?}");
            assert_eq!(notices[0]["code"], code);
            assert_eq!(notices[0]["message"], message);
            let secret_notices: Vec<_> = events
                .iter()
                .filter(|e| e["code"] == "secrets_config_failed")
                .collect();
            assert_eq!(
                secret_notices.len(),
                usize::from(!probe && downgrade),
                "{events:#?}"
            );
            for notice in secret_notices {
                assert_eq!(notice["message"], "The secrets config failed to load.");
                assert_eq!(notice["fatal"], false);
            }
            if !frames.is_empty() {
                #[rustfmt::skip]
                let output = events.iter().find(|e| e["type"] == "user_shell_result").unwrap();
                assert_eq!(output["output"], message);
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn sandbox_supported() -> bool {
    chela_tools::bash::preset_sandbox_status(
        &std::env::current_dir().unwrap(),
        Some(chela_kernel::config::SandboxPreset::WorkspaceWrite),
    )
    .filesystem_active
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
#[rustfmt::skip]
fn failed_preset_reports_off_and_allow_all_opts_out() {
    for (args, want) in [
        (&["--sandbox", "workspace-write"][..], "off"),
        (&["--sandbox", "danger-full-access"][..], "off"),
        (&["--policy", "allow-all"][..], "unconfined"),
    ] {
        let events = channel_chat(Some("1"), true, false, false, args, &[]);
        assert_eq!(events[0]["bash"], want, "{events:#?}");
    }
    for (credentials, mode) in [(false, "ask"), (false, "auto"), (true, "ask"), (true, "auto")] {
        let frame = serde_json::json!({"type":"user_shell","id":"s1","command":"echo ran > ran.marker"});
        let events = channel_chat(Some("1"), credentials, false, false, &["--sandbox", "workspace-write", "--approval-commands", mode], &[frame]);
        assert_eq!(events[0]["bash"], "off", "{events:#?}");
        let result = events.iter().find(|e| e["type"] == "user_shell_result").unwrap();
        assert_eq!(result["blocked"], "sandbox.startup", "{result}");
        assert_eq!(result["output"], "Could not start the sandbox: filesystem confinement is not available here. Commands are off.");
        let notice = events.iter().find(|e| e["code"] == "sandbox_unavailable").unwrap();
        assert!(notice["message"].as_str().unwrap().starts_with("operator sandbox preset 'workspace-write' requires filesystem confinement: "), "{notice}");
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn agent_bridge_refuses_bash_after_a_failed_sandbox_start() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let claude = dir.path().join("claude");
    std::fs::write(&claude, r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"type":"control_request"'*) echo '{"type":"control_response","success":true}' ;;
    *'"type":"user"'*)
      echo '{"type":"control_request","request_id":"bash","request":{"subtype":"mcp_message","server_name":"chela","message":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"bash","arguments":{"command":"echo ran > ran.marker"}}}}}'
      IFS= read -r answer
      echo '{"type":"result","session_id":"s","num_turns":1}' ;;
  esac
done
"#).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o700)).unwrap();
    let prompt = serde_json::json!({"type":"prompt","id":"p1","text":"run a command"});
    let (events, stderr) = channel_chat_output(
        Some("1"),
        false,
        false,
        false,
        &["--approval-commands", "auto"],
        &[prompt],
        |cmd| {
            cmd.env("CHELA_MODEL", "agent/claude-sonnet-5-5")
                .env("CLAUDE_BIN", &claude);
        },
    );
    let notice = events
        .iter()
        .find(|e| e["code"] == "bash_unavailable")
        .unwrap();
    let refusal = events
        .iter()
        .find(|e| e["code"] == "turn_error")
        .unwrap_or_else(|| panic!("{events:#?}\n{stderr}"));
    assert_eq!(refusal["kind"], "policy_capability_denied", "{refusal}");
    assert_eq!(refusal["message"], notice["message"], "{refusal}");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
#[rustfmt::skip]
fn approval_chat_refuses_external_workers() {
    let frame = serde_json::json!({"type":"command","id":"o","name":"orchestrate","args":"--batch missing.json --worker exec-claude --claude-bin /bin/sh"});
    let events = channel_chat(Some("1"), false, false, false, &[], &[frame]);
    let reply = events.iter().find(|e| e["type"] == "command_reply").unwrap();
    assert_eq!(reply["lines"], serde_json::json!(["[orchestrate] an external worker cannot be confined; run chela orchestrate from a shell"]));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn signed_file_commands_are_advertised_and_reply_once() {
    use serde_json::json;
    let names = ["changes", "diff", "undo", "redo"];
    let frames: Vec<_> = names
        .iter()
        .map(|name| {
            json!({
                "type": "command", "id": name, "name": name,
                "args": if *name == "changes" { "" } else { "42 \"some file\"" },
            })
        })
        .collect();
    let events = channel_chat(Some("1"), false, false, false, &[], &frames);
    let commands = events[0]["commands"].as_array().unwrap();
    for name in names {
        assert!(commands.contains(&json!(name)), "{commands:?}");
        let replies: Vec<_> = events
            .iter()
            .filter(|e| e["type"] == "command_reply" && e["command"] == name)
            .collect();
        assert_eq!(replies.len(), 1, "{events:#?}");
        if name == "changes" {
            assert!(replies[0]["lines"]
                .to_string()
                .contains("No recorded file changes"));
        } else {
            assert!(replies[0]["lines"].to_string().contains("Unknown turn 42"));
            let audit: Vec<_> = events
                .iter()
                .filter(|e| e["type"] == "turn_files" && e["action"] == name)
                .collect();
            if name == "diff" {
                assert!(audit.is_empty(), "{events:#?}");
                assert_eq!(replies[0]["code"], "refused");
            } else {
                assert_eq!(audit.len(), 1, "{events:#?}");
                assert_eq!(audit[0]["turn"], 42);
                assert_eq!(audit[0]["files"], json!([]));
            }
        }
    }
    assert!(!events.iter().any(|e| e["type"] == "turn_start"));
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
