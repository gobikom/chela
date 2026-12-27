//! chela#45: a disabled skill is refused through the real run path. `chela -p` against a loopback
//! Anthropic mock whose model calls the `skill` tool once. The project's only skill carries the
//! name of a built-in alias (`prp-core:prp-plan`): enabled it serves the file, disabled it is
//! refused and the built-in of that alias is not served instead.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

const NAME: &str = "prp-core:prp-plan";

fn sse(blocks: &str, stop: &str) -> String {
    format!(
        "event: message_start\n\
         data: {{\"type\":\"message_start\",\"message\":{{\"id\":\"m\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"mock\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{{\"input_tokens\":5,\"output_tokens\":1}}}}}}\n\n\
         {blocks}\
         event: message_delta\n\
         data: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"{stop}\",\"stop_sequence\":null}},\"usage\":{{\"input_tokens\":5,\"output_tokens\":2}}}}\n\n\
         event: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
    )
}

fn block(start: &str, delta: &str) -> String {
    format!(
        "event: content_block_start\ndata: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{start}}}\n\n\
         event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{delta}}}\n\n\
         event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n"
    )
}

fn read_request(stream: &mut TcpStream) -> Option<String> {
    let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
    let header_end = loop {
        let n = stream.read(&mut chunk).ok().filter(|n| *n > 0)?;
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_lowercase();
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    while buf.len() < header_end + len {
        match stream.read(&mut chunk) {
            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    Some(String::from_utf8_lossy(&buf[header_end..]).into_owned())
}

/// First request: call the `skill` tool; once a tool result is in the request: say done.
fn mock() -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let Some(body) = read_request(&mut stream) else {
                    return;
                };
                let reply = if body.contains(r#""type":"tool_result""#) {
                    let text = block(
                        r#"{"type":"text","text":""}"#,
                        r#"{"type":"text_delta","text":"done"}"#,
                    );
                    sse(&text, "end_turn")
                } else {
                    let input = serde_json::to_string(&json!({"skill": NAME}).to_string()).unwrap();
                    let call = block(
                        r#"{"type":"tool_use","id":"call_0","name":"skill","input":{}}"#,
                        &format!(r#"{{"type":"input_json_delta","partial_json":{input}}}"#),
                    );
                    sse(&call, "tool_use")
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{reply}"
                );
            });
        }
    });
    url
}

/// One `chela` run in `project`; the `tool_result` event for the skill call.
fn tool_result(
    root: &std::path::Path,
    project: &std::path::Path,
    args: &[&str],
    url: &str,
) -> Option<Value> {
    let output = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(args)
        .current_dir(project)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("chela-home"))
        .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
        .env("TMPDIR", root.join("tmp"))
        .env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .env("ANTHROPIC_BASE_URL", url)
        .stdin(Stdio::null())
        .output()
        .expect("run chela");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|e| e["type"] == "tool_result" && e["id"] == "call_0")
}

#[test]
fn a_disabled_only_skill_is_refused_and_not_served_by_the_builtin() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let project = root.join("project");
    for sub in [
        "home",
        "chela-home",
        "tmp",
        "project/.claude/commands/prp-core",
    ] {
        std::fs::create_dir_all(root.join(sub)).unwrap();
    }
    std::fs::write(project.join(".git"), "gitdir: ../elsewhere\n").unwrap();
    std::fs::write(
        project.join(".claude/commands/prp-core/prp-plan.md"),
        "FS-PLAN-BODY\n",
    )
    .unwrap();
    let url = mock();
    let prompt = [
        "-p",
        "go",
        "--output-format",
        "stream-json",
        "--policy",
        "headless",
        "--mcp",
        "none",
    ];
    let before = tool_result(&root, &project, &prompt, &url).expect("a skill tool_result");
    assert!(before.to_string().contains("FS-PLAN-BODY"), "{before}");
    // Disable the project's only skill with the real command, then run again.
    let off = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(["skills", "disable", NAME])
        .current_dir(&project)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
        .env("TMPDIR", root.join("tmp"))
        .env("CHELA_HOME", root.join("chela-home"))
        .status()
        .unwrap();
    assert!(off.success());
    let after = tool_result(&root, &project, &prompt, &url).expect("a skill tool_result");
    let text = after.to_string();
    assert!(
        text.contains("skill disabled: prp-core:prp-plan"),
        "{after}"
    );
    assert!(!text.contains("FS-PLAN-BODY"), "{after}");
    // The built-in plan was not served in its place: its text is never in the result.
    let builtin = chela_kernel::builtin_skills::resolve_builtin("plan").expect("built-in plan");
    let first_line = builtin.lines().find(|l| l.len() > 20).expect("a line");
    assert!(!text.contains(first_line), "{after}");
}
