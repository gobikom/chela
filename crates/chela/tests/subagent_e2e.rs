//! chela#750 end to end: the real binary as parent, a loopback Anthropic mock, and a real
//! child process spawned by the `agent` tool.
//!
//! The mock tells the two apart by whether the request offers the `agent` tool (only the
//! parent does). The parent calls `agent`; the child tries `write_file`, which its
//! definition (`tools: Read`) does not allow, then reports.
//!
//! Checked on the shipped binary:
//! - B3: the child's `write_file` is refused with `is not enabled`.
//! - B14: the child's `process_start` carries the parent's tool_use id, and the parent's
//!   log has `subagent_start` / `subagent_end` for it.
//! - B1: an unknown `subagent_type` is a tool error and starts no child.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const LIMIT: Duration = Duration::from_secs(120);
const CALL_ID: &str = "toolu_1";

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

fn tool_call_sse(tool: &str, input: &Value) -> String {
    let partial = serde_json::to_string(&input.to_string()).unwrap();
    sse(
        &format!(
            "event: content_block_start\n\
             data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"tool_use\",\"id\":\"{CALL_ID}\",\"name\":\"{tool}\",\"input\":{{}}}}}}\n\n\
             event: content_block_delta\n\
             data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":{partial}}}}}\n\n\
             event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n"
        ),
        "tool_use",
    )
}

fn text_sse(text: &str) -> String {
    sse(
        &format!(
            "event: content_block_start\n\
             data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"text\",\"text\":\"\"}}}}\n\n\
             event: content_block_delta\n\
             data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"{text}\"}}}}\n\n\
             event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n"
        ),
        "end_turn",
    )
}

fn read_request(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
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
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Some(String::from_utf8_lossy(&buf[header_end..]).into_owned())
}

/// Parent (offers `agent`): the agent call, then a closing text. Child (does not):
/// `write_file` first, then its report.
fn mock(agent_input: Value, child_delay: Duration) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let agent_input = agent_input.clone();
            std::thread::spawn(move || {
                let Some(body) = read_request(&mut stream) else {
                    return;
                };
                let results = body.matches(r#""type":"tool_result""#).count();
                let parent = body.contains(r#""name":"agent""#);
                if !parent {
                    std::thread::sleep(child_delay);
                }
                let reply = match (parent, results) {
                    (true, 0) => tool_call_sse("agent", &agent_input),
                    (true, _) => text_sse("parent done"),
                    (false, 0) => {
                        tool_call_sse("write_file", &json!({"file_path": "x", "content": "y"}))
                    }
                    (false, _) => text_sse(&format!("{} child report END", "long ".repeat(200))),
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

struct Run {
    root: PathBuf,
    stdout: String,
}

impl Run {
    fn events(&self, prefix: &str) -> Vec<Value> {
        let logs = self.root.join("chela-home/logs");
        let mut out = Vec::new();
        for entry in std::fs::read_dir(logs).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(prefix) {
                let text = std::fs::read_to_string(entry.path()).expect("log");
                out.extend(text.lines().filter_map(|l| serde_json::from_str(l).ok()));
            }
        }
        out
    }

    fn parent_tool_result(&self) -> Value {
        self.stdout
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find(|e| e["type"] == "tool_result" && e["id"] == CALL_ID)
            .unwrap_or_else(|| panic!("no parent tool_result in:\n{}", self.stdout))
    }
}

fn run(tag: &str, agent_input: Value) -> Run {
    let root = std::env::temp_dir().join(format!("chela-750-e2e-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for dir in ["home", "chela-home", "tmp", "work/.claude/agents"] {
        std::fs::create_dir_all(root.join(dir)).expect("sandbox");
    }
    std::fs::write(
        root.join("work/.claude/agents/rev.md"),
        "---\nname: rev\ndescription: reviews code\ntools: Read\nmodel: sonnet\n---\nYou are a reviewer.",
    )
    .expect("definition");
    let url = mock(agent_input, Duration::ZERO);
    let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args([
            "-p",
            "go",
            "--output-format",
            "stream-json",
            "--policy",
            "allow-all",
        ])
        .current_dir(root.join("work"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("chela-home"))
        .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
        .env("TMPDIR", root.join("tmp"))
        .env("CHELA_MODEL", "claude-opus-5")
        .env("CHELA_EVENT_LOG", "1")
        .env("CHELA_AGENT_ID", "parent")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .env("ANTHROPIC_BASE_URL", url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn chela");
    let deadline = Instant::now() + LIMIT;
    let mut stdout = child.stdout.take().expect("stdout");
    let mut stderr = child.stderr.take().expect("stderr");
    let out = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout.read_to_string(&mut s);
        s
    });
    let err = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });
    while child.try_wait().expect("wait").is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("parent did not exit within {LIMIT:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let stdout = out.join().expect("stdout reader");
    let stderr = err.join().expect("stderr reader");
    assert!(!stdout.is_empty(), "no stdout; stderr:\n{stderr}");
    Run { root, stdout }
}

fn cleanup(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn child_refuses_tool_outside_definition_and_events_link_parent_call_id() {
    let run = run(
        "link",
        json!({"subagent_type": "rev", "description": "review", "prompt": "look at it"}),
    );

    // The parent got the child's final text, with the provenance header.
    let result = run.parent_tool_result();
    let output = result["output"].as_str().unwrap_or_default();
    assert_eq!(result["is_error"], false, "{result}");
    assert!(output.starts_with("[subagent rev"), "{output}");
    // F6: the child's report is over 500 characters and arrives whole.
    assert!(output.ends_with("child report END"), "{output}");
    assert!(
        output.len() > 1000,
        "full text, not the 500-character summary: {}",
        output.len()
    );
    // The header names the child's real log file (it must exist by the time we look).
    let header_log = output
        .lines()
        .next()
        .and_then(|h| h.split(" · log ").nth(1))
        .map(|l| l.trim_end_matches(']'))
        .unwrap_or_else(|| panic!("no log in the header: {output}"));
    assert!(std::path::Path::new(header_log).exists(), "{header_log}");
    assert!(header_log.contains("events-parent-rev-"), "{header_log}");

    // B14: the child's own log is a separate file, linked to the parent's tool_use id.
    let child = run.events("events-parent-rev-");
    let start = child
        .iter()
        .find(|e| e["type"] == "process_start")
        .unwrap_or_else(|| panic!("no child process_start; stdout:\n{}", run.stdout));
    assert_eq!(start["parent_call_id"], CALL_ID, "{start}");

    // B3: the model in the child asked for write_file; the child refused it.
    let refused = child
        .iter()
        .find(|e| e["type"] == "tool_result" && e["is_error"] == true)
        .unwrap_or_else(|| panic!("no refused tool_result in child log: {child:?}"));
    assert!(
        refused["output"]
            .as_str()
            .unwrap_or_default()
            .contains("is not enabled"),
        "{refused}"
    );
    assert!(
        !run.root.join("work/x").exists(),
        "the refused write must not have happened"
    );

    // B14: the parent's log names the child and ends the call ok.
    let parent = run.events("events-parent-parent-");
    let ends: Vec<_> = parent
        .iter()
        .filter(|e| e["type"] == "subagent_end")
        .collect();
    assert!(parent
        .iter()
        .any(|e| e["type"] == "subagent_start" && e["call_id"] == CALL_ID));
    assert_eq!(ends.len(), 1, "{parent:?}");
    assert_eq!(ends[0]["status"], "ok", "{}", ends[0]);
    assert_eq!(ends[0]["child_log"], header_log, "{}", ends[0]);
    assert!(
        parent
            .iter()
            .all(|e| e["type"] != "process_start" || e.get("parent_call_id").is_none()),
        "the parent is not itself a subagent"
    );
    cleanup(&run.root);
}

#[test]
fn unknown_subagent_type_is_a_tool_error_and_starts_no_child() {
    let run = run(
        "unknown",
        json!({"subagent_type": "nope", "description": "d", "prompt": "p"}),
    );
    let result = run.parent_tool_result();
    assert_eq!(result["is_error"], true, "{result}");
    let output = result["output"].as_str().unwrap_or_default();
    assert!(
        output.contains("unknown subagent_type \"nope\"") && output.contains("known: rev"),
        "{output}"
    );
    assert!(
        run.events("events-parent-rev-").is_empty(),
        "no child may have started"
    );
    cleanup(&run.root);
}

/// B12: when the parent dies without a session token (plain one-shot, no handler runs),
/// the child is in its own process group, so nothing signals it. It must still go.
#[test]
fn killing_the_parent_takes_the_subagent_with_it() {
    let root = std::env::temp_dir().join(format!("chela-750-e2e-orphan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for dir in ["home", "chela-home", "tmp", "work/.claude/agents"] {
        std::fs::create_dir_all(root.join(dir)).expect("sandbox");
    }
    std::fs::write(
        root.join("work/.claude/agents/rev.md"),
        "---\nname: rev\ndescription: d\ntools: Read\n---\nYou review.",
    )
    .expect("definition");
    // The child's first model call hangs for 60 s, so it is alive until killed.
    let url = mock(
        json!({"subagent_type": "rev", "description": "d", "prompt": "p"}),
        Duration::from_secs(60),
    );
    let mut parent = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args([
            "-p",
            "go",
            "--output-format",
            "stream-json",
            "--policy",
            "allow-all",
        ])
        .current_dir(root.join("work"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("chela-home"))
        .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
        .env("TMPDIR", root.join("tmp"))
        .env("CHELA_MODEL", "claude-opus-5")
        .env("CHELA_EVENT_LOG", "1")
        .env("CHELA_AGENT_ID", "parent")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .env("ANTHROPIC_BASE_URL", url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn chela");
    // The child's log file name ends in its pid.
    let deadline = Instant::now() + Duration::from_secs(60);
    let child_pid: u32 = loop {
        let found = std::fs::read_dir(root.join("chela-home/logs"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.strip_prefix("events-parent-rev-")?
                    .strip_suffix(".jsonl")?
                    .rsplit('-')
                    .next()?
                    .parse()
                    .ok()
            })
            .next();
        if let Some(pid) = found {
            break pid;
        }
        assert!(Instant::now() < deadline, "the subagent never started");
        std::thread::sleep(Duration::from_millis(50));
    };
    let alive = |pid: u32| Path::new(&format!("/proc/{pid}")).exists();
    assert!(
        alive(child_pid),
        "the subagent must be running before the parent is killed"
    );
    parent.kill().expect("kill parent");
    let _ = parent.wait();
    let gone_by = Instant::now() + Duration::from_secs(15);
    while alive(child_pid) && Instant::now() < gone_by {
        std::thread::sleep(Duration::from_millis(100));
    }
    let survived = alive(child_pid);
    if survived {
        // Do not leave it behind for the next run.
        // SAFETY: SIGKILL to a pid this test just observed.
        unsafe { libc::kill(child_pid as i32, libc::SIGKILL) };
    }
    cleanup(&root);
    assert!(!survived, "the subagent outlived its parent");
}
