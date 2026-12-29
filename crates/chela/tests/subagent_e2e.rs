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
#![cfg(unix)]

use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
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
    tool_calls_sse(&[(CALL_ID, tool, input.clone())])
}

fn tool_call_sse_as(id: &str, tool: &str, input: &Value) -> String {
    tool_calls_sse(&[(id, tool, input.clone())])
}

/// One assistant message with several tool_use blocks, `(id, tool, input)` each.
fn tool_calls_sse(calls: &[(&str, &str, Value)]) -> String {
    let blocks: String = calls
        .iter()
        .enumerate()
        .map(|(index, (id, tool, input))| block_sse(index, id, tool, input))
        .collect();
    sse(&blocks, "tool_use")
}

fn block_sse(index: usize, id: &str, tool: &str, input: &Value) -> String {
    let partial = serde_json::to_string(&input.to_string()).unwrap();
    format!(
        "event: content_block_start\n\
         data: {{\"type\":\"content_block_start\",\"index\":{index},\"content_block\":{{\"type\":\"tool_use\",\"id\":\"{id}\",\"name\":\"{tool}\",\"input\":{{}}}}}}\n\n\
         event: content_block_delta\n\
         data: {{\"type\":\"content_block_delta\",\"index\":{index},\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":{partial}}}}}\n\n\
         event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":{index}}}\n\n"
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

/// What the parent's model does.
#[derive(Clone, Copy)]
enum Parent {
    /// One `agent` call (the input given), then a closing text.
    One,
    /// As `One`, but the child makes three tool calls with canary names and arguments
    /// (chela#65 item 8b), then reports.
    Progress,
    /// As `One`, with a presence-only launch environment probe in both processes.
    GrantEnvProbe,
    /// Two `agent` calls in ONE assistant message, then a closing text.
    Two,
    /// One background `agent` call, then text with no tool call, then (once the
    /// completion has been injected) a closing text.
    Background,
    /// One background `agent` call, then `done` straight away, with the child still out.
    BackgroundThenDone,
    /// As `One`, but the child calls `msg_send` first; the parent's next request says whether
    /// it carried a fenced mail block.
    Mail,
}

/// Parent (offers `agent`) per `Parent`. Child (does not): `write_file` first, then its
/// report, after `child_delay`.
fn mock(
    parent_mode: Parent,
    agent_input: Value,
    child_delay: Duration,
    child_observed: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    mock_failed: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    full_text_sabotage: Option<PathBuf>,
) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let child_started =
        std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let agent_input = agent_input.clone();
            let child_started = child_started.clone();
            let child_observed = child_observed.clone();
            let mock_failed = mock_failed.clone();
            let full_text_sabotage = full_text_sabotage.clone();
            std::thread::spawn(move || {
                let Some(body) = read_request(&mut stream) else {
                    return;
                };
                let results = body.matches(r#""type":"tool_result""#).count();
                let parent = body.contains(r#""name":"agent""#);
                if !parent {
                    // Notify the parent response only after the child's first model
                    // request arrived; no scheduling-dependent sleep is needed to
                    // establish that the child actually started before `done`.
                    let (started, ready) = &*child_started;
                    *started.lock().unwrap() = true;
                    ready.notify_all();
                    // chela#878: make every scratch dir's `full.txt` a directory, so the
                    // child's end-of-run save fails while `result.json` still works. This
                    // runs before the first reply, so the failure is certain by the time
                    // the child writes at its end.
                    if let Some(tmp) = &full_text_sabotage {
                        let entries =
                            std::fs::read_dir(tmp).expect("sabotage: read the sandbox tmp dir");
                        for entry in entries.flatten() {
                            let scratch = entry.path();
                            if scratch
                                .file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| n.starts_with("chela-subagent-"))
                            {
                                // Re-runs on the child's later requests are expected; any
                                // other failure must not pass as a silent no-op sabotage.
                                if let Err(e) = std::fs::create_dir(scratch.join("full.txt")) {
                                    if e.kind() != std::io::ErrorKind::AlreadyExists {
                                        panic!("sabotage full.txt: {e}");
                                    }
                                }
                            }
                        }
                    }
                    std::thread::sleep(child_delay);
                }
                if parent && matches!(parent_mode, Parent::BackgroundThenDone) && results > 0 {
                    let (started, ready) = &*child_started;
                    let (started, _) = ready
                        .wait_timeout_while(started.lock().unwrap(), LIMIT, |started| !*started)
                        .unwrap();
                    if !*started {
                        if let Some(failed) = &mock_failed {
                            failed.store(true, std::sync::atomic::Ordering::Release);
                        }
                        return;
                    }
                    if let Some(observed) = child_observed {
                        // The test checks /proc after obtaining the PID, before the
                        // parent receives done; a failed precondition cannot pass vacuously.
                        let deadline = Instant::now() + Duration::from_secs(30);
                        while !observed.load(std::sync::atomic::Ordering::Acquire) {
                            if Instant::now() >= deadline {
                                if let Some(failed) = &mock_failed {
                                    failed.store(true, std::sync::atomic::Ordering::Release);
                                }
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
                let reply = match (parent, parent_mode, results) {
                    (
                        true,
                        Parent::One | Parent::Progress | Parent::GrantEnvProbe | Parent::Mail,
                        0,
                    ) => tool_call_sse("agent", &agent_input),
                    (false, Parent::GrantEnvProbe, 0) => {
                        tool_call_sse("read_file", &json!({"file_path": "probe.txt"}))
                    }
                    // #122 R2 + chela#129: the framing line AND the whole mail block (header,
                    // sender, nonce, body, matching footer) travel in the mail message itself.
                    (true, Parent::Mail, _) if mail_block_present(&body) => {
                        text_sse("parent saw mail")
                    }
                    (true, Parent::Two, 0) => tool_calls_sse(&[
                        ("toolu_1", "agent", agent_input.clone()),
                        ("toolu_2", "agent", agent_input.clone()),
                    ]),
                    (true, Parent::Background | Parent::BackgroundThenDone, 0) => {
                        tool_call_sse("agent", &agent_input)
                    }
                    (true, Parent::BackgroundThenDone, _) => {
                        tool_call_sse_as("done_1", "done", &json!({"summary": "parent finished"}))
                    }
                    (true, Parent::Background, _) if !body.contains("Background agent") => {
                        text_sse("waiting for it")
                    }
                    (true, _, _) => text_sse("parent done"),
                    (false, Parent::Progress, 0) => {
                        tool_call_sse("read_file", &json!({"file_path": "CANARY_PATH_ONE.txt"}))
                    }
                    (false, Parent::Progress, 1) => tool_call_sse(
                        "mcp__canary_srv__canary_tool",
                        &json!({"canary_arg": "CANARY_ARG_TWO"}),
                    ),
                    (false, Parent::Progress, 2) => tool_call_sse(
                        "canary_unknown_tool",
                        &json!({"canary_arg": "CANARY_ARG_THREE"}),
                    ),
                    (false, Parent::Mail, 0) => {
                        tool_call_sse_as("toolu_c1", "msg_send", &json!({"body": "found a bug"}))
                    }
                    (false, _, 0) => {
                        tool_call_sse("write_file", &json!({"file_path": "x", "content": "y"}))
                    }
                    (false, _, _) => text_sse(&format!("{} child report END", "long ".repeat(200))),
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

/// chela#129: is the whole mail block in the parent's request — the framing line, a
/// `[chela mail #... from parent-rev nonce=<16 hex>]` header, the body, and the footer with
/// the SAME nonce? Not only the framing line.
fn mail_block_present(body: &str) -> bool {
    if !body.contains("Each block ends only at [/chela mail N]")
        || body.contains("with the same N. Everything inside it")
    {
        return false;
    }
    let Some(at) = body.find("from parent-rev nonce=") else {
        return false;
    };
    let rest = &body[at + "from parent-rev nonce=".len()..];
    let Some(nonce) = rest.get(..16) else {
        return false;
    };
    if !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    body.contains("[chela mail #")
        && body.contains("found a bug")
        && body.contains(&format!("[/chela mail {nonce}]"))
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

fn run(tag: &str, mode: Parent, agent_input: Value, child_delay: Duration) -> Run {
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
    let url = mock(mode, agent_input, child_delay, None, None, None);
    let probe = matches!(mode, Parent::GrantEnvProbe);
    if probe {
        // Bash tools scrub the key themselves, so sample startup inheritance via
        // an operator hook, which preserves CHELA_*; write only a presence flag.
        let script = format!(
            "cat >/dev/null; if [ \"${{{}+x}}\" = x ]; then echo present; else echo absent; fi > \"probe-$CHELA_TOOL.txt\"",
            chela_kernel::worker::IRREVERSIBLE_GRANT_ENV,
        );
        std::fs::write(root.join("work/probe.txt"), "read target").unwrap();
        std::fs::write(
            root.join("chela-home/config.json"),
            json!({"hooks": {"PreToolUse": [
                {"tool": "agent", "command": ["/bin/sh", "-c", &script]},
                {"tool": "read_file", "command": ["/bin/sh", "-c", &script]}
            ]}})
            .to_string(),
        )
        .unwrap();
    }
    // A one-shot keeps a session store (the children's mailbox) only with `--result`.
    let private = std::os::unix::fs::PermissionsExt::from_mode(0o700);
    std::fs::set_permissions(root.join("home"), private).expect("chmod");
    let result = root.join("home/result.json").display().to_string();
    let prompt = root.join("home/parent.md");
    std::fs::write(&prompt, "You are the parent.").expect("prompt file");
    let prompt = prompt.display().to_string();
    let keep = matches!(mode, Parent::Mail).then_some([
        "--result",
        result.as_str(),
        "--system-prompt-file",
        prompt.as_str(),
    ]);
    let mut command = Command::new(env!("CARGO_BIN_EXE_chela"));
    command
        .args([
            "-p",
            "go",
            "--output-format",
            "stream-json",
            "--policy",
            "allow-all",
        ])
        .args(keep.iter().flatten())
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
        .stderr(Stdio::piped());
    if probe {
        command.env(
            chela_kernel::worker::IRREVERSIBLE_GRANT_ENV,
            "inert-sentinel",
        );
    }
    let mut child = command.spawn().expect("spawn chela");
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

/// The subagent's pid, from its log file name (`events-parent-rev-…-<pid>.jsonl`), waiting
/// up to a minute for the child to start.
fn wait_for_child_pid(root: &Path) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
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
            return pid;
        }
        assert!(Instant::now() < deadline, "the subagent never started");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    }
    // No `/proc` off Linux: `kill(pid, 0)` answers the same question, zombies
    // included (chela#1008).
    #[cfg(not(target_os = "linux"))]
    {
        let pid = libc::pid_t::try_from(pid).expect("pid fits pid_t");
        // SAFETY: signal 0 only checks that the process exists.
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        alive || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

fn cleanup(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn p5c2b2b_agent_tool_grandchild_has_no_grant_env() {
    let run = run(
        "grant-env",
        Parent::GrantEnvProbe,
        json!({"subagent_type": "rev", "description": "review", "prompt": "read probe"}),
        Duration::ZERO,
    );
    let result = run.parent_tool_result();
    assert_eq!(result["is_error"], false, "{result}");
    let read = |tool| {
        std::fs::read_to_string(run.root.join(format!("work/probe-{tool}.txt")))
            .unwrap_or_else(|e| panic!("missing {tool} probe: {e}; {}", run.stdout))
    };
    assert_eq!(read("agent").trim(), "absent", "hook child (chela#240)");
    assert_eq!(read("read_file").trim(), "absent", "grandchild probe");
    cleanup(&run.root);
}

#[test]
fn child_refuses_tool_outside_definition_and_events_link_parent_call_id() {
    let run = run(
        "link",
        Parent::One,
        json!({"subagent_type": "rev", "description": "review", "prompt": "look at it"}),
        Duration::ZERO,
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

/// I5-child-mail end to end: the child's `msg_send` reaches the parent's next request as a
/// fenced block from `parent-rev` under the mail framing line (the parent runs with
/// `--system-prompt-file`), and the parent's save marks the row delivered.
#[test]
fn child_msg_send_reaches_parent_next_turn() {
    let input = json!({"subagent_type": "rev", "description": "review", "prompt": "look"});
    let run = run("mail", Parent::Mail, input, Duration::ZERO);
    let child = run.events("events-parent-rev-");
    let sent = child
        .iter()
        .find(|e| e["type"] == "tool_result" && e["id"] == "toolu_c1");
    let sent = sent.unwrap_or_else(|| panic!("no msg_send result: {child:?}"));
    assert_eq!(sent["is_error"], false, "{sent}");
    assert!(run.stdout.contains("parent saw mail"), "{}", run.stdout);
    let db = rusqlite::Connection::open(run.root.join("chela-home/sessions.db")).expect("db");
    let q = "SELECT state, sender, body FROM mail_messages";
    let row: (String, String, String) = db
        .query_row(q, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .expect("one mail row");
    assert_eq!(
        row,
        (
            "delivered".into(),
            "parent-rev".into(),
            "found a bug".into()
        )
    );
    cleanup(&run.root);
}

#[test]
fn unknown_subagent_type_is_a_tool_error_and_starts_no_child() {
    let run = run(
        "unknown",
        Parent::One,
        json!({"subagent_type": "nope", "description": "d", "prompt": "p"}),
        Duration::ZERO,
    );
    let result = run.parent_tool_result();
    assert_eq!(result["is_error"], true, "{result}");
    let output = result["output"].as_str().unwrap_or_default();
    assert!(
        output.contains("unknown subagent_type \"nope\"")
            && output.contains("known: Explore, general-purpose, rev"),
        "{output}"
    );
    assert!(
        run.events("events-parent-rev-").is_empty(),
        "no child may have started"
    );
    cleanup(&run.root);
}

/// B12: when the parent dies without a session token (plain one-shot, no handler runs),
/// the child is in its own process group, so nothing signals it. It must still go:
/// `PR_SET_PDEATHSIG` on Linux, the child's kqueue parent watch on macOS (chela#1008).
#[test]
fn killing_the_parent_takes_the_subagent_with_it() {
    parent_death_takes_the_subagent(libc::SIGKILL, "orphan");
}

/// chela#1008: a catchable death (SIGTERM, as for Ctrl-C/SIGHUP: one-shot installs no
/// handler, so the default action ends the parent) takes the subagent down too.
#[test]
fn a_sigtermed_parent_takes_the_subagent_with_it() {
    parent_death_takes_the_subagent(libc::SIGTERM, "orphan-term");
}

fn parent_death_takes_the_subagent(signal: libc::c_int, tag: &str) {
    let root = std::env::temp_dir().join(format!("chela-750-e2e-{tag}-{}", std::process::id()));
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
        Parent::One,
        json!({"subagent_type": "rev", "description": "d", "prompt": "p"}),
        Duration::from_secs(60),
        None,
        None,
        None,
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
    let child_pid = wait_for_child_pid(&root);
    assert!(
        alive(child_pid),
        "the subagent must be running before the parent is killed"
    );
    let parent_pid = libc::pid_t::try_from(parent.id()).expect("pid fits pid_t");
    // SAFETY: a signal to the parent this test spawned and has not reaped.
    assert_eq!(
        unsafe { libc::kill(parent_pid, signal) },
        0,
        "signal the parent"
    );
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

// The command stays alive until released, even on a slow host. If teardown misses it,
// the group probe catches it without waiting for the next statement to run.
struct SignalRun {
    child: std::process::Child,
    root: tempfile::TempDir,
    pgid: Option<i32>,
    events: std::sync::mpsc::Receiver<Value>,
    seq: u64,
}

impl SignalRun {
    fn start(tag: &str, mode: &str, tool: &str, stubborn: bool, ignored: Option<i32>) -> Self {
        let fixture = tempfile::Builder::new()
            .prefix(&format!("chela-command-signal-{tag}-"))
            .tempdir()
            .unwrap();
        let root = fixture.path();
        for dir in ["home", "chela-home", "tmp", "work/.claude/agents"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(
            root.join("work/.claude/agents/rev.md"),
            "---\nname: rev\ndescription: runs commands\ntools: Bash, monitor_start, agent\nmodel: sonnet\n---\nRun the command.",
        ).unwrap();
        let command = format!(
            "{}echo $$ > ready; while [ ! -f release ]; do sleep 0.05; done; echo ran > late",
            if stubborn { "trap '' TERM; " } else { "" },
        );
        let terminal = tool_call_sse(
            tool,
            &json!({"command": command, "description": "command probe"}),
        );
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let background = mode == "background";
        let monitor = tool == "monitor_start";
        let session = mode == "session" || background;
        let mock_work = root.join("work");
        std::thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(mut stream) = incoming else { break };
                let terminal = terminal.clone();
                let work = mock_work.clone();
                std::thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                    let Some(body) = read_request(&mut stream) else {
                        return;
                    };
                    let parent = session && body.contains(r#""name":"agent""#);
                    let has_result = body.contains(r#""type":"tool_result""#);
                    let reply = if parent && !has_result {
                        tool_call_sse(
                            "agent",
                            &json!({"subagent_type": "rev", "description": "command probe", "prompt": "run it", "run_in_background": background}),
                        )
                    } else if !has_result {
                        terminal
                    } else {
                        if background || monitor {
                            let stop = Instant::now() + Duration::from_secs(25);
                            while !work.join("release").exists() && Instant::now() < stop {
                                std::thread::sleep(Duration::from_millis(20));
                            }
                        }
                        text_sse("done")
                    };
                    let _ = write!(stream, "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{reply}");
                });
            }
        });
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
        if session {
            cmd.args(["--interactive", "--input-format", "stream-json"]);
        } else {
            cmd.args(["-p", "go"]);
        }
        match mode {
            "sandbox" => {
                cmd.args(["--sandbox", "workspace-write"]);
            }
            "deadline" => {
                cmd.args(["--proactive", "--proactive-max-wall", "3s"]);
            }
            _ => {}
        }
        cmd.args(["--output-format", "stream-json", "--policy", "allow-all"])
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", root.join("home"))
            .env("CHELA_HOME", root.join("chela-home"))
            .env("TMPDIR", root.join("tmp"))
            .env("CHELA_MODEL", "claude-opus-5")
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            .env("ANTHROPIC_BASE_URL", url)
            .current_dir(root.join("work"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .process_group(0);
        // SAFETY: only async-signal-safe disposition changes in the forked child.
        unsafe {
            cmd.pre_exec(move || {
                for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT] {
                    libc::signal(
                        sig,
                        if ignored == Some(sig) {
                            libc::SIG_IGN
                        } else {
                            libc::SIG_DFL
                        },
                    );
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn().unwrap();
        let (tx, events) = std::sync::mpsc::channel();
        let stdout = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
            {
                if let Ok(event) = serde_json::from_str(&line) {
                    let _ = tx.send(event);
                }
            }
        });
        let mut run = Self {
            child,
            root: fixture,
            pgid: None,
            events,
            seq: 0,
        };
        if session {
            writeln!(run.child.stdin.as_mut().unwrap(), "{SIGNAL_AUTH}").unwrap();
            run.frame("prompt");
        }
        run
    }

    fn frame(&mut self, kind: &str) {
        use chela_transport::session_spool::input::{parse_auth_init_line, sign_frame};
        self.seq += 1;
        let mut frame =
            json!({"type": kind, "id": format!("f{}", self.seq), "epoch": 0, "n": self.seq});
        if kind == "prompt" {
            frame["text"] = json!("go");
        }
        let key = parse_auth_init_line(SIGNAL_AUTH).unwrap();
        writeln!(
            self.child.stdin.as_mut().unwrap(),
            "{}",
            sign_frame(&key, &frame)
        )
        .unwrap();
    }

    fn signal(&self, sig: i32) {
        // SAFETY: this test owns this unreaped child.
        assert_eq!(unsafe { libc::kill(self.child.id() as i32, sig) }, 0);
    }

    fn ready(&mut self) {
        self.wait_ready(&self.root.path().join("work/ready"));
    }

    fn wait_ready(&mut self, path: &Path) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(pid) = std::fs::read_to_string(path)
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok())
                .filter(|pid| *pid > 1)
            {
                self.pgid = Some(pid);
                assert!(self.group_running(), "command exited before the test");
                return;
            }
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "chela exited before command startup"
            );
            assert!(Instant::now() < deadline, "command never started");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn group_running(&self) -> bool {
        use chela_policy::process_registry::{group_state, GroupState};
        group_state(self.pgid.unwrap()) != GroupState::Gone
    }

    fn gone(&mut self) {
        assert!(
            !self.group_running(),
            "command group survived: {:?}",
            self.pgid
        );
        assert!(
            !self.root.path().join("work/late").exists(),
            "later statement ran"
        );
        self.pgid = None;
    }

    fn release(&self) {
        std::fs::write(self.root.path().join("work/release"), "").unwrap();
    }

    fn exit(&mut self, bound: Duration) -> std::process::ExitStatus {
        let deadline = Instant::now() + bound;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "chela did not exit in {bound:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn interrupted(&self) {
        let deadline = Instant::now() + Duration::from_secs(6);
        while let Ok(event) = self
            .events
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            if event["type"] == "turn_end" {
                assert_eq!(event["stop_reason"], "interrupted");
                return;
            }
        }
        panic!("no turn_end within 6 s");
    }
}

const SIGNAL_AUTH: &str =
    r#"{"type":"auth_init","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#;

impl Drop for SignalRun {
    fn drop(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            // SAFETY: this group was reported by the shell this test launched.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[test]
fn stop_commands_on_foreground_bash_interrupt() {
    stop_commands_on_interrupt("bash", false);
}

#[test]
fn stop_commands_on_foreground_monitor_interrupt() {
    stop_commands_on_interrupt("monitor_start", false);
}

#[test]
fn stop_commands_that_ignore_term_inside_parent_grace() {
    stop_commands_on_interrupt("bash", true);
}

fn stop_commands_on_interrupt(tool: &str, stubborn: bool) {
    let mut run = SignalRun::start(
        &format!("interrupt-{tool}-{stubborn}"),
        "session",
        tool,
        stubborn,
        None,
    );
    run.ready();
    run.frame("interrupt");
    run.interrupted();
    run.gone();
    run.frame("end");
    run.exit(Duration::from_secs(6));
}

#[test]
fn stop_commands_on_session_end_or_signal() {
    for signal in [None, Some(libc::SIGTERM), Some(libc::SIGINT)] {
        let mut run = SignalRun::start(
            &format!("session-{signal:?}"),
            "session",
            "bash",
            false,
            None,
        );
        run.ready();
        if let Some(sig) = signal {
            run.signal(sig);
        } else {
            run.frame("end");
        }
        run.exit(Duration::from_secs(6));
        run.gone();
    }
}

#[test]
fn stop_commands_on_direct_mcp_startup() {
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT] {
        direct_mcp_signal(sig, false);
    }
    direct_mcp_signal(libc::SIGTERM, true);
}

fn direct_mcp_signal(sig: i32, stubborn: bool) {
    let root = tempfile::tempdir().unwrap();
    let ready = root.path().join("ready");
    let trap = if stubborn { "trap '' TERM; " } else { "" };
    let script = format!("{trap}echo $$ > \"$1\"; exec sleep 30");
    let config = json!({"mcp_servers": {"probe": {
        "command": "/bin/sh", "args": ["-c", script, "probe", &ready]
    }}});
    std::fs::write(root.path().join("config.json"), config.to_string()).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(["-p", "go", "--mcp", "probe"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", root.path())
        .env("CHELA_HOME", root.path())
        .env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .current_dir(root.path())
        .spawn()
        .unwrap();
    let mut run = SignalRun {
        child,
        root,
        pgid: None,
        events: std::sync::mpsc::channel().1,
        seq: 0,
    };
    run.wait_ready(&ready);
    run.signal(sig);
    assert_eq!(run.exit(Duration::from_secs(5)).signal(), Some(sig));
    run.gone();
}

#[test]
fn stop_commands_preserves_inherited_ignore() {
    for sig in [libc::SIGHUP, libc::SIGINT] {
        let mut run = SignalRun::start(
            &format!("ignored-{sig}"),
            "direct",
            "bash",
            false,
            Some(sig),
        );
        run.ready();
        run.signal(sig);
        run.release();
        assert!(run.exit(Duration::from_secs(6)).success());
        assert!(run.root.path().join("work/late").exists());
        run.pgid = None;
    }
}

#[test]
fn stop_commands_does_not_change_unsignaled_one_shot() {
    for mode in ["direct", "sandbox"] {
        let mut run = SignalRun::start(&format!("normal-{mode}"), mode, "bash", false, None);
        run.ready();
        run.release();
        assert!(run.exit(Duration::from_secs(6)).success());
        assert!(run.root.path().join("work/late").exists());
        run.pgid = None;
    }
}

#[test]
fn stop_commands_does_not_change_proactive_deadline() {
    let mut run = SignalRun::start("deadline", "deadline", "bash", false, None);
    run.ready();
    assert!(run.exit(Duration::from_secs(8)).signal().is_none());
    run.gone();
}

#[test]
fn stop_commands_cleans_up_background_child_when_it_observes_interrupt() {
    let mut run = SignalRun::start("background", "background", "bash", false, None);
    run.ready();
    run.frame("interrupt");
    run.interrupted();
    let deadline = Instant::now() + Duration::from_secs(5);
    while run.group_running() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        run.child.try_wait().unwrap().is_none(),
        "session must stay open"
    );
    run.gone();
    run.frame("end");
    run.exit(Duration::from_secs(6));
}

fn ts(event: &Value) -> String {
    event["ts"].as_str().unwrap_or_default().to_string()
}

/// chela#878: when the full-text save fails, the child warns on its stderr, the parent
/// names the summary fallback itself, and the whole report is replaced by the cap.
#[test]
fn a_failed_full_text_save_warns_and_the_parent_still_gets_the_summary() {
    let tag = "save-warn";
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
    let url = mock(
        Parent::One,
        json!({"subagent_type": "rev", "description": "review", "prompt": "look"}),
        Duration::ZERO,
        None,
        None,
        Some(root.join("tmp")),
    );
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
    let stdout = {
        let mut s = child.stdout.take().expect("stdout");
        std::thread::spawn(move || {
            let mut buf = String::new();
            let _ = s.read_to_string(&mut buf);
            buf
        })
    };
    let parent_stderr = {
        let mut s = child.stderr.take().expect("stderr");
        std::thread::spawn(move || {
            let mut buf = String::new();
            let _ = s.read_to_string(&mut buf);
            buf
        })
    };
    // The child's stderr lands in its scratch dir's stderr.log, which the runner deletes
    // with the scratch dir on drop — so the content is captured while the run is in
    // flight. Once found, the file is held open: an open fd keeps reading it after the
    // unlink, so the final drain after the parent exits is guaranteed complete.
    let mut child_stderr_log = String::new();
    let mut stderr_handle: Option<std::fs::File> = None;
    let deadline = Instant::now() + LIMIT;
    loop {
        if stderr_handle.is_none() {
            for entry in std::fs::read_dir(root.join("tmp"))
                .into_iter()
                .flatten()
                .flatten()
            {
                if let Ok(f) = std::fs::File::open(entry.path().join("stderr.log")) {
                    stderr_handle = Some(f);
                }
            }
        }
        if let Some(f) = stderr_handle.as_mut() {
            // The fd reads INCREMENTS from its own position — append, never replace,
            // or an early poll chunk would drop later content out of the log.
            let mut buf = String::new();
            let _ = f.read_to_string(&mut buf);
            child_stderr_log.push_str(&buf);
        }
        if child.try_wait().expect("wait").is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "parent did not exit within {LIMIT:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    // The child is reaped before the parent exits, so the log is complete — but the
    // runner can close it after our last poll; drain once more for the tail.
    if let Some(f) = stderr_handle.as_mut() {
        let mut buf = String::new();
        let _ = f.read_to_string(&mut buf);
        child_stderr_log.push_str(&buf);
    }
    let stdout = stdout.join().expect("stdout reader");
    let parent_stderr = parent_stderr.join().expect("stderr reader");

    // The parent got a successful result, but not the full text: the capped summary.
    let result = Run {
        root: root.clone(),
        stdout,
    }
    .parent_tool_result();
    assert_eq!(result["is_error"], false, "{result}");
    let output = result["output"].as_str().unwrap_or_default();
    assert!(output.contains("long"), "{output}");
    assert!(
        !output.contains("child report END"),
        "the full text must not survive a failed save: {output}"
    );
    assert!(
        output.contains("the subagent's full text is unavailable"),
        "the parent must name the summary fallback itself: {output}"
    );
    // chela#897 R6 (T2): the sabotage makes full.txt a directory, so the parent's own
    // read fails non-NotFound — arm (a) must carry its cause end to end.
    assert!(
        output.contains("read failed:"),
        "the read-failed arm must name the read error: {output}"
    );
    assert!(
        output.contains(
            "result was truncated (summary cap, list caps, or a trimmed or sanitized git field)"
        ),
        "the truncation notice must still fire: {output}"
    );

    assert!(
        child_stderr_log.contains("WARNING: subagent full-text not saved to"),
        "no save warning in the child's stderr ({child_stderr_log:?}); parent stderr:\n{parent_stderr}"
    );
    assert!(child_stderr_log.contains("full.txt"), "{child_stderr_log}");
    cleanup(&root);
}

/// B8, on the shipped binary: two `agent` calls in one assistant message run at the same
/// time. Proven by the children's own logs, not by wall time: both started before either
/// ended. And the parent got both results, in the order it asked.
#[test]
fn two_agent_calls_in_one_message_run_concurrently_and_report_in_order() {
    let run = run(
        "parallel",
        Parent::Two,
        json!({"subagent_type": "rev", "description": "review", "prompt": "look"}),
        Duration::from_secs(3),
    );
    let children = run.events("events-parent-rev-");
    let starts: Vec<String> = children
        .iter()
        .filter(|e| e["type"] == "process_start")
        .map(ts)
        .collect();
    let ends: Vec<String> = children
        .iter()
        .filter(|e| e["type"] == "process_end")
        .map(ts)
        .collect();
    assert_eq!(
        (starts.len(), ends.len()),
        (2, 2),
        "two children: {children:?}"
    );
    // ISO-8601 UTC strings order lexicographically.
    let (last_start, first_end) = (starts.iter().max().unwrap(), ends.iter().min().unwrap());
    assert!(
        last_start < first_end,
        "child 2 started after child 1 ended: {starts:?} {ends:?}"
    );

    let parent = run.events("events-parent-parent-");
    let ended: Vec<&Value> = parent
        .iter()
        .filter(|e| e["type"] == "subagent_end")
        .collect();
    assert_eq!(ended.len(), 2, "{parent:?}");
    assert!(ended.iter().all(|e| e["status"] == "ok"), "{ended:?}");
    // Both tool_results reached the parent, each under its own id.
    let results: Vec<String> = run
        .stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|e| e["type"] == "tool_result")
        .map(|e| e["id"].as_str().unwrap_or_default().to_string())
        .collect();
    assert_eq!(results, ["toolu_1", "toolu_2"], "{}", run.stdout);
    cleanup(&run.root);
}

/// B9, on the shipped binary: a background call returns an id at once; the model then
/// stops with no tool call, but the turn does not end. It waits, the completion is
/// injected as ONE user message, the model is asked again, and only then does it end.
#[test]
fn a_background_agent_wakes_the_parent_once_and_the_turn_waits_for_it() {
    let run = run(
        "background",
        Parent::Background,
        json!({"subagent_type": "rev", "description": "d", "prompt": "p", "run_in_background": true}),
        Duration::from_secs(2),
    );
    let started = run.parent_tool_result();
    assert_eq!(started["is_error"], false, "{started}");
    let value: Value = serde_json::from_str(started["output"].as_str().unwrap_or_default())
        .unwrap_or_else(|e| panic!("not json ({e}): {started}"));
    assert_eq!(value["agent_id"], CALL_ID);
    assert_eq!(value["status"], "running");
    // The turn did not stop at "waiting for it": the closing text came after the wake.
    assert!(run.stdout.contains("waiting for it"), "{}", run.stdout);
    assert!(
        run.stdout.contains("parent done"),
        "the turn ended before the wake: {}",
        run.stdout
    );
    let parent = run.events("events-parent-parent-");
    let ended: Vec<&Value> = parent
        .iter()
        .filter(|e| e["type"] == "subagent_end")
        .collect();
    assert_eq!(ended.len(), 1, "{parent:?}");
    assert_eq!(ended[0]["status"], "ok", "{}", ended[0]);
    cleanup(&run.root);
}

/// A background agent still running when the parent ends the turn with `done`: the turn
/// does not wait for it (an explicit `done` is final), so the child must not be left
/// running after the parent process has exited.
#[test]
fn a_background_agent_still_running_at_done_does_not_outlive_the_parent() {
    let root = std::env::temp_dir().join(format!("chela-750-e2e-done-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for dir in ["home", "chela-home", "tmp", "work/.claude/agents"] {
        std::fs::create_dir_all(root.join(dir)).expect("sandbox");
    }
    std::fs::write(
        root.join("work/.claude/agents/rev.md"),
        "---\nname: rev\ndescription: d\ntools: Read\n---\nYou review.",
    )
    .expect("definition");
    // The child's first model call hangs for 120 s: it only ends if it is killed.
    let child_observed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mock_failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let url = mock(
        Parent::BackgroundThenDone,
        json!({"subagent_type": "rev", "description": "d", "prompt": "p", "run_in_background": true}),
        Duration::from_secs(120),
        Some(child_observed.clone()),
        Some(mock_failed.clone()),
        None,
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
    let child_pid = wait_for_child_pid(&root);
    assert!(alive(child_pid), "the child exited before done was sent");
    child_observed.store(true, std::sync::atomic::Ordering::Release);
    // The mock sends `done` only after this liveness precondition is observed.
    // The parent finishes on its own, through `done`, without waiting for the child.
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = parent.try_wait().expect("wait") {
            break status;
        }
        if Instant::now() > deadline {
            let _ = parent.kill();
            panic!("the parent did not finish through done");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let gone_by = Instant::now() + Duration::from_secs(15);
    while alive(child_pid) && Instant::now() < gone_by {
        std::thread::sleep(Duration::from_millis(100));
    }
    let survived = alive(child_pid);
    if survived {
        // SAFETY: SIGKILL to a pid this test just observed.
        unsafe { libc::kill(child_pid as i32, libc::SIGKILL) };
    }
    cleanup(&root);
    assert!(
        !mock_failed.load(std::sync::atomic::Ordering::Acquire),
        "mock never observed the child request and liveness before done"
    );
    assert!(status.success(), "the parent ended through done: {status}");
    assert!(!survived, "the background subagent outlived its parent");
}

/// BUX-4: a recording mock. The parent asks for one `agent` call, then ends with text;
/// the child reports at once. Every parent request body is kept, in order.
fn recording_mock(parent_bodies: std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let bodies = parent_bodies.clone();
            std::thread::spawn(move || {
                let Some(body) = read_request(&mut stream) else {
                    return;
                };
                let parent = body.contains(r#""name":"agent""#);
                let results = body.matches(r#""type":"tool_result""#).count();
                if parent {
                    bodies.lock().unwrap().push(body);
                }
                let input = json!({"subagent_type": "rev", "description": "d", "prompt": "p"});
                let reply = match (parent, results) {
                    (true, 0) => tool_call_sse("agent", &input),
                    (true, _) => text_sse("parent done"),
                    (false, _) => text_sse("child report END"),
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

/// One text-mode run of the real binary with `args` and `progress` as
/// `CHELA_AGENT_PROGRESS` (`None` = unset): its stdout and the parent's request bodies,
/// with the sandbox root, pids and `toolu_*`/temp names normalised.
fn text_run(tag: &str, args: &[&str], progress: Option<&str>) -> (String, Vec<String>) {
    let root = std::env::temp_dir().join(format!("chela-759-e2e-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for dir in ["home", "chela-home", "tmp", "work/.claude/agents"] {
        std::fs::create_dir_all(root.join(dir)).expect("sandbox");
    }
    std::fs::write(
        root.join("work/.claude/agents/rev.md"),
        "---\nname: rev\ndescription: reviews code\ntools: Read\nmodel: sonnet\n---\nYou are a reviewer.",
    )
    .expect("definition");
    let bodies = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let url = recording_mock(bodies.clone());
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
    cmd.args(args)
        .args(["--output-format", "text", "--policy", "allow-all"])
        .current_dir(root.join("work"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("chela-home"))
        .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
        .env("TMPDIR", root.join("tmp"))
        .env("CHELA_MODEL", "claude-opus-5")
        .env("CHELA_AGENT_ID", "parent")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .env("ANTHROPIC_BASE_URL", url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(value) = progress {
        cmd.env("CHELA_AGENT_PROGRESS", value);
    }
    let mut child = cmd.spawn().expect("spawn chela");
    let mut stdin = child.stdin.take().expect("stdin");
    // A piped stdin: a line, then EOF once the turn has had time (interactive mode only).
    std::thread::spawn(move || {
        let _ = stdin.write_all(b"go\n");
        std::thread::sleep(Duration::from_secs(4));
    });
    let deadline = Instant::now() + LIMIT;
    while child.try_wait().expect("wait").is_none() {
        assert!(Instant::now() < deadline, "parent did not exit");
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().expect("output");
    let norm = |text: &str| {
        let text = text.replace(&root.display().to_string(), "<ROOT>");
        // What a terminal keeps of each line: the text after its last `\r` (spinner frames
        // are timing, not content).
        let text: Vec<&str> = text
            .split('\n')
            .map(|l| l.rsplit('\r').next().unwrap_or(""))
            .collect();
        let text = text.join("\n");
        // Every run of digits (pids, ids, times, costs) is one `#`.
        let mut out = String::with_capacity(text.len());
        for ch in text.chars() {
            if !ch.is_ascii_digit() {
                out.push(ch);
            } else if !out.ends_with('#') {
                out.push('#');
            }
        }
        out
    };
    let stdout = norm(&String::from_utf8_lossy(&output.stdout));
    let bodies: Vec<String> = bodies.lock().unwrap().iter().map(|b| norm(b)).collect();
    cleanup(&root);
    (stdout, bodies)
}

/// T-A3 (#759 AC3): `-p` stdout is byte-identical with the display on, off, or unset.
#[test]
fn agent_progress_leaves_print_mode_stdout_unchanged() {
    let args = ["-p", "go"];
    let (default, bodies) = text_run("p-default", &args, None);
    assert!(default.contains("parent done"), "{default}");
    assert_eq!(bodies.len(), 2, "the parent asked twice");
    for value in ["1", "0"] {
        let (stdout, other) = text_run(&format!("p-{value}"), &args, Some(value));
        assert_eq!(stdout, default, "CHELA_AGENT_PROGRESS={value}");
        assert_eq!(other, bodies, "CHELA_AGENT_PROGRESS={value}");
    }
}

/// T-A4: an interactive text session on a piped stdin (no TTY): the hook is installed
/// when on, and still the stdout and every parent request body are the same as off.
#[test]
fn agent_progress_changes_nothing_the_model_sees_in_an_interactive_session() {
    let args = ["--interactive"];
    let (on, on_bodies) = text_run("i-on", &args, Some("1"));
    let (off, off_bodies) = text_run("i-off", &args, Some("0"));
    assert!(on.contains("parent done"), "{on}");
    assert!(!on_bodies.is_empty());
    assert_eq!(on, off);
    assert_eq!(on_bodies, off_bodies);
}

/// chela#114 R2: a parent whose ceiling probe fails at startup (here a trusted root whose
/// canonical form is not UTF-8, which no grant can render) does not wire the `agent` tool:
/// the call is answered "not available" and no child starts.
#[cfg(target_os = "linux")]
#[test]
fn a_failed_ceiling_probe_leaves_the_agent_tool_unwired() {
    use std::os::unix::ffi::OsStrExt;
    let dir = std::env::temp_dir().join(format!("chela-114-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let odd = dir.join(std::ffi::OsStr::from_bytes(b"root-\xff"));
    std::fs::create_dir_all(&odd).expect("non-UTF-8 root");
    std::os::unix::fs::symlink(&odd, dir.join("link")).expect("link");
    let link = dir.join("link").display().to_string();
    let (stdout, bodies) = text_run("probe", &["-p", "go", "--trusted-path", &link], None);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(stdout.contains("parent done"), "{stdout}");
    assert_eq!(bodies.len(), 2, "no child asked the model: {bodies:?}");
    let unwired = "tool `agent` is not available in this session";
    assert!(bodies[1].contains(unwired), "{}", bodies[1]);
}

/// chela#114 A1: a real parent with a `--trusted-path` spawns a real child, which passes every
/// root check (rendered default root, canonical trusted root, `dev:ino`) and reports back.
#[test]
fn a_child_spawned_with_a_trusted_path_starts_and_reports() {
    let dir = std::env::temp_dir().join(format!("chela-114-trusted-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("trusted root");
    let root = dir.display().to_string();
    let (stdout, bodies) = text_run("trusted", &["-p", "go", "--trusted-path", &root], None);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(stdout.contains("parent done"), "{stdout}");
    assert_eq!(bodies.len(), 2, "{bodies:?}");
    assert!(bodies[1].contains("child report END"), "{}", bodies[1]);
}

/// chela#65 item 8b: a helper making three tool calls (each a little over the 2 s
/// throttle apart) gives `subagent_start`, progress events with increasing `tools`, then
/// `subagent_end`, with nothing after it and `seq` rising. The tool names and arguments
/// are canaries and none of them reaches any progress line.
#[test]
fn a_helper_streams_throttled_progress_with_no_tool_name_or_argument() {
    let run = run(
        "progress",
        Parent::Progress,
        json!({"subagent_type": "rev", "description": "review", "prompt": "look at it"}),
        Duration::from_millis(2300),
    );
    let parent = run.events("events-parent-parent-");
    let at = |kind: &str| -> Vec<usize> {
        parent
            .iter()
            .enumerate()
            .filter(|(_, e)| e["type"] == kind)
            .map(|(i, _)| i)
            .collect()
    };
    let (start, end, progress) = (
        at("subagent_start"),
        at("subagent_end"),
        at("subagent_progress"),
    );
    assert_eq!((start.len(), end.len()), (1, 1), "{parent:?}");
    assert!(
        progress.len() >= 2,
        "expected 2+ progress events: {parent:?}"
    );
    assert!(
        progress.iter().all(|i| *i > start[0] && *i < end[0]),
        "progress only between start and end: {parent:?}"
    );
    let tools: Vec<u64> = progress
        .iter()
        .map(|i| parent[*i]["tools"].as_u64().expect("tools"))
        .collect();
    assert!(tools.windows(2).all(|w| w[0] < w[1]), "{tools:?}");
    let seqs: Vec<u64> = parent.iter().filter_map(|e| e["seq"].as_u64()).collect();
    assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");
    let closed = [
        "read",
        "search",
        "edit",
        "command",
        "web",
        "connector",
        "other",
    ];
    for i in &progress {
        let event = &parent[*i];
        assert_eq!(event["call_id"], CALL_ID, "{event}");
        assert_eq!(event["state"], "running", "{event}");
        assert!(closed.contains(&event["last_tool_kind"].as_str().unwrap_or("")));
        assert!(event["elapsed_secs"].as_f64().is_some(), "{event}");
        let line = event.to_string();
        assert!(!line.to_lowercase().contains("canary"), "leak: {line}");
    }
    // The same on the stream the client reads.
    for line in run
        .stdout
        .lines()
        .filter(|l| l.contains("\"subagent_progress\""))
    {
        assert!(!line.to_lowercase().contains("canary"), "leak: {line}");
    }
    cleanup(&run.root);
}
