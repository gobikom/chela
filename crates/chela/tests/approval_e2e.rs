//! chela#651 P1b end to end: a real framed session with `--approval-channel`, a
//! loopback Anthropic mock that asks for one `bash` call, and a client that signs
//! frames with the session key.
//!
//! Invariants checked against the shipped binary:
//! - Only a frame signed with K, naming the pending request id AND its action_hash,
//!   can answer it; a forged or mismatched answer acts on nothing.
//! - A denied call never runs; an approved one runs exactly once.
//! - With the human channel the kernel is non-dumpable, so a same-uid process (an
//!   MCP server, a provider, a tool child) cannot open `/proc/<kernel>/fd/0` to inject
//!   lines; and K never appears in the event stream, the spool, stderr or kernel.log.
#![cfg(unix)]
// chela#1008: most tests here need `--approval-channel`, which is refused off Linux, so
// their helpers go unused on macOS.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[allow(dead_code)]
mod common;

use chela_transport::session_spool::input::{parse_auth_init_line, sign_frame, SessionKey};
use serde_json::{json, Value};

/// How long a test waits for an expected event. A backstop, not a pacing: every
/// wait returns as soon as its event arrives, so this only bounds a FAILING wait.
/// 120 s, not 30 s: a loaded CI runner timed one out at 30 s (chela#695, run
/// 38256652155); a missing event still fails, just later.
const EVENT_WAIT: Duration = Duration::from_secs(120);

/// The kernel's stderr, drained as it is written (a pipe nobody reads can fill
/// and block the kernel), so a timeout can show it and `finish` can return it.
struct Stderr {
    text: Arc<Mutex<String>>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl Stderr {
    fn drain(child: &mut Child) -> Self {
        let text = Arc::new(Mutex::new(String::new()));
        let mut pipe = child.stderr.take().expect("stderr");
        let sink = text.clone();
        let reader = std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n @ 1..) = pipe.read(&mut chunk) {
                sink.lock()
                    .expect("stderr")
                    .push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        });
        Self {
            text,
            reader: Some(reader),
        }
    }

    fn snapshot(&self) -> String {
        self.text.lock().expect("stderr").clone()
    }

    /// All of stderr, once the reader has seen EOF (bounded; a reader still
    /// running at the deadline fails the test rather than return a partial copy).
    fn complete(&mut self) -> String {
        let deadline = Instant::now() + EVENT_WAIT;
        let reader = self.reader.take().expect("reader");
        while !reader.is_finished() {
            assert!(Instant::now() < deadline, "kernel stderr never reached EOF");
            std::thread::sleep(Duration::from_millis(20));
        }
        reader.join().expect("stderr reader");
        self.snapshot()
    }
}

/// What a timed-out wait can show: whether the kernel is alive, and its stderr.
fn timeout_report(child: &mut Child, stderr: &Stderr) -> String {
    let status = match child.try_wait() {
        Ok(Some(status)) => format!("kernel exited: {status}"),
        Ok(None) => "kernel still running".to_string(),
        Err(error) => format!("kernel status unknown: {error}"),
    };
    format!("{status}\n--- kernel stderr ---\n{}", stderr.snapshot())
}

/// Wait for the kernel to exit after `end`, bounded by [`EVENT_WAIT`]: a kernel
/// that does not exit is killed and the test fails (never an unbounded wait
/// that only a CI job timeout ends).
fn wait_exit(child: &mut Child, stderr: &Stderr, limit: Duration) {
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let report = timeout_report(child, stderr);
                if let Err(e) = child.kill() {
                    eprintln!("wait_exit: kill(pid {}) failed: {e}", child.id());
                }
                reap_after_kill(child);
                panic!("the kernel did not exit within {limit:?} after `end`; {report}");
            }
            Err(error) => panic!("cannot wait for the kernel: {error}"),
        }
    }
}

/// A fixed, test-only session key (32 bytes of 0x07, base64).
const KEY_B64: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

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

fn bash_call_sse(command: &str) -> String {
    tool_call_sse("bash", &json!({ "command": command }))
}

fn tool_call_sse(tool: &str, input: &Value) -> String {
    let partial = serde_json::to_string(&input.to_string()).unwrap();
    sse(
        &format!(
            "event: content_block_start\n\
             data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"{tool}\",\"input\":{{}}}}}}\n\n\
             event: content_block_delta\n\
             data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":{partial}}}}}\n\n\
             event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n"
        ),
        "tool_use",
    )
}

fn text_sse() -> String {
    sse(
        "event: content_block_start\n\
         data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n\
         event: content_block_delta\n\
         data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"done\"}}\n\n\
         event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "end_turn",
    )
}

/// A scripted reply in the chat-completions format, for a model of that provider family.
fn chat_sse(reply: &str) -> String {
    let (mut name, mut arguments) = (Value::Null, String::new());
    for data in reply.lines().filter_map(|l| l.strip_prefix("data: ")) {
        let data: Value = serde_json::from_str(data).expect("scripted data");
        if data["content_block"]["type"] == "tool_use" {
            name = data["content_block"]["name"].clone();
        }
        arguments += data["delta"]["partial_json"].as_str().unwrap_or("");
    }
    let (delta, finish) = if name.is_null() {
        (json!({"role": "assistant", "content": "done"}), "stop")
    } else {
        let function = json!({"name": name, "arguments": arguments});
        let call = json!({"index": 0, "id": "call_1", "type": "function", "function": function});
        (
            json!({"role": "assistant", "tool_calls": [call]}),
            "tool_calls",
        )
    };
    let chunk = |delta: Value, finish: Value| {
        json!({"id": "c1", "model": "mock",
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
    };
    let (first, last) = (chunk(delta, Value::Null), chunk(json!({}), json!(finish)));
    format!("data: {first}\n\ndata: {last}\n\ndata: [DONE]\n\n")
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

/// `--result` refuses a parent directory that others can write. `tempfile` creates it at
/// `0777 & !umask`, so a runner with umask 002 (the self-hosted goko runner; hosted VMs use
/// 022) got a group-writable dir and the child exited 10 before any provider call. Pin 0700
/// so the test does not depend on the host umask.
fn private_dir(dir: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn p5c2b2a_one_shot_writer_saves_supervised_policy_report() {
    // The command runs from an empty temp dir with no repository or configured remote.
    let command = "git push local-fixture topic";
    for supervised in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().canonicalize().unwrap();
        private_dir(&dir);
        let result = dir.join("worker-result.json");
        let bodies = Arc::default();
        let url = mock_provider_with(bash_call_sse(command), Arc::clone(&bodies));
        let mut child = Command::new(env!("CARGO_BIN_EXE_chela"));
        child
            .current_dir(&dir)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &dir)
            .env("CHELA_HOME", dir.join("chela-home"))
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            .env("ANTHROPIC_BASE_URL", url)
            .env("GIT_CEILING_DIRECTORIES", dir.parent().unwrap())
            .args([
                "-p",
                "writer fixture",
                "--model",
                "claude-opus-5",
                "--tools",
                "bash",
                "--policy",
                "allow-all",
                "--result",
            ])
            .arg(&result);
        if supervised {
            child.env("CHELA_PARENT_CALL_ID", "ledger-1-fixture");
        }
        let output = child.stdin(Stdio::null()).output().unwrap();
        assert!(
            output.status.success(),
            "status {:?}\nstderr: {}\nstdout: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(bodies
            .lock()
            .unwrap()
            .iter()
            .any(|body| body.contains("tool_result")));
        let saved: Value = serde_json::from_slice(&std::fs::read(result).unwrap()).unwrap();
        if supervised {
            // The fake provider ends with text and never invokes done.
            assert_eq!(saved["status"], "stopped");
            assert_eq!(
                saved["irreversible_requests"],
                json!([{
                    "tool":"bash", "action":"git_push", "command":command,
                    "approvable":true, "unapprovable_reason":null
                }])
            );
        } else {
            assert_eq!(saved["irreversible_requests"], json!([]));
        }
    }
}

#[test]
fn p5c2b2b_chela_print_child_honours_grant_once() {
    use chela_kernel::worker::{DispatchId, IrreversibleGrant, Job, IRREVERSIBLE_GRANT_ENV};
    use chela_tools::exec_kind::{ChelaPrint, ExecKind, ExecPaths, ExecSpec};
    use sha2::{Digest, Sha256};

    let root = tempfile::tempdir().unwrap();
    let dir = root.path().canonicalize().unwrap();
    private_dir(&dir);
    let home = dir.join("chela-home");
    std::fs::create_dir(&home).unwrap();
    std::fs::write(
        home.join("config.json"),
        r#"{"sandbox":{"preset":"workspace-write"}}"#,
    )
    .unwrap();
    // A private stub is the only executable named in the provider's command.
    let stub = dir.join("git");
    exec_support::write_executable(&stub, "#!/bin/sh\nprintf 'ran\\n' >> ran.txt\n");
    let command = "./git push local-fixture topic";
    let paths = ExecPaths {
        prompt_file: dir.join("prompt"),
        result_file: dir.join("result.json"),
        stdout_file: dir.join("stdout"),
        stderr_file: dir.join("stderr"),
        session_id_file: dir.join("session-id"),
    };
    let spec = ExecSpec {
        caps: None,
        prompt: "local fixture".into(),
        model: Some("claude-opus-5".into()),
    };
    std::fs::write(&paths.prompt_file, &spec.prompt).unwrap();
    let kind = ChelaPrint::new(PathBuf::from(env!("CARGO_BIN_EXE_chela")));
    let mut job = Job {
        task_id: 1,
        attempt: 1,
        dispatch_id: DispatchId::mint(),
        spec_json: "{}".into(),
        irreversible_grant: None,
    };
    for granted in [false, true] {
        if granted {
            job.dispatch_id = DispatchId::mint();
            job.irreversible_grant = Some(IrreversibleGrant {
                v: 1,
                call_id: job.call_id(),
                tool: "bash".into(),
                action: "git_push".into(),
                sha256: format!("{:x}", Sha256::digest(command.as_bytes())),
            });
        }
        let invocation = kind.invocation(&spec, &paths, &job);
        assert!(invocation
            .env
            .iter()
            .any(|(key, value)| key == "CHELA_PARENT_CALL_ID"
                && value == std::ffi::OsStr::new(&job.call_id())));
        assert_eq!(
            invocation
                .env
                .iter()
                .find(|(key, _)| key == IRREVERSIBLE_GRANT_ENV)
                .map(|(_, v)| v.to_str().unwrap()),
            job.irreversible_grant
                .as_ref()
                .map(IrreversibleGrant::render)
                .as_deref()
        );
        let bash = bash_call_sse(command);
        let script = format!("{bash}\u{1e}{}", bash.replace("toolu_1", "toolu_2"));
        let bodies = Arc::default();
        let url = mock_provider_with(script, Arc::clone(&bodies));
        let mut child = Command::new(kind.program());
        child
            .current_dir(&dir)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &dir)
            .env("CHELA_HOME", &home)
            .env("TMPDIR", &dir)
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            .env("ANTHROPIC_BASE_URL", url)
            .env("GIT_CEILING_DIRECTORIES", &dir)
            .envs(invocation.env)
            .args(["--tools", "bash", "--policy", "allow-all"]);
        for (flag, value) in invocation.flags {
            child.arg(flag).arg(value);
        }
        let output = child.stdin(Stdio::null()).output().unwrap();
        assert!(
            output.status.success(),
            "status {:?}\nstderr: {}\nstdout: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr),
            String::from_utf8_lossy(&output.stdout)
        );
        let bodies = bodies.lock().unwrap();
        let last: Value = serde_json::from_str(bodies.last().unwrap()).unwrap();
        let results: Vec<_> = last["messages"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|m| m["content"].as_array().into_iter().flatten())
            .filter(|b| b["type"] == "tool_result")
            .collect();
        assert_eq!(results.len(), 2);
        let denied = "irreversible_requires_human:git_push";
        assert_eq!(results[0]["tool_use_id"], "toolu_1");
        assert_eq!(results[0]["content"][0]["text"] == denied, !granted);
        assert_eq!(results[1]["tool_use_id"], "toolu_2");
        assert_eq!(results[1]["content"][0]["text"], denied);
        let saved: Value =
            serde_json::from_slice(&std::fs::read(&paths.result_file).unwrap()).unwrap();
        assert_eq!(saved["irreversible_requests"].as_array().unwrap().len(), 1);
        if granted {
            assert_eq!(
                std::fs::read_to_string(dir.join("ran.txt")).ok().as_deref(),
                Some("ran\n"),
                "the real child must execute exactly once"
            );
        } else {
            assert!(
                !dir.join("ran.txt").exists(),
                "no grant must not run the command"
            );
        }
    }
}

/// chela#240.5: the real binary, end to end. `chela supervisor run` runs a writer whose `git
/// push` is blocked for a human; `chela tasks approve` records the allow; the second run
/// grants it, and the child executes the command exactly once. Nothing runs before approval.
#[test]
fn p240_supervisor_run_inproc_child_honours_grant_once() {
    let root = tempfile::tempdir().unwrap();
    let base = root.path().canonicalize().unwrap();
    for name in ["home", "chela-home", "tmp", "cwd/.claude/agents"] {
        std::fs::create_dir_all(base.join(name)).unwrap();
    }
    let cwd = base.join("cwd");
    std::fs::write(
        cwd.join(".claude/agents/writer.md"),
        "---\nname: writer\ndescription: Writer fixture\ntools: Bash, done\nmodel: sonnet\n---\nUse the fixture tool only.\n",
    )
    .unwrap();
    // A private stub is the only executable named in the provider's command.
    let stub = cwd.join("git");
    exec_support::write_executable_mode(&stub, "#!/bin/sh\nprintf 'ran\\n' >> ran.txt\n", 0o700);
    std::fs::write(
        base.join("chela-home/config.json"),
        r#"{"sandbox":{"preset":"workspace-write"}}"#,
    )
    .unwrap();
    let command = "./git push local-fixture topic";
    let script = format!(
        "{}\u{1e}{}",
        bash_call_sse(command),
        tool_call_sse("done", &json!({"summary": "fixture complete"}))
            .replace("toolu_1", "toolu_2")
    );
    let bodies = Arc::default();
    let url = mock_provider_with(script, Arc::clone(&bodies));
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(args)
            .current_dir(&cwd)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", base.join("home"))
            .env("CHELA_HOME", base.join("chela-home"))
            .env("TMPDIR", base.join("tmp"))
            .env("CHELA_MODEL", "claude-opus-5")
            .env("CLAUDE_CONFIG_HOME", base.join("no-claude-store"))
            .env("ANTHROPIC_BASE_URL", &url)
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            .env("GIT_CEILING_DIRECTORIES", &cwd)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let db_path = base.join("chela-home/sessions.db");
    let mut db = rusqlite::Connection::open(&db_path).unwrap();
    chela_context::store::ensure_schema(&db).unwrap();
    let id = chela_context::ledger::Ledger::new(&mut db, &chela_context::ledger::SystemClock)
        .submit(
            &chela_context::ledger::NewTask {
                cwd: cwd.to_str().unwrap().to_owned(),
                queue: "default".to_owned(),
                dedupe_key: None,
                batch_id: None,
                spec_json: json!({"agent": {"subagent_type": "writer", "description": "fixture",
                    "prompt": "Use the fixture tool"}})
                .to_string(),
                max_attempts: 3,
            },
            "tester",
        )
        .unwrap()
        .id;
    let row = || {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        chela_context::ledger::get(&db, id).unwrap().unwrap()
    };

    // First run: blocked for a human; the command has not run.
    let (code, out, err) = run(&["supervisor", "run", "--once"]);
    assert_eq!(code, Some(0), "{out}\n{err}");
    assert!(err.contains(&format!("task {id} blocked")), "{err}");
    let blocked = row();
    assert_eq!(blocked.status, chela_context::ledger::TaskStatus::Blocked);
    assert!(
        blocked
            .reason
            .as_deref()
            .is_some_and(|r| r.starts_with("awaiting_approval:gate:irreversible:")),
        "{:?}",
        blocked.reason
    );
    assert!(!cwd.join("ran.txt").exists(), "ran before approval");
    let (code, out, err) = run(&["tasks", "show", &id.to_string()]);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains(&format!("irreversible request: git_push {command}")),
        "{out}"
    );

    // One human approval, then the second run grants it and the child runs the command once.
    let (code, out, err) = run(&["tasks", "approve", &id.to_string()]);
    assert_eq!(code, Some(0), "{out}\n{err}");
    let (code, out, err) = run(&["supervisor", "run", "--once"]);
    assert_eq!(code, Some(0), "{out}\n{err}");
    assert!(err.contains(&format!("task {id} finished")), "{err}");
    assert_eq!(row().status, chela_context::ledger::TaskStatus::Done);
    assert_eq!(
        std::fs::read_to_string(cwd.join("ran.txt")).ok().as_deref(),
        Some("ran\n"),
        "the granted command must run exactly once"
    );

    // Ledger: one grant consuming the human event, then a later dispatch_started for it.
    let db = rusqlite::Connection::open(&db_path).unwrap();
    let decisions = chela_context::ledger::events_of_kind(
        &db,
        id,
        chela_context::ledger::EventKind::GateDecision,
    )
    .unwrap();
    let payload = |row: &chela_context::ledger::PayloadEventRow| -> Value {
        serde_json::from_str(&row.payload_json).unwrap()
    };
    let human = decisions
        .iter()
        .find(|row| payload(row)["human"] == true)
        .expect("the human allow");
    let grants: Vec<_> = decisions
        .iter()
        .filter(|row| payload(row)["point"] == "irreversible_grant")
        .collect();
    assert_eq!(grants.len(), 1, "exactly one grant");
    assert_eq!(payload(grants[0])["consumed_human_event"], human.id);
    let events = chela_context::ledger::events(&db, id).unwrap();
    let granted_at = events.iter().find(|e| e.id == grants[0].id).unwrap();
    let starts: Vec<_> = events
        .iter()
        .filter(|e| e.kind.as_deref() == Some("dispatch_started"))
        .collect();
    assert_eq!(starts.len(), 2, "one start per run");
    assert!(
        starts
            .iter()
            .any(|e| e.id > grants[0].id && e.dispatch_id == granted_at.dispatch_id),
        "no dispatch_started after the grant"
    );
    // The provider saw the block exactly once: the second run's command was granted.
    let blocked_requests = bodies
        .lock()
        .unwrap()
        .iter()
        .filter(|b| b.contains("irreversible_requires_human:git_push"))
        .count();
    assert_eq!(blocked_requests, 1);
}

/// chela#651: the same check on the `agent/` path, where the external `claude` (a stub here)
/// calls chela's tools through the bridge. Both command tools are refused and the request
/// reaches the ledger; one approval runs the exact `bash` call once, and a second
/// identical call in the same run is held again.
#[test]
fn p94_agent_model_child_is_held_then_honours_grant_once() {
    let root = tempfile::tempdir().unwrap();
    let base = root.path().canonicalize().unwrap();
    for name in ["home", "chela-home", "tmp", "cwd/.claude/agents"] {
        std::fs::create_dir_all(base.join(name)).unwrap();
    }
    private_dir(&base.join("tmp"));
    let cwd = base.join("cwd");
    std::fs::write(
        cwd.join(".claude/agents/writer.md"),
        "---\nname: writer\ndescription: Writer fixture\ntools: Bash, monitor_start, done\n---\nUse the fixture tool only.\n",
    )
    .unwrap();
    // A private stub is the only executable named in the calls.
    exec_support::write_executable_mode(
        &cwd.join("git"),
        "#!/bin/sh\nprintf 'ran\\n' >> ran.txt\n",
        0o700,
    );
    std::fs::write(
        base.join("chela-home/config.json"),
        r#"{"sandbox":{"preset":"workspace-write"}}"#,
    )
    .unwrap();
    // Answers the handshake, makes the calls listed in `calls` (tool, tab, input) one at a
    // time and records each answer.
    let claude = base.join("claude");
    exec_support::write_executable(
        &claude,
        r#"#!/bin/sh
d=${0%/*}
while IFS= read -r line; do
  case "$line" in
    *'"type":"control_request"'*) echo '{"type":"control_response","success":true}' ;;
    *'"type":"user"'*)
      while IFS="$(printf '\t')" read -r name input <&3; do
        printf '{"type":"control_request","request_id":"%s","request":{"subtype":"mcp_message","server_name":"chela","message":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"%s","arguments":%s}}}}\n' "$name" "$name" "$input"
        IFS= read -r answer
        printf '%s\n' "$answer" >> "$d/answers"
      done 3< "$d/calls"
      echo '{"type":"assistant","message":{"id":"a1","model":"claude-sonnet-5-5","content":[{"type":"text","text":"done"}]}}'
      echo '{"type":"result","session_id":"s","num_turns":1}' ;;
  esac
done
"#,
    );
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(args)
            .current_dir(&cwd)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", base.join("home"))
            .env("CHELA_HOME", base.join("chela-home"))
            .env("TMPDIR", base.join("tmp"))
            .env("CHELA_MODEL", "agent/claude-sonnet-5-5")
            .env("CLAUDE_BIN", &claude)
            .env("CLAUDE_CONFIG_HOME", base.join("no-claude-store"))
            .env("GIT_CEILING_DIRECTORIES", &cwd)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let db_path = base.join("chela-home/sessions.db");
    chela_context::store::ensure_schema(&rusqlite::Connection::open(&db_path).unwrap()).unwrap();
    let submit = || {
        let mut db = rusqlite::Connection::open(&db_path).unwrap();
        chela_context::ledger::Ledger::new(&mut db, &chela_context::ledger::SystemClock)
            .submit(
                &chela_context::ledger::NewTask {
                    cwd: cwd.to_str().unwrap().to_owned(),
                    queue: "default".to_owned(),
                    dedupe_key: None,
                    batch_id: None,
                    spec_json: json!({"agent": {"subagent_type": "writer",
                        "description": "fixture", "prompt": "Use the fixture tool"}})
                    .to_string(),
                    max_attempts: 3,
                },
                "tester",
            )
            .unwrap()
            .id
    };
    let row = |id| {
        let db = rusqlite::Connection::open(&db_path).unwrap();
        chela_context::ledger::get(&db, id).unwrap().unwrap()
    };
    let command = "./git push local-fixture topic";
    let done = format!("done\t{}\n", json!({"summary": "fixture complete"}));
    let push = |tool: &str| match tool {
        "bash" => format!("bash\t{}\n", json!({ "command": command })),
        _ => format!(
            "{tool}\t{}\n",
            json!({"command": command, "description": "d"})
        ),
    };
    // One supervisor pass over `calls`; returns each call's answer.
    let pass = |calls: String| {
        std::fs::write(base.join("calls"), calls).unwrap();
        let _ = std::fs::remove_file(base.join("answers"));
        let (code, out, err) = run(&["supervisor", "run", "--once"]);
        assert_eq!(code, Some(0), "{out}\n{err}");
        let answers = std::fs::read_to_string(base.join("answers")).unwrap();
        (answers.lines().map(str::to_owned).collect::<Vec<_>>(), err)
    };
    let held = "irreversible_requires_human:git_push";
    let assert_held = |id, tool: &str, err: &str| {
        let task = row(id);
        let reason = task.reason.unwrap_or_default();
        assert_eq!(
            task.status,
            chela_context::ledger::TaskStatus::Blocked,
            "{tool}: {reason} {err}"
        );
        assert!(
            reason.starts_with("awaiting_approval:gate:irreversible:"),
            "{tool}: {reason}"
        );
        let (code, out, err) = run(&["tasks", "show", &id.to_string()]);
        assert_eq!(code, Some(0), "{err}");
        assert!(
            out.contains(&format!("irreversible request: git_push {command}")),
            "{tool}: {out}"
        );
    };

    let ran = || std::fs::read_to_string(cwd.join("ran.txt")).unwrap_or_default();
    let mut last = 0;
    for tool in ["monitor_start", "bash"] {
        last = submit();
        let (answers, err) = pass(push(tool) + &done);
        assert_eq!(answers.len(), 2, "{answers:?}");
        assert!(answers[0].contains(held), "{tool}: {}", answers[0]);
        assert_eq!(ran(), "", "{tool} ran before approval");
        assert_held(last, tool, &err);
    }

    let (code, out, err) = run(&["tasks", "approve", &last.to_string()]);
    assert_eq!(code, Some(0), "{out}\n{err}");
    let (answers, err) = pass(push("bash") + &push("bash") + &done);
    assert_eq!(answers.len(), 3, "{answers:?}");
    assert!(!answers[0].contains(held), "granted: {}", answers[0]);
    assert!(answers[1].contains(held), "second use: {}", answers[1]);
    assert_eq!(ran(), "ran\n", "the granted command must run exactly once");
    assert_held(last, "bash", &err);
}

/// The mock with `first` as the reply to a request without a tool_result; every
/// request body is kept in `bodies`. `first` may script several replies joined by
/// `\u{1e}`: request n (n tool_results so far) gets reply n, later ones text.
fn mock_provider_with(first: String, bodies: Arc<Mutex<Vec<String>>>) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let (first, bodies) = (first.clone(), bodies.clone());
            std::thread::spawn(move || {
                // chela#51: a script that starts with `\u{1d}` is answered with the
                // model the request named (in `message_start`), so a test can see
                // which model a call was priced at.
                let (echo_model, first) = match first.strip_prefix('\u{1d}') {
                    Some(rest) => (true, rest.to_string()),
                    None => (false, first),
                };
                let Some(body) = read_request(&mut stream) else {
                    return;
                };
                bodies.lock().expect("bodies").push(body.clone());
                // A chat-completions request (it has no top-level `system`) marks results by role.
                // A `\u{1c}` script is in that format already.
                let chat = !first.starts_with('\u{1c}') && body.contains(r#""role":"system""#);
                let results = body.matches(r#""type":"tool_result""#).count()
                    + body.matches(r#""role":"tool""#).count();
                // chela#1202: `\u{1f}<parent first>\u{1f}<child first>` serves a parent (it
                // offers the `agent` tool) and its spawned child (it does not) apart.
                let reply = if let Some(roles) = first.strip_prefix('\u{1f}') {
                    let (parent_first, child_first) = roles.split_once('\u{1f}').expect("roles");
                    let mine = if body.contains(r#""name":"agent""#) {
                        parent_first
                    } else {
                        child_first
                    };
                    if results == 0 {
                        mine.to_string()
                    } else {
                        text_sse()
                    }
                } else {
                    first
                        .split('\u{1e}')
                        .nth(results)
                        .map_or_else(text_sse, str::to_string)
                };
                let reply = if echo_model {
                    let named = serde_json::from_str::<Value>(&body)
                        .ok()
                        .and_then(|v| v["model"].as_str().map(str::to_string))
                        .unwrap_or_default();
                    reply.replace(r#""model":"mock""#, &format!(r#""model":"{named}""#))
                } else {
                    reply
                };
                let reply = if chat { chat_sse(&reply) } else { reply };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{reply}"
                );
            });
        }
    });
    url
}

/// The events a test has read, and which of them a wait has already returned.
///
/// Invariant: an event read while waiting for one thing is never lost to a later
/// wait for another. Each wait returns the first event, in the order read, that no
/// earlier wait returned and that matches, however many events were read past it.
/// (chela#702 class: the kernel may write a denied call's `tool_result` before the
/// answer's `input_ack`; the wait for the ack used to discard the result, and the
/// wait for the result then timed out, CI run 38387690497.)
#[derive(Default)]
struct Inbox {
    returned: Vec<bool>,
}

impl Inbox {
    /// The first event of `events` (everything read so far, in order) that no
    /// earlier call returned and that `matches`, now marked as returned.
    fn take(&mut self, events: &[Value], matches: impl Fn(&Value) -> bool) -> Option<Value> {
        self.returned.resize(events.len(), false);
        let at = (0..events.len()).find(|&i| !self.returned[i] && matches(&events[i]))?;
        self.returned[at] = true;
        Some(events[at].clone())
    }
}

/// Reads `events` into `seen` until `inbox` holds a match for `matches` (checked
/// before reading, so an event read by an earlier wait counts), or until `limit`
/// passes or the stream ends: `None`.
fn next_event(
    events: &Receiver<Value>,
    seen: &mut Vec<Value>,
    inbox: &mut Inbox,
    matches: impl Fn(&Value) -> bool,
    limit: Duration,
) -> Option<Value> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(event) = inbox.take(seen, &matches) {
            return Some(event);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        seen.push(events.recv_timeout(left).ok()?);
    }
}

struct Session {
    child: Child,
    stderr: Stderr,
    /// `None` once [`Session::finish`] has closed it to signal EOF — `Option` so
    /// that close can happen through `&mut self` (a `Drop` impl forbids moving a
    /// field out of `self` by value, which `finish`'s consuming signature would
    /// otherwise require).
    stdin: Option<ChildStdin>,
    events: Receiver<Value>,
    seen: Vec<Value>,
    inbox: Inbox,
    key: SessionKey,
    n: u64,
    root: PathBuf,
    /// Every request body the mock provider received.
    bodies: Arc<Mutex<Vec<String>>>,
}

impl Session {
    fn start(tag: &str, command: &str, approval_channel: bool) -> Self {
        let first = |root: &Path| bash_call_sse(&command.replace("{root}", root.to_str().unwrap()));
        Self::start_with(tag, first, approval_channel)
    }

    /// A session whose mock answers the first request with `first(root)`.
    fn start_with(tag: &str, first: impl Fn(&Path) -> String, approval_channel: bool) -> Self {
        Self::start_env(tag, first, approval_channel, &[])
    }

    /// [`Self::start_with`], plus extra kernel environment variables.
    fn start_env(
        tag: &str,
        first: impl Fn(&Path) -> String,
        approval_channel: bool,
        env: &[(&str, &str)],
    ) -> Self {
        Self::start_full(
            tag,
            first,
            approval_channel,
            env,
            &["--policy", "allow-all"],
            r#"{"tool_tiers":{"bash":"require_approval"}}"#,
        )
    }

    /// [`Self::start_env`], plus the policy/extra CLI args and the config.json text.
    fn start_full(
        tag: &str,
        first: impl Fn(&Path) -> String,
        approval_channel: bool,
        env: &[(&str, &str)],
        extra_args: &[&str],
        config: &str,
    ) -> Self {
        let root = std::env::temp_dir().join(format!("chela-651-e2e-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["home", "chela-home", "tmp", "ws"] {
            std::fs::create_dir_all(root.join(dir)).expect("sandbox");
        }
        std::fs::write(root.join("chela-home/config.json"), config).expect("config");
        let bodies = Arc::default();
        let url = mock_provider_with(first(&root), Arc::clone(&bodies));
        let mut cmd = Command::new(common::chela_bin(approval_channel));
        cmd.args(["--interactive", "--input-format", "stream-json"]);
        let root_str = root.to_str().expect("utf8 root");
        cmd.args(extra_args.iter().map(|a| a.replace("{root}", root_str)));
        if approval_channel {
            cmd.arg("--approval-channel");
        }
        let mut child = cmd
            .current_dir(&root)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", root.join("home"))
            .env("CHELA_HOME", root.join("chela-home"))
            .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
            .env("TMPDIR", root.join("tmp"))
            .env("CHELA_MODEL", "claude-opus-5")
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            .env("DEEPSEEK_BASE_URL", format!("{url}/v1"))
            .env("ANTHROPIC_BASE_URL", &url)
            .env("OPENAI_BASE_URL", url)
            .envs(env.iter().map(|(k, v)| (k, v.replace("{root}", root_str))))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn chela");
        let stderr = Stderr::drain(&mut child);
        let mut stdin = child.stdin.take().expect("stdin");
        writeln!(stdin, r#"{{"type":"auth_init","key":"{KEY_B64}"}}"#).expect("auth_init");
        let stdout = child.stdout.take().expect("stdout");
        let (sender, events) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(value) = serde_json::from_str::<Value>(&line) {
                    let _ = sender.send(value);
                }
            }
        });
        let key = parse_auth_init_line(&format!(r#"{{"type":"auth_init","key":"{KEY_B64}"}}"#))
            .expect("key");
        let mut session = Self {
            child,
            stderr,
            stdin: Some(stdin),
            events,
            seen: Vec::new(),
            inbox: Inbox::default(),
            key,
            n: 0,
            root,
            bodies,
        };
        session.wait_for("process_start", |e| e["type"] == "process_start");
        session
    }

    fn send(&mut self, mut frame: Value) {
        self.n += 1;
        frame["epoch"] = json!(0);
        frame["n"] = json!(self.n);
        writeln!(
            self.stdin.as_mut().expect("stdin not yet closed"),
            "{}",
            sign_frame(&self.key, &frame)
        )
        .expect("write frame");
    }

    fn wait_for(&mut self, what: &str, matches: impl Fn(&Value) -> bool) -> Value {
        self.wait_for_within(what, matches, EVENT_WAIT)
    }

    fn wait_for_within(
        &mut self,
        what: &str,
        matches: impl Fn(&Value) -> bool,
        limit: Duration,
    ) -> Value {
        match next_event(
            &self.events,
            &mut self.seen,
            &mut self.inbox,
            matches,
            limit,
        ) {
            Some(event) => event,
            None => panic!(
                "timed out after {limit:?} waiting for {what}; {}\nsaw {:#?}",
                timeout_report(&mut self.child, &self.stderr),
                self.seen
            ),
        }
    }

    fn ack(&mut self, id: &str) -> Value {
        let id = id.to_string();
        self.wait_for(&format!("input_ack {id}"), move |e| {
            e["type"] == "input_ack" && e["input_id"] == id.as_str()
        })
    }

    fn finish(mut self) -> (Vec<Value>, String, PathBuf) {
        self.send(json!({"type": "end", "id": "end"}));
        self.stdin.take();
        wait_exit(&mut self.child, &self.stderr, EVENT_WAIT);
        let stderr = self.stderr.complete();
        // Drain until the reader thread hits EOF and drops its sender, so the absence
        // checks the tests make on these events see every line the kernel wrote.
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match self
                .events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                Ok(event) => self.seen.push(event),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => panic!("stdout never reached EOF"),
            }
        }
        assert!(
            self.seen.iter().any(|e| e["type"] == "process_end"),
            "the stream was read to its end: {:#?}",
            self.seen
        );
        (
            std::mem::take(&mut self.seen),
            stderr,
            std::mem::take(&mut self.root),
        )
    }
}

/// chela#756: a panic (e.g. a failed `assert!`) before `finish` runs must not leave
/// the kernel child running — it gets reparented to pid 1 and can hold an agent's
/// respawn lock fd. `kill`/`wait` on an already-reaped child (the normal `finish`
/// path) is a harmless no-op, so this is safe to run unconditionally on every drop.
impl Drop for Session {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            if let Err(e) = self.child.kill() {
                eprintln!("Session::drop: kill(pid {}) failed: {e}", self.child.id());
            }
            reap_after_kill(&mut self.child);
        }
    }
}

/// Reaps a child that has just been sent `SIGKILL`, without blocking forever if it
/// is stuck past the signal (e.g. an uninterruptible D-state I/O wait) — a plain
/// `Child::wait()` here would hang the whole test process with no diagnostic. Bounds
/// the wait instead: polls for up to 5s, then gives up and logs rather than block.
fn reap_after_kill(child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                eprintln!(
                    "reap_after_kill: pid {} still alive 5s after SIGKILL — giving up",
                    child.id()
                );
                return;
            }
            Err(e) => {
                eprintln!("reap_after_kill: wait on pid {} failed: {e}", child.id());
                return;
            }
        }
    }
}

/// Whether `pid` still exists: its `/proc` entry on Linux, matching the other
/// `/proc`-based checks already made against this binary (see the module doc).
fn pid_is_alive(pid: u32) -> bool {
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

/// chela#756 regression: a panic before `finish()` (e.g. a failed `assert!`) must
/// still reap the kernel child via `Drop`, not leave it running and reparented to
/// pid 1 — that orphan can hold an agent's respawn lock fd, so a later restart
/// silently reports success with nothing actually restarted.
#[test]
fn a_panicked_session_does_not_leave_its_child_running() {
    let session = Session::start("panic-reap", "sleep 30", false);
    let pid = session.child.id();
    assert!(
        pid_is_alive(pid),
        "child should be running right after spawn"
    );

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _session_dropped_by_unwind = session;
        panic!("simulated assertion failure before finish()");
    }));
    assert!(
        panicked.is_err(),
        "expected the simulated panic to propagate"
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && pid_is_alive(pid) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !pid_is_alive(pid),
        "pid {pid} is still alive after the panicking Session was dropped"
    );
}

/// The `seq` of the first event of `kind` (and, for an `input_ack`, of `input_id`).
fn seq_of(events: &[Value], kind: &str, input_id: Option<&str>) -> u64 {
    events
        .iter()
        .find(|e| e["type"] == kind && input_id.is_none_or(|id| e["input_id"] == id))
        .and_then(|e| e["seq"].as_u64())
        .unwrap_or_else(|| panic!("no {kind} {input_id:?} with a seq: {events:#?}"))
}

/// chela#726 invariant: for an accepted answer, its `input_ack` precedes every
/// event caused by the decision it delivers (here the call's `tool_result`). The
/// reader acks before it delivers, so this holds on every run, not by timing.
fn assert_ack_first(events: &[Value], answer_id: &str) {
    let ack = seq_of(events, "input_ack", Some(answer_id));
    let result = seq_of(events, "tool_result", None);
    assert!(
        ack < result,
        "input_ack {answer_id} (seq {ack}) must precede the tool_result (seq {result})"
    );
}

/// K never leaves the client, in any encoding (chela#727): the test key is
/// 32 x 0x07, so besides base64 check hex, a decimal byte list (Rust `Debug`
/// and JSON) and base64url (the same text as base64 for this key).
fn assert_no_key(text: &str, what: &str) {
    let hex = "07".repeat(32);
    let debug_list = format!("[{}]", vec!["7"; 32].join(", "));
    let json_list = format!("[{}]", vec!["7"; 32].join(","));
    for form in [
        KEY_B64,
        hex.as_str(),
        debug_list.as_str(),
        json_list.as_str(),
    ] {
        assert!(!text.contains(form), "K leaked into {what} as {form}");
    }
}

/// AC-649-K: an allowed call does not run before its signed answer is accepted.
/// Checked by state: the tests also assert ack-first order ([`assert_ack_first`],
/// chela#726), but this check holds even if that order regressed.
/// Called once every earlier answer was handled and before the signed one is sent.
/// It is deterministic together with the test's other two checks:
/// - this absence check alone could miss a wrongly accepted earlier answer whose
///   tool has not written yet;
/// - but accepting that answer removes the pending request, so the signed answer
///   would then be refused (`unknown_request`) and its `accepted` assert fails;
/// - and `ran.log` must count exactly one run after the signed answer.
fn assert_not_run_yet(root: &Path, seen: &[Value]) {
    assert!(
        !root.join("ran.log").exists(),
        "the call ran before its signed answer was sent"
    );
    assert!(
        !seen.iter().any(|e| e["type"] == "tool_result"),
        "a tool_result came before the signed answer was sent: {seen:#?}"
    );
}

fn answer(request: &Value, id: &str, decision: &str) -> Value {
    json!({
        "type": "approval_answer", "id": id,
        "request_id": request["id"], "action_hash": request["action_hash"],
        "decision": decision,
    })
}

/// Verified by: a forged answer (signed with another key) and a mismatched one
/// (wrong action_hash) act on nothing; the signed, matching allow runs the call once.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn only_a_signed_matching_answer_approves_and_the_call_runs_once() {
    let mut session = Session::start("allow", "echo approved-ran >> {root}/ran.log", true);
    session.send(json!({"type": "prompt", "id": "p1", "text": "run it"}));
    let request = session.wait_for("approval_request", |e| e["type"] == "approval_request");
    assert_eq!(request["tier"], "require_approval");
    assert_eq!(request["tool"], "bash");
    assert_eq!(request["session_scope"], "exact_action");

    // Forged: signed with a different key — no ack at all, only the aggregate.
    let other = parse_auth_init_line(
        r#"{"type":"auth_init","key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}"#,
    )
    .expect("other key");
    let mut forged = answer(&request, "forged", "allow");
    forged["epoch"] = json!(0);
    forged["n"] = json!(99);
    writeln!(
        session.stdin.as_mut().expect("stdin not yet closed"),
        "{}",
        sign_frame(&other, &forged)
    )
    .expect("write forged");
    // Mismatched hash, signed with K: rejected, request stays pending.
    let mut mismatched = answer(&request, "mismatch", "allow");
    mismatched["action_hash"] = json!("0".repeat(64));
    session.send(mismatched);
    let ack = session.ack("mismatch");
    assert_eq!(ack["status"], "rejected");
    assert_eq!(ack["reason"], "action_mismatch");
    // The real hash under another request id acts on nothing (chela#727): an
    // answer must name the pending request, not only its action.
    let mut bogus = answer(&request, "bogus", "allow");
    bogus["request_id"] = json!("not-a-pending-request");
    session.send(bogus);
    let ack = session.ack("bogus");
    assert_eq!(ack["status"], "rejected");
    assert_eq!(ack["reason"], "unknown_request");
    // Every earlier answer was handled (the reader takes frames in order).
    assert_not_run_yet(&session.root, &session.seen);

    session.send(answer(&request, "a1", "allow"));
    assert_eq!(session.ack("a1")["status"], "accepted");
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], false, "{result}");
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let (events, stderr, root) = session.finish();
    assert!(
        !events.iter().any(|e| e["input_id"] == "forged"),
        "a forged answer gets no per-line ack"
    );
    assert_ack_first(&events, "a1");
    let ran = std::fs::read_to_string(root.join("ran.log")).unwrap_or_default();
    assert_eq!(ran.matches("approved-ran").count(), 1, "ran exactly once");
    // K never leaves the client: not in the event stream, not in stderr.
    let stream = events.iter().map(Value::to_string).collect::<String>();
    assert_no_key(&stream, "the event stream");
    assert_no_key(&stderr, "stderr");
    let _ = std::fs::remove_dir_all(root);
}

/// The longer backstop changes WHEN a missing event fails, never WHETHER: an
/// event that never arrives still panics, with the kernel's state in the message.
#[test]
#[should_panic(expected = "waiting for never-emitted")]
fn a_missing_event_still_fails_the_test() {
    let mut session = Session::start("missing", "true", false);
    session.wait_for_within(
        "never-emitted",
        |e| e["type"] == "no_such_event",
        Duration::from_secs(2),
    );
}

/// A process that never exits is killed and fails the test within the limit —
/// `finish` can no longer hang until a CI job timeout cancels the run.
#[test]
fn a_kernel_that_never_exits_fails_the_test() {
    let mut child = Command::new("sleep")
        .arg("60")
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sleep");
    let stderr = Stderr::drain(&mut child);
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wait_exit(&mut child, &stderr, Duration::from_secs(1));
    }));
    let reaped = child.try_wait().expect("child status").is_some();
    if !reaped {
        child.kill().expect("kill unreaped test child");
        reap_after_kill(&mut child);
    }
    assert!(reaped, "wait_exit must kill and reap its timed-out child");
    let error = failure.expect_err("wait_exit must fail after its deadline");
    let message = error
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| error.downcast_ref::<&str>().copied())
        .expect("panic message");
    assert!(message.contains("did not exit within"), "{message}");
}

/// chela#702 class, forced: the kernel writes a denied call's `tool_result` before
/// the answer's `input_ack`. The wait for the ack reads past the result, and the
/// wait for the result that follows still gets it, exactly once. The spool
/// harness takes events by the same rule.
#[test]
fn an_event_read_past_by_one_wait_is_returned_to_the_next() {
    let (sender, events) = mpsc::channel();
    sender
        .send(json!({"type": "tool_result", "id": "toolu_1"}))
        .expect("send");
    sender
        .send(json!({"type": "input_ack", "input_id": "a1"}))
        .expect("send");
    drop(sender);
    let (mut seen, mut inbox) = (Vec::new(), Inbox::default());
    let mut wait = |matches: &dyn Fn(&Value) -> bool| {
        next_event(
            &events,
            &mut seen,
            &mut inbox,
            matches,
            Duration::from_secs(1),
        )
    };
    let ack = wait(&|e| e["type"] == "input_ack" && e["input_id"] == "a1");
    assert_eq!(ack.map(|e| e["input_id"].clone()), Some(json!("a1")));
    let result = wait(&|e| e["type"] == "tool_result");
    assert_eq!(
        result.map(|e| e["id"].clone()),
        Some(json!("toolu_1")),
        "lost"
    );
    assert_eq!(
        wait(&|e| e["type"] == "tool_result"),
        None,
        "returned twice"
    );

    let spool = [json!({"type": "tool_result"}), json!({"type": "input_ack"})];
    let mut inbox = Inbox::default();
    assert!(inbox.take(&spool, |e| e["type"] == "input_ack").is_some());
    assert!(
        inbox.take(&spool, |e| e["type"] == "tool_result").is_some(),
        "lost"
    );
    assert!(inbox.take(&spool, |e| e["type"] == "tool_result").is_none());
}

/// A denied call never runs, and its result says so.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_denied_call_never_runs() {
    let mut session = Session::start("deny", "touch {root}/ran.marker", true);
    session.send(json!({"type": "prompt", "id": "p1", "text": "run it"}));
    let request = session.wait_for("approval_request", |e| e["type"] == "approval_request");
    session.send(answer(&request, "a1", "deny"));
    assert_eq!(session.ack("a1")["status"], "accepted");
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], true);
    assert!(
        result["output"]
            .as_str()
            .unwrap_or("")
            .contains("the user denied"),
        "{result}"
    );
    let (events, _, root) = session.finish();
    assert_ack_first(&events, "a1");
    assert!(
        !root.join("ran.marker").exists(),
        "a denied call must never run"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// Without `--approval-channel` nothing waits: the same call is denied by the tier
/// rule, no approval_request is ever emitted, and an answer frame is refused.
#[test]
fn without_the_flag_nothing_waits_and_answers_are_refused() {
    let mut session = Session::start("noflag", "touch {root}/ran.marker", false);
    session.send(json!({"type": "prompt", "id": "p1", "text": "run it"}));
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], true);
    session.send(json!({
        "type": "approval_answer", "id": "a1", "request_id": "x",
        "action_hash": "0", "decision": "allow"
    }));
    assert_eq!(session.ack("a1")["reason"], "no_human_channel");
    let (events, _, root) = session.finish();
    assert!(!events.iter().any(|e| e["type"] == "approval_request"));
    assert!(!root.join("ran.marker").exists());
    let _ = std::fs::remove_dir_all(root);
}

/// Adversarial child: a same-uid process tries to inject lines through the
/// kernel's `/proc/<pid>/fd/0`. With the human channel the kernel is non-dumpable,
/// so the open is refused; without it (control) the same open succeeds.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn a_same_uid_process_cannot_reach_the_kernel_stdin_through_proc() {
    let open = |session: &Session| {
        std::fs::OpenOptions::new().write(true).open(
            Path::new("/proc")
                .join(session.child.id().to_string())
                .join("fd/0"),
        )
    };
    let control = Session::start("proc-control", "true", false);
    assert!(
        open(&control).is_ok(),
        "control: a plain session's stdin is reachable"
    );
    let _ = control.finish();
    let hardened = Session::start("proc-hardened", "true", true);
    let error = open(&hardened).expect_err("the hardened kernel's stdin must not be reachable");
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::PermissionDenied,
        "{error}"
    );
    let (_, _, root) = hardened.finish();
    let _ = std::fs::remove_dir_all(root);
}

/// A session-dir session driven through its spools, as an attach client would.
struct SpoolSession {
    child: Child,
    stderr: Stderr,
    dir: PathBuf,
    root: PathBuf,
    key: SessionKey,
    inbox: Inbox,
}

impl SpoolSession {
    fn start(tag: &str, command: &str) -> Self {
        Self::start_with(tag, |root| {
            bash_call_sse(&command.replace("{root}", root.to_str().unwrap()))
        })
    }

    /// A spool session whose mock answers the first request with `first(root)`.
    fn start_with(tag: &str, first: impl Fn(&Path) -> String) -> Self {
        Self::start_flags(tag, first, &["--approval-channel"])
    }

    /// [`Self::start_with`] with `flags` in place of `--approval-channel`.
    fn start_flags(tag: &str, first: impl Fn(&Path) -> String, flags: &[&str]) -> Self {
        let root =
            std::env::temp_dir().join(format!("chela-651-spool-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["home", "chela-home", "tmp"] {
            std::fs::create_dir_all(root.join(dir)).expect("sandbox");
        }
        std::fs::write(
            root.join("chela-home/config.json"),
            r#"{"tool_tiers":{"bash":"require_approval"}}"#,
        )
        .expect("config");
        let url = mock_provider_with(first(&root), Arc::default());
        // The session dir's parent must not be group/world-writable (P1a).
        std::fs::set_permissions(
            &root,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .expect("chmod root");
        let dir = root.join("session");
        let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args([
                "--interactive",
                "--input-format",
                "stream-json",
                "--policy",
                "allow-all",
            ])
            .args(flags)
            .arg("--session-dir")
            .arg(&dir)
            .current_dir(&root)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", root.join("home"))
            .env("CHELA_HOME", root.join("chela-home"))
            .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
            .env("TMPDIR", root.join("tmp"))
            .env("CHELA_MODEL", "claude-opus-5")
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            .env("ANTHROPIC_BASE_URL", url)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn chela");
        let stderr = Stderr::drain(&mut child);
        let mut stdin = child.stdin.take().expect("stdin");
        writeln!(stdin, r#"{{"type":"auth_init","key":"{KEY_B64}"}}"#).expect("auth_init");
        drop(stdin);
        let key = parse_auth_init_line(&format!(r#"{{"type":"auth_init","key":"{KEY_B64}"}}"#))
            .expect("key");
        let mut session = Self {
            child,
            stderr,
            dir,
            root,
            key,
            inbox: Inbox::default(),
        };
        session.wait_for("process_start", |e| e["type"] == "process_start");
        session
    }

    fn append(&self, frame: &Value) {
        let mut spool = std::fs::OpenOptions::new()
            .append(true)
            .open(self.dir.join("input.ndjson"))
            .expect("input spool");
        writeln!(spool, "{}", sign_frame(&self.key, frame)).expect("append frame");
    }

    fn events(&self) -> Vec<Value> {
        std::fs::read_to_string(self.dir.join("events.ndjson"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    fn wait_for(&mut self, what: &str, matches: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + EVENT_WAIT;
        loop {
            let events = self.events();
            if let Some(event) = self.inbox.take(&events, &matches) {
                return event;
            }
            if Instant::now() >= deadline {
                panic!(
                    "timed out after {EVENT_WAIT:?} waiting for {what}; {}\nspool: {events:#?}",
                    timeout_report(&mut self.child, &self.stderr)
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn hello(&mut self, epoch_seen: u64, nonce: &str) -> u64 {
        self.append(&json!({"type": "attach_hello", "epoch_seen": epoch_seen, "nonce_c": nonce}));
        let changed = self.wait_for("attach_changed", |e| e["type"] == "attach_changed");
        changed["epoch"].as_u64().expect("epoch")
    }

    fn finish(mut self, epoch: u64, n: u64) -> (Vec<Value>, String, PathBuf) {
        self.append(&json!({"type": "end", "id": "end", "epoch": epoch, "n": n}));
        wait_exit(&mut self.child, &self.stderr, EVENT_WAIT);
        let stderr = self.stderr.complete();
        let log = std::fs::read_to_string(self.dir.join("kernel.log")).unwrap_or_default();
        (self.events(), stderr + &log, std::mem::take(&mut self.root))
    }
}

/// chela#756: same kill-on-drop guard as `Session` — a panic before `finish` runs
/// must not leave the kernel child running under `--session-dir`.
impl Drop for SpoolSession {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            if let Err(e) = self.child.kill() {
                eprintln!(
                    "SpoolSession::drop: kill(pid {}) failed: {e}",
                    self.child.id()
                );
            }
            reap_after_kill(&mut self.child);
        }
    }
}

/// chela#756 regression, `--session-dir` variant of
/// [`a_panicked_session_does_not_leave_its_child_running`]: the exact repro shape
/// (`a_session_dir_nobody_attached_to_denies_without_asking` panics mid-assert,
/// before its own `finish()`) orphaned a `chela --interactive` child before the
/// `Drop` guard was added.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn a_panicked_spool_session_does_not_leave_its_child_running() {
    let session = SpoolSession::start("panic-reap", "sleep 30");
    let pid = session.child.id();
    assert!(
        pid_is_alive(pid),
        "child should be running right after spawn"
    );

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _session_dropped_by_unwind = session;
        panic!("simulated assertion failure before finish()");
    }));
    assert!(
        panicked.is_err(),
        "expected the simulated panic to propagate"
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && pid_is_alive(pid) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !pid_is_alive(pid),
        "pid {pid} is still alive after the panicking SpoolSession was dropped"
    );
}

/// Session-dir mode: before any attach there is no human, so the call is denied
/// without waiting (no approval_request is announced). Also: the read_file pin
/// is in the session dir at process_start (mutant: drop the pin call).
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn a_session_dir_nobody_attached_to_denies_without_asking() {
    let mut session = SpoolSession::start("noattach", "touch {root}/ran.marker");
    // chela#651 P1c 3a: read_file's pin was taken at session creation, before
    // process_start (so before any tool), and persisted 0600 in the session dir;
    // the scratch root is not a repo, so branch (i) is off for this session.
    let pin = session.dir.join("read-pin");
    let mode = std::fs::metadata(&pin)
        .map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777);
    assert_eq!(mode.ok(), Some(0o600), "read-pin missing or not 0600");
    let text = std::fs::read_to_string(&pin).expect("read-pin");
    assert!(text.contains("state=not_a_repo_at_start"), "{text}");
    session.append(&json!({"type": "prompt", "id": "p1", "epoch": 0, "n": 1, "text": "run it"}));
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], true);
    assert!(
        result["output"]
            .as_str()
            .unwrap_or("")
            .contains("no human is attached"),
        "{result}"
    );
    let (events, _, root) = session.finish(0, 2);
    assert!(!events.iter().any(|e| e["type"] == "approval_request"));
    assert!(!root.join("ran.marker").exists());
    let _ = std::fs::remove_dir_all(root);
}

/// Moved from P1a (codex review v2 #4): the client goes away while an approval is
/// pending; a new client reattaches (new epoch), an answer from the dead epoch is
/// refused, and the new epoch's answer is accepted and runs the call, so the request
/// stayed pending across the reattach (a withdrawn request answers `unknown_request`).
/// K is never written to the spool or log.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn a_pending_approval_survives_a_reattach_and_stays_answerable() {
    let mut session = SpoolSession::start("reattach", "echo approved-ran >> {root}/ran.log");
    let first = session.hello(0, "c1");
    session
        .append(&json!({"type": "prompt", "id": "p1", "epoch": first, "n": 1, "text": "run it"}));
    let request = session.wait_for("approval_request", |e| e["type"] == "approval_request");
    // The first client is gone; a new one attaches.
    let second = session.hello(first, "c2");
    assert!(second > first);
    let mut stale = answer(&request, "old", "allow");
    stale["epoch"] = json!(first);
    stale["n"] = json!(2);
    session.append(&stale);
    let ack = session.wait_for("ack old", |e| {
        e["type"] == "input_ack" && e["input_id"] == "old"
    });
    assert_eq!(ack["status"], "rejected", "{ack}");
    assert_not_run_yet(&session.root, &session.events());
    let mut fresh = answer(&request, "a1", "allow");
    fresh["epoch"] = json!(second);
    fresh["n"] = json!(1);
    session.append(&fresh);
    let ack = session.wait_for("ack a1", |e| {
        e["type"] == "input_ack" && e["input_id"] == "a1"
    });
    assert_eq!(ack["status"], "accepted", "{ack}");
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], false, "{result}");
    let (events, logs, root) = session.finish(second, 2);
    assert_ack_first(&events, "a1");
    let spool = events.iter().map(Value::to_string).collect::<String>();
    assert_no_key(&spool, "the spool");
    assert_no_key(&logs, "the log");
    let ran = std::fs::read_to_string(root.join("ran.log")).unwrap_or_default();
    assert_eq!(ran.matches("approved-ran").count(), 1);
    let _ = std::fs::remove_dir_all(root);
}

/// chela#651 P1c 3b end to end, outside a git repo (branch ii only):
/// - the agent's `write_file` is recorded, so the user's `read_file` of it is
///   served byte for byte;
/// - a file nothing in the session wrote is refused;
/// - `/edit` (the user's editor, then `external_edit`) records NOTHING: the
///   edited file is refused, the read cache is marked stale, and the next
///   prompt alone carries one system note naming it.
///
/// Mutants: Write records nothing (the first read is refused); `external_edit`
/// re-records (the edited read is served); no note (the body check fails).
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn edit_write_files_are_served_and_an_external_edit_records_nothing() {
    let first = |root: &Path| {
        tool_call_sse(
            "write_file",
            &json!({"path": root.join("public.txt"), "content": "hello\n"}),
        )
    };
    let mut session = Session::start_with("written", first, true);
    session.send(json!({"type": "prompt", "id": "p1", "text": "write it"}));
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], false, "{result}");
    session.wait_for("turn_end", |e| e["type"] == "turn_end");

    let read = |session: &mut Session, id: &str, path: &str| {
        session.send(json!({"type": "read_file", "id": id, "path": path}));
        let id = id.to_string();
        session.wait_for(&format!("read_file_result {id}"), move |e| {
            e["type"] == "read_file_result" && e["id"] == id.as_str()
        })
    };
    let served = read(&mut session, "r1", "public.txt");
    assert_eq!(served["content"], "hello\n", "{served}");

    std::fs::write(session.root.join("shell.txt"), "made by a shell\n").expect("shell file");
    let refused = read(&mut session, "r2", "shell.txt");
    assert_eq!(refused["refused"], "read_file.not_admitted", "{refused}");

    // `/edit`: the user's editor rewrites it, then the client says so.
    std::fs::write(session.root.join("public.txt"), "edited\n").expect("editor");
    session.send(json!({"type": "external_edit", "id": "e1", "path": "public.txt"}));
    assert_eq!(session.ack("e1")["status"], "accepted");
    let edited = read(&mut session, "r3", "public.txt");
    assert_eq!(edited["refused"], "read_file.not_admitted", "{edited}");

    session.send(json!({"type": "prompt", "id": "p2", "text": "go on"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let bodies = session.bodies.lock().expect("bodies").clone();
    let last = bodies.last().expect("a request for p2");
    assert_eq!(last.matches("[system note]").count(), 1, "{last}");
    assert!(last.contains("`public.txt`"), "{last}");
    let (events, _, root) = session.finish();
    assert!(
        !events.iter().any(|e| e["type"] == "session_note"),
        "every write was recorded: {events:#?}"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// chela#1433 T7, `--session-dir` mode: the session root is pinned at start there too,
/// so a file the agent wrote is served to an attached client byte for byte (the framed
/// stdin mode is covered by `edit_write_files_are_served_and_an_external_edit_records_nothing`).
/// Mutant: no root pin in the framed loop (the read refuses `read_file.root_unpinned`).
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn a_session_dir_session_serves_a_written_file_under_its_pinned_root() {
    let first = |root: &Path| {
        tool_call_sse(
            "write_file",
            &json!({"path": root.join("public.txt"), "content": "hello\n"}),
        )
    };
    let mut session = SpoolSession::start_with("pinned-root", first);
    let epoch = session.hello(0, "c1");
    session
        .append(&json!({"type": "prompt", "id": "p1", "epoch": epoch, "n": 1, "text": "write it"}));
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], false, "{result}");
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    session.append(
        &json!({"type": "read_file", "id": "r1", "epoch": epoch, "n": 2, "path": "public.txt"}),
    );
    let read = session.wait_for("read_file_result r1", |e| {
        e["type"] == "read_file_result" && e["id"] == "r1"
    });
    assert_eq!(read["content"], "hello\n", "{read}");
    let (_, _, root) = session.finish(epoch, 3);
    let _ = std::fs::remove_dir_all(root);
}

/// chela#55 item 2: startup applies `--cwd` and THEN pins the session root, so the pin
/// is the `--cwd` directory, not the directory chela was launched in. The agent writes
/// `public.txt` under `{root}/ws`; the user's `read_file` serves it from there.
/// A placement pin (startup was already right): mutants, pin before the chdir (the root
/// is the launch dir, `read_file.io`) and no pin (`read_file.root_unpinned`).
// Linux-only (chela#1008): the user's `read_file` frame needs the human channel, and
// `--approval-channel` is refused off Linux (off it the read acks `no_human_channel`).
#[cfg(target_os = "linux")]
#[test]
fn the_session_root_is_the_cwd_flag_not_the_launch_dir() {
    let first = |root: &Path| {
        tool_call_sse(
            "write_file",
            &json!({"path": root.join("ws/public.txt"), "content": "hello\n"}),
        )
    };
    let mut session = Session::start_full(
        "cwd-pin",
        first,
        true,
        &[],
        &["--cwd", "{root}/ws"],
        r#"{}"#,
    );
    session.send(json!({"type": "prompt", "id": "p1", "text": "write it"}));
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], false, "{result}");
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    session.send(json!({"type": "read_file", "id": "r1", "path": "public.txt"}));
    let read = session.wait_for("read_file_result r1", |e| {
        e["type"] == "read_file_result" && e["id"] == "r1"
    });
    assert_eq!(read["content"], "hello\n", "{read}");
    let (_, _, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
}

/// chela#651 P1c 3b (#710 r1 security): a shell copy of a secret plus ONE agent
/// Edit is still refused. Edit records only when the file as it was could
/// itself be served, since it writes most of the old bytes back. Mutant: Edit
/// records whatever it found (the read is served).
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn an_edit_of_a_shell_copied_secret_is_still_refused() {
    let first = |root: &Path| {
        tool_call_sse(
            "edit_file",
            &json!({"path": root.join("public.txt"), "old_string": "MARK", "new_string": "MARK2"}),
        )
    };
    let mut session = Session::start_with("shell-copy", first, true);
    std::fs::write(
        session.root.join("public.txt"),
        "API_KEY=FAKE-not-a-real-value\nMARK\n",
    )
    .expect("shell copy");
    session.send(json!({"type": "prompt", "id": "p1", "text": "edit it"}));
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], false, "{result}");
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    session.send(json!({"type": "read_file", "id": "r1", "path": "public.txt"}));
    let read = session.wait_for("read_file_result r1", |e| {
        e["type"] == "read_file_result" && e["id"] == "r1"
    });
    assert_eq!(read["refused"], "read_file.not_admitted", "{read}");
    assert!(read.get("content").is_none(), "{read}");
    let (_, _, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
}

/// chela#651 P1d: the mock asks for this two-step plan.
fn plan_sse(_root: &Path) -> String {
    tool_call_sse(
        "propose_plan",
        &json!({"steps": [{"id": "s1", "title": "Add parser"}, {"id": "s2", "title": "Docs"}]}),
    )
}

/// A `plan_decision` for `proposal`, with `body` merged in.
fn plan_decision(id: &str, proposal: &Value, body: Value) -> Value {
    let mut frame = json!({"type": "plan_decision", "id": id, "plan_id": proposal["plan_id"]});
    for (key, value) in body.as_object().expect("object") {
        frame[key.as_str()] = value.clone();
    }
    frame
}

fn approve_s1(proposal: &Value) -> Value {
    json!({"plan_hash": proposal["plan_hash"], "decisions": {"s1": "approve", "s2": "skip"}})
}

/// P1d B3/B1/B13: a decision binds to the proposal's hash, the first valid one wins
/// and the model is told exactly which steps were approved; a second one is stale.
/// The tool is offered only on the human channel.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn a_plan_is_decided_once_and_the_model_sees_the_approved_steps() {
    let mut session = Session::start_with("plan-ok", plan_sse, true);
    session.send(json!({"type": "prompt", "id": "p1", "text": "plan it"}));
    let proposal = session.wait_for("plan_proposed", |e| e["type"] == "plan_proposed");
    assert_eq!(proposal["steps"][1]["title"], "Docs", "{proposal}");
    let forged = json!({"plan_hash": "0".repeat(64), "decisions": {"s1": "approve", "s2": "skip"}});
    session.send(plan_decision("d1", &proposal, forged));
    assert_eq!(session.ack("d1")["reason"], "action_mismatch");
    session.send(plan_decision("d2", &proposal, approve_s1(&proposal)));
    assert_eq!(session.ack("d2")["status"], "accepted");
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], false, "{result}");
    let output = result["output"].as_str().unwrap_or("");
    assert!(output.contains("in order: s1. Skipped: s2."), "{output}");
    let resolved = session.wait_for("plan_resolved", |e| e["type"] == "plan_resolved");
    assert_eq!(resolved["outcome"], "approved");
    assert_eq!(resolved["approved"], json!(["s1"]));
    session.send(plan_decision("d3", &proposal, approve_s1(&proposal)));
    assert_eq!(session.ack("d3")["reason"], "unknown_request");
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let bodies = session.bodies.lock().expect("bodies").clone();
    assert!(
        bodies[0].contains(r#""name":"propose_plan""#),
        "offered with the channel"
    );
    let (events, _, root) = session.finish();
    let resolutions = events
        .iter()
        .filter(|e| e["type"] == "plan_resolved")
        .count();
    assert_eq!(resolutions, 1, "a proposal resolves exactly once");
    // The wake comes after the event, inside the registry lock: plan_resolved
    // precedes the propose_plan tool_result in the stream (state, not an ack).
    let seq = |kind: &str| {
        events
            .iter()
            .find(|e| e["type"] == kind)
            .map(|e| e["seq"].clone())
    };
    let (resolved_at, result_at) = (seq("plan_resolved"), seq("tool_result"));
    assert!(resolved_at.and_then(|v| v.as_u64()) < result_at.and_then(|v| v.as_u64()));
    let _ = std::fs::remove_dir_all(root);
}

/// P1d T3: a cancelled proposal is declined, and the model is told not to run it.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn a_cancelled_plan_is_declined() {
    let mut session = Session::start_with("plan-cancel", plan_sse, true);
    session.send(json!({"type": "prompt", "id": "p1", "text": "plan it"}));
    let proposal = session.wait_for("plan_proposed", |e| e["type"] == "plan_proposed");
    let cancel = json!({"plan_hash": proposal["plan_hash"], "decision": "cancel"});
    session.send(plan_decision("d1", &proposal, cancel));
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], true, "{result}");
    assert!(
        result["output"].as_str().unwrap_or("").contains("declined"),
        "{result}"
    );
    let resolved = session.wait_for("plan_resolved", |e| e["type"] == "plan_resolved");
    assert_eq!(resolved["outcome"], "declined");
    let (_, _, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
}

/// P1d B5: with no decision in time the plan is not approved, and a late decision
/// acts on nothing.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn an_undecided_plan_times_out_unapproved() {
    let timeout = [("CHELA_APPROVAL_TIMEOUT_SECS", "1")];
    let mut session = Session::start_env("plan-timeout", plan_sse, true, &timeout);
    session.send(json!({"type": "prompt", "id": "p1", "text": "plan it"}));
    let proposal = session.wait_for("plan_proposed", |e| e["type"] == "plan_proposed");
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], true, "{result}");
    assert!(
        result["output"]
            .as_str()
            .unwrap_or("")
            .starts_with("timeout"),
        "{result}"
    );
    let resolved = session.wait_for("plan_resolved", |e| e["type"] == "plan_resolved");
    assert_eq!(resolved["outcome"], "timeout");
    session.send(plan_decision("d1", &proposal, approve_s1(&proposal)));
    assert_eq!(session.ack("d1")["reason"], "unknown_request");
    let (_, _, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
}

/// P1d B6: an interrupt ends the wait; the turn ends interrupted, unapproved.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn an_interrupt_ends_the_plan_wait_unapproved() {
    let mut session = Session::start_with("plan-interrupt", plan_sse, true);
    session.send(json!({"type": "prompt", "id": "p1", "text": "plan it"}));
    let proposal = session.wait_for("plan_proposed", |e| e["type"] == "plan_proposed");
    session.send(json!({"type": "interrupt", "id": "i1"}));
    let resolved = session.wait_for("plan_resolved", |e| e["type"] == "plan_resolved");
    assert_eq!(resolved["outcome"], "interrupted");
    let end = session.wait_for("turn_end", |e| e["type"] == "turn_end");
    assert_eq!(end["stop_reason"], "interrupted", "{end}");
    session.send(plan_decision("d1", &proposal, approve_s1(&proposal)));
    assert_eq!(session.ack("d1")["reason"], "unknown_request");
    let (_, _, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
}

/// P1d B13: without the human channel the tool is not offered, and a model that
/// calls it anyway is refused.
#[test]
fn without_the_channel_there_is_no_plan_mode() {
    let mut session = Session::start_with("plan-noflag", plan_sse, false);
    session.send(json!({"type": "prompt", "id": "p1", "text": "plan it"}));
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], true, "{result}");
    let refusal = result["output"].as_str().unwrap_or("");
    assert!(
        refusal.contains("plan mode needs --approval-channel"),
        "{refusal}"
    );
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let bodies = session.bodies.lock().expect("bodies").clone();
    assert!(
        !bodies[0].contains(r#""name":"propose_plan""#),
        "not offered"
    );
    let (events, _, root) = session.finish();
    assert!(!events.iter().any(|e| e["type"] == "plan_proposed"));
    let _ = std::fs::remove_dir_all(root);
}

/// P1d B8: the proposal survives a reattach; the old epoch's decision is stale and
/// acts on nothing, the new epoch's decides it.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn a_pending_plan_survives_a_reattach() {
    let mut session = SpoolSession::start_with("plan-reattach", plan_sse);
    let first = session.hello(0, "c1");
    session
        .append(&json!({"type": "prompt", "id": "p1", "epoch": first, "n": 1, "text": "plan it"}));
    let proposal = session.wait_for("plan_proposed", |e| e["type"] == "plan_proposed");
    let second = session.hello(first, "c2");
    let mut stale = plan_decision("old", &proposal, approve_s1(&proposal));
    stale["epoch"] = json!(first);
    stale["n"] = json!(2);
    session.append(&stale);
    let ack = session.wait_for("ack old", |e| {
        e["type"] == "input_ack" && e["input_id"] == "old"
    });
    assert_eq!(ack["reason"], "stale_attach", "{ack}");
    let mut fresh = plan_decision("d1", &proposal, approve_s1(&proposal));
    fresh["epoch"] = json!(second);
    fresh["n"] = json!(1);
    session.append(&fresh);
    let resolved = session.wait_for("plan_resolved", |e| e["type"] == "plan_resolved");
    assert_eq!(resolved["outcome"], "approved", "{resolved}");
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], false, "{result}");
    let (_, _, root) = session.finish(second, 2);
    let _ = std::fs::remove_dir_all(root);
}

/// B20 (e2e): an approved plan still Active when the session ends gets
/// `plan_progress{no_human}` before `process_end`, and nothing after it.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn an_active_plan_ends_no_human_before_process_end() {
    let mut session = Session::start_with("plan-active", plan_sse, true);
    session.send(json!({"type": "prompt", "id": "p1", "text": "plan it"}));
    let proposal = session.wait_for("plan_proposed", |e| e["type"] == "plan_proposed");
    session.send(plan_decision("d1", &proposal, approve_s1(&proposal)));
    session.wait_for("tool_result", |e| e["type"] == "tool_result");
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let (events, _, root) = session.finish();
    let ends: Vec<&Value> = events
        .iter()
        .filter(|e| e["type"] == "plan_progress")
        .collect();
    assert_eq!(
        ends.len(),
        1,
        "only the teardown no_human ends the plan: {events:?}"
    );
    assert_eq!(ends[0]["status"], "no_human");
    // B20: the plan ends before process_end, nothing after (the supervisor's and the
    // reader's close both precede it, so M-P17 is not distinguishable here).
    let position = |kind: &str| events.iter().position(|e| e["type"] == kind).expect(kind);
    assert!(
        position("plan_progress") < position("process_end"),
        "{events:?}"
    );
    assert_eq!(
        events.last().map(|e| e["type"].clone()),
        Some(json!("process_end"))
    );
    let _ = std::fs::remove_dir_all(root);
}

/// P1d B14: a session dir nobody attached to refuses the proposal before it is
/// registered: a tool error, no plan id and no plan event.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn a_plan_without_an_attached_human_is_refused_before_registration() {
    let mut session = SpoolSession::start_with("plan-noattach", plan_sse);
    session.append(&json!({"type": "prompt", "id": "p1", "epoch": 0, "n": 1, "text": "plan it"}));
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], true, "{result}");
    assert!(
        result["output"]
            .as_str()
            .unwrap_or("")
            .contains("no human is attached"),
        "{result}"
    );
    let (events, _, root) = session.finish(0, 2);
    assert!(!events.iter().any(|e| {
        let kind = e["type"].as_str().unwrap_or("");
        kind.starts_with("plan_")
    }));
    let _ = std::fs::remove_dir_all(root);
}

/// P1d B19: an `end` frame mid-proposal resolves it `no_human`, never `timeout`
/// or `interrupted`, and the model is not told it was approved.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn an_end_frame_mid_proposal_resolves_it_no_human() {
    let mut session = Session::start_with("plan-end", plan_sse, true);
    session.send(json!({"type": "prompt", "id": "p1", "text": "plan it"}));
    session.wait_for("plan_proposed", |e| e["type"] == "plan_proposed");
    session.send(json!({"type": "end", "id": "e1"}));
    let resolved = session.wait_for("plan_resolved", |e| e["type"] == "plan_resolved");
    assert_eq!(resolved["outcome"], "no_human", "{resolved}");
    let (events, _, root) = session.finish();
    let resolutions = events
        .iter()
        .filter(|e| e["type"] == "plan_resolved")
        .count();
    assert_eq!(resolutions, 1, "{events:?}");
    let _ = std::fs::remove_dir_all(root);
}

/// AC-649-AG (P1d-2): the model reports steps; the human retries a failed step,
/// cancels another and then the plan; each decision is a `plan_progress` event,
/// an invalid one is `invalid_transition`, and the next prompt carries the notes
/// (rule 2: after the plan cancel only the plan note).
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn step_and_plan_decisions_reach_the_model_as_notes() {
    let step =
        |status: &str| tool_call_sse("plan_step", &json!({"step_id": "s1", "status": status}));
    let script =
        move |root: &Path| [plan_sse(root), step("started"), step("failed")].join("\u{1e}");
    let mut session = Session::start_with("plan-steps", script, true);
    session.send(json!({"type": "prompt", "id": "p1", "text": "plan it"}));
    let proposal = session.wait_for("plan_proposed", |e| e["type"] == "plan_proposed");
    let both = json!({"plan_hash": proposal["plan_hash"], "decisions": {"s1": "approve", "s2": "approve"}});
    session.send(plan_decision("d1", &proposal, both));
    let progress = |status: &'static str| {
        move |e: &Value| e["type"] == "plan_progress" && e["status"] == status
    };
    session.wait_for("s1 failed", progress("failed"));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let decide = |step: Option<&str>, kind: &str| match step {
        Some(step) => json!({"step_id": step, "decision": kind}),
        None => json!({"decision": kind}),
    };
    session.send(plan_decision("d2", &proposal, decide(Some("s2"), "retry")));
    assert_eq!(session.ack("d2")["reason"], "invalid_transition");
    session.send(plan_decision("d3", &proposal, decide(Some("s1"), "retry")));
    session.wait_for("s1 retry", progress("retry_requested"));
    session.send(plan_decision("d4", &proposal, decide(Some("s2"), "cancel")));
    let cancelled = session.wait_for("s2 cancelled", progress("cancelled"));
    assert_eq!(cancelled["step_id"], "s2");
    session.send(json!({"type": "prompt", "id": "p2", "text": "go on"}));
    session.wait_for("turn_end 2", |e| e["type"] == "turn_end");
    let id = proposal["plan_id"].as_str().expect("id");
    let last = |bodies: &Arc<Mutex<Vec<String>>>| {
        bodies
            .lock()
            .expect("bodies")
            .last()
            .cloned()
            .unwrap_or_default()
    };
    let body = last(&session.bodies);
    assert!(
        body.contains(&format!("[plan] {id} step s1: the user asked to retry it.")),
        "{body}"
    );
    assert!(
        body.contains(&format!(
            "[plan] {id} step s2: the user cancelled this step."
        )),
        "{body}"
    );
    session.send(plan_decision("d5", &proposal, decide(Some("s1"), "cancel")));
    session.send(plan_decision("d6", &proposal, decide(None, "cancel")));
    session.wait_for("plan cancelled", |e| {
        e["type"] == "plan_progress" && e["status"] == "cancelled" && e.get("step_id").is_none()
    });
    session.send(json!({"type": "prompt", "id": "p3", "text": "and now"}));
    session.wait_for("turn_end 3", |e| e["type"] == "turn_end");
    let body = last(&session.bodies);
    assert!(
        body.contains(&format!(
            "[plan] {id}: the user cancelled the plan; stop executing its steps."
        )),
        "{body}"
    );
    assert!(
        !body.contains(&format!(
            "[plan] {id} step s1: the user cancelled this step."
        )),
        "rule 2: {body}"
    );
    let (events, _, root) = session.finish();
    let resolutions = events
        .iter()
        .filter(|e| e["type"] == "plan_resolved")
        .count();
    assert_eq!(resolutions, 1);
    let _ = std::fs::remove_dir_all(root);
}

/// Rule 4 (B20-style): a note no turn will read is discarded at teardown and
/// counted in kernel.log (stderr), never silently lost.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn a_note_left_at_teardown_is_discarded_and_logged() {
    let step =
        |status: &str| tool_call_sse("plan_step", &json!({"step_id": "s1", "status": status}));
    let script = move |root: &Path| [plan_sse(root), step("started")].join("\u{1e}");
    let mut session = Session::start_with("plan-discard", script, true);
    session.send(json!({"type": "prompt", "id": "p1", "text": "plan it"}));
    let proposal = session.wait_for("plan_proposed", |e| e["type"] == "plan_proposed");
    session.send(plan_decision("d1", &proposal, approve_s1(&proposal)));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    session.send(plan_decision(
        "d2",
        &proposal,
        json!({"step_id": "s1", "decision": "cancel"}),
    ));
    session.wait_for("s1 cancelled", |e| {
        e["type"] == "plan_progress" && e["status"] == "cancelled"
    });
    let (_, stderr, root) = session.finish();
    assert!(
        stderr.contains("chela: 1 plan note(s) discarded at teardown"),
        "{stderr}"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// The mock's script for B7/B10: propose, report s1 started, then a bash call that
/// waits for approval (`tool_tiers.bash = require_approval`).
fn plan_then_approval_sse(root: &Path) -> String {
    let started = tool_call_sse("plan_step", &json!({"step_id": "s1", "status": "started"}));
    let work = bash_call_sse(&format!("echo ran >> {}/ran.log", root.display()));
    [plan_sse(root), started, work].join("\u{1e}")
}

/// `(step_id, status)` of every `plan_progress` event, in order.
fn plan_progress(events: &[Value]) -> Vec<(Value, Value)> {
    let progress = events.iter().filter(|e| e["type"] == "plan_progress");
    progress
        .map(|e| (e["step_id"].clone(), e["status"].clone()))
        .collect()
}

/// P1d-2 B7: an interrupt mid-step ends the turn but leaves the plan unchanged: s1
/// stays `started` (a retry is still `invalid_transition`, a cancel still applies)
/// and the interrupt itself emits no plan event.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn an_interrupt_mid_step_leaves_the_plan_unchanged() {
    let mut session = Session::start_with("plan-b7", plan_then_approval_sse, true);
    session.send(json!({"type": "prompt", "id": "p1", "text": "plan it"}));
    let proposal = session.wait_for("plan_proposed", |e| e["type"] == "plan_proposed");
    session.send(plan_decision("d1", &proposal, approve_s1(&proposal)));
    session.wait_for("approval_request", |e| e["type"] == "approval_request");
    session.send(json!({"type": "interrupt", "id": "i1"}));
    let end = session.wait_for("turn_end", |e| e["type"] == "turn_end");
    assert_eq!(end["stop_reason"], "interrupted", "{end}");
    let step = |kind: &str| json!({"step_id": "s1", "decision": kind});
    session.send(plan_decision("d2", &proposal, step("retry")));
    assert_eq!(
        session.ack("d2")["reason"],
        "invalid_transition",
        "s1 is still started"
    );
    session.send(plan_decision("d3", &proposal, step("cancel")));
    assert_eq!(session.ack("d3")["status"], "accepted");
    let (events, _, root) = session.finish();
    assert_eq!(
        plan_progress(&events),
        vec![
            (json!("s1"), json!("started")),
            (json!("s1"), json!("cancelled")),
            (Value::Null, json!("no_human")),
        ]
    );
    assert!(
        !root.join("ran.log").exists(),
        "the interrupted call never ran"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// P1d-2 B10: an approval interleaved with plan decisions. The two registries are
/// independent: while the approval waits, plan decisions are acked by the plan
/// table, an answer naming the plan is `unknown_request`, and the real answer
/// still runs the call once.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn an_approval_interleaved_with_plan_decisions_is_acked_on_its_own_merits() {
    let mut session = Session::start_with("plan-b10", plan_then_approval_sse, true);
    session.send(json!({"type": "prompt", "id": "p1", "text": "plan it"}));
    let proposal = session.wait_for("plan_proposed", |e| e["type"] == "plan_proposed");
    session.send(plan_decision("d1", &proposal, approve_s1(&proposal)));
    let request = session.wait_for("approval_request", |e| e["type"] == "approval_request");
    let step = |kind: &str| json!({"step_id": "s1", "decision": kind});
    session.send(plan_decision("d2", &proposal, step("retry")));
    assert_eq!(session.ack("d2")["reason"], "invalid_transition");
    let mut crossed = answer(&request, "a0", "allow");
    crossed["request_id"] = proposal["plan_id"].clone();
    session.send(crossed);
    assert_eq!(session.ack("a0")["reason"], "unknown_request");
    session.send(plan_decision("d3", &proposal, step("cancel")));
    assert_eq!(session.ack("d3")["status"], "accepted");
    session.send(answer(&request, "a1", "allow"));
    assert_eq!(session.ack("a1")["status"], "accepted");
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let (events, _, root) = session.finish();
    let results: Vec<&Value> = events
        .iter()
        .filter(|e| e["type"] == "tool_result")
        .collect();
    assert_eq!(
        results.last().map(|e| &e["is_error"]),
        Some(&json!(false)),
        "{results:?}"
    );
    assert_eq!(
        plan_progress(&events),
        vec![
            (json!("s1"), json!("started")),
            (json!("s1"), json!("cancelled")),
            (Value::Null, json!("no_human")),
        ]
    );
    let ran = std::fs::read_to_string(root.join("ran.log")).unwrap_or_default();
    assert_eq!(ran.matches("ran").count(), 1, "ran exactly once");
    let _ = std::fs::remove_dir_all(root);
}

/// P1d-2 B9 (AC-649-U): reattach mid-execution. A new client that replays the
/// event spool rebuilds the plan state (s1 failed, s2 approved); an old-epoch step
/// decision is `stale_attach`; T7 and T8 under the new epoch are accepted.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn a_reattach_mid_execution_rebuilds_the_plan_and_takes_new_epoch_decisions() {
    let step =
        |status: &str| tool_call_sse("plan_step", &json!({"step_id": "s1", "status": status}));
    let script =
        move |root: &Path| [plan_sse(root), step("started"), step("failed")].join("\u{1e}");
    let mut session = SpoolSession::start_with("plan-b9", script);
    let first = session.hello(0, "c1");
    session
        .append(&json!({"type": "prompt", "id": "p1", "epoch": first, "n": 1, "text": "plan it"}));
    let proposal = session.wait_for("plan_proposed", |e| e["type"] == "plan_proposed");
    let both = json!({"plan_hash": proposal["plan_hash"], "decisions": {"s1": "approve", "s2": "approve"}});
    let frame = |id: &str, epoch: u64, n: u64, body: Value| {
        let mut frame = plan_decision(id, &proposal, body);
        frame["epoch"] = json!(epoch);
        frame["n"] = json!(n);
        frame
    };
    session.append(&frame("d1", first, 2, both));
    session.wait_for("s1 failed", |e| {
        e["type"] == "plan_progress" && e["status"] == "failed"
    });
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let second = session.hello(first, "c2");
    // The new client folds the whole spool, as T5 would.
    let mut state = std::collections::BTreeMap::new();
    for event in session.events() {
        if event["type"] == "plan_resolved" {
            for id in event["approved"].as_array().into_iter().flatten() {
                state.insert(
                    id.as_str().unwrap_or_default().to_string(),
                    "approved".to_string(),
                );
            }
        } else if event["type"] == "plan_progress" && event["step_id"].is_string() {
            let id = event["step_id"].as_str().unwrap_or_default().to_string();
            state.insert(id, event["status"].as_str().unwrap_or_default().to_string());
        }
    }
    let expected = [("s1", "failed"), ("s2", "approved")];
    let expected = expected.map(|(id, status)| (id.to_string(), status.to_string()));
    assert_eq!(state, expected.into_iter().collect());
    let decide = |step: &str, kind: &str| json!({"step_id": step, "decision": kind});
    session.append(&frame("old", first, 3, decide("s1", "retry")));
    let ack = session.wait_for("ack old", |e| {
        e["type"] == "input_ack" && e["input_id"] == "old"
    });
    assert_eq!(ack["reason"], "stale_attach", "{ack}");
    session.append(&frame("d2", second, 1, decide("s1", "retry")));
    session.wait_for("s1 retry", |e| {
        e["type"] == "plan_progress" && e["status"] == "retry_requested" && e["step_id"] == "s1"
    });
    session.append(&frame("d3", second, 2, decide("s2", "cancel")));
    session.wait_for("s2 cancelled", |e| {
        e["type"] == "plan_progress" && e["status"] == "cancelled" && e["step_id"] == "s2"
    });
    let (_, _, root) = session.finish(second, 3);
    let _ = std::fs::remove_dir_all(root);
}

// ---- chela#1192: K3 default approval tier + K2 duplicate-prompt wire sequence ----

/// The kernel's `--cwd` for a session started with tag `tag`: the `ws` dir inside its
/// scratch root, i.e. a workspace that does NOT contain the scratch HOME (so the
/// `--sandbox` preset really confines, instead of downgrading on a secret inside it).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn ws_of(tag: &str) -> String {
    std::env::temp_dir()
        .join(format!("chela-651-e2e-{tag}-{}/ws", std::process::id()))
        .to_str()
        .expect("utf-8 temp dir")
        .to_string()
}

/// K3 (AC1/B4): `--approval-channel`, no `tool_tiers`, confinement on (credentials present
/// via the env key) → bash asks; an `allow` runs it exactly once.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn confined_bash_without_tool_tiers_asks_and_allow_runs_it() {
    let ws = ws_of("k3ask");
    let mut session = Session::start_full(
        "k3ask",
        |_| bash_call_sse("echo ran >> ran.log"),
        true,
        &[],
        &["--sandbox", "workspace-write", "--cwd", &ws],
        "{}",
    );
    session.send(json!({"type": "prompt", "id": "p1", "text": "run it"}));
    let request = session.wait_for("approval_request", |e| e["type"] == "approval_request");
    assert_eq!(request["tool"], "bash");
    assert_eq!(request["tier"], "require_approval");
    assert!(
        !std::path::Path::new(&ws).join("ran.log").exists(),
        "the call ran before it was approved"
    );
    session.send(answer(&request, "a1", "allow"));
    assert_eq!(session.ack("a1")["status"], "accepted");
    let result = session.wait_for("tool_result", |e| e["type"] == "tool_result");
    assert_eq!(result["is_error"], false, "{result}");
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let (events, _, root) = session.finish();
    assert_eq!(
        events
            .iter()
            .filter(|e| e["type"] == "approval_request")
            .count(),
        1,
        "{events:#?}"
    );
    assert_eq!(
        std::fs::read_to_string(std::path::Path::new(&ws).join("ran.log")).expect("ran.log"),
        "ran\n"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// K3 (AC2/B2): credentials present and no confinement → bash stays terminally denied
/// (chela#24): a `policy_block`, NO `approval_request`, and exactly one non-fatal
/// `bash_unavailable` startup notice naming `--sandbox`.
#[cfg(target_os = "linux")]
#[test]
fn unconfined_bash_with_credentials_is_denied_and_the_run_says_why_once() {
    let mut session = Session::start_full(
        "k3deny",
        |_| bash_call_sse("echo ran >> ran.log"),
        true,
        &[],
        &[],
        "{}",
    );
    session.send(json!({"type": "prompt", "id": "p1", "text": "run it"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let (events, _, root) = session.finish();
    assert!(
        !events.iter().any(|e| e["type"] == "approval_request"),
        "a terminal deny must never become a request: {events:#?}"
    );
    let block = events
        .iter()
        .find(|e| e["type"] == "policy_block")
        .expect("policy_block");
    assert_eq!(block["policy_id"], "headless.bash-capability");
    let notices: Vec<&Value> = events
        .iter()
        .filter(|e| e["type"] == "error" && e["code"] == "bash_unavailable")
        .collect();
    assert_eq!(notices.len(), 1, "{events:#?}");
    assert_eq!(notices[0]["fatal"], false);
    assert!(notices[0]["message"]
        .as_str()
        .unwrap()
        .contains("--sandbox"));
    assert!(!root.join("ran.log").exists());
    let _ = std::fs::remove_dir_all(root);
}

const OFF: &str = "commands (bash) are off in this session: credentials are available (on disk \
                   or in the environment) and no sandbox is active.";
const TOKEN: [(&str, &str); 1] = [("CHELA_POLICY_OVERRIDE", "headless.bash-capability")];
/// chela#462: a framed session, credential present, no sandbox, one bash call. The notice is given
/// once, after `process_start`, before the first turn, as `text`. Only `k3ovr` runs the call.
fn startup_notice(tag: &str, channel: bool, env: &[(&str, &str)], args: &[&str], text: &str) {
    let first = |_: &Path| bash_call_sse("true");
    let mut session = Session::start_full(tag, first, channel, env, args, "{}");
    session.send(json!({"type": "prompt", "id": "p1", "text": "hi"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let (events, _, root) = session.finish();
    let at = |wanted: &dyn Fn(&Value) -> bool| -> Vec<usize> {
        let hits = events.iter().enumerate().filter(|(_, e)| wanted(e));
        hits.map(|(i, _)| i).collect()
    };
    let notices = at(&|e| e["type"] == "error" && e["code"] == "bash_unavailable");
    assert_eq!(notices.len(), 1, "{events:#?}");
    assert_eq!(events[notices[0]]["fatal"], false);
    assert_eq!(events[notices[0]]["message"], text, "{events:#?}");
    assert_eq!(events[0]["type"], "process_start", "{events:#?}");
    let first_turn = at(&|e| e["type"] == "turn_start");
    assert!(notices[0] < first_turn[0], "{events:#?}");
    let id = "headless.bash-capability";
    let has = |kind: &str, key: &str| events.iter().any(|e| e["type"] == kind && e[key] == id);
    let runs = tag == "k3ovr";
    assert_eq!(
        has("policy_override", "original_policy_id"),
        runs,
        "{events:#?}"
    );
    assert_eq!(has("policy_block", "policy_id"), !runs, "{events:#?}");
    let _ = std::fs::remove_dir_all(root);
}

/// chela#462 (P1, P6; was K3 AC3 "no notice without the channel"): a startup statement. With an
/// override it says where calls run: `k3ovr` runs its call; a parent's approval path blocks it
/// and the notice says commands are off.
#[test]
fn bash_unavailable_notice_without_the_channel_is_a_startup_statement() {
    let on = "Start with --sandbox workspace-write to turn them on";
    startup_notice("k3nochan", false, &[], &[], &format!("{OFF} {on}."));
    let text = "a policy override is set for the rule that turns commands (bash) off when \
                credentials are available and no sandbox is active: commands can run unconfined, \
                but other rules can still refuse a call, such as calls that need approval, calls \
                made while the session is unattended, and calls after the expiry date of an \
                override file entry. Start with --sandbox workspace-write to run \
                them confined.";
    startup_notice("k3ovr", false, &TOKEN, &[], text);
    let parent = ["--approval-parent-tools", "bash"];
    // chela#512: on a parent's approval path no override applies, so the notice says commands are off.
    startup_notice(
        "k3ovrparent",
        false,
        &TOKEN,
        &parent,
        &format!("{OFF} {on}."),
    );
}

/// chela#462: under `--approval-channel` no override applies: text unchanged, call blocked.
#[cfg(target_os = "linux")]
#[test]
fn approval_channel_notice_is_unchanged_by_an_override() {
    let text = "credentials are available (on disk or in the environment) and confinement is \
                off: bash is denied for this run (chela#24) and cannot be approved. Start with \
                --sandbox <preset> to make bash approvable.";
    startup_notice("k3ovrchan", true, &TOKEN, &[], text);
}

/// The `process_start` and the `policy_block` reason of the one bash call of a framed session;
/// `prepare` runs on the sandbox root before chela starts. The prompt is sent once the clock has
/// passed `after` (seconds since the epoch; `prepare` may set it, so that an expiry is measured
/// from the moment just before the start, not from when the test began).
fn bash_denial(
    tag: &str,
    args: &[&str],
    prepare: impl Fn(&Path),
    after: &std::cell::Cell<u64>,
) -> (Value, String) {
    let first = |root: &Path| {
        prepare(root);
        bash_call_sse("true")
    };
    let mut session = Session::start_full(tag, first, false, &[], args, "{}");
    while std::time::UNIX_EPOCH.elapsed().expect("clock").as_secs() <= after.get() {
        std::thread::sleep(Duration::from_millis(200));
    }
    session.send(json!({"type": "prompt", "id": "p1", "text": "hi"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let (events, _, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
    let start = events
        .iter()
        .find(|e| e["type"] == "process_start")
        .cloned();
    let block = events.iter().find(|e| e["type"] == "policy_block");
    let block = block.unwrap_or_else(|| panic!("no policy_block: {events:#?}"));
    assert_eq!(block["policy_id"], "headless.bash-capability", "{block}");
    let reason = block["reason"].as_str().expect("reason").to_string();
    (start.expect("process_start"), reason)
}

/// A committed override file in the chela home whose one entry names the bash rule and
/// expires at `expires` (seconds since the epoch).
fn commit_bash_override(root: &Path, expires: u64) {
    let home = root.join("chela-home");
    let entry = json!({"overrides": [{"policy_id": "headless.bash-capability",
        "reason": "test", "expires": expires}]});
    std::fs::write(home.join("policy-overrides.json"), entry.to_string()).expect("overrides");
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(&home)
            .output()
            .expect("git");
        assert!(out.status.success(), "git {args:?}: {out:?}");
    };
    git(&["init", "-q"]);
    git(&["add", "policy-overrides.json", "config.json"]);
    git(&["commit", "-qm", "overrides"]);
}

/// The later bash denial, through the runtime the binary builds, names the remedy of the startup
/// notice of its session: no sandbox; `--sandbox` requested but not active (the chela home is
/// inside the work folder, a protected path, so confinement is active on no host); an override
/// file entry that named the rule at startup and has expired by the call.
#[test]
fn bash_denial_names_the_remedy_of_its_sessions_notice() {
    let (_, reason) = bash_denial("k3remedy", &[], |_| {}, &std::cell::Cell::new(0));
    let on = "Start with --sandbox workspace-write to turn commands on. Or pass --policy allow-all";
    assert!(reason.contains(on), "{reason}");
    assert!(!reason.contains("startup warning"), "{reason}");

    let sandbox = ["--sandbox", "workspace-write"];
    let (_, reason) = bash_denial("k3remedyask", &sandbox, |_| {}, &std::cell::Cell::new(0));
    let inactive = "--sandbox was requested but confinement is not active";
    assert!(reason.contains(inactive), "{reason}");
    assert!(reason.contains(". Or pass --policy allow-all"), "{reason}");
    assert!(!reason.contains("turn commands on"), "{reason}");

    // The expiry is set just before chela starts, with a window long enough for a loaded host
    // to start and see the entry before it expires.
    let expires = std::cell::Cell::new(0);
    let commit = |root: &Path| {
        let at = std::time::UNIX_EPOCH.elapsed().expect("clock").as_secs() + 20;
        expires.set(at);
        commit_bash_override(root, at);
    };
    let (start, reason) = bash_denial("k3remedyovr", &[], commit, &expires);
    assert_eq!(start["bash_override"], true, "{start}");
    let confined =
        "Start with --sandbox workspace-write to run commands confined. Or pass --policy allow-all";
    assert!(reason.contains(confined), "{reason}");
}

#[test]
fn fresh_prompt_ids_run_the_same_text_but_a_reused_id_is_rejected() {
    let mut session = Session::start_full("freshprompt", |_| text_sse(), false, &[], &[], "{}");
    for id in ["p1", "p2"] {
        session.send(json!({"type": "prompt", "id": id, "text": "continue"}));
        let end = session.wait_for("turn_end", |e| e["type"] == "turn_end");
        assert_eq!(end["stop_reason"], "assistant_stopped");
    }
    session.send(json!({"type": "prompt", "id": "p2", "text": "continue"}));
    let ack = session.wait_for("duplicate ID rejection", |e| {
        e["type"] == "input_ack" && e["input_id"] == "p2" && e["status"] == "rejected"
    });
    assert_eq!(ack["reason"], "duplicate");
    // The host sends mail with a fresh ID too, but this body was already recorded.
    session.send(json!({"type": "prompt", "id": "p3", "text": "[Reply from agent] continue"}));
    let end = session.wait_for("mail replay turn_end", |e| e["type"] == "turn_end");
    assert_eq!(end["stop_reason"], "duplicate_skipped");
    let calls = session.bodies.lock().expect("bodies").len();
    let (_, _, root) = session.finish();
    assert_eq!(calls, 2);
    let _ = std::fs::remove_dir_all(root);
}

/// K2 (B16): a routed prompt re-sent inside the dedup window makes no provider call and is
/// answered on the wire with `input_ack` (accepted) → `turn_end{duplicate_skipped}`,
/// with no `turn_start` and no message in between. Pinned because UI clients key on
/// it: the spike's apparent silence was a client waiting for a `turn_start`.
#[test]
fn a_resent_prompt_ends_with_turn_end_duplicate_skipped_and_no_provider_call() {
    let mut session = Session::start_full("k2dup", |_| text_sse(), false, &[], &[], "{}");
    session.send(json!({"type": "prompt", "id": "p1", "text": "[Reply from agent] hello"}));
    session.wait_for("first turn_end", |e| e["type"] == "turn_end");
    let after_first = session.seen.len();
    session.send(json!({"type": "prompt", "id": "p2", "text": "[Reply from agent] hello"}));
    session.wait_for("second turn_end", |e| {
        e["type"] == "turn_end" && e["stop_reason"] == "duplicate_skipped"
    });
    let calls = session.bodies.lock().expect("bodies").len();
    let (events, _, root) = session.finish();
    assert_eq!(calls, 1, "the duplicate must not reach the provider");
    // Everything between the second prompt's ack and its turn_end is nothing.
    let second: Vec<&str> = events
        .iter()
        .skip_while(|e| !(e["type"] == "input_ack" && e["input_id"] == "p2"))
        .map(|e| e["type"].as_str().unwrap_or("?"))
        .take(2)
        .collect();
    assert_eq!(second, ["input_ack", "turn_end"], "{events:#?}");
    assert!(
        !events[after_first..]
            .iter()
            .any(|e| e["type"] == "turn_start" || e["type"] == "message"),
        "{events:#?}"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// chela#1202 B13b: a child's `--approval-parent-tools bash` makes its bash a refusal, with
/// no human to ask: no `approval_request`, the command never runs, and the model is told
/// no human is attached. The control run (same call, no flag) must run it, so the denial is
/// the flag's doing and not a bash that never starts.
#[cfg(target_os = "linux")]
#[test]
fn t1202_child_flag_denies_bash_e2e() {
    let run = |tag: &str, flag: bool| {
        let ws = ws_of(tag);
        let mut args = vec!["--sandbox", "workspace-write", "--cwd", ws.as_str()];
        if flag {
            args.extend(["--approval-parent-tools", "bash"]);
        }
        let mut session = Session::start_full(
            tag,
            |_| bash_call_sse("echo ran >> ran.log"),
            false,
            &[],
            &args,
            "{}",
        );
        session.send(json!({"type": "prompt", "id": "p1", "text": "run it"}));
        session.wait_for("turn_end", |e| e["type"] == "turn_end");
        let bodies = session.bodies.lock().expect("bodies").clone();
        let (events, _, root) = session.finish();
        let ran = std::path::Path::new(&ws).join("ran.log").exists();
        let _ = std::fs::remove_dir_all(root);
        (events, bodies, ran)
    };
    let (events, bodies, ran) = run("k1202b", true);
    assert!(
        events.iter().all(|e| e["type"] != "approval_request"),
        "a child has no human to ask: {events:#?}"
    );
    assert!(!ran, "the forced-approval bash ran in the child");
    assert!(
        bodies.iter().any(|b| b.contains("no human is attached")),
        "the child's model was not told why: {bodies:#?}"
    );
    let (_, _, control_ran) = run("k1202c", false);
    assert!(
        control_ran,
        "control: without the flag the same bash call must run"
    );
}

/// chela#1202 B13: an ATTENDED parent spawns a child whose definition allows bash. The child
/// cannot run it (the parent would have asked a human), the parent is never asked on the
/// child's behalf, and the model in the child is told no human is attached.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn t1202_attended_parent_child_cannot_run_bash_e2e() {
    let ws = ws_of("k1202a");
    let spawn = tool_call_sse(
        "agent",
        &json!({"subagent_type": "rev", "description": "run", "prompt": "run it"}),
    );
    let first = format!(
        "\u{1f}{spawn}\u{1f}{}",
        bash_call_sse("echo ran >> ran.log")
    );
    let mut session = Session::start_full(
        "k1202a",
        move |root| {
            // The session setup wipes the root first, so write the definition from here
            // (under both the process cwd and `--cwd`).
            for base in [root.to_path_buf(), root.join("ws")] {
                let agents = base.join(".claude/agents");
                std::fs::create_dir_all(&agents).expect("agents dir");
                std::fs::write(
                    agents.join("rev.md"),
                    "---\nname: rev\ndescription: runs shell\ntools: Bash\nmodel: sonnet\n---\nYou run commands.",
                )
                .expect("definition");
            }
            first.clone()
        },
        true,
        &[],
        &[
            "--policy",
            "allow-all",
            "--sandbox",
            "workspace-write",
            "--cwd",
            &ws,
        ],
        "{}",
    );
    session.send(json!({"type": "prompt", "id": "p1", "text": "delegate"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let bodies = session.bodies.lock().expect("bodies").clone();
    let (events, _, root) = session.finish();
    assert!(
        events.iter().all(|e| e["type"] != "approval_request"),
        "the child must not surface an approval to the parent's human: {events:#?}"
    );
    assert!(
        !std::path::Path::new(&ws).join("ran.log").exists(),
        "the child ran bash that its attended parent would have asked about"
    );
    assert!(
        bodies.iter().any(|b| b.contains("no human is attached")),
        "the child's model was not told why: {bodies:#?}"
    );
    let _ = std::fs::remove_dir_all(root);
}

// ---- chela#51: the `set_model` frame ------------------------------------------------

/// A session on the default model (`claude-opus-5`) whose mock answers every request
/// with plain text, started with the human channel.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn model_session(tag: &str, env: &[(&str, &str)]) -> Session {
    Session::start_env(tag, |_| text_sse(), true, env)
}

fn set_model(session: &mut Session, id: &str, model: &str) {
    session.send(json!({"type": "set_model", "id": id, "model": model}));
}

fn switch_result(session: &mut Session, id: &str) -> Value {
    let id = id.to_string();
    session.wait_for(&format!("model_switch_result {id}"), move |e| {
        e["type"] == "model_switch_result" && e["id"] == id.as_str()
    })
}

/// The `model` each provider request named, in arrival order.
fn request_models(session: &Session) -> Vec<String> {
    session
        .bodies
        .lock()
        .expect("bodies")
        .iter()
        .map(|body| {
            serde_json::from_str::<Value>(body).expect("request json")["model"]
                .as_str()
                .expect("model")
                .to_string()
        })
        .collect()
}

/// Without `--approval-channel` a `set_model` is refused `not_permitted`, nothing is
/// switched, and the next prompt still runs on the startup model.
#[test]
fn set_model_without_the_channel_is_not_permitted() {
    let mut session = Session::start_with("sm-nochannel", |_| text_sse(), false);
    set_model(&mut session, "m1", "claude-sonnet-5");
    let ack = session.ack("m1");
    assert_eq!(ack["status"], "rejected");
    assert_eq!(ack["reason"], "not_permitted");
    session.send(json!({"type": "prompt", "id": "p1", "text": "still here"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    assert_eq!(request_models(&session), ["claude-opus-5"]);
    let (events, _, root) = session.finish();
    assert!(!events
        .iter()
        .any(|e| e["type"] == "model_switch" || e["type"] == "model_switch_result"));
    let _ = std::fs::remove_dir_all(root);
}

/// A same-provider switch applies to the NEXT prompt: request 1 names A, request 2
/// names B and still carries turn 1's text (history kept); the audit `model_switch`
/// precedes the result, and the result follows turn 1's `turn_end`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn set_model_same_provider_applies_to_next_prompt() {
    let mut session = model_session("sm-same", &[]);
    session.send(json!({"type": "prompt", "id": "p1", "text": "first-question-text"}));
    session.wait_for("turn_end 1", |e| e["type"] == "turn_end");
    set_model(&mut session, "s3", "claude-sonnet-5");
    assert_eq!(session.ack("s3")["status"], "accepted");
    let result = switch_result(&mut session, "s3");
    assert_eq!(result["code"], "switched", "{result}");
    assert_eq!(result["from"], "claude-opus-5");
    assert_eq!(result["to"], "claude-sonnet-5");
    assert_eq!(result["provider"], "anthropic");
    assert_eq!(result["provider_changed"], false);
    assert_eq!(result["in_chain"], false);
    session.send(json!({"type": "prompt", "id": "p2", "text": "second-question-text"}));
    session.wait_for("turn_end 2", |e| e["type"] == "turn_end");
    assert_eq!(
        request_models(&session),
        ["claude-opus-5", "claude-sonnet-5"]
    );
    let bodies = session.bodies.lock().expect("bodies").clone();
    assert!(bodies[1].contains("first-question-text"), "history kept");
    assert!(bodies[1].contains("second-question-text"));
    let (events, _, root) = session.finish();
    let audit = seq_of(&events, "model_switch", None);
    let result_seq = events
        .iter()
        .find(|e| e["type"] == "model_switch_result")
        .and_then(|e| e["seq"].as_u64())
        .expect("result seq");
    let first_turn_end = seq_of(&events, "turn_end", None);
    assert!(first_turn_end < audit && audit < result_seq, "{events:#?}");
    let _ = std::fs::remove_dir_all(root);
}

/// A `set_model` sent while a turn waits for approval is acked at once but applied
/// only after that turn ends; the turn's own requests used the old model, and the
/// prompt queued behind it runs on the new one (FIFO with prompts).
// Linux-only (chela#1008): uses --approval-channel.
#[cfg(target_os = "linux")]
#[test]
fn set_model_queued_during_a_running_turn_applies_after_turn_end() {
    let mut session = Session::start("sm-queued", "echo queued-ran >> {root}/ran.log", true);
    session.send(json!({"type": "prompt", "id": "p1", "text": "run it"}));
    let request = session.wait_for("approval_request", |e| e["type"] == "approval_request");
    set_model(&mut session, "s1", "claude-sonnet-5");
    session.send(json!({"type": "prompt", "id": "p2", "text": "after the switch"}));
    assert_eq!(session.ack("s1")["status"], "accepted");
    assert_eq!(session.ack("p2")["status"], "accepted");
    assert!(
        !session
            .seen
            .iter()
            .any(|e| e["type"] == "model_switch_result"),
        "the switch must wait for the running turn"
    );
    session.send(answer(&request, "a1", "allow"));
    session.wait_for("turn_end 1", |e| e["type"] == "turn_end");
    let result = switch_result(&mut session, "s1");
    assert_eq!(result["code"], "switched", "{result}");
    session.wait_for("turn_end 2", |e| e["type"] == "turn_end");
    assert_eq!(
        request_models(&session),
        ["claude-opus-5", "claude-opus-5", "claude-sonnet-5"]
    );
    let (events, _, root) = session.finish();
    let first_turn_end = seq_of(&events, "turn_end", None);
    let result_seq = events
        .iter()
        .find(|e| e["type"] == "model_switch_result")
        .and_then(|e| e["seq"].as_u64())
        .expect("result seq");
    assert!(first_turn_end < result_seq, "{events:#?}");
    let _ = std::fs::remove_dir_all(root);
}

/// After a switch the turn is priced at the new model, not the startup one: the same
/// mock usage costs differently on `claude-opus-5` and `claude-haiku-4-5` (the mock
/// names the requested model in its reply, as a real provider does).
// Linux-only (chela#1008): uses --approval-channel.
#[cfg(target_os = "linux")]
#[test]
fn turn_cost_uses_the_new_model_after_a_switch() {
    let mut session = Session::start_with("sm-cost", |_| format!("\u{1d}{}", text_sse()), true);
    session.send(json!({"type": "prompt", "id": "p1", "text": "one"}));
    let first = session.wait_for("turn_end 1", |e| e["type"] == "turn_end");
    set_model(&mut session, "s1", "claude-haiku-4-5");
    assert_eq!(switch_result(&mut session, "s1")["code"], "switched");
    session.send(json!({"type": "prompt", "id": "p2", "text": "two"}));
    let second = session.wait_for("turn_end 2", |e| e["type"] == "turn_end");
    let (a, b) = (first["cost_usd"].as_f64(), second["cost_usd"].as_f64());
    assert!(a.is_some() && b.is_some(), "priced turns: {first} {second}");
    assert!(
        a.unwrap() > b.unwrap(),
        "opus costs more than haiku: {a:?} {b:?}"
    );
    let (_, _, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
}

/// An `agent/` model that is not in the chain is `restart_required`; the active model
/// (named by its alias) is `already_active` with `to == from`. Neither echoes the
/// request on a failure, and the session keeps its model.
// Linux-only (chela#1008): uses --approval-channel.
#[cfg(target_os = "linux")]
#[test]
fn set_model_agent_prefix_is_restart_required_and_current_is_already_active() {
    let mut session = model_session("sm-refusals", &[]);
    set_model(&mut session, "s1", "agent/claude-opus-4-6");
    let restart = switch_result(&mut session, "s1");
    assert_eq!(restart["code"], "restart_required", "{restart}");
    assert!(restart.get("to").is_none() && restart.get("from").is_none());
    assert!(!restart.to_string().contains("agent/claude-opus-4-6"));
    set_model(&mut session, "s2", "opus");
    let same = switch_result(&mut session, "s2");
    assert_eq!(same["code"], "already_active", "{same}");
    assert_eq!(same["from"], "claude-opus-5");
    assert_eq!(same["to"], "claude-opus-5");
    session.send(json!({"type": "prompt", "id": "p1", "text": "hi"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    assert_eq!(request_models(&session), ["claude-opus-5"]);
    let (events, _, root) = session.finish();
    assert!(!events.iter().any(|e| e["type"] == "model_switch"));
    let _ = std::fs::remove_dir_all(root);
}

/// A cross-provider switch to a codex model whose stored login has expired is
/// `sign_in_required` with `provider: codex`, before any build; nothing changes, the
/// queued prompt behind it still runs on the startup model (FIFO), and no seeded token
/// or the requested name leaks into stdout or stderr.
// Linux-only (chela#1008): uses --approval-channel.
#[cfg(target_os = "linux")]
#[test]
fn set_model_to_expired_codex_is_sign_in_required_and_leaks_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let home = std::env::temp_dir().join(format!("chela-51-home-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let auth_dir = home.join("codex-auth");
    std::fs::create_dir_all(&auth_dir).expect("auth dir");
    std::fs::set_permissions(&auth_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let auth = auth_dir.join("default.json");
    std::fs::write(
        &auth,
        r#"{"access_token":"canary-access-token-51","refresh_token":"","expires_at":1,"account_id":"canary-account-51"}"#,
    )
    .expect("write expired login");
    std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let home_str = home.to_str().expect("utf8").to_string();
    let mut session = Session::start_env(
        "sm-codex",
        |_| text_sse(),
        true,
        &[("CHELA_HOME", home_str.as_str())],
    );
    session.send(json!({"type": "prompt", "id": "p1", "text": "before"}));
    set_model(&mut session, "s1", "chatgpt-codex/gpt-canary-model");
    session.send(json!({"type": "prompt", "id": "p2", "text": "after"}));
    let result = switch_result(&mut session, "s1");
    assert_eq!(result["code"], "sign_in_required", "{result}");
    assert_eq!(result["provider"], "codex");
    assert!(!result.to_string().contains("gpt-canary-model"));
    session.wait_for("turn_end 1", |e| e["type"] == "turn_end");
    session.wait_for("turn_end 2", |e| e["type"] == "turn_end");
    assert_eq!(request_models(&session), ["claude-opus-5", "claude-opus-5"]);
    let (events, stderr, _root) = session.finish();
    assert!(!events.iter().any(|e| e["type"] == "model_switch"));
    let stream = events.iter().map(Value::to_string).collect::<String>();
    for text in [&stream, &stderr] {
        assert!(!text.contains("canary-access-token-51"));
        assert!(!text.contains("canary-refresh-token-51"));
    }
    let _ = std::fs::remove_dir_all(home);
}

/// chela#627: only an explicit frame switches the model. A session that only sends
/// prompts keeps the startup model for every request and never emits a switch.
// Linux-only (chela#1008): uses --approval-channel.
#[cfg(target_os = "linux")]
#[test]
fn no_switch_without_a_frame() {
    let mut session = model_session("sm-none", &[]);
    for n in 1..=3 {
        session.send(
            json!({"type": "prompt", "id": format!("p{n}"), "text": format!("question {n}")}),
        );
        session.wait_for("turn_end", |e| e["type"] == "turn_end");
    }
    assert_eq!(request_models(&session), ["claude-opus-5"; 3]);
    let (events, _, root) = session.finish();
    assert!(!events
        .iter()
        .any(|e| e["type"] == "model_switch" || e["type"] == "model_switch_result"));
    let _ = std::fs::remove_dir_all(root);
}

// ---- chela#51 fix round 1 ----------------------------------------------------------

/// A private CHELA_HOME for one session, optionally holding a stale OAuth store
/// (`expiresAt: 1`, no refresh token).
#[cfg(target_os = "linux")]
fn private_chela_home(tag: &str, stale_oauth: bool) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let home = std::env::temp_dir().join(format!("chela-51-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).expect("home");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    if stale_oauth {
        let file = home.join("credentials.json");
        std::fs::write(
            &file,
            r#"{"oauth":{"accessToken":"stale-oauth-canary-51","expiresAt":1}}"#,
        )
        .expect("write stale oauth");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    home
}

/// I1: a session that authenticates with an API key is not blocked by a stale OAuth file
/// it never uses; the switch succeeds and the next prompt runs on the new model.
// Linux-only (chela#1008): uses --approval-channel.
#[cfg(target_os = "linux")]
#[test]
fn set_model_with_an_api_key_ignores_a_stale_oauth_file() {
    let home = private_chela_home("apikey", true);
    let home_str = home.to_str().expect("utf8").to_string();
    let mut session = Session::start_env(
        "sm-apikey",
        |_| text_sse(),
        true,
        &[("CHELA_HOME", home_str.as_str())],
    );
    set_model(&mut session, "s1", "claude-sonnet-5");
    let result = switch_result(&mut session, "s1");
    assert_eq!(result["code"], "switched", "{result}");
    assert_eq!(result["to"], "claude-sonnet-5");
    session.send(json!({"type": "prompt", "id": "p1", "text": "hello"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    assert_eq!(request_models(&session), ["claude-sonnet-5"]);
    let (_, _, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(home);
}

/// M1: a name no provider table recognises is `invalid_model` (no guessed provider), and
/// the session keeps its model.
// Linux-only (chela#1008): uses --approval-channel.
#[cfg(target_os = "linux")]
#[test]
fn set_model_unknown_name_is_invalid_model() {
    let mut session = model_session("sm-unknown", &[]);
    set_model(&mut session, "s1", "totally-unknown-name-xyz");
    let result = switch_result(&mut session, "s1");
    assert_eq!(result["code"], "invalid_model", "{result}");
    assert!(result.get("provider").is_none(), "{result}");
    assert!(!result.to_string().contains("totally-unknown-name-xyz"));
    session.send(json!({"type": "prompt", "id": "p1", "text": "hello"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    assert_eq!(request_models(&session), ["claude-opus-5"]);
    let (_, _, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
}

/// M2: a `build_failed` (codex model, nothing stored) names the target's provider, logs a
/// line on stderr, and the requested model name appears in neither stdout nor stderr.
// Linux-only (chela#1008): uses --approval-channel.
#[cfg(target_os = "linux")]
#[test]
fn set_model_build_failed_never_echoes_the_requested_name() {
    let home = private_chela_home("buildfail", false);
    let home_str = home.to_str().expect("utf8").to_string();
    let mut session = Session::start_env(
        "sm-buildfail",
        |_| text_sse(),
        true,
        &[("CHELA_HOME", home_str.as_str())],
    );
    set_model(&mut session, "s1", "chatgpt-codex/gpt-canary-model-51");
    let result = switch_result(&mut session, "s1");
    assert_eq!(result["code"], "build_failed", "{result}");
    assert_eq!(result["provider"], "codex");
    session.send(json!({"type": "prompt", "id": "p1", "text": "hello"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    assert_eq!(request_models(&session), ["claude-opus-5"]);
    let (events, stderr, root) = session.finish();
    assert!(
        stderr.contains("set_model failed"),
        "the detail is logged: {stderr}"
    );
    let stream = events.iter().map(Value::to_string).collect::<String>();
    for (text, what) in [(&stream, "stdout events"), (&stderr, "stderr")] {
        assert!(
            !text.contains("gpt-canary-model-51"),
            "name leaked into {what}"
        );
    }
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(home);
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}

// ---- chela#609: `--approval-commands` -----------------------------------------------

/// Runs one confined bash call with `--approval-commands <mode>` to `turn_end`, approving
/// whatever is asked. Returns the events and what the command left in `ran.log`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn commands_run(
    tag: &str,
    mode: &str,
    command: &str,
    config: &str,
) -> (Vec<Value>, Option<String>) {
    let ws = ws_of(tag);
    let mut session = Session::start_full(
        tag,
        |_| bash_call_sse(command),
        true,
        &[],
        &[
            "--policy",
            "allow-all",
            "--approval-commands",
            mode,
            "--sandbox",
            "workspace-write",
            "--cwd",
            &ws,
        ],
        config,
    );
    session.send(json!({"type": "prompt", "id": "p1", "text": "run it"}));
    let next = session.wait_for("approval_request or tool_result", |e| {
        e["type"] == "approval_request" || e["type"] == "tool_result"
    });
    if next["type"] == "approval_request" {
        session.send(answer(&next, "a1", "allow"));
    }
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let (mut events, _, root) = session.finish();
    events.push(next);
    let ran = std::fs::read_to_string(Path::new(&ws).join("ran.log")).ok();
    let _ = std::fs::remove_dir_all(root);
    (events, ran)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn asked(events: &[Value]) -> bool {
    events.iter().any(|e| e["type"] == "approval_request")
}

/// Exercise the model's command executor, not the signed user-shell path.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn model_commands_use_the_approval_chat_default() {
    use chela_kernel::config::SandboxPreset::WorkspaceWrite;
    let supported = chela_tools::bash::preset_sandbox_status(
        &std::env::current_dir().unwrap(),
        Some(WorkspaceWrite),
    )
    .filesystem_active;
    let rows = [
        (true, false, true, "ask"),
        (true, false, false, "auto"),
        (true, true, false, "auto"),
        (false, false, true, "ask"),
        (false, false, true, "auto"),
        (false, false, false, "ask"),
        (false, false, false, "auto"),
    ];
    let cases = rows
        .into_iter()
        .flat_map(|row| [("bash", row), ("monitor_start", row)]);
    for (tool, (probe, downgraded, credentials, mode)) in cases {
        if probe && !supported {
            eprintln!("skipping {tool} row (downgraded={downgraded}, credentials={credentials}, {mode}): no filesystem sandbox");
            continue;
        }
        let mut env = vec![("CHELA_TERMINAL_CHAT", "1")];
        if !probe {
            env.push(("TMPDIR", "{root}/missing"));
        }
        if downgraded {
            env.push(("HOME", "{root}/ws"));
        }
        if !credentials {
            env.extend([
                ("ANTHROPIC_API_KEY", ""),
                ("CHELA_MODEL", "gpt-4o"),
                ("OPENAI_API_KEY", "sk-mock"),
            ]);
        }
        let mut s = Session::start_full(
            "c609-model-default",
            |root| {
                std::fs::write(root.join("ws/readable.txt"), "inside").unwrap();
                let command = format!(
                    "cat readable.txt > ran.log; echo escape > '{}'; touch finished",
                    root.join("outside").display()
                );
                let mut input = json!({"command": command});
                if tool == "monitor_start" {
                    input["description"] = json!("check sandbox writes");
                }
                tool_call_sse(tool, &input)
            },
            true,
            &env,
            &["--approval-commands", mode, "--cwd", "{root}/ws"],
            "{}",
        );
        let start = &s.seen[0];
        assert_eq!(start["sandbox_default"], true, "{start}");
        assert_eq!(start["sandbox"], "workspace-write", "{start}");
        assert_eq!(start["confinement_active"], probe && !downgraded, "{start}");
        assert_eq!(
            start["bash"],
            if probe { "confined" } else { "off" },
            "{start}"
        );
        s.send(json!({"type":"prompt","id":"p1","text":"run it"}));
        // With credentials a refused command ends the turn without a result.
        let next = s.wait_for("approval or turn_end", |e| {
            e["type"] == "approval_request" || e["type"] == "turn_end"
        });
        if next["type"] == "approval_request" {
            s.send(answer(&next, "a1", "allow"));
            s.wait_for("turn_end", |e| e["type"] == "turn_end");
        }
        if probe && tool == "monitor_start" {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !s.root.join("ws/finished").exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let (events, _, root) = s.finish();
        let ran = std::fs::read_to_string(root.join("ws/ran.log")).ok();
        let escaped = root.join("outside").exists();
        let finished = root.join("ws/finished").exists();
        std::fs::remove_dir_all(root).unwrap();
        assert_eq!(finished, probe, "{events:#?}");
        if !probe {
            assert!(!asked(&events), "{events:#?}");
            assert!(events.iter().any(|e| e["policy_id"] == "sandbox.startup"));
        }
        assert_eq!(ran.as_deref(), probe.then_some("inside"), "{events:#?}");
        assert!(!escaped, "command escaped: {events:#?}");
    }
}

/// `ask` (the default) asks; `auto` runs the same command unasked; an explicit
/// `tool_tiers` entry still asks under `auto`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn approval_commands_auto_skips_only_the_default_ask() {
    let run = "echo ran >> ran.log";
    let (events, ran) = commands_run("c609ask", "ask", run, "{}");
    assert!(asked(&events) && ran.is_some(), "{events:#?}");
    let (events, ran) = commands_run("c609auto", "auto", run, "{}");
    assert!(!asked(&events) && ran.is_some(), "{events:#?}");
    let tiers = r#"{"tool_tiers":{"bash":"require_approval"}}"#;
    let (events, ran) = commands_run("c609tier", "auto", run, tiers);
    assert!(asked(&events) && ran.is_some(), "{events:#?}");
}

/// `--policy allow-all` with `auto` asks nothing, and git safety and the credential-command
/// rule still refuse.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn approval_commands_auto_keeps_the_other_denials() {
    for (tag, command, rule) in [
        (
            "c609git",
            "echo ran >> ran.log; git push origin main",
            "git-safety",
        ),
        (
            "c609cred",
            "echo ran >> ran.log; gh auth token",
            "credential-command",
        ),
    ] {
        let (events, ran) = commands_run(tag, "auto", command, "{}");
        assert!(!asked(&events) && ran.is_none(), "{command}: {events:#?}");
        assert!(
            events
                .iter()
                .any(|e| e["type"] == "policy_block" && e.to_string().contains(rule)),
            "{command}: no {rule} block in {events:#?}"
        );
    }
}

/// What a sub-agent's one tool call did: the parent's events, every provider
/// request (parent and child), and what the command left in `ran.log`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
struct ChildCall {
    events: Vec<Value>,
    bodies: Vec<String>,
    ran: Option<String>,
    outside: bool,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl ChildCall {
    /// The call ran and nobody was asked.
    fn assert_ran(&self, tag: &str) {
        assert!(!asked(&self.events), "{tag}: {:#?}", self.events);
        assert!(self.ran.is_some(), "{tag}: {:#?}", self.bodies);
    }

    /// The call did not run, nobody was asked, and a model was told `why`.
    fn assert_refused(&self, tag: &str, why: &str) {
        assert!(!asked(&self.events), "{tag}: {:#?}", self.events);
        assert!(self.ran.is_none(), "{tag}: the child ran the command");
        assert!(
            self.bodies.iter().any(|b| b.contains(why)),
            "{tag}: no {why:?} in {:#?}",
            self.bodies
        );
    }
}

/// A parent session with `flags` delegates to a sub-agent that makes the one call `call`.
/// `{outside}` in `input` names a file outside the work folder.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn child_call(
    tag: &str,
    channel: bool,
    flags: &[&str],
    config: &str,
    call: (&str, Value),
    background: bool,
) -> ChildCall {
    child_call_env(tag, channel, flags, config, call, background, &[])
}

/// [`child_call`] with `env` added to the session's environment.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn child_call_env(
    tag: &str,
    channel: bool,
    flags: &[&str],
    config: &str,
    (tool, input): (&str, Value),
    background: bool,
    env: &[(&str, &str)],
) -> ChildCall {
    let ws = ws_of(tag);
    let outside = Path::new(&ws).parent().expect("root").join("outside.log");
    let spawn = json!({"subagent_type": "rev", "description": "run", "prompt": "run it",
        "run_in_background": background});
    let input = input
        .to_string()
        .replace("{outside}", outside.to_str().expect("utf8"));
    let first = format!(
        "\u{1f}{}\u{1f}{}",
        tool_call_sse("agent", &spawn),
        tool_call_sse(tool, &serde_json::from_str(&input).expect("input"))
    );
    let args = [flags, &["--cwd", &ws]].concat();
    let model = env.iter().find(|(name, _)| *name == "CHELA_MODEL");
    let model = model.map_or("sonnet", |(_, model)| *model).to_string();
    let mut session = Session::start_full(
        tag,
        move |root| {
            for base in [root.to_path_buf(), root.join("ws")] {
                let agents = base.join(".claude/agents");
                std::fs::create_dir_all(&agents).expect("agents dir");
                std::fs::write(
                    agents.join("rev.md"),
                    format!("---\nname: rev\ndescription: runs shell\ntools: Bash, monitor_start, agent\nmodel: {model}\n---\nYou run commands."),
                )
                .expect("definition");
            }
            first.clone()
        },
        channel,
        env,
        &args,
        config,
    );
    session.send(json!({"type": "prompt", "id": "p1", "text": "delegate"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    // The child is the one that is not offered the `agent` tool. A foreground child is done
    // here; one in the background is once a request of it carries the result of its call.
    let done =
        |b: &String| !b.contains(r#""name":"agent""#) && b.contains(r#""type":"tool_result""#);
    let deadline = Instant::now() + EVENT_WAIT;
    while background && !session.bodies.lock().expect("bodies").iter().any(done) {
        assert!(Instant::now() < deadline, "{tag}: the child made no call");
        std::thread::sleep(Duration::from_millis(20));
    }
    let bodies = session.bodies.lock().expect("bodies").clone();
    let (events, _, root) = session.finish();
    let ran = std::fs::read_to_string(Path::new(&ws).join("ran.log")).ok();
    let outside = outside.exists();
    let _ = std::fs::remove_dir_all(root);
    ChildCall {
        events,
        bodies,
        ran,
        outside,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn child_bash(tag: &str, flags: &[&str], config: &str, command: &str) -> ChildCall {
    let call = ("bash", json!({ "command": command }));
    child_call(tag, true, flags, config, call, false)
}

const CHILD_LOG: &str = "echo ran >> ran.log";
const NO_HUMAN: &str = "no human is attached";
const ALL_AUTO: [&str; 4] = ["--policy", "allow-all", "--approval-commands", "auto"];

/// chela#678: under a typed `--policy allow-all` with `auto`, a sub-agent runs commands as
/// it does without the channel: at once, in the background, and under the parent's sandbox.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn approval_commands_auto_with_allow_all_reaches_sub_agents() {
    let bash = || ("bash", json!({ "command": CHILD_LOG }));
    let plain = child_call("c678plain", false, &ALL_AUTO[..2], "{}", bash(), false);
    plain.assert_ran("plain allow-all, no channel");
    let auto = child_bash("c678auto", &ALL_AUTO, "{}", CHILD_LOG);
    auto.assert_ran("auto");
    // The definition lists `agent`: a child offered it would have spawned one of its own.
    let agent = |b: &&String| b.contains(r#""name":"agent""#);
    assert_eq!(auto.bodies.iter().filter(agent).count(), 2);
    child_call("c678bg", true, &ALL_AUTO, "{}", bash(), true).assert_ran("background");
    // A monitor runs on its own and stops with the child, so a hook holds the child after the
    // call until the command has left its line (at most 25 s; chela
    // ends every hook after 30 s).
    let log = Path::new(&ws_of("c678mon")).join("ran.log");
    let wait = r#"for _ in $(seq 250); do [ -s "$0" ] && exit 0; sleep 0.1; done; exit 1"#;
    let hook = json!({"tool": "monitor_start", "command": ["sh", "-c", wait, log],
        "timeout_secs": 30});
    let hold = json!({"hooks": {"PostToolUse": [hook]}}).to_string();
    child_call("c678mon", true, &ALL_AUTO, &hold, monitor(), false).assert_ran("monitor_start");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn monitor() -> (&'static str, Value) {
    let input = json!({"command": CHILD_LOG, "description": "d"});
    ("monitor_start", input)
}

/// `bash` asks and `monitor_start` is let through: the session runs a monitor unasked, and its
/// sub-agent is refused one, because the set it gets names `bash` and binds both tools.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_bash_tier_also_keeps_monitor_start_from_the_sub_agent() {
    let tiers = r#"{"tool_tiers":{"bash":"require_approval","monitor_start":"auto_allow"}}"#;
    child_call("c678monb", true, &ALL_AUTO, tiers, monitor(), false)
        .assert_refused("bash asks, monitor_start does not", NO_HUMAN);

    let ws = ws_of("c678mono");
    let args = [&ALL_AUTO[..], &["--cwd", &ws]].concat();
    let (tool, input) = monitor();
    let call = |_: &Path| tool_call_sse(tool, &input);
    let mut own = Session::start_full("c678mono", call, true, &[], &args, tiers);
    own.send(json!({"type": "prompt", "id": "p1", "text": "run it"}));
    own.wait_for("turn_end", |e| e["type"] == "turn_end");
    let deadline = Instant::now() + EVENT_WAIT;
    while !Path::new(&ws).join("ran.log").exists() {
        assert!(Instant::now() < deadline, "the session's monitor never ran");
        std::thread::sleep(Duration::from_millis(20));
    }
    let (events, _, root) = own.finish();
    assert!(!asked(&events), "{events:#?}");
    let _ = std::fs::remove_dir_all(root);
}

/// Every other start keeps refusing the sub-agent's commands: `ask` (default or typed), `auto`
/// under headless, `auto` with no `--policy` typed; at once and in the background.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn sub_agents_stay_refused_without_allow_all_and_auto() {
    let ws = ["--sandbox", "workspace-write"];
    let rows: [(&str, Vec<&str>); 4] = [
        ("c678dflt", ALL_AUTO[..2].to_vec()),
        (
            "c678ask",
            [&ALL_AUTO[..2], &["--approval-commands", "ask"]].concat(),
        ),
        (
            "c678head",
            [&["--policy", "headless"], &ALL_AUTO[2..], &ws].concat(),
        ),
        ("c678none", [&ALL_AUTO[2..], &ws].concat()),
    ];
    for (tag, flags) in rows {
        child_bash(tag, &flags, "{}", CHILD_LOG).assert_refused(tag, NO_HUMAN);
    }
    let bash = ("bash", json!({ "command": CHILD_LOG }));
    child_call("c678askbg", true, &ALL_AUTO[..2], "{}", bash, true)
        .assert_refused("background ask", NO_HUMAN);
}

/// With no `--policy` and no credential chela counts, chela resolves allow-all by itself.
/// Nobody typed it, so `auto` does not reach the sub-agent.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_default_allow_all_with_auto_does_not_reach_sub_agents() {
    let env = [
        ("ANTHROPIC_API_KEY", ""),
        ("DEEPSEEK_API_KEY", "sk-mock"),
        ("CHELA_MODEL", "deepseek-flash"),
    ];
    let run = |tag, channel, flags| {
        let call = ("bash", json!({ "command": CHILD_LOG }));
        child_call_env(tag, channel, flags, "{}", call, false, &env)
    };
    run("c678dsp", false, &[]).assert_ran("control: the default is allow-all");
    run("c678dsa", true, &ALL_AUTO[2..]).assert_refused("default allow-all", NO_HUMAN);
}

/// Under allow-all with `auto`, the operator's own tiers and profile still decide.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn explicit_tiers_and_profile_still_bind_the_sub_agent_under_auto() {
    let require = r#"{"tool_tiers":{"bash":"require_approval"}}"#;
    child_bash("c678req", &ALL_AUTO, require, CHILD_LOG).assert_refused("require", NO_HUMAN);
    let every = r#"{"default_tier":"require_approval","tool_tiers":{"agent":"auto_allow"}}"#;
    child_bash("c678deft", &ALL_AUTO, every, CHILD_LOG).assert_refused("default tier", NO_HUMAN);

    let forbid = r#"{"tool_tiers":{"bash":"forbidden"}}"#;
    let forbidden = "tool `bash` is forbidden by operator policy";
    child_bash("c678forb", &ALL_AUTO, forbid, CHILD_LOG).assert_refused("forbidden", forbidden);
    let call = |_: &Path| bash_call_sse(CHILD_LOG);
    let mut own = Session::start_full("c678own", call, true, &[], &ALL_AUTO, forbid);
    own.send(json!({"type": "prompt", "id": "p1", "text": "run it"}));
    own.wait_for("turn_end", |e| e["type"] == "turn_end");
    let (events, _, root) = own.finish();
    assert!(!asked(&events), "{events:#?}");
    assert!(events.iter().any(|e| e.to_string().contains(forbidden)));
    let ran = root.join("ran.log").exists();
    assert!(!ran, "the session ran a forbidden command");
    let _ = std::fs::remove_dir_all(root);

    let monitor_only = r#"{"tool_tiers":{"monitor_start":"require_approval"}}"#;
    let call = json!({"command": CHILD_LOG, "description": "d"});
    let call = ("monitor_start", call);
    child_call("c678monr", true, &ALL_AUTO, monitor_only, call, false)
        .assert_refused("monitor_start only", NO_HUMAN);

    let plan = [&ALL_AUTO[..], &["--profile", "plan"]].concat();
    child_bash("c678plan", &plan, "{}", CHILD_LOG).assert_refused("plan profile", forbidden);
    let review = [&ALL_AUTO[..], &["--profile", "review"]].concat();
    child_bash("c678rev", &review, "{}", CHILD_LOG).assert_refused("review profile", NO_HUMAN);
}

/// The refusals that read the command, and the parent's sandbox, hold in a sub-agent that may
/// run commands.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn command_rules_and_sandbox_hold_in_the_sub_agent_under_auto() {
    for (tag, command, why) in [
        ("c678git", "git push origin main", "pushing to main/master"),
        ("c678cred", "gh auth token", "credential-command"),
    ] {
        let command = format!("{CHILD_LOG}; {command}");
        child_bash(tag, &ALL_AUTO, "{}", &command).assert_refused(tag, why);
    }
    let hook = r#"{"hooks":{"PreToolUse":[{"tool":"bash","command":["sh","-c","echo hook-678-no; exit 1"]}]}}"#;
    child_bash("c678hook", &ALL_AUTO, hook, CHILD_LOG).assert_refused("hook", "hook-678-no");
    let write = "echo ran >> ran.log; echo out > '{outside}'";
    let open = child_bash("c678open", &ALL_AUTO, "{}", write);
    open.assert_ran("no sandbox");
    assert!(open.outside, "control: without a sandbox the write lands");
    let ws = [&ALL_AUTO[..], &["--sandbox", "workspace-write"]].concat();
    let confined = child_bash("c678box", &ws, "{}", write);
    confined.assert_ran("sandbox");
    assert!(!confined.outside, "the child wrote outside the work folder");
}

/// A marked approval chat with `auto` passes its default sandbox to the child, not a prompt.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn approval_chat_default_confines_sub_agent_commands_under_auto() {
    use chela_kernel::config::SandboxPreset::WorkspaceWrite;
    if !chela_tools::bash::preset_sandbox_status(
        &std::env::current_dir().unwrap(),
        Some(WorkspaceWrite),
    )
    .filesystem_active
    {
        eprintln!("skipping: no filesystem sandbox");
        return;
    }
    let run = |tag, mode| {
        child_call_env(
            tag,
            true,
            &["--approval-commands", mode],
            "{}",
            (
                "bash",
                json!({"command": "echo ran >> ran.log; echo out > '{outside}'"}),
            ),
            false,
            &[("CHELA_TERMINAL_CHAT", "1")],
        )
    };
    let auto = run("c609-child-auto", "auto");
    auto.assert_ran("default sandbox with auto");
    assert_eq!(auto.ran.as_deref(), Some("ran\n"));
    assert!(!auto.outside, "the child wrote outside the work folder");
    let ask = run("c609-child-ask", "ask");
    ask.assert_refused("default sandbox with ask", NO_HUMAN);
    assert!(
        !ask.outside,
        "the refused child wrote outside the work folder"
    );
    for child in [&auto, &ask] {
        let start = child
            .events
            .iter()
            .find(|e| e["type"] == "process_start")
            .unwrap();
        assert_eq!(start["sandbox_default"], true, "{start}");
        assert_eq!(start["sandbox"], "workspace-write", "{start}");
        assert_eq!(start["confinement_active"], true, "{start}");
    }
}

/// A default sandbox can start without protecting credential paths. That is not
/// enough to open sub-agent commands, even when chela found no credentials.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn approval_chat_downgraded_default_refuses_sub_agent_commands_under_auto() {
    use chela_kernel::config::SandboxPreset::WorkspaceWrite;
    if !chela_tools::bash::preset_sandbox_status(
        &std::env::current_dir().unwrap(),
        Some(WorkspaceWrite),
    )
    .filesystem_active
    {
        eprintln!("skipping: no filesystem sandbox");
        return;
    }
    for credentials in [false, true] {
        let tag = if credentials {
            "c609-child-downgraded-credentials"
        } else {
            "c609-child-downgraded-no-credentials"
        };
        // As in model_commands_use_the_approval_chat_default: credential paths
        // under HOME are now inside the workspace, so the probe is downgraded.
        let mut env = vec![("CHELA_TERMINAL_CHAT", "1"), ("HOME", "{root}/ws")];
        if !credentials {
            // DeepSeek supplies the mock provider, but isn't counted by startup policy.
            env.extend([
                ("ANTHROPIC_API_KEY", ""),
                ("DEEPSEEK_API_KEY", "sk-mock"),
                ("CHELA_MODEL", "deepseek-flash"),
            ]);
        }
        let child = child_call_env(
            tag,
            true,
            &["--approval-commands", "auto"],
            "{}",
            ("bash", json!({"command": CHILD_LOG})),
            false,
            &env,
        );
        let start = child
            .events
            .iter()
            .find(|e| e["type"] == "process_start")
            .expect("process_start");
        assert_eq!(start["sandbox_default"], true, "{tag}: {start}");
        assert_eq!(start["sandbox"], "workspace-write", "{tag}: {start}");
        assert_eq!(start["confinement_active"], false, "{tag}: {start}");
        assert_eq!(
            start["policy"],
            if credentials { "headless" } else { "allow-all" },
            "{tag}: {start}"
        );
        assert!(
            child
                .events
                .iter()
                .any(|e| e["code"] == "sandbox_confinement_downgraded"),
            "{tag}: {:#?}",
            child.events
        );
        assert!(
            child
                .bodies
                .iter()
                .any(|b| !b.contains(r#""name":"agent""#) && b.contains(r#""name":"bash""#)),
            "{tag}: the mock never sent bash to a sub-agent: {:#?}",
            child.bodies
        );
        if credentials {
            assert!(!asked(&child.events), "{tag}: {:#?}", child.events);
            assert!(child.ran.is_none(), "{tag}: the child ran the command");
        } else {
            child.assert_refused(tag, NO_HUMAN);
        }
    }
}

/// Start with the child's inherited sandbox and an empty frozen set. With no tier or
/// credential policy to stop bash first, a failed probe must be refused by the launcher.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn attended_child_with_failed_sandbox_probe_cannot_run_bash() {
    let mut child = Session::start_full(
        "c609-child-noprobe",
        |_| bash_call_sse(CHILD_LOG),
        false,
        &[("TMPDIR", "{root}/missing")],
        &[
            "--approval-parent-tools",
            "",
            "--sandbox",
            "workspace-write",
            "--policy",
            "allow-all",
            "--cwd",
            "{root}/ws",
        ],
        "{}",
    );
    let start = &child.seen[0];
    assert_eq!(start["sandbox"], "workspace-write", "{start}");
    assert_eq!(start["confinement_active"], false, "{start}");
    child.send(json!({"type": "prompt", "id": "p1", "text": "run it"}));
    child.wait_for("turn_end", |e| e["type"] == "turn_end");
    let bodies = child.bodies.lock().unwrap().clone();
    let (events, _, root) = child.finish();
    let ran = root.join("ws/ran.log").exists();
    std::fs::remove_dir_all(root).unwrap();
    assert!(!ran && !asked(&events), "{events:#?}");
    assert!(
        bodies.iter().any(|b| b
            .contains("operator sandbox preset 'workspace-write' requires filesystem confinement")),
        "{bodies:#?}"
    );
}

/// `--policy allow-all` with `auto`: `set_model` still switches.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn approval_commands_auto_keeps_set_model() {
    let mut session = Session::start_full(
        "c609sm",
        |_| text_sse(),
        true,
        &[],
        &["--policy", "allow-all", "--approval-commands", "auto"],
        "{}",
    );
    set_model(&mut session, "s1", "claude-sonnet-5");
    assert_eq!(session.ack("s1")["status"], "accepted");
    assert_eq!(switch_result(&mut session, "s1")["code"], "switched");
    let (_, _, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
}

// ---- the `--allow-set-model` flag: `set_model` without the channel ------------------

/// A channel-less session started with `--allow-set-model` plus `args`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn allow_set_model_session(tag: &str, first: impl Fn(&Path) -> String, args: &[&str]) -> Session {
    let mut argv = vec!["--allow-set-model"];
    argv.extend_from_slice(args);
    Session::start_full(tag, first, false, &[], &argv, "{}")
}

/// Under `--policy allow-all` and under `--sandbox workspace-write` the switch is accepted
/// and applies to the next prompt.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn allow_set_model_switches_without_the_channel() {
    for (tag, args) in [
        ("asm-all", ["--policy", "allow-all"]),
        ("asm-ws", ["--sandbox", "workspace-write"]),
    ] {
        let mut session = allow_set_model_session(tag, |_| text_sse(), &args);
        session.send(json!({"type": "prompt", "id": "p1", "text": "one"}));
        session.wait_for("turn_end 1", |e| e["type"] == "turn_end");
        set_model(&mut session, "s1", "claude-sonnet-5");
        assert_eq!(session.ack("s1")["status"], "accepted", "{tag}");
        assert_eq!(
            switch_result(&mut session, "s1")["code"],
            "switched",
            "{tag}"
        );
        session.send(json!({"type": "prompt", "id": "p2", "text": "two"}));
        session.wait_for("turn_end 2", |e| e["type"] == "turn_end");
        assert_eq!(
            request_models(&session),
            ["claude-opus-5", "claude-sonnet-5"],
            "{tag}"
        );
        let (_, _, root) = session.finish();
        let _ = std::fs::remove_dir_all(root);
    }
}

/// One frame of each kind that needs the channel; all but the last are not work frames
/// without it, and the last is a prompt that reads a file.
fn frames_with_user_authority() -> [Value; 7] {
    [
        json!({"type": "user_shell", "id": "f1", "command": "touch ran.marker"}),
        json!({"type": "read_file", "id": "f2", "path": "notes.md"}),
        json!({"type": "share", "id": "f3", "shell_id": "u1"}),
        json!({"type": "external_edit", "id": "f4", "path": "notes.md"}),
        json!({"type": "plan_decision", "id": "f5"}),
        json!({"type": "approval_answer", "id": "f6", "request_id": "x",
               "action_hash": "0", "decision": "allow"}),
        json!({"type": "prompt", "id": "f7", "text": "read", "attachments": ["notes.md"]}),
    ]
}

/// The flag opens `set_model` only: every frame with the user's authority is still refused.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn allow_set_model_keeps_the_other_human_frames_refused() {
    let mut session =
        allow_set_model_session("asm-rest", |_| text_sse(), &["--policy", "allow-all"]);
    let frames = frames_with_user_authority();
    for frame in frames {
        let id = frame["id"].as_str().expect("id").to_string();
        session.send(frame);
        let ack = session.ack(&id);
        assert_eq!(ack["status"], "rejected", "{ack}");
        assert_eq!(ack["reason"], "no_human_channel", "{ack}");
    }
    let (events, _, root) = session.finish();
    assert!(
        !events.iter().any(|e| e["type"] == "turn_end"),
        "{events:#?}"
    );
    assert!(!root.join("ran.marker").exists());
    let _ = std::fs::remove_dir_all(root);
}

/// The same through the `--session-dir` input spool: `set_model` is admitted and no
/// other frame with the user's authority is.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn allow_set_model_keeps_the_other_human_frames_refused_in_a_session_dir() {
    let mut session =
        SpoolSession::start_flags("asm-spool", |_| text_sse(), &["--allow-set-model"]);
    let mut n = 0;
    for mut frame in frames_with_user_authority() {
        n += 1;
        frame["epoch"] = json!(0);
        frame["n"] = json!(n);
        session.append(&frame);
        let id = frame["id"].clone();
        let ack = session.wait_for("input_ack", |e| {
            e["type"] == "input_ack" && e["input_id"] == id
        });
        assert_eq!(ack["status"], "rejected", "{ack}");
        assert_eq!(ack["reason"], "no_human_channel", "{ack}");
    }
    n += 1;
    session.append(
        &json!({"type": "set_model", "id": "s1", "model": "claude-sonnet-5",
                           "epoch": 0, "n": n}),
    );
    let result = session.wait_for("model_switch_result", |e| {
        e["type"] == "model_switch_result"
    });
    assert_eq!(result["code"], "switched", "{result}");
    let (events, _, root) = session.finish(0, n + 1);
    assert!(
        !events.iter().any(|e| e["type"] == "turn_end"),
        "{events:#?}"
    );
    assert!(!root.join("ran.marker").exists());
    let _ = std::fs::remove_dir_all(root);
}

// Opening the write end returns once the command has opened the read end.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn wait_for_fifo_reader(hold: PathBuf) -> std::fs::File {
    let (opened, running) = mpsc::channel();
    std::thread::spawn(move || opened.send(std::fs::OpenOptions::new().write(true).open(hold)));
    running
        .recv_timeout(EVENT_WAIT)
        .expect("the turn's command never ran")
        .expect("open the FIFO")
}

/// Without the channel too, a `set_model` sent while a turn runs waits for that turn to
/// end, and the prompt queued behind it runs on the new model. The turn is held by a
/// command reading a FIFO: it runs until the test closes the write end.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn allow_set_model_queued_during_a_running_turn_applies_between_turns() {
    let mut session = allow_set_model_session(
        "asm-queued",
        |root| {
            let made = Command::new("mkfifo").arg(root.join("hold")).status();
            assert!(made.expect("mkfifo").success());
            bash_call_sse(&format!("cat {}/hold", root.display()))
        },
        &["--policy", "allow-all"],
    );
    session.send(json!({"type": "prompt", "id": "p1", "text": "run it"}));
    let release = wait_for_fifo_reader(session.root.join("hold"));
    set_model(&mut session, "s1", "claude-sonnet-5");
    session.send(json!({"type": "prompt", "id": "p2", "text": "after the switch"}));
    assert_eq!(session.ack("s1")["status"], "accepted");
    assert_eq!(session.ack("p2")["status"], "accepted");
    drop(release);
    session.wait_for("turn_end 1", |e| e["type"] == "turn_end");
    assert_eq!(switch_result(&mut session, "s1")["code"], "switched");
    session.wait_for("turn_end 2", |e| e["type"] == "turn_end");
    assert_eq!(
        request_models(&session),
        ["claude-opus-5", "claude-opus-5", "claude-sonnet-5"]
    );
    let (events, _, root) = session.finish();
    let turn_ends: Vec<u64> = events
        .iter()
        .filter(|e| e["type"] == "turn_end")
        .filter_map(|e| e["seq"].as_u64())
        .collect();
    let result_seq = seq_of(&events, "model_switch_result", None);
    assert!(
        turn_ends.len() == 2 && turn_ends[0] < result_seq && result_seq < turn_ends[1],
        "{events:#?}"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// The flag does not make the session attended: a sub-agent still runs its commands.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn allow_set_model_leaves_sub_agents_their_commands() {
    assert_sub_agents_keep_commands("asm-sub", "--allow-set-model");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn allow_chat_commands_leaves_sub_agents_their_commands() {
    assert_sub_agents_keep_commands("chat-sub", "--allow-chat-commands");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn assert_sub_agents_keep_commands(tag: &str, flag: &str) {
    let ws = ws_of(tag);
    let spawn = tool_call_sse(
        "agent",
        &json!({"subagent_type": "rev", "description": "run", "prompt": "run it"}),
    );
    let first = format!(
        "\u{1f}{spawn}\u{1f}{}",
        bash_call_sse("echo ran >> ran.log")
    );
    let mut session = Session::start_full(
        tag,
        move |root| {
            for base in [root.to_path_buf(), root.join("ws")] {
                let agents = base.join(".claude/agents");
                std::fs::create_dir_all(&agents).expect("agents dir");
                std::fs::write(
                    agents.join("rev.md"),
                    "---\nname: rev\ndescription: runs shell\ntools: Bash\nmodel: sonnet\n---\nYou run commands.",
                )
                .expect("definition");
            }
            first.clone()
        },
        false,
        &[],
        &[flag, "--policy", "allow-all", "--cwd", &ws],
        "{}",
    );
    if flag == "--allow-chat-commands" {
        let start = session
            .seen
            .iter()
            .find(|e| e["type"] == "process_start")
            .expect("parent process_start");
        assert_eq!(start["steer"], true, "{start}");
        assert_eq!(
            start["commands"],
            json!(["compact", "goal", "bg", "bg_stop"]),
            "{start}"
        );
    }
    session.send(json!({"type": "prompt", "id": "p1", "text": "delegate"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let (events, _, root) = session.finish();
    assert!(
        Path::new(&ws).join("ran.log").exists(),
        "the child did not run bash: {events:#?}"
    );
    let _ = std::fs::remove_dir_all(root);
}

// ---- `--allow-chat-commands` without the approval channel --------------------------

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn allow_chat_commands_steers_during_a_tool_and_prompts_when_idle() {
    let mut session = Session::start_full(
        "chat-steer",
        |root| {
            let made = Command::new("mkfifo").arg(root.join("hold")).status();
            assert!(made.expect("mkfifo").success());
            tool_call_sse(
                "bash",
                &json!({"command": "cat hold", "timeout": chela_tools::bash::MAX_TIMEOUT_MS}),
            )
        },
        false,
        &[],
        &["--allow-chat-commands", "--policy", "allow-all"],
        "{}",
    );
    session.send(json!({"type": "prompt", "id": "p1", "text": "run the tool"}));
    let release = wait_for_fifo_reader(session.root.join("hold"));
    session.send(json!({"type": "steer", "id": "s1", "text": "go left instead"}));
    assert_eq!(session.ack("s1")["status"], "accepted");
    let receipt = session.wait_for("running steer receipt", |e| e["type"] == "input_received");
    assert_eq!(receipt["disposition"], "steer");
    drop(release);
    session.wait_for("turn_end 1", |e| e["type"] == "turn_end");

    session.send(json!({"type": "steer", "id": "s2", "text": "an idle prompt"}));
    assert_eq!(session.ack("s2")["status"], "accepted");
    let receipt = session.wait_for("idle steer receipt", |e| e["type"] == "input_received");
    assert_eq!(receipt["disposition"], "steer_as_prompt");
    session.wait_for("turn_end 2", |e| e["type"] == "turn_end");
    {
        let bodies = session.bodies.lock().expect("bodies");
        assert_eq!(bodies.len(), 3, "{bodies:#?}");
        assert!(
            bodies[1].contains("[The user is steering this turn]\\ngo left instead"),
            "{}",
            bodies[1]
        );
        let request: Value = serde_json::from_str(&bodies[2]).expect("request");
        let last = request["messages"].as_array().unwrap().last().unwrap();
        assert_eq!(last["role"], "user");
        assert!(last.to_string().contains("an idle prompt"), "{last}");
        assert!(
            !last
                .to_string()
                .contains("[The user is steering this turn]"),
            "{last}"
        );
    }
    let (_, _, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
}

// ---- chela#609: what macOS offers the channel to ------------------------------------

/// Runs `binary` with a temporary `CHELA_HOME`, sending only the `auth_init` line.
#[cfg(target_os = "macos")]
fn run_once(binary: &Path, root: &Path, args: &[&str]) -> std::process::Output {
    let mut child = Command::new(binary)
        .args(args)
        .current_dir(root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root)
        .env("CHELA_HOME", root)
        .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn chela");
    let mut stdin = child.stdin.take().expect("stdin");
    // A refused start may exit before reading it.
    let _ = writeln!(stdin, r#"{{"type":"auth_init","key":"{KEY_B64}"}}"#);
    drop(stdin);
    child.wait_with_output().expect("run chela")
}

/// The unsigned build, and a hardened build that carries an entitlement, refuse the channel;
/// the signed one does not. Without the channel the unsigned build starts as before.
/// `doctor --json` reports the same answer.
#[cfg(target_os = "macos")]
#[test]
fn macos_offers_the_channel_only_to_a_hardened_build_without_entitlements() {
    let root = std::env::temp_dir().join(format!("chela-609-sign-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("root");
    let plain = common::chela_bin(false);
    let signed = common::chela_bin(true);
    let entitled = root.join("chela");
    std::fs::copy(&plain, &entitled).expect("copy");
    let plist = root.join("e.plist");
    // A harmless entitlement: any entitlements at all are refused.
    std::fs::write(
        &plist,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict>\
         <key>com.apple.security.cs.allow-jit</key><true/></dict></plist>",
    )
    .expect("plist");
    let status = Command::new("codesign")
        .args(["-f", "-s", "-", "-o", "runtime", "--entitlements"])
        .arg(&plist)
        .arg(&entitled)
        .status()
        .expect("codesign");
    assert!(status.success());

    let session = ["--interactive", "--input-format", "stream-json"];
    let channel = [
        "--interactive",
        "--input-format",
        "stream-json",
        "--approval-channel",
    ];
    for (binary, why) in [
        (&plain, "not signed with hardened runtime"),
        (&entitled, "signed with entitlements"),
    ] {
        let out = run_once(binary, &root, &channel);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(10), "{stdout}");
        assert!(stdout.contains(why), "{stdout}");
        assert!(!stdout.contains("process_start"), "no session may start");
        let out = run_once(binary, &root, &["doctor", "--json"]);
        let report: Value = serde_json::from_slice(&out.stdout).expect("doctor json");
        assert_eq!(report["approval_channel"]["available"], false, "{report}");
    }
    // The same start without the channel works on the unsigned build.
    let out = run_once(&plain, &root, &session);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("process_start"), "{stdout}");
    let out = run_once(&signed, &root, &["doctor", "--json"]);
    let report: Value = serde_json::from_slice(&out.stdout).expect("doctor json");
    assert_eq!(report["approval_channel"]["available"], true, "{report}");
    assert_eq!(
        report["approval_channel"]["reason"],
        Value::Null,
        "{report}"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// The macOS hardening is in effect in a started channel session: a command it runs
/// inherits a zero hard core limit, set after `PT_DENY_ATTACH` succeeded (either failing
/// refuses the start). `PT_DENY_ATTACH` itself cannot be observed without attaching.
#[cfg(target_os = "macos")]
#[test]
fn macos_channel_session_commands_cannot_dump_core() {
    let (events, ran) = commands_run("c609core", "auto", "ulimit -Hc >> ran.log", "{}");
    assert_eq!(ran.as_deref(), Some("0\n"), "{events:#?}");
}

/// The check runs before the session key is read: a refused start exits while its stdin
/// is still open and nothing has been sent on it.
#[cfg(target_os = "macos")]
#[test]
fn macos_refusal_comes_before_the_key_is_read() {
    let root = std::env::temp_dir().join(format!("chela-609-order-{}", std::process::id()));
    std::fs::create_dir_all(&root).expect("root");
    let mut child = Command::new(common::chela_bin(false))
        .args(["--interactive", "--input-format", "stream-json"])
        .arg("--approval-channel")
        .current_dir(&root)
        .env_clear()
        .env("HOME", &root)
        .env("CHELA_HOME", &root)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn chela");
    let stderr = Stderr::drain(&mut child);
    // `child` keeps the write end, so a kernel that read first would block here.
    wait_exit(&mut child, &stderr, EVENT_WAIT);
    assert_eq!(child.wait().expect("wait").code(), Some(10));
    let _ = std::fs::remove_dir_all(root);
}

/// `tools/sign-macos.sh` refuses a file that is not a program and leaves it untouched.
#[cfg(target_os = "macos")]
#[test]
fn macos_sign_script_refuses_a_non_mach_o_file() {
    let file = std::env::temp_dir().join(format!("chela-609-script-{}", std::process::id()));
    std::fs::write(&file, "#!/bin/sh\n").expect("write");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/sign-macos.sh");
    let out = Command::new(script)
        .arg(&file)
        .output()
        .expect("run script");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("not a Mach-O executable"), "{stderr}");
    assert_eq!(std::fs::read(&file).expect("read"), b"#!/bin/sh\n");
    // Signing a plain file stores its signature in extended attributes.
    let attrs = Command::new("/usr/bin/xattr")
        .arg(&file)
        .output()
        .expect("xattr");
    assert!(
        !String::from_utf8_lossy(&attrs.stdout).contains("com.apple.cs."),
        "the file was signed"
    );
    let _ = std::fs::remove_file(file);
}
