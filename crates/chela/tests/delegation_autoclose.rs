//! chela#624: an interactive delegated task closes itself once its completion callback has
//! gone out, even when the model ends its turn with `AssistantStopped` instead of calling
//! the done tool. Driven through the real binary against a loopback Anthropic mock:
//!
//! - the model answers the delegation with a `ping_reply` tool call, then a plain text
//!   reply (end_turn → `AssistantStopped`). The task must close with
//!   `task_end.exit_reason == "delegation_callback_sent"` and the reply file must exist;
//! - a delegation the model never answers stays open: no such `task_end`.
//!
//! Every fixture lives under a fresh `std::env::temp_dir()` root; the tmux target named in
//! the delegation prefix does not exist, so `ping_reply` falls back to the reply file only.
//! chela#131: reply dirs sit in the sandbox HOME's ping-reply mailbox
//! (`$HOME/.task-state/ping-reply/<caller>/<uuid>`, the cross-tool convention); chela
//! refuses a reply path outside it.
//! chela#1025: "does not exist" is made true by a test-owned tmux socket dir — the child
//! never asks the ambient or the default server, which could hold a session of that name.
#![cfg(unix)]

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const PING_REPLY_SSE: &str = concat!(
    "event: message_start\n",
    r#"data: {"type":"message_start","message":{"id":"m1","type":"message","role":"assistant","content":[],"model":"mock","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":5,"output_tokens":1}}}"#,
    "\n\n",
    "event: content_block_start\n",
    r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"ping_reply","input":{}}}"#,
    "\n\n",
    "event: content_block_delta\n",
    r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"message\": \"done: CHELA624\"}"}}"#,
    "\n\n",
    "event: content_block_stop\n",
    r#"data: {"type":"content_block_stop","index":0}"#,
    "\n\n",
    "event: message_delta\n",
    r#"data: {"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"input_tokens":5,"output_tokens":9}}"#,
    "\n\n",
    "event: message_stop\n",
    r#"data: {"type":"message_stop"}"#,
    "\n\n",
);

/// One assistant message that makes a single tool call (`input` is the call's JSON).
fn tool_call_sse(id: &str, name: &str, input: &str) -> String {
    let partial = serde_json::to_string(input).expect("json string");
    format!(
        "event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"id\":\"m_{id}\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"mock\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{{\"input_tokens\":5,\"output_tokens\":1}}}}}}\n\n\
         event: content_block_start\ndata: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"tool_use\",\"id\":\"{id}\",\"name\":\"{name}\",\"input\":{{}}}}}}\n\n\
         event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":{partial}}}}}\n\n\
         event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n\
         event: message_delta\ndata: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"tool_use\",\"stop_sequence\":null}},\"usage\":{{\"input_tokens\":5,\"output_tokens\":9}}}}\n\n\
         event: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
    )
}

/// The calls that take a delegated task to a completed run: its goal's criterion passed, the
/// task verified, then `done`.
fn done_script() -> Vec<String> {
    vec![
        tool_call_sse("t1", "update_task_ac", r#"{"id":"ac1","status":"passed"}"#),
        tool_call_sse("t2", "task_phase", r#"{"phase":"verifying"}"#),
        tool_call_sse("t3", "task_phase", r#"{"phase":"done"}"#),
        tool_call_sse("t4", "done", r#"{"summary":"finished"}"#),
    ]
}

const TEXT_SSE: &str = concat!(
    "event: message_start\n",
    r#"data: {"type":"message_start","message":{"id":"m2","type":"message","role":"assistant","content":[],"model":"mock","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":9,"output_tokens":1}}}"#,
    "\n\n",
    "event: content_block_start\n",
    r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
    "\n\n",
    "event: content_block_delta\n",
    r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"replied"}}"#,
    "\n\n",
    "event: content_block_stop\n",
    r#"data: {"type":"content_block_stop","index":0}"#,
    "\n\n",
    "event: message_delta\n",
    r#"data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"input_tokens":9,"output_tokens":2}}"#,
    "\n\n",
    "event: message_stop\n",
    r#"data: {"type":"message_stop"}"#,
    "\n\n",
);

/// Fresh sandbox under the OS temp dir: HOME, CHELA_HOME, TMPDIR and the cwd, all empty,
/// plus the test-owned tmux socket dir the child is confined to.
struct Sandbox(PathBuf, common::OwnedTmux);

impl Sandbox {
    fn new(tag: &str) -> Self {
        // A real path: on macOS `/var` is a symlink, and a symlinked HOME turns the mailbox off.
        let tmp = std::env::temp_dir().canonicalize().expect("real temp dir");
        let root = tmp.join(format!("chela-624-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["home", "chela-home", "tmp", "cwd"] {
            std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
        }
        let sandbox = Self(root, common::OwnedTmux::new());
        std::fs::create_dir_all(sandbox.reply_dir()).expect("create reply dir");
        sandbox
    }

    /// chela#131: `caller`'s reply dir inside the sandbox HOME's ping-reply mailbox.
    fn mailbox_dir(&self, caller: &str, uuid: &str) -> PathBuf {
        self.0
            .join("home/.task-state/ping-reply")
            .join(caller)
            .join(uuid)
    }

    /// The delegating caller's (`psak`) reply dir.
    fn reply_dir(&self) -> PathBuf {
        self.mailbox_dir("psak", "00000000-0000-4000-8000-000000000624")
    }

    /// The other caller's (`vera`) reply dir.
    fn vera_dir(&self) -> PathBuf {
        self.mailbox_dir("vera", "00000000-0000-4000-8000-000000000625")
    }

    fn run(&self, base_url: &str, stdin: &str) -> Output {
        self.run_with_path(
            base_url,
            stdin,
            std::env::var_os("PATH").unwrap_or_default(),
        )
    }

    fn run_with_path(&self, base_url: &str, stdin: &str, path: std::ffi::OsString) -> Output {
        self.run_args(
            base_url,
            stdin,
            path,
            &["--interactive", "--output-format", "stream-json"],
        )
    }

    fn run_args(
        &self,
        base_url: &str,
        stdin: &str,
        path: std::ffi::OsString,
        args: &[&str],
    ) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(args)
            .current_dir(self.0.join("cwd"))
            .env_clear()
            .env("PATH", path)
            .env("HOME", self.0.join("home"))
            .env("CHELA_HOME", self.0.join("chela-home"))
            .env("TMPDIR", self.0.join("tmp"))
            // chela#1025: with no `TMUX`, tmux resolves its socket under this dir only.
            .env("TMUX_TMPDIR", self.1.dir())
            .env("CHELA_MODEL", "claude-opus-5")
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            .env("ANTHROPIC_BASE_URL", base_url)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn chela");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(stdin.as_bytes())
            .expect("write stdin");
        child.wait_with_output().expect("wait chela")
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Read one HTTP request (headers + Content-Length body); returns the body text.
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

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Answer the first request that offers `ping_reply` with a ping_reply call.
    Reply,
    /// Never call ping_reply: always answer with text.
    Never,
    /// Call ping_reply only once a ping from `vera` (another caller) is in the
    /// conversation — the reply goes to vera, not to the armed delegation.
    OtherCaller,
    /// Answer every request with a `done` call (a clean, completed run).
    Done,
}

/// Loopback Anthropic mock; returns the URL and every request body it received.
fn mock_provider(mode: Mode) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = std::sync::Arc::clone(&seen);
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let captured = std::sync::Arc::clone(&captured);
            std::thread::spawn(move || {
                let Some(body) = read_request(&mut stream) else {
                    return;
                };
                captured.lock().unwrap().push(body.clone());
                let fresh = body.contains(r#""name":"ping_reply""#)
                    && !body.contains(r#""type":"tool_result""#);
                let call = match mode {
                    Mode::Reply => fresh,
                    Mode::Never => false,
                    Mode::OtherCaller => fresh && body.contains("Ping from vera"),
                    Mode::Done => false,
                };
                let nth = captured.lock().unwrap().len();
                let sse = if mode == Mode::Done && nth <= done_script().len() {
                    done_script().swap_remove(nth - 1)
                } else if call {
                    PING_REPLY_SSE.to_string()
                } else {
                    TEXT_SSE.to_string()
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{sse}"
                );
            });
        }
    });
    (url, seen)
}

fn events(out: &Output) -> Vec<serde_json::Value> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

fn count(evs: &[serde_json::Value], kind: &str, field: &str, value: &str) -> usize {
    evs.iter()
        .filter(|e| e["type"] == kind && e[field] == value)
        .count()
}

fn delegation_prompt(sandbox: &Sandbox) -> String {
    format!(
        "[Ping from psak | tmux:chela-624-no-such-session | reply:{}] please check the build\n",
        sandbox.reply_dir().display()
    )
}

#[test]
fn delegated_task_closes_once_its_callback_went_out() {
    let sandbox = Sandbox::new("closes");
    let (url, bodies) = mock_provider(Mode::Reply);
    // The /retry after the close proves the archive outcome: a task closed with its
    // work AC unverified is archived as `replied` (retryable), not `done`.
    let stdin = format!("{}/retry\n", delegation_prompt(&sandbox));
    let out = sandbox.run(&url, &stdin);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let evs = events(&out);
    let reply = std::fs::read_to_string(sandbox.reply_dir().join("reply.md"))
        .unwrap_or_else(|e| panic!("reply.md must exist ({e}); stderr:\n{err}"));
    assert!(reply.contains("done: CHELA624"), "{reply}");
    assert_eq!(
        count(&evs, "task_end", "exit_reason", "delegation_callback_sent"),
        1,
        "events: {evs:?}\nstderr:\n{err}"
    );
    assert!(
        !err.contains("auto-callback sent"),
        "the write-once callback must not be sent twice:\n{err}"
    );
    let bodies = bodies.lock().unwrap();
    assert!(
        bodies.iter().any(|b| b.contains("(failed: replied)")),
        "/retry must resume the task archived as replied; requests: {}",
        bodies.len()
    );
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
}

#[test]
fn unanswered_delegation_stays_open() {
    let sandbox = Sandbox::new("open");
    let (url, bodies) = mock_provider(Mode::Never);
    let out = sandbox.run(&url, &delegation_prompt(&sandbox));
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let evs = events(&out);
    // Anchors: the delegation was armed (ping_reply offered) and the turn ran to an
    // AssistantStopped end — so "no close" below is the guard working, not a crash.
    assert!(
        bodies
            .lock()
            .unwrap()
            .iter()
            .any(|b| b.contains(r#""name":"ping_reply""#)),
        "the delegation must be armed; stderr:\n{err}"
    );
    assert_eq!(
        count(&evs, "turn_end", "stop_reason", "assistant_stopped"),
        1,
        "{evs:?}"
    );
    assert_eq!(
        count(&evs, "task_end", "exit_reason", "delegation_callback_sent"),
        0,
        "{evs:?}"
    );
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
}

#[test]
fn reply_to_another_caller_does_not_close_the_delegation() {
    let sandbox = Sandbox::new("other");
    std::fs::create_dir_all(sandbox.vera_dir()).expect("vera reply dir");
    let (url, _bodies) = mock_provider(Mode::OtherCaller);
    let vera = format!(
        "[Ping from vera | tmux:chela-624-no-such-session | reply:{}] status?\n",
        sandbox.vera_dir().display()
    );
    let stdin = format!("{}{vera}", delegation_prompt(&sandbox));
    let out = sandbox.run(&url, &stdin);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let evs = events(&out);
    assert!(
        sandbox.vera_dir().join("reply.md").is_file(),
        "the reply to vera must land; stderr:\n{err}"
    );
    assert_eq!(
        count(&evs, "task_end", "exit_reason", "delegation_callback_sent"),
        0,
        "{evs:?}"
    );
    assert_eq!(
        count(&evs, "turn_end", "stop_reason", "assistant_stopped"),
        2,
        "{evs:?}"
    );
}

/// A tmux on PATH that accepts every call, so the inject is delivered and only the reply file
/// can be skipped. Returns the PATH to run chela with.
fn accepting_tmux_path(sandbox: &Sandbox) -> std::ffi::OsString {
    let bin = sandbox.0.join("bin");
    std::fs::create_dir_all(&bin).expect("wrapper dir");
    exec_support::write_executable(
        &bin.join("tmux"),
        "#!/bin/sh\ncase \"$1\" in list-panes) echo '1 %7' ;; load-buffer) cat >/dev/null ;; esac\nexit 0\n",
    );
    let mut path = bin.into_os_string();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());
    path
}

/// A ping whose reply path is outside the mailbox, so the reply file is refused.
fn refused_reply_prompt(sandbox: &Sandbox) -> (String, PathBuf) {
    let outside = sandbox
        .0
        .join("cwd/not-the-mailbox/00000000-0000-4000-8000-000000000166");
    let prompt = format!(
        "[Ping from psak | tmux:chela-166-fake-pane | reply:{}] please check the build",
        outside.display()
    );
    (prompt, outside)
}

/// chela#166 (155.1), `-p`: the run completes (`done`), its reply file is refused (the reply
/// path is outside the mailbox) while the tmux inject goes out. The process exits 11
/// (`reply-undelivered`), stderr names the status, and nothing is written outside the mailbox.
#[test]
fn one_shot_done_with_an_undelivered_reply_exits_11() {
    let sandbox = Sandbox::new("undelivered-p");
    let path = accepting_tmux_path(&sandbox);
    let (prompt, outside) = refused_reply_prompt(&sandbox);
    let (url, _bodies) = mock_provider(Mode::Done);
    let out = sandbox.run_args(
        &url,
        "",
        path,
        &["-p", &prompt, "--output-format", "stream-json"],
    );
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        err.contains("reply file NOT written") && err.contains("this run exits 11"),
        "stderr must say the reply was not delivered:\n{err}"
    );
    assert!(
        !outside.join("reply.md").exists(),
        "nothing written outside the mailbox"
    );
    assert_eq!(out.status.code(), Some(11), "stderr:\n{err}");
}

/// A `-p` run that did not complete (the model just stopped) keeps its own code: its BLOCKED
/// reply was refused too, but the run exits 0, never 11.
#[test]
fn one_shot_that_did_not_complete_keeps_its_own_exit_code() {
    let sandbox = Sandbox::new("undelivered-b");
    let path = accepting_tmux_path(&sandbox);
    let (prompt, _outside) = refused_reply_prompt(&sandbox);
    let (url, _bodies) = mock_provider(Mode::Never);
    let out = sandbox.run_args(
        &url,
        "",
        path,
        &["-p", &prompt, "--output-format", "stream-json"],
    );
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(err.contains("reply file NOT written"), "{err}");
    assert!(!err.contains("exits 11"), "{err}");
    assert_ne!(out.status.code(), Some(11), "stderr:\n{err}");
}

/// The same refused reply in a plain `--interactive` session: the session does not exit 11
/// (it can hold many tasks), and stderr must not claim it does.
#[test]
fn interactive_session_with_an_undelivered_reply_does_not_exit_11() {
    let sandbox = Sandbox::new("undelivered-i");
    let path = accepting_tmux_path(&sandbox);
    let (prompt, _outside) = refused_reply_prompt(&sandbox);
    let (url, _bodies) = mock_provider(Mode::Never);
    let out = sandbox.run_with_path(&url, &format!("{prompt}\n"), path);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(err.contains("reply file NOT written"), "{err}");
    assert!(
        !err.contains("exits 11"),
        "must not promise exit 11:\n{err}"
    );
    assert_ne!(out.status.code(), Some(11), "stderr:\n{err}");
}

/// T-X1 (chela#1025): every tmux call the delegation makes names the test-owned socket
/// dir and no ambient `TMUX`. A `tmux` first on PATH records each call's environment and
/// arguments and answers "no such session". Perturbation: drop `TMUX_TMPDIR` from
/// `Sandbox::run_with_path` and the recorded calls carry no socket dir (the default socket).
#[test]
fn every_tmux_call_of_a_delegation_stays_on_the_test_owned_socket() {
    let sandbox = Sandbox::new("x1");
    let bin = sandbox.0.join("bin");
    std::fs::create_dir_all(&bin).expect("wrapper dir");
    let trace = sandbox.0.join("tmux-trace");
    let wrapper = bin.join("tmux");
    exec_support::write_executable(&wrapper, format!(
            "#!/bin/sh\nprintf '%s|%s|%s\\n' \"${{TMUX_TMPDIR-}}\" \"${{TMUX-}}\" \"$*\" >> '{}'\nexit 1\n",
            trace.display()
        ));
    let mut path = bin.into_os_string();
    path.push(":");
    path.push(std::env::var_os("PATH").unwrap_or_default());

    let (url, _bodies) = mock_provider(Mode::Reply);
    let out = sandbox.run_with_path(&url, &delegation_prompt(&sandbox), path);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let calls = std::fs::read_to_string(&trace)
        .unwrap_or_else(|e| panic!("the delegation never called tmux ({e}); stderr:\n{err}"));
    let owned = sandbox.1.dir().to_string_lossy().into_owned();
    assert!(
        calls.lines().any(|call| call.contains("has-session")),
        "the reply path asks tmux for its target: {calls}"
    );
    for call in calls.lines() {
        let mut fields = call.splitn(3, '|');
        assert_eq!(
            (fields.next(), fields.next()),
            (Some(owned.as_str()), Some("")),
            "a tmux call left the test-owned socket: {call}"
        );
    }
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
