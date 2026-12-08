//! DeepSeek / OpenCode (PR-1): `deepseek-*` and `opencode/<id>` run a full tool loop
//! through the Chat Completions client against a loopback mock, with thinking disabled.
//!
//! The mock records every request (path, headers, JSON body) and answers the first with a
//! `set_task_goal` tool call and the second with text. Keys are obvious fakes. No network.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

const CHILD_TIMEOUT: Duration = Duration::from_secs(60);

const FAKE_KEY: &str = "fake-chat-key-0001";
const REPLY: &str = "loop finished ok";

const TOOL_CALL: &str = concat!(
    r#"data: {"id":"c1","model":"mock","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"set_task_goal","arguments":"{\"goal\":\"hi\",\"acceptance_criteria\":[{\"id\":\"ac1\",\"description\":\"say hi\"}]}"}}]},"finish_reason":null}]}"#,
    "\n\n",
    r#"data: {"id":"c1","model":"mock","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#,
    "\n\n",
    r#"data: {"id":"c1","model":"mock","choices":[],"usage":{"prompt_tokens":5,"completion_tokens":3,"total_tokens":8}}"#,
    "\n\ndata: [DONE]\n\n",
);

const TEXT: &str = concat!(
    r#"data: {"id":"c2","model":"mock","choices":[{"index":0,"delta":{"role":"assistant","content":"loop finished ok"},"finish_reason":null}]}"#,
    "\n\n",
    r#"data: {"id":"c2","model":"mock","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#,
    "\n\n",
    r#"data: {"id":"c2","model":"mock","choices":[],"usage":{"prompt_tokens":9,"completion_tokens":4,"total_tokens":13}}"#,
    "\n\ndata: [DONE]\n\n",
);

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("chela-ds-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["home", "chela-home", "tmp", "cwd"] {
            std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
        }
        Self(root)
    }

    /// Run `chela -p hi` with `model`; `env` holds the provider key/base-url variables.
    fn run(&self, model: &str, env: &[(&str, &str)]) -> Output {
        let child = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(["-p", "hi", "--output-format", "stream-json"])
            .current_dir(self.0.join("cwd"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.0.join("home"))
            .env("CHELA_HOME", self.0.join("chela-home"))
            .env("TMPDIR", self.0.join("tmp"))
            .env("CHELA_MODEL", model)
            .env("NO_PROXY", "127.0.0.1")
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn chela");
        // A hung child must fail the test, not stall the suite.
        let pid = child.id();
        let done = Arc::new(AtomicBool::new(false));
        let watchdog = {
            let done = done.clone();
            std::thread::spawn(move || {
                let deadline = Instant::now() + CHILD_TIMEOUT;
                while Instant::now() < deadline {
                    if done.load(Ordering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
            })
        };
        let out = child.wait_with_output().expect("wait chela");
        done.store(true, Ordering::SeqCst);
        let _ = watchdog.join();
        out
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn read_request(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
    let length: usize = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    while buf.len() < head_end + length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    Some(buf)
}

/// Loopback `/chat/completions` mock: request 1 gets a tool call, every later one text.
/// Returns the base URL (`http://127.0.0.1:<port>/v1`) and the raw-request channel.
fn mock_chat() -> (String, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut served = 0usize;
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let Some(raw) = read_request(&mut stream) else {
                continue;
            };
            let _ = tx.send(raw);
            let body = if served == 0 { TOOL_CALL } else { TEXT };
            served += 1;
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body.as_bytes());
        }
    });
    (format!("http://127.0.0.1:{port}/v1"), rx)
}

/// Loopback mock that answers every request with a fixed error status.
fn mock_status(status: &'static str) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            if read_request(&mut stream).is_none() {
                continue;
            }
            let body = r#"{"error":{"message":"Insufficient Balance"}}"#;
            let head = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body.as_bytes());
        }
    });
    format!("http://127.0.0.1:{port}/v1")
}

struct Seen {
    request_line: String,
    head: String,
    json: serde_json::Value,
}

fn parse(raw: &[u8]) -> Seen {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text.split_once("\r\n\r\n").expect("header/body split");
    Seen {
        request_line: head.lines().next().unwrap_or_default().to_string(),
        head: head.to_ascii_lowercase(),
        json: serde_json::from_str(body).expect("json body"),
    }
}

/// One tool-loop run: asserts it completes (exit 0, reply printed, two requests) and
/// returns the requests the mock saw.
fn run_loop(tag: &str, model: &str, key_env: &str, base_env: &str) -> Vec<Seen> {
    let sandbox = Sandbox::new(tag);
    let (base, requests) = mock_chat();
    let out = sandbox.run(model, &[(key_env, FAKE_KEY), (base_env, &base)]);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains(REPLY),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("registry") && !stderr.contains("as-is"),
        "no registry warning for a provider-prefixed model: {stderr}"
    );
    assert!(
        !stdout.contains(FAKE_KEY) && !stderr.contains(FAKE_KEY),
        "key leaked"
    );
    let seen: Vec<Seen> = requests.try_iter().map(|raw| parse(&raw)).collect();
    assert_eq!(seen.len(), 2, "tool call, then the final answer");
    seen
}

/// T6 + T5 + T4 (DeepSeek): the loop completes; path, bearer, bare model, thinking off.
#[test]
fn deepseek_tool_loop_completes_with_thinking_disabled() {
    let seen = run_loop(
        "ds",
        "deepseek-flash",
        "DEEPSEEK_API_KEY",
        "DEEPSEEK_BASE_URL",
    );
    for request in &seen {
        assert!(
            request
                .request_line
                .starts_with("post /v1/chat/completions ")
                || request
                    .request_line
                    .starts_with("POST /v1/chat/completions "),
            "{}",
            request.request_line
        );
        assert!(
            request
                .head
                .contains(&format!("authorization: bearer {FAKE_KEY}")),
            "{}",
            request.head
        );
        assert_eq!(request.json["model"], "deepseek-flash");
        assert_eq!(
            request.json["thinking"],
            serde_json::json!({"type": "disabled"})
        );
    }
    for request in &seen {
        assert!(
            !request.head.contains("x-opencode-session")
                && !request.head.contains("user-agent: chela/"),
            "OpenCode headers are for OpenCode only: {}",
            request.head
        );
    }
    // The tool result was sent back in the second request.
    assert!(seen[1].json["messages"].to_string().contains("call_1"));
}

/// T6 + T5 + T4 (OpenCode): the `opencode/` prefix is stripped from the wire model.
#[test]
fn opencode_tool_loop_strips_the_prefix_and_disables_thinking() {
    let seen = run_loop(
        "oc",
        "opencode/deepseek-v4.1-flash-free",
        "OPENCODE_API_KEY",
        "OPENCODE_BASE_URL",
    );
    for request in &seen {
        assert!(
            request.request_line.contains("/v1/chat/completions"),
            "{}",
            request.request_line
        );
        assert!(request
            .head
            .contains(&format!("authorization: bearer {FAKE_KEY}")));
        assert_eq!(request.json["model"], "deepseek-v4.1-flash-free");
        assert_eq!(
            request.json["thinking"],
            serde_json::json!({"type": "disabled"})
        );
    }
    // OpenCode wants its own user agent and one stable session id per conversation.
    let session = |request: &Seen| {
        request
            .head
            .lines()
            .find_map(|line| line.strip_prefix("x-opencode-session: "))
            .map(str::to_string)
    };
    let first = session(&seen[0]).expect("x-opencode-session on request 1");
    assert!(!first.is_empty());
    assert_eq!(
        session(&seen[1]),
        Some(first),
        "the id is stable across tool rounds"
    );
    for request in &seen {
        assert!(
            request.head.contains("user-agent: chela/"),
            "{}",
            request.head
        );
    }
}

/// A non-DeepSeek model behind OpenCode keeps its bare id and gets no `thinking` key.
#[test]
fn opencode_non_deepseek_model_has_no_thinking_key() {
    let seen = run_loop(
        "ocgpt",
        "opencode/gpt-5.5",
        "OPENCODE_API_KEY",
        "OPENCODE_BASE_URL",
    );
    for request in &seen {
        assert!(
            request.json.get("thinking").is_none(),
            "thinking must be absent for a non-DeepSeek opencode id: {}",
            request.json
        );
        assert_eq!(request.json["model"], "gpt-5.5");
    }
}

/// T5 (negative): a GLM request stays byte-compatible, with no `thinking` key.
#[test]
fn glm_request_carries_no_thinking_key() {
    let seen = run_loop("glm", "glm-5.2", "GLM_API_KEY", "GLM_BASE_URL");
    for request in &seen {
        assert!(
            request.json.get("thinking").is_none(),
            "thinking must be absent for GLM: {}",
            request.json
        );
        assert_eq!(request.json["model"], "glm-5.2");
        assert!(
            !request.head.contains("x-opencode-session"),
            "{}",
            request.head
        );
    }
}

/// T7: no key → exit 3 `provider_auth` naming `DEEPSEEK_API_KEY` (and the OpenCode twin).
#[test]
fn missing_key_names_the_provider_env_var() {
    for (model, var) in [
        ("deepseek-flash", "DEEPSEEK_API_KEY"),
        ("opencode/deepseek-v4.1-flash", "OPENCODE_API_KEY"),
    ] {
        let sandbox = Sandbox::new("nokey");
        let out = sandbox.run(model, &[]);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(
            out.status.code(),
            Some(3),
            "stdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.contains("provider_auth") && (stdout.contains(var) || stderr.contains(var)),
            "{model}: stdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
}

/// HTTP 402 from DeepSeek / OpenCode surfaces as `credits_exhausted` end to end: the client
/// carries the provider label, and the label plus status is the signal.
#[test]
fn http_402_surfaces_as_credits_exhausted() {
    for (model, key_env, base_env) in [
        ("deepseek-flash", "DEEPSEEK_API_KEY", "DEEPSEEK_BASE_URL"),
        (
            "opencode/deepseek-v4.1-flash",
            "OPENCODE_API_KEY",
            "OPENCODE_BASE_URL",
        ),
    ] {
        let sandbox = Sandbox::new("402");
        let base = mock_status("402 Payment Required");
        let out = sandbox.run(model, &[(key_env, FAKE_KEY), (base_env, &base)]);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(
            stdout.contains("credits_exhausted"),
            "{model}: stdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
}
