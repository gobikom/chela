//! DeepSeek / OpenCode: `deepseek-*` and `opencode/<id>` run a full tool loop through the
//! Chat Completions client against a loopback mock, with thinking enabled and each turn's
//! `reasoning_content` echoed back.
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
        self.run_args(model, &[], env)
    }

    /// [`Self::run`] with extra CLI arguments after the fixed ones.
    fn run_args(&self, model: &str, extra: &[&str], env: &[(&str, &str)]) -> Output {
        let child = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(["-p", "hi", "--output-format", "stream-json"])
            .args(extra)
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

const REASONING_PREFIX: &str = "think-";

/// A streamed reply that reasons (`think-<n>`, streamed as two deltas that must be joined) and then either calls `set_task_goal` (`id`
/// given) or answers with text.
fn thinking_reply(n: u32, tool_call_id: Option<&str>) -> String {
    let reasoning = format!(
        r#"data: {{"id":"r{n}","model":"mock","choices":[{{"index":0,"delta":{{"role":"assistant","reasoning_content":"{REASONING_PREFIX}"}},"finish_reason":null}}]}}

data: {{"id":"r{n}","model":"mock","choices":[{{"index":0,"delta":{{"reasoning_content":"{n}"}},"finish_reason":null}}]}}"#
    );
    let body = match tool_call_id {
        Some(id) => format!(
            r#"data: {{"id":"r{n}","model":"mock","choices":[{{"index":0,"delta":{{"tool_calls":[{{"index":0,"id":"{id}","type":"function","function":{{"name":"set_task_goal","arguments":"{{\"goal\":\"hi{n}\",\"acceptance_criteria\":[{{\"id\":\"ac1\",\"description\":\"say hi\"}}]}}"}}}}]}},"finish_reason":null}}]}}"#
        ),
        None => format!(
            r#"data: {{"id":"r{n}","model":"mock","choices":[{{"index":0,"delta":{{"content":"{REPLY}"}},"finish_reason":null}}]}}"#
        ),
    };
    let finish = if tool_call_id.is_some() {
        "tool_calls"
    } else {
        "stop"
    };
    format!(
        "{reasoning}\n\n{body}\n\n\
         data: {{\"id\":\"r{n}\",\"model\":\"mock\",\"choices\":[{{\"index\":0,\"delta\":{{}},\"finish_reason\":\"{finish}\"}}]}}\n\n\
         data: {{\"id\":\"r{n}\",\"model\":\"mock\",\"choices\":[],\"usage\":{{\"prompt_tokens\":5,\"completion_tokens\":3,\"total_tokens\":8}}}}\n\n\
         data: [DONE]\n\n"
    )
}

/// DeepSeek's real rule (live-probed), as a mock: a request that carries `tools` is refused with
/// HTTP 400 when ANY assistant message lacks the `reasoning_content` key. `""` is accepted.
fn violates_reasoning_rule(raw: &[u8]) -> bool {
    let json = parse(raw).json;
    let has_tools = json["tools"].as_array().is_some_and(|t| !t.is_empty());
    has_tools
        && json["messages"].as_array().is_some_and(|messages| {
            messages
                .iter()
                .any(|m| m["role"] == "assistant" && m["reasoning_content"].as_str().is_none())
        })
}

/// Loopback mock for a three-request thinking tool loop (tool call, tool call, answer). With
/// `enforce` it applies [`violates_reasoning_rule`] to every request.
fn mock_thinking(enforce: bool) -> (String, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let replies = [
            thinking_reply(1, Some("call_1")),
            thinking_reply(2, Some("call_2")),
            thinking_reply(3, None),
        ];
        let mut served = 0usize;
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let Some(raw) = read_request(&mut stream) else {
                continue;
            };
            let refuse = enforce && violates_reasoning_rule(&raw);
            let _ = tx.send(raw);
            let (status, ctype, body) = if refuse {
                (
                    "400 Bad Request",
                    "application/json",
                    r#"{"error":{"message":"The reasoning_content in the thinking mode must be passed back to the API."}}"#.to_string(),
                )
            } else {
                let body = replies[served.min(2)].clone();
                served += 1;
                ("200 OK", "text/event-stream", body)
            };
            let head = format!(
                "HTTP/1.1 {status}\r\ncontent-type: {ctype}\r\n\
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
    mock_status_body(status, r#"{"error":{"message":"Insufficient Balance"}}"#)
}

/// Like [`mock_status`], with the given JSON error body.
fn mock_status_body(status: &'static str, body: &'static str) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            if read_request(&mut stream).is_none() {
                continue;
            }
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

/// T6 + T5 + T4 (DeepSeek): the loop completes; path, bearer, bare model, thinking on.
#[test]
fn deepseek_tool_loop_completes_with_thinking_enabled() {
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
            serde_json::json!({"type": "enabled"})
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
fn opencode_tool_loop_strips_the_prefix_and_enables_thinking() {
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
            serde_json::json!({"type": "enabled"})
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

/// Runs the thinking loop; returns (exit code, stdout, stderr, requests seen).
fn run_thinking_loop(
    tag: &str,
    model: &str,
    key_env: &str,
    base_env: &str,
    enforce: bool,
) -> (Option<i32>, String, String, Vec<Seen>) {
    let sandbox = Sandbox::new(tag);
    let (base, requests) = mock_thinking(enforce);
    let out = sandbox.run(model, &[(key_env, FAKE_KEY), (base_env, &base)]);
    let seen = requests.try_iter().map(|raw| parse(&raw)).collect();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        seen,
    )
}

fn assistant_reasoning(request: &Seen) -> Vec<Option<String>> {
    request.json["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "assistant")
        .map(|m| m["reasoning_content"].as_str().map(str::to_string))
        .collect()
}

/// Thinking T3 + T5: a three-request tool loop against a mock that enforces DeepSeek's
/// `reasoning_content` rule completes, each earlier turn's reasoning is echoed in order, and
/// no reasoning reaches stdout or stderr. Without the echo the second request is a 400.
#[test]
fn thinking_tool_loop_echoes_reasoning_and_never_prints_it() {
    for (tag, model, key_env, base_env) in [
        (
            "thds",
            "deepseek-flash",
            "DEEPSEEK_API_KEY",
            "DEEPSEEK_BASE_URL",
        ),
        (
            "thoc",
            "opencode/deepseek-v4.1-flash",
            "OPENCODE_API_KEY",
            "OPENCODE_BASE_URL",
        ),
    ] {
        let (code, stdout, stderr, seen) = run_thinking_loop(tag, model, key_env, base_env, true);
        assert_eq!(
            code,
            Some(0),
            "{model}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(stdout.contains(REPLY), "{model}: {stdout}");
        assert!(
            !stdout.contains(REASONING_PREFIX) && !stderr.contains(REASONING_PREFIX),
            "{model}: reasoning leaked\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_eq!(seen.len(), 3, "{model}: two tool calls, then the answer");
        for request in &seen {
            assert_eq!(
                request.json["thinking"],
                serde_json::json!({"type": "enabled"})
            );
        }
        assert_eq!(assistant_reasoning(&seen[0]), Vec::<Option<String>>::new());
        assert_eq!(assistant_reasoning(&seen[1]), [Some("think-1".to_string())]);
        assert_eq!(
            assistant_reasoning(&seen[2]),
            [Some("think-1".to_string()), Some("think-2".to_string())]
        );
    }
}

/// The request body DeepSeek would see for `messages` on an echo request with tools.
fn echo_request(messages: &[chela_context::ConversationMessage]) -> Vec<u8> {
    let body = serde_json::json!({
        "tools": [{"type": "function"}],
        "messages": chela_providers::openai::messages_to_openai(None, messages, None, true),
    });
    format!("POST / HTTP/1.1\r\n\r\n{body}").into_bytes()
}

/// A history whose earlier tool-call turn has no Reasoning (a `/model` switch into DeepSeek)
/// is still accepted: it goes out with `reasoning_content: ""`.
#[test]
fn a_turn_without_reasoning_passes_the_deepseek_rule_as_an_empty_string() {
    use chela_context::{ContentBlock, ConversationMessage};
    let messages = vec![
        ConversationMessage::user_text("go"),
        ConversationMessage::assistant(vec![ContentBlock::ToolUse {
            id: "t1".into(),
            name: "bash".into(),
            input: "{}".into(),
        }]),
        ConversationMessage::tool_result("t1", "bash", "ok", false),
    ];
    let raw = echo_request(&messages);
    assert!(!violates_reasoning_rule(&raw));
    assert_eq!(
        parse_loose(&raw)["messages"][1]["reasoning_content"],
        serde_json::json!("")
    );
}

/// Echo invariant (not compaction itself; see the kernel's `summarising_drops_...` test): after
/// messages are dropped and Reasoning blocks are gone, every assistant message still carries the
/// key, so the request passes DeepSeek's rule.
#[test]
fn the_echo_gives_every_assistant_message_the_key_even_after_reasoning_is_gone() {
    use chela_context::{ContentBlock, ConversationMessage};
    let mut messages = Vec::new();
    for i in 0..8 {
        messages.push(ConversationMessage::user_text("x".repeat(4_000)));
        messages.push(ConversationMessage::assistant(vec![
            ContentBlock::Reasoning {
                text: format!("think-{i}"),
            },
            ContentBlock::ToolUse {
                id: format!("t{i}"),
                name: "bash".into(),
                input: "{}".into(),
            },
        ]));
        messages.push(ConversationMessage::tool_result(
            format!("t{i}"),
            "bash",
            "ok",
            false,
        ));
    }
    let mut kept = chela_context::compaction::compact(&messages, 3_000, 4, true);
    let _ = chela_context::compaction::drop_unmatched_results(&mut kept);
    assert!(kept.len() < messages.len());
    assert!(!violates_reasoning_rule(&echo_request(&kept)));
    for message in &mut kept {
        message
            .blocks
            .retain(|b| !matches!(b, ContentBlock::Reasoning { .. }));
    }
    assert!(!violates_reasoning_rule(&echo_request(&kept)));
}

fn parse_loose(raw: &[u8]) -> serde_json::Value {
    parse(raw).json
}

/// Thinking T4: a provider that streams `reasoning_content` but is not a thinking request
/// (GLM, an OpenCode non-DeepSeek id) never gets it echoed, and never a `thinking` key.
#[test]
fn reasoning_is_never_echoed_to_other_chat_providers() {
    for (tag, model, key_env, base_env) in [
        ("isglm", "glm-5.2", "GLM_API_KEY", "GLM_BASE_URL"),
        (
            "isoc",
            "opencode/gpt-5.5",
            "OPENCODE_API_KEY",
            "OPENCODE_BASE_URL",
        ),
    ] {
        let (code, stdout, stderr, seen) = run_thinking_loop(tag, model, key_env, base_env, false);
        assert_eq!(
            code,
            Some(0),
            "{model}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(stdout.contains(REPLY) && !stdout.contains(REASONING_PREFIX));
        assert_eq!(seen.len(), 3, "{model}");
        for request in &seen {
            let body = request.json.to_string();
            assert!(!body.contains("reasoning_content"), "{model}: {body}");
            assert!(!body.contains(REASONING_PREFIX), "{model}: {body}");
            assert!(request.json.get("thinking").is_none(), "{model}: {body}");
        }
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

/// chela#1309: an OpenAI-shaped 404 `model_not_found` reaches the stream-json turn-failure
/// `error` event as the typed `model_unavailable` class, and the run exits 1.
#[test]
fn model_not_found_turn_error_carries_class() {
    let sandbox = Sandbox::new("404model");
    let base = mock_status_body(
        "404 Not Found",
        r#"{"error":{"message":"The model `x` does not exist","type":"invalid_request_error","code":"model_not_found"}}"#,
    );
    let out = sandbox.run(
        "opencode/x",
        &[("OPENCODE_API_KEY", FAKE_KEY), ("OPENCODE_BASE_URL", &base)],
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let classes: Vec<serde_json::Value> = stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|event| event["type"] == "error")
        // `ErrorClass` is flattened into the event: `kind` + `retryable` at top level.
        .map(|event| serde_json::json!({"kind": event["kind"], "retryable": event["retryable"]}))
        .collect();
    assert_eq!(
        classes,
        [serde_json::json!({"kind": "model_unavailable", "retryable": false})],
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(out.status.code(), Some(1), "stderr:\n{stderr}");
}

/// chela#463 (review round 1): the `Cost` and `Context` rows of the stream-json `/status`
/// reply are the session's own: unknown before the first turn, and the turn's spend and
/// context use after it.
#[test]
fn stream_json_status_shows_the_cost_and_context_of_the_session() {
    // One priced answer: the model named as the session's, so the call has a price.
    const ANSWER: &str = concat!(
        r#"data: {"id":"c9","model":"deepseek-flash","choices":[{"index":0,"delta":{"role":"assistant","content":"loop finished ok"},"finish_reason":null}]}"#,
        "\n\n",
        r#"data: {"id":"c9","model":"deepseek-flash","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#,
        "\n\n",
        r#"data: {"id":"c9","model":"deepseek-flash","choices":[],"usage":{"prompt_tokens":9000,"completion_tokens":400,"total_tokens":9400}}"#,
        "\n\ndata: [DONE]\n\n",
    );
    let sandbox = Sandbox::new("463status");
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let base = format!(
        "http://127.0.0.1:{}/v1",
        listener.local_addr().unwrap().port()
    );
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            if read_request(&mut stream).is_none() {
                continue;
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n",
                ANSWER.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(ANSWER.as_bytes());
        }
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(["--interactive", "--output-format", "stream-json"])
        .current_dir(sandbox.0.join("cwd"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", sandbox.0.join("home"))
        .env("CHELA_HOME", sandbox.0.join("chela-home"))
        .env("TMPDIR", sandbox.0.join("tmp"))
        .env("CHELA_MODEL", "deepseek-flash")
        .env("NO_PROXY", "127.0.0.1")
        .env("DEEPSEEK_API_KEY", FAKE_KEY)
        .env("DEEPSEEK_BASE_URL", &base)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn chela");
    // Stdin ends after the three lines, so the session ends by itself.
    let mut stdin = child.stdin.take().expect("stdin");
    stdin.write_all(b"/status\nhi\n/status\n").expect("write");
    drop(stdin);
    let out = child.wait_with_output().expect("wait");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let status: Vec<Vec<String>> = stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|event| event["type"] == "command_reply" && event["command"] == "status")
        .map(|event| {
            let lines = event["lines"].as_array().expect("lines").iter();
            lines
                .map(|l| l.as_str().expect("text").to_string())
                .collect()
        })
        .collect();
    assert_eq!(status.len(), 2, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains(REPLY), "the turn ran:\n{stdout}\n{stderr}");
    let row = |reply: &[String], name: &str| {
        let found = reply.iter().find(|l| l.trim_start().starts_with(name));
        found
            .unwrap_or_else(|| panic!("no {name} row in {reply:?}"))
            .clone()
    };
    assert_eq!(row(&status[0], "Cost"), "  Cost       n/a");
    assert_eq!(row(&status[0], "Context"), "  Context    ? used");
    let cost = row(&status[1], "Cost");
    assert!(cost.starts_with("  Cost       $"), "{cost:?}\n{stdout}");
    assert_eq!(row(&status[1], "Context"), "  Context    1% used");
}

/// chela#464: a JSON error body reaches a person as its message, not as raw JSON, in both
/// output formats. The message is read from the line the redactor has already masked, so a
/// registered secret value that lies across the 300-character cut is a marker, never a part
/// of the value; and a message spelled with JSON escapes is shown as it was before (the
/// whole body, escapes as text), because decoding it would show what the redactor never saw.
#[test]
fn a_json_error_body_is_shown_as_its_message_after_redaction() {
    const KEY: &str = "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUv";
    const SECRET: &str = "QaSyntheticBlueCedar7174QaSyntheticMaple";
    const PLAIN: &str = concat!(
        r#"{"error":{"message":"The 'some-model' model is not supported with this account.","#,
        r#""type":"invalid_request_error","param":"sk-ant-api03-AbCdEfGhIjKlMnOpQrStUv","code":null}}"#
    );
    // The registered value starts at character 280 of the message; the cut is at 300.
    const ACROSS_THE_CUT: &str = concat!(
        r#"{"error":{"message":""#,
        "pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad pad ",
        "QaSyntheticBlueCedar7174QaSyntheticMaple and then some more words after the value",
        r#"","type":"invalid_request_error"}}"#
    );
    const ESCAPED: &str = concat!(
        r#"{"error":{"message":"bad\r\nrequest \u001b[2J\u0007 zero\u200dwidth key "#,
        r#"sk-ant-api03-AbCdEfGhIjKlMnOpQrStUv end","type":"invalid_request_error"}}"#
    );
    const HEAD: &str = "deepseek returned 400 Bad Request: ";
    for format in ["stream-json", "text"] {
        for (name, body) in [
            ("plain", PLAIN),
            ("cut", ACROSS_THE_CUT),
            ("escaped", ESCAPED),
        ] {
            let sandbox = Sandbox::new(&format!("464{format}{name}"));
            let config = sandbox.0.join("home/.config/chela");
            std::fs::create_dir_all(&config).expect("config dir");
            let env_file = sandbox.0.join("home/secrets.env");
            std::fs::write(&env_file, format!("MY_KEY={SECRET}\n")).expect("env file");
            let secrets = serde_json::json!({
                "sources": [{ "path": env_file, "format": "dotenv" }],
                "secret_dirs": [],
            });
            std::fs::write(config.join("secrets.json"), secrets.to_string()).expect("secrets");
            let base = mock_status_body("400 Bad Request", body);
            let out = sandbox.run_args(
                "deepseek-flash",
                &["--output-format", format],
                &[("DEEPSEEK_API_KEY", FAKE_KEY), ("DEEPSEEK_BASE_URL", &base)],
            );
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            let all = format!("{stdout}\n{stderr}");
            let case = format!("{format} {name}");
            assert_eq!(out.status.code(), Some(1), "{case}:\n{all}");
            assert!(
                !all.contains(KEY) && !all.contains("AbCdEfGh"),
                "{case}: key shown:\n{all}"
            );
            // No run of eight characters of the registered value, anywhere.
            for part in SECRET.as_bytes().windows(8) {
                let part = std::str::from_utf8(part).unwrap();
                assert!(!all.contains(part), "{case}: {part} shown:\n{all}");
            }
            assert!(
                !all.contains(['\u{1b}', '\u{7}', '\u{200d}']),
                "{case}: {all:?}"
            );
            // The error line: the `error` event's message, or the `✗` line of text mode.
            let lines: Vec<String> = if format == "stream-json" {
                stdout
                    .lines()
                    .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                    .filter(|event| event["type"] == "error")
                    .map(|event| event["message"].as_str().expect("message").to_string())
                    .collect()
            } else {
                let shown = all.lines().filter(|line| line.contains(HEAD));
                shown.map(str::to_string).collect()
            };
            assert!(!lines.is_empty(), "{case}: no error line:\n{all}");
            for line in lines {
                let at = line.find(HEAD).unwrap_or_else(|| panic!("{case}: {line}"));
                let message = &line[at + HEAD.len()..];
                match name {
                    "plain" => assert_eq!(
                        message, "The 'some-model' model is not supported with this account.",
                        "{case}"
                    ),
                    "cut" => {
                        assert!(message.starts_with("pad pad pad"), "{case}: {message}");
                        assert!(
                            message.ends_with("pad [REDACTED:MY_KEY] an…"),
                            "{case}: {message}"
                        );
                        assert_eq!(message.chars().count(), 301, "{case}: {message}");
                    }
                    _ => {
                        // As before this change: the body, its escapes as text, the key masked.
                        assert!(
                            message.starts_with(r#"{"error":{"message":"bad"#),
                            "{case}: {message}"
                        );
                        assert!(
                            message.contains(r"\u001b[2J\u0007 zero\u200dwidth"),
                            "{case}: {message}"
                        );
                        assert!(message.contains("[REDACTED:"), "{case}: {message}");
                    }
                }
            }
        }
    }
}

/// chela#1192 K6: the flag and its env alias reach the real request's system prompt (cwd file
/// only); without either, the user-scope and parent files are there too (positive control).
#[test]
fn no_user_instructions_keeps_only_cwd_files_in_the_prompt() {
    for (tag, extra, alias, wide) in [
        ("k6full", &[][..], false, true),
        ("k6flag", &["--no-user-instructions"][..], false, false),
        ("k6env", &[][..], true, false),
    ] {
        let sandbox = Sandbox::new(tag);
        std::fs::create_dir_all(sandbox.0.join("home/.claude")).expect("mkdir");
        std::fs::write(sandbox.0.join("home/.claude/CLAUDE.md"), "USER-SCOPE-K6").expect("w");
        std::fs::write(sandbox.0.join("CLAUDE.md"), "PARENT-K6").expect("write parent");
        std::fs::write(sandbox.0.join("cwd/CLAUDE.md"), "CWD-K6").expect("write cwd");
        let (base, requests) = mock_chat();
        let mut env = vec![
            ("DEEPSEEK_API_KEY", FAKE_KEY),
            ("DEEPSEEK_BASE_URL", base.as_str()),
        ];
        if alias {
            env.push(("CHELA_NO_USER_INSTRUCTIONS", "1"));
        }
        let out = sandbox.run_args("deepseek-flash", extra, &env);
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(0), "{tag}: stderr:\n{stderr}");
        let raw = requests.try_iter().next().expect("a provider request");
        let first = String::from_utf8_lossy(&raw).into_owned();
        assert!(first.contains("CWD-K6"), "{tag}: cwd file missing");
        assert_eq!(
            first.contains("USER-SCOPE-K6"),
            wide,
            "{tag}: user-scope file"
        );
        assert_eq!(first.contains("PARENT-K6"), wide, "{tag}: parent file");
    }
}

/// chela#1296 (tester r2): an attempt that drops a malformed chunk and then ends in a stream
/// error still reaches stream-json as one `provider_warning` per attempt (every retry is its
/// own call), and the turn failure is unchanged.
#[test]
fn a_malformed_chunk_before_a_stream_error_still_warns_once_per_attempt() {
    const SSE: &str =
        "data: {\"id\":\"malformed\"}\n\ndata: {\"error\":{\"type\":\"x\",\"message\":\"m\"}}\n\n";
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let base = format!(
        "http://127.0.0.1:{}/v1",
        listener.local_addr().unwrap().port()
    );
    let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = served.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            if read_request(&mut stream).is_none() {
                continue;
            }
            count.fetch_add(1, Ordering::SeqCst);
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n",
                SSE.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(SSE.as_bytes());
        }
    });
    let sandbox = Sandbox::new("1296err");
    let out = sandbox.run(
        "deepseek-flash",
        &[("DEEPSEEK_API_KEY", FAKE_KEY), ("DEEPSEEK_BASE_URL", &base)],
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let events: Vec<serde_json::Value> = stdout
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    let warnings: Vec<&serde_json::Value> = events
        .iter()
        .filter(|e| e["code"] == "provider_warning")
        .map(|e| &e["message"])
        .collect();
    let attempts = served.load(Ordering::SeqCst);
    assert!(attempts >= 1, "{stdout}");
    let expected = "deepseek: skipped 1 malformed stream chunk(s) with no choices, usage or error";
    assert_eq!(
        warnings,
        vec![&serde_json::json!(expected); attempts],
        "{stdout}"
    );
    let failed: Vec<&serde_json::Value> = events
        .iter()
        .filter(|e| e["type"] == "error" && e["fatal"] == true)
        .collect();
    assert_eq!(failed.len(), 1, "{stdout}");
    assert!(
        failed[0]["message"]
            .as_str()
            .unwrap_or("")
            .contains("stream error (x): m"),
        "{stdout}"
    );
    assert_eq!(out.status.code(), Some(1), "{stdout}");
}

/// A saved session reloaded from disk and the request built from it.
fn reload(session: &chela_context::Session, tag: &str) -> Vec<chela_context::ConversationMessage> {
    let path = std::env::temp_dir().join(format!("chela-ds-{tag}-{}.json", std::process::id()));
    session.save_to_path(&path).expect("save session");
    let loaded = chela_context::Session::load_from_path(&path).expect("load session");
    let _ = std::fs::remove_file(&path);
    loaded.messages
}

/// M2: a session saved with a `Reasoning` block and reloaded echoes it as `reasoning_content`
/// when the tool loop it belongs to is still open (the next request follows the tool result).
/// Once a NEW user message follows, that loop is closed and the same block goes out as `""`;
/// both bodies pass DeepSeek's rule, and the stored text never leaks into the closed one.
#[test]
fn a_reloaded_session_echoes_stored_reasoning_only_while_its_loop_is_open() {
    use chela_context::{ContentBlock, ConversationMessage, Session};
    let mut session = Session::new();
    session.push(ConversationMessage::user_text("go"));
    session.push(ConversationMessage::assistant(vec![
        ContentBlock::Reasoning {
            text: "stored-think".into(),
        },
        ContentBlock::ToolUse {
            id: "t1".into(),
            name: "bash".into(),
            input: "{}".into(),
        },
    ]));
    session.push(ConversationMessage::tool_result("t1", "bash", "ok", false));

    let open = reload(&session, "m2-open");
    let raw = echo_request(&open);
    assert!(!violates_reasoning_rule(&raw));
    assert_eq!(
        parse_loose(&raw)["messages"][1]["reasoning_content"],
        serde_json::json!("stored-think")
    );

    session.push(ConversationMessage::user_text("next question"));
    let closed = reload(&session, "m2-closed");
    let raw = echo_request(&closed);
    assert!(!violates_reasoning_rule(&raw));
    assert_eq!(
        parse_loose(&raw)["messages"][1]["reasoning_content"],
        serde_json::json!("")
    );
    assert!(!String::from_utf8_lossy(&raw).contains("stored-think"));
}
