//! chela#545: the `chela --self-test` exit-code contract, driven through the real binary.
//!
//! - exit 0 when the three checks pass (against a loopback mock of the Anthropic API that
//!   answers the echo task with a `bash` tool call and then a text reply);
//! - exit 1 with per-check detail on stderr when the provider is unavailable or hangs;
//! - the whole run finishes inside 30 s and leaves nothing behind.
//!
//! Every fixture directory lives under a `std::env::temp_dir()` root created by this test —
//! never inside the repository tree — and the binary's HOME / CHELA_HOME / TMPDIR / cwd all
//! point into it, so "nothing left on disk" is asserted by listing that root afterwards.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const TOOL_USE_SSE: &str = concat!(
    "event: message_start\n",
    r#"data: {"type":"message_start","message":{"id":"m1","type":"message","role":"assistant","content":[],"model":"mock","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":5,"output_tokens":1}}}"#,
    "\n\n",
    "event: content_block_start\n",
    r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"bash","input":{}}}"#,
    "\n\n",
    "event: content_block_delta\n",
    r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"command\": \"echo test\"}"}}"#,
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

const TEXT_SSE: &str = concat!(
    "event: message_start\n",
    r#"data: {"type":"message_start","message":{"id":"m2","type":"message","role":"assistant","content":[],"model":"mock","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":9,"output_tokens":1}}}"#,
    "\n\n",
    "event: content_block_start\n",
    r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
    "\n\n",
    "event: content_block_delta\n",
    r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"test"}}"#,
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

/// Fresh sandbox under the OS temp dir: HOME, CHELA_HOME, TMPDIR and the cwd, all empty.
struct Sandbox(PathBuf);

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("chela-545-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["home", "chela-home", "tmp", "cwd"] {
            std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
        }
        Self(root)
    }

    fn entries(&self) -> Vec<String> {
        fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).expect("read_dir").flatten() {
                let path = entry.path();
                out.push(path.strip_prefix(root).unwrap().display().to_string());
                if path.is_dir() {
                    walk(&path, root, out);
                }
            }
        }
        let mut out = Vec::new();
        for sub in ["home", "chela-home", "tmp", "cwd"] {
            walk(&self.0.join(sub), &self.0.join(sub), &mut out);
        }
        out
    }

    fn run(&self, base_url: Option<&str>) -> (Output, Duration) {
        self.run_with(base_url, &[])
    }

    fn run_with(&self, base_url: Option<&str>, extra_env: &[(&str, &Path)]) -> (Output, Duration) {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
        cmd.arg("--self-test")
            .current_dir(self.0.join("cwd"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.0.join("home"))
            .env("CHELA_HOME", self.0.join("chela-home"))
            .env("TMPDIR", self.0.join("tmp"));
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        if let Some(url) = base_url {
            cmd.env("CHELA_MODEL", "claude-opus-5")
                .env("ANTHROPIC_API_KEY", "sk-ant-mock")
                .env("ANTHROPIC_BASE_URL", url);
        }
        let start = Instant::now();
        let out = cmd.output().expect("spawn chela --self-test");
        (out, start.elapsed())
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
    /// Tool call first, then a text reply once a `tool_result` comes back.
    Echo,
    /// Accepts connections and never answers.
    Hang,
    /// Always answers with text and never calls a tool.
    TextOnly,
}

/// Loopback Anthropic mock.
fn mock_provider(mode: Mode) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let Some(body) = read_request(&mut stream) else {
                    return;
                };
                if mode == Mode::Hang {
                    std::thread::sleep(Duration::from_secs(120));
                    return;
                }
                let sse = if mode == Mode::TextOnly || body.contains(r#""type":"tool_result""#) {
                    TEXT_SSE
                } else {
                    TOOL_USE_SSE
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{sse}"
                );
            });
        }
    });
    url
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

// AC1 + AC2 (exit 0) + AC3 + AC4, end to end through the binary.
#[test]
fn passes_with_exit_zero_and_leaves_nothing_behind() {
    let sandbox = Sandbox::new("pass");
    let (out, took) = sandbox.run(Some(&mock_provider(Mode::Echo)));
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
    for name in ["/model", "/status", "echo task"] {
        assert!(err.contains(&format!("PASS {name}")), "stderr:\n{err}");
    }
    assert!(took < Duration::from_secs(30), "took {took:?}");
    assert_eq!(sandbox.entries(), Vec::<String>::new(), "left files behind");
    // The contract is stderr-only: the verdict never leaks onto stdout.
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("self-test:"),
        "verdict on stdout"
    );
}

// AC2 (exit 1, details on stderr) + design note: no credentials → clear failure, no hang.
#[test]
fn provider_unavailable_exits_one_with_detail() {
    let sandbox = Sandbox::new("nocred");
    let (out, took) = sandbox.run(None);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "stderr:\n{err}");
    assert!(
        err.contains("FAIL startup: provider unavailable"),
        "stderr:\n{err}"
    );
    assert!(err.contains("self-test: FAILED"), "stderr:\n{err}");
    assert!(took < Duration::from_secs(30), "took {took:?}");
    assert_eq!(sandbox.entries(), Vec::<String>::new(), "left files behind");
}

// AC3: a provider that accepts the request and never answers is cut off, not waited on.
#[test]
fn hung_provider_is_cut_off_inside_thirty_seconds() {
    let sandbox = Sandbox::new("hang");
    let (out, took) = sandbox.run(Some(&mock_provider(Mode::Hang)));
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "stderr:\n{err}");
    assert!(
        err.contains("FAIL self-test: timed out after 25s"),
        "stderr:\n{err}"
    );
    assert!(took >= Duration::from_secs(24), "cut off early: {took:?}");
    assert!(took < Duration::from_secs(30), "took {took:?}");
    assert_eq!(sandbox.entries(), Vec::<String>::new(), "left files behind");
}

#[test]
fn extra_arguments_are_a_usage_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(["--self-test", "-p", "hi"])
        .output()
        .expect("spawn");
    assert_ne!(out.status.code(), Some(0));
    assert!(stderr(&out).contains("--self-test takes no other arguments"));
}

// AC1 + AC2: a run where /model and /status pass but the echo task does not is exit 1, and the
// report names exactly the failing check.
#[test]
fn model_without_tool_call_fails_only_the_echo_check() {
    let sandbox = Sandbox::new("notool");
    let (out, _) = sandbox.run(Some(&mock_provider(Mode::TextOnly)));
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "stderr:\n{err}");
    assert!(
        err.contains("PASS /model") && err.contains("PASS /status"),
        "stderr:\n{err}"
    );
    assert!(
        err.contains("FAIL echo task: model answered without making a `bash` tool call"),
        "stderr:\n{err}"
    );
    assert_eq!(sandbox.entries(), Vec::<String>::new(), "left files behind");
}

// AC4: a configured MCP server is never started, and the event-log / store env overrides
// cannot steer writes outside the scratch dir.
#[test]
fn configured_mcp_server_is_never_started_and_env_overrides_are_neutralised() {
    let sandbox = Sandbox::new("nomcp");
    let marker = sandbox.0.join("mcp-started");
    let outside_store = sandbox.0.join("outside-store");
    let config = format!(
        r#"{{"mcp_servers":{{"probe":{{"command":"/bin/sh","args":["-c","touch {}; sleep 30"]}}}}}}"#,
        marker.display()
    );
    std::fs::write(sandbox.0.join("chela-home/config.json"), config).expect("write config");
    let (out, _) = sandbox.run_with(
        Some(&mock_provider(Mode::Echo)),
        &[("CHELA_STORE_DIR", &outside_store)],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
    assert!(!marker.exists(), "the MCP server was started");
    assert!(!outside_store.exists(), "CHELA_STORE_DIR was honoured");
    assert_eq!(sandbox.entries(), vec!["config.json".to_string()]);
}
