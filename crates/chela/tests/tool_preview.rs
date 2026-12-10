//! BUX-3 T-INT1 (chela#1142, #1114 item 3): the tool-result preview end to end. The real
//! binary in text mode, a loopback Anthropic mock that scripts the tool calls, and a
//! secrets config in the scratch HOME. Proves the executor → kernel → observer → renderer
//! wiring: preview rows, the typed `exit N` label with stderr first, and a redacted value.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const BOUND: Duration = Duration::from_secs(30);
const TEXT: [&str; 3] = ["--interactive", "--output-format", "text"];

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

fn tool_call_sse(id: &str, tool: &str, input: &Value) -> String {
    let partial = serde_json::to_string(&input.to_string()).unwrap();
    sse(
        &format!(
            "event: content_block_start\n\
             data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"tool_use\",\"id\":\"{id}\",\"name\":\"{tool}\",\"input\":{{}}}}}}\n\n\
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

fn read_request(stream: &mut TcpStream) -> Option<()> {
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
    Some(())
}

/// Answers the n-th request with `replies[n]` (the last one repeats).
fn mock(replies: Vec<String>) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let replies = Arc::new(replies);
    let next = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let (replies, next) = (Arc::clone(&replies), Arc::clone(&next));
            std::thread::spawn(move || {
                if read_request(&mut stream).is_none() {
                    return;
                }
                let n = next.fetch_add(1, Ordering::SeqCst).min(replies.len() - 1);
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{}",
                    replies[n]
                );
            });
        }
    });
    url
}

/// A scratch root with a HOME whose secrets config loads `secret_env` (dotenv lines).
fn sandbox(name: &str, secret_env: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("chela-bux3-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for dir in ["home/.config/chela", "chela-home", "tmp"] {
        std::fs::create_dir_all(root.join(dir)).expect("sandbox");
    }
    let env_file = root.join("s.env");
    std::fs::write(&env_file, secret_env).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&env_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let config = json!({
        "sources": [{ "path": env_file, "format": "dotenv" }],
        "secret_dirs": [],
    });
    std::fs::write(
        root.join("home/.config/chela/secrets.json"),
        config.to_string(),
    )
    .unwrap();
    root
}

/// Runs the real binary with `mode` (text `--interactive` or stream-json `-p` with `-v`)
/// against the mock at `url`; (stdout, stderr). The scratch root is removed when `last`.
fn run_chela(root: &std::path::Path, url: &str, mode: &[&str], last: bool) -> (String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(mode)
        .args(["--policy", "allow-all"])
        .current_dir(root)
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
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn chela");
    writeln!(child.stdin.take().expect("stdin"), "go").expect("write");
    let deadline = Instant::now() + BOUND;
    while child.try_wait().expect("try_wait").is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("chela did not exit");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let output = child.wait_with_output().expect("output");
    if last {
        let _ = std::fs::remove_dir_all(root);
    }
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn t_int1_preview_rows_exit_label_and_redaction_end_to_end() {
    let root = sandbox("int1", "BUX_SECRET=sekritvalue123456\n");
    std::fs::write(
        root.join("five.txt"),
        "line-1\nline-2\nline-3\nline-4\nline-5\n",
    )
    .unwrap();
    std::fs::write(root.join("k.txt"), "key sekritvalue123456 end\n").unwrap();
    let url = mock(vec![
        tool_call_sse("toolu_1", "bash", &json!({ "command": "cat five.txt" })),
        tool_call_sse(
            "toolu_2",
            "bash",
            &json!({ "command": "echo out; echo boom >&2; exit 3" }),
        ),
        tool_call_sse("toolu_3", "read_file", &json!({ "path": "k.txt" })),
        text_sse("INT1-DONE"),
    ]);
    let (out, err) = run_chela(&root, &url, &TEXT, true);
    assert!(out.contains("INT1-DONE"), "stdout:\n{out}\nstderr:\n{err}");
    for row in [
        "│     line-1",
        "│     line-3",
        "│     +2 lines",
        "│     boom",
    ] {
        assert!(out.lines().any(|l| l == row), "{row}:\n{out}");
    }
    assert!(!out.contains("line-4"), "{out}");
    // The spinner shares a line with the result row on a non-tty stdout.
    let rows: Vec<&str> = out.lines().collect();
    let failed = rows
        .iter()
        .position(|l| l.contains("│  └─ ✗ exit 3 ("))
        .unwrap_or_else(|| panic!("no exit 3 row:\n{out}"));
    assert_eq!(rows[failed + 1..failed + 3], ["│     boom", "│     out"]);
    assert!(out.contains("│     key [REDACTED:BUX_SECRET] end"), "{out}");
    assert!(
        !out.contains("sekrit") && !err.contains("sekrit"),
        "{out}\n{err}"
    );
}

/// BUX-3 tester r2: a contiguous value split by a RAW tab or CR in a real bash result is
/// masked on the preview; no six-char fragment reaches the text run's stdout/stderr, nor
/// the `-v` stderr or the stream-json stdout of a second run.
#[test]
fn t_int2_raw_separator_split_value_is_masked_end_to_end() {
    let secret = "left13right13";
    let root = sandbox("int2", &format!("R2={secret}\n"));
    std::fs::write(root.join("tab.txt"), "a left13\tright13 b\n").unwrap();
    std::fs::write(root.join("cr.txt"), "c left13\rright13 d\n").unwrap();
    let replies = || {
        mock(vec![
            tool_call_sse("toolu_1", "bash", &json!({ "command": "cat tab.txt" })),
            tool_call_sse("toolu_2", "bash", &json!({ "command": "cat cr.txt" })),
            text_sse("INT2-DONE"),
        ])
    };
    let (out, err) = run_chela(&root, &replies(), &TEXT, false);
    assert!(out.contains("INT2-DONE"), "stdout:\n{out}\nstderr:\n{err}");
    for row in ["│     a [REDACTED:R2] b", "│     c [REDACTED:R2] d"] {
        assert!(out.lines().any(|l| l == row), "{row}:\n{out}");
    }
    let (v_out, v_err) = run_chela(
        &root,
        &replies(),
        &["-p", "go", "-v", "--output-format", "stream-json"],
        true,
    );
    // `-v` shows a result's first line (`{` of bash's JSON); the stream-json result holds
    // the marker. The unit tests pin the `-v` line itself.
    assert!(v_err.contains("[result] "), "{v_err}");
    assert!(v_out.contains("a [REDACTED:R2] b"), "{v_out}");
    let chars: Vec<char> = secret.chars().collect();
    for w in chars.windows(6) {
        let frag: String = w.iter().collect();
        for text in [&out, &err, &v_out, &v_err] {
            assert!(!text.contains(&frag), "{frag}:\n{text}");
        }
    }
}
