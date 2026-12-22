//! chela#308: a one-shot `-p` run whose turn ends with the `done` tool must show the
//! `done` summary in `--output-format text`, as `stream-json` and `--result` already do.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Command, Stdio};

const MARK: &str = "FINAL-308-MARK";

/// A realistic closing summary: long and multi-line, so a folded tool-call line cannot show it.
fn summary() -> String {
    format!(
        "Line one of the closing report explains what was changed in detail.\n{}\n{MARK}",
        "More closing detail that a one-line tool call preview would fold away. ".repeat(12)
    )
}

fn done_stream(with_text: Option<&str>) -> String {
    let input = serde_json::json!({"summary": summary()}).to_string();
    let mut idx = 0;
    let mut body = String::new();
    if let Some(t) = with_text {
        body.push_str(&format!(
            "event: content_block_start\ndata: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"text\",\"text\":\"\"}}}}\n\n\
             event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"{t}\"}}}}\n\n\
             event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n"
        ));
        idx = 1;
    }
    let delta = serde_json::json!({"type": "input_json_delta", "partial_json": input});
    format!(
        "event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"id\":\"m\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-opus-5\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{{\"input_tokens\":10,\"output_tokens\":5}}}}}}\n\n\
         {body}\
         event: content_block_start\ndata: {{\"type\":\"content_block_start\",\"index\":{idx},\"content_block\":{{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"done\",\"input\":{{}}}}}}\n\n\
         event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":{idx},\"delta\":{delta}}}\n\n\
         event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":{idx}}}\n\n\
         event: message_delta\ndata: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"tool_use\",\"stop_sequence\":null}},\"usage\":{{\"input_tokens\":10,\"output_tokens\":5}}}}\n\n\
         event: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
    )
}

/// Runs `chela -p x --output-format <format>` against a mock answering `body`; returns stdout.
fn run(format: &str, body: String, tag: &str) -> (String, String) {
    let root = std::env::temp_dir().join(format!("chela-308-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for sub in ["home", "chela-home", "tmp", "cwd"] {
        let dir = root.join(sub);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
            let end = loop {
                match stream.read(&mut chunk) {
                    Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                    _ => break None,
                }
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(p + 4);
                }
            };
            let Some(end) = end else { continue };
            let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            while buf.len() < end + len {
                match stream.read(&mut chunk) {
                    Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{body}"
            );
        }
    });
    let out = Command::new(env!("CARGO_BIN_EXE_chela"))
        .env_clear()
        .args([
            "-p",
            "x",
            "--output-format",
            format,
            "--policy",
            "allow-all",
        ])
        .current_dir(root.join("cwd"))
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("chela-home"))
        .env("TMPDIR", root.join("tmp"))
        .env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .env("ANTHROPIC_BASE_URL", url)
        .env("CHELA_AUTH_BACKOFF_SECS", "0,0,0")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&root);
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn stream_json_control_carries_the_done_summary() {
    let (stdout, stderr) = run("stream-json", done_stream(None), "control");
    assert!(
        stdout.contains(MARK),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[test]
fn text_mode_prints_a_done_only_summary() {
    let (stdout, stderr) = run("text", done_stream(None), "done-only");
    assert!(
        stdout.contains(MARK),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[test]
fn text_mode_prints_text_sent_together_with_done() {
    // Case (b) probe: the closing text arrives as a text block next to the `done` call.
    let (stdout, stderr) = run(
        "text",
        done_stream(Some("CLOSING-308-TEXT")),
        "text-plus-done",
    );
    assert!(
        stdout.contains("CLOSING-308-TEXT"),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
}
