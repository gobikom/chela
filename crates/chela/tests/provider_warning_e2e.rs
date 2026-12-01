//! chela#1000 (T-W2): one provider warning on the main turn is reported once.
//!
//! The real binary runs one turn against a loopback mock of the ChatGPT Codex
//! backend whose stream carries one frame the parser warns about (not JSON) and
//! then completes normally. In text mode stderr carries exactly one line for
//! that warning — the observer's — and none from the provider's parser; in
//! stream-json mode the warning is an `error` event with `fatal: false`.
//! Fixtures are synthetic: the stored token is a fake, the mock is loopback.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const WARNING: &str = "discarding non-JSON SSE frame";

/// One frame that is not JSON, then a normal text reply and its completion.
const STREAM: &str = concat!(
    "event: response.output_text.delta\n",
    "data: {not json\n\n",
    "event: response.output_text.delta\n",
    r#"data: {"type":"response.output_text.delta","delta":"all good"}"#,
    "\n\n",
    "event: response.completed\n",
    r#"data: {"type":"response.completed","response":{"usage":{"input_tokens":5,"output_tokens":2}}}"#,
    "\n\n",
);

/// Fresh sandbox under the OS temp dir with a stored (fake) codex login.
struct Sandbox(PathBuf);

impl Sandbox {
    fn new(tag: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("chela-1000-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["home", "chela-home/codex-auth", "tmp", "cwd"] {
            std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
        }
        let auth_dir = root.join("chela-home/codex-auth");
        std::fs::set_permissions(&auth_dir, std::fs::Permissions::from_mode(0o700))
            .expect("private auth dir");
        let auth = auth_dir.join("default.json");
        let far_future = 4_102_444_800_i64; // 2100-01-01: never refreshed in a test
        std::fs::write(
            &auth,
            format!(
                r#"{{"access_token":"fake-access-token","refresh_token":"fake-refresh-token","expires_at":{far_future},"account_id":"fake-account"}}"#
            ),
        )
        .expect("write the fake login");
        std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o600))
            .expect("private auth file");
        Self(root)
    }

    fn run(&self, base_url: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(args)
            .current_dir(self.0.join("cwd"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.0.join("home"))
            .env("CHELA_HOME", self.0.join("chela-home"))
            .env("TMPDIR", self.0.join("tmp"))
            .env("CHELA_MODEL", "chatgpt-codex/gpt-5.5")
            .env("CHATGPT_CODEX_BASE_URL", base_url)
            .env("NO_PROXY", "127.0.0.1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("run chela")
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Drain one HTTP request (headers + Content-Length body).
fn read_request(stream: &mut TcpStream) -> Option<()> {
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
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    while buf.len() < head_end + length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    Some(())
}

/// A loopback mock that answers every request with [`STREAM`].
fn mock_codex() -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                if read_request(&mut stream).is_none() {
                    return;
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n",
                    STREAM.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(STREAM.as_bytes());
            });
        }
    });
    url
}

/// Text mode: the warning is on stderr once, written by the observer; the
/// provider's own `[chatgpt-codex] warning:` line for it is gone.
/// Perturbation: let the parser write its line again and stderr carries two.
#[test]
fn text_mode_reports_a_main_turn_provider_warning_exactly_once() {
    let sandbox = Sandbox::new("text");
    let out = sandbox.run(&mock_codex(), &["-p", "hi", "--output-format", "text"]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{err}"
    );
    assert!(
        stdout.contains("all good"),
        "the reply still arrives: {stdout}"
    );
    let lines: Vec<&str> = err.lines().filter(|l| l.contains(WARNING)).collect();
    assert_eq!(
        lines.len(),
        1,
        "one stderr line per warning; stderr:\n{err}"
    );
    assert!(
        lines[0].starts_with("[chela] provider warning:"),
        "the one writer is the observer: {}",
        lines[0]
    );
}

/// stream-json mode: the same warning is an `error` event marked non-fatal,
/// and the turn still ends normally.
#[test]
fn stream_json_mode_reports_the_warning_as_a_non_fatal_error_event() {
    let sandbox = Sandbox::new("json");
    let out = sandbox.run(
        &mock_codex(),
        &["-p", "hi", "--output-format", "stream-json"],
    );
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
    let events: Vec<serde_json::Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    let warnings: Vec<&serde_json::Value> = events
        .iter()
        .filter(|e| e["type"] == "error" && e["code"] == "provider_warning")
        .collect();
    assert_eq!(warnings.len(), 1, "events: {events:?}\nstderr:\n{err}");
    assert_eq!(warnings[0]["fatal"], false, "{}", warnings[0]);
    assert!(
        warnings[0].to_string().contains(WARNING),
        "the event carries the warning text: {}",
        warnings[0]
    );
}
