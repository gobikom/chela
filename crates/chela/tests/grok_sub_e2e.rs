//! chela#1240 (T8): `grok-sub/` one-shot hits a loopback stand-in for cli-chat-proxy.
//!
//! A non-expired fake Grok login is written to `chela-home/grok-auth/default.json`
//! (0600, directory 0700). The binary runs one turn against a loopback mock that
//! records the request and answers with canned Responses SSE. The version lookup
//! is short-circuited by `CHELA_GROK_CLIENT_VERSION` so the test makes no network
//! call. Fixtures are synthetic: every token is an obvious fake.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

const FAKE_ACCESS: &str = "fake-grok-access-token";
const FAKE_REFRESH: &str = "fake-grok-refresh-token";
const REPLY: &str = "grok says hello";

const STREAM: &str = concat!(
    "event: response.output_text.delta\n",
    r#"data: {"type":"response.output_text.delta","delta":"grok says hello"}"#,
    "\n\n",
    "event: response.completed\n",
    r#"data: {"type":"response.completed","response":{"usage":{"input_tokens":3,"output_tokens":3}}}"#,
    "\n\n",
);

/// Fresh sandbox under the OS temp dir with a stored (fake) Grok login.
struct Sandbox(PathBuf);

impl Sandbox {
    fn new(tag: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("chela-1240-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["home", "chela-home/grok-auth", "tmp", "cwd"] {
            std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
        }
        let auth_dir = root.join("chela-home/grok-auth");
        std::fs::set_permissions(&auth_dir, std::fs::Permissions::from_mode(0o700))
            .expect("private auth dir");
        let auth = auth_dir.join("default.json");
        let far_future = 4_102_444_800_i64; // 2100-01-01: never refreshed in a test
        std::fs::write(
            &auth,
            format!(
                r#"{{"access_token":"{FAKE_ACCESS}","refresh_token":"{FAKE_REFRESH}","expires_at":{far_future},"account_id":"fake-account"}}"#
            ),
        )
        .expect("write the fake login");
        std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o600))
            .expect("private auth file");
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&auth_dir), 0o700);
        assert_eq!(mode(&auth), 0o600);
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
            .env("CHELA_MODEL", "grok-sub/grok-4.7")
            .env("GROK_SUB_BASE_URL", base_url)
            .env("CHELA_GROK_CLIENT_VERSION", "1.2.3")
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

/// Drain one HTTP request and return the raw bytes (headers + Content-Length body).
fn read_request(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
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
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(0);
    while buf.len() < head_end + length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    Some(buf)
}

/// A loopback mock that records each request and answers with [`STREAM`].
fn mock_grok() -> (String, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}/responses");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let tx = tx.clone();
            std::thread::spawn(move || {
                let Some(raw) = read_request(&mut stream) else {
                    return;
                };
                let _ = tx.send(raw);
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
    (url, rx)
}

/// `chela -p hi` against the mock: the reply is printed, the request is the Grok
/// wire (identifier, bearer, no Codex account header, `store: false`, bare model),
/// and neither fake token appears on stdout or stderr.
#[test]
fn grok_sub_one_shot_hits_the_proxy_without_leaking_the_token() {
    let sandbox = Sandbox::new("e2e");
    let (url, requests) = mock_grok();
    let out = sandbox.run(&url, &["-p", "hi", "--output-format", "text"]);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains(REPLY),
        "the reply is printed: {stdout}\nstderr:\n{stderr}"
    );
    for secret in [FAKE_ACCESS, FAKE_REFRESH] {
        assert!(
            !stdout.contains(secret) && !stderr.contains(secret),
            "{secret} leaked; stdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    let raw = requests
        .recv_timeout(Duration::from_secs(2))
        .expect("the mock recorded the request");
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .expect("request has a header/body split");
    let head = head.to_ascii_lowercase();
    assert!(head.contains("x-grok-client-identifier: chela"), "{head}");
    assert!(
        head.contains(&format!("authorization: bearer {FAKE_ACCESS}")),
        "authorization header missing the fake bearer"
    );
    assert!(
        !head.contains("chatgpt-account-id"),
        "codex account header must not be sent: {head}"
    );
    let json: serde_json::Value = serde_json::from_str(body).expect("json body");
    assert_eq!(json["store"], false);
    assert_eq!(json["model"], "grok-4.7");
}
