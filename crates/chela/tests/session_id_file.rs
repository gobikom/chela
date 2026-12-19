//! chela#43 P6-e2b: the child-side session-id file (`chela -p`). A run that persists a session
//! (`--result` or the proactive lifetime) and has `CHELA_SESSION_ID_FILE` set writes its own
//! session id there once (atomically: temp file 0600 O_NOFOLLOW then hard-link, never
//! following or overwriting an existing path), so the parent `ExecWorker` can mail a stall
//! nudge to that session; the var is taken and removed from the child's env at `main` entry
//! so a grandchild never inherits it. Without the env, or in a run that does not persist,
//! nothing is written. Every fixture lives under a fresh sandbox root.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const MODEL: &str = "claude-opus-5";

/// One Anthropic SSE stream: a single text block, `end_turn`, with usage.
const TEXT_SSE: &str = concat!(
    "event: message_start\n",
    r#"data: {"type":"message_start","message":{"id":"m1","type":"message","role":"assistant","content":[],"model":"mock","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":9,"output_tokens":1}}}"#,
    "\n\n",
    "event: content_block_start\n",
    r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
    "\n\n",
    "event: content_block_delta\n",
    r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"done"}}"#,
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

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("chela-p6e2b-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["home", "chela-home", "tmp", "cwd", "out"] {
            std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
        }
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.join("out"), std::fs::Permissions::from_mode(0o700))
            .expect("private result dir");
        Self(root)
    }

    fn result_path(&self) -> PathBuf {
        self.0.join("out/result.json")
    }

    fn run(&self, args: &[&str], session_id_file: Option<&Path>) -> Output {
        let base_url = mock_provider();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
        cmd.args(args)
            .current_dir(self.0.join("cwd"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.0.join("home"))
            .env("CHELA_HOME", self.0.join("chela-home"))
            .env("TMPDIR", self.0.join("tmp"))
            .env("CHELA_MODEL", MODEL)
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            .env("ANTHROPIC_BASE_URL", &base_url)
            .env("CHELA_AUTH_BACKOFF_SECS", "0,0,0")
            .env("CHELA_EVENT_LOG", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(path) = session_id_file {
            cmd.env("CHELA_SESSION_ID_FILE", path);
        }
        cmd.output().expect("run chela")
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Drain one HTTP request (headers + Content-Length body).
fn read_request(stream: &mut std::net::TcpStream) -> Option<Vec<u8>> {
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
    Some(buf.get(header_end..header_end + len)?.to_vec())
}

/// Loopback Anthropic mock that answers every request with [`TEXT_SSE`].
fn mock_provider() -> String {
    mock_provider_script(vec![TEXT_SSE.to_owned()])
}

/// Loopback Anthropic mock serving `replies` in order (the last repeats).
fn mock_provider_script(replies: Vec<String>) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let replies = std::sync::Arc::new(replies);
    let next = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let replies = std::sync::Arc::clone(&replies);
            let next = std::sync::Arc::clone(&next);
            std::thread::spawn(move || {
                let Some(_request) = read_request(&mut stream) else {
                    return;
                };
                let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let reply = &replies[i.min(replies.len() - 1)];
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{reply}"
                );
            });
        }
    });
    url
}

/// One Anthropic SSE stream that asks the `bash` tool to run `command`.
fn tool_call_sse(command: &str) -> String {
    let delta = serde_json::json!({
        "type": "input_json_delta",
        "partial_json": serde_json::json!({"command": command}).to_string(),
    });
    concat!(
        "event: message_start\n",
        r#"data: {"type":"message_start","message":{"id":"m1","type":"message","role":"assistant","content":[],"model":"mock","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":1200,"output_tokens":40,"cache_creation_input_tokens":800,"cache_read_input_tokens":0}}}"#,
        "\n\n",
        "event: content_block_start\n",
        r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"bash","input":{}}}"#,
        "\n\n",
        "event: content_block_delta\n",
        r#"data: {"type":"content_block_delta","index":0,"delta":__DELTA__}"#,
        "\n\n",
        "event: content_block_stop\n",
        r#"data: {"type":"content_block_stop","index":0}"#,
        "\n\n",
        "event: message_delta\n",
        r#"data: {"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"input_tokens":1200,"output_tokens":40}}"#,
        "\n\n",
        "event: message_stop\n",
        r#"data: {"type":"message_stop"}"#,
        "\n\n",
    )
    .replace("__DELTA__", &delta.to_string())
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Every session id in the sandbox's `sessions.db`, in insertion order.
fn session_ids(sb: &Sandbox) -> Vec<String> {
    let path = sb.0.join("chela-home/sessions.db");
    let db = rusqlite::Connection::open(&path)
        .unwrap_or_else(|e| panic!("open sessions db {}: {e}", path.display()));
    let mut stmt = db
        .prepare("SELECT id FROM sessions ORDER BY rowid")
        .expect("prepare");
    stmt.query_map([], |r| r.get(0))
        .expect("query")
        .map(Result::unwrap)
        .collect()
}

/// N1 (B1): env unset — no session-id file is written and the run is unchanged.
#[test]
fn p6e2b_n1_child_without_env_writes_no_session_id_file() {
    let sb = Sandbox::new("n1");
    let result = sb.result_path();
    let out = sb.run(&["-p", "hi", "--result", result.to_str().unwrap()], None);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr: {err}");
    assert!(result.exists(), "result persisted: {err}");
    assert_eq!(session_ids(&sb).len(), 1, "one persisted session: {err}");
    assert!(
        !sb.0.join("session-id").exists(),
        "env unset writes no file"
    );
    assert!(
        !err.contains("session id file"),
        "no session-id warning: {err}"
    );
}

/// N2 (B2): env set on a persisting run — the file holds exactly the session id, no newline,
/// mode 0600.
#[test]
fn p6e2b_n2_child_with_env_writes_its_session_id_once_at_0600() {
    let sb = Sandbox::new("n2");
    let result = sb.result_path();
    let path = sb.0.join("session-id");
    let out = sb.run(
        &["-p", "hi", "--result", result.to_str().unwrap()],
        Some(&path),
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr: {err}");
    let ids = session_ids(&sb);
    assert_eq!(ids.len(), 1, "one persisted session: {err}");
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("session-id file {}: {e}; stderr: {err}", path.display()));
    assert_eq!(
        bytes,
        ids[0].as_bytes(),
        "the file holds exactly the session id, no newline"
    );
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&path)
        .expect("session-id metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "mode 0600");
    assert!(
        !sb.0.join("session-id.tmp").exists(),
        "the temporary file is removed after the hard link"
    );
    assert!(
        !err.contains("session id file not written"),
        "no warning on success: {err}"
    );
}

/// N3 (B3): a pre-existing file or symlink is neither overwritten nor followed; one warning
/// names only the io error kind (never the content); the run still exits 0.
#[test]
fn p6e2b_n3_existing_file_or_symlink_is_not_overwritten_and_run_still_succeeds() {
    let sb = Sandbox::new("n3-file");
    let result = sb.result_path();
    let path = sb.0.join("session-id");
    std::fs::write(&path, "keep-me").expect("pre-existing file");
    let out = sb.run(
        &["-p", "hi", "--result", result.to_str().unwrap()],
        Some(&path),
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr: {err}");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "keep-me",
        "existing file untouched"
    );
    let warnings: Vec<&str> = err
        .lines()
        .filter(|l| l.contains("session id file not written"))
        .collect();
    assert_eq!(warnings.len(), 1, "one warning: {err}");
    assert!(
        warnings[0].contains("AlreadyExists"),
        "kind only: {warnings:?}"
    );
    assert!(
        !err.contains("keep-me"),
        "warning never carries the content: {err}"
    );
    assert!(
        !sb.0.join("session-id.tmp").exists(),
        "the temporary file is removed after the refused hard link"
    );

    let sb = Sandbox::new("n3-link");
    let result = sb.result_path();
    let path = sb.0.join("session-id");
    let target = sb.0.join("target-contents");
    std::fs::write(&target, "target-contents").expect("target");
    std::os::unix::fs::symlink(&target, &path).expect("symlink");
    let out = sb.run(
        &["-p", "hi", "--result", result.to_str().unwrap()],
        Some(&path),
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr: {err}");
    assert!(
        std::fs::symlink_metadata(&path)
            .expect("symlink metadata")
            .file_type()
            .is_symlink(),
        "symlink untouched"
    );
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "target-contents",
        "symlink target untouched"
    );
    let warnings: Vec<&str> = err
        .lines()
        .filter(|l| l.contains("session id file not written"))
        .collect();
    assert_eq!(warnings.len(), 1, "one warning: {err}");
    assert!(
        warnings[0].contains("AlreadyExists"),
        "kind only: {warnings:?}"
    );
    assert!(
        !err.contains("target-contents"),
        "warning never carries the content: {err}"
    );
    assert!(
        !sb.0.join("session-id.tmp").exists(),
        "the temporary file is removed after the refused hard link"
    );
}

/// N4 (B4): env set, but the run persists no session (`-p` without `--result` or lifetime) —
/// no file and no session store.
#[test]
fn p6e2b_n4_child_that_does_not_persist_writes_no_file() {
    let sb = Sandbox::new("n4");
    let path = sb.0.join("session-id");
    let out = sb.run(&["-p", "hi"], Some(&path));
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr: {err}");
    assert!(
        !path.exists(),
        "no session-id file for a run that does not persist"
    );
    assert!(
        !sb.0.join("chela-home/sessions.db").exists(),
        "no session store is opened: {err}"
    );
}

/// R1 M1 (child env): the child removes `CHELA_SESSION_ID_FILE` from its own env at startup,
/// so a grandchild (a `bash` tool call) never sees the parent's per-dispatch file path, while
/// the session id itself is still written to that file by the child.
#[test]
fn p6e2b_m1_grandchild_does_not_inherit_the_session_id_file_env() {
    let sb = Sandbox::new("m1");
    let result = sb.result_path();
    let path = sb.0.join("session-id");
    let base_url = mock_provider_script(vec![
        tool_call_sse("printf '%s' \"${CHELA_SESSION_ID_FILE-unset}\" > grandchild-env.txt"),
        TEXT_SSE.to_owned(),
    ]);
    let out = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args([
            "--output-format",
            "stream-json",
            "--policy",
            "allow-all",
            "-p",
            "hi",
            "--result",
            result.to_str().unwrap(),
        ])
        .current_dir(sb.0.join("cwd"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", sb.0.join("home"))
        .env("CHELA_HOME", sb.0.join("chela-home"))
        .env("TMPDIR", sb.0.join("tmp"))
        .env("CHELA_MODEL", MODEL)
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .env("ANTHROPIC_BASE_URL", &base_url)
        .env("CHELA_AUTH_BACKOFF_SECS", "0,0,0")
        .env("CHELA_EVENT_LOG", "0")
        .env("CHELA_SESSION_ID_FILE", &path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run chela");
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr: {err}");
    let seen = std::fs::read_to_string(sb.0.join("cwd/grandchild-env.txt"))
        .unwrap_or_else(|e| panic!("grandchild env file: {e}; stderr: {err}"));
    assert_eq!(
        seen, "unset",
        "a grandchild (bash tool) must not inherit CHELA_SESSION_ID_FILE: {err}"
    );
    let ids = session_ids(&sb);
    assert_eq!(ids.len(), 1, "one persisted session: {err}");
    assert_eq!(
        std::fs::read(&path).unwrap_or_default(),
        ids[0].as_bytes(),
        "the child still wrote its session id to the parent's file"
    );
    assert!(
        !sb.0.join("session-id.tmp").exists(),
        "no temporary file left behind"
    );
}
