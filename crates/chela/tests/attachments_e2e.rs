//! chela#1330 end to end: a framed session (`--input-format stream-json`) whose
//! `prompt` frames carry `attachments`, against a loopback Anthropic mock that
//! records every request body.
//!
//! Attachments need the human channel (`--approval-channel`), offered on Linux and on a
//! hardened-runtime macOS build, so most tests that run a turn with attachments are
//! Linux-only.
//!
//! Invariants checked against the shipped binary:
//! - A readable text attachment reaches the provider inline, with its header.
//! - A refused attachment (here: a symlink) refuses the WHOLE prompt: exactly one
//!   `error` event with code `attachment_refused`, no provider request, and no
//!   file content in any event.
//! - A prompt without `attachments` reaches the provider exactly as before.
#![cfg(unix)]
// The channel (and with it most tests here) is Linux-only: helpers go unused elsewhere.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[allow(dead_code)]
mod common;

use chela_transport::session_spool::input::{parse_auth_init_line, sign_frame, SessionKey};
use serde_json::{json, Value};

const EVENT_WAIT: Duration = Duration::from_secs(120);
/// A fixed, test-only session key (32 bytes of 0x07, base64).
const KEY_B64: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

fn text_sse() -> String {
    "event: message_start\n\
     data: {\"type\":\"message_start\",\"message\":{\"id\":\"m\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"mock\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":5,\"output_tokens\":1}}}\n\n\
     event: content_block_start\n\
     data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n\
     event: content_block_delta\n\
     data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"done\"}}\n\n\
     event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n\
     event: message_delta\n\
     data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"input_tokens\":5,\"output_tokens\":2}}\n\n\
     event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        .to_string()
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

/// A mock that answers every request with a text turn and keeps each body.
fn mock_provider(bodies: Arc<Mutex<Vec<String>>>) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let bodies = bodies.clone();
            std::thread::spawn(move || {
                let Some(body) = read_request(&mut stream) else {
                    return;
                };
                let refused = body.contains("test-force-provider-failure");
                let refuse_image = body.contains("test-force-image-refusal")
                    && body.contains("\"type\":\"image\"");
                bodies.lock().expect("bodies").push(body);
                if refuse_image {
                    let _ = write!(stream, "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{{\"type\":\"error\",\"error\":{{\"type\":\"invalid_request_error\",\"message\":\"Could not process image\"}}}}");
                    return;
                }
                if refused {
                    let _ = write!(stream, "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{{\"type\":\"error\",\"error\":{{\"type\":\"invalid_request_error\",\"message\":\"Your credit balance is too low to access the Anthropic API.\"}}}}");
                    return;
                }
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{}",
                    text_sse()
                );
            });
        }
    });
    url
}

struct Session {
    child: Child,
    stderr: Arc<Mutex<String>>,
    stdin: Option<ChildStdin>,
    events: Receiver<Value>,
    seen: Vec<Value>,
    key: SessionKey,
    n: u64,
    root: PathBuf,
    bodies: Arc<Mutex<Vec<String>>>,
}

impl Session {
    /// `secret_env`: dotenv lines whose values the redactor must treat as secret.
    fn start(tag: &str, channel: bool, secret_env: Option<&str>) -> Self {
        Self::start_with(tag, channel, secret_env, &[])
    }

    /// `committed`: files written into the session root and committed to a git repo
    /// there BEFORE the kernel starts. The kernel pins the repo at start, and an
    /// attachment passes the same N2 gate as `read_file`: only a file committed at
    /// session start (byte-identical, not ignored) or written by the session is
    /// admitted. Anything created later is untracked, so it is denied.
    fn start_with(
        tag: &str,
        channel: bool,
        secret_env: Option<&str>,
        committed: &[(&str, &[u8])],
    ) -> Self {
        Self::start_args(tag, channel, secret_env, committed, &[])
    }

    fn start_args(
        tag: &str,
        channel: bool,
        secret_env: Option<&str>,
        committed: &[(&str, &[u8])],
        extra_args: &[&str],
    ) -> Self {
        let root =
            std::env::temp_dir().join(format!("chela-1330-e2e-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["home/.config/chela", "chela-home", "tmp"] {
            std::fs::create_dir_all(root.join(dir)).expect("sandbox");
        }
        if let Some(env) = secret_env {
            let file = root.join("chela-home/s.env");
            std::fs::write(&file, env).expect("secret env");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("mode");
            let config =
                json!({"sources": [{"path": file, "format": "dotenv"}], "secret_dirs": []});
            std::fs::write(
                root.join("home/.config/chela/secrets.json"),
                config.to_string(),
            )
            .expect("secrets config");
        }
        std::fs::write(root.join("chela-home/config.json"), "{}").expect("config");
        // The session root is the process cwd, which the kernel reports canonical.
        let root = root.canonicalize().expect("canonical root");
        if !committed.is_empty() {
            for (name, bytes) in committed {
                std::fs::write(root.join(name), bytes).expect("committed file");
            }
            let names: Vec<&str> = committed.iter().map(|(n, _)| *n).collect();
            for args in [
                vec!["init", "-q", "."],
                [vec!["add", "--"], names].concat(),
                vec![
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "commit",
                    "-qm",
                    "init",
                ],
            ] {
                let status = Command::new("git")
                    .args(&args)
                    .current_dir(&root)
                    .status()
                    .expect("git");
                assert!(status.success(), "git {args:?}");
            }
        }
        let bodies = Arc::default();
        let url = mock_provider(Arc::clone(&bodies));
        let mut child = Command::new(common::chela_bin(channel))
            .args(["--interactive", "--input-format", "stream-json"])
            .args(["--policy", "allow-all"])
            .args(channel.then_some("--approval-channel"))
            .args(extra_args)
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
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn chela");
        let stderr: Arc<Mutex<String>> = Arc::default();
        let (mut pipe, sink) = (child.stderr.take().expect("stderr"), stderr.clone());
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n @ 1..) = pipe.read(&mut chunk) {
                sink.lock()
                    .expect("stderr")
                    .push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        });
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
            key,
            n: 0,
            root,
            bodies,
        };
        let start = session.wait_for("process_start", |e| e["type"] == "process_start");
        session.seen.push(start);
        session
    }

    fn send(&mut self, mut frame: Value) {
        self.n += 1;
        frame["epoch"] = json!(0);
        frame["n"] = json!(self.n);
        writeln!(
            self.stdin.as_mut().expect("stdin"),
            "{}",
            sign_frame(&self.key, &frame)
        )
        .expect("write frame");
    }

    /// The first event, not yet returned, that matches.
    fn wait_for(&mut self, what: &str, matches: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + EVENT_WAIT;
        loop {
            if let Some(at) = (0..self.seen.len()).find(|&i| matches(&self.seen[i])) {
                return self.seen.remove(at);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match self.events.recv_timeout(left) {
                Ok(event) => self.seen.push(event),
                Err(_) => panic!(
                    "timed out waiting for {what}\n--- stderr ---\n{}\nsaw {:#?}",
                    self.stderr.lock().expect("stderr"),
                    self.seen
                ),
            }
        }
    }

    fn bodies(&self) -> Vec<String> {
        self.bodies.lock().expect("bodies").clone()
    }

    /// Ends the session and returns every event, the last after `process_end`.
    fn finish(mut self) -> (Vec<Value>, PathBuf) {
        self.send(json!({"type": "end", "id": "end"}));
        self.stdin.take();
        let deadline = Instant::now() + EVENT_WAIT;
        while self.child.try_wait().expect("wait").is_none() {
            assert!(Instant::now() < deadline, "the kernel did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
        while let Ok(event) = self.events.recv_timeout(Duration::from_secs(5)) {
            self.seen.push(event);
        }
        (
            std::mem::take(&mut self.seen),
            std::mem::take(&mut self.root),
        )
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// The text as it appears inside a JSON request body (escaped, unquoted).
fn json_escaped(text: &str) -> String {
    let quoted = serde_json::to_string(text).expect("json");
    quoted[1..quoted.len() - 1].to_string()
}

/// Invariant (B17): a prompt without `attachments` reaches the provider as the
/// exact text sent. Passes on main and stays as a regression guard.
#[test]
fn a_prompt_without_attachments_is_unchanged() {
    let mut session = Session::start("plain", false, None);
    session.send(json!({"type": "prompt", "id": "p1", "text": "summarise\nthis"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let bodies = session.bodies();
    assert_eq!(bodies.len(), 1, "provider requests");
    assert!(bodies[0].contains(&format!("\"text\":\"{}\"", json_escaped("summarise\nthis"))));
    assert!(!bodies[0].contains("[attachment"));
    let (_, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
}

fn prompt_file(path: &std::path::Path, name: &str, bytes: &[u8]) -> Value {
    use sha2::{Digest, Sha256};
    json!({"path": path, "name": name, "sha256": format!("{:x}", Sha256::digest(bytes))})
}

fn prompt_png() -> Vec<u8> {
    let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    bytes.resize(33, 0);
    bytes
}

#[test]
fn prompt_files_without_channel_are_typed_by_bytes_and_bound_to_the_user() {
    let mut session = Session::start("prompt-files", false, None);
    let outside = tempfile::tempdir().unwrap();
    let png = prompt_png();
    let image_path = outside.path().join("private-image-path");
    let text_path = outside.path().join("private-text-path");
    let text = b"HELLO_FROM_OUTSIDE";
    std::fs::write(&image_path, &png).unwrap();
    std::fs::write(&text_path, text).unwrap();
    session.send(
        json!({"type": "prompt", "id": "pick", "text": "look here", "files": [
            prompt_file(&image_path, "picture-label.txt", &png),
            prompt_file(&text_path, "text-label.png", text),
        ]}),
    );
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let bodies = session.bodies();
    assert_eq!(bodies.len(), 1, "provider requests");
    let request: Value = serde_json::from_str(&bodies[0]).unwrap();
    let user = request["messages"].as_array().unwrap().last().unwrap();
    assert_eq!(user["role"], "user");
    assert!(user["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("text-label.png"));
    assert!(user["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("HELLO_FROM_OUTSIDE"));
    assert_eq!(user["content"][1]["type"], "image");
    assert_eq!(user["content"][1]["source"]["media_type"], "image/png");
    assert_eq!(
        user["content"][1]["cache_control"],
        json!({"type": "ephemeral"})
    );
    assert!(user["content"][0].get("cache_control").is_none());
    assert!(!bodies[0].contains("picture-label.txt"));
    let stderr = Arc::clone(&session.stderr);
    let (events, root) = session.finish();
    let events = format!("{events:?} {}", stderr.lock().unwrap());
    for value in [
        "private-image-path",
        "private-text-path",
        "picture-label.txt",
        "text-label.png",
        "HELLO_FROM_OUTSIDE",
    ] {
        assert!(!events.contains(value), "leaked {value}");
    }
    let resumed = chela_context::SessionStore::resume_latest(
        &root.join("chela-home/sessions.db"),
        root.to_str().unwrap(),
    )
    .unwrap()
    .unwrap();
    let history = resumed.load_session().unwrap();
    let first = history
        .messages
        .iter()
        .find(|message| {
            message.role == chela_context::MessageRole::User
                && message.plain_text().starts_with("look here")
        })
        .unwrap();
    let durable = first.plain_text();
    assert_eq!(durable.matches("[image: png, 33 bytes]").count(), 1);
    assert!(!durable.contains("HELLO_FROM_OUTSIDE"));
    assert!(!durable.contains("label."));
    assert!(first
        .blocks
        .iter()
        .all(|block| !matches!(block, chela_context::ContentBlock::Image(_))));
    drop(resumed);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_refused_framed_prompt_picture_is_resent_as_a_note_with_the_same_text() {
    let mut session = Session::start("prompt-image-refusal", false, None);
    let outside = tempfile::tempdir().unwrap();
    let path = outside.path().join("picture");
    let bytes = prompt_png();
    std::fs::write(&path, &bytes).unwrap();
    let text = "look here: test-force-image-refusal";
    session.send(
        json!({"type": "prompt", "id": "pick", "text": text, "files": [
            prompt_file(&path, "picture", &bytes),
        ]}),
    );
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let bodies = session.bodies();
    assert_eq!(bodies.len(), 2);
    let content = |body: &str| {
        let req: Value = serde_json::from_str(body).unwrap();
        let user = req["messages"].as_array().unwrap().last().unwrap();
        assert_eq!(user["role"], "user");
        user["content"].as_array().unwrap().clone()
    };
    let first = content(&bodies[0]);
    let second = content(&bodies[1]);
    assert_eq!(first.len(), 2);
    assert_eq!(first[0]["text"], text);
    assert_eq!(first[1]["type"], "image");
    assert_eq!(second.len(), 2);
    assert_eq!(second[0]["text"], first[0]["text"]);
    assert_eq!(second[1]["type"], "text");
    assert_eq!(
        second[1]["text"],
        "[image not shown: the provider refused it]"
    );
    assert!(!bodies[1].contains("\"type\":\"image\""));
    let (_, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn prompt_file_refusals_are_atomic_and_do_not_echo_file_metadata() {
    let mut session = Session::start(
        "prompt-file-refusals",
        false,
        Some("ATTACH_TOKEN=outside-secret-9a8b7c\n"),
    );
    let outside = tempfile::tempdir().unwrap();
    let path = outside.path().join("file-private-path");
    let missing = outside.path().join("file-private-missing");
    let link = outside.path().join("file-private-link");
    let fifo = outside.path().join("file-private-fifo");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let clean = outside.path().join("file-private-clean");
    std::fs::write(&clean, b"safe").unwrap();
    let mut unreadable = Vec::new();
    for (at, (target, actual, claimed, rule)) in [
        (&missing, &b""[..], &b"x"[..], "unreadable"),
        (&path, &b"y"[..], &b"x"[..], "unreadable"),
        (&link, &b""[..], &b"y"[..], "unreadable"),
        (&fifo, &b""[..], &b""[..], "unreadable"),
        (&path, &b"\0"[..], &b"\0"[..], "unsupported"),
        (
            &path,
            &b"outside-secret-9a8b7c"[..],
            &b"outside-secret-9a8b7c"[..],
            "secret_content",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        if target == &path {
            std::fs::write(target, actual).unwrap();
        }
        session.send(
            json!({"type": "prompt", "id": format!("p{at}"), "text": "look", "files": [
                prompt_file(&clean, "file-private-label", b"safe"),
                prompt_file(target, "file-private-label", claimed),
            ]}),
        );
        let mut error = session.wait_for("file refusal", |e| e["code"] == "prompt_file_refused");
        assert_eq!(
            error["message"],
            format!("file 2/2 refused: prompt_file.{rule}")
        );
        assert_eq!(error["fatal"], false);
        let envelope = error.as_object_mut().unwrap();
        envelope.remove("seq");
        envelope.remove("ts");
        if rule == "unreadable" {
            unreadable.push(error.to_string());
        }
    }
    assert!(unreadable.windows(2).all(|pair| pair[0] == pair[1]));
    assert!(session.bodies().is_empty());
    let stderr = Arc::clone(&session.stderr);
    let (events, root) = session.finish();
    assert!(!format!("{events:?} {}", stderr.lock().unwrap()).contains("file-private-"));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn offline_and_live_picture_capabilities_agree_for_model_aliases() {
    let outside = tempfile::tempdir().unwrap();
    let registry = outside.path().join("models.yaml");
    std::fs::write(
        &registry,
        "version: 1\naliases:\n  claude-text-only: {provider: anthropic, model: claude-2, auth: subscription-oauth}\nfallbacks: {}\nplatform_defaults: {}\n",
    )
    .unwrap();
    let offline = Command::new(common::chela_bin(false))
        .env_clear()
        .env("HOME", outside.path())
        .env("CHELA_MODEL_REGISTRY", &registry)
        .args([
            "models",
            "--pictures",
            "sonnet",
            "claude-text-only",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(offline.status.success(), "{offline:?}");
    let offline: Value = serde_json::from_slice(&offline.stdout).unwrap();
    let path = outside.path().join("picture");
    let bytes = prompt_png();
    std::fs::write(&path, &bytes).unwrap();

    for (alias, model, pictures) in [
        ("sonnet", "claude-sonnet-5", true),
        ("claude-text-only", "claude-2", false),
    ] {
        assert_eq!(offline["pictures"][alias], pictures);
        let mut session = Session::start_args(
            alias,
            false,
            None,
            &[],
            &[
                "--model",
                alias,
                "--model-registry",
                registry.to_str().unwrap(),
                "--allow-set-model",
            ],
        );
        let start = session.wait_for("process_start", |e| e["type"] == "process_start");
        assert_eq!(start["model"], model);
        assert_eq!(start["pictures"], pictures);
        session.send(json!({"type": "set_model", "id": "alias", "model": alias}));
        let switch = session.wait_for("alias switch", |e| e["type"] == "model_switch_result");
        assert_eq!(switch["code"], "already_active");
        assert_eq!(switch["to"], model);
        assert_eq!(switch["pictures"], pictures);
        session.send(
            json!({"type": "prompt", "id": "pick", "text": "look", "files": [
                prompt_file(&path, "picture", &bytes),
            ]}),
        );
        if pictures {
            session.wait_for("turn_end", |e| e["type"] == "turn_end");
            let bodies = session.bodies();
            assert_eq!(bodies.len(), 1);
            let request: Value = serde_json::from_str(&bodies[0]).unwrap();
            assert_eq!(request["model"], model);
            let user = request["messages"].as_array().unwrap().last().unwrap();
            assert_eq!(user["content"][1]["type"], "image");
        } else {
            let error = session.wait_for("file refusal", |e| e["code"] == "prompt_file_refused");
            assert_eq!(
                error["message"],
                "file 1/1 refused: prompt_file.model_without_pictures"
            );
            assert!(session.bodies().is_empty());
        }
        let (_, root) = session.finish();
        let _ = std::fs::remove_dir_all(root);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn prompt_files_and_attachments_share_one_text_budget() {
    let legacy = vec![b'a'; 99_990];
    let mut session =
        Session::start_with("shared-file-budget", true, None, &[("legacy.txt", &legacy)]);
    let outside = tempfile::tempdir().unwrap();
    let path = outside.path().join("outside");
    let bytes = b"0123456789OUTSIDE_THE_BUDGET";
    std::fs::write(&path, bytes).unwrap();
    session.send(json!({"type": "prompt", "id": "both", "text": "look", "attachments": ["legacy.txt"], "files": [
        prompt_file(&path, "selected.txt", bytes),
    ]}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let requests = session.bodies();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].contains("[attachment 1/1: legacy.txt, 99990 bytes]"));
    assert!(requests[0].contains("[truncated: showed 10 of 28 bytes]"));
    assert!(!requests[0].contains("OUTSIDE_THE_BUDGET"));
    let (_, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(target_os = "linux")]
#[test]
fn retry_reopens_and_checks_the_files_before_calling_the_provider() {
    let mut session = Session::start("prompt-file-retry", true, None);
    let outside = tempfile::tempdir().unwrap();
    let path = outside.path().join("picked");
    std::fs::write(&path, b"first version").unwrap();
    session.send(
        json!({"type": "prompt", "id": "pick", "text": "test-force-provider-failure", "files": [
            prompt_file(&path, "picked", b"first version"),
        ]}),
    );
    session.wait_for("provider failure", |e| {
        e["type"] == "error" && e["code"] == "turn_error"
    });
    let requests = session.bodies().len();
    assert!(requests > 0);
    std::fs::write(&path, b"new version").unwrap();
    session.send(json!({"type": "command", "id": "retry", "name": "retry", "args": ""}));
    let error = session.wait_for("file refusal on resend", |e| {
        e["code"] == "prompt_file_refused"
    });
    assert_eq!(error["message"], "file 1/1 refused: prompt_file.unreadable");
    assert_eq!(session.bodies().len(), requests);
    let (_, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
}

/// Invariant (B1 end to end): a text attachment is inlined in the provider
/// request, under its header, and the turn completes.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_text_attachment_reaches_the_provider() {
    // chela#609: `--approval-commands auto` changes nothing about attachments.
    let mut session = Session::start_args(
        "inline",
        true,
        None,
        &[("notes.md", b"line one\nline two\n")],
        &["--approval-commands", "auto"],
    );
    session.send(json!({
        "type": "prompt", "id": "p1", "text": "summarise",
        "attachments": ["notes.md"],
    }));
    assert_eq!(
        session.wait_for("ack", |e| e["type"] == "input_ack")["status"],
        "accepted"
    );
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let bodies = session.bodies();
    assert_eq!(bodies.len(), 1, "provider requests");
    let want = "summarise\n\n[attachment 1/1: notes.md, 18 bytes]\nline one\nline two\n\n[end attachment 1/1]";
    assert!(
        bodies[0].contains(&json_escaped(want)),
        "inline block missing from the request body"
    );
    let (_, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
}

/// Invariant (B18): one refused attachment among several refuses the whole
/// prompt: one `attachment_refused` error naming index and rule, no provider
/// request, and no content of the others in any event.
#[cfg(target_os = "linux")]
#[test]
fn one_refused_attachment_refuses_the_whole_prompt() {
    let mut session = Session::start("refuse", true, None);
    std::fs::write(session.root.join("a.txt"), "FIRST-FILE-CONTENT\n").expect("a");
    std::fs::write(session.root.join("c.txt"), "THIRD-FILE-CONTENT\n").expect("c");
    std::os::unix::fs::symlink(session.root.join("a.txt"), session.root.join("link.txt"))
        .expect("link");
    session.send(json!({
        "type": "prompt", "id": "p1", "text": "go",
        "attachments": ["a.txt", "link.txt", "c.txt"],
    }));
    let error = session.wait_for("attachment_refused error", |e| {
        e["type"] == "error" && e["code"] == "attachment_refused"
    });
    assert_eq!(error["code"], "attachment_refused", "{error}");
    assert_eq!(error["fatal"], false, "{error}");
    assert_eq!(
        error["message"], "attachment 2/3 refused: attachment.symlink",
        "{error}"
    );
    // The session is still usable: a plain prompt after it runs a turn.
    session.send(json!({"type": "prompt", "id": "p2", "text": "after"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let bodies = session.bodies();
    assert_eq!(
        bodies.len(),
        1,
        "only the second prompt reached the provider"
    );
    assert!(!bodies[0].contains(r#""text":"go""#));
    assert!(bodies[0].contains(r#""text":"after""#));
    let (events, root) = session.finish();
    let errors = events
        .iter()
        .filter(|e| e["type"] == "error" && e["code"] == "attachment_refused")
        .count();
    assert_eq!(errors, 0, "exactly one error event in all: {events:#?}");
    let dump = serde_json::to_string(&events).expect("events");
    for secret in ["FIRST-FILE-CONTENT", "THIRD-FILE-CONTENT"] {
        assert!(!dump.contains(secret), "{secret} leaked into an event");
    }
    let _ = std::fs::remove_dir_all(root);
}

/// Invariant (I2): a prompt that carries `attachments` is refused `no_human_channel`
/// without `--approval-channel`, and no provider request is made.
#[test]
fn attachments_without_the_human_channel_are_refused() {
    let mut session = Session::start("nochannel", false, None);
    std::fs::write(session.root.join("notes.md"), "NOCHANNEL-CONTENT\n").expect("file");
    session.send(json!({
        "type": "prompt", "id": "p1", "text": "summarise",
        "attachments": ["notes.md"],
    }));
    let ack = session.wait_for("input_ack", |e| e["type"] == "input_ack");
    assert_eq!(
        (ack["status"].as_str(), ack["reason"].as_str()),
        (Some("rejected"), Some("no_human_channel"))
    );
    let bodies = Arc::clone(&session.bodies);
    let (events, root) = session.finish();
    assert!(!events.iter().any(|e| e["type"] == "turn_end"));
    // The recorder is read after shutdown: no provider request was ever made.
    assert!(
        bodies.lock().expect("bodies").is_empty(),
        "provider requests"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// Invariant (C1): a configured secret value that straddles the inline cut, or sits
/// in a file name, refuses the whole prompt: one `attachment_refused`, 0 provider
/// requests, and the value in no event.
#[cfg(target_os = "linux")]
#[test]
fn a_configured_secret_straddling_the_cut_or_in_a_name_is_refused() {
    let value = format!("SECRETVALUE{}END", "q".repeat(1600));
    let name_value = "Zq7f3a91c2xk";
    let env = format!("TOKEN_A={value}\nTOKEN_B={name_value}\n");
    // 1600+ bytes of value, 700 of them before the 100000-byte cut.
    let mut bytes = vec![b'a'; 100_000 - 700];
    bytes.extend_from_slice(value.as_bytes());
    let named = format!("{name_value}.txt");
    let mut session = Session::start_with(
        "leak",
        true,
        Some(&env),
        &[("straddle.txt", &bytes), (named.as_str(), b"hi\n")],
    );
    for (id, path, rule) in [
        (
            "p1",
            "straddle.txt".to_string(),
            "attachment 1/1 refused: attachment.secret_content",
        ),
        (
            "p2",
            format!("{name_value}.txt"),
            "attachment 1/1 refused: attachment.secret_content",
        ),
    ] {
        session.send(json!({
            "type": "prompt", "id": id, "text": "go", "attachments": [path],
        }));
        let error = session.wait_for("attachment_refused", |e| {
            e["type"] == "error" && e["code"] == "attachment_refused"
        });
        assert_eq!(error["message"], rule, "{error}");
    }
    assert!(session.bodies().is_empty(), "no provider request was made");
    let (events, root) = session.finish();
    let dump = serde_json::to_string(&events).expect("events");
    assert!(!dump.contains(&value[..40]) && !dump.contains(name_value));
    let _ = std::fs::remove_dir_all(root);
}

/// Invariant (chela#73 r2, M2): an attachment passes the same N2 gate as `read_file`.
/// A file that is not committed at session start (here `.env.local`, `.npmrc`,
/// `id_rsa`, `x.tfstate`, created after it) is left out of the request, the user gets
/// one non-fatal `attachment_denied` error per file naming the label and the rule and
/// no content, and the turn still runs with the allowed sibling inlined.
#[cfg(target_os = "linux")]
#[test]
fn files_the_read_gate_denies_are_left_out_and_the_turn_goes_on() {
    let mut session = Session::start_with("gate", true, None, &[("ok.txt", b"ALLOWED-SIBLING\n")]);
    let denied = [
        (".env.local", "ENVLOCAL-SENTINEL"),
        (".npmrc", "NPMRC-SENTINEL"),
        ("id_rsa", "IDRSA-SENTINEL"),
        ("x.tfstate", "TFSTATE-SENTINEL"),
    ];
    for (name, body) in denied {
        std::fs::write(session.root.join(name), body).expect("planted");
    }
    session.send(json!({
        "type": "prompt", "id": "p1", "text": "go",
        "attachments": [".env.local", ".npmrc", "id_rsa", "x.tfstate", "ok.txt"],
    }));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let bodies = session.bodies();
    assert_eq!(bodies.len(), 1, "the turn ran");
    assert!(
        bodies[0].contains("ALLOWED-SIBLING"),
        "the sibling is inlined"
    );
    for (_, body) in denied {
        assert!(!bodies[0].contains(body), "{body} reached the provider");
    }
    let (events, root) = session.finish();
    let messages: Vec<&str> = events
        .iter()
        .filter(|e| e["type"] == "error" && e["code"] == "attachment_denied")
        .filter_map(|e| e["message"].as_str())
        .collect();
    assert_eq!(messages.len(), 4, "{events:#?}");
    assert_eq!(
        messages[0],
        "attachment 1/5 (.env.local) not attached: denied by the read policy (attachment.not_admitted)"
    );
    let dump = serde_json::to_string(&events).expect("events");
    for (_, body) in denied {
        assert!(!dump.contains(body), "{body} leaked into an event");
    }
    let _ = std::fs::remove_dir_all(root);
}
