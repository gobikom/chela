//! chela#65 item 6 end to end: a framed session (`--input-format stream-json`) whose
//! `prompt` frames carry `skill`, against a loopback Anthropic mock that records every
//! request body. No network.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
                bodies.lock().expect("bodies").push(body);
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
    /// Every event in arrival order, kept for order checks.
    all: Vec<Value>,
    key: SessionKey,
    n: u64,
    root: PathBuf,
    bodies: Arc<Mutex<Vec<String>>>,
}

impl Session {
    /// `files`: (relative path, bytes) written into the session root before the kernel starts,
    /// so skills under `.claude/commands/` are discovered at startup.
    fn start(tag: &str, files: &[(&str, &[u8])]) -> Self {
        Self::start_with(tag, files, false)
    }

    /// As [`Self::start`]; `approval_channel` adds `--approval-channel` (Linux only), which
    /// the user-authority frames (`external_edit`, `share`, `user_shell`) need.
    fn start_with(tag: &str, files: &[(&str, &[u8])], approval_channel: bool) -> Self {
        let root = std::env::temp_dir().join(format!("chela-65c-e2e-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["home/.config/chela", "chela-home", "tmp"] {
            std::fs::create_dir_all(root.join(dir)).expect("sandbox");
        }
        std::fs::write(root.join("chela-home/config.json"), "{}").expect("config");
        let root = root.canonicalize().expect("canonical root");
        for (name, bytes) in files {
            let path = root.join(name);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
            std::fs::write(path, bytes).expect("file");
        }
        let bodies = Arc::default();
        let url = mock_provider(Arc::clone(&bodies));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
        cmd.args(["--interactive", "--input-format", "stream-json"])
            .args(["--policy", "allow-all"]);
        if approval_channel {
            cmd.arg("--approval-channel");
        }
        let mut child = cmd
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
            all: Vec::new(),
            key,
            n: 0,
            root,
            bodies,
        };
        session.wait_for("process_start", |e| e["type"] == "process_start");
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
                Ok(event) => {
                    self.all.push(event.clone());
                    self.seen.push(event);
                }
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
            self.all.push(event);
        }
        (
            std::mem::take(&mut self.all),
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

const RECAP: &[u8] = b"Review $ARGUMENTS\nCANARY-SKILL-BODY\n";

fn the_system_text(body: &str) -> String {
    let value: Value = serde_json::from_str(body).expect("request json");
    value["system"].to_string()
}

fn types(events: &[Value]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| e["type"].as_str().map(str::to_string))
        .collect()
}

/// Tests 2 and 3: the skill reaches the system prompt for its own turn only, and the
/// events run `input_ack(accepted)`, `skill_loaded`, `turn_start`, ..., `turn_end`.
#[test]
fn a_prompt_skill_loads_for_one_turn_only() {
    let mut session = Session::start("one-turn", &[(".claude/commands/recap.md", RECAP)]);
    session.send(json!({"type": "prompt", "id": "p1", "text": "the diff", "skill": "recap"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    session.send(json!({"type": "prompt", "id": "p2", "text": "plain"}));
    session.wait_for("second turn_end", |e| e["type"] == "turn_end");
    let bodies = session.bodies();
    assert_eq!(bodies.len(), 2, "provider requests");
    let first = the_system_text(&bodies[0]);
    assert!(first.contains("Review the diff"), "{first}");
    assert!(
        first.contains("The operator loaded skill `/recap`"),
        "{first}"
    );
    assert!(bodies[0].contains("ARGUMENTS:\\nthe diff"), "{}", bodies[0]);
    let second = the_system_text(&bodies[1]);
    assert!(
        !second.contains("Review the diff"),
        "skill leaked into turn 2"
    );
    assert!(!second.contains("The operator loaded skill"));
    let (events, root) = session.finish();
    let kinds = types(&events);
    let at = |name: &str| kinds.iter().position(|k| k == name).expect(name);
    assert!(at("input_ack") < at("skill_loaded"), "{kinds:?}");
    assert!(at("skill_loaded") < at("turn_start"), "{kinds:?}");
    assert!(at("turn_start") < at("turn_end"), "{kinds:?}");
    let loaded = events
        .iter()
        .find(|e| e["type"] == "skill_loaded")
        .expect("event");
    assert_eq!(loaded["name"], "recap");
    assert_eq!(kinds.iter().filter(|k| *k == "skill_loaded").count(), 1);
    let _ = std::fs::remove_dir_all(root);
}

/// A skill turn gets the same pending notes a plain prompt gets: a file the user edited in
/// their own editor is announced in that turn's request, not held back for the next prompt.
// Linux-only (chela#1008): uses --approval-channel, which is refused off Linux (needs Yama + PR_SET_DUMPABLE).
#[cfg(target_os = "linux")]
#[test]
fn a_skill_turn_carries_the_pending_edit_note() {
    let mut session = Session::start_with(
        "edit-note",
        &[
            (".claude/commands/recap.md", RECAP),
            ("edited.txt", b"v1\n"),
        ],
        true,
    );
    session.send(json!({"type": "external_edit", "id": "e1", "path": "edited.txt"}));
    session.wait_for("external_edit ack", |e| {
        e["type"] == "input_ack" && e["input_id"] == "e1"
    });
    session.send(json!({"type": "prompt", "id": "p1", "text": "the diff", "skill": "recap"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let bodies = session.bodies();
    assert_eq!(bodies.len(), 1, "provider requests");
    assert!(bodies[0].contains("[system note]"), "{}", bodies[0]);
    assert!(bodies[0].contains("`edited.txt`"), "{}", bodies[0]);
    assert!(bodies[0].contains("ARGUMENTS:\\nthe diff"), "{}", bodies[0]);
    let (_, root) = session.finish();
    let _ = std::fs::remove_dir_all(root);
}

/// Test 4: an unknown skill gives one non-fatal `unknown_skill` error after the accepted
/// ack, no `skill_loaded`, no turn, no provider request; the next prompt still runs.
#[test]
fn an_unknown_skill_runs_no_turn_and_the_next_prompt_works() {
    let mut session = Session::start("unknown", &[(".claude/commands/recap.md", RECAP)]);
    session.send(json!({"type": "prompt", "id": "p1", "text": "", "skill": "nope"}));
    let ack = session.wait_for("ack", |e| e["type"] == "input_ack");
    assert_eq!(ack["status"], "accepted");
    let error = session.wait_for("unknown_skill", |e| {
        e["type"] == "error" && e["code"] == "unknown_skill"
    });
    assert_eq!(error["code"], "unknown_skill", "{error}");
    assert_eq!(error["fatal"], false, "{error}");
    session.send(json!({"type": "prompt", "id": "p2", "text": "after"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let bodies = session.bodies();
    assert_eq!(
        bodies.len(),
        1,
        "only the second prompt reached the provider"
    );
    assert!(bodies[0].contains(r#""text":"after""#));
    let (events, root) = session.finish();
    let kinds = types(&events);
    assert!(!kinds.iter().any(|k| k == "skill_loaded"), "{kinds:?}");
    assert_eq!(
        kinds.iter().filter(|k| *k == "turn_start").count(),
        1,
        "{kinds:?}"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// Test 5: a registered skill whose file cannot be read gives `skill_unreadable`, no turn.
#[test]
fn an_unreadable_skill_file_runs_no_turn() {
    let mut session = Session::start("unreadable", &[(".claude/commands/locked.md", RECAP)]);
    let file = session.root.join(".claude/commands/locked.md");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    if std::fs::read_to_string(&file).is_ok() {
        // Running as a user that ignores file modes: the case cannot be built here.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        return;
    }
    session.send(json!({"type": "prompt", "id": "p1", "text": "x", "skill": "locked"}));
    let error = session.wait_for("skill_unreadable", |e| {
        e["type"] == "error" && e["code"] == "skill_unreadable"
    });
    assert_eq!(error["code"], "skill_unreadable", "{error}");
    assert_eq!(error["fatal"], false, "{error}");
    session.send(json!({"type": "prompt", "id": "p2", "text": "after"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    assert_eq!(session.bodies().len(), 1, "only the second prompt ran");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let (events, root) = session.finish();
    assert!(!types(&events).iter().any(|k| k == "skill_loaded"));
    let _ = std::fs::remove_dir_all(root);
}

/// Test 6: the skill body (a canary) reaches the provider but never an emitted event.
#[test]
fn the_skill_body_never_appears_in_an_event() {
    let mut session = Session::start("hygiene", &[(".claude/commands/recap.md", RECAP)]);
    session.send(json!({"type": "prompt", "id": "p1", "text": "the diff", "skill": "recap"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    assert!(session.bodies()[0].contains("CANARY-SKILL-BODY"));
    let (events, root) = session.finish();
    let dump = serde_json::to_string(&events).expect("events");
    assert!(
        !dump.contains("CANARY-SKILL-BODY"),
        "skill body leaked into an event"
    );
    assert!(
        !dump.contains("Review the diff"),
        "skill text leaked into an event"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// chela#417: a framed turn is announced by exactly one `task_start`, before its
/// `turn_start`, carrying the task number and the model.
#[test]
fn a_framed_turn_emits_one_task_start_before_turn_start() {
    let mut session = Session::start("task-start", &[]);
    session.send(json!({"type": "prompt", "id": "p1", "text": "hello"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    let (events, root) = session.finish();
    let kinds = types(&events);
    let starts: Vec<&Value> = events
        .iter()
        .filter(|e| e["type"] == "task_start")
        .collect();
    assert_eq!(starts.len(), 1, "{kinds:?}");
    let at = |name: &str| kinds.iter().position(|k| k == name).expect(name);
    assert!(at("task_start") < at("turn_start"), "{kinds:?}");
    assert!(starts[0]["task_number"].as_u64().is_some_and(|n| n >= 1));
    assert_eq!(starts[0]["model"], "claude-opus-5", "{}", starts[0]);
    assert!(
        starts[0].get("prompt").is_none(),
        "prompt text is opt-in: {}",
        starts[0]
    );
    let _ = std::fs::remove_dir_all(root);
}

/// chela#417: each framed turn gets its own `task_start`, each right before its turn.
/// The task number is per session in this mode (no per-prompt archive), so it is equal.
#[test]
fn two_framed_turns_emit_two_task_starts() {
    let mut session = Session::start("task-start-two", &[]);
    session.send(json!({"type": "prompt", "id": "p1", "text": "one"}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    session.send(json!({"type": "prompt", "id": "p2", "text": "two"}));
    session.wait_for("second turn_end", |e| e["type"] == "turn_end");
    let (events, root) = session.finish();
    let kinds = types(&events);
    let numbers: Vec<u64> = events
        .iter()
        .filter(|e| e["type"] == "task_start")
        .map(|e| e["task_number"].as_u64().expect("task_number"))
        .collect();
    assert_eq!(numbers.len(), 2, "{kinds:?}");
    assert!(numbers[0] >= 1 && numbers[1] == numbers[0], "{numbers:?}");
    let next_after_start: Vec<&str> = kinds
        .windows(2)
        .filter(|w| w[0] == "task_start")
        .map(|w| w[1].as_str())
        .collect();
    assert_eq!(next_after_start, ["turn_start", "turn_start"], "{kinds:?}");
    let _ = std::fs::remove_dir_all(root);
}

/// chela#417: an input that is refused before any turn (an unknown skill) emits no
/// `task_start`, so every `task_start` is followed by a turn.
#[test]
fn a_refused_prompt_emits_no_task_start() {
    let mut session = Session::start("task-start-refused", &[]);
    session.send(json!({"type": "prompt", "id": "p1", "text": "", "skill": "nope"}));
    session.wait_for("unknown_skill", |e| {
        e["type"] == "error" && e["code"] == "unknown_skill"
    });
    let (events, root) = session.finish();
    let kinds = types(&events);
    assert!(!kinds.iter().any(|k| k == "task_start"), "{kinds:?}");
    assert!(!kinds.iter().any(|k| k == "turn_start"), "{kinds:?}");
    let _ = std::fs::remove_dir_all(root);
}

/// chela#417: a duplicate prompt (kernel skip: `turn_end` only) emits no `task_start`, and
/// every `task_start` is directly followed by a `turn_start`.
#[test]
fn a_duplicate_prompt_emits_no_task_start() {
    let mut session = Session::start("task-start-dup", &[]);
    let text = "[Reply from agent] same";
    session.send(json!({"type": "prompt", "id": "p1", "text": text}));
    session.wait_for("turn_end", |e| e["type"] == "turn_end");
    session.send(json!({"type": "prompt", "id": "p2", "text": text}));
    session.wait_for("duplicate turn_end", |e| {
        e["type"] == "turn_end" && e["stop_reason"] == "duplicate_skipped"
    });
    let (events, root) = session.finish();
    let kinds = types(&events);
    assert_eq!(
        kinds.iter().filter(|k| *k == "task_start").count(),
        1,
        "{kinds:?}"
    );
    for (at, kind) in kinds.iter().enumerate() {
        if kind == "task_start" {
            assert_eq!(kinds[at + 1], "turn_start", "{kinds:?}");
        }
    }
    let _ = std::fs::remove_dir_all(root);
}
