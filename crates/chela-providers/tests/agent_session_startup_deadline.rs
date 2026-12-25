//! chela#446: the `agent/` init handshake is hardened. (1) A `tools/call` before the init
//! response is refused, never run. (2) One startup deadline bounds the reads, the writes and
//! the EOF drain, so a child that stops reading, stops talking or keeps asking cannot hang
//! the first turn. (3) A write that fails because the child already exited reports the auth
//! failure the child printed on its way out.
//!
//! Unix only: it drives a fake `claude` shell script (chela#1178 T4: no spawn off unix).
#![cfg(unix)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chela_context::ConversationMessage;
use chela_kernel::{ApiRequest, BridgeCallResult, BridgeTool, BridgeToolHandler};
use serde_json::{json, Value};
use tokio::sync::Mutex;

// `CLAUDE_BIN` is process-global; a tokio mutex because the guard crosses an await.
static CLAUDE_BIN_LOCK: Mutex<()> = Mutex::const_new(());

struct Bridge {
    calls: Arc<AtomicUsize>,
    description: String,
}

impl BridgeToolHandler for Bridge {
    fn list_tools(&self) -> Vec<BridgeTool> {
        vec![BridgeTool {
            bridge_name: "echo".into(),
            internal_name: "echo".into(),
            description: self.description.clone(),
            input_schema: json!({"type": "object"}),
        }]
    }
    fn call_tool(&mut self, name: &str, input: &str) -> BridgeCallResult {
        self.calls.fetch_add(1, Ordering::SeqCst);
        BridgeCallResult::Ok(format!("{name}:{input}"))
    }
}

fn request_line(id: &str, msg: &str) -> String {
    format!(
        r#"{{"type":"control_request","request_id":"{id}","request":{{"subtype":"mcp_message","server_name":"chela","message":{msg}}}}}"#
    )
}

const LIST: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
const CALL: &str = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"a":1}}}"#;

/// What one run of the fake produced.
struct Ran {
    result: Result<(), String>,
    auth: bool,
    elapsed: Duration,
    calls: usize,
    log: String,
    dir: std::path::PathBuf,
}

/// Spawn the fake `claude` (`script` gets `$LOG` and `$PIDFILE`), send one turn under
/// `deadline`, and give up after 10 s (the unfixed code hangs instead of erroring).
async fn run(label: &str, script: &str, deadline: Duration, description: String) -> Ran {
    let _guard = CLAUDE_BIN_LOCK.lock().await;
    let dir = std::env::temp_dir().join(format!("chela-446-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let log = dir.join("answers.log");
    std::fs::write(&log, "").expect("log");
    let pidfile = dir.join("pid");
    let fake = dir.join("claude");
    let body = script
        .replace("$LOG", &log.display().to_string())
        .replace("$PIDFILE", &pidfile.display().to_string());
    exec_support::write_executable(&fake, format!("#!/bin/sh\n{body}"));

    let previous = std::env::var_os("CLAUDE_BIN");
    unsafe { std::env::set_var("CLAUDE_BIN", &fake) };
    let spawned =
        chela_providers::agent_sdk::AgentSession::spawn("agent/claude-sonnet-5", None, &[]).await;
    match previous {
        Some(v) => unsafe { std::env::set_var("CLAUDE_BIN", v) },
        None => unsafe { std::env::remove_var("CLAUDE_BIN") },
    }
    let mut session = spawned
        .expect("spawn against fake claude")
        .with_startup_deadline(deadline);

    let calls = Arc::new(AtomicUsize::new(0));
    let mut bridge = Bridge {
        calls: Arc::clone(&calls),
        description,
    };
    let request = ApiRequest {
        system_prompt: vec![],
        task_state: None,
        ledger_block: None,
        turn_skill: None,
        messages: vec![ConversationMessage::user_text("hi")],
    };
    let started = Instant::now();
    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        session.send_turn(&request, &mut bridge, None),
    )
    .await;
    let elapsed = started.elapsed();
    drop(session);
    let logged = std::fs::read_to_string(&log).unwrap_or_default();
    let outcome = outcome.unwrap_or_else(|_| {
        panic!("send_turn did not finish in 10 s (startup not bounded); log: {logged:?}")
    });
    Ran {
        auth: outcome.as_ref().err().is_some_and(|e| e.is_auth_failure()),
        result: outcome.map(|_| ()).map_err(|e| e.to_string()),
        elapsed,
        calls: calls.load(Ordering::SeqCst),
        log: logged,
        dir,
    }
}

impl Ran {
    fn err(&self) -> &str {
        self.result.as_ref().expect_err("startup must fail")
    }
}

impl Drop for Ran {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn plain() -> String {
    "echo".into()
}

/// A `tools/call` before the init response is refused with -32002 and never reaches the
/// bridge, even though the init then fails.
#[tokio::test]
async fn startup_refuses_tools_call_then_init_fails() {
    let script = format!(
        "IFS= read -r init\nprintf '%s\\n' '{}'\nIFS= read -r ans\nprintf '%s\\n' \"$ans\" >> $LOG\n\
         printf '%s\\n' '{}'\nexec sleep 5\n",
        request_line("s0", CALL),
        r#"{"type":"control_response","success":false,"error":{"message":"boom"}}"#
    );
    let ran = run("refuse", &script, Duration::from_secs(5), plain()).await;
    assert!(ran.err().contains("initialize failed"), "{}", ran.err());
    assert_eq!(ran.calls, 0, "the bridge must not run before init succeeds");
    let answer: Value = serde_json::from_str(ran.log.trim()).expect("one JSON answer");
    assert_eq!(
        answer["response"]["response"]["mcp_response"]["error"]["code"],
        -32002
    );
    assert_eq!(answer["response"]["response"]["mcp_response"]["id"], 3);
}

/// A reply too big for the pipe, to a child that never reads: the write is bounded by the
/// startup deadline instead of blocking forever.
#[tokio::test]
async fn startup_write_to_non_draining_child_is_bounded() {
    let script = format!(
        "IFS= read -r init\nprintf '%s\\n' '{}'\nexec sleep 30\n",
        request_line("s0", LIST)
    );
    let ran = run(
        "write",
        &script,
        Duration::from_secs(1),
        "x".repeat(1 << 20),
    )
    .await;
    assert!(
        ran.err().contains("startup deadline exceeded"),
        "{}",
        ran.err()
    );
    assert!(ran.elapsed < Duration::from_secs(5), "{:?}", ran.elapsed);
}

/// The write fails because claude already exited (stdin closed) after printing an auth
/// message: the turn reports the auth failure, not a bare write error.
#[tokio::test]
async fn startup_write_epipe_reports_auth_from_exiting_child() {
    let script = format!(
        "IFS= read -r init\nexec 0<&-\nprintf '%s\\n' 'Not logged in - Please run /login' >&2\n\
         printf '%s\\n' '{}'\nexit 1\n",
        request_line("s0", LIST)
    );
    let ran = run("epipe", &script, Duration::from_secs(5), plain()).await;
    assert!(ran.auth, "expected an auth failure, got: {}", ran.err());
}

/// stdout closes but the process lives on: the EOF drain is bounded and the child is killed.
#[tokio::test]
async fn startup_eof_drain_is_bounded() {
    let script = "IFS= read -r init\necho $$ > $PIDFILE\nexec >&-\nexec sleep 30\n";
    let ran = run("eof", script, Duration::from_secs(1), plain()).await;
    assert!(ran.result.is_err());
    assert!(ran.elapsed < Duration::from_secs(5), "{:?}", ran.elapsed);
    let pid = std::fs::read_to_string(ran.dir.join("pid")).expect("pid");
    let alive = std::process::Command::new("kill")
        .args(["-0", pid.trim()])
        .stderr(std::process::Stdio::null())
        .status()
        .expect("kill -0")
        .success();
    assert!(!alive, "the stuck child must be killed after the deadline");
}

/// A request every 300 ms and never an init response: the deadline is one budget, not a
/// per-read timer the stream keeps resetting.
#[tokio::test]
async fn startup_stream_of_requests_cannot_extend_deadline() {
    let script = format!(
        "IFS= read -r init\nwhile :; do\nprintf '%s\\n' '{}'\nIFS= read -r a || exit 0\nsleep 0.3\ndone\n",
        request_line("s0", LIST)
    );
    let ran = run("stream", &script, Duration::from_millis(1500), plain()).await;
    assert!(
        ran.err().contains("startup deadline exceeded"),
        "{}",
        ran.err()
    );
    assert!(ran.elapsed < Duration::from_secs(5), "{:?}", ran.elapsed);
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
