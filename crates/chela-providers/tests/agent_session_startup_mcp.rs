//! chela#438: `claude` asks about chela's tool server (`mcp_message`: `initialize`,
//! `tools/list`, ...) at ~0.4 s, BEFORE it sends the init `control_response`. The startup loop
//! used to drop that request, so `claude` retried at ~30 s (first reply ~30 s late) or marked
//! the tool server failed at ~60 s. The startup loop must answer it, with the same response the
//! turn loop gives.
//!
//! Unix only: it drives a fake `claude` shell script (chela#1178 T4: no spawn off unix).
#![cfg(unix)]

use std::time::Duration;

use chela_context::ConversationMessage;
use chela_kernel::{ApiRequest, BridgeCallResult, BridgeTool, BridgeToolHandler};
use serde_json::{json, Value};
use tokio::sync::Mutex;

// `CLAUDE_BIN` is process-global; a tokio mutex because the guard crosses an await.
static CLAUDE_BIN_LOCK: Mutex<()> = Mutex::const_new(());

struct Bridge;

impl BridgeToolHandler for Bridge {
    fn list_tools(&self) -> Vec<BridgeTool> {
        vec![BridgeTool {
            bridge_name: "echo".into(),
            internal_name: "echo".into(),
            description: "Echo".into(),
            input_schema: json!({"type": "object"}),
        }]
    }
    fn call_tool(&mut self, name: &str, input: &str) -> BridgeCallResult {
        BridgeCallResult::Ok(format!("{name}:{input}"))
    }
}

fn request_line(id: &str, msg: &str) -> String {
    format!(
        r#"{{"type":"control_request","request_id":"{id}","request":{{"subtype":"mcp_message","server_name":"chela","message":{msg}}}}}"#
    )
}

const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
const LIST: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
const CALL: &str = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"a":1}}}"#;
const OTHER: &str = r#"{"jsonrpc":"2.0","id":4,"method":"resources/list"}"#;
const RESULT: &str =
    r#"{"type":"result","session_id":"s1","usage":{"input_tokens":3,"output_tokens":2}}"#;
const INIT_OK: &str = r#"{"type":"control_response","success":true}"#;

/// Fake claude: sends `before_init` mcp requests, waits for each answer (logged), then the init
/// response, then reads the user frame, sends `after_user` requests (answers logged), and a
/// result. Each answer is appended to `log` as one line.
fn script(log: &std::path::Path, before_init: &[&str], after_user: &[&str]) -> String {
    fn ask(s: &mut String, log: &std::path::Path, reqs: &[&str], tag: &str) {
        for (i, msg) in reqs.iter().enumerate() {
            s.push_str(&format!(
                "printf '%s\\n' '{}'\nIFS= read -r ans\nprintf '%s\\n' \"$ans\" >> {}\n",
                request_line(&format!("{tag}{i}"), msg),
                log.display()
            ));
        }
    }
    let mut s = String::from("#!/bin/sh\nIFS= read -r init\n");
    ask(&mut s, log, before_init, "s");
    s.push_str(&format!("printf '%s\\n' '{INIT_OK}'\nIFS= read -r user\n"));
    ask(&mut s, log, after_user, "t");
    s.push_str(&format!("printf '%s\\n' '{RESULT}'\nsleep 5\n"));
    s
}

/// Run one turn against the fake; return the answers it logged, request id stripped.
async fn run(label: &str, before_init: &[&str], after_user: &[&str]) -> Vec<Value> {
    let _guard = CLAUDE_BIN_LOCK.lock().await;
    let dir = std::env::temp_dir().join(format!("chela-438-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let log = dir.join("answers.log");
    std::fs::write(&log, "").expect("log");
    let fake = dir.join("claude");
    exec_support::write_executable(&fake, script(&log, before_init, after_user));

    let previous = std::env::var_os("CLAUDE_BIN");
    unsafe { std::env::set_var("CLAUDE_BIN", &fake) };
    let spawned =
        chela_providers::agent_sdk::AgentSession::spawn("agent/claude-sonnet-5", None, &[]).await;
    match previous {
        Some(v) => unsafe { std::env::set_var("CLAUDE_BIN", v) },
        None => unsafe { std::env::remove_var("CLAUDE_BIN") },
    }
    let mut session = spawned.expect("spawn against fake claude");

    let request = ApiRequest {
        system_prompt: vec![],
        task_state: None,
        ledger_block: None,
        turn_skill: None,
        messages: vec![ConversationMessage::user_text("hi")],
    };
    // Short bound: unfixed code waits ~30 s for the init response, so fail fast instead.
    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        session.send_turn(&request, &mut Bridge, None),
    )
    .await;
    drop(session);
    let logged = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let outcome = outcome
        .unwrap_or_else(|_| panic!("send_turn did not finish in 10 s; answers so far: {logged:?}"));
    outcome.expect("turn succeeds");

    logged
        .lines()
        .map(|l| {
            let mut v: Value = serde_json::from_str(l).expect("answer is JSON");
            v["response"]["request_id"] = Value::Null;
            v
        })
        .collect()
}

/// The turn loop's answers, pinned (passes on main and after the fix).
#[tokio::test]
async fn turn_loop_answers_mcp_messages_byte_for_byte() {
    let answers = run("turn", &[], &[INIT, LIST, CALL, OTHER]).await;
    assert_eq!(answers, expected_answers());
}

/// chela#438: `initialize`, `tools/list` and an unknown method sent BEFORE the init response
/// get the same answers as in the turn loop, and the turn still completes. (`tools/call` is
/// not here: chela#446 refuses it before init, see the next test.)
#[tokio::test]
async fn startup_loop_answers_mcp_messages_like_the_turn_loop() {
    let answers = run("startup", &[INIT, LIST, OTHER], &[]).await;
    let all = expected_answers();
    assert_eq!(
        answers,
        vec![all[0].clone(), all[1].clone(), all[3].clone()]
    );
}

/// chela#446: a `tools/call` before the init response is refused (-32002, never run); the same
/// call after the user frame is served as before.
#[tokio::test]
async fn startup_refuses_tools_call_but_turn_loop_still_serves_it() {
    let answers = run("refuse", &[CALL], &[CALL]).await;
    let all = expected_answers();
    assert_eq!(
        answers,
        vec![
            json!({"type":"control_response","response":{"request_id":null,"subtype":"success","response":{"mcp_response":{
                "jsonrpc":"2.0","id":3,"error":{"code":-32002,"message":"tools/call refused: server not initialized"}}}}}),
            all[2].clone(),
        ]
    );
}

fn expected_answers() -> Vec<Value> {
    let wrap = |r: Value| json!({"type":"control_response","response":{"request_id":null,"subtype":"success","response":{"mcp_response": r}}});
    vec![
        wrap(json!({"jsonrpc":"2.0","id":1,"result":{
            "protocolVersion":"2024-11-05","capabilities":{"tools":{}},
            "serverInfo":{"name":"chela","version":chela_transport::BUILD_VERSION}}})),
        wrap(json!({"jsonrpc":"2.0","id":2,"result":{"tools":[
            {"name":"echo","description":"Echo","inputSchema":{"type":"object"}}]}})),
        wrap(json!({"jsonrpc":"2.0","id":3,"result":{
            "content":[{"type":"text","text":"echo:{\"a\":1}"}],"isError":false}})),
        wrap(json!({"jsonrpc":"2.0","id":4,"error":{
            "code":-32601,"message":"unsupported method 'resources/list'"}})),
    ]
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
