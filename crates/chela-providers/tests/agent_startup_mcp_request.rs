//! chela#1478: claude sends the MCP bridge's `control_request` (`initialize`, `tools/list`)
//! BEFORE it answers chela's own `initialize`. The startup loop used to drop it, so claude only
//! asked again after ~30 s. The startup loop must answer it at once.
//!
//! The fake `claude` blocks on a stdin `read` until chela answers the MCP request, and only then
//! sends its initialize response. No sleeps: with the bug the handshake never completes (the
//! session's own 30 s startup timeout is the only way out, as an error); with the fix it completes
//! as soon as the answer is written.
//!
//! Also: a `tools/call` sent during startup is refused and never executed, and a startup reply
//! that hits a closed pipe still reaches the EOF path, so an auth failure stays an auth failure.
//!
//! Unix only: it drives a fake `claude` shell script.
#![cfg(unix)]

use chela_context::ConversationMessage;
use chela_kernel::{ApiRequest, BridgeCallResult, BridgeTool, BridgeToolHandler};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;

// `CLAUDE_BIN` is process-global; the guard is held across awaits, so a tokio mutex.
static CLAUDE_BIN_LOCK: Mutex<()> = Mutex::const_new(());

struct OneTool(Arc<AtomicBool>);

impl BridgeToolHandler for OneTool {
    fn list_tools(&self) -> Vec<BridgeTool> {
        vec![BridgeTool {
            bridge_name: "probe_tool".into(),
            internal_name: "probe_tool".into(),
            description: "probe".into(),
            input_schema: serde_json::json!({ "type": "object" }),
        }]
    }
    fn call_tool(&mut self, _name: &str, _input: &str) -> BridgeCallResult {
        self.0.store(true, Ordering::SeqCst);
        BridgeCallResult::Ok(String::new())
    }
}

/// Run one turn against a fake `claude` made from `script`; `seen` is the log path the script
/// may write (quoted in the script by the caller).
async fn run_turn(
    name: &str,
    script: impl FnOnce(&std::path::Path) -> String,
) -> (
    Result<chela_kernel::StreamOutcome, chela_kernel::RuntimeError>,
    Arc<AtomicBool>,
    String,
) {
    let _guard = CLAUDE_BIN_LOCK.lock().await;
    let dir = std::env::temp_dir().join(format!("chela-438-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let seen = dir.join("mcp answer.log");
    let fake = dir.join("claude");
    exec_support::write_executable(&fake, script(&seen));

    let previous_bin = std::env::var_os("CLAUDE_BIN");
    unsafe { std::env::set_var("CLAUDE_BIN", &fake) };
    let called = Arc::new(AtomicBool::new(false));
    let mut tool = OneTool(called.clone());
    let spawned = chela_providers::agent_sdk::AgentSession::spawn(
        "agent/claude-sonnet-5",
        None,
        &tool.list_tools(),
    )
    .await;
    match previous_bin {
        Some(value) => unsafe { std::env::set_var("CLAUDE_BIN", value) },
        None => unsafe { std::env::remove_var("CLAUDE_BIN") },
    }
    let mut session = spawned.expect("spawn against a fake claude");
    let request = ApiRequest {
        system_prompt: Vec::new(),
        task_state: None,
        ledger_block: None,
        messages: vec![ConversationMessage::user_text("say hi")],
    };
    let outcome = session.send_turn(&request, &mut tool, None).await;
    let answer = std::fs::read_to_string(&seen).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    (outcome, called, answer)
}

/// The fake: read chela's initialize, send an MCP `method` request, BLOCK until chela answers
/// it (recorded), only then answer the initialize and serve one turn.
fn handshake_script(method_json: &str, seen: &std::path::Path) -> String {
    format!(
        r#"#!/bin/sh
read init
printf '%s\n' '{{"type":"control_request","request_id":"mcp1","request":{{"subtype":"mcp_message","server_name":"chela","message":{method_json}}}}}'
read answer
printf '%s\n' "$answer" > "{seen}"
printf '%s\n' '{{"type":"control_response","success":true,"response":{{"request_id":"req_init"}}}}'
read user
printf '%s\n' '{{"type":"assistant","message":{{"content":[{{"type":"text","text":"hi"}}]}}}}'
printf '%s\n' '{{"type":"result","session_id":"s1","subtype":"success"}}'
"#,
        seen = seen.display()
    )
}

#[tokio::test]
async fn startup_answers_mcp_request_sent_before_initialize_response() {
    let (outcome, _, answer) = run_turn("list", |seen| {
        handshake_script(r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#, seen)
    })
    .await;
    let outcome = outcome.expect("startup completes: the MCP request was answered");
    assert!(
        answer.contains("\"mcp_response\"") && answer.contains("probe_tool"),
        "the tools/list request must be answered with the bridge's tools: {answer}"
    );
    assert!(answer.contains("\"request_id\":\"mcp1\""), "{answer}");
    assert!(
        outcome
            .events
            .iter()
            .any(|e| matches!(e, chela_kernel::AssistantEvent::TextDelta(t) if t == "hi")),
        "the turn after startup still streams: {:?}",
        outcome.events
    );
}

/// A `tools/call` before the turn is sent must not run the tool (a failed startup must leave no
/// side effect) and must get a retryable JSON-RPC error.
#[tokio::test]
async fn startup_refuses_tools_call_without_executing_it() {
    let (outcome, called, answer) = run_turn("call", |seen| {
        handshake_script(
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"probe_tool","arguments":{}}}"#,
            seen,
        )
    })
    .await;
    outcome.expect("startup still completes after the refusal");
    assert!(
        !called.load(Ordering::SeqCst),
        "the tool ran during startup"
    );
    assert!(
        answer.contains("-32002") && answer.contains("\"error\""),
        "a startup tools/call gets a not-ready error: {answer}"
    );
}

/// The child closes its stdin, reports an auth failure on stderr, then asks for tools/list: the
/// reply write hits a closed pipe, and the failure must still classify as auth (EOF path).
#[tokio::test]
async fn startup_reply_to_a_closed_pipe_keeps_the_auth_classification() {
    let (outcome, called, _) = run_turn("pipe", |_| {
        r#"#!/bin/sh
read init
exec 0<&-
echo 'Invalid API key' >&2
printf '%s\n' '{"type":"control_request","request_id":"mcp1","request":{"subtype":"mcp_message","server_name":"chela","message":{"jsonrpc":"2.0","id":7,"method":"tools/list"}}}'
"#
        .to_string()
    })
    .await;
    let err = outcome.expect_err("claude exited before initialize");
    assert!(err.is_auth_failure(), "an auth failure stays auth: {err:?}");
    assert!(!called.load(Ordering::SeqCst));
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
