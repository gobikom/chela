//! chela#1478: claude sends the MCP bridge's `control_request` (`initialize`, `tools/list`)
//! BEFORE it answers chela's own `initialize`. The startup loop used to drop it, so claude only
//! asked again after ~30 s. The startup loop must answer it at once.
//!
//! The fake `claude` blocks on a stdin `read` until chela answers the MCP request, and only then
//! sends its initialize response. No sleeps: with the bug the handshake never completes (the
//! session's own 30 s startup timeout is the only way out, as an error); with the fix it completes
//! as soon as the answer is written.
//!
//! Unix only: it drives a fake `claude` shell script.
#![cfg(unix)]

use chela_context::ConversationMessage;
use chela_kernel::{ApiRequest, BridgeCallResult, BridgeTool, BridgeToolHandler};
use std::os::unix::fs::PermissionsExt;
use tokio::sync::Mutex;

// `CLAUDE_BIN` is process-global; the guard is held across awaits, so a tokio mutex.
static CLAUDE_BIN_LOCK: Mutex<()> = Mutex::const_new(());

struct OneTool;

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
        BridgeCallResult::Ok(String::new())
    }
}

#[tokio::test]
async fn startup_answers_mcp_request_sent_before_initialize_response() {
    let _guard = CLAUDE_BIN_LOCK.lock().await;

    let dir = std::env::temp_dir().join(format!("chela-1478-startup-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let seen = dir.join("mcp_answer.log");
    let fake = dir.join("claude");
    // 1. read chela's initialize  2. send an MCP tools/list request  3. BLOCK until chela
    // answers it (recorded to a file)  4. only then answer the initialize  5. serve one turn.
    let script = format!(
        r#"#!/bin/sh
read init
printf '%s\n' '{{"type":"control_request","request_id":"mcp1","request":{{"subtype":"mcp_message","server_name":"chela","message":{{"jsonrpc":"2.0","id":7,"method":"tools/list"}}}}}}'
read answer
printf '%s\n' "$answer" > {seen}
printf '%s\n' '{{"type":"control_response","success":true,"response":{{"request_id":"req_init"}}}}'
read user
printf '%s\n' '{{"type":"assistant","message":{{"content":[{{"type":"text","text":"hi"}}]}}}}'
printf '%s\n' '{{"type":"result","session_id":"s1","subtype":"success"}}'
"#,
        seen = seen.display()
    );
    std::fs::write(&fake, script).expect("write fake claude");
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("chmod");

    let previous_bin = std::env::var_os("CLAUDE_BIN");
    unsafe { std::env::set_var("CLAUDE_BIN", &fake) };
    let spawned = chela_providers::agent_sdk::AgentSession::spawn(
        "agent/claude-sonnet-5",
        None,
        &OneTool.list_tools(),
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
    let outcome = session
        .send_turn(&request, &mut OneTool, None)
        .await
        .expect("startup completes: the MCP request was answered before initialize returned");
    let answer = std::fs::read_to_string(&seen).expect("fake claude saw an answer");
    let _ = std::fs::remove_dir_all(&dir);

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
