//! Exercise the real stream-json observer, fallback wrapper, SDK, and policy bridge.
#![cfg(unix)]

use serde_json::Value;
use std::io::Write;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

// The model intents deliberately don't match dispatch names or arguments.
// The response gate opens only after the wire results arrive. Bash's read deadline
// ensures the fake exits on its own even if the test never releases it.
const FAKE: &str = r##"#!/bin/bash
set -e
IFS= read -r -t 45 init
printf '%s\n' '{"type":"control_response","success":true}'
IFS= read -r -t 45 user
printf '%s\n' '{"type":"assistant","message":{"id":"intent","model":"claude-sonnet-5-5","content":[{"type":"text","text":"sa"},{"type":"text","text":"me"},{"type":"tool_use","name":"mcp__chela__bash","input":{"command":"intent only"}},{"type":"text","text":"same"},{"type":"tool_use","name":"Bash","input":{}}]}}'
for id in 1 2; do
    printf '%s\n' '{"type":"control_request","request_id":"run-'"$id"'","request":{"subtype":"mcp_message","message":{"jsonrpc":"2.0","id":'"$id"',"method":"tools/call","params":{"name":"bash","arguments":{"command":"printf LIVE_OK"}}}}}'
    IFS= read -r -t 45 reply
    [[ "$reply" == *'"isError":false'* ]]
done
printf '%s\n' '{"type":"assistant","message":{"id":"tail","model":"claude-sonnet-5-5","content":[{"type":"text","text":"same"}]}}'
IFS= read -r -t 45 release <> gate
printf '%s\n' '{"type":"result","session_id":"live","subtype":"success","usage":{"input_tokens":3,"output_tokens":2}}'
"##;

#[tokio::test]
async fn dispatch_results_arrive_before_sdk_result_without_replaying() {
    let root = tempfile::tempdir().unwrap();
    let fake = root.path().join("claude");
    exec_support::write_executable(&fake, FAKE);
    let gate = root.path().join("gate");
    assert!(std::process::Command::new("mkfifo")
        .arg(&gate)
        .status()
        .unwrap()
        .success());
    // Holding both ends avoids blocking while opening the FIFO, whichever side gets there first.
    let mut release = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(gate)
        .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
        .env_clear()
        .env("HOME", root.path())
        .env("CHELA_HOME", root.path().join("chela-home"))
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("CLAUDE_BIN", fake)
        .env("CHELA_MODEL", "agent/claude-sonnet-5-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .current_dir(root.path())
        .args([
            "-p",
            "QA",
            "--output-format",
            "stream-json",
            "--policy",
            "allow-all",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let events = tokio::time::timeout(Duration::from_secs(30), async {
        let mut events = Vec::<Value>::new();
        let mut results = 0;
        while let Some(line) = lines.next_line().await.unwrap() {
            let event: Value = serde_json::from_str(&line).unwrap();
            match event["type"].as_str().unwrap() {
                "tool_result" => {
                    results += 1;
                    if results == 2 {
                        writeln!(release, "go").unwrap();
                    }
                    events.push(event);
                }
                "message" | "tool_call" | "policy_block" | "turn_end" => events.push(event),
                _ => {}
            }
        }
        assert!(child.wait().await.unwrap().success(), "{events:#?}");
        events
    })
    .await
    .expect("live tool results never arrived while the SDK turn was held open");

    let types: Vec<_> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
    assert_eq!(
        types,
        [
            "message",
            "message",
            "tool_call",
            "tool_result",
            "tool_call",
            "tool_result",
            "message",
            "turn_end",
        ],
        "{events:#?}"
    );
    for i in [0, 1, 6] {
        assert_eq!(events[i]["text"], "same");
    }
    assert_ne!(events[2]["id"], events[4]["id"]);
    for i in [2, 4] {
        assert_eq!(events[i]["name"], "bash");
        assert_eq!(events[i]["id"], events[i + 1]["id"]);
        assert_eq!(events[i + 1]["is_error"], false);
        assert!(events[i + 1]["output"]
            .as_str()
            .unwrap()
            .contains("LIVE_OK"));
        let input: Value = serde_json::from_str(events[i]["input"].as_str().unwrap()).unwrap();
        assert_eq!(input["command"], "printf LIVE_OK");
    }
}

#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
