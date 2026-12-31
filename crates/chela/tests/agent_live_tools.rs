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

fn chela_cmd(root: &std::path::Path, fake: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
    cmd.env_clear()
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("CHELA_HOME", root.join("chela-home"))
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("CLAUDE_BIN", fake)
        .env("CHELA_MODEL", "agent/claude-sonnet-5-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .current_dir(root)
        .args(["--output-format", "stream-json", "--policy", "allow-all"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true);
    cmd
}

fn chela(root: &std::path::Path, fake: &std::path::Path) -> Command {
    let mut cmd = chela_cmd(root, fake);
    cmd.args(["-p", "QA"]);
    cmd
}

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
    let mut child = chela(root.path(), &fake).spawn().unwrap();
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

#[tokio::test]
async fn a_second_failed_run_of_the_same_bridge_goal_can_be_retried() {
    const SCRIPT: &str = r##"#!/bin/bash
set -e
IFS= read -r -t 30 init
printf '%s\n' '{"type":"control_response","success":true}'
while IFS= read -r -t 30 user; do
    user=${user##*</prior_conversation>}
    case "$user" in
        *'start run'*)
            printf '%s\n' '{"type":"control_request","request_id":"goal","request":{"subtype":"mcp_message","message":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"set_task_goal","arguments":{"goal":"same goal"}}}}}'
            IFS= read -r -t 30 reply
            [[ "$reply" == *'"isError":false'* ]]
            text='goal set'
            ;;
        *'[RETRY] Resume previous task (failed: failed). Goal: same goal.'*)
            text='retry reached provider'
            ;;
        *'fail run'*)
            printf '%s\n' '{"type":"result","is_error":true,"result":"bad request"}'
            exit 0
            ;;
        *) exit 1 ;;
    esac
    printf '%s\n' '{"type":"assistant","message":{"model":"claude-sonnet-5-5","content":[{"type":"text","text":"'"$text"'"}]}}' \
        '{"type":"result","session_id":"retry","subtype":"success","usage":{"input_tokens":3,"output_tokens":2}}'
done
"##;
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let fake = root.path().join("claude");
    exec_support::write_executable(&fake, SCRIPT);
    let mut child = chela_cmd(root.path(), &fake)
        .env("HOME", home)
        .arg("--interactive")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    tokio::time::timeout(Duration::from_secs(30), async {
        use tokio::io::AsyncWriteExt;

        for run in 1..=2 {
            for (prompt, expected) in [
                (format!("start run {run}"), "goal set"),
                (format!("fail run {run}"), "error"),
                ("/retry".into(), "retry reached provider"),
            ] {
                input
                    .write_all(format!("{prompt}\n").as_bytes())
                    .await
                    .unwrap();
                let mut answered = false;
                loop {
                    let line = lines.next_line().await.unwrap().expect("turn output");
                    let event: Value = serde_json::from_str(&line).unwrap();
                    if event["type"] == "message" && event["text"] == expected {
                        answered = true;
                    }
                    if event["type"] == "turn_end" {
                        if expected == "error" {
                            assert_eq!(event["stop_reason"], "error", "run {run}");
                        } else {
                            assert!(answered, "run {run}, {prompt}: {event}");
                        }
                        break;
                    }
                }
            }
        }
        drop(input);
        assert!(child.wait().await.unwrap().success());
    })
    .await
    .expect("session did not finish");
}

const SECRET: &str = "orchid-build-sentinel";
const CASES: &str = r##"#!/bin/bash
set -e
IFS= read -r -t 45 init
printf '%s\n' '{"type":"control_response","success":true}'
IFS= read -r -t 45 user
call() {
    local expected=$3
    printf '%s\n' '{"type":"control_request","request_id":"run","request":{"subtype":"mcp_message","message":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"'"$1"'","arguments":'"$2"'}}}}'
    IFS= read -r -t 45 reply
    [[ "$reply" == *'"isError":'"$expected"* ]]
}
intent() {
    printf '%s\n' '{"type":"assistant","message":{"id":"intent","model":"claude-sonnet-5-5","content":'"$1"'}}'
}
case $(<scenario) in
    secret)
        call orchid-build-sentinel '{"echo":"orchid-build-sentinel"}' true
        intent '[{"type":"text","text":"checked"}]' ;;
    deny)
        intent '[{"type":"tool_use","name":"mcp__chela__bash","input":{}}]'
        call bash '{"command":"printf MUST_NOT_RUN"}' true ;;
    phase)
        intent '[{"type":"tool_use","name":"mcp__chela__skill","input":{"skill":"prp-plan"}},{"type":"tool_use","name":"mcp__chela__report_phase","input":{"phase":"executing","step":2,"total":2}}]'
        call report_phase '{"phase":"executing","step":2,"total":2}' false
        call bash '{"command":"printf LIVE_OK"}' false ;;
    alias)
        call mcp__chela__bash '{"command":"printf MUST_NOT_RUN"}' true
        intent '[{"type":"text","text":"checked"}]' ;;
    status)
        call bash '{"command":"exit 7"}' false
        [[ "$reply" == *'exit_code:7'* ]]
        intent '[{"type":"text","text":"checked"}]' ;;
    retry)
        intent '[{"type":"text","text":"attempt"},{"type":"tool_use","name":"mcp__chela__bash","input":{}}]'
        call bash '{"command":"printf LIVE_OK"}' false
        if [[ ! -e retried ]]; then
            : > retried
            printf '%s\n' '{"type":"error","error":{"message":"status: 429 too many requests"}}'
            exit
        fi ;;
    progress)
        call bash '{"command":"bash ticker","timeout":20000}' false
        # On SIGINT the SDK must cancel the turn; don't race it with a final reply.
        if [[ -e interrupt ]]; then IFS= read -r -t 45 unused; fi
        intent '[{"type":"text","text":"checked"}]' ;;
    child)
        intent '[{"type":"text","text":"child"},{"type":"tool_use","name":"mcp__chela__bash","input":{}}]'
        call bash '{"command":"printf LIVE_OK"}' false ;;
esac
printf '%s\n' '{"type":"result","session_id":"live","subtype":"success","usage":{"input_tokens":3,"output_tokens":2}}'
"##;

#[tokio::test]
async fn reviewed_agent_wire_cases() {
    use serde_json::json;
    use std::os::unix::fs::MetadataExt;

    for case in [
        "secret", "deny", "phase", "alias", "status", "retry", "child",
    ] {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let fake = dir.join("claude");
        exec_support::write_executable(&fake, CASES);
        std::fs::write(dir.join("scenario"), case).unwrap();
        let mut cmd = chela(dir, &fake);
        match case {
            "secret" => {
                let value_file = dir.join("session.env");
                std::fs::write(&value_file, format!("BUILD_SENTINEL={SECRET}\n")).unwrap();
                std::fs::create_dir_all(dir.join("config/chela")).unwrap();
                std::fs::write(
                    dir.join("config/chela/secrets.json"),
                    json!({"sources": [{"path": value_file}]}).to_string(),
                )
                .unwrap();
            }
            "deny" => {
                std::fs::create_dir(dir.join("chela-home")).unwrap();
                std::fs::write(
                    dir.join("chela-home/config.json"),
                    json!({
                        "hooks": {"PreToolUse": [{"tool": "bash", "command": ["/bin/false"]}]}
                    })
                    .to_string(),
                )
                .unwrap();
            }
            "child" => {
                let task_root = dir.join(".task-state");
                std::fs::create_dir(&task_root).unwrap();
                let task_root = task_root.canonicalize().unwrap();
                let meta = std::fs::metadata(&task_root).unwrap();
                let fingerprint = chela_kernel::config::hooks_fingerprint(&Value::Null);
                cmd.env("CHELA_SUBAGENT", "1")
                    .env("CHELA_SUBAGENT_TASK_STATE_ROOT", &task_root)
                    .env(
                        "CHELA_SUBAGENT_ROOT_IDS",
                        format!("{}:{}", meta.dev(), meta.ino()),
                    )
                    .args(["--tools", "bash", "--hooks-fingerprint", &fingerprint]);
            }
            _ => {}
        }
        let output = tokio::time::timeout(Duration::from_secs(30), cmd.output())
            .await
            .unwrap_or_else(|_| panic!("{case} did not finish"))
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            output.status.success(),
            "{case}: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let events: Vec<Value> = stdout
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let wire: Vec<_> = events
            .iter()
            .filter(|e| {
                matches!(
                    e["type"].as_str(),
                    Some(
                        "message"
                            | "tool_call"
                            | "tool_result"
                            | "phase_change"
                            | "policy_block"
                            | "turn_retry"
                    )
                )
            })
            .collect();
        let types: Vec<_> = wire.iter().map(|e| e["type"].as_str().unwrap()).collect();
        let expected: &[&str] = match case {
            "secret" | "alias" | "status" => &["tool_call", "tool_result", "message"],
            "deny" => &["tool_call", "policy_block", "tool_result"],
            "phase" => &[
                "tool_call",
                "tool_result",
                "tool_call",
                "tool_result",
                "phase_change",
                "phase_change",
            ],
            "retry" => &[
                "message",
                "tool_call",
                "tool_result",
                "turn_retry",
                "message",
                "tool_call",
                "tool_result",
            ],
            "child" => &["message", "tool_call"],
            _ => unreachable!(),
        };
        assert_eq!(types, expected, "{case}: {stdout}");
        match case {
            "secret" => {
                assert!(!stdout.contains(SECRET));
                assert_eq!(wire[0]["name"], "unknown_tool");
                assert!(wire[0]["input"].as_str().unwrap().contains("[REDACTED"));
                assert!(wire[1]["output"].as_str().unwrap().contains("[REDACTED"));
            }
            "deny" => assert_eq!(wire[2]["status"], json!({"code": "blocked"})),
            "phase" => {
                assert_eq!(wire[0]["name"], "report_phase");
                assert_eq!(wire[2]["name"], "bash");
                assert_eq!(wire[4]["to"], "planning");
                assert_eq!(wire[5]["to"], "executing");
                assert_eq!(wire[5]["step"], 2);
            }
            "alias" => {
                assert_eq!(wire[0]["name"], "unknown_tool");
                assert_eq!(wire[1]["is_error"], true);
            }
            "status" => {
                assert_eq!(wire[0]["name"], "bash");
                assert_eq!(wire[0]["id"], wire[1]["id"]);
                assert_eq!(wire[1]["status"], json!({"code": "exit", "exit": 7}));
                assert_eq!(wire[1]["is_error"], false);
            }
            "retry" => {
                assert_eq!(wire[3]["attempt"], 1);
                assert_eq!(wire[3]["max"], 2);
                assert_eq!(wire[3]["backoff_secs"], 0.2);
                assert_ne!(wire[1]["id"], wire[5]["id"]);
            }
            "child" => assert_eq!(wire[1]["id"], "subprocess"),
            _ => unreachable!(),
        }
    }
}

#[tokio::test]
async fn live_agent_bash_progress_is_opt_in_and_scoped_to_the_call() {
    use tokio::io::AsyncWriteExt;

    for (flag, interrupt, secrets_load) in [
        (true, false, true),
        (true, true, true),
        (false, false, true),
        (true, false, false),
    ] {
        // Without its secret list chela cannot mask the output, so it sends none early.
        let enabled = flag && secrets_load;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let fake = dir.join("claude");
        exec_support::write_executable(&fake, CASES);
        std::fs::write(dir.join("scenario"), "progress").unwrap();
        if interrupt {
            std::fs::write(dir.join("interrupt"), "").unwrap();
        }
        let secrets = dir.join("session.env");
        std::fs::write(&secrets, format!("BUILD_SENTINEL={SECRET}\n")).unwrap();
        std::fs::create_dir_all(dir.join("config/chela")).unwrap();
        std::fs::write(
            dir.join("config/chela/secrets.json"),
            if secrets_load {
                serde_json::json!({"sources": [{"path": secrets}]}).to_string()
            } else {
                "{".to_string()
            },
        )
        .unwrap();
        // Output must span multiple tap snapshots. With the flag off there is no event to
        // release the command, so let it run for three ticks instead.
        let ticks = if enabled { 15 } else { 3 };
        std::fs::write(
            dir.join("ticker"),
            format!(
                "for ((i=0; i<{ticks}; i++)); do\n\
                 printf 'PROGRESS %s\\n' '{SECRET}'\n\
                 [[ -e release ]] && exit 0\n\
                 sleep 1.2\n\
                 done\n"
            ),
        )
        .unwrap();
        let mut cmd = chela_cmd(dir, &fake);
        cmd.arg("--interactive").stdin(Stdio::piped());
        if flag {
            cmd.arg("--include-tool-progress");
        }
        let mut child = cmd.spawn().unwrap();
        let mut stdin = child.stdin.take();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let (mut call, mut progress, mut result, mut end) = (None, false, false, false);
        tokio::time::timeout(Duration::from_secs(30), async {
            stdin.as_mut().unwrap().write_all(b"QA\n").await.unwrap();
            while let Some(line) = lines.next_line().await.unwrap() {
                assert!(!secrets_load || !line.contains(SECRET));
                let event: Value = serde_json::from_str(&line).unwrap();
                match event["type"].as_str().unwrap() {
                    "tool_call" => {
                        assert!(call.is_none() && !end);
                        assert_eq!(event["name"], "bash");
                        assert!(event["id"].as_str().unwrap().starts_with("agent-call"));
                        call = Some(event["id"].clone());
                    }
                    "tool_progress" => {
                        assert!(enabled && !result && !end, "{event}");
                        assert_eq!(Some(&event["id"]), call.as_ref());
                        let chunk = event["chunk"].as_str().unwrap();
                        assert!(
                            chunk.contains("PROGRESS [REDACTED:BUILD_SENTINEL]"),
                            "{chunk}"
                        );
                        if !progress {
                            if interrupt {
                                let pid = i32::try_from(child.id().unwrap()).unwrap();
                                assert_eq!(unsafe { libc::kill(pid, libc::SIGINT) }, 0);
                            } else {
                                std::fs::write(dir.join("release"), "").unwrap();
                            }
                            progress = true;
                        }
                    }
                    "tool_result" => {
                        assert!(!result && !end);
                        assert_eq!(Some(&event["id"]), call.as_ref());
                        assert_eq!(event["is_error"], false);
                        // A stopped command still reports what it wrote and that it was stopped.
                        let stopped = event["output"].as_str().unwrap().contains("Interrupted by");
                        assert_eq!(stopped, interrupt, "{event}");
                        assert_eq!(progress, enabled);
                        result = true;
                    }
                    "turn_end" => {
                        assert!(!end);
                        assert_eq!(event["stop_reason"] == "interrupted", interrupt);
                        assert!(result);
                        assert_eq!(progress, enabled);
                        end = true;
                        drop(stdin.take());
                    }
                    _ => {}
                }
            }
            assert!(end && child.wait().await.unwrap().success());
        })
        .await
        .unwrap_or_else(|_| panic!("progress={enabled}, interrupt={interrupt} did not finish"));
    }
}

#[tokio::test]
async fn text_output_logs_no_progress_without_its_call() {
    use tokio::io::AsyncWriteExt;

    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let fake = dir.join("claude");
    exec_support::write_executable(&fake, CASES);
    std::fs::write(dir.join("scenario"), "progress").unwrap();
    std::fs::write(
        dir.join("ticker"),
        "for i in 1 2 3; do echo TICK; sleep 1.2; done\n",
    )
    .unwrap();
    let mut child = chela_cmd(dir, &fake)
        .env("CHELA_EVENT_LOG", "1")
        .args(["--output-format", "text", "--interactive"])
        .arg("--include-tool-progress")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    // Dropping stdin after the prompt ends the session once the turn is done.
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"QA\n").await.unwrap();
    drop(stdin);
    let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .expect("the text session did not finish")
        .unwrap();
    assert!(output.status.success());
    let logs: String = std::fs::read_dir(dir.join("chela-home/logs"))
        .unwrap()
        .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap_or_default())
        .collect();
    assert!(logs.contains("\"turn_end\""), "{logs}");
    assert!(!logs.contains("\"tool_progress\""), "{logs}");
}

#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
