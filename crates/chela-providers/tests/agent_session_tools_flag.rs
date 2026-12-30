//! chela#720 review (security-reviewer, Important #1): `--safe-mode` and `--allowedTools`
//! don't remove Claude Code's built-in tools (Bash/Edit/Write/WebFetch) — under
//! `bypassPermissions` they're still callable and never reach chela's PolicyAwareBridge /
//! HookPolicyEngine. `AgentSession::spawn` must pass `--tools ""` so only the bridge's own
//! `mcp__chela__*` tools remain reachable.
//!
//! Unix only: it drives a fake `claude` shell script (chela#1178 T4: no spawn off unix).
#![cfg(unix)]

use tokio::sync::Mutex;

// `CLAUDE_BIN` is a process-global env var; serialize against any other test that sets it.
// A `tokio::sync::Mutex` (not `std::sync::Mutex`) because the guard is held across the
// `AgentSession::spawn(...).await` below — holding a std mutex guard across an await point
// is `clippy::await_holding_lock`, a hard CI error under `-D warnings`.
static CLAUDE_BIN_LOCK: Mutex<()> = Mutex::const_new(());

#[tokio::test]
async fn bridge_spawn_passes_empty_tools_flag() {
    let _guard = CLAUDE_BIN_LOCK.lock().await;

    let dir = std::env::temp_dir().join(format!("chela-720-spawn-tools-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let log = dir.join("argv.log");
    let fake = dir.join("claude");
    // Logs each argv entry on its own line (unlike `$*`, `"$@"` keeps an empty
    // positional argument as its own field instead of dropping it), then idles so
    // `AgentSession::spawn` (which only wires up pipes, never waits) returns promptly.
    exec_support::write_executable(&fake, format!(
            "#!/bin/sh\n: > {log}\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> {log}; done\nwhile :; do sleep 1; done\n",
            log = log.display()
        ));

    let previous_bin = std::env::var_os("CLAUDE_BIN");
    unsafe { std::env::set_var("CLAUDE_BIN", &fake) };

    let session =
        chela_providers::agent_sdk::AgentSession::spawn("agent/claude-sonnet-5", None, &[]).await;

    match previous_bin {
        Some(value) => unsafe { std::env::set_var("CLAUDE_BIN", value) },
        None => unsafe { std::env::remove_var("CLAUDE_BIN") },
    }

    let session = session.expect("bridge spawn succeeds against a fake claude binary");

    // Poll for the log WHILE the session (and its kill_on_drop child) is still alive, and
    // wait for it to go quiet (unchanged across two consecutive reads) rather than merely
    // non-empty: the fake script appends one argv entry per `printf` call, so a lone
    // non-empty check can catch it mid-write and read a truncated prefix. Dropping the
    // session before polling has the same truncation risk from the other direction —
    // kill_on_drop's SIGKILL can land before the forked shell is even scheduled — so the
    // drop happens only after the content is seen stable.
    let mut lines = Vec::new();
    let mut previous = String::new();
    for _ in 0..50 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        let Ok(contents) = std::fs::read_to_string(&log) else {
            continue;
        };
        if !contents.is_empty() && contents == previous {
            lines = contents.lines().map(str::to_string).collect();
            break;
        }
        previous = contents;
    }
    drop(session); // kill_on_drop(true) tears the fake down now that the log is captured
    let _ = std::fs::remove_dir_all(&dir);

    let tools_idx = lines
        .iter()
        .position(|a| a == "--tools")
        .unwrap_or_else(|| panic!("--tools not found in spawn argv: {lines:?}"));
    assert_eq!(
        lines.get(tools_idx + 1).map(String::as_str),
        Some(""),
        "--tools must be followed by an empty string (disables all built-in tools): {lines:?}"
    );
    let sources = lines.iter().position(|a| a == "--setting-sources");
    let sources = sources.unwrap_or_else(|| panic!("--setting-sources not in argv: {lines:?}"));
    assert_eq!(
        lines.get(sources + 1).map(String::as_str),
        Some("user"),
        "the work folder's claude settings must never be loaded: {lines:?}"
    );
}

struct NoTools;
impl chela_kernel::BridgeToolHandler for NoTools {
    fn list_tools(&self) -> Vec<chela_kernel::BridgeTool> {
        vec![]
    }
    fn call_tool(&mut self, _: &str, _: &str) -> chela_kernel::BridgeCallResult {
        chela_kernel::BridgeCallResult::Ok(String::new())
    }
}

/// A `claude` too old for `--setting-sources` fails with a message saying so, and is started
/// once: there is no retry without the flag.
#[tokio::test]
async fn a_claude_without_setting_sources_fails_and_is_not_retried() {
    let _guard = CLAUDE_BIN_LOCK.lock().await;
    let dir = std::env::temp_dir().join(format!("chela-652-old-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let fake = dir.join("claude");
    exec_support::write_executable(
        &fake,
        format!(
            "#!/bin/sh\necho run >> {}\necho \"error: unknown option '--setting-sources'\" >&2\nexit 1\n",
            dir.join("runs").display()
        ),
    );
    unsafe { std::env::set_var("CLAUDE_BIN", &fake) };
    let spawned =
        chela_providers::agent_sdk::AgentSession::spawn("agent/claude-sonnet-5", None, &[]).await;
    unsafe { std::env::remove_var("CLAUDE_BIN") };
    let request = chela_kernel::ApiRequest {
        system_prompt: vec![],
        task_state: None,
        ledger_block: None,
        turn_skill: None,
        messages: vec![chela_context::ConversationMessage::user_text("hi")],
    };
    let outcome = spawned
        .expect("spawn")
        .send_turn(&request, &mut NoTools, None)
        .await;
    let error = outcome.map(|_| ()).expect_err("an old claude cannot run");
    let runs = std::fs::read_to_string(dir.join("runs")).expect("runs");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(error.to_string().contains("update Claude Code"), "{error}");
    assert_eq!(runs, "run\n", "claude was started again without the flag");
}

/// One turn of a fake `claude` that, like the real one, sends stream events (`event`) only
/// when it is asked to. `body` is what it prints after the user message.
async fn turn_of(
    name: &str,
    body: &str,
) -> Result<Vec<chela_kernel::AssistantEvent>, chela_kernel::RuntimeError> {
    let _guard = CLAUDE_BIN_LOCK.lock().await;
    let dir = std::env::temp_dir().join(format!("chela-747-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let fake = dir.join("claude");
    exec_support::write_executable(
        &fake,
        format!(
            r##"#!/bin/bash
partial=
for a in "$@"; do [[ $a == --include-partial-messages ]] && partial=1; done
event() {{ [[ -z $partial ]] || printf '{{"type":"stream_event","event":%s}}\n' "$1"; }}
IFS= read -r init
echo '{{"type":"control_response","success":true}}'
IFS= read -r user
event '{{"type":"message_start","message":{{"id":"m1","model":"claude-sonnet-5","content":[],"usage":{{"input_tokens":2,"cache_read_input_tokens":90,"output_tokens":4}}}}}}'
{body}
"##
        ),
    );
    unsafe { std::env::set_var("CLAUDE_BIN", &fake) };
    let spawned =
        chela_providers::agent_sdk::AgentSession::spawn("agent/claude-sonnet-5", None, &[]).await;
    unsafe { std::env::remove_var("CLAUDE_BIN") };
    let request = chela_kernel::ApiRequest {
        system_prompt: vec![],
        task_state: None,
        ledger_block: None,
        turn_skill: None,
        messages: vec![chela_context::ConversationMessage::user_text("hi")],
    };
    let outcome = spawned
        .expect("spawn")
        .send_turn(&request, &mut NoTools, None)
        .await;
    let _ = std::fs::remove_dir_all(&dir);
    outcome.map(|outcome| outcome.events)
}

/// chela#747: an answer is counted with its last, final output count, and its text arrives
/// once. The `result` total differs, so it cannot stand in for the call's own count.
#[tokio::test]
async fn a_long_answer_is_counted_with_its_final_usage() {
    use chela_kernel::AssistantEvent;
    let events = turn_of(
        "usage",
        r##"event '{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"A long answer"}}'
echo '{"type":"assistant","message":{"id":"m1","model":"claude-sonnet-5","content":[{"type":"text","text":"A long answer"}],"usage":{"input_tokens":2,"cache_read_input_tokens":90,"output_tokens":4}}}'
event '{"type":"message_delta","delta":{"stop_reason":null},"usage":{"output_tokens":20}}'
event '{"type":"message_delta","delta":{"stop_reason":null},"usage":{"output_tokens":487}}'
event '{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{}}'
event '{"type":"message_stop"}'
echo '{"type":"result","session_id":"s","subtype":"success","usage":{"input_tokens":2,"cache_read_input_tokens":90,"output_tokens":500}}'
read -r rest"##,
    )
    .await
    .expect("turn");
    let texts: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            AssistantEvent::TextDelta(text) => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(texts, ["A long answer"]);
    let calls: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            AssistantEvent::SubprocessCall { usage, .. } => Some(usage.expect("usage")),
            _ => None,
        })
        .collect();
    assert_eq!(calls.len(), 1, "{events:?}");
    assert_eq!(calls[0].output_tokens, 487);
    assert_eq!(calls[0].cache_read_input_tokens, 90);
}

/// chela#747: a call that only started, then claude's own sign-in error and a clean exit, is
/// a sign-in failure and not an answer.
#[tokio::test]
async fn a_started_call_does_not_turn_a_rejection_into_an_answer() {
    let error = turn_of(
        "rejected",
        r##"echo '{"type":"assistant","message":{"model":"<synthetic>","content":[{"type":"text","text":"Invalid API key"}]}}'"##,
    )
    .await
    .map(|_| ())
    .expect_err("a rejected turn");
    assert!(error.to_string().contains("rejected the turn"), "{error}");
    assert!(error.is_auth_failure(), "{error}");
}

/// chela#747: a turn that ran a tool is not taken back by a later sign-in error and a clean
/// exit, though its call only started.
#[tokio::test]
async fn a_started_call_that_ran_a_tool_is_not_a_rejection() {
    turn_of(
        "tool",
        r##"echo '{"type":"control_request","request_id":"r","request":{"subtype":"mcp_message","server_name":"chela","message":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"test"}}}}'
IFS= read -r answer
echo '{"type":"assistant","message":{"model":"<synthetic>","content":[{"type":"text","text":"Invalid API key"}]}}'"##,
    )
    .await
    .expect("an incomplete turn");
}

/// chela#747: so with text that arrived only as stream events.
#[tokio::test]
async fn a_started_call_that_streamed_text_is_not_a_rejection() {
    turn_of(
        "streamed",
        r##"event '{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi"}}'
echo '{"type":"assistant","message":{"model":"<synthetic>","content":[{"type":"text","text":"Invalid API key"}]}}'"##,
    )
    .await
    .expect("an incomplete turn");
}

/// chela#747: a delta with no counts leaves the counts of the one before it in place, also
/// when claude ends without a `result`.
#[tokio::test]
async fn an_empty_last_count_does_not_drop_the_one_before() {
    let events = turn_of(
        "empty",
        r##"echo '{"type":"assistant","message":{"id":"m1","model":"claude-sonnet-5","content":[{"type":"text","text":"Hi"}],"usage":{"input_tokens":2,"cache_read_input_tokens":90,"output_tokens":4}}}'
event '{"type":"message_delta","delta":{"stop_reason":null},"usage":{"output_tokens":20}}'
event '{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{}}'
event '{"type":"message_stop"}'"##,
    )
    .await
    .expect("turn");
    let calls: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            chela_kernel::AssistantEvent::SubprocessCall { usage, .. } => Some(*usage),
            _ => None,
        })
        .collect();
    let usage = calls[0].expect("measured");
    assert_eq!((usage.input_tokens, usage.output_tokens), (2, 20));
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
