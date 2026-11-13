//! chela#651 P1a-int (AC-649-Z, kernel half): an interrupt PRE-EMPTS a running
//! bash tool and an in-flight provider stream, end to end through shipping code.
//!
//! Its own test binary: the session token is process-wide (`install_session_token`
//! is first-install-wins), so the tests here serialise on one lock and reset it.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use chela_kernel::interrupt::{install_session_token, CancellationToken};
use chela_kernel::{
    ApiClient, ApiRequest, AssistantEvent, ContentBlock, ConversationMessage, ConversationRuntime,
    LoopConfig, PermissionPolicy, RuntimeError, Session, StreamOutcome, TurnEnd,
};
use chela_providers::{AuthSource, Credential};
use chela_tools::{chela_tool_specs, AnthropicRuntimeClient, ChelaToolExecutor};

fn session_token() -> (MutexGuard<'static, ()>, CancellationToken) {
    static LOCK: Mutex<()> = Mutex::new(());
    static TOKEN: OnceLock<CancellationToken> = OnceLock::new();
    let guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let token = TOKEN.get_or_init(CancellationToken::new).clone();
    assert!(
        install_session_token(&token),
        "this binary installs one token"
    );
    token.reset();
    (guard, token)
}

/// `pgrep -fx`: the WHOLE command line must equal `pattern`, so the marker
/// `sleep N` matches only that sleep — never the shell whose script merely
/// contains the text (a match on the shell fired before `trap` was set).
/// Fails loudly if pgrep itself cannot run (a missing pgrep must not turn
/// every "no survivor" check into a vacuous pass).
fn pgrep(pattern: &str) -> bool {
    let status = std::process::Command::new("pgrep")
        .args(["-fx", pattern])
        .stdout(std::process::Stdio::null())
        .status()
        .expect("pgrep must be runnable for this test");
    match status.code() {
        Some(0) => true,
        Some(1) => false,
        other => panic!("pgrep -f {pattern:?} failed: {other:?}"),
    }
}

/// Turn 1 runs a bash tree that IGNORES SIGTERM (so the 5 s SIGKILL escalation
/// is on the path) plus a background sleep (the orphan candidate). Turn 2 is a
/// plain reply: the next prompt must run.
struct Script {
    command: String,
    calls: usize,
}

impl ApiClient for Script {
    fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
        self.calls += 1;
        let events = if self.calls == 1 {
            let input = serde_json::json!({ "command": self.command, "timeout": 120_000 });
            vec![
                AssistantEvent::ToolUse {
                    id: "toolu_long".to_string(),
                    name: "bash".to_string(),
                    input: input.to_string(),
                },
                AssistantEvent::MessageStop,
            ]
        } else {
            vec![
                AssistantEvent::TextDelta("the next prompt ran".to_string()),
                AssistantEvent::MessageStop,
            ]
        };
        Ok(StreamOutcome {
            events,
            provider_finished: true,
        })
    }
}

/// Run `command_head` + a SIGTERM-ignoring loop as the bash tool, interrupt it
/// once its marker `sleep` is demonstrably running, and check the bound, the
/// teardown and the next prompt.
fn interrupt_a_bash_tree(command_head: &str, marker_secs: u32) {
    let (_lock, token) = session_token();
    let workspace =
        std::env::temp_dir().join(format!("chela-int-{}-{marker_secs}", std::process::id()));
    std::fs::create_dir_all(&workspace).expect("workspace");
    let previous: PathBuf = std::env::current_dir().expect("cwd");
    std::env::set_current_dir(&workspace).expect("enter workspace");

    // A duration nothing else on the host uses, so pgrep finds only ours.
    let orphan = format!("sleep {}", marker_secs + std::process::id() % 1000);
    // The trap comes FIRST: the marker sleep inherits the ignored SIGTERM, so
    // once pgrep sees it the whole tree demonstrably ignores TERM.
    let command = format!("{command_head}trap '' TERM; {orphan} & while :; do sleep 1; done");
    let allowed: BTreeSet<String> = chela_tool_specs()
        .iter()
        .map(|s| s.name.to_string())
        .collect();
    let mut runtime = ConversationRuntime::new(
        Session::new(),
        Script { command, calls: 0 },
        ChelaToolExecutor::new().with_allowed_tools(allowed),
        PermissionPolicy::allow_all(),
        vec!["interrupt test".to_string()],
    )
    .with_max_iterations(4);
    runtime.with_interrupt_token(token.clone());

    // Interrupt only once the tree is demonstrably running; if it never
    // starts, the test fails instead of cancelling anyway.
    let cancelled_at = Arc::new(Mutex::new(None));
    let canceller = {
        let (token, orphan, cancelled_at) = (token.clone(), orphan.clone(), cancelled_at.clone());
        std::thread::spawn(move || {
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(20) {
                if pgrep(&orphan) {
                    *cancelled_at.lock().unwrap() = Some(Instant::now());
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            token.cancel(); // always, so a failed start cannot hang the turn
        })
    };
    let first = runtime.run_turn("run the long command");
    let returned_at = Instant::now();
    canceller.join().expect("canceller");
    let cancelled_at = cancelled_at
        .lock()
        .unwrap()
        .expect("the bash tree never started");
    let orphan_survived = pgrep(&orphan);

    token.reset(); // the supervisor re-arms before the next turn
    let second = runtime.run_turn("and now something else");
    std::env::set_current_dir(previous).expect("restore cwd");
    let _ = std::fs::remove_dir_all(&workspace);

    let first = first.expect("interrupted turn is Ok");
    assert_eq!(first.ended, TurnEnd::Interrupted);
    let waited = returned_at.duration_since(cancelled_at);
    assert!(
        waited < Duration::from_secs(6),
        "turn ended {waited:?} after the interrupt"
    );
    assert!(
        waited >= Duration::from_secs(4),
        "SIGTERM was ignored, so SIGKILL came after the grace ({waited:?})"
    );
    assert!(
        !orphan_survived,
        "the background `{orphan}` survived the interrupt"
    );
    let second = second.expect("next prompt runs");
    assert_eq!(second.ended, TurnEnd::AssistantStopped);
}

#[test]
fn interrupt_tears_down_a_running_bash_tree_within_6s_and_the_next_prompt_runs() {
    interrupt_a_bash_tree("", 7000);
}

/// The child closes both pipes first, so the capture loop ends at EOF and the
/// interrupt must be honoured by the REAP phase (round-1 finding).
#[test]
fn interrupt_reaches_a_bash_tree_that_closed_its_own_pipes() {
    interrupt_a_bash_tree("exec >/dev/null 2>&1; ", 8000);
}

/// A provider that answers the headers and the first event, then goes silent
/// while holding the connection open.
fn stalling_provider() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut line = String::new();
        while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
            line.clear(); // headers; the body is not needed
        }
        let event = concat!(
            "event: message_start\n",
            r#"data: {"type":"message_start","message":{"id":"m","type":"message","role":"assistant","content":[],"model":"claude-opus-5","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}}"#,
            "\n\n"
        );
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{event}\r\n",
            event.len()
        );
        let _ = stream.flush();
        std::thread::sleep(Duration::from_secs(60)); // stall
    });
    port
}

#[test]
fn interrupt_drops_a_stalled_provider_stream_at_once() {
    let (_lock, token) = session_token();
    let port = stalling_provider();
    let mut client = AnthropicRuntimeClient::with_auth(
        AuthSource::ApiKey(Credential::new("test-key-not-a-credential")),
        "claude-opus-5",
        LoopConfig::default(),
        BTreeSet::from(["read_file".to_string()]),
    )
    .expect("runtime client")
    .with_base_url(format!("http://127.0.0.1:{port}"));
    let canceller = {
        let token = token.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            token.cancel();
        })
    };
    let start = Instant::now();
    let result = client.stream(ApiRequest {
        system_prompt: vec!["interrupt test".to_string()],
        task_state: None,
        messages: vec![ConversationMessage::user_text("hello")],
    });
    let elapsed = start.elapsed();
    canceller.join().expect("canceller");
    token.reset();

    let error = result.expect_err("an interrupted stream is not a result");
    assert!(error.to_string().contains("interrupted"), "{error}");
    assert!(
        elapsed < Duration::from_secs(2),
        "stream dropped after {elapsed:?}"
    );
}

/// Turn 1 asks `await_reply` to wait on a reply dir that never receives a
/// reply (300s timeout). Turn 2 is a plain reply: the next prompt must run.
struct AwaitReplyScript {
    reply_dir: String,
    timeout_secs: u64,
    calls: usize,
}

impl ApiClient for AwaitReplyScript {
    fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
        self.calls += 1;
        let events = if self.calls == 1 {
            let input = serde_json::json!({ "reply_dir": self.reply_dir, "timeout_secs": self.timeout_secs });
            vec![
                AssistantEvent::ToolUse {
                    id: "toolu_await".to_string(),
                    name: "await_reply".to_string(),
                    input: input.to_string(),
                },
                AssistantEvent::MessageStop,
            ]
        } else {
            vec![
                AssistantEvent::TextDelta("the next prompt ran".to_string()),
                AssistantEvent::MessageStop,
            ]
        };
        Ok(StreamOutcome {
            events,
            provider_finished: true,
        })
    }
}

/// chela#827 PR-C (AC-C1): `await_reply`'s poll sleep is cancellation-aware,
/// so a turn interrupt does not have to wait out the rest of a 300s
/// `timeout_secs` — it wakes within one poll tick and returns an
/// `interrupted` tool result, and the turn ends `Interrupted` within 6s.
#[test]
fn interrupt_makes_await_reply_return_interrupted_within_6s() {
    let (_lock, token) = session_token();
    let dir = std::env::temp_dir().join(format!("chela-int-await-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workspace");

    let allowed: BTreeSet<String> = BTreeSet::from(["await_reply".to_string()]);
    let mut runtime = ConversationRuntime::new(
        Session::new(),
        AwaitReplyScript {
            reply_dir: dir.to_string_lossy().into_owned(),
            timeout_secs: 300,
            calls: 0,
        },
        ChelaToolExecutor::new().with_allowed_tools(allowed),
        PermissionPolicy::allow_all(),
        vec!["interrupt test".to_string()],
    )
    .with_max_iterations(4);
    runtime.with_interrupt_token(token.clone());

    // Cancel shortly after the turn starts — await_reply has not found a
    // reply file yet, so it is in (or about to enter) its poll sleep.
    let cancelled_at = Arc::new(Mutex::new(None));
    let canceller = {
        let (token, cancelled_at) = (token.clone(), cancelled_at.clone());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            *cancelled_at.lock().unwrap() = Some(Instant::now());
            token.cancel();
        })
    };
    let first = runtime.run_turn("wait for the reply");
    let returned_at = Instant::now();
    canceller.join().expect("canceller");
    let cancelled_at = cancelled_at.lock().unwrap().expect("cancel recorded");

    token.reset(); // the supervisor re-arms before the next turn
    let second = runtime.run_turn("and now something else");
    let _ = std::fs::remove_dir_all(&dir);

    let first = first.expect("interrupted turn is Ok");
    assert_eq!(first.ended, TurnEnd::Interrupted);
    let waited = returned_at.duration_since(cancelled_at);
    assert!(
        waited < Duration::from_secs(6),
        "turn ended {waited:?} after the interrupt"
    );
    // await_reply's poll sleep wakes within one POLL_INTERVAL (100ms,
    // chela-kernel's sleep_unless_cancelled) of cancellation — bound tightly
    // so a regression that falls back to waiting out some other timer still
    // fails this test even though it would stay under the 6s invariant ceiling.
    assert!(
        waited < Duration::from_millis(500),
        "expected a near-immediate wake (one poll tick), got {waited:?}"
    );
    let await_result = runtime
        .session()
        .messages
        .iter()
        .flat_map(|m| m.blocks.iter())
        .find_map(|block| match block {
            ContentBlock::ToolResult {
                tool_name, output, ..
            } if tool_name == "await_reply" => Some(output.clone()),
            _ => None,
        })
        .expect("await_reply tool result present");
    assert!(
        await_result.contains("\"interrupted\""),
        "got: {await_result}"
    );

    let second = second.expect("next prompt runs");
    assert_eq!(second.ended, TurnEnd::AssistantStopped);
}

/// chela#827 PR-C: inside `await_reply`'s
/// own loop (await_reply.rs), the cancellation check runs right after the
/// poll sleep, on every iteration, before the loop ever gets back to the
/// top to re-check the deadline — so a cancellation observed during that
/// sleep wins and reports `interrupted`, even when the deadline has ALSO
/// already elapsed by the time the sleep ends. Pinned here with
/// `timeout_secs: 1` (so the deadline is long past by the time the 1.5s
/// canceller fires, during the loop's fixed 5s poll tick) to distinguish it
/// from the realistic AC-C1 case covered above (300s timeout, cancelled
/// almost immediately, deadline nowhere near elapsed).
#[test]
fn cancellation_wins_over_an_already_elapsed_timeout() {
    let (_lock, token) = session_token();
    let dir = std::env::temp_dir().join(format!("chela-int-await-elapsed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workspace");

    let allowed: BTreeSet<String> = BTreeSet::from(["await_reply".to_string()]);
    let mut runtime = ConversationRuntime::new(
        Session::new(),
        AwaitReplyScript {
            reply_dir: dir.to_string_lossy().into_owned(),
            timeout_secs: 1,
            calls: 0,
        },
        ChelaToolExecutor::new().with_allowed_tools(allowed),
        PermissionPolicy::allow_all(),
        vec!["interrupt test".to_string()],
    )
    .with_max_iterations(4);
    runtime.with_interrupt_token(token.clone());

    // Cancel well after await_reply's own 1s deadline has elapsed, but
    // still inside its fixed 5s poll-tick sleep (POLL_INTERVAL_SECS) — the
    // only way to observe the deadline-vs-cancellation race deterministically.
    let canceller = {
        let token = token.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1500));
            token.cancel();
        })
    };
    let first = runtime.run_turn("wait for the reply");
    canceller.join().expect("canceller");
    token.reset();
    let _ = std::fs::remove_dir_all(&dir);

    let first = first.expect("interrupted turn is Ok");
    assert_eq!(first.ended, TurnEnd::Interrupted);
    let await_result = runtime
        .session()
        .messages
        .iter()
        .flat_map(|m| m.blocks.iter())
        .find_map(|block| match block {
            ContentBlock::ToolResult {
                tool_name, output, ..
            } if tool_name == "await_reply" => Some(output.clone()),
            _ => None,
        })
        .expect("await_reply tool result present");
    assert!(
        await_result.contains("\"interrupted\""),
        "cancellation must win over an already-elapsed timeout, got: {await_result}"
    );
}

/// chela#827 PR-C (review round 1, pr-test-analyzer): `await_reply`'s loop
/// checks `reply_file.is_file()` only at the TOP of the loop, so a reply
/// written mid-sleep and a cancellation observed right after that same
/// sleep race — cancellation wins even though the very next top-of-loop
/// check would have seen the reply. This pins that current precedence
/// (not a decision that it is the right one) and proves it is lossless: a
/// second, uncancelled call against the same dir still returns the reply.
#[test]
fn reply_that_arrives_during_a_cancelled_sleep_is_reported_interrupted_not_delivered() {
    let (_lock, token) = session_token();
    let dir = std::env::temp_dir().join(format!("chela-int-await-race-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workspace");

    let allowed: BTreeSet<String> = BTreeSet::from(["await_reply".to_string()]);
    let mut runtime = ConversationRuntime::new(
        Session::new(),
        AwaitReplyScript {
            reply_dir: dir.to_string_lossy().into_owned(),
            timeout_secs: 300,
            calls: 0,
        },
        ChelaToolExecutor::new().with_allowed_tools(allowed.clone()),
        PermissionPolicy::allow_all(),
        vec!["interrupt test".to_string()],
    )
    .with_max_iterations(4);
    runtime.with_interrupt_token(token.clone());

    // The reply lands at 500ms, well inside the loop's fixed 5s poll
    // sleep; the cancellation at 1500ms lands in that same sleep, so
    // neither the top-of-loop reply_file check nor a fresh deadline check
    // runs between the two — this is the only way to force the race.
    let writer_dir = dir.clone();
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        std::fs::write(writer_dir.join("reply.md"), "the actual reply").expect("write reply");
    });
    let canceller = {
        let token = token.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1500));
            token.cancel();
        })
    };
    let first = runtime.run_turn("wait for the reply");
    writer.join().expect("writer");
    canceller.join().expect("canceller");

    let first = first.expect("interrupted turn is Ok");
    assert_eq!(first.ended, TurnEnd::Interrupted);
    let await_result = runtime
        .session()
        .messages
        .iter()
        .flat_map(|m| m.blocks.iter())
        .find_map(|block| match block {
            ContentBlock::ToolResult {
                tool_name, output, ..
            } if tool_name == "await_reply" => Some(output.clone()),
            _ => None,
        })
        .expect("await_reply tool result present");
    assert!(
        await_result.contains("\"interrupted\""),
        "cancellation wins over an already-arrived reply by design, got: {await_result}"
    );

    // No data loss: reply.md persists on disk, so a fresh, uncancelled call
    // against the same dir immediately returns it as "delivered".
    token.reset();
    let mut second_runtime = ConversationRuntime::new(
        Session::new(),
        AwaitReplyScript {
            reply_dir: dir.to_string_lossy().into_owned(),
            timeout_secs: 300,
            calls: 0,
        },
        ChelaToolExecutor::new().with_allowed_tools(allowed),
        PermissionPolicy::allow_all(),
        vec!["ask again".to_string()],
    )
    .with_max_iterations(4);
    second_runtime.with_interrupt_token(token.clone());
    let second = second_runtime.run_turn("wait for the reply again");
    let _ = std::fs::remove_dir_all(&dir);

    let second = second.expect("second turn runs");
    assert_eq!(second.ended, TurnEnd::AssistantStopped);
    let second_result = second_runtime
        .session()
        .messages
        .iter()
        .flat_map(|m| m.blocks.iter())
        .find_map(|block| match block {
            ContentBlock::ToolResult {
                tool_name, output, ..
            } if tool_name == "await_reply" => Some(output.clone()),
            _ => None,
        })
        .expect("second await_reply tool result present");
    assert!(
        second_result.contains("\"delivered\"") && second_result.contains("the actual reply"),
        "the reply must not be lost, got: {second_result}"
    );
}

/// The `agent/` one-shot subprocess: a fake `claude` that IGNORES SIGTERM,
/// never answers `initialize`, and has a background child. An interrupt must
/// tear the whole group down (SIGTERM → 5 s → SIGKILL → reap) within 6 s.
#[test]
fn interrupt_tears_down_the_agent_subprocess_group_within_6s() {
    use std::os::unix::fs::PermissionsExt;
    let (_lock, token) = session_token();
    let dir = std::env::temp_dir().join(format!("chela-int-agent-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let marker = format!("sleep {}", 9000 + std::process::id() % 1000);
    let fake = dir.join("claude");
    std::fs::write(
        &fake,
        format!("#!/bin/sh\ntrap '' TERM\n{marker} &\nwhile :; do sleep 1; done\n"),
    )
    .expect("fake claude");
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let previous_bin = std::env::var_os("CLAUDE_BIN");
    std::env::set_var("CLAUDE_BIN", &fake);

    let canceller = {
        let (token, marker) = (token.clone(), marker.clone());
        std::thread::spawn(move || {
            let start = Instant::now();
            let mut started = None;
            while start.elapsed() < Duration::from_secs(20) {
                if pgrep(&marker) {
                    started = Some(Instant::now());
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            token.cancel();
            started
        })
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let result = runtime.block_on(chela_providers::agent_sdk::stream(
        "agent/fake",
        None,
        &[ConversationMessage::user_text("hello")],
    ));
    let returned_at = Instant::now();
    let started = canceller
        .join()
        .expect("canceller")
        .expect("fake claude never started");
    let survived = pgrep(&marker);
    match previous_bin {
        Some(value) => std::env::set_var("CLAUDE_BIN", value),
        None => std::env::remove_var("CLAUDE_BIN"),
    }
    token.reset();
    let _ = std::fs::remove_dir_all(&dir);

    let error = result.expect_err("an interrupted agent turn is not a result");
    assert!(error.to_string().contains("interrupted"), "{error}");
    let waited = returned_at.duration_since(started);
    assert!(
        waited < Duration::from_secs(6),
        "returned {waited:?} after the interrupt"
    );
    assert!(
        waited >= Duration::from_secs(4),
        "TERM was ignored, so KILL came after the grace ({waited:?})"
    );
    assert!(
        !survived,
        "the fake claude's `{marker}` survived the interrupt"
    );
}
