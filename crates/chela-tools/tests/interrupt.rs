//! chela#651 P1a-int (AC-649-Z, kernel half): an interrupt PRE-EMPTS a running
//! bash tool and an in-flight provider stream, end to end through shipping code.
//!
//! Its own test binary: the session token is process-wide (`install_session_token`
//! is first-install-wins), so the tests here serialise on one lock and reset it.

#[cfg(target_os = "linux")]
mod common;

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use chela_kernel::interrupt::{install_session_token, CancellationToken};
use chela_kernel::{
    ApiClient, ApiRequest, AssistantEvent, ContentBlock, ConversationMessage, ConversationRuntime,
    FailedCall, LoopConfig, PermissionPolicy, RuntimeError, Session, StreamOutcome, TurnEnd,
};
use chela_providers::{AuthSource, Credential};
use chela_tools::{
    chela_tool_specs, AnthropicRuntimeClient, ChatGptCodexRuntimeClient, ChelaToolExecutor,
    OpenAIRuntimeClient,
};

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

/// Sets an environment variable for one test, restoring it on drop. Caller holds the lock.
struct EnvGuard(&'static str, Option<std::ffi::OsString>);

impl EnvGuard {
    fn set(key: &'static str, value: &std::ffi::OsStr) -> Self {
        let previous = std::env::var_os(key);
        std::env::set_var(key, value);
        Self(key, previous)
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match &self.1 {
            Some(value) => std::env::set_var(self.0, value),
            None => std::env::remove_var(self.0),
        }
    }
}

/// chela#131 v3: scratch HOME, the scratch mailbox root the executor's confinement holds
/// (`<HOME>/.task-state/ping-reply`), and the agent's reply dir `<mailbox>/<agent>/<tag>`.
/// HOME and CHELA_AGENT_ID are set and restored on drop.
fn await_reply_env(tag: &str) -> (EnvGuard, EnvGuard, PathBuf, PathBuf) {
    let home =
        std::env::temp_dir().join(format!("chela-int-await-home-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let mailbox = home.join(".task-state/ping-reply");
    let dir = mailbox.join("await-test-agent").join(tag);
    std::fs::create_dir_all(&dir).expect("reply dir");
    let mailbox = mailbox.canonicalize().expect("canonical mailbox root");
    let home_guard = EnvGuard::set("HOME", home.as_os_str());
    let agent_guard = EnvGuard::set("CHELA_AGENT_ID", std::ffi::OsStr::new("await-test-agent"));
    (home_guard, agent_guard, mailbox, dir)
}

/// chela#131 v3: an executor whose confinement holds the scratch mailbox root (the value
/// `ConfinementContext::mailbox_root` reads).
fn await_executor(allowed: BTreeSet<String>, mailbox: &std::path::Path) -> ChelaToolExecutor {
    let mut confinement =
        chela_tools::file_ops::ConfinementContext::workspace_only().expect("confinement");
    confinement.mailbox_root = Some(mailbox.to_path_buf());
    ChelaToolExecutor::new()
        .with_allowed_tools(allowed)
        .with_confinement(confinement)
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

/// chela#632: a cancelled command that runs confined ends at once, as an unconfined one does, and
/// its next step does not run. The first process of a pid namespace takes no SIGTERM without a
/// handler, so the command itself was that process and outlived the whole grace.
#[cfg(target_os = "linux")]
#[test]
fn interrupt_ends_a_confined_command_at_once_and_its_next_step_does_not_run() {
    let (_lock, token) = session_token();
    if common::confined("true", serde_json::json!({})).is_none() {
        return;
    }
    for exec in ["", "exec "] {
        let next = PathBuf::from(format!("chela632-next-{}", std::process::id()));
        let marker = format!("sleep {}", 9000 + std::process::id() % 1000);
        // With `exec` the marker takes the place of the shell, and there is no next step.
        let command = format!("{exec}{marker}; touch {}", next.display());
        let canceller = {
            let (token, marker) = (token.clone(), marker.clone());
            std::thread::spawn(move || {
                let start = Instant::now();
                while !pgrep(&marker) && start.elapsed() < Duration::from_secs(20) {
                    std::thread::sleep(Duration::from_millis(50));
                }
                let running = pgrep(&marker).then(Instant::now);
                token.cancel(); // always, so a failed start cannot hang the run
                running
            })
        };
        let output = common::confined_output(&command).expect("this host confined the first run");
        let ended = Instant::now();
        let running = canceller.join().expect("canceller");
        token.reset();
        let ran_next = std::fs::remove_file(&next).is_ok();
        let waited = ended.duration_since(running.expect("the command never started"));
        assert!(output.interrupted, "{output:?}");
        assert!(!pgrep(&marker), "`{marker}` survived the interrupt");
        assert!(!ran_next, "the step after the cancelled one ran");
        assert!(waited < Duration::from_secs(4), "ended after {waited:?}");
    }
}

/// chela#632: a program the cancelled command had started gets to clean up, as it does when the
/// command is not confined: the end of the namespace would kill it in the middle of that.
#[cfg(target_os = "linux")]
#[test]
fn a_program_of_a_cancelled_confined_command_gets_to_clean_up() {
    let (_lock, token) = session_token();
    let id = std::process::id();
    let [started, cleaned, next] =
        ["started", "cleaned", "next"].map(|name| PathBuf::from(format!("chela632-{name}-{id}")));
    // Without its output: chela stops reading at the cancel, and a write would end the shell.
    let command = format!(
        "exec >/dev/null 2>&1; sh -c 'trap \"sleep 0.5; touch {}; exit\" TERM; touch {}; while :; do sleep 0.05; done'; touch {}",
        cleaned.display(),
        started.display(),
        next.display()
    );
    let canceller = {
        let (token, started) = (token.clone(), started.clone());
        std::thread::spawn(move || {
            let start = Instant::now();
            while !started.exists() && start.elapsed() < Duration::from_secs(20) {
                std::thread::sleep(Duration::from_millis(20));
            }
            token.cancel(); // always, so a failed start cannot hang the run
        })
    };
    let output = common::confined_output(&command);
    canceller.join().expect("canceller");
    token.reset();
    let [ran, cleaned, next] = [started, cleaned, next].map(|p| std::fs::remove_file(p).is_ok());
    if output.is_some() {
        assert!(ran, "the program never started: {output:?}");
        assert!(cleaned, "it was killed while it cleaned up: {output:?}");
        assert!(!next, "the step after the cancelled one ran");
    }
}

/// chela#632: the shell that stays as the first process of the namespace passes the status on.
#[cfg(target_os = "linux")]
#[test]
fn a_confined_command_keeps_its_exit_status() {
    let (_lock, _token) = session_token();
    for (command, status) in [
        ("true", None),
        ("exit 7", Some("exit_code:7")),
        ("kill -9 $$", Some("exit_code:137")),
        // A SIGTERM the command survives does not change its status.
        ("trap '' TERM; kill 0; true", None),
        ("kill -TERM 1; exit 7", Some("exit_code:7")),
    ] {
        let Some(output) = common::confined_output(command) else {
            return;
        };
        let said = output.return_code_interpretation.as_deref();
        assert_eq!(said, status, "{command}: {output:?}");
    }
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
        ledger_block: None,
        turn_skill: None,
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
    // chela#869 R2 (I1): the stream opened with `message_start` only, so the sent request is
    // one usage-missing call — not priced as exact from its placeholder usage.
    assert_eq!(client.take_failed_calls(), vec![FailedCall::default()]);
}

/// How the truncating provider answers the non-streaming retry.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Retry {
    /// Holds it, never answering (the test interrupts it).
    Stall,
    /// Starts a body, then closes mid-body.
    MidBody,
    /// Rejects it with HTTP 400.
    Status400,
}

/// A provider whose stream ends after `message_start` (no `message_stop`), so the client
/// re-sends the request without streaming. That retry then stalls (reporting that it
/// arrived), fails mid-body, or is rejected with an error status.
fn truncating_provider(retry_mode: Retry) -> (u16, std::sync::mpsc::Receiver<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (arrived, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let read_headers = |stream: &std::net::TcpStream| {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                line.clear();
            }
        };
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        read_headers(&stream);
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{}",
            concat!(
                "event: message_start\n",
                r#"data: {"type":"message_start","message":{"id":"m","type":"message","role":"assistant","content":[],"model":"claude-opus-5","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}}"#,
                "\n\n"
            )
        );
        drop(stream);
        let Ok((mut retry, _)) = listener.accept() else {
            return;
        };
        read_headers(&retry);
        let _ = arrived.send(());
        match retry_mode {
            Retry::MidBody => {
                let _ = write!(
                    retry,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 500\r\nconnection: close\r\n\r\n{{\"id\":"
                );
            } // closes mid-body
            Retry::Status400 => {
                let body =
                    r#"{"type":"error","error":{"type":"invalid_request_error","message":"bad"}}"#;
                let _ = write!(
                    retry,
                    "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
            Retry::Stall => std::thread::sleep(Duration::from_secs(60)), // never answer
        }
    });
    (port, rx)
}

/// chela#869 R3 (I1): the non-streaming retry of a truncated Anthropic stream is a second
/// request. Interrupted, or failing mid-body, once it was issued, it counts as its own
/// usage-missing call beside the truncated attempt — two requests, two calls. R4 (codex
/// AC3): like the first request, a retry rejected with an HTTP error status is not counted.
#[test]
fn truncated_stream_retry_counts_as_its_own_call() {
    for (retry_mode, calls) in [
        (Retry::Stall, 2),
        (Retry::MidBody, 2),
        (Retry::Status400, 1),
    ] {
        let (_lock, token) = session_token();
        let (port, arrived) = truncating_provider(retry_mode);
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
                let _ = arrived.recv_timeout(Duration::from_secs(10));
                if retry_mode == Retry::Stall {
                    token.cancel();
                }
            })
        };
        let result = client.stream(ApiRequest {
            system_prompt: vec!["truncation test".to_string()],
            task_state: None,
            ledger_block: None,
            turn_skill: None,
            messages: vec![ConversationMessage::user_text("hello")],
        });
        canceller.join().expect("canceller");
        token.reset();
        assert!(result.is_err(), "{retry_mode:?}");
        assert_eq!(
            client.take_failed_calls(),
            vec![FailedCall::default(); calls],
            "{retry_mode:?}"
        );
    }
}

/// A provider that reads the request, reports that it arrived, then never answers.
fn silent_provider() -> (u16, std::sync::mpsc::Receiver<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (arrived, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
            line.clear();
        }
        let _ = arrived.send(());
        std::thread::sleep(Duration::from_secs(60)); // hold the connection, never answer
    });
    (port, rx)
}

/// chela#869 R2 (I2): an interrupt that lands after a request was issued records one
/// usage-missing failed call (the provider may have billed it); a request never issued,
/// because the turn was already interrupted, records none.
fn interrupt_counts_an_issued_request(
    client: &mut dyn ApiClient,
    arrived: std::sync::mpsc::Receiver<()>,
) {
    let (_lock, token) = session_token();
    let request = || ApiRequest {
        system_prompt: vec!["interrupt test".to_string()],
        task_state: None,
        ledger_block: None,
        turn_skill: None,
        messages: vec![ConversationMessage::user_text("hello")],
    };
    let canceller = {
        let token = token.clone();
        std::thread::spawn(move || {
            let _ = arrived.recv_timeout(Duration::from_secs(10));
            token.cancel(); // always, so a lost request cannot hang the test
        })
    };
    let result = client.stream(request());
    canceller.join().expect("canceller");
    let error = result.expect_err("an interrupted stream is not a result");
    assert!(error.to_string().contains("interrupted"), "{error}");
    assert_eq!(client.take_failed_calls(), vec![FailedCall::default()]);

    // Still interrupted: the next request is dropped before it is sent, so nothing counts.
    assert!(client.stream(request()).is_err());
    assert!(client.take_failed_calls().is_empty(), "never issued");
    token.reset();
}

#[test]
fn interrupt_counts_an_issued_openai_request() {
    let (port, arrived) = silent_provider();
    let mut client = OpenAIRuntimeClient::new_from_client(
        chela_providers::openai::OpenAIClient::new(Credential::new("test-key"))
            .with_base_url(format!("http://127.0.0.1:{port}")),
        "gpt-5",
        LoopConfig::default(),
        BTreeSet::new(),
    )
    .expect("local client");
    interrupt_counts_an_issued_request(&mut client, arrived);
}

#[test]
fn interrupt_counts_an_issued_codex_request() {
    let (port, arrived) = silent_provider();
    let mut client = ChatGptCodexRuntimeClient::new_from_client(
        chela_providers::responses_api::ResponsesApiClient::new(
            Credential::new("test-token"),
            "acct".to_string(),
        )
        .with_base_url(format!("http://127.0.0.1:{port}")),
        "codex-5",
        LoopConfig::default(),
        BTreeSet::new(),
    )
    .expect("local client");
    interrupt_counts_an_issued_request(&mut client, arrived);
}

/// A provider that reads one request (headers and body) and answers it with `response`.
fn answering_provider(response: String) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let mut length = 0;
        while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = v.trim().parse().unwrap_or(0);
            }
            line.clear();
        }
        let mut request = vec![0; length];
        let _ = std::io::Read::read_exact(&mut reader, &mut request);
        let _ = reader.get_mut().write_all(response.as_bytes());
    });
    port
}

fn sse_response(body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{body}")
}

fn openai_client(port: u16) -> OpenAIRuntimeClient {
    OpenAIRuntimeClient::new_from_client(
        chela_providers::openai::OpenAIClient::new(Credential::new("test-key"))
            .with_base_url(format!("http://127.0.0.1:{port}")),
        "gpt-5",
        LoopConfig::default(),
        BTreeSet::new(),
    )
    .expect("local client")
}

fn hello() -> ApiRequest {
    ApiRequest {
        system_prompt: vec!["provider test".to_string()],
        task_state: None,
        ledger_block: None,
        turn_skill: None,
        messages: vec![ConversationMessage::user_text("hello")],
    }
}

/// One turn through the kernel with `client`, no retries: the session's spend after it.
fn one_turn_spend(client: impl ApiClient) -> chela_context::Spend {
    one_turn(client).0
}

/// [`one_turn_spend`] and whether the turn returned an error.
fn one_turn(client: impl ApiClient) -> (chela_context::Spend, bool) {
    let mut runtime = ConversationRuntime::new(
        Session::new(),
        client,
        ChelaToolExecutor::new(),
        PermissionPolicy::allow_all(),
        vec!["provider test".to_string()],
    )
    .with_max_retries(0);
    let failed = runtime.run_turn("hello").is_err();
    (runtime.spend(), failed)
}

/// chela#871 R2/R3 (codex AC3/AC4): an HTTP 200 OpenAI stream that fails with a
/// `data: {"error": …}` frame is a failed stream that counts one usage-missing call — not an
/// empty response the turn treats as answered — whether its frames end in LF or CRLF. The
/// last two cases (the error as the final frame with no blank line before EOF, and `data:`
/// with no space after the colon) are R4 regression pins for code R3 already had.
#[test]
fn openai_error_frame_is_a_counted_stream_error() {
    let error = r#"{"error":{"type":"server_error","message":"boom"}}"#;
    let cases = [
        format!("data: {error}\n\ndata: [DONE]\n\n"),
        format!("data: {error}\r\n\r\ndata: [DONE]\r\n\r\n"),
        format!("data: {error}"),
        format!("data:{error}\n\ndata: [DONE]\n\n"),
    ];
    for body in cases {
        let (_lock, _token) = session_token();
        let mut client = openai_client(answering_provider(sse_response(&body)));
        let error = client
            .stream(hello())
            .expect_err("an error frame is not a response");
        assert!(error.to_string().contains("boom"), "{body:?}: {error}");
        assert_eq!(
            client.take_failed_calls(),
            vec![FailedCall::default()],
            "{body:?}"
        );
    }
}

/// R4 regression pin for the R3 rule: an empty HTTP 200 body through the OpenAI client is
/// exactly one usage-missing call for the turn — pinned end to end, whichever of client or
/// kernel counts it.
#[test]
fn openai_empty_body_is_exactly_one_call() {
    let (_lock, _token) = session_token();
    let client = openai_client(answering_provider(sse_response("")));
    let spend = one_turn_spend(client);
    assert_eq!(
        (spend.calls, spend.usage_missing_calls),
        (1, 1),
        "{spend:?}"
    );
}

/// chela#869 R5 (codex AC3/AC4): a completed Codex response whose `usage` is absent, `null`
/// or `{}` reported no usage — one usage-missing call, never zero tokens — while explicit
/// zero counts are a reported usage (fixtures of the QA probe `codex-usage.py`). The OpenAI
/// half (`usage: null` and `usage: {}`) pins existing behaviour: its serde shape already
/// gave no usage before R5.
#[test]
fn codex_absent_or_empty_usage_is_usage_missing_and_openai_pin() {
    let ev =
        |kind: &str, rest: &str| format!("event: {kind}\ndata: {{\"type\":\"{kind}\"{rest}}}\n\n");
    for (response, missing) in [
        ("{}", 1),
        (r#"{"usage":null}"#, 1),
        (r#"{"usage":{}}"#, 1),
        (r#"{"usage":{"input_tokens":0,"output_tokens":0}}"#, 0),
    ] {
        let (_lock, _token) = session_token();
        let body = ev("response.output_text.delta", r#","delta":"qa-text""#)
            + &ev("response.completed", &format!(r#","response":{response}"#));
        let port = answering_provider(sse_response(&body));
        let client = ChatGptCodexRuntimeClient::new_from_client(
            chela_providers::responses_api::ResponsesApiClient::new(
                Credential::new("test-token"),
                "acct".to_string(),
            )
            .with_base_url(format!("http://127.0.0.1:{port}")),
            "codex-5",
            LoopConfig::default(),
            BTreeSet::new(),
        )
        .expect("local client");
        let spend = one_turn_spend(client);
        assert_eq!(
            (spend.calls, spend.usage_missing_calls),
            (1, missing),
            "codex {response}: {spend:?}"
        );
    }
    for usage in ["null", "{}"] {
        let (_lock, _token) = session_token();
        let body = format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":\"hi\"}},\"finish_reason\":\"stop\"}}]}}\n\ndata: {{\"choices\":[],\"usage\":{usage}}}\n\ndata: [DONE]\n\n"
        );
        let spend = one_turn_spend(openai_client(answering_provider(sse_response(&body))));
        assert_eq!(
            (spend.calls, spend.usage_missing_calls),
            (1, 1),
            "openai {usage}: {spend:?}"
        );
    }
}

/// A fake `claude` for the `agent/` counting tests (after the QA probe's `sdk-fixture`):
/// `INIT` answers the initialize request and `TURN` the user message, as shell commands.
fn fake_claude(dir: &std::path::Path, name: &str, init: &str, turn: &str) -> PathBuf {
    let script = r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"type":"control_request"'*) INIT ;;
    *'"type":"user"'*) TURN ;;
  esac
done
"#
    .replace("INIT", init)
    .replace("TURN", turn);
    let fake = dir.join(name);
    exec_support::write_executable(&fake, script);
    fake
}

const INIT_OK: &str = r#"echo '{"type":"control_response","success":true}'"#;

/// An `agent/` client on the fake `claude` at `fake`; the caller holds `session_token()`.
fn agent_client(fake: &std::path::Path) -> AnthropicRuntimeClient {
    std::env::set_var("CLAUDE_BIN", fake);
    let bridge = chela_tools::PolicyAwareBridge::new(
        ChelaToolExecutor::new(),
        Box::new(chela_policy::AllowAllPolicy),
        None,
    );
    AnthropicRuntimeClient::with_auth(
        AuthSource::None,
        "agent/claude-sonnet-5-5",
        LoopConfig::default(),
        BTreeSet::new(),
    )
    .expect("agent/ client")
    .with_bridge(bridge)
}

/// Run `body` with a scratch directory, restoring `CLAUDE_BIN` after. The directory is a
/// fresh `TempDir` per call (chela#513): a pid-named path under `/tmp` could be removed or
/// reused by anything else using that name, and its removal could race the fake `claude`.
fn with_fake_claude_dir(tag: &str, body: impl FnOnce(&std::path::Path)) {
    let dir = tempfile::Builder::new()
        .prefix(&format!("chela-r6-{tag}-"))
        .tempdir()
        .expect("dir");
    let previous_bin = std::env::var_os("CLAUDE_BIN");
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(dir.path())));
    match previous_bin {
        Some(value) => std::env::set_var("CLAUDE_BIN", value),
        None => std::env::remove_var("CLAUDE_BIN"),
    }
    drop(dir);
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

/// chela#869 R6 (codex AC3-AC7): the `agent/` subprocess counts a failed turn like an HTTP
/// request. Once the user message was sent, a failure is one usage-missing call — after an
/// `assistant` frame, with no frame at all (EOF with a non-zero exit, a stdout read error;
/// the 300s stream timeout has no override and returns through the same branch), and after
/// control or system frames, and an `error` frame after model output. An `error` frame before any model output is the SDK rejecting
/// the turn (an HTTP error status): not counted, whatever control or system frames came
/// before it.
#[test]
fn agent_turn_failure_counts_once_the_user_message_was_sent() {
    let (_lock, _token) = session_token();
    let assistant = r#"echo '{"type":"assistant","message":{"content":[{"type":"text","text":"reply started"}]}}'"#;
    let system = r#"echo '{"type":"system","subtype":"init"}'; echo '{"type":"control_request","request_id":"r1","request":{"subtype":"hook_callback"}}'"#;
    let error = r#"echo '{"type":"error","error":{"type":"overloaded_error","message":"busy"}}'"#;
    let cases = [
        ("frame", format!("{assistant}; exit 17"), (1, 1)),
        ("eof", "exit 17".to_string(), (1, 1)),
        (
            "read-error",
            r"printf '\377\n'; sleep 5".to_string(),
            (1, 1),
        ),
        ("system-then-exit", format!("{system}; exit 17"), (1, 1)),
        (
            "frame-then-error",
            format!("{assistant}; {error}; exit 1"),
            (1, 1),
        ),
        ("error", format!("{error}; exit 1"), (0, 0)),
        (
            "system-then-error",
            format!("{system}; {error}; exit 1"),
            (0, 0),
        ),
    ];
    with_fake_claude_dir("turns", |dir| {
        let (mut got, mut want) = (Vec::new(), Vec::new());
        for (mode, turn, expected) in cases {
            let fake = fake_claude(dir, mode, INIT_OK, &turn);
            let spend = one_turn_spend(agent_client(&fake));
            got.push((mode, (spend.calls, spend.usage_missing_calls)));
            want.push((mode, expected));
        }
        assert_eq!(got, want);
    });
}

/// chela#869 R6: an interrupt once the fake `claude` read the user message (it then blocks)
/// counts one usage-missing call; an interrupt while it is still initializing — before the
/// user message was sent — counts none.
#[test]
fn agent_interrupt_counts_only_after_the_user_message_was_sent() {
    let (_lock, token) = session_token();
    with_fake_claude_dir("interrupt", |dir| {
        for (mode, after_send, expected) in [("after-send", true, 1), ("before-send", false, 0)] {
            let mark = dir.join(format!("{mode}.mark"));
            let block = format!("touch '{}'; sleep 30", mark.display());
            let (init, turn) = if after_send {
                (INIT_OK.to_string(), block)
            } else {
                (block, "exit 0".to_string())
            };
            let fake = fake_claude(dir, mode, &init, &turn);
            let mut client = agent_client(&fake);
            let canceller = {
                let (token, mark) = (token.clone(), mark.clone());
                std::thread::spawn(move || {
                    let deadline = Instant::now() + Duration::from_secs(10);
                    while !mark.exists() && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    token.cancel(); // always, so a lost turn cannot hang the test
                })
            };
            let result = client.stream(ApiRequest {
                system_prompt: vec!["interrupt test".to_string()],
                task_state: None,
                ledger_block: None,
                turn_skill: None,
                messages: vec![ConversationMessage::user_text("hello")],
            });
            canceller.join().expect("canceller");
            token.reset();
            assert!(
                result.is_err(),
                "{mode}: an interrupted turn is not a result"
            );
            assert_eq!(client.take_failed_calls().len(), expected, "{mode}");
        }
    });
}

/// `echo` lines for a fake `claude` turn: one `assistant` frame per `(id, model, usage)`
/// (`usage` "" = none), then a `result` frame with `total` ("" = none).
fn sdk_frames(calls: &[(&str, &str, &str)], total: &str) -> String {
    let mut lines: Vec<String> = calls
        .iter()
        .map(|(id, model, usage)| {
            let usage = if usage.is_empty() {
                String::new()
            } else {
                format!(r#","usage":{usage}"#)
            };
            format!(
                r#"echo '{{"type":"assistant","message":{{"id":"{id}","model":"{model}"{usage},"content":[{{"type":"text","text":"QA"}}]}}}}'"#
            )
        })
        .collect();
    let total = if total.is_empty() {
        String::new()
    } else {
        format!(r#","usage":{total}"#)
    };
    lines.push(format!(
        r#"echo '{{"type":"result","session_id":"qa","num_turns":{}{total}}}'"#,
        calls.len()
    ));
    lines.join("; ")
}

/// chela#868/#869 R7 (codex r6 AC2-AC7): each model call inside one `agent/` turn is a counted
/// call at the model its frame names, with its own usage — the QA probes' mixed-model
/// (`sdk-extended.py`), three-call Haiku (`fresh.py sdk-haiku`) and usage-less + zero-usage
/// (`sdk-zero.py`) turns, and two frames of one message id (one call, its latest usage).
/// The result total is not added on top of the calls'.
#[test]
fn agent_turn_counts_each_model_call_at_its_serving_model() {
    let (_lock, _token) = session_token();
    let u = r#"{"input_tokens":10000,"output_tokens":2000}"#;
    let h = r#"{"input_tokens":60000,"output_tokens":0}"#;
    let zero = r#"{"input_tokens":0,"output_tokens":0}"#;
    let price = |model: &str, input: u32, output: u32| {
        let usage = chela_context::TokenUsage {
            input_tokens: input,
            output_tokens: output,
            ..Default::default()
        };
        chela_context::call_cost_usd(usage, model, None)
            .expect("priced")
            .0
    };
    let (opus, sonnet) = ("claude-opus-4-10", "claude-sonnet-5-5");
    let cases = [
        (
            "mixed-model",
            sdk_frames(
                &[("m0", opus, u), ("m1", sonnet, u)],
                r#"{"input_tokens":20000,"output_tokens":4000}"#,
            ),
            (2, 0),
            Some(price(opus, 10_000, 2_000) + price(sonnet, 10_000, 2_000)),
        ),
        (
            "haiku-3x60k",
            sdk_frames(
                &[
                    ("h0", "claude-haiku-5-5", h),
                    ("h1", "claude-haiku-5-5", h),
                    ("h2", "claude-haiku-5-5", h),
                ],
                r#"{"input_tokens":180000,"output_tokens":0}"#,
            ),
            (3, 0),
            Some(3.0 * price("claude-haiku-5-5", 60_000, 0)),
        ),
        (
            "missing-and-zero",
            sdk_frames(&[("z1", sonnet, ""), ("z2", sonnet, zero)], ""),
            (2, 1),
            Some(0.0),
        ),
        (
            "same-message-id",
            sdk_frames(
                &[
                    ("d1", sonnet, r#"{"input_tokens":10000,"output_tokens":1}"#),
                    ("d1", sonnet, u),
                ],
                u,
            ),
            (1, 0),
            Some(price(sonnet, 10_000, 2_000)),
        ),
        (
            "zero-after-real",
            sdk_frames(&[("d2", sonnet, u), ("d2", sonnet, zero)], ""),
            (1, 0),
            Some(price(sonnet, 10_000, 2_000)),
        ),
    ];
    assert!(
        (cases[0].3.unwrap() - 0.14).abs() < 1e-9,
        "the probe's $0.14"
    );
    assert!(
        (cases[1].3.unwrap() - 0.018).abs() < 1e-9,
        "the probe's $0.018"
    );
    with_fake_claude_dir("calls", |dir| {
        let (mut got, mut want) = (Vec::new(), Vec::new());
        for (mode, turn, counts, usd) in cases {
            let fake = fake_claude(dir, mode, INIT_OK, &format!("{turn}; exit 0"));
            let spend = one_turn_spend(agent_client(&fake));
            let usd_of = |v: Option<f64>| v.map(|v| (v * 1e9).round() as i64);
            got.push((
                mode,
                (spend.calls, spend.usage_missing_calls),
                usd_of(spend.known_usd()),
            ));
            want.push((mode, counts, usd_of(usd)));
        }
        assert_eq!(got, want);
    });
}

/// chela#869 R4 (codex AC3-AC6): an Anthropic stream of `message_start` with placeholder
/// usage and `message_stop`, with no content and no `message_delta`, never reports the
/// placeholder as final usage: the client emits no `Usage` for it, and the turn counts one
/// usage-missing call — never a priced $0.
#[test]
fn anthropic_placeholder_usage_is_never_final() {
    let (_lock, _token) = session_token();
    let body = concat!(
        "event: message_start\n",
        r#"data: {"type":"message_start","message":{"id":"m","type":"message","role":"assistant","content":[],"model":"claude-opus-5","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":0,"output_tokens":0}}}"#,
        "\n\nevent: message_stop\n",
        r#"data: {"type":"message_stop"}"#,
        "\n\n"
    );
    let anthropic = |port: u16| {
        AnthropicRuntimeClient::with_auth(
            AuthSource::ApiKey(Credential::new("test-key-not-a-credential")),
            "claude-opus-5",
            LoopConfig::default(),
            BTreeSet::from(["read_file".to_string()]),
        )
        .expect("runtime client")
        .with_base_url(format!("http://127.0.0.1:{port}"))
    };
    let mut client = anthropic(answering_provider(sse_response(body)));
    let outcome = client.stream(hello()).expect("the stream finished");
    assert!(
        !outcome
            .events
            .iter()
            .any(|e| matches!(e, AssistantEvent::Usage(_))),
        "{:?}",
        outcome.events
    );
    assert!(client.take_failed_calls().is_empty());

    let spend = one_turn_spend(anthropic(answering_provider(sse_response(body))));
    assert_eq!(
        (spend.calls, spend.usage_missing_calls, spend.known_usd()),
        (1, 1, None),
        "{spend:?}"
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
    let (_home, _agent, task_state, dir) = await_reply_env("cancel");

    let allowed: BTreeSet<String> = BTreeSet::from(["await_reply".to_string()]);
    let mut runtime = ConversationRuntime::new(
        Session::new(),
        AwaitReplyScript {
            reply_dir: dir.to_string_lossy().into_owned(),
            timeout_secs: 300,
            calls: 0,
        },
        await_executor(allowed, &task_state),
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
    let (_home, _agent, task_state, dir) = await_reply_env("elapsed");

    let allowed: BTreeSet<String> = BTreeSet::from(["await_reply".to_string()]);
    let mut runtime = ConversationRuntime::new(
        Session::new(),
        AwaitReplyScript {
            reply_dir: dir.to_string_lossy().into_owned(),
            timeout_secs: 1,
            calls: 0,
        },
        await_executor(allowed, &task_state),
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
    let (_home, _agent, task_state, dir) = await_reply_env("race");

    let allowed: BTreeSet<String> = BTreeSet::from(["await_reply".to_string()]);
    let mut runtime = ConversationRuntime::new(
        Session::new(),
        AwaitReplyScript {
            reply_dir: dir.to_string_lossy().into_owned(),
            timeout_secs: 300,
            calls: 0,
        },
        await_executor(allowed.clone(), &task_state),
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
        await_executor(allowed, &task_state),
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
    let (_lock, token) = session_token();
    let dir = std::env::temp_dir().join(format!("chela-int-agent-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let marker = format!("sleep {}", 9000 + std::process::id() % 1000);
    let fake = dir.join("claude");
    exec_support::write_executable(
        &fake,
        format!("#!/bin/sh\ntrap '' TERM\n{marker} &\nwhile :; do sleep 1; done\n"),
    );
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

/// Price `usage` (`input`, `output`) at `model` with the built-in table.
fn builtin_price(model: &str, input: u32, output: u32) -> f64 {
    let usage = chela_context::TokenUsage {
        input_tokens: input,
        output_tokens: output,
        ..Default::default()
    };
    chela_context::call_cost_usd(usage, model, None)
        .expect("priced")
        .0
}

type TurnOutcome = (&'static str, (u32, u32), Option<i64>, bool);

/// Runs each `(mode, turn)` on a fake `claude` and returns `(mode, (calls, usage_missing),
/// usd in 1e-9, turn failed)`.
fn fake_turns(tag: &str, cases: Vec<(&'static str, String)>) -> Vec<TurnOutcome> {
    let mut got = Vec::new();
    with_fake_claude_dir(tag, |dir| {
        for (mode, turn) in cases {
            let fake = fake_claude(dir, mode, INIT_OK, &turn);
            let (spend, failed) = one_turn(ActiveModel(agent_client(&fake)));
            let usd = spend.known_usd().map(|v| (v * 1e9).round() as i64);
            got.push((mode, (spend.calls, spend.usage_missing_calls), usd, failed));
        }
    });
    got
}

/// The `agent/` client as the binary wraps it (`FallbackApiClient`): it names its active
/// model, the fallback for a call whose frame named none (a cost tail).
struct ActiveModel(AnthropicRuntimeClient);

impl ApiClient for ActiveModel {
    fn stream(&mut self, request: ApiRequest) -> Result<StreamOutcome, chela_kernel::RuntimeError> {
        self.0.stream(request)
    }
    fn active_model(&self) -> Option<&str> {
        Some("agent/claude-sonnet-5-5")
    }
    fn take_failed_calls(&mut self) -> Vec<chela_kernel::FailedCall> {
        self.0.take_failed_calls()
    }
}

fn nano(v: f64) -> Option<i64> {
    Some((v * 1e9).round() as i64)
}

/// chela#869 R8 (review 1): a `result` frame with `is_error` or a `<synthetic>` CLI frame
/// (an API error message) before any real model output is the SDK rejecting the turn: no
/// call, the error surfaced (not an answer), and no cost tail from the result total. After
/// real model output an `is_error` result is a failed turn: its calls count, the in-flight
/// one usage-missing — codex r7 `stream-synthetic.py`: a started stream, a zero-usage
/// `<synthetic>` diagnostic, then `is_error` is one usage-missing call, never a priced $0.
/// A `<synthetic>` frame's usage is never the turn's: a successful
/// result after one is one call at the result total.
#[test]
fn agent_error_result_and_synthetic_frames_reject_before_model_output() {
    let (_lock, _token) = session_token();
    let synthetic = r#"echo '{"type":"assistant","message":{"id":"s1","model":"<synthetic>","usage":{"input_tokens":0,"output_tokens":0},"content":[{"type":"text","text":"API Error: 529 overloaded"}]},"isApiErrorMessage":true}'"#;
    let is_error = r#"echo '{"type":"result","subtype":"success","is_error":true,"result":"API Error: 529 overloaded","session_id":"qa","usage":{"input_tokens":5000,"output_tokens":0}}'"#;
    let real = sdk_frames(
        &[(
            "a1",
            "claude-sonnet-5-5",
            r#"{"input_tokens":10000,"output_tokens":2000}"#,
        )],
        "",
    );
    let real = real.rsplit_once("; ").expect("frames").0.to_string();
    let ok = sdk_frames(&[], r#"{"input_tokens":10000,"output_tokens":2000}"#);
    let stream_start = r#"echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"real-call","model":"claude-haiku-5-5","usage":{"input_tokens":123,"output_tokens":0}}}}'"#;
    let bare_error = r#"echo '{"type":"result","session_id":"qa","is_error":true,"subtype":"error_during_execution","errors":["stream failed"]}'"#;
    let error_frame =
        r#"echo '{"type":"error","error":{"type":"overloaded_error","message":"overloaded"}}'"#;
    let got = fake_turns(
        "is-error",
        vec![
            ("bare-is-error", format!("{is_error}; exit 0")),
            (
                "synthetic-then-is-error",
                format!("{synthetic}; {is_error}; exit 0"),
            ),
            ("synthetic-then-exit", format!("{synthetic}; exit 17")),
            ("real-then-is-error", format!("{real}; {is_error}; exit 0")),
            (
                "synthetic-then-result",
                format!("{synthetic}; {ok}; exit 0"),
            ),
            (
                "stream-synthetic",
                format!("{stream_start}; {synthetic}; {bare_error}; exit 0"),
            ),
            // R9: a `<synthetic>` frame before real output no longer rejects a turn that
            // then had real output — the rejection is decided when the turn fails.
            (
                "synthetic-real-exit",
                format!("{synthetic}; {real}; exit 17"),
            ),
            (
                "synthetic-real-error",
                format!("{synthetic}; {real}; {error_frame}; exit 0"),
            ),
        ],
    );
    let want = vec![
        ("bare-is-error", (0, 0), Some(0), true),
        ("synthetic-then-is-error", (0, 0), Some(0), true),
        ("synthetic-then-exit", (0, 0), Some(0), true),
        ("real-then-is-error", (1, 1), None, true),
        (
            "synthetic-then-result",
            (1, 0),
            nano(builtin_price("claude-sonnet-5-5", 10_000, 2_000)),
            false,
        ),
        ("stream-synthetic", (1, 1), None, true),
        ("synthetic-real-exit", (1, 1), None, true),
        ("synthetic-real-error", (1, 1), None, true),
    ];
    assert_eq!(got, want);
}

/// chela#869 R14 (codex r13 `independent-r13.py`): a stream of only `<synthetic>` frames is
/// no model output — a rejection: 0 calls, Err (the R6 rule), whether it fails or ends.
#[test]
fn agent_synthetic_only_stream_rejects_the_turn() {
    let (_lock, _token) = session_token();
    let start = stream_frame(
        r#"{"type":"message_start","message":{"id":"qa-a","model":"<synthetic>","usage":{"input_tokens":0,"output_tokens":0}}}"#,
        "",
    );
    let delta = stream_frame(
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"QA"}}"#,
        "",
    );
    let rejected = r#"echo '{"type":"result","session_id":"qa","is_error":true,"subtype":"error_during_execution","result":"QA rejected"}'"#;
    let got = fake_turns(
        "synthetic-stream",
        vec![
            (
                "start-then-is-error",
                format!("{start}; {rejected}; exit 0"),
            ),
            (
                "start-delta-then-is-error",
                format!("{start}; {delta}; {rejected}; exit 0"),
            ),
            ("start-then-exit", format!("{start}; exit 17")),
            // R15 (codex r14 `mixed-sdk.py` `synthetic-clean-eof`): a clean EOF too.
            ("start-then-clean-eof", format!("{start}; exit 0")),
        ],
    );
    let want = vec![
        ("start-then-is-error", (0, 0), Some(0), true),
        ("start-delta-then-is-error", (0, 0), Some(0), true),
        ("start-then-exit", (0, 0), Some(0), true),
        ("start-then-clean-eof", (0, 0), Some(0), true),
    ];
    assert_eq!(got, want);
}

/// chela#869 R8 (codex r7 AC2, `ambiguous.py`): the `result` total cannot say which call
/// served it, so a turn with model calls never prices it — calls without usage stay
/// usage-missing, a larger total adds no tail call. Only a turn with no model call is one
/// call at the total.
#[test]
fn agent_result_total_is_never_attributed_to_calls() {
    let (_lock, _token) = session_token();
    let u = r#"{"input_tokens":10000,"output_tokens":2000}"#;
    let two = r#"{"input_tokens":20000,"output_tokens":4000}"#;
    let (opus, sonnet) = ("claude-opus-4-10", "claude-sonnet-5-5");
    let turn =
        |calls: &[(&str, &str, &str)], total: &str| format!("{}; exit 0", sdk_frames(calls, total));
    let got = fake_turns(
        "result-total",
        vec![
            (
                "ambiguous",
                turn(&[("0", opus, ""), ("1", sonnet, "")], two),
            ),
            (
                "one-usage-less",
                turn(&[("a", sonnet, u), ("b", sonnet, "")], two),
            ),
            ("total-above-calls", turn(&[("a", opus, u)], two)),
            ("result-only", format!("{SYNTHETIC_TEXT}; {}", turn(&[], u))),
        ],
    );
    let sonnet_u = builtin_price(sonnet, 10_000, 2_000);
    let want = vec![
        ("ambiguous", (2, 2), None, false),
        ("one-usage-less", (2, 1), nano(sonnet_u), false),
        (
            "total-above-calls",
            (1, 0),
            nano(builtin_price(opus, 10_000, 2_000)),
            false,
        ),
        ("result-only", (1, 0), nano(sonnet_u), false),
    ];
    assert_eq!(got, want);
}

/// A `<synthetic>` frame with text and no usage: an answer with no model call.
const SYNTHETIC_TEXT: &str = r#"echo '{"type":"assistant","message":{"model":"<synthetic>","content":[{"type":"text","text":"QA"}]}}'"#;

/// chela#869 R8 (codex r7 AC2, `reconcile.py`): on a reused subprocess the `result` total
/// can be session-cumulative (60K, 120K, 180K). Three turns of one 60K Haiku call each are
/// three calls and $0.018 — never five calls of 360K. R9 (codex r8 `result-gap.py`,
/// `repeat-result.py`): the SDK does not say whether a later total is cumulative or per
/// turn, so a turn with no model call is one call at the total only on the subprocess's
/// first `result`; a later one is one usage-missing call — never an inflated delta from a
/// stale baseline, never an exact $0 from equal totals.
#[test]
fn agent_reused_subprocess_cumulative_result_totals() {
    let (_lock, _token) = session_token();
    let result =
        |usage: &str| format!(r#"printf '{{"type":"result","session_id":"qa"{usage}}}\n'"#);
    let cumulative = r#"printf '{"type":"result","session_id":"qa","usage":{"input_tokens":%s,"output_tokens":0}}\n' $((60000*n))"#;
    let call = r#"printf '{"type":"assistant","message":{"id":"a%s","model":"claude-haiku-5-5","usage":{"input_tokens":60000,"output_tokens":0},"content":[{"type":"text","text":"QA"}]}}\n' $n"#;
    let h60 = builtin_price("claude-haiku-5-5", 60_000, 0);
    // result-gap.py: result-only 60K; a priced call with a usage-less result; result-only 180K.
    let gap = format!(
        "case $n in 1) {SYNTHETIC_TEXT}; {r60} ;; 2) {call}; {bare} ;; *) {SYNTHETIC_TEXT}; {r180} ;; esac",
        r60 = result(r#","usage":{"input_tokens":60000,"output_tokens":0}"#),
        bare = result(""),
        r180 = result(r#","usage":{"input_tokens":180000,"output_tokens":0}"#),
    );
    // repeat-result.py: three result-only turns of an equal positive per-turn total.
    let repeat = format!(
        "{SYNTHETIC_TEXT}; {}",
        result(r#","usage":{"input_tokens":60000,"output_tokens":0}"#)
    );
    let mut got = Vec::new();
    with_fake_claude_dir("cumulative", |dir| {
        for (mode, frames) in [
            ("calls", format!("{call}; {cumulative}")),
            ("result-gap", gap.clone()),
            ("repeat-result", repeat.clone()),
        ] {
            let turn = format!("n=$((n+1)); {frames}");
            let fake = fake_claude(dir, mode, INIT_OK, &turn);
            let mut runtime = ConversationRuntime::new(
                Session::new(),
                HaikuActive(agent_client(&fake)),
                ChelaToolExecutor::new(),
                PermissionPolicy::allow_all(),
                vec!["provider test".to_string()],
            )
            .with_max_retries(0);
            let failed: Vec<bool> = (0..3)
                .map(|i| runtime.run_turn(format!("turn {i}")).is_err())
                .collect();
            let spend = runtime.spend();
            let usd = (spend.usd * 1e9).round() as i64;
            got.push((mode, failed, (spend.calls, spend.usage_missing_calls), usd));
        }
    });
    let usd = |v: f64| (v * 1e9).round() as i64;
    let want = vec![
        ("calls", vec![false; 3], (3, 0), usd(3.0 * h60)),
        ("result-gap", vec![false; 3], (3, 1), usd(2.0 * h60)),
        ("repeat-result", vec![false; 3], (3, 2), usd(h60)),
    ];
    assert_eq!(got, want);
}

/// [`ActiveModel`] on Haiku 5.5: a call whose frame names no model is priced there.
struct HaikuActive(AnthropicRuntimeClient);

impl ApiClient for HaikuActive {
    fn stream(&mut self, request: ApiRequest) -> Result<StreamOutcome, chela_kernel::RuntimeError> {
        self.0.stream(request)
    }
    fn active_model(&self) -> Option<&str> {
        Some("agent/claude-haiku-5-5")
    }
    fn take_failed_calls(&mut self) -> Vec<chela_kernel::FailedCall> {
        self.0.take_failed_calls()
    }
}

/// chela#869 R8 (review 4/5): a failed turn reports every call it saw, each at its own
/// model; the last was in flight, so it is usage-missing while the completed one keeps its
/// usage.
#[test]
fn agent_failed_turn_reports_each_call_and_the_in_flight_one_as_missing() {
    let (_lock, _token) = session_token();
    let u = r#"{"input_tokens":10000,"output_tokens":2000}"#;
    let (opus, sonnet) = ("claude-opus-4-10", "claude-sonnet-5-5");
    let frames = sdk_frames(&[("m0", opus, u), ("m1", sonnet, u)], "");
    let frames = frames.rsplit_once("; ").expect("frames").0.to_string();
    // R8: a message that only started streaming (`message_start`) is a call of its own.
    let started = r#"echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"s0","model":"claude-haiku-5-5","usage":{"input_tokens":123,"output_tokens":0}}}}'"#;
    let one = sdk_frames(&[("m1", sonnet, u)], "");
    let one = one.rsplit_once("; ").expect("frames").0.to_string();
    let start_f = r#"echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"f1","model":"claude-opus-4-10","usage":{"input_tokens":1,"output_tokens":0}}}}'"#;
    let stop = r#"echo '{"type":"stream_event","event":{"type":"message_stop"}}'"#;
    let final_f = r#"echo '{"type":"assistant","message":{"id":"f1","model":"claude-opus-4-10","stop_reason":null,"usage":{"input_tokens":10000,"output_tokens":2000},"content":[{"type":"text","text":"QA"}]}}'"#;
    let stop_reason = r#"echo '{"type":"assistant","message":{"id":"f2","model":"claude-opus-4-10","stop_reason":"end_turn","usage":{"input_tokens":10000,"output_tokens":2000},"content":[{"type":"text","text":"QA"}]}}'"#;
    let opus_u = nano(builtin_price(opus, 10_000, 2_000));
    let got = fake_turns(
        "failed-calls",
        vec![
            ("two-calls-then-exit", format!("{frames}; exit 17")),
            (
                "started-then-call-then-exit",
                format!("{started}; {one}; exit 17"),
            ),
            // R9 (codex r8 `finished-before-error`): a call that completed keeps its usage.
            (
                "finished-then-exit",
                format!("{start_f}; {stop}; {final_f}; exit 17"),
            ),
            ("stop-reason-then-exit", format!("{stop_reason}; exit 17")),
            ("cut-mid-message", format!("{start_f}; {final_f}; exit 17")),
        ],
    );
    let want = vec![
        (
            "two-calls-then-exit",
            (2, 1),
            nano(builtin_price(opus, 10_000, 2_000)),
            true,
        ),
        ("started-then-call-then-exit", (2, 2), None, true),
        ("finished-then-exit", (1, 0), opus_u, true),
        ("stop-reason-then-exit", (1, 0), opus_u, true),
        ("cut-mid-message", (1, 1), None, true),
    ];
    assert_eq!(got, want);
}

/// chela#869 R10 (codex r9 `r9-mixed.py`/`r9-edge.py`): a stream `message_delta`'s usage is
/// its call's final usage (merged onto `message_start`'s input side), so a stream-only call
/// is a real, priced call — on an answered turn beside a later call, and on a failed turn
/// once it completed. A `message_delta` stop reason completes the call even with no
/// `message_stop`, and a later `assistant` frame of the same message without its own stop
/// reason neither un-completes it nor replaces the final usage.
#[test]
fn agent_stream_message_delta_is_the_calls_final_usage() {
    let (_lock, _token) = session_token();
    let start = r#"echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"o1","model":"claude-opus-4-10","usage":{"input_tokens":10000,"output_tokens":1}}}}'"#;
    let delta_end = r#"echo '{"type":"stream_event","event":{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2000}}}'"#;
    let delta_open = r#"echo '{"type":"stream_event","event":{"type":"message_delta","delta":{"stop_reason":null},"usage":{"output_tokens":2000}}}'"#;
    let stop = r#"echo '{"type":"stream_event","event":{"type":"message_stop"}}'"#;
    let partial = r#"echo '{"type":"assistant","message":{"id":"o1","model":"claude-opus-4-10","stop_reason":null,"usage":{"input_tokens":10000,"output_tokens":5},"content":[{"type":"text","text":"QA"}]}}'"#;
    let u = r#"{"input_tokens":10000,"output_tokens":2000}"#;
    let (opus, haiku) = ("claude-opus-4-10", "claude-haiku-5-5");
    let haiku_call = sdk_frames(&[("h1", haiku, u)], u);
    let got = fake_turns(
        "delta",
        vec![
            (
                "mixed",
                format!("{start}; {delta_end}; {stop}; {haiku_call}"),
            ),
            (
                "delta-no-stop",
                format!("{start}; {delta_open}; {haiku_call}"),
            ),
            (
                "stop-delta-usage-then-exit",
                format!("{start}; {delta_open}; {stop}; exit 17"),
            ),
            (
                "delta-stop-then-frame-then-exit",
                format!("{start}; {delta_end}; {partial}; exit 17"),
            ),
        ],
    );
    let opus_u = builtin_price(opus, 10_000, 2_000);
    let both = nano(opus_u + builtin_price(haiku, 10_000, 2_000));
    let want = vec![
        ("mixed", (2, 0), both, false),
        ("delta-no-stop", (2, 0), both, false),
        ("stop-delta-usage-then-exit", (1, 0), nano(opus_u), true),
        (
            "delta-stop-then-frame-then-exit",
            (1, 0),
            nano(opus_u),
            true,
        ),
    ];
    assert_eq!(got, want);
}

/// `echo` line for one `stream_event` frame: `event` JSON, under `parent` (a
/// `parent_tool_use_id`; "" = null).
fn stream_frame(event: &str, parent: &str) -> String {
    let parent = if parent.is_empty() {
        "null".to_string()
    } else {
        format!(r#""{parent}""#)
    };
    format!(r#"echo '{{"type":"stream_event","event":{event},"parent_tool_use_id":{parent}}}'"#)
}

/// chela#868/#869 R11 (review r10 2-6, codex r10 A-C): the stream's call state.
/// - Streamed content (`content_block_*`) with no `message_delta` and no stop is a counted
///   usage-missing call on an answered turn, never a dropped ghost (codex `r10-independent`).
/// - A `message_delta` with no `message_start` usage cannot be priced on zero input: it is
///   usage-missing, unless it restates its input side.
/// - A clean EOF (exit 0, no `result`) drops a partial `assistant` frame's usage, as a failed
///   turn does (codex `r10-eof`); a failed turn keeps a `message_delta`'s final usage even
///   with no stop reason.
/// - A second `message_start` on one stream abandons the first if it never completed nor got
///   its final usage: a counted usage-missing call. Streams are keyed by `parent_tool_use_id`.
/// - An id-less `message_start` still gets its `message_delta`.
/// - The `message_start` model prices the call; a later frame of it never replaces it.
///
/// R12 (review r11 1-6):
/// - An `assistant` frame with no input side never hides `message_start`'s placeholder.
/// - A failed or EOF'd turn drops the partial usage of each stream's in-flight call, not only
///   the turn's last call.
/// - A `message_delta` that yields no usage is not final: a later complete frame prices it.
/// - A retry `message_start` after one with no output leaves that one a dropped ghost.
///   chela#1004 B6a R1: no longer — while both are open the stream's id-less events could be
///   either's, so both are kept usage-missing (`second-start`, `output-then-second-start`).
/// - A second same-id `message_start` never renames the call's model.
/// - An id-less streamed call takes the id of its stream's next `assistant` frame.
#[test]
fn agent_stream_call_state_is_tracked_per_stream() {
    let (_lock, _token) = session_token();
    let (opus, haiku) = ("claude-opus-4-10", "claude-haiku-5-5");
    let start = |id: &str, model: &str, usage: &str, parent: &str| {
        let id = if id.is_empty() {
            String::new()
        } else {
            format!(r#""id":"{id}","#)
        };
        let usage = if usage.is_empty() {
            String::new()
        } else {
            format!(r#","usage":{usage}"#)
        };
        stream_frame(
            &format!(r#"{{"type":"message_start","message":{{{id}"model":"{model}"{usage}}}}}"#),
            parent,
        )
    };
    let input = r#"{"input_tokens":10000,"output_tokens":1}"#;
    let delta = |stop: &str, usage: &str, parent: &str| {
        stream_frame(
            &format!(
                r#"{{"type":"message_delta","delta":{{"stop_reason":{stop}}},"usage":{usage}}}"#
            ),
            parent,
        )
    };
    let out = r#"{"output_tokens":2000}"#;
    let full = r#"{"input_tokens":10000,"output_tokens":2000}"#;
    let end = delta(r#""end_turn""#, out, "");
    let stop = stream_frame(r#"{"type":"message_stop"}"#, "");
    let block = stream_frame(
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"QA"}}"#,
        "",
    );
    // The answer's text: stream-only calls send none an answered turn would see.
    let ok = format!("{SYNTHETIC_TEXT}; {}", sdk_frames(&[], full));
    let haiku_call = sdk_frames(&[("h1", haiku, full)], full);
    let double = r#"{"input_tokens":20000,"output_tokens":4000}"#;
    let ok_double = format!("{SYNTHETIC_TEXT}; {}", sdk_frames(&[], double));
    let partial = r#"echo '{"type":"assistant","message":{"id":"o1","model":"claude-opus-4-10","stop_reason":null,"usage":{"input_tokens":10000,"output_tokens":5},"content":[{"type":"text","text":"QA"}]}}'"#;
    let haiku_frame = r#"echo '{"type":"assistant","message":{"id":"o1","model":"claude-haiku-5-5","stop_reason":"end_turn","usage":{"input_tokens":10000,"output_tokens":2000},"content":[{"type":"text","text":"QA"}]}}'"#;
    let o_start = start("o1", opus, input, "");
    let frame = |model: &str, stop: &str, usage: &str, parent: &str| {
        let parent = if parent.is_empty() {
            String::new()
        } else {
            format!(r#","parent_tool_use_id":"{parent}""#)
        };
        format!(
            r#"echo '{{"type":"assistant","message":{{"id":"o1","model":"{model}","stop_reason":{stop},"usage":{usage},"content":[{{"type":"text","text":"QA"}}]}}{parent}}}'"#
        )
    };
    let zero = r#"{"input_tokens":0,"output_tokens":0}"#;
    let t1_call = format!(
        "{}; {}; {}",
        start("h1", haiku, input, "t1"),
        delta(r#""end_turn""#, out, "t1"),
        stream_frame(r#"{"type":"message_stop"}"#, "t1")
    );
    let got = fake_turns(
        "stream-state",
        vec![
            (
                "content-no-delta",
                format!("{o_start}; {block}; {haiku_call}"),
            ),
            (
                "delta-no-placeholder",
                format!("{}; {end}; {stop}; {ok}", start("o1", opus, "", "")),
            ),
            (
                "delta-restates-input",
                format!(
                    "{}; {}; {stop}; {ok}",
                    start("o1", opus, "", ""),
                    delta(r#""end_turn""#, full, "")
                ),
            ),
            ("partial-then-eof", format!("{o_start}; {partial}; exit 0")),
            (
                "open-delta-then-exit",
                format!("{o_start}; {}; exit 17", delta("null", out, "")),
            ),
            (
                "second-start",
                format!(
                    "{o_start}; {}; {end}; {stop}; {ok}",
                    start("h1", haiku, input, "")
                ),
            ),
            (
                "parent-streams",
                format!(
                    "{o_start}; {}; {end}; {stop}; {}; {ok}",
                    start("h1", haiku, input, "t1"),
                    delta(r#""end_turn""#, out, "t1")
                ),
            ),
            (
                "id-less-start",
                // A result total that differs from the call's: a lost delta (a ghost and a
                // result-only call at that total) prices differently.
                format!("{}; {end}; {stop}; {ok_double}", start("", opus, input, "")),
            ),
            (
                "start-model-kept",
                format!("{o_start}; {end}; {stop}; {haiku_frame}; {ok}"),
            ),
            (
                "zero-frame-keeps-placeholder",
                format!(
                    "{o_start}; {}; {end}; {stop}; {ok}",
                    frame(opus, "null", zero, "")
                ),
            ),
            (
                "other-stream-done-then-eof",
                format!("{o_start}; {partial}; {t1_call}; exit 0"),
            ),
            (
                "other-stream-done-then-exit",
                format!("{o_start}; {partial}; {t1_call}; exit 17"),
            ),
            (
                "usage-less-delta-then-frame",
                format!(
                    "{}; {end}; {stop}; {}; {ok}",
                    start("o1", opus, "", ""),
                    frame(opus, r#""end_turn""#, full, "")
                ),
            ),
            (
                "output-then-second-start",
                format!(
                    "{o_start}; {block}; {}; {end}; {stop}; {ok}",
                    start("h1", haiku, input, "")
                ),
            ),
            (
                "same-id-start-keeps-model",
                format!(
                    "{o_start}; {}; {end}; {stop}; {ok}",
                    start("o1", haiku, input, "")
                ),
            ),
            (
                "id-less-start-then-frame",
                format!(
                    "{}; {}; {end}; {stop}; {ok_double}",
                    start("", opus, input, ""),
                    frame(opus, r#""end_turn""#, full, "")
                ),
            ),
        ],
    );
    let opus_u = builtin_price(opus, 10_000, 2_000);
    let haiku_u = builtin_price(haiku, 10_000, 2_000);
    let want = vec![
        ("content-no-delta", (2, 1), nano(haiku_u), false),
        ("delta-no-placeholder", (1, 1), None, false),
        ("delta-restates-input", (1, 0), nano(opus_u), false),
        ("partial-then-eof", (1, 1), None, false),
        ("open-delta-then-exit", (1, 0), nano(opus_u), true),
        ("second-start", (2, 2), None, false),
        ("parent-streams", (2, 0), nano(opus_u + haiku_u), false),
        ("id-less-start", (1, 0), nano(opus_u), false),
        ("start-model-kept", (1, 0), nano(opus_u), false),
        ("zero-frame-keeps-placeholder", (1, 0), nano(opus_u), false),
        ("other-stream-done-then-eof", (2, 1), nano(haiku_u), false),
        ("other-stream-done-then-exit", (2, 1), nano(haiku_u), true),
        ("usage-less-delta-then-frame", (1, 0), nano(opus_u), false),
        ("output-then-second-start", (2, 2), None, false),
        ("same-id-start-keeps-model", (1, 0), nano(opus_u), false),
        ("id-less-start-then-frame", (1, 0), nano(opus_u), false),
    ];
    assert_eq!(got, want);
}

/// chela#868/#869 R13 (silent-failure review of R12): a call's readings.
/// - An output-only `assistant` reading never hides `message_start`'s input side; one with
///   no input side reported for its call is not priced (usage-missing).
/// - An explicit-zero reading is measured: $0, priced.
/// - A usage-less `message_delta` stop finishes the call but leaves a partial reading
///   non-final: a clean EOF or a failure makes it usage-missing.
/// - An id-less streamed call that finished is never bound to a later id'd frame.
/// - A `message_start` naming no model never fixes the call's model.
#[test]
fn agent_stream_call_readings_are_merged_field_wise() {
    let (_lock, _token) = session_token();
    let (opus, haiku) = ("claude-opus-4-10", "claude-haiku-5-5");
    let frame = |id: &str, model: &str, stop: &str, usage: &str| {
        format!(
            r#"echo '{{"type":"assistant","message":{{"id":"{id}","model":"{model}","stop_reason":{stop},"usage":{usage},"content":[{{"type":"text","text":"QA"}}]}}}}'"#
        )
    };
    let event = |e: &str| stream_frame(e, "");
    let o_start = event(
        r#"{"type":"message_start","message":{"id":"o1","model":"claude-opus-4-10","usage":{"input_tokens":10000,"output_tokens":1}}}"#,
    );
    let end = event(
        r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2000}}"#,
    );
    let bare_end = event(r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"}}"#);
    let stop = event(r#"{"type":"message_stop"}"#);
    let block = event(
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"QA"}}"#,
    );
    let full = r#"{"input_tokens":10000,"output_tokens":2000}"#;
    let ok = format!("{SYNTHETIC_TEXT}; {}", sdk_frames(&[], full));
    let partial = frame(
        "o1",
        opus,
        "null",
        r#"{"input_tokens":10000,"output_tokens":1}"#,
    );
    let end_turn = r#""end_turn""#;
    let got = fake_turns(
        "stream-readings",
        vec![
            (
                "output-only-frame-keeps-start-input",
                format!(
                    "{o_start}; {}; {end}; {stop}; {ok}",
                    frame("o1", opus, "null", r#"{"output_tokens":7}"#)
                ),
            ),
            (
                "frame-without-input-side",
                format!(
                    "{}; {ok}",
                    frame("o1", opus, end_turn, r#"{"output_tokens":2000}"#)
                ),
            ),
            (
                "explicit-zero-frame",
                format!(
                    "{}; {ok}",
                    frame(
                        "o1",
                        opus,
                        end_turn,
                        r#"{"input_tokens":0,"output_tokens":0}"#
                    )
                ),
            ),
            (
                "usage-less-stop-then-eof",
                format!("{o_start}; {partial}; {block}; {bare_end}; {stop}; exit 0"),
            ),
            (
                "usage-less-stop-then-exit",
                format!("{o_start}; {partial}; {block}; {bare_end}; {stop}; exit 17"),
            ),
            (
                "finished-id-less-call-not-bound",
                format!(
                    "{}; {}; {stop}; {}; {ok}",
                    event(
                        r#"{"type":"message_start","message":{"model":"claude-opus-4-10","usage":{"input_tokens":10000,"output_tokens":1}}}"#
                    ),
                    event(
                        r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2000}}"#
                    ),
                    frame("h2", haiku, end_turn, full)
                ),
            ),
            (
                "nameless-start-fixes-no-model",
                format!(
                    "{}; {}; {}; {ok}",
                    frame("o1", opus, "null", full),
                    event(
                        r#"{"type":"message_start","message":{"id":"o1","usage":{"input_tokens":10000,"output_tokens":1}}}"#
                    ),
                    frame("o1", haiku, end_turn, full)
                ),
            ),
        ],
    );
    let opus_u = builtin_price(opus, 10_000, 2_000);
    let haiku_u = builtin_price(haiku, 10_000, 2_000);
    let want = vec![
        (
            "output-only-frame-keeps-start-input",
            (1, 0),
            nano(opus_u),
            false,
        ),
        ("frame-without-input-side", (1, 1), None, false),
        ("explicit-zero-frame", (1, 0), Some(0), false),
        ("usage-less-stop-then-eof", (1, 1), None, false),
        ("usage-less-stop-then-exit", (1, 1), None, true),
        (
            "finished-id-less-call-not-bound",
            (2, 0),
            nano(opus_u + haiku_u),
            false,
        ),
        (
            "nameless-start-fixes-no-model",
            (1, 0),
            nano(haiku_u),
            false,
        ),
    ];
    assert_eq!(got, want);
}

/// chela#868/#869 R13 (codex r12 `independent-r12.py`, `confirm.py`, `bare.py`), at the
/// ledger: `message_start` (Opus), an `assistant` frame of it (naming Haiku, stop null),
/// then `message_delta` end_turn and `message_stop`, then a successful result.
/// - `absent-input`: output-only readings everywhere — no input side was reported, so the
///   call is usage-missing, never an exact $0.05.
/// - `absent-input-zero` (`bare.py`): one provisional output token, a zero delta: missing.
/// - `start-input`: `message_start` reported input and cache read: $0.15, both kept.
/// - `idless`: an id-less start with input, a same-message all-zero frame: one call, $0.10.
/// - `ghost-retry`: a no-output start, then a retry that completes. chela#1004 B6a R1: the
///   delta could be either's (one stream key), so two usage-missing calls, never $0.002.
#[test]
fn agent_stream_codex_r12_shapes_keep_the_reported_input_side() {
    let (_lock, _token) = session_token();
    let opus = "claude-opus-4-10";
    let event = |e: &str| stream_frame(e, "");
    let turn = |start: &str, frame: &str, out: u32| {
        let delta = event(&format!(
            r#"{{"type":"message_delta","delta":{{"stop_reason":"end_turn"}},"usage":{{"output_tokens":{out}}}}}"#
        ));
        let stop = event(r#"{"type":"message_stop"}"#);
        let result = r#"echo '{"type":"result","session_id":"qa","is_error":false,"subtype":"success","result":"QA answer"}'"#;
        format!("{}; {frame}; {delta}; {stop}; {result}", event(start))
    };
    let frame = |id: &str, usage: &str| {
        let usage = if usage.is_empty() {
            String::new()
        } else {
            format!(r#","usage":{usage}"#)
        };
        format!(
            r#"echo '{{"type":"assistant","message":{{"id":"{id}","model":"claude-haiku-5-5","stop_reason":null{usage},"content":[{{"type":"text","text":"QA answer"}}]}}}}'"#
        )
    };
    let start = |message: &str| format!(r#"{{"type":"message_start","message":{message}}}"#);
    let a = start(r#"{"id":"a","model":"claude-opus-4-10"}"#);
    let out_only = frame("a", r#"{"output_tokens":500}"#);
    let retry = format!(
        "{}; {}",
        event(&start(
            r#"{"id":"b","model":"claude-haiku-5-5","usage":{"input_tokens":10000}}"#
        )),
        frame("b", "")
    );
    let got = fake_turns(
        "codex-r12",
        vec![
            ("absent-input", turn(&a, &out_only, 2000)),
            (
                "absent-input-zero",
                turn(&a, &frame("a", r#"{"output_tokens":1}"#), 0),
            ),
            (
                "start-input",
                turn(
                    &start(
                        r#"{"id":"a","model":"claude-opus-4-10","usage":{"input_tokens":10000,"cache_read_input_tokens":100000}}"#,
                    ),
                    &out_only,
                    2000,
                ),
            ),
            (
                "idless",
                turn(
                    &start(r#"{"model":"claude-opus-4-10","usage":{"input_tokens":10000}}"#),
                    &frame("a", r#"{"input_tokens":0,"output_tokens":0}"#),
                    2000,
                ),
            ),
            ("ghost-retry", turn(&a, &retry, 2000)),
        ],
    );
    let cached = chela_context::TokenUsage {
        input_tokens: 10_000,
        output_tokens: 2000,
        cache_read_input_tokens: 100_000,
        ..Default::default()
    };
    let cached = chela_context::call_cost_usd(cached, opus, None)
        .expect("priced")
        .0;
    let want = vec![
        ("absent-input", (1, 1), None, false),
        ("absent-input-zero", (1, 1), None, false),
        ("start-input", (1, 0), nano(cached), false),
        (
            "idless",
            (1, 0),
            nano(builtin_price(opus, 10_000, 2_000)),
            false,
        ),
        ("ghost-retry", (2, 2), None, false),
    ];
    assert_eq!(got, want);
    assert_eq!(nano(cached), Some(150_000_000), "codex expects $0.15");
}

/// chela#1004 B6a R1 (codex QA 1): two calls interleaved on one stream key (both parents
/// `null`) — Haiku 10k/2k and Opus 20k/7k. A `message_delta` or `message_stop` there names
/// no message, so no call owns it: both calls are usage-missing, kept (never a dropped
/// ghost), and the turn is never priced exactly — not at either model's reading.
/// - `no-early-content`: Haiku starts, Opus starts, then both deltas and stops.
/// - `early-content`: as above, with a Haiku content block before Opus starts.
#[test]
fn agent_interleaved_calls_on_one_stream_are_never_priced_exactly() {
    let (_lock, _token) = session_token();
    let event = |e: &str| stream_frame(e, "");
    let start = |id: &str, model: &str, input: u32| {
        event(&format!(
            r#"{{"type":"message_start","message":{{"id":"{id}","model":"{model}","usage":{{"input_tokens":{input},"output_tokens":1}}}}}}"#
        ))
    };
    let delta = |out: u32| {
        event(&format!(
            r#"{{"type":"message_delta","delta":{{"stop_reason":"end_turn"}},"usage":{{"output_tokens":{out}}}}}"#
        ))
    };
    let stop = event(r#"{"type":"message_stop"}"#);
    let block = event(
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"QA"}}"#,
    );
    let result = r#"echo '{"type":"result","session_id":"qa","is_error":false,"subtype":"success","result":"QA answer"}'"#;
    let haiku = start("h", "claude-haiku-5-5", 10_000);
    let opus = start("o", "claude-opus-4-10", 20_000);
    let rest = format!(
        "{opus}; {}; {stop}; {}; {stop}; {SYNTHETIC_TEXT}; {result}",
        delta(2000),
        delta(7000)
    );
    // chela#1017 (T21): Opus restarts with the SAME id while shared — still two open
    // messages, so two stops close the shared stream and a later Sonnet call on the same
    // key is its own, exactly priced call (not swallowed as a third usage-missing one).
    let sonnet = format!(
        "{}; {}; {stop}",
        start("s", "claude-sonnet-5-5", 10_000),
        delta(2000)
    );
    let restart = format!(
        "{haiku}; {opus}; {opus}; {}; {stop}; {}; {stop}; {sonnet}; {SYNTHETIC_TEXT}; {result}",
        delta(2000),
        delta(7000)
    );
    let got = fake_turns(
        "interleaved",
        vec![
            ("no-early-content", format!("{haiku}; {rest}")),
            ("early-content", format!("{haiku}; {block}; {rest}")),
            ("same-id-restart", restart),
        ],
    );
    let want = vec![
        ("no-early-content", (2, 2), None, false),
        ("early-content", (2, 2), None, false),
        (
            "same-id-restart",
            (3, 2),
            nano(builtin_price("claude-sonnet-5-5", 10_000, 2_000)),
            false,
        ),
    ];
    assert_eq!(got, want);
}

/// chela#868/#869 R15 (R14 delta review, I1), at the ledger: a reading with a present but
/// unreadable field (negative, beyond `u32`, non-numeric; `null` is absent) beside readable
/// ones is not a measurement — the call is usage-missing, never priced without the dropped
/// field. The call stays usage-missing (sticky), so an earlier reading never stands in for a
/// later unreadable one, and a result total with one prices no result-only call.
#[test]
fn agent_mixed_readable_and_unreadable_fields_are_usage_missing() {
    let (_lock, _token) = session_token();
    let sonnet = "claude-sonnet-5-5";
    let one = |usage: &str| sdk_frames(&[("a1", sonnet, usage)], "");
    let frame = |usage: &str, stop: &str| {
        format!(
            r#"echo '{{"type":"assistant","message":{{"id":"a1","model":"{sonnet}","stop_reason":{stop},"usage":{usage},"content":[{{"type":"text","text":"QA"}}]}}}}'"#
        )
    };
    let ok = r#"echo '{"type":"result","session_id":"qa","is_error":false,"subtype":"success","result":"QA"}'"#;
    let later = format!(
        "{}; {}; {ok}",
        frame(r#"{"input_tokens":10000,"output_tokens":2000}"#, "null"),
        frame(r#"{"input_tokens":10000,"output_tokens":"2500"}"#, "null"),
    );
    let only_bad = format!(
        "{}; {}; {ok}",
        frame(r#"{"input_tokens":10000,"output_tokens":2000}"#, "null"),
        frame(r#"{"output_tokens":"2500"}"#, "null"),
    );
    let synthetic = r#"echo '{"type":"assistant","message":{"model":"<synthetic>","content":[{"type":"text","text":"QA"}]}}'"#;
    let total = r#"echo '{"type":"result","session_id":"qa","is_error":false,"subtype":"success","result":"QA","usage":{"input_tokens":10000,"output_tokens":"7"}}'"#;
    let got = fake_turns(
        "mixed-fields",
        vec![
            (
                "cache-negative",
                one(r#"{"input_tokens":3,"cache_read_input_tokens":-1,"output_tokens":5}"#),
            ),
            (
                "cache-overflow",
                one(r#"{"input_tokens":3,"cache_read_input_tokens":4294967296,"output_tokens":5}"#),
            ),
            (
                "output-string",
                one(r#"{"input_tokens":3,"output_tokens":"7"}"#),
            ),
            (
                "null-is-absent",
                one(
                    r#"{"input_tokens":10000,"cache_read_input_tokens":null,"output_tokens":2000}"#,
                ),
            ),
            ("later-mixed", later),
            ("later-only-unreadable", only_bad),
            ("result-total-mixed", format!("{synthetic}; {total}")),
        ],
    );
    let want = vec![
        ("cache-negative", (1, 1), None, false),
        ("cache-overflow", (1, 1), None, false),
        ("output-string", (1, 1), None, false),
        (
            "null-is-absent",
            (1, 0),
            nano(builtin_price(sonnet, 10_000, 2_000)),
            false,
        ),
        ("later-mixed", (1, 1), None, false),
        ("later-only-unreadable", (1, 1), None, false),
        ("result-total-mixed", (1, 1), None, false),
    ];
    assert_eq!(got, want);
}

/// chela#869 R15 (R14 delta review, S3): a `<synthetic>` `message_start` on a stream whose
/// real call is still open neither abandons that call nor lends it the synthetic message's
/// later events: its delta usage never prices or finishes the real call.
#[test]
fn agent_synthetic_message_on_a_stream_leaves_its_open_call_alone() {
    let (_lock, _token) = session_token();
    let opus = "claude-opus-4-10";
    let event = |e: &str| stream_frame(e, "");
    let start = event(
        r#"{"type":"message_start","message":{"id":"qa-a","model":"claude-opus-4-10","usage":{"input_tokens":10000,"output_tokens":0}}}"#,
    );
    let content = event(
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"QA"}}"#,
    );
    let synthetic = [
        r#"{"type":"message_start","message":{"id":"qa-s","model":"<synthetic>","usage":{"input_tokens":0,"output_tokens":0}}}"#,
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"API Error"}}"#,
        r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":5555,"output_tokens":9}}"#,
        r#"{"type":"message_stop"}"#,
    ]
    .map(event)
    .join("; ");
    let complete = r#"echo '{"type":"assistant","message":{"id":"qa-a","model":"claude-opus-4-10","stop_reason":"end_turn","usage":{"input_tokens":10000,"output_tokens":2000},"content":[{"type":"text","text":"QA"}]}}'"#;
    let ok = r#"echo '{"type":"result","session_id":"qa","is_error":false,"subtype":"success","result":"QA"}'"#;
    let failed = r#"echo '{"type":"result","session_id":"qa","is_error":true,"subtype":"error_during_execution","result":"QA failed"}'"#;
    // codex r14 `mixed-sdk.py`: a real start reporting input, a usage-less frame, then a
    // `<synthetic>` start whose delta reports 50000 output — never the real call's $1.30.
    let codex = |synthetic: bool, result: &str| {
        let fake = event(
            r#"{"type":"message_start","message":{"id":"fake","model":"<synthetic>","usage":{"input_tokens":9999}}}"#,
        );
        let lines = [
            event(r#"{"type":"message_start","message":{"id":"real","model":"claude-opus-4-10","usage":{"input_tokens":10000}}}"#),
            r#"echo '{"type":"assistant","message":{"id":"real","model":"claude-opus-4-10","content":[{"type":"text","text":"QA answer"}],"usage":null}}'"#.to_string(),
            if synthetic { fake } else { String::from("true") },
            event(r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":50000}}"#),
            event(r#"{"type":"message_stop"}"#),
            result.to_string(),
        ];
        lines.join("; ") + "; exit 0"
    };
    let got = fake_turns(
        "synthetic-mid-stream",
        vec![
            ("codex-mixed-error", codex(true, failed)),
            ("codex-mixed-success", codex(true, ok)),
            ("codex-control", codex(false, failed)),
            (
                "then-fails",
                format!("{start}; {content}; {synthetic}; {failed}; exit 0"),
            ),
            (
                "then-completes",
                format!("{start}; {content}; {synthetic}; {complete}; {ok}; exit 0"),
            ),
        ],
    );
    let control = nano(builtin_price(opus, 10_000, 50_000));
    let want = vec![
        ("codex-mixed-error", (1, 1), None, true),
        ("codex-mixed-success", (1, 1), None, false),
        ("codex-control", (1, 0), control, true),
        ("then-fails", (1, 1), None, true),
        (
            "then-completes",
            (1, 0),
            nano(builtin_price(opus, 10_000, 2_000)),
            false,
        ),
    ];
    assert_eq!(got, want);
    assert_eq!(control, Some(1_300_000_000), "codex: $1.30");
}

/// chela#869 R15 (R14 delta review, S4): a result total reporting no input side is no
/// occupancy either — no `Usage` event at input 0, which would silence compaction.
#[test]
fn agent_output_only_result_total_is_never_occupancy() {
    let (_lock, _token) = session_token();
    let synthetic = r#"echo '{"type":"assistant","message":{"model":"<synthetic>","content":[{"type":"text","text":"QA"}]}}'"#;
    let total = r#"echo '{"type":"result","session_id":"qa","is_error":false,"subtype":"success","result":"QA","usage":{"output_tokens":1}}'"#;
    with_fake_claude_dir("output-only-occupancy", |dir| {
        let fake = fake_claude(
            dir,
            "output-only-occupancy",
            INIT_OK,
            &format!("{synthetic}; {total}"),
        );
        let outcome = agent_client(&fake)
            .stream(hello())
            .expect("the turn answered");
        let usage = outcome
            .events
            .iter()
            .any(|e| matches!(e, AssistantEvent::Usage(_)));
        assert!(!usage, "{:?}", outcome.events);
    });
}

/// chela#868/#869 R14 (codex r13 `overflow.py`, `result.py`), at the ledger:
/// - An input count that cannot be read (beyond `u32`, negative, non-numeric) does not
///   report the input side: the call is usage-missing, not a measured $0, on success or
///   error. An explicit 0 is still measured ($0).
/// - A turn priced only from its first `result` needs that total to report its input side;
///   an output-only total is one usage-missing call (`result.py`: after a `<synthetic>` text
///   frame, which is the answer).
#[test]
fn agent_unreadable_input_and_output_only_result_are_usage_missing() {
    let (_lock, _token) = session_token();
    let event = |e: &str| stream_frame(e, "");
    let ok = r#"echo '{"type":"result","session_id":"qa","is_error":false,"subtype":"success","result":"QA reply"}'"#;
    let failed = r#"echo '{"type":"result","session_id":"qa","is_error":true,"subtype":"error_during_execution","result":"QA failed"}'"#;
    let turn = |input: &str, result: &str| {
        let start = event(&format!(
            r#"{{"type":"message_start","message":{{"id":"qa-a","model":"claude-opus-4-10","usage":{{{input},"output_tokens":0}}}}}}"#
        ));
        let frame = r#"echo '{"type":"assistant","message":{"id":"qa-a","model":"claude-opus-4-10","usage":{"output_tokens":0},"content":[{"type":"text","text":"QA reply"}]}}'"#;
        let delta = event(
            r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":0}}"#,
        );
        let stop = event(r#"{"type":"message_stop"}"#);
        format!("{start}; {frame}; {delta}; {stop}; {result}; exit 0")
    };
    let synthetic = r#"echo '{"type":"assistant","message":{"model":"<synthetic>","content":[{"type":"text","text":"QA reply"}]}}'"#;
    let output_only = r#"echo '{"type":"result","session_id":"qa","is_error":false,"subtype":"success","result":"QA reply","usage":{"output_tokens":1}}'"#;
    let got = fake_turns(
        "codex-r13",
        vec![
            ("measured-zero", turn(r#""input_tokens":0"#, ok)),
            ("overflow-success", turn(r#""input_tokens":4294967296"#, ok)),
            (
                "overflow-error",
                turn(r#""input_tokens":4294967296"#, failed),
            ),
            ("negative", turn(r#""input_tokens":-1"#, ok)),
            ("non-numeric", turn(r#""input_tokens":"10""#, ok)),
            (
                "cache-overflow",
                turn(r#""cache_read_input_tokens":4294967296"#, ok),
            ),
            (
                "synthetic-result-output-only",
                format!("{synthetic}; {output_only}; exit 0"),
            ),
        ],
    );
    let want = vec![
        ("measured-zero", (1, 0), Some(0), false),
        ("overflow-success", (1, 1), None, false),
        ("overflow-error", (1, 1), None, true),
        ("negative", (1, 1), None, false),
        ("non-numeric", (1, 1), None, false),
        ("cache-overflow", (1, 1), None, false),
        ("synthetic-result-output-only", (1, 1), None, false),
    ];
    assert_eq!(got, want);
}

/// chela#868/#869 R12 (codex r11 `independent-r11.py`, `delta-r11.py`), at the ledger:
/// - Two named streams: Opus with partial `assistant` usage and no stop, Haiku completed,
///   then a clean EOF or an `is_error` result: Opus is usage-missing, never priced partial.
/// - A `message_delta` that reports its input side, as an explicit 0 or only in cache
///   fields, is a measured reading; one that reports none, with no placeholder, is missing.
/// - A usage-less `message_delta` leaves the later complete same-id frame to price the call.
#[test]
fn agent_stream_codex_r11_shapes_are_priced_as_measured() {
    let (_lock, _token) = session_token();
    let (opus, haiku) = ("claude-opus-4-10", "claude-haiku-5-5");
    let left = [
        stream_frame(
            r#"{"type":"message_start","message":{"id":"a","model":"claude-opus-4-10","usage":{"input_tokens":10000,"output_tokens":0}}}"#,
            "left",
        ),
        r#"echo '{"type":"assistant","parent_tool_use_id":"left","message":{"id":"a","model":"claude-opus-4-10","stop_reason":null,"usage":{"input_tokens":10000,"output_tokens":500},"content":[{"type":"text","text":"partial A"}]}}'"#.to_string(),
        stream_frame(
            r#"{"type":"message_start","message":{"id":"b","model":"claude-haiku-5-5","usage":{"input_tokens":10000,"output_tokens":0}}}"#,
            "right",
        ),
        stream_frame(
            r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2000}}"#,
            "right",
        ),
        stream_frame(r#"{"type":"message_stop"}"#, "right"),
    ]
    .join("; ");
    let failed = r#"echo '{"type":"result","is_error":true,"result":"QA induced failure","subtype":"error_during_execution"}'"#;
    let delta = |usage: &str, later: &str| {
        let start = stream_frame(
            r#"{"type":"message_start","message":{"id":"a","model":"claude-opus-4-10"}}"#,
            "",
        );
        let delta = stream_frame(
            &format!(
                r#"{{"type":"message_delta","delta":{{"stop_reason":"end_turn"}},"usage":{usage}}}"#
            ),
            "",
        );
        let stop = stream_frame(r#"{"type":"message_stop"}"#, "");
        let frame = format!(
            r#"echo '{{"type":"assistant","message":{{"id":"a","model":"claude-opus-4-10","stop_reason":"end_turn"{later},"content":[{{"type":"text","text":"QA answer"}}]}}}}'"#
        );
        let result = r#"echo '{"type":"result","session_id":"qa","is_error":false,"subtype":"success","result":"QA answer"}'"#;
        format!("{start}; {delta}; {stop}; {frame}; {result}")
    };
    let got = fake_turns(
        "codex-r11",
        vec![
            ("parallel-eof", format!("{left}; exit 0")),
            ("parallel-error", format!("{left}; {failed}")),
            ("delta-no-input", delta(r#"{"output_tokens":2000}"#, "")),
            ("zero", delta(r#"{"input_tokens":0,"output_tokens":0}"#, "")),
            (
                "cached",
                delta(
                    r#"{"output_tokens":2000,"cache_read_input_tokens":100000,"input_tokens":0}"#,
                    "",
                ),
            ),
            (
                "later-complete",
                delta(
                    r#"{"output_tokens":2000}"#,
                    r#","usage":{"input_tokens":10000,"output_tokens":2000}"#,
                ),
            ),
        ],
    );
    let cached = chela_context::TokenUsage {
        output_tokens: 2000,
        cache_read_input_tokens: 100_000,
        ..Default::default()
    };
    let cached = chela_context::call_cost_usd(cached, opus, None)
        .expect("priced")
        .0;
    let want = vec![
        (
            "parallel-eof",
            (2, 1),
            nano(builtin_price(haiku, 10_000, 2_000)),
            false,
        ),
        (
            "parallel-error",
            (2, 1),
            nano(builtin_price(haiku, 10_000, 2_000)),
            true,
        ),
        ("delta-no-input", (1, 1), None, false),
        ("zero", (1, 0), Some(0), false),
        ("cached", (1, 0), nano(cached), false),
        (
            "later-complete",
            (1, 0),
            nano(builtin_price(opus, 10_000, 2_000)),
            false,
        ),
    ];
    assert_eq!(got, want);
}

/// chela#869 R11 (review r10 1): ghosts of several models leave the result-only call with no
/// model, not an arbitrary one of theirs.
#[test]
fn agent_result_only_call_after_several_ghost_models_has_no_model() {
    let (_lock, _token) = session_token();
    // On two streams: on one, the second `message_start` would make the first a call.
    let start = |id: &str, model: &str, parent: &str| {
        stream_frame(
            &format!(r#"{{"type":"message_start","message":{{"id":"{id}","model":"{model}"}}}}"#),
            parent,
        )
    };
    let ok = sdk_frames(&[], r#"{"input_tokens":10000,"output_tokens":2000}"#);
    let turn = format!(
        "{}; {}; {SYNTHETIC_TEXT}; {ok}",
        start("g1", "claude-haiku-5-5", ""),
        start("g2", "claude-opus-4-10", "t1")
    );
    let mut calls = Vec::new();
    with_fake_claude_dir("ghost-models", |dir| {
        let fake = fake_claude(dir, "ghost-models", INIT_OK, &turn);
        let outcome = agent_client(&fake).stream(hello()).expect("answered");
        calls = outcome
            .events
            .into_iter()
            .filter_map(|e| match e {
                AssistantEvent::SubprocessCall { model, usage } => Some((model, usage)),
                _ => None,
            })
            .collect();
    });
    assert_eq!(calls, vec![(None, None)]);
}

/// chela#869 R8 (codex r7 AC3, the occupancy leak): a `<synthetic>` frame's usage is never
/// the turn's occupancy — after one with usage, the turn's `Usage` event is not its usage.
#[test]
fn agent_synthetic_frame_usage_is_never_occupancy() {
    let (_lock, _token) = session_token();
    let synthetic = r#"echo '{"type":"assistant","message":{"id":"s1","model":"<synthetic>","usage":{"input_tokens":5555,"output_tokens":0},"content":[{"type":"text","text":"QA"}]}}'"#;
    let ok = sdk_frames(&[], r#"{"input_tokens":10000,"output_tokens":2000}"#);
    with_fake_claude_dir("synthetic-occupancy", |dir| {
        let fake = fake_claude(
            dir,
            "synthetic-occupancy",
            INIT_OK,
            &format!("{synthetic}; {ok}"),
        );
        let outcome = agent_client(&fake)
            .stream(hello())
            .expect("the turn answered");
        let usage: Vec<_> = outcome
            .events
            .iter()
            .filter_map(|e| match e {
                AssistantEvent::Usage(u) => Some(u.input_tokens),
                _ => None,
            })
            .collect();
        assert!(!usage.contains(&5555), "{:?}", outcome.events);
    });
}

/// chela#869 R9 (review 3): an answered turn drops a call that only started
/// (`message_start`, no `assistant` frame, no usage) — no usage-missing ghost; a result-only
/// answer after one is one call at the result total, at the ghost's model (R10: unpriced
/// when the ghosts name two models). A failed turn keeps it (in flight), and so does an
/// answered turn when it finished (`message_stop`).
#[test]
fn agent_answered_turn_drops_a_call_that_only_started() {
    let (_lock, _token) = session_token();
    let started = r#"echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"g1","model":"claude-haiku-5-5","usage":{"input_tokens":123,"output_tokens":0}}}}'"#;
    let u = r#"{"input_tokens":10000,"output_tokens":2000}"#;
    let sonnet = "claude-sonnet-5-5";
    let call_ok = sdk_frames(&[("a1", sonnet, u)], "");
    let ok = sdk_frames(&[], u);
    // The usual stream: `message_start` of the very message an `assistant` frame completes.
    // Haiku, not the active Sonnet: a dropped call would come back priced at Sonnet.
    let same = r#"echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"h1","model":"claude-haiku-5-5","usage":{"input_tokens":1,"output_tokens":0}}}}'"#;
    let haiku_ok = sdk_frames(&[("h1", "claude-haiku-5-5", u)], "");
    let started_opus = r#"echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"g2","model":"claude-opus-4-10","usage":{"input_tokens":1,"output_tokens":0}}}}'"#;
    let stop = r#"echo '{"type":"stream_event","event":{"type":"message_stop"}}'"#;
    let haiku_u = nano(builtin_price("claude-haiku-5-5", 10_000, 2_000));
    let got = fake_turns(
        "ghost",
        vec![
            ("started-then-call", format!("{started}; {call_ok}")),
            ("started-same-call", format!("{same}; {haiku_ok}")),
            (
                "started-result-only",
                format!("{started}; {SYNTHETIC_TEXT}; {ok}"),
            ),
            // R10: ghosts of two models cannot say which served the result total.
            // chela#1004 B6a R1: on one stream key, both open: two kept usage-missing calls.
            (
                "two-model-ghosts",
                format!("{started}; {started_opus}; {SYNTHETIC_TEXT}; {ok}"),
            ),
            // R10: a ghost that finished (`message_stop`) is a usage-missing call, kept.
            ("finished-ghost", format!("{started}; {stop}; {call_ok}")),
            ("started-then-exit", format!("{started}; exit 17")),
            // R10: a clean EOF with no `result` keeps the started call, usage-missing.
            ("started-then-eof", format!("{started}; exit 0")),
        ],
    );
    let priced = nano(builtin_price(sonnet, 10_000, 2_000));
    let want = vec![
        ("started-then-call", (1, 0), priced, false),
        (
            "started-same-call",
            (1, 0),
            nano(builtin_price("claude-haiku-5-5", 10_000, 2_000)),
            false,
        ),
        // R10: at the ghost's model (Haiku), not the active Sonnet.
        ("started-result-only", (1, 0), haiku_u, false),
        ("two-model-ghosts", (2, 2), None, false),
        ("finished-ghost", (2, 1), priced, false),
        ("started-then-exit", (1, 1), None, true),
        ("started-then-eof", (1, 1), None, true),
    ];
    assert_eq!(got, want);
}

/// chela#869 R9 (review 4): an `is_error` result with no `result` text surfaces its
/// `errors`, else its subtype.
#[test]
fn agent_is_error_without_result_text_names_its_errors() {
    let (_lock, _token) = session_token();
    let errors = r#"echo '{"type":"result","session_id":"qa","is_error":true,"subtype":"error_during_execution","errors":["stream failed","retry exhausted"]}'"#;
    let subtype =
        r#"echo '{"type":"result","session_id":"qa","is_error":true,"subtype":"error_max_turns"}'"#;
    // R10: an empty `result` string is no text — the `errors` still name the failure.
    let empty = r#"echo '{"type":"result","session_id":"qa","is_error":true,"result":"","errors":["stream failed"]}'"#;
    let mut got = Vec::new();
    with_fake_claude_dir("is-error-text", |dir| {
        for (mode, frame) in [("errors", errors), ("subtype", subtype), ("empty", empty)] {
            let fake = fake_claude(dir, mode, INIT_OK, frame);
            let err = agent_client(&fake)
                .stream(hello())
                .expect_err("is_error is an error");
            got.push(err.to_string());
        }
    });
    assert!(got[0].contains("stream failed; retry exhausted"), "{got:?}");
    assert!(got[1].contains("error_max_turns"), "{got:?}");
    assert!(got[2].contains("stream failed"), "{got:?}");
}

/// chela#869 R10: a turn that ended in an error drops the subprocess; the respawned one's
/// first `result` is its first again — a result-only turn there is priced at its total.
#[test]
fn agent_respawned_subprocess_prices_its_first_result_only_turn() {
    let (_lock, _token) = session_token();
    let total = r#"echo '{"type":"result","session_id":"qa","usage":{"input_tokens":60000,"output_tokens":0}}'"#;
    let is_error =
        r#"echo '{"type":"result","session_id":"qa","is_error":true,"result":"overloaded"}'"#;
    let mut got = (Vec::new(), (0, 0), None);
    with_fake_claude_dir("respawn", |dir| {
        // The turn count survives the respawn in a file: turn 2 fails, the others answer.
        let count = dir.join("respawn-count");
        let turn = format!(
            "n=$(($(cat {c} 2>/dev/null || echo 0)+1)); echo $n > {c}; \
             case $n in 2) {is_error} ;; *) {SYNTHETIC_TEXT}; {total} ;; esac",
            c = count.display()
        );
        let fake = fake_claude(dir, "respawn", INIT_OK, &turn);
        let mut runtime = ConversationRuntime::new(
            Session::new(),
            HaikuActive(agent_client(&fake)),
            ChelaToolExecutor::new(),
            PermissionPolicy::allow_all(),
            vec!["provider test".to_string()],
        )
        .with_max_retries(0);
        let failed: Vec<bool> = (0..3)
            .map(|i| runtime.run_turn(format!("turn {i}")).is_err())
            .collect();
        let spend = runtime.spend();
        got = (
            failed,
            (spend.calls, spend.usage_missing_calls),
            spend.known_usd(),
        );
    });
    let h60 = builtin_price("claude-haiku-5-5", 60_000, 0);
    let usd = got.2.map(|v| (v * 1e9).round() as i64);
    assert_eq!(
        (got.0, got.1, usd),
        (vec![false, true, false], (2, 0), nano(2.0 * h60))
    );
}

/// chela#869 R16 (R15 delta review, I1): a clean EOF after only `<synthetic>` frames names
/// the synthetic message, and an auth-shaped one is an auth failure, as an `is_error`
/// result's is — still 0 calls.
#[test]
fn agent_synthetic_clean_eof_names_the_rejection_and_its_auth_kind() {
    let (_lock, _token) = session_token();
    let synthetic = |text: &str| {
        format!(
            r#"echo '{{"type":"assistant","message":{{"id":"s1","model":"<synthetic>","usage":{{"input_tokens":0,"output_tokens":0}},"content":[{{"type":"text","text":"{text}"}}]}},"isApiErrorMessage":true}}'; exit 0"#
        )
    };
    let (auth, other) = (
        "Invalid API key · Please run /login",
        "API Error: 529 overloaded",
    );
    let got = fake_turns(
        "synthetic-eof-text",
        vec![("auth", synthetic(auth)), ("other", synthetic(other))],
    );
    let want = vec![
        ("auth", (0, 0), Some(0), true),
        ("other", (0, 0), Some(0), true),
    ];
    assert_eq!(got, want);
    with_fake_claude_dir("synthetic-eof-kind", |dir| {
        for (mode, text, is_auth) in [("auth", auth, true), ("other", other, false)] {
            let fake = fake_claude(dir, mode, INIT_OK, &synthetic(text));
            let err = match agent_client(&fake).stream(hello()) {
                Ok(outcome) => panic!("{mode}: answered: {:?}", outcome.events),
                Err(err) => err,
            };
            assert_eq!(err.is_auth_failure(), is_auth, "{mode}: {err}");
            assert!(err.to_string().contains(text), "{mode}: {err}");
        }
    });
}

/// chela#869 R16 (R15 delta review, I2): an assistant frame's usage is occupancy only as a
/// `result` total is — an input count beyond `u32`, an unreadable cache count beside a
/// readable input, or an output-only count is no reading, never a 0% (or cache-less) one.
#[test]
fn agent_unreadable_assistant_input_is_never_occupancy() {
    let (_lock, _token) = session_token();
    let ok = r#"echo '{"type":"result","session_id":"qa","is_error":false,"subtype":"success","result":"QA"}'"#;
    let shapes = [
        (
            "overflow",
            r#"{"input_tokens":4294967296,"output_tokens":5}"#,
        ),
        (
            "mixed",
            r#"{"input_tokens":10000,"cache_read_input_tokens":-1,"output_tokens":5}"#,
        ),
        ("output-only", r#"{"output_tokens":5}"#),
    ];
    with_fake_claude_dir("unreadable-occupancy", |dir| {
        for (mode, usage) in shapes {
            let frame = format!(
                r#"echo '{{"type":"assistant","message":{{"id":"a1","model":"claude-sonnet-5-5","usage":{usage},"content":[{{"type":"text","text":"QA"}}]}}}}'"#
            );
            let fake = fake_claude(dir, mode, INIT_OK, &format!("{frame}; {ok}; exit 0"));
            let outcome = agent_client(&fake)
                .stream(hello())
                .expect("the turn answered");
            let usage: Vec<_> = outcome
                .events
                .iter()
                .filter_map(|e| match e {
                    AssistantEvent::Usage(u) => Some(*u),
                    _ => None,
                })
                .collect();
            assert!(usage.is_empty(), "{mode}: {usage:?}");
        }
    });
}

/// chela#869 R16 (R15 delta review, S3a): any real `message_start` ends a `<synthetic>`
/// message's mute on its stream, one with no `message` object too — the stream then reads
/// as if the synthetic message never came.
#[test]
fn agent_real_message_start_ends_a_synthetic_mute() {
    let (_lock, _token) = session_token();
    let event = |e: &str| stream_frame(e, "");
    let start = event(
        r#"{"type":"message_start","message":{"id":"qa-a","model":"claude-opus-4-10","usage":{"input_tokens":10000,"output_tokens":0}}}"#,
    );
    let synthetic = event(
        r#"{"type":"message_start","message":{"id":"qa-s","model":"<synthetic>","usage":{"input_tokens":0,"output_tokens":0}}}"#,
    );
    let bare_start = event(r#"{"type":"message_start"}"#);
    let rest = [
        r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":10000,"output_tokens":2000}}"#,
        r#"{"type":"message_stop"}"#,
    ]
    .map(event)
    .join("; ");
    let failed = r#"echo '{"type":"result","session_id":"qa","is_error":true,"subtype":"error_during_execution","result":"QA failed"}'"#;
    let got = fake_turns(
        "synthetic-unmute",
        vec![
            (
                "synthetic-then-bare-start",
                format!(
                    "{start}; {synthetic}; {synthetic}; {bare_start}; {rest}; {failed}; exit 0"
                ),
            ),
            (
                "control",
                format!("{start}; {bare_start}; {rest}; {failed}; exit 0"),
            ),
        ],
    );
    let (unmuted, control) = (&got[0], &got[1]);
    let priced = nano(builtin_price("claude-opus-4-10", 10_000, 2_000));
    assert_eq!(control.2, priced, "{got:?}");
    assert_eq!(
        (unmuted.1, unmuted.2, unmuted.3),
        (control.1, control.2, control.3),
        "{got:?}"
    );
}

/// chela#869 R16 (codex r15 `final-then-invalid.py`): an unreadable reading that arrives after
/// the call's final usage (a stopped `message_delta`, then `message_stop`) replaces no count,
/// but the call is no longer measured — usage-missing, no exact USD. A 0 or `null` count
/// there is the control: a measured $0.
#[test]
fn agent_unreadable_reading_after_final_usage_is_usage_missing() {
    let (_lock, _token) = session_token();
    let event = |e: &str| stream_frame(e, "");
    let turn = |output: &str| {
        [
            event(r#"{"type":"message_start","message":{"id":"real","model":"claude-opus-4-10","usage":{"input_tokens":0}}}"#),
            event(r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":0}}"#),
            event(r#"{"type":"message_stop"}"#),
            format!(r#"echo '{{"type":"assistant","message":{{"id":"real","model":"claude-opus-4-10","content":[{{"type":"text","text":"QA answer"}}],"usage":{{"output_tokens":{output}}}}}}}'"#),
            r#"echo '{"type":"result","session_id":"qa","is_error":false,"subtype":"success","result":"QA answer"}'"#.to_string(),
        ]
        .join("; ")
            + "; exit 0"
    };
    let got = fake_turns(
        "final-then-invalid",
        vec![
            ("overflow", turn("4294967296")),
            ("string", turn(r#""2500""#)),
            ("negative", turn("-1")),
            ("zero", turn("0")),
            ("null", turn("null")),
        ],
    );
    let want = vec![
        ("overflow", (1, 1), None, false),
        ("string", (1, 1), None, false),
        ("negative", (1, 1), None, false),
        ("zero", (1, 0), Some(0), false),
        ("null", (1, 0), Some(0), false),
    ];
    assert_eq!(got, want);
}

/// chela#869 R17 (codex r16 `auth-replay.py`): the clean-EOF rejection reads the whole
/// `<synthetic>` message — every text block of its `assistant` frame, and its streamed text
/// deltas — and an auth-shaped text anywhere in it is an auth failure, whatever follows. The
/// text it names is sanitized and bounded. Every shape still counts 0 calls.
#[test]
fn agent_synthetic_clean_eof_reads_every_text_of_the_message() {
    let (_lock, _token) = session_token();
    let auth = "Invalid API key · Please run /login";
    let retry = "Please retry after signing in.";
    let assistant = |texts: &[&str]| {
        let blocks: Vec<_> = texts
            .iter()
            .map(|t| format!(r#"{{"type":"text","text":"{t}"}}"#))
            .collect();
        format!(
            r#"echo '{{"type":"assistant","message":{{"model":"<synthetic>","content":[{}]}}}}'; exit 0"#,
            blocks.join(",")
        )
    };
    let event = |e: &str| stream_frame(e, "");
    let stream = [
        event(r#"{"type":"message_start","message":{"id":"synthetic","model":"<synthetic>","content":[]}}"#),
        event(r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#),
        event(&format!(
            r#"{{"type":"content_block_delta","index":0,"delta":{{"type":"text_delta","text":"{auth}"}}}}"#
        )),
        event(r#"{"type":"content_block_stop","index":0}"#),
        event(r#"{"type":"message_stop"}"#),
    ]
    .join("; ")
        + "; exit 0";
    let long = "x".repeat(5000);
    let cases = [
        ("assistant-split", assistant(&[auth, retry]), true),
        ("assistant-split-late", assistant(&[retry, auth]), true),
        ("stream", stream, true),
        ("long", assistant(&[&long]), false),
    ];
    let got = fake_turns(
        "synthetic-eof-texts",
        cases.iter().map(|(m, t, _)| (*m, t.clone())).collect(),
    );
    let want: Vec<_> = cases
        .iter()
        .map(|(m, ..)| (*m, (0, 0), Some(0), true))
        .collect();
    assert_eq!(got, want);
    with_fake_claude_dir("synthetic-eof-texts-kind", |dir| {
        for (mode, turn, is_auth) in &cases {
            let fake = fake_claude(dir, mode, INIT_OK, turn);
            let err = match agent_client(&fake).stream(hello()) {
                Ok(outcome) => panic!("{mode}: answered: {:?}", outcome.events),
                Err(err) => err,
            };
            assert_eq!(err.is_auth_failure(), *is_auth, "{mode}: {err}");
            let msg = err.to_string();
            if *is_auth {
                assert!(msg.contains(auth), "{mode}: {msg}");
            }
            assert!(msg.len() < 1024, "{mode}: unbounded ({} bytes)", msg.len());
        }
    });
}

/// chela#536: the scope line and delimiters an `agent/` skill frame carries, as they appear
/// inside the JSON user frame the fake `claude` logs (newlines are the two characters `\n`).
const SKILL_SCOPE: &str = "[chela] The skill below applies to this message only. Skill instructions from earlier messages no longer apply unless loaded again.";

/// chela#536: the end notice a skill-less frame carries once after a delivered skill (no
/// newlines, so the JSON frame holds it verbatim).
const SKILL_END_NOTICE: &str = "[chela] No skill is loaded for this message. Skill instructions from earlier messages no longer apply.";

fn notice_flags(users: &[String]) -> Vec<bool> {
    users
        .iter()
        .map(|frame| frame.contains(SKILL_END_NOTICE))
        .collect()
}

fn skill_block_json(skill: &str) -> String {
    format!("{SKILL_SCOPE}\\n<skill_context>\\n{skill}\\n</skill_context>")
}

/// A fake `claude` that logs `SPAWN <argv>` per start and `USER <frame>` per user frame.
/// A frame whose text holds `DIE` ends the process once (a marker file remembers it), after
/// an unreadable stdout line. That read error is transient, so the kernel retries. The
/// failure is an event, not a timing race.
fn skill_fake_claude(dir: &std::path::Path, log: &std::path::Path) -> PathBuf {
    let reply = sdk_frames(
        &[(
            "a1",
            "claude-sonnet-5-5",
            r#"{"input_tokens":10,"output_tokens":2}"#,
        )],
        "",
    );
    let script = r#"#!/bin/sh
printf 'SPAWN %s\n' "$*" >> LOG
while IFS= read -r line; do
  case "$line" in
    *'"type":"control_request"'*) INIT ;;
    *'"type":"user"'*)
      printf 'USER %s\n' "$line" >> LOG
      case "$line" in
        *DIE*) if [ ! -e 'LOG.died' ]; then : > 'LOG.died'; ERR; exit 1; fi ;;
      esac
      TURN ;;
  esac
done
"#
    .replace("LOG", &log.display().to_string())
    .replace("ERR", r"printf '\377\n'")
    .replace("INIT", INIT_OK)
    .replace("TURN", &reply);
    let fake = dir.join("claude");
    exec_support::write_executable(&fake, script);
    fake
}

/// The logged frames: the user frames, and the text of every spawn (argv, the system prompt).
fn skill_log(log: &std::path::Path) -> (Vec<String>, String) {
    let text = std::fs::read_to_string(log).expect("frames log");
    let users = text
        .lines()
        .filter(|l| l.starts_with("USER "))
        .map(str::to_owned)
        .collect();
    let spawns = text
        .lines()
        .filter(|l| !l.starts_with("USER "))
        .collect::<Vec<_>>()
        .join("\n");
    (users, spawns)
}

fn skill_runtime(
    fake: &std::path::Path,
    max_retries: u32,
) -> ConversationRuntime<ActiveModel, ChelaToolExecutor> {
    ConversationRuntime::new(
        Session::new(),
        ActiveModel(agent_client(fake)),
        ChelaToolExecutor::new(),
        PermissionPolicy::allow_all(),
        vec!["provider test".to_string()],
    )
    .with_max_retries(max_retries)
    .with_retry_backoff_base(0.0)
}

/// chela#536: a skill applies to exactly its own turn on the `agent/` path. One live fake
/// `claude`: the spawn prompt never carries a skill, the skill's own turn carries it in the
/// user frame as a scoped, delimited block, and the turn after it does not.
#[test]
fn agent_skill_rides_only_its_own_turn_user_frame() {
    let (_lock, _token) = session_token();
    with_fake_claude_dir("skill-turn", |dir| {
        let log = dir.join("frames.log");
        let fake = skill_fake_claude(dir, &log);
        let mut runtime = skill_runtime(&fake, 0);
        runtime
            .run_turn_with_skill("first-input", "SKILLONE")
            .expect("turn 1");
        runtime.run_turn("second-input").expect("turn 2");
        runtime
            .run_turn_with_skill("third-input", "SKILLTHREE")
            .expect("turn 3");

        let (users, spawns) = skill_log(&log);
        assert_eq!(users.len(), 3, "{users:?}");
        assert_eq!(spawns.matches("SPAWN ").count(), 1, "one live subprocess");
        assert!(!spawns.contains("SKILL"), "spawn prompt: {spawns}");
        assert!(
            users[0].contains(&format!(
                "{}\\n\\nfirst-input",
                skill_block_json("SKILLONE")
            )),
            "{}",
            users[0]
        );
        assert!(!users[1].contains("SKILL"), "turn 2 frame: {}", users[1]);
        assert!(
            users[1].contains(&format!("{SKILL_END_NOTICE}\\n\\nsecond-input")),
            "turn 2 frame: {}",
            users[1]
        );
        assert!(
            users[2].contains(&format!(
                "{}\\n\\nthird-input",
                skill_block_json("SKILLTHREE")
            )),
            "{}",
            users[2]
        );
        assert!(!users[2].contains("SKILLONE"), "turn 3 frame: {}", users[2]);
    });
}

/// chela#536: within one turn the skill goes to a live subprocess once (on the turn's first
/// request), and again on the first frame after the subprocess was respawned mid-turn.
#[test]
fn agent_skill_is_sent_once_per_turn_and_again_after_a_respawn() {
    let (_lock, _token) = session_token();
    with_fake_claude_dir("skill-once", |dir| {
        let log = dir.join("frames.log");
        let fake = skill_fake_claude(dir, &log);
        let mut client = agent_client(&fake);
        let request = |text: &str, first_request: bool| ApiRequest {
            turn_skill: Some(chela_kernel::TurnSkill {
                text: "SKILLX".to_string(),
                first_request,
            }),
            messages: vec![ConversationMessage::user_text(text)],
            ..hello()
        };
        client.stream(request("m1", true)).expect("first request");
        client.stream(request("m2", false)).expect("re-prompt");
        client
            .stream(request("DIE-m3", false))
            .expect_err("the subprocess ends");
        client.stream(request("m4", false)).expect("after respawn");
        // A new turn with the same skill text starts with its own first request.
        client.stream(request("m5", true)).expect("next turn");

        let (users, spawns) = skill_log(&log);
        assert_eq!(users.len(), 5, "{users:?}");
        assert_eq!(spawns.matches("SPAWN ").count(), 2, "{spawns}");
        assert!(!spawns.contains("SKILL"), "spawn prompts: {spawns}");
        let carries = |frame: &String| frame.contains(&skill_block_json("SKILLX"));
        let got: Vec<bool> = users.iter().map(carries).collect();
        assert_eq!(got, [true, false, false, true, true], "{users:?}");
        // A request of the skill's own turn never carries the end notice.
        assert_eq!(notice_flags(&users), [false; 5], "{users:?}");
    });
}

/// chela#536: failure exits on the real client. A failed skill turn then a plain turn: the
/// respawn and its replayed frame hold no skill.
#[test]
fn agent_failed_skill_turn_leaves_no_skill_for_the_respawn() {
    let (_lock, _token) = session_token();
    with_fake_claude_dir("skill-failed", |dir| {
        let log = dir.join("frames.log");
        let fake = skill_fake_claude(dir, &log);
        let mut runtime = skill_runtime(&fake, 0);
        runtime
            .run_turn_with_skill("DIE-one", "SKILLONE")
            .expect_err("the subprocess ends without a reply");
        runtime
            .run_turn("two")
            .expect("plain turn after the failure");

        let (users, spawns) = skill_log(&log);
        assert_eq!(spawns.matches("SPAWN ").count(), 2, "{spawns}");
        assert!(!spawns.contains("SKILL"), "spawn prompts: {spawns}");
        assert_eq!(users.len(), 2, "{users:?}");
        assert!(
            users[0].contains(&skill_block_json("SKILLONE")),
            "{}",
            users[0]
        );
        assert!(!users[1].contains("SKILL"), "replayed frame: {}", users[1]);
        // The respawn has a fresh history: no skill was ever in it, so no end notice.
        assert!(!users[1].contains(SKILL_END_NOTICE), "{}", users[1]);
    });
}

/// chela#536: a skill turn that respawns mid-turn (failed attempt, retry). The frame to the
/// new subprocess reads replay block, scoped skill block, user input, in that order.
#[test]
fn agent_skill_turn_that_respawns_sends_replay_then_skill_then_input() {
    let (_lock, _token) = session_token();
    with_fake_claude_dir("skill-respawn", |dir| {
        let log = dir.join("frames.log");
        let fake = skill_fake_claude(dir, &log);
        let mut runtime = skill_runtime(&fake, 1);
        runtime.run_turn("one").expect("plain turn");
        runtime
            .run_turn_with_skill("DIE-two", "SKILLTWO")
            .expect("the retry after the respawn succeeds");

        let (users, spawns) = skill_log(&log);
        assert_eq!(spawns.matches("SPAWN ").count(), 2, "{spawns}");
        assert!(!spawns.contains("SKILL"), "spawn prompts: {spawns}");
        assert_eq!(users.len(), 3, "{users:?}");
        assert!(!users[0].contains("SKILL"), "{}", users[0]);
        // The attempt that died carried the skill (a live subprocess, first request).
        assert!(
            users[1].contains(&format!("{}\\n\\nDIE-two", skill_block_json("SKILLTWO"))),
            "{}",
            users[1]
        );
        // The retry's frame: replay first, then the scoped skill, then the input.
        let frame = &users[2];
        let replay_end = frame.find("</prior_conversation>").expect("replay block");
        let skill_at = frame.find(SKILL_SCOPE).expect("scope line");
        assert!(frame.contains("<prior_conversation>"), "{frame}");
        assert!(
            frame.contains(&format!(
                "</prior_conversation>\\n\\n{}\\n\\nDIE-two",
                skill_block_json("SKILLTWO")
            )),
            "{frame}"
        );
        assert!(replay_end < skill_at, "{frame}");
    });
}

/// chela#536: skill turn, plain turn, plain turn on one live subprocess. The first plain
/// frame carries the end notice (exact bytes, just before the user text); the next does not.
#[test]
fn agent_end_notice_rides_the_first_plain_frame_after_a_skill_turn_once() {
    let (_lock, _token) = session_token();
    with_fake_claude_dir("skill-notice", |dir| {
        let log = dir.join("frames.log");
        let fake = skill_fake_claude(dir, &log);
        let mut runtime = skill_runtime(&fake, 0);
        runtime
            .run_turn_with_skill("one", "SKILLONE")
            .expect("skill turn");
        runtime.run_turn("two").expect("plain turn");
        runtime.run_turn("three").expect("second plain turn");

        let (users, spawns) = skill_log(&log);
        assert_eq!(spawns.matches("SPAWN ").count(), 1, "one live subprocess");
        assert_eq!(notice_flags(&users), [false, true, false], "{users:?}");
        assert!(
            users[1].contains(&format!("{SKILL_END_NOTICE}\\n\\ntwo")),
            "{}",
            users[1]
        );
    });
}

/// chela#536: plain, skill, plain: no notice before any skill; a skill turn arms it; the
/// third frame carries it.
#[test]
fn agent_end_notice_is_armed_by_a_later_skill_turn() {
    let (_lock, _token) = session_token();
    with_fake_claude_dir("skill-notice-late", |dir| {
        let log = dir.join("frames.log");
        let fake = skill_fake_claude(dir, &log);
        let mut runtime = skill_runtime(&fake, 0);
        runtime.run_turn("one").expect("plain turn");
        runtime
            .run_turn_with_skill("two", "SKILLTWO")
            .expect("skill turn");
        runtime.run_turn("three").expect("plain turn after");

        let (users, _) = skill_log(&log);
        assert_eq!(notice_flags(&users), [false, false, true], "{users:?}");
    });
}

/// chela#536: skill turn, then a plain turn whose first (live) frame dies: the notice went to
/// that frame once, and neither the retry on the respawned subprocess nor the next turn
/// repeats it.
#[test]
fn agent_end_notice_is_not_repeated_on_the_retry_after_a_respawn() {
    let (_lock, _token) = session_token();
    with_fake_claude_dir("skill-notice-respawn", |dir| {
        let log = dir.join("frames.log");
        let fake = skill_fake_claude(dir, &log);
        let mut runtime = skill_runtime(&fake, 1);
        runtime
            .run_turn_with_skill("one", "SKILLONE")
            .expect("skill turn");
        runtime
            .run_turn("DIE-two")
            .expect("the retry after the respawn succeeds");
        runtime.run_turn("three").expect("plain turn");

        let (users, spawns) = skill_log(&log);
        assert_eq!(spawns.matches("SPAWN ").count(), 2, "{spawns}");
        assert_eq!(
            notice_flags(&users),
            [false, true, false, false],
            "{users:?}"
        );
    });
}

/// chela#536: skill, skill, plain: a second skill turn keeps the flag armed (its frame carries
/// the skill, never the notice); the plain turn after it carries the notice once.
#[test]
fn agent_end_notice_follows_back_to_back_skill_turns() {
    let (_lock, _token) = session_token();
    with_fake_claude_dir("skill-notice-twice", |dir| {
        let log = dir.join("frames.log");
        let fake = skill_fake_claude(dir, &log);
        let mut runtime = skill_runtime(&fake, 0);
        runtime
            .run_turn_with_skill("one", "SKILLONE")
            .expect("skill turn");
        runtime
            .run_turn_with_skill("two", "SKILLTWO")
            .expect("second skill turn");
        runtime.run_turn("three").expect("plain turn");

        let (users, _) = skill_log(&log);
        assert_eq!(notice_flags(&users), [false, false, true], "{users:?}");
    });
}

/// chela#536: a compaction summariser request on the live subprocess is not a turn frame: it
/// carries no notice and leaves the flag armed, so the next plain turn frame still gets it.
#[test]
fn agent_end_notice_survives_a_summariser_request() {
    let (_lock, _token) = session_token();
    with_fake_claude_dir("skill-notice-summary", |dir| {
        let log = dir.join("frames.log");
        let fake = skill_fake_claude(dir, &log);
        let mut client = agent_client(&fake);
        let request = |system: &[&str], skill: Option<&str>, text: &str| ApiRequest {
            system_prompt: system.iter().map(|s| s.to_string()).collect(),
            turn_skill: skill.map(|text| chela_kernel::TurnSkill {
                text: text.to_string(),
                first_request: true,
            }),
            messages: vec![ConversationMessage::user_text(text)],
            ..hello()
        };
        client
            .stream(request(&["base"], Some("SKILLX"), "m1"))
            .expect("skill turn");
        client
            .stream(request(
                &[chela_kernel::COMPACT_SUMMARY_SYSTEM],
                None,
                "summarise",
            ))
            .expect("summariser request");
        client
            .stream(request(&["base"], None, "m3"))
            .expect("plain turn");
        client
            .stream(request(&["base"], None, "m4"))
            .expect("second plain turn");

        let (users, _) = skill_log(&log);
        assert_eq!(
            notice_flags(&users),
            [false, false, true, false],
            "{users:?}"
        );
    });
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
