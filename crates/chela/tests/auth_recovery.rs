//! chela#627 (review of PR #639): the mid-run auth-failure contract, driven through the real
//! binary against a loopback Anthropic mock that answers HTTP 401.
//!
//! - `-p`: the same model is retried on the auth backoff schedule, then the run exits 3 with a
//!   `provider_auth` error event;
//! - `--interactive`: the session survives — a non-fatal `provider_auth` event, then
//!   `turn_end` and `task_end`, and the process keeps reading stdin. It exits 3 at EOF only
//!   because that auth failure was never resolved;
//! - a transient 401 that clears inside the backoff completes the turn normally.
//!
//! `CHELA_AUTH_BACKOFF_SECS=0,0,0` replaces the production 30/60/120 s waits so the whole
//! file runs in seconds. Every fixture lives under a fresh `std::env::temp_dir()` root.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const TEXT_SSE: &str = concat!(
    "event: message_start\n",
    r#"data: {"type":"message_start","message":{"id":"m1","type":"message","role":"assistant","content":[],"model":"mock","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":9,"output_tokens":1}}}"#,
    "\n\n",
    "event: content_block_start\n",
    r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
    "\n\n",
    "event: content_block_delta\n",
    r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"recovered"}}"#,
    "\n\n",
    "event: content_block_stop\n",
    r#"data: {"type":"content_block_stop","index":0}"#,
    "\n\n",
    "event: message_delta\n",
    r#"data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"input_tokens":9,"output_tokens":2}}"#,
    "\n\n",
    "event: message_stop\n",
    r#"data: {"type":"message_stop"}"#,
    "\n\n",
);

const UNAUTHORIZED: &str = r#"{"type":"error","error":{"type":"authentication_error","message":"mock: invalid x-api-key"}}"#;

/// Fresh sandbox under the OS temp dir: HOME, CHELA_HOME, TMPDIR and the cwd, all empty.
struct Sandbox(PathBuf);

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("chela-627-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["home", "chela-home", "tmp", "cwd"] {
            std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
        }
        Self(root)
    }

    /// Run chela with `args`, feeding `stdin`, against the mock at `base_url`.
    fn run(&self, base_url: &str, args: &[&str], stdin: &str) -> Output {
        self.run_with_backoff(base_url, args, stdin, "0,0,0")
    }

    fn run_with_backoff(
        &self,
        base_url: &str,
        args: &[&str],
        stdin: &str,
        backoff: &str,
    ) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(args)
            .current_dir(self.0.join("cwd"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.0.join("home"))
            .env("CHELA_HOME", self.0.join("chela-home"))
            .env("TMPDIR", self.0.join("tmp"))
            .env("CHELA_MODEL", "claude-opus-5")
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            .env("ANTHROPIC_BASE_URL", base_url)
            .env("OPENAI_API_KEY", "fixture-token")
            .env("OPENAI_BASE_URL", base_url)
            .env("CHELA_AUTH_BACKOFF_SECS", backoff)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn chela");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(stdin.as_bytes())
            .expect("write stdin");
        child.wait_with_output().expect("wait chela")
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Drain one HTTP request (headers + Content-Length body).
fn read_request(stream: &mut TcpStream) -> Option<Vec<u8>> {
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
    Some(buf.get(header_end..header_end + len)?.to_vec())
}

/// Loopback Anthropic mock: the first `fail_first` requests get HTTP 401, the rest a text
/// reply. Returns the base URL and the shared request counter.
fn mock_provider(fail_first: usize) -> (String, Arc<AtomicUsize>) {
    let (url, requests, _) = mock_provider_error(0, fail_first, "401 Unauthorized", UNAUTHORIZED);
    (url, requests)
}

fn mock_provider_error(
    seed_count: usize,
    fail_first: usize,
    status: &'static str,
    body: &'static str,
) -> (String, Arc<AtomicUsize>, std::sync::mpsc::Receiver<Vec<u8>>) {
    let (bodies, received) = std::sync::mpsc::channel();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let seen = Arc::clone(&seen);
            let bodies = bodies.clone();
            std::thread::spawn(move || {
                let Some(request) = read_request(&mut stream) else {
                    return;
                };
                let _ = bodies.send(request);
                let n = seen.fetch_add(1, Ordering::SeqCst);
                let _ = if n >= seed_count && n - seed_count < fail_first {
                    write!(
                        stream,
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    let reply = if n < seed_count {
                        TASK_GOAL_SSE
                    } else {
                        TEXT_SSE
                    };
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{reply}"
                    )
                };
            });
        }
    });
    (url, count, received)
}

/// NDJSON events from stdout, parsed; non-JSON lines are ignored.
fn events(out: &Output) -> Vec<serde_json::Value> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

fn of_type<'a>(events: &'a [serde_json::Value], kind: &str) -> Vec<&'a serde_json::Value> {
    events.iter().filter(|e| e["type"] == kind).collect()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn paid_budget_shadow_warns_and_reports_usage_without_read_side_effects() {
    let sandbox = Sandbox::new("paid-budget-shadow");
    let status = || sandbox.run("", &["usage", "budget"], "");
    let off = status();
    assert!(off.status.success());
    assert_eq!(
        String::from_utf8_lossy(&off.stdout).trim(),
        "paid budget: off (paid_budget_usd_per_period unset)"
    );
    let dir = sandbox.0.join("home/.chela");
    std::fs::create_dir_all(&dir).unwrap();
    let ledger = dir.join("budget.db");
    std::fs::write(dir.join("config.toml"), "[paid_budget]\npaid_budget_usd_per_period = 0.000001\npaid_budget_warn_percent = [50]\npaid_budget_mode = 'warn'\n").unwrap();
    let missing = status();
    assert!(missing.status.success());
    assert_eq!(
        String::from_utf8_lossy(&missing.stdout).trim(),
        "no paid budget ledger yet"
    );
    assert!(!ledger.exists());

    let (url, requests) = mock_provider(0);
    for threshold_count in [1, 0] {
        let out = sandbox.run(&url, &["-p", "hi", "--output-format", "stream-json"], "");
        assert!(out.status.success(), "{}", stderr(&out));
        let evs = events(&out);
        for (code, text, count) in [
            (
                "paid_budget_threshold",
                "paid budget 50% used",
                threshold_count,
            ),
            (
                "paid_budget_shadow",
                "paid budget would refuse this call",
                1,
            ),
        ] {
            assert_eq!(stderr(&out).matches(text).count(), count);
            assert_eq!(
                evs.iter()
                    .filter(|e| e["code"] == code && e["fatal"] == false)
                    .count(),
                count
            );
        }
        let shadow = evs
            .iter()
            .find(|e| e["code"] == "paid_budget_shadow")
            .unwrap();
        let message = shadow["message"].as_str().unwrap();
        for detail in [
            "shadow mode: $",
            "of $0.000001",
            "period ",
            "call estimate $",
        ] {
            assert!(message.contains(detail), "{message}");
        }
    }
    assert_eq!(requests.load(Ordering::SeqCst), 2);
    let snapshot = status();
    assert!(snapshot.status.success());
    let view = String::from_utf8_lossy(&snapshot.stdout);
    assert!(view.contains("cap: $0.000001\n"), "{view}");
    assert!(view.contains("remaining: $0.000000\n"), "{view}");
    assert!(view.contains("warnings_emitted: [50]"), "{view}");
    std::fs::write(&ledger, "private fixture contents").unwrap();
    let corrupt = status();
    assert_eq!(corrupt.status.code(), Some(1));
    assert!(stderr(&corrupt).contains(&ledger.display().to_string()));
    assert!(stderr(&corrupt).contains("ledger corrupt (NotADatabase)"));
    assert!(!stderr(&corrupt).contains("private fixture contents"));
}

#[test]
fn paid_budget_loaded_at_cli_startup_guards_paid_and_gateway_bearer_requests() {
    // Every row points at a mock (non-default) base URL, so a bearer token is paid
    // too (#1265 item 8, option B), including an OAuth-shaped one. The unmetered
    // OAuth-on-default-endpoint case is covered by the provider classification tests.
    for (model, credential, token, corrupt, code) in [
        (
            "claude-opus-5",
            "ANTHROPIC_API_KEY",
            "fixture-token",
            false,
            "paid_budget_exhausted",
        ),
        (
            "gpt-5.5",
            "OPENAI_API_KEY",
            "fixture-token",
            false,
            "paid_budget_exhausted",
        ),
        (
            "claude-opus-5",
            "ANTHROPIC_API_KEY",
            "fixture-token",
            true,
            "paid_budget_unavailable",
        ),
        (
            "claude-opus-5",
            "ANTHROPIC_AUTH_TOKEN",
            "fixture-token",
            false,
            "paid_budget_exhausted",
        ),
        (
            "claude-opus-5",
            "ANTHROPIC_AUTH_TOKEN",
            "sk-ant-oat01-fixture",
            false,
            "paid_budget_exhausted",
        ),
    ] {
        let sandbox = Sandbox::new("paid-budget-wiring");
        let dir = sandbox.0.join("home/.chela");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(
            dir.join("config.toml"),
            "[paid_budget]\npaid_budget_usd_per_period = 0.000001\n",
        )
        .unwrap();
        if corrupt {
            std::fs::write(dir.join("budget.db"), "not a database").unwrap();
        }
        let (url, requests) = mock_provider(0);
        let out = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args([
                "-p",
                "hi",
                "--output-format",
                "stream-json",
                "--model",
                model,
            ])
            .current_dir(sandbox.0.join("cwd"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", sandbox.0.join("home"))
            .env("CHELA_HOME", sandbox.0.join("chela-home"))
            .env("TMPDIR", sandbox.0.join("tmp"))
            .env(credential, token)
            .env("ANTHROPIC_BASE_URL", &url)
            .env("OPENAI_BASE_URL", &url)
            .output()
            .unwrap();
        let evs = events(&out);
        assert!(!out.status.success(), "{model}/{credential}: {evs:?}");
        assert!(
            of_type(&evs, "error").iter().any(|e| e["code"] == code),
            "{model}/{credential}: {evs:?}; {}",
            stderr(&out)
        );
        if corrupt {
            assert!(
                String::from_utf8_lossy(&out.stdout).contains("ledger corrupt"),
                "{evs:?}"
            );
        }
        assert_eq!(requests.load(Ordering::SeqCst), 0, "{model}/{credential}");
    }
}

const CREDITS_EXHAUSTED: &str = r#"{"type":"error","error":{"type":"invalid_request_error","message":"Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits."}}"#;

fn assert_one_shot_credits_exhausted(model: &str, provider: &str) {
    let sandbox = Sandbox::new(model);
    // --result refuses a parent others can write to; a umask may leave the sandbox group-writable.
    let result_dir = sandbox.0.join("result");
    std::fs::create_dir_all(&result_dir).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(
        &result_dir,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let result_path = result_dir.join("result.json");
    let (url, requests, _) =
        mock_provider_error(0, usize::MAX, "400 Bad Request", CREDITS_EXHAUSTED);
    let out = sandbox.run(
        &url,
        &[
            "-p",
            "hi",
            "--output-format",
            "stream-json",
            "--model",
            model,
            "--result",
            result_path.to_str().unwrap(),
        ],
        "",
    );
    let result: serde_json::Value =
        serde_json::from_slice(&std::fs::read(result_path).unwrap()).unwrap();
    assert_eq!(result["exit_reason"], "credits_exhausted");
    let evs = events(&out);
    assert_eq!(requests.load(Ordering::SeqCst), 1, "{evs:?}");
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let fatal: Vec<_> = of_type(&evs, "error")
        .into_iter()
        .filter(|e| e["fatal"] == true)
        .collect();
    assert_eq!(fatal.len(), 1, "{evs:?}");
    assert_eq!(fatal[0]["code"], "credits_exhausted");
    // chela#1299: the one-shot turn failure names its kind.
    assert_eq!(
        (fatal[0]["kind"].clone(), fatal[0]["retryable"].clone()),
        (
            serde_json::json!("credits_exhausted"),
            serde_json::json!(false)
        )
    );
    assert_eq!(
        of_type(&evs, "error")
            .iter()
            .filter(|e| e["code"] == "credits_exhausted")
            .count(),
        1
    );
    let message = fatal[0]["message"].as_str().unwrap();
    for part in [
        &format!("{provider}/{model}"),
        "Nothing was retried.",
        "Top up or re-enable billing",
        "/retry",
    ] {
        assert!(message.contains(part), "{message}");
    }
    assert!(of_type(&evs, "turn_retry").is_empty());
}

#[test]
fn anthropic_credits_exhausted_stops_with_one_fatal_error() {
    assert_one_shot_credits_exhausted("claude-opus-5", "anthropic");
}

#[test]
fn openai_credits_exhausted_stops_with_one_fatal_error() {
    assert_one_shot_credits_exhausted("gpt-5.5", "openai");
}

#[test]
fn interactive_credits_exhausted_returns_to_prompt_and_allows_manual_retry() {
    let sandbox = Sandbox::new("credits-repl");
    let (url, requests, bodies) = mock_provider_error(0, 1, "400 Bad Request", CREDITS_EXHAUSTED);
    let out = sandbox.run(
        &url,
        &["--interactive", "--output-format", "stream-json"],
        "hi\n/retry\n",
    );
    let evs = events(&out);
    assert!(out.status.success(), "{evs:?}; {}", stderr(&out));
    let errors: Vec<_> = of_type(&evs, "error")
        .into_iter()
        .filter(|e| e["code"] == "credits_exhausted")
        .collect();
    assert_eq!(errors.len(), 1, "{evs:?}");
    assert_eq!(errors[0]["fatal"], false);
    // chela#1299: the REPL billing refusal carries its class.
    assert_eq!(
        (errors[0]["kind"].clone(), errors[0]["retryable"].clone()),
        (
            serde_json::json!("credits_exhausted"),
            serde_json::json!(false)
        )
    );
    assert!(errors[0]["message"].as_str().unwrap().contains("/retry"));
    let _ = bodies.try_recv().expect("first request body");
    let second: serde_json::Value =
        serde_json::from_slice(&bodies.try_recv().expect("retry request body")).unwrap();
    assert!(
        second["messages"].to_string().contains("\"hi\""),
        "{second}"
    );
    assert!(of_type(&evs, "turn_retry").is_empty(), "{evs:?}");
    assert_eq!(of_type(&evs, "turn_end").len(), 2, "{evs:?}");
    assert_eq!(requests.load(Ordering::SeqCst), 2);
}

const TASK_GOAL_SSE: &str = concat!(
    "event: message_start\n",
    r#"data: {"type":"message_start","message":{"id":"m1","type":"message","role":"assistant","content":[],"model":"mock","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":9,"output_tokens":1}}}"#,
    "\n\nevent: content_block_start\n",
    r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_goal","name":"set_task_goal","input":{}}}"#,
    "\n\nevent: content_block_delta\n",
    r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"goal\":\"hi\",\"acceptance_criteria\":[{\"id\":\"ac1\",\"description\":\"original pending criterion\"}]}"}}"#,
    "\n\nevent: content_block_stop\n",
    r#"data: {"type":"content_block_stop","index":0}"#,
    "\n\nevent: message_delta\n",
    r#"data: {"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"input_tokens":9,"output_tokens":1}}"#,
    "\n\nevent: message_stop\n",
    r#"data: {"type":"message_stop"}"#,
    "\n\n",
);

#[test]
fn interactive_credit_retry_restores_saved_goal_and_pending_criteria() {
    let sandbox = Sandbox::new("credits-saved-repl");
    let (url, requests, bodies) = mock_provider_error(1, 1, "400 Bad Request", CREDITS_EXHAUSTED);
    let out = sandbox.run(
        &url,
        &["--interactive", "--output-format", "stream-json"],
        "hi\n/retry\n",
    );
    let evs = events(&out);
    assert!(out.status.success(), "{evs:?}; {}", stderr(&out));
    assert_eq!(requests.load(Ordering::SeqCst), 3, "{evs:?}");
    assert_eq!(
        of_type(&evs, "error")
            .iter()
            .filter(|event| event["code"] == "credits_exhausted")
            .count(),
        1
    );
    let body = bodies.try_iter().nth(2).expect("explicit retry body");
    let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let messages = request["messages"].to_string();
    assert!(messages.contains("Goal: hi"), "{messages}");
    assert!(
        messages.contains("original pending criterion"),
        "{messages}"
    );
}

#[test]
fn interactive_credit_retry_prefers_first_turn_prompt_over_older_failed_task() {
    let sandbox = Sandbox::new("credits-retry-priority");
    let (url, requests, bodies) = mock_provider_error(1, 2, "400 Bad Request", CREDITS_EXHAUSTED);
    let out = sandbox.run(
        &url,
        &["--interactive", "--output-format", "stream-json"],
        "older task\nnew blocked prompt\n/retry\n",
    );
    let evs = events(&out);
    assert!(out.status.success(), "{evs:?}; {}", stderr(&out));
    assert_eq!(requests.load(Ordering::SeqCst), 4, "{evs:?}");
    let body = bodies.try_iter().nth(3).expect("explicit retry body");
    let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let messages = request["messages"].to_string();
    assert!(messages.contains("new blocked prompt"), "{messages}");
    assert!(
        !messages.contains("[RETRY] Resume previous task"),
        "{messages}"
    );
}

#[test]
fn one_shot_retries_the_same_model_then_exits_3() {
    let sandbox = Sandbox::new("oneshot");
    let (url, requests) = mock_provider(usize::MAX);
    let out = sandbox.run(&url, &["-p", "hi", "--output-format", "stream-json"], "");
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(3), "stderr:\n{err}");
    assert_eq!(
        requests.load(Ordering::SeqCst),
        4,
        "1 attempt + 3 auth retries"
    );
    assert_eq!(
        err.matches("retrying same model in 0s").count(),
        3,
        "stderr:\n{err}"
    );
    let evs = events(&out);
    let errors = of_type(&evs, "error");
    assert!(
        errors.iter().any(|e| e["code"] == "provider_auth"),
        "no provider_auth error event: {evs:?}"
    );
    // chela#1299: the one-shot turn failure names its kind.
    let classes: Vec<_> = errors
        .iter()
        .filter(|e| e["code"] == "provider_auth")
        .map(|e| (e["kind"].clone(), e["retryable"].clone()))
        .collect();
    assert_eq!(
        classes,
        [(serde_json::json!("provider_auth"), serde_json::json!(false))]
    );
}

#[test]
fn interactive_keeps_the_session_after_auth_failure() {
    let sandbox = Sandbox::new("repl");
    let (url, requests) = mock_provider(usize::MAX);
    let out = sandbox.run(
        &url,
        &["--interactive", "--output-format", "stream-json"],
        "hi\n",
    );
    let err = stderr(&out);
    let evs = events(&out);
    // The failure is reported, but NOT as fatal: the session went back to reading stdin.
    let auth: Vec<_> = of_type(&evs, "error")
        .into_iter()
        .filter(|e| e["code"] == "provider_auth")
        .collect();
    assert_eq!(auth.len(), 1, "events: {evs:?}");
    assert_eq!(
        auth[0]["fatal"], false,
        "auth failure must be non-fatal: {evs:?}"
    );
    // chela#1299: the REPL auth failure carries its class.
    assert_eq!(
        (auth[0]["kind"].clone(), auth[0]["retryable"].clone()),
        (serde_json::json!("provider_auth"), serde_json::json!(false))
    );
    let hint = auth[0]["message"].as_str().unwrap_or_default();
    assert!(
        hint.contains("/model <name>") && hint.contains("/retry"),
        "{hint}"
    );
    // Lifecycle: error → turn_end → task_end(provider_auth), then the process ends only on EOF.
    let pos = |pred: &dyn Fn(&serde_json::Value) -> bool| evs.iter().position(pred);
    let error_at = pos(&|e| e["type"] == "error" && e["code"] == "provider_auth").unwrap();
    let turn_end_at = pos(&|e| e["type"] == "turn_end").expect("turn_end");
    let task_end_at = pos(&|e| e["type"] == "task_end").expect("task_end");
    assert!(
        error_at < turn_end_at && turn_end_at < task_end_at,
        "{evs:?}"
    );
    assert_eq!(evs[task_end_at]["exit_reason"], "provider_auth");
    let process_end = of_type(&evs, "process_end");
    assert_eq!(process_end.len(), 1, "{evs:?}");
    // Unresolved auth failure is still visible to drivers as exit 3.
    assert_eq!(process_end[0]["exit_code"], 3, "{evs:?}");
    assert_eq!(out.status.code(), Some(3), "stderr:\n{err}");
    assert_eq!(requests.load(Ordering::SeqCst), 4);
}

#[test]
fn interactive_later_success_clears_the_unresolved_auth_exit() {
    // Turn 1 fails auth on every attempt (1 + 3 retries = 4 requests); the re-sent
    // message succeeds, so the session must end with exit 0, not 3.
    let sandbox = Sandbox::new("later");
    let (url, requests) = mock_provider(4);
    let out = sandbox.run(
        &url,
        &["--interactive", "--output-format", "stream-json"],
        "hi\nhi again\n",
    );
    let err = stderr(&out);
    let evs = events(&out);
    let auth: Vec<_> = of_type(&evs, "error")
        .into_iter()
        .filter(|e| e["code"] == "provider_auth")
        .collect();
    assert_eq!(auth.len(), 1, "turn 1 fails auth once: {evs:?}");
    assert!(
        of_type(&evs, "message")
            .iter()
            .any(|e| e["text"] == "recovered"),
        "turn 2 must complete: {evs:?}"
    );
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
    assert_eq!(requests.load(Ordering::SeqCst), 5);
}

#[test]
fn one_shot_recovers_inside_the_backoff() {
    let sandbox = Sandbox::new("oneshot-recover");
    let (url, requests) = mock_provider(1);
    let out = sandbox.run(&url, &["-p", "hi", "--output-format", "stream-json"], "");
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
    assert_eq!(requests.load(Ordering::SeqCst), 2);
    assert!(
        of_type(&events(&out), "message")
            .iter()
            .any(|e| e["text"] == "recovered"),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn interactive_recovers_when_the_auth_failure_clears() {
    let sandbox = Sandbox::new("recover");
    let (url, requests) = mock_provider(2);
    let out = sandbox.run(
        &url,
        &["--interactive", "--output-format", "stream-json"],
        "hi\n",
    );
    let err = stderr(&out);
    let evs = events(&out);
    assert!(
        !of_type(&evs, "error")
            .iter()
            .any(|e| e["code"] == "provider_auth"),
        "no auth error once it clears: {evs:?}"
    );
    assert!(
        of_type(&evs, "message")
            .iter()
            .any(|e| e["text"] == "recovered"),
        "the turn must complete: {evs:?}"
    );
    assert_eq!(
        err.matches("retrying same model in 0s").count(),
        2,
        "stderr:\n{err}"
    );
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
    assert_eq!(requests.load(Ordering::SeqCst), 3);
}

/// agent-devops#1476 T9b (Invariant: an auth failure keeps its error class), through the real
/// binary: the first auth wait (2 s) does not fit the 1 s wait budget, so the run ends at once
/// with the ORIGINAL auth error: exit 3 and a `provider_auth` event, one request, no retry.
#[test]
fn auth_wait_over_the_budget_still_exits_3() {
    let sandbox = Sandbox::new("budget");
    std::fs::write(
        sandbox.0.join("chela-home").join("config.json"),
        r#"{"provider_call_budget_secs":1}"#,
    )
    .expect("write config");
    let (url, requests) = mock_provider(usize::MAX);
    let out = sandbox.run_with_backoff(
        &url,
        &["-p", "hi", "--output-format", "stream-json"],
        "",
        "2,2,2",
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(3), "stderr:\n{err}");
    assert_eq!(requests.load(Ordering::SeqCst), 1, "stderr:\n{err}");
    let evs = events(&out);
    assert!(
        of_type(&evs, "error")
            .iter()
            .any(|e| e["code"] == "provider_auth"),
        "no provider_auth error event: {evs:?}"
    );
}
