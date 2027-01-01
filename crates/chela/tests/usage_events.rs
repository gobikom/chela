//! chela#758: per-call token usage in the events log, driven through the real binary against
//! a loopback Anthropic mock. The invariant: every cost in the log is recomputable from token
//! counts in the same log, and a missing count is marked missing, never a synthesized 0.
//! `check_log` asserts, for every turn/task/process close, that its `usage` is the sum of the
//! `provider_usage` lines inside it and that its cost is the pricing function applied to those
//! sums (turns) or the sum of its turns' costs (tasks, process). chela#869: a close whose calls
//! could none of them be priced logs no cost at all — unknown, never $0.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};

use serde_json::Value;

const MODEL: &str = "claude-opus-5";

/// One Anthropic stream; `usage` empty = no message_start/message_delta (both require usage).
fn sse(block: &str, delta: &str, stop: &str, usage: &str) -> String {
    let (start, end) = if usage.is_empty() {
        (String::new(), String::new())
    } else {
        (
            format!("event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"id\":\"m\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"mock\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{usage}}}}}\n\n"),
            format!("event: message_delta\ndata: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"{stop}\",\"stop_sequence\":null}},\"usage\":{usage}}}\n\n"),
        )
    };
    format!(
        "{start}event: content_block_start\ndata: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{block}}}\n\n\
         event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{delta}}}\n\n\
         event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n\
         {end}event: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
    )
}

fn tool_call() -> String {
    bash_call("echo usage")
}

fn bash_call(command: &str) -> String {
    let delta = serde_json::json!({
        "type": "input_json_delta",
        "partial_json": serde_json::json!({"command": command}).to_string(),
    });
    sse(
        r#"{"type":"tool_use","id":"toolu_1","name":"bash","input":{}}"#,
        &delta.to_string(),
        "tool_use",
        r#"{"input_tokens":1200,"output_tokens":40,"cache_creation_input_tokens":800,"cache_read_input_tokens":0}"#,
    )
}

fn text(usage: &str) -> String {
    let block = r#"{"type":"text","text":""}"#;
    sse(
        block,
        r#"{"type":"text_delta","text":"done"}"#,
        "end_turn",
        usage,
    )
}

const CACHED: &str = r#"{"input_tokens":30,"output_tokens":12,"cache_creation_input_tokens":0,"cache_read_input_tokens":2000}"#;

#[test]
fn proactive_rejects_each_unenforced_control_before_prompt_acquisition() {
    for (flag, value) in [
        ("--proactive-max-spawns", Some("0")),
        ("--proactive-max-wakes", Some("0")),
        ("--proactive-max-forks", Some("0")),
        ("--proactive-max-usd", Some("1")),
        ("--proactive-max-tokens", Some("1")),
        ("--proactive-raise-limits", None),
        ("--run-budget", Some("1")),
        ("--unattended", None),
        ("--idle-min", Some("5")),
    ] {
        let home = tempfile::tempdir().unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(["--proactive", "--proactive-max-wall", "1s", "--prompt-file"])
            .arg(home.path().join("nonexistent"))
            .arg(flag)
            .args(value)
            .env("CHELA_HOME", home.path())
            .env("CHELA_EVENT_LOG", "0")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{flag}: {stderr}");
        assert!(
            stderr.contains(&format!(
                "{flag} not supported for one-shot until PR-6b (chela#999)"
            )),
            "{stderr}"
        );
        assert!(!home.path().join("sessions.db").exists());
    }
}

#[test]
fn proactive_missing_prompt_publishes_usage_without_a_session() {
    let root = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args([
            "--proactive",
            "--proactive-max-wall",
            "1s",
            "--output-format",
            "stream-json",
            "--prompt-file",
        ])
        .arg(root.path().join("missing"))
        .env("CHELA_HOME", root.path())
        .env("CHELA_EVENT_LOG", "0")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let wire: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(wire["type"], "process_end");
    assert_eq!(wire["reason"], "usage");
    assert_eq!(wire["exit_code"], 2);
    assert!(!root.path().join("sessions.db").exists());
}

#[test]
fn proactive_terminal_and_targeted_stop() {
    for (tag, code, reason) in [
        ("proactive-terminal", 0, "task_finished"),
        ("proactive-preset-stop", 8, "stopped"),
    ] {
        let (events, stderr, status) = run(
            tag,
            vec![text(CACHED)],
            &["-p", "-", "--proactive", "--proactive-max-wall", "5s"],
            "test prompt",
        );
        let seen = format!("{tag}: status {status:?}\nstderr: {stderr}\nevents: {events:?}");
        assert_eq!(status, Some(code), "{seen}");
        assert_eq!(
            events.iter().filter(|e| e["type"] == "process_end").count(),
            1,
            "{seen}"
        );
        let end = events.last().unwrap();
        assert_eq!(end["type"], "process_end", "{seen}");
        assert_eq!(end["exit_code"], code, "{seen}");
        assert_eq!(end["reason"], reason, "{seen}");
        assert_eq!(
            events.iter().any(|e| e["type"] == "task_start"),
            code == 0,
            "{seen}"
        );
    }
}

#[test]
fn proactive_closed_stdout_is_not_clean() {
    for format in ["stream-json", "text"] {
        let (_, stderr, code) = run(
            "proactive-closed-output",
            vec![text(CACHED)],
            &[
                "-p",
                "test",
                "--proactive",
                "--proactive-max-wall",
                "5s",
                "--output-format",
                format,
            ],
            "",
        );
        assert_eq!(code, Some(10), "{format}: {stderr}");
    }
}

/// A6.32 boundary 1 (P-FINALIZE-NO-PANIC): in text mode the terminal line goes to stderr.
/// With stderr closed that write fails, the outcome resolves terminal_write_failed, and
/// its diagnostic must not panic: exit 10, never 101.
#[test]
fn proactive_closed_stderr_publishes_write_failed_not_a_panic() {
    let args = ["-p", "test", "--proactive", "--proactive-max-wall", "5s"];
    let text_mode = [&args[..], &["--output-format", "text"]].concat();
    let (_, _, code) = run(
        "proactive-closed-stderr",
        vec![text(CACHED)],
        &text_mode,
        "",
    );
    assert_eq!(code, Some(10));
}

/// The model never answers the delegation ping, so its callback is still pending after the
/// turn. With stderr closed the callback's diagnostic line is lost, but the callback runs
/// and the finished task keeps its result: exit 0, never 101 (chela#705). The panic
/// boundary itself (A6.33) is tested in `lifetime/tests.rs`.
#[test]
fn proactive_pending_callback_with_closed_stderr_publishes_process_end() {
    let root = tempfile::tempdir().unwrap();
    // chela#667: the mailbox is off when HOME is not its own real path, and macOS's temp
    // dir is behind a symlink, so the sandbox is named by its real path.
    let real = root.path().canonicalize().unwrap();
    // chela#131: the reply dir sits in the sandbox HOME's ping-reply mailbox (the callback
    // creates the missing `<caller>/<uuid>` levels under the root chela made at startup).
    let reply = real.join("home/.task-state/ping-reply/psak/00000000-0000-4000-8000-000000001182");
    let prompt = format!(
        "[Ping from psak | tmux:chela-1182-no-such-session | reply:{}] check the build",
        reply.display()
    );
    let (events, stderr, code) = run_in(
        &real,
        MODEL,
        "proactive-closed-stderr-callback",
        vec![text(CACHED)],
        &["-p", &prompt, "--proactive", "--proactive-max-wall", "5s"],
        "",
    );
    let seen = format!("code {code:?}\nstderr: {stderr}\nevents: {events:?}");
    assert_eq!(code, Some(0), "{seen}");
    let mailbox = std::fs::read_dir(&reply).map(|d| d.flatten().map(|e| e.file_name()).collect());
    let mailbox: Result<Vec<_>, _> = mailbox;
    assert!(
        reply.join("reply.md").exists(),
        "the pending callback ran; reply dir {mailbox:?}\n{seen}"
    );
    let end = events.last().unwrap();
    assert_eq!(end["type"], "process_end", "{seen}");
    assert_eq!(end["exit_code"], 0, "{seen}");
    assert_eq!(end["reason"], "task_finished", "{seen}");
}

/// A6.34 boundary 1 (P-ONE-SHOT-PANIC-BOUNDARY in `main`): the lifetime arms, then the
/// stdin read fails (invalid UTF-8) and parse returns Err. Event-log setup fails (`logs`
/// is a file), and its stderr warning is lost on a pipe with no reader. chela still
/// publishes process_end with the resolved USAGE: exit 2, never 101.
#[test]
fn proactive_stdin_read_error_with_broken_stderr_publishes_process_end() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("logs"), "not a directory\n").unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(["-p", "-", "--proactive", "--proactive-max-wall", "5s"])
        .args(["--output-format", "stream-json"])
        .env_clear()
        .env("HOME", root.path())
        .env("CHELA_HOME", root.path())
        .env("CHELA_EVENT_LOG", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(writer)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"\xff\xfe not utf-8").unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(2), "{stdout}");
    let end: Value = serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
    assert_eq!(end["type"], "process_end");
    assert_eq!(end["exit_code"], 2);
    assert_eq!(end["reason"], "usage");
}

#[test]
fn proactive_first_turn_completes_the_stored_goal() {
    fn goal_call(name: &str, input: &str) -> String {
        let block = serde_json::json!({"type":"tool_use","id":name,"name":name,"input":{}});
        let delta = serde_json::json!({"type":"input_json_delta","partial_json":input});
        sse(&block.to_string(), &delta.to_string(), "tool_use", CACHED)
    }
    let root = tempfile::tempdir().unwrap();
    let (events, stderr, code) = run_in(
        root.path(),
        MODEL,
        "proactive-goal",
        vec![
            goal_call("set_goal", r#"{"goal":"test"}"#),
            goal_call("goal_status", r#"{"status":"done"}"#),
            text(CACHED),
        ],
        &["-p", "test", "--proactive", "--proactive-max-wall", "5s"],
        "",
    );
    assert_eq!(code, Some(0), "{stderr}\n{events:?}");
    assert_eq!(
        events.iter().filter(|e| e["type"] == "goal_done").count(),
        1
    );
    assert_eq!(events.last().unwrap()["type"], "process_end");
    let db = rusqlite::Connection::open(root.path().join("chela-home/sessions.db")).unwrap();
    let status: String = db
        .query_row("SELECT status FROM goals", [], |row| row.get(0))
        .unwrap();
    assert_eq!(status, "done");
}

/// Runs chela against a loopback mock answering the i-th request with `script[i]` (the last
/// repeats), in a fresh sandbox under the OS temp dir; returns the events, stderr and exit code.
fn run(
    tag: &str,
    script: Vec<String>,
    args: &[&str],
    stdin: &str,
) -> (Vec<Value>, String, Option<i32>) {
    run_as(MODEL, tag, script, args, stdin)
}

/// [`run`] with `model` as `CHELA_MODEL`.
fn run_as(
    model: &str,
    tag: &str,
    script: Vec<String>,
    args: &[&str],
    stdin: &str,
) -> (Vec<Value>, String, Option<i32>) {
    let root = std::env::temp_dir().join(format!("chela-758-{tag}-{}", std::process::id()));
    let out = run_in(&root, model, tag, script, args, stdin);
    let _ = std::fs::remove_dir_all(&root);
    out
}

/// `run_as` in a sandbox `root` the caller owns (and removes), so its session store survives.
fn run_in(
    root: &std::path::Path,
    model: &str,
    tag: &str,
    script: Vec<String>,
    args: &[&str],
    stdin: &str,
) -> (Vec<Value>, String, Option<i32>) {
    let (stdout, err, code) = run_raw(root, None, model, tag, script, args, stdin);
    let evs = stdout
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    (evs, err, code)
}

/// `run_in` with the raw stdout (a text-mode run has no events to parse).
fn run_raw(
    root: &std::path::Path,
    config: Option<&str>,
    model: &str,
    tag: &str,
    script: Vec<String>,
    args: &[&str],
    stdin: &str,
) -> (String, String, Option<i32>) {
    if !args.contains(&"--resume") {
        let _ = std::fs::remove_dir_all(root);
    }
    for sub in ["home", "chela-home", "tmp", "cwd"] {
        std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
    }
    if let Some(config) = config {
        std::fs::write(root.join("chela-home/config.json"), config).expect("write config");
    }
    run_prepared(root, model, tag, script, args, stdin)
}

/// Like `run_raw`, but leaves the caller's sandbox fixtures intact.
fn run_prepared(
    root: &std::path::Path,
    model: &str,
    tag: &str,
    script: Vec<String>,
    args: &[&str],
    stdin: &str,
) -> (String, String, Option<i32>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    // A6.32: startup always writes stderr, so the closed-stderr run closes it only once the
    // first request has arrived, and the mock answers only after that.
    let (arrived, request_seen) = std::sync::mpsc::channel();
    let (closed, stderr_closed) = std::sync::mpsc::channel::<()>();
    let closes_stderr = tag.starts_with("proactive-closed-stderr");
    let mock_gate = closes_stderr.then_some((arrived, stderr_closed));
    let served_model = model.to_string();
    std::thread::spawn(move || {
        for (i, stream) in listener.incoming().enumerate() {
            let Ok(mut stream) = stream else { break };
            // Read the headers, then the Content-Length body, before answering.
            let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
            let header_end = loop {
                match stream.read(&mut chunk) {
                    Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                    _ => break None,
                }
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos + 4);
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };
            let head = String::from_utf8_lossy(&buf[..header_end]).to_lowercase();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            while buf.len() < header_end + len {
                match stream.read(&mut chunk) {
                    Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            if let Some((arrived, stderr_closed)) = mock_gate.as_ref().filter(|_| i == 0) {
                let _ = arrived.send(());
                let _ = stderr_closed.recv();
            }
            // chela#1003: the fixtures' `message_start` names `mock`; a real response names
            // the model that served it, which here is the requested one. A script that names
            // another model keeps it.
            let body = &script[i.min(script.len() - 1)].replace(
                "\"model\":\"mock\"",
                &format!("\"model\":\"{served_model}\""),
            );
            // A body that is already a full response (an error status) goes out as is.
            let _ = if body.starts_with("HTTP/") {
                write!(stream, "{body}")
            } else {
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{body}"
                )
            };
        }
    });
    if tag == "proactive-preset-stop" {
        std::fs::create_dir(root.join("chela-home/proactive")).unwrap();
        std::fs::write(root.join("chela-home/proactive/STOP-chela"), "hard\n").unwrap();
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
    let log_canary = tag == "gh-canary";
    cmd.env_clear();
    if log_canary {
        cmd.env("CHELA_EVENT_LOG", "1");
    }
    if let Some(bin) = CLAUDE_BIN.with(|b| b.borrow().clone()) {
        cmd.env("CLAUDE_BIN", bin);
    }
    let mut child = cmd
        .args(["--output-format", "stream-json", "--policy", "allow-all"])
        .args(args)
        .current_dir(root.join("cwd"))
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("chela-home"))
        .env("TMPDIR", root.join("tmp"))
        .env("CHELA_MODEL", model)
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .env("ANTHROPIC_BASE_URL", url)
        .env("CHELA_AUTH_BACKOFF_SECS", "0,0,0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn chela");
    if tag == "proactive-closed-output" {
        drop(child.stdout.take());
    }
    if closes_stderr {
        let seen = request_seen.recv_timeout(std::time::Duration::from_secs(60));
        drop(child.stderr.take());
        drop(closed);
        seen.expect("chela reached the provider request");
    }
    let mut pipe = child.stdin.take().expect("stdin");
    pipe.write_all(stdin.as_bytes()).expect("write stdin");
    drop(pipe);
    let out = child.wait_with_output().expect("wait chela");
    if log_canary {
        let logs = std::fs::read_dir(root.join("chela-home/logs")).expect("event logs");
        let files: Vec<_> = logs.map(|entry| entry.unwrap().path()).collect();
        assert_eq!(files.len(), 1);
        let log = std::fs::read_to_string(&files[0]).unwrap();
        assert!(log.contains("tool_result"));
        for text in [
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
            log.into(),
        ] {
            assert!(
                !text.contains(GH_CANARY),
                "token in Chela output or event log"
            );
        }
    }
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code(),
    )
}

thread_local! {
    /// R7: the fake `claude` an `agent/` run on this test thread spawns.
    static CLAUDE_BIN: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

const GH_CANARY: &str = "ghp_chela899_canary_not_a_credential";

#[cfg(target_os = "linux")]
#[test]
fn gh_grant_does_not_log_the_token() {
    use chela_kernel::config::SandboxPreset;
    use std::os::unix::fs::PermissionsExt;

    let sample = tempfile::tempdir().unwrap();
    let path = sample.path().canonicalize().unwrap().join("token");
    if !chela_tools::bash::preset_sandbox_status(sample.path(), Some(SandboxPreset::WorkspaceWrite))
        .filesystem_active
    {
        assert!(
            std::env::var_os("CHELA_REQUIRE_CONFINEMENT").is_none(),
            "CI requires confinement"
        );
        return;
    }
    std::fs::write(&path, format!(" {GH_CANARY}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let script = vec![
        bash_call("test -n \"$GH_TOKEN\" && echo grant-present"),
        text(CACHED),
    ];
    let (events, err, code) = run(
        "gh-canary",
        script,
        &[
            "-p",
            "check grant",
            "--sandbox",
            "workspace-write",
            "--gh-token-file",
            path.to_str().unwrap(),
        ],
        "",
    );
    let result = events
        .iter()
        .find(|event| event["type"] == "tool_result")
        .unwrap();
    assert_eq!(code, Some(0), "{err}");
    let output: Value = serde_json::from_str(result["output"].as_str().unwrap()).unwrap();
    assert_eq!(output["stdout"], "grant-present\n");
    assert_eq!(output["sandboxStatus"]["filesystem_active"], true);
}

/// The four counts, then `calls` and `usage_missing_calls`: the shape of a logged `usage` object.
const KEYS: [&str; 6] = [
    "input_tokens",
    "output_tokens",
    "cache_creation_input_tokens",
    "cache_read_input_tokens",
    "calls",
    "usage_missing_calls",
];

type Sums = [u64; 6];

fn add(into: &mut Sums, other: Sums) {
    for (a, b) in into.iter_mut().zip(other) {
        *a += b;
    }
}

fn assert_logged(usage: &Value, sums: Sums, what: &str) {
    if sums[4] == 0 {
        assert!(
            usage.is_null(),
            "{what}: no call → no usage object: {usage}"
        );
        return;
    }
    let got = KEYS.map(|k| {
        usage[k]
            .as_u64()
            .unwrap_or_else(|| panic!("{what}.{k}: {usage}"))
    });
    assert_eq!(got, sums, "{what}.usage = sum of its provider_usage lines");
}

/// The pricing function applied to a logged `usage` object.
fn priced(model: &str, usage: &Value) -> f64 {
    let n = |k: &str| u32::try_from(usage[k].as_u64().expect(k)).expect("fits u32");
    let tokens = chela_context::TokenUsage {
        input_tokens: n(KEYS[0]),
        output_tokens: n(KEYS[1]),
        cache_creation_input_tokens: n(KEYS[2]),
        cache_read_input_tokens: n(KEYS[3]),
    };
    let pricing = chela_context::pricing_for_model(model).expect("priced model");
    tokens
        .estimate_cost_usd_with_pricing(pricing)
        .total_cost_usd()
}

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-12
}

/// Walks the stream and checks every close against the lines it contains; returns the
/// `provider_usage` lines seen.
fn check_log(evs: &[Value]) -> Vec<Value> {
    check_log_as(MODEL, evs)
}

/// chela#869: a close with calls but no priced call logs no cost; otherwise its cost is the
/// sum of what it priced (a task or process with no call at all cost a known $0).
fn assert_close_cost(e: &Value, key: &str, sums: Sums, priced_turns: u32, sum: f64) {
    if sums[4] > 0 && priced_turns == 0 {
        assert!(
            e.get(key).is_none(),
            "nothing priced → no {key}, not 0: {e}"
        );
    } else {
        let cost = e[key].as_f64().unwrap_or_else(|| panic!("{key}: {e}"));
        assert!(close(cost, sum), "{key} = sum of turn costs: {e}");
    }
}

fn check_log_as(model: &str, evs: &[Value]) -> Vec<Value> {
    let (mut turn, mut task, mut process) = (Sums::default(), Sums::default(), Sums::default());
    let (mut task_cost, mut process_cost) = (0.0, 0.0);
    let (mut task_priced, mut process_priced) = (0, 0);
    let unpriced_model = chela_context::pricing_for_model(model).is_none();
    let mut calls = Vec::new();
    for e in evs {
        match e["type"].as_str().unwrap_or_default() {
            "provider_usage" => {
                let one = if e["usage_missing"] == true {
                    for key in &KEYS[..4] {
                        assert!(e.get(key).is_none(), "missing usage carries no {key}: {e}");
                    }
                    [0, 0, 0, 0, 1, 1]
                } else {
                    let n = |k: &str| e[k].as_u64().unwrap_or_else(|| panic!("{k} in {e}"));
                    [n(KEYS[0]), n(KEYS[1]), n(KEYS[2]), n(KEYS[3]), 1, 0]
                };
                add(&mut turn, one);
                calls.push(e.clone());
            }
            "turn_end" => {
                assert_logged(&e["usage"], turn, "turn_end");
                let counted = turn[4] - turn[5];
                if counted == 0 || unpriced_model {
                    assert!(
                        e.get("cost_usd").is_none(),
                        "nothing priced → no cost, not 0: {e}"
                    );
                    if counted > 0 {
                        assert_eq!(e["usage"]["unpriced_calls"], counted, "{e}");
                    }
                } else {
                    let cost = e["cost_usd"].as_f64().expect("priced turn has cost_usd");
                    assert!(
                        close(cost, priced(model, &e["usage"])),
                        "turn cost = pricing(usage): {e}"
                    );
                    task_cost += cost;
                    process_cost += cost;
                    task_priced += 1;
                    process_priced += 1;
                }
                add(&mut task, turn);
                add(&mut process, std::mem::take(&mut turn));
            }
            "task_end" => {
                assert_logged(&e["usage"], task, "task_end");
                assert_close_cost(e, "cost_usd", task, task_priced, task_cost);
                (task, task_cost, task_priced) = (Sums::default(), 0.0, 0);
            }
            "process_end" => {
                assert_logged(&e["usage"], process, "process_end");
                assert_close_cost(e, "total_cost_usd", process, process_priced, process_cost);
            }
            _ => {}
        }
    }
    calls
}

#[test]
fn one_shot_turn_logs_each_call_and_prices_their_sum() {
    let script = vec![tool_call(), text(CACHED)];
    let (evs, err, code) = run("oneshot", script, &["-p", "run echo usage"], "");
    let calls = check_log(&evs);
    assert_eq!(
        calls.len(),
        2,
        "one provider_usage per response: {calls:?}\nstderr:\n{err}"
    );
    assert_eq!(
        (
            calls[0]["iteration"].as_u64(),
            calls[1]["iteration"].as_u64()
        ),
        (Some(1), Some(2))
    );
    assert_eq!(calls[1]["cache_read_input_tokens"], 2000, "verbatim counts");
    let start = evs.iter().find(|e| e["type"] == "task_start");
    assert_eq!(
        start.map(|e| &e["model"]),
        Some(&Value::from(MODEL)),
        "task_start names the model"
    );
    assert!(evs.iter().any(|e| e["type"] == "process_end"), "{evs:?}");
    assert_eq!(code, Some(0), "stderr:\n{err}");
}

#[test]
fn interactive_turns_sum_their_own_calls_and_mark_missing_usage() {
    // Prompt 1: tool call + cached text; prompt 2: no usage at all. A plain stop does not
    // end an interactive task, so each prompt closes a turn (task_end comes when it is done).
    let script = vec![tool_call(), text(CACHED), text("")];
    let (evs, err, _) = run(
        "interactive",
        script,
        &["--interactive"],
        "run echo usage\nsay done\n",
    );
    let calls = check_log(&evs);
    assert_eq!(calls.len(), 3, "{calls:?}\nstderr:\n{err}");
    assert_eq!(
        calls[2]["usage_missing"], true,
        "no usage → marked missing, not 0"
    );
    let turns: Vec<&Value> = evs.iter().filter(|e| e["type"] == "turn_end").collect();
    assert_eq!(turns.len(), 2, "{evs:?}");
    assert_eq!(turns[1]["usage"]["usage_missing_calls"], 1);
    assert!(
        turns[1].get("cost_usd").is_none(),
        "nothing counted → no cost, not 0"
    );
}

#[test]
fn failed_turn_still_logs_the_calls_it_was_billed_for() {
    let rejected = "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n\
        {\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"rejected\"}}";
    let (evs, err, code) = run(
        "failed",
        vec![tool_call(), rejected.to_string()],
        &["-p", "run echo usage"],
        "",
    );
    check_log(&evs);
    let turn = evs.iter().find(|e| e["type"] == "turn_end");
    let turn = turn.unwrap_or_else(|| panic!("turn_end: {evs:?}\nstderr:\n{err}"));
    assert_eq!(turn["stop_reason"], "error", "{turn}");
    assert_eq!(
        turn["usage"]["input_tokens"], 1200,
        "the billed tool call: {turn}"
    );
    assert!(turn["cost_usd"].as_f64().is_some_and(|c| c > 0.0), "{turn}");
    assert_ne!(code, Some(0), "stderr:\n{err}");
}

/// chela#869: a run on a model with no pricing logs no turn, task or process cost — the
/// counted calls are `unpriced_calls`, and the gap is named on stderr.
#[test]
fn unpriced_model_omits_task_and_process_cost() {
    const UNPRICED: &str = "claude-mystery-1";
    assert!(chela_context::pricing_for_model(UNPRICED).is_none());
    let script = vec![tool_call(), text(CACHED)];
    let (evs, err, code) = run_as(UNPRICED, "unpriced", script, &["-p", "run echo usage"], "");
    let calls = check_log_as(UNPRICED, &evs);
    assert_eq!(calls.len(), 2, "{calls:?}\nstderr:\n{err}");
    for kind in ["turn_end", "task_end", "process_end"] {
        let e = evs.iter().find(|e| e["type"] == kind);
        let e = e.unwrap_or_else(|| panic!("{kind}: {evs:?}\nstderr:\n{err}"));
        assert!(
            e.get("cost_usd").is_none() && e.get("total_cost_usd").is_none(),
            "{e}"
        );
        assert_eq!(e["usage"]["unpriced_calls"], 2, "{e}");
    }
    assert!(
        err.contains("no pricing for model=claude-mystery-1"),
        "stderr:\n{err}"
    );
    assert_eq!(code, Some(0), "stderr:\n{err}");
}

/// A private directory for `--result` (outside the sandbox `run_as` removes); returns it and
/// the result file's path.
fn result_dir(tag: &str) -> (std::path::PathBuf, String) {
    let dir = std::env::temp_dir().join(format!("chela-880-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create result dir");
    let private = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700);
    std::fs::set_permissions(&dir, private).expect("chmod result dir");
    let path = dir.join("r.json").to_string_lossy().into_owned();
    (dir, path)
}

/// Runs a one-shot with `--result` and returns the events, stderr, exit code and result cost.
fn run_with_result(
    model: &str,
    tag: &str,
    script: Vec<String>,
) -> (Vec<Value>, String, Option<i32>, Value) {
    let (dir, path) = result_dir(tag);
    let (evs, err, code) = run_as(model, tag, script, &["-p", "hi", "--result", &path], "");
    let written = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let result: Value = serde_json::from_str(&written)
        .unwrap_or_else(|e| panic!("result {e}: {written}\nstderr:\n{err}"));
    (evs, err, code, result["cost"].clone())
}

/// An opened stream that reports `usage` on `message_start` (none when empty) and then ends
/// with a terminal error event.
fn error_after_start(usage: &str) -> String {
    error_after(usage, None)
}

/// `error_after_start`, with a `message_delta` reporting `output` tokens before the error.
fn error_after(usage: &str, output: Option<u32>) -> String {
    let mut start = if usage.is_empty() {
        String::new()
    } else {
        format!("event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"id\":\"m\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"mock\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{usage}}}}}\n\n")
    };
    if let Some(output) = output {
        start.push_str(&format!("event: message_delta\ndata: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":null,\"stop_sequence\":null}},\"usage\":{{\"input_tokens\":0,\"output_tokens\":{output}}}}}\n\n"));
    }
    format!("{start}event: error\ndata: {{\"type\":\"error\",\"error\":{{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}}}\n\n")
}

/// chela#869/#880 R1 (codex AC3/AC4): a request whose stream opened and then failed was sent,
/// so every attempt is a call — priced once a `message_delta` reported its output, else
/// usage-missing (R2 I1: `message_start` alone is not the billed usage) — in the log closes
/// and in the worker result; never a zero-call $0 and never an exact cost.
#[test]
fn failed_attempts_after_the_stream_opened_are_counted_calls() {
    const START: &str = r#"{"input_tokens":1200,"output_tokens":1,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}"#;
    let (evs, err, code, cost) =
        run_with_result(MODEL, "failed-delta", vec![error_after(START, Some(40))]);
    let calls = check_log(&evs);
    assert!(!calls.is_empty(), "{evs:?}\nstderr:\n{err}");
    let n = calls.len() as u64;
    let end = evs
        .iter()
        .find(|e| e["type"] == "process_end")
        .expect("process_end");
    assert_eq!(end["usage"]["calls"], n, "{end}");
    assert!(
        end["total_cost_usd"].as_f64().is_some_and(|c| c > 0.0),
        "{end}"
    );
    assert_eq!(end["usage"]["usage_missing_calls"], 0, "{end}");
    assert_eq!(cost["input_tokens"], 1200 * n, "{cost}");
    assert_eq!(cost["output_tokens"], 40 * n, "{cost}");
    assert!(cost["usd"].as_f64().is_some_and(|c| c > 0.0), "{cost}");
    assert_ne!(code, Some(0));

    // R2 (I1): message_start alone, no message_delta: the billed output is unknown, so the
    // call is usage-missing and the close is n/a, not an exact cost of the input tokens.
    let (evs, err, _, cost) =
        run_with_result(MODEL, "failed-start", vec![error_after_start(START)]);
    let calls = check_log(&evs);
    assert!(!calls.is_empty(), "{evs:?}\nstderr:\n{err}");
    let n = calls.len() as u64;
    let end = evs
        .iter()
        .find(|e| e["type"] == "process_end")
        .expect("process_end");
    assert_eq!(end["usage"]["usage_missing_calls"], n, "{end}");
    assert!(end.get("total_cost_usd").is_none(), "not exact: {end}");
    assert!(cost["usd"].is_null(), "not exact: {cost}");

    let (evs, err, _, cost) = run_with_result(MODEL, "failed-bare", vec![error_after_start("")]);
    let calls = check_log(&evs);
    assert!(!calls.is_empty(), "{evs:?}\nstderr:\n{err}");
    let n = calls.len() as u64;
    let end = evs
        .iter()
        .find(|e| e["type"] == "process_end")
        .expect("process_end");
    assert_eq!(end["usage"]["usage_missing_calls"], n, "{end}");
    assert!(end.get("total_cost_usd").is_none(), "unknown, not 0: {end}");
    assert!(cost["usd"].is_null(), "unknown, not 0: {cost}");
    assert_eq!(cost["usage_missing_calls"], n, "{cost}");
}

/// chela#880 R1 (I-f): the worker result through the real `run_one_shot`. An unpriced model's
/// success writes `usd: null` with its counted calls; its error after a billed call keeps the
/// counters; a run that failed before any call writes the zero-call shape, exact $0, the same
/// as a startup failure (`CostSummary::ZERO`).
#[test]
fn worker_result_cost_on_unpriced_and_error_paths() {
    const UNPRICED: &str = "claude-mystery-1";
    let rejected = "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n\
        {\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"rejected\"}}";

    let (_, err, code, cost) =
        run_with_result(UNPRICED, "result-unpriced", vec![tool_call(), text(CACHED)]);
    assert_eq!(code, Some(0), "stderr:\n{err}");
    assert!(cost["usd"].is_null(), "{cost}");
    assert_eq!(cost["unpriced_calls"], 2, "{cost}");

    let (_, _, code, cost) = run_with_result(
        UNPRICED,
        "result-unpriced-error",
        vec![tool_call(), rejected.to_string()],
    );
    assert_ne!(code, Some(0));
    assert!(cost["usd"].is_null(), "{cost}");
    assert_eq!(
        (
            cost["unpriced_calls"].as_u64(),
            cost["input_tokens"].as_u64()
        ),
        (Some(1), Some(1200)),
        "{cost}"
    );

    let (_, _, code, cost) = run_with_result(MODEL, "result-no-call", vec![rejected.to_string()]);
    assert_ne!(code, Some(0));
    assert_eq!(
        cost["usd"].as_f64(),
        Some(0.0),
        "zero calls: exact $0: {cost}"
    );
    assert!(cost.get("unpriced_calls").is_none() && cost.get("usage_missing_calls").is_none());
}

/// chela#870 R2 (codex AC6): a one-shot that fails after billed-but-usage-less attempts saves
/// the kernel spend on its error path, so a resume seeds unknown spend, never $0.
#[test]
fn one_shot_error_saves_its_spend_for_resume() {
    let root = std::env::temp_dir().join(format!("chela-870-err-{}", std::process::id()));
    let (dir, path) = result_dir("err-spend");
    let (evs, err, code) = run_in(
        &root,
        MODEL,
        "err-spend",
        vec![error_after_start("")],
        &["-p", "hi", "--result", &path],
        "",
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert_ne!(code, Some(0));
    let n = check_log(&evs).len() as u32;
    assert!(n > 0, "{evs:?}\nstderr:\n{err}");
    // R10: a save that lost the lock to the heartbeat connection (`database is locked`).
    assert!(!err.contains("session save failed"), "stderr:\n{err}");
    let cwd = root.join("cwd");
    let store = [
        cwd.to_string_lossy().into_owned(),
        cwd.canonicalize().unwrap().to_string_lossy().into_owned(),
    ]
    .iter()
    .find_map(|cwd| {
        chela_context::SessionStore::resume_latest(&root.join("chela-home/sessions.db"), cwd)
            .unwrap()
    })
    .expect("the one-shot's session row");
    let spend = store.load_runtime_state().expect("load").spend;
    let _ = std::fs::remove_dir_all(&root);
    let spend = spend.unwrap_or_else(|| {
        panic!("the failed one-shot saved no spend (NULL reads as legacy); stderr:\n{err}")
    });
    assert_eq!(
        (spend.calls, spend.usage_missing_calls),
        (n, n),
        "{spend:?}"
    );
    assert_eq!(spend.known_usd(), None, "unknown, never $0: {spend:?}");
}

/// A tool call that reports no usage at all (a usage-missing call).
fn usage_less_tool_call() -> String {
    sse(
        r#"{"type":"tool_use","id":"toolu_1","name":"bash","input":{}}"#,
        r#"{"type":"input_json_delta","partial_json":"{\"command\":\"echo usage\"}"}"#,
        "tool_use",
        "",
    )
}

/// chela#871 R2/R3 (codex AC7): a failed turn the interactive session survives still feeds
/// its spend to the text renderer's running total, so `/status` and the session end show
/// `$X + n/a`, not the priced turn's exact `$X` — and draws no extra turn line. Covers the
/// retryable branch (no turn retries), the failed-task branch (retries exhausted) and the
/// auth branch (a usage-less call, then 401s past the auth backoff).
#[test]
fn text_status_counts_a_failed_turns_attempts() {
    const UNAUTHORIZED: &str = "HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n\
        {\"type\":\"error\",\"error\":{\"type\":\"authentication_error\",\"message\":\"mock: invalid x-api-key\"}}";
    let cases = [
        (
            "transient",
            Some(r#"{"max_retries": 0}"#),
            vec![text(CACHED), error_after_start("")],
            "(retryable — your context is preserved",
        ),
        (
            "exhausted",
            None,
            vec![text(CACHED), error_after_start("")],
            "retries exhausted",
        ),
        (
            "auth",
            None,
            vec![
                text(CACHED),
                usage_less_tool_call(),
                UNAUTHORIZED.to_string(),
            ],
            "authentication failed",
        ),
    ];
    for (case, config, script, marker) in cases {
        let root =
            std::env::temp_dir().join(format!("chela-871-text-{case}-{}", std::process::id()));
        let (out, err, _) = run_raw(
            &root,
            config,
            MODEL,
            "text-status",
            script,
            &["--interactive", "--output-format", "text"],
            "say hi\nsay again\n/status\n",
        );
        let _ = std::fs::remove_dir_all(&root);
        let all = format!("{out}\n{err}");
        assert!(
            all.contains(marker),
            "{case}: took the {marker} branch\n{all}"
        );
        assert!(!all.contains("! Turn"), "{case}: no extra turn line\n{all}");
        let cost_lines: Vec<&str> = all
            .lines()
            .filter(|l| l.contains("Cost ") || l.starts_with("Session:"))
            .collect();
        assert_eq!(cost_lines.len(), 2, "{case}: {all}");
        for line in &cost_lines {
            assert!(
                line.contains("+ n/a"),
                "{case}: partial, not exact: {line}\n{all}"
            );
        }
    }
}

/// chela#869 R3 (codex AC7): `/status` and the session end read the process ledger, so a
/// `/compact` summariser after the last turn joins the total — priced, it is added once;
/// without usage, it makes the total partial. Three turns: `/compact` keeps the last four
/// messages, so it needs more than two turns to summarise.
#[test]
fn text_status_counts_compaction_spend() {
    const BIG: &str = r#"{"input_tokens":100000,"output_tokens":0,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}"#;
    for (case, summary) in [("priced", BIG), ("missing", "")] {
        let root =
            std::env::temp_dir().join(format!("chela-871-compact-{case}-{}", std::process::id()));
        let (out, err, _) = run_raw(
            &root,
            None,
            MODEL,
            "text-compact",
            vec![text(BIG), text(BIG), text(BIG), text(summary)],
            &["--interactive", "--output-format", "text"],
            "say hi\nsay more\nsay again\n/compact\n/status\n",
        );
        let _ = std::fs::remove_dir_all(&root);
        let all = format!("{out}\n{err}");
        assert!(
            out.lines()
                .last()
                .is_some_and(|line| line.starts_with("Session:")),
            "{case}: spinner output must not follow the closing line: {out:?}"
        );
        let money = |l: &str| -> f64 {
            let at = l
                .find('$')
                .unwrap_or_else(|| panic!("{case}: no cost in {l}\n{all}"));
            l[at + 1..]
                .split_whitespace()
                .next()
                .unwrap_or("")
                .parse()
                .unwrap_or(-1.0)
        };
        // Three priced turns at the same cost; a priced summariser costs one more of them.
        let turns: Vec<f64> = all
            .lines()
            .filter(|l| l.contains(" Turn ") && l.contains('$'))
            .map(money)
            .collect();
        assert_eq!(turns.len(), 3, "{case}: {all}");
        assert!(
            all.contains("/compact") && !all.contains("nothing to compact"),
            "{case}: {all}"
        );
        let turn = turns[0];
        assert!(turn > 0.0, "{case}: {all}");
        let cost_lines: Vec<&str> = all
            .lines()
            .filter(|l| l.contains("Cost ") || l.starts_with("Session:"))
            .collect();
        assert_eq!(cost_lines.len(), 2, "{case}: {all}");
        for line in cost_lines {
            if case == "priced" {
                assert!(!line.contains("n/a"), "{case}: {line}\n{all}");
                assert!(
                    (money(line) - 4.0 * turn).abs() < 0.011,
                    "{case}: turn {turn}, {line}\n{all}"
                );
            } else {
                assert!(line.contains("+ n/a"), "{case}: {line}\n{all}");
                assert!(
                    (money(line) - 3.0 * turn).abs() < 0.011,
                    "{case}: {line}\n{all}"
                );
            }
        }
    }
}

/// A fake `claude` (after the QA probes' SDK fixtures) that answers initialize and then each
/// user message with one `assistant` frame per `(id, model, usage)` (`usage` "" = none) and a
/// `result` frame with `total` ("" = none).
fn fake_sdk(dir: &std::path::Path, name: &str, calls: &[(&str, &str, &str)], total: &str) {
    let frame = |v: String| format!("echo '{v}'");
    let mut turn: Vec<String> = calls
        .iter()
        .map(|(id, model, usage)| {
            let usage = if usage.is_empty() { String::new() } else { format!(r#","usage":{usage}"#) };
            frame(format!(
                r#"{{"type":"assistant","message":{{"id":"{id}","model":"{model}"{usage},"content":[{{"type":"text","text":"QA"}}]}}}}"#
            ))
        })
        .collect();
    let total = if total.is_empty() {
        String::new()
    } else {
        format!(r#","usage":{total}"#)
    };
    turn.push(frame(format!(
        r#"{{"type":"result","session_id":"qa","num_turns":{}{total}}}"#,
        calls.len()
    )));
    fake_sdk_turn(dir, name, &turn.join("; "));
}

/// R8: a fake `claude` that answers each user message with the shell commands `turn`.
fn fake_sdk_turn(dir: &std::path::Path, name: &str, turn: &str) {
    let script = format!(
        "#!/bin/sh\nwhile IFS= read -r line; do\n  case \"$line\" in\n    \
         *'\"type\":\"control_request\"'*) echo '{{\"type\":\"control_response\",\"success\":true}}' ;;\n    \
         *'\"type\":\"user\"'*) {turn} ;;\n  esac\ndone\n"
    );
    let fake = dir.join(name);
    exec_support::write_executable(&fake, script);
    CLAUDE_BIN.with(|b| *b.borrow_mut() = Some(fake));
}

const SDK_MODEL: &str = "agent/claude-sonnet-5-5";

/// chela#868/#869 R7 (codex r6 AC2-AC7) through the real binary: each model call in one
/// `agent/` turn reaches `task_end`/`process_end` and the worker result as its own call at
/// its frame's model — the probes' mixed-model `$0.14` (not `$0.08`), three-call Haiku
/// `$0.018`, usage-less + zero-usage (2 calls, 1 missing: partial `$0.00 + n/a`, in the worker
/// result too)
/// and a duplicated message id (one call).
#[test]
fn agent_turn_calls_reach_task_end_and_worker_result() {
    let (dir, _) = result_dir("agent-calls-fakes");
    let u = r#"{"input_tokens":10000,"output_tokens":2000}"#;
    let h = r#"{"input_tokens":60000,"output_tokens":0}"#;
    let (opus, sonnet, haiku) = ("claude-opus-4-10", "claude-sonnet-5-5", "claude-haiku-5-5");
    let both = r#"{"input_tokens":20000,"output_tokens":4000}"#;
    let triple = r#"{"input_tokens":180000,"output_tokens":0}"#;
    let zero = [
        ("z1", sonnet, ""),
        ("z2", sonnet, r#"{"input_tokens":0,"output_tokens":0}"#),
    ];
    let first = r#"{"input_tokens":10000,"output_tokens":1}"#;
    type Case<'a> = (&'a str, Vec<(&'a str, &'a str, &'a str)>, &'a str);
    let cases: [Case; 4] = [
        ("mixed", vec![("m0", opus, u), ("m1", sonnet, u)], both),
        (
            "haiku",
            vec![("h0", haiku, h), ("h1", haiku, h), ("h2", haiku, h)],
            triple,
        ),
        ("zero", zero.to_vec(), ""),
        ("dup", vec![("d1", sonnet, first), ("d1", sonnet, u)], u),
    ];
    let usd = |v: &Value| v.as_f64().map(|v| (v * 1e9).round() as i64);
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    let (mut got, mut want) = (Vec::new(), Vec::new());
    for (tag, calls, total) in cases {
        fake_sdk(&dir, tag, &calls, total);
        let (evs, err, code, cost) = run_with_result(SDK_MODEL, &format!("sdk-{tag}"), vec![]);
        assert_eq!(code, Some(0), "{tag} stderr:\n{err}");
        let close = |kind: &str, key: &str| {
            let e = evs.iter().find(|e| e["type"] == kind);
            let e = e.unwrap_or_else(|| panic!("{tag}: no {kind}: {evs:?}"));
            (
                n(&e["usage"]["calls"]),
                n(&e["usage"]["usage_missing_calls"]),
                usd(&e[key]),
            )
        };
        got.push((
            tag,
            close("task_end", "cost_usd"),
            close("process_end", "total_cost_usd"),
            (usd(&cost["usd"]), n(&cost["usage_missing_calls"])),
        ));
    }
    let both = |calls, missing, cost: Option<i64>, worker: Option<i64>| {
        (
            (calls, missing, cost),
            (calls, missing, cost),
            (worker, missing),
        )
    };
    for (tag, (task, process, worker)) in [
        ("mixed", both(2, 0, Some(140_000_000), Some(140_000_000))),
        ("haiku", both(3, 0, Some(18_000_000), Some(18_000_000))),
        ("zero", both(2, 1, Some(0), Some(0))),
        ("dup", both(1, 0, Some(40_000_000), Some(40_000_000))),
    ] {
        want.push((tag, task, process, worker));
    }
    assert_eq!(got, want);
    let _ = std::fs::remove_dir_all(&dir);
}

/// R7 (codex r6 AC6): a resume after the usage-less + zero-usage turn keeps its usage-missing
/// call: one priced `$0.04` call on top saves `(0.04, 3, 1)`, not `(0.04, 2, 0)`.
#[test]
fn agent_resume_keeps_an_earlier_usage_missing_call() {
    let (dir, result) = result_dir("agent-resume-fakes");
    let u = r#"{"input_tokens":10000,"output_tokens":2000}"#;
    let sonnet = "claude-sonnet-5-5";
    let zero = [
        ("z1", sonnet, ""),
        ("z2", sonnet, r#"{"input_tokens":0,"output_tokens":0}"#),
    ];
    let root = std::env::temp_dir().join(format!("chela-868-resume-{}", std::process::id()));
    fake_sdk(&dir, "zero-first", &zero, "");
    let one_shot = ["-p", "QA", "--result", &result];
    let (_, err, code) = run_in(&root, SDK_MODEL, "sdk-resume", vec![], &one_shot, "");
    assert_eq!(code, Some(0), "stderr:\n{err}");
    fake_sdk(&dir, "zero-resumed", &[("r1", sonnet, u)], u);
    let resume = ["--interactive", "--resume"];
    let (_, err, code) = run_in(
        &root,
        SDK_MODEL,
        "sdk-resume",
        vec![],
        &resume,
        "QA resume\n",
    );
    CLAUDE_BIN.with(|b| *b.borrow_mut() = None);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(0), "stderr:\n{err}");
    let cwd = root.join("cwd");
    let store = [cwd.clone(), cwd.canonicalize().unwrap()]
        .iter()
        .find_map(|cwd| {
            let db = root.join("chela-home/sessions.db");
            chela_context::SessionStore::resume_latest(&db, &cwd.to_string_lossy()).unwrap()
        })
        .expect("the session row");
    let spend = store
        .load_runtime_state()
        .expect("load")
        .spend
        .expect("saved spend");
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        (
            spend.known_usd().map(|v| (v * 1e9).round() as i64),
            spend.calls,
            spend.usage_missing_calls
        ),
        (Some(40_000_000), 3, 1),
        "{spend:?}\nresume stderr:\n{err}"
    );
}

/// codex r9 `r9-mixed.py`: a complete Opus stream (`message_start` with the input side,
/// content, `message_delta` with the final output and a stop reason, `message_stop`), then a
/// Haiku call reported by its `assistant` frame.
const STREAM_MIXED: &str = concat!(
    r#"echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"o1","model":"claude-opus-4-10","usage":{"input_tokens":10000,"output_tokens":1}}}}'; "#,
    r#"echo '{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"QA"}}}'; "#,
    r#"echo '{"type":"stream_event","event":{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2000}}}'; "#,
    r#"echo '{"type":"stream_event","event":{"type":"message_stop"}}'; "#,
    r#"echo '{"type":"assistant","message":{"id":"h1","model":"claude-haiku-5-5","usage":{"input_tokens":10000,"output_tokens":2000},"content":[{"type":"text","text":"QA"}]}}'; "#,
    r#"echo '{"type":"result","session_id":"qa","num_turns":2,"usage":{"input_tokens":20000,"output_tokens":4000}}'"#,
);

/// codex r10 `r10-independent.py`: an Opus `message_start` and streamed content with no
/// `message_delta` and no stop, then a Haiku call and a successful result.
const STREAM_UNFINISHED: &str = concat!(
    r#"echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"o1","model":"claude-opus-4-10","usage":{"input_tokens":10000,"output_tokens":1}}}}'; "#,
    r#"echo '{"type":"stream_event","event":{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}}'; "#,
    r#"echo '{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"QA"}}}'; "#,
    r#"echo '{"type":"assistant","message":{"id":"h1","model":"claude-haiku-5-5","usage":{"input_tokens":10000,"output_tokens":2000},"content":[{"type":"text","text":"QA"}]}}'; "#,
    r#"echo '{"type":"result","session_id":"qa","num_turns":2,"usage":{"input_tokens":20000,"output_tokens":2001}}'"#,
);

/// codex r11 `independent-r11.py` `parallel-eof`: two named streams, Opus with partial
/// `assistant` usage and no stop, Haiku completed, then a clean EOF with no `result`.
const STREAM_PARALLEL_EOF: &str = concat!(
    r#"echo '{"type":"stream_event","parent_tool_use_id":"left","event":{"type":"message_start","message":{"id":"a","model":"claude-opus-4-10","usage":{"input_tokens":10000,"output_tokens":0}}}}'; "#,
    r#"echo '{"type":"assistant","parent_tool_use_id":"left","message":{"id":"a","model":"claude-opus-4-10","stop_reason":null,"usage":{"input_tokens":10000,"output_tokens":500},"content":[{"type":"text","text":"partial A"}]}}'; "#,
    r#"echo '{"type":"stream_event","parent_tool_use_id":"right","event":{"type":"message_start","message":{"id":"b","model":"claude-haiku-5-5","usage":{"input_tokens":10000,"output_tokens":0}}}}'; "#,
    r#"echo '{"type":"stream_event","parent_tool_use_id":"right","event":{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2000}}}'; "#,
    r#"echo '{"type":"stream_event","parent_tool_use_id":"right","event":{"type":"message_stop"}}'; "#,
    "exit 0",
);

/// codex r12 `confirm.py`: `message_start` (Opus, `{start}` usage), an output-only
/// `assistant` frame (Haiku, stop null), an output-only `message_delta` end_turn, a result.
macro_rules! stream_output_only {
    ($start:literal) => {
        concat!(
            r#"echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"a","model":"claude-opus-4-10""#,
            $start,
            r#"}}}'; "#,
            r#"echo '{"type":"assistant","message":{"id":"a","model":"claude-haiku-5-5","stop_reason":null,"usage":{"output_tokens":500},"content":[{"type":"text","text":"QA answer"}]}}'; "#,
            r#"echo '{"type":"stream_event","event":{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2000}}}'; "#,
            r#"echo '{"type":"stream_event","event":{"type":"message_stop"}}'; "#,
            r#"echo '{"type":"result","session_id":"qa","is_error":false,"subtype":"success","result":"QA answer"}'"#,
        )
    };
}

/// A one-shot `-p QA` turn on `frames`, read at every level: the ledger's `provider_usage`
/// (model, output tokens), `task_end` and `process_end` (calls, usage-missing, usd in 1e-9),
/// the worker result (usd, usage-missing), the archived task row and the saved session spend
/// (usd, calls, usage-missing).
type Levels = (
    Vec<(String, u64)>,
    (u64, u64, Option<i64>),
    (u64, u64, Option<i64>),
    (Option<i64>, u64),
    (Option<i64>, u64, u64),
    (Option<i64>, u64, u64),
);

/// R12: with the run's stderr, for the caller's assertion message.
fn stream_levels(tag: &str, frames: &str) -> (Levels, String) {
    let (dir, result) = result_dir(&format!("agent-stream-{tag}-fakes"));
    let root = std::env::temp_dir().join(format!("chela-869-{tag}-{}", std::process::id()));
    fake_sdk_turn(&dir, tag, frames);
    let one_shot = ["-p", "QA", "--result", &result];
    let (evs, err, code) = run_in(&root, SDK_HAIKU, tag, vec![], &one_shot, "");
    CLAUDE_BIN.with(|b| *b.borrow_mut() = None);
    let written = std::fs::read_to_string(&result).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(0), "stderr:\n{err}");
    let usd = |v: &Value| v.as_f64().map(|v| (v * 1e9).round() as i64);
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    let models: Vec<_> = evs
        .iter()
        .filter(|e| e["type"] == "provider_usage")
        .map(|e| {
            (
                e["model"].as_str().unwrap_or("").to_string(),
                n(&e["output_tokens"]),
            )
        })
        .collect();
    let close = |kind: &str, key: &str| {
        let e = evs.iter().find(|e| e["type"] == kind);
        let e = e.unwrap_or_else(|| panic!("no {kind}: {evs:?}\nstderr:\n{err}"));
        (
            n(&e["usage"]["calls"]),
            n(&e["usage"]["usage_missing_calls"]),
            usd(&e[key]),
        )
    };
    let cost: Value = serde_json::from_str(&written).unwrap_or_default();
    let cost = &cost["cost"];
    let db = rusqlite::Connection::open(root.join("chela-home/sessions.db")).expect("db");
    let row = |sql: &str| {
        db.query_row(sql, [], |r| {
            Ok((
                r.get::<_, Option<f64>>(0)?
                    .map(|v| (v * 1e9).round() as i64),
                r.get::<_, u64>(1)?,
                r.get::<_, u64>(2)?,
            ))
        })
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
    };
    let archived =
        row("SELECT cost_usd, calls, usage_missing_calls FROM tasks ORDER BY id DESC LIMIT 1");
    let saved = row("SELECT spend_usd, spend_calls, spend_usage_missing_calls FROM sessions");
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
    let levels = (
        models,
        close("task_end", "cost_usd"),
        close("process_end", "total_cost_usd"),
        (usd(&cost["usd"]), n(&cost["usage_missing_calls"])),
        archived,
        saved,
    );
    (levels, err)
}

/// chela#868/#869 R10 (codex r9 `r9-mixed.py`): a stream-only call's `message_delta` usage is
/// its final usage, so the Opus call counts beside the Haiku one at every level — ledger
/// (`provider_usage`), `task_end`/`process_end`, the worker result, the archived task row
/// and the saved session spend: 2 calls, `$0.102`, not 1 call at `$0.002`.
#[test]
fn agent_stream_only_call_is_priced_from_its_message_delta() {
    let want_usd = Some(102_000_000);
    let (levels, err) = stream_levels("stream-mixed", STREAM_MIXED);
    assert_eq!(
        levels,
        (
            vec![
                ("agent/claude-opus-4-10".to_string(), 2000),
                ("agent/claude-haiku-5-5".to_string(), 2000),
            ],
            (2, 0, want_usd),
            (2, 0, want_usd),
            (want_usd, 0),
            (want_usd, 2, 0),
            (want_usd, 2, 0),
        ),
        "stderr:\n{err}"
    );
}

/// chela#868/#869 R11 (codex r10 `r10-independent.py`): a streamed call that produced content
/// but never got a `message_delta` or a stop is a counted usage-missing call beside the Haiku
/// one at every level — 2 calls, `$0.002` known + n/a — never dropped as a ghost.
#[test]
fn agent_stream_call_with_content_is_never_a_ghost() {
    let known = Some(2_000_000);
    let (levels, err) = stream_levels("stream-unfinished", STREAM_UNFINISHED);
    assert_eq!(
        levels,
        (
            vec![
                ("agent/claude-opus-4-10".to_string(), 0),
                ("agent/claude-haiku-5-5".to_string(), 2000),
            ],
            (2, 1, known),
            (2, 1, known),
            (known, 1),
            (known, 2, 1),
            (known, 2, 1),
        ),
        "stderr:\n{err}"
    );
}

/// chela#868/#869 R12 (codex r11 `independent-r11.py` `parallel-eof`): the Opus call in
/// flight on its own stream when the turn hit EOF is usage-missing at every level — 2 calls,
/// `$0.002` known + n/a in the ledger, closes, worker result, archive and session spend —
/// never `$0.0645` exact from its partial usage.
#[test]
fn agent_in_flight_call_on_another_stream_is_usage_missing_at_eof() {
    let known = Some(2_000_000);
    let (levels, err) = stream_levels("stream-parallel-eof", STREAM_PARALLEL_EOF);
    assert_eq!(
        levels,
        (
            vec![
                ("agent/claude-opus-4-10".to_string(), 0),
                ("agent/claude-haiku-5-5".to_string(), 2000),
            ],
            (2, 1, known),
            (2, 1, known),
            (known, 1),
            (known, 2, 1),
            (known, 2, 1),
        ),
        "stderr:\n{err}"
    );
}

/// chela#868/#869 R13 (codex r12 `confirm.py` `absent-input`): no reading reported an input
/// side, so the one call is usage-missing at every level — ledger, closes, worker result,
/// archive `(NULL,1,1)` and session spend `(0.0,1,1)` — never an exact $0.05.
#[test]
fn agent_output_only_readings_are_usage_missing_at_every_level() {
    let frames = stream_output_only!("");
    let (levels, err) = stream_levels("stream-absent-input", frames);
    assert_eq!(
        levels,
        (
            vec![("agent/claude-opus-4-10".to_string(), 0)],
            (1, 1, None),
            (1, 1, None),
            (None, 1),
            (None, 1, 1),
            // The session row keeps the known part (0.0) beside its counters: all calls
            // missing, so it reads unknown (codex: resume `(0.0,2,2)`).
            (Some(0), 1, 1),
        ),
        "stderr:\n{err}"
    );
}

/// chela#868/#869 R13 (codex r12 `confirm.py` `start-input`): `message_start`'s input and
/// cache read survive the output-only readings: $0.15 at every level, not $0.05.
#[test]
fn agent_start_input_side_survives_output_only_readings() {
    let frames =
        stream_output_only!(r#","usage":{"input_tokens":10000,"cache_read_input_tokens":100000}"#);
    let (levels, err) = stream_levels("stream-start-input", frames);
    let usd = Some(150_000_000);
    assert_eq!(
        levels,
        (
            vec![("agent/claude-opus-4-10".to_string(), 2000)],
            (1, 0, usd),
            (1, 0, usd),
            (usd, 0),
            (usd, 1, 0),
            (usd, 1, 0),
        ),
        "stderr:\n{err}"
    );
}

/// codex r13 `overflow.py`: a call whose only input count is `$input`, then output-only
/// zero readings and a successful result.
macro_rules! stream_input_count {
    ($input:literal) => {
        concat!(
            r#"echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"qa-a","model":"claude-opus-4-10","usage":{"input_tokens":"#,
            $input,
            r#","output_tokens":0}}}}'; "#,
            r#"echo '{"type":"assistant","message":{"id":"qa-a","model":"claude-opus-4-10","usage":{"output_tokens":0},"content":[{"type":"text","text":"QA reply"}]}}'; "#,
            r#"echo '{"type":"stream_event","event":{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":0}}}'; "#,
            r#"echo '{"type":"stream_event","event":{"type":"message_stop"}}'; "#,
            r#"echo '{"type":"result","session_id":"qa","is_error":false,"subtype":"success","result":"QA reply"}'"#,
        )
    };
}

/// chela#868/#869 R14 (codex r13 `overflow.py`): an input count beyond `u32` cannot be read,
/// so it reports no input side — usage-missing at every level, archive `(NULL,1,1)`, never
/// a measured $0.00. An explicit 0 stays a measured $0 (`measured-zero`).
#[test]
fn agent_unreadable_input_count_is_usage_missing_at_every_level() {
    let model = vec![("agent/claude-opus-4-10".to_string(), 0)];
    let (levels, err) = stream_levels("stream-overflow", stream_input_count!("4294967296"));
    let missing = (
        model.clone(),
        (1, 1, None),
        (1, 1, None),
        (None, 1),
        (None, 1, 1),
        // The session row keeps the known part (0.0) beside its counters, as above.
        (Some(0), 1, 1),
    );
    assert_eq!(levels, missing, "stderr:\n{err}");
    let (levels, err) = stream_levels("stream-measured-zero", stream_input_count!("0"));
    let zero = Some(0);
    let measured = (
        model,
        (1, 0, zero),
        (1, 0, zero),
        (zero, 0),
        (zero, 1, 0),
        (zero, 1, 0),
    );
    assert_eq!(levels, measured, "stderr:\n{err}");
}

/// codex r14 `mixed-sdk.py` `unreadable-output`: `input_tokens:0` beside an output count
/// beyond `u32`, in every reading of the call.
const STREAM_UNREADABLE_OUTPUT: &str = concat!(
    r#"echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"real","model":"claude-opus-4-10","usage":{"input_tokens":0,"output_tokens":4294967296}}}}'; "#,
    r#"echo '{"type":"assistant","message":{"id":"real","model":"claude-opus-4-10","content":[{"type":"text","text":"QA answer"}],"usage":{"input_tokens":0,"output_tokens":4294967296}}}'; "#,
    r#"echo '{"type":"stream_event","event":{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":0,"output_tokens":4294967296}}}'; "#,
    r#"echo '{"type":"stream_event","event":{"type":"message_stop"}}'; "#,
    r#"echo '{"type":"result","session_id":"qa","is_error":false,"result":"QA answer"}'"#,
);
/// codex r14 `mixed-sdk.py` `overflow-with-zero-cache`: an input count beyond `u32` beside an
/// explicit 0 cache count, in every reading of the call.
const STREAM_OVERFLOW_ZERO_CACHE: &str = concat!(
    r#"echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"real","model":"claude-opus-4-10","usage":{"input_tokens":4294967296,"cache_read_input_tokens":0,"output_tokens":0}}}}'; "#,
    r#"echo '{"type":"assistant","message":{"id":"real","model":"claude-opus-4-10","content":[{"type":"text","text":"QA answer"}],"usage":{"input_tokens":4294967296,"cache_read_input_tokens":0,"output_tokens":0}}}'; "#,
    r#"echo '{"type":"stream_event","event":{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":4294967296,"cache_read_input_tokens":0,"output_tokens":0}}}'; "#,
    r#"echo '{"type":"stream_event","event":{"type":"message_stop"}}'; "#,
    r#"echo '{"type":"result","session_id":"qa","is_error":false,"result":"QA answer"}'"#,
);

/// chela#868/#869 R15 (R14 delta review, I1; codex r14 `mixed-sdk.py`): one unreadable field
/// beside readable ones is no measurement — a readable input beside an unreadable cache
/// count, [`STREAM_UNREADABLE_OUTPUT`] or [`STREAM_OVERFLOW_ZERO_CACHE`] is usage-missing at
/// every level (archive `(NULL,1,1)`), never priced with the unreadable count read as 0.
#[test]
fn agent_mixed_unreadable_field_is_usage_missing_at_every_level() {
    let mixed = stream_input_count!(r#"10000,"cache_read_input_tokens":-1"#);
    for (tag, frames) in [
        ("stream-mixed-fields", mixed),
        ("stream-unreadable-output", STREAM_UNREADABLE_OUTPUT),
        ("stream-overflow-zero-cache", STREAM_OVERFLOW_ZERO_CACHE),
    ] {
        let (levels, err) = stream_levels(tag, frames);
        assert_eq!(
            levels,
            (
                vec![("agent/claude-opus-4-10".to_string(), 0)],
                (1, 1, None),
                (1, 1, None),
                (None, 1),
                (None, 1, 1),
                (Some(0), 1, 1),
            ),
            "{tag} stderr:\n{err}"
        );
    }
}

/// codex r7 `stream-synthetic.py`: a started model stream, a zero-usage `<synthetic>`
/// diagnostic, then `is_error` with no usage.
const STREAM_SYNTHETIC: &str = concat!(
    r#"echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"real-call","model":"claude-haiku-5-5","usage":{"input_tokens":123,"output_tokens":0}}}}'; "#,
    r#"echo '{"type":"assistant","message":{"id":"s1","model":"<synthetic>","usage":{"input_tokens":0,"output_tokens":0},"content":[{"type":"text","text":"API Error: 529 overloaded"}]},"isApiErrorMessage":true}'; "#,
    r#"echo '{"type":"result","session_id":"qa","is_error":true,"subtype":"error_during_execution","errors":["stream failed"]}'"#,
);

const SDK_HAIKU: &str = "agent/claude-haiku-5-5";

/// chela#869 R8 (codex r7 AC3/AC4/AC5): the `stream-synthetic.py` turn is one started call
/// with no final usage — `task_end`/`process_end` and the worker result report one
/// usage-missing call and omit the cost, never an exact `$0.00`.
#[test]
fn agent_stream_synthetic_turn_is_one_usage_missing_call() {
    let (dir, _) = result_dir("agent-stream-synthetic-fakes");
    fake_sdk_turn(&dir, "stream-synthetic", STREAM_SYNTHETIC);
    let (evs, err, _code, cost) = run_with_result(SDK_HAIKU, "sdk-stream-synthetic", vec![]);
    CLAUDE_BIN.with(|b| *b.borrow_mut() = None);
    let _ = std::fs::remove_dir_all(&dir);
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    let close = |kind: &str, key: &str| {
        let e = evs.iter().find(|e| e["type"] == kind);
        let e = e.unwrap_or_else(|| panic!("no {kind}: {evs:?}\nstderr:\n{err}"));
        (
            n(&e["usage"]["calls"]),
            n(&e["usage"]["usage_missing_calls"]),
            e[key].clone(),
        )
    };
    assert_eq!(
        (
            close("task_end", "cost_usd"),
            close("process_end", "total_cost_usd"),
            (cost["usd"].clone(), n(&cost["usage_missing_calls"])),
        ),
        ((1, 1, Value::Null), (1, 1, Value::Null), (Value::Null, 1),),
        "stderr:\n{err}"
    );
}

/// chela#870 R8 (codex r7 AC6): resuming the `stream-synthetic.py` session with two priced
/// 60K Haiku calls (result total 120K) saves `(0.012, 3, 1)`, not `(0.012, 3, 0)`.
#[test]
fn agent_resume_keeps_the_stream_synthetic_missing_call() {
    let (dir, result) = result_dir("agent-resume-synthetic-fakes");
    let h = r#"{"input_tokens":60000,"output_tokens":0}"#;
    let haiku = "claude-haiku-5-5";
    let root = std::env::temp_dir().join(format!("chela-870-synthetic-{}", std::process::id()));
    fake_sdk_turn(&dir, "synthetic-first", STREAM_SYNTHETIC);
    let one_shot = ["-p", "QA", "--result", &result];
    let (_, first_err, _) = run_in(&root, SDK_HAIKU, "sdk-resume-syn", vec![], &one_shot, "");
    let total = r#"{"input_tokens":120000,"output_tokens":0}"#;
    fake_sdk(
        &dir,
        "synthetic-resumed",
        &[("e1", haiku, h), ("e2", haiku, h)],
        total,
    );
    let resume = ["--interactive", "--resume"];
    let (_, err, code) = run_in(
        &root,
        SDK_HAIKU,
        "sdk-resume-syn",
        vec![],
        &resume,
        "QA resume\n",
    );
    CLAUDE_BIN.with(|b| *b.borrow_mut() = None);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(0), "stderr:\n{err}\nfirst stderr:\n{first_err}");
    let cwd = root.join("cwd");
    let store = [cwd.clone(), cwd.canonicalize().unwrap()]
        .iter()
        .find_map(|cwd| {
            let db = root.join("chela-home/sessions.db");
            chela_context::SessionStore::resume_latest(&db, &cwd.to_string_lossy()).unwrap()
        })
        .expect("the session row");
    let spend = store
        .load_runtime_state()
        .expect("load")
        .spend
        .expect("saved spend");
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        (
            spend.known_usd().map(|v| (v * 1e9).round() as i64),
            spend.calls,
            spend.usage_missing_calls
        ),
        (Some(12_000_000), 3, 1),
        "{spend:?}\nresume stderr:\n{err}\nfirst stderr:\n{first_err}"
    );
}

/// codex r15 `final-then-invalid.py`: a stopped Opus call measured at 0, then a same-id
/// `assistant` frame whose output count is `output`.
fn final_then_output(output: &str) -> String {
    [
        r#"echo '{"type":"stream_event","event":{"type":"message_start","message":{"id":"real","model":"claude-opus-4-10","usage":{"input_tokens":0}}}}'"#.to_string(),
        r#"echo '{"type":"stream_event","event":{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":0}}}'"#.to_string(),
        r#"echo '{"type":"stream_event","event":{"type":"message_stop"}}'"#.to_string(),
        format!(r#"echo '{{"type":"assistant","message":{{"id":"real","model":"claude-opus-4-10","content":[{{"type":"text","text":"QA answer"}}],"usage":{{"output_tokens":{output}}}}}}}'"#),
        r#"echo '{"type":"result","session_id":"qa","is_error":false,"result":"QA answer"}'"#.to_string(),
    ]
    .join("; ")
}

/// chela#868/#869 R16 (codex r15 `final-then-invalid.py`): an unreadable reading after the
/// call's final usage leaves it usage-missing at every level (archive `(NULL,1,1)`), never
/// the measured $0.00 that its 0 and `null` controls are.
#[test]
fn agent_unreadable_reading_after_final_usage_is_usage_missing_at_every_level() {
    let model = vec![("agent/claude-opus-4-10".to_string(), 0)];
    let missing = (
        model.clone(),
        (1, 1, None),
        (1, 1, None),
        (None, 1),
        (None, 1, 1),
        (Some(0), 1, 1),
    );
    let zero = Some(0);
    let measured = (
        model,
        (1, 0, zero),
        (1, 0, zero),
        (zero, 0),
        (zero, 1, 0),
        (zero, 1, 0),
    );
    for (tag, output, want) in [
        ("final-overflow", "4294967296", &missing),
        ("final-string", r#""2500""#, &missing),
        ("final-negative", "-1", &missing),
        ("final-zero", "0", &measured),
        ("final-null", "null", &measured),
    ] {
        let (levels, err) = stream_levels(tag, &final_then_output(output));
        assert_eq!(&levels, want, "{tag} stderr:\n{err}");
    }
}

/// chela#870 R17 (codex r16 `resume-mixed.py`): a session total the text renderer prints
/// keeps the restored session's unknown spend — one unpriced call, then a resumed `$0.04`
/// turn reads `$0.04 + n/a` at `/status` and at the session end, never an exact `$0.04`.
#[test]
fn text_session_total_keeps_restored_unknown_spend() {
    const UNPRICED: &str = "claude-mystery-1";
    let u = r#"{"input_tokens":10000,"output_tokens":2000}"#;
    let (dir, result) = result_dir("resume-mixed-result");
    let root = std::env::temp_dir().join(format!("chela-870-resume-mixed-{}", std::process::id()));
    let one_shot = ["--result", &result, "-p", "QA"];
    let (_, err, code) = run_raw(
        &root,
        None,
        UNPRICED,
        "resume-mixed",
        vec![text(u)],
        &one_shot,
        "",
    );
    assert_eq!(code, Some(0), "stderr:\n{err}");
    let resume = ["--interactive", "--resume", "--output-format", "text"];
    let sonnet = "claude-sonnet-5-5";
    let (out, err, code) = run_raw(
        &root,
        None,
        sonnet,
        "resume-mixed",
        vec![text(u)],
        &resume,
        "QA after resume\n/status\n",
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(0), "stderr:\n{err}");
    let all = format!("{out}\n{err}");
    let cost_lines: Vec<&str> = all
        .lines()
        .filter(|l| l.contains("Cost ") || l.starts_with("Session:"))
        .collect();
    assert_eq!(cost_lines.len(), 2, "{all}");
    for line in &cost_lines {
        assert!(
            line.contains("$0.04 + n/a"),
            "partial, not exact: {line}\n{all}"
        );
    }
}

// ---- chela#999 PR-4a: SESSION-SELECT-PROOF / GOAL-LOAD-FAILCLOSED wired through the binary ----

/// Seeds one persisted session for the sandbox cwd with a one-shot run, then returns the db.
fn seed_session(root: &std::path::Path, tag: &str, result: &str) -> std::path::PathBuf {
    let args = ["-p", "hi", "--result", result];
    let (_, err, code) = run_in(root, MODEL, tag, vec![text(CACHED)], &args, "");
    assert_eq!(code, Some(0), "seed stderr:\n{err}");
    root.join("chela-home/sessions.db")
}

fn sql(db: &std::path::Path, statement: &str) {
    rusqlite::Connection::open(db)
        .unwrap()
        .execute_batch(statement)
        .unwrap();
}

const LIVE_OWNER: &str = "UPDATE sessions SET owner_token='other-process', heartbeat_at=strftime('%Y-%m-%dT%H:%M:%SZ','now');";

fn assert_refused(evs: &[Value], err: &str, code: Option<i32>, want: &str, reason: &str) {
    assert_eq!(code, Some(2), "exit code (PolicyBlock); stderr:\n{err}");
    let e = evs
        .iter()
        .find(|e| e["type"] == "error" && e["fatal"] == true)
        .unwrap_or_else(|| panic!("no fatal error event in {evs:?}\nstderr:\n{err}"));
    assert_eq!(e["code"], want, "{e}");
    assert!(
        e.to_string().contains(reason),
        "reason {reason:?} missing from {e}"
    );
    assert!(
        !evs.iter().any(|e| e["type"] == "provider_usage"),
        "no provider call before the refusal: {evs:?}"
    );
}

#[test]
fn resume_refuses_a_live_owned_session_that_has_a_goal() {
    let root = std::env::temp_dir().join(format!("chela-999-sel-goal-{}", std::process::id()));
    let (dir, result) = result_dir("sel-goal");
    let db = seed_session(&root, "sel-goal", &result);
    sql(
        &db,
        &format!("{LIVE_OWNER} INSERT INTO goals (session_id, goal, set_by) SELECT id, 'keep me', 'operator' FROM sessions;"),
    );
    let (evs, err, code) = run_in(
        &root,
        MODEL,
        "sel-goal",
        vec![text(CACHED)],
        &["--interactive", "--resume"],
        "",
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
    assert_refused(&evs, &err, code, "session-select-failed", "has a goal");
}

#[test]
fn proactive_resume_refuses_a_live_owned_session_with_budget_state() {
    let root = std::env::temp_dir().join(format!("chela-999-sel-pro-{}", std::process::id()));
    let (dir, result) = result_dir("sel-pro");
    let db = seed_session(&root, "sel-pro", &result);
    sql(
        &db,
        &format!("{LIVE_OWNER} INSERT INTO proactive_state (session_id, wakes, spawns, forks, usd, tokens, cost_unknown, usd_unknown, tokens_unknown, closed, max_wakes, max_spawns, max_forks, updated_at) SELECT id,1,0,0,0,0,0,0,0,'done',1,1,1,'2030-01-01T00:00:00Z' FROM sessions;"),
    );
    let (evs, err, code) = run_in(
        &root,
        MODEL,
        "sel-pro",
        vec![text(CACHED)],
        &["--interactive", "--resume", "--proactive"],
        "",
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
    assert_refused(
        &evs,
        &err,
        code,
        "session-select-failed",
        "proactive budget state",
    );
}

#[test]
fn resume_of_a_claimable_session_with_an_unreadable_goal_is_refused() {
    let root = std::env::temp_dir().join(format!("chela-999-sel-load-{}", std::process::id()));
    let (dir, result) = result_dir("sel-load");
    let db = seed_session(&root, "sel-load", &result);
    // a goals table the host cannot read (no `set_by` column): load_goal errors at resume
    sql(
        &db,
        "DROP TABLE goals; CREATE TABLE goals (session_id TEXT PRIMARY KEY, goal TEXT);",
    );
    let (evs, err, code) = run_in(
        &root,
        MODEL,
        "sel-load",
        vec![text(CACHED)],
        &["--interactive", "--resume"],
        "",
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
    assert_refused(&evs, &err, code, "goal-load-failed", "goal");
}

/// chela#765 (T-V2): `chela --version` is `chela <semver>+<sha>` — 7 hex characters or
/// `unknown`, never a bare semver — and the `process_start` event of a one-shot and of an
/// interactive run carry that same value.
#[test]
fn version_names_the_commit_and_process_start_agrees() {
    let out = Command::new(env!("CARGO_BIN_EXE_chela"))
        .arg("--version")
        .output()
        .expect("run chela --version");
    assert!(out.status.success(), "{out:?}");
    let line = String::from_utf8(out.stdout).expect("utf-8");
    let version = line
        .strip_suffix('\n')
        .and_then(|l| l.strip_prefix("chela "))
        .unwrap_or_else(|| panic!("want `chela <version>` on one line, got {line:?}"));
    let (semver, sha) = version
        .split_once('+')
        .unwrap_or_else(|| panic!("a bare semver does not name the commit: {version:?}"));
    let parts: Vec<&str> = semver.split('.').collect();
    assert!(
        parts.len() == 3
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())),
        "semver part: {version:?}"
    );
    let hex7 = sha.len() == 7
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    assert!(hex7 || sha == "unknown", "sha part: {version:?}");

    let (evs, err, _) = run("version-oneshot", vec![text(CACHED)], &["-p", "hi"], "");
    let (chat, chat_err, _) = run(
        "version-chat",
        vec![text(CACHED)],
        &["--interactive"],
        "hi\n",
    );
    for (evs, err) in [(evs, err), (chat, chat_err)] {
        let start = evs
            .iter()
            .find(|e| e["type"] == "process_start")
            .unwrap_or_else(|| panic!("no process_start: {evs:?}\nstderr:\n{err}"));
        assert_eq!(start["version"], version, "process_start vs --version");
    }
}

/// W3-F S5: one-shot startup metadata is a safe subset of the unchanged `/skills` output.
#[test]
fn one_shot_process_start_lists_public_skills_and_instruction_layers() {
    const DESCRIPTION: &str = "w3f-skill-description-canary";
    const INSTRUCTIONS: &str = "w3f-instruction-text-canary";
    const AGENT_BODY: &str = "t466-agent-body-canary";
    let sandbox = tempfile::tempdir().expect("create sandbox");
    let root = sandbox.path().canonicalize().expect("resolve sandbox");
    let cwd = root.join("cwd");
    for dir in [
        "home",
        "chela-home",
        "tmp",
        "cwd/.claude/commands/team",
        "cwd/.claude/skills/zebra",
    ] {
        std::fs::create_dir_all(root.join(dir)).expect("create fixture directory");
    }
    for file in [
        ".claude/commands/Bad Name.md",
        ".claude/commands/alpha.md",
        ".claude/commands/team/check.md",
        ".claude/skills/zebra/SKILL.md",
    ] {
        std::fs::write(
            cwd.join(file),
            format!("---\ndescription: {DESCRIPTION}\n---\nSkill body\n"),
        )
        .expect("write skill fixture");
    }
    std::fs::write(cwd.join("AGENTS.md"), INSTRUCTIONS).expect("write folder instructions");
    // chela#466: one project and one user agent definition, each with a body canary.
    for (dir, name) in [("cwd", "reviewer"), ("home", "helper")] {
        let dir = root.join(dir).join(".claude/agents");
        std::fs::create_dir_all(&dir).expect("create agents directory");
        std::fs::write(
            dir.join(format!("{name}.md")),
            format!("---\nname: {name}\ndescription: the {name} agent\n---\n{AGENT_BODY}\n"),
        )
        .expect("write agent fixture");
    }

    let (stdout, stderr, code) = run_prepared(
        &root,
        MODEL,
        "w3f-skills-text",
        vec![text(CACHED)],
        &["--interactive", "--output-format", "text"],
        "/skills\n",
    );
    assert_eq!(code, Some(0), "{stdout}\n{stderr}");
    let listing = format!("{stdout}\n{stderr}");
    let names: Vec<_> = listing
        .lines()
        .filter_map(|line| {
            line.trim_start()
                .strip_prefix('/')?
                .strip_suffix(DESCRIPTION)
                .map(str::trim_end)
        })
        .collect();
    assert_eq!(
        names,
        ["Bad Name", "alpha", "team:check", "zebra"],
        "{listing}"
    );

    // Project scope accepts only the cwd instructions, independent of ancestor files.
    let (stdout, stderr, code) = run_prepared(
        &root,
        MODEL,
        "w3f-skills-json",
        vec![text(CACHED)],
        &["--no-user-instructions", "-p", "hi"],
        "",
    );
    assert_eq!(code, Some(0), "{stdout}\n{stderr}");
    let start = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("stream-json event"))
        .find(|event| event["type"] == "process_start")
        .unwrap_or_else(|| panic!("missing process_start: {stdout}\n{stderr}"));
    assert_eq!(start["interactive"], false);
    assert_eq!(start["provider"], "anthropic");
    assert_eq!(start["cwd"], cwd.to_str().expect("UTF-8 cwd"));
    assert_eq!(start["skill_count"], names.len());
    assert_eq!(
        start["skills"],
        serde_json::json!([
            {"name": names[1], "source": "project_commands", "description": DESCRIPTION},
            {"name": names[2], "source": "project_commands", "description": DESCRIPTION},
            {"name": names[3], "source": "project_skills", "description": DESCRIPTION},
        ]),
        "expected the allowlisted /skills entries in order: {start}"
    );
    // chela#466: the definitions the `agent` tool can start, by name, with a fixed source word.
    let agents: Vec<_> = start["agents"]
        .as_array()
        .unwrap_or_else(|| panic!("no agents: {start}"))
        .iter()
        .map(|a| (a["name"].as_str().unwrap(), a["source"].as_str().unwrap()))
        .collect();
    assert_eq!(
        agents,
        [
            ("Explore", "built-in"),
            ("general-purpose", "built-in"),
            ("helper", "user"),
            ("reviewer", "project"),
        ],
        "{start}"
    );
    assert_eq!(start["agents"][3]["description"], "the reviewer agent");
    assert_eq!(
        start["agents"][3].as_object().map(serde_json::Map::len),
        Some(3),
        "name, description and source only: {start}"
    );
    // chela#480: the harness types `--policy allow-all` and no `--sandbox`.
    assert_eq!(start["policy"], "allow-all", "{start}");
    assert_eq!(start["confinement_active"], false, "{start}");
    assert_eq!(
        start["instructions"],
        serde_json::json!([
            {"kind": "claude", "loaded": false, "file_count": 0},
            {"kind": "codex", "loaded": false, "file_count": 0},
            {"kind": "chela", "loaded": false, "file_count": 0},
            {"kind": "folder", "loaded": true, "file_count": 1},
        ])
    );
    let wire = start.to_string();
    for private in ["Bad Name", AGENT_BODY, INSTRUCTIONS, ".claude", "AGENTS.md"] {
        assert!(!wire.contains(private), "leaked {private:?}: {wire}");
    }
}

/// 32 zero bytes, base64: a fixed session key; no frame is signed with it here.
const AUTH_INIT: &str =
    r#"{"type":"auth_init","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#;

/// chela#480: every event of a session that is given no input, so no provider is called:
/// plain `--interactive`, or the framed session when `framed`. Unlike [`run_raw`] it types no
/// `--policy` (only `args` can) and sets one credential variable, `credential`, or none.
fn idle_session(model: &str, credential: Option<&str>, framed: bool, args: &[&str]) -> Vec<Value> {
    idle_session_in(model, credential, framed, args, None, "cwd")
}

/// [`idle_session`] with one more variable, started in `folder` of the sandbox (`""` is its
/// root, which holds the home folders).
fn idle_session_in(
    model: &str,
    credential: Option<&str>,
    framed: bool,
    args: &[&str],
    variable: Option<(&str, &str)>,
    folder: &str,
) -> Vec<Value> {
    let sandbox = tempfile::tempdir().expect("create sandbox");
    let root = sandbox.path().canonicalize().expect("resolve sandbox");
    for sub in ["home", "chela-home", "tmp", "cwd"] {
        std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
    cmd.env_clear()
        .args(["--interactive", "--output-format", "stream-json"])
        .args(if framed {
            &["--input-format", "stream-json"][..]
        } else {
            &[]
        })
        .args(args)
        .current_dir(root.join(folder))
        .envs(variable)
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("chela-home"))
        .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
        .env("TMPDIR", root.join("tmp"))
        .env("CHELA_MODEL", model)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(name) = credential {
        cmd.env(name, "sk-mock-not-a-credential");
    }
    let mut child = cmd.spawn().expect("spawn chela");
    let mut pipe = child.stdin.take().expect("stdin");
    if framed {
        writeln!(pipe, "{AUTH_INIT}").expect("write auth_init");
    }
    drop(pipe);
    let out = child.wait_with_output().expect("wait chela");
    let events: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    assert!(
        events.iter().any(|e| e["type"] == "process_start"),
        "no process_start ({model}, {credential:?}, framed {framed}, {args:?}): {events:?}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    events
}

fn start_of(events: &[Value]) -> &Value {
    events
        .iter()
        .find(|e| e["type"] == "process_start")
        .expect("idle_session checked it")
}

/// A model whose credential is not one the policy default looks at (it is neither a stored
/// login nor an Anthropic variable), so the run starts with "no credentials".
const OTHER_MODEL: (&str, &str) = ("deepseek-chat", "DEEPSEEK_API_KEY");

/// chela#480: `policy` is the engine the run resolved, on both interactive emit sites: with no
/// `--policy` it is `headless` when a credential is present and `allow-all` when none is; a
/// typed `--policy` wins either way; a startup that failed says nothing.
#[test]
fn process_start_reports_the_policy_the_run_resolved() {
    let anthropic = (MODEL, "ANTHROPIC_API_KEY");
    for framed in [false, true] {
        for ((model, credential), args, want) in [
            (anthropic, &[][..], "headless"),
            (OTHER_MODEL, &[][..], "allow-all"),
            (anthropic, &["--policy", "allow-all"][..], "allow-all"),
            (OTHER_MODEL, &["--policy", "headless"][..], "headless"),
        ] {
            let events = idle_session(model, Some(credential), framed, args);
            assert_eq!(
                start_of(&events)["policy"],
                want,
                "{model} {args:?} framed {framed}: {events:?}"
            );
        }
    }
    // A framed session whose runtime never came up (no credential for the model) knows none
    // of the values and says none: a reader falls back to what it knows, as for an older chela.
    let events = idle_session(MODEL, None, true, &[]);
    let start = start_of(&events);
    for key in ["policy", "confinement_active", "agents"] {
        assert!(start.get(key).is_none(), "{key}: {start}");
    }
}

/// chela#480: `confinement_active` is the value the policy engine is given, not "a `--sandbox`
/// was typed". Host-independent: under `workspace-write` it is true exactly when the run did
/// not report that confinement is unavailable or was downgraded.
#[test]
fn process_start_reports_confinement_as_the_run_has_it() {
    let (model, credential) = OTHER_MODEL;
    for framed in [false, true] {
        for args in [&[][..], &["--sandbox", "danger-full-access"][..]] {
            let events = idle_session(model, Some(credential), framed, args);
            assert_eq!(
                start_of(&events)["confinement_active"],
                false,
                "{args:?} framed {framed}: {events:?}"
            );
        }
        let sandboxed = &["--sandbox", "workspace-write"];
        let events = idle_session(model, Some(credential), framed, sandboxed);
        let not_confined = events.iter().any(reports_no_confinement);
        assert_eq!(
            start_of(&events)["confinement_active"],
            !not_confined,
            "framed {framed}: {events:?}"
        );
        assert!(
            !not_confined || std::env::var_os("CHELA_REQUIRE_CONFINEMENT").is_none(),
            "CI requires confinement: {events:?}"
        );
        // The work folder holds the home folders: a confining host downgrades, another one
        // cannot confine. Either way the run is not confined and says so.
        let events = idle_session_in(model, Some(credential), framed, sandboxed, None, "");
        assert_eq!(
            start_of(&events)["confinement_active"],
            false,
            "framed {framed}: {events:?}"
        );
        assert!(events.iter().any(reports_no_confinement), "{events:?}");
    }
}

fn reports_no_confinement(event: &Value) -> bool {
    let codes = ["sandbox_unavailable", "sandbox_confinement_downgraded"];
    event["type"] == "error" && codes.contains(&event["code"].as_str().unwrap_or(""))
}

/// chela#480: `bash_override` is set exactly when a policy override names the rule that turns
/// commands off, the value the startup notice already uses; no other id sets it.
#[test]
fn process_start_reports_a_bash_override() {
    const ID: &str = "headless.bash-capability";
    let anthropic = Some("ANTHROPIC_API_KEY");
    for framed in [false, true] {
        for (value, want) in [
            (Some(ID), true),
            (Some("headless.other-rule"), false),
            (None, false),
        ] {
            let variable = value.map(|v| ("CHELA_POLICY_OVERRIDE", v));
            let events = idle_session_in(MODEL, anthropic, framed, &[], variable, "cwd");
            let start = start_of(&events);
            assert_eq!(
                start.get("bash_override").is_some(),
                want,
                "{value:?}: {start}"
            );
            assert_eq!(start["policy"], "headless", "{start}");
            // chela#510: credentials, no sandbox: commands are off unless the override names the rule.
            assert_eq!(
                start["bash"],
                if want { "unconfined" } else { "off" },
                "{value:?}: {start}"
            );
            assert!(!start.to_string().contains(ID), "{start}");
        }
    }
    // chela#510: with `--policy allow-all` there is no rule to turn commands off.
    let events = idle_session(MODEL, anthropic, false, &["--policy", "allow-all"]);
    assert_eq!(start_of(&events)["bash"], "unconfined", "{events:?}");
    // An `agent/` model is not offered the `agent` tool: no `agents`, the other keys stay.
    let events = idle_session("agent/claude-sonnet-5", anthropic, false, &[]);
    let start = start_of(&events);
    assert!(start.get("agents").is_none(), "{start}");
    assert_eq!(start["policy"], "headless", "{start}");
}

/// chela#510: under `--approval-channel` no override lifts the refusal, so `bash` is `off`
/// like the startup notice says. Linux only: the channel is refused elsewhere.
#[cfg(target_os = "linux")]
#[test]
fn process_start_bash_is_off_under_the_approval_channel_with_an_override() {
    let over = Some(("CHELA_POLICY_OVERRIDE", "headless.bash-capability"));
    let events = idle_session_in(
        MODEL,
        Some("ANTHROPIC_API_KEY"),
        true,
        &["--approval-channel"],
        over,
        "cwd",
    );
    let start = start_of(&events);
    assert_eq!(start["bash"], "off", "{start}");
    assert_eq!(start["bash_override"], true, "{start}");
}

/// chela#512: the child of an attended parent (`--approval-parent-tools`) runs under a gate that
/// refuses and applies no override, so its `bash` is `off` with an override too, not `unconfined`.
#[test]
fn process_start_bash_is_off_for_a_child_of_an_attended_parent_with_an_override() {
    let over = Some(("CHELA_POLICY_OVERRIDE", "headless.bash-capability"));
    let events = idle_session_in(
        MODEL,
        Some("ANTHROPIC_API_KEY"),
        true,
        &["--approval-parent-tools", ""],
        over,
        "cwd",
    );
    let start = start_of(&events);
    assert_eq!(start["bash"], "off", "{start}");
    // The startup notice takes the same decision: it never says commands run unconfined.
    for event in &events {
        if event["code"] == "bash_unavailable" {
            let message = event["message"].as_str().unwrap_or("");
            assert!(!message.contains("run unconfined"), "{message}");
        }
    }
}

/// chela#45: a name on `disabled_skills` in config.json is gone from the `process_start` skill
/// list, and the count no longer includes it.
#[test]
fn process_start_omits_a_disabled_skill() {
    let sandbox = tempfile::tempdir().expect("create sandbox");
    let root = sandbox.path().canonicalize().expect("resolve sandbox");
    for dir in ["home", "chela-home", "tmp", "cwd/.claude/commands"] {
        std::fs::create_dir_all(root.join(dir)).expect("create fixture directory");
    }
    for name in ["keep", "gone"] {
        std::fs::write(
            root.join(format!("cwd/.claude/commands/{name}.md")),
            "---\ndescription: d\n---\nbody\n",
        )
        .expect("write skill fixture");
    }
    std::fs::write(
        root.join("chela-home/config.json"),
        r#"{"disabled_skills":["gone"]}"#,
    )
    .expect("write config");
    let (stdout, stderr, code) = run_prepared(
        &root,
        MODEL,
        "t45-disabled",
        vec![text(CACHED)],
        &["-p", "hi"],
        "",
    );
    assert_eq!(code, Some(0), "{stdout}\n{stderr}");
    let wire = stdout
        .lines()
        .find(|line| line.contains("\"type\":\"process_start\""))
        .unwrap_or_else(|| panic!("missing process_start: {stdout}\n{stderr}"));
    let start: Value = serde_json::from_str(wire).expect("process_start");
    let names: Vec<&str> = start["skills"]
        .as_array()
        .expect("skills")
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["keep"], "{wire}");
    assert_eq!(start["skill_count"], 1, "{wire}");
}

/// chela#466: text from definition files, on the wire of a one-shot run. A name with a key shape
/// (the same patterns as for a description) is not listed; a description is one clean line, redacted
/// and at most 200 characters; no definition file path or body.
#[test]
fn process_start_names_and_descriptions_are_redacted_on_the_wire() {
    const KEY_SHAPED: &str = "sk-ant-api03-Q7wZk2LmN8pRt4VxY6bC1dF3gH5jK9sA0eU2iO4";
    let sandbox = tempfile::tempdir().expect("create sandbox");
    let root = sandbox.path().canonicalize().expect("resolve sandbox");
    let cwd = root.join("cwd");
    for dir in [
        "home",
        "chela-home",
        "tmp",
        "cwd/.claude/agents",
        "cwd/.claude/commands",
    ] {
        std::fs::create_dir_all(root.join(dir)).expect("create fixture directory");
    }
    let hostile = format!("reads \u{1b}[31m{KEY_SHAPED} then {}", "w".repeat(400));
    // Made-up names in two token formats pattern redaction does not know: a long run of
    // letters and digits keeps them out.
    let (hf, npm) = (
        format!("hf_{}", "b".repeat(34)),
        format!("npm_{}", "c".repeat(36)),
    );
    let agents = [
        ("a", KEY_SHAPED),
        ("c", "-x"),
        ("d", "a/b"),
        ("e", "fine"),
        ("f", &hf),
        ("g", &npm),
    ];
    for (file, name) in agents {
        std::fs::write(
            cwd.join(format!(".claude/agents/{file}.md")),
            format!("---\nname: {name}\ndescription: {hostile}\n---\nt466-body\n"),
        )
        .expect("write agent fixture");
    }
    for name in [KEY_SHAPED, "fine", &hf, &npm] {
        std::fs::write(
            cwd.join(format!(".claude/commands/{}.md", name.to_lowercase())),
            format!("---\ndescription: {hostile}\n---\nt466-body\n"),
        )
        .expect("write skill fixture");
    }
    let (stdout, stderr, code) = run_prepared(
        &root,
        MODEL,
        "t466-wire",
        vec![text(CACHED)],
        &["-p", "hi"],
        "",
    );
    assert_eq!(code, Some(0), "{stdout}\n{stderr}");
    let wire = stdout
        .lines()
        .find(|line| line.contains("\"type\":\"process_start\""))
        .unwrap_or_else(|| panic!("missing process_start: {stdout}\n{stderr}"));
    let start: Value = serde_json::from_str(wire).expect("process_start");
    let names = |key: &str| -> Vec<String> {
        let rows = start[key]
            .as_array()
            .unwrap_or_else(|| panic!("no {key}: {wire}"));
        rows.iter()
            .map(|row| row["name"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(
        names("agents"),
        ["Explore", "fine", "general-purpose"],
        "{wire}"
    );
    assert_eq!(names("skills"), ["fine"], "{wire}");
    assert_eq!(
        start["skill_count"], 4,
        "the count is of every skill found: {wire}"
    );
    for row in [&start["agents"][1], &start["skills"][0]] {
        let description = row["description"].as_str().expect("description");
        assert!(
            description.starts_with("reads [31m[REDACTED:"),
            "{description}"
        );
        assert!(description.chars().count() <= 200, "{description}");
        assert!(description.ends_with('w'), "{description}");
    }
    let lower = KEY_SHAPED.to_lowercase();
    for private in [&hf, &npm] {
        assert!(
            !wire.contains(private.as_str()),
            "leaked {private:?}: {wire}"
        );
    }
    for private in [&lower, KEY_SHAPED, "\\u001b", "t466-body", ".claude", ".md"] {
        assert!(!wire.contains(private), "leaked {private:?}: {wire}");
    }
}

/// chela#65: `process_start` names the connectors this session is configured to use, and nothing else.
fn process_start_of(config: &str, tag: &str, extra: &[&str]) -> (Value, String) {
    let root = std::env::temp_dir().join(format!("chela-65-{tag}-{}", std::process::id()));
    let mut args = vec!["-p", "hi"];
    args.extend_from_slice(extra);
    let (stdout, stderr, code) = run_raw(
        &root,
        Some(config),
        MODEL,
        tag,
        vec![text(CACHED)],
        &args,
        "",
    );
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(code, Some(0), "{stdout}\n{stderr}");
    let line = stdout
        .lines()
        .find(|line| line.contains("\"type\":\"process_start\""))
        .unwrap_or_else(|| panic!("missing process_start: {stdout}\n{stderr}"));
    (
        serde_json::from_str(line).expect("process_start"),
        line.to_string(),
    )
}

#[test]
fn process_start_names_loaded_mcp_servers_without_paths_or_secrets() {
    let config = serde_json::json!({"mcp_servers": {
        "zeta": {"command": "/CANARY-bin/CANARY-cmd", "args": ["CANARY-arg"],
                 "env": {"CANARY-KEY": "CANARY-ENV"}, "cwd": "/CANARY-cwd"},
        "alpha": {"url": "http://127.0.0.1:9/CANARY-path?k=CANARY-query",
                  "auth_token": "CANARY-TOK", "timeout_secs": 1},
        "Bad Name": {"command": "/CANARY-bad"},
        "off": {"command": "/CANARY-off", "autoload": false}
    }})
    .to_string();
    let (start, wire) = process_start_of(&config, "mcp-names", &[]);
    assert_eq!(
        start["mcp_servers"],
        serde_json::json!(["alpha", "zeta"]),
        "{wire}"
    );
    assert_eq!(start["mcp_servers_unlisted"], 1, "{wire}");
    for private in ["CANARY", "/CANARY", "127.0.0.1", "Bad Name", "off\""] {
        assert!(!wire.contains(private), "leaked {private:?}: {wire}");
    }
}

/// chela#466: `agents` lists what the `agent` tool can start, so it is absent when that tool
/// is not offered (`--tools` narrows the set, one-shot only), and present on the two
/// interactive emit sites as on the one-shot one.
#[test]
fn process_start_lists_agents_only_when_the_agent_tool_is_offered() {
    let (model, credential) = OTHER_MODEL;
    for framed in [false, true] {
        let events = idle_session(model, Some(credential), framed, &[]);
        let start = start_of(&events);
        assert_eq!(start["agents"][0]["name"], "Explore", "{start}");
        assert_eq!(start["agents"][0]["source"], "built-in", "{start}");
    }
    let (start, wire) = process_start_of("{}", "agents-offered", &[]);
    assert_eq!(start["agents"][0]["name"], "Explore", "{wire}");
    let (start, wire) = process_start_of("{}", "agents-tools", &["--tools", "read_file"]);
    assert!(start.get("agents").is_none(), "{wire}");
    assert_eq!(start["policy"], "allow-all", "{wire}");
}

#[test]
fn process_start_omits_mcp_servers_when_none_are_loaded() {
    let (start, wire) = process_start_of("{}", "mcp-none", &[]);
    assert!(start.get("mcp_servers").is_none(), "{wire}");
    assert!(start.get("mcp_servers_unlisted").is_none(), "{wire}");
    assert_eq!(start["mcp_server_count"], 0);
}

#[test]
fn process_start_includes_memory_servers_admitted_by_recall() {
    let config = serde_json::json!({
        "mcp_servers": {
            "mem": {"command": "/CANARY-mem", "autoload": false},
            "files": {"command": "/CANARY-files"}
        },
        "memory_servers": {"mem": {"recall_tool": "r", "learn_tool": "l"}}
    })
    .to_string();
    // `--mcp none` loads no ordinary connector; `--recall mem` admits the memory one.
    let (start, wire) =
        process_start_of(&config, "mcp-memory", &["--mcp", "none", "--recall", "mem"]);
    assert_eq!(start["mcp_servers"], serde_json::json!(["mem"]), "{wire}");
    assert!(!wire.contains("CANARY"), "{wire}");
}

#[test]
fn one_shot_skips_malformed_global_instruction_layers() {
    const CANARY: &str = "w3f-private-instruction-text";
    let sandbox = tempfile::tempdir().expect("create sandbox");
    let root = sandbox.path().canonicalize().expect("resolve sandbox");
    for dir in ["home/.codex", "chela-home", "tmp", "cwd"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    let malformed = [CANARY.as_bytes(), &[0xff]].concat();
    for file in ["home/.codex/AGENTS.md", "chela-home/instructions.md"] {
        std::fs::write(root.join(file), &malformed).unwrap();
    }

    let (stdout, stderr, code) = run_prepared(
        &root,
        MODEL,
        "w3f-malformed-globals",
        vec![text(CACHED)],
        &["-p", "hi"],
        "",
    );
    assert_eq!(code, Some(0), "{stdout}\n{stderr}");
    let start = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("stream-json event"))
        .find(|event| event["type"] == "process_start")
        .expect("process_start");
    let layers = start["instructions"]
        .as_array()
        .expect("instruction layers");
    for kind in ["codex", "chela"] {
        let layer = layers.iter().find(|layer| layer["kind"] == kind).unwrap();
        assert_eq!(layer["loaded"], false);
        assert_eq!(layer["file_count"], 0);
        let warning = format!("[prompt] WARNING: skipping unreadable {kind} global instructions");
        assert_eq!(
            stderr.lines().filter(|line| *line == warning).count(),
            1,
            "{stderr}"
        );
    }
    assert!(!stdout.contains(CANARY) && !stderr.contains(CANARY));
}

/// The saved spend of the session a run in `root` left behind.
fn saved_spend(root: &std::path::Path) -> chela_context::Spend {
    let cwd = root.join("cwd");
    let store = [cwd.clone(), cwd.canonicalize().unwrap()]
        .iter()
        .find_map(|cwd| {
            let db = root.join("chela-home/sessions.db");
            chela_context::SessionStore::resume_latest(&db, &cwd.to_string_lossy()).unwrap()
        })
        .expect("the session row");
    let state = store.load_runtime_state().expect("load");
    state.spend.expect("saved spend")
}

/// chela#1003 (T-C1): a response whose `message_start` names another priced model than the
/// one requested is tagged and priced at the model it names — in every `provider_usage` line,
/// the turn, task and process closes, the worker result, the saved spend, and the spend a
/// resumed session adds to.
#[test]
fn a_call_is_priced_at_the_model_its_response_names() {
    const REQUESTED: &str = "claude-haiku-5-5";
    const SERVED: &str = "claude-opus-5";
    let by_served =
        |body: String| body.replace("\"model\":\"mock\"", "\"model\":\"claude-opus-5\"");
    let root = std::env::temp_dir().join(format!("chela-1003-served-{}", std::process::id()));
    let (dir, path) = result_dir("served-model");
    let script = vec![by_served(tool_call()), by_served(text(CACHED))];
    let one_shot = ["-p", "run echo usage", "--result", &path];
    let (evs, err, code) = run_in(&root, REQUESTED, "served-model", script, &one_shot, "");
    let written = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(0), "stderr:\n{err}");

    // Every close is the SERVED model's price of the usage it logs (`check_log_as`).
    let calls = check_log_as(SERVED, &evs);
    assert_eq!(calls.len(), 2, "{calls:?}\nstderr:\n{err}");
    for call in &calls {
        assert_eq!(
            call["model"], SERVED,
            "the call names its serving model: {call}"
        );
    }
    let end = evs
        .iter()
        .find(|e| e["type"] == "process_end")
        .expect("process_end");
    let total = end["total_cost_usd"].as_f64().expect("priced process");
    assert!(close(total, priced(SERVED, &end["usage"])), "{end}");
    assert!(
        !close(total, priced(REQUESTED, &end["usage"])),
        "the two models must differ in price"
    );
    let task = evs
        .iter()
        .find(|e| e["type"] == "task_end")
        .expect("task_end");
    assert!(
        close(task["cost_usd"].as_f64().expect("priced task"), total),
        "{task}"
    );

    let result: Value = serde_json::from_str(&written).expect("worker result");
    let result_usd = result["cost"]["usd"].as_f64();
    assert!(
        result_usd.is_some_and(|usd| close(usd, total)),
        "{}",
        result["cost"]
    );

    let spend = saved_spend(&root);
    assert!(
        spend.known_usd().is_some_and(|usd| close(usd, total)),
        "{spend:?}"
    );
    assert_eq!(spend.calls, 2, "{spend:?}");

    // A resumed session keeps that spend and adds the next call at its own serving model.
    let resume = ["--interactive", "--resume"];
    let script = vec![by_served(text(CACHED))];
    let (evs, err, code) = run_in(&root, REQUESTED, "served-model", script, &resume, "again\n");
    assert_eq!(code, Some(0), "stderr:\n{err}");
    let call = evs.iter().find(|e| e["type"] == "provider_usage");
    let call = call.unwrap_or_else(|| panic!("no call on resume: {evs:?}\nstderr:\n{err}"));
    assert_eq!(call["model"], SERVED, "{call}");
    let resumed = saved_spend(&root);
    let _ = std::fs::remove_dir_all(&root);
    let want = total + priced(SERVED, call);
    assert!(
        resumed.known_usd().is_some_and(|usd| close(usd, want)),
        "{resumed:?} vs {want}"
    );
    assert_eq!(resumed.calls, 3, "{resumed:?}");
}

/// chela#1003: a result-only `agent/` turn (its one `assistant` frame is the CLI's own
/// `<synthetic>` text, no model call's) whose `result` carries `usage` and the SDK's
/// `modelUsage` entries (`entries`, the object's body).
fn result_only(usage: &str, entries: &str) -> String {
    format!(
        r#"echo '{{"type":"assistant","message":{{"model":"<synthetic>","content":[{{"type":"text","text":"QA"}}]}}}}'; echo '{{"type":"result","session_id":"qa","is_error":false,"subtype":"success","result":"QA","usage":{usage},"modelUsage":{{{entries}}}}}'"#
    )
}

/// One `modelUsage` entry in the SDK's camelCase shape.
fn model_usage(model: &str, input: u32, output: u32) -> String {
    format!(
        r#""{model}":{{"inputTokens":{input},"outputTokens":{output},"cacheReadInputTokens":0,"cacheCreationInputTokens":0,"costUSD":9.99}}"#
    )
}

fn nano(model: &str, input: u32, output: u32) -> i64 {
    let usage = serde_json::json!({ KEYS[0]: input, KEYS[1]: output, KEYS[2]: 0, KEYS[3]: 0 });
    (priced(model, &usage) * 1e9).round() as i64
}

/// chela#1003 T-C2: a result-only turn whose `modelUsage` names one model other than the
/// requested Haiku is one call priced and tagged at that model at every level.
#[test]
fn agent_result_only_turn_is_priced_at_the_one_model_usage_model() {
    let usage = r#"{"input_tokens":10000,"output_tokens":2000}"#;
    let frames = result_only(usage, &model_usage("claude-opus-4-10", 10000, 2000));
    let want = Some(nano("claude-opus-4-10", 10000, 2000));
    assert_ne!(want, Some(nano("claude-haiku-5-5", 10000, 2000)));
    let (levels, err) = stream_levels("result-one-model", &frames);
    assert_eq!(
        levels,
        (
            vec![("agent/claude-opus-4-10".to_string(), 2000)],
            (1, 0, want),
            (1, 0, want),
            (want, 0),
            (want, 1, 0),
            (want, 1, 0),
        ),
        "stderr:\n{err}"
    );
}

/// chela#1003 T-C3: with two `modelUsage` models that each carry their own counts, each
/// model's usage is priced at its own rate and the turn costs the sum; once an entry lacks
/// its counts the split is unknown and the turn is one usage-missing call, never a price.
#[test]
fn agent_result_only_turn_with_several_models_sums_or_is_usage_missing() {
    let usage = r#"{"input_tokens":30000,"output_tokens":3000}"#;
    let (opus, sonnet) = ("claude-opus-4-10", "claude-sonnet-5-5");
    let both = [
        model_usage(opus, 10000, 2000),
        model_usage(sonnet, 20000, 1000),
    ]
    .join(",");
    let want = Some(nano(opus, 10000, 2000) + nano(sonnet, 20000, 1000));
    let (levels, err) = stream_levels("result-two-models", &result_only(usage, &both));
    assert_eq!(
        levels,
        (
            vec![
                (format!("agent/{opus}"), 2000),
                (format!("agent/{sonnet}"), 1000),
            ],
            (2, 0, want),
            (2, 0, want),
            (want, 0),
            (want, 2, 0),
            (want, 2, 0),
        ),
        "stderr:\n{err}"
    );

    let bare = format!(
        r#"{},"{sonnet}":{{"costUSD":0.1}}"#,
        model_usage(opus, 10000, 2000)
    );
    let (levels, err) = stream_levels("result-bare-entry", &result_only(usage, &bare));
    assert_eq!(
        levels,
        (
            vec![(SDK_HAIKU.to_string(), 0)],
            (1, 1, None),
            (1, 1, None),
            (None, 1),
            (None, 1, 1),
            (Some(0), 1, 1),
        ),
        "stderr:\n{err}"
    );
}

/// chela#1374: a fake `claude` that records each user frame it is handed (one JSON line per
/// frame) to `log`, and answers every turn with one assistant message + a result so the
/// `agent/` turn completes and advances the replay high-water mark.
fn write_recording_claude(dir: &std::path::Path, log: &std::path::Path) -> std::path::PathBuf {
    let script = r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    *'"type":"control_request"'*) echo '{"type":"control_response","success":true}' ;;
    *'"type":"user"'*) printf '%s\n' "$line" >> __LOG__; echo '{"type":"assistant","message":{"id":"a1","model":"claude-sonnet-5-5","content":[{"type":"text","text":"agent reply"}]}}'; echo '{"type":"result","session_id":"qa","num_turns":1}' ;;
  esac
done
"#
    .replace("__LOG__", &format!("'{}'", log.display()));
    let path = dir.join("claude");
    exec_support::write_executable(&path, script);
    path
}

/// chela#1374: switching to a direct model and back — plus a live consecutive agent turn —
/// must hand the respawned subprocess the turns it never saw, exactly once. Fails on main,
/// where the switch-back frame carries only `three`.
#[test]
fn agent_switch_back_replays_unseen_turns_without_double_replay() {
    let root = std::env::temp_dir().join(format!("chela-1374-switch-{}", std::process::id()));
    let fake_dir = std::env::temp_dir().join(format!("chela-1374-fake-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&fake_dir);
    std::fs::create_dir_all(&fake_dir).expect("fake dir");
    let log = fake_dir.join("frames.log");
    let fake = write_recording_claude(&fake_dir, &log);
    CLAUDE_BIN.with(|b| *b.borrow_mut() = Some(fake));

    // End on EOF, not /exit: since chela#1349 an /exit read while a turn runs skips the
    // queued lines, and EOF arrives in order after them (W2-A fix 2).
    let stdin = "one\n/model claude-sonnet-5-5\ntwo\n/model agent/claude-sonnet-5-5\nthree\nfour\n";
    let (evs, err, code) = run_in(
        &root,
        "agent/claude-sonnet-5-5",
        "replay",
        vec![text("")],
        &[
            "--interactive",
            "--fallback",
            "claude-sonnet-5-5",
            "--output-format",
            "stream-json",
        ],
        stdin,
    );
    CLAUDE_BIN.with(|b| *b.borrow_mut() = None);
    let log_text = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&fake_dir);

    assert_eq!(code, Some(0), "stderr:\n{err}\nevents:\n{evs:?}");
    let frames: Vec<String> = log_text
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter_map(|v| {
            v.pointer("/message/content")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect();
    assert_eq!(
        frames.len(),
        3,
        "agent user frames: {frames:?}\nstderr:\n{err}"
    );
    assert_eq!(frames[0], "one", "first agent turn must be unchanged");
    // Switch-back: one, the direct turn's two (and both answers), then three — the exact
    // frame, so a reordering, a dropped answer or a second block cannot pass.
    assert_eq!(
        frames[1],
        "<prior_conversation>\n\
         User:\n  one\n\n\
         Assistant:\n  agent reply\n\n\
         User:\n  two\n\n\
         Assistant:\n  done\n\
         </prior_conversation>\n\n\
         three",
        "switch-back frame lacks the exact replay block"
    );
    // A live consecutive turn must not replay the subprocess's own last exchange.
    assert_eq!(
        frames[2], "four",
        "live turn replayed context: {}",
        frames[2]
    );
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
