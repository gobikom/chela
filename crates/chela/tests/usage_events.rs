//! chela#758: per-call token usage in the events log, driven through the real binary against
//! a loopback Anthropic mock. The invariant: every cost in the log is recomputable from token
//! counts in the same log, and a missing count is marked missing, never a synthesized 0.
//! `check_log` asserts, for every turn/task/process close, that its `usage` is the sum of the
//! `provider_usage` lines inside it and that its cost is the pricing function applied to those
//! sums (turns) or the sum of its turns' costs (tasks, process).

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

/// Runs chela against a loopback mock answering the i-th request with `script[i]` (the last
/// repeats), in a fresh sandbox under the OS temp dir; returns the events, stderr and exit code.
fn run(
    tag: &str,
    script: Vec<String>,
    args: &[&str],
    stdin: &str,
) -> (Vec<Value>, String, Option<i32>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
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
            let body = &script[i.min(script.len() - 1)];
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
    let root = std::env::temp_dir().join(format!("chela-758-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for sub in ["home", "chela-home", "tmp", "cwd"] {
        std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
    let log_canary = tag == "gh-canary";
    cmd.env_clear();
    if log_canary {
        cmd.env("CHELA_EVENT_LOG", "1");
    }
    let mut child = cmd
        .args(["--output-format", "stream-json", "--policy", "allow-all"])
        .args(args)
        .current_dir(root.join("cwd"))
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("chela-home"))
        .env("TMPDIR", root.join("tmp"))
        .env("CHELA_MODEL", MODEL)
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .env("ANTHROPIC_BASE_URL", url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn chela");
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
    let _ = std::fs::remove_dir_all(&root);
    let evs = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    (
        evs,
        String::from_utf8_lossy(&out.stderr).into_owned(),
        out.status.code(),
    )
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
fn priced(usage: &Value) -> f64 {
    let n = |k: &str| u32::try_from(usage[k].as_u64().expect(k)).expect("fits u32");
    let tokens = chela_context::TokenUsage {
        input_tokens: n(KEYS[0]),
        output_tokens: n(KEYS[1]),
        cache_creation_input_tokens: n(KEYS[2]),
        cache_read_input_tokens: n(KEYS[3]),
    };
    let pricing = chela_context::pricing_for_model(MODEL).expect("priced model");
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
    let (mut turn, mut task, mut process) = (Sums::default(), Sums::default(), Sums::default());
    let (mut task_cost, mut process_cost) = (0.0, 0.0);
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
                if turn[4] == turn[5] {
                    assert!(
                        e.get("cost_usd").is_none(),
                        "nothing counted → no cost, not 0: {e}"
                    );
                } else {
                    let cost = e["cost_usd"].as_f64().expect("priced turn has cost_usd");
                    assert!(
                        close(cost, priced(&e["usage"])),
                        "turn cost = pricing(usage): {e}"
                    );
                    task_cost += cost;
                    process_cost += cost;
                }
                add(&mut task, turn);
                add(&mut process, std::mem::take(&mut turn));
            }
            "task_end" => {
                assert_logged(&e["usage"], task, "task_end");
                let cost = e["cost_usd"].as_f64().expect("cost_usd");
                assert!(close(cost, task_cost), "task cost = sum of turn costs: {e}");
                (task, task_cost) = (Sums::default(), 0.0);
            }
            "process_end" => {
                assert_logged(&e["usage"], process, "process_end");
                let cost = e["total_cost_usd"].as_f64().expect("total_cost_usd");
                assert!(close(cost, process_cost), "process = sum of turns: {e}");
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
