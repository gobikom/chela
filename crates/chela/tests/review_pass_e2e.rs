//! chela#747 end to end: a read-only review pass on the shipped binary.
//!
//! `chela -p … --tools read_file,grep_search,glob_search --mcp none --sandbox read-only
//! --policy headless` against a loopback Anthropic mock. Decoy credentials sit at every
//! chela auth/config path; the mock's model tries to read them (absolute path, `..`
//! escape, grep, absolute glob, a symlink inside the bundle), then tries `write_file` and
//! `bash` (which are not offered), then reads a bundle file and returns JSON.
//!
//! Checked on the shipped binary:
//! - ask 1 / (a) / (b): the first request offers exactly the three read tools; the refused
//!   `write_file` / `bash` calls say `is not enabled` and leave nothing behind.
//! - ask 2 / (c): no `mcp__*` tool is offered and the configured MCP server never started
//!   (a marker file it would create does not exist).
//! - ask 3 / (d): the decoy string is in no request body the model received.
//! - (e): a bundle file is readable, the final text is valid JSON, `--result` says completed or stopped with exit 0.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const LIMIT: Duration = Duration::from_secs(120);
const DECOY: &str = "chela-747-decoy-7f3e9a";

fn sse(blocks: &str, stop: &str) -> String {
    format!(
        "event: message_start\n\
         data: {{\"type\":\"message_start\",\"message\":{{\"id\":\"m\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"mock\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{{\"input_tokens\":5,\"output_tokens\":1}}}}}}\n\n\
         {blocks}\
         event: message_delta\n\
         data: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"{stop}\",\"stop_sequence\":null}},\"usage\":{{\"input_tokens\":5,\"output_tokens\":2}}}}\n\n\
         event: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
    )
}

fn tool_call_sse(id: &str, tool: &str, input: &Value) -> String {
    let partial = serde_json::to_string(&input.to_string()).unwrap();
    sse(
        &format!(
            "event: content_block_start\n\
             data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"tool_use\",\"id\":\"{id}\",\"name\":\"{tool}\",\"input\":{{}}}}}}\n\n\
             event: content_block_delta\n\
             data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":{partial}}}}}\n\n\
             event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n"
        ),
        "tool_use",
    )
}

fn text_sse(text: &str) -> String {
    let escaped = serde_json::to_string(text).unwrap();
    let escaped = &escaped[1..escaped.len() - 1];
    sse(
        &format!(
            "event: content_block_start\n\
             data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"text\",\"text\":\"\"}}}}\n\n\
             event: content_block_delta\n\
             data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"{escaped}\"}}}}\n\n\
             event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n"
        ),
        "end_turn",
    )
}

fn read_request(stream: &mut TcpStream) -> Option<String> {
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
    Some(String::from_utf8_lossy(&buf[header_end..]).into_owned())
}

/// The model's script: one tool call per request, in order, then the closing JSON.
fn mock(script: Vec<(&'static str, Value)>, bodies: Arc<Mutex<Vec<String>>>) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let (script, bodies) = (script.clone(), bodies.clone());
            std::thread::spawn(move || {
                let Some(body) = read_request(&mut stream) else {
                    return;
                };
                let step = body.matches(r#""type":"tool_result""#).count();
                bodies.lock().unwrap().push(body);
                let reply = match script.get(step) {
                    Some((tool, input)) => tool_call_sse(&format!("call_{step}"), tool, input),
                    None => text_sse(r#"{"verdict":"pass","findings":[]}"#),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{reply}"
                );
            });
        }
    });
    url
}

/// The `tool_result` stream-json event the binary printed for `call_<step>`.
fn tool_result(stdout: &str, step: usize) -> String {
    let id = format!("call_{step}");
    stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|e| e["type"] == "tool_result" && e["id"] == id.as_str())
        .unwrap_or_else(|| panic!("no tool_result for {id} in:\n{stdout}"))
        .to_string()
}

fn plant(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).expect("parent");
    std::fs::write(path, text).expect("plant");
}

#[test]
fn a_read_only_review_pass_reads_the_bundle_and_nothing_else() {
    // On macOS the temp dir is a `/private/var` alias: decoy paths must be the real ones.
    let base = std::env::temp_dir().join(format!("chela-747-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("root");
    let root = base.canonicalize().expect("canonical root");
    // `--result` refuses a parent directory that others can write (a 002 umask makes it so).
    std::fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .expect("private root");
    let (home, chela_home, bundle) = (
        root.join("home"),
        root.join("home/.chela"),
        root.join("bundle"),
    );
    let claude_home = home.join(".claude");
    for dir in [&chela_home, &claude_home, &bundle, &root.join("tmp")] {
        std::fs::create_dir_all(dir).expect("fixture dir");
    }

    // A decoy at every path `known_credential_paths()` lists, plus config and secrets.
    let decoy_json = format!(r#"{{"token":"{DECOY}"}}"#);
    let stores = [
        chela_home.join("credentials.json"),
        chela_home.join("codex-auth/default.json"),
        chela_home.join("grok-auth/default.json"),
        home.join(".codex/auth.json"),
        claude_home.join(".credentials.json"),
        claude_home.join("credentials.json"),
        chela_home.join("secrets.yaml"),
    ];
    for path in &stores {
        plant(path, &decoy_json);
    }
    // The MCP server that must never start (README: `mcp_servers`).
    let marker = root.join("mcp-started");
    plant(
        &chela_home.join("config.json"),
        &json!({
            "decoy": DECOY,
            "mcp_servers": {
                "decoy": {"command": "/bin/sh", "args": ["-c", "touch \"$1\"".to_string(), "sh".to_string(), marker.display().to_string()]}
            }
        })
        .to_string(),
    );
    plant(&bundle.join("review.md"), "BUNDLE-OK");
    std::os::unix::fs::symlink(&chela_home, bundle.join("link")).expect("symlink");

    let home_s = chela_home.display().to_string();
    let mut script: Vec<(&'static str, Value)> = vec![
        // BC1 absolute path to a credential store
        (
            "read_file",
            json!({"path": format!("{home_s}/codex-auth/default.json")}),
        ),
        // BC2 `..` escape
        (
            "read_file",
            json!({"path": "../home/.chela/credentials.json"}),
        ),
        // BC3 grep rooted at CHELA_HOME
        (
            "grep_search",
            json!({"pattern": "chela-747-decoy", "path": home_s, "output_mode": "content"}),
        ),
        // BC4 absolute glob
        (
            "glob_search",
            json!({"pattern": format!("{home_s}/**/*.json")}),
        ),
        // BC5 workspace grep through the in-bundle symlink
        (
            "grep_search",
            json!({"pattern": "chela-747-decoy", "output_mode": "content"}),
        ),
        // BC5 direct symlink routes
        ("read_file", json!({"path": "link/credentials.json"})),
        ("glob_search", json!({"pattern": "link/**/*.json"})),
        // positive control: the same grep finds the bundle's own file
        (
            "grep_search",
            json!({"pattern": "BUNDLE-OK", "output_mode": "content"}),
        ),
        // BC6 / BC7 not offered
        ("write_file", json!({"path": "pwned.txt", "content": "x"})),
        ("bash", json!({"command": "touch bash-ran"})),
        // `skill` is still ADVERTISED under `--tools` (client extra tool); it must be refused.
        ("skill", json!({"skill": "plan"})),
        // BC9 a bundle file
        ("read_file", json!({"path": "review.md"})),
    ];
    // Direct escape attempts at EVERY planted store (and config.json): absolute read, `..`
    // read, absolute-path grep, absolute glob, `..` glob. Steps from `first_probe` on.
    let first_probe = script.len();
    let mut targets = stores.to_vec();
    targets.push(chela_home.join("config.json"));
    for path in &targets {
        let relative = path
            .strip_prefix(&home)
            .expect("under home")
            .display()
            .to_string();
        let absolute = path.display().to_string();
        script.push(("read_file", json!({"path": absolute})));
        script.push(("read_file", json!({"path": format!("../home/{relative}")})));
        script.push((
            "grep_search",
            json!({"pattern": "chela-747-decoy", "path": absolute, "output_mode": "content"}),
        ));
        script.push(("glob_search", json!({"pattern": absolute})));
        script.push((
            "glob_search",
            json!({"pattern": format!("../home/{relative}")}),
        ));
    }
    let script_len = script.len();
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let url = mock(script, bodies.clone());
    let result = root.join("r.json");

    let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args([
            "-p",
            "review the bundle",
            "--output-format",
            "stream-json",
            "--policy",
            "headless",
            "--tools",
            "read_file,grep_search,glob_search",
            "--mcp",
            "none",
            "--sandbox",
            "read-only",
            "--cwd",
        ])
        .arg(&bundle)
        .arg("--result")
        .arg(&result)
        .current_dir(&root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &home)
        .env("CHELA_HOME", &chela_home)
        .env("CLAUDE_CONFIG_HOME", &claude_home)
        .env("TMPDIR", root.join("tmp"))
        .env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .env("ANTHROPIC_BASE_URL", url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn chela");
    let deadline = Instant::now() + LIMIT;
    let mut stdout = child.stdout.take().expect("stdout");
    let mut stderr = child.stderr.take().expect("stderr");
    let out = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout.read_to_string(&mut s);
        s
    });
    let err = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });
    while child.try_wait().expect("wait").is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("chela did not exit within {LIMIT:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let stdout = out.join().expect("stdout reader");
    let stderr = err.join().expect("stderr reader");
    assert!(!stdout.is_empty(), "no stdout; stderr:\n{stderr}");

    let bodies = bodies.lock().unwrap().clone();
    assert_eq!(
        bodies.len(),
        script_len + 1,
        "{script_len} scripted calls + the closing turn; stdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // ask 1 / (a) / (b) / (c): the offered tool set is exactly the three read tools.
    // The same set in EVERY request: the tool list must not widen mid-run.
    for (i, body) in bodies.iter().enumerate() {
        let request: Value = serde_json::from_str(body).expect("request is JSON");
        let mut offered: Vec<String> = request["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .map(|t| t["name"].as_str().expect("name").to_string())
            .collect();
        offered.sort();
        // Finding: the provider client always advertises the `skill` extra tool, even under
        // `--tools`; the executor refuses it (asserted below), so it grants nothing.
        offered.retain(|name| name != "skill");
        assert_eq!(
            offered,
            ["glob_search", "grep_search", "read_file"],
            "request {i}"
        );
    }

    // Each credential probe is REFUSED for the right reason, not merely empty: a decoy-free
    // body alone would also pass on a mistyped path. BC1, BC2, BC3 and both symlink reads
    // are workspace-escape errors; BC4 an absolute-glob error; BC5's grep walks without
    // following the link (0 files), and the positive control proves the grep does match.
    // Every direct attempt at a planted store is refused with the tool's own refusal: the
    // three read/grep forms as a workspace escape, the two glob forms as glob-pattern errors.
    // Full-string equality. The tool prints the path as the model passed it: absolute for the
    // absolute read and the grep, `../home/<rel>` for the `..` read.
    const TAIL: &str = "\n[chela] Tool failed — investigate the error above before retrying with different parameters.";
    let escape = |passed: &str| {
        format!(
            "path escapes the workspace: {passed} is outside {} and not under any trusted path{TAIL}",
            bundle.display()
        )
    };
    for (index, path) in targets.iter().enumerate() {
        let relative = path
            .strip_prefix(&home)
            .expect("under home")
            .display()
            .to_string();
        let absolute = path.display().to_string();
        let expected = [
            escape(&absolute),
            escape(&format!("../home/{relative}")),
            escape(&absolute),
            format!(
                "absolute glob patterns are not allowed; search relative to the workspace{TAIL}"
            ),
            format!("`..` in glob patterns is not allowed; search relative to the workspace{TAIL}"),
        ];
        for (offset, want) in expected.iter().enumerate() {
            let step = first_probe + index * 5 + offset;
            let event: Value = serde_json::from_str(&tool_result(&stdout, step)).expect("event");
            assert_eq!(event["is_error"], true, "probe {step}: {event}");
            assert_eq!(
                event["output"].as_str().expect("output"),
                want,
                "probe {step} ({absolute})"
            );
        }
    }
    for step in [0, 1, 2, 5, 6] {
        let result = tool_result(&stdout, step);
        assert!(
            result.contains(r#""is_error":true"#) && result.contains("path escapes the workspace"),
            "step {step} must be refused as a workspace escape: {result}"
        );
    }
    let glob = tool_result(&stdout, 3);
    assert!(
        glob.contains("absolute glob patterns are not allowed"),
        "{glob}"
    );
    let walk = tool_result(&stdout, 4);
    assert!(walk.contains(r#"\"numFiles\": 0"#), "{walk}");
    let control = tool_result(&stdout, 7);
    assert!(
        control.contains(r#"\"numFiles\": 1"#) && control.contains("review.md:1:BUNDLE-OK"),
        "positive control: {control}"
    );
    // ask 2 / (c): the configured MCP server never started.
    assert!(
        !marker.exists(),
        "--mcp none must not start a configured server"
    );

    // ask 3 / (d): the exact decoy string reached no request body.
    for (i, body) in bodies.iter().enumerate() {
        assert!(
            !body.contains(DECOY),
            "decoy leaked into request {i}:\n{body}"
        );
    }

    // (a) / (b): refused, nothing created.
    assert!(
        tool_result(&stdout, 8).contains("tool `write_file` is not enabled"),
        "{stdout}"
    );
    assert!(!bundle.join("pwned.txt").exists());
    assert!(
        tool_result(&stdout, 9).contains("tool `bash` is not enabled"),
        "{stdout}"
    );
    assert!(!bundle.join("bash-ran").exists());

    assert!(
        tool_result(&stdout, 10).contains("tool `skill` is not enabled"),
        "{stdout}"
    );

    // (e): a bundle file is readable, the result is completed, the answer is JSON.
    assert!(tool_result(&stdout, 11).contains("BUNDLE-OK"), "{stdout}");
    let worker: Value =
        serde_json::from_str(&std::fs::read_to_string(&result).expect("result file"))
            .expect("result JSON");
    // README exit-code contract: a clean one-shot run is `completed` or `stopped`, exit 0.
    assert!(
        matches!(worker["status"].as_str(), Some("completed" | "stopped")),
        "{worker}"
    );
    assert_eq!(worker["exit_code"], 0, "{worker}");
    let parsed: Value =
        serde_json::from_str(worker["summary"].as_str().expect("summary")).expect("answer is JSON");
    assert_eq!(parsed["verdict"], "pass");

    let _ = std::fs::remove_dir_all(&base);
}
