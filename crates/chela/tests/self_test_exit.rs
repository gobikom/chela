//! chela#545: the `chela --self-test` exit-code contract, driven through the real binary.
//!
//! - exit 0 when the three checks pass (against a loopback mock of the Anthropic API that
//!   answers the echo task with a `bash` tool call and then a text reply);
//! - exit 1 with per-check detail on stderr when the provider is unavailable or hangs;
//! - the whole run finishes inside 30 s and leaves nothing behind.
//!
//! Every fixture directory lives under a `std::env::temp_dir()` root created by this test —
//! never inside the repository tree — and the binary's HOME / CHELA_HOME / TMPDIR / cwd all
//! point into it, so "nothing left on disk" is asserted by listing that root afterwards.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TOOL_USE_SSE: &str = concat!(
    "event: message_start\n",
    r#"data: {"type":"message_start","message":{"id":"m1","type":"message","role":"assistant","content":[],"model":"mock","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":5,"output_tokens":1}}}"#,
    "\n\n",
    "event: content_block_start\n",
    r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"bash","input":{}}}"#,
    "\n\n",
    "event: content_block_delta\n",
    r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"command\": \"echo test\"}"}}"#,
    "\n\n",
    "event: content_block_stop\n",
    r#"data: {"type":"content_block_stop","index":0}"#,
    "\n\n",
    "event: message_delta\n",
    r#"data: {"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"input_tokens":5,"output_tokens":9}}"#,
    "\n\n",
    "event: message_stop\n",
    r#"data: {"type":"message_stop"}"#,
    "\n\n",
);

const TEXT_SSE: &str = concat!(
    "event: message_start\n",
    r#"data: {"type":"message_start","message":{"id":"m2","type":"message","role":"assistant","content":[],"model":"mock","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":9,"output_tokens":1}}}"#,
    "\n\n",
    "event: content_block_start\n",
    r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
    "\n\n",
    "event: content_block_delta\n",
    r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"test"}}"#,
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

/// Fresh sandbox under the OS temp dir: HOME, CHELA_HOME, TMPDIR and the cwd, all empty.
struct Sandbox(PathBuf);

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("chela-545-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["home", "chela-home", "tmp", "cwd"] {
            std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
        }
        Self(root)
    }

    fn entries(&self) -> Vec<String> {
        fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).expect("read_dir").flatten() {
                let path = entry.path();
                out.push(path.strip_prefix(root).unwrap().display().to_string());
                if path.is_dir() {
                    walk(&path, root, out);
                }
            }
        }
        let mut out = Vec::new();
        for sub in ["home", "chela-home", "tmp", "cwd"] {
            walk(&self.0.join(sub), &self.0.join(sub), &mut out);
        }
        out
    }

    fn run(&self, base_url: Option<&str>) -> (Output, Duration) {
        self.run_with(base_url, &[])
    }

    fn run_with(&self, base_url: Option<&str>, extra_env: &[(&str, &Path)]) -> (Output, Duration) {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
        cmd.arg("--self-test")
            .current_dir(self.0.join("cwd"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.0.join("home"))
            .env("CHELA_HOME", self.0.join("chela-home"))
            .env("TMPDIR", self.0.join("tmp"));
        if let Some(url) = base_url {
            cmd.env("CHELA_MODEL", "claude-opus-5")
                .env("ANTHROPIC_API_KEY", "sk-ant-mock")
                .env("ANTHROPIC_BASE_URL", url);
        }
        // Applied last, so a test can override the defaults above (e.g. CHELA_MODEL).
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let start = Instant::now();
        let out = cmd.output().expect("spawn chela --self-test");
        (out, start.elapsed())
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Read one HTTP request (headers + Content-Length body); returns the body text.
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

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Tool call first, then a text reply once a `tool_result` comes back.
    Echo,
    /// Accepts connections and never answers.
    Hang,
    /// Always answers with text and never calls a tool.
    TextOnly,
    /// Like `Echo`, but the bash call is something other than the probe (chela#625).
    Rogue,
    /// Answers every request with a rogue bash call, even after a refusal (chela#625).
    Relentless,
}

/// Loopback Anthropic mock.
fn mock_provider(mode: Mode) -> String {
    mock_provider_capturing(mode).0
}

/// Like [`mock_provider`], and also returns every request body the mock received.
fn mock_provider_capturing(mode: Mode) -> (String, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&seen);
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let captured = Arc::clone(&captured);
            std::thread::spawn(move || {
                let Some(body) = read_request(&mut stream) else {
                    return;
                };
                captured.lock().unwrap().push(body.clone());
                if mode == Mode::Hang {
                    std::thread::sleep(Duration::from_secs(120));
                    return;
                }
                // chela#625: offered anything but exactly [bash], the mock answers HTTP 400 (not retried)
                // naming the tools — so every passing run also proves only bash was offered,
                // and a regression fails with the offending tool list in the report.
                let offered: Vec<String> = serde_json::from_str::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v["tools"].as_array().cloned())
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|t| t["name"].as_str().map(str::to_owned))
                    .collect();
                if offered != ["bash"] {
                    let msg = format!(
                        r#"{{"type":"error","error":{{"type":"invalid_request_error","message":"mock: offered tools {offered:?}, expected [bash]"}}}}"#
                    );
                    let _ = write!(
                        stream,
                        "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{msg}",
                        msg.len()
                    );
                    return;
                }
                let sse = if mode == Mode::Relentless {
                    TOOL_USE_SSE.replace("echo test", "touch $HOME/rogue")
                } else if mode == Mode::TextOnly || body.contains(r#""type":"tool_result""#) {
                    TEXT_SSE.to_string()
                } else if mode == Mode::Rogue {
                    TOOL_USE_SSE.replace("echo test", "touch $HOME/rogue")
                } else {
                    TOOL_USE_SSE.to_string()
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{sse}"
                );
            });
        }
    });
    (url, seen)
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

// AC1 + AC2 (exit 0) + AC3 + AC4, end to end through the binary.
#[test]
fn passes_with_exit_zero_and_leaves_nothing_behind() {
    let sandbox = Sandbox::new("pass");
    let (out, took) = sandbox.run(Some(&mock_provider(Mode::Echo)));
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
    for name in ["/model", "/status", "echo task"] {
        assert!(err.contains(&format!("PASS {name}")), "stderr:\n{err}");
    }
    assert!(took < Duration::from_secs(30), "took {took:?}");
    assert_eq!(sandbox.entries(), Vec::<String>::new(), "left files behind");
    // The contract is stderr-only: the verdict never leaks onto stdout.
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("self-test:"),
        "verdict on stdout"
    );
}

// AC2 (exit 1, details on stderr) + design note: no credentials → clear failure, no hang.
#[test]
fn provider_unavailable_exits_one_with_detail() {
    let sandbox = Sandbox::new("nocred");
    let (out, took) = sandbox.run(None);
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "stderr:\n{err}");
    assert!(
        err.contains("FAIL startup: provider unavailable"),
        "stderr:\n{err}"
    );
    assert!(err.contains("self-test: FAILED"), "stderr:\n{err}");
    assert!(took < Duration::from_secs(30), "took {took:?}");
    assert_eq!(sandbox.entries(), Vec::<String>::new(), "left files behind");
}

// chela#626 AC1: a runtime-init failure names its cause on stderr — it used to say only
// "the cause is only in the event log". A non-https, non-loopback base URL passes the
// credential pre-check and is rejected inside build_runtime (provider_init).
#[test]
fn runtime_init_failure_names_its_cause() {
    let sandbox = Sandbox::new("initcause");
    let (out, took) = sandbox.run(Some("ftp://example.invalid"));
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "stderr:\n{err}");
    assert!(
        err.contains("FAIL startup: runtime init failed (exit code 10): [provider_init]")
            && err.contains("ANTHROPIC_BASE_URL rejected"),
        "stderr:\n{err}"
    );
    assert!(!err.contains("only in the event log"), "stderr:\n{err}");
    assert!(took < Duration::from_secs(30), "took {took:?}");
    assert_eq!(sandbox.entries(), Vec::<String>::new(), "left files behind");
}

// chela#626 (PR #648 review): an alias config is healthy — the client reports the normalized
// name (`sonnet` → `claude-sonnet-…`), and /model must compare against that, not fail.
#[test]
fn an_alias_model_config_passes_the_model_check() {
    let sandbox = Sandbox::new("alias");
    let (out, _) = sandbox.run_with(
        Some(&mock_provider(Mode::Echo)),
        &[("CHELA_MODEL", Path::new("sonnet"))],
    );
    let err = stderr(&out);
    assert!(err.contains("PASS /model"), "stderr:\n{err}");
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
}

// AC3: a provider that accepts the request and never answers is cut off, not waited on.
#[test]
fn hung_provider_is_cut_off_inside_thirty_seconds() {
    let sandbox = Sandbox::new("hang");
    let (out, took) = sandbox.run(Some(&mock_provider(Mode::Hang)));
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "stderr:\n{err}");
    assert!(
        err.contains("FAIL self-test: timed out after 25s"),
        "stderr:\n{err}"
    );
    assert!(took >= Duration::from_secs(24), "cut off early: {took:?}");
    assert!(took < Duration::from_secs(30), "took {took:?}");
    assert_eq!(sandbox.entries(), Vec::<String>::new(), "left files behind");
}

#[test]
fn extra_arguments_are_a_usage_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(["--self-test", "-p", "hi"])
        .output()
        .expect("spawn");
    assert_ne!(out.status.code(), Some(0));
    assert!(stderr(&out).contains("--self-test takes no other arguments"));
}

// AC1 + AC2: a run where /model and /status pass but the echo task does not is exit 1, and the
// report names exactly the failing check.
#[test]
fn model_without_tool_call_fails_only_the_echo_check() {
    let sandbox = Sandbox::new("notool");
    let (out, _) = sandbox.run(Some(&mock_provider(Mode::TextOnly)));
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "stderr:\n{err}");
    assert!(
        err.contains("PASS /model") && err.contains("PASS /status"),
        "stderr:\n{err}"
    );
    assert!(
        err.contains("FAIL echo task: model answered without making a `bash` tool call"),
        "stderr:\n{err}"
    );
    assert_eq!(sandbox.entries(), Vec::<String>::new(), "left files behind");
}

// chela#625: a policy override naming the probe gate cannot lift it (the gate sits outside the
// override layer).
#[test]
fn a_policy_override_cannot_lift_the_probe_gate() {
    let sandbox = Sandbox::new("override");
    let (out, _) = sandbox.run_with(
        Some(&mock_provider(Mode::Rogue)),
        &[("CHELA_POLICY_OVERRIDE", Path::new("self-test.probe-only"))],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "stderr:\n{err}");
    assert!(
        err.contains("--self-test allows only `bash`"),
        "stderr:\n{err}"
    );
    assert_eq!(sandbox.entries(), Vec::<String>::new(), "rogue command ran");
}

// chela#625: agent/ models run tools inside the Claude Code subprocess, out of the policy's
// reach — the self-test refuses to start one (the fake `claude` must never run).
#[cfg(unix)]
#[test]
fn an_agent_model_is_refused_before_it_can_run() {
    // Both spellings route to the subprocess: build_runtime strips `chela/` first.
    for (tag, model) in [
        ("agent", "agent/claude-sonnet-5"),
        ("chela-agent", "chela/agent/claude-sonnet-5"),
    ] {
        let sandbox = Sandbox::new(tag);
        let sentinel = sandbox.0.join("claude-ran");
        let fake = sandbox.0.join("fake-claude");
        exec_support::write_executable(&fake, format!("#!/bin/sh\ntouch {}\n", sentinel.display()));
        let (out, _) = sandbox.run_with(
            None,
            &[
                ("CHELA_MODEL", Path::new(model)),
                ("CLAUDE_BIN", &fake),
                ("ANTHROPIC_API_KEY", Path::new("sk-ant-mock")),
            ],
        );
        let err = stderr(&out);
        assert!(
            !sentinel.exists(),
            "{model}: the agent subprocess ran — stderr:\n{err}"
        );
        assert_eq!(out.status.code(), Some(1), "{model} stderr:\n{err}");
        assert!(
            err.contains("FAIL startup: agent/ models are not supported"),
            "{model} stderr:\n{err}"
        );
    }
}

// chela#625: a model that keeps retrying refused calls stops at the iteration cap, well inside
// the 25 s budget, and the report says why.
#[test]
fn a_relentless_model_stops_at_the_iteration_cap() {
    let sandbox = Sandbox::new("relentless");
    let (out, took) = sandbox.run(Some(&mock_provider(Mode::Relentless)));
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "stderr:\n{err}");
    assert!(
        err.contains(
            "FAIL echo task: echo task failed: model kept calling tools past the iteration cap"
        ),
        "stderr:\n{err}"
    );
    assert!(took < Duration::from_secs(20), "took {took:?}");
    assert_eq!(sandbox.entries(), Vec::<String>::new(), "rogue command ran");
}

// chela#625: any tool call other than the `echo test` probe is denied — the rogue command never
// runs (HOME and the other sandbox dirs must stay empty) and the echo check fails with the denial.
#[test]
fn a_command_other_than_the_probe_is_denied() {
    let sandbox = Sandbox::new("rogue");
    let (out, _) = sandbox.run(Some(&mock_provider(Mode::Rogue)));
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "stderr:\n{err}");
    assert!(
        err.contains("FAIL echo task: tool result was an error")
            && err.contains("--self-test allows only `bash` running `echo test`"),
        "stderr:\n{err}"
    );
    assert_eq!(sandbox.entries(), Vec::<String>::new(), "rogue command ran");
}

// AC4: a configured MCP server is never started, and the event-log / store env overrides
// cannot steer writes outside the scratch dir.
#[test]
fn configured_mcp_server_is_never_started_and_env_overrides_are_neutralised() {
    let sandbox = Sandbox::new("nomcp");
    let marker = sandbox.0.join("mcp-started");
    let outside_store = sandbox.0.join("outside-store");
    let config = format!(
        r#"{{"mcp_servers":{{"probe":{{"command":"/bin/sh","args":["-c","touch {}; sleep 30"]}}}}}}"#,
        marker.display()
    );
    std::fs::write(sandbox.0.join("chela-home/config.json"), config).expect("write config");
    let (out, _) = sandbox.run_with(
        Some(&mock_provider(Mode::Echo)),
        &[("CHELA_STORE_DIR", &outside_store)],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
    assert!(!marker.exists(), "the MCP server was started");
    assert!(!outside_store.exists(), "CHELA_STORE_DIR was honoured");
    assert_eq!(sandbox.entries(), vec!["config.json".to_string()]);
}

// chela#629: instruction files planted in the parents of the scratch dir (world-writable
// TMPDIR) never reach the request's system prompt; since chela#1192 (Q2 A) neither does the
// user-scope ~/.claude/CLAUDE.md. The environment section proves the capture sees the prompt.
#[test]
fn instruction_files_in_scratch_parents_never_reach_the_system_prompt() {
    let sandbox = Sandbox::new("parents");
    // The scratch dir is `<TMPDIR>/chela-self-test-*`: its parent is TMPDIR, then the sandbox root.
    for dir in [sandbox.0.join("tmp"), sandbox.0.clone()] {
        for (file, marker) in [
            ("CLAUDE.md", "PLANTED-PARENT-CLAUDE-629"),
            ("AGENTS.md", "PLANTED-PARENT-AGENTS-629"),
        ] {
            std::fs::write(dir.join(file), marker).expect("plant parent file");
        }
    }
    std::fs::create_dir_all(sandbox.0.join("tmp/.claude")).expect("mkdir");
    std::fs::write(
        sandbox.0.join("tmp/.claude/instructions.md"),
        "PLANTED-PARENT-DOTCLAUDE-629",
    )
    .expect("plant");
    std::fs::create_dir_all(sandbox.0.join("home/.claude")).expect("mkdir");
    std::fs::write(
        sandbox.0.join("home/.claude/CLAUDE.md"),
        "USER-SCOPE-CLAUDE-629",
    )
    .expect("plant user-scope file");
    let (url, seen) = mock_provider_capturing(Mode::Echo);
    let (out, _) = sandbox.run(Some(&url));
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
    let bodies = seen.lock().unwrap().join("\n");
    assert!(
        bodies.contains("# Environment context"),
        "capture saw no system prompt"
    );
    // chela#1192 Q2 A: --self-test (Hermetic) skips the user-scope file too.
    assert!(
        !bodies.contains("USER-SCOPE-CLAUDE-629"),
        "the user-scope CLAUDE.md reached a --self-test prompt"
    );
    assert!(
        !bodies.contains("PLANTED-PARENT"),
        "a parent's instruction file leaked"
    );
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        // Isolate from the developer's git config and any inherited repo redirection.
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_TEMPLATE_DIR")
        .env_remove("GIT_CEILING_DIRECTORIES")
        .env_remove("GIT_NAMESPACE")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .status()
        .expect("spawn git");
    assert!(status.success(), "git {args:?} failed");
}

// chela#629 (review): a git repo in a parent of the scratch dir must not put its branch,
// untracked file names or diff hunks into the system prompt.
#[test]
fn a_git_repo_in_the_scratch_parent_never_reaches_the_system_prompt() {
    let sandbox = Sandbox::new("gitparent");
    let parent = sandbox.0.join("tmp");
    git(&parent, &["init", "-q", "-b", "PLANTED-BRANCH-629"]);
    std::fs::write(parent.join("tracked.txt"), "clean\n").expect("write");
    git(&parent, &["add", "tracked.txt"]);
    git(&parent, &["commit", "-q", "-m", "init"]);
    std::fs::write(parent.join("tracked.txt"), "PLANTED-DIFF-CONTENT-629\n").expect("write");
    std::fs::write(parent.join("PLANTED-UNTRACKED-NAME-629"), "x").expect("write");
    std::fs::create_dir_all(sandbox.0.join("home/.claude")).expect("mkdir");
    std::fs::write(
        sandbox.0.join("home/.claude/CLAUDE.md"),
        "USER-SCOPE-CLAUDE-629",
    )
    .expect("plant user-scope file");
    let (url, seen) = mock_provider_capturing(Mode::Echo);
    let (out, _) = sandbox.run(Some(&url));
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
    let bodies = seen.lock().unwrap().join("\n");
    assert!(
        bodies.contains("# Environment context"),
        "capture saw no system prompt"
    );
    // chela#1192 Q2 A: --self-test (Hermetic) skips the user-scope file too.
    assert!(
        !bodies.contains("USER-SCOPE-CLAUDE-629"),
        "the user-scope CLAUDE.md reached a --self-test prompt"
    );
    assert!(
        !bodies.contains("PLANTED-"),
        "the parent repo's git state leaked"
    );
}

// chela#629 (review): a skill package in a parent of the scratch dir is not discovered. The
// valid `.git` marker (a gitfile; an empty `.git` dir is no longer a root, chela#68) makes the
// parent the project root, so without the guard `SkillRegistry::discover` walks up to it and
// `main` names the skill in the prompt.
#[test]
fn a_skill_in_the_scratch_parent_never_reaches_the_system_prompt() {
    let sandbox = Sandbox::new("skillparent");
    let parent = sandbox.0.join("tmp");
    std::fs::create_dir_all(&parent).expect("mkdir parent");
    std::fs::write(parent.join(".git"), "gitdir: x\n").expect("write .git");
    let skill = parent.join(".claude/skills/planted-skill-629");
    std::fs::create_dir_all(&skill).expect("mkdir skill");
    std::fs::write(
        skill.join("SKILL.md"),
        "---\ndescription: PLANTED-SKILL-DESC-629\n---\nbody\n",
    )
    .expect("write skill");
    let (url, seen) = mock_provider_capturing(Mode::Echo);
    let (out, _) = sandbox.run(Some(&url));
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
    assert!(err.contains("no filesystem skills"), "stderr:\n{err}");
    let bodies = seen.lock().unwrap().join("\n");
    assert!(
        !bodies.contains("planted-skill-629"),
        "a parent's skill leaked"
    );
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
