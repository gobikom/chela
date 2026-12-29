//! chela#166 (P28 follow-up, P29 item 5): exit status 11 (`reply-undelivered`) belongs to a
//! plain `-p` run only. An interactive session whose delegated task COMPLETES (`done`) with
//! its reply file refused must neither exit 11 nor say on stderr that it will: the session can
//! hold many tasks, so one undelivered reply is not its exit status.
//!
//! The existing interactive case (`delegation_autoclose.rs`) uses a task that never completes,
//! so its reply is BLOCKED and the exit-11 note is never built, whatever the interactive path
//! passes. Here the task completes, so the reply is DONE and the note would appear if the
//! interactive task-end path asked for it.
//!
//! Driven through the real binary against a loopback Anthropic mock. A `tmux` first on PATH
//! accepts every call (the inject is delivered), and the reply path sits outside the sandbox
//! HOME's ping-reply mailbox, so only the reply file is refused.
#![cfg(unix)]

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

/// One assistant message that makes a single tool call (`input` is the call's JSON).
fn tool_call_sse(id: &str, name: &str, input: &str) -> String {
    let partial = serde_json::to_string(input).expect("json string");
    format!(
        "event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"id\":\"m_{id}\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"mock\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{{\"input_tokens\":5,\"output_tokens\":1}}}}}}\n\n\
         event: content_block_start\ndata: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"tool_use\",\"id\":\"{id}\",\"name\":\"{name}\",\"input\":{{}}}}}}\n\n\
         event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":{partial}}}}}\n\n\
         event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n\
         event: message_delta\ndata: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"tool_use\",\"stop_sequence\":null}},\"usage\":{{\"input_tokens\":5,\"output_tokens\":9}}}}\n\n\
         event: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
    )
}

/// The calls that take a delegated task to a completed run: its goal's criterion passed, the
/// task verified, then `done`.
fn done_script() -> Vec<String> {
    vec![
        tool_call_sse("t1", "update_task_ac", r#"{"id":"ac1","status":"passed"}"#),
        tool_call_sse("t2", "task_phase", r#"{"phase":"verifying"}"#),
        tool_call_sse("t3", "task_phase", r#"{"phase":"done"}"#),
        tool_call_sse("t4", "done", r#"{"summary":"finished"}"#),
    ]
}

/// A plain end_turn text answer, for any request after the script.
const TEXT_SSE: &str = concat!(
    "event: message_start\n",
    r#"data: {"type":"message_start","message":{"id":"m2","type":"message","role":"assistant","content":[],"model":"mock","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":9,"output_tokens":1}}}"#,
    "\n\n",
    "event: content_block_start\n",
    r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
    "\n\n",
    "event: content_block_delta\n",
    r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}"#,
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

/// Fresh sandbox under the OS temp dir (HOME, CHELA_HOME, TMPDIR, cwd, a `bin` for the fake
/// tmux) plus the test-owned tmux socket dir the child is confined to.
struct Sandbox(PathBuf, common::OwnedTmux);

impl Sandbox {
    fn new(tag: &str) -> Self {
        // A real path: on macOS `/var` is a symlink, and a symlinked HOME turns the mailbox off.
        let tmp = std::env::temp_dir().canonicalize().expect("real temp dir");
        let root = tmp.join(format!("chela-p29-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["home", "chela-home", "tmp", "cwd", "bin"] {
            std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
        }
        Self(root, common::OwnedTmux::new())
    }

    /// A tmux on PATH that accepts every call, so the inject is delivered and only the reply
    /// file can be skipped. Returns the PATH to run chela with.
    fn accepting_tmux_path(&self) -> std::ffi::OsString {
        self.tmux_path(
            "#!/bin/sh\ncase \"$1\" in list-panes) echo '1 %7' ;; load-buffer) cat >/dev/null ;; esac\nexit 0\n",
        )
    }

    /// A tmux on PATH running `script`. Returns the PATH to run chela with.
    fn tmux_path(&self, script: &str) -> std::ffi::OsString {
        let bin = self.0.join("bin");
        exec_support::write_executable(&bin.join("tmux"), script);
        let mut path = bin.into_os_string();
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap_or_default());
        path
    }

    /// A ping whose reply path is outside the mailbox, so the reply file is refused.
    fn refused_reply_prompt(&self) -> (String, PathBuf) {
        let outside = self
            .0
            .join("cwd/not-the-mailbox/00000000-0000-4000-8000-000000000529");
        let prompt = format!(
            "[Ping from psak | tmux:chela-p29-fake-pane | reply:{}] please check the build",
            outside.display()
        );
        (prompt, outside)
    }

    fn run(&self, base_url: &str, stdin: &str, args: &[&str]) -> Output {
        self.run_path(base_url, stdin, args, self.accepting_tmux_path())
    }

    fn run_path(
        &self,
        base_url: &str,
        stdin: &str,
        args: &[&str],
        path: std::ffi::OsString,
    ) -> Output {
        self.run_env(base_url, stdin, args, path, &[])
    }

    fn run_env(
        &self,
        base_url: &str,
        stdin: &str,
        args: &[&str],
        path: std::ffi::OsString,
        extra: &[(&str, &str)],
    ) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args(args)
            .current_dir(self.0.join("cwd"))
            .env_clear()
            .env("PATH", path)
            .env("HOME", self.0.join("home"))
            .env("CHELA_HOME", self.0.join("chela-home"))
            .env("TMPDIR", self.0.join("tmp"))
            // chela#1025: with no `TMUX`, tmux resolves its socket under this dir only.
            .env("TMUX_TMPDIR", self.1.dir())
            .env("CHELA_MODEL", "claude-opus-5")
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            .env("ANTHROPIC_BASE_URL", base_url)
            .envs(extra.iter().copied())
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

/// Read one HTTP request (headers + Content-Length body); `false` when the peer went away.
fn read_request(stream: &mut TcpStream) -> bool {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let Ok(n) = stream.read(&mut chunk) else {
            return false;
        };
        if n == 0 {
            return false;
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
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    true
}

/// Loopback Anthropic mock answering request N with step N of [`done_script`], then text.
fn mock_done_provider() -> String {
    mock_provider(done_script())
}

/// Loopback Anthropic mock answering request N with step N of `script`, then text.
fn mock_provider(script: Vec<String>) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let served = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let script = std::sync::Arc::new(script);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let served = std::sync::Arc::clone(&served);
            let script = std::sync::Arc::clone(&script);
            std::thread::spawn(move || {
                if !read_request(&mut stream) {
                    return;
                }
                let nth = served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let sse = script
                    .get(nth)
                    .cloned()
                    .unwrap_or_else(|| TEXT_SSE.to_string());
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{sse}"
                );
            });
        }
    });
    url
}

/// chela#166 (P29 Low): the exit-11 note exactly as a plain `-p` run prints it. The negative
/// checks below use this one text, and the plain `-p` test proves it is the real note, so a
/// reworded note fails that test instead of making the negative checks pass vacuously.
/// Every run's exit code is checked exactly, so a crash (no code, or another one) never passes.
const EXIT_11_NOTE: &str = "; this run exits 11 (reply-undelivered)";

/// chela#166: the anchor for [`EXIT_11_NOTE`]. A plain `-p` run whose delegated task
/// completes with its reply file refused prints the note and exits 11.
#[test]
fn one_shot_completed_task_with_an_undelivered_reply_prints_the_note_and_exits_11() {
    let sandbox = Sandbox::new("oneshot-done");
    let (prompt, outside) = sandbox.refused_reply_prompt();
    let url = mock_done_provider();
    let out = sandbox.run(&url, "", &["-p", &prompt, "--output-format", "stream-json"]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        err.contains(&format!(
            "reply-undelivered: the reply for psak [DONE] was not written{EXIT_11_NOTE}"
        )),
        "{err}"
    );
    assert!(
        !outside.join("reply.md").exists(),
        "nothing written outside"
    );
    assert_eq!(out.status.code(), Some(11), "stderr:\n{err}");
}

/// An interactive session whose delegated task completes (`done`) while its reply file is
/// refused: stderr says the DONE reply was not delivered, but never that the session exits
/// 11, and it does not. Kills the P28 mutant "the interactive task-end path passes `true`".
#[test]
fn interactive_completed_task_with_an_undelivered_reply_never_exits_11() {
    let sandbox = Sandbox::new("interactive-done");
    let (prompt, outside) = sandbox.refused_reply_prompt();
    let url = mock_done_provider();
    let out = sandbox.run(
        &url,
        &format!("{prompt}\n"),
        &["--interactive", "--output-format", "stream-json"],
    );
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    // Anchor: the DONE reply really was left undelivered, so the exit-11 note was in play.
    assert!(
        err.contains("reply-undelivered: the reply for psak [DONE] was not written"),
        "the completed task's reply must be reported undelivered:\n{err}"
    );
    assert!(
        !err.contains(EXIT_11_NOTE),
        "an interactive session must not promise exit 11:\n{err}"
    );
    assert!(
        !outside.join("reply.md").exists(),
        "nothing written outside the mailbox"
    );
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
}

/// chela#166 (P29 follow-up): the lifetime `-p` path (`--proactive`, a run with a wall clock)
/// does not exit 11 and must not say it will, even when its delegated task completes with
/// the reply file refused. Kills the mutant "the lifetime path passes `true`".
#[test]
fn lifetime_one_shot_completed_task_with_an_undelivered_reply_never_promises_exit_11() {
    let sandbox = Sandbox::new("lifetime-done");
    let (prompt, outside) = sandbox.refused_reply_prompt();
    let url = mock_done_provider();
    let out = sandbox.run(
        &url,
        &prompt,
        &[
            "-p",
            "-",
            "--proactive",
            "--proactive-max-wall",
            "60s",
            "--output-format",
            "stream-json",
        ],
    );
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        err.contains("reply-undelivered: the reply for psak [DONE] was not written"),
        "the completed task's reply must be reported undelivered:\n{err}"
    );
    assert!(
        !err.contains(EXIT_11_NOTE),
        "the lifetime path must not promise exit 11:\n{err}"
    );
    assert!(
        !outside.join("reply.md").exists(),
        "nothing written outside the mailbox"
    );
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
}

/// chela#166 (P28 follow-up): a `-p` run that did not complete (the model just stopped) and
/// whose callback reached the caller by NO channel (the reply file refused, tmux failing)
/// keeps its own exit code: its reply is BLOCKED, so it never exits 11 nor says it will.
/// Kills the mutant "a failed callback is undelivered whatever the outcome" now that the
/// exit-11 site has no `TurnEnd::Done` check of its own.
#[test]
fn one_shot_unfinished_with_no_channel_never_exits_11() {
    let sandbox = Sandbox::new("unfinished-none");
    let (prompt, outside) = sandbox.refused_reply_prompt();
    let url = mock_provider(Vec::new());
    let path = sandbox.tmux_path("#!/bin/sh\ncat >/dev/null 2>&1\nexit 1\n");
    let args = ["-p", prompt.as_str(), "--output-format", "stream-json"];
    let out = sandbox.run_path(&url, "", &args, path);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        err.contains("auto-callback failed"),
        "no channel must have reached the caller:\n{err}"
    );
    assert!(
        !err.contains(EXIT_11_NOTE),
        "must not promise exit 11:\n{err}"
    );
    assert!(
        !outside.join("reply.md").exists(),
        "nothing written outside"
    );
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
}

/// chela#166 (r73b I1): a caller that clears the screen, writes the clipboard (OSC 52), forges
/// a `[chela]` line of its own and reorders text (bidi).
const HOSTILE_CALLER: &str =
    "psak\u{1b}[2J\u{1b}]52;c;ZXZpbA==\u{7}\n[chela] auto-callback sent to boss\u{202e}";
/// [`HOSTILE_CALLER`] as stderr shows it: control and format characters gone, the
/// forged opener fenced, one line.
const SHOWN_CALLER: &str = "psak[2J]52;c;ZXZpbA==\\u{27e6}chela] auto-callback sent to boss";

/// A plain-form delegation from [`HOSTILE_CALLER`] with the given `Reply:` path, if any.
fn hostile_prompt(reply: Option<&std::path::Path>) -> String {
    let reply = reply.map_or(String::new(), |p| format!("Reply: {}\n", p.display()));
    format!(
        "IMPLEMENT TASK (delegated by {HOSTILE_CALLER})\n\nCaller tmux: chela-p29-fake-pane\n\
         {reply}\nplease check the build"
    )
}

/// The run's stderr shows `line`, and none of the hostile caller's bytes act on the terminal.
#[track_caller]
fn assert_caller_is_inert(out: &Output, line: &str) {
    let err = String::from_utf8(out.stderr.clone()).expect("UTF-8 stderr");
    assert!(err.lines().any(|l| l.starts_with(line)), "{line}\n{err:?}");
    assert!(
        !err.contains(['\u{1b}', '\u{7}', '\r', '\u{9d}', '\u{202e}']),
        "a raw control or bidi character reached stderr:\n{err:?}"
    );
    assert!(
        !err.lines()
            .any(|l| l.starts_with("[chela] auto-callback sent to boss")),
        "the caller forged a log line:\n{err:?}"
    );
}

/// chela#166 (r73b I1): every callback result line that names the caller, on the real stderr.
#[test]
fn hostile_caller_is_inert_on_stderr_in_every_callback_result() {
    let args = |prompt: &str| {
        ["-p", prompt, "--output-format", "stream-json"].map(std::string::ToString::to_string)
    };
    let run = |sandbox: &Sandbox, reply: Option<&std::path::Path>| {
        let args = args(&hostile_prompt(reply));
        let args = args.each_ref().map(String::as_str);
        sandbox.run(&mock_done_provider(), "", &args)
    };

    // No reply file configured: the inject alone is "sent".
    let sandbox = Sandbox::new("hostile-sent");
    let out = run(&sandbox, None);
    assert_caller_is_inert(
        &out,
        &format!("[chela] auto-callback sent to {SHOWN_CALLER} [DONE]"),
    );
    assert_eq!(out.status.code(), Some(0));

    // The reply file refused: both lines of that arm.
    let sandbox = Sandbox::new("hostile-skipped");
    let (_, outside) = sandbox.refused_reply_prompt();
    let out = run(&sandbox, Some(&outside));
    for line in [
        format!("[chela] auto-callback: inject delivered to {SHOWN_CALLER} [DONE], reply file NOT"),
        format!("[chela] reply-undelivered: the reply for {SHOWN_CALLER} [DONE] was not written"),
    ] {
        assert_caller_is_inert(&out, &line);
    }
    assert_eq!(out.status.code(), Some(11));

    // A reply already there: kept, and the callback skipped.
    let sandbox = Sandbox::new("hostile-kept");
    let dir = sandbox.0.join("home/.task-state/ping-reply/psak/r1");
    std::fs::create_dir_all(&dir).expect("reply dir");
    std::fs::write(dir.join("reply.md"), "already answered").expect("reply");
    let out = run(&sandbox, Some(&dir));
    assert_caller_is_inert(
        &out,
        &format!("[chela] auto-callback skipped for {SHOWN_CALLER} "),
    );
    assert_eq!(out.status.code(), Some(0));
}

/// chela#166 (r73b I1): the panic path, both lines that name the caller. That path holds a
/// delegation an EARLIER turn armed, so it needs an interactive session: turn 1 arms and ends
/// unfinished, turn 2 panics. A prompt there is one line and the ping form ends at `]`, so this
/// caller uses the C1 form of OSC 52 and a carriage return in place of the newline.
#[test]
fn hostile_caller_is_inert_on_stderr_on_the_panic_path() {
    let caller =
        "psak\u{1b}[2J\u{9d}52;c;ZXZpbA==\u{7}\r(chela) auto-callback sent to boss\u{202e}";
    let shown = "psak[2J52;c;ZXZpbA==\\u{27e6}chela) auto-callback sent to boss";
    let sandbox = Sandbox::new("hostile-panic");
    let (_, outside) = sandbox.refused_reply_prompt();
    for (reply, line) in [
        (String::new(), format!("sent to {shown} [BLOCKED]")),
        (
            format!(" | reply:{}", outside.display()),
            format!(": inject delivered to {shown} [BLOCKED], reply file NOT written"),
        ),
    ] {
        let prompt = format!("[Ping from {caller} | tmux:chela-p29-fake-pane{reply}] check it");
        let out = sandbox.run_env(
            &mock_provider(Vec::new()),
            &format!("{prompt}\ngo on\n"),
            &["--interactive", "--output-format", "stream-json"],
            sandbox.accepting_tmux_path(),
            &[("CHELA_TEST_PANIC_TURN", "armed")],
        );
        assert_eq!(out.status.code(), Some(101), "turn 2 must panic: {out:?}");
        let line = format!(
            "[chela] panic-path auto-callback{}{line}",
            if reply.is_empty() { " " } else { "" }
        );
        assert_caller_is_inert(&out, &line);
    }
}

/// chela#166 (r73b I1 sweep): the peer's `reply_path` and `caller_tmux`, which the failure
/// texts quote, are escaped on the real stderr too (both channels refused: the `failed` arm).
#[test]
fn hostile_reply_path_and_tmux_target_are_inert_on_stderr() {
    let sandbox = Sandbox::new("hostile-fields");
    let bad = "\u{1b}[2J\u{1b}]52;c;ZXZpbA==\u{7}\u{9d}\u{202e}";
    let prompt = format!(
        "IMPLEMENT TASK (delegated by {HOSTILE_CALLER})\n\nCaller tmux: x{bad}\n\
         Reply: /nowhere/x{bad}/y\nTask ID: t{bad}\nIssue: i{bad}\n\nplease check the build"
    );
    let args = ["-p", &prompt, "--output-format", "stream-json"];
    let out = sandbox.run(&mock_done_provider(), "", &args);
    assert_caller_is_inert(&out, "[chela] auto-callback: reply file refused");
    assert_caller_is_inert(&out, "[chela] auto-callback failed: callback not delivered");
    assert_eq!(out.status.code(), Some(11));
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
