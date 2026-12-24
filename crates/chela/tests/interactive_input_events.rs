//! chela#1013 PR-A: the opt-in `input_received` / `input_taken` stream-json
//! events of plain `--interactive`, driven against the real binary with a
//! loopback Anthropic mock (the `interactive_signals.rs` pattern, trimmed).
//! Test names carry the plan's T-ids; the AC each proves is in its doc comment.
//!
//! The first turn of every busy-path test is held open by a gated mock step,
//! so "a turn is running" is an observed fact (the mock saw the request), not
//! a guessed sleep.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::ThreadId;
use std::time::{Duration, Instant};

use serde_json::Value;

/// Every wait in this file: generous for a loaded CI host, returns on the
/// first observation so passing runs are not slower.
const BOUND: Duration = Duration::from_secs(20);

fn text_sse(text: &str) -> String {
    format!(
        "event: message_start\n\
         data: {{\"type\":\"message_start\",\"message\":{{\"id\":\"m\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"mock\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{{\"input_tokens\":5,\"output_tokens\":1}}}}}}\n\n\
         event: content_block_start\n\
         data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"text\",\"text\":\"\"}}}}\n\n\
         event: content_block_delta\n\
         data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"{text}\"}}}}\n\n\
         event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n\
         event: message_delta\n\
         data: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"end_turn\",\"stop_sequence\":null}},\"usage\":{{\"input_tokens\":5,\"output_tokens\":2}}}}\n\n\
         event: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
    )
}

fn read_request(stream: &mut TcpStream) -> Option<()> {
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
    Some(())
}

/// One registered teardown: (id, owning thread, hook).
type Hook = (u64, ThreadId, Box<dyn FnOnce() + Send>);

/// chela#391: what a timed-out [`within`] body left running. Each live [`Session`] and
/// [`Mock`] registers a teardown under the thread that created it, so when that thread is
/// abandoned on a timeout, `within` can still kill the child and stop the mock.
struct Teardowns {
    /// Threads whose `within` timed out: a hook registered by one later runs at once.
    abandoned: Vec<ThreadId>,
    hooks: Vec<Hook>,
}

static TEARDOWNS: Mutex<Teardowns> = Mutex::new(Teardowns {
    abandoned: Vec::new(),
    hooks: Vec::new(),
});
static NEXT_HOOK: AtomicU64 = AtomicU64::new(1);

/// Registers `hook` for the calling thread; returns the id to [`unregister`] on a normal drop.
fn register(hook: impl FnOnce() + Send + 'static) -> u64 {
    let (id, owner) = (
        NEXT_HOOK.fetch_add(1, Ordering::SeqCst),
        std::thread::current().id(),
    );
    let mut t = TEARDOWNS.lock().unwrap();
    if t.abandoned.contains(&owner) {
        drop(t);
        run_hook(hook);
    } else {
        t.hooks.push((id, owner, Box::new(hook)));
    }
    id
}

fn unregister(id: u64) {
    TEARDOWNS.lock().unwrap().hooks.retain(|(h, ..)| *h != id);
}

/// Runs, and forgets, every hook of `owner`; hooks registered by it later run at once.
fn tear_down(owner: ThreadId) {
    let mut t = TEARDOWNS.lock().unwrap();
    t.abandoned.push(owner);
    let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut t.hooks)
        .into_iter()
        .partition(|(_, o, _)| *o == owner);
    t.hooks = rest;
    drop(t);
    for (_, _, hook) in mine {
        run_hook(hook);
    }
}

/// Runs one teardown hook; a panic in it must not skip the other hooks or replace the
/// timeout message `within` is about to raise.
fn run_hook(hook: impl FnOnce()) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(hook));
}

/// A mock whose FIRST request is answered only after [`Mock::release`] (or
/// `BOUND`, so a failed test never leaves chela hanging); every later request
/// is answered at once with `text_sse("ok")`.
struct Mock {
    url: String,
    received: Arc<AtomicUsize>,
    gate: Arc<(Mutex<bool>, Condvar)>,
    stop: Arc<AtomicBool>,
    addr: std::net::SocketAddr,
    hook: u64,
}

/// Opens the gate, stops the accept loop and wakes it so the listener closes.
/// Idempotent: only the first call (the hook or the drop) does the work.
fn stop_mock(gate: &(Mutex<bool>, Condvar), stop: &AtomicBool, addr: std::net::SocketAddr) {
    if stop.swap(true, Ordering::SeqCst) {
        return;
    }
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    let _ = TcpStream::connect_timeout(&addr, Duration::from_secs(2));
}

impl Mock {
    fn new(hold_first: bool) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let received = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new((Mutex::new(!hold_first), Condvar::new()));
        let (count, held) = (Arc::clone(&received), Arc::clone(&gate));
        let stop = Arc::new(AtomicBool::new(false));
        let (addr, halt) = (listener.local_addr().unwrap(), Arc::clone(&stop));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                if halt.load(Ordering::SeqCst) {
                    break;
                }
                let (count, held) = (Arc::clone(&count), Arc::clone(&held));
                std::thread::spawn(move || {
                    if read_request(&mut stream).is_none() {
                        return;
                    }
                    if count.fetch_add(1, Ordering::SeqCst) == 0 {
                        let (lock, cvar) = &*held;
                        let guard = lock.lock().unwrap();
                        let _ = cvar.wait_timeout_while(guard, BOUND, |open| !*open);
                    }
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{}",
                        text_sse("ok")
                    );
                });
            }
        });
        let hook = {
            let (gate, stop) = (Arc::clone(&gate), Arc::clone(&stop));
            register(move || stop_mock(&gate, &stop, addr))
        };
        Self {
            url,
            received,
            gate,
            stop,
            addr,
            hook,
        }
    }

    fn release(&self) {
        let (lock, cvar) = &*self.gate;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }

    /// The first (held) request reached the mock: a turn is running.
    fn await_first_request(&self) {
        let deadline = Instant::now() + BOUND;
        while self.received.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "no request reached the mock");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        unregister(self.hook);
        stop_mock(&self.gate, &self.stop, self.addr);
    }
}

/// A live plain `--interactive` chela with its raw stdout/stderr and parsed events.
struct Session {
    /// Shared with the teardown hook: whoever `take`s the child kills and reaps it, once.
    child: Arc<Mutex<Option<Child>>>,
    pid: u32,
    stdin: Option<ChildStdin>,
    events: Receiver<Value>,
    stdout: Arc<Mutex<Vec<u8>>>,
    stderr: Arc<Mutex<Vec<u8>>>,
    root: PathBuf,
    hook: u64,
}

#[derive(Clone, Copy, PartialEq)]
enum Format {
    StreamJson,
    Text,
}

impl Session {
    fn start(tag: &str, url: &str, format: Format, input_events: Option<&str>) -> Self {
        Self::start_bin(env!("CARGO_BIN_EXE_chela"), tag, url, format, input_events)
    }

    fn start_bin(
        bin: &str,
        tag: &str,
        url: &str,
        format: Format,
        input_events: Option<&str>,
    ) -> Self {
        let root = std::env::temp_dir().join(format!("chela-1013-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["home", "chela-home", "tmp"] {
            std::fs::create_dir_all(root.join(dir)).expect("sandbox");
        }
        let mut cmd = Command::new(bin);
        cmd.arg("--interactive");
        cmd.args([
            "--output-format",
            match format {
                Format::StreamJson => "stream-json",
                Format::Text => "text",
            },
        ]);
        cmd.args(["--policy", "allow-all"])
            .current_dir(&root)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", root.join("home"))
            .env("CHELA_HOME", root.join("chela-home"))
            .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
            .env("TMPDIR", root.join("tmp"))
            .env("CHELA_MODEL", "claude-opus-5")
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            .env("ANTHROPIC_BASE_URL", url)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(value) = input_events {
            cmd.env("CHELA_INPUT_EVENTS", value);
        }
        let mut child = cmd.spawn().expect("spawn chela");
        let stdin = child.stdin.take();
        let (mut out, mut err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&stderr);
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n @ 1..) = err.read(&mut chunk) {
                sink.lock().unwrap().extend_from_slice(&chunk[..n]);
            }
        });
        let stdout = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&stdout);
        let (sender, events) = mpsc::channel();
        std::thread::spawn(move || {
            let mut pending = Vec::new();
            let mut chunk = [0u8; 4096];
            while let Ok(n @ 1..) = out.read(&mut chunk) {
                sink.lock().unwrap().extend_from_slice(&chunk[..n]);
                pending.extend_from_slice(&chunk[..n]);
                while let Some(end) = pending.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = pending.drain(..=end).collect();
                    if let Ok(value) = serde_json::from_slice::<Value>(&line) {
                        let _ = sender.send(value);
                    }
                }
            }
        });
        let pid = child.id();
        let child = Arc::new(Mutex::new(Some(child)));
        let hook = {
            let (child, root) = (Arc::clone(&child), root.clone());
            register(move || kill_and_reap(&child, &root))
        };
        Self {
            child,
            pid,
            stdin,
            events,
            stdout,
            stderr,
            root,
            hook,
        }
    }

    fn send(&mut self, text: &str) {
        writeln!(self.stdin.as_mut().expect("stdin open"), "{text}").expect("write stdin");
    }

    /// The next event matching `pred`, skipping others; panics after `BOUND`.
    fn next(&self, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + BOUND;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.events.recv_timeout(left) {
                Ok(value) if pred(&value) => return value,
                Ok(_) => {}
                Err(_) => panic!(
                    "no {what} within {BOUND:?}; stderr:\n{}",
                    String::from_utf8_lossy(&self.stderr.lock().unwrap())
                ),
            }
        }
    }

    /// The next `input_received` / `input_taken`, as `(type, seq, disposition|kind, waiting)`.
    fn next_input(&self) -> (String, u64, String, u64) {
        let v = self.next("input event", |v| {
            v["type"].as_str().is_some_and(|t| t.starts_with("input_"))
        });
        let what = v.get("disposition").or_else(|| v.get("kind")).unwrap();
        (
            v["type"].as_str().unwrap().to_string(),
            v["input_seq"].as_u64().unwrap(),
            what.as_str().unwrap().to_string(),
            v["waiting"].as_u64().unwrap(),
        )
    }

    /// Closes stdin and waits for a clean exit; returns `(stdout, stderr)`.
    fn finish(mut self) -> (Vec<u8>, Vec<u8>) {
        self.stdin = None;
        let deadline = Instant::now() + BOUND;
        let status = loop {
            let mut guard = self.child.lock().unwrap();
            let child = guard.as_mut().expect("child torn down by a timeout");
            if let Some(status) = child.try_wait().expect("try_wait") {
                break status;
            }
            drop(guard);
            assert!(Instant::now() < deadline, "chela did not exit after EOF");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(
            status.success(),
            "chela exited {status}; stderr:\n{}",
            String::from_utf8_lossy(&self.stderr.lock().unwrap())
        );
        // The reader threads see EOF right after the exit.
        std::thread::sleep(Duration::from_millis(200));
        let out = self.stdout.lock().unwrap().clone();
        let err = self.stderr.lock().unwrap().clone();
        (out, err)
    }
}

/// Kills and reaps the child, if nobody has yet (the `take` makes exactly one caller the
/// owner, so a reaped pid is never signalled again), and removes its sandbox.
fn kill_and_reap(child: &Mutex<Option<Child>>, root: &std::path::Path) {
    let owned = child.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(mut child) = owned {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = std::fs::remove_dir_all(root);
}

impl Drop for Session {
    fn drop(&mut self) {
        unregister(self.hook);
        kill_and_reap(&self.child, &self.root);
    }
}

fn row(kind: &str, seq: u64, what: &str, waiting: u64) -> (String, u64, String, u64) {
    (kind.to_string(), seq, what.to_string(), waiting)
}

/// T1b (AC-A1, B1/B14): three lines typed during one held turn are each
/// reported once, `waiting` 1,2,3; after the turn they are taken in order,
/// `waiting` 2,1,0, and every take precedes the `task_start` it causes.
#[test]
fn t1b_queued_lines_count_up_then_drain_in_order() {
    let mock = Mock::new(true);
    let mut s = Session::start("t1b", &mock.url, Format::StreamJson, Some("1"));
    let start = s.next("process_start", |v| v["type"] == "process_start");
    assert_eq!(start["input_events"], true);
    s.send("go");
    assert_eq!(s.next_input(), row("input_received", 1, "queue", 1));
    assert_eq!(s.next_input(), row("input_taken", 1, "turn", 0));
    mock.await_first_request();
    for text in ["a", "b", "c"] {
        s.send(text);
    }
    for (seq, waiting) in [(2, 1), (3, 2), (4, 3)] {
        assert_eq!(s.next_input(), row("input_received", seq, "queue", waiting));
    }
    mock.release();
    for (seq, waiting) in [(2, 2), (3, 1), (4, 0)] {
        assert_eq!(s.next_input(), row("input_taken", seq, "turn", waiting));
        let task = s.next("task_start or input event", |v| {
            v["type"] == "task_start" || v["type"].as_str().is_some_and(|t| t.starts_with("input_"))
        });
        assert_eq!(task["type"], "task_start", "a take precedes its task");
    }
    let (out, _) = s.finish();
    let text = String::from_utf8_lossy(&out);
    assert_eq!(
        text.matches("\"input_received\"").count(),
        4,
        "one per line"
    );
    assert_eq!(text.matches("\"input_taken\"").count(), 4, "one per take");
}

/// A line written right after spawn is reported after `process_start`. Smoke
/// test only: whether it beats `process_start` is timing; the unit test
/// `input_events_wait_for_start` proves the hold deterministically.
#[test]
fn t1c_a_line_written_before_startup_follows_process_start() {
    let mock = Mock::new(false);
    let mut s = Session::start("t1c", &mock.url, Format::StreamJson, Some("1"));
    s.send("early");
    let first = s.next("process_start or input event", |v| {
        v["type"] == "process_start" || v["type"].as_str().is_some_and(|t| t.starts_with("input_"))
    });
    assert_eq!(first["type"], "process_start");
    assert_eq!(s.next_input(), row("input_received", 1, "queue", 1));
    assert_eq!(s.next_input(), row("input_taken", 1, "turn", 0));
}

/// T3 + T13 (AC-A2, AC-A5): a typed `STOP` while two lines wait is reported
/// as `stop` with `waiting` still 2, cancels the turn, never becomes a task,
/// and the queue then drains; an idle `/stop` is reported the same way.
#[test]
fn t3_stop_keeps_the_queue_and_is_never_a_prompt() {
    let mock = Mock::new(true);
    let mut s = Session::start("t3", &mock.url, Format::StreamJson, Some("1"));
    s.send("go");
    assert_eq!(s.next_input(), row("input_received", 1, "queue", 1));
    assert_eq!(s.next_input(), row("input_taken", 1, "turn", 0));
    mock.await_first_request();
    s.send("a");
    s.send("b");
    assert_eq!(s.next_input(), row("input_received", 2, "queue", 1));
    assert_eq!(s.next_input(), row("input_received", 3, "queue", 2));
    s.send("STOP");
    assert_eq!(s.next_input(), row("input_received", 4, "stop", 2));
    // The held request never answered: only the STOP can end this turn.
    s.next("interrupted turn_end", |v| {
        v["type"] == "turn_end" && v["stop_reason"] == "interrupted"
    });
    mock.release();
    assert_eq!(s.next_input(), row("input_taken", 2, "turn", 1));
    assert_eq!(s.next_input(), row("input_taken", 3, "turn", 0));
    s.next("turn_end of b", |v| v["type"] == "turn_end");
    s.send("/stop");
    assert_eq!(s.next_input(), row("input_received", 5, "stop", 0));
    let (out, _) = s.finish();
    let text = String::from_utf8_lossy(&out);
    assert_eq!(text.matches("\"task_start\"").count(), 3, "STOP never ran");
}

/// T10 (AC-A4, B10): queued REPL commands and a blank line are taken with their
/// kind, in order and at the expected queue depth. chela#1349 makes `/exit` typed
/// during a turn jump the queue (covered by s15), so the fourth queued line here is
/// another command; `/exit` at the idle prompt is still enqueued and taken as quit.
#[test]
fn t10_commands_blanks_and_quit_are_taken_with_their_kind() {
    let mock = Mock::new(true);
    let mut s = Session::start("t10", &mock.url, Format::StreamJson, Some("1"));
    s.send("go");
    mock.await_first_request();
    for text in ["/model", "", "/status", "/model"] {
        s.send(text);
    }
    mock.release();
    let takes: Vec<_> = (0..10)
        .map(|_| s.next_input())
        .filter(|r| r.0 == "input_taken")
        .collect();
    assert_eq!(
        takes,
        vec![
            row("input_taken", 1, "turn", 0),
            row("input_taken", 2, "command", 3),
            row("input_taken", 3, "skip", 2),
            row("input_taken", 4, "command", 1),
            row("input_taken", 5, "command", 0),
        ]
    );
    // The idle `/exit` is an ordinary queued line, taken as a quit.
    s.send("/exit");
    assert_eq!(s.next_input(), row("input_received", 6, "queue", 1));
    assert_eq!(s.next_input(), row("input_taken", 6, "quit", 0));
    let (out, _) = s.finish();
    assert_eq!(
        String::from_utf8_lossy(&out)
            .matches("\"task_start\"")
            .count(),
        1,
        "only `go` was a turn"
    );
}

/// T12 (AC-A5, B11/B12): `/steer` with no turn is `steer_as_prompt` and its
/// take is `source:"user"`; a steer accepted mid-turn that the turn never
/// applied runs next with `source:"steer"` and the `/steer` line's seq.
#[test]
fn t12_steer_dispositions_and_sources() {
    let mock = Mock::new(true);
    let mut s = Session::start("t12", &mock.url, Format::StreamJson, Some("1"));
    s.send("go");
    assert_eq!(s.next_input(), row("input_received", 1, "queue", 1));
    assert_eq!(s.next_input(), row("input_taken", 1, "turn", 0));
    mock.await_first_request();
    s.send("/steer also check docs");
    assert_eq!(s.next_input(), row("input_received", 2, "steer", 0));
    mock.release();
    let taken = s.next("steer take", |v| v["type"] == "input_taken");
    assert_eq!(
        (&taken["input_seq"], &taken["source"], &taken["kind"]),
        (&Value::from(2), &Value::from("steer"), &Value::from("turn"))
    );
    s.next("turn_end of the steer", |v| v["type"] == "turn_end");
    // The inbox closes after `turn_end`; a blank line's take proves the REPL
    // is back at its loop top, so the next `/steer` finds no turn.
    s.send("");
    assert_eq!(s.next_input(), row("input_received", 3, "queue", 1));
    assert_eq!(s.next_input(), row("input_taken", 3, "skip", 0));
    s.send("/steer idle now");
    assert_eq!(
        s.next_input(),
        row("input_received", 4, "steer_as_prompt", 1)
    );
    let taken = s.next("idle steer take", |v| v["type"] == "input_taken");
    assert_eq!(
        (&taken["input_seq"], &taken["source"], &taken["kind"]),
        (&Value::from(4), &Value::from("user"), &Value::from("turn"))
    );
}

/// T13 (chela#1058 M3): a steer accepted mid-turn and then dropped because the turn
/// was STOPped is never taken; the next line is taken as `source:"user"` with its OWN
/// seq (not the steer's, not 0), and no `input_taken` ever names `source:"steer"`.
#[test]
fn t13_steer_then_stop_next_take_is_user_with_own_seq() {
    let mock = Mock::new(true);
    let mut s = Session::start("t13", &mock.url, Format::StreamJson, Some("1"));
    s.send("go");
    assert_eq!(s.next_input(), row("input_received", 1, "queue", 1));
    assert_eq!(s.next_input(), row("input_taken", 1, "turn", 0));
    mock.await_first_request();
    s.send("/steer x");
    assert_eq!(s.next_input(), row("input_received", 2, "steer", 0));
    s.send("STOP");
    assert_eq!(s.next_input(), row("input_received", 3, "stop", 0));
    s.next("interrupted turn_end", |v| {
        v["type"] == "turn_end" && v["stop_reason"] == "interrupted"
    });
    mock.release();
    s.send("hello");
    assert_eq!(s.next_input(), row("input_received", 4, "queue", 1));
    let taken = s.next("hello take", |v| v["type"] == "input_taken");
    assert_eq!(
        (&taken["input_seq"], &taken["source"], &taken["kind"]),
        (&Value::from(4), &Value::from("user"), &Value::from("turn"))
    );
    s.next("turn_end of hello", |v| v["type"] == "turn_end");
    let (out, _) = s.finish();
    let text = String::from_utf8_lossy(&out);
    assert_eq!(
        text.matches(r#""source":"steer""#).count(),
        0,
        "a dropped steer is never taken"
    );
    assert_eq!(text.matches(r#""type":"input_taken""#).count(), 2, "{text}");
}

/// The raw stdout bytes with only the VALUES of what legitimately varies
/// between runs (clock, duration, sandbox path, crate version) replaced by
/// `*`, and heartbeat lines dropped; key order, every other byte and the line
/// order are kept.
fn normalize_json(out: &[u8]) -> String {
    let mut text = String::new();
    for line in String::from_utf8_lossy(out).lines() {
        serde_json::from_str::<Value>(line).expect("stream-json line");
        if line.contains("\"type\":\"heartbeat\"") {
            continue;
        }
        let mut line = line.to_string();
        for key in ["ts", "duration_secs", "cwd", "version"] {
            let needle = format!("\"{key}\":");
            if let Some(at) = line.find(&needle) {
                let from = at + needle.len();
                let len = if line[from..].starts_with('"') {
                    line[from + 1..].find('"').expect("closing quote") + 2
                } else {
                    line[from..].find([',', '}']).expect("value end")
                };
                line.replace_range(from..from + len, "\"*\"");
            }
        }
        text.push_str(&line);
        text.push('\n');
    }
    text
}

/// A two-prompt idle session, closed by EOF.
fn two_prompt_session(
    bin: &str,
    tag: &str,
    format: Format,
    env: Option<&str>,
) -> (Vec<u8>, Vec<u8>) {
    let mock = Mock::new(false);
    let mut s = Session::start_bin(bin, tag, &mock.url, format, env);
    s.send("hello");
    s.send("again");
    s.finish()
}

const GOLDEN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/golden/input_events_env_unset.jsonl"
);

/// T8 (AC-A3, B8): with `CHELA_INPUT_EVENTS` unset, a stream-json session's
/// stdout equals the golden captured from the feat/ux base binary (6a318a0e),
/// with only clocks, durations, the sandbox cwd and the version normalised —
/// no `input_*` event and no `process_start.input_events`.
/// Regenerate from a base binary: `CHELA_T8_BIN=<base chela> CHELA_T8_WRITE=1
/// cargo test -p chela --test interactive_input_events t8_`.
#[test]
fn t8_env_unset_stream_json_matches_the_base_golden() {
    let bin = std::env::var("CHELA_T8_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_chela").into());
    let (out, _) = two_prompt_session(&bin, "t8", Format::StreamJson, None);
    let got = normalize_json(&out);
    if std::env::var_os("CHELA_T8_WRITE").is_some() {
        std::fs::write(GOLDEN, &got).expect("write golden");
        return;
    }
    let golden = std::fs::read_to_string(GOLDEN).expect("golden");
    assert_eq!(
        got, golden,
        "env-unset stream-json stdout drifted from the base"
    );
    for name in ["input_received", "input_taken", "input_events"] {
        assert!(!got.contains(name), "{name} appears with the env unset");
    }
}

/// Runs `body` on its own thread and fails the test when it has not finished within `limit`,
/// so a stuck test fails fast with a clear message instead of burning the whole CI job
/// timeout (chela#366: t9 hung under the threaded runner with no proven root cause). A panic
/// in `body` is re-raised here unchanged. On a timeout the stuck thread is left behind, but
/// every chela child and mock it started is killed and stopped first (chela#391), so no
/// process outlives the test.
fn within(limit: Duration, what: &str, body: impl FnOnce() + Send + 'static) {
    let (done, finished) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        body();
        let _ = done.send(());
    });
    match finished.recv_timeout(limit) {
        Ok(()) => thread.join().expect("joined"),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            std::panic::resume_unwind(thread.join().expect_err("a body that did not finish"))
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            tear_down(thread.thread().id());
            panic!("{what} did not finish within {limit:?}")
        }
    }
}

/// chela#366: a body that never finishes fails the test instead of hanging it.
#[test]
#[should_panic(expected = "stuck body did not finish within")]
fn a_stuck_body_fails_fast_instead_of_hanging() {
    within(Duration::from_millis(100), "stuck body", || {
        std::thread::sleep(Duration::from_secs(30))
    });
}

/// chela#391: after a forced timeout nothing the body started is left running: the chela
/// child is dead and reaped, and the mock no longer accepts connections. Teardown also covers
/// a body that is slow to start (a hook registered after the timeout runs at once), so the
/// 100 ms limit asserts no timing.
#[test]
fn a_timeout_leaves_no_child_or_mock_running() {
    let (info, got) = mpsc::channel();
    let caught = std::panic::catch_unwind(|| {
        within(Duration::from_millis(100), "stuck session", move || {
            let mock = Mock::new(true);
            let mut s = Session::start("t391", &mock.url, Format::StreamJson, Some("1"));
            info.send((s.pid, mock.url.clone(), s.root.clone()))
                .unwrap();
            s.send("hello");
            std::thread::sleep(Duration::from_secs(120));
        })
    });
    assert!(caught.is_err(), "within should have timed out");
    let (pid, url, root) = got.recv_timeout(BOUND).expect("the body started a session");
    let deadline = Instant::now() + BOUND;
    // SAFETY: signal 0 only probes whether the pid exists.
    while unsafe { libc::kill(pid as libc::pid_t, 0) } == 0 {
        assert!(Instant::now() < deadline, "chela child {pid} still alive");
        std::thread::sleep(Duration::from_millis(20));
    }
    let addr = url
        .trim_start_matches("http://")
        .parse()
        .expect("mock addr");
    while TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok() {
        assert!(Instant::now() < deadline, "mock {url} still accepting");
        std::thread::sleep(Duration::from_millis(20));
    }
    while root.exists() {
        assert!(Instant::now() < deadline, "sandbox {root:?} left behind");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// chela#391 (review M2, L2): a hook registered by a thread whose `within` already timed
/// out runs at once, and a panicking hook skips neither the others nor the caller. Ordered
/// by channels, no sleeps: the thread registers only after `tear_down` has returned.
#[test]
fn a_hook_registered_after_the_timeout_runs_at_once() {
    let (go, wait) = mpsc::channel::<()>();
    let late = std::thread::spawn(move || {
        wait.recv().unwrap();
        let ran = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&ran);
        register(|| panic!("a panicking hook"));
        register(move || flag.store(true, Ordering::SeqCst));
        ran.load(Ordering::SeqCst)
    });
    let early = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&early);
    // Registered by the main test thread, so use a helper thread as the owner instead.
    let owner = std::thread::spawn(move || {
        register(|| panic!("a panicking hook"));
        register(move || flag.store(true, Ordering::SeqCst));
    });
    let owner_id = owner.thread().id();
    owner.join().unwrap();
    tear_down(owner_id);
    assert!(
        early.load(Ordering::SeqCst),
        "a hook after a panicking one did not run"
    );
    tear_down(late.thread().id());
    go.send(()).unwrap();
    assert!(late.join().unwrap(), "the late hook did not run at once");
}

/// chela#391 (review M1): exactly one owner kills and reaps a child. The first
/// `kill_and_reap` takes it; a second (the teardown hook and `Session::drop` both run it) finds
/// nothing, so it can never signal a pid that was already reaped and may have been reused.
#[test]
fn kill_and_reap_hands_the_child_to_exactly_one_owner() {
    let child = Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("spawn sleep");
    let pid = child.id() as libc::pid_t;
    let slot = Mutex::new(Some(child));
    let root = std::env::temp_dir().join(format!("chela-391-m1-{}", std::process::id()));
    kill_and_reap(&slot, &root);
    assert!(
        slot.lock().unwrap().is_none(),
        "the first call kept the child"
    );
    // SAFETY: signal 0 only probes; the child was reaped by the call above.
    assert_ne!(unsafe { libc::kill(pid, 0) }, 0, "child {pid} not reaped");
    kill_and_reap(&slot, &root);
    assert!(slot.lock().unwrap().is_none());
}

/// chela#366: a panic in the body reaches the test unchanged.
#[test]
#[should_panic(expected = "boom from the body")]
fn a_panicking_body_is_reraised_by_within() {
    within(Duration::from_secs(10), "panicking body", || {
        panic!("boom from the body")
    });
}

/// T9 (AC-A3, B9): text mode over a pipe ignores `CHELA_INPUT_EVENTS=1`:
/// stdout and stderr are the same bytes as with it unset (digits normalised,
/// since the text renderer prints clock times and durations).
#[test]
fn t9_text_mode_is_byte_identical_with_the_env_set() {
    // A hang under the threaded runner was never explained (chela#366); bound it. 120 s, not
    // BOUND (20 s): this body runs two whole sessions back to back, and a loaded CI runner
    // has been seen to take far longer than one wait's bound (chela#391 decision: keep it).
    within(Duration::from_secs(120), "t9", || {
        let digits = |bytes: Vec<u8>| -> Vec<u8> {
            bytes
                .into_iter()
                .map(|b| if b.is_ascii_digit() { b'0' } else { b })
                .collect()
        };
        let bin = env!("CARGO_BIN_EXE_chela");
        let (out_unset, err_unset) = two_prompt_session(bin, "t9u", Format::Text, None);
        let (out_set, err_set) = two_prompt_session(bin, "t9s", Format::Text, Some("1"));
        assert!(!out_unset.is_empty(), "the text session printed nothing");
        assert_eq!(
            String::from_utf8_lossy(&digits(out_set)),
            String::from_utf8_lossy(&digits(out_unset)),
            "text stdout changed with the env set"
        );
        assert_eq!(
            String::from_utf8_lossy(&digits(err_set)),
            String::from_utf8_lossy(&digits(err_unset)),
            "text stderr changed with the env set"
        );
    });
}
