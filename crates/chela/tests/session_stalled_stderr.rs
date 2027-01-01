//! chela#339 (Refs #80, #43): one terminal signal during a turn must end a framed session
//! within a bound even when stderr is a stalled pipe. The abandoned bounded writer used to
//! hold the std stderr lock, the main thread blocked in `eprintln!`, and only a second
//! signal got out. Real binary, loopback provider that never answers.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chela_transport::session_spool::input::{parse_auth_init_line, sign_frame};
use serde_json::{json, Value};

const KEY_B64: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
/// The documented bound: the first-signal line (0.2 s), the grace for the session to end by
/// itself (1 s), the forced sequence (at most 1.4 s with every write stalled) and slack.
const EXIT_BOUND: Duration = Duration::from_secs(5);
/// A backstop for harness waits (never evidence about the behaviour under test).
const SPAWN_BOUND: Duration = Duration::from_secs(30);

/// Reads one HTTP request and answers nothing: the turn stays in flight.
fn hanging_provider(received: Arc<AtomicUsize>) -> String {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let received = received.clone();
            std::thread::spawn(move || {
                let mut chunk = [0u8; 4096];
                let mut seen = Vec::new();
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => seen.extend_from_slice(&chunk[..n]),
                    }
                }
                received.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_secs(60));
                drop::<TcpStream>(stream);
            });
        }
    });
    url
}

/// A named pipe the test reads (until told to stop) and later fills, so the child's stderr
/// is a pipe that nobody drains. A FIFO, not `pipe(2)`: the filler is a SEPARATE open file
/// description, so its `O_NONBLOCK` never reaches the child's descriptor.
struct StalledStderr {
    path: PathBuf,
    reader: Option<std::fs::File>,
}

impl StalledStderr {
    fn new(dir: &Path) -> Self {
        let path = dir.join("stderr.fifo");
        let c_path = std::ffi::CString::new(path.to_str().expect("utf8")).expect("cstring");
        // SAFETY: a plain mkfifo on a path we own.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0, "mkfifo");
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .expect("open fifo reader");
        Self {
            path,
            reader: Some(reader),
        }
    }

    /// The child's stderr: the blocking write end.
    fn child_end(&self) -> Stdio {
        let writer = std::fs::OpenOptions::new()
            .write(true)
            .open(&self.path)
            .expect("open fifo writer");
        Stdio::from(writer)
    }

    /// Read what the child wrote so far, without blocking.
    fn drain(&mut self) -> String {
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        let reader = self.reader.as_mut().expect("reader");
        while let Ok(n @ 1..) = reader.read(&mut chunk) {
            out.extend_from_slice(&chunk[..n]);
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Stop reading and fill the pipe until a write would block.
    fn stall(&mut self) {
        let filler = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&self.path)
            .expect("open fifo filler");
        let mut filler = filler;
        let big = [b'x'; 4096];
        while filler.write(&big).is_ok() {}
        while filler.write(b"x").is_ok() {}
        // Keep the filler's descriptor open: the child must never see a closed reader.
        std::mem::forget(filler);
    }
}

struct Session {
    child: Child,
    sandbox: PathBuf,
    received: Arc<AtomicUsize>,
    events: std::sync::mpsc::Receiver<Vec<Value>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.sandbox);
    }
}

/// Start a framed session whose stderr is `stderr`, send one prompt and wait until the
/// provider holds its request: a turn is in flight.
fn start_in_flight(tag: &str, make_stderr: impl FnOnce(&Path) -> Stdio) -> Session {
    let sandbox = std::env::temp_dir().join(format!("chela-339-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sandbox);
    for dir in ["home", "chela-home", "tmp"] {
        std::fs::create_dir_all(sandbox.join(dir)).expect("sandbox");
    }
    let received = Arc::new(AtomicUsize::new(0));
    let url = hanging_provider(received.clone());
    let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args([
            "--interactive",
            "--input-format",
            "stream-json",
            "--policy",
            "allow-all",
        ])
        .current_dir(&sandbox)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", sandbox.join("home"))
        .env("CHELA_HOME", sandbox.join("chela-home"))
        .env("CLAUDE_CONFIG_HOME", sandbox.join("no-claude-store"))
        .env("TMPDIR", sandbox.join("tmp"))
        .env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .env("ANTHROPIC_BASE_URL", url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(make_stderr(&sandbox))
        .spawn()
        .expect("spawn chela");
    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(stdin, r#"{{"type":"auth_init","key":"{KEY_B64}"}}"#).expect("auth_init");
    let key =
        parse_auth_init_line(&format!(r#"{{"type":"auth_init","key":"{KEY_B64}"}}"#)).expect("key");
    // Drain stdout (an unread pipe would stall event delivery) and wait for process_start.
    let stdout = child.stdout.take().expect("stdout");
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (done, events) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut events = Vec::new();
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let event = serde_json::from_str::<Value>(&line).expect("valid event");
            if event["type"] == "process_start" {
                let _ = started_tx.send(());
            }
            events.push(event);
        }
        let _ = done.send(events);
    });
    started_rx.recv_timeout(SPAWN_BOUND).expect("process_start");
    let frame = json!({"type": "prompt", "id": "p1", "text": "go", "epoch": 0, "n": 1});
    writeln!(stdin, "{}", sign_frame(&key, &frame)).expect("prompt frame");
    // Keep stdin open: an EOF would end the session by itself.
    std::mem::forget(stdin);
    let deadline = Instant::now() + SPAWN_BOUND;
    while received.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "the provider never saw a request"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    Session {
        child,
        sandbox,
        received,
        events,
    }
}

fn signal(child: &Child, sig: libc::c_int) {
    // SAFETY: signals a child this test spawned.
    assert_eq!(unsafe { libc::kill(child.id() as i32, sig) }, 0);
}

fn wait_exit(child: &mut Child, limit: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn stalled_case(tag: &str, sig: libc::c_int) {
    let mut stalled = None;
    let mut session = start_in_flight(tag, |dir| {
        let s = StalledStderr::new(dir);
        let end = s.child_end();
        stalled = Some(s);
        end
    });
    let mut stalled = stalled.expect("stalled stderr");
    // Let startup output through, then stop reading and fill the pipe.
    std::thread::sleep(Duration::from_millis(300));
    let _ = stalled.drain();
    stalled.stall();
    assert!(session.received.load(Ordering::SeqCst) >= 1);
    let started = Instant::now();
    signal(&session.child, sig);
    let status = wait_exit(&mut session.child, EXIT_BOUND);
    let elapsed = started.elapsed();
    assert!(
        status.is_some(),
        "one signal {sig} did not end the session within {EXIT_BOUND:?} on a stalled stderr"
    );
    assert!(elapsed < EXIT_BOUND, "took {elapsed:?}");
    // The forced path ends the process itself: it is an exit, not a harness kill.
    let status = status.expect("status");
    assert_eq!(
        status.code(),
        Some(128 + sig),
        "the watchdog exits with 128 + signal, not a harness kill: {status:?}"
    );
}

/// One SIGTERM, stalled stderr, turn in flight: exits within the bound.
#[test]
fn one_sigterm_with_a_stalled_stderr_exits_within_the_bound() {
    stalled_case("term-stalled", libc::SIGTERM);
}

/// One SIGINT, stalled stderr, turn in flight: exits within the bound.
#[test]
fn one_sigint_with_a_stalled_stderr_exits_within_the_bound() {
    stalled_case("int-stalled", libc::SIGINT);
}

#[test]
fn double_sigint_with_stalled_stderr_still_writes_one_last_process_end() {
    let mut stalled = None;
    let mut session = start_in_flight("double-int", |dir| {
        let s = StalledStderr::new(dir);
        let end = s.child_end();
        stalled = Some(s);
        end
    });
    let mut stalled = stalled.unwrap();
    stalled.stall();
    signal(&session.child, libc::SIGINT);
    std::thread::sleep(Duration::from_millis(250));
    signal(&session.child, libc::SIGINT);
    assert_eq!(
        wait_exit(&mut session.child, EXIT_BOUND).and_then(|s| s.code()),
        Some(130)
    );
    let events = session.events.recv_timeout(EXIT_BOUND).expect("stdout EOF");
    let ends: Vec<_> = events
        .iter()
        .filter(|e| e["type"] == "process_end")
        .collect();
    assert_eq!(ends.len(), 1, "{events:?}");
    assert_eq!(events.last(), ends.first().copied());
    assert_eq!(ends[0]["reason"], "signal");
    assert_eq!(ends[0]["exit_code"], 130);
}

/// Control: with a healthy (drained) stderr the same case still ends the session by itself.
#[test]
fn one_sigterm_with_a_healthy_stderr_still_exits_cleanly() {
    let mut session = start_in_flight("term-healthy", |_| Stdio::piped());
    let mut stderr = session.child.stderr.take().expect("stderr");
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    });
    let started = Instant::now();
    signal(&session.child, libc::SIGTERM);
    let status = wait_exit(&mut session.child, EXIT_BOUND).expect("exit");
    assert!(started.elapsed() < EXIT_BOUND);
    assert_eq!(
        status.code(),
        Some(0),
        "healthy stderr: the clean path ends the session"
    );
    let text = reader.join().expect("reader");
    assert!(
        text.contains("chela: received signal 15; ending the session"),
        "the first-signal line is still written on a healthy stderr:\n{text}"
    );
}

/// chela#339 round 1: a reader that is merely slow loses nothing. The pipe is full, one
/// SIGTERM, and the reader resumes at about 400 ms: both lines main would deliver (the
/// first-signal line and the turn-interrupted line) arrive, and the exit code is main's (0).
/// Failed on the first head, whose raw writer dropped each line after 200 ms.
#[test]
fn a_slow_reader_still_gets_every_line_and_the_clean_exit_code() {
    let mut stalled = None;
    let mut session = start_in_flight("term-slow-reader", |dir| {
        let s = StalledStderr::new(dir);
        let end = s.child_end();
        stalled = Some(s);
        end
    });
    let mut stalled = stalled.expect("stalled stderr");
    std::thread::sleep(Duration::from_millis(300));
    let mut text = stalled.drain();
    stalled.stall();
    let started = Instant::now();
    signal(&session.child, libc::SIGTERM);
    std::thread::sleep(Duration::from_millis(400));
    let status = loop {
        text.push_str(&stalled.drain());
        if let Some(status) = session.child.try_wait().expect("try_wait") {
            text.push_str(&stalled.drain());
            break status;
        }
        assert!(
            started.elapsed() < EXIT_BOUND,
            "no exit; stderr so far:\n{text}"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(
        text.contains("chela: received signal 15; ending the session"),
        "the first-signal line was lost to a slow reader:\n{text}"
    );
    assert!(
        text.contains("turn interrupted"),
        "the turn-interrupted line was lost to a slow reader:\n{text}"
    );
    assert_eq!(status.code(), Some(0), "same exit code as main: {status:?}");
}

/// chela#339 round 1: a stderr whose reader is gone (EPIPE) is a failed write, not a stall:
/// the exit is the clean one, the same as on main.
#[test]
fn one_sigterm_with_a_closed_stderr_reader_exits_cleanly() {
    let mut session = start_in_flight("term-epipe", |_| Stdio::piped());
    drop(session.child.stderr.take()); // the reader goes away: every write is EPIPE
    let started = Instant::now();
    signal(&session.child, libc::SIGTERM);
    let status = wait_exit(&mut session.child, EXIT_BOUND).expect("exit");
    assert!(started.elapsed() < EXIT_BOUND);
    assert_eq!(status.code(), Some(0), "same exit code as main: {status:?}");
}
