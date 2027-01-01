//! chela#827 PR-A: plain `--interactive`'s terminal-signal and interrupt-token
//! wiring, driven against the real binary with a loopback Anthropic mock
//! (SSE pattern from `subagent_e2e.rs`). Each test name maps to the frozen
//! boundary test in the PSak plan comment on chela#827; the AC it proves is
//! named in its doc comment.
//!
//! No `--input-format` flag: this is the plain line REPL (`run_interactive`'s
//! direct path), not session mode's framed protocol — plain mode needs no
//! `auth_init` handshake and no signed frames.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// AC-A2/AC-A3: the provider-drop and bash-teardown bound.
const TURN_BOUND: Duration = Duration::from_secs(6);
/// AC-A6: the terminal-signal exit bound.
const EXIT_BOUND: Duration = Duration::from_secs(10);
/// chela#967 / chela#860: the one bound for every harness readiness wait after
/// a spawn — the mock saw the expected request(s), the bash child is running.
/// It returns on the first observation, so passing runs are not slower; it
/// only caps how long host contention may delay chela's startup. A timeout
/// here is a harness failure, never evidence about the behaviour under test,
/// and its panic carries chela's stderr and the mock's request count.
const SPAWN_BOUND: Duration = Duration::from_secs(15);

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

fn text_sse(text: &str) -> String {
    sse(
        &format!(
            "event: content_block_start\n\
             data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"text\",\"text\":\"\"}}}}\n\n\
             event: content_block_delta\n\
             data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"{text}\"}}}}\n\n\
             event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n"
        ),
        "end_turn",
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

/// A loopback mock: the Nth connection (0-based) gets `scripts[min(n, last)]`,
/// after sleeping its delay — the delay is what gives a test a window to
/// signal chela while the request is still in flight (chela#827's provider
/// path drops the request future on cancel, closing the connection). The
/// returned counter increments the instant each request is fully read, so a
/// test can wait on an observed connection instead of guessing a sleep
/// duration — the guess races the test's own CPU load, which is exactly what
/// made `a1`/`a4` flaky under a concurrent `cargo test --workspace` run.
fn mock(scripts: Vec<(Duration, String)>) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    let (url, (received, _)) = spawn_mock(scripts, false, None);
    (url, received)
}

/// chela#836: like [`mock`], but records every provider request body in
/// arrival order, so a test can prove a line (the typed `STOP`) never
/// reached the model.
fn mock_recording(scripts: Vec<(Duration, String)>) -> (String, MockHandles) {
    let (url, handles) = spawn_mock(scripts, true, None);
    (url, handles)
}

/// chela#843: a script step whose delay is `HOLD` answers only once the test
/// calls [`Gate::release`] — an observed event, not a guessed time window.
const HOLD: Duration = Duration::MAX;

/// The bound on a `HOLD` step: past it the mock answers anyway, so a test
/// that failed before releasing cannot leave chela hanging on the socket.
const GATE_BOUND: Duration = Duration::from_secs(60);

/// Holds `HOLD` steps until released.
#[derive(Default)]
struct Gate(Mutex<bool>, std::sync::Condvar);

impl Gate {
    fn release(&self) {
        *self.0.lock().expect("gate") = true;
        self.1.notify_all();
    }

    fn wait(&self) {
        let guard = self.0.lock().expect("gate");
        let (_guard, timeout) = self
            .1
            .wait_timeout_while(guard, GATE_BOUND, |released| !*released)
            .expect("gate");
        if timeout.timed_out() {
            eprintln!("mock: HOLD step never released within {GATE_BOUND:?}; answering anyway");
        }
    }
}

/// [`mock_recording`] plus the [`Gate`] its `HOLD` steps wait on.
fn mock_gated(scripts: Vec<(Duration, String)>) -> (String, MockHandles, Arc<Gate>) {
    let gate = Arc::new(Gate::default());
    let (url, handles) = spawn_mock(scripts, true, Some(Arc::clone(&gate)));
    (url, handles, gate)
}

/// The received-request counter and the recorded request bodies.
type MockHandles = (Arc<std::sync::atomic::AtomicUsize>, Arc<Mutex<Vec<String>>>);

/// A reply that starts with `HTTP/` is written as-is (a status other than 200);
/// any other reply is an SSE body behind a 200 header.
fn spawn_mock(
    scripts: Vec<(Duration, String)>,
    record: bool,
    gate: Option<Arc<Gate>>,
) -> (String, MockHandles) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let scripts = Arc::new(scripts);
    let n = Arc::new(Mutex::new(0usize));
    let received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let (rx_count, rx_bodies) = (received.clone(), bodies.clone());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let (scripts, n, received, bodies, gate) = (
                scripts.clone(),
                n.clone(),
                rx_count.clone(),
                rx_bodies.clone(),
                gate.clone(),
            );
            std::thread::spawn(move || {
                if let Some(body) = read_request(&mut stream) {
                    if record {
                        bodies.lock().expect("bodies").push(body);
                    }
                    received.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let index = {
                        let mut guard = n.lock().expect("n");
                        let i = (*guard).min(scripts.len() - 1);
                        *guard += 1;
                        i
                    };
                    let (delay, reply) = &scripts[index];
                    if *delay == HOLD {
                        gate.as_ref().expect("a HOLD step needs mock_gated").wait();
                    } else {
                        std::thread::sleep(*delay);
                    }
                    let _ = if reply.starts_with("HTTP/") {
                        stream.write_all(reply.as_bytes())
                    } else {
                        write!(
                            stream,
                            "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{reply}"
                        )
                    };
                }
            });
        }
    });
    (url, (received, bodies))
}

/// Blocks until `counter` reaches at least `at_least`, or panics after `limit`
/// — the request-received synchronization point for `mock()`.
fn wait_for_requests(counter: &std::sync::atomic::AtomicUsize, at_least: usize, limit: Duration) {
    let deadline = Instant::now() + limit;
    while counter.load(std::sync::atomic::Ordering::SeqCst) < at_least {
        assert!(
            Instant::now() < deadline,
            "only {} of {at_least} expected request(s) reached the mock within {limit:?}",
            counter.load(std::sync::atomic::Ordering::SeqCst)
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A sandbox root with `home`, `chela-home` and `tmp`, removed on drop.
struct Sandbox(PathBuf);

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("chela-827-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["home", "chela-home", "tmp"] {
            std::fs::create_dir_all(root.join(dir)).expect("sandbox");
        }
        Self(root)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A live plain `--interactive` chela, its JSON event stream, and its stderr.
struct PlainSession {
    child: Child,
    stdin: Option<ChildStdin>,
    events: Receiver<Value>,
    /// chela#839: every parsed event, retained for whole-stream comparisons.
    log: Arc<Mutex<Vec<Value>>>,
    stderr: Arc<Mutex<String>>,
    /// chela#950: the PTY master and the slave's termios before chela ran.
    tty: Option<(std::fs::File, libc::termios)>,
    /// chela#963: bytes typed at the PTY so far (the reader-parked probe).
    typed: usize,
    _sandbox: Sandbox,
}

impl PlainSession {
    /// `ignore_terminal_signals`: pre_exec sets HUP/INT to `SIG_IGN` before the
    /// exec, mimicking a parent (e.g. agent-runner) that launched chela that
    /// way (AC-A5 / test A4).
    fn start(tag: &str, url: &str, ignore_terminal_signals: bool) -> Self {
        Self::launch(
            Sandbox::new(tag),
            url,
            ignore_terminal_signals,
            None,
            false,
            false,
        )
    }

    /// chela#843: stderr on a PTY, so chela's tty-only acks (`steering: …`,
    /// `no turn running; …`) are emitted — they name which branch ran.
    fn start_stderr_tty(tag: &str, url: &str) -> Self {
        Self::launch(Sandbox::new(tag), url, false, None, true, false)
    }

    fn launch(
        sandbox: Sandbox,
        url: &str,
        ignore_terminal_signals: bool,
        slave: Option<std::os::fd::OwnedFd>,
        stderr_tty: bool,
        controlling_tty: bool,
    ) -> Self {
        Self::launch_with(
            sandbox,
            url,
            ignore_terminal_signals,
            slave,
            stderr_tty,
            controlling_tty,
            &[],
        )
    }

    fn launch_with(
        sandbox: Sandbox,
        url: &str,
        ignore_terminal_signals: bool,
        slave: Option<std::os::fd::OwnedFd>,
        stderr_tty: bool,
        controlling_tty: bool,
        extra: &[&str],
    ) -> Self {
        let (stderr_source, stderr_master) = if stderr_tty {
            let (master, slave) = open_pty();
            (Stdio::from(slave), Some(master))
        } else {
            (Stdio::piped(), None)
        };
        let framed = !extra.is_empty();
        let ctty_fd = if framed {
            slave.as_ref().map_or(0, AsRawFd::as_raw_fd)
        } else {
            0
        };
        let root = sandbox.0.clone();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
        cmd.args([
            "--interactive",
            "--output-format",
            "stream-json",
            "--policy",
            "allow-all",
        ])
        .args(extra)
        .current_dir(&root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("chela-home"))
        .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
        .env("TMPDIR", root.join("tmp"))
        .env("CHELA_MODEL", "claude-opus-5")
        // chela#836: the s* tests match queued lines by their `task_start`
        // prompt text, which is only emitted when prompt logging is on.
        .env("CHELA_LOG_PROMPTS", "1")
        .env("ANTHROPIC_API_KEY", "fixture-provider-key-for-tests")
        .env("ANTHROPIC_BASE_URL", url)
        .stdin(if framed {
            Stdio::piped()
        } else {
            slave
                .as_ref()
                .map_or_else(Stdio::piped, |fd| Stdio::from(fd.try_clone().unwrap()))
        })
        .stdout(Stdio::piped())
        .stderr(stderr_source);
        if controlling_tty {
            // chela#963: `reader_parked` counts the stdin thread's read bytes, so
            // that thread must read nothing but stdin. Without a fixed arena cap
            // glibc reads /sys/devices/system/cpu/online ("0-7\n", 4 bytes) from
            // whichever thread first needs a second malloc arena — under load,
            // sometimes this one (seen in 2 of 60 contended runs).
            cmd.env("MALLOC_ARENA_MAX", "1");
            // SAFETY: setsid + TIOCSCTTY in the child between fork and exec make
            // the PTY its controlling terminal (Ctrl-C then raises SIGINT).
            unsafe {
                cmd.pre_exec(move || {
                    if libc::setsid() < 0 || libc::ioctl(ctty_fd, libc::TIOCSCTTY as _, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        // The shell that runs the tests may itself ignore SIGHUP; do not inherit that.
        let disposition = if ignore_terminal_signals {
            libc::SIG_IGN
        } else {
            libc::SIG_DFL
        };
        // SAFETY: only signal dispositions are touched, in the child after
        // fork and before exec.
        unsafe {
            cmd.pre_exec(move || {
                libc::signal(libc::SIGHUP, disposition);
                libc::signal(libc::SIGINT, disposition);
                Ok(())
            });
        }
        let mut child = cmd.spawn().expect("spawn chela");
        drop(cmd); // closes the parent copy of a PTY slave
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("stdout");
        let mut stderr_pipe: Box<dyn Read + Send> = match stderr_master {
            Some(master) => Box::new(master),
            None => Box::new(child.stderr.take().expect("stderr")),
        };
        let stderr = Arc::new(Mutex::new(String::new()));
        let sink = stderr.clone();
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n @ 1..) = stderr_pipe.read(&mut chunk) {
                sink.lock()
                    .expect("stderr")
                    .push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        });
        let (sender, events) = mpsc::channel();
        let log = Arc::new(Mutex::new(Vec::new()));
        let sink_log = Arc::clone(&log);
        std::thread::spawn(move || {
            use std::io::{BufRead, BufReader};
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(value) = serde_json::from_str::<Value>(&line) {
                    sink_log.lock().expect("log").push(value.clone());
                    let _ = sender.send(value);
                }
            }
        });
        Self {
            child,
            stdin,
            events,
            log,
            stderr,
            tty: None,
            typed: 0,
            _sandbox: sandbox,
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn send_line(&mut self, text: &str) {
        writeln!(self.stdin.as_mut().expect("stdin already closed"), "{text}")
            .expect("write stdin line");
    }

    /// chela#836 AC-3: several lines in ONE write, like a pasted multi-line
    /// block — the reader must see them as separate lines in input order.
    fn write_all(&mut self, text: &str) {
        self.stdin
            .as_mut()
            .expect("stdin already closed")
            .write_all(text.as_bytes())
            .expect("write stdin bytes");
    }

    /// Drops the write end of chela's stdin — the moral equivalent of a FIFO
    /// writer going away (chela#832 AC-B1/AC-B2 — see `b3_idle_stdin_eof_…`
    /// and `b1_stdin_writer_closing_mid_turn_…` below for which test proves
    /// which AC): the next `read_line` chela makes sees EOF.
    fn close_stdin(&mut self) {
        self.stdin = None;
    }

    fn wait_for(&self, limit: Duration, pred: impl Fn(&Value) -> bool) -> Option<Value> {
        let deadline = Instant::now() + limit;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            match self.events.recv_timeout(remaining) {
                Ok(value) if pred(&value) => return Some(value),
                Ok(_) => continue,
                Err(_) => return None,
            }
        }
    }

    fn turn_end_with(&self, limit: Duration, stop_reason: &str) -> Option<Value> {
        self.wait_for(limit, |e| {
            e["type"] == "turn_end" && e["stop_reason"] == stop_reason
        })
    }

    fn stderr_contains(&self, needle: &str, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            if self.stderr.lock().expect("stderr").contains(needle) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// `true` once the process has exited (bounded poll — never blocks past `limit`).
    fn wait_exit(&mut self, limit: Duration) -> Option<std::process::ExitStatus> {
        let deadline = Instant::now() + limit;
        loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// chela#967: what a harness timeout must carry — the mock's received
    /// request count and the tail of chela's stderr.
    fn evidence(&self, received: &std::sync::atomic::AtomicUsize) -> String {
        let stderr = self.stderr.lock().expect("stderr").clone();
        timeout_evidence(request_count(received), &stderr)
    }

    /// The mock saw at least `at_least` requests, within [`SPAWN_BOUND`].
    fn await_requests(&self, received: &std::sync::atomic::AtomicUsize, at_least: usize) {
        let deadline = Instant::now() + SPAWN_BOUND;
        while request_count(received) < at_least {
            if Instant::now() >= deadline {
                panic!(
                    "{}",
                    spawn_timeout_message(
                        &format!("fewer than {at_least} request(s) reached the mock"),
                        &self.evidence(received)
                    )
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// chela emitted `process_start`, within [`SPAWN_BOUND`]: it is past its
    /// startup (fd sweep, signal reset) and about to read stdin.
    fn await_process_start(&self, received: &std::sync::atomic::AtomicUsize) {
        if self
            .wait_for(SPAWN_BOUND, |e| e["type"] == "process_start")
            .is_none()
        {
            panic!(
                "{}",
                spawn_timeout_message("no process_start event", &self.evidence(received))
            );
        }
    }

    /// A process matching `marker` is running, within [`SPAWN_BOUND`].
    fn await_marker(&self, marker: &str, received: &std::sync::atomic::AtomicUsize, what: &str) {
        if !wait_marker_alive(marker, SPAWN_BOUND) {
            panic!(
                "{}",
                spawn_timeout_message(
                    &format!("{what} — no process matched {marker}"),
                    &self.evidence(received)
                )
            );
        }
    }
}

/// chela#967 / chela#1021: the evidence half of a harness timeout — how many
/// requests the mock saw and the last 2000 characters of chela's stderr. A
/// function of plain values, so its text is tested without a real timeout.
fn timeout_evidence(requests: usize, stderr: &str) -> String {
    let chars: Vec<char> = stderr.chars().collect();
    let tail: String = chars[chars.len().saturating_sub(2000)..].iter().collect();
    format!("mock saw {requests} request(s); chela stderr tail:\n{tail}")
}

/// The whole panic text of a [`SPAWN_BOUND`] readiness timeout.
fn spawn_timeout_message(what: &str, evidence: &str) -> String {
    format!("harness: {what} within {SPAWN_BOUND:?} (SPAWN_BOUND) — {evidence}")
}

/// chela#1021 (Q3): the timeout diagnostic names the harness, the bound, the
/// mock's request count and the stderr tail (its last 2000 characters only).
#[test]
fn q3_a_spawn_timeout_message_carries_the_bound_the_request_count_and_the_stderr_tail() {
    let stderr = format!("{}BOOT\n{}", "h".repeat(10), "t".repeat(1995));
    let evidence = timeout_evidence(3, &stderr);
    assert_eq!(
        evidence,
        format!(
            "mock saw 3 request(s); chela stderr tail:\nBOOT\n{}",
            "t".repeat(1995)
        ),
        "the tail keeps the last 2000 characters"
    );
    assert_eq!(
        timeout_evidence(0, "é"),
        "mock saw 0 request(s); chela stderr tail:\né",
        "a short, non-ASCII stderr is kept whole"
    );
    assert_eq!(
        spawn_timeout_message("fewer than 2 request(s) reached the mock", "mock saw 1 …"),
        "harness: fewer than 2 request(s) reached the mock within 15s (SPAWN_BOUND) — mock saw 1 …"
    );
}

impl Drop for PlainSession {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.wait_exit(EXIT_BOUND);
    }
}

fn send_signal(pid: u32, signal: libc::c_int) {
    // SAFETY: kill(2) on a pid this process owns (its own child).
    let result = unsafe { libc::kill(pid as libc::pid_t, signal) };
    assert_eq!(result, 0, "kill({pid}, {signal}) failed");
}

/// Whether `pid` still exists.
fn pid_exists(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    }
    // No `/proc` off Linux: `kill(pid, 0)` answers the same question, zombies
    // included (chela#1008).
    #[cfg(not(target_os = "linux"))]
    {
        let pid = libc::pid_t::try_from(pid).expect("pid fits pid_t");
        // SAFETY: signal 0 only checks that the process exists.
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        alive || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

/// `ps -o state=` for `pid` (off Linux): `S`/`I` asleep, `R` running.
#[cfg(not(target_os = "linux"))]
fn process_state(pid: u32) -> Result<String, String> {
    let out = Command::new("ps")
        .args(["-o", "state=", "-p", &pid.to_string()])
        .output()
        .map_err(|e| format!("ps did not run: {e}"))?;
    let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || state.is_empty() {
        return Err(format!("ps listed nothing for pid {pid}: {out:?}"));
    }
    Ok(state)
}

/// A `/proc/<pid>/status` field's raw value (after the first run of whitespace).
#[cfg(target_os = "linux")]
fn status_field(pid: u32, field: &str) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    text.lines()
        .find_map(|line| line.strip_prefix(&format!("{field}:")))
        .map(|v| v.trim().to_string())
}

/// Whether any of `signals` (1-based signal numbers) is set in a `/proc` hex sigmask.
#[cfg(target_os = "linux")]
fn mask_has_any(mask_hex: &str, signals: &[libc::c_int]) -> bool {
    let value = u64::from_str_radix(mask_hex, 16).unwrap_or(0);
    signals.iter().any(|&s| value & (1u64 << (s - 1)) != 0)
}

/// `pgrep -f marker` exit status, as the open-failure-detecting pattern this
/// codebase already uses for "is anything matching still alive"
/// (chela-tools bash.rs: `a_timed_out_sandboxed_command_leaves_nothing_running`):
/// exit 1 means no match (the success case here); anything above 1 means the
/// probe itself is broken, which must fail loud rather than read as "gone".
fn marker_alive(marker: &str) -> bool {
    let probe = Command::new("pgrep")
        .args(["-f", marker])
        .output()
        .expect("pgrep must be available for this test to mean anything");
    assert!(
        probe.status.code().is_some_and(|c| c <= 1),
        "pgrep itself failed ({:?}); cannot tell whether {marker} survived",
        probe.status
    );
    probe.status.success()
}

fn wait_marker_alive(marker: &str, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        if marker_alive(marker) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_marker_gone(marker: &str, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        if !marker_alive(marker) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Test A1 / AC-A2: SIGINT during a provider stream ends the turn
/// `interrupted` within 6 s, and the REPL takes the next line as a new turn.
#[test]
fn a1_sigint_during_a_provider_stream_interrupts_then_the_next_line_runs_a_new_turn() {
    let (url, received) = mock(vec![
        (Duration::from_secs(3), text_sse("first")),
        (Duration::ZERO, text_sse("second")),
    ]);
    let mut session = PlainSession::start("a1", &url, false);
    session.send_line("first prompt");
    // Wait for the request to actually reach the mock before signalling, so
    // this is a genuine mid-stream interrupt rather than a race with connect.
    session.await_requests(&received, 1);
    let started = Instant::now();
    send_signal(session.pid(), libc::SIGINT);
    assert!(
        session.turn_end_with(TURN_BOUND, "interrupted").is_some(),
        "no interrupted turn_end within {TURN_BOUND:?}"
    );
    assert!(started.elapsed() < TURN_BOUND, "{:?}", started.elapsed());
    assert!(session.is_alive(), "the REPL must survive one SIGINT");

    session.send_line("second prompt");
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "the next line never ran a normal turn after the interrupt"
    );
}

/// Test A2 / AC-A3 (+ AC-A8): SIGINT during a bash call kills the bash
/// process group within 6 s and the REPL stays alive; the bash child's
/// blocked-signal mask is empty (it did not inherit chela's block).
#[test]
fn a2_sigint_during_bash_kills_the_group_and_the_repl_stays_alive() {
    let marker = format!("chela-827-a2-{}", std::process::id());
    let (url, received) = mock(vec![
        (
            Duration::ZERO,
            tool_call_sse(
                "t1",
                "bash",
                &json!({"command": format!("sleep 300; : {marker}")}),
            ),
        ),
        (Duration::ZERO, text_sse("done")),
    ]);
    let mut session = PlainSession::start("a2", &url, false);
    session.send_line("run it");
    session.await_marker(&marker, &received, "the bash child never started");

    // AC-A8: the child must not have inherited chela's blocked terminal set.
    // Linux-only observation (chela#1008): SigBlk comes from /proc/<pid>/status; the
    // teardown and the REPL's survival below are checked everywhere.
    #[cfg(target_os = "linux")]
    {
        let probe = Command::new("pgrep")
            .args(["-f", &marker])
            .output()
            .expect("pgrep");
        let bash_pid: u32 = String::from_utf8_lossy(&probe.stdout)
            .lines()
            .next()
            .and_then(|l| l.trim().parse().ok())
            .expect("bash pid");
        // chela#647: bash itself blocks SIGINT, and SIGTERM around a fork, for a moment, so the
        // mask is read again until it is clear. A mask chela left would never clear.
        let deadline = Instant::now() + TURN_BOUND;
        loop {
            let sig_blk = status_field(bash_pid, "SigBlk").expect("SigBlk field");
            // chela#827 PR-A review (round 3, pr-test-analyzer Medium finding):
            // SIGQUIT joined the blocked terminal set (interactive_signals.rs
            // `terminal_sigset()`) — covered here too, not just HUP/INT/TERM.
            let terminal = [libc::SIGHUP, libc::SIGINT, libc::SIGTERM, libc::SIGQUIT];
            if !mask_has_any(&sig_blk, &terminal) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "bash child inherited a blocked terminal-signal mask: SigBlk={sig_blk}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    let started = Instant::now();
    send_signal(session.pid(), libc::SIGINT);
    assert!(
        wait_marker_gone(&marker, TURN_BOUND),
        "the bash process group survived its SIGINT teardown"
    );
    assert!(started.elapsed() < TURN_BOUND, "{:?}", started.elapsed());
    assert!(
        session.is_alive(),
        "the REPL must survive the bash teardown"
    );
    assert!(session.turn_end_with(TURN_BOUND, "interrupted").is_some());
}

/// Test A3 / AC-A4: two SIGINTs within the 2 s window force exit 130, and no
/// tracked process group survives.
#[test]
fn a3_two_sigints_within_the_window_force_exit_130() {
    let marker = format!("chela-827-a3-{}", std::process::id());
    let (url, received) = mock(vec![(
        Duration::ZERO,
        tool_call_sse(
            "t1",
            "bash",
            &json!({"command": format!("sleep 300; : {marker}")}),
        ),
    )]);
    let mut session = PlainSession::start("a3", &url, false);
    session.send_line("run it");
    session.await_marker(&marker, &received, "the bash child never started");

    send_signal(session.pid(), libc::SIGINT);
    std::thread::sleep(Duration::from_millis(200)); // well inside the 2 s double-tap window
    send_signal(session.pid(), libc::SIGINT);

    let status = session
        .wait_exit(Duration::from_secs(5))
        .expect("chela did not exit after a double SIGINT");
    assert_eq!(status.code(), Some(130));
    assert!(
        wait_marker_gone(&marker, Duration::from_secs(2)),
        "a tracked process group survived the forced exit"
    );
}

/// chela#705: a double Ctrl-C tells the line typed ahead, masked and shortened.
#[test]
fn a_double_ctrl_c_tells_the_line_typed_ahead() {
    let marker = format!("chela-705-ahead-{}", std::process::id());
    let (url, received) = mock(vec![(
        Duration::ZERO,
        tool_call_sse(
            "t1",
            "bash",
            &json!({"command": format!("sleep 300; : {marker}")}),
        ),
    )]);
    let (master, slave) = open_pty();
    let initial = termios_of(&master);
    let mut session = PlainSession::launch(
        Sandbox::new("typed-ahead"),
        &url,
        false,
        Some(slave),
        true,
        true,
    );
    session.tty = Some((master, initial));
    session.wait_ready();
    session.type_bytes(b"run it\n");
    session.await_marker(&marker, &received, "the bash child never started");

    let value = "Zq8".repeat(12);
    let unsent = format!(
        "typed ahead {}{value} {}",
        ["gh", "p_"].concat(),
        "word ".repeat(30)
    );
    session.type_bytes(format!("{unsent}\n").as_bytes());
    assert!(session.stderr_contains("chela: queued", TURN_BOUND));

    // Use in-band interrupts from the same read burst: an external SIGINT gap
    // can give the REPL time to take the queued input before the second interrupt.
    session.type_bytes(b"\x03\x03");

    let status = session
        .wait_exit(Duration::from_secs(5))
        .expect("chela did not exit after a double SIGINT");
    assert_eq!(status.code(), Some(130));
    assert!(session.stderr_contains("not run (quit): typed ahead [REDACTED:", TURN_BOUND));
    let stderr = session.stderr.lock().unwrap();
    let line = stderr
        .lines()
        .find(|line| line.contains("not run (quit): typed ahead"))
        .unwrap();
    assert!(!line.contains(&value) && line.ends_with('…'));
    assert!(
        wait_marker_gone(&marker, Duration::from_secs(2)),
        "a tracked process group survived the forced exit"
    );
}

// A first Ctrl-C cancels the turn and also reaches a hook in its own group.
#[test]
fn first_terminal_ctrl_c_reaches_an_isolated_pre_tool_hook() {
    let (url, _) = mock(vec![(
        Duration::ZERO,
        tool_call_sse("hook", "bash", &json!({"command": ":"})),
    )]);
    let sandbox = Sandbox::new("hook-ctrl-c");
    let root = &sandbox.0;
    let ready = root.join("hook-ready");
    let interrupted = root.join("hook-interrupted");
    std::fs::write(
        root.join("chela-home/config.json"),
        json!({"hooks": {"PreToolUse": [{
            "tool": "bash", "timeout_secs": 30,
            "command": ["/bin/sh", "-c", concat!(
                "sleep 300 </dev/null >/dev/null 2>&1 & child=$!; ",
                "trap 'kill \"$child\"; wait \"$child\"; echo interrupted > \"$2\"; exit 1' INT; ",
                "echo ready > \"$1\"; wait"
            ), "hook", &ready, &interrupted]
        }]}})
        .to_string(),
    )
    .unwrap();
    let mut session = PlainSession::launch_pty(sandbox, &url, true, false);
    session.wait_ready();
    session.type_bytes(b"run it\r");
    let limit = Duration::from_secs(30);
    let start = Instant::now();
    loop {
        if ready.exists() {
            break;
        }
        assert!(
            start.elapsed() < limit,
            "pre-tool hook did not start: {:?}",
            session.stderr
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    session.type_bytes(b"\x03");
    let ended = session.turn_end_with(limit, "interrupted");
    assert!(interrupted.exists(), "first Ctrl-C did not reach the hook");
    assert!(ended.is_some(), "the turn was not interrupted");
    assert!(session.is_alive(), "first Ctrl-C exited the REPL");
}

// The hook allows the tool if it finishes normally, even after trapping INT.
#[cfg(any(target_os = "linux", target_os = "macos"))]
struct FramedHook {
    session: PlainSession,
    pids: Vec<u32>,
    key: chela_transport::session_spool::input::SessionKey,
    n: u64,
    tty_slave: Option<std::os::fd::OwnedFd>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl FramedHook {
    fn start(tag: &str, tty: bool, int_trap: &str) -> Self {
        let (url, _) = mock(vec![(
            Duration::ZERO,
            tool_call_sse("hook", "bash", &json!({"command": "touch tool-ran"})),
        )]);
        let sandbox = Sandbox::new(tag);
        std::fs::write(
            sandbox.0.join("chela-home/config.json"),
            json!({"hooks": {"PreToolUse": [{
                "tool": "bash", "timeout_secs": 15, "fail_mode": "open",
                "command": ["/bin/sh", "-c", format!(
                    "trap '' TERM; sleep 300 & child=$!; {int_trap}; \
                     printf '%s %s\\n' $$ \"$child\" > hook.tmp; mv hook.tmp hook-ready; wait"
                )]
            }]}})
            .to_string(),
        )
        .unwrap();
        let (master, slave, tty_guard) = if tty {
            let (master, slave) = open_pty();
            let initial = termios_of(&master);
            let tty_guard = slave.try_clone().unwrap();
            (Some((master, initial)), Some(slave), Some(tty_guard))
        } else {
            (None, None, None)
        };
        let mut session = PlainSession::launch_with(
            sandbox,
            &url,
            false,
            slave,
            false,
            tty,
            &["--input-format", "stream-json"],
        );
        session.tty = master;
        let auth = r#"{"type":"auth_init","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#;
        let key = chela_transport::session_spool::input::parse_auth_init_line(auth).unwrap();
        let mut hook = Self {
            session,
            pids: Vec::new(),
            key,
            n: 0,
            tty_slave: tty_guard,
        };
        hook.session.send_line(auth);
        assert!(
            hook.session
                .wait_for(SPAWN_BOUND, |e| e["type"] == "process_start")
                .is_some(),
            "{:?}",
            hook.session.stderr
        );
        hook
    }

    fn frame(&mut self, mut frame: Value) {
        self.n += 1;
        frame["epoch"] = json!(0);
        frame["n"] = json!(self.n);
        self.session
            .send_line(&chela_transport::session_spool::input::sign_frame(
                &self.key, &frame,
            ));
    }

    fn prompt(&mut self) {
        let ready = self.session._sandbox.0.join("hook-ready");
        self.frame(json!({"type": "prompt", "id": format!("p{}", self.n), "text": format!("run it {}", self.n)}));
        let start = Instant::now();
        loop {
            if let Ok(pids) = std::fs::read_to_string(&ready) {
                self.pids = pids
                    .split_whitespace()
                    .map(|pid| pid.parse().unwrap())
                    .collect();
                assert_eq!(self.pids.len(), 2);
                break;
            }
            assert!(
                start.elapsed() < SPAWN_BOUND,
                "hook did not start: {:?}",
                self.session.stderr
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn file(&self, name: &str) -> bool {
        self.session._sandbox.0.join(name).exists()
    }

    fn assert_gone(&self) {
        let deadline = Instant::now() + Duration::from_secs(4);
        while self.pids.iter().any(|pid| hook_member_running(*pid)) {
            assert!(
                Instant::now() < deadline,
                "hook or sleep still alive: {:?}; {:?}",
                self.pids,
                self.session.stderr
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for FramedHook {
    fn drop(&mut self) {
        for &pid in &self.pids {
            if hook_member_running(pid) {
                // SAFETY: only the exact PIDs this hook reported.
                unsafe { libc::kill(pid as i32, libc::SIGKILL) };
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn hook_member_running(pid: u32) -> bool {
    let out = Command::new("/bin/ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    let state = String::from_utf8_lossy(&out.stdout);
    let state = state.trim();
    !state.is_empty() && !state.starts_with('Z')
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const TRAP_INT_OK: &str =
    "trap 'kill -KILL \"$child\" 2>/dev/null; wait \"$child\"; touch got-int; exit 0' INT";

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn framed_hook_interrupt_frame_cancels_without_running_the_tool() {
    let mut hook = FramedHook::start("hook-frame", false, TRAP_INT_OK);
    hook.frame(json!({"type": "interrupt", "id": "idle"}));
    let ack = hook
        .session
        .wait_for(SPAWN_BOUND, |e| e["input_id"] == "idle")
        .unwrap();
    assert_eq!(ack["reason"], "no_turn_running");
    hook.prompt();
    assert!(!hook.file("got-int"));
    hook.frame(json!({"type": "interrupt", "id": "running"}));
    assert!(hook
        .session
        .turn_end_with(TURN_BOUND, "interrupted")
        .is_some());
    assert!(hook.file("got-int"));
    assert!(!hook.file("tool-ran"));
    hook.assert_gone();
    assert!(hook.session.is_alive());

    hook.frame(json!({"type": "interrupt", "id": "between"}));
    let ack = hook
        .session
        .wait_for(SPAWN_BOUND, |e| e["input_id"] == "between")
        .unwrap();
    assert_eq!(ack["reason"], "no_turn_running");
    for name in ["got-int", "hook-ready"] {
        std::fs::remove_file(hook.session._sandbox.0.join(name)).unwrap();
    }
    hook.prompt();
    assert!(!hook.file("got-int"));
    hook.frame(json!({"type": "interrupt", "id": "running-again"}));
    let ack = hook
        .session
        .wait_for(SPAWN_BOUND, |e| e["input_id"] == "running-again")
        .unwrap();
    assert_eq!(ack["status"], "accepted");
    hook.assert_gone();
    assert!(hook.file("got-int"));
    assert!(!hook.file("tool-ran"));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn framed_hook_first_signal_ends_the_session_cooperatively() {
    for (tag, signal) in [
        ("term", libc::SIGTERM),
        ("hup", libc::SIGHUP),
        ("int", libc::SIGINT),
    ] {
        let mut hook = FramedHook::start(tag, false, TRAP_INT_OK);
        hook.prompt();
        send_signal(hook.session.pid(), signal);
        assert!(hook
            .session
            .wait_for(TURN_BOUND, |e| e["type"] == "process_end"
                && e["reason"] == "signal")
            .is_some());
        assert!(hook.file("got-int"));
        assert!(!hook.file("tool-ran"));
        hook.assert_gone();
        assert!(hook.session.wait_exit(EXIT_BOUND).is_some());
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn framed_hook_first_terminal_ctrl_c_allows_process_end() {
    let mut hook = FramedHook::start("hook-framed-ctrl-c", true, TRAP_INT_OK);
    hook.prompt();
    hook.session.type_bytes(b"\x03");
    std::thread::sleep(Duration::from_millis(300));
    if hook.session.is_alive() {
        hook.session.type_bytes(b"\x03");
    }
    assert!(hook
        .session
        .wait_for(TURN_BOUND, |e| e["type"] == "process_end"
            && e["reason"] == "signal")
        .is_some());
    assert!(hook.file("got-int"));
    assert!(!hook.file("tool-ran"));
    hook.assert_gone();
    hook.session.close_stdin();
    drop(hook.session.tty.take());
    drop(hook.tty_slave.take());
    assert!(hook.session.wait_exit(EXIT_BOUND).is_some());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn framed_double_ctrl_c_writes_one_last_process_end() {
    let mut hook = FramedHook::start("framed-double-int", true, "trap '' INT");
    hook.prompt();
    send_signal(hook.session.pid(), libc::SIGINT);
    std::thread::sleep(Duration::from_millis(250));
    if hook.session.is_alive() {
        send_signal(hook.session.pid(), libc::SIGINT);
    }
    let status = hook.session.wait_exit(EXIT_BOUND).and_then(|s| s.code());
    while hook.session.events.recv_timeout(EXIT_BOUND).is_ok() {}
    let events = hook.session.log.lock().unwrap();
    let ends: Vec<_> = events
        .iter()
        .filter(|e| e["type"] == "process_end")
        .collect();
    assert_eq!(ends.len(), 1, "{events:?}");
    assert_eq!(events.last(), ends.first().copied());
    assert_eq!(ends[0]["reason"], "signal");
    assert_eq!(ends[0]["exit_code"], 130);
    assert_eq!(status, Some(130));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn framed_hook_ignoring_int_is_killed_before_its_timeout() {
    let mut hook = FramedHook::start("hook-ignore-int", false, "trap '' INT");
    hook.prompt();
    hook.frame(json!({"type": "interrupt", "id": "running"}));
    assert!(hook
        .session
        .turn_end_with(TURN_BOUND, "interrupted")
        .is_some());
    assert!(!hook.file("tool-ran"));
    hook.assert_gone();
}

// Keep the second TERM inside the hook deadline, just as chela-tui does.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn framed_hook_is_gone_after_tui_term_escalation() {
    let mut hook = FramedHook::start("hook-tui-terms", false, "trap '' INT");
    hook.prompt();
    for signal in [libc::SIGTERM, libc::SIGTERM, libc::SIGKILL] {
        if !hook.session.is_alive() {
            break;
        }
        send_signal(hook.session.pid(), signal);
        std::thread::sleep(Duration::from_millis(500));
    }
    hook.assert_gone();
    assert!(hook.session.wait_exit(EXIT_BOUND).is_some());
}

/// Test A4 / AC-A5: launched with HUP and INT inherited as `SIG_IGN`, chela
/// still resets them to `SIG_DFL` before blocking, so test A1's interrupt
/// still fires, and `/proc/<pid>/status` SigIgn never carries either bit.
#[test]
fn a4_sigint_reaches_chela_even_when_inherited_as_sig_ignore() {
    let (url, received) = mock(vec![
        (Duration::from_secs(3), text_sse("first")),
        (Duration::ZERO, text_sse("second")),
    ]);
    let mut session = PlainSession::start("a4", &url, true);

    // Poll rather than assert at once: the reset races the test harness
    // reading /proc right after spawn, before chela's first line of `main`
    // has necessarily run.
    // Linux-only observation (chela#1008): SigIgn comes from /proc/<pid>/status (macOS
    // `ps` has no ignored-signal column); the interrupt below proves the reset everywhere.
    #[cfg(target_os = "linux")]
    {
        let deadline = Instant::now() + SPAWN_BOUND;
        let sig_ign = loop {
            // chela#1010: a missing field is a failed observation, never "not ignored".
            let sig_ign = status_field(session.pid(), "SigIgn").unwrap_or_else(|| {
                panic!(
                    "harness: no SigIgn field in /proc/{}/status — {}",
                    session.pid(),
                    session.evidence(&received)
                )
            });
            if !mask_has_any(&sig_ign, &[libc::SIGHUP, libc::SIGINT]) || Instant::now() >= deadline
            {
                break sig_ign;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(
            !mask_has_any(&sig_ign, &[libc::SIGHUP, libc::SIGINT]),
            "HUP/INT still SIG_IGN {SPAWN_BOUND:?} (SPAWN_BOUND) after the spawn: SigIgn={sig_ign}"
        );
    }

    session.send_line("first prompt");
    session.await_requests(&received, 1);
    send_signal(session.pid(), libc::SIGINT);
    assert!(
        session.turn_end_with(TURN_BOUND, "interrupted").is_some(),
        "SIGINT did not reach chela despite the inherited SIG_IGN"
    );
    assert!(session.is_alive());
}

/// Test A5 / AC-A6: SIGHUP mid-turn, while a subagent is running, kills
/// chela and the subagent within 10 s, exit code 128+SIGHUP.
#[test]
fn a5_sighup_mid_turn_kills_the_subagent_and_exits() {
    let sandbox = Sandbox::new("a5");
    let root = sandbox.0.clone();
    std::fs::create_dir_all(root.join("home/.claude/agents")).expect("agents dir");
    std::fs::write(
        root.join("home/.claude/agents/sub.md"),
        "---\nname: sub\ndescription: a subagent\ntools: Read\nmodel: sonnet\n---\nYou are a subagent.",
    )
    .expect("agent definition");

    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let Some(body) = read_request(&mut stream) else {
                    return;
                };
                // The parent offers `agent`; the subagent's own request does not.
                let reply = if body.contains(r#""name":"agent""#) {
                    tool_call_sse(
                        "t1",
                        "agent",
                        &json!({"subagent_type": "sub", "description": "d", "prompt": "go"}),
                    )
                } else {
                    // The subagent is left hanging — "running" for this test's purposes.
                    std::thread::sleep(Duration::from_secs(20));
                    text_sse("too late")
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{reply}"
                );
            });
        }
    });

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
    cmd.args([
        "--interactive",
        "--output-format",
        "stream-json",
        "--policy",
        "allow-all",
    ])
    .current_dir(root.join("home"))
    .env_clear()
    .env("PATH", std::env::var_os("PATH").unwrap_or_default())
    .env("HOME", root.join("home"))
    .env("CHELA_HOME", root.join("chela-home"))
    .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
    .env("TMPDIR", root.join("tmp"))
    .env("CHELA_MODEL", "claude-opus-5")
    .env("CHELA_EVENT_LOG", "1")
    .env("CHELA_AGENT_ID", "parent")
    .env("ANTHROPIC_API_KEY", "sk-ant-mock")
    .env("ANTHROPIC_BASE_URL", &url)
    .stdin(Stdio::piped())
    // The test observes the event log. Keep event delivery writable: closing a
    // stream pipe would correctly block the spawn before the signal is sent.
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    let mut child = cmd.spawn().expect("spawn chela");
    let pid = child.id();
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"review it\n")
        .expect("write prompt");

    // Wait for the subagent's own log file to appear (named after its pid).
    let deadline = Instant::now() + Duration::from_secs(30);
    let child_pid: u32 = loop {
        let found = std::fs::read_dir(root.join("chela-home/logs"))
            .into_iter()
            .flatten()
            .flatten()
            .find_map(|e| {
                e.file_name()
                    .to_string_lossy()
                    .strip_prefix("events-parent-sub-")?
                    .strip_suffix(".jsonl")?
                    .rsplit('-')
                    .next()?
                    .parse()
                    .ok()
            });
        if let Some(found) = found {
            break found;
        }
        assert!(Instant::now() < deadline, "the subagent never started");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        pid_exists(child_pid),
        "the subagent must be alive before the signal proves anything"
    );

    let started = Instant::now();
    send_signal(pid, libc::SIGHUP);
    let status = loop {
        if let Ok(Some(status)) = child.try_wait() {
            break status;
        }
        assert!(
            started.elapsed() < EXIT_BOUND,
            "chela did not exit on SIGHUP"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(128 + libc::SIGHUP));
    let deadline = Instant::now() + EXIT_BOUND;
    while pid_exists(child_pid) {
        assert!(
            Instant::now() < deadline,
            "the subagent survived its parent's SIGHUP"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Test A6 / AC-A7: SIGINT while idle prints the exit hint and keeps the
/// process alive; a second one within the window exits it.
#[test]
fn a6_sigint_while_idle_hints_then_a_second_one_exits() {
    let (url, received) = mock(vec![(Duration::ZERO, text_sse("unused"))]);
    let mut session = PlainSession::start("a6", &url, false);
    // Idle means no turn has started yet: ProcessStart precedes the stdin
    // read loop, so it is a safe "ready and idle" signal.
    session.await_process_start(&received);

    send_signal(session.pid(), libc::SIGINT);
    assert!(
        session.stderr_contains("Ctrl-C again to exit", Duration::from_secs(2)),
        "no idle-SIGINT hint"
    );
    assert!(session.is_alive(), "a single idle SIGINT must not exit");

    send_signal(session.pid(), libc::SIGINT);
    let status = session
        .wait_exit(Duration::from_secs(3))
        .expect("the second idle SIGINT never exited the process");
    assert_eq!(status.code(), Some(130));
}

/// Test A7 (chela#827 PR-A review, pr-test-analyzer Medium finding): SIGTERM
/// mid-turn, while a subagent is running, kills chela and the subagent within
/// 10 s, exit code 128+SIGTERM — the same real-binary, real-subagent-teardown
/// proof A5 already gives SIGHUP. Both signals share one production match arm
/// (`Ok(signal) => { force_exit(128 + signal); }`), but nothing before this
/// test proved SIGTERM takes it; a unit test drove only a mocked `force_exit`.
#[test]
fn a7_sigterm_mid_turn_kills_the_subagent_and_exits() {
    let sandbox = Sandbox::new("a7");
    let root = sandbox.0.clone();
    std::fs::create_dir_all(root.join("home/.claude/agents")).expect("agents dir");
    std::fs::write(
        root.join("home/.claude/agents/sub.md"),
        "---\nname: sub\ndescription: a subagent\ntools: Read\nmodel: sonnet\n---\nYou are a subagent.",
    )
    .expect("agent definition");

    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let Some(body) = read_request(&mut stream) else {
                    return;
                };
                // The parent offers `agent`; the subagent's own request does not.
                let reply = if body.contains(r#""name":"agent""#) {
                    tool_call_sse(
                        "t1",
                        "agent",
                        &json!({"subagent_type": "sub", "description": "d", "prompt": "go"}),
                    )
                } else {
                    // The subagent is left hanging — "running" for this test's purposes.
                    std::thread::sleep(Duration::from_secs(20));
                    text_sse("too late")
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{reply}"
                );
            });
        }
    });

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
    cmd.args([
        "--interactive",
        "--output-format",
        "stream-json",
        "--policy",
        "allow-all",
    ])
    .current_dir(root.join("home"))
    .env_clear()
    .env("PATH", std::env::var_os("PATH").unwrap_or_default())
    .env("HOME", root.join("home"))
    .env("CHELA_HOME", root.join("chela-home"))
    .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
    .env("TMPDIR", root.join("tmp"))
    .env("CHELA_MODEL", "claude-opus-5")
    .env("CHELA_EVENT_LOG", "1")
    .env("CHELA_AGENT_ID", "parent")
    .env("ANTHROPIC_API_KEY", "sk-ant-mock")
    .env("ANTHROPIC_BASE_URL", &url)
    .stdin(Stdio::piped())
    // The test observes the event log. Keep event delivery writable: closing a
    // stream pipe would correctly block the spawn before the signal is sent.
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    let mut child = cmd.spawn().expect("spawn chela");
    let pid = child.id();
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"review it\n")
        .expect("write prompt");

    // Wait for the subagent's own log file to appear (named after its pid).
    let deadline = Instant::now() + Duration::from_secs(30);
    let child_pid: u32 = loop {
        let found = std::fs::read_dir(root.join("chela-home/logs"))
            .into_iter()
            .flatten()
            .flatten()
            .find_map(|e| {
                e.file_name()
                    .to_string_lossy()
                    .strip_prefix("events-parent-sub-")?
                    .strip_suffix(".jsonl")?
                    .rsplit('-')
                    .next()?
                    .parse()
                    .ok()
            });
        if let Some(found) = found {
            break found;
        }
        assert!(Instant::now() < deadline, "the subagent never started");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        pid_exists(child_pid),
        "the subagent must be alive before the signal proves anything"
    );

    let started = Instant::now();
    send_signal(pid, libc::SIGTERM);
    let status = loop {
        if let Ok(Some(status)) = child.try_wait() {
            break status;
        }
        assert!(
            started.elapsed() < EXIT_BOUND,
            "chela did not exit on SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(128 + libc::SIGTERM));
    let deadline = Instant::now() + EXIT_BOUND;
    while pid_exists(child_pid) {
        assert!(
            Instant::now() < deadline,
            "the subagent survived its parent's SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Test A8 (chela#827 PR-A review, round 3, pr-test-analyzer High finding,
/// criticality 8/10 — also closes code-reviewer's related High finding:
/// SIGQUIT's widening into `terminal_sigset()`, shared with session mode,
/// was untested for either mode): SIGQUIT mid-turn, while a subagent is
/// running, kills chela and the subagent within 10 s, exit code
/// 128+SIGQUIT — the same real-binary, real-subagent-teardown proof A5/A7
/// already give SIGHUP/SIGTERM. All three signals share one production
/// match arm (`Ok(signal) => { force_exit(128 + signal); }`), but nothing
/// before this test proved SIGQUIT takes it.
#[test]
fn a8_sigquit_mid_turn_kills_the_subagent_and_exits() {
    let sandbox = Sandbox::new("a8");
    let root = sandbox.0.clone();
    std::fs::create_dir_all(root.join("home/.claude/agents")).expect("agents dir");
    std::fs::write(
        root.join("home/.claude/agents/sub.md"),
        "---\nname: sub\ndescription: a subagent\ntools: Read\nmodel: sonnet\n---\nYou are a subagent.",
    )
    .expect("agent definition");

    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let Some(body) = read_request(&mut stream) else {
                    return;
                };
                // The parent offers `agent`; the subagent's own request does not.
                let reply = if body.contains(r#""name":"agent""#) {
                    tool_call_sse(
                        "t1",
                        "agent",
                        &json!({"subagent_type": "sub", "description": "d", "prompt": "go"}),
                    )
                } else {
                    // The subagent is left hanging — "running" for this test's purposes.
                    std::thread::sleep(Duration::from_secs(20));
                    text_sse("too late")
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{reply}"
                );
            });
        }
    });

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
    cmd.args([
        "--interactive",
        "--output-format",
        "stream-json",
        "--policy",
        "allow-all",
    ])
    .current_dir(root.join("home"))
    .env_clear()
    .env("PATH", std::env::var_os("PATH").unwrap_or_default())
    .env("HOME", root.join("home"))
    .env("CHELA_HOME", root.join("chela-home"))
    .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
    .env("TMPDIR", root.join("tmp"))
    .env("CHELA_MODEL", "claude-opus-5")
    .env("CHELA_EVENT_LOG", "1")
    .env("CHELA_AGENT_ID", "parent")
    .env("ANTHROPIC_API_KEY", "sk-ant-mock")
    .env("ANTHROPIC_BASE_URL", &url)
    .stdin(Stdio::piped())
    // The test observes the event log. Keep event delivery writable: closing a
    // stream pipe would correctly block the spawn before the signal is sent.
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    let mut child = cmd.spawn().expect("spawn chela");
    let pid = child.id();
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"review it\n")
        .expect("write prompt");

    // Wait for the subagent's own log file to appear (named after its pid).
    let deadline = Instant::now() + Duration::from_secs(30);
    let child_pid: u32 = loop {
        let found = std::fs::read_dir(root.join("chela-home/logs"))
            .into_iter()
            .flatten()
            .flatten()
            .find_map(|e| {
                e.file_name()
                    .to_string_lossy()
                    .strip_prefix("events-parent-sub-")?
                    .strip_suffix(".jsonl")?
                    .rsplit('-')
                    .next()?
                    .parse()
                    .ok()
            });
        if let Some(found) = found {
            break found;
        }
        assert!(Instant::now() < deadline, "the subagent never started");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        pid_exists(child_pid),
        "the subagent must be alive before the signal proves anything"
    );

    let started = Instant::now();
    send_signal(pid, libc::SIGQUIT);
    let status = loop {
        if let Ok(Some(status)) = child.try_wait() {
            break status;
        }
        assert!(
            started.elapsed() < EXIT_BOUND,
            "chela did not exit on SIGQUIT"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(128 + libc::SIGQUIT));
    let deadline = Instant::now() + EXIT_BOUND;
    while pid_exists(child_pid) {
        assert!(
            Instant::now() < deadline,
            "the subagent survived its parent's SIGQUIT"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

// chela#832 PR-B: the lifecycle rest of the Invariant — a plain `--interactive`
// chela never outlives its terminal or its input by more than 10 s, and leaves
// no child process group or extra fd behind. AC-B3 (a pty closed mid-turn) is
// covered at the unit level instead
// (`delivery_watchdog_cancels_on_write_failure` in `interactive_signals.rs`):
// `StreamEmitter::emit_lossy` deliberately treats a broken pipe as NOT a
// delivery failure (a consumer walking away via `| head` is ordinary use), so
// this piped-stdio harness cannot induce the real EIO this boundary names
// without allocating an actual pty — out of scope for this PR's budget. The
// watchdog logic the pty case would exercise is unit-tested directly instead.

/// Test B3 (AC-B1): stdin EOF while idle makes the process exit within the
/// bound, via `read_line`'s existing `Ok(0)` path plus the new `ExitGuard`.
#[test]
fn b3_idle_stdin_eof_exits_within_the_bound() {
    let (url, _received) = mock(vec![]);
    let mut session = PlainSession::start("b-idle-eof", &url, false);
    assert!(session.is_alive(), "must start alive");
    session.close_stdin();
    let status = session
        .wait_exit(EXIT_BOUND)
        .expect("chela did not exit within the bound after stdin EOF while idle");
    assert!(
        status.success(),
        "a clean EOF exit must not be an error: {status:?}"
    );
}

/// Test B1 (AC-B2): a stdin writer closing mid-turn does not itself cancel
/// the in-flight turn; chela exits within the bound once that turn ends and
/// `read_line` next sees EOF.
#[test]
fn b1_stdin_writer_closing_mid_turn_exits_once_the_turn_ends() {
    let (url, received) = mock(vec![(Duration::from_secs(2), text_sse("done"))]);
    let mut session = PlainSession::start("b1", &url, false);
    session.send_line("go");
    session.await_requests(&received, 1);
    session.close_stdin(); // the writer goes away mid-turn
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "closing stdin mid-turn must not itself cancel the turn in flight"
    );
    let status = session
        .wait_exit(EXIT_BOUND)
        .expect("chela did not exit within the bound once the turn ended after stdin EOF");
    assert!(status.success(), "{status:?}");
}

/// Test B4 (AC-B4): an fd >= 3 open at launch (standing in for the
/// agent-runner lock fd the plan names) is closed before `main` does any
/// work — the fd number comes from whatever the OS actually assigns, not a
/// hardcoded slot, so this cannot collide with another concurrently running
/// test's own fd table.
#[test]
fn b4_an_inherited_fd_is_closed_before_main_does_any_work() {
    let (url, received) = mock(vec![]);
    // A file of the test's own: the child's runtime may reuse the fd NUMBER
    // for something it opens itself, so the observation is by what an fd names.
    let path = std::env::temp_dir().join(format!("chela-b4-{}", std::process::id()));
    std::fs::write(&path, b"").expect("create the inherited file");
    let path = path.canonicalize().expect("canonical path");
    let kept = std::fs::File::open(&path).expect("open the inherited file");
    let raw = kept.as_raw_fd();
    // SAFETY: clears FD_CLOEXEC on an fd this test process owns, so it
    // survives the coming fork+exec instead of closing automatically.
    unsafe {
        let flags = libc::fcntl(raw, libc::F_GETFD);
        assert!(flags >= 0, "fcntl F_GETFD failed");
        assert_eq!(
            libc::fcntl(raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC),
            0,
            "fcntl F_SETFD failed"
        );
    }
    // Matcher control (chela#1000): the same helper, on this process, names the
    // kept file by the path used below; else the leak check could never match.
    let own = child_fds(std::process::id()).expect("harness: cannot list this process's fds");
    assert!(
        holds_fd(&own, raw, &path),
        "the fd matcher cannot see the file this test holds as fd {raw} ({path:?}); \
         the leak check below would pass without the sweep"
    );
    let session = PlainSession::start("b4", &url, false);
    let pid = session.pid();
    drop(kept); // close this process's own copy; the child forked its own independent copy
                // `process_start` is emitted after the sweep at the top of `main`: from
                // here on the snapshot is of a live child that is past its startup.
    session.await_process_start(&received);
    let fds = child_fds(pid).unwrap_or_else(|why| {
        panic!(
            "harness: cannot observe the child's fds: {why} — {}",
            session.evidence(&received)
        )
    });
    let _ = std::fs::remove_file(&path);
    // Positive control (chela#1010): the snapshot does see this child's fds.
    assert!(
        fds.iter().any(|fd| fd.fd == 0),
        "the snapshot shows no stdin: it proves nothing about fd {raw}"
    );
    let target = path.to_string_lossy();
    let leaked: Vec<i32> = fds
        .iter()
        .filter(|fd| fd.target == target)
        .map(|fd| fd.fd)
        .collect();
    assert!(
        leaked.is_empty(),
        "chela must close an fd >= 3 inherited at launch (it was fd {raw}) before main \
         does any work; still open as {leaked:?}"
    );
}

/// The matcher control of the b4 test: whether `fds` lists `path` as fd `raw`.
fn holds_fd(fds: &[ChildFd], raw: i32, path: &std::path::Path) -> bool {
    fds.iter()
        .any(|fd| fd.fd == raw && fd.target == path.to_string_lossy())
}

/// AC-F3 (chela#1062): the negative case — a matcher that cannot see the held file is
/// reported as blind, so the b4 control fails instead of letting the leak check pass.
#[test]
fn b4_matcher_control_is_false_when_the_file_is_not_listed() {
    let path = std::path::Path::new("/tmp/held-file");
    let listed = |fd: i32, target: &str| ChildFd {
        fd,
        target: target.to_string(),
        access: 0,
    };
    assert!(holds_fd(&[listed(7, "/tmp/held-file")], 7, path));
    assert!(!holds_fd(&[], 7, path), "empty listing");
    assert!(
        !holds_fd(&[listed(8, "/tmp/held-file")], 7, path),
        "wrong fd"
    );
    assert!(
        !holds_fd(&[listed(7, "/tmp/other")], 7, path),
        "wrong target"
    );
}

/// T-B4 (chela#1010): a process that cannot be observed is an error, never
/// an empty fd list that reads as "everything is closed".
#[test]
fn b4_fds_of_a_process_that_is_gone_are_an_error_not_an_empty_list() {
    let mut gone = Command::new("true").spawn().expect("spawn true");
    let pid = gone.id();
    gone.wait().expect("reap");
    let seen = child_fds(pid);
    assert!(
        seen.is_err(),
        "a reaped pid listed {} fd(s) instead of failing",
        seen.map_or(0, |fds| fds.len())
    );
    let own = child_fds(std::process::id()).expect("this process is observable");
    assert!(own.iter().any(|fd| fd.fd == 0), "a live process shows fd 0");
}
// --- chela#836: a typed STOP lands within one agent step --------------------
//
// The reader thread (plain_input.rs) owns stdin from launch; `STOP`/`/stop`
// typed mid-turn reuses the signal thread's first-SIGINT cancel-or-hint path
// instead of waiting in the tty for the turn to end.

fn request_count(received: &std::sync::atomic::AtomicUsize) -> usize {
    received.load(std::sync::atomic::Ordering::SeqCst)
}

/// A test-unique pgrep marker.
fn m(tag: &str) -> String {
    format!("c836-{tag}-{}", std::process::id())
}

/// A ZERO-delay bash tool step: `sleep <secs>` carrying `marker`, so a test
/// can wait for the step to actually run. The marker is a trailing `:`
/// command, not a `#` comment: bash execs a lone `sleep` in place of the
/// shell, which would drop a comment marker from every cmdline (SO#1603).
fn bash_step(marker: &str, secs: &str) -> (Duration, String) {
    (
        Duration::ZERO,
        tool_call_sse(
            "t",
            "bash",
            &json!({"command": format!("sleep {secs}; : {marker}")}),
        ),
    )
}

fn wait_task_start(session: &PlainSession, prompt: &str) -> Option<Value> {
    session.wait_for(TURN_BOUND, |e| {
        e["type"] == "task_start" && e["prompt"] == prompt
    })
}

fn stop_never_reached_the_model(bodies: &Arc<Mutex<Vec<String>>>) {
    assert!(
        !bodies
            .lock()
            .expect("bodies")
            .iter()
            .any(|b| b.contains("STOP")),
        "STOP leaked into a provider request body"
    );
}

/// AC-1: `STOP` during a 3-step turn ends it `interrupted` within one step
/// (zero further requests), kills the running bash, never reaches the model,
/// and the REPL takes the next line.
#[test]
fn s1_stop_mid_turn_ends_the_turn_within_one_step() {
    let live = m("s1c");
    let (url, (received, bodies)) = mock_recording(vec![
        bash_step(&m("s1a"), "0.3"),
        bash_step(&m("s1b"), "0.3"),
        bash_step(&live, "300"),
        (Duration::ZERO, text_sse("done")),
    ]);
    let mut session = PlainSession::start("s1", &url, false);
    session.send_line("run it");
    // 3 requests fully read = 3 steps dispatched; the third's bash is the
    // step STOP will interrupt.
    session.await_requests(&received, 3);
    session.await_marker(&live, &received, "step 3 never started");
    session.send_line("STOP");
    assert!(
        session.turn_end_with(TURN_BOUND, "interrupted").is_some(),
        "no Interrupted end"
    );
    assert!(
        wait_marker_gone(&live, TURN_BOUND),
        "bash step survived STOP"
    );
    assert_eq!(
        request_count(&received),
        3,
        "STOP must not add a provider request"
    );
    stop_never_reached_the_model(&bodies);
    assert!(session.is_alive(), "STOP killed the REPL");
    session.send_line("hi");
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "next turn lost"
    );
}

/// AC-2: a typed `/stop` while idle (the `/stop` spelling of the stop word,
/// exercised end-to-end so the reader loop cannot drift from is_stop_word)
/// starts no turn, prints the idle Ctrl-C hint (the shared path) and no
/// cancel note; the next line works. Mid-turn `STOP` is s1's case.
#[test]
fn s2_stop_while_idle_only_hints_and_keeps_the_repl_alive() {
    let (url, received) = mock(vec![(Duration::ZERO, text_sse("done"))]);
    let mut session = PlainSession::start("s2", &url, false);
    session.send_line("/stop");
    // The hint proves the line was processed. A turn that would have started has
    // already sent its request by then, so the count needs no fixed settle.
    assert!(
        session.stderr_contains("Ctrl-C again to exit", Duration::from_secs(10)),
        "idle /stop must print the idle hint"
    );
    assert_eq!(
        request_count(&received),
        0,
        "idle /stop must not start a turn"
    );
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !session
            .stderr
            .lock()
            .expect("stderr")
            .contains("cancelling turn"),
        "idle /stop must not print the cancel note"
    );
    assert!(session.is_alive(), "idle /stop killed the REPL");
    session.send_line("hi");
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "next turn lost"
    );
}

/// AC-3: one pasted write `a\nSTOP\nb\n` cancels the current turn, then runs
/// `a` then `b` (task_start order); STOP never reaches the model.
#[test]
fn s3_multiline_paste_a_stop_b_cancels_then_runs_two_prompts_in_order() {
    let marker = m("s3");
    let (url, (received, bodies)) = mock_recording(vec![
        bash_step(&marker, "300"),
        (Duration::ZERO, text_sse("turn-a")),
        (Duration::ZERO, text_sse("turn-b")),
    ]);
    let mut session = PlainSession::start("s3", &url, false);
    session.send_line("run it");
    session.await_marker(&marker, &received, "bash never started");
    session.write_all("a\nSTOP\nb\n");
    assert!(
        session.turn_end_with(TURN_BOUND, "interrupted").is_some(),
        "paste never cancelled"
    );
    assert!(wait_task_start(&session, "a").is_some(), "prompt a lost");
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "turn a never ran"
    );
    assert!(wait_task_start(&session, "b").is_some(), "prompt b lost");
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "turn b never ran"
    );
    assert_eq!(
        request_count(&received),
        3,
        "STOP must not add a provider request"
    );
    stop_never_reached_the_model(&bodies);
    assert!(session.is_alive());
}

/// AC-4: a line queued mid-turn survives a Ctrl-C — interrupted, then the
/// queued line runs as its own turn; the REPL stays alive (a3 still covers
/// the double-SIGINT exit).
#[test]
fn s4_sigint_with_a_queued_line_cancels_then_runs_the_queued_line() {
    let marker = m("s4");
    let (url, received) = mock(vec![
        bash_step(&marker, "300"),
        (Duration::ZERO, text_sse("queued-done")),
    ]);
    let mut session = PlainSession::start("s4", &url, false);
    session.send_line("run it");
    session.await_marker(&marker, &received, "bash never started");
    session.send_line("next");
    send_signal(session.pid(), libc::SIGINT);
    assert!(
        session.turn_end_with(TURN_BOUND, "interrupted").is_some(),
        "SIGINT never cancelled"
    );
    assert!(
        wait_task_start(&session, "next").is_some(),
        "queued line lost"
    );
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "queued never ran"
    );
    assert_eq!(request_count(&received), 2);
    assert!(session.is_alive(), "REPL died on the interrupt");
}

/// AC-5: EOF mid-turn neither cancels the in-flight turn nor drops a line
/// queued before it — the turn completes, q1 runs, then a clean exit.
#[test]
fn s5_eof_mid_turn_completes_the_turn_runs_the_queued_line_then_exits() {
    let (url, received) = mock(vec![
        (Duration::from_secs(3), text_sse("first")),
        (Duration::ZERO, text_sse("queued")),
    ]);
    let mut session = PlainSession::start("s5", &url, false);
    session.send_line("go");
    session.await_requests(&received, 1);
    session.send_line("q1");
    session.close_stdin(); // EOF arrives behind the queued q1
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "EOF cancelled the turn (b1 regression)"
    );
    assert!(
        wait_task_start(&session, "q1").is_some(),
        "line queued before EOF lost"
    );
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "q1 never ran"
    );
    let status = session
        .wait_exit(EXIT_BOUND)
        .expect("chela did not exit after the queued turn finished");
    assert!(
        status.success(),
        "post-queue EOF exit must be clean: {status:?}"
    );
}

/// AC-6: `please stop the server` and lowercase `stop` are NOT STOP — typed
/// mid-turn they do not cancel it; each becomes its own normal turn.
#[test]
fn s6_lowercase_stop_and_sentences_are_ordinary_prompts() {
    let (url, received) = mock(vec![
        (Duration::from_secs(3), text_sse("first")),
        (Duration::ZERO, text_sse("second")),
        (Duration::ZERO, text_sse("third")),
    ]);
    let mut session = PlainSession::start("s6", &url, false);
    session.send_line("go");
    session.await_requests(&received, 1);
    session.send_line("please stop the server");
    session.send_line("stop");
    // If either line cancelled the turn, the assistant_stopped end below
    // would never come — the positive proves the negative.
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "a stop-shaped line cancelled the turn"
    );
    for prompt in ["please stop the server", "stop"] {
        assert!(
            wait_task_start(&session, prompt).is_some(),
            "{prompt:?} was swallowed"
        );
        assert!(
            session
                .turn_end_with(TURN_BOUND, "assistant_stopped")
                .is_some(),
            "{prompt:?} never ran as a turn"
        );
    }
    assert_eq!(
        request_count(&received),
        3,
        "each queued line must reach the model once"
    );
    assert!(session.is_alive());
}

// ── chela#844 W3-2: manual /compact in the plain REPL (B2 + event/summary) ──

/// B2: a /compact typed while a turn runs is queued by the reader thread; it
/// runs only after that turn's turn_end, the turn itself is not cut short,
/// and the REPL keeps going.
#[test]
fn compact_typed_mid_turn_runs_after_turn_end() {
    let live = m("c844a");
    let (url, (received, bodies)) = mock_recording(vec![
        // Two seed turns first: a manual compaction needs history longer than
        // the preserved window (4 messages) to have anything to summarise.
        (Duration::ZERO, text_sse("seed one")),
        (Duration::ZERO, text_sse("seed two")),
        // A 2 s step keeps the turn running while /compact is typed into it;
        // the first-turn_end assert below decides the outcome, not a probe.
        // chela#1021 (Q2): the echo after the sleep prints a token the command
        // text does not contain, so only a step that ran to its end reports it.
        (
            Duration::ZERO,
            tool_call_sse(
                "t",
                "bash",
                &json!({"command": format!("sleep 2.0; : {live}; echo c844-$((40+2))-ran-out")}),
            ),
        ),
        (Duration::ZERO, text_sse("done")),
        (Duration::ZERO, text_sse("the talk, summarised")),
        (Duration::ZERO, text_sse("done")),
    ]);
    let mut session = PlainSession::start("c844b", &url, false);
    session.await_process_start(&received);
    for seed in ["seed 1", "seed 2"] {
        session.send_line(seed);
        assert!(
            session
                .turn_end_with(TURN_BOUND, "assistant_stopped")
                .is_some(),
            "seed turn {seed:?} failed"
        );
    }
    session.send_line("run it");
    session.await_requests(&received, 3);
    session.await_marker(&live, &received, "the turn never started");
    // Mid-turn /compact: queued, must NOT end or shorten the running turn.
    session.send_line("/compact");
    // chela#967: the FIRST turn_end decides it. The old 400 ms marker probe
    // raced the 2 s bash under host load, and `turn_end_with` would have
    // skipped an `interrupted` end to match a later one.
    let first_end = session.wait_for(TURN_BOUND, |e| e["type"] == "turn_end");
    assert_eq!(
        first_end.as_ref().map(|e| e["stop_reason"].clone()),
        Some(json!("assistant_stopped")),
        "the turn must end on its own, not by /compact — {}",
        session.evidence(&received)
    );
    // chela#1021 (Q2): the bash step survived the /compact typed into it —
    // the request that followed the step carries the output of its last
    // command, which a killed or shortened step never printed.
    {
        let bodies = bodies.lock().expect("bodies");
        assert!(
            bodies[3].contains("c844-42-ran-out"),
            "the bash step did not run to its end under a mid-turn /compact — {}",
            session.evidence(&received)
        );
        assert!(
            !bodies[2].contains("c844-42-ran-out"),
            "the token must come from the step's output, not from an earlier request"
        );
    }
    // NOW the queued /compact runs: exactly one summariser request (request 5),
    // after the turn_end above was already observed.
    session.await_requests(&received, 5);
    {
        let bodies = bodies.lock().expect("bodies");
        assert!(
            bodies[4].contains("Summarise this conversation:"),
            "request 5 was not the summariser"
        );
    }
    assert!(
        session.stderr_contains("[chela] /compact:", Duration::from_secs(5)),
        "no /compact report line on stderr"
    );
    // The REPL is alive and takes the next line normally.
    session.send_line("hi");
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "REPL lost after /compact"
    );
}

/// Round 1 review (B6 REPL wiring): STOP typed while the manual summariser
/// is in flight cancels it — the interrupted report line on stderr, history
/// untouched (the next request carries the original transcript, never the
/// abandoned summary), and the REPL keeps going.
#[test]
fn stop_during_manual_compact_interrupts_and_leaves_history_untouched() {
    let (url, (received, bodies)) = mock_recording(vec![
        (Duration::ZERO, text_sse("seed one")),
        (Duration::ZERO, text_sse("seed two")),
        (Duration::ZERO, text_sse("seed three")),
        // The summariser reply is delayed: this is the in-flight window the
        // STOP below lands in.
        (Duration::from_millis(2_500), text_sse("SUM: never applied")),
        (Duration::ZERO, text_sse("done")),
    ]);
    let mut session = PlainSession::start("c844stop", &url, false);
    session.await_process_start(&received);
    for seed in ["hello one", "hello two", "hello three"] {
        session.send_line(seed);
        assert!(
            session
                .turn_end_with(TURN_BOUND, "assistant_stopped")
                .is_some(),
            "seed turn {seed:?} failed"
        );
    }
    session.send_line("/compact keep the notes");
    // Request 4 is the summariser — in flight once observed.
    session.await_requests(&received, 4);
    session.send_line("STOP");
    assert!(
        session.stderr_contains(
            "[chela] /compact: interrupted — history untouched",
            Duration::from_secs(6)
        ),
        "no interrupted report line on stderr"
    );
    // Round 2 (I2): the interrupted outcome also lands on the wire — this is
    // chela-tui's only channel for it (the stderr line above goes to the
    // child's redirected log there, shown only on exit).
    assert!(
        session
            .wait_for(TURN_BOUND, |e| {
                e["type"] == "compact_notice" && e["code"] == "compact_interrupted"
            })
            .is_some(),
        "no compact_notice event for the interrupted manual compaction"
    );
    session.send_line("hi");
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "REPL lost after interrupted /compact"
    );
    {
        let bodies = bodies.lock().expect("bodies");
        let request = &bodies[4];
        assert!(
            !request.contains("SUM: never applied"),
            "the interrupted summary was applied"
        );
        assert!(
            request.contains("hello one"),
            "the original history is gone from the next request"
        );
    }
}

/// Round 1 review (B3 at the REPL): a /compact on a session with nothing to
/// compact yet prints the no-op line, spends no provider call, emits NO
/// compact event (chela-tui must not render "compacted 900 → 900"), and the
/// REPL stays up.
#[test]
fn compact_on_a_short_session_is_a_reported_noop_with_no_event() {
    let (url, (received, _bodies)) = mock_recording(vec![
        (Duration::ZERO, text_sse("reply one")),
        (Duration::ZERO, text_sse("done")),
    ]);
    let mut session = PlainSession::start("c844noop", &url, false);
    session.await_process_start(&received);
    // One turn: 2 messages, shorter than the preserved window (4).
    session.send_line("hello");
    assert!(session
        .turn_end_with(TURN_BOUND, "assistant_stopped")
        .is_some());
    session.send_line("/compact");
    assert!(
        session.stderr_contains(
            "[chela] /compact: nothing to compact yet",
            Duration::from_secs(5)
        ),
        "no no-op report line on stderr"
    );
    // No provider call was spent: the request count is still the seed's 1.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        received.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the no-op spent a provider call"
    );
    // And no compact event may fire for the no-op — instead the round 2 (I2)
    // notice, so chela-tui (which never sees the stderr line above) still
    // shows that /compact did something other than compact.
    let mut noticed = false;
    let deadline = Instant::now() + Duration::from_millis(1_500);
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        match session.events.recv_timeout(remaining) {
            Ok(event) if event["type"] == "compact_notice" => {
                assert_eq!(
                    event["code"], "compact_noop",
                    "wrong notice for the no-op: {event}"
                );
                noticed = true;
            }
            Ok(event) => assert_ne!(
                event["type"], "compact",
                "the no-op emitted a compact event: {event}"
            ),
            Err(_) => break,
        }
    }
    assert!(noticed, "the no-op emitted no compact_notice event");
    session.send_line("hi");
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "REPL lost after the no-op /compact"
    );
}

/// The idle case (epic AC-2's wire-visible half): /compact on a session the
/// auto path would decline — exactly one `compact` stream event with real
/// numbers, the instructions reach the summariser request, and the next
/// conversation request carries the summary head before the new prompt.
#[test]
fn compact_idle_emits_one_event_and_the_next_request_carries_the_summary() {
    let (url, (received, bodies)) = mock_recording(vec![
        (Duration::ZERO, text_sse("reply one")),
        (Duration::ZERO, text_sse("reply two")),
        (Duration::ZERO, text_sse("reply three")),
        (Duration::ZERO, text_sse("SUM: the discussion")),
        (Duration::ZERO, text_sse("done")),
    ]);
    let mut session = PlainSession::start("c844c", &url, false);
    session.await_process_start(&received);
    // Three seed turns: 6 messages, so a manual compaction has a pre-window
    // (the preserved 4) to summarise — the auto path would decline this
    // session as under target, which is exactly the epic AC-2 case.
    for seed in ["hello one", "hello two", "hello three"] {
        session.send_line(seed);
        assert!(
            session
                .turn_end_with(TURN_BOUND, "assistant_stopped")
                .is_some(),
            "seed turn {seed:?} failed"
        );
    }

    session.send_line("/compact keep the API decisions");
    // Exactly one compact event, with real numbers on the wire.
    let mut compact_events = 0usize;
    let deadline = Instant::now() + TURN_BOUND;
    while compact_events == 0 {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or_default();
        let event = session
            .events
            .recv_timeout(remaining)
            .expect("no compact event within the bound");
        if event["type"] == "compact" {
            compact_events += 1;
            assert!(
                event["before_tokens"].as_u64().unwrap_or(0) > 0,
                "before_tokens missing: {event}"
            );
            assert!(
                event["after_tokens"].as_u64().unwrap_or(0) > 0,
                "after_tokens missing: {event}"
            );
        }
    }
    assert_eq!(compact_events, 1, "more than one compact event");

    session.await_requests(&received, 4);
    {
        let bodies = bodies.lock().expect("bodies");
        let summariser = &bodies[3];
        assert!(
            summariser.contains("Additional instructions from the user:")
                && summariser.contains("keep the API decisions"),
            "instructions did not reach the summariser request"
        );
    }
    assert!(
        session.stderr_contains("[chela] /compact:", Duration::from_secs(5)),
        "no /compact report line on stderr"
    );

    session.send_line("hi");
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "REPL lost after idle /compact"
    );
    {
        let bodies = bodies.lock().expect("bodies");
        let request = &bodies[4];
        let summary_at = request
            .find("SUM: the discussion")
            .expect("summary head missing from the next request");
        let prompt_at = request
            .find("\"hi\"")
            .or_else(|| request.find("hi"))
            .expect("new prompt missing from the next request");
        assert!(
            summary_at < prompt_at,
            "the summary head must precede the new prompt"
        );
    }
}

// --- chela#839: /steer injects text into the running turn --------------------
//
// The reader thread routes an exact `/steer <text>` into the turn's steering
// inbox; the kernel drains it at the loop top (after the interrupt check, so
// STOP wins), and a steer that misses the last step runs as the next prompt.

/// A chela#839 test-unique pgrep marker.
fn sm(tag: &str) -> String {
    format!("c839-{tag}-{}", std::process::id())
}

/// The (event type, stop reason) shape of a stdout event stream (AC-6).
fn stream_shape(events: &[Value]) -> Vec<(String, String)> {
    events
        .iter()
        .map(|e| {
            (
                e["type"].as_str().unwrap_or("").to_string(),
                e["stop_reason"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect()
}

/// The turn ends `assistant_stopped` within the bound.
fn turn_end_stopped(session: &PlainSession) -> bool {
    session
        .turn_end_with(TURN_BOUND, "assistant_stopped")
        .is_some()
}

/// AC-1 (B1): a mid-turn `/steer` reaches the model exactly once — one user
/// message at the next step boundary — and the turn continues.
#[test]
fn s7_steer_mid_turn_is_injected_once_at_the_next_step() {
    let (url, (received, bodies)) = mock_recording(vec![
        bash_step(&sm("s7a"), "0.3"),
        bash_step(&sm("s7b"), "0.3"),
        (Duration::ZERO, text_sse("done")),
    ]);
    let mut session = PlainSession::start("s7", &url, false);
    session.send_line("run it");
    session.await_requests(&received, 1);
    // Steer while step 1's bash (0.3s) is still running: the offer lands
    // well before the loop top of iteration 2.
    session.send_line("/steer fix X");
    assert!(turn_end_stopped(&session), "the turn never finished");
    assert_eq!(request_count(&received), 3, "the turn continued");
    let bodies = bodies.lock().expect("bodies");
    assert!(
        !bodies[0].contains("fix X"),
        "the steer leaked into the first request"
    );
    // chela#843: under load the injection boundary can legally land at
    // iteration 3 instead of 2 — count across every later body, not bodies[1].
    // Each body resends the history, so "once" is: first seen in one body,
    // exactly once there, and carried with the prefix.
    let first = bodies[1..]
        .iter()
        .position(|b| b.contains("fix X"))
        .unwrap_or_else(|| panic!("the steer never reached the model: {bodies:?}"));
    let carrier = &bodies[1 + first];
    assert_eq!(carrier.matches("fix X").count(), 1, "reached once");
    assert!(
        carrier.contains("[The user is steering this turn]"),
        "the steer carries the steering prefix: {carrier}"
    );
    assert!(session.is_alive());
}

/// AC-2 (B3): a steer typed too late to be injected runs as the next
/// prompt, ahead of an already-queued plain line.
#[test]
fn s8_steer_after_last_step_runs_as_next_prompt_ahead_of_queued() {
    let (url, (received, _bodies)) = mock_recording(vec![
        (Duration::from_secs(2), text_sse("first")),
        (Duration::ZERO, text_sse("steered")),
        (Duration::ZERO, text_sse("queued-done")),
    ]);
    let mut session = PlainSession::start("s8", &url, false);
    session.send_line("go");
    session.await_requests(&received, 1);
    session.send_line("/steer follow up");
    session.send_line("queued line");
    assert!(turn_end_stopped(&session), "turn 1 never ended");
    assert!(
        wait_task_start(&session, "follow up").is_some(),
        "the late steer never ran as the next prompt"
    );
    assert!(turn_end_stopped(&session), "the steered prompt never ran");
    assert!(
        wait_task_start(&session, "queued line").is_some(),
        "the queued plain line was jumped or lost"
    );
    assert!(turn_end_stopped(&session), "the queued line never ran");
    assert_eq!(
        request_count(&received),
        3,
        "each prompt reached the model once"
    );
    assert!(session.is_alive());
}

/// AC-3 (B4): STOP beats a same-step steer — interrupted within one step,
/// zero further requests, the always-on dropped-steer warning, REPL alive.
#[test]
fn s9_stop_beats_pending_steer_and_warns() {
    let live = sm("s9c");
    let (url, (received, bodies)) = mock_recording(vec![
        bash_step(&live, "300"),
        (Duration::ZERO, text_sse("done")),
    ]);
    let mut session = PlainSession::start("s9", &url, false);
    session.send_line("run it");
    session.await_marker(&live, &received, "bash never started");
    session.send_line("/steer fix X");
    session.send_line("STOP");
    assert!(
        session.turn_end_with(TURN_BOUND, "interrupted").is_some(),
        "STOP never cancelled"
    );
    assert!(
        wait_marker_gone(&live, TURN_BOUND),
        "bash step survived STOP"
    );
    assert_eq!(
        request_count(&received),
        1,
        "the dropped steer must not add a provider request"
    );
    assert!(
        !bodies
            .lock()
            .expect("bodies")
            .iter()
            .any(|b| b.contains("fix X")),
        "the dropped steer leaked into a provider request"
    );
    assert!(
        session.stderr_contains("steering dropped", Duration::from_secs(2)),
        "no always-on dropped-steer warning"
    );
    assert!(session.is_alive(), "STOP killed the REPL");
    session.send_line("hi");
    assert!(turn_end_stopped(&session), "next turn lost");
}

/// AC-3 (B5): `/exit` after a mid-turn steer stays queued — the steer
/// reaches the model first, then the REPL quits.
#[test]
fn s10_exit_after_steer_keeps_order() {
    let (url, (received, bodies)) = mock_recording(vec![
        bash_step(&sm("s10a"), "0.3"),
        bash_step(&sm("s10b"), "0.3"),
        (Duration::ZERO, text_sse("done")),
    ]);
    let mut session = PlainSession::start("s10", &url, false);
    session.send_line("run it");
    session.await_requests(&received, 1);
    session.send_line("/steer fix X");
    session.send_line("/exit");
    let status = session
        .wait_exit(EXIT_BOUND)
        .expect("chela did not exit after the queued /exit");
    assert!(status.success(), "/exit must be a clean exit: {status:?}");
    let bodies = bodies.lock().expect("bodies");
    assert!(
        bodies.iter().any(|b| b.contains("fix X")),
        "the steer never reached the model before /exit"
    );
    assert!(
        !bodies.iter().any(|b| b.contains("/exit")),
        "/exit leaked into a provider request body"
    );
}

/// AC-5 (B8): a plain line mid-turn keeps the chela#836 queue behaviour
/// and the silent-FIFO contract.
#[test]
fn s11_plain_line_mid_turn_still_queues() {
    let (url, (received, _bodies)) = mock_recording(vec![
        bash_step(&sm("s11a"), "0.3"),
        (Duration::ZERO, text_sse("done")),
        (Duration::ZERO, text_sse("queued-done")),
    ]);
    let mut session = PlainSession::start("s11", &url, false);
    session.send_line("run it");
    session.await_requests(&received, 1);
    session.send_line("next");
    assert!(turn_end_stopped(&session), "turn 1 never ended");
    assert!(
        wait_task_start(&session, "next").is_some(),
        "queued line lost"
    );
    assert!(turn_end_stopped(&session), "queued line never ran");
    assert_eq!(request_count(&received), 3);
    let (no_queued_ack, no_steering_ack) = {
        let stderr = session.stderr.lock().expect("stderr");
        (!stderr.contains("queued"), !stderr.contains("steering"))
    };
    assert!(no_queued_ack, "FIFO stderr got a queued ack");
    assert!(no_steering_ack, "FIFO stderr got a steering ack");
    assert!(session.is_alive());
}

/// One s12 run over piped stdin: `go`, a 1s first turn, `mid` mid-flight,
/// then `/exit`. Returns the stdout event log and the stderr sink.
fn fifo_run(tag: &str, mid: &str, prompt: &str) -> (Vec<Value>, Arc<Mutex<String>>) {
    let (url, received) = mock(vec![
        (Duration::from_secs(1), text_sse("first")),
        (Duration::ZERO, text_sse("steered")),
        (Duration::ZERO, text_sse("plain")),
    ]);
    let mut session = PlainSession::start(tag, &url, false);
    session.send_line("go");
    session.await_requests(&received, 1);
    session.send_line(mid);
    assert!(turn_end_stopped(&session), "{tag}: turn 1 never ended");
    assert!(
        wait_task_start(&session, prompt).is_some(),
        "{tag}: {prompt:?} never ran as the second prompt"
    );
    assert!(turn_end_stopped(&session), "{tag}: {prompt:?} never ran");
    session.send_line("/exit");
    session
        .wait_exit(EXIT_BOUND)
        .unwrap_or_else(|| panic!("{tag} did not exit"));
    let log = session.log.lock().expect("log").clone();
    (log, Arc::clone(&session.stderr))
}

/// AC-6 (B9): over piped stdin `/steer` is applied exactly like the plain
/// line it replaces, the stdout stream is the plain run's stream, and
/// stderr stays free of acks.
#[test]
fn s12_steer_over_fifo_is_silent_and_applied() {
    // Run 1: the mid-turn slot is an ordinary plain line (chela#836 queue).
    let (plain_log, _plain_stderr) = fifo_run("s12-plain", "plain line", "plain line");
    // Run 2: the same script, the same slot, but a /steer line instead.
    let (steer_log, steer_stderr) = fifo_run("s12-steer", "/steer follow up", "follow up");

    assert_eq!(
        stream_shape(&steer_log),
        stream_shape(&plain_log),
        "the steer run's stdout stream differs from the plain run's"
    );
    let steer_stderr = steer_stderr.lock().expect("stderr");
    assert!(
        !steer_stderr.contains("steering:"),
        "FIFO stderr got a steering ack: {steer_stderr}"
    );
    assert!(
        !steer_stderr.contains("queued"),
        "FIFO stderr got a queued ack: {steer_stderr}"
    );
}

/// A non-retryable provider rejection (400 invalid_request_error).
fn rejected_reply() -> String {
    "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n\
     {\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"rejected\"}}"
        .to_string()
}

const STEERING_PREFIX: &str = "[The user is steering this turn]";

/// chela#843 (1), #842 R1: a steer offered while the turn's LAST request is
/// in flight, when that request then fails non-retryably, is not lost: the
/// turn ends `error`, and the leftover runs as the next prompt — verbatim,
/// with no steering prefix — and the REPL stays alive. Deterministic: request
/// 2 is held until the stderr ack proves the offer landed, so the steer can
/// only be a leftover (no loop top follows), never an injection or an idle
/// prompt; the leftover ack names the branch.
#[test]
fn s13_steer_left_over_by_an_errored_turn_runs_as_the_next_prompt() {
    let (url, (received, bodies), gate) = mock_gated(vec![
        bash_step(&sm("s13a"), "0"),
        (HOLD, rejected_reply()),
        (Duration::ZERO, text_sse("done")),
    ]);
    let mut session = PlainSession::start_stderr_tty("s13", &url);
    session.send_line("run it");
    wait_for_requests(&received, 2, Duration::from_secs(15));
    session.send_line("/steer fix X");
    let offered = session.stderr_contains("steering: will apply at next step", TURN_BOUND);
    gate.release();
    assert!(
        offered,
        "the steer was never offered: {}",
        session.stderr.lock().expect("stderr")
    );
    assert!(
        session.turn_end_with(TURN_BOUND, "error").is_some(),
        "the rejected request did not end the turn as error"
    );
    assert!(
        session.stderr_contains("steering arrived after the last step", TURN_BOUND),
        "the leftover branch did not run: {}",
        session.stderr.lock().expect("stderr")
    );
    assert!(
        wait_task_start(&session, "fix X").is_some(),
        "the leftover never ran as the next prompt (verbatim, no prefix)"
    );
    assert!(turn_end_stopped(&session), "the leftover prompt never ran");
    assert_eq!(request_count(&received), 3, "one request for the leftover");
    let bodies = bodies.lock().expect("bodies");
    assert!(
        !bodies[1].contains("fix X"),
        "the steer leaked into the held request"
    );
    assert!(
        bodies[2].contains("fix X"),
        "the leftover never reached the model"
    );
    assert!(
        !bodies[2].contains(STEERING_PREFIX),
        "a leftover is a prompt, not steering: {}",
        bodies[2]
    );
    assert!(session.is_alive(), "the errored turn killed the REPL");
}

/// chela#843 (2), #842 R1: `/steer hello` with no turn running is an ordinary
/// prompt (plain_input's offer→Err branch): `task_start` carries `hello`, the
/// body reaches the provider without the steering prefix, and the tty ack
/// names the branch.
#[test]
fn s14_idle_steer_is_an_ordinary_prompt() {
    let (url, (received, bodies)) = mock_recording(vec![(Duration::ZERO, text_sse("hi"))]);
    let mut session = PlainSession::start_stderr_tty("s14", &url);
    session.send_line("/steer hello");
    assert!(
        wait_task_start(&session, "hello").is_some(),
        "an idle /steer did not run as the prompt"
    );
    assert!(
        turn_end_stopped(&session),
        "the idle steer's turn never ended"
    );
    assert!(
        session.stderr_contains("no turn running; sent as a prompt", TURN_BOUND),
        "the idle branch did not run: {}",
        session.stderr.lock().expect("stderr")
    );
    assert_eq!(request_count(&received), 1, "exactly one request");
    let bodies = bodies.lock().expect("bodies");
    assert!(
        bodies[0].contains("hello"),
        "the prompt never reached the model"
    );
    assert!(
        !bodies[0].contains(STEERING_PREFIX),
        "an idle steer must not carry the steering prefix: {}",
        bodies[0]
    );
    assert!(
        !bodies[0].contains("/steer"),
        "the command word leaked into the prompt"
    );
    assert!(session.is_alive());
}

/// chela#1349: `/exit` typed while a turn runs dispatches nothing still queued and
/// reports each queued line once as `not run (exit)`.
#[test]
fn s15_exit_while_a_turn_runs_reports_queued_lines_and_runs_none() {
    let (url, (received, _bodies), gate) = mock_gated(vec![(HOLD, text_sse("done"))]);
    let mut session = PlainSession::start_stderr_tty("s15", &url);
    session.send_line("first");
    wait_for_requests(&received, 1, Duration::from_secs(15));
    session.send_line("a");
    session.send_line("b");
    session.send_line("c fixture-provider-key-for-tests");
    assert!(
        session.stderr_contains("chela: queued (1): a", TURN_BOUND),
        "no queued ack for a: {}",
        session.stderr.lock().expect("stderr")
    );
    assert!(
        session.stderr_contains("chela: queued (2): b", TURN_BOUND),
        "no queued ack for b: {}",
        session.stderr.lock().expect("stderr")
    );
    session.send_line("/exit");
    // The reader must see /exit while the turn is still held; a and b's acks prove it
    // has read past them, and the reader runs in order.
    std::thread::sleep(Duration::from_millis(300));
    gate.release();
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "the held turn did not finish: events={:?} stderr={}",
        session.log.lock().expect("log"),
        session.stderr.lock().expect("stderr")
    );
    assert!(
        session.stderr_contains("chela: not run (exit): a", TURN_BOUND),
        "a was not reported: {}",
        session.stderr.lock().expect("stderr")
    );
    assert!(
        session.stderr_contains("chela: not run (exit): b", TURN_BOUND),
        "b was not reported: {}",
        session.stderr.lock().expect("stderr")
    );
    assert!(
        session.stderr_contains(
            "chela: not run (exit): c [REDACTED:ANTHROPIC_API_KEY]",
            TURN_BOUND
        ),
        "the registered value was not masked in the exit row: {}",
        session.stderr.lock().expect("stderr")
    );
    assert_eq!(
        request_count(&received),
        1,
        "a queued line reached the model"
    );
    let status = session
        .wait_exit(TURN_BOUND)
        .expect("the REPL did not exit");
    assert!(status.success(), "exit status {status:?}");
}

/// chela#1349 review: EOF keeps main's meaning — the lines queued before it still run,
/// and only an explicit `/exit`/`/quit` jumps the queue. `chela --interactive < script.txt`
/// depends on this: it delivers its lines and then EOF.
#[test]
fn s16_eof_runs_lines_queued_before_it_and_reports_nothing_not_run() {
    let (url, (received, _bodies), gate) = mock_gated(vec![
        (HOLD, text_sse("done")),
        (Duration::ZERO, text_sse("a done")),
        (Duration::ZERO, text_sse("b done")),
    ]);
    let mut session = PlainSession::start_stderr_tty("s16", &url);
    session.send_line("first");
    wait_for_requests(&received, 1, Duration::from_secs(15));
    assert!(
        wait_task_start(&session, "first").is_some(),
        "the first turn never started"
    );
    session.send_line("a");
    session.send_line("b");
    assert!(
        session.stderr_contains("chela: queued (1): a", TURN_BOUND),
        "no queued ack for a: {}",
        session.stderr.lock().expect("stderr")
    );
    assert!(
        session.stderr_contains("chela: queued (2): b", TURN_BOUND),
        "no queued ack for b: {}",
        session.stderr.lock().expect("stderr")
    );
    // EOF arrives while the turn is held; the buffered `a` and `b` must still run.
    session.close_stdin();
    std::thread::sleep(Duration::from_millis(300));
    gate.release();
    assert!(
        wait_task_start(&session, "a").is_some(),
        "`a`, queued before EOF, did not run: {}",
        session.stderr.lock().expect("stderr")
    );
    assert!(
        wait_task_start(&session, "b").is_some(),
        "`b`, queued before EOF, did not run: {}",
        session.stderr.lock().expect("stderr")
    );
    let status = session
        .wait_exit(TURN_BOUND)
        .expect("the REPL did not exit");
    assert!(status.success(), "exit status {status:?}");
    assert_eq!(
        request_count(&received),
        3,
        "EOF must run each line queued before it, once"
    );
    assert!(
        !session
            .stderr
            .lock()
            .expect("stderr")
            .contains("chela: not run (exit)"),
        "EOF must not report buffered lines as not run: {}",
        session.stderr.lock().expect("stderr")
    );
}

// chela#950: Escape in the plain tty interface. These tests give chela a real
// PTY as stdin (`start_tty`) and type bytes at it, as a terminal would.

fn termios_of(tty: &impl AsRawFd) -> libc::termios {
    // SAFETY: tcgetattr reads the live terminal's settings.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(tty.as_raw_fd(), &mut t), 0, "tcgetattr");
        t
    }
}

fn same_termios(a: &libc::termios, b: &libc::termios) -> bool {
    a.c_iflag == b.c_iflag
        && a.c_oflag == b.c_oflag
        && a.c_cflag == b.c_cflag
        // macOS sets PENDIN by itself when a tty returns to line mode.
        && a.c_lflag & !libc::PENDIN == b.c_lflag & !libc::PENDIN
        && a.c_cc == b.c_cc
}

impl PlainSession {
    fn start_tty(tag: &str, url: &str) -> Self {
        Self::start_pty(tag, url, true, false)
    }

    /// `drain` off leaves the echo unread (back-pressure); `read_only` hands
    /// the child a read-only handle on the slave as stdin.
    fn start_pty(tag: &str, url: &str, drain: bool, read_only: bool) -> Self {
        Self::launch_pty(Sandbox::new(tag), url, drain, read_only)
    }

    fn launch_pty(sandbox: Sandbox, url: &str, drain: bool, read_only: bool) -> Self {
        use std::os::fd::{FromRawFd, OwnedFd};
        let (mut m, mut s) = (0, 0);
        // SAFETY: openpty fills two fresh fds; no termios/winsize/name requested.
        let rc = unsafe {
            libc::openpty(
                &mut m,
                &mut s,
                std::ptr::null_mut(),
                // `*mut` on Apple, `*const` on Linux: null_mut coerces to both.
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty failed");
        for fd in [m, s] {
            // SAFETY: fd is a fresh openpty fd; the child must not inherit it.
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
                0
            );
        }
        // SAFETY: both fds are owned by this function from here on.
        let (master, slave) = unsafe { (std::fs::File::from_raw_fd(m), OwnedFd::from_raw_fd(s)) };
        let initial = termios_of(&master);
        let slave = if read_only {
            use std::os::unix::fs::OpenOptionsExt;
            // The same slave, reopened read-only (by the raw number, so the
            // read-write handle must still be open for this call).
            let ro = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOCTTY)
                .open(slave_path(s));
            // Close the read-write handle now: only the read-only one is launched.
            drop(slave);
            OwnedFd::from(ro.expect("open the slave read-only"))
        } else {
            slave
        };
        let mut session = Self::launch(sandbox, url, false, Some(slave), false, true);
        if drain {
            // Drain the tty echo so the master never back-pressures the child.
            let mut drain = master.try_clone().expect("clone master");
            std::thread::spawn(move || {
                let mut chunk = [0u8; 4096];
                loop {
                    match drain.read(&mut chunk) {
                        Ok(0) => break,
                        Err(e) if e.kind() != std::io::ErrorKind::Interrupted => break,
                        _ => {}
                    }
                }
            });
        }
        session.tty = Some((master, initial));
        session
    }

    fn master(&self) -> &std::fs::File {
        &self.tty.as_ref().expect("a PTY session").0
    }

    fn initial_termios(&self) -> libc::termios {
        self.tty.as_ref().expect("a PTY session").1
    }

    fn type_bytes(&mut self, bytes: &[u8]) {
        let mut master = self.master();
        master.write_all(bytes).expect("write to pty");
        master.flush().expect("flush pty");
        self.typed += bytes.len();
    }

    /// Chela has set its tty mode, so a key pressed now meets the live reader.
    /// Startup time varies with host load: wait on that signal, not a sleep.
    fn wait_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while same_termios(&termios_of(self.master()), &self.initial_termios()) {
            if let Ok(Some(status)) = self.child.try_wait() {
                let err = self.stderr.lock().expect("stderr").clone();
                panic!("chela exited ({status}) before setting its tty mode: {err}");
            }
            assert!(Instant::now() < deadline, "chela never set its tty mode");
            std::thread::sleep(Duration::from_millis(20));
        }
        self.wait_reader_parked();
    }

    /// chela#963: every byte typed so far has been consumed and chela's stdin
    /// thread is back in its ground-state blocking read — so a key typed now
    /// starts fresh, and an escape sequence typed before has ended (its
    /// sequence wait polls; only ground state blocks in `read`). Observed
    /// reader state, not a sleep. Bounded by [`SPAWN_BOUND`] with the probe's
    /// last answer and chela's stderr on timeout.
    #[cfg(target_os = "linux")]
    fn wait_reader_parked(&mut self) {
        if let Err(why) = self.reader_parks() {
            panic!("harness: chela's stdin reader never parked: {why}");
        }
    }

    /// [`Self::wait_reader_parked`] as a result, for a test whose behaviour
    /// under test is the reader getting back to ground state (e9).
    #[cfg(target_os = "linux")]
    fn reader_parks(&mut self) -> Result<(), String> {
        let deadline = Instant::now() + SPAWN_BOUND;
        loop {
            let why = match reader_parked(self.pid(), self.typed) {
                Ok(()) => return Ok(()),
                Err(why) => why,
            };
            if Instant::now() >= deadline || !self.is_alive() {
                let stderr = self.stderr.lock().expect("stderr").clone();
                return Err(format!(
                    "not within {SPAWN_BOUND:?} (SPAWN_BOUND): {why}; chela stderr: {stderr}"
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// No `/proc` off Linux (chela#1021): poll two things that can be seen —
    /// the tty holds no unread input (`FIONREAD` on the slave is 0: chela took
    /// every byte typed) and the process is asleep (`ps -o state=`) — and
    /// return once both have held for [`PARKED_SETTLE`], under [`SPAWN_BOUND`].
    /// The limit: neither says WHICH thread sleeps or in which call, so a
    /// reader inside its 100 ms escape-sequence wait looks parked; the settle
    /// window is longer than that wait. It is a bound on a poll, not a sync.
    #[cfg(not(target_os = "linux"))]
    fn wait_reader_parked(&mut self) {
        const PARKED_SETTLE: Duration = Duration::from_millis(150);
        let deadline = Instant::now() + SPAWN_BOUND;
        let mut held_since: Option<Instant> = None;
        loop {
            let why = match (self.unread_tty_input(), process_state(self.pid())) {
                (Ok(0), Ok(state)) if state.starts_with(['S', 'I']) => None,
                (unread, state) => Some(format!("unread input {unread:?}, state {state:?}")),
            };
            match why {
                None => {
                    let since = *held_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= PARKED_SETTLE {
                        return;
                    }
                }
                Some(why) => {
                    held_since = None;
                    if Instant::now() >= deadline || !self.is_alive() {
                        let stderr = self.stderr.lock().expect("stderr").clone();
                        panic!(
                            "harness: chela's stdin reader never parked: not within \
                             {SPAWN_BOUND:?} (SPAWN_BOUND): {why}; chela stderr: {stderr}"
                        );
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Bytes typed at the PTY that chela has not read yet.
    #[cfg(not(target_os = "linux"))]
    fn unread_tty_input(&self) -> Result<libc::c_int, String> {
        use std::os::unix::fs::OpenOptionsExt;
        let master = self.master().as_raw_fd();
        let mut name = [0 as libc::c_char; 128];
        // SAFETY: TIOCPTYGNAME writes the slave's NUL-terminated name into a
        // 128-byte buffer (what `ptsname` does, without its shared static).
        if unsafe { libc::ioctl(master, libc::TIOCPTYGNAME as _, name.as_mut_ptr()) } != 0 {
            return Err(format!("TIOCPTYGNAME: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: the ioctl succeeded, so `name` is NUL-terminated.
        let path = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let slave = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|e| format!("open {path}: {e}"))?;
        let mut unread: libc::c_int = 0;
        // SAFETY: FIONREAD writes one c_int for an open tty fd.
        if unsafe { libc::ioctl(slave.as_raw_fd(), libc::FIONREAD, &mut unread) } != 0 {
            return Err(format!("FIONREAD: {}", std::io::Error::last_os_error()));
        }
        Ok(unread)
    }

    /// No turn ends inside `window` and chela is still alive after it:
    /// whatever was typed did not cancel the turn. A dead child fails loudly.
    fn stays_running(&mut self, window: Duration) -> bool {
        let deadline = Instant::now() + window;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.events.recv_timeout(left) {
                Ok(e) if e["type"] == "turn_end" => return false,
                Ok(_) => {}
                Err(mpsc::RecvTimeoutError::Timeout) => break,
                Err(_) => panic!("chela's event stream closed: it died inside the window"),
            }
        }
        assert!(self.is_alive(), "chela exited inside the window");
        true
    }
}

fn bash_sse(command: &str) -> String {
    tool_call_sse("t", "bash", &json!({ "command": command }))
}

/// chela#963: `Ok` when chela's `chela-stdin` thread sleeps in `read(0)` and
/// has read exactly `typed` bytes (`rchar`: the tty reader reads one byte per
/// call and, with `MALLOC_ARENA_MAX` pinned in `launch`, nothing else). `Err` says which condition is not met yet.
#[cfg(target_os = "linux")]
fn reader_parked(pid: u32, typed: usize) -> Result<(), String> {
    let tasks =
        std::fs::read_dir(format!("/proc/{pid}/task")).map_err(|e| format!("task dir: {e}"))?;
    let task = tasks
        .flatten()
        .map(|t| t.path())
        .find(|t| std::fs::read_to_string(t.join("comm")).is_ok_and(|c| c.trim() == "chela-stdin"))
        .ok_or("no chela-stdin thread yet")?;
    let read =
        |name: &str| std::fs::read_to_string(task.join(name)).map_err(|e| format!("{name}: {e}"));
    let io = read("io")?;
    let rchar: usize = io
        .lines()
        .find_map(|l| l.strip_prefix("rchar:"))
        .and_then(|v| v.trim().parse().ok())
        .ok_or("no rchar in io")?;
    // The state follows the parenthesised comm in `stat`.
    let stat = read("stat")?;
    let state = stat
        .rsplit_once(") ")
        .and_then(|(_, rest)| rest.chars().next());
    let syscall = read("syscall")?;
    let mut fields = syscall.split_whitespace();
    let in_read_0 =
        fields.next() == Some(&libc::SYS_read.to_string()) && fields.next() == Some("0x0");
    if rchar == typed && state == Some('S') && in_read_0 {
        Ok(())
    } else {
        Err(format!(
            "rchar {rchar} of {typed} typed, state {state:?}, syscall {}; io {:?}",
            syscall.trim(),
            io
        ))
    }
}

const ESC: u8 = 0x1b;

/// Ctrl-C keeps its protocol on the PTY: the first cancels the turn, a second
/// within two seconds exits 130.
#[test]
fn e5_ctrl_c_first_cancels_second_within_the_window_exits_130() {
    let (url, received) = mock(vec![(Duration::from_secs(60), text_sse("late"))]);
    let mut session = PlainSession::start_tty("e5", &url);
    session.type_bytes(b"run it\n");
    wait_for_requests(&received, 1, Duration::from_secs(40));
    session.type_bytes(b"early draft\x03");
    assert!(
        session.turn_end_with(TURN_BOUND, "interrupted").is_some(),
        "the first Ctrl-C did not cancel the turn"
    );
    // The first Ctrl-C only cancels the running turn: chela stays up, and the
    // second one, inside the two-second window, still ends it.
    std::thread::sleep(Duration::from_millis(300));
    assert!(session.is_alive(), "the first Ctrl-C exited");
    session.type_bytes(b"unfinished draft\x03");
    let status = session.wait_exit(Duration::from_secs(10));
    assert_eq!(
        status.and_then(|s| s.code()),
        Some(130),
        "the second Ctrl-C did not exit 130"
    );
    // The first Ctrl-C clears its draft; both are told.
    assert!(session.stderr_contains("not sent: early draft", TURN_BOUND));
    assert!(session.stderr_contains("not sent: unfinished draft", TURN_BOUND));
}

/// The child of a PTY session holds only the fds the fixture intends: never
/// the master, and (read-only stdin) no read-write handle on the slave.
#[test]
fn f1_a_pty_child_holds_only_the_intended_fds() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done"))]);
    for read_only in [false, true] {
        let session = PlainSession::start_pty("f1", &url, true, read_only);
        let fds = child_fds(session.child.id()).expect("the child's fds are observable");
        let fd0 = fds.iter().find(|fd| fd.fd == 0).expect("fd 0");
        assert_eq!(fd0.access == libc::O_RDONLY, read_only, "fd 0 access mode");
        for fd in &fds {
            assert_ne!(fd.target, "/dev/ptmx", "the child inherited the PTY master");
            if !is_pty_slave(&fd.target) {
                continue;
            }
            assert!(
                !read_only || fd.access == libc::O_RDONLY,
                "read_only child holds a writable pty fd {} (access {})",
                fd.target,
                fd.access
            );
        }
    }
}

/// One open fd of another process: its number, what it names, its `O_ACCMODE`.
struct ChildFd {
    fd: i32,
    target: String,
    access: i32,
}

/// Every open fd of `pid`, from `/proc/<pid>/fd` + `fdinfo`.
#[cfg(target_os = "linux")]
fn child_fds(pid: u32) -> Result<Vec<ChildFd>, String> {
    let dir = format!("/proc/{pid}");
    // chela#1010: an unreadable fd table is a failed observation, not "no fds".
    let entries =
        std::fs::read_dir(format!("{dir}/fd")).map_err(|e| format!("cannot read {dir}/fd: {e}"))?;
    Ok(entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let target = std::fs::read_link(entry.path()).ok()?;
            let info = std::fs::read_to_string(format!("{dir}/fdinfo/{name}")).ok()?;
            let flags = info.lines().find_map(|l| l.strip_prefix("flags:"))?;
            Some(ChildFd {
                fd: name.parse().ok()?,
                target: target.to_string_lossy().into_owned(),
                access: i32::from_str_radix(flags.trim(), 8).expect("octal") & libc::O_ACCMODE,
            })
        })
        .collect())
}

/// Every open fd of `pid`, from `lsof` (chela#1008: no `/proc` on macOS). A failing
/// `lsof` fails the test rather than reading as "no fds".
#[cfg(not(target_os = "linux"))]
fn child_fds(pid: u32) -> Result<Vec<ChildFd>, String> {
    let out = Command::new("lsof")
        .args([
            "-n",
            "-P",
            "-a",
            "-p",
            &pid.to_string(),
            "-d",
            "0-9999",
            "-F",
            "fan",
        ])
        .output()
        .map_err(|e| format!("lsof did not run: {e}"))?;
    // chela#1010: lsof exits 1 with no output for a pid it cannot list. That is
    // a failed observation: a live process always holds at least one fd.
    if !out.status.success() || out.stdout.is_empty() {
        return Err(format!("lsof listed nothing for pid {pid}: {out:?}"));
    }
    let mut fds: Vec<ChildFd> = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let (tag, value) = line.split_at(line.len().min(1));
        match tag {
            "f" => fds.push(ChildFd {
                fd: value.parse().expect("lsof fd number"),
                target: String::new(),
                access: -1,
            }),
            "a" => {
                if let Some(fd) = fds.last_mut() {
                    fd.access = match value {
                        "r" => libc::O_RDONLY,
                        "w" => libc::O_WRONLY,
                        "u" => libc::O_RDWR,
                        // " ": lsof knows no mode (a kqueue or similar); never read-only.
                        _ => -1,
                    };
                }
            }
            "n" => {
                if let Some(fd) = fds.last_mut() {
                    fd.target = value.to_string();
                }
            }
            _ => {}
        }
    }
    Ok(fds)
}

/// A PTY slave's path: `/dev/pts/N` on Linux, `/dev/ttysNNN` on macOS.
fn is_pty_slave(target: &str) -> bool {
    target.starts_with("/dev/pts/") || target.starts_with("/dev/ttys")
}

/// Run one prompt to normal completion: the exact text arrived, nothing cut it.
fn assert_prompt_completes(session: &PlainSession, prompt: &str) {
    // Any other task_start before it is a stray or truncated submission.
    let stray = std::cell::Cell::new(None);
    let start = session.wait_for(TURN_BOUND, |e| {
        let is_start = e["type"] == "task_start";
        if is_start && e["prompt"] != prompt {
            stray.set(Some(
                e["prompt"].to_string().chars().take(12).collect::<String>(),
            ));
        }
        is_start && e["prompt"] == prompt
    });
    assert!(
        start.is_some() && stray.take().is_none(),
        "prompt {prompt} lost, altered or preceded by a stray"
    );
    let done = session.turn_end_with(TURN_BOUND, "assistant_stopped");
    assert!(done.is_some(), "prompt {prompt} did not complete normally");
}

/// Escape while the provider is still streaming ends the turn `interrupted`
/// within the bound, never reaches a prompt, and the REPL takes the next line.
#[test]
fn e1_escape_during_model_streaming_interrupts_and_the_repl_survives() {
    let (url, received) = mock(vec![
        (Duration::from_secs(60), text_sse("late")),
        (Duration::ZERO, text_sse("done")),
    ]);
    let mut session = PlainSession::start_tty("e1", &url);
    session.type_bytes(b"run it\n");
    wait_for_requests(&received, 1, Duration::from_secs(40));
    session.type_bytes(&[ESC]);
    assert!(
        session.turn_end_with(TURN_BOUND, "interrupted").is_some(),
        "a lone Escape during streaming did not interrupt the turn"
    );
    assert!(session.is_alive(), "Escape killed the REPL");
    session.type_bytes(b"hi\n");
    assert!(
        wait_task_start(&session, "hi").is_some(),
        "the next prompt was not the exact text typed (a stray byte reached it)"
    );
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "next turn lost"
    );
}

/// Escape while a shell tool runs ends the turn `interrupted`, kills the tool
/// and keeps the REPL.
#[test]
fn e2_escape_during_a_running_shell_tool_interrupts_and_kills_it() {
    let marker = format!("c950-e2-{}", std::process::id());
    let (url, received) = mock(vec![
        (Duration::ZERO, bash_sse(&format!("sleep 120; : {marker}"))),
        (Duration::ZERO, text_sse("done")),
    ]);
    let mut session = PlainSession::start_tty("e2", &url);
    session.type_bytes(b"run it\n");
    wait_for_requests(&received, 1, Duration::from_secs(40));
    session.await_marker(&marker, &received, "the shell tool never started");
    session.type_bytes(&[ESC]);
    let interrupted = session.turn_end_with(TURN_BOUND, "interrupted").is_some();
    let gone = wait_marker_gone(&marker, TURN_BOUND);
    let _ = Command::new("pkill").args(["-f", &marker]).status();
    assert!(interrupted, "Escape during a shell tool did not interrupt");
    assert!(gone, "the shell tool survived Escape");
    assert!(session.is_alive(), "Escape killed the REPL");
    session.type_bytes(b"hi\n");
    assert!(
        session
            .turn_end_with(TURN_BOUND, "assistant_stopped")
            .is_some(),
        "next turn lost"
    );
}

/// An idle Escape leaves no stray byte: the next prompt is exactly what was
/// typed after it, and no turn starts from the Escape.
#[test]
fn e3_idle_escape_leaves_no_stray_byte_in_the_next_prompt() {
    let (url, received) = mock(vec![(Duration::ZERO, text_sse("done"))]);
    let mut session = PlainSession::start_tty("e3", &url);
    session.wait_ready();
    session.type_bytes(&[ESC]);
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(request_count(&received), 0, "an idle Escape started a turn");
    session.type_bytes(b"hi\n");
    assert!(
        wait_task_start(&session, "hi").is_some(),
        "the idle Escape leaked into the next prompt"
    );
}

/// Escape bytes inside a bracketed paste, and a split escape sequence, are
/// input — they must not cancel the turn, and the paste stays ONE prompt.
#[test]
fn e4_escape_sequences_and_paste_markers_do_not_cancel_and_keep_input() {
    let marker = format!("c950-e4-{}", std::process::id());
    let (url, received) = mock(vec![
        (Duration::ZERO, bash_sse(&format!("sleep 3; : {marker}"))),
        (Duration::ZERO, text_sse("done")),
    ]);
    let mut session = PlainSession::start_tty("e4", &url);
    session.type_bytes(b"run it\n");
    wait_for_requests(&received, 1, Duration::from_secs(40));
    session.await_marker(&marker, &received, "the shell tool never started");
    session.type_bytes(b"\x1b[200~line1\nline2\x1b[201~\n");
    // An arrow key split across two writes, 5 ms apart, is one sequence.
    session.type_bytes(&[ESC]);
    std::thread::sleep(Duration::from_millis(5));
    session.type_bytes(b"[A\n");
    assert!(
        session
            .turn_end_with(Duration::from_secs(15), "assistant_stopped")
            .is_some(),
        "the running turn was cancelled by escape-sequence bytes"
    );
    assert!(
        wait_task_start(&session, "line1\nline2").is_some(),
        "the bracketed paste did not arrive as one prompt"
    );
}

/// Ctrl-C and the next prompt arrive in ONE terminal write, right after a
/// partial escape sequence: the interrupt and the bytes behind it stay
/// ordered, every byte after Ctrl-C reaches the next prompt. Several trials,
/// spaced past the double-Ctrl-C window, so a race cannot hide in one pass.
#[test]
fn e14_one_write_of_ctrl_c_and_a_prompt_after_a_partial_csi_stays_ordered() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done")); 4]);
    let mut session = PlainSession::start_tty("e14", &url);
    session.wait_ready();
    for trial in 0..4 {
        let prompt = format!("FRESH{trial}");
        session.type_bytes(b"\x1b[");
        session.type_bytes(format!("\x03{prompt}\n").as_bytes());
        assert!(
            wait_task_start(&session, &prompt).is_some(),
            "trial {trial}: input after Ctrl-C was lost or altered"
        );
        assert!(
            session
                .turn_end_with(TURN_BOUND, "assistant_stopped")
                .is_some(),
            "trial {trial}: the fresh prompt did not complete normally"
        );
        std::thread::sleep(Duration::from_millis(2200));
    }
}

/// An unfinished `ESC [` ends at the newline, which still submits; the next
/// prompt in the same write keeps its first byte.
#[test]
fn e15_a_partial_csi_ends_at_the_newline_and_the_next_prompt_is_intact() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done")); 2]);
    let mut session = PlainSession::start_tty("e15", &url);
    session.wait_ready();
    session.type_bytes(b"\x1b[\nFRESH\n");
    assert_prompt_completes(&session, "FRESH");
}

/// Ctrl-D with pending text flushes it; a second Ctrl-D is EOF: the text is
/// dispatched exactly and the session ends, as on a canonical tty.
#[test]
fn e16_ctrl_d_twice_dispatches_pending_text_then_exits() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done"))]);
    let mut session = PlainSession::start_tty("e16", &url);
    session.wait_ready();
    session.type_bytes(b"PARTIAL\x04\x04");
    assert_prompt_completes(&session, "PARTIAL");
    session.type_bytes(&[0x04]);
    let status = session.wait_exit(Duration::from_secs(10));
    assert_eq!(
        status.and_then(|s| s.code()),
        Some(0),
        "EOF did not end the session"
    );
}

/// Typing is visible even when stdin is a read-only handle on the tty.
#[test]
fn e17_echo_works_when_stdin_is_a_read_only_tty() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done"))]);
    let mut session = PlainSession::start_pty("e17", &url, false, true);
    session.wait_ready();
    session.type_bytes(b"DISPLAY_ECHO");
    let mut seen = Vec::new();
    let mut master = session.master();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !String::from_utf8_lossy(&seen).contains("DISPLAY_ECHO") && Instant::now() < deadline {
        let mut fd = libc::pollfd {
            fd: std::os::fd::AsRawFd::as_raw_fd(master),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polls one valid fd.
        if unsafe { libc::poll(&mut fd, 1, 200) } > 0 {
            let mut chunk = [0u8; 256];
            let n = master.read(&mut chunk).expect("read echo");
            seen.extend_from_slice(&chunk[..n]);
        }
    }
    assert!(
        String::from_utf8_lossy(&seen).contains("DISPLAY_ECHO"),
        "no echo on a read-only tty"
    );
}

/// An echo the host never reads (output queue full) must not hold up Ctrl-C:
/// two Ctrl-C bytes still exit 130 with the master undrained.
#[test]
fn e18_stalled_terminal_output_does_not_block_ctrl_c() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done"))]);
    let mut session = PlainSession::start_pty("e18", &url, false, false);
    session.wait_ready();
    let chunk = [vec![b'A'; 4000], vec![0x15]].concat(); // type 4000, kill line: ~16 KB of echo
    for _ in 0..8 {
        session.type_bytes(&chunk);
    }
    session.type_bytes(&[0x03]);
    std::thread::sleep(Duration::from_millis(300));
    session.type_bytes(&[0x03]);
    let status = session.wait_exit(Duration::from_secs(10));
    assert_eq!(
        status.and_then(|s| s.code()),
        Some(130),
        "Ctrl-C waited on terminal output"
    );
}

/// An overlong line, an overlong escape sequence and an overlong line cut by
/// Ctrl-C are each dropped whole: the next prompt arrives intact, never a
/// truncated command.
#[test]
fn e19_overlong_input_is_discarded_and_the_next_prompt_is_intact() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done")); 3]);
    let mut session = PlainSession::start_tty("e19", &url);
    session.wait_ready();
    session.type_bytes(&[vec![b'A'; 5000], b"\nFIRST\n".to_vec()].concat());
    assert_prompt_completes(&session, "FIRST");
    session.type_bytes(&[b"\x1b[".to_vec(), vec![b'0'; 5000], b"mSECOND\n".to_vec()].concat());
    assert_prompt_completes(&session, "SECOND");
    std::thread::sleep(Duration::from_millis(2200));
    session.type_bytes(&[vec![b'A'; 5000], vec![0x03], b"THIRD\n".to_vec()].concat());
    assert_prompt_completes(&session, "THIRD");
}

/// Every tty setting chela changes is put back: on EOF and on the forced
/// second-Ctrl-C exit. The mid-session check proves chela did change the tty.
#[test]
fn r1_termios_is_restored_after_eof_and_after_forced_exit() {
    for (tag, forced) in [("r1a", false), ("r1b", true)] {
        let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done"))]);
        let (mut session, slave) = if forced {
            let (master, slave) = open_pty();
            let initial = termios_of(&slave);
            // macOS revokes controlling-terminal slave fds when the session
            // leader exits. Keep this PTY non-controlling to inspect its slave.
            let mut session = PlainSession::launch(
                Sandbox::new(tag),
                &url,
                false,
                Some(slave.try_clone().unwrap()),
                false,
                false,
            );
            session.tty = Some((master, initial));
            (session, Some(slave))
        } else {
            (PlainSession::start_tty(tag, &url), None)
        };
        let initial = session.initial_termios();
        session.wait_ready(); // also proves chela changed the tty: not vacuous
        if forced {
            session.type_bytes(&[0x03]);
            std::thread::sleep(Duration::from_millis(300));
            session.type_bytes(&[0x03]);
        } else {
            session.type_bytes(&[0x04]);
        }
        let status = session.wait_exit(Duration::from_secs(10));
        assert!(status.is_some(), "{tag}: chela did not exit");
        if forced {
            assert_eq!(status.and_then(|s| s.code()), Some(130));
            assert!(
                session.stderr_contains("chela: second SIGINT; exiting", Duration::from_secs(5))
            );
        }
        let restored = slave
            .as_ref()
            .map_or_else(|| termios_of(session.master()), termios_of);
        assert!(
            same_termios(&restored, &initial),
            "{tag}: the tty settings were not restored"
        );
    }
}

/// Esc never commits pending text: `abc`, a lone Escape, then Backspace and
/// Enter submit exactly `ab`.
#[test]
fn e8_backspace_after_an_idle_escape_still_edits_the_pending_text() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done"))]);
    let mut session = PlainSession::start_tty("e8", &url);
    session.wait_ready();
    session.type_bytes(b"abc");
    std::thread::sleep(Duration::from_millis(200));
    session.type_bytes(&[ESC]);
    std::thread::sleep(Duration::from_millis(400));
    session.type_bytes(&[0x7f]);
    session.type_bytes(b"\n");
    assert_prompt_completes(&session, "ab");
}

/// Ctrl-C drops unsent text: STALE never joins the next prompt.
#[test]
fn e10_idle_ctrl_c_discards_unsent_text() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done"))]);
    let mut session = PlainSession::start_tty("e10", &url);
    session.wait_ready();
    session.type_bytes(b"STALE");
    std::thread::sleep(Duration::from_millis(300));
    session.type_bytes(&[0x03]);
    std::thread::sleep(Duration::from_millis(600));
    session.type_bytes(b"FRESH\n");
    assert_prompt_completes(&session, "FRESH");
}

/// A multi-line paste cut by Ctrl-C is dropped through its end marker; the
/// next prompt is exact and not paste-glued.
#[test]
fn e12_ctrl_c_discards_an_unfinished_multiline_paste() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done"))]);
    let mut session = PlainSession::start_tty("e12", &url);
    session.wait_ready();
    session.type_bytes(b"\x1b[200~a\nb");
    std::thread::sleep(Duration::from_millis(300));
    session.type_bytes(&[0x03]);
    std::thread::sleep(Duration::from_millis(300));
    session.type_bytes(b"\x1b[201~");
    std::thread::sleep(Duration::from_millis(300));
    session.type_bytes(b"FRESH\n");
    assert_prompt_completes(&session, "FRESH");
}

/// chela#963 e6: an arrow key with no Enter during a turn is one consumed
/// escape sequence, never a lone Escape: no turn ends within the cancel bound.
/// A lone Escape after it is the positive control — it alone cancels.
#[test]
fn e6_an_arrow_key_without_enter_does_not_cancel_the_turn() {
    let (url, received) = mock(vec![
        (Duration::from_secs(60), text_sse("late")),
        (Duration::ZERO, text_sse("done")),
    ]);
    let mut session = PlainSession::start_tty("e6", &url);
    session.type_bytes(b"run it\n");
    wait_for_requests(&received, 1, Duration::from_secs(40));
    session.type_bytes(b"\x1b[A");
    session.wait_reader_parked(); // the arrow is read whole, the reader is idle again
    assert!(
        session.stays_running(TURN_BOUND),
        "an arrow key with no Enter cancelled the turn"
    );
    session.type_bytes(&[ESC]);
    assert!(
        session.turn_end_with(TURN_BOUND, "interrupted").is_some(),
        "the lone-Escape control did not cancel the turn"
    );
    assert!(session.stderr_contains("Escape received", TURN_BOUND));
    let escapes = session
        .stderr
        .lock()
        .expect("stderr")
        .matches("Escape received")
        .count();
    assert_eq!(escapes, 1, "the arrow key was also read as a lone Escape");
    session.type_bytes(b"hi\n");
    assert_prompt_completes(&session, "hi");
}

/// chela#963 e9: an `ESC [` that never completes is dropped when the sequence
/// wait runs out; the REPL keeps running and the next prompt is exact. The
/// reader parking again is the proof the wait ran out (only ground state
/// blocks in `read`), so this needs the Linux probe.
#[cfg(target_os = "linux")]
#[test]
fn e9_an_incomplete_csi_times_out_and_the_next_prompt_is_exact() {
    let (url, received) = mock(vec![(Duration::ZERO, text_sse("done"))]);
    let mut session = PlainSession::start_tty("e9", &url);
    session.wait_ready();
    session.type_bytes(b"\x1b[");
    // The behaviour under test: the sequence wait times out back to ground state.
    if let Err(why) = session.reader_parks() {
        panic!("a stalled ESC [ never timed out back to a ground-state read: {why}");
    }
    assert!(session.is_alive(), "a stalled ESC [ ended the REPL");
    assert_eq!(
        request_count(&received),
        0,
        "a stalled ESC [ started a turn"
    );
    session.type_bytes(b"FRESH\n");
    assert_prompt_completes(&session, "FRESH");
}

/// chela#963 e11: text left unsent (`STALE`, no Enter) during an active turn
/// is dropped by the Ctrl-C that cancels the turn; `FRESH` then dispatches
/// exactly `FRESH`.
#[test]
fn e11_ctrl_c_mid_turn_drops_unsent_text_and_dispatches_exactly_fresh() {
    let (url, received) = mock(vec![
        (Duration::from_secs(60), text_sse("late")),
        (Duration::ZERO, text_sse("done")),
    ]);
    let mut session = PlainSession::start_tty("e11", &url);
    session.type_bytes(b"run it\n");
    wait_for_requests(&received, 1, Duration::from_secs(40));
    session.type_bytes(b"STALE");
    session.wait_reader_parked(); // STALE sits unsent in the line buffer
    session.type_bytes(&[0x03]);
    assert!(
        session.turn_end_with(TURN_BOUND, "interrupted").is_some(),
        "Ctrl-C did not cancel the turn"
    );
    session.type_bytes(b"FRESH\n");
    assert_prompt_completes(&session, "FRESH");
}

/// chela#963 e13: Ctrl-C ends a partial `ESC [` and is handled as Ctrl-C, so
/// `FRESH` typed right after (the issue's 25 ms, here 0 ms) keeps its first
/// byte instead of becoming the sequence's final byte.
#[test]
fn e13_ctrl_c_ends_a_partial_csi_and_fresh_right_after_keeps_its_first_byte() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done"))]);
    let mut session = PlainSession::start_tty("e13", &url);
    session.wait_ready();
    // One write, no gap: every byte is queued before the reader's 100 ms
    // sequence wait can expire, so only Ctrl-C can end the sequence before
    // `F` arrives — a slow host cannot let the timeout stand in for it.
    session.type_bytes(b"\x1b[\x03FRESH\n");
    // The idle Ctrl-C path ran: a Ctrl-C ending the sequence but then
    // dropped would also leave `FRESH` intact.
    assert!(
        session.stderr_contains("Ctrl-C again to exit", TURN_BOUND),
        "the Ctrl-C that ended the partial ESC [ was not handled as Ctrl-C"
    );
    assert_prompt_completes(&session, "FRESH");
}

/// A Ctrl-C inside a bracketed paste discards the rest of that paste through
/// its end marker: SECOND is never dispatched without the user's Enter.
#[test]
fn e20_ctrl_c_inside_a_paste_discards_it_through_the_end_marker() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done"))]);
    let mut session = PlainSession::start_tty("e20", &url);
    session.wait_ready();
    session.type_bytes(b"\x1b[200~a\x03\nSECOND\n\x1b[201~");
    std::thread::sleep(Duration::from_millis(600));
    session.type_bytes(b"FRESH\n");
    assert_prompt_completes(&session, "FRESH");
}

/// A paste that starts while an overlong line is being discarded is still a
/// paste: EVIL is never dispatched without Enter.
#[test]
fn e21_a_paste_starting_during_an_overlong_discard_is_not_dispatched() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done"))]);
    let mut session = PlainSession::start_tty("e21", &url);
    session.wait_ready();
    session.type_bytes(format!("{} ", "A".repeat(5000)).as_bytes());
    std::thread::sleep(Duration::from_millis(300));
    session.type_bytes(b"\x1b[200~first\rEVIL\r\x1b[201~");
    std::thread::sleep(Duration::from_millis(600));
    session.type_bytes(b"FRESH\n");
    assert_prompt_completes(&session, "FRESH");
}

/// A cancelled paste whose end marker never arrives stops waiting for it after
/// the idle bound, but stays discarded through the next Enter (chela#965 R1):
/// LATE, typed after the gap with no marker, is never sent; the line after
/// that Enter is exact and chela is still alive.
#[test]
fn e22_a_cancelled_paste_without_an_end_marker_recovers_after_the_idle_bound() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done"))]);
    let mut session = PlainSession::start_tty("e22", &url);
    session.wait_ready();
    session.type_bytes(b"\x1b[200~a\nb");
    std::thread::sleep(Duration::from_millis(300));
    session.type_bytes(&[0x03]);
    std::thread::sleep(Duration::from_millis(2600));
    session.type_bytes(b"LATE\n");
    std::thread::sleep(Duration::from_millis(300));
    session.type_bytes(b"FRESH\n");
    assert_prompt_completes(&session, "FRESH");
}

/// chela#965: a bracketed paste past the 1 MiB cap is discarded whole through
/// its end marker: neither the part that arrived nor any later pasted line
/// (EVIL) is dispatched without Enter, and the next typed prompt is exact.
/// Perturbation: restore the cap arm's flush and a 1 MiB prompt, then EVIL,
/// arrive before FRESH.
#[test]
fn e23_a_paste_over_the_cap_dispatches_nothing_and_the_next_prompt_is_exact() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done")); 3]);
    let mut session = PlainSession::start_tty("e23", &url);
    session.wait_ready();
    let line = format!("{}\n", "x".repeat(1023));
    let mut paste = b"\x1b[200~".to_vec();
    for _ in 0..1100 {
        paste.extend_from_slice(line.as_bytes());
    }
    paste.extend_from_slice(b"EVIL\nEVIL2\n\x1b[201~");
    session.type_bytes(&paste);
    std::thread::sleep(Duration::from_millis(600));
    session.type_bytes(b"FRESH\n");
    assert_prompt_completes(&session, "FRESH");
}

/// chela#965 R1: an over-cap paste whose end marker never arrives is still
/// discarded after the idle bound, through the next Enter: neither the rest
/// that arrived within the bound (EVIL) nor LATE after it is sent.
/// Perturbation: leave discard mode on the idle timeout and LATE is sent.
#[test]
fn e24_an_over_cap_paste_without_an_end_marker_sends_nothing_after_the_idle_bound() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done")); 3]);
    let mut session = PlainSession::start_tty("e24", &url);
    session.wait_ready();
    let line = format!("{}\n", "x".repeat(1023));
    let mut paste = b"\x1b[200~".to_vec();
    for _ in 0..1100 {
        paste.extend_from_slice(line.as_bytes());
    }
    paste.extend_from_slice(b"EVIL\n");
    session.type_bytes(&paste);
    std::thread::sleep(Duration::from_millis(2800));
    session.type_bytes(b"LATE\n");
    std::thread::sleep(Duration::from_millis(300));
    session.type_bytes(b"FRESH\n");
    assert_prompt_completes(&session, "FRESH");
}

/// chela#1020 (T-P1): a line typed straight after the idle warning is still
/// dropped at the recovery Enter (e24 pins that), but no longer silently: the
/// notice names it, and the line after it is the one prompt that is sent.
/// Perturbation: print the old "input discarded" line and the notice assert fails.
#[test]
fn e24b_a_line_dropped_at_the_recovery_enter_is_announced_and_the_next_is_sent() {
    let (url, received) = mock(vec![(Duration::ZERO, text_sse("done")); 3]);
    let mut session = PlainSession::start_tty("e24b", &url);
    session.wait_ready();
    let line = format!("{}\n", "x".repeat(1023));
    let mut paste = b"\x1b[200~".to_vec();
    for _ in 0..1100 {
        paste.extend_from_slice(line.as_bytes());
    }
    session.type_bytes(&paste);
    // The idle warning is the observable end of the idle bound: no sleep.
    assert!(
        session.stderr_contains("paste end marker not seen after 2s", SPAWN_BOUND),
        "no idle warning — {}",
        session.evidence(&received)
    );
    session.type_bytes(b"FRESH\n");
    assert!(
        session.stderr_contains(
            "chela: discarded the line typed before Enter (5 bytes); input resumed — type it again",
            SPAWN_BOUND
        ),
        "the dropped line was not announced — {}",
        session.evidence(&received)
    );
    session.type_bytes(b"NEXT\n");
    assert_prompt_completes(&session, "NEXT");
    assert_eq!(request_count(&received), 1, "exactly one prompt is sent");
    let log = session.log.lock().expect("log");
    let prompts: Vec<&Value> = log.iter().filter(|e| e["type"] == "task_start").collect();
    assert_eq!(prompts.len(), 1, "one task_start: {prompts:?}");
    assert_eq!(prompts[0]["prompt"], "NEXT");
}

/// chela#965 R1: a paste whose closing segment carries its total past the cap
/// is not sent either. Perturbation: deliver the assembled paste on its end
/// marker and a 1 MiB prompt arrives before FRESH.
#[test]
fn e25_a_closing_segment_over_the_cap_sends_nothing() {
    let (url, _received) = mock(vec![(Duration::ZERO, text_sse("done")); 3]);
    let mut session = PlainSession::start_tty("e25", &url);
    session.wait_ready();
    let line = format!("{}\n", "x".repeat(1023));
    let mut paste = b"\x1b[200~".to_vec();
    for _ in 0..1024 {
        paste.extend_from_slice(line.as_bytes());
    }
    paste.extend_from_slice(b"EVIL\x1b[201~");
    session.type_bytes(&paste);
    std::thread::sleep(Duration::from_millis(600));
    session.type_bytes(b"FRESH\n");
    assert_prompt_completes(&session, "FRESH");
}

/// chela#705: a one-shot `-p` ended by a signal writes `process_end` last with the
/// exit code the process ends with, and exits within the bound.
#[test]
fn one_shot_signal_writes_last_process_end() {
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        let (url, received) = mock(vec![
            (Duration::ZERO, bash_sse("true")),
            (Duration::from_secs(60), text_sse("late")),
        ]);
        let sandbox = Sandbox::new(&format!("one-shot-signal-{sig}"));
        let root = sandbox.0.clone();
        let mut child = Command::new(env!("CARGO_BIN_EXE_chela"))
            .args([
                "-p",
                "go",
                "--output-format",
                "stream-json",
                "--policy",
                "allow-all",
            ])
            .current_dir(root.join("home"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", root.join("home"))
            .env("CHELA_HOME", root.join("chela-home"))
            .env("CLAUDE_CONFIG_HOME", root.join("no-claude-store"))
            .env("TMPDIR", root.join("tmp"))
            .env("CHELA_MODEL", "claude-opus-5")
            .env("ANTHROPIC_API_KEY", "sk-ant-mock")
            .env("ANTHROPIC_BASE_URL", &url)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn chela");
        wait_for_requests(&received, 2, SPAWN_BOUND);
        let started = Instant::now();
        send_signal(child.id(), sig);
        let status = loop {
            if let Ok(Some(status)) = child.try_wait() {
                break status;
            }
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "chela did not exit on signal {sig}"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "signal {sig} exit took {:?}",
            started.elapsed()
        );
        assert!(
            status.signal() == Some(sig) || status.code() == Some(128 + sig),
            "status {status:?}"
        );
        let mut stdout = String::new();
        child
            .stdout
            .take()
            .expect("stdout")
            .read_to_string(&mut stdout)
            .expect("read stdout");
        let events: Vec<Value> = stdout
            .lines()
            .map(|line| serde_json::from_str(line).expect("json line"))
            .collect();
        let ends: Vec<&Value> = events
            .iter()
            .filter(|event| event["type"] == "process_end")
            .collect();
        assert_eq!(ends.len(), 1, "signal {sig}: {events:?}");
        let last = events.last().expect("events");
        assert_eq!(last["type"], "process_end", "signal {sig}: {events:?}");
        assert_eq!(last["exit_code"], 128 + sig, "signal {sig}: {last}");
        assert_eq!(last["reason"], "signal", "signal {sig}: {last}");
        assert_eq!(last["usage"]["calls"], 1, "signal {sig}: {last}");
    }
}

/// A path that reopens the PTY slave `fd`: through `/proc/self/fd` on Linux, by its
/// device name elsewhere (chela#1008: no `/proc` on macOS).
/// A fresh close-on-exec PTY pair: the master to read, the slave to hand a child.
fn open_pty() -> (std::fs::File, std::os::fd::OwnedFd) {
    use std::os::fd::{FromRawFd, OwnedFd};
    let (mut m, mut s) = (0, 0);
    // SAFETY: openpty fills two fresh fds; no termios/winsize/name requested.
    let rc = unsafe {
        libc::openpty(
            &mut m,
            &mut s,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "openpty failed");
    for fd in [m, s] {
        // SAFETY: fd is a fresh openpty fd; the child must not inherit it.
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
            0
        );
    }
    // SAFETY: both fds are owned by this function from here on.
    unsafe { (std::fs::File::from_raw_fd(m), OwnedFd::from_raw_fd(s)) }
}

fn slave_path(fd: i32) -> String {
    #[cfg(target_os = "linux")]
    return format!("/proc/self/fd/{fd}");
    #[cfg(not(target_os = "linux"))]
    {
        let mut name = [0 as libc::c_char; 128];
        // SAFETY: ttyname_r writes a NUL-terminated name into a buffer of the given size.
        let rc = unsafe { libc::ttyname_r(fd, name.as_mut_ptr(), name.len()) };
        assert_eq!(rc, 0, "ttyname_r failed: {rc}");
        // SAFETY: ttyname_r succeeded, so `name` is NUL-terminated.
        unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    }
}
