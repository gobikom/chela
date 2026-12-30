//! chela#1156: a stdio MCP server's whole process group is ended on every route out: the
//! forced-exit sweep (`terminate_all`) and a normal drop of the client (B15, B16).
//!
//! Its own test binary: `terminate_all` sets the process-wide shutdown flag, so the tests
//! here take turns and clear it again (`reset_shutdown_for_tests`).

// The mock server is python3 and the checks use kill(2): unix only (chela#1178 T4).
#![cfg(unix)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chela_rpc::{McpClient, McpError, McpServerConfig};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Clears the shutdown flag when the test ends, panic included.
struct ShutdownReset;

impl Drop for ShutdownReset {
    fn drop(&mut self) {
        chela_policy::process_registry::reset_shutdown_for_tests();
    }
}

/// A fresh directory for one test's script and ready files.
fn test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("chela-mcp-sweep-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    dir
}

/// A python3 MCP server that ignores SIGTERM, writes its pid to `$SERVER_PID`, forks a
/// TERM-ignoring grandchild in its group that writes its pid to `$GRANDCHILD_PID`, and
/// answers the handshake. On `tools/call` it touches `$CALLED` and never answers.
const SERVER: &str = r#"
import json, os, signal, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)

def publish(var, value):
    tmp = os.environ[var] + '.tmp'
    with open(tmp, 'w') as f:
        f.write(str(value))
    os.rename(tmp, os.environ[var])

if os.fork() == 0:
    os.close(0); os.close(1)
    publish('GRANDCHILD_PID', os.getpid())
    while True:
        time.sleep(1)
publish('SERVER_PID', os.getpid())

def respond(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()

for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}}})
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': [{'name': 'block'}]}})
    elif method == 'tools/call':
        open(os.environ['CALLED'], 'w').close()
        while True:
            time.sleep(1)
"#;

fn config(dir: &Path) -> McpServerConfig {
    let script = dir.join("server.py");
    std::fs::write(&script, SERVER).expect("script");
    let env = [
        ("SERVER_PID", "server.pid"),
        ("GRANDCHILD_PID", "grandchild.pid"),
        ("CALLED", "called"),
    ]
    .into_iter()
    .map(|(k, file)| (k.to_string(), dir.join(file).display().to_string()))
    .collect::<HashMap<_, _>>();
    McpServerConfig {
        command: Some("python3".to_string()),
        url: None,
        auth_token: None,
        args: vec![script.display().to_string()],
        env,
        cwd: None,
        timeout_secs: Some(20),
        verbose: false,
    }
}

/// The pid in `path`, waiting for it under a bound (the server publishes it atomically).
async fn read_pid(path: &Path) -> i32 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(pid) = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse().ok())
        {
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "{} never appeared",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// `kill(target, 0)` under a bound: the errno once nothing answers (a negative target is
/// a group). `None` if something still answers at the bound.
async fn gone_errno(target: i32, bound: Duration) -> Option<i32> {
    let start = Instant::now();
    loop {
        // SAFETY: probe only (signal 0), on a pid or group this test created.
        if unsafe { libc::kill(target, 0) } != 0 {
            return std::io::Error::last_os_error().raw_os_error();
        }
        if start.elapsed() >= bound {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// B16: a normal drop of the client ends a server that ignores SIGTERM, grandchild included.
#[tokio::test]
async fn mcp_drop_kills_term_ignoring_grandchild() {
    let _serial = SERIAL.lock().await;
    let _reset = ShutdownReset;
    let dir = test_dir("drop");
    let client = McpClient::connect("sweep", &config(&dir))
        .await
        .expect("connect");
    let grandchild = read_pid(&dir.join("grandchild.pid")).await;
    drop(client);
    let gone = gone_errno(grandchild, Duration::from_secs(5)).await;
    if gone.is_none() {
        // SAFETY: cleanup of the leaked test grandchild only.
        unsafe { libc::kill(grandchild, libc::SIGKILL) };
    }
    assert_eq!(gone, Some(libc::ESRCH));
    let _ = std::fs::remove_dir_all(&dir);
}

/// B15: the forced-exit sweep ends a TERM-ignoring server while a call is in flight; the
/// call then fails instead of hanging.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_inflight_call_ends_when_swept() {
    let _serial = SERIAL.lock().await;
    let _reset = ShutdownReset;
    let dir = test_dir("inflight");
    let mut client = McpClient::connect("sweep", &config(&dir))
        .await
        .expect("connect");
    let server = read_pid(&dir.join("server.pid")).await;
    let call = tokio::spawn(async move { client.call_tool("block", "{}").await });
    let called = dir.join("called");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !called.exists() {
        assert!(
            Instant::now() < deadline,
            "the call never reached the server"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::task::spawn_blocking(|| {
        let _failures = chela_policy::process_registry::terminate_all(Duration::from_millis(300));
    })
    .await
    .expect("sweep");
    let result = tokio::time::timeout(Duration::from_secs(5), call)
        .await
        .expect("the call ended")
        .expect("the call task");
    let gone = gone_errno(-server, Duration::from_secs(5)).await;
    assert_eq!(gone, Some(libc::ESRCH));
    match result {
        Err(McpError::Protocol(message)) => {
            assert_eq!(message, "server closed stdout before responding");
        }
        other => panic!("unexpected call result: {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// chela#372: an exit sweep that starts while a server is between its spawn and its group
/// registration still reaches the new group: the spawn holds a gate the sweep takes. What the
/// sweep signalled is read the moment it returns, the point where `mcp test` calls `_exit`; a
/// later refused registration would come too late there. The seam waits for the server's pid
/// (a readiness barrier) before it starts the sweep, and then for the sweep to return (bounded,
/// 2 s: with the gate in place the sweep cannot return before the seam does, so the verdict
/// does not depend on that bound).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exit_sweep_between_spawn_and_registration_reaches_the_group() {
    let _serial = SERIAL.lock().await;
    let _reset = ShutdownReset;
    let dir = test_dir("spawn-gate");
    let pid_file = dir.join("leader.pid");
    let seen = pid_file.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<(i32, Vec<i32>)>();
    let done_tx = std::sync::Mutex::new(Some(done_tx));
    chela_policy::process_registry::set_seam_for_tests(Some(Box::new(move |point| {
        if point != "mcp-spawned" {
            return;
        }
        let Some(done_tx) = done_tx.lock().ok().and_then(|mut tx| tx.take()) else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let pid = loop {
            if let Some(pid) = std::fs::read_to_string(&seen)
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok())
            {
                break pid;
            }
            assert!(Instant::now() < deadline, "the server never started");
            std::thread::sleep(Duration::from_millis(5));
        };
        let (returned_tx, returned_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (_failures, gate) = chela_rpc::sweep_for_exit(Duration::from_millis(500));
            let at_exit = chela_policy::process_registry::recorded_signals_for_tests(pid);
            drop(gate);
            let _ = done_tx.send((pid, at_exit));
            let _ = returned_tx.send(());
        });
        let _ = returned_rx.recv_timeout(Duration::from_secs(2));
    })));
    let config = McpServerConfig {
        command: Some("/bin/sh".to_string()),
        url: None,
        auth_token: None,
        args: vec![
            "-c".to_string(),
            "echo $$ > \"$0\"; exec sleep 30".to_string(),
            pid_file.display().to_string(),
        ],
        env: HashMap::new(),
        cwd: None,
        timeout_secs: Some(5),
        verbose: false,
    };
    let connected = McpClient::connect("gate", &config).await;
    chela_policy::process_registry::set_seam_for_tests(None);
    let (pid, at_exit) = tokio::task::spawn_blocking(move || {
        done_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("the sweep finished")
    })
    .await
    .expect("join");
    drop(connected);
    let gone = gone_errno(-pid, Duration::from_secs(5)).await;
    if gone.is_none() {
        // SAFETY: cleanup of this test's own server group only.
        unsafe { libc::kill(-pid, libc::SIGKILL) };
    }
    assert_eq!(
        at_exit,
        [libc::SIGSTOP, libc::SIGKILL],
        "registration must kill the group before the sweep returns: {pid}: {at_exit:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
