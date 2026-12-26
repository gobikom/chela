//! chela#450: every `agent/` startup failure ends in `fail_startup` (so the auth message the
//! child printed on stderr is classified), a startup that outlives its deadline kills the
//! child's whole process group, and the one-shot `stream()` bounds its wait for a child that
//! closed stdout.
//!
//! Unix only: it drives a fake `claude` shell script. A session token is installed so the
//! child gets its own process group, as in session mode.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chela_context::ConversationMessage;
use chela_kernel::{ApiRequest, BridgeCallResult, BridgeTool, BridgeToolHandler};
use tokio::sync::Mutex;

// `CLAUDE_BIN` is process-global; a tokio mutex because the guard crosses an await.
static CLAUDE_BIN_LOCK: Mutex<()> = Mutex::const_new(());

struct NoTools;
impl BridgeToolHandler for NoTools {
    fn list_tools(&self) -> Vec<BridgeTool> {
        vec![]
    }
    fn call_tool(&mut self, _: &str, _: &str) -> BridgeCallResult {
        BridgeCallResult::Ok(String::new())
    }
}

const BAD_INIT: &str = r#"{"type":"control_response","success":false,"error":{"message":"boom"}}"#;
const GOOD_INIT: &str = r#"{"type":"control_response","success":true}"#;

fn install_token() {
    static TOKEN: std::sync::OnceLock<chela_kernel::interrupt::CancellationToken> =
        std::sync::OnceLock::new();
    let token = TOKEN.get_or_init(chela_kernel::interrupt::CancellationToken::new);
    assert!(chela_kernel::interrupt::install_session_token(token));
}

fn fake(label: &str, script: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("chela-450-{label}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let bin = dir.join("claude");
    let body = script.replace("$DIR", &dir.display().to_string());
    exec_support::write_executable(&bin, format!("#!/bin/sh\n{body}"));
    bin
}

fn alive(pidfile: &Path) -> bool {
    let pid = std::fs::read_to_string(pidfile).expect("pid file");
    std::process::Command::new("kill")
        .args(["-0", pid.trim()])
        .stderr(std::process::Stdio::null())
        .status()
        .expect("kill -0")
        .success()
}

/// Best-effort cleanup of a process this test left behind.
fn forget(pidfile: &Path) {
    if let Ok(pid) = std::fs::read_to_string(pidfile) {
        let _ = std::process::Command::new("kill")
            .args(["-9", pid.trim()])
            .status();
    }
}

/// Spawn a session against `bin` and send one turn under `deadline`.
async fn turn(
    bin: &Path,
    deadline: Duration,
) -> (Result<(), chela_kernel::RuntimeError>, Duration) {
    install_token();
    let _guard = CLAUDE_BIN_LOCK.lock().await;
    unsafe { std::env::set_var("CLAUDE_BIN", bin) };
    let spawned =
        chela_providers::agent_sdk::AgentSession::spawn("agent/claude-sonnet-5", None, &[]).await;
    unsafe { std::env::remove_var("CLAUDE_BIN") };
    let mut session = spawned.expect("spawn").with_startup_deadline(deadline);
    let request = ApiRequest {
        system_prompt: vec![],
        task_state: None,
        ledger_block: None,
        turn_skill: None,
        messages: vec![ConversationMessage::user_text("hi")],
    };
    let started = Instant::now();
    let outcome = tokio::time::timeout(
        Duration::from_secs(15),
        session.send_turn(&request, &mut NoTools, None),
    )
    .await
    .expect("send_turn did not finish in 15 s");
    (outcome.map(|_| ()), started.elapsed())
}

/// The deadline kills the child's whole group, not the leader alone.
#[tokio::test]
async fn startup_deadline_kills_the_whole_process_group() {
    let bin = fake(
        "group",
        "IFS= read -r init\nsleep 60 &\necho $! > $DIR/grandchild\nwait\n",
    );
    let dir = bin.parent().unwrap().to_path_buf();
    let (result, elapsed) = turn(&bin, Duration::from_secs(1)).await;
    assert!(result.is_err());
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
    std::thread::sleep(Duration::from_millis(300));
    let survived = alive(&dir.join("grandchild"));
    forget(&dir.join("grandchild"));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !survived,
        "a member of the child's group outlived the startup deadline"
    );
}

/// A bad `initialize` response ends in `fail_startup`: the auth message on stderr is seen.
#[tokio::test]
async fn failed_initialize_reports_auth_from_stderr() {
    let bin = fake(
        "initfail",
        &format!(
            "IFS= read -r init\nprintf '%s\\n' 'Not logged in - Please run /login' >&2\n\
             printf '%s\\n' '{BAD_INIT}'\nsleep 1\n"
        ),
    );
    let dir = bin.parent().unwrap().to_path_buf();
    let (result, elapsed) = turn(&bin, Duration::from_secs(20)).await;
    let _ = std::fs::remove_dir_all(&dir);
    let error = result.expect_err("init failed");
    assert!(error.is_auth_failure(), "expected auth, got: {error}");
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
}

/// A stdout read error (non-UTF-8 bytes) ends in `fail_startup` too.
#[tokio::test]
async fn read_error_during_initialize_reports_auth_from_stderr() {
    let bin = fake(
        "readerr",
        "IFS= read -r init\nprintf '%s\\n' 'Not logged in - Please run /login' >&2\n\
         printf '\\377\\376\\n'\nsleep 1\n",
    );
    let dir = bin.parent().unwrap().to_path_buf();
    let (result, elapsed) = turn(&bin, Duration::from_secs(20)).await;
    let _ = std::fs::remove_dir_all(&dir);
    let error = result.expect_err("read failed");
    assert!(error.is_auth_failure(), "expected auth, got: {error}");
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
}

/// The one-shot path: stdout closes, the process lives on. The wait is bounded and the
/// child's group is killed (a grandchild too: dropping the leader alone would not).
#[tokio::test]
async fn one_shot_stream_bounds_the_wait_after_eof() {
    let bin = fake(
        "oneshot",
        &format!(
            "IFS= read -r init\nprintf '%s\\n' '{GOOD_INIT}'\nIFS= read -r user\n\
             sleep 60 >/dev/null 2>&1 &\necho $! > $DIR/pid\nexec >&-\nwait\n"
        ),
    );
    let dir = bin.parent().unwrap().to_path_buf();
    install_token();
    let _guard = CLAUDE_BIN_LOCK.lock().await;
    unsafe { std::env::set_var("CLAUDE_BIN", &bin) };
    let started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(20),
        chela_providers::agent_sdk::stream(
            "agent/claude-sonnet-5",
            None,
            &[ConversationMessage::user_text("hi")],
        ),
    )
    .await;
    unsafe { std::env::remove_var("CLAUDE_BIN") };
    let elapsed = started.elapsed();
    std::thread::sleep(Duration::from_millis(300));
    let survived = dir.join("pid").exists() && alive(&dir.join("pid"));
    let result = result.expect("stream() did not return in 20 s (unbounded wait)");
    assert!(result.is_err(), "a child that never exits is an error");
    assert!(elapsed < Duration::from_secs(12), "{elapsed:?}");
    forget(&dir.join("pid"));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!survived, "the stuck child's group must be killed");
}

/// The session turn loop: stdout closes after the turn was sent, the process lives on. The
/// wait is bounded and the child's group (a grandchild too) is killed.
#[tokio::test]
async fn session_turn_bounds_the_wait_after_eof() {
    let bin = fake(
        "sessioneof",
        &format!(
            "IFS= read -r init\nprintf '%s\\n' '{GOOD_INIT}'\nIFS= read -r user\n\
             sleep 60 >/dev/null 2>&1 &\necho $! > $DIR/pid\nexec >&-\nwait\n"
        ),
    );
    let dir = bin.parent().unwrap().to_path_buf();
    let (result, elapsed) = turn(&bin, Duration::from_secs(20)).await;
    std::thread::sleep(Duration::from_millis(300));
    let survived = dir.join("pid").exists() && alive(&dir.join("pid"));
    forget(&dir.join("pid"));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(result.is_err(), "a child that never exits is an error");
    assert!(elapsed < Duration::from_secs(12), "{elapsed:?}");
    assert!(!survived, "the stuck child's group must be killed");
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
