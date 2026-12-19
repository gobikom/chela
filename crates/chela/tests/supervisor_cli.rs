//! `chela supervisor run` process-level contract: binary exit codes for a terminal signal
//! (130), bad flags (2), and an empty queue with `--once` (0). Every child runs against an
//! isolated temp HOME/CHELA_HOME/TMPDIR/cwd; nothing is written into the repository tree.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(tag: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("chela-supervisor-it-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for sub in ["home", "chela-home", "tmp", "cwd"] {
            std::fs::create_dir_all(root.join(sub)).expect("create sandbox dir");
        }
        Self(root)
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
        cmd.args(args)
            .current_dir(self.0.join("cwd"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.0.join("home"))
            .env("CHELA_HOME", self.0.join("chela-home"))
            .env("TMPDIR", self.0.join("tmp"));
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().expect("spawn chela")
    }

    fn stderr_path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => return Some(status),
            None if Instant::now() >= deadline => return None,
            None => std::thread::sleep(Duration::from_millis(25)),
        }
    }
}

fn read_file(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

#[test]
fn supervisor_run_exits_130_on_sigterm() {
    let sandbox = Sandbox::new("sigterm");
    let log_path = sandbox.stderr_path("supervisor.stderr");
    let log = std::fs::File::create(&log_path).expect("stderr file");
    let mut child = sandbox
        .cmd(&["supervisor", "run", "--poll-ms", "100"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(log))
        .spawn()
        .expect("spawn chela supervisor run");
    // Wait until the supervisor has passed `prepare_process_signals` and created the shared
    // task-state root (a post-mask startup step), instead of racing binary startup under load.
    let ready = sandbox.0.join(".task-state");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !ready.exists() {
        if let Some(status) = child.try_wait().expect("try_wait") {
            panic!(
                "supervisor exited early ({status:?}): {}",
                read_file(&log_path)
            );
        }
        assert!(
            Instant::now() < deadline,
            "supervisor did not reach the loop: {}",
            read_file(&log_path)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // SAFETY: kill(2) with a valid pid and signal number.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let status = wait_with_timeout(&mut child, Duration::from_secs(10));
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let status = status.unwrap_or_else(|| panic!("SIGTERM did not finish the supervisor"));
    assert_eq!(
        status.code(),
        Some(130),
        "SIGTERM exit code (status {status:?}); stderr: {}",
        read_file(&log_path)
    );
}

#[test]
fn supervisor_bad_flags_exit_2() {
    let sandbox = Sandbox::new("badflags");
    for args in [
        vec!["supervisor", "run", "--bogus"],
        vec!["supervisor"],
        vec!["supervisor", "run", "--max-tasks", "0"],
    ] {
        let out = sandbox.run(&args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "args {args:?}; stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn supervisor_once_empty_queue_exits_0() {
    let sandbox = Sandbox::new("empty");
    let out = sandbox.run(&["supervisor", "run", "--once"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
