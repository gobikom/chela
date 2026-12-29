//! chela#626: a startup (`build_runtime`) failure is never silent — and a clean stop is.
//!
//! In text mode the event emitter is log-only, so a startup failure used to exit with a code
//! and print nothing at all. Now `❌ startup failed (exit code N): [code] message` goes to
//! stderr. Stream-json is unchanged: the cause travels as an `error` event (then `turn_end`)
//! on stdout, and no `❌` line is printed. `--sessions` stops through the same channel with exit 0 and must
//! print no failure line (a review of PR #648 caught a stray `❌ ` there).
#![cfg(unix)]

use std::path::Path;
use std::process::{Command, Output};

fn chela(root: &Path, args: &[&str]) -> Output {
    chela_with(root, args, &[])
}

fn chela_with(root: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let _ = std::fs::remove_dir_all(root);
    for dir in ["home", "out"] {
        std::fs::create_dir_all(root.join(dir)).expect("create sandbox");
    }
    // --result refuses a parent others can write to; a umask may leave it group-writable.
    let private = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700);
    std::fs::set_permissions(root.join("out"), private).expect("chmod out");
    let out = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(args)
        .current_dir(root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("home"))
        // A credential shape so startup reaches the code under test; nothing is called.
        .env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .envs(env.iter().copied())
        .output()
        .expect("spawn chela");
    let _ = std::fs::remove_dir_all(root);
    out
}

fn bad_cwd(format: &str) -> Output {
    let root =
        std::env::temp_dir().join(format!("chela-626-startup-{format}-{}", std::process::id()));
    let missing = root.join("does-not-exist");
    let missing = missing.to_str().expect("utf-8 temp path");
    chela(
        &root,
        &["-p", "hi", "--output-format", format, "--cwd", missing],
    )
}

#[test]
fn text_mode_startup_failure_names_its_cause_on_stderr() {
    let out = bad_cwd("text");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(
        err.contains("❌ startup failed (exit code 10): [bad_cwd]")
            && err.contains("does-not-exist"),
        "stderr:\n{err}"
    );
}

#[test]
fn stream_json_startup_failure_is_an_event_not_stderr() {
    let out = bad_cwd("stream-json");
    let (stdout, err) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(stdout.contains(r#""code":"bad_cwd""#), "stdout:\n{stdout}");
    assert!(
        !err.contains("bad_cwd") && !err.contains('❌'),
        "stderr:\n{err}"
    );
}

/// chela#601: `chela tasks` withholds a token a colour code splits. Run for `/tasks` or in a
/// subagent its lines are parts of a text that is cleaned whole, so they keep the old text.
#[test]
fn a_tasks_line_another_chela_reads_keeps_its_old_text() {
    let root = std::env::temp_dir().join(format!("chela-601-part-{}", std::process::id()));
    let home = format!("/none/ghp_{}[1;31m{}", "K7".repeat(4), "q9".repeat(14));
    for part in ["CHELA_OUTPUT_PART", "CHELA_SUBAGENT", "CHELA_OTHER"] {
        let env = [("CHELA_HOME", home.as_str()), (part, "1")];
        let out = chela_with(&root, &["tasks", "list"], &env);
        let err = String::from_utf8_lossy(&out.stderr);
        let old = err.contains(&home) && !err.contains("[REDACTED:");
        assert_eq!(old, part != "CHELA_OTHER", "{part}: {err}");
    }
}

// `--sessions` lists and exits 0 through build_runtime's Err channel: no failure line.
#[test]
fn text_mode_sessions_listing_prints_no_failure_line() {
    let root = std::env::temp_dir().join(format!("chela-626-sessions-{}", std::process::id()));
    let out = chela(&root, &["--sessions", "--output-format", "text"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stderr:\n{err}");
    assert!(
        !err.contains('❌'),
        "stray failure marker on a clean exit:\n{err}"
    );
}

// An unusable `--result` path (here: an existing directory) fails before build_runtime —
// the same text-mode silence, named the same way.
#[test]
fn text_mode_bad_result_path_names_its_cause_on_stderr() {
    let root = std::env::temp_dir().join(format!("chela-626-result-{}", std::process::id()));
    let target = root.join("home");
    let target = target.to_str().expect("utf-8 temp path");
    let out = chela(
        &root,
        &["-p", "hi", "--output-format", "text", "--result", target],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(
        err.contains("❌ startup failed (exit code 10): [result_path]"),
        "stderr:\n{err}"
    );
}

// With `--result`, a startup failure names its cause on stderr AND in the result's summary
// (it used to say only "see stream error event", which text mode never shows).
#[test]
fn startup_failure_cause_reaches_the_result_summary() {
    let root = std::env::temp_dir().join(format!("chela-626-summary-{}", std::process::id()));
    let (missing, result) = (root.join("does-not-exist"), root.join("out/r.json"));
    let args = [
        "-p",
        "hi",
        "--output-format",
        "text",
        "--cwd",
        missing.to_str().expect("utf-8"),
        "--result",
        result.to_str().expect("utf-8"),
    ];
    // Read the result before `chela` cleans the sandbox: run it by hand here.
    let _ = std::fs::remove_dir_all(&root);
    for dir in ["home", "out"] {
        std::fs::create_dir_all(root.join(dir)).expect("create sandbox");
    }
    // --result refuses a parent others can write to; a umask may leave it group-writable.
    let private = <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700);
    std::fs::set_permissions(root.join("out"), private).expect("chmod out");
    let out = Command::new(env!("CARGO_BIN_EXE_chela"))
        .args(args)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("home"))
        .env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .output()
        .expect("spawn chela");
    let written = std::fs::read_to_string(&result).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&root);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(err.contains("[bad_cwd]"), "stderr:\n{err}");
    let value = serde_json::from_str::<serde_json::Value>(&written).unwrap_or_default();
    let summary = value["summary"].as_str().unwrap_or_default();
    assert!(summary.contains("[bad_cwd]"), "result: {written}");
    // chela#880 R1: no call was made, so the cost is the zero-call shape, exact $0 — the
    // same as a turn that failed before any request (usage_events.rs).
    assert_eq!(
        value["cost"]["usd"].as_f64(),
        Some(0.0),
        "result: {written}"
    );
}

/// chela#43 P3-b1b A1: a subagent (the kernel renders `CHELA_SUBAGENT`) refuses a trusted root
/// that is not canonical before any tool or model call: its parent checked the canonical form,
/// so one that resolves elsewhere now was swapped after that check.
#[test]
fn subagent_refuses_a_non_canonical_trusted_path() {
    let roots = std::env::temp_dir().join(format!("chela-a1-roots-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&roots);
    std::fs::create_dir_all(roots.join("real")).expect("real root");
    std::os::unix::fs::symlink(roots.join("real"), roots.join("link")).expect("link");
    let link = roots.join("link").display().to_string();
    let args = [
        "-p",
        "hi",
        "--output-format",
        "text",
        "--trusted-path",
        &link,
    ];
    // The default root as its parent made and renders it (a subagent creates none, A1).
    std::fs::create_dir_all(roots.join("base/chela-home")).expect("chela home");
    std::fs::create_dir_all(roots.join("base/.task-state")).expect("default root");
    let base = roots.canonicalize().expect("canonical").join("base");
    let (home, ts) = (base.join("chela-home"), base.join(".task-state"));
    let (home, ts) = (home.to_str().expect("utf-8"), ts.to_str().expect("utf-8"));
    let env = [
        ("CHELA_SUBAGENT", "1"),
        ("CHELA_HOME", home),
        ("CHELA_SUBAGENT_TASK_STATE_ROOT", ts),
    ];
    let out = chela_with(&roots.join("run"), &args, &env);
    let _ = std::fs::remove_dir_all(&roots);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(
        err.contains("[trusted_path]") && err.contains("not canonical") && err.contains(&link),
        "stderr:\n{err}"
    );
}

/// chela#114 B4 (I2-roots): `ln -s / ~/.task-state` after the parent rendered its default root.
/// The child resolves its own default to `/`, not the rendered string, and refuses to start
/// (exit 10, `[trusted_path]`) before any tool or model call; `/` is never trusted.
#[test]
fn default_root_swapped_to_symlink_refused() {
    let roots = std::env::temp_dir().join(format!("chela-114-swap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&roots);
    std::fs::create_dir_all(roots.join("base/chela-home")).expect("chela home");
    std::os::unix::fs::symlink("/", roots.join("base/.task-state")).expect("swap");
    let base = roots.canonicalize().expect("canonical").join("base");
    let (home, ts) = (base.join("chela-home"), base.join(".task-state"));
    let env = [
        ("CHELA_SUBAGENT", "1"),
        ("CHELA_HOME", home.to_str().expect("utf-8")),
        (
            "CHELA_SUBAGENT_TASK_STATE_ROOT",
            ts.to_str().expect("utf-8"),
        ),
    ];
    let args = ["-p", "hi", "--output-format", "text"];
    let out = chela_with(&roots.join("run"), &args, &env);
    let _ = std::fs::remove_dir_all(&roots);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(
        err.contains("[trusted_path]") && err.contains("moved or became a symlink"),
        "stderr:\n{err}"
    );
}

/// chela#114 A1: a subagent creates nothing under an unverified default root. Its parent made
/// and checked the root, so one missing here is refused (exit 10) and is not created.
#[test]
fn subagent_creates_no_default_root_before_the_check() {
    let roots = std::env::temp_dir().join(format!("chela-114-nocreate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&roots);
    std::fs::create_dir_all(roots.join("base/chela-home")).expect("chela home");
    let base = roots.canonicalize().expect("canonical").join("base");
    let (home, ts) = (base.join("chela-home"), base.join(".task-state"));
    let env = [
        ("CHELA_SUBAGENT", "1"),
        ("CHELA_HOME", home.to_str().expect("utf-8")),
        (
            "CHELA_SUBAGENT_TASK_STATE_ROOT",
            ts.to_str().expect("utf-8"),
        ),
    ];
    let args = ["-p", "hi", "--output-format", "text"];
    let out = chela_with(&roots.join("run"), &args, &env);
    let created = ts.exists();
    let _ = std::fs::remove_dir_all(&roots);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(10), "stderr:\n{err}");
    assert!(
        err.contains("[trusted_path]") && err.contains("does not resolve (entity not found)"),
        "stderr:\n{err}"
    );
    assert!(!created, "the unverified default root was created");
}

/// Run `cmd` with a fresh PTY as its stdout (or its stderr) and a pipe as the other; stdin is
/// empty. Returns the exit code, what reached the PTY (`\r` removed) and the piped stream.
fn with_pty(mut cmd: Command, on_stderr: bool) -> (Option<i32>, String, String) {
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::process::Stdio;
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
        // SAFETY: fd is a fresh openpty fd; the child gets only the copy made for it below.
        assert_eq!(
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
            0
        );
    }
    // SAFETY: both fds are owned by this function from here on.
    let (mut master, slave) = unsafe { (std::fs::File::from_raw_fd(m), OwnedFd::from_raw_fd(s)) };
    // The parent keeps `slave` open until the PTY is read, so nothing the child wrote is lost.
    let child_end = Stdio::from(slave.try_clone().expect("clone the slave"));
    cmd.stdin(Stdio::null());
    if on_stderr {
        cmd.stdout(Stdio::piped()).stderr(child_end);
    } else {
        cmd.stdout(child_end).stderr(Stdio::piped());
    }
    let out = cmd
        .spawn()
        .expect("spawn chela")
        .wait_with_output()
        .unwrap();
    drop(cmd);
    // SAFETY: the master is a live fd; after the child exited a read must not block.
    assert_eq!(
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
        0
    );
    let (mut seen, mut chunk) = (Vec::new(), [0u8; 4096]);
    loop {
        match master.read(&mut chunk) {
            Ok(n) if n > 0 => seen.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            _ => break,
        }
    }
    drop(slave);
    let piped = if on_stderr { out.stdout } else { out.stderr };
    (
        out.status.code(),
        String::from_utf8_lossy(&seen).replace('\r', ""),
        String::from_utf8_lossy(&piped).into_owned(),
    )
}

/// A text-mode start with no provider signed in (nothing in the environment or the home).
fn signed_out(tag: &str, args: &[&str]) -> (std::path::PathBuf, Command) {
    let root = std::env::temp_dir().join(format!("chela-459-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home")).expect("create sandbox");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
    cmd.args(args)
        .current_dir(&root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("CHELA_HOME", root.join("home"))
        .env("TMPDIR", &root);
    (root, cmd)
}

const SIGNED_OUT: &str = "❌ startup failed (exit code 3): [provider_auth]";
const NEXT: &str = "next: chela doctor";

/// chela#459 V9: a chat that cannot start because no provider is signed in tells a person at a
/// terminal the next command, right after the cause.
#[test]
fn signed_out_chat_on_a_terminal_names_the_next_step() {
    let args = ["--interactive", "--output-format", "text"];
    let (root, cmd) = signed_out("tty", &args);
    let (code, stderr, stdout) = with_pty(cmd, true);
    let _ = std::fs::remove_dir_all(root);
    assert_eq!(code, Some(3), "{stderr}");
    let cause = stderr.find(SIGNED_OUT).expect(&stderr);
    let rest = &stderr[cause..];
    let (_, after) = rest.split_once('\n').expect(rest);
    assert_eq!(after, format!("   {NEXT}\n"), "{stderr}");
    assert_eq!(stdout, "");
}

/// chela#459: the next step is for a sign-in failure only. A text chat on a terminal that
/// stops for another reason (a missing `--cwd`, exit 10) prints its cause and nothing more.
#[test]
fn another_startup_failure_on_a_terminal_names_no_next_step() {
    let args = [
        "--interactive",
        "--output-format",
        "text",
        "--cwd",
        "does-not-exist",
    ];
    let (root, mut cmd) = signed_out("cwd", &args);
    cmd.env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock");
    let (code, stderr, _) = with_pty(cmd, true);
    let _ = std::fs::remove_dir_all(root);
    assert_eq!(code, Some(10), "{stderr}");
    assert!(
        stderr.contains("❌ startup failed (exit code 10): [bad_cwd]") && !stderr.contains(NEXT),
        "{stderr}"
    );
}

/// chela#459 V10: the same start with stderr piped is unchanged, and so are a one-shot run and
/// a stream-json chat with stderr a terminal.
#[test]
fn signed_out_next_step_is_only_for_a_text_chat_on_a_terminal() {
    let chat = ["--interactive", "--output-format", "text"];
    let (root, mut cmd) = signed_out("pipe", &chat);
    let out = cmd.stdin(std::process::Stdio::null()).output().unwrap();
    let _ = std::fs::remove_dir_all(root);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{stderr}");
    assert!(
        stderr.contains(SIGNED_OUT) && !stderr.contains(NEXT),
        "{stderr}"
    );

    let (root, cmd) = signed_out("shot", &["-p", "hi", "--output-format", "text"]);
    let (code, stderr, _) = with_pty(cmd, true);
    let _ = std::fs::remove_dir_all(root);
    assert_eq!(code, Some(3), "{stderr}");
    assert!(
        stderr.contains(SIGNED_OUT) && !stderr.contains(NEXT),
        "{stderr}"
    );

    let json = ["--interactive", "--output-format", "stream-json"];
    let (root, cmd) = signed_out("json", &json);
    let (code, stderr, stdout) = with_pty(cmd, true);
    let _ = std::fs::remove_dir_all(root);
    assert_eq!(code, Some(3), "{stderr}");
    assert!(!stderr.contains(NEXT), "{stderr}");
    assert!(stdout.contains("\"code\":\"provider_auth\""), "{stdout}");
}
