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
        // Umask-independent: catalog bins live directly in the sandbox dir, and the
        // bin-dir trust check refuses a group/world-writable directory.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755))
            .expect("chmod sandbox dir");
        Self(root.canonicalize().expect("canonical sandbox dir"))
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

    fn run_env(&self, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut cmd = self.cmd(args);
        for (key, value) in envs {
            cmd.env(key, value);
        }
        cmd.output().expect("spawn chela")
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
    // The session DB is opened after the supervisor has installed its signal mask.
    let ready = sandbox.0.join("chela-home/sessions.db");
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

/// chela#355 (Refs #339): the first-signal watchdog is armed on the supervisor path too. With
/// stderr stalled (a FIFO nobody drains, filled), one SIGTERM ends an idle supervisor in order:
/// exit 130, the supervisor's own code, never the watchdog's 128 + 15. The teardown here is
/// shorter than the 1 s grace, so this is the process-level guard; the slower-than-grace
/// teardown is covered by the unit tests in `supervisor_cli.rs` (a real one needs a delay hook
/// the binary does not have).
#[test]
fn f355_orderly_supervisor_exit_on_a_stalled_stderr_keeps_exit_130() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let sandbox = Sandbox::new("f355-stalled");
    let fifo = sandbox.stderr_path("stderr.fifo");
    let c_path = std::ffi::CString::new(fifo.to_str().expect("utf8")).expect("cstring");
    // SAFETY: a plain mkfifo on a path this test owns.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0, "mkfifo");
    let _reader = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo)
        .expect("fifo reader");
    let writer = std::fs::OpenOptions::new()
        .write(true)
        .open(&fifo)
        .expect("fifo writer");
    let mut child = sandbox
        .cmd(&["supervisor", "run", "--poll-ms", "100"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(writer))
        .spawn()
        .expect("spawn chela supervisor run");
    let ready = sandbox.0.join("chela-home/sessions.db");
    let deadline = Instant::now() + Duration::from_secs(15);
    while !ready.exists() {
        assert!(
            child.try_wait().expect("try_wait").is_none(),
            "exited early"
        );
        assert!(
            Instant::now() < deadline,
            "supervisor did not reach the loop"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(300));
    // Stop reading and fill the pipe through a separate descriptor (own O_NONBLOCK).
    let mut filler = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo)
        .expect("fifo filler");
    while filler.write(&[b'x'; 4096]).is_ok() {}
    while filler.write(b"x").is_ok() {}
    // SAFETY: kill(2) with a valid pid and signal number.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let status = wait_with_timeout(&mut child, Duration::from_secs(5));
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let status = status.expect("one SIGTERM ended the supervisor on a stalled stderr");
    assert_eq!(
        status.code(),
        Some(130),
        "orderly exit, not forced: {status:?}"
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
    assert_no_legacy_roots(&sandbox, &out);
}

fn assert_no_legacy_roots(sandbox: &Sandbox, out: &Output) {
    for rel in [
        ".task-state",
        "home/.task-state",
        "home/.task-state/ping-reply",
    ] {
        assert!(
            !sandbox.0.join(rel).exists(),
            "unexpected legacy path: {rel}"
        );
    }
    assert!(!stderr_text(out).contains("ping-reply mailbox is off"));
}

#[test]
fn f219_exec_claude_empty_queue_does_not_create_legacy_roots() {
    let sb = Sandbox::new("f219-foreign");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    let out = sb.run(&[
        "supervisor",
        "run",
        "--worker",
        "exec-claude",
        "--claude-bin",
        bin.to_str().unwrap(),
        "--once",
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_text(&out));
    assert_no_legacy_roots(&sb, &out);
    assert!(!sb.0.join("spawned").exists());
}

#[test]
fn f219_one_shot_legacy_root_parity_and_ledger_worker_startup() {
    use chela_kernel::capability::{ROOT_IDS_ENV, SUBAGENT_ENV};
    // A missing prompt file stops startup *after* confinement but before any model call.
    let args = [
        "-p",
        "test",
        "--model",
        "claude-sonnet-4-6",
        "--system-prompt-file",
        "absent.md",
        "--output-format",
        "stream-json",
    ];
    let stdout = |out: &Output| String::from_utf8_lossy(&out.stdout).into_owned();
    let auth = ("ANTHROPIC_API_KEY", "synthetic-offline-fixture");
    let ordinary = Sandbox::new("f219-plain");
    let out = ordinary.run_env(&args, &[auth]);
    assert!(
        stdout(&out).contains("--system-prompt-file absent.md"),
        "{}",
        stdout(&out)
    );
    assert!(ordinary.0.join(".task-state").is_dir());
    assert!(ordinary.0.join("home/.task-state/ping-reply").is_dir());

    let worker = Sandbox::new("f219-ledger-worker");
    let call_id = chela_kernel::Job {
        task_id: 1,
        attempt: 1,
        dispatch_id: chela_kernel::DispatchId::mint(),
        spec_json: "{}".into(),
        irreversible_grant: None,
    }
    .call_id();
    let out = worker.run_env(
        &args,
        &[
            auth,
            (SUBAGENT_ENV, "1"),
            (ROOT_IDS_ENV, ""),
            ("CHELA_PARENT_CALL_ID", &call_id),
        ],
    );
    assert!(
        stdout(&out).contains("--system-prompt-file absent.md"),
        "{}",
        stdout(&out)
    );
    assert_no_legacy_roots(&worker, &out);

    let out = worker.run_env(
        &args,
        &[
            auth,
            (SUBAGENT_ENV, "1"),
            (ROOT_IDS_ENV, ""),
            ("CHELA_PARENT_CALL_ID", "toolu-1"),
        ],
    );
    assert!(
        stdout(&out).contains("subagent started without CHELA_SUBAGENT_TASK_STATE_ROOT"),
        "{}",
        stdout(&out)
    );
    assert_no_legacy_roots(&worker, &out);
}

// ---- chela#43 P4-c3 / #196: --worker exec-claude wiring ----

fn stderr_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn write_script(sandbox: &Sandbox, name: &str, body: &str) -> PathBuf {
    let path = sandbox.0.join(name);
    exec_support::write_executable(&path, format!("#!/bin/sh\n{body}"));
    path
}

fn submit_task(sandbox: &Sandbox, spec_json: &str) -> i64 {
    let cwd = std::fs::canonicalize(sandbox.0.join("cwd")).expect("canonical cwd");
    let db_path = sandbox.0.join("chela-home/sessions.db");
    let mut db = rusqlite::Connection::open(&db_path).expect("open ledger");
    chela_context::store::ensure_schema(&db).expect("schema");
    chela_context::ledger::Ledger::new(&mut db, &chela_context::ledger::SystemClock)
        .submit(
            &chela_context::ledger::NewTask {
                cwd: cwd.to_str().expect("utf8 cwd").to_owned(),
                queue: "default".to_owned(),
                dedupe_key: None,
                batch_id: None,
                spec_json: spec_json.to_owned(),
                max_attempts: 3,
            },
            "tester",
        )
        .expect("submit")
        .id
}

fn task_row(sandbox: &Sandbox, id: i64) -> chela_context::ledger::TaskRow {
    let db =
        rusqlite::Connection::open(sandbox.0.join("chela-home/sessions.db")).expect("open ledger");
    chela_context::ledger::get(&db, id)
        .expect("get")
        .expect("task row")
}

const MARKER_SCRIPT: &str = "D=\"$(dirname \"$0\")\"\necho ran > \"$D/spawned\"\n";

#[test]
fn f184_startup_mailbox_warning_masks_home() {
    let sb = Sandbox::new("f184-redaction");
    let token = format!("ghp_{}", "J".repeat(36));
    let home = sb.0.join(&token);
    std::os::unix::fs::symlink(sb.0.join("home"), &home).unwrap();
    // Supervisor startup no longer initializes the mailbox. Exercise the same warning
    // through ordinary startup, stopping before any provider call.
    let out = sb
        .cmd(&[
            "-p",
            "test",
            "--model",
            "claude-sonnet-4-6",
            "--system-prompt-file",
            "absent.md",
            "--output-format",
            "stream-json",
        ])
        .env("HOME", home)
        .env("ANTHROPIC_API_KEY", "synthetic-offline-fixture")
        .output()
        .unwrap();
    let err = stderr_text(&out);
    assert!(String::from_utf8_lossy(&out.stdout).contains("--system-prompt-file absent.md"));
    assert!(err.contains("[mailbox] WARNING"), "{err}");
    assert!(!err.contains(&token), "HOME credential was not masked");
}

#[test]
fn f184_ignored_limits_warn_once_and_proceed() {
    let sb = Sandbox::new("f184-ignored-limits");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    let args = [
        "supervisor",
        "run",
        "--worker",
        "exec-claude",
        "--claude-bin",
        bin.to_str().unwrap(),
        "--once",
    ];
    let config = sb.0.join("chela-home/config.json");
    for (key, value) in [
        ("max_iterations", 10_000),
        ("max_output_tokens", 9173),
        ("provider_call_budget_secs", 93),
        ("CHELA_MAX_ITERATIONS", 8173),
        ("CHELA_MAX_OUTPUT_TOKENS", 7173),
    ] {
        let mut cmd = sb.cmd(&args);
        if key.starts_with("CHELA_") {
            std::fs::write(&config, "{}").unwrap();
            cmd.env(key, value.to_string());
        } else {
            std::fs::write(&config, format!("{{\"{key}\":{value}}}")).unwrap();
        }
        let out = cmd.output().unwrap();
        let err = stderr_text(&out);
        assert_eq!(out.status.code(), Some(0), "{key}: {err}");
        assert_eq!(
            err.lines().collect::<Vec<_>>(),
            [format!(
                "chela supervisor: exec-claude ignores in-process limits: {key}"
            )]
        );
        assert!(!err.contains(&value.to_string()));
    }
    std::fs::write(&config, r#"{"max_iterations":10000}"#).unwrap();
    let out = sb.run_env(&args, &[("CHELA_MAX_OUTPUT_TOKENS", "7173")]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stderr_text(&out).lines().collect::<Vec<_>>(), ["chela supervisor: exec-claude ignores in-process limits: max_iterations, CHELA_MAX_OUTPUT_TOKENS"]);
    let out = sb.run_env(&args, &[("CHELA_MAX_ITERATIONS", "0")]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr_text(&out).contains("config:"));
    assert!(!stderr_text(&out).contains("ignores in-process limits"));
}

#[test]
fn f184_refusal_does_not_create_roots_or_emit_other_warnings() {
    let sb = Sandbox::new("f184-refusal");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    std::fs::write(
        sb.0.join("chela-home/config.json"),
        r#"{"max_iterations":10000}"#,
    )
    .unwrap();
    let out = sb.run_env(
        &[
            "supervisor",
            "run",
            "--worker",
            "exec-claude",
            "--claude-bin",
            bin.to_str().unwrap(),
            "--once",
        ],
        &[("CHELA_RUN_BUDGET", "65123")],
    );
    assert_refused(&out, &sb, "unenforceable:foreign:run-budget");
    assert!(!sb.0.join(".task-state").exists());
    assert!(!sb.0.join("home/.task-state").exists());
    assert!(!sb.0.join("chela-home/sessions.db").exists());
    assert_eq!(stderr_text(&out).lines().collect::<Vec<_>>(), ["chela supervisor: exec-claude refused: unenforceable:foreign:run-budget (CHELA_RUN_BUDGET)"]);
}

const CLAMP_LINE: &str =
    "[chela] WARNING: subagent_budget_share 5 clamped to 1 (allowed range (0, 1])";
const SECRETS_NOTE: &str =
    "chela supervisor: could not load registered secrets; continuing with pattern scrub";

fn exec_claude_args(bin: &Path) -> Vec<String> {
    [
        "supervisor",
        "run",
        "--worker",
        "exec-claude",
        "--claude-bin",
        bin.to_str().unwrap(),
        "--once",
    ]
    .map(String::from)
    .to_vec()
}

fn run_exec(sb: &Sandbox, bin: &Path, envs: &[(&str, &str)]) -> Output {
    let args = exec_claude_args(bin);
    sb.run_env(&args.iter().map(String::as_str).collect::<Vec<_>>(), envs)
}

fn lines(out: &Output) -> Vec<String> {
    stderr_text(out).lines().map(String::from).collect()
}

fn broken_secrets(sb: &Sandbox) {
    let dir = sb.0.join("home/.config/chela");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("secrets.json"), "{").unwrap();
}

const REFUSAL: &str =
    "chela supervisor: exec-claude refused: unenforceable:foreign:run-budget (CHELA_RUN_BUDGET)";

#[test]
fn f222_refusal_drops_config_load_warning() {
    let sb = Sandbox::new("f222-refusal-warn");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    std::fs::write(
        sb.0.join("chela-home/config.json"),
        r#"{"subagent_budget_share":5}"#,
    )
    .unwrap();
    let out = run_exec(&sb, &bin, &[("CHELA_RUN_BUDGET", "65123")]);
    assert_eq!(lines(&out), [REFUSAL]);
}

#[test]
fn f222_host_policy_warning_dropped_on_refusal() {
    let sb = Sandbox::new("f222-host-policy");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    let dir = sb.0.join("home/.chela");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        "[paid_budget]\npaid_budget_usd_per_period = 1.00\n",
    )
    .unwrap();
    std::fs::write(
        sb.0.join("chela-home/config.json"),
        r#"{"paid_budget_mode":"warn"}"#,
    )
    .unwrap();
    let out = run_exec(&sb, &bin, &[]);
    assert_eq!(
        lines(&out),
        ["chela supervisor: exec-claude refused: unenforceable:foreign:run-budget (paid_budget_usd_per_period)"]
    );
}

#[test]
fn f222_admitted_run_prints_config_warning_once() {
    let sb = Sandbox::new("f222-admitted");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    std::fs::write(
        sb.0.join("chela-home/config.json"),
        r#"{"subagent_budget_share":5}"#,
    )
    .unwrap();
    let out = run_exec(&sb, &bin, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_text(&out));
    assert_eq!(lines(&out), [CLAMP_LINE]);
}

#[test]
fn f222_config_error_prints_note_and_buffered_warnings() {
    let sb = Sandbox::new("f222-config-error");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    broken_secrets(&sb);
    std::fs::write(
        sb.0.join("chela-home/config.json"),
        r#"{"subagent_budget_share":5}"#,
    )
    .unwrap();
    let out = run_exec(&sb, &bin, &[("CHELA_MAX_ITERATIONS", "0")]);
    assert_eq!(out.status.code(), Some(1));
    let got = lines(&out);
    assert_eq!(got.len(), 3, "{got:?}");
    assert_eq!(
        (got[0].as_str(), got[1].as_str()),
        (SECRETS_NOTE, CLAMP_LINE)
    );
    assert!(got[2].starts_with("chela supervisor: config:"), "{got:?}");
}

#[test]
fn f227_cwd_error_prints_secrets_note() {
    let sb = Sandbox::new("f227-cwd");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    broken_secrets(&sb);
    let missing = sb.0.join("missing");
    let mut args = exec_claude_args(&bin);
    args.extend(["--cwd".into(), missing.to_str().unwrap().into()]);
    let out = sb.run(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(out.status.code(), Some(1));
    let got = lines(&out);
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[0], SECRETS_NOTE);
    assert!(got[1].starts_with("chela supervisor: "), "{got:?}");
}

#[test]
fn f222_refusal_drops_secrets_note() {
    let sb = Sandbox::new("f222-refusal-note");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    broken_secrets(&sb);
    let out = run_exec(&sb, &bin, &[("CHELA_RUN_BUDGET", "65123")]);
    assert_eq!(lines(&out), [REFUSAL]);
}

#[test]
fn f222_refusal_with_warning_and_note_prints_only_the_refusal() {
    let sb = Sandbox::new("f222-refusal-both");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    broken_secrets(&sb);
    std::fs::write(
        sb.0.join("chela-home/config.json"),
        r#"{"subagent_budget_share":5}"#,
    )
    .unwrap();
    let out = run_exec(&sb, &bin, &[("CHELA_RUN_BUDGET", "65123")]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(lines(&out), [REFUSAL]);
}

#[test]
fn f222_mailbox_warning_masks_credential_shaped_home() {
    let sb = Sandbox::new("f222-mailbox-home");
    for name in [
        "api_key=F222A",
        "secret=F222B",
        "user:pw@f222c",
        &"a1b2c3d4".repeat(5),
    ] {
        let home = sb.0.join(name);
        let _ = std::fs::remove_file(&home);
        std::os::unix::fs::symlink(sb.0.join("home"), &home).unwrap();
        let out = sb
            .cmd(&[
                "-p",
                "test",
                "--model",
                "claude-sonnet-4-6",
                "--system-prompt-file",
                "absent.md",
                "--output-format",
                "stream-json",
            ])
            .env("HOME", &home)
            .env("ANTHROPIC_API_KEY", "synthetic-offline-fixture")
            .output()
            .unwrap();
        let err = stderr_text(&out);
        let mailbox: Vec<&str> = err
            .lines()
            .filter(|l| l.contains("[mailbox] WARNING"))
            .collect();
        assert_eq!(mailbox.len(), 1, "{err}");
        assert!(mailbox[0].contains("$HOME"), "{}", mailbox[0]);
        assert!(!mailbox[0].contains(name), "{}", mailbox[0]);
    }
}

/// chela#295: the symlink target (here credential-shaped) is not part of the warning.
#[test]
fn f295_mailbox_warning_hides_credential_shaped_target() {
    let sb = Sandbox::new("f295-mailbox-target");
    let target = sb.0.join("real-token=F295T");
    std::fs::create_dir_all(&target).unwrap();
    let link = sb.0.join("linkhome");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let out = sb
        .cmd(&[
            "-p",
            "test",
            "--model",
            "claude-sonnet-4-6",
            "--system-prompt-file",
            "absent.md",
            "--output-format",
            "stream-json",
        ])
        .env("HOME", &link)
        .env("ANTHROPIC_API_KEY", "synthetic-offline-fixture")
        .output()
        .unwrap();
    let err = stderr_text(&out);
    let mailbox: Vec<&str> = err
        .lines()
        .filter(|l| l.contains("[mailbox] WARNING"))
        .collect();
    assert_eq!(mailbox.len(), 1, "{err}");
    assert!(mailbox[0].contains("$HOME"), "{}", mailbox[0]);
    assert!(
        mailbox[0].contains("is not its own real path:"),
        "{}",
        mailbox[0]
    );
    assert!(!err.contains("F295T"), "{err}");
}

fn assert_refused(out: &Output, sandbox: &Sandbox, want: &str) {
    let err = stderr_text(out);
    assert_eq!(out.status.code(), Some(1), "exit code; stderr: {err}");
    assert!(
        err.contains(&format!("chela supervisor: exec-claude refused: {want}")),
        "stderr: {err}"
    );
    assert!(
        !sandbox.0.join("spawned").exists(),
        "no claude child spawned: {err}"
    );
}

/// T1: no `--worker` (and `--worker in-process`) is the unchanged in-process arm.
#[test]
fn p4c3_t1_no_worker_flag_is_in_process_unchanged() {
    let sb = Sandbox::new("p4c3-t1");
    for args in [
        vec!["supervisor", "run", "--once"],
        vec!["supervisor", "run", "--worker", "in-process", "--once"],
    ] {
        let out = sb.run(&args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{args:?}: {}",
            stderr_text(&out)
        );
    }
}

/// T2: `--worker exec-claude` without `--claude-bin` is a usage error (exit 2).
#[test]
fn p4c3_t2_exec_claude_without_claude_bin_exits_2() {
    let sb = Sandbox::new("p4c3-t2");
    let out = sb.run(&["supervisor", "run", "--worker", "exec-claude", "--once"]);
    let err = stderr_text(&out);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(
        err.contains("--worker exec-claude requires --claude-bin"),
        "stderr: {err}"
    );
}

/// T3: a relative or missing `--claude-bin` is a usage error (exit 2), the flag is named
/// and the path value is not echoed.
#[test]
fn p4c3_t3_claude_bin_relative_or_missing_exits_2() {
    let sb = Sandbox::new("p4c3-t3");
    for (bin, why) in [
        ("relative/claude", "must be an absolute path"),
        ("/nonexistent/p4c3-not-here", "must be an existing file"),
    ] {
        let out = sb.run(&[
            "supervisor",
            "run",
            "--worker",
            "exec-claude",
            "--claude-bin",
            bin,
            "--once",
        ]);
        let err = stderr_text(&out);
        assert_eq!(out.status.code(), Some(2), "{bin}: {err}");
        assert!(err.contains("--claude-bin"), "{bin}: {err}");
        assert!(err.contains(why), "{bin}: {err}");
        assert!(
            err.starts_with("chela supervisor: exec-claude refused:"),
            "{err}"
        );
        assert_eq!(err.lines().count(), 1, "{err}");
        assert!(!sb.0.join(".task-state").exists());
        assert!(!err.contains(bin), "path value echoed for {bin}: {err}");
    }
}

/// `--claude-bin` shares the catalog worker-bin trust rule: bin and parent are not group- or
/// world-writable. Modes are set explicitly (CI umask is 0002).
fn trust_args(given: &str, orchestrate: bool) -> Vec<String> {
    let tail = ["--worker", "exec-claude", "--claude-bin", given];
    let head: &[&str] = if orchestrate {
        &["orchestrate", "--batch", "/nonexistent/fue5b-batch.json"]
    } else {
        &["supervisor", "run", "--once"]
    };
    head.iter().chain(&tail).map(|s| (*s).to_owned()).collect()
}

fn trust_run_named(
    sb: &Sandbox,
    dir: &str,
    modes: (u32, u32),
    name: &str,
    orch: bool,
) -> (Output, String) {
    use std::os::unix::fs::PermissionsExt;
    let dir = sb.0.join(dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let bin = dir.join(name);
    std::fs::write(&bin, "#!/bin/sh\nexit 0\n").expect("write bin");
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(modes.1)).expect("chmod bin");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(modes.0)).expect("chmod dir");
    let given = bin.to_str().expect("utf8").to_owned();
    let args = trust_args(&given, orch);
    let out = sb.run(&args.iter().map(String::as_str).collect::<Vec<_>>());
    (out, given)
}

fn trust_run(sb: &Sandbox, dir: &str, mode_dir: u32, mode_bin: u32) -> (Output, String) {
    trust_run_named(sb, dir, (mode_dir, mode_bin), "claude", false)
}

fn assert_trust_refused(out: &Output, why: &str, given: &str) {
    let err = stderr_text(out);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert_eq!(err.lines().count(), 1, "{err}");
    assert_eq!(
        err.trim_end(),
        format!("chela supervisor: exec-claude refused: --claude-bin: {why}: {given}")
    );
}

const GW: &str = "the binary must not be group- or world-writable";
const GW_DIR: &str = "the binary directory must not be group- or world-writable";

#[test]
fn fue5b_claude_bin_0755_in_0755_dir_accepted() {
    let sb = Sandbox::new("fue5b-ok");
    let (out, _) = trust_run(&sb, "ok", 0o755, 0o755);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_text(&out));
}

#[test]
fn fue5b_claude_bin_group_writable_bin_refused() {
    let sb = Sandbox::new("fue5b-gwbin");
    let (out, given) = trust_run(&sb, "gwbin", 0o755, 0o775);
    assert_trust_refused(&out, GW, &given);
}

#[test]
fn fue5b_claude_bin_group_writable_parent_refused() {
    let sb = Sandbox::new("fue5b-gwdir");
    let (out, given) = trust_run(&sb, "gwdir", 0o775, 0o755);
    assert_trust_refused(&out, GW_DIR, &given);
}

#[test]
fn fue5b_claude_bin_world_writable_parent_refused() {
    let sb = Sandbox::new("fue5b-wwdir");
    let (out, given) = trust_run(&sb, "wwdir", 0o777, 0o755);
    assert_trust_refused(&out, GW_DIR, &given);
}

/// #318: the walk covers ancestors above the parent. `<home>/gp318/par/claude`, explicit modes.
fn f318_run(sb: &Sandbox, gp_mode: u32) -> (Output, String) {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &std::path::Path, m: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).expect("chmod");
    };
    let home = sb.0.join("home");
    mode(&home, 0o755);
    let gp = home.join("gp318");
    let par = gp.join("par");
    std::fs::create_dir_all(&par).expect("mkdir");
    mode(&par, 0o755);
    let bin = par.join("claude");
    std::fs::write(&bin, "#!/bin/sh\nexit 0\n").expect("write bin");
    mode(&bin, 0o755);
    mode(&gp, gp_mode);
    let given = bin.to_str().expect("utf8").to_owned();
    let args = trust_args(&given, false);
    (
        sb.run(&args.iter().map(String::as_str).collect::<Vec<_>>()),
        given,
    )
}

#[test]
fn f318_claude_bin_walks_ancestors() {
    let sb = Sandbox::new("f318-ok");
    let (out, _) = f318_run(&sb, 0o755);
    assert_eq!(out.status.code(), Some(0), "control: {}", stderr_text(&out));
    let sb = Sandbox::new("f318-gw");
    let (out, given) = f318_run(&sb, 0o775);
    assert_trust_refused(
        &out,
        "the binary ancestor $HOME/gp318 must not be group- or world-writable",
        &given,
    );
}

#[test]
fn fue5b_claude_bin_not_executable_refused() {
    let sb = Sandbox::new("fue5b-noexec");
    let (out, given) = trust_run(&sb, "noexec", 0o755, 0o644);
    assert_trust_refused(&out, "the binary must be executable", &given);
}

/// `orchestrate --claude-bin` goes through the same `parse_bin`: exit 2, one line, no ledger.
#[test]
fn fue5b_orchestrate_claude_bin_group_writable_refused() {
    let sb = Sandbox::new("fue5b-orch");
    let (out, given) = trust_run_named(&sb, "orch", (0o755, 0o775), "claude", true);
    let err = stderr_text(&out);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert_eq!(
        err.trim_end(),
        format!("chela: chela orchestrate: --claude-bin: {GW}: {given}")
    );
    assert!(!sb.0.join("chela-home/sessions.db").exists());
}

/// A path with a newline and an ESC byte stays one control-free stderr line, on both surfaces.
#[test]
fn fue5b_claude_bin_refusal_line_is_sanitised() {
    for orch in [false, true] {
        let sb = Sandbox::new(if orch { "fue5b-ctl-o" } else { "fue5b-ctl-s" });
        let (out, _) = trust_run_named(&sb, "ctl", (0o755, 0o775), "cla\nude\u{1b}[31m", orch);
        let raw = out.stderr.clone();
        let err = String::from_utf8_lossy(&raw).into_owned();
        assert_eq!(out.status.code(), Some(2), "{err}");
        assert_eq!(err.lines().count(), 1, "{err:?}");
        assert!(err.ends_with('\n'), "{err:?}");
        assert!(
            !raw[..raw.len() - 1].iter().any(|b| *b < 0x20 || *b == 0x7f),
            "raw control byte: {err:?}"
        );
        assert!(err.contains(GW), "{err:?}");
    }
}

/// A symlink is judged on its target: the link sits in a safe dir, the target does not.
#[test]
fn fue5b_claude_bin_symlink_judged_on_target() {
    let sb = Sandbox::new("fue5b-link");
    let (_, target) = trust_run(&sb, "linktarget", 0o775, 0o755);
    let link = sb.0.join("claude-link");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let given = link.to_str().expect("utf8");
    let args = trust_args(given, false);
    let out = sb.run(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert_trust_refused(&out, GW_DIR, given);
    assert!(
        !stderr_text(&out).contains("linktarget"),
        "target path leaked"
    );
}

/// Pin of the documented rule: only the resolved target and its parent are judged, so a link
/// placed in a group-writable directory that points at a safe target is accepted.
#[test]
fn fue5b_claude_bin_symlink_in_unsafe_dir_to_safe_target_accepted() {
    use std::os::unix::fs::PermissionsExt;
    let sb = Sandbox::new("fue5b-link-ok");
    let (_, target) = trust_run(&sb, "safetarget", 0o755, 0o755);
    let unsafe_dir = sb.0.join("unsafe");
    std::fs::create_dir_all(&unsafe_dir).expect("mkdir");
    std::fs::set_permissions(&unsafe_dir, std::fs::Permissions::from_mode(0o775)).expect("chmod");
    let link = unsafe_dir.join("claude-link");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let args = trust_args(link.to_str().expect("utf8"), false);
    let out = sb.run(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(out.status.code(), Some(0), "{}", stderr_text(&out));
}

/// T4: an unknown `--worker` value is a usage error (exit 2).
#[test]
fn p4c3_t4_worker_bogus_exits_2() {
    let sb = Sandbox::new("p4c3-t4");
    let out = sb.run(&["supervisor", "run", "--worker", "bogus", "--once"]);
    let err = stderr_text(&out);
    assert_eq!(out.status.code(), Some(2), "stderr: {err}");
    assert!(err.contains("unknown worker"), "stderr: {err}");
}

/// T5: `--claude-bin` without `--worker exec-claude` is a usage error (exit 2).
#[test]
fn p4c3_t5_claude_bin_without_exec_claude_exits_2() {
    let sb = Sandbox::new("p4c3-t5");
    let bin = write_script(&sb, "fake-claude", "exit 0\n");
    let bin = bin.to_str().unwrap();
    for args in [
        vec!["supervisor", "run", "--claude-bin", bin, "--once"],
        vec![
            "supervisor",
            "run",
            "--worker",
            "in-process",
            "--claude-bin",
            bin,
            "--once",
        ],
    ] {
        let out = sb.run(&args);
        let err = stderr_text(&out);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(
            err.contains("--claude-bin requires --worker exec-claude"),
            "{args:?}: {err}"
        );
    }
}

/// T6: a paid-budget cap configured in `config.json` refuses exec-claude at startup.
#[test]
fn p4c3_t6_paid_budget_config_refuses_exec_claude() {
    let sb = Sandbox::new("p4c3-t6");
    std::fs::write(
        sb.0.join("chela-home/config.json"),
        r#"{"paid_budget_usd_per_period": 1.0}"#,
    )
    .expect("config.json");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    let id = submit_task(&sb, r#"{"prompt":"do it"}"#);
    let out = sb.run(&[
        "supervisor",
        "run",
        "--worker",
        "exec-claude",
        "--claude-bin",
        bin.to_str().unwrap(),
        "--once",
    ]);
    assert_refused(&out, &sb, "unenforceable:foreign:run-budget");
    assert_eq!(
        task_row(&sb, id).status,
        chela_context::ledger::TaskStatus::Queued,
        "the task was never leased"
    );
}

/// T7: a host policy `[paid_budget]` cap refuses exec-claude at startup.
#[test]
fn p4c3_t7_host_policy_paid_budget_refuses_exec_claude() {
    let sb = Sandbox::new("p4c3-t7");
    let policy_dir = sb.0.join("home/.chela");
    std::fs::create_dir_all(&policy_dir).expect("policy dir");
    std::fs::write(
        policy_dir.join("config.toml"),
        "[paid_budget]\npaid_budget_usd_per_period = 1.00\n",
    )
    .expect("host policy");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    let id = submit_task(&sb, r#"{"prompt":"do it"}"#);
    let out = sb.run(&[
        "supervisor",
        "run",
        "--worker",
        "exec-claude",
        "--claude-bin",
        bin.to_str().unwrap(),
        "--once",
    ]);
    assert_refused(&out, &sb, "unenforceable:foreign:run-budget");
    assert_eq!(
        task_row(&sb, id).status,
        chela_context::ledger::TaskStatus::Queued
    );
}

/// T15 (fix round 1 M1): a `task_budget_usd` cap in `config.json` refuses exec-claude at
/// startup like the paid period cap and the env form of the same key.
#[test]
fn p4c3_t15_config_task_budget_usd_refuses_exec_claude() {
    let sb = Sandbox::new("p4c3-t15");
    std::fs::write(
        sb.0.join("chela-home/config.json"),
        r#"{"task_budget_usd": 0.5}"#,
    )
    .expect("config.json");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    let id = submit_task(&sb, r#"{"prompt":"do it"}"#);
    let out = sb.run(&[
        "supervisor",
        "run",
        "--worker",
        "exec-claude",
        "--claude-bin",
        bin.to_str().unwrap(),
        "--once",
    ]);
    assert_refused(&out, &sb, "unenforceable:foreign:run-budget");
    assert_eq!(
        task_row(&sb, id).status,
        chela_context::ledger::TaskStatus::Queued,
        "the task was never leased"
    );
}

/// T16 (fix round 1 M1): a `budget_max_output_tokens` cap in `config.json` refuses
/// exec-claude at startup like the env form of the same key.
#[test]
fn p4c3_t16_config_budget_max_output_tokens_refuses_exec_claude() {
    let sb = Sandbox::new("p4c3-t16");
    std::fs::write(
        sb.0.join("chela-home/config.json"),
        r#"{"budget_max_output_tokens": 1000}"#,
    )
    .expect("config.json");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    let id = submit_task(&sb, r#"{"prompt":"do it"}"#);
    let out = sb.run(&[
        "supervisor",
        "run",
        "--worker",
        "exec-claude",
        "--claude-bin",
        bin.to_str().unwrap(),
        "--once",
    ]);
    assert_refused(&out, &sb, "unenforceable:foreign:run-budget");
    assert_eq!(
        task_row(&sb, id).status,
        chela_context::ledger::TaskStatus::Queued,
        "the task was never leased"
    );
}

/// T8: any pinned budget env key set in the parent env refuses exec-claude at startup.
#[test]
fn p4c3_t8_budget_env_key_refuses_exec_claude() {
    let sb = Sandbox::new("p4c3-t8");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    for (key, value) in [
        ("CHELA_RUN_BUDGET", "1"),
        ("CHELA_TASK_BUDGET_USD", "0.000001"),
        ("CHELA_BUDGET_MAX_OUTPUT_TOKENS", "1"),
        ("CHELA_PAID_BUDGET_MODE", "warn"),
        ("CHELA_PAID_BUDGET_PERIOD", "month"),
        ("CHELA_PAID_BUDGET_USD_PER_PERIOD", "1"),
        ("CHELA_PAID_BUDGET_WARN_PERCENT", "[60,90]"),
    ] {
        let id = submit_task(&sb, r#"{"prompt":"do it"}"#);
        let out = sb.run_env(
            &[
                "supervisor",
                "run",
                "--worker",
                "exec-claude",
                "--claude-bin",
                bin.to_str().unwrap(),
                "--once",
            ],
            &[(key, value)],
        );
        assert_refused(&out, &sb, "unenforceable:foreign:run-budget");
        let err = stderr_text(&out);
        assert!(
            !err.contains(&format!("{key}=")),
            "{key}: env value never echoed: {err}"
        );
        assert_eq!(
            task_row(&sb, id).status,
            chela_context::ledger::TaskStatus::Queued,
            "{key}"
        );
    }
}

/// T9: confinement required (a filesystem-confinement sandbox preset in config, the
/// operator `CHELA_REQUIRE_CONFINEMENT` switch, or a confinement-scoped subagent launch)
/// refuses exec-claude at startup, never spawning claude.
#[test]
fn p4c3_t9_confinement_required_refuses_exec_claude() {
    for preset in ["read-only", "workspace-write"] {
        let sb = Sandbox::new(&format!("p4c3-t9-{preset}"));
        std::fs::write(
            sb.0.join("chela-home/config.json"),
            format!(r#"{{"sandbox":{{"preset":"{preset}"}}}}"#),
        )
        .expect("config.json");
        let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
        let id = submit_task(&sb, r#"{"prompt":"do it"}"#);
        let out = sb.run(&[
            "supervisor",
            "run",
            "--worker",
            "exec-claude",
            "--claude-bin",
            bin.to_str().unwrap(),
            "--once",
        ]);
        assert_refused(&out, &sb, "confinement");
        assert_eq!(
            task_row(&sb, id).status,
            chela_context::ledger::TaskStatus::Queued,
            "{preset}"
        );
    }
    let sb = Sandbox::new("p4c3-t9-env");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    let out = sb.run_env(
        &[
            "supervisor",
            "run",
            "--worker",
            "exec-claude",
            "--claude-bin",
            bin.to_str().unwrap(),
            "--once",
        ],
        &[("CHELA_REQUIRE_CONFINEMENT", "1")],
    );
    assert_refused(&out, &sb, "confinement");
    let sb = Sandbox::new("p4c3-t9-subagent");
    let bin = write_script(&sb, "fake-claude", MARKER_SCRIPT);
    let out = sb.run_env(
        &[
            "supervisor",
            "run",
            "--worker",
            "exec-claude",
            "--claude-bin",
            bin.to_str().unwrap(),
            "--once",
        ],
        &[("CHELA_SUBAGENT", "1")],
    );
    assert_refused(&out, &sb, "confinement");
}

/// T10: all clear with a fake claude: the queued task completes through exec-claude, the
/// ledger row is Completed, the prompt arrives on stdin and the summary/cost come from
/// the stream-json `result` event.
#[test]
fn p4c3_t10_exec_claude_completes_queued_task() {
    let sb = Sandbox::new("p4c3-t10");
    let result_line = r#"{"type":"result","subtype":"success","is_error":false,"result":"fake claude done","total_cost_usd":0.02,"usage":{"input_tokens":5,"output_tokens":3,"cache_creation_input_tokens":0,"cache_read_input_tokens":0},"session_id":"sess-t10"}"#;
    let bin = write_script(
        &sb,
        "fake-claude",
        &format!(
            "D=\"$(dirname \"$0\")\"\ncat > \"$D/stdin.txt\"\nprintf '%s\\n' '{result_line}'\n"
        ),
    );
    let id = submit_task(&sb, r#"{"prompt":"do the thing"}"#);
    let out = sb.run(&[
        "supervisor",
        "run",
        "--worker",
        "exec-claude",
        "--claude-bin",
        bin.to_str().unwrap(),
        "--once",
    ]);
    let err = stderr_text(&out);
    assert_eq!(out.status.code(), Some(0), "stderr: {err}");
    assert_no_legacy_roots(&sb, &out);
    assert!(
        err.contains(&format!("task {id} finished")),
        "stderr: {err}"
    );
    let row = task_row(&sb, id);
    assert_eq!(row.status, chela_context::ledger::TaskStatus::Done);
    let result_json = row.result_json.expect("result_json is recorded");
    let value: serde_json::Value = serde_json::from_str(&result_json).expect("result json");
    assert_eq!(value["summary"], "fake claude done", "{result_json}");
    assert_eq!(value["session_id"], "sess-t10", "{result_json}");
    assert_eq!(value["cost"]["usd"], 0.02, "{result_json}");
    assert_eq!(
        std::fs::read_to_string(sb.0.join("stdin.txt")).expect("stdin.txt"),
        "do the thing"
    );
}

fn workers_file(sb: &Sandbox, contents: &str) -> PathBuf {
    let dir = sb.0.join("home/.chela");
    std::fs::create_dir_all(&dir).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("workers.toml");
    std::fs::write(&path, contents).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn named_entry(bin: &Path) -> String {
    format!(
        "[[worker]]\nname = 'named'\nkind = 'exec-claude'\nbin = {}\n",
        serde_json::json!(bin)
    )
}

fn run_named(sb: &Sandbox) -> Output {
    sb.run(&["supervisor", "run", "--worker", "named", "--once"])
}

/// chela#295: the parse error masks a credential-shaped HOME as `$HOME`.
#[test]
fn f295_workers_error_masks_credential_shaped_home() {
    use std::os::unix::fs::PermissionsExt;
    let sb = Sandbox::new("f295-workers-home");
    let home = sb.0.join("token=F295W");
    let dir = home.join(".chela");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = dir.join("workers.toml");
    std::fs::write(&file, "[[worker]]\nname = 'x\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = sb
        .cmd(&["supervisor", "run", "--worker", "named", "--once"])
        .env("HOME", &home)
        .output()
        .unwrap();
    let err = stderr_text(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("invalid config at $HOME/.chela/workers.toml"),
        "{err}"
    );
    assert!(!err.contains("F295W"), "{err}");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("F295W"));
}

fn workers_error(sb: &Sandbox, want: &str) {
    let out = run_named(sb);
    let err = stderr_text(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        err.contains("chela supervisor: workers: invalid config at "),
        "{err}"
    );
    assert!(err.contains(want), "{err}");
    assert!(!err.contains("P4D_PRIVATE_VALUE"), "{err}");
    assert!(sb.0.join("chela-home").read_dir().unwrap().next().is_none());
    assert!(!sb.0.join(".task-state").exists());
    assert!(!sb.0.join("spawned").exists());
}

#[test]
fn p4d_t1_no_file_untouched() {
    let sb = Sandbox::new("p4d-t1");
    let clean = sb.run(&["supervisor", "run", "--once"]);
    let path = workers_file(&sb, "intentionally invalid");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let ignored = sb.run(&["supervisor", "run", "--once"]);
    assert!(clean.status.success(), "{}", stderr_text(&clean));
    assert_eq!(
        (clean.status, clean.stdout, clean.stderr),
        (ignored.status, ignored.stdout, ignored.stderr)
    );
}

#[test]
fn p4d_t2_builtin_ignores_file() {
    let sb = Sandbox::new("p4d-t2");
    let bin = write_script(&sb, "claude", "exit 0\n");
    workers_file(&sb, "invalid TOML");
    let out = sb.run(&[
        "supervisor",
        "run",
        "--worker",
        "exec-claude",
        "--claude-bin",
        bin.to_str().unwrap(),
        "--once",
    ]);
    assert!(out.status.success(), "{}", stderr_text(&out));
}

#[test]
fn p4d_t3_named_worker_runs() {
    let sb = Sandbox::new("p4d-t3");
    let bin = write_script(&sb, "claude", concat!(
        "D=\"$(dirname \"$0\")\"\nprintf '%s' \"$0\" > \"$D/argv0\"\ncat > \"$D/stdin\"\n",
        "printf '%s\\n' '{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"done\"}'\n",
    ));
    let alias = sb.0.join("alias");
    std::os::unix::fs::symlink(&bin, &alias).unwrap();
    workers_file(&sb, &named_entry(&alias));
    std::fs::write(sb.0.join("chela-home/workers.toml"), "invalid TOML").unwrap();
    let id = submit_task(&sb, r#"{"prompt":"stdin only"}"#);
    let out = run_named(&sb);
    assert!(out.status.success(), "{}", stderr_text(&out));
    assert_eq!(
        task_row(&sb, id).status,
        chela_context::ledger::TaskStatus::Done
    );
    assert_eq!(read_file(&sb.0.join("stdin")), "stdin only");
    assert_eq!(
        read_file(&sb.0.join("argv0")),
        bin.canonicalize().unwrap().to_str().unwrap()
    );
}

#[test]
fn p4d_t4_unknown_worker() {
    let sb = Sandbox::new("p4d-t4");
    for contents in [None, Some(""), Some("# no named workers\n")] {
        if let Some(contents) = contents {
            workers_file(&sb, contents);
        }
        let out = run_named(&sb);
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(stderr_text(&out), "chela supervisor: unknown worker\n");
    }
}

#[test]
fn p4d_t5_bin_flag_conflict() {
    let sb = Sandbox::new("p4d-t5");
    let bin = write_script(&sb, "claude", "exit 0\n");
    workers_file(&sb, "invalid TOML");
    let out = sb.run(&[
        "supervisor",
        "run",
        "--worker",
        "named",
        "--claude-bin",
        bin.to_str().unwrap(),
        "--once",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_text(&out).contains("--claude-bin requires --worker exec-claude"));
}

#[test]
fn p4d_t6_schema_rejections() {
    let sb = Sandbox::new("p4d-t6");
    let bin = write_script(&sb, "claude", MARKER_SCRIPT);
    let entry = named_entry(&bin);
    for (contents, want) in [
        (
            format!("extra = 'P4D_PRIVATE_VALUE'\n{entry}"),
            "unknown top-level key",
        ),
        (
            format!("{entry}extra = 'P4D_PRIVATE_VALUE'\n"),
            "unknown worker key",
        ),
        (
            entry.replace("exec-claude", "codex-P4D_PRIVATE_VALUE"),
            "unsupported kind",
        ),
        (format!("{entry}{entry}"), "duplicate worker name"),
        (
            entry.replace("'named'", "'exec-claude'"),
            "reserved worker name",
        ),
        (
            entry.replace("'named'", "'P4D_PRIVATE_VALUE'"),
            "invalid worker name",
        ),
        (
            format!("{entry}model = '--P4D_PRIVATE_VALUE'\n"),
            "invalid worker model",
        ),
    ] {
        workers_file(&sb, &contents);
        workers_error(&sb, want);
    }
}

#[test]
fn p4d_t7_bin_validation() {
    let sb = Sandbox::new("p4d-t7");
    let no_exec = sb.0.join("no-exec");
    std::fs::write(&no_exec, "not executable").unwrap();
    for bin in [
        PathBuf::from("P4D_PRIVATE_VALUE"),
        sb.0.join("P4D_PRIVATE_VALUE"),
        sb.0.clone(),
        no_exec,
    ] {
        workers_file(&sb, &named_entry(&bin));
        workers_error(&sb, "worker bin");
    }
    // #223: a group/world-writable bin, or a bin in such a directory, is refused.
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path, m: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(m)).unwrap()
    };
    let loose = write_script(&sb, "loose-bin", "");
    mode(&loose, 0o777);
    workers_file(&sb, &named_entry(&loose));
    workers_error(&sb, "worker bin must not be group- or world-writable");
    let wide = sb.0.join("wide-dir");
    std::fs::create_dir(&wide).unwrap();
    let in_wide = wide.join("claude");
    std::fs::write(&in_wide, "#!/bin/sh\n").unwrap();
    mode(&in_wide, 0o755);
    mode(&wide, 0o777);
    workers_file(&sb, &named_entry(&in_wide));
    workers_error(
        &sb,
        "worker bin directory must not be group- or world-writable",
    );
}

#[test]
fn p4d_t8_file_trust() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let sb = Sandbox::new("p4d-t8");
    let bin = write_script(&sb, "claude", MARKER_SCRIPT);
    let path = workers_file(&sb, &named_entry(&bin));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();
    workers_error(&sb, "must not be group- or world-writable");
    std::fs::remove_file(&path).unwrap();
    let target = sb.0.join("other-workers");
    symlink(&target, &path).unwrap();
    workers_error(&sb, "must be a regular file");
    std::fs::write(target, named_entry(&bin)).unwrap();
    workers_error(&sb, "must be a regular file");
}

#[test]
fn f223_t8_dir_trust() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let sb = Sandbox::new("f223-t8");
    let bin = write_script(&sb, "claude", MARKER_SCRIPT);
    let path = workers_file(&sb, &named_entry(&bin));
    let dir = sb.0.join("home/.chela");
    let mode = |path: &Path, m: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(m)).unwrap()
    };
    mode(&dir, 0o777);
    workers_error(&sb, ".chela must not be group- or world-writable");
    mode(&dir, 0o700);
    mode(&path, 0o602);
    workers_error(&sb, "workers.toml must not be group- or world-writable");
    // A symlinked or dangling `.chela` is refused (exit 1), never "unknown worker".
    let real = sb.0.join("dotfiles-chela");
    std::fs::rename(&dir, &real).unwrap();
    symlink(&real, &dir).unwrap();
    workers_error(&sb, ".chela must be a real directory, not a symlink");
    std::fs::remove_file(&dir).unwrap();
    symlink(sb.0.join("nowhere"), &dir).unwrap();
    workers_error(&sb, ".chela must be a real directory, not a symlink");
}

#[test]
fn p4d_t9_refusals_unchanged() {
    let sb = Sandbox::new("p4d-t9");
    let bin = write_script(&sb, "claude", MARKER_SCRIPT);
    workers_file(&sb, &named_entry(&bin));
    let id = submit_task(&sb, r#"{"prompt":"not launched"}"#);
    for (config, want) in [
        (
            r#"{"budget_max_output_tokens":100}"#,
            "unenforceable:foreign:run-budget",
        ),
        (r#"{"sandbox":{"preset":"read-only"}}"#, "confinement"),
    ] {
        std::fs::write(sb.0.join("chela-home/config.json"), config).unwrap();
        assert_refused(&run_named(&sb), &sb, want);
        assert_eq!(
            task_row(&sb, id).status,
            chela_context::ledger::TaskStatus::Queued
        );
    }
}

#[test]
fn p4d_t10_model_default() {
    let sb = Sandbox::new("p4d-t10");
    let bin = write_script(&sb, "claude", concat!(
        "D=\"$(dirname \"$0\")\"\nprintf '%s\\n' \"$@\" > \"$D/args\"\n",
        "printf '%s\\n' '{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"done\"}'\n",
    ));
    workers_file(
        &sb,
        &format!("{}model = 'operator-default'\n", named_entry(&bin)),
    );
    // #223: the default-model rewrite is a strict parse — duplicate keys and unknown fields
    // refuse the task (and never launch) rather than being rewritten leniently.
    for spec in [
        r#"{"prompt":"d","prompt":"e"}"#,
        r#"{"prompt":"f","extra":1}"#,
    ] {
        let id = submit_task(&sb, spec);
        let out = run_named(&sb);
        assert!(out.status.success(), "{}", stderr_text(&out));
        assert_eq!(
            task_row(&sb, id).status,
            chela_context::ledger::TaskStatus::Failed,
            "{spec}"
        );
        assert!(!sb.0.join("args").exists(), "{spec}");
    }
    for (spec, want) in [
        (r#"{"prompt":"a"}"#, "operator-default"),
        (r#"{"prompt":"b","model":"explicit"}"#, "explicit"),
        (r#"{"prompt":"c","model":null}"#, "operator-default"),
    ] {
        let id = submit_task(&sb, spec);
        let out = run_named(&sb);
        assert!(out.status.success(), "{}", stderr_text(&out));
        assert_eq!(
            task_row(&sb, id).status,
            chela_context::ledger::TaskStatus::Done
        );
        assert!(read_file(&sb.0.join("args")).ends_with(&format!("--model\n{want}\n")));
    }
}

/// T17 (fix round 2 Important): the `CHELA_REQUIRE_CONFINEMENT` gate uses the canonical
/// switch (`chela_tools::sandbox`), not a second parser: values the canonical parser calls
/// unrecognized (fail closed) refuse exec-claude, while the ASCII false spellings proceed.
#[test]
fn p4c3_t17_require_confinement_spellings_match_the_canonical_switch() {
    let result_line = r#"{"type":"result","subtype":"success","is_error":false,"result":"fake claude done","total_cost_usd":0.02,"usage":{"input_tokens":5,"output_tokens":3,"cache_creation_input_tokens":0,"cache_read_input_tokens":0},"session_id":"sess-t17"}"#;
    let body = format!(
        "D=\"$(dirname \"$0\")\"\ncat > \"$D/stdin.txt\"\nprintf '%s\\n' '{result_line}'\n"
    );
    for (i, value) in [
        "\u{a0}off",
        "\u{2003}off",
        "\x0boff",
        "\u{85}false",
        "\u{3000}no",
        "\u{2028}0",
        "\u{feff}off",
        "bogus",
        "",
        " \t\n",
    ]
    .into_iter()
    .map(std::ffi::OsStr::new)
    .chain({
        use std::os::unix::ffi::OsStrExt;
        [std::ffi::OsStr::from_bytes(b"\xff")]
    })
    .enumerate()
    {
        let sb = Sandbox::new(&format!("p4c3-t17-refuse-{i}"));
        let bin = write_script(&sb, "fake-claude", &body);
        let id = submit_task(&sb, r#"{"prompt":"do it"}"#);
        let out = sb
            .cmd(&[
                "supervisor",
                "run",
                "--worker",
                "exec-claude",
                "--claude-bin",
                bin.to_str().unwrap(),
                "--once",
            ])
            .env("CHELA_REQUIRE_CONFINEMENT", value)
            .output()
            .unwrap();
        assert_refused(&out, &sb, "confinement (CHELA_REQUIRE_CONFINEMENT)");
        assert_eq!(
            task_row(&sb, id).status,
            chela_context::ledger::TaskStatus::Queued,
            "{value:?}"
        );
    }
    for (i, value) in ["off", " OFF ", "\tNo\n", "  false  ", "0", "no", "Off"]
        .into_iter()
        .enumerate()
    {
        let sb = Sandbox::new(&format!("p4c3-t17-proceed-{i}"));
        let bin = write_script(&sb, "fake-claude", &body);
        let id = submit_task(&sb, r#"{"prompt":"do it"}"#);
        let out = sb.run_env(
            &[
                "supervisor",
                "run",
                "--worker",
                "exec-claude",
                "--claude-bin",
                bin.to_str().unwrap(),
                "--once",
            ],
            &[("CHELA_REQUIRE_CONFINEMENT", value)],
        );
        let err = stderr_text(&out);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{value:?} must proceed; stderr: {err}"
        );
        assert!(
            err.contains(&format!("task {id} finished")),
            "{value:?}: stderr: {err}"
        );
        assert_eq!(
            task_row(&sb, id).status,
            chela_context::ledger::TaskStatus::Done,
            "{value:?}"
        );
    }
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
