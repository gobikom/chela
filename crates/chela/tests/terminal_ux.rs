//! Binary-level help contracts (chela#424, chela#426). `cargo test` gives the child pipes, so
//! these pin the not-a-terminal arms: what a program or a script sees.

use std::process::{Command, Output};

fn chela(args: &[&str]) -> Output {
    let root = tempfile::tempdir().unwrap();
    command(root.path(), args).output().unwrap()
}

fn command(root: &std::path::Path, args: &[&str]) -> Command {
    let path = root.canonicalize().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
    cmd.args(args)
        .current_dir(&path)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &path)
        .env("CHELA_HOME", &path)
        .env("TMPDIR", &path);
    cmd
}

/// Run `cmd` with a fresh PTY as its stdout (or its stderr) and a pipe as the other; stdin is
/// empty, or the same PTY with `tty_stdin`. Returns the exit code, what reached the PTY
/// (`\r` removed) and the piped stream.
#[cfg(unix)]
fn with_pty(mut cmd: Command, on_stderr: bool) -> (Option<i32>, String, String) {
    pty_run(&mut cmd, on_stderr, false)
}

#[cfg(unix)]
fn pty_run(cmd: &mut Command, on_stderr: bool, tty_stdin: bool) -> (Option<i32>, String, String) {
    pty_run_typed(cmd, on_stderr, tty_stdin, b"", None)
}

/// `pty_run`, with `typed` written to the PTY (a line the child reads when its stdin is the
/// PTY): at once, or with `after` only once a whole PTY output line holding `after` was read.
/// chela's stdin thread echoes typed bytes itself, by hand, to the same terminal, from another
/// thread than the one writing events (`plain_input.rs`: `claim_tty`, `echo_idle`); typed early,
/// that echo can land inside a long event line written in several `write()` calls.
#[cfg(unix)]
fn pty_run_typed(
    cmd: &mut Command,
    on_stderr: bool,
    tty_stdin: bool,
    typed: &[u8],
    after: Option<&str>,
) -> (Option<i32>, String, String) {
    use std::io::{Read, Write};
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
    if tty_stdin {
        cmd.stdin(Stdio::from(slave.try_clone().expect("clone the slave")));
    } else {
        cmd.stdin(Stdio::null());
    }
    if on_stderr {
        cmd.stdout(Stdio::piped()).stderr(child_end);
    } else {
        cmd.stdout(child_end).stderr(Stdio::piped());
    }
    // SAFETY: the master is a live fd; reads never block, so the drain below can poll.
    assert_eq!(
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
        0
    );
    let mut child = cmd.spawn().expect("spawn chela");
    // Drain the PTY while the child runs: a full PTY buffer would block a chatty child.
    use std::sync::{atomic::AtomicBool, atomic::Ordering::SeqCst, Arc, Mutex};
    let done = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let reader = {
        let (done, seen) = (done.clone(), seen.clone());
        let mut master = master.try_clone().expect("clone the master");
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            loop {
                match master.read(&mut chunk) {
                    Ok(n) if n > 0 => seen.lock().unwrap().extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if done.load(SeqCst) {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    _ => break,
                }
            }
        })
    };
    if let Some(after) = after {
        // A whole line holding `after` (its newline read too), so no later byte can split it.
        let complete = |seen: &[u8]| {
            let text = String::from_utf8_lossy(seen);
            text.find(after).is_some_and(|at| text[at..].contains('\n'))
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !complete(&seen.lock().unwrap()) {
            let exited = child.try_wait().expect("poll the child").is_some();
            assert!(
                !exited && std::time::Instant::now() < deadline,
                "no line with {after:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    master.write_all(typed).expect("type into the PTY");
    let out = child.wait_with_output().unwrap();
    done.store(true, SeqCst);
    reader.join().expect("PTY reader");
    let seen = std::mem::take(&mut *seen.lock().unwrap());
    drop(slave);
    let piped = if on_stderr { out.stdout } else { out.stderr };
    (
        out.status.code(),
        String::from_utf8_lossy(&seen).replace('\r', ""),
        String::from_utf8_lossy(&piped).into_owned(),
    )
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// The last line of `USAGE`: a usage error that dumps the full help ends with it.
const LAST_USAGE_LINE: &str =
    "non-zero $? is the signal. SQLite row is best-effort (may lag on write failure).\n";

/// V5: piped `--help` is the whole text; the three internal references are gone.
#[test]
fn piped_help_prints_the_full_text() {
    let out = chela(&["--help"]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = text(&out.stdout);
    for marker in [
        "USAGE:",
        "OPTIONS:",
        "AUTH:",
        "TOOLS:",
        "EXIT CODES:",
        "LOGIN JSON:",
    ] {
        assert!(stdout.contains(marker), "missing {marker}");
    }
    assert!(
        stdout.lines().count() > 150,
        "{} lines",
        stdout.lines().count()
    );
    assert!(!stdout.contains("chela#"), "internal reference in help");
    assert!(!stdout.contains("v1 does NOT"));
    assert!(stdout.contains("chela help [topic]"));
    assert!(out.stderr.is_empty());
    let all = chela(&["help", "all"]);
    assert_eq!(all.stdout, out.stdout, "`help all` is the piped --help");
}

/// V6: topics, the short page, an unknown topic, a bad form.
#[test]
fn help_topics_print_one_section_and_a_bad_topic_exits_2() {
    let short = chela(&["help"]);
    assert_eq!(short.status.code(), Some(0));
    let short = text(&short.stdout);
    assert!(
        short.lines().count() <= 16 && short.contains("chela help <topic>"),
        "{short}"
    );
    assert!(!short.contains("OPTIONS:"));

    let auth = chela(&["help", "auth"]);
    assert_eq!(auth.status.code(), Some(0));
    let auth = text(&auth.stdout);
    assert!(auth.starts_with("AUTH:\n"), "{auth}");
    assert!(!auth.contains("OPTIONS:") && !auth.contains("EXIT CODES:"));

    for topic in [
        "commands",
        "options",
        "auth",
        "tools",
        "exit-codes",
        "login-json",
        "all",
    ] {
        let out = chela(&["help", topic]);
        assert_eq!(out.status.code(), Some(0), "{topic}");
        assert!(!out.stdout.is_empty(), "{topic}");
    }

    let unknown = chela(&["help", "nope"]);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(unknown.stdout.is_empty());
    let stderr = text(&unknown.stderr);
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(
        stderr.contains("unknown help topic nope") && stderr.contains("exit-codes"),
        "{stderr}"
    );

    let extra = chela(&["help", "a", "b"]);
    assert_eq!(extra.status.code(), Some(2));
    assert!(extra.stdout.is_empty());
    assert_eq!(text(&extra.stderr).lines().count(), 1);
}

/// `chela help --help` and a prompt that is literally `help` keep their meaning.
#[test]
fn help_flag_wins_and_a_prompt_named_help_is_not_a_command() {
    assert_eq!(chela(&["help", "--help"]).stdout, chela(&["--help"]).stdout);
    let prompt = chela(&["-p", "help", "--model"]);
    assert_eq!(prompt.status.code(), Some(10), "{}", text(&prompt.stderr));
}

/// V3: bare `chela`, piped: the error, the full help on stderr, one error event, exit 10.
#[test]
fn bare_chela_piped_is_unchanged() {
    let out = chela(&[]);
    assert_eq!(out.status.code(), Some(10));
    let stderr = text(&out.stderr);
    assert!(
        stderr.starts_with("chela: no arguments given\n\nchela — the lean"),
        "{stderr}"
    );
    assert!(stderr.ends_with(LAST_USAGE_LINE), "{stderr}");
    let stdout = text(&out.stdout);
    let first = stdout.lines().next().unwrap_or_default();
    assert!(
        first.contains("\"type\":\"error\"") && first.contains("\"code\":\"usage\""),
        "{stdout}"
    );
    assert!(
        first.contains("\"message\":\"no arguments given\""),
        "{stdout}"
    );
}

/// V9: a usage error with stderr piped: reason, blank line, the full help.
#[test]
fn usage_error_piped_still_ends_with_the_full_help() {
    let out = chela(&["--no-such-flag"]);
    assert_eq!(out.status.code(), Some(10));
    let stderr = text(&out.stderr);
    assert!(
        stderr.starts_with("chela: unrecognised argument: --no-such-flag\n\nchela — the lean"),
        "{stderr}"
    );
    assert!(stderr.ends_with(LAST_USAGE_LINE), "{stderr}");
    assert!(!stderr.contains("did you mean"));
    assert!(!stderr.contains("run `chela help`"), "{stderr}");
}

/// V8: piped, an unknown flag with a near match changes nothing a program can read: the
/// error event carries the same message, the exit code is the same, stderr has no hint.
#[test]
fn near_miss_flag_piped_has_the_legacy_message_event_and_exit_code() {
    let out = chela(&["-p", "x", "--ouput-format", "text"]);
    assert_eq!(out.status.code(), Some(10));
    let stdout = text(&out.stdout);
    let first = stdout.lines().next().unwrap_or_default();
    let event: serde_json::Value = serde_json::from_str(first).unwrap();
    assert_eq!(event["type"], "error");
    assert_eq!(event["code"], "usage");
    assert_eq!(event["message"], "unrecognised argument: --ouput-format");
    let stderr = text(&out.stderr);
    assert!(
        stderr.starts_with("chela: unrecognised argument: --ouput-format\n\nchela — the lean"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("did you mean") && !stderr.contains("run `chela help`"),
        "{stderr}"
    );
    assert!(stderr.ends_with(LAST_USAGE_LINE));
}

/// An unknown command takes the same path (a command word is rejected as an argument).
#[test]
fn near_miss_command_piped_is_unchanged() {
    let out = chela(&["sesions", "search", "x"]);
    assert_eq!(out.status.code(), Some(10));
    let stderr = text(&out.stderr);
    assert!(
        stderr.starts_with("chela: unrecognised argument: sesions\n\n"),
        "{stderr}"
    );
    assert!(!stderr.contains("did you mean"));
}

/// The two stream-json lines a usage error puts on a piped stdout.
fn assert_usage_events(stdout: &str, message: &str) {
    let events: Vec<serde_json::Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 2, "{stdout}");
    assert_eq!(events[0]["type"], "error");
    assert_eq!(events[0]["code"], "usage");
    assert_eq!(events[0]["fatal"], true);
    assert_eq!(events[0]["message"], message);
    assert_eq!(events[1]["type"], "turn_end");
    assert_eq!(events[1]["stop_reason"], "error");
}

/// chela#460 V12: a usage error with stdout piped still gives a consumer the error event and
/// `turn_end`, and exit 10.
#[test]
fn usage_error_piped_keeps_its_two_json_lines() {
    let out = chela(&["--bogus"]);
    assert_eq!(out.status.code(), Some(10));
    assert_usage_events(&text(&out.stdout), "unrecognised argument: --bogus");
}

/// chela#458 V20: only chat options, with pipes: the parser's error as before; no chat starts.
#[test]
fn option_only_piped_is_unchanged() {
    for args in [
        &["--model", "some/model"][..],
        &["--cwd", ".", "--sandbox", "workspace-write"],
    ] {
        let out = chela(args);
        assert_eq!(out.status.code(), Some(10), "{args:?}");
        let stderr = text(&out.stderr);
        assert!(
            stderr.contains("chela: -p/--prompt is required\n\nchela — the lean"),
            "{stderr}"
        );
        assert!(stderr.ends_with(LAST_USAGE_LINE), "{stderr}");
        assert_usage_events(&text(&out.stdout), "-p/--prompt is required");
    }
}

/// chela#460 V11: with a terminal on stdout a usage error prints no JSON there; the reason
/// stays on stderr and the exit code is the same.
#[cfg(unix)]
#[test]
fn usage_error_on_a_terminal_stdout_prints_no_json() {
    let root = tempfile::tempdir().unwrap();
    let (code, stdout, stderr) = with_pty(command(root.path(), &["--bogus"]), false);
    assert_eq!(code, Some(10), "{stderr}");
    assert_eq!(stdout, "", "a terminal got JSON");
    assert!(
        stderr.starts_with("chela: unrecognised argument: --bogus\n"),
        "{stderr}"
    );
}

/// chela#460: `--output-format stream-json` given by name keeps the two JSON lines on a
/// terminal too: the explicit format wins over the terminal check.
#[cfg(unix)]
#[test]
fn usage_error_with_explicit_stream_json_keeps_the_json_on_a_terminal() {
    let root = tempfile::tempdir().unwrap();
    // chela#478: wherever the pair stands. The parser stops at `--bogus`, so in the second
    // order it never reads the format.
    for args in [
        ["--output-format", "stream-json", "--bogus"],
        ["--bogus", "--output-format", "stream-json"],
    ] {
        let (code, stdout, stderr) = with_pty(command(root.path(), &args), false);
        assert_eq!(code, Some(10), "{args:?}: {stderr}");
        assert_usage_events(&stdout, "unrecognised argument: --bogus");
    }
    // Only that pair asks for it, and the last format wins, as for the parser.
    let later = [
        "--output-format",
        "stream-json",
        "--output-format",
        "text",
        "--bogus",
    ];
    for args in [
        &later[..],
        &["--bogus", "--output-format", "text"],
        &["--bogus", "stream-json"],
        &["--bogus", "--output-format"],
    ] {
        let (code, stdout, stderr) = with_pty(command(root.path(), args), false);
        assert_eq!(code, Some(10), "{args:?}: {stderr}");
        assert_eq!(stdout, "", "{args:?}");
    }
}

/// chela#460: the usage event a terminal does not see still reaches the event log.
#[cfg(unix)]
#[test]
fn usage_error_on_a_terminal_still_reaches_the_event_log() {
    let root = tempfile::tempdir().unwrap();
    let mut cmd = command(root.path(), &["--bogus"]);
    cmd.env("CHELA_EVENT_LOG", "1");
    let (code, stdout, stderr) = with_pty(cmd, false);
    assert_eq!(code, Some(10), "{stderr}");
    assert_eq!(stdout, "", "a terminal got JSON");
    let logs: Vec<_> = std::fs::read_dir(root.path().join("logs"))
        .expect("the event log directory")
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(logs.len(), 1, "{logs:?}");
    let log = std::fs::read_to_string(&logs[0]).unwrap();
    assert_usage_events(&log, "unrecognised argument: --bogus");
}

/// chela#460: stderr a terminal and stdout a pipe: the short report for the person, and the
/// two JSON lines for the consumer of stdout.
#[cfg(unix)]
#[test]
fn usage_error_with_only_stderr_a_terminal_keeps_the_json() {
    let root = tempfile::tempdir().unwrap();
    let (code, stderr, stdout) = with_pty(command(root.path(), &["--bogus"]), true);
    assert_eq!(code, Some(10), "{stderr}");
    assert!(
        stderr.starts_with("chela: unrecognised argument: --bogus\n")
            && stderr.ends_with("`chela help options` for every flag\n"),
        "{stderr}"
    );
    assert_usage_events(&stdout, "unrecognised argument: --bogus");
}

// ---- chela#462: an interactive session says once that commands are off ----

mod bash_notice {
    use std::path::PathBuf;
    use std::process::{Command, Output};

    const OFF: &str = "commands (bash) are off in this session: credentials are available (on \
                       disk or in the environment) and no sandbox is active.";
    const TURN_ON: &str = "Start with --sandbox workspace-write to turn them on.";
    const NOT_ACTIVE: &str = "--sandbox was requested but confinement is not active";

    /// A home and a workspace side by side, so the home is not inside the workspace.
    struct Sandbox {
        root: tempfile::TempDir,
        key: String,
    }

    impl Sandbox {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            for dir in ["home", "ws", "tmp"] {
                std::fs::create_dir(root.path().join(dir)).unwrap();
            }
            let nanos = std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos();
            let key = format!("sk-ant-canary-{nanos:x}-{}", std::process::id());
            Self { root, key }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.root.path().canonicalize().unwrap().join(name)
        }

        /// `chela` in the workspace, its provider refusing connections; `signed_in` sets a key.
        fn command(&self, args: &[&str], signed_in: bool) -> Command {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
            cmd.args(args)
                .current_dir(self.path("ws"))
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .env("HOME", self.path("home"))
                .env("CHELA_HOME", self.path("home/.chela"))
                .env("TMPDIR", self.path("tmp"))
                .env("CHELA_MODEL", "claude-opus-5")
                .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:9");
            if signed_in {
                cmd.env("ANTHROPIC_API_KEY", &self.key);
            }
            cmd
        }

        fn run(&self, args: &[&str], signed_in: bool) -> Output {
            self.command(args, signed_in).output().expect("run chela")
        }

        /// Neither stream holds the key, and no line of the notice holds a path.
        fn assert_no_secret(&self, out: &Output) {
            for stream in [&out.stdout, &out.stderr] {
                let text = String::from_utf8_lossy(stream);
                assert!(!text.contains(&self.key), "the key was printed: {text}");
                let off = |line: &&str| line.contains("commands (bash) are off");
                for line in text.lines().filter(off) {
                    let line = line.replace("--sandbox", "");
                    assert!(!line.contains(self.root.path().to_str().unwrap()), "{line}");
                    assert!(!line.contains('/') && !line.contains(".chela"), "{line}");
                }
            }
        }
    }

    fn events(out: &Output) -> Vec<serde_json::Value> {
        let lines = String::from_utf8_lossy(&out.stdout);
        let parsed = lines
            .lines()
            .map(|line| serde_json::from_str(line).expect(line));
        parsed.collect()
    }

    fn notices(events: &[serde_json::Value]) -> Vec<&serde_json::Value> {
        let is_notice = |e: &&serde_json::Value| e["code"] == "bash_unavailable";
        events.iter().filter(is_notice).collect()
    }

    /// A provider that answers each request with HTTP 400 once it has stopped arriving.
    fn refusing_provider() -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(300)));
                while matches!(stream.read(&mut [0u8; 8192]), Ok(n) if n > 0) {}
                let reply = "HTTP/1.1 400 Bad Request\r\ncontent-length: 2\r\n\r\n{}";
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        url
    }

    const CHAT_JSON: [&str; 3] = ["--interactive", "--output-format", "stream-json"];
    const CHAT_TEXT: [&str; 3] = ["--interactive", "--output-format", "text"];

    /// V16 (P1, P6): a stream-json chat with a credential and no sandbox says once, before any
    /// turn, that commands are off, as the existing non-fatal event; it still ends with exit 0.
    #[test]
    fn stream_json_chat_says_once_that_commands_are_off() {
        let s = Sandbox::new();
        let out = s.run(&CHAT_JSON, true);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let events = events(&out);
        let found = notices(&events);
        assert_eq!(found.len(), 1, "{events:#?}");
        assert_eq!(found[0]["type"], "error");
        assert_eq!(found[0]["fatal"], false);
        assert_eq!(found[0]["message"], format!("{OFF} {TURN_ON}"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("commands (bash)"), "{stderr}");
        let types: Vec<&str> = events.iter().filter_map(|e| e["type"].as_str()).collect();
        assert!(types.contains(&"process_start") && types.contains(&"process_end"));
        assert!(!types.contains(&"turn_start"), "{types:?}");
        assert!(!types.contains(&"turn_end"), "{types:?}");
        s.assert_no_secret(&out);

        // The same with the credential on disk and none in the environment.
        let store = s.path("home/.chela/codex-auth");
        std::fs::create_dir_all(&store).unwrap();
        let token = format!(
            "{{\"access_token\":\"{0}-a\",\"refresh_token\":\"{0}-r\",\"account_id\":\"{0}-i\",\"expires_at\":4102444800}}",
            s.key
        );
        std::fs::write(store.join("default.json"), token).unwrap();
        #[cfg(unix)]
        for path in [store.clone(), store.join("default.json")] {
            use std::os::unix::fs::PermissionsExt;
            let mode = if path.is_dir() { 0o700 } else { 0o600 };
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let on_disk = [&CHAT_JSON[..], &["--model", "chatgpt-codex/gpt-x"]].concat();
        let out = s.run(&on_disk, false);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let disk_events = self::events(&out);
        let found = notices(&disk_events);
        assert_eq!(found.len(), 1, "{disk_events:#?}");
        assert_eq!(found[0]["message"], format!("{OFF} {TURN_ON}"));
        s.assert_no_secret(&out);
    }

    /// P1: a text chat prints the sentence as one stderr line (pipe or terminal), no event.
    #[test]
    fn text_chat_prints_the_notice_once_on_stderr() {
        let s = Sandbox::new();
        let line = format!("chela: {OFF} {TURN_ON}\n");
        let out = s.run(&CHAT_TEXT, true);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stderr.matches(&line).count(), 1, "{stderr}");
        assert_eq!(stderr.matches("commands (bash)").count(), 1, "{stderr}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("bash_unavailable"));
        s.assert_no_secret(&out);
        let (key, id) = ("CHELA_POLICY_OVERRIDE", "headless.bash-capability");
        let out = s.command(&CHAT_TEXT, true).env(key, id).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        let lead = "chela: a policy override is set for the rule that turns commands (bash) off ";
        let tail = " Start with --sandbox workspace-write to run them confined.";
        let lines: Vec<&str> = stderr.lines().filter(|l| l.starts_with(lead)).collect();
        assert!(lines.len() == 1 && lines[0].ends_with(tail), "{stderr}");
        assert_eq!(stderr.matches("commands (bash)").count(), 1, "{stderr}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("override"));
        #[cfg(unix)]
        {
            let (code, stderr, stdout) = super::with_pty(s.command(&CHAT_TEXT, true), true);
            assert_eq!(code, Some(0), "{stderr}");
            assert_eq!(stderr.matches(&line).count(), 1, "{stderr}");
            assert!(!stdout.contains("bash_unavailable") && !stdout.contains(&s.key));
        }
    }

    /// P3, P4: no notice for a one-shot run, `--policy allow-all`, or no credential (exit 3).
    #[test]
    fn no_notice_for_one_shot_allow_all_or_no_credential() {
        let s = Sandbox::new();
        let quiet = |out: &Output| {
            let all = [&out.stdout[..], &out.stderr[..]].concat();
            let all = String::from_utf8_lossy(&all);
            assert!(!all.contains("bash_unavailable"), "{all}");
            assert!(!all.contains("commands (bash)"), "{all}");
            s.assert_no_secret(out);
        };
        let provider = refusing_provider();
        for format in ["stream-json", "text"] {
            let mut shot = s.command(&["-p", "hi", "--output-format", format], true);
            let shot = shot.env("ANTHROPIC_BASE_URL", &provider).output().unwrap();
            // The run got past startup, as far as the one call the provider refuses.
            assert_eq!(shot.status.code(), Some(1), "{shot:?}");
            quiet(&shot);
            let chat = ["--interactive", "--output-format", format];
            let waived = s.run(&[&chat[..], &["--policy", "allow-all"]].concat(), true);
            assert_eq!(waived.status.code(), Some(0), "{waived:?}");
            quiet(&waived);
            let signed_out = s.run(&chat, false);
            assert_eq!(signed_out.status.code(), Some(3), "{signed_out:?}");
            quiet(&signed_out);
        }
    }

    /// P4, P5: with `--sandbox workspace-write` there is no notice where the sandbox is active;
    /// where it is not, the notice says so. With the credential home inside the workspace it
    /// is active on no host, and the reason is given in fixed words, without the path.
    #[test]
    fn a_requested_sandbox_is_never_asked_for_again() {
        let s = Sandbox::new();
        let sandbox = ["--sandbox", "workspace-write"];
        let out = s.run(&[&CHAT_JSON[..], &sandbox].concat(), true);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let events = events(&out);
        let found = notices(&events);
        assert!(found.len() <= 1, "{events:#?}");
        let codes = ["sandbox_unavailable", "sandbox_confinement_downgraded"];
        let downgraded = events.iter().any(|e| codes.iter().any(|c| e["code"] == *c));
        assert_eq!(found.len() == 1, downgraded, "{events:#?}");
        for notice in found {
            let message = notice["message"].as_str().unwrap();
            let start = format!("{OFF} {NOT_ACTIVE}");
            assert!(message.starts_with(&start), "{message}");
        }
        s.assert_no_secret(&out);

        let mut inside = s.command(&[&CHAT_TEXT[..], &sandbox].concat(), true);
        let out = inside
            .env("CHELA_HOME", s.path("ws/.chela"))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let off = |line: &&str| line.contains("commands (bash)");
        let lines: Vec<&str> = stderr.lines().filter(off).collect();
        assert_eq!(lines.len(), 1, "{stderr}");
        let reasons = [
            "a credential or secret path is inside the workspace; move it out or start chela from another folder",
            "filesystem confinement is not available here",
        ];
        let expected = reasons.map(|why| format!("chela: {OFF} {NOT_ACTIVE}: {why}."));
        assert!(expected.iter().any(|line| line == lines[0]), "{stderr}");
        s.assert_no_secret(&out);
    }

    // ---- chela#465: a terminal chat with a credential defaults to `--sandbox workspace-write` ----

    const MARKER: &str = "CHELA_TERMINAL_CHAT";
    const COULD_NOT: &str = "Could not start the sandbox";
    const REASONS: [&str; 2] = [
        "a credential or secret path is inside the workspace; move it out or start chela from another folder",
        "filesystem confinement is not available here",
    ];

    /// The one start-up line of a chat under the default (macOS: no network inside commands).
    fn default_line() -> String {
        let net = if cfg!(target_os = "macos") {
            " and have no network"
        } else {
            ""
        };
        format!(
            "this chat runs sandboxed (workspace-write): commands write only inside the work \
             folder{net}. To opt out, start with --sandbox danger-full-access or --policy allow-all."
        )
    }

    fn start(events: &[serde_json::Value]) -> &serde_json::Value {
        let found = events.iter().find(|e| e["type"] == "process_start");
        found.unwrap_or_else(|| panic!("no process_start: {events:#?}"))
    }

    fn defaults(events: &[serde_json::Value]) -> Vec<&serde_json::Value> {
        events
            .iter()
            .filter(|e| e["code"] == "sandbox_default")
            .collect()
    }

    /// A chela-tui child (the marker) with a credential and no choice of its own: where the
    /// sandbox can start it is active, `process_start` says so and one start-up event says how
    /// to opt out; where it cannot, the default is dropped (today's run) and the notice gives
    /// the reason instead of `--sandbox workspace-write`. Never an operator-preset warning.
    #[test]
    fn a_tui_chat_with_a_credential_defaults_to_a_sandbox() {
        let s = Sandbox::new();
        let out = s
            .command(&CHAT_JSON, true)
            .env(MARKER, "1")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let events = events(&out);
        let start = start(&events);
        let codes = ["sandbox_unavailable", "sandbox_confinement_downgraded"];
        assert!(
            !events.iter().any(|e| codes.iter().any(|c| e["code"] == *c)),
            "{events:#?}"
        );
        let found = notices(&events);
        if start["confinement_active"] == true {
            assert_eq!(start["sandbox"], "workspace-write", "{start}");
            assert_eq!(start["sandbox_default"], true, "{start}");
            assert_eq!(start["bash"], "confined", "{start}");
            let lines = defaults(&events);
            assert_eq!(lines.len(), 1, "{events:#?}");
            assert_eq!(lines[0]["type"], "error");
            assert_eq!(lines[0]["fatal"], false);
            assert_eq!(lines[0]["message"], default_line());
            assert!(found.is_empty(), "{events:#?}");
        } else {
            assert!(start.get("sandbox").is_none() && start.get("sandbox_default").is_none());
            assert!(defaults(&events).is_empty(), "{events:#?}");
            assert_eq!(found.len(), 1, "{events:#?}");
            let message = found[0]["message"].as_str().unwrap();
            let expected = REASONS.map(|why| format!("{OFF} {COULD_NOT}: {why}."));
            assert!(expected.iter().any(|m| m == message), "{message}");
        }
        if cfg!(windows) {
            assert_ne!(
                start["confinement_active"], true,
                "nothing confines bash on Windows"
            );
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("runs sandboxed"), "{stderr}");
        s.assert_no_secret(&out);

        // Text mode: the line is printed once on stderr, as `chela: <line>`.
        let out = s
            .command(&CHAT_TEXT, true)
            .env(MARKER, "1")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let active = stderr.contains("runs sandboxed");
        let line = if active {
            format!("chela: {}", default_line())
        } else {
            format!("chela: {OFF} {COULD_NOT}: ")
        };
        assert_eq!(stderr.matches(&line).count(), 1, "{stderr}");
        assert_eq!(active, !stderr.contains("commands (bash)"), "{stderr}");
        s.assert_no_secret(&out);
    }

    /// Credentials inside the work folder: the default can confine on no host, so it is dropped:
    /// exactly today's run, and the notice names the reason in fixed words, without the path.
    #[test]
    fn a_default_that_cannot_confine_is_dropped_with_the_reason() {
        let s = Sandbox::new();
        for format in [&CHAT_TEXT, &CHAT_JSON] {
            let mut cmd = s.command(format, true);
            let out = cmd.env(MARKER, "1").env("CHELA_HOME", s.path("ws/.chela"));
            let out = out.output().unwrap();
            assert_eq!(out.status.code(), Some(0), "{out:?}");
            let all =
                String::from_utf8_lossy(&[&out.stdout[..], &out.stderr[..]].concat()).into_owned();
            assert!(
                !all.contains("runs sandboxed") && !all.contains("sandbox_default"),
                "{all}"
            );
            assert!(!all.contains("sandbox_confinement_downgraded"), "{all}");
            assert!(
                !all.contains("sandbox_unavailable") && !all.contains("operator"),
                "{all}"
            );
            assert!(!all.contains("Start with --sandbox"), "{all}");
            let expected = REASONS.map(|why| format!("{OFF} {COULD_NOT}: {why}."));
            if format == &CHAT_TEXT {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let off = |line: &&str| line.contains("commands (bash)");
                let lines: Vec<&str> = stderr.lines().filter(off).collect();
                assert_eq!(lines.len(), 1, "{stderr}");
                let want = expected.map(|m| format!("chela: {m}"));
                assert!(want.iter().any(|m| m == lines[0]), "{stderr}");
            } else {
                let events = events(&out);
                let found = notices(&events);
                assert_eq!(found.len(), 1, "{events:#?}");
                let message = found[0]["message"].as_str().unwrap();
                assert!(expected.iter().any(|m| m == message), "{message}");
                let start = start(&events);
                assert!(start.get("sandbox").is_none(), "{start}");
                assert_eq!(start["confinement_active"], false, "{start}");
                assert_eq!(start["bash"], "off", "{start}");
            }
            s.assert_no_secret(&out);
        }
    }

    /// The default applies only where nothing chose: `--sandbox`, `--policy` and the config
    /// preset each win; without a credential, in `-p` and in plain stream-json nothing is new.
    #[test]
    fn the_default_applies_only_when_nothing_chose() {
        let s = Sandbox::new();
        let quiet = |out: &Output| {
            let all = [&out.stdout[..], &out.stderr[..]].concat();
            let all = String::from_utf8_lossy(&all);
            assert!(
                !all.contains("sandbox_default") && !all.contains("runs sandboxed"),
                "{all}"
            );
            assert!(!all.contains(COULD_NOT), "{all}");
            s.assert_no_secret(out);
        };
        let opt_outs: [&[&str]; 3] = [
            &["--sandbox", "danger-full-access"],
            &["--policy", "allow-all"],
            &["--policy", "headless"],
        ];
        for flags in opt_outs {
            let args = [&CHAT_JSON[..], flags].concat();
            let out = s.command(&args, true).env(MARKER, "1").output().unwrap();
            assert_eq!(out.status.code(), Some(0), "{flags:?}: {out:?}");
            quiet(&out);
            let events = events(&out);
            let want = (flags[0] == "--sandbox").then_some("danger-full-access");
            assert_eq!(start(&events)["sandbox"].as_str(), want, "{flags:?}");
        }
        // A config preset (even the open one) is a choice.
        let config = s.path("home/.chela");
        std::fs::create_dir_all(&config).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let preset = r#"{"sandbox":{"preset":"danger-full-access"}}"#;
        std::fs::write(config.join("config.json"), preset).unwrap();
        let out = s
            .command(&CHAT_JSON, true)
            .env(MARKER, "1")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        quiet(&out);
        std::fs::remove_file(config.join("config.json")).unwrap();
        // No credential: the chat stops at the sign-in (exit 3) with nothing new.
        let out = s
            .command(&CHAT_JSON, false)
            .env(MARKER, "1")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(3), "{out:?}");
        quiet(&out);
        // Plain stream-json (no marker, pipes): today's notice, no `sandbox` key.
        let out = s.run(&CHAT_JSON, true);
        quiet(&out);
        let events = events(&out);
        assert!(start(&events).get("sandbox").is_none());
        assert_eq!(notices(&events)[0]["message"], format!("{OFF} {TURN_ON}"));
        // `-p` with the marker: a one-shot run never gets the default.
        let provider = refusing_provider();
        for format in ["stream-json", "text"] {
            let mut shot = s.command(&["-p", "hi", "--output-format", format], true);
            let shot = shot.env(MARKER, "1").env("ANTHROPIC_BASE_URL", &provider);
            let shot = shot.output().unwrap();
            assert_eq!(shot.status.code(), Some(1), "{shot:?}");
            quiet(&shot);
            if format == "stream-json" {
                assert!(start(&events_of(&shot)).get("sandbox").is_none());
            }
        }
    }

    /// Only the lines that are JSON (a one-shot run may print text around them).
    fn events_of(out: &Output) -> Vec<serde_json::Value> {
        let text = String::from_utf8_lossy(&out.stdout);
        text.lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    /// The plain REPL with a terminal on stdin and stdout (no marker): the same default. The
    /// chat reads `/exit` from the terminal and ends.
    #[cfg(unix)]
    #[test]
    fn a_plain_chat_on_a_terminal_defaults_to_a_sandbox() {
        let s = Sandbox::new();
        let mut cmd = s.command(&[], true);
        cmd.arg("--interactive");
        let batch = r#"{"batch_id":"wire","tasks":[{"key":"a","spec":{"agent":{"subagent_type":"absent","description":"fixture","prompt":"one"}}}]}"#;
        std::fs::write(s.path("ws/batch.json"), batch).unwrap();
        let typed = b"/orchestrate --batch batch.json\n/exit\n";
        let (code, stdout, stderr) = super::pty_run_typed(&mut cmd, false, true, typed, None);
        assert_eq!(code, Some(0), "{stdout}\n{stderr}");
        let active = format!("chela: {}", default_line());
        let dropped = format!("chela: {OFF} {COULD_NOT}: ");
        let n = stderr.matches(&active).count() + stderr.matches(&dropped).count();
        assert_eq!(n, 1, "{stderr}");
        if stderr.contains(&active) {
            let locks = s.path("home/.chela/orchestrate-locks");
            let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
            #[rustfmt::skip]
            let recorded = || std::fs::read_dir(&locks).unwrap().flatten().any(|entry| std::fs::read_to_string(entry.path()).is_ok_and(|text| text == "workspace-write\n"));
            while !recorded() {
                assert!(std::time::Instant::now() < until, "no batch default");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        } else {
            eprintln!("skipping batch sandbox assertion: no filesystem sandbox");
        }
        assert!(!stderr.contains("Start with --sandbox"), "{stderr}");
        assert!(!stdout.contains(&s.key) && !stderr.contains(&s.key));
        // The same chat with stdin a pipe is not a terminal chat: today's notice.
        let (_, _, stderr) =
            super::pty_run(s.command(&CHAT_TEXT, true).env_remove(MARKER), false, false);
        assert!(!stderr.contains("runs sandboxed"), "{stderr}");
    }

    // ---- chela#465 round 1 ----

    /// One Anthropic SSE reply: a `bash` call of `command` (`Some`), else the text `done`.
    fn reply(command: Option<&str>) -> String {
        let (block, delta, stop) = match command {
            Some(command) => {
                let input = serde_json::json!({ "command": command }).to_string();
                (
                    r#"{"type":"tool_use","id":"toolu_1","name":"bash","input":{}}"#.to_string(),
                    serde_json::json!({"type":"input_json_delta","partial_json":input}),
                    "tool_use",
                )
            }
            None => (
                r#"{"type":"text","text":""}"#.to_string(),
                serde_json::json!({"type":"text_delta","text":"done"}),
                "end_turn",
            ),
        };
        let usage = r#""usage":{"input_tokens":5,"output_tokens":1}"#;
        let start = format!(
            r#"{{"type":"message_start","message":{{"id":"m","type":"message","role":"assistant","content":[],"model":"mock","stop_reason":null,"stop_sequence":null,{usage}}}}}"#
        );
        let events = [
            ("message_start", start),
            (
                "content_block_start",
                format!(r#"{{"type":"content_block_start","index":0,"content_block":{block}}}"#),
            ),
            (
                "content_block_delta",
                serde_json::json!({"type":"content_block_delta","index":0,"delta":delta})
                    .to_string(),
            ),
            (
                "content_block_stop",
                r#"{"type":"content_block_stop","index":0}"#.to_string(),
            ),
            (
                "message_delta",
                format!(
                    r#"{{"type":"message_delta","delta":{{"stop_reason":"{stop}","stop_sequence":null}},{usage}}}"#
                ),
            ),
            ("message_stop", r#"{"type":"message_stop"}"#.to_string()),
        ];
        let lines = events.map(|(name, data)| format!("event: {name}\ndata: {data}\n\n"));
        lines.concat()
    }

    /// A provider whose first answer asks for one `bash` call of `command`; once a tool result
    /// came back it answers with text.
    fn bash_provider(command: String) -> String {
        serve(move |body| {
            let asked = (!body.contains(r#""type":"tool_result""#)).then_some(command.as_str());
            reply(asked)
        })
    }

    /// A provider that answers each whole request with the SSE stream `answer` gives for it.
    fn serve(answer: impl Fn(&str) -> String + Send + 'static) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let (mut buf, mut chunk) = (Vec::new(), [0u8; 8192]);
                let body = loop {
                    let Ok(n) = stream.read(&mut chunk) else {
                        break None;
                    };
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).into_owned();
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        continue;
                    };
                    let len = head.to_lowercase().lines().find_map(|l| {
                        l.strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse().ok())
                    });
                    if body.len() >= len.unwrap_or(0) {
                        break Some(body.to_string());
                    }
                };
                let Some(body) = body else { continue };
                let head =
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close";
                let _ = write!(stream, "{head}\r\n\r\n{}", answer(&body));
            }
        });
        url
    }

    fn private(dir: &std::path::Path) {
        std::fs::create_dir_all(dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    /// A-M1: a chela-tui chat under the active default runs its bash calls confined: a write
    /// inside the work folder works, a write outside it is refused and nothing is created there.
    #[cfg(unix)]
    #[test]
    fn a_defaulted_chat_confines_the_bash_it_runs() {
        use std::io::Write;
        let s = Sandbox::new();
        let outside = s.path("home/escape.txt");
        let command = format!("echo in > inside.txt; echo x > '{}'", outside.display());
        let provider = bash_provider(command);
        let mut cmd = s.command(&CHAT_JSON, true);
        cmd.env(MARKER, "1")
            .env("ANTHROPIC_BASE_URL", &provider)
            .env("CHELA_AUTH_BACKOFF_SECS", "0,0,0")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"run the check\n/exit\n").unwrap();
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        let events = events_of(&out);
        let start = start(&events);
        let text = String::from_utf8_lossy(&out.stdout);
        if start["confinement_active"] != true {
            // A host that cannot confine drops the default (the drop tests cover that); say so,
            // so a skipped pin is visible in the test output.
            assert!(start.get("sandbox").is_none(), "{start}");
            eprintln!("SKIP a_defaulted_chat_confines_the_bash_it_runs: this host cannot confine bash (confinement_active false), so the default was dropped");
            return;
        }
        assert_eq!(start["sandbox_default"], true, "{start}");
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        // The command text is echoed in events, so the files are the evidence.
        assert!(s.path("ws/inside.txt").exists(), "no write inside: {text}");
        assert!(
            !outside.exists(),
            "bash wrote outside the work folder: {text}"
        );
        s.assert_no_secret(&out);
    }

    /// B-M1: stream-json with a terminal on stdin and stdout but no TUI marker is not a
    /// terminal chat: today's run (the notice, the bash call denied, exit 2).
    #[cfg(unix)]
    #[test]
    fn stream_json_on_a_terminal_without_the_marker_gets_no_default() {
        let s = Sandbox::new();
        let provider = bash_provider("echo hi".to_string());
        let mut cmd = s.command(&CHAT_JSON, true);
        cmd.env("ANTHROPIC_BASE_URL", &provider)
            .env("CHELA_AUTH_BACKOFF_SECS", "0,0,0");
        // Typed only once `process_start` is a whole line: chela's own echo of the typed line
        // can then no longer split it. The denied call ends the run (exit 2): no `/exit`.
        let after = Some(r#""type":"process_start""#);
        let (code, stdout, stderr) =
            super::pty_run_typed(&mut cmd, false, true, b"run the check\n", after);
        let events: Vec<serde_json::Value> = stdout
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert_eq!(code, Some(2), "{stdout}\n{stderr}");
        assert!(!stdout.contains("sandbox_default"), "{stdout}");
        let start = start(&events);
        assert!(start.get("sandbox").is_none(), "{start}");
        assert_eq!(start["bash"], "off", "{start}");
        assert_eq!(notices(&events)[0]["message"], format!("{OFF} {TURN_ON}"));
        assert!(!stdout.contains(&s.key) && !stderr.contains(&s.key));
    }

    /// Round 4: a tmux socket grant (`--allow-tmux` or config `sandbox.tmux`) is a sandbox
    /// choice: under a default the socket would run unconfined host commands (`tmux run-shell`).
    /// No default, no start-up line, bash refused with today's notice. A real socket where the
    /// path fits, so the Linux start-up check of a confined preset would accept it.
    #[cfg(unix)]
    #[test]
    fn a_granted_tmux_socket_keeps_the_default_off() {
        for from_config in [false, true] {
            let s = Sandbox::new();
            let socket = s.path("tmp/tmux-s");
            let _listener = std::os::unix::net::UnixListener::bind(&socket);
            let mut cmd = s.command(&CHAT_JSON, true);
            if from_config {
                let config = s.path("home/.chela");
                private(&config);
                let body = serde_json::json!({"sandbox": {"tmux": socket}}).to_string();
                std::fs::write(config.join("config.json"), body).unwrap();
            } else {
                cmd.arg("--allow-tmux").arg(&socket);
            }
            let out = cmd.env(MARKER, "1").output().unwrap();
            assert_eq!(out.status.code(), Some(0), "{out:?}");
            let all = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(!all.contains("runs sandboxed"), "{all}");
            let events = events(&out);
            assert!(defaults(&events).is_empty(), "{events:#?}");
            let start = start(&events);
            assert!(start.get("sandbox").is_none(), "{start}");
            assert_eq!(start["bash"], "off", "{start}");
            let found = notices(&events);
            assert_eq!(found.len(), 1, "{events:#?}");
            assert_eq!(found[0]["message"], format!("{OFF} {TURN_ON}"));
            s.assert_no_secret(&out);
        }
    }

    /// Round 2: a config `sandbox.gh_token_file` is a sandbox choice, so no default is chosen:
    /// an unreadable token file cannot fail every bash call of a defaulted chat. Today's run.
    #[test]
    fn a_configured_gh_token_file_keeps_the_default_off() {
        let s = Sandbox::new();
        let config = s.path("home/.chela");
        private(&config);
        let token = s.path("tmp/no-such-dir/gh-token");
        let body = serde_json::json!({"sandbox": {"gh_token_file": token}}).to_string();
        std::fs::write(config.join("config.json"), body).unwrap();
        let out = s
            .command(&CHAT_JSON, true)
            .env(MARKER, "1")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let events = events(&out);
        assert!(defaults(&events).is_empty(), "{events:#?}");
        let start = start(&events);
        assert!(start.get("sandbox").is_none(), "{start}");
        assert_eq!(start["confinement_active"], false, "{start}");
        assert_eq!(start["bash"], "off", "{start}");
        let found = notices(&events);
        assert_eq!(found.len(), 1, "{events:#?}");
        assert_eq!(found[0]["message"], format!("{OFF} {TURN_ON}"));
        s.assert_no_secret(&out);
    }

    // ---- chela#545: a chat that runs unconfined says so at start-up ----

    const UNCONFINED: &str = "this chat has no sandbox: commands (bash) run without asking and \
                              without a sandbox.";

    /// The whole line, as this host must print it.
    fn unconfined_line() -> String {
        let cwd = std::env::current_dir().unwrap();
        let ww = Some(chela_kernel::config::SandboxPreset::WorkspaceWrite);
        if chela_tools::bash::preset_sandbox_status(&cwd, ww).filesystem_active {
            format!("{UNCONFINED} To turn the sandbox on, start with --sandbox workspace-write.")
        } else {
            format!("{UNCONFINED} No sandbox can start here, so --sandbox workspace-write would refuse commands.")
        }
    }

    /// A chela-tui child (`marker`) of a user with only another provider's key.
    fn other_key(s: &Sandbox, args: &[&str], provider: &str) -> Command {
        let mut cmd = s.command(args, false);
        cmd.env("CHELA_MODEL", "gpt-4o")
            .env("OPENAI_API_KEY", &s.key)
            .env("OPENAI_BASE_URL", provider)
            .env("CHELA_AUTH_BACKOFF_SECS", "0,0,0")
            .env(MARKER, "1");
        cmd
    }

    fn unconfined(events: &[serde_json::Value]) -> Vec<&serde_json::Value> {
        let is_notice = |e: &&serde_json::Value| e["code"] == "commands_unconfined";
        events.iter().filter(is_notice).collect()
    }

    /// One start-up line, on the routes of the sandbox default notice: a non-fatal event, and in
    /// text mode one stderr line.
    #[test]
    fn a_chat_that_runs_unconfined_says_so_once() {
        let s = Sandbox::new();
        let out = other_key(&s, &CHAT_JSON, "http://127.0.0.1:9")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let events = events(&out);
        let found = unconfined(&events);
        assert_eq!(found.len(), 1, "{events:#?}");
        assert_eq!(found[0]["type"], "error");
        assert_eq!(found[0]["fatal"], false);
        assert_eq!(found[0]["message"], unconfined_line());
        assert!(notices(&events).is_empty(), "{events:#?}");
        assert!(start(&events).get("sandbox").is_none());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains(UNCONFINED), "{stderr}");
        s.assert_no_secret(&out);

        let out = other_key(&s, &CHAT_TEXT, "http://127.0.0.1:9")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let line = format!("chela: {}\n", unconfined_line());
        assert_eq!(stderr.matches(&line).count(), 1, "{stderr}");
        assert_eq!(stderr.matches(UNCONFINED).count(), 1, "{stderr}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains(UNCONFINED));
        s.assert_no_secret(&out);
    }

    /// Absent wherever it would not be true: a sandbox or policy the user set, a credential
    /// (sandboxed or refused), a one-shot run, a session that is not a terminal chat, and
    /// settings under which commands ask or are not offered.
    #[test]
    fn the_unconfined_line_is_absent_where_it_is_not_true() {
        let s = Sandbox::new();
        let quiet = |mut cmd: Command, what: &str| {
            let out = cmd.output().unwrap();
            let all = [&out.stdout[..], &out.stderr[..]].concat();
            let all = String::from_utf8_lossy(&all);
            assert!(!all.contains("commands_unconfined"), "{what}: {all}");
            assert!(!all.contains(UNCONFINED), "{what}: {all}");
            // The run got as far as a chat or a task: not a usage or sign-in refusal.
            assert!(all.contains(r#""type":"process_start""#), "{what}: {all}");
        };
        let provider = refusing_provider();
        let chat = || other_key(&s, &CHAT_JSON, &provider);
        for flags in [
            ["--sandbox", "workspace-write"],
            ["--sandbox", "danger-full-access"],
            ["--policy", "allow-all"],
            ["--policy", "headless"],
        ] {
            let args = [&CHAT_JSON[..], &flags].concat();
            quiet(other_key(&s, &args, &provider), &flags.join(" "));
        }
        let mut cmd = chat();
        cmd.env("ANTHROPIC_API_KEY", &s.key);
        quiet(cmd, "a credential");
        let mut cmd = chat();
        cmd.env_remove(MARKER);
        quiet(cmd, "not a terminal chat");
        let shot = ["-p", "hi", "--output-format", "stream-json"];
        quiet(other_key(&s, &shot, &provider), "-p");
        // No command tool is offered at all.
        let mut cmd = chat();
        cmd.env(chela_tools::NO_COMMANDS_ENV, "1");
        quiet(cmd, "no command tools");
        // Off Linux nothing confines a command without a preset, so the switch refuses it.
        if !cfg!(target_os = "linux") {
            let mut cmd = chat();
            cmd.env("CHELA_REQUIRE_CONFINEMENT", "1");
            quiet(cmd, "CHELA_REQUIRE_CONFINEMENT");
        }
        private(&s.path("home/.chela"));
        for config in [
            r#"{"sandbox":{"preset":"danger-full-access"}}"#,
            r#"{"tool_tiers":{"bash":"require_approval"}}"#,
        ] {
            std::fs::write(s.path("home/.chela/config.json"), config).unwrap();
            quiet(chat(), config);
        }
    }

    /// One Chat Completions SSE reply: a `bash` call of `command` (`Some`), else the text `done`.
    fn completion(command: Option<&str>) -> String {
        let (delta, stop) = match command {
            Some(command) => {
                let arguments = serde_json::json!({ "command": command }).to_string();
                let call = serde_json::json!({"index":0,"id":"call_1","type":"function",
                    "function":{"name":"bash","arguments":arguments}});
                (serde_json::json!({"tool_calls":[call]}), "tool_calls")
            }
            None => (serde_json::json!({"content":"done"}), "stop"),
        };
        let chunk = |delta, stop| {
            let choice = serde_json::json!({"index":0,"delta":delta,"finish_reason":stop});
            let chunk = serde_json::json!({"id":"c","object":"chat.completion.chunk",
                "model":"mock","choices":[choice]});
            format!("data: {chunk}\n\n")
        };
        let first = chunk(delta, serde_json::Value::Null);
        let last = chunk(serde_json::json!({}), serde_json::json!(stop));
        format!("{first}{last}data: [DONE]\n\n")
    }

    /// The line is true and its remedy works for such a user: without the option a command
    /// writes outside the work folder; with it the same command is confined.
    #[cfg(unix)]
    #[test]
    fn the_remedy_confines_a_chat_with_only_another_key() {
        use std::io::Write;
        let s = Sandbox::new();
        let outside = s.path("home/escape.txt");
        let command = format!("echo in > inside.txt; echo x > '{}'", outside.display());
        let turn = |flags: &[&str]| {
            let _ = std::fs::remove_file(&outside);
            let _ = std::fs::remove_file(s.path("ws/inside.txt"));
            let command = command.clone();
            let provider = serve(move |body| {
                let asked = (!body.contains(r#""role":"tool""#)).then_some(command.as_str());
                completion(asked)
            });
            let mut cmd = other_key(&s, &[&CHAT_JSON[..], flags].concat(), &provider);
            cmd.stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"run the check\n/exit\n").unwrap();
            drop(stdin);
            child.wait_with_output().unwrap()
        };
        let out = turn(&[]);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        assert!(outside.exists(), "the command did not run unasked: {out:?}");
        let out = turn(&["--sandbox", "workspace-write"]);
        let events = events_of(&out);
        if start(&events)["confinement_active"] != true {
            eprintln!("SKIP the_remedy_confines_a_chat_with_only_another_key: this host cannot confine bash");
            assert!(!outside.exists(), "a refused sandbox ran unconfined");
            return;
        }
        assert!(s.path("ws/inside.txt").exists(), "no write inside: {out:?}");
        assert!(
            !outside.exists(),
            "bash wrote outside the work folder: {out:?}"
        );
        assert!(unconfined(&events).is_empty(), "{events:#?}");
        s.assert_no_secret(&out);
    }

    /// The start-up question "would a command run unasked?" is not a command: a PreToolUse hook
    /// is not run for it, and so cannot hide the line either, whether it logs or refuses.
    #[cfg(unix)]
    #[test]
    fn the_unconfined_line_runs_no_hook() {
        use std::io::Write;
        for refuse in [true, false] {
            let s = Sandbox::new();
            let log = s.path("home/hook.log");
            let exit = i32::from(refuse);
            let script = format!(
                "cat >/dev/null; echo ran >> '{}'; exit {exit}",
                log.display()
            );
            private(&s.path("home/.chela"));
            let hook = serde_json::json!({"tool": "*", "command": ["/bin/sh", "-c", script]});
            let config = serde_json::json!({"hooks": {"PreToolUse": [hook]}}).to_string();
            std::fs::write(s.path("home/.chela/config.json"), config).unwrap();
            let mut cmd = other_key(&s, &CHAT_JSON, "http://127.0.0.1:9");
            cmd.stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            child.stdin.take().unwrap().write_all(b"/exit\n").unwrap();
            let out = child.wait_with_output().unwrap();
            assert_eq!(out.status.code(), Some(0), "{out:?}");
            let events = events(&out);
            assert_eq!(unconfined(&events).len(), 1, "refuse {refuse}: {events:#?}");
            assert!(
                !log.exists(),
                "refuse {refuse}: the hook ran at start-up: {out:?}"
            );
        }
    }

    /// Where no sandbox can start (here: no directory for the start-up probe), the line does not
    /// advise the option as a way to turn one on.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_unconfined_line_says_when_no_sandbox_can_start() {
        let s = Sandbox::new();
        let mut cmd = other_key(&s, &CHAT_JSON, "http://127.0.0.1:9");
        cmd.env("TMPDIR", s.path("tmp/no-such-dir"));
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let events = events(&out);
        let found = unconfined(&events);
        assert_eq!(found.len(), 1, "{events:#?}");
        let want = format!("{UNCONFINED} No sandbox can start here, so --sandbox workspace-write would refuse commands.");
        assert_eq!(found[0]["message"], want);
    }
}

// chela#395: the shared ETXTBSY-safe `write_executable` (one source for every test binary).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}

// ---- chela doctor (chela#425) ----

mod doctor {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    const KEY_ENVS: [&str; 8] = [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "OPENAI_API_KEY",
        "GLM_API_KEY",
        "CHATGPT_CODEX_TOKEN",
        "GROK_SUB_TOKEN",
        "DEEPSEEK_API_KEY",
        "OPENCODE_API_KEY",
    ];
    const BASE_ENVS: [&str; 7] = [
        "ANTHROPIC_BASE_URL",
        "OPENAI_BASE_URL",
        "GLM_BASE_URL",
        "CHATGPT_CODEX_BASE_URL",
        "GROK_SUB_BASE_URL",
        "DEEPSEEK_BASE_URL",
        "OPENCODE_BASE_URL",
    ];
    const FUTURE: i64 = 4_102_444_800;

    struct Sandbox {
        root: tempfile::TempDir,
        home: PathBuf,
    }

    impl Sandbox {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().canonicalize().unwrap();
            for dir in ["home", "chela-home", "cwd", "tmp"] {
                fs::create_dir(path.join(dir)).unwrap();
            }
            let home = path.join("chela-home");
            #[cfg(unix)]
            set_mode(&home, 0o700);
            // Run a private copy of chela: a workspace build puts `chela-tui` next to the
            // built binary, and these tests must not depend on whether it was built.
            fs::create_dir(path.join("bin")).unwrap();
            // Written by the ETXTBSY-safe helper: a plain `fs::copy` here leaves a write
            // descriptor another test's fork can inherit, and exec then fails "Text file busy".
            let bytes = fs::read(env!("CARGO_BIN_EXE_chela")).unwrap();
            super::exec_support::write_executable(&path.join("bin/chela"), bytes);
            Self { root, home }
        }

        fn command(&self, args: &[&str]) -> Command {
            let root = self.home.parent().unwrap();
            let mut cmd = Command::new(root.join("bin/chela"));
            cmd.args(args)
                .current_dir(root.join("cwd"))
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .env("HOME", root.join("home"))
                .env("CHELA_HOME", &self.home)
                .env("TMPDIR", root.join("tmp"));
            cmd
        }

        fn write(&self, relative: &str, contents: &str) {
            let path = self.home.join(relative);
            let parent = path.parent().unwrap();
            fs::create_dir_all(parent).unwrap();
            #[cfg(unix)]
            set_mode(parent, 0o700);
            fs::write(&path, contents).unwrap();
            #[cfg(unix)]
            set_mode(&path, 0o600);
        }

        fn device_auth(&self, provider: &str, canary: &str) {
            self.write(
                &format!("{provider}-auth/default.json"),
                &format!(
                    "{{\"access_token\":\"{canary}-a\",\"refresh_token\":\"{canary}-r\",\"account_id\":\"{canary}-id\",\"expires_at\":{FUTURE}}}"
                ),
            );
        }

        /// Every path under the sandbox with its bytes and (on unix) its mode.
        fn snapshot(&self) -> BTreeMap<PathBuf, (Vec<u8>, u32)> {
            fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, (Vec<u8>, u32)>) {
                for entry in fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    let meta = fs::symlink_metadata(&path).unwrap();
                    #[cfg(unix)]
                    let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions());
                    #[cfg(not(unix))]
                    let mode = 0;
                    if meta.is_dir() {
                        out.insert(path.clone(), (Vec::new(), mode));
                        walk(&path, out);
                    } else {
                        out.insert(path.clone(), (fs::read(&path).unwrap(), mode));
                    }
                }
            }
            let mut out = BTreeMap::new();
            walk(self.root.path(), &mut out);
            out
        }
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn run(mut cmd: Command, code: i32) -> Output {
        let out = cmd.output().expect("run chela");
        assert_eq!(
            out.status.code(),
            Some(code),
            "{cmd:?}\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn stdout(out: &Output) -> String {
        String::from_utf8(out.stdout.clone()).unwrap()
    }

    fn canary(label: &str) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!("chela-canary-{label}-{nanos:x}-{}", std::process::id())
    }

    /// V10: an empty home is not ready, says what to do, and the command writes nothing.
    #[test]
    fn doctor_in_an_empty_home_is_not_ready_and_writes_nothing() {
        let s = Sandbox::new();
        let before = s.snapshot();
        let out = run(s.command(&["doctor"]), 1);
        assert_eq!(s.snapshot(), before, "doctor created or changed a file");
        let text = stdout(&out);
        assert!(
            out.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(text.starts_with("chela "), "{text}");
        assert!(
            text.contains(
                "config     $CHELA_HOME/config.json (not found, built-in defaults in use)"
            ),
            "{text}"
        );
        assert!(text.contains("\nproviders\n"), "{text}");
        for provider in ["anthropic", "codex", "grok", "openai"] {
            assert!(text.contains(&format!("  {provider}")), "{text}");
        }
        let next = text.lines().last().unwrap();
        assert!(next.starts_with("next: "), "{text}");
        assert!(
            next.starts_with("next: export ") && next.contains("_API_KEY"),
            "{next}"
        );
        assert!(text.contains("chela-tui not installed"), "{text}");
    }

    /// V10: the sibling check looks next to the running executable only: a copy of `chela`
    /// with a `chela-tui` file beside it reports the terminal UI as installed, and a
    /// `chela-tui` on `PATH` alone does not.
    #[test]
    fn doctor_finds_chela_tui_next_to_the_executable_and_nowhere_else() {
        let s = Sandbox::new();
        let on_path = s.root.path().join("on-path");
        fs::create_dir(&on_path).unwrap();
        fs::write(on_path.join("chela-tui"), "").unwrap();
        let mut cmd = s.command(&["doctor"]);
        cmd.env("PATH", &on_path);
        assert!(stdout(&run(cmd, 1)).contains("chela-tui not installed"));

        fs::write(s.root.path().join("bin/chela-tui"), "").unwrap();
        assert!(stdout(&run(s.command(&["doctor"]), 1)).contains("terminal   chela-tui installed"));
    }

    /// chela#458: the real hand-off. Only chat options, stdin and stdout a terminal, a
    /// `chela-tui` next to the executable: it gets the options after `--`. When it cannot be
    /// started the plain prompt starts with the same options.
    #[cfg(unix)]
    #[test]
    fn option_only_start_hands_the_options_to_the_sibling_ui() {
        let s = Sandbox::new();
        let tui = s.root.path().join("bin/chela-tui");
        let script = "#!/bin/sh\nprintf 'ui<%s>\\n' \"$*\"\n";
        super::exec_support::write_executable(&tui, script);
        let args = ["--model", "some/model", "--cwd", "does-not-exist"];
        let (code, stdout, stderr) = super::pty_run(&mut s.command(&args), false, true);
        assert_eq!(code, Some(0), "{stdout}\n{stderr}");
        assert_eq!(
            stdout, "ui<-- --model some/model --cwd does-not-exist>\n",
            "{stderr}"
        );

        set_mode(&tui, 0o600);
        let (code, stdout, stderr) = super::pty_run(&mut s.command(&args), false, true);
        let fallback =
            "chela: could not start chela-tui (permission denied); using the plain prompt\n";
        assert!(stderr.contains(fallback), "{stderr}");
        // chela#478: `--interactive --model some/model --cwd does-not-exist` ran, so the start
        // stops at the directory (exit 10). With the options dropped it is a plain
        // `--interactive`, which gets as far as the sign-in in this signed-out home (exit 3).
        assert_eq!(code, Some(10), "{stdout}\n{stderr}");
        let cause = "startup failed (exit code 10): [bad_cwd] --cwd does-not-exist";
        assert!(stderr.contains(cause), "{stderr}");
        assert!(!stdout.contains("ui<") && !stderr.contains("[provider_auth]"));
        // The control: the same fallback with no options is that plain `--interactive`.
        let (code, _, stderr) = super::pty_run(&mut s.command(&[]), false, true);
        assert_eq!(code, Some(3), "{stderr}");
        assert!(
            stderr.contains(fallback) && stderr.contains("[provider_auth]"),
            "{stderr}"
        );
    }

    /// V10: a signed-in provider for the configured model is ready, exit 0.
    #[test]
    fn doctor_is_ready_when_the_models_provider_is_signed_in() {
        let s = Sandbox::new();
        s.write("config.json", "{\"model\":\"chatgpt-codex/gpt-x\"}");
        s.device_auth("codex", "chela-canary-ready");
        let before = s.snapshot();
        let out = run(s.command(&["doctor"]), 0);
        assert_eq!(s.snapshot(), before);
        let text = stdout(&out);
        assert!(text.contains("(found)"), "{text}");
        assert!(
            text.contains("model      chatgpt-codex/gpt-x  -> provider codex"),
            "{text}"
        );
        assert!(
            text.contains("  codex      signed in (device_auth)"),
            "{text}"
        );
        assert!(text.ends_with("next: run chela\n"), "{text}");
        // The same home signed out of that provider: not ready, and the step is the login.
        let signed_out = Sandbox::new();
        signed_out.write("config.json", "{\"model\":\"chatgpt-codex/gpt-x\"}");
        let text = stdout(&run(signed_out.command(&["doctor"]), 1));
        assert!(text.ends_with("next: chela login codex\n"), "{text}");
    }

    /// chela#609: `doctor --json` says whether this binary can offer the approval channel,
    /// with the same exit code as `doctor`. A client reads `available` before it starts a
    /// session.
    #[test]
    fn doctor_json_reports_the_approval_channel() {
        let s = Sandbox::new();
        let out = run(s.command(&["doctor", "--json"]), 1);
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["ready"], false, "{report}");
        assert!(report["version"].is_string(), "{report}");
        assert_eq!(report["allow_set_model"], cfg!(unix), "{report}");
        assert_eq!(report["allow_chat_commands"], cfg!(unix), "{report}");
        assert_eq!(report["prompt_files"], cfg!(unix), "{report}");
        assert_eq!(report["orchestrate_no_commands"], true, "{report}");
        assert_eq!(report["orchestrate_sandbox"], true, "{report}");
        assert_eq!(report["approval_chat_default_sandbox"], true, "{report}");
        let channel = &report["approval_channel"];
        // Available without a reason, or unavailable with one. A test build is unsigned, so
        // macOS refuses it; Linux depends on the host's ptrace_scope.
        let available = channel["available"].as_bool().unwrap();
        assert_eq!(available, channel["reason"].is_null(), "{report}");
        if cfg!(target_os = "macos") {
            assert!(!available, "{report}");
        }
    }

    /// V10: a bad form is a one-line usage error, exit 2, and `--help` still wins.
    #[test]
    fn doctor_rejects_extra_arguments_and_help_wins() {
        let s = Sandbox::new();
        let out = run(s.command(&["doctor", "extra"]), 2);
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        assert_eq!(stderr, "chela: supported: `doctor [--json]`\n");
        // `doctor --help` is the doctor's own short help; `--help` elsewhere is unchanged.
        let help = stdout(&run(s.command(&["doctor", "--help"]), 0));
        assert!(
            help.starts_with("chela doctor:") && help.lines().count() <= 10,
            "{help}"
        );
        assert_eq!(stdout(&run(s.command(&["help", "doctor"]), 0)), help);
        assert!(stdout(&run(s.command(&["--help"]), 0)).contains("USAGE:"));
    }

    /// V11: no planted secret, in the environment or in any file the doctor reads, is printed;
    /// neither is the sandbox path. Covers a healthy config, a broken one and a broken store.
    #[test]
    fn doctor_never_prints_a_planted_secret() {
        let key = canary("env");
        let base = canary("base");
        let (oauth, codex, grok, cfg) = (
            canary("oauth"),
            canary("codex"),
            canary("grok"),
            canary("config"),
        );
        let secrets = [&key, &base, &oauth, &codex, &grok, &cfg];
        for variant in ["healthy", "broken-config", "broken-store"] {
            let s = Sandbox::new();
            s.write(
                "credentials.json",
                &if variant == "broken-store" {
                    format!("{{ not json {oauth}")
                } else {
                    format!(
                        "{{\"oauth\":{{\"accessToken\":\"{oauth}-a\",\"refreshToken\":\"{oauth}-r\",\"expiresAt\":{FUTURE}}}}}"
                    )
                },
            );
            s.device_auth("codex", &codex);
            s.device_auth("grok", &grok);
            s.write(
                "config.json",
                &if variant == "broken-config" {
                    format!("{{ \"model\": \"{cfg}\", ")
                } else {
                    format!("{{\"model\":\"claude-sonnet-5\",\"note\":\"{cfg}\"}}")
                },
            );
            let mut cmd = s.command(&["doctor"]);
            for name in KEY_ENVS {
                cmd.env(name, &key);
            }
            for name in BASE_ENVS {
                cmd.env(name, format!("http://127.0.0.1:9/{base}"));
            }
            let before = s.snapshot();
            let out = cmd.output().expect("run chela");
            assert!(
                matches!(out.status.code(), Some(0 | 1)),
                "{variant}: {:?}",
                out.status
            );
            assert_eq!(s.snapshot(), before, "{variant}: doctor wrote a file");
            let home = s.home.to_str().unwrap();
            for stream in [&out.stdout, &out.stderr] {
                let text = String::from_utf8_lossy(stream);
                for needle in secrets.iter().map(|secret| secret.as_str()).chain([home]) {
                    assert!(!text.contains(needle), "{variant}: doctor leaked {needle}");
                }
            }
            if variant == "broken-config" {
                let text = String::from_utf8_lossy(&out.stdout);
                assert!(text.contains("could not be loaded"), "{text}");
                assert_eq!(out.status.code(), Some(1));
            }
        }
    }

    /// M1: the default model's provider is signed out but another one is signed in: the
    /// next step says how to use the signed-in one, and how to sign in to the default.
    #[test]
    fn doctor_offers_the_signed_in_provider_when_the_default_models_is_signed_out() {
        let s = Sandbox::new();
        let mut cmd = s.command(&["doctor"]);
        cmd.env("ANTHROPIC_API_KEY", canary("m1"));
        let text = stdout(&run(cmd, 1));
        let next = text.lines().last().unwrap();
        assert!(next.contains("export OPENAI_API_KEY=<your key>"), "{next}");
        assert!(
            next.contains("signed in to (anthropic)") && next.contains("--model"),
            "{next}"
        );
    }

    /// M2: no usable HOME is reported as HOME, not as a config problem; no path or value shown.
    #[test]
    fn doctor_says_home_is_not_set_instead_of_blaming_the_config() {
        let s = Sandbox::new();
        let mut cmd = s.command(&["doctor"]);
        cmd.env_remove("HOME");
        let out = run(cmd, 1);
        let text = stdout(&out);
        assert!(
            text.contains("HOME is not set to an absolute path"),
            "{text}"
        );
        assert!(
            text.contains("next: set HOME to an absolute path"),
            "{text}"
        );
        assert!(!text.contains("fix or remove"), "{text}");
        let mut cmd = s.command(&["doctor"]);
        cmd.env("HOME", "relative/secret-dir");
        let text = stdout(&run(cmd, 1));
        assert!(
            text.contains("HOME is not set to an absolute path"),
            "{text}"
        );
        assert!(
            !text.contains("secret-dir") && !text.contains(s.home.to_str().unwrap()),
            "{text}"
        );
    }

    /// r439a L1 and round 2 M1: an opaque model value from the environment or the config is
    /// not echoed, whatever its shape; a normal model id still is.
    #[test]
    fn doctor_does_not_echo_an_opaque_model_string() {
        let s = Sandbox::new();
        let secret = canary("model");
        let hex = "0123456789abcdef0123456789abcdef01234567";
        for value in [
            format!("Bearer {secret}"),
            format!("Bearer-{hex}"),
            format!("sk-{}", &hex[..16]),
            hex.to_string(),
            secret.clone(),
            format!("gpt-{hex}"),
        ] {
            let mut cmd = s.command(&["doctor"]);
            cmd.env("CHELA_MODEL", &value);
            let out = run(cmd, 1);
            let text = format!("{}{}", stdout(&out), String::from_utf8_lossy(&out.stderr));
            assert!(
                !text.contains(&value) && !text.contains(hex),
                "{value}: {text}"
            );
            assert!(text.contains("model      (custom)  -> provider"), "{text}");
        }
        for model in ["claude-sonnet-5", "claude-opus-4-1-20250805"] {
            let mut cmd = s.command(&["doctor"]);
            cmd.env("CHELA_MODEL", model);
            let text = stdout(&run(cmd, 1));
            assert!(
                text.contains(&format!("model      {model}  -> provider anthropic")),
                "{text}"
            );
        }
    }
}

// ---- chela#541 (b), (c): provider keys from the environment are known secrets ----

mod env_secrets {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    const LINE: &str = "[chela] secrets from the environment: ";

    /// A value of 20 bytes or more in no shape the pattern scrubbers know.
    fn key(tag: &str) -> String {
        format!("zq{tag}{:x}Q7mW3rT9pL2vX8nBk", std::process::id())
    }

    fn dirs() -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap();
        for dir in ["home", "ws", "tmp"] {
            std::fs::create_dir(path.join(dir)).unwrap();
        }
        (root, path)
    }

    /// `chela` in `root/ws`, its home beside it; the provider is `base`.
    fn command(root: &Path, args: &[&str], base: &str) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
        cmd.args(args)
            .current_dir(root.join("ws"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", root.join("home"))
            .env("CHELA_HOME", root.join("home/.chela"))
            .env("TMPDIR", root.join("tmp"))
            .env("CHELA_MODEL", "claude-opus-5")
            .env("ANTHROPIC_BASE_URL", base);
        cmd
    }

    fn both(out: &Output) -> String {
        let (o, e) = (&out.stdout, &out.stderr);
        format!(
            "{}{}",
            String::from_utf8_lossy(o),
            String::from_utf8_lossy(e)
        )
    }

    /// (b): a text chat names, sorted and once, the variables whose values it registered; a
    /// short placeholder value is not one. No value is printed.
    #[cfg(unix)]
    #[test]
    fn a_text_chat_names_the_environment_secrets() {
        let (_root, root) = dirs();
        let args = ["--interactive", "--output-format", "text"];
        let (a, b) = (key("a"), key("b"));
        let mut cmd = command(&root, &args, "http://127.0.0.1:9");
        cmd.env("OPENAI_API_KEY", &b)
            .env("ANTHROPIC_API_KEY", &a)
            .env("DEEPSEEK_API_KEY", "not-needed");
        let (code, stdout, stderr) = super::with_pty(cmd, false);
        assert_eq!(code, Some(0), "{stdout}\n{stderr}");
        let want = format!("{LINE}ANTHROPIC_API_KEY, OPENAI_API_KEY (masked in output)\n");
        assert_eq!(stderr.matches(LINE).count(), 1, "{stderr}");
        assert!(stderr.contains(&want), "{stderr}");
        for value in [&a, &b] {
            assert!(!stdout.contains(value.as_str()) && !stderr.contains(value.as_str()));
        }
        // Nothing registered: no line.
        let mut cmd = command(&root, &args, "http://127.0.0.1:9");
        cmd.env("ANTHROPIC_API_KEY", "lm-studio");
        let (code, stdout, stderr) = super::with_pty(cmd, false);
        assert_eq!(code, Some(0), "{stdout}\n{stderr}");
        assert!(!stdout.contains(LINE) && !stderr.contains(LINE), "{stderr}");
    }

    /// (b): a variable name is printed as one clean line: an ESC, a newline, a CR or a bidi
    /// override in it never reaches the terminal, and a name that holds another registered
    /// value shows it masked. A lower-case name is shown as it is set, not as the kernel
    /// compares it.
    #[cfg(unix)]
    #[test]
    fn a_name_with_a_control_byte_is_cleaned() {
        let (_root, root) = dirs();
        let args = ["--interactive", "--output-format", "text"];
        let mut cmd = command(&root, &args, "http://127.0.0.1:9");
        let (a, c, f, g, h, i) = (key("a"), key("c"), key("f"), key("g"), key("h"), key("i"));
        cmd.env("ANTHROPIC_API_KEY", &a)
            .env("ANTHROPIC_\u{1b}[2J_API_KEY", &c)
            .env("anthropic_lower_api_key", &f)
            .env("ANTHROPIC_NL\nBREAK_API_KEY", &g)
            .env("ANTHROPIC_CR\rOVER_API_KEY", &h)
            .env("ANTHROPIC_BIDI\u{202e}_API_KEY", &i)
            .env(format!("ANTHROPIC_{a}_API_KEY"), key("j"));
        let (code, stdout, stderr) = super::with_pty(cmd, false);
        assert_eq!(code, Some(0), "{stdout}\n{stderr}");
        assert_eq!(stderr.matches(LINE).count(), 1, "{stderr:?}");
        let line = stderr.lines().find(|l| l.starts_with(LINE)).expect(&stderr);
        for bad in ['\u{1b}', '\r', '\u{202e}'] {
            assert!(!line.contains(bad), "{line:?}");
        }
        assert!(line.contains("_API_KEY, "), "{line:?}");
        assert!(line.contains("ANTHROPIC_[REDACTED:"), "{line:?}");
        assert!(
            !stderr.lines().any(|l| l.starts_with("BREAK_")),
            "{stderr:?}"
        );
        assert!(
            line.ends_with(", anthropic_lower_api_key (masked in output)"),
            "{line:?}"
        );
        for value in [&a, &c, &f, &g, &h, &i, &key("j")] {
            assert!(!stderr.contains(value.as_str()), "{stderr:?}");
        }
    }

    /// (b): `-p` and a stream-json chat do not print the line.
    #[test]
    fn one_shot_and_stream_json_do_not_name_them() {
        let (_root, root) = dirs();
        for args in [
            &["-p", "hi"][..],
            &["-p", "hi", "--output-format", "stream-json"],
            &["--interactive", "--output-format", "stream-json"],
        ] {
            let mut cmd = command(&root, args, "http://127.0.0.1:9");
            let out = cmd.env("ANTHROPIC_API_KEY", key("d")).output().unwrap();
            let text = both(&out);
            assert!(!text.contains(LINE), "{args:?}: {text}");
            assert!(!text.contains(&key("d")), "{args:?}: {text}");
        }
    }

    /// A provider that answers every request with HTTP 400 whose message quotes `echo`.
    fn echoing_provider(echo: &str) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let url = format!("http://{}", listener.local_addr().unwrap());
        let message = format!("invalid credential {echo} for this endpoint");
        let error = serde_json::json!({"type": "invalid_request_error", "message": message});
        let body = serde_json::json!({"type": "error", "error": error}).to_string();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(300)));
                while matches!(stream.read(&mut [0u8; 8192]), Ok(n) if n > 0) {}
                let head = format!(
                    "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(format!("{head}{body}").as_bytes());
            }
        });
        url
    }

    /// (c): a `secrets.yaml` that fails to load does not stop the environment key from being
    /// a known secret: the provider's echo of it is masked.
    #[test]
    fn a_broken_secrets_file_still_masks_the_environment_key() {
        let (_root, root) = dirs();
        let config = root.join("home/.config/chela");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(config.join("secrets.yaml"), "sources: [unsupported\n").unwrap();
        let secret = key("e");
        let provider = echoing_provider(&secret);
        let mut cmd = command(&root, &["-p", "hi"], &provider);
        let out = cmd.env("ANTHROPIC_API_KEY", &secret).output().unwrap();
        let text = both(&out);
        assert!(text.contains("invalid credential "), "{text}");
        assert!(!text.contains(&secret), "{text}");
        assert!(text.contains("credential [REDACTED:"), "{text}");
    }
}
