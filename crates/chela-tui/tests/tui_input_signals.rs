//! Early typing before the first frame and SIGTSTP/SIGCONT in chela-tui.
#![cfg(unix)]

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const LIMIT: Duration = Duration::from_secs(20);

/// chela#815: the start's question about sign-ins is answered, so the fake stands for the session.
const CONFIGURED: &str =
    r#"[ "$1" = models ] && echo '{"schema":1,"decision":{"kind":"configured"}}' && exit 0"#;

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + LIMIT;
    while !done() {
        assert!(Instant::now() < end, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

struct Tui {
    child: Child,
    dir: PathBuf,
    master: Option<OwnedFd>,
    seen: Arc<Mutex<Vec<u8>>>,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

impl Tui {
    fn spawn(tag: &str, args: &[&str]) -> Self {
        let program = env!("CARGO_BIN_EXE_chela-tui");
        Self::spawn_program(tag, program, args)
    }

    fn spawn_program(tag: &str, program: &str, args: &[&str]) -> Self {
        Self::spawn_with_stdout(tag, program, args, None)
    }

    fn spawn_with_stdout(
        tag: &str,
        program: &str,
        args: &[&str],
        stdout: Option<&OwnedFd>,
    ) -> Self {
        let dir = std::env::temp_dir().join(format!("chela-tui-is-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["work", "home", "tmp"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let fake = dir.join("chela");
        let script = format!(
            "#!/bin/sh\n{CONFIGURED}\necho $$ > '{}/pid'\nwhile IFS= read -r line; do printf '%s\\n' \"$line\" >> '{}/lines'; done\n",
            dir.display(),
            dir.display()
        );
        exec_support::write_executable(&fake, script);
        let (master, slave) = pty();
        let child = {
            let mut cmd = Command::new(program);
            let output = stdout.unwrap_or(&slave);
            cmd.args(args)
                .current_dir(dir.join("work"))
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", dir.join("home"))
                .env("TMPDIR", dir.join("tmp"))
                .env("CHELA_HOME", dir.join("home/chelahome"))
                .env("CHELA_BIN", &fake)
                .env("TERM", "xterm-256color")
                .env("LANG", "en_US.UTF-8")
                .stdin(Stdio::from(slave.try_clone().unwrap()))
                .stdout(Stdio::from(output.try_clone().unwrap()))
                .stderr(Stdio::from(slave.try_clone().unwrap()));
            // SAFETY: only async-signal-safe calls between fork and exec.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            cmd.spawn().unwrap()
        };
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (fd, into, stopped) = (master.as_raw_fd(), seen.clone(), stop.clone());
        let reader = std::thread::spawn(move || answer(fd, &into, &stopped));
        drop(slave);
        Tui {
            child,
            dir,
            master: Some(master),
            seen,
            stop,
            reader: Some(reader),
        }
    }

    fn send(&self, bytes: &[u8]) {
        let fd = self.master.as_ref().unwrap().as_raw_fd();
        let mut at = 0;
        while at < bytes.len() {
            // SAFETY: the slice is live for the call.
            let n = unsafe { libc::write(fd, bytes[at..].as_ptr().cast(), bytes.len() - at) };
            assert!(n > 0);
            at += n as usize;
        }
    }

    fn written(&self) -> String {
        String::from_utf8_lossy(&self.seen.lock().unwrap()).into_owned()
    }

    fn wrote(&self, text: &str) -> bool {
        self.written().contains(text)
    }

    fn lines(&self) -> String {
        std::fs::read_to_string(self.dir.join("lines")).unwrap_or_default()
    }

    fn pid(&self, file: &str) -> i32 {
        let path = self.dir.join(file);
        until(file, || path.exists());
        std::fs::read_to_string(path)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    fn stop_reading(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.reader.take().map(JoinHandle::join);
    }

    fn exit(&mut self) {
        let end = Instant::now() + Duration::from_secs(3);
        while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

impl Drop for Tui {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.reader.take().map(JoinHandle::join);
        self.master = None;
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn pty() -> (OwnedFd, OwnedFd) {
    let (mut master, mut slave) = (0, 0);
    let mut size = libc::winsize {
        ws_row: 30,
        ws_col: 100,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: the two fds are written by the call and owned from here.
    unsafe {
        let none = std::ptr::null_mut();
        let made = libc::openpty(&mut master, &mut slave, none, none.cast(), &raw mut size);
        assert_eq!(made, 0, "openpty");
        libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC);
        (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave))
    }
}

fn answer(fd: i32, seen: &Mutex<Vec<u8>>, stop: &AtomicBool) {
    // SAFETY: the fd stays open until this thread was joined; ManuallyDrop leaves it open.
    let mut pty = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(fd) });
    let mut buf = [0u8; 4096];
    let mut tail = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let mut ready = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one live pollfd.
        if unsafe { libc::poll(&mut ready, 1, 20) } <= 0 {
            continue;
        }
        let Ok(n @ 1..) = pty.read(&mut buf) else {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        };
        seen.lock().unwrap().extend_from_slice(&buf[..n]);
        tail.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&tail).into_owned();
        for (ask, reply) in [("\x1b[6n", "\x1b[1;1R"), ("\x1b[c", "\x1b[?1u\x1b[?1;2c")] {
            for _ in text.matches(ask) {
                let _ = pty.write_all(reply.as_bytes());
            }
        }
        let keep = text.rfind('\x1b').filter(|at| text.len() - at < 4);
        tail = keep.map_or_else(Vec::new, |at| text.as_bytes()[at..].to_vec());
    }
}

fn line_mode(fd: i32) -> bool {
    // SAFETY: a zeroed termios is filled by the call.
    let mut now: libc::termios = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::tcgetattr(fd, &mut now) }, 0);
    now.c_lflag & (libc::ICANON | libc::ECHO) == (libc::ICANON | libc::ECHO)
}

fn raw_mode(fd: i32) -> bool {
    // SAFETY: a zeroed termios is filled by the call.
    let mut now: libc::termios = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::tcgetattr(fd, &mut now) }, 0);
    now.c_lflag & libc::ICANON == 0
}

#[cfg(target_os = "macos")]
#[test]
fn replay_draws_and_accepts_ctrl_c_with_unusual_stdin() {
    for input in ["/dev/null", "/dev/tty"] {
        let program = env!("CARGO_BIN_EXE_chela-tui");
        let start = "printf '\\n' > replay.jsonl; exec \"$1\" --replay replay.jsonl < \"$2\"";
        let mut tui = Tui::spawn_program(
            input.rsplit('/').next().unwrap(),
            "/bin/sh",
            &["-c", start, "sh", program, input],
        );
        until(input, || tui.wrote("replay finished"));
        let cpu = || {
            let out = Command::new("/bin/ps")
                .args(["-o", "time=", "-p", &tui.child.id().to_string()])
                .output()
                .unwrap();
            let text = std::str::from_utf8(&out.stdout).unwrap().trim();
            let (minutes, seconds) = text.split_once(':').unwrap();
            minutes.parse::<f64>().unwrap() * 60.0 + seconds.parse::<f64>().unwrap()
        };
        let before = cpu();
        std::thread::sleep(Duration::from_secs(2));
        assert!(cpu() - before < 1.0, "{input}: replay spun while idle");
        tui.send(b"\x03");
        until("ctrl+c exits replay", || {
            tui.child.try_wait().unwrap().is_some_and(|s| {
                assert!(s.success(), "{input}: {s}");
                true
            })
        });
    }
}

#[cfg(target_os = "macos")]
#[test]
fn replay_leaves_a_second_terminal_out_of_raw_mode() {
    let (_master, slave) = pty();
    let program = env!("CARGO_BIN_EXE_chela-tui");
    let start = "printf '\\n' > replay.jsonl; exec \"$1\" --replay replay.jsonl < /dev/tty";
    let tui = Tui::spawn_with_stdout(
        "split-tty",
        "/bin/sh",
        &["-c", start, "sh", program],
        Some(&slave),
    );
    let input = tui.master.as_ref().unwrap().as_raw_fd();
    // The cursor query goes to stdout, so its reply will not reach the input tty.
    until("one terminal goes raw", || {
        raw_mode(input) || raw_mode(slave.as_raw_fd())
    });
    assert!(line_mode(slave.as_raw_fd()), "stdout's terminal went raw");
}

#[test]
fn early_typed_line_with_enter_is_sent_once_and_not_left_as_a_draft() {
    let tui = Tui::spawn("early", &["--no-answer-approvals"]);
    tui.send(b"hello\r");
    until("the line sent", || tui.lines() == "hello\n");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(tui.lines(), "hello\n", "the early line was sent twice");
    let screen = tui.written();
    assert!(!screen.ends_with("hello"), "the text stayed in the box");
}

#[test]
fn early_paste_with_line_breaks_is_sent_once_not_line_by_line() {
    let tui = Tui::spawn("early-paste", &["--no-answer-approvals"]);
    tui.send(b"\x1b[200~one\ntwo\x1b[201~\r");
    until("the pasted line sent", || !tui.lines().is_empty());
    std::thread::sleep(Duration::from_millis(300));
    let lines = tui.lines();
    assert_eq!(lines.lines().count(), 1, "{lines:?}");
    assert!(lines.contains("one") && lines.contains("two"), "{lines:?}");
}

fn state(pid: i32) -> String {
    let out = Command::new("/bin/ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn tstp_restores_the_terminal_really_stops_and_cont_resumes_and_redraws() {
    let mut tui = Tui::spawn("stop", &["--no-answer-approvals"]);
    until("the first frame", || tui.wrote("ctrl+c quit"));
    let session = tui.pid("pid");
    let seen_at_stop = tui.written().len();
    // SAFETY: our own child.
    assert_eq!(
        unsafe { libc::kill(tui.child.id() as i32, libc::SIGTSTP) },
        0
    );
    let mut status = 0;
    let pid = tui.child.id() as i32;
    until("the process stopped", || {
        // SAFETY: our own child, not yet reaped.
        let got = unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED | libc::WNOHANG) };
        got == pid && libc::WIFSTOPPED(status)
    });
    let fd = tui.master.as_ref().unwrap().as_raw_fd();
    until("line mode on stop", || line_mode(fd));
    let stopped_out = tui.written();
    let after_stop = &stopped_out[seen_at_stop..];
    for off in ["\x1b[?2004l", "\x1b[<1u", "\x1b[?25h"] {
        assert!(after_stop.contains(off), "missing {off:?}: {after_stop:?}");
    }
    let child_state = state(session);
    assert!(
        child_state.starts_with('T'),
        "the session child should stop too: {child_state:?}"
    );
    let seen_at_cont = tui.written().len();
    // SAFETY: our own child.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGCONT) }, 0);
    until("raw mode after cont", || raw_mode(fd));
    until("bracketed paste after cont", || {
        tui.written()[seen_at_cont..].contains("\x1b[?2004h")
    });
    until("the box redrawn", || {
        tui.written()[seen_at_cont..].contains("enter send")
    });
    until("the child continued", || !state(session).starts_with('T'));
    tui.send(b"hello\r");
    until("the line sent after cont", || tui.lines() == "hello\n");
    tui.send(b"\x03");
    tui.exit();
    tui.stop_reading();
}

/// A CONT right behind the TSTP ends the stop, also when the stop has not happened yet.
#[test]
fn a_cont_right_after_tstp_leaves_the_program_running() {
    cont_after_tstp(&Tui::spawn("cont", &["--no-answer-approvals"]));
    // A parent that ignores CONT: the kernel still resumes the program with it.
    let start = "trap '' CONT; exec \"$0\" --no-answer-approvals";
    let program = env!("CARGO_BIN_EXE_chela-tui");
    let args = ["-c", start, program];
    cont_after_tstp(&Tui::spawn_program("cont-ign", "/bin/sh", &args));
}

fn cont_after_tstp(tui: &Tui) {
    until("the first frame", || tui.wrote("ctrl+c quit"));
    let (session, pid) = (tui.pid("pid"), tui.child.id() as i32);
    for _ in 0..5 {
        // SAFETY: our own child.
        unsafe {
            assert_eq!(libc::kill(pid, libc::SIGTSTP), 0);
            assert_eq!(libc::kill(pid, libc::SIGCONT), 0);
        }
        std::thread::sleep(Duration::from_millis(200));
        assert!(!state(pid).starts_with('T'), "{}", state(pid));
        assert!(!state(session).starts_with('T'), "{}", state(session));
    }
    tui.send(b"hello\r");
    until("the line sent", || tui.lines() == "hello\n");
}

/// A shell's job: its pid and the pid of the session it started.
fn job_in_a_shell(tag: &str) -> (Tui, i32, i32) {
    let shell = Tui::spawn_program(tag, "/bin/bash", &["--norc", "--noprofile", "-i"]);
    let program = env!("CARGO_BIN_EXE_chela-tui");
    let start = format!("'{program}' --no-answer-approvals\r");
    shell.send(start.as_bytes());
    until("the first frame", || shell.wrote("ctrl+c quit"));
    let session = shell.pid("pid");
    let out = Command::new("/bin/ps")
        .args(["-o", "ppid=", "-p", &session.to_string()])
        .output()
        .unwrap();
    let pid = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
    // SAFETY: the job of our own shell.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTSTP) }, 0);
    until("the job stopped", || state(pid).starts_with('T'));
    until("the shell reports it", || shell.wrote("Stopped"));
    (shell, pid, session)
}

/// `bg` leaves the job stopped, because it needs the terminal, and `fg` brings it back.
#[test]
fn a_job_sent_to_the_background_stops_again_and_fg_resumes_it() {
    let (shell, pid, session) = job_in_a_shell("bg");
    shell.send(b"bg\r");
    until("the shell continued it", || shell.wrote("&"));
    std::thread::sleep(Duration::from_millis(300));
    until("the job stopped again", || state(pid).starts_with('T'));
    shell.send(b"echo $((40+2))x\r");
    until("the shell works", || shell.wrote("42x"));
    let seen = shell.written().len();
    shell.send(b"fg\r");
    until("the box redrawn", || {
        shell.written()[seen..].contains("enter send")
    });
    until("the session continued", || !state(session).starts_with('T'));
    shell.send(b"hello\r");
    until("the line sent after fg", || shell.lines() == "hello\n");
}

/// A TERM or HUP sent to a stopped job ends it and its session on the CONT, drawing nothing
/// on the terminal that the shell has then.
#[test]
fn a_stopped_job_ends_by_a_signal_once_it_is_continued() {
    for (tag, signal) in [("term", libc::SIGTERM), ("hup", libc::SIGHUP)] {
        let (shell, pid, session) = job_in_a_shell(tag);
        let before = shell.written().len();
        // SAFETY: the job of our own shell.
        unsafe {
            assert_eq!(libc::kill(pid, signal), 0);
            assert_eq!(libc::kill(pid, libc::SIGCONT), 0);
        }
        let gone = |pid| state(pid).is_empty() || state(pid).starts_with('Z');
        until("the job ended", || gone(pid));
        until("the session ended", || gone(session));
        std::thread::sleep(Duration::from_millis(100));
        let written = shell.written();
        let after = &written[before..];
        for bad in [
            "enter send",
            "\x1b[?2004l",
            "\x1b[<1u",
            "\x1b[?25h",
            "\x1b[?2004h",
        ] {
            assert!(
                !after.contains(bad),
                "{tag}: drew on the shell's terminal: {bad:?} in {after:?}"
            );
        }
        shell.send(b"echo $((40+2))x\r");
        until("the shell works", || shell.wrote("42x"));
    }
}

/// A stopped job that gets TERM and then `fg` ends the normal way, restoring the terminal.
#[test]
fn a_stopped_job_ended_by_a_signal_after_fg_keeps_the_normal_end() {
    let (shell, pid, session) = job_in_a_shell("fg-term");
    let before = shell.written().len();
    // SAFETY: the job of our own shell.
    unsafe { assert_eq!(libc::kill(pid, libc::SIGTERM), 0) };
    shell.send(b"fg\r");
    let gone = |pid| state(pid).is_empty() || state(pid).starts_with('Z');
    until("the job ended", || gone(pid));
    until("the session ended", || gone(session));
    let restored = |needle: &str| shell.written()[before..].contains(needle);
    until("bracketed paste off", || restored("\x1b[?2004l"));
    until("cursor shape reset", || restored("\x1b[<1u"));
}

/// The shared fake-script writer (one source file, see `test-support/`).
#[allow(dead_code)]
mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
