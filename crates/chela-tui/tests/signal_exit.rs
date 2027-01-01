//! #619: TERM or HUP to chela-tui kills and reaps its children (the session's chela and the one
//! the work panel reads from) and puts the terminal back. chela-tui runs on a pty of its own with
//! a fake `chela`; only that process and the fakes it started are ever signalled.
#![cfg(unix)]

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Far longer than any wait here takes; reached only when something is wrong.
const LIMIT: Duration = Duration::from_secs(20);

/// One pty and its spawn at a time, so no other test's child is born holding a master.
static SPAWN: Mutex<()> = Mutex::new(());

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + LIMIT;
    while !done() {
        assert!(Instant::now() < end, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 sends nothing.
    unsafe { libc::kill(pid, 0) == 0 }
}

struct Tui {
    child: Child,
    dir: PathBuf,
    master: Option<OwnedFd>,
    slave: OwnedFd,
    /// Everything chela-tui wrote, and when it last did.
    seen: Arc<Mutex<(Vec<u8>, Instant)>>,
    stop: Arc<AtomicBool>,
    resize_on_query: Arc<Mutex<Option<(u16, PathBuf)>>>,
    reader: Option<JoinHandle<()>>,
}

#[test]
fn double_interrupt_lists_queue_and_draft_on_stderr() {
    let program = PathBuf::from(env!("CARGO_BIN_EXE_chela-tui"));
    let mut tui = Tui::start_configured(
        program,
        "unsent",
        false,
        &["--no-answer-approvals"],
        |cmd, dir| {
            let fake = dir.join("chela");
            exec_support::write_executable(
                &fake,
                concat!(
                    "#!/bin/sh\n",
                    "echo '{\"type\":\"process_start\",\"input_events\":true}'\n",
                    "echo '{\"type\":\"turn_start\",\"turn\":1}'\n",
                    "exec sleep 30\n",
                ),
            );
            cmd.stderr(std::fs::File::create(dir.join("stderr")).unwrap());
        },
    );
    until("busy footer", || tui.wrote("ctrl+c×2 quit"));
    tui.send(b"queued line\r");
    tui.send(b"\x03");
    until("first interrupt", || tui.wrote("again within 2 s"));
    tui.send(b"draft line\x03");
    tui.exit();
    tui.assert_line_mode();
    let out = std::fs::read_to_string(tui.dir.join("stderr")).unwrap();
    assert!(out.contains("not run (quit): queued line"));
    assert!(out.contains("not sent: draft line"));
}

impl Tui {
    /// chela-tui over a fake chela that neither reads its input nor ends by itself.
    fn start(tag: &str, ignore_hup: bool) -> Self {
        Self::start_with(tag, ignore_hup, &[])
    }

    /// With `args`. The fake that has the approval channel is `wired`, and refuses it when the
    /// arguments say `refuse`.
    fn start_with(tag: &str, ignore_hup: bool, args: &[&str]) -> Self {
        let program = PathBuf::from(env!("CARGO_BIN_EXE_chela-tui"));
        let plain = !args.contains(&"--answer-approvals");
        let extra = plain.then_some("--no-answer-approvals");
        let args: Vec<_> = extra.into_iter().chain(args.iter().copied()).collect();
        Self::start_program(program, tag, ignore_hup, &args)
    }

    fn start_program(program: PathBuf, tag: &str, ignore_hup: bool, args: &[&str]) -> Self {
        Self::start_configured(program, tag, ignore_hup, args, |_, _| {})
    }

    fn start_configured(
        program: PathBuf,
        tag: &str,
        ignore_hup: bool,
        args: &[&str],
        configure: impl FnOnce(&mut Command, &std::path::Path),
    ) -> Self {
        let tui = Self::spawn_configured(program, tag, ignore_hup, args, configure);
        until("the first frame", || tui.wrote("ctrl+c"));
        tui
    }

    fn spawn_configured(
        program: PathBuf,
        tag: &str,
        ignore_hup: bool,
        args: &[&str],
        configure: impl FnOnce(&mut Command, &std::path::Path),
    ) -> Self {
        let dir = std::env::temp_dir().join(format!("chela-tui-sig-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("work")).unwrap();
        std::fs::create_dir(dir.join("user-home")).unwrap();
        std::fs::create_dir(dir.join("tmp")).unwrap();
        let fake = dir.join("chela");
        let at = dir.display();
        std::fs::write(dir.join("batch.sh"), BATCH).unwrap();
        // `exec`: the pid written is the process that stays. HUP is ignored by the fake, so
        // only chela-tui can end it when the terminal goes.
        exec_support::write_executable(
            &fake,
            format!(
                "#!/bin/sh\ntrap '' HUP\nrole=session\n\
                 case \"$*\" in *stubborn) trap \"echo term >> '{at}'/terms\" TERM;; esac\n\
                 [ \"$1\" = tasks ] && role=panel\n\
                 case \"$*\" in *--approval-channel*refuse) echo 'chela: --approval-channel refused: test refusal' >&2; exit 10;; *--approval-channel*) role=wired;; esac\n\
                 ulimit -Hc > '{at}'/$role.core\n\
                 echo $$ > '{at}'/$role.new\nmv '{at}'/$role.new '{at}'/$role.pid\n\
                 [ \"$2\" = list ] && [ -e '{at}'/tasks ] && exec cat '{at}'/tasks\n\
                 case \"$*\" in *resize-rows*) while [ ! -e ../row ]; do sleep 0.02; done; cat ../row;; esac\n\
                 case \"$*\" in *batch-*) . ../batch.sh;; esac\n\
                 case \"$*\" in *polite) while read -r _; do :; done; sleep 0.1; echo > '{at}'/freed; exit 0;; esac\n\
                 case \"$*\" in *stderr-reply*) echo '{{\"type\":\"process_start\",\"input_events\":true}}'; printf '[proactive] armed ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\\n' >&2; while read -r _; do :; done; echo '{{\"type\":\"process_end\",\"exit_code\":0}}'; exit 0;; esac\n\
                 case \"$*\" in *stubborn) while :; do sleep 0.05; done;; esac\n\
                 exec sleep 60\n"
            ),
        );
        let _one = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
        let (master, slave) = pty();
        let end = || Stdio::from(slave.try_clone().unwrap());
        let mut cmd = Command::new(program);
        cmd.args(args)
            .current_dir(dir.join("work"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", dir.join("user-home"))
            .env("TMPDIR", dir.join("tmp"))
            .env("CHELA_HOME", dir.join("home"))
            .env("CHELA_BIN", &fake)
            .env("TERM", "xterm-256color")
            .env("LANG", "en_US.UTF-8")
            .stdin(end())
            .stdout(end())
            .stderr(end());
        configure(&mut cmd, &dir);
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            cmd.pre_exec(move || {
                if ignore_hup {
                    libc::signal(libc::SIGHUP, libc::SIG_IGN);
                }
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn().unwrap();
        let seen = Arc::new(Mutex::new((Vec::new(), Instant::now())));
        let stop = Arc::new(AtomicBool::new(false));
        let (fd, into, stopped) = (master.as_raw_fd(), seen.clone(), stop.clone());
        let resize_on_query = Arc::new(Mutex::new(None));
        let resize = resize_on_query.clone();
        let reader = std::thread::spawn(move || answer(fd, &into, &stopped, &resize));
        Tui {
            child,
            dir,
            master: Some(master),
            slave,
            seen,
            stop,
            resize_on_query,
            reader: Some(reader),
        }
    }

    fn wrote(&self, text: &str) -> bool {
        let seen = self.seen.lock().unwrap();
        String::from_utf8_lossy(&seen.0).contains(text)
    }

    /// `wrote`, also for a word that a row ended in: the escape codes between are left out.
    #[cfg(target_os = "macos")]
    fn wrote_wrapped(&self, text: &str) -> bool {
        let seen = self.seen.lock().unwrap();
        let all = String::from_utf8_lossy(&seen.0).into_owned();
        let mut plain = String::new();
        for (i, part) in all.split("\x1b[").enumerate() {
            let end = part
                .find(|c: char| c.is_ascii_alphabetic())
                .map_or(0, |at| at + 1);
            plain.push_str(if i == 0 { part } else { &part[end..] });
        }
        plain.replace(['\r', '\n'], "").contains(text)
    }

    fn send(&self, bytes: &[u8]) {
        let fd = self.master.as_ref().unwrap().as_raw_fd();
        let mut at = 0;
        while at < bytes.len() {
            // SAFETY: the slice is live for the call.
            let n = unsafe { libc::write(fd, bytes[at..].as_ptr().cast(), bytes.len() - at) };
            assert!(n > 0, "write to the pty");
            at += n as usize;
        }
    }

    fn pid(&self, role: &str) -> i32 {
        let path = self.dir.join(format!("{role}.pid"));
        until(role, || path.exists());
        std::fs::read_to_string(path)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    /// Opens the work panel on the Tasks tab and gives the pid of the chela it reads from.
    fn read_tasks(&self) -> i32 {
        self.send(b"\x14");
        until("the panel", || self.wrote("Agents"));
        self.send(b"3");
        self.pid("panel")
    }

    fn signal(&self, signal: i32) {
        // SAFETY: the pid is of our own child, not yet waited for.
        assert_eq!(unsafe { libc::kill(self.child.id() as i32, signal) }, 0);
    }

    fn stop_reading(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.reader.take().map(JoinHandle::join);
    }

    fn read_again(&mut self) {
        self.stop.store(false, Ordering::Relaxed);
        let fd = self.master.as_ref().unwrap().as_raw_fd();
        let (into, stop) = (self.seen.clone(), self.stop.clone());
        let resize = self.resize_on_query.clone();
        self.reader = Some(std::thread::spawn(move || {
            answer(fd, &into, &stop, &resize)
        }));
    }

    fn takes_output(&self) -> bool {
        let mut slave = libc::pollfd {
            fd: self.slave.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: one live pollfd.
        unsafe { libc::poll(&mut slave, 1, 0) == 1 }
    }

    /// Every frame writes the cursor, so the pty soon takes no more. Full for a while: the
    /// loop, which draws every 15 ms, stands in its write.
    fn wait_until_full(&self) {
        let mut since = Instant::now();
        until("the terminal to fill", || {
            if self.takes_output() {
                since = Instant::now();
            }
            since.elapsed() > Duration::from_millis(300)
        });
    }

    /// The terminal goes away: the reader stops and the only master is closed.
    fn hang_up(&mut self) {
        self.stop_reading();
        self.master = None;
    }

    fn exit(&mut self) -> ExitStatus {
        let mut status = None;
        until("chela-tui to exit", || {
            status = self.child.try_wait().unwrap();
            status.is_some()
        });
        status.unwrap()
    }

    fn assert_line_mode(&self) {
        // SAFETY: a zeroed termios is filled by the call.
        let mut now: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(self.master.as_ref().unwrap().as_raw_fd(), &mut now) },
            0
        );
        let line = libc::ICANON | libc::ECHO;
        assert_eq!(now.c_lflag & line, line, "raw mode was left on");
    }

    /// The terminal is as it was: line mode and echo, and what was switched on is off.
    fn assert_restored(&self) {
        self.assert_line_mode();
        for off in ["\x1b[?2004l", "\x1b[<1u"] {
            until(off, || self.wrote(off));
        }
    }
}

impl Drop for Tui {
    fn drop(&mut self) {
        let running = matches!(self.child.try_wait(), Ok(None));
        if running {
            let _ = self.child.kill();
        }
        self.hang_up(); // first: a process may not end while its terminal holds output
        if running {
            let _ = self.child.wait();
        }
        for role in ["session", "panel", "wired"] {
            let pid = std::fs::read_to_string(self.dir.join(format!("{role}.pid")));
            if let Some(pid) = pid.ok().and_then(|pid| pid.trim().parse().ok()) {
                if alive(pid) {
                    // SAFETY: a fake this test started through chela-tui.
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                }
            }
        }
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

/// Reads what chela-tui writes and answers what it asks of a terminal.
fn answer(
    fd: i32,
    seen: &Mutex<(Vec<u8>, Instant)>,
    stop: &AtomicBool,
    resize: &Mutex<Option<(u16, PathBuf)>>,
) {
    // SAFETY: the fd stays open until this thread was joined; `ManuallyDrop` leaves it open.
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
        {
            let mut seen = seen.lock().unwrap();
            seen.0.extend_from_slice(&buf[..n]);
            seen.1 = Instant::now();
        }
        tail.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&tail).into_owned();
        for (ask, reply) in [("\x1b[6n", "\x1b[1;1R"), ("\x1b[c", "\x1b[?1u\x1b[?1;2c")] {
            for _ in text.matches(ask) {
                if let Some((cols, row)) = (ask == "\x1b[6n")
                    .then(|| resize.lock().unwrap().take())
                    .flatten()
                {
                    resize_pty(fd, cols, 30);
                    std::fs::rename(row.join("next-row"), row.join("row")).unwrap();
                }
                let _ = pty.write_all(reply.as_bytes());
            }
        }
        // Keep what may be the start of an ask cut by the read.
        let keep = text.rfind('\x1b').filter(|at| text.len() - at < 4);
        tail = keep.map_or_else(Vec::new, |at| text.as_bytes()[at..].to_vec());
    }
}

fn assert_gone(pids: &[i32]) {
    for &pid in pids {
        let end = Instant::now() + Duration::from_secs(3);
        while alive(pid) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!alive(pid), "chela {pid} was left running");
    }
}

fn resize_pty(fd: i32, cols: u16, rows: u16) {
    let size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: the ioctl reads the supplied size and resizes only this test's pty.
    assert_eq!(unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &size) }, 0);
}

#[test]
fn resize_delivers_a_waiting_row_after_the_burst() {
    let mut tui = Tui::start_with("resize-rows", false, &["--model", "resize-rows-polite"]);
    let row = r#"{"type":"command_reply","command":"tasks","lines":["resize transcript row"]}"#;
    std::fs::write(tui.dir.join("next-row"), format!("{row}\n")).unwrap();
    let before = tui.seen.lock().unwrap().0.len();
    *tui.resize_on_query.lock().unwrap() = Some((79, tui.dir.clone()));
    let queries = || {
        let seen = tui.seen.lock().unwrap();
        String::from_utf8_lossy(&seen.0[before..])
            .matches("\x1b[6n")
            .count()
    };
    // A resize that meets the start-up rows half written leaves the cursor unknown, so it sends
    // no query: the next one does.
    let (mut width, mut last) = (80, Instant::now());
    resize_pty(tui.slave.as_raw_fd(), width, 30);
    until("the first cursor query", || {
        if queries() == 0 && last.elapsed() >= Duration::from_secs(1) {
            (width, last) = (161 - width, Instant::now());
            resize_pty(tui.slave.as_raw_fd(), width, 30);
        }
        queries() > 0
    });
    until("both cursor queries", || queries() >= 2);
    until("the transcript row", || tui.wrote("resize transcript row"));
    tui.send(b"\x03");
    let status = tui.exit();
    let seen = tui.seen.lock().unwrap();
    let tail = seen.0.len().saturating_sub(1024);
    assert!(
        status.success(),
        "{status}: {:?}",
        String::from_utf8_lossy(&seen.0[tail..])
    );
}

#[test]
fn narrowing_with_a_draft_does_not_clear_the_screen() {
    let mut tui = Tui::start_with("resize", false, &["polite"]);
    tui.send(b"\x1b[200~resize-draft\x1b[201~");
    until("the draft", || tui.wrote("resize-draft"));
    let before = tui.seen.lock().unwrap().0.len();
    let size = libc::winsize {
        ws_row: 30,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: the ioctl reads the supplied size and resizes only this test's pty.
    assert_eq!(
        unsafe { libc::ioctl(tui.slave.as_raw_fd(), libc::TIOCSWINSZ, &size) },
        0
    );
    until("resize query and draft redraw", || {
        let seen = tui.seen.lock().unwrap();
        let output = String::from_utf8_lossy(&seen.0[before..]);
        output.contains("\x1b[6n") && output.contains("resize-draft")
    });
    tui.send(b"\x03");
    assert!(tui.exit().success());
    let seen = tui.seen.lock().unwrap();
    let output = String::from_utf8_lossy(&seen.0[before..]);
    assert_eq!(output.matches("\x1b[6n").count(), 1);
    assert!(!output.contains("\x1b[2J"), "resize cleared the transcript");
}

#[test]
fn term_during_a_panel_read_ends_both_children_and_restores_the_terminal() {
    let mut tui = Tui::start("term", false);
    let pids = [tui.pid("session"), tui.read_tasks()];
    tui.signal(libc::SIGTERM);
    assert_eq!(tui.exit().signal(), Some(libc::SIGTERM));
    assert_gone(&pids);
    tui.assert_restored();
    // It left as a quit does, which removes the empty stderr log; the watchdog does not.
    let left: Vec<_> = std::fs::read_dir(tui.dir.join("home"))
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|name| name.starts_with("tui-stderr-"))
        .collect();
    assert!(left.is_empty(), "the watchdog ended it: {left:?}");
}

/// An external SIGINT gets the clean end of SIGTERM: children end, the terminal comes back.
#[test]
fn int_ends_chela_tui_and_restores_the_terminal() {
    let mut tui = Tui::start("int", false);
    let pids = [tui.pid("session"), tui.read_tasks()];
    tui.signal(libc::SIGINT);
    assert_eq!(tui.exit().signal(), Some(libc::SIGINT));
    assert_gone(&pids);
    tui.assert_restored();
}

/// A SIGINT that arrives before raw mode is on still ends the program.
#[test]
fn int_before_raw_mode_ends_the_program() {
    let program = PathBuf::from(env!("CARGO_BIN_EXE_chela-tui"));
    let mut tui = Tui::spawn_configured(
        program,
        "int-early",
        false,
        &["--no-answer-approvals"],
        |_, _| {},
    );
    tui.signal(libc::SIGINT);
    assert_eq!(tui.exit().signal(), Some(libc::SIGINT));
}

/// #527: chela-tui stopped the chela of the read, or of the action, itself: no limit was reached
/// and what the action did is not known, so the row says that and a read has none. Either side may
/// come first (the chela is reaped, or the loop is left), hence more than one run.
#[test]
fn term_during_an_action_says_its_result_is_unknown_and_a_read_has_no_row() {
    let unknown = "quit while running chela tasks deny 4";
    let false_rows = ["could not read", "timed out", "ran chela"];
    for n in 0..4 {
        let act = n > 0;
        let mut tui = Tui::start("unknown", false);
        tui.pid("session");
        if act {
            let task = r#"[{"id":4,"cwd":"/work","queue":"default","status":"blocked","attempt":1,"max_attempts":3,"batch_id":null,"dedupe_key":"readme","lease_owner":null,"lease_expires_ms":null,"reason":"gate","created_ms":1,"updated_ms":2,"terminal_ms":null}]"#;
            std::fs::write(tui.dir.join("tasks"), task).unwrap();
        }
        let mut pid = tui.read_tasks();
        if act {
            until("the list", || tui.wrote("readme"));
            std::fs::remove_file(tui.dir.join("panel.pid")).unwrap();
            tui.send(b"d");
            until("the question", || tui.wrote("denied from the terminal UI?"));
            std::thread::sleep(Duration::from_millis(800)); // `y` counts 300 ms after it was drawn
            tui.send(b"y");
            pid = tui.pid("panel");
        }
        tui.signal(libc::SIGTERM);
        assert_eq!(tui.exit().signal(), Some(libc::SIGTERM));
        assert_gone(&[pid]);
        tui.assert_restored();
        assert_eq!(tui.wrote(unknown), act, "run {n}");
        for text in false_rows {
            assert!(!tui.wrote(text), "run {n}: {text}");
        }
    }
}

#[test]
fn a_hang_up_during_a_panel_read_ends_both_children() {
    let mut tui = Tui::start("hup", false);
    let pids = [tui.pid("session"), tui.read_tasks()];
    tui.hang_up();
    assert_eq!(tui.exit().signal(), Some(libc::SIGHUP));
    assert_gone(&pids);
}

/// The terminal takes no more output, so the main thread stands in a write and cannot leave the
/// loop: the backstop ends the children and the program.
#[test]
fn term_ends_a_blocked_chela_tui_and_both_children() {
    let mut tui = Tui::start("blocked", false);
    let session = tui.pid("session");
    let panel = tui.read_tasks();
    tui.stop_reading();
    tui.wait_until_full();
    tui.signal(libc::SIGTERM);
    // Well inside the five seconds after which the read would end by itself.
    assert_gone(&[session, panel]);
    tui.read_again(); // a process may not end while its terminal holds output
    assert_eq!(tui.exit().signal(), Some(libc::SIGTERM));
    tui.assert_line_mode();
}

/// chela#632: the main thread gets free just before the backstop would take over, so it is still
/// asking chela to end when the backstop comes. That one waits, and the kill still follows.
#[test]
fn the_backstop_waits_for_a_main_thread_that_is_ending_chela() {
    let mut tui = Tui::start_with("late", false, &["--model", "stubborn"]);
    let session = tui.pid("session");
    tui.stop_reading();
    tui.wait_until_full();
    tui.signal(libc::SIGTERM);
    std::thread::sleep(Duration::from_millis(1500)); // of the two seconds the backstop gives it
    tui.read_again();
    assert_eq!(tui.exit().signal(), Some(libc::SIGTERM));
    assert_gone(&[session]);
}

/// A HUP ignored at start (nohup) stays ignored; TERM still ends it cleanly.
#[test]
fn an_ignored_hang_up_stays_ignored() {
    let mut tui = Tui::start("nohup", true);
    let session = tui.pid("session");
    tui.signal(libc::SIGHUP);
    std::thread::sleep(Duration::from_millis(500));
    assert!(tui.child.try_wait().unwrap().is_none(), "HUP ended it");
    tui.signal(libc::SIGTERM);
    assert_eq!(tui.exit().signal(), Some(libc::SIGTERM));
    assert_gone(&[session]);
}

/// A `/proactive` reply of the plain chat is on stderr: shown as one masked notice row.
#[test]
fn a_proactive_stderr_reply_is_shown_as_a_notice_row_once() {
    let mut tui = Tui::start_with("stderr-reply", false, &["--model", "stderr-reply"]);
    until("the stderr notice", || {
        tui.wrote("[proactive] armed [REDACTED:github-token]")
    });
    let seen = String::from_utf8_lossy(&tui.seen.lock().unwrap().0).into_owned();
    assert_eq!(seen.matches("[proactive] armed").count(), 1, "{seen}");
    assert!(!seen.contains("ghp_"), "the secret reached the screen");
    tui.send(b"\x03");
    assert!(tui.exit().success());
}

/// chela#715: the terminal goes and no HUP arrives. The read then returns at once for ever, so
/// chela-tui has to see the loss itself. When the terminal goes just between its check and the
/// read, the watchdog ends it instead; that must not happen every time.
#[test]
fn a_terminal_that_goes_without_a_hang_up_signal_ends_it() {
    let clean = (0..5).any(|n| {
        let mut tui = Tui::start(&format!("gone{n}"), true);
        let session = tui.pid("session");
        tui.hang_up();
        assert_eq!(tui.exit().signal(), Some(libc::SIGHUP));
        assert_gone(&[session]);
        // Only a clean end removes the empty log; the watchdog leaves it.
        !std::fs::read_dir(tui.dir.join("home"))
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .any(|name| name.starts_with("tui-stderr-"))
    });
    assert!(clean, "the watchdog ended it every time");
}

/// chela#632: a SIGKILL alone would leave the command chela runs without chela. A quit, and the
/// signal that ends chela-tui, ask chela first: with a TERM, then with the one that means now.
#[test]
fn a_quit_and_a_term_ask_chela_twice_before_they_kill_it() {
    for quit in [true, false] {
        let mut tui = Tui::start_with("ask", false, &["--model", "stubborn"]);
        let session = tui.pid("session");
        if quit {
            tui.send(b"\x03");
        } else {
            tui.signal(libc::SIGTERM);
        }
        let signal = (!quit).then_some(libc::SIGTERM);
        assert_eq!(tui.exit().signal(), signal);
        assert_gone(&[session]);
        let terms = std::fs::read_to_string(tui.dir.join("terms")).unwrap();
        assert_eq!(terms, "term\nterm\n", "quit: {quit}");
        tui.assert_restored();
    }
}

// Run with both packages selected so Cargo builds the real session binary too.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
#[ignore = "requires cargo build -p chela alongside the TUI test"]
fn real_tui_shutdown_kills_the_hook_group() {
    use serde_json::json;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    let program = PathBuf::from(env!("CARGO_BIN_EXE_chela-tui"));
    let chela = program.with_file_name("chela");
    assert!(chela.is_file(), "build the chela binary first");
    let wired_program = may_hold_a_key("real-hook-tui");
    #[cfg(target_os = "macos")]
    let wired_chela = {
        let copy = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("real-hook-chela-{}", std::process::id()));
        std::fs::copy(&chela, &copy).unwrap();
        let sign = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/sign-macos.sh");
        assert!(Command::new(sign).arg(&copy).status().unwrap().success());
        copy
    };
    #[cfg(not(target_os = "macos"))]
    let wired_chela = chela.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().map_while(Result::ok) {
            let _ = stream.set_read_timeout(Some(LIMIT));
            let _ = stream.set_write_timeout(Some(LIMIT));
            let mut request = BufReader::new(&mut stream);
            let mut length = 0;
            loop {
                let mut line = String::new();
                if request.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            if request.read_exact(&mut vec![0; length]).is_err() {
                continue;
            }
            let blocks = [
                json!({"type":"message_start","message":{"id":"m","type":"message","role":"assistant","content":[],"model":"mock","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":5,"output_tokens":1}}}),
                json!({"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t","name":"bash","input":{}}}),
                json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"touch tool-ran\"}"}}),
                json!({"type":"content_block_stop","index":0}),
                json!({"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"input_tokens":0,"output_tokens":1}}),
                json!({"type":"message_stop"}),
            ];
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
            );
            for block in blocks {
                let _ = write!(
                    stream,
                    "event: {}\ndata: {block}\n\n",
                    block["type"].as_str().unwrap()
                );
            }
        }
    });

    for (tag, mode, signal) in [
        ("plain-term", "--no-answer-approvals", Some(libc::SIGTERM)),
        ("plain-hup", "--no-answer-approvals", Some(libc::SIGHUP)),
        ("plain-ctrl-c", "--no-answer-approvals", None),
        ("framed-esc", "--answer-approvals", None),
        ("framed-ctrl-c", "--answer-approvals", None),
        ("term", "--answer-approvals", Some(libc::SIGTERM)),
        ("hup", "--answer-approvals", Some(libc::SIGHUP)),
        ("int", "--answer-approvals", Some(libc::SIGINT)),
    ] {
        let (tui_program, chela_program) = if mode == "--answer-approvals" {
            (&wired_program, &wired_chela)
        } else {
            (&program, &chela)
        };
        let mut tui = Tui::start_configured(
            tui_program.clone(),
            tag,
            false,
            &[mode, "--policy", "allow-all"],
            |cmd, dir| {
                std::fs::create_dir(dir.join("home")).unwrap();
                std::fs::write(dir.join("home/config.json"), json!({"hooks":{"PreToolUse":[{
                "tool":"bash", "timeout_secs":30, "fail_mode":"open",
                "command":["/bin/sh","-c","trap '' TERM INT; sleep 300 & ps -ww -o command= -p \"$PPID\" > hook-parent; printf '%s %s\\n' $$ $! > hook.tmp; mv hook.tmp hook-ready; wait"]
            }]}}).to_string()).unwrap();
                cmd.env("CHELA_BIN", chela_program)
                    .env("CHELA_MODEL", "claude-opus-5")
                    .env("ANTHROPIC_API_KEY", "sk-ant-mock")
                    .env("ANTHROPIC_BASE_URL", &url);
            },
        );
        tui.send(b"run it\r");
        let ready = tui.dir.join("work/hook-ready");
        until("pre-tool hook", || ready.exists());
        let pids: Vec<i32> = std::fs::read_to_string(ready)
            .unwrap()
            .split_whitespace()
            .map(|pid| pid.parse().unwrap())
            .collect();
        assert_eq!(pids.len(), 2);
        struct Hook(Vec<i32>);
        impl Drop for Hook {
            fn drop(&mut self) {
                for &pid in &self.0 {
                    if alive(pid) {
                        // SAFETY: these are the exact PIDs reported by this test's hook.
                        unsafe { libc::kill(pid, libc::SIGKILL) };
                    }
                }
            }
        }
        let hook = Hook(pids);
        let parent = std::fs::read_to_string(tui.dir.join("work/hook-parent")).unwrap();
        assert_eq!(
            parent.contains("--input-format stream-json"),
            mode == "--answer-approvals",
            "{tag}: {parent}"
        );
        if tag == "framed-esc" {
            tui.send(b"\x1b");
        } else if let Some(signal) = signal {
            tui.signal(signal);
        } else {
            tui.send(b"\x03");
            std::thread::sleep(Duration::from_millis(300));
            tui.send(b"\x03");
        }
        if tag != "framed-esc" {
            tui.exit();
        }
        until(&format!("hook and sleep to exit ({tag})"), || {
            hook.0.iter().all(|pid| {
                let out = Command::new("/bin/ps")
                    .args(["-o", "stat=", "-p", &pid.to_string()])
                    .output()
                    .unwrap();
                let state = String::from_utf8_lossy(&out.stdout);
                let state = state.trim();
                state.is_empty() || state.starts_with('Z')
            })
        });
        assert!(!tui.dir.join("work/tool-ran").exists());
        if tag == "framed-esc" {
            assert!(tui.child.try_wait().unwrap().is_none());
            tui.signal(libc::SIGTERM);
            tui.exit();
        }
    }
}

/// An idle chela gives its session free after the end of its input, so a quit lets it do that.
#[test]
fn a_quit_lets_an_idle_chela_end_by_itself() {
    let mut tui = Tui::start_with("polite", false, &["--model", "polite"]);
    let session = tui.pid("session");
    tui.send(b"\x03");
    assert_eq!(tui.exit().signal(), None);
    assert_gone(&[session]);
    assert!(tui.dir.join("freed").exists());
    tui.assert_restored();
}

/// A chela that started two batches, of which `b0` ended. At the end of its input it says that `b1`
/// goes on (`runs`; `late`: only when it is told to end), or that it ended (`unseen`), or that `b2`
/// goes on and nothing of `b1` (`half`), or nothing, or other lines without end (`flood`). In
/// `ended` `b1` ended before, and in `again` a new `b1` was started before chela told of that. In
/// `asked` a third batch was asked for and not answered; in `refused` it was refused, and in `never`
/// chela ends without running it (`gone`: before the quit).
const BATCH: &str = r#"
if [ "$role" = wired ]; then echo '{"type":"process_start","commands":["orchestrate"]}'; fi
say() { printf '{"type":"command_reply","command":"orchestrate","lines":["[orchestrate] %s"]}\n' "$1"; }
say 'started batch b0 (pid 76): 1 task'
say 'started batch b1 (pid 77): 1 task'
case "$*" in *half) say 'started batch b2 (pid 78): 1 task';; esac
say 'batch b1 is already stopping'
say 'batch b0 exited 0 - done'
case "$*" in *ended) say 'batch b1 killed by signal 9 - done';; esac
case "$*" in *again) say 'started batch b1 (pid 79): 1 task'; say 'batch b1 exited 0 (pid 77) - done';; esac
case "$*" in *asked|*refused|*never|*gone) say 'batch b1 exited 0 (pid 77) - done'; read -r line;; esac
case "$*" in *refused) say 'c.json: no such file';; esac
echo > asked
case "$*" in *gone) echo '{"type":"process_end","exit_code":0}'; exit;; esac
cat > /dev/null
case "$*" in
  *late) trap "say 'batch b1 (pid 77) is still running; late'; exit" TERM; while :; do sleep 0.05; done;;
  *unseen) say 'batch b1 exited 0 (pid 77) - done';;
  *never) echo '{"type":"process_end","exit_code":0}';;
  *runs) sleep 0.3; say 'batch b1 (pid 77) is still running; \u001b[31mstop \u202eit';;
  *half) say 'batch b2 (pid 78) is still running; stop it';;
  *flood) exec yes '{"type":"other"}';;
  *ended) sleep 1.3; echo > ../waited;;
esac
"#;

/// chela#609: a quit shows, on the restored terminal, that a batch goes on without chela. It waits
/// for chela to say so, for a bounded time, and not at all when no batch runs.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_quit_tells_of_a_batch_that_goes_on() {
    let runs = "batch b1 (pid 77) is still running; [31mstop ⟨U+202E⟩it";
    let mute = "batch b1 (pid 77) may still be running";
    for (args, said) in [
        (&["--model", "batch-runs"][..], &[runs][..]),
        (&["--answer-approvals", "--model", "batch-runs"], &[runs]),
        (&["--model", "batch-half"], &["b2 (pid 78) is still", mute]),
        (&["--model", "batch-mute"], &[mute]),
        (&["--model", "batch-flood"], &[mute]),
        (&["--model", "batch-ended"], &[]),
        (
            &["--model", "batch-late"],
            &["b1 (pid 77) is still running; late"],
        ),
        (&["--model", "batch-unseen"], &[]),
        (
            &["--model", "batch-again"],
            &["batch b1 (pid 79) may still be"],
        ),
        (
            &["--model", "batch-asked"],
            &["batch of an unanswered /orchestrate may still"],
        ),
        (&["--model", "batch-refused"], &[]),
        (&["--model", "batch-never"], &[]),
        (&["--model", "batch-gone"], &[]),
    ] {
        let program = may_hold_a_key("batch");
        let mut tui = Tui::start_program(program, "batch", false, args);
        let ready = match args.last().copied().unwrap_or_default() {
            "batch-ended" => "b1 killed",
            "batch-again" | "batch-asked" | "batch-refused" | "batch-never" | "batch-gone" => {
                "b1 exited"
            }
            _ => "b0 exited",
        };
        until("the batch", || tui.wrote(ready));
        if ready == "b1 exited" && !args.contains(&"batch-again") {
            tui.send(b"/orchestrate --batch c.json\r");
            until("the command", || tui.dir.join("work/asked").exists());
        }
        if args.contains(&"batch-gone") {
            until("chela's end", || tui.wrote("process end"));
        }
        tui.send(b"\x03");
        assert!(tui.exit().success(), "{args:?}");
        tui.assert_restored();
        for row in said {
            until(row, || tui.wrote(row));
        }
        let seen = String::from_utf8_lossy(&tui.seen.lock().unwrap().0).into_owned();
        let after = seen.rfind("\x1b[?2004l").map_or("", |at| &seen[at..]);
        assert_eq!(after.matches("still").count(), said.len(), "{args:?}");
        assert!(!tui.dir.join("waited").exists());
    }
}

/// chela#471: the chela with the approval channel ends as the other does, and so does the one
/// that is started when chela refused the channel.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn term_ends_the_chela_with_the_approval_channel_and_the_one_after_it() {
    for (role, model) in [("wired", "m"), ("session", "refuse")] {
        let args = ["--model", model];
        let mut tui = Tui::start_program(may_hold_a_key(role), role, false, &args);
        let pid = tui.pid(role);
        if cfg!(target_os = "macos") {
            // chela#609: chela-tui took core dumps from itself, so from what it starts too.
            let core = std::fs::read_to_string(tui.dir.join(format!("{role}.core"))).unwrap();
            assert_eq!(core.trim(), "0", "{role}");
        }
        tui.signal(libc::SIGTERM);
        assert_eq!(tui.exit().signal(), Some(libc::SIGTERM), "{role}");
        assert_gone(&[pid]);
        tui.assert_restored();
    }
}

/// The chela-tui that may make a session key: on Linux the built one.
#[cfg(target_os = "linux")]
fn may_hold_a_key(_tag: &str) -> PathBuf {
    env!("CARGO_BIN_EXE_chela-tui").into()
}

/// chela#609: on macOS a copy signed with hardened runtime.
#[cfg(target_os = "macos")]
fn may_hold_a_key(tag: &str) -> PathBuf {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/sign-macos.sh");
    signed_copy(tag, &mut Command::new(script))
}

/// A copy of chela-tui that `sign`, given its path, has signed. It is signed under a name of this
/// process and renamed into place: one file per `tag` stays, and two runs at once do not meet.
#[cfg(target_os = "macos")]
fn signed_copy(tag: &str, sign: &mut Command) -> PathBuf {
    let copy = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("chela-tui-{tag}"));
    let staged = copy.with_extension(std::process::id().to_string());
    std::fs::copy(env!("CARGO_BIN_EXE_chela-tui"), &staged).unwrap();
    let _one = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
    let signed = sign.arg(&staged).output().unwrap();
    assert!(signed.status.success(), "{signed:?}");
    std::fs::rename(&staged, &copy).unwrap();
    copy
}

/// chela#609: hardened runtime with an entitlement that opens it again makes no key either.
#[cfg(target_os = "macos")]
#[test]
fn a_chela_tui_signed_with_an_entitlement_starts_without_the_approval_channel() {
    let plist =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{}.plist", std::process::id()));
    let key = "com.apple.security.cs.allow-dyld-environment-variables";
    let text = format!("<plist version=\"1.0\"><dict><key>{key}</key><true/></dict></plist>");
    std::fs::write(&plist, text).unwrap();
    let mut sign = Command::new("/usr/bin/codesign");
    sign.args(["--force", "--sign", "-", "--options", "runtime"]);
    let program = signed_copy("entitled", sign.arg("--entitlements").arg(&plist));
    std::fs::remove_file(&plist).unwrap();
    let mut tui = Tui::start_program(program, "entitled", false, &["--answer-approvals"]);
    let pid = tui.pid("session");
    until("the reason", || tui.wrote_wrapped("entitlements"));
    assert!(!tui.dir.join("wired.pid").exists());
    tui.signal(libc::SIGTERM);
    assert_eq!(tui.exit().signal(), Some(libc::SIGTERM));
    assert_gone(&[pid]);
    tui.assert_restored();
}

/// chela#609: a chela-tui that is not signed makes no key. It says why, and the session is the
/// one without the option.
#[cfg(target_os = "macos")]
#[test]
fn an_unsigned_chela_tui_starts_without_the_approval_channel() {
    let mut tui = Tui::start_program(
        env!("CARGO_BIN_EXE_chela-tui").into(),
        "unsigned",
        false,
        &[],
    );
    let pid = tui.pid("session");
    until("the reason", || tui.wrote_wrapped("hardened"));
    assert!(!tui.dir.join("wired.pid").exists());
    tui.signal(libc::SIGTERM);
    assert_eq!(tui.exit().signal(), Some(libc::SIGTERM));
    assert_gone(&[pid]);
    tui.assert_restored();
}

mod exec_support {
    include!("../../../test-support/write_executable.rs");
}
