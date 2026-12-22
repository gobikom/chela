//! chela#337 (Refs #334, #43): in the plain REPL, a Ctrl-C typed inside a bracketed paste
//! prints a discard note before the forced-exit decision. On a stalled stderr that note
//! blocked the stdin reader, so a second Ctrl-C was never read and the process did not exit.
//! Real binary, a pty as stdin, stderr a FIFO nobody drains. The slow-reader and healthy
//! controls pin that no note is lost and the exit code is unchanged.
#![cfg(unix)]

use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// First Ctrl-C note + decision, second Ctrl-C, forced sequence (at most 1.4 s with every
/// write stalled) and slack.
const EXIT_BOUND: Duration = Duration::from_secs(5);
/// A backstop for harness waits (never evidence about the behaviour under test).
const SPAWN_BOUND: Duration = Duration::from_secs(30);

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

struct Repl {
    child: Child,
    master: std::fs::File,
    sandbox: PathBuf,
    stderr: StalledStderr,
}

impl Drop for Repl {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.sandbox);
    }
}

fn open_pty() -> (std::fs::File, OwnedFd) {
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
    // SAFETY: both fds are owned from here on.
    unsafe { (std::fs::File::from_raw_fd(m), OwnedFd::from_raw_fd(s)) }
}

fn termios_of(master: &std::fs::File) -> libc::termios {
    use std::os::fd::AsRawFd as _;
    // SAFETY: tcgetattr on a live pty master reads the slave's termios.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(master.as_raw_fd(), &mut t), 0, "tcgetattr");
        t
    }
}

fn same_termios(a: &libc::termios, b: &libc::termios) -> bool {
    a.c_iflag == b.c_iflag
        && a.c_oflag == b.c_oflag
        && a.c_cflag == b.c_cflag
        && a.c_lflag == b.c_lflag
        && a.c_cc == b.c_cc
}

/// Start the plain REPL on a pty, stderr a FIFO, and wait until it has set its tty mode
/// (a key typed now meets the live reader).
fn start(tag: &str) -> Repl {
    let sandbox = std::env::temp_dir().join(format!("chela-337-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sandbox);
    for dir in ["home", "chela-home", "tmp"] {
        std::fs::create_dir_all(sandbox.join(dir)).expect("sandbox");
    }
    let stderr = StalledStderr::new(&sandbox);
    let (master, slave) = open_pty();
    let initial = termios_of(&master);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chela"));
    cmd.args(["--interactive", "--policy", "allow-all"])
        .current_dir(&sandbox)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", sandbox.join("home"))
        .env("CHELA_HOME", sandbox.join("chela-home"))
        .env("CLAUDE_CONFIG_HOME", sandbox.join("no-claude-store"))
        .env("TMPDIR", sandbox.join("tmp"))
        .env("CHELA_MODEL", "claude-opus-5")
        .env("ANTHROPIC_API_KEY", "sk-ant-mock")
        .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:9")
        .stdin(Stdio::from(slave))
        .stdout(Stdio::piped())
        .stderr(stderr.child_end());
    // SAFETY: setsid + TIOCSCTTY between fork and exec make the pty the controlling terminal.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().expect("spawn chela");
    drop(cmd); // closes the parent copy of the slave
    let stdout = child.stdout.take().expect("stdout");
    std::thread::spawn(move || {
        let mut stdout = stdout;
        let mut chunk = [0u8; 4096];
        while let Ok(n @ 1..) = stdout.read(&mut chunk) {
            let _ = n;
        }
    });
    let mut drain = master.try_clone().expect("clone master");
    std::thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        while let Ok(n @ 1..) = drain.read(&mut chunk) {
            let _ = n;
        }
    });
    let mut repl = Repl {
        child,
        master,
        sandbox,
        stderr,
    };
    let deadline = Instant::now() + SPAWN_BOUND;
    while same_termios(&termios_of(&repl.master), &initial) {
        assert!(
            repl.child.try_wait().expect("try_wait").is_none(),
            "chela exited before setting its tty mode"
        );
        assert!(Instant::now() < deadline, "chela never set its tty mode");
        std::thread::sleep(Duration::from_millis(20));
    }
    // The reader is past its mode switch; let it reach its blocking read.
    std::thread::sleep(Duration::from_millis(300));
    repl
}

impl Repl {
    fn type_bytes(&mut self, bytes: &[u8]) {
        self.master.write_all(bytes).expect("write to pty");
        self.master.flush().expect("flush pty");
    }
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

const PASTE_START: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";
const DISCARD_NOTE: &str = "chela: discarding the rest of the cancelled paste";
const RECOVERY_NOTE: &str = "chela: input discarded (overlong or cancelled paste)";

/// Stalled stderr, the REPL inside a bracketed paste: the first Ctrl-C prints the discard
/// note, the second (inside the double-signal window) must still reach the forced exit.
#[test]
fn a_second_ctrl_c_in_a_paste_discard_exits_with_a_stalled_stderr() {
    let mut repl = start("stalled");
    let _ = repl.stderr.drain();
    repl.stderr.stall();
    let started = Instant::now();
    repl.type_bytes(PASTE_START);
    repl.type_bytes(b"abc");
    repl.type_bytes(b"\x03");
    std::thread::sleep(Duration::from_millis(300));
    repl.type_bytes(b"\x03");
    let status = wait_exit(&mut repl.child, EXIT_BOUND);
    assert!(
        status.is_some(),
        "a second Ctrl-C in a paste discard did not end the REPL within {EXIT_BOUND:?} on a stalled stderr"
    );
    assert!(started.elapsed() < EXIT_BOUND + Duration::from_secs(1));
    assert_eq!(
        status.expect("status").code(),
        Some(130),
        "the forced exit code, not a harness kill"
    );
}

/// Drive one cancelled paste to its end, then `/exit`: the discard note, the recovery note and
/// the exit code. `stall_until` is how long the reader stays away (None: it never does).
fn cancelled_paste_then_exit(tag: &str, stall_until: Option<Duration>) -> (String, i32) {
    let mut repl = start(tag);
    let mut text = repl.stderr.drain();
    let started = Instant::now();
    if stall_until.is_some() {
        repl.stderr.stall();
    }
    repl.type_bytes(PASTE_START);
    repl.type_bytes(b"abc");
    repl.type_bytes(b"\x03");
    if let Some(until) = stall_until {
        std::thread::sleep(until);
    }
    repl.type_bytes(PASTE_END);
    repl.type_bytes(b"/exit\n");
    let status = loop {
        text.push_str(&repl.stderr.drain());
        if let Some(status) = repl.child.try_wait().expect("try_wait") {
            text.push_str(&repl.stderr.drain());
            break status;
        }
        assert!(
            started.elapsed() < EXIT_BOUND,
            "no exit; stderr so far:\n{text}"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    (text, status.code().expect("exit code"))
}

/// Control: a reader that is merely slow (resumes at about 400 ms) loses neither note, and
/// the exit code is main's.
#[test]
fn a_slow_reader_still_gets_every_note_and_the_same_exit_code() {
    let (text, code) = cancelled_paste_then_exit("slow", Some(Duration::from_millis(400)));
    assert!(text.contains(DISCARD_NOTE), "discard note lost:\n{text}");
    assert!(text.contains(RECOVERY_NOTE), "recovery note lost:\n{text}");
    assert_eq!(code, 0, "same exit code as main");
}

/// Control: a healthy stderr gets both notes and the same exit code.
#[test]
fn a_healthy_stderr_gets_the_discard_and_recovery_notes() {
    let (text, code) = cancelled_paste_then_exit("healthy", None);
    assert!(text.contains(DISCARD_NOTE), "discard note missing:\n{text}");
    assert!(
        text.contains(RECOVERY_NOTE),
        "recovery note missing:\n{text}"
    );
    assert_eq!(code, 0, "same exit code as main");
}
