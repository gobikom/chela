//! #619: TERM, HUP and INT. The handler only keeps the number. The event loop sees it and leaves
//! the way a quit does, so the same code kills and reaps the children; `run` then ends the process
//! by that signal. A watchdog does it for a main thread that cannot get there: one blocked in a
//! write, or reading a terminal that hung up. No child gets a process group of its own.

#[cfg(unix)]
pub use unix::*;

#[cfg(unix)]
mod unix {
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering::SeqCst};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    /// How long the way out of a quit has before the watchdog takes it over.
    const GRACE: Duration = Duration::from_secs(2);
    const TICK: Duration = Duration::from_millis(20);

    static SIGNAL: AtomicI32 = AtomicI32::new(0);
    /// A signal ends it while the shell owns the terminal: draw nothing and leave its modes alone.
    static BACKGROUND_END: AtomicBool = AtomicBool::new(false);
    static SUSPEND: AtomicBool = AtomicBool::new(false);
    /// A CONT that came after the last TSTP, perhaps before the stop it is meant to end.
    static CONTINUED: AtomicBool = AtomicBool::new(false);
    /// Direct children other than the session, for suspend/continue.
    static CHILD_PIDS: Mutex<Vec<i32>> = Mutex::new(Vec::new());
    /// The session's child until one side claims it to kill and reap it: its pid, then 0.
    static SESSION: AtomicI32 = AtomicI32::new(0);
    /// The children a thread has yet to reap: the panel's, and the session's once `run` has it.
    static PANEL: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn keep(signal: libc::c_int) {
        SIGNAL.store(signal, SeqCst); // an atomic store is all a handler may do here
    }

    extern "C" fn keep_suspend(_: libc::c_int) {
        CONTINUED.store(false, SeqCst);
        SUSPEND.store(true, SeqCst);
    }

    extern "C" fn keep_continue(_: libc::c_int) {
        SUSPEND.store(false, SeqCst);
        CONTINUED.store(true, SeqCst);
    }

    #[cfg(test)]
    #[test]
    fn daily_terminal_input_distinguishes_hangup_from_retry() {
        use std::io::ErrorKind::*;
        for kind in [UnexpectedEof, BrokenPipe, NotConnected] {
            assert_eq!(input_hangup(&kind.into()), Some(libc::SIGHUP));
        }
        for errno in [libc::EIO, libc::ENXIO, libc::ENOTTY] {
            assert_eq!(
                input_hangup(&std::io::Error::from_raw_os_error(errno)),
                Some(libc::SIGHUP)
            );
        }
        for kind in [Interrupted, WouldBlock] {
            assert_eq!(input_hangup(&kind.into()), None);
        }
    }

    fn input_hangup(error: &std::io::Error) -> Option<i32> {
        use std::io::ErrorKind::*;
        (matches!(error.kind(), UnexpectedEof | BrokenPipe | NotConnected)
            || matches!(
                error.raw_os_error(),
                Some(libc::EIO | libc::ENOTTY | libc::ENXIO | libc::EBADF)
            ))
        .then_some(libc::SIGHUP)
    }

    pub fn terminal_error(error: &std::io::Error) {
        if let Some(signal) = input_hangup(error) {
            let _ = SIGNAL.compare_exchange(0, signal, SeqCst, SeqCst);
        }
    }

    // Crossterm can retry a dead tty inside poll/read without returning to the UI.
    pub fn check_terminal(had_controlling_tty: bool) {
        let fd = libc::STDIN_FILENO;
        // macOS reports a hang-up only to a poll that asks for input, and answers POLLNVAL for a
        // /dev/tty that works.
        let mut input = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one initialized pollfd; neither call consumes input.
        let result = unsafe { libc::poll(&mut input, 1, 0) };
        if result < 0 {
            terminal_error(&std::io::Error::last_os_error());
        } else if input.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            terminal_error(&std::io::ErrorKind::UnexpectedEof.into());
        } else if had_controlling_tty && unsafe { libc::tcgetpgrp(fd) } < 0 {
            terminal_error(&std::io::Error::last_os_error());
        }
    }

    /// Waits up to `timeout` for terminal input, and records a terminal that went away.
    pub fn wait_input(timeout: Duration) {
        let mut input = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one initialized pollfd; the call consumes no input.
        let result = unsafe { libc::poll(&mut input, 1, timeout.as_millis() as libc::c_int) };
        if result < 0 {
            terminal_error(&std::io::Error::last_os_error());
        } else if input.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            terminal_error(&std::io::ErrorKind::UnexpectedEof.into());
        } else if input.revents & libc::POLLNVAL != 0 {
            // macOS answers so for a /dev/tty that works.
            std::thread::sleep(timeout);
        }
    }

    pub fn has_controlling_tty() -> bool {
        // SAFETY: tcgetpgrp only queries this descriptor.
        unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) >= 0 }
    }

    /// Catches TERM, HUP, INT, TSTP and CONT; one ignored at start (`nohup`) stays ignored, but
    /// not CONT: it resumes the process even then, so `stop_self` must see it.
    pub fn install(had_controlling_tty: bool) {
        for (signal, handler) in [
            (libc::SIGTERM, keep as extern "C" fn(libc::c_int)),
            (libc::SIGHUP, keep),
            (libc::SIGINT, keep),
            (libc::SIGTSTP, keep_suspend),
            (libc::SIGCONT, keep_continue),
        ] {
            // SAFETY: zeroed is a valid `sigaction`; the handlers are async-signal-safe.
            unsafe {
                let mut old: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(signal, std::ptr::null(), &mut old) != 0
                    || old.sa_sigaction == libc::SIG_IGN && signal != libc::SIGCONT
                {
                    continue;
                }
                let mut new: libc::sigaction = std::mem::zeroed();
                new.sa_sigaction = handler as libc::sighandler_t;
                new.sa_flags = libc::SA_RESTART;
                libc::sigemptyset(&mut new.sa_mask);
                libc::sigaction(signal, &new, std::ptr::null_mut());
            }
        }
        let _ = std::thread::Builder::new().spawn(move || watch(had_controlling_tty));
    }

    /// A TSTP was caught; the event loop restores the terminal and really stops.
    pub fn take_suspend() -> bool {
        SUSPEND.swap(false, SeqCst)
    }

    /// Really stop, unless a CONT came already: SIGSTOP cannot be ignored in an orphaned
    /// process group. While another job has the terminal (`bg`) this one stops again, as a
    /// terminal call would make it. Returns whether the terminal is ours again (`fg` or none).
    pub fn stop_self() -> bool {
        loop {
            if !CONTINUED.swap(false, SeqCst) {
                // SAFETY: stop our own process.
                unsafe { libc::raise(libc::SIGSTOP) };
                std::thread::sleep(TICK); // a TERM sent meanwhile arrives with the CONT
            }
            // SAFETY: both only ask for a process group.
            let (front, own) = unsafe { (libc::tcgetpgrp(libc::STDIN_FILENO), libc::getpgrp()) };
            if front <= 0 || front == own {
                return true;
            }
            if pending().is_some() {
                // The way out must not stop on a terminal call.
                for signal in [libc::SIGTTOU, libc::SIGTTIN] {
                    // SAFETY: a plain call.
                    unsafe { libc::signal(signal, libc::SIG_IGN) };
                }
                return false;
            }
        }
    }

    /// A signal ended it in the background, where the terminal is the shell's.
    pub fn background_end() {
        BACKGROUND_END.store(true, SeqCst);
    }

    pub fn ended_in_background() -> bool {
        BACKGROUND_END.load(SeqCst)
    }

    fn signal_children(signal: i32) {
        let me = std::process::id() as i32;
        let session = SESSION.load(SeqCst);
        let pids = CHILD_PIDS.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for pid in [session].into_iter().chain(pids) {
            if pid > 0 && pid != me {
                // SAFETY: our own children; a gone pid only returns ESRCH.
                unsafe { libc::kill(pid, signal) };
            }
        }
    }

    pub fn stop_children() {
        signal_children(libc::SIGSTOP);
    }

    pub fn continue_children() {
        signal_children(libc::SIGCONT);
    }

    pub fn pending() -> Option<i32> {
        Some(SIGNAL.load(SeqCst)).filter(|signal| *signal != 0)
    }

    /// A signal as `keep` leaves it, with no watchdog to end the process.
    #[cfg(test)]
    pub fn set_pending(signal: i32) {
        SIGNAL.store(signal, SeqCst);
    }

    pub fn session(pid: u32) {
        SESSION.store(pid as i32, SeqCst);
    }

    /// The pid of the session's child, for the one that asks first; it then reaps it.
    pub fn claim_session() -> Option<i32> {
        Some(SESSION.swap(0, SeqCst)).filter(|pid| *pid != 0)
    }

    /// Counts such a child, from its start or its claim, until it was reaped and this is dropped.
    pub struct PanelChild {
        pid: i32,
    }

    impl PanelChild {
        pub fn new() -> Self {
            PANEL.fetch_add(1, SeqCst);
            PanelChild { pid: 0 }
        }

        pub fn with_pid(pid: u32) -> Self {
            let mut child = Self::new();
            child.track(pid);
            child
        }

        pub fn track(&mut self, pid: u32) {
            self.pid = pid as i32;
            CHILD_PIDS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(self.pid);
        }
    }

    impl Drop for PanelChild {
        fn drop(&mut self) {
            PANEL.fetch_sub(1, SeqCst);
            if self.pid != 0 {
                CHILD_PIDS
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .retain(|pid| *pid != self.pid);
            }
        }
    }

    /// #632: ends the session's child. A SIGKILL alone leaves behind the command it runs, so
    /// first a TERM, on which chela ends that command, and a second one, on which it does so
    /// without waiting. `reaped` tries to reap the child, and says whether it is gone.
    pub fn end(pid: i32, mut reaped: impl FnMut() -> bool) {
        for signal in [libc::SIGTERM, libc::SIGTERM, libc::SIGKILL] {
            if reaped() {
                return; // the number may be another process now
            }
            // SAFETY: our child, which is not reaped yet.
            unsafe { libc::kill(pid, signal) };
            let limit = Instant::now() + Duration::from_millis(500);
            while Instant::now() < limit {
                if reaped() {
                    return;
                }
                std::thread::sleep(TICK);
            }
        }
    }

    fn watch(had_controlling_tty: bool) {
        let signal = loop {
            check_terminal(had_controlling_tty);
            match pending() {
                Some(signal) => break signal,
                None => std::thread::sleep(TICK),
            }
        };
        std::thread::sleep(GRACE); // the process is gone by now if the main thread got there
        if let Some(pid) = claim_session() {
            // SAFETY: our child, which nobody else reaps once it is claimed.
            end(pid, || unsafe {
                libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) != 0
            });
        }
        // The panel's threads see the signal and reap their own; `run` may be in `end` (1.5 s).
        let end = Instant::now() + Duration::from_secs(2);
        while PANEL.load(SeqCst) > 0 && Instant::now() < end {
            std::thread::sleep(TICK);
        }
        restore();
        die(signal);
    }

    /// The terminal as it was found, without the lock of stdout (the main thread may hold it)
    /// and without waiting for a terminal that takes nothing.
    fn restore() {
        if ended_in_background() {
            return;
        }
        // Another job has the terminal (a stopped job's shell): leave its modes alone.
        // SAFETY: both only ask for a process group.
        let (front, own) = unsafe { (libc::tcgetpgrp(libc::STDIN_FILENO), libc::getpgrp()) };
        if front > 0 && front != own {
            return;
        }
        let _ = ratatui::crossterm::terminal::disable_raw_mode();
        let off = b"\x1b[?2004l\x1b[<1u\x1b[?25h";
        let mut out = libc::pollfd {
            fd: libc::STDOUT_FILENO,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: one live pollfd, and a live buffer of that length.
        unsafe {
            if libc::poll(&mut out, 1, 100) == 1 && out.revents & libc::POLLOUT != 0 {
                libc::write(out.fd, off.as_ptr().cast(), off.len());
            }
        }
    }

    /// Ends the process by `signal`, so that its parent is told which one.
    pub fn die(signal: i32) -> ! {
        // SAFETY: plain calls on a set of our own.
        unsafe {
            libc::signal(signal, libc::SIG_DFL);
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, signal);
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
            libc::raise(signal);
            libc::_exit(128 + signal)
        }
    }
}

/// Off unix there is no TERM, HUP or INT to catch.
#[cfg(not(unix))]
mod other {
    pub fn install(_: bool) {}
    pub fn background_end() {}
    pub fn ended_in_background() -> bool {
        false
    }
    pub fn has_controlling_tty() -> bool {
        false
    }
    pub fn check_terminal(_: bool) {}
    pub fn terminal_error(_: &std::io::Error) {}
    pub fn pending() -> Option<i32> {
        None
    }
    pub fn session(_: u32) {}
    pub fn claim_session() -> Option<i32> {
        Some(0)
    }
    pub fn end(_: i32, _: impl FnMut() -> bool) {}
    pub fn take_suspend() -> bool {
        false
    }
    pub fn stop_self() -> bool {
        true
    }
    pub fn stop_children() {}
    pub fn continue_children() {}
    pub struct PanelChild;
    impl PanelChild {
        pub fn new() -> Self {
            PanelChild
        }
        pub fn with_pid(_: u32) -> Self {
            PanelChild
        }
        pub fn track(&mut self, _: u32) {}
    }
    pub fn die(signal: i32) -> ! {
        std::process::exit(128 + signal)
    }
}
#[cfg(not(unix))]
pub use other::*;
