//! chela#307 item 1: the descendants a subagent leader leaves behind once the leader is gone.
//!
//! INVARIANT (Linux): a process that is still in the subagent's process group when its leader
//! is reaped, by us or elsewhere, is killed and reaped by that subagent's owner. It is
//! signalled only through a pidfd opened for it and then verified (our own child, in that
//! pgid, not the pgid's leader, still the same process), so a reused pid never receives a
//! signal, and `kill(-pgid)` is never sent once the leader is gone. Descendants reach us
//! because the process is a child subreaper (`PR_SET_CHILD_SUBREAPER`).
//!
//! macOS has no subreaper and no pidfd: the group kill before the leader is reaped stays the
//! only reach, and a leader reaped elsewhere says so in its note. Other unix targets match.

/// What a sweep did: how many group members it killed, and why it could not reach the rest.
#[cfg_attr(not(unix), allow(dead_code))]
pub(super) struct Swept {
    pub killed: usize,
    /// `Some` when descendants may survive, naming the reason.
    pub limit: Option<String>,
}

/// Sets the subreaper once, before the first subagent spawn.
pub(super) fn prepare() {
    #[cfg(target_os = "linux")]
    let _ = linux::subreaper();
}

/// Kills and reaps what `pgid` still holds after its leader is gone, within `grace`.
pub(super) fn sweep(pgid: i32, grace: std::time::Duration) -> Swept {
    #[cfg(target_os = "linux")]
    {
        linux::sweep(pgid, grace, linux::subreaper(), &linux::read_stat)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (pgid, grace);
        Swept {
            killed: 0,
            limit: Some(
                if cfg!(target_os = "macos") {
                    "macOS: no subreaper"
                } else {
                    "no subreaper on this platform"
                }
                .to_owned(),
            ),
        }
    }
}

/// Reaps adopted zombies that no one else will: with the process-wide subreaper, an orphan
/// from any tool that dies lands on us. Never touches a child of ours that leads its group or
/// shares ours (every direct child does one of the two).
pub(super) fn reap_stray_zombies() {
    #[cfg(target_os = "linux")]
    linux::reap_stray_zombies();
}

#[cfg(target_os = "linux")]
pub(super) mod linux {
    use super::Swept;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use super::super::POLL;

    static SUBREAPER: OnceLock<Result<(), String>> = OnceLock::new();

    /// `prctl(PR_SET_CHILD_SUBREAPER, 1)`, once; the failure reason is kept for the notes.
    pub(in super::super) fn subreaper() -> &'static Result<(), String> {
        SUBREAPER.get_or_init(|| {
            // SAFETY: prctl with PR_SET_CHILD_SUBREAPER takes one integer and no pointers.
            if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error().to_string())
            }
        })
    }

    /// The fields of `/proc/<pid>/stat` the verification needs.
    pub(in super::super) struct Stat {
        pub ppid: i32,
        pub pgid: i32,
        pub zombie: bool,
    }

    /// Parses one stat line: `pid (comm) S ppid pgrp ...`; `comm` may hold spaces and parens,
    /// so the fields are read after its LAST closing paren.
    fn parse_stat(line: &str) -> Option<Stat> {
        let rest = line.get(line.rfind(')')? + 1..)?;
        let mut fields = rest.split_whitespace();
        let state = fields.next()?;
        let ppid = fields.next()?.parse().ok()?;
        let pgid = fields.next()?.parse().ok()?;
        Some(Stat {
            ppid,
            pgid,
            zombie: state == "Z",
        })
    }

    pub(in super::super) fn read_stat(pid: i32) -> Option<Stat> {
        parse_stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
    }

    pub(in super::super) fn pidfd_open(pid: i32) -> std::io::Result<OwnedFd> {
        // SAFETY: pidfd_open takes a pid and flags; the result is a new fd we then own.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a non-negative return is a fresh descriptor nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }

    /// True when the signal reached the process the pidfd names.
    fn pidfd_signal(fd: &OwnedFd, sig: libc::c_int) -> bool {
        // SAFETY: pidfd_send_signal(fd, sig, NULL info, 0 flags).
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.as_raw_fd(),
                sig,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            ) == 0
        }
    }

    /// Reaps the process a pidfd names without blocking. True once it is reaped (by us now,
    /// or already: ECHILD); false while it still runs.
    fn pidfd_reap(fd: &OwnedFd) -> bool {
        // SAFETY: an all-zero siginfo_t is a valid out-parameter; WNOHANG never blocks.
        let (rc, who) = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            let rc = libc::waitid(
                libc::P_PIDFD,
                fd.as_raw_fd() as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG,
            );
            (rc, info.si_pid())
        };
        if rc == -1 {
            return std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD);
        }
        who != 0
    }

    /// Our children, by the kernel's per-thread list, else by a scan of `/proc`.
    fn children(us: i32) -> Vec<i32> {
        let mut found = Vec::new();
        let mut listed = false;
        if let Ok(tasks) = std::fs::read_dir("/proc/self/task") {
            for task in tasks.flatten() {
                match std::fs::read_to_string(task.path().join("children")) {
                    Ok(text) => {
                        listed = true;
                        found.extend(
                            text.split_whitespace()
                                .filter_map(|p| p.parse::<i32>().ok()),
                        );
                    }
                    Err(_) => {
                        listed = false;
                        break;
                    }
                }
            }
        }
        if listed {
            return found;
        }
        let Ok(procs) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        procs
            .flatten()
            .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
            .filter(|pid| read_stat(*pid).is_some_and(|stat| stat.ppid == us))
            .collect()
    }

    /// The verification: a pidfd for `pid` that is certainly our child in `pgid`. The pidfd is
    /// opened first, the stat read second, and a signal 0 third, so the stat described the
    /// process the pidfd names (a pid that was reused before the open describes itself).
    pub(in super::super) fn claim(
        pid: i32,
        pgid: i32,
        us: i32,
        stat: &dyn Fn(i32) -> Option<Stat>,
    ) -> Result<Option<OwnedFd>, std::io::Error> {
        if pid == pgid || pid == us {
            return Ok(None);
        }
        let fd = pidfd_open(pid)?;
        let Some(seen) = stat(pid) else {
            return Ok(None);
        };
        if seen.ppid != us || seen.pgid != pgid || !pidfd_signal(&fd, 0) {
            return Ok(None);
        }
        Ok(Some(fd))
    }

    /// The sweep itself: passes of claim, SIGKILL through the pidfd, bounded reap, until one
    /// finds nothing or `grace` ends. A killed member's own children reach us when it dies, so
    /// the next pass finds them.
    pub(in super::super) fn sweep(
        pgid: i32,
        grace: Duration,
        subreaper: &Result<(), String>,
        stat: &dyn Fn(i32) -> Option<Stat>,
    ) -> Swept {
        let mut swept = Swept {
            killed: 0,
            limit: subreaper
                .as_ref()
                .err()
                .map(|why| format!("subreaper unavailable: {why}")),
        };
        // SAFETY: getpid never fails.
        let us = unsafe { libc::getpid() };
        let deadline = Instant::now() + grace;
        loop {
            let mut pending = Vec::new();
            for pid in children(us) {
                match claim(pid, pgid, us, stat) {
                    Ok(Some(fd)) => {
                        if pidfd_signal(&fd, libc::SIGKILL) {
                            swept.killed += 1;
                        }
                        pending.push(fd);
                    }
                    Ok(None) => {}
                    Err(error) if error.raw_os_error() == Some(libc::ENOSYS) => {
                        swept.limit = Some("pidfd unavailable (kernel older than 5.3)".into());
                        return swept;
                    }
                    Err(_) => {}
                }
            }
            if pending.is_empty() {
                return swept;
            }
            while !pending.is_empty() && Instant::now() < deadline {
                pending.retain(|fd| !pidfd_reap(fd));
                if !pending.is_empty() {
                    std::thread::sleep(POLL.min(Duration::from_millis(5)));
                }
            }
            if Instant::now() >= deadline {
                return swept;
            }
        }
    }

    /// Reaps our zombie children that are not ours to wait for: not a group leader, not in our
    /// own group (see [`super::reap_stray_zombies`]).
    pub(in super::super) fn reap_stray_zombies() {
        // SAFETY: getpid and getpgrp never fail.
        let (us, ours) = unsafe { (libc::getpid(), libc::getpgrp()) };
        for pid in children(us) {
            let Some(stat) = read_stat(pid) else { continue };
            if !stat.zombie || stat.ppid != us || stat.pgid == pid || stat.pgid == ours {
                continue;
            }
            if let Ok(Some(fd)) = claim(pid, stat.pgid, us, &read_stat) {
                let _ = pidfd_reap(&fd);
            }
        }
    }
}
