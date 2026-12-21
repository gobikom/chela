//! chela#307 item 1: the descendants a subagent leader leaves behind once the leader is gone.
//!
//! INVARIANT (Linux): a process that is still in the subagent's process group when its leader
//! is reaped, by us or elsewhere, is killed by that subagent's owner. Members are found by
//! scanning `/proc` for the pgid. Each candidate gets a pidfd FIRST, then its `/proc` stat is
//! read again and must show the same pgid, a start time not before the leader's, and a live
//! process; then signal 0 through the pidfd proves it is still that process; only then is
//! SIGKILL sent, through the pidfd. Exit is confirmed by polling the pidfd. `kill(-pgid)` is
//! never sent once the leader is gone, and nothing is ever waited for with `waitpid`: no
//! subreaper is set, so orphans go back to init, which reaps them as it always did.
//!
//! macOS has no pidfd: the group kill before the leader is reaped stays the only reach, and a
//! leader reaped elsewhere says so in its note. Other unix targets match.

/// What a sweep did: how many group members it killed, and why it could not reach the rest.
#[cfg_attr(not(unix), allow(dead_code))]
pub(super) struct Swept {
    pub killed: usize,
    /// `Some` when descendants may survive, naming the reason.
    pub limit: Option<String>,
}

/// Kills the members `pgid` still holds after its leader is gone, within `grace`.
/// `leader_start` is the leader's `/proc` start time, read while it was unreaped.
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
pub(super) fn sweep(pgid: i32, leader_start: Option<u64>, grace: std::time::Duration) -> Swept {
    #[cfg(target_os = "linux")]
    {
        linux::sweep(
            pgid,
            leader_start,
            grace,
            &linux::pidfd_open,
            &linux::read_stat,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        Swept {
            killed: 0,
            limit: Some(
                if cfg!(target_os = "macos") {
                    "macOS: no subreaper"
                } else {
                    "no pidfd on this platform"
                }
                .to_owned(),
            ),
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) mod linux {
    use super::Swept;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::time::{Duration, Instant};

    /// Passes over `/proc`: members that fork while being killed are caught by the next one.
    const MAX_PASSES: usize = 3;

    /// The fields of `/proc/<pid>/stat` the verification needs.
    pub(in super::super) struct Stat {
        pub pgid: i32,
        pub start: u64,
        pub zombie: bool,
    }

    /// Parses one stat line: `pid (comm) S ppid pgrp ...`; `comm` may hold spaces and parens,
    /// so the fields are read after its LAST closing paren. Field 22 is the start time.
    fn parse_stat(line: &str) -> Option<Stat> {
        let rest = line.get(line.rfind(')')? + 1..)?;
        let fields: Vec<&str> = rest.split_whitespace().collect();
        Some(Stat {
            pgid: fields.get(2)?.parse().ok()?,
            start: fields.get(19)?.parse().ok()?,
            zombie: *fields.first()? == "Z",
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

    /// Whether the process behind the pidfd has exited, waiting at most `wait`. The pidfd
    /// becomes readable on exit for any process, not only for our children.
    fn pidfd_exited(fd: &OwnedFd, wait: Duration) -> bool {
        let mut poll = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = wait.as_millis().min(i32::MAX as u128) as libc::c_int;
        // SAFETY: one valid pollfd; the timeout bounds the call.
        unsafe { libc::poll(&mut poll, 1, ms) == 1 }
    }

    /// Pids with a `/proc` entry, or `None` when `/proc` cannot be listed.
    fn all_pids() -> Option<Vec<i32>> {
        let procs = std::fs::read_dir("/proc").ok()?;
        Some(
            procs
                .flatten()
                .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
                .collect(),
        )
    }

    /// The sweep: up to [`MAX_PASSES`] scans of `/proc` for `pgid`. A candidate is killed only
    /// after `open` (its pidfd), then `verify` (a second stat read: same pgid, start time not
    /// before `leader_start`, not a zombie), then signal 0 through the pidfd. Exit is polled
    /// on the pidfds within `grace`. Anything that stops the sweep from being complete is
    /// named in `limit`.
    pub(in super::super) fn sweep(
        pgid: i32,
        leader_start: Option<u64>,
        grace: Duration,
        open: &dyn Fn(i32) -> std::io::Result<OwnedFd>,
        verify: &dyn Fn(i32) -> Option<Stat>,
    ) -> Swept {
        let mut swept = Swept {
            killed: 0,
            limit: None,
        };
        let Some(leader_start) = leader_start else {
            swept.limit = Some("leader start time unreadable".into());
            return swept;
        };
        let deadline = Instant::now() + grace;
        for _ in 0..MAX_PASSES {
            let Some(pids) = all_pids() else {
                swept.limit = Some("/proc unreadable".into());
                return swept;
            };
            let mut pending = Vec::new();
            for pid in pids {
                // Cheap filter first: only a stat that already shows the group is opened.
                if pid == pgid || read_stat(pid).is_none_or(|s| s.pgid != pgid || s.zombie) {
                    continue;
                }
                let fd = match open(pid) {
                    Ok(fd) => fd,
                    Err(error) if error.raw_os_error() == Some(libc::ESRCH) => continue,
                    Err(error) => {
                        swept.limit = Some(format!("pidfd_open unavailable: {error}"));
                        return swept;
                    }
                };
                let same = verify(pid)
                    .is_some_and(|s| s.pgid == pgid && s.start >= leader_start && !s.zombie);
                if same && pidfd_signal(&fd, 0) && pidfd_signal(&fd, libc::SIGKILL) {
                    swept.killed += 1;
                    pending.push(fd);
                }
            }
            if pending.is_empty() {
                return swept;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if !pending.iter().all(|fd| pidfd_exited(fd, left)) {
                swept.limit = Some("a killed group member was still present".into());
                return swept;
            }
        }
        swept
    }
}
