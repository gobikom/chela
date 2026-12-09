//! chela#651 P1a-int: the interrupt teardown for process groups — the bash tool's tree
//! and the `agent/` subprocess. The registry of live groups itself is in
//! `chela_policy::process_registry` (chela#1126: so the kernel and the MCP client can reach
//! it too) and is re-exported here, so existing callers are unchanged.

use std::io;
use std::process::ExitStatus;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

#[cfg(unix)]
use chela_kernel::interrupt::TERM_GRACE;
#[cfg(unix)]
pub use chela_policy::process_registry::signal;
pub use chela_policy::process_registry::{
    is_tracked_for_tests, kill_all, shutdown_refusal, shutting_down, track_std_child, TrackedGroup,
};

/// Leader reap bound after the group SIGKILL. With the 5 s grace and the
/// 100 ms interrupt poll the teardown stays ≤ 6 s.
pub const REAP_GRACE: Duration = Duration::from_millis(500);

/// The interrupt teardown: group SIGTERM; up to [`TERM_GRACE`] for the WHOLE
/// group to exit (the leader is reaped as soon as it does); SIGKILL whatever
/// is left; the leader reaped within [`REAP_GRACE`].
///
/// # Errors
/// The leader could not be reaped, so a process may still exist.
#[cfg(unix)]
pub async fn terminate(
    child: &mut tokio::process::Child,
    group: &TrackedGroup,
) -> io::Result<ExitStatus> {
    signal(group.pgid(), libc::SIGTERM);
    let deadline = Instant::now() + TERM_GRACE;
    let mut status = None;
    let mut wait_error = None;
    let mut gone = false;
    while Instant::now() < deadline {
        if status.is_none() {
            // An error here must not skip the SIGKILL below: keep it, report it.
            match child.try_wait() {
                Ok(reaped) => status = reaped,
                Err(error) => {
                    wait_error = Some(error);
                    break;
                }
            }
        }
        if status.is_some() && !signal(group.pgid(), 0) {
            gone = true; // leader reaped and no member left
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !gone {
        signal(group.pgid(), libc::SIGKILL);
    }
    if let Some(error) = wait_error {
        // Still try to reap the killed leader; report the error only if that fails.
        return match tokio::time::timeout(REAP_GRACE, child.wait()).await {
            Ok(Ok(status)) => Ok(status),
            _ => Err(error),
        };
    }
    if let Some(status) = status {
        return Ok(status);
    }
    match tokio::time::timeout(REAP_GRACE, child.wait()).await {
        Ok(status) => status,
        Err(_) => Err(io::Error::other(format!(
            "process group {} was killed but its leader was not reaped within {} ms",
            group.pgid(),
            REAP_GRACE.as_millis()
        ))),
    }
}

/// chela#1178 T4 PR-3, Windows: end the whole job (there is no SIGTERM grace for a job
/// object), then reap the leader within [`REAP_GRACE`].
///
/// # Errors
/// The job could not be terminated, or the leader was not reaped, so a process may exist.
#[cfg(windows)]
pub async fn terminate(
    child: &mut tokio::process::Child,
    group: &TrackedGroup,
) -> io::Result<ExitStatus> {
    let pid = group.pgid() as u32;
    let mut ended = chela_policy::process_registry::terminate_tree(pid);
    if !ended {
        // Fallback: closing the job ends its members (KILL_ON_JOB_CLOSE).
        ended = chela_policy::process_registry::close_tree(pid);
    }
    match tokio::time::timeout(REAP_GRACE, child.wait()).await {
        Ok(status) if ended => status,
        Ok(status) => status.and_then(|_| {
            Err(io::Error::other(
                "TerminateJobObject failed; a process may still exist",
            ))
        }),
        Err(_) => Err(io::Error::other(format!(
            "job {} {} but its leader was not reaped within {} ms",
            group.pgid(),
            if ended {
                "was terminated"
            } else {
                "could not be terminated"
            },
            REAP_GRACE.as_millis()
        ))),
    }
}

/// chela#1178 T4: off unix and Windows no group is ever tracked (the gated spawn sites
/// refuse first), so there is nothing to tear down; the stub reports that instead of
/// pretending to signal.
///
/// # Errors
/// Always: process-tree supervision is unsupported on this OS.
#[cfg(all(not(unix), not(windows)))]
pub async fn terminate(
    _child: &mut tokio::process::Child,
    _group: &TrackedGroup,
) -> io::Result<ExitStatus> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "process-tree supervision is unsupported on this OS",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    /// `kill_all` reaches every tracked group in the process, so these tests take turns.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn serial() -> MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn spawn_group(script: &str) -> (tokio::process::Child, TrackedGroup) {
        let child = tokio::process::Command::new("sh")
            .args(["-c", script])
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .expect("spawn");
        let group = TrackedGroup::new(child.id().expect("pid")).expect("registered");
        (child, group)
    }

    /// Clears the shutdown flag when the test ends, panic included, so a `kill_all` here
    /// cannot refuse the spawns of a later test in this binary.
    struct ShutdownReset;

    impl Drop for ShutdownReset {
        fn drop(&mut self) {
            chela_policy::process_registry::reset_shutdown_for_tests();
        }
    }

    /// Members of the group that are still RUNNING (zombies excluded: a
    /// SIGKILLed member whose parent died is reaped by init asynchronously,
    /// and `kill(-pgid, 0)` still counts it).
    #[cfg(target_os = "linux")]
    fn group_alive(group: &TrackedGroup) -> bool {
        std::fs::read_dir("/proc")
            .expect("/proc")
            .filter_map(Result::ok)
            .filter_map(|entry| std::fs::read_to_string(entry.path().join("stat")).ok())
            .any(|stat| {
                // pid (comm) state ppid pgrp …  — comm may contain spaces.
                let Some(after) = stat.rsplit_once(") ").map(|(_, rest)| rest) else {
                    return false;
                };
                let fields: Vec<&str> = after.split_whitespace().collect();
                fields.len() > 2 && fields[0] != "Z" && fields[2] == group.pgid().to_string()
            })
    }

    /// No `/proc` off Linux (chela#1008): `ps` lists each process's group and state.
    #[cfg(not(target_os = "linux"))]
    fn group_alive(group: &TrackedGroup) -> bool {
        let out = std::process::Command::new("ps")
            .args(["-A", "-o", "pgid=,stat="])
            .output()
            .expect("ps");
        assert!(out.status.success(), "ps failed: {out:?}");
        String::from_utf8_lossy(&out.stdout).lines().any(|line| {
            let mut fields = line.split_whitespace();
            fields.next() == Some(group.pgid().to_string().as_str())
                && fields.next().is_some_and(|state| !state.starts_with('Z'))
        })
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
    }

    /// A group that ignores SIGTERM gets the full grace, then SIGKILL; the
    /// leader is reaped, no member survives, and the registry forgets it.
    #[test]
    fn terminate_kills_a_sigterm_ignoring_group_after_the_grace() {
        let _serial = serial();
        let rt = runtime();
        let _context = rt.enter(); // tokio's Command spawns inside a runtime
        let (mut child, group) = spawn_group("trap '' TERM; sleep 30 & while :; do sleep 1; done");
        let pgid = group.pgid();
        std::thread::sleep(Duration::from_millis(300)); // let the trap install
        assert!(group_alive(&group), "positive control: the group runs");
        let start = Instant::now();
        let status = rt.block_on(terminate(&mut child, &group)).expect("reaped");
        let took = start.elapsed();
        assert!(!status.success());
        assert!(
            took >= Duration::from_millis(4_500) && took < Duration::from_secs(6),
            "{took:?}"
        );
        assert!(!group_alive(&group), "a member survived the teardown");
        assert!(is_tracked_for_tests(pgid));
        drop(group);
        assert!(
            !is_tracked_for_tests(pgid),
            "dropped group still registered"
        );
    }

    /// The grace covers the WHOLE group: the leader dies on SIGTERM at once,
    /// but a member that ignores it still gets the grace before SIGKILL (not
    /// killed the moment the leader is reaped), and is gone afterwards.
    #[test]
    fn the_grace_applies_to_the_whole_group_not_only_the_leader() {
        let _serial = serial();
        let rt = runtime();
        let _context = rt.enter(); // tokio's Command spawns inside a runtime
        let (mut child, group) = spawn_group("(trap '' TERM; sleep 30) & sleep 30");
        std::thread::sleep(Duration::from_millis(300));
        assert!(group_alive(&group), "positive control: the group runs");
        let start = Instant::now();
        rt.block_on(terminate(&mut child, &group)).expect("reaped");
        let took = start.elapsed();
        // The SIGKILLed member may need a moment to exit after `terminate` returns.
        let settle = Instant::now();
        while group_alive(&group) && settle.elapsed() < Duration::from_millis(500) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            took >= Duration::from_millis(4_500),
            "member SIGKILLed early ({took:?})"
        );
        assert!(took < Duration::from_secs(6), "{took:?}");
        assert!(!group_alive(&group), "the TERM-ignoring member survived");
    }

    /// chela#1008: `kill_all`, the SIGKILL-only exit sweep, SIGKILLs every tracked group,
    /// a TERM-ignoring member included.
    #[test]
    fn kill_all_kills_every_tracked_group() {
        let _serial = serial();
        let _reset = ShutdownReset;
        let rt = runtime();
        let _context = rt.enter(); // tokio's Command spawns inside a runtime
        let (mut child, group) = spawn_group("(trap '' TERM; sleep 30) & sleep 30");
        std::thread::sleep(Duration::from_millis(300));
        assert!(group_alive(&group), "positive control: the group runs");
        kill_all();
        rt.block_on(child.wait()).expect("leader reaped");
        let settle = Instant::now();
        while group_alive(&group) && settle.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!group_alive(&group), "a member survived kill_all");
    }
}
