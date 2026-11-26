//! chela#651 P1a-int: process groups a session interrupt tears down — the bash
//! tool's tree and the `agent/` subprocess. One teardown for both, and a
//! registry of the live groups so a second terminal signal can SIGKILL them
//! before the process exits.

use std::io;
use std::process::ExitStatus;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use chela_kernel::interrupt::TERM_GRACE;

/// Leader reap bound after the group SIGKILL. With the 5 s grace and the
/// 100 ms interrupt poll the teardown stays ≤ 6 s.
pub const REAP_GRACE: Duration = Duration::from_millis(500);

/// The live groups and the shutdown flag, under ONE lock (chela#1010): a registration
/// and the exit sweep cannot interleave, so a group either registers before the sweep
/// (and is killed by it) or sees the flag (and is killed by its own registration).
struct Registry {
    groups: Vec<i32>,
    shutting_down: bool,
}

static LIVE: Mutex<Registry> = Mutex::new(Registry {
    groups: Vec::new(),
    shutting_down: false,
});

fn live() -> MutexGuard<'static, Registry> {
    LIVE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// True once [`kill_all`] has run: the process is exiting and spawns must be refused.
/// A pre-spawn check of this is an optimisation; [`TrackedGroup::new`] closes the race.
#[must_use]
pub fn shutting_down() -> bool {
    live().shutting_down
}

/// The error a spawn site returns once shutdown has begun.
#[must_use]
pub fn shutdown_refusal() -> io::Error {
    io::Error::other("refused: chela is shutting down, no new process group may start")
}

/// Test support: a test that called [`kill_all`] clears the flag again, so later spawns
/// in the same test binary are not refused. Never called by production code.
#[doc(hidden)]
pub fn reset_shutdown_for_tests() {
    live().shutting_down = false;
}

/// A live process group (`process_group(0)`, so pgid == leader pid),
/// registered until dropped.
pub struct TrackedGroup {
    pgid: i32,
}

impl TrackedGroup {
    /// Registers the group `leader_pid` leads.
    ///
    /// # Errors
    /// Shutdown has begun ([`kill_all`] ran): the group is NOT registered, it is
    /// SIGKILLed here — the signal the sweep it raced would have sent — and the caller
    /// must reap the leader and report a refused spawn.
    pub fn new(leader_pid: u32) -> io::Result<Self> {
        Self::register(leader_pid).map_err(|(error, _killed)| error)
    }

    /// As [`Self::new`]; a refusal also says whether the group's SIGKILL was delivered
    /// (or the group was already gone), i.e. whether the leader will exit and can be
    /// waited for without blocking.
    fn register(leader_pid: u32) -> Result<Self, (io::Error, bool)> {
        let pgid = leader_pid as i32;
        let mut registry = live();
        if registry.shutting_down {
            // A SIGKILL that failed for a reason other than "already gone" is said in the
            // error (chela#1062), not dropped.
            let failure = kill_failure(signal(pgid, libc::SIGKILL), last_errno());
            let killed = failure.is_none();
            return Err((
                match failure {
                    Some(why) => io::Error::other(format!("{}; {why}", shutdown_refusal())),
                    None => shutdown_refusal(),
                },
                killed,
            ));
        }
        registry.groups.push(pgid);
        Ok(Self { pgid })
    }
}

impl Drop for TrackedGroup {
    fn drop(&mut self) {
        live().groups.retain(|pgid| *pgid != self.pgid);
    }
}

fn last_errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// `None` when the SIGKILL landed or the group was already gone (ESRCH); otherwise the
/// reason the group may still be running.
fn kill_failure(delivered: bool, errno: i32) -> Option<String> {
    if delivered || errno == libc::ESRCH {
        return None;
    }
    Some(format!(
        "SIGKILL of the refused group failed (errno {errno}); it may still be running"
    ))
}

/// Registers a `std` child that leads its own group (`process_group(0)`). Refused once
/// shutdown has begun: the group was killed by the registration. The leader is reaped
/// here without ever blocking on a leader that may still run (chela#1062).
///
/// # Errors
/// Shutdown has begun; the message adds what could not be done to the leader.
pub fn track_std_child(child: &mut std::process::Child) -> io::Result<TrackedGroup> {
    TrackedGroup::register(child.id()).map_err(|(error, killed)| {
        match reap_after_refusal(child, killed) {
            Some(why) => io::Error::other(format!("{error}; {why}")),
            None => error,
        }
    })
}

/// `None` once the leader is reaped. `killed`: the SIGKILL landed, so a plain `wait` is
/// bounded; otherwise poll for at most [`REFUSAL_REAP_BOUND`].
fn reap_after_refusal(child: &mut std::process::Child, killed: bool) -> Option<String> {
    if killed {
        return child
            .wait()
            .err()
            .map(|e| format!("leader wait failed: {e}"));
    }
    let deadline = Instant::now() + REFUSAL_REAP_BOUND;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return None,
            Ok(None) if Instant::now() >= deadline => return Some("leader not reaped".to_string()),
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Some(format!("leader wait failed: {e}")),
        }
    }
}

const REFUSAL_REAP_BOUND: Duration = Duration::from_secs(1);

/// Test support: whether `pgid` is currently registered.
#[doc(hidden)]
#[must_use]
pub fn is_tracked_for_tests(pgid: i32) -> bool {
    live().groups.contains(&pgid)
}

fn signal(pgid: i32, signal: libc::c_int) -> bool {
    // SAFETY: kill(2) on a group this process created; ESRCH means it is gone.
    unsafe { libc::kill(-pgid, signal) == 0 }
}

/// SIGKILL every live tracked group — the last act before the process exits, so no
/// tree outlives it. Marks the shutdown in the same critical section: every later
/// registration is refused (chela#1010).
pub fn kill_all() {
    let mut registry = live();
    registry.shutting_down = true;
    for pgid in &registry.groups {
        if let Some(why) = kill_failure(signal(*pgid, libc::SIGKILL), last_errno()) {
            eprintln!("[chela] exit sweep, group {pgid}: {why}");
        }
    }
}

/// The interrupt teardown: group SIGTERM; up to [`TERM_GRACE`] for the WHOLE
/// group to exit (the leader is reaped as soon as it does); SIGKILL whatever
/// is left; the leader reaped within [`REAP_GRACE`].
///
/// # Errors
/// The leader could not be reaped, so a process may still exist.
pub async fn terminate(
    child: &mut tokio::process::Child,
    group: &TrackedGroup,
) -> io::Result<ExitStatus> {
    signal(group.pgid, libc::SIGTERM);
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
        if status.is_some() && !signal(group.pgid, 0) {
            gone = true; // leader reaped and no member left
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !gone {
        signal(group.pgid, libc::SIGKILL);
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
            group.pgid,
            REAP_GRACE.as_millis()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            reset_shutdown_for_tests();
        }
    }

    /// `kill(-pgid, 0)` under a bound: true once no member (a zombie counts until it is
    /// reaped) is left.
    fn group_gone_within(pgid: i32, bound: Duration) -> bool {
        let start = Instant::now();
        while signal(pgid, 0) {
            if start.elapsed() >= bound {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        true
    }

    /// chela#1062: only a SIGKILL that failed for a reason other than "gone" is reported.
    #[test]
    fn kill_failure_reports_everything_but_delivery_and_esrch() {
        assert!(kill_failure(true, 0).is_none());
        assert!(kill_failure(false, libc::ESRCH).is_none());
        let why = kill_failure(false, libc::EPERM).expect("EPERM is a failure");
        assert!(why.contains(&libc::EPERM.to_string()), "{why}");
    }

    /// chela#1062 review I1: a refusal whose SIGKILL did not land must not block on a
    /// leader that is still running.
    #[test]
    fn refusal_with_an_undelivered_kill_returns_promptly_and_says_so() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn");
        let start = Instant::now();
        let why = reap_after_refusal(&mut child, false).expect("still running");
        assert!(why.contains("leader not reaped"), "{why}");
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "{:?}",
            start.elapsed()
        );
        let _ = child.kill();
        assert!(
            reap_after_refusal(&mut child, true).is_none(),
            "reaped once killed"
        );
    }

    /// chela#1062: a `std` child registers, and unregisters when the guard drops.
    #[test]
    fn track_std_child_registers_until_dropped() {
        use std::os::unix::process::CommandExt as _;
        let _serial = serial();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .expect("spawn");
        let pgid = child.id() as i32;
        let group = track_std_child(&mut child).expect("registered");
        assert!(is_tracked_for_tests(pgid));
        drop(group);
        assert!(!is_tracked_for_tests(pgid));
        let _ = child.kill();
        let _ = child.wait();
    }

    /// chela#1010 (T-S1a): once the exit sweep has begun, registering a live group is
    /// refused and that group is killed — it cannot outlive the sweep unregistered.
    #[test]
    fn registration_after_kill_all_is_refused_and_the_group_is_gone() {
        use std::os::unix::process::CommandExt as _;
        let _serial = serial();
        let _reset = ShutdownReset;
        kill_all();
        assert!(shutting_down(), "kill_all marks the shutdown");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .expect("spawn");
        let pgid = child.id() as i32;
        assert!(signal(pgid, 0), "positive control: the group runs");
        let refused = TrackedGroup::new(child.id());
        assert!(refused.is_err(), "registration during shutdown must fail");
        assert!(
            !live().groups.contains(&pgid),
            "a refused group is not registered"
        );
        let status = child.wait().expect("reap");
        assert!(
            !status.success(),
            "the refused group was killed: {status:?}"
        );
        assert!(
            group_gone_within(pgid, Duration::from_secs(5)),
            "group {pgid} survived"
        );
    }

    /// chela#1010 (T-S1b): spawns that overlap the sweep. Every group is either swept by
    /// `kill_all` (it registered first) or killed by its own registration (it lost the
    /// race); none is left running. Perturbation: drop the flag check in
    /// `TrackedGroup::new` and the late registrations survive.
    #[test]
    fn spawns_overlapping_kill_all_leave_no_live_group() {
        use std::os::unix::process::CommandExt as _;
        const THREADS: usize = 8;
        let _serial = serial();
        let _reset = ShutdownReset;
        let start = std::sync::Arc::new(std::sync::Barrier::new(THREADS + 1));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let workers: Vec<_> = (0..THREADS)
            .map(|_| {
                let (start, stop) = (std::sync::Arc::clone(&start), std::sync::Arc::clone(&stop));
                std::thread::spawn(move || {
                    start.wait();
                    let mut spawned = Vec::new();
                    // Spawn until the sweep refuses one, so every worker overlaps it; `stop`
                    // only bounds the loop when nothing is ever refused (the perturbation).
                    while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                        let child = std::process::Command::new("sleep")
                            .arg("30")
                            .process_group(0)
                            .spawn()
                            .expect("spawn");
                        // The guard is kept to the end: a drop would only unregister.
                        let group = TrackedGroup::new(child.id());
                        let refused = group.is_err();
                        spawned.push((child, group));
                        if refused {
                            break;
                        }
                    }
                    spawned
                })
            })
            .collect();
        start.wait();
        // Some groups must register first: wait for one, bounded, not a fixed pause.
        let deadline = Instant::now() + Duration::from_secs(5);
        while live().groups.is_empty() {
            assert!(
                Instant::now() < deadline,
                "no worker registered a group within 5s"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        kill_all();
        std::thread::sleep(Duration::from_millis(30));
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut spawned = Vec::new();
        for worker in workers {
            spawned.extend(worker.join().expect("worker"));
        }
        let refused = spawned.iter().filter(|(_, group)| group.is_err()).count();
        let registered = spawned.len() - refused;
        let mut survivors = Vec::new();
        for (child, _group) in &mut spawned {
            let pgid = child.id() as i32;
            // Reap first: a zombie leader still answers kill(-pgid, 0).
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut reaped = false;
            while Instant::now() < deadline {
                if child.try_wait().expect("try_wait").is_some() {
                    reaped = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if !reaped || !group_gone_within(pgid, Duration::from_secs(1)) {
                survivors.push(pgid);
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        assert!(
            survivors.is_empty(),
            "groups outlived the sweep: {survivors:?}"
        );
        assert!(
            refused > 0 && registered > 0,
            "the sweep did not land between spawns ({registered} registered, {refused} refused)"
        );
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
                fields.len() > 2 && fields[0] != "Z" && fields[2] == group.pgid.to_string()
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
            fields.next() == Some(group.pgid.to_string().as_str())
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
        let pgid = group.pgid;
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
        assert!(live().groups.contains(&pgid));
        drop(group);
        assert!(
            !live().groups.contains(&pgid),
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

    /// chela#1008: `kill_all`, the one-shot exit sweep, SIGKILLs every tracked group,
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
