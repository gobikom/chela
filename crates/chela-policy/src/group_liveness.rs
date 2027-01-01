//! chela#372: the one liveness authority for a process group the sweeps signal raw.
//!
//! `kill(-pgid, 0)` alone cannot say whether a group still runs. Linux counts a zombie in it,
//! so a group whose only members are unreaped zombies (a container PID 1 that does not reap
//! keeps them there) looks alive. macOS answers EPERM for a zombie-only group, the same errno
//! as for a member this process may not signal, so "EPERM = gone" can hide a survivor. Both
//! ambiguous answers are settled here by the member list: a group is gone only when the list
//! shows at least one member and every one it shows has exited. A list that cannot be read,
//! or that shows no member of a group `kill` just found, keeps the group live; a group that
//! emptied in between answers ESRCH on the next poll.
//!
//! The list is a snapshot: its last running member can fork and exit before its own check,
//! and the new child is not in the list. So macOS never asks the list when `kill` succeeds (a
//! running member answered), and elsewhere two passes in a row must agree: what the first
//! pass proved exited cannot fork before the second.
//!
//! Known limit: a chain that forks and exits inside both passes still reads as gone; on Linux,
//! where the walk is in pid order, each miss also needs a child pid below the walk (pid wrap).
//!
//! Known limit: a list that hides only some members reads as all exited. Linux `hidepid=2`
//! names only another uid's process as hidden; it likely also covers a same-user process
//! that may not be inspected (not tested).
//!
//! Stated limit: where the member list is unreadable (no `/proc`, a denied list, a scan past its
//! bound, or a unix other than Linux and macOS), a zombie-only group stays live, because the
//! unreadable list cannot show that only zombies remain. A sweep then waits its grace and its
//! SIGKILL lands on the zombies. On Linux that is delivered and prints no failure line; on macOS
//! a SIGKILL to a process group that holds only zombies itself answers EPERM, so the sweep
//! prints a false "may still be running" line for the zombies. The unreadable member list only
//! keeps the group counted as live; the EPERM comes from the zombie-only group. The cost is the
//! wait and that line, never a hidden survivor.

use std::io;

/// What [`group_state`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupState {
    /// No member, or only exited (zombie) members: nothing is left to signal.
    Gone,
    /// A member is still alive.
    Live,
    /// A member list was needed but could not be read.
    Unknown,
}

/// [`GroupState`] of `pgid`: `kill(-pgid, 0)`, then the member list when that answer is
/// ambiguous (success or EPERM). A pgid of 1 or less is never probed and is never gone.
#[must_use]
pub fn group_state(pgid: i32) -> GroupState {
    match inspect_group(pgid) {
        GroupState::Unknown => GroupState::Live,
        state => state,
    }
}

/// Like [`group_state`], but distinguishes an unreadable member list from live members.
#[must_use]
pub fn inspect_group(pgid: i32) -> GroupState {
    if pgid <= 1 {
        return GroupState::Live;
    }
    // SAFETY: signal 0 only checks that the group exists and may be signalled.
    let errno = if unsafe { libc::kill(-pgid, 0) } == 0 {
        0
    } else {
        io::Error::last_os_error().raw_os_error().unwrap_or(0)
    };
    classify(errno, KILL_FINDS_ZOMBIES, || members_all_exited(pgid))
}

/// Whether `kill(-pgid, 0)` succeeds for a zombie-only group. macOS answers EPERM there, so a
/// success means a running member.
const KILL_FINDS_ZOMBIES: bool = !cfg!(target_os = "macos");

/// Ambiguous results need two scans to prove the group gone; an unreadable list is unknown.
fn classify(
    errno: i32,
    finds_zombies: bool,
    mut all_exited: impl FnMut() -> Option<bool>,
) -> GroupState {
    let ambiguous = errno == libc::EPERM || (errno == 0 && finds_zombies);
    if errno == libc::ESRCH {
        return GroupState::Gone;
    }
    if ambiguous {
        for _ in 0..2 {
            match all_exited() {
                Some(true) => {}
                Some(false) => return GroupState::Live,
                None => return GroupState::Unknown,
            }
        }
        return GroupState::Gone;
    }
    GroupState::Live
}

/// The one bound on the `/proc` scan: directory entries visited.
#[cfg(any(target_os = "linux", target_os = "android", test))]
const PROC_SCAN_MAX_ENTRIES: usize = 1 << 16;
/// The one bound on each `stat` read, fixed before any read (a fixed buffer, no growth).
#[cfg(any(target_os = "linux", target_os = "android", test))]
const PROC_STAT_MAX_BYTES: usize = 512;

/// What a member must be for [`members_in_state`] to count it done.
#[derive(Clone, Copy)]
enum MemberCheck {
    Exited,
    Stopped,
}

/// Whether every member of `pgid` is stopped or gone, so SIGCONT after SIGTERM cannot
/// cancel a pending SIGSTOP. `None` when no member list can be read or it shows no member.
pub(crate) fn all_members_stopped(pgid: i32) -> Option<bool> {
    if pgid <= 1 {
        return None;
    }
    members_all_stopped(pgid)
}

fn members_all_exited(pgid: i32) -> Option<bool> {
    members_in_state(pgid, MemberCheck::Exited)
}

fn members_all_stopped(pgid: i32) -> Option<bool> {
    members_in_state(pgid, MemberCheck::Stopped)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn members_in_state(pgid: i32, check: MemberCheck) -> Option<bool> {
    proc_members_in_state(std::path::Path::new("/proc"), pgid, check)
}

/// macOS: `proc_listpgrppids` lists zombies too; a zombie has no task info left
/// (`proc_pidinfo` fails with ESRCH) or reports `SZOMB`. A stopped member reports `SSTOP`.
#[cfg(target_os = "macos")]
fn members_in_state(pgid: i32, check: MemberCheck) -> Option<bool> {
    const CAP: usize = 256;
    let mut pids = [0 as libc::pid_t; CAP];
    let bytes = libc::c_int::try_from(std::mem::size_of_val(&pids)).ok()?;
    // SAFETY: `pids` is `bytes` long; the call writes at most that many bytes.
    let count = unsafe { libc::proc_listpgrppids(pgid, pids.as_mut_ptr().cast(), bytes) };
    let count = usize::try_from(count).ok()?;
    if count >= CAP {
        return None; // possibly truncated
    }
    // A failed call returns 0 too, so an empty list proves nothing.
    let mut shown = false;
    let size = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdshortinfo>()).ok()?;
    for &pid in &pids[..count] {
        // SAFETY: a plain C struct; all-zero is a valid value.
        let mut info: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is `size` bytes long.
        let got = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDT_SHORTBSDINFO,
                0,
                std::ptr::addr_of_mut!(info).cast(),
                size,
            )
        };
        if got == size {
            if info.pbsi_pgid != pgid as u32 {
                continue; // it left the group
            }
            let done = info.pbsi_status == libc::SZOMB
                || (matches!(check, MemberCheck::Stopped) && info.pbsi_status == libc::SSTOP);
            if !done {
                return Some(false);
            }
        } else if got > 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH) {
            return None;
        }
        shown = true;
    }
    shown.then_some(true)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn members_in_state(_pgid: i32, _check: MemberCheck) -> Option<bool> {
    None
}

/// Linux: whether every process under `root` (a `/proc`) in group `pgid` is done by
/// `check`. `None` when the list cannot be read whole (an unreadable root or entry, an
/// unparsable `stat`, a scan past [`PROC_SCAN_MAX_ENTRIES`]) or shows no member.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn proc_members_in_state(root: &std::path::Path, pgid: i32, check: MemberCheck) -> Option<bool> {
    let mut shown = false;
    for (seen, entry) in std::fs::read_dir(root).ok()?.enumerate() {
        if seen >= PROC_SCAN_MAX_ENTRIES {
            return None;
        }
        let entry = entry.ok()?;
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        let dir = entry.path();
        let mut buf = [0u8; PROC_STAT_MAX_BYTES];
        let read = match read_stat(&dir, &mut buf) {
            Ok(read) => read,
            // The process exited between the listing and the read.
            Err(e)
                if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) =>
            {
                continue
            }
            Err(_) => return None,
        };
        let (state, group) = parse_stat(&buf[..read])?;
        if group != pgid {
            continue;
        }
        // A zombie leader whose other threads still run is not exited; a stopped leader
        // counts as stopped only for the stopped check.
        let done = match state {
            b'Z' | b'X' | b'x' => single_task(&dir)?,
            b'T' | b't' if matches!(check, MemberCheck::Stopped) => true,
            _ => false,
        };
        if !done {
            return Some(false);
        }
        shown = true;
    }
    shown.then_some(true)
}

/// Whether the leader is in exit(), but has not yet become a zombie.
#[cfg(target_os = "linux")]
pub(crate) fn leader_is_exiting(pgid: i32) -> bool {
    proc_leader_is_exiting(std::path::Path::new("/proc"), pgid)
}

#[cfg(target_os = "macos")]
pub(crate) fn leader_is_exiting(pgid: i32) -> bool {
    // Defined in the macOS SDK's sys/proc_info.h.
    const PROC_FLAG_INEXIT: u32 = 4;
    // SAFETY: a plain C struct; all-zero is a valid value.
    let mut info: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of_val(&info) as libc::c_int;
    // SAFETY: `info` is `size` bytes long.
    let got = unsafe {
        libc::proc_pidinfo(
            pgid,
            libc::PROC_PIDT_SHORTBSDINFO,
            0,
            std::ptr::addr_of_mut!(info).cast(),
            size,
        )
    };
    got == size
        && info.pbsi_pgid == pgid as u32
        && info.pbsi_status != libc::SZOMB
        && info.pbsi_flags & PROC_FLAG_INEXIT != 0
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn leader_is_exiting(_pgid: i32) -> bool {
    false
}

#[cfg(any(target_os = "linux", test))]
fn proc_leader_is_exiting(root: &std::path::Path, pgid: i32) -> bool {
    const PF_EXITING: u32 = 0x4;
    let mut buf = [0; PROC_STAT_MAX_BYTES];
    let Ok(read) = read_stat(&root.join(pgid.to_string()), &mut buf) else {
        return false;
    };
    stat_fields(&buf[..read]).is_some_and(|(state, group, mut fields)| {
        // After pgrp: session, tty_nr, tpgid, flags (field 9).
        group == pgid
            && !matches!(state, b'Z' | b'X' | b'x')
            && fields
                .nth(3)
                .and_then(|flags| flags.parse::<u32>().ok())
                .is_some_and(|flags| flags & PF_EXITING != 0)
    })
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn read_stat(dir: &std::path::Path, buf: &mut [u8]) -> io::Result<usize> {
    use std::io::Read as _;
    std::fs::File::open(dir.join("stat"))?.read(buf)
}

/// Whether `dir/task` lists one thread at most (read at most two entries).
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn single_task(dir: &std::path::Path) -> Option<bool> {
    let mut tasks = std::fs::read_dir(dir.join("task")).ok()?;
    let _first = tasks.next().transpose().ok()?;
    Some(tasks.next().is_none())
}

/// `(state, pgrp)` from a `/proc/<pid>/stat` prefix: `pid (comm) state ppid pgrp ...`.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_stat(stat: &[u8]) -> Option<(u8, i32)> {
    let (state, pgrp, _) = stat_fields(stat)?;
    Some((state, pgrp))
}

/// The comm may hold spaces and `)`, so the fields start after the LAST `)`.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn stat_fields(stat: &[u8]) -> Option<(u8, i32, std::str::SplitAsciiWhitespace<'_>)> {
    let close = stat.iter().rposition(|&b| b == b')')?;
    let rest = std::str::from_utf8(&stat[close + 1..]).ok()?;
    let mut fields = rest.split_ascii_whitespace();
    let [state] = fields.next()?.as_bytes() else {
        return None;
    };
    let _ppid = fields.next()?;
    let pgrp = fields.next()?.parse::<i32>().ok()?;
    Some((*state, pgrp, fields))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    /// A fresh fake `/proc` root under the temp dir.
    fn fake_proc(tag: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("chela-372-proc-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    /// One fake process: `stat` and `tasks` thread entries.
    fn add(root: &Path, pid: u32, stat: &str, tasks: u32) {
        let dir = root.join(pid.to_string());
        std::fs::create_dir_all(dir.join("task")).unwrap();
        std::fs::write(dir.join("stat"), stat).unwrap();
        for t in 0..tasks {
            std::fs::create_dir_all(dir.join("task").join((pid + t).to_string())).unwrap();
        }
    }

    fn proc_members_all_exited(root: &Path, pgid: i32) -> Option<bool> {
        proc_members_in_state(root, pgid, MemberCheck::Exited)
    }

    #[test]
    fn proc_leader_exit_requires_the_flag_and_a_live_leader() {
        let root = fake_proc("leader-exit");
        add(&root, 100, "100 (a b) c)) R 1 100 99 0 -1 4194308", 1);
        add(&root, 101, "101 (sh) Z 1 101 99 0 -1 4", 1);
        add(&root, 102, "102 (sh) S 1 102 99 0 4 4194304", 1);
        add(&root, 103, "103 (sh) R 1 100 99 0 -1 4", 1);
        std::fs::create_dir_all(root.join("104/stat")).unwrap();
        assert!(proc_leader_is_exiting(&root, 100));
        for pgid in 101..=105 {
            assert!(!proc_leader_is_exiting(&root, pgid), "{pgid}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn decision_table() {
        let never = || -> Option<bool> { panic!("this answer needs no member list") };
        for finds_zombies in [true, false] {
            assert_eq!(
                classify(libc::ESRCH, finds_zombies, never),
                GroupState::Gone
            );
            assert_eq!(
                classify(libc::EINVAL, finds_zombies, never),
                GroupState::Live
            );
        }
        // macOS: a zombie-only group answers EPERM, so a success is a running member.
        assert_eq!(classify(0, false, never), GroupState::Live);
        for (errno, finds_zombies) in [(0, true), (libc::EPERM, true), (libc::EPERM, false)] {
            let state = |passes: [Option<bool>; 2]| {
                let mut passes = passes.into_iter();
                classify(errno, finds_zombies, || passes.next().expect("two passes"))
            };
            assert_eq!(state([Some(true), Some(true)]), GroupState::Gone, "{errno}");
            // A child forked during the first pass shows up in the second.
            assert_eq!(
                state([Some(true), Some(false)]),
                GroupState::Live,
                "{errno}"
            );
            // Only callers that can fall back distinguish an unreadable list.
            assert_eq!(state([Some(true), None]), GroupState::Unknown, "{errno}");
            assert_eq!(
                state([Some(false), Some(true)]),
                GroupState::Live,
                "{errno}"
            );
            assert_eq!(state([None, Some(true)]), GroupState::Unknown, "{errno}");
        }
        assert_eq!(group_state(1), GroupState::Live);
        assert_eq!(group_state(0), GroupState::Live);
    }

    /// Linux non-reaping PID 1: zombies left in the group are not survivors; a running
    /// member, a zombie leader with live threads, and an unreadable list are.
    #[test]
    fn proc_scan_counts_only_running_members() {
        let root = fake_proc("scan");
        add(&root, 1, "1 (init) S 0 1 1 0", 1);
        add(&root, 100, "100 (sh) Z 1 100 100 0", 1);
        add(&root, 101, "101 (a b) c)) Z 1 100 100 0", 1);
        std::fs::create_dir_all(root.join("self")).unwrap();
        assert_eq!(proc_members_all_exited(&root, 100), Some(true));
        assert_eq!(proc_members_all_exited(&root, 1), Some(false));
        add(&root, 200, "200 (threads) Z 1 200 200 0", 2);
        assert_eq!(proc_members_all_exited(&root, 200), Some(false));
        add(&root, 102, "102 (sleep) S 101 100 100 0", 1);
        assert_eq!(proc_members_all_exited(&root, 100), Some(false));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Stopped members count only for the stopped check, never as exited.
    #[test]
    fn proc_scan_distinguishes_stopped_from_running_members() {
        let root = fake_proc("stopped");
        add(&root, 100, "100 (sh) T 1 100 100 0", 1);
        add(&root, 101, "101 (sleep) t 100 100 100 0", 1);
        assert_eq!(
            proc_members_in_state(&root, 100, MemberCheck::Stopped),
            Some(true)
        );
        assert_eq!(proc_members_all_exited(&root, 100), Some(false));
        add(&root, 102, "102 (run) S 100 100 100 0", 1);
        assert_eq!(
            proc_members_in_state(&root, 100, MemberCheck::Stopped),
            Some(false)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The real member list: a group counts as stopped only once SIGSTOP has reached it.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_real_group_is_seen_stopped_and_running() {
        use std::os::unix::process::CommandExt as _;
        let mut child = std::process::Command::new("sleep")
            .arg("1000")
            .process_group(0)
            .spawn()
            .unwrap();
        let pgid = child.id() as i32;
        let before = all_members_stopped(pgid);
        // SAFETY: the group is this test's own child, not reaped yet.
        unsafe { libc::kill(-pgid, libc::SIGSTOP) };
        let stopped = (0..500).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(10));
            all_members_stopped(pgid) == Some(true)
        });
        // SAFETY: as above.
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
        child.wait().unwrap();
        assert_eq!((before, stopped), (Some(false), true));
    }

    /// An unparsable entry makes the list unknown. Every other member is a zombie, so the
    /// answer does not depend on the order `read_dir` yields them.
    #[test]
    fn proc_scan_with_an_unparsable_entry_is_unknown() {
        let root = fake_proc("garbage");
        add(&root, 100, "100 (sh) Z 1 100 100 0", 1);
        add(&root, 300, "garbage", 1);
        assert_eq!(proc_members_all_exited(&root, 100), None);
        assert_eq!(proc_members_all_exited(&root.join("missing"), 100), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A `/proc` that shows no member of the group (another pid namespace, hidden or denied
    /// entries, an empty root) proves nothing: `kill` had just found the group.
    #[test]
    fn proc_scan_that_shows_no_member_is_unknown() {
        let root = fake_proc("absent");
        assert_eq!(proc_members_all_exited(&root, 100), None);
        add(&root, 1, "1 (init) S 0 1 1 0", 1);
        assert_eq!(proc_members_all_exited(&root, 100), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The same rule on this OS's real member list: no process is in group `i32::MAX`. On
    /// macOS that is the 0 a denied `proc_listpgrppids` returns as well.
    #[test]
    fn real_member_list_that_shows_no_member_is_unknown() {
        assert_eq!(members_all_exited(i32::MAX), None);
    }

    /// What the kernel and the member list answer now, for a failure message (chela#667).
    fn seen(pgid: i32) -> String {
        // SAFETY: signal 0 on this test's own group.
        let errno = (unsafe { libc::kill(-pgid, 0) } != 0)
            .then(|| io::Error::last_os_error().raw_os_error());
        let lists = [members_all_exited(pgid), members_all_exited(pgid)];
        format!("group {pgid}: kill errno {errno:?}, members_all_exited {lists:?}")
    }

    /// The real member list shows an unreaped zombie, so a zombie-only group is still proven
    /// exited now that an empty list is not.
    #[test]
    fn real_member_list_shows_an_unreaped_zombie() {
        let mut child = spawn_reader(0);
        let pgid = child.id() as i32;
        let running = members_all_exited(pgid);
        exit_unreaped(&mut child);
        let zombie = members_all_exited(pgid);
        let at_zombie = seen(pgid);
        child.wait().unwrap();
        assert_eq!(
            (running, zombie),
            (Some(false), Some(true)),
            "while unreaped: {at_zombie}"
        );
    }

    #[test]
    fn parse_stat_takes_fields_after_the_last_paren() {
        assert_eq!(parse_stat(b"7 (x) R 1 7 7"), Some((b'R', 7)));
        assert_eq!(parse_stat(b"7 (a) Z (b)) S 1 9 9"), Some((b'S', 9)));
        assert_eq!(parse_stat(b"7 (x) RR 1 7"), None);
        assert_eq!(parse_stat(b"7 (x) R 1"), None);
        assert_eq!(parse_stat(b"7 (x) R 1 -"), None);
        assert_eq!(parse_stat(b""), None);
    }

    /// Robustness rule: the parser never panics, on a 256 KiB stack, over deep, short and
    /// random UTF-8 inputs.
    #[test]
    fn parse_stat_never_panics() {
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(|| {
                let mut inputs: Vec<Vec<u8>> = vec![
                    "(".repeat(100_000).into_bytes(),
                    ")".repeat(100_000).into_bytes(),
                    format!("1 {}Z 1 2", ")".repeat(50_000)).into_bytes(),
                ];
                for len in 0..8 {
                    inputs.push(b"1 (x) Z 1 2 ".iter().copied().take(len).collect());
                }
                let mut seed: u64 = 0x372;
                let pool = ['(', ')', ' ', 'Z', '9', '-', 'é', '\u{1F600}', '\n', '0'];
                for _ in 0..2000 {
                    let mut s = String::new();
                    for _ in 0..(seed % 64) {
                        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                        s.push(pool[(seed >> 33) as usize % pool.len()]);
                    }
                    inputs.push(s.into_bytes());
                }
                for input in &inputs {
                    let _ = parse_stat(&input[..input.len().min(PROC_STAT_MAX_BYTES)]);
                    let _ = parse_stat(input);
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// `/bin/sh -c 'read line'` in group `group` (0: its own), waiting on its stdin.
    fn spawn_reader(group: i32) -> std::process::Child {
        use std::os::unix::process::CommandExt as _;
        std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("read line")
            .stdin(std::process::Stdio::piped())
            .process_group(group)
            .spawn()
            .expect("spawn")
    }

    /// Lets `child` exit and waits for it WITHOUT reaping: it stays a zombie.
    fn exit_unreaped(child: &mut std::process::Child) {
        use std::io::Write as _;
        child.stdin.take().unwrap().write_all(b"go\n").unwrap();
        // SAFETY: waitid on our own child; WNOWAIT leaves it unreaped.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let pid = child.id() as libc::id_t;
        let rc =
            unsafe { libc::waitid(libc::P_PID, pid, &mut info, libc::WEXITED | libc::WNOWAIT) };
        assert_eq!(rc, 0);
    }

    /// The real group: live while its member runs, gone once only its zombie leader is left
    /// (before the reap), on Linux (zombie counted by `kill`) and macOS (EPERM) alike.
    #[test]
    fn real_group_is_gone_once_only_a_zombie_is_left() {
        let mut child = spawn_reader(0);
        let pgid = child.id() as i32;
        assert_eq!(group_state(pgid), GroupState::Live, "{}", seen(pgid));
        exit_unreaped(&mut child);
        // SAFETY: signal 0 on this test's own group.
        let found = unsafe { libc::kill(-pgid, 0) } == 0;
        assert_eq!(found, KILL_FINDS_ZOMBIES, "{}", seen(pgid));
        assert_eq!(
            group_state(pgid),
            GroupState::Gone,
            "zombie: {}",
            seen(pgid)
        );
        child.wait().unwrap();
        assert_eq!(
            group_state(pgid),
            GroupState::Gone,
            "reaped: {}",
            seen(pgid)
        );
    }

    /// Linux non-reaping PID 1, played by this test process: the leader is reaped, a member
    /// stays an unreaped zombie in the group. The group is gone; while the leader ran it was
    /// live.
    #[test]
    fn zombie_member_left_by_a_non_reaping_parent_is_gone() {
        let mut leader = spawn_reader(0);
        let pgid = leader.id() as i32;
        let mut member = spawn_reader(pgid);
        exit_unreaped(&mut member);
        assert_eq!(
            group_state(pgid),
            GroupState::Live,
            "the leader still runs: {}",
            seen(pgid)
        );
        exit_unreaped(&mut leader);
        leader.wait().unwrap();
        assert_eq!(
            group_state(pgid),
            GroupState::Gone,
            "zombie member: {}",
            seen(pgid)
        );
        member.wait().unwrap();
        assert_eq!(
            group_state(pgid),
            GroupState::Gone,
            "reaped: {}",
            seen(pgid)
        );
    }
}
