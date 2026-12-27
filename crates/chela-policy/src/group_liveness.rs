//! chela#372: the one liveness authority for a process group the sweeps signal raw.
//!
//! `kill(-pgid, 0)` alone cannot say whether a group still runs. Linux counts a zombie in it,
//! so a group whose only members are unreaped zombies (a container PID 1 that does not reap
//! keeps them there) looks alive. macOS answers EPERM for a zombie-only group, the same errno
//! as for a member this process may not signal, so "EPERM = gone" can hide a survivor. Both
//! ambiguous answers are settled here by the member list: a group is gone only when every
//! listed member has exited. A list that cannot be read keeps the group live.
//!
//! Stated limit: where the member list is unreadable (no `/proc`, a scan past its bound, or a
//! unix other than Linux and macOS), a zombie-only group stays live. A sweep then waits its
//! grace and its SIGKILL lands on the zombies (delivered, so no failure line): the cost is the
//! wait, never a hidden survivor.

use std::io;

/// What [`group_state`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupState {
    /// No member, or only exited (zombie) members: nothing is left to signal.
    Gone,
    /// A member runs, or its absence cannot be proven.
    Live,
}

/// [`GroupState`] of `pgid`: `kill(-pgid, 0)`, then the member list when that answer is
/// ambiguous (success or EPERM). A pgid of 1 or less is never probed and is never gone.
#[must_use]
pub fn group_state(pgid: i32) -> GroupState {
    if pgid <= 1 {
        return GroupState::Live;
    }
    // SAFETY: signal 0 only checks that the group exists and may be signalled.
    let errno = if unsafe { libc::kill(-pgid, 0) } == 0 {
        0
    } else {
        io::Error::last_os_error().raw_os_error().unwrap_or(0)
    };
    classify(errno, || members_all_exited(pgid))
}

/// The decision: ESRCH is gone; success or EPERM is gone only when `all_exited` proves it;
/// every other errno is live.
fn classify(errno: i32, all_exited: impl FnOnce() -> Option<bool>) -> GroupState {
    match errno {
        libc::ESRCH => GroupState::Gone,
        0 | libc::EPERM => match all_exited() {
            Some(true) => GroupState::Gone,
            _ => GroupState::Live,
        },
        _ => GroupState::Live,
    }
}

/// The one bound on the `/proc` scan: directory entries visited.
#[cfg(any(target_os = "linux", target_os = "android", test))]
const PROC_SCAN_MAX_ENTRIES: usize = 1 << 16;
/// The one bound on each `stat` read, fixed before any read (a fixed buffer, no growth).
#[cfg(any(target_os = "linux", target_os = "android", test))]
const PROC_STAT_MAX_BYTES: usize = 512;

#[cfg(any(target_os = "linux", target_os = "android"))]
fn members_all_exited(pgid: i32) -> Option<bool> {
    proc_members_all_exited(std::path::Path::new("/proc"), pgid)
}

/// macOS: `proc_listpgrppids` lists zombies too; a zombie has no task info left
/// (`proc_pidinfo` fails with ESRCH) or reports `SZOMB`.
#[cfg(target_os = "macos")]
fn members_all_exited(pgid: i32) -> Option<bool> {
    const CAP: usize = 256;
    let mut pids = [0 as libc::pid_t; CAP];
    let bytes = libc::c_int::try_from(std::mem::size_of_val(&pids)).ok()?;
    // SAFETY: `pids` is `bytes` long; the call writes at most that many bytes.
    let count = unsafe { libc::proc_listpgrppids(pgid, pids.as_mut_ptr().cast(), bytes) };
    let count = usize::try_from(count).ok()?;
    if count >= CAP {
        return None; // possibly truncated
    }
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
            if info.pbsi_pgid == pgid as u32 && info.pbsi_status != libc::SZOMB {
                return Some(false);
            }
        } else if got > 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH) {
            return None;
        }
    }
    Some(true)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn members_all_exited(_pgid: i32) -> Option<bool> {
    None
}

/// Linux: whether every process under `root` (a `/proc`) in group `pgid` has exited. `None`
/// when the list cannot be read whole: an unreadable root or entry, an unparsable `stat`, or
/// a scan past [`PROC_SCAN_MAX_ENTRIES`].
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn proc_members_all_exited(root: &std::path::Path, pgid: i32) -> Option<bool> {
    use std::io::Read as _;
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
        let read = std::fs::File::open(dir.join("stat")).and_then(|mut file| file.read(&mut buf));
        let read = match read {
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
        // A zombie leader whose other threads still run is not exited.
        if !matches!(state, b'Z' | b'X' | b'x') || !single_task(&dir)? {
            return Some(false);
        }
    }
    Some(true)
}

/// Whether `dir/task` lists one thread at most (read at most two entries).
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn single_task(dir: &std::path::Path) -> Option<bool> {
    let mut tasks = std::fs::read_dir(dir.join("task")).ok()?;
    let _first = tasks.next().transpose().ok()?;
    Some(tasks.next().is_none())
}

/// `(state, pgrp)` from a `/proc/<pid>/stat` prefix: `pid (comm) state ppid pgrp ...`. The
/// comm may hold spaces and `)`, so the fields start after the LAST `)`.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_stat(stat: &[u8]) -> Option<(u8, i32)> {
    let close = stat.iter().rposition(|&b| b == b')')?;
    let rest = std::str::from_utf8(&stat[close + 1..]).ok()?;
    let mut fields = rest.split_ascii_whitespace();
    let [state] = fields.next()?.as_bytes() else {
        return None;
    };
    let _ppid = fields.next()?;
    let pgrp = fields.next()?.parse::<i32>().ok()?;
    Some((*state, pgrp))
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

    #[test]
    fn decision_table() {
        let never = || -> Option<bool> { panic!("ESRCH needs no member list") };
        assert_eq!(classify(libc::ESRCH, never), GroupState::Gone);
        for errno in [0, libc::EPERM] {
            assert_eq!(classify(errno, || Some(true)), GroupState::Gone, "{errno}");
            assert_eq!(classify(errno, || Some(false)), GroupState::Live, "{errno}");
            // Stated limit: an unreadable member list keeps the group live.
            assert_eq!(classify(errno, || None), GroupState::Live, "{errno}");
        }
        assert_eq!(classify(libc::EINVAL, || Some(true)), GroupState::Live);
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
        assert_eq!(proc_members_all_exited(&root, 4242), Some(true));
        assert_eq!(proc_members_all_exited(&root, 1), Some(false));
        add(&root, 200, "200 (threads) Z 1 200 200 0", 2);
        assert_eq!(proc_members_all_exited(&root, 200), Some(false));
        add(&root, 102, "102 (sleep) S 101 100 100 0", 1);
        assert_eq!(proc_members_all_exited(&root, 100), Some(false));
        add(&root, 300, "garbage", 1);
        assert_eq!(proc_members_all_exited(&root, 100), None);
        assert_eq!(proc_members_all_exited(&root.join("missing"), 100), None);
        let _ = std::fs::remove_dir_all(&root);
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
        assert_eq!(group_state(pgid), GroupState::Live);
        exit_unreaped(&mut child);
        assert_eq!(group_state(pgid), GroupState::Gone);
        child.wait().unwrap();
        assert_eq!(group_state(pgid), GroupState::Gone);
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
        assert_eq!(group_state(pgid), GroupState::Live, "the leader still runs");
        exit_unreaped(&mut leader);
        leader.wait().unwrap();
        assert_eq!(group_state(pgid), GroupState::Gone);
        member.wait().unwrap();
        assert_eq!(group_state(pgid), GroupState::Gone);
    }
}
