//! chela#285: read-only access to a linked worktree's git metadata. A child of `sandbox`,
//! shared by the Seatbelt and the Linux backends. Invariant: the only extra tree the confined
//! child may read is the canonical common git dir `C` of the workspace's own linked worktree,
//! and only when every step of [`linked_worktree_common`] passes. Anything else returns
//! `None`, and the confinement is then exactly what it was before.
//!
//! chela#327: a registration whose worktree dir was removed without `git worktree prune` still
//! validates when an untrusted repo is later placed at the same path with a gitfile naming it
//! (git itself only checks that the back-pointer target exists). As defence in depth the
//! gitfile's ctime (the kernel sets it and userspace can only move it forward, unlike mtime or
//! macOS birthtime) must not be later than the mtime of `G/HEAD`, which lives in C where the
//! confined child cannot write. Anything we cannot decide (no HEAD, odd file types) is no grant.
//!
//! Threat model of that check. It stops: a clone or extract (new file, new ctime) at a stale
//! registration path. It does NOT stop, and is not meant to: (I1) a directory that already
//! existed before the registration and is then `mv`ed onto the path, because a directory rename
//! keeps the child's ctime; (M1) a gitfile already planted at the stale path, which passes once
//! the user runs a git write in C that rewrites `G/HEAD` (e.g. `git branch -m` on the branch the
//! stale worktree had checked out; a gitfile written after that refresh still fails). I1 needs
//! an attacker-prepared tree plus a predicted registration name; M1 needs both a planted tree
//! and that user action in C. The impact of either is
//! read-only access to C's git data (refs, objects, config); nothing in C becomes writable.
//! No further timestamp heuristics are planned.
//! The grant stays automatic, with no opt-in (chela#363, 363.2); docs/sandbox.md
//! "Sandbox configuration" documents I1, M1 and how a user avoids the grant.
//!
//! Fail-closed side effects on a LEGITIMATE worktree: anything that bumps the gitfile's ctime
//! without rewriting `G/HEAD` silently drops the grant (chmod, touch, xattr or quarantine
//! changes on `.git`, `git worktree move`, `git worktree repair`, restoring from a backup). The
//! child then sees a plain permission denied on C; no diagnostic is emitted, because the crate
//! has no logging facility and refusals elsewhere in this module are silent too. To re-arm, make
//! git rewrite `G/HEAD` (any `git checkout` or `git switch` in the worktree). Whether
//! `git worktree add --no-checkout` keeps the grant depends on git's write order; current git
//! (2.54) keeps it.
//!
//! Known limit (Q8): `objects/info/alternates` targets are not granted, so a repository that
//! borrows objects from another directory still cannot read them from inside the sandbox.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Largest gitfile or back-pointer file we are willing to read.
const MAX_LINK_FILE: u64 = 4096;

/// The content of a regular (never a symlink) file of at most [`MAX_LINK_FILE`] bytes, as one
/// line. One trailing `\n` or `\r\n` is dropped, any other line break refuses. The file is
/// opened ONCE with `O_NOFOLLOW | O_NONBLOCK` and judged by `fstat` on that fd, so a swap to a
/// symlink or a FIFO between a check and the read cannot be followed or hang (chela#285 C1/L1).
fn one_line(path: &Path) -> Option<String> {
    one_line_meta(path).map(|(line, _)| line)
}

/// [`one_line`] plus the `fstat` of the very fd the text came from.
fn one_line_meta(path: &Path) -> Option<(String, fs::Metadata)> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_LINK_FILE {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_LINK_FILE + 1)
        .read_to_string(&mut text)
        .ok()?;
    let line = text.strip_suffix('\n').unwrap_or(&text);
    let line = line.strip_suffix('\r').unwrap_or(line);
    (text.len() as u64 <= MAX_LINK_FILE && !line.contains(['\n', '\r']))
        .then(|| (line.to_string(), meta))
}

/// chela#327: the gitfile was created no later than the registration's last HEAD write.
fn registration_not_older(gitfile: &fs::Metadata, g: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(head) = fs::symlink_metadata(g.join("HEAD")) else {
        return false;
    };
    head.file_type().is_file()
        && (gitfile.ctime(), gitfile.ctime_nsec()) <= (head.mtime(), head.mtime_nsec())
}

fn is_dir_no_follow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
}

/// `C` for `<ws>/.git` when it is a linked-worktree gitfile that passes every check. `ws` is
/// the canonical workspace and `home` the host HOME; without an absolute HOME the "not at or
/// above HOME" check cannot run, so there is no grant (fail closed).
pub(super) fn linked_worktree_common(ws: &Path, home: Option<&Path>) -> Option<PathBuf> {
    linked_worktree_common_with(ws, home, || ())
}

/// [`linked_worktree_common`] with a hook that runs right after the gitfile was read, so a test
/// can swap `.git` at the one moment a race would.
fn linked_worktree_common_with(
    ws: &Path,
    home: Option<&Path>,
    after_gitfile_read: impl FnOnce(),
) -> Option<PathBuf> {
    let dotgit = ws.join(".git");
    let (line, gitfile_meta) = one_line_meta(&dotgit)?;
    after_gitfile_read();
    let target = line.strip_prefix("gitdir: ").filter(|p| !p.is_empty())?;
    let g = ws.join(target).canonicalize().ok()?;
    let worktrees = g
        .parent()
        .filter(|p| p.file_name().is_some_and(|n| n == "worktrees"))?;
    let c = worktrees.parent()?.to_path_buf();
    if !g.is_dir() || !c.is_dir() {
        return None;
    }
    // The back-pointer lives in a dir the agent cannot write, so it ties G to this workspace.
    let back = g.join(one_line(&g.join("gitdir"))?).canonicalize().ok()?;
    // The LITERAL `<ws>/.git` (ws is canonical): canonicalizing it would follow a symlink the
    // agent swapped in after the read and accept another worktree's back-pointer (C1).
    if back != dotgit {
        return None;
    }
    // A gitfile newer than the registration is not the one `git worktree add` wrote (#327).
    if !registration_not_older(&gitfile_meta, &g) {
        return None;
    }
    // Without `commondir` git treats G as its own common dir, so there is nothing to grant.
    let common = g
        .join(one_line(&g.join("commondir"))?)
        .canonicalize()
        .ok()?;
    let real = fs::symlink_metadata(c.join("HEAD")).is_ok_and(|m| m.file_type().is_file())
        && ["objects", "refs", "worktrees"]
            .iter()
            .all(|d| is_dir_no_follow(&c.join(d)));
    if common != c || !real || c.parent().is_none() {
        return None;
    }
    let home = home.filter(|h| h.is_absolute())?;
    let canon_home = home.canonicalize();
    let over_home = |h: &Path| h.starts_with(&c);
    if over_home(home) || canon_home.as_deref().is_ok_and(over_home) {
        return None;
    }
    // Already reachable, or the workspace lives inside C and a read-only C would cover it.
    (!c.starts_with(ws) && !ws.starts_with(&c)).then_some(c)
}

/// The grant as the string both backends pass on, or `None` when there is none (UTF-8 only).
pub(super) fn common_grant(ws: &Path, home: Option<&Path>) -> Option<String> {
    linked_worktree_common(ws, home)?
        .to_str()
        .map(str::to_owned)
}

pub(super) const GRANT_NOTE: &str =
    "chela: read access granted to the linked worktree's git common dir";

#[cfg(test)]
#[cfg(unix)]
pub(super) mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    pub(in super::super) fn mkdir(path: &Path) {
        fs::create_dir_all(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    pub(in super::super) fn put(path: &Path, text: &str) {
        fs::write(path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    /// A hand-built linked worktree: workspace `ws`, common dir `c`, worktree dir `g` inside
    /// it, and a fake HOME that is a sibling of both. Every path is canonical.
    pub(in super::super) struct Fx {
        pub base: PathBuf,
        pub ws: PathBuf,
        pub c: PathBuf,
        pub g: PathBuf,
        pub home: PathBuf,
    }

    impl Fx {
        pub fn named(tag: &str, common_dir: &str) -> Self {
            let raw = std::env::temp_dir().join(format!("chela-285-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&raw);
            mkdir(&raw);
            let base = raw.canonicalize().unwrap();
            let (ws, c, home) = (base.join("ws"), base.join(common_dir), base.join("home"));
            let g = c.join("worktrees").join("n");
            for dir in [&ws, &home, &g, &c.join("objects"), &c.join("refs")] {
                mkdir(dir);
            }
            put(&c.join("HEAD"), "ref: refs/heads/main\n");
            put(&ws.join(".git"), &format!("gitdir: {}\n", g.display()));
            put(
                &g.join("gitdir"),
                &format!("{}\n", ws.join(".git").display()),
            );
            put(&g.join("commondir"), "../..\n");
            put(&g.join("HEAD"), "ref: refs/heads/n\n");
            Self::head_mtime(&g, std::time::Duration::from_secs(60), true);
            Self {
                base,
                ws,
                c,
                g,
                home,
            }
        }

        /// Set `G/HEAD` mtime to now plus (or minus) `by`.
        pub fn head_mtime(g: &Path, by: std::time::Duration, later: bool) {
            let now = std::time::SystemTime::now();
            let at = if later { now + by } else { now - by };
            fs::File::options()
                .write(true)
                .open(g.join("HEAD"))
                .unwrap()
                .set_modified(at)
                .unwrap();
        }

        pub fn new(tag: &str) -> Self {
            Self::named(tag, "main.git")
        }

        pub fn grant(&self) -> Option<PathBuf> {
            linked_worktree_common(&self.ws, Some(&self.home))
        }

        /// The control: the untouched fixture is granted (red on main, where nothing is).
        pub fn assert_valid(&self) {
            assert_eq!(self.grant().as_deref(), Some(self.c.as_path()), "control");
        }

        pub fn dotgit(&self, text: &str) {
            fs::remove_file(self.ws.join(".git")).ok();
            put(&self.ws.join(".git"), text);
        }
    }

    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn b285_valid_linked_worktree_grants_exactly_the_common_dir() {
        let f = Fx::new("valid");
        f.assert_valid();
        assert_eq!(common_grant(&f.ws, Some(&f.home)).as_deref(), f.c.to_str());
    }

    #[test]
    fn b285_plain_repo_no_grant() {
        let f = Fx::new("plain");
        f.assert_valid();
        fs::remove_file(f.ws.join(".git")).unwrap();
        mkdir(&f.ws.join(".git"));
        assert_eq!(f.grant(), None);
    }

    #[test]
    fn b285_missing_or_symlinked_dotgit_no_grant() {
        let f = Fx::new("link");
        f.assert_valid();
        let real = f.base.join("real-gitfile");
        fs::rename(f.ws.join(".git"), &real).unwrap();
        assert_eq!(f.grant(), None, "missing");
        symlink(&real, f.ws.join(".git")).unwrap();
        assert_eq!(f.grant(), None, "symlinked");
    }

    #[test]
    fn b285_gitdir_outside_worktrees_refused() {
        let f = Fx::new("ssh");
        f.assert_valid();
        let ssh = f.home.join(".ssh");
        mkdir(&ssh);
        fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
        f.dotgit(&format!("gitdir: {}\n", ssh.display()));
        assert_eq!(f.grant(), None);
    }

    #[test]
    fn b285_backpointer_mismatch_refused() {
        let f = Fx::new("back");
        f.assert_valid();
        let back = f.g.join("gitdir");
        let original = fs::read_to_string(&back).unwrap();
        fs::remove_file(&back).unwrap();
        assert_eq!(f.grant(), None, "missing");
        let other = f.base.join("other-gitfile");
        put(&other, "gitdir: x\n");
        symlink(f.ws.join(".git"), &back).unwrap();
        assert_eq!(f.grant(), None, "symlink, even to the right file");
        fs::remove_file(&back).unwrap();
        put(&back, &format!("{}\n", other.display()));
        assert_eq!(f.grant(), None, "names another worktree");
        put(&back, &original);
        f.assert_valid();
    }

    #[test]
    fn b285_common_not_a_git_dir_refused() {
        // `worktrees` has no case of its own: G is reached through it, so a C whose `worktrees`
        // is not a real dir cannot get past the earlier G step, and no fixture can isolate it.
        for missing in ["HEAD", "objects", "refs"] {
            let f = Fx::new(&format!("notgit-{missing}"));
            f.assert_valid();
            if missing == "HEAD" {
                fs::remove_file(f.c.join("HEAD")).unwrap();
            } else {
                fs::remove_dir(f.c.join(missing)).unwrap();
            }
            assert_eq!(f.grant(), None, "{missing}");
        }
        let f = Fx::new("head-link");
        f.assert_valid();
        fs::remove_file(f.c.join("HEAD")).unwrap();
        put(&f.base.join("elsewhere"), "ref: refs/heads/main\n");
        symlink(f.base.join("elsewhere"), f.c.join("HEAD")).unwrap();
        assert_eq!(f.grant(), None, "HEAD is a symlink");
    }

    #[test]
    fn b285_commondir_mismatch_refused() {
        let f = Fx::new("commondir");
        f.assert_valid();
        put(&f.g.join("commondir"), "../../..\n");
        assert_eq!(f.grant(), None, "points elsewhere");
        fs::remove_file(f.g.join("commondir")).unwrap();
        assert_eq!(f.grant(), None, "absent");
    }

    #[test]
    fn b285_common_at_or_above_home_refused() {
        let f = Fx::new("home");
        f.assert_valid();
        assert_eq!(linked_worktree_common(&f.ws, Some(&f.c)), None, "HOME is C");
        assert_eq!(
            linked_worktree_common(&f.ws, Some(&f.c.join("x"))),
            None,
            "HOME under C"
        );
        assert_eq!(
            linked_worktree_common(&f.ws, Some(&f.base)),
            Some(f.c.clone())
        );
        assert_eq!(
            linked_worktree_common(&f.ws, None),
            None,
            "no HOME, no grant"
        );
        assert_eq!(
            linked_worktree_common(&f.ws, Some(Path::new("home"))),
            None,
            "relative"
        );
        let via_link = f.base.join("home-link");
        symlink(&f.c, &via_link).unwrap();
        assert_eq!(
            linked_worktree_common(&f.ws, Some(&via_link)),
            None,
            "HOME is a link to C"
        );
    }

    #[test]
    fn b285_malformed_gitfile_refused() {
        let f = Fx::new("malformed");
        f.assert_valid();
        let good = format!("gitdir: {}", f.g.display());
        f.dotgit(&format!("{good}\r\n"));
        assert!(f.grant().is_some(), "CRLF is accepted");
        f.dotgit(&format!("{good}\nextra\n"));
        assert_eq!(f.grant(), None, "two lines");
        f.dotgit(&format!("{good}\r\r\n"));
        assert_eq!(f.grant(), None, "stray CR");
        f.dotgit(&format!("GITDIR: {}\n", f.g.display()));
        assert_eq!(f.grant(), None, "wrong prefix");
        f.dotgit(&format!("{good}{}\n", " ".repeat(5000)));
        assert_eq!(f.grant(), None, "over 4 KiB");
        f.dotgit("gitdir: \n");
        assert_eq!(f.grant(), None, "empty path");
    }

    #[test]
    fn b285_relative_gitdir_accepted() {
        let f = Fx::new("relative");
        f.assert_valid();
        f.dotgit("gitdir: ../main.git/worktrees/n\n");
        assert_eq!(
            f.grant().as_deref(),
            Some(f.c.as_path()),
            "relative gitfile"
        );
        put(&f.g.join("gitdir"), "../../../ws/.git\n");
        assert_eq!(
            f.grant().as_deref(),
            Some(f.c.as_path()),
            "relative back-pointer"
        );
        put(&f.g.join("gitdir"), "../../../ws2/.git\n");
        assert_eq!(f.grant(), None, "a relative back-pointer to another place");
    }

    #[test]
    fn b285_common_inside_workspace_no_extra_grant() {
        let f = Fx::named("nested", "ws/inner.git");
        // The fixture put C under ws already; the same layout must grant nothing extra.
        assert_eq!(f.grant(), None, "C under the workspace");
        let g = Fx::named("above", "main.git");
        g.assert_valid();
        let inner = g.c.join("worktrees").join("n").join("checkout");
        mkdir(&inner);
        put(&inner.join(".git"), &format!("gitdir: {}\n", g.g.display()));
        put(
            &g.g.join("gitdir"),
            &format!("{}\n", inner.join(".git").display()),
        );
        assert_eq!(
            linked_worktree_common(&inner, Some(&g.home)),
            None,
            "workspace under C"
        );
    }

    #[test]
    fn b285_hostile_common_path_is_data() {
        let f = Fx::named("hostile", "m \"x\") (allow file-write*)");
        f.assert_valid();
        assert_eq!(common_grant(&f.ws, Some(&f.home)).as_deref(), f.c.to_str());
    }

    /// C1: `.git` swapped for a symlink to ANOTHER worktree's valid `.git` right after the
    /// gitfile was read must not be followed. Deterministic: the swap happens in the seam.
    #[test]
    fn b285_dotgit_swapped_to_another_worktrees_symlink_is_refused() {
        let f = Fx::new("swap-victim");
        // The victim: an unrelated linked worktree with its own valid registration.
        let (v_c, v_ws) = (f.base.join("victim.git"), f.base.join("victim-ws"));
        let v_g = v_c.join("worktrees").join("m");
        for d in [&v_ws, &v_g, &v_c.join("objects"), &v_c.join("refs")] {
            mkdir(d);
        }
        put(&v_c.join("HEAD"), "ref: refs/heads/main\n");
        put(&v_ws.join(".git"), &format!("gitdir: {}\n", v_g.display()));
        put(
            &v_g.join("gitdir"),
            &format!("{}\n", v_ws.join(".git").display()),
        );
        put(&v_g.join("commondir"), "../..\n");
        put(&v_g.join("HEAD"), "ref: refs/heads/m\n");
        Fx::head_mtime(&v_g, std::time::Duration::from_secs(60), true);
        // The agent's gitfile names the victim's registration.
        f.dotgit(&format!("gitdir: {}\n", v_g.display()));
        let swap = || {
            fs::remove_file(f.ws.join(".git")).unwrap();
            symlink(v_ws.join(".git"), f.ws.join(".git")).unwrap();
        };
        assert_eq!(
            linked_worktree_common_with(&f.ws, Some(&f.home), swap),
            None,
            "a swap to a symlink must not yield the victim's common dir"
        );
        // Control: the same victim gitfile with no swap is also refused (back-pointer is the
        // victim's, not ours), and a symlink at rest is refused up front.
        f.dotgit(&format!("gitdir: {}\n", v_g.display()));
        assert_eq!(f.grant(), None);
        swap_back_and_check(&f, &v_ws);
    }

    fn swap_back_and_check(f: &Fx, v_ws: &Path) {
        fs::remove_file(f.ws.join(".git")).unwrap();
        symlink(v_ws.join(".git"), f.ws.join(".git")).unwrap();
        assert_eq!(f.grant(), None, "a symlinked .git at rest");
    }

    /// L1: a FIFO at `.git` is refused without blocking.
    #[test]
    fn b285_fifo_dotgit_is_refused_without_hanging() {
        let f = Fx::new("fifo");
        f.assert_valid();
        fs::remove_file(f.ws.join(".git")).unwrap();
        let fifo = std::ffi::CString::new(f.ws.join(".git").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        assert_eq!(f.grant(), None);
    }

    /// chela#327: the registration is older than the gitfile now at its path (the worktree
    /// dir was removed without prune and an untrusted repo took its place): no grant. Red on
    /// main, which only checked that the two pointers agree.
    #[test]
    fn b327_stale_registration_at_same_path_is_refused() {
        let f = Fx::new("stale");
        f.assert_valid();
        // The registration last moved an hour ago; the attacker's gitfile is created now.
        Fx::head_mtime(&f.g, std::time::Duration::from_secs(3600), false);
        assert_eq!(f.grant(), None);
        assert_eq!(common_grant(&f.ws, Some(&f.home)), None);
        // Fully rebuilt as the attacker would: dir removed, recreated, gitfile written.
        fs::remove_dir_all(&f.ws).unwrap();
        mkdir(&f.ws);
        f.dotgit(&format!("gitdir: {}\n", f.g.display()));
        assert_eq!(f.grant(), None, "recreated dir");
        // An undecidable registration (no HEAD, HEAD a symlink) is no grant either.
        Fx::head_mtime(&f.g, std::time::Duration::from_secs(60), true);
        f.assert_valid();
        fs::remove_file(f.g.join("HEAD")).unwrap();
        assert_eq!(f.grant(), None, "no HEAD");
        symlink(f.c.join("HEAD"), f.g.join("HEAD")).unwrap(); // a link, even to a real file
        assert_eq!(f.grant(), None, "HEAD is a symlink");
    }

    fn git(dir: &Path, args: &[&str]) -> bool {
        std::process::Command::new("git")
            .args(["-c", "user.email=t@t", "-c", "user.name=t", "-C"])
            .arg(dir)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    struct RmOnDrop(PathBuf);
    impl Drop for RmOnDrop {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// chela#327 with the real thing: every fresh `git worktree add` is granted, and the same
    /// registration reused for a re-created directory is not.
    #[test]
    fn b327_real_git_fresh_add_granted_and_stale_reuse_refused() {
        let raw = std::env::temp_dir().join(format!("chela-327-real-{}", std::process::id()));
        let _ = fs::remove_dir_all(&raw);
        mkdir(&raw);
        let base = raw.canonicalize().unwrap();
        let _cleanup = RmOnDrop(base.clone());
        let (main, home) = (base.join("main"), base.join("home"));
        mkdir(&home);
        mkdir(&main);
        let has_git = std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_git {
            eprintln!("skipping b327 real-git test: git is not installed");
            return;
        }
        // git exists: a failure from here on is a broken host or a real regression, not a skip.
        assert!(git(&main, &["init", "-q"]), "git init failed");
        assert!(
            git(&main, &["commit", "-q", "--allow-empty", "-m", "i"]),
            "git commit failed"
        );
        for i in 0..8 {
            let wt = base.join(format!("wt{i}"));
            assert!(git(&main, &["worktree", "add", "-q", wt.to_str().unwrap()]));
            assert_eq!(
                linked_worktree_common(&wt, Some(&home)),
                Some(main.join(".git")),
                "fresh add {i}"
            );
        }
        let wt = base.join("wt0");
        let gitfile = fs::read_to_string(wt.join(".git")).unwrap();
        fs::remove_dir_all(&wt).unwrap();
        // Longer than the coarsest timestamp granularity (1 s: HFS+, ext3, some network
        // filesystems), so the recreated gitfile is strictly newer than the registration.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        mkdir(&wt);
        put(&wt.join(".git"), &gitfile);
        assert_eq!(
            linked_worktree_common(&wt, Some(&home)),
            None,
            "stale reuse"
        );
    }
}
