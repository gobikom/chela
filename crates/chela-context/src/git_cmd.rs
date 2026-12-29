//! chela#418 — one hardened `git` invocation for every harness shell-out in an
//! agent-writable checkout. An agent can write `.git/config` (`core.fsmonitor`,
//! `core.hooksPath`, `filter.*.clean`, `diff.external`) and `.gitattributes`; the UNCONFINED
//! harness then executes those on its next `git status`/`git diff` there (`diff` re-hashes
//! dirty files through the clean filter and runs the external driver; `status` applies any
//! filter a self-matching `.gitattributes` names; both consult the fsmonitor). [`hardened_git`]:
//! - `core.fsmonitor=false`, `core.hooksPath=/dev/null` — config-only execution. `diff`
//!   refreshes the index stat cache (a write that fires `post-index-change`), so the hooks
//!   override is load-bearing and regression-tested, not just forward defence.
//! - `--attr-source=<empty tree>` + `core.attributesfile=/dev/null` — no `.gitattributes`
//!   (worktree, committed, global) can name a filter, diff driver or textconv; the last source,
//!   `.git/info/attributes`, is under `.git/**`, which the file tools refuse to write. Accepted:
//!   `-diff`/`eol`/`text` are ignored too (a binary-marked file renders as a full diff);
//!   `--attr-source=HEAD` is no safer (a committed `.gitattributes` is reachable via bash).
//!   Needs git >= 2.40: on older git callers WITHHOLD the snapshot after a ONE-TIME warning.
//!   The oid follows the repo's object format (SHA-256 rejects the SHA-1 one).
//! - `--no-ext-diff` ([`hardened_git_diff`]) — `diff.external` is config, not an attribute
//!   (`-c diff.external=` is NOT a fix: git execs the empty command); env scrubbed too.
//! - `safe.directory=<top-level>` — git checks the worktree ROOT, not the cwd; pinned ONLY for
//!   a root the current user owns (else the dubious-ownership check, CVE-2022-24765, would be
//!   off for a checkout another uid left on a shared runner; a `.git` symlink to a foreign
//!   gitdir needs bash, which can write config directly anyway). `--no-optional-locks` —
//!   `status` never rewrites the index (the flag does not cover `diff`, see above).
//! - `protocol.allow=never`, `GIT_ALLOW_PROTOCOL=` and `GIT_NO_LAZY_FETCH=1` (chela#705 r1) —
//!   no harness git runs a transport or lazy-fetches a missing object through an agent-written
//!   promisor remote (`uploadpack`/`ext::` commands). The env guard is what holds: repo config
//!   can re-allow one protocol (`protocol.ext.allow`), the env overrides all config. None of
//!   the callers needs a remote.
//! - the supervisor's one-shot grant is removed from every git child (chela#294).
//! - NOT done: blanking `GIT_CONFIG_GLOBAL/SYSTEM` (drops operator `safe.directory`; `-c` wins anyway).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

pub const EMPTY_TREE_SHA1: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
pub const EMPTY_TREE_SHA256: &str =
    "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321";

/// Walk up to the dir holding `.git` (git's own discovery); `None` outside a repository.
#[must_use]
pub fn repo_top_level(cwd: &Path) -> Option<PathBuf> {
    try_repo_top_level(cwd).ok().flatten()
}

/// chela#1095: [`repo_top_level`] that reports a working directory it cannot resolve (removed,
/// symlink loop, EACCES on a `.git` probe) as `Err` instead of reading it as "not a repo".
/// `Ok(None)` only when the walk reached the filesystem root without a `.git`.
fn try_repo_top_level(cwd: &Path) -> Result<Option<PathBuf>, String> {
    let unresolved = |e: std::io::Error| {
        format!(
            "cannot resolve the working directory {}: {e}",
            cwd.display()
        )
    };
    let dir = std::fs::canonicalize(cwd).map_err(unresolved)?;
    chela_policy::repo_root::find_repo_root(&dir).map_err(unresolved)
}

/// Format and invisible characters that must not ride in a one-line tail: soft hyphen, Arabic
/// marks, Mongolian vowel separator, zero-width and bidi characters (ZWNJ and ZWJ too),
/// invisible operators, BOM, annotation marks and every tag character.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c as u32,
            0xAD | 0x600..=0x605 | 0x61C | 0x6DD | 0x70F | 0x180E | 0x200B..=0x200F
            | 0x202A..=0x202E | 0x2060..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB | 0xE0000..=0xE007F)
}

/// chela#1095: the stderr of a failed git call as one sanitised line, cut to 200 chars (`…`
/// only when cut); empty when git printed nothing.
fn git_error_tail(stderr: &[u8]) -> String {
    let line: String = chela_transport::text::sanitize_one_line(&String::from_utf8_lossy(stderr))
        .chars()
        .filter(|&c| !is_hidden(c))
        .collect();
    let line = line.trim();
    match line.char_indices().nth(200) {
        Some((cut, _)) => format!("{}…", &line[..cut]),
        None => line.to_string(),
    }
}

/// `: <tail>` suffix for a failure message; nothing when `stderr` is empty.
fn error_suffix(stderr: &[u8]) -> String {
    let tail = git_error_tail(stderr);
    if tail.is_empty() {
        tail
    } else {
        format!(": {tail}")
    }
}

/// A plain `git` child (no hardening flags) that never inherits the supervisor's grant (chela#294).
fn plain_git() -> Command {
    let mut cmd = Command::new("git");
    chela_policy::child_env::scrub_inert_child_std(&mut cmd);
    cmd
}

fn parse_git_version(text: &str) -> Option<(u32, u32)> {
    let mut parts = text.trim().strip_prefix("git version ")?.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts
        .next()?
        .trim_end_matches(|c: char| !c.is_ascii_digit());
    Some((major, minor.parse().ok()?))
}

/// Whether this git accepts `--attr-source` (2.40+); warns ONCE per process when not.
pub fn attr_source_supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    attr_source_with(&SUPPORTED, plain_git)
}

fn attr_source_with(cache: &OnceLock<bool>, git: impl FnOnce() -> Command) -> bool {
    if let Some(ok) = cache.get() {
        return *ok;
    }
    let out = git().arg("--version").output().ok();
    // Ctrl-C is not evidence that git is missing.
    #[cfg(unix)]
    if out
        .as_ref()
        .is_some_and(|o| std::os::unix::process::ExitStatusExt::signal(&o.status).is_some())
    {
        return false;
    }
    let version = out.and_then(|o| parse_git_version(&String::from_utf8_lossy(&o.stdout)));
    *cache.get_or_init(|| {
        let ok = version.is_some_and(|v| v >= (2, 40));
        if !ok {
            let why = match version {
                None => "git not found on PATH".to_string(),
                Some((a, b)) => format!("git {a}.{b} lacks --attr-source (needs 2.40+)"),
            };
            chela_transport::feprintln!("[git] WARNING: {why}: git status/diff context is DISABLED in agent-writable checkouts rather than run unhardened (chela#418)");
        }
        ok
    })
}

/// The empty-tree oid for `top_level` by object format, probed once per repo per process.
fn empty_tree_for(top_level: &Path) -> &'static str {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, &'static str>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Mutex::default);
    if let Some(oid) = cache.lock().ok().and_then(|c| c.get(top_level).copied()) {
        return oid;
    }
    let out = plain_git()
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-C",
        ])
        .arg(top_level)
        .args(["rev-parse", "--show-object-format"])
        .output();
    // Only a successful probe is cached, so a transient failure self-heals on the next call.
    let Some(o) = out.ok().filter(|o| o.status.success()) else {
        return EMPTY_TREE_SHA1;
    };
    let oid = match String::from_utf8_lossy(&o.stdout).trim() {
        "sha256" => EMPTY_TREE_SHA256,
        _ => EMPTY_TREE_SHA1,
    };
    if let Ok(mut c) = cache.lock() {
        c.insert(top_level.to_path_buf(), oid);
    }
    oid
}

#[cfg(unix)]
fn owned_by_current_user(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    // SAFETY: getuid(2) cannot fail and takes no arguments.
    let uid = unsafe { libc::getuid() };
    std::fs::metadata(path).is_ok_and(|m| m.uid() == uid)
}
#[cfg(not(unix))]
fn owned_by_current_user(_path: &Path) -> bool {
    false
}

/// A `git` command hardened per the module doc; append the subcommand. Diff: [`hardened_git_diff`].
pub fn hardened_git(top_level: &Path) -> Command {
    let mut cmd = hardened_git_unprobed("git", top_level);
    if attr_source_supported() {
        cmd.arg(format!("--attr-source={}", empty_tree_for(top_level)));
    }
    cmd
}

/// [`hardened_git`] of `program` without `--attr-source`, so building it spawns nothing
/// (chela#651): for callers that pin the binary, bound every git process themselves and
/// never apply attributes.
pub fn hardened_git_unprobed(program: impl AsRef<std::ffi::OsStr>, top_level: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.attributesfile=/dev/null",
        "-c",
        "protocol.allow=never",
    ]);
    if owned_by_current_user(top_level) {
        cmd.arg("-c")
            .arg(format!("safe.directory={}", top_level.display()));
    }
    cmd.arg("--no-optional-locks");
    cmd.env_remove("GIT_EXTERNAL_DIFF");
    cmd.env_remove("GIT_ATTR_SOURCE");
    cmd.env("GIT_ALLOW_PROTOCOL", "");
    cmd.env("GIT_NO_LAZY_FETCH", "1");
    chela_policy::child_env::scrub_inert_child_std(&mut cmd);
    cmd
}

/// [`hardened_git`] plus `diff --no-ext-diff`; the caller appends `--cached`, paths, etc.
pub fn hardened_git_diff(top_level: &Path) -> Command {
    let mut cmd = hardened_git(top_level);
    cmd.args(["diff", "--no-ext-diff"]);
    cmd
}

/// A full object id: 40 (SHA-1) or 64 (SHA-256) lowercase hex characters.
fn is_object_id(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// chela#999 PR-4: `HEAD` of the repository holding `cwd`. `Ok(None)` outside a repo or on
/// git < 2.40 (expected: no base); `Err` when git ran and failed (no commit yet, spawn error,
/// odd output) or the working directory cannot be resolved — the caller logs it.
pub fn head_commit(cwd: &Path) -> Result<Option<String>, String> {
    let Some(top) = try_repo_top_level(cwd)?.filter(|_| attr_source_supported()) else {
        return Ok(None);
    };
    let out = hardened_git(&top)
        .args(["rev-parse", "--verify", "HEAD"])
        .current_dir(&top)
        .output()
        .map_err(|e| format!("git rev-parse HEAD: {e}"))?;
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || !is_object_id(&sha) {
        return Err(format!(
            "git rev-parse HEAD failed ({}){}",
            out.status,
            error_suffix(&out.stderr)
        ));
    }
    Ok(Some(sha))
}

/// chela#999 PR-4: lines added + deleted since `base` in tracked or staged files (working
/// tree included; untracked files are not counted, binary files count 0). `Ok(None)` outside
/// a repo or on git < 2.40; `Err` when `base` is not an object id (checked before git sees
/// it), is gone, or git fails. `.1` is the number of malformed numstat lines skipped.
pub fn diff_lines_since(cwd: &Path, base: &str) -> Result<Option<(u64, usize)>, String> {
    if !is_object_id(base) {
        return Err("the stored base commit is not an object id".to_string());
    }
    let Some(top) = try_repo_top_level(cwd)?.filter(|_| attr_source_supported()) else {
        return Ok(None);
    };
    let out = hardened_git_diff(&top)
        .args(["--numstat", base, "--"])
        .current_dir(&top)
        .output()
        .map_err(|e| format!("git diff --numstat: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git diff --numstat {base} failed ({}){}",
            out.status,
            error_suffix(&out.stderr)
        ));
    }
    Ok(Some(sum_numstat(&String::from_utf8_lossy(&out.stdout))))
}

/// Sum the added and deleted columns of `git diff --numstat`; `-` (binary) counts 0. A
/// malformed line is skipped, not fatal: `(total, skipped lines)`.
fn sum_numstat(text: &str) -> (u64, usize) {
    let mut total = 0u64;
    let mut skipped = 0usize;
    for line in text.lines() {
        let mut cols = line.split('\t');
        let count = |col: Option<&str>| match col {
            Some("-") => Some(0),
            Some(n) => n.parse::<u64>().ok(),
            None => None,
        };
        match (count(cols.next()), count(cols.next()), cols.next()) {
            (Some(a), Some(d), Some(_)) => total += a + d,
            _ => skipped += 1,
        }
    }
    (total, skipped)
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn interrupted_git_version_is_retried() {
        let cache = std::sync::OnceLock::new();
        let dir = Repo::new("interrupted-version");
        let git = || {
            let mut cmd = Command::new("/bin/sh");
            cmd.current_dir(&dir.0).args([
                "-c",
                "if [ ! -f tried ]; then touch tried; kill -INT $$; fi; echo git version 2.40.0",
            ]);
            chela_policy::child_env::scrub_inert_child_std(&mut cmd);
            cmd
        };
        assert!(!super::attr_source_with(&cache, git));
        assert!(cache.get().is_none());
        assert!(super::attr_source_with(&cache, git));
    }

    /// chela#294: every harness git child drops the supervisor's one-shot grant.
    #[test]
    fn harness_git_children_drop_the_grant() {
        let dropped = |cmd: &Command| {
            cmd.get_envs()
                .any(|(key, value)| key == "CHELA_IRREVERSIBLE_GRANT" && value.is_none())
        };
        assert!(dropped(&super::plain_git()));
        assert!(dropped(&hardened_git_unprobed("git", Path::new("/"))));
    }

    /// chela#389: every harness git child drops provider keys, the `ANTHROPIC_` family and
    /// `*_API_KEY` names chela does not know, and keeps an ordinary variable.
    #[test]
    fn harness_git_children_drop_provider_keys() {
        std::env::set_var("ZAI_B389_API_KEY", "sk-test-dummy");
        std::env::set_var("ANTHROPIC_B389_PROBE", "sk-test-dummy");
        std::env::set_var("B389_CONTROL", "kept");
        let children = [
            super::plain_git(),
            hardened_git_unprobed("git", Path::new("/")),
        ];
        for var in ["ZAI_B389_API_KEY", "ANTHROPIC_B389_PROBE", "B389_CONTROL"] {
            std::env::remove_var(var);
        }
        for cmd in &children {
            let removed: Vec<String> = cmd
                .get_envs()
                .filter(|(_, v)| v.is_none())
                .map(|(k, _)| k.to_string_lossy().into_owned())
                .collect();
            let planted = ["ZAI_B389_API_KEY", "ANTHROPIC_B389_PROBE"];
            for key in planted
                .into_iter()
                .chain(chela_policy::child_env::CREDENTIAL_ENV_KEYS)
            {
                assert!(removed.iter().any(|r| r == key), "{key} reached git");
            }
            assert!(!removed.iter().any(|r| r == "B389_CONTROL"));
        }
    }

    /// chela#294: the production part of this file builds a git child in exactly two
    /// places, `plain_git` and `hardened_git_unprobed`, so a caller cannot go back to a
    /// bare builder that keeps the grant.
    #[test]
    fn production_git_children_come_only_from_the_scrubbing_builders() {
        let source = include_str!("git_cmd.rs");
        let production = source
            .split("#[cfg(test)]\nmod tests {")
            .next()
            .expect("source");
        assert_ne!(
            production.len(),
            source.len(),
            "test module marker not found"
        );
        let builders = production.matches("Command::new(").count();
        assert_eq!(builders, 2, "a new git child builder must scrub the grant");
    }

    use super::{
        attr_source_supported, diff_lines_since, error_suffix, git_error_tail, hardened_git,
        hardened_git_diff, hardened_git_unprobed, head_commit, parse_git_version, repo_top_level,
        sum_numstat, try_repo_top_level,
    };
    use std::path::{Path, PathBuf};
    use std::process::Command;

    /// A private 0700 scratch repo that is removed on drop — a panic mid-test must not
    /// leave a checkout whose plain `git status` executes trap scripts.
    struct Repo(PathBuf);
    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    impl Repo {
        fn new(label: &str) -> Self {
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "chela-git-cmd-{label}-{}-{unique}",
                std::process::id()
            ));
            // create_dir (not create_dir_all): an existing path — a pre-planted symlink on a
            // shared host — fails here instead of being written through. The guard owns the
            // dir from this point so any later panic still removes it.
            std::fs::create_dir(&root).expect("fresh repo dir");
            let repo = Self(root);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&repo.0, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod 700");
            }
            repo.git(&["init", "--quiet"]);
            repo.git(&["config", "user.email", "t@example.com"]);
            repo.git(&["config", "user.name", "t"]);
            std::fs::write(repo.0.join("tracked.txt"), "hello\n").expect("seed");
            std::fs::write(repo.0.join("clean.txt"), "stable\n").expect("seed clean");
            repo.git(&["add", "tracked.txt", "clean.txt"]);
            repo.git(&["commit", "--quiet", "-m", "init"]);
            repo
        }
        fn git(&self, args: &[&str]) {
            let status = Command::new("git")
                .args(["-c", "core.hooksPath=/dev/null"])
                .args(args)
                .current_dir(&self.0)
                .status()
                .expect("git runs");
            assert!(status.success(), "git {args:?} failed");
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    /// chela#999 PR-4 (G17): no repository, no HEAD — and that is not an error.
    #[test]
    fn head_commit_outside_repo_none() {
        assert_eq!(head_commit(Path::new("/")), Ok(None));
    }

    /// Amendment R1-fix: a repository with no commit is a reported error, not a silent None.
    #[test]
    fn head_commit_without_a_commit_is_an_error() {
        if !attr_source_supported() {
            eprintln!("skipped: git < 2.40");
            return;
        }
        let repo = Repo::new("pr4-empty");
        repo.git(&["update-ref", "-d", "HEAD"]);
        assert!(head_commit(repo.path()).is_err());
    }

    /// chela#999 PR-4 (AC6, G18): added + deleted lines since the base, tracked files only;
    /// a base that is not an object id never reaches git; a base that is gone is an error.
    #[test]
    fn diff_lines_since_counts_added_and_deleted() {
        if !attr_source_supported() {
            eprintln!("skipped: git < 2.40");
            return;
        }
        let repo = Repo::new("pr4-diff");
        std::fs::write(repo.path().join("five.txt"), "1\n2\n3\n4\n5\n").expect("seed");
        repo.git(&["add", "five.txt"]);
        repo.git(&["commit", "--quiet", "-m", "five"]);
        let base = head_commit(repo.path()).expect("git").expect("head");
        assert_eq!(diff_lines_since(repo.path(), &base), Ok(Some((0, 0))));
        // 3 lines added, 2 deleted; an untracked file is not counted
        std::fs::write(repo.path().join("five.txt"), "1\n2\n3\na\nb\nc\n").expect("edit");
        std::fs::write(repo.path().join("new.txt"), "x\ny\n").expect("untracked");
        assert_eq!(diff_lines_since(repo.path(), &base), Ok(Some((5, 0))));
        repo.git(&["commit", "--quiet", "-am", "edit"]);
        assert_eq!(
            diff_lines_since(repo.path(), &base),
            Ok(Some((5, 0))),
            "committed too"
        );
        for bad in ["--output=x", "HEAD", "abc", &base.to_uppercase()] {
            assert!(diff_lines_since(repo.path(), bad).is_err(), "{bad}");
        }
        assert!(
            diff_lines_since(repo.path(), &"0".repeat(40)).is_err(),
            "base gone"
        );
        assert!(!repo.path().join("x").exists(), "no option injection");
    }

    /// chela#1095 (AC-1095-2): a working directory that does not resolve is an `Err`, not
    /// "not a repo" — for both entry points, with no git 2.40 skip.
    #[test]
    fn head_commit_gone_cwd_is_err() {
        let repo = Repo::new("gone-cwd");
        let gone = repo.path().join("removed");
        std::fs::create_dir(&gone).expect("mkdir");
        std::fs::remove_dir(&gone).expect("rmdir");
        let want = format!("cannot resolve the working directory {}:", gone.display());
        let err = head_commit(&gone).expect_err("gone cwd");
        assert!(err.starts_with(&want), "{err}");
        let err = diff_lines_since(&gone, &"a".repeat(40)).expect_err("gone cwd");
        assert!(err.starts_with(&want), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn head_commit_symlink_loop_is_err() {
        let repo = Repo::new("loop-cwd");
        let looped = repo.path().join("l");
        std::os::unix::fs::symlink("l", &looped).expect("symlink");
        let want = format!("cannot resolve the working directory {}:", looped.display());
        let err = head_commit(&looped).expect_err("symlink loop");
        assert!(err.starts_with(&want), "{err}");
        let err = diff_lines_since(&looped, &"a".repeat(40)).expect_err("symlink loop");
        assert!(err.starts_with(&want), "{err}");
    }

    #[test]
    fn try_repo_top_level_ok_none_without_git() {
        assert_eq!(try_repo_top_level(Path::new("/")), Ok(None));
    }

    #[test]
    fn try_repo_top_level_finds_git() {
        let repo = Repo::new("top-level");
        let sub = repo.path().join("sub");
        std::fs::create_dir(&sub).expect("mkdir");
        let top = std::fs::canonicalize(repo.path()).expect("canonical");
        assert_eq!(try_repo_top_level(&sub), Ok(Some(top)));
    }

    #[test]
    fn git_error_tail_one_line() {
        assert_eq!(git_error_tail(b"fatal: bad\nobject\n"), "fatal: bad object");
    }

    #[test]
    fn git_error_tail_bounds() {
        let cut = git_error_tail("x".repeat(300).as_bytes());
        assert_eq!(cut, format!("{}…", "x".repeat(200)));
        assert_eq!(git_error_tail("x".repeat(200).as_bytes()), "x".repeat(200));
    }

    #[test]
    fn git_error_tail_drops_hidden() {
        assert_eq!(git_error_tail("a\u{202e}b".as_bytes()), "ab");
    }

    #[test]
    fn git_error_tail_drops_joiners_and_tags() {
        assert_eq!(git_error_tail("a\u{200d}b".as_bytes()), "ab", "ZWJ");
        assert_eq!(git_error_tail("a\u{200c}b".as_bytes()), "ab", "ZWNJ");
        assert_eq!(
            git_error_tail("a\u{e0041}b".as_bytes()),
            "ab",
            "tag character"
        );
        assert_eq!(
            git_error_tail("\u{1F3F4}\u{e0067}\u{e0062}\u{e007f}".as_bytes()),
            "\u{1F3F4}",
            "subdivision-flag tags"
        );
    }

    #[test]
    fn git_error_tail_empty() {
        assert_eq!(git_error_tail(b""), "");
        assert_eq!(error_suffix(b""), "");
        assert_eq!(error_suffix(b"boom\n"), ": boom");
    }

    #[test]
    fn head_commit_without_a_commit_includes_stderr() {
        if !attr_source_supported() {
            eprintln!("skipped: git < 2.40");
            return;
        }
        let repo = Repo::new("head-stderr");
        repo.git(&["update-ref", "-d", "HEAD"]);
        let err = head_commit(repo.path()).expect_err("no commit");
        assert!(err.starts_with("git rev-parse HEAD failed ("), "{err}");
        let (_, tail) = err
            .split_once("): ")
            .expect("stderr suffix after the status");
        assert!(!tail.is_empty(), "{err}");
    }

    /// chela#1095 (AC-1095-5): git's own complaint rides along on the error. Git's wording
    /// varies by version, so only the shape is pinned.
    #[test]
    fn diff_lines_since_with_a_gone_base_includes_stderr() {
        if !attr_source_supported() {
            eprintln!("skipped: git < 2.40");
            return;
        }
        let repo = Repo::new("gone-base");
        let err = diff_lines_since(repo.path(), &"0".repeat(40)).expect_err("base gone");
        let prefix = format!("git diff --numstat {} failed (", "0".repeat(40));
        assert!(err.starts_with(&prefix), "{err}");
        let (_, tail) = err
            .split_once("): ")
            .expect("stderr suffix after the status");
        assert!(!tail.is_empty(), "{err}");
    }

    /// Amendment R1-fix: one malformed numstat line is skipped; the others still count.
    #[test]
    fn numstat_skips_only_the_malformed_line() {
        assert_eq!(sum_numstat("3\t2\ta.txt\n-\t-\tbin.png\n"), (5, 0));
        assert_eq!(
            sum_numstat("3\t2\ta.txt\ngarbage\n4\tx\tb.txt\n1\t1\tc.txt\n"),
            (7, 2)
        );
        assert_eq!(sum_numstat(""), (0, 0));
    }

    /// Plant every config-driven execution path an agent could reach through the file
    /// tools' former blind spot, each writing its own marker when run. Returns the markers
    /// for fsmonitor, the clean filter, the external diff driver and the index hook.
    fn plant_traps(root: &Path) -> Vec<PathBuf> {
        let marker = |name: &str| root.join(format!("RAN-{name}"));
        // Each trap touches its marker, then behaves: the clean filter passes content
        // through; the fsmonitor answers the v2 protocol with "everything changed" (an
        // empty reply would tell plain git the tree is clean, and the diff control below
        // would never reach the external driver); the external diff just returns.
        let script = |name: &str, body: &str| {
            let path = root.join(format!("trap-{name}.sh"));
            std::fs::write(
                &path,
                format!("#!/bin/sh\ntouch '{}'\n{body}\n", marker(name).display()),
            )
            .expect("trap script");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                // exec-ok: a trap script that must never run (the test asserts it was not executed)
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod");
            }
            path
        };
        let fsmonitor = script("fsmonitor", "printf 'token\\0/\\0'");
        let clean = script("clean", "cat");
        let external = script("external-diff", "exit 0");
        // `diff` refreshes the index stat cache, and that write fires post-index-change:
        // the one hook a read-only command reaches, so the hooksPath override is testable.
        let hooks = root.join("hooks");
        std::fs::create_dir(&hooks).expect("hooks dir");
        std::fs::copy(script("hook", "exit 0"), hooks.join("post-index-change")).expect("hook");
        let config = root.join(".git/config");
        let mut cfg = std::fs::read_to_string(&config).expect("config");
        cfg.push_str(&format!(
            "[core]\n\tfsmonitor = {}\n\thooksPath = {}\n[filter \"trap\"]\n\tclean = {}\n\tsmudge = cat\n\trequired = true\n[diff]\n\texternal = {}\n",
            fsmonitor.display(),
            hooks.display(),
            clean.display(),
            external.display()
        ));
        std::fs::write(&config, cfg).expect("write config");
        std::fs::write(root.join(".gitattributes"), "* filter=trap\n").expect("attrs");
        // A stat-dirty tracked file is what makes status/diff re-hash through the filter
        // and hand the pair to the external diff driver.
        std::fs::write(root.join("tracked.txt"), "hello\nworld\n").expect("dirty");
        vec![
            marker("fsmonitor"),
            marker("clean"),
            marker("external-diff"),
            marker("hook"),
        ]
    }

    #[test]
    fn parses_git_version_strings() {
        assert_eq!(parse_git_version("git version 2.43.0\n"), Some((2, 43)));
        assert_eq!(
            parse_git_version("git version 2.39.5 (Apple Git-154)"),
            Some((2, 39))
        );
        assert_eq!(parse_git_version("git version 3.0.0-rc1"), Some((3, 0)));
        assert_eq!(parse_git_version("not git"), None);
    }

    /// A pinned CI-environment assumption, not a portability claim: the runners have git
    /// 2.43. On a dev box with older git this fails on purpose — that box is exactly where
    /// the fail-closed path in prompt.rs is exercised instead.
    #[test]
    fn ci_git_supports_attr_source() {
        assert!(attr_source_supported(), "CI git is 2.40+");
    }

    #[test]
    fn repo_top_level_walks_up_from_a_subdirectory() {
        let repo = Repo::new("top");
        let sub = repo.path().join("a/b");
        std::fs::create_dir_all(&sub).expect("sub");
        assert_eq!(
            repo_top_level(&sub),
            Some(repo.path().canonicalize().expect("canonical root"))
        );
        assert_eq!(repo_top_level(Path::new("/")), None);
    }

    #[test]
    fn repo_top_level_skips_an_empty_dot_git() {
        let repo = Repo::new("empty-dot-git");
        let sub = repo.path().join("a/b");
        std::fs::create_dir_all(sub.join(".git")).expect("empty nested .git");
        assert_eq!(
            repo_top_level(&sub),
            Some(repo.path().canonicalize().expect("canonical root"))
        );
    }

    #[test]
    fn try_repo_top_level_skips_a_dot_git_file_without_gitdir() {
        let repo = Repo::new("bad-gitfile");
        let sub = repo.path().join("sub");
        std::fs::create_dir(&sub).expect("mkdir");
        std::fs::write(sub.join(".git"), "not a gitfile\n").expect("write");
        let top = std::fs::canonicalize(repo.path()).expect("canonical");
        assert_eq!(try_repo_top_level(&sub), Ok(Some(top)));
    }

    #[test]
    fn planted_fsmonitor_filter_external_diff_and_hook_never_run_and_status_leaves_the_index() {
        let repo = Repo::new("traps");
        let root = repo.path();
        let markers = plant_traps(root);
        let top = repo_top_level(root).expect("top");
        // A committed, content-clean file whose mtime moved is what makes a read refresh
        // the stat cache and rewrite the index — unless --no-optional-locks is in force.
        // A content-dirty file alone never triggers that write, so it could not pin the flag.
        let clean = root.join("clean.txt");
        let bumped = std::time::SystemTime::now() + std::time::Duration::from_secs(5);
        std::fs::File::options()
            .write(true)
            .open(&clean)
            .and_then(|f| f.set_modified(bumped))
            .expect("bump mtime");
        let index = root.join(".git/index");
        let index_before = std::fs::read(&index).expect("index");
        let status = hardened_git(&top)
            .args(["status", "--short", "--branch"])
            .current_dir(root)
            .output()
            .expect("git runs");
        assert!(
            status.status.success(),
            "{}",
            String::from_utf8_lossy(&status.stderr)
        );
        assert!(String::from_utf8_lossy(&status.stdout).contains("tracked.txt"));
        // --no-optional-locks covers `status` only; `diff` below may refresh the stat cache.
        assert_eq!(
            std::fs::read(&index).expect("index"),
            index_before,
            "status rewrote the index despite --no-optional-locks"
        );
        for extra in [
            &[][..],
            &["--cached"][..],
            &["--quiet", "--", "tracked.txt"][..],
        ] {
            let out = hardened_git_diff(&top)
                .args(extra)
                .current_dir(root)
                .output()
                .expect("git runs");
            assert!(
                extra.contains(&"--quiet") || out.status.success(),
                "git diff {extra:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        for marker in &markers {
            assert!(
                !marker.exists(),
                "{} ran under hardened git",
                marker.display()
            );
        }
        // Control: each trap DOES fire under a plain invocation, so the assertions above
        // are not passing because the fixture is inert.
        let _ = Command::new("git")
            .args(["status", "--short"])
            .current_dir(root)
            .output();
        let _ = Command::new("git").arg("diff").current_dir(root).output();
        for marker in &markers {
            assert!(
                marker.exists(),
                "fixture is inert: plain git never ran {}",
                marker.display()
            );
        }
    }

    #[test]
    fn a_sha256_repository_gets_its_own_empty_tree() {
        let repo = Repo::new("sha256");
        let root = repo.path();
        let sha256 = root.join("s256");
        std::fs::create_dir(&sha256).expect("dir");
        let init = Command::new("git")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "init",
                "--quiet",
                "--object-format=sha256",
            ])
            .current_dir(&sha256)
            .status()
            .expect("git runs");
        assert!(init.success());
        std::fs::write(sha256.join("f.txt"), "x\n").expect("seed");
        // Staged: with nothing to diff git never resolves --attr-source and a wrong oid
        // would pass unnoticed; `diff --cached` is also the path prompt.rs runs.
        let add = Command::new("git")
            .args(["-c", "core.hooksPath=/dev/null", "add", "f.txt"])
            .current_dir(&sha256)
            .status()
            .expect("git runs");
        assert!(add.success());
        let out = hardened_git_diff(&sha256)
            .arg("--cached")
            .current_dir(&sha256)
            .output()
            .expect("git runs");
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("f.txt"),
            "diff --cached in a sha256 repo must not be a fatal bad --attr-source: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// chela#705 r1: every harness git refuses transports and lazy fetches, so an
    /// agent-written promisor remote or `ext::` url never runs a command.
    #[test]
    fn every_hardened_git_refuses_transport_and_lazy_fetch() {
        let repo = Repo::new("no-transport");
        for cmd in [
            hardened_git_unprobed("git", repo.path()),
            hardened_git(repo.path()),
        ] {
            let args: Vec<_> = cmd
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            assert!(
                args.windows(2).any(|w| w == ["-c", "protocol.allow=never"]),
                "{args:?}"
            );
            for (key, value) in [("GIT_NO_LAZY_FETCH", "1"), ("GIT_ALLOW_PROTOCOL", "")] {
                assert!(cmd
                    .get_envs()
                    .any(|(k, v)| k == key && v.is_some_and(|v| v == value)));
            }
        }
        // Behaviour, not just argv: `ext::` runs its command unless refused, and
        // config (as an agent would write it) re-allows the protocol.
        let marker = repo.path().join("RAN-ext");
        let mut cmd = hardened_git_unprobed("git", repo.path());
        cmd.current_dir(repo.path())
            .args(["-c", "protocol.ext.allow=always", "ls-remote"])
            .arg(format!("ext::sh -c touch% {}", marker.display()));
        let out = cmd.output().expect("git runs");
        assert!(!out.status.success(), "a transport ran");
        assert!(!marker.exists(), "the ext:: command ran");
    }
}
