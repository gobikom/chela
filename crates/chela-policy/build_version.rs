// chela#765: the pure half of `build.rs` — what the reported build version is made of.
// Included by `build.rs` (which does the I/O) and, under `cfg(test)`, by `src/lib.rs`, so the
// rules below are unit-tested with the crate. Nothing here reads the environment or runs a
// process; `watch_paths` only looks at the git dir it is handed (reads, never writes).

use std::fs;
use std::path::{Path, PathBuf};

/// What the version says when neither `CHELA_BUILD_SHA` nor git names a commit.
pub const UNKNOWN_SHA: &str = "unknown";

/// A commit id as the version reports it: 7 lowercase hex characters. `raw` is accepted only
/// when, trimmed, it is 7 to 40 ASCII hex characters — anything else (empty, a ref name, text
/// with a space, a control byte or a `+`) is `None`, so no caller-supplied text can reach the
/// version string that is printed and logged.
pub fn short_sha(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if !(7..=40).contains(&raw.len()) || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(raw[..7].to_ascii_lowercase())
}

/// The sha part of the version: a valid `CHELA_BUILD_SHA` first, else a valid
/// `git rev-parse` answer, else [`UNKNOWN_SHA`]. An invalid env value does not win and does
/// not fail the build; it falls through to git.
pub fn resolve(env_sha: Option<&str>, git_sha: Option<&str>) -> String {
    env_sha
        .and_then(short_sha)
        .or_else(|| git_sha.and_then(short_sha))
        .unwrap_or_else(|| UNKNOWN_SHA.to_string())
}

/// The one-line `cargo:warning` text for a `CHELA_BUILD_SHA` that is set, non-empty after
/// trimming and rejected by [`short_sha`]; `None` for an unset, empty or valid value. Only the
/// length is reported: the value itself could carry a newline or `cargo:` text.
pub fn rejected_env_warning(env_sha: Option<&str>) -> Option<String> {
    let raw = env_sha?.trim();
    if raw.is_empty() || short_sha(raw).is_some() {
        return None;
    }
    Some(format!(
        "CHELA_BUILD_SHA ignored: expected 7 to 40 hex characters (got {} characters)",
        raw.chars().count()
    ))
}

/// The one-line `cargo:warning` text for a build that names no commit at all, so the version
/// is `<semver>+unknown` (chela#1072): neither a valid `CHELA_BUILD_SHA` nor a usable git sha.
pub fn unknown_sha_warning(env_sha: Option<&str>, git_sha: Option<&str>) -> Option<String> {
    (resolve(env_sha, git_sha) == UNKNOWN_SHA).then(|| {
        "no commit id found (no valid CHELA_BUILD_SHA, no git checkout): the version will say +unknown; set CHELA_BUILD_SHA".to_string()
    })
}

/// Where this crate lives inside its own checkout: `git rev-parse --show-prefix` answers
/// this in `crates/chela-policy/` when the repository is chela itself (chela#1056).
pub const CRATE_PREFIX: &str = "crates/chela-policy/";

/// The git sha only when it belongs to THIS checkout: `prefix` (the answer of
/// `git rev-parse --show-prefix`, trailing newline allowed) must be [`CRATE_PREFIX`]. Sources
/// unpacked inside another repository (or vendored under another path) would otherwise
/// report that repository's commit. `None` for any other or an unknown prefix.
pub fn own_checkout_sha<'a>(prefix: Option<&str>, git_sha: Option<&'a str>) -> Option<&'a str> {
    (prefix.map(str::trim) == Some(CRATE_PREFIX))
        .then_some(git_sha)
        .flatten()
}

/// The one-line `cargo:warning` text for a git sha that was dropped because the enclosing
/// checkout is not chela's own ([`own_checkout_sha`]); `None` when git named no valid sha or
/// the prefix is right. The prefix is path text from the builder's tree, so only up to 80
/// ASCII graphic characters of it are printed.
pub fn foreign_checkout_warning(prefix: Option<&str>, git_sha: Option<&str>) -> Option<String> {
    git_sha.and_then(short_sha)?;
    if prefix.map(str::trim) == Some(CRATE_PREFIX) {
        return None;
    }
    let shown = match prefix.map(str::trim) {
        None => "(unknown)".to_string(),
        Some("") => "(repository root)".to_string(),
        Some(text) => {
            let kept: String = text
                .chars()
                .filter(char::is_ascii_graphic)
                .take(80)
                .collect();
            if kept.is_empty() {
                "(unprintable)".to_string()
            } else {
                kept
            }
        }
    };
    Some(format!(
        "git sha ignored: this crate is at {shown} of the enclosing checkout, not {CRATE_PREFIX}; set CHELA_BUILD_SHA"
    ))
}

/// The one-line `cargo:warning` text for a build that reports the git sha while no path
/// could be watched for a checkout change: the version may go stale after a `git checkout`.
pub fn unwatched_head_warning(used_git_sha: bool, watched: usize) -> Option<String> {
    (used_git_sha && watched == 0).then(|| {
        "the git commit cannot be watched: the reported sha may be stale after a checkout; set CHELA_BUILD_SHA or rebuild this crate".to_string()
    })
}

/// `<semver>+<sha>` — semver build metadata, so the value stays a valid semver string.
pub fn build_version(semver: &str, env_sha: Option<&str>, git_sha: Option<&str>) -> String {
    format!("{semver}+{}", resolve(env_sha, git_sha))
}

/// The git dir a worktree's (or submodule's) `.git` FILE points at: the text after
/// `gitdir:` on its first line. `None` when the file does not have that shape.
pub fn gitdir_from_dotgit_file(content: &str) -> Option<&str> {
    let dir = content.lines().next()?.strip_prefix("gitdir:")?.trim();
    (!dir.is_empty()).then_some(dir)
}

/// The ref a `HEAD` file points at (`ref: refs/heads/main` gives `refs/heads/main`); `None`
/// for a detached HEAD or for anything that is not a plain path under `refs/` — the result is
/// joined onto the git dir to name a file to watch, so it must not be able to leave it.
pub fn head_ref(head: &str) -> Option<&str> {
    let name = head.lines().next()?.strip_prefix("ref:")?.trim();
    let plain = name.starts_with("refs/")
        && !name
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        && name.bytes().all(|b| b.is_ascii_graphic() && b != b'\\');
    plain.then_some(name)
}

/// The files and directories cargo should watch so the build script reruns when the
/// checked-out commit changes. Every returned path exists: cargo reruns a build script on
/// every build when a watched path is missing, so a missing loose ref must not be listed
/// (chela#765 review R1). `git_dir` is the checkout's git dir (a worktree's own dir, whose
/// `commondir` names the dir holding `refs/` and `packed-refs`).
///
/// Packed-ref limit: when the branch lives only in `packed-refs`, a later commit creates the
/// loose ref file, which is not in this list (it did not exist), and `HEAD` does not change
/// on a commit. So while the loose file is missing the nearest existing directory above it
/// (at worst `refs/heads`) is watched instead: cargo scans a watched directory and reruns
/// when anything inside it is newer than the last run, which a new loose ref file is.
pub fn watch_paths(git_dir: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let head = git_dir.join("HEAD");
    let Ok(head_text) = fs::read_to_string(&head) else {
        return paths;
    };
    paths.push(head);
    let commondir = git_dir.join("commondir");
    let common = match fs::read_to_string(&commondir) {
        Ok(text) => {
            paths.push(commondir);
            Some(git_dir.join(text.trim())).filter(|dir| dir.is_dir())
        }
        Err(_) => None,
    }
    .unwrap_or_else(|| git_dir.to_path_buf());
    let Some(name) = head_ref(&head_text) else {
        return paths;
    };
    let loose = common.join(name);
    if loose.is_file() {
        paths.push(loose);
    } else if let Some(dir) = loose
        .ancestors()
        .skip(1)
        .take_while(|dir| dir.starts_with(common.join("refs")))
        .find(|dir| dir.is_dir())
    {
        paths.push(dir.to_path_buf());
    }
    let packed = common.join("packed-refs");
    if packed.is_file() {
        paths.push(packed);
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: &str = "0123456789ABCDEF0123456789abcdef01234567";

    #[test]
    fn valid_env_sha_wins_over_git() {
        assert_eq!(resolve(Some("abcdef1"), Some("1234567")), "abcdef1");
        assert_eq!(resolve(Some(" abcdef1\n"), None), "abcdef1");
    }

    #[test]
    fn invalid_env_sha_falls_to_git() {
        for bad in [
            "",
            "abc",
            "main",
            "abcdef1 x",
            "abcdefg",
            "abcdef1+x",
            "abcdef1\u{1b}[31m",
        ] {
            assert_eq!(
                resolve(Some(bad), Some("1234567\n")),
                "1234567",
                "env {bad:?}"
            );
        }
        let too_long = format!("{FULL}0");
        assert_eq!(resolve(Some(&too_long), Some("1234567")), "1234567");
    }

    #[test]
    fn neither_source_gives_unknown() {
        assert_eq!(resolve(None, None), UNKNOWN_SHA);
        assert_eq!(
            resolve(Some("not a sha"), Some("fatal: not a git repository")),
            UNKNOWN_SHA
        );
        assert_eq!(build_version("1.2.3", None, None), "1.2.3+unknown");
    }

    /// chela#1072: a `+unknown` version is announced; any resolvable sha stays quiet.
    #[test]
    fn an_unknown_sha_warns_and_a_known_one_does_not() {
        let warning = unknown_sha_warning(None, None).expect("warns");
        assert!(
            warning.contains("+unknown") && !warning.contains('\n'),
            "{warning}"
        );
        assert!(unknown_sha_warning(Some("not a sha"), Some("fatal: no repo")).is_some());
        assert_eq!(unknown_sha_warning(Some(FULL), None), None);
        assert_eq!(unknown_sha_warning(None, Some("1234567")), None);
        assert_eq!(unknown_sha_warning(Some("zzz"), Some("1234567")), None);
    }

    #[test]
    fn a_forty_char_sha_is_shortened_and_lowercased() {
        assert_eq!(resolve(Some(FULL), None), "0123456");
        assert_eq!(resolve(None, Some(FULL)), "0123456");
        assert_eq!(short_sha("ABCDEF1234"), Some("abcdef1".to_string()));
        assert_eq!(
            build_version("0.9.0", Some(FULL), Some("7654321")),
            "0.9.0+0123456"
        );
    }

    #[test]
    fn a_worktree_dotgit_file_names_its_git_dir() {
        assert_eq!(
            gitdir_from_dotgit_file("gitdir: /repo/.git/worktrees/b14\n"),
            Some("/repo/.git/worktrees/b14")
        );
        assert_eq!(gitdir_from_dotgit_file("gitdir:\n"), None);
        assert_eq!(
            gitdir_from_dotgit_file("something else\ngitdir: /x\n"),
            None
        );
        assert_eq!(gitdir_from_dotgit_file(""), None);
    }

    #[test]
    fn head_ref_accepts_only_a_plain_path_under_refs() {
        assert_eq!(
            head_ref("ref: refs/heads/fix/b14\n"),
            Some("refs/heads/fix/b14")
        );
        assert_eq!(head_ref(FULL), None, "a detached HEAD has no ref");
        for bad in [
            "ref: ../../etc/passwd",
            "ref: refs/../x",
            "ref: refs//x",
            "ref: refs/a b",
            "ref: /abs",
            "ref: refs/./x",
            "ref: refs/a\\b",
        ] {
            assert_eq!(head_ref(bad), None, "{bad:?}");
        }
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("chela-bv-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("refs/heads")).unwrap();
        dir
    }

    #[test]
    fn watch_paths_never_lists_a_missing_path() {
        let git = scratch("packed");
        fs::write(git.join("HEAD"), "ref: refs/heads/fix/x\n").unwrap();
        fs::write(git.join("packed-refs"), "# pack-refs\n").unwrap();
        let paths = watch_paths(&git);
        assert!(paths.iter().all(|p| p.exists()), "{paths:?}");
        assert!(!paths.contains(&git.join("refs/heads/fix/x")), "{paths:?}");
        assert!(paths.contains(&git.join("packed-refs")));
        // The loose ref's directory does not exist yet: the nearest existing one is watched.
        assert!(paths.contains(&git.join("refs/heads")), "{paths:?}");
        fs::create_dir_all(git.join("refs/heads/fix")).unwrap();
        assert!(watch_paths(&git).contains(&git.join("refs/heads/fix")));
        let _ = fs::remove_dir_all(&git);
    }

    #[test]
    fn watch_paths_lists_a_present_loose_ref_and_the_commondir_of_a_worktree() {
        let common = scratch("common");
        fs::write(common.join("refs/heads/main"), "0123456\n").unwrap();
        let wt = common.join("worktrees/w");
        fs::create_dir_all(&wt).unwrap();
        fs::write(wt.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(wt.join("commondir"), "../..\n").unwrap();
        let paths = watch_paths(&wt);
        assert!(paths.iter().all(|p| p.exists()), "{paths:?}");
        assert!(paths.contains(&wt.join("../..").join("refs/heads/main")));
        assert!(paths.contains(&wt.join("commondir")));
        assert!(!paths.contains(&wt.join("../..").join("packed-refs")));
        assert!(watch_paths(&common.join("nowhere")).is_empty());
        let _ = fs::remove_dir_all(&common);
    }

    #[test]
    fn a_rejected_env_sha_warns_with_the_length_only() {
        assert_eq!(rejected_env_warning(Some("abcdef1")), None);
        assert_eq!(rejected_env_warning(None), None);
        assert_eq!(rejected_env_warning(Some("")), None);
        assert_eq!(rejected_env_warning(Some("  \n")), None);
        assert_eq!(
            rejected_env_warning(Some("v0.9.0")).as_deref(),
            Some("CHELA_BUILD_SHA ignored: expected 7 to 40 hex characters (got 6 characters)")
        );
        let hostile = rejected_env_warning(Some("abc\ncargo:rustc-env=X=1")).unwrap();
        assert!(
            !hostile.contains('\n') && !hostile.contains("cargo:"),
            "{hostile}"
        );
    }

    #[test]
    fn only_this_checkouts_prefix_keeps_the_git_sha() {
        assert_eq!(
            own_checkout_sha(Some("crates/chela-policy/\n"), Some("1234567")),
            Some("1234567")
        );
        for prefix in [
            Some("vendor/chela/crates/chela-policy/"),
            Some(""),
            Some("\n"),
            None,
        ] {
            assert_eq!(
                own_checkout_sha(prefix, Some("1234567")),
                None,
                "{prefix:?}"
            );
            let warning = foreign_checkout_warning(prefix, Some("1234567")).expect("warns");
            assert!(warning.contains("CHELA_BUILD_SHA"), "{warning}");
        }
        assert_eq!(own_checkout_sha(Some("crates/chela-policy/"), None), None);
    }

    #[test]
    fn no_git_sha_or_the_right_prefix_gives_no_foreign_warning() {
        assert_eq!(foreign_checkout_warning(Some(""), None), None);
        assert_eq!(foreign_checkout_warning(Some(""), Some("not a sha")), None);
        assert_eq!(
            foreign_checkout_warning(Some("crates/chela-policy/\n"), Some("1234567")),
            None
        );
        let root = foreign_checkout_warning(Some("\n"), Some("1234567")).unwrap();
        assert!(root.contains("(repository root)"), "{root}");
    }

    #[test]
    fn a_hostile_prefix_cannot_shape_the_warning() {
        for prefix in [
            format!("\u{1b}[31m{}", "x".repeat(500)),
            "a\ncargo:rustc-env=X=1".to_string(),
        ] {
            let warning = foreign_checkout_warning(Some(&prefix), Some("1234567")).unwrap();
            assert!(
                warning.chars().all(|c| c.is_ascii_graphic() || c == ' '),
                "{warning:?}"
            );
            assert!(warning.len() < 300, "{}", warning.len());
        }
    }

    #[test]
    fn an_unwatched_git_sha_warns() {
        assert!(unwatched_head_warning(true, 0).is_some());
        assert_eq!(unwatched_head_warning(true, 2), None);
        assert_eq!(unwatched_head_warning(false, 0), None);
    }
}
