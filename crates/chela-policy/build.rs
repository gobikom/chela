// chela#765: one build script for the whole workspace. It sets `CHELA_BUILD_VERSION` to
// `<CARGO_PKG_VERSION>+<sha>`; `chela_policy::BUILD_VERSION` is the only reader, and every
// version field chela reports reads that constant, so they cannot disagree.
//
// The sha comes from `CHELA_BUILD_SHA` (a deploy build without `.git` passes it), else from
// `git rev-parse` in this crate's dir, else it is `unknown`. Nothing here can fail the build:
// a missing git binary, a missing `.git` or an unreadable file only means fewer rerun
// triggers or `+unknown`. The rules themselves are in `build_version.rs`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[path = "build_version.rs"]
mod build_version;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=build_version.rs");
    println!("cargo:rerun-if-env-changed=CHELA_BUILD_SHA");

    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    watch_git_head(&manifest_dir);

    let semver = env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let env_sha = env::var("CHELA_BUILD_SHA").ok();
    if let Some(warning) = build_version::rejected_env_warning(env_sha.as_deref()) {
        println!("cargo:warning={warning}");
    }
    let git_sha = git_head_sha(&manifest_dir);
    println!(
        "cargo:rustc-env=CHELA_BUILD_VERSION={}",
        build_version::build_version(&semver, env_sha.as_deref(), git_sha.as_deref())
    );
}

/// `git rev-parse --short=7 HEAD` in `dir`; `None` when git is absent, fails, or `dir` is not
/// in a repository. The answer is validated again by `build_version::resolve`. This is the
/// builder's own checkout at build time, not a repository a session was pointed at, and
/// `rev-parse` reads no index and runs no hook or filter, so the chela#418 hardened-git
/// flags (which exist for `status`/`diff` on untrusted trees) have nothing to guard here.
fn git_head_sha(dir: &Path) -> Option<String> {
    let out = Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .current_dir(dir)
        // A build started from a git hook or `rebase --exec` inherits these and would read
        // another repository; this is the checkout `dir` is in.
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Ask cargo to rerun this script when the checked-out commit changes. Which paths to watch
/// (only ones that exist; see `build_version::watch_paths`) is decided there. Whatever cannot
/// be resolved is skipped.
fn watch_git_head(manifest_dir: &Path) {
    let Some(git_dir) = find_git_dir(manifest_dir) else {
        return;
    };
    for path in build_version::watch_paths(&git_dir) {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

/// The git dir of the checkout holding `start`: the nearest ancestor's `.git` directory, or
/// the directory a `.git` file's `gitdir:` line names.
fn find_git_dir(start: &Path) -> Option<PathBuf> {
    for dir in start.ancestors() {
        let dot_git = dir.join(".git");
        if dot_git.is_dir() {
            return Some(dot_git);
        }
        if dot_git.is_file() {
            let text = fs::read_to_string(&dot_git).ok()?;
            let target = dir.join(build_version::gitdir_from_dotgit_file(&text)?);
            return target.is_dir().then_some(target);
        }
    }
    None
}
