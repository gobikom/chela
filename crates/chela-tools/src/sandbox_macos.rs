//! chela#1178 T4 PR-2: the macOS Seatbelt backend, a child of `sandbox` so it reuses the Linux
//! probe machinery (cache, single-flight, bounded wait) with no copy. Compiled on every
//! target so the probe runs through an injected runner on Linux CI; only `bash` dispatch is
//! macOS-only. Invariant: no tool process gets more access than the preset grants, and a
//! mechanism without a passing probe refuses bash.

use super::{
    cached_probe, host_command, next_probe_dir, refused_launcher, run_probe, trust_check,
    FilesystemIsolationMode, LinuxSandboxCommand, ProbeResult, ProbeState, SandboxRequest,
    SandboxStatus, CONFINEMENT_ARGV0, INNER_SCRIPT, PROBE_RETHROTTLE, PROBE_TIMEOUT,
    PROBE_WAIT_BOUND, TRUSTED_PATH,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Condvar, Mutex};

const SANDBOX_EXEC_DIRS: [&str; 1] = ["/usr/bin"];
/// chela#638: the Command Line Tools, already readable under `(subpath "/Library")`.
const CLT_DIR: &str = "/Library/Developer/CommandLineTools";

/// chela#638: `/usr/bin/git` is a shim that loads the SELECTED developer directory, and a
/// full Xcode is outside the profile. `dir`'s `DEVELOPER_DIR` when its git passes the
/// launcher trust check (root-owned, not the workspace's); no read access is added.
fn developer_dir_var(dir: &str, workspace: &Path) -> Option<String> {
    trust_check("git", &[&format!("{dir}/usr/bin")], Some(workspace)).ok()?;
    Some(format!("DEVELOPER_DIR={dir}"))
}

/// chela#638: `DEVELOPER_DIR` for a HOST probe of the confined git. The shim runs code from
/// it, so the command's own value must be absolute and trusted, or the probe gets none.
#[cfg(unix)]
pub(crate) fn probe_developer_dir(own: Option<&std::ffi::OsStr>, ws: &Path) -> Option<String> {
    let dir = own.map_or(Some(CLT_DIR), std::ffi::OsStr::to_str)?;
    developer_dir_var(dir, ws).filter(|_| Path::new(dir).is_absolute())?;
    Some(dir.to_owned())
}

/// Deny by default. The workspace enters only as `(param "WS")`, set by `-D WS=<path>`: the
/// path is never spliced into this text, so no workspace name can add a rule (B14).
macro_rules! sbpl_head {
    () => {
        r#"(version 1)
(deny default)
(allow process-exec)
(allow process-fork)
(allow signal (target same-sandbox))
(allow sysctl-read (sysctl-name-prefix "hw.") (sysctl-name "kern.argmax") (sysctl-name "kern.hostname") (sysctl-name "kern.maxfilesperproc") (sysctl-name "kern.maxproc") (sysctl-name "kern.ngroups") (sysctl-name "kern.osproductversion") (sysctl-name "kern.osrelease") (sysctl-name "kern.ostype") (sysctl-name "kern.osversion") (sysctl-name "kern.osvariant_status") (sysctl-name "kern.safeboot") (sysctl-name "kern.secure_kernel") (sysctl-name "kern.version") (sysctl-name "kern.uuid"))
(allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo") (global-name "com.apple.logd") (global-name "com.apple.system.notification_center"))
(allow file-read-metadata)
(allow file-read* (literal "/") (subpath "/usr") (subpath "/bin") (subpath "/sbin") (subpath "/System") (subpath "/Library") (subpath "/private/etc") (literal "/dev/null") (literal "/dev/zero") (literal "/dev/random") (literal "/dev/urandom") (subpath (param "WS")))
"#
    };
}
macro_rules! sbpl_tail {
    () => {
        r#"(deny file-read* (subpath "/usr/local/var") (subpath "/usr/local/etc") (subpath "/Library/Application Support") (subpath "/Library/Preferences") (subpath "/Library/Keychains"))
(allow file-read* (subpath (param "WS")))
(allow file-write* (literal "/dev/null"))
"#
    };
}
macro_rules! ws_write_rule {
    () => {
        "(allow file-write* (subpath (param \"WS\")))\n"
    };
}
/// chela#285: read-only, one subpath, named only through `(param "GITCOMMON")`. It sits BEFORE
/// the deny line (the last matching rule wins), so the denied subpaths stay denied.
macro_rules! git_rule {
    () => {
        "(allow file-read* (subpath (param \"GITCOMMON\")))\n"
    };
}
const READ_ONLY_PROFILE: &str = concat!(sbpl_head!(), sbpl_tail!());
const WORKSPACE_WRITE_PROFILE: &str = concat!(sbpl_head!(), sbpl_tail!(), ws_write_rule!());
const READ_ONLY_GIT_PROFILE: &str = concat!(sbpl_head!(), git_rule!(), sbpl_tail!());
const WORKSPACE_WRITE_GIT_PROFILE: &str =
    concat!(sbpl_head!(), git_rule!(), sbpl_tail!(), ws_write_rule!());

/// `$1` workspace, `$2` a canary outside it, `$3` 1 when the workspace must be writable. Each
/// check has a positive control, so a profile that is merely too tight reads as unsupported.
const PROBE_SCRIPT: &str = r#"set -u
fail() { echo "chela: $1" >&2; exit 1; }
leak() { echo "STAGE=confine"; echo "chela: $1" >&2; exit 1; }
[ "$(/bin/cat "$1/seed")" = seed ] || fail "workspace read denied"
/bin/cat "$2" >/dev/null 2>&1 && leak "read outside the workspace was allowed"
( echo x > "$2.w" ) 2>/dev/null && leak "write outside the workspace was allowed"
( echo x > "$1/w$3" ) 2>/dev/null; rc=$?
if [ "$3" = 1 ]; then [ "$rc" -eq 0 ] || fail "workspace write denied"
else [ "$rc" -ne 0 ] || leak "read-only workspace was writable"; fi
"#;

static STATE: Mutex<ProbeState> = Mutex::new(ProbeState {
    supported: false,
    last_inconclusive: None,
    in_flight: false,
});
static CV: Condvar = Condvar::new();

/// `None` when Seatbelt confines on this host, decided by attempting it (re-throttled).
pub(super) fn unsupported_reason() -> Option<String> {
    // The shared test seam (`force_probe_reason`) drives this backend too, so the existing
    // `bash` tests keep forcing a verdict on a Mac.
    #[cfg(test)]
    if let Some(seeded) = super::seeded_probe_reason() {
        return seeded;
    }
    // Two sequential probe runs sit inside one in-flight window, so a waiter's bound is two
    // single-run bounds (a waiter released early would read "still running" as unsupported).
    cached_probe(&STATE, &CV, probe, PROBE_RETHROTTLE, 2 * PROBE_WAIT_BOUND)
}

fn probe() -> ProbeResult {
    match trust_check("sandbox-exec", &SANDBOX_EXEC_DIRS, None) {
        Ok(bin) => probe_at(&bin, next_probe_dir(), &mut |c| run_probe(c, PROBE_TIMEOUT)),
        Err(e) => {
            let message = format!(
                "filesystem confinement requires a trusted sandbox-exec: {}",
                e.message
            );
            if e.unchecked {
                ProbeResult::Inconclusive(message)
            } else {
                ProbeResult::Refused(message)
            }
        }
    }
}

/// The probe against a caller-chosen dir and an injectable runner. `Supported` only when both
/// profiles pass; every other outcome is the runner's own verdict, i.e. unsupported.
pub(super) fn probe_at(
    bin: &Path,
    root: PathBuf,
    run: &mut dyn FnMut(Command) -> ProbeResult,
) -> ProbeResult {
    if let Err(error) = std::fs::create_dir(&root) {
        return ProbeResult::Inconclusive(format!(
            "filesystem confinement probe could not start: {error}"
        ));
    }
    let out = probe_in(bin, &root, run);
    if let Err(error) = std::fs::remove_dir_all(&root) {
        // write_fmt, not eprintln!: a closed stderr must not panic inside the probe guard.
        let _ = std::io::Write::write_fmt(
            &mut chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
            format_args!("{}\n", probe_cleanup_message(&root, &error)),
        );
    }
    out
}

/// The stderr line for a probe dir that could not be removed: it names the path, because the
/// io error alone does not and a persistent failure leaks one dir per re-probe.
fn probe_cleanup_message(root: &Path, error: &std::io::Error) -> String {
    format!(
        "chela: could not remove the sandbox probe dir {}: {error}",
        root.display()
    )
}

fn probe_in(bin: &Path, root: &Path, run: &mut dyn FnMut(Command) -> ProbeResult) -> ProbeResult {
    let unready = |e: std::io::Error| {
        ProbeResult::Inconclusive(format!("filesystem confinement probe could not start: {e}"))
    };
    let root = match root.canonicalize() {
        Ok(root) => root,
        Err(e) => return unready(e),
    };
    let (ws, outside) = (root.join("ws"), root.join("outside"));
    let canary = outside.join("canary");
    let seeded = std::fs::create_dir(&ws)
        .and_then(|()| std::fs::create_dir(&outside))
        .and_then(|()| std::fs::write(ws.join("seed"), "seed"))
        .and_then(|()| std::fs::write(&canary, "canary"));
    if let Err(e) = seeded {
        return unready(e);
    }
    let Some(ws_arg) = ws.to_str().map(|w| format!("WS={w}")) else {
        return ProbeResult::Inconclusive("probe workspace path is not UTF-8".to_string());
    };
    for (profile, writable) in [(WORKSPACE_WRITE_PROFILE, "1"), (READ_ONLY_PROFILE, "0")] {
        let mut command = host_command(bin);
        command
            .args(["-p", profile, "-D", &ws_arg, "/bin/sh", "-c", PROBE_SCRIPT])
            .args(["chela-sandbox-probe"])
            .args([&ws, &canary])
            .arg(writable);
        match run(command) {
            ProbeResult::Supported => {}
            other => return other,
        }
    }
    ProbeResult::Supported
}

/// `(filesystem_active, reason)` for a request. Allow-list mode stays withheld (B10).
pub(super) fn resolve(request: &SandboxRequest) -> (bool, Option<String>) {
    resolve_with(request, unsupported_reason)
}

fn resolve_with(
    request: &SandboxRequest,
    probe: impl FnOnce() -> Option<String>,
) -> (bool, Option<String>) {
    if !request.enabled || request.filesystem_mode == FilesystemIsolationMode::Off {
        return (false, None);
    }
    if request.filesystem_mode == FilesystemIsolationMode::AllowList {
        let reason = "filesystem confinement in allow-list mode is not reported active on macOS";
        return (false, Some(reason.to_string()));
    }
    match probe() {
        None => (true, None),
        Some(reason) => (false, Some(reason)),
    }
}

/// The confined launch, or `None` when this call asked for no filesystem confinement. A
/// `sandbox-exec` that fails its trust check is a refusal, never a fallback to unconfined.
pub(super) fn build(
    command: &str,
    cwd: &Path,
    status: &SandboxStatus,
) -> Option<LinuxSandboxCommand> {
    if !status.enabled || !status.filesystem_active {
        return None;
    }
    Some(
        match trust_check("sandbox-exec", &SANDBOX_EXEC_DIRS, Some(cwd)) {
            Ok(bin) => build_at(&bin, command, cwd, status),
            Err(e) => refused_launcher(&e.message),
        },
    )
}

/// `build` after the trust check. The workspace is canonicalized first (B11: Seatbelt matches
/// resolved paths, and `/var` is a link) and passed only as the `-D` value and `$1`.
pub(super) fn build_at(
    bin: &Path,
    command: &str,
    cwd: &Path,
    status: &SandboxStatus,
) -> LinuxSandboxCommand {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    build_at_home(bin, command, cwd, status, home.as_deref())
}

/// [`build_at`] with the host HOME passed in, so tests need no process environment.
pub(super) fn build_at_home(
    bin: &Path,
    command: &str,
    cwd: &Path,
    status: &SandboxStatus,
    home: Option<&Path>,
) -> LinuxSandboxCommand {
    let (plain, with_git) = match status.filesystem_mode {
        FilesystemIsolationMode::WorkspaceOnly => {
            (WORKSPACE_WRITE_PROFILE, WORKSPACE_WRITE_GIT_PROFILE)
        }
        FilesystemIsolationMode::WorkspaceReadOnly => (READ_ONLY_PROFILE, READ_ONLY_GIT_PROFILE),
        _ => return refused_launcher("filesystem mode has no macOS profile"),
    };
    let resolved = match cwd.canonicalize() {
        Ok(path) => path,
        Err(error) => {
            return refused_launcher(&format!(
                "workspace path {} cannot be resolved: {error}",
                cwd.display()
            ))
        }
    };
    let Some(ws) = resolved.to_str().map(str::to_owned) else {
        return refused_launcher("workspace path is not UTF-8");
    };
    if ws == "/" {
        return refused_launcher("the filesystem root cannot be the confined workspace");
    }
    // chela#285: the git common dir of a linked worktree, read-only, as a `-D` value only.
    let git = super::worktree::common_grant(&resolved, home);
    let mut args: Vec<String> = ["-p", if git.is_some() { with_git } else { plain }, "-D"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    args.push(format!("WS={ws}"));
    if let Some(common) = &git {
        args.extend(["-D".to_owned(), format!("GITCOMMON={common}")]);
    }
    // A default only: INNER_SCRIPT exports the command's own `DEVELOPER_DIR` over it.
    if let Some(var) = developer_dir_var(CLT_DIR, &resolved) {
        args.extend(["/usr/bin/env".to_owned(), var]);
    }
    args.extend(
        [
            "/bin/sh",
            "-c",
            INNER_SCRIPT,
            CONFINEMENT_ARGV0,
            &ws,
            command,
        ]
        .into_iter()
        .map(str::to_owned),
    );
    let env = [
        ("HOME", cwd.join(".sandbox-home").display().to_string()),
        ("TMPDIR", cwd.join(".sandbox-tmp").display().to_string()),
        (
            "CHELA_SANDBOX_FILESYSTEM_MODE",
            status.filesystem_mode.as_str().to_string(),
        ),
        ("CHELA_SANDBOX_ALLOWED_MOUNTS", String::new()),
        ("PATH", TRUSTED_PATH.to_string()),
    ];
    LinuxSandboxCommand {
        program: bin.display().to_string(),
        args,
        env: env.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
        refusal: None,
        notes: git
            .map(|_| super::worktree::GRANT_NOTE.to_owned())
            .into_iter()
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(mode: FilesystemIsolationMode) -> SandboxStatus {
        SandboxStatus {
            enabled: true,
            filesystem_mode: mode,
            filesystem_active: true,
            ..SandboxStatus::default()
        }
    }

    const WW: FilesystemIsolationMode = FilesystemIsolationMode::WorkspaceOnly;
    const RO: FilesystemIsolationMode = FilesystemIsolationMode::WorkspaceReadOnly;

    fn request(mode: FilesystemIsolationMode) -> SandboxRequest {
        SandboxRequest {
            enabled: true,
            filesystem_mode: mode,
            ..SandboxRequest::default()
        }
    }

    /// B14, T3: a hostile workspace name is data. It is the `-D` value and `$1` only, and
    /// the profile text carries none of its bytes.
    #[test]
    fn workspace_path_never_enters_the_profile() {
        let dir = std::env::temp_dir().join(format!(
            "chela-mac \"x\") (allow file-read*) {}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ws = dir.canonicalize().unwrap().to_str().unwrap().to_string();
        let launch = build_at(
            Path::new("/usr/bin/sandbox-exec"),
            "true",
            &dir,
            &status(FilesystemIsolationMode::WorkspaceOnly),
        );
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(launch
            .args
            .windows(2)
            .any(|w| w[0] == "-D" && w[1] == format!("WS={ws}")));
        assert_eq!(launch.args[1], WORKSPACE_WRITE_PROFILE);
        assert!(!launch.args[1].contains(&ws) && !launch.args[1].contains("chela-mac"));
        assert!(
            launch.restricts_filesystem(),
            "the marker position is the oracle"
        );
    }

    #[test]
    fn read_only_mode_gets_the_profile_without_workspace_write() {
        let ro = build_at(
            Path::new("/x"),
            "true",
            &std::env::temp_dir(),
            &status(FilesystemIsolationMode::WorkspaceReadOnly),
        );
        assert_eq!(ro.args[1], READ_ONLY_PROFILE);
        assert!(!READ_ONLY_PROFILE.contains("file-write* (subpath"));
        assert!(WORKSPACE_WRITE_PROFILE.contains("file-write* (subpath (param \"WS\"))"));
        let other = build_at(
            Path::new("/x"),
            "true",
            &std::env::temp_dir(),
            &status(FilesystemIsolationMode::AllowList),
        );
        assert!(other.refusal.is_some(), "a mode without a profile refuses");
    }

    /// B6: a call that asked for nothing builds nothing; one that is not active never spawns.
    #[test]
    fn inactive_status_builds_no_launcher() {
        let mut off = status(FilesystemIsolationMode::WorkspaceOnly);
        off.filesystem_active = false;
        assert!(build("true", Path::new("/"), &off).is_none());
    }

    /// B6/B10: the probe's verdict alone decides, and allow-list stays withheld.
    #[test]
    fn only_a_passing_probe_activates_and_allow_list_is_withheld() {
        let ws = FilesystemIsolationMode::WorkspaceOnly;
        assert_eq!(resolve_with(&request(ws), || None), (true, None));
        let (active, reason) = resolve_with(&request(ws), || Some("probe failed".to_string()));
        assert!(!active && reason.as_deref() == Some("probe failed"));
        let mut called = false;
        let allow = resolve_with(&request(FilesystemIsolationMode::AllowList), || {
            called = true;
            None
        });
        assert!(
            !allow.0 && allow.1.is_some() && !called,
            "allow-list never probes or activates"
        );
        assert_eq!(
            resolve_with(&SandboxRequest::default(), || panic!("no probe")),
            (false, None)
        );
    }

    /// Probe contract: Supported needs BOTH profiles to pass; the first non-pass wins and the
    /// second profile never runs; the injected runner stands in for `sandbox-exec`.
    #[test]
    fn probe_passes_only_when_both_profiles_pass() {
        let dir = |n: &str| {
            std::env::temp_dir().join(format!("chela-mac-probe-{n}-{}", std::process::id()))
        };
        let mut seen = Vec::new();
        let ok = probe_at(Path::new("/usr/bin/sandbox-exec"), dir("a"), &mut |c| {
            seen.push(
                c.get_args()
                    .map(|a| a.to_string_lossy().into_owned())
                    .collect::<Vec<_>>(),
            );
            ProbeResult::Supported
        });
        assert_eq!(ok, ProbeResult::Supported);
        assert_eq!(seen.len(), 2);
        assert_eq!(
            (seen[0][1].as_str(), seen[1][1].as_str()),
            (WORKSPACE_WRITE_PROFILE, READ_ONLY_PROFILE)
        );
        for run in &seen {
            assert_eq!(run[2], "-D");
            assert!(run[3].starts_with("WS=/") && !run[1].contains(&run[3][3..]));
        }
        let mut n = 0;
        let second_fails = probe_at(Path::new("/x"), dir("d"), &mut |_| {
            n += 1;
            if n == 1 {
                ProbeResult::Supported
            } else {
                ProbeResult::Inconclusive("second".to_string())
            }
        });
        assert_eq!(
            second_fails,
            ProbeResult::Inconclusive("second".to_string())
        );
        assert_eq!(
            (
                seen[0].last().unwrap().as_str(),
                seen[1].last().unwrap().as_str()
            ),
            ("1", "0")
        );
        let mut runs = 0;
        let refused = probe_at(Path::new("/x"), dir("b"), &mut |_| {
            runs += 1;
            ProbeResult::Refused("no".to_string())
        });
        assert_eq!((refused, runs), (ProbeResult::Refused("no".to_string()), 1));
        assert!(
            !dir("a").exists() && !dir("b").exists(),
            "the probe dir is removed"
        );
    }

    #[test]
    fn probe_cleanup_warning_names_the_path() {
        let error = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let message = probe_cleanup_message(Path::new("/tmp/chela-confine-probe-1-2"), &error);
        assert!(
            message.contains("/tmp/chela-confine-probe-1-2"),
            "{message}"
        );
        assert!(message.starts_with("chela: could not remove the sandbox probe dir "));
    }

    /// B6: an existing probe dir is a start failure, and the runner is never invoked.
    #[test]
    fn probe_refuses_to_start_in_an_existing_dir_without_spawning() {
        let root = std::env::temp_dir().join(format!("chela-mac-probe-c-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let mut runs = 0;
        let out = probe_at(Path::new("/x"), root.clone(), &mut |_| {
            runs += 1;
            ProbeResult::Supported
        });
        std::fs::remove_dir_all(&root).unwrap();
        assert!(matches!(out, ProbeResult::Inconclusive(_)) && runs == 0);
    }

    /// Both profiles deny by default, add no allowance the preset does not grant, and name the
    /// workspace only through `(param "WS")`.
    #[test]
    fn profiles_deny_by_default_and_grant_only_the_preset() {
        for profile in [READ_ONLY_PROFILE, WORKSPACE_WRITE_PROFILE] {
            assert!(profile.starts_with("(version 1)\n(deny default)\n"));
            assert!(!profile.contains("(allow default)") && !profile.contains("network"));
            assert!(!profile.contains("kern.proc") && !profile.contains("(allow sysctl-read)"));
            assert!(profile.contains("(param \"WS\")"));
        }
        assert!(!READ_ONLY_PROFILE.contains("file-write* (subpath"));
        assert_eq!(
            WORKSPACE_WRITE_PROFILE
                .matches("file-write* (subpath")
                .count(),
            1
        );
    }

    /// chela#285 B3: a valid linked worktree adds the git profile and one `-D GITCOMMON=<C>`;
    /// C is data only, even when its name tries to be SBPL.
    #[cfg(unix)]
    #[test]
    fn b285_build_at_grants_common_as_param() {
        use super::super::worktree::tests::Fx;
        let f = Fx::named("macos-param", "m \"x\") (allow file-write*)");
        let bin = Path::new("/usr/bin/sandbox-exec");
        for (mode, plain, git) in [
            (WW, WORKSPACE_WRITE_PROFILE, WORKSPACE_WRITE_GIT_PROFILE),
            (RO, READ_ONLY_PROFILE, READ_ONLY_GIT_PROFILE),
        ] {
            let launch = build_at_home(bin, "true", &f.ws, &status(mode), Some(&f.home));
            assert_eq!(launch.args[1], git, "the git variant");
            let want = format!("GITCOMMON={}", f.c.display());
            assert!(launch.args.windows(2).any(|w| w[0] == "-D" && w[1] == want));
            assert!(
                !launch.args[1].contains(f.c.to_str().unwrap()),
                "C is not in the profile"
            );
            assert!(!launch.args[1].contains("(allow file-write*)"));
            assert!(launch.restricts_filesystem() && launch.notes.len() == 1);
            assert!(
                !launch.notes[0].contains(f.c.to_str().unwrap()),
                "the note names no path"
            );
            let none = build_at_home(bin, "true", &f.ws, &status(mode), None);
            assert_eq!(none.args[1], plain, "no HOME, no grant");
            assert!(none.notes.is_empty() && !none.args.iter().any(|a| a.starts_with("GITCOMMON")));
        }
    }

    /// chela#285 B15/B18: the grant sits before the deny line, adds one read rule and no write.
    #[test]
    fn b285_git_profiles_add_one_read_rule_before_the_denies() {
        for (plain, git) in [
            (READ_ONLY_PROFILE, READ_ONLY_GIT_PROFILE),
            (WORKSPACE_WRITE_PROFILE, WORKSPACE_WRITE_GIT_PROFILE),
        ] {
            let rule = "(allow file-read* (subpath (param \"GITCOMMON\")))\n";
            assert_eq!(git.matches(rule).count(), 1);
            assert_eq!(git.matches("GITCOMMON").count(), 1);
            assert_eq!(git.replacen(rule, "", 1), plain, "nothing else changed");
            assert!(git.find(rule).unwrap() < git.find("(deny file-read*").unwrap());
            assert!(!plain.contains("GITCOMMON"));
        }
        assert_eq!(
            READ_ONLY_GIT_PROFILE
                .matches("file-write* (subpath")
                .count(),
            0
        );
        assert_eq!(
            WORKSPACE_WRITE_GIT_PROFILE
                .matches("file-write* (subpath")
                .count(),
            1
        );
    }

    /// chela#285 B17: allow-list mode and the other off states grant nothing.
    #[cfg(unix)]
    #[test]
    fn b285_off_and_allow_list_unchanged() {
        use super::super::worktree::tests::Fx;
        let f = Fx::new("macos-off");
        let bin = Path::new("/usr/bin/sandbox-exec");
        let on = build_at_home(bin, "true", &f.ws, &status(WW), Some(&f.home));
        assert!(
            on.args.iter().any(|a| a.starts_with("GITCOMMON=")),
            "control"
        );
        let allow = build_at_home(
            bin,
            "true",
            &f.ws,
            &status(FilesystemIsolationMode::AllowList),
            Some(&f.home),
        );
        assert!(allow.refusal.is_some() && allow.args.is_empty() && allow.notes.is_empty());
        let mut inactive = status(WW);
        inactive.filesystem_active = false;
        assert!(build("true", &f.ws, &inactive).is_none());
    }

    /// The probe script's own leak lines carry the confine tag, which classifies as a refusal,
    /// not a retry; without the tag the same stderr stays "will retry".
    #[test]
    fn a_proven_leak_is_refused_not_retried() {
        let leak = super::super::classify_probe_exit(
            Some(1),
            "STAGE=confine\n",
            "chela: read outside the workspace was allowed\n",
        );
        assert!(matches!(leak, ProbeResult::Refused(m) if m.contains("did not hold")));
        let plain =
            super::super::classify_probe_exit(Some(1), "", "chela: workspace read denied\n");
        assert!(matches!(plain, ProbeResult::Inconclusive(m) if m.contains("will retry")));
    }

    /// The probe script, run with no sandbox at all, must report the leak it is there to catch.
    #[cfg(unix)]
    #[test]
    fn probe_script_fails_without_confinement() {
        let root = std::env::temp_dir().join(format!("chela-mac-script-{}", std::process::id()));
        let (ws, out) = (root.join("ws"), root.join("outside"));
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(ws.join("seed"), "seed").unwrap();
        std::fs::write(out.join("canary"), "canary").unwrap();
        let output = Command::new("/bin/sh")
            .args(["-c", PROBE_SCRIPT, "probe"])
            .args([&ws, &out.join("canary")])
            .arg("1")
            .output()
            .unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stdout).contains("STAGE=confine"));
    }

    /// The workspace is refused when it cannot be resolved or is the filesystem root.
    #[test]
    fn unresolvable_or_root_workspaces_are_refused() {
        let st = status(FilesystemIsolationMode::WorkspaceOnly);
        let bin = Path::new("/usr/bin/sandbox-exec");
        let root = build_at(bin, "true", Path::new("/"), &st);
        assert!(root.refusal.is_some() && !root.restricts_filesystem());
        let missing = build_at(bin, "true", Path::new("/chela-no-such-dir-1178"), &st);
        let reason = missing.refusal.unwrap_or_default();
        assert!(reason.contains("cannot be resolved") && reason.contains("chela-no-such-dir"));
    }

    /// `build` honours the call's own request, and an untrusted launcher refuses (Linux has no
    /// `/usr/bin/sandbox-exec`, so the trust check fails here).
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn an_untrusted_sandbox_exec_refuses_and_never_falls_back() {
        let active = status(FilesystemIsolationMode::WorkspaceOnly);
        let refused = build("true", &std::env::temp_dir(), &active).expect("a refusal");
        assert!(refused.refusal.is_some() && !refused.restricts_filesystem());
        let mut disabled = active;
        disabled.enabled = false;
        assert!(build("true", &std::env::temp_dir(), &disabled).is_none());
    }

    #[test]
    fn read_only_request_probes_and_activates_on_a_pass() {
        let ro = FilesystemIsolationMode::WorkspaceReadOnly;
        assert_eq!(resolve_with(&request(ro), || None), (true, None));
        let mut off = request(FilesystemIsolationMode::WorkspaceOnly);
        off.enabled = false;
        assert_eq!(resolve_with(&off, || panic!("no probe")), (false, None));
    }

    /// chela#638: a developer directory the workspace holds, or one without git, is ignored.
    #[cfg(unix)]
    #[test]
    fn e638_developer_dir_inside_the_workspace_is_ignored() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let base = std::env::temp_dir().join(format!("chela-mac-638-{}", std::process::id()));
        let (ws, other) = (base.join("ws"), base.join("other"));
        let fake = ws.join("Developer");
        std::fs::create_dir_all(fake.join("usr/bin")).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        let git = fake.join("usr/bin/git");
        std::fs::write(&git, "#!/bin/sh\n").unwrap();
        // exec-ok: never run, only its owner and mode are read.
        std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).unwrap();
        let uid = std::fs::metadata(&git).unwrap().uid();
        let dir = fake.to_str().unwrap();
        let probe =
            |own: Option<&str>, ws: &Path| probe_developer_dir(own.map(std::ffi::OsStr::new), ws);
        let (inside, outside, missing) = super::super::with_trusted_owner(uid, || {
            let default = developer_dir_var(CLT_DIR, &other).map(|_| CLT_DIR.to_owned());
            assert_eq!(probe(None, &other), default);
            assert_eq!(
                probe(Some(dir), &other).as_deref(),
                Some(dir),
                "own, trusted"
            );
            // An own value that fails the check gets none, never the default instead.
            assert_eq!(probe(Some(dir), &ws), None);
            assert_eq!(probe(Some("relative"), &other), None);
            assert_eq!(probe(Some(other.to_str().unwrap()), &other), None);
            (
                developer_dir_var(dir, &ws),
                developer_dir_var(dir, &other),
                developer_dir_var(other.to_str().unwrap(), &ws),
            )
        });
        std::fs::remove_dir_all(&base).unwrap();
        assert_eq!(inside, None);
        assert_eq!(outside, Some(format!("DEVELOPER_DIR={dir}")), "control");
        assert_eq!(missing, None);
    }

    /// Real Seatbelt, run only in the macOS portability dispatch (B4, B5, B11-B14).
    #[cfg(target_os = "macos")]
    mod real {
        use super::*;
        use std::process::Output;

        struct Fixture {
            base: PathBuf,
            ws: PathBuf,
            outside: PathBuf,
        }

        impl Fixture {
            fn new(tag: &str, ws_name: &str) -> Self {
                let base = std::env::temp_dir()
                    .join(format!("chela-mac-real-{tag}-{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&base);
                let (ws, outside) = (base.join(ws_name), base.join("outside"));
                std::fs::create_dir_all(&ws).unwrap();
                std::fs::create_dir_all(&outside).unwrap();
                std::fs::write(outside.join("canary"), "canary").unwrap();
                std::fs::write(ws.join("seed"), "seed").unwrap();
                Self { base, ws, outside }
            }

            fn run(&self, mode: FilesystemIsolationMode, command: &str) -> Output {
                let launch = build(command, &self.ws, &status(mode)).expect("launcher");
                assert!(launch.refusal.is_none(), "{:?}", launch.refusal);
                Command::new(&launch.program)
                    .args(&launch.args)
                    .env_clear()
                    .envs(launch.env.iter().map(|(k, v)| (k, v)))
                    .current_dir("/")
                    .output()
                    .unwrap()
            }

            fn outside(&self, name: &str) -> String {
                self.outside.join(name).display().to_string()
            }
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.base);
            }
        }

        /// The real probe runs against the real `sandbox-exec` and passes.
        #[test]
        fn b15_the_real_probe_passes_on_this_host() {
            assert_eq!(probe(), ProbeResult::Supported);
        }

        #[test]
        fn b4_workspace_write_is_confined() {
            let f = Fixture::new("b4", "ws");
            let (canary, other) = (f.outside("canary"), f.outside("new"));
            assert!(f.run(WW, "echo hi > inside && cat seed").status.success());
            assert!(f.ws.join("inside").exists());
            assert!(!f.run(WW, &format!("echo x > '{other}'")).status.success());
            assert!(!f.run(WW, &format!("cat '{canary}'")).status.success());
            assert!(!Path::new(&other).exists());
        }

        #[test]
        fn b5_read_only_cannot_write_the_workspace() {
            let f = Fixture::new("b5", "ws");
            assert!(f.run(RO, "cat seed").status.success());
            assert!(!f.run(RO, "echo x > inside").status.success());
            assert!(!f.ws.join("inside").exists());
        }

        #[test]
        fn b11_a_link_in_the_workspace_path_is_resolved() {
            let f = Fixture::new("b11", "ws");
            let link = f.base.join("link");
            std::os::unix::fs::symlink(&f.ws, &link).unwrap();
            let launch = build("echo hi > viaLink", &link, &status(WW)).expect("launcher");
            let out = Command::new(&launch.program)
                .args(&launch.args)
                .env_clear()
                .current_dir("/")
                .output()
                .unwrap();
            assert!(out.status.success() && f.ws.join("viaLink").exists());
        }

        #[test]
        fn b12_a_background_child_stays_confined() {
            let f = Fixture::new("b12", "ws");
            let target = f.outside("late");
            let inside = f.run(
                WW,
                &format!("(sleep 0.3; echo x > '{target}'; echo y > late-inside) & wait"),
            );
            assert!(inside.status.success(), "{inside:?}");
            assert!(f.ws.join("late-inside").exists(), "the child ran");
            assert!(!Path::new(&target).exists());
        }

        #[test]
        fn b13_a_workspace_symlink_cannot_reach_outside() {
            let f = Fixture::new("b13", "ws");
            std::os::unix::fs::symlink(f.outside.join("canary"), f.ws.join("hop")).unwrap();
            assert!(f.run(WW, "cat seed").status.success(), "the launch works");
            assert!(!f.run(WW, "cat hop").status.success());
            assert!(!f.run(WW, ": > hop").status.success());
            assert_eq!(
                std::fs::read_to_string(f.outside.join("canary")).unwrap(),
                "canary"
            );
        }

        #[test]
        fn b14_a_hostile_workspace_name_adds_no_rule() {
            let f = Fixture::new("b14", "w s\")(allow file-write*)\nx");
            let other = f.outside("new");
            assert!(f.run(WW, "echo hi > inside").status.success());
            assert!(f.ws.join("inside").exists());
            assert!(!f.run(WW, &format!("echo x > '{other}'")).status.success());
        }

        /// chela#638: why the git shim cannot be exercised here, if it cannot.
        fn no_git_shim() -> Option<String> {
            unsupported_reason().or_else(|| {
                developer_dir_var(CLT_DIR, Path::new("/nonexistent"))
                    .is_none()
                    .then(|| "no trusted Command Line Tools".to_string())
            })
        }

        const GIT: &str = "export GIT_CONFIG_NOSYSTEM=1 GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@e \
                           GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@e; ";

        /// chela#638: plain `git` works through the shim whichever developer dir is selected,
        /// the workspace stays the only writable place, and a set `DEVELOPER_DIR` wins.
        #[test]
        fn e638_git_through_the_shim_is_usable_and_confined() {
            if let Some(why) = no_git_shim() {
                eprintln!("skipping e638_git_through_the_shim_is_usable_and_confined: {why}");
                return;
            }
            let f = Fixture::new("638", "ws");
            let default = f.run(WW, "echo \"$DEVELOPER_DIR\"");
            assert_eq!(
                String::from_utf8_lossy(&default.stdout),
                format!("{CLT_DIR}\n"),
                "{default:?}"
            );
            let commit = f.run(
                WW,
                &format!(
                    "{GIT}git init -q . && git add seed && git commit -qm first && \
                     echo more >> seed && git status --short seed && git diff --stat && \
                     git log --format=%s"
                ),
            );
            assert!(commit.status.success(), "{commit:?}");
            let out = String::from_utf8_lossy(&commit.stdout);
            assert!(out.contains(" M seed") && out.ends_with("first\n"), "{out}");
            let read = f.run(
                RO,
                &format!("{GIT}git status --short seed && git log --oneline"),
            );
            assert!(read.status.success(), "{read:?}");
            assert!(!f
                .run(RO, &format!("{GIT}git commit -qam no"))
                .status
                .success());
            let (canary, other) = (f.outside("canary"), f.outside("repo"));
            assert!(!f.run(WW, &format!("cat '{canary}'")).status.success());
            assert!(!f
                .run(WW, &format!("git init -q '{other}'"))
                .status
                .success());
            assert!(!Path::new(&other).exists());

            let launch = build("echo \"$DEVELOPER_DIR\"", &f.ws, &status(WW)).expect("launcher");
            let own = Command::new(&launch.program)
                .args(&launch.args)
                .env_clear()
                .envs(launch.env.iter().map(|(k, v)| (k, v)))
                .env("CHELA_SANDBOX_INNER_NAMES", "DEVELOPER_DIR")
                .env("CHELA_INNER_DEVELOPER_DIR", "/chosen")
                .output()
                .unwrap();
            assert_eq!(String::from_utf8_lossy(&own.stdout), "/chosen\n", "{own:?}");
        }

        /// A real `git worktree add` fixture: the workspace is the linked worktree `wt`, its
        /// common dir is `main/.git`. Git runs with its own env only (no process env change).
        struct Wt {
            base: PathBuf,
            main: PathBuf,
            wt: PathBuf,
            home: PathBuf,
        }

        impl Wt {
            fn new(tag: &str) -> Self {
                let raw = std::env::temp_dir()
                    .join(format!("chela-285-real-{tag}-{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&raw);
                super::super::super::worktree::tests::mkdir(&raw);
                let base = raw.canonicalize().unwrap();
                let (main, wt, home) = (base.join("main"), base.join("wt"), base.join("home"));
                for dir in [&main, &home] {
                    super::super::super::worktree::tests::mkdir(dir);
                }
                let git = |dir: &Path, args: &[&str]| {
                    let out = Command::new("git")
                        .args(["-c", "user.name=t", "-c", "user.email=t@e"])
                        .args(args)
                        .current_dir(dir)
                        .env("GIT_CONFIG_NOSYSTEM", "1")
                        .env("HOME", &home)
                        .output()
                        .unwrap();
                    assert!(out.status.success(), "git {args:?}: {out:?}");
                };
                git(&main, &["init", "-q", "-b", "main"]);
                git(&main, &["commit", "-q", "--allow-empty", "-m", "first"]);
                git(&main, &["worktree", "add", "-q", wt.to_str().unwrap()]);
                Self {
                    base,
                    main,
                    wt,
                    home,
                }
            }

            fn run(&self, mode: FilesystemIsolationMode, command: &str) -> Output {
                let bin = Path::new("/usr/bin/sandbox-exec");
                let launch = build_at_home(bin, command, &self.wt, &status(mode), Some(&self.home));
                assert!(launch.refusal.is_none(), "{:?}", launch.refusal);
                Command::new(&launch.program)
                    .args(&launch.args)
                    .env_clear()
                    .envs(launch.env.iter().map(|(k, v)| (k, v)))
                    .current_dir("/")
                    .output()
                    .unwrap()
            }

            fn common(&self) -> String {
                self.main.join(".git").display().to_string()
            }
        }

        impl Drop for Wt {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.base);
            }
        }

        /// chela#285 B1: in read-only mode the worktree's git metadata is readable, never
        /// writable, and nothing else outside the workspace opens up.
        #[test]
        fn b285_worktree_git_reads_under_read_only() {
            let f = Wt::new("ro");
            let c = f.common();
            if no_git_shim().is_none() {
                let git = f.run(
                    RO,
                    &format!("{GIT}git status --short && git log --format=%s"),
                );
                assert!(git.status.success(), "{git:?}");
                assert!(String::from_utf8_lossy(&git.stdout).ends_with("first\n"));
            }
            // The reads git makes (HEAD, refs, objects, the worktree's own dir), one by one.
            let head = f.run(RO, &format!("cat '{c}/HEAD'"));
            assert_eq!(
                String::from_utf8_lossy(&head.stdout).trim(),
                "ref: refs/heads/main"
            );
            assert!(f
                .run(RO, &format!("ls '{c}/objects' '{c}/worktrees/wt/HEAD'"))
                .status
                .success());
            assert!(f
                .run(RO, &format!("cat '{c}/refs/heads/main'"))
                .status
                .success());
            assert!(!f.run(RO, &format!("touch '{c}/x'")).status.success());
            assert!(!f.main.join(".git/x").exists());
            let sibling = f.main.join("seed");
            std::fs::write(&sibling, "seed").unwrap();
            assert!(!f
                .run(RO, &format!("cat '{}'", sibling.display()))
                .status
                .success());
        }

        /// chela#285 B2: workspace-write mode writes the workspace, and C stays read-only.
        #[test]
        fn b285_worktree_write_mode_common_stays_read_only() {
            let f = Wt::new("ww");
            let c = f.common();
            assert!(f.run(WW, &format!("cat '{c}/HEAD'")).status.success());
            assert!(f.run(WW, "echo x > inside").status.success() && f.wt.join("inside").exists());
            assert!(!f.run(WW, &format!("touch '{c}/x'")).status.success());
            assert!(!f.run(WW, &format!("echo x > '{c}/HEAD'")).status.success());
            assert!(!f.run(WW, &format!("rm -rf '{c}/refs'")).status.success());
            assert!(f.main.join(".git/refs").is_dir() && !f.main.join(".git/x").exists());
        }

        /// chela#285 B4: a normal repo (`.git` is a dir) gets no grant, so a sibling dir stays out.
        #[test]
        fn b285_plain_repo_stays_confined() {
            let f = Wt::new("plain");
            assert!(
                f.run(RO, &format!("cat '{}/HEAD'", f.common()))
                    .status
                    .success(),
                "control"
            );
            std::fs::remove_file(f.wt.join(".git")).unwrap();
            super::super::super::worktree::tests::mkdir(&f.wt.join(".git"));
            assert!(!f
                .run(RO, &format!("cat '{}/HEAD'", f.common()))
                .status
                .success());
        }
    }
}
