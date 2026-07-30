//! Subprocess sandbox launcher for the `bash` tool.
//!
//! Derived from claw-code `runtime/sandbox.rs` (364 LOC), slimmed to the
//! subprocess-exec path: container detection and the sandbox-profile machinery
//! are stripped to v1. chela's own sandbox defaults to **off** — benchmark runs
//! are isolated by an external `bwrap` wrapper (Phase 0 design, PR#7/#13), and
//! two nested isolation layers only produce confusing failures. See PATCHES.md.
//!
//! # Filesystem confinement (chela#31 items 1 & 2)
//!
//! `filesystem_active` used to be computed from request flags alone while
//! [`build_linux_sandbox_command`] emitted `unshare` namespace flags and nothing else —
//! a control that reported itself active while enforcing nothing. It is now derived from
//! what the launcher actually emits: the mount namespace is populated by
//! [`confinement_prelude`], which builds a fresh root and `pivot_root`s into it, so the
//! child cannot reach the filesystem outside the workspace.
//!
//! Said precisely, because an earlier version of this line said "cannot name a path outside
//! the workspace at all" and that was broader than the truth: the new root also carries
//! read-only binds of the system directories it needs to run at all (`/bin`, `/usr`,
//! `/etc`, …) and an rbind of `/dev`, so the host's device nodes are visible. What the
//! child cannot reach is the rest of the filesystem — including `$CHELA_HOME` — and it
//! cannot write to the system directories. `/dev/shm`, `/dev/mqueue` and `/dev/pts` are
//! private rather than the host's: each was a shared writable resource outside the
//! workspace that the `/dev` rbind brought straight in.
//!
//! # It is built, and it is NOT reported active (chela#75)
//!
//! Review found two open escape *families* here — names resolved before `pivot_root` that
//! the agent can redirect, and host-shared writable objects the `/dev` rbind carries in —
//! and closed six members of them. Six members are not two families. By ruling on chela#31,
//! `filesystem_active` therefore stays `false` even where the host can confine and this
//! prelude runs: item 2's defect is "a control that reports itself active while enforcing
//! nothing", and shipping this as active would re-commit it knowingly. The code stays, the
//! claim does not. chela#75 closes both families structurally and flips the claim, with
//! `restricts_filesystem` already in place to keep it pinned to the built argv.
//!
//! **The default path is not confined.** `enabled` defaults to `false` (see above), and with
//! that default a `bash` child runs as the same UID as the harness, so the `0600` credential
//! store under `$CHELA_HOME` is readable by it. Confinement is real only on the
//! `enabled: true` path. Recorded as an open residual in PATCHES.md, not as a mitigation.

use std::env;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum FilesystemIsolationMode {
    Off,
    #[default]
    WorkspaceOnly,
    AllowList,
}

impl FilesystemIsolationMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::WorkspaceOnly => "workspace-only",
            Self::AllowList => "allow-list",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SandboxConfig {
    pub enabled: Option<bool>,
    pub namespace_restrictions: Option<bool>,
    pub network_isolation: Option<bool>,
    pub filesystem_mode: Option<FilesystemIsolationMode>,
    pub allowed_mounts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SandboxRequest {
    pub enabled: bool,
    pub namespace_restrictions: bool,
    pub network_isolation: bool,
    pub filesystem_mode: FilesystemIsolationMode,
    pub allowed_mounts: Vec<String>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SandboxStatus {
    pub enabled: bool,
    pub requested: SandboxRequest,
    pub supported: bool,
    pub active: bool,
    pub namespace_supported: bool,
    pub namespace_active: bool,
    pub network_supported: bool,
    pub network_active: bool,
    pub filesystem_mode: FilesystemIsolationMode,
    pub filesystem_active: bool,
    pub allowed_mounts: Vec<String>,
    pub fallback_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxSandboxCommand {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

impl LinuxSandboxCommand {
    /// Whether this command, as built, actually restricts the child's filesystem.
    ///
    /// Read off the argv rather than off a flag someone set, so that
    /// [`SandboxStatus::filesystem_active`] can be pinned against the thing that runs.
    ///
    /// Checks the marker's **position**, not its presence anywhere in argv. A membership
    /// test was spoofable by a user command that happened to equal the marker string:
    /// `bash {"command": "chela-sandbox-confine"}` made the unconfined argv claim it was
    /// confined. An oracle that attacker-supplied text can satisfy is not an oracle.
    #[must_use]
    pub fn restricts_filesystem(&self) -> bool {
        self.args
            .iter()
            .position(|arg| arg == "-c")
            .and_then(|flag| self.args.get(flag + 2))
            .is_some_and(|argv0| argv0 == CONFINEMENT_ARGV0)
    }
}

/// `$0` for the confinement prelude. Also the marker `restricts_filesystem` looks for.
const CONFINEMENT_ARGV0: &str = "chela-sandbox-confine";

/// Marks a mount and **everything under it** read-only, deepest first.
///
/// Its own const so that `remount_recursive_ro_covers_submounts` can run it standalone
/// against a planted submount. Round 1 fixed the non-recursive remount with no test, and
/// round 2 showed why that matters: reverting the fix left the whole suite green.
///
/// `/proc/self/mountinfo` escapes space, tab, newline and backslash in the mount point as
/// `\040 \011 \012 \134`, so a raw prefix comparison silently matches nothing when the
/// workspace path contains any of them — and "matches nothing" means *no submount is made
/// read-only*, for every system directory at once, while the top-level remount still
/// succeeds and everything looks fine. The prefix is therefore escaped the same way before
/// comparing, and passed through the environment rather than `awk -v`, which would
/// re-process the backslashes it just added.
const RECURSIVE_RO_HELPER: &str = r#"chela_nl='
'
remount_recursive_ro() {
    # Canonicalised HERE, at the point of use, not only by the caller. The comparison below
    # is against /proc/self/mountinfo, which reports the kernel's canonical mount point; a
    # symlink anywhere in the target makes the two strings differ, the prefix matches
    # nothing, and every submount silently stays read-write while the top-level remount
    # still succeeds. `.sandbox-root` sits inside the agent-writable workspace, so that
    # symlink is something the agent can simply create — review wrote to the host's
    # /etc/hosts through it, exit 0.
    target=$(cd "$1" && pwd -P)
    case "$target" in
        *"$chela_nl"*)
            echo "chela: refusing to confine a path containing a newline" >&2; exit 1 ;;
    esac
    mount -o remount,bind,ro "$target"
    chela_ro_prefix=$(printf '%s/' "$target" \
        | sed -e 's/\\/\\134/g' -e 's/ /\\040/g' -e "s/$(printf '\t')/\\\\011/g")
    # mountinfo is escaped on the way in AND on the way out: the prefix is escaped to match
    # field 5, then field 5 is UNESCAPED before being handed back to `mount`, which wants a
    # real path. Round 2 did only the first half, so any submount with a space in its path
    # made the whole call die with "mount point does not exist".
    CHELA_RO_PREFIX="$chela_ro_prefix" awk '
        BEGIN { prefix = ENVIRON["CHELA_RO_PREFIX"] }
        index($5, prefix) == 1 {
            if (index($5, "\\012") > 0) { print length($5), "CHELA_NEWLINE_IN_MOUNTPOINT"; next }
            path = $5
            gsub(/\\040/, " ", path)
            gsub(/\\011/, "\t", path)
            gsub(/\\134/, "\\", path)
            print length($5), path
        }
    ' /proc/self/mountinfo | sort -rn | cut -d' ' -f2- | while read -r submount; do
        if [ "$submount" = CHELA_NEWLINE_IN_MOUNTPOINT ]; then
            echo "chela: refusing to confine, a submount path contains a newline" >&2
            exit 1
        fi
        mount -o remount,bind,ro "$submount"
    done
}"#;

const CONFINEMENT_PRELUDE_BODY: &str = r#"mount --make-rprivate /
mkdir -p "$newroot"
# CANONICALISE. `$newroot` is `<workspace>/.sandbox-root`, and the workspace is writable by
# the agent on the default unconfined path — so it can replace that directory with a symlink.
# Every mount call below resolves the symlink, but `/proc/self/mountinfo` reports the
# CANONICAL path, so the prefix comparison in remount_recursive_ro matched nothing and
# silently left every submount read-write. Review wrote to the host's /etc/hosts through it
# with exit 0. Resolving here makes the string the kernel reports and the string we compare
# the same one.
newroot=$(cd "$newroot" && pwd -P)
mount -t tmpfs tmpfs "$newroot"
for dir in /bin /sbin /usr /lib /lib64 /etc; do
    [ -e "$dir" ] || continue
    mkdir -p "$newroot$dir"
    mount --rbind "$dir" "$newroot$dir"
    remount_recursive_ro "$newroot$dir"
done
mkdir -p "$newroot/dev" "$newroot/proc"
mount --rbind /dev "$newroot/dev"
# The host /dev/shm is a shared writable directory outside the workspace, so it gets a
# private tmpfs of its own rather than travelling in with the rbind.
mkdir -p "$newroot/dev/shm" "$newroot/dev/mqueue" "$newroot/dev/pts"
mount -t tmpfs tmpfs "$newroot/dev/shm"
mount -t tmpfs tmpfs "$newroot/dev/mqueue"
# A private devpts instance. The rbind of /dev brings in the host's /dev/pts, and
# --map-root-user maps the harness uid to root inside the namespace — so the child OWNS
# every pty that uid holds and mode crw--w---- lets it write to them. Review wrote
# escape sequences onto the operator's other terminals from inside the sandbox. Same
# shared-writable-outside-the-workspace class as /dev/shm, one node over.
mount -t devpts devpts "$newroot/dev/pts" -o newinstance,ptmxmode=0666,mode=0620
mount --bind "$newroot/dev/pts/ptmx" "$newroot/dev/ptmx"
mount -t proc proc "$newroot/proc"
# ALLOW-LIST BEFORE THE WORKSPACE BIND. Ordering is the security property here, not style:
# `mkdir`/`: >` on "$newroot$extra" run on the real filesystem (they must, the target has
# to exist before the bind), and they FOLLOW SYMLINKS. With the workspace already bound
# into the new root, a symlink the agent planted in the workspace on an earlier unconfined
# call became a live path component and the create escaped — review demonstrated a host
# file truncated to zero bytes with `exit=0`, using no `..` at all. Run before the bind and
# every component of "$newroot$extra" is either fresh tmpfs or a read-only system bind, so
# there is nothing attacker-writable to point elsewhere.
for extra in "$@"; do
    # Rejections match `validate_allowed_mount` exactly, so the status and the sandbox
    # cannot disagree about which entries were honoured. Empty is refused rather than
    # skipped for the same reason.
    case "$extra" in
        "") echo "chela: allow-list mount rejected, empty path" >&2; exit 1 ;;
        *..*) echo "chela: allow-list mount rejected, contains '..': $extra" >&2; exit 1 ;;
        *"$chela_nl"*)
            echo "chela: allow-list mount rejected, contains a control character" >&2
            exit 1 ;;
        /*) ;;
        *) echo "chela: allow-list mount rejected, not absolute: $extra" >&2; exit 1 ;;
    esac
    if [ -d "$extra" ]; then
        mkdir -p "$newroot$extra"
    else
        mkdir -p "$newroot${extra%/*}"
        : > "$newroot$extra"
    fi
    mount --rbind "$extra" "$newroot$extra"
done
mkdir -p "$newroot$workspace"
mount --bind "$workspace" "$newroot$workspace"
mkdir -p "$newroot/.oldroot"
cd "$newroot"
pivot_root . .oldroot
umount -l /.oldroot
cd "$workspace"
# Re-exec through a NESTED user+mount namespace. The child runs as mapped root with
# CAP_SYS_ADMIN over its own mount namespace, so without this it can simply undo the work
# above — `mount -o remount,bind,rw /etc/hosts` succeeded in review and wrote through to
# the host file. Entering a nested namespace marks the inherited mounts MNT_LOCKED, after
# which the same remount returns EPERM.
exec unshare --user --map-root-user --mount sh -lc "$program"
"#;

/// The script `sh -c` runs: the helper, then the body.
///
/// Assembled from fixed `const`s rather than written as one literal so that
/// [`RECURSIVE_RO_HELPER`] can be exercised on its own by a test.
///
/// The script runs as the mapped root of a user namespace, so it holds `CAP_SYS_ADMIN`
/// there and the mounts are private to the child — the tmpfs root needs no cleanup because
/// it dies with the namespace.
///
/// The user command arrives as a positional argument (`$3`), and each allow-list mount as
/// its own argument after it, never interpolated into the script text: the script is
/// assembled from fixed `const`s, so a command containing `$(...)` cannot rewrite the mount
/// table. `set -euf` makes it fail closed — if any mount fails, `exec` is never reached and
/// the command does not run unconfined.
///
/// The workspace is bound at its **original absolute path** so that paths in `bash` output
/// stay true and keep agreeing with `file_ops::normalize_path`'s view of the same tree.
///
/// # Five things this script gets right only because it was attacked
///
/// Every one of these was a live escape found by review, not a hypothetical:
///
/// - **Mounts are separate `argv` entries, not a `:`-joined string.** The joined form was
///   split with `IFS=:` and an *unquoted* expansion, so an entry could glob into many mounts
///   and a path legitimately containing `:` broke. `"$@"` has neither problem.
/// - **Allow-list targets are created before the workspace is bound.** The `mkdir`/`: >`
///   that create `"$newroot$extra"` must run on the real filesystem — the target has to
///   exist before the bind — and they follow symlinks. With the workspace bound first, a
///   symlink the agent planted there on an earlier unconfined call became a live path
///   component and the create escaped: a host file was truncated to zero bytes with
///   `exit=0`, using no `..` at all. Ordering is the fix; `validate_allowed_mount` and the
///   `case` handle the `..` spelling. The premise is that nothing attacker-writable is a
///   component of `"$newroot$extra"` at that point — true for the tmpfs and the read-only
///   system binds, but note that an ABSOLUTE symlink inside those binds still resolves
///   against the real root, because `pivot_root` has not happened yet. That needs an
///   operator-configured mount pointing through such a symlink, and `allowed_mounts`
///   cannot be set from tool input, so it is documented rather than closed.
/// - **Read-only is applied recursively, and the prefix is escaped.** A single
///   `remount,bind,ro` after `--rbind` marks only the *top* mount read-only, leaving
///   submounts writable through to the host file — invisible on bare metal, live in any
///   container, where `/etc/resolv.conf` and `/etc/hosts` are individual binds. See
///   [`RECURSIVE_RO_HELPER`] for why the mountinfo prefix has to be escaped too.
/// - **The command re-execs into a nested user+mount namespace.** Otherwise the child holds
///   `CAP_SYS_ADMIN` over the very mounts that confine it and can simply
///   `mount -o remount,bind,rw` them back.
/// - **`$newroot` is canonicalised before anything compares it.** `/proc/self/mountinfo`
///   reports canonical mount points, and `.sandbox-root` lives inside the agent-writable
///   workspace — so replacing it with a symlink made the recursive read-only walk match
///   nothing and left every submount writable, which review used to reach the host's
///   `/etc/hosts`.
/// - **`/dev/shm`, `/dev/mqueue` and `/dev/pts` are private.** All three are host-shared and
///   writable, and the `--rbind` of `/dev` brought them straight in — `/dev/pts` most
///   sharply, because `--map-root-user` makes the child the owner of every terminal the
///   harness user has open.
fn confinement_prelude() -> String {
    format!(
        "set -euf\nnewroot=\"$1\"\nworkspace=\"$2\"\nprogram=\"$3\"\nshift 3\n\
         {RECURSIVE_RO_HELPER}\n{CONFINEMENT_PRELUDE_BODY}"
    )
}

/// Minimal check that this host permits the syscalls confinement needs.
///
/// **Deliberately not [`confinement_prelude`].** Probing with the production script makes the
/// capability gate depend on the thing it gates: break the prelude and the probe fails, the
/// end-to-end test skips, and the suite goes green on a broken sandbox. That is not
/// hypothetical — it is what happened when `pivot_root` was removed to falsify the test, and
/// the test reported `ok`. The duplication is the price of a gate that cannot be disabled by
/// the bug it is supposed to catch.
///
/// It stops at `pivot_root` on purpose. The namespace is discarded immediately afterwards,
/// and there is nothing to unmount from — the probe's new root is a bare tmpfs with no
/// `/usr` bound into it, so `umount` is not reachable there. An earlier version ran it
/// anyway, the probe failed with `umount: not found`, and every confinement test skipped
/// while reporting `ok`.
const CONFINEMENT_PROBE_SCRIPT: &str = r#"set -eu
root="$1"
mount --make-rprivate /
mkdir -p "$root"
mount -t tmpfs tmpfs "$root"
# The prelude's last act is a NESTED user+mount namespace (it locks the mounts so the child
# cannot undo them), so the probe has to try that too. A host permitting one level but not
# two would otherwise report confinement available and then fail every single command —
# `filesystem_active: true` with nothing behind it, which is item 2 one level down.
#
# Attempted BEFORE pivot_root, for the same reason this script does not run `umount`
# afterwards: the probe's new root is a bare tmpfs with no /usr, so nothing is executable
# there. Nesting is a property of the namespace, not of which root is mounted.
unshare --user --map-root-user --mount true
mkdir -p "$root/.oldroot"
cd "$root"
pivot_root . .oldroot
"#;

/// `None` when filesystem confinement works on this host, `Some(reason)` when it does not.
///
/// Decided by **attempting it**, not by sniffing the OS or reading
/// `kernel.apparmor_restrict_unprivileged_userns`: an environment check goes stale silently
/// the day the host image changes, a capability probe cannot. Cached for the process, and
/// only ever reached when confinement is actually requested — the `enabled: false` default
/// spawns nothing.
pub(crate) fn confinement_unsupported_reason() -> Option<&'static str> {
    static REASON: OnceLock<Option<String>> = OnceLock::new();
    REASON.get_or_init(probe_confinement).as_deref()
}

fn probe_confinement() -> Option<String> {
    if !cfg!(target_os = "linux") {
        return Some("filesystem confinement requires Linux".to_string());
    }
    if !command_exists("unshare") {
        return Some("filesystem confinement requires `unshare` on PATH".to_string());
    }

    // Outside any workspace: the probe mounts things, so it gets a scratch dir of its own.
    let probe_root = env::temp_dir().join(format!("chela-confine-probe-{}", std::process::id()));
    if let Err(error) = std::fs::create_dir_all(&probe_root) {
        return Some(format!(
            "filesystem confinement probe could not start: {error}"
        ));
    }

    let spawned = Command::new("unshare")
        .args(namespace_flags(false))
        .args([
            "sh",
            "-c",
            CONFINEMENT_PROBE_SCRIPT,
            "chela-sandbox-probe",
            &probe_root.display().to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn();
    let outcome = match spawned {
        Ok(child) => wait_bounded(child, PROBE_TIMEOUT),
        Err(error) => Err(format!("filesystem confinement probe failed: {error}")),
    };
    let _ = std::fs::remove_dir_all(&probe_root);
    outcome.err()
}

/// Wall-clock bound on the capability probe.
///
/// It would be absurd to fix `bash`'s unbounded wait (chela#31 item 3) and then add a new
/// unbounded wait in the security check for it. A wedged `unshare` or mount syscall must
/// make confinement report unavailable, not hang the harness on its first tool call.
const PROBE_TIMEOUT: Duration = Duration::from_secs(20);

/// `Ok(())` if the child exited 0 within `limit`; `Err(reason)` otherwise. Always reaped.
fn wait_bounded(mut child: std::process::Child, limit: Duration) -> Result<(), String> {
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                let mut stderr = String::new();
                if let Some(mut pipe) = child.stderr.take() {
                    let _ = pipe.read_to_string(&mut stderr);
                }
                return Err(format!(
                    "filesystem confinement unavailable on this host: {}",
                    last_line(&stderr)
                ));
            }
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                // Drained after the kill: a probe that wrote a real diagnostic and then
                // hung would otherwise be reported as a bare timeout, losing the reason.
                return Err(format!(
                    "filesystem confinement probe timed out after {}s{}",
                    limit.as_secs(),
                    drained_stderr(&mut child)
                ));
            }
            Ok(None) => std::thread::sleep(PROBE_POLL_INTERVAL),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "filesystem confinement probe failed: {error}{}",
                    drained_stderr(&mut child)
                ));
            }
        }
    }
}

const PROBE_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Whatever the probe managed to write, formatted for appending to an error. Empty when
/// there is nothing to say, so the message does not grow a dangling separator.
fn drained_stderr(child: &mut std::process::Child) -> String {
    let mut buffer = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut buffer);
    }
    let last = last_line(&buffer);
    if buffer.trim().is_empty() {
        String::new()
    } else {
        format!(" ({last})")
    }
}

fn last_line(text: &str) -> String {
    text.lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("no diagnostic")
        .trim()
        .to_string()
}

fn namespace_flags(network_isolation: bool) -> Vec<String> {
    let mut args = vec![
        "--user".to_string(),
        "--map-root-user".to_string(),
        "--mount".to_string(),
        "--ipc".to_string(),
        "--pid".to_string(),
        "--uts".to_string(),
        "--fork".to_string(),
    ];
    if network_isolation {
        args.push("--net".to_string());
    }
    args
}

/// Why an `allowed_mounts` entry cannot be honoured.
///
/// The entry is bound into the sandbox and its target is created on the **real** filesystem
/// before `pivot_root`, so a traversing entry escapes. Review demonstrated a `../`-prefixed
/// entry truncating a 0600 credential store to zero bytes, silently, with the command then
/// running normally. Validated here, in Rust, and again in the prelude next to the `mkdir`.
fn validate_allowed_mount(mount: &str) -> Result<(), String> {
    if mount.is_empty() {
        return Err("empty path".to_string());
    }
    if !Path::new(mount).is_absolute() {
        return Err(format!("not absolute: {mount}"));
    }
    // Blunt on purpose, and the prelude's `case` matches the same set so the two layers
    // cannot disagree. A directory genuinely named `a..b` is rarer than this class of bug.
    if mount.contains("..") {
        return Err(format!("contains '..': {mount}"));
    }
    if mount.contains('\0') || mount.contains('\n') {
        return Err(format!("contains a control character: {mount:?}"));
    }
    Ok(())
}

fn confinement_argv(
    newroot: &Path,
    workspace: &Path,
    mounts: &[String],
    command: &str,
) -> Vec<String> {
    let mut argv = vec![
        "sh".to_string(),
        "-c".to_string(),
        confinement_prelude(),
        CONFINEMENT_ARGV0.to_string(),
        newroot.display().to_string(),
        workspace.display().to_string(),
        command.to_string(),
    ];
    // One argv entry per mount, so an entry can contain `:` and cannot glob. The previous
    // `:`-joined string was split with an unquoted expansion, which did both.
    argv.extend(mounts.iter().cloned());
    argv
}

impl SandboxConfig {
    #[must_use]
    pub fn resolve_request(
        &self,
        enabled_override: Option<bool>,
        namespace_override: Option<bool>,
        network_override: Option<bool>,
        filesystem_mode_override: Option<FilesystemIsolationMode>,
        allowed_mounts_override: Option<Vec<String>>,
    ) -> SandboxRequest {
        SandboxRequest {
            enabled: enabled_override.unwrap_or(self.enabled.unwrap_or(false)),
            namespace_restrictions: namespace_override
                .unwrap_or(self.namespace_restrictions.unwrap_or(false)),
            network_isolation: network_override.unwrap_or(self.network_isolation.unwrap_or(false)),
            filesystem_mode: filesystem_mode_override
                .or(self.filesystem_mode)
                .unwrap_or_default(),
            allowed_mounts: allowed_mounts_override.unwrap_or_else(|| self.allowed_mounts.clone()),
        }
    }
}

/// Whether filesystem confinement will actually be enforced, and why not when it will not.
///
/// Split out from [`resolve_sandbox_status_for_request`] so the decision can be perturbed
/// in a test by passing `namespace_supported: false` — the alternative, clearing `PATH`,
/// is process-global and raced every other test that spawns a child.
fn resolve_filesystem_confinement(
    request: &SandboxRequest,
    namespace_supported: bool,
) -> (bool, Option<String>) {
    if !request.enabled || request.filesystem_mode == FilesystemIsolationMode::Off {
        return (false, None);
    }
    if !namespace_supported {
        return (
            false,
            Some("filesystem confinement unavailable (requires Linux with `unshare`)".to_string()),
        );
    }
    if let Some(reason) = confinement_unsupported_reason() {
        return (false, Some(reason.to_string()));
    }
    // NOT `true`, by ruling, even where the host can confine and the prelude would run.
    //
    // Item 2 of chela#31 is "a control that reports itself active while enforcing nothing".
    // The confinement here is real and hardened, but review found two open escape FAMILIES
    // in it — names resolved before `pivot_root` that the agent can redirect, and
    // host-shared writable objects the `/dev` rbind carries in — and six closed members do
    // not close a family. Reporting `filesystem_active: true` on that would re-ship item 2's
    // exact defect in a better disguise, with four rounds of evidence that we knew.
    //
    // So the claim is withheld and the code stays. `restricts_filesystem()` still reads the
    // built argv, so the day chela#75 closes both families this becomes a one-line change,
    // with the coupling test already in place to keep it honest.
    (
        false,
        Some(
            "filesystem confinement is built but NOT reported active: two escape families are \
             open (see chela#75). The command still runs inside the mount namespace; do not \
             treat it as a filesystem boundary."
                .to_string(),
        ),
    )
}

#[must_use]
pub fn resolve_sandbox_status_for_request(request: &SandboxRequest, cwd: &Path) -> SandboxStatus {
    let namespace_supported = cfg!(target_os = "linux") && command_exists("unshare");
    let network_supported = namespace_supported;
    let mut fallback_reasons = Vec::new();

    // chela#31 item 2: `filesystem_active` may only be true when the command that gets built
    // actually restricts the filesystem. Requesting it is not enough — the host has to be
    // able to do it, which is settled by probing, and the probe only runs when it is asked
    // for. The launcher below emits the confinement prelude on exactly this condition, and
    // `couples_filesystem_active_to_the_built_command` pins the two together.
    let (filesystem_active, confinement_reason) =
        resolve_filesystem_confinement(request, namespace_supported);
    if let Some(reason) = confinement_reason {
        fallback_reasons.push(reason);
    }
    // An allow-list that is silently ignored is the same defect as item 2, one level down.
    if filesystem_active
        && request.filesystem_mode == FilesystemIsolationMode::WorkspaceOnly
        && !request.allowed_mounts.is_empty()
    {
        fallback_reasons.push(
            "allowed_mounts ignored: filesystem mode is workspace-only, not allow-list".to_string(),
        );
    }

    // Surfaced in the status as well as rejected in the prelude, so an operator sees WHICH
    // entry is bad without having to read the child's stderr. The command still refuses to
    // run — this is a report, not a downgrade.

    if request.enabled && request.namespace_restrictions && !namespace_supported {
        fallback_reasons
            .push("namespace isolation unavailable (requires Linux with `unshare`)".to_string());
    }
    if request.enabled && request.network_isolation && !network_supported {
        fallback_reasons
            .push("network isolation unavailable (requires Linux with `unshare`)".to_string());
    }
    if request.enabled
        && request.filesystem_mode == FilesystemIsolationMode::AllowList
        && request.allowed_mounts.is_empty()
    {
        fallback_reasons
            .push("filesystem allow-list requested without configured mounts".to_string());
    }

    let active = request.enabled
        && (!request.namespace_restrictions || namespace_supported)
        && (!request.network_isolation || network_supported);

    let allowed_mounts = normalize_mounts(&request.allowed_mounts, cwd);
    // Validated AFTER normalization, because normalization is what the launcher binds.
    // Checking the raw request list instead meant a relative entry was reported rejected
    // in `fallback_reason` and then quietly turned into `<cwd>/<entry>` and mounted — the
    // status and the sandbox disagreeing, which is item 2's defect in miniature.
    for mount in &allowed_mounts {
        if let Err(reason) = validate_allowed_mount(mount) {
            fallback_reasons.push(format!("allowed_mounts entry rejected — {reason}"));
        }
    }

    SandboxStatus {
        enabled: request.enabled,
        requested: request.clone(),
        supported: namespace_supported,
        active,
        namespace_supported,
        namespace_active: request.enabled && request.namespace_restrictions && namespace_supported,
        network_supported,
        network_active: request.enabled && request.network_isolation && network_supported,
        filesystem_mode: request.filesystem_mode,
        filesystem_active,
        allowed_mounts,
        fallback_reason: (!fallback_reasons.is_empty()).then(|| fallback_reasons.join("; ")),
    }
}

#[must_use]
pub fn build_linux_sandbox_command(
    command: &str,
    cwd: &Path,
    status: &SandboxStatus,
) -> Option<LinuxSandboxCommand> {
    if !cfg!(target_os = "linux")
        || !status.enabled
        || (!status.namespace_active && !status.network_active && !status.filesystem_active)
    {
        return None;
    }

    // Bound into the new root only in allow-list mode. Under workspace-only they would
    // widen the very boundary the mode names, so they are dropped here and the drop is
    // reported through `fallback_reason` rather than passing silently.
    //
    // Invalid entries are NOT filtered out here. Dropping one silently is the same defect
    // as item 2 wearing a different hat — the operator asked for a mount and would get a
    // sandbox that quietly did not have it. They are passed through so the prelude's own
    // check rejects them and `set -eu` refuses to run the command at all, loudly.
    let bound_mounts: Vec<String> = if status.filesystem_active
        && status.filesystem_mode == FilesystemIsolationMode::AllowList
    {
        status.allowed_mounts.clone()
    } else {
        Vec::new()
    };

    let mut args = namespace_flags(status.network_active);
    if status.filesystem_active {
        args.extend(confinement_argv(
            &cwd.join(".sandbox-root"),
            cwd,
            &bound_mounts,
            command,
        ));
    } else {
        args.push("sh".to_string());
        args.push("-lc".to_string());
        args.push(command.to_string());
    }

    let sandbox_home = cwd.join(".sandbox-home");
    let sandbox_tmp = cwd.join(".sandbox-tmp");
    // Both of these describe what was ENFORCED, not what was asked for. Exporting the
    // requested mode while enforcing nothing is the item-2 defect wearing an env var.
    let mut env = vec![
        ("HOME".to_string(), sandbox_home.display().to_string()),
        ("TMPDIR".to_string(), sandbox_tmp.display().to_string()),
        (
            "CHELA_SANDBOX_FILESYSTEM_MODE".to_string(),
            if status.filesystem_active {
                status.filesystem_mode.as_str().to_string()
            } else {
                FilesystemIsolationMode::Off.as_str().to_string()
            },
        ),
        (
            "CHELA_SANDBOX_ALLOWED_MOUNTS".to_string(),
            bound_mounts.join(":"),
        ),
    ];
    if let Ok(path) = env::var("PATH") {
        env.push(("PATH".to_string(), path));
    }

    Some(LinuxSandboxCommand {
        program: "unshare".to_string(),
        args,
        env,
    })
}

fn normalize_mounts(mounts: &[String], cwd: &Path) -> Vec<String> {
    let cwd = cwd.to_path_buf();
    mounts
        .iter()
        .map(|mount| {
            let path = PathBuf::from(mount);
            if path.is_absolute() {
                path
            } else {
                cwd.join(path)
            }
        })
        .map(|path| path.display().to_string())
        .collect()
}

fn command_exists(command: &str) -> bool {
    env::var_os("PATH")
        .is_some_and(|paths| env::split_paths(&paths).any(|path| path.join(command).exists()))
}

#[cfg(test)]
mod tests {
    use super::{build_linux_sandbox_command, FilesystemIsolationMode, SandboxConfig};
    use std::path::Path;

    /// `true` when the caller should skip: this host cannot confine.
    ///
    /// A skip that reports `ok` is invisible under plain `cargo test`, which is how a
    /// broken sandbox stays green. Two defences: the reason is always printed, and setting
    /// `CHELA_REQUIRE_CONFINEMENT` turns a skip into a failure — so a host that is supposed
    /// to support confinement (this dev box today, CI once verified) proves the tests
    /// actually ran rather than quietly stepping over them.
    fn skip_unless_confinement_supported(test_name: &str) -> bool {
        let Some(reason) = super::confinement_unsupported_reason() else {
            return false;
        };
        assert!(
            std::env::var_os("CHELA_REQUIRE_CONFINEMENT").is_none(),
            "CHELA_REQUIRE_CONFINEMENT is set, so {test_name} may not skip: {reason}"
        );
        println!("SKIPPED {test_name}: {reason}");
        true
    }

    /// Pins whether this host can confine, so that "the confinement tests did not run" is
    /// a fact CI states rather than one it hides.
    ///
    /// The problem this solves is specific. A capability-gated test that skips reports
    /// `ok`, and `cargo test` captures a passing test's stdout, so the loud `SKIPPED` line
    /// is invisible on a runner. GitHub's `ubuntu-latest` cannot create unprivileged user
    /// namespaces (`/proc/self/uid_map: Operation not permitted`), so on CI the two
    /// end-to-end confinement tests skip — and on the first CI run of chela#31 they did
    /// exactly that, silently, and the job went green.
    ///
    /// `CHELA_REQUIRE_CONFINEMENT=1` (the strict switch used locally) is the right answer
    /// where the capability exists. Where it does not, forcing red proves nothing, so CI
    /// sets `CHELA_EXPECT_CONFINEMENT=unavailable` and this test fails the moment reality
    /// stops matching that — in either direction. A runner that gains user namespaces
    /// turns this red, and the fix is to switch CI to the strict variable and collect the
    /// coverage that is currently missing.
    #[test]
    fn the_confinement_capability_of_this_host_is_declared() {
        let reason = super::confinement_unsupported_reason();
        match std::env::var("CHELA_EXPECT_CONFINEMENT").ok().as_deref() {
            Some("available") => assert!(
                reason.is_none(),
                "CHELA_EXPECT_CONFINEMENT=available, but this host cannot confine: {reason:?}"
            ),
            Some("unavailable") => assert!(
                reason.is_some(),
                "CHELA_EXPECT_CONFINEMENT=unavailable, but this host CAN confine — the \
                 end-to-end confinement tests are no longer skipping here. Switch CI to \
                 CHELA_REQUIRE_CONFINEMENT=1 and take the coverage."
            ),
            Some(other) => panic!(
                "CHELA_EXPECT_CONFINEMENT must be `available` or `unavailable`, got {other:?}"
            ),
            None => println!(
                "confinement capability on this host: {}",
                reason.unwrap_or("available")
            ),
        }
    }

    /// The confined child must see the workspace at its real absolute path, or every path
    /// in `bash` output becomes a lie and stops agreeing with `file_ops::normalize_path`.
    #[test]
    fn confinement_preserves_the_workspace_path() {
        let launcher = build_linux_sandbox_command(
            "pwd",
            Path::new("/srv/project"),
            &status_with_filesystem_active(true),
        )
        .expect("launcher");

        assert!(launcher.args.iter().any(|arg| arg == "/srv/project"));
        assert!(launcher
            .args
            .iter()
            .any(|arg| arg == "/srv/project/.sandbox-root"));
        assert!(launcher
            .env
            .iter()
            .any(|(key, value)| key == "HOME" && value == "/srv/project/.sandbox-home"));
    }

    #[test]
    fn defaults_to_no_self_sandboxing() {
        let request = SandboxConfig::default().resolve_request(None, None, None, None, None);

        assert!(
            !request.enabled,
            "v0 relies on the external bwrap wrapper, not its own sandbox"
        );
        assert!(!request.namespace_restrictions);
        assert!(!request.network_isolation);
    }

    #[test]
    fn resolves_request_with_overrides() {
        let config = SandboxConfig {
            enabled: Some(true),
            namespace_restrictions: Some(true),
            network_isolation: Some(false),
            filesystem_mode: Some(FilesystemIsolationMode::WorkspaceOnly),
            allowed_mounts: vec!["logs".to_string()],
        };

        let request = config.resolve_request(
            Some(true),
            Some(false),
            Some(true),
            Some(FilesystemIsolationMode::AllowList),
            Some(vec!["tmp".to_string()]),
        );

        assert!(request.enabled);
        assert!(!request.namespace_restrictions);
        assert!(request.network_isolation);
        assert_eq!(request.filesystem_mode, FilesystemIsolationMode::AllowList);
        assert_eq!(request.allowed_mounts, vec!["tmp"]);
    }

    // ------------------------------------------- filesystem confinement (chela#31 items 1&2)

    fn status_with_filesystem_active(active: bool) -> super::SandboxStatus {
        super::SandboxStatus {
            enabled: true,
            supported: true,
            active: true,
            namespace_supported: true,
            namespace_active: true,
            filesystem_mode: FilesystemIsolationMode::WorkspaceOnly,
            filesystem_active: active,
            ..super::SandboxStatus::default()
        }
    }

    /// chela#31 item 2, the whole point of it: the status may not claim a control the
    /// built command does not carry.
    ///
    /// Deliberately built from a hand-made `SandboxStatus` rather than from
    /// `resolve_sandbox_status_for_request`, so it needs no user namespace and cannot
    /// go vacuous on a host that has none — including CI.
    ///
    /// Perturbation that must turn this red: emit the plain `sh -lc` argv while leaving
    /// `filesystem_active` true, i.e. the state main shipped.
    #[test]
    fn couples_filesystem_active_to_the_built_command() {
        for active in [true, false] {
            let status = status_with_filesystem_active(active);
            let launcher =
                build_linux_sandbox_command("printf hi", Path::new("/workspace"), &status)
                    .expect("namespace_active is set, so a launcher must be built");

            assert_eq!(
                launcher.restricts_filesystem(),
                active,
                "filesystem_active={active} but the built command \
                 {} a filesystem restriction: {:?}",
                if launcher.restricts_filesystem() {
                    "carries"
                } else {
                    "carries no"
                },
                launcher.args
            );
        }
    }

    /// The oracle behind item 2 must not be satisfiable by attacker-supplied text.
    ///
    /// `restricts_filesystem` once tested for the marker's PRESENCE anywhere in argv, so
    /// `bash {"command":"chela-sandbox-confine"}` made an unconfined command claim
    /// confinement. That fix shipped in round 1 with no test, and round 5 confirmed the
    /// consequence: reverting it to the membership check left the whole suite green.
    ///
    /// Perturbation: `self.args.iter().any(|arg| arg == CONFINEMENT_ARGV0)`.
    #[test]
    fn the_marker_cannot_be_spoofed_by_the_user_command() {
        let launcher = build_linux_sandbox_command(
            super::CONFINEMENT_ARGV0,
            Path::new("/workspace"),
            &status_with_filesystem_active(false),
        )
        .expect("namespace_active is set, so a launcher must be built");

        assert!(
            launcher
                .args
                .iter()
                .any(|arg| arg == super::CONFINEMENT_ARGV0),
            "the command text must really be in argv, or this test proves nothing"
        );
        assert!(
            !launcher.restricts_filesystem(),
            "a command equal to the marker made an unconfined argv claim confinement: {:?}",
            launcher.args
        );
    }

    /// The user command is a positional argument of a fixed script, never spliced into it.
    #[test]
    fn confinement_never_interpolates_the_user_command_into_the_script() {
        let hostile = "$(mount --bind /etc /workspace)";
        let launcher = build_linux_sandbox_command(
            hostile,
            Path::new("/workspace"),
            &status_with_filesystem_active(true),
        )
        .expect("launcher");

        let script = launcher
            .args
            .iter()
            .find(|arg| arg.contains("pivot_root"))
            .expect("the prelude must be present");
        assert!(
            !script.contains(hostile),
            "the command was interpolated into the prelude"
        );
        assert!(
            launcher.args.iter().any(|arg| arg == hostile),
            "the command must arrive as its own argv entry"
        );
    }

    /// Allow-list mounts are bound only in allow-list mode; workspace-only must not
    /// quietly widen to them.
    #[test]
    fn allowed_mounts_reach_the_prelude_only_in_allow_list_mode() {
        let mut status = status_with_filesystem_active(true);
        status.allowed_mounts = vec!["/srv/data".to_string()];

        status.filesystem_mode = FilesystemIsolationMode::AllowList;
        let allow_list = build_linux_sandbox_command("true", Path::new("/workspace"), &status)
            .expect("launcher");
        assert!(allow_list.args.iter().any(|arg| arg == "/srv/data"));
        assert!(allow_list
            .env
            .iter()
            .any(|(key, value)| key == "CHELA_SANDBOX_ALLOWED_MOUNTS" && value == "/srv/data"));

        status.filesystem_mode = FilesystemIsolationMode::WorkspaceOnly;
        let workspace_only = build_linux_sandbox_command("true", Path::new("/workspace"), &status)
            .expect("launcher");
        assert!(!workspace_only.args.iter().any(|arg| arg == "/srv/data"));
        assert!(workspace_only
            .env
            .iter()
            .any(|(key, value)| key == "CHELA_SANDBOX_ALLOWED_MOUNTS" && value.is_empty()));
    }

    /// The exported mode describes what was enforced, not what was asked for.
    #[test]
    fn exported_filesystem_mode_reports_off_when_nothing_is_enforced() {
        let mut status = status_with_filesystem_active(false);
        status.filesystem_mode = FilesystemIsolationMode::WorkspaceOnly;
        let launcher = build_linux_sandbox_command("true", Path::new("/workspace"), &status)
            .expect("launcher");

        assert!(launcher
            .env
            .iter()
            .any(|(key, value)| key == "CHELA_SANDBOX_FILESYSTEM_MODE" && value == "off"));
    }

    /// `filesystem_active` must not survive the loss of the thing that implements it.
    ///
    /// Perturbation: restore `request.enabled && mode != Off` and this goes red.
    #[test]
    fn filesystem_active_is_false_without_namespace_support() {
        let request = SandboxConfig::default().resolve_request(
            Some(true),
            Some(true),
            None,
            Some(FilesystemIsolationMode::WorkspaceOnly),
            None,
        );

        let (active, reason) = super::resolve_filesystem_confinement(&request, false);

        assert!(
            !active,
            "no namespace support, so nothing can enforce confinement — \
             `enabled && mode != Off` is not sufficient"
        );
        assert!(
            reason.is_some(),
            "a control that was requested and not delivered must say so"
        );
    }

    /// The status must NOT claim confinement while chela#75's two escape families are open,
    /// even on a host that can confine and would run the prelude.
    ///
    /// This replaces a test that asserted the opposite. It is the ruling on chela#31 item 2
    /// taken to its conclusion: six closed escape members do not close two families, and a
    /// control that reports itself active while escapable is the exact defect item 2 names.
    /// Under-claiming is safe here; over-claiming is the bug being fixed.
    ///
    /// Perturbation that must turn this red: return `(true, None)` from the final arm of
    /// `resolve_filesystem_confinement`.
    #[test]
    fn filesystem_active_is_never_claimed_while_the_escape_families_are_open() {
        if skip_unless_confinement_supported("filesystem_active_is_never_claimed") {
            return;
        }
        let request = SandboxConfig::default().resolve_request(
            Some(true),
            Some(true),
            None,
            Some(FilesystemIsolationMode::WorkspaceOnly),
            None,
        );

        let (active, reason) = super::resolve_filesystem_confinement(&request, true);

        assert!(
            !active,
            "confinement was reported active with two escape families open (chela#75)"
        );
        let reason = reason.expect("withholding the claim must be explained, not silent");
        assert!(
            reason.contains("chela#75"),
            "the reason must point at the issue that would close it: {reason}"
        );
    }

    /// A space in the **target** path — the workspace root, not a deeper submount — must not
    /// silently disable the whole recursive walk.
    ///
    /// `/proc/self/mountinfo` escapes it as `\040`, so an unescaped prefix comparison matches
    /// nothing and every submount stays read-write while the top-level remount still
    /// succeeds. Round 2 fixed that and round 5 found it had no coverage: the `a sub` fixture
    /// added in round 4 sits one path segment too deep and exercises the sibling
    /// unescape-before-mount fix instead. Reverting the prefix escaping left the suite green.
    ///
    /// Perturbation that must turn this red: drop the `sed` escaping of `chela_ro_prefix`.
    #[test]
    fn a_space_in_the_target_path_does_not_disable_the_recursive_remount() {
        if skip_unless_confinement_supported("a_space_in_the_target_path_does_not_disable_ro") {
            return;
        }

        // The SPACE is in the directory handed to remount_recursive_ro.
        let scratch = std::env::temp_dir().join(format!("chela ro tgt {}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(scratch.join("src/sub")).expect("scratch");
        std::fs::create_dir_all(scratch.join("dst")).expect("scratch");
        std::fs::write(scratch.join("src/sub/file"), b"ORIGINAL").expect("file");

        let script = format!(
            "{helper}\n\
             set -eu\n\
             mount --make-rprivate /\n\
             mount --bind \"$1/src/sub\" \"$1/src/sub\"\n\
             mount --rbind \"$1/src\" \"$1/dst\"\n\
             remount_recursive_ro \"$1/dst\"\n\
             echo PWNED > \"$1/dst/sub/file\" 2>/dev/null && echo SUBMOUNT-WRITABLE || true\n",
            helper = super::RECURSIVE_RO_HELPER
        );
        let output = std::process::Command::new("unshare")
            .args(super::namespace_flags(false))
            .args([
                "sh",
                "-c",
                &script,
                "chela-ro-space",
                &scratch.display().to_string(),
            ])
            .output()
            .expect("probe should run");

        let host_file = std::fs::read_to_string(scratch.join("src/sub/file")).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&scratch);

        assert_eq!(
            host_file,
            "ORIGINAL",
            "a space in the target path defeated the recursive read-only walk — stdout {:?}, \
             stderr {:?}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Regression for the worst defect this PR's own review found: an `allowed_mounts`
    /// entry beginning with `../` escaped the tmpfs, because the prelude created the mount
    /// target with `mkdir -p` / `: >` **before** `pivot_root` — i.e. on the real filesystem.
    /// A 0600 credential store was truncated to zero bytes, silently, and the command then
    /// ran normally.
    ///
    /// Perturbation that must turn this red: drop the `*..*` arm from the prelude's `case`
    /// and the `contains("..")` check in `validate_allowed_mount`.
    #[test]
    fn a_traversing_allowed_mount_cannot_touch_a_file_outside_the_sandbox() {
        if skip_unless_confinement_supported(
            "a_traversing_allowed_mount_cannot_touch_a_file_outside_the_sandbox",
        ) {
            return;
        }

        let unique = format!("{}-traversal", std::process::id());
        let workspace = std::env::temp_dir().join(format!("chela-confine-test-{unique}"));
        std::fs::create_dir_all(workspace.join(".sandbox-root")).expect("workspace");
        let victim = std::env::temp_dir().join(format!("chela-confine-victim-{unique}"));
        std::fs::write(&victim, b"credential-must-survive").expect("victim");

        // The exact shape from the review: enough `../` to climb out of the new root,
        // then an absolute path back down to the file to clobber.
        let escape = format!("/../../../../../../../..{}", victim.display());
        let mut status = status_with_filesystem_active(true);
        status.filesystem_mode = FilesystemIsolationMode::AllowList;
        status.allowed_mounts = vec![escape.clone()];

        let launcher =
            build_linux_sandbox_command("printf ran", &workspace, &status).expect("launcher");
        let output = std::process::Command::new(&launcher.program)
            .args(&launcher.args)
            .output()
            .expect("child should run");

        let survived = std::fs::read(&victim).unwrap_or_default();
        let _ = std::fs::remove_file(&victim);
        let _ = std::fs::remove_dir_all(&workspace);

        assert_eq!(
            survived, b"credential-must-survive",
            "a file OUTSIDE the sandbox was modified by an allow-list entry"
        );
        assert!(
            !output.status.success(),
            "a traversing mount must refuse to run, not run with the mount dropped"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(".."),
            "the refusal must say why: {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// The `..` spelling was only one way out. Round 2 escaped the same `mkdir`/`: >` with
    /// a **symlink** planted in the workspace — no `..` anywhere, so both traversal checks
    /// passed — and truncated a host file with `exit=0`. The fix is ordering: allow-list
    /// targets are created before the workspace is bound, so no attacker-writable directory
    /// is a path component.
    ///
    /// Perturbation that must turn this red: move the allow-list loop back below
    /// `mount --bind "$workspace" "$newroot$workspace"` in `CONFINEMENT_PRELUDE_BODY`.
    #[test]
    fn a_symlinked_allowed_mount_cannot_truncate_a_file_outside_the_sandbox() {
        if skip_unless_confinement_supported(
            "a_symlinked_allowed_mount_cannot_truncate_a_file_outside_the_sandbox",
        ) {
            return;
        }

        let unique = format!("{}-symlink", std::process::id());
        let workspace = std::env::temp_dir().join(format!("chela-confine-test-{unique}"));
        std::fs::create_dir_all(workspace.join(".sandbox-root")).expect("workspace");
        let victim = std::env::temp_dir().join(format!("chela-confine-victim-{unique}"));
        std::fs::write(&victim, b"credential-must-survive").expect("victim");

        // Exactly what an agent can do on the default (unconfined) path: leave a symlink
        // in its own workspace pointing at the credential store.
        let planted = workspace.join("pwn");
        let _ = std::fs::remove_file(&planted);
        std::os::unix::fs::symlink(&victim, &planted).expect("symlink");

        let mut status = status_with_filesystem_active(true);
        status.filesystem_mode = FilesystemIsolationMode::AllowList;
        status.allowed_mounts = vec![planted.display().to_string()];

        let launcher =
            build_linux_sandbox_command("printf ran", &workspace, &status).expect("launcher");
        let output = std::process::Command::new(&launcher.program)
            .args(&launcher.args)
            .output()
            .expect("child should run");

        let survived = std::fs::read(&victim).unwrap_or_default();
        let _ = std::fs::remove_file(&victim);
        let _ = std::fs::remove_dir_all(&workspace);

        assert_eq!(
            survived,
            b"credential-must-survive",
            "a symlink in the workspace let an allow-list mount reach outside the sandbox \
             — stderr {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Round 1 fixed the non-recursive read-only remount with no automated test, and round 2
    /// showed exactly why that is not good enough: reverting the fix left the entire suite
    /// green. This plants a real submount and runs the shipped helper against it.
    ///
    /// Perturbation that must turn this red: replace the body of `remount_recursive_ro`
    /// with a plain `mount -o remount,bind,ro "$1"`.
    #[test]
    fn remount_recursive_ro_covers_submounts() {
        if skip_unless_confinement_supported("remount_recursive_ro_covers_submounts") {
            return;
        }

        let scratch = std::env::temp_dir().join(format!("chela-ro-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        // The subdirectory name contains a SPACE on purpose. `/proc/self/mountinfo` escapes
        // it as `\040`, so this fixture also covers the unescape-before-mount fix: without
        // it, `mount` is handed a path that does not exist and the whole call dies. That
        // fix shipped with no coverage — reverting it left the suite green.
        std::fs::create_dir_all(scratch.join("src/a sub")).expect("scratch");
        std::fs::create_dir_all(scratch.join("dst")).expect("scratch");
        std::fs::write(scratch.join("src/a sub/file"), b"ORIGINAL").expect("file");

        // Recreates the container shape: an individual bind mount underneath the directory
        // that is about to be rbind'ed, like /etc/resolv.conf inside Docker.
        let script = format!(
            "{helper}\n\
             set -eu\n\
             mount --make-rprivate /\n\
             mount --bind \"$1/src/a sub\" \"$1/src/a sub\"\n\
             mount --rbind \"$1/src\" \"$1/dst\"\n\
             remount_recursive_ro \"$1/dst\"\n\
             echo PWNED > \"$1/dst/a sub/file\" 2>/dev/null && echo SUBMOUNT-WRITABLE || true\n",
            helper = super::RECURSIVE_RO_HELPER
        );
        let output = std::process::Command::new("unshare")
            .args(super::namespace_flags(false))
            .args([
                "sh",
                "-c",
                &script,
                "chela-ro-test",
                &scratch.display().to_string(),
            ])
            .output()
            .expect("probe should run");

        let host_file = std::fs::read_to_string(scratch.join("src/a sub/file")).unwrap_or_default();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let _ = std::fs::remove_dir_all(&scratch);

        assert!(
            !stderr.contains("does not exist"),
            "the remount was handed an escaped mountinfo path it could not resolve: {stderr}"
        );
        assert_eq!(
            host_file,
            "ORIGINAL",
            "a submount under a read-only bind wrote through to the host file — stdout {:?}, \
             stderr {stderr:?}",
            String::from_utf8_lossy(&output.stdout),
        );
    }

    /// The nested user+mount namespace is what stops the child undoing its own confinement.
    ///
    /// It shipped in round 2 with no test, and round 3 confirmed the consequence: reverting
    /// `exec unshare --user --map-root-user --mount sh -lc` to a plain `exec sh -lc` left
    /// the entire suite green while the escape reopened. That is the third time in this one
    /// change that a mount fix was "verified by hand" and not pinned — hence this test.
    ///
    /// Perturbation that must turn this red: drop the nested `unshare` from the final
    /// `exec` in `CONFINEMENT_PRELUDE_BODY`.
    #[test]
    fn the_confined_child_cannot_remount_its_own_jail_read_write() {
        if skip_unless_confinement_supported("the_confined_child_cannot_remount_its_own_jail") {
            return;
        }

        let workspace = std::env::temp_dir().join(format!("chela-relock-{}", std::process::id()));
        std::fs::create_dir_all(workspace.join(".sandbox-root")).expect("workspace");

        let launcher = build_linux_sandbox_command(
            "mount -o remount,bind,rw /etc 2>/dev/null && echo REMOUNT-SUCCEEDED; \
             printf DONE",
            &workspace,
            &status_with_filesystem_active(true),
        )
        .expect("launcher");
        let output = std::process::Command::new(&launcher.program)
            .args(&launcher.args)
            .output()
            .expect("child should run");
        let _ = std::fs::remove_dir_all(&workspace);

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("DONE"),
            "the child did not run, so this proves nothing — stderr {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !stdout.contains("REMOUNT-SUCCEEDED"),
            "the confined child remounted a read-only system bind read-write: {stdout:?}"
        );
    }

    /// `.sandbox-root` lives inside the workspace, which the agent can write to. Replacing
    /// it with a symlink made `/proc/self/mountinfo` report a canonical path that no longer
    /// matched the prefix `remount_recursive_ro` compares against, so every submount stayed
    /// read-write — and review wrote to the host's `/etc/hosts` through it, exit 0.
    ///
    /// Exercised at the helper level, because the defect needs a planted submount and the
    /// production prelude only binds the real system directories. An earlier version of
    /// this test went through `build_linux_sandbox_command` and passed with the fix
    /// removed: on this host `/etc` has no submounts, so the top-level remount alone was
    /// enough and the test proved nothing.
    ///
    /// Perturbation that must turn this red: drop the `target=$(cd "$1" && pwd -P)`
    /// canonicalisation from `RECURSIVE_RO_HELPER`.
    #[test]
    fn a_symlinked_target_does_not_disable_the_recursive_remount() {
        if skip_unless_confinement_supported("a_symlinked_target_does_not_disable_recursive_ro") {
            return;
        }

        let scratch = std::env::temp_dir().join(format!("chela-symlink-ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(scratch.join("src/sub")).expect("scratch");
        std::fs::create_dir_all(scratch.join("real/dst")).expect("scratch");
        std::fs::write(scratch.join("src/sub/file"), b"ORIGINAL").expect("file");
        // The agent's move: the path the caller uses is a symlink to the real directory.
        std::os::unix::fs::symlink(scratch.join("real"), scratch.join("link")).expect("symlink");

        let script = format!(
            "{helper}\n\
             set -eu\n\
             mount --make-rprivate /\n\
             mount --bind \"$1/src/sub\" \"$1/src/sub\"\n\
             mount --rbind \"$1/src\" \"$1/link/dst\"\n\
             remount_recursive_ro \"$1/link/dst\"\n\
             echo PWNED > \"$1/link/dst/sub/file\" 2>/dev/null && echo SUBMOUNT-WRITABLE || true\n",
            helper = super::RECURSIVE_RO_HELPER
        );
        let output = std::process::Command::new("unshare")
            .args(super::namespace_flags(false))
            .args([
                "sh",
                "-c",
                &script,
                "chela-symlink-ro",
                &scratch.display().to_string(),
            ])
            .output()
            .expect("probe should run");

        let host_file = std::fs::read_to_string(scratch.join("src/sub/file")).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&scratch);

        assert_eq!(
            host_file,
            "ORIGINAL",
            "a symlinked target defeated the recursive read-only remount and the submount \
             wrote through to the host file — stdout {:?}, stderr {:?}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// CI's confinement wiring must exist, because without it the confinement tests skip
    /// while reporting `ok` — the failure mode this whole area keeps producing. A test in
    /// the crate rather than a new gate script: it runs everywhere `cargo test` runs,
    /// including on the runner whose configuration it is checking.
    #[test]
    fn ci_declares_a_confinement_expectation() {
        let workflow =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/ci.yml");
        let text = std::fs::read_to_string(&workflow)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", workflow.display()));

        // Matches an actual YAML key, not the string anywhere in the file. A
        // `text.contains(...)` version of this passed after the `env:` block was deleted,
        // because the surrounding COMMENT still mentioned the variable — the same
        // green-for-the-wrong-reason failure this test exists to prevent, one level up.
        let declared = text.lines().any(|line| {
            let trimmed = line.trim_start();
            !trimmed.starts_with('#')
                && (trimmed.starts_with("CHELA_EXPECT_CONFINEMENT:")
                    || trimmed.starts_with("CHELA_REQUIRE_CONFINEMENT:"))
        });

        assert!(
            declared,
            "ci.yml sets neither CHELA_EXPECT_CONFINEMENT nor CHELA_REQUIRE_CONFINEMENT as an \
             env key, so a confinement test that skips on the runner would report `ok` and \
             prove nothing"
        );
    }

    /// The model must not be able to widen the sandbox that contains it.
    ///
    /// Review supplied `allowedMounts: ["<credential dir>"]` in a tool call and read the
    /// OAuth store out of a sandbox reporting `filesystem_active: true`. Mounts now come
    /// from operator config only.
    ///
    /// Perturbation that must turn this red: pass `input.allowed_mounts.clone()` back into
    /// `resolve_request` in `sandbox_status_for_input`.
    #[test]
    fn a_tool_request_cannot_add_allowed_mounts() {
        let status = crate::bash::sandbox_status_for_test(
            Some(FilesystemIsolationMode::AllowList),
            Some(vec!["/etc/shadow".to_string()]),
        );

        assert!(
            status.allowed_mounts.is_empty(),
            "a tool request widened its own sandbox: {:?}",
            status.allowed_mounts
        );
        assert!(
            status.requested.allowed_mounts.is_empty(),
            "the request-sourced mounts must not even reach the resolved request"
        );
    }

    /// The Rust-side half of the same defence, and the half that runs everywhere.
    #[test]
    fn validate_allowed_mount_rejects_traversal_and_relative_paths() {
        use super::validate_allowed_mount;

        for accepted in ["/srv/data", "/srv/data with spaces", "/srv/a:b", "/etc"] {
            assert_eq!(
                validate_allowed_mount(accepted),
                Ok(()),
                "{accepted} should be accepted"
            );
        }
        for rejected in [
            "",
            "relative/path",
            "/../etc",
            "/srv/../../etc",
            "/srv/data/..",
            "/../../../../home/user/.chela/credentials.json",
        ] {
            assert!(
                validate_allowed_mount(rejected).is_err(),
                "{rejected} should be rejected"
            );
        }
    }

    /// End-to-end proof that the confinement is real: the credential store lives under the
    /// real `$HOME`, and the child must not be able to read it.
    ///
    /// Capability-gated by **attempting** the confinement, never by sniffing the OS — an
    /// environment check goes stale the day the host image changes. A skip prints its
    /// reason so that a skip on a host that should support this is visible as a regression
    /// rather than as background noise.
    #[test]
    fn confined_child_cannot_read_outside_the_workspace() {
        if skip_unless_confinement_supported("confined_child_cannot_read_outside_the_workspace") {
            return;
        }

        // No `{:?}` of a ThreadId here: it renders as `ThreadId(5)`, and the parentheses
        // land inside a shell command below, where they are a syntax error rather than a
        // name. The first version of this test did exactly that and died at `sh`.
        let unique = std::process::id();
        let workspace = std::env::temp_dir().join(format!("chela-confine-test-{unique}"));
        std::fs::create_dir_all(workspace.join(".sandbox-root")).expect("workspace");
        let secret = std::env::temp_dir().join(format!("chela-confine-secret-{unique}"));
        std::fs::write(&secret, b"credential").expect("secret");

        // The marker is load-bearing, and it is here because the first version of this test
        // was green for the wrong reason. Asserting only "the secret was unreadable" passes
        // just as happily when the prelude aborts and the command never runs at all —
        // dropping `pivot_root` broke the prelude, the child died early, and the test stayed
        // green. So the child must now prove it ran (marker), prove it ran in the right place
        // (workspace path), and prove it could not reach outside (no secret).
        let launcher = build_linux_sandbox_command(
            &format!(
                "cat {} 2>/dev/null || true; pwd; printf CHELA_CONFINED_OK",
                secret.display()
            ),
            &workspace,
            &status_with_filesystem_active(true),
        )
        .expect("launcher");
        let output = std::process::Command::new(&launcher.program)
            .args(&launcher.args)
            .output()
            .expect("confined child should run");

        let _ = std::fs::remove_file(&secret);
        let _ = std::fs::remove_dir_all(&workspace);

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stdout.contains("CHELA_CONFINED_OK"),
            "the confined child did not run to completion, so this test proves nothing \
             about confinement — stdout {stdout:?}, stderr {stderr:?}"
        );
        assert!(
            stdout.contains(&workspace.display().to_string()),
            "the workspace must appear at its original absolute path — stdout {stdout:?}"
        );
        assert!(
            !stdout.contains("credential"),
            "a file outside the workspace was readable from the confined child: {stdout:?}"
        );
    }

    #[test]
    fn builds_linux_launcher_with_network_flag_when_requested() {
        let config = SandboxConfig::default();
        let status = super::resolve_sandbox_status_for_request(
            &config.resolve_request(
                Some(true),
                Some(true),
                Some(true),
                Some(FilesystemIsolationMode::WorkspaceOnly),
                None,
            ),
            Path::new("/workspace"),
        );

        if let Some(launcher) =
            build_linux_sandbox_command("printf hi", Path::new("/workspace"), &status)
        {
            assert_eq!(launcher.program, "unshare");
            assert!(launcher.args.iter().any(|arg| arg == "--mount"));
            assert!(launcher.args.iter().any(|arg| arg == "--net") == status.network_active);
        }
    }
}
