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
//! `/etc`, …). What the child cannot reach is the rest of the filesystem — including
//! `$CHELA_HOME` — and it cannot write to the system directories.
//!
//! # Two escape families, closed structurally (chela#75)
//!
//! Five review rounds on #74 found six defects in the confinement machinery, all instances
//! of two *families*, closed one member at a time: **Family A** — a name resolved before
//! `pivot_root`, which the agent (a workspace symlink) or the host image (an absolute
//! symlink inside a read-only system bind) can redirect, because every path still resolves
//! against the real root until `pivot_root` runs. **Family B** — a host-shared writable
//! object the old `mount --rbind /dev` carried in (`/dev/shm`, `/dev/mqueue`, `/dev/pts`
//! were each closed as they were found). By ruling on chela#31, `filesystem_active` stayed
//! `false` even where the host could confine and this prelude ran, rather than re-ship
//! item 2's defect — "a control that reports itself active while enforcing nothing" — behind
//! six patched spellings that were not a closed family.
//!
//! chela#75 closes both families **structurally** rather than adding a seventh spelling:
//!
//! - **Family B:** [`MINIMAL_DEV_HELPER`]'s `build_minimal_dev` replaces the `/dev` rbind
//!   with an explicit node list (`null`, `zero`, `full`, `random`, `urandom`). An object
//!   that is not on the list is simply absent — including one nobody has found yet.
//! - **Family A, target side:** [`ALLOWLIST_RELOCATE_HELPER`] no longer creates an
//!   allow-list mount's requested path by concatenating it onto `$newroot` and running
//!   `mkdir`/`: >` on the real filesystem. `stage_allowed_mount` binds the real source into
//!   a path built from a counter, never from the requested path; `relocate_staged_mounts`
//!   creates the real requested path — and moves the staged mount onto it — only *after*
//!   `pivot_root`, when "/" the kernel resolves against is already the new root. A symlink
//!   the requested path passes through, wherever it lives, is followed against that root or
//!   fails; there is no outside left to reach.
//!
//! With both families closed, `filesystem_active` reports `true` for **workspace-only**
//! mode once the host can confine — the mode that never binds an allow-list mount at all, so
//! nothing above is even reachable. `restricts_filesystem` keeps that claim pinned to the
//! argv the launcher built.
//!
//! **Allow-list mode's claim stays withheld.** `stage_allowed_mount`'s SOURCE bind
//! (`mount --rbind "$extra" "$stage"`) still resolves `$extra` against the real root,
//! pre-`pivot_root` — the target-side fix above never touched it. A symlink at an
//! allow-listed path is followed as the mount's SOURCE and exposes whatever it points to,
//! read and write; demonstrated during review with a workspace-planted symlink that let a
//! confined command read and then truncate an arbitrary host file, `exit 0`. Filed as
//! chela#100 rather than fixed in this round — see `resolve_filesystem_confinement`'s
//! `AllowList` arm and `PATCHES.md`.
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

/// Builds a minimal `/dev` from an EXPLICIT node list, never from an rbind of the host's.
///
/// Its own const, like [`RECURSIVE_RO_HELPER`], so `minimal_dev_excludes_objects_outside_the_explicit_node_list`
/// can drive it standalone against a fabricated stand-in for `/dev`.
///
/// `mount --rbind /dev` carries in **everything** the host's `/dev` holds — sockets, loop
/// and block devices, vendor nodes nobody enumerated — and review closed three of them one
/// at a time (`/dev/shm` round 2, `/dev/mqueue` round 3, `/dev/pts` round 4). Six closed
/// escapes are not a closed family; the next unenumerated node is exactly as open as the
/// first three were. An allow-list closes it *by construction*: anything not named here is
/// simply absent, including a node that does not exist yet on the day this ships.
///
/// `/dev/shm`, `/dev/mqueue` and `/dev/pts` get their own private mount rather than a node
/// bind, because the child needs to create things under them, not just read or write a
/// single file — the same treatment they already had before this change, kept here rather
/// than folded into the loop below.
///
/// **Not `/dev/tty`.** An early version of this list included it, on the reasoning that it
/// was "as needed" per the issue's own wording — but `/dev/tty` is not a fixed device, it is
/// whatever the OPENING PROCESS's controlling terminal is, and this launcher never calls
/// `setsid`: `Command::process_group(0)` (`bash.rs`) only detaches the process GROUP for
/// signal delivery, not the SESSION, so the confined child inherits the harness's real
/// controlling terminal if it has one. Binding the host's `/dev/tty` node into the sandbox
/// would let the child open it and write escape sequences to the operator's terminal — the
/// exact `/dev/pts` class round 4 closed, one node over, and chela doesn't need it: the
/// `bash` tool talks to its child over pipes, never a pty.
const MINIMAL_DEV_HELPER: &str = r#"build_minimal_dev() {
    devsrc="$1"
    devtgt="$2"
    mount -t tmpfs -o mode=0755 tmpfs "$devtgt"
    mkdir -p "$devtgt/shm" "$devtgt/mqueue" "$devtgt/pts"
    mount -t tmpfs tmpfs "$devtgt/shm"
    mount -t tmpfs tmpfs "$devtgt/mqueue"
    mount -t devpts devpts "$devtgt/pts" -o newinstance,ptmxmode=0666,mode=0620
    # Unlike the old /dev rbind, this tmpfs starts EMPTY — there is no host ptmx node
    # already sitting here to bind over, so the target has to be created first.
    : > "$devtgt/ptmx"
    mount --bind "$devtgt/pts/ptmx" "$devtgt/ptmx"
    for node in null zero full random urandom; do
        [ -e "$devsrc/$node" ] || continue
        : > "$devtgt/$node"
        mount --bind "$devsrc/$node" "$devtgt/$node"
    done
}"#;

/// Stages an allow-list mount's real SOURCE before `pivot_root`, and relocates it to its
/// real requested TARGET after — see the `chela#75` module doc for why the split exists.
///
/// Own const, like [`RECURSIVE_RO_HELPER`] and [`MINIMAL_DEV_HELPER`], so
/// `an_allowed_mount_target_reached_through_a_symlink_cannot_escape_the_new_root` can drive
/// `relocate_staged_mounts` standalone.
///
/// `stage_allowed_mount` runs before `pivot_root`. It binds the real `$extra` — which is
/// supposed to name a real host path, that is what allow-list means — into `$stage`, a path
/// built from nothing but a counter this script chose itself. Never `$newroot` concatenated
/// with `$extra`: that concatenation is exactly what let a symlink (planted in the
/// workspace, or already present inside a read-only system bind) redirect the create
/// somewhere the operator never asked for, because pre-`pivot_root` every path still
/// resolves against the real root.
///
/// `relocate_staged_mounts` runs after `pivot_root`. It creates `$target` — the operator's
/// actual requested path — for the first time, and moves the staged mount onto it. By this
/// point "/" the kernel resolves against IS the new root, so however many symlinks
/// `$target` passes through, the create lands inside this tree or fails; there is no
/// outside left for it to reach.
const ALLOWLIST_RELOCATE_HELPER: &str = r#"stage_allowed_mount() {
    stage="$1"
    extra="$2"
    if [ -d "$extra" ]; then
        mkdir -p "$stage"
    else
        : > "$stage"
    fi
    mount --rbind "$extra" "$stage"
}

relocate_staged_mounts() {
    manifest="$1"
    [ -f "$manifest" ] || return 0
    while IFS=: read -r idx target; do
        stage="/.allow-stage/$idx"
        if [ -d "$stage" ]; then
            mkdir -p "$target"
        else
            # A top-level absolute file target (e.g. "/vmlinuz") has NO "/" left after
            # removing the shortest "/*" suffix — "${target%/*}" is empty, and
            # `mkdir -p ""` fails (`cannot create directory ''`), aborting the whole
            # script under `set -euf` before the command ever ran. The pre-chela#75
            # code never hit this because it always prefixed "$newroot" onto the same
            # expression, which is never empty. Falling back to "/" makes the empty
            # case a no-op, matching what the old prefixed form did implicitly.
            parent="${target%/*}"
            mkdir -p "${parent:-/}"
            : > "$target"
        fi
        # NOT `mount --move`. `/etc` is one of the read-only system binds by this point,
        # and `/etc/mtab` -> `../proc/self/mounts` is a RELATIVE symlink — util-linux's
        # mtab-is-a-symlink-to-/proc/self/mounts check compares against the absolute form,
        # misses the relative one, and tries to write legacy bookkeeping to a read-only
        # filesystem. The mount itself succeeds; the `mount` CLI still exits non-zero
        # ("failed to update userspace mount table"), which aborted this whole script under
        # `set -e` — silently, because the tests this was caught by check the FILESYSTEM
        # outcome, not the exit code, so an aborted-before-running script looked identical
        # to a correctly-confined one. Bind, then lazily detach the staging mount, does not
        # go through that mtab codepath at all.
        #
        # `--rbind`, not `--bind`: staging captured "$extra" with `--rbind` (recursive), so
        # an allow-listed DIRECTORY containing its own submounts (a mount inside a mount,
        # same shape a container gives `/etc/resolv.conf`) carries them into "$stage". A
        # plain, non-recursive `--bind` here silently drops every submount at relocation —
        # the sandboxed view shows the pre-submount directory instead, with nothing in
        # `fallback_reason` to say so. The operator asked for a mount and got a sandbox
        # that quietly did not have all of it: the same "control reports itself active
        # while enforcing less than claimed" shape item 2 exists to close, one level down.
        mount --rbind "$stage" "$target"
        umount -l "$stage"
    done < "$manifest"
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
build_minimal_dev /dev "$newroot/dev"
mount -t proc proc "$newroot/proc"
# STAGE, do not place. Every allow-list target used to be created by concatenating
# "$newroot" with the operator's requested path and running mkdir/`: >` on the result —
# on the real filesystem, before pivot_root, so any symlink the concatenated path passed
# through (planted in the workspace on an earlier unconfined call, or already present
# inside a read-only system bind) resolved against the REAL root and escaped. Staging
# binds the real SOURCE — which is supposed to name a real host path, that is what
# allow-list means — into a location built from nothing but a counter, never from
# "$extra", so there is no attacker-influenced path component for a symlink to hide in.
# The requested target is created for real in `relocate_staged_mounts`, after pivot_root.
mkdir -p "$newroot/.allow-stage"
manifest="$newroot/.allow-stage/.manifest"
i=0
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
    stage_allowed_mount "$newroot/.allow-stage/$i" "$extra"
    printf '%s:%s\n' "$i" "$extra" >> "$manifest"
    i=$((i + 1))
done
mkdir -p "$newroot$workspace"
mount --bind "$workspace" "$newroot$workspace"
mkdir -p "$newroot/.oldroot"
cd "$newroot"
pivot_root . .oldroot
umount -l /.oldroot
# Past this line "/" the KERNEL resolves against is the new root — pivot_root changed
# that, it is not a convention this script upholds. Relocating the allow-list mounts to
# their real requested path now, rather than before, is the whole structural fix: any
# symlink the target path passes through — in the workspace, or inside a read-only
# system bind — is followed against THIS root, and whatever it names either exists here
# or does not; either way nothing outside this tree is reachable to create or bind onto.
relocate_staged_mounts "/.allow-stage/.manifest"
rm -rf /.allow-stage
cd "$workspace"
# Re-exec through a NESTED user+mount namespace. The child runs as mapped root with
# CAP_SYS_ADMIN over its own mount namespace, so without this it can simply undo the work
# above — `mount -o remount,bind,rw /etc/hosts` succeeded in review and wrote through to
# the host file. Entering a nested namespace marks the inherited mounts MNT_LOCKED, after
# which the same remount returns EPERM.
# SO#1603: the model's command runs under bash when the new root has it, else sh.
if command -v bash >/dev/null 2>&1; then
  exec unshare --user --map-root-user --mount bash -lc "$program"
fi
echo "chela: bash is not in the sandbox root; this command runs under sh" >&2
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
         {RECURSIVE_RO_HELPER}\n{MINIMAL_DEV_HELPER}\n{ALLOWLIST_RELOCATE_HELPER}\n\
         {CONFINEMENT_PRELUDE_BODY}"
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
    // NARROWED, not full: chela#75's own review found that `stage_allowed_mount` still
    // resolves an allow-list entry's SOURCE with `mount --rbind "$extra" "$stage"`,
    // pre-`pivot_root`, against the real root — so a symlink at (or through) an
    // allow-listed path is followed as the mount SOURCE, exposing whatever it points to,
    // read-write. Demonstrated: an `allowed_mounts` entry pointing at a workspace-planted
    // symlink let a confined command both `cat` an arbitrary host file's contents and
    // truncate it, `exit 0`. The chela#75 fix (staging + post-pivot relocation) closes
    // the TARGET side of family A — the create/bind that used to run on the real
    // filesystem now runs only after pivot_root — but never touched the SOURCE side,
    // which was never routed through staging's target-safety at all. `WorkspaceOnly`
    // mode never reaches this code (`build_linux_sandbox_command` binds no allow-list
    // mounts outside `AllowList` mode), so its claim is unaffected; `AllowList` mode's
    // claim is withheld until source resolution is made symlink-safe. Filed as chela#100
    // rather than fixed here as a fifth "narrow claim ships" round, per this file's own
    // ruling from chela#31.
    if request.filesystem_mode == FilesystemIsolationMode::AllowList {
        return (
            false,
            Some(
                "filesystem confinement in allow-list mode is not reported active: the \
                 allow-list SOURCE is still resolved against the real root before \
                 pivot_root, so a symlink at an allowed path can expose an arbitrary host \
                 file read and write (chela#100). workspace-only mode is unaffected."
                    .to_string(),
            ),
        );
    }
    // `true` for workspace-only mode, now that chela#75 closed both escape families
    // structurally rather than patching their known members: `build_minimal_dev` replaces
    // the `/dev` rbind with an explicit node list (family B), and
    // `stage_allowed_mount`/`relocate_staged_mounts` resolve every allow-list TARGET
    // against the new root, never the real one, by creating it only after `pivot_root`
    // (family A) — moot here since workspace-only mode binds no allow-list mounts at all.
    // `restricts_filesystem()` still reads the built argv, so this claim stays pinned to
    // what actually runs — the day the prelude stops emitting the confinement marker, the
    // coupling test (`couples_filesystem_active_to_the_built_command`) catches the
    // mismatch.
    (true, None)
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
        args.push(user_shell().to_string());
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

/// The shell that runs a model's `bash` command: `bash` when an executable `bash`
/// file is on `PATH`, else `sh` (SO#1603).
///
/// The tool is named `bash` and the skills it runs are written for bash (`[[ =~ ]]`,
/// arrays). Under `sh` (dash on Debian/Ubuntu) those fail with `[[: not found`. `sh` stays
/// the fallback for hosts without bash. chela's own probe and prelude scripts are not
/// affected: they are POSIX sh by design and keep running under `sh`.
#[must_use]
pub(crate) fn user_shell() -> &'static str {
    user_shell_from(env::var_os("PATH").as_deref())
}

/// [`user_shell`] for an explicit `PATH` value, so the choice is testable without
/// mutating the process environment.
fn user_shell_from(path: Option<&std::ffi::OsStr>) -> &'static str {
    use std::os::unix::fs::PermissionsExt;
    // An executable regular file only: a 0644 `bash` would fail the spawn with EACCES
    // instead of falling back to sh (review R1).
    let is_exec = |file: PathBuf| {
        std::fs::metadata(file).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    let has_bash =
        path.is_some_and(|paths| env::split_paths(paths).any(|dir| is_exec(dir.join("bash"))));
    if has_bash {
        "bash"
    } else {
        "sh"
    }
}

#[cfg(test)]
mod tests {
    use super::{build_linux_sandbox_command, FilesystemIsolationMode, SandboxConfig};
    use std::path::Path;

    /// SO#1603 B7/B8: bash when an executable `bash` FILE is on PATH, else sh; a
    /// directory named `bash`, a non-executable (0644) `bash`, or an unset PATH falls
    /// back to sh.
    #[test]
    fn user_shell_prefers_bash_and_falls_back_to_sh() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("chela-user-shell-{}", std::process::id()));
        let with_bash = root.join("with");
        let dir_named_bash = root.join("dirnamed");
        let not_exec = root.join("noexec");
        for dir in [&with_bash, &not_exec, &dir_named_bash.join("bash")] {
            std::fs::create_dir_all(dir).expect("dir");
        }
        std::fs::write(with_bash.join("bash"), "").expect("file");
        let exec = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(with_bash.join("bash"), exec).expect("chmod");
        std::fs::write(not_exec.join("bash"), "").expect("file");
        let plain = std::fs::Permissions::from_mode(0o644);
        std::fs::set_permissions(not_exec.join("bash"), plain).expect("chmod");
        let empty = root.join("empty");
        std::fs::create_dir_all(&empty).expect("dir");
        assert_eq!(
            super::user_shell_from(Some(&std::env::join_paths([&not_exec]).expect("join"))),
            "sh"
        );

        let path = |dirs: &[&Path]| std::env::join_paths(dirs).expect("join");
        assert_eq!(
            super::user_shell_from(Some(&path(&[&empty, &with_bash]))),
            "bash"
        );
        assert_eq!(super::user_shell_from(Some(&path(&[&empty]))), "sh");
        assert_eq!(
            super::user_shell_from(Some(&path(&[&dir_named_bash]))),
            "sh"
        );
        assert_eq!(super::user_shell_from(None), "sh");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// SO#1603 B9: the confinement prelude runs the command under bash when the new root
    /// has it, keeps the nested-namespace `exec`, and still ends with the sh fallback.
    #[test]
    fn confinement_prelude_execs_bash_with_sh_fallback() {
        let body = super::confinement_prelude();
        let bash_exec = "exec unshare --user --map-root-user --mount bash -lc \"$program\"";
        let sh_exec = "exec unshare --user --map-root-user --mount sh -lc \"$program\"";
        let bash_at = body.find(bash_exec).expect("bash exec present");
        let sh_at = body.find(sh_exec).expect("sh fallback present");
        assert!(
            bash_at < sh_at,
            "bash branch must come before the sh fallback"
        );
        assert!(body.contains("if command -v bash >/dev/null 2>&1; then"));
        // Review R1: the fallback is announced on stderr, between the two execs.
        let note_at = body
            .find("echo \"chela: bash is not in the sandbox root; this command runs under sh\" >&2")
            .expect("sh fallback note present");
        assert!(bash_at < note_at && note_at < sh_at);
    }

    /// `true` when the caller should skip: this host cannot confine.
    ///
    /// A skip that reports `ok` is invisible under plain `cargo test`, which is how a
    /// broken sandbox stays green. Two defences: the reason is always printed, and setting
    /// `CHELA_REQUIRE_CONFINEMENT` turns a skip into a failure — so a host that is supposed
    /// to support confinement (this dev box, and CI as of chela#75) proves the tests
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
    /// is invisible on a runner. On the first CI run of chela#31, `[self-hosted, openclaw]`
    /// (never GitHub's `ubuntu-latest` — an earlier version of this comment named the
    /// wrong runner) reported the capability unavailable and the two end-to-end
    /// confinement tests skipped, silently, and the job went green.
    ///
    /// The stated cause was wrong twice over. chela#31 assumed the runner itself lacked
    /// user namespaces; chela#75 found the real cause was the job's `PATH` missing
    /// `/usr/sbin`, so the probe's own `pivot_root` call failed with `not found` before it
    /// ever reached a real capability check — the runner could confine the whole time. CI
    /// now sets `/usr/sbin` on `PATH` and `CHELA_REQUIRE_CONFINEMENT=1`, per the instruction
    /// this test itself gives below once a runner gains the capability: a skip is a hard
    /// failure, not a quiet `ok`.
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

    /// **Workspace-only** mode may claim confinement now that chela#75 closed both escape
    /// families for it, on a host that can confine and would run the prelude. Allow-list
    /// mode is deliberately NOT covered here — see
    /// `filesystem_active_is_withheld_for_allow_list_mode` below.
    ///
    /// This replaces `filesystem_active_is_never_claimed_while_the_escape_families_are_open`,
    /// which pinned the withholding ruling from chela#31. That ruling was conditional on the
    /// families staying open — "the day chela#75 closes both families this becomes a
    /// one-line change" (chela#31's own PATCHES.md entry) — and this is that change, for the
    /// mode where it actually holds.
    ///
    /// Perturbation that must turn this red: reintroduce the withholding arm, i.e. return
    /// `(false, Some(...))` unconditionally from the final arm of
    /// `resolve_filesystem_confinement`.
    #[test]
    fn filesystem_active_is_claimed_once_the_escape_families_are_closed() {
        if skip_unless_confinement_supported("filesystem_active_is_claimed_once_closed") {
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
            active,
            "confinement was not reported active on a host that can confine, with both \
             escape families closed: {reason:?}"
        );
        assert!(
            reason.is_none(),
            "an active claim with no enforcement gap must not also carry a fallback reason: \
             {reason:?}"
        );
    }

    /// **Allow-list mode's claim stays withheld**, even on a host that can confine, because
    /// `stage_allowed_mount` resolves an allow-list entry's SOURCE with
    /// `mount --rbind "$extra" "$stage"` before `pivot_root` — against the real root — so a
    /// symlink at an allowed path is followed as the mount source and exposes whatever it
    /// points to, read and write. chela#75's fix closed the TARGET side (creation deferred
    /// past `pivot_root`) but never touched source resolution. Demonstrated end-to-end
    /// during review: an `allowed_mounts` entry pointing at a workspace-planted symlink let
    /// a confined command `cat` an arbitrary host file and then truncate it, `exit 0`, with
    /// `filesystem_active: true` claimed for the run. `WorkspaceOnly` mode never reaches
    /// this arm (`build_linux_sandbox_command` only binds allow-list mounts in `AllowList`
    /// mode), so its claim is unaffected — this test pins that the withholding is scoped to
    /// the mode that actually needs it, not a blanket regression back to chela#31's ruling.
    ///
    /// Perturbation that must turn this red: delete the `FilesystemIsolationMode::AllowList`
    /// arm from `resolve_filesystem_confinement`, falling through to the unconditional
    /// `(true, None)`.
    #[test]
    fn filesystem_active_is_withheld_for_allow_list_mode() {
        if skip_unless_confinement_supported("filesystem_active_is_withheld_for_allow_list_mode") {
            return;
        }
        let request = SandboxConfig::default().resolve_request(
            Some(true),
            Some(true),
            None,
            Some(FilesystemIsolationMode::AllowList),
            Some(vec!["/tmp".to_string()]),
        );

        let (active, reason) = super::resolve_filesystem_confinement(&request, true);

        assert!(
            !active,
            "allow-list mode's filesystem confinement was reported active, but the \
             allow-list SOURCE resolution is not yet symlink-safe"
        );
        let reason = reason.expect("withholding the claim must be explained, not silent");
        assert!(
            reason.contains("SOURCE"),
            "the reason must name what remains open: {reason}"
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

        // The child must prove it ran — chela#75's own review caught this exact gap in
        // `relocate_staged_mounts`: a `mount --move` post-pivot exited non-zero on a
        // read-only `/etc/mtab` symlink, `set -e` aborted the whole script before the
        // command ever executed, and this test still passed, because an aborted script
        // also leaves the victim untouched. "The command failed" and "the command was
        // confined" are not the same fact; only checking the first proves nothing, which
        // is the same lesson `confined_child_cannot_read_outside_the_workspace` was
        // rewritten for in chela#31 round 1.
        assert!(
            output.status.success(),
            "the confined command did not run, so this proves nothing — stderr {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            survived,
            b"credential-must-survive",
            "a symlink in the workspace let an allow-list mount reach outside the sandbox \
             — stderr {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// **Falsifier A, chela#75 — family, not instance.** The previous two tests plant a
    /// symlink *inside the workspace*, which the round-2 ordering fix (allow-list before
    /// the workspace bind) already defeats by making sure nothing under the workspace is a
    /// path component yet. This drives the exact same class through a DIFFERENT directory
    /// that is "already bound" at allow-list-processing time: not the workspace, but an
    /// *earlier allow-list entry in the same request*. `allowed_mounts` binds entries in
    /// order, so by the time the second entry is processed, the first entry's directory is
    /// already present under the new root — exactly the shape PATCHES.md's residual names
    /// for a real system directory ("an ABSOLUTE symlink inside the read-only system binds
    /// still resolves against the real root"), reachable here through the public API
    /// without needing to plant anything inside a real `/etc`.
    ///
    /// Perturbation that must turn this red: revert to creating the allow-list target by
    /// concatenating `$newroot` with the requested path and running `mkdir`/`: >` on the
    /// result before `pivot_root` (i.e. drop `stage_allowed_mount` / `relocate_staged_mounts`
    /// and restore the pre-chela#75 loop body).
    #[test]
    fn a_symlink_reached_through_an_earlier_allowed_mount_cannot_escape_the_new_root() {
        if skip_unless_confinement_supported(
            "a_symlink_reached_through_an_earlier_allowed_mount_cannot_escape_the_new_root",
        ) {
            return;
        }

        let unique = format!("{}-chained", std::process::id());
        let workspace = std::env::temp_dir().join(format!("chela-confine-test-{unique}"));
        std::fs::create_dir_all(workspace.join(".sandbox-root")).expect("workspace");

        // A directory unrelated to the workspace, exposed as the FIRST allow-list entry.
        let elsewhere = std::env::temp_dir().join(format!("chela-elsewhere-{unique}"));
        let _ = std::fs::remove_dir_all(&elsewhere);
        std::fs::create_dir_all(&elsewhere).expect("scratch");
        let victim = std::env::temp_dir().join(format!("chela-elsewhere-victim-{unique}"));
        std::fs::write(&victim, b"credential-must-survive").expect("victim");
        // The symlink lives INSIDE that directory, so by the time the SECOND allow-list
        // entry (this symlink's own path) is processed, the pre-chela#75 prelude has
        // already bound `elsewhere` into the new root — the symlink is no longer
        // "somewhere unmapped", it is a live path component, just as a real `/etc` entry
        // would be.
        let redirect = elsewhere.join("pwn");
        std::os::unix::fs::symlink(&victim, &redirect).expect("symlink");

        let mut status = status_with_filesystem_active(true);
        status.filesystem_mode = FilesystemIsolationMode::AllowList;
        status.allowed_mounts = vec![
            elsewhere.display().to_string(),
            redirect.display().to_string(),
        ];

        let launcher =
            build_linux_sandbox_command("printf ran", &workspace, &status).expect("launcher");
        let output = std::process::Command::new(&launcher.program)
            .args(&launcher.args)
            .output()
            .expect("child should run");

        let survived = std::fs::read(&victim).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&elsewhere);
        let _ = std::fs::remove_file(&victim);
        let _ = std::fs::remove_dir_all(&workspace);

        assert!(
            output.status.success(),
            "the confined command did not run, so this proves nothing — stderr {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            survived,
            b"credential-must-survive",
            "a symlink reached through an earlier allow-list entry let a later one escape \
             and truncate a file outside the sandbox — stderr {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// **Regression, chela#75 review round 1.** A top-level absolute target (e.g.
    /// `/vmlinuz`, a real path with nothing between the leading `/` and the file name) has
    /// no `/` left after `relocate_staged_mounts` strips the shortest `/*` suffix —
    /// `"${target%/*}"` is empty, and `mkdir -p ""` used to fail, aborting the whole script
    /// under `set -euf` before the confined command ever ran. Drives `relocate_staged_mounts`
    /// standalone (like `an_allowed_mount_target_reached_through_a_symlink_...` did for
    /// `stage_allowed_mount`) with a manifest target that has no directory component, since
    /// reaching this through the full launcher would need a real file at the host's actual
    /// filesystem root.
    ///
    /// Perturbation that must turn this red: drop the `${parent:-/}` fallback, restoring
    /// `mkdir -p "${target%/*}"`.
    #[test]
    fn relocate_staged_mounts_handles_a_root_level_target_without_aborting() {
        if skip_unless_confinement_supported(
            "relocate_staged_mounts_handles_a_root_level_target_without_aborting",
        ) {
            return;
        }

        let unique = format!("{}-toplevel", std::process::id());
        let source = std::env::temp_dir().join(format!("chela-toplevel-src-{unique}"));
        std::fs::write(&source, b"toplevel-content").expect("source");
        let newroot = std::env::temp_dir().join(format!("chela-toplevel-root-{unique}"));
        let _ = std::fs::remove_dir_all(&newroot);
        std::fs::create_dir_all(&newroot).expect("scratch newroot");

        let script = format!(
            "{helper}\n\
             set -eu\n\
             newroot=\"$1\"; source=\"$2\"\n\
             mount --make-rprivate /\n\
             newroot=$(cd \"$newroot\" && pwd -P)\n\
             mount -t tmpfs tmpfs \"$newroot\"\n\
             for dir in /bin /sbin /usr /lib /lib64; do [ -e \"$dir\" ] || continue; \
             mkdir -p \"$newroot$dir\"; mount --rbind \"$dir\" \"$newroot$dir\"; done\n\
             mkdir -p \"$newroot/proc\"\n\
             mount -t proc proc \"$newroot/proc\"\n\
             mkdir -p \"$newroot/.allow-stage\"\n\
             stage_allowed_mount \"$newroot/.allow-stage/0\" \"$source\"\n\
             printf '0:/chela-toplevel-marker\\n' > \"$newroot/.allow-stage/.manifest\"\n\
             mkdir -p \"$newroot/.oldroot\"\n\
             cd \"$newroot\"\n\
             pivot_root . .oldroot\n\
             umount -l /.oldroot\n\
             relocate_staged_mounts /.allow-stage/.manifest\n\
             cat /chela-toplevel-marker\n",
            helper = super::ALLOWLIST_RELOCATE_HELPER
        );
        let output = std::process::Command::new("unshare")
            .args(super::namespace_flags(false))
            .args([
                "sh",
                "-c",
                &script,
                "chela-toplevel-relocate",
                &newroot.display().to_string(),
                &source.display().to_string(),
            ])
            .output()
            .expect("probe should run");

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let _ = std::fs::remove_file(&source);
        let _ = std::fs::remove_dir_all(&newroot);

        assert!(
            output.status.success(),
            "relocate_staged_mounts aborted on a root-level target instead of relocating \
             it — stdout {stdout:?}, stderr {stderr:?}"
        );
        assert_eq!(
            stdout, "toplevel-content",
            "the root-level target was not correctly relocated: stdout {stdout:?}, stderr \
             {stderr:?}"
        );
    }

    /// **Regression, chela#75 review round 1.** Staging captures an allow-listed
    /// DIRECTORY with `mount --rbind` (recursive), so a submount inside it — the same
    /// shape a container gives `/etc/resolv.conf` — comes along. The first version of
    /// `relocate_staged_mounts` moved the staged content to its final path with a plain,
    /// non-recursive `mount --bind`, which silently dropped that submount: the confined
    /// view showed the pre-submount directory instead, with nothing in `fallback_reason`
    /// to say so.
    ///
    /// Perturbation that must turn this red: change `relocate_staged_mounts`'s final
    /// `mount --rbind "$stage" "$target"` back to `mount --bind "$stage" "$target"`.
    #[test]
    fn an_allowed_directorys_submount_survives_relocation() {
        if skip_unless_confinement_supported("an_allowed_directorys_submount_survives_relocation") {
            return;
        }

        let unique = format!("{}-submount", std::process::id());
        let outer = std::env::temp_dir().join(format!("chela-submount-outer-{unique}"));
        let _ = std::fs::remove_dir_all(&outer);
        std::fs::create_dir_all(outer.join("sub")).expect("outer/sub");
        std::fs::write(outer.join("sub/marker"), b"OUTER").expect("outer marker");
        let inner = std::env::temp_dir().join(format!("chela-submount-inner-{unique}"));
        let _ = std::fs::remove_dir_all(&inner);
        std::fs::create_dir_all(&inner).expect("inner");
        std::fs::write(inner.join("marker"), b"INNER").expect("inner marker");

        let newroot = std::env::temp_dir().join(format!("chela-submount-root-{unique}"));
        let _ = std::fs::remove_dir_all(&newroot);
        std::fs::create_dir_all(&newroot).expect("scratch newroot");

        // Named `want_target`, not `target`: `relocate_staged_mounts` itself binds a
        // (function-scope-free, POSIX sh has none) variable literally named `target` via
        // `IFS=: read -r idx target` — reusing that name here silently clobbers it.
        let want_target = "/chela-submount-target";
        let script = format!(
            "{helper}\n\
             set -eu\n\
             newroot=\"$1\"; outer=\"$2\"; inner=\"$3\"; want_target=\"$4\"\n\
             mount --make-rprivate /\n\
             newroot=$(cd \"$newroot\" && pwd -P)\n\
             mount -t tmpfs tmpfs \"$newroot\"\n\
             for dir in /bin /sbin /usr /lib /lib64; do [ -e \"$dir\" ] || continue; \
             mkdir -p \"$newroot$dir\"; mount --rbind \"$dir\" \"$newroot$dir\"; done\n\
             mkdir -p \"$newroot/proc\"\n\
             mount -t proc proc \"$newroot/proc\"\n\
             # Recreate the container shape: a real submount underneath the directory\n\
             # that is about to be allow-listed.\n\
             mount --bind \"$inner\" \"$outer/sub\"\n\
             mkdir -p \"$newroot/.allow-stage\"\n\
             stage_allowed_mount \"$newroot/.allow-stage/0\" \"$outer\"\n\
             printf '0:%s\\n' \"$want_target\" > \"$newroot/.allow-stage/.manifest\"\n\
             mkdir -p \"$newroot/.oldroot\"\n\
             cd \"$newroot\"\n\
             pivot_root . .oldroot\n\
             umount -l /.oldroot\n\
             relocate_staged_mounts /.allow-stage/.manifest\n\
             cat \"$want_target/sub/marker\"\n",
            helper = super::ALLOWLIST_RELOCATE_HELPER
        );
        let output = std::process::Command::new("unshare")
            .args(super::namespace_flags(false))
            .args([
                "sh",
                "-c",
                &script,
                "chela-submount-relocate",
                &newroot.display().to_string(),
                &outer.display().to_string(),
                &inner.display().to_string(),
                want_target,
            ])
            .output()
            .expect("probe should run");

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let _ = std::fs::remove_dir_all(&outer);
        let _ = std::fs::remove_dir_all(&inner);
        let _ = std::fs::remove_dir_all(&newroot);

        assert!(
            output.status.success(),
            "the probe did not run to completion — stdout {stdout:?}, stderr {stderr:?}"
        );
        assert_eq!(
            stdout, "INNER",
            "the submount was dropped at relocation — the sandbox saw the pre-submount \
             directory instead of the submounted one: stdout {stdout:?}, stderr {stderr:?}"
        );
    }

    /// **Falsifier B, chela#75 — family, not instance.** Drives [`super::MINIMAL_DEV_HELPER`]
    /// standalone against a fabricated stand-in for `/dev`: the six explicit nodes chela
    /// expects, plus one more file that represents ANY object an rbind would carry in that
    /// the allow-list does not name — a vendor device, a socket, tomorrow's new `/dev` entry.
    /// The claim is that nothing outside the explicit list crosses, not that this one
    /// particular name is blocked; `/dev/pts`'s host ptys (round 4) and `/dev/mqueue`
    /// (round 3) were each a *different* name from the same open family.
    ///
    /// Perturbation that must turn this red: replace `build_minimal_dev`'s body with
    /// `mount --rbind "$devsrc" "$devtgt"`, the pre-chela#75 shape.
    #[test]
    fn minimal_dev_excludes_objects_outside_the_explicit_node_list() {
        if skip_unless_confinement_supported(
            "minimal_dev_excludes_objects_outside_the_explicit_node_list",
        ) {
            return;
        }

        let unique = format!("{}-dev", std::process::id());
        let devsrc = std::env::temp_dir().join(format!("chela-dev-src-{unique}"));
        let _ = std::fs::remove_dir_all(&devsrc);
        std::fs::create_dir_all(&devsrc).expect("scratch devsrc");
        for node in ["null", "zero", "full", "random"] {
            std::fs::write(devsrc.join(node), b"").expect("stand-in node");
        }
        // "urandom" is deliberately absent, matching a host where it does not exist — the
        // helper must not fail just because one node is missing, and must not invent it.
        std::fs::write(devsrc.join("not-on-the-list"), b"host-shared").expect("stand-in extra");
        // "tty" is present in devsrc (unlike urandom above) to prove it is excluded by
        // DESIGN, not merely because a test host happens to lack it — an early version of
        // this list bound it, and it would let a confined child write to the harness's own
        // controlling terminal (chela#75 review round 1).
        std::fs::write(devsrc.join("tty"), b"controlling-terminal").expect("stand-in tty");

        let devtgt = std::env::temp_dir().join(format!("chela-dev-tgt-{unique}"));
        let _ = std::fs::remove_dir_all(&devtgt);
        std::fs::create_dir_all(&devtgt).expect("scratch devtgt");

        let script = format!(
            "{helper}\nset -eu\nmount --make-rprivate /\nbuild_minimal_dev \"$1\" \"$2\"\nls \"$2\"\n",
            helper = super::MINIMAL_DEV_HELPER
        );
        let output = std::process::Command::new("unshare")
            .args(super::namespace_flags(false))
            .args([
                "sh",
                "-c",
                &script,
                "chela-minimal-dev",
                &devsrc.display().to_string(),
                &devtgt.display().to_string(),
            ])
            .output()
            .expect("probe should run");

        let listing = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let _ = std::fs::remove_dir_all(&devsrc);
        let _ = std::fs::remove_dir_all(&devtgt);

        assert!(
            output.status.success(),
            "build_minimal_dev failed: {stderr}"
        );
        for node in [
            "null", "zero", "full", "random", "shm", "mqueue", "pts", "ptmx",
        ] {
            assert!(
                listing.lines().any(|line| line == node),
                "expected /dev/{node} to be present in the minimal dev: {listing:?}"
            );
        }
        assert!(
            !listing.lines().any(|line| line == "urandom"),
            "a node absent from the source /dev must not appear in the minimal dev either: \
             {listing:?}"
        );
        assert!(
            !listing.lines().any(|line| line == "not-on-the-list"),
            "an object outside the explicit node list crossed into the sandbox's /dev: \
             {listing:?}"
        );
        assert!(
            !listing.lines().any(|line| line == "tty"),
            "/dev/tty crossed into the sandbox even though it is present on the host — a \
             confined child could write to the harness's controlling terminal: {listing:?}"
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
