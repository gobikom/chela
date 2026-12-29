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
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

#[path = "sandbox_macos.rs"]
mod macos;
#[cfg(unix)]
pub(crate) use macos::probe_developer_dir;
#[path = "sandbox_worktree.rs"]
mod worktree;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum FilesystemIsolationMode {
    Off,
    #[default]
    WorkspaceOnly,
    WorkspaceReadOnly,
    AllowList,
}

impl FilesystemIsolationMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::WorkspaceOnly => "workspace-only",
            Self::WorkspaceReadOnly => "workspace-read-only",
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
    /// Set when the launcher could not be trusted (chela#902). chela#910 finding 8:
    /// `execute_bash` turns this into a typed `Err` BEFORE spawning anything; the
    /// `/bin/false` program is only a placeholder for callers that cannot return an error
    /// and must refuse some other way.
    pub refusal: Option<String>,
    /// Pathless notes for the tool result, e.g. that the linked-worktree git grant was made
    /// (chela#285).
    pub notes: Vec<String>,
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
/// `$0` for [`INNER_SCRIPT`] when the launcher runs it directly (no filesystem confinement).
const INNER_ARGV0: &str = "chela-sandbox-inner";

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
/// whatever the OPENING PROCESS's controlling terminal is. Since chela#1307 the `bash` and
/// `monitor_start` launchers call `setsid` (`bash::detach_session`), so the confined child
/// has no controlling terminal at all. The node stays out as defence in depth: a launcher
/// that skipped `setsid` would hand the child the harness's real terminal, and binding
/// the host's `/dev/tty` node would let it write escape sequences to that terminal — the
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
# chela#899 3b.3b: stage the ONE opted-in tmux socket, exactly like an allow-list mount.
# The socket is bound on the HOST side, before pivot_root, from the path the operator
# named; the target is created after pivot_root. Only this file is bound — never the
# whole /tmp/tmux-$UID directory.
if [ -n "$tmux_socket" ]; then
    case "$tmux_socket" in
        /*) ;;
        *) echo "chela: tmux socket rejected, not absolute: $tmux_socket" >&2; exit 1 ;;
    esac
    case "$tmux_socket" in
        *..*) echo "chela: tmux socket rejected, contains '..': $tmux_socket" >&2; exit 1 ;;
    esac
    # S3: re-check at bind time. Validation happened in Rust before the launcher ran; a
    # TOCTOU swap could otherwise make this bind an attacker-chosen file. Still a socket,
    # still not a symlink.
    if [ -L "$tmux_socket" ] || [ ! -S "$tmux_socket" ]; then
        echo "chela: tmux socket is no longer a socket (or is a symlink): $tmux_socket" >&2
        exit 1
    fi
    : > "$newroot/.allow-stage/.tmux"
    mount --bind "$tmux_socket" "$newroot/.allow-stage/.tmux"
fi
# chela#285: the linked worktree's git common dir, read-only. Validated in Rust; re-checked
# here because the checks and this mount are not atomic. Fail closed: no mount, no command.
if [ -n "$git_common" ]; then
    case "$git_common" in
        /*) ;;
        *) echo "chela: git common dir rejected, not absolute" >&2; exit 1 ;;
    esac
    case "$git_common" in
        *"$chela_nl"*) echo "chela: git common dir rejected, contains a newline" >&2; exit 1 ;;
    esac
    if [ "$(cd "$git_common" && pwd -P)" != "$git_common" ] \
        || [ ! -f "$git_common/HEAD" ] || [ -L "$git_common/HEAD" ]; then
        echo "chela: git common dir is no longer a plain git dir, refusing" >&2
        exit 1
    fi
    stage_allowed_mount "$newroot/.allow-stage/git" "$git_common"
fi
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
if [ "$workspace_ro" = 1 ]; then
    mount -o remount,bind,ro "$newroot$workspace"
fi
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
if [ -n "$git_common" ]; then
    mkdir -p "$git_common"
    mount --rbind /.allow-stage/git "$git_common"
    umount -l /.allow-stage/git
    remount_recursive_ro "$git_common"
fi
# chela#899 3b.3b: put the staged tmux socket at its real path. The parent directory is
# created in the new root, then made read-only in a way that keeps the socket reachable:
# bind the directory onto itself and remount that copy read-only, THEN bind the socket
# over the target file. The socket stays connectable; `touch` beside it fails. The
# self-bind is NOT recursive, so it HIDES anything already mounted beneath that
# directory (the workspace, an allow-list mount). That is why validate_tmux_socket
# refuses a socket whose directory is the workspace or one of its parents.
if [ -n "$tmux_socket" ]; then
    __chela_tmux_parent="${tmux_socket%/*}"
    [ -n "$__chela_tmux_parent" ] || {
        echo "chela: tmux socket rejected, no parent directory: $tmux_socket" >&2
        exit 1
    }
    mkdir -p "$__chela_tmux_parent"
    : > "$tmux_socket"
    mount --bind "$__chela_tmux_parent" "$__chela_tmux_parent"
    mount -o remount,bind,ro "$__chela_tmux_parent"
    mount --bind /.allow-stage/.tmux "$tmux_socket"
    umount -l /.allow-stage/.tmux
fi
rm -rf /.allow-stage
# chela#903: everything up to here, and the nested `unshare` below, runs with cwd `/` and the
# launcher's fixed environment. The carried variables (the model's LD_PRELOAD, GCONV_PATH, ...)
# and the workspace cwd are applied only by INNER_SCRIPT, inside the nested namespace, once the
# mounts are locked, immediately before the command's shell.
cd /
__chela_unshare=$(command -v unshare) || {
    echo "chela: unshare is not in the sandbox root" >&2
    exit 1
}
__chela_sh=$(command -v sh) || {
    echo "chela: sh is not in the sandbox root" >&2
    exit 1
}
# Re-exec through a NESTED user+mount namespace. The child runs as mapped root with
# CAP_SYS_ADMIN over its own mount namespace, so without this it can simply undo the work
# above — `mount -o remount,bind,rw /etc/hosts` succeeded in review and wrote through to
# the host file. Entering a nested namespace marks the inherited mounts MNT_LOCKED, after
# which the same remount returns EPERM.
exec "$__chela_unshare" --user --map-root-user --mount "$__chela_sh" -c "$__chela_inner" \
    chela-sandbox-inner "$workspace" "$__chela_program"
"#;

/// chela#902/#903: the last stage, run by `sh` as the first process INSIDE the innermost
/// namespace (after the mounts are locked) and, for the namespace- and network-only launchers,
/// right after `unshare`. `$1` is the workspace, `$2` the model's command.
///
/// Everything before it runs on a cleared environment and cwd `/`. Here the carried variables
/// are exported again (the model's command sees the environment it had), the shell is resolved
/// with the FIXED `PATH` before the command's own is restored, and `cd` into the workspace
/// happens last. Every step is a builtin, so no other program starts with the model's
/// `LD_*` set. A bad name or a failed export fails closed. SO#1603: `bash` when the root has
/// it, else `sh`. No single quote in here: the confinement prelude embeds it as one.
///
/// chela#632: the kernel drops a SIGTERM for the first process of a pid namespace unless it
/// has a handler. So there the shell stays, with one, and runs the command as its child: a
/// cancelled command ends at once, and not after the grace with its next steps run meanwhile.
/// Its exit ends every process of the namespace, so after a SIGTERM it first gives what is left
/// up to 4 s to clean up (the caller's SIGKILL comes after 5). The status is the command's own.
const INNER_SCRIPT: &str = r#"set -euf
__chela_ws="$1"
__chela_program="$2"
__chela_no_login=${CHELA_SANDBOX_NO_LOGIN-}
unset CHELA_SANDBOX_NO_LOGIN
__chela_shell=$(command -v bash 2>/dev/null) || __chela_shell=""
if [ -z "$__chela_shell" ]; then
    echo "chela: bash is not in the sandbox root; this command runs under sh" >&2
    __chela_shell=$(command -v sh) || { echo "chela: sh is not in the sandbox root" >&2; exit 1; }
fi
for __chela_n in ${CHELA_SANDBOX_INNER_NAMES-}; do
    case "$__chela_n" in
        ""|[0-9]*|*[!A-Za-z0-9_]*|__chela_*) echo "chela: bad carried variable name" >&2; exit 1 ;;
    esac
    eval "__chela_v=\${CHELA_INNER_$__chela_n}"
    eval "unset CHELA_INNER_$__chela_n"
    export "$__chela_n=$__chela_v" || {
        echo "chela: could not restore variable $__chela_n" >&2
        exit 1
    }
done
unset CHELA_SANDBOX_INNER_NAMES __chela_v __chela_n
if [ "${CHELA_INNER_PATH+set}" = set ]; then
    PATH="$CHELA_INNER_PATH"
    export PATH
fi
unset CHELA_INNER_PATH
cd "$__chela_ws"
if [ "$__chela_no_login" = 1 ]; then
    case "$__chela_shell" in
        */bash) set -- "$__chela_shell" --noprofile --norc -c ;;
        */zsh) set -- "$__chela_shell" -f -c ;;
        *) set -- /bin/sh -c ;;
    esac
else
    set -- "$__chela_shell" -lc
fi
if [ "$$" = 1 ]; then
    __chela_status=0
    __chela_left=0
    trap "__chela_left=80" TERM
    "$@" "$__chela_program" || __chela_status="$?"
    while [ "$__chela_left" -gt 0 ] && kill -0 -1 2>/dev/null; do
        __chela_left=$((__chela_left - 1))
        sleep 0.05 || break
    done
    exit "$__chela_status"
fi
exec "$@" "$__chela_program"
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
        "set -euf\nnewroot=\"$1\"\nworkspace=\"$2\"\n__chela_program=\"$3\"\nworkspace_ro=\"$4\"\ntmux_socket=\"$5\"\ngit_common=\"$6\"\nshift 6\n\
         __chela_inner='{INNER_SCRIPT}'\n{RECURSIVE_RO_HELPER}\n{MINIMAL_DEV_HELPER}\n{ALLOWLIST_RELOCATE_HELPER}\n\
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
# chela#903 R4: each step announces its STAGE on stdout (a channel the steps' own stderr never
# shares). Only a refusal in the `userns` or `mount` stage is a verdict on the host; a failing
# `setup` step (mkdir) says nothing about it, whatever its error text.
echo STAGE=mount
mount --make-rprivate /
echo STAGE=setup
mkdir -p "$root"
echo STAGE=mount
mount -t tmpfs tmpfs "$root"
# The prelude's last act is a NESTED user+mount namespace (it locks the mounts so the child
# cannot undo them), so the probe has to try that too. A host permitting one level but not
# two would otherwise report confinement available and then fail every single command --
# `filesystem_active: true` with nothing behind it, which is item 2 one level down.
#
# Attempted BEFORE pivot_root, for the same reason this script does not run `umount`
# afterwards: the probe's new root is a bare tmpfs with no /usr, so nothing is executable
# there. Nesting is a property of the namespace, not of which root is mounted.
echo STAGE=userns
unshare --user --map-root-user --mount true
echo STAGE=setup
mkdir -p "$root/.oldroot"
cd "$root"
echo STAGE=mount
pivot_root . .oldroot
"#;

/// `None` when filesystem confinement works on this host, `Some(reason)` when it does not.
///
/// Decided by **attempting it**, not by sniffing the OS or reading
/// `kernel.apparmor_restrict_unprivileged_userns`: an environment check goes stale silently
/// the day the host image changes, a capability probe cannot. chela#910: ONLY a `Supported`
/// result is cached for the process — a refusal is a fact about today's host image, not a
/// permanent property, so every other result is re-checked at most once per
/// [`PROBE_RETHROTTLE`] and is still `Some(reason)` to every caller. At most one probe runs
/// per process at a time (chela#910 single-flight); a caller waiting on another thread's
/// probe is released by [`PROBE_WAIT_BOUND`]. Only ever reached when confinement is actually
/// requested: the `enabled: false` default spawns nothing.
pub(crate) fn confinement_unsupported_reason() -> Option<String> {
    // chela#910 R3: the test seam answers before the cached probe — an installed
    // [`PROBE_SEQUENCE`] entry is served as-is, exactly once, in order.
    #[cfg(test)]
    {
        let mut sequence = PROBE_SEQUENCE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(verdict) = sequence.pop_front() {
            return verdict;
        }
    }
    cached_probe(
        &PROBE_STATE,
        &PROBE_CV,
        probe_confinement,
        PROBE_RETHROTTLE,
        PROBE_WAIT_BOUND,
    )
}

/// chela#910: hoisted from the function so tests can seed the seam without probing.
static PROBE_STATE: Mutex<ProbeState> = Mutex::new(ProbeState {
    supported: false,
    last_inconclusive: None,
    in_flight: false,
});
static PROBE_CV: Condvar = Condvar::new();

/// chela#910 finding 7: the fail-open made VISIBLE. When a tool call asked for filesystem
/// confinement and cannot get it, the run still proceeds unconfined (unchanged product
/// default — changing it is นุด's call, out of scope) unless `CHELA_REQUIRE_CONFINEMENT`
/// parses strict (chela#917: `1`, `true`, `yes`, `on`, or any unrecognized value). This
/// emits one warning per process, plus one whenever the
/// reason CHANGES (the probe is re-checked, so it can), naming the reason. Harness stderr is
/// chela-tools' `warn!` — the crate has no logger.
static UNCONFINED_WARNED: Mutex<Option<String>> = Mutex::new(None);
static UNCONFINED_WARN_COUNT: AtomicUsize = AtomicUsize::new(0);

/// chela#910 T9: the warn count for tests — one warn per reason per process, not per call.
#[cfg(test)]
pub(crate) fn unconfined_warn_count() -> usize {
    UNCONFINED_WARN_COUNT.load(Ordering::SeqCst)
}

/// Why a host without `unshare` (every non-Linux host, chela#1008) cannot confine.
pub(crate) const NO_UNSHARE_REASON: &str =
    "filesystem confinement unavailable (requires Linux with `unshare`)";

/// macOS, a call that asked for no filesystem confinement: nothing is unavailable, the
/// call simply runs unconfined, so the reason must not say "requires Linux".
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(crate) const NOT_REQUESTED_REASON: &str = "filesystem confinement not requested for this call";

/// The reason an unconfined off-Linux call names. macOS names its own cause (the probe
/// verdict) and, when it has none, that confinement was not requested; every other host
/// keeps the fixed "requires Linux" text.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(crate) fn off_linux_unconfined_reason(macos: bool, fallback_reason: Option<&str>) -> &str {
    if macos {
        fallback_reason.unwrap_or(NOT_REQUESTED_REASON)
    } else {
        NO_UNSHARE_REASON
    }
}

/// Why namespace or network isolation (`what`) is unavailable. Only Linux has `unshare`,
/// so macOS must not be told to install it.
fn isolation_unavailable_reason(what: &str, macos: bool) -> String {
    if macos {
        format!("{what} isolation unavailable (not supported on macOS)")
    } else {
        format!("{what} isolation unavailable (requires Linux with `unshare`)")
    }
}

pub(crate) fn warn_unconfined(reason: &str) {
    let mut seen = UNCONFINED_WARNED.lock().unwrap_or_else(|e| e.into_inner());
    if seen.as_deref() == Some(reason) {
        return; // already said for this reason in this process
    }
    // chela#910 R2 review (sfh): the verdict is recorded BEFORE the write, and the write
    // itself cannot panic. `eprintln!` panics when stderr is gone — a closed pipe under a
    // harness would take the whole tool call down with the warning — and recording only
    // after a successful write would re-warn on every later call. The write was ATTEMPTED,
    // which is all the per-process contract promises.
    *seen = Some(reason.to_string());
    UNCONFINED_WARN_COUNT.fetch_add(1, Ordering::SeqCst);
    let _ = std::io::Write::write_fmt(
        &mut chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
        format_args!(
            "chela: WARNING tool call running WITHOUT filesystem confinement: {reason} \
             (set CHELA_REQUIRE_CONFINEMENT to 1, true, yes or on to refuse instead)\n"
        ),
    );
}

/// The parsed `CHELA_REQUIRE_CONFINEMENT` switch (chela#917). The old comparison accepted
/// only the exact string `"1"`; everything else — `true`, `TRUE `, a typo — silently
/// failed open, so an operator who meant to refuse got unconfined runs. Set-but-unrecognized
/// now FAILS CLOSED: an operator flipping this switch wants strictness, so a spelling the
/// parser does not know refuses too, naming the value.
pub(crate) enum RequireConfinement {
    /// Unset, or an explicit false spelling: unconfined runs proceed.
    Off,
    /// An accepted truthy spelling: unconfined runs refuse.
    Require,
    /// Set to something the parser does not know (non-UTF-8 included): refuse, and name
    /// the value so the typo is fixable. It is a user switch, not a secret.
    Unrecognized(String),
}

/// chela#43 P4-c3 (#196 fix round 2): whether `CHELA_REQUIRE_CONFINEMENT` asks for
/// confinement — the ONE canonical switch (`require_confinement`, ASCII-only trim, an
/// unrecognized or non-UTF-8 value fails closed), shared by bash's unconfined-run gate
/// and the supervisor's foreign-child gate so the two can never diverge.
#[must_use]
pub fn confinement_required_by_env() -> bool {
    !matches!(require_confinement(), RequireConfinement::Off)
}

pub(crate) fn require_confinement() -> RequireConfinement {
    let Some(raw) = std::env::var_os("CHELA_REQUIRE_CONFINEMENT") else {
        return RequireConfinement::Off;
    };
    let Some(value) = raw.to_str() else {
        return RequireConfinement::Unrecognized(debug_escape_env_value(&raw));
    };
    match value
        .trim_matches(|c: char| c.is_ascii_whitespace())
        .to_ascii_lowercase()
        .as_str()
    {
        "1" | "true" | "yes" | "on" => RequireConfinement::Require,
        "0" | "false" | "no" | "off" => RequireConfinement::Off,
        _ => RequireConfinement::Unrecognized(debug_escape_env_value(&raw)),
    }
}

/// Debug-escape an env value for a refusal message, truncated to 32 characters so a
/// corrupted value cannot flood the error text.
fn debug_escape_env_value(value: &std::ffi::OsStr) -> String {
    let truncated: String = value.to_string_lossy().chars().take(32).collect();
    format!("{truncated:?}")
}

/// chela#910 R3: test-only verdict SEQUENCE, consumed front-first by
/// [`confinement_unsupported_reason`] BEFORE the cached probe. Serves exactly the
/// double-resolve shape the R2 security finding described: first read `Some(reason)`,
/// second read `None`. Empty queue (the normal case) falls through to real probe state.
#[cfg(test)]
static PROBE_SEQUENCE: Mutex<std::collections::VecDeque<Option<String>>> =
    Mutex::new(std::collections::VecDeque::new());

/// chela#910 R3: installs a [`PROBE_SEQUENCE`] and uninstalls it on Drop — including on
/// a panic unwinding through the test — so a failing test cannot leak queued verdicts
/// into later ones (the R2 review flagged `with_forced_launcher_refusal` for exactly this
/// missing unwind reset; not repeated here).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // only Linux-gated tests use it (chela#1008)
#[cfg(test)]
pub(crate) struct ProbeSequenceGuard {
    prior: std::collections::VecDeque<Option<String>>,
}

#[cfg(test)]
impl Drop for ProbeSequenceGuard {
    fn drop(&mut self) {
        let mut sequence = PROBE_SEQUENCE.lock().unwrap_or_else(|e| e.into_inner());
        *sequence = std::mem::take(&mut self.prior);
    }
}

/// chela#910 R3: queue a fixed sequence of probe verdicts for tests. See
/// [`PROBE_SEQUENCE`]; restore by dropping the guard.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // only Linux-gated tests use it (chela#1008)
#[cfg(test)]
pub(crate) fn force_probe_sequence(verdicts: Vec<Option<String>>) -> ProbeSequenceGuard {
    let mut sequence = PROBE_SEQUENCE.lock().unwrap_or_else(|e| e.into_inner());
    ProbeSequenceGuard {
        prior: std::mem::replace(&mut *sequence, verdicts.into()),
    }
}

/// chela#910 T9/T10: what [`force_probe_reason`] found before seeding. `Virgin` is a
/// fresh, never-probed state, distinct from `Supported` — `Option<String>` could not say
/// them apart, and restoring a virgin state as `None` would fabricate a `Supported`
/// verdict no probe ever produced (chela#910 R1 review).
#[cfg(test)]
#[derive(Clone)]
pub(crate) enum PriorProbe {
    Supported,
    Reason(String),
    Virgin,
}

/// chela#910 T9: seed the probe seam with a non-`Supported` reason so
/// [`confinement_unsupported_reason`] reports it without probing (or a `Supported` verdict
/// with `None`). Returns the previous state; restore it with [`restore_probe`], which
/// round-trips all three priors exactly.
#[cfg(test)]
pub(crate) fn force_probe_reason(reason: Option<&str>) -> PriorProbe {
    let mut seen = PROBE_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let previous = if seen.supported {
        PriorProbe::Supported
    } else {
        seen.last_inconclusive
            .take()
            .map(|(_, r)| PriorProbe::Reason(r))
            .unwrap_or(PriorProbe::Virgin)
    };
    seen.supported = reason.is_none();
    seen.last_inconclusive = reason.map(|r| (Instant::now(), r.to_string()));
    seen.in_flight = false; // a seed must never wedge the single-flight flag
    previous
}

/// chela#1178 T4 PR-2: the verdict [`force_probe_reason`] seeded into the shared state, so the
/// macOS backend honours the same test seam as the Linux probe. `None` when nothing was seeded.
#[cfg(test)]
pub(crate) fn seeded_probe_reason() -> Option<Option<String>> {
    let seen = PROBE_STATE.lock().unwrap_or_else(|e| e.into_inner());
    if seen.supported {
        Some(None)
    } else {
        seen.last_inconclusive
            .as_ref()
            .map(|(_, reason)| Some(reason.clone()))
    }
}

/// chela#910 R1 review: restore a prior returned by [`force_probe_reason`] exactly —
/// `Virgin` restores as virgin, not as a fabricated `Supported`.
#[cfg(test)]
pub(crate) fn restore_probe(prior: PriorProbe) {
    let mut seen = PROBE_STATE.lock().unwrap_or_else(|e| e.into_inner());
    match prior {
        PriorProbe::Supported => {
            seen.supported = true;
            seen.last_inconclusive = None;
        }
        PriorProbe::Reason(reason) => {
            seen.supported = false;
            seen.last_inconclusive = Some((Instant::now(), reason));
        }
        PriorProbe::Virgin => {
            seen.supported = false;
            seen.last_inconclusive = None;
        }
    }
    seen.in_flight = false;
}

/// Re-probe a non-`Supported` result at most this often.
const PROBE_RETHROTTLE: Duration = Duration::from_secs(30);

/// The longest a caller WAITS for another thread's in-flight probe (chela#910): the
/// probe's own wall-clock bound plus the kill, BOTH sequential drain deadlines (stdout
/// then stderr, each with its own [`PROBE_DRAIN_DEADLINE`]) and the reap deadline, plus
/// slack — the invariant is a waiter's guarantee: no waiter blocks longer than this, and
/// one released at the bound gets "still running", never a hang. (The prober itself can
/// additionally block on unbounded probe-dir filesystem calls; the bound does not scope
/// those — chela#910 R1 review.)
const PROBE_WAIT_BOUND: Duration = Duration::from_secs(
    PROBE_TIMEOUT.as_secs()
        + 2 * PROBE_DRAIN_DEADLINE.as_secs()
        + PROBE_REAP_DEADLINE.as_secs()
        + 1,
);

struct ProbeState {
    /// `true` only after a `Supported` probe: kept for the process (chela#910 — nothing
    /// else is settled; a refusal is re-checked per [`PROBE_RETHROTTLE`]).
    supported: bool,
    /// The last non-`Supported` reason and when it was seen: reported, never settled.
    last_inconclusive: Option<(Instant, String)>,
    /// chela#910 single-flight: one probe per process at a time; concurrent callers wait on
    /// [`PROBE_CV`] and read whatever the prober stored.
    in_flight: bool,
}

/// chela#903/chela#910: the cache + single-flight decision, apart from the probe so it can
/// be tested. The lock is never held across the probe (a wedged probe must not stall every
/// other caller); `in_flight` plus the condvar make concurrent first callers run ONE probe
/// and share its result, and only the prober writes the result, so there is no overwrite
/// race. A non-`Supported` result is still `Some(reason)` to every caller, so a run that
/// requires confinement ([`CHELA_REQUIRE_CONFINEMENT`]) refuses on it.
fn cached_probe(
    state: &Mutex<ProbeState>,
    cv: &Condvar,
    probe: impl FnOnce() -> ProbeResult,
    throttle: Duration,
    wait_bound: Duration,
) -> Option<String> {
    fn throttled(seen: &ProbeState, throttle: Duration) -> Option<String> {
        if seen.supported {
            return None;
        }
        seen.last_inconclusive
            .as_ref()
            .filter(|(at, _)| at.elapsed() < throttle)
            .map(|(_, reason)| reason.clone())
    }

    let mut seen = state.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(reason) = throttled(&seen, throttle) {
        return Some(reason);
    }
    if seen.supported {
        return None;
    }
    if seen.in_flight {
        // Another thread is probing: wait for it, bounded. A wedged prober releases this
        // caller at `wait_bound` with "still running" — the caller never blocks longer than
        // the probe's whole bound.
        let (guard, _timed_out) = cv
            .wait_timeout_while(seen, wait_bound, |s| s.in_flight)
            .unwrap_or_else(|e| e.into_inner());
        seen = guard;
        if !seen.in_flight {
            // The prober stored its result: read it.
            if seen.supported {
                return None;
            }
            if let Some((_, reason)) = seen.last_inconclusive.as_ref() {
                return Some(reason.clone());
            }
            // No verdict was ever stored: the prober panicked (the drop guard cleared
            // `in_flight` without a result). An unanswered probe fails closed — `None`
            // here would read as `Supported` downstream (chela#910 R1 review).
            return Some("filesystem confinement probe did not complete (will retry)".to_string());
        }
        return Some("filesystem confinement probe still running (will retry)".to_string());
    }
    seen.in_flight = true;
    drop(seen);

    // A panicking probe must not leave `in_flight` set for the rest of the process: the
    // guard clears and notifies on unwind too — and it STORES a fail-closed verdict first,
    // so a parked waiter (or the next caller) reads `Some(reason)`, never a `None` that
    // downstream would read as `Supported` (chela#910 R1 review). The waiter-side read in
    // the wake path is the same contract's second layer.
    struct InFlight<'a> {
        state: &'a Mutex<ProbeState>,
        cv: &'a Condvar,
        stored: std::cell::Cell<bool>,
    }
    impl Drop for InFlight<'_> {
        fn drop(&mut self) {
            let mut seen = self.state.lock().unwrap_or_else(|e| e.into_inner());
            seen.in_flight = false;
            if !self.stored.get() {
                seen.last_inconclusive = Some((
                    Instant::now(),
                    "filesystem confinement probe did not complete (internal error)".to_string(),
                ));
            }
            self.cv.notify_all();
        }
    }
    let _guard = InFlight {
        state,
        cv,
        stored: std::cell::Cell::new(false),
    };

    let result = probe();
    let reason = result.reason();
    let mut seen = state.lock().unwrap_or_else(|e| e.into_inner());
    if result.is_cacheable() {
        seen.supported = true;
        seen.last_inconclusive = None;
    } else {
        seen.last_inconclusive = reason.clone().map(|r| (Instant::now(), r));
    }
    _guard.stored.set(true);
    reason
}

/// What the capability probe found.
#[derive(Debug, PartialEq, Eq)]
enum ProbeResult {
    Supported,
    /// The host refused (not Linux, or the kernel/LSM said no at a kernel stage). chela#910:
    /// NOT cached — a refusal is re-checked at most every [`PROBE_RETHROTTLE`] like every
    /// other non-`Supported` result; it only decides the message wording.
    Refused(String),
    /// The probe could not settle it: not cached; re-probed at most once per
    /// [`PROBE_RETHROTTLE`].
    Inconclusive(String),
}

impl ProbeResult {
    /// `Some(reason)` for anything but `Supported`: an inconclusive probe is still "not
    /// confined" to the caller, so a run that requires confinement refuses on it.
    fn reason(&self) -> Option<String> {
        match self {
            Self::Supported => None,
            Self::Refused(r) | Self::Inconclusive(r) => Some(r.clone()),
        }
    }

    /// chela#910: only `Supported` is a fact worth keeping for the process.
    fn is_cacheable(&self) -> bool {
        matches!(self, Self::Supported)
    }
}

/// A non-zero probe exit, judged by WHICH STAGE failed (the script's own `STAGE=` tag on
/// stdout), never by error text alone. chela#910: the classification decides only the
/// MESSAGE WORDING — nothing is cached on it (a stage-tag mis-attribution changes a
/// sentence, not a verdict). A `userns`/`mount` stage with EPERM/EACCES/AppArmor on stderr
/// is worded as a host denial naming the stage and the re-check interval; everything else —
/// a `setup` stage (mkdir), a missing or unknown tag (including the outer `unshare`
/// refusing to start the script), a signal (no exit code) or any other text — keeps the
/// "could not be determined (will retry)" wording. Both are re-checked at most every
/// [`PROBE_RETHROTTLE`].
fn classify_probe_exit(code: Option<i32>, stdout: &str, stderr: &str) -> ProbeResult {
    let undecided = format!(
        "filesystem confinement could not be determined (will retry): {}",
        last_line(stderr)
    );
    if code.is_none() {
        return ProbeResult::Inconclusive(undecided);
    }
    let stage = stdout
        .lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix("STAGE="));
    // chela#1178 T4 PR-2: the macOS probe tags a leak it proved (a read or write outside the
    // workspace was allowed). That is a definitive refusal, never "will retry". No Linux probe
    // script prints this tag, so the Linux path is unchanged.
    if stage == Some("confine") {
        return ProbeResult::Refused(format!(
            "filesystem confinement did not hold (re-checked every {}s): {}",
            PROBE_RETHROTTLE.as_secs(),
            last_line(stderr)
        ));
    }
    let kernel_stage = matches!(stage, Some("userns") | Some("mount"));
    let lower = stderr.to_ascii_lowercase();
    let denied = ["operation not permitted", "permission denied", "apparmor"]
        .iter()
        .any(|m| lower.contains(m));
    if kernel_stage && denied {
        ProbeResult::Refused(format!(
            "filesystem confinement denied by the host at stage {} (re-checked every {}s): {}",
            stage.unwrap_or("unknown"),
            PROBE_RETHROTTLE.as_secs(),
            last_line(stderr)
        ))
    } else {
        ProbeResult::Inconclusive(undecided)
    }
}

/// The probe's `Command`, built on [`host_command`] like every host-side spawn.
fn probe_command(unshare: &Path, sh: &Path, probe_root: &Path) -> Command {
    let mut command = host_command(unshare);
    command.args(namespace_flags(false)).args([
        &sh.display().to_string(),
        "-c",
        CONFINEMENT_PROBE_SCRIPT,
        "chela-sandbox-probe",
        &probe_root.display().to_string(),
    ]);
    command
}

fn probe_confinement() -> ProbeResult {
    if !cfg!(target_os = "linux") {
        return ProbeResult::Refused("filesystem confinement requires Linux".to_string());
    }
    let (unshare, sh) = match (
        trust_check("unshare", &TRUSTED_BIN_DIRS, None),
        trust_check("sh", &TRUSTED_BIN_DIRS, None),
    ) {
        (Ok(unshare), Ok(sh)) => (unshare, sh),
        (Err(e), _) | (_, Err(e)) => {
            let message = format!(
                "filesystem confinement requires a trusted launcher: {}",
                e.message
            );
            return if e.unchecked {
                ProbeResult::Inconclusive(message)
            } else {
                ProbeResult::Refused(message)
            };
        }
    };

    // Outside any workspace: the probe mounts things, so it gets a scratch dir of its own.
    // chela#910: `<pid>-<n>` — two probes in one process never share a dir, and it is
    // CREATED with `create_dir` (not `create_dir_all`): an existing path is a START
    // failure (the probe never runs in, or cleans up, a dir it did not itself create).
    probe_confinement_at(&unshare, &sh, next_probe_dir())
}

/// chela#910 T6 seam: the probe against a caller-chosen dir, so a test can hand it a dir
/// that already exists and prove the start REFUSES rather than reusing it — the monotonic
/// counter means an outside caller cannot otherwise know the next allocation.
fn probe_confinement_at(unshare: &Path, sh: &Path, probe_root: std::path::PathBuf) -> ProbeResult {
    if let Err(error) = std::fs::create_dir(&probe_root) {
        return ProbeResult::Inconclusive(format!(
            "filesystem confinement probe could not start: {error}"
        ));
    }

    let outcome = run_probe(probe_command(unshare, sh, &probe_root), PROBE_TIMEOUT);
    let _ = std::fs::remove_dir_all(&probe_root);
    outcome
}

/// chela#910: a fresh, unique scratch dir per probe attempt in this process.
fn next_probe_dir() -> std::path::PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    env::temp_dir().join(format!(
        "chela-confine-probe-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Wall-clock bound on the capability probe.
///
/// It would be absurd to fix `bash`'s unbounded wait (chela#31 item 3) and then add a new
/// unbounded wait in the security check for it. A wedged `unshare` or mount syscall must
/// make confinement report unavailable, not hang the harness on its first tool call.
const PROBE_TIMEOUT: Duration = Duration::from_secs(20);

/// Run the probe in its OWN process group and bound it by `limit`.
fn run_probe(command: Command, limit: Duration) -> ProbeResult {
    run_probe_if(
        chela_policy::process_registry::process_tree_supervision_supported(),
        command,
        limit,
    )
}

#[cfg(test)]
thread_local! {
    /// Counts real probe spawns on this thread, so a test shows a refusal spawned nothing.
    static PROBE_SPAWNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// chela#1178 T4: refuses before the spawn when the OS cannot supervise the process tree,
/// so no probe runs outside the group kill that bounds it. The result is `Inconclusive`,
/// which reports confinement unavailable. `supported` is a parameter so a test can drive
/// the refusal on Linux.
fn run_probe_if(supported: bool, mut command: Command, limit: Duration) -> ProbeResult {
    if !supported {
        return ProbeResult::Inconclusive(
            "filesystem confinement probe not started: process-tree supervision is unsupported on this OS"
                .to_string(),
        );
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let spawn = match chela_policy::process_registry::begin_group_spawn() {
        Ok(spawn) => spawn,
        Err(e) => return ProbeResult::Inconclusive(e.to_string()),
    };
    #[cfg(test)]
    PROBE_SPAWNS.with(|n| n.set(n.get() + 1));
    match command.spawn() {
        Ok(mut child) => {
            let tracked = chela_providers::process_group::track_std_child(&mut child, spawn);
            match tracked {
                Ok(_group) => wait_bounded(child, limit),
                Err(error) => ProbeResult::Inconclusive(format!(
                    "filesystem confinement probe not started: {error}"
                )),
            }
        }
        Err(error) => {
            ProbeResult::Inconclusive(format!("filesystem confinement probe failed: {error}"))
        }
    }
}

/// `Supported` if the child exited 0 within `limit`; otherwise why not. Always reaped, or
/// handed to a detached reaper (chela#910). On a timeout the WHOLE group is killed (the
/// nested `unshare` holds the pipes too), then the pipes are read with a byte cap and a
/// deadline, so a wedged mount syscall can neither hang the first tool call nor leave a
/// process behind on this thread.
fn wait_bounded(mut child: std::process::Child, limit: Duration) -> ProbeResult {
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return ProbeResult::Supported;
                }
                let (stdout, stderr) = drain_output(child.stdout.take(), child.stderr.take());
                return classify_probe_exit(status.code(), &stdout, &stderr);
            }
            Ok(None) if Instant::now() >= deadline => {
                let (_, stderr) = kill_probe_group(child);
                return ProbeResult::Inconclusive(format!(
                    "filesystem confinement probe timed out after {}s{}",
                    limit.as_secs_f32().round(),
                    diagnostic(&stderr)
                ));
            }
            Ok(None) => std::thread::sleep(PROBE_POLL_INTERVAL),
            Err(error) => {
                let (_, stderr) = kill_probe_group(child);
                return ProbeResult::Inconclusive(format!(
                    "filesystem confinement probe failed: {error}{}",
                    diagnostic(&stderr)
                ));
            }
        }
    }
}

const PROBE_POLL_INTERVAL: Duration = Duration::from_millis(20);
/// The most the probe's output is read for, and how long the read may take once the group is
/// dead (a pipe still held by something outside the group must not block the caller).
const PROBE_OUTPUT_CAP: u64 = 8 * 1024;
const PROBE_DRAIN_DEADLINE: Duration = Duration::from_secs(2);
/// chela#910: how long a killed probe child is given to be reaped before it is handed to a
/// detached reaper thread. A D-state child then costs one parked thread and a warning, not
/// a hung first tool call.
const PROBE_REAP_DEADLINE: Duration = Duration::from_secs(2);

/// chela#910 seam: bounded reap apart from the child type, so a fake that never exits can
/// prove the bound without a real D-state process.
trait Reap {
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>>;
}

impl Reap for std::process::Child {
    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        std::process::Child::try_wait(self)
    }
}

/// Poll for reapability until `deadline`; `false` when the child never was. A wait error
/// counts as NOT reaped (chela#910 R1 review): it is logged here, and the caller's
/// not-reaped path — the pid warning plus the detached reaper — takes the child, so an
/// unexpected errno can neither zombie it silently nor skip the leak mitigation.
fn reap_bounded(reap: &mut impl Reap, deadline: Duration) -> bool {
    let deadline = Instant::now() + deadline;
    loop {
        match reap.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if Instant::now() >= deadline => return false,
            Ok(None) => std::thread::sleep(PROBE_POLL_INTERVAL),
            Err(error) => {
                // Non-panicking write: a broken stderr must not turn a log line into a
                // panic on exactly the degraded-host paths this code exists for.
                let _ = std::io::Write::write_fmt(
                    &mut chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                    format_args!(
                        "chela: WARNING probe reap poll errored ({error}); \
                         the detached reaper takes the child"
                    ),
                );
                return false;
            }
        }
    }
}

/// Kill the probe's whole group, take its pipes, and reap bounded. chela#910: an unbounded
/// `wait()` here could hang the caller on a D-state child — after [`PROBE_REAP_DEADLINE`]
/// the still-unreaped `Child` moves into a detached reaper thread (named in a warning, no
/// silent leak) and the caller returns with its already-`Inconclusive` result. Takes
/// ownership: on that path there is nothing left for the caller to wait on.
fn kill_probe_group(mut child: std::process::Child) -> (String, String) {
    // SAFETY: `kill(2)` with the child's own group (`process_group(0)` made it equal to the
    // pid) and SIGKILL; failure is expected when the group is already gone.
    #[cfg(unix)]
    unsafe {
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    let _ = child.kill();
    // The pipes come out BEFORE any move, so `drain_output` still reads them either way.
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    if !reap_bounded(&mut child, PROBE_REAP_DEADLINE) {
        let pid = child.id();
        // The reaper is spawned BEFORE the warning (chela#910 R1 review): the warning
        // write below is non-panicking, but even a panic between here and the write must
        // not cancel the leak mitigation — the thread holds the child either way.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        let _ = std::io::Write::write_fmt(
            &mut chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
            format_args!(
                "chela: WARNING probe child {pid} was not reaped within {PROBE_REAP_DEADLINE:?}; \
                 a detached reaper thread will collect it"
            ),
        );
    }
    drain_output(stdout, stderr)
}

/// stdout and stderr, each capped and read on a thread that is given a deadline.
/// chela#910: takes the two pipes (they leave the child before any move), not `&mut Child`.
fn drain_output(
    stdout: Option<impl Read + Send + 'static>,
    stderr: Option<impl Read + Send + 'static>,
) -> (String, String) {
    fn read_capped(pipe: Option<impl Read + Send + 'static>) -> String {
        let Some(pipe) = pipe else {
            return String::new();
        };
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.take(PROBE_OUTPUT_CAP).read_to_end(&mut bytes);
            let _ = tx.send(String::from_utf8_lossy(&bytes).into_owned());
        });
        rx.recv_timeout(PROBE_DRAIN_DEADLINE).unwrap_or_default()
    }
    (read_capped(stdout), read_capped(stderr))
}

/// What the probe wrote, for appending to an error; empty when there is nothing to say.
fn diagnostic(stderr: &str) -> String {
    if stderr.trim().is_empty() {
        String::new()
    } else {
        format!(" ({})", last_line(stderr))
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

#[allow(clippy::too_many_arguments)]
fn confinement_argv(
    sh: &Path,
    newroot: &Path,
    workspace: &Path,
    mounts: &[String],
    command: &str,
    workspace_read_only: bool,
    tmux_socket: Option<&str>,
    git_common: Option<&str>,
) -> Vec<String> {
    let mut argv = vec![
        sh.display().to_string(),
        "-c".to_string(),
        confinement_prelude(),
        CONFINEMENT_ARGV0.to_string(),
        newroot.display().to_string(),
        workspace.display().to_string(),
        command.to_string(),
        u8::from(workspace_read_only).to_string(),
        // chela#899 3b.3b: `$5` in the prelude. Empty when no tmux grant; it is shifted
        // off before the allow-list mounts are read, so an empty entry is never a mount.
        tmux_socket.unwrap_or("").to_string(),
        // chela#285: `$6`, the linked worktree's canonical git common dir, empty when there is
        // no grant. Shifted off with `$5` before the allow-list mounts are read.
        git_common.unwrap_or("").to_string(),
    ];
    // One argv entry per mount, so an entry can contain `:` and cannot glob. The previous
    // `:`-joined string was split with an unquoted expansion, which did both.
    argv.extend(mounts.iter().cloned());
    argv
}

impl SandboxConfig {
    pub(crate) fn from_preset(preset: Option<chela_kernel::config::SandboxPreset>) -> Self {
        use chela_kernel::config::SandboxPreset;
        let mode = match preset {
            Some(SandboxPreset::ReadOnly) => FilesystemIsolationMode::WorkspaceReadOnly,
            Some(SandboxPreset::WorkspaceWrite) => FilesystemIsolationMode::WorkspaceOnly,
            _ => return Self::default(),
        };
        Self {
            enabled: Some(true),
            filesystem_mode: Some(mode),
            ..Self::default()
        }
    }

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
/// chela#910: `pub(crate)` — `execute_bash` re-reads this exact decision to make the
/// fail-open visible (warn) and to refuse under a requiring `CHELA_REQUIRE_CONFINEMENT`
/// value (see [`require_confinement`]).
pub(crate) fn resolve_filesystem_confinement(
    request: &SandboxRequest,
    namespace_supported: bool,
) -> (bool, Option<String>) {
    if !request.enabled || request.filesystem_mode == FilesystemIsolationMode::Off {
        return (false, None);
    }
    if !namespace_supported {
        return (false, Some(NO_UNSHARE_REASON.to_string()));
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
    // chela#902: the trust error is reported, not flattened into "requires unshare". `sh`
    // is checked here too, so the status and `build_launcher` cannot disagree about it.
    let launcher_trust = if cfg!(target_os = "linux") {
        trusted_binary("unshare", &TRUSTED_BIN_DIRS, Some(cwd))
            .and_then(|_| trusted_binary("sh", &TRUSTED_BIN_DIRS, Some(cwd)))
            .map(|_| ())
    } else {
        Err("not Linux".to_string())
    };
    let namespace_supported = launcher_trust.is_ok();
    let network_supported = namespace_supported;
    let mut fallback_reasons = Vec::new();
    if let (true, Err(why)) = (cfg!(target_os = "linux"), &launcher_trust) {
        fallback_reasons.push(format!("confinement launcher not trusted: {why}"));
    }

    // chela#31 item 2: `filesystem_active` may only be true when the command that gets built
    // actually restricts the filesystem. Requesting it is not enough — the host has to be
    // able to do it, which is settled by probing, and the probe only runs when it is asked
    // for. The launcher below emits the confinement prelude on exactly this condition, and
    // `couples_filesystem_active_to_the_built_command` pins the two together.
    let (filesystem_active, confinement_reason) = if cfg!(target_os = "macos") {
        macos::resolve(request)
    } else {
        resolve_filesystem_confinement(request, namespace_supported)
    };
    // The trust error above already says why; the generic "requires unshare" line after it
    // contradicted it (a trusted-launcher failure is not a missing `unshare`).
    if let Some(reason) = confinement_reason {
        // Pushed unless the trust error above already explains it (that error exists only on
        // Linux, so elsewhere the reason is the only explanation and must not be dropped).
        if !(cfg!(target_os = "linux") && launcher_trust.is_err()) {
            fallback_reasons.push(reason);
        }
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

    let trust_reported = cfg!(target_os = "linux") && launcher_trust.is_err();
    if request.enabled && request.namespace_restrictions && !namespace_supported && !trust_reported
    {
        fallback_reasons.push(isolation_unavailable_reason(
            "namespace",
            cfg!(target_os = "macos"),
        ));
    }
    if request.enabled && request.network_isolation && !network_supported && !trust_reported {
        fallback_reasons.push(isolation_unavailable_reason(
            "network",
            cfg!(target_os = "macos"),
        ));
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

/// chela#899 PR-3b.3b: validate the ONE tmux socket bound into confined Bash.
///
/// Returns the canonical path to bind, or a refusal. Refused: a relative, missing or
/// empty path; a symlink; anything that is not a unix socket; a socket inside the
/// workspace (relocating it would create real directories in the host workspace); and
/// the agent's OWN tmux server — same canonical path or same device+inode as the socket
/// named by `$TMUX` (the part before the first comma). `tmux` is passed in rather than
/// read here so a test can supply it without mutating the process environment.
///
/// Off Linux this refuses in the same shape as the gh-token-file grant: the tmux bind
/// is a Linux filesystem-confinement feature, and macOS Seatbelt has no equivalent.
#[cfg(target_os = "linux")]
pub fn validate_tmux_socket(path: &str, tmux: Option<&str>, cwd: &Path) -> Result<String, String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let invalid = |reason: String| format!("sandbox.tmux: {reason}");
    if path.is_empty() {
        return Err(invalid("socket path must not be empty".to_string()));
    }
    let raw = Path::new(path);
    if !raw.is_absolute() {
        return Err(invalid(format!("expected an absolute path: {path}")));
    }
    // `$tmux_socket` is re-created in the prelude with `mkdir -p "${path%/*}"`, which is
    // empty for a socket directly under `/`; a `mount --bind` of `/` would be catastrophic,
    // so a parentless path is refused here (and the prelude refuses it again). The check
    // runs on the raw path AND on the resolved parent: `/tmp/up/sock` with `up -> /` is the
    // canonical `/sock` the prelude would receive, so it must fail here, at startup, rather
    // than at every launch.
    let directly_under_root = |p: &Path| p.parent().is_none_or(|parent| parent == Path::new("/"));
    let resolved_parent = raw.parent().and_then(|parent| parent.canonicalize().ok());
    if directly_under_root(raw) || resolved_parent.as_deref() == Some(Path::new("/")) {
        return Err(invalid(format!(
            "must live inside a directory, not directly under /: {path}"
        )));
    }
    let meta = std::fs::symlink_metadata(raw)
        .map_err(|error| invalid(format!("cannot stat {path}: {error}")))?;
    if meta.file_type().is_symlink() {
        return Err(invalid(format!("must not be a symlink: {path}")));
    }
    if !meta.file_type().is_socket() {
        return Err(invalid(format!("not a unix socket: {path}")));
    }
    let canonical = raw
        .canonicalize()
        .map_err(|error| invalid(format!("cannot resolve {path}: {error}")))?;
    if directly_under_root(&canonical) {
        return Err(invalid(format!(
            "must live inside a directory, not directly under / (resolves to {}): {path}",
            canonical.display()
        )));
    }
    // A socket inside the workspace is already visible through the workspace bind, and
    // the prelude's `mkdir -p` on its parent would write real directories into the host
    // workspace after pivot_root. Refuse it.
    let cwd = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    if cwd != Path::new("/") && canonical.starts_with(&cwd) {
        return Err(invalid(format!(
            "socket {path} is inside the workspace; move it out"
        )));
    }
    // S2: the socket's DIRECTORY must not be the workspace or one of its parents. The
    // prelude makes that directory read-only inside the new root; if it also contained the
    // workspace it would shadow the workspace mount, and its `mkdir -p` would create real
    // directories in the host workspace after pivot_root. Refuse the overlap outright.
    if let Some(dir) = canonical.parent() {
        let dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
        if dir == cwd || cwd.starts_with(&dir) {
            return Err(invalid(format!(
                "socket {path} lives in a directory that contains the workspace; move it elsewhere"
            )));
        }
    }
    if let Some(tmux) = tmux {
        let own = tmux.split(',').next().unwrap_or("").trim();
        if !own.is_empty() {
            let own_path = Path::new(own);
            let own_canonical = own_path.canonicalize().ok();
            let same_path = own_path == raw
                || own_path == canonical.as_path()
                || own_canonical.as_deref() == Some(canonical.as_path());
            let same_inode = std::fs::metadata(own_path)
                .is_ok_and(|own_meta| own_meta.dev() == meta.dev() && own_meta.ino() == meta.ino());
            if same_path || same_inode {
                return Err(invalid(format!(
                    "refusing this agent's own tmux server at {own} — run workers on a \
                     separate server (tmux -L <name>)"
                )));
            }
        }
    }
    Ok(canonical.display().to_string())
}

#[cfg(not(target_os = "linux"))]
pub fn validate_tmux_socket(
    _path: &str,
    _tmux: Option<&str>,
    _cwd: &Path,
) -> Result<String, String> {
    Err("sandbox.tmux: unsupported on this OS".to_string())
}

#[must_use]
pub fn build_linux_sandbox_command(
    command: &str,
    cwd: &Path,
    status: &SandboxStatus,
    tmux_socket: Option<&str>,
) -> Option<LinuxSandboxCommand> {
    let home = env::var_os("HOME").map(PathBuf::from);
    build_launcher(
        command,
        cwd,
        status,
        &TRUSTED_BIN_DIRS,
        tmux_socket,
        home.as_deref(),
    )
}

/// chela#1178 T4 PR-2: the one launcher the tools build. Linux calls the function above
/// unchanged, macOS the Seatbelt backend; any other OS has none.
#[must_use]
pub fn build_os_sandbox_command(
    command: &str,
    cwd: &Path,
    status: &SandboxStatus,
    tmux_socket: Option<&str>,
) -> Option<LinuxSandboxCommand> {
    if cfg!(target_os = "macos") {
        macos::build(command, cwd, status)
    } else {
        build_linux_sandbox_command(command, cwd, status, tmux_socket)
    }
}

/// Directories the launcher's binaries come from, never `$PATH` (chela#900): a confined
/// command can write a workspace `PATH` entry, and the next call would run it on the host.
const TRUSTED_BIN_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
const TRUSTED_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// `name` from the first of `dirs` holding a root-owned, non-group/other-writable regular
/// executable that does not resolve into `workspace`. `Err` is fail-closed: no `$PATH` fallback.
pub(crate) fn trusted_binary(
    name: &str,
    dirs: &[&str],
    workspace: Option<&Path>,
) -> Result<PathBuf, String> {
    trust_check(name, dirs, workspace).map_err(|e| e.message)
}

/// [`trusted_binary`], but returns the canonical file that was trust-checked, not
/// the `dir/name` path that resolves to it. Execute THIS, never the unresolved path: a
/// symlink swapped after the check would otherwise be followed on exec (chela#237).
#[cfg(unix)]
pub(crate) fn trusted_binary_resolved(
    name: &str,
    dirs: &[&str],
    workspace: Option<&Path>,
) -> Result<PathBuf, String> {
    trust_check_resolved(name, dirs, workspace)
        .map(|(_, real)| real)
        .map_err(|e| e.message)
}

/// Why a launcher binary was refused. `unchecked` means the check itself could not be made
/// (EACCES, a loop, a dangling link): the binary was not judged, so a probe built on it is
/// inconclusive rather than a refusal (chela#903).
#[derive(Debug)]
struct TrustError {
    unchecked: bool,
    message: String,
}

/// chela#910 T10 seam: tests force the launcher trust decision to fail so the refusal path
/// is reachable on hosts where `/usr/bin/unshare` is root-owned and trusted. The override is
/// only set while `TRUST_LOCK` is held (`with_forced_launcher_refusal`), and every trust
/// check in the crate funnels through [`trust_check`], so the status resolver, the
/// launcher builder and the probe all agree on the refusal.
#[cfg(test)]
pub(crate) static TRUST_LOCK: Mutex<()> = Mutex::new(());
#[cfg(test)]
pub(crate) static FORCE_LAUNCHER_REFUSAL: Mutex<Option<String>> = Mutex::new(None);

/// Run `f` with the launcher trust forced to fail with `reason` (T10).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // only Linux-gated tests use it (chela#1008)
#[cfg(test)]
pub(crate) fn with_forced_launcher_refusal<T>(reason: &str, f: impl FnOnce() -> T) -> T {
    let _guard = TRUST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    *FORCE_LAUNCHER_REFUSAL
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(reason.to_string());
    let out = f();
    *FORCE_LAUNCHER_REFUSAL
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = None;
    out
}

/// chela#314: hold `TRUST_LOCK` so a trust verdict is never read while another test has the
/// launcher refusal forced. Lock order is always ENV then TRUST, or TRUST alone; never call
/// this from inside [`with_forced_launcher_refusal`] (the mutex is not reentrant).
#[cfg(test)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn trust_unforced() -> std::sync::MutexGuard<'static, ()> {
    TRUST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
thread_local! {
    /// Test seam (#302): the uid the trust check accepts as the owner. A test cannot create a
    /// root-owned file, so it trusts its own uid for the span of [`with_trusted_owner`].
    /// Production has no way to name a non-root owner.
    static TEST_TRUSTED_OWNER: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Run `f` with the trust check accepting `uid` as the owner on this thread (#302).
#[cfg(test)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn with_trusted_owner<T>(uid: u32, f: impl FnOnce() -> T) -> T {
    struct Restore(u32);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_TRUSTED_OWNER.with(|o| o.set(self.0));
        }
    }
    let _unforced = trust_unforced();
    let _restore = Restore(TEST_TRUSTED_OWNER.with(|o| o.replace(uid)));
    f()
}

/// chela#910 T10: the forced refusal, when set (only under [`TRUST_LOCK`]).
#[cfg(test)]
fn forced_launcher_refusal() -> Option<String> {
    FORCE_LAUNCHER_REFUSAL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// chela#1178 T4: the launcher trust check reads unix owner and mode bits. Off unix there is
/// nothing to trust a launcher by, so it refuses rather than accept an unchecked one.
#[cfg(not(unix))]
fn trust_check(
    name: &str,
    _dirs: &[&str],
    _workspace: Option<&Path>,
) -> Result<PathBuf, TrustError> {
    Err(TrustError {
        unchecked: false,
        message: format!("`{name}` cannot be trust-checked on this OS"),
    })
}

#[cfg(unix)]
fn trust_check(name: &str, dirs: &[&str], workspace: Option<&Path>) -> Result<PathBuf, TrustError> {
    trust_check_resolved(name, dirs, workspace).map(|(path, _)| path)
}

/// The trust check; `Ok` is `(dir/name, canonical file that was checked)`.
#[cfg(unix)]
fn trust_check_resolved(
    name: &str,
    dirs: &[&str],
    workspace: Option<&Path>,
) -> Result<(PathBuf, PathBuf), TrustError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    #[cfg(test)]
    let owner = TEST_TRUSTED_OWNER.with(std::cell::Cell::get);
    #[cfg(not(test))]
    let owner = 0;
    #[cfg(test)]
    if let Some(reason) = forced_launcher_refusal() {
        return Err(TrustError {
            unchecked: false,
            message: reason,
        });
    }
    let refused = |message: String| TrustError {
        unchecked: false,
        message,
    };
    let workspace = workspace.map(|w| w.canonicalize().unwrap_or_else(|_| w.to_path_buf()));
    // "Not there" moves on to the next directory; any other error (EACCES, ELOOP, a dangling
    // link) is kept and named in the refusal instead of reading as "missing".
    let mut first_error: Option<String> = None;
    for dir in dirs {
        let path = Path::new(dir).join(name);
        let real = match path.canonicalize() {
            Ok(real) => real,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound && first_error.is_none() {
                    first_error = Some(format!("{}: {e}", path.display()));
                }
                continue;
            }
        };
        let meta = match real.metadata() {
            Ok(meta) => meta,
            Err(e) => {
                first_error.get_or_insert(format!("{}: {e}", real.display()));
                continue;
            }
        };
        let mode = meta.permissions().mode();
        if !meta.is_file() || mode & 0o111 == 0 {
            continue;
        }
        if meta.uid() != owner || mode & 0o022 != 0 {
            return Err(refused(format!(
                "{} is not root-owned and unwritable by others",
                real.display()
            )));
        }
        if workspace.as_ref().is_some_and(|w| real.starts_with(w)) {
            return Err(refused(format!(
                "{} is inside the workspace",
                real.display()
            )));
        }
        check_ancestors(&real, owner)?;
        return Ok((path, real));
    }
    match first_error {
        Some(error) => Err(TrustError {
            unchecked: true,
            message: format!("`{name}` could not be checked in {dirs:?}: {error}"),
        }),
        None => Err(refused(format!("`{name}` is not in {dirs:?}"))),
    }
}

/// chela#302: whether a directory above a trusted binary may stay: owned by the trusted owner
/// or root, and not writable by group or others unless sticky (`/tmp`, the Nix store). A
/// sticky directory is safe because its next child is itself checked, so another user cannot
/// swap a root-owned child.
#[cfg(unix)]
fn ancestor_ok(uid: u32, mode: u32, owner: u32) -> bool {
    (uid == owner || uid == 0) && (mode & 0o022 == 0 || mode & 0o1000 != 0)
}

/// Every ancestor of the canonical `real` up to `/` passes [`ancestor_ok`]; one that cannot be
/// read is "could not check" (inconclusive), not a refusal.
#[cfg(unix)]
fn check_ancestors(real: &Path, owner: u32) -> Result<(), TrustError> {
    use std::os::unix::fs::MetadataExt;
    for parent in real.ancestors().skip(1) {
        let m = parent.metadata().map_err(|e| TrustError {
            unchecked: true,
            message: format!("{}: {e}", parent.display()),
        })?;
        if !ancestor_ok(m.uid(), m.mode(), owner) {
            return Err(TrustError {
                unchecked: false,
                message: format!(
                    "{} has a parent directory {} that is not root-owned or is writable by others",
                    real.display(),
                    parent.display()
                ),
            });
        }
    }
    Ok(())
}

/// Refuses the run (chela#902): `bash` refuses with a typed `Err` naming this reason before
/// anything is spawned (chela#910 finding 8 — it never actually runs `/bin/false`); callers
/// that cannot return an error (`monitor_start`) check [`launcher_refusal`] on the notes
/// instead.
pub const LAUNCHER_REFUSAL_PREFIX: &str = "chela: confinement launcher refused";

/// The launcher refusal among `notes`, if any: callers that cannot show notes next to a
/// result (`monitor_start`) refuse with it instead of starting `/bin/false` (chela#902).
#[must_use]
pub fn launcher_refusal(notes: &[String]) -> Option<&str> {
    notes
        .iter()
        .map(String::as_str)
        .find(|n| n.starts_with(LAUNCHER_REFUSAL_PREFIX))
}

fn refused_launcher(reason: &str) -> LinuxSandboxCommand {
    LinuxSandboxCommand {
        program: "/bin/false".to_string(),
        args: Vec::new(),
        env: Vec::new(),
        refusal: Some(format!(
            "{LAUNCHER_REFUSAL_PREFIX}, command not run: {reason}"
        )),
        notes: Vec::new(),
    }
}

/// chela#900/#902. The process that runs on the host before the namespace exists (the
/// launcher `unshare` and its `sh` prelude) gets an environment built ONLY from this
/// allowlist plus the launcher's own fixed values (`HOME`, `TMPDIR`, `PATH`,
/// `CHELA_SANDBOX_*`). Every other variable (the model's command still sees it) travels
/// under [`CARRIER_PREFIX`], a name no host-side program reads, and the prelude exports it
/// again after `pivot_root`. A denylist (`LD_*`, `GCONV_PATH`, ...) was tried one variable
/// at a time and lost: the workspace is the loader's cwd.
pub(crate) const LAUNCHER_ENV_PASSTHROUGH: [&str; 2] = ["TERM", "LANG"];
pub(crate) const LAUNCHER_ENV_PASSTHROUGH_PREFIXES: [&str; 1] = ["LC_"];
const CARRIER_PREFIX: &str = "CHELA_INNER_";
const CARRIED_NAMES_VAR: &str = "CHELA_SANDBOX_INNER_NAMES";

/// Names the prelude uses for its own shell variables; a carried variable never takes one.
const PRELUDE_RESERVED_PREFIX: &str = "__chela_";

/// `TERM`, `LANG` and `LC_*` from the environment: the only inherited variables a host-side
/// process gets (a locale name with a `/` is rejected by glibc, so none can name a path).
fn host_passthrough_env() -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    std::env::vars_os()
        .filter(|(key, _)| {
            key.to_str().is_some_and(|name| {
                LAUNCHER_ENV_PASSTHROUGH.contains(&name)
                    || LAUNCHER_ENV_PASSTHROUGH_PREFIXES
                        .iter()
                        .any(|p| name.starts_with(p))
            })
        })
        .collect()
}

/// chela#902, the ONE way chela spawns a process on the host to set up or probe
/// confinement (the launcher is rebuilt through [`isolate_launcher_env`], the same rules).
/// Cleared environment, then the allowlist and the fixed `PATH`, and `/` as cwd: the
/// workspace is attacker-writable and the loader searches the cwd.
pub(crate) fn host_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = base_command(program);
    chela_policy::child_env::reset_signal_mask_on_exec(&mut command);
    command
        .env_clear()
        .envs(host_passthrough_env())
        .env("PATH", TRUSTED_PATH)
        .current_dir("/");
    command
}

/// The ONLY `Command::new` for a host-side confinement process (chela#903): cwd `/`, nothing
/// else decided. [`host_command`] adds the cleared environment; the launcher in `bash.rs` takes
/// this one, applies its operator environment, and [`isolate_launcher_env`] then clears and
/// rebuilds it, so no mode (full, network-only, namespace-only, refused) has its own path.
pub(crate) fn base_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    command.current_dir("/");
    command
}

fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The launcher's environment from the effective one. Returns it with the problems to show.
pub(crate) fn launcher_env(
    effective: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    trusted: &[(String, String)],
) -> (Vec<(std::ffi::OsString, std::ffi::OsString)>, Vec<String>) {
    use std::ffi::OsString;
    let mut host: Vec<(OsString, OsString)> = trusted
        .iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        .collect();
    let mut carried: Vec<(OsString, OsString)> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut notes = Vec::new();
    let mut inner_path = None;
    let mut functions = 0usize;
    for (key, value) in effective {
        let Some(name) = key.to_str() else {
            notes.push(format!(
                "environment variable {:?} has a non-UTF-8 name; not passed on",
                key.to_string_lossy()
            ));
            continue;
        };
        // The command's own PATH reaches it unchanged, but only after the prelude has used
        // the fixed one (a workspace entry in it must not pick the nested `unshare`).
        if name == "PATH" {
            inner_path = Some(value);
            continue;
        }
        // The launcher's own fixed values win; the inherited HOME/TMPDIR differing is normal.
        if trusted.iter().any(|(k, _)| k == name) {
            continue;
        }
        if name.starts_with("BASH_FUNC_") {
            functions += 1;
            continue;
        }
        if name.starts_with(CARRIER_PREFIX)
            || name.starts_with(PRELUDE_RESERVED_PREFIX)
            || name == "CHELA_SANDBOX_NO_LOGIN"
            || name == CARRIED_NAMES_VAR
        {
            notes.push(format!(
                "{name} is reserved by the sandbox launcher; not passed on"
            ));
            continue;
        }
        if LAUNCHER_ENV_PASSTHROUGH.contains(&name)
            || LAUNCHER_ENV_PASSTHROUGH_PREFIXES
                .iter()
                .any(|p| name.starts_with(p))
        {
            host.push((key, value));
        } else if valid_env_name(name) {
            names.push(name.to_string());
            carried.push((OsString::from(format!("{CARRIER_PREFIX}{name}")), value));
        } else {
            notes.push(format!(
                "{name} is not a valid shell variable name; not passed on"
            ));
        }
    }
    if functions > 0 {
        notes.push(format!(
            "{functions} exported shell function(s) (BASH_FUNC_*) were not passed on"
        ));
    }
    if let Some(path) = inner_path {
        carried.push((OsString::from(format!("{CARRIER_PREFIX}PATH")), path));
    }
    names.sort();
    carried.sort();
    host.extend(carried);
    host.push((CARRIED_NAMES_VAR.into(), names.join(" ").into()));
    (host, notes)
}

/// Rebuilds `command`'s environment for a filesystem-confined launcher: [`launcher_env`] over
/// the environment it would otherwise have inherited. Returns notes for the tool result.
pub(crate) fn isolate_launcher_env(
    command: &mut std::process::Command,
    trusted: &[(String, String)],
    operator_env: Option<&std::collections::HashMap<String, String>>,
) -> Vec<String> {
    let mut effective: std::collections::BTreeMap<_, _> = std::env::vars_os().collect();
    for (key, value) in command.get_envs() {
        match value {
            Some(value) => effective.insert(key.to_owned(), value.to_owned()),
            None => effective.remove(key),
        };
    }
    let (host, mut notes) = launcher_env(effective.into_iter().collect(), trusted);
    // Operator `extra_env` cannot steer the launcher: say so when it tried (chela#902).
    let mut tried: Vec<&String> = operator_env
        .into_iter()
        .flat_map(|m| m.keys())
        .filter(|k| k.as_str() != "PATH" && trusted.iter().any(|(t, _)| t == *k))
        .collect();
    tried.sort();
    for key in tried {
        notes.push(format!(
            "chela: {key} is fixed by the sandbox launcher; the value given for it was ignored"
        ));
    }
    command.env_clear();
    command.envs(host);
    command.current_dir("/");
    notes
}

fn build_launcher(
    command: &str,
    cwd: &Path,
    status: &SandboxStatus,
    dirs: &[&str],
    tmux_socket: Option<&str>,
    home: Option<&Path>,
) -> Option<LinuxSandboxCommand> {
    if !cfg!(target_os = "linux") || !status.enabled {
        return None;
    }
    // chela#910 T10 seam: the forced refusal fires AFTER the enabled gate but BEFORE the
    // active-dims gate — the status resolver has already zeroed the dims for the same
    // refusal (its own trust pass funnels through the force), so without this the refusal
    // branch would be unreachable from `execute_bash` and untestable. It mirrors the
    // TOCTOU shape the branch defends against: the status said active, the builder
    // refuses anyway. Gated behind `status.enabled` (chela#910 R1 review): a
    // sandbox-DISABLED call must fall through to the plain run, never see a test-only
    // refusal.
    #[cfg(test)]
    if let Some(reason) = forced_launcher_refusal() {
        return Some(refused_launcher(&reason));
    }
    if !status.namespace_active && !status.network_active && !status.filesystem_active {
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

    let (unshare, sh) = match (
        trusted_binary("unshare", dirs, Some(cwd)),
        trusted_binary("sh", dirs, Some(cwd)),
    ) {
        (Ok(unshare), Ok(sh)) => (unshare, sh),
        (Err(e), _) | (_, Err(e)) => return Some(refused_launcher(&e)),
    };
    let mut args = namespace_flags(status.network_active);
    // chela#285: only the two workspace modes, and never a path a shell `case` could misread.
    let git_common = (status.filesystem_active
        && matches!(
            status.filesystem_mode,
            FilesystemIsolationMode::WorkspaceOnly | FilesystemIsolationMode::WorkspaceReadOnly
        ))
    .then(|| cwd.canonicalize().ok())
    .flatten()
    .and_then(|ws| worktree::common_grant(&ws, home))
    .filter(|c| !c.contains('\n'));
    if status.filesystem_active {
        args.extend(confinement_argv(
            &sh,
            &cwd.join(".sandbox-root"),
            cwd,
            &bound_mounts,
            command,
            status.filesystem_mode == FilesystemIsolationMode::WorkspaceReadOnly,
            tmux_socket,
            git_common.as_deref(),
        ));
    } else {
        // chela#903: not the command's shell straight from `unshare` (the model's LD_* would
        // load into `unshare`/`bash` on the host): a fixed-env `sh` runs INNER_SCRIPT.
        args.extend([
            sh.display().to_string(),
            "-c".to_string(),
            INNER_SCRIPT.to_string(),
            INNER_ARGV0.to_string(),
            cwd.display().to_string(),
            command.to_string(),
        ]);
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
    // Every launcher runs host-side code that needs the fixed PATH; the command's own PATH is
    // carried and restored by INNER_SCRIPT (chela#902/#903).
    env.push(("PATH".to_string(), TRUSTED_PATH.to_string()));

    Some(LinuxSandboxCommand {
        program: unshare.display().to_string(),
        args,
        env,
        refusal: None,
        notes: git_common
            .map(|_| worktree::GRANT_NOTE.to_owned())
            .into_iter()
            .collect(),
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
pub(crate) fn user_shell_from(path: Option<&std::ffi::OsStr>) -> &'static str {
    // An executable regular file only: a 0644 `bash` would fail the spawn with EACCES
    // instead of falling back to sh (review R1). Off unix there are no mode bits to read.
    let is_exec = |file: PathBuf| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(file)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        }
        #[cfg(not(unix))]
        {
            std::fs::metadata(file).is_ok_and(|m| m.is_file())
        }
    };
    let has_bash =
        path.is_some_and(|paths| env::split_paths(paths).any(|dir| is_exec(dir.join("bash"))));
    if has_bash {
        "bash"
    } else {
        "sh"
    }
}

#[allow(clippy::mixed_attributes_style)]
#[cfg(test)]
mod tests {
    #![cfg(unix)]
    use super::{
        build_linux_sandbox_command, cached_probe, classify_probe_exit, kill_probe_group,
        next_probe_dir, probe_confinement_at, reap_bounded, run_probe, FilesystemIsolationMode,
        ProbeResult, ProbeState, Reap, SandboxConfig, PROBE_WAIT_BOUND,
    };
    use std::path::Path;

    /// chela#1178 T4 PR-2b: an unconfined macOS call names its own cause, never "requires
    /// Linux"; every other host keeps the fixed text; isolation text never sends a macOS
    /// operator to `unshare`.
    #[test]
    fn off_linux_reasons_name_the_host_not_unshare() {
        assert_eq!(
            super::off_linux_unconfined_reason(true, None),
            "filesystem confinement not requested for this call"
        );
        assert_eq!(
            super::off_linux_unconfined_reason(true, Some("seatbelt denied")),
            "seatbelt denied"
        );
        assert_eq!(
            super::off_linux_unconfined_reason(false, None),
            super::NO_UNSHARE_REASON
        );
        assert_eq!(
            super::off_linux_unconfined_reason(false, Some("ignored")),
            super::NO_UNSHARE_REASON
        );
        assert!(!super::NOT_REQUESTED_REASON.contains("Linux"));
        assert_eq!(
            super::isolation_unavailable_reason("network", true),
            "network isolation unavailable (not supported on macOS)"
        );
        assert_eq!(
            super::isolation_unavailable_reason("namespace", false),
            "namespace isolation unavailable (requires Linux with `unshare`)"
        );
    }
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Barrier, Condvar, Mutex};
    use std::time::{Duration, Instant};

    const EPERM_LINE: &str = "unshare: unshare failed: Operation not permitted";

    fn fresh() -> (Mutex<ProbeState>, Condvar) {
        (
            Mutex::new(ProbeState {
                supported: false,
                last_inconclusive: None,
                in_flight: false,
            }),
            Condvar::new(),
        )
    }

    /// chela#903 R4 Invariant (the variant chela#910 renamed `Definite` → `Refused`,
    /// wording-only, never cached): `Refused` only when the probe script reports that the
    /// failing stage was `userns` or `mount` AND that stage's stderr shows a refusal.
    /// Boundary 1 (RED at f0c8929, which matched the text from any stage): a `mkdir`
    /// EACCES.
    #[test]
    fn a_setup_stage_failure_is_inconclusive_whatever_it_says() {
        for line in [
            "mkdir: cannot create directory '/tmp/x': Permission denied",
            EPERM_LINE,
        ] {
            let r = classify_probe_exit(Some(1), "STAGE=setup\n", line);
            assert!(matches!(r, ProbeResult::Inconclusive(_)), "{line}: {r:?}");
            assert!(!r.is_cacheable());
        }
    }

    /// chela#910 Design 1: a kernel-stage refusal only decides the MESSAGE — the wording
    /// names the stage and the re-check interval. It is NOT cached (`is_cacheable` is
    /// `Supported` only), so it is re-probed at most every `PROBE_RETHROTTLE`.
    #[test]
    fn a_userns_stage_refusal_is_worded_as_a_host_denial() {
        let r = classify_probe_exit(
            Some(1),
            "STAGE=mount\nSTAGE=setup\nSTAGE=userns\n",
            EPERM_LINE,
        );
        let ProbeResult::Refused(message) = &r else {
            panic!("not a refusal: {r:?}");
        };
        assert!(
            message.contains("denied by the host at stage userns"),
            "{message}"
        );
        assert!(message.contains("(re-checked every 30s)"), "{message}");
        assert!(message.contains(EPERM_LINE), "{message}");
        assert!(!r.is_cacheable(), "chela#910: a refusal is never cached");
        assert!(ProbeResult::Supported.is_cacheable());
    }

    #[test]
    fn a_mount_stage_denial_is_worded_as_a_host_denial() {
        for line in [
            "mount: /tmp/x: permission denied.",
            "apparmor=\"DENIED\" operation=\"mount\"",
        ] {
            let r = classify_probe_exit(Some(1), "STAGE=mount\n", line);
            let ProbeResult::Refused(message) = &r else {
                panic!("{line}: {r:?}");
            };
            assert!(
                message.contains("denied by the host at stage mount"),
                "{line}: {message}"
            );
            assert!(!r.is_cacheable(), "{line}: never cached");
        }
    }

    #[test]
    fn an_exec_stage_or_unknown_tag_is_inconclusive() {
        for out in ["STAGE=exec\n", "STAGE=bogus\n"] {
            let r = classify_probe_exit(Some(1), out, EPERM_LINE);
            assert!(matches!(r, ProbeResult::Inconclusive(_)), "{out}: {r:?}");
        }
    }

    #[test]
    fn a_missing_tag_or_an_apparmor_path_is_inconclusive() {
        // No tag: nothing says which stage failed. A temp path that merely contains the word.
        for (out, line) in [
            ("", EPERM_LINE),
            (
                "STAGE=setup\n",
                "mkdir: cannot create /tmp/apparmor-x: File exists",
            ),
            ("", "sh: /tmp/apparmor/probe: No such file"),
        ] {
            let r = classify_probe_exit(Some(1), out, line);
            assert!(
                matches!(r, ProbeResult::Inconclusive(_)),
                "{out}{line}: {r:?}"
            );
        }
    }

    #[test]
    fn a_signal_killed_probe_is_not_cached() {
        let r = classify_probe_exit(None, "STAGE=userns\n", EPERM_LINE);
        assert!(matches!(r, ProbeResult::Inconclusive(_)), "{r:?}");
        assert!(!r.is_cacheable());
    }

    #[test]
    fn eagain_and_enomem_style_exits_are_not_cached() {
        for line in [
            "unshare: unshare failed: Resource temporarily unavailable",
            "unshare: unshare failed: Cannot allocate memory",
            "",
        ] {
            let r = classify_probe_exit(Some(1), "STAGE=userns\n", line);
            assert!(matches!(r, ProbeResult::Inconclusive(_)), "{line}: {r:?}");
        }
    }

    /// chela#1178 T4: with process-tree supervision unsupported, `run_probe_if` refuses
    /// before any spawn; the positive control shows the same call spawns when supported,
    /// so a zero count is not a counter that never moves.
    #[test]
    fn probe_refuses_before_spawn_when_unsupported() {
        let before = super::PROBE_SPAWNS.with(std::cell::Cell::get);
        let refused = super::run_probe_if(
            false,
            std::process::Command::new("true"),
            Duration::from_secs(5),
        );
        assert!(
            matches!(refused, ProbeResult::Inconclusive(_)),
            "{refused:?}"
        );
        assert_eq!(super::PROBE_SPAWNS.with(std::cell::Cell::get), before);
        let ran = super::run_probe_if(
            true,
            std::process::Command::new("true"),
            Duration::from_secs(5),
        );
        assert!(matches!(ran, ProbeResult::Supported), "{ran:?}");
        assert_eq!(super::PROBE_SPAWNS.with(std::cell::Cell::get), before + 1);
    }

    #[cfg(unix)]
    #[test]
    fn probe_refuses_before_spawn_during_shutdown() {
        use chela_policy::process_registry::sweep_for_exit;
        const CHILD: &str = "CHELA_TEST_SHUTDOWN_PROBE";
        if std::env::var_os(CHILD).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sandbox::tests::probe_refuses_before_spawn_during_shutdown",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains("1 passed"),
                "{stdout}"
            );
            return;
        }
        let (_, _gate) = sweep_for_exit(Duration::ZERO);
        let source = include_str!("sandbox.rs");
        let probe = source.split_once("\nfn run_probe_if(").unwrap().1;
        assert!(
            probe.find("begin_group_spawn()").unwrap() < probe.find("command.spawn()").unwrap()
        );
        let result = super::run_probe_if(
            true,
            std::process::Command::new("true"),
            Duration::from_secs(1),
        );
        assert!(matches!(result, ProbeResult::Inconclusive(why) if why.contains("shutting down")));
        assert_eq!(super::PROBE_SPAWNS.with(std::cell::Cell::get), 0);
    }

    /// A wedged probe (holds the pipes, sleeps forever, has a background child): inconclusive
    /// within the limit plus the drain deadline, the whole group is gone, and the cache lock is
    /// not held while a probe runs.
    #[test]
    fn a_wedged_probe_returns_inconclusive_and_leaves_nothing_behind() {
        let pidfile =
            std::env::temp_dir().join(format!("chela903-wedge-{}.pid", std::process::id()));
        let _ = std::fs::remove_file(&pidfile);
        let mut command = std::process::Command::new("sh");
        command.args([
            "-c",
            &format!("sleep 300 & echo $! > {}; wait", pidfile.display()),
        ]);
        let started = Instant::now();
        let r = run_probe(command, Duration::from_millis(500));
        assert!(matches!(r, ProbeResult::Inconclusive(_)), "{r:?}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        let pid: i32 = std::fs::read_to_string(&pidfile)
            .expect("pid")
            .trim()
            .parse()
            .expect("number");
        let _ = std::fs::remove_file(&pidfile);
        let gone = (0..50).any(|_| {
            let alive = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .map(|s| !s.contains(") Z "))
                .unwrap_or(false);
            if alive {
                std::thread::sleep(Duration::from_millis(100));
            }
            !alive
        });
        assert!(gone, "the probe's background child outlived the probe");
    }

    #[test]
    fn the_cache_lock_is_not_held_while_the_probe_runs() {
        let (state, cv) = fresh();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                cached_probe(
                    &state,
                    &cv,
                    || {
                        std::thread::sleep(Duration::from_millis(600));
                        ProbeResult::Supported
                    },
                    Duration::from_secs(30),
                    PROBE_WAIT_BOUND,
                )
            });
            std::thread::sleep(Duration::from_millis(150));
            assert!(state.try_lock().is_ok(), "a running probe held the lock");
        });
    }

    /// chela#910 Design 1: BOTH non-`Supported` results are throttled and never settled.
    /// (Was `inconclusive_is_throttled_and_never_settled_while_definite_is_cached`: the old
    /// code cached `Definite` forever; nothing but `Supported` is cached now.)
    #[test]
    fn non_supported_results_are_throttled_and_never_settled() {
        let probes = AtomicUsize::new(0);
        let (state, cv) = fresh();
        for _ in 0..10 {
            let reason = cached_probe(
                &state,
                &cv,
                || {
                    probes.fetch_add(1, Ordering::SeqCst);
                    ProbeResult::Inconclusive("hung".into())
                },
                Duration::from_secs(30),
                PROBE_WAIT_BOUND,
            );
            assert_eq!(
                reason.as_deref(),
                Some("hung"),
                "stays a reason, fails closed"
            );
        }
        assert_eq!(
            probes.load(Ordering::SeqCst),
            1,
            "10 calls inside 30s, one probe"
        );
        assert!(
            !state.lock().unwrap_or_else(|e| e.into_inner()).supported,
            "never cached as a verdict"
        );
        // Past the throttle it probes again — and a refusal is not cached either: the old
        // code settled `Definite` here for the life of the process (chela#910 T1 shape).
        let reason = cached_probe(
            &state,
            &cv,
            || ProbeResult::Refused("no".into()),
            Duration::ZERO,
            PROBE_WAIT_BOUND,
        );
        assert_eq!(reason.as_deref(), Some("no"));
        let again = cached_probe(
            &state,
            &cv,
            || ProbeResult::Refused("no2".into()),
            Duration::ZERO,
            PROBE_WAIT_BOUND,
        );
        assert_eq!(
            again.as_deref(),
            Some("no2"),
            "a refusal is re-probed, not settled"
        );
        assert!(!state.lock().unwrap_or_else(|e| e.into_inner()).supported);
    }

    #[test]
    fn a_supported_probe_is_cached_as_none() {
        let (state, cv) = fresh();
        assert_eq!(
            cached_probe(
                &state,
                &cv,
                || ProbeResult::Supported,
                Duration::ZERO,
                PROBE_WAIT_BOUND
            ),
            None
        );
        assert_eq!(
            cached_probe(
                &state,
                &cv,
                || unreachable!("settled"),
                Duration::from_secs(30),
                PROBE_WAIT_BOUND
            ),
            None
        );
    }

    /// chela#910 T1 (fails on the old code, which cached the old `Definite` forever): a
    /// kernel-stage denial is throttled like any other non-`Supported` result — reported
    /// without re-probing inside the window, re-probed after it.
    #[test]
    fn failed_probe_is_reprobed_after_throttle() {
        let probes = AtomicUsize::new(0);
        let (state, cv) = fresh();
        let denial = || {
            probes.fetch_add(1, Ordering::SeqCst);
            classify_probe_exit(Some(1), "STAGE=userns\n", EPERM_LINE)
        };
        let first = cached_probe(
            &state,
            &cv,
            denial,
            Duration::from_secs(30),
            PROBE_WAIT_BOUND,
        );
        assert!(first.is_some(), "fails closed: {first:?}");
        let second = cached_probe(
            &state,
            &cv,
            denial,
            Duration::from_secs(30),
            PROBE_WAIT_BOUND,
        );
        assert_eq!(
            second, first,
            "inside the throttle the denial is reported, not re-probed"
        );
        assert_eq!(probes.load(Ordering::SeqCst), 1);
        let third = cached_probe(&state, &cv, denial, Duration::ZERO, PROBE_WAIT_BOUND);
        assert!(third.is_some());
        assert_eq!(
            probes.load(Ordering::SeqCst),
            2,
            "re-probed after the throttle"
        );
    }

    /// chela#910 T2: `Supported` is the only result kept for the process.
    #[test]
    fn supported_is_cached_for_the_process() {
        let probes = AtomicUsize::new(0);
        let (state, cv) = fresh();
        for _ in 0..5 {
            assert_eq!(
                cached_probe(
                    &state,
                    &cv,
                    || {
                        probes.fetch_add(1, Ordering::SeqCst);
                        ProbeResult::Supported
                    },
                    Duration::ZERO,
                    PROBE_WAIT_BOUND
                ),
                None
            );
        }
        assert_eq!(probes.load(Ordering::SeqCst), 1, "5 calls, one probe");
    }

    /// chela#910 T3: 4 concurrent first callers run ONE probe and share its result.
    /// Mutation check: remove the `in_flight` wait in `cached_probe` and the count is > 1.
    #[test]
    fn concurrent_first_callers_run_one_probe() {
        const CALLERS: usize = 4;
        let probes = AtomicUsize::new(0);
        let (state, cv) = fresh();
        let barrier = Barrier::new(CALLERS);
        let results: Mutex<Vec<Option<String>>> = Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for _ in 0..CALLERS {
                scope.spawn(|| {
                    barrier.wait();
                    results.lock().unwrap().push(cached_probe(
                        &state,
                        &cv,
                        || {
                            probes.fetch_add(1, Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(200));
                            ProbeResult::Inconclusive("slow".into())
                        },
                        Duration::from_secs(30),
                        PROBE_WAIT_BOUND,
                    ));
                });
            }
        });
        let results = results.into_inner().unwrap();
        assert_eq!(
            probes.load(Ordering::SeqCst),
            1,
            "one probe for {CALLERS} callers"
        );
        assert_eq!(results.len(), CALLERS);
        assert!(
            results.iter().all(|r| r.as_deref() == Some("slow")),
            "{results:?}"
        );
    }

    /// chela#910 T4: a waiter whose prober exceeds the bound returns "still running"
    /// within the bound — and the prober's result is stored for later callers.
    #[test]
    fn waiter_returns_within_bound_when_prober_hangs() {
        let (state, cv) = fresh();
        let bound = Duration::from_millis(300);
        let probe_started = Barrier::new(2);
        let (prober_result, waited, waiter_elapsed) = std::thread::scope(|scope| {
            let prober = scope.spawn(|| {
                cached_probe(
                    &state,
                    &cv,
                    || {
                        probe_started.wait();
                        std::thread::sleep(Duration::from_millis(900));
                        ProbeResult::Inconclusive("late".into())
                    },
                    Duration::from_secs(30),
                    bound,
                )
            });
            // The barrier releases only once the prober's closure is RUNNING, which proves
            // `in_flight` is set and the lock dropped — no sleep-and-hope.
            probe_started.wait();
            let started = Instant::now();
            let waited = cached_probe(
                &state,
                &cv,
                || unreachable!("the prober is in flight"),
                Duration::from_secs(30),
                bound,
            );
            let waiter_elapsed = started.elapsed();
            (prober.join().unwrap(), waited, waiter_elapsed)
        });
        assert_eq!(
            waited.as_deref(),
            Some("filesystem confinement probe still running (will retry)"),
            "{waited:?}"
        );
        assert!(
            waiter_elapsed < bound + Duration::from_millis(200),
            "{waiter_elapsed:?}"
        );
        assert_eq!(prober_result.as_deref(), Some("late"));
        // When the prober finishes, its result is stored and a later call sees it.
        let later = cached_probe(
            &state,
            &cv,
            || unreachable!("stored by the prober"),
            Duration::from_secs(30),
            bound,
        );
        assert_eq!(later.as_deref(), Some("late"));
    }

    /// chela#910 T5: a panicking probe clears `in_flight` (drop guard), so the next caller
    /// runs a new probe instead of waiting the full bound.
    #[test]
    fn prober_panic_clears_in_flight() {
        let (state, cv) = fresh();
        let bound = Duration::from_secs(5);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    cached_probe(
                        &state,
                        &cv,
                        || panic!("probe exploded"),
                        Duration::from_secs(30),
                        bound,
                    )
                }));
                assert!(caught.is_err(), "the probe must have panicked");
            });
        });
        let started = Instant::now();
        let reason = cached_probe(
            &state,
            &cv,
            || ProbeResult::Inconclusive("after panic".into()),
            Duration::ZERO,
            bound,
        );
        assert_eq!(reason.as_deref(), Some("after panic"));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "waited on a stale in_flight: {:?}",
            started.elapsed()
        );
    }

    /// chela#910 R1 review: a probe that panics must leave a fail-closed verdict behind.
    /// The drop guard stores one on unwind, so the NEXT caller is served `Some(reason)`
    /// from the throttle — never `None` (which downstream reads as `Supported` and would
    /// skip the `CHELA_REQUIRE_CONFINEMENT` refusal). The closure below is unreachable
    /// while the guard stores: if the store regresses, the test fails loudly here.
    #[test]
    fn panicking_prober_leaves_a_fail_closed_verdict() {
        let (state, cv) = fresh();
        let bound = Duration::from_secs(5);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    cached_probe(
                        &state,
                        &cv,
                        || panic!("probe exploded"),
                        Duration::from_secs(30),
                        bound,
                    )
                }));
                assert!(caught.is_err(), "the probe must have panicked");
            });
        });
        let started = Instant::now();
        let reason = cached_probe(
            &state,
            &cv,
            || unreachable!("the synthetic verdict is served from the throttle"),
            Duration::from_secs(30), // a real throttle: the stored verdict must be served
            bound,
        );
        assert!(
            reason
                .as_deref()
                .is_some_and(|r| r.contains("did not complete")),
            "a panicked probe must fail closed for the next caller, got {reason:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "served from the throttle, not a re-probe: {:?}",
            started.elapsed()
        );
    }

    /// chela#910 R1 review: a waiter parked on an in-flight probe that PANICS fails
    /// closed too — with the guard's unwind-store both interleavings (waiter parked on
    /// the condvar, or waiter arriving just after the drop) read `Some(reason)`. The
    /// barrier proves the prober's closure was RUNNING when the waiter entered; no
    /// assertion depends on which side of the drop the waiter lands.
    #[test]
    fn panicking_prober_fails_closed_for_parked_waiters() {
        let (state, cv) = fresh();
        let bound = Duration::from_secs(5);
        let probe_started = Barrier::new(2);
        let (panicked, waited, waiter_elapsed) = std::thread::scope(|scope| {
            let prober = scope.spawn(|| {
                let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    cached_probe(
                        &state,
                        &cv,
                        || {
                            probe_started.wait();
                            panic!("probe exploded")
                        },
                        Duration::from_secs(30),
                        bound,
                    )
                }));
                caught.is_err()
            });
            // The barrier releases only once the prober's closure is RUNNING, so
            // `in_flight` is provably set; whether the waiter parks on the condvar or
            // arrives just after the drop, the verdict it reads is the stored one.
            probe_started.wait();
            let started = Instant::now();
            let waited = cached_probe(
                &state,
                &cv,
                || unreachable!("served from in_flight or the stored verdict"),
                Duration::from_secs(30),
                bound,
            );
            let waiter_elapsed = started.elapsed();
            (prober.join().unwrap(), waited, waiter_elapsed)
        });
        assert!(panicked, "the prober must have panicked");
        assert!(
            waited
                .as_deref()
                .is_some_and(|r| r.contains("did not complete")),
            "an unanswered probe must fail closed, got {waited:?}"
        );
        assert!(
            waiter_elapsed < bound,
            "released by the drop guard's notify, not the bound: {waiter_elapsed:?}"
        );
    }

    /// chela#910 R1 review: the drop guard's notify RELEASES a parked waiter promptly
    /// with the STORED result, not at the bound. Mutation check: delete the `notify_all`
    /// from the guard and the waiter degrades to the bound wait ("still running") —
    /// T3 cannot catch that on a loaded host (its non-prober threads arrive after the
    /// store), this pins the release path directly. The result string is the
    /// discriminator; the elapsed check is secondary.
    #[test]
    fn waiter_is_released_promptly_with_the_stored_result() {
        let (state, cv) = fresh();
        let bound = Duration::from_secs(5);
        let probe_started = Barrier::new(2);
        let (prober_result, waited, waiter_elapsed) = std::thread::scope(|scope| {
            let prober = scope.spawn(|| {
                cached_probe(
                    &state,
                    &cv,
                    || {
                        probe_started.wait();
                        std::thread::sleep(Duration::from_millis(300));
                        ProbeResult::Inconclusive("late".into())
                    },
                    Duration::from_secs(30),
                    bound,
                )
            });
            probe_started.wait();
            let started = Instant::now();
            let waited = cached_probe(
                &state,
                &cv,
                || unreachable!("the prober is in flight"),
                Duration::from_secs(30),
                bound,
            );
            let waiter_elapsed = started.elapsed();
            (prober.join().unwrap(), waited, waiter_elapsed)
        });
        assert_eq!(prober_result.as_deref(), Some("late"));
        assert_eq!(
            waited.as_deref(),
            Some("late"),
            "the notify must release the waiter with the stored result, not the bound"
        );
        assert!(
            waiter_elapsed < bound,
            "released promptly: {waiter_elapsed:?}"
        );
    }

    /// chela#910 T6: consecutive probe dirs differ, and a dir that already exists is an
    /// `Inconclusive` start failure, never a reuse. The seam hands the probe a
    /// caller-chosen dir: the counter's next allocation is unknowable from outside, but
    /// `create_dir` (not `create_dir_all`) is the property, and it is dir-agnostic.
    #[test]
    fn probe_dirs_are_unique_and_exclusive() {
        let first = next_probe_dir();
        let second = next_probe_dir();
        assert_ne!(first, second, "consecutive allocations must differ");
        let precreated = std::env::temp_dir().join(format!(
            "chela-confine-probe-test-{}-taken",
            std::process::id()
        ));
        std::fs::create_dir(&precreated).expect("pre-create");
        let r = probe_confinement_at(
            Path::new("/usr/bin/unshare"),
            Path::new("/bin/sh"),
            precreated.clone(),
        );
        let _ = std::fs::remove_dir_all(&precreated);
        assert!(
            matches!(r, ProbeResult::Inconclusive(ref m) if m.contains("could not start")),
            "an existing dir is a start failure, not a reuse: {r:?}"
        );
    }

    /// chela#910 T7 (seam): a child that never exits must not block the killer past the
    /// reap deadline — it returns within the deadline and hands the child to the reaper.
    #[test]
    fn unreaped_child_does_not_block() {
        struct NeverReaped;
        impl Reap for NeverReaped {
            fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
                Ok(None) // never reaped, never errors
            }
        }
        let started = Instant::now();
        let reaped = reap_bounded(&mut NeverReaped, Duration::from_millis(200));
        assert!(!reaped, "the fake child never exits");
        assert!(
            started.elapsed() < Duration::from_millis(300),
            "{:?}",
            started.elapsed()
        );
    }

    /// chela#910 T7 (real): `sleep 30` in its own group, killed — `kill_probe_group`
    /// returns well under the unbounded `wait()` it used to block on, and the process is
    /// gone. The old code's hang needs a D-state child that cannot be made on demand; the
    /// seam test above covers that path.
    #[test]
    fn kill_probe_group_returns_promptly_and_reaps() {
        use std::os::unix::process::CommandExt;
        let mut command = std::process::Command::new("sleep");
        command.arg("30").process_group(0);
        let child = command.spawn().expect("spawn sleep 30");
        let pid = child.id();
        let started = Instant::now();
        let _ = kill_probe_group(child);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        let gone = (0..50).any(|_| {
            let alive = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .map(|s| !s.contains(") Z "))
                .unwrap_or(false);
            if alive {
                std::thread::sleep(Duration::from_millis(100));
            }
            !alive
        });
        assert!(gone, "pid {pid} outlived kill_probe_group");
    }

    #[test]
    fn a_launcher_that_could_not_be_checked_is_inconclusive() {
        let root = std::env::temp_dir().join(format!("chela903-loop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("dir");
        std::os::unix::fs::symlink(root.join("unshare"), root.join("unshare")).expect("loop");
        let dir = root.display().to_string();
        let unchecked = super::trust_check("unshare", &[dir.as_str()], None).expect_err("loop");
        let missing =
            super::trust_check("unshare", &["/nonexistent-chela903"], None).expect_err("missing");
        let _ = std::fs::remove_dir_all(&root);
        assert!(unchecked.unchecked, "{}", unchecked.message);
        assert!(!missing.unchecked, "{}", missing.message);
    }

    /// `CHELA_REQUIRE_CONFINEMENT` guards fail on `Some(reason)`; an inconclusive probe still
    /// reports a reason, so a run that requires confinement fails closed on it.
    #[test]
    fn an_inconclusive_probe_still_reports_a_reason() {
        let r = ProbeResult::Inconclusive("probe timed out".to_string());
        assert_eq!(r.reason().as_deref(), Some("probe timed out"));
        assert_eq!(ProbeResult::Supported.reason(), None);
    }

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
        // exec-ok: an empty file whose mode is only inspected, never executed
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
        // The shell choice (bash, else sh) lives in INNER_SCRIPT, run inside the nested
        // namespace; the prelude's last act is the nested unshare from `/` (chela#903).
        let inner = super::INNER_SCRIPT;
        assert!(
            inner.contains("__chela_shell=$(command -v bash 2>/dev/null) || __chela_shell=\"\"")
        );
        let note_at = inner
            .find("echo \"chela: bash is not in the sandbox root; this command runs under sh\" >&2")
            .expect("sh fallback note present");
        let exec_at = inner
            .find("exec \"$@\" \"$__chela_program\"")
            .expect("shell exec present");
        assert!(note_at < exec_at);
        let body = super::confinement_prelude();
        let nested = "exec \"$__chela_unshare\" --user --map-root-user --mount \"$__chela_sh\" -c \"$__chela_inner\"";
        assert!(body.contains(nested), "nested unshare exec present");
        assert!(
            !inner.contains('\''),
            "INNER_SCRIPT is embedded in single quotes"
        );
    }

    /// chela#903 Invariant: before the nested namespace nothing restores the carried
    /// variables or enters the workspace; INNER_SCRIPT does, with `cd` after the restore and
    /// the shell resolved before either.
    #[test]
    fn prelude_leaves_carried_env_and_workspace_to_the_inner_script() {
        let body = super::confinement_prelude();
        let exec_at = body.find("exec \"$__chela_unshare\"").expect("exec");
        let body_start = body.find("mount --make-rprivate /\nmkdir").expect("body");
        let before_inner = &body[body_start..exec_at];
        assert!(
            !before_inner.contains("export \"$__chela_n="),
            "restore must not run host-side"
        );
        assert!(
            !before_inner.contains("cd \"$workspace\""),
            "no workspace cwd host-side"
        );
        let cd_root = before_inner
            .rfind("\ncd /\n")
            .expect("cd / before the nested exec");
        let pivot = before_inner.find("pivot_root").expect("pivot");
        assert!(pivot < cd_root);
        let inner = super::INNER_SCRIPT;
        let resolve = inner.find("command -v bash").expect("resolve");
        let restore = inner.find("export \"$__chela_n=").expect("restore");
        let cd = inner.find("cd \"$__chela_ws\"").expect("cd workspace");
        let exec = inner.find("\"$@\" \"$__chela_program\"").expect("exec");
        assert!(resolve < restore && restore < cd && cd < exec);
    }

    /// chela#903 Invariant: the network-only and namespace-only launchers run the same inner
    /// script under a fixed `sh`, never the command's shell straight from `unshare`.
    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn non_filesystem_launchers_run_the_inner_script() {
        for (net, ns) in [(true, false), (false, true)] {
            let mut status = confined_status();
            status.filesystem_active = false;
            status.network_active = net;
            status.namespace_active = ns;
            let launcher =
                build_linux_sandbox_command("echo hi", Path::new("/workspace"), &status, None)
                    .expect("launcher");
            let at = launcher.args.iter().position(|a| a == "-c").expect("-c");
            assert_eq!(launcher.args[at + 1], super::INNER_SCRIPT);
            assert_eq!(launcher.args[at + 2], super::INNER_ARGV0);
            assert_eq!(launcher.args[at + 3], "/workspace");
            assert_eq!(launcher.args[at + 4], "echo hi");
            assert!(
                !launcher.args.iter().any(|a| a == "-lc"),
                "{:?}",
                launcher.args
            );
            assert!(launcher
                .env
                .iter()
                .any(|(k, v)| k == "PATH" && v == super::TRUSTED_PATH));
        }
    }

    /// `true` when the caller should skip: this host cannot confine.
    ///
    /// A skip that reports `ok` is invisible under plain `cargo test`, which is how a
    /// broken sandbox stays green. Two defences: the reason is always printed, and a
    /// requiring `CHELA_REQUIRE_CONFINEMENT` value turns a skip into a failure — so a host
    /// that is supposed to support confinement (this dev box, and CI as of chela#75) proves
    /// the tests actually ran rather than quietly stepping over them.
    fn skip_unless_confinement_supported(test_name: &str) -> bool {
        let Some(reason) = super::confinement_unsupported_reason() else {
            return false;
        };
        assert!(
            !matches!(
                super::require_confinement(),
                super::RequireConfinement::Require | super::RequireConfinement::Unrecognized(_)
            ),
            "CHELA_REQUIRE_CONFINEMENT requires confinement, so {test_name} may not skip: {reason}"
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
                reason.unwrap_or_else(|| "available".to_string())
            ),
        }
    }

    /// The confined child must see the workspace at its real absolute path, or every path
    /// in `bash` output becomes a lie and stops agreeing with `file_ops::normalize_path`.
    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn confinement_preserves_the_workspace_path() {
        let launcher = build_linux_sandbox_command(
            "pwd",
            Path::new("/srv/project"),
            &status_with_filesystem_active(true),
            None,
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

    // ---------------------------------------- chela#899 3b.3b: tmux socket validation

    #[cfg(target_os = "linux")]
    fn tmux_scratch(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "chela-tmux-validation-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[cfg(target_os = "linux")]
    fn bind_unix_socket(dir: &std::path::Path) -> std::path::PathBuf {
        let path = dir.join("sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
        // Keep the listener alive for the duration of the test by leaking it: the socket
        // must exist while `validate_tmux_socket` stats it, and the test process exits soon.
        std::mem::forget(_listener);
        path
    }

    /// chela#899 3b.3b: the validator refuses every shape that is not exactly "an
    /// existing unix socket, not a symlink, not the agent's own server", and accepts a
    /// different server's socket.
    #[cfg(target_os = "linux")]
    #[test]
    fn tmux_socket_validation_refuses_bad_shapes_and_accepts_a_separate_server() {
        use super::validate_tmux_socket;

        let dir = tmux_scratch("server");
        let socket = bind_unix_socket(&dir);
        let socket_s = socket.display().to_string();
        let workspace = tmux_scratch("workspace");

        // Relative.
        assert!(validate_tmux_socket("sock", None, &workspace)
            .unwrap_err()
            .contains("absolute"));
        // Missing.
        let missing = dir.join("missing").display().to_string();
        assert!(validate_tmux_socket(&missing, None, &workspace)
            .unwrap_err()
            .contains("cannot stat"));
        // A regular file is not a socket.
        let regular = dir.join("regular");
        std::fs::write(&regular, b"x").expect("file");
        assert!(
            validate_tmux_socket(&regular.display().to_string(), None, &workspace)
                .unwrap_err()
                .contains("not a unix socket")
        );
        // An existing DIRECTORY is not a socket either (it must not pass as one).
        let directory = dir.join("subdir");
        std::fs::create_dir_all(&directory).expect("dir");
        assert!(
            validate_tmux_socket(&directory.display().to_string(), None, &workspace)
                .unwrap_err()
                .contains("not a unix socket")
        );
        // A symlink is refused even when it points at a socket.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&socket, &link).expect("symlink");
        assert!(
            validate_tmux_socket(&link.display().to_string(), None, &workspace)
                .unwrap_err()
                .contains("symlink")
        );
        // Directly under `/` has no parent directory to bind read-only.
        assert!(validate_tmux_socket("/x", None, &workspace)
            .unwrap_err()
            .contains("directory"));

        // A socket inside the workspace is refused.
        let inside = workspace.join("inside");
        let _l = std::os::unix::net::UnixListener::bind(&inside).expect("bind");
        assert!(
            validate_tmux_socket(&inside.display().to_string(), None, &workspace)
                .unwrap_err()
                .contains("inside the workspace")
        );

        // The agent's OWN server: exact path and the `$TMUX` "<path>,pid,index" form.
        let tmux = format!("{socket_s},12345,0");
        assert!(validate_tmux_socket(&socket_s, Some(&tmux), &workspace)
            .unwrap_err()
            .contains("own tmux server"));

        // The SAME socket under another name (a hard link: same device+inode) is the own
        // server too, even though no canonical path matches — the inode-alias branch.
        let alias = dir.join("alias");
        match std::fs::hard_link(&socket, &alias) {
            Ok(()) => assert!(
                validate_tmux_socket(&alias.display().to_string(), Some(&tmux), &workspace)
                    .unwrap_err()
                    .contains("own tmux server"),
                "an inode alias of the agent's own socket was accepted"
            ),
            // Some filesystems refuse `link()` on a socket; the exact-path and canonical
            // cases above still cover the own-server rule there.
            Err(error) => {
                println!("note: could not hard-link the socket for the alias case: {error}")
            }
        }

        // A DIFFERENT server is accepted and canonicalised.
        let other_dir = tmux_scratch("other");
        let other = bind_unix_socket(&other_dir);
        let accepted = validate_tmux_socket(&other.display().to_string(), Some(&tmux), &workspace)
            .expect("a separate server must be accepted");
        assert_eq!(
            accepted,
            other
                .canonicalize()
                .expect("canonical")
                .display()
                .to_string()
        );

        for path in [&dir, &workspace, &other_dir] {
            let _ = std::fs::remove_dir_all(path);
        }
    }

    /// chela#899 3b.3b S2: a socket whose DIRECTORY is a parent of the workspace is
    /// refused. The prelude's non-recursive read-only self-bind of that directory would
    /// hide the workspace mount beneath it.
    #[cfg(target_os = "linux")]
    #[test]
    fn tmux_socket_validation_refuses_a_directory_that_contains_the_workspace() {
        use super::validate_tmux_socket;

        let dir = tmux_scratch("ws-parent");
        let socket = bind_unix_socket(&dir);
        let workspace = dir.join("workspace");
        std::fs::create_dir_all(&workspace).expect("workspace");
        let error = validate_tmux_socket(&socket.display().to_string(), None, &workspace)
            .expect_err("a socket beside the workspace's parent must be refused");
        assert!(error.contains("contains the workspace"), "{error}");

        // A deeper ancestor is refused the same way.
        let deeper = workspace.join("a").join("b");
        std::fs::create_dir_all(&deeper).expect("deeper workspace");
        let error = validate_tmux_socket(&socket.display().to_string(), None, &deeper)
            .expect_err("a socket in an ancestor of the workspace must be refused");
        assert!(error.contains("contains the workspace"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#899 3b.3b S4: "directly under /" is judged on the RESOLVED path too. A parent
    /// that is a symlink to `/` would hand the prelude a parentless canonical path that
    /// fails at every launch; the validator refuses it at startup instead.
    #[cfg(target_os = "linux")]
    #[test]
    fn tmux_socket_validation_refuses_a_parent_that_resolves_to_root() {
        use super::validate_tmux_socket;

        let dir = tmux_scratch("root-link");
        let up = dir.join("up");
        std::os::unix::fs::symlink("/", &up).expect("symlink to /");
        let workspace = tmux_scratch("root-link-ws");
        let path = up.join("chela-tmux-no-such-socket").display().to_string();
        let error = validate_tmux_socket(&path, None, &workspace)
            .expect_err("a parent resolving to / must be refused");
        assert!(error.contains("not directly under /"), "{error}");
        for path in [&dir, &workspace] {
            let _ = std::fs::remove_dir_all(path);
        }
    }

    /// Off Linux the grant refuses in the gh-token-file shape instead of pretending to
    /// bind it.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn tmux_socket_validation_refuses_off_linux() {
        assert!(
            super::validate_tmux_socket("/tmp/x", None, Path::new("/workspace"))
                .unwrap_err()
                .contains("unsupported on this OS")
        );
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
    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn couples_filesystem_active_to_the_built_command() {
        for active in [true, false] {
            let status = status_with_filesystem_active(active);
            let launcher =
                build_linux_sandbox_command("printf hi", Path::new("/workspace"), &status, None)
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
    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_marker_cannot_be_spoofed_by_the_user_command() {
        let launcher = build_linux_sandbox_command(
            super::CONFINEMENT_ARGV0,
            Path::new("/workspace"),
            &status_with_filesystem_active(false),
            None,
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
    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn confinement_never_interpolates_the_user_command_into_the_script() {
        let hostile = "$(mount --bind /etc /workspace)";
        let launcher = build_linux_sandbox_command(
            hostile,
            Path::new("/workspace"),
            &status_with_filesystem_active(true),
            None,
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
    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn allowed_mounts_reach_the_prelude_only_in_allow_list_mode() {
        let mut status = status_with_filesystem_active(true);
        status.allowed_mounts = vec!["/srv/data".to_string()];

        status.filesystem_mode = FilesystemIsolationMode::AllowList;
        let allow_list =
            build_linux_sandbox_command("true", Path::new("/workspace"), &status, None)
                .expect("launcher");
        assert!(allow_list.args.iter().any(|arg| arg == "/srv/data"));
        assert!(allow_list
            .env
            .iter()
            .any(|(key, value)| key == "CHELA_SANDBOX_ALLOWED_MOUNTS" && value == "/srv/data"));

        status.filesystem_mode = FilesystemIsolationMode::WorkspaceOnly;
        let workspace_only =
            build_linux_sandbox_command("true", Path::new("/workspace"), &status, None)
                .expect("launcher");
        assert!(!workspace_only.args.iter().any(|arg| arg == "/srv/data"));
        assert!(workspace_only
            .env
            .iter()
            .any(|(key, value)| key == "CHELA_SANDBOX_ALLOWED_MOUNTS" && value.is_empty()));
    }

    /// The exported mode describes what was enforced, not what was asked for.
    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn exported_filesystem_mode_reports_off_when_nothing_is_enforced() {
        let mut status = status_with_filesystem_active(false);
        status.filesystem_mode = FilesystemIsolationMode::WorkspaceOnly;
        let launcher = build_linux_sandbox_command("true", Path::new("/workspace"), &status, None)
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
            build_linux_sandbox_command("printf ran", &workspace, &status, None).expect("launcher");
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
            build_linux_sandbox_command("printf ran", &workspace, &status, None).expect("launcher");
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
            build_linux_sandbox_command("printf ran", &workspace, &status, None).expect("launcher");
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
            None,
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
            None,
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
            build_linux_sandbox_command("printf hi", Path::new("/workspace"), &status, None)
        {
            assert!(
                launcher.program.ends_with("/unshare")
                    && Path::new(&launcher.program).is_absolute()
            );
            assert!(launcher.args.iter().any(|arg| arg == "--mount"));
            assert!(launcher.args.iter().any(|arg| arg == "--net") == status.network_active);
        }
    }

    /// chela#900: the launcher's binaries come from a fixed root-owned list, never `$PATH`.
    /// Perturbation that must turn these red: look `unshare`/`sh` up through `$PATH` again.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))] // only Linux-gated tests use it (chela#1008)
    fn confined_status() -> super::SandboxStatus {
        let mut status = crate::bash::sandbox_status_for_test(
            Some(FilesystemIsolationMode::WorkspaceOnly),
            None,
        );
        status.enabled = true;
        status.namespace_active = true;
        status.filesystem_active = true;
        status
    }

    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn launcher_binaries_are_absolute_and_path_is_fixed() {
        let launcher =
            build_linux_sandbox_command("true", Path::new("/workspace"), &confined_status(), None)
                .expect("launcher");
        assert!(
            Path::new(&launcher.program).is_absolute(),
            "{}",
            launcher.program
        );
        assert!(launcher
            .args
            .iter()
            .any(|a| a.starts_with('/') && a.ends_with("/sh")));
        assert_eq!(
            launcher
                .env
                .iter()
                .find(|(k, _)| k == "PATH")
                .map(|(_, v)| v.as_str()),
            Some(super::TRUSTED_PATH)
        );
    }

    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_launcher_binary_missing_from_the_trusted_list_fails_closed() {
        let launcher = super::build_launcher(
            "echo ran",
            Path::new("/workspace"),
            &confined_status(),
            &[],
            None,
            None,
        )
        .expect("a refusing launcher, never None (None runs unconfined)");
        assert_eq!(launcher.program, "/bin/false");
        assert!(!launcher.args.iter().any(|a| a.contains("echo ran")));
        // chela#902: the reason reaches the caller, it is not only printed to stderr.
        let why = launcher.refusal.expect("refusal reason");
        assert!(
            why.contains("not in") && why.contains("command not run"),
            "{why}"
        );
    }

    /// chela#302: a parent directory another user can write lets that user swap the checked
    /// file, so the trust check refuses it. A sticky directory (`/tmp`) is the exception.
    #[test]
    fn f302_trust_refuses_a_binary_under_a_writable_parent() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = tmp.path().canonicalize().expect("canon");
        let (open, bin) = (base.join("open"), base.join("open/bin"));
        std::fs::create_dir_all(&bin).expect("dirs");
        let git = bin.join("git");
        std::fs::write(&git, "#!/bin/sh\n").expect("write");
        let chmod = |path: &std::path::Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        };
        // Explicit modes: tempfile honours the umask (0775 under 002), which the ancestor rule refuses.
        chmod(&base, 0o755);
        chmod(&git, 0o755);
        chmod(&bin, 0o755);
        let me = std::fs::metadata(&base).expect("meta").uid();
        let dir = bin.display().to_string();
        let check = || {
            super::with_trusted_owner(me, || super::trusted_binary("git", &[dir.as_str()], None))
        };
        chmod(&open, 0o777);
        let refused = check();
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.contains("writable by others") && e.contains("open")),
            "{refused:?}"
        );
        chmod(&open, 0o1777);
        assert!(
            check().is_ok(),
            "a sticky parent is accepted: {:?}",
            check()
        );
        chmod(&open, 0o775);
        assert!(check().is_err(), "group-writable is refused");
        chmod(&open, 0o755);
        assert!(check().is_ok(), "{:?}", check());
    }

    /// chela#302: the ancestor rule, on synthetic uid and mode (no chown needed).
    #[test]
    fn f302_ancestor_ok_rule() {
        let (me, root, other) = (1000, 0, 1234);
        for (uid, mode, expected) in [
            (root, 0o755, true),
            (me, 0o755, true),
            (me, 0o700, true),
            (other, 0o755, false),
            (other, 0o1777, false),
            (root, 0o775, false),
            (root, 0o777, false),
            (root, 0o757, false),
            (root, 0o1777, true),
            (root, 0o1775, true),
            (me, 0o2775, false),
        ] {
            assert_eq!(
                super::ancestor_ok(uid, mode, me),
                expected,
                "uid {uid} mode {mode:o}"
            );
        }
    }

    /// chela#302: an ancestor that cannot be read is inconclusive, not a refusal.
    #[test]
    fn f302_unreadable_ancestor_is_unchecked() {
        let e = super::check_ancestors(Path::new("/nonexistent-chela302/dir/bin"), 0)
            .expect_err("missing ancestor");
        assert!(e.unchecked, "{}", e.message);
    }

    /// The ownership check comes first for a normal user, so the workspace check is reached
    /// by trusting the test's own uid: the same file is accepted outside the workspace and
    /// refused inside it, so the location alone decides.
    #[test]
    fn a_workspace_binary_is_never_trusted() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = std::env::temp_dir().join(format!("chela900-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (ws, elsewhere) = (root.join("ws"), root.join("elsewhere"));
        for dir in [ws.join("bin"), elsewhere.clone()] {
            std::fs::create_dir_all(&dir).expect("dir");
        }
        // A parent writable by others is refused (#302), so set the modes explicitly instead of
        // inheriting them from the umask.
        for dir in [&root, &ws, &ws.join("bin"), &elsewhere] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        for planted in [ws.join("bin/unshare"), elsewhere.join("unshare")] {
            crate::exec_support::write_executable(&planted, "#!/bin/sh\n");
        }
        let me = std::fs::metadata(&root).expect("meta").uid();
        let ws_canon = ws.canonicalize().expect("canon");
        let in_ws = ws.join("bin").display().to_string();
        let out = elsewhere.display().to_string();
        let (refused, accepted) = super::with_trusted_owner(me, || {
            (
                super::trusted_binary("unshare", &[in_ws.as_str()], Some(&ws)),
                super::trusted_binary("unshare", &[out.as_str()], Some(&ws)),
            )
        });
        let _ = (&ws_canon, std::fs::remove_dir_all(&root));
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.contains("inside the workspace")),
            "{refused:?}"
        );
        assert!(accepted.is_ok(), "{accepted:?}");
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))] // only Linux-gated tests use it (chela#1008)
    fn os(pairs: &[(&str, &str)]) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect()
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))] // only Linux-gated tests use it (chela#1008)
    fn launcher_trusted() -> Vec<(String, String)> {
        build_linux_sandbox_command("true", Path::new("/workspace"), &confined_status(), None)
            .expect("launcher")
            .env
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))] // only Linux-gated tests use it (chela#1008)
    fn host_keys(host: &[(std::ffi::OsString, std::ffi::OsString)]) -> Vec<String> {
        host.iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect()
    }

    /// chela#902 cases 1 and 4: no loader/shell search-path variable is in the host-side
    /// environment, whether it was inherited or came from operator `extra_env`.
    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn launcher_env_never_carries_search_path_variables_under_their_own_name() {
        let danger = [
            "LD_LIBRARY_PATH",
            "LD_PRELOAD",
            "LD_AUDIT",
            "GCONV_PATH",
            "LOCPATH",
            "BASH_ENV",
            "ENV",
            "IFS",
            "PYTHONPATH",
            "PATH",
        ];
        let effective: Vec<(String, String)> = danger
            .iter()
            .map(|k| ((*k).to_string(), ":/x".to_string()))
            .collect();
        let pairs: Vec<(&str, &str)> = effective
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let (host, _) = super::launcher_env(os(&pairs), &launcher_trusted());
        let keys = host_keys(&host);
        for name in danger.iter().filter(|n| **n != "PATH") {
            assert!(
                !keys.iter().any(|k| k == name),
                "{name} reached the host env: {keys:?}"
            );
        }
        // PATH is the fixed one (case 3), whatever it was.
        let path = host.iter().find(|(k, _)| k == "PATH").expect("PATH");
        assert_eq!(path.1, super::TRUSTED_PATH);
        // The model's command still gets them, under carrier names.
        let names = host
            .iter()
            .find(|(k, _)| k == super::CARRIED_NAMES_VAR)
            .expect("names")
            .1
            .to_string_lossy()
            .into_owned();
        assert!(
            names.contains("LD_PRELOAD") && names.contains("BASH_ENV"),
            "{names}"
        );
        assert!(!names.split(' ').any(|n| n == "PATH"), "{names}");
    }

    /// chela#902 case 5: the host-side allowlist is pinned, so adding a key is a reviewed diff.
    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn launcher_env_allowlist_is_pinned() {
        let (host, _) = super::launcher_env(
            os(&[
                ("TERM", "xterm"),
                ("LANG", "C"),
                ("LC_ALL", "C"),
                ("SECRET_THING", "s"),
                ("HOME", "/real/home"),
            ]),
            &launcher_trusted(),
        );
        let allowed_exact = [
            "HOME",
            "TMPDIR",
            "PATH",
            "TERM",
            "LANG",
            "CHELA_SANDBOX_FILESYSTEM_MODE",
            "CHELA_SANDBOX_ALLOWED_MOUNTS",
            super::CARRIED_NAMES_VAR,
        ];
        for key in host_keys(&host) {
            assert!(
                allowed_exact.contains(&key.as_str())
                    || key.starts_with("LC_")
                    || key.starts_with(super::CARRIER_PREFIX),
                "{key} is not on the launcher allowlist"
            );
        }
        // The launcher's HOME wins over the inherited one.
        let home = host.iter().find(|(k, _)| k == "HOME").expect("HOME");
        assert_eq!(home.1, "/workspace/.sandbox-home");
        assert!(host_keys(&host).contains(&"CHELA_INNER_SECRET_THING".to_string()));
    }

    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn launcher_env_drops_names_the_prelude_cannot_export() {
        let (host, notes) = super::launcher_env(
            os(&[("BASH_FUNC_x%%", "() { :; }"), ("A.B", "1")]),
            &launcher_trusted(),
        );
        assert!(!host_keys(&host).iter().any(|k| k.contains("BASH_FUNC")));
        assert_eq!(notes.len(), 2, "{notes:?}");
    }

    /// The Command a confined run is spawned with holds exactly the rebuilt environment.
    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn isolate_launcher_env_clears_the_inherited_environment() {
        let mut command = std::process::Command::new("/bin/true");
        command.env("LD_PRELOAD", "./evil.so").env("KEEP_ME", "1");
        let notes = super::isolate_launcher_env(&mut command, &launcher_trusted(), None);
        let keys: Vec<String> = command
            .get_envs()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        assert!(!keys.iter().any(|k| k == "LD_PRELOAD"), "{keys:?}");
        assert!(
            keys.contains(&"CHELA_INNER_LD_PRELOAD".to_string()),
            "{keys:?}"
        );
        assert!(notes.is_empty(), "{notes:?}");
        // Whatever the process inherited is not in the list either: it was cleared.
        assert!(
            keys.iter().all(|k| {
                ["HOME", "TMPDIR", "PATH", "TERM", "LANG"].contains(&k.as_str())
                    || k.starts_with("LC_")
                    || k.starts_with("CHELA_")
            }),
            "{keys:?}"
        );
    }

    /// chela#902 case 7: every host-side spawn is built by `host_command`: cleared env (the
    /// allowlist and the fixed PATH only), cwd `/`. The scan makes a second constructor in this
    /// file a reviewed diff; the run proves the helper really clears.
    #[test]
    fn host_side_spawns_go_through_one_helper() {
        let source = include_str!("sandbox.rs");
        // chela#910: the cut moved from the first `#[cfg(test)]` to the test module marker —
        // the file now carries test-only seams (probe seeding, launcher-refusal force, warn
        // counter) in production position, all `#[cfg(test)]`, none of them a Command
        // constructor. The scan's intent is unchanged: production code, one Command::new.
        let production = &source[..source.find("#[cfg(test)]\nmod ").expect("test module")];
        assert_eq!(
            production.matches("Command::new(").count(),
            1,
            "a host-side process must be built by host_command, the only Command::new here"
        );
        // chela#903: `bash.rs` builds the launcher through `base_command`; its only own
        // constructor is the unsandboxed `-lc` fallback.
        let bash = include_str!("bash.rs");
        let bash_production = &bash[..bash.find("#[cfg(test)]\nmod ").expect("test module")];
        assert_eq!(
            bash_production.matches("Command::new(").count(),
            1,
            "bash.rs: a launcher must come from base_command, not a new Command::new"
        );
        assert!(bash_production.contains("base_command(launcher.program)"));
        // chela#279: the poisoned variable is planted on a child process only (below), never
        // on this one: `set_var` here raced every other test's `getenv`.
        let out = std::process::Command::new(std::env::current_exe().expect("current_exe"))
            .args([
                "--exact",
                "sandbox::tests::host_command_clears_a_poisoned_env_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CHELA_TEST_POISON_902", "1")
            .output()
            .expect("child");
        // "1 passed" proves the child test ran; the marker proves the poison reached it.
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success()
                && stdout.contains("1 passed")
                && stdout.contains("poison-seen=Some(\"1\")"),
            "child failed or did not run: {stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Body of the poison check in the test above. Valid in a normal run too (no poison, so it
    /// only proves the fixed environment).
    #[test]
    fn host_command_clears_a_poisoned_env_child() {
        println!(
            "poison-seen={:?}",
            std::env::var("CHELA_TEST_POISON_902").ok()
        );
        let mut command = super::host_command("/usr/bin/env");
        assert_eq!(command.get_current_dir(), Some(Path::new("/")));
        let out = command.output().expect("env");
        // SAFETY: inspect only the forked child's mask after the host command's hook.
        #[cfg(unix)]
        unsafe {
            use std::os::unix::process::CommandExt;
            command.pre_exec(|| {
                let mut set = std::mem::zeroed();
                libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut set);
                if libc::sigismember(&set, libc::SIGTERM) == 1 {
                    libc::_exit(42);
                }
                Ok(())
            });
            let mut set = std::mem::zeroed();
            let mut old = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGTERM);
            assert_eq!(libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old), 0);
            let child = command.output();
            libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
            assert!(
                child.unwrap().status.success(),
                "child inherited blocked SIGTERM"
            );
        }
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(!text.contains("CHELA_TEST_POISON_902"), "{text}");
        assert!(!text.contains("HOME="), "{text}");
        assert!(
            text.lines()
                .any(|l| l == format!("PATH={}", super::TRUSTED_PATH)),
            "{text}"
        );
    }

    /// chela#903 Invariant, every mode: the launcher `prepare_command` returns runs from `/`
    /// with only the allowlisted/fixed environment; the model's loader variables travel only
    /// under `CHELA_INNER_*`.
    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn every_launcher_mode_is_spawned_from_root_with_a_fixed_environment() {
        let extra: std::collections::HashMap<String, String> = [
            ("LD_PRELOAD", "/w/l.so"),
            ("GCONV_PATH", "/w"),
            ("LD_AUDIT", "/w/a.so"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        for (fs, net) in [(true, false), (false, true), (false, false)] {
            let mut status = confined_status();
            status.filesystem_active = fs;
            status.network_active = net;
            status.namespace_active = !net;
            let mut notes = Vec::new();
            let command = crate::bash::prepare_command(
                "true",
                Path::new("/workspace"),
                &status,
                false,
                Some(&extra),
                &mut notes,
                None,
                None,
                None,
            );
            assert_eq!(
                command.get_current_dir(),
                Some(Path::new("/")),
                "fs={fs} net={net}"
            );
            let envs: std::collections::BTreeMap<String, String> = command
                .get_envs()
                .filter_map(|(k, v)| Some((k.to_str()?.to_string(), v?.to_str()?.to_string())))
                .collect();
            for key in envs.keys() {
                assert!(
                    ["TERM", "LANG", "PATH", "HOME", "TMPDIR"].contains(&key.as_str())
                        || key.starts_with("LC_")
                        || key.starts_with("CHELA_"),
                    "{key} reached a host-side process (fs={fs} net={net})"
                );
            }
            assert_eq!(
                envs.get("PATH").map(String::as_str),
                Some(super::TRUSTED_PATH)
            );
            assert_eq!(
                envs.get("CHELA_INNER_LD_PRELOAD").map(String::as_str),
                Some("/w/l.so")
            );
            assert!(envs[super::CARRIED_NAMES_VAR].contains("GCONV_PATH"));
        }
    }

    /// chela#902 case 7: the probe's Command has the helper's environment and cwd.
    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn probe_command_is_built_like_the_launcher() {
        let probe = super::probe_command(
            Path::new("/usr/bin/unshare"),
            Path::new("/bin/sh"),
            Path::new("/tmp/probe"),
        );
        let reference = super::host_command("/usr/bin/unshare");
        assert_eq!(probe.get_current_dir(), Some(Path::new("/")));
        assert_eq!(
            probe.get_envs().collect::<Vec<_>>(),
            reference.get_envs().collect::<Vec<_>>()
        );
        let mut launcher = std::process::Command::new("/usr/bin/unshare");
        super::isolate_launcher_env(&mut launcher, &launcher_trusted(), None);
        assert_eq!(launcher.get_current_dir(), Some(Path::new("/")));
    }

    /// chela#902 case 9: the command's own PATH reaches it (as the carrier the prelude
    /// restores), the host side keeps the fixed one; a network-only launcher keeps PATH alone.
    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_inner_path_is_carried_not_dropped() {
        let (host, notes) = super::launcher_env(
            os(&[("PATH", "/opt/tool/bin:/usr/bin")]),
            &launcher_trusted(),
        );
        let get = |k: &str| host.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        assert_eq!(get("PATH").expect("PATH"), super::TRUSTED_PATH);
        assert_eq!(
            get("CHELA_INNER_PATH").expect("carrier"),
            "/opt/tool/bin:/usr/bin"
        );
        let names = get(super::CARRIED_NAMES_VAR).expect("names");
        assert!(!names.to_string_lossy().contains("PATH"), "{names:?}");
        assert!(notes.is_empty(), "{notes:?}");

        let mut network_only = confined_status();
        network_only.filesystem_active = false;
        network_only.network_active = true;
        let launcher =
            build_linux_sandbox_command("true", Path::new("/workspace"), &network_only, None)
                .expect("launcher");
        assert!(!launcher.restricts_filesystem());
        // The launcher's own PATH is the fixed one; the command's travels as CHELA_INNER_PATH.
        assert!(launcher
            .env
            .iter()
            .any(|(k, v)| k == "PATH" && v == super::TRUSTED_PATH));
    }

    /// chela#902 case 10: no carried name may collide with the prelude's own variables.
    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn carried_names_cannot_take_prelude_variable_names() {
        let (host, notes) = super::launcher_env(
            os(&[
                ("__chela_program", "evil"),
                ("program", "p"),
                ("v", "1"),
                ("n", "2"),
            ]),
            &launcher_trusted(),
        );
        let names = host
            .iter()
            .find(|(k, _)| k == super::CARRIED_NAMES_VAR)
            .expect("names")
            .1
            .to_string_lossy()
            .into_owned();
        assert_eq!(names, "n program v", "{names}");
        assert!(!host_keys(&host).iter().any(|k| k.contains("__chela_")));
        assert!(
            notes.iter().any(|n| n.contains("__chela_program")),
            "{notes:?}"
        );
        let prelude = super::confinement_prelude();
        assert!(prelude.contains("__chela_program=\"$3\""));
        assert!(
            !prelude.contains("\nprogram="),
            "the prelude still uses `program`"
        );
    }

    /// chela#902: the reserved-name, operator-ignored, non-UTF-8 and function notes exist.
    // Linux-only (chela#1008): exercises the `unshare` launcher, which is only built on Linux (macOS takes the refused/unconfined path, see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn launcher_notes_name_what_was_not_passed_on() {
        use std::os::unix::ffi::OsStringExt;
        let mut effective = os(&[
            ("CHELA_INNER_X", "1"),
            ("BASH_FUNC_a%%", "() { :; }"),
            ("BASH_FUNC_b%%", "() { :; }"),
        ]);
        effective.push((
            std::ffi::OsString::from_vec(b"BAD\xff".to_vec()),
            "v".into(),
        ));
        let (_, notes) = super::launcher_env(effective, &launcher_trusted());
        let all = notes.join("\n");
        assert!(all.contains("CHELA_INNER_X is reserved"), "{all}");
        assert!(all.contains("non-UTF-8") && all.contains("BAD"), "{all}");
        assert!(all.contains("2 exported shell function"), "{all}");

        let mut command = std::process::Command::new("/bin/true");
        let operator: std::collections::HashMap<String, String> = [
            ("HOME".to_string(), "/elsewhere".to_string()),
            ("PATH".to_string(), "/opt/bin".to_string()),
        ]
        .into();
        command.envs(&operator);
        let notes = super::isolate_launcher_env(&mut command, &launcher_trusted(), Some(&operator));
        assert!(
            notes
                .iter()
                .any(|n| n.contains("HOME is fixed by the sandbox launcher")),
            "{notes:?}"
        );
        assert!(!notes.iter().any(|n| n.contains("PATH")), "{notes:?}");
    }

    /// chela#902: the refusal reaches the model; `monitor_start` finds it among the notes.
    #[test]
    fn a_launcher_refusal_is_found_among_the_notes() {
        let launcher = super::refused_launcher("nothing trusted");
        let refusal = launcher.refusal.expect("refusal");
        let notes = vec!["other".to_string(), refusal.clone()];
        assert_eq!(super::launcher_refusal(&notes), Some(refusal.as_str()));
        assert!(refusal.contains("nothing trusted"));
        assert_eq!(super::launcher_refusal(&["other".to_string()]), None);
    }

    // ------------------------------------------------ chela#285: linked worktree git grant

    /// `$6` carries the common dir (empty without a grant), the prelude reads and shifts it, and
    /// the path is never spliced into the script. Runs on every OS: the argv is plain data.
    #[test]
    fn b285_confinement_argv_carries_git_common() {
        let argv = |git: Option<&str>| {
            super::confinement_argv(
                Path::new("/bin/sh"),
                Path::new("/w/.sandbox-root"),
                Path::new("/w"),
                &["/opt/m".to_string()],
                "true",
                true,
                None,
                git,
            )
        };
        let hostile = "/r/m \"x\") $(touch pwn)";
        let (with, without) = (argv(Some(hostile)), argv(None));
        assert_eq!(with[9], hostile, "control: $6 is the grant");
        assert_eq!((without[9].as_str(), without[10].as_str()), ("", "/opt/m"));
        assert_eq!(with[10], "/opt/m", "the mounts follow $6");
        assert!(!with[2].contains(hostile) && !with[2].contains("touch pwn"));
        let prelude = &with[2];
        assert!(prelude.contains("git_common=\"$6\"\nshift 6\n"));
        let at = |needle: &str| prelude.find(needle).unwrap_or_else(|| panic!("{needle}"));
        let stage = at("stage_allowed_mount \"$newroot/.allow-stage/git\" \"$git_common\"");
        assert!(
            at("pwd -P)\" != \"$git_common\"") < stage,
            "re-check before staging"
        );
        assert!(stage < at("pivot_root . .oldroot"));
        let mount = at("mount --rbind /.allow-stage/git \"$git_common\"");
        assert!(at("relocate_staged_mounts \"/.allow-stage/.manifest\"") < mount);
        assert!(
            mount < at("remount_recursive_ro \"$git_common\"")
                && mount < at("rm -rf /.allow-stage")
        );
    }

    /// The prelude is still valid shell with the new block (the Linux-only runs cannot catch a
    /// syntax slip on a Mac).
    #[test]
    fn b285_prelude_is_valid_shell() {
        let out = std::process::Command::new("/bin/sh")
            .args(["-n", "-c", &super::confinement_prelude()])
            .output()
            .expect("sh");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A worktree fixture whose workspace also has the `.sandbox-root` the prelude needs.
    #[cfg(target_os = "linux")]
    fn linux_worktree(tag: &str) -> super::worktree::tests::Fx {
        let f = super::worktree::tests::Fx::new(tag);
        super::worktree::tests::mkdir(&f.ws.join(".sandbox-root"));
        f
    }

    #[cfg(target_os = "linux")]
    fn worktree_launcher(
        f: &super::worktree::tests::Fx,
        mode: FilesystemIsolationMode,
        command: &str,
    ) -> super::LinuxSandboxCommand {
        let mut status = status_with_filesystem_active(true);
        status.filesystem_mode = mode;
        super::build_launcher(
            command,
            &f.ws,
            &status,
            &super::TRUSTED_BIN_DIRS,
            None,
            Some(&f.home),
        )
        .expect("launcher")
    }

    /// B3/B14/B17 on Linux: the grant reaches `$6`, with a pathless note, only in the two
    /// workspace modes; a newline in C is refused.
    #[cfg(target_os = "linux")]
    #[test]
    fn b285_build_launcher_passes_the_grant_only_in_workspace_modes() {
        let f = linux_worktree("argv");
        let c = f.c.display().to_string();
        let ro = worktree_launcher(&f, FilesystemIsolationMode::WorkspaceReadOnly, "true");
        assert!(ro.args.contains(&c), "control: the grant is in argv");
        assert!(ro.notes.len() == 1 && !ro.notes[0].contains(&c));
        let ww = worktree_launcher(&f, FilesystemIsolationMode::WorkspaceOnly, "true");
        assert!(ww.args.contains(&c));
        let allow = worktree_launcher(&f, FilesystemIsolationMode::AllowList, "true");
        assert!(
            !allow.args.contains(&c) && allow.notes.is_empty(),
            "allow-list is unchanged"
        );
        let nl = linux_worktree_named("argv-nl", "m\nx");
        let refused = worktree_launcher(&nl, FilesystemIsolationMode::WorkspaceOnly, "true");
        assert!(
            !refused.args.iter().any(|a| a.contains("m\nx")),
            "newline refused"
        );
    }

    #[cfg(target_os = "linux")]
    fn linux_worktree_named(tag: &str, common: &str) -> super::worktree::tests::Fx {
        let f = super::worktree::tests::Fx::named(tag, common);
        super::worktree::tests::mkdir(&f.ws.join(".sandbox-root"));
        f
    }

    #[cfg(target_os = "linux")]
    fn run_launcher(l: &super::LinuxSandboxCommand) -> std::process::Output {
        std::process::Command::new(&l.program)
            .args(&l.args)
            .output()
            .expect("child should run")
    }

    /// Skip like the other confinement tests, but with `CHELA_B285_MUST_RUN=1` (set it on the
    /// Linux host that is supposed to confine) a skip is a failure, so it cannot pass as a run.
    #[cfg(target_os = "linux")]
    fn skip_b285(name: &str) -> bool {
        let skipped = skip_unless_confinement_supported(name);
        assert!(
            !(skipped && std::env::var_os("CHELA_B285_MUST_RUN").is_some()),
            "{name} was skipped but CHELA_B285_MUST_RUN is set"
        );
        skipped
    }

    /// B1/B2: the confined child reads the common dir and cannot write it, in both modes.
    #[cfg(target_os = "linux")]
    #[test]
    fn b285_confined_worktree_reads_common_ro() {
        if skip_b285("b285_confined_worktree_reads_common_ro") {
            return;
        }
        for mode in [
            FilesystemIsolationMode::WorkspaceReadOnly,
            FilesystemIsolationMode::WorkspaceOnly,
        ] {
            let f = linux_worktree("run");
            let c = f.c.display();
            let script = format!(
                "cat '{c}/HEAD' && cat '{c}/worktrees/n/gitdir' >/dev/null && ls '{c}/objects' \
                 && ! touch '{c}/x' 2>/dev/null && ! rm '{c}/HEAD' 2>/dev/null && echo ok"
            );
            let out = run_launcher(&worktree_launcher(&f, mode, &script));
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("ref: refs/heads/main") && stdout.ends_with("ok\n"),
                "{out:?}"
            );
            assert!(!f.c.join("x").exists() && f.c.join("HEAD").exists());
        }
    }

    /// B16: C swapped for a symlink after validation. The prelude refuses and nothing runs.
    #[cfg(target_os = "linux")]
    #[test]
    fn b285_prelude_refuses_swapped_common() {
        if skip_b285("b285_prelude_refuses_swapped_common") {
            return;
        }
        let f = linux_worktree("swap");
        // Inside the workspace, the one dir the launcher binds writable: a write elsewhere
        // exits 0 in the child and never reaches the host.
        let marker = f.ws.join("ran");
        let command = format!("touch '{}'", marker.display());
        let launcher = worktree_launcher(&f, FilesystemIsolationMode::WorkspaceOnly, &command);
        let ok = run_launcher(&launcher);
        assert!(
            ok.status.success() && marker.exists(),
            "control: the grant runs: {ok:?}"
        );
        std::fs::remove_file(&marker).unwrap();
        let moved = f.base.join("moved.git");
        std::fs::rename(&f.c, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &f.c).unwrap();
        let out = run_launcher(&launcher);
        assert!(!out.status.success() && !marker.exists(), "{out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("git common dir"),
            "{out:?}"
        );
    }

    /// chela#902: an unreadable directory entry is named, not reported as "not in".
    #[test]
    fn trusted_binary_names_an_io_error_instead_of_missing() {
        let root = std::env::temp_dir().join(format!("chela902-loop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("dir");
        std::os::unix::fs::symlink(root.join("unshare"), root.join("unshare")).expect("loop");
        let dir = root.display().to_string();
        let error = super::trusted_binary("unshare", &[dir.as_str()], None).expect_err("loop");
        let _ = std::fs::remove_dir_all(&root);
        assert!(error.contains("could not be checked"), "{error}");
    }
}
