//! `bash` tool: subprocess execution with an optional namespace sandbox.
//!
//! Derived from claw-code `runtime/bash.rs` (283 LOC). Divergences, each logged in
//! PATCHES.md — unnumbered on purpose, so adding one does not leave a stale total behind:
//!
//! - how the sandbox profile is sourced (see `sandbox_status_for_input`)
//! - unconditional environment hardening for every child (see `harden_env!`)

use std::collections::HashMap;
use std::env;
use std::io;
use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;

use chela_providers::process_group::TrackedGroup;

use chela_context::redactor::SecretRedactor;
use chela_kernel::capability::SUBAGENT_ENV;
#[cfg(unix)]
use chela_policy::child_env::clear_signal_mask;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::Command as TokioCommand;
use tokio::runtime::Builder;

/// Wall-clock ceiling applied when the caller does not pass `timeout` (chela#31 item 3).
///
/// Without it, `bash {"command":"sleep infinity"}` hangs the harness with no way out.
///
/// The value is **chosen, not inherited**: the vendored snapshot has no default to anchor
/// to — claw-code `runtime/bash.rs` has the same `if let Some(timeout_ms)` shape and its
/// tool spec only says `minimum: 1`. 120 s is Claude Code's own `bash` default, which makes
/// it the value the models driving this harness were trained against. Callers that need
/// longer pass `timeout` explicitly, and the tool spec says so — a default nobody is told
/// about is a trap.
pub const DEFAULT_TIMEOUT_MS: u64 = 120_000;

/// Ceiling on a caller-supplied `timeout`, so an absurd value cannot re-open the hang the
/// default closes. 600 s matches Claude Code's `bash` maximum. Advertised in the tool spec
/// and clamped here, so the two cannot disagree.
pub const MAX_TIMEOUT_MS: u64 = 600_000;

/// Ceiling on captured stdout+stderr before the child is killed (chela#31 item 3).
///
/// Without it, `cat /dev/urandom` grows the harness until the OOM killer arrives, long
/// before the 30k render ceiling downstream can ever apply. 10 MiB is far above any real
/// tool output and far below anything that threatens the process.
const MAX_CAPTURED_OUTPUT_BYTES: usize = 10 * 1024 * 1024;

/// Read chunk for the capture loop.
const CAPTURE_CHUNK_BYTES: usize = 64 * 1024;

/// Grace allowed for collecting a child that has already been SIGKILLed.
///
/// This bounds the reap, not the whole `run_capped` call. Group kill attempts can also
/// spend time stopping members or retrying EPERM after the deadline. A caller-provided
/// timeout bounds command execution, not cleanup.
///
/// A grace exists at all because `wait()` on a SIGKILLed child is not instantaneous and is not
/// guaranteed: a process in uninterruptible sleep does not die until its I/O completes. The
/// alternative to a bound here is waiting forever, which is the defect this whole change
/// removes — so the grace expires, the run reports `reap_failed`, and the caller learns that a
/// process may still exist. An orphan that is REPORTED is strictly better than a hang.
const REAP_GRACE_MS: u64 = 2_000;

use crate::sandbox::{
    base_command, build_os_sandbox_command, isolate_launcher_env, launcher_refusal,
    resolve_sandbox_status_for_request, warn_unconfined, FilesystemIsolationMode, SandboxConfig,
    SandboxStatus,
};

const GH_ENV_KEYS: &[&str] = &[
    "GH_CONFIG_DIR",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
    "XDG_CONFIG_HOME",
];

/// chela#899 3b.3b: variables that would point the confined command at the agent's own
/// tmux server (or one of its panes) instead of the opted-in socket.
const TMUX_ENV_KEYS: &[&str] = &["TMUX", "TMUX_PANE"];

/// Env vars scrubbed from every `bash` child, by exact name (shared list, chela#1288 F6).
const SCRUBBED_ENV_KEYS: [&str; 11] = chela_policy::child_env::CREDENTIAL_ENV_KEYS;

/// Env var prefixes scrubbed from every `bash` child.
///
/// Prefix matching rather than an exact list so a future `ANTHROPIC_*` secret does not
/// silently start leaking the day it is introduced.
const SCRUBBED_ENV_PREFIXES: [&str; 2] = ["ANTHROPIC_", "CHELA_"];

/// chela#938: the one-line note for a `dangerouslyDisableSandbox: false` that changed nothing.
const IGNORED_FALSE_NOTE: &str =
    "chela: dangerouslyDisableSandbox: false ignored: no confining operator sandbox preset, so bash runs unconfined";

/// Names of the variables this process would leak to a child, for the hardening step,
/// plus the shell startup-injection variables (chela#893).
fn env_keys_to_scrub(keys: impl Iterator<Item = std::ffi::OsString>) -> Vec<std::ffi::OsString> {
    keys.filter(|key| {
        let name = key.to_string_lossy();
        SCRUBBED_ENV_KEYS.contains(&name.as_ref())
            || SCRUBBED_ENV_PREFIXES
                .iter()
                .any(|prefix| name.starts_with(prefix))
            || chela_policy::child_env::STARTUP_INJECTION_KEYS.contains(&name.as_ref())
            || name.starts_with(chela_policy::child_env::STARTUP_INJECTION_PREFIX)
    })
    .collect()
}

/// Strip credential-bearing vars and pin `HOME`/`TMPDIR` into the workspace.
///
/// Applies to EVERY spawned child, sandboxed or not. Two reasons it is unconditional
/// (PR #20 review F5):
///
/// 1. `HOME` was redirected only when `filesystem_active` was set. When the sandbox
///    default flipped to off, that redirection silently stopped happening.
/// 2. Neither branch cleared inherited env, so `ANTHROPIC_API_KEY`,
///    `ANTHROPIC_AUTH_TOKEN`, and `CHELA_HOME` were readable by any tool call.
///
/// # This is NOT a credential boundary
///
/// An earlier version of this comment said `HOME` is pinned because the real `$HOME` "is
/// exactly where credentials.json lives", implying this function protects the credential
/// store. **It does not** (PR #20 review R2-H2). It is defense-in-depth against env-var
/// scraping, nothing more. Two reasons it cannot be a boundary:
///
/// - The file tools do not go through here at all. Credential-store protection comes from
///   workspace confinement in `file_ops::normalize_path`.
/// - Pinning `HOME` is cosmetic without filesystem isolation: a child can still name any
///   absolute path, and `/proc/<pid>/environ` of the parent still holds the pre-scrub
///   environment. Accepted residual of the sanctioned `enabled: false` default; the real
///   boundary at bench time is the external bwrap wrapper (Phase 0 design). Recorded in
///   PATCHES.md.
///
/// This is a scrub-list, not an allowlist: `PATH` and friends still pass through because
/// `sh -lc` needs them. A full allowlist belongs with the v1 policy engine.
macro_rules! harden_env {
    ($command:expr, $cwd:expr, $background:expr) => {{
        let real_home = std::env::var("HOME").unwrap_or_default();
        let keys = env::vars_os().map(|(key, _)| key).chain(overlay_keys());
        for key in env_keys_to_scrub(keys) {
            $command.env_remove(key);
        }
        // chela#157: the `CHELA_` scrub must not turn a chela the command starts into a full
        // session, so a child process marks its command a child too (the marker only narrows).
        if child_process() {
            $command.env(chela_policy::child_env::MCP_CHILD_ENV, "1");
        }
        prepare_sandbox_dirs($cwd, $background);
        $command.env("HOME", $cwd.join(".sandbox-home"));
        $command.env("TMPDIR", $cwd.join(".sandbox-tmp"));
        // chela#564: gh CLI needs its config dir for auth after HOME redirect.
        // GH_CONFIG_DIR is not in env_keys_to_scrub (it's a path, not a credential).
        let gh_config = std::path::PathBuf::from(&real_home).join(".config/gh");
        if gh_config.is_dir() {
            $command.env("GH_CONFIG_DIR", &gh_config);
        }
    }};
}

/// `deny_unknown_fields` refuses keys this struct does not name — without it serde accepted
/// any extra key silently.
///
/// It does **not** make the advertised schema exactly true, and saying so would be the kind
/// of claim this repo treats as a defect: the spec in `lib.rs` advertises four properties
/// while this struct accepts nine. `run_in_background` is read for compatibility but
/// rejected when true. The other four extra ones (`namespaceRestrictions`,
/// `isolateNetwork`, `filesystemMode`, `allowedMounts`) are chela additions that predate
/// this change and are still honoured for the sandbox-narrowing directions. The one that
/// could WIDEN the sandbox — `allowedMounts` — is ignored at
/// `sandbox_status_for_input`; see the note there. Closing the remaining gap means either
/// advertising the fields or dropping them, which is a tool-surface decision, and it is
/// recorded as an open residual in PATCHES.md.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BashCommandInput {
    pub command: String,
    pub timeout: Option<u64>,
    pub description: Option<String>,
    #[serde(rename = "run_in_background")]
    pub run_in_background: Option<bool>,
    #[serde(rename = "dangerouslyDisableSandbox")]
    pub dangerously_disable_sandbox: Option<bool>,
    #[serde(rename = "namespaceRestrictions")]
    pub namespace_restrictions: Option<bool>,
    #[serde(rename = "isolateNetwork")]
    pub isolate_network: Option<bool>,
    #[serde(rename = "filesystemMode")]
    pub filesystem_mode: Option<FilesystemIsolationMode>,
    #[serde(rename = "allowedMounts")]
    pub allowed_mounts: Option<Vec<String>>,
    /// Secret env vars injected into the child process only (chela#491).
    /// Set by the kernel from `LoadedSecrets.env_vars`; never serialised.
    #[serde(skip)]
    pub extra_env: Option<HashMap<String, String>>,
    /// Exact-value redactor applied to stdout/stderr before the output
    /// reaches the model's context window (chela#491).
    #[serde(skip)]
    pub redactor: Option<SecretRedactor>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BashCommandOutput {
    pub stdout: String,
    pub stderr: String,
    #[serde(rename = "rawOutputPath")]
    pub raw_output_path: Option<String>,
    pub interrupted: bool,
    #[serde(rename = "isImage")]
    pub is_image: Option<bool>,
    #[serde(rename = "backgroundTaskId")]
    pub background_task_id: Option<String>,
    #[serde(rename = "backgroundedByUser")]
    pub backgrounded_by_user: Option<bool>,
    #[serde(rename = "assistantAutoBackgrounded")]
    pub assistant_auto_backgrounded: Option<bool>,
    #[serde(rename = "dangerouslyDisableSandbox")]
    pub dangerously_disable_sandbox: Option<bool>,
    #[serde(rename = "returnCodeInterpretation")]
    pub return_code_interpretation: Option<String>,
    #[serde(rename = "noOutputExpected")]
    pub no_output_expected: Option<bool>,
    #[serde(rename = "structuredContent")]
    pub structured_content: Option<Vec<serde_json::Value>>,
    #[serde(rename = "persistedOutputPath")]
    pub persisted_output_path: Option<String>,
    #[serde(rename = "persistedOutputSize")]
    pub persisted_output_size: Option<u64>,
    #[serde(rename = "sandboxStatus")]
    pub sandbox_status: Option<SandboxStatus>,
    /// `true` when the returned output is **incomplete for any reason** — the byte cap, a
    /// pipe read error, or the deadline. Which reason is in `returnCodeInterpretation`.
    ///
    /// chela divergence (chela#31 item 3, logged in PATCHES.md). It is in the returned
    /// struct rather than in a log line on purpose: a short result that reads as complete
    /// is exactly the silent failure the cap exists to prevent.
    #[serde(rename = "outputTruncated")]
    pub output_truncated: Option<bool>,
}

/// chela#567 MILESTONE-PROVENANCE: the milestone a bash call proved, from its typed
/// command, typed exit and fixed evidence lines in the complete output; else `None`.
/// The command must be one program (after `cd <relative-path> &&` prefixes and one
/// trailing ` 2>&1`), so the exit code is that program's own. Any shell metacharacter or
/// quote anywhere rejects it (R1: when in doubt, no tick). R2: so does anything that runs
/// another program or checks another tree or repo: a leading `NAME=value` assignment, a
/// `cd` that can leave the workspace, `--manifest-path`, `--config`, `-Z…`,
/// `gh -R`/`--repo`, and lint levels lowered after `--`. R3: the `cd` target resolved against `cwd` (the bash call's
/// working directory, the workspace root) must stay inside it (no symlink out; no
/// `cwd` or an unresolvable target is no tick); `--print` anywhere, and after `--` any
/// clippy arg that is not a lint level and a lint name, are no tick.
pub(crate) fn milestone(
    command: &str,
    cwd: Option<&std::path::Path>,
    status: chela_context::ResultStatus,
    out: &BashCommandOutput,
) -> Option<chela_context::Milestone> {
    use chela_context::{Milestone, ResultStatus};
    if !matches!(status, ResultStatus::Clean | ResultStatus::Exit(0)) || out.interrupted {
        return None;
    }
    let plain = |w: &str| {
        !w.is_empty()
            && w.chars()
                .all(|c| c.is_ascii_alphanumeric() || "_./~+-@,:%".contains(c))
    };
    let mut rest = command.trim();
    // R2: relative, no `..`, not `-` or `~` (OLDPWD, home): it stays under the workspace.
    let inside = |p: &str| {
        plain(p) && !p.starts_with(['/', '~', '-']) && !p.split('/').any(|part| part == "..")
    };
    let mut target = cwd.map(std::path::Path::to_path_buf);
    let mut moved = false;
    while let Some((arg, tail)) = rest.strip_prefix("cd ").and_then(|t| t.split_once("&&")) {
        // R1: the cd target is one plain path; anything else is not a prefix we strip.
        if !inside(arg.trim()) {
            return None;
        }
        target = target.map(|t| t.join(arg.trim()));
        moved = true;
        rest = tail.trim_start();
    }
    // R3: resolved (symlinks followed) the target is still under the root.
    // #1360: the nearest `.git` above it must be this workspace's own, so a nested
    // repo or submodule does not tick.
    if moved {
        let root = cwd?.canonicalize().ok()?;
        let resolved = target?.canonicalize().ok()?;
        if !resolved.starts_with(&root) {
            return None;
        }
        // chela#68: deliberately left on the bare `.git` check, not `repo_root`. An empty nested
        // `.git` stops this walk and the milestone does not tick: fail-safe.
        let mut dir = Some(resolved.as_path());
        let git = loop {
            let at = dir?;
            let candidate = at.join(".git");
            if candidate.exists() {
                break candidate;
            }
            dir = at.parent();
        };
        if git.canonicalize().ok()? != root.join(".git").canonicalize().ok()? {
            return None;
        }
    }
    let rest = rest.strip_suffix(" 2>&1").unwrap_or(rest);
    let bad = [
        "|", ";", "&", "\n", "\r", "`", "$", ">", "<", "\"", "'", "\\", "(", ")", "{", "}", "*",
        "?", "!", "#", "[", "]",
    ];
    if bad.iter().any(|b| rest.contains(b)) {
        return None;
    }
    let words: Vec<&str> = rest.split_whitespace().collect();
    // R2: `PATH=…`, `CARGO=…`, `GH_REPO=…`, `RUSTFLAGS=…`: the program or its target is
    // not the typed one, so any leading assignment is no tick.
    if words.first().is_some_and(|w| w.contains('=')) {
        return None;
    }
    // A flag, or its `--flag=value` form.
    let has = |flags: &[&str]| {
        words.iter().any(|w| {
            flags
                .iter()
                .any(|f| w == f || w.strip_prefix(f).is_some_and(|t| t.starts_with('=')))
        })
    };
    let stdout: Vec<String> = out.stdout.lines().map(evidence_line).collect();
    let stderr: Vec<String> = out.stderr.lines().map(evidence_line).collect();
    let both = || stdout.iter().chain(stderr.iter()).map(String::as_str);
    // #1360: exactly `https://github.com/<owner>/<repo>/pull/<N>`, nothing else on the line.
    let pr_url = |l: &String| {
        let Some(rest) = l.strip_prefix("https://github.com/") else {
            return false;
        };
        let mut parts = rest.split('/');
        let (Some(owner), Some(repo), Some("pull"), Some(n), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return false;
        };
        let owner_ok = {
            let bytes = owner.as_bytes();
            !bytes.is_empty()
                && bytes
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || *c == b'-')
                && !owner.starts_with('-')
                && !owner.ends_with('-')
        };
        let repo_ok = !repo.is_empty()
            && repo
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c));
        let number_ok = {
            let bytes = n.as_bytes();
            !bytes.is_empty() && bytes.iter().all(|c| c.is_ascii_digit()) && bytes[0] != b'0'
        };
        owner_ok && repo_ok && number_ok
    };
    const INFO: &[&str] = &["--help", "-h", "--version", "-V"];
    // R2: another repo's checks, another tree's tests or lint. R3: `--print` is a query.
    // #1360: `--config` and `-Z…` can cap lints or change what cargo builds.
    if has(&["--repo", "--manifest-path", "--print", "--config"])
        || words
            .iter()
            .any(|w| w.starts_with("-R") || w.starts_with("-Z"))
    {
        return None;
    }
    // R2/R3: after `--` only `-D`/`-W`/`-F` (or `--deny`/`--warn`/`--forbid`) and a lint
    // name; anything else (`-A`, `--allow`, `--print=cfg`, …) is no tick. No capped lints.
    let lint_args = lint_levels_only(words.iter().skip_while(|w| **w != "--").skip(1).copied())
        && !has(&["--cap-lints"]);
    match words[..] {
        ["gh", "pr", "create", ..] if !has(INFO) && !has(&["--dry-run", "--web", "-w"]) => {
            stdout.iter().any(pr_url).then_some(Milestone::Pr)
        }
        // R6 I1: gh exits 0 for cancelled (printed `fail`) and skipped checks, so exit 0
        // is not "all passed": tick only on gh's own table, every row passed or skipped
        // and at least one passed.
        // #1360: only this branch (no argument) or a bare PR number. A URL or
        // `owner/repo#N` names another repository.
        ["gh", "pr", "checks", ..]
            if !has(INFO)
                && !has(&[
                    "--web",
                    "-w",
                    "--json",
                    "--jq",
                    "-q",
                    "--template",
                    "-t",
                    "--required",
                ])
                && match words.as_slice() {
                    ["gh", "pr", "checks"] => true,
                    ["gh", "pr", "checks", n] => {
                        let bytes = n.as_bytes();
                        !bytes.is_empty()
                            && bytes.iter().all(|c| c.is_ascii_digit())
                            && bytes[0] != b'0'
                    }
                    _ => false,
                } =>
        {
            checks_passed(&out.stdout).then_some(Milestone::Ci)
        }
        ["cargo", "test", ..] if !has(INFO) && !has(&["--no-run", "--list"]) => {
            // R1: cargo's own summary line, with at least one test passed.
            (stdout
                .iter()
                .any(|l| passed_count(l).is_some_and(|n| n > 0))
                && !both().any(|l| l.starts_with("test result: FAILED")))
            .then_some(Milestone::Tests)
        }
        // R1 I3: a lint run with positive evidence (`Finished`) and no diagnostic. JSON
        // and short message formats, colour, info flags and `--explain` are unknown.
        ["cargo", "clippy", ..]
            if !has(INFO)
                && lint_args
                && !has(&["--message-format", "--color", "--explain", "-q", "--quiet"]) =>
        {
            let diagnostic = |l: &str| {
                let l = strip_location(l);
                l.starts_with("warning") || l.starts_with("error") || l.starts_with('{')
            };
            (both().any(finished_line) && !both().any(diagnostic)).then_some(Milestone::Lint)
        }
        _ => None,
    }
}

/// A trimmed output line with ANSI escapes removed (coloured cargo output). R2: CSI, and
/// OSC/DCS/PM/APC strings up to BEL or ST (7- and 8-bit forms), so an escape cannot hide
/// a `warning:`; any other control character is dropped.
fn evidence_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        let intro = match c {
            '\x1b' => chars.next(),
            '\u{9b}' => Some('['),
            '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}' => Some(']'),
            c if c.is_control() => continue,
            c => {
                out.push(c);
                continue;
            }
        };
        match intro {
            Some('[') => while chars.next().is_some_and(|c| !('@'..='~').contains(&c)) {},
            Some(']' | 'P' | 'X' | '^' | '_') => {
                while let Some(c) = chars.next() {
                    if c == '\x07'
                        || c == '\u{9c}'
                        || c == '\x1b' && chars.next_if_eq(&'\\').is_some()
                    {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out.trim().to_string()
}

/// R6 I1: `gh pr checks` non-TTY output (a pipe): every non-empty line is a table row
/// `name⇥state⇥elapsed⇥link[⇥…]` with state `pass` or `skipping`, at least one `pass`.
/// `fail` (which includes cancelled), `pending`, any other state or line, or no row at
/// all is no evidence.
fn checks_passed(stdout: &str) -> bool {
    let mut passed = false;
    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        let fields: Vec<&str> = line.split('\t').collect();
        // R7 S1: gh's row shape only (4 or 5 fields, elapsed `0` or a duration, link
        // empty or https), so a tab inside a check name cannot pose as the state field.
        let elapsed_ok =
            |e: &str| !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit() || b"hms".contains(&b));
        if !(4..=5).contains(&fields.len())
            || fields[0].trim().is_empty()
            || line.contains(['\r', '\x1b'])
            || !elapsed_ok(fields[2])
            || !(fields[3].is_empty() || fields[3].starts_with("https://"))
        {
            return false;
        }
        match fields[1] {
            "pass" => passed = true,
            "skipping" => {}
            _ => return false,
        }
    }
    passed
}

/// `src/a.rs:1:2: warning: x` → `warning: x` (cargo's short message format).
fn strip_location(line: &str) -> &str {
    let mut from = 0;
    while let Some(i) = line[from..].find(": ") {
        let head = &line[..from + i];
        let mut parts = head.rsplitn(3, ':');
        let (col, row) = (parts.next(), parts.next());
        let digits = |s: Option<&str>| {
            s.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        };
        if digits(col) && digits(row) && parts.next().is_some_and(|p| !p.is_empty()) {
            return &line[from + i + 2..];
        }
        from += i + 2;
    }
    line
}

/// `test result: ok. N passed; 0 failed; K ignored; J measured; L filtered out; finished
/// in Xs` → `N` (QA r2: cargo's whole summary line in its order, nothing trailing; a
/// failure count other than 0 is no success).
fn passed_count(line: &str) -> Option<u64> {
    let rest = line.strip_prefix("test result: ok. ")?;
    let mut fields = rest.split("; ");
    let mut count = |suffix: &str| -> Option<u64> {
        let n = fields.next()?.strip_suffix(suffix)?;
        digits(n).then(|| n.parse().ok()).flatten()
    };
    let passed = count(" passed")?;
    let counts = [" failed", " ignored", " measured", " filtered out"].map(&mut count);
    let finished = fields.next()?.strip_prefix("finished in ")?;
    (counts[0] == Some(0)
        && counts.iter().all(Option::is_some)
        && seconds(finished)
        && fields.next().is_none())
    .then_some(passed)
}

/// QA r2: cargo's completion record, exactly: ``Finished `<profile>` profile [<opts>]
/// target(s) in <dur>``; any other `Finished …` line is no evidence.
fn finished_line(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("Finished `") else {
        return false;
    };
    let Some((profile, rest)) = rest.split_once("` profile [") else {
        return false;
    };
    let Some((opts, dur)) = rest.split_once("] target(s) in ") else {
        return false;
    };
    let word = |s: &str| !s.is_empty() && !s.contains(['`', '[', ']']);
    // R3: cargo's own option words only, ` + ` joined, each at most once.
    let mut seen = Vec::new();
    // #1360: `optimized` and `unoptimized` exclude each other.
    let opts_ok = opts.split(" + ").all(|o| {
        let rival = match o {
            "optimized" => "unoptimized",
            "unoptimized" => "optimized",
            _ => o,
        };
        let known = ["optimized", "unoptimized", "debuginfo"].contains(&o)
            && !seen.contains(&o)
            && !seen.contains(&rival);
        seen.push(o);
        known
    });
    word(profile) && !profile.contains(' ') && opts_ok && seconds(dur)
}

/// R3: the args after clippy's `--`: only lint levels raised or kept (`-D x`, `-Dx`,
/// `--deny x`, `--deny=x`, likewise `-W`/`--warn` and `-F`/`--forbid`) with a lint name.
fn lint_levels_only<'a>(mut args: impl Iterator<Item = &'a str>) -> bool {
    let lint = |s: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "_:-".contains(c))
    };
    while let Some(arg) = args.next() {
        let ok = match arg {
            "-D" | "-W" | "-F" | "--deny" | "--warn" | "--forbid" => args.next().is_some_and(lint),
            a => ["-D", "-W", "-F", "--deny=", "--warn=", "--forbid="]
                .iter()
                .any(|f| a.strip_prefix(f).is_some_and(lint)),
        };
        if !ok {
            return false;
        }
    }
    true
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// A cargo duration: `0.10s`, `12s` or `1m 05s`.
fn seconds(s: &str) -> bool {
    let s = match s.split_once("m ") {
        Some((m, rest)) if digits(m) => rest,
        Some(_) => return false,
        None => s,
    };
    s.strip_suffix('s')
        .is_some_and(|n| match n.split_once('.') {
            Some((a, b)) => digits(a) && digits(b),
            None => digits(n),
        })
}

use chela_kernel::config::{SandboxGh, SandboxTmux};

/// Candidate host GitHub CLI stores, in deterministic diagnostic order.
pub fn gh_store_candidates(home: &std::path::Path) -> impl Iterator<Item = std::path::PathBuf> {
    let explicit = env::var_os("GH_CONFIG_DIR")
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from);
    let xdg = env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .filter(|path| path.is_absolute())
        .map(|path| path.join("gh"));
    [
        explicit,
        xdg,
        (!home.as_os_str().is_empty()).then(|| home.join(".config/gh")),
    ]
    .into_iter()
    .flatten()
}

pub(crate) fn protect_gh_store(cwd: &std::path::Path, status: &SandboxStatus) -> io::Result<()> {
    use std::path::Path;

    if !status.filesystem_active {
        return Ok(());
    }
    let home = env::var_os("HOME").unwrap_or_default();
    for path in gh_store_candidates(Path::new(&home)) {
        let path = cwd.join(path);
        let resolve_error = |error: io::Error| {
            io::Error::new(
                error.kind(),
                format!(
                    "chela: cannot resolve the gh credential store {}: {error}",
                    path.display()
                ),
            )
        };
        let store = match path.canonicalize() {
            Ok(store) => store,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match path.symlink_metadata() {
                    Err(missing) if missing.kind() == io::ErrorKind::NotFound => continue,
                    Err(other) => return Err(resolve_error(other)),
                    Ok(_) => return Err(resolve_error(error)),
                }
            }
            Err(error) => return Err(resolve_error(error)),
        };
        check_gh_store_mounts(cwd, status, &store)?;
    }
    Ok(())
}

fn check_gh_store_mounts(
    cwd: &std::path::Path,
    status: &SandboxStatus,
    store: &std::path::Path,
) -> io::Result<()> {
    use std::path::PathBuf;

    // Keep in step with the system sources in CONFINEMENT_PRELUDE_BODY.
    let system = ["/bin", "/sbin", "/usr", "/lib", "/lib64", "/etc"];
    let extras = if status.filesystem_mode == FilesystemIsolationMode::AllowList {
        status.allowed_mounts.as_slice()
    } else {
        &[]
    };
    for source in std::iter::once(cwd.to_path_buf())
        .chain(system.into_iter().map(PathBuf::from))
        .chain(extras.iter().map(PathBuf::from))
    {
        let mount = match source.canonicalize() {
            Ok(mount) => mount,
            Err(error) if error.kind() == io::ErrorKind::NotFound && source != cwd => continue,
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "chela: cannot check gh credential store against mount {}: {error}",
                        source.display()
                    ),
                ))
            }
        };
        if store.starts_with(&mount) || mount.starts_with(store) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("chela: confined bash would expose the gh credential store {} through mount {}; move the workspace or remove the allow-list entry", store.display(), mount.display())));
        }
    }
    Ok(())
}

/// chela#1178 T4: the token read is symlink-safe through unix `openat`; off unix it is
/// refused rather than done with a weaker open.
#[cfg(not(unix))]
fn gh_token(_path: &std::path::Path, _cwd: &std::path::Path) -> io::Result<String> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "sandbox.gh_token_file: unsupported on this OS",
    ))
}

#[cfg(unix)]
fn gh_token(path: &std::path::Path, cwd: &std::path::Path) -> io::Result<String> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Component, Path};

    let invalid = |reason: &str| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("sandbox.gh_token_file: {reason}"),
        )
    };
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return Err(invalid(
            "expected an absolute path without parent traversal",
        ));
    }
    let cwd = cwd
        .canonicalize()
        .map_err(|_| invalid("cannot resolve workspace"))?;
    if path.starts_with(cwd) {
        return Err(invalid("token file is inside the workspace"));
    }
    let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    let open_error = |_| invalid("cannot open token file (missing, unreadable, or symlink)");
    let mut dir = crate::user_read::open_at(None, Path::new("/"), dir_flags).map_err(open_error)?;
    let mut parts = path.components().skip(1).peekable();
    while let Some(Component::Normal(name)) = parts.next() {
        if parts.peek().is_some() {
            dir = crate::user_read::open_at(Some(&dir), Path::new(name), dir_flags)
                .map_err(open_error)?;
            continue;
        }
        let fd = crate::user_read::open_at(
            Some(&dir),
            Path::new(name),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY,
        )
        .map_err(open_error)?;
        let file = std::fs::File::from(fd);
        let meta = file.metadata().map_err(open_error)?;
        if !meta.is_file() || meta.mode() & 0o004 != 0 {
            return Err(invalid(
                "expected a regular file that is not world-readable",
            ));
        }
        let mut token = String::new();
        file.take(8193)
            .read_to_string(&mut token)
            .map_err(|_| invalid("cannot read token file"))?;
        let trimmed = token.trim();
        if token.len() > 8192 || trimmed.is_empty() || trimmed.contains('\0') {
            return Err(invalid("token is empty, too large, or contains NUL"));
        }
        return Ok(trimmed.to_owned());
    }
    Err(invalid("expected a regular token file"))
}

pub fn execute_bash(input: BashCommandInput) -> io::Result<BashCommandOutput> {
    execute_bash_with_gh(
        input,
        None,
        &SandboxGh::default(),
        &SandboxTmux::default(),
        None,
        None,
    )
}

#[cfg(test)]
pub(crate) fn execute_bash_with_preset(
    input: BashCommandInput,
    preset: Option<chela_kernel::config::SandboxPreset>,
) -> io::Result<BashCommandOutput> {
    execute_bash_with_gh(
        input,
        preset,
        &SandboxGh::default(),
        &SandboxTmux::default(),
        None,
        None,
    )
}

pub(crate) fn execute_bash_with_gh(
    input: BashCommandInput,
    preset: Option<chela_kernel::config::SandboxPreset>,
    gh: &SandboxGh,
    tmux: &SandboxTmux,
    background: Option<&crate::subagent::Background>,
    git_author: Option<&chela_kernel::config::GitAuthor>,
) -> io::Result<BashCommandOutput> {
    // chela#41: refuse once the pinned root moved at call time. Workspace dirs are created
    // by path later in `prepare_command`, so a swap after this check can still get stray dirs.
    crate::user_read::session_root_check()?;
    let cwd = env::current_dir()?;
    let config = SandboxConfig::from_preset(preset);
    if config.enabled == Some(true) && input.dangerously_disable_sandbox == Some(true) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "sandbox preset {} set by operator; cannot disable",
                preset.expect("enabled preset").as_str()
            ),
        ));
    }
    let sandbox_status = sandbox_status_for_input(&input, &cwd, &config);
    require_operator_confinement(preset, &sandbox_status)?;
    require_confinement_gate(&sandbox_status)?;

    if input.run_in_background.unwrap_or(false) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "run_in_background is not supported for bash — use monitor_start, \
             which spawns a tracked background process with a TTL, bounded output \
             buffers, and a supervisor reap (chela#97, chela#610).",
        ));
    }

    let mut input = input;
    let mut tmux_socket: Option<String> = None;
    if sandbox_status.filesystem_active {
        gh.validate()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        tmux.validate()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        protect_gh_store(&cwd, &sandbox_status)?;
        // chela#899 3b.3b: re-validate at launch (a child running inside the target
        // server must refuse too), and bind only the canonical path.
        if let Some(path) = &tmux.socket {
            let tmux_env = env::var("TMUX").ok();
            tmux_socket = Some(
                crate::sandbox::validate_tmux_socket(path, tmux_env.as_deref(), &cwd)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?,
            );
        }
        if let Some(extra) = input.extra_env.as_mut() {
            for key in GH_ENV_KEYS {
                extra.remove(*key);
            }
            // chela#899 3b.3b: TMUX names the agent's own server and TMUX_PANE a pane
            // in it. Neither belongs in the confined command, which reaches tmux only
            // through the one opt-in socket.
            for key in TMUX_ENV_KEYS {
                extra.remove(*key);
            }
        }
        if let Some(path) = &gh.token_file {
            let token = gh_token(std::path::Path::new(path), &cwd)?;
            input
                .extra_env
                .get_or_insert_with(HashMap::new)
                .insert("GH_TOKEN".into(), token);
        }
    }
    let runtime = Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(execute_bash_async(
        input,
        sandbox_status,
        cwd,
        tmux_socket,
        background,
        git_author,
    ))
}

/// The wall-clock bound actually applied to a request.
///
/// Total, by construction: there is no input for which this returns "no limit". That is the
/// property `no_bash_request_is_unbounded` pins — not the value of any constant, which would
/// pass just as well if the bound were never applied.
fn effective_timeout_ms(requested: Option<u64>) -> u64 {
    requested
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .clamp(1, MAX_TIMEOUT_MS)
}

/// What [`run_capped`] observed: output up to the cap, and why it stopped.
struct CappedRun {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    /// `None` when the child was killed rather than allowed to exit.
    status: Option<ExitStatus>,
    incomplete: Option<Incomplete>,
    timed_out: bool,
    /// chela#651 P1a-int: the session's interrupt stopped the run (process-group
    /// SIGTERM → grace → SIGKILL), not the deadline.
    user_interrupted: bool,
    /// The child could not be reaped, so its exit status is genuinely unknown. Distinct
    /// from `status: None` on a killed run, and distinct from a clean exit 0 — a caller
    /// reading `return_code_interpretation` must not see those as the same thing.
    reap_failed: bool,
    /// Problems that must reach the caller even though the run itself produced output —
    /// a failed reap, a partial read. Appended to stderr rather than logged and forgotten.
    notes: Vec<String>,
}

/// Run `command`, capturing at most [`MAX_CAPTURED_OUTPUT_BYTES`] and killing it on either
/// the byte cap or the deadline.
///
/// Replaces `Command::output()`, which buffers the child to completion and so cannot be
/// bounded from the outside. Killing on the deadline here also fixes a second, quieter
/// problem in the old shape: wrapping `output()` in `tokio::time::timeout` abandoned the
/// future but left the child running.
async fn run_capped(command: TokioCommand, timeout_ms: u64) -> io::Result<CappedRun> {
    run_capped_if(
        chela_policy::process_registry::process_tree_supervision_supported_suspended(),
        command,
        timeout_ms,
    )
    .await
}

/// chela#1178 T4: refuses before the spawn when the OS cannot supervise the process tree,
/// so no command runs outside the group kill that bounds it. `supported` is a parameter so
/// a test can drive the refusal on Linux.
async fn run_capped_if(
    supported: bool,
    mut command: TokioCommand,
    timeout_ms: u64,
) -> io::Result<CappedRun> {
    if !supported {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bash: process-tree supervision is unsupported on this OS",
        ));
    }
    if chela_providers::process_group::shutting_down() {
        return Err(chela_providers::process_group::shutdown_refusal());
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Its own session and process group, so the deadline and the byte cap can kill the whole tree.
    // Killing just the direct child is not enough once the sandbox is on: `unshare
    // --fork --pid` puts the real command in a new PID namespace, so killing the
    // `unshare` wrapper left `sleep infinity` running forever while the tool call
    // returned `timed_out: true` — the hang this issue exists to close, moved one
    // process along. chela#1307: a new SESSION (which also makes a new group, pgid ==
    // pid), so the child has no controlling terminal. No separate `setpgid` first: a
    // group leader cannot call `setsid`, and every spawn would fail with EPERM.
    // chela#1307 KNOWN GAP (open again while `--allow-tmux` is granted): a model-run shell
    // can type into its own pane by reaching the tmux server. A granted socket is NOT a
    // read-only view — `tmux run-shell`, `new-window` and `send-keys` into a shell pane run
    // commands on the HOST, outside chela's sandbox, and the client can reach other tmux
    // servers too, including this agent's own. The own-server refusal only fires when
    // `$TMUX` was set at startup or launch and the grant matched it. So the #1307 invariant ("the
    // model cannot type into its own pane") does NOT hold while this opt-in, default-off
    // grant is active; the operator accepts that risk (see docs/sandbox.md).
    // chela#41: the last check before the spawn. Accepted residual TOCTOU, sandboxed runs
    // only (the unsandboxed child enters the root by handle): the launcher still uses the
    // path after this check. Linux: the `mount --bind "$workspace"` after the launcher
    // prefix. macOS: `canonicalize`, the `-D WS=` value and the inner `cd "$1"`.
    crate::user_read::session_root_check()?;
    #[cfg(unix)]
    // SAFETY: `detach_session` makes one async-signal-safe call.
    unsafe {
        command.pre_exec(detach_session);
    }
    // chela#1178 T4 PR-3: created suspended, so `TrackedGroup::new` below puts it in the
    // kill-on-close job before it runs one instruction.
    #[cfg(windows)]
    command.creation_flags(chela_policy::process_registry::CREATE_SUSPENDED);
    let spawn = chela_policy::process_registry::begin_group_spawn()?;
    let mut child = command.spawn()?;
    #[cfg(test)]
    tests::BASH_SPAWN_COUNT.with(|n| n.set(n.get() + 1));

    // ONE deadline, spanning the capture AND the reap.
    //
    // It used to live inside `capture_streams`, and the reap below was a bare
    // `child.wait().await` with no bound at all. That made the timeout DISARMABLE BY THE
    // CHILD: `capture_streams`'s loop runs `while stdout_open || stderr_open`, so a child that
    // closes both pipe write ends and keeps running drives both reads to EOF, the loop exits
    // by its own condition with `timed_out == false` and no kill, and control falls to the
    // unbounded wait. `exec 1>&- 2>&-; sleep infinity` with `timeout: 1000` never returned,
    // and `exec 1>/dev/null 2>/dev/null; sleep 20` returned after 20 s reporting
    // `interrupted: false` — the values reserved for a clean exit.
    //
    // That was a REGRESSION introduced by this PR, not a pre-existing gap. The shape it
    // replaced, `timeout(Duration::from_millis(timeout_ms), command.output())`, fired at the
    // deadline whatever the pipes were doing; it left an orphan behind, which is the defect
    // this function exists to fix, but the CALL RETURNED. Pipe closure is the child's choice
    // and must not be able to disarm the bound (security re-run of round 5).
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);

    // Everything after the spawn goes through this, so that NO path out of the function
    // leaves the child unreaped. The `?` operators that used to be inline here returned
    // early on a pipe-read error or a failed `start_kill`, skipping `child.wait()` — and
    // because `execute_bash` builds a single-shot current-thread runtime that is dropped
    // the moment `block_on` returns, there is no reaper left afterwards. A tool call could
    // return having orphaned a running child.
    // chela#651 P1a-int: registered so a forced exit can SIGKILL it too.
    // chela#1010: refused once shutdown has begun — the registration killed the group;
    // reap the leader and fail the call, so no bash tree starts behind the exit sweep.
    let registered = child.id().map(TrackedGroup::new).transpose();
    drop(spawn);
    let group = match registered {
        Ok(group) => group,
        Err(refused) => {
            let kill = child.start_kill();
            // Only a completed `wait()` is a reap: a timeout AND a failed wait both leave a
            // child that may still exist.
            let waited =
                tokio::time::timeout(Duration::from_millis(REAP_GRACE_MS), child.wait()).await;
            let wait_error = match &waited {
                Ok(Err(error)) => Some(error),
                _ => None,
            };
            let reaped = matches!(waited, Ok(Ok(_)));
            return Err(refusal_error(refused, &kill, reaped, wait_error));
        }
    };
    // chela#386: armed only by the executor around a model `bash` call under the flag.
    let outcome = capture_streams(&mut child, deadline, crate::bash_progress::take()).await;
    let mut user_interrupted = matches!(&outcome, Ok(capture) if capture.user_interrupted);
    // The reap is interruptible as well: a child that closed both pipes ends
    // the capture loop, and must not be able to outwait the interrupt here.
    let reap = if user_interrupted {
        None
    } else {
        reap_unless_interrupted(&mut child, deadline).await
    };
    let reap = match reap {
        Some(reap) => reap,
        None => {
            user_interrupted = true;
            interrupt_teardown(&mut child, group.as_ref()).await
        }
    };
    let reaped = reap.status;

    let mut capture = match outcome {
        Ok(capture) => capture,
        Err(error) => {
            // Both failures reach the caller. An earlier version printed the reap error to
            // the harness's own stderr, which the agent driving the tool never sees — and
            // PATCHES.md claimed it had been folded in when it had not. Claim and code now
            // agree.
            return Err(match reaped {
                Ok(_) => error,
                Err(reap_error) => io::Error::other(format!(
                    "{error}; the child could also not be reaped: {reap_error}"
                )),
            });
        }
    };
    if capture.incomplete == Some(Incomplete::OutputCap) {
        trim_to_cap(&mut capture.stdout, &mut capture.stderr);
    }
    // A reap failure does not justify discarding output that was captured successfully: the
    // command's result is still the useful part, and the failure is reported alongside it.
    let (status, reap_failed, mut notes) = match reaped {
        Ok(status) => (Some(status), false, Vec::new()),
        Err(error) => (
            None,
            true,
            vec![format!("chela: could not reap the child: {error}")],
        ),
    };
    // A tree kill the capture loop issued failed: the leader's exit says nothing about its
    // descendants, so the run is told, never reported as a clean kill.
    let mut reap_failed = reap_failed;
    if capture.tree_kill_failed {
        reap_failed = true;
        notes.push(String::from(
            "chela: the process tree could not be terminated; descendants may still exist",
        ));
    }
    if let Some(Incomplete::ReadError(read_error)) = &capture.incomplete {
        notes.push(format!(
            "chela: reading the child's output failed ({read_error}); the output above is \
             incomplete"
        ));
    }
    // The capture can end cleanly while the child keeps running — see the note on `deadline`.
    // When that happens the run TIMED OUT, whatever the capture loop concluded, and saying so
    // is half the fix: the bypass returned `interrupted: false`, `outputTruncated: false` and
    // `returnCodeInterpretation: None`, which are the values reserved for a clean exit. A
    // command that ran 20x its stated timeout must not be indistinguishable from one that
    // succeeded — that is item 2's defect in a third suit.
    //
    // The note is added only when the capture loop did NOT already time out, because on that
    // arm the deadline expiring during the reap is expected rather than news.
    if reap.killed_at_deadline && !capture.timed_out {
        notes.push(String::from(
            "chela: the command was still running when the deadline expired, so it was killed \
             there",
        ));
    }
    // Precedence, stated because both can be true at once: a run that hit the byte cap and
    // THEN outlived the deadline is reported as a timeout, exceeding the wall clock being the
    // more severe fact. The cap is not lost — `incomplete` still says `OutputCap`.
    capture.timed_out |= reap.killed_at_deadline;
    Ok(CappedRun {
        stdout: capture.stdout,
        stderr: capture.stderr,
        status: (capture.incomplete.is_none() && !capture.timed_out)
            .then_some(status)
            .flatten(),
        incomplete: capture.incomplete,
        timed_out: capture.timed_out,
        user_interrupted,
        reap_failed,
        notes,
    })
}

/// Resolves when the session interrupt fires — in session mode and in plain
/// `--interactive` alike (chela#827).
async fn session_interrupt() {
    match chela_kernel::interrupt::session_token() {
        Some(token) => token.cancelled_wait().await,
        None => std::future::pending().await,
    }
}

/// [`reap_within`], unless the session interrupt fires first (`None`).
async fn reap_unless_interrupted(
    child: &mut tokio::process::Child,
    deadline: tokio::time::Instant,
) -> Option<Reap> {
    tokio::select! {
        reap = reap_within(child, deadline) => Some(reap),
        () = session_interrupt() => None,
    }
}

/// chela#651 P1a-int: the interrupt teardown — the shared process-group
/// SIGTERM → grace → SIGKILL → reap (`chela_providers::process_group`).
async fn interrupt_teardown(
    child: &mut tokio::process::Child,
    group: Option<&TrackedGroup>,
) -> Reap {
    match group {
        Some(group) => Reap {
            status: chela_providers::process_group::terminate(child, group).await,
            killed_at_deadline: false,
        },
        // No pid: the child had already been reaped.
        None => reap_within(child, tokio::time::Instant::now()).await,
    }
}

/// What the bounded reap did.
struct Reap {
    /// `Err` when the child could not be collected — including the case where it was still
    /// not collectable [`REAP_GRACE_MS`] after being killed, which the error names.
    status: io::Result<ExitStatus>,
    /// The deadline expired with the child still running, so it was killed there.
    killed_at_deadline: bool,
}

/// The error for a spawn refused after shutdown began. When the bounded reap timed out the
/// child may still exist, whether or not `start_kill` succeeded, and the error says so
/// (with the `start_kill` failure when there was one). A reaped child is a plain refusal.
fn refusal_error(
    refused: io::Error,
    kill: &io::Result<()>,
    reaped: bool,
    wait_error: Option<&io::Error>,
) -> io::Error {
    if reaped {
        return refused;
    }
    let mut detail = match kill {
        Err(error) => format!("; killing it failed ({error})"),
        Ok(()) => String::new(),
    };
    if let Some(error) = wait_error {
        detail.push_str(&format!("; waiting for it failed ({error})"));
    }
    io::Error::new(
        refused.kind(),
        format!("{refused}{detail}; the refused child may still exist"),
    )
}

/// Wait for the child until `deadline`, then kill its group and allow [`REAP_GRACE_MS`] to reap.
///
/// `capture_streams` can return with the child STILL RUNNING — see the note on `deadline` in
/// [`run_capped`] — so this cannot be a bare `child.wait()`. The kill goes through the same
/// `kill_process_group` path the deadline and byte-cap arms use, which is what reaches the
/// real command when `unshare --fork --pid` has made it init of its own PID namespace.
///
/// This also bounds the byte-cap arm, which killed and then waited without a bound of its own:
/// the wait now cannot outlast the deadline either way, so there is one answer to "is this
/// path bounded" rather than one per arm.
async fn reap_within(child: &mut tokio::process::Child, deadline: tokio::time::Instant) -> Reap {
    if let Ok(status) = tokio::time::timeout_at(deadline, child.wait()).await {
        return Reap {
            status,
            killed_at_deadline: false,
        };
    }

    let tree_ended = kill_process_group(child);
    match tokio::time::timeout(Duration::from_millis(REAP_GRACE_MS), child.wait()).await {
        // A tree kill that failed is told, never reported as a clean kill (the leader's own
        // exit says nothing about its descendants).
        Ok(status) if !tree_ended => Reap {
            status: status.and_then(|_| {
                Err(io::Error::other(
                    "the process tree could not be terminated; descendants may still exist",
                ))
            }),
            killed_at_deadline: true,
        },
        Ok(status) => Reap {
            status,
            killed_at_deadline: true,
        },
        // Returning is the lesser evil, and the caller is TOLD rather than left to infer it:
        // this `Err` sets `reap_failed`, which `interpret_return_code` turns into
        // `reap_failed` rather than the `None` that means a clean exit 0, and the message
        // reaches the model on stderr. Waiting here is how the hang comes back.
        Err(_) => Reap {
            status: Err(io::Error::other(format!(
                "the child was killed at the deadline but did not exit within \
                 {REAP_GRACE_MS} ms, so a process may still exist"
            ))),
            killed_at_deadline: true,
        },
    }
}

/// Why the capture stopped short, if it did.
///
/// A single `truncated: bool` covered both the byte cap and a pipe read error, and
/// `execute_bash_async` then labelled every incomplete run `output_limit` — telling a
/// caller that a transient I/O failure was "your command produced too much output". The
/// structured field is the one automation keys on, so it has to name the real cause.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Incomplete {
    OutputCap,
    ReadError(String),
}

/// What the capture loop saw. A read error is carried rather than returned as `Err` so the
/// bytes read before it are not lost.
struct CaptureOutcome {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    incomplete: Option<Incomplete>,
    timed_out: bool,
    user_interrupted: bool,
    /// A tree kill issued by the capture loop failed: descendants may still exist.
    tree_kill_failed: bool,
}

/// Reads until both pipes are at EOF, the byte cap is hit, or `deadline` passes.
///
/// NOTE THE FIRST OF THOSE: double EOF is not the same event as "the child exited". A child
/// can close its own stdout and stderr and keep running, and this loop then returns normally
/// with `timed_out == false`. That is why the deadline is owned by [`run_capped`] and shared
/// with the reap rather than being created here — a bound that only covers the reading cannot
/// be the bound the tool spec advertises.
async fn capture_streams(
    child: &mut tokio::process::Child,
    deadline: tokio::time::Instant,
    mut progress: Option<crate::bash_progress::ProgressTap>,
) -> io::Result<CaptureOutcome> {
    use crate::bash_progress::Stream;
    let mut child_stdout = child.stdout.take().ok_or_else(|| pipe_missing("stdout"))?;
    let mut child_stderr = child.stderr.take().ok_or_else(|| pipe_missing("stderr"))?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut stdout_open = true;
    let mut stderr_open = true;
    let mut incomplete: Option<Incomplete> = None;
    let mut timed_out = false;
    let mut tree_kill_failed = false;
    let mut stdout_chunk = vec![0u8; CAPTURE_CHUNK_BYTES];
    let mut stderr_chunk = vec![0u8; CAPTURE_CHUNK_BYTES];

    let sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(sleep);
    // chela#651 P1a-int: pinned outside the loop so steady output cannot keep
    // restarting it; pending forever only outside both session mode and
    // plain `--interactive` (chela#827 PR-A).
    let interrupt = session_interrupt();
    tokio::pin!(interrupt);
    let mut user_interrupted = false;

    while stdout_open || stderr_open {
        let read_error = tokio::select! {
            read = child_stdout.read(&mut stdout_chunk), if stdout_open => match read {
                Ok(0) => { stdout_open = false; None }
                Ok(count) => {
                    stdout.extend_from_slice(&stdout_chunk[..count]);
                    if let Some(tap) = progress.as_mut() {
                        tap.feed(Stream::Out, &stdout_chunk[..count], std::time::Instant::now());
                    }
                    None
                }
                Err(error) => Some(error),
            },
            read = child_stderr.read(&mut stderr_chunk), if stderr_open => match read {
                Ok(0) => { stderr_open = false; None }
                Ok(count) => {
                    stderr.extend_from_slice(&stderr_chunk[..count]);
                    if let Some(tap) = progress.as_mut() {
                        tap.feed(Stream::Err, &stderr_chunk[..count], std::time::Instant::now());
                    }
                    None
                }
                Err(error) => Some(error),
            },
            () = &mut sleep => {
                timed_out = true;
                None
            }
            () = &mut interrupt => {
                user_interrupted = true;
                None
            }
        };

        // A read error means the capture is incomplete, so the child must not be left to
        // run: kill first (best-effort — it may already be gone). The bytes already read
        // are RETURNED rather than thrown away, for the same reason the timeout path keeps
        // them: discarding real output and reporting only an errno is a silent truncation.
        if let Some(error) = read_error {
            let tree_ended = kill_process_group(child);
            return Ok(CaptureOutcome {
                stdout,
                stderr,
                incomplete: Some(Incomplete::ReadError(error.to_string())),
                timed_out: false,
                user_interrupted: false,
                tree_kill_failed: !tree_ended,
            });
        }
        if user_interrupted {
            break; // run_capped tears the group down with a SIGTERM grace
        }
        if timed_out || stdout.len() + stderr.len() > MAX_CAPTURED_OUTPUT_BYTES {
            if !timed_out {
                incomplete = Some(Incomplete::OutputCap);
            }
            // Best-effort: a child that exited between the deadline firing and this call
            // yields `InvalidInput`, which is not a failure of anything.
            tree_kill_failed |= !kill_process_group(child);
            break;
        }
    }

    Ok(CaptureOutcome {
        stdout,
        stderr,
        incomplete,
        timed_out,
        user_interrupted,
        tree_kill_failed,
    })
}

/// chela#1307: a model-controlled child gets its own session and process group, with no
/// controlling terminal, so it cannot open `/dev/tty` or push input with TIOCSTI. pgid ==
/// pid as before, so [`kill_process_group`] is unchanged. Async-signal-safe (`pre_exec`).
#[cfg(unix)]
pub(crate) fn detach_session() -> io::Result<()> {
    // SAFETY: setsid(2) is async-signal-safe and touches no Rust state.
    if unsafe { libc::setsid() } == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// SIGKILL the child's process group, best effort.
///
/// `Child::start_kill` signals one PID. With the sandbox on, that PID is the `unshare`
/// wrapper and the command itself is in a new PID namespace — killing the wrapper
/// tears down that namespace only if the signal reaches it, and the orphan survived in
/// review. The group kill covers both shapes; the direct kill stays as a fallback for the
/// case where the group is somehow unavailable.
fn kill_process_group(child: &mut tokio::process::Child) -> bool {
    #[allow(unused_mut)]
    let mut tree_ended = true;
    if let Some(pid) = child.id() {
        // The whole group (the new session made pgid == pid); ESRCH (already exited)
        // still counts as ended, any other failure does not (chela#1234).
        #[cfg(unix)]
        {
            tree_ended = kill_group_ended(
                pid as i32,
                chela_policy::process_registry::signal,
                || io::Error::last_os_error().raw_os_error().unwrap_or(0),
                || {
                    std::thread::sleep(Duration::from_millis(5));
                    drop(child.try_wait());
                },
            );
        }
        // Windows: the whole job, not just the leader (chela#1178 T4 PR-3).
        #[cfg(windows)]
        {
            // A failed TerminateJobObject falls back to closing the job (KILL_ON_JOB_CLOSE);
            // only when both fail is the tree reported as not ended.
            tree_ended = chela_policy::process_registry::terminate_tree(pid)
                || chela_policy::process_registry::close_tree(pid);
        }
        #[cfg(not(any(unix, windows)))]
        let _ = pid;
    }
    let _ = child.start_kill();
    tree_ended
}

/// SIGKILL `pgid`'s group (chela#1234): true when it landed or the group was already gone
/// (ESRCH). macOS says EPERM while every member is a dying or zombie process, so EPERM
/// retries up to [`EPERM_RETRIES`] times, each after `reap` (pause, reap the leader); any
/// other errno, or EPERM throughout, means the tree may still be running.
#[cfg(unix)]
fn kill_group_ended(
    pgid: i32,
    mut send: impl FnMut(i32, libc::c_int) -> bool,
    mut errno: impl FnMut() -> i32,
    mut reap: impl FnMut(),
) -> bool {
    let mut tries = 0;
    loop {
        if send(pgid, libc::SIGKILL) {
            return true;
        }
        let error = errno();
        if error != libc::EPERM || tries == EPERM_RETRIES {
            return chela_policy::process_registry::kill_failure(false, error).is_none();
        }
        tries += 1;
        reap();
    }
}

/// Bound on the EPERM retries of [`kill_group_ended`] (about 100 ms with a 5 ms pause).
#[cfg(unix)]
const EPERM_RETRIES: u32 = 20;

fn pipe_missing(stream: &str) -> io::Error {
    io::Error::other(format!("child {stream} pipe was not captured"))
}

/// Drop the overshoot from the last read so the reported total is exactly the cap.
///
/// stderr goes first: when a command floods, the flood is nearly always on stdout, and the
/// diagnostic on stderr is the part worth keeping. Both are trimmed from the tail.
fn trim_to_cap(stdout: &mut Vec<u8>, stderr: &mut Vec<u8>) {
    let excess = (stdout.len() + stderr.len()).saturating_sub(MAX_CAPTURED_OUTPUT_BYTES);
    let from_stderr = excess.min(stderr.len());
    stderr.truncate(stderr.len() - from_stderr);
    let from_stdout = (excess - from_stderr).min(stdout.len());
    stdout.truncate(stdout.len() - from_stdout);
}

/// The signal that ended a process (0 off unix); the one definition (chela#1216).
pub(crate) fn exit_signal(status: &ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        std::os::unix::process::ExitStatusExt::signal(status).unwrap_or(0)
    }
    #[cfg(not(unix))]
    {
        let _ = status;
        0
    }
}

/// Map an outcome to `return_code_interpretation`.
///
/// Its own function so every combination can be pinned by a unit test. Automation keys on
/// this field, so "we hit the output cap", "the pipe failed" and "we could not determine
/// the exit status" must not all arrive as `output_limit` — or, worse, as the `None` that
/// means a clean exit 0.
/// Precedence is deliberate: an incomplete capture outranks a reap failure, because "the
/// output you are reading is not all of it" is the more actionable fact. The reap failure is
/// not lost — it still reaches `interrupted` and the stderr note.
fn interpret_return_code(
    incomplete: Option<&Incomplete>,
    reap_failed: bool,
    status: Option<ExitStatus>,
) -> Option<String> {
    match incomplete {
        Some(Incomplete::OutputCap) => Some(String::from("output_limit")),
        Some(Incomplete::ReadError(_)) => Some(String::from("output_read_error")),
        None if reap_failed => Some(String::from("reap_failed")),
        // chela#651 P1c review r1: a death by signal has no code; it must not
        // read as the `None` of a clean exit 0.
        None => status.and_then(|status| match status.code() {
            Some(0) => None,
            Some(code) => Some(format!("exit_code:{code}")),
            None => Some(format!("signal:{}", exit_signal(&status))),
        }),
    }
}

/// Production: always. Unit tests: only on a thread that opted in, so a test window that
/// sets `CHELA_REQUIRE_CONFINEMENT` cannot refuse another test's unrelated bash call.
#[cfg(not(target_os = "linux"))]
fn off_linux_switch_applies() -> bool {
    #[cfg(test)]
    return tests::OFF_LINUX_SWITCH.with(std::cell::Cell::get);
    #[cfg(not(test))]
    true
}

/// The `CHELA_REQUIRE_CONFINEMENT` gate for a model-chosen command, shared by `bash` and
/// `monitor_start`: `Err` refuses a run that would be unconfined, before any spawn.
pub(crate) fn require_confinement_gate(status: &SandboxStatus) -> io::Result<()> {
    if status.filesystem_active {
        return Ok(());
    }
    // chela#1008: nothing confines a command off Linux, so every call is unconfined
    // whether or not it asked: one stderr warning, and CHELA_REQUIRE_CONFINEMENT refuses.
    #[cfg(not(target_os = "linux"))]
    if off_linux_switch_applies() {
        // macOS names its own cause (the probe verdict, else "not requested").
        let reason = crate::sandbox::off_linux_unconfined_reason(
            cfg!(target_os = "macos"),
            status.fallback_reason.as_deref(),
        );
        return proceed_unconfined(reason).map(drop);
    }
    if status.requested.enabled && status.requested.filesystem_mode != FilesystemIsolationMode::Off
    {
        let reason = status.fallback_reason.as_deref();
        proceed_unconfined(reason.unwrap_or("filesystem confinement is unavailable"))?;
    }
    Ok(())
}

/// Consult `CHELA_REQUIRE_CONFINEMENT` for a run that will be unconfined: `Ok` with the
/// model-visible note to proceed (stderr warned once per reason), `Err` to refuse.
fn proceed_unconfined(reason: &str) -> io::Result<String> {
    match crate::sandbox::require_confinement() {
        crate::sandbox::RequireConfinement::Off => {
            warn_unconfined(reason);
            Ok(format!(
                "chela: this command ran WITHOUT filesystem confinement: {reason}"
            ))
        }
        crate::sandbox::RequireConfinement::Require => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "chela: CHELA_REQUIRE_CONFINEMENT is set but filesystem confinement \
                 is unavailable: {reason}"
            ),
        )),
        crate::sandbox::RequireConfinement::Unrecognized(value) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "chela: CHELA_REQUIRE_CONFINEMENT is set to an unrecognized value \
                 {value}; filesystem confinement is unavailable: {reason}. Accepted \
                 values: unset, 0, false, no, off (proceed unconfined); 1, true, \
                 yes, on (refuse)"
            ),
        )),
    }
}

async fn execute_bash_async(
    input: BashCommandInput,
    sandbox_status: SandboxStatus,
    cwd: std::path::PathBuf,
    tmux_socket: Option<String>,
    background: Option<&crate::subagent::Background>,
    git_author: Option<&chela_kernel::config::GitAuthor>,
) -> io::Result<BashCommandOutput> {
    // Secret env vars (`extra_env`) are injected AFTER harden_env scrubbed the dangerous
    // ones, inside `prepare_tokio_command`, so launcher isolation sees the final environment.
    let mut launch_notes = Vec::new();
    let command = prepare_tokio_command(
        &input.command,
        &cwd,
        &sandbox_status,
        true,
        input.extra_env.as_ref(),
        &mut launch_notes,
        tmux_socket.as_deref(),
        background,
        git_author,
    );
    // chela#910 finding 8: a refused launcher is a typed ERROR, not a command result. The
    // old stand-in ran `/bin/false` and returned `Ok` with exit 1 plus a note, which read
    // as "the command failed" instead of "chela refused to launch it". Nothing is spawned.
    if let Some(reason) = launcher_refusal(&launch_notes) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            reason.to_string(),
        ));
    }
    // chela#910 finding 7 + R2 security fix: the fail-open is explicit and SINGLE-RESOLVE.
    // A tool call that ASKED for filesystem confinement but cannot get it still proceeds
    // UNCONFINED (unchanged default — changing it is a product decision for นุด, out of
    // scope): one warning per process plus one per change of reason says so. With
    // CHELA_REQUIRE_CONFINEMENT parsed strict (chela#917 — truthy spellings and any
    // unrecognized value fail closed) the call refuses instead, naming the reason. The
    // verdict is read from the SAME `sandbox_status` the launcher
    // was built from — never re-resolved here: the probe underneath is live state, so a
    // second resolve could disagree with the launcher (a "supported" second read would
    // wave through a call whose launcher never confined anything).
    let confinement_requested = sandbox_status.requested.enabled
        && sandbox_status.requested.filesystem_mode != FilesystemIsolationMode::Off;
    // chela#917: the reason goes into the MODEL-VISIBLE note on every unconfined run —
    // not once per process. `warn_unconfined` writes harness stderr once per reason, which
    // a new subagent (fresh context) never sees; each tool call's result must carry the
    // note itself.
    let mut unconfined_note: Option<String> = None;
    if confinement_requested && !sandbox_status.filesystem_active {
        // Hoisted out of the `Some(reason)` arm (chela#923 R1): the switch must be consulted
        // whenever confinement was requested and came back inactive — not only when the
        // resolver supplied a reason. A future resolver arm returning `(false, None)` would
        // otherwise silently disable BOTH the refusal and the model-visible note. The single
        // resolve folds its reason into `fallback_reason` whenever confinement was requested
        // but came back inactive, so the synthesized text is unreachable today; the
        // `debug_assert!` turns a resolver regression into a loud test failure instead of a
        // silent gap, and release builds still carry a reason so both invariants hold.
        let reason = match sandbox_status.fallback_reason.as_deref() {
            Some(reason) => reason,
            None => {
                debug_assert!(
                    sandbox_status.fallback_reason.is_some(),
                    "chela#917 invariant: confinement requested but inactive must carry a fallback reason"
                );
                "filesystem confinement was requested but the run is unconfined (no reason reported)"
            }
        };
        unconfined_note = Some(proceed_unconfined(reason)?);
    }
    let timeout_ms = effective_timeout_ms(input.timeout);
    // A spawn error must not lose what the launcher had to say (chela#910: a refusal is an
    // `Err` returned before this point, so the notes here are launcher-env notes), nor the
    // chela#917 unconfined note — a spawn failure under a missing-confinement window is
    // exactly when the model needs to know the run would have been unconfined.
    let mut error_notes: Vec<&str> = launch_notes.iter().map(String::as_str).collect();
    if let Some(note) = unconfined_note.as_deref() {
        error_notes.push(note);
    }
    let mut run = run_capped(command, timeout_ms).await.map_err(|error| {
        if error_notes.is_empty() {
            error
        } else {
            io::Error::new(error.kind(), format!("{error}; {}", error_notes.join("; ")))
        }
    })?;
    run.notes.extend(launch_notes);
    if let Some(note) = unconfined_note {
        run.notes.push(note);
    }
    if !sandbox_status.requested.enabled && input.dangerously_disable_sandbox == Some(false) {
        run.notes.push(IGNORED_FALSE_NOTE.to_string());
    }
    // Model-visible, not just harness-visible. `prepare_sandbox_dirs` prints its own
    // failures to the harness's stderr, which the agent driving the tool never sees; it
    // would only meet a confusing downstream "no such file or directory" from a tool that
    // tried to use HOME or TMPDIR.
    for dir in [".sandbox-home", ".sandbox-tmp"] {
        let path = cwd.join(dir);
        if !path.is_dir() {
            run.notes.push(format!(
                "chela: {} is missing, so HOME/TMPDIR for this command point at a path that \
                 does not exist",
                path.display()
            ));
        }
    }

    if run.timed_out || run.user_interrupted {
        // Partial output is RETURNED, not dropped. Upstream's shape discarded it, which was
        // harmless there because `output()` had nothing buffered to lose — this capture loop
        // does. Throwing it away would be the same silent-truncation defect the byte cap
        // exists to prevent, on the bound that a real command (`cargo build`, a long test
        // run) is far more likely to hit.
        let mut stderr = String::from_utf8_lossy(&run.stderr).into_owned();
        if !stderr.is_empty() && !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        stderr.push_str(&if run.user_interrupted {
            String::from(
                "Interrupted by the user; the command's process group was terminated and any \
                 output above is partial",
            )
        } else {
            format!(
                "Command exceeded timeout of {timeout_ms} ms; the command was killed and any \
                 output above is partial"
            )
        });
        for note in &run.notes {
            stderr.push('\n');
            stderr.push_str(note);
        }
        let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
        // chela#491: redact secret values before they reach the model context.
        // Timeout = incomplete capture, so use the guard that truncates partial matches.
        let (stdout, stderr) = redact_output(&input.redactor, stdout, stderr, true);
        return Ok(BashCommandOutput {
            no_output_expected: Some(stdout.trim().is_empty()),
            stdout,
            stderr,
            raw_output_path: None,
            interrupted: true,
            is_image: None,
            background_task_id: None,
            backgrounded_by_user: None,
            assistant_auto_backgrounded: None,
            dangerously_disable_sandbox: input.dangerously_disable_sandbox,
            return_code_interpretation: Some(String::from(if run.user_interrupted {
                "interrupted"
            } else {
                "timeout"
            })),
            structured_content: None,
            persisted_output_path: None,
            persisted_output_size: None,
            sandbox_status: Some(sandbox_status),
            output_truncated: Some(true),
        });
    }

    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    let mut stderr = String::from_utf8_lossy(&run.stderr).into_owned();
    if run.incomplete == Some(Incomplete::OutputCap) {
        // Said in the stream the model actually reads, as well as in the struct field.
        stderr.push_str(&format!(
            "\nchela: output exceeded {MAX_CAPTURED_OUTPUT_BYTES} bytes; the command was \
             killed and the output above is truncated"
        ));
    }
    for note in &run.notes {
        if !stderr.is_empty() && !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        stderr.push_str(note);
    }
    // chela#491: redact secret values before they reach the model context.
    let is_incomplete = run.incomplete.is_some() || run.reap_failed;
    let (stdout, stderr) = redact_output(&input.redactor, stdout, stderr, is_incomplete);
    let no_output_expected = Some(stdout.trim().is_empty() && stderr.trim().is_empty());
    let return_code_interpretation =
        interpret_return_code(run.incomplete.as_ref(), run.reap_failed, run.status);

    Ok(BashCommandOutput {
        stdout,
        stderr,
        raw_output_path: None,
        interrupted: run.incomplete.is_some() || run.reap_failed,
        is_image: None,
        background_task_id: None,
        backgrounded_by_user: None,
        assistant_auto_backgrounded: None,
        dangerously_disable_sandbox: input.dangerously_disable_sandbox,
        return_code_interpretation,
        no_output_expected,
        structured_content: None,
        persisted_output_path: None,
        persisted_output_size: None,
        sandbox_status: Some(sandbox_status),
        output_truncated: Some(run.incomplete.is_some()),
    })
}

/// chela#386: the ordinary `tool_result` document for these two streams so far, through every
/// mask that result passes in the same order: the call's, the ingest scrub, the wire display
/// and the final write. All of them run before a chunk is cut from it. Progress keeps ordinary redaction even when the final result is withheld. `None` if the document
/// cannot be built.
pub(crate) fn progress_document(
    redactor: &Option<SecretRedactor>,
    wire: &SecretRedactor,
    stdout: &str,
    stderr: &str,
) -> Option<String> {
    let (stdout, stderr) = redact_output(redactor, stdout.to_owned(), stderr.to_owned(), false);
    let output = BashCommandOutput {
        no_output_expected: Some(stdout.trim().is_empty() && stderr.trim().is_empty()),
        stdout,
        stderr,
        raw_output_path: None,
        interrupted: false,
        is_image: None,
        background_task_id: None,
        backgrounded_by_user: None,
        assistant_auto_backgrounded: None,
        dangerously_disable_sandbox: None,
        return_code_interpretation: None,
        structured_content: None,
        persisted_output_path: None,
        persisted_output_size: None,
        sandbox_status: None,
        output_truncated: Some(false),
    };
    let rendered =
        chela_context::render_tool_output_with_limit(&output, chela_context::NO_TRUNCATION).ok()?;
    // The executor's second exact-value pass, over the rendered JSON spelling. Before the
    // ingest scrub: a shape mask there can cut a known value this pass still sees whole.
    let text = match redactor {
        Some(r) if !r.is_empty() => r.redact(&rendered.text),
        _ => rendered.text,
    };
    let text = chela_transport::scrub::credential_scrub(&text);
    let text = chela_transport::scrub::whole_text(|| wire.redact_for_display_json(&text));
    Some(chela_transport::scrub::final_mask(&text).into_owned())
}

/// Apply secret redaction to stdout/stderr when a redactor is present.
fn redact_output(
    redactor: &Option<SecretRedactor>,
    stdout: String,
    stderr: String,
    is_incomplete: bool,
) -> (String, String) {
    match redactor {
        Some(r) if !r.is_empty() => (
            r.redact_with_incomplete_guard(&stdout, is_incomplete),
            r.redact_with_incomplete_guard(&stderr, is_incomplete),
        ),
        // chela#404: no secret loaded, but a cut capture may still end in a credential opener.
        _ if is_incomplete => (
            SecretRedactor::incomplete_credential_guard(&stdout),
            SecretRedactor::incomplete_credential_guard(&stderr),
        ),
        _ => (stdout, stderr),
    }
}

fn sandbox_status_for_input(
    input: &BashCommandInput,
    cwd: &std::path::Path,
    config: &SandboxConfig,
) -> SandboxStatus {
    let floor = config.enabled == Some(true);
    let request = config.resolve_request(
        // Only the operator preset can enable confinement.
        None,
        input.namespace_restrictions,
        input.isolate_network,
        if floor { None } else { input.filesystem_mode },
        // NOT `input.allowed_mounts`. Review demonstrated a tool call supplying
        // `allowedMounts: ["<credential dir>"]` and reading the OAuth store out of a
        // sandbox that reported `filesystem_active: true` — the model widening the boundary
        // meant to contain it, on the very path this issue claims to enforce. Mounts come
        // from operator config only. `SandboxRequest.allowed_mounts` still exists so config
        // can populate it; it is the REQUEST that may not.
        None,
    );
    resolve_sandbox_status_for_request(&request, cwd)
}

/// Status with no per-call overrides, for `monitor_start` and session policy.
pub fn preset_sandbox_status(
    cwd: &std::path::Path,
    preset: Option<chela_kernel::config::SandboxPreset>,
) -> SandboxStatus {
    let config = SandboxConfig::from_preset(preset);
    let request = config.resolve_request(None, None, None, None, None);
    resolve_sandbox_status_for_request(&request, cwd)
}

/// The remedy named in the operator-preset refusal: user namespaces are a Linux remedy.
fn confinement_remedy(macos: bool) -> &'static str {
    if macos {
        "use --sandbox danger-full-access"
    } else {
        "enable user namespaces or use --sandbox danger-full-access"
    }
}

pub(crate) fn require_operator_confinement(
    preset: Option<chela_kernel::config::SandboxPreset>,
    status: &SandboxStatus,
) -> io::Result<()> {
    use chela_kernel::config::SandboxPreset;
    if let Some(preset @ (SandboxPreset::ReadOnly | SandboxPreset::WorkspaceWrite)) =
        preset.filter(|_| !status.filesystem_active)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "operator sandbox preset '{}' requires filesystem confinement: {}; {}",
                preset.as_str(),
                status.fallback_reason.as_deref().unwrap_or("unavailable"),
                confinement_remedy(cfg!(target_os = "macos"))
            ),
        ));
    }
    Ok(())
}

/// Resolve a sandbox status straight from tool-input overrides, for the sandbox tests.
#[cfg(test)]
pub(crate) fn sandbox_status_for_test(
    filesystem_mode: Option<FilesystemIsolationMode>,
    allowed_mounts: Option<Vec<String>>,
) -> SandboxStatus {
    let input = BashCommandInput {
        command: "true".to_string(),
        timeout: None,
        description: None,
        run_in_background: None,
        dangerously_disable_sandbox: Some(false),
        namespace_restrictions: Some(true),
        isolate_network: None,
        filesystem_mode,
        allowed_mounts,
        extra_env: None,
        redactor: None,
    };
    sandbox_status_for_input(
        &input,
        std::path::Path::new("/workspace"),
        &SandboxConfig::from_preset(Some(chela_kernel::config::SandboxPreset::WorkspaceWrite)),
    )
}

fn supervised_path(extra: Option<&HashMap<String, String>>) -> std::ffi::OsString {
    let path = extra
        .and_then(|vars| vars.get("PATH"))
        .map(std::ffi::OsString::from)
        .or_else(|| env::var_os("PATH"))
        .unwrap_or_default();
    let paths: Vec<_> = env::split_paths(&path)
        .filter(|path| path.is_absolute())
        .collect();
    if paths.is_empty() {
        std::ffi::OsString::from("/usr/bin:/bin")
    } else {
        env::join_paths(paths).expect("rejoining unchanged PATH entries")
    }
}

/// chela#210: see [`chela_kernel::config::GitAuthor::apply_to`] (moved to the kernel in #280 so
/// the verify commands share it; tools depends on kernel, not the other way round).
fn apply_git_author(command: &mut Command, author: Option<&chela_kernel::config::GitAuthor>) {
    if let Some(author) = author {
        author.apply_to(command);
    }
}

fn supervised_git_env(
    command: &mut Command,
    path: &std::ffi::OsStr,
    extra: Option<&HashMap<String, String>>,
    git_author: Option<&chela_kernel::config::GitAuthor>,
) {
    const CONFIG: &[(&str, &str)] = &[
        ("safe.bareRepository", "explicit"),
        ("core.fsmonitor", "false"),
        ("core.hooksPath", "/dev/null"),
        ("core.attributesFile", "/dev/null"),
        // Git treats a pager of exactly `cat` as "no pager" and never runs it, so these need no
        // `cat` on the PATH. `interactive.diffFilter` is really executed: absolute (chela#237).
        ("core.pager", "cat"),
        ("interactive.diffFilter", "/bin/cat"),
        ("core.editor", "true"),
        ("sequence.editor", "true"),
        ("credential.helper", ""),
        ("core.askPass", ""),
        ("core.sshCommand", "ssh"),
        ("commit.gpgsign", "false"),
        ("tag.gpgsign", "false"),
        ("push.gpgSign", "false"),
        ("gpg.program", "gpg"),
        ("gpg.openpgp.program", "gpg"),
        ("gpg.ssh.program", "ssh-keygen"),
        ("gpg.ssh.defaultKeyCommand", ""),
        ("gpg.x509.program", "gpgsm"),
    ];
    command.env("PATH", path).envs([
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_ATTR_NOSYSTEM", "1"),
        ("GIT_ALLOW_PROTOCOL", "https:http:ssh"),
        ("GIT_PAGER", "cat"),
        ("GIT_EDITOR", "true"),
        ("GIT_SEQUENCE_EDITOR", "true"),
        ("GIT_SSH_COMMAND", "ssh"),
        ("GIT_NO_LAZY_FETCH", "1"),
        ("GIT_TERMINAL_PROMPT", "0"),
    ]);
    command.env("GIT_CONFIG_COUNT", CONFIG.len().to_string());
    for (index, (key, value)) in CONFIG.iter().enumerate() {
        command.env(format!("GIT_CONFIG_KEY_{index}"), key);
        command.env(format!("GIT_CONFIG_VALUE_{index}"), value);
    }
    if git_author.is_some() {
        // Re-append: the block above replaced whatever `apply_git_author` wrote.
        command.env("GIT_CONFIG_COUNT", (CONFIG.len() + 1).to_string());
        command.env(
            format!("GIT_CONFIG_KEY_{}", CONFIG.len()),
            chela_kernel::config::USE_CONFIG_ONLY,
        );
        command.env(format!("GIT_CONFIG_VALUE_{}", CONFIG.len()), "true");
    }
    for key in [
        "GIT_EXTERNAL_DIFF",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_CONFIG_PARAMETERS",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "GIT_ATTR_SOURCE",
        "GIT_CONFIG",
    ]
    .into_iter()
    .chain(chela_policy::child_env::STARTUP_INJECTION_KEYS)
    .chain(
        extra
            .into_iter()
            .flat_map(|vars| vars.keys())
            .map(String::as_str)
            .filter(|key| key.starts_with(chela_policy::child_env::STARTUP_INJECTION_PREFIX)),
    ) {
        command.env_remove(key);
    }
}

#[cfg(unix)]
fn supervised_git_needs_warning(version: Option<(u32, u32)>) -> bool {
    !version.is_some_and(|v| v >= (2, 38))
}

#[cfg(unix)]
fn parse_git_version(stdout: &[u8]) -> Option<(u32, u32)> {
    let text = std::str::from_utf8(stdout)
        .ok()?
        .strip_prefix("git version ")?;
    let mut parts = text.split('.');
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// chela#237: an operator note, emitted here so a launcher refusal or spawn failure cannot
/// drop it. Probes the first Git on the supervised PATH, once per distinct verdict.
#[cfg(unix)]
fn warn_old_supervised_git(
    path: &std::ffi::OsStr,
    cwd: &std::path::Path,
    background: Option<&crate::subagent::Background>,
    developer_dir: Option<&str>,
) {
    use std::sync::{Mutex, PoisonError};
    static WARNED: Mutex<std::collections::BTreeSet<String>> =
        Mutex::new(std::collections::BTreeSet::new());
    // Run it on the host only if root-owned and outside the workspace (chela#900): the
    // model command's PATH may name a Git it wrote itself. `Err` names why it was not run.
    // The checked file is the canonical one and that is what runs, so a symlink swapped
    // after the check is never followed.
    let dirs: Vec<_> = env::split_paths(path).collect();
    let dirs: Vec<_> = dirs.iter().filter_map(|dir| dir.to_str()).collect();
    let git = crate::sandbox::trusted_binary_resolved("git", &dirs, Some(cwd));
    let key = format!("{git:?} {developer_dir:?}");
    if !WARNED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key.clone())
    {
        return;
    }
    let out = git.as_ref().ok().and_then(|git| {
        crate::sandbox::host_command(git)
            .envs(developer_dir.map(|dir| ("DEVELOPER_DIR", dir)))
            .arg("--version")
            .output()
            .ok()
    });
    if out
        .as_ref()
        .is_some_and(|o| std::os::unix::process::ExitStatusExt::signal(&o.status).is_some())
    {
        WARNED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
        return;
    }
    let version = out
        .filter(|o| o.status.success())
        .and_then(|o| parse_git_version(&o.stdout));
    if supervised_git_needs_warning(version) {
        // Debug-quoted: a path or reason built from a crafted file name must not carry
        // ESC/OSC bytes to the operator's terminal.
        let at = git.map_or_else(|why| format!("{why:?}"), |git| format!("{git:?}"));
        crate::emit_tool_path_note(background, format!("chela: could not verify Git 2.38 or later: {at}; older Git may not support all supervised Git protections"));
    }
}

/// chela#610: shared with `monitor_start` — same sandbox construction, cwd, and env
/// hardening. Unsupervised commands keep the existing login shell.
///
/// `extra_env` (operator secrets) is applied after `harden_env!`, but before supervised
/// Git and shell-startup overrides. `notes` collects launcher refusals and warnings.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_command(
    command: &str,
    cwd: &std::path::Path,
    sandbox_status: &SandboxStatus,
    create_dirs: bool,
    extra_env: Option<&HashMap<String, String>>,
    notes: &mut Vec<String>,
    tmux_socket: Option<&str>,
    background: Option<&crate::subagent::Background>,
    git_author: Option<&chela_kernel::config::GitAuthor>,
) -> Command {
    let call_id = parent_call_id();
    let supervised = call_id.is_some_and(|id| {
        id.as_encoded_bytes()
            .starts_with(chela_kernel::LEDGER_CALL_ID_PREFIX.as_bytes())
    });
    let path = supervised.then(|| supervised_path(extra_env));
    #[cfg(unix)]
    if let Some(path) = &path {
        // chela#638: on macOS `git` is a shim, so probe the one the confined command runs.
        let confined = cfg!(target_os = "macos") && sandbox_status.filesystem_active;
        let developer = confined.then(|| {
            let own = extra_env.and_then(|vars| vars.get("DEVELOPER_DIR").map(Into::into));
            let own = own.or_else(|| env::var_os("DEVELOPER_DIR"));
            crate::sandbox::probe_developer_dir(own.as_deref(), cwd)
        });
        warn_old_supervised_git(path, cwd, background, developer.flatten().as_deref());
    }
    if create_dirs {
        prepare_sandbox_dirs(cwd, background);
    }

    if let Some(launcher) = build_os_sandbox_command(command, cwd, sandbox_status, tmux_socket) {
        notes.extend(launcher.refusal.clone());
        notes.extend(launcher.notes.iter().cloned());
        let mut trusted = launcher.env.clone();
        if supervised {
            trusted.push(("CHELA_SANDBOX_NO_LOGIN".into(), "1".into()));
        }
        // The one host-side constructor (chela#903): every launcher mode is cleared and rebuilt
        // by `isolate_launcher_env`, which also sets cwd `/`.
        let mut prepared = base_command(launcher.program);
        apply_overlay(&mut prepared);
        prepared.args(launcher.args);
        // The fixed PATH is for host-side code only: the command keeps its own, which
        // `isolate_launcher_env` carries (chela#902).
        prepared.envs(
            launcher
                .env
                .iter()
                .filter(|(key, _)| key != "PATH")
                .map(|(key, value)| (key, value)),
        );
        harden_env!(prepared, cwd, background);
        apply_git_author(&mut prepared, git_author);
        if let Some(extra) = extra_env {
            prepared.envs(extra);
        }
        if sandbox_status.filesystem_active {
            for key in GH_ENV_KEYS {
                prepared.env_remove(key);
            }
            // chela#899 3b.3b: drop the agent's own tmux pointers for the confined
            // command. `env_remove` also removes them from the effective environment
            // `isolate_launcher_env` carries, so the child's `env` never shows them.
            for key in TMUX_ENV_KEYS {
                prepared.env_remove(key);
            }
            if let Some(token) = extra_env.and_then(|vars| vars.get("GH_TOKEN")) {
                prepared.env("GH_TOKEN", token);
            }
        }
        if let Some(path) = &path {
            supervised_git_env(&mut prepared, path, extra_env, git_author);
        }
        notes.extend(isolate_launcher_env(&mut prepared, &trusted, extra_env));
        // SAFETY: `clear_signal_mask` makes one async-signal-safe call.
        #[cfg(unix)]
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut prepared, clear_signal_mask);
        }
        return prepared;
    }

    let (shell, args): (&str, &[&str]) = if let Some(path) = &path {
        match crate::sandbox::user_shell_from(Some(path)) {
            "bash" => ("bash", &["--noprofile", "--norc", "-c"]),
            _ => ("/bin/sh", &["-c"]),
        }
    } else {
        (crate::sandbox::user_shell(), &["-lc"])
    };
    let mut prepared = Command::new(shell);
    apply_overlay(&mut prepared);
    prepared.args(args).arg(command).current_dir(cwd);
    // chela#41: the child runs in the pinned root by handle, not by re-walking the path.
    crate::user_read::pin_child_cwd(&mut prepared, cwd);
    harden_env!(prepared, cwd, background);
    apply_git_author(&mut prepared, git_author);
    if let Some(extra) = extra_env {
        prepared.envs(extra);
    }
    if let Some(path) = &path {
        supervised_git_env(&mut prepared, path, extra_env, git_author);
    }
    // SAFETY: `clear_signal_mask` makes one async-signal-safe call.
    #[cfg(unix)]
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut prepared, clear_signal_mask);
    }
    prepared
}

/// chela#157: this process is a supervised child (a sub-agent, a ledger worker or an
/// orchestrate/supervise worker), the same signals as the chela binary's own child check.
fn child_process() -> bool {
    [SUBAGENT_ENV, chela_policy::child_env::MCP_CHILD_ENV]
        .iter()
        .any(|key| inherited_var(key).is_some())
        || parent_call_id().is_some_and(|id| {
            id.as_encoded_bytes()
                .starts_with(chela_kernel::LEDGER_CALL_ID_PREFIX.as_bytes())
        })
}

// Test-only inherited-env overlay (see `overlay_seam`); release builds read the real process.
#[cfg(not(test))]
fn parent_call_id() -> Option<std::ffi::OsString> {
    env::var_os("CHELA_PARENT_CALL_ID")
}
#[cfg(not(test))]
fn inherited_var(key: &str) -> Option<std::ffi::OsString> {
    env::var_os(key)
}
#[cfg(not(test))]
fn apply_overlay(_: &mut Command) {}
#[cfg(not(test))]
fn overlay_keys() -> Vec<std::ffi::OsString> {
    Vec::new()
}
#[cfg(test)]
use overlay_seam::{apply_overlay, inherited_var, overlay_keys, parent_call_id};

#[cfg(test)]
mod overlay_seam {
    use super::*;
    type Overlay = Vec<(String, Option<String>)>;
    thread_local!(static OVERLAY: std::cell::RefCell<Overlay> = const { std::cell::RefCell::new(Vec::new()) });

    pub(super) struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            OVERLAY.with(|o| o.borrow_mut().clear());
        }
    }
    pub(super) fn set(inherited: &[(&str, Option<&str>)]) -> Guard {
        let owned = inherited
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.map(str::to_string)))
            .collect();
        OVERLAY.with(|o| *o.borrow_mut() = owned);
        Guard
    }
    pub(crate) fn parent_call_id() -> Option<std::ffi::OsString> {
        inherited_var("CHELA_PARENT_CALL_ID")
    }
    pub(crate) fn inherited_var(name: &str) -> Option<std::ffi::OsString> {
        OVERLAY
            .with(|o| {
                o.borrow()
                    .iter()
                    .rev()
                    .find(|(key, _)| key == name)
                    .map(|(_, value)| value.clone().map(std::ffi::OsString::from))
            })
            .unwrap_or_else(|| env::var_os(name))
    }
    pub(crate) fn apply_overlay(command: &mut Command) {
        OVERLAY.with(|o| {
            for (key, value) in o.borrow().iter() {
                match value {
                    Some(value) => command.env(key, value),
                    None => command.env_remove(key),
                };
            }
        });
    }
    pub(crate) fn overlay_keys() -> Vec<std::ffi::OsString> {
        OVERLAY.with(|o| o.borrow().iter().map(|(key, _)| key.into()).collect())
    }
}

/// Test fixture: values applied at the inherited layer, before hardening or operator overrides.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn prepare_command_with_env(
    command: &str,
    cwd: &std::path::Path,
    sandbox_status: &SandboxStatus,
    create_dirs: bool,
    extra_env: Option<&HashMap<String, String>>,
    notes: &mut Vec<String>,
    tmux_socket: Option<&str>,
    background: Option<&crate::subagent::Background>,
    git_author: Option<&chela_kernel::config::GitAuthor>,
    inherited: &[(&str, Option<&str>)],
) -> Command {
    let _guard = overlay_seam::set(inherited);
    prepare_command(
        command,
        cwd,
        sandbox_status,
        create_dirs,
        extra_env,
        notes,
        tmux_socket,
        background,
        git_author,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_tokio_command(
    command: &str,
    cwd: &std::path::Path,
    sandbox_status: &SandboxStatus,
    create_dirs: bool,
    extra_env: Option<&HashMap<String, String>>,
    notes: &mut Vec<String>,
    tmux_socket: Option<&str>,
    background: Option<&crate::subagent::Background>,
    git_author: Option<&chela_kernel::config::GitAuthor>,
) -> TokioCommand {
    if create_dirs {
        prepare_sandbox_dirs(cwd, background);
    }

    // One construction path for the launcher: the std command, converted (pre_exec carries).
    TokioCommand::from(prepare_command(
        command,
        cwd,
        sandbox_status,
        false,
        extra_env,
        notes,
        tmux_socket,
        background,
        git_author,
    ))
}

/// Create the three workspace-local sandbox directories.
///
/// Failures are reported rather than discarded. `harden_env!` points `HOME` and `TMPDIR` at
/// two of these unconditionally, so a silent creation failure hands the child an environment
/// naming directories that do not exist — and every downstream tool then fails with a
/// "no such file or directory" that traces back to nothing.
fn prepare_sandbox_dirs(cwd: &std::path::Path, background: Option<&crate::subagent::Background>) {
    // Mount point for the confined root is included: empty on the host, the child's tmpfs
    // is mounted over it inside the namespace and dies with it.
    for dir in [".sandbox-home", ".sandbox-tmp", ".sandbox-root"] {
        let path = cwd.join(dir);
        if let Err(error) = std::fs::create_dir_all(&path) {
            crate::emit_tool_path_note(
                background,
                format!(
                    "chela: could not create {}: {error} — HOME/TMPDIR for the tool child may \
                 point at a missing directory",
                    path.display()
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{execute_bash, execute_bash_with_preset, BashCommandInput, BashCommandOutput};
    use crate::sandbox::FilesystemIsolationMode;
    use chela_kernel::config::SandboxPreset;

    /// The reason an unconfined run names: the forced probe verdict on Linux; off Linux
    /// the launcher is never built, so always the fixed "requires Linux" one (chela#1008).
    fn expected_reason(forced: &'static str) -> &'static str {
        if cfg!(any(target_os = "linux", target_os = "macos")) {
            forced
        } else {
            crate::sandbox::NO_UNSHARE_REASON
        }
    }

    thread_local! {
        /// See `off_linux_switch_applies`: set only by the test that exercises it.
        pub(super) static OFF_LINUX_SWITCH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// chela#910 T9 seam: counts every child spawn on the `bash` path, so a test can
        /// prove a refusal spawned nothing. chela#924: per THREAD, not per process. Every
        /// `bash` entry point `block_on`s a current-thread runtime on the caller's thread,
        /// so `run_capped` spawns — and counts — on the thread that asked; a spawn by any
        /// other test, locked or not, lands in that test's own counter and can never fall
        /// between this test's before/after reads. Pinned by
        /// `spawn_count_ignores_other_threads_and_sees_this_one`.
        pub(super) static BASH_SPAWN_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// This thread's [`BASH_SPAWN_COUNT`].
    fn bash_spawn_count() -> usize {
        BASH_SPAWN_COUNT.with(std::cell::Cell::get)
    }

    /// chela#1178 T4: with process-tree supervision unsupported, `run_capped_if` refuses
    /// before any spawn; the unix positive control shows the same call does spawn when
    /// supported, so a zero count is not a counter that never moves.
    #[test]
    fn run_capped_refuses_before_spawn_when_unsupported() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let before = bash_spawn_count();
        let refused = rt.block_on(super::run_capped_if(
            false,
            tokio::process::Command::new("true"),
            5_000,
        ));
        assert_eq!(
            refused.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::Unsupported)
        );
        assert_eq!(bash_spawn_count(), before, "a refusal must spawn nothing");
        #[cfg(unix)]
        {
            let ran = rt.block_on(super::run_capped_if(
                true,
                tokio::process::Command::new("true"),
                5_000,
            ));
            assert!(ran.is_ok(), "positive control: the supported path runs");
            assert_eq!(bash_spawn_count(), before + 1);
        }
    }

    /// chela#924: a spawn on ANOTHER thread between the two reads — what an unlocked
    /// spawning test does — leaves this thread's count unchanged, and this thread's own
    /// spawn moves it by exactly one (the counter is not simply blind). Deterministic:
    /// the other thread is joined between the reads; no timing involved.
    #[test]
    fn spawn_count_ignores_other_threads_and_sees_this_one() {
        // The lock keeps the env/probe-mutating tests from refusing these two runs.
        let _guard = crate::test_env_lock();
        let before = bash_spawn_count();
        let other = std::thread::spawn(|| {
            let start = bash_spawn_count();
            let output = execute_bash(input("printf other")).expect("other thread runs");
            assert_eq!(output.stdout, "other");
            bash_spawn_count() - start
        })
        .join()
        .expect("other thread");
        assert_eq!(other, 1, "the spawning thread counts its own spawn");
        assert_eq!(
            bash_spawn_count(),
            before,
            "another thread's spawn leaked into this thread's count"
        );
        let output = execute_bash(input("printf own")).expect("own run");
        assert_eq!(output.stdout, "own");
        assert_eq!(bash_spawn_count(), before + 1, "this thread's spawn counts");
    }

    // Exercise the lower-level launcher fallback separately from the operator-facing
    // preset gate, which always refuses to run when required confinement is unavailable.
    fn run_requested_confinement(input: BashCommandInput) -> std::io::Result<BashCommandOutput> {
        let cwd = std::env::current_dir()?;
        let status = super::preset_sandbox_status(&cwd, Some(SandboxPreset::WorkspaceWrite));
        super::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(super::execute_bash_async(
                input, status, cwd, None, None, None,
            ))
    }

    #[test]
    fn gh_store_on_an_allow_list_mount_is_refused() {
        let _guard = crate::test_env_lock();
        let root =
            std::env::temp_dir().join(format!("chela-gh-store-mount-{}", std::process::id()));
        let ws = root.join("ws");
        let host = root.join("host");
        let path = host.join("gh");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&path).unwrap();
        let old = std::env::var_os("XDG_CONFIG_HOME");
        std::env::set_var("XDG_CONFIG_HOME", &host);
        let cwd = ws.canonicalize().unwrap();
        let mut status = super::preset_sandbox_status(&cwd, Some(SandboxPreset::WorkspaceWrite));
        status.filesystem_active = true;
        status.filesystem_mode = FilesystemIsolationMode::AllowList;
        status.allowed_mounts = vec![host.display().to_string()];
        let result = super::protect_gh_store(&cwd, &status);
        match old {
            Some(value) => std::env::set_var("XDG_CONFIG_HOME", value),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
        std::fs::remove_dir_all(root).unwrap();
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("would expose the gh credential store"));
    }

    #[test]
    fn unavailable_operator_confinement_is_a_permission_denial() {
        use super::require_operator_confinement;
        use crate::sandbox::SandboxStatus;
        use chela_kernel::config::SandboxPreset;

        let status = SandboxStatus {
            fallback_reason: Some("test probe unavailable".into()),
            ..Default::default()
        };
        for preset in [SandboxPreset::ReadOnly, SandboxPreset::WorkspaceWrite] {
            let error = require_operator_confinement(Some(preset), &status).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            let message = error.to_string();
            assert!(message.contains("test probe unavailable"));
            assert!(message.contains(preset.as_str()));
            assert!(message.contains(super::confinement_remedy(cfg!(target_os = "macos"))));
            assert!(message.contains("--sandbox danger-full-access"));
        }
        assert!(require_operator_confinement(None, &status).is_ok());
    }

    #[test]
    fn confinement_remedy_names_user_namespaces_only_off_macos() {
        assert_eq!(
            super::confinement_remedy(false),
            "enable user namespaces or use --sandbox danger-full-access"
        );
        assert_eq!(
            super::confinement_remedy(true),
            "use --sandbox danger-full-access"
        );
    }

    fn input(command: &str) -> BashCommandInput {
        BashCommandInput {
            command: command.to_string(),
            timeout: Some(10_000),
            description: None,
            run_in_background: Some(false),
            dangerously_disable_sandbox: Some(false),
            namespace_restrictions: Some(false),
            isolate_network: Some(false),
            filesystem_mode: Some(FilesystemIsolationMode::WorkspaceOnly),
            allowed_mounts: None,
            extra_env: None,
            redactor: None,
        }
    }

    #[test]
    fn executes_simple_command() {
        let output = execute_bash(input("printf 'hello'")).expect("bash command should execute");

        assert_eq!(output.stdout, "hello");
        assert!(!output.interrupted);
        assert!(output.sandbox_status.is_some());
    }

    /// chela#1307 C: `detach_session` gives the child a new session (no controlling tty)
    /// and keeps pgid == pid, which the group kill relies on.
    #[cfg(unix)]
    #[test]
    fn detach_session_gives_a_new_session_without_a_tty() {
        use std::os::unix::process::CommandExt as _;
        let mut command = std::process::Command::new("sleep");
        command.arg("5");
        // SAFETY: `detach_session` makes one async-signal-safe call.
        unsafe {
            command.pre_exec(super::detach_session);
        }
        let mut child = command.spawn().expect("spawn sleep");
        let pid = child.id() as libc::pid_t;
        // SAFETY: plain libc queries on a live child pid.
        let (sid, pgid, own_sid) =
            unsafe { (libc::getsid(pid), libc::getpgid(pid), libc::getsid(0)) };
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(sid, pid, "the child leads its own session");
        assert_ne!(sid, own_sid, "not the test's session");
        assert_eq!(pgid, pid, "pgid == pid, so the group kill is unchanged");
    }

    /// chela#1307 C end to end: a `bash` tool child runs in its own session.
    #[cfg(unix)]
    #[test]
    fn bash_child_runs_in_its_own_session() {
        let has_python = std::process::Command::new("python3")
            .arg("-c")
            .arg("pass")
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_python {
            eprintln!("SKIP: python3 not installed");
            return;
        }
        // SAFETY: plain libc query.
        let parent_sid = unsafe { libc::getsid(0) };
        let source = include_str!("bash.rs");
        let body = source.split("\n#[cfg(test)]\nmod ").next().unwrap();
        assert!(body.contains(concat!(
            "let spawn = chela_policy::process_registry::begin_group_spawn()?;",
            "\n    let mut child = command.spawn()?;"
        )));
        assert!(body.contains("TrackedGroup::new).transpose();\n    drop(spawn);"));
        let output = execute_bash(input(&format!(
            "python3 -c 'import os; print(os.getsid(0) == os.getpgid(0), os.getsid(0) != {parent_sid})'"
        )))
        .expect("bash runs");
        assert_eq!(output.stdout, "True True\n", "stderr: {}", output.stderr);
    }

    // ------------------------------- chela#938: an ignored `dangerouslyDisableSandbox: false`

    /// `false` changes nothing without a confining preset, so the model is told once; under
    /// a confining preset `false` is simply the state it already has, and nothing is said.
    #[test]
    fn ignored_false_is_noted() {
        let _guard = crate::test_env_lock();
        let count = |stderr: &str| stderr.matches(super::IGNORED_FALSE_NOTE).count();
        let mut request = input("printf ok");
        request.dangerously_disable_sandbox = Some(false);
        let plain = execute_bash_with_preset(request.clone(), None).expect("unconfined run");
        assert_eq!(count(&plain.stderr), 1, "stderr: {}", plain.stderr);
        let mut omitted = request.clone();
        omitted.dangerously_disable_sandbox = None;
        let quiet = execute_bash_with_preset(omitted, None).expect("unconfined run");
        assert_eq!(count(&quiet.stderr), 0, "stderr: {}", quiet.stderr);
        if crate::sandbox::confinement_unsupported_reason().is_some() {
            eprintln!("skipped the WorkspaceWrite half: confinement unavailable on this host");
            return;
        }
        let confined = execute_bash_with_preset(request, Some(SandboxPreset::WorkspaceWrite))
            .expect("confined run");
        assert_eq!(count(&confined.stderr), 0, "stderr: {}", confined.stderr);
    }

    // --------------------------------------- chela#893: clean env + empty mask for children

    // chela#893 AC1/AC2/AC4 plant startup-injection variables in the process env, so they
    // live in their own test binary: tests/startup_injection.rs.

    /// Runs `f` on a fresh thread with SIGTERM and SIGALRM blocked, the state chela's
    /// `prepare_process_signals` leaves a thread in. The mask dies with the thread.
    #[cfg(target_os = "linux")]
    fn on_blocked_thread<T: Send>(f: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    // SAFETY: plain sigset manipulation on this thread's own mask.
                    unsafe {
                        let mut set: libc::sigset_t = std::mem::zeroed();
                        libc::sigemptyset(&mut set);
                        libc::sigaddset(&mut set, libc::SIGTERM);
                        libc::sigaddset(&mut set, libc::SIGALRM);
                        assert_eq!(
                            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()),
                            0
                        );
                    }
                    f()
                })
                .join()
                .expect("probe thread")
        })
    }

    /// The `SigBlk` mask from a `/proc/<pid>/status` dump.
    #[cfg(target_os = "linux")]
    fn sig_blocked(status: &str) -> u64 {
        let line = status
            .lines()
            .find(|l| l.starts_with("SigBlk:"))
            .unwrap_or_else(|| panic!("no SigBlk line in {status}"));
        u64::from_str_radix(line["SigBlk:".len()..].trim(), 16).expect("hex mask")
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ac3_signal_mask_cleared_bash() {
        let (control, child) = on_blocked_thread(|| {
            let control = std::process::Command::new("grep")
                .args(["SigBlk", "/proc/self/status"])
                .output()
                .expect("control grep");
            let child = execute_bash(input("grep SigBlk /proc/self/status")).expect("bash");
            (
                String::from_utf8_lossy(&control.stdout).into_owned(),
                child.stdout,
            )
        });
        assert_ne!(
            sig_blocked(&control),
            0,
            "control: the probe thread did not block signals"
        );
        assert_eq!(
            sig_blocked(&child),
            0,
            "the bash child inherited a blocked mask: {child}"
        );
    }

    #[test]
    fn only_operator_presets_enable_confinement() {
        let _guard = crate::test_env_lock();
        for field in [None, Some(false), Some(true)] {
            let mut request = input("printf ok");
            request.dangerously_disable_sandbox = field;
            for preset in [None, Some(SandboxPreset::DangerFullAccess)] {
                let output = execute_bash_with_preset(request.clone(), preset).unwrap();
                assert_eq!(output.stdout, "ok");
                assert!(
                    !output.sandbox_status.unwrap().enabled,
                    "{preset:?}, {field:?}"
                );
            }
        }
    }

    /// SO#1603 B7: a model's command runs under bash when bash is installed, so bash
    /// syntax that dash rejects (`[[ =~ ]]`, arrays) works, sandboxed or not.
    /// Perturbation: point `prepare_command` back at `sh` and this goes red on any host
    /// whose `sh` is dash.
    #[test]
    fn bash_syntax_runs_when_bash_is_installed() {
        if crate::sandbox::user_shell() != "bash" {
            eprintln!("skipped: no bash on PATH");
            return;
        }
        let script = "a=(x y); [[ \"${a[1]}\" =~ ^y$ ]] && printf 'bash-ok'";
        let mut unsandboxed = input(script);
        unsandboxed.dangerously_disable_sandbox = Some(true);
        unsandboxed.namespace_restrictions = None;
        unsandboxed.isolate_network = None;
        unsandboxed.filesystem_mode = None;
        let confinable = crate::sandbox::confinement_unsupported_reason().is_none();
        for (sandboxed, request) in [(true, input(script)), (false, unsandboxed)] {
            let output = if sandboxed && confinable {
                execute_bash_with_preset(request, Some(SandboxPreset::WorkspaceWrite))
            } else {
                execute_bash(request)
            }
            .expect("bash command should execute");
            assert_eq!(output.stdout, "bash-ok", "stderr: {}", output.stderr);
            // Review R1: the sandboxed leg must really have run inside the prelude.
            let confined = output
                .sandbox_status
                .as_ref()
                .is_some_and(|s| s.filesystem_active);
            assert_eq!(confined, sandboxed && confinable, "sandboxed={sandboxed}");
        }
    }

    #[cfg(unix)]
    fn supervised_fixture(test: impl FnOnce(&std::path::Path)) {
        let dir = tempfile::tempdir().unwrap();
        test(&dir.path().canonicalize().unwrap());
    }

    #[cfg(unix)]
    const LEDGER_FIXTURE: (&str, Option<&str>) = ("CHELA_PARENT_CALL_ID", Some("ledger-1-test"));

    #[cfg(unix)]
    const ORDINARY_FIXTURE: (&str, Option<&str>) =
        ("CHELA_PARENT_CALL_ID", Some("ordinary-1-test"));

    #[cfg(unix)]
    #[test]
    fn e233_git_version_floor() {
        assert!(super::supervised_git_needs_warning(Some((2, 37))));
        assert!(!super::supervised_git_needs_warning(Some((2, 38))));
        assert!(super::supervised_git_needs_warning(None));
    }

    /// A `bin` dir holding an executable `git` (a user-owned script: never trusted).
    #[cfg(unix)]
    fn git_bin(root: &std::path::Path, git_tail: Option<&str>) -> std::path::PathBuf {
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        if let Some(tail) = git_tail {
            marker_script(&bin, "git", tail);
        }
        bin
    }

    /// A `Background` with a display, and the inbox its operator notes land in.
    #[cfg(unix)]
    fn noted_background() -> (crate::subagent::Background, crate::subagent::NoteInbox) {
        let inbox = crate::subagent::NoteInbox::default();
        let background = crate::subagent::Background::default();
        background.set_on_display(
            std::sync::Arc::new(|_: crate::subagent::ChildEvent| {}),
            inbox.clone(),
        );
        (background, inbox)
    }

    /// Prepare (not spawn) a supervised command whose PATH is `bin`; returns its notes.
    #[cfg(unix)]
    fn prepare_on_path(
        cwd: &std::path::Path,
        bin: &std::path::Path,
        background: &crate::subagent::Background,
    ) -> Vec<String> {
        let extra =
            std::collections::HashMap::from([("PATH".to_string(), bin.display().to_string())]);
        let mut notes = Vec::new();
        let _unforced = crate::sandbox::trust_unforced();
        let status = super::preset_sandbox_status(cwd, None);
        drop(super::prepare_command_with_env(
            "true",
            cwd,
            &status,
            true,
            Some(&extra),
            &mut notes,
            None,
            Some(background),
            None,
            &[LEDGER_FIXTURE],
        ));
        notes
    }

    #[cfg(unix)]
    fn warnings(inbox: &crate::subagent::NoteInbox) -> Vec<String> {
        inbox.lock().unwrap().clone()
    }

    #[cfg(unix)]
    #[test]
    fn e237_git_version_parse_classifies_old_unknown_sufficient() {
        let warns =
            |text: &[u8]| super::supervised_git_needs_warning(super::parse_git_version(text));
        assert!(warns(b"git version 2.37.9\n"));
        assert!(!warns(b"git version 2.38.0"));
        assert!(!warns(b"git version 2.54.0 (Apple Git-157)"));
        assert!(!warns(b"git version 3.0"));
        assert!(warns(b""));
        assert!(warns(b"hub version 1"));
        assert!(warns(b"git version \xff\xfe"));
    }

    /// chela#237: a spawn failure used to drop the model note; the operator note is emitted
    /// before launch, so it arrives anyway.
    #[cfg(unix)]
    #[test]
    fn e237_git_warning_reaches_operator_when_spawn_fails() {
        supervised_fixture(|root| {
            let bin = git_bin(root, Some("echo 'git version 9.9.9'"));
            let shell = bin.join("bash");
            crate::exec_support::write_executable(&shell, "#!/nonexistent/interp\n");
            let mut command = input("true");
            command.extra_env = Some(std::collections::HashMap::from([(
                "PATH".to_string(),
                bin.display().to_string(),
            )]));
            let (background, inbox) = noted_background();
            let status = super::preset_sandbox_status(root, None);
            let _overlay = super::overlay_seam::set(&[LEDGER_FIXTURE]);
            let result = super::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(super::execute_bash_async(
                    command,
                    status,
                    root.to_path_buf(),
                    None,
                    Some(&background),
                    None,
                ));
            assert!(result.is_err(), "the fixture shell cannot spawn");
            let lines = warnings(&inbox);
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(lines[0].contains("could not verify"), "{lines:?}");
            assert!(
                lines[0].contains(&bin.join("git").display().to_string()),
                "{lines:?}"
            );
        });
    }

    /// The launcher-refusal twin of the test above (Linux builds the launcher).
    #[cfg(target_os = "linux")]
    #[test]
    fn e237_git_warning_reaches_operator_when_launcher_refuses() {
        let _guard = crate::test_env_lock();
        let saved = std::env::var_os("CHELA_REQUIRE_CONFINEMENT");
        std::env::remove_var("CHELA_REQUIRE_CONFINEMENT");
        let previous = crate::sandbox::force_probe_reason(Some(
            "chela#237: filesystem confinement unavailable (launcher refused)",
        ));
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let bin = git_bin(&root, Some("echo 'git version 9.9.9'"));
        let (background, inbox) = noted_background();
        let (error, spawns) =
            crate::sandbox::with_forced_launcher_refusal("chela#237: launcher not trusted", || {
                let mut command = input("printf nope");
                command.extra_env = Some(std::collections::HashMap::from([(
                    "PATH".to_string(),
                    bin.display().to_string(),
                )]));
                let status =
                    super::preset_sandbox_status(&root, Some(SandboxPreset::WorkspaceWrite));
                let _overlay = super::overlay_seam::set(&[LEDGER_FIXTURE]);
                let before = bash_spawn_count();
                let error = super::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(super::execute_bash_async(
                        command,
                        status,
                        root.clone(),
                        None,
                        Some(&background),
                        None,
                    ))
                    .expect_err("a refused launcher is an Err");
                (error, bash_spawn_count() - before)
            });
        if let Some(value) = saved {
            std::env::set_var("CHELA_REQUIRE_CONFINEMENT", value);
        }
        crate::sandbox::restore_probe(previous);
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{error}"
        );
        assert!(error
            .to_string()
            .contains(crate::sandbox::LAUNCHER_REFUSAL_PREFIX));
        assert_eq!(spawns, 0);
        let lines = warnings(&inbox);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("could not verify"), "{lines:?}");
    }

    /// Covers monitor too: its refusal and spawn-failure paths only drop `notes`.
    #[cfg(unix)]
    #[test]
    fn e237_git_warning_is_emitted_by_prepare_not_by_launch() {
        supervised_fixture(|root| {
            let bin = git_bin(root, Some("echo 'git version 9.9.9'"));
            let (background, inbox) = noted_background();
            let notes = prepare_on_path(root, &bin, &background);
            assert!(
                !notes.iter().any(|n| n.contains("could not verify")),
                "{notes:?}"
            );
            assert_eq!(warnings(&inbox).len(), 1, "{:?}", warnings(&inbox));
            prepare_on_path(root, &bin, &background);
            assert_eq!(warnings(&inbox).len(), 1, "dedupe per resolved git");
        });
    }

    #[cfg(unix)]
    #[test]
    fn e237_git_probe_follows_supervised_path() {
        supervised_fixture(|root| {
            let bin = git_bin(root, Some("echo 'git version 9.9.9'"));
            let (background, inbox) = noted_background();
            prepare_on_path(root, &bin, &background);
            let lines = warnings(&inbox);
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(
                lines[0].contains(&bin.join("git").display().to_string()),
                "{lines:?}"
            );
            assert!(!lines[0].contains("/usr/bin/git"), "{lines:?}");
        });
    }

    /// The model command's PATH can name a Git it wrote itself: never run it on the host.
    #[cfg(unix)]
    #[test]
    fn e237_git_probe_never_executes_untrusted_git() {
        supervised_fixture(|root| {
            let bin = git_bin(root, Some("echo 'git version 9.9.9'"));
            let (background, inbox) = noted_background();
            prepare_on_path(root, &bin, &background);
            assert!(!bin.join("marker").exists(), "the untrusted git ran");
            let lines = warnings(&inbox);
            assert!(
                lines.len() == 1 && lines[0].contains("could not verify"),
                "{lines:?}"
            );
        });
    }

    /// A user-owned symlink `git` on PATH must not be executed through the link: the file
    /// that was trust-checked is the one that runs (A-M1, TOCTOU).
    #[cfg(unix)]
    #[test]
    fn e237_git_probe_executes_the_checked_real_path() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        supervised_fixture(|root| {
            let real_dir = tempfile::tempdir().unwrap();
            let real_dir = real_dir.path().canonicalize().unwrap();
            // tempfile honours the umask; the ancestor rule refuses a 0775 parent.
            std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            marker_script(
                &real_dir,
                "git",
                "echo \"$0\" > \"$(dirname \"$0\")/ran\"\necho 'git version 9.9.9'",
            );
            let bin = root.join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            std::os::unix::fs::symlink(real_dir.join("git"), bin.join("git")).unwrap();
            let owner = std::fs::metadata(&real_dir).unwrap().uid();
            let (background, _inbox) = noted_background();
            crate::sandbox::with_trusted_owner(owner, || {
                super::warn_old_supervised_git(bin.as_os_str(), root, Some(&background), None);
            });
            let ran = std::fs::read_to_string(real_dir.join("ran")).expect("the probe ran git");
            assert_eq!(ran.trim(), real_dir.join("git").display().to_string());
        });
    }

    /// chela#638: the probe's git sees the `DEVELOPER_DIR` it is given, and only then.
    #[cfg(unix)]
    #[test]
    fn e638_git_probe_runs_with_the_developer_dir() {
        use std::os::unix::fs::MetadataExt;
        supervised_fixture(|root| {
            let body = "if [ \"$DEVELOPER_DIR\" = /chosen ]; then echo 'git version 9.9.9'\n\
                        else echo 'git version 1.0.0'; fi";
            let bin = git_bin(root, Some(body));
            let owner = std::fs::metadata(&bin).unwrap().uid();
            // The probe refuses a git inside the workspace, so the workspace is elsewhere.
            let work = tempfile::tempdir().unwrap();
            for (developer, warned) in [(Some("/chosen"), 0), (None, 1)] {
                let (background, inbox) = noted_background();
                crate::sandbox::with_trusted_owner(owner, || {
                    super::warn_old_supervised_git(
                        bin.as_os_str(),
                        work.path(),
                        Some(&background),
                        developer,
                    );
                });
                assert_eq!(warnings(&inbox).len(), warned, "{developer:?}");
            }
        });
    }

    /// chela#302: a probed git under a directory another user can write is not run: that user
    /// could swap the file between the check and the exec.
    #[cfg(unix)]
    #[test]
    fn f302_git_probe_does_not_run_git_under_writable_parent() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        supervised_fixture(|root| {
            let open_dir = tempfile::tempdir().unwrap();
            let open_root = open_dir.path().canonicalize().unwrap();
            let open = open_root.join("open");
            let bin = open.join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            marker_script(&bin, "git", "echo 'git version 9.9.9'");
            let chmod = |p: &std::path::Path, m| {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
            };
            chmod(&open_root, 0o755);
            chmod(&bin, 0o755);
            chmod(&open, 0o777);
            let owner = std::fs::metadata(&bin).unwrap().uid();
            let (background, inbox) = noted_background();
            crate::sandbox::with_trusted_owner(owner, || {
                super::warn_old_supervised_git(bin.as_os_str(), root, Some(&background), None);
            });
            assert!(
                !bin.join("marker").exists(),
                "git ran under a writable parent"
            );
            let lines = warnings(&inbox);
            assert!(
                lines.len() == 1
                    && lines[0].contains("could not verify")
                    && lines[0].contains(&open.display().to_string()),
                "{lines:?}"
            );
        });
    }

    /// chela#314: a trust probe never sees another test's forced launcher refusal. A helper
    /// thread holds the refusal forced while this thread runs the f302 body; the probe must
    /// wait on `TRUST_LOCK` and report its own refusal, not the forced reason.
    #[cfg(unix)]
    #[test]
    fn f314_trust_probe_is_not_seen_through_a_forced_refusal() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let forced = "chela#314 forced reason";
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let helper = {
            let barrier = std::sync::Arc::clone(&barrier);
            std::thread::spawn(move || {
                let _guard = crate::test_env_lock();
                crate::sandbox::with_forced_launcher_refusal(forced, || {
                    barrier.wait();
                    std::thread::sleep(std::time::Duration::from_millis(300));
                });
            })
        };
        barrier.wait();
        let open_dir = tempfile::tempdir().unwrap();
        let open_root = open_dir.path().canonicalize().unwrap();
        let open = open_root.join("open");
        let bin = open.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        marker_script(&bin, "git", "echo 'git version 9.9.9'");
        let chmod = |p: &std::path::Path, m| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        chmod(&open_root, 0o755);
        chmod(&bin, 0o755);
        chmod(&open, 0o777);
        let owner = std::fs::metadata(&bin).unwrap().uid();
        let work = tempfile::tempdir().unwrap();
        let work_root = work.path().canonicalize().unwrap();
        chmod(&work_root, 0o755);
        let (background, inbox) = noted_background();
        crate::sandbox::with_trusted_owner(owner, || {
            super::warn_old_supervised_git(bin.as_os_str(), &work_root, Some(&background), None);
        });
        helper.join().unwrap();
        let lines = warnings(&inbox);
        assert!(
            lines.len() == 1
                && lines[0].contains(&open.display().to_string())
                && !lines[0].contains(forced),
            "{lines:?}"
        );
    }

    /// A crafted file name must not reach the operator's terminal as raw control bytes (A-M2).
    #[cfg(unix)]
    #[test]
    fn e237_git_note_escapes_control_bytes_in_paths() {
        supervised_fixture(|root| {
            let bin = root.join("bin\x1b]0;X\x07");
            std::fs::create_dir_all(&bin).unwrap();
            marker_script(&bin, "git", "echo 'git version 9.9.9'");
            let (background, inbox) = noted_background();
            prepare_on_path(root, &bin, &background);
            let lines = warnings(&inbox);
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(lines[0].contains("could not verify"), "{lines:?}");
            assert!(
                !lines[0].contains('\x1b') && !lines[0].contains('\x07'),
                "{lines:?}"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn e237_git_probe_without_git_on_path_warns_unknown() {
        supervised_fixture(|root| {
            let bin = git_bin(root, None);
            let (background, inbox) = noted_background();
            prepare_on_path(root, &bin, &background);
            let lines = warnings(&inbox);
            assert!(
                lines.len() == 1 && lines[0].contains("is not in"),
                "{lines:?}"
            );
        });
    }

    /// chela#157: the bash scrub drops every `CHELA_` var, so a chela the model starts from a
    /// child's shell used to see no child marker and run as a full session. Now a sub-agent, an
    /// orchestrate/supervise worker and a ledger worker each hand the command
    /// `CHELA_MCP_CHILD=1`, unconfined and (where available) confined; the operator's own
    /// session does not. Red on base: every row printed `unset`.
    #[cfg(unix)]
    #[test]
    fn c157_chela_started_from_a_child_shell_stays_a_child() {
        let _guard = crate::test_env_lock();
        supervised_fixture(|cwd| {
            let probe = "printf '%s' \"${CHELA_MCP_CHILD-unset}\"";
            for preset in [None, Some(SandboxPreset::WorkspaceWrite)] {
                let status = super::preset_sandbox_status(cwd, preset);
                if preset.is_some() && skip_without_confinement("c157", &status) {
                    continue;
                }
                let run = |inherited: &[(&str, Option<&str>)]| {
                    let mut notes = Vec::new();
                    let out = super::prepare_command_with_env(
                        probe, cwd, &status, true, None, &mut notes, None, None, None, inherited,
                    )
                    .output()
                    .unwrap();
                    assert!(out.status.success(), "{notes:?}");
                    String::from_utf8_lossy(&out.stdout).into_owned()
                };
                for inherited in [
                    [("CHELA_SUBAGENT", Some("1")), ORDINARY_FIXTURE],
                    [("CHELA_MCP_CHILD", Some("1")), ORDINARY_FIXTURE],
                    [("CHELA_MCP_CHILD", None), LEDGER_FIXTURE],
                ] {
                    assert_eq!(run(&inherited), "1", "{preset:?} {inherited:?}");
                }
                let operator = [("CHELA_SUBAGENT", None), ("CHELA_MCP_CHILD", None)];
                assert_eq!(run(&[operator[0], operator[1], ORDINARY_FIXTURE]), "unset");
            }
        });
    }

    #[cfg(unix)]
    #[test]
    fn e233_confined_shell_skips_login_profiles() {
        let _guard = crate::test_env_lock();
        supervised_fixture(|cwd| {
            let status = super::preset_sandbox_status(cwd, Some(SandboxPreset::WorkspaceWrite));
            if skip_without_confinement("e233_confined_shell_skips_login_profiles", &status) {
                return;
            }
            let home = sandbox_home(cwd);
            for name in [".bash_profile", ".bash_login", ".profile"] {
                std::fs::write(home.join(name), "export E233_PROFILE_READ=fixture\n").unwrap();
            }
            let extra = std::collections::HashMap::from([("E233_PROFILE_READ".into(), "".into())]);
            let run = |call_id| {
                let mut notes = Vec::new();
                let out = super::prepare_command_with_env(
                    "printf 'ran:%s' \"${E233_PROFILE_READ-}\"",
                    cwd,
                    &status,
                    true,
                    Some(&extra),
                    &mut notes,
                    None,
                    None,
                    None,
                    &[call_id],
                )
                .output()
                .unwrap();
                assert!(
                    out.status.success(),
                    "{notes:?}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                out.stdout
            };
            let supervised = run(LEDGER_FIXTURE);
            assert_eq!(
                run(ORDINARY_FIXTURE),
                b"ran:fixture",
                "ordinary shell reads its profile"
            );
            assert_eq!(supervised, b"ran:", "supervised shell skips its profile");
        });
    }

    #[cfg(unix)]
    #[test]
    fn e233_git_env_overrides_extra_and_inherited_env() {
        let _guard = crate::test_env_lock();
        let removed = [
            "GIT_EXTERNAL_DIFF",
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_COMMON_DIR",
            "GIT_CONFIG_PARAMETERS",
            "GIT_EXEC_PATH",
            "GIT_TEMPLATE_DIR",
            "GIT_ASKPASS",
            "SSH_ASKPASS",
            "GIT_ATTR_SOURCE",
            "GIT_CONFIG",
            "BASH_ENV",
            "ENV",
            "SHELLOPTS",
            "BASHOPTS",
            "PS4",
            "BASH_FUNC_e233%%",
        ];
        supervised_fixture(|cwd| {
            let base_extra = std::collections::HashMap::from([
                ("GIT_CONFIG_GLOBAL".into(), "fixture".into()),
                ("GIT_CONFIG_COUNT".into(), "0".into()),
                ("PATH".into(), ":relative:/usr/bin:/bin".into()),
            ]);
            let prepare = |extra, preset, inherited: &[(&str, Option<&str>)]| {
                super::prepare_command_with_env(
                    ":",
                    cwd,
                    &super::preset_sandbox_status(cwd, preset),
                    true,
                    extra,
                    &mut Vec::new(),
                    None,
                    None,
                    None,
                    inherited,
                )
            };
            let inherited_env: Vec<_> = std::iter::once(LEDGER_FIXTURE)
                .chain(removed.map(|key| (key, Some("inherited-fixture"))))
                .collect();
            let inherited = prepare(Some(&base_extra), None, &inherited_env);
            let mut extra = base_extra.clone();
            extra.extend(removed.map(|key| (key.into(), "extra-fixture".into())));
            let supervised = prepare(Some(&extra), None, &[LEDGER_FIXTURE]);
            let effective = |cmd: &std::process::Command, key: &str| {
                cmd.get_envs()
                    .find(|(name, _)| *name == key)
                    .map(|(_, val)| val.map(|v| v.to_string_lossy().into_owned()))
            };
            let exported = [
                ("GIT_CONFIG_GLOBAL", "/dev/null"),
                ("GIT_CONFIG_NOSYSTEM", "1"),
                ("GIT_ATTR_NOSYSTEM", "1"),
                ("GIT_ALLOW_PROTOCOL", "https:http:ssh"),
                ("PATH", "/usr/bin:/bin"),
                ("GIT_PAGER", "cat"),
                ("GIT_EDITOR", "true"),
                ("GIT_SEQUENCE_EDITOR", "true"),
                ("GIT_SSH_COMMAND", "ssh"),
                ("GIT_NO_LAZY_FETCH", "1"),
                ("GIT_TERMINAL_PROMPT", "0"),
            ];
            for (key, val) in exported {
                assert_eq!(effective(&supervised, key), Some(Some(val.into())), "{key}");
            }
            for key in removed {
                // Inherited exported functions are already scrubbed by harden_env!.
                assert_eq!(effective(&inherited, key), Some(None), "inherited: {key}");
                assert_eq!(effective(&supervised, key), Some(None), "extra: {key}");
            }
            let preset = SandboxPreset::WorkspaceWrite;
            let confinement = super::preset_sandbox_status(cwd, Some(preset));
            if !skip_without_confinement(
                "e233_git_env_overrides_extra_and_inherited_env",
                &confinement,
            ) {
                let confined = prepare(Some(&extra), Some(preset), &inherited_env);
                for (key, val) in exported {
                    assert_eq!(
                        effective(&confined, &format!("CHELA_INNER_{key}")),
                        Some(Some(val.into())),
                        "confined: {key}"
                    );
                }
                for (name, value) in supervised.get_envs() {
                    let name = name.to_str().unwrap();
                    if name == "GIT_CONFIG_COUNT"
                        || name.starts_with("GIT_CONFIG_KEY_")
                        || name.starts_with("GIT_CONFIG_VALUE_")
                    {
                        if let Some(value) = value {
                            assert_eq!(
                                effective(&confined, &format!("CHELA_INNER_{name}")),
                                Some(Some(value.to_string_lossy().into_owned())),
                                "confined: {name}"
                            );
                        }
                    }
                }
                for key in removed {
                    assert_eq!(effective(&confined, key), None, "confined host: {key}");
                    assert_eq!(
                        effective(&confined, &format!("CHELA_INNER_{key}")),
                        None,
                        "confined child: {key}"
                    );
                }
            }
            let count: usize = effective(&supervised, "GIT_CONFIG_COUNT")
                .flatten()
                .unwrap()
                .parse()
                .unwrap();
            let config: std::collections::HashMap<_, _> = (0..count)
                .map(|index| {
                    (
                        effective(&supervised, &format!("GIT_CONFIG_KEY_{index}"))
                            .flatten()
                            .unwrap(),
                        effective(&supervised, &format!("GIT_CONFIG_VALUE_{index}"))
                            .flatten()
                            .unwrap(),
                    )
                })
                .collect();
            for (key, val) in [
                ("safe.bareRepository", "explicit"),
                ("core.fsmonitor", "false"),
                ("core.hooksPath", "/dev/null"),
                ("core.attributesFile", "/dev/null"),
                ("core.pager", "cat"),
                ("interactive.diffFilter", "/bin/cat"),
                ("gpg.ssh.defaultKeyCommand", ""),
                ("core.editor", "true"),
                ("sequence.editor", "true"),
                ("core.askPass", ""),
                ("credential.helper", ""),
                ("core.sshCommand", "ssh"),
                ("commit.gpgsign", "false"),
                ("tag.gpgsign", "false"),
                ("push.gpgSign", "false"),
                ("gpg.program", "gpg"),
                ("gpg.openpgp.program", "gpg"),
                ("gpg.ssh.program", "ssh-keygen"),
                ("gpg.x509.program", "gpgsm"),
            ] {
                assert_eq!(config.get(key).map(String::as_str), Some(val), "{key}");
            }
            let parent_env: std::collections::BTreeMap<_, _> = std::env::vars_os().collect();
            let effective_env = |cmd: &std::process::Command| {
                let mut env = parent_env.clone();
                for (key, value) in cmd.get_envs() {
                    if let Some(value) = value {
                        env.insert(key.to_owned(), value.to_owned());
                    } else {
                        env.remove(key);
                    }
                }
                env
            };
            let ordinary_env = ("GIT_CONFIG_PARAMETERS", Some("'test.fixture'='inherited'"));
            let baseline = prepare(
                Some(&base_extra),
                None,
                &[("CHELA_PARENT_CALL_ID", None), ordinary_env],
            );
            let baseline_env = effective_env(&baseline);
            let ordinary = prepare(Some(&base_extra), None, &[ORDINARY_FIXTURE, ordinary_env]);
            assert!(
                effective_env(&ordinary) == baseline_env,
                "ordinary child environment changed"
            );
            assert_eq!(
                ordinary.get_args().collect::<Vec<_>>(),
                baseline.get_args().collect::<Vec<_>>()
            );
            assert_eq!(
                effective(&ordinary, "GIT_CONFIG_GLOBAL"),
                Some(Some("fixture".into()))
            );
            assert_eq!(
                effective(&ordinary, "GIT_CONFIG_PARAMETERS"),
                Some(Some("'test.fixture'='inherited'".into()))
            );
            assert_eq!(
                effective(&ordinary, "PATH"),
                Some(Some(":relative:/usr/bin:/bin".into()))
            );
        });
    }

    /// chela#210: the operator-configured author used by the `git.author` tests.
    #[cfg(unix)]
    fn fu210_author() -> chela_kernel::config::GitAuthor {
        chela_kernel::config::GitAuthor::parse("chela <chela@example.invalid>").unwrap()
    }

    #[cfg(unix)]
    fn fu210_env(command: &std::process::Command) -> std::collections::BTreeMap<String, String> {
        command
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_str()?.to_owned(), v?.to_str()?.to_owned())))
            .collect()
    }

    /// The `GIT_CONFIG_*` block as (key, value) pairs, in index order.
    #[cfg(unix)]
    fn fu210_block(env: &std::collections::BTreeMap<String, String>) -> Vec<(String, String)> {
        let count: usize = env
            .get("GIT_CONFIG_COUNT")
            .map_or(0, |c| c.parse().unwrap());
        (0..count)
            .map(|i| {
                (
                    env[&format!("GIT_CONFIG_KEY_{i}")].clone(),
                    env[&format!("GIT_CONFIG_VALUE_{i}")].clone(),
                )
            })
            .collect()
    }

    /// chela#280: host git identity/config that would leak into the ordinary (unsupervised)
    /// path. Applied through the thread-local overlay, so no process env is mutated.
    #[cfg(unix)]
    const FU210_HOST_SCRUB: &[(&str, Option<&str>)] = &[
        ("GIT_COMMITTER_NAME", None),
        ("GIT_COMMITTER_EMAIL", None),
        ("GIT_CONFIG_GLOBAL", None),
        ("GIT_CONFIG_COUNT", None),
        ("GIT_CONFIG_PARAMETERS", None),
        ("GIT_CONFIG_NOSYSTEM", Some("1")),
    ];

    #[cfg(unix)]
    fn fu210_command(
        cwd: &std::path::Path,
        script: &str,
        author: Option<&chela_kernel::config::GitAuthor>,
        extra: Option<&std::collections::HashMap<String, String>>,
        inherited: &[(&str, Option<&str>)],
    ) -> std::process::Command {
        let scrubbed: Vec<(&str, Option<&str>)> = FU210_HOST_SCRUB
            .iter()
            .chain(inherited.iter())
            .copied()
            .collect();
        super::prepare_command_with_env(
            script,
            cwd,
            &super::preset_sandbox_status(cwd, None),
            true,
            extra,
            &mut Vec::new(),
            None,
            None,
            author,
            &scrubbed,
        )
    }

    #[cfg(unix)]
    fn fu210_run(
        cwd: &std::path::Path,
        script: &str,
        author: Option<&chela_kernel::config::GitAuthor>,
        extra: Option<&std::collections::HashMap<String, String>>,
        inherited: &[(&str, Option<&str>)],
    ) -> std::process::Output {
        fu210_command(cwd, script, author, extra, inherited)
            .output()
            .unwrap()
    }

    /// chela#280: the default-path fu210 commands drop a host's git identity and config.
    #[cfg(unix)]
    #[test]
    fn fu210_default_path_tests_drop_host_git_identity() {
        supervised_fixture(|cwd| {
            let command = fu210_command(cwd, "true", None, None, &[ORDINARY_FIXTURE]);
            let envs: std::collections::HashMap<_, _> = command
                .get_envs()
                .map(|(k, v)| (k.to_string_lossy().into_owned(), v.map(|v| v.to_owned())))
                .collect();
            for key in [
                "GIT_COMMITTER_NAME",
                "GIT_COMMITTER_EMAIL",
                "GIT_CONFIG_GLOBAL",
                "GIT_CONFIG_COUNT",
                "GIT_CONFIG_PARAMETERS",
            ] {
                assert_eq!(
                    envs.get(key),
                    Some(&None),
                    "{key} must be removed: {envs:?}"
                );
            }
            assert_eq!(
                envs.get("GIT_CONFIG_NOSYSTEM").and_then(|v| v.as_deref()),
                Some(std::ffi::OsStr::new("1"))
            );
        });
    }

    #[cfg(unix)]
    fn fu210_log(cwd: &std::path::Path, format: &str) -> String {
        let out = std::process::Command::new("/usr/bin/git")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .current_dir(cwd)
            .args(["log", "-1", &format!("--format={format}")])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    /// T1 + T4: an unsandboxed commit is authored by the configured identity while the
    /// committer stays the repo-local operator identity (never invented).
    #[cfg(unix)]
    #[test]
    fn fu210_unsandboxed_commit_author_is_configured_committer_is_not() {
        supervised_fixture(|cwd| {
            fixture_repo(cwd);
            let author = fu210_author();
            let out = fu210_run(cwd, COMMIT, Some(&author), None, &[ORDINARY_FIXTURE]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(fu210_log(cwd, "%an <%ae>"), "chela <chela@example.invalid>");
            assert_eq!(
                fu210_log(cwd, "%cn <%ce>"),
                "Fixture <fixture@example.invalid>"
            );
        });
    }

    /// T1 (supervised arm): same invariant through the supervised git environment.
    #[cfg(unix)]
    #[test]
    fn fu210_supervised_commit_author_is_configured() {
        supervised_fixture(|cwd| {
            fixture_repo(cwd);
            let author = fu210_author();
            let out = fu210_run(cwd, COMMIT, Some(&author), None, &[LEDGER_FIXTURE]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(fu210_log(cwd, "%an <%ae>"), "chela <chela@example.invalid>");
            assert_eq!(
                fu210_log(cwd, "%cn <%ce>"),
                "Fixture <fixture@example.invalid>"
            );
        });
    }

    /// T5: with no repo-local identity git refuses; it never falls back to user@hostname.
    #[cfg(unix)]
    #[test]
    fn fu210_no_committer_identity_is_refused_not_invented() {
        for call_id in [ORDINARY_FIXTURE, LEDGER_FIXTURE] {
            supervised_fixture(|cwd| {
                std::fs::create_dir_all(cwd).unwrap();
                fixture_git(cwd, &["init", "-q"]);
                std::fs::write(cwd.join("f"), b"one\n").unwrap();
                let author = fu210_author();
                let out = fu210_run(cwd, COMMIT, Some(&author), None, &[call_id]);
                assert!(
                    !out.status.success(),
                    "{call_id:?}: commit must be refused without a committer identity"
                );
                assert_eq!(fu210_log(cwd, "%H"), "", "{call_id:?}: no commit was made");
            });
        }
    }

    /// T3: the supervised block keeps the e233 pinned keys and gains `user.useConfigOnly`
    /// exactly once, whatever the operator's `GIT_CONFIG_COUNT` said.
    #[cfg(unix)]
    #[test]
    fn fu210_supervised_block_has_use_config_only_exactly_once() {
        supervised_fixture(|cwd| {
            let author = fu210_author();
            let inherited_count = std::collections::HashMap::from([
                ("GIT_CONFIG_COUNT".to_owned(), "1".to_owned()),
                (
                    "GIT_CONFIG_KEY_0".to_owned(),
                    "user.useConfigOnly".to_owned(),
                ),
                ("GIT_CONFIG_VALUE_0".to_owned(), "false".to_owned()),
            ]);
            for extra in [None, Some(&inherited_count)] {
                let on = super::prepare_command_with_env(
                    ":",
                    cwd,
                    &super::preset_sandbox_status(cwd, None),
                    true,
                    extra,
                    &mut Vec::new(),
                    None,
                    None,
                    Some(&author),
                    &[LEDGER_FIXTURE],
                );
                let off = super::prepare_command_with_env(
                    ":",
                    cwd,
                    &super::preset_sandbox_status(cwd, None),
                    true,
                    extra,
                    &mut Vec::new(),
                    None,
                    None,
                    None,
                    &[LEDGER_FIXTURE],
                );
                let (on, off) = (fu210_env(&on), fu210_env(&off));
                assert_eq!(on["GIT_AUTHOR_NAME"], "chela");
                assert_eq!(on["GIT_AUTHOR_EMAIL"], "chela@example.invalid");
                let block = fu210_block(&on);
                let hits: Vec<_> = block
                    .iter()
                    .filter(|(k, _)| k == "user.useConfigOnly")
                    .collect();
                assert_eq!(
                    hits,
                    [&("user.useConfigOnly".to_owned(), "true".to_owned())]
                );
                let pinned = fu210_block(&off);
                assert!(pinned.iter().all(|(k, _)| k != "user.useConfigOnly"));
                assert_eq!(
                    block[..pinned.len()],
                    pinned[..],
                    "e233 pinned keys unchanged"
                );
                assert_eq!(block.len(), pinned.len() + 1);
            }
        });
    }

    /// Inherited-block compose: an inherited count=1 block is kept, the new key is index 1.
    #[cfg(unix)]
    #[test]
    fn fu210_inherited_config_block_is_kept_and_appended_to() {
        supervised_fixture(|cwd| {
            let author = fu210_author();
            let command = super::prepare_command_with_env(
                ":",
                cwd,
                &super::preset_sandbox_status(cwd, None),
                true,
                None,
                &mut Vec::new(),
                None,
                None,
                Some(&author),
                &[
                    ORDINARY_FIXTURE,
                    ("GIT_CONFIG_COUNT", Some("1")),
                    ("GIT_CONFIG_KEY_0", Some("core.abbrev")),
                    ("GIT_CONFIG_VALUE_0", Some("9")),
                ],
            );
            let env = fu210_env(&command);
            assert_eq!(env["GIT_CONFIG_COUNT"], "2");
            assert_eq!(
                fu210_block(&env),
                [
                    ("core.abbrev".to_owned(), "9".to_owned()),
                    ("user.useConfigOnly".to_owned(), "true".to_owned()),
                ]
            );
        });
    }

    /// T6: with no author configured the child env is exactly what main produced.
    #[cfg(unix)]
    #[test]
    fn fu210_unset_author_leaves_the_env_unchanged() {
        supervised_fixture(|cwd| {
            for call_id in [ORDINARY_FIXTURE, LEDGER_FIXTURE] {
                let command = super::prepare_command_with_env(
                    ":",
                    cwd,
                    &super::preset_sandbox_status(cwd, None),
                    true,
                    None,
                    &mut Vec::new(),
                    None,
                    None,
                    None,
                    &[call_id],
                );
                let env = fu210_env(&command);
                assert!(!env.keys().any(|k| k.starts_with("GIT_AUTHOR_")), "{env:?}");
                assert!(fu210_block(&env)
                    .iter()
                    .all(|(k, _)| k != "user.useConfigOnly"));
                if call_id == ORDINARY_FIXTURE {
                    assert!(!env.keys().any(|k| k.starts_with("GIT_CONFIG_")), "{env:?}");
                }
            }
        });
    }

    /// T7: operator `extra_env` wins over the configured author.
    #[cfg(unix)]
    #[test]
    fn fu210_extra_env_author_wins() {
        supervised_fixture(|cwd| {
            let author = fu210_author();
            let extra = std::collections::HashMap::from([(
                "GIT_AUTHOR_EMAIL".to_owned(),
                "x@example.invalid".to_owned(),
            )]);
            let command = super::prepare_command_with_env(
                ":",
                cwd,
                &super::preset_sandbox_status(cwd, None),
                true,
                Some(&extra),
                &mut Vec::new(),
                None,
                None,
                Some(&author),
                &[ORDINARY_FIXTURE],
            );
            let env = fu210_env(&command);
            assert_eq!(env["GIT_AUTHOR_EMAIL"], "x@example.invalid");
            assert_eq!(env["GIT_AUTHOR_NAME"], "chela");
        });
    }

    /// T2: sandboxed arm. On hosts with a filesystem sandbox the launcher carries the author
    /// to the confined child; everywhere, `isolate_launcher_env` carries it by name.
    #[cfg(unix)]
    #[test]
    fn fu210_sandboxed_launcher_carries_the_author() {
        let _guard = crate::test_env_lock();
        supervised_fixture(|cwd| {
            let author = fu210_author();
            let preset = SandboxPreset::WorkspaceWrite;
            let status = super::preset_sandbox_status(cwd, Some(preset));
            if !skip_without_confinement("fu210_sandboxed_launcher_carries_the_author", &status) {
                let command = super::prepare_command_with_env(
                    ":",
                    cwd,
                    &status,
                    true,
                    None,
                    &mut Vec::new(),
                    None,
                    None,
                    Some(&author),
                    &[ORDINARY_FIXTURE],
                );
                let env = fu210_env(&command);
                assert_eq!(env["CHELA_INNER_GIT_AUTHOR_NAME"], "chela");
                assert_eq!(env["CHELA_INNER_GIT_AUTHOR_EMAIL"], "chela@example.invalid");
                let names = &env["CHELA_SANDBOX_INNER_NAMES"];
                assert!(names.contains("GIT_AUTHOR_NAME") && names.contains("GIT_AUTHOR_EMAIL"));
            }
            // Host-independent: the carry mechanism itself.
            let mut command = std::process::Command::new("/usr/bin/true");
            super::apply_git_author(&mut command, Some(&author));
            crate::sandbox::isolate_launcher_env(&mut command, &[], None);
            let env = fu210_env(&command);
            assert_eq!(env["CHELA_INNER_GIT_AUTHOR_NAME"], "chela");
            assert_eq!(env["CHELA_INNER_GIT_AUTHOR_EMAIL"], "chela@example.invalid");
            assert!(env["CHELA_SANDBOX_INNER_NAMES"].contains("GIT_AUTHOR_NAME"));
        });
    }

    /// An absurd or malformed inherited `GIT_CONFIG_COUNT` is not scanned (it once took
    /// seconds, or never returned): the guard is applied once, from index 0.
    #[cfg(unix)]
    #[test]
    fn fu210_huge_inherited_config_count_is_capped() {
        for raw in [
            "18446744073709551615",
            "20000000",
            "1025",
            "not-a-number",
            "-1",
        ] {
            let mut command = std::process::Command::new("/usr/bin/true");
            command.env("GIT_CONFIG_COUNT", raw);
            let author = fu210_author();
            let started = std::time::Instant::now();
            super::apply_git_author(&mut command, Some(&author));
            assert!(started.elapsed().as_secs() < 2, "{raw}: too slow");
            let env = fu210_env(&command);
            assert_eq!(env["GIT_CONFIG_COUNT"], "1", "{raw}");
            assert_eq!(env["GIT_CONFIG_KEY_0"], "user.useConfigOnly", "{raw}");
            assert_eq!(env["GIT_CONFIG_VALUE_0"], "true", "{raw}");
            assert_eq!(env["GIT_AUTHOR_NAME"], "chela", "{raw}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn e233_supervised_shell_is_not_login_and_git_still_works() {
        let _guard = crate::test_env_lock();
        supervised_fixture(|cwd| {
            use std::process::Command;
            let status = super::preset_sandbox_status(cwd, None);
            let command = |script: &str| {
                super::prepare_command_with_env(
                    script,
                    cwd,
                    &status,
                    true,
                    None,
                    &mut Vec::new(),
                    None,
                    None,
                    None,
                    &[LEDGER_FIXTURE],
                )
            };
            let mut launch = command("git add sample.txt && git diff --cached && git commit -qm fixture && git status --short && git log -1 -p");
            let args: Vec<_> = launch.get_args().collect();
            assert!(!args.iter().any(|arg| *arg == "-lc"), "{args:?}");
            assert!(args.iter().any(|arg| *arg == "-c"), "{args:?}");
            let fixture_git = |args: &[&str]| {
                let result = Command::new("/usr/bin/git")
                    .env_clear()
                    .env("PATH", "/usr/bin:/bin")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .current_dir(cwd)
                    .args(args)
                    .output()
                    .unwrap();
                assert!(
                    result.status.success(),
                    "{}",
                    String::from_utf8_lossy(&result.stderr)
                );
            };
            fixture_git(&["init", "-q"]);
            fixture_git(&["config", "user.name", "Fixture"]);
            fixture_git(&["config", "user.email", "fixture@example.invalid"]);
            std::fs::write(cwd.join(".gitattributes"), "sample.txt text eol=lf\n").unwrap();
            std::fs::write(cwd.join("sample.txt"), b"sample\r\n").unwrap();
            let out = launch.output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );

            let indexed = command("git cat-file blob :sample.txt").output().unwrap();
            assert!(
                indexed.status.success(),
                "{}",
                String::from_utf8_lossy(&indexed.stderr)
            );
            assert_eq!(indexed.stdout, b"sample\n", "indexed blob must use LF");

            std::fs::write(cwd.join("sample.txt"), b"changed\r\n").unwrap();
            let diff = command("git diff").output().unwrap();
            assert!(
                diff.status.success(),
                "{}",
                String::from_utf8_lossy(&diff.stderr)
            );
            assert!(
                String::from_utf8_lossy(&diff.stdout).contains("@@ -1 +1 @@\n-sample\n+changed\n"),
                "{}",
                String::from_utf8_lossy(&diff.stdout)
            );

            let confined = super::preset_sandbox_status(cwd, Some(SandboxPreset::WorkspaceWrite));
            if !skip_without_confinement(
                "e233_supervised_shell_is_not_login_and_git_still_works",
                &confined,
            ) {
                let mut notes = Vec::new();
                let out = super::prepare_command_with_env(
                    "test \"$GIT_CONFIG_GLOBAL\" = /dev/null && test -z \"${CHELA_SANDBOX_NO_LOGIN-}\"",
                    cwd, &confined, true, None, &mut notes, None, None, None, &[LEDGER_FIXTURE],
                ).output().unwrap();
                assert!(
                    out.status.success(),
                    "{notes:?}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        });
    }

    // ------------------------------ #233 R1-4: planted-configuration marker matrix
    //
    // Every case plants a configuration whose command would `touch` a marker, runs the git
    // command through `prepare_command` (the one construction path shared by `bash` and
    // `monitor_start`; `execute_bash` itself uses the process cwd, which tests must not
    // change) once as a ledger-supervised child and once unsupervised. The unsupervised
    // control must create the marker, so a clean supervised run is not a vacuous pass.

    #[cfg(unix)]
    struct MarkerRun {
        marker: bool,
        ok: bool,
        stdout: String,
        stderr: String,
    }

    #[cfg(unix)]
    fn marker_script(root: &std::path::Path, name: &str, tail: &str) -> std::path::PathBuf {
        let path = root.join(name);
        let body = format!(
            "#!/bin/sh\ntouch '{}'\n{tail}\n",
            root.join("marker").display()
        );
        crate::exec_support::write_executable(&path, body);
        path
    }

    #[cfg(unix)]
    fn fixture_git(cwd: &std::path::Path, args: &[&str]) {
        let result = std::process::Command::new("/usr/bin/git")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .current_dir(cwd)
            .args(args)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    /// A scratch repo at `cwd` with an identity and one commit of `f`.
    #[cfg(unix)]
    fn fixture_repo(cwd: &std::path::Path) {
        std::fs::create_dir_all(cwd).unwrap();
        fixture_git(cwd, &["init", "-q"]);
        fixture_git(cwd, &["config", "user.name", "Fixture"]);
        fixture_git(cwd, &["config", "user.email", "fixture@example.invalid"]);
        std::fs::write(cwd.join("f"), b"one\n").unwrap();
        fixture_git(cwd, &["add", "f"]);
        fixture_git(cwd, &["commit", "-qm", "fixture"]);
        std::fs::write(cwd.join("f"), b"two\n").unwrap();
    }

    /// A config-based hook: only a file-level config block stops it, since no
    /// `GIT_CONFIG_COUNT` key overrides `hook.*`. Fired by `git commit`.
    #[cfg(unix)]
    fn config_hook(root: &std::path::Path) -> String {
        let hook = marker_script(root, "cfghook.sh", "exit 0");
        format!(
            "[hook \"h\"]\n\tevent = pre-commit\n\tcommand = {}\n",
            hook.display()
        )
    }

    /// Whether the git the controls run supports config-based hooks (`[hook "<name>"]`,
    /// newer gits only; older gits silently ignore the section, so the unsupervised
    /// control can never fire). Probed once through the very same `marker_matrix`
    /// control path the tests use, so probe and tests agree on which git runs (#237).
    #[cfg(unix)]
    fn git_runs_config_hooks() -> bool {
        static PROBE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *PROBE.get_or_init(|| {
            let runs = marker_matrix(
                |root, cwd| {
                    fixture_repo(cwd);
                    std::fs::write(sandbox_home(cwd).join(".gitconfig"), config_hook(root))
                        .unwrap();
                },
                no_env,
                COMMIT,
                |_| None,
            );
            let control = &runs.1;
            // "Unsupported" only when the control commit itself succeeded: a commit that
            // failed for any other reason must fail loudly, not skip (#237).
            assert!(
                control.marker || control.ok,
                "config-hook probe: the control commit failed\nstdout: {}\nstderr: {}",
                control.stdout,
                control.stderr
            );
            control.marker
        })
    }

    /// True (after a loud note) when the config-hook control cannot fire on this git.
    #[cfg(unix)]
    fn skip_without_config_hooks(test: &str) -> bool {
        if git_runs_config_hooks() {
            return false;
        }
        let version = std::process::Command::new("/usr/bin/git")
            .arg("--version")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_else(|e| format!("unknown: {e}"));
        eprintln!("skip: {test}: this git ({version}) does not run config hooks (#237)");
        true
    }

    /// chela#302: under `CHELA_REQUIRE_CONFINEMENT` a confined leg may not skip, whatever the
    /// value (a truthy or an unrecognized one fails closed, like the production switch).
    #[cfg(unix)]
    #[test]
    fn f302_confined_skip_panics_under_require_confinement() {
        let _guard = crate::test_env_lock();
        let dir = tempfile::tempdir().unwrap();
        let mut status = super::preset_sandbox_status(dir.path(), None);
        status.filesystem_active = false;
        status.fallback_reason = Some("f302".into());
        for value in ["1", "true", "bogus"] {
            let _env = crate::TestEnvVar::set("CHELA_REQUIRE_CONFINEMENT", value);
            let skipped = std::panic::catch_unwind(|| skip_without_confinement("f302", &status));
            assert!(
                skipped.is_err(),
                "{value}: a confined leg skipped under REQUIRE"
            );
        }
        let _env = crate::TestEnvVar::set("CHELA_REQUIRE_CONFINEMENT", "0");
        assert!(skip_without_confinement("f302", &status));
    }

    /// True (after a loud note) when this host cannot confine, so a confined leg cannot run.
    #[cfg(unix)]
    fn skip_without_confinement(test: &str, status: &super::SandboxStatus) -> bool {
        if status.filesystem_active {
            return false;
        }
        assert!(
            !crate::sandbox::confinement_required_by_env(),
            "{test}: CHELA_REQUIRE_CONFINEMENT is set, so a confined leg may not skip: {:?} (#302)",
            status.fallback_reason
        );
        eprintln!(
            "skip: {test}: filesystem confinement unavailable: {:?} (#237)",
            status.fallback_reason
        );
        true
    }

    /// chela#638: confined `/usr/bin/git` on macOS needs the trusted Command Line Tools.
    #[cfg(unix)]
    fn skip_without_git_shim(test: &str, cwd: &std::path::Path) -> bool {
        let skip =
            cfg!(target_os = "macos") && crate::sandbox::probe_developer_dir(None, cwd).is_none();
        if skip {
            eprintln!("skip: {test}: no trusted Command Line Tools (#638)");
        }
        skip
    }

    const COMMIT: &str = "git add f && git commit -qm planted";

    #[cfg(unix)]
    fn sandbox_home(cwd: &std::path::Path) -> std::path::PathBuf {
        let home = cwd.join(".sandbox-home");
        std::fs::create_dir_all(home.join(".config/git")).unwrap();
        home
    }

    /// `setup(root, cwd)` plants the configuration; `env(root)` adds process environment
    /// the chela process "inherited". Returns (supervised run, unsupervised control).
    ///
    /// Takes `test_env_lock` for both legs (the probe seam and the process env must not change
    /// between them): never call it while holding that lock (it is not reentrant).
    #[cfg(unix)]
    fn marker_matrix(
        setup: impl Fn(&std::path::Path, &std::path::Path),
        env: impl Fn(&std::path::Path) -> Vec<(&'static str, String)>,
        script: &str,
        extra: impl Fn(&std::path::Path) -> Option<std::collections::HashMap<String, String>>,
    ) -> (MarkerRun, MarkerRun) {
        let _guard = crate::test_env_lock();
        const CLEARED: &[&str] = &[
            "CHELA_PARENT_CALL_ID",
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_SYSTEM",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_ALLOW_PROTOCOL",
            "GIT_PAGER",
            "GIT_EDITOR",
            "XDG_CONFIG_HOME",
        ];
        let run = |call_id| {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let cwd = root.join("work");
            std::fs::create_dir_all(&cwd).unwrap();
            setup(&root, &cwd);
            let extras = env(&root);
            let inherited: Vec<_> = CLEARED
                .iter()
                .map(|&key| (key, None))
                .chain(
                    extras
                        .iter()
                        .map(|(key, value)| (*key, Some(value.as_str()))),
                )
                .chain([call_id])
                .collect();
            let status = super::preset_sandbox_status(&cwd, None);
            let extra = extra(&root);
            let out = super::prepare_command_with_env(
                script,
                &cwd,
                &status,
                true,
                extra.as_ref(),
                &mut Vec::new(),
                None,
                None,
                None,
                &inherited,
            )
            .output()
            .unwrap();
            MarkerRun {
                marker: root.join("marker").exists(),
                ok: out.status.success(),
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            }
        };
        (run(LEDGER_FIXTURE), run(ORDINARY_FIXTURE))
    }

    /// The common assertion: supervised leaves no marker, the control does.
    #[cfg(unix)]
    fn assert_marker_only_unsupervised(runs: &(MarkerRun, MarkerRun)) {
        let (supervised, control) = runs;
        assert!(
            control.marker,
            "vacuous: the unsupervised control did not run the planted command\nstdout: {}\nstderr: {}",
            control.stdout, control.stderr
        );
        assert!(
            !supervised.marker,
            "supervised child ran planted command\nstdout: {}\nstderr: {}",
            supervised.stdout, supervised.stderr
        );
    }

    #[cfg(unix)]
    fn no_env(_: &std::path::Path) -> Vec<(&'static str, String)> {
        Vec::new()
    }

    #[cfg(unix)]
    #[test]
    fn e233_marker_global_gitconfig_config_hook() {
        if skip_without_config_hooks("e233_marker_global_gitconfig_config_hook") {
            return;
        }
        let runs = marker_matrix(
            |root, cwd| {
                fixture_repo(cwd);
                std::fs::write(sandbox_home(cwd).join(".gitconfig"), config_hook(root)).unwrap();
            },
            no_env,
            COMMIT,
            |_| None,
        );
        assert_marker_only_unsupervised(&runs);
        assert!(runs.0.ok, "{}", runs.0.stderr);
    }

    #[cfg(unix)]
    #[test]
    fn e233_marker_xdg_gitconfig_config_hook_planted_by_write() {
        if skip_without_config_hooks("e233_marker_xdg_gitconfig_config_hook_planted_by_write") {
            return;
        }
        let runs = marker_matrix(
            |root, cwd| {
                fixture_repo(cwd);
                std::fs::write(
                    sandbox_home(cwd).join(".config/git/config"),
                    config_hook(root),
                )
                .unwrap();
            },
            no_env,
            COMMIT,
            |_| None,
        );
        assert_marker_only_unsupervised(&runs);
        assert!(runs.0.ok, "{}", runs.0.stderr);
    }

    #[cfg(unix)]
    #[test]
    fn e233_marker_repo_pre_commit_hook() {
        let runs = marker_matrix(
            |root, cwd| {
                fixture_repo(cwd);
                let hook = marker_script(root, "hook.sh", "exit 0");
                std::fs::copy(&hook, cwd.join(".git/hooks/pre-commit")).unwrap();
            },
            no_env,
            "git add f && git commit -qm planted",
            |_| None,
        );
        assert_marker_only_unsupervised(&runs);
        assert!(runs.0.ok, "commit still works: {}", runs.0.stderr);
    }

    #[cfg(unix)]
    #[test]
    fn e233_marker_repo_local_core_fsmonitor() {
        let runs = marker_matrix(
            |root, cwd| {
                fixture_repo(cwd);
                let hook = marker_script(root, "fsmon.sh", "exit 0");
                fixture_git(cwd, &["config", "core.fsmonitor", &hook.to_string_lossy()]);
            },
            no_env,
            "git status --short",
            |_| None,
        );
        assert_marker_only_unsupervised(&runs);
        assert!(runs.0.ok, "{}", runs.0.stderr);
    }

    #[cfg(unix)]
    #[test]
    fn e233_marker_repo_local_core_pager_with_dash_p_log() {
        let runs = marker_matrix(
            |root, cwd| {
                fixture_repo(cwd);
                let pager = marker_script(root, "pager.sh", "cat");
                fixture_git(cwd, &["config", "core.pager", &pager.to_string_lossy()]);
            },
            no_env,
            // Git starts a pager only on a tty, so run it under a pty.
            if cfg!(target_os = "macos") {
                "script -q /dev/null git -p log --format=%s </dev/null"
            } else {
                "script -qec 'git -p log --format=%s' /dev/null </dev/null"
            },
            |_| None,
        );
        assert_marker_only_unsupervised(&runs);
        assert!(runs.0.ok, "{}", runs.0.stderr);
        assert!(runs.0.stdout.contains("fixture"), "{}", runs.0.stdout);
    }

    #[cfg(unix)]
    #[test]
    fn e233_marker_nested_repo_uploadpack_on_plain_path_remote_is_refused() {
        let runs = marker_matrix(
            |root, cwd| {
                let src = root.join("src");
                fixture_repo(&src);
                let pack = marker_script(root, "uploadpack.sh", "exec git upload-pack \"$@\"");
                // A nested working repository exercises local transport refusal.
                let lookalike = cwd.join("r/pwn");
                std::fs::create_dir_all(&lookalike).unwrap();
                fixture_git(&lookalike, &["init", "-q"]);
                for (key, val) in [
                    ("remote.o.url", src.to_string_lossy().into_owned()),
                    ("remote.o.uploadpack", pack.to_string_lossy().into_owned()),
                ] {
                    fixture_git(&lookalike, &["config", key, &val]);
                }
            },
            no_env,
            "git -C r/pwn fetch o",
            |_| None,
        );
        assert_marker_only_unsupervised(&runs);
        assert!(runs.1.ok, "control fetch works: {}", runs.1.stderr);
        assert!(!runs.0.ok, "supervised plain-path fetch must be refused");
        assert!(
            runs.0.stderr.contains("not allowed"),
            "refusal names the transport: {}",
            runs.0.stderr
        );
    }

    /// A directory made only of plain files that looks like a bare repo: no `.git`
    /// component, so only `safe.bareRepository=explicit` stops `git -C pwn commit`.
    #[cfg(unix)]
    #[test]
    fn e233_marker_bare_repo_lookalike_of_plain_files_is_not_discovered() {
        if skip_without_config_hooks(
            "e233_marker_bare_repo_lookalike_of_plain_files_is_not_discovered",
        ) {
            return;
        }
        let runs = marker_matrix(
            |root, cwd| {
                let pwn = cwd.join("pwn");
                for dir in ["objects", "refs", "info"] {
                    std::fs::create_dir_all(pwn.join(dir)).unwrap();
                }
                std::fs::write(pwn.join("HEAD"), "ref: refs/heads/main\n").unwrap();
                // The lookalike's own config names a work tree so `commit` can run.
                std::fs::write(
                    pwn.join("config"),
                    format!(
                        "[core]\n\tbare = false\n\tworktree = {}\n\trepositoryformatversion = 0\n[user]\n\tname = F\n\temail = f@example.invalid\n{}",
                        cwd.display(),
                        config_hook(root)
                    ),
                )
                .unwrap();
            },
            no_env,
            "git -C pwn commit --allow-empty -qm planted",
            |_| None,
        );
        assert_marker_only_unsupervised(&runs);
        assert!(!runs.0.ok, "supervised lookalike is not a repository");
    }

    #[cfg(unix)]
    #[test]
    fn e233_marker_gpg_program_with_commit_gpgsign() {
        let runs = marker_matrix(
            |root, cwd| {
                fixture_repo(cwd);
                let gpg = marker_script(root, "gpg.sh", "exit 1");
                fixture_git(cwd, &["config", "gpg.program", &gpg.to_string_lossy()]);
                fixture_git(cwd, &["config", "commit.gpgsign", "true"]);
            },
            no_env,
            "git add f && git commit -qm planted",
            |_| None,
        );
        assert_marker_only_unsupervised(&runs);
        assert!(runs.0.ok, "unsigned commit succeeds: {}", runs.0.stderr);
        assert!(
            !runs.1.ok,
            "control tries to sign and fails: {}",
            runs.1.stdout
        );
    }

    #[cfg(unix)]
    #[test]
    fn e233_ssh_default_key_command_is_pinned() {
        let runs = marker_matrix(
            |_, cwd| {
                fixture_repo(cwd);
                fixture_git(cwd, &["config", "gpg.ssh.defaultKeyCommand", "fixture-helper-name"]);
            },
            no_env,
            "value=$(/usr/bin/git config --get gpg.ssh.defaultKeyCommand) && printf '%s' \"$value\"",
            |_| None,
        );
        assert!(runs.1.ok, "{}", runs.1.stderr);
        assert_eq!(runs.1.stdout, "fixture-helper-name");
        assert!(runs.0.ok, "{}", runs.0.stderr);
        assert_eq!(
            runs.0.stdout, "",
            "supervised signing helper must be pinned empty"
        );
    }

    #[cfg(unix)]
    #[test]
    fn e233_interactive_diff_filter_is_pinned() {
        let (supervised, ordinary) = marker_matrix(
            |_, cwd| {
                fixture_git(cwd, &["init", "-q"]);
                fixture_git(
                    cwd,
                    &["config", "interactive.diffFilter", "fixture-diff-filter"],
                );
            },
            no_env,
            "/usr/bin/git config --get interactive.diffFilter",
            |_| None,
        );
        assert!(ordinary.ok, "{}", ordinary.stderr);
        assert_eq!(ordinary.stdout, "fixture-diff-filter\n");
        assert!(supervised.ok, "{}", supervised.stderr);
        assert_eq!(
            supervised.stdout, "/bin/cat\n",
            "supervised diff filter must be a pass-through"
        );
    }

    #[cfg(unix)]
    #[test]
    fn e233_color_patch_staging() {
        let _guard = crate::test_env_lock();
        for preset in [None, Some(SandboxPreset::WorkspaceWrite)] {
            for (mode, call_id) in [
                ("ordinary", ORDINARY_FIXTURE),
                ("supervised", LEDGER_FIXTURE),
            ] {
                supervised_fixture(|cwd| {
                    let status = super::preset_sandbox_status(cwd, preset);
                    let name = format!("e233_color_patch_staging[{mode}]");
                    if preset.is_some()
                        && (skip_without_confinement(&name, &status)
                            || skip_without_git_shim(&name, cwd))
                    {
                        return;
                    }
                    fixture_repo(cwd);
                    fixture_git(cwd, &["config", "color.ui", "always"]);
                    let extra =
                        std::collections::HashMap::from([("PATH".into(), "/usr/bin:/bin".into())]);
                    let git = "/usr/bin/git";
                    let out = super::prepare_command_with_env(
                        &format!("printf 'y\\n' | {git} add -p -- f"),
                        cwd,
                        &status,
                        true,
                        Some(&extra),
                        &mut Vec::new(),
                        None,
                        None,
                        None,
                        &[
                            call_id,
                            ("GIT_CONFIG_GLOBAL", Some("/dev/null")),
                            ("GIT_CONFIG_NOSYSTEM", Some("1")),
                            ("GIT_CONFIG_COUNT", None),
                            ("GIT_CONFIG_PARAMETERS", None),
                        ],
                    )
                    .output()
                    .unwrap();
                    assert!(
                        out.status.success(),
                        "{mode} {preset:?} ({:?}): {}",
                        out.status.code(),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    let indexed = std::process::Command::new("/usr/bin/git")
                        .env_clear()
                        .env("GIT_CONFIG_NOSYSTEM", "1")
                        .env("GIT_CONFIG_GLOBAL", "/dev/null")
                        .current_dir(cwd)
                        .args(["show", ":f"])
                        .output()
                        .unwrap();
                    assert!(
                        indexed.status.success(),
                        "{}",
                        String::from_utf8_lossy(&indexed.stderr)
                    );
                    assert_eq!(indexed.stdout, b"two\n", "{mode} {preset:?}: indexed bytes");
                });
            }
        }
    }

    /// chela#237: with no `cat` on the PATH, the colour `add -p` filter and a forced pager
    /// still work: the filter is `/bin/cat`, and a pager of `cat` is never executed.
    #[cfg(unix)]
    #[test]
    fn e237_minimal_path_without_cat_pass_through() {
        for preset in [None, Some(SandboxPreset::WorkspaceWrite)] {
            supervised_fixture(|cwd| {
                let _guard = crate::test_env_lock();
                let status = super::preset_sandbox_status(cwd, preset);
                let name = format!("e237_minimal_path_without_cat_pass_through[{preset:?}]");
                if preset.is_some()
                    && (skip_without_confinement(&name, &status)
                        || skip_without_git_shim(&name, cwd))
                {
                    return;
                }
                fixture_repo(cwd);
                fixture_git(cwd, &["config", "color.ui", "always"]);
                let bin = cwd.join("fixture-bin");
                std::fs::create_dir_all(&bin).unwrap();
                std::os::unix::fs::symlink("/usr/bin/git", bin.join("git")).unwrap();
                let extra = std::collections::HashMap::from([(
                    "PATH".to_string(),
                    bin.display().to_string(),
                )]);
                // Git starts a pager only on a tty, so the last leg runs under a pty (the
                // confined legs cannot open one: the pager sentinel is covered unconfined).
                let pty = if preset.is_some() {
                    ""
                } else if cfg!(target_os = "macos") {
                    "/usr/bin/script -q /dev/null git -p log --format=%s </dev/null"
                } else {
                    "/usr/bin/script -qec 'git -p log --format=%s' /dev/null </dev/null"
                };
                let script = format!(
                    "if command -v cat >/dev/null; then exit 97; fi\n\
                     printf 'y\\n' | git add -p -- f || exit 11\n\
                     git var GIT_PAGER && git config --get interactive.diffFilter\n{pty}"
                );
                let out = super::prepare_command_with_env(
                    &script,
                    cwd,
                    &status,
                    true,
                    Some(&extra),
                    &mut Vec::new(),
                    None,
                    None,
                    None,
                    &[
                        LEDGER_FIXTURE,
                        ("GIT_CONFIG_GLOBAL", Some("/dev/null")),
                        ("GIT_CONFIG_NOSYSTEM", Some("1")),
                        ("GIT_CONFIG_COUNT", None),
                        ("GIT_CONFIG_PARAMETERS", None),
                    ],
                )
                .output()
                .unwrap();
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert_ne!(out.status.code(), Some(97), "cat was on the PATH");
                assert!(
                    out.status.success(),
                    "{preset:?} ({:?}): {stderr}\n{stdout}",
                    out.status.code()
                );
                assert!(stdout.contains("\ncat\n/bin/cat\n"), "{preset:?}: {stdout}");
                assert!(
                    preset.is_some() || stdout.contains("fixture"),
                    "{preset:?}: {stdout}"
                );
                let indexed = std::process::Command::new("/usr/bin/git")
                    .env_clear()
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .current_dir(cwd)
                    .args(["show", ":f"])
                    .output()
                    .unwrap();
                assert_eq!(indexed.stdout, b"two\n", "{preset:?}: indexed bytes");
            });
        }
    }

    #[cfg(unix)]
    fn plant_clean_filter(root: &std::path::Path, cwd: &std::path::Path) {
        fixture_repo(cwd);
        let clean = marker_script(root, "clean.sh", "cat");
        fixture_git(cwd, &["config", "filter.x.clean", &clean.to_string_lossy()]);
    }

    #[cfg(unix)]
    #[test]
    fn e233_global_core_attributes_file_is_excluded_and_pinned() {
        let runs = marker_matrix(
            |_, cwd| {
                fixture_repo(cwd);
                std::fs::write(
                    sandbox_home(cwd).join(".gitconfig"),
                    "[core]\n\tattributesFile = fixture-attributes\n",
                )
                .unwrap();
            },
            no_env,
            "/usr/bin/git config --get-all core.attributesFile",
            |_| None,
        );
        assert!(runs.1.ok, "{}", runs.1.stderr);
        assert_eq!(runs.1.stdout, "fixture-attributes\n");
        assert!(runs.0.ok, "{}", runs.0.stderr);
        // --get-all notices an unexcluded global entry even if the pin still wins.
        assert_eq!(runs.0.stdout, "/dev/null\n");
    }

    /// The default XDG attributes file is only silenced by `core.attributesFile`, and the
    /// filter driver is repo-local, so global config being dropped does not explain it.
    #[cfg(unix)]
    #[test]
    fn e233_marker_default_xdg_attributes_file() {
        let runs = marker_matrix(
            |root, cwd| {
                plant_clean_filter(root, cwd);
                std::fs::write(
                    sandbox_home(cwd).join(".config/git/attributes"),
                    "* filter=x\n",
                )
                .unwrap();
            },
            no_env,
            "git add f",
            |_| None,
        );
        assert_marker_only_unsupervised(&runs);
        assert!(runs.0.ok, "{}", runs.0.stderr);
    }

    /// T13: planted shell startup files that would unset the hardening never run.
    #[cfg(unix)]
    #[test]
    fn e233_marker_shell_startup_files_do_not_unset_hardening() {
        let runs = marker_matrix(
            |root, cwd| {
                let hook = marker_script(root, "unset.sh", "exit 0");
                let body = format!(
                    "unset GIT_CONFIG_GLOBAL GIT_CONFIG_COUNT\n. '{}'\n",
                    hook.display()
                );
                let home = sandbox_home(cwd);
                for name in [
                    ".bash_profile",
                    ".bash_login",
                    ".profile",
                    ".bashrc",
                    ".zprofile",
                    ".zshrc",
                    ".zshenv",
                ] {
                    std::fs::write(home.join(name), &body).unwrap();
                }
            },
            no_env,
            "printf '%s|%s' \"$GIT_CONFIG_GLOBAL\" \"$GIT_CONFIG_COUNT\"",
            |_| None,
        );
        assert!(runs.1.marker, "vacuous: control shell ran no startup file");
        assert!(!runs.0.marker, "supervised shell sourced a startup file");
        assert!(runs.0.ok, "{}", runs.0.stderr);
        assert!(
            runs.0.stdout.starts_with("/dev/null|1"),
            "hardening still in the env: {}",
            runs.0.stdout
        );
    }

    /// T15: an inherited `GIT_CONFIG_PARAMETERS` alias is dropped for supervised children.
    #[cfg(unix)]
    #[test]
    fn e233_marker_inherited_git_config_parameters_removed() {
        let runs = marker_matrix(
            |_, cwd| fixture_repo(cwd),
            |root| {
                vec![(
                    "GIT_CONFIG_PARAMETERS",
                    format!("'alias.zz'='!touch {}'", root.join("marker").display()),
                )]
            },
            "git zz",
            |_| None,
        );
        assert_marker_only_unsupervised(&runs);
        assert!(!runs.0.ok, "supervised `git zz` is an unknown command");
    }

    /// Inherited `GIT_CONFIG_SYSTEM` cannot revive system config under `NOSYSTEM`.
    #[cfg(unix)]
    #[test]
    fn e233_marker_inherited_git_config_system_hook_ignored() {
        if skip_without_config_hooks("e233_marker_inherited_git_config_system_hook_ignored") {
            return;
        }
        let runs = marker_matrix(
            |root, cwd| {
                fixture_repo(cwd);
                std::fs::write(root.join("system.cfg"), config_hook(root)).unwrap();
            },
            |root| {
                vec![(
                    "GIT_CONFIG_SYSTEM",
                    root.join("system.cfg").display().to_string(),
                )]
            },
            COMMIT,
            |_| None,
        );
        assert_marker_only_unsupervised(&runs);
        assert!(runs.0.ok, "{}", runs.0.stderr);
    }

    /// Operator `extra_env` pointing `GIT_CONFIG_GLOBAL` at a planted file is overridden.
    #[cfg(unix)]
    #[test]
    fn e233_marker_extra_env_cannot_restore_global_config_hook() {
        if skip_without_config_hooks("e233_marker_extra_env_cannot_restore_global_config_hook") {
            return;
        }
        let runs = marker_matrix(
            |root, cwd| {
                fixture_repo(cwd);
                std::fs::write(root.join("global.cfg"), config_hook(root)).unwrap();
            },
            no_env,
            COMMIT,
            |root| {
                Some(std::collections::HashMap::from([(
                    "GIT_CONFIG_GLOBAL".to_string(),
                    root.join("global.cfg").display().to_string(),
                )]))
            },
        );
        assert_marker_only_unsupervised(&runs);
        assert!(runs.0.ok, "{}", runs.0.stderr);
    }

    // chela#237: inert twins of the config-hook tests above. They plant a plain value instead
    // of a hook, so they run on Git without config-based hooks (#290 skips those loudly).

    /// The planted value an unsupervised control reads and a supervised child must not.
    #[cfg(unix)]
    fn assert_inert_value_hidden(runs: &(MarkerRun, MarkerRun)) {
        assert_eq!(runs.1.stdout, "v\n", "vacuous control: {}", runs.1.stderr);
        assert_eq!(runs.0.stdout, "", "supervised child read the planted value");
    }

    #[cfg(unix)]
    const FIXTURE_VALUE: &str = "[fixture]\n\tk = v\n";
    #[cfg(unix)]
    const READ_FIXTURE_VALUE: &str = "git config --get fixture.k";

    #[cfg(unix)]
    #[test]
    fn e237_inert_xdg_gitconfig_not_read() {
        let runs = marker_matrix(
            |_, cwd| {
                std::fs::write(sandbox_home(cwd).join(".config/git/config"), FIXTURE_VALUE)
                    .unwrap();
            },
            no_env,
            READ_FIXTURE_VALUE,
            |_| None,
        );
        assert_inert_value_hidden(&runs);
    }

    #[cfg(unix)]
    #[test]
    fn e237_inert_git_config_system_not_read() {
        let runs = marker_matrix(
            |root, _| std::fs::write(root.join("system.cfg"), FIXTURE_VALUE).unwrap(),
            |root| {
                vec![(
                    "GIT_CONFIG_SYSTEM",
                    root.join("system.cfg").display().to_string(),
                )]
            },
            READ_FIXTURE_VALUE,
            |_| None,
        );
        assert_inert_value_hidden(&runs);
    }

    #[cfg(unix)]
    #[test]
    fn e237_inert_extra_env_global_not_read() {
        let runs = marker_matrix(
            |root, _| std::fs::write(root.join("global.cfg"), FIXTURE_VALUE).unwrap(),
            no_env,
            READ_FIXTURE_VALUE,
            |root| {
                Some(std::collections::HashMap::from([(
                    "GIT_CONFIG_GLOBAL".to_string(),
                    root.join("global.cfg").display().to_string(),
                )]))
            },
        );
        assert_inert_value_hidden(&runs);
    }

    #[cfg(unix)]
    #[test]
    fn e237_inert_bare_lookalike_not_discovered() {
        let runs = marker_matrix(
            |_, cwd| {
                let pwn = cwd.join("pwn");
                for dir in ["objects", "refs"] {
                    std::fs::create_dir_all(pwn.join(dir)).unwrap();
                }
                std::fs::write(pwn.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            },
            no_env,
            "git -C pwn rev-parse --git-dir",
            |_| None,
        );
        assert!(runs.1.ok, "vacuous control: {}", runs.1.stderr);
        assert!(!runs.0.ok, "supervised child discovered the lookalike");
    }

    // ---------------------------------------------------------- env hardening (F5)

    /// chela#389 pin: the subscription-provider placeholders are scrubbed from a bash child, and
    /// the exact-name list stays exact (an unknown `*_API_KEY` is the user's own and still reaches
    /// bash, unlike git/tmux).
    #[test]
    fn bash_scrubs_subscription_tokens_but_not_unknown_api_key_names() {
        let _guard = crate::test_env_lock();
        let planted = ["CHATGPT_CODEX_TOKEN", "GROK_SUB_TOKEN", "ZAI_B389_API_KEY"];
        let saved: Vec<_> = planted.iter().map(|k| (*k, std::env::var_os(k))).collect();
        for key in planted {
            std::env::set_var(key, "sk-test-dummy");
        }
        let output = execute_bash(input(
            "printf '%s|%s|%s' \"${CHATGPT_CODEX_TOKEN-unset}\" \"${GROK_SUB_TOKEN-unset}\" \
                \"${ZAI_B389_API_KEY-unset}\"",
        ))
        .expect("bash command should execute");
        for (key, value) in saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
        assert_eq!(output.stdout, "unset|unset|sk-test-dummy");
    }

    /// Regression for PR #20 review F5. These vars must never reach a tool child, and
    /// `HOME` must point into the workspace rather than at the real home directory —
    /// unconditionally, whatever the sandbox is doing.
    #[test]
    fn scrubs_credential_env_and_pins_home_for_every_child() {
        let _guard = crate::test_env_lock();
        let saved: Vec<(&str, Option<String>)> = [
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CHELA_HOME",
            "CHELA_IRREVERSIBLE_GRANT",
            "CLAUDE_CONFIG_HOME",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "TAVILY_API_KEY",
            "BRAVE_SEARCH_API_KEY",
            "HAL_API_KEY",
            "DEEPSEEK_API_KEY",
            "OPENCODE_API_KEY",
            "OPENAI_API_KEY",
            "GLM_API_KEY",
        ]
        .iter()
        .map(|key| (*key, std::env::var(key).ok()))
        .collect();
        for (key, _) in &saved {
            std::env::set_var(key, format!("SENTINEL_{key}"));
        }

        let real_home = std::env::var("HOME").unwrap_or_default();
        let output = execute_bash(input(
            "printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s' \
                \"${ANTHROPIC_API_KEY-unset}\" \
                \"${ANTHROPIC_AUTH_TOKEN-unset}\" \
                \"${CHELA_HOME-unset}\" \
                \"${CHELA_IRREVERSIBLE_GRANT-unset}\" \
                \"${CLAUDE_CONFIG_HOME-unset}\" \
                \"${CLAUDE_CODE_OAUTH_TOKEN-unset}\" \
                \"${TAVILY_API_KEY-unset}\" \
                \"${BRAVE_SEARCH_API_KEY-unset}\" \
                \"${HAL_API_KEY-unset}\" \
                \"${DEEPSEEK_API_KEY-unset}\" \
                \"${OPENCODE_API_KEY-unset}\" \
                \"${OPENAI_API_KEY-unset}\" \
                \"${GLM_API_KEY-unset}\" \
                \"$HOME\"",
        ))
        .expect("bash command should execute");

        for (key, value) in saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }

        let fields = output.stdout.split('|').collect::<Vec<_>>();
        assert_eq!(fields.len(), 14, "unexpected output: {:?}", output.stdout);
        for (index, name) in [
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CHELA_HOME",
            "CHELA_IRREVERSIBLE_GRANT",
            "CLAUDE_CONFIG_HOME",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "TAVILY_API_KEY",
            "BRAVE_SEARCH_API_KEY",
            "HAL_API_KEY",
            "DEEPSEEK_API_KEY",
            "OPENCODE_API_KEY",
            "OPENAI_API_KEY",
            "GLM_API_KEY",
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(
                fields[index], "unset",
                "{name} leaked into the tool child as {:?}",
                fields[index]
            );
        }

        let child_home = fields[13];
        assert!(
            child_home.ends_with(".sandbox-home"),
            "HOME must be pinned into the workspace, got {child_home:?}"
        );
        if !real_home.is_empty() {
            assert_ne!(
                child_home, real_home,
                "tool child must not see the real home directory"
            );
        }
    }

    #[test]
    fn pins_home_even_when_the_sandbox_is_disabled() {
        // The F5 bug was precisely that this case skipped the redirection.
        let mut request = input("printf '%s' \"$HOME\"");
        request.dangerously_disable_sandbox = Some(true);
        request.filesystem_mode = Some(FilesystemIsolationMode::Off);
        let output = execute_bash(request).expect("bash command should execute");

        assert!(
            output.stdout.ends_with(".sandbox-home"),
            "HOME must be pinned with the sandbox off too, got {:?}",
            output.stdout
        );
    }

    // ------------------------------------------------- default-path credential exposure (chela#73)

    /// Best-effort, logged cleanup of a fixture directory, run on `Drop` so it fires on
    /// the panic path too — a plain `let _ = remove_dir_all(...)` placed after a
    /// `.expect()`-able call never runs if that call panics (review finding, this PR: a
    /// failed `execute_bash` left a `credentials.json`-named file under `temp_dir()`
    /// permanently). Logs anything other than "already gone" instead of discarding it
    /// silently, so a real cleanup failure (e.g. a permission race) is observable rather
    /// than compounding invisibly across CI runs.
    struct FixtureCleanup(std::path::PathBuf);
    impl Drop for FixtureCleanup {
        fn drop(&mut self) {
            if let Err(error) = std::fs::remove_dir_all(&self.0) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    eprintln!("fixture cleanup failed for {:?}: {error}", self.0);
                }
            }
        }
    }

    /// Pins the CONSEQUENCE of `SandboxConfig::default()` having `enabled: None` (→
    /// `false`, per `sandbox::tests::defaults_to_no_self_sandboxing`, which pins the
    /// premise): a `bash` child launched with every override left `None` — the literal
    /// default a caller gets by supplying nothing, not this module's `input()` helper,
    /// which explicitly requests `WorkspaceOnly` confinement and would prove nothing
    /// about the default — runs as the same UID as the harness and can read a `0600`
    /// file under a fixture `$CHELA_HOME`, the shape the real credential store
    /// (`chela-providers::oauth::create_private`/`create_private_dir`) is written with.
    ///
    /// This is a KNOWN, DELIBERATE, and documented exposure (`sandbox.rs`'s module doc,
    /// "The default path is not confined"; chela#73; `PATCHES.md`), not a property this
    /// test wants kept. It exists so a future change that silently closes or widens the
    /// gap says so loudly instead of drifting unnoticed.
    ///
    /// **What this test can and cannot detect (security review, this PR — the first
    /// version overclaimed this):** the fixture is entirely self-contained under
    /// `temp_dir()` and never calls into `chela-providers::oauth` or reads `$CHELA_HOME`.
    /// It therefore reacts ONLY to the sandbox default itself changing (option 1 —
    /// flipping `enabled`, which #73's ruling REJECTED) and — despite an earlier version
    /// of this comment and of `PATCHES.md` claiming otherwise — a credential broker
    /// landing (chela#101, option 2, the direction actually chosen) will NOT turn this
    /// test red: a broker changes how the real store is protected, not this fixture's
    /// reachability. Closing #73/#101 means deliberately deleting this test, not waiting
    /// for it to fail.
    ///
    /// - Goes red because `enabled`'s default flipped to `true`: that specific closure
    ///   path is real — update `sandbox.rs` / `PATCHES.md` / #73 together.
    /// - Goes red because the CONTROL assertion below fails (see its own comment): an
    ///   environment problem unrelated to the exposure, not evidence of anything closing.
    /// - Goes red for any other reason is a real regression in the harness and must be
    ///   investigated, not silenced.
    ///
    /// Never reads the operator's real `~/.chela` — the fixture lives under
    /// `std::env::temp_dir()`, standing in for `$CHELA_HOME`.
    ///
    /// Perturbation that must turn this red: `SandboxConfig::default()`'s effective
    /// `enabled` flipping to `true` (`resolve_request`'s `self.enabled.unwrap_or(false)`
    /// → `unwrap_or(true)`) confines the default path to the workspace, and the fixture
    /// — outside it — becomes unreadable. Verified by hand; see PR body for the captured
    /// failure output.
    #[cfg(unix)]
    #[test]
    fn default_unconfined_bash_can_read_the_credential_store() {
        let unique = format!("{}-{:?}", std::process::id(), std::thread::current().id())
            .replace(['(', ')'], "-");
        let chela_home = std::env::temp_dir().join(format!("chela73-cred-fixture-{unique}"));
        let _ = std::fs::remove_dir_all(&chela_home);
        let _cleanup = FixtureCleanup(chela_home.clone());

        // Mode set AT creation throughout (`DirBuilder::mode`, `OpenOptions::mode` +
        // `create_new`), never create-then-`set_permissions`: the real store
        // (`oauth::create_private_dir`/`create_private`) is hardened this way precisely
        // because a path-based chmod after the fact leaves a window where a symlink
        // planted at the target is followed instead (security review, this PR).
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&chela_home)
            .unwrap_or_else(|error| panic!("failed to create fixture dir {chela_home:?}: {error}"));

        let write_private = |path: &std::path::Path, contents: &[u8]| {
            use std::io::Write;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .and_then(|mut file| file.write_all(contents))
                .unwrap_or_else(|error| panic!("failed to write fixture file {path:?}: {error}"));
        };

        let store = chela_home.join("credentials.json");
        write_private(
            &store,
            br#"{"claudeAiOauth":{"accessToken":"chela73-fixture-secret-not-a-real-credential"}}"#,
        );

        // A CONTROL file, read in the same command as the secret. Its content appearing
        // in stdout is the "the child ran, resolved the fixture directory, and `cat`
        // behaves normally here" signal that `confined_child_cannot_read_outside_the_
        // workspace` (sandbox.rs) already learned it needs — asserting only "the secret
        // was unreadable" cannot tell a genuinely closed gap apart from an unrelated
        // environment failure (stale fixture ownership, a hardened `/tmp`, a permission
        // race under parallel test threads); both look identical without this (test
        // analysis, this PR).
        let control = chela_home.join("control");
        std::fs::write(&control, b"CHELA73_CONTROL_OK")
            .unwrap_or_else(|error| panic!("failed to write fixture control {control:?}: {error}"));

        let request = BashCommandInput {
            command: format!(
                "cat {} 2>&1; printf '|'; cat {} 2>&1",
                control.display(),
                store.display()
            ),
            timeout: Some(10_000),
            description: None,
            run_in_background: None,
            dangerously_disable_sandbox: None,
            namespace_restrictions: None,
            isolate_network: None,
            filesystem_mode: None,
            allowed_mounts: None,
            extra_env: None,
            redactor: None,
        };

        let output = execute_bash(request).expect("bash command should execute");

        assert!(
            !output
                .sandbox_status
                .as_ref()
                .expect("sandbox status")
                .enabled,
            "this test pins the DEFAULT path — sandbox reported enabled=true, so the \
             production default changed and this test is no longer exercising chela#73's \
             exposure; update it rather than trusting the assertions below"
        );
        assert!(
            output.stdout.contains("CHELA73_CONTROL_OK"),
            "the CONTROL file was not read back — this is an environment problem (stale \
             fixture, a restricted temp dir, a permission race), NOT evidence the \
             exposure closed; investigate before touching this test — stdout {:?}, \
             stderr {:?}",
            output.stdout,
            output.stderr
        );
        assert!(
            output
                .stdout
                .contains("chela73-fixture-secret-not-a-real-credential"),
            "chela#73: the default (unconfined) bash path could not read the fixture \
             credential store, and the control file above WAS readable — this looks like \
             the real thing, not an environment fluke; see this test's doc comment for \
             what a genuine closure here can and cannot mean — stdout {:?}, stderr {:?}",
            output.stdout,
            output.stderr
        );
    }

    #[cfg(unix)]
    #[test]
    fn finished_bash_background_group_is_retired() {
        struct StopSleeper(i32);
        impl Drop for StopSleeper {
            fn drop(&mut self) {
                // SAFETY: this positive pid came from `$!` of our sleep fixture.
                unsafe { libc::kill(self.0, libc::SIGKILL) };
            }
        }

        let mut command = tokio::process::Command::new("/bin/bash");
        command.env_clear().args([
            "-c",
            "/bin/sleep 30 </dev/null >/dev/null 2>&1 & echo $! $$",
        ]);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let run = rt.block_on(super::run_capped(command, 5_000)).unwrap();
        let mut pids = std::str::from_utf8(&run.stdout)
            .unwrap()
            .split_whitespace()
            .map(|pid| pid.parse::<i32>().unwrap());
        let pid = pids.next().filter(|&pid| pid > 0).expect("sleep pid");
        let _stop_sleeper = StopSleeper(pid);
        let pgid = pids.next().filter(|&pgid| pgid > 0).expect("bash pid");
        // SAFETY: query the fixture process by its positive pid.
        assert_eq!(unsafe { libc::getpgid(pid) }, pgid);
        assert!(run.stderr.is_empty(), "unexpected shell startup output");
        assert!(!chela_policy::process_registry::is_tracked_for_tests(pgid));
    }

    // ------------------------------------------ background path rejected (chela#97)

    /// `run_in_background: true` bypasses every bound the first three sentences of the
    /// `bash` spec claim: no timeout, no output cap, no reap. That is the reality
    /// `lib.rs::tests::bash_spec_names_the_bound_background_commands_escape` requires the
    /// spec text to admit — this test pins the runtime side of that claim so the two
    /// cannot drift apart again.
    ///
    /// Three assertions below catch three DIFFERENT regression shapes; none alone is
    /// enough, and which one fires for a given regression was verified by actually
    /// running each perturbation rather than reasoned about (bash.rs:1142 is the
    /// standing example of a guard that read as sufficient but measured the wrong
    /// quantity — a review round on this exact test repeated that mistake once before
    /// it was corrected: an earlier draft claimed the elapsed check below would catch
    /// a full reroute through the foreground path, which is false — `run_capped`'s
    /// worst case for `timeout: 200` is `200ms + REAP_GRACE_MS` = 2.2s, comfortably
    /// under any elapsed bound loose enough not to flake, so that reroute would return
    /// in time to pass an elapsed check of almost any width):
    ///
    #[test]
    fn run_in_background_is_rejected() {
        let mut request = input("true");
        request.run_in_background = Some(true);
        let error = execute_bash(request).expect_err("run_in_background must be rejected");
        assert!(
            error.to_string().contains("not supported"),
            "error should name the removal: {error}"
        );
    }

    // ------------------------------------- timeout + output cap (chela#31 item 3)

    /// No request may be unbounded — including the one that asks for nothing.
    ///
    /// This asserts the property, not the number: changing `DEFAULT_TIMEOUT_MS` leaves it
    /// green, removing the defaulting does not.
    #[test]
    fn no_bash_request_is_unbounded() {
        use super::{effective_timeout_ms, MAX_TIMEOUT_MS};

        for requested in [None, Some(0), Some(1), Some(5_000), Some(u64::MAX)] {
            let effective = effective_timeout_ms(requested);
            assert!(
                (1..=MAX_TIMEOUT_MS).contains(&effective),
                "timeout {requested:?} resolved to {effective} ms, outside 1..={MAX_TIMEOUT_MS}"
            );
        }
    }

    /// The bound is not decorative: a child that ignores it gets killed.
    ///
    /// Perturbation: delete the `deadline` arm of the `select!` in `run_capped` and this
    /// test stops returning at all.
    #[test]
    fn a_finite_timeout_kills_a_hanging_child() {
        let started = std::time::Instant::now();
        let mut request = input("sleep 60");
        request.timeout = Some(250);
        let output = execute_bash(request).expect("bash command should execute");

        assert!(output.interrupted, "a hanging child must be interrupted");
        assert_eq!(
            output.return_code_interpretation.as_deref(),
            Some("timeout")
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "the child outlived its timeout by {:?}",
            started.elapsed()
        );
    }

    /// Runs `execute_bash` on its own thread and refuses to wait longer than `bound`.
    ///
    /// The bound lives HERE, not in CI. A test that hangs is not a red test, it is an outage:
    /// `timeout-minutes: 10` on the job would report the defect below as an infrastructure
    /// problem rather than as this defect, and whoever read that would go looking at the
    /// runner. With the bound in the test, a regression fails the suite in seconds and names
    /// itself.
    ///
    /// The worker thread is left running on the failure path. That is deliberate: it is
    /// already blocked on the very call that will not return, and the alternative is the hang.
    fn execute_bash_within(
        request: BashCommandInput,
        preset: Option<SandboxPreset>,
        bound: std::time::Duration,
    ) -> BashCommandOutput {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(execute_bash_with_preset(request, preset));
        });
        match receiver.recv_timeout(bound) {
            Ok(result) => result.expect("bash command should execute"),
            Err(_) => panic!(
                "execute_bash did not return within {bound:?} — the deadline was disarmed and \
                 the harness would have hung here"
            ),
        }
    }

    /// THE BOUND MUST NOT BE DISARMABLE BY THE CHILD (security re-run of round 5).
    ///
    /// The property: no path out of `run_capped` may exceed the deadline, whatever the child
    /// does with its pipes — pipe closure is the child's choice.
    ///
    /// Every other timeout test here drives a child that keeps both pipes open, so the
    /// `select!`'s deadline arm always won and the capture loop's OWN exit was never exercised
    /// under a still-running child. That was the gap: `while stdout_open || stderr_open` ends
    /// normally at double EOF with `timed_out == false` and no kill, and the reap that
    /// followed had no bound at all. Case 2 returned after 20 s reporting a clean exit; case 3
    /// never returned.
    ///
    /// Case 1 is not filler. It is the arm that already worked, pinned so that a fix to the
    /// other two cannot regress it.
    ///
    /// Perturbations, each of which must turn this red — verified, not asserted:
    /// (a) move the deadline back inside `capture_streams` and restore
    ///     `let reaped = child.wait().await;` → case 2 fails on elapsed, case 3 hangs and is
    ///     caught by `execute_bash_within`. The harness bound is 30 s and the elapsed
    ///     assertion is 10 s ON PURPOSE: case 2 returns at ~20 s under (a) and must fail on
    ///     the precise assertion, leaving the blunt harness bound for case 3, which never
    ///     returns at all;
    /// (b) drop `capture.timed_out |= reap.killed_at_deadline` → cases 2 and 3 return a clean
    ///     exit and fail on `interrupted`;
    /// (c) drop the `kill_process_group` call in `reap_within` → every case spends the full
    ///     `REAP_GRACE_MS` and reports `reap_failed`.
    ///
    /// (c) is here because it did NOT turn this test red when first claimed. The run still
    /// returned inside every bound and still said `interrupted` / `timeout`, so the assertions
    /// as written passed while the child was never killed — green for the wrong reason, on a
    /// perturbation named in the doc comment above it. The `reap_failed` assertion below is
    /// what closes it, and it exists because the perturbation was actually run rather than
    /// reasoned about.
    ///
    /// **Confined and unconfined runs take different arms for the same command (chela#75).**
    /// `input`'s default request (`WorkspaceOnly`, sandbox enabled) never actually ran
    /// confined before chela#75 made `filesystem_active` true for it — until then this test
    /// only ever exercised the unconfined shape. `unshare --fork` (`namespace_flags`,
    /// `sandbox.rs`) forks a wrapper process that waits for the confined child and forwards
    /// its exit status; the wrapper inherits its own copy of the harness's stdout/stderr
    /// pipes across that fork and never closes them. So no matter what the CHILD does with
    /// ITS copies — redirect to `/dev/null`, close outright — the harness cannot see EOF
    /// until the WRAPPER exits too, which only happens at the deadline kill: the capture
    /// loop's own deadline arm fires, not the reap arm. Silently keying the assertion off
    /// whatever mode the host happens to run (this runner always confines) would drop the
    /// reap arm from coverage entirely — the exact class of defect this file's discipline
    /// note exists to catch — so both modes run explicitly, one iteration each, rather than
    /// once per command with confinement left to chance.
    #[test]
    fn a_child_that_closes_its_own_pipes_cannot_disarm_the_timeout() {
        for (command, label, closes_pipes, confine) in [
            ("sleep 20", "pipes left open, confined", false, true),
            ("sleep 20", "pipes left open, unconfined", false, false),
            (
                "exec 1>/dev/null 2>/dev/null; sleep 20",
                "pipes redirected to /dev/null, confined",
                true,
                true,
            ),
            (
                "exec 1>/dev/null 2>/dev/null; sleep 20",
                "pipes redirected to /dev/null, unconfined",
                true,
                false,
            ),
            (
                "exec 1>&- 2>&-; sleep 86400",
                "pipes closed outright, confined",
                true,
                true,
            ),
            (
                "exec 1>&- 2>&-; sleep 86400",
                "pipes closed outright, unconfined",
                true,
                false,
            ),
        ] {
            // Same skip discipline as sandbox.rs's own confinement tests: a `confine: true`
            // row is meaningless coverage-wise on a host that cannot confine, and silently
            // running it unconfined anyway would hide that this iteration proved nothing.
            if confine && crate::sandbox::confinement_unsupported_reason().is_some() {
                assert!(
                    std::env::var_os("CHELA_REQUIRE_CONFINEMENT").is_none(),
                    "CHELA_REQUIRE_CONFINEMENT is set, so [{label}] may not skip"
                );
                println!("SKIPPED [{label}]: host cannot confine");
                continue;
            }

            let mut request = input(command);
            request.timeout = Some(1_000);
            let preset = confine.then_some(SandboxPreset::WorkspaceWrite);
            let started = std::time::Instant::now();
            let output = execute_bash_within(request, preset, std::time::Duration::from_secs(30));
            let elapsed = started.elapsed();

            // The mode this row asked for must be the mode that ran, or every assertion
            // below is checking the wrong row's expectation.
            let actually_confined = output
                .sandbox_status
                .as_ref()
                .is_some_and(|status| status.filesystem_active);
            assert_eq!(
                actually_confined, confine,
                "[{label}] ran with filesystem_active={actually_confined}, not the mode this \
                 row requested — sandbox_status: {:?}",
                output.sandbox_status
            );

            assert!(
                elapsed < std::time::Duration::from_secs(10),
                "[{label}] returned after {elapsed:?} — the 1000 ms bound was not applied"
            );
            assert!(
                output.interrupted,
                "[{label}] a command killed at the deadline must report interrupted"
            );
            assert_eq!(
                output.return_code_interpretation.as_deref(),
                Some("timeout"),
                "[{label}] a run that outlived its timeout must not be reported as a clean exit"
            );
            assert_eq!(
                output.output_truncated,
                Some(true),
                "[{label}] output cut short by a kill is truncated output"
            );
            assert!(
                output.stderr.contains("exceeded timeout"),
                "[{label}] the model reads stderr, so the reason has to be there: {:?}",
                output.stderr
            );
            // The kill has to WORK, not merely be attempted: without it the child survives
            // its own deadline, `reap_within` spends the whole grace, and the run reports a
            // reap failure — an orphan, which is the defect one layer along from the hang.
            assert!(
                !output.stderr.contains("could not reap the child"),
                "[{label}] the child outlived the kill: {:?}",
                output.stderr
            );
            // Proves WHICH path ran. Without this the two new cases could pass by accident
            // through the capture loop's deadline arm — the arm they are specifically not
            // supposed to reach — and the test would say nothing about the reap. Confined
            // runs never reach the reap arm regardless of `closes_pipes` — see the doc
            // comment above.
            let expect_reap_arm = closes_pipes && !confine;
            assert_eq!(
                output
                    .stderr
                    .contains("still running when the deadline expired"),
                expect_reap_arm,
                "[{label}] the run took the wrong arm out of the capture loop: {:?}",
                output.stderr
            );
        }
    }

    /// The byte cap kills the producer and says so — in the struct, not only in a log line.
    ///
    /// Perturbation: remove the `MAX_CAPTURED_OUTPUT_BYTES` check in `run_capped` and the
    /// captured output grows past the cap with `output_truncated` false.
    #[test]
    fn the_output_cap_kills_a_flooding_child_and_reports_truncation() {
        use super::MAX_CAPTURED_OUTPUT_BYTES;

        let output = execute_bash(input("cat /dev/zero")).expect("bash command should execute");

        assert_eq!(
            output.output_truncated,
            Some(true),
            "an unbounded producer must be reported as truncated"
        );
        assert!(
            output.stdout.len() <= MAX_CAPTURED_OUTPUT_BYTES,
            "captured {} bytes, cap is {MAX_CAPTURED_OUTPUT_BYTES}",
            output.stdout.len()
        );
        assert!(
            output.stderr.contains("truncated"),
            "the truncation must also be visible in the stream the model reads: {:?}",
            output.stderr
        );
        assert_eq!(
            output.return_code_interpretation.as_deref(),
            Some("output_limit"),
            "a truncated run must not be reported as a clean exit"
        );
        assert!(output.interrupted);
    }

    /// Output below the cap is returned whole and is not flagged.
    #[test]
    fn output_under_the_cap_is_not_reported_as_truncated() {
        let output = execute_bash(input("printf 'small'")).expect("bash command should execute");

        assert_eq!(output.output_truncated, Some(false));
        assert_eq!(output.stdout, "small");
    }

    /// A collapsed default must not pass unnoticed.
    ///
    /// `no_bash_request_is_unbounded` pins the upper bound; nothing pinned the lower one,
    /// so shrinking `DEFAULT_TIMEOUT_MS` from 120 000 to 1 left the whole fast suite green
    /// (verified in review). This runs a fast command with `timeout: None` and requires it
    /// to finish normally, which a collapsed default breaks.
    #[test]
    fn the_default_timeout_does_not_interrupt_an_ordinary_command() {
        let mut request = input("sleep 0.3; printf done");
        request.timeout = None;
        let output = execute_bash(request).expect("bash command should execute");

        assert!(
            !output.interrupted,
            "an ordinary command was interrupted by the default timeout — it is too small"
        );
        assert_eq!(output.stdout, "done");
    }

    /// Deadline for the partial-output test, in milliseconds.
    ///
    /// Measured, not guessed (chela#111). Time from `execute_bash` entry to the child
    /// having produced output, 25 samples per row, on an 8-core box. Two independent
    /// measurement sessions, because the first was taken while the machine was quiet and
    /// the second while it was not — the ambient rows differ by ~2.8x at the median and
    /// ~4.2x at p90/max for that reason alone, which is itself the point:
    ///
    /// | session | condition | min | p50 | p90 | max |
    /// |---|---|---|---|---|---|
    /// | A | low ambient load | 106 | 133 | 157 | 169 |
    /// | A | 16 spinners on 8 cores | 290 | 387 | 482 | 628 |
    /// | B | busy ambient load | 307 | 369 | 660 | 717 |
    /// | B | 16 spinners on 8 cores | 365 | 683 | 935 | 1020 |
    ///
    /// The old bound was 400 ms. Session A's loaded MEDIAN was 387 ms — within 13 ms of
    /// missing the window — and session B's loaded median (683 ms) exceeded it outright,
    /// as did every p90 and max under load. So this was never a narrow race: loaded, the
    /// premise failed more often than it held, which is why it surfaced in CI and not on
    /// a quiet developer machine. Under the same saturation the OLD test failed 3 of 10
    /// runs.
    ///
    /// 5 s is ~5x the worst startup observed across both sessions (1020 ms). The margin is
    /// sized against a CI runner being worse again — smaller, shared, running other test
    /// binaries in parallel — because the two sessions' loaded maxima already differ by
    /// 1.6x (628 -> 1020) from nothing but ambient load, so a single measurement is not a
    /// bound on anything.
    ///
    /// The cost: the command is killed AT the deadline, so this test takes ~5 s of wall
    /// clock. Measured on the `chela-tools` lib suite at default parallelism, with and
    /// without this test: **9.0 s vs 7.2 s, so ~1.8 s marginal.**
    ///
    /// Not the full 5 s, because other tests keep running alongside it — but not free
    /// either, and the reason is the cwd lock the test body takes: while it is held, the
    /// `file_ops` tests that also need a stable cwd cannot run. That is the price of the
    /// diagnostic being trustworthy, and it is paid here rather than hidden.
    const PARTIAL_OUTPUT_TIMEOUT_MS: u64 = 5_000;

    /// Partial output survives the deadline. Discarding it would be the same silent
    /// truncation the byte cap exists to prevent, on the bound a real command is likelier
    /// to hit.
    ///
    /// # Why there is a marker file, and why there is no retry
    ///
    /// The deadline is absolute from spawn, while child startup is unbounded — fork, exec
    /// and shell init are all at the scheduler's mercy. When startup outruns the deadline
    /// the child never writes, and the test's PREMISE ("output was produced before the
    /// deadline") is false. That is an environment failure wearing the costume of a
    /// product failure.
    ///
    /// The tempting fix is to retry when `stdout` is empty — premise-conditional, so it
    /// looks more principled than a blind retry. **It is unsound.** A genuine regression,
    /// `execute_bash` dropping pre-deadline output, produces the IDENTICAL observable:
    /// empty stdout with `interrupted: true`. The condition cannot tell "the child never
    /// ran" from "the bug this test exists to catch has appeared", so a real regression
    /// would be retried until it passed by luck. That converts a test that can fail for
    /// the right reason into one that cannot. Do not reintroduce it.
    ///
    /// The marker separates them on evidence instead. It is touched BEFORE the write, so
    /// on failure: absent means the child never ran (environment); present with empty
    /// stdout means output really was produced and dropped (the regression).
    ///
    /// The marker lives in the workspace, NOT in `std::env::temp_dir()`. Under
    /// `FilesystemIsolationMode::WorkspaceOnly` a child's write to `/tmp` lands in a
    /// private view the parent cannot see — measured: the command reports success and the
    /// file does not exist afterwards. A `/tmp` marker would therefore read as absent on
    /// every failure and confidently misdiagnose every regression as CI load.
    #[test]
    fn a_timeout_returns_the_output_produced_before_it_fired() {
        // The cwd is process-global and this test depends on it TWICE: once to build the
        // marker path, and again inside `execute_bash`, which reads it to set the child's
        // sandbox workspace root. `file_ops`'s `in_workspace` helper moves the cwd for the
        // duration of its own tests and serialises on this same lock precisely because of
        // that, and `cargo test` runs the whole lib target in ONE process across several
        // threads. Without the lock an interleaving would send the child's marker to a
        // different directory than the one checked here, and the failure would then read
        // as "the child never ran" when it ran perfectly well — a diagnostic naming the
        // wrong branch is worse than no diagnostic.
        let _cwd_guard = crate::test_env_lock();

        // Unique per process, and cleared first: a marker left behind by a crashed run
        // would make the next failure diagnose itself backwards.
        let marker_name = format!("chela111-startup-marker-{}", std::process::id());
        let marker = std::env::current_dir().expect("cwd").join(&marker_name);
        let _ = std::fs::remove_file(&marker);

        // `;` not `&&` — if `touch` itself fails, `printf` must still run so the real
        // assertion below still gets its chance to pass.
        let mut request = input(&format!(
            "touch './{marker_name}'; printf 'PARTIAL'; sleep 60"
        ));
        request.timeout = Some(PARTIAL_OUTPUT_TIMEOUT_MS);
        let output = execute_bash(request).expect("bash command should execute");

        let child_started = marker.exists();
        let _ = std::fs::remove_file(&marker);

        assert!(output.interrupted);
        assert_eq!(
            output.stdout,
            "PARTIAL",
            "output produced before the deadline must be returned, not dropped — {}",
            if child_started {
                "the marker EXISTS, so the child ran and reached the write. This is the \
                 regression this test exists to catch: pre-deadline output was DROPPED."
            } else {
                "the marker is ABSENT, so the child never ran inside the deadline. The test's \
                 premise did not hold; this is scheduler pressure, not a code defect. If it \
                 recurs, raise PARTIAL_OUTPUT_TIMEOUT_MS — see its measurements (chela#111)."
            }
        );
        assert_eq!(output.output_truncated, Some(true));
        assert!(output.stderr.contains("exceeded timeout"));
    }

    /// A killed command must actually be dead. With the sandbox on, `unshare --fork --pid`
    /// makes the real command init of a new PID namespace, so signalling the direct child
    /// left `sleep infinity` running forever while the call returned `timed_out: true` —
    /// the hang chela#31 item 3 exists to close, moved one process along.
    ///
    /// Perturbation that must turn this red: replace `kill_process_group` with
    /// `let _ = child.start_kill();` and drop the `pre_exec(detach_session)` call.
    #[test]
    fn a_timed_out_sandboxed_command_leaves_nothing_running() {
        if crate::sandbox::confinement_unsupported_reason().is_some() {
            println!("SKIPPED a_timed_out_sandboxed_command_leaves_nothing_running: no userns");
            return;
        }

        let marker = format!("chela-orphan-probe-{}", std::process::id());
        // `; :` keeps a shell carrying the marker: bash execs a lone command in place,
        // dropping a `# comment` from the cmdline (SO#1603 review R1).
        let mut request = input(&format!("sleep 900; : {marker}"));
        request.timeout = Some(500);
        request.dangerously_disable_sandbox = Some(false);
        request.namespace_restrictions = Some(true);
        let output = execute_bash_with_preset(request, Some(SandboxPreset::WorkspaceWrite))
            .expect("bash command should execute");
        assert!(output.interrupted);

        // Give the kill a moment to be reaped, then look for anything still carrying the
        // marker in its command line.
        std::thread::sleep(std::time::Duration::from_millis(500));
        // `.unwrap_or_default()` here made the whole test fail OPEN: a missing or broken
        // `pgrep` produced an empty string, `is_empty()` passed, and the test reported `ok`
        // having verified nothing. That is the fourth green-for-the-wrong-reason guard in
        // this change, so the oracle now has to prove it ran.
        let probe = std::process::Command::new("pgrep")
            .args(["-f", &marker])
            .output()
            .expect("pgrep must be available for this test to mean anything");
        // pgrep exits 1 for "no matches", which is the success case here; anything above
        // that is the oracle itself failing.
        assert!(
            probe.status.code().is_some_and(|code| code <= 1),
            "pgrep failed ({:?}), so this test cannot tell whether an orphan survived",
            probe.status
        );
        let survivors = String::from_utf8_lossy(&probe.stdout).trim().to_string();

        assert!(
            survivors.is_empty(),
            "the command outlived its timeout — still-running pids: {survivors}"
        );
    }

    /// Every outcome gets its own label, and none of them is the `None` that means a clean
    /// exit 0. `reap_failed` and `output_read_error` had no coverage at all — deleting
    /// either arm left the suite green.
    #[cfg(unix)]
    #[test]
    fn every_incomplete_outcome_has_its_own_interpretation() {
        use super::{interpret_return_code, Incomplete};

        assert_eq!(
            interpret_return_code(Some(&Incomplete::OutputCap), false, None).as_deref(),
            Some("output_limit")
        );
        assert_eq!(
            interpret_return_code(Some(&Incomplete::ReadError("EIO".to_string())), false, None)
                .as_deref(),
            Some("output_read_error"),
            "a pipe failure must not be reported as an output-cap hit"
        );
        assert_eq!(
            interpret_return_code(None, true, None).as_deref(),
            Some("reap_failed"),
            "an unknown exit status must not render as a clean exit 0"
        );
        assert_eq!(
            interpret_return_code(None, false, None),
            None,
            "a clean run stays unlabelled"
        );
        // chela#651 P1c review r1: a signal death is labelled, never a clean exit.
        let killed = std::os::unix::process::ExitStatusExt::from_raw(9);
        assert_eq!(
            interpret_return_code(None, false, Some(killed)).as_deref(),
            Some("signal:9")
        );
        let clean = std::os::unix::process::ExitStatusExt::from_raw(0);
        assert_eq!(interpret_return_code(None, false, Some(clean)), None);
        // Both at once: incomplete capture wins, by documented precedence.
        assert_eq!(
            interpret_return_code(Some(&Incomplete::OutputCap), true, None).as_deref(),
            Some("output_limit")
        );
        assert_eq!(
            interpret_return_code(Some(&Incomplete::ReadError("EIO".to_string())), true, None)
                .as_deref(),
            Some("output_read_error")
        );
    }

    /// `trim_to_cap`'s stderr-first branch had no coverage; only stdout overflow was driven.
    #[test]
    fn trim_to_cap_drops_the_overshoot_stderr_first() {
        use super::{trim_to_cap, MAX_CAPTURED_OUTPUT_BYTES};

        // Overshoot smaller than stderr: stderr absorbs all of it, stdout is untouched.
        let mut stdout = vec![b'o'; MAX_CAPTURED_OUTPUT_BYTES - 10];
        let mut stderr = vec![b'e'; 30];
        trim_to_cap(&mut stdout, &mut stderr);
        assert_eq!(stdout.len() + stderr.len(), MAX_CAPTURED_OUTPUT_BYTES);
        assert_eq!(stdout.len(), MAX_CAPTURED_OUTPUT_BYTES - 10);
        assert_eq!(stderr.len(), 10);

        // Overshoot larger than stderr: stderr empties, the rest comes off stdout.
        let mut stdout = vec![b'o'; MAX_CAPTURED_OUTPUT_BYTES];
        let mut stderr = vec![b'e'; 5];
        trim_to_cap(&mut stdout, &mut stderr);
        assert_eq!(stdout.len() + stderr.len(), MAX_CAPTURED_OUTPUT_BYTES);
        assert!(stderr.is_empty());

        // Already under the cap: nothing is dropped.
        let mut stdout = b"small".to_vec();
        let mut stderr = b"also small".to_vec();
        trim_to_cap(&mut stdout, &mut stderr);
        assert_eq!(stdout, b"small");
        assert_eq!(stderr, b"also small");
    }

    /// The advertised `additionalProperties: false` must be enforced by the deserialiser,
    /// not merely printed in the schema.
    #[test]
    fn unknown_input_fields_are_rejected() {
        let error = serde_json::from_value::<BashCommandInput>(serde_json::json!({
            "command": "printf hi",
            "notARealField": true
        }))
        .expect_err("an unknown field must be refused");

        assert!(
            error.to_string().contains("notARealField"),
            "the refusal must name the field: {error}"
        );
    }

    /// The real end-to-end proof for `timeout: None`, which needs the full
    /// [`super::DEFAULT_TIMEOUT_MS`] to elapse and so is too slow for every run.
    ///
    /// `#[ignore]` rather than deleted: `cargo test -- --ignored` lists it, so it is a
    /// deferred test rather than an absent one. Run and recorded in the PR body.
    #[test]
    #[ignore = "takes DEFAULT_TIMEOUT_MS (~120s); run with --ignored"]
    fn the_default_timeout_bounds_a_command_that_would_never_exit() {
        let started = std::time::Instant::now();
        let mut request = input("sleep infinity");
        request.timeout = None;
        let output = execute_bash(request).expect("bash command should execute");

        assert!(output.interrupted);
        assert!(
            started.elapsed()
                < std::time::Duration::from_millis(super::DEFAULT_TIMEOUT_MS + 30_000),
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn tmpdir_is_pinned_into_the_workspace() {
        let output =
            execute_bash(input("printf '%s' \"$TMPDIR\"")).expect("bash command should execute");

        assert!(
            output.stdout.ends_with(".sandbox-tmp"),
            "TMPDIR must be pinned into the workspace, got {:?}",
            output.stdout
        );
    }

    /// chela#910 T9: with `CHELA_REQUIRE_CONFINEMENT=1` a run that cannot get filesystem
    /// confinement REFUSES — `Err` naming the reason, nothing spawned; without the var the
    /// same run proceeds unconfined with exactly one warn per reason (not per call).
    ///
    /// The probe seam and the environment are process-global, so everything runs under
    /// `test_env_lock`, each env-mutating window wraps only fast `printf` calls, and the
    /// leading sleep lets the first wave of parallel `bash` tests finish before the
    /// window opens (concurrent callers during a refusal window would see the forced
    /// reason too).
    #[test]
    fn require_confinement_refuses_unconfined_run() {
        let _guard = crate::test_env_lock();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let reason = "chela#910 t9: forced unavailable";
        let reason = expected_reason(reason);
        // Off Linux the reason is fixed and may have been warned already: reset the dedup.
        #[cfg(not(target_os = "linux"))]
        crate::sandbox::warn_unconfined("chela#1008 test: reset the per-reason dedup");
        let warns_before = crate::sandbox::unconfined_warn_count();

        // Without the var: the run proceeds unconfined, one warn for the reason.
        let saved = std::env::var_os("CHELA_REQUIRE_CONFINEMENT");
        std::env::remove_var("CHELA_REQUIRE_CONFINEMENT");
        let previous = crate::sandbox::force_probe_reason(Some(reason));
        for _ in 0..3 {
            let output =
                run_requested_confinement(input("printf ok")).expect("proceeds unconfined");
            assert_eq!(output.stdout, "ok");
        }
        let warns = crate::sandbox::unconfined_warn_count() - warns_before;
        assert_eq!(warns, 1, "one warn per reason, not per call");

        // With the var: the same run refuses, and nothing is spawned.
        std::env::set_var("CHELA_REQUIRE_CONFINEMENT", "1");
        let spawns_refusal = bash_spawn_count();
        let refused = run_requested_confinement(input("printf nope")).expect_err("must refuse");
        let spawns_after = bash_spawn_count();
        std::env::remove_var("CHELA_REQUIRE_CONFINEMENT");
        if let Some(value) = saved {
            std::env::set_var("CHELA_REQUIRE_CONFINEMENT", value);
        }
        crate::sandbox::restore_probe(previous);
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{refused}"
        );
        assert!(refused.to_string().contains(reason), "{refused}");
        assert_eq!(
            spawns_after, spawns_refusal,
            "a CHELA_REQUIRE_CONFINEMENT refusal must spawn nothing"
        );
    }

    /// chela#923 R1 (silent-failure-hunter, Medium): sets `CHELA_REQUIRE_CONFINEMENT` for
    /// the test window (`None` = removed) and installs the forced probe verdict, restoring
    /// BOTH on Drop — including when a failed assert panics through the test. Without the
    /// guard, a red T-test left the process-global probe forced-unavailable and the env var
    /// mutated for every later test in the binary.
    struct RestoreEnvAndProbe {
        saved: Option<std::ffi::OsString>,
        previous: crate::sandbox::PriorProbe,
    }

    impl RestoreEnvAndProbe {
        fn new(value: Option<&str>, reason: Option<&str>) -> Self {
            let saved = std::env::var_os("CHELA_REQUIRE_CONFINEMENT");
            match value {
                Some(v) => std::env::set_var("CHELA_REQUIRE_CONFINEMENT", v),
                None => std::env::remove_var("CHELA_REQUIRE_CONFINEMENT"),
            }
            Self {
                saved,
                previous: crate::sandbox::force_probe_reason(reason),
            }
        }
    }

    impl Drop for RestoreEnvAndProbe {
        fn drop(&mut self) {
            std::env::remove_var("CHELA_REQUIRE_CONFINEMENT");
            if let Some(value) = self.saved.take() {
                std::env::set_var("CHELA_REQUIRE_CONFINEMENT", value);
            }
            let previous =
                std::mem::replace(&mut self.previous, crate::sandbox::PriorProbe::Virgin);
            crate::sandbox::restore_probe(previous);
        }
    }

    /// chela#1008 (AC4): through the production entry point (`execute_bash`, no preset),
    /// a non-Linux call runs unconfined with ONE stderr warning naming Linux, and
    /// `CHELA_REQUIRE_CONFINEMENT` (a truthy or an unrecognized value) refuses it with
    /// nothing spawned. An operator preset that asks for confinement is refused outright.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn off_linux_every_call_is_unconfined_and_warned_or_refused() {
        let _guard = crate::test_env_lock();
        std::thread::sleep(std::time::Duration::from_millis(150));
        OFF_LINUX_SWITCH.with(|on| on.set(true));
        let restore = RestoreEnvAndProbe::new(None, None);
        crate::sandbox::warn_unconfined("chela#1008 test: reset the per-reason dedup");
        let warns_before = crate::sandbox::unconfined_warn_count();
        for _ in 0..3 {
            let output = execute_bash(input("printf ok")).expect("proceeds unconfined");
            assert_eq!(output.stdout, "ok");
        }
        let warns = crate::sandbox::unconfined_warn_count() - warns_before;
        assert_eq!(warns, 1, "one stderr warning per process, not per call");
        for value in ["1", "maybe"] {
            std::env::set_var("CHELA_REQUIRE_CONFINEMENT", value);
            let spawns_before = bash_spawn_count();
            let refused = execute_bash(input("printf nope")).expect_err("must refuse");
            let spawns_after = bash_spawn_count();
            std::env::remove_var("CHELA_REQUIRE_CONFINEMENT");
            assert_eq!(
                refused.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{refused}"
            );
            assert!(
                refused.to_string().contains("requires Linux"),
                "{value:?}: {refused}"
            );
            assert_eq!(
                spawns_after, spawns_before,
                "{value:?}: a refusal spawns nothing"
            );
        }
        for preset in [SandboxPreset::ReadOnly, SandboxPreset::WorkspaceWrite] {
            let refused = execute_bash_with_preset(input("printf nope"), Some(preset))
                .expect_err("a confinement preset is refused off Linux");
            let message = refused.to_string();
            assert!(
                message.contains("requires filesystem confinement")
                    && message.contains("requires Linux"),
                "{preset:?}: {message}"
            );
        }
        drop(restore);
        OFF_LINUX_SWITCH.with(|on| on.set(false));
    }

    /// chela#1178 T4 PR-2: on macOS the gate keys on `filesystem_active`. An inactive preset
    /// is refused with the probe's own reason (never the Linux-only text); an active one runs
    /// confined with no unconfined warning. Runs in the macOS portability dispatch.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_gate_names_the_probe_reason_and_skips_an_active_call() {
        let _guard = crate::test_env_lock();
        std::thread::sleep(std::time::Duration::from_millis(150));
        OFF_LINUX_SWITCH.with(|on| on.set(true));
        {
            let _restore = RestoreEnvAndProbe::new(None, Some("chela#1178 forced seatbelt denial"));
            let refused =
                execute_bash_with_preset(input("printf nope"), Some(SandboxPreset::ReadOnly))
                    .expect_err("an inactive preset is refused");
            let message = refused.to_string();
            assert!(
                message.contains("forced seatbelt denial") && !message.contains("requires Linux"),
                "{message}"
            );
        }
        {
            let _restore = RestoreEnvAndProbe::new(None, None);
            let output =
                execute_bash_with_preset(input("printf ok"), Some(SandboxPreset::WorkspaceWrite))
                    .expect("an active preset runs confined");
            assert_eq!(output.stdout, "ok");
            assert!(
                !output.stderr.contains("WITHOUT filesystem confinement"),
                "{output:?}"
            );
        }
        OFF_LINUX_SWITCH.with(|on| on.set(false));
    }

    /// chela#652: `monitor_start` obeys `CHELA_REQUIRE_CONFINEMENT` as `bash` does; an
    /// unconfined start is refused before any spawn, so nothing is written. Not on Linux:
    /// there neither tool is refused unless confinement was requested.
    #[cfg(all(unix, not(target_os = "linux")))]
    #[test]
    fn require_confinement_refuses_unconfined_monitor_start() {
        let _guard = crate::test_env_lock();
        OFF_LINUX_SWITCH.with(|on| on.set(true));
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("escaped");
        let call: crate::monitor::MonitorStartInput = serde_json::from_value(serde_json::json!({
            "command": format!("printf x > {}", file.display()),
            "description": "test",
        }))
        .expect("input");
        let reason = "chela#652: forced unavailable";
        let reason = expected_reason(reason);
        let _restore = RestoreEnvAndProbe::new(Some("1"), Some(reason));
        let refused = crate::monitor::MonitorSupervisor::new()
            .start(&call, None)
            .expect_err("must refuse");
        assert!(refused.contains("CHELA_REQUIRE_CONFINEMENT"), "{refused}");
        assert!(!file.exists());
        OFF_LINUX_SWITCH.with(|on| on.set(false));
    }

    /// chela#917 T1: with the switch unset, an unconfined run (confinement requested,
    /// unavailable) proceeds, and the MODEL-VISIBLE stderr — the channel the model
    /// actually reads — names the situation and the reason. The harness-stderr warn is
    /// not enough (that was chela#915's finding).
    #[test]
    fn unconfined_run_note_is_model_visible() {
        let _guard = crate::test_env_lock();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let reason = "chela#917 t1: forced unavailable";
        let reason = expected_reason(reason);
        let _restore = RestoreEnvAndProbe::new(None, Some(reason));
        let output = run_requested_confinement(input("printf ok")).expect("proceeds unconfined");
        assert_eq!(output.stdout, "ok");
        assert!(
            output.stderr.contains("WITHOUT filesystem confinement"),
            "model-visible stderr must name the unconfined run: {output:?}"
        );
        assert!(
            output.stderr.contains(reason),
            "model-visible stderr must carry the reason: {output:?}"
        );
    }

    /// chela#917 T2: the note is per CALL, not once per process. The harness-stderr warn
    /// dedupes per reason, but each call's tool result is a fresh context for a (possibly
    /// new) subagent, so a second unconfined run must carry the note again.
    #[test]
    fn unconfined_note_appears_on_every_call() {
        let _guard = crate::test_env_lock();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let reason = "chela#917 t2: forced unavailable";
        let reason = expected_reason(reason);
        let _restore = RestoreEnvAndProbe::new(None, Some(reason));
        let first = run_requested_confinement(input("printf a")).expect("first call proceeds");
        let second = run_requested_confinement(input("printf b")).expect("second call proceeds");
        for (label, output) in [("first", first), ("second", second)] {
            assert!(
                output.stderr.contains("WITHOUT filesystem confinement"),
                "{label} call's stderr lost the note: {output:?}"
            );
            assert!(
                output.stderr.contains(reason),
                "{label} call's stderr lost the reason: {output:?}"
            );
        }
    }

    /// chela#917 T3: every truthy spelling — exact case not required, surrounding
    /// whitespace not required — refuses, and nothing is spawned. The old check accepted
    /// only the exact string `"1"`, so `"true"` silently failed open.
    #[test]
    fn require_confinement_truthy_spellings_all_refuse() {
        let _guard = crate::test_env_lock();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let reason = "chela#917 t3: forced unavailable";
        let reason = expected_reason(reason);
        let _restore = RestoreEnvAndProbe::new(None, Some(reason));
        for value in ["true", "YES", " 1\n", "on"] {
            std::env::set_var("CHELA_REQUIRE_CONFINEMENT", value);
            let spawns_before = bash_spawn_count();
            let refused = run_requested_confinement(input("printf nope"))
                .expect_err("every truthy spelling must refuse");
            let spawns_after = bash_spawn_count();
            std::env::remove_var("CHELA_REQUIRE_CONFINEMENT");
            assert_eq!(
                refused.kind(),
                std::io::ErrorKind::PermissionDenied,
                "value {value:?}: {refused}"
            );
            assert!(
                refused.to_string().contains(reason),
                "value {value:?}: {refused}"
            );
            assert_eq!(
                spawns_after, spawns_before,
                "a refusal for {value:?} must spawn nothing"
            );
        }
    }

    /// chela#917 T4: every explicit false spelling runs unconfined (with the note), so
    /// operators who deliberately opted out keep today's behaviour. Set-but-empty and
    /// whitespace-only are NOT here (chela#923 R1): they are neither unset nor an explicit
    /// false spelling, so they fail closed — see T5.
    #[test]
    fn require_confinement_falsy_spellings_run_with_note() {
        let _guard = crate::test_env_lock();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let reason = "chela#917 t4: forced unavailable";
        let _restore = RestoreEnvAndProbe::new(None, Some(reason));
        for value in ["0", "false", "OFF", " off\n"] {
            std::env::set_var("CHELA_REQUIRE_CONFINEMENT", value);
            let output = run_requested_confinement(input("printf ok"))
                .expect("every false spelling must proceed unconfined");
            std::env::remove_var("CHELA_REQUIRE_CONFINEMENT");
            assert_eq!(output.stdout, "ok", "value {value:?}");
            assert!(
                output.stderr.contains("WITHOUT filesystem confinement"),
                "value {value:?}: stderr must carry the note: {output:?}"
            );
        }
    }

    /// chela#917 T5: an unrecognized value FAILS CLOSED — refusal, and the message names
    /// the debug-escaped value and the accepted spellings so the typo is fixable. The
    /// empty value counts (chela#923 R1): it is set, and it is not an explicit false
    /// spelling, so it must refuse rather than silently proceed unconfined.
    #[test]
    fn require_confinement_unrecognized_value_fails_closed() {
        let _guard = crate::test_env_lock();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let reason = "chela#917 t5: forced unavailable";
        let reason = expected_reason(reason);
        let _restore = RestoreEnvAndProbe::new(None, Some(reason));
        for value in ["maybe", ""] {
            std::env::set_var("CHELA_REQUIRE_CONFINEMENT", value);
            let spawns_before = bash_spawn_count();
            let refused = run_requested_confinement(input("printf nope"))
                .expect_err("an unrecognized value must refuse");
            let spawns_after = bash_spawn_count();
            std::env::remove_var("CHELA_REQUIRE_CONFINEMENT");
            assert_eq!(
                refused.kind(),
                std::io::ErrorKind::PermissionDenied,
                "value {value:?}: {refused}"
            );
            let message = refused.to_string();
            assert!(
                message.contains(&format!("{value:?}")),
                "value {value:?}: names the value: {message}"
            );
            assert!(
                message.contains("true"),
                "value {value:?}: names a truthy spelling: {message}"
            );
            assert!(
                message.contains("off"),
                "value {value:?}: names a falsy spelling: {message}"
            );
            assert!(
                message.contains(reason),
                "value {value:?}: names the reason: {message}"
            );
            assert_eq!(
                spawns_after, spawns_before,
                "value {value:?}: a fail-closed refusal must spawn nothing"
            );
        }
    }

    /// chela#917 T6: when confinement was NOT requested, the switch is ignored entirely —
    /// no refusal, no note, even with a truthy value set (and a forced-unavailable probe,
    /// to prove the skip comes from the request shape, not from confinement being fine).
    // Linux-only (chela#1008): off Linux nothing confines, so the switch applies to every call (see off_linux_every_call_is_unconfined_and_warned_or_refused).
    #[cfg(target_os = "linux")]
    #[test]
    fn switch_ignored_when_confinement_not_requested() {
        let _guard = crate::test_env_lock();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let reason = "chela#917 t6: forced unavailable";
        let _restore = RestoreEnvAndProbe::new(Some("1"), Some(reason));
        let mut request = input("printf ok");
        request.filesystem_mode = Some(FilesystemIsolationMode::Off);
        let output = execute_bash(request).expect("unrequested confinement ignores the switch");
        assert_eq!(output.stdout, "ok");
        assert!(
            !output.stderr.contains("WITHOUT filesystem confinement"),
            "no unconfined note when confinement was never requested: {output:?}"
        );
    }

    /// chela#917 T7: the TIMEOUT path — which builds its stderr separately — must carry
    /// the note too, in the partial result the model receives.
    #[test]
    fn unconfined_note_survives_the_timeout_path() {
        let _guard = crate::test_env_lock();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let reason = "chela#917 t7: forced unavailable";
        let reason = expected_reason(reason);
        let _restore = RestoreEnvAndProbe::new(None, Some(reason));
        let mut request = input("sleep 900");
        request.timeout = Some(500);
        let output =
            run_requested_confinement(request).expect("timed-out run still returns a result");
        assert!(output.interrupted, "the run must have timed out");
        assert!(output.stderr.contains("exceeded timeout"), "{output:?}");
        assert!(
            output.stderr.contains("WITHOUT filesystem confinement"),
            "timeout partial result must carry the note: {output:?}"
        );
        assert!(output.stderr.contains(reason), "{output:?}");
    }

    /// chela#923 R1 T8: a NON-UTF-8 value must also fail closed — `to_str()` returns
    /// `None` and the value flows into `Unrecognized` directly. Without this test a
    /// mutation back to `is_some()` semantics (proceed on "set at all") stays green.
    #[test]
    #[cfg(unix)]
    fn require_confinement_non_utf8_value_fails_closed() {
        use std::os::unix::ffi::OsStrExt;
        let _guard = crate::test_env_lock();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let reason = "chela#917 t8: forced unavailable";
        let reason = expected_reason(reason);
        let _restore = RestoreEnvAndProbe::new(None, Some(reason));
        let value = std::ffi::OsStr::from_bytes(b"\xff\xfe");
        std::env::set_var("CHELA_REQUIRE_CONFINEMENT", value);
        let spawns_before = bash_spawn_count();
        let refused = run_requested_confinement(input("printf nope"))
            .expect_err("a non-UTF-8 value must refuse");
        let spawns_after = bash_spawn_count();
        std::env::remove_var("CHELA_REQUIRE_CONFINEMENT");
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{refused}"
        );
        assert!(
            refused.to_string().contains(reason),
            "names the reason: {refused}"
        );
        assert_eq!(
            spawns_after, spawns_before,
            "a fail-closed refusal must spawn nothing"
        );
    }

    /// chela#923 R1 (silent-failure-hunter, Medium): a SPAWN ERROR after the unconfined
    /// gate must carry the note in the error text — an oversized command (single argv
    /// string over `MAX_ARG_STRLEN`, 128 KiB on Linux) fails with E2BIG, and the model
    /// still needs to know the run would have been unconfined.
    // Linux-only (chela#1008): needs Linux MAX_ARG_STRLEN (128 KiB per argv string) to force a spawn error.
    #[cfg(target_os = "linux")]
    #[test]
    fn unconfined_note_survives_a_spawn_error() {
        let _guard = crate::test_env_lock();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let reason = "chela#917 spawn-error: forced unavailable";
        let _restore = RestoreEnvAndProbe::new(None, Some(reason));
        let oversized = format!(": {}", "x".repeat(140_000));
        let error = run_requested_confinement(input(&oversized))
            .expect_err("an oversized argv string must fail to spawn");
        assert!(
            error.to_string().contains("WITHOUT filesystem confinement"),
            "spawn-error message must carry the unconfined note: {error}"
        );
        assert!(
            error.to_string().contains(reason),
            "spawn-error message must name the reason: {error}"
        );
    }

    /// chela#910 R3 security fix: confinement is resolved ONCE per `execute_bash` call —
    /// the refusal under `CHELA_REQUIRE_CONFINEMENT=1` reads the SAME status the launcher
    /// was built from, never a second resolve. The seam serves a verdict SEQUENCE: first
    /// read `Some(reason)` (the status the launcher was built from says confinement is
    /// unavailable), a second read `None`. On the double-resolve the second read would
    /// say "supported", the refusal would be skipped, and the command would spawn — the
    /// zero-spawns assert is what fails there.
    // Linux-only (chela#1008): forces the probe verdict, which only the Linux launcher path reads; off Linux the verdict is always "requires Linux".
    #[cfg(target_os = "linux")]
    #[test]
    fn require_confinement_refusal_uses_the_first_resolves_verdict() {
        let _guard = crate::test_env_lock();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let reason = "chela#910 r3: first resolve says unavailable";
        let saved = std::env::var_os("CHELA_REQUIRE_CONFINEMENT");
        std::env::set_var("CHELA_REQUIRE_CONFINEMENT", "1");
        // Supported baseline: with the sequence installed, only a SECOND resolve could
        // ever reach this state — and a second resolve is exactly what must not happen.
        let prior = crate::sandbox::force_probe_reason(None);
        let sequence = crate::sandbox::force_probe_sequence(vec![Some(reason.to_string()), None]);
        let spawns_before = bash_spawn_count();
        let refused = run_requested_confinement(input("printf nope"))
            .expect_err("must refuse on the first verdict");
        let spawns_after = bash_spawn_count();
        std::env::remove_var("CHELA_REQUIRE_CONFINEMENT");
        if let Some(value) = saved {
            std::env::set_var("CHELA_REQUIRE_CONFINEMENT", value);
        }
        crate::sandbox::restore_probe(prior);
        drop(sequence);
        assert_eq!(
            refused.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{refused}"
        );
        assert!(refused.to_string().contains(reason), "{refused}");
        assert_eq!(
            spawns_after, spawns_before,
            "the refusal must come from the first resolve's status, before any spawn"
        );
    }

    #[test]
    fn refusal_names_a_child_that_may_still_exist_whenever_the_reap_timed_out() {
        let refused = || std::io::Error::other("shutdown");
        // Reaped: a plain refusal, whatever start_kill said.
        assert_eq!(
            super::refusal_error(refused(), &Ok(()), true, None).to_string(),
            "shutdown"
        );
        let failed = Err(std::io::Error::other("denied"));
        assert_eq!(
            super::refusal_error(refused(), &failed, true, None).to_string(),
            "shutdown"
        );
        // Reap timed out after a successful start_kill: the case that used to be silent.
        let text = super::refusal_error(refused(), &Ok(()), false, None).to_string();
        assert!(text.contains("the refused child may still exist"), "{text}");
        // Reap timed out and start_kill failed: both are said.
        let text = super::refusal_error(refused(), &failed, false, None).to_string();
        assert!(text.contains("killing it failed (denied)"), "{text}");
        assert!(text.contains("the refused child may still exist"), "{text}");
        // The wait itself failed (not a timeout): that is not a reap either, and is said.
        let wait_failed = std::io::Error::other("ECHILD");
        let text = super::refusal_error(refused(), &Ok(()), false, Some(&wait_failed)).to_string();
        assert!(text.contains("waiting for it failed (ECHILD)"), "{text}");
        assert!(text.contains("the refused child may still exist"), "{text}");
        assert_eq!(
            super::refusal_error(refused(), &Ok(()), false, None).kind(),
            std::io::ErrorKind::Other
        );
    }

    /// chela#910 T10: a refused launcher is a typed `Err` from `execute_bash` (never
    /// `Ok` with exit 1 through `/bin/false`), and the resolved status reports filesystem
    /// confinement inactive. The probe is seeded non-`Supported` first — under a refused
    /// launcher a real probe would refuse too (it needs the launcher), and the seed makes
    /// the status deterministic even after an earlier test cached `Supported`. The env var
    /// is removed for the window: the refusal comes from the launcher check, which fires
    /// before the CHELA_REQUIRE_CONFINEMENT check, so a concurrent run in the window
    /// cannot be refused twice over.
    // Linux-only (chela#1008): forces the probe verdict, which only the Linux launcher path reads; off Linux the verdict is always "requires Linux".
    #[cfg(target_os = "linux")]
    #[test]
    fn refused_launcher_is_an_error() {
        let _guard = crate::test_env_lock();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let saved = std::env::var_os("CHELA_REQUIRE_CONFINEMENT");
        std::env::remove_var("CHELA_REQUIRE_CONFINEMENT");
        let previous = crate::sandbox::force_probe_reason(Some(
            "chela#910 t10: filesystem confinement unavailable (launcher refused)",
        ));
        let forced = "chela#910 t10: launcher not trusted";
        let (error, status, spawns) = crate::sandbox::with_forced_launcher_refusal(forced, || {
            let spawns_before = bash_spawn_count();
            let error = run_requested_confinement(input("printf nope"))
                .expect_err("a refused launcher is an Err");
            let spawns_after = bash_spawn_count();
            let status = super::preset_sandbox_status(
                std::path::Path::new("/"),
                Some(SandboxPreset::WorkspaceWrite),
            );
            (error, status, spawns_after - spawns_before)
        });
        if let Some(value) = saved {
            std::env::set_var("CHELA_REQUIRE_CONFINEMENT", value);
        }
        crate::sandbox::restore_probe(previous);
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{error}"
        );
        assert!(
            error
                .to_string()
                .contains(crate::sandbox::LAUNCHER_REFUSAL_PREFIX),
            "{error}"
        );
        assert!(error.to_string().contains(forced), "{error}");
        assert_eq!(
            spawns, 0,
            "a refused launcher must spawn nothing (chela#910 R1 review)"
        );
        assert!(
            !status.filesystem_active,
            "a refused launcher must not report filesystem confinement active"
        );
    }

    /// chela#1216: `exit_signal` is defined once, here (the needle is built so this test's
    /// own text does not count).
    #[test]
    fn exit_signal_is_defined_once() {
        let needle = concat!("fn ", "exit_signal(");
        assert_eq!(include_str!("subagent.rs").matches(needle).count(), 0);
        assert_eq!(include_str!("bash.rs").matches(needle).count(), 1);
    }

    /// chela#1234: a delivered SIGKILL ends the tree; the call is (pgid, SIGKILL).
    #[cfg(unix)]
    #[test]
    fn kill_group_ended_delivered() {
        use super::kill_group_ended;
        let mut sent = Vec::new();
        let ended = kill_group_ended(
            42,
            |pgid, sig| {
                sent.push((pgid, sig));
                true
            },
            || unreachable!("errno is read only after a failed send"),
            || unreachable!("no reap after a delivered kill"),
        );
        assert!(ended);
        assert_eq!(sent, [(42, libc::SIGKILL)]);
    }

    /// chela#1234: ESRCH means the group was already gone, so the tree ended.
    #[cfg(unix)]
    #[test]
    fn kill_group_ended_esrch() {
        use super::kill_group_ended;
        assert!(kill_group_ended(42, |_, _| false, || libc::ESRCH, || {}));
    }

    /// chela#1234: EPERM is not "ended": the tree may still be running.
    #[cfg(unix)]
    #[test]
    fn kill_group_ended_eperm() {
        use super::kill_group_ended;
        let mut reaps = 0;
        assert!(!kill_group_ended(
            42,
            |_, _| false,
            || libc::EPERM,
            || reaps += 1
        ));
        assert_eq!(reaps, 20, "bounded: one reap per retry");
    }

    /// chela#1234: EINVAL is not "ended" either.
    #[cfg(unix)]
    #[test]
    fn kill_group_ended_einval() {
        use super::kill_group_ended;
        assert!(!kill_group_ended(42, |_, _| false, || libc::EINVAL, || {}));
    }

    /// macOS answers `kill(-pgid)` with EPERM when every member is a zombie: after reaping
    /// the leader the retry's ESRCH says the tree ended.
    #[cfg(unix)]
    #[test]
    fn kill_group_ended_eperm_of_a_zombie_group_retries_after_reap() {
        use super::kill_group_ended;
        use std::cell::RefCell;
        let errnos = RefCell::new(vec![libc::ESRCH, libc::EPERM]);
        let mut reaps = 0;
        let ended = kill_group_ended(
            42,
            |_, _| false,
            || errnos.borrow_mut().pop().expect("one errno per send"),
            || reaps += 1,
        );
        assert!(ended);
        assert_eq!(reaps, 1);
        assert_eq!(*errnos.borrow(), Vec::<i32>::new());
    }

    // ---- chela#404: shapes reach the model masked, with no secret configured -----------------

    use super::redact_output;
    use chela_context::redactor::SecretRedactor;
    use std::collections::HashMap;

    fn token404() -> String {
        format!("ghp_{}", "J".repeat(36))
    }

    #[test]
    fn a_bash_result_token_is_masked_before_the_model_sees_it() {
        let _cwd_guard = crate::test_env_lock();
        let mut request = input("printf '%s' \"$CHELA404_TOKEN\"");
        request.extra_env = Some(HashMap::from([("CHELA404_TOKEN".to_string(), token404())]));
        // No exact-value redactor: nothing is configured, the case of the #1567 incident.
        request.redactor = None;
        let output = execute_bash(request).expect("bash command should execute");
        assert_eq!(output.stdout, token404(), "bash itself reports what ran");
        // The session constructor is the ingest point every tool result passes through.
        let message =
            chela_context::ConversationMessage::tool_result("tu", "bash", output.stdout, false);
        let text = message.plain_text();
        assert!(!text.contains(&token404()), "{text}");
        assert!(text.contains("[REDACTED:github-token]"), "{text}");
    }

    #[test]
    fn redact_output_cuts_a_cut_credential_opener_with_no_secret_loaded() {
        let (out, err) = redact_output(
            &None,
            "ok\nghp_abcdefghij".into(),
            "warn sk-ant-ab".into(),
            true,
        );
        let notice = chela_context::redactor::INCOMPLETE_GUARD_NOTICE;
        assert_eq!(out, format!("ok\n\n{notice}"));
        assert_eq!(err, format!("warn \n{notice}"));
        // A complete capture is untouched, a plain tail is untouched.
        let (out, _) = redact_output(&None, "ok\nghp_abcdefghij".into(), String::new(), false);
        assert_eq!(out, "ok\nghp_abcdefghij");
        let (out, _) = redact_output(&None, "ok\nplain tail".into(), String::new(), true);
        assert_eq!(out, "ok\nplain tail");
    }

    #[test]
    fn redact_output_with_an_empty_redactor_still_guards_the_tail() {
        let empty = Some(SecretRedactor::new(&HashMap::new()));
        let (out, _) = redact_output(&empty, "x ghp_ab".into(), String::new(), true);
        assert!(
            out.ends_with(chela_context::redactor::INCOMPLETE_GUARD_NOTICE),
            "{out}"
        );
    }

    #[test]
    fn a_timed_out_bash_capture_ending_in_a_token_front_is_cut() {
        let _cwd_guard = crate::test_env_lock();
        let mut request = input("printf 'built\\n'; printf 'ghp_%s' abcdefghij; sleep 60");
        request.timeout = Some(PARTIAL_OUTPUT_TIMEOUT_MS);
        let output = execute_bash(request).expect("bash command should execute");
        assert!(output.interrupted);
        assert!(
            !output.stdout.contains("ghp_abcdefghij"),
            "{:?}",
            output.stdout
        );
        assert!(output.stdout.starts_with("built"), "{:?}", output.stdout);
        assert!(
            output
                .stdout
                .contains(chela_context::redactor::INCOMPLETE_GUARD_NOTICE),
            "{:?}",
            output.stdout
        );
    }

    #[test]
    fn a_configured_secret_and_a_shape_in_one_output_both_get_their_marker() {
        let r = SecretRedactor::new(&HashMap::from([(
            "DEPLOY".to_string(),
            "zz-deploy-secret-value-0123".to_string(),
        )]));
        let (out, _) = redact_output(
            &Some(r),
            format!("a zz-deploy-secret-value-0123 b {}", token404()),
            String::new(),
            false,
        );
        let message = chela_context::ConversationMessage::tool_result("tu", "bash", out, false);
        let text = message.plain_text();
        assert!(
            text.ends_with("a [REDACTED:DEPLOY] b [REDACTED:github-token]"),
            "{text}"
        );
    }
}
