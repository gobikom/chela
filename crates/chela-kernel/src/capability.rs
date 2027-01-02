//! Capability ceiling (chela#1388 P3-a1a, invariant I2).
//!
//! **I2 — a child never holds a capability its parent lacks.** [`Ceiling::admit`] mints a
//! [`Granted`] only if the request is `⊑` the parent's [`Capabilities`] (a field the order does
//! not model fails closed with [`CeilingViolation::Unmodeled`]), and [`Granted::render`] turns it
//! into a [`PreparedSpawn`]. [`PreparedSpawn::spawn_with`] is the guarded child spawn (P3-a1b,
//! #48): it builds the `Command` itself from the rendered data and a plain-data [`SpawnRequest`]
//! whose every flag and env key is on an allow-list; the caller never holds the `Command`. The
//! live `agent` launcher (chela-tools subagent.rs `run_parsed_if`) spawns every child through it
//! (P3-b1b).
//!
//! Trust boundary: the ceiling defends against adapter logic bugs and model- or ledger-supplied
//! requests, not against hostile Rust code in this workspace (same as `TaskGuard` and policy).
//! I2-budget (P3-a2b): with [`Ceiling::with_budget`], `admit` carves a share of the parent's
//! remaining task allowance (D-a), `render` writes the carve into [`TASK_BUDGET_ENV`], and
//! `spawn_with` charges the carve on the final `Ok` or refunds it on every error, drop or
//! panic. Without `with_budget` the key is pinned to the parent's value as before ("pinned
//! unless rendered", chela#139 fix round 1 A1); a wired budget whose ledger has no task cap
//! removes it, so the child is uncapped.
//!
//! Paths: the parent holds its roots in the canonical form it resolved once at startup. `admit`
//! grants that stored form and never a root's current target: a held root that no longer
//! canonicalises to itself has moved and is refused (`RootMoved`), and a requested path is
//! matched against the stored forms. `spawn_with` re-checks each granted root the same way.
//! The child's cwd is pinned by an fd and re-verified in the child right before exec.
//!
//! I2-roots (chela#114): the child's confinement roots are exactly these strings, its default
//! task-state root included ([`TASK_STATE_ROOT_ENV`]): it stores them verbatim and never
//! resolves a root a second time, and it refuses to start unless each still resolves to itself
//! and has the `dev:ino` the parent saw ([`ROOT_IDS_ENV`]). After startup, a root replaced by a
//! symlink refuses access, never widens it, in every file tool that opens through the
//! per-access walk and handle check (chela-tools `resolve_confined` and
//! `verify_handle_matches_path`: read, write, edit, grep, `content_store`). `glob_search`
//! re-resolves every entry it returns, but lists a directory by path a second time and is
//! NOT handle-anchored: a swap between the resolve and the list can leak a skipped-entry
//! count and the mtime order, never a name or content (chela#132). A real
//! directory renamed into a root's path after startup is used: access stays under the stored
//! string, which is not an escape. Threat model: the file tools cannot swap a root; confined
//! bash can rename what its workspace contains (in scope, covered as above), an outside
//! same-uid process is outside the trust boundary. fd-anchored roots: chela#115.

use std::collections::BTreeSet;
#[cfg(target_os = "linux")]
use std::ffi::CStr;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::ffi::CString;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use chela_context::paid_budget::{micros_to_usd, Carve, ChildReserve, TaskGuard};

/// The nested-spawn tool: never granted to a child.
const AGENT_TOOL: &str = "agent";
/// The mailbox tool: granted only through [`Granted::mailbox`], never requested.
const MAILBOX_TOOL: &str = "msg_send";
pub const PARENT_SESSION_ENV: &str = "CHELA_PARENT_SESSION_ID";
/// Set to `1` on every rendered launch, last, so no caller sets or clears it: the child knows
/// it is a subagent and takes its `--trusted-path` roots only in canonical form (chela main).
pub const SUBAGENT_ENV: &str = "CHELA_SUBAGENT";
/// chela#712: the child flag carrying the parent session's hooks fingerprint.
pub const HOOKS_FINGERPRINT_FLAG: &str = "--hooks-fingerprint";
/// chela#712: the child's refusal when its hooks differ from the session's.
pub const HOOKS_CHANGED: &str = "the hooks in config.json changed since this session started, so the sub-agent was not started; restart chela to use the new hooks";
/// chela#712: the child's refusal when an older parent did not pass a fingerprint.
pub const HOOKS_FINGERPRINT_MISSING: &str = "the sub-agent was started without a hooks fingerprint (the parent chela is older); restart chela";
/// chela#712: the parent's clear error when an older child rejects the flag.
pub const HOOKS_UNSUPPORTED: &str =
    "the sub-agent binary is older than this session and cannot check the hooks; restart chela";
/// Render-owned: the parent's canonical default task-state root, set by `render` (removed when
/// the parent holds none). A subagent confines to this exact string and refuses to start unless
/// its own default root resolves to it.
pub const TASK_STATE_ROOT_ENV: &str = "CHELA_SUBAGENT_TASK_STATE_ROOT";
/// Render-owned: the [`RootIds`] of the granted roots (task-state root first), taken by
/// `spawn_with` right after its re-check; a subagent refuses to start unless
/// [`RootIds::verify`] matches its own (the one writer and reader of the value, chela#136).
pub const ROOT_IDS_ENV: &str = "CHELA_SUBAGENT_ROOT_IDS";
/// Render-owned (chela#131 v3): the parent's ping-reply mailbox root, set by `render` (removed
/// when the parent holds none). A subagent takes this exact string as its own mailbox root
/// and never derives one from its HOME, so parent and child share one mailbox.
pub const PING_REPLY_ROOT_ENV: &str = "CHELA_SUBAGENT_PING_REPLY_ROOT";
/// Pinned unless rendered (chela#139 fix round 1, A1): with no budget ceiling wired, the key
/// is pinned to the parent's value, as before the carve existed. With [`Ceiling::with_budget`]
/// a carve is rendered as its plain decimal USD (`micros_to_usd`); a wired budget whose ledger
/// has no task cap removes the key. A caller never sets it.
pub const TASK_BUDGET_ENV: &str = "CHELA_TASK_BUDGET_USD";
/// Default share of the parent's remaining task allowance carved for a child (D-a).
pub const DEFAULT_SUBAGENT_BUDGET_SHARE: f64 = 0.25;

/// Env the rendered launch data lists for removal, since each can undo a narrowed grant (the
/// sandbox ones steer mounts and filesystem mode). `spawn_with` applies it.
const SCRUBBED_ENV: [&str; 6] = [
    "CHELA_TRUSTED_PATHS",
    "CHELA_POLICY_OVERRIDE",
    "CHELA_SANDBOX_ALLOWED_MOUNTS",
    "CHELA_SANDBOX_FILESYSTEM_MODE",
    "CHELA_SANDBOX_INNER_NAMES",
    "CHELA_SANDBOX_NO_LOGIN",
];

/// The flags a caller may pass, each with one value: exactly what the live `agent` launch
/// passes besides the rendered ones (chela-tools subagent.rs `run_parsed_if`). Any other token is
/// refused, so a capability flag the child parser accepts cannot be smuggled in.
///
/// `--mcp` (and `--recall`) stay refused, and `render` never emits them (chela#157 110.1a,
/// operator decision): each starts servers, that is runs operator-configured commands, and
/// `--mcp NAME` starts even an `autoload: false` server the parent never started. The child's
/// MCP tools are already bounded by the rendered `--tools`, which holds only the parent's.
const ALLOWED_CHILD_FLAGS: [&str; 4] = [
    "--prompt-file",
    "--result",
    "--model",
    "--system-prompt-file",
];

/// The env keys a caller may set: the live launch's operational keys (subagent.rs `run_parsed_if`)
/// plus the ExecWorker session-id file and the supervisor's one-shot irreversible grant.
/// A caller cannot set any other key, nor remove or clear any.
const ALLOWED_CHILD_ENV: [&str; 7] = [
    "CHELA_EVENT_LOG",
    "CHELA_SUBAGENT_FULL_TEXT",
    "CHELA_PARENT_CALL_ID",
    "CHELA_AGENT_ID",
    "CHELA_SESSION_NAME",
    "CHELA_SESSION_ID_FILE",
    crate::worker::IRREVERSIBLE_GRANT_ENV,
];

/// Inherited env that grants a capability (a fetch carve-out, commands run on `done` or after an
/// edit, the binary nested launches exec): removed from the child unless `render` sets it. With
/// [`SCRUBBED_ENV`], [`PARENT_SESSION_ENV`] and every `CHELA_INNER_*` sandbox carrier.
/// `PARENT_PID_ENV` is set only by the kernel, for [`SpawnRequest::die_with_parent`] on macOS.
const DENIED_CHILD_ENV: [&str; 7] = [
    "CHELA_TERMINAL_CHAT",
    "CHELA_INPUT_EVENTS",
    "CHELA_ALLOW_PRIVATE_FETCH",
    "CHELA_VERIFY_COMMANDS",
    "CHELA_TEST_AFTER_EDIT",
    "CHELA_BIN",
    PARENT_PID_ENV,
];
/// The pid a macOS child watches to die with its parent (chela-tools `watch_parent`).
const PARENT_PID_ENV: &str = "CHELA_SUBAGENT_PARENT_PID";
const DENIED_CHILD_ENV_PREFIX: &str = "CHELA_INNER_";

/// Env set to the parent's own value (or removed when the parent has none). Each selects the
/// config, trusted root and state the child loads, or is a restriction (confinement required,
/// budget caps, no user instructions) that removing would widen; a caller never sets one.
///
/// [`TASK_BUDGET_ENV`] is here as "pinned unless rendered" (chela#139 fix round 1, A1): pinned
/// to the parent's value when no budget ceiling is wired (the behaviour before the carve);
/// overridden by `render` with the carve when a budget is wired and a carve admitted; removed
/// by `render` when a budget is wired and the ledger has no task cap.
///
/// The four `XDG_*` base-directory keys (157-105.3) select where the child reads its config
/// (secrets, model registry) and keeps its session store and TUI state (`XDG_CACHE_HOME` is
/// not read today and is pinned with the rest), so they are pinned like `HOME`: the child gets
/// the parent's exact value, and a key the parent has unset is removed (the child then falls
/// back to its `HOME`-derived default, as the parent does).
const PINNED_CHILD_ENV: [&str; 16] = [
    "HOME",
    "CHELA_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "CHELA_STORE_DIR",
    "CHELA_REQUIRE_CONFINEMENT",
    "CHELA_NO_USER_INSTRUCTIONS",
    "CHELA_RUN_BUDGET",
    "CHELA_TASK_BUDGET_USD",
    "CHELA_BUDGET_MAX_OUTPUT_TOKENS",
    "CHELA_PAID_BUDGET_MODE",
    "CHELA_PAID_BUDGET_PERIOD",
    "CHELA_PAID_BUDGET_USD_PER_PERIOD",
    "CHELA_PAID_BUDGET_WARN_PERCENT",
];

/// The budget keys of [`PINNED_CHILD_ENV`]: the run, task and paid-API caps pinned for
/// chela children (chela#43 P4-c1 review round 1 M2; explicit const per #196 Low — a
/// `contains("BUDGET")` filter would silently omit a future budget key named otherwise).
/// A parent whose own env carries any of them runs under a cap a foreign child does not
/// enforce, so [`Granted::foreign_admissible`] refuses with `run-budget`.
const PINNED_BUDGET_ENV: [&str; 7] = [
    "CHELA_RUN_BUDGET",
    "CHELA_TASK_BUDGET_USD",
    "CHELA_BUDGET_MAX_OUTPUT_TOKENS",
    "CHELA_PAID_BUDGET_MODE",
    "CHELA_PAID_BUDGET_PERIOD",
    "CHELA_PAID_BUDGET_USD_PER_PERIOD",
    "CHELA_PAID_BUDGET_WARN_PERCENT",
];

/// The fixed, ordered budget keys used by foreign admission (also for key-only diagnostics).
pub fn pinned_budget_env() -> impl Iterator<Item = &'static str> {
    PINNED_BUDGET_ENV.into_iter()
}

/// `agent` or `msg_send` under any spelling (case, `-` for `_`): never held by a child.
fn reserved_tool(name: &str) -> Option<&'static str> {
    let key = name.to_ascii_lowercase().replace('-', "_");
    [AGENT_TOOL, MAILBOX_TOOL].into_iter().find(|t| *t == key)
}

/// One `--tools` list token as the child CLI splits it: non-empty, no `,`, no whitespace.
fn tool_token_ok(name: &str) -> bool {
    !name.is_empty() && !name.contains(',') && !name.contains(char::is_whitespace)
}

/// Policy strictness: `Headless < AllowAll` (lower is stricter).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolicyLevel {
    Headless,
    AllowAll,
}

impl PolicyLevel {
    fn flag(self) -> &'static str {
        ["headless", "allow-all"][usize::from(self == Self::AllowAll)]
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "headless" => Some(Self::Headless),
            "allow-all" => Some(Self::AllowAll),
            _ => None,
        }
    }
}

/// Everything the parent holds that a child could inherit. `gh_flags` / `tmux_flags` are the
/// opaque `SandboxGh::flags()` / `SandboxTmux::flags()` output: equality only.
#[derive(Clone, Debug)]
pub struct Capabilities {
    pub tools: BTreeSet<String>,
    pub policy: PolicyLevel,
    /// `false` with `AllowAll` renders no `--policy` flag (an auto-detected allow-all, #750).
    pub policy_explicit: bool,
    pub profile: Option<String>,
    /// The parent's roots in the canonical form it resolved once at startup
    /// (`ConfinementContext`). `admit` grants this form and refuses a root that no longer
    /// canonicalises to itself (`RootMoved`); it never grants a root's current target.
    pub trusted_paths: Vec<PathBuf>,
    /// The parent's default task-state root, canonical like `trusted_paths` and checked the
    /// same way; always granted (a request cannot drop or narrow it) and rendered as
    /// [`TASK_STATE_ROOT_ENV`].
    pub task_state_root: Option<PathBuf>,
    /// chela#131 v3: the parent's ping-reply mailbox root, canonical like `task_state_root`
    /// and checked the same way at admit, but optional: a usable one is always granted and
    /// rendered as [`PING_REPLY_ROOT_ENV`]; an unusable one (gone, moved) is not granted and
    /// never refuses the spawn: the child has no mailbox, and the grant records why
    /// ([`Granted::mailbox_off`], for the launcher to report, chela#155).
    pub ping_reply_root: Option<PathBuf>,
    pub sandbox: Option<String>,
    pub gh_flags: Vec<String>,
    pub tmux_flags: Vec<String>,
    /// The parent's approval set, rendered iff `attended` (#1202).
    pub approval_tools: BTreeSet<String>,
    pub attended: bool,
    pub subscription_auth: bool,
    /// The parent's own session, the only source of the child's mailbox channel.
    pub session_id: Option<String>,
}

/// The narrowing a caller asks for. `None` means "inherit the parent's value". The field set is
/// closed: `attended`, approval, auth, gh/tmux flags and the mailbox come from the parent only.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub tools: Option<Vec<String>>,
    pub policy: Option<String>,
    pub profile: Option<String>,
    pub trusted_paths: Option<Vec<String>>,
    pub sandbox: Option<String>,
}

const REQUEST_FIELDS: [&str; 5] = ["tools", "policy", "profile", "trusted_paths", "sandbox"];

impl Request {
    /// Parse the `caps` object of a spec. Absent (`null`) is `Request::default()` (inherit, C13);
    /// any key outside the closed field set is `Unmodeled(key)` (C12, C29).
    pub fn from_json(value: &serde_json::Value) -> Result<Self, CeilingViolation> {
        let Some(map) = value.as_object() else {
            return if value.is_null() {
                Ok(Self::default())
            } else {
                Err(CeilingViolation::Malformed("caps".into()))
            };
        };
        if let Some(key) = map.keys().find(|k| !REQUEST_FIELDS.contains(&k.as_str())) {
            return Err(CeilingViolation::Unmodeled(key.clone()));
        }
        let bad = |k: &str| CeilingViolation::Malformed(k.into());
        let strings = |k: &str| -> Result<Option<Vec<String>>, CeilingViolation> {
            map.get(k)
                .filter(|v| !v.is_null())
                .map(|v| serde_json::from_value(v.clone()).map_err(|_| bad(k)))
                .transpose()
        };
        let text = |k: &str| -> Result<Option<String>, CeilingViolation> {
            map.get(k)
                .filter(|v| !v.is_null())
                .map(|v| v.as_str().map(str::to_owned).ok_or_else(|| bad(k)))
                .transpose()
        };
        Ok(Self {
            tools: strings("tools")?,
            policy: text("policy")?,
            profile: text("profile")?,
            trusted_paths: strings("trusted_paths")?,
            sandbox: text("sandbox")?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CeilingViolation {
    Tools {
        extra: Vec<String>,
    },
    NestedAgent,
    Policy,
    Profile,
    Path {
        path: String,
        why: PathWhy,
    },
    Sandbox,
    /// No task allowance remains to carve a child's share (I2-budget, D-a).
    BudgetExhausted,
    /// The task-budget guard refused a carve for a reason other than exhaustion (an amount
    /// it rejects, or a ledger failure); the text names the cause (chela#139 fix round 1, A1).
    Budget(BudgetCause),
    /// A trusted root the parent holds cannot bound anything (chela#1414).
    HeldRoot {
        why: HeldRootWhy,
    },
    /// A held root that does not resolve at admit.
    RootUnresolved {
        path: String,
        kind: std::io::ErrorKind,
    },
    /// A held root that resolves, but not to itself: it (or a component) moved or became a
    /// symlink since the parent resolved it, or it was never stored canonical.
    RootMoved {
        path: String,
    },
    /// A key the closed field set does not contain.
    Unmodeled(String),
    /// A modelled field with a value of the wrong type, or a string that does not parse.
    Malformed(String),
    /// The grant needs enforcement of `what` (`budget`, `tools`, `paths`, `network`) that
    /// the worker cannot provide (chela#43 P4-a, X4: fail closed before spawn).
    Unenforceable {
        what: &'static str,
    },
}

/// Why a held parent root was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldRootWhy {
    Empty,
    Relative,
    NotUtf8,
}

/// Why a trusted path was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathWhy {
    /// Resolves, but not to or under a parent root.
    Outside,
    /// Does not resolve (missing, permission, ...); the io kind is kept.
    Unresolvable(std::io::ErrorKind),
    /// The resolved path cannot be rendered as UTF-8 argv.
    NotUtf8,
}

impl std::fmt::Display for PathWhy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Outside => f.write_str("not under a parent root"),
            Self::Unresolvable(kind) => write!(f, "does not resolve: {kind}"),
            Self::NotUtf8 => f.write_str("not UTF-8"),
        }
    }
}

/// Why the task-budget guard refused a carve for a reason other than exhaustion (chela#145
/// item 7). Callers match on the variant, never on the text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BudgetCause {
    /// The guard rejected the requested amount.
    InvalidAmount,
    /// The ledger itself failed (storage, path, clock); the text names the failure.
    Ledger(String),
    /// Any other guard error; the text names it.
    Other(String),
}

impl std::fmt::Display for BudgetCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidAmount => f.write_str("invalid amount"),
            Self::Ledger(text) | Self::Other(text) => f.write_str(text),
        }
    }
}

impl CeilingViolation {
    /// The typed cause of a [`CeilingViolation::Budget`], `None` for every other violation.
    #[must_use]
    pub fn budget_cause(&self) -> Option<&BudgetCause> {
        match self {
            Self::Budget(cause) => Some(cause),
            _ => None,
        }
    }
}

/// Requested strings are printed with `{:?}` escaping, never raw (a newline or escape sequence
/// in a request cannot forge log or terminal text).
impl std::fmt::Display for CeilingViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tools { extra } => write!(f, "tools exceed the parent's: {extra:?}"),
            Self::NestedAgent => f.write_str("a child may not hold the agent tool"),
            Self::Policy => f.write_str("policy is more permissive than the parent's"),
            Self::Profile => f.write_str("profile must equal the parent's"),
            Self::Path { path, why } => write!(f, "trusted path refused ({why}): {path:?}"),
            Self::Sandbox => f.write_str("sandbox must equal the parent's"),
            Self::BudgetExhausted => f.write_str("task budget exhausted: no allowance for a child"),
            Self::Budget(reason) => write!(f, "task budget carve refused: {reason}"),
            Self::HeldRoot { why } => write!(f, "a parent trusted root is unusable: {why:?}"),
            Self::RootUnresolved { path, kind } => {
                write!(
                    f,
                    "a parent trusted root does not resolve ({kind}): {path:?}"
                )
            }
            Self::RootMoved { path } => {
                write!(
                    f,
                    "a parent trusted root no longer resolves to itself: {path:?}"
                )
            }
            Self::Unmodeled(field) => write!(f, "field not modelled by the ceiling: {field:?}"),
            Self::Malformed(field) => write!(f, "field is malformed: {field:?}"),
            Self::Unenforceable { what } => {
                write!(
                    f,
                    "grant needs {what} enforcement the worker cannot provide"
                )
            }
        }
    }
}

impl std::error::Error for CeilingViolation {}

/// The capability dimensions a [`Worker`] can enforce on a [`Granted`] (chela#43 P4-a, X4).
/// A transport that cannot enforce a dimension a grant needs must be refused before spawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Enforces {
    pub budget: bool,
    pub tools: bool,
    pub paths: bool,
    pub network: bool,
}

impl Enforces {
    /// The worker enforces all four dimensions.
    pub const ALL: Self = Self {
        budget: true,
        tools: true,
        paths: true,
        network: true,
    };
    /// The worker enforces no dimension: only an unrestricted grant may run.
    pub const NONE: Self = Self {
        budget: false,
        tools: false,
        paths: false,
        network: false,
    };
}

/// Refuse the first dimension `needs` requires and `has` lacks, in the fixed order
/// `budget`, `tools`, `paths`, `network` (chela#43 P4-a, X4).
///
/// The error is the missing dimension's static name (`budget`, `tools`, `paths`, `network`):
/// the only failure mode, so a caller formats `unenforceable:<what>` with no dead arm (GG
/// review round 2). [`CeilingViolation::Unenforceable`] carries the same name in the
/// `CeilingViolation` display contract.
pub fn check_enforceable(needs: Enforces, has: Enforces) -> Result<(), &'static str> {
    let order = [
        (needs.budget, has.budget, "budget"),
        (needs.tools, has.tools, "tools"),
        (needs.paths, has.paths, "paths"),
        (needs.network, has.network, "network"),
    ];
    for (needed, available, what) in order {
        if needed && !available {
            return Err(what);
        }
    }
    Ok(())
}

/// The share a wired budget ceiling asked for and the share it stored (chela#139 fix round 1,
/// A1). D-a clamps an invalid share (NaN, non-positive, above 1) into (0, 1]; `adjusted` tells
/// the caller to warn that it was changed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BudgetShare {
    /// The share the caller passed.
    pub requested: f64,
    /// The share the ceiling stores and carves with.
    pub effective: f64,
    /// True when the requested share was invalid or out of (0, 1] and had to be adjusted.
    pub adjusted: bool,
}

/// A non-chela CLI the kernel can launch gate-only (chela#43 P4-c1). Closed set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ForeignKind {
    /// `claude -p` stream-json mode (prompt on stdin).
    ClaudePrint,
}

impl ForeignKind {
    /// Kernel-owned static argv (the prompt goes on stdin; the caller passes no flag).
    fn template(self) -> &'static [&'static str] {
        match self {
            Self::ClaudePrint => &["-p", "--output-format", "stream-json", "--verbose"],
        }
    }

    /// chela#451: the inherited names this kind's child loses, keyed by kind so a future kind
    /// gets its own keep-list instead of Claude's.
    fn scrub_keys(self, keys: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
        match self {
            Self::ClaudePrint => chela_policy::child_env::foreign_claude_scrub_keys(keys),
        }
    }
}

/// Why a foreign render was refused (chela#43 P4-c1): static tokens only, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForeignRefusal {
    /// The grant carries a restriction a foreign child cannot enforce: static field name.
    Restricted(&'static str),
    /// The model failed `validate_foreign_model` (the bad value is never echoed).
    Model,
    /// No program is registered for this kind on the ceiling that admitted the grant.
    NoProgram,
}

impl std::fmt::Display for ForeignRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Restricted(what) => write!(f, "foreign:restricted:{what}"),
            Self::Model => f.write_str("foreign:model"),
            Self::NoProgram => f.write_str("foreign:no-program"),
        }
    }
}

impl std::error::Error for ForeignRefusal {}

/// A foreign model token: 1..=64 bytes, not starting with `-`, all in
/// `[A-Za-z0-9._:-]`.
fn validate_foreign_model(m: &str) -> bool {
    let bytes = m.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0] != b'-'
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// The parent's ceiling. `normalize` maps tool aliases (`Bash`, `Read`) to chela names; the
/// kernel cannot depend on chela-tools, so the caller injects it.
#[derive(Clone, Debug)]
pub struct Ceiling {
    parent: Capabilities,
    normalize: fn(&str) -> String,
    programs: Vec<PathBuf>,
    /// Parent-only foreign program registry (chela#43 P4-c1), never merged into `programs`.
    foreign_programs: Vec<(ForeignKind, PathBuf)>,
    exe: Result<PathBuf, std::io::ErrorKind>,
    dropped: Vec<String>,
    budget: Option<(Arc<TaskGuard>, f64)>,
    /// Parent-construction opt-in for foreign renders (chela#43 P4-c1 review round 1 M1):
    /// true only when the parent itself runs with no `--tools` bound, no profile and
    /// `AllowAll`. Default false, so every foreign render is refused (`tools`) until the
    /// parent opts in with [`Self::with_unrestricted_tools`].
    tools_unrestricted: bool,
    /// Parent-construction marker (chela#43 P4-c3): the parent runs under a paid-budget cap
    /// the kernel cannot delegate to a foreign child, so [`Granted::foreign_admissible`]
    /// refuses `run-budget`. Set only by [`Self::with_run_cap`].
    run_capped: bool,
    /// No budget guard is wired, but the child is uncapped rather than "not wired":
    /// [`Self::carve_budget`] returns `Uncapped` instead of `NotWired`, so the dedicated
    /// foreign ceiling passes the `budget` check without a ledger. Set only by
    /// [`Self::with_budget_uncapped`]; a [`Self::with_budget`] guard, when also present,
    /// still decides the carve normally.
    budget_uncapped: bool,
    /// chela#712: the hooks fingerprint the parent session froze at its start; rendered as
    /// `--hooks-fingerprint` so a child whose own hooks differ refuses to start.
    hooks_fingerprint: Option<String>,
}

impl Ceiling {
    /// The parent's tools are normalised like requested ones; a name that is not one CLI token,
    /// or is `agent` / `msg_send` under any spelling, is dropped, so neither inherit nor
    /// narrowing can carry it (chela#1414).
    #[must_use]
    pub fn new(mut parent: Capabilities, normalize: fn(&str) -> String) -> Self {
        let (tools, dropped): (Vec<_>, Vec<_>) = (std::mem::take(&mut parent.tools))
            .into_iter()
            .map(|t| (normalize(&t), t))
            .partition(|(n, _)| tool_token_ok(n));
        parent.tools = (tools.into_iter().map(|(n, _)| n))
            .filter(|t| reserved_tool(t).is_none())
            .collect();
        let dropped = dropped.into_iter().map(|(_, t)| t).collect();
        // The running chela binary, canonical, is the approved child program by default; a
        // failure to resolve it is kept and reported by the spawn (`NoApprovedProgram`).
        let exe = std::env::current_exe().and_then(std::fs::canonicalize);
        Self {
            parent,
            normalize,
            programs: Vec::new(),
            foreign_programs: Vec::new(),
            exe: exe.map_err(|e| e.kind()),
            dropped,
            budget: None,
            tools_unrestricted: false,
            run_capped: false,
            budget_uncapped: false,
            hooks_fingerprint: None,
        }
    }

    /// chela#712: carry the session's hooks fingerprint to every child it renders.
    #[must_use]
    pub fn with_hooks_fingerprint(mut self, fingerprint: String) -> Self {
        self.hooks_fingerprint = Some(fingerprint);
        self
    }

    /// The parent tools [`Self::new`] dropped because they are not one CLI token (as given),
    /// for the parent to warn about once; `agent` / `msg_send` are dropped by design, not here.
    #[must_use]
    pub fn dropped_tools(&self) -> &[String] {
        &self.dropped
    }

    /// The parent's normalised tool set (what an inheriting child gets).
    #[must_use]
    pub fn tools(&self) -> &BTreeSet<String> {
        &self.parent.tools
    }

    /// Whether a child gets [`Self::approval_tools`] and so refuses them.
    #[must_use]
    pub fn attended(&self) -> bool {
        self.parent.attended
    }

    /// The parent's approval tool set (rendered to an attended child).
    #[must_use]
    pub fn approval_tools(&self) -> &BTreeSet<String> {
        &self.parent.approval_tools
    }

    /// The paid-API task guard this ceiling carves from (chela#43 P3-a2b-2), if a budget is
    /// wired. Lets the wiring check (chela main) prove the ceiling and the paid-budget client
    /// hold the same `Arc`: one task balance for parent spend and live child carves.
    #[must_use]
    pub fn budget_guard(&self) -> Option<&Arc<TaskGuard>> {
        self.budget.as_ref().map(|(guard, _)| guard)
    }

    /// Approve more absolute programs a child may run (e.g. a test's fake chela). Only the
    /// parent's construction calls this; a grant cannot add one. Each is resolved once, here
    /// (#106): the file it names now is the one approved, so a symlink retargeted later is
    /// refused. A program need not exist: a missing one is approved as written and its spawn
    /// fails with `SpawnError::Io`.
    ///
    /// # Errors
    /// A relative program, `InvalidInput` (a relative path would resolve under the child's cwd).
    pub fn with_programs(mut self, programs: &[PathBuf]) -> std::io::Result<Self> {
        if let Some(rel) = programs.iter().find(|p| !p.is_absolute()) {
            let msg = format!("child program must be absolute: {}", rel.display());
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg));
        }
        let resolved = |p: &PathBuf| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        self.programs.extend(programs.iter().map(resolved));
        Ok(self)
    }

    /// Register a foreign program for `kind` (chela#43 P4-c1). Parent construction only; the
    /// registry is separate from [`Self::with_programs`] and never implies a tool restriction.
    /// The path is resolved once, here, exactly like [`Self::with_programs`] (a symlink
    /// retargeted later is refused).
    ///
    /// # Errors
    /// A relative program, `InvalidInput` (a relative path would resolve under the child's cwd).
    pub fn with_foreign_program(
        mut self,
        kind: ForeignKind,
        program: &Path,
    ) -> std::io::Result<Self> {
        if !program.is_absolute() {
            let msg = format!(
                "foreign child program must be absolute: {}",
                program.display()
            );
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg));
        }
        let resolved = std::fs::canonicalize(program).unwrap_or_else(|_| program.to_path_buf());
        self.foreign_programs.push((kind, resolved));
        Ok(self)
    }

    /// Declare that the parent itself runs with no `--tools` bound, no profile and `AllowAll`
    /// (chela#43 P4-c1 review round 1 M1; P4-c2 wires it). Call it only then: without this
    /// opt-in every foreign render is refused as `tools` (fail closed), and a request that
    /// narrows tools is refused as `tools` whatever this says.
    #[must_use]
    pub fn with_unrestricted_tools(mut self) -> Self {
        self.tools_unrestricted = true;
        self
    }

    /// Mark the ceiling as running under a paid-budget cap the kernel cannot delegate to a
    /// foreign child (chela#43 P4-c3, #196): every foreign admission is refused
    /// `run-budget` (after `budget`, before `policy`). Parent-construction only; copied
    /// into the [`Granted`] at admit.
    #[must_use]
    pub fn with_run_cap(mut self) -> Self {
        self.run_capped = true;
        self
    }

    /// No budget ledger is wired, but an admitted child is uncapped rather than "not
    /// wired" (chela#43 P4-c3): [`Self::carve_budget`] returns `Uncapped` so the dedicated
    /// foreign ceiling passes the `budget` check without a guard. A [`Self::with_budget`]
    /// guard, when also present, still wins and carves normally.
    #[must_use]
    pub fn with_budget_uncapped(mut self) -> Self {
        self.budget_uncapped = true;
        self
    }

    /// Carve each admitted child's task budget from `guard` (I2-budget, D-a). `share` is the
    /// child's fraction of the parent's remaining task allowance, clamped into (0, 1]: a NaN
    /// or non-positive share is [`DEFAULT_SUBAGENT_BUDGET_SHARE`], anything above one is one.
    /// A ledger with no task cap leaves the child uncapped (and removes the key). Only the
    /// paid-API `TaskGuard` is carved; `ProactiveBudget.max_usd` is a different budget (the
    /// session USD for proactive mode) and is not folded in (D-c).
    ///
    /// Returns the ceiling and a [`BudgetShare`] recording the requested and effective share
    /// and whether the input was adjusted, so a caller can warn on an invalid value
    /// (chela#139 fix round 1, A1).
    #[must_use]
    pub fn with_budget(mut self, guard: Arc<TaskGuard>, share: f64) -> (Self, BudgetShare) {
        let effective = if share.is_nan() || share <= 0.0 {
            DEFAULT_SUBAGENT_BUDGET_SHARE
        } else {
            share.min(1.0)
        };
        self.budget = Some((guard, effective));
        let outcome = BudgetShare {
            requested: share,
            effective,
            adjusted: effective != share,
        };
        (self, outcome)
    }

    /// Mint a [`Granted`] iff `req ⊑ ceiling`; fail closed otherwise.
    pub fn admit(&self, req: &Request) -> Result<Granted, CeilingViolation> {
        let p = &self.parent;
        let malformed = |k: &str| CeilingViolation::Malformed(k.into());
        let tools: BTreeSet<String> = match &req.tools {
            None => p.tools.clone(),
            Some(list) => {
                let want: BTreeSet<String> = list.iter().map(|t| (self.normalize)(t)).collect();
                if !want.iter().all(|t| tool_token_ok(t)) {
                    return Err(malformed("tools"));
                }
                match want.iter().find_map(|t| reserved_tool(t)) {
                    Some(AGENT_TOOL) => return Err(CeilingViolation::NestedAgent),
                    Some(t) => return Err(CeilingViolation::Unmodeled(t.into())),
                    None => {}
                }
                let extra: Vec<String> = want.difference(&p.tools).cloned().collect();
                if !extra.is_empty() {
                    return Err(CeilingViolation::Tools { extra });
                }
                want
            }
        };

        // A string that does not parse is `Malformed`; one that parses but exceeds the parent
        // keeps its field's own cause. Held profile and sandbox values are parsed too, so an
        // invalid one is never copied into a grant.
        let (policy, policy_explicit) = match req.policy.as_deref() {
            None => (p.policy, p.policy_explicit),
            Some(s) => match PolicyLevel::parse(s).ok_or_else(|| malformed("policy"))? {
                level if level <= p.policy => (level, level != p.policy || p.policy_explicit),
                _ => return Err(CeilingViolation::Policy),
            },
        };

        // The child CLI's own `--profile` parser.
        let profile_ok = |s: &String| chela_policy::profile_tiers(s).is_some();
        let held_and_asked = [&p.profile, &req.profile];
        if !held_and_asked.into_iter().flatten().all(profile_ok) {
            return Err(malformed("profile"));
        }
        let profile = match &req.profile {
            None => p.profile.clone(),
            Some(s) if p.profile.as_deref() == Some(s) => Some(s.clone()),
            Some(_) => return Err(CeilingViolation::Profile),
        };

        // Every held root is checked before either branch reads one (I1): an empty or relative
        // root bounds nothing, and a moved one is not the root the parent resolved, so no
        // request is admitted while the parent holds one.
        let held: Vec<&str> = (p.trusted_paths.iter())
            .map(|r| held_root_ok(r))
            .collect::<Result<_, _>>()?;
        let held: Vec<String> = held
            .into_iter()
            .map(stored_root)
            .collect::<Result<_, _>>()?;
        let task_state_root = (p.task_state_root.as_deref())
            .map(|r| held_root_ok(r).and_then(stored_root))
            .transpose()?;
        // chela#131 A1 (M2): the mailbox is optional, so a held mailbox root that is gone or
        // moved never blocks the spawn: the child gets no mailbox (the key is removed at
        // render) and its mailbox tools refuse, naming that it is off in the parent. The cause
        // is kept in the grant for the launcher to report (chela#155), never only on stderr.
        let held_mailbox = p.ping_reply_root.as_deref();
        let mailbox_root = held_mailbox.map(|r| held_root_ok(r).and_then(stored_root));
        let (ping_reply_root, mailbox_off) = match mailbox_root {
            Some(Ok(root)) => (Some(root), None),
            Some(Err(why)) => (None, Some(why.to_string())),
            None => (None, None),
        };
        // One canonical form from here on: rendered, re-checked before exec and matched by the
        // cwd check, so the child trusts exactly the path the parent checked. A request that
        // carries `trusted_paths` narrowed them, even to empty (GG review round 2), so the
        // flag is set whenever `narrow_paths` runs.
        let (trusted_paths, paths_narrowed) = match &req.trusted_paths {
            None => (held, false),
            Some(list) => (self.narrow_paths(list, &held)?, true),
        };
        let tools_narrowed = req.tools.is_some();

        for s in [&p.sandbox, &req.sandbox].into_iter().flatten() {
            s.parse::<crate::config::SandboxPreset>()
                .map_err(|_| malformed("sandbox"))?;
        }
        let sandbox = match (&p.sandbox, &req.sandbox) {
            (parent, None) => parent.clone(),
            (Some(parent), Some(s)) if parent == s => Some(s.clone()),
            _ => return Err(CeilingViolation::Sandbox),
        };

        let budget = self.carve_budget()?;
        Ok(Granted {
            tools,
            tools_narrowed,
            paths_narrowed,
            policy,
            policy_explicit,
            profile,
            trusted_paths,
            task_state_root,
            ping_reply_root,
            mailbox_off,
            sandbox,
            gh_flags: p.gh_flags.clone(),
            tmux_flags: p.tmux_flags.clone(),
            approval_tools: p.approval_tools.clone(),
            attended: p.attended,
            subscription_auth: p.subscription_auth,
            mailbox: (p.session_id.clone())
                .filter(|s| !s.is_empty())
                .map(|parent_session_id| ParentChannel { parent_session_id }),
            programs: self.programs.clone(),
            foreign_programs: self.foreign_programs.clone(),
            ceiling_tools_unrestricted: self.tools_unrestricted,
            run_capped: self.run_capped,
            exe: self.exe.clone(),
            hooks_fingerprint: self.hooks_fingerprint.clone(),
            budget,
        })
    }

    /// The child's default carve (D-a): `floor(remaining * share)`, at least 1 micro while
    /// `remaining > 0`, and `BudgetExhausted` at 0. No budget ceiling wired: `NotWired` (the
    /// pinned key passes the parent's value through), or `Uncapped` when the ceiling was
    /// built with [`Ceiling::with_budget_uncapped`]. A wired budget whose ledger has no task
    /// cap: `Uncapped` (the key is removed). A guard, when wired, always wins over the
    /// `with_budget_uncapped` marker. The guard's check under its lock admits the sum
    /// within the cap; a concurrent take can only turn this into `BudgetExhausted`, never
    /// past the cap. A guard error other than `TaskExhausted` is `CeilingViolation::Budget`,
    /// never `BudgetExhausted` (chela#139 fix round 1, A1).
    fn carve_budget(&self) -> Result<GrantedBudget, CeilingViolation> {
        let Some((guard, share)) = &self.budget else {
            return Ok(if self.budget_uncapped {
                GrantedBudget::Uncapped
            } else {
                GrantedBudget::NotWired
            });
        };
        let Some(remaining) = guard.remaining() else {
            return Ok(GrantedBudget::Uncapped);
        };
        if remaining <= 0 {
            return Err(CeilingViolation::BudgetExhausted);
        }
        let share_of = ((remaining as f64) * share).floor() as i64;
        let amount = share_of.clamp(1, remaining);
        guard
            .carve(Some(amount))
            .map(GrantedBudget::Carved)
            .map_err(carve_violation)
    }

    /// Every requested path, canonicalised, must sit under one of the parent's canonical roots
    /// (`held`, checked by `stored_root`); the canonical form is rendered (a `..` or symlink
    /// cannot widen it, C8, C9).
    fn narrow_paths(
        &self,
        list: &[String],
        held: &[String],
    ) -> Result<Vec<String>, CeilingViolation> {
        list.iter()
            .map(|raw| {
                let refuse = |why| CeilingViolation::Path {
                    path: raw.clone(),
                    why,
                };
                let canon = std::fs::canonicalize(raw)
                    .map_err(|e| refuse(PathWhy::Unresolvable(e.kind())))?;
                held.iter()
                    .any(|r| under_root(&canon, Path::new(r)))
                    .then_some(())
                    .ok_or_else(|| refuse(PathWhy::Outside))?;
                utf8(&canon, raw)
            })
            .collect()
    }
}

/// The ceiling violation for a task-budget guard error (chela#139 fix round 1, A1): the
/// lock-side refusal (`TaskExhausted`) is `BudgetExhausted`; every other error (an amount the
/// guard rejects, a ledger failure) keeps its cause as `CeilingViolation::Budget`, typed by
/// [`BudgetCause`] (chela#145 item 7).
fn carve_violation(error: chela_context::paid_budget::BudgetError) -> CeilingViolation {
    use chela_context::paid_budget::BudgetError;
    match error {
        BudgetError::TaskExhausted => CeilingViolation::BudgetExhausted,
        BudgetError::InvalidAmount => CeilingViolation::Budget(BudgetCause::InvalidAmount),
        e @ (BudgetError::UnsafePath(_)
        | BudgetError::LedgerIo(..)
        | BudgetError::Clock
        | BudgetError::Storage(_)) => CeilingViolation::Budget(BudgetCause::Ledger(e.to_string())),
        other => CeilingViolation::Budget(BudgetCause::Other(other.to_string())),
    }
}

/// A held root must be non-empty, absolute and UTF-8 to bound a request (chela#1414 I1).
fn held_root_ok(root: &Path) -> Result<&str, CeilingViolation> {
    let refuse = |why| CeilingViolation::HeldRoot { why };
    if root.as_os_str().is_empty() {
        return Err(refuse(HeldRootWhy::Empty));
    }
    if !root.is_absolute() {
        return Err(refuse(HeldRootWhy::Relative));
    }
    root.to_str().ok_or_else(|| refuse(HeldRootWhy::NotUtf8))
}

/// A held root as the parent stored it, which must still be its own canonical form: the root
/// is granted as stored, never resolved to a new target (chela#106).
fn stored_root(root: &str) -> Result<String, CeilingViolation> {
    let canon = std::fs::canonicalize(root).map_err(|e| CeilingViolation::RootUnresolved {
        path: root.to_owned(),
        kind: e.kind(),
    })?;
    if canon != Path::new(root) {
        return Err(CeilingViolation::RootMoved {
            path: root.to_owned(),
        });
    }
    Ok(root.to_owned())
}

/// `path` is `root` or under it, both canonical: the one root-prefix match of `admit` and
/// `spawn_with` (chela#105). Windows: the verbatim `\\?\` form and the drive-letter case do
/// not decide (`windows_root_key`); dropping `\\?\` is sound only because both sides are
/// canonical (no `..`, `.` or `/` to reinterpret). Every other component compares exactly, so a
/// case-only difference refuses (fail closed, never wider), and a path that is not Unicode never
/// matches. A `path` with a `..` or leading `.` component (never canonical) refuses
/// (chela#157): `/a/../b` is not under `/a`. A root holding one could only prefix such a path.
fn under_root(path: &Path, root: &Path) -> bool {
    use std::path::Component::{CurDir, ParentDir};
    if path.components().any(|c| matches!(c, ParentDir | CurDir)) {
        return false;
    }
    #[cfg(windows)]
    {
        let key = |p: &Path| p.to_str().map(windows_root_key).map(PathBuf::from);
        matches!((key(path), key(root)), (Some(p), Some(r)) if p.starts_with(&r))
    }
    #[cfg(not(windows))]
    {
        path.starts_with(root)
    }
}

/// A canonical Windows path with `\\?\UNC\` as `\\`, `\\?\` dropped and the drive letter
/// upper-cased: the same volume however `canonicalize` spelled it.
#[cfg(any(windows, test))]
fn windows_root_key(path: &str) -> String {
    let mut key = match path.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}"),
        None => path.strip_prefix(r"\\?\").unwrap_or(path).to_owned(),
    };
    if key.as_bytes().get(1) == Some(&b':') {
        key[..1].make_ascii_uppercase();
    }
    key
}

fn utf8(p: &Path, shown: &str) -> Result<String, CeilingViolation> {
    p.to_str()
        .map(str::to_owned)
        .ok_or_else(|| CeilingViolation::Path {
            path: shown.to_owned(),
            why: PathWhy::NotUtf8,
        })
}

/// The [`ROOT_IDS_ENV`] value: each root's `dev:ino` ([`root_id`]), comma-joined in root order.
/// The parent takes it in `spawn_with` right after the roots' re-check; the child checks its
/// own roots against it with [`RootIds::verify`]. Both sides go through this one type (#136).
#[derive(Debug)]
pub struct RootIds(Vec<String>);

impl RootIds {
    /// The env value.
    #[must_use]
    pub fn render(&self) -> String {
        self.0.join(",")
    }

    /// The child's startup check of its `roots` against the rendered `raw` value: present,
    /// UTF-8, every root's identity readable and non-empty (off Unix there is none, so the
    /// start is refused rather than checked by nothing, chela#136), exactly one id per root
    /// (a surplus or a short list refuses, chela#132), then each id equal in order.
    ///
    /// # Errors
    /// The first [`RootIdsRefusal`].
    pub fn verify<P: AsRef<Path>>(
        raw: Option<&std::ffi::OsStr>,
        roots: &[P],
    ) -> Result<(), RootIdsRefusal> {
        Self::verify_with(raw, roots, root_id)
    }

    fn verify_with<P: AsRef<Path>>(
        raw: Option<&std::ffi::OsStr>,
        roots: &[P],
        id: impl Fn(&Path) -> std::io::Result<String>,
    ) -> Result<(), RootIdsRefusal> {
        let raw = raw.ok_or(RootIdsRefusal::Missing)?;
        let raw = raw.to_str().ok_or(RootIdsRefusal::NotUtf8)?;
        let mut own = Vec::with_capacity(roots.len());
        for root in roots.iter().map(AsRef::as_ref) {
            let root_of = || root.to_path_buf();
            let got = id(root).map_err(|e| RootIdsRefusal::Unreadable(root_of(), e))?;
            if got.is_empty() {
                return Err(RootIdsRefusal::NoIdentity(root_of()));
            }
            own.push((root, got));
        }
        let named: Vec<&str> = match raw.is_empty() {
            true => Vec::new(),
            false => raw.split(',').collect(),
        };
        if named.len() != own.len() {
            return Err(RootIdsRefusal::Count {
                named: named.len(),
                held: own.len(),
            });
        }
        match own
            .into_iter()
            .zip(named)
            .find(|((_, got), want)| got != want)
        {
            Some(((root, _), _)) => Err(RootIdsRefusal::Replaced(root.to_path_buf())),
            None => Ok(()),
        }
    }
}

/// Why a subagent's roots do not match [`ROOT_IDS_ENV`]; each refuses the start.
#[derive(Debug)]
pub enum RootIdsRefusal {
    Missing,
    NotUtf8,
    Unreadable(PathBuf, std::io::Error),
    /// No `dev:ino` identity on this OS (empty [`root_id`]).
    NoIdentity(PathBuf),
    Count {
        named: usize,
        held: usize,
    },
    Replaced(PathBuf),
}

impl std::fmt::Display for RootIdsRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let k = ROOT_IDS_ENV;
        match self {
            Self::Missing => write!(
                f,
                "subagent started without {k}: launch it through the agent tool"
            ),
            Self::NotUtf8 => write!(
                f,
                "{k} is not valid UTF-8: cannot match it against the held roots"
            ),
            Self::Unreadable(root, e) => write!(f, "subagent trusted root {root:?}: {e}"),
            Self::NoIdentity(root) => write!(
                f,
                "subagent trusted root {root:?} has no dev:ino identity on this OS, so it \
                 cannot be matched against {k}: the start is refused"
            ),
            Self::Count { named, held } => {
                write!(f, "{k} names {named} root(s) but the subagent holds {held}")
            }
            Self::Replaced(root) => write!(
                f,
                "subagent trusted root {root:?} is not the object the parent checked ({k}): it \
                 was replaced since"
            ),
        }
    }
}

/// One root's `dev:ino` for [`RootIds`] (a final symlink is not followed). Empty off Unix,
/// which has no stable identity here: [`RootIds::verify`] then refuses the child's start.
///
/// # Errors
/// The root cannot be `lstat`-ed.
pub fn root_id(root: &Path) -> std::io::Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(root).map(|m| format!("{}:{}", m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = root;
        Ok(String::new())
    }
}

/// The channel a child uses to message its parent. Set by `admit` only from the parent's own
/// session id; not requestable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentChannel {
    pub parent_session_id: String,
}

/// The task-budget outcome of an admitted grant (chela#43 P3-a2b, I2-budget; chela#139 fix
/// round 1, A1). It decides what `render` does with [`TASK_BUDGET_ENV`]:
///
/// - `NotWired`: no budget ceiling (`with_budget` never called) -> the key is left to the
///   pinned pass, so a parent capped via the environment keeps its child capped;
/// - `Uncapped`: a budget is wired and the ledger has no task cap -> `render` removes the key;
/// - `Carved`: `render` sets the key to the carve's decimal USD.
#[derive(Debug)]
enum GrantedBudget {
    NotWired,
    Uncapped,
    Carved(Carve),
}

#[cfg(test)]
thread_local! {
    static TEST_UNBOUNDED_TOOLS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Every granted tool set is bounded: [`Granted::render`] always emits `--tools <set>`, an
/// empty set bounds the child to no tools, and `Granted` has no "all tools" state. So the
/// `tools` dimension is absolute, never relative to the parent (GG review round 2).
fn bounded_tool_set(_tools: &BTreeSet<String>) -> bool {
    #[cfg(test)]
    if TEST_UNBOUNDED_TOOLS.get() {
        return false;
    }
    true
}

/// A sealed grant: private fields, no `Default`, not `Clone`. Only [`Ceiling::admit`] makes one.
///
/// ```compile_fail
/// use std::collections::BTreeSet;
/// let _ = chela_kernel::capability::Granted {
///     tools: BTreeSet::new(),
///     policy: chela_kernel::capability::PolicyLevel::Headless,
///     policy_explicit: false,
///     profile: None,
///     trusted_paths: vec![],
///     sandbox: None,
///     gh_flags: vec![],
///     tmux_flags: vec![],
///     approval_tools: BTreeSet::new(),
///     attended: false,
///     subscription_auth: false,
///     mailbox: None,
///     programs: vec![],
///     exe: Ok(std::path::PathBuf::new()),
/// };
/// ```
/// ```compile_fail
/// fn dup(g: chela_kernel::capability::Granted) { let _ = g.clone(); }
/// ```
/// ```compile_fail
/// let _ = <chela_kernel::capability::Granted as Default>::default();
/// ```
/// ```compile_fail
/// fn twice(g: chela_kernel::capability::Granted) {
///     let a = g.render();
///     let b = g.render();
/// }
/// ```
/// Positive twin: a grant renders once.
/// ```
/// fn once(g: chela_kernel::capability::Granted) { let _ = g.render(); }
/// ```
#[derive(Debug)]
pub struct Granted {
    tools: BTreeSet<String>,
    /// The request carried `tools`, narrowing them (even to equal the parent) (chela#43 P4-c1).
    tools_narrowed: bool,
    /// The request carried `trusted_paths`, narrowing them (even to empty); [`Granted::needs`]
    /// reads this for the `paths` flag (GG review round 2).
    paths_narrowed: bool,
    policy: PolicyLevel,
    policy_explicit: bool,
    profile: Option<String>,
    /// Canonical at admit: rendered, re-checked before exec and matched by the cwd check.
    trusted_paths: Vec<String>,
    /// Canonical at admit, like `trusted_paths`; rendered as [`TASK_STATE_ROOT_ENV`].
    task_state_root: Option<String>,
    /// Canonical at admit; rendered as [`PING_REPLY_ROOT_ENV`] (chela#131 v3).
    ping_reply_root: Option<String>,
    /// Why a held ping-reply mailbox root was not granted (chela#155).
    mailbox_off: Option<String>,
    sandbox: Option<String>,
    gh_flags: Vec<String>,
    tmux_flags: Vec<String>,
    approval_tools: BTreeSet<String>,
    attended: bool,
    subscription_auth: bool,
    mailbox: Option<ParentChannel>,
    programs: Vec<PathBuf>,
    /// The foreign program registry copied from the ceiling at admit (chela#43 P4-c1).
    foreign_programs: Vec<(ForeignKind, PathBuf)>,
    /// The ceiling's [`Ceiling::with_unrestricted_tools`] opt-in at admit (P4-c1 R1 M1).
    ceiling_tools_unrestricted: bool,
    /// The ceiling's [`Ceiling::with_run_cap`] marker at admit (chela#43 P4-c3, #196):
    /// [`Self::foreign_admissible_with`] refuses `run-budget`.
    run_capped: bool,
    exe: Result<PathBuf, std::io::ErrorKind>,
    /// chela#712: the parent's hooks fingerprint, rendered as `--hooks-fingerprint` when set.
    hooks_fingerprint: Option<String>,
    /// The task-budget outcome for this child (I2-budget, D-a; chela#139 fix round 1, A1).
    /// A carve is charged by `spawn_with` on its final `Ok` and refunded by drop on every
    /// other exit; the other outcomes only decide what `render` does with the env key.
    budget: GrantedBudget,
}

/// A read-only snapshot of the budget reserved for this dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarveView {
    pub micros: i64,
    pub generation: u64,
}

/// chela#218: the one classifier behind `needs().paths` and `foreign_admissible_with`.
/// A string that is not a known preset is restrictive (fail closed).
fn sandbox_restricts(s: Option<&str>) -> bool {
    s.is_some_and(|s| {
        s.parse::<crate::config::SandboxPreset>()
            .map_or(true, crate::config::SandboxPreset::restricts_filesystem)
    })
}

impl Granted {
    #[must_use]
    pub fn carve_view(&self) -> Option<CarveView> {
        match &self.budget {
            GrantedBudget::Carved(carve) => Some(CarveView {
                micros: carve.micros(),
                generation: carve.generation(),
            }),
            GrantedBudget::Uncapped | GrantedBudget::NotWired => None,
        }
    }
    #[must_use]
    pub fn tools(&self) -> &BTreeSet<String> {
        &self.tools
    }

    #[must_use]
    pub fn mailbox(&self) -> Option<&ParentChannel> {
        self.mailbox.as_ref()
    }

    /// chela#155: the warning for a parent mailbox root admit could not grant (gone, moved),
    /// naming the cause; `None` when the parent held none or it was granted. The `agent`
    /// launcher reports it on the agents log (a supervisor ceiling holds no mailbox root, I4).
    #[must_use]
    pub fn mailbox_off(&self) -> Option<String> {
        let why = self.mailbox_off.as_deref()?;
        Some(format!(
            "[agents] WARNING: the ping-reply mailbox root is unusable ({why}); the subagent \
             gets no mailbox"
        ))
    }

    /// Keep only the granted tools also in `keep` (a definition's list): shrink only, a name not
    /// already granted is ignored. Consumes `self`, so narrowing never duplicates a grant, and
    /// the admitted task-budget outcome (a carve, or the key decision) moves with the grant.
    ///
    /// Any narrowing call marks the grant tools-restricted (`tools_narrowed`), even when it
    /// removes nothing, so such a grant can never render a foreign child (P4-c1 R1 I1).
    #[must_use]
    pub fn narrow_tools(mut self, keep: &BTreeSet<String>) -> Self {
        self.tools.retain(|t| keep.contains(t));
        self.tools_narrowed = true;
        self
    }

    fn tool_restriction(&self) -> bool {
        self.policy == PolicyLevel::Headless
            || self.profile.is_some()
            || (self.attended && !self.approval_tools.is_empty())
            || !self.gh_flags.is_empty()
            || !self.tmux_flags.is_empty()
            || !self.programs.is_empty()
            || self.exe.is_err()
            || self.hooks_fingerprint.is_some()
    }

    /// The dimensions of this grant that need enforcement (chela#43 P4-a, X4). Full
    /// field-to-flag table (GG review round 2, Option A: four dimensions, every restriction
    /// maps to exactly one):
    ///
    /// | `Granted` field | Flag | Rule |
    /// |---|---|---|
    /// | `budget` | `budget` | `Carved` or `NotWired` -> true (`NotWired` may leave an env-pinned cap in place: fail closed); only `Uncapped` -> false. |
    /// | `tools` | `tools` | any concrete tool set is bounded (`render` always emits `--tools <set>`), so always true, absolute and not relative to the parent; inherited sets included. |
    /// | `policy` | `tools` | `Headless` restricts tool invocation; `AllowAll` does not. |
    /// | `policy_explicit` | none | only says whether `--policy allow-all` is rendered, not a restriction. |
    /// | `profile` | `tools` | `Some` restricts tools through the profile tiers. |
    /// | `attended` + `approval_tools` | `tools` | an attended grant with a non-empty approval set routes those tools through approval. |
    /// | `gh_flags` / `tmux_flags` | `tools` | non-empty sandbox flags restrict tool invocation. |
    /// | `programs` / `exe` | `tools` | a non-empty approved-program list or an unresolved binary restricts what the child may run. |
    /// | `trusted_paths` | `paths` | non-empty, or narrowed by the request even to empty (`paths_narrowed`). |
    /// | `task_state_root` / `ping_reply_root` | `paths` | a confinement root is held. |
    /// | `sandbox` | `paths` | `sandbox_restricts` (shared with `foreign_admissible_with`): any preset that restricts the filesystem, or any string that is not a known preset, needs isolation; `None` and `danger-full-access` add none. |
    /// | `subscription_auth` | none | auth selection, not a capability restriction. |
    /// | `mailbox` | none | a parent channel, not a restriction (`render` adds `msg_send` to the bounded tool set). |
    /// | (no field today) | `network` | `Granted` carries no network-restriction field, so this stays false until one exists. |
    #[must_use]
    pub fn needs(&self) -> Enforces {
        Enforces {
            budget: !matches!(&self.budget, GrantedBudget::Uncapped),
            tools: bounded_tool_set(&self.tools) || self.tool_restriction(),
            paths: self.paths_narrowed
                || !self.trusted_paths.is_empty()
                || self.task_state_root.is_some()
                || self.ping_reply_root.is_some()
                || sandbox_restricts(self.sandbox.as_deref()),
            network: false,
        }
    }

    /// The foreign admissibility rule (chela#43 P4-c1, X4 decision 2): a foreign child is
    /// gate-only and enforces nothing, so only a fully unrestricted grant may run one. Checks
    /// in fixed order and names the first failing dimension (static token only):
    /// `budget`, `run-budget` (a budget key pinned for chela children is set in the parent
    /// env, or the ceiling carries [`Ceiling::with_run_cap`]), `policy`, `profile`, `tools`
    /// (the request narrowed tools or the ceiling did not opt into unrestricted tools),
    /// `paths`, `sandbox`, `sandbox-flags`, `approval`, `mailbox`, `exe`.
    pub fn foreign_admissible(&self) -> Result<(), &'static str> {
        self.foreign_admissible_with(&|key| std::env::var_os(key))
    }

    /// [`Self::foreign_admissible`] with the parent-env lookup injected: `env(key)` returns
    /// the parent's value for a budget key or `None` (tests use this closure and never
    /// mutate the process env; chela#43 P4-c1 review round 1 M2).
    pub fn foreign_admissible_with(
        &self,
        env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
    ) -> Result<(), &'static str> {
        if !matches!(self.budget, GrantedBudget::Uncapped) {
            return Err("budget");
        }
        if pinned_budget_env().any(|key| env(key).is_some()) {
            return Err("run-budget");
        }
        if self.run_capped {
            return Err("run-budget");
        }
        if self.policy != PolicyLevel::AllowAll {
            return Err("policy");
        }
        if self.profile.is_some() {
            return Err("profile");
        }
        if self.tools_narrowed || !self.ceiling_tools_unrestricted {
            return Err("tools");
        }
        if self.paths_narrowed
            || !self.trusted_paths.is_empty()
            || self.task_state_root.is_some()
            || self.ping_reply_root.is_some()
        {
            return Err("paths");
        }
        if sandbox_restricts(self.sandbox.as_deref()) {
            return Err("sandbox");
        }
        if !self.gh_flags.is_empty() || !self.tmux_flags.is_empty() {
            return Err("sandbox-flags");
        }
        if self.attended && !self.approval_tools.is_empty() {
            return Err("approval");
        }
        if self.mailbox.is_some() {
            return Err("mailbox");
        }
        if self.hooks_fingerprint.is_some() {
            return Err("hooks");
        }
        if self.exe.is_err() {
            return Err("exe");
        }
        Ok(())
    }

    /// Render a foreign child launch (chela#43 P4-c1): the grant must be [`Self::foreign_admissible`]
    /// (checked first), the optional model must pass [`validate_foreign_model`] (checked before
    /// the program lookup, and the bad value is never echoed), and a program must be registered
    /// for `kind` on the admitting ceiling. The argv is the kernel-owned [`ForeignKind::template`]
    /// plus `--model <m>` when given and nothing else; no chela flag and no capability env is
    /// rendered, and the one registered foreign program is the only one the spawn accepts.
    pub fn render_foreign(
        self,
        kind: ForeignKind,
        model: Option<&str>,
    ) -> Result<PreparedSpawn, ForeignRefusal> {
        self.foreign_admissible()
            .map_err(ForeignRefusal::Restricted)?;
        if let Some(m) = model {
            if !validate_foreign_model(m) {
                return Err(ForeignRefusal::Model);
            }
        }
        let program = self
            .foreign_programs
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, p)| p.clone())
            .ok_or(ForeignRefusal::NoProgram)?;
        let mut argv: Vec<String> = kind.template().iter().map(|s| (*s).to_owned()).collect();
        if let Some(m) = model {
            argv.extend(["--model".to_owned(), m.to_owned()]);
        }
        let mut env_remove: Vec<String> = SCRUBBED_ENV.iter().map(|k| (*k).to_owned()).collect();
        env_remove.extend(
            [
                PARENT_SESSION_ENV,
                TASK_STATE_ROOT_ENV,
                PING_REPLY_ROOT_ENV,
                TASK_BUDGET_ENV,
            ]
            .into_iter()
            .map(str::to_owned),
        );
        Ok(PreparedSpawn {
            argv,
            env_set: Vec::new(),
            env_remove,
            roots: Vec::new(),
            programs: vec![program],
            exe: Err(std::io::ErrorKind::NotFound),
            carve: None,
            foreign: Some(kind),
        })
    }

    /// The only producer of [`PreparedSpawn`] data (`--tools`, capability tail, mailbox env,
    /// granted roots), the live launcher's only source of them (chela#1405). Order is the legacy
    /// one (chela's test-only `agent_child_args` + `child_passthrough`); caller flags come first.
    ///
    /// It also renders the task-budget decision (chela#43 P3-a2b, I2-budget; pinned unless
    /// rendered): a carve sets [`TASK_BUDGET_ENV`] to the carve's decimal USD and moves the
    /// `Carve` into the [`PreparedSpawn`]; a wired budget with no task cap removes the key; no
    /// wired budget leaves the key to the pinned pass in `spawn_with`.
    #[must_use]
    pub fn render(self) -> PreparedSpawn {
        let mut tools = self.tools;
        if self.mailbox.is_some() {
            tools.insert(MAILBOX_TOOL.into());
        }
        let mut argv = vec![
            "--tools".to_owned(),
            tools.into_iter().collect::<Vec<_>>().join(","),
        ];
        for path in &self.trusted_paths {
            argv.extend(["--trusted-path".to_owned(), path.clone()]);
        }
        if let Some(preset) = &self.sandbox {
            argv.extend(["--sandbox".to_owned(), preset.clone()]);
        }
        argv.extend(self.gh_flags);
        argv.extend(self.tmux_flags);
        if self.policy_explicit || self.policy != PolicyLevel::AllowAll {
            argv.extend(["--policy".to_owned(), self.policy.flag().to_owned()]);
        }
        if let Some(profile) = self.profile {
            argv.extend(["--profile".to_owned(), profile]);
        }
        if self.subscription_auth {
            argv.extend(["--auth".to_owned(), "subscription".to_owned()]);
        }
        if self.attended {
            let set = self
                .approval_tools
                .into_iter()
                .collect::<Vec<_>>()
                .join(",");
            argv.extend(["--approval-parent-tools".to_owned(), set]);
        }
        if let Some(fingerprint) = self.hooks_fingerprint {
            argv.extend([HOOKS_FINGERPRINT_FLAG.to_owned(), fingerprint]);
        }
        let (mut env_set, mut env_remove) = match self.mailbox {
            Some(c) => (
                vec![(PARENT_SESSION_ENV.to_owned(), c.parent_session_id)],
                vec![],
            ),
            None => (vec![], vec![PARENT_SESSION_ENV.to_owned()]),
        };
        env_remove.extend(SCRUBBED_ENV.iter().map(|k| (*k).to_owned()));
        match &self.task_state_root {
            Some(root) => env_set.push((TASK_STATE_ROOT_ENV.to_owned(), root.clone())),
            None => env_remove.push(TASK_STATE_ROOT_ENV.to_owned()),
        }
        match self.ping_reply_root {
            Some(root) => env_set.push((PING_REPLY_ROOT_ENV.to_owned(), root)),
            None => env_remove.push(PING_REPLY_ROOT_ENV.to_owned()),
        }
        let carve = match self.budget {
            GrantedBudget::Carved(carve) => {
                env_set.push((TASK_BUDGET_ENV.to_owned(), micros_to_usd(carve.micros())));
                Some(carve)
            }
            GrantedBudget::Uncapped => {
                env_remove.push(TASK_BUDGET_ENV.to_owned());
                None
            }
            // No budget wired: the key is pinned to the parent's value by `spawn_with`, as it
            // was before the carve existed (chela#139 fix round 1, A1).
            GrantedBudget::NotWired => None,
        };
        env_set.push((SUBAGENT_ENV.to_owned(), "1".to_owned()));
        PreparedSpawn {
            argv,
            env_set,
            env_remove,
            roots: (self.task_state_root.into_iter())
                .chain(self.trusted_paths)
                .collect(),
            programs: self.programs,
            exe: self.exe,
            carve,
            foreign: None,
        }
    }
}

/// A rendered child launch: argv, env and granted roots, spawned at most once by
/// [`Self::spawn_with`]. Not `Clone`; fields private; nothing outside this module can construct
/// one except through [`Granted::render`].
///
/// ```compile_fail
/// fn clone_it(p: chela_kernel::capability::PreparedSpawn) { let _ = p.clone(); }
/// ```
/// ```compile_fail
/// use chela_kernel::capability::SpawnRequest;
/// fn spawn_twice(p: chela_kernel::capability::PreparedSpawn) {
///     let _ = p.spawn_with(SpawnRequest::new("chela"), |s| s.spawn());
///     let _ = p.spawn_with(SpawnRequest::new("chela"), |s| s.spawn());
/// }
/// ```
/// The closure gets a [`Spawner`], never the `Command`: it cannot add an arg or env.
/// ```compile_fail
/// use chela_kernel::capability::SpawnRequest;
/// fn add_arg(p: chela_kernel::capability::PreparedSpawn) {
///     let _ = p.spawn_with(SpawnRequest::new("chela"), |s| {
///         s.arg("--policy");
///         s.spawn()
///     });
/// }
/// ```
/// ```compile_fail
/// use chela_kernel::capability::SpawnRequest;
/// fn add_env(p: chela_kernel::capability::PreparedSpawn) {
///     let _ = p.spawn_with(SpawnRequest::new("chela"), |s| {
///         s.env("CHELA_TRUSTED_PATHS", "/");
///         s.spawn()
///     });
/// }
/// ```
/// Positive twin: a launch spawns once, and the closure may retry `spawn`.
/// ```
/// use chela_kernel::capability::SpawnRequest;
/// fn spawn_once(p: chela_kernel::capability::PreparedSpawn) {
///     let _ = p.spawn_with(SpawnRequest::new("chela"), |s| s.spawn().or_else(|_| s.spawn()));
/// }
/// ```
/// The getters are crate-private (read-only under the `test-hooks` feature), so no caller can
/// rebuild a `Command` from the rendered data outside `spawn_with`:
#[cfg_attr(not(feature = "test-hooks"), doc = "```compile_fail")]
#[cfg_attr(
    not(feature = "test-hooks"),
    doc = "fn getters_not_public(p: &chela_kernel::capability::PreparedSpawn) { let _ = p.argv(); }"
)]
#[cfg_attr(not(feature = "test-hooks"), doc = "```")]
/// A request has no hook that runs between fork and exec:
/// ```compile_fail
/// let mut r = chela_kernel::capability::SpawnRequest::new("/bin/chela");
/// unsafe { r.pre_exec(|| Ok(())) };
/// ```
#[derive(Debug)]
pub struct PreparedSpawn {
    argv: Vec<String>,
    env_set: Vec<(String, String)>,
    env_remove: Vec<String>,
    /// The granted roots, canonical at admit (as rendered): the task-state root first.
    roots: Vec<String>,
    /// The approved child programs (see [`Ceiling::with_programs`]) and the running binary.
    programs: Vec<PathBuf>,
    exe: Result<PathBuf, std::io::ErrorKind>,
    /// The admitted task-budget carve (I2-budget): charged on the final `Ok` of
    /// [`Self::spawn_with`], refunded by drop on any error, drop or panic before it.
    carve: Option<Carve>,
    /// `Some` for a foreign-child launch (chela#43 P4-c1): a separate gate-only spawn branch
    /// that accepts only the one registered foreign program, no caller arg or env, and sets no
    /// chela capability env.
    foreign: Option<ForeignKind>,
}

/// A child started by [`PreparedSpawn::spawn_with`], with the charged task-budget carve it
/// holds while it runs (chela#149 A2, D1). Derefs to the [`Child`]. Dropping it frees the
/// carve only if the child is confirmed reaped by then (`try_wait` returns a status); a child
/// still running or unreapable leaks its reserve, so a task reset cannot hand the carve to the
/// next task while the child may still spend it (I2-budget, chela#353).
#[derive(Debug)]
pub struct SpawnedChild {
    child: Option<Child>,
    reserve: Option<ChildReserve>,
}

impl SpawnedChild {
    /// The child and its reserve, for a caller that tracks the child's end itself.
    ///
    /// Ownership (chela#145 items 8 and 10b, chela#353): the reserve comes back as a
    /// `ReapReserve`, which records the child's pid and frees the carve ONLY after
    /// `ReapReserve::try_reap` reaped that same child. Dropping it any other way LEAKS the
    /// reserve, so the carve stays charged (fail closed). A caller that splits the child from
    /// its reserve therefore cannot free the carve while the child may still be spending: a
    /// task reset would otherwise hand that allowance to the next task (I2-budget).
    ///
    /// # Panics
    ///
    /// Never: the child is present until this call consumes `self`.
    pub fn into_parts(mut self) -> (Child, ReapReserve) {
        let child = self.child.take().expect("SpawnedChild holds its child");
        let reserve = ReapReserve {
            inner: self.reserve.take(),
            pid: child.id(),
            reaped: false,
        };
        (child, reserve)
    }
}

impl Drop for SpawnedChild {
    fn drop(&mut self) {
        let Some(reserve) = self.reserve.take() else {
            return;
        };
        let reaped = self
            .child
            .as_mut()
            .is_some_and(|child| matches!(child.try_wait(), Ok(Some(_))));
        if reaped {
            drop(reserve);
        } else {
            reserve.leak();
        }
    }
}

/// A [`ChildReserve`] split from its child (chela#145 items 8 and 10b), bound to that child's
/// pid. It frees the carve only through [`Self::release_if_reaped`], and only after
/// [`Self::try_reap`] reaped the child with the same pid. Nothing else sets the reaped mark,
/// and no value a caller can build (a status, a pid) frees it. A drop without a release (a
/// `waitpid` error, a leader reaped elsewhere with no status, an early return) leaks the
/// reserve on purpose, so the carve and the task-guard handle it holds stay charged for the
/// life of the process.
///
/// Trade-off: a leaked reserve can never be handed to a later task, so a task budget can end
/// up smaller than its cap; the alternative is a later task spending an allowance a live child
/// still holds. Every leak is recorded in the guard (`ResetOutcome::leaked`) and the next task
/// reset reports it once; the owner of a child (`ReapOwner`) also logs its own.
///
/// The reap happens inside the kernel, so no witness crosses the crate boundary and no `unsafe`
/// marks the contract. The remaining safe-code route is a caller who reaps the child itself
/// (`Child::wait`) and then calls `try_reap`: that child is genuinely reaped, so freeing is
/// correct. A reserve cannot be paired with another child: `try_reap` refuses a child whose
/// pid differs from the recorded one, without waiting on it.
///
/// A reserve cannot be released without the reap step:
///
/// ```compile_fail,E0599
/// use chela_kernel::capability::ReapReserve;
/// fn release(reserve: ReapReserve, status: std::process::ExitStatus) {
///     reserve.release_reaped(status);
/// }
/// ```
///
/// and it cannot be built outside this module:
///
/// ```compile_fail,E0451
/// use chela_kernel::capability::ReapReserve;
/// fn forge() -> ReapReserve {
///     ReapReserve { inner: None, pid: 1, reaped: true }
/// }
/// ```
///
/// The reap and release steps, in the one supported order:
///
/// ```
/// use chela_kernel::capability::ReapReserve;
/// fn finish(mut reserve: ReapReserve, mut child: std::process::Child) {
///     while let Ok(None) = reserve.try_reap(&mut child) {}
///     assert!(reserve.release_if_reaped());
/// }
/// ```
#[derive(Debug)]
#[must_use = "dropping it leaks the child's reserve; release it with release_if_reaped after try_reap"]
pub struct ReapReserve {
    inner: Option<ChildReserve>,
    pid: u32,
    reaped: bool,
}

impl ReapReserve {
    /// Whether a carve was charged for the child (an uncapped task has none).
    pub fn is_charged(&self) -> bool {
        self.inner.is_some()
    }

    /// One non-blocking reap attempt on `child`, which must be the child this reserve was
    /// split from (same pid). `Ok(Some)`: reaped by this call or earlier through this handle's
    /// child, and the reserve is marked reaped. A different child is refused with
    /// `InvalidInput` and is not waited on.
    pub fn try_reap(
        &mut self,
        child: &mut Child,
    ) -> std::io::Result<Option<std::process::ExitStatus>> {
        if child.id() != self.pid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "child pid does not match this reserve",
            ));
        }
        let status = child.try_wait()?;
        self.reaped |= status.is_some();
        Ok(status)
    }

    /// Free the reserve if `try_reap` confirmed the child reaped; otherwise leak it (fail
    /// closed) and return `false`.
    pub fn release_if_reaped(mut self) -> bool {
        let reaped = self.reaped;
        if reaped {
            drop(self.inner.take());
        }
        reaped
    }
}

impl Drop for ReapReserve {
    fn drop(&mut self) {
        // Not confirmed reaped: keep the budget charged (fail closed) and record the leak.
        if let Some(reserve) = self.inner.take() {
            reserve.leak();
        }
    }
}

impl std::ops::Deref for SpawnedChild {
    type Target = Child;
    fn deref(&self) -> &Child {
        self.child.as_ref().expect("SpawnedChild holds its child")
    }
}

impl std::ops::DerefMut for SpawnedChild {
    fn deref_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("SpawnedChild holds its child")
    }
}

/// What a caller adds to a launch: plain data, each flag and env key on an allow-list
/// ([`PreparedSpawn::spawn_with`] refuses anything else). `program` must be an absolute,
/// approved program; `args` are `flag value` pairs from the allowed flags; `env` sets allowed
/// keys only (no removal or clear can be expressed); `cwd` must resolve inside a granted root
/// or to the parent's own working directory.
///
/// `die_with_parent` has the kernel stop the child when the parent dies: Linux
/// `PR_SET_PDEATHSIG` (SIGKILL), which fires when the **thread** that spawned the child exits,
/// so spawn from a thread that outlives the child; macOS the parent-pid env the child watches.
pub struct SpawnRequest {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub env: Vec<(String, OsString)>,
    pub cwd: Option<PathBuf>,
    pub stdin: Option<Stdio>,
    pub stdout: Option<Stdio>,
    pub stderr: Option<Stdio>,
    #[cfg(unix)]
    pub process_group: Option<i32>,
    pub die_with_parent: bool,
}

impl SpawnRequest {
    #[must_use]
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: Vec::new(),
            cwd: None,
            stdin: None,
            stdout: None,
            stderr: None,
            #[cfg(unix)]
            process_group: None,
            die_with_parent: false,
        }
    }
}

/// The only handle the spawn closure gets: it can start the built command (again, on a retry
/// after an error) but cannot read or change its argv, env or cwd, and gets at most one child.
pub struct Spawner {
    cmd: Command,
    /// The child this launch started and has not handed back.
    spawned: Option<u32>,
}

impl Spawner {
    /// Start the child from the command `spawn_with` built. Once a child has started, every
    /// further call fails with `AlreadyExists`.
    ///
    /// # Errors
    /// The OS spawn error, as `Command::spawn`; `AlreadyExists` after a child has started.
    pub fn spawn(&mut self) -> std::io::Result<Child> {
        if self.spawned.is_some() {
            return Err(std::io::ErrorKind::AlreadyExists.into());
        }
        let child = self.cmd.spawn()?;
        self.spawned = Some(child.id());
        Ok(child)
    }

    /// The error a spawn closure returns to cancel: `spawn_with` maps it, and only it, to
    /// [`SpawnError::Cancelled`] (an OS `Interrupted` carries no [`CancelMark`]).
    #[must_use]
    pub fn cancelled() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::Interrupted, CancelMark)
    }
}

/// The private payload of [`Spawner::cancelled`].
#[derive(Debug)]
struct CancelMark;

impl std::fmt::Display for CancelMark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("spawn cancelled")
    }
}

impl std::error::Error for CancelMark {}

impl Drop for Spawner {
    /// A child this launch started but `spawn_with` did not return (the closure failed,
    /// panicked or returned another child) is killed and reaped ([`reap_unreturned`]); a
    /// failure is written to stderr (never a panic), naming the pid and the failed step.
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pid) = self.spawned.and_then(|p| libc::pid_t::try_from(p).ok()) {
            let mut status = 0;
            // SAFETY: waitpid and kill on our own child, still unreaped when signalled.
            let wait = |nohang: bool| match unsafe {
                libc::waitpid(pid, &mut status, if nohang { libc::WNOHANG } else { 0 })
            } {
                -1 => Err(std::io::Error::last_os_error()),
                got => Ok(got),
            };
            // SAFETY: as above; `reap_unreturned` signals only a child still unreaped.
            let kill = || match unsafe { libc::kill(pid, libc::SIGKILL) } {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            };
            if let Err((step, e, parked)) = reap_unreturned(wait, kill, || park_reaper(pid)) {
                use std::io::Write as _;
                let after = match parked {
                    Ok(()) => "left to a background reaper".to_owned(),
                    Err(why) => format!("no background reaper: {why}"),
                };
                let line = format!(
                    "[agents] WARNING: unreturned child {pid} not reaped ({step}: {e}); {after}"
                );
                let _ = writeln!(
                    chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                    "{line}"
                );
            }
        }
    }
}

/// Kill and reap a child `spawn_with` did not return (chela#106): `WNOHANG` first, so a pid
/// already reaped (which the OS may reuse) is never signalled (`ECHILD`: reaped elsewhere);
/// `ESRCH` from the kill means it exited in between and is still reaped; every `waitpid` is
/// retried on `EINTR`. The error names the failed step (`kill` refused: not waited for here)
/// and carries `park`'s result: on any failure the child may still be unreaped, so `park` hands
/// it to a waiter that does not block the caller (chela#157: never a zombie).
#[cfg(unix)]
fn reap_unreturned<P>(
    mut wait: impl FnMut(bool) -> std::io::Result<libc::pid_t>,
    kill: impl FnOnce() -> std::io::Result<()>,
    park: impl FnOnce() -> Result<(), P>,
) -> Result<(), (&'static str, std::io::Error, Result<(), P>)> {
    let mut wait = |nohang| loop {
        match wait(nohang) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.raw_os_error() == Some(libc::ECHILD) => return Ok(-1),
            other => return other.map_err(|e| ("waitpid", e)),
        }
    };
    let reaped = (|| {
        if wait(true)? != 0 {
            return Ok(());
        }
        match kill() {
            Err(e) if e.raw_os_error() != Some(libc::ESRCH) => return Err(("kill", e)),
            _ => {}
        }
        wait(false).map(drop)
    })();
    reaped.map_err(|(step, e)| (step, e, park()))
}

/// chela#157: wait for `pid` (our own child, still unreaped) on a detached thread, so it never
/// stays a zombie and the caller never blocks on it. `EINTR` is retried; any other end stops.
#[cfg(unix)]
fn park_reaper(pid: libc::pid_t) -> Result<(), String> {
    let reaper = move || loop {
        let mut status = 0;
        // SAFETY: a blocking waitpid on our own child, still unreaped.
        if unsafe { libc::waitpid(pid, &mut status, 0) } != -1
            || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
        {
            break;
        }
    };
    let spawned = std::thread::Builder::new()
        .name("chela-reap".into())
        .spawn(reaper);
    spawned.map(drop).map_err(|e| e.to_string())
}

impl PreparedSpawn {
    /// The task-budget carve this launch holds, in micro-USD (chela#43 P3-a2b-2), or `None`
    /// when no budget was admitted. Before `spawn_with` returns `Ok` it is a hold, refunded if
    /// the spawn fails; on `Ok` it is charged. Lets the launcher say a failed start was refunded.
    #[must_use]
    pub fn carve_micros(&self) -> Option<i64> {
        self.carve.as_ref().map(Carve::micros)
    }

    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn argv(&self) -> &[String] {
        &self.argv
    }

    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn env_set(&self) -> &[(String, String)] {
        &self.env_set
    }

    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn env_remove(&self) -> &[String] {
        &self.env_remove
    }

    /// Build the child command from `req` and the rendered data, then call `spawn` once with a
    /// [`Spawner`] (it may retry inside, e.g. on ETXTBSY, or stop on cancel; its final result
    /// is returned). Refused before `spawn` runs, so nothing starts: a program that is relative
    /// or not approved, a granted root that no longer canonicalises to itself, a caller arg
    /// that is not an allowed `flag value` pair or is not UTF-8, a caller env key not on the
    /// allow-list, a `cwd` outside the granted roots and the parent's own working directory.
    /// The inherited env loses every denied key (unless rendered) and keeps the parent's value
    /// of every pinned one. The returned child must be the one the `Spawner` started; one it
    /// started but that is not returned is killed and reaped. A task-budget carve admitted at
    /// render is charged on the final `Ok`, after the child identity check, and stays held by
    /// the returned [`SpawnedChild`] until it drops; every error, drop or panic before that
    /// point drops the `PreparedSpawn` and refunds it (chela#43 P3-a2b, I2-budget).
    ///
    /// One canonical form: roots are canonical from admit, the cwd is matched canonically and
    /// the program runs from the canonical path it was approved by. The cwd is opened as a
    /// directory fd at check time; the child `fchdir`s to it and re-reads its real path right
    /// before exec, failing with `ESTALE` unless it is still the checked path (Linux and
    /// macOS; a cwd is refused on other systems). A root swapped between this check and the
    /// child's startup is refused by the child itself ([`SUBAGENT_ENV`]: its roots must still
    /// be canonical and have the [`ROOT_IDS_ENV`] identities taken here). The child stores the
    /// root strings and never resolves them again, so a root replaced later refuses access,
    /// never widens it.
    /// Remaining window: a cwd or program component renamed or retargeted after its check.
    ///
    /// # Errors
    /// A [`SpawnError`] refusal, or `Io` (see [`SpawnError::Io`]).
    pub fn spawn_with(
        self,
        req: SpawnRequest,
        mut spawn: impl FnMut(&mut Spawner) -> std::io::Result<Child>,
    ) -> Result<SpawnedChild, SpawnError> {
        let foreign = self.foreign.is_some();
        let program = match self.foreign {
            Some(_) => self.check_foreign_program(&req.program)?,
            None => self.check_program(&req.program)?,
        };
        let mut ids = Vec::with_capacity(self.roots.len());
        for root in &self.roots {
            let gone = |e: std::io::Error| SpawnError::RootUnresolved {
                path: root.clone(),
                kind: e.kind(),
            };
            if std::fs::canonicalize(root).map_err(gone)? != Path::new(root) {
                return Err(SpawnError::RootMoved(root.clone()));
            }
            ids.push(root_id(Path::new(root)).map_err(gone)?);
        }
        let ids = RootIds(ids).render();
        if foreign {
            // Foreign spawn (chela#43 P4-c1): caller args and env are refused outright.
            if let Some(first) = req.args.first() {
                return Err(SpawnError::UnlistedFlag(
                    first.to_string_lossy().into_owned(),
                ));
            }
            if let Some((key, _)) = req.env.first() {
                return Err(SpawnError::UnlistedEnv(key.clone()));
            }
        } else {
            check_args(&req.args)?;
            if let Some((key, _)) =
                (req.env.iter()).find(|(k, _)| !ALLOWED_CHILD_ENV.contains(&k.as_str()))
            {
                return Err(SpawnError::UnlistedEnv(key.clone()));
            }
        }
        let cwd = req.cwd.as_deref().map(|c| self.check_cwd(c)).transpose()?;

        let mut cmd = Command::new(program);
        chela_policy::child_env::reset_signal_mask_on_exec(&mut cmd);
        cmd.args(&req.args).args(&self.argv);
        cmd.env_remove(crate::worker::IRREVERSIBLE_GRANT_ENV);
        cmd.envs(req.env);
        let inherited = std::env::vars_os().map(|(k, _)| k);
        let carriers = inherited.filter(|k| {
            k.as_encoded_bytes()
                .starts_with(DENIED_CHILD_ENV_PREFIX.as_bytes())
        });
        for key in carriers.chain(DENIED_CHILD_ENV.map(OsString::from)) {
            cmd.env_remove(key);
        }
        if !foreign {
            for key in PINNED_CHILD_ENV {
                match std::env::var_os(key) {
                    Some(value) => cmd.env(key, value),
                    None => cmd.env_remove(key),
                };
            }
        }
        for key in &self.env_remove {
            cmd.env_remove(key);
        }
        for (key, value) in &self.env_set {
            cmd.env(key, value);
        }
        if let Some(kind) = self.foreign {
            // chela#389: no non-Anthropic provider key reaches `claude -p`; it keeps the two
            // Anthropic credentials and the exact `CLAUDE_*` keys it reads itself.
            for key in kind.scrub_keys(std::env::vars_os().map(|(k, _)| k)) {
                cmd.env_remove(key);
            }
            // Never pin or set a chela capability env for a foreign child: the scrub above
            // already removes the rendered ones, and the render-owned keys are removed too
            // so an inherited parent value cannot reach it. No `ROOT_IDS_ENV` is taken.
            // `PARENT_PID_ENV` (a macOS parent-death watch key) is listed explicitly as
            // well as in DENIED_CHILD_ENV (P4-c1 review round 1 Low).
            for key in [
                SUBAGENT_ENV,
                TASK_BUDGET_ENV,
                PARENT_SESSION_ENV,
                TASK_STATE_ROOT_ENV,
                PING_REPLY_ROOT_ENV,
                ROOT_IDS_ENV,
                PARENT_PID_ENV,
            ] {
                cmd.env_remove(key);
            }
        } else {
            cmd.env(ROOT_IDS_ENV, ids);
        }
        if let Some(io) = req.stdin {
            cmd.stdin(io);
        }
        if let Some(io) = req.stdout {
            cmd.stdout(io);
        }
        if let Some(io) = req.stderr {
            cmd.stderr(io);
        }
        #[cfg(unix)]
        if let Some(group) = req.process_group {
            std::os::unix::process::CommandExt::process_group(&mut cmd, group);
        }
        if req.die_with_parent {
            die_with_parent(&mut cmd, foreign)?;
        }
        if let Some(dir) = cwd {
            cmd.current_dir(&dir);
            pin_cwd(&mut cmd, &dir)?;
        }
        let mut spawner = Spawner { cmd, spawned: None };
        let mut child = spawn(&mut spawner).map_err(|e| match e.get_ref() {
            Some(mark) if mark.is::<CancelMark>() => SpawnError::Cancelled,
            _ => SpawnError::Io(e),
        })?;
        if spawner.spawned != Some(child.id()) {
            // Not ours: stop it rather than hand back a process the checks never saw.
            let stopped = child.kill().and_then(|()| child.wait().map(drop));
            return Err(SpawnError::ForeignChild(stopped.err()));
        }
        spawner.spawned = None; // handed back: the caller owns it now
        let reserve = self.carve.map(Carve::charge);
        Ok(SpawnedChild {
            child: Some(child),
            reserve,
        })
    }

    /// The canonical program to exec: absolute, and its canonical form (its text if it does not
    /// resolve) equals the running binary or an approved program, each canonicalised once when
    /// added. An approved one that does not resolve is `Io` (its spawn would fail the same way).
    fn check_program(&self, program: &Path) -> Result<PathBuf, SpawnError> {
        let refuse = |why| SpawnError::Program {
            path: program.display().to_string(),
            why,
        };
        if !program.is_absolute() {
            return Err(refuse(ProgramWhy::Relative));
        }
        let canon = std::fs::canonicalize(program);
        let same = |p: &PathBuf| canon.as_ref().map_or(p == program, |c| c == p);
        if !(self.exe.as_ref().is_ok_and(same) || self.programs.iter().any(same)) {
            return Err(match self.exe {
                Err(kind) => SpawnError::NoApprovedProgram(std::io::Error::new(
                    kind,
                    "the running chela binary does not resolve",
                )),
                Ok(_) => refuse(ProgramWhy::NotApproved),
            });
        }
        canon.map_err(SpawnError::Io)
    }

    /// The canonical foreign program (chela#43 P4-c1): absolute and equal to the one program
    /// carried by this foreign launch (never the running binary or a chela-approved program).
    fn check_foreign_program(&self, program: &Path) -> Result<PathBuf, SpawnError> {
        let refuse = |why| SpawnError::Program {
            path: program.display().to_string(),
            why,
        };
        if !program.is_absolute() {
            return Err(refuse(ProgramWhy::Relative));
        }
        let canon = std::fs::canonicalize(program);
        let same = |p: &PathBuf| canon.as_ref().map_or(p == program, |c| c == p);
        if self.programs.len() != 1 || !same(&self.programs[0]) {
            return Err(refuse(ProgramWhy::NotApproved));
        }
        canon.map_err(SpawnError::Io)
    }

    /// The canonical `cwd`, if it sits under a canonical granted root (just re-checked) or is
    /// the parent's own working directory.
    fn check_cwd(&self, cwd: &Path) -> Result<PathBuf, SpawnError> {
        let refuse = |why| SpawnError::Cwd {
            path: cwd.display().to_string(),
            why,
        };
        let canon =
            std::fs::canonicalize(cwd).map_err(|e| refuse(PathWhy::Unresolvable(e.kind())))?;
        if self.roots.iter().any(|r| under_root(&canon, Path::new(r))) {
            return Ok(canon);
        }
        match std::env::current_dir().and_then(std::fs::canonicalize) {
            Ok(own) if own == canon => Ok(canon),
            Ok(_) => Err(refuse(PathWhy::Outside)),
            Err(e) => Err(refuse(PathWhy::Unresolvable(e.kind()))),
        }
    }
}

/// The macOS parent-death watch env a child gets: the current pid for a chela child,
/// `None` for a foreign child (chela#43 P4-c3, #196 M2 — a foreign launch carries no chela
/// capability env). Pure so the choice is testable on every platform.
#[cfg(any(target_os = "macos", test))]
fn parent_watch_env(foreign: bool) -> Option<(&'static str, String)> {
    (!foreign).then(|| (PARENT_PID_ENV, std::process::id().to_string()))
}

/// Linux: `PR_SET_PDEATHSIG` SIGKILL in the child, fail closed (was chela-tools' own).
#[cfg(target_os = "linux")]
fn die_with_parent(cmd: &mut Command, _foreign: bool) -> Result<(), SpawnError> {
    // SAFETY: getpid has no preconditions.
    pdeathsig(cmd, unsafe { libc::getpid() });
    Ok(())
}

/// The child half: a failed `prctl` aborts the spawn, and so does a parent that is no longer
/// `parent` (it died before the `prctl` took effect): [`still_parent`]'s `ESRCH` goes back
/// through std's error pipe, so `spawn` fails instead of reporting a child that never ran
/// (chela#106; an `_exit` here read as a successful spawn).
#[cfg(target_os = "linux")]
fn pdeathsig(cmd: &mut Command, parent: libc::pid_t) {
    use std::os::unix::process::CommandExt;
    // SAFETY: prctl and getppid are async-signal-safe; nothing allocates.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            still_parent(libc::getppid(), parent)
        });
    }
}

/// `ESRCH` unless the child's parent `ppid` is still the spawning `parent` (no allocation:
/// runs between fork and exec).
#[cfg(any(target_os = "linux", all(unix, test)))]
fn still_parent(ppid: libc::pid_t, parent: libc::pid_t) -> std::io::Result<()> {
    match ppid == parent {
        true => Ok(()),
        false => Err(std::io::Error::from_raw_os_error(libc::ESRCH)),
    }
}

/// macOS has no `PR_SET_PDEATHSIG`: the child watches this pid itself (chela-tools
/// `watch_parent`, chela#1008). Only the kernel sets the key, and a foreign child
/// gets none (chela#43 P4-c3, #196 M2: it never sees a chela capability env).
#[cfg(target_os = "macos")]
fn die_with_parent(cmd: &mut Command, foreign: bool) -> Result<(), SpawnError> {
    if let Some((key, value)) = parent_watch_env(foreign) {
        cmd.env(key, value);
    }
    Ok(())
}

/// No parent-death mechanism here: refuse rather than start a child that could outlive us.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn die_with_parent(_cmd: &mut Command, _foreign: bool) -> Result<(), SpawnError> {
    let kind = std::io::ErrorKind::Unsupported;
    let msg = "no way to stop a child outliving its parent on this OS";
    Err(SpawnError::Io(std::io::Error::new(kind, msg)))
}

/// Pin the child's cwd: open `dir` (canonical) as a directory fd now, never following a
/// final symlink, and check the fd's real path is `dir`; in the child, `fchdir` to it and
/// re-read the cwd's real path right before exec, failing with `ESTALE` unless it is still
/// `dir` (a read failure keeps its own errno).
#[cfg(target_os = "linux")]
fn pin_cwd(cmd: &mut Command, dir: &Path) -> Result<(), SpawnError> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::{ffi::OsStrExt, process::CommandExt};
    let refuse = |why| SpawnError::Cwd {
        path: dir.display().to_string(),
        why,
    };
    let unresolvable = |e: std::io::Error| refuse(PathWhy::Unresolvable(e.kind()));
    let want = dir.as_os_str().as_bytes().to_vec();
    let path = CString::new(want.clone()).map_err(|e| unresolvable(e.into()))?;
    let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: a NUL-terminated path; the fd is owned from here on.
    let fd = unsafe { libc::open(path.as_ptr(), flags) };
    if fd < 0 {
        return Err(unresolvable(std::io::Error::last_os_error()));
    }
    // SAFETY: `fd` was just opened and nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut buf = vec![0_u8; 4096];
    let link = CString::new(format!("/proc/self/fd/{}", fd.as_raw_fd()));
    if real_path(&link.expect("no NUL"), &mut buf).map_err(unresolvable)? != want {
        return Err(refuse(PathWhy::Outside));
    }
    // SAFETY: fchdir, readlink and a byte compare into buffers allocated before the fork; no
    // allocation or lock in the child.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fchdir(fd.as_raw_fd()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if real_path(c"/proc/self/cwd", &mut buf)? == want {
                Ok(())
            } else {
                Err(std::io::Error::from_raw_os_error(libc::ESTALE))
            }
        });
    }
    Ok(())
}

/// macOS: no `O_PATH` and no `/proc`, so the directory is opened for reading (a directory
/// with only the search bit is refused, `PermissionDenied`: fail closed) and the kernel's own
/// spelling of the fd, `F_GETPATH`, must equal the canonical `dir` byte for byte, as on Linux,
/// else `Outside`: a `dir` or ancestor swapped between `check_cwd` and the open is refused.
/// The child `fchdir`s to the fd and re-reads `F_GETPATH` right before exec, failing with
/// `ESTALE` unless it is still those bytes (a rename or replacement since changes them). A
/// path longer than `PATH_MAX` makes `F_GETPATH` fail, so the spawn is refused. Only `fchdir`,
/// `fcntl` and a byte compare run in the child, into a buffer allocated before the fork.
#[cfg(target_os = "macos")]
fn pin_cwd(cmd: &mut Command, dir: &Path) -> Result<(), SpawnError> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::{ffi::OsStrExt, process::CommandExt};
    let refuse = |why| SpawnError::Cwd {
        path: dir.display().to_string(),
        why,
    };
    let unresolvable = |e: std::io::Error| refuse(PathWhy::Unresolvable(e.kind()));
    let want = dir.as_os_str().as_bytes().to_vec();
    let path = CString::new(want.clone()).map_err(|e| unresolvable(e.into()))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: a NUL-terminated path; the fd is owned from here on.
    let fd = unsafe { libc::open(path.as_ptr(), flags) };
    if fd < 0 {
        return Err(unresolvable(std::io::Error::last_os_error()));
    }
    // SAFETY: `fd` was just opened and nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut buf = vec![0_u8; libc::PATH_MAX as usize];
    if fd_path(fd.as_raw_fd(), &mut buf).map_err(unresolvable)? != want {
        return Err(refuse(PathWhy::Outside));
    }
    // SAFETY: fchdir, fcntl and a byte compare into a buffer allocated before the fork; no
    // allocation or lock in the child.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fchdir(fd.as_raw_fd()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if fd_path(fd.as_raw_fd(), &mut buf)? == want {
                Ok(())
            } else {
                Err(std::io::Error::from_raw_os_error(libc::ESTALE))
            }
        });
    }
    Ok(())
}

/// Any other OS: the kernel cannot re-read a pinned directory's real path before exec, so a
/// cwd is refused (fail closed; the live launch passes none).
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn pin_cwd(_cmd: &mut Command, dir: &Path) -> Result<(), SpawnError> {
    let why = PathWhy::Unresolvable(std::io::ErrorKind::Unsupported);
    let path = dir.display().to_string();
    Err(SpawnError::Cwd { path, why })
}

/// The kernel's path for the open directory `fd` (`F_GETPATH`), into `buf`: the OS error if it
/// cannot be read. Async-signal-safe: `fcntl` and a scan for the NUL, no allocation.
#[cfg(target_os = "macos")]
fn fd_path(fd: std::os::fd::RawFd, buf: &mut [u8]) -> std::io::Result<&[u8]> {
    buf.fill(0);
    // SAFETY: F_GETPATH writes a NUL-terminated path of at most PATH_MAX bytes, and `buf` is
    // at least that long.
    if buf.len() < libc::PATH_MAX as usize
        || unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) } < 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Ok(&buf[..len])
}

/// The kernel's symlink-free path behind the `/proc` link `link`, into `buf`: the OS error if
/// it cannot be read, `ENAMETOOLONG` if it does not fit. Async-signal-safe.
#[cfg(target_os = "linux")]
fn real_path<'b>(link: &CStr, buf: &'b mut [u8]) -> std::io::Result<&'b [u8]> {
    // SAFETY: `link` is NUL-terminated and `buf` is writable for its length.
    let n = unsafe { libc::readlink(link.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    let n = usize::try_from(n).map_err(|_| std::io::Error::last_os_error())?;
    if n >= buf.len() {
        return Err(std::io::Error::from_raw_os_error(libc::ENAMETOOLONG));
    }
    Ok(&buf[..n])
}

/// Caller args are `flag value` pairs: the flag on [`ALLOWED_CHILD_FLAGS`] (exact, no `=`
/// form: the child parser has none), the value UTF-8 and not starting with `-` (the child
/// parser would refuse it, and it cannot then read as a flag).
fn check_args(args: &[OsString]) -> Result<(), SpawnError> {
    for pair in args.chunks(2) {
        let flag = pair[0].to_str().ok_or(SpawnError::NotUtf8Arg)?;
        if !ALLOWED_CHILD_FLAGS.contains(&flag) {
            return Err(SpawnError::UnlistedFlag(flag.to_owned()));
        }
        let value = pair
            .get(1)
            .map(|v| v.to_str().ok_or(SpawnError::NotUtf8Arg));
        if !matches!(value.transpose()?, Some(v) if !v.starts_with('-')) {
            return Err(SpawnError::FlagValue(flag.to_owned()));
        }
    }
    Ok(())
}

/// Why [`PreparedSpawn::spawn_with`] started no child.
#[derive(Debug)]
pub enum SpawnError {
    /// A granted root no longer canonicalises to the canonical form recorded at admit (it
    /// or a component was moved or swapped for a symlink).
    RootMoved(String),
    /// A granted root that no longer resolves or cannot be `lstat`-ed (removed, EACCES, ...).
    RootUnresolved {
        path: String,
        kind: std::io::ErrorKind,
    },
    /// A caller arg that is not one of the allowed flags.
    UnlistedFlag(String),
    /// An allowed flag with no value, or a value starting with `-`.
    FlagValue(String),
    /// An argument was not UTF-8, so it could not be checked.
    NotUtf8Arg,
    /// A caller env key that is not on the allow-list.
    UnlistedEnv(String),
    /// The requested working directory is outside the granted roots and the parent's own, or
    /// it (or the parent's own) does not resolve, or cannot be pinned.
    Cwd { path: String, why: PathWhy },
    /// The program is not absolute, or is not an approved program.
    Program { path: String, why: ProgramWhy },
    /// The running chela binary could not be resolved when the ceiling was built, and the
    /// program is not another approved one; the cause is kept.
    NoApprovedProgram(std::io::Error),
    /// The closure returned a child the `Spawner` did not start. It was killed and reaped;
    /// the error, if that failed.
    ForeignChild(Option<std::io::Error>),
    /// The closure returned [`Spawner::cancelled`]: the caller's own cancel, never an OS error
    /// (an OS `Interrupted` stays `Io`, chela#105). A child it had started is killed and reaped.
    Cancelled,
    /// The spawn did not start a child: the closure's final error (`AlreadyExists` is a
    /// second `Spawner::spawn`), an
    /// errno from the child before exec (`ESTALE`: the pinned cwd is no longer the checked
    /// path; a `prctl` or `/proc` read failure), an approved program that does not resolve,
    /// or `Unsupported` (`die_with_parent` on an OS without a mechanism).
    Io(std::io::Error),
}

/// Why a child program was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgramWhy {
    /// Relative: it would resolve under the child's cwd or `PATH`.
    Relative,
    /// Not the running chela binary nor a program the parent approved.
    NotApproved,
}

impl std::fmt::Display for ProgramWhy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Relative => "not an absolute path",
            Self::NotApproved => "not an approved program",
        })
    }
}

impl std::fmt::Display for SpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RootMoved(r) => write!(
                f,
                "a granted root no longer resolves to itself: {r:?} (it moved or became a \
                 symlink since chela started: restore it or restart chela)"
            ),
            Self::RootUnresolved { path, kind } => write!(
                f,
                "a granted root does not resolve ({kind}): {path:?} (restore it or restart chela)"
            ),
            Self::UnlistedFlag(k) => write!(f, "child flag not allowed: {k:?}"),
            Self::FlagValue(k) => {
                write!(f, "child flag needs one value not starting with '-': {k:?}")
            }
            Self::NotUtf8Arg => f.write_str("non-UTF-8 child argument"),
            Self::UnlistedEnv(k) => write!(f, "child env key not allowed: {k:?}"),
            Self::Cwd { path, why } => {
                write!(f, "child working directory refused ({why}): {path:?}")
            }
            Self::Program { path, why } => write!(f, "child program refused ({why}): {path:?}"),
            Self::NoApprovedProgram(e) => write!(f, "no approved child program: {e}"),
            Self::ForeignChild(None) => f.write_str("the spawn closure returned a foreign child"),
            Self::ForeignChild(Some(e)) => {
                write!(
                    f,
                    "the spawn closure returned a foreign child (not stopped: {e})"
                )
            }
            Self::Cancelled => f.write_str("spawn cancelled"),
            Self::Io(e) => write!(f, "spawn failed: {e}"),
        }
    }
}

impl std::error::Error for SpawnError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) | Self::NoApprovedProgram(e) | Self::ForeignChild(Some(e)) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn norm(s: &str) -> String {
        match s {
            "Bash" => "bash",
            "read-file" => "read_file",
            o => o,
        }
        .to_owned()
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn parent() -> Capabilities {
        Capabilities {
            tools: set(&["agent", "bash", "read_file"]),
            policy: PolicyLevel::AllowAll,
            policy_explicit: true,
            profile: None,
            trusted_paths: vec![],
            task_state_root: None,
            ping_reply_root: None,
            sandbox: None,
            gh_flags: vec![],
            tmux_flags: vec![],
            approval_tools: set(&["bash"]),
            attended: false,
            subscription_auth: false,
            session_id: None,
        }
    }

    fn admit(p: Capabilities, req: &Request) -> Result<Granted, CeilingViolation> {
        Ceiling::new(p, norm).admit(req)
    }

    fn argv(p: Capabilities, req: &Request) -> Vec<String> {
        admit(p, req).expect("admitted").render().argv().to_vec()
    }

    fn req(v: serde_json::Value) -> Request {
        Request::from_json(&v).expect("request")
    }

    fn strs(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn admit_c1_fork_inherits_parent_tools_minus_agent() {
        let g = admit(parent(), &Request::default()).unwrap();
        assert_eq!(g.tools(), &set(&["bash", "read_file"]));
        // chela#1414: the parent's set is normalised, and `agent` / `msg_send` go under any
        // spelling, on inherit and when a request names the spelling the parent holds.
        let mut p = parent();
        p.tools = set(&["Agent", "MSG_SEND", "msg-send", "Bash", "read_file"]);
        let g = admit(p.clone(), &Request::default()).unwrap();
        assert_eq!(g.tools(), &set(&["bash", "read_file"]));
        let r = req(json!({"tools": ["Agent"]}));
        assert_eq!(
            admit(p.clone(), &r).unwrap_err(),
            CeilingViolation::NestedAgent
        );
        let r = req(json!({"tools": ["MSG_SEND"]}));
        let want = CeilingViolation::Unmodeled("msg_send".into());
        assert_eq!(admit(p, &r).unwrap_err(), want);
    }

    #[test]
    fn admit_c2_c3_c4_tools() {
        let widen = req(json!({"tools": ["bash", "write_file"]}));
        assert_eq!(
            admit(parent(), &widen).unwrap_err(),
            CeilingViolation::Tools {
                extra: strs(&["write_file"])
            }
        );
        let nested = req(json!({"tools": ["agent"]}));
        assert_eq!(
            admit(parent(), &nested).unwrap_err(),
            CeilingViolation::NestedAgent
        );
        let empty = req(json!({"tools": []}));
        assert_eq!(argv(parent(), &empty)[..2], strs(&["--tools", ""]));
    }

    #[test]
    fn admit_c5_c6_policy_order() {
        let mut headless = parent();
        headless.policy = PolicyLevel::Headless;
        let up = req(json!({"policy": "allow-all"}));
        assert_eq!(admit(headless, &up).unwrap_err(), CeilingViolation::Policy);
        let mut auto = parent();
        auto.policy_explicit = false;
        assert!(!argv(auto.clone(), &Request::default()).contains(&"--policy".to_owned()));
        let down = req(json!({"policy": "headless"}));
        let a = argv(auto, &down);
        assert!(a.windows(2).any(|w| w == ["--policy", "headless"]));
    }

    #[test]
    fn admit_c7_c16_profile_is_equal_or_refused() {
        let mut p = parent();
        p.profile = Some("review".into());
        assert!(argv(p.clone(), &Request::default())
            .windows(2)
            .any(|w| w == ["--profile", "review"]));
        let r = req(json!({"profile": "plan"}));
        assert_eq!(admit(p.clone(), &r).unwrap_err(), CeilingViolation::Profile);
        let r = req(json!({"profile": "review --policy allow-all"}));
        let want = CeilingViolation::Malformed("profile".into());
        assert_eq!(admit(p.clone(), &r).unwrap_err(), want);
        assert_eq!(
            admit(parent(), &req(json!({"profile": "plan"}))).unwrap_err(),
            CeilingViolation::Profile
        );
    }

    #[test]
    fn admit_c8_c9_trusted_paths_are_canonicalised_under_parent() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let root = base.join("root");
        let outside = base.join("outside");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let mut p = parent();
        p.trusted_paths = vec![root.clone()];
        let ok = req(json!({"trusted_paths": [root.join("sub")]}));
        assert!(argv(p.clone(), &ok).contains(
            &root
                .join("sub")
                .canonicalize()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        ));
        for bad in [
            root.join("sub/../../outside"),
            root.join("link"),
            root.join("missing"),
        ] {
            let r = req(json!({"trusted_paths": [bad]}));
            assert!(
                matches!(admit(p.clone(), &r), Err(CeilingViolation::Path { .. })),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn admit_c10_sandbox_inherits_never_drops() {
        let mut p = parent();
        p.sandbox = Some("read-only".into());
        assert!(argv(p.clone(), &Request::default())
            .windows(2)
            .any(|w| w == ["--sandbox", "read-only"]));
        let wide = req(json!({"sandbox": "danger-full-access"}));
        assert_eq!(admit(p, &wide).unwrap_err(), CeilingViolation::Sandbox);
        assert_eq!(
            admit(parent(), &req(json!({"sandbox": "bogus"}))).unwrap_err(),
            CeilingViolation::Malformed("sandbox".into())
        );
    }

    #[test]
    fn sandbox_none_parent_refuses_any_preset() {
        for preset in ["read-only", "workspace-write", "danger-full-access"] {
            assert_eq!(
                admit(parent(), &req(json!({"sandbox": preset}))).unwrap_err(),
                CeilingViolation::Sandbox,
                "{preset}"
            );
        }
        assert!(admit(parent(), &Request::default()).is_ok());
    }

    #[test]
    fn sandbox_equal_ok() {
        let mut p = parent();
        p.sandbox = Some("read-only".into());
        assert!(admit(p, &req(json!({"sandbox": "read-only"}))).is_ok());
    }

    #[test]
    fn sandbox_different_preset_refused() {
        let mut p = parent();
        p.sandbox = Some("workspace-write".into());
        for other in ["read-only", "danger-full-access"] {
            assert_eq!(
                admit(p.clone(), &req(json!({"sandbox": other}))).unwrap_err(),
                CeilingViolation::Sandbox
            );
        }
    }

    #[test]
    fn render_scrubs_every_env_that_can_undo_a_grant() {
        // chela#1405: the sandbox control vars join the overrides. CHELA_HOME stays (a scrub
        // would move where the child keeps its state, out of scope here).
        let required = [
            "CHELA_TRUSTED_PATHS",
            "CHELA_POLICY_OVERRIDE",
            "CHELA_SANDBOX_ALLOWED_MOUNTS",
            "CHELA_SANDBOX_FILESYSTEM_MODE",
            "CHELA_SANDBOX_INNER_NAMES",
            "CHELA_SANDBOX_NO_LOGIN",
        ];
        assert_eq!(&SCRUBBED_ENV[..], &required[..]);
        for session in [None, Some("Y".to_owned())] {
            let mut p = parent();
            p.session_id = session;
            let r = admit(p, &Request::default()).unwrap().render();
            for name in required {
                assert!(r.env_remove().contains(&name.to_owned()), "{name}");
            }
            assert!(!r.env_remove().contains(&"CHELA_HOME".to_owned()));
        }
    }

    #[test]
    fn admit_c11_attended_child_carries_the_approval_set() {
        let mut p = parent();
        p.attended = true;
        let a = argv(p, &req(json!({"tools": ["bash"]})));
        assert_eq!(a[a.len() - 2..], strs(&["--approval-parent-tools", "bash"]));
    }

    #[test]
    fn hooks_fingerprint_is_rendered_only_when_the_ceiling_holds_one() {
        let plain = argv(parent(), &req(json!({"tools": ["bash"]})));
        assert!(!plain.iter().any(|a| a == "--hooks-fingerprint"));
        let ceiling = Ceiling::new(parent(), norm).with_hooks_fingerprint("abc123".into());
        let a = ceiling
            .admit(&Request::default())
            .unwrap()
            .render()
            .argv()
            .to_vec();
        assert_eq!(a[a.len() - 2..], strs(&["--hooks-fingerprint", "abc123"]));
        // Attended and not, the fingerprint is rendered.
        let mut p = parent();
        p.attended = true;
        let ceiling = Ceiling::new(p, norm).with_hooks_fingerprint("abc123".into());
        let a = ceiling
            .admit(&Request::default())
            .unwrap()
            .render()
            .argv()
            .to_vec();
        assert_eq!(a[a.len() - 2..], strs(&["--hooks-fingerprint", "abc123"]));
        assert!(a
            .windows(2)
            .any(|w| w == ["--approval-parent-tools", "bash"]));
    }

    #[test]
    fn admit_c12_c13_c29_unmodelled_fields_fail_closed() {
        for key in ["env", "attended", "mailbox", "channel", "task_state_root"] {
            let v = json!({ key: 1 });
            assert_eq!(
                Request::from_json(&v).unwrap_err(),
                CeilingViolation::Unmodeled(key.into())
            );
        }
        let msg = req(json!({"tools": ["msg_send"]}));
        assert_eq!(
            admit(parent(), &msg).unwrap_err(),
            CeilingViolation::Unmodeled("msg_send".into())
        );
        let inherit = admit(
            parent(),
            &Request::from_json(&serde_json::Value::Null).unwrap(),
        )
        .unwrap();
        assert_eq!(inherit.tools(), &set(&["bash", "read_file"]));
    }

    #[test]
    fn admit_c14_tool_aliases_are_normalised_before_the_subset_check() {
        let g = admit(parent(), &req(json!({"tools": ["Bash", "read-file"]}))).unwrap();
        assert_eq!(g.tools(), &set(&["bash", "read_file"]));
        assert!(matches!(
            admit(parent(), &req(json!({"tools": ["Nope"]}))),
            Err(CeilingViolation::Tools { .. })
        ));
    }

    #[test]
    fn admit_c8c_parent_roots_are_held_not_resolved_again() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(base.join("a/sub")).unwrap();
        // chela#106: a held root is granted in the form the parent stored, never resolved to a
        // new target. Swapped for a symlink to `/` after the parent started, it is refused in
        // every branch (the cause is the moved root, not the request).
        let root = base.join("a");
        let mut p = parent();
        p.trusted_paths = vec![root.clone()];
        let held = root.to_str().unwrap().to_owned();
        assert!(argv(p.clone(), &Request::default()).contains(&held));
        std::fs::rename(&root, base.join("moved")).unwrap();
        std::os::unix::fs::symlink("/", &root).unwrap();
        let moved = CeilingViolation::RootMoved { path: held };
        for want in [Some(base.join("moved/sub")), Some("/tmp".into()), None] {
            let r = match want {
                Some(w) => req(json!({"trusted_paths": [w]})),
                None => Request::default(),
            };
            assert_eq!(admit(p.clone(), &r).unwrap_err(), moved);
        }
        // chela#1414: an empty or relative held root admits nothing, in either branch, even
        // beside a usable root.
        let rows = [("", HeldRootWhy::Empty), ("a", HeldRootWhy::Relative)];
        for (root, why) in rows {
            let mut p = parent();
            p.trusted_paths = vec![base.clone(), PathBuf::from(root)];
            let narrow = req(json!({"trusted_paths": [base.join("moved/sub")]}));
            for r in [
                Request::default(),
                narrow,
                req(json!({"trusted_paths": []})),
            ] {
                let got = admit(p.clone(), &r).unwrap_err();
                assert_eq!(got, CeilingViolation::HeldRoot { why }, "{root:?}");
            }
        }
    }

    #[test]
    fn errors_name_their_cause() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(base.join("root")).unwrap();
        let mut p = parent();
        p.trusted_paths = vec![base.join("root")];
        let r = req(json!({"trusted_paths": [base.join("root/nope")]}));
        let kind = std::io::ErrorKind::NotFound;
        assert!(matches!(
            admit(p, &r),
            Err(CeilingViolation::Path { why: PathWhy::Unresolvable(k), .. }) if k == kind
        ));
        for (v, key) in [
            (json!({"tools": "bash"}), "tools"),
            (json!({"policy": 3}), "policy"),
            (json!("caps"), "caps"),
            (json!([1]), "caps"),
            (json!(7), "caps"),
        ] {
            let want = CeilingViolation::Malformed(key.into());
            assert_eq!(Request::from_json(&v).unwrap_err(), want);
        }
        // chela#1414 2b: a string that does not parse is `Malformed`, not the field's cause.
        for (v, key) in [
            (json!({"policy": "root"}), "policy"),
            (json!({"profile": "Bad Name"}), "profile"),
            (json!({"profile": ""}), "profile"),
            (json!({"sandbox": "bogus"}), "sandbox"),
        ] {
            let want = CeilingViolation::Malformed(key.into());
            assert_eq!(admit(parent(), &req(v)).unwrap_err(), want);
        }
        // chela#1414 2a: a held root is refused as `HeldRoot`, never as the request's `Path`.
        use std::os::unix::ffi::OsStrExt;
        let not_utf8 = PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/\xff"));
        let rows = [
            (PathBuf::new(), HeldRootWhy::Empty),
            (PathBuf::from("rel"), HeldRootWhy::Relative),
            (not_utf8, HeldRootWhy::NotUtf8),
        ];
        for (root, why) in rows {
            let mut p = parent();
            p.trusted_paths = vec![root];
            let got = admit(p, &Request::default()).unwrap_err();
            assert_eq!(got, CeilingViolation::HeldRoot { why });
        }
        // Item 5: the cause is named in words and a requested path is printed escaped.
        let v = CeilingViolation::Path {
            path: "a\nb\x1b[2J".into(),
            why: PathWhy::Outside,
        };
        let text = v.to_string();
        assert!(text.contains("not under a parent root"), "{text}");
        assert!(!text.contains('\n') && !text.contains('\x1b'), "{text}");
        let text = CeilingViolation::Unmodeled("k\ny".into()).to_string();
        assert!(!text.contains('\n'), "{text}");
    }

    /// SUPERSET-style randomised check of I1 (chela#1414): parents hold random roots (empty,
    /// relative, `.`, `..`, absolute, non-UTF-8); no request is admitted while one is unusable,
    /// and every admitted path is absolute and under a held root. Seeds are fixed and printed.
    #[test]
    fn admit_never_trusts_an_unusable_held_root_randomised() {
        use std::os::unix::ffi::OsStrExt;
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(base.join("a/sub")).unwrap();
        let roots = [
            PathBuf::new(),
            PathBuf::from("a"),
            PathBuf::from("."),
            PathBuf::from(".."),
            base.clone(),
            base.join("a"),
            PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/\xff")),
        ];
        let paths = [
            base.join("a/sub"),
            base.clone(),
            PathBuf::from("/"),
            PathBuf::from("."),
            PathBuf::from("a"),
            PathBuf::from("/tmp"),
        ];
        for seed in [1_u64, 7, 42, 1414, 0x00C0_FFEE] {
            let mut x = seed;
            let mut next = |n: usize| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                usize::try_from(x % n as u64).unwrap()
            };
            for _ in 0..200 {
                let mut p = parent();
                p.trusted_paths = (0..1 + next(3))
                    .map(|_| roots[next(roots.len())].clone())
                    .collect();
                let r = match next(3) {
                    0 => Request::default(),
                    n => Request {
                        trusted_paths: Some(
                            (0..n)
                                .map(|_| paths[next(paths.len())].to_string_lossy().into())
                                .collect(),
                        ),
                        ..Request::default()
                    },
                };
                let bad = p
                    .trusted_paths
                    .iter()
                    .any(|h| h.to_str().is_none() || !h.is_absolute());
                let got = admit(p.clone(), &r);
                if bad {
                    let held = matches!(got, Err(CeilingViolation::HeldRoot { .. }));
                    assert!(held, "seed {seed}: {:?} {r:?} -> {got:?}", p.trusted_paths);
                } else if let Ok(g) = got {
                    for path in &g.trusted_paths {
                        let ok = Path::new(path).is_absolute()
                            && p.trusted_paths
                                .iter()
                                .any(|h| Path::new(path).starts_with(h));
                        assert!(ok, "seed {seed}: {path:?} under {:?}", p.trusted_paths);
                    }
                }
            }
        }
    }

    #[test]
    fn render_keeps_legacy_flag_order() {
        let tmp = tempfile::tempdir().unwrap();
        let trusted = tmp.path().canonicalize().unwrap();
        let mut p = parent();
        p.trusted_paths = vec![trusted.clone()];
        p.sandbox = Some("read-only".into());
        p.gh_flags = strs(&["--allow-gh"]);
        p.tmux_flags = strs(&["--allow-tmux", "/s"]);
        p.profile = Some("plan".into());
        p.subscription_auth = true;
        p.attended = true;
        let a = argv(p, &Request::default());
        assert_eq!(
            a,
            strs(&[
                "--tools",
                "bash,read_file",
                "--trusted-path",
                trusted.to_str().unwrap(),
                "--sandbox",
                "read-only",
                "--allow-gh",
                "--allow-tmux",
                "/s",
                "--policy",
                "allow-all",
                "--profile",
                "plan",
                "--auth",
                "subscription",
                "--approval-parent-tools",
                "bash",
            ])
        );
    }

    #[test]
    fn render_c26_c27_c28_mailbox_comes_only_from_the_parent_session() {
        let none = admit(parent(), &Request::default()).unwrap().render();
        assert!(!none.argv()[1].contains("msg_send"));
        let scrub: Vec<String> = SCRUBBED_ENV.iter().map(|k| (*k).to_owned()).collect();
        // No task-state root held: its render-owned key is removed. No budget is wired, so
        // CHELA_TASK_BUDGET_USD is pinned unless rendered: neither set nor removed here.
        let scrub = [
            scrub,
            vec![
                TASK_STATE_ROOT_ENV.to_owned(),
                PING_REPLY_ROOT_ENV.to_owned(),
            ],
        ]
        .concat();
        let with_parent = [vec![PARENT_SESSION_ENV.to_owned()], scrub.clone()].concat();
        assert_eq!(none.env_remove(), with_parent);
        let marker = (SUBAGENT_ENV.to_owned(), "1".to_owned());
        assert_eq!(none.env_set(), std::slice::from_ref(&marker));
        // chela#1414: an empty session id is no channel.
        let mut p = parent();
        p.session_id = Some(String::new());
        let empty = admit(p, &req(json!({"tools": []}))).unwrap().render();
        assert_eq!(empty.argv()[..2], strs(&["--tools", ""]));
        assert_eq!(empty.env_set(), std::slice::from_ref(&marker));
        assert_eq!(empty.env_remove(), with_parent);
        let mut p = parent();
        p.session_id = Some("Y".into());
        let with = admit(p.clone(), &req(json!({"tools": []})))
            .unwrap()
            .render();
        assert_eq!(with.argv()[..2], strs(&["--tools", "msg_send"]));
        assert_eq!(
            with.env_set(),
            [
                ("CHELA_PARENT_SESSION_ID".to_owned(), "Y".to_owned()),
                marker
            ]
        );
        assert_eq!(with.env_remove(), scrub);
    }

    /// The `--tools` split the child CLI applies (crates/chela/src/main.rs, `--tools` arm).
    fn cli_tools(value: &str) -> BTreeSet<String> {
        value
            .split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect()
    }

    #[test]
    fn fix1_requested_tool_names_must_be_single_cli_tokens() {
        // chela#1414 I3: checked after normalising, before the reserved and subset checks.
        let mut p = parent();
        p.tools = set(&["bash", "x,agent", "bash ", " msg_send", ""]);
        for bad in ["x,agent", "bash ", " msg_send", "", "a b", "a\tb", "agent "] {
            let r = req(json!({"tools": [bad]}));
            let want = CeilingViolation::Malformed("tools".into());
            assert_eq!(admit(p.clone(), &r).unwrap_err(), want, "{bad:?}");
        }
    }

    #[test]
    fn fix1_held_tool_names_that_are_not_one_token_are_dropped() {
        let mut p = parent();
        p.tools = set(&["bash", "x,agent", "agent ", "\tmsg_send", "read file", ""]);
        let g = admit(p, &Request::default()).unwrap();
        assert_eq!(g.tools(), &set(&["bash"]));
    }

    #[test]
    fn p5d_t1_native_render_without_mailbox() {
        let mut p = parent();
        p.tools = set(&["bash", "agent", "msg_send"]);
        p.session_id = None;
        let g = admit(p, &Request::default()).unwrap();
        let rendered = g.render();
        let pair = rendered
            .argv()
            .windows(2)
            .find(|pair| pair[0] == "--tools")
            .expect("native --tools");
        assert_eq!(cli_tools(&pair[1]), set(&["bash"]));
    }

    #[test]
    fn fix1_rendered_tools_round_trip_through_the_child_cli_parser() {
        let held = ["bash", "read_file", "x,agent", " msg_send", "a b", "Agent"];
        for session in [None, Some("Y".to_owned())] {
            let mut p = parent();
            p.tools = set(&held);
            p.session_id = session.clone();
            for r in [Request::default(), req(json!({"tools": ["bash"]}))] {
                let g = admit(p.clone(), &r).unwrap();
                let mut want = g.tools().clone();
                if session.is_some() {
                    want.insert(MAILBOX_TOOL.into());
                }
                let seen = cli_tools(&g.render().argv()[1]);
                assert_eq!(seen, want, "{session:?} {r:?}");
            }
        }
    }

    #[test]
    fn fix1_profile_must_be_one_the_child_cli_accepts() {
        // Requested and held names go through chela_policy::profile_tiers, the CLI's parser.
        for name in ["readonly", "ro", "x"] {
            let mut p = parent();
            p.profile = Some(name.into());
            let want = CeilingViolation::Malformed("profile".into());
            let r = req(json!({ "profile": name }));
            assert_eq!(admit(p.clone(), &r).unwrap_err(), want, "{name}");
            assert_eq!(admit(p, &Request::default()).unwrap_err(), want, "{name}");
        }
        for name in ["plan", "review", "implement", "orchestrate"] {
            let mut p = parent();
            p.profile = Some(name.into());
            assert!(admit(p, &req(json!({ "profile": name }))).is_ok(), "{name}");
        }
    }

    #[test]
    fn fix1_held_sandbox_preset_is_parsed_before_inherit() {
        let mut p = parent();
        p.sandbox = Some("bogus".into());
        let want = CeilingViolation::Malformed("sandbox".into());
        assert_eq!(admit(p, &Request::default()).unwrap_err(), want);
    }

    #[test]
    fn fix1_malformed_sandbox_request_under_a_valid_held_preset() {
        let mut p = parent();
        p.sandbox = Some("read-only".into());
        let want = CeilingViolation::Malformed("sandbox".into());
        let r = req(json!({"sandbox": "nonsense"}));
        assert_eq!(admit(p, &r).unwrap_err(), want);
    }

    #[test]
    fn fix1_request_side_hyphenated_mailbox_is_refused() {
        let mut p = parent();
        p.tools = set(&["bash", "msg-send"]);
        let want = CeilingViolation::Unmodeled("msg_send".into());
        let r = req(json!({"tools": ["msg-send"]}));
        assert_eq!(admit(p, &r).unwrap_err(), want);
    }

    #[test]
    fn fix1_tools_display_escapes_requested_names() {
        let v = CeilingViolation::Tools {
            extra: vec!["a\nb\x1b[2J".into()],
        };
        let text = v.to_string();
        assert!(!text.contains('\n') && !text.contains('\x1b'), "{text}");
    }

    #[test]
    fn fix1_malformed_display_escapes_the_field() {
        let text = CeilingViolation::Malformed("k\ny\x1b[2J".into()).to_string();
        assert!(!text.contains('\n') && !text.contains('\x1b'), "{text}");
    }

    /// Every flag `render` can emit: its own seven, plus the `SandboxGh::flags()` /
    /// `SandboxTmux::flags()` outputs (config.rs) that arrive as the opaque `gh_flags` /
    /// `tmux_flags`.
    const RENDER_FLAGS: [&str; 11] = [
        "--tools",
        "--trusted-path",
        "--sandbox",
        "--policy",
        "--profile",
        "--auth",
        "--approval-parent-tools",
        "--hooks-fingerprint",
        "--no-gh",
        "--gh-token-file",
        "--allow-tmux",
    ];

    /// Every other flag the child CLI parser accepts, by the reason a caller may not pass it.
    const DENIED_CHILD_FLAGS: [(&str, &str); 12] = [
        (
            "-p --prompt --verbose -v --no-user-instructions",
            "not passed by the live launch",
        ),
        (
            "--interactive --sessions --supervise --orchestrate --tasks --max-parallel",
            "a mode",
        ),
        (
            "--resume --continue --from-seq --steal --attach",
            "another session's history",
        ),
        (
            "--model-registry --fallback",
            "selects models, providers and endpoints",
        ),
        (
            "--cwd",
            "sets the session root (SpawnRequest::cwd is checked instead)",
        ),
        (
            "--output-format --input-format --include-partial-messages --include-tool-progress",
            "the parent's protocol",
        ),
        (
            "--run-budget",
            "a run token budget (not the task cap; not passed by the live launch)",
        ),
        (
            "--mcp --recall",
            "starts MCP or memory servers (chela#157 110.1a: kept denied, see ALLOWED_CHILD_FLAGS)",
        ),
        ("--session-dir", "moves the session store"),
        ("--detach", "outlives the parent"),
        (
            "--approval-channel --approval-commands --allow-set-model --allow-chat-commands",
            "changes approval or signed input permissions",
        ),
        (
            "--proactive --proactive-raise-limits --unattended --idle-min --proactive-max-wall \
             --proactive-max-wakes --proactive-max-spawns --proactive-max-forks \
             --proactive-max-usd --proactive-max-tokens",
            "proactive mode and its limits",
        ),
    ];

    fn denied_flags() -> impl Iterator<Item = &'static str> {
        DENIED_CHILD_FLAGS
            .into_iter()
            .flat_map(|(f, _)| f.split_whitespace())
    }

    /// `Inert`: every other `CHELA_*` key the workspace reads; the child inherits the parent's
    /// value (limits, models, logging, hook events, build stamps: no tool, path or policy).
    /// `CHELA_NEWLINE_IN_MOUNTPOINT` and `CHELA_RO_PREFIX` are names inside a sandbox shell
    /// snippet, not chela env. `CHELA_MCP_CHILD` only narrows (a child of an MCP child stays
    /// one, chela#157 item 248); so does `CHELA_NO_COMMANDS`.
    const INHERITED_CHILD_ENV: &str = "CHELA_AGENTS_DIR CHELA_AGENT_BACKGROUND_QUEUE \
        CHELA_AGENT_MAX_BACKGROUND CHELA_AGENT_MIN_TIMEOUT_SECS CHELA_AGENT_PROGRESS \
        CHELA_APPROVAL_TIMEOUT_SECS CHELA_AUTH_BACKOFF_SECS CHELA_BUILD_VERSION CHELA_CA_BUNDLE CHELA_EVENT \
        CHELA_GROK_CLIENT_VERSION CHELA_INTENT_NUDGE CHELA_ITER_TIMING \
        CHELA_LEDGER_DIGEST CHELA_LEDGER_WATCH CHELA_LOG_PROMPTS CHELA_MAX_ITERATIONS CHELA_MAX_OUTPUT_TOKENS \
        CHELA_MAX_VERIFY_ATTEMPTS CHELA_MCP_CHILD CHELA_MEMORY_LEARN CHELA_MEMORY_RECALL \
        CHELA_MILESTONES CHELA_MODEL CHELA_MODEL_REGISTRY \
        CHELA_NEWLINE_IN_MOUNTPOINT CHELA_NO_COMMANDS CHELA_PROMPT_DEBUG CHELA_REASONING_EFFORT \
        CHELA_RECALL_MAX_CHARS CHELA_RO_PREFIX \
        CHELA_SCHEMA_PROJECT CHELA_TASK_TIMEOUT CHELA_BUILD_SHA CHELA_TOOL \
        CHELA_TUI_SARA_AM CHELA_VERBOSE CHELA_VERBOSITY CHELA_VERIFY_BEFORE_DONE CHELA_X_SEARCH_MODEL";

    /// `TestOnly`: set or read only by tests and test hooks; inherited, as a test run sets them
    /// for the whole process tree. (`CHELA_TEST_AFTER_EDIT` is a capability: denied.)
    const TEST_ONLY_ENV: &str = "CHELA_469_WFAIL_FAKE CHELA_B51_PROBE \
        CHELA_A2_B1_ARGS CHELA_A2_B1_REPORT CHELA_B285_MUST_RUN \
        CHELA_B58_SCRATCH_HOLD_DB CHELA_B58_SCRATCH_HOLD_DB2 CHELA_CONFINED_OK \
        CHELA_EXPECT_CONFINEMENT CHELA_F6_CONTROL CHELA_GLOB_SWEEP_DEPTH CHELA_LOCK_HOLDER_DIR \
        CHELA_PAID_BUDGET_TASK_USD CHELA_REAL_GH_ISSUE CHELA_SECRETS_CONFIG CHELA_SPOOL_FAIL_CHILD \
        CHELA_SPOOL_FAIL_DIR CHELA_SUPERSET_DUMP CHELA_SUPERSET_RUNS CHELA_SUPERSET_SEEDS CHELA_T8_BIN \
        CHELA_T8_WRITE CHELA_TEST_CLOSED_STDERR_FINISH \
        CHELA_TEST_CONTEXT_WINDOW CHELA_TEST_ENV_GUARD_PROBE CHELA_TEST_F227_CHILD CHELA_TEST_F227_WAIT \
        CHELA_TEST_FORCE_EXHAUST CHELA_TEST_SHUTDOWN_PROBE \
        CHELA_TEST_HOST_MODE_PROFILE CHELA_TEST_HOST_MODE_TOML CHELA_TEST_MISSING_STOP_HOME \
        CHELA_TEST_PANIC_TURN CHELA_TEST_POISON_902 CHELA_TEST_SECRET CHELA_TRACE_DUMP \
        CHELA_TEST_SPINNER_DROP_CHILD CHELA_TEST_SPINNER_UNWIND CHELA_UPDATE_GOLDEN \
        CHELA_UX5A_CAPTURE CHELA_UX5A_MODEL CHELA_UX5A_PROFILE";

    /// `Prefix(<class>)`: a `CHELA_…_` literal (a `vars()` scan, `starts_with`, `format!` or
    /// `concat!` part). `CHELA_INNER_*` carriers are `Removed`; `CHELA_*` is `Inert`, the scrub
    /// of every chela key from tool subprocesses.
    const PREFIX_ENV: [&str; 2] = ["CHELA_INNER_*", "CHELA_*"];

    fn launch(session: Option<&str>, roots: Vec<PathBuf>) -> PreparedSpawn {
        launch_running(session, roots, &exe())
    }

    /// A launch whose parent approved `program` besides the running (test) binary.
    fn launch_running(session: Option<&str>, roots: Vec<PathBuf>, program: &Path) -> PreparedSpawn {
        let mut p = parent();
        p.session_id = session.map(str::to_owned);
        p.gh_flags = strs(&["--allow-gh"]);
        p.trusted_paths = roots;
        let ceiling = Ceiling::new(p, norm).with_programs(&[program.into()]);
        let ceiling = ceiling.unwrap();
        ceiling.admit(&Request::default()).unwrap().render()
    }

    /// The running test binary: approved by default, as the chela binary is in the parent.
    fn exe() -> PathBuf {
        std::env::current_exe().unwrap()
    }

    fn request(args: &[&str]) -> SpawnRequest {
        let mut r = SpawnRequest::new(exe());
        r.args = args.iter().map(OsString::from).collect();
        r
    }

    /// Spawn through a check expected to refuse: the closure must never run.
    fn refused(p: PreparedSpawn, req: SpawnRequest) -> SpawnError {
        let mut calls = 0;
        let err = (p.spawn_with(req, |_| {
            calls += 1;
            Err(std::io::Error::other("spawned"))
        }))
        .unwrap_err();
        assert_eq!(calls, 0, "{err}");
        err
    }

    /// Spawn through every check: the closure runs once and its error comes back.
    fn reached(p: PreparedSpawn, req: SpawnRequest) {
        let mut calls = 0;
        let err = (p.spawn_with(req, |_| {
            calls += 1;
            Err(std::io::Error::other("reached"))
        }))
        .unwrap_err();
        assert_eq!(
            (calls, err.to_string().as_str()),
            (1, "spawn failed: reached")
        );
    }

    /// chela#157 (110.1a, operator decision): `--mcp` and `--recall` are named here, not only
    /// through the denied table, so moving them out of it and into the allowed list fails.
    #[test]
    fn mcp_and_recall_stay_refused_for_the_child() {
        for flag in ["--mcp", "--recall"] {
            for args in [
                &[flag, "none"][..],
                &[flag, "srv"],
                &["--model", "m", flag, "x"],
            ] {
                let err = refused(launch(None, vec![]), request(args));
                assert!(
                    matches!(&err, SpawnError::UnlistedFlag(f) if f == flag),
                    "{args:?}: {err}"
                );
            }
            assert!(!ALLOWED_CHILD_FLAGS.contains(&flag), "{flag}");
            let argv = launch(None, vec![]).argv().to_vec();
            assert!(!argv.iter().any(|a| a == flag), "{argv:?}");
        }
    }

    #[test]
    fn unlisted_flag_refused() {
        let odd = [
            "--no-gh-x",
            "--model=m",
            "--MODEL",
            "---model",
            "hello",
            "-",
        ];
        for flag in RENDER_FLAGS.into_iter().chain(denied_flags()).chain(odd) {
            let err = refused(launch(None, vec![]), request(&[flag, "v"]));
            assert!(
                matches!(&err, SpawnError::UnlistedFlag(f) if f == flag),
                "{err}"
            );
            let late = request(&["--model", "m", flag, "v"]);
            assert!(matches!(
                refused(launch(None, vec![]), late),
                SpawnError::UnlistedFlag(_)
            ));
        }
        for args in [
            &["--model"][..],
            &["--model", "--policy"],
            &["--result", "-"],
        ] {
            let err = refused(launch(None, vec![]), request(args));
            assert!(
                matches!(&err, SpawnError::FlagValue(f) if f == args[0]),
                "{err}"
            );
        }
        let live = [
            "--prompt-file",
            "/s/prompt.md",
            "--result",
            "/s/result.json",
            "--model",
            "m",
            "--system-prompt-file",
            "/s/system.md",
        ];
        reached(launch(Some("Y"), vec![]), request(&live));
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_arg_refused() {
        use std::os::unix::ffi::OsStrExt;
        let bad = std::ffi::OsStr::from_bytes(b"m\xff").to_owned();
        for args in [vec![bad.clone(), "v".into()], vec!["--model".into(), bad]] {
            let mut r = request(&[]);
            r.args = args;
            assert!(matches!(
                refused(launch(None, vec![]), r),
                SpawnError::NotUtf8Arg
            ));
        }
    }

    #[test]
    fn unlisted_env_refused() {
        let keys = [&SCRUBBED_ENV[..], &DENIED_CHILD_ENV, &PINNED_CHILD_ENV].concat();
        let odd = [
            PARENT_SESSION_ENV,
            "CHELA_INNER_LD_PRELOAD",
            "chela_event_log",
            "PATH",
            TASK_BUDGET_ENV,
        ];
        for key in keys.into_iter().chain(odd) {
            let mut r = request(&[]);
            r.env = vec![(key.to_owned(), "/".into())];
            let err = refused(launch(Some("Y"), vec![]), r);
            assert!(
                matches!(&err, SpawnError::UnlistedEnv(k) if k == key),
                "{err}"
            );
        }
        let mut r = request(&[]);
        r.env = ALLOWED_CHILD_ENV
            .map(|k| (k.to_owned(), "1".into()))
            .to_vec();
        reached(launch(Some("Y"), vec![]), r);
    }

    /// P6-e2b (kernel): `spawn_with` accepts the new caller env key `CHELA_SESSION_ID_FILE`
    /// (ExecWorker's per-dispatch session-id file) and still refuses a key off the allow-list.
    #[test]
    fn p6e2b_k1_spawn_with_accepts_session_id_file_env_and_refuses_unlisted() {
        let mut r = request(&[]);
        r.env = vec![("CHELA_SESSION_ID_FILE".to_owned(), "/s/session-id".into())];
        reached(launch(Some("Y"), vec![]), r);
        let mut bad = request(&[]);
        bad.env = vec![("CHELA_SESSION_ID_FILE_X".to_owned(), "/s/x".into())];
        let err = refused(launch(Some("Y"), vec![]), bad);
        assert!(
            matches!(&err, SpawnError::UnlistedEnv(k) if k == "CHELA_SESSION_ID_FILE_X"),
            "{err}"
        );
    }

    type Seen = (Vec<String>, BTreeMap<String, Option<String>>);

    fn seen(cmd: &Command) -> Seen {
        let text = |s: &std::ffi::OsStr| s.to_str().unwrap().to_owned();
        let args = cmd.get_args().map(text).collect();
        let env = cmd
            .get_envs()
            .map(|(k, v)| (text(k), v.map(text)))
            .collect();
        (args, env)
    }

    #[test]
    fn rendered_args_and_env_applied_exactly() {
        // C28 at the spawn: the rendered session id wins, and with none the key is removed.
        let _lock = crate::test_env_lock();
        for session in [Some("Y"), None] {
            let rendered = launch(session, vec![]);
            let caller = ["--model", "m"];
            let want_args = [strs(&caller), rendered.argv().to_vec()].concat();
            let mut want_env = BTreeMap::from([("CHELA_EVENT_LOG".into(), Some("1".into()))]);
            let parent = |k: &str| std::env::var(k).ok();
            let carriers = std::env::vars()
                .map(|(k, _)| k)
                .filter(|k| k.starts_with("CHELA_INNER_"));
            let denied = [&SCRUBBED_ENV[..], &DENIED_CHILD_ENV, &[PARENT_SESSION_ENV]].concat();
            want_env.extend(
                carriers
                    .chain(denied.iter().map(|k| (*k).to_owned()))
                    .map(|k| (k, None)),
            );
            want_env.insert(crate::worker::IRREVERSIBLE_GRANT_ENV.into(), None);
            want_env.extend(PINNED_CHILD_ENV.map(|k| (k.to_owned(), parent(k))));
            want_env.extend(session.map(|s| (PARENT_SESSION_ENV.into(), Some(s.into()))));
            want_env.extend([(SUBAGENT_ENV.into(), Some("1".into()))]);
            // No task-state root held: its key removed, and no roots to bind. No budget is
            // wired: CHELA_TASK_BUDGET_USD is pinned to the parent's value (in
            // PINNED_CHILD_ENV, added above), not removed.
            want_env.extend([(TASK_STATE_ROOT_ENV.into(), None)]);
            want_env.extend([(PING_REPLY_ROOT_ENV.into(), None)]);
            want_env.extend([(ROOT_IDS_ENV.into(), Some(String::new()))]);
            let mut r = request(&caller);
            r.env = vec![("CHELA_EVENT_LOG".into(), "1".into())];
            let mut got = None;
            let err = (rendered.spawn_with(r, |s| {
                got = Some(seen(&s.cmd));
                Err(std::io::Error::other("captured"))
            }))
            .unwrap_err();
            assert!(matches!(err, SpawnError::Io(_)));
            assert_eq!(got, Some((want_args, want_env)), "{session:?}");
        }
    }

    #[test]
    fn spawn_closure_error_propagates_no_charge_hook() {
        // C49 (spawn part): a program that does not exist returns the closure's error.
        let missing = PathBuf::from("/nonexistent/chela-p3a1b-c49");
        let r = SpawnRequest::new(&missing);
        let err = launch_running(None, vec![], &missing)
            .spawn_with(r, Spawner::spawn)
            .unwrap_err();
        assert!(matches!(&err, SpawnError::Io(e) if e.kind() == std::io::ErrorKind::NotFound));
    }

    /// chela-tools subagent.rs `spawn_with_retry` over a `Spawner`: the cancel check, then up
    /// to 5 ETXTBSY retries, each running `on_busy` (the live loop sleeps 50 ms there).
    #[cfg(unix)]
    fn live_retry(
        s: &mut Spawner,
        cancelled: impl Fn() -> bool,
        mut on_busy: impl FnMut(),
    ) -> std::io::Result<Child> {
        let mut tries = 0;
        loop {
            if cancelled() {
                return Err(Spawner::cancelled());
            }
            match s.spawn() {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < 5 => {
                    tries += 1;
                    on_busy();
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                other => return other,
            }
        }
    }

    /// An executable script at `path`, still open for writing while `held` lives.
    #[cfg(unix)]
    fn script(path: &Path, body: &str) -> std::fs::File {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt;
        let mut file = std::fs::File::create(path).unwrap();
        writeln!(file, "#!/bin/sh\n{body}").unwrap();
        // exec-ok: holds the write fd open on purpose: it tests the ETXTBSY retry itself
        let mode = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(path, mode).unwrap();
        file
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_retry_loop_fits_spawner() {
        let _lock = crate::test_env_lock(); // chela#145 item 4: spawns a child
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ok.sh");
        let mut held = Some(script(&path, "exit 0"));
        let mut busy = 0;
        let ok = || launch_running(None, vec![], &path);
        let mut child = (ok().spawn_with(SpawnRequest::new(&path), |s| {
            live_retry(
                s,
                || false,
                || {
                    busy += 1;
                    held = None;
                },
            )
        }))
        .expect("spawned after ETXTBSY");
        assert!(child.wait().unwrap().success());
        assert!(
            busy >= 1,
            "the first spawn of a file open for writing is ETXTBSY"
        );
        let err = (ok().spawn_with(SpawnRequest::new(&path), |s| live_retry(s, || true, || {})))
            .unwrap_err();
        assert!(matches!(&err, SpawnError::Cancelled), "{err}");
    }

    /// chela#105: the closure's cancel is `Cancelled`; an OS `Interrupted` (EINTR included) is
    /// an `Io` error with its cause, never read as a cancel.
    #[test]
    fn cancel_is_its_own_variant_not_an_os_interrupt() {
        let run = |e: std::io::Error| {
            let req = SpawnRequest::new(exe());
            let mut e = Some(e);
            let once = |_: &mut Spawner| Err(e.take().expect("one call"));
            launch(None, vec![]).spawn_with(req, once).unwrap_err()
        };
        let err = run(Spawner::cancelled());
        assert!(matches!(err, SpawnError::Cancelled), "{err}");
        assert_eq!(err.to_string(), "spawn cancelled");
        let interrupted = std::io::ErrorKind::Interrupted;
        let os = [
            std::io::Error::from(interrupted),
            std::io::Error::new(interrupted, "spawn cancelled"),
            #[cfg(unix)]
            std::io::Error::from_raw_os_error(libc::EINTR),
        ];
        for e in os {
            let err = run(e);
            assert!(
                matches!(&err, SpawnError::Io(e) if e.kind() == interrupted),
                "{err}"
            );
        }
    }

    /// Sets env vars and puts each previous value back on drop, a panic included.
    struct EnvGuard(Vec<(String, Option<OsString>)>);

    impl EnvGuard {
        fn set(vars: &[(&str, &str)]) -> Self {
            let old = vars.iter().map(|(k, v)| {
                let was = std::env::var_os(k);
                std::env::set_var(k, v);
                ((*k).to_owned(), was)
            });
            Self(old.collect())
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, was) in self.0.drain(..).rev() {
                match was {
                    Some(v) => std::env::set_var(&key, v),
                    None => std::env::remove_var(&key),
                }
            }
        }
    }

    /// The env a real child sees with `vars` set in this (the parent) process meanwhile, and
    /// the parent's `HOME` read under the same lock.
    #[cfg(unix)]
    fn child_env(vars: &[(&str, &str)]) -> (BTreeMap<String, String>, Option<String>) {
        let _lock = crate::test_env_lock();
        let parent_home = std::env::var("HOME").ok();
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("env.txt");
        let path = dir.path().join("dump.sh");
        drop(script(&path, &format!("env > '{}'", out.display())));
        let guard = EnvGuard::set(vars);
        let spawned = (launch_running(Some("Y"), vec![], &path))
            .spawn_with(SpawnRequest::new(&path), |s| live_retry(s, || false, || {}));
        drop(guard);
        assert!(spawned.expect("spawned").wait().unwrap().success());
        let text = std::fs::read_to_string(out).unwrap();
        let pairs = text.lines().filter_map(|l| l.split_once('='));
        let env = pairs.map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
        (env, parent_home)
    }

    #[cfg(unix)]
    #[test]
    fn inherited_capability_env_scrubbed() {
        // Spelled out, not read from the lists under test.
        let denied: Vec<&str> = "CHELA_TRUSTED_PATHS CHELA_POLICY_OVERRIDE \
            CHELA_SANDBOX_ALLOWED_MOUNTS CHELA_SANDBOX_FILESYSTEM_MODE CHELA_SANDBOX_INNER_NAMES \
            CHELA_SANDBOX_NO_LOGIN CHELA_ALLOW_PRIVATE_FETCH CHELA_VERIFY_COMMANDS CHELA_TEST_AFTER_EDIT CHELA_BIN \
            CHELA_SUBAGENT_PARENT_PID CHELA_INNER_LD_PRELOAD CHELA_TERMINAL_CHAT CHELA_INPUT_EVENTS"
            .split_whitespace()
            .collect();
        // Pinned unless rendered (chela#139 fix round 1, A1): with no budget wired, the
        // parent's task cap reaches the child as before the carve existed.
        let kept = [
            "CHELA_REQUIRE_CONFINEMENT",
            "CHELA_PAID_BUDGET_MODE",
            "CHELA_MAX_ITERATIONS",
            "CHELA_TASK_BUDGET_USD",
        ];
        let vars: Vec<(&str, &str)> = denied.iter().chain(&kept).map(|k| (*k, "1")).collect();
        let (env, _) = child_env(&vars);
        for key in denied {
            assert!(!env.contains_key(key), "{key} reached the child");
        }
        for key in kept {
            assert_eq!(env.get(key).map(String::as_str), Some("1"), "{key}");
        }
        assert_eq!(env.get(PARENT_SESSION_ENV).map(String::as_str), Some("Y"));
    }

    #[cfg(unix)]
    #[test]
    fn home_and_chela_home_pinned() {
        let (env, home) = child_env(&[("CHELA_HOME", "/parent/chela-home")]);
        assert_eq!(
            env.get("CHELA_HOME").map(String::as_str),
            Some("/parent/chela-home")
        );
        assert_eq!(env.get("HOME"), home.as_ref());
        // chela#114 B7: the child derives its default root from these, and no caller sets
        // them or the render-owned roots.
        for key in [
            "HOME",
            "CHELA_HOME",
            TASK_STATE_ROOT_ENV,
            ROOT_IDS_ENV,
            PING_REPLY_ROOT_ENV,
        ] {
            let mut r = request(&[]);
            r.env = vec![(key.to_owned(), "/other".into())];
            let err = refused(launch(None, vec![]), r);
            assert!(
                matches!(&err, SpawnError::UnlistedEnv(k) if k == key),
                "{err}"
            );
        }
    }

    /// 157-105.3: the XDG config roots are pinned like `HOME`. The spawn sets each one to the
    /// parent's value, or removes it when the parent has none, so nothing applied before the
    /// pin can steer the child elsewhere, and a caller can never supply one.
    #[test]
    fn xdg_config_roots_pinned_to_the_parent() {
        const XDG: [&str; 4] = [
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "XDG_CACHE_HOME",
        ];
        for key in XDG {
            let mut r = request(&[]);
            r.env = vec![(key.to_owned(), "/child/steered".into())];
            let err = refused(launch(None, vec![]), r);
            assert!(
                matches!(&err, SpawnError::UnlistedEnv(k) if k == key),
                "{err}"
            );
        }
        for parent_set in [true, false] {
            let _lock = crate::test_env_lock();
            let vars = XDG.map(|k| (k, "/parent/xdg"));
            let _guard = EnvGuard::set(&vars);
            if !parent_set {
                for key in XDG {
                    std::env::remove_var(key);
                }
            }
            let mut got = None;
            let err = (launch(None, vec![]).spawn_with(request(&[]), |s| {
                got = Some(seen(&s.cmd).1);
                Err(std::io::Error::other("captured"))
            }))
            .unwrap_err();
            assert!(matches!(err, SpawnError::Io(_)));
            let env = got.expect("the spawn closure ran");
            let want = parent_set.then(|| "/parent/xdg".to_owned());
            for key in XDG {
                assert_eq!(
                    env.get(key),
                    Some(&want),
                    "{key} (parent set: {parent_set})"
                );
            }
        }
    }

    /// chela#131 v3: the parent's ping-reply mailbox root is checked at admit like a held
    /// root, always granted, and rendered as its own env key (not a flag, not a trusted
    /// root): the child's one mailbox root. None held removes the key. chela#131 A1-B4 (M2):
    /// a moved or missing one never blocks the spawn — admitted, the key removed.
    #[cfg(unix)]
    #[test]
    fn ping_reply_root_is_rendered_for_the_child() {
        let (_tmp, root, outside) = base_dirs();
        let mailbox = root.with_file_name("ping-reply");
        std::fs::create_dir(&mailbox).unwrap();
        let held = |m: &Path| {
            let mut p = parent();
            p.ping_reply_root = Some(m.to_owned());
            p
        };
        let granted = admit(held(&mailbox), &Request::default()).unwrap();
        assert_eq!(granted.mailbox_off(), None, "a usable root is granted");
        let g = granted.render();
        let m = mailbox.to_str().unwrap().to_owned();
        assert!(g
            .env_set()
            .contains(&(PING_REPLY_ROOT_ENV.into(), m.clone())));
        assert!(!g.env_remove().contains(&PING_REPLY_ROOT_ENV.into()));
        assert!(!g.argv().contains(&m), "not a flag: {:?}", g.argv());
        let link = mailbox.with_file_name("ping-reply-link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let gone = mailbox.with_file_name("ping-reply-gone");
        for (unusable, cause) in [(&link, "resolves to itself"), (&gone, "does not resolve")] {
            let granted = admit(held(unusable), &Request::default())
                .expect("a mailbox root never blocks the spawn");
            // chela#155: the grant names the cause for the launcher to report.
            let off = granted.mailbox_off().expect("the mailbox-off status");
            assert!(
                off.contains("subagent gets no mailbox") && off.contains(cause),
                "{off}"
            );
            let g = granted.render();
            assert!(g.env_remove().contains(&PING_REPLY_ROOT_ENV.into()));
            assert!(!g.env_set().iter().any(|(k, _)| k == PING_REPLY_ROOT_ENV));
        }
        let none = admit(parent(), &Request::default()).unwrap();
        assert_eq!(
            none.mailbox_off(),
            None,
            "no held root is not an off mailbox"
        );
        assert!(none
            .render()
            .env_remove()
            .contains(&PING_REPLY_ROOT_ENV.into()));
    }

    /// chela#114 B4: the held task-state root is checked like a trusted root, always granted,
    /// rendered as its own env key (not a flag), re-checked at the spawn, and bound with every
    /// root to the `dev:ino` this test reads itself.
    #[cfg(unix)]
    #[test]
    fn default_task_state_root_is_rendered_and_matched() {
        use std::os::unix::fs::MetadataExt;
        let (_tmp, root, outside) = base_dirs();
        let ts = root.with_file_name("ts");
        std::fs::create_dir(&ts).unwrap();
        let held = |ts: &Path| {
            let mut p = parent();
            (p.task_state_root, p.trusted_paths) = (Some(ts.to_owned()), vec![root.clone()]);
            p
        };
        let narrow = req(json!({"trusted_paths": [root.join("sub")]}));
        let g = admit(held(&ts), &narrow).unwrap().render();
        let ts_str = ts.to_str().unwrap().to_owned();
        assert!(g
            .env_set()
            .contains(&(TASK_STATE_ROOT_ENV.into(), ts_str.clone())));
        assert!(!g.env_remove().contains(&TASK_STATE_ROOT_ENV.into()));
        assert!(!g.argv().contains(&ts_str), "not a flag: {:?}", g.argv());
        let id = |p: &Path| {
            std::fs::symlink_metadata(p)
                .map(|m| (m.dev(), m.ino()))
                .unwrap()
        };
        let want = [id(&ts), id(&root.join("sub"))].map(|(d, i)| format!("{d}:{i}"));
        let mut ids = None;
        let _ = g.spawn_with(request(&[]), |s| {
            let mut envs = s.cmd.get_envs();
            let found = envs.find(|(k, _)| k.to_str() == Some(ROOT_IDS_ENV));
            ids = found.and_then(|(_, v)| v).map(OsString::from);
            Err(std::io::Error::other("captured"))
        });
        assert_eq!(ids, Some(OsString::from(want.join(","))));
        // Moved before admit: refused; moved after admit: refused at the spawn.
        let link = ts.with_file_name("ts-link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let moved = CeilingViolation::RootMoved {
            path: link.display().to_string(),
        };
        assert_eq!(admit(held(&link), &narrow).unwrap_err(), moved);
        let g = admit(held(&ts), &Request::default()).unwrap().render();
        std::fs::rename(&ts, ts.with_file_name("ts-moved")).unwrap();
        std::os::unix::fs::symlink(&outside, &ts).unwrap();
        let err = refused(g, request(&[]));
        assert!(
            matches!(&err, SpawnError::RootMoved(r) if *r == ts_str),
            "{err}"
        );
        assert!(err.to_string().contains("restart chela"), "{err}");
    }

    /// chela#114 R2: a parent tool that is not one CLI token is reported, not silently lost.
    #[test]
    fn malformed_parent_tools_are_reported_once_dropped() {
        let mut p = parent();
        p.tools = set(&["bash", "a b", "x,y", "agent", "msg-send"]);
        let c = Ceiling::new(p, norm);
        assert_eq!(c.tools(), &set(&["bash"]));
        assert_eq!(c.dropped_tools(), ["a b", "x,y"]);
    }

    fn base_dirs() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (root, outside) = (base.join("root"), base.join("outside"));
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        (tmp, root, outside)
    }

    fn with_cwd(cwd: &Path) -> SpawnRequest {
        let mut r = request(&[]);
        r.cwd = Some(cwd.to_owned());
        r
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn cwd_outside_roots_refused() {
        let _lock = crate::test_env_lock();
        let (_tmp, root, outside) = base_dirs();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let at = |c: &Path| refused(launch(None, vec![root.clone()]), with_cwd(c));
        for bad in [
            outside.clone(),
            root.join("link"),
            root.join("sub/../../outside"),
        ] {
            let err = at(&bad);
            assert!(
                matches!(
                    &err,
                    SpawnError::Cwd {
                        why: PathWhy::Outside,
                        ..
                    }
                ),
                "{err}"
            );
        }
        let gone = PathWhy::Unresolvable(std::io::ErrorKind::NotFound);
        assert!(matches!(at(&root.join("nope")), SpawnError::Cwd { why, .. } if why == gone));
        let mut dir = None;
        let req = with_cwd(&root.join("sub/../sub"));
        let _ = launch(None, vec![root.clone()]).spawn_with(req, |s| {
            dir = s.cmd.get_current_dir().map(Path::to_owned);
            Err(std::io::Error::other("captured"))
        });
        assert_eq!(dir, Some(root.join("sub")), "the canonical cwd is applied");
        reached(
            launch(None, vec![]),
            with_cwd(&std::env::current_dir().unwrap()),
        );
    }

    #[cfg(unix)]
    #[test]
    fn root_swapped_after_admit_refused() {
        let (_tmp, root, outside) = base_dirs();
        let held = launch(None, vec![root.clone()]);
        std::fs::rename(&root, root.with_file_name("moved")).unwrap();
        std::os::unix::fs::symlink(&outside, &root).unwrap();
        let err = refused(held, request(&[]));
        assert!(
            matches!(&err, SpawnError::RootMoved(r) if Path::new(r) == root),
            "{err}"
        );
        let held = launch(None, vec![outside.clone()]);
        std::fs::remove_dir(&outside).unwrap();
        // chela#114 A1: a root that no longer resolves keeps its cause, not "moved".
        let gone = refused(held, request(&[]));
        assert!(
            matches!(&gone, SpawnError::RootUnresolved { path, kind }
                if Path::new(path) == outside && *kind == std::io::ErrorKind::NotFound),
            "{gone}"
        );
        reached(
            launch(None, vec![root.with_file_name("moved")]),
            request(&[]),
        );
    }

    #[cfg(unix)]
    #[test]
    fn held_root_not_stored_canonical_is_refused() {
        let (_tmp, root, _) = base_dirs();
        let link = root.with_file_name("via-link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        // chela#106: a held root is granted as stored, so one that is not its own canonical
        // form is refused, inherited or narrowed (the cause is the root, not the request).
        let narrow = req(json!({"trusted_paths": [root.join("sub")]}));
        for held in [link.clone(), root.join("sub/..")] {
            let mut p = parent();
            p.trusted_paths = vec![held.clone()];
            let moved = CeilingViolation::RootMoved {
                path: held.display().to_string(),
            };
            for r in [&Request::default(), &narrow] {
                assert_eq!(admit(p.clone(), r).unwrap_err(), moved);
            }
        }
        let mut p = parent();
        p.trusted_paths = vec![root.join("nope")];
        let gone = CeilingViolation::RootUnresolved {
            path: root.join("nope").display().to_string(),
            kind: std::io::ErrorKind::NotFound,
        };
        assert_eq!(admit(p, &Request::default()).unwrap_err(), gone);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn cwd_under_symlinked_root_admitted() {
        let (_tmp, root, _) = base_dirs();
        let link = root.with_file_name("via-link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        let mut dir = None;
        let req = with_cwd(&link.join("sub"));
        let err = (launch(None, vec![root.clone()]).spawn_with(req, |s| {
            dir = s.cmd.get_current_dir().map(Path::to_owned);
            Err(std::io::Error::other("captured"))
        }))
        .unwrap_err();
        assert!(matches!(err, SpawnError::Io(_)), "{err}");
        assert_eq!(dir, Some(root.join("sub")));
    }

    /// #106 item 3: an approved program is canonicalised once, when added; at check time only
    /// the request is canonicalised, and it must equal that stored form.
    #[cfg(unix)]
    #[test]
    fn approved_program_resolved_once_when_added() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (a, b, link) = (base.join("a.sh"), base.join("b.sh"), base.join("chela"));
        drop((script(&a, "exit 0"), script(&b, "exit 0")));
        std::os::unix::fs::symlink(&a, &link).unwrap();
        let ceiling = Ceiling::new(parent(), norm).with_programs(std::slice::from_ref(&link));
        let launch = || {
            ceiling
                .as_ref()
                .unwrap()
                .admit(&Request::default())
                .unwrap()
                .render()
        };
        reached(launch(), SpawnRequest::new(&link));
        reached(launch(), SpawnRequest::new(&a));
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&b, &link).unwrap();
        // The approved file itself swapped for a symlink: its name no longer names it.
        std::fs::remove_file(&a).unwrap();
        std::os::unix::fs::symlink(&b, &a).unwrap();
        for program in [&link, &b, &a] {
            let err = refused(launch(), SpawnRequest::new(program));
            assert!(err.to_string().contains("not an approved program"), "{err}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn program_symlink_retarget_after_check_execs_checked_target() {
        let _lock = crate::test_env_lock(); // chela#145 item 4: spawns a child
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let out = base.join("out");
        let (a, b, link) = (base.join("a.sh"), base.join("b.sh"), base.join("chela"));
        drop(script(&a, &format!("echo a > '{}'", out.display())));
        drop(script(&b, &format!("echo b > '{}'", out.display())));
        std::os::unix::fs::symlink(&a, &link).unwrap();
        let launched = launch_running(None, vec![], &a);
        let mut child = (launched.spawn_with(SpawnRequest::new(&link), |s| {
            std::fs::remove_file(&link)?;
            std::os::unix::fs::symlink(&b, &link)?;
            live_retry(s, || false, || {})
        }))
        .unwrap();
        assert!(child.wait().unwrap().success());
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "a\n");
    }

    /// Run `body` (a shell script) as an approved program with `req` adjusted by `edit`;
    /// `before` runs in the closure, between every check and the spawn.
    #[cfg(unix)]
    fn run_script(
        body: &str,
        edit: impl FnOnce(&mut SpawnRequest),
        roots: Vec<PathBuf>,
        mut before: impl FnMut(),
    ) -> (tempfile::TempDir, Result<SpawnedChild, SpawnError>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("run.sh");
        drop(script(&path, body));
        let mut req = SpawnRequest::new(&path);
        edit(&mut req);
        let got = launch_running(None, roots, &path).spawn_with(req, |s| {
            before();
            live_retry(s, || false, || {})
        });
        (dir, got)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn cwd_swapped_between_check_and_exec_refused_or_pinned() {
        let _lock = crate::test_env_lock(); // chela#145 item 4: spawns a child
        let (_tmp, root, outside) = base_dirs();
        let out = outside.join("pwd.txt");
        let body = format!("pwd -P > '{}'", out.display());
        let at_sub = |r: &mut SpawnRequest| r.cwd = Some(root.join("sub"));
        let (_d, child) = run_script(&body, at_sub, vec![root.clone()], || {});
        assert!(child.unwrap().wait().unwrap().success());
        let pwd = std::fs::read_to_string(&out).unwrap();
        assert_eq!(Path::new(pwd.trim()), root.join("sub"));
        std::fs::remove_file(&out).unwrap();
        // Swapped for a symlink out of the root after the check: never followed.
        let swap = || {
            std::fs::rename(root.join("sub"), root.join("sub-old")).unwrap();
            std::os::unix::fs::symlink(&outside, root.join("sub")).unwrap();
        };
        let (_d, got) = run_script(&body, at_sub, vec![root.clone()], swap);
        let err = got.unwrap_err();
        let stale = |e: &SpawnError| matches!(e, SpawnError::Io(e) if e.raw_os_error() == Some(libc::ESTALE));
        assert!(stale(&err), "{err}");
        assert!(!out.exists(), "the child ran");
        // Replaced by another real directory at the same path: the child stays on the pinned
        // one (fchdir), which is no longer at the checked path.
        std::fs::create_dir(root.join("sub2")).unwrap();
        let at_sub2 = |r: &mut SpawnRequest| r.cwd = Some(root.join("sub2"));
        let replace = || {
            std::fs::rename(root.join("sub2"), root.join("sub2-old")).unwrap();
            std::fs::create_dir(root.join("sub2")).unwrap();
        };
        let (_d, got) = run_script(&body, at_sub2, vec![root.clone()], replace);
        let err = got.unwrap_err();
        assert!(stale(&err), "{err}");
        assert!(!out.exists(), "the child ran");
        // A final symlink is never opened through (O_NOFOLLOW): it does not resolve.
        let err = pin_cwd(&mut Command::new("x"), &root.join("sub")).unwrap_err();
        #[cfg(target_os = "macos")]
        assert_nofollow(&err);
        #[cfg(target_os = "linux")]
        {
            let nofollow = matches!(
                &err,
                SpawnError::Cwd {
                    why: PathWhy::Unresolvable(_),
                    ..
                }
            );
            assert!(nofollow, "{err}");
        }
    }

    /// chela#108: a final symlink is never opened through (`O_NOFOLLOW`), and a plain
    /// directory is pinned (a stub refusal fails the second half).
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_pin_cwd_refuses_a_final_symlink() {
        let (_tmp, root, outside) = base_dirs();
        let link = root.join("final-link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let err = pin_cwd(&mut Command::new("x"), &link).unwrap_err();
        assert_nofollow(&err);
        pin_cwd(&mut Command::new("x"), &root.join("sub")).expect("a real directory is pinned");
    }

    /// The refusal `O_NOFOLLOW|O_DIRECTORY` gives for a final symlink: it does not resolve as
    /// a directory (`ENOTDIR` or `ELOOP`), and is neither the stub's `Unsupported` nor a
    /// permission error.
    #[cfg(target_os = "macos")]
    fn assert_nofollow(err: &SpawnError) {
        let SpawnError::Cwd {
            why: PathWhy::Unresolvable(kind),
            ..
        } = err
        else {
            panic!("{err}");
        };
        let kind = format!("{kind:?}");
        assert!(
            kind == "NotADirectory" || kind == "FilesystemLoop",
            "{err} ({kind})"
        );
    }

    /// chela#108 round 1 (review A): an ancestor of the checked directory replaced by a
    /// symlink out of the root after `check_cwd` and before the open must be refused, as on
    /// Linux: the fd's `F_GETPATH` is not the canonical path.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_pin_cwd_refuses_an_ancestor_swapped_before_open() {
        let (_tmp, root, outside) = base_dirs();
        std::fs::create_dir_all(root.join("a/sub")).unwrap();
        std::fs::create_dir_all(outside.join("sub")).unwrap();
        let checked = root.join("a/sub");
        std::fs::rename(root.join("a"), root.join("a-old")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("a")).unwrap();
        let err = pin_cwd(&mut Command::new("x"), &checked).unwrap_err();
        let outside_why = matches!(
            &err,
            SpawnError::Cwd {
                why: PathWhy::Outside,
                ..
            }
        );
        assert!(outside_why, "{err}");
    }

    /// chela#108 round 1 (review B): macOS has no `O_PATH`, so a directory with only the
    /// search bit cannot be pinned and the spawn is refused (fail closed).
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_pin_cwd_refuses_a_search_only_directory() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid has no preconditions. Root ignores the mode bits.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let (_tmp, root, _outside) = base_dirs();
        let dir = root.join("sub");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).unwrap();
        let got = pin_cwd(&mut Command::new("x"), &dir);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let denied = PathWhy::Unresolvable(std::io::ErrorKind::PermissionDenied);
        let err = got.unwrap_err();
        assert!(
            matches!(&err, SpawnError::Cwd { why, .. } if *why == denied),
            "{err}"
        );
    }

    /// chela#108 round 1 (review A, low 2): a directory deleted after the pin never runs the
    /// child. `std` runs its own path `chdir` before `pre_exec`, so the refusal is that
    /// `ENOENT`; the child-side `ESTALE` for a deletion after that `chdir` is not reachable
    /// from a test.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_pinned_cwd_deleted_before_exec_is_refused() {
        let _lock = crate::test_env_lock(); // spawns a child
        let (_tmp, root, outside) = base_dirs();
        let out = outside.join("ran.txt");
        let body = format!("echo ran > '{}'", out.display());
        let at_sub = |r: &mut SpawnRequest| r.cwd = Some(root.join("sub"));
        let gone = || std::fs::remove_dir(root.join("sub")).unwrap();
        let (_d, got) = run_script(&body, at_sub, vec![root.clone()], gone);
        let err = got.unwrap_err();
        let missing = matches!(&err, SpawnError::Io(e) if e.kind() == std::io::ErrorKind::NotFound);
        assert!(missing, "{err}");
        assert!(!out.exists(), "the child ran");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn die_with_parent_applied() {
        let _lock = crate::test_env_lock(); // chela#145 item 4: spawns a child
        use std::os::unix::process::ExitStatusExt;
        // PR_SET_PDEATHSIG fires when the forking thread ends: spawn from a short-lived one.
        let start = |die: bool| {
            let thread = std::thread::spawn(move || {
                let edit = |r: &mut SpawnRequest| r.die_with_parent = die;
                let (dir, child) = run_script("exec sleep 30", edit, vec![], || {});
                (dir, child.unwrap())
            });
            thread.join().unwrap()
        };
        let (_d, mut child) = start(true);
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
        let (_d, mut child) = start(false);
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(
            child.try_wait().unwrap().is_none(),
            "died without the guard"
        );
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn die_with_parent_applied() {
        let _lock = crate::test_env_lock(); // chela#145 item 4: spawns a child
        let mut r = request(&[]);
        r.die_with_parent = true;
        let mut got = None;
        let _ = launch(None, vec![]).spawn_with(r, |s| {
            got = Some(seen(&s.cmd).1);
            Err(std::io::Error::other("captured"))
        });
        let pid = std::process::id().to_string();
        assert_eq!(got.unwrap()[PARENT_PID_ENV], Some(pid));
    }

    #[test]
    fn relative_program_refused() {
        let _lock = crate::test_env_lock();
        // Resolves from the process cwd to the approved binary, but is not absolute.
        let depth = std::env::current_dir().unwrap().components().count() - 1;
        let exe = exe();
        let rel = Path::new(&"../".repeat(depth)).join(exe.strip_prefix("/").unwrap());
        assert_eq!(rel.canonicalize().unwrap(), exe.canonicalize().unwrap());
        for program in [rel, PathBuf::from("chela")] {
            let shown = program.display().to_string();
            let err = refused(launch(None, vec![]), SpawnRequest::new(program));
            let want = SpawnError::Program {
                path: shown,
                why: ProgramWhy::Relative,
            };
            assert_eq!(err.to_string(), want.to_string());
        }
        let err = Ceiling::new(parent(), norm).with_programs(&["rel/chela".into()]);
        assert_eq!(err.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    }

    #[cfg(unix)]
    #[test]
    fn foreign_program_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let other = tmp.path().join("other");
        drop(script(&other, "exit 0"));
        for program in [PathBuf::from("/bin/sh"), other.clone()] {
            let err = refused(launch(None, vec![]), SpawnRequest::new(&program));
            assert!(
                err.to_string().contains("(not an approved program)"),
                "{err}"
            );
        }
        // The running binary did not resolve: the cause is kept, not a bare NotApproved.
        let mut ceiling = Ceiling::new(parent(), norm);
        ceiling.exe = Err(std::io::ErrorKind::NotFound);
        let spawn = ceiling.admit(&Request::default()).unwrap().render();
        let err = refused(spawn, request(&[]));
        let kept = matches!(&err, SpawnError::NoApprovedProgram(e) if e.kind() == std::io::ErrorKind::NotFound);
        assert!(kept, "{err}");
        // A symlink to the running binary canonicalises to it: approved.
        let link = tmp.path().join("chela");
        std::os::unix::fs::symlink(exe(), &link).unwrap();
        reached(launch(None, vec![]), SpawnRequest::new(&link));
        reached(
            launch_running(None, vec![], &other),
            SpawnRequest::new(&other),
        );
    }

    #[cfg(unix)]
    #[test]
    fn spawn_twice_errors() {
        let _lock = crate::test_env_lock(); // chela#145 item 4: spawns a child
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("ok.sh");
        drop(script(&path, "exit 0"));
        let mut again = None;
        let launched = launch_running(None, vec![], &path);
        let mut child = (launched.spawn_with(SpawnRequest::new(&path), |s| {
            let child = live_retry(s, || false, || {})?;
            again = Some(s.spawn().map(|_| ()).unwrap_err().kind());
            Ok(child)
        }))
        .unwrap();
        assert!(child.wait().unwrap().success());
        assert_eq!(again, Some(std::io::ErrorKind::AlreadyExists));
    }

    #[cfg(unix)]
    #[test]
    fn foreign_child_returned_refused() {
        let _lock = crate::test_env_lock(); // chela#145 item 4: spawns a child
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("sleep.sh");
        drop(script(&path, "exec sleep 30"));
        let launched = || launch_running(None, vec![], &path);
        let gone = |pid: u32| {
            let pid = libc::pid_t::try_from(pid).unwrap();
            // SAFETY: a signal-0 probe.
            unsafe { libc::kill(pid, 0) == -1 }
        };
        // Its own child started, a foreign one returned: both killed and reaped.
        let mut pids = Vec::new();
        let err = (launched().spawn_with(SpawnRequest::new(&path), |s| {
            pids.push(live_retry(s, || false, || {})?.id());
            let foreign = Command::new("/bin/sh").args(["-c", "sleep 30"]).spawn()?;
            pids.push(foreign.id());
            Ok(foreign)
        }))
        .unwrap_err();
        assert!(matches!(err, SpawnError::ForeignChild(None)), "{err}");
        assert!(pids.into_iter().all(gone), "killed and reaped");
        // Started, then the closure fails: its child is killed and reaped too.
        let mut own = None;
        let err = (launched().spawn_with(SpawnRequest::new(&path), |s| {
            own = Some(live_retry(s, || false, || {})?.id());
            Err(std::io::Error::other("cancelled after the spawn"))
        }))
        .unwrap_err();
        assert!(matches!(err, SpawnError::Io(_)), "{err}");
        assert!(gone(own.unwrap()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parent_gone_before_prctl_fails_the_spawn() {
        let tmp = tempfile::tempdir().unwrap();
        let mark = tmp.path().join("ran");
        let run = |parent: libc::pid_t| {
            let _ = std::fs::remove_file(&mark);
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", &format!("touch '{}'", mark.display())]);
            pdeathsig(&mut cmd, parent);
            let status = cmd.status().map(|s| s.code());
            (status.map_err(|e| e.raw_os_error()), mark.exists())
        };
        // SAFETY: getpid has no preconditions.
        assert_eq!(run(unsafe { libc::getpid() }), (Ok(Some(0)), true));
        assert_eq!(
            run(libc::pid_t::MAX),
            (Err(Some(libc::ESRCH)), false),
            "not our parent: the spawn fails before exec (chela#106), never a success"
        );
    }

    /// chela#106: a parent that is no longer the spawner is `ESRCH`, the spawner is `Ok`.
    #[cfg(unix)]
    #[test]
    fn still_parent_refuses_another_parent() {
        assert!(still_parent(7, 7).is_ok());
        let err = still_parent(1, 7).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ESRCH));
    }

    #[cfg(unix)]
    #[test]
    fn stdio_and_process_group_applied() {
        let _lock = crate::test_env_lock(); // chela#145 item 4: spawns a child
        use std::io::Write as _;
        let tmp = tempfile::tempdir().unwrap();
        let (out, err) = (tmp.path().join("out"), tmp.path().join("err"));
        let file = |p: &Path| Stdio::from(std::fs::File::create(p).unwrap());
        for group in [Some(0), None] {
            let edit = |r: &mut SpawnRequest| {
                r.stdin = Some(Stdio::piped());
                r.stdout = Some(file(&out));
                r.stderr = Some(file(&err));
                r.process_group = group;
            };
            let body = "read line; echo \"got $line\"; echo oops >&2";
            let (_d, child) = run_script(body, edit, vec![], || {});
            let mut child = child.unwrap();
            let pid = libc::pid_t::try_from(child.id()).unwrap();
            // SAFETY: plain queries of process groups.
            let (pgid, ours) = unsafe { (libc::getpgid(pid), libc::getpgid(0)) };
            assert_eq!(pgid == pid, group.is_some(), "{pgid} {pid} {ours}");
            assert_eq!(pgid == ours, group.is_none());
            child.stdin.take().unwrap().write_all(b"in\n").unwrap();
            assert!(child.wait().unwrap().success());
            assert_eq!(std::fs::read_to_string(&out).unwrap(), "got in\n");
            assert_eq!(std::fs::read_to_string(&err).unwrap(), "oops\n");
        }
    }

    fn workspace_file(rel: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(rel);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    /// The flags the child CLI parser matches: every `"-…"` pattern followed by `|`, `=>` or a
    /// guard in the `match arg` that ends in "unrecognised argument" (crates/chela/src/main.rs).
    fn child_parser_flags() -> BTreeSet<String> {
        parser_flags(&workspace_file("chela/src/main.rs"))
    }

    fn parser_flags(src: &str) -> BTreeSet<String> {
        let end = src.find("unrecognised argument: {other}");
        let end = end.expect("the child parser's last arm");
        let start = src[..end].rfind("match arg {").expect("the child parser");
        let comment = regex::Regex::new(r"(?m)^\s*//.*$").unwrap();
        let arms = comment.replace_all(&src[start..end], "");
        let pat = regex::Regex::new(r#""(-[-A-Za-z0-9]*)"\s*(\||=>|if\s)"#).unwrap();
        pat.captures_iter(&arms).map(|c| c[1].to_owned()).collect()
    }

    #[test]
    fn flag_drift_reads_parser_table() {
        let src = r#"match arg { "--x" => {} }
            match arg {
                // "--commented" => {}
                "--a"
                    | "--b" => { set("--not-a-flag", |v| v) }
                "--c" if ok => { let s = "--d"; }
                "-e" | "--e" => skip(),
                other => return Err(format!("unrecognised argument: {other}")),"#;
        let want = ["--a", "--b", "--c", "-e", "--e"].map(String::from);
        assert_eq!(parser_flags(src), BTreeSet::from(want));
    }

    #[test]
    fn child_flag_drift_test() {
        let parser = child_parser_flags();
        assert!(
            parser.contains("--prompt-file") && parser.len() > 40,
            "{parser:?}"
        );
        let listed_flags = ALLOWED_CHILD_FLAGS.into_iter().chain(RENDER_FLAGS);
        let mut listed = BTreeSet::new();
        for flag in listed_flags.chain(denied_flags()) {
            assert!(listed.insert(flag), "{flag} is in two lists");
            assert!(parser.contains(flag), "{flag} is not a child flag any more");
        }
        let unlisted: Vec<&String> = parser
            .iter()
            .filter(|f| !listed.contains(f.as_str()))
            .collect();
        assert!(
            unlisted.is_empty(),
            "classify these child flags: {unlisted:?}"
        );
    }

    /// Every string literal that begins with `CHELA_`: its key, or `PREFIX*` when the name
    /// ends in `_` (a prefix scan), and every `stringify!(CHELA_…)` name (any delimiter). A
    /// name built at runtime is its prefix class when it extends a `CHELA_…_` prefix
    /// (`"CHELA_INNER_{k}"`: `CHELA_INNER_*`, which must be listed), and otherwise
    /// `RUNTIME_ENV`, which no list may hold (chela#106). Fail closed (#520 round 1), each
    /// `RUNTIME_ENV` rather than the key: a `CHELA_` literal followed by `+` (after optional
    /// `.method()` calls), a part of a multi-part `concat!` or a format argument after the
    /// format string, one with an escape or line continuation after the name, a bare `"CHELA"`,
    /// any literal whose `\x`/`\u{}` escapes decode to `CHELA`, a lowercase `chela_` name read
    /// with `var`/`var_os` or upper-cased, and a const holding a `CHELA` name that is spliced
    /// into a longer name (`{P}_X`, `P + …`). Not seen (documented residue): split literals
    /// (`concat!("CHE", "LA_X")`), names passed through macro parameters, files outside
    /// `crates/`. No code is excluded.
    fn chela_literals(src: &str) -> Vec<String> {
        // Compiled once: the scan runs over every file in the workspace.
        macro_rules! re {
            ($p:expr) => {{
                static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
                R.get_or_init(|| regex::Regex::new($p).unwrap())
            }};
        }
        let mut runtime_at = runtime_contexts(src);
        let plus = re!(r#"^"(\s*\.\s*\w+\s*\(\s*\))*\s*\+"#);
        const PAT: &str =
            r#""(CHELA_[A-Z0-9_]*)|stringify!\s*[\(\[\{]\s*(CHELA_[A-Z0-9_]*)|"CHELA""#;
        let mut out: Vec<(usize, String)> = Vec::new();
        for c in re!(PAT).captures_iter(src) {
            let at = c.get(0).unwrap().start();
            let Some(k) = c.get(1) else {
                let name = c.get(2).map_or(RUNTIME_ENV, |k| k.as_str());
                out.push((at, name.to_owned()));
                continue;
            };
            let (name, rest) = (k.as_str(), &src[k.end()..]);
            let runtime = runtime_at.contains(&at)
                || rest.starts_with('\\')
                || plus.is_match(rest)
                || (rest.starts_with('{') && (name == "CHELA_" || !name.ends_with('_')));
            out.push((
                at,
                match () {
                    () if runtime => RUNTIME_ENV.to_owned(),
                    () if name.ends_with('_') => format!("{name}*"),
                    () => name.to_owned(),
                },
            ));
        }
        // Escaped literals, lowercase reads and spliced consts.
        let literal = re!(r#""((?:[^"\\\n]|\\.)*)""#);
        let unescape = re!(r"\\x([0-9a-fA-F]{2})|\\u\{([0-9a-fA-F]{1,6})\}");
        for m in literal.captures_iter(src) {
            let body = &m[1];
            if !body.contains("\\x") && !body.contains("\\u{") {
                continue;
            }
            let decoded = unescape.replace_all(body, |e: &regex::Captures| {
                let hex = e.get(1).or(e.get(2)).unwrap().as_str();
                let c = u32::from_str_radix(hex, 16).ok().and_then(char::from_u32);
                c.map_or(String::new(), String::from)
            });
            if decoded.matches("CHELA_").count() > body.matches("CHELA_").count() {
                runtime_at.insert(m.get(0).unwrap().start());
                out.push((m.get(0).unwrap().start(), RUNTIME_ENV.to_owned()));
            }
        }
        let lower = re!(
            r#"var(?:_os)?\s*\(\s*"(?i:chela_)|"(?i:chela_)[^"]*"\s*\.\s*to_(?:ascii_)?uppercase"#
        );
        for m in lower
            .find_iter(src)
            .filter(|m| !m.as_str().contains("\"CHELA_"))
        {
            out.push((m.start(), RUNTIME_ENV.to_owned()));
        }
        let held =
            re!(r#"(?:const|static|let)\s+([A-Za-z_]\w*)\s*(?::[^=;]*)?=\s*"(CHELA[A-Z0-9_]*)""#);
        let then_plus = re!(r"^(\s*\.\s*\w+\s*\(\s*\))*\s*\+");
        let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        for c in held.captures_iter(src) {
            let name = &c[1];
            // `{P}_X` / `X{P}` in a format string, or `P + …` (after optional method calls).
            let spliced = src.match_indices(name).find(|&(i, _)| {
                let (before, after) = (&src[..i], &src[i + name.len()..]);
                let braced = before.ends_with('{') && after.starts_with('}');
                (braced
                    && (word(after[1..].chars().next()) || word(before[..i - 1].chars().last())))
                    || (!word(before.chars().last())
                        && !word(after.chars().next())
                        && then_plus.is_match(after))
            });
            // A held `CHELA_…_` prefix extended is its prefix class, like `"CHELA_INNER_{k}"`.
            let class = match &c[2] {
                v if v.ends_with('_') && v != "CHELA_" => format!("{v}*"),
                _ => RUNTIME_ENV.to_owned(),
            };
            if let Some((at, _)) = spliced {
                out.push((at, class));
            }
        }
        out.sort_by_key(|(at, _)| *at);
        out.into_iter().map(|(_, k)| k).collect()
    }

    /// Start offsets of `"CHELA…` literals that are a part of a multi-part `concat!` or a
    /// format argument after the format string (the first argument; the second for
    /// `write!`/`writeln!`).
    fn runtime_contexts(src: &str) -> BTreeSet<usize> {
        const CALL: &str = r"\b(concat|format|format_args|print|println|eprint|eprintln|write|writeln|panic)!\s*[\(\[\{]";
        let mut at = BTreeSet::new();
        static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let call = RE.get_or_init(|| regex::Regex::new(CALL).unwrap());
        for c in call.captures_iter(src) {
            let open = c.get(0).unwrap().end();
            let (mut depth, mut args, mut starts) = (1, 0, Vec::new());
            let mut chars = src[open..].char_indices();
            while let Some((i, ch)) = chars.next() {
                match ch {
                    '"' => {
                        let before = src[..open + i].trim_end();
                        let whole = depth == 1 && (before.ends_with(',') || before.len() == open);
                        starts.push((open + i, if whole { args } else { usize::MAX }));
                        while let Some((_, c)) = chars.next() {
                            match c {
                                '\\' => drop(chars.next()),
                                '"' => break,
                                _ => {}
                            }
                        }
                    }
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    ',' if depth == 1 => args += 1,
                    _ => {}
                }
            }
            let format_arg = match &c[1] {
                "concat" => (args > 0).then_some(0),
                "write" | "writeln" => Some(1),
                _ => Some(0),
            };
            let chela = |s: &&(usize, usize)| src[s.0..].starts_with("\"CHELA");
            for (pos, arg) in starts.iter().filter(chela).filter(|s| s.1 != usize::MAX) {
                if format_arg.is_some_and(|f| c[1] == *"concat" || *arg > f) {
                    at.insert(*pos);
                }
            }
        }
        at
    }

    /// A `CHELA_` name built at runtime: never classified, so any one fails the drift test.
    const RUNTIME_ENV: &str = "CHELA_{runtime}";

    /// Where a bare `"CHELA_"` prefix literal may stand, each a scan or scrub of every chela key
    /// (the `Inert` `CHELA_*` class), with its count: a new one (a `format!` or `concat!` part
    /// that builds a name) fails until it is reviewed and listed (chela#106).
    const PREFIX_SITES: [(&str, usize); 5] = [
        ("chela-providers/src/agent_sdk.rs", 1),
        ("chela-kernel/src/secrets.rs", 1),
        ("chela-tools/src/bash.rs", 1),
        ("chela-tools/src/sandbox.rs", 2),
        ("chela/tests/supervisor_cli.rs", 1),
    ];

    #[test]
    fn env_drift_scans_whole_file() {
        let src = r##"
            fn a() { let _ = std::env::var("CHELA_A"); }
            #[cfg(test)]
            mod tests { fn t() { std::env::var("CHELA_T"); } }
            struct S { #[cfg(test)] f: u8, g: &'static str }
            const B: &str = r#"CHELA_B"#;
            fn c() { std::env::vars().filter(|(k, _)| k.starts_with("CHELA_INNER_")); }
            fn d() { var(&format!("CHELA_{x}")); let _ = "CHELA_E is set"; "say CHELA_F"; }
        "##;
        let want = "CHELA_A CHELA_T CHELA_B CHELA_INNER_* CHELA_{runtime} CHELA_E";
        assert_eq!(chela_literals(src), want.split(' ').collect::<Vec<_>>());
        // chela#106: stringify! names, runtime-built names and a bare prefix part.
        let src = r#"stringify!(CHELA_S); stringify!( CHELA_S2 ); format!("CHELA_X_{y}");
            format!("CHELA_X{y}"); concat!("CHELA_", "C"); stringify!(OTHER); "CHELA_""#;
        let want = "CHELA_S CHELA_S2 CHELA_X_* CHELA_{runtime} CHELA_{runtime} CHELA_*";
        assert_eq!(chela_literals(src), want.split(' ').collect::<Vec<_>>());
    }

    /// #520 round 1: every stringify! delimiter, and a listed name extended at runtime is
    /// `RUNTIME_ENV`, never the listed key (fail closed: a CHELA_ literal that is a part of a
    /// concatenation or a format argument, escaped, bare, lowercase-read, or a const spliced
    /// into a longer name).
    #[test]
    fn env_drift_flags_runtime_built_shapes() {
        let r = RUNTIME_ENV;
        for (src, want) in [
            ("stringify!(CHELA_P)", "CHELA_P"),
            ("stringify!{CHELA_P}", "CHELA_P"),
            ("stringify![ CHELA_P ]", "CHELA_P"),
            (r#"concat!("CHELA_HOME", "_X")"#, r),
            (r#"concat!( "A", "CHELA_HOME" )"#, r),
            (r#""CHELA_HOME".to_owned() + "_X""#, r),
            (r#""CHELA_HOME" + x"#, r),
            (r#"format!("{}{}", "CHELA_HOME", "_X")"#, r),
            (r#"writeln!(f, "{}", "CHELA_HOME")"#, r),
            ("\"CHELA_HOME\\\n_X\"", r),
            (r#""\x43HELA_HOME""#, r),
            (r#""CHELA\x5fHOME""#, r),
            (r#""\u{43}HELA_HOME""#, r),
            (r#"var("chela_home")"#, r),
            (r#"var_os( "Chela_HOME" )"#, r),
            (r#""chela_home".to_uppercase()"#, r),
            (r#"["CHELA", "HOME"].join("_")"#, r),
            (r#"const P: &str = "CHELA"; format!("{P}_X")"#, r),
            (r#"const P: &str = "CHELA_A"; format!("{P}_X")"#, r),
            (r#"const P: &str = "CHELA_A"; P.to_owned() + "_X""#, r),
        ] {
            let got = chela_literals(src);
            assert!(got.contains(&want.to_owned()), "{src}: {got:?}");
            if want == r && !src.starts_with("const") {
                let listed = |k: &String| k == "CHELA_HOME" || k == "CHELA_A";
                assert!(
                    !got.iter().any(listed),
                    "{src}: a part read as the key: {got:?}"
                );
            }
        }
        // Not runtime: a whole name, a format string naming one, a message, a const used whole.
        let src = r#"var("CHELA_A"); format!("CHELA_B is {}", v); write!(f, "CHELA_C {x}");
            ["CHELA_D", "CHELA_E"]; const Q: &str = "CHELA_F"; var(Q); format!("{Q} is set")"#;
        let want = "CHELA_A CHELA_B CHELA_C CHELA_D CHELA_E CHELA_F";
        assert_eq!(chela_literals(src), want.split(' ').collect::<Vec<_>>());
    }

    /// #520 round 1: the capability.rs cut is CRLF-safe, and code after the test module (which
    /// the cut would hide) fails the scan instead.
    #[test]
    fn code_before_tests_is_crlf_safe_and_refuses_code_after_the_module() {
        let lf = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n";
        assert_eq!(code_before_tests(lf), "fn a() {}");
        assert_eq!(code_before_tests(&lf.replace('\n', "\r\n")), "fn a() {}");
        let after = format!("{lf}fn hidden() {{ var(\"CHELA_H\"); }}\n");
        let caught = std::panic::catch_unwind(|| code_before_tests(&after));
        assert!(caught.is_err(), "code after the test module is not scanned");
    }

    /// #520 round 1 (r520b L1): a listed key read only by capability.rs's own list entry is
    /// "not read any more": its own entries never count as a read elsewhere.
    #[test]
    fn a_key_only_capability_rs_names_is_not_read_any_more() {
        let found = chela_env_reads();
        let key = ALLOWED_CHILD_ENV[0];
        let own = "chela-kernel/src/capability.rs";
        assert!(found.iter().any(|f| f.0 == own && f.1 == key), "{key}");
        let only_own: Vec<_> = (found.iter())
            .filter(|f| f.1 != key || f.0 == own)
            .cloned()
            .collect();
        let caught = std::panic::catch_unwind(|| check_drift(&only_own)).unwrap_err();
        let text = caught.downcast_ref::<String>().cloned().unwrap_or_default();
        assert_eq!(text, format!("{key} is not read any more"));
    }

    /// Every `CHELA_` literal ([`chela_literals`]) in every `.rs` file under `crates/`, tests,
    /// build scripts and fixtures included, by path under `crates/`. capability.rs is read up
    /// to its test module only (chela#106): its code is scanned, its test fixtures are not.
    fn chela_env_reads() -> Vec<(String, String)> {
        let mut keys = Vec::new();
        for (rel, file) in rs_files() {
            let mut src = std::fs::read_to_string(file).unwrap();
            if rel == "chela-kernel/src/capability.rs" {
                src = code_before_tests(&src);
            }
            keys.extend(chela_literals(&src).into_iter().map(|k| (rel.clone(), k)));
        }
        keys
    }

    /// Every `.rs` file under `crates/`, as (path under `crates/` with `/`, path).
    fn rs_files() -> Vec<(String, PathBuf)> {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap().map(Result::unwrap) {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files = Vec::new();
        walk(&crates, &mut files);
        assert!(files.len() > 50, "{}", crates.display());
        let rel = |f: &Path| {
            f.strip_prefix(&crates)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        };
        files.into_iter().map(|f| (rel(&f), f)).collect()
    }

    /// chela#157: code outside a test module names `CHELA_HOME` only in the one reader
    /// (chela-transport home.rs) and these reviewed sites (the env lists, a message, a presence
    /// check and the TUI, owned by other open work). A new direct reader fails the drift test.
    const HOME_SITES: [&str; 6] = [
        "chela-kernel/src/capability.rs",
        "chela-tools/src/file_ops.rs",
        "chela-transport/src/home.rs",
        "chela-tui/src/ledger.rs",
        "chela-tui/src/main.rs",
        "chela/src/main.rs",
    ];

    /// The files whose non-test code names `CHELA_HOME` ([`HOME_SITES`]).
    fn home_sites() -> BTreeSet<String> {
        let test_file = |rel: &str| rel.contains("/tests/") || rel.ends_with("tests.rs");
        let named = |code: &str| {
            code.contains("CHELA_HOME_ENV)")
                || chela_literals(code).iter().any(|k| k == "CHELA_HOME")
        };
        (rs_files().into_iter())
            .filter(|(rel, _)| !test_file(rel))
            .filter(|(_, file)| {
                let src = std::fs::read_to_string(file).unwrap().replace("\r\n", "\n");
                named(
                    src.split("\n#[cfg(test)]\nmod tests {")
                        .next()
                        .unwrap_or_default(),
                )
            })
            .map(|(rel, _)| rel)
            .collect()
    }

    /// capability.rs up to its test module (its code, not its fixtures).
    /// CRLF is read as LF, and nothing but the module may follow it (code after it would go
    /// unscanned): every unindented line from the cut on is the module's own.
    fn code_before_tests(src: &str) -> String {
        let src = src.replace("\r\n", "\n");
        let end = src
            .find("\n#[cfg(test)]\nmod tests {")
            .expect("the test module");
        let top: Vec<&str> = (src[end..].lines())
            .filter(|l| !l.is_empty() && !l.starts_with(char::is_whitespace))
            .collect();
        assert_eq!(
            top,
            ["#[cfg(test)]", "mod tests {", "}"],
            "code after the test module"
        );
        src[..end].to_owned()
    }

    #[test]
    fn chela_env_read_drift_test() {
        check_drift(&chela_env_reads());
        let want: BTreeSet<String> = HOME_SITES.map(String::from).into();
        assert_eq!(
            home_sites(),
            want,
            "read CHELA_HOME through chela_transport::home"
        );
    }

    /// The drift rules over `(file, name)` pairs (panics naming the first broken rule).
    fn check_drift(found: &[(String, String)]) {
        // Pinned near today's 481: a scan that silently finds little fails, not passes.
        assert!(found.len() >= 450, "{}", found.len());
        let own = |f: &&(String, String)| f.0 == "chela-kernel/src/capability.rs";
        // capability.rs is scanned (its own keys must be classified), but a listed key must
        // still be read elsewhere: its own list entries do not count (chela#106).
        let reads: BTreeSet<&str> = (found.iter())
            .filter(|f| !own(f))
            .map(|f| f.1.as_str())
            .collect();
        assert!(reads.contains("CHELA_REQUIRE_CONFINEMENT"), "{reads:?}");
        let all: BTreeSet<&str> = found.iter().map(|f| f.1.as_str()).collect();
        assert!(found.iter().any(|f| own(&f) && f.1 == ROOT_IDS_ENV));
        let mut sites = BTreeMap::new();
        for (file, _) in found.iter().filter(|f| f.1 == "CHELA_*") {
            *sites.entry(file.as_str()).or_insert(0) += 1;
        }
        assert_eq!(
            sites,
            BTreeMap::from(PREFIX_SITES),
            "review each bare CHELA_ prefix"
        );
        // Classes: RenderOwned (may be read by the child only), Allowed + Removed, Pinned,
        // Inert, TestOnly, Prefix; each key in one class, every non-rendered one still found.
        // CHELA_TASK_BUDGET_USD is "pinned unless rendered" (chela#139 fix round 1, A1): it is
        // pinned in PINNED_CHILD_ENV when no budget ceiling is wired, set from the carve when
        // wired, and removed when wired and the ledger has no task cap.
        let render_owned = [
            PARENT_SESSION_ENV,
            SUBAGENT_ENV,
            TASK_STATE_ROOT_ENV,
            ROOT_IDS_ENV,
            PING_REPLY_ROOT_ENV,
        ];
        let rendered = [&SCRUBBED_ENV[..], &render_owned].concat();
        let pinned = PINNED_CHILD_ENV
            .into_iter()
            .filter(|k| k.starts_with("CHELA_"));
        let read_lists = [&ALLOWED_CHILD_ENV[..], &DENIED_CHILD_ENV]
            .concat()
            .into_iter();
        let inherited = INHERITED_CHILD_ENV.split_whitespace();
        let tests = TEST_ONLY_ENV.split_whitespace().chain(PREFIX_ENV);
        let mut listed: BTreeSet<&str> = rendered.iter().copied().collect();
        for key in read_lists.chain(pinned).chain(inherited).chain(tests) {
            assert!(listed.insert(key), "{key} is in two lists");
            assert!(reads.contains(key), "{key} is not read any more");
        }
        let carrier = |k: &&&str| k.starts_with(DENIED_CHILD_ENV_PREFIX);
        let unlisted: Vec<&&str> = (all.iter())
            .filter(|k| !listed.contains(**k) && !carrier(k))
            .collect();
        let runtime: Vec<&String> = (found.iter())
            .filter(|f| f.1 == RUNTIME_ENV)
            .map(|f| &f.0)
            .collect();
        assert!(
            unlisted.is_empty(),
            "classify these CHELA_* env keys: {unlisted:?} (runtime-built in {runtime:?})"
        );
    }

    #[test]
    fn narrow_tools_only_shrinks() {
        let g = || admit(parent(), &Request::default()).unwrap();
        let keep = set(&["bash", "write_file", "agent", "msg_send"]);
        assert_eq!(g().narrow_tools(&keep).tools(), &set(&["bash"]));
        let all = set(&["bash", "read_file", "x"]);
        assert_eq!(g().narrow_tools(&all).tools(), &set(&["bash", "read_file"]));
        assert!(g().narrow_tools(&BTreeSet::new()).tools().is_empty());
        let r = g().narrow_tools(&keep).render();
        assert_eq!(r.argv()[..2], strs(&["--tools", "bash"]));
    }

    // ---- chela#1388 P3-a2b-1: the task-budget carve (I2-budget, D-a) ----

    use chela_context::paid_budget::{micros_to_usd, BudgetLedger, TaskGuard};

    fn budget_guard(cap: Option<i64>) -> std::sync::Arc<TaskGuard> {
        let ledger = BudgetLedger::new(
            PathBuf::from("/nonexistent/chela-kernel-budget.db"),
            1_000_000,
        );
        std::sync::Arc::new(TaskGuard::new(ledger, None, cap))
    }

    fn budget_ceiling(guard: &std::sync::Arc<TaskGuard>, share: f64) -> Ceiling {
        Ceiling::new(parent(), norm)
            .with_budget(guard.clone(), share)
            .0
    }

    fn usd_of(p: &PreparedSpawn) -> Option<String> {
        p.env_set()
            .iter()
            .find(|(k, _)| k == TASK_BUDGET_ENV)
            .map(|(_, v)| v.clone())
    }

    #[cfg(unix)]
    fn read_env(out: &Path) -> BTreeMap<String, String> {
        std::fs::read_to_string(out)
            .unwrap()
            .lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }

    #[test]
    fn default_carve_is_share_of_remaining() {
        // (cap, share, expected carve): floor(remaining x share), at least 1 micro while
        // remaining > 0, the share clamped to (0, 1] with 0.25 as the default.
        let cases = [
            (100_i64, 0.25_f64, 25_i64),
            (103, 0.25, 25), // floor(25.75)
            (2, 0.25, 1),    // floor(0.5) == 0, carve 1 micro (B3)
            (1, 0.25, 1),
            (100, 0.5, 50),
            (100, 1.0, 100),
            (100, 1.5, 100), // clamped to 1.0
            (100, 0.0, 25),  // non-positive: default 0.25
            (100, -1.0, 25),
            (100, f64::NAN, 25),
        ];
        for (cap, share, want) in cases {
            let guard = budget_guard(Some(cap));
            let g = budget_ceiling(&guard, share)
                .admit(&Request::default())
                .unwrap();
            let b = guard.balance();
            assert_eq!(
                (b.spent, b.carved, b.live),
                (0, want, 1),
                "cap={cap} share={share}"
            );
            let p = g.render();
            assert_eq!(
                usd_of(&p).as_deref(),
                Some(micros_to_usd(want).as_str()),
                "cap={cap} share={share}"
            );
            drop(p);
            let b = guard.balance();
            assert_eq!(
                (b.spent, b.carved, b.live),
                (0, 0, 0),
                "refunded cap={cap} share={share}"
            );
        }
        assert_eq!(DEFAULT_SUBAGENT_BUDGET_SHARE, 0.25);
    }

    #[test]
    fn p4e_t9_carve_view_only_for_carved_grants() {
        let guard = budget_guard(Some(100));
        guard.reset();
        let request = Request::default();
        let expected = CarveView {
            micros: 50,
            generation: guard.balance().generation,
        };
        assert_eq!(
            budget_ceiling(&guard, 0.5)
                .admit(&request)
                .unwrap()
                .carve_view(),
            Some(expected)
        );
        assert_eq!(
            budget_ceiling(&budget_guard(None), 0.5)
                .admit(&request)
                .unwrap()
                .carve_view(),
            None
        );
        assert_eq!(
            Ceiling::new(parent(), |s| s.to_owned())
                .admit(&request)
                .unwrap()
                .carve_view(),
            None
        );
    }

    #[test]
    fn remaining_zero_refuses_budget_exhausted() {
        // Cap 0: nothing remains.
        let guard = budget_guard(Some(0));
        let err = budget_ceiling(&guard, 0.25)
            .admit(&Request::default())
            .unwrap_err();
        assert_eq!(err, CeilingViolation::BudgetExhausted);
        assert!(!err.to_string().contains('\n'));
        let b = guard.balance();
        assert_eq!((b.spent, b.carved, b.live), (0, 0, 0));

        // Spent + carved == cap: admit refuses, and nothing is held or spawned.
        let guard = budget_guard(Some(10));
        let all = guard.carve(Some(10)).unwrap();
        let ceiling = budget_ceiling(&guard, 0.25);
        assert_eq!(
            ceiling.admit(&Request::default()).unwrap_err(),
            CeilingViolation::BudgetExhausted
        );
        assert_eq!(guard.balance().carved, 10);
        drop(all);
        assert_eq!(guard.balance().carved, 0);
    }

    #[test]
    fn carve_admitted_only_within_remaining() {
        let guard = budget_guard(Some(10));
        let ceiling = budget_ceiling(&guard, 0.5);
        let mut held = Vec::new();
        let mut total = 0;
        // remaining 10 -> 5; 5 -> 2; 3 -> 1; 2 -> 1; 1 -> 1 (floor(0.5) == 0, at least 1).
        for want in [5_i64, 2, 1, 1, 1] {
            let p = ceiling.admit(&Request::default()).unwrap().render();
            assert_eq!(usd_of(&p).as_deref(), Some(micros_to_usd(want).as_str()));
            total += want;
            held.push(p);
        }
        assert_eq!(total, 10);
        let b = guard.balance();
        assert_eq!((b.spent, b.carved, b.live), (0, 10, 5));
        assert_eq!(
            ceiling.admit(&Request::default()).unwrap_err(),
            CeilingViolation::BudgetExhausted
        );
        drop(held);
        let b = guard.balance();
        assert_eq!((b.spent, b.carved, b.live), (0, 0, 0));
    }

    #[test]
    fn narrow_tools_carries_the_carve() {
        let guard = budget_guard(Some(10));
        let g = budget_ceiling(&guard, 0.5)
            .admit(&Request::default())
            .unwrap();
        let r = g.narrow_tools(&set(&["read_file"])).render();
        assert_eq!(r.argv()[..2], strs(&["--tools", "read_file"]));
        assert_eq!(usd_of(&r).as_deref(), Some("0.000005"));
        assert_eq!(guard.balance().carved, 5);
        drop(r);
        assert_eq!(guard.balance().carved, 0);
    }

    #[cfg(unix)]
    #[test]
    fn carve_charged_on_ok_once() {
        let _lock = crate::test_env_lock();
        let guard = budget_guard(Some(10));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("ok.sh");
        drop(script(&path, "exit 0"));
        let ceiling = budget_ceiling(&guard, 0.5)
            .with_programs(std::slice::from_ref(&path))
            .unwrap();
        let prepared = ceiling.admit(&Request::default()).unwrap().render();
        assert_eq!(usd_of(&prepared).as_deref(), Some("0.000005"));
        let b = guard.balance();
        assert_eq!((b.spent, b.carved, b.live), (0, 5, 1));
        let mut child = prepared
            .spawn_with(SpawnRequest::new(&path), |s| live_retry(s, || false, || {}))
            .unwrap();
        let b = guard.balance();
        assert_eq!((b.spent, b.carved, b.live), (5, 0, 0));
        assert!(child.wait().unwrap().success());
        let b = guard.balance();
        assert_eq!((b.spent, b.carved, b.live), (5, 0, 0));
        assert_eq!(guard.remaining(), Some(5));
        // chela#149 A2 (D1): until the SpawnedChild drops, a reset keeps its carve reserved.
        assert_eq!(guard.reset().held_by_live_children, 5);
        assert_eq!(guard.remaining(), Some(5));
        drop(child);
        assert_eq!(guard.remaining(), Some(10));
    }

    /// chela#145 items 8 and 10b, chela#353: a reserve split from its child frees the carve only
    /// after `try_reap` reaped that child; any other drop keeps the budget charged.
    #[cfg(unix)]
    #[test]
    fn split_reserve_is_released_only_after_its_child_is_reaped() {
        let _lock = crate::test_env_lock();
        let guard = budget_guard(Some(10));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("ok.sh");
        drop(script(&path, "exit 0"));
        let ceiling = budget_ceiling(&guard, 0.5)
            .with_programs(std::slice::from_ref(&path))
            .unwrap();
        let spawn = || {
            let prepared = ceiling.admit(&Request::default()).unwrap().render();
            let spawned = prepared
                .spawn_with(SpawnRequest::new(&path), |s| live_retry(s, || false, || {}))
                .unwrap();
            let (child, reserve) = spawned.into_parts();
            assert!(reserve.is_charged());
            (child, reserve)
        };
        let (mut child, reserve) = spawn();
        assert!(child.wait().unwrap().success());
        // Dropped without a release: leaked, so the charge survives a reset.
        drop(reserve);
        let leaked = guard.reset();
        assert_eq!((leaked.held_by_live_children, leaked.leaked), (0, 5));
        assert_eq!(guard.remaining(), Some(5));
        let (mut child, mut reserve) = spawn();
        assert!(guard.balance().running > 0, "the second carve is charged");
        while reserve.try_reap(&mut child).unwrap().is_none() {}
        assert!(reserve.release_if_reaped());
        let b = guard.balance();
        assert_eq!(
            (b.running, b.live_reserved),
            (0, 5),
            "only the leaked 5 stays held"
        );
    }

    /// chela#353 (review I1): a `try_reap` that finds the child still running must not mark the
    /// reserve reaped. Mutation `self.reaped |= true` reds this.
    #[cfg(unix)]
    #[test]
    fn a_still_running_child_is_not_marked_reaped() {
        let _lock = crate::test_env_lock();
        let guard = budget_guard(Some(10));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("sleep.sh");
        drop(script(&path, "sleep 30"));
        let ceiling = budget_ceiling(&guard, 0.5)
            .with_programs(std::slice::from_ref(&path))
            .unwrap();
        let prepared = ceiling.admit(&Request::default()).unwrap().render();
        let spawned = prepared
            .spawn_with(SpawnRequest::new(&path), |s| live_retry(s, || false, || {}))
            .unwrap();
        let (mut child, mut reserve) = spawned.into_parts();
        assert!(
            reserve.try_reap(&mut child).unwrap().is_none(),
            "the child is still running"
        );
        assert!(!reserve.release_if_reaped(), "running: must leak");
        let outcome = guard.reset();
        assert_eq!((outcome.held_by_live_children, outcome.leaked), (0, 5));
        let _ = child.kill();
        let _ = child.wait();
    }

    /// chela#353 (review I1, accepted route): the caller reaps the child with `Child::wait`, and
    /// a later `try_reap` still sees the cached status and frees the reserve.
    #[cfg(unix)]
    #[test]
    fn a_caller_that_waited_the_child_can_still_release_through_try_reap() {
        let _lock = crate::test_env_lock();
        let guard = budget_guard(Some(10));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("ok.sh");
        drop(script(&path, "exit 0"));
        let ceiling = budget_ceiling(&guard, 0.5)
            .with_programs(std::slice::from_ref(&path))
            .unwrap();
        let prepared = ceiling.admit(&Request::default()).unwrap().render();
        let spawned = prepared
            .spawn_with(SpawnRequest::new(&path), |s| live_retry(s, || false, || {}))
            .unwrap();
        let (mut child, mut reserve) = spawned.into_parts();
        assert!(child.wait().unwrap().success());
        assert!(reserve.try_reap(&mut child).unwrap().is_some());
        assert!(reserve.release_if_reaped());
        let outcome = guard.reset();
        assert_eq!((outcome.held_by_live_children, outcome.leaked), (0, 0));
    }

    /// chela#353: a child with another pid cannot mark the reserve reaped, is not waited on, and
    /// the reserve stays held; a release without any reap also leaks.
    #[cfg(unix)]
    #[test]
    fn a_reap_of_a_different_pid_does_not_release_the_reserve() {
        let _lock = crate::test_env_lock();
        let guard = budget_guard(Some(10));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("ok.sh");
        drop(script(&path, "exit 0"));
        let ceiling = budget_ceiling(&guard, 0.5)
            .with_programs(std::slice::from_ref(&path))
            .unwrap();
        let (mut child_a, mut reserve_a) = {
            let prepared = ceiling.admit(&Request::default()).unwrap().render();
            let spawned = prepared
                .spawn_with(SpawnRequest::new(&path), |s| live_retry(s, || false, || {}))
                .unwrap();
            spawned.into_parts()
        };
        let mut other = std::process::Command::new("true").spawn().unwrap();
        let error = reserve_a.try_reap(&mut other).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        // The wrong child was not waited on, so it is still ours to reap.
        assert!(other.wait().unwrap().success());
        // Our own child is reaped (by the user), but the reserve never saw a reap.
        assert!(child_a.wait().unwrap().success());
        assert!(!reserve_a.release_if_reaped(), "no try_reap: leaks");
        let outcome = guard.reset();
        assert_eq!((outcome.held_by_live_children, outcome.leaked), (0, 5));
    }

    /// chela#353 (pre-existing gap): dropping a `SpawnedChild` that was not split frees its
    /// reserve only when the child is confirmed reaped; a still-running child leaks it.
    #[cfg(unix)]
    #[test]
    fn dropping_an_unsplit_running_child_leaks_its_reserve() {
        let _lock = crate::test_env_lock();
        let guard = budget_guard(Some(10));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("sleep.sh");
        drop(script(&path, "sleep 30"));
        let ceiling = budget_ceiling(&guard, 0.5)
            .with_programs(std::slice::from_ref(&path))
            .unwrap();
        let prepared = ceiling.admit(&Request::default()).unwrap().render();
        let mut spawned = prepared
            .spawn_with(SpawnRequest::new(&path), |s| live_retry(s, || false, || {}))
            .unwrap();
        let pid = spawned.id();
        drop(spawned.stdin.take());
        drop(spawned);
        let outcome = guard.reset();
        assert_eq!(outcome.leaked, 5, "leaked while running");
        // SAFETY: ends the test's own child and reaps it.
        unsafe {
            libc::kill(pid as i32, libc::SIGKILL);
            libc::waitpid(pid as i32, std::ptr::null_mut(), 0);
        }
    }

    #[test]
    fn rendered_usd_round_trips_to_micros() {
        use chela_context::paid_budget::cap_micros;
        for micros in [
            1_i64,
            999_999,
            1_000_000,
            2_010_000,
            25_000_000,
            123_456_789,
        ] {
            let guard = budget_guard(Some(micros));
            let p = budget_ceiling(&guard, 1.0)
                .admit(&Request::default())
                .unwrap()
                .render();
            let text = usd_of(&p).unwrap();
            assert_eq!(text, micros_to_usd(micros));
            let usd: f64 = text.parse().unwrap();
            assert_eq!(cap_micros(usd).unwrap(), micros, "{text}");
            drop(p);
        }
    }

    #[cfg(unix)]
    #[test]
    fn task_budget_key_render_owned_not_caller_settable() {
        let _lock = crate::test_env_lock();
        let guard = budget_guard(Some(10));
        // A caller cannot pass it as env.
        let mut r = request(&[]);
        r.env = vec![(TASK_BUDGET_ENV.to_owned(), "1000".into())];
        let p = budget_ceiling(&guard, 0.5)
            .admit(&Request::default())
            .unwrap()
            .render();
        let err = p
            .spawn_with(r, |_| Err(std::io::Error::other("spawned")))
            .unwrap_err();
        assert!(
            matches!(&err, SpawnError::UnlistedEnv(k) if k == TASK_BUDGET_ENV),
            "{err}"
        );
        assert_eq!(guard.balance().carved, 0);
        // The parent's own value is overridden by the rendered carve, never inherited.
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("env.txt");
        let path = dir.path().canonicalize().unwrap().join("dump.sh");
        drop(script(&path, &format!("env > '{}'", out.display())));
        let guard = budget_guard(Some(10));
        let env_guard = EnvGuard::set(&[(TASK_BUDGET_ENV, "999")]);
        let ceiling = budget_ceiling(&guard, 0.5)
            .with_programs(std::slice::from_ref(&path))
            .unwrap();
        let prepared = ceiling.admit(&Request::default()).unwrap().render();
        let spawned =
            prepared.spawn_with(SpawnRequest::new(&path), |s| live_retry(s, || false, || {}));
        drop(env_guard);
        assert!(spawned.unwrap().wait().unwrap().success());
        let env = read_env(&out);
        assert_eq!(
            env.get(TASK_BUDGET_ENV).map(String::as_str),
            Some("0.000005")
        );
        assert_eq!(guard.balance().spent, 5);
    }

    /// chela#139 fix round 1 (A1): with NO budget wired the key is pinned to the parent's
    /// value, as before the carve existed (a parent with 999 gives a child with 999; a parent
    /// without the key gives a child without it). Mutation: removing the key when nothing is
    /// wired reds this.
    #[cfg(unix)]
    #[test]
    fn no_budget_wired_key_pinned_to_parent() {
        let _lock = crate::test_env_lock();
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("env.txt");
        let path = dir.path().canonicalize().unwrap().join("dump.sh");
        drop(script(&path, &format!("env > '{}'", out.display())));
        let spawn = |path: &PathBuf, vars: &[(&str, &str)]| {
            let prepared = Ceiling::new(parent(), norm)
                .with_programs(std::slice::from_ref(path))
                .unwrap()
                .admit(&Request::default())
                .unwrap()
                .render();
            assert!(
                !prepared.env_remove().contains(&TASK_BUDGET_ENV.to_owned()),
                "the pinned key is not removed when no budget is wired"
            );
            assert_eq!(usd_of(&prepared), None);
            let _ = std::fs::remove_file(&out);
            let env_guard = EnvGuard::set(vars);
            let spawned =
                prepared.spawn_with(SpawnRequest::new(path), |s| live_retry(s, || false, || {}));
            drop(env_guard);
            assert!(spawned.unwrap().wait().unwrap().success());
            read_env(&out)
        };
        let env = spawn(&path, &[(TASK_BUDGET_ENV, "999")]);
        assert_eq!(env.get(TASK_BUDGET_ENV).map(String::as_str), Some("999"));
        // Parent without the key: the child does not get one either.
        let env = spawn(&path, &[]);
        assert!(!env.contains_key(TASK_BUDGET_ENV));
    }

    /// chela#139 fix round 1 (A1): a wired budget whose ledger has no task cap removes the key
    /// (never "0"); the parent is uncapped, so nothing is widened and nothing is carved.
    #[cfg(unix)]
    #[test]
    fn wired_uncapped_key_removed() {
        let _lock = crate::test_env_lock();
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("env.txt");
        let path = dir.path().canonicalize().unwrap().join("dump.sh");
        drop(script(&path, &format!("env > '{}'", out.display())));
        let guard = budget_guard(None);
        let prepared = budget_ceiling(&guard, 0.25)
            .with_programs(std::slice::from_ref(&path))
            .unwrap()
            .admit(&Request::default())
            .unwrap()
            .render();
        assert!(prepared.env_remove().contains(&TASK_BUDGET_ENV.to_owned()));
        assert_eq!(usd_of(&prepared), None);
        let env_guard = EnvGuard::set(&[(TASK_BUDGET_ENV, "999")]);
        let spawned =
            prepared.spawn_with(SpawnRequest::new(&path), |s| live_retry(s, || false, || {}));
        drop(env_guard);
        assert!(spawned.unwrap().wait().unwrap().success());
        let env = read_env(&out);
        assert!(!env.contains_key(TASK_BUDGET_ENV));
        let b = guard.balance();
        assert_eq!((b.spent, b.carved, b.live), (0, 0, 0));
        assert_eq!(guard.remaining(), None);
    }

    /// chela#139 fix round 1 (A1): a wired budget with a carve renders the carve as the
    /// child's env cap (overriding the parent's own pinned value, never inherited).
    #[cfg(unix)]
    #[test]
    fn wired_capped_key_is_carve() {
        let _lock = crate::test_env_lock();
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("env.txt");
        let path = dir.path().canonicalize().unwrap().join("dump.sh");
        drop(script(&path, &format!("env > '{}'", out.display())));
        let guard = budget_guard(Some(10));
        let prepared = budget_ceiling(&guard, 0.5)
            .with_programs(std::slice::from_ref(&path))
            .unwrap()
            .admit(&Request::default())
            .unwrap()
            .render();
        assert_eq!(usd_of(&prepared).as_deref(), Some("0.000005"));
        assert!(!prepared.env_remove().contains(&TASK_BUDGET_ENV.to_owned()));
        let env_guard = EnvGuard::set(&[(TASK_BUDGET_ENV, "999")]);
        let spawned =
            prepared.spawn_with(SpawnRequest::new(&path), |s| live_retry(s, || false, || {}));
        drop(env_guard);
        assert!(spawned.unwrap().wait().unwrap().success());
        let env = read_env(&out);
        assert_eq!(
            env.get(TASK_BUDGET_ENV).map(String::as_str),
            Some("0.000005")
        );
        let b = guard.balance();
        assert_eq!((b.spent, b.carved, b.live), (5, 0, 0));
    }

    #[cfg(unix)]
    #[test]
    fn carve_refunded_on_every_err_path() {
        let _lock = crate::test_env_lock();
        fn refunded(guard: &std::sync::Arc<TaskGuard>, name: &str, err: &SpawnError) {
            let b = guard.balance();
            assert_eq!((b.spent, b.carved, b.live), (0, 0, 0), "{name}: {err}");
            assert_eq!(guard.reset().held_by_live_children, 0, "{name}: {err}");
        }
        fn prepared(
            guard: &std::sync::Arc<TaskGuard>,
            roots: Vec<PathBuf>,
            program: &Path,
        ) -> PreparedSpawn {
            let mut p = parent();
            p.trusted_paths = roots;
            let (ceiling, _) = Ceiling::new(p, norm).with_budget(guard.clone(), 0.5);
            ceiling
                .with_programs(&[program.into()])
                .unwrap()
                .admit(&Request::default())
                .unwrap()
                .render()
        }
        fn deny(_: &mut Spawner) -> std::io::Result<Child> {
            panic!("the spawn closure ran")
        }

        // One row per early return of `spawn_with`. `die_with_parent` has no error arm on
        // Linux or macOS (it is a no-op there); its only refusal is the unsupported-OS arm,
        // which is added below on the builds where that arm exists.
        type Case = (&'static str, Box<dyn Fn()>);
        let mut cases: Vec<Case> = Vec::new();
        cases.push((
            "check_program",
            Box::new(|| {
                let guard = budget_guard(Some(10));
                let p = prepared(&guard, vec![], &exe());
                let err = p
                    .spawn_with(SpawnRequest::new("/bin/sh"), deny)
                    .unwrap_err();
                assert!(matches!(err, SpawnError::Program { .. }), "{err}");
                refunded(&guard, "check_program", &err);
            }),
        ));
        cases.push((
            "RootMoved",
            Box::new(|| {
                let guard = budget_guard(Some(10));
                let (_tmp, root, outside) = base_dirs();
                let p = prepared(&guard, vec![root.clone()], &exe());
                let moved = root.with_file_name("moved");
                std::fs::rename(&root, &moved).unwrap();
                std::os::unix::fs::symlink(&outside, &root).unwrap();
                let err = p.spawn_with(SpawnRequest::new(exe()), deny).unwrap_err();
                assert!(matches!(err, SpawnError::RootMoved(_)), "{err}");
                refunded(&guard, "RootMoved", &err);
            }),
        ));
        cases.push((
            "check_args",
            Box::new(|| {
                let guard = budget_guard(Some(10));
                let p = prepared(&guard, vec![], &exe());
                let err = p
                    .spawn_with(request(&["--policy", "allow-all"]), deny)
                    .unwrap_err();
                assert!(matches!(err, SpawnError::UnlistedFlag(_)), "{err}");
                refunded(&guard, "check_args", &err);
            }),
        ));
        cases.push((
            "UnlistedEnv",
            Box::new(|| {
                let guard = budget_guard(Some(10));
                let p = prepared(&guard, vec![], &exe());
                let mut r = request(&[]);
                r.env = vec![("PATH".to_owned(), "/".into())];
                let err = p.spawn_with(r, deny).unwrap_err();
                assert!(matches!(err, SpawnError::UnlistedEnv(_)), "{err}");
                refunded(&guard, "UnlistedEnv", &err);
            }),
        ));
        cases.push((
            "check_cwd",
            Box::new(|| {
                let guard = budget_guard(Some(10));
                let (_tmp, root, outside) = base_dirs();
                let p = prepared(&guard, vec![root.clone()], &exe());
                let mut r = request(&[]);
                r.cwd = Some(outside.clone());
                let err = p.spawn_with(r, deny).unwrap_err();
                assert!(
                    matches!(
                        err,
                        SpawnError::Cwd {
                            why: PathWhy::Outside,
                            ..
                        }
                    ),
                    "{err}"
                );
                refunded(&guard, "check_cwd", &err);
            }),
        ));
        cases.push((
            "pin_cwd",
            Box::new(|| {
                let guard = budget_guard(Some(10));
                let (_tmp, root, _outside) = base_dirs();
                let file = root.join("not-a-dir");
                std::fs::write(&file, b"x").unwrap();
                let p = prepared(&guard, vec![root.clone()], &exe());
                let mut r = request(&[]);
                r.cwd = Some(file);
                let err = p.spawn_with(r, deny).unwrap_err();
                assert!(matches!(err, SpawnError::Cwd { .. }), "{err}");
                refunded(&guard, "pin_cwd", &err);
            }),
        ));
        cases.push((
            "Io",
            Box::new(|| {
                let guard = budget_guard(Some(10));
                let p = prepared(&guard, vec![], &exe());
                let err = p
                    .spawn_with(request(&[]), |_| Err(std::io::Error::other("no exec")))
                    .unwrap_err();
                assert!(matches!(err, SpawnError::Io(_)), "{err}");
                refunded(&guard, "Io", &err);
            }),
        ));
        cases.push((
            "ForeignChild",
            Box::new(|| {
                let guard = budget_guard(Some(10));
                let p = prepared(&guard, vec![], &exe());
                let err = p
                    .spawn_with(request(&[]), |_| {
                        Command::new("/bin/sh").args(["-c", "sleep 30"]).spawn()
                    })
                    .unwrap_err();
                assert!(matches!(err, SpawnError::ForeignChild(_)), "{err}");
                refunded(&guard, "ForeignChild", &err);
            }),
        ));
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        cases.push((
            "die_with_parent",
            Box::new(|| {
                let guard = budget_guard(Some(10));
                let p = prepared(&guard, vec![], &exe());
                let mut r = request(&[]);
                r.die_with_parent = true;
                let err = p.spawn_with(r, deny).unwrap_err();
                refunded(&guard, "die_with_parent", &err);
            }),
        ));
        for (name, case) in cases {
            eprintln!("refund case: {name}");
            case();
        }
    }

    #[test]
    fn carve_refunded_on_panic_in_closure() {
        let _lock = crate::test_env_lock(); // chela#145 item 4: spawns a child
        let guard = budget_guard(Some(10));
        let prepared = budget_ceiling(&guard, 0.5)
            .admit(&Request::default())
            .unwrap()
            .render();
        assert_eq!(guard.balance().carved, 5);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = prepared.spawn_with(request(&[]), |_| panic!("closure panicked"));
        }));
        assert!(result.is_err());
        let b = guard.balance();
        assert_eq!((b.spent, b.carved, b.live), (0, 0, 0));
    }

    #[test]
    fn concurrent_carves_never_exceed_cap() {
        let guard = budget_guard(Some(100));
        let ceiling = budget_ceiling(&guard, 0.25);
        let threads = 8;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(threads));
        let joins: Vec<_> = (0..threads)
            .map(|_| {
                let ceiling = ceiling.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    let mut held = Vec::new();
                    for _ in 0..4 {
                        match ceiling.admit(&Request::default()) {
                            Ok(g) => held.push(g.render()),
                            Err(CeilingViolation::BudgetExhausted) => {}
                            Err(other) => panic!("{other}"),
                        }
                    }
                    held
                })
            })
            .collect();
        let mut held = Vec::new();
        for join in joins {
            held.extend(join.join().unwrap());
        }
        // Audit every carve admitted so far, then drain to the last micro: the sum must end
        // exactly at the cap and never pass it.
        let audit = |held: &[PreparedSpawn]| -> i64 {
            held.iter()
                .map(|p| {
                    let text = usd_of(p).expect("an admitted carve renders its usd");
                    let micros =
                        chela_context::paid_budget::cap_micros(text.parse().unwrap()).unwrap();
                    assert!(micros >= 1, "{text}");
                    micros
                })
                .sum()
        };
        let mut total = audit(&held);
        assert!(total <= 100, "concurrent carves {total} exceed the cap");
        loop {
            match ceiling.admit(&Request::default()) {
                Ok(g) => held.push(g.render()),
                Err(CeilingViolation::BudgetExhausted) => break,
                Err(other) => panic!("{other}"),
            }
        }
        total = audit(&held);
        assert_eq!(total, 100);
        let b = guard.balance();
        assert_eq!((b.spent, b.carved, b.live), (0, 100, held.len()));
        drop(held);
        let b = guard.balance();
        assert_eq!((b.spent, b.carved, b.live), (0, 0, 0));
    }

    /// chela#139 fix round 1 (A1): `with_budget` returns a typed outcome naming the requested
    /// and effective share and whether the invalid input was adjusted.
    #[test]
    fn with_budget_reports_an_adjusted_share() {
        let guard = budget_guard(Some(100));
        for (given, effective, adjusted) in [
            (0.25, 0.25, false),
            (0.5, 0.5, false),
            (1.0, 1.0, false),
            (1.5, 1.0, true),
            (0.0, 0.25, true),
            (-1.0, 0.25, true),
            (f64::NAN, 0.25, true),
            (f64::INFINITY, 1.0, true),
        ] {
            let (_ceiling, share) = Ceiling::new(parent(), norm).with_budget(guard.clone(), given);
            assert_eq!(share.requested.to_bits(), given.to_bits(), "{given}");
            assert_eq!(share.effective, effective, "{given}");
            assert_eq!(share.adjusted, adjusted, "{given}");
            assert_eq!(share.adjusted, share.effective != given, "{given}");
        }
    }

    /// chela#139 fix round 1 (A1): `carve_budget` maps a guard refusal per kind: exhaustion is
    /// `BudgetExhausted`; every other error keeps its cause as `Budget`, never "exhausted".
    #[test]
    fn carve_violation_maps_exhaustion_and_other_errors_separately() {
        use chela_context::paid_budget::BudgetError;
        assert_eq!(
            carve_violation(BudgetError::TaskExhausted),
            CeilingViolation::BudgetExhausted
        );
        for other in [
            BudgetError::InvalidAmount,
            BudgetError::Exhausted,
            BudgetError::Clock,
            BudgetError::UnknownPricing,
        ] {
            let mapped = carve_violation(other);
            assert!(matches!(mapped, CeilingViolation::Budget(_)), "{mapped:?}");
            assert_ne!(mapped, CeilingViolation::BudgetExhausted);
        }
        let text = CeilingViolation::Budget(BudgetCause::InvalidAmount).to_string();
        assert!(text.contains("task budget carve refused"), "{text}");
        assert!(text.contains("invalid amount"), "{text}");
    }

    /// chela#145 item 7: a carve refusal keeps a typed cause, so a caller matches the variant
    /// and never parses the text. Exhaustion carries none (it is `BudgetExhausted`).
    #[test]
    fn carve_violation_keeps_a_typed_cause() {
        use chela_context::paid_budget::BudgetError;
        assert_eq!(
            carve_violation(BudgetError::InvalidAmount).budget_cause(),
            Some(&BudgetCause::InvalidAmount)
        );
        let io = BudgetError::LedgerIo("open", std::io::ErrorKind::NotFound);
        assert!(matches!(
            carve_violation(io).budget_cause(),
            Some(BudgetCause::Ledger(_))
        ));
        assert!(matches!(
            carve_violation(BudgetError::UnknownPricing).budget_cause(),
            Some(BudgetCause::Other(_))
        ));
        assert_eq!(
            carve_violation(BudgetError::TaskExhausted).budget_cause(),
            None
        );
    }

    /// chela#139 fix round 1 (A1, strengthens B7): a competing carve that lands between the
    /// `remaining()` read and the `carve()` call (the window the concurrency storm exercises)
    /// leaves the stale amount larger than what is left. The lock-side check in
    /// `TaskGuard::carve` must refuse it. Removing that check lets this admit succeed with
    /// `carved` past the cap, so the assertions fail.
    #[test]
    fn stale_remaining_is_refused_by_the_lock_side_check() {
        let competitor: std::sync::Arc<
            std::sync::Mutex<Option<chela_context::paid_budget::Carve>>,
        > = std::sync::Arc::default();
        let slot = competitor.clone();
        let guard = std::sync::Arc::new_cyclic(|weak: &std::sync::Weak<TaskGuard>| {
            let weak = weak.clone();
            TaskGuard::new(
                BudgetLedger::new(
                    PathBuf::from("/nonexistent/chela-kernel-budget.db"),
                    1_000_000,
                ),
                None,
                Some(100),
            )
            .with_after_remaining_hook(move || {
                if let Some(g) = weak.upgrade() {
                    if let Ok(mut slot) = slot.lock() {
                        if slot.is_none() {
                            // Take 60 of the 100 the ceiling just read: the ceiling's stale
                            // amount (floor(100 x 0.5) = 50) no longer fits.
                            *slot = Some(g.carve(Some(60)).expect("competitor carve fits"));
                        }
                    }
                }
            })
        });
        let ceiling = budget_ceiling(&guard, 0.5);
        assert_eq!(
            ceiling.admit(&Request::default()).unwrap_err(),
            CeilingViolation::BudgetExhausted
        );
        let b = guard.balance();
        assert_eq!((b.carved, b.live), (60, 1));
        assert!(b.carved <= 100, "the lock-side check admitted past the cap");
        // The hook's closure still holds a clone of the slot: release the competing carve.
        *competitor.lock().unwrap() = None;
        let b = guard.balance();
        assert_eq!((b.carved, b.live), (0, 0));
    }

    // ---- chela#43 P4-a: unenforceable grants are refused before spawn (X4) ----

    /// T1: `Granted::needs` maps every `Granted` field to exactly one dimension per the GG
    /// review-round-2 table: absolute (inherited) tool sets, `NotWired` budget fail-closed,
    /// request-narrowed paths, filesystem sandbox -> `paths`, no network field. One assertion
    /// per table row.
    #[test]
    fn t1_needs_maps_each_dimension() {
        let plain = admit(parent(), &Request::default()).expect("default grant");
        let needs = plain.needs();
        assert!(needs.budget, "NotWired may carry an env-pinned cap");
        assert!(needs.tools, "an inherited bounded tool set is absolute");
        assert!(!needs.paths && !needs.network, "{needs:?}");

        // budget: `Carved` -> true; `NotWired` -> true (above); only `Uncapped` -> false.
        let guard = budget_guard(Some(100));
        let ceiling = budget_ceiling(&guard, 0.5);
        let budgeted = ceiling.admit(&Request::default()).expect("budget grant");
        let needs = budgeted.needs();
        assert!(needs.budget, "finite carve needs budget");
        assert!(needs.tools && !needs.paths && !needs.network, "{needs:?}");
        drop(budgeted);
        let uncapped = budget_guard(None);
        let ceiling = budget_ceiling(&uncapped, 0.5);
        let needs = ceiling.admit(&Request::default()).unwrap().needs();
        assert!(!needs.budget, "Uncapped is not finite");
        assert!(needs.tools && !needs.paths && !needs.network, "{needs:?}");

        // tools: any bounded tool set, absolute, inherited sets included.
        let mut p = parent();
        p.tools = set(&["bash"]);
        assert!(
            admit(p, &Request::default()).unwrap().needs().tools,
            "inherited bounded tool set"
        );
        assert!(
            admit(parent(), &req(json!({"tools": ["bash"]})))
                .unwrap()
                .needs()
                .tools,
            "request-narrowed tools"
        );
        let via_narrow = admit(parent(), &Request::default())
            .expect("default")
            .narrow_tools(&set(&["bash"]));
        assert!(via_narrow.needs().tools, "narrow_tools narrows tools");
        let emptied = admit(parent(), &Request::default())
            .expect("default")
            .narrow_tools(&BTreeSet::new());
        assert!(
            emptied.needs().tools,
            "an empty tool set is the tightest bound"
        );

        // paths: any root held.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().expect("canonical root");
        let mut p = parent();
        p.trusted_paths = vec![root.clone()];
        let needs = admit(p, &Request::default()).expect("paths grant").needs();
        assert!(needs.paths, "trusted_paths restricted");
        assert!(needs.budget && needs.tools && !needs.network, "{needs:?}");
        let mut p = parent();
        p.task_state_root = Some(root.clone());
        assert!(admit(p, &Request::default()).unwrap().needs().paths);
        let mut p = parent();
        p.ping_reply_root = Some(root);
        assert!(admit(p, &Request::default()).unwrap().needs().paths);

        // paths: narrowed by the request, even to empty.
        let mut p = parent();
        p.trusted_paths = vec![tmp.path().canonicalize().unwrap()];
        let narrowed = admit(p, &req(json!({"trusted_paths": []}))).expect("narrow to empty");
        assert!(narrowed.needs().paths, "narrowed paths to empty");
        assert!(
            admit(parent(), &req(json!({"trusted_paths": []})))
                .unwrap()
                .needs()
                .paths,
            "a request narrowing paths needs paths"
        );
    }

    fn t1_plain_tool_grant() -> Granted {
        let mut grant = admit(parent(), &Request::default()).unwrap();
        grant.approval_tools.clear();
        grant.exe = Ok(PathBuf::from("/test/chela"));
        grant
    }

    #[test]
    fn t1_tool_restriction_predicate() {
        type RestrictionCase = (&'static str, fn(&mut Granted));
        let rows: [RestrictionCase; 7] = [
            ("Headless", |g| g.policy = PolicyLevel::Headless),
            ("profile", |g| g.profile = Some("plan".into())),
            ("attended approval", |g| {
                g.attended = true;
                g.approval_tools = set(&["bash"]);
            }),
            ("gh flags", |g| g.gh_flags = strs(&["--sandbox-gh"])),
            ("tmux flags", |g| g.tmux_flags = strs(&["--sandbox-tmux"])),
            ("programs", |g| {
                g.programs = vec![PathBuf::from("/approved/program")]
            }),
            ("unresolved exe", |g| {
                g.exe = Err(std::io::ErrorKind::NotFound)
            }),
        ];
        let mut grant = t1_plain_tool_grant();
        assert!(!grant.tool_restriction(), "no restriction");
        grant.attended = true;
        assert!(!grant.tool_restriction(), "attendance alone");
        grant.attended = false;
        grant.approval_tools = set(&["bash"]);
        assert!(!grant.tool_restriction(), "unattended approval set");
        for (name, restrict) in rows {
            let mut grant = t1_plain_tool_grant();
            restrict(&mut grant);
            assert!(grant.tool_restriction(), "{name}");
        }
    }

    #[test]
    fn t1_needs_enforces_restriction_with_unbounded_tools() {
        let mut grant = t1_plain_tool_grant();
        let old = TEST_UNBOUNDED_TOOLS.replace(true);
        let unrestricted = grant.needs().tools;
        grant.policy = PolicyLevel::Headless;
        let restricted = grant.needs().tools;
        TEST_UNBOUNDED_TOOLS.set(old);
        assert!(!unrestricted, "unbounded without a restriction");
        assert!(restricted, "unbounded with Headless still needs tools");
    }

    #[test]
    fn t1_needs_paths_for_every_restrictive_sandbox_preset() {
        let mut grant = admit(parent(), &Request::default()).unwrap();
        for (preset, paths) in [
            (None, false),
            (Some("danger-full-access"), false),
            (Some("read-only"), true),
            (Some("workspace-write"), true),
            (Some("future-preset"), true),
        ] {
            // Admission rejects unknown strings today; exercise the mapping itself.
            grant.sandbox = preset.map(str::to_owned);
            let needs = grant.needs();
            assert_eq!(needs.paths, paths, "{preset:?}");
            assert!(!needs.network, "{preset:?} is not network isolation");
        }
    }

    fn sandbox_probe_grant(sandbox: Option<&str>) -> Granted {
        let mut grant = budget_ceiling(&budget_guard(None), 0.5)
            .with_unrestricted_tools()
            .admit(&Request::default())
            .unwrap();
        grant.sandbox = sandbox.map(str::to_owned);
        grant
    }

    /// chela#218 B1-B6: boundary cases of the shared sandbox classifier.
    #[test]
    fn fub3_sandbox_boundary_cases() {
        for (sb, restricted) in [
            (None, false),
            (Some("danger-full-access"), false),
            (Some("read-only"), true),
            (Some("workspace-write"), true),
            (Some("future-preset"), true),
            (Some(""), true),
            (Some("READ-ONLY"), true),
            (Some("danger-full-access "), true),
        ] {
            let g = sandbox_probe_grant(sb);
            assert_eq!(g.needs().paths, restricted, "needs {sb:?}");
            let want = if restricted { Err("sandbox") } else { Ok(()) };
            assert_eq!(g.foreign_admissible_with(&|_| None), want, "foreign {sb:?}");
        }
    }

    /// chela#218 B7: needs() paths term and foreign `sandbox` refusal never drift.
    #[test]
    fn fub3_needs_and_foreign_agree_for_every_preset() {
        let mut inputs: Vec<String> = crate::config::SandboxPreset::ALL
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect();
        inputs.extend(["future-preset", "", "Read-Only", " read-only"].map(String::from));
        for sb in inputs {
            let g = sandbox_probe_grant(Some(&sb));
            assert_eq!(
                g.needs().paths,
                g.foreign_admissible_with(&|_| None) == Err("sandbox"),
                "{sb:?}"
            );
        }
    }

    /// T2: `check_enforceable` reports the first missing dimension in the fixed order
    /// budget, tools, paths, network; it is silent when nothing is missing.
    #[test]
    fn t2_check_enforceable_order() {
        let none = Enforces::NONE;
        assert_eq!(check_enforceable(Enforces::ALL, none), Err("budget"));
        let has = Enforces {
            budget: true,
            ..none
        };
        assert_eq!(check_enforceable(Enforces::ALL, has), Err("tools"));
        let has = Enforces {
            budget: true,
            tools: true,
            ..none
        };
        assert_eq!(check_enforceable(Enforces::ALL, has), Err("paths"));
        let has = Enforces {
            budget: true,
            tools: true,
            paths: true,
            ..none
        };
        assert_eq!(check_enforceable(Enforces::ALL, has), Err("network"));
        assert_eq!(check_enforceable(Enforces::ALL, Enforces::ALL), Ok(()));
        assert_eq!(check_enforceable(none, none), Ok(()));
        assert_eq!(
            CeilingViolation::Unenforceable { what: "paths" }.to_string(),
            "grant needs paths enforcement the worker cannot provide"
        );
    }

    // ---- chela#43 P4-c1: kernel foreign-program grant + render (F1-F15) ----

    /// An unrestricted (Uncapped) foreign ceiling: the test parent with a no-cap budget guard,
    /// the `with_unrestricted_tools` opt-in (P4-c1 R1 M1) and `program` registered for
    /// `ClaudePrint`.
    fn foreign_ceiling(p: Capabilities, program: &Path) -> Ceiling {
        let guard = budget_guard(None);
        let (ceiling, _) = Ceiling::new(p, norm).with_budget(guard, 0.5);
        ceiling
            .with_unrestricted_tools()
            .with_foreign_program(ForeignKind::ClaudePrint, program)
            .expect("foreign program")
    }

    /// Admit `req` against an uncapped foreign ceiling (`program` as written) and render a
    /// foreign launch; the refusal on error.
    fn render_foreign_err(p: Capabilities, req: &Request, model: Option<&str>) -> ForeignRefusal {
        foreign_ceiling(p, Path::new("/nonexistent/p4c1-foreign"))
            .admit(req)
            .expect("admitted")
            .render_foreign(ForeignKind::ClaudePrint, model)
            .expect_err("refused")
    }

    /// F1 (B1): a fully unrestricted grant renders the kernel template and optional model,
    /// nothing else, with an empty `env_set`; a ceiling with no registered program is
    /// `NoProgram` after the admissibility and model checks.
    #[test]
    fn p4c1_t1_unrestricted_grant_renders_foreign_template() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let program = base.join("claude");
        let ceiling = foreign_ceiling(parent(), &program);
        let g = ceiling.admit(&Request::default()).unwrap();
        assert_eq!(g.foreign_admissible(), Ok(()));
        let p = g
            .render_foreign(ForeignKind::ClaudePrint, Some("claude-x"))
            .expect("render foreign");
        assert_eq!(
            p.argv(),
            strs(&[
                "-p",
                "--output-format",
                "stream-json",
                "--verbose",
                "--model",
                "claude-x"
            ])
        );
        assert!(
            p.env_set().is_empty(),
            "no capability env: {:?}",
            p.env_set()
        );
        let scrub: Vec<String> = SCRUBBED_ENV.iter().map(|k| (*k).to_owned()).collect();
        let want_remove = [
            scrub,
            strs(&[
                PARENT_SESSION_ENV,
                TASK_STATE_ROOT_ENV,
                PING_REPLY_ROOT_ENV,
                TASK_BUDGET_ENV,
            ]),
        ]
        .concat();
        assert_eq!(p.env_remove(), want_remove);
        assert!(p.roots.is_empty());
        assert_eq!(p.programs, vec![program.clone()]);
        assert_eq!(p.foreign, Some(ForeignKind::ClaudePrint));
        assert!(p.carve.is_none());
        assert_eq!(p.carve_micros(), None);
        // Without a model only the kernel template is rendered.
        let p = ceiling
            .admit(&Request::default())
            .unwrap()
            .render_foreign(ForeignKind::ClaudePrint, None)
            .expect("render foreign without model");
        assert_eq!(
            p.argv(),
            strs(&["-p", "--output-format", "stream-json", "--verbose"])
        );
        assert!(p.env_set().is_empty());
        // danger-full-access restricts nothing (B7 positive control).
        let mut p = parent();
        p.sandbox = Some("danger-full-access".into());
        let ok = foreign_ceiling(p, &program)
            .admit(&Request::default())
            .unwrap()
            .render_foreign(ForeignKind::ClaudePrint, None);
        assert!(ok.is_ok(), "{ok:?}");
        // The default ceiling (no unrestricted-tools opt-in) refuses as `tools` (P4-c1 R1 M1);
        // with the opt-in but no foreign program registered: NoProgram.
        let plain = budget_ceiling(&budget_guard(None), 0.5);
        assert_eq!(
            plain
                .admit(&Request::default())
                .unwrap()
                .foreign_admissible_with(&|_| None),
            Err("tools")
        );
        let opted = budget_ceiling(&budget_guard(None), 0.5).with_unrestricted_tools();
        assert_eq!(
            opted
                .admit(&Request::default())
                .unwrap()
                .foreign_admissible_with(&|_| None),
            Ok(())
        );
        let err = opted
            .admit(&Request::default())
            .unwrap()
            .render_foreign(ForeignKind::ClaudePrint, None)
            .unwrap_err();
        assert_eq!(err, ForeignRefusal::NoProgram);
        assert_eq!(err.to_string(), "foreign:no-program");
    }

    /// chela#389: the env a `spawn_with` child is built with (`None` = removed), and a nested
    /// chela's, for the same planted provider keys.
    #[cfg(unix)]
    fn b389_child_envs(foreign: bool) -> BTreeMap<String, Option<String>> {
        let tmp = tempfile::tempdir().unwrap();
        let program = tmp.path().canonicalize().unwrap().join("claude");
        drop(script(&program, "exit 0"));
        let ceiling = foreign_ceiling(parent(), &program);
        let granted = ceiling.admit(&Request::default()).unwrap();
        let mut got = None;
        let result = if foreign {
            let p = granted
                .render_foreign(ForeignKind::ClaudePrint, None)
                .unwrap();
            p.spawn_with(SpawnRequest::new(&program), |s| {
                got = Some(seen(&s.cmd).1);
                Err(std::io::Error::other("captured"))
            })
        } else {
            let p = launch_running(None, vec![], &program);
            p.spawn_with(SpawnRequest::new(&program), |s| {
                got = Some(seen(&s.cmd).1);
                Err(std::io::Error::other("captured"))
            })
        };
        assert!(matches!(result, Err(SpawnError::Io(_))));
        got.expect("captured")
    }

    /// chela#389: a foreign `claude -p` child loses every non-Anthropic provider key and the
    /// supervisor grant but keeps ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN (claude consumes
    /// them); a nested chela child keeps all provider keys (it calls the API itself).
    #[cfg(unix)]
    #[test]
    fn foreign_child_gets_no_non_anthropic_provider_keys() {
        let _lock = crate::test_env_lock();
        let planted = [
            "OPENAI_API_KEY",
            "GLM_API_KEY",
            "CHATGPT_CODEX_TOKEN",
            "ZAI_B389_API_KEY",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "B389_CONTROL",
        ];
        let saved: Vec<_> = planted.iter().map(|k| (*k, std::env::var_os(k))).collect();
        for key in planted {
            std::env::set_var(key, "sk-test-dummy");
        }
        let foreign = b389_child_envs(true);
        let nested = b389_child_envs(false);
        for (key, value) in saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
        let removed =
            |env: &BTreeMap<String, Option<String>>, k: &str| matches!(env.get(k), Some(None));
        for key in [
            "OPENAI_API_KEY",
            "GLM_API_KEY",
            "CHATGPT_CODEX_TOKEN",
            "ZAI_B389_API_KEY",
        ] {
            assert!(removed(&foreign, key), "{key} reached the foreign child");
            assert!(!removed(&nested, key), "{key} stripped from a nested chela");
        }
        assert!(removed(&foreign, crate::worker::IRREVERSIBLE_GRANT_ENV));
        for key in ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "B389_CONTROL"] {
            assert!(
                !removed(&foreign, key),
                "{key} wrongly stripped from claude"
            );
        }
    }

    /// Foreign admissibility checks the unresolved chela binary (`exe`) last, after every
    /// capability dimension (chela#43 P4-c1 binding order).
    #[test]
    fn p4c1_t1b_foreign_restricted_exe_last() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        let guard = budget_guard(None);
        let (mut ceiling, _) = Ceiling::new(parent(), norm).with_budget(guard, 0.5);
        ceiling.exe = Err(std::io::ErrorKind::NotFound);
        ceiling = ceiling
            .with_unrestricted_tools()
            .with_foreign_program(
                ForeignKind::ClaudePrint,
                Path::new("/nonexistent/p4c1-foreign"),
            )
            .expect("foreign program");
        let err = ceiling
            .admit(&Request::default())
            .unwrap()
            .render_foreign(ForeignKind::ClaudePrint, None)
            .unwrap_err();
        assert_eq!(err, ForeignRefusal::Restricted("exe"));
        assert_eq!(err.to_string(), "foreign:restricted:exe");
        // Earlier dimensions still win over `exe`.
        let mut p = parent();
        p.policy = PolicyLevel::Headless;
        let guard = budget_guard(None);
        let (mut restricted, _) = Ceiling::new(p, norm).with_budget(guard, 0.5);
        restricted.exe = Err(std::io::ErrorKind::NotFound);
        restricted = restricted.with_unrestricted_tools();
        let err = restricted
            .admit(&Request::default())
            .unwrap()
            .render_foreign(ForeignKind::ClaudePrint, None)
            .unwrap_err();
        assert_eq!(err, ForeignRefusal::Restricted("policy"));
    }

    /// F2 (B2): Carved and NotWired budgets are `budget`; checked first.
    #[test]
    fn p4c1_t2_foreign_restricted_budget() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        let guard = budget_guard(Some(10));
        let carved = budget_ceiling(&guard, 0.5);
        let err = carved
            .admit(&Request::default())
            .unwrap()
            .render_foreign(ForeignKind::ClaudePrint, None)
            .unwrap_err();
        assert_eq!(err, ForeignRefusal::Restricted("budget"));
        assert_eq!(err.to_string(), "foreign:restricted:budget");
        let not_wired = Ceiling::new(parent(), norm);
        let err = not_wired
            .admit(&Request::default())
            .unwrap()
            .render_foreign(ForeignKind::ClaudePrint, None)
            .unwrap_err();
        assert_eq!(err, ForeignRefusal::Restricted("budget"));
        // budget precedes every later dimension.
        let mut p = parent();
        p.policy = PolicyLevel::Headless;
        p.profile = Some("plan".into());
        p.session_id = Some("S".into());
        let guard = budget_guard(Some(10));
        let (carved_restricted, _) = Ceiling::new(p, norm).with_budget(guard, 0.5);
        let err = carved_restricted
            .admit(&Request::default())
            .unwrap()
            .render_foreign(ForeignKind::ClaudePrint, Some("bad model"))
            .unwrap_err();
        assert_eq!(err, ForeignRefusal::Restricted("budget"));
    }

    /// F3 (B3): a Headless policy is `policy`.
    #[test]
    fn p4c1_t3_foreign_restricted_policy() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        let mut p = parent();
        p.policy = PolicyLevel::Headless;
        p.policy_explicit = false;
        let err = render_foreign_err(p, &Request::default(), None);
        assert_eq!(err, ForeignRefusal::Restricted("policy"));
        assert_eq!(err.to_string(), "foreign:restricted:policy");
    }

    /// F4 (B4): a held profile is `profile`.
    #[test]
    fn p4c1_t4_foreign_restricted_profile() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        let mut p = parent();
        p.profile = Some("plan".into());
        let err = render_foreign_err(p, &Request::default(), None);
        assert_eq!(err, ForeignRefusal::Restricted("profile"));
        assert_eq!(err.to_string(), "foreign:restricted:profile");
    }

    /// F5 (B5): a request that narrows tools — even to the parent's own set — is `tools`.
    #[test]
    fn p4c1_t5_foreign_restricted_tools_narrowed() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        let err = render_foreign_err(parent(), &req(json!({"tools": ["read_file"]})), None);
        assert_eq!(err, ForeignRefusal::Restricted("tools"));
        assert_eq!(err.to_string(), "foreign:restricted:tools");
        let err = render_foreign_err(
            parent(),
            &req(json!({"tools": ["bash", "read_file"]})),
            None,
        );
        assert_eq!(err, ForeignRefusal::Restricted("tools"));
    }

    /// F6 (B6): held paths (trusted_paths, task_state_root, ping_reply_root) or a request
    /// narrowing them even to empty are `paths`.
    #[test]
    fn p4c1_t6_foreign_restricted_paths() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        let err = render_foreign_err(parent(), &req(json!({"trusted_paths": []})), None);
        assert_eq!(err, ForeignRefusal::Restricted("paths"));
        assert_eq!(err.to_string(), "foreign:restricted:paths");
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let mut p = parent();
        p.trusted_paths = vec![root.clone()];
        assert_eq!(
            render_foreign_err(p, &Request::default(), None),
            ForeignRefusal::Restricted("paths")
        );
        let mut p = parent();
        p.task_state_root = Some(root.clone());
        assert_eq!(
            render_foreign_err(p, &Request::default(), None),
            ForeignRefusal::Restricted("paths")
        );
        let mut p = parent();
        p.ping_reply_root = Some(root);
        assert_eq!(
            render_foreign_err(p, &Request::default(), None),
            ForeignRefusal::Restricted("paths")
        );
    }

    /// F7 (B7): read-only / workspace-write sandbox presets are `sandbox`.
    #[test]
    fn p4c1_t7_foreign_restricted_sandbox() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        for preset in ["read-only", "workspace-write"] {
            let mut p = parent();
            p.sandbox = Some(preset.into());
            let err = render_foreign_err(p, &Request::default(), None);
            assert_eq!(err, ForeignRefusal::Restricted("sandbox"), "{preset}");
            assert_eq!(err.to_string(), "foreign:restricted:sandbox");
        }
    }

    /// F8 (B8): non-empty gh or tmux flags are `sandbox-flags`.
    #[test]
    fn p4c1_t8_foreign_restricted_sandbox_flags() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        let mut p = parent();
        p.gh_flags = strs(&["--allow-gh"]);
        assert_eq!(
            render_foreign_err(p, &Request::default(), None),
            ForeignRefusal::Restricted("sandbox-flags")
        );
        let mut p = parent();
        p.tmux_flags = strs(&["--allow-tmux", "-L", "tmux"]);
        let err = render_foreign_err(p, &Request::default(), None);
        assert_eq!(err, ForeignRefusal::Restricted("sandbox-flags"));
        assert_eq!(err.to_string(), "foreign:restricted:sandbox-flags");
    }

    /// F9 (B9): attended with a non-empty approval set is `approval`; attended with an
    /// empty set restricts nothing.
    #[test]
    fn p4c1_t9_foreign_restricted_approval() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        let mut p = parent();
        p.attended = true; // approval_tools = {"bash"}
        let err = render_foreign_err(p, &Request::default(), None);
        assert_eq!(err, ForeignRefusal::Restricted("approval"));
        assert_eq!(err.to_string(), "foreign:restricted:approval");
        let mut p = parent();
        p.attended = true;
        p.approval_tools = BTreeSet::new();
        let ok = foreign_ceiling(p, Path::new("/nonexistent/p4c1-foreign"))
            .admit(&Request::default())
            .unwrap()
            .render_foreign(ForeignKind::ClaudePrint, None);
        assert!(ok.is_ok(), "{ok:?}");
    }

    /// F10 (B10): a parent session (mailbox) is `mailbox`.
    #[test]
    fn p4c1_t10_foreign_restricted_mailbox() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        let mut p = parent();
        p.session_id = Some("S".into());
        let err = render_foreign_err(p, &Request::default(), None);
        assert_eq!(err, ForeignRefusal::Restricted("mailbox"));
        assert_eq!(err.to_string(), "foreign:restricted:mailbox");
        // An empty session id is no channel (admissible), as on the chela path.
        let mut p = parent();
        p.session_id = Some(String::new());
        let ok = foreign_ceiling(p, Path::new("/nonexistent/p4c1-foreign"))
            .admit(&Request::default())
            .unwrap()
            .render_foreign(ForeignKind::ClaudePrint, None);
        assert!(ok.is_ok(), "{ok:?}");
    }

    /// F11 (B11): the model table (1..=64 bytes, not leading `-`, `[A-Za-z0-9._:-]`); a bad
    /// value is `Model` and never echoed; model is checked before the program lookup and
    /// admissibility before the model.
    #[test]
    fn p4c1_t11_foreign_model_validation() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        let ceiling = foreign_ceiling(parent(), Path::new("/nonexistent/p4c1-foreign"));
        let long = "a".repeat(65);
        let max = "a".repeat(64);
        let bad: Vec<&str> = vec![
            "",
            "-claude",
            "claude x",
            "claude/x",
            "claude\nx",
            "café",
            "claude;x",
            &long,
        ];
        for m in bad {
            let err = ceiling
                .admit(&Request::default())
                .unwrap()
                .render_foreign(ForeignKind::ClaudePrint, Some(m))
                .unwrap_err();
            assert_eq!(err, ForeignRefusal::Model, "{m:?}");
            assert_eq!(err.to_string(), "foreign:model");
            if !m.is_empty() {
                assert!(!err.to_string().contains(m), "value echoed: {m:?} -> {err}");
            }
        }
        for m in ["a", "claude-x", "claude-sonnet-4.5:latest_x-1", &max] {
            let ok = ceiling
                .admit(&Request::default())
                .unwrap()
                .render_foreign(ForeignKind::ClaudePrint, Some(m));
            assert!(ok.is_ok(), "{m}");
            assert_eq!(
                ok.unwrap().argv().last().map(String::as_str),
                Some(m),
                "{m}"
            );
        }
        // Model is checked before program lookup (no program registered still gives Model).
        let plain = budget_ceiling(&budget_guard(None), 0.5).with_unrestricted_tools();
        assert_eq!(
            plain
                .admit(&Request::default())
                .unwrap()
                .render_foreign(ForeignKind::ClaudePrint, Some("bad model"))
                .unwrap_err(),
            ForeignRefusal::Model
        );
        assert_eq!(
            plain
                .admit(&Request::default())
                .unwrap()
                .render_foreign(ForeignKind::ClaudePrint, None)
                .unwrap_err(),
            ForeignRefusal::NoProgram
        );
        // Admissibility is checked before the model.
        let mut p = parent();
        p.policy = PolicyLevel::Headless;
        assert_eq!(
            render_foreign_err(p, &Request::default(), Some("bad model")),
            ForeignRefusal::Restricted("policy")
        );
    }

    /// F12 (B12): the foreign and chela program registries are separate: a foreign prep
    /// refuses the running binary and a chela-approved program; a chela prep refuses the
    /// registered foreign program; each prep reaches its own program.
    #[cfg(unix)]
    #[test]
    fn p4c1_t12_foreign_and_chela_registries_are_separate() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let claude = base.join("claude.sh");
        let chela = base.join("chela.sh");
        drop((script(&claude, "exit 0"), script(&chela, "exit 0")));
        let guard = budget_guard(None);
        let (ceiling, _) = Ceiling::new(parent(), norm).with_budget(guard, 0.5);
        let ceiling = ceiling
            .with_unrestricted_tools()
            .with_programs(std::slice::from_ref(&chela))
            .unwrap()
            .with_foreign_program(ForeignKind::ClaudePrint, &claude)
            .unwrap();
        let foreign = || {
            ceiling
                .admit(&Request::default())
                .unwrap()
                .render_foreign(ForeignKind::ClaudePrint, None)
                .unwrap()
        };
        let chela_prep = || ceiling.admit(&Request::default()).unwrap().render();
        for program in [chela.clone(), exe()] {
            let err = refused(foreign(), SpawnRequest::new(&program));
            assert!(
                matches!(
                    &err,
                    SpawnError::Program {
                        why: ProgramWhy::NotApproved,
                        ..
                    }
                ),
                "{program:?}: {err}"
            );
        }
        let err = refused(chela_prep(), SpawnRequest::new(&claude));
        assert!(
            matches!(
                &err,
                SpawnError::Program {
                    why: ProgramWhy::NotApproved,
                    ..
                }
            ),
            "{err}"
        );
        reached(foreign(), SpawnRequest::new(&claude));
        reached(chela_prep(), SpawnRequest::new(&chela));
    }

    /// F13 (B13): foreign spawn refuses any caller arg (`UnlistedFlag`, even a chela-legal
    /// one) and any caller env (`UnlistedEnv`, even a chela-allowed key); a successful foreign
    /// spawn of a fake script prints its argv/env: no `--tools`, no `CHELA_SUBAGENT`, no
    /// `CHELA_TASK_BUDGET_USD` and no other chela capability env; stdin comes from `req.stdin`.
    #[cfg(unix)]
    #[test]
    fn p4c1_t13_foreign_spawn_refuses_args_env_and_sets_no_capability_env() {
        let _lock = crate::test_env_lock();
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let program = base.join("claude.sh");
        let argv_out = base.join("argv.txt");
        let env_out = base.join("env.txt");
        let stdin_out = base.join("stdin.txt");
        let body = format!(
            "for a in \"$@\"; do printf '%s\\n' \"$a\"; done > '{}'\nenv > '{}'\ncat > '{}'",
            argv_out.display(),
            env_out.display(),
            stdin_out.display()
        );
        drop(script(&program, &body));
        let ceiling = foreign_ceiling(parent(), &program);
        let prepared = || {
            ceiling
                .admit(&Request::default())
                .unwrap()
                .render_foreign(ForeignKind::ClaudePrint, None)
                .unwrap()
        };
        let mut arg_req = SpawnRequest::new(&program);
        arg_req.args = vec![OsString::from("--model")];
        let err = refused(prepared(), arg_req);
        assert!(
            matches!(&err, SpawnError::UnlistedFlag(k) if k == "--model"),
            "{err}"
        );
        let mut env_req = SpawnRequest::new(&program);
        env_req.env = vec![("CHELA_EVENT_LOG".into(), OsString::from("x"))];
        let err = refused(prepared(), env_req);
        assert!(
            matches!(&err, SpawnError::UnlistedEnv(k) if k == "CHELA_EVENT_LOG"),
            "{err}"
        );
        let prompt = base.join("prompt.txt");
        std::fs::write(&prompt, "hello from stdin\n").unwrap();
        // Render before mutating the env: `render_foreign` checks the parent env for budget
        // keys (`run-budget`), so the guard must be set only around `spawn_with`.
        let prepared = ceiling
            .admit(&Request::default())
            .unwrap()
            .render_foreign(ForeignKind::ClaudePrint, Some("claude-x"))
            .unwrap();
        let pid = std::process::id().to_string();
        let env_guard = EnvGuard::set(&[
            (SUBAGENT_ENV, "1"),
            (TASK_BUDGET_ENV, "1.5"),
            (PARENT_SESSION_ENV, "PARENT"),
            (TASK_STATE_ROOT_ENV, "/tmp/ts"),
            (PING_REPLY_ROOT_ENV, "/tmp/ping"),
            (ROOT_IDS_ENV, "1:2"),
            (PARENT_PID_ENV, pid.as_str()),
            ("CHELA_TRUSTED_PATHS", "/tmp/t"),
            ("CHELA_ALLOW_PRIVATE_FETCH", "1"),
            ("CHELA_VERIFY_COMMANDS", "1"),
            ("CHELA_INNER_LD_PRELOAD", "/evil"),
            ("P4C1_FOREIGN_IT", "kept"),
        ]);
        let mut req = SpawnRequest::new(&program);
        req.stdin = Some(Stdio::from(std::fs::File::open(&prompt).unwrap()));
        let mut child = prepared
            .spawn_with(req, |s| live_retry(s, || false, || {}))
            .expect("foreign spawn");
        let status = child.wait().unwrap();
        drop(env_guard);
        assert!(status.success(), "{status:?}");
        let argv: Vec<String> = std::fs::read_to_string(&argv_out)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            argv,
            strs(&[
                "-p",
                "--output-format",
                "stream-json",
                "--verbose",
                "--model",
                "claude-x"
            ])
        );
        assert!(!argv.iter().any(|a| a == "--tools"), "{argv:?}");
        assert_eq!(
            std::fs::read_to_string(&stdin_out).unwrap(),
            "hello from stdin\n"
        );
        let env = read_env(&env_out);
        for key in [
            SUBAGENT_ENV,
            TASK_BUDGET_ENV,
            PARENT_SESSION_ENV,
            TASK_STATE_ROOT_ENV,
            PING_REPLY_ROOT_ENV,
            ROOT_IDS_ENV,
            PARENT_PID_ENV,
            "CHELA_TRUSTED_PATHS",
            "CHELA_ALLOW_PRIVATE_FETCH",
            "CHELA_VERIFY_COMMANDS",
            "CHELA_INNER_LD_PRELOAD",
        ] {
            assert!(!env.contains_key(key), "{key} leaked: {env:?}");
        }
        assert!(
            !env.keys().any(|k| k.starts_with(DENIED_CHILD_ENV_PREFIX)),
            "{env:?}"
        );
        assert_eq!(
            env.get("P4C1_FOREIGN_IT").map(String::as_str),
            Some("kept"),
            "ordinary env still inherited"
        );
    }

    /// F14 (B14): registering a relative foreign program is `InvalidInput`; an absolute
    /// symlink is resolved once at registration (like `with_programs`) and a missing absolute
    /// path is stored as written.
    #[cfg(unix)]
    #[test]
    fn p4c1_t14_foreign_program_relative_rejected_and_resolved_once() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        let err = Ceiling::new(parent(), norm)
            .with_foreign_program(ForeignKind::ClaudePrint, Path::new("claude"))
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("foreign child program must be absolute"),
            "{err}"
        );
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let target = base.join("real-claude.sh");
        let link = base.join("claude");
        let missing = base.join("not-there");
        drop(script(&target, "exit 0"));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let guard = budget_guard(None);
        let (c, _) = Ceiling::new(parent(), norm).with_budget(guard, 0.5);
        let c = c
            .with_unrestricted_tools()
            .with_foreign_program(ForeignKind::ClaudePrint, &link)
            .unwrap();
        let p = c
            .admit(&Request::default())
            .unwrap()
            .render_foreign(ForeignKind::ClaudePrint, None)
            .unwrap();
        assert_eq!(p.programs, vec![target.clone()]);
        let guard = budget_guard(None);
        let (c, _) = Ceiling::new(parent(), norm).with_budget(guard, 0.5);
        let c = c
            .with_unrestricted_tools()
            .with_foreign_program(ForeignKind::ClaudePrint, &missing)
            .unwrap();
        let p = c
            .admit(&Request::default())
            .unwrap()
            .render_foreign(ForeignKind::ClaudePrint, None)
            .unwrap();
        assert_eq!(p.programs, vec![missing]);
    }

    /// F15 (B15): the chela path is unchanged — `needs()` and `render()` argv of a fixture
    /// grant are the literal legacy vectors (this test pins main's behaviour).
    #[test]
    fn p4c1_t15_chela_needs_and_render_argv_unchanged() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let mut p = parent();
        p.trusted_paths = vec![root.clone()];
        p.sandbox = Some("read-only".into());
        p.gh_flags = strs(&["--allow-gh"]);
        p.tmux_flags = strs(&["--allow-tmux", "/s"]);
        p.profile = Some("plan".into());
        p.subscription_auth = true;
        p.attended = true;
        let g = admit(p, &Request::default()).unwrap();
        assert_eq!(
            g.needs(),
            Enforces {
                budget: true,
                tools: true,
                paths: true,
                network: false,
            }
        );
        let rendered = g.render();
        let root_str = root.to_str().unwrap();
        assert_eq!(
            rendered.argv(),
            strs(&[
                "--tools",
                "bash,read_file",
                "--trusted-path",
                root_str,
                "--sandbox",
                "read-only",
                "--allow-gh",
                "--allow-tmux",
                "/s",
                "--policy",
                "allow-all",
                "--profile",
                "plan",
                "--auth",
                "subscription",
                "--approval-parent-tools",
                "bash",
            ])
        );
        assert_eq!(
            rendered.env_set(),
            &[(SUBAGENT_ENV.to_owned(), "1".to_owned())]
        );
        assert_eq!(rendered.foreign, None);
        // The plain fixture grant: inherited tools only, and the literal legacy argv.
        let g = admit(parent(), &Request::default()).unwrap();
        assert_eq!(
            g.needs(),
            Enforces {
                budget: true,
                tools: true,
                paths: false,
                network: false,
            }
        );
        let rendered = g.render();
        assert_eq!(
            rendered.argv(),
            strs(&["--tools", "bash,read_file", "--policy", "allow-all"])
        );
        assert_eq!(
            rendered.env_set(),
            &[(SUBAGENT_ENV.to_owned(), "1".to_owned())]
        );
        assert_eq!(rendered.foreign, None);
    }

    // ---- chela#43 P4-c1 review round 1 (I1, M1, M2) ----

    /// R1 I1: any `narrow_tools` call marks the grant tools-restricted, even when it removes
    /// nothing, so the grant can never render a foreign child (`tools`); red on the round-1
    /// head (where `narrow_tools` left `tools_narrowed` false).
    #[test]
    fn p4c1_t16_narrow_tools_call_refuses_foreign() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        let ceiling = foreign_ceiling(parent(), Path::new("/nonexistent/p4c1-foreign"));
        let g = ceiling.admit(&Request::default()).unwrap();
        assert_eq!(g.foreign_admissible_with(&|_| None), Ok(()));
        // The keep set equals the granted set: nothing is removed, yet the call narrows.
        let narrowed = g.narrow_tools(&set(&["bash", "read_file"]));
        assert_eq!(narrowed.foreign_admissible_with(&|_| None), Err("tools"));
        assert_eq!(
            narrowed
                .render_foreign(ForeignKind::ClaudePrint, None)
                .unwrap_err(),
            ForeignRefusal::Restricted("tools")
        );
    }

    /// R1 M1: by default the ceiling has not opted into unrestricted tools, so a foreign
    /// render is refused as `tools` (fail closed); `with_unrestricted_tools` opts in, and a
    /// request that narrows tools is still refused as `tools`.
    #[test]
    fn p4c1_t17_foreign_requires_unrestricted_tools_opt_in() {
        let _lock = crate::test_env_lock(); // render_foreign reads the parent env (run-budget)
        let program = Path::new("/nonexistent/p4c1-foreign");
        let guard = budget_guard(None);
        let (default, _) = Ceiling::new(parent(), norm).with_budget(guard, 0.5);
        let default = default
            .with_foreign_program(ForeignKind::ClaudePrint, program)
            .unwrap();
        let g = default.admit(&Request::default()).unwrap();
        assert_eq!(g.foreign_admissible_with(&|_| None), Err("tools"));
        assert_eq!(
            g.render_foreign(ForeignKind::ClaudePrint, None)
                .unwrap_err(),
            ForeignRefusal::Restricted("tools")
        );
        let guard = budget_guard(None);
        let (opted, _) = Ceiling::new(parent(), norm).with_budget(guard, 0.5);
        let opted = opted
            .with_unrestricted_tools()
            .with_foreign_program(ForeignKind::ClaudePrint, program)
            .unwrap();
        assert_eq!(
            opted
                .admit(&Request::default())
                .unwrap()
                .foreign_admissible_with(&|_| None),
            Ok(())
        );
        let narrowed = opted
            .admit(&req(json!({"tools": ["bash", "read_file"]})))
            .unwrap();
        assert_eq!(narrowed.foreign_admissible_with(&|_| None), Err("tools"));
    }

    /// R1 M2: a parent env carrying any budget key pinned for chela children refuses a
    /// foreign render as `run-budget`, after `budget` and before every other dimension; the
    /// env lookup is injected so the test never mutates the process env. The key list is
    /// derived from `PINNED_CHILD_ENV` (every pinned key naming a budget), with one table
    /// case per key.
    #[test]
    fn p4c1_t18_foreign_run_budget_env_refused() {
        let program = Path::new("/nonexistent/p4c1-foreign");
        // The derived budget key list is exactly the seven pinned budget keys (a drift of
        // either the list or the derivation fails here).
        let keys: Vec<&str> = pinned_budget_env().collect();
        assert_eq!(
            keys,
            [
                "CHELA_RUN_BUDGET",
                "CHELA_TASK_BUDGET_USD",
                "CHELA_BUDGET_MAX_OUTPUT_TOKENS",
                "CHELA_PAID_BUDGET_MODE",
                "CHELA_PAID_BUDGET_PERIOD",
                "CHELA_PAID_BUDGET_USD_PER_PERIOD",
                "CHELA_PAID_BUDGET_WARN_PERCENT",
            ]
        );
        let ceiling = foreign_ceiling(parent(), program);
        let g = ceiling.admit(&Request::default()).unwrap();
        // One injected-env case per budget key.
        for key in &keys {
            let env = |k: &str| (k == *key).then(|| std::ffi::OsString::from("1"));
            assert_eq!(g.foreign_admissible_with(&env), Err("run-budget"), "{key}");
        }
        assert_eq!(g.foreign_admissible_with(&|_| None), Ok(()));
        // Non-budget pinned keys do not trigger it (e.g. HOME, CHELA_HOME).
        for key in ["HOME", "CHELA_HOME", "CHELA_REQUIRE_CONFINEMENT"] {
            let env = |k: &str| (k == key).then(|| std::ffi::OsString::from("/tmp"));
            assert_eq!(g.foreign_admissible_with(&env), Ok(()), "{key}");
        }
        // `budget` comes first: a carved grant is `budget` whatever the env holds.
        let guard = budget_guard(Some(10));
        let carved = budget_ceiling(&guard, 0.5)
            .admit(&Request::default())
            .unwrap();
        let env = |k: &str| (k == "CHELA_RUN_BUDGET").then(|| std::ffi::OsString::from("1"));
        assert_eq!(carved.foreign_admissible_with(&env), Err("budget"));
        // `run-budget` precedes policy and tools: a Headless, non-opted-in ceiling still
        // reports `run-budget` while the env key is set.
        let mut p = parent();
        p.policy = PolicyLevel::Headless;
        let guard = budget_guard(None);
        let (restricted, _) = Ceiling::new(p, norm).with_budget(guard, 0.5);
        let restricted = restricted
            .with_foreign_program(ForeignKind::ClaudePrint, program)
            .unwrap();
        let g2 = restricted.admit(&Request::default()).unwrap();
        assert_eq!(g2.foreign_admissible_with(&env), Err("run-budget"));
        assert_eq!(g2.foreign_admissible_with(&|_| None), Err("policy"));
    }

    // ---- chela#43 P4-c3 / #196: run-cap marker, explicit budget keys, parent-watch env ----

    /// P4-c3 T11: `with_run_cap` marks the ceiling and the grant, and the foreign admission
    /// refuses `run-budget` after `budget` and before `policy`/`tools`.
    #[test]
    fn p4c3_t11_run_cap_refused_after_budget_before_policy() {
        let program = Path::new("/nonexistent/p4c3-foreign");
        let guard = budget_guard(None);
        let (ceiling, _) = Ceiling::new(parent(), norm).with_budget(guard, 0.5);
        let capped = ceiling
            .with_unrestricted_tools()
            .with_foreign_program(ForeignKind::ClaudePrint, program)
            .unwrap()
            .with_run_cap();
        let g = capped.admit(&Request::default()).unwrap();
        assert_eq!(g.foreign_admissible_with(&|_| None), Err("run-budget"));
        // `run-budget` precedes `policy` and `tools`: a Headless, non-opted-in ceiling
        // reports `run-budget` while the marker is set.
        let mut p = parent();
        p.policy = PolicyLevel::Headless;
        let guard = budget_guard(None);
        let (restricted, _) = Ceiling::new(p, norm).with_budget(guard, 0.5);
        let restricted = restricted
            .with_run_cap()
            .with_foreign_program(ForeignKind::ClaudePrint, program)
            .unwrap();
        let g2 = restricted.admit(&Request::default()).unwrap();
        assert_eq!(g2.foreign_admissible_with(&|_| None), Err("run-budget"));
        // A budget env key and the marker are the same closed token.
        assert_eq!(
            g2.foreign_admissible_with(&|k| {
                (k == "CHELA_RUN_BUDGET").then(|| std::ffi::OsString::from("1"))
            }),
            Err("run-budget")
        );
        // `budget` comes first: a carved grant with the marker is still `budget`.
        let guard = budget_guard(Some(10));
        let carved = budget_ceiling(&guard, 0.5)
            .with_run_cap()
            .admit(&Request::default())
            .unwrap();
        assert_eq!(carved.foreign_admissible_with(&|_| None), Err("budget"));
        // Without the marker the same ceiling is admissible.
        let guard = budget_guard(None);
        let (plain, _) = Ceiling::new(parent(), norm).with_budget(guard, 0.5);
        let plain = plain
            .with_unrestricted_tools()
            .with_foreign_program(ForeignKind::ClaudePrint, program)
            .unwrap();
        assert_eq!(
            plain
                .admit(&Request::default())
                .unwrap()
                .foreign_admissible_with(&|_| None),
            Ok(())
        );
    }

    /// P4-c3 T11b: `with_budget_uncapped` makes a guard-less ceiling admit `Uncapped`; a
    /// ceiling without it stays `NotWired`, and a `with_budget` guard always wins.
    #[test]
    fn p4c3_t11b_budget_uncapped_builder_and_guard_precedence() {
        let program = Path::new("/nonexistent/p4c3-foreign");
        let plain = Ceiling::new(parent(), norm)
            .with_unrestricted_tools()
            .with_foreign_program(ForeignKind::ClaudePrint, program)
            .unwrap();
        let g = plain.admit(&Request::default()).unwrap();
        assert!(matches!(&g.budget, GrantedBudget::NotWired));
        assert_eq!(g.foreign_admissible_with(&|_| None), Err("budget"));
        assert!(g.needs().budget, "NotWired needs budget enforcement");
        drop(g);
        let uncapped = Ceiling::new(parent(), norm)
            .with_budget_uncapped()
            .with_unrestricted_tools()
            .with_foreign_program(ForeignKind::ClaudePrint, program)
            .unwrap();
        let g = uncapped.admit(&Request::default()).unwrap();
        assert!(matches!(&g.budget, GrantedBudget::Uncapped));
        assert_eq!(g.foreign_admissible_with(&|_| None), Ok(()));
        assert!(!g.needs().budget);
        drop(g);
        let guard = budget_guard(Some(10));
        let (capped, _) = Ceiling::new(parent(), norm)
            .with_budget_uncapped()
            .with_budget(guard, 0.5);
        let capped = capped
            .with_unrestricted_tools()
            .with_foreign_program(ForeignKind::ClaudePrint, program)
            .unwrap();
        let g = capped.admit(&Request::default()).unwrap();
        assert!(
            matches!(&g.budget, GrantedBudget::Carved(_)),
            "with_budget wins over with_budget_uncapped"
        );
        assert_eq!(g.foreign_admissible_with(&|_| None), Err("budget"));
    }

    /// P4-c3 T12 (#196 M2): the macOS parent-death watch env is set for a chela child and
    /// omitted for a foreign one.
    #[test]
    fn p4c3_t12_parent_watch_env_only_for_non_foreign_children() {
        let pid = std::process::id().to_string();
        assert_eq!(
            parent_watch_env(true),
            None,
            "a foreign child gets no CHELA_SUBAGENT_PARENT_PID"
        );
        assert_eq!(
            parent_watch_env(false),
            Some((PARENT_PID_ENV, pid)),
            "a chela child keeps the parent-death watch key"
        );
    }

    /// P4-c3 T13 (#196 Low): the pinned budget keys are an explicit const — the seven
    /// literal keys, every one a `PINNED_CHILD_ENV` key, and every `PINNED_CHILD_ENV` key
    /// naming a budget is listed (no silent omission through a name filter).
    #[test]
    fn p4c3_t13_pinned_budget_env_const_lists_every_pinned_budget_key() {
        assert_eq!(
            PINNED_BUDGET_ENV,
            [
                "CHELA_RUN_BUDGET",
                "CHELA_TASK_BUDGET_USD",
                "CHELA_BUDGET_MAX_OUTPUT_TOKENS",
                "CHELA_PAID_BUDGET_MODE",
                "CHELA_PAID_BUDGET_PERIOD",
                "CHELA_PAID_BUDGET_USD_PER_PERIOD",
                "CHELA_PAID_BUDGET_WARN_PERCENT",
            ]
        );
        for key in PINNED_BUDGET_ENV {
            assert!(PINNED_CHILD_ENV.contains(&key), "{key} is not pinned");
        }
        let derived: Vec<&str> = PINNED_CHILD_ENV
            .iter()
            .copied()
            .filter(|key| key.contains("BUDGET"))
            .collect();
        assert_eq!(
            derived, PINNED_BUDGET_ENV,
            "every pinned budget-named key must be in PINNED_BUDGET_ENV"
        );
        assert_eq!(
            pinned_budget_env().collect::<Vec<_>>(),
            PINNED_BUDGET_ENV.to_vec()
        );
    }

    /// chela#106: `reap_unreturned` over a scripted `waitpid`/`kill`: the calls it makes, in
    /// order (`w` = WNOHANG wait, `W` = blocking wait, `k` = kill), and its result.
    #[cfg(unix)]
    fn reap_script(
        waits: Vec<std::io::Result<libc::pid_t>>,
        kill: std::io::Result<()>,
    ) -> (String, Result<(), &'static str>) {
        let calls = std::cell::RefCell::new(String::new());
        let mut waits = waits.into_iter();
        let wait = |nohang: bool| {
            calls.borrow_mut().push(if nohang { 'w' } else { 'W' });
            waits.next().expect("an unscripted waitpid")
        };
        let kill = || {
            calls.borrow_mut().push('k');
            kill
        };
        let park = || {
            calls.borrow_mut().push('p');
            Ok::<(), ()>(())
        };
        let result = reap_unreturned(wait, kill, park).map_err(|(step, _, _)| step);
        (calls.into_inner(), result)
    }

    #[cfg(unix)]
    #[test]
    fn reap_unreturned_retries_eintr_and_keeps_every_result() {
        let os = std::io::Error::from_raw_os_error;
        let (eintr, echild, esrch) = (libc::EINTR, libc::ECHILD, libc::ESRCH);
        // Running: kill, then a blocking wait; EINTR on either wait is retried, not dropped.
        let r = reap_script(vec![Err(os(eintr)), Ok(0), Err(os(eintr)), Ok(9)], Ok(()));
        assert_eq!(r, ("wwkWW".into(), Ok(())));
        // Already exited: reaped by the WNOHANG wait, never signalled.
        assert_eq!(reap_script(vec![Ok(9)], Ok(())), ("w".into(), Ok(())));
        // Reaped elsewhere (ECHILD): never signalled, not an error.
        let r = reap_script(vec![Err(os(echild))], Ok(()));
        assert_eq!(r, ("w".into(), Ok(())));
        // Exited between the two calls (ESRCH): still reaped.
        let r = reap_script(vec![Ok(0), Ok(9)], Err(os(esrch)));
        assert_eq!(r, ("wkW".into(), Ok(())));
        // A refused kill is reported and not waited for here (it could block for ever); the
        // child is parked with a background waiter, so it is never left a zombie (chela#157).
        let r = reap_script(vec![Ok(0)], Err(os(libc::EPERM)));
        assert_eq!(r, ("wkp".into(), Err("kill")));
        // A failed wait is reported and parked, either one.
        let r = reap_script(vec![Err(os(libc::EINVAL))], Ok(()));
        assert_eq!(r, ("wp".into(), Err("waitpid")));
        let r = reap_script(vec![Ok(0), Err(os(libc::EINVAL))], Ok(()));
        assert_eq!(r, ("wkWp".into(), Err("waitpid")));
    }

    /// chela#157: a parked child is reaped by the background waiter once it exits, so it does
    /// not stay a zombie: a zombie still answers `kill(pid, 0)`, a reaped pid does not (ESRCH).
    /// The probe never waits, so only the parked waiter can reap it.
    #[cfg(unix)]
    #[test]
    fn park_reaper_reaps_the_child_when_it_exits() {
        let child = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let pid = libc::pid_t::try_from(child.id()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200)); // a zombie by now
        assert_eq!(park_reaper(pid), Ok(()));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        // SAFETY: signal 0 only probes whether the pid still exists (a zombie does).
        while unsafe { libc::kill(pid, 0) } == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "child {pid} never reaped"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let esrch = std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        assert!(esrch, "the pid is gone, not refused");
        drop(child);
    }

    /// chela#136: one typed helper renders and verifies ROOT_IDS. The count is checked:
    /// a surplus id (the leading ones matching) and a short list both refuse.
    #[test]
    fn root_ids_verify_checks_count_then_each_id() {
        let roots = [PathBuf::from("/r/a"), PathBuf::from("/r/b")];
        let id = |p: &Path| Ok(p.to_str().unwrap().replace('/', ""));
        let verify = |raw: Option<&str>| {
            let raw = raw.map(std::ffi::OsStr::new);
            RootIds::verify_with(raw, &roots, id).map_err(|e| e.to_string())
        };
        let ids = RootIds(vec!["ra".into(), "rb".into()]).render();
        assert_eq!(ids, "ra,rb");
        assert_eq!(verify(Some(&ids)), Ok(()));
        let count = |n: usize| format!("{ROOT_IDS_ENV} names {n} root(s) but the subagent holds 2");
        assert_eq!(verify(Some("ra,rb,rc")), Err(count(3)), "surplus");
        assert_eq!(verify(Some("ra")), Err(count(1)), "short");
        assert_eq!(verify(Some("")), Err(count(0)), "empty is no id");
        assert_eq!(verify(Some("ra,rb,")), Err(count(3)), "trailing comma");
        let replaced = verify(Some("ra,rx")).unwrap_err();
        assert!(replaced.contains("\"/r/b\"") && replaced.contains("replaced since"));
        let missing = verify(None).unwrap_err();
        assert!(missing.starts_with("subagent started without"), "{missing}");
        // Zero roots: only the empty value matches.
        let none: [PathBuf; 0] = [];
        assert!(RootIds::verify_with(Some("".as_ref()), &none, id).is_ok());
        assert!(RootIds::verify_with(Some("ra".as_ref()), &none, id).is_err());
    }

    /// chela#136 (round 2 Low): a root with no identity (off Unix `root_id` is empty) refuses
    /// the start instead of being matched by nothing; an unreadable root names its error.
    #[test]
    fn root_ids_verify_refuses_an_empty_or_unreadable_identity() {
        let roots = [PathBuf::from("/r/a")];
        let empty = |_: &Path| Ok(String::new());
        let err = RootIds::verify_with(Some("".as_ref()), &roots, empty).unwrap_err();
        assert!(
            matches!(&err, RootIdsRefusal::NoIdentity(r) if r == &roots[0]),
            "{err}"
        );
        assert!(err.to_string().contains("no dev:ino identity"), "{err}");
        let gone = |_: &Path| Err(std::io::ErrorKind::NotFound.into());
        let err = RootIds::verify_with(Some("1:2".as_ref()), &roots, gone).unwrap_err();
        assert!(matches!(err, RootIdsRefusal::Unreadable(..)), "{err}");
    }

    /// chela#136: the parent's rendered value verifies against the real roots (Unix ids).
    #[cfg(unix)]
    #[test]
    fn root_ids_round_trip_on_real_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let roots = [tmp.path().to_path_buf(), std::env::temp_dir()];
        let ids = roots.iter().map(|r| root_id(r).unwrap()).collect();
        let raw = RootIds(ids).render();
        assert_eq!(
            RootIds::verify(Some(raw.as_ref()), &roots).map_err(|e| e.to_string()),
            Ok(())
        );
        let swapped: Vec<_> = roots.iter().rev().cloned().collect();
        assert!(RootIds::verify(Some(raw.as_ref()), &swapped).is_err());
    }

    /// chela#105: Windows root keys ignore only the verbatim prefix and the drive-letter case.
    #[test]
    fn windows_root_key_normalises_only_prefix_and_drive() {
        let k = windows_root_key;
        assert_eq!(k(r"\\?\C:\work"), r"C:\work");
        assert_eq!(k(r"c:\work"), r"C:\work");
        assert_eq!(k(r"\\?\c:\Work"), r"C:\Work");
        assert_eq!(k(r"\\?\UNC\srv\share\x"), r"\\srv\share\x");
        assert_eq!(k(r"\\srv\share"), r"\\srv\share");
        assert_ne!(k(r"C:\Work"), k(r"C:\work"), "component case still decides");
    }

    /// chela#105: the root match is by whole components, the root itself included.
    #[cfg(unix)]
    #[test]
    fn under_root_matches_whole_components() {
        let u = |p: &str, r: &str| under_root(Path::new(p), Path::new(r));
        assert!(u("/a/b", "/a") && u("/a", "/a") && u("/a/b/c", "/a/b"));
        assert!(!u("/ab", "/a") && !u("/a", "/a/b") && !u("/b", "/a"));
        // chela#157: a `..` or leading `.` component (never canonical) refuses, on either side.
        assert!(!u("/a/../b", "/a") && !u("/a/..", "/a") && !u("/a/../b", "/a/.."));
        assert!(!u("./a", "./a") && !u("./a/b", "."));
    }

    /// R4's exact-case rule, on every platform (chela#157 PR #525 review round 1): a case-only
    /// difference is never "under" a root, even where the filesystem folds case (macOS), so a
    /// case-folding `under_root` cannot pass here.
    #[test]
    fn under_root_never_folds_case() {
        let u = |p: &str, r: &str| under_root(Path::new(p), Path::new(r));
        for (path, root) in [
            ("/x/A", "/x/a"),
            ("/x/A/b", "/x/a"),
            ("/x/a/B", "/x/a/b"),
            ("/x/a/B/c", "/x/a/b"),
            ("/x/PROJ", "/x/proj"),
            ("/x/proj", "/x/PROJ"),
            ("/X/a", "/x"),
            ("/x/Ab", "/x/ab"),
        ] {
            assert!(!u(path, root), "{path} is not under {root}");
        }
        assert!(u("/x/a/B", "/x/a") && u("/x/A/b", "/x/A"));
    }

    #[cfg(unix)]
    mod admission_differential {
        //! Differential randomised test of capability admission (chela#57, #157 item 157-57.1).
        //!
        //! `Ceiling::admit` and `RootIds::verify` are run against a deliberately simple oracle written
        //! here from the documented rules, not from the production helpers (`held_root_ok`,
        //! `stored_root`, `under_root`, `narrow_paths` are never called). The oracle resolves paths
        //! through its own model of the generated tree, not through `canonicalize`.
        //!
        //! Rules the oracle encodes (from the doc comments on `Capabilities`, `admit`, `held_root_ok`,
        //! `stored_root`, `under_root` and `RootIds::verify`):
        //!
        //! - R1: every held trusted root, and the held task-state root, is non-empty, absolute and
        //!   UTF-8, or nothing is admitted;
        //! - R2: each of those roots still resolves, to exactly the form it was stored in (compared as
        //!   paths, component by component), or nothing is admitted;
        //! - R3: a held ping-reply root is checked the same way, but an unusable one is dropped from
        //!   the grant (the reason is kept) and never refuses;
        //! - R4: no requested `trusted_paths` grants the held roots as stored; a requested list is
        //!   resolved item by item (symlinks followed, `..` physical), each item must exist and be a
        //!   held root or under one (whole components, exact case), and the resolved form is granted;
        //! - R5: the mailbox channel exists only for a non-empty parent session id;
        //! - R6: a child's start is admitted only with a UTF-8 root-ids value, a readable non-empty
        //!   identity for every root, exactly one id per root, each equal in order.
        //!
        //! Admission must never be more permissive than the oracle: a wider case fails where it is
        //! found. Every case where it is less permissive (or differs without being wider) is
        //! collected and fails the test at the end, listed, so a narrowing is adjudicated on
        //! purpose and never passes unseen in CI.
        //!
        //! Seeds: `ADMIT_DIFF_SEED=<u64>` replays one master seed; each case is seeded from
        //! `(master, index)`, and every failure prints both.

        use crate::capability::*;
        use std::collections::BTreeMap;
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        /// xorshift64, seeded through splitmix64 so nearby seeds diverge (no new dependency).
        struct Rng(u64);

        impl Rng {
            fn new(master: u64, case: u64) -> Self {
                let mut z = master ^ case.wrapping_mul(0x9E37_79B9_7F4A_7C15);
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                Self((z ^ (z >> 31)) | 1)
            }

            fn next(&mut self) -> u64 {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                self.0
            }

            fn below(&mut self, n: usize) -> usize {
                usize::try_from(self.next() % n as u64).unwrap()
            }

            fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
                &items[self.below(items.len())]
            }
        }

        fn masters() -> Vec<u64> {
            match std::env::var("ADMIT_DIFF_SEED") {
                Ok(s) => vec![s.parse().expect("ADMIT_DIFF_SEED is a u64")],
                Err(_) => vec![57, 157, 0x0D1F_F0A7],
            }
        }

        #[derive(Clone)]
        enum Node {
            Dir,
            Link(&'static str),
        }

        enum Resolved {
            Found(Vec<String>),
            Missing,
            /// Outside the modelled tree: the case is skipped, never guessed.
            Unknown,
        }

        /// The oracle's own model of the generated tree under `base`.
        struct Model {
            base: Vec<String>,
            base_str: String,
            /// Path below `base` (components) -> node.
            nodes: BTreeMap<Vec<String>, Node>,
            case_insensitive: bool,
        }

        /// Path components as `Path` compares them: empty and `.` components do not count.
        fn comps(s: &str) -> Vec<String> {
            s.split('/')
                .filter(|c| !c.is_empty() && *c != ".")
                .map(str::to_owned)
                .collect()
        }

        fn render(cs: &[String]) -> String {
            format!("/{}", cs.join("/"))
        }

        impl Model {
            const DIRS: [&'static str; 6] = ["a", "a/b", "a/b/c", "a/bc", "out", "ab"];
            /// Created only where the filesystem keeps case: `A` beside `a`, `a/B` beside `a/b`.
            const CASE_TWINS: [&'static str; 5] = ["A", "A/b", "a/B", "a/B/c", "AB"];
            const LINKS: [(&'static str, &'static str); 5] = [
                ("a/lin", "b"),
                ("a/b/up", ".."),
                ("dang", "nowhere"),
                ("a/lout", "@/out"),
                ("lroot", "@/a"),
            ];

            fn build(base: &Path) -> Self {
                let base_str = base.to_str().unwrap().to_owned();
                let mut nodes = BTreeMap::new();
                for d in Self::DIRS {
                    std::fs::create_dir_all(base.join(d)).unwrap();
                    nodes.insert(comps(d), Node::Dir);
                }
                for (at, to) in Self::LINKS {
                    let target = to.replacen('@', &base_str, 1);
                    std::os::unix::fs::symlink(&target, base.join(at)).unwrap();
                    nodes.insert(comps(at), Node::Link(to));
                }
                let case_insensitive = Self::folds_case(base);
                if !case_insensitive {
                    // Real siblings that differ from a held root only by case, so a case-different
                    // request reaches `under_root` as an existing path (PR #525 review round 1).
                    for d in Self::CASE_TWINS {
                        std::fs::create_dir_all(base.join(d)).unwrap();
                        nodes.insert(comps(d), Node::Dir);
                    }
                }
                Self {
                    base: comps(&base_str),
                    case_insensitive,
                    base_str,
                    nodes,
                }
            }

            /// Whether this filesystem folds case: `x` and `X` are one inode.
            fn folds_case(base: &Path) -> bool {
                use std::os::unix::fs::MetadataExt;
                let (lower, upper) = (base.join("x"), base.join("X"));
                std::fs::create_dir(&lower).unwrap();
                let folds = match std::fs::create_dir(&upper) {
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => true,
                    Err(e) => panic!("probe {upper:?}: {e}"),
                    Ok(()) => {
                        let ino = |p: &Path| std::fs::symlink_metadata(p).unwrap().ino();
                        let same = ino(&lower) == ino(&upper);
                        std::fs::remove_dir(&upper).unwrap();
                        same
                    }
                };
                std::fs::remove_dir(&lower).unwrap();
                folds
            }

            fn child(&self, at: &[String], name: &str) -> Option<(String, Node)> {
                let mut key = at.to_vec();
                key.push(name.to_owned());
                if let Some(n) = self.nodes.get(&key) {
                    return Some((name.to_owned(), n.clone()));
                }
                if !self.case_insensitive {
                    return None;
                }
                self.nodes.iter().find_map(|(k, n)| {
                    let same = k.len() == key.len()
                        && k[..at.len()] == *at
                        && k[at.len()].eq_ignore_ascii_case(name);
                    same.then(|| (k[at.len()].clone(), n.clone()))
                })
            }

            /// Physical resolution of an absolute path, as the documented canonical form.
            fn resolve(&self, raw: &str) -> Resolved {
                if !raw.starts_with('/') {
                    return Resolved::Unknown;
                }
                let mut todo: std::collections::VecDeque<String> = comps(raw).into();
                let mut cur: Vec<String> = Vec::new();
                let mut hops = 0;
                while let Some(c) = todo.pop_front() {
                    match c.as_str() {
                        "." => continue,
                        ".." => {
                            cur.pop();
                            continue;
                        }
                        _ => {}
                    }
                    let found = if cur.len() < self.base.len() {
                        if self.base[..cur.len()] == cur[..] && self.base[cur.len()] == c {
                            Some((c.clone(), Node::Dir))
                        } else {
                            return Resolved::Unknown;
                        }
                    } else if cur[..self.base.len()] == self.base[..] {
                        self.child(&cur[self.base.len()..], &c)
                    } else {
                        return Resolved::Unknown;
                    };
                    match found {
                        None => return Resolved::Missing,
                        Some((name, Node::Dir)) => cur.push(name),
                        Some((_, Node::Link(to))) => {
                            hops += 1;
                            if hops > 40 {
                                return Resolved::Missing;
                            }
                            let target = to.replacen('@', &self.base_str, 1);
                            if target.starts_with('/') {
                                cur.clear();
                            }
                            for t in comps(&target).into_iter().rev() {
                                todo.push_front(t);
                            }
                        }
                    }
                }
                Resolved::Found(cur)
            }

            /// A held root by R1 and R2: `Ok(Some(stored))`, `Ok(None)` unusable, `Err` unknown.
            fn held(&self, root: &Path) -> Result<Option<String>, ()> {
                let Some(s) = root.to_str() else {
                    return Ok(None);
                };
                if s.is_empty() || !s.starts_with('/') {
                    return Ok(None);
                }
                // Stored form compared as a path: empty and `.` components do not count, `..` does.
                let stored = comps(s);
                match self.resolve(s) {
                    Resolved::Found(c) => Ok((c == stored).then(|| s.to_owned())),
                    Resolved::Missing => Ok(None),
                    Resolved::Unknown => Err(()),
                }
            }
        }

        #[derive(Debug, PartialEq)]
        struct Outcome {
            trusted: Vec<String>,
            task_state: Option<String>,
            ping: Option<String>,
            mailbox_off: bool,
            mailbox: bool,
        }

        /// The oracle's admission decision; `Err(())` when the case leaves the model.
        fn oracle(m: &Model, p: &Capabilities, req: &Request) -> Result<Option<Outcome>, ()> {
            let mut held = Vec::new();
            for r in p.trusted_paths.iter().chain(&p.task_state_root) {
                match m.held(r)? {
                    Some(s) => held.push(s),
                    None => return Ok(None),
                }
            }
            let task_state = p.task_state_root.as_ref().map(|_| held.pop().unwrap());
            let (ping, mailbox_off) = match &p.ping_reply_root {
                None => (None, false),
                Some(r) => match m.held(r)? {
                    Some(s) => (Some(s), false),
                    None => (None, true),
                },
            };
            let trusted = match &req.trusted_paths {
                None => held,
                Some(list) => {
                    let mut out = Vec::new();
                    for raw in list {
                        let c = match m.resolve(raw) {
                            Resolved::Found(c) => c,
                            Resolved::Missing => return Ok(None),
                            Resolved::Unknown => return Err(()),
                        };
                        let under = held.iter().any(|h| {
                            let h = comps(h);
                            c.len() >= h.len() && c[..h.len()] == h[..]
                        });
                        if !under {
                            return Ok(None);
                        }
                        out.push(render(&c));
                    }
                    out
                }
            };
            Ok(Some(Outcome {
                trusted,
                task_state,
                ping,
                mailbox_off,
                mailbox: p.session_id.as_deref().is_some_and(|s| !s.is_empty()),
            }))
        }

        fn capabilities() -> Capabilities {
            Capabilities {
                tools: BTreeSet::from(["bash".to_owned()]),
                policy: PolicyLevel::AllowAll,
                policy_explicit: true,
                profile: None,
                trusted_paths: vec![],
                task_state_root: None,
                ping_reply_root: None,
                sandbox: None,
                gh_flags: vec![],
                tmux_flags: vec![],
                approval_tools: BTreeSet::new(),
                attended: false,
                subscription_auth: false,
                session_id: None,
            }
        }

        /// Held roots: nested, duplicated (by repetition), trailing separators, doubled separators,
        /// `.` and `..` spellings, symlinks, case-different, prefix-not-child, missing, empty,
        /// relative, `/`, and not UTF-8.
        fn held_pool(b: &str) -> Vec<PathBuf> {
            let mut pool: Vec<PathBuf> = [
                "@",
                "@/",
                "@/a",
                "@/a/",
                "@//a",
                "@/./a",
                "@/a/b",
                "@/a/b/",
                "@/a/bc",
                "@/a/b/c",
                "@/ab",
                "@/A",
                "@/a/B",
                "@/a/../a",
                "@/a/b/..",
                "@/lroot",
                "@/a/lin",
                "@/a/lout",
                "@/dang",
                "@/missing",
                "@/out",
                "/",
                "",
                "a",
                "./a",
                "@/a/b/up",
            ]
            .iter()
            .map(|s| PathBuf::from(s.replacen('@', b, 1)))
            .collect();
            pool.push(PathBuf::from(OsStr::from_bytes(b"/tmp/\xff")));
            pool
        }

        const SEGMENTS: [&str; 18] = [
            "a", "b", "bc", "c", "ab", "A", "B", "BC", "..", ".", "lin", "lout", "up", "lroot",
            "dang", "missing", "out", "",
        ];

        /// Siblings that share a string prefix with a held root but are not under it.
        const PREFIX_NOT_CHILD: [&str; 6] = ["a/bc", "a/bc/", "ab", "ab/", "a/b/../bc", "A/BC"];

        fn request_path(rng: &mut Rng, b: &str) -> String {
            match rng.below(20) {
                0 => "/".into(),
                1 => "/..".into(),
                2 | 3 => format!("{b}/{}", rng.pick(&PREFIX_NOT_CHILD)),
                _ => {
                    let mut s = b.to_owned();
                    for _ in 0..rng.below(5) {
                        s.push('/');
                        s.push_str(rng.pick(&SEGMENTS));
                    }
                    if rng.below(4) == 0 {
                        s.push('/');
                    }
                    s
                }
            }
        }

        fn gen_case(rng: &mut Rng, pool: &[PathBuf], b: &str) -> (Capabilities, Request) {
            let mut p = capabilities();
            // Mostly usable roots, so the request side is reached often.
            let usable = [
                b.to_owned(),
                format!("{b}/a"),
                format!("{b}/a/b"),
                format!("{b}/a/b"),
                format!("{b}/a/"),
                "/".into(),
            ];
            let root = |rng: &mut Rng| match rng.below(3) {
                0 => PathBuf::from(rng.pick(&usable)),
                _ => rng.pick(pool).clone(),
            };
            p.trusted_paths = (0..rng.below(4)).map(|_| root(rng)).collect();
            if rng.below(3) == 0 {
                // Duplicate a held root.
                if let Some(r) = p.trusted_paths.first().cloned() {
                    p.trusted_paths.push(r);
                }
            }
            p.task_state_root = (rng.below(4) == 0).then(|| root(rng));
            p.ping_reply_root = (rng.below(3) == 0).then(|| root(rng));
            p.session_id = rng
                .pick(&[None, Some(String::new()), Some("s1".into())])
                .clone();
            let req = match rng.below(4) {
                0 => Request::default(),
                _ => Request {
                    trusted_paths: Some((0..rng.below(4)).map(|_| request_path(rng, b)).collect()),
                    ..Request::default()
                },
            };
            (p, req)
        }

        /// Existing paths (and spellings of them), for requests that a usable root admits.
        const EXISTING: [&str; 18] = [
            "",
            "a",
            "a/",
            "a/b",
            "a/b/c",
            "a/bc",
            "ab",
            "out",
            "a/lin",
            "a/lin/c",
            "a/b/up",
            "a/b/up/bc",
            "a/./b",
            "a//b/",
            "a/b/c/..",
            "A",
            "a/B",
            "A/b",
        ];

        /// A parent with only usable roots asking for existing paths: the admit-with-a-request
        /// path, so the granted (canonical) form is checked often (PR #525 review round 1).
        fn gen_admissible(rng: &mut Rng, b: &str) -> (Capabilities, Request) {
            let mut p = capabilities();
            let usable = [
                b.to_owned(),
                format!("{b}/"),
                format!("{b}/a"),
                format!("{b}/a/b"),
                format!("{b}/a/"),
                format!("{b}/ab"),
                "/".into(),
            ];
            p.trusted_paths = (0..1 + rng.below(2))
                .map(|_| PathBuf::from(rng.pick(&usable)))
                .collect();
            p.session_id = rng.pick(&[None, Some("s1".into())]).clone();
            let n = 1 + rng.below(3);
            let paths = (0..n)
                .map(|_| format!("{b}/{}", rng.pick(&EXISTING)))
                .collect();
            let req = Request {
                trusted_paths: Some(paths),
                ..Request::default()
            };
            (p, req)
        }

        fn granted(g: &Granted) -> Outcome {
            Outcome {
                trusted: g.trusted_paths.clone(),
                task_state: g.task_state_root.clone(),
                ping: g.ping_reply_root.clone(),
                mailbox_off: g.mailbox_off.is_some(),
                mailbox: g.mailbox.is_some(),
            }
        }

        /// Fail on every case where production is less permissive than (or differs from) the oracle
        /// without being wider: a narrowing is fail-closed, but it must be adjudicated and the
        /// oracle updated on purpose, never pass unseen (PR #525 review round 1). Wider cases
        /// panic where they are found.
        fn unadjudicated(what: &str, narrower: &[String]) {
            assert!(
                narrower.is_empty(),
                "UNADJUDICATED LESS-PERMISSIVE CASES ({what}): {} case(s) where production refuses \
                 or narrows what the documented-rule oracle admits. Adjudicate each, then fix the \
                 code or the oracle:\n{}",
                narrower.len(),
                narrower.join("\n")
            );
        }

        /// `got` grants something `want` does not (as paths, component-wise).
        fn wider(got: &Outcome, want: &Outcome) -> Option<String> {
            let same = |a: &str, b: &str| Path::new(a) == Path::new(b);
            for t in &got.trusted {
                if !want.trusted.iter().any(|w| same(t, w)) {
                    return Some(format!("trusted path {t:?}"));
                }
            }
            let opt = |a: &Option<String>, b: &Option<String>| match (a, b) {
                (Some(a), Some(b)) => !same(a, b),
                (Some(_), None) => true,
                _ => false,
            };
            if opt(&got.task_state, &want.task_state) {
                return Some(format!("task-state root {:?}", got.task_state));
            }
            if opt(&got.ping, &want.ping) {
                return Some(format!("ping-reply root {:?}", got.ping));
            }
            if got.mailbox && !want.mailbox {
                return Some("mailbox channel".into());
            }
            None
        }

        #[test]
        fn admit_is_never_wider_than_the_oracle_differential() {
            let tmp = tempfile::tempdir().unwrap();
            let base = tmp.path().canonicalize().unwrap();
            let model = Model::build(&base);
            let b = model.base_str.clone();
            let pool = held_pool(&b);
            let norm: fn(&str) -> String = str::to_owned;
            let started = std::time::Instant::now();
            let (mut run, mut skipped, mut admitted) = (0_usize, 0_usize, 0_usize);
            let mut admitted_narrowing = 0_usize;
            let mut narrower = Vec::new();
            for master in masters() {
                for case in 0..2_000_u64 {
                    let mut rng = Rng::new(master, case);
                    let (p, req) = match rng.below(3) {
                        0 => gen_admissible(&mut rng, &b),
                        _ => gen_case(&mut rng, &pool, &b),
                    };
                    let Ok(want) = oracle(&model, &p, &req) else {
                        skipped += 1;
                        continue;
                    };
                    run += 1;
                    let got = Ceiling::new(p.clone(), norm).admit(&req);
                    let shown = || {
                        format!(
                            "seed {master} case {case}: held {:?} task {:?} ping {:?} session {:?} \
                             req {:?}",
                            p.trusted_paths,
                            p.task_state_root,
                            p.ping_reply_root,
                            p.session_id,
                            req.trusted_paths
                        )
                    };
                    match (got, want) {
                        (Ok(g), None) => panic!(
                            "WIDER: admitted {:?}; oracle refuses; {}",
                            granted(&g),
                            shown()
                        ),
                        (Ok(g), Some(w)) => {
                            admitted += 1;
                            if req.trusted_paths.as_ref().is_some_and(|l| !l.is_empty()) {
                                admitted_narrowing += 1;
                            }
                            let g = granted(&g);
                            if let Some(what) = wider(&g, &w) {
                                panic!("WIDER: {what}; got {g:?} oracle {w:?}; {}", shown());
                            }
                            // Not wider but not equal (a narrower grant, or a `mailbox_off`
                            // reason the oracle does not expect): listed for adjudication.
                            if g != w {
                                narrower.push(format!("grant {g:?} != oracle {w:?}; {}", shown()));
                            }
                        }
                        (Err(e), Some(w)) => {
                            narrower.push(format!("refused {e:?}; oracle {w:?}; {}", shown()))
                        }
                        (Err(_), None) => {}
                    }
                }
            }
            let took = started.elapsed();
            eprintln!(
                "admission differential: {run} cases ({admitted} admitted, {admitted_narrowing} with \
                 a non-empty request, {skipped} outside the model) in {took:?}; filesystem folds \
                 case: {}",
                model.case_insensitive
            );
            // chela#157 (#525 follow-up): Linux CI must run the case-twin branch, so a probe that
            // wrongly reports case folding there cannot skip it silently.
            #[cfg(target_os = "linux")]
            assert!(!model.case_insensitive, "the Linux temp dir must keep case");
            // 2,000 cases per master seed, at most 5% outside the model: >= 5,700 with the defaults.
            let floor = 1_900 * masters().len();
            assert!(run >= floor, "only {run} cases ran ({skipped} skipped)");
            assert!(
                admitted * 10 >= run,
                "too few admitted cases: {admitted}/{run}"
            );
            assert!(
                admitted_narrowing * 100 >= run * 15,
                "too few admitted non-empty requests to exercise R4: {admitted_narrowing}/{run}"
            );
            unadjudicated("admission", &narrower);
        }

        /// R6 against `RootIds::verify_with`, with identities from the generated table (empty ones,
        /// unreadable ones, duplicated roots, short and surplus id lists, reordering).
        #[test]
        fn root_ids_verify_is_never_wider_than_the_oracle_differential() {
            let ids = ["1:2", "1:3", "", "9:9"];
            let mut narrower = Vec::new();
            let mut run = 0_usize;
            for master in masters() {
                for case in 0..2_000_u64 {
                    let mut rng = Rng::new(master, case);
                    let n = rng.below(4);
                    // Root i reads as table[i]: Some(id) or None (unreadable). Roots may repeat.
                    let table: Vec<Option<&str>> = (0..4)
                        .map(|_| (rng.below(6) != 0).then(|| *rng.pick(&ids)))
                        .collect();
                    let roots: Vec<PathBuf> = (0..n)
                        .map(|_| PathBuf::from(format!("/r{}", rng.below(4))))
                        .collect();
                    let id_of = |r: &Path| -> std::io::Result<String> {
                        let i: usize = r.to_str().unwrap()[2..].parse().unwrap();
                        table[i]
                            .map(str::to_owned)
                            .ok_or_else(|| std::io::Error::other("unreadable"))
                    };
                    let mut named: Vec<String> = roots
                        .iter()
                        .map(|r| id_of(r).unwrap_or_else(|_| "0:0".into()))
                        .collect();
                    match rng.below(6) {
                        0 if !named.is_empty() => {
                            named.pop();
                        }
                        1 => named.push((*rng.pick(&ids)).into()),
                        2 if !named.is_empty() => {
                            let i = rng.below(named.len());
                            named[i] = (*rng.pick(&ids)).into();
                        }
                        3 => named.reverse(),
                        _ => {}
                    }
                    let joined = named.join(",");
                    let raw: Option<Vec<u8>> = match rng.below(12) {
                        0 => None,
                        1 => Some(b"1:2,\xff".to_vec()),
                        _ => Some(joined.into_bytes()),
                    };
                    let raw_os = raw.as_deref().map(OsStr::from_bytes);

                    // The oracle, from R6.
                    let want = (|| {
                        let s = raw_os?.to_str()?;
                        let mut own = Vec::new();
                        for r in &roots {
                            let id = id_of(r).ok()?;
                            if id.is_empty() {
                                return None;
                            }
                            own.push(id);
                        }
                        let listed: Vec<&str> = if s.is_empty() {
                            vec![]
                        } else {
                            s.split(',').collect()
                        };
                        (listed == own).then_some(())
                    })();
                    run += 1;
                    let got = RootIds::verify_with(raw_os, &roots, id_of);
                    let shown = || {
                        format!(
                            "seed {master} case {case}: roots {roots:?} ids {table:?} raw {raw:?}"
                        )
                    };
                    match (got, want) {
                        (Ok(()), None) => {
                            panic!("WIDER: start admitted; oracle refuses; {}", shown())
                        }
                        (Err(e), Some(())) => narrower.push(format!("refused {e:?}; {}", shown())),
                        _ => {}
                    }
                }
            }
            unadjudicated("root ids", &narrower);
            assert_eq!(run, 2_000 * masters().len());
        }
    }
}
