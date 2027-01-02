//! chela configuration.
//!
//! Written fresh — claw-code's `runtime/config.rs` (1058 LOC) models Claude
//! Code's settings hierarchy (managed/user/project/local scopes, MCP server
//! collections, permission modes, hook tables, JSON-schema plumbing). v0 needs
//! none of that: an OAuth endpoint set, a model, and a couple of loop bounds.
//! See PATCHES.md for the REWRITE verdict.
//!
//! Precedence, lowest to highest: built-in defaults → `$CHELA_HOME/config.json`
//! → environment variables.

use std::collections::{BTreeSet, HashMap};
use std::fmt::{Display, Formatter};
use std::path::{Path, PathBuf};

use serde_json::Value;

/// Env var overriding chela's config/credential home. Defaults to `~/.chela`.
pub const CHELA_HOME_ENV: &str = chela_transport::home::CHELA_HOME_ENV;
const MODEL_ENV: &str = "CHELA_MODEL";
const MAX_ITERATIONS_ENV: &str = "CHELA_MAX_ITERATIONS";
const MAX_OUTPUT_TOKENS_ENV: &str = "CHELA_MAX_OUTPUT_TOKENS";
/// chela#290: operator-only SSRF carve-out for the `http_fetch` tool. When
/// "1"/"true", `http_fetch` may reach private/loopback/link-local addresses.
const ALLOW_PRIVATE_FETCH_ENV: &str = "CHELA_ALLOW_PRIVATE_FETCH";
/// chela#567 / chela#759: the display-only milestone row and live agent rows (opt-in, default off).
const MILESTONES_ENV: &str = "CHELA_MILESTONES";
const AGENT_PROGRESS_ENV: &str = "CHELA_AGENT_PROGRESS";
const VERIFY_BEFORE_DONE_ENV: &str = "CHELA_VERIFY_BEFORE_DONE";
const VERIFY_COMMANDS_ENV: &str = "CHELA_VERIFY_COMMANDS";
const TEST_AFTER_EDIT_ENV: &str = "CHELA_TEST_AFTER_EDIT";
const MAX_VERIFY_ATTEMPTS_ENV: &str = "CHELA_MAX_VERIFY_ATTEMPTS";
const BUDGET_MAX_OUTPUT_TOKENS_ENV: &str = "CHELA_BUDGET_MAX_OUTPUT_TOKENS";
const MEMORY_RECALL_ENV: &str = "CHELA_MEMORY_RECALL";
const MEMORY_LEARN_ENV: &str = "CHELA_MEMORY_LEARN";
const RECALL_MAX_CHARS_ENV: &str = "CHELA_RECALL_MAX_CHARS";
const LEDGER_DIGEST_ENV: &str = "CHELA_LEDGER_DIGEST";
/// chela#43 P6-d d2: `ledger_watch` (`off` by default).
const LEDGER_WATCH_ENV: &str = "CHELA_LEDGER_WATCH";
/// #592: per-iteration timing instrumentation. When "1", writes JSONL to
/// `~/.chela/logs/iter-timing-<session>.jsonl`.
pub const ITER_TIMING_ENV: &str = "CHELA_ITER_TIMING";

const DEFAULT_MODEL: &str = "gpt-5.5";
/// chela#350: SAFETY BACKSTOP against a provider that never stops emitting tool
/// calls and never reports usage (so context exhaustion cannot fire). This is
/// NOT an operational limit — legitimate complex tasks routinely run hundreds
/// of iterations (see #285 and #347, both killed by the old 200 cap with >75%
/// context remaining). The operational terminator is context exhaustion
/// (compaction flow); this backstop only catches true infinite loops.
const DEFAULT_MAX_ITERATIONS: usize = 10_000;
const DEFAULT_MAX_OUTPUT_TOKENS: u32 = 32_000;
const DEFAULT_MAX_VERIFY_ATTEMPTS: u32 = 5;

/// chela#815: who set the model. A start with no model chosen may pick one from a sign-in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ModelSource {
    #[default]
    Default,
    File,
    Env,
}

pub enum ConfigError {
    Io(std::io::Error),
    Parse { path: PathBuf, message: String },
    Field { key: &'static str, message: String },
    McpField(String, Option<&'static str>, String),
}

/// chela#307: `{:?}` of a parse error names its path like `Display` does (`$HOME/...`), never
/// the host spelling.
impl std::fmt::Debug for ConfigError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => f.debug_tuple("Io").field(error).finish(),
            Self::Parse { path, message } => f
                .debug_struct("Parse")
                .field("path", &shown_config_path(path))
                .field("message", message)
                .finish(),
            Self::Field { key, message } => f
                .debug_struct("Field")
                .field("key", key)
                .field("message", message)
                .finish(),
            Self::McpField(server, key, message) => f
                .debug_tuple("McpField")
                .field(server)
                .field(key)
                .field(message)
                .finish(),
        }
    }
}

impl Display for ConfigError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Parse { path, message } => {
                write!(
                    f,
                    "invalid config at {}: {message}",
                    shown_config_path(path)
                )
            }
            Self::Field { key, message } => write!(f, "invalid config value for {key}: {message}"),
            Self::McpField(server, _, message) => {
                write!(
                    f,
                    "invalid config value for mcp_servers: server '{server}' {message}"
                )
            }
        }
    }
}

/// #295: a config path names its root as `$CHELA_HOME` or `$HOME` (longest whole-component
/// prefix), never the host spelling; a path under neither shows only its file name.
pub(crate) fn shown_config_path(path: &Path) -> String {
    let chela = chela_transport::home::explicit_chela_home().ok().flatten();
    let mut roots: Vec<(&str, PathBuf)> = [("$CHELA_HOME", chela), ("$HOME", home_env())]
        .into_iter()
        .filter_map(|(name, root)| Some((name, root?)))
        .collect();
    roots.sort_by_key(|(_, root)| std::cmp::Reverse(root.components().count()));
    roots
        .iter()
        .find_map(|(name, root)| {
            let rest = path.strip_prefix(root).ok()?;
            Some(format!("{name}/{}", rest.display()))
        })
        .unwrap_or_else(|| {
            path.file_name().map_or_else(
                || "<config>".into(),
                |name| name.to_string_lossy().into_owned(),
            )
        })
}

impl std::error::Error for ConfigError {}

impl From<std::io::Error> for ConfigError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

/// OAuth endpoint set for a subscription (claude-sub) provider.
///
/// Field-for-field the shape claw-code's `oauth.rs` consumes, so the vendored
/// PKCE machinery compiles against it unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthConfig {
    pub client_id: String,
    pub authorize_url: String,
    pub token_url: String,
    pub callback_port: Option<u16>,
    pub manual_redirect_url: Option<String>,
    pub scopes: Vec<String>,
}

/// Bounds on the agentic loop and on provider requests.
#[derive(Debug, Clone, PartialEq)]
pub struct LoopConfig {
    /// chela#350: SAFETY BACKSTOP on tool-use round trips in a single turn —
    /// a defense against true infinite loops in buggy providers that never
    /// report usage (making context exhaustion unreachable). NOT an
    /// operational limit: complex legitimate work terminates via `done`, the
    /// model stopping, or context exhaustion. Override via config/env is
    /// intended for TESTS, not production tuning.
    pub max_iterations: usize,
    /// `max_tokens` sent on every provider request.
    pub max_output_tokens: u32,
    /// chela#489: max kernel-level retries for transient/context-overflow errors.
    pub max_retries: u32,
    /// chela#489: base delay for exponential backoff between retries (seconds).
    pub retry_backoff_base_secs: f64,
    /// chela#882 PR-C: cap on L2 rate-limit retries (429 / z.ai 1302), owned
    /// solely by `FallbackApiClient` — distinct from `max_retries` above,
    /// which is the kernel-level retry for transient/context-overflow errors.
    pub rate_limit_max_retries: u32,
    /// chela#882 PR-C: floor of the backoff schedule used when a rate-limited
    /// error carries no `Retry-After` hint.
    pub rate_limit_backoff_min_secs: u64,
    /// chela#882 PR-C: ceiling of that same backoff schedule.
    pub rate_limit_backoff_max_secs: u64,
    /// chela#882 PR-C: ceiling on the wait honoured from a `Retry-After` hint.
    pub retry_after_max_secs: u64,
    /// chela#882 PR-C: in-process cap on requests in flight at once per
    /// provider key (`FallbackApiClient`'s `ConcurrencyRegistry`).
    pub provider_concurrency: u32,
    /// agent-devops#1476 F3: wait budget (secs) of one provider call. Max 100 so the
    /// whole turn-retry ladder stays under the 600 s pool deadline.
    pub provider_call_budget_secs: u64,
}

/// chela#882 PR-C: these five defaults must stay equal to chela-providers'
/// `fallback::DEFAULT_*` constants — `chela-kernel` cannot import
/// `chela-providers` (the dependency runs the other way), so the two are
/// kept in sync by a cross-crate equality test in chela-providers instead of
/// a shared reference (`rate_limit_defaults_match_fallback_constants`).
const DEFAULT_RATE_LIMIT_MAX_RETRIES: u32 = 6;
const DEFAULT_RATE_LIMIT_BACKOFF_MIN_SECS: u64 = 15;
const DEFAULT_RATE_LIMIT_BACKOFF_MAX_SECS: u64 = 60;
const DEFAULT_RETRY_AFTER_MAX_SECS: u64 = 120;
const DEFAULT_PROVIDER_CONCURRENCY: u32 = 3;
const DEFAULT_PROVIDER_CALL_BUDGET_SECS: u64 = 100;

impl Default for LoopConfig {
    fn default() -> Self {
        Self {
            max_iterations: DEFAULT_MAX_ITERATIONS,
            max_output_tokens: DEFAULT_MAX_OUTPUT_TOKENS,
            max_retries: 2,
            retry_backoff_base_secs: 2.0,
            rate_limit_max_retries: DEFAULT_RATE_LIMIT_MAX_RETRIES,
            rate_limit_backoff_min_secs: DEFAULT_RATE_LIMIT_BACKOFF_MIN_SECS,
            rate_limit_backoff_max_secs: DEFAULT_RATE_LIMIT_BACKOFF_MAX_SECS,
            retry_after_max_secs: DEFAULT_RETRY_AFTER_MAX_SECS,
            provider_concurrency: DEFAULT_PROVIDER_CONCURRENCY,
            provider_call_budget_secs: DEFAULT_PROVIDER_CALL_BUDGET_SECS,
        }
    }
}

/// chela#287: verification checks that must pass before the `done` tool ends a turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyConfig {
    pub verify_before_done: bool,
    pub verify_commands: Vec<String>,
    pub verify_require_all_acs: bool,
    pub max_verify_attempts: u32,
    pub test_after_edit: Option<String>,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        Self {
            verify_before_done: false,
            verify_commands: Vec::new(),
            verify_require_all_acs: true,
            max_verify_attempts: DEFAULT_MAX_VERIFY_ATTEMPTS,
            test_after_edit: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxPreset {
    ReadOnly,
    WorkspaceWrite,
    DangerFullAccess,
}

impl SandboxPreset {
    /// Every preset, for exhaustive drift tests.
    pub const ALL: [Self; 3] = [Self::ReadOnly, Self::WorkspaceWrite, Self::DangerFullAccess];

    /// Whether this preset confines filesystem access (exhaustive: a new variant must classify).
    #[must_use]
    pub fn restricts_filesystem(self) -> bool {
        match self {
            Self::DangerFullAccess => false,
            Self::ReadOnly | Self::WorkspaceWrite => true,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::WorkspaceWrite => "workspace-write",
            Self::DangerFullAccess => "danger-full-access",
        }
    }
}

impl std::str::FromStr for SandboxPreset {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "read-only" => Ok(Self::ReadOnly),
            "workspace-write" => Ok(Self::WorkspaceWrite),
            "danger-full-access" => Ok(Self::DangerFullAccess),
            _ => Err("expected read-only, workspace-write, or danger-full-access"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxFileConfig {
    preset: Option<SandboxPreset>,
    gh: Option<bool>,
    gh_token_file: Option<String>,
    /// chela#899 3b.3b: one named tmux socket to bind into confined bash.
    tmux: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GitFileConfig {
    author: Option<String>,
}

/// chela#210: the operator-configured commit author (`git.author`), already validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitAuthor {
    pub name: String,
    pub email: String,
}

impl GitAuthor {
    /// Parse `Name <email>`. Control characters, angle brackets in the name, spaces or a
    /// second `@` in the email, and trailing text after `>` are refused.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        if raw.chars().any(char::is_control) {
            return Err("must not contain control characters".into());
        }
        let shape = "expected `Name <email>`";
        let body = raw.strip_suffix('>').ok_or(shape)?;
        let (name, email) = body.split_once('<').ok_or(shape)?;
        let name = name.trim();
        if name.is_empty() || name.contains('>') {
            return Err(shape.into());
        }
        let mut parts = email.split('@');
        let valid = matches!(
            (parts.next(), parts.next(), parts.next()),
            (Some(l), Some(d), None) if !l.is_empty() && !d.is_empty()
        ) && !email.contains(['<', '>'])
            && !email.contains(char::is_whitespace);
        if !valid {
            return Err("email must be `local@domain` with no spaces or brackets".into());
        }
        Ok(Self {
            name: name.to_owned(),
            email: email.to_owned(),
        })
    }

    /// chela#210/#280: `harden_env!` hides `~/.gitconfig`, so git would invent `user@hostname`.
    /// Set only the author, and add `user.useConfigOnly=true` so a missing committer identity
    /// is refused instead. Shared by the bash tool and the verify commands. Runs before any
    /// caller `extra_env`, which wins. An inherited `GIT_CONFIG_COUNT` above
    /// [`MAX_INHERITED_GIT_CONFIG`], or an unparseable one, is not trusted: the block is
    /// rebuilt from index 0 so the guard is applied exactly once.
    pub fn apply_to(&self, command: &mut std::process::Command) {
        command
            .env("GIT_AUTHOR_NAME", &self.name)
            .env("GIT_AUTHOR_EMAIL", &self.email);
        let effective = |command: &std::process::Command, key: &str| -> Option<String> {
            match command.get_envs().find(|(name, _)| *name == key) {
                Some((_, value)) => value.map(|v| v.to_string_lossy().into_owned()),
                None => std::env::var(key).ok(),
            }
        };
        let count = effective(command, "GIT_CONFIG_COUNT")
            .and_then(|raw| raw.parse::<usize>().ok())
            .filter(|count| *count <= MAX_INHERITED_GIT_CONFIG)
            .unwrap_or(0);
        let existing = (0..count).find(|index| {
            effective(command, &format!("GIT_CONFIG_KEY_{index}")).as_deref()
                == Some(USE_CONFIG_ONLY)
        });
        let index = existing.unwrap_or(count);
        command
            .env(format!("GIT_CONFIG_KEY_{index}"), USE_CONFIG_ONLY)
            .env(format!("GIT_CONFIG_VALUE_{index}"), "true")
            .env(
                "GIT_CONFIG_COUNT",
                (index + usize::from(existing.is_none())).to_string(),
            );
    }
}

/// The git config key `apply_to` sets so a missing committer identity is refused.
pub const USE_CONFIG_ONLY: &str = "user.useConfigOnly";
/// Largest inherited `GIT_CONFIG_COUNT` worth scanning (see [`GitAuthor::apply_to`]).
const MAX_INHERITED_GIT_CONFIG: usize = 1024;

/// Operator-only GitHub access settings for filesystem-confined Bash.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxGh {
    pub enabled: Option<bool>,
    pub token_file: Option<String>,
}

impl SandboxGh {
    pub fn resolve(self, config: &Self) -> Result<Self, &'static str> {
        let settings = Self {
            enabled: self.enabled.or(config.enabled),
            token_file: self.token_file.or_else(|| config.token_file.clone()),
        };
        settings.validate()?;
        Ok(settings)
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.enabled == Some(false) && self.token_file.is_some() {
            return Err("sandbox.gh: false / --no-gh conflicts with sandbox.gh_token_file / --gh-token-file");
        }
        Ok(())
    }

    #[must_use]
    pub fn flags(&self) -> Vec<String> {
        if self.enabled == Some(false) {
            return vec!["--no-gh".into()];
        }
        self.token_file.as_ref().map_or_else(Vec::new, |path| {
            vec!["--gh-token-file".into(), path.clone()]
        })
    }
}

/// chela#899 3b.3b: the one tmux socket bound into filesystem-confined Bash.
///
/// `None` is the default (off). Unlike [`SandboxGh`] there is no off-switch to
/// conflict with: the flag simply overrides the config value, and the grant is
/// bound only for a call that is actually confined. The filesystem checks
/// (absolute, exists, unix socket, not a symlink, not this agent's own server)
/// live in `chela_tools::sandbox::validate_tmux_socket`, because they need the
/// host's `stat`/`unix` types and are re-run at launch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxTmux {
    pub socket: Option<String>,
}

impl SandboxTmux {
    pub fn resolve(self, config: &Self) -> Result<Self, &'static str> {
        Ok(Self {
            socket: self.socket.or_else(|| config.socket.clone()),
        })
    }

    /// The flag wins over config; an empty value is refused rather than silently
    /// disabling the grant the operator asked for.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.socket.as_deref().is_some_and(str::is_empty) {
            return Err("sandbox.tmux / --allow-tmux: socket path must not be empty");
        }
        Ok(())
    }

    #[must_use]
    pub fn flags(&self) -> Vec<String> {
        self.socket
            .as_ref()
            .map_or_else(Vec::new, |path| vec!["--allow-tmux".into(), path.clone()])
    }
}

/// Controls which global instruction layers are read in Full scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstructionsConfig {
    pub load_claude: bool,
    pub load_codex: bool,
    pub load_chela: bool,
}

impl Default for InstructionsConfig {
    fn default() -> Self {
        Self {
            load_claude: true,
            load_codex: true,
            load_chela: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ChelaConfig {
    instructions: InstructionsConfig,
    sandbox_preset: Option<SandboxPreset>,
    sandbox_gh: SandboxGh,
    sandbox_tmux: SandboxTmux,
    git_author: Option<GitAuthor>,
    home: PathBuf,
    model: String,
    model_source: ModelSource,
    loop_config: LoopConfig,
    oauth: Option<OAuthConfig>,
    mcp_servers: HashMap<String, McpServerEntry>,
    /// chela#45: skill names switched off by `chela skills disable` (global, by name).
    disabled_skills: BTreeSet<String>,
    /// chela#290: operator-only carve-out letting `http_fetch` reach
    /// private/loopback addresses. Never exposed as a tool argument — the model
    /// cannot vote itself past the SSRF policy. Defaults to `false`.
    allow_private_fetch: bool,
    /// chela#567 / chela#759: opt-in display switches (`milestones`, `agent_progress`), off by default.
    milestones: bool,
    agent_progress: bool,
    hooks: serde_json::Value,
    verify: VerifyConfig,
    /// chela#286: budget cap (output tokens). `None` = no cap.
    budget_max_output_tokens: Option<u64>,
    paid_budget: PaidBudgetConfig,
    paid_budget_host_home: Option<PathBuf>,
    /// chela#286: 3-tier tool classification. Maps tool names to tiers.
    tool_tiers: std::collections::HashMap<String, chela_policy::ToolTier>,
    /// chela#286: default tier for tools not listed in tool_tiers.
    default_tier: chela_policy::ToolTier,
    /// chela#288: memory recall/learn configuration.
    memory: MemoryConfig,
    ledger_digest: LedgerDigestMode,
    ledger_watch: LedgerWatchMode,
    /// chela#43 P3-a2b-2 (D-a): the share of the parent's remaining task allowance carved
    /// for a child (`subagent_budget_share`, default 0.25; at most 1, and zero or below is a
    /// config error).
    subagent_budget_share: f64,
}

/// chela#43 P6-b/P6-c: what the task ledger's digest does. `Off` reads nothing. `Shadow` adds
/// the digest to the compaction hook payloads and notices only. `On` does everything `Shadow`
/// does and also appends the framed, capped digest block to the model request tail (data, not
/// instructions).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LedgerDigestMode {
    #[default]
    Off,
    Shadow,
    On,
}

impl LedgerDigestMode {
    fn parse(raw: &str, key: &'static str) -> Result<Self, ConfigError> {
        match raw.trim() {
            "off" => Ok(Self::Off),
            "shadow" => Ok(Self::Shadow),
            "on" => Ok(Self::On),
            _ => Err(ConfigError::Field {
                key,
                message: "expected \"off\", \"shadow\" or \"on\"".to_string(),
            }),
        }
    }
}

/// chela#43 P6-d d2: whether a `--proactive` session runs the ledger watch thread (expired
/// lease sweeps on the wake hub). Off by default; hermetic runs force it off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LedgerWatchMode {
    #[default]
    Off,
    On,
}

impl LedgerWatchMode {
    fn parse(raw: &str, key: &'static str) -> Result<Self, ConfigError> {
        match raw.trim() {
            "off" => Ok(Self::Off),
            "on" => Ok(Self::On),
            _ => Err(ConfigError::Field {
                key,
                message: "expected \"off\" or \"on\"".to_string(),
            }),
        }
    }
}

/// Raw MCP server config entry as parsed from `config.json`.
///
/// Converted to `chela_rpc::McpServerConfig` at startup in the binary crate.
/// Lives here (not in chela-rpc) to avoid a kernel→rpc dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServerEntry {
    /// Stdio transport: command to spawn. `None` when `url` is set (chela#516).
    pub command: Option<String>,
    /// Streamable HTTP transport: server endpoint URL (chela#516).
    /// Exactly one of `url` / `command` must be set.
    pub url: Option<String>,
    /// Bearer token for HTTP transport authentication. Sent as
    /// `Authorization: Bearer <token>` on every request.
    pub auth_token: Option<String>,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub cwd: Option<String>,
    pub timeout_secs: Option<u64>,
    /// chela#578: when false AND not in `--mcp` list, server is not connected.
    pub autoload: bool,
    /// chela#157 item 248: a supervised child (sub-agent, ledger, orchestrate or supervise
    /// worker) starts this server and is offered its tools only when true. Default false.
    pub allow_in_children: bool,
}

/// chela#288: per-server memory configuration — tool names and argument templates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryServerConfig {
    pub server: String,
    pub recall_tool: String,
    pub recall_args: serde_json::Value,
    pub learn_tool: String,
    pub learn_args: serde_json::Value,
}

/// chela#288: kernel-internal memory recall/learn configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryConfig {
    pub servers: Vec<MemoryServerConfig>,
    pub recall_enabled: bool,
    pub learn_enabled: bool,
    pub recall_max_chars: usize,
    pub recall_timeout_secs: u64,
    pub learn_timeout_secs: u64,
}

/// Configuration only; E1b attaches the ledger to provider transports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaidBudgetConfig {
    pub period_cap_micros: Option<i64>,
    pub task_cap_micros: Option<i64>,
    pub warn_percent: Vec<u8>,
    pub mode: chela_context::paid_budget::BudgetMode,
}

impl Default for PaidBudgetConfig {
    fn default() -> Self {
        Self {
            period_cap_micros: None,
            task_cap_micros: None,
            warn_percent: vec![50, 80, 95],
            mode: Default::default(),
        }
    }
}

const PAID_BUDGET_KEYS: [(&str, &str); 5] = [
    (
        "paid_budget_usd_per_period",
        "CHELA_PAID_BUDGET_USD_PER_PERIOD",
    ),
    ("task_budget_usd", "CHELA_TASK_BUDGET_USD"),
    ("paid_budget_period", "CHELA_PAID_BUDGET_PERIOD"),
    ("paid_budget_warn_percent", "CHELA_PAID_BUDGET_WARN_PERCENT"),
    ("paid_budget_mode", "CHELA_PAID_BUDGET_MODE"),
];

/// HOME must be set to an absolute path; chela does not fall back to the passwd entry.
fn home_env() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
}

impl PaidBudgetConfig {
    fn apply(&mut self, index: usize, key: &'static str, value: &Value) -> Result<(), ConfigError> {
        let invalid = |message: &str| ConfigError::Field {
            key,
            message: message.into(),
        };
        match index {
            0 | 1 => {
                let cap = value
                    .as_f64()
                    .and_then(|usd| chela_context::paid_budget::cap_micros(usd).ok())
                    .ok_or_else(|| invalid("expected a nonnegative USD amount in range"))?;
                if index == 0 {
                    self.period_cap_micros = Some(cap);
                } else {
                    self.task_cap_micros = Some(cap);
                }
            }
            2 if value.as_str() == Some("month") => (),
            2 => return Err(invalid("expected month (Asia/Bangkok)")),
            4 => {
                use chela_context::paid_budget::BudgetMode;
                self.mode = match value.as_str() {
                    Some("enforce") => BudgetMode::Enforce,
                    Some("warn") => BudgetMode::Warn,
                    _ => return Err(invalid("expected enforce or warn")),
                };
            }
            _ => {
                let mut percentages: Vec<_> = value
                    .as_array()
                    .and_then(|values| {
                        values
                            .iter()
                            .map(|value| {
                                value
                                    .as_u64()
                                    .filter(|n| (1..=100).contains(n))
                                    .map(|n| n as u8)
                            })
                            .collect()
                    })
                    .filter(|percentages: &Vec<_>| !percentages.is_empty())
                    .ok_or_else(|| {
                        invalid("expected a non-empty array of integer percentages from 1 to 100")
                    })?;
                percentages.sort_unstable();
                percentages.dedup();
                self.warn_percent = percentages;
            }
        }
        Ok(())
    }
}

/// Resolve paid-budget policy from the same host home used for the ledger.
/// The profile and environment have already been combined without raising the cap.
fn apply_host_paid_budget(
    config: &mut PaidBudgetConfig,
    host_home: &Path,
) -> Result<(), ConfigError> {
    let path = host_home.join(".chela/config.toml");
    let error = |message: String| ConfigError::Parse {
        path: path.clone(),
        message,
    };
    let contents = match std::fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::symlink_metadata(&path).is_ok() {
                return Err(error(
                    "host paid-budget policy is a dangling symlink".into(),
                ));
            }
            return Ok(());
        }
        Err(err) => {
            return Err(error(format!(
                "could not read host paid-budget policy: {err}"
            )))
        }
    };
    let document: toml::Table = toml::from_str(&contents).map_err(|err| {
        let message = err.message();
        if let Some(span) = err.span() {
            let prefix = &contents.as_bytes()[..span.start.min(contents.len())];
            let line = prefix.split(|&byte| byte == b'\n').count();
            let column = prefix
                .rsplit(|&byte| byte == b'\n')
                .next()
                .map_or(1, |tail| String::from_utf8_lossy(tail).chars().count() + 1);
            error(format!("line {line}, column {column}: {message}"))
        } else {
            error(message.to_owned())
        }
    })?;
    if let Some(key) = document.keys().find(|key| key.as_str() != "paid_budget") {
        return Err(error(format!(
            "unknown top-level key {key:?}; expected paid_budget"
        )));
    }
    let Some(policy) = document.get("paid_budget") else {
        return Ok(());
    };
    let policy = policy
        .as_table()
        .ok_or_else(|| error("paid_budget must be a table".into()))?;
    let mut host = PaidBudgetConfig::default();
    let allowed = [0, 3, 4];
    for (key, value) in policy {
        let Some(index) = allowed
            .into_iter()
            .find(|&index| PAID_BUDGET_KEYS[index].0 == key)
        else {
            return Err(error(format!("unknown key {key:?} in [paid_budget]")));
        };
        let key = PAID_BUDGET_KEYS[index].0;
        let value = value
            .clone()
            .try_into()
            .map_err(|err| error(format!("{key}: {err}")))?;
        host.apply(index, key, &value)
            .map_err(|err| error(err.to_string()))?;
    }
    if host.period_cap_micros.is_some() || policy.contains_key(PAID_BUDGET_KEYS[4].0) {
        if config.mode != host.mode {
            load_warning("[chela] paid_budget_mode overridden by host policy".into());
        }
        config.mode = host.mode;
    }
    if let Some(cap) = host.period_cap_micros {
        if config.period_cap_micros.is_some_and(|local| local > cap) {
            load_warning("[chela] paid budget override above host cap ignored".into());
        }
        config.period_cap_micros =
            Some(config.period_cap_micros.map_or(cap, |local| local.min(cap)));
        config.warn_percent = host.warn_percent;
    } else if policy.contains_key(PAID_BUDGET_KEYS[3].0) {
        config.warn_percent = host.warn_percent;
    }
    Ok(())
}

/// A validated named worker. This file format currently admits only `exec-claude`.
#[derive(Debug)]
pub struct NamedWorker {
    pub bin: PathBuf,
    pub model: Option<String>,
}

pub type Workers = HashMap<String, NamedWorker>;

/// Canonical path of an operator-named worker binary, after the catalog trust rule: a regular
/// executable file; the binary and its parent owned by the current uid or
/// root and not group- or world-writable; every further ancestor up to `/` likewise (sticky exempt). Used for catalog `bin` and `--claude-bin`; `what` labels
/// the messages and the test seam (`what`, and `what` + " directory" for the parent).
pub fn trusted_worker_bin(bin: &Path, what: &str) -> Result<PathBuf, String> {
    let bin = bin
        .canonicalize()
        .map_err(|_| format!("cannot canonicalize {what}"))?;
    let meta = bin
        .metadata()
        .map_err(|_| format!("cannot inspect {what}"))?;
    if !meta.is_file() {
        return Err(format!("{what} must be a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o111 == 0 {
            return Err(format!("{what} must be executable"));
        }
        let parent = bin
            .parent()
            .ok_or_else(|| format!("{what} has no parent directory"))?
            .metadata()
            .map_err(|_| format!("cannot inspect {what} directory"))?;
        for (meta, what) in [
            (&meta, what.to_owned()),
            (&parent, format!("{what} directory")),
        ] {
            if meta.uid() != 0 && !owned_by_user(meta.uid(), &what) {
                return Err(format!("{what} must be owned by the current uid or root"));
            }
            if meta.mode() & 0o022 != 0 {
                return Err(format!("{what} must not be group- or world-writable"));
            }
        }
        // #318: every further ancestor up to `/` of the canonical path is owned by the current
        // uid or root and not group- or world-writable unless sticky; unreadable fails closed.
        for ancestor in bin.ancestors().skip(2) {
            let label = format!("{what} ancestor");
            let shown = shown_config_path(ancestor);
            let meta = ancestor
                .metadata()
                .map_err(|_| format!("cannot inspect {label} {shown}"))?;
            if meta.uid() != 0 && !owned_by_user(meta.uid(), &label) {
                return Err(format!(
                    "{label} {shown} must be owned by the current uid or root"
                ));
            }
            if meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0 {
                return Err(format!(
                    "{label} {shown} must not be group- or world-writable"
                ));
            }
        }
    }
    Ok(bin)
}

/// Load the worker catalog from the same absolute `$HOME` as host paid-budget policy.
pub fn load_host_workers() -> Result<Workers, ConfigError> {
    let home = home_env().ok_or_else(|| ConfigError::Field {
        key: "HOME",
        message: "HOME must be set to an absolute path for workers.toml".into(),
    })?;
    load_workers(&home)
}

const REGULAR: &str = "workers.toml must be a regular file (no symlink, directory or special file)";

#[cfg(test)]
thread_local! {
    static TEST_FOREIGN_OWNER: std::cell::Cell<&'static str> = const { std::cell::Cell::new("") };
}

/// Whether `uid` is the current uid; the test seam fails one labelled check at a time.
#[cfg(unix)]
#[cfg_attr(not(test), allow(unused_variables))] // `what` only labels the test seam
fn owned_by_user(uid: u32, what: &str) -> bool {
    #[cfg(test)]
    if TEST_FOREIGN_OWNER.with(|f| f.get() == what) {
        return false;
    }
    // SAFETY: getuid has no arguments or memory preconditions.
    uid == unsafe { libc::getuid() }
}

/// Owner (current uid) and mode (no group/world write) check for `.chela` and `workers.toml`.
#[cfg(unix)]
fn trusted(meta: &std::fs::Metadata, what: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    if !owned_by_user(meta.uid(), what) {
        return Err(format!("{what} must be owned by the current uid"));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(format!("{what} must not be group- or world-writable"));
    }
    Ok(())
}

/// Open `$HOME/.chela/workers.toml` through a handle on a trusted `.chela` directory.
#[cfg(unix)]
fn open_catalog(host_home: &Path) -> Result<Option<std::fs::File>, String> {
    use std::io::ErrorKind;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let dir_path = host_home.join(".chela");
    let dir = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&dir_path)
    {
        Ok(dir) => dir,
        // A dangling symlink is not an absent directory.
        Err(e)
            if e.kind() == ErrorKind::NotFound && std::fs::symlink_metadata(&dir_path).is_err() =>
        {
            return Ok(None);
        }
        Err(e)
            if e.kind() == ErrorKind::NotFound
                || matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) =>
        {
            return Err(".chela must be a real directory, not a symlink".into());
        }
        Err(_) => return Err("cannot open .chela".into()),
    };
    trusted(
        &dir.metadata()
            .map_err(|_| "cannot inspect .chela".to_string())?,
        ".chela",
    )?;
    // SAFETY: a live directory fd and a NUL-terminated name.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c"workers.toml".as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOENT) => Ok(None),
            Some(libc::ELOOP) => Err(REGULAR.into()),
            _ => Err("cannot open workers.toml".into()),
        };
    }
    // SAFETY: a fresh descriptor from a successful openat, owned from here.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let meta = file
        .metadata()
        .map_err(|_| "cannot inspect opened workers.toml".to_string())?;
    if !meta.is_file() {
        return Err(REGULAR.into());
    }
    trusted(&meta, "workers.toml")?;
    Ok(Some(file))
}

#[cfg(not(unix))]
fn open_catalog(_: &Path) -> Result<Option<std::fs::File>, String> {
    Err("workers.toml requires a unix host".into())
}

/// Read the operator's `$HOME/.chela/workers.toml`. A missing file is an empty catalog.
pub fn load_workers(host_home: &Path) -> Result<Workers, ConfigError> {
    use std::io::Read;
    let path = host_home.join(".chela/workers.toml");
    let error = |message: String| ConfigError::Parse {
        path: path.clone(),
        message,
    };
    let Some(mut file) = open_catalog(host_home).map_err(error)? else {
        return Ok(Workers::new());
    };
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .map_err(|_| error("cannot read workers.toml as UTF-8".into()))?;
    let document: HashMap<String, toml::Spanned<toml::Value>> =
        toml::from_str(&contents).map_err(|err| {
            // TOML error text may quote input values; only report the location.
            let start = err.span().map_or(0, |span| span.start.min(contents.len()));
            let prefix = &contents.as_bytes()[..start];
            let line = prefix.split(|&b| b == b'\n').count();
            let column = prefix
                .rsplit(|&b| b == b'\n')
                .next()
                .map_or(1, |tail| String::from_utf8_lossy(tail).chars().count() + 1);
            error(format!("line {line}, column {column}: invalid TOML"))
        })?;
    if document.keys().any(|key| key.as_str() != "worker") {
        return Err(error("unknown top-level key; expected [[worker]]".into()));
    }
    let mut workers = Workers::new();
    let Some(entries) = document.get("worker") else {
        return Ok(workers);
    };
    // An inline array also deserializes as an array; its source span starts with a single '['.
    let entries = entries
        .get_ref()
        .as_array()
        .filter(|_| {
            contents
                .as_bytes()
                .get(entries.span())
                .is_some_and(|span| span.starts_with(b"[["))
        })
        .ok_or_else(|| error("expected [[worker]] tables".into()))?;
    for entry in entries {
        let entry = entry
            .as_table()
            .ok_or_else(|| error("expected a [[worker]] table".into()))?;
        if entry
            .keys()
            .any(|key| !matches!(key.as_str(), "name" | "kind" | "bin" | "model"))
        {
            return Err(error("unknown worker key".into()));
        }
        let required = |key: &str| {
            entry
                .get(key)
                .and_then(toml::Value::as_str)
                .ok_or_else(|| error(format!("worker {key} must be a string")))
        };
        let name = required("name")?;
        let lower_or_digit = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if name.len() > 32
            || !name.bytes().next().is_some_and(lower_or_digit)
            || !name.bytes().all(|b| lower_or_digit(b) || b == b'-')
        {
            return Err(error("invalid worker name".into()));
        }
        if matches!(name, "in-process" | "exec-claude") {
            return Err(error("reserved worker name".into()));
        }
        if workers.contains_key(name) {
            return Err(error("duplicate worker name".into()));
        }
        if required("kind")? != "exec-claude" {
            return Err(error("unsupported kind".into()));
        }
        let bin = Path::new(required("bin")?);
        if !bin.is_absolute() {
            return Err(error("worker bin must be absolute".into()));
        }
        let bin = trusted_worker_bin(bin, "worker bin").map_err(error)?;
        let model = if entry.contains_key("model") {
            let model = required("model")?;
            // Mirror capability::validate_foreign_model; render_foreign still rechecks at dispatch.
            if model.is_empty()
                || model.len() > 64
                || model.starts_with('-')
                || !model
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
            {
                return Err(error("invalid worker model".into()));
            }
            Some(model.to_owned())
        } else {
            None
        };
        workers.insert(name.to_owned(), NamedWorker { bin, model });
    }
    Ok(workers)
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            recall_enabled: true,
            learn_enabled: false,
            recall_max_chars: 2048,
            recall_timeout_secs: 8,
            learn_timeout_secs: 5,
        }
    }
}

thread_local! {
    /// `Some` only while [`ChelaConfig::load_deferred`] runs: load warnings are kept, not printed.
    static DEFERRED_WARNINGS: std::cell::RefCell<Option<Vec<String>>> =
        const { std::cell::RefCell::new(None) };
}

/// One load-time warning: printed now, or kept for a `load_deferred` caller.
fn load_warning(message: String) {
    if let Some(message) = DEFERRED_WARNINGS.with_borrow_mut(|kept| match kept {
        Some(list) => {
            list.push(message);
            None
        }
        None => Some(message),
    }) {
        chela_transport::feprintln!("{message}");
    }
}

impl ChelaConfig {
    /// Defaults rooted at an explicit home. No file read, no env read.
    #[must_use]
    pub fn defaults_in(home: impl Into<PathBuf>) -> Self {
        Self {
            home: home.into(),
            sandbox_preset: None,
            sandbox_gh: SandboxGh::default(),
            sandbox_tmux: SandboxTmux::default(),
            git_author: None,
            model: DEFAULT_MODEL.to_string(),
            model_source: ModelSource::Default,
            loop_config: LoopConfig::default(),
            oauth: None,
            mcp_servers: HashMap::new(),
            disabled_skills: BTreeSet::new(),
            allow_private_fetch: false,
            milestones: false,
            agent_progress: false,
            instructions: InstructionsConfig::default(),
            hooks: serde_json::Value::Null,
            verify: VerifyConfig::default(),
            budget_max_output_tokens: None,
            paid_budget: PaidBudgetConfig::default(),
            paid_budget_host_home: None,
            tool_tiers: std::collections::HashMap::new(),
            default_tier: chela_policy::ToolTier::AutoAllow,
            memory: MemoryConfig::default(),
            ledger_digest: LedgerDigestMode::Off,
            ledger_watch: LedgerWatchMode::Off,
            subagent_budget_share: crate::capability::DEFAULT_SUBAGENT_BUDGET_SHARE,
        }
    }

    /// Defaults rooted at [`default_home`].
    ///
    /// # Errors
    /// Returns [`ConfigError::Field`] if neither `$CHELA_HOME` nor `$HOME` is set —
    /// see [`default_home`] for why that is refused rather than guessed.
    pub fn defaults() -> Result<Self, ConfigError> {
        Ok(Self::defaults_in(default_home()?))
    }

    /// Load defaults, then `$CHELA_HOME/config.json`, then env overrides.
    ///
    /// A missing config file is not an error; an unreadable or malformed one is
    /// — a silently ignored config is a config that lies about what ran.
    ///
    /// HOME must be set to an absolute path; chela does not fall back to the passwd entry.
    /// Host paid-budget policy and ledger live under `$HOME/.chela`.
    ///
    /// # Errors
    /// Returns [`ConfigError`] if the home directory cannot be determined, if the
    /// config file exists but cannot be read or parsed, or if a recognised field
    /// or env var holds an unusable value.
    pub fn load() -> Result<Self, ConfigError> {
        let home = home_env().ok_or_else(|| ConfigError::Field {
            key: "HOME",
            message: "HOME must be set to an absolute path; chela does not fall back to the passwd entry (host paid-budget policy and ledger live under $HOME/.chela)".into(),
        })?;
        Self::load_from(Self::defaults()?, home)
    }

    fn load_from(mut config: Self, host_home: PathBuf) -> Result<Self, ConfigError> {
        let path = config.home.join("config.json");
        match std::fs::read_to_string(&path) {
            Ok(contents) if contents.trim().is_empty() => {}
            Ok(contents) => {
                let value = serde_json::from_str::<Value>(&contents).map_err(|error| {
                    ConfigError::Parse {
                        path: path.clone(),
                        message: error.to_string(),
                    }
                })?;
                config.apply_file(&value, &path)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(ConfigError::Io(error)),
        }
        config.apply_env()?;
        apply_host_paid_budget(&mut config.paid_budget, &host_home)?;
        config.paid_budget_host_home = Some(host_home);
        Ok(config)
    }

    /// [`Self::load`] with its load-time warnings returned instead of printed, for a caller that
    /// may still refuse (a refusal prints only its fixed line). Warnings collected before an
    /// error are returned with it.
    pub fn load_deferred() -> (Result<Self, ConfigError>, Vec<String>) {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                DEFERRED_WARNINGS.with_borrow_mut(|kept| *kept = None);
            }
        }
        DEFERRED_WARNINGS.with_borrow_mut(|kept| *kept = Some(Vec::new()));
        let _reset = Reset;
        let result = Self::load();
        (
            result,
            DEFERRED_WARNINGS
                .with_borrow_mut(Option::take)
                .unwrap_or_default(),
        )
    }

    /// Apply one parsed `config.json`-shaped value on top of `self`. Public
    /// so other crates can build a [`ChelaConfig`] with specific overrides
    /// in tests (chela#882 PR-C C4/C5), the same way a real `config.json`
    /// would set them — rather than adding a second, parallel setter API.
    ///
    /// # Errors
    /// Returns [`ConfigError::Field`] if `value` is not a JSON object, or if
    /// any field fails its own validation.
    pub fn apply_file(&mut self, value: &Value, path: &Path) -> Result<(), ConfigError> {
        let object = value.as_object().ok_or_else(|| ConfigError::Parse {
            path: path.to_path_buf(),
            message: "config root must be a JSON object".to_string(),
        })?;

        if let Some(model) = object.get("model") {
            self.model = model
                .as_str()
                .ok_or_else(|| ConfigError::Field {
                    key: "model",
                    message: "expected a string".to_string(),
                })?
                .to_string();
            self.model_source = ModelSource::File;
        }
        if let Some(max_iterations) = object.get("max_iterations") {
            self.loop_config.max_iterations = positive_usize(
                json_u64(max_iterations, "max_iterations")?,
                "max_iterations",
            )?;
        }
        if let Some(max_output_tokens) = object.get("max_output_tokens") {
            self.loop_config.max_output_tokens = positive_u32(
                json_u64(max_output_tokens, "max_output_tokens")?,
                "max_output_tokens",
            )?;
        }
        if let Some(max_retries) = object.get("max_retries") {
            let v = json_u64(max_retries, "max_retries")?;
            if v > 10 {
                return Err(ConfigError::Field {
                    key: "max_retries",
                    message: format!("{v} exceeds maximum (10)"),
                });
            }
            self.loop_config.max_retries = v as u32;
        }
        if let Some(backoff) = object.get("retry_backoff_base_secs") {
            let v = backoff
                .as_f64()
                .or_else(|| backoff.as_u64().map(|v| v as f64))
                .ok_or_else(|| ConfigError::Field {
                    key: "retry_backoff_base_secs",
                    message: "expected a number".to_string(),
                })?;
            if v <= 0.0 || !v.is_finite() {
                return Err(ConfigError::Field {
                    key: "retry_backoff_base_secs",
                    message: "must be a positive finite number".to_string(),
                });
            }
            self.loop_config.retry_backoff_base_secs = v;
        }
        if let Some(v) = object.get("rate_limit_max_retries") {
            self.loop_config.rate_limit_max_retries =
                ranged_u64(v, "rate_limit_max_retries", 0, 20)? as u32;
        }
        if let Some(v) = object.get("rate_limit_backoff_min_secs") {
            self.loop_config.rate_limit_backoff_min_secs =
                ranged_u64(v, "rate_limit_backoff_min_secs", 1, 600)?;
        }
        if let Some(v) = object.get("rate_limit_backoff_max_secs") {
            self.loop_config.rate_limit_backoff_max_secs =
                ranged_u64(v, "rate_limit_backoff_max_secs", 1, 600)?;
        }
        // chela#882 PR-C: runs after both keys above parse, so key order in
        // the JSON object never matters — it checks the effective values,
        // whichever of the two (or neither) this file actually set.
        if self.loop_config.rate_limit_backoff_max_secs
            < self.loop_config.rate_limit_backoff_min_secs
        {
            return Err(ConfigError::Field {
                key: "rate_limit_backoff_max_secs",
                message: format!(
                    "rate_limit_backoff_max_secs ({max}) must be >= rate_limit_backoff_min_secs ({min})",
                    max = self.loop_config.rate_limit_backoff_max_secs,
                    min = self.loop_config.rate_limit_backoff_min_secs,
                ),
            });
        }
        if let Some(v) = object.get("retry_after_max_secs") {
            self.loop_config.retry_after_max_secs = ranged_u64(v, "retry_after_max_secs", 1, 600)?;
        }
        if let Some(v) = object.get("provider_concurrency") {
            self.loop_config.provider_concurrency =
                ranged_u64(v, "provider_concurrency", 1, 64)? as u32;
        }
        if let Some(v) = object.get("provider_call_budget_secs") {
            self.loop_config.provider_call_budget_secs =
                ranged_u64(v, "provider_call_budget_secs", 1, 100)?;
        }
        if let Some(oauth) = object.get("oauth") {
            self.oauth = Some(parse_oauth(oauth)?);
        }
        if let Some(mcp) = object.get("mcp_servers") {
            self.mcp_servers = parse_mcp_servers(mcp)?;
        }
        if let Some(names) = object.get("disabled_skills") {
            self.disabled_skills = parse_disabled_skills(names)?;
        }
        if let Some(allow) = object.get("allow_private_fetch") {
            self.allow_private_fetch = allow.as_bool().ok_or_else(|| ConfigError::Field {
                key: "allow_private_fetch",
                message: "expected a boolean".to_string(),
            })?;
        }
        for (key, slot) in [
            ("milestones", &mut self.milestones),
            ("agent_progress", &mut self.agent_progress),
        ] {
            if let Some(value) = object.get(key) {
                *slot = value.as_bool().ok_or_else(|| ConfigError::Field {
                    key,
                    message: "expected a boolean".to_string(),
                })?;
            }
        }
        if let Some(instructions) = object.get("instructions") {
            self.instructions = parse_instructions_config(instructions, self.instructions)?;
        }
        if let Some(hooks) = object.get("hooks") {
            self.hooks = hooks.clone();
        }
        if let Some(v) = object.get("ledger_digest") {
            let raw = v.as_str().ok_or_else(|| ConfigError::Field {
                key: "ledger_digest",
                message: "expected a string".to_string(),
            })?;
            // As in the env, an empty value means unset.
            if !raw.trim().is_empty() {
                self.ledger_digest = LedgerDigestMode::parse(raw, "ledger_digest")?;
            }
        }
        if let Some(v) = object.get("ledger_watch") {
            let raw = v.as_str().ok_or_else(|| ConfigError::Field {
                key: "ledger_watch",
                message: "expected a string".to_string(),
            })?;
            // As in the env, an empty value means unset.
            if !raw.trim().is_empty() {
                self.ledger_watch = LedgerWatchMode::parse(raw, "ledger_watch")?;
            }
        }
        if let Some(verify) = object.get("verify") {
            self.verify = parse_verify_config(verify)?;
        }
        for (index, (key, _)) in PAID_BUDGET_KEYS.into_iter().enumerate() {
            if let Some(value) = object.get(key) {
                self.paid_budget.apply(index, key, value)?;
            }
        }
        if let Some(share) = object.get("subagent_budget_share") {
            // chela#149 A2-B6: zero, negative, NaN or infinite is refused (fail closed: a
            // looser default never replaces what the operator wrote); above 1 clamps to 1.
            let raw = share
                .as_f64()
                .filter(|value| value.is_finite() && *value > 0.0)
                .ok_or_else(|| ConfigError::Field {
                    key: "subagent_budget_share",
                    message: "expected a number in (0, 1]".to_string(),
                })?;
            let share = raw.min(1.0);
            if share != raw {
                load_warning(format!(
                    "[chela] WARNING: subagent_budget_share {raw} clamped to {share} (allowed range (0, 1])"
                ));
            }
            self.subagent_budget_share = share;
        }
        if let Some(budget) = object.get("budget_max_output_tokens") {
            let raw = json_u64(budget, "budget_max_output_tokens")?;
            if raw == 0 {
                return Err(ConfigError::Field {
                    key: "budget_max_output_tokens",
                    message: "must be greater than zero (omit the field to disable budget cap)"
                        .to_string(),
                });
            }
            self.budget_max_output_tokens = Some(raw);
        }
        if let Some(sandbox) = object.get("sandbox") {
            if !sandbox.is_object() {
                return Err(ConfigError::Field {
                    key: "sandbox",
                    message: "must be an object".to_string(),
                });
            }
            let parsed: SandboxFileConfig =
                serde_json::from_value(sandbox.clone()).map_err(|e| ConfigError::Field {
                    key: "sandbox",
                    message: e.to_string(),
                })?;
            self.sandbox_preset = parsed.preset;
            self.sandbox_gh = SandboxGh {
                enabled: parsed.gh,
                token_file: parsed.gh_token_file,
            };
            self.sandbox_tmux = SandboxTmux {
                socket: parsed.tmux,
            };
        }
        if let Some(git) = object.get("git") {
            let field = |message: String| ConfigError::Field {
                key: "git",
                message,
            };
            if !git.is_object() {
                return Err(field("must be an object".into()));
            }
            let parsed: GitFileConfig =
                serde_json::from_value(git.clone()).map_err(|e| field(e.to_string()))?;
            self.git_author = parsed
                .author
                .map(|raw| GitAuthor::parse(&raw).map_err(|e| field(format!("author: {e}"))))
                .transpose()?;
        }
        if let Some(tiers) = object.get("tool_tiers") {
            let obj = tiers.as_object().ok_or(ConfigError::Field {
                key: "tool_tiers",
                message: "must be an object mapping tool names to tiers".to_string(),
            })?;
            for (tool, tier_val) in obj {
                let tier_str = tier_val.as_str().ok_or(ConfigError::Field {
                    key: "tool_tiers",
                    message: format!("tier for `{tool}` must be a string"),
                })?;
                let tier: chela_policy::ToolTier =
                    tier_str.parse().map_err(|()| ConfigError::Field {
                        key: "tool_tiers",
                        message: format!(
                            "unknown tier `{tier_str}` for tool `{tool}` — \
                             valid values: auto_allow, require_approval, forbidden"
                        ),
                    })?;
                self.tool_tiers.insert(tool.clone(), tier);
            }
        }
        if let Some(default) = object.get("default_tier") {
            let tier_str = default.as_str().ok_or(ConfigError::Field {
                key: "default_tier",
                message: "must be a string".to_string(),
            })?;
            self.default_tier = tier_str.parse().map_err(|()| ConfigError::Field {
                key: "default_tier",
                message: format!(
                    "unknown tier `{tier_str}` — \
                     valid values: auto_allow, require_approval, forbidden"
                ),
            })?;
        }
        if let Some(mem) = object.get("memory_servers") {
            self.memory.servers = parse_memory_servers(mem)?;
            if !self.memory.servers.is_empty() {
                self.memory.recall_enabled = true;
                // chela#560 (AC1): configuring servers implies the full memory
                // loop — learn too. An explicit `memory_learn` key below still
                // wins (parsed after this block), as does CHELA_MEMORY_LEARN
                // in apply_env, which runs after apply_file.
                self.memory.learn_enabled = true;
            }
        }
        if let Some(recall) = object.get("memory_recall") {
            self.memory.recall_enabled = recall.as_bool().ok_or_else(|| ConfigError::Field {
                key: "memory_recall",
                message: "expected a boolean".to_string(),
            })?;
        }
        if let Some(learn) = object.get("memory_learn") {
            self.memory.learn_enabled = learn.as_bool().ok_or_else(|| ConfigError::Field {
                key: "memory_learn",
                message: "expected a boolean".to_string(),
            })?;
        }
        if let Some(max) = object.get("recall_max_chars") {
            self.memory.recall_max_chars =
                positive_usize(json_u64(max, "recall_max_chars")?, "recall_max_chars")?;
        }
        Ok(())
    }

    fn apply_env(&mut self) -> Result<(), ConfigError> {
        if let Some(model) = non_empty_env(MODEL_ENV) {
            self.model = model;
            self.model_source = ModelSource::Env;
        }
        // Both integer env vars go through the SAME validators as the file path
        // (`positive_usize` / `positive_u32`). The two paths used to validate
        // independently and drifted: `CHELA_MAX_OUTPUT_TOKENS=0` was accepted while
        // `"max_output_tokens": 0` was rejected, and a zero reached every provider
        // request as `max_tokens: 0`. Funnelling both through one check per type makes
        // that class of drift structurally impossible, not just currently absent.
        if let Some(raw) = non_empty_env(MAX_ITERATIONS_ENV) {
            self.loop_config.max_iterations =
                positive_usize(env_u64(&raw, MAX_ITERATIONS_ENV)?, MAX_ITERATIONS_ENV)?;
        }
        if let Some(raw) = non_empty_env(MAX_OUTPUT_TOKENS_ENV) {
            self.loop_config.max_output_tokens =
                positive_u32(env_u64(&raw, MAX_OUTPUT_TOKENS_ENV)?, MAX_OUTPUT_TOKENS_ENV)?;
        }
        if let Some(raw) = non_empty_env(ALLOW_PRIVATE_FETCH_ENV) {
            // Cycle 2: a security-relevant knob fails LOUD on an unrecognized
            // value, same as the numeric env vars above — "yes"/"tru"/"TRUE "
            // silently meaning "off" is the exact trap this file's other
            // validators refuse.
            self.allow_private_fetch = match raw.as_str() {
                "1" | "true" | "TRUE" | "True" => true,
                "0" | "false" | "FALSE" | "False" => false,
                other => {
                    return Err(ConfigError::Field {
                        key: ALLOW_PRIVATE_FETCH_ENV,
                        message: format!(
                            "expected 1/true/0/false, got {other:?} — refusing to guess"
                        ),
                    });
                }
            };
        }
        for (key, slot) in [
            (MILESTONES_ENV, &mut self.milestones),
            (AGENT_PROGRESS_ENV, &mut self.agent_progress),
        ] {
            if let Some(raw) = non_empty_env(key) {
                *slot = match raw.as_str() {
                    "1" | "true" | "TRUE" | "True" => true,
                    "0" | "false" | "FALSE" | "False" => false,
                    other => {
                        return Err(ConfigError::Field {
                            key,
                            message: format!("expected 1/true/0/false, got {other:?}"),
                        })
                    }
                };
            }
        }
        if let Some(raw) = non_empty_env(VERIFY_BEFORE_DONE_ENV) {
            match raw.as_str() {
                "1" | "true" | "TRUE" | "True" => self.verify.verify_before_done = true,
                "0" | "false" | "FALSE" | "False" => self.verify.verify_before_done = false,
                other => {
                    return Err(ConfigError::Field {
                        key: VERIFY_BEFORE_DONE_ENV,
                        message: format!(
                            "expected 1/true/0/false, got {other:?} — refusing to guess"
                        ),
                    });
                }
            }
        }
        if let Some(raw) = non_empty_env(VERIFY_COMMANDS_ENV) {
            self.verify.verify_commands = raw
                .split(';')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(raw) = non_empty_env(TEST_AFTER_EDIT_ENV) {
            self.verify.test_after_edit = Some(raw);
        }
        if let Some(raw) = non_empty_env(MAX_VERIFY_ATTEMPTS_ENV) {
            let parsed = env_u64(&raw, MAX_VERIFY_ATTEMPTS_ENV)?;
            self.verify.max_verify_attempts =
                u32::try_from(parsed).map_err(|_| ConfigError::Field {
                    key: MAX_VERIFY_ATTEMPTS_ENV,
                    message: format!("{parsed} is out of range"),
                })?;
        }
        for (index, (_, key)) in PAID_BUDGET_KEYS.into_iter().enumerate() {
            let raw = match std::env::var(key) {
                Ok(raw) => raw,
                Err(std::env::VarError::NotPresent) => continue,
                Err(_) => {
                    return Err(ConfigError::Field {
                        key,
                        message: "expected UTF-8".into(),
                    })
                }
            };
            let value = if matches!(index, 2 | 4) {
                Value::String(raw.trim().into())
            } else {
                serde_json::from_str(&raw).map_err(|_| ConfigError::Field {
                    key,
                    message: "expected a JSON number or array".into(),
                })?
            };
            let profile_cap = self.paid_budget.period_cap_micros;
            self.paid_budget.apply(index, key, &value)?;
            if index == 0 {
                if let (Some(profile), Some(env)) =
                    (profile_cap, self.paid_budget.period_cap_micros)
                {
                    self.paid_budget.period_cap_micros = Some(profile.min(env));
                }
            }
        }
        if let Some(raw) = non_empty_env(BUDGET_MAX_OUTPUT_TOKENS_ENV) {
            let parsed = env_u64(&raw, BUDGET_MAX_OUTPUT_TOKENS_ENV)?;
            if parsed == 0 {
                return Err(ConfigError::Field {
                    key: BUDGET_MAX_OUTPUT_TOKENS_ENV,
                    message: "must be greater than zero (unset the variable to disable budget cap)"
                        .to_string(),
                });
            }
            self.budget_max_output_tokens = Some(parsed);
        }
        if let Some(raw) = non_empty_env(LEDGER_DIGEST_ENV) {
            self.ledger_digest = LedgerDigestMode::parse(&raw, LEDGER_DIGEST_ENV)?;
        }
        if let Some(raw) = non_empty_env(LEDGER_WATCH_ENV) {
            self.ledger_watch = LedgerWatchMode::parse(&raw, LEDGER_WATCH_ENV)?;
        }
        if let Some(raw) = non_empty_env(MEMORY_RECALL_ENV) {
            self.memory.recall_enabled = parse_bool_env(&raw, MEMORY_RECALL_ENV)?;
        }
        if let Some(raw) = non_empty_env(MEMORY_LEARN_ENV) {
            self.memory.learn_enabled = parse_bool_env(&raw, MEMORY_LEARN_ENV)?;
        }
        if let Some(raw) = non_empty_env(RECALL_MAX_CHARS_ENV) {
            self.memory.recall_max_chars =
                positive_usize(env_u64(&raw, RECALL_MAX_CHARS_ENV)?, RECALL_MAX_CHARS_ENV)?;
        }
        Ok(())
    }

    /// chela's own config/credential directory. Credentials never go to a
    /// shared global default — one store per `$CHELA_HOME` (design §"Security &
    /// credential handling": per-agent credential isolation from v0).
    #[must_use]
    pub fn home(&self) -> &PathBuf {
        &self.home
    }

    #[must_use]
    pub fn model_source(&self) -> ModelSource {
        self.model_source
    }

    #[must_use]
    pub fn model(&self) -> &str {
        &self.model
    }

    #[must_use]
    pub fn loop_config(&self) -> &LoopConfig {
        &self.loop_config
    }

    #[must_use]
    pub fn oauth(&self) -> Option<&OAuthConfig> {
        self.oauth.as_ref()
    }

    #[must_use]
    pub fn mcp_servers(&self) -> &HashMap<String, McpServerEntry> {
        &self.mcp_servers
    }

    /// chela#45: skill names the operator disabled; an older chela ignores the key.
    #[must_use]
    pub fn disabled_skills(&self) -> &BTreeSet<String> {
        &self.disabled_skills
    }

    #[must_use]
    pub fn sandbox_preset(&self) -> Option<SandboxPreset> {
        self.sandbox_preset
    }

    #[must_use]
    pub fn sandbox_gh(&self) -> &SandboxGh {
        &self.sandbox_gh
    }

    #[must_use]
    pub fn sandbox_tmux(&self) -> &SandboxTmux {
        &self.sandbox_tmux
    }

    /// chela#210: the configured commit author for bash children, if any.
    #[must_use]
    pub fn git_author(&self) -> Option<&GitAuthor> {
        self.git_author.as_ref()
    }

    /// chela#290: whether `http_fetch` may reach private/loopback addresses.
    /// Operator-controlled (config file or `CHELA_ALLOW_PRIVATE_FETCH`); there
    /// is deliberately no model-side flag.
    #[must_use]
    pub fn allow_private_fetch(&self) -> bool {
        self.allow_private_fetch
    }

    /// chela#567: the milestone row on the interactive status block.
    #[must_use]
    pub fn milestones(&self) -> bool {
        self.milestones
    }

    /// chela#759: live per-subagent rows and finish lines in the interactive pane.
    #[must_use]
    pub fn agent_progress(&self) -> bool {
        self.agent_progress
    }

    /// chela#43 P6-b: `ledger_digest` (`off` by default).
    #[must_use]
    pub fn ledger_digest(&self) -> LedgerDigestMode {
        self.ledger_digest
    }

    /// chela#43 P6-d d2: `ledger_watch` (`off` by default).
    #[must_use]
    pub fn ledger_watch(&self) -> LedgerWatchMode {
        self.ledger_watch
    }

    #[must_use]
    pub fn hooks(&self) -> &serde_json::Value {
        &self.hooks
    }

    #[must_use]
    pub fn instructions(&self) -> InstructionsConfig {
        self.instructions
    }

    #[must_use]
    pub fn verify_config(&self) -> &VerifyConfig {
        &self.verify
    }

    #[must_use]
    pub fn budget_max_output_tokens(&self) -> Option<u64> {
        self.budget_max_output_tokens
    }

    pub fn paid_budget(&self) -> &PaidBudgetConfig {
        &self.paid_budget
    }

    /// chela#43 P3-a2b-2 (D-a): the share of the parent's remaining task allowance a child is
    /// carved, clamped into (0, 1]; defaults to 0.25.
    #[must_use]
    pub fn subagent_budget_share(&self) -> f64 {
        self.subagent_budget_share
    }

    pub fn paid_budget_host_home(&self) -> Option<&Path> {
        self.paid_budget_host_home.as_deref()
    }

    pub fn paid_budget_ledger(
        &self,
    ) -> Result<Option<chela_context::paid_budget::BudgetLedger>, ConfigError> {
        let Some(cap) = self.paid_budget.period_cap_micros else {
            return Ok(None);
        };
        let home = self.paid_budget_host_home().ok_or_else(|| ConfigError::Field {
            key: "HOME",
            message: "paid call refused: paid budget requires an absolute host home from ChelaConfig::load()".into(),
        })?;
        Ok(Some(
            chela_context::paid_budget::BudgetLedger::new(home.join(".chela/budget.db"), cap)
                .with_policy(self.paid_budget.warn_percent.clone(), self.paid_budget.mode),
        ))
    }

    #[must_use]
    pub fn tool_tiers(&self) -> &std::collections::HashMap<String, chela_policy::ToolTier> {
        &self.tool_tiers
    }

    #[must_use]
    pub fn default_tier(&self) -> chela_policy::ToolTier {
        self.default_tier
    }

    #[must_use]
    pub fn memory(&self) -> &MemoryConfig {
        &self.memory
    }

    #[must_use]
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = model.into();
        self
    }

    #[must_use]
    pub fn with_oauth(mut self, oauth: OAuthConfig) -> Self {
        self.oauth = Some(oauth);
        self
    }
}

/// chela's config/credential home: `$CHELA_HOME`, else `~/.chela`.
///
/// # Errors
/// Returns [`ConfigError::Field`] when neither is set. This **fails closed** on
/// purpose: the earlier fallback to a relative `./.chela` put the credential store
/// inside whatever directory chela happened to be running in — which for a bench
/// task is the workspace the model can read and write. Upstream claw-code also
/// failed closed here (`io::Error` "HOME is not set"); refusing to run beats
/// quietly writing tokens somewhere the agent can read them.
///
/// A set but relative `$CHELA_HOME` is refused the same way (chela#157): it would
/// resolve against the cwd, so the credential store and every other path under the
/// chela home would land inside the workspace. The message does not echo the value.
pub fn default_home() -> Result<PathBuf, ConfigError> {
    let explicit =
        chela_transport::home::explicit_chela_home().map_err(|error| ConfigError::Field {
            key: CHELA_HOME_ENV,
            message: error.to_string(),
        })?;
    if let Some(explicit) = explicit {
        return Ok(explicit);
    }
    home_env()
        .map(|home| home.join(".chela"))
        .ok_or_else(|| ConfigError::Field {
            key: CHELA_HOME_ENV,
            message: "neither CHELA_HOME nor HOME is set; refusing to guess a \
                      credential directory (a relative path would sit inside the \
                      model-visible workspace)"
                .to_string(),
        })
}

/// `~/.chela/logs/events-{session}-{timestamp}-{pid}.jsonl` — `$CHELA_HOME` resolution
/// shared with [`default_home`]; `timestamp` is a compact UTC stamp, `pid` is
/// `std::process::id()` (chela#181, the CLI's optional `CHELA_EVENT_LOG` file-sink path).
///
/// The pid is load-bearing, not decorative: `timestamp` alone is only second-resolution, so
/// two runs of the same session started within the same second previously raced on the
/// IDENTICAL filename — `StreamEmitter::with_log_file` creates and truncates rather than
/// appending, so the second run silently clobbered the first run's log with no error either
/// side could see (review finding, chela#181 PR #184).
///
/// `session` is untrusted: it comes straight from the `CHELA_SESSION_NAME` env var at the
/// CLI layer (`chela/src/main.rs::build_emitter`), with no validation before it reaches here.
/// [`sanitize_session_name`] is applied before it is ever interpolated into a path, so a
/// caller-controlled `../../etc/cron.d/evil` (or an absolute path, or a bare `..`) cannot
/// walk `event_log_path`'s result out of `~/.chela/logs/`.
///
/// # Errors
/// See [`default_home`].
pub fn event_log_path(
    agent_id: &str,
    session: &str,
    unix_secs: u64,
) -> Result<PathBuf, ConfigError> {
    let home = default_home()?;
    let agent = sanitize_session_name(agent_id);
    let session = sanitize_session_name(session);
    let file_name = format!(
        "events-{agent}-{session}-{}-{}.jsonl",
        event_log_timestamp(unix_secs),
        std::process::id()
    );
    Ok(home.join("logs").join(file_name))
}

/// Restrict a caller-supplied session name to a safe filename component.
///
/// Only ASCII `[A-Za-z0-9_-]` is allowed; anything else — empty, `.`, `..`, containing `/`
/// or `\`, or any other byte — falls back to `"chela"` rather than erroring, because the
/// event log is optional observability and must never abort an otherwise-clean run over a
/// malformed `CHELA_SESSION_NAME`. The whitelist alone already rejects `.`/`..`/`/`/`\`
/// (none of those bytes are in the allowed set), so there is no separate case to special
/// case for them.
pub fn sanitize_session_name(session: &str) -> &str {
    let is_safe = !session.is_empty()
        && session
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    if is_safe {
        session
    } else {
        "chela"
    }
}

/// `YYYYMMDDTHHMMSS`, UTC. Civil-from-days (Hinnant) rather than a date crate: one call site
/// does not justify a dependency.
fn event_log_timestamp(unix_secs: u64) -> String {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    let secs_of_day = unix_secs % 86_400;
    let (hour, minute, second) = (
        secs_of_day / 3600,
        secs_of_day % 3600 / 60,
        secs_of_day % 60,
    );
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}")
}

/// Structured event-log configuration, combining path, agent identity, and the
/// prompt-logging opt-in flag (chela#280).
pub struct EventLogConfig {
    pub path: PathBuf,
    pub agent_id: String,
    pub log_prompts: bool,
}

/// Agent identity and prompt-logging flag, read from `CHELA_AGENT_ID` /
/// `CHELA_LOG_PROMPTS`. Always available — NOT gated by `CHELA_EVENT_LOG`,
/// so stdout events carry agent identity even without file-based logging.
pub fn agent_config() -> (String, bool) {
    let agent_id = std::env::var("CHELA_AGENT_ID").unwrap_or_else(|_| "chela".to_string());
    let log_prompts = std::env::var("CHELA_LOG_PROMPTS").as_deref() == Ok("1");
    (agent_id, log_prompts)
}

/// Full event-log config if `CHELA_EVENT_LOG=1`, else `None`.
///
/// Reads `CHELA_AGENT_ID` (defaults to `"chela"`), `CHELA_SESSION_NAME` (defaults to the
/// agent ID), and `CHELA_LOG_PROMPTS` (opt-in prompt capture, defaults to off).
pub fn event_log_config_if_enabled(unix_secs: u64) -> Result<Option<EventLogConfig>, ConfigError> {
    let (agent_id, log_prompts) = agent_config();
    if std::env::var("CHELA_EVENT_LOG").as_deref() != Ok("1") {
        return Ok(None);
    }
    let session = std::env::var("CHELA_SESSION_NAME").unwrap_or_else(|_| agent_id.clone());
    let path = event_log_path(&agent_id, &session, unix_secs)?;
    Ok(Some(EventLogConfig {
        path,
        agent_id,
        log_prompts,
    }))
}

/// chela#45: at most 256 names, each a valid skill name; the message never echoes a value.
fn parse_disabled_skills(value: &Value) -> Result<BTreeSet<String>, ConfigError> {
    let invalid = |message: &str| ConfigError::Field {
        key: "disabled_skills",
        message: message.to_string(),
    };
    let array = value
        .as_array()
        .ok_or_else(|| invalid("expected an array of skill names"))?;
    if array.len() > 256 {
        return Err(invalid("at most 256 names"));
    }
    let mut names = BTreeSet::new();
    for item in array {
        let name = item
            .as_str()
            .filter(|name| crate::skills::valid_skill_name(name))
            .ok_or_else(|| invalid("every entry must be a valid skill name"))?;
        names.insert(name.to_string());
    }
    Ok(names)
}

fn parse_mcp_servers(value: &Value) -> Result<HashMap<String, McpServerEntry>, ConfigError> {
    let object = value.as_object().ok_or_else(|| ConfigError::Field {
        key: "mcp_servers",
        message: "expected an object".to_string(),
    })?;
    let mut servers = HashMap::new();
    for (name, entry) in object {
        let error =
            |field, message: &str| ConfigError::McpField(name.clone(), field, message.into());
        let entry_obj = entry
            .as_object()
            .ok_or_else(|| error(None, "must be an object"))?;
        let command = entry_obj
            .get("command")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let url = entry_obj
            .get("url")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        match (&command, &url) {
            (Some(_), Some(_)) => {
                return Err(error(
                    None,
                    "sets both 'command' and 'url' — exactly one must be set",
                ));
            }
            (None, None) => {
                return Err(error(
                    None,
                    "missing 'command' or 'url' string — exactly one must be set",
                ));
            }
            _ => {}
        }
        let args = entry_obj
            .get("args")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let env = entry_obj
            .get("env")
            .and_then(Value::as_object)
            .map(|obj| {
                obj.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        let cwd = entry_obj
            .get("cwd")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let timeout_secs = match entry_obj.get("timeout_secs") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_u64().ok_or_else(|| {
                error(
                    Some("timeout_secs"),
                    "timeout_secs must be a positive integer",
                )
            })?),
        };
        let auth_token = entry_obj
            .get("auth_token")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let autoload = match entry_obj.get("autoload") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(error(Some("autoload"), "autoload must be a boolean")),
        };
        let allow_in_children = match entry_obj.get("allow_in_children") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                let message = "allow_in_children must be a boolean";
                return Err(error(Some("allow_in_children"), message));
            }
        };
        servers.insert(
            name.clone(),
            McpServerEntry {
                command,
                url,
                auth_token,
                args,
                env,
                cwd,
                timeout_secs,
                autoload,
                allow_in_children,
            },
        );
    }
    Ok(servers)
}

fn parse_oauth(value: &Value) -> Result<OAuthConfig, ConfigError> {
    let object = value.as_object().ok_or_else(|| ConfigError::Field {
        key: "oauth",
        message: "expected an object".to_string(),
    })?;
    let required = |key: &'static str| -> Result<String, ConfigError> {
        object
            .get(key)
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| ConfigError::Field {
                key,
                message: "missing or not a string".to_string(),
            })
    };
    let callback_port = match object.get("callback_port") {
        None | Some(Value::Null) => None,
        Some(port) => Some(
            port.as_u64()
                .and_then(|port| u16::try_from(port).ok())
                .ok_or_else(|| ConfigError::Field {
                    key: "oauth.callback_port",
                    message: "expected a port in 0..=65535".to_string(),
                })?,
        ),
    };

    Ok(OAuthConfig {
        client_id: required("client_id")?,
        authorize_url: required("authorize_url")?,
        token_url: required("token_url")?,
        callback_port,
        manual_redirect_url: object
            .get("manual_redirect_url")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        scopes: object
            .get("scopes")
            .and_then(Value::as_array)
            .map(|scopes| {
                scopes
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
    })
}

fn parse_instructions_config(
    value: &Value,
    mut config: InstructionsConfig,
) -> Result<InstructionsConfig, ConfigError> {
    let object = value.as_object().ok_or_else(|| ConfigError::Field {
        key: "instructions",
        message: "expected an object".to_string(),
    })?;
    for (key, qualified, slot) in [
        (
            "load_claude",
            "instructions.load_claude",
            &mut config.load_claude,
        ),
        (
            "load_codex",
            "instructions.load_codex",
            &mut config.load_codex,
        ),
        (
            "load_chela",
            "instructions.load_chela",
            &mut config.load_chela,
        ),
    ] {
        if let Some(value) = object.get(key) {
            *slot = value.as_bool().ok_or_else(|| ConfigError::Field {
                key: qualified,
                message: "expected a boolean".to_string(),
            })?;
        }
    }
    Ok(config)
}

fn parse_verify_config(value: &Value) -> Result<VerifyConfig, ConfigError> {
    let object = value.as_object().ok_or_else(|| ConfigError::Field {
        key: "verify",
        message: "expected an object".to_string(),
    })?;
    let mut config = VerifyConfig::default();
    if let Some(enabled) = object.get("verify_before_done") {
        config.verify_before_done = enabled.as_bool().ok_or_else(|| ConfigError::Field {
            key: "verify.verify_before_done",
            message: "expected a boolean".to_string(),
        })?;
    }
    if let Some(commands) = object.get("verify_commands") {
        config.verify_commands = commands
            .as_array()
            .ok_or_else(|| ConfigError::Field {
                key: "verify.verify_commands",
                message: "expected an array of strings".to_string(),
            })?
            .iter()
            .map(|v| {
                v.as_str()
                    .ok_or_else(|| ConfigError::Field {
                        key: "verify.verify_commands",
                        message: "each command must be a string".to_string(),
                    })
                    .map(ToOwned::to_owned)
            })
            .collect::<Result<Vec<_>, _>>()?;
    }
    if let Some(require) = object.get("verify_require_all_acs") {
        config.verify_require_all_acs = require.as_bool().ok_or_else(|| ConfigError::Field {
            key: "verify.verify_require_all_acs",
            message: "expected a boolean".to_string(),
        })?;
    }
    if let Some(max) = object.get("max_verify_attempts") {
        let raw = json_u64(max, "verify.max_verify_attempts")?;
        config.max_verify_attempts = u32::try_from(raw).map_err(|_| ConfigError::Field {
            key: "verify.max_verify_attempts",
            message: format!("{raw} is out of range"),
        })?;
    }
    if let Some(test_cmd) = object.get("test_after_edit") {
        config.test_after_edit = Some(
            test_cmd
                .as_str()
                .ok_or_else(|| ConfigError::Field {
                    key: "verify.test_after_edit",
                    message: "expected a string".to_string(),
                })?
                .to_string(),
        );
    }
    Ok(config)
}

// Integer parsing is split into "get a u64 from this source" and "narrow it to the
// target type, rejecting zero". Both the file path and the env path share the second
// half, so a bound can never be validated one way from JSON and another from the
// environment (PR #20 review F2).

fn json_u64(value: &Value, key: &'static str) -> Result<u64, ConfigError> {
    value.as_u64().ok_or_else(|| ConfigError::Field {
        key,
        message: "expected a positive integer".to_string(),
    })
}

/// chela#882 PR-C: the same `json_u64` + bounds-check pattern `max_retries`
/// already used, generalized to an inclusive `[min, max]` range so the five
/// rate-limit/concurrency keys don't each hand-roll it.
fn ranged_u64(value: &Value, key: &'static str, min: u64, max: u64) -> Result<u64, ConfigError> {
    let v = json_u64(value, key)?;
    if v < min || v > max {
        return Err(ConfigError::Field {
            key,
            message: format!("must be between {min} and {max} (got {v})"),
        });
    }
    Ok(v)
}

fn env_u64(raw: &str, key: &'static str) -> Result<u64, ConfigError> {
    raw.parse::<u64>().map_err(|_| ConfigError::Field {
        key,
        message: format!("expected a positive integer, got {raw:?}"),
    })
}

fn positive_usize(raw: u64, key: &'static str) -> Result<usize, ConfigError> {
    let parsed = usize::try_from(raw).map_err(|_| ConfigError::Field {
        key,
        message: format!("{raw} is out of range"),
    })?;
    reject_zero(parsed == 0, key)?;
    Ok(parsed)
}

fn positive_u32(raw: u64, key: &'static str) -> Result<u32, ConfigError> {
    let parsed = u32::try_from(raw).map_err(|_| ConfigError::Field {
        key,
        message: format!("{raw} is out of range"),
    })?;
    reject_zero(parsed == 0, key)?;
    Ok(parsed)
}

fn reject_zero(is_zero: bool, key: &'static str) -> Result<(), ConfigError> {
    if is_zero {
        return Err(ConfigError::Field {
            key,
            message: "must be greater than zero".to_string(),
        });
    }
    Ok(())
}

fn parse_bool_env(raw: &str, key: &'static str) -> Result<bool, ConfigError> {
    match raw {
        "1" | "true" | "TRUE" | "True" => Ok(true),
        "0" | "false" | "FALSE" | "False" => Ok(false),
        other => Err(ConfigError::Field {
            key,
            message: format!("expected 1/true/0/false, got {other:?} — refusing to guess"),
        }),
    }
}

fn parse_memory_servers(value: &Value) -> Result<Vec<MemoryServerConfig>, ConfigError> {
    let object = value.as_object().ok_or_else(|| ConfigError::Field {
        key: "memory_servers",
        message: "expected an object".to_string(),
    })?;
    let mut servers = Vec::new();
    for (name, entry) in object {
        let entry_obj = entry.as_object().ok_or_else(|| ConfigError::Field {
            key: "memory_servers",
            message: format!("server '{name}' must be an object"),
        })?;
        let recall_tool = entry_obj
            .get("recall_tool")
            .and_then(Value::as_str)
            .ok_or_else(|| ConfigError::Field {
                key: "memory_servers",
                message: format!("server '{name}' missing 'recall_tool' string"),
            })?
            .to_string();
        let learn_tool = entry_obj
            .get("learn_tool")
            .and_then(Value::as_str)
            .ok_or_else(|| ConfigError::Field {
                key: "memory_servers",
                message: format!("server '{name}' missing 'learn_tool' string"),
            })?
            .to_string();
        let recall_args = match entry_obj.get("recall_args") {
            None | Some(Value::Null) => Value::Object(serde_json::Map::new()),
            Some(v) if v.is_object() => v.clone(),
            Some(_) => {
                return Err(ConfigError::Field {
                    key: "memory_servers",
                    message: format!("server '{name}' recall_args must be an object"),
                });
            }
        };
        let learn_args = match entry_obj.get("learn_args") {
            None | Some(Value::Null) => Value::Object(serde_json::Map::new()),
            Some(v) if v.is_object() => v.clone(),
            Some(_) => {
                return Err(ConfigError::Field {
                    key: "memory_servers",
                    message: format!("server '{name}' learn_args must be an object"),
                });
            }
        };
        servers.push(MemoryServerConfig {
            server: name.clone(),
            recall_tool,
            recall_args,
            learn_tool,
            learn_args,
        });
    }
    Ok(servers)
}

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// chela#712: sort object keys at every depth, ignoring empty lists of hook kinds.
fn canonical_hooks(value: &Value, top_level: bool) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for key in keys {
                let value = &map[key];
                if top_level && matches!(value, Value::Array(items) if items.is_empty()) {
                    continue;
                }
                out.insert(key.clone(), canonical_hooks(value, false));
            }
            Value::Object(out)
        }
        Value::Array(items) => {
            Value::Array(items.iter().map(|v| canonical_hooks(v, false)).collect())
        }
        other => other.clone(),
    }
}

/// chela#712: sha256 (lowercase hex) of the hooks section in canonical form. A sub-agent
/// compares this with the session's fingerprint and refuses to start when they differ.
#[must_use]
pub fn hooks_fingerprint(hooks: &Value) -> String {
    use sha2::{Digest, Sha256};
    let empty = Value::Object(serde_json::Map::new());
    let value = if hooks.is_null() { &empty } else { hooks };
    let canonical = canonical_hooks(value, true);
    let bytes = serde_json::to_vec(&canonical).expect("a JSON value serializes");
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    /// chela#218 B8: `SandboxPreset::ALL` lists every variant and round-trips through FromStr.
    #[test]
    fn fub3_sandbox_preset_all_is_complete() {
        use super::SandboxPreset as P;
        let mut seen = [false; 3];
        for p in P::ALL {
            // Exhaustive match: adding a variant breaks the build here until ALL is updated.
            let i = match p {
                P::ReadOnly => 0,
                P::WorkspaceWrite => 1,
                P::DangerFullAccess => 2,
            };
            assert!(!seen[i], "{p:?} listed twice");
            seen[i] = true;
            assert_eq!(p.as_str().parse::<P>(), Ok(p));
            assert_eq!(p.restricts_filesystem(), p != P::DangerFullAccess);
        }
        assert!(seen.iter().all(|s| *s));
    }

    #[test]
    fn p4d_t11_loader_reports_location_without_values() {
        let home = tempfile::tempdir().unwrap();
        assert!(super::load_workers(home.path()).unwrap().is_empty());
        make_chela_dir(home.path(), 0o700);
        let path = home.path().join(".chela/workers.toml");
        std::fs::write(&path, "[[worker]]\nname = 'private-marker\n").unwrap();
        chmod_file(&path);
        let super::ConfigError::Parse {
            path: actual,
            message,
        } = super::load_workers(home.path()).unwrap_err()
        else {
            panic!("expected Parse")
        };
        assert_eq!(actual, path);
        assert!(message.contains("line 2, column "), "{message}");
        assert!(!message.contains("private-marker"), "{message}");
    }

    /// chela#307 (Low): `{:?}` of a parse error shows `$HOME/...` like `Display`, never the
    /// host spelling of HOME.
    #[test]
    fn f307_config_error_debug_masks_path() {
        let base = temp_home("f307");
        let home = base.join("api_key=F307A");
        let path = home.join(".chela/config.json");
        let home_s = home.to_str().unwrap().to_owned();
        let error = super::ConfigError::Parse {
            path,
            message: "expected value".into(),
        };
        let debug = with_env(&[("HOME", Some(&home_s)), (CHELA_HOME_ENV, None)], || {
            format!("{error:?}")
        });
        assert!(debug.contains("$HOME/.chela/config.json"), "{debug}");
        assert!(!debug.contains("F307A"), "{debug}");
        assert!(!debug.contains(base.to_str().unwrap()), "{debug}");
        let field = super::ConfigError::Field {
            key: "model",
            message: "bad".into(),
        };
        assert!(
            format!("{field:?}").contains("Field"),
            "other variants stay"
        );
    }

    /// chela#295: the parse error names its file under `$CHELA_HOME` / `$HOME`, never by the
    /// host spelling (which can carry a credential-shaped directory name).
    #[test]
    fn f295_parse_error_display_masks_home_roots() {
        let base = temp_home("f295");
        let home = base.join("api_key=F295A");
        std::fs::create_dir_all(home.join(".chela")).unwrap();
        let home_s = home.to_str().unwrap();
        make_chela_dir(&home, 0o700);
        let config = home.join(".chela/config.json");
        std::fs::write(&config, "{ not json").unwrap();
        chmod_file(&config);
        let load = || super::ChelaConfig::load().unwrap_err().to_string();
        // 1: default home, so the root is `$HOME`.
        let shown = with_env(&[("HOME", Some(home_s)), (CHELA_HOME_ENV, None)], load);
        assert!(
            shown.contains("invalid config at $HOME/.chela/config.json:"),
            "{shown}"
        );
        assert!(!shown.contains("F295A"), "{shown}");
        // 2: an explicit `CHELA_HOME` under HOME: the longer root wins.
        let chela = home.join("ch");
        std::fs::create_dir_all(&chela).unwrap();
        std::fs::write(chela.join("config.json"), "{ not json").unwrap();
        let chela_s = chela.to_str().unwrap();
        let shown = with_env(
            &[("HOME", Some(home_s)), (CHELA_HOME_ENV, Some(chela_s))],
            load,
        );
        assert!(
            shown.contains("invalid config at $CHELA_HOME/config.json:"),
            "{shown}"
        );
        assert!(!shown.contains("F295A"), "{shown}");
        // 3: the host `workers.toml`.
        let workers = home.join(".chela/workers.toml");
        std::fs::write(&workers, "[[worker]]\nname = 'x\n").unwrap();
        chmod_file(&workers);
        let shown = with_env(&[("HOME", Some(home_s)), (CHELA_HOME_ENV, None)], || {
            super::load_workers(&home).unwrap_err().to_string()
        });
        assert!(
            shown.contains("invalid config at $HOME/.chela/workers.toml:"),
            "{shown}"
        );
        assert!(!shown.contains("F295A"), "{shown}");
        // 4: outside both roots only the file name is shown.
        let shown = with_env(
            &[("HOME", Some("/nonexistent-home")), (CHELA_HOME_ENV, None)],
            || {
                super::ConfigError::Parse {
                    path: workers.clone(),
                    message: "m".into(),
                }
                .to_string()
            },
        );
        assert_eq!(shown, "invalid config at workers.toml: m");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn p4d_t11_loader_rejects_inline_array() {
        let home = tempfile::tempdir().unwrap();
        make_chela_dir(home.path(), 0o700);
        std::fs::write(home.path().join(".chela/workers.toml"), "worker = []\n").unwrap();
        chmod_file(&home.path().join(".chela/workers.toml"));
        assert!(super::load_workers(home.path())
            .unwrap_err()
            .to_string()
            .contains("[[worker]]"));
    }

    /// Pin a catalog file to 0600 so the test does not depend on the umask.
    fn chmod_file(path: &std::path::Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// A temp home whose `.chela` has the given mode (umask-independent).
    fn make_chela_dir(home: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        let dir = home.join(".chela");
        if !dir.exists() {
            std::fs::create_dir(&dir).unwrap();
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn catalog_home() -> tempfile::TempDir {
        let home = tempfile::tempdir().unwrap();
        make_chela_dir(home.path(), 0o700);
        home
    }

    fn write_catalog(home: &std::path::Path, contents: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        let path = home.join(".chela/workers.toml");
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn load_err(home: &std::path::Path) -> String {
        match super::load_workers(home).unwrap_err() {
            super::ConfigError::Parse { message, .. } => message,
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn f223_dir_symlink_refused() {
        let home = tempfile::tempdir().unwrap();
        let real = home.path().join("dotfiles");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, home.path().join(".chela")).unwrap();
        make_chela_dir(&real, 0o700);
        assert!(load_err(home.path()).contains(".chela must be a real directory"));
    }

    #[test]
    fn f223_dir_dangling_symlink_refused() {
        let home = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(home.path().join("nowhere"), home.path().join(".chela"))
            .unwrap();
        assert!(load_err(home.path()).contains(".chela must be a real directory"));
    }

    #[test]
    fn f223_dir_group_or_world_writable_refused() {
        for mode in [0o720, 0o702] {
            let home = catalog_home();
            make_chela_dir(home.path(), mode);
            assert!(
                load_err(home.path()).contains(".chela must not be group- or world-writable"),
                "{mode:o}"
            );
        }
        for mode in [0o750, 0o705] {
            let home = catalog_home();
            make_chela_dir(home.path(), mode);
            assert!(
                super::load_workers(home.path()).unwrap().is_empty(),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn f223_file_world_writable_0o602_refused() {
        let home = catalog_home();
        write_catalog(home.path(), "", 0o602);
        assert!(load_err(home.path()).contains("workers.toml must not be group- or world-writable"));
    }

    #[test]
    fn f223_non_regular_file_message() {
        let home = catalog_home();
        std::fs::create_dir(home.path().join(".chela/workers.toml")).unwrap();
        let dir_message = load_err(home.path());
        std::fs::remove_dir(home.path().join(".chela/workers.toml")).unwrap();
        let fifo =
            std::ffi::CString::new(home.path().join(".chela/workers.toml").to_str().unwrap())
                .unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let fifo_message = load_err(home.path());
        for message in [dir_message, fifo_message] {
            assert!(
                message.contains("workers.toml must be a regular file"),
                "{message}"
            );
            assert!(!message.contains("not a symlink"), "{message}");
        }
    }

    #[test]
    fn f223_unknown_keys_not_echoed() {
        let home = catalog_home();
        write_catalog(home.path(), "F223_KEY_MARKER = 1\n", 0o600);
        let top = load_err(home.path());
        write_catalog(home.path(), "[[worker]]\nF223_KEY_MARKER = 1\n", 0o600);
        let worker = load_err(home.path());
        assert!(top.contains("unknown top-level key"), "{top}");
        assert!(worker.contains("unknown worker key"), "{worker}");
        assert!(!top.contains("F223_KEY_MARKER") && !worker.contains("F223_KEY_MARKER"));
    }

    #[test]
    fn f223_bin_trust() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &std::path::Path, m: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(m)).unwrap();
        };
        let entry = |bin: &std::path::Path| {
            format!(
                "[[worker]]\nname = 'w'\nkind = 'exec-claude'\nbin = '{}'\n",
                bin.display()
            )
        };
        let root = tempfile::tempdir().unwrap();
        let make_bin = |dir: &str, bin_mode: u32, dir_mode: u32| {
            let dir = root.path().join(dir);
            std::fs::create_dir(&dir).unwrap();
            let bin = dir.join("claude");
            std::fs::write(&bin, "#!/bin/sh\n").unwrap();
            mode(&bin, bin_mode);
            mode(&dir, dir_mode);
            bin
        };
        let home = catalog_home();
        // 0o755 bin in a 0o700 dir is fine.
        let good = make_bin("good", 0o755, 0o700);
        write_catalog(home.path(), &entry(&good), 0o600);
        assert!(super::load_workers(home.path()).unwrap().contains_key("w"));
        // Group/world-writable bin.
        let bad_bin = make_bin("badbin", 0o777, 0o700);
        write_catalog(home.path(), &entry(&bad_bin), 0o600);
        assert!(load_err(home.path()).contains("worker bin must not be group- or world-writable"));
        // Bin in a group/world-writable dir.
        let bad_dir = make_bin("baddir", 0o755, 0o777);
        write_catalog(home.path(), &entry(&bad_dir), 0o600);
        let message = load_err(home.path());
        assert!(
            message.contains("worker bin directory must not be group- or world-writable"),
            "{message}"
        );
        mode(bad_dir.parent().unwrap(), 0o700);
        // A symlink alias is judged by its canonical target.
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&bad_bin, &alias).unwrap();
        write_catalog(home.path(), &entry(&alias), 0o600);
        assert!(load_err(home.path()).contains("worker bin must not be group- or world-writable"));
    }

    /// Fails the labelled owner check for the closure's duration.
    fn foreign_owner<T>(what: &'static str, body: impl FnOnce() -> T) -> T {
        super::TEST_FOREIGN_OWNER.with(|f| f.set(what));
        let out = body();
        super::TEST_FOREIGN_OWNER.with(|f| f.set(""));
        out
    }

    #[test]
    fn f223_dir_owner_refused() {
        let home = catalog_home();
        let message = foreign_owner(".chela", || load_err(home.path()));
        assert!(
            message.contains(".chela must be owned by the current uid"),
            "{message}"
        );
    }

    #[test]
    fn f223_file_owner_refused() {
        let home = catalog_home();
        write_catalog(home.path(), "", 0o600);
        let message = foreign_owner("workers.toml", || load_err(home.path()));
        assert!(
            message.contains("workers.toml must be owned by the current uid"),
            "{message}"
        );
    }

    #[test]
    fn f223_bin_owner_refused() {
        // SAFETY: geteuid has no preconditions; root owners are accepted by design.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("claude");
        crate::exec_support::write_executable(&bin, "#!/bin/sh\n");
        let home = catalog_home();
        write_catalog(
            home.path(),
            &format!(
                "[[worker]]\nname = 'w'\nkind = 'exec-claude'\nbin = '{}'\n",
                bin.display()
            ),
            0o600,
        );
        for what in ["worker bin", "worker bin directory"] {
            let message = foreign_owner(what, || load_err(home.path()));
            assert!(
                message.contains(&format!("{what} must be owned by the current uid or root")),
                "{message}"
            );
        }
    }

    /// `--claude-bin` shares the helper: its owner checks use the "the binary" labels.
    #[test]
    fn fue5b_trusted_worker_bin_owner_labels() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid has no preconditions; root owners are accepted by design.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("claude");
        crate::exec_support::write_executable(&bin, "#!/bin/sh\n");
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let ok = super::trusted_worker_bin(&bin, "the binary").unwrap();
        assert_eq!(ok, bin.canonicalize().unwrap());
        for what in ["the binary", "the binary directory"] {
            let message = foreign_owner(what, || {
                super::trusted_worker_bin(&bin, "the binary").unwrap_err()
            });
            assert_eq!(
                message,
                format!("{what} must be owned by the current uid or root")
            );
        }
    }

    /// #318 fixture: `<root>/<gp>/par/claude` (0755 bin) with explicit modes (CI umask is 0002).
    /// `root` is canonical so the walk sees the same ancestors the test names.
    fn f318_chain(gp_mode: u32) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &std::path::Path, m: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(m)).unwrap();
        };
        let root = tempfile::tempdir().unwrap();
        let canon = root.path().canonicalize().unwrap();
        mode(&canon, 0o755);
        let gp = canon.join("gp");
        let par = gp.join("par");
        std::fs::create_dir_all(&par).unwrap();
        mode(&par, 0o755);
        let bin = par.join("claude");
        std::fs::write(&bin, "#!/bin/sh\n").unwrap();
        mode(&bin, 0o755);
        mode(&gp, gp_mode);
        (root, gp, bin)
    }

    /// Runs the helper with HOME pinned (under the env lock) so the masked text is deterministic.
    fn f318_walk(bin: &std::path::Path, home: &str) -> Result<std::path::PathBuf, String> {
        with_env(&[("HOME", Some(home))], || {
            super::trusted_worker_bin(bin, "the binary")
        })
    }

    #[test]
    fn f318_group_writable_grandparent_refused() {
        let (_root, _gp, bin) = f318_chain(0o755);
        f318_walk(&bin, "/nonexistent-home").expect("control: a 0755 chain is trusted");
        let (_root, _gp, bin) = f318_chain(0o775);
        let message = f318_walk(&bin, "/nonexistent-home").unwrap_err();
        assert!(
            message.starts_with("the binary ancestor ")
                && message.ends_with(" must not be group- or world-writable"),
            "{message}"
        );
    }

    #[test]
    fn f318_world_writable_ancestor_refused() {
        let (_root, _gp, bin) = f318_chain(0o755);
        f318_walk(&bin, "/nonexistent-home").expect("control: a 0755 chain is trusted");
        let (_root, _gp, bin) = f318_chain(0o757);
        let message = f318_walk(&bin, "/nonexistent-home").unwrap_err();
        assert!(message.contains("ancestor") && message.contains("group- or world-writable"));
    }

    #[test]
    fn f318_sticky_ancestor_accepted() {
        let (_root, _gp, bin) = f318_chain(0o775);
        assert!(
            f318_walk(&bin, "/nonexistent-home").is_err(),
            "control: the same chain without sticky is refused"
        );
        let (_root, _gp, bin) = f318_chain(0o1777);
        assert_eq!(
            f318_walk(&bin, "/nonexistent-home").unwrap(),
            bin.canonicalize().unwrap()
        );
    }

    #[test]
    fn f318_foreign_owned_ancestor_refused() {
        // SAFETY: geteuid has no preconditions; root owners are accepted by design.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let (_root, _gp, bin) = f318_chain(0o755);
        f318_walk(&bin, "/nonexistent-home").expect("control: a 0755 chain is trusted");
        let message = foreign_owner("the binary ancestor", || {
            f318_walk(&bin, "/nonexistent-home").unwrap_err()
        });
        assert!(
            message.starts_with("the binary ancestor ")
                && message.ends_with(" must be owned by the current uid or root"),
            "{message}"
        );
    }

    #[test]
    fn f318_walk_uses_canonical_path() {
        let (root, gp, bin) = f318_chain(0o775);
        let link = root.path().canonicalize().unwrap().join("link");
        std::os::unix::fs::symlink(&gp, &link).unwrap();
        let via_link = link.join("par/claude");
        assert!(via_link.exists() && bin.exists());
        let message = f318_walk(&via_link, "/nonexistent-home").unwrap_err();
        assert!(message.contains("ancestor"), "{message}");
        assert!(!message.contains("link"), "{message}");
    }

    #[test]
    fn f318_ancestor_refusal_masks_home() {
        let (root, _gp, bin) = f318_chain(0o775);
        let home = root.path().canonicalize().unwrap();
        let message = f318_walk(&bin, home.to_str().unwrap()).unwrap_err();
        assert_eq!(
            message,
            "the binary ancestor $HOME/gp must not be group- or world-writable"
        );
        assert!(!message.contains(home.to_str().unwrap()), "{message}");
    }

    #[test]
    fn f318_catalog_bin_walks_ancestors() {
        let home = catalog_home();
        let entry = |bin: &std::path::Path| {
            format!(
                "[[worker]]\nname = 'w'\nkind = 'exec-claude'\nbin = '{}'\n",
                bin.display()
            )
        };
        let (_root, _gp, ok_bin) = f318_chain(0o755);
        write_catalog(home.path(), &entry(&ok_bin), 0o600);
        assert!(super::load_workers(home.path()).unwrap().contains_key("w"));
        let (_root, _gp, bad_bin) = f318_chain(0o775);
        write_catalog(home.path(), &entry(&bad_bin), 0o600);
        let message = load_err(home.path());
        assert!(
            message.contains("worker bin ancestor") && message.contains("group- or world-writable"),
            "{message}"
        );
    }

    #[test]
    fn f222_load_deferred_collects_and_resets() {
        let home = tempfile::tempdir().unwrap();
        let chela_home = home.path().join("chela");
        std::fs::create_dir(&chela_home).unwrap();
        std::fs::write(
            chela_home.join("config.json"),
            r#"{"subagent_budget_share":5}"#,
        )
        .unwrap();
        let (h, c) = (home.path().to_str().unwrap(), chela_home.to_str().unwrap());
        let clamp = "[chela] WARNING: subagent_budget_share 5 clamped to 1 (allowed range (0, 1])";
        with_env(&[("HOME", Some(h)), (CHELA_HOME_ENV, Some(c))], || {
            let (result, warnings) = ChelaConfig::load_deferred();
            result.unwrap();
            assert_eq!(warnings, vec![clamp.to_string()]);
            assert!(super::DEFERRED_WARNINGS.with_borrow(Option::is_none));
        });
        // Error path: warnings gathered before the error come back with it.
        std::fs::write(
            chela_home.join("config.json"),
            r#"{"subagent_budget_share":5}"#,
        )
        .unwrap();
        with_env(
            &[
                ("HOME", Some(h)),
                (CHELA_HOME_ENV, Some(c)),
                (MAX_ITERATIONS_ENV, Some("0")),
            ],
            || {
                let (result, warnings) = ChelaConfig::load_deferred();
                assert!(result.is_err());
                assert_eq!(warnings, vec![clamp.to_string()]);
                assert!(super::DEFERRED_WARNINGS.with_borrow(Option::is_none));
            },
        );
    }

    #[test]
    fn gh_disabled_and_token_file_conflict_across_config_sources() {
        use super::SandboxGh;
        let disabled = SandboxGh {
            enabled: Some(false),
            token_file: None,
        };
        let token = SandboxGh {
            enabled: None,
            token_file: Some("/operator/token".into()),
        };
        for (cli, config) in [(&disabled, &token), (&token, &disabled)] {
            assert!(cli
                .clone()
                .resolve(config)
                .unwrap_err()
                .contains("conflicts"));
        }
        assert_eq!(token.clone().resolve(&SandboxGh::default()).unwrap(), token);
    }

    /// chela#210 T8: `git.author` parses to name + email; malformed values refuse at load.
    #[test]
    fn git_author_parses_and_rejects_malformed() {
        let load = |value: serde_json::Value| {
            let mut config =
                ChelaConfig::defaults_in(std::path::PathBuf::from("/nonexistent-chela-home"));
            config
                .apply_file(&value, std::path::Path::new("config.json"))
                .map(|()| config)
        };
        let ok = load(serde_json::json!({"git": {"author": " chela <chela@example.invalid> "}}))
            .expect("valid author");
        let author = ok.git_author().expect("set");
        assert_eq!(
            (author.name.as_str(), author.email.as_str()),
            ("chela", "chela@example.invalid")
        );
        assert!(load(serde_json::json!({})).unwrap().git_author().is_none());
        for bad in [
            serde_json::json!({"git": {"author": ""}}),
            serde_json::json!({"git": {"author": "chela chela@example.invalid"}}),
            serde_json::json!({"git": {"author": "chela <a@b@example.invalid>"}}),
            serde_json::json!({"git": {"author": "chela <a@example.invalid> extra"}}),
            serde_json::json!({"git": {"author": "chela\n<a@example.invalid>"}}),
            serde_json::json!({"git": {"author": "<a@example.invalid>"}}),
            serde_json::json!({"git": {"author": "chela <a b@example.invalid>"}}),
            serde_json::json!({"git": {"author": "chela <>"}}),
            serde_json::json!({"git": {"autor": "chela <a@example.invalid>"}}),
            serde_json::json!({"git": "chela <a@example.invalid>"}),
        ] {
            match load(bad.clone()) {
                Err(ConfigError::Field { key: "git", .. }) => {}
                other => panic!("{bad}: expected a `git` field error, got {other:?}"),
            }
        }
    }

    /// chela#899 3b.3b: `sandbox.tmux` parses, the flag wins over it, and unknown keys
    /// inside `sandbox` are still rejected (`deny_unknown_fields`).
    #[test]
    fn sandbox_tmux_parses_and_the_flag_wins() {
        use super::SandboxTmux;
        let mut config =
            ChelaConfig::defaults_in(std::path::PathBuf::from("/nonexistent-chela-home"));
        config
            .apply_file(
                &serde_json::json!({"sandbox": {"tmux": "/tmp/tmux-1000/worker"}}),
                std::path::Path::new("config.json"),
            )
            .expect("sandbox.tmux parses");
        assert_eq!(
            config.sandbox_tmux().socket.as_deref(),
            Some("/tmp/tmux-1000/worker")
        );

        // The flag wins; with no flag the config value survives.
        let from_flag = SandboxTmux {
            socket: Some("/tmp/from-flag".into()),
        }
        .resolve(config.sandbox_tmux())
        .expect("resolve");
        assert_eq!(from_flag.socket.as_deref(), Some("/tmp/from-flag"));
        let from_config = SandboxTmux::default()
            .resolve(config.sandbox_tmux())
            .expect("resolve");
        assert_eq!(from_config.socket.as_deref(), Some("/tmp/tmux-1000/worker"));

        // The child passthrough round-trips.
        assert_eq!(
            from_config.flags(),
            vec!["--allow-tmux", "/tmp/tmux-1000/worker"]
        );
        assert!(SandboxTmux::default().flags().is_empty());

        // An unknown key inside `sandbox` is still refused.
        assert!(config
            .apply_file(
                &serde_json::json!({"sandbox": {"tmux_socket": "/tmp/x"}}),
                std::path::Path::new("config.json"),
            )
            .is_err());
    }

    use super::{
        default_home, event_log_config_if_enabled, event_log_path, ChelaConfig, ConfigError,
        LoopConfig, AGENT_PROGRESS_ENV, ALLOW_PRIVATE_FETCH_ENV, BUDGET_MAX_OUTPUT_TOKENS_ENV,
        CHELA_HOME_ENV, DEFAULT_MAX_ITERATIONS, DEFAULT_MAX_OUTPUT_TOKENS,
        DEFAULT_MAX_VERIFY_ATTEMPTS, DEFAULT_MODEL, MAX_ITERATIONS_ENV, MAX_OUTPUT_TOKENS_ENV,
        MAX_VERIFY_ATTEMPTS_ENV, MEMORY_LEARN_ENV, MEMORY_RECALL_ENV, MILESTONES_ENV, MODEL_ENV,
        RECALL_MAX_CHARS_ENV, TEST_AFTER_EDIT_ENV, VERIFY_BEFORE_DONE_ENV, VERIFY_COMMANDS_ENV,
    };
    use super::{LedgerDigestMode, LEDGER_DIGEST_ENV};
    use super::{LedgerWatchMode, LEDGER_WATCH_ENV};
    use serde_json::json;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Home value for tests that do not care where it points.
    fn nowhere() -> PathBuf {
        PathBuf::from("/nonexistent-chela-home")
    }

    #[test]
    fn instructions_config_defaults_and_independent_opt_out() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let defaults = config.instructions();
        assert!(defaults.load_claude && defaults.load_codex && defaults.load_chela);
        for key in ["load_codex", "load_chela", "load_claude"] {
            config
                .apply_file(
                    &serde_json::json!({"instructions": {(key): false}}),
                    Path::new("config.json"),
                )
                .unwrap();
        }
        let settings = config.instructions();
        assert!(!settings.load_claude && !settings.load_codex && !settings.load_chela);
        assert!(config
            .apply_file(
                &serde_json::json!({"instructions": {"load_codex": "false"}}),
                Path::new("config.json")
            )
            .is_err());
    }

    /// chela#43 P6-b: `ledger_digest` is off by default, follows the file, then the env, and a
    /// bad value is loud.
    #[test]
    fn ledger_digest_defaults_off_and_follows_file_then_env() {
        with_env(&[], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            assert_eq!(config.ledger_digest(), LedgerDigestMode::Off);
            for (raw, want) in [
                ("shadow", LedgerDigestMode::Shadow),
                ("on", LedgerDigestMode::On),
                ("off", LedgerDigestMode::Off),
            ] {
                let file = json!({ "ledger_digest": raw });
                config.apply_file(&file, Path::new("config.json")).unwrap();
                assert_eq!(config.ledger_digest(), want);
            }
            for bad in [json!("Shadow"), json!(true)] {
                let file = json!({ "ledger_digest": bad });
                let r = config.apply_file(&file, Path::new("config.json"));
                assert!(r.is_err_and(|e| e.to_string().contains("ledger_digest")));
            }
            // An empty value is unset, in the file as in the env.
            config
                .apply_file(&json!({ "ledger_digest": " " }), Path::new("config.json"))
                .unwrap();
            assert_eq!(config.ledger_digest(), LedgerDigestMode::Off);
            config
                .apply_file(&json!({ "ledger_digest": "on" }), Path::new("config.json"))
                .unwrap();
            config
                .apply_file(&json!({ "ledger_digest": "" }), Path::new("config.json"))
                .unwrap();
            assert_eq!(
                config.ledger_digest(),
                LedgerDigestMode::On,
                "empty leaves the earlier value"
            );
        });
        with_env(&[(LEDGER_DIGEST_ENV, Some("shadow"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            let file = json!({ "ledger_digest": "off" });
            config.apply_file(&file, Path::new("config.json")).unwrap();
            config.apply_env().unwrap();
            assert_eq!(config.ledger_digest(), LedgerDigestMode::Shadow);
        });
        for empty in ["", "  "] {
            with_env(&[(LEDGER_DIGEST_ENV, Some(empty))], || {
                let mut config = ChelaConfig::defaults_in(nowhere());
                let file = json!({ "ledger_digest": "shadow" });
                config.apply_file(&file, Path::new("config.json")).unwrap();
                config.apply_env().unwrap();
                assert_eq!(
                    config.ledger_digest(),
                    LedgerDigestMode::Shadow,
                    "{empty:?}"
                );
            });
        }
        with_env(&[(LEDGER_DIGEST_ENV, Some("maybe"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            assert!(config.apply_env().is_err());
        });
    }

    /// chela#43 P6-d d2: `ledger_watch` is off by default, follows the file, then the env, and
    /// a bad value is loud. Mutation `default on` reds the first assertion.
    #[test]
    fn ledger_watch_defaults_off_and_follows_file_then_env() {
        with_env(&[], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            assert_eq!(config.ledger_watch(), LedgerWatchMode::Off);
            for (raw, want) in [("on", LedgerWatchMode::On), ("off", LedgerWatchMode::Off)] {
                let file = json!({ "ledger_watch": raw });
                config.apply_file(&file, Path::new("config.json")).unwrap();
                assert_eq!(config.ledger_watch(), want);
            }
            for bad in [json!("On"), json!(true)] {
                let file = json!({ "ledger_watch": bad });
                let r = config.apply_file(&file, Path::new("config.json"));
                assert!(r.is_err_and(|e| e.to_string().contains("ledger_watch")));
            }
            config
                .apply_file(&json!({ "ledger_watch": " " }), Path::new("config.json"))
                .unwrap();
            assert_eq!(config.ledger_watch(), LedgerWatchMode::Off);
            config
                .apply_file(&json!({ "ledger_watch": "on" }), Path::new("config.json"))
                .unwrap();
            config
                .apply_file(&json!({ "ledger_watch": "" }), Path::new("config.json"))
                .unwrap();
            assert_eq!(
                config.ledger_watch(),
                LedgerWatchMode::On,
                "empty leaves the earlier value"
            );
        });
        with_env(&[(LEDGER_WATCH_ENV, Some("on"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config
                .apply_file(&json!({ "ledger_watch": "off" }), Path::new("config.json"))
                .unwrap();
            config.apply_env().unwrap();
            assert_eq!(config.ledger_watch(), LedgerWatchMode::On);
        });
        for empty in ["", "  "] {
            with_env(&[(LEDGER_WATCH_ENV, Some(empty))], || {
                let mut config = ChelaConfig::defaults_in(nowhere());
                config
                    .apply_file(&json!({ "ledger_watch": "on" }), Path::new("config.json"))
                    .unwrap();
                config.apply_env().unwrap();
                assert_eq!(config.ledger_watch(), LedgerWatchMode::On, "{empty:?}");
            });
        }
        with_env(&[(LEDGER_WATCH_ENV, Some("maybe"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            assert!(config.apply_env().is_err());
        });
    }

    fn temp_home(label: &str) -> PathBuf {
        // pid + counter: the host-mode tests run in parallel and each spawns a child that asks for
        // the same label; the macOS clock ticks in microseconds, so nanos alone collided and one
        // child's host TOML overwrote the other's (chela#1298: got Warn, expected Enforce).
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time should be after epoch")
            .as_nanos();
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "chela-config-{label}-{}-{nanos}-{n}",
            std::process::id()
        ))
    }

    /// Clears every config env var, runs `body`, then restores what was there.
    /// Holds the crate env lock for the duration — these vars are process-global.
    fn with_env<T>(vars: &[(&str, Option<&str>)], body: impl FnOnce() -> T) -> T {
        let _guard = crate::test_env_lock();
        let managed = [
            "HOME",
            CHELA_HOME_ENV,
            MODEL_ENV,
            MAX_ITERATIONS_ENV,
            MAX_OUTPUT_TOKENS_ENV,
            // Event-log vars (chela#280) — same process-global treatment.
            "CHELA_EVENT_LOG",
            "CHELA_AGENT_ID",
            "CHELA_SESSION_NAME",
            "CHELA_LOG_PROMPTS",
            ALLOW_PRIVATE_FETCH_ENV,
            MILESTONES_ENV,
            AGENT_PROGRESS_ENV,
            // Verify vars (chela#287).
            VERIFY_BEFORE_DONE_ENV,
            VERIFY_COMMANDS_ENV,
            TEST_AFTER_EDIT_ENV,
            MAX_VERIFY_ATTEMPTS_ENV,
            // Budget var (chela#286).
            BUDGET_MAX_OUTPUT_TOKENS_ENV,
            // Memory vars (chela#288).
            MEMORY_RECALL_ENV,
            MEMORY_LEARN_ENV,
            RECALL_MAX_CHARS_ENV,
            LEDGER_DIGEST_ENV,
            LEDGER_WATCH_ENV,
        ];
        let managed: Vec<_> = managed
            .into_iter()
            .chain(super::PAID_BUDGET_KEYS.map(|(_, env)| env))
            .chain(["CHELA_PAID_BUDGET_TASK_USD"])
            .collect();
        let saved: Vec<(&str, Option<String>)> = managed
            .iter()
            .map(|key| (*key, std::env::var(key).ok()))
            .collect();
        for key in &managed {
            std::env::remove_var(key);
        }
        for (key, value) in vars {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
        let outcome = body();
        for (key, value) in saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
        outcome
    }

    #[test]
    fn model_source_says_who_set_the_model() {
        let mut config = ChelaConfig::defaults_in("/nonexistent");
        assert_eq!(config.model_source(), crate::ModelSource::Default);
        let path = std::path::Path::new("config.json");
        config.apply_file(&serde_json::json!({}), path).unwrap();
        assert_eq!(config.model_source(), crate::ModelSource::Default);
        let file = serde_json::json!({"model": DEFAULT_MODEL});
        config.apply_file(&file, path).unwrap();
        assert_eq!(config.model_source(), crate::ModelSource::File);
        with_env(&[(MODEL_ENV, Some(DEFAULT_MODEL))], || {
            config.apply_env().expect("env should apply");
        });
        assert_eq!(config.model_source(), crate::ModelSource::Env);
    }

    #[test]
    fn defaults_are_the_documented_ones() {
        let config = ChelaConfig::defaults_in(nowhere());
        assert_eq!(config.model(), DEFAULT_MODEL);
        assert_eq!(config.loop_config().max_iterations, DEFAULT_MAX_ITERATIONS);
        assert_eq!(
            config.loop_config().max_output_tokens,
            DEFAULT_MAX_OUTPUT_TOKENS
        );
        assert!(config.oauth().is_none());
        assert!(!config.allow_private_fetch());
        assert!(config.budget_max_output_tokens().is_none());
    }

    /// chela#350: the default is a SAFETY BACKSTOP, not an operational limit.
    /// 10_000 is far above any legitimate iteration count (complex tasks run
    /// in the hundreds; #285/#347 died at 200 with >75% context left) and
    /// exists only to catch providers that loop forever without reporting
    /// usage. Pinning the literal guards against an accidental regression to
    /// a low "operational" cap — the class of change this issue exists to
    /// prevent.
    #[test]
    fn default_max_iterations_is_the_safety_backstop() {
        assert_eq!(DEFAULT_MAX_ITERATIONS, 10_000);
        assert_eq!(LoopConfig::default().max_iterations, 10_000);
        let config = ChelaConfig::defaults_in(nowhere());
        assert_eq!(config.loop_config().max_iterations, 10_000);
    }

    #[test]
    fn allow_private_fetch_env_overrides_default() {
        // chela#290: operator-only knob, defaulting closed. `defaults_in` is the
        // no-env constructor by design, so the env path is exercised through
        // `apply_env` the same way the model/bounds env tests do.
        with_env(&[(ALLOW_PRIVATE_FETCH_ENV, Some("1"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config.apply_env().expect("env should apply");
            assert!(config.allow_private_fetch());
        });
        with_env(&[(ALLOW_PRIVATE_FETCH_ENV, Some("false"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config.apply_env().expect("env should apply");
            assert!(!config.allow_private_fetch());
        });
        with_env(&[], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config.apply_env().expect("env should apply");
            assert!(!config.allow_private_fetch());
        });
    }

    /// BUX-4 M-C / B-C: both display switches are opt-in (default off), read the config
    /// file, and the env overrides the file with the same loud 1/true/0/false parse.
    #[test]
    fn display_switches_default_off_and_follow_file_then_env() {
        let config = ChelaConfig::defaults_in(nowhere());
        assert!(!config.milestones() && !config.agent_progress());
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({"milestones": true, "agent_progress": true}),
                Path::new("config.json"),
            )
            .expect("file");
        assert!(config.milestones() && config.agent_progress());
        assert!(ChelaConfig::defaults_in(nowhere())
            .apply_file(&json!({"milestones": "no"}), Path::new("config.json"))
            .is_err_and(|e| e.to_string().contains("milestones")));
        for env in [MILESTONES_ENV, AGENT_PROGRESS_ENV] {
            with_env(&[(env, Some("0"))], || {
                let mut config = ChelaConfig::defaults_in(nowhere());
                config
                    .apply_file(
                        &json!({"milestones": true, "agent_progress": true}),
                        Path::new("config.json"),
                    )
                    .expect("file");
                config.apply_env().expect("env");
                assert!(
                    !(config.milestones() && config.agent_progress()),
                    "env wins: {env}"
                );
            });
            with_env(&[(env, Some("true"))], || {
                let mut config = ChelaConfig::defaults_in(nowhere());
                config
                    .apply_file(
                        &json!({"milestones": false, "agent_progress": false}),
                        Path::new("config.json"),
                    )
                    .expect("file");
                config.apply_env().expect("env");
                assert!(
                    config.milestones() || config.agent_progress(),
                    "env wins: {env}"
                );
            });
            with_env(&[(env, Some("maybe"))], || {
                let mut config = ChelaConfig::defaults_in(nowhere());
                let error = config.apply_env().expect_err("refused");
                assert!(matches!(error, ConfigError::Field { key, .. } if key == env));
            });
        }
    }

    #[test]
    fn allow_private_fetch_parses_from_the_config_file_and_rejects_non_booleans() {
        let home = temp_home("allow-private-file");
        std::fs::create_dir_all(&home).expect("home");
        std::fs::write(home.join("config.json"), r#"{"allow_private_fetch": true}"#)
            .expect("config");
        // Point CHELA_HOME at the temp home so only the file is under test.
        let host = temp_home("host");
        with_env(
            &[("HOME", host.to_str()), (CHELA_HOME_ENV, home.to_str())],
            || {
                let config = ChelaConfig::load().expect("config loads");
                assert!(config.allow_private_fetch());
            },
        );

        std::fs::write(
            home.join("config.json"),
            r#"{"allow_private_fetch": "yes"}"#,
        )
        .expect("config");
        let host = temp_home("host");
        with_env(
            &[("HOME", host.to_str()), (CHELA_HOME_ENV, home.to_str())],
            || {
                let error = ChelaConfig::load().expect_err("must reject a non-boolean");
                assert!(error.to_string().contains("allow_private_fetch"));
            },
        );
        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn applies_file_overrides_including_oauth() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({
                    "model": "claude-opus-5",
                    "max_iterations": 7,
                    "max_output_tokens": 4096,
                    "oauth": {
                        "client_id": "cid",
                        "authorize_url": "https://example.test/authorize",
                        "token_url": "https://example.test/token",
                        "callback_port": 54545,
                        "scopes": ["a", "b"]
                    }
                }),
                &PathBuf::from("config.json"),
            )
            .expect("file config should apply");

        assert_eq!(config.model(), "claude-opus-5");
        assert_eq!(config.loop_config().max_iterations, 7);
        assert_eq!(config.loop_config().max_output_tokens, 4096);
        let oauth = config.oauth().expect("oauth config");
        assert_eq!(oauth.client_id, "cid");
        assert_eq!(oauth.callback_port, Some(54_545));
        assert_eq!(oauth.scopes, vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn rejects_zero_max_iterations() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let error = config
            .apply_file(
                &json!({ "max_iterations": 0 }),
                &PathBuf::from("config.json"),
            )
            .expect_err("zero iterations must be rejected");
        assert!(error.to_string().contains("greater than zero"));
    }

    #[test]
    fn rejects_zero_max_output_tokens_from_file() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let error = config
            .apply_file(
                &json!({ "max_output_tokens": 0 }),
                &PathBuf::from("config.json"),
            )
            .expect_err("zero output tokens must be rejected");
        assert!(error.to_string().contains("greater than zero"));
    }

    /// chela#882 PR-C C1: an empty config produces the five rate-limit
    /// defaults, equal to chela-providers' `fallback::DEFAULT_*` constants
    /// (equality itself is asserted cross-crate — see
    /// `rate_limit_defaults_match_fallback_constants` in chela-providers,
    /// since this crate cannot import that one).
    #[test]
    fn config_rate_limit_keys_defaults() {
        let config = ChelaConfig::defaults_in(nowhere());
        let loop_config = config.loop_config();
        assert_eq!(loop_config.rate_limit_max_retries, 6);
        assert_eq!(loop_config.rate_limit_backoff_min_secs, 15);
        assert_eq!(loop_config.rate_limit_backoff_max_secs, 60);
        assert_eq!(loop_config.retry_after_max_secs, 120);
        assert_eq!(loop_config.provider_concurrency, 3);
        assert_eq!(loop_config.provider_call_budget_secs, 100);
    }

    /// agent-devops#1476 T9: the budget key accepts its whole range and nothing above it.
    #[test]
    fn config_provider_call_budget_range() {
        for (value, ok) in [(1, true), (60, true), (100, true), (101, false)] {
            let mut config = ChelaConfig::defaults_in(nowhere());
            let result = config.apply_file(
                &json!({ "provider_call_budget_secs": value }),
                &PathBuf::from("config.json"),
            );
            assert_eq!(result.is_ok(), ok, "provider_call_budget_secs={value}");
        }
    }

    /// chela#882 PR-C C2: below-min, above-max and wrong-type are each
    /// rejected, with the offending key named in the error.
    #[test]
    fn config_rate_limit_keys_reject_out_of_range() {
        let cases: &[(&str, serde_json::Value)] = &[
            ("rate_limit_max_retries", json!(21)),
            ("rate_limit_max_retries", json!(-1)),
            ("rate_limit_max_retries", json!("6")),
            ("rate_limit_max_retries", json!(6.5)),
            ("rate_limit_backoff_min_secs", json!(0)),
            ("rate_limit_backoff_min_secs", json!(601)),
            ("rate_limit_backoff_min_secs", json!(-1)),
            ("rate_limit_backoff_min_secs", json!("15")),
            ("rate_limit_backoff_max_secs", json!(0)),
            ("rate_limit_backoff_max_secs", json!(601)),
            ("rate_limit_backoff_max_secs", json!(-1)),
            ("rate_limit_backoff_max_secs", json!("60")),
            ("retry_after_max_secs", json!(0)),
            ("retry_after_max_secs", json!(601)),
            ("retry_after_max_secs", json!(-1)),
            ("retry_after_max_secs", json!("120")),
            ("provider_concurrency", json!(0)),
            ("provider_concurrency", json!(65)),
            ("provider_concurrency", json!(-1)),
            ("provider_concurrency", json!("3")),
            ("provider_call_budget_secs", json!(0)),
            ("provider_call_budget_secs", json!(101)),
            ("provider_call_budget_secs", json!("100")),
        ];
        for (key, value) in cases {
            let mut config = ChelaConfig::defaults_in(nowhere());
            let error = config
                .apply_file(
                    &json!({ *key: value.clone() }),
                    &PathBuf::from("config.json"),
                )
                .err()
                .unwrap_or_else(|| panic!("{key}={value:?} must be rejected"));
            let message = error.to_string();
            assert!(
                message.contains(key),
                "error for {key}={value:?} must name the key: {message}"
            );
        }
    }

    /// chela#882 PR-C C3: `rate_limit_backoff_max_secs` below
    /// `rate_limit_backoff_min_secs` is rejected regardless of which key
    /// appears first in the JSON object, and the error names both keys.
    #[test]
    fn config_backoff_max_below_min_rejected() {
        for value in [
            json!({ "rate_limit_backoff_min_secs": 30, "rate_limit_backoff_max_secs": 20 }),
            json!({ "rate_limit_backoff_max_secs": 20, "rate_limit_backoff_min_secs": 30 }),
        ] {
            let mut config = ChelaConfig::defaults_in(nowhere());
            let error = config
                .apply_file(&value, &PathBuf::from("config.json"))
                .expect_err("backoff max below min must be rejected");
            let message = error.to_string();
            assert!(
                message.contains("rate_limit_backoff_max_secs"),
                "error must name rate_limit_backoff_max_secs: {message}"
            );
            assert!(
                message.contains("rate_limit_backoff_min_secs"),
                "error must name rate_limit_backoff_min_secs: {message}"
            );
        }
    }

    #[test]
    fn rejects_oauth_missing_required_fields() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let error = config
            .apply_file(
                &json!({ "oauth": { "client_id": "cid" } }),
                &PathBuf::from("config.json"),
            )
            .expect_err("incomplete oauth must be rejected");
        assert!(error.to_string().contains("authorize_url"));
    }

    #[test]
    fn rejects_non_object_config_root() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let error = config
            .apply_file(&json!([1, 2, 3]), &PathBuf::from("config.json"))
            .expect_err("array root must be rejected");
        assert!(error.to_string().contains("must be a JSON object"));
    }

    // ---------------------------------------------------------------- apply_env

    #[test]
    fn apply_env_rejects_zero_max_output_tokens() {
        // Regression for PR #20 review F2: this passed before the env path was routed
        // through the same validator as the file path, and a zero flowed into every
        // provider request as `max_tokens: 0`.
        let error = with_env(&[(MAX_OUTPUT_TOKENS_ENV, Some("0"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config.apply_env().expect_err("zero must be rejected")
        });
        assert!(error.to_string().contains("greater than zero"), "{error}");
        assert!(error.to_string().contains(MAX_OUTPUT_TOKENS_ENV), "{error}");
    }

    #[test]
    fn apply_env_rejects_zero_max_iterations() {
        let error = with_env(&[(MAX_ITERATIONS_ENV, Some("0"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config.apply_env().expect_err("zero must be rejected")
        });
        assert!(error.to_string().contains("greater than zero"), "{error}");
        assert!(error.to_string().contains(MAX_ITERATIONS_ENV), "{error}");
    }

    #[test]
    fn apply_env_overrides_model_and_bounds() {
        let config = with_env(
            &[
                (MODEL_ENV, Some("claude-opus-5")),
                (MAX_ITERATIONS_ENV, Some("11")),
                (MAX_OUTPUT_TOKENS_ENV, Some("2048")),
            ],
            || {
                let mut config = ChelaConfig::defaults_in(nowhere());
                config.apply_env().expect("env should apply");
                config
            },
        );

        assert_eq!(config.model(), "claude-opus-5");
        assert_eq!(config.loop_config().max_iterations, 11);
        assert_eq!(config.loop_config().max_output_tokens, 2048);
    }

    #[test]
    fn apply_env_rejects_non_numeric_bounds() {
        let error = with_env(&[(MAX_ITERATIONS_ENV, Some("lots"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config
                .apply_env()
                .expect_err("non-numeric must be rejected")
        });
        assert!(error.to_string().contains("positive integer"), "{error}");
    }

    #[test]
    fn apply_env_ignores_blank_values() {
        let config = with_env(
            &[(MODEL_ENV, Some("   ")), (MAX_ITERATIONS_ENV, Some(""))],
            || {
                let mut config = ChelaConfig::defaults_in(nowhere());
                config.apply_env().expect("blank env should be ignored");
                config
            },
        );

        assert_eq!(config.model(), DEFAULT_MODEL);
        assert_eq!(config.loop_config().max_iterations, DEFAULT_MAX_ITERATIONS);
    }

    // ------------------------------------------------------------------- load()

    #[test]
    fn load_falls_back_to_defaults_when_config_file_is_missing() {
        let home = temp_home("missing");
        let host = temp_home("host");
        let config = with_env(
            &[("HOME", host.to_str()), (CHELA_HOME_ENV, home.to_str())],
            || ChelaConfig::load().expect("a missing config file is not an error"),
        );

        assert_eq!(config.home(), &home);
        assert_eq!(config.model(), DEFAULT_MODEL);
        assert_eq!(config.loop_config().max_iterations, DEFAULT_MAX_ITERATIONS);
    }

    #[test]
    fn load_reports_malformed_json_rather_than_ignoring_it() {
        let home = temp_home("malformed");
        std::fs::create_dir_all(&home).expect("home dir");
        std::fs::write(home.join("config.json"), "{ not json").expect("seed config");

        let host = temp_home("host");
        let error = with_env(
            &[("HOME", host.to_str()), (CHELA_HOME_ENV, home.to_str())],
            || ChelaConfig::load().expect_err("malformed config must not be ignored"),
        );

        assert!(
            matches!(error, ConfigError::Parse { .. }),
            "expected a Parse error, got {error:?}"
        );
        std::fs::remove_dir_all(home).expect("cleanup");
    }

    #[test]
    fn load_treats_an_empty_config_file_as_no_config() {
        let home = temp_home("empty");
        std::fs::create_dir_all(&home).expect("home dir");
        std::fs::write(home.join("config.json"), "   \n").expect("seed config");

        let host = temp_home("host");
        let config = with_env(
            &[("HOME", host.to_str()), (CHELA_HOME_ENV, home.to_str())],
            || ChelaConfig::load().expect("empty config file is not an error"),
        );

        assert_eq!(config.model(), DEFAULT_MODEL);
        std::fs::remove_dir_all(home).expect("cleanup");
    }

    #[test]
    fn load_applies_file_then_lets_env_win() {
        let home = temp_home("precedence");
        std::fs::create_dir_all(&home).expect("home dir");
        std::fs::write(
            home.join("config.json"),
            r#"{"model":"from-file","max_iterations":3,"max_output_tokens":128}"#,
        )
        .expect("seed config");

        let host = temp_home("host");
        let config = with_env(
            &[
                ("HOME", host.to_str()),
                (CHELA_HOME_ENV, home.to_str()),
                (MODEL_ENV, Some("from-env")),
                (MAX_ITERATIONS_ENV, Some("9")),
            ],
            || ChelaConfig::load().expect("config should load"),
        );

        // Env wins where set; the file still supplies what env does not override.
        assert_eq!(config.model(), "from-env");
        assert_eq!(config.loop_config().max_iterations, 9);
        assert_eq!(config.loop_config().max_output_tokens, 128);
        std::fs::remove_dir_all(home).expect("cleanup");
    }

    #[test]
    fn load_rejects_a_bad_env_override_even_with_a_valid_file() {
        let home = temp_home("env-invalid");
        std::fs::create_dir_all(&home).expect("home dir");
        std::fs::write(home.join("config.json"), r#"{"max_output_tokens":128}"#)
            .expect("seed config");

        let host = temp_home("host");
        let error = with_env(
            &[
                ("HOME", host.to_str()),
                (CHELA_HOME_ENV, home.to_str()),
                (MAX_OUTPUT_TOKENS_ENV, Some("0")),
            ],
            || ChelaConfig::load().expect_err("zero from env must be rejected"),
        );

        assert!(error.to_string().contains("greater than zero"), "{error}");
        std::fs::remove_dir_all(home).expect("cleanup");
    }

    #[test]
    fn load_rejects_relative_home() {
        for home in [Some("rel/path"), Some(""), None] {
            with_env(
                &[
                    ("HOME", home),
                    (CHELA_HOME_ENV, Some("/tmp/explicit-chela")),
                ],
                || {
                    let error = ChelaConfig::load().unwrap_err();
                    assert!(matches!(error, ConfigError::Field { key: "HOME", .. }));
                    assert!(error.to_string().contains("absolute"));
                    assert!(error
                        .to_string()
                        .contains("does not fall back to the passwd entry"));
                },
            );
            with_env(&[("HOME", home), (CHELA_HOME_ENV, None)], || {
                assert!(default_home().is_err());
            });
        }
    }

    // -------------------------------------------------------------- default_home

    #[test]
    fn default_home_prefers_chela_home() {
        let resolved = with_env(&[(CHELA_HOME_ENV, Some("/tmp/explicit-chela"))], || {
            default_home().expect("explicit home should resolve")
        });
        assert_eq!(resolved, PathBuf::from("/tmp/explicit-chela"));
    }

    #[test]
    fn default_home_fails_closed_without_home() {
        // Regression for PR #20 review F7: this used to return a RELATIVE ./.chela,
        // putting the credential store inside the model-visible workspace.
        let _guard = crate::test_env_lock();
        let saved_home = std::env::var("HOME").ok();
        let saved_chela = std::env::var(CHELA_HOME_ENV).ok();
        std::env::remove_var(CHELA_HOME_ENV);
        std::env::remove_var("HOME");

        let outcome = default_home();

        if let Some(value) = saved_home {
            std::env::set_var("HOME", value);
        }
        if let Some(value) = saved_chela {
            std::env::set_var(CHELA_HOME_ENV, value);
        }

        let error = outcome.expect_err("must refuse to guess a credential directory");
        assert!(error.to_string().contains("refusing to guess"), "{error}");
    }

    /// chela#157 (c483.1): a relative CHELA_HOME is refused, not resolved against the cwd;
    /// an absolute HOME does not rescue it, and the message does not echo the value.
    #[test]
    fn default_home_refuses_a_relative_chela_home() {
        for chela in ["rel-chela", "./.chela", "..", "sub/dir"] {
            with_env(
                &[
                    ("HOME", Some("/tmp/host-home")),
                    (CHELA_HOME_ENV, Some(chela)),
                ],
                || {
                    let error = default_home().expect_err(chela);
                    assert!(
                        matches!(
                            error,
                            ConfigError::Field {
                                key: CHELA_HOME_ENV,
                                ..
                            }
                        ),
                        "{chela}: {error}"
                    );
                    let shown = error.to_string();
                    assert!(shown.contains("not an absolute path"), "{shown}");
                    assert!(shown.contains("model-visible workspace"), "{shown}");
                    assert!(!shown.contains(chela), "{shown}");
                    assert!(ChelaConfig::defaults().is_err(), "{chela}");
                    assert!(ChelaConfig::load().is_err(), "{chela}");
                    assert!(event_log_path("a", "s", 0).is_err(), "{chela}");
                },
            );
        }
        let empty = with_env(
            &[("HOME", Some("/tmp/host-home")), (CHELA_HOME_ENV, Some(""))],
            default_home,
        );
        assert_eq!(
            empty.expect("empty falls back"),
            PathBuf::from("/tmp/host-home/.chela")
        );
    }

    // ---------------------------------------------------------- event_log_path (chela#181)

    #[test]
    fn event_log_path_places_the_session_and_timestamp_under_chela_home_logs() {
        let resolved = with_env(&[(CHELA_HOME_ENV, Some("/tmp/explicit-chela"))], || {
            event_log_path("devops", "bench-run", 1_786_178_220).expect("event_log_path")
        });
        let pid = std::process::id();
        assert_eq!(
            resolved,
            PathBuf::from(format!(
                "/tmp/explicit-chela/logs/events-devops-bench-run-20260808T083700-{pid}.jsonl"
            ))
        );
    }

    #[test]
    fn event_log_path_includes_the_pid_so_same_second_runs_do_not_collide() {
        // Two calls in the same test (same process, same second) must still land on the
        // SAME filename here (pid is constant within a process) — the collision this guards
        // against is across DIFFERENT processes started in the same second, which this test
        // cannot simulate directly. What it does prove: the pid is actually IN the filename,
        // not decorative text in a doc comment that the code never reads.
        let resolved = with_env(&[(CHELA_HOME_ENV, Some("/tmp/explicit-chela"))], || {
            event_log_path("devops", "bench-run", 1_786_178_220).expect("event_log_path")
        });
        let file_name = resolved
            .file_name()
            .and_then(|name| name.to_str())
            .expect("file name");
        assert!(
            file_name.ends_with(&format!("-{}.jsonl", std::process::id())),
            "{file_name}"
        );
    }

    // ---------------------------------------------------- sanitize_session_name (chela#181)

    #[test]
    fn event_log_path_rejects_a_path_traversal_session_name() {
        let pid = std::process::id();
        for attempt in [
            "../../../etc/cron.d/evil",
            "..",
            ".",
            "",
            "a/b",
            "a\\b",
            "/etc/passwd",
        ] {
            let resolved = with_env(&[(CHELA_HOME_ENV, Some("/tmp/explicit-chela"))], || {
                event_log_path(attempt, "sess", 1_786_178_220).expect("event_log_path")
            });
            assert_eq!(
                resolved,
                PathBuf::from(format!(
                    "/tmp/explicit-chela/logs/events-chela-sess-20260808T083700-{pid}.jsonl"
                )),
                "agent_id {attempt:?} must fall back to the safe default, not escape \
                 ~/.chela/logs"
            );
        }
    }

    #[test]
    fn event_log_path_keeps_an_ordinary_session_name_unchanged() {
        let pid = std::process::id();
        let resolved = with_env(&[(CHELA_HOME_ENV, Some("/tmp/explicit-chela"))], || {
            event_log_path("devops", "bench-run_2", 1_786_178_220).expect("event_log_path")
        });
        assert_eq!(
            resolved,
            PathBuf::from(format!(
                "/tmp/explicit-chela/logs/events-devops-bench-run_2-20260808T083700-{pid}.jsonl"
            )),
            "a session name that is already safe must pass through untouched"
        );
    }

    #[test]
    fn event_log_path_propagates_a_missing_home_like_default_home() {
        // Mirrors `default_home_fails_closed_without_home` exactly: this must fail the same
        // way `default_home` does, not invent a relative fallback of its own.
        let _guard = crate::test_env_lock();
        let saved_home = std::env::var("HOME").ok();
        let saved_chela = std::env::var(CHELA_HOME_ENV).ok();
        std::env::remove_var(CHELA_HOME_ENV);
        std::env::remove_var("HOME");

        let outcome = event_log_path("chela", "sess", 0);

        if let Some(value) = saved_home {
            std::env::set_var("HOME", value);
        }
        if let Some(value) = saved_chela {
            std::env::set_var(CHELA_HOME_ENV, value);
        }

        let error = outcome.expect_err("must refuse to guess like default_home");
        assert!(error.to_string().contains("refusing to guess"), "{error}");
    }

    // ------------------------------------------ event_log_config_if_enabled (chela#280)

    #[test]
    fn event_log_config_returns_none_when_event_log_not_set() {
        with_env(&[("CHELA_EVENT_LOG", None)], || {
            let result = event_log_config_if_enabled(0).expect("no error");
            assert!(
                result.is_none(),
                "must be None when CHELA_EVENT_LOG is unset"
            );
        });
    }

    #[test]
    fn event_log_config_defaults_agent_id() {
        with_env(
            &[
                (CHELA_HOME_ENV, Some("/tmp/explicit-chela")),
                ("CHELA_EVENT_LOG", Some("1")),
                ("CHELA_AGENT_ID", None),
            ],
            || {
                let config = event_log_config_if_enabled(0)
                    .expect("no error")
                    .expect("Some");
                assert_eq!(config.agent_id, "chela", "must default to chela");
            },
        );
    }

    #[test]
    fn event_log_config_reads_agent_id_from_env() {
        with_env(
            &[
                (CHELA_HOME_ENV, Some("/tmp/explicit-chela")),
                ("CHELA_EVENT_LOG", Some("1")),
                ("CHELA_AGENT_ID", Some("devops")),
            ],
            || {
                let config = event_log_config_if_enabled(0)
                    .expect("no error")
                    .expect("Some");
                assert_eq!(config.agent_id, "devops");
            },
        );
    }

    #[test]
    fn event_log_config_log_prompts_gated_by_env() {
        with_env(
            &[
                (CHELA_HOME_ENV, Some("/tmp/explicit-chela")),
                ("CHELA_EVENT_LOG", Some("1")),
                ("CHELA_LOG_PROMPTS", None),
            ],
            || {
                let config = event_log_config_if_enabled(0)
                    .expect("no error")
                    .expect("Some");
                assert!(
                    !config.log_prompts,
                    "must be false when CHELA_LOG_PROMPTS not set"
                );
            },
        );
        with_env(
            &[
                (CHELA_HOME_ENV, Some("/tmp/explicit-chela")),
                ("CHELA_EVENT_LOG", Some("1")),
                ("CHELA_LOG_PROMPTS", Some("1")),
            ],
            || {
                let config = event_log_config_if_enabled(0)
                    .expect("no error")
                    .expect("Some");
                assert!(config.log_prompts, "must be true when CHELA_LOG_PROMPTS=1");
            },
        );
    }

    #[test]
    fn event_log_path_includes_agent_id_in_filename() {
        let resolved = with_env(&[(CHELA_HOME_ENV, Some("/tmp/explicit-chela"))], || {
            event_log_path("trading", "sess", 1_786_178_220).expect("event_log_path")
        });
        let file_name = resolved
            .file_name()
            .and_then(|n| n.to_str())
            .expect("file name");
        assert!(
            file_name.starts_with("events-trading-"),
            "filename must include agent_id: {file_name}"
        );
    }

    // --------------------------------------------------------- mcp_servers (chela#186)

    #[test]
    fn applies_mcp_servers_from_config_file() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({
                    "mcp_servers": {
                        "oracle-v3": {
                            "command": "npx",
                            "args": ["-y", "mcp-remote", "https://example.test/oracle"],
                            "env": {"API_KEY": "test123"},
                            "cwd": "/tmp/oracle",
                            "timeout_secs": 60
                        },
                        "ck": {
                            "command": "ck",
                            "args": ["stdio"]
                        }
                    }
                }),
                &PathBuf::from("config.json"),
            )
            .expect("mcp_servers config should apply");

        assert_eq!(config.mcp_servers().len(), 2);

        let oracle = &config.mcp_servers()["oracle-v3"];
        assert_eq!(oracle.command.as_deref(), Some("npx"));
        assert!(oracle.url.is_none());
        assert_eq!(
            oracle.args,
            vec!["-y", "mcp-remote", "https://example.test/oracle"]
        );
        assert_eq!(oracle.env.get("API_KEY").unwrap(), "test123");
        assert_eq!(oracle.cwd.as_deref(), Some("/tmp/oracle"));
        assert_eq!(oracle.timeout_secs, Some(60));
        assert!(oracle.autoload);

        let ck = &config.mcp_servers()["ck"];
        assert_eq!(ck.command.as_deref(), Some("ck"));
        assert!(ck.url.is_none());
        assert_eq!(ck.args, vec!["stdio"]);
        assert!(ck.env.is_empty());
        assert!(ck.cwd.is_none());
        assert!(ck.timeout_secs.is_none());
    }

    #[test]
    fn disabled_skills_parse_good_and_reject_bad() {
        let apply = |value: serde_json::Value| {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config
                .apply_file(&json!({"disabled_skills": value}), &PathBuf::from("c.json"))
                .map(|()| config)
        };
        assert!(ChelaConfig::defaults_in(nowhere())
            .disabled_skills()
            .is_empty());
        let config = apply(json!(["recap", "prp-core:prp-plan", "recap"])).unwrap();
        let names: Vec<_> = config
            .disabled_skills()
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(names, ["prp-core:prp-plan", "recap"]);
        assert!(apply(json!([])).unwrap().disabled_skills().is_empty());
        let too_many: Vec<String> = (0..257).map(|n| format!("s{n}")).collect();
        for bad in [
            json!("recap"),
            json!({"recap": true}),
            json!([1]),
            json!(["Recap"]),
            json!(["-x"]),
            json!(["a/b"]),
            json!([""]),
            json!(["a".repeat(65)]),
            json!(too_many),
        ] {
            match apply(bad) {
                Err(ConfigError::Field { key, message }) => {
                    assert_eq!(key, "disabled_skills");
                    assert!(!message.contains("Recap"), "{message}");
                }
                other => panic!("expected a field error, got {:?}", other.map(|_| ())),
            }
        }
        let max: Vec<String> = (0..256).map(|n| format!("s{n}")).collect();
        assert_eq!(apply(json!(max)).unwrap().disabled_skills().len(), 256);
    }

    #[test]
    fn mcp_servers_defaults_to_empty() {
        let config = ChelaConfig::defaults_in(nowhere());
        assert!(config.mcp_servers().is_empty());
    }

    #[test]
    fn mcp_servers_absent_in_file_stays_empty() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(&json!({"model": "test"}), &PathBuf::from("config.json"))
            .expect("config without mcp_servers should apply");
        assert!(config.mcp_servers().is_empty());
    }

    #[test]
    fn mcp_servers_empty_object_produces_empty_map() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(&json!({"mcp_servers": {}}), &PathBuf::from("config.json"))
            .expect("empty mcp_servers should apply");
        assert!(config.mcp_servers().is_empty());
    }

    #[test]
    fn mcp_servers_rejects_missing_command() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let error = config
            .apply_file(
                &json!({"mcp_servers": {"bad": {"args": ["test"]}}}),
                &PathBuf::from("config.json"),
            )
            .expect_err("missing command must be rejected");
        assert!(error.to_string().contains("command"));
    }

    #[test]
    fn mcp_servers_url_only_entry_parses() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({
                    "mcp_servers": {
                        "soul-mcp": {"url": "https://example.test/mcp", "timeout_secs": 15}
                    }
                }),
                &PathBuf::from("config.json"),
            )
            .expect("url-only entry should apply");
        let soul = &config.mcp_servers()["soul-mcp"];
        assert_eq!(soul.url.as_deref(), Some("https://example.test/mcp"));
        assert!(soul.command.is_none());
        assert!(soul.args.is_empty());
        assert!(soul.cwd.is_none());
        assert_eq!(soul.timeout_secs, Some(15));
    }

    #[test]
    fn mcp_servers_rejects_both_command_and_url() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let error = config
            .apply_file(
                &json!({
                    "mcp_servers": {
                        "bad": {
                            "command": "npx",
                            "url": "https://example.test/mcp"
                        }
                    }
                }),
                &PathBuf::from("config.json"),
            )
            .expect_err("both command and url must be rejected");
        let msg = error.to_string();
        assert!(msg.contains("both"), "message should mention both: {msg}");
        assert!(msg.contains("command"));
        assert!(msg.contains("url"));
    }

    #[test]
    fn mcp_servers_rejects_neither_command_nor_url() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let error = config
            .apply_file(
                &json!({"mcp_servers": {"bad": {"args": ["x"], "env": {"K": "V"}}}}),
                &PathBuf::from("config.json"),
            )
            .expect_err("neither command nor url must be rejected");
        let msg = error.to_string();
        assert!(
            msg.contains("'command' or 'url'"),
            "message should name both fields: {msg}"
        );
    }

    #[test]
    fn mcp_servers_rejects_non_object_entry() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let error = config
            .apply_file(
                &json!({"mcp_servers": {"bad": "not-an-object"}}),
                &PathBuf::from("config.json"),
            )
            .expect_err("non-object entry must be rejected");
        assert!(error.to_string().contains("must be an object"));
    }

    #[test]
    fn mcp_servers_rejects_non_numeric_timeout() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let error = config
            .apply_file(
                &json!({"mcp_servers": {"srv": {"command": "test", "timeout_secs": "thirty"}}}),
                &PathBuf::from("config.json"),
            )
            .expect_err("string timeout_secs must be rejected");
        assert!(error.to_string().contains("timeout_secs"));
    }

    // ---------------------------------------------------------- autoload (#578)

    #[test]
    fn mcp_servers_autoload_defaults_to_true() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({"mcp_servers": {"srv": {"command": "test"}}}),
                &PathBuf::from("config.json"),
            )
            .expect("config should apply");
        assert!(config.mcp_servers()["srv"].autoload);
    }

    #[test]
    fn mcp_servers_autoload_null_defaults_to_true() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({"mcp_servers": {"srv": {"command": "test", "autoload": null}}}),
                &PathBuf::from("config.json"),
            )
            .expect("config should apply");
        assert!(config.mcp_servers()["srv"].autoload);
    }

    #[test]
    fn mcp_servers_autoload_true() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({"mcp_servers": {"srv": {"command": "test", "autoload": true}}}),
                &PathBuf::from("config.json"),
            )
            .expect("config should apply");
        assert!(config.mcp_servers()["srv"].autoload);
    }

    #[test]
    fn mcp_servers_autoload_false() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({"mcp_servers": {"srv": {"command": "test", "autoload": false}}}),
                &PathBuf::from("config.json"),
            )
            .expect("config should apply");
        assert!(!config.mcp_servers()["srv"].autoload);
    }

    #[test]
    fn mcp_servers_rejects_non_bool_autoload() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let error = config
            .apply_file(
                &json!({"mcp_servers": {"srv": {"command": "test", "autoload": "yes"}}}),
                &PathBuf::from("config.json"),
            )
            .expect_err("string autoload must be rejected");
        assert!(error.to_string().contains("autoload"));
    }

    // chela#157 item 248: the child allowlist key is opt-in and strictly boolean.
    #[test]
    fn mcp_servers_allow_in_children_key() {
        let apply = |entry: serde_json::Value| {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config
                .apply_file(
                    &json!({"mcp_servers": {"srv": entry}}),
                    &PathBuf::from("config.json"),
                )
                .map(|()| config.mcp_servers()["srv"].allow_in_children)
        };
        assert_eq!(apply(json!({"command": "codex"})).ok(), Some(false));
        let null = json!({"command": "codex", "allow_in_children": null});
        assert_eq!(apply(null).ok(), Some(false));
        let on = json!({"command": "codex", "allow_in_children": true});
        assert_eq!(apply(on).ok(), Some(true));
        let text = json!({"command": "codex", "allow_in_children": "true"});
        let error = apply(text).expect_err("a string is not a boolean");
        assert!(error.to_string().contains("allow_in_children"), "{error}");
        let number = json!({"command": "codex", "allow_in_children": 1});
        assert!(apply(number).is_err(), "a number is not a boolean");
    }

    // ---------------------------------------------------------- verify config (#287)

    #[test]
    fn verify_config_defaults() {
        let config = ChelaConfig::defaults_in(nowhere());
        let verify = config.verify_config();
        assert!(!verify.verify_before_done);
        assert!(verify.verify_commands.is_empty());
        assert!(verify.verify_require_all_acs);
        assert_eq!(verify.max_verify_attempts, DEFAULT_MAX_VERIFY_ATTEMPTS);
        assert!(verify.test_after_edit.is_none());
    }

    #[test]
    fn verify_config_from_file() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({
                    "verify": {
                        "verify_before_done": true,
                        "verify_commands": ["cargo test", "cargo clippy"],
                        "verify_require_all_acs": false,
                        "max_verify_attempts": 3,
                        "test_after_edit": "cargo check"
                    }
                }),
                &PathBuf::from("config.json"),
            )
            .expect("verify config should apply");

        let verify = config.verify_config();
        assert!(verify.verify_before_done);
        assert_eq!(verify.verify_commands, vec!["cargo test", "cargo clippy"]);
        assert!(!verify.verify_require_all_acs);
        assert_eq!(verify.max_verify_attempts, 3);
        assert_eq!(verify.test_after_edit.as_deref(), Some("cargo check"));
    }

    #[test]
    fn verify_config_partial_file_keeps_defaults() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({
                    "verify": {
                        "verify_before_done": true
                    }
                }),
                &PathBuf::from("config.json"),
            )
            .expect("partial verify config should apply");

        let verify = config.verify_config();
        assert!(verify.verify_before_done);
        assert!(verify.verify_commands.is_empty());
        assert!(verify.verify_require_all_acs);
        assert_eq!(verify.max_verify_attempts, DEFAULT_MAX_VERIFY_ATTEMPTS);
        assert!(verify.test_after_edit.is_none());
    }

    #[test]
    fn verify_config_rejects_non_object() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let error = config
            .apply_file(
                &json!({"verify": "not-an-object"}),
                &PathBuf::from("config.json"),
            )
            .expect_err("non-object verify must be rejected");
        assert!(error.to_string().contains("expected an object"));
    }

    #[test]
    fn verify_config_rejects_non_string_command() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let error = config
            .apply_file(
                &json!({"verify": {"verify_commands": [42]}}),
                &PathBuf::from("config.json"),
            )
            .expect_err("non-string command must be rejected");
        assert!(error.to_string().contains("must be a string"));
    }

    #[test]
    fn verify_env_enables_verify() {
        with_env(&[(VERIFY_BEFORE_DONE_ENV, Some("1"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config.apply_env().expect("env should apply");
            assert!(config.verify_config().verify_before_done);
        });
        with_env(&[(VERIFY_BEFORE_DONE_ENV, Some("false"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config.apply_env().expect("env should apply");
            assert!(!config.verify_config().verify_before_done);
        });
    }

    #[test]
    fn verify_env_rejects_invalid_bool() {
        with_env(&[(VERIFY_BEFORE_DONE_ENV, Some("yes"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            let error = config.apply_env().expect_err("must reject invalid bool");
            assert!(error.to_string().contains("refusing to guess"));
        });
    }

    #[test]
    fn verify_env_commands_split_on_semicolon() {
        with_env(
            &[(VERIFY_COMMANDS_ENV, Some("cargo test ; cargo clippy"))],
            || {
                let mut config = ChelaConfig::defaults_in(nowhere());
                config.apply_env().expect("env should apply");
                assert_eq!(
                    config.verify_config().verify_commands,
                    vec!["cargo test", "cargo clippy"]
                );
            },
        );
    }

    #[test]
    fn verify_env_test_after_edit() {
        with_env(&[(TEST_AFTER_EDIT_ENV, Some("cargo check"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config.apply_env().expect("env should apply");
            assert_eq!(
                config.verify_config().test_after_edit.as_deref(),
                Some("cargo check")
            );
        });
    }

    #[test]
    fn verify_env_max_attempts() {
        with_env(&[(MAX_VERIFY_ATTEMPTS_ENV, Some("3"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config.apply_env().expect("env should apply");
            assert_eq!(config.verify_config().max_verify_attempts, 3);
        });
    }

    #[test]
    fn verify_env_max_attempts_allows_zero() {
        with_env(&[(MAX_VERIFY_ATTEMPTS_ENV, Some("0"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config
                .apply_env()
                .expect("zero must be accepted for verify — it disables the gate");
            assert_eq!(config.verify_config().max_verify_attempts, 0);
        });
    }

    #[test]
    fn verify_config_absent_in_file_stays_default() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(&json!({"model": "test"}), &PathBuf::from("config.json"))
            .expect("config without verify should apply");
        assert!(!config.verify_config().verify_before_done);
        assert!(config.verify_config().verify_commands.is_empty());
    }

    // -------------------------------------------------- budget config (#286)

    #[test]
    fn paid_budget_unset_has_no_ledger() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let home = nowhere();
        config
            .apply_file(&json!({"task_budget_usd": 5}), Path::new("config.json"))
            .unwrap();
        assert!(config.paid_budget_ledger().unwrap().is_none());
        assert_eq!(config.paid_budget().warn_percent, [50, 80, 95]);
        assert!(!home.join(".chela/budget.db").exists());
        config.paid_budget.period_cap_micros = Some(1);
        assert!(config.paid_budget_ledger().is_err());
    }

    /// chela#43 P3-a2b-2 (D-a): `subagent_budget_share` defaults to 0.25, takes a JSON number,
    /// clamps above 1 to 1 and refuses zero, a negative or a non-number (chela#149 A2-B6).
    #[test]
    fn subagent_budget_share_defaults_parses_and_clamps() {
        let path = Path::new("config.json");
        let mut config = ChelaConfig::defaults_in(nowhere());
        assert_eq!(config.subagent_budget_share(), 0.25);
        for (given, want) in [(0.5, 0.5), (1.0, 1.0), (1.5, 1.0), (2.0, 1.0)] {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config
                .apply_file(&json!({"subagent_budget_share": given}), path)
                .unwrap();
            assert_eq!(config.subagent_budget_share(), want, "{given}");
        }
        // A2-B6: zero, negative and non-numbers are config errors, never the default share
        // (JSON has no NaN literal; a non-finite f64 cannot reach the parser).
        for given in [json!(0.0), json!(-1.0), json!(-0.0), json!("half")] {
            let err = config
                .apply_file(&json!({"subagent_budget_share": given}), path)
                .unwrap_err();
            assert!(err.to_string().contains("subagent_budget_share"), "{err}");
            assert_eq!(config.subagent_budget_share(), 0.25, "{given}");
        }
    }

    #[test]
    fn paid_budget_mode_is_strict() {
        use chela_context::paid_budget::BudgetMode;
        let mut config = ChelaConfig::defaults_in(nowhere());
        assert_eq!(config.paid_budget().mode, BudgetMode::Enforce);
        let path = Path::new("config.json");
        let unknown = config
            .apply_file(&json!({"paid_budget_mode": "observe"}), path)
            .unwrap_err();
        assert!(unknown.to_string().contains("paid_budget_mode"));
        with_env(&[("CHELA_PAID_BUDGET_MODE", Some(""))], || {
            let empty = config.apply_env().unwrap_err();
            assert!(empty.to_string().contains("CHELA_PAID_BUDGET_MODE"));
        });
        with_env(&[("CHELA_PAID_BUDGET_MODE", Some("warn"))], || {
            config.apply_env().unwrap();
            assert_eq!(config.paid_budget().mode, BudgetMode::Warn);
        });
    }

    #[test]
    fn paid_budget_file_and_env_precedence() {
        with_env(
            &[
                ("CHELA_PAID_BUDGET_USD_PER_PERIOD", Some("0.05")),
                ("CHELA_TASK_BUDGET_USD", Some("0.000001")),
                ("CHELA_PAID_BUDGET_PERIOD", Some("month")),
                ("CHELA_PAID_BUDGET_WARN_PERCENT", Some("[60,90]")),
            ],
            || {
                let mut config = ChelaConfig::defaults_in(nowhere());
                config
                    .apply_file(
                        &json!({
                            "paid_budget_usd_per_period": 100,
                            "task_budget_usd": 5,
                            "paid_budget_period": "month",
                            "paid_budget_warn_percent": [50, 80, 95],
                        }),
                        Path::new("config.json"),
                    )
                    .unwrap();
                assert_eq!(config.paid_budget().period_cap_micros, Some(100_000_000));
                config.apply_env().unwrap();
                assert_eq!(config.paid_budget().period_cap_micros, Some(50_000));
                assert_eq!(config.paid_budget().task_cap_micros, Some(1));
                assert_eq!(config.paid_budget().warn_percent, [60, 90]);
            },
        );
    }

    fn load_budget_fixture(root: &Path, profile: &str, cap: Option<f64>) -> ChelaConfig {
        let home = root.join(profile);
        std::fs::create_dir_all(&home).unwrap();
        if let Some(cap) = cap {
            std::fs::write(
                home.join("config.json"),
                json!({"paid_budget_usd_per_period": cap}).to_string(),
            )
            .unwrap();
        }
        ChelaConfig::load_from(ChelaConfig::defaults_in(home), root.to_path_buf()).unwrap()
    }

    fn host_cap_fixture(root: &Path) {
        std::fs::create_dir_all(root.join(".chela")).unwrap();
        std::fs::write(root.join(".chela/config.toml"), "[paid_budget]\npaid_budget_usd_per_period = 1.00\npaid_budget_warn_percent = [60, 90]\n").unwrap();
    }

    fn assert_host_policy_error(
        fixture: &str,
        contents: Option<&str>,
        expected: &[&str],
    ) -> String {
        let root = temp_home(fixture);
        let path = root.join(".chela/config.toml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let read_error = if let Some(contents) = contents {
            std::fs::write(&path, contents).unwrap();
            None
        } else {
            std::fs::create_dir(&path).unwrap();
            Some(std::fs::read_to_string(&path).unwrap_err().to_string())
        };
        let result = with_env(&[], || {
            ChelaConfig::load_from(ChelaConfig::defaults_in(root.join("profile")), root.clone())
        });
        std::fs::remove_dir_all(root).unwrap();
        let Err(super::ConfigError::Parse {
            path: actual,
            message,
        }) = result
        else {
            panic!("expected a host policy parse error");
        };
        assert_eq!(actual, path);
        if let Some(read_error) = read_error {
            assert!(
                message.contains(&read_error),
                "missing I/O cause: {message}"
            );
        }
        for needle in expected {
            assert!(
                message.contains(needle),
                "expected {needle:?} in {message:?}"
            );
        }
        message
    }

    #[test]
    fn warn_percent_validation() {
        let root = temp_home("warnings");
        let profile = root.join("profile");
        let host_policy = root.join(".chela/config.toml");
        std::fs::create_dir_all(&profile).unwrap();
        std::fs::create_dir_all(host_policy.parent().unwrap()).unwrap();
        let load =
            || ChelaConfig::load_from(ChelaConfig::defaults_in(profile.clone()), root.clone());
        let local_policy = profile.join("config.json");
        for (value, expected) in [
            ("[]", None),
            ("[0]", None),
            ("[101]", None),
            ("[90,50,90]", Some(vec![50, 90])),
        ] {
            let check = |result: Result<ChelaConfig, ConfigError>| match &expected {
                Some(percentages) => {
                    assert_eq!(&result.unwrap().paid_budget().warn_percent, percentages)
                }
                None => assert!(result
                    .unwrap_err()
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("paid_budget_warn_percent")),
            };
            std::fs::write(
                &local_policy,
                format!(r#"{{"paid_budget_warn_percent":{value}}}"#),
            )
            .unwrap();
            check(with_env(&[], load));
            std::fs::remove_file(&local_policy).unwrap();
            check(with_env(
                &[("CHELA_PAID_BUDGET_WARN_PERCENT", Some(value))],
                load,
            ));
            std::fs::write(
                &host_policy,
                format!("[paid_budget]\npaid_budget_warn_percent = {value}"),
            )
            .unwrap();
            check(with_env(&[], load));
            std::fs::remove_file(&host_policy).unwrap();
        }
        for (field, value) in [
            ("paid_budget_usd_per_period", json!(-1)),
            ("paid_budget_period", json!("mont")),
        ] {
            std::fs::write(&local_policy, json!({ (field): value }).to_string()).unwrap();
            assert!(
                matches!(with_env(&[], load), Err(ConfigError::Field { key, .. }) if key == field)
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Runs one host paid-budget mode case in a child test process and returns
    /// (mode, stderr). The notice is an `eprintln!`, which the test harness swallows in-process.
    fn host_mode_case(profile_mode: &str, host_toml: &str) -> (String, String) {
        let name = "config::tests::host_mode_case_child";
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env("CHELA_TEST_HOST_MODE_PROFILE", profile_mode)
            .env("CHELA_TEST_HOST_MODE_TOML", host_toml)
            .output()
            .unwrap();
        assert!(output.status.success(), "child failed: {output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mode = stdout
            .lines()
            // Serial libtest prints `test <name> ... ` with no newline before the child's
            // output, so the marker can sit mid-line; match it anywhere in the line.
            .find_map(|line| line.split_once("HOST_MODE=").map(|(_, mode)| mode.trim()))
            .unwrap_or_else(|| panic!("child printed no mode: {stdout}"))
            .to_owned();
        (mode, String::from_utf8_lossy(&output.stderr).into_owned())
    }

    /// Child half of `host_mode_case`: a no-op unless the parent set the case env.
    #[test]
    fn host_mode_case_child() {
        let (Ok(profile_mode), Ok(host_toml)) = (
            std::env::var("CHELA_TEST_HOST_MODE_PROFILE"),
            std::env::var("CHELA_TEST_HOST_MODE_TOML"),
        ) else {
            return;
        };
        let root = temp_home("host-mode-child");
        std::fs::create_dir_all(root.join(".chela")).unwrap();
        std::fs::create_dir_all(root.join("profile")).unwrap();
        std::fs::write(root.join(".chela/config.toml"), host_toml).unwrap();
        std::fs::write(
            root.join("profile/config.json"),
            json!({"paid_budget_mode": profile_mode}).to_string(),
        )
        .unwrap();
        let config = with_env(&[], || {
            ChelaConfig::load_from(ChelaConfig::defaults_in(root.join("profile")), root.clone())
                .unwrap()
        });
        std::fs::remove_dir_all(root).unwrap();
        println!("HOST_MODE={:?}", config.paid_budget().mode);
    }

    /// chela#1275: a profile `warn` never survives a host policy that sets a cap.
    #[test]
    fn host_cap_overrides_profile_warn_to_enforce_with_notice() {
        let (mode, stderr) =
            host_mode_case("warn", "[paid_budget]\npaid_budget_usd_per_period = 1.00\n");
        assert_eq!(mode, "Enforce");
        assert!(
            stderr.contains("[chela] paid_budget_mode overridden by host policy"),
            "{stderr}"
        );
    }

    /// chela#1275: a host policy that sets `warn` explicitly is honoured.
    #[test]
    fn host_explicit_warn_is_honoured() {
        let toml =
            "[paid_budget]\npaid_budget_usd_per_period = 1.00\npaid_budget_mode = \"warn\"\n";
        let (mode, stderr) = host_mode_case("enforce", toml);
        assert_eq!(mode, "Warn");
        assert!(stderr.contains("overridden by host policy"), "{stderr}");
        let (mode, stderr) = host_mode_case("warn", toml);
        assert_eq!(mode, "Warn");
        assert!(!stderr.contains("overridden by host policy"), "{stderr}");
    }

    #[test]
    fn temp_home_is_unique_per_process_and_call() {
        let (a, b) = (temp_home("x"), temp_home("x"));
        assert_ne!(a, b);
        assert!(
            a.to_string_lossy()
                .contains(&format!("-{}-", std::process::id())),
            "{a:?}"
        );
    }

    /// D5 pin: with no host policy, a local `warn` stays `warn` (documented in PAID-BUDGET.md).
    #[test]
    fn local_warn_without_host_policy_stays_warn() {
        let (mode, stderr) = host_mode_case("warn", "");
        assert_eq!(mode, "Warn");
        assert!(!stderr.contains("overridden by host policy"), "{stderr}");
    }

    #[test]
    #[cfg(unix)]
    fn host_policy_dangling_symlink_is_rejected() {
        let root = temp_home("dangling-host-policy");
        let path = root.join(".chela/config.toml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(root.join("missing"), &path).unwrap();
        let result = with_env(&[], || {
            ChelaConfig::load_from(ChelaConfig::defaults_in(root.join("profile")), root.clone())
        });
        std::fs::remove_dir_all(root).unwrap();
        assert!(
            matches!(result, Err(ConfigError::Parse { path: actual, message }) if actual == path && message.contains("dangling symlink"))
        );
    }

    #[test]
    fn host_policy_rejects_malformed_toml() {
        assert_host_policy_error("malformed", Some("[paid_budget\n"), &["line 1", "column"]);
        let message = assert_host_policy_error(
            "malformed-secret",
            Some("paid_budget_usd = \"sk-SECRET"),
            &["line 1", "column"],
        );
        assert!(!message.contains("sk-SECRET"), "{message}");
    }

    #[test]
    fn host_policy_rejects_wrong_value_type() {
        assert_host_policy_error(
            "wrong-value-type",
            Some("[paid_budget]\npaid_budget_usd_per_period = '1.00'"),
            &["paid_budget_usd_per_period", "nonnegative USD"],
        );
    }

    #[test]
    fn host_policy_rejects_negative_cap() {
        assert_host_policy_error(
            "negative-cap",
            Some("[paid_budget]\npaid_budget_usd_per_period = -1.00"),
            &["paid_budget_usd_per_period", "nonnegative USD"],
        );
    }

    #[test]
    fn host_policy_rejects_unreadable_path() {
        assert_host_policy_error("host-policy-directory", None, &["could not read"]);
    }

    #[test]
    fn host_policy_rejects_non_table() {
        assert_host_policy_error(
            "not-table",
            Some("paid_budget = 1"),
            &["paid_budget must be a table"],
        );
    }

    #[test]
    fn host_policy_rejects_unknown_nested_keys() {
        for key in [
            "paid_budget_usd_per_perod",
            "task_budget_usd",
            "paid_budget_period",
        ] {
            assert_host_policy_error(
                key,
                Some(&format!("[paid_budget]\n{key} = 1")),
                &["unknown key", key, "[paid_budget]"],
            );
        }
    }

    #[test]
    fn host_policy_rejects_unknown_top_level_keys() {
        for (contents, key) in [
            (
                "paid_budget_usd_per_period = 1",
                "paid_budget_usd_per_period",
            ),
            ("[paid-budget]", "paid-budget"),
            ("[paidbudget]", "paidbudget"),
        ] {
            assert_host_policy_error(key, Some(contents), &["unknown top-level key", key]);
        }
    }

    #[test]
    fn host_policy_missing_file_is_allowed() {
        with_env(&[], || {
            let root = temp_home("missing-host-policy");
            let config = load_budget_fixture(&root, "profile", None);
            assert!(config.paid_budget().period_cap_micros.is_none());
            assert!(config.paid_budget_ledger().unwrap().is_none());
            std::fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn host_policy_warn_percent_without_cap_applies() {
        with_env(&[], || {
            let root = temp_home("host-warnings-without-cap");
            std::fs::create_dir_all(root.join(".chela")).unwrap();
            std::fs::write(
                root.join(".chela/config.toml"),
                "[paid_budget]\npaid_budget_warn_percent = [50]",
            )
            .unwrap();
            let config = load_budget_fixture(&root, "profile", None);
            std::fs::remove_dir_all(root).unwrap();
            assert_eq!(config.paid_budget().warn_percent, [50]);
            assert!(config.paid_budget().period_cap_micros.is_none());
        });
    }

    #[test]
    fn host_policy_cap_uses_default_warning_percentages() {
        with_env(&[("CHELA_PAID_BUDGET_WARN_PERCENT", Some("[10]"))], || {
            let root = temp_home("default-host-warnings");
            std::fs::create_dir_all(root.join(".chela")).unwrap();
            std::fs::write(
                root.join(".chela/config.toml"),
                "[paid_budget]\npaid_budget_usd_per_period = 1",
            )
            .unwrap();
            let config = load_budget_fixture(&root, "profile", None);
            std::fs::remove_dir_all(root).unwrap();
            assert_eq!(config.paid_budget().period_cap_micros, Some(1_000_000));
            assert_eq!(config.paid_budget().warn_percent, [50, 80, 95]);
        });
    }

    #[test]
    fn b13_profiles_share_host_ceiling() {
        use chela_context::paid_budget::{BudgetError, SendGuard};
        with_env(&[], || {
            let root = temp_home("b13");
            host_cap_fixture(&root);
            let a = load_budget_fixture(&root, "a", None);
            let b = load_budget_fixture(&root, "b", Some(2.0));
            assert_eq!(a.paid_budget().warn_percent, [60, 90]);
            let _reservation = a
                .paid_budget_ledger()
                .unwrap()
                .unwrap()
                .reserve(600_000)
                .unwrap();
            let ledger = b.paid_budget_ledger().unwrap().unwrap();
            let _reservation = ledger.reserve(400_000).unwrap();
            assert!(matches!(ledger.reserve(1), Err(BudgetError::Exhausted)));
            std::fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn b14_env_can_lower_host_and_profile_ceiling() {
        use chela_context::paid_budget::{BudgetError, SendGuard};
        with_env(
            &[("CHELA_PAID_BUDGET_USD_PER_PERIOD", Some("0.50"))],
            || {
                let root = temp_home("b14");
                host_cap_fixture(&root);
                let config = load_budget_fixture(&root, "profile", Some(0.75));
                let ledger = config.paid_budget_ledger().unwrap().unwrap();
                let _reservation = ledger.reserve(500_000).unwrap();
                assert!(matches!(ledger.reserve(1), Err(BudgetError::Exhausted)));
                std::fs::remove_dir_all(root).unwrap();
            },
        );
    }

    #[test]
    fn b15_profile_only_ceiling_does_not_enable_other_profile() {
        use chela_context::paid_budget::{BudgetError, SendGuard};
        with_env(
            &[("CHELA_PAID_BUDGET_USD_PER_PERIOD", Some("0.90"))],
            || {
                let root = temp_home("b15");
                std::fs::create_dir_all(root.join(".chela")).unwrap();
                let config = load_budget_fixture(&root, "limited", Some(0.50));
                let ledger = config.paid_budget_ledger().unwrap().unwrap();
                let _reservation = ledger.reserve(500_000).unwrap();
                assert!(matches!(ledger.reserve(1), Err(BudgetError::Exhausted)));
                std::env::remove_var("CHELA_PAID_BUDGET_USD_PER_PERIOD");
                assert!(load_budget_fixture(&root, "unlimited", None)
                    .paid_budget_ledger()
                    .unwrap()
                    .is_none());
                std::fs::remove_dir_all(root).unwrap();
            },
        );
    }

    #[test]
    fn budget_config_from_file() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({"budget_max_output_tokens": 500000}),
                &PathBuf::from("config.json"),
            )
            .expect("budget config should apply");
        assert_eq!(config.budget_max_output_tokens(), Some(500_000));
    }

    #[test]
    fn budget_config_from_env() {
        with_env(&[(BUDGET_MAX_OUTPUT_TOKENS_ENV, Some("250000"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config.apply_env().expect("env should apply");
            assert_eq!(config.budget_max_output_tokens(), Some(250_000));
        });
    }

    #[test]
    fn budget_config_absent_is_none() {
        let config = ChelaConfig::defaults_in(nowhere());
        assert!(config.budget_max_output_tokens().is_none());
    }

    #[test]
    fn budget_config_env_rejects_non_numeric() {
        with_env(&[(BUDGET_MAX_OUTPUT_TOKENS_ENV, Some("lots"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            let error = config.apply_env().expect_err("must reject non-numeric");
            assert!(error.to_string().contains("positive integer"), "{error}");
        });
    }

    #[test]
    fn budget_config_rejects_zero_from_file() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let error = config
            .apply_file(
                &json!({"budget_max_output_tokens": 0}),
                &PathBuf::from("config.json"),
            )
            .expect_err("zero budget must be rejected");
        assert!(error.to_string().contains("greater than zero"), "{error}");
    }

    #[test]
    fn budget_config_rejects_zero_from_env() {
        with_env(&[(BUDGET_MAX_OUTPUT_TOKENS_ENV, Some("0"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            let error = config
                .apply_env()
                .expect_err("zero budget must be rejected");
            assert!(error.to_string().contains("greater than zero"), "{error}");
        });
    }

    // ---- TierPolicy config (#286 Step 5) ------------------------------------------------

    #[test]
    fn tool_tiers_parsed_from_file() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({
                    "tool_tiers": {
                        "bash": "require_approval",
                        "http_fetch": "forbidden",
                        "read_file": "auto_allow"
                    }
                }),
                &PathBuf::from("config.json"),
            )
            .expect("tool_tiers should parse");
        assert_eq!(
            config.tool_tiers().get("bash"),
            Some(&chela_policy::ToolTier::RequireApproval)
        );
        assert_eq!(
            config.tool_tiers().get("http_fetch"),
            Some(&chela_policy::ToolTier::Forbidden)
        );
        assert_eq!(
            config.tool_tiers().get("read_file"),
            Some(&chela_policy::ToolTier::AutoAllow)
        );
    }

    #[test]
    fn tool_tiers_rejects_unknown_tier() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let err = config
            .apply_file(
                &json!({"tool_tiers": {"bash": "maybe"}}),
                &PathBuf::from("config.json"),
            )
            .expect_err("unknown tier must be rejected");
        assert!(err.to_string().contains("unknown tier"), "{err}");
    }

    #[test]
    fn tool_tiers_absent_is_empty() {
        let config = ChelaConfig::defaults_in(nowhere());
        assert!(config.tool_tiers().is_empty());
    }

    // ---- Memory config (#288) ------------------------------------------------

    #[test]
    fn memory_config_defaults() {
        let config = ChelaConfig::defaults_in(nowhere());
        let mem = config.memory();
        assert!(mem.servers.is_empty());
        assert!(mem.recall_enabled);
        assert!(!mem.learn_enabled);
        assert_eq!(mem.recall_max_chars, 2048);
        assert_eq!(mem.recall_timeout_secs, 8);
        assert_eq!(mem.learn_timeout_secs, 5);
    }

    #[test]
    fn memory_servers_parsed_from_file() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({
                    "memory_servers": {
                        "oracle-v3": {
                            "recall_tool": "arra_search",
                            "recall_args": {"limit": 3},
                            "learn_tool": "arra_learn",
                            "learn_args": {"project": "agent:chela"}
                        },
                        "soul-mcp": {
                            "recall_tool": "session_resume",
                            "recall_args": {"project": "agent:chela"},
                            "learn_tool": "session_handoff",
                            "learn_args": {"project": "agent:chela", "handoff_type": "checkpoint"}
                        }
                    }
                }),
                &PathBuf::from("config.json"),
            )
            .expect("memory_servers should parse");

        let mem = config.memory();
        assert_eq!(mem.servers.len(), 2);
        assert!(mem.recall_enabled);

        let oracle = mem
            .servers
            .iter()
            .find(|s| s.server == "oracle-v3")
            .unwrap();
        assert_eq!(oracle.recall_tool, "arra_search");
        assert_eq!(oracle.learn_tool, "arra_learn");
        assert_eq!(oracle.recall_args["limit"], 3);

        let soul = mem.servers.iter().find(|s| s.server == "soul-mcp").unwrap();
        assert_eq!(soul.recall_tool, "session_resume");
        assert_eq!(soul.learn_args["handoff_type"], "checkpoint");
    }

    #[test]
    fn memory_servers_missing_recall_tool_rejected() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let err = config
            .apply_file(
                &json!({"memory_servers": {"bad": {"learn_tool": "x"}}}),
                &PathBuf::from("config.json"),
            )
            .expect_err("missing recall_tool must be rejected");
        assert!(err.to_string().contains("recall_tool"), "{err}");
    }

    #[test]
    fn memory_servers_missing_learn_tool_rejected() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let err = config
            .apply_file(
                &json!({"memory_servers": {"bad": {"recall_tool": "x"}}}),
                &PathBuf::from("config.json"),
            )
            .expect_err("missing learn_tool must be rejected");
        assert!(err.to_string().contains("learn_tool"), "{err}");
    }

    #[test]
    fn memory_recall_args_default_to_empty_object() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({
                    "memory_servers": {
                        "minimal": {
                            "recall_tool": "search",
                            "learn_tool": "save"
                        }
                    }
                }),
                &PathBuf::from("config.json"),
            )
            .expect("should parse");
        let srv = &config.memory().servers[0];
        assert!(srv.recall_args.is_object());
        assert!(srv.learn_args.is_object());
    }

    #[test]
    fn memory_recall_args_rejects_non_object() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let err = config
            .apply_file(
                &json!({
                    "memory_servers": {
                        "bad": {
                            "recall_tool": "search",
                            "learn_tool": "save",
                            "recall_args": ["not", "an", "object"]
                        }
                    }
                }),
                &PathBuf::from("config.json"),
            )
            .expect_err("non-object recall_args must be rejected");
        assert!(
            err.to_string().contains("recall_args must be an object"),
            "{err}"
        );
    }

    #[test]
    fn memory_learn_args_rejects_non_object() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        let err = config
            .apply_file(
                &json!({
                    "memory_servers": {
                        "bad": {
                            "recall_tool": "search",
                            "learn_tool": "save",
                            "learn_args": "not-an-object"
                        }
                    }
                }),
                &PathBuf::from("config.json"),
            )
            .expect_err("non-object learn_args must be rejected");
        assert!(
            err.to_string().contains("learn_args must be an object"),
            "{err}"
        );
    }

    #[test]
    fn memory_recall_disabled_by_file() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({"memory_recall": false}),
                &PathBuf::from("config.json"),
            )
            .expect("should parse");
        assert!(!config.memory().recall_enabled);
    }

    #[test]
    fn memory_learn_enabled_by_file() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({"memory_learn": true}),
                &PathBuf::from("config.json"),
            )
            .expect("should parse");
        assert!(config.memory().learn_enabled);
    }

    #[test]
    fn memory_learn_auto_enabled_when_servers_configured() {
        // chela#560 (AC1): servers imply the full memory loop — learn defaults on.
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({
                    "memory_servers": {"oracle": {
                        "recall_tool": "search", "learn_tool": "save",
                        "recall_args": {}, "learn_args": {}
                    }}
                }),
                &PathBuf::from("config.json"),
            )
            .expect("should parse");
        assert!(config.memory().learn_enabled);
    }

    #[test]
    fn memory_learn_explicit_false_overrides_auto() {
        // chela#560 (AC1): an explicit `memory_learn: false` still wins over
        // the servers-imply-learn default.
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({
                    "memory_servers": {"oracle": {
                        "recall_tool": "search", "learn_tool": "save",
                        "recall_args": {}, "learn_args": {}
                    }},
                    "memory_learn": false
                }),
                &PathBuf::from("config.json"),
            )
            .expect("should parse");
        assert!(!config.memory().learn_enabled);
    }

    #[test]
    fn memory_learn_env_false_overrides_auto() {
        // chela#560 (AC1 + C3): apply_env runs after apply_file, so
        // CHELA_MEMORY_LEARN=false beats the servers-imply-learn default.
        with_env(&[(MEMORY_LEARN_ENV, Some("0"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            config
                .apply_file(
                    &json!({
                        "memory_servers": {"oracle": {
                            "recall_tool": "search", "learn_tool": "save",
                            "recall_args": {}, "learn_args": {}
                        }}
                    }),
                    &PathBuf::from("config.json"),
                )
                .expect("should parse");
            config.apply_env().expect("env should apply");
            assert!(!config.memory().learn_enabled);
        });
    }

    #[test]
    fn memory_recall_max_chars_from_file() {
        let mut config = ChelaConfig::defaults_in(nowhere());
        config
            .apply_file(
                &json!({"recall_max_chars": 4096}),
                &PathBuf::from("config.json"),
            )
            .expect("should parse");
        assert_eq!(config.memory().recall_max_chars, 4096);
    }

    #[test]
    fn memory_env_overrides() {
        with_env(
            &[
                (MEMORY_RECALL_ENV, Some("0")),
                (MEMORY_LEARN_ENV, Some("1")),
                (RECALL_MAX_CHARS_ENV, Some("1024")),
            ],
            || {
                let mut config = ChelaConfig::defaults_in(nowhere());
                config.apply_env().expect("env should apply");
                assert!(!config.memory().recall_enabled);
                assert!(config.memory().learn_enabled);
                assert_eq!(config.memory().recall_max_chars, 1024);
            },
        );
    }

    #[test]
    fn memory_env_rejects_invalid_bool() {
        with_env(&[(MEMORY_RECALL_ENV, Some("yes"))], || {
            let mut config = ChelaConfig::defaults_in(nowhere());
            let err = config.apply_env().expect_err("must reject invalid bool");
            assert!(err.to_string().contains("refusing to guess"));
        });
    }

    #[test]
    fn hooks_fingerprint_keeps_nested_empty_arrays() {
        use super::hooks_fingerprint;
        use serde_json::json;

        let absent = json!({"PreToolUse": [{"tool": "bash"}]});
        let empty = json!({"PreToolUse": [{"tool": "bash", "command": []}]});
        let reordered = json!({"PostToolUse": [], "PreToolUse": [{"command": [], "tool": "bash"}]});
        assert_ne!(hooks_fingerprint(&absent), hooks_fingerprint(&empty));
        assert_eq!(hooks_fingerprint(&empty), hooks_fingerprint(&reordered));
    }

    #[test]
    fn hooks_fingerprint_is_canonical_and_detects_changes() {
        use super::hooks_fingerprint;
        let null = serde_json::Value::Null;
        // No hooks and an empty section are the same.
        assert_eq!(hooks_fingerprint(&null), hooks_fingerprint(&json!({})));
        assert_eq!(
            hooks_fingerprint(&null),
            hooks_fingerprint(&json!({"PreToolUse": []}))
        );
        assert_eq!(hooks_fingerprint(&null).len(), 64);
        // Key order at every depth does not matter.
        let a = json!({
            "PreToolUse": [{"tool": "bash", "command": ["/bin/true"], "timeout_secs": 5}],
            "PostToolUse": []
        });
        let reordered = json!({
            "PostToolUse": [],
            "PreToolUse": [{"timeout_secs": 5, "command": ["/bin/true"], "tool": "bash"}]
        });
        assert_eq!(hooks_fingerprint(&a), hooks_fingerprint(&reordered));
        // Removed, added and edited hooks all differ.
        let removed = json!({"PostToolUse": []});
        let added = json!({
            "PreToolUse": [{"tool": "bash", "command": ["/bin/true"], "timeout_secs": 5}],
            "PostToolUse": [],
            "PreCompact": [{"matcher": "auto", "command": ["/bin/true"]}]
        });
        let edited = json!({
            "PreToolUse": [{"tool": "bash", "command": ["/bin/false"], "timeout_secs": 5}],
            "PostToolUse": []
        });
        for changed in [&removed, &added, &edited] {
            assert_ne!(hooks_fingerprint(&a), hooks_fingerprint(changed));
        }
    }
}
