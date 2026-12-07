//! chela — headless one-shot agent runner.
//!
//! ```text
//! chela -p "<task>" --output-format stream-json [--model <m>] [--cwd <dir>]
//! chela --interactive [--model <m>] [--cwd <dir>]
//! chela login
//! ```
//!
//! Exit codes per design §7: 0 clean, 1 task failed, 2 policy capability denied (L1, chela#103
//! M1b), 3 credential or login failure, 4 context exhausted after compaction (chela#108), 10
//! internal. Exit 1 has TWO unlike producers: the agent REPORTING failure via `done`'s
//! `success` (its own claim, unverified), and the turn erroring before completion —
//! `exit_code_for_completed_turn` and `exit_outcome_for_turn_error`. A PER-CALL policy denial
//! (L2) stays an `is_error` tool_result and the turn continues; only an L1 denial returns 2.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::IsTerminal;
use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode as ProcessExitCode;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use chela_context::{ModelTable, SessionStore};
use chela_hooks::{
    validate_compact_hooks, validate_hooks, validate_post_compact_hooks, HookEngine,
    HookPolicyEngine, HooksSection, PreCompactOutcome,
};
use chela_kernel::config::{SandboxGh, SandboxPreset};
use chela_kernel::{
    load_system_prompt, AcStatus, ApiClient, ChelaConfig, ConversationRuntime, RuntimeError,
    Session, SkillRegistry, TaskOutcome, TaskState, TurnEnd, TurnObserver, TurnSummary,
};
use chela_policy::{
    AllowAllPolicy, BudgetPolicy, GitSafetyPolicy, HeadlessPolicy, PhasePolicyLayer, PolicyChain,
    PolicyContext, PolicyEngine, SelfTestPolicy,
};
use chela_providers::model_registry::{self, Lookup, Registry};
use chela_providers::{classify_auth_failure, resolve_startup_auth};
use chela_tools::{AnthropicRuntimeClient, ChelaToolExecutor};
use chela_transport::text::{separator_forms, TextRenderer};
use chela_transport::{EndReason, Event, ExitCode, StreamEmitter, UsageTotals};

#[cfg(unix)]
mod interactive_signals;
mod logs;
#[cfg(unix)]
mod mcp_cli;
#[cfg(unix)]
mod plain_input;
mod self_test;
#[cfg(unix)]
mod session_mode;

/// `--auth subscription` is an Anthropic OAuth credential (chela#103 M4). Before chela#473 it
/// replaced the startup credential for EVERY provider, so a GLM primary died with "GLM provider
/// requires API key auth" — in exactly the run where the flag was meant to give the Anthropic
/// `--fallback` candidate its token. Only Anthropic models (bare or `agent/`) take it.
fn subscription_auth_applies(model: &str) -> bool {
    chela_providers::ProviderKind::detect(model) == chela_providers::ProviderKind::Anthropic
}

const USAGE: &str = "\
chela — the lean, learning agent harness

USAGE:
    chela -p <task> [--output-format stream-json] [--model <model>] [--cwd <dir>]
    chela --interactive [--model <model>] [--cwd <dir>]
    chela login               # writes a credential v1 does NOT consume — see AUTH
    chela login codex         # ChatGPT/Codex subscription device-code login
    chela login grok          # xAI Grok subscription device-code login
    chela usage grok          # Grok subscription credit usage (no account identity)
    chela usage budget        # current host paid-API budget (read-only)
    chela --self-test         # post-deploy smoke test — exit 0 = pass, 1 = fail (details on stderr)
    chela mcp list|add|remove|check\n    chela --help | --version

OPTIONS:
    -p, --prompt <task>       Task to run (required for a one-shot run)
        --prompt-file <path>  Read the task from a file instead (keeps it out of argv)
        --interactive         Multi-turn mode: read prompts from stdin, one per line.
                          Conversation state persists across turns. Ends on done, EOF, /exit, or /quit.
                          REPL: /model [--list|<name>] switches models (the only way they change),
                          /retry resumes the last failed task,
                          /compact [instructions] summarises the conversation now (between turns).
                          A line that is exactly `STOP` or `/stop` cancels the
                          running turn (same as a first Ctrl-C).
                          `/steer <text>` mid-turn injects <text> into the
                          running turn at its next step boundary; while idle
                          it runs as an ordinary prompt.
        --output-format <f>   Output format: stream-json | text (default: text if TTY, stream-json if piped)
        --model <model>       Override the configured model. Prefix agent/ to use
                          Claude Code subscription auth (e.g. agent/claude-sonnet-5),
                          or chatgpt-codex/ to use a ChatGPT subscription
                          (e.g. chatgpt-codex/gpt-5.5), or grok-sub/ to use a Grok subscription
                          (e.g. grok-sub/grok-4.7) — see AUTH
        --sandbox <preset>    Operator sandbox: read-only | workspace-write | danger-full-access
                          Operator verify commands run outside the sandbox.
        --gh-token-file <path>  Grant confined Bash a GitHub token from an absolute file path
        --no-gh                Keep confined Bash logged out (default; conflicts with a token file)
        --fallback <m[,m]>    Pre-build extra /model candidates (repeatable; no agent/ models).
                          chela never switches models automatically (chela#627)
        --model-registry <path>  Read model aliases and fallback chains from YAML.
                          Default: ~/.config/soul-orchestra/models.lastgood.yaml
        --cwd <dir>           Run with this working directory
        --policy <p>          Policy engine: allow-all | headless. Default:
                          headless if a known credential store exists, else allow-all
        --result <path>       Write a WorkerResult JSON (schema 1) at exit — see EXIT CODES
        --tools <a,b>         One-shot: narrow the enabled tools to this list (never widens;
                          `agent` is never kept). Set by the agent tool for a subagent
        --system-prompt-file <path>
                          One-shot: replace the default instruction sections with this
                          file's text (environment and project sections are kept)
        --verbose             Print thinking, tool calls, and results inline to stderr.
                          Also enabled by CHELA_VERBOSE=1.
        --input-format <f>    Interactive input framing: stream-json (one JSON object
                          per line, with id + type fields). Default: one plain prompt
                          per line, unchanged. Requires --interactive.
                          The first stdin line must be {\"type\":\"auth_init\",\"key\":K}
                          (≤256 bytes, within 10 s); every later frame carries an
                          HMAC-SHA256 `mac` under K. An `interrupt` frame stops
                          bash and the provider stream (≤6 s); any other running tool
                          finishes first (`interrupt_pending`). A 2nd SIGTERM exits now.
        --session-dir <dir>   Authoritative spool session (requires --input-format
                          stream-json): events append to <dir>/events.ndjson, frames
                          are read from <dir>/input.ndjson; a spool write error fails
                          the session closed (exit 10).
        --detach              With --session-dir: self-daemonise after the auth_init
                          handshake; prints a detached+pid JSON line once ready.
        --include-partial-messages  Also emit message_delta events (live text previews)
                          before each message; `message` stays the authoritative
                          full text. Off by default: the wire is unchanged.
        --approval-channel    With --input-format stream-json: a human answers on this
                          authenticated channel (user_shell, plan_decision and
                          approval_answer frames are refused without it). The kernel
                          makes itself non-dumpable and refuses to start unless
                          kernel.yama.ptrace_scope is at least 1. It also offers the
                          advisory propose_plan tool: skip, cancel and decline never
                          block a tool, and plan approval is not a permission boundary.
        --attach <dir>        Rejoin a session dir: replay events.ndjson then follow it
                          live; stdin lines (already-signed frames) are appended
                          verbatim to the input spool.
        --from-seq <n>        With --attach: replay only events with seq > n.
        --steal               With --attach: take the single-writer lock from the current
                          holder (SIGTERM, then SIGKILL after 5s; same uid only).
    -h, --help                Print this help
    -V, --version             Print the version

AUTH:
    An agent/ model authenticates through the subprocess. A chatgpt-codex/ model authenticates
    via a ChatGPT subscription: `chela login codex` (device-code flow), or auto-import from the
    official Codex CLI's ~/.codex/auth.json; tokens are stored at
    $CHELA_HOME/codex-auth/default.json and refreshed automatically. `chela login grok` stores
    an xAI Grok subscription token (device-code flow) at $CHELA_HOME/grok-auth/default.json;
    a grok-sub/ model uses it and the token is refreshed automatically. `chela usage grok`
    prints subscription credit usage and no account identity. `x_search` searches X, spends
    those credits, and is offered only when a Grok credential is stored. Otherwise:
    ANTHROPIC_API_KEY, else ANTHROPIC_AUTH_TOKEN, else exit 3. No stored credential is read —
    chela's own or otherwise — unless --auth subscription: then a bare Anthropic model (and
    every Anthropic --fallback candidate) uses the stored OAuth token, and the request is sent
    in Claude Code's shape (identity system line + oauth beta header), which Anthropic
    requires for that token. Non-Anthropic primaries ignore the flag (chela#247, #473).

TOOLS:
    agent                     Run an isolated subagent (not a tmux peer; see agent_send).
                          Registered only when a definition resolves from .claude/agents/*.md
                          (project first, then ~/.claude/agents). Parameters: subagent_type,
                          description, prompt, run_in_background, model. Each call is a
                          `chela -p` child with its own events log (process_start carries
                          parent_call_id) and only the tools its definition lists and the
                          parent has. Consecutive agent calls in one message run at once.
                          run_in_background returns an id; the completion arrives as one
                          user message and the turn waits for it.

EXIT CODES:
    0   clean (completed/stopped)    1   task failed (done_failure/turn_failed)
    2   policy denied                3   credential unresolved (provider_auth/startup)
    4   context exhausted            10  internal error (--result write / validation;
                                         session: auth_init/detach bootstrap, spool
                                         write, reader/signal death, input-spool
                                         overflow — see process_end.reason)
    101 panic (no result file)

    A 401/403 mid-run is retried on the same model after 30s/60s/120s (credentials
    reloaded); then -p exits 3, and --interactive keeps the session (/model, then
    /retry) — exiting 3 at the end if that auth failure was never resolved.

    With --result: $? is authoritative; file exit_code matches $?. Missing file +
    non-zero $? is the signal. SQLite row is best-effort (may lag on write failure).
";

/// chela#309/#310: resolve the agent YAML directory. `CHELA_AGENTS_DIR`
/// overrides the default `~/repos/agents/soul-orchestra/agents`; an empty or
/// unset value falls back to the default, and a missing directory is not an
/// error — discovery degrades to tmux-only (see `agents::list_agents`).
fn agents_dir() -> std::path::PathBuf {
    if let Ok(dir) = std::env::var("CHELA_AGENTS_DIR") {
        if !dir.trim().is_empty() {
            return std::path::PathBuf::from(dir);
        }
    }
    let home = std::env::var("HOME").unwrap_or_default();
    std::path::PathBuf::from(format!("{home}/repos/agents/soul-orchestra/agents"))
}

/// chela#578: select which MCP servers to connect based on `--mcp` flag or
/// `autoload` config. `--mcp` flag wins over autoload; disabled = not connected.
fn select_mcp_servers(
    all: &std::collections::HashMap<String, chela_kernel::config::McpServerEntry>,
    allowlist: Option<&[String]>,
) -> std::collections::HashMap<String, chela_kernel::config::McpServerEntry> {
    if let Some(list) = allowlist {
        for name in list {
            if !all.contains_key(name) {
                eprintln!(
                    "[chela] WARNING: --mcp names '{name}' but no server with that name is configured"
                );
            }
        }
        all.iter()
            .filter(|(name, _)| list.iter().any(|a| a == name.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    } else {
        let mut skipped: Vec<&str> = all
            .iter()
            .filter(|(_, entry)| !entry.autoload)
            .map(|(name, _)| name.as_str())
            .collect();
        skipped.sort_unstable();
        if !skipped.is_empty() {
            eprintln!("[mcp] skipped (autoload=false): {}", skipped.join(", "));
        }
        all.iter()
            .filter(|(_, entry)| entry.autoload)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

/// Close every fd >= 3 inherited from the parent (chela#832) — the literal
/// first thing this process does, before tokio, logging or anything else
/// opens one of its own. As of this PR nothing tells chela to keep a
/// specific inherited fd by flag or env (grepped `from_raw_fd` and the
/// env/flag surface first — the only hit was an internal `pipe()` pair chela
/// creates itself, after this runs); if a future flag or env var needs to
/// keep one, add that check here instead of widening the close range.
#[cfg(target_os = "linux")]
fn close_inherited_fds() {
    let entries = match std::fs::read_dir("/proc/self/fd") {
        Ok(entries) => entries,
        Err(error) => {
            // chela#832 review (Important, silent-failure-hunter): this is the
            // ONLY signal an operator gets that AC-B4 did not run — a process
            // started with every fd it inherited still open.
            eprintln!("chela: close_inherited_fds: /proc/self/fd unreadable ({error}); inherited fds are NOT closed");
            return;
        }
    };
    // Collect first, so the directory listing's own fd is dropped (closed)
    // before this closes anything — closing it mid-iteration would pull the
    // listing out from under itself.
    let fds: Vec<i32> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_string_lossy().parse::<i32>().ok())
        .collect();
    for fd in fds {
        if fd > 2 {
            // SAFETY: fd came from this process's own /proc/self/fd listing;
            // closing an already-closed number here is a harmless no-op.
            unsafe {
                libc::close(fd);
            }
        }
    }
}

/// chela#1008: the kernel's own fd list, not a `getdtablesize()` bound — that is only
/// the soft limit, and an fd inherited above a lowered limit would stay open.
///
/// chela#1010: a failed or possibly truncated listing is an error and `main` exits on
/// it, as the detach path does — no CLI work runs with inherited fds of unknown extent.
#[cfg(target_os = "macos")]
fn close_inherited_fds() -> std::io::Result<()> {
    for fd in session_mode::open_fds()?.into_iter().filter(|fd| *fd > 2) {
        // SAFETY: fd came from this process's own fd list; an already-closed
        // number is a harmless EBADF no-op.
        unsafe {
            libc::close(fd);
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn close_inherited_fds() {}

fn main() -> ProcessExitCode {
    let code = run_main();
    // chela#1120: a credential warning no stream carried (a fallback candidate that never
    // ran, a failed login) still reaches the user before exit.
    chela_providers::codex_auth::flush_pending_warnings_to_stderr();
    code
}

fn run_main() -> ProcessExitCode {
    #[cfg(not(target_os = "macos"))]
    close_inherited_fds();
    #[cfg(target_os = "macos")]
    if let Err(error) = close_inherited_fds() {
        eprintln!("chela: cannot list open fds ({error}); refusing to run with inherited fds open");
        return exit(ExitCode::Internal);
    }
    // chela#1008: a macOS subagent dies with its parent (no PR_SET_PDEATHSIG there).
    #[cfg(target_os = "macos")]
    if let Err(message) = chela_tools::subagent::watch_parent_from_env() {
        eprintln!("chela: subagent parent watch: {message}");
        return exit(ExitCode::Internal);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();

    match Cli::parse(&args) {
        Ok(Cli::Help) => {
            print!("{USAGE}");
            ProcessExitCode::SUCCESS
        }
        Ok(Cli::Version) => {
            println!("chela {}", chela_policy::BUILD_VERSION);
            ProcessExitCode::SUCCESS
        }
        Ok(Cli::Login) => match run_login_command() {
            Ok(()) => ProcessExitCode::SUCCESS,
            Err(code) => exit(code),
        },
        Ok(Cli::LoginCodex) => match run_login_codex_command() {
            Ok(()) => ProcessExitCode::SUCCESS,
            Err(code) => exit(code),
        },
        Ok(Cli::LoginGrok) => match run_login_grok_command() {
            Ok(()) => ProcessExitCode::SUCCESS,
            Err(code) => exit(code),
        },
        Ok(Cli::UsageGrok) => match run_usage_grok_command() {
            Ok(()) => ProcessExitCode::SUCCESS,
            Err(code) => exit(code),
        },
        Ok(Cli::UsageBudget) => match run_usage_budget_command() {
            Ok(()) => ProcessExitCode::SUCCESS,
            Err(code) => exit(code),
        },
        #[cfg(unix)]
        Ok(Cli::SelfTest) => ProcessExitCode::from(self_test::run()),
        #[cfg(not(unix))]
        Ok(Cli::SelfTest) => refuse_unsupported_mode("self-test"),
        Ok(Cli::Logs(options)) => exit(logs::run(options)),
        Ok(Cli::Store(cmd)) => exit(run_store(cmd)),
        #[cfg(unix)]
        Ok(Cli::Mcp(args)) => ProcessExitCode::from(mcp_cli::run(&args)),
        // chela#1178 T4: the MCP config editor relies on unix file modes, O_NOFOLLOW and
        // flock; it refuses off unix rather than editing a config without them.
        #[cfg(not(unix))]
        Ok(Cli::Mcp(_)) => refuse_unsupported_mode("mcp"),
        Ok(Cli::OneShot(options)) => {
            let code = run_one_shot(options);
            // chela#1008: Linux takes a still-running background subagent down with
            // PR_SET_PDEATHSIG, macOS with the child's parent watch; also signal every
            // tracked group on the way out, so a normal exit does not wait on either.
            #[cfg(not(target_os = "linux"))]
            chela_providers::process_group::kill_all();
            exit(code)
        }
        Ok(Cli::Interactive(options)) => {
            // chela#651 P1b: harden before any thread or child exists; a refusal is a
            // usage error that names the reason.
            #[cfg(unix)]
            {
                if options.approval_channel {
                    if let Err(message) = session_mode::harden_for_approval_channel() {
                        return usage_failure(&message);
                    }
                }
                exit(run_interactive(options))
            }
            // chela#1178 T4: plain and framed interactive mode need a tty, signals and fd
            // hardening that exist only on unix; refuse before any work (fail closed).
            #[cfg(not(unix))]
            {
                let _ = options;
                refuse_unsupported_mode("interactive mode")
            }
        }
        #[cfg(unix)]
        Ok(Cli::Attach(options)) => exit(session_mode::run_attach(options)),
        #[cfg(not(unix))]
        Ok(Cli::Attach(_)) => refuse_unsupported_mode("attach"),
        Ok(Cli::Orchestrate(opts)) => {
            let chela_bin = std::env::var_os("CHELA_BIN")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| {
                    std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("chela"))
                });
            let args = chela_orchestrate::orchestrate::OrchestrateArgs {
                chela_bin,
                tasks_path: opts.tasks_path,
                result_dir: opts.result_dir,
                passthrough: opts.passthrough,
                max_parallel: opts.max_parallel,
                db_path: Some(chela_context::store::SessionStore::default_path()),
                chela_home: chela_context::store::SessionStore::default_path()
                    .parent()
                    .map(|p| p.to_path_buf()),
                timeout_secs: opts.timeout_secs,
            };
            ProcessExitCode::from(
                u8::try_from(chela_orchestrate::orchestrate::run_orchestrate(args)).unwrap_or(10),
            )
        }
        Ok(Cli::Supervise(opts)) => {
            let chela_bin =
                std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("chela"));
            let args = chela_orchestrate::supervise::SuperviseArgs {
                chela_bin,
                prompt: opts.prompt,
                result_dir: opts.result_dir,
                passthrough: opts.passthrough,
                budget_max_tokens: opts.run_budget,
                db_path: Some(chela_context::store::SessionStore::default_path()),
                chela_home: chela_context::store::SessionStore::default_path()
                    .parent()
                    .map(|p| p.to_path_buf()),
            };
            ProcessExitCode::from(
                u8::try_from(chela_orchestrate::supervise::run_supervise(args)).unwrap_or(10),
            )
        }
        Err(message) => usage_failure(&message),
    }
}

/// The one stderr line a refused mode prints (chela#1178 T4).
// Off unix only its test calls it on a unix host; the refusal itself is `cfg(not(unix))`.
#[cfg_attr(unix, allow(dead_code))]
fn unsupported_mode_message(mode: &str) -> String {
    format!("{mode} is unsupported on this OS (chela#1178 T4)")
}

/// Refuses a mode this OS cannot run safely: one stderr line, exit 2 (`PolicyBlock`), no
/// work done. Never an emulation (chela#1178 T4).
#[cfg(not(unix))]
fn refuse_unsupported_mode(mode: &str) -> ProcessExitCode {
    eprintln!("chela: {}", unsupported_mode_message(mode));
    exit(ExitCode::PolicyBlock)
}

fn usage_failure(message: &str) -> ProcessExitCode {
    eprintln!("chela: {message}\n");
    eprint!("{USAGE}");
    // Emit a terminal error event so a stream-parsing consumer gets a
    // structured signal rather than an empty stdout + exit code (chela#116 item 2).
    // Parse errors happen before format is resolved — use stream-json (safe default).
    let EmitterConfig { emitter, .. } = build_emitter(OutputFormat::StreamJson);
    exit(fail(&emitter, ExitCode::Internal, "usage", message))
}

fn exit(code: ExitCode) -> ProcessExitCode {
    ProcessExitCode::from(u8::try_from(code.code()).unwrap_or(10))
}

/// Which policy engine to run with. `Option<PolicyChoice>` on `OneShotOptions` (rather
/// than defaulting here) so `--policy` absent stays distinguishable from `--policy
/// allow-all` — the credential auto-detect only applies to the former.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyChoice {
    AllowAll,
    Headless,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthChoice {
    Subscription,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    StreamJson,
    Text,
}

fn resolve_format(explicit: Option<&str>, is_tty: bool) -> Result<OutputFormat, String> {
    match explicit {
        Some("stream-json") => Ok(OutputFormat::StreamJson),
        Some("text") => Ok(OutputFormat::Text),
        Some(other) => Err(format!(
            "unsupported --output-format {other:?}; supports: stream-json, text"
        )),
        None => Ok(if is_tty {
            OutputFormat::Text
        } else {
            OutputFormat::StreamJson
        }),
    }
}

/// An empty env value means unset, matching `default_home` (chela-kernel/src/config.rs:605).
fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn warn_model_registry(message: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "[chela] {message}");
}

/// Resolve the registry once, before provider construction and fallback validation.
fn resolve_models(
    model: &mut Option<String>,
    fallbacks: &mut Vec<String>,
    flag: Option<&std::path::Path>,
) -> Result<Option<Registry>, String> {
    let config_home = non_empty_env("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| non_empty_env("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| std::path::PathBuf::from("/tmp/.config"));
    let lookup = model_registry::locate(flag, non_empty_env("CHELA_MODEL_REGISTRY"), config_home);
    let missing = matches!(lookup, Lookup::Missing);
    let registry = match lookup {
        Lookup::ExplicitMissing(path) => {
            return Err(format!(
                "[chela] model registry {} not found",
                path.display()
            ))
        }
        Lookup::Missing => None,
        Lookup::Found(path) => match model_registry::load(&path) {
            Ok(registry) => {
                for warning in &registry.warnings {
                    warn_model_registry(format_args!(
                        "model registry {}: {warning}",
                        path.display()
                    ));
                }
                Some(registry)
            }
            Err(error) => {
                warn_model_registry(format_args!(
                    "model registry {} invalid: {error} — ignoring it",
                    path.display()
                ));
                None
            }
        },
    };
    // The same "looks like an alias, isn't resolvable" heuristic drives the warning whether
    // or not a registry loaded — a loaded registry with an unresolved alias-shaped name used
    // to resolve silently, leaving a typo indistinguishable from an intentional literal.
    let looks_unresolvable = |name: &str| {
        !name.contains('/')
            && !name.starts_with("claude-")
            && !name.starts_with("glm-")
            && !name
                .strip_prefix("gpt-")
                .is_some_and(|tail| tail.starts_with(|c: char| c.is_ascii_digit()))
            && !["opus", "sonnet", "haiku"].contains(&name)
    };
    if missing {
        // Review round 1: V5's warning must fire for CHELA_MODEL too, not just --model.
        let env_model = model
            .is_none()
            .then(|| non_empty_env("CHELA_MODEL"))
            .flatten();
        for name in model
            .iter()
            .chain(env_model.iter())
            .map(String::as_str)
            .chain(fallbacks.iter().map(String::as_str))
        {
            if looks_unresolvable(name) {
                warn_model_registry(format_args!(
                    "model registry not found; using '{name}' as-is"
                ));
            }
        }
    }
    if let Some(registry) = &registry {
        let warn_if_unresolved = |name: &str| {
            if looks_unresolvable(name) && registry.resolve(name) == name {
                warn_model_registry(format_args!(
                    "model registry has no alias '{name}'; using it as-is"
                ));
            }
        };
        if let Some(name) = model.as_deref() {
            warn_if_unresolved(name);
        } else if let Some(name) = non_empty_env("CHELA_MODEL").as_deref() {
            warn_if_unresolved(name);
        }
        for name in fallbacks.iter() {
            if registry.fallback(name).is_none() {
                warn_if_unresolved(name);
            }
        }
        if let Some(name) = model.as_mut() {
            *name = registry.resolve(name);
        } else if let Some(name) = non_empty_env("CHELA_MODEL") {
            *model = Some(registry.resolve(&name));
        }
        *fallbacks = fallbacks
            .iter()
            .flat_map(|name| {
                registry
                    .fallback(name)
                    .unwrap_or_else(|| vec![registry.resolve(name)])
            })
            .collect();
    }
    Ok(registry)
}

#[derive(Debug, PartialEq)]
struct CommonOptions {
    model: Option<String>,
    /// Write-only after `Cli::parse` resolves the registry from it; kept (not dropped) for
    /// a future `/model --reload`-style command to re-resolve from without re-parsing argv.
    model_registry_path: Option<std::path::PathBuf>,
    registry: Option<Registry>,
    cwd: Option<String>,
    policy: Option<PolicyChoice>,
    auth: Option<AuthChoice>,
    output_format: OutputFormat,
    verbose: bool,
    /// chela#301: operator-trusted write roots outside the workspace.
    trusted_paths: Vec<String>,
    sandbox_preset: Option<chela_kernel::config::SandboxPreset>,
    sandbox_gh: SandboxGh,
    /// chela#325/#627: extra direct-API candidates pre-built for `/model`;
    /// never switched to automatically. `agent/` models are rejected at parse
    /// time — they are subprocess-based, not a direct `ApiClient`.
    fallback_models: Vec<String>,
    resume: bool,
    continue_session: bool,
    sessions: bool,
    persist: bool,
    /// chela#412 Phase 2b: policy profile preset (plan/review/implement).
    profile: Option<String>,
    /// chela#412 Phase 2b: MCP server allowlist (None = all, Some(vec![]) = none).
    mcp_allowlist: Option<Vec<String>>,
    /// chela#412 Phase 4: memory recall server override for --continue sessions.
    recall_server: Option<String>,
    /// chela#750: `--tools a,b` narrows the enabled tool set (never widens it).
    tools: Option<Vec<String>>,
    /// chela#750: `--system-prompt-file` replaces the default instruction sections.
    system_prompt_file: Option<std::path::PathBuf>,
    /// chela#545: `--self-test` scratch dir. `Some` moves the default trusted root inside it
    /// instead of `~/.task-state`.
    hermetic: Option<std::path::PathBuf>,
    /// chela#651 P1a: `--input-format stream-json` — framed input, only with
    /// `--interactive`. Plain-line mode (the default) is byte-for-byte
    /// unchanged.
    input_format: Option<InputFormat>,
    /// chela#651 P1a: `--session-dir <dir>` — the authoritative spool session.
    /// Requires framed input.
    session_dir: Option<std::path::PathBuf>,
    /// chela#651 P1a: `--detach` — self-daemonising bootstrap (session-dir
    /// mode only).
    detach: bool,
    /// chela#651 P1b: `--approval-channel` — a human answers on the framed,
    /// authenticated channel. Requires framed input; hardened at startup.
    approval_channel: bool,
    /// chela#1192 K1: `--include-partial-messages` — emit `message_delta` previews.
    include_partial_messages: bool,
}

/// chela#651 P1a: input framing choice. Only `StreamJson` exists today; the
/// enum keeps the flag's value space explicit for the error message.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum InputFormat {
    StreamJson,
}

/// chela#651 P1a: `chela --attach <dir>` options.
#[derive(Debug, PartialEq)]
struct AttachOptions {
    dir: std::path::PathBuf,
    /// Replay only events with seq > n; `None` replays everything (seq 0 too).
    from_seq: Option<u64>,
    /// Steal the attach lock from a live holder.
    steal: bool,
}

#[derive(Debug, PartialEq)]
struct OneShotOptions {
    prompt: String,
    model: Option<String>,
    /// See `CommonOptions::model_registry_path` — same write-only-after-parse shape.
    model_registry_path: Option<std::path::PathBuf>,
    registry: Option<Registry>,
    cwd: Option<String>,
    policy: Option<PolicyChoice>,
    auth: Option<AuthChoice>,
    output_format: OutputFormat,
    verbose: bool,
    /// chela#301: operator-trusted write roots outside the workspace.
    trusted_paths: Vec<String>,
    sandbox_preset: Option<chela_kernel::config::SandboxPreset>,
    sandbox_gh: SandboxGh,
    /// chela#325/#627: extra direct-API candidates pre-built for `/model`;
    /// never switched to automatically. `agent/` models are rejected at parse
    /// time — they are subprocess-based, not a direct `ApiClient`.
    fallback_models: Vec<String>,
    /// chela#412: write WorkerResult JSON at exit.
    result_path: Option<std::path::PathBuf>,
    /// chela#412: one-shot continuation of a prior (migrated) session.
    continue_session_id: Option<String>,
    /// chela#412 Phase 2b: policy profile preset (plan/review/implement).
    profile: Option<String>,
    /// chela#412 Phase 2b: MCP server allowlist (None = all, Some(vec![]) = none).
    mcp_allowlist: Option<Vec<String>>,
    /// chela#412 Phase 4: memory recall server override for --continue sessions.
    recall_server: Option<String>,
    tools: Option<Vec<String>>,
    system_prompt_file: Option<std::path::PathBuf>,
}

/// chela#412: options for the `--supervise` respawn loop.
#[derive(Debug, PartialEq)]
struct SuperviseCliOptions {
    prompt: String,
    result_dir: std::path::PathBuf,
    passthrough: Vec<String>,
    run_budget: Option<u64>,
    profile: Option<String>,
    mcp_allowlist: Option<Vec<String>>,
}

#[derive(Debug, PartialEq)]
enum Cli {
    Help,
    Version,
    Login,
    LoginCodex,
    /// chela#1240: xAI Grok subscription device-code login.
    LoginGrok,
    /// chela#1240 PR-3: Grok subscription credit usage.
    UsageGrok,
    UsageBudget,
    /// chela#545: post-deploy smoke test.
    SelfTest,
    Logs(logs::LogsOptions),
    Store(StoreSubcommand),
    Mcp(Vec<String>),
    OneShot(OneShotOptions),
    Interactive(CommonOptions),
    Supervise(SuperviseCliOptions),
    Orchestrate(OrchestrateCliOptions),
    /// chela#651 P1a: replay a session dir's event spool then follow it live.
    Attach(AttachOptions),
}

#[derive(Debug, PartialEq)]
enum StoreSubcommand {
    Put {
        file: String,
        summary: Option<String>,
        ttl_hours: Option<u32>,
    },
    Peek {
        ref_id: String,
    },
    Get {
        ref_id: String,
        offset: Option<u64>,
        max_bytes: Option<u64>,
    },
    List {
        agent: Option<String>,
        since_hours: Option<u32>,
    },
    Gc,
    Delete {
        ref_id: String,
    },
}

/// chela#412 Phase 3: options for `--orchestrate --tasks`.
#[derive(Debug, PartialEq)]
struct OrchestrateCliOptions {
    tasks_path: std::path::PathBuf,
    result_dir: std::path::PathBuf,
    passthrough: Vec<String>,
    max_parallel: usize,
    timeout_secs: Option<u64>,
}

impl Cli {
    /// Parse argv (without the program name).
    ///
    /// Unknown flags are rejected rather than ignored: silently accepting `--outputformat`
    /// would run with a format the caller did not ask for.
    fn parse(args: &[String]) -> Result<Self, String> {
        if args.is_empty() {
            return Err("no arguments given".to_string());
        }
        if args[0] == "mcp" {
            return Ok(Self::Mcp(args[1..].to_vec()));
        }
        if args.iter().any(|a| a == "-h" || a == "--help") {
            return Ok(Self::Help);
        }
        if args.iter().any(|a| a == "-V" || a == "--version") {
            return Ok(Self::Version);
        }
        if args[0] == "login" {
            if args.len() > 1 {
                if args[1] == "codex" {
                    if args.len() > 2 {
                        return Err(format!(
                            "login codex takes no further arguments, got {:?}",
                            &args[2..]
                        ));
                    }
                    return Ok(Self::LoginCodex);
                }
                if args[1] == "grok" {
                    if args.len() > 2 {
                        return Err(format!(
                            "login grok takes no further arguments, got {:?}",
                            &args[2..]
                        ));
                    }
                    return Ok(Self::LoginGrok);
                }
                return Err(format!(
                    "unknown login target {:?} — supported: `login` (claude-sub), `login codex`, \
                     `login grok`",
                    args[1]
                ));
            }
            return Ok(Self::Login);
        }
        if args[0] == "usage" {
            const TARGETS: &str = "supported: `grok`, `budget`";
            let target = args
                .get(1)
                .filter(|target| !target.is_empty())
                .ok_or_else(|| format!("usage requires a target — {TARGETS}"))?;
            let command = match target.as_str() {
                "grok" => Self::UsageGrok,
                "budget" => Self::UsageBudget,
                _ => return Err(format!("unknown usage target {target:?} — {TARGETS}")),
            };
            if args.len() > 2 {
                return Err(format!(
                    "usage {target} takes no further arguments, got {:?}",
                    &args[2..]
                ));
            }
            return Ok(command);
        }
        if args.iter().any(|a| a == "--self-test") {
            return if args.len() == 1 {
                Ok(Self::SelfTest)
            } else {
                Err("--self-test takes no other arguments".to_string())
            };
        }
        if args[0] == "logs" {
            let options = logs::LogsOptions::parse(&args[1..])?;
            return Ok(Self::Logs(options));
        }
        if args[0] == "store" {
            let cmd = Self::parse_store(&args[1..])?;
            return Ok(Self::Store(cmd));
        }

        let mut prompt = None;
        let mut prompt_file: Option<String> = None;
        let mut model = None;
        let mut model_registry_path = None;
        let mut cwd = None;
        let mut output_format = None;
        let mut policy = None;
        let mut auth = None;
        let mut interactive = false;
        let mut sessions = false;
        let mut resume = false;
        let mut continue_session = false;
        let mut continue_session_id: Option<String> = None;
        let mut supervise = false;
        let mut orchestrate = false;
        let mut tasks_path: Option<std::path::PathBuf> = None;
        let mut max_parallel: usize = 3;
        let mut verbose = false;
        let mut sandbox_preset: Option<chela_kernel::config::SandboxPreset> = None;
        let mut sandbox_gh = SandboxGh::default();
        let mut trusted_paths: Vec<String> = Vec::new();
        let mut fallback_models: Vec<String> = Vec::new();
        let mut result_path: Option<std::path::PathBuf> = None;
        let mut run_budget: Option<u64> = None;
        let mut profile: Option<String> = None;
        let mut mcp_allowlist: Option<Vec<String>> = None;
        let mut recall_server: Option<String> = None;
        let mut tools: Option<Vec<String>> = None;
        let mut system_prompt_file: Option<std::path::PathBuf> = None;
        // chela#651 P1a
        let mut input_format: Option<InputFormat> = None;
        let mut session_dir: Option<std::path::PathBuf> = None;
        let mut detach = false;
        let mut approval_channel = false;
        let mut include_partial_messages = false;
        let mut from_seq: Option<u64> = None;
        let mut steal = false;
        let mut attach_dir: Option<std::path::PathBuf> = None;

        let mut index = 0;
        while index < args.len() {
            let arg = args[index].as_str();
            let value = |name: &str| -> Result<String, String> {
                args.get(index + 1)
                    .filter(|value| !value.starts_with('-'))
                    .cloned()
                    .ok_or_else(|| format!("{name} requires a value"))
            };
            match arg {
                "-p" | "--prompt" => {
                    prompt = Some(value("--prompt")?);
                    index += 2;
                }
                "--prompt-file" => {
                    prompt_file = Some(value("--prompt-file")?);
                    index += 2;
                }
                "--interactive" => {
                    interactive = true;
                    index += 1;
                }
                "--sessions" => {
                    sessions = true;
                    interactive = true;
                    index += 1;
                }
                "--resume" => {
                    resume = true;
                    interactive = true;
                    index += 1;
                }
                "--continue" => {
                    continue_session = true;
                    // chela#412: --continue <id> provides a session ID for
                    // one-shot continuation; --continue alone stays interactive.
                    if let Some(next) = args.get(index + 1) {
                        if !next.starts_with('-') {
                            continue_session_id = Some(next.clone());
                            index += 2;
                        } else {
                            interactive = true;
                            index += 1;
                        }
                    } else {
                        interactive = true;
                        index += 1;
                    }
                }
                "--supervise" => {
                    supervise = true;
                    index += 1;
                }
                "--orchestrate" => {
                    orchestrate = true;
                    index += 1;
                }
                "--tasks" => {
                    tasks_path = Some(std::path::PathBuf::from(value("--tasks")?));
                    index += 2;
                }
                "--max-parallel" => {
                    max_parallel = value("--max-parallel")?
                        .parse::<usize>()
                        .map_err(|_| "--max-parallel must be a positive integer".to_string())?;
                    if max_parallel == 0 {
                        return Err("--max-parallel must be at least 1".to_string());
                    }
                    index += 2;
                }
                "--model" => {
                    model = Some(value("--model")?);
                    index += 2;
                }
                "--model-registry" => {
                    model_registry_path =
                        Some(std::path::PathBuf::from(value("--model-registry")?));
                    index += 2;
                }
                "--cwd" => {
                    cwd = Some(value("--cwd")?);
                    index += 2;
                }
                "--sandbox" => {
                    sandbox_preset = Some(
                        value("--sandbox")?
                            .parse()
                            .map_err(|e| format!("--sandbox: {e}"))?,
                    );
                    index += 2;
                }
                "--no-gh" => {
                    sandbox_gh.enabled = Some(false);
                    index += 1;
                }
                "--gh-token-file" => {
                    sandbox_gh.token_file = Some(value("--gh-token-file")?);
                    index += 2;
                }
                // chela#301: repeatable, adds to the defaults without replacing them.
                "--trusted-path" => {
                    trusted_paths.push(value("--trusted-path")?);
                    index += 2;
                }
                // chela#325: repeatable + comma-separated, like --trusted-path's
                // env-var counterpart below. Empty segments (trailing comma,
                // "--fallback a,,b") are dropped rather than producing a blank
                // model string that would fail provider detection later. A
                // leading `chela/` is stripped here (not just from --model,
                // chela#325 review) so a fallback model normalizes the same
                // way the primary does, and so `--fallback chela/agent/x`
                // cannot slip past the agent/ rejection below by hiding the
                // prefix it checks for.
                "--fallback" => {
                    let raw = value("--fallback")?;
                    for segment in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        let segment = segment
                            .strip_prefix(chela_providers::CHELA_MODEL_PREFIX)
                            .unwrap_or(segment);
                        if segment.is_empty() {
                            continue;
                        }
                        fallback_models.push(segment.to_string());
                    }
                    index += 2;
                }
                "--output-format" => {
                    output_format = Some(value("--output-format")?);
                    index += 2;
                }
                "--result" => {
                    result_path = Some(std::path::PathBuf::from(value("--result")?));
                    index += 2;
                }
                "--policy" => {
                    let raw = value("--policy")?;
                    policy = Some(match raw.as_str() {
                        "allow-all" => PolicyChoice::AllowAll,
                        "headless" => PolicyChoice::Headless,
                        other => {
                            return Err(format!(
                                "unsupported --policy {other:?}; v1 supports allow-all, headless"
                            ))
                        }
                    });
                    index += 2;
                }
                "--verbose" | "-v" => {
                    verbose = true;
                    index += 1;
                }
                "--auth" => {
                    let raw = value("--auth")?;
                    auth = Some(match raw.as_str() {
                        "subscription" => AuthChoice::Subscription,
                        other => {
                            return Err(format!(
                                "unsupported --auth {other:?}; supported: subscription"
                            ))
                        }
                    });
                    index += 2;
                }
                "--run-budget" => {
                    run_budget = Some(
                        value("--run-budget")?
                            .parse::<u64>()
                            .map_err(|_| "--run-budget must be a positive integer".to_string())?,
                    );
                    index += 2;
                }
                "--profile" => {
                    let name = value("--profile")?;
                    if chela_policy::profile_tiers(&name).is_none() {
                        return Err(format!(
                            "unknown --profile {name:?}; supported: plan, review, implement, orchestrate"
                        ));
                    }
                    profile = Some(name);
                    index += 2;
                }
                "--mcp" => {
                    let raw = value("--mcp")?;
                    mcp_allowlist = Some(if raw == "none" {
                        vec![]
                    } else {
                        raw.split(',').map(|s| s.trim().to_string()).collect()
                    });
                    index += 2;
                }
                "--recall" => {
                    recall_server = Some(value("--recall")?);
                    index += 2;
                }
                // chela#750: one-shot subagent scoping (set by the `agent` tool).
                "--tools" => {
                    let list: Vec<String> = value("--tools")?
                        .split(',')
                        .map(|t| t.trim().to_string())
                        .filter(|t| !t.is_empty())
                        .collect();
                    tools = Some(list);
                    index += 2;
                }
                "--system-prompt-file" => {
                    system_prompt_file =
                        Some(std::path::PathBuf::from(value("--system-prompt-file")?));
                    index += 2;
                }
                // chela#651 P1a: framed input / session dir / detach / attach.
                "--input-format" => {
                    let raw = value("--input-format")?;
                    input_format = Some(match raw.as_str() {
                        "stream-json" => InputFormat::StreamJson,
                        other => {
                            return Err(format!(
                                "unsupported --input-format {other:?}; supports: stream-json"
                            ))
                        }
                    });
                    index += 2;
                }
                "--session-dir" => {
                    session_dir = Some(std::path::PathBuf::from(value("--session-dir")?));
                    index += 2;
                }
                "--detach" => {
                    detach = true;
                    index += 1;
                }
                "--approval-channel" => {
                    approval_channel = true;
                    index += 1;
                }
                "--include-partial-messages" => {
                    include_partial_messages = true;
                    index += 1;
                }
                "--from-seq" => {
                    from_seq =
                        Some(value("--from-seq")?.parse::<u64>().map_err(|_| {
                            "--from-seq must be a non-negative integer".to_string()
                        })?);
                    index += 2;
                }
                "--steal" => {
                    steal = true;
                    index += 1;
                }
                "--attach" => {
                    attach_dir = Some(std::path::PathBuf::from(value("--attach")?));
                    index += 2;
                }
                other => return Err(format!("unrecognised argument: {other}")),
            }
        }
        // chela#469: the prompt from a file keeps it (and any nonce in it) out of argv.
        if let Some(path) = prompt_file {
            if prompt.is_some() {
                return Err("-p/--prompt and --prompt-file are mutually exclusive".to_string());
            }
            prompt = Some(
                std::fs::read_to_string(&path).map_err(|e| format!("--prompt-file {path}: {e}"))?,
            );
        }

        let resolved_format =
            resolve_format(output_format.as_deref(), std::io::stdout().is_terminal())?;

        sandbox_gh.validate()?;
        let verbose = verbose
            || std::env::var("CHELA_VERBOSE")
                .ok()
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

        // chela#651 P1a: the session flags belong to --interactive/--attach only;
        // reject them before the orchestrate/supervise/continue early returns,
        // which would otherwise drop them silently.
        let session_flag = input_format.is_some()
            || session_dir.is_some()
            || detach
            || attach_dir.is_some()
            || from_seq.is_some()
            || steal
            || approval_channel;
        if session_flag && (orchestrate || supervise || result_path.is_some()) {
            return Err(
                "--input-format/--session-dir/--detach/--attach/--from-seq/--steal/--approval-channel cannot be combined with --orchestrate, --supervise or --result"
                    .to_string(),
            );
        }

        // --orchestrate/--supervise spawn children via a hand-built passthrough list that
        // does not carry --model-registry/CHELA_MODEL_REGISTRY (same drop-prone shape the
        // session_flag guard above exists for): reject rather than silently never resolve it.
        if (orchestrate || supervise)
            && (model_registry_path.is_some() || std::env::var_os("CHELA_MODEL_REGISTRY").is_some())
        {
            return Err(
                "--model-registry/CHELA_MODEL_REGISTRY is not forwarded to --orchestrate or --supervise child tasks"
                    .to_string(),
            );
        }

        // chela#412 Phase 3: --orchestrate requires --tasks.
        if orchestrate {
            let tasks =
                tasks_path.ok_or_else(|| "--orchestrate requires --tasks <file>".to_string())?;
            if !tasks.exists() {
                return Err(format!("--tasks file does not exist: {}", tasks.display()));
            }
            let result_dir = result_path.unwrap_or_else(|| {
                let home = chela_context::store::SessionStore::default_path()
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| std::path::PathBuf::from("."));
                let run_ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis().to_string())
                    .unwrap_or_else(|_| "0".into());
                home.join("orchestrate").join(format!("orch-{run_ts}"))
            });
            let mut passthrough = Vec::new();
            if let Some(ref m) = model {
                passthrough.push("--model".to_string());
                passthrough.push(m.clone());
            }
            if let Some(ref c) = cwd {
                passthrough.push("--cwd".to_string());
                passthrough.push(c.clone());
            }
            if let Some(p) = policy {
                passthrough.extend(["--policy".to_string(), policy_flag(p).to_string()]);
            }
            if verbose {
                passthrough.push("--verbose".to_string());
            }
            if let Some(preset) = sandbox_preset {
                passthrough.extend(["--sandbox".to_string(), preset.as_str().to_string()]);
            }
            passthrough.extend(sandbox_gh.flags());
            for tp in &trusted_paths {
                passthrough.push("--trusted-path".to_string());
                passthrough.push(tp.clone());
            }
            if let Some(ref p) = profile {
                passthrough.push("--profile".to_string());
                passthrough.push(p.clone());
            }
            if let Some(ref mcp) = mcp_allowlist {
                passthrough.push("--mcp".to_string());
                if mcp.is_empty() {
                    passthrough.push("none".to_string());
                } else {
                    passthrough.push(mcp.join(","));
                }
            }
            if let Some(ref r) = recall_server {
                passthrough.push("--recall".to_string());
                passthrough.push(r.clone());
            }
            let timeout_secs = std::env::var("CHELA_TASK_TIMEOUT")
                .ok()
                .and_then(|v| v.parse().ok());
            return Ok(Self::Orchestrate(OrchestrateCliOptions {
                tasks_path: tasks,
                result_dir,
                passthrough,
                max_parallel,
                timeout_secs,
            }));
        }

        // chela#412: --supervise requires -p and --result.
        if supervise {
            let prompt = prompt
                .ok_or_else(|| "--supervise requires -p/--prompt or --prompt-file".to_string())?;
            if prompt.trim().is_empty() {
                return Err("-p/--prompt or --prompt-file must not be empty".to_string());
            }
            let result_dir =
                result_path.ok_or_else(|| "--supervise requires --result <dir>".to_string())?;
            // Collect remaining passthrough arguments for the child workers.
            let mut passthrough = Vec::new();
            if let Some(ref m) = model {
                passthrough.push("--model".to_string());
                passthrough.push(m.clone());
            }
            if let Some(ref c) = cwd {
                passthrough.push("--cwd".to_string());
                passthrough.push(c.clone());
            }
            if let Some(p) = policy {
                passthrough.extend(["--policy".to_string(), policy_flag(p).to_string()]);
            }
            if verbose {
                passthrough.push("--verbose".to_string());
            }
            if let Some(preset) = sandbox_preset {
                passthrough.extend(["--sandbox".to_string(), preset.as_str().to_string()]);
            }
            passthrough.extend(sandbox_gh.flags());
            for tp in &trusted_paths {
                passthrough.push("--trusted-path".to_string());
                passthrough.push(tp.clone());
            }
            if let Some(ref p) = profile {
                passthrough.push("--profile".to_string());
                passthrough.push(p.clone());
            }
            if let Some(ref mcp) = mcp_allowlist {
                passthrough.push("--mcp".to_string());
                if mcp.is_empty() {
                    passthrough.push("none".to_string());
                } else {
                    passthrough.push(mcp.join(","));
                }
            }
            if let Some(ref r) = recall_server {
                passthrough.push("--recall".to_string());
                passthrough.push(r.clone());
            }
            let run_budget = run_budget.or_else(|| {
                std::env::var("CHELA_RUN_BUDGET")
                    .ok()
                    .and_then(|v| v.parse().ok())
            });
            return Ok(Self::Supervise(SuperviseCliOptions {
                prompt,
                result_dir,
                passthrough,
                run_budget,
                profile,
                mcp_allowlist,
            }));
        }

        let registry = resolve_models(
            &mut model,
            &mut fallback_models,
            model_registry_path.as_deref(),
        )?;

        // chela#412: --continue <id> with --result routes to one-shot (not interactive).
        if continue_session_id.is_some() && result_path.is_some() {
            // One-shot continuation: the prompt is synthesized from the prior
            // session's context, so -p is not required (and is an error if present).
            if prompt.is_some() {
                return Err(
                    "--continue <id> with --result is mutually exclusive with -p/--prompt or --prompt-file"
                        .to_string(),
                );
            }
            // Use a placeholder prompt — the actual task context comes from
            // seed_from_prior's system_context.
            return Ok(Self::OneShot(OneShotOptions {
                prompt: "[continuation]".to_string(),
                model,
                model_registry_path,
                registry: registry.clone(),
                cwd,
                policy,
                auth,
                output_format: resolved_format,
                verbose,
                trusted_paths,
                sandbox_preset,
                sandbox_gh,
                fallback_models,
                result_path,
                continue_session_id,
                profile: profile.clone(),
                mcp_allowlist: mcp_allowlist.clone(),
                recall_server: recall_server.clone(),
                tools: tools.clone(),
                system_prompt_file: system_prompt_file.clone(),
            }));
        }

        // --continue without an id falls through to interactive (set above).
        if continue_session_id.is_some() && !interactive {
            interactive = true;
        }

        if interactive && (tools.is_some() || system_prompt_file.is_some()) {
            return Err("--tools and --system-prompt-file require a one-shot run (-p)".to_string());
        }
        if interactive && prompt.is_some() {
            return Err(
                "--interactive and -p/--prompt (or --prompt-file) are mutually exclusive"
                    .to_string(),
            );
        }
        if interactive && result_path.is_some() {
            return Err("--result requires -p/--prompt or --prompt-file".to_string());
        }

        // chela#651 P1a: --attach is its own subcommand shape — replay then
        // follow. Validated here so a bad combo fails before any runtime work.
        if let Some(dir) = attach_dir {
            if prompt.is_some() || interactive {
                return Err("--attach is mutually exclusive with -p and --interactive".to_string());
            }
            if session_dir.is_some() || detach || input_format.is_some() || approval_channel {
                return Err(
                    "--attach is mutually exclusive with --session-dir, --detach, \
                     --input-format and --approval-channel"
                        .to_string(),
                );
            }
            return Ok(Self::Attach(AttachOptions {
                dir,
                from_seq,
                steal,
            }));
        }
        if from_seq.is_some() || steal {
            return Err("--from-seq and --steal require --attach <dir>".to_string());
        }
        if detach && session_dir.is_none() {
            return Err("--detach requires --session-dir <dir>".to_string());
        }
        if session_dir.is_some() && input_format.is_none() {
            return Err(
                "--session-dir requires --input-format stream-json (the spool session is framed)"
                    .to_string(),
            );
        }
        if input_format.is_some() && !interactive {
            return Err("--input-format requires --interactive".to_string());
        }
        if include_partial_messages && !interactive {
            return Err("--include-partial-messages requires --interactive".to_string());
        }
        if approval_channel && input_format.is_none() {
            return Err(
                "--approval-channel requires --input-format stream-json (an authenticated, \
                 framed session)"
                    .to_string(),
            );
        }

        // Env supplement, merged AFTER argv so either source can add: split on
        // ':', empty segments dropped.
        if let Ok(extra) = std::env::var("CHELA_TRUSTED_PATHS") {
            for segment in extra.split(':').filter(|s| !s.is_empty()) {
                trusted_paths.push(segment.to_string());
            }
        }

        // chela#325: agent/ models are subprocess-based (Claude Code bridge),
        // not a direct chela_kernel::ApiClient — chela_tools::fallback_client
        // has no arm for them. This is a CONFIG error (hard startup failure),
        // not the AC4 warn-and-skip path, because it is structurally
        // unsupported rather than a transient auth failure.
        if let Some(fb) = fallback_models
            .iter()
            .find(|fb| fb.starts_with(chela_providers::AGENT_MODEL_PREFIX))
        {
            return Err(format!(
                "--fallback does not support agent/ models (subprocess-based, not a direct API client): {fb}"
            ));
        }

        if interactive {
            return Ok(Self::Interactive(CommonOptions {
                model,
                model_registry_path,
                registry: registry.clone(),
                cwd,
                policy,
                auth,
                output_format: resolved_format,
                verbose,
                trusted_paths,
                sandbox_preset,
                sandbox_gh,
                fallback_models,
                resume,
                continue_session,
                sessions,
                persist: true,
                profile: profile.clone(),
                mcp_allowlist: mcp_allowlist.clone(),
                recall_server: recall_server.clone(),
                tools: None,
                system_prompt_file: None,
                hermetic: None,
                input_format,
                session_dir,
                detach,
                approval_channel,
                include_partial_messages,
            }));
        }

        let prompt = prompt.ok_or_else(|| "-p/--prompt is required".to_string())?;
        if prompt.trim().is_empty() {
            return Err("-p/--prompt or --prompt-file must not be empty".to_string());
        }

        Ok(Self::OneShot(OneShotOptions {
            prompt,
            model,
            model_registry_path,
            registry,
            cwd,
            policy,
            auth,
            output_format: resolved_format,
            verbose,
            trusted_paths,
            sandbox_preset,
            sandbox_gh,
            fallback_models,
            result_path,
            continue_session_id: None,
            profile,
            mcp_allowlist,
            recall_server,
            tools,
            system_prompt_file,
        }))
    }

    fn parse_store(args: &[String]) -> Result<StoreSubcommand, String> {
        if args.is_empty() {
            return Err("store: subcommand required (put, peek, get, list, gc, delete)".into());
        }
        match args[0].as_str() {
            "put" => {
                let file = args.get(1).ok_or("store put: <file> required")?.clone();
                let mut summary = None;
                let mut ttl_hours = None;
                let mut i = 2;
                while i < args.len() {
                    match args[i].as_str() {
                        "--summary" => {
                            summary = args.get(i + 1).cloned();
                            i += 2;
                        }
                        "--ttl-hours" => {
                            ttl_hours = args.get(i + 1).and_then(|v| v.parse().ok());
                            i += 2;
                        }
                        _ => return Err(format!("store put: unknown flag {}", args[i])),
                    }
                }
                Ok(StoreSubcommand::Put {
                    file,
                    summary,
                    ttl_hours,
                })
            }
            "peek" => {
                let ref_id = args.get(1).ok_or("store peek: <ref> required")?.clone();
                Ok(StoreSubcommand::Peek { ref_id })
            }
            "get" => {
                let ref_id = args.get(1).ok_or("store get: <ref> required")?.clone();
                let mut offset = None;
                let mut max_bytes = None;
                let mut i = 2;
                while i < args.len() {
                    match args[i].as_str() {
                        "--offset" => {
                            offset = args.get(i + 1).and_then(|v| v.parse().ok());
                            i += 2;
                        }
                        "--max-bytes" => {
                            max_bytes = args.get(i + 1).and_then(|v| v.parse().ok());
                            i += 2;
                        }
                        _ => return Err(format!("store get: unknown flag {}", args[i])),
                    }
                }
                Ok(StoreSubcommand::Get {
                    ref_id,
                    offset,
                    max_bytes,
                })
            }
            "list" => {
                let mut agent = None;
                let mut since_hours = None;
                let mut i = 1;
                while i < args.len() {
                    match args[i].as_str() {
                        "--by" => {
                            agent = args.get(i + 1).cloned();
                            i += 2;
                        }
                        "--since" => {
                            since_hours = args.get(i + 1).and_then(|v| v.parse().ok());
                            i += 2;
                        }
                        _ => return Err(format!("store list: unknown flag {}", args[i])),
                    }
                }
                Ok(StoreSubcommand::List { agent, since_hours })
            }
            "gc" => Ok(StoreSubcommand::Gc),
            "delete" => {
                let ref_id = args.get(1).ok_or("store delete: <ref> required")?.clone();
                Ok(StoreSubcommand::Delete { ref_id })
            }
            other => Err(format!("store: unknown subcommand {other}")),
        }
    }
}

fn run_store(cmd: StoreSubcommand) -> ExitCode {
    let store_dir = chela_context::store::SessionStore::default_path();
    let data_dir = store_dir.parent().unwrap_or(std::path::Path::new("."));
    let mut store = chela_store::ContentStore::open(data_dir);
    if store.is_degraded() {
        eprintln!("chela store: store is degraded — cannot proceed");
        return ExitCode::Internal;
    }
    match cmd {
        StoreSubcommand::Put {
            file,
            summary,
            ttl_hours,
        } => {
            let opts = chela_store::PutOpts {
                summary,
                ttl_hours,
                ..Default::default()
            };
            match store.put_file(std::path::Path::new(&file), &opts) {
                Ok(manifest) => {
                    println!("{manifest}");
                    ExitCode::Clean
                }
                Err(e) => {
                    eprintln!("chela store put: {e}");
                    ExitCode::Internal
                }
            }
        }
        StoreSubcommand::Peek { ref_id } => match store.peek(&ref_id) {
            Ok(manifest) => {
                println!("{manifest}");
                ExitCode::Clean
            }
            Err(e) => {
                eprintln!("chela store peek: {e}");
                ExitCode::Internal
            }
        },
        StoreSubcommand::Get {
            ref_id,
            offset,
            max_bytes,
        } => {
            let range = match (offset, max_bytes) {
                (Some(o), Some(m)) => Some(chela_store::LoadRange {
                    offset: o,
                    max_bytes: m,
                }),
                (Some(o), None) => Some(chela_store::LoadRange {
                    offset: o,
                    max_bytes: 262_144,
                }),
                (None, Some(m)) => Some(chela_store::LoadRange {
                    offset: 0,
                    max_bytes: m,
                }),
                (None, None) => None,
            };
            match store.load(&ref_id, range.as_ref()) {
                Ok(data) => {
                    use std::io::Write;
                    let _ = std::io::stdout().write_all(&data);
                    ExitCode::Clean
                }
                Err(e) => {
                    eprintln!("chela store get: {e}");
                    ExitCode::Internal
                }
            }
        }
        StoreSubcommand::List { agent, since_hours } => {
            let filter = chela_store::ListFilter {
                agent_id: agent,
                since_hours,
                ..Default::default()
            };
            match store.list(&filter) {
                Ok(manifests) => {
                    for m in &manifests {
                        println!("{m}\n");
                    }
                    if manifests.is_empty() {
                        println!("(no refs)");
                    }
                    ExitCode::Clean
                }
                Err(e) => {
                    eprintln!("chela store list: {e}");
                    ExitCode::Internal
                }
            }
        }
        StoreSubcommand::Gc => {
            store.last_gc_force();
            match store.gc() {
                Ok(stats) => {
                    println!(
                        "GC: {} refs expired, {} blobs removed, {} bytes freed",
                        stats.refs_expired, stats.blobs_removed, stats.bytes_freed
                    );
                    ExitCode::Clean
                }
                Err(e) => {
                    eprintln!("chela store gc: {e}");
                    ExitCode::Internal
                }
            }
        }
        StoreSubcommand::Delete { ref_id } => match store.delete_ref(&ref_id) {
            Ok(()) => {
                println!("deleted ref {ref_id}");
                ExitCode::Clean
            }
            Err(e) => {
                eprintln!("chela store delete: {e}");
                ExitCode::Internal
            }
        },
    }
}

fn run_login_command() -> Result<(), ExitCode> {
    let config = ChelaConfig::load().map_err(|error| {
        eprintln!("chela: {error}");
        ExitCode::Internal
    })?;
    chela_providers::run_login(config.oauth()).map_err(|error| {
        // SANITISE AT THE EMISSION SITE, not per-variant at construction.
        //
        // `LoginError::Denied` sanitised `error` and `error_description` where they were
        // built, so the module header's claim that provider text is sanitised before reaching
        // a terminal was true of the callback and FALSE of the token exchange:
        // `LoginError::Exchange` carries `ApiError`'s Display, which renders the raw response
        // body, and it was printed verbatim. Sanitising the rendered string here makes the
        // property hold for every variant, including any added later.
        eprintln!(
            "chela: login failed: {}",
            chela_providers::sanitize_for_terminal(&error.to_string())
        );
        ExitCode::ProviderAuth
    })
}

/// `chela login codex` — ChatGPT/Codex device-code OAuth flow (chela#222).
///
/// Displays the user code FIRST, then awaits the poll future: the user needs
/// the code to complete the browser step the poll is waiting on. Saving is
/// chela-side only (`$CHELA_HOME/codex-auth/default.json`) — the official
/// Codex CLI's store is never written.
fn run_login_codex_command() -> Result<(), ExitCode> {
    let runtime = tokio::runtime::Runtime::new().map_err(|error| {
        eprintln!("chela: {error}");
        ExitCode::Internal
    })?;

    let (info, poll) = match runtime.block_on(chela_providers::login_codex::start_device_flow()) {
        Ok(pair) => pair,
        Err(error) => {
            eprintln!(
                "chela: login codex failed: {}",
                chela_providers::sanitize_for_terminal(&error.to_string())
            );
            return Err(ExitCode::ProviderAuth);
        }
    };
    println!("Enter code {} at {}", info.user_code, info.verification_uri);
    println!("Waiting for authorization...");

    let auth = match runtime.block_on(poll) {
        Ok(auth) => auth,
        Err(error) => {
            eprintln!(
                "chela: login codex failed: {}",
                chela_providers::sanitize_for_terminal(&error.to_string())
            );
            return Err(ExitCode::ProviderAuth);
        }
    };

    // chela#1120: no turn observer here, so the queued warn-once lines go to stderr (the
    // failure paths are covered by the flush at process exit in `main`).
    chela_providers::codex_auth::flush_pending_warnings_to_stderr();
    chela_providers::codex_auth_store::save_login_for_profile("default", &auth).map_err(
        |error| {
            eprintln!("chela: could not save codex auth: {error}");
            ExitCode::Internal
        },
    )?;
    println!("Codex login successful.");
    Ok(())
}

/// `chela login grok` — xAI Grok subscription device-code flow (chela#1240). Same shape as
/// [`run_login_codex_command`]: only the user code and URL are printed, and the credential is
/// saved under `$CHELA_HOME/grok-auth/default.json`.
fn run_login_grok_command() -> Result<(), ExitCode> {
    let runtime = tokio::runtime::Runtime::new().map_err(|error| {
        eprintln!("chela: {error}");
        ExitCode::Internal
    })?;
    let failed = |error: chela_providers::ApiError| {
        eprintln!(
            "chela: login grok failed: {}",
            chela_providers::sanitize_for_terminal(&error.to_string())
        );
        ExitCode::ProviderAuth
    };

    let (info, poll) = runtime
        .block_on(chela_providers::login_grok::start_device_flow())
        .map_err(failed)?;
    println!(
        "{}",
        grok_device_prompt(&info.user_code, &info.verification_uri)
    );
    println!("Waiting for authorization...");
    let auth = runtime.block_on(poll).map_err(failed)?;

    // No turn observer here: queued warn-once lines (e.g. the version fallback) go to stderr.
    chela_providers::codex_auth::flush_pending_warnings_to_stderr();
    chela_providers::codex_auth_store::save_login_in(
        chela_providers::codex_auth_store::AuthStore::Grok,
        "default",
        &auth,
    )
    .map_err(|error| {
        eprintln!(
            "chela: Grok login succeeded but the token was not stored: {} — fix the $CHELA_HOME \
             directory permissions and run `chela login grok` again",
            chela_providers::sanitize_for_terminal(&error.to_string())
        );
        ExitCode::Internal
    })?;
    println!("Grok login successful.");
    Ok(())
}

/// `chela usage grok` — credit figures only. Exit 3 is auth, exit 1 is any other failure.
fn run_usage_grok_command() -> Result<(), ExitCode> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| {
            eprintln!("chela: {error}");
            ExitCode::Internal
        })?;
    usage_grok_exit(runtime.block_on(chela_providers::grok_usage::fetch_report()))
}

#[rustfmt::skip] // one line: LOC budget
fn usage_grok_exit(result: Result<String, chela_providers::grok_usage::GrokUsageError>) -> Result<(), ExitCode> {
    match result {
        Ok(text) => { println!("{text}"); Ok(()) }
        // No usable fields stays that sentence, on stdout, with a failed status.
        Err(error) if error.to_string() == chela_providers::grok_usage::EMPTY_REPORT => { println!("{error}"); Err(ExitCode::TaskFailed) }
        Err(error) => { eprintln!("chela: {error}"); Err(match error { chela_providers::grok_usage::GrokUsageError::Auth(_) => ExitCode::ProviderAuth, chela_providers::grok_usage::GrokUsageError::Failed(_) => ExitCode::TaskFailed }) }
    }
}

fn run_usage_budget_command() -> Result<(), ExitCode> {
    use chela_context::paid_budget::{format_usd, SendGuard};
    let Some(ledger) = ChelaConfig::load()
        .and_then(|config| config.paid_budget_ledger())
        .map_err(|error| {
            eprintln!("chela: {error}");
            ExitCode::TaskFailed
        })?
    else {
        println!("paid budget: off (paid_budget_usd_per_period unset)");
        return Ok(());
    };
    let path = ledger.path().expect("budget ledger always has a path");
    let now = std::time::UNIX_EPOCH
        .elapsed()
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .ok_or_else(|| {
            eprintln!("chela: invalid system clock for paid budget usage");
            ExitCode::TaskFailed
        })?;
    let snapshot = ledger.snapshot(now).map_err(|error| {
        eprintln!(
            "chela: could not read paid budget ledger {}: {error}",
            chela_providers::sanitize_for_terminal(&path.display().to_string())
        );
        ExitCode::TaskFailed
    })?;
    let Some(snapshot) = snapshot else {
        println!("no paid budget ledger yet");
        return Ok(());
    };
    println!("period: {}", snapshot.period);
    println!("cap: {}", format_usd(snapshot.cap.into()));
    println!("settled: {}", format_usd(snapshot.settled));
    println!("reserved_live: {}", format_usd(snapshot.reserved_live));
    println!("remaining: {}", format_usd(snapshot.remaining.into()));
    println!("warnings_emitted: {:?}", snapshot.warnings_emitted);
    Ok(())
}

/// The line that tells the user where to approve the Grok login. Both values come from the
/// server, so they are sanitised before they reach the terminal.
fn grok_device_prompt(user_code: &str, uri: &str) -> String {
    format!(
        "Enter code {} at {}",
        chela_providers::sanitize_for_terminal(user_code),
        chela_providers::sanitize_for_terminal(uri)
    )
}

/// Maps kernel turn callbacks onto wire events, so each is emitted when it happens rather
/// than reconstructed from the summary afterwards.
struct StreamObserver {
    emitter: StreamEmitter,
    context_gauge: Arc<AtomicU8>,
    usage: UsageLedger,
    /// chela#1042: tool calls and results are redacted (known values + credential shapes)
    /// before they reach any sink the emitter writes: stdout, the event log, the spool.
    redactor: chela_context::redactor::SecretRedactor,
    /// chela#1192 K1: `Some` only under `--include-partial-messages`; holds the live-preview state.
    partial: Option<chela_context::redactor::StreamingRedactor>,
    /// A `message_delta` went out since the last reset or `message`. `finish()` clears the
    /// redactor's own record, so a retraction after a block boundary or a validation failure
    /// must ask this flag, not `has_emitted()`.
    wire_emitted: bool,
}

/// Object keys whose string value is a credential whole, whatever its shape.
const AUTH_HEADER_KEYS: [&str; 4] = [
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "private-token",
];

/// chela#1043: `value` with every string leaf redacted, and the value under an auth-header
/// key replaced whole. Leaves are redacted unescaped, so a known value holding a quote or
/// a backslash is found even though the JSON text spells it escaped.
fn redact_json_leaves(
    redactor: &chela_context::redactor::SecretRedactor,
    value: &serde_json::Value,
) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::String(s) => Value::String(redactor.redact_for_display(s)),
        // A number or bool is judged by its text; it stays itself unless that text changed.
        Value::Number(_) | Value::Bool(_) => {
            let text = value.to_string();
            let red = redactor.redact_for_display(&text);
            if red == text {
                value.clone()
            } else {
                Value::String(red)
            }
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| redact_json_leaves(redactor, v))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let is_auth = AUTH_HEADER_KEYS.iter().any(|h| k.eq_ignore_ascii_case(h));
                    let v = if is_auth && !v.is_null() {
                        Value::String("[REDACTED:auth-header]".into())
                    } else {
                        redact_json_leaves(redactor, v)
                    };
                    (redactor.redact_for_display(k), v)
                })
                .collect(),
        ),
        Value::Null => Value::Null,
    }
}

/// chela#1261: show the spaced form, with spans from it and from the separator-deleted form.
fn redact_separated(redactor: &chela_context::redactor::SecretRedactor, text: &str) -> String {
    let forms = separator_forms(text);
    let mut spans = redactor.display_spans(&forms.spaced);
    if forms.joined != forms.spaced {
        for span in redactor.display_spans(&forms.joined) {
            let range = forms.joined_at[span.range.start]..forms.joined_at[span.range.end];
            if !range.is_empty() {
                spans.push(chela_transport::scrub::Span {
                    range,
                    label: span.label,
                    known: span.known,
                });
            }
        }
    }
    chela_transport::scrub::replace_spans(&forms.spaced, spans)
}

/// JSON strings and keys through [`redact_separated`] so `\u001b` is a real control first.
fn fold_tool_input(redactor: &chela_context::redactor::SecretRedactor, input: &str) -> String {
    fn walk(
        redactor: &chela_context::redactor::SecretRedactor,
        value: &serde_json::Value,
    ) -> serde_json::Value {
        match value {
            serde_json::Value::String(s) => {
                serde_json::Value::String(redact_separated(redactor, s))
            }
            serde_json::Value::Array(items) => {
                serde_json::Value::Array(items.iter().map(|v| walk(redactor, v)).collect())
            }
            serde_json::Value::Object(map) => serde_json::Value::Object(
                map.iter()
                    .map(|(k, v)| (redact_separated(redactor, k), walk(redactor, v)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(input) else {
        return redact_separated(redactor, input);
    };
    let folded = walk(redactor, &value);
    if folded == value {
        input.to_string()
    } else {
        folded.to_string()
    }
}

/// chela#1043: a tool call's `input` as an operator-visible sink may show it — known values
/// and credential shapes redacted. An input with nothing to redact is returned byte-identical
/// (no re-serialisation); valid JSON in gives valid JSON out (the TUI and other clients parse
/// `input`); anything else is redacted as text. Fail-closed: when redaction changed anything,
/// neither the raw input nor an un-re-redacted rewrite is returned. Text that is not JSON
/// (a truncated object, say) comes back as the text-pass result, not wrapped as a JSON string.
fn redact_tool_input(redactor: &chela_context::redactor::SecretRedactor, input: &str) -> String {
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(input) else {
        return redactor.redact_for_display(input);
    };
    // chela#1075: a null under an auth-header key holds no secret, but the text pass flags the
    // key and would turn the object into invalid JSON. The text pass therefore sees the input
    // without null-valued auth keys; a result that changed anything is built from that same
    // probe (those keys are dropped, a redacted result is not byte-identical anyway).
    let probe = strip_null_auth(&parsed);
    let probe_text = if probe == parsed {
        input.to_string()
    } else {
        probe.to_string()
    };
    let text_pass = redactor.redact_for_display(&probe_text);
    let walked = redact_json_leaves(redactor, &probe);
    if walked == probe && text_pass == probe_text {
        return input.to_string();
    }
    let candidate = if walked == probe {
        text_pass
    } else {
        redactor.redact_for_display(&walked.to_string())
    };
    if serde_json::from_str::<serde_json::Value>(&candidate).is_ok() {
        candidate
    } else {
        serde_json::Value::String(candidate).to_string()
    }
}

/// `value` without the object entries whose key is an auth-header key and whose value is null.
fn strip_null_auth(value: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::Array(items) => Value::Array(items.iter().map(strip_null_auth).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(k, v)| {
                    !(v.is_null() && AUTH_HEADER_KEYS.iter().any(|h| k.eq_ignore_ascii_case(h)))
                })
                .map(|(k, v)| (k.clone(), strip_null_auth(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// chela#758: sums of the `provider_usage` events this process emitted. chela#868: each call
/// is priced at the model its event names (a call naming none is unpriced, as in the kernel's
/// `Spend`: no model is invented for it), and turn, task and process costs add up their
/// calls' costs. chela#869: a cost covers priced calls only; a close whose calls were all
/// unpriced or carried no usage logs no cost at all, and `unpriced_calls` /
/// `usage_missing_calls` say when a cost is partial. A subagent's usage stays in its own log:
/// it is a separate process.
#[derive(Clone, Default)]
struct UsageLedger(Arc<Mutex<LedgerState>>);

/// A closed turn's, task's or process's usage sums and cost, as their close events log them.
type TurnSpend = (Option<UsageTotals>, Option<f64>);

#[derive(Default)]
struct LedgerState {
    table: Option<Arc<ModelTable>>,
    turn: UsageTotals,
    task: UsageTotals,
    process: UsageTotals,
    turn_cost: f64,
    task_cost: f64,
    process_cost: f64,
}

impl LedgerState {
    /// chela#868: a call is priced at the model its event names. One naming no model is
    /// unpriced, as in the kernel's `Spend`: no model is invented for it.
    fn price(&mut self, usage: chela_context::TokenUsage, model: Option<&str>) {
        match model.and_then(|m| call_cost_usd(usage, m, self.table.as_deref())) {
            Some(c) => {
                self.turn_cost += c;
                self.task_cost += c;
                self.process_cost += c;
            }
            None => {
                self.turn.unpriced_calls += 1;
                self.task.unpriced_calls += 1;
                self.process.unpriced_calls += 1;
            }
        }
    }
}

impl UsageLedger {
    fn with_table(table: Option<Arc<ModelTable>>) -> Self {
        Self(Arc::new(Mutex::new(LedgerState {
            table,
            ..LedgerState::default()
        })))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, LedgerState> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn add(&self, model: Option<&str>, usage: Option<&chela_context::TokenUsage>) {
        let tokens = usage.map(|u| {
            let (cw, cr) = (u.cache_creation_input_tokens, u.cache_read_input_tokens);
            [u.input_tokens, u.output_tokens, cw, cr]
        });
        let mut state = self.state();
        state.turn.add(tokens);
        state.task.add(tokens);
        state.process.add(tokens);
        if let Some(usage) = usage {
            state.price(*usage, model);
        }
    }

    /// Closes the turn: its sums (`None` without a call) and the sum of its calls' costs. The
    /// cost is `None`, never 0, when calls were made and none could be priced.
    fn end_turn(&self) -> TurnSpend {
        let mut state = self.state();
        let usage = std::mem::take(&mut state.turn).nonempty();
        let cost = std::mem::take(&mut state.turn_cost);
        (usage, usage.and_then(|t| t.known_cost(cost)))
    }

    /// Closes the task: its sums and the sum of its calls' costs (`None` when unknown).
    fn end_task(&self) -> TurnSpend {
        let mut state = self.state();
        let usage = std::mem::take(&mut state.task);
        let cost = std::mem::take(&mut state.task_cost);
        (usage.nonempty(), usage.known_cost(cost))
    }

    fn process(&self) -> TurnSpend {
        let state = self.state();
        (
            state.process.nonempty(),
            state.process.known_cost(state.process_cost),
        )
    }
}

/// chela#880: a worker result's cost from the ledger's task pair — the counters say when
/// `usd` covers only part of the spend, and `usd` is `None` when none of it is known.
fn cost_summary(
    usage: Option<&UsageTotals>,
    usd: Option<f64>,
) -> chela_context::worker_result::CostSummary {
    let u = usage.copied().unwrap_or_default();
    let n = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
    chela_context::worker_result::CostSummary {
        input_tokens: n(u.input_tokens),
        output_tokens: n(u.output_tokens),
        cache_creation_tokens: n(u.cache_creation_input_tokens),
        cache_read_tokens: n(u.cache_read_input_tokens),
        usd,
        unpriced_calls: u.unpriced_calls,
        usage_missing_calls: u.usage_missing_calls,
    }
}

impl StreamObserver {
    /// chela#1192 K1: drop buffered preview text; if any was emitted, tell the consumer to
    /// discard it (`message_delta_reset`). Nothing emitted, nothing sent.
    fn retract_partial(&mut self) {
        let Some(partial) = self.partial.as_mut() else {
            return;
        };
        partial.reset();
        if std::mem::take(&mut self.wire_emitted) {
            self.emitter.emit_lossy(&Event::MessageDeltaReset {});
        }
    }

    /// chela#1132: the fallback lines to `out`; a warning lost on both channels (not a broken
    /// pipe) fails the delivery, not silently.
    fn warn_to(&mut self, out: &mut impl std::io::Write, message: &str) {
        let redacted = redacted_warning(&self.redactor, message);
        for line in provider_warning_fallback(&self.emitter, redacted) {
            if chela_kernel::compact::write_warning_best_effort(out, &format!("{line}\n")) {
                self.emitter.note_delivery_failure();
            }
        }
    }
}

impl TurnObserver for StreamObserver {
    fn on_provider_usage(
        &mut self,
        iteration: Option<u32>,
        model: Option<&str>,
        side_call: bool,
        usage: Option<&chela_context::TokenUsage>,
    ) {
        self.usage.add(model, usage);
        self.emitter.emit_lossy(&Event::ProviderUsage {
            iteration,
            model: model.map(str::to_string),
            side_call,
            input_tokens: usage.map(|u| u.input_tokens),
            output_tokens: usage.map(|u| u.output_tokens),
            cache_creation_input_tokens: usage.map(|u| u.cache_creation_input_tokens),
            cache_read_input_tokens: usage.map(|u| u.cache_read_input_tokens),
            usage_missing: usage.is_none(),
        });
    }

    fn on_turn_start(&mut self, turn: u32) {
        self.emitter.emit_lossy(&Event::TurnStart { turn });
    }

    fn on_text_delta(&mut self, delta: &str) {
        let Some(partial) = self.partial.as_mut() else {
            return;
        };
        if let Some(text) = partial.push(delta) {
            self.wire_emitted = true;
            self.emitter.emit_lossy(&Event::MessageDelta { text });
        }
    }

    fn on_text_stream_end(&mut self, completed: bool) {
        let Some(partial) = self.partial.as_mut() else {
            return;
        };
        if completed {
            if let Some(text) = partial.finish() {
                self.wire_emitted = true;
                self.emitter.emit_lossy(&Event::MessageDelta { text });
            }
        } else {
            self.retract_partial();
        }
    }

    fn on_text_discard(&mut self) {
        self.retract_partial();
    }

    fn on_text_block_end(&mut self) {
        let Some(partial) = self.partial.as_mut() else {
            return;
        };
        if let Some(text) = partial.finish() {
            self.wire_emitted = true;
            self.emitter.emit_lossy(&Event::MessageDelta { text });
        }
    }

    fn on_assistant_text(&mut self, text: &str) {
        self.wire_emitted = false; // the final `message` supersedes every preview of the call
        self.emitter.emit_lossy(&Event::Message {
            text: self.redactor.redact_for_display(text),
        });
    }

    fn on_tool_call(&mut self, id: &str, name: &str, input: &str) {
        self.emitter.emit_lossy(&Event::ToolCall {
            id: id.to_string(),
            name: name.to_string(),
            input: redact_tool_input(&self.redactor, input),
        });
    }

    fn on_tool_result(&mut self, id: &str, output: &str, is_error: bool) {
        // `output` is already rendered by chela-context; nothing is reformatted here beyond
        // chela#1042: the whole text is redacted for every sink the emitter writes.
        self.emitter.emit_lossy(&Event::ToolResult {
            id: id.to_string(),
            output: self.redactor.redact_for_display(output),
            is_error,
        });
    }

    fn on_policy_block(&mut self, policy_id: &str, reason: &str) {
        self.emitter.emit_lossy(&Event::PolicyBlock {
            policy_id: policy_id.to_string(),
            reason: self.redactor.redact_for_display(reason),
        });
    }
    fn on_policy_evaluated(
        &mut self,
        tool_name: &str,
        verdict: &str,
        policy_id: &str,
        reason: Option<&str>,
        input_summary: Option<&str>,
    ) {
        self.emitter.emit_lossy(&Event::PolicyEvaluated {
            tool_name: tool_name.to_string(),
            verdict: verdict.to_string(),
            policy_id: policy_id.to_string(),
            reason: reason.map(|s| self.redactor.redact_for_display(s)),
            input_summary: input_summary.map(|s| self.redactor.redact_for_display(s)),
        });
    }
    fn on_policy_override(
        &mut self,
        tool_name: &str,
        original_policy_id: &str,
        override_source: &str,
        override_reason: &str,
    ) {
        self.emitter.emit_lossy(&Event::PolicyOverride {
            tool_name: tool_name.to_string(),
            original_policy_id: original_policy_id.to_string(),
            override_source: override_source.to_string(),
            override_reason: self.redactor.redact_for_display(override_reason),
        });
    }
    fn on_context_usage(&mut self, pct: u8) {
        self.context_gauge.store(pct.max(1), Ordering::Relaxed);
    }
    fn on_turn_retry(&mut self, attempt: u32, max: u32, reason: &str, backoff_secs: f64) {
        self.emitter.emit_lossy(&Event::TurnRetry {
            attempt,
            max,
            reason: self.redactor.redact_for_display(reason),
            backoff_secs,
        });
    }
    fn on_compact(&mut self, before: usize, after: usize) {
        self.emitter.emit_lossy(&Event::Compact {
            before_tokens: before,
            after_tokens: after,
        });
    }
    fn on_compact_notice(&mut self, code: &str, reason: Option<&str>, trigger: &str) {
        self.emitter.emit_lossy(&Event::CompactNotice {
            code: code.to_string(),
            reason: reason.map(str::to_string),
            trigger: trigger.to_string(),
        });
    }
    fn on_phase_change(
        &mut self,
        from: Option<&str>,
        to: &str,
        step: Option<u32>,
        total: Option<u32>,
        label: Option<&str>,
    ) {
        self.emitter.emit_lossy(&Event::PhaseChange {
            from: from.map(String::from),
            to: to.to_string(),
            step,
            total,
            label: label.map(String::from),
        });
        let banner = match (step, total, label) {
            (Some(s), Some(t), Some(l)) => format!("═══ PHASE: {to} (step {s}/{t}: {l}) ═══"),
            (Some(s), Some(t), None) => format!("═══ PHASE: {to} (step {s}/{t}) ═══"),
            (_, _, Some(l)) => format!("═══ PHASE: {to} ({l}) ═══"),
            _ => format!("═══ PHASE: {to} ═══"),
        };
        eprintln!("{banner}");
    }
    /// chela#957: a non-fatal provider diagnostic becomes a structured,
    /// non-fatal `error` event (stream-json NDJSON, or the log in text mode).
    fn on_provider_warning(&mut self, message: &str) {
        self.warn_to(&mut std::io::stderr(), message);
    }
    fn on_memory_error(&mut self, event: &chela_kernel::conversation::MemoryErrorEvent) {
        // chela#560 review round 1 (Important): memory failures were
        // structurally invisible — every concrete observer inherited the
        // no-op default, so a hung memory server taxed each phase
        // transition with nothing but one deduped stderr line per session.
        let kind = match event.kind {
            chela_kernel::conversation::MemoryErrorKind::Timeout => "timeout",
            chela_kernel::conversation::MemoryErrorKind::CallFailed => "call_failed",
            chela_kernel::conversation::MemoryErrorKind::NotConnected => "not_connected",
        };
        self.emitter.emit_lossy(&Event::Error {
            code: format!("memory_{kind}"),
            fatal: false,
            message: format!(
                "memory server '{}': {} (tool: '{}')",
                event.server, event.message, event.tool
            ),
        });
    }
}

/// Wraps two observers so both fire on every callback. A panic in `b`
/// (the diagnostic verbose observer) is caught and logged to stderr rather
/// than propagated — a debug-only feature must never crash the primary stream.
struct CompositeObserver {
    a: Box<dyn TurnObserver>,
    b: Box<dyn TurnObserver>,
}

macro_rules! call_b_safe {
    ($self:expr, $method:ident $(, $arg:expr)*) => {{
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            $self.b.$method($($arg),*);
        }));
        if let Err(e) = result {
            let msg = e
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| e.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("unknown panic");
            eprintln!("[verbose] observer panicked: {msg}");
        }
    }};
}

impl TurnObserver for CompositeObserver {
    // chela#651 P1b: every hook is forwarded — a missing one falls to the trait's
    // no-op default silently (the chela#627 wrapper trap).
    fn on_approval_request(&mut self, request: &chela_kernel::approval::ApprovalRequest) {
        self.a.on_approval_request(request);
        call_b_safe!(self, on_approval_request, request);
    }
    fn on_turn_start(&mut self, turn: u32) {
        self.a.on_turn_start(turn);
        call_b_safe!(self, on_turn_start, turn);
    }
    fn on_provider_usage(
        &mut self,
        iteration: Option<u32>,
        model: Option<&str>,
        side_call: bool,
        usage: Option<&chela_context::TokenUsage>,
    ) {
        self.a.on_provider_usage(iteration, model, side_call, usage);
        call_b_safe!(self, on_provider_usage, iteration, model, side_call, usage);
    }
    fn on_assistant_text(&mut self, text: &str) {
        self.a.on_assistant_text(text);
        call_b_safe!(self, on_assistant_text, text);
    }
    fn on_text_delta(&mut self, delta: &str) {
        self.a.on_text_delta(delta);
        call_b_safe!(self, on_text_delta, delta);
    }
    fn on_text_stream_end(&mut self, completed: bool) {
        self.a.on_text_stream_end(completed);
        call_b_safe!(self, on_text_stream_end, completed);
    }
    fn on_text_discard(&mut self) {
        self.a.on_text_discard();
        call_b_safe!(self, on_text_discard);
    }
    fn on_text_block_end(&mut self) {
        self.a.on_text_block_end();
        call_b_safe!(self, on_text_block_end);
    }
    fn on_tool_call(&mut self, id: &str, name: &str, input: &str) {
        self.a.on_tool_call(id, name, input);
        call_b_safe!(self, on_tool_call, id, name, input);
    }
    fn on_tool_result(&mut self, id: &str, output: &str, is_error: bool) {
        self.a.on_tool_result(id, output, is_error);
        call_b_safe!(self, on_tool_result, id, output, is_error);
    }
    fn on_policy_block(&mut self, policy_id: &str, reason: &str) {
        self.a.on_policy_block(policy_id, reason);
        call_b_safe!(self, on_policy_block, policy_id, reason);
    }
    fn on_policy_evaluated(
        &mut self,
        tool_name: &str,
        verdict: &str,
        policy_id: &str,
        reason: Option<&str>,
        input_summary: Option<&str>,
    ) {
        self.a
            .on_policy_evaluated(tool_name, verdict, policy_id, reason, input_summary);
        call_b_safe!(
            self,
            on_policy_evaluated,
            tool_name,
            verdict,
            policy_id,
            reason,
            input_summary
        );
    }
    fn on_policy_override(
        &mut self,
        tool_name: &str,
        original_policy_id: &str,
        override_source: &str,
        override_reason: &str,
    ) {
        self.a.on_policy_override(
            tool_name,
            original_policy_id,
            override_source,
            override_reason,
        );
        call_b_safe!(
            self,
            on_policy_override,
            tool_name,
            original_policy_id,
            override_source,
            override_reason
        );
    }
    fn on_context_usage(&mut self, pct: u8) {
        self.a.on_context_usage(pct);
        call_b_safe!(self, on_context_usage, pct);
    }
    fn on_compact(&mut self, before: usize, after: usize) {
        self.a.on_compact(before, after);
        call_b_safe!(self, on_compact, before, after);
    }
    fn on_compact_notice(&mut self, code: &str, reason: Option<&str>, trigger: &str) {
        self.a.on_compact_notice(code, reason, trigger);
        call_b_safe!(self, on_compact_notice, code, reason, trigger);
    }
    fn on_phase_change(
        &mut self,
        from: Option<&str>,
        to: &str,
        step: Option<u32>,
        total: Option<u32>,
        label: Option<&str>,
    ) {
        self.a.on_phase_change(from, to, step, total, label);
        call_b_safe!(self, on_phase_change, from, to, step, total, label);
    }
    fn on_task_state(&mut self, state: &TaskState) {
        self.a.on_task_state(state);
        call_b_safe!(self, on_task_state, state);
    }
    fn on_verify_started(&mut self, attempt: u32) {
        self.a.on_verify_started(attempt);
        call_b_safe!(self, on_verify_started, attempt);
    }
    fn on_verify_result(&mut self, passed: bool, failures: &[String]) {
        self.a.on_verify_result(passed, failures);
        call_b_safe!(self, on_verify_result, passed, failures);
    }
    fn on_verify_skip(&mut self, reason: &str) {
        self.a.on_verify_skip(reason);
        call_b_safe!(self, on_verify_skip, reason);
    }
    fn on_verify_max_attempts(&mut self, current: u32, max: u32) {
        self.a.on_verify_max_attempts(current, max);
        call_b_safe!(self, on_verify_max_attempts, current, max);
    }
    fn on_verify_command(&mut self, command: &str) {
        self.a.on_verify_command(command);
        call_b_safe!(self, on_verify_command, command);
    }
    fn on_memory_recall(&mut self, event: &chela_kernel::conversation::MemoryRecallEvent) {
        self.a.on_memory_recall(event);
        call_b_safe!(self, on_memory_recall, event);
    }
    fn on_memory_learn(&mut self, event: &chela_kernel::conversation::MemoryLearnEvent) {
        self.a.on_memory_learn(event);
        call_b_safe!(self, on_memory_learn, event);
    }
    fn on_memory_error(&mut self, event: &chela_kernel::conversation::MemoryErrorEvent) {
        self.a.on_memory_error(event);
        call_b_safe!(self, on_memory_error, event);
    }
    fn on_provider_warning(&mut self, message: &str) {
        self.a.on_provider_warning(message);
        call_b_safe!(self, on_provider_warning, message);
    }
    fn on_turn_retry(&mut self, attempt: u32, max: u32, reason: &str, backoff_secs: f64) {
        self.a.on_turn_retry(attempt, max, reason, backoff_secs);
        call_b_safe!(self, on_turn_retry, attempt, max, reason, backoff_secs);
    }
}

/// Prints tool calls, results, and assistant text inline to stderr when `--verbose` is active.
/// Does NOT affect stdout stream-json output.
struct VerboseObserver {
    use_color: bool,
    max_width: usize,
    /// chela#1012: every `[result]`/`[error]` line passes `redact_for_display` before the cut.
    redactor: chela_context::redactor::SecretRedactor,
    /// Where `[result]`/`[error]` lines go: stderr, or a capture in tests.
    out: SharedWriter,
}

/// A writer shared by an observer and whoever reads what it wrote (stderr in production).
type SharedWriter = Arc<Mutex<dyn std::io::Write + Send>>;

/// chela#1012 + chela#1014: tool output as the terminal may show it — redacted, each line
/// made control/bidi-free, then redacted again (B11 r2: the result is a fixed point of the
/// redaction). Line breaks stay, so a first-line preview still shows only the first line.
fn display_safe(redactor: &chela_context::redactor::SecretRedactor, output: &str) -> String {
    let redacted = redactor.redact_for_display(output);
    let lines: Vec<String> = redacted
        .lines()
        .map(chela_transport::text::sanitize_one_line)
        .collect();
    // B11 r2 (N1): redact again what the terminal will show, so a secret re-joined by a
    // stripped character cannot print whole.
    redactor.redact_for_display(&lines.join("\n"))
}

/// chela#1075: a tool name, policy id or verdict as a one-line label — an id can come from
/// config or an MCP server, so it is made control/bidi-free and redacted like any other text.
fn label_safe(redactor: &chela_context::redactor::SecretRedactor, label: &str) -> String {
    const MAX: usize = 128;
    let shown = display_safe(redactor, &chela_transport::text::sanitize_one_line(label));
    if shown.trim().is_empty() {
        return "<unprintable>".to_string();
    }
    match shown.char_indices().nth(MAX) {
        Some((at, _)) => format!("{}…", &shown[..at]),
        None => shown,
    }
}

/// chela#1012 review: the observer a session runs with. `-v` (non-text output) adds a
/// `VerboseObserver` writing to `verbose_out`, holding the SESSION's redactor.
fn session_observer(
    text_renderer: Option<&Arc<Mutex<TextRenderer>>>,
    stream_observer: Box<dyn TurnObserver>,
    verbose: bool,
    secret_redactor: &chela_context::redactor::SecretRedactor,
    verbose_out: SharedWriter,
) -> Box<dyn TurnObserver> {
    if let Some(renderer) = text_renderer {
        // In text mode, StreamObserver still runs (writes to log-only emitter),
        // and VerboseObserver is skipped (text mode IS the verbose output).
        let text_observer: Box<dyn TurnObserver> = Box::new(TextObserver {
            renderer: renderer.clone(),
            tool_starts: HashMap::new(),
            redactor: secret_redactor.clone(),
        });
        Box::new(CompositeObserver {
            a: stream_observer,
            b: text_observer,
        })
    } else if verbose {
        Box::new(CompositeObserver {
            a: stream_observer,
            b: Box::new(VerboseObserver::new(secret_redactor.clone(), verbose_out)),
        })
    } else {
        stream_observer
    }
}

impl VerboseObserver {
    fn new(redactor: chela_context::redactor::SecretRedactor, out: SharedWriter) -> Self {
        use std::io::IsTerminal;
        let use_color = std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        let max_width = terminal_width().unwrap_or(120);
        Self {
            use_color,
            max_width,
            redactor,
            out,
        }
    }

    /// chela#1012 (B8): the tag and body of a tool-result line — the WHOLE output redacted
    /// (known values + credential shapes) and made control-free, then cut to the width.
    fn result_line(&self, output: &str, is_error: bool) -> (&'static str, String) {
        let tag = if is_error { "[error] " } else { "[result] " };
        let shown = display_safe(&self.redactor, output);
        (tag, self.truncate(&shown, tag.len()).into_owned())
    }

    /// The `[text] ` prefix and body of an assistant-text line; `None` for blank text.
    fn text_line(&self, text: &str) -> Option<(&'static str, String)> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return None;
        }
        let prefix = "[text] ";
        let shown = display_safe(&self.redactor, trimmed);
        Some((prefix, self.truncate(&shown, prefix.len()).into_owned()))
    }

    /// The `[tool:NAME] ` prefix and body of a tool-call line.
    fn tool_line(&self, name: &str, input: &str) -> (String, String) {
        let prefix = format!("[tool:{}] ", label_safe(&self.redactor, name));
        let summary = display_safe(
            &self.redactor,
            &summarize_tool_input(&redact_tool_input(&self.redactor, input)),
        );
        let body = self.truncate(&summary, prefix.len()).into_owned();
        (prefix, body)
    }

    /// The `[blocked:ID] ` prefix and body of a policy-block line.
    fn blocked_line(&self, policy_id: &str, reason: &str) -> (String, String) {
        let prefix = format!("[blocked:{}] ", label_safe(&self.redactor, policy_id));
        let shown = display_safe(&self.redactor, reason);
        let body = self.truncate(&shown, prefix.len()).into_owned();
        (prefix, body)
    }

    /// The `[policy] TOOL: VERDICT (ID)` line of a policy evaluation.
    fn policy_evaluated_line(&self, tool_name: &str, verdict: &str, policy_id: &str) -> String {
        let r = &self.redactor;
        let (tool, verdict, id) = (
            label_safe(r, tool_name),
            label_safe(r, verdict),
            label_safe(r, policy_id),
        );
        format!("[policy] {tool}: {verdict} ({id})")
    }

    /// The `[verify:cmd] ` prefix and body of a verify-command line.
    fn verify_command_line(&self, command: &str) -> (&'static str, String) {
        let prefix = "[verify:cmd] ";
        let shown = display_safe(&self.redactor, command);
        (prefix, self.truncate(&shown, prefix.len()).into_owned())
    }

    fn truncate<'a>(&self, s: &'a str, prefix_len: usize) -> std::borrow::Cow<'a, str> {
        let first_line = s.lines().next().unwrap_or(s);
        let budget = self.max_width.saturating_sub(prefix_len);
        if first_line.chars().count() <= budget {
            std::borrow::Cow::Borrowed(first_line)
        } else if budget > 3 {
            let truncated: String = first_line.chars().take(budget - 3).collect();
            std::borrow::Cow::Owned(format!("{truncated}..."))
        } else {
            std::borrow::Cow::Owned(first_line.chars().take(budget).collect())
        }
    }

    fn dim(&self, s: &str) -> String {
        if self.use_color {
            format!("\x1b[2m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
}

fn terminal_width() -> Option<usize> {
    #[cfg(unix)]
    {
        use std::mem::MaybeUninit;
        unsafe {
            let mut ws = MaybeUninit::<libc::winsize>::uninit();
            if libc::ioctl(2, libc::TIOCGWINSZ, ws.as_mut_ptr()) == 0 {
                let ws = ws.assume_init();
                if ws.ws_col > 0 {
                    return Some(ws.ws_col as usize);
                }
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        None
    }
}

impl TurnObserver for VerboseObserver {
    /// chela#1126: a no-op on purpose. `VerboseObserver` is only ever composed with the
    /// stream observer (`session_observer`), which owns provider warnings (event, or the
    /// redacted stderr fallback); the trait default would print them a second time and
    /// without the session's known-value redactor.
    fn on_provider_warning(&mut self, _message: &str) {}

    fn on_turn_start(&mut self, turn: u32) {
        eprintln!("{}", self.dim(&format!("[turn {turn}]")));
    }

    fn on_assistant_text(&mut self, text: &str) {
        if let Some((prefix, body)) = self.text_line(text) {
            eprintln!("{}{body}", self.dim(prefix));
        }
    }

    fn on_tool_call(&mut self, _id: &str, name: &str, input: &str) {
        let (prefix, body) = self.tool_line(name, input);
        eprintln!("{}{body}", self.dim(&prefix));
    }

    fn on_tool_result(&mut self, _id: &str, output: &str, is_error: bool) {
        let (tag, body) = self.result_line(output, is_error);
        let line = format!("{}{body}", self.dim(tag));
        let mut out = self
            .out
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = writeln!(out, "{line}");
    }

    fn on_policy_block(&mut self, policy_id: &str, reason: &str) {
        let (prefix, body) = self.blocked_line(policy_id, reason);
        eprintln!("{}{body}", self.dim(&prefix));
    }

    fn on_policy_evaluated(
        &mut self,
        tool_name: &str,
        verdict: &str,
        policy_id: &str,
        _reason: Option<&str>,
        _input_summary: Option<&str>,
    ) {
        let prefix = self.policy_evaluated_line(tool_name, verdict, policy_id);
        eprintln!("{}", self.dim(&prefix));
    }
    fn on_compact(&mut self, before: usize, after: usize) {
        eprintln!(
            "{}",
            self.dim(&format!("[compact] {before} → {after} tokens"))
        );
    }
    fn on_verify_started(&mut self, attempt: u32) {
        eprintln!("{}", self.dim(&format!("[verify] attempt {attempt}")));
    }
    fn on_verify_result(&mut self, passed: bool, failures: &[String]) {
        if passed {
            eprintln!("{}", self.dim("[verify] all checks passed"));
        } else {
            eprintln!(
                "{}",
                self.dim(&format!("[verify] {} check(s) failed", failures.len()))
            );
        }
    }
    fn on_verify_skip(&mut self, reason: &str) {
        eprintln!("{}", self.dim(&format!("[verify:skip] {reason}")));
    }
    fn on_verify_max_attempts(&mut self, current: u32, max: u32) {
        eprintln!(
            "{}",
            self.dim(&format!(
                "[verify] max attempts reached ({current}/{max}) — accepting done"
            ))
        );
    }
    fn on_verify_command(&mut self, command: &str) {
        let (prefix, display) = self.verify_command_line(command);
        eprintln!("{}{display}", self.dim(prefix));
    }
}

/// Lock the text renderer, recovering from a poisoned mutex with a one-time
/// diagnostic. Centralizes the `PoisonError::into_inner` pattern so every
/// call site gets the same recovery + logging behaviour (chela#276 review R2).
fn lock_renderer(mutex: &Mutex<TextRenderer>) -> RendererGuard<'_> {
    // Review C1/C2 tripwire (round 2): acquiring the renderer mutex while a
    // guard is already held on this thread deadlocks the non-reentrant Mutex
    // forever — twice in this PR (nested call in one statement; named guard
    // outliving its last use across a re-lock). std::sync does not detect
    // re-entrant acquisition, so a thread-local depth counter does: the
    // SECOND acquire on a thread panics here instead of hanging production.
    // Panic-while-held also poisons the mutex, which the recovery path below
    // handles for OTHER threads — the offending thread dies loudly, the
    // session does not freeze silently.
    let already_held = renderer_lock_depth(|d| {
        let held = d.get() > 0;
        d.set(d.get() + 1);
        held
    });
    if already_held {
        // Roll back this attempt's +1 before panicking: a catcher that
        // swallows the tripwire (call_b_safe on observer paths) must find
        // the depth balanced, or every later legitimate lock on the thread
        // would trip spuriously (review round-2 suggestion).
        renderer_lock_depth(|d| d.set(d.get().saturating_sub(1)));
        panic!(
            "lock_renderer re-entered on the same thread — renderer mutex already held (deadlock)"
        );
    }
    let inner = mutex.lock().unwrap_or_else(|e| {
        use std::sync::atomic::{AtomicBool, Ordering};
        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            eprintln!(
                "chela: renderer mutex poisoned — recovering (display state may be inconsistent)"
            );
        }
        e.into_inner()
    });
    RendererGuard { inner: Some(inner) }
}

fn renderer_lock_depth<R>(f: impl FnOnce(&std::cell::Cell<u32>) -> R) -> R {
    thread_local! {
        static RENDERER_LOCK_DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }
    RENDERER_LOCK_DEPTH.with(f)
}

/// Guard wrapper that decrements the re-entrancy depth on drop. Deref/DerefMut
/// forward to the underlying MutexGuard so existing call sites are unchanged.
struct RendererGuard<'a> {
    inner: Option<std::sync::MutexGuard<'a, TextRenderer>>,
}

impl std::ops::Deref for RendererGuard<'_> {
    type Target = TextRenderer;
    fn deref(&self) -> &TextRenderer {
        self.inner.as_ref().expect("guard inner present")
    }
}

impl std::ops::DerefMut for RendererGuard<'_> {
    fn deref_mut(&mut self) -> &mut TextRenderer {
        self.inner.as_mut().expect("guard inner present")
    }
}

impl Drop for RendererGuard<'_> {
    fn drop(&mut self) {
        // Drop the inner guard FIRST (releases the mutex), then decrement.
        self.inner.take();
        renderer_lock_depth(|d| d.set(d.get().saturating_sub(1)));
    }
}

/// Maps kernel turn callbacks onto text renderer calls, providing human-readable
/// ANSI output when `--output-format text` is active (chela#226).
/// chela#1014 review: a provider warning's text is off-process — one control/bidi-free line
/// (defence in depth: the providers already sanitize what they emit).
fn provider_warning_line(message: &str) -> String {
    format!(
        "[chela] provider warning: {}",
        chela_transport::scrub::scrub_one_line(message)
    )
}

/// A provider warning made one control/bidi-free line FIRST, then redacted, so a known value
/// split by an escape or bidi character is rejoined before the redactor looks for it.
fn redacted_warning(redactor: &chela_context::redactor::SecretRedactor, message: &str) -> String {
    redactor.redact_for_display(&chela_transport::text::sanitize_one_line(message))
}

/// chela#1126: emits a provider warning as a non-fatal `error` event; when the event
/// cannot be delivered (the sink is closed or failing) the warning must not vanish, so the
/// stderr line is returned for the caller to print. `redacted` is already redacted; the line
/// is scrubbed to one control-free line like the text-mode path. A broken pipe is the
/// consumer going away, not a delivery failure, as in `emit_lossy`; any other error is
/// named first (`chela: failed to emit event: ...`, as `emit_lossy` prints it) and recorded.
fn provider_warning_fallback(emitter: &StreamEmitter, redacted: String) -> Vec<String> {
    let line = provider_warning_line(&redacted);
    let event = Event::Error {
        code: "provider_warning".to_string(),
        fatal: false,
        message: redacted,
    };
    match emitter.emit(&event) {
        Ok(()) => Vec::new(),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => vec![line],
        Err(error) => {
            emitter.note_delivery_failure();
            vec![
                format!(
                    "chela: failed to emit event: {}",
                    chela_transport::scrub::scrub_one_line(&error.to_string())
                ),
                line,
            ]
        }
    }
}

struct TextObserver {
    renderer: Arc<Mutex<TextRenderer>>,
    tool_starts: HashMap<String, std::time::Instant>,
    /// chela#1012: an error result's text is redacted (known values + credential shapes)
    /// before the renderer previews and cuts it. Not an `Option`: no observer without one.
    redactor: chela_context::redactor::SecretRedactor,
}

impl TextObserver {
    /// chela#1132: the warning's stderr line to `out`; a lost write (not a broken pipe) is a
    /// delivery failure on the renderer, not silence.
    fn warn_to(&mut self, out: &mut impl std::io::Write, message: &str) {
        let line = format!("{}\n", self.provider_warning_text(message));
        if chela_kernel::compact::write_warning_best_effort(out, &line) {
            lock_renderer(&self.renderer).note_delivery_failure();
        }
    }

    /// The stderr line for a provider warning: sanitised, redacted (known values + shapes),
    /// then scrubbed again. Pure, so a test can read it without a stderr capture.
    fn provider_warning_text(&self, message: &str) -> String {
        provider_warning_line(&redacted_warning(&self.redactor, message))
    }
}

impl TurnObserver for TextObserver {
    fn on_turn_start(&mut self, turn: u32) {
        lock_renderer(&self.renderer).render_turn_start(turn);
    }
    fn on_tool_call(&mut self, id: &str, name: &str, input: &str) {
        self.tool_starts
            .insert(id.to_string(), std::time::Instant::now());
        let shown = redact_tool_input(&self.redactor, &fold_tool_input(&self.redactor, input));
        lock_renderer(&self.renderer).render_tool_call(&label_safe(&self.redactor, name), &shown);
    }
    fn on_tool_result(&mut self, id: &str, output: &str, is_error: bool) {
        let elapsed = self
            .tool_starts
            .remove(id)
            .map(|start| start.elapsed())
            .unwrap_or_default();
        // chela#1012: redact the whole output first, so the renderer's 60-char cut never
        // shows a prefix of a secret (B4/B10), and strip controls/bidi (chela#1014). Every
        // size — the success `(N chars)` and the batch aggregate (addendum F) — counts the
        // raw output, so those lines stay byte-identical (B7).
        let shown = if is_error {
            display_safe(&self.redactor, output)
        } else {
            String::new()
        };
        lock_renderer(&self.renderer).render_tool_result_shown(output, &shown, is_error, elapsed);
    }
    fn on_assistant_text(&mut self, text: &str) {
        lock_renderer(&self.renderer).render_message(&self.redactor.redact_for_display(text));
    }
    fn on_context_usage(&mut self, pct: u8) {
        lock_renderer(&self.renderer).render_context_usage(pct);
    }
    fn on_compact(&mut self, before: usize, after: usize) {
        lock_renderer(&self.renderer).render_compact(before, after);
    }
    /// chela#348: convert TaskState into the transport crate's renderable
    /// snapshot and pin it to the bottom of the text output.
    fn on_task_state(&mut self, state: &TaskState) {
        use chela_transport::text::{AcMark, TaskStatus};
        let mark = |s: AcStatus| match s {
            AcStatus::Pending => AcMark::Pending,
            AcStatus::Passed => AcMark::Passed,
            AcStatus::Failed => AcMark::Failed,
        };
        let acs = state
            .acceptance_criteria
            .iter()
            .map(|ac| (ac.id.clone(), ac.description.clone(), mark(ac.status)))
            .collect();
        lock_renderer(&self.renderer).render_task_status(TaskStatus {
            label: truncate_chars(&state.goal, 40),
            phase: state.phase.as_str().to_string(),
            phase_step: state.phase_step,
            phase_total: state.phase_total,
            acs,
        });
    }
    fn on_policy_block(&mut self, policy_id: &str, reason: &str) {
        lock_renderer(&self.renderer).render_policy_block(
            &label_safe(&self.redactor, policy_id),
            &display_safe(&self.redactor, reason),
        );
    }
    /// chela#936: a compaction outcome (a blocked `/compact` and its reason,
    /// an overridden veto, injected resume context) reaches the pane, not
    /// only stderr. An auto compaction is mid-turn, so the spinner restarts.
    fn on_compact_notice(&mut self, code: &str, reason: Option<&str>, trigger: &str) {
        lock_renderer(&self.renderer).render_compact_notice(code, reason, trigger == "auto");
    }
    /// chela#517 B3: phase changes render as in-process ⟳ notifications —
    /// main-thread only, same discipline as render_policy_block above.
    fn on_phase_change(
        &mut self,
        _from: Option<&str>,
        to: &str,
        step: Option<u32>,
        total: Option<u32>,
        label: Option<&str>,
    ) {
        let detail = match (step, total, label) {
            (Some(s), Some(t), Some(l)) => format!("phase: {to} (step {s}/{t}: {l})"),
            (Some(s), Some(t), None) => format!("phase: {to} (step {s}/{t})"),
            (_, _, Some(l)) => format!("phase: {to} ({l})"),
            _ => format!("phase: {to}"),
        };
        lock_renderer(&self.renderer).render_notification("phase", &detail);
    }
    /// chela#957: text mode's emitter is log-only, so the warning also gets
    /// a best-effort stderr line here.
    fn on_provider_warning(&mut self, message: &str) {
        self.warn_to(&mut std::io::stderr(), message);
    }
    fn on_verify_started(&mut self, attempt: u32) {
        eprintln!("[verify] starting verification (attempt {attempt})");
    }
    fn on_verify_result(&mut self, passed: bool, failures: &[String]) {
        if passed {
            eprintln!("[verify] all checks passed");
        } else {
            eprintln!("[verify] {} check(s) failed", failures.len());
        }
    }
    fn on_verify_skip(&mut self, reason: &str) {
        eprintln!("[verify] skipped: {reason}");
    }
    fn on_verify_max_attempts(&mut self, current: u32, max: u32) {
        eprintln!("[verify] max attempts reached ({current}/{max}) — accepting done");
    }
    fn on_verify_command(&mut self, command: &str) {
        eprintln!("[verify] running: {command}");
    }
    fn on_turn_retry(&mut self, attempt: u32, max: u32, reason: &str, backoff_secs: f64) {
        let reason = self.redactor.redact_for_display(reason);
        lock_renderer(&self.renderer).render_error(
            "turn_retry",
            &format!("attempt {attempt}/{max} after {reason} — backoff {backoff_secs:.1}s"),
            true,
        );
    }
}

/// chela#348: label truncation; strips control chars (review M2).
fn truncate_chars(s: &str, max: usize) -> String {
    let cleaned: String = s.chars().filter(|c| !c.is_control()).collect();
    match cleaned.chars().count() <= max {
        true => cleaned,
        false => format!("{}…", cleaned.chars().take(max - 1).collect::<String>()),
    }
}

fn summarize_tool_input(input: &str) -> String {
    if let Ok(obj) = serde_json::from_str::<serde_json::Value>(input) {
        if let Some(map) = obj.as_object() {
            let parts: Vec<String> = map
                .iter()
                .take(3)
                .map(|(k, v)| {
                    let v_str = match v {
                        serde_json::Value::String(s) => {
                            if s.chars().count() > 40 {
                                let truncated: String = s.chars().take(37).collect();
                                format!("\"{truncated}...\"")
                            } else {
                                format!("\"{s}\"")
                            }
                        }
                        other => {
                            let rendered = other.to_string();
                            if rendered.chars().count() > 40 {
                                let truncated: String = rendered.chars().take(37).collect();
                                format!("{truncated}...")
                            } else {
                                rendered
                            }
                        }
                    };
                    format!("{k}={v_str}")
                })
                .collect();
            let suffix = if map.len() > 3 {
                format!(" +{}", map.len() - 3)
            } else {
                String::new()
            };
            return format!("{}{suffix}", parts.join(", "));
        }
    }
    input.to_string()
}

/// Whether `path` might hold a credential. Fails CLOSED on I/O ambiguity: `Path::exists`
/// reads EACCES/ELOOP the same as "not found", which would auto-select `allow-all` for an
/// unreadable-but-present `$CHELA_HOME` — the opposite of `chela_providers::oauth`'s own
/// rule for this class of path ("absence advances, failure stops"; here "stops" means
/// treated as present — do not undercount a credential that could not be ruled out).
fn path_might_hold_credentials(path: &std::path::Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Every path that may hold a credential ON DISK — chela's own (`$CHELA_HOME/credentials.json`)
/// AND Claude Code's. NOT "what the auth resolver reads": since chela#103 M4 the resolver reads
/// only the environment. These still matter here because a policy engine must keep the agent
/// away from credential files whether or not chela itself uses them (widened M1b round 2,
/// gobikom/chela#114; bench passes `--policy allow-all` explicitly, PR #109).
///
/// `credentials_path()`'s `Err` (unresolvable `$CHELA_HOME`/`HOME`) is folded into "no path
/// here" via `.into_iter()`, not propagated — safe only because `run_one_shot` calls
/// `ChelaConfig::load()` moments later, which fails on that exact precondition.
fn known_credential_paths() -> HashSet<std::path::PathBuf> {
    let mut paths: HashSet<_> = chela_providers::credentials_path().into_iter().collect();
    paths.extend(chela_providers::claude_code_credential_paths());
    paths.extend(chela_providers::codex_credential_paths());
    paths.extend(chela_providers::grok_credential_paths());
    paths
}

/// chela#750: a child gets the parent's resolved policy (an auto-detected allow-all passes none).
fn child_policy_args(explicit: Option<PolicyChoice>, resolved: PolicyChoice) -> Vec<String> {
    match (explicit, resolved) {
        (None, PolicyChoice::AllowAll) => Vec::new(),
        _ => vec!["--policy".to_string(), policy_flag(resolved).to_string()],
    }
}

fn agent_child_args(
    trusted_paths: &[String],
    mut policy_args: Vec<String>,
    profile: Option<&str>,
    auth: Option<AuthChoice>,
    sandbox_preset: Option<SandboxPreset>,
    sandbox_gh: &SandboxGh,
) -> Vec<String> {
    let mut args: Vec<String> = trusted_paths
        .iter()
        .flat_map(|p| ["--trusted-path".to_string(), p.clone()])
        .collect();
    if let Some(preset) = sandbox_preset {
        args.extend(["--sandbox".to_string(), preset.as_str().to_string()]);
    }
    args.extend(sandbox_gh.flags());
    args.append(&mut policy_args);
    if let Some(profile) = profile {
        args.extend(["--profile".to_string(), profile.to_string()]);
    }
    if auth == Some(AuthChoice::Subscription) {
        args.extend(["--auth".to_string(), "subscription".to_string()]);
    }
    args
}

fn policy_flag(p: PolicyChoice) -> &'static str {
    ["allow-all", "headless"][usize::from(p == PolicyChoice::Headless)]
}

/// The base policy chain shared by the direct path and the agent/ bridge:
/// GitSafety → Budget → [`--profile` tiers] → [config tiers] → `selected`.
/// One builder so the two paths cannot drift (PR #990 review: the bridge chain
/// had silently dropped the `--profile` tiers).
fn policy_base_chain(
    profile: Option<&str>,
    config_tier: chela_policy::TierPolicy,
    selected: Box<dyn PolicyEngine>,
    approval_default: Option<std::collections::HashMap<String, chela_policy::ToolTier>>,
) -> PolicyChain {
    let mut chain = PolicyChain::new().push(GitSafetyPolicy).push(BudgetPolicy);
    if let Some(profile_name) = profile {
        if let Some(tiers) = chela_policy::profile_tiers(profile_name) {
            chain = chain.push(chela_policy::TierPolicy::new(
                tiers,
                chela_policy::profile_default_tier(profile_name),
            ));
        }
    }
    if !config_tier.is_empty() {
        chain = chain.push(config_tier);
    }
    // chela#1192 K3: with a human on the approval channel and no operator tier for bash,
    // command tools default to `require_approval`. Pushed BEFORE `selected` and never
    // replacing it: a later terminal deny (headless L1/L2, chela#24) still wins over this
    // Ask, so no non-tier deny is ever turned into an approval.
    if let Some(tiers) = approval_default {
        chain = chain.push(chela_policy::TierPolicy::new(
            tiers,
            chela_policy::ToolTier::AutoAllow,
        ));
    }
    chain.push_boxed(selected)
}

fn paid_budget_warning(
    cap: Option<i64>,
    ctx: &chela_tools::file_ops::ConfinementContext,
    confined: bool,
) -> Option<String> {
    let cap = cap?;
    let exposed = ctx.paid_budget_dir.as_ref().is_some_and(|dir| {
        let resolved = dir.canonicalize().unwrap_or_else(|_| dir.clone());
        std::iter::once(&ctx.root)
            .chain(&ctx.trusted_paths)
            .any(|root| dir.starts_with(root) || resolved.starts_with(root))
    });
    (!confined || exposed).then(|| format!("[chela] WARNING: paid budget cap ${:.6}; model-launched processes can modify the policy and ledger", cap as f64 / 1_000_000.0))
}

/// True when a sandbox preset was set on the CLI or in config. The notice uses this.
fn sandbox_requested(cli: Option<SandboxPreset>, config_preset: Option<SandboxPreset>) -> bool {
    cli.or(config_preset).is_some()
}

/// chela#1192 K3: the one-time startup notice for the case a human CANNOT approve bash —
/// headless policy with credentials (on disk or in the environment) and no active
/// confinement denies bash terminally (chela#24), so the default `require_approval` tier
/// never gets to ask. Says how to make bash approvable instead of leaving a UI to wonder
/// where its card went. When `--sandbox` was already passed, names that instead of telling
/// the operator to pass it again. `sandbox_note` is the confinement warning, when one exists.
fn bash_unavailable_notice(
    approval_channel: bool,
    policy_choice: PolicyChoice,
    ctx: &PolicyContext,
    sandbox_requested: bool,
    sandbox_note: Option<&str>,
) -> Option<String> {
    (approval_channel
        && policy_choice == PolicyChoice::Headless
        && ctx.has_credentials
        && !ctx.confinement_active)
        .then(|| {
            let remedy = if sandbox_requested {
                match sandbox_note.filter(|note| !note.is_empty()) {
                    Some(note) => {
                        format!("--sandbox was requested but confinement is not active: {note}")
                    }
                    None => "--sandbox was requested but confinement is not active".to_string(),
                }
            } else {
                "Start with --sandbox <preset> to make bash approvable".to_string()
            };
            format!(
                "credentials are available (on disk or in the environment) and confinement is \
                 off: bash is denied for this run (chela#24) and cannot be approved. {remedy}."
            )
        })
}

/// chela#1197: default `require_approval` for command tools under `--approval-channel`,
/// unless `tool_tiers` names `bash`. [`chela_policy::TierPolicy`] resolves an explicit key
/// first, then aliases a command tool to `bash`, never `bash` to `monitor_start`. A
/// `monitor_start`-only key must not turn off asking for bash. An explicit key on another
/// command tool is `auto_allow` in this layer so the earlier config tier still decides it
/// (an `Ask` here would outrank that `Allow`).
fn approval_default_for_commands(
    approval_channel: bool,
    tool_tiers: &std::collections::HashMap<String, chela_policy::ToolTier>,
) -> Option<std::collections::HashMap<String, chela_policy::ToolTier>> {
    if !approval_channel || tool_tiers.contains_key("bash") {
        return None;
    }
    Some(
        chela_policy::COMMAND_TOOLS
            .iter()
            .map(|tool| {
                let tier = if *tool != "bash" && tool_tiers.contains_key(*tool) {
                    chela_policy::ToolTier::AutoAllow
                } else {
                    chela_policy::ToolTier::RequireApproval
                };
                ((*tool).to_string(), tier)
            })
            .collect(),
    )
}

/// chela#858: decide which executor carries the MCP registry and whether an
/// agent/ bridge is built. EVERY agent/ model gets a bridge — with or without
/// MCP — so none of its tool calls can run outside the policy chain. Returns
/// (bridge, runtime executor, MCP runtime guard to keep alive).
fn select_agent_bridge(
    mcp_registry: Option<(chela_rpc::McpRegistry, tokio::runtime::Runtime)>,
    is_agent_model: bool,
    base_executor: impl Fn() -> ChelaToolExecutor,
    make_bridge: impl FnOnce(ChelaToolExecutor) -> chela_tools::PolicyAwareBridge,
) -> (
    Option<chela_tools::PolicyAwareBridge>,
    ChelaToolExecutor,
    Option<tokio::runtime::Runtime>,
) {
    match (mcp_registry, is_agent_model) {
        (Some((registry, rt)), true) => {
            let handle = rt.handle().clone();
            let bridge = make_bridge(base_executor().with_mcp_registry(registry, handle));
            (Some(bridge), base_executor(), Some(rt))
        }
        // chela#858: agent/ without MCP — previously no bridge at all, so the turn
        // ran through the one-shot spawn with no policy and no hooks.
        (None, true) => (Some(make_bridge(base_executor())), base_executor(), None),
        (Some((registry, rt)), false) => {
            let handle = rt.handle().clone();
            (
                None,
                base_executor().with_mcp_registry(registry, handle),
                Some(rt),
            )
        }
        (None, false) => (None, base_executor(), None),
    }
}

/// Build the agent/ model's policy-aware tool bridge (chela#858, chela#859).
///
/// Every agent/ tool call goes through this bridge, MCP or not. When any hook is
/// configured it carries the hook engine twice, mirroring the direct path:
/// - PreToolUse: `policy` is wrapped in `HookPolicyEngine` (chela#720), so a
///   denying hook stops the call before it runs;
/// - PostToolUse: the engine is attached with `with_hook_engine`, so the bridge
///   fires it after every call that yields a tool result (chela#859) — including
///   when ONLY PostToolUse hooks are configured.
fn build_agent_bridge(
    executor: ChelaToolExecutor,
    policy: Box<dyn PolicyEngine>,
    hook_engine: &HookEngine,
    policy_context: PolicyContext,
    approval_channel: Arc<chela_kernel::approval::ApprovalChannel>,
) -> chela_tools::PolicyAwareBridge {
    let has_hooks = hook_engine.has_hooks();
    let policy: Box<dyn PolicyEngine> = if has_hooks {
        Box::new(HookPolicyEngine::new(policy, hook_engine.clone()))
    } else {
        policy
    };
    let bridge = chela_tools::PolicyAwareBridge::new(executor, policy, Some(policy_context))
        .with_approval_channel(approval_channel);
    if has_hooks {
        bridge.with_hook_engine(hook_engine.clone())
    } else {
        bridge
    }
}

/// `--policy` absent → `headless` if `has_credentials`, else `allow-all`. Explicit
/// `--policy` always wins. `has_credentials` is measured ONCE by the caller (not
/// re-measured here) and reused for `PolicyContext` too — two separate stat()-driven
/// measurements moments apart would open both a TOCTOU window and a divergence risk if a
/// relative `$CHELA_HOME`/`HOME` resolved differently before and after `--cwd` is applied.
fn resolve_policy_choice(explicit: Option<PolicyChoice>, has_credentials: bool) -> PolicyChoice {
    explicit.unwrap_or(if has_credentials {
        PolicyChoice::Headless
    } else {
        PolicyChoice::AllowAll
    })
}

/// Facts a policy engine may need. `credential_paths`/`has_credentials` are the single
/// measurement taken in `run_one_shot`, not re-measured here — see `resolve_policy_choice`.
fn build_policy_context(
    cwd: &std::path::Path,
    credential_paths: HashSet<std::path::PathBuf>,
    has_credentials: bool,
    budget_max_output_tokens: Option<u64>,
    secret_dirs: Vec<std::path::PathBuf>,
    secret_source_paths: Vec<std::path::PathBuf>,
) -> PolicyContext {
    PolicyContext {
        has_credentials,
        credential_paths,
        cwd: cwd.to_path_buf(),
        confinement_active: false,
        phase_tag: None,
        budget_max_output_tokens,
        budget_spent_output_tokens: 0,
        secret_dirs,
        secret_source_paths,
    }
}

fn secret_bearing_paths<'a>(
    ctx: &'a PolicyContext,
    home: &'a Path,
    user_home: &Path,
) -> Vec<Cow<'a, Path>> {
    // No rest pattern: adding a policy field must prompt an explicit classification.
    let PolicyContext {
        credential_paths,
        secret_dirs,
        secret_source_paths,
        cwd: _,
        has_credentials: _,
        confinement_active: _,
        phase_tag: _,
        budget_max_output_tokens: _,
        budget_spent_output_tokens: _,
    } = ctx;
    credential_paths
        .iter()
        .chain(secret_dirs)
        .chain(secret_source_paths)
        .map(|path| Cow::Borrowed(path.as_path()))
        .chain([
            Cow::Borrowed(home),
            Cow::Owned(user_home.join(".claude")),
            Cow::Owned(user_home.join(".codex")),
        ])
        .chain(chela_tools::bash::gh_store_candidates(user_home).map(Cow::Owned))
        .collect()
}

// A missing store can still be created under a mounted directory. Resolve its nearest
// existing ancestor; other resolution failures cannot prove isolation.
fn workspace_contains_any(
    workspace: &Path,
    paths: Vec<Cow<'_, Path>>,
    initial_cwd: Option<&Path>,
) -> Option<String> {
    let Ok(workspace) = workspace.canonicalize() else {
        return Some("workspace could not be resolved".into());
    };
    for path in paths {
        let unresolved = || format!("secret path could not be resolved: {}", path.display());
        let absolute = if path.is_absolute() {
            Cow::Borrowed(path.as_ref())
        } else {
            let Some(base) = initial_cwd else {
                return Some(unresolved());
            };
            Cow::Owned(base.join(path.as_ref()))
        };
        let resolved = absolute
            .ancestors()
            .find_map(|ancestor| match ancestor.canonicalize() {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                result => Some(result),
            });
        match resolved {
            Some(Ok(resolved)) if !resolved.starts_with(&workspace) => {}
            Some(Ok(_)) => {
                return Some(format!(
                    "secret path inside workspace: {}",
                    absolute.display()
                ))
            }
            _ => return Some(unresolved()),
        }
    }
    None
}

#[derive(Clone, Copy)]
enum SecretsState {
    Known,
    Unknown,
}

fn preset_confinement_active(
    ctx: &PolicyContext,
    home: &Path,
    initial_cwd: Option<&Path>,
    user_home: Option<&Path>,
    secrets_state: SecretsState,
    preset: Option<SandboxPreset>,
    status: &chela_tools::sandbox::SandboxStatus,
) -> (bool, Option<Event>) {
    let Some(preset @ (SandboxPreset::ReadOnly | SandboxPreset::WorkspaceWrite)) = preset else {
        return (false, None);
    };
    if !status.filesystem_active {
        return (false, sandbox_startup_warning(Some(preset), status));
    }
    let reason = match (secrets_state, user_home.filter(|p| p.is_absolute())) {
        (SecretsState::Unknown, _) => "secrets config failed to load".into(),
        (_, None) => "HOME unset or not absolute".into(),
        (SecretsState::Known, Some(user_home)) => {
            match workspace_contains_any(
                &ctx.cwd,
                secret_bearing_paths(ctx, home, user_home),
                initial_cwd,
            ) {
                None => return (true, None),
                Some(reason) => reason,
            }
        }
    };
    (
        false,
        Some(Event::Error {
            code: "sandbox_confinement_downgraded".to_string(),
            fatal: false,
            message: format!("operator sandbox preset '{}': {reason}", preset.as_str()),
        }),
    )
}

fn sandbox_startup_warning(
    preset: Option<SandboxPreset>,
    status: &chela_tools::sandbox::SandboxStatus,
) -> Option<Event> {
    let preset =
        preset.filter(|p| matches!(p, SandboxPreset::ReadOnly | SandboxPreset::WorkspaceWrite))?;
    (!status.filesystem_active).then(|| Event::Error {
        code: "sandbox_unavailable".to_string(),
        fatal: false,
        message: format!(
            "operator sandbox preset '{}' requires filesystem confinement: {}",
            preset.as_str(),
            status.fallback_reason.as_deref().unwrap_or("unavailable")
        ),
    })
}

struct RuntimeBundle {
    registry: Option<Registry>,
    runtime: ConversationRuntime<Box<dyn chela_kernel::ApiClient>, ChelaToolExecutor>,
    emitter: StreamEmitter,
    /// Agent identity is baked into the emitter at construction (envelope
    /// injection, chela#280) — kept here so future call sites can read it
    /// without re-deriving the env config.
    #[allow(dead_code)]
    agent_id: String,
    log_prompts: bool,
    context_gauge: Arc<AtomicU8>,
    usage_ledger: UsageLedger,
    model_for_pricing: String,
    text_renderer: Option<Arc<Mutex<TextRenderer>>>,
    _mcp_runtime_guard: Option<tokio::runtime::Runtime>,
    skill_summaries: Vec<(String, String)>,
    skill_files: std::collections::HashMap<String, std::path::PathBuf>,
    is_agent_model: bool,
    mcp_server_count: usize,
    /// chela#518: kept so `/model <name>` can build a client for a model not
    /// already a candidate — the same inputs `wrap_with_fallback`
    /// used at startup.
    config: ChelaConfig,
    allowed_tools: BTreeSet<String>,
    use_subscription_auth: bool,
    /// chela#825: the secret redactor the primary was built with — `/model`
    /// and `--fallback` candidates route through `build_bare_client`, which
    /// must wire the same one or requests after a switch go out unredacted.
    secret_redactor: chela_context::redactor::SecretRedactor,
}

/// chela#750: the parent's `agent` tool_use id, when this process is a subagent.
fn parent_call_id() -> Option<String> {
    std::env::var("CHELA_PARENT_CALL_ID")
        .ok()
        .filter(|id| !id.is_empty())
}

/// chela#750: replace the default instruction sections (everything before the dynamic
/// boundary) with the definition body; the environment and project sections stay.
fn subagent_system_prompt(
    sections: Vec<String>,
    file: Option<&std::path::Path>,
) -> Result<Vec<String>, String> {
    let Some(file) = file else {
        return Ok(sections);
    };
    let body = std::fs::read_to_string(file)
        .map_err(|e| format!("--system-prompt-file {}: {e}", file.display()))?;
    let boundary = sections
        .iter()
        .position(|s| s == chela_kernel::SYSTEM_PROMPT_DYNAMIC_BOUNDARY)
        .ok_or_else(|| "system prompt has no dynamic boundary".to_string())?;
    let mut out = vec![body];
    out.extend(sections.into_iter().skip(boundary));
    Ok(out)
}

fn subagent_event_sink(
    emitter: StreamEmitter,
) -> std::sync::Arc<dyn Fn(chela_tools::subagent::SubagentNote) + Send + Sync> {
    use chela_tools::subagent::SubagentNote;
    std::sync::Arc::new(move |note| {
        emitter.emit_lossy(&match note {
            SubagentNote::Start {
                call_id,
                subagent_type,
                model,
                child_agent_id,
            } => Event::SubagentStart {
                call_id,
                subagent_type,
                model,
                child_agent_id,
            },
            SubagentNote::End {
                call_id,
                status,
                duration_secs,
                cost_usd,
                child_log,
            } => Event::SubagentEnd {
                call_id,
                status: status.to_string(),
                duration_secs,
                cost_usd,
                child_log,
            },
        });
    })
}

fn build_runtime(options: CommonOptions) -> Result<RuntimeBundle, ExitCode> {
    build_runtime_with_emitter(options, None)
}

/// chela#814 (review R1 on PR #857, Important finding): extracted from the Anthropic
/// arm's bridge/extra_tools branching in `build_runtime_with_emitter` so the real
/// call-site logic is unit-testable without the full runtime-build plumbing — the
/// original bug was this exact branching forgetting to chain `with_extra_tools()`
/// after `with_bridge()`, so reverting this function to plain `client.with_bridge(bridge)`
/// must fail `anthropic_bridge_arm_carries_extra_tools` below.
fn apply_bridge_and_extra_tools(
    client: AnthropicRuntimeClient,
    bridge: Option<chela_tools::PolicyAwareBridge>,
    extra_tools: Vec<chela_rpc::McpToolDef>,
) -> AnthropicRuntimeClient {
    if let Some(bridge) = bridge {
        // chela#814: the bridge arm must also carry extra_tools (the
        // `skill` tool, MCP server tools) — with_bridge alone leaves
        // extra_tools() empty even though bridge.list_tools() is live,
        // so the model never sees those tool names/schemas.
        let client = client.with_bridge(bridge);
        if extra_tools.is_empty() {
            client
        } else {
            client.with_extra_tools(extra_tools)
        }
    } else if extra_tools.is_empty() {
        client
    } else {
        client.with_extra_tools(extra_tools)
    }
}

/// A refused Codex or Grok base URL fails startup. The message does not quote the value.
fn base_url_or_fail(
    emitter: &StreamEmitter,
    kind: chela_providers::ProviderKind,
) -> Result<String, ExitCode> {
    kind.resolve_base_url().map_err(|error| {
        let (code, message) = chela_providers::classify_auth_failure(&error);
        fail(emitter, ExitCode::ProviderAuth, code, &message)
    })
}

/// chela#651 P1a: `emitter = Some(..)` makes the runtime's observer write to
/// THAT emitter (the session spool), so every kernel event shares its seq
/// counter and fail-closed latch; `None` builds the usual stdout/log emitter.
fn build_runtime_with_emitter(
    options: CommonOptions,
    emitter: Option<StreamEmitter>,
) -> Result<RuntimeBundle, ExitCode> {
    let EmitterConfig {
        emitter,
        agent_id,
        log_prompts,
    } = match emitter {
        Some(emitter) => {
            let (agent_id, log_prompts) = chela_kernel::agent_config();
            EmitterConfig {
                emitter,
                agent_id,
                log_prompts,
            }
        }
        None => build_emitter(options.output_format),
    };

    // Resolved early, ONCE: bash's engine must be chosen before any credential is touched,
    // and this single measurement is reused for PolicyContext below rather than re-stat-ing
    // (see resolve_policy_choice's doc).
    let credential_paths = known_credential_paths();
    let initial_cwd = std::env::current_dir().ok();
    // Credentials may live on disk (chela login) OR in the environment (API key).
    // Policy must activate for either channel (chela#125).
    let has_credentials = credential_paths
        .iter()
        .any(|path| path_might_hold_credentials(path))
        || std::env::var_os("ANTHROPIC_API_KEY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("ANTHROPIC_AUTH_TOKEN").is_some_and(|v| !v.is_empty());
    let policy_was_explicit = options.policy.is_some();
    let policy_choice = resolve_policy_choice(options.policy, has_credentials);
    let selected_policy: Box<dyn PolicyEngine> = match policy_choice {
        PolicyChoice::AllowAll => Box::new(AllowAllPolicy),
        PolicyChoice::Headless => Box::new(HeadlessPolicy),
    };

    if let Some(dir) = &options.cwd {
        if let Err(error) = std::env::set_current_dir(dir) {
            return Err(fail(
                &emitter,
                ExitCode::Internal,
                "bad_cwd",
                &format!("--cwd {dir}: {error}"),
            ));
        }
    }

    let config = match ChelaConfig::load() {
        Ok(config) => config,
        Err(error) => {
            return Err(fail(
                &emitter,
                ExitCode::Internal,
                "config",
                &error.to_string(),
            ))
        }
    };

    let sandbox_gh = options
        .sandbox_gh
        .resolve(config.sandbox_gh())
        .map_err(|error| fail(&emitter, ExitCode::Internal, "sandbox_gh_conflict", error))?;

    // chela#286: compose git safety + budget + tier + selected policy into a chain,
    // then wrap with PhasePolicyLayer for plan/act mode. Built after config load
    // because TierPolicy reads tool_tiers from config.
    let chain = policy_base_chain(
        options.profile.as_deref(),
        chela_policy::TierPolicy::new(config.tool_tiers().clone(), config.default_tier()),
        selected_policy,
        approval_default_for_commands(options.approval_channel, config.tool_tiers()),
    );
    // chela#286 Step 6: wrap inner chain with OverridePolicy, then PhasePolicyLayer.
    // Invariant: phase restrictions wrap overrides → phase cannot be overridden.
    let config_overrides = chela_policy::load_config_overrides(config.home());
    let human_override = std::env::var("CHELA_POLICY_OVERRIDE").ok();
    let with_overrides: Box<dyn PolicyEngine> =
        if !config_overrides.is_empty() || human_override.is_some() {
            Box::new(chela_policy::OverridePolicy::new(
                Box::new(chain),
                config_overrides,
                human_override,
            ))
        } else {
            Box::new(chain)
        };
    let mut policy_engine: Box<dyn PolicyEngine> = Box::new(PhasePolicyLayer::new(with_overrides));
    // chela#625: --self-test (hermetic) allows only its `echo test` probe. The gate sits
    // outside the override layer, so no policy override can lift its denial.
    if options.hermetic.is_some() {
        policy_engine = Box::new(
            PolicyChain::new()
                .push(SelfTestPolicy)
                .push_boxed(policy_engine),
        );
    }

    let hooks_section: HooksSection = if config.hooks().is_null() {
        HooksSection::default()
    } else {
        serde_json::from_value(config.hooks().clone()).map_err(|error| {
            fail(
                &emitter,
                ExitCode::Internal,
                "config",
                &format!("invalid hooks config: {error}"),
            )
        })?
    };
    validate_hooks(&hooks_section.pre_tool_use).map_err(|error| {
        fail(
            &emitter,
            ExitCode::Internal,
            "config",
            &format!("invalid PreToolUse hooks: {error}"),
        )
    })?;
    validate_hooks(&hooks_section.post_tool_use).map_err(|error| {
        fail(
            &emitter,
            ExitCode::Internal,
            "config",
            &format!("invalid PostToolUse hooks: {error}"),
        )
    })?;
    validate_compact_hooks(&hooks_section.pre_compact).map_err(|error| {
        fail(
            &emitter,
            ExitCode::Internal,
            "config",
            &format!("invalid PreCompact hooks: {error}"),
        )
    })?;
    validate_post_compact_hooks(&hooks_section.post_compact).map_err(|error| {
        fail(
            &emitter,
            ExitCode::Internal,
            "config",
            &format!("invalid PostCompact hooks: {error}"),
        )
    })?;
    let hook_engine = HookEngine::new(hooks_section);
    let policy_engine: Box<dyn PolicyEngine> = if hook_engine.has_hooks() {
        Box::new(HookPolicyEngine::new(policy_engine, hook_engine.clone()))
    } else {
        policy_engine
    };

    let model = {
        let raw = options.model.unwrap_or_else(|| {
            options
                .registry
                .as_ref()
                .map_or_else(|| config.model().to_string(), |r| r.resolve(config.model()))
        });
        raw.strip_prefix(chela_providers::CHELA_MODEL_PREFIX)
            .map(ToOwned::to_owned)
            .unwrap_or(raw)
    };
    let model_table: Option<Arc<ModelTable>> = options
        .registry
        .as_ref()
        .filter(|r| !r.models.is_empty())
        .map(|r| Arc::new(r.models.clone()));
    let model_context_window = chela_context::context_window_for(&model, model_table.as_deref()).0;

    // Resolved separately from every other startup step so an auth failure is exit 3, not a
    // generic internal error. Model-aware: an `agent/` run authenticates via the subprocess.
    // --auth subscription: explicit opt-in to stored OAuth token (chela#103 M4 invariant).
    let auth = if options.auth == Some(AuthChoice::Subscription)
        && subscription_auth_applies(&model)
    {
        let oauth_config = config
            .oauth()
            .cloned()
            .unwrap_or_else(chela_providers::anthropic_oauth_config);
        match chela_providers::resolve_saved_oauth_token(&oauth_config) {
            Ok(Some(tokens)) => {
                if chela_providers::oauth_token_is_expired(&tokens) {
                    eprintln!(
                        "[auth] stored OAuth token is expired — run `chela login` to refresh"
                    );
                    return Err(fail(
                        &emitter,
                        ExitCode::ProviderAuth,
                        "provider_auth",
                        "stored OAuth token is expired — run `chela login` to refresh",
                    ));
                }
                let auth = chela_providers::AuthSource::BearerToken(
                    chela_providers::Credential::new(tokens.access_token),
                );
                // Forward guard (review, chela#247): the Claude Code request shape is keyed on
                // the token prefix. If Anthropic ever changes the format, say so here instead
                // of letting the operator meet the opaque 429 again.
                if let Some(warning) =
                    chela_tools::fallback_client::subscription_token_warning(&auth)
                {
                    eprintln!("{warning}");
                }
                auth
            }
            Ok(None) => {
                return Err(fail(
                    &emitter,
                    ExitCode::ProviderAuth,
                    "provider_auth",
                    "no stored OAuth token found — run `chela login` first",
                ));
            }
            Err(error) => {
                let (code, message) = classify_auth_failure(&error);
                return Err(fail(&emitter, ExitCode::ProviderAuth, code, &message));
            }
        }
    } else {
        if options.auth == Some(AuthChoice::Subscription) {
            eprintln!(
                "[auth] --auth subscription applies to Anthropic models only — {model} keeps its own \
                 credential; Anthropic --fallback candidates still use the stored token (chela#473)"
            );
        }
        match resolve_startup_auth(&model) {
            Ok(auth) => auth,
            Err(error) => {
                let (code, message) = classify_auth_failure(&error);
                return Err(fail(&emitter, ExitCode::ProviderAuth, code, &message));
            }
        }
    };

    let cwd = match std::env::current_dir() {
        Ok(cwd) => cwd,
        Err(error) => {
            return Err(fail(
                &emitter,
                ExitCode::Internal,
                "cwd",
                &error.to_string(),
            ))
        }
    };

    let store_path = SessionStore::default_path();
    if options.sessions {
        match SessionStore::list(&store_path, Some(&cwd.to_string_lossy())) {
            Ok(rows) => {
                for row in rows {
                    println!(
                        "{}	{}	{}	{}	tasks={}",
                        row.id, row.updated_at, row.model, row.status, row.task_count
                    );
                }
                return Err(ExitCode::Clean);
            }
            Err(error) => {
                return Err(fail(
                    &emitter,
                    ExitCode::Internal,
                    "sessions",
                    &error.to_string(),
                ))
            }
        }
    }

    // chela#301: trusted write roots. Default is `~/.task-state` ONLY —
    // `/tmp` was in the issue draft and is deliberately NOT here (R3 review:
    // world-writable, and every trusted root is standing authority for the
    // model to write outside the workspace). The default is CREATED if
    // missing so the ping-reply path works on a fresh box; operator-supplied
    // roots must already exist — a typo'd path fails loudly at startup, not
    // silently at first write.
    let task_state_root = chela_kernel::default_home()
        .ok()
        .and_then(|home| home.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| {
            std::env::var_os("HOME")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| std::path::PathBuf::from("/"))
        })
        .join(".task-state");
    let task_state_root = options
        .hermetic
        .as_ref()
        .map_or(task_state_root, |scratch| scratch.join("task-state"));
    if let Err(error) = std::fs::create_dir_all(&task_state_root) {
        return Err(fail(
            &emitter,
            ExitCode::Internal,
            "trusted_path",
            &format!(
                "cannot create default trusted root {}: {error}",
                task_state_root.display()
            ),
        ));
    }
    let mut trusted_roots: Vec<std::path::PathBuf> = vec![task_state_root];
    trusted_roots.extend(options.trusted_paths.iter().map(std::path::PathBuf::from));
    use chela_tools::file_ops::ConfinementContext;
    let confinement = match ConfinementContext::with_trusted(trusted_roots) {
        Ok(ctx) => ctx,
        Err(error) => {
            return Err(fail(
                &emitter,
                ExitCode::Internal,
                "trusted_path",
                &error.to_string(),
            ));
        }
    };
    let confinement = ConfinementContext {
        paid_budget_dir: config
            .paid_budget_host_home()
            .map(|home| home.join(".chela")),
        ..confinement
    };
    let hermetic = options.hermetic.is_some(); // chela#629: --self-test never looks above its scratch dir
    let mut system_prompt =
        match load_system_prompt(&cwd, today(), std::env::consts::OS, "", &model, !hermetic) {
            Ok(prompt) => {
                match subagent_system_prompt(prompt, options.system_prompt_file.as_deref()) {
                    Ok(prompt) => prompt,
                    Err(error) => return Err(fail(&emitter, ExitCode::Internal, "prompt", &error)),
                }
            }
            Err(error) => {
                return Err(fail(
                    &emitter,
                    ExitCode::Internal,
                    "prompt",
                    &error.to_string(),
                ))
            }
        };

    // Skill/slash-command discovery (chela#187).
    // agent/ models handle skills via the Claude Code subprocess — only inject
    // the skill tool + prompt instruction for direct-API models.
    let is_agent_model = model.starts_with(chela_providers::AGENT_MODEL_PREFIX);
    #[rustfmt::skip] // one line: chela crate LOC budget
    let skill_registry = if hermetic { Default::default() } else { SkillRegistry::discover(&cwd) };
    // chela#347 (AC11): has_builtins keeps the skill tool registered even
    // with an empty filesystem registry — built-in plan/implement/review are
    // the fallback tier. agent/ models still route skills through the
    // Claude Code subprocess, unchanged.
    // chela#625: --self-test (hermetic) offers the probe tool only — no skill tool.
    let skill_spec = if is_agent_model || hermetic {
        None
    } else {
        chela_tools::skill_tool_spec(
            Some(&skill_registry),
            chela_kernel::builtin_skills::has_builtins(),
        )
    };
    // Off for agent/ and hermetic runs (load_in is not called), and when no Grok credential is stored.
    let grok_loaded = if is_agent_model || hermetic {
        Ok(None)
    } else {
        chela_providers::codex_auth_store::load_in(
            chela_providers::codex_auth_store::AuthStore::Grok,
            "default",
        )
    };
    let (x_search_spec, x_search_note) =
        chela_tools::x_search::x_search_enabled(is_agent_model, hermetic, grok_loaded);
    if let Some(line) = x_search_note {
        eprintln!("{line}");
    }
    if !is_agent_model && !skill_registry.is_empty() {
        let names = skill_registry.skill_names().join(", ");
        eprintln!(
            "[skills] discovered {} skills: {names}",
            skill_registry.len()
        );
        system_prompt.push(format!(
            "\nWhen user input starts with /<skill-name> (e.g. /recap), invoke the \
             skill tool with {{ \"skill\": \"<skill-name>\", \"args\": \"<rest of input>\" }} \
             before responding. Available skills: {names}."
        ));
    } else if !is_agent_model {
        // chela#347: nothing on disk — the built-ins are the whole surface.
        eprintln!(
            "[skills] no filesystem skills; built-in fallback active: {}",
            chela_kernel::BUILTIN_NAMES.join(", ")
        );
    }
    // chela#347 (AC6): proactive planning guidance for direct-API models.
    if !is_agent_model {
        system_prompt.push(chela_kernel::PLANNING_GUIDANCE.to_string());
    }

    // chela#750: the `agent` tool. Never offered to a `--tools` child (a subagent
    // cannot spawn subagents), to agent/ parents, or to --self-test.
    let agent_registry = chela_tools::agent_defs::AgentRegistry::discover(
        &cwd,
        std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .as_deref(),
    );
    let agent_spec = if is_agent_model || hermetic || options.tools.is_some() {
        None
    } else {
        chela_tools::agent_tool_spec(&agent_registry)
    };
    for (path, why) in agent_registry.errors() {
        eprintln!("[agents] {} did not load: {why}", path.display());
    }
    let mut allowed: BTreeSet<String> = chela_tools::chela_tool_specs()
        .iter()
        .map(|spec| spec.name.clone())
        .collect();
    if skill_spec.is_some() {
        allowed.insert("skill".to_string());
    }
    if x_search_spec.is_some() {
        allowed.insert("x_search".to_string());
    }
    if agent_spec.is_some() {
        allowed.insert(chela_tools::agent_defs::AGENT_TOOL.to_string());
    }
    allowed.retain(|name| !hermetic || name == "bash"); // chela#625: --self-test offers the probe tool only

    for tool_name in config.tool_tiers().keys() {
        if !tool_name.starts_with("mcp__") && !allowed.contains(tool_name) {
            eprintln!(
                "[policy] WARNING: tool_tiers lists `{tool_name}` but no built-in tool \
                 with that name exists — the tier will never match. Check for typos."
            );
        }
    }

    // MCP server startup
    let all_mcp_servers = config.mcp_servers();
    let mcp_servers = select_mcp_servers(all_mcp_servers, options.mcp_allowlist.as_deref());
    let mcp_servers = &mcp_servers;
    let mut mcp_server_count: usize = 0;
    let (mcp_registry, extra_tools) = if !mcp_servers.is_empty() {
        let mcp_configs: std::collections::HashMap<String, chela_rpc::McpServerConfig> =
            mcp_servers
                .iter()
                .map(|(name, entry)| {
                    (
                        name.clone(),
                        chela_rpc::McpServerConfig {
                            command: entry.command.clone(),
                            url: entry.url.clone(),
                            auth_token: entry.auth_token.clone(),
                            args: entry.args.clone(),
                            env: entry.env.clone(),
                            cwd: entry.cwd.clone(),
                            timeout_secs: entry.timeout_secs,
                            // chela#517 B5: --verbose streams MCP stderr live;
                            // default holds a bounded tail for failure dumps.
                            verbose: options.verbose,
                        },
                    )
                })
                .collect();
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime for MCP");
        match rt.block_on(chela_rpc::McpRegistry::from_config(&mcp_configs)) {
            Ok(registry) => {
                let n_servers = registry.server_count();
                mcp_server_count = n_servers;
                let tools = registry.tool_defs().to_vec();
                let n_tools = tools.len();
                for def in &tools {
                    allowed.insert(def.name.clone());
                }
                let mode = if is_agent_model { "bridge" } else { "direct" };
                eprintln!(
                    "[mcp] connected to {n_servers} servers, {n_tools} tools discovered (mode: {mode})"
                );
                (Some((registry, rt)), tools)
            }
            Err(e) => {
                emitter.emit_lossy(&Event::Error {
                    code: "mcp_init_failed".to_string(),
                    fatal: false,
                    message: format!("MCP failed to initialize: {e}"),
                });
                (None, Vec::new())
            }
        }
    } else {
        (None, Vec::new())
    };

    // chela#750: `--tools` only ever narrows, and only after MCP names are in `allowed`
    // (else they would leak into a restricted child). `agent` is never kept.
    if let Some(wanted) = &options.tools {
        allowed.retain(|name| wanted.contains(name) && name != chela_tools::agent_defs::AGENT_TOOL);
        eprintln!(
            "[tools] restricted to: {}",
            allowed.iter().cloned().collect::<Vec<_>>().join(", ")
        );
    }
    let loaded_secrets = match chela_kernel::secrets::load_secrets(None) {
        Ok(loaded) => {
            for warning in &loaded.warnings {
                eprintln!("[chela] {warning}");
            }
            if !loaded.redactor.is_empty() {
                eprintln!(
                    "[chela] secret isolation active: {} env var(s) loaded, {} secret dir(s)",
                    loaded.env_vars.len(),
                    loaded.secret_dirs.len(),
                );
            }
            Some(loaded)
        }
        Err(e) => {
            eprintln!("[chela] WARNING: secret config load failed: {e}");
            None
        }
    };
    let secret_redactor = loaded_secrets
        .as_ref()
        .map(|s| s.redactor.clone())
        .unwrap_or_else(|| {
            chela_context::redactor::SecretRedactor::new(&std::collections::HashMap::new())
        });
    let sandbox_preset = options.sandbox_preset.or(config.sandbox_preset());
    let mut policy_context = build_policy_context(
        &cwd,
        credential_paths.clone(),
        has_credentials,
        config.budget_max_output_tokens(),
        loaded_secrets
            .as_ref()
            .map(|s| s.secret_dirs.iter().map(|path| cwd.join(path)).collect())
            .unwrap_or_default(),
        loaded_secrets
            .as_ref()
            .map(|s| s.source_paths.iter().map(|path| cwd.join(path)).collect())
            .unwrap_or_default(),
    );
    let secrets_state = if loaded_secrets.is_some() {
        SecretsState::Known
    } else {
        SecretsState::Unknown
    };
    let user_home = std::env::var_os("HOME");
    let sandbox_status = chela_tools::bash::preset_sandbox_status(&cwd, sandbox_preset);
    if let Some(message) = paid_budget_warning(
        config.paid_budget().period_cap_micros,
        &confinement,
        sandbox_status.filesystem_active,
    ) {
        eprintln!("{message}");
    }
    let (confinement_active, warning) = preset_confinement_active(
        &policy_context,
        &cwd.join(config.home()),
        initial_cwd.as_deref(),
        user_home.as_deref().map(Path::new),
        secrets_state,
        sandbox_preset,
        &sandbox_status,
    );
    policy_context.confinement_active = confinement_active;
    let sandbox_note = match &warning {
        Some(Event::Error { message, .. }) => Some(message.clone()),
        _ => None,
    };
    if let Some(warning) = warning {
        emitter.emit_lossy(&warning);
    }
    if let Some(message) = bash_unavailable_notice(
        options.approval_channel,
        policy_choice,
        &policy_context,
        sandbox_requested(options.sandbox_preset, config.sandbox_preset()),
        sandbox_note.as_deref(),
    ) {
        emitter.emit_lossy(&Event::Error {
            code: "bash_unavailable".to_string(),
            fatal: false,
            message,
        });
    }
    if let Some(message) = chela_policy::allow_all_waiver_message(
        policy_choice == PolicyChoice::AllowAll && options.hermetic.is_none(),
        policy_was_explicit,
        &policy_context,
    ) {
        emitter.emit_lossy(&Event::Error {
            code: "policy_waived".to_string(),
            fatal: false,
            message,
        });
    }

    let model_for_pricing = model.clone();
    let provider_kind = chela_providers::ProviderKind::detect(&model);

    // chela#440: content store for reference-based IPC.
    let content_store = {
        let data_dir = store_path.parent().unwrap_or(std::path::Path::new("."));
        std::sync::Arc::new(std::sync::Mutex::new(chela_store::ContentStore::open(
            data_dir,
        )))
    };

    // chela#858: every agent/ model gets a PolicyAwareBridge — with or without MCP.
    // The bridge owns the executor + policy and dispatches every tool call the
    // subprocess makes; without it, an agent/ turn would fall to an unpoliced
    // one-shot `claude` spawn (no PolicyEngine, no PreToolUse hook). The
    // ConversationRuntime gets a plain executor (unused in agent/ mode).
    let _mcp_runtime_guard;
    // chela#651 P1b: one approval channel for the runtime AND the agent/ bridge;
    // empty (never waits) unless an --approval-channel session installs a gate.
    let approval_channel = std::sync::Arc::new(chela_kernel::approval::ApprovalChannel::default());
    // chela#651 P1c review r2: a failed secret-config load must refuse user reads —
    // set on the shared base builder so every executor built from it carries it.
    let secret_scan_unavailable = loaded_secrets.is_none();
    let base_executor = || {
        ChelaToolExecutor::new()
            .with_secret_scan_unavailable(secret_scan_unavailable)
            .with_allowed_tools(allowed.clone())
            .with_allow_private_fetch(config.allow_private_fetch())
            .with_sandbox_preset(sandbox_preset)
            .with_sandbox_gh(sandbox_gh.clone())
            .with_confinement(confinement.clone())
            .with_content_store(content_store.clone())
            .with_redactor(secret_redactor.clone())
    };
    // The bridge's policy chain: the direct path's base chain (GitSafety → Budget →
    // [profile Tier] → [config Tier] → selected), under overrides and PhasePolicyLayer.
    let agent_bridge_policy = || -> Box<dyn PolicyEngine> {
        let bridge_selected: Box<dyn PolicyEngine> = match policy_choice {
            PolicyChoice::AllowAll => Box::new(AllowAllPolicy),
            PolicyChoice::Headless => Box::new(HeadlessPolicy),
        };
        // The same base chain as the direct path, `--profile` tiers included
        // (PR #990 review: the bridge chain used to omit them).
        let bridge_chain = policy_base_chain(
            options.profile.as_deref(),
            chela_policy::TierPolicy::new(config.tool_tiers().clone(), config.default_tier()),
            bridge_selected,
            approval_default_for_commands(options.approval_channel, config.tool_tiers()),
        );
        let bridge_overrides = chela_policy::load_config_overrides(config.home());
        let bridge_human = std::env::var("CHELA_POLICY_OVERRIDE").ok();
        let bridge_with_overrides: Box<dyn PolicyEngine> =
            if !bridge_overrides.is_empty() || bridge_human.is_some() {
                Box::new(chela_policy::OverridePolicy::new(
                    Box::new(bridge_chain),
                    bridge_overrides,
                    bridge_human,
                ))
            } else {
                Box::new(bridge_chain)
            };
        Box::new(PhasePolicyLayer::new(bridge_with_overrides))
    };
    let (bridge, executor, mcp_runtime) = select_agent_bridge(
        mcp_registry,
        is_agent_model,
        base_executor,
        |bridge_executor| {
            build_agent_bridge(
                bridge_executor,
                agent_bridge_policy(),
                &hook_engine,
                policy_context.clone(),
                approval_channel.clone(),
            )
        },
    );
    _mcp_runtime_guard = mcp_runtime;
    // Capture summaries + file paths before the registry is moved into the executor.
    let skill_summaries = skill_registry.summaries();
    let skill_files: std::collections::HashMap<String, std::path::PathBuf> = skill_registry
        .skill_names()
        .iter()
        .filter_map(|name| {
            skill_registry
                .get(name)
                .map(|def| (name.to_string(), def.file_path.clone()))
        })
        .collect();
    // Attach skill registry to the executor (chela#187).
    let executor = if !skill_registry.is_empty() {
        executor.with_skill_registry(skill_registry)
    } else {
        executor
    };
    // chela#309/#310: agent YAML directory for agent_list enrichment and
    // agent_send id→session resolution. CHELA_AGENTS_DIR overrides the
    // soul-orchestra default. A MISSING dir is the safe degradation, not an
    // error — load_agent_yamls returns empty and discovery stays tmux-only.
    let executor = executor.with_agents_dir(agents_dir());
    // chela#750: the runner gets the FINAL enabled set, so a restricted parent cannot
    // spawn a less restricted child.
    let executor = match &agent_spec {
        Some(_) => {
            let passthrough = agent_child_args(
                &options.trusted_paths,
                child_policy_args(options.policy, policy_choice),
                options.profile.as_deref(),
                options.auth,
                sandbox_preset,
                &sandbox_gh,
            );
            match std::env::current_exe() {
                Ok(chela_bin) => executor.with_subagents(chela_tools::subagent::SubagentContext {
                    chela_bin,
                    parent_model: model.clone(),
                    parent_agent_id: agent_id.clone(),
                    enabled: allowed.clone(),
                    passthrough,
                    registry: agent_registry,
                    stall: chela_tools::subagent::STALL,
                    caller_timeout_floor: chela_tools::subagent::caller_timeout_floor(
                        std::env::var_os("CHELA_AGENT_MIN_TIMEOUT_SECS").as_deref(),
                    ),
                    logs_dir: None,
                    cancel: None,
                    on_note: Some(subagent_event_sink(emitter.clone())),
                    background: Default::default(),
                }),
                Err(error) => {
                    eprintln!("[agents] agent tool unavailable: cannot resolve own path: {error}");
                    executor
                }
            }
        }
        None => executor,
    };
    // Add skill tool spec to extra_tools so the provider sends it to the model.
    let mut extra_tools = extra_tools;
    if let Some(spec) = agent_spec {
        extra_tools.push(chela_rpc::McpToolDef {
            name: spec.name,
            description: spec.description,
            input_schema: spec.input_schema,
        });
    }
    if let Some(spec) = skill_spec {
        extra_tools.push(chela_rpc::McpToolDef {
            name: spec.name,
            description: spec.description,
            input_schema: spec.input_schema,
        });
    }
    if let Some(spec) = x_search_spec.filter(|spec| allowed.contains(spec.name.as_str())) {
        extra_tools.push(chela_rpc::McpToolDef {
            name: spec.name,
            description: spec.description,
            input_schema: spec.input_schema,
        });
    }
    // chela#651 P1d: plan mode exists only with the human channel.
    if options.approval_channel {
        extra_tools.push(chela_rpc::McpToolDef {
            name: chela_kernel::plan::PROPOSE_PLAN.to_string(),
            description: chela_kernel::plan::PROPOSE_PLAN_DESCRIPTION.to_string(),
            input_schema: chela_kernel::plan::propose_plan_schema(),
        });
        extra_tools.push(chela_rpc::McpToolDef {
            name: chela_kernel::plan::PLAN_STEP.to_string(),
            description: chela_kernel::plan::PLAN_STEP_DESCRIPTION.to_string(),
            input_schema: chela_kernel::plan::plan_step_schema(),
        });
    }

    let api_client: Box<dyn chela_kernel::ApiClient> = match provider_kind {
        chela_providers::ProviderKind::ChatGptCodex => {
            // Full CodexAuth (access_token AND account_id) is resolved here,
            // not in resolve_startup_auth — the generic AuthSource enum
            // cannot carry the account_id every request needs as a header.
            // resolve_for_profile auto-refreshes an expired token first.
            let resolution = tokio::runtime::Runtime::new()
                .map_err(chela_providers::ApiError::Io)
                .and_then(|runtime| {
                    // Keep the ApiError INTACT through the fallible half only;
                    // the join/panic half (already a String) stays Internal —
                    // classify_auth_failure matches on ApiError variants, and
                    // `.to_string()` early would lose Http/Io/Json distinctions
                    // (multi-agent review R2).
                    runtime.block_on(chela_providers::codex_auth_store::resolve_for_profile(
                        "default",
                    ))
                });
            let codex_auth = match resolution {
                Ok(Some(auth)) => auth,
                Ok(None) => {
                    return Err(fail(
                        &emitter,
                        ExitCode::ProviderAuth,
                        "provider_auth",
                        "no ChatGPT/Codex auth found — run `chela login codex`",
                    ));
                }
                // Same shape as the resolve_startup_auth arm above: the
                // exit-code mapper needs the variant, not its rendered text,
                // to pick provider_auth vs credential_unreadable vs
                // provider_unreachable — all exit 3, but the actionable code
                // on the event stream differs.
                Err(error) => {
                    let (code, message) = chela_providers::classify_auth_failure(&error);
                    return Err(fail(&emitter, ExitCode::ProviderAuth, code, &message));
                }
            };
            let client = chela_providers::responses_api::ResponsesApiClient::new(
                chela_providers::Credential::new(codex_auth.access_token),
                codex_auth.account_id,
            )
            .with_base_url(base_url_or_fail(
                &emitter,
                chela_providers::ProviderKind::ChatGptCodex,
            )?)
            .with_redactor(secret_redactor.clone());
            match chela_tools::ChatGptCodexRuntimeClient::new_from_client(
                client,
                model,
                config.loop_config().clone(),
                allowed.clone(),
            ) {
                Ok(c) => {
                    let c = if extra_tools.is_empty() {
                        c
                    } else {
                        c.with_extra_tools(extra_tools)
                    };
                    Box::new(c)
                }
                Err(error) => {
                    return Err(fail(&emitter, ExitCode::Internal, "provider_init", &error))
                }
            }
        }
        chela_providers::ProviderKind::Grok => {
            let runtime = match tokio::runtime::Runtime::new() {
                Ok(runtime) => runtime,
                Err(error) => {
                    let (code, message) = chela_providers::classify_auth_failure(
                        &chela_providers::ApiError::Io(error),
                    );
                    return Err(fail(&emitter, ExitCode::ProviderAuth, code, &message));
                }
            };
            let resolution = runtime.block_on(
                chela_providers::login_grok::resolve_grok_for_profile("default"),
            );
            let grok_auth = match resolution {
                Ok(Some(auth)) => auth,
                Ok(None) => {
                    return Err(fail(
                        &emitter,
                        ExitCode::ProviderAuth,
                        "provider_auth",
                        "no Grok auth found — run `chela login grok`",
                    ));
                }
                Err(error) => {
                    let (code, message) = chela_providers::classify_auth_failure(&error);
                    return Err(fail(&emitter, ExitCode::ProviderAuth, code, &message));
                }
            };
            let version = runtime.block_on(chela_providers::grok_auth::client_version_for_build());
            let client = chela_providers::responses_api::ResponsesApiClient::new(
                chela_providers::Credential::new(grok_auth.access_token),
                grok_auth.account_id,
            )
            .with_base_url(base_url_or_fail(
                &emitter,
                chela_providers::ProviderKind::Grok,
            )?)
            .with_flavor(chela_providers::responses_api::ResponsesFlavor::Grok { version })
            .with_redactor(secret_redactor.clone());
            match chela_tools::ChatGptCodexRuntimeClient::new_from_client(
                client,
                model,
                config.loop_config().clone(),
                allowed.clone(),
            ) {
                Ok(c) => {
                    let c = if extra_tools.is_empty() {
                        c
                    } else {
                        c.with_extra_tools(extra_tools)
                    };
                    Box::new(c)
                }
                Err(error) => {
                    return Err(fail(&emitter, ExitCode::Internal, "provider_init", &error))
                }
            }
        }
        chela_providers::ProviderKind::OpenAI | chela_providers::ProviderKind::GLM => {
            let api_key = match &auth {
                chela_providers::AuthSource::ApiKey(key) => key.clone(),
                _ => {
                    return Err(fail(
                        &emitter,
                        ExitCode::ProviderAuth,
                        "provider_auth",
                        &format!("{:?} provider requires API key auth", provider_kind),
                    ));
                }
            };
            let client = chela_providers::openai::OpenAIClient::new(api_key)
                .with_base_url(base_url_or_fail(&emitter, provider_kind)?)
                .with_redactor(secret_redactor.clone());
            match chela_tools::OpenAIRuntimeClient::new_from_client(
                client,
                model,
                config.loop_config().clone(),
                allowed.clone(),
            ) {
                Ok(c) => {
                    let c = if extra_tools.is_empty() {
                        c
                    } else {
                        c.with_extra_tools(extra_tools)
                    };
                    Box::new(c)
                }
                Err(error) => {
                    return Err(fail(&emitter, ExitCode::Internal, "provider_init", &error))
                }
            }
        }
        chela_providers::ProviderKind::Anthropic => {
            match AnthropicRuntimeClient::with_auth(
                auth,
                model,
                config.loop_config().clone(),
                allowed.clone(),
            ) {
                Ok(client) => {
                    // chela#1088: a reload keeps the subscription token's origin.
                    let client = match chela_tools::fallback_client::subscription_oauth_for(
                        &model_for_pricing,
                        options.auth == Some(AuthChoice::Subscription),
                        &config,
                    ) {
                        Some(oauth) => client.with_subscription_reload(oauth),
                        None => client,
                    };
                    let client = client.with_redactor(secret_redactor.clone());
                    let client = apply_bridge_and_extra_tools(client, bridge, extra_tools);
                    Box::new(client)
                }
                Err(error) => {
                    return Err(fail(&emitter, ExitCode::Internal, "provider_init", &error))
                }
            }
        }
    };

    // chela#627: ALWAYS wrap the primary in FallbackApiClient so `/model` can
    // add and switch candidates; --fallback only pre-builds extra ones.
    // Construction lives in chela_tools::fallback_client, not here — see that
    // module's doc comment for why (loc-budget.toml).
    // `--auth subscription` is Anthropic-only (chela#103 M4); threaded through
    // so an Anthropic candidate resolves the same stored OAuth token
    // the primary client used, instead of always requiring an env-var key.
    let use_subscription_auth = options.auth == Some(AuthChoice::Subscription);
    let paid_budget = config.paid_budget_ledger().map_err(|e| {
        fail(
            &emitter,
            ExitCode::Internal,
            "paid_budget_unavailable",
            &e.to_string(),
        )
    })?;
    let paid_budget = paid_budget.map(|ledger| {
        let cap = config.paid_budget().task_cap_micros;
        let budget_emitter = emitter.clone();
        Arc::new(
            chela_context::paid_budget::TaskGuard::new(ledger, model_table.clone(), cap)
                .with_warning(move |code, line| {
                    budget_emitter.emit_lossy(&Event::Error {
                        code: code.into(),
                        message: line.into(),
                        fatal: false,
                    });
                }),
        )
    });
    let api_client: Box<dyn chela_kernel::ApiClient> = Box::new(
        chela_tools::fallback_client::wrap_with_fallback(
            api_client,
            &model_for_pricing,
            &options.fallback_models,
            &config,
            &allowed,
            use_subscription_auth,
            &secret_redactor,
        )
        .with_paid_budget(paid_budget),
    );

    let cwd_str = cwd.to_string_lossy();
    let open_fresh_session_store = || {
        SessionStore::open_or_create(&store_path, &model_for_pricing, &cwd_str)
            .map(Some)
            .unwrap_or_else(|error| {
                eprintln!("[chela] WARNING: session persistence unavailable: {error}");
                None
            })
    };
    let mut resumed_session_store = false;
    let mut session_store = if !options.persist {
        None
    } else if options.resume {
        match SessionStore::resume_latest(&store_path, &cwd_str) {
            Ok(Some(store)) => {
                resumed_session_store = true;
                Some(store)
            }
            Ok(None) => {
                eprintln!("[chela] WARNING: no resumable session found — starting fresh");
                open_fresh_session_store()
            }
            Err(error) => {
                eprintln!("[chela] WARNING: resume failed: {error} — starting fresh session");
                open_fresh_session_store()
            }
        }
    } else if options.continue_session {
        match SessionStore::resume_latest(&store_path, &cwd_str) {
            Ok(Some(store)) => {
                resumed_session_store = true;
                Some(store)
            }
            Ok(None) => open_fresh_session_store(),
            Err(error) => {
                eprintln!("[chela] WARNING: continue failed: {error} — starting fresh");
                open_fresh_session_store()
            }
        }
    } else {
        open_fresh_session_store()
    };
    let mut resumed_completed_count = 0_u32;
    let mut resumed_spend = None;
    let (initial_session, initial_turn) = if let Some(store) = &session_store {
        if resumed_session_store {
            match store.load_runtime_state() {
                Ok(state) => {
                    eprintln!(
                        "[chela] NOTE: resumed {} completed task(s); next task #{}",
                        state.completed_tasks.len(),
                        state.next_task_number
                    );
                    resumed_completed_count = state.next_task_number.saturating_sub(1);
                    resumed_spend = state.spend;
                    (state.session, state.turn_number)
                }
                Err(error) => {
                    eprintln!("[chela] WARNING: session load failed: {error} — starting fresh session (old session preserved on disk)");
                    session_store = open_fresh_session_store();
                    (Session::new(), 0)
                }
            }
        } else {
            (Session::new(), 0)
        }
    } else {
        (Session::new(), 0)
    };

    let mut runtime = ConversationRuntime::new(
        initial_session,
        api_client,
        executor,
        policy_engine,
        system_prompt,
    )
    .with_policy_context(policy_context)
    .with_approval_channel(approval_channel)
    .with_hook_engine(hook_engine)
    // chela#865: compact hooks get a `transcript_path` snapshot under here.
    .with_compact_transcript_dir(config.home().join("compact-transcripts"))
    .with_max_iterations(config.loop_config().max_iterations)
    .with_max_retries(config.loop_config().max_retries)
    .with_verify_config(config.verify_config().clone())
    .with_model_table(model_table.clone());

    // chela#412 Phase 4: apply --recall override BEFORE memory connection.
    let effective_memory = if let Some(ref recall_name) = options.recall_server {
        let base = config.memory();
        if base.servers.iter().any(|s| s.server == *recall_name) {
            let mut mc = base.clone();
            mc.recall_enabled = true;
            mc.servers.retain(|s| s.server == *recall_name);
            mc
        } else {
            eprintln!("[chela] recall=skipped: '{recall_name}' not in memory_servers config");
            config.memory().clone()
        }
    } else {
        config.memory().clone()
    };

    runtime = runtime.with_memory_config(effective_memory.clone());

    // chela#288: connect a separate McpRegistry for kernel-internal memory calls.
    // chela#412 Phase 4: uses effective_memory (respects --recall override).
    if !effective_memory.servers.is_empty() {
        let memory_server_names: std::collections::HashSet<&str> = effective_memory
            .servers
            .iter()
            .map(|s| s.server.as_str())
            .collect();
        // chela#412 Phase 4 (C1): intersect with (mcp_allowlist ∪ {recall_server})
        // so --mcp none without --recall → 0 memory servers (fan-out preserved),
        // but --mcp none --recall oracle → oracle admitted for memory only.
        let admitted_names: std::collections::HashSet<&str> =
            if let Some(ref allowlist) = options.mcp_allowlist {
                let mut set: std::collections::HashSet<&str> =
                    allowlist.iter().map(|s| s.as_str()).collect();
                if let Some(ref recall) = options.recall_server {
                    set.insert(recall.as_str());
                }
                memory_server_names.intersection(&set).copied().collect()
            } else {
                memory_server_names
                    .iter()
                    .copied()
                    .filter(|name| all_mcp_servers.get(*name).is_some_and(|e| e.autoload))
                    .collect()
            };
        let skipped_memory: Vec<&str> = memory_server_names
            .iter()
            .filter(|name| !admitted_names.contains(*name))
            .copied()
            .collect();
        if !skipped_memory.is_empty() {
            eprintln!(
                "[memory] skipped (autoload=false): {}",
                skipped_memory.join(", ")
            );
        }
        if admitted_names.is_empty() {
            if options.recall_server.is_some() {
                eprintln!("[chela] recall=skipped: no mcp_servers configured");
            }
        } else {
            for name in &admitted_names {
                if !all_mcp_servers.contains_key(*name) {
                    if options.recall_server.as_deref() == Some(*name) {
                        eprintln!("[chela] recall=skipped: '{name}' has no mcp_servers entry");
                    } else {
                        eprintln!(
                            "[memory] WARNING: memory server '{name}' not found in mcp_servers — \
                             check config.json for typos"
                        );
                    }
                }
            }
        }
        let memory_mcp_configs: std::collections::HashMap<String, chela_rpc::McpServerConfig> =
            all_mcp_servers
                .iter()
                .filter(|(name, _)| admitted_names.contains(name.as_str()))
                .map(|(name, entry)| {
                    (
                        name.clone(),
                        chela_rpc::McpServerConfig {
                            command: entry.command.clone(),
                            url: entry.url.clone(),
                            auth_token: entry.auth_token.clone(),
                            args: entry.args.clone(),
                            env: entry.env.clone(),
                            cwd: entry.cwd.clone(),
                            timeout_secs: entry.timeout_secs,
                            // chela#517 B5: --verbose streams MCP stderr live;
                            // default holds a bounded tail for failure dumps.
                            verbose: options.verbose,
                        },
                    )
                })
                .collect();
        if !memory_mcp_configs.is_empty() {
            let memory_rt = tokio::runtime::Runtime::new().expect("tokio runtime for memory MCP");
            match memory_rt.block_on(chela_rpc::McpRegistry::from_config(&memory_mcp_configs)) {
                Ok(registry) => {
                    let n = registry.server_count();
                    eprintln!("[memory] connected to {n} memory server(s)");
                    runtime = runtime
                        .with_memory_mcp(registry)
                        .with_memory_runtime(memory_rt);
                }
                Err(e) => {
                    if options.recall_server.is_some() {
                        eprintln!("[chela] recall=skipped: memory MCP failed to initialize: {e}");
                    }
                    emitter.emit_lossy(&Event::Error {
                        code: "memory_mcp_init_failed".to_string(),
                        fatal: false,
                        message: format!("Memory MCP failed to initialize: {e}"),
                    });
                }
            }
        }
    }

    runtime.set_turn_number(initial_turn);
    // chela#870: continue from the spend the store recorded; a legacy row has none and the
    // restored calls stay unknown cost.
    if let Some(spend) = resumed_spend {
        runtime.seed_spend(spend);
    }
    if resumed_completed_count > 0 {
        runtime.set_completed_task_count(resumed_completed_count);
    }
    if let Some(store) = session_store.take() {
        runtime = runtime.with_session_store(store);
    }
    let context_gauge = Arc::new(AtomicU8::new(0));
    let usage_ledger = UsageLedger::with_table(model_table);

    // Observer wiring: text mode uses TextObserver (renders to stdout),
    // stream-json mode uses StreamObserver (emits NDJSON to stdout).
    let text_renderer: Option<Arc<Mutex<TextRenderer>>> =
        if options.output_format == OutputFormat::Text {
            Some(Arc::new(Mutex::new(TextRenderer::new())))
        } else {
            None
        };

    let stream_observer: Box<dyn TurnObserver> = Box::new(StreamObserver {
        emitter: emitter.clone(),
        context_gauge: context_gauge.clone(),
        usage: usage_ledger.clone(),
        redactor: secret_redactor.clone(),
        partial: options
            .include_partial_messages
            .then(|| chela_context::redactor::StreamingRedactor::new(secret_redactor.clone())),
        wire_emitted: false,
    });
    let observer = session_observer(
        text_renderer.as_ref(),
        stream_observer,
        options.verbose,
        &secret_redactor,
        Arc::new(Mutex::new(std::io::stderr())),
    );
    runtime = runtime.with_observer(observer);
    runtime = runtime.with_context_window(model_context_window);

    Ok(RuntimeBundle {
        registry: options.registry,
        runtime,
        emitter,
        agent_id,
        log_prompts,
        context_gauge,
        usage_ledger,
        model_for_pricing,
        text_renderer,
        _mcp_runtime_guard,
        skill_summaries,
        skill_files,
        is_agent_model,
        mcp_server_count,
        config: config.clone(),
        allowed_tools: allowed.clone(),
        use_subscription_auth,
        secret_redactor,
    })
}

#[derive(Debug)]
struct ValidatedResult {
    path: std::path::PathBuf,
    #[cfg(unix)]
    parent_guard: Option<chela_context::ParentDirGuard>,
}

fn validate_result_path(
    raw: &std::path::Path,
    chela_home: Option<&std::path::Path>,
) -> Result<ValidatedResult, String> {
    let parent = raw
        .parent()
        .ok_or_else(|| "--result: path has no parent directory".to_string())?;
    let cp = std::fs::canonicalize(parent)
        .map_err(|_| format!("--result: parent not found: {}", parent.display()))?;
    let home = chela_home.ok_or_else(|| "--result: cannot resolve CHELA_HOME".to_string())?;
    // `cp` is canonical, so compare it against the canonical home as well as
    // the raw one: a CHELA_HOME reached through a symlink (macOS `/var` ->
    // `/private/var`) must still be refused (chela#1008).
    let canon_home = std::fs::canonicalize(home).ok();
    if cp.starts_with(home) || canon_home.is_some_and(|h| cp.starts_with(h)) {
        return Err(format!("--result: inside CHELA_HOME: {}", cp.display()));
    }
    let resolved = cp.join(raw.file_name().unwrap_or_default());
    if resolved.metadata().is_ok_and(|m| m.is_dir()) {
        return Err(format!("--result: is a directory: {}", resolved.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(&cp)
            .map_err(|e| format!("--result: cannot stat parent: {e}"))?
            .permissions()
            .mode();
        if m & 0o022 != 0 && m & 0o1000 == 0 {
            return Err(format!(
                "--result: parent directory is writable by others and not sticky: {}",
                cp.display()
            ));
        }
    }
    if resolved.exists() {
        std::fs::remove_file(&resolved)
            .map_err(|e| format!("--result: cannot remove stale result: {e}"))?;
    }
    // chela#421: pin the parent inode so a swap between now and write_atomic
    // is detected. Suspicious errors (ELOOP, ENOTDIR) are hard failures —
    // they indicate the path was replaced between canonicalize and open.
    #[cfg(unix)]
    let parent_guard = match chela_context::ParentDirGuard::open(&cp) {
        Ok(g) => Some(g),
        Err(e) => {
            let raw = e.raw_os_error().unwrap_or(0);
            if raw == libc::ELOOP || raw == libc::ENOTDIR {
                return Err(format!(
                    "--result: parent directory changed between validation and pin: {e}"
                ));
            }
            eprintln!("[chela] WARNING: could not pin parent dir for TOCTOU guard: {e}");
            None
        }
    };
    Ok(ValidatedResult {
        path: resolved,
        #[cfg(unix)]
        parent_guard,
    })
}

fn current_cwd_string() -> String {
    std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn status_for(ended: chela_kernel::TurnEnd) -> chela_context::WorkerStatus {
    match ended {
        chela_kernel::TurnEnd::Done => chela_context::WorkerStatus::Completed,
        chela_kernel::TurnEnd::AssistantStopped => chela_context::WorkerStatus::Stopped,
        chela_kernel::TurnEnd::DoneFailed => chela_context::WorkerStatus::Failed,
        chela_kernel::TurnEnd::ContextExhausted => chela_context::WorkerStatus::ContextExhausted,
        // chela#517 A3: no work happened — the input was a duplicate skip. Not
        // a failure of the worker; closest honest status is Stopped.
        chela_kernel::TurnEnd::DuplicateSkipped => chela_context::WorkerStatus::Stopped,
        // chela#651 P1a: interrupted is not a failure — the session continues.
        chela_kernel::TurnEnd::Interrupted => chela_context::WorkerStatus::Stopped,
    }
}

fn write_result_or_fail(
    result: &chela_context::WorkerResult,
    validated: &ValidatedResult,
) -> Option<ExitCode> {
    // chela#421: verify the parent dir hasn't been swapped since validation.
    #[cfg(unix)]
    if let Some(ref guard) = validated.parent_guard {
        if let Err(e) = guard.verify() {
            eprintln!("[chela] ERROR: {e}");
            return Some(ExitCode::Internal);
        }
    }
    if let Err(e) = result.write_atomic(&validated.path) {
        eprintln!(
            "[chela] ERROR: could not write --result {}: {e}",
            validated.path.display()
        );
        return Some(ExitCode::Internal);
    }
    None
}

fn run_one_shot(options: OneShotOptions) -> ExitCode {
    let process_start_for_result = std::time::Instant::now();
    let output_format = options.output_format;
    let result_path = options.result_path.clone();
    let prompt_for_result = options.prompt.clone();
    let continue_session_id = options.continue_session_id.clone();
    let validated_result_path = if let Some(ref raw) = result_path {
        let chela_home = chela_kernel::default_home().ok();
        match validate_result_path(raw, chela_home.as_deref()) {
            Ok(p) => Some(p),
            Err(msg) => {
                let EmitterConfig { emitter, .. } = build_emitter(output_format);
                let code = fail(&emitter, ExitCode::Internal, "result_path", &msg);
                return chela_transport::startup_failed(code, output_format == OutputFormat::Text);
            }
        }
    } else {
        None
    };

    let bundle = match build_runtime(CommonOptions {
        model: options.model,
        model_registry_path: options.model_registry_path,
        registry: options.registry,
        cwd: options.cwd,
        policy: options.policy,
        auth: options.auth,
        output_format,
        verbose: options.verbose,
        trusted_paths: options.trusted_paths,
        sandbox_preset: options.sandbox_preset,
        sandbox_gh: options.sandbox_gh,
        fallback_models: options.fallback_models,
        resume: false,
        continue_session: false,
        sessions: false,
        persist: validated_result_path.is_some(),
        profile: options.profile,
        mcp_allowlist: options.mcp_allowlist,
        recall_server: options.recall_server,
        tools: options.tools,
        system_prompt_file: options.system_prompt_file,
        hermetic: None,
        input_format: None,
        session_dir: None,
        detach: false,
        approval_channel: false,
        include_partial_messages: false,
    }) {
        Ok(b) => b,
        Err(code) => {
            // chela#626: a text-mode startup failure names its cause on stderr — first, so a
            // failed result write below cannot skip it.
            let code = chela_transport::startup_failed(code, output_format == OutputFormat::Text);
            if let Some(ref rp) = validated_result_path {
                use chela_context::worker_result::{CostSummary, NewResult, WorkerResult};
                let r = WorkerResult::new_capped(NewResult {
                    status: chela_context::WorkerStatus::Error,
                    exit_reason: "startup",
                    exit_code: code.code(),
                    summary: chela_transport::last_fatal_error()
                        .unwrap_or_else(|| "startup stopped".into()),
                    session_id: None,
                    pending: vec![],
                    ctx_pct: 0,
                    cost: CostSummary::ZERO,
                    duration_secs: process_start_for_result.elapsed().as_secs_f64(),
                    prompt: &prompt_for_result,
                    cwd: &current_cwd_string(),
                });
                if let Some(c) = write_result_or_fail(&r, rp) {
                    return c;
                }
            }
            return code;
        }
    };
    let RuntimeBundle {
        registry: _,
        mut runtime,
        emitter,
        // agent identity is baked into the emitter (envelope injection, chela#280)
        agent_id: _,
        log_prompts,
        context_gauge,
        usage_ledger,
        model_for_pricing,
        text_renderer,
        _mcp_runtime_guard,
        skill_summaries,
        skill_files: _,
        is_agent_model: _,
        mcp_server_count,
        // chela#518: one-shot mode has no REPL — runtime switching inputs unused.
        config: _,
        allowed_tools: _,
        use_subscription_auth: _,
        // chela#825: one-shot mode never switches models — no candidate is
        // built here, so the redactor's value is unused.
        secret_redactor: _,
    } = bundle;
    let skill_count = skill_summaries.len();

    // chela#412: seed from a prior session when --continue <id> is given.
    // Uses load_for_continue directly (not seed_from_prior) because
    // build_runtime already created a session row — seed_from_prior would
    // create a second, orphaned one.
    let mut chain_depth: u32 = 0;
    if let Some(ref prior_id) = continue_session_id {
        if let Some(store) = runtime.session_store() {
            match store.load_for_continue(prior_id) {
                Ok(ctx) => {
                    // HEAD check (AC-J): verify worktree matches the handoff SHA.
                    if let Some(ref expected_sha) = ctx.handoff_commit_sha {
                        // chela#1214: no git spawn where the OS cannot supervise it; the
                        // check is refused, not skipped.
                        if let Err(e) =
                            chela_orchestrate::continue_session::require_head_check_supported(
                                chela_policy::process_registry::process_tree_supervision_supported(
                                ),
                                expected_sha,
                            )
                        {
                            eprintln!("[chela] ERROR: --continue {prior_id}: {e} — aborting");
                            return ExitCode::PolicyBlock;
                        }
                        let cwd_str = std::env::current_dir()
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let actual_head =
                            chela_context::git_cmd::repo_top_level(std::path::Path::new(&cwd_str))
                                .and_then(|top| {
                                    chela_context::git_cmd::hardened_git(&top)
                                        .args(["rev-parse", "HEAD"])
                                        .current_dir(&cwd_str)
                                        .output()
                                        .ok()
                                })
                                .and_then(|o| {
                                    o.status.success().then(|| {
                                        String::from_utf8_lossy(&o.stdout).trim().to_string()
                                    })
                                });
                        if let Some(ref actual) = actual_head {
                            if !actual.starts_with(expected_sha)
                                && !expected_sha.starts_with(actual)
                            {
                                eprintln!(
                                    "[chela] ERROR: --continue {prior_id}: worktree HEAD {actual} \
                                     != handoff SHA {expected_sha} — aborting"
                                );
                                return ExitCode::PolicyBlock;
                            }
                        }
                    }

                    let migrate_config = chela_orchestrate::migrate::MigrateConfig::default();
                    let new_depth = ctx.chain_depth + 1;
                    if new_depth >= migrate_config.max_chain_depth {
                        eprintln!(
                            "[chela] WARNING: chain depth {new_depth} exceeds max {} — running fresh",
                            migrate_config.max_chain_depth
                        );
                    } else {
                        chain_depth = new_depth;

                        // Persist parent + chain_depth on the current session row (AC-L).
                        let current_sid =
                            runtime.session_store_id().unwrap_or("unknown").to_string();
                        if let Err(e) = store.update_chain_info(&current_sid, prior_id, chain_depth)
                        {
                            eprintln!(
                                "[chela] WARNING: update_chain_info failed: {e} — chain depth not persisted"
                            );
                        }

                        // Build the system context string.
                        let mut system_context = String::new();
                        system_context.push_str("## Continuation Context\n\n");
                        system_context.push_str(&format!(
                            "This is a continuation of session `{prior_id}` (chain depth {new_depth}).\n\n"
                        ));
                        if let Some(ref summary) = ctx.handoff_summary {
                            system_context.push_str("### Prior Session Summary\n\n");
                            system_context.push_str(summary);
                            system_context.push('\n');
                        }

                        runtime.prepend_system_context(&system_context);
                        if let Some(task_state) = ctx.task_state {
                            runtime.restore_task_state(task_state);
                        }
                        eprintln!(
                            "[chela] continued from session {prior_id} (chain depth {chain_depth})"
                        );
                    }
                }
                Err(e) => {
                    eprintln!(
                        "[chela] WARNING: could not load session {prior_id}: {e} — running fresh"
                    );
                }
            }
        } else {
            eprintln!("[chela] WARNING: no session store for --continue — running fresh");
        }
    }

    let process_start = std::time::Instant::now();
    // Process-level lifecycle: once per chela process (chela#280).
    emitter.emit_lossy(&Event::ProcessStart {
        model: model_for_pricing.clone(),
        cwd: std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
        version: chela_policy::BUILD_VERSION.to_string(),
        interactive: false,
        skill_count,
        mcp_server_count,
        parent_call_id: parent_call_id(),
    });
    // Task-level lifecycle: once per user prompt. In one-shot mode the task
    // and the process overlap — both pairs are emitted (chela#280).
    let task_start = std::time::Instant::now();
    let (task_prompt, task_prompt_truncated) = truncate_prompt(&options.prompt, log_prompts);
    emitter.emit_lossy(&Event::TaskStart {
        task_number: 1,
        prompt: task_prompt,
        prompt_truncated: task_prompt_truncated,
        model: Some(model_for_pricing.clone()),
    });

    let outcome = {
        // chela#282: a panicking run_turn must still close both lifecycle
        // levels before the panic continues out of the process.
        // chela#366: the heartbeat guard lives INSIDE the closure so its Drop
        // joins the heartbeat thread before the panic path emits the close
        // events — the same no-heartbeat-after-turn_end guarantee the normal
        // path has. Outside the closure the guard would only drop during the
        // unwind, leaving a window where a heartbeat lands after process_end.
        // Text mode: no heartbeat (TextRenderer has its own spinner).
        let panic_cb = make_panic_delegation_callback(&runtime);
        run_turn_catching_panic(
            &emitter,
            1,
            0,
            &usage_ledger,
            &task_start,
            &process_start,
            panic_cb,
            || {
                let _heartbeat = if text_renderer.is_none() {
                    Some(emitter.start_heartbeat(context_gauge.clone()))
                } else {
                    None
                };
                runtime.run_turn(options.prompt)
            },
        )
    };

    // chela#347 (AC3): delegation callback safety net — runs for BOTH the Ok
    // and Err endings (R3 fix), in BOTH one-shot and interactive modes
    // (review R1: interactive previously missed it entirely).
    send_pending_delegation_callback(&mut runtime, &outcome);

    match outcome {
        Ok(summary) => {
            let (turn_usage, turn_cost) = usage_ledger.end_turn();
            let stop_reason = stop_reason_for(&summary);
            log_cache_hit_rate(&summary.usage, &model_for_pricing);

            if let Some(ref renderer) = text_renderer {
                lock_renderer(renderer).render_turn_end(
                    stop_reason,
                    turn_cost,
                    turn_usage.as_ref(),
                    summary.context_exhausted,
                    summary.iterations,
                );
            }
            emitter.emit_lossy(&Event::TurnEnd {
                stop_reason: stop_reason.to_string(),
                cost_usd: turn_cost,
                context_exhausted: summary.context_exhausted,
                usage: turn_usage,
            });
            let text_failed = text_renderer
                .as_ref()
                .is_some_and(|r| lock_renderer(r).delivery_failed());
            let final_code = final_exit_code(
                exit_code_for_completed_turn(summary.ended),
                emitter.delivery_failed() || text_failed,
                chela_kernel::compact::warning_delivery_failed(),
            );

            // chela#412: migration decision when context is exhausted.
            // Must run BEFORE TaskEnd/ProcessEnd so the events carry the
            // correct (potentially overridden) exit code.
            let (returned_code, result_status, result_exit_reason, result_exit_code) = if summary
                .ended
                == TurnEnd::ContextExhausted
            {
                let ctx_pct = context_gauge.load(std::sync::atomic::Ordering::Relaxed);
                let migrate_config = chela_orchestrate::migrate::MigrateConfig::default();
                match chela_orchestrate::migrate::should_migrate(
                    ctx_pct,
                    true,
                    chain_depth,
                    &migrate_config,
                    None, // TODO: wire prior ProgressSnapshot from ContinueContext
                    None, // TODO: wire current ProgressSnapshot from runtime state
                ) {
                    chela_orchestrate::migrate::MigrateDecision::Migrate => {
                        let cwd_path = std::env::current_dir().unwrap_or_default();
                        let session_id_str =
                            runtime.session_store_id().unwrap_or("unknown").to_string();
                        let wip =
                            chela_orchestrate::migrate::wip_commit(&cwd_path, &session_id_str);
                        let summary_text = summary
                            .done_summary()
                            .or_else(|| {
                                summary
                                    .last_assistant_text(chela_context::worker_result::SUMMARY_MAX)
                            })
                            .unwrap_or_else(|| "context exhausted — migrating".to_string());
                        if let Some(store) = runtime.session_store() {
                            if let Err(e) = store.mark_migrated(
                                &session_id_str,
                                &summary_text,
                                wip.sha.as_deref(),
                            ) {
                                eprintln!("[chela] WARNING: mark_migrated failed: {e}");
                            }
                        } else {
                            eprintln!("[chela] WARNING: migration decided but no session store — continuation will fail downstream");
                        }
                        if !chela_policy::process_registry::process_tree_supervision_supported() {
                            if let Some(e) = &wip.error {
                                eprintln!("[chela] WARNING: no WIP checkpoint: {e}");
                            }
                        }
                        eprintln!(
                                "[chela] context exhausted — migrating (chain depth {chain_depth}, wip_sha={:?})",
                                wip.sha
                            );
                        let code = if emitter.delivery_failed() || text_failed {
                            ExitCode::Internal
                        } else {
                            ExitCode::Migrated
                        };
                        (
                            code,
                            chela_context::WorkerStatus::Migrated,
                            "context_migration",
                            ExitCode::Migrated.code(),
                        )
                    }
                    chela_orchestrate::migrate::MigrateDecision::DepthExceeded => {
                        eprintln!(
                                "[chela] context exhausted — chain depth exceeded (depth {chain_depth})"
                            );
                        let code = if emitter.delivery_failed() || text_failed {
                            ExitCode::Internal
                        } else {
                            ExitCode::ContextExhausted
                        };
                        (code, status_for(summary.ended), stop_reason, code.code())
                    }
                    chela_orchestrate::migrate::MigrateDecision::Blocked(reason) => {
                        eprintln!("[chela] context exhausted — blocked: {reason}");
                        let code = if emitter.delivery_failed() || text_failed {
                            ExitCode::Internal
                        } else {
                            ExitCode::Blocked
                        };
                        (
                            code,
                            chela_context::WorkerStatus::Blocked,
                            "no_progress",
                            ExitCode::Blocked.code(),
                        )
                    }
                    chela_orchestrate::migrate::MigrateDecision::NoMigration => {
                        // Below threshold and not exhausted — shouldn't
                        // reach here since exhausted=true, but fall through.
                        let code = if emitter.delivery_failed() || text_failed {
                            ExitCode::Internal
                        } else {
                            final_code
                        };
                        (code, status_for(summary.ended), stop_reason, code.code())
                    }
                }
            } else {
                let code = if emitter.delivery_failed() || text_failed {
                    ExitCode::Internal
                } else {
                    final_code
                };
                (code, status_for(summary.ended), stop_reason, code.code())
            };

            let (task_usage, task_cost) = usage_ledger.end_task();
            // chela#880: the worker result reports the same task pair the log closes with.
            let worker_cost = cost_summary(task_usage.as_ref(), task_cost);
            emitter.emit_lossy(&Event::TaskEnd {
                task_number: 1,
                turns: 1,
                cost_usd: task_cost,
                duration_secs: task_start.elapsed().as_secs_f64(),
                exit_reason: None,
                usage: task_usage,
            });
            let (process_usage, process_cost) = usage_ledger.process();
            emitter.emit_lossy(&Event::ProcessEnd {
                tasks_completed: 1,
                total_cost_usd: process_cost,
                duration_secs: process_start.elapsed().as_secs_f64(),
                exit_code: returned_code.code(),
                reason: None,
                usage: process_usage,
            });

            runtime.archive_completed_task(task_outcome_for(summary.ended));
            if let Some(ref rp) = validated_result_path {
                use chela_context::worker_result::{NewResult, WorkerResult, SUMMARY_MAX};
                let pending: Vec<String> = runtime
                    .completed_tasks()
                    .last()
                    .and_then(|t| t.task_state.as_ref())
                    .map(|ts| {
                        ts.acceptance_criteria
                            .iter()
                            .filter(|ac| ac.status != chela_context::AcStatus::Passed)
                            .map(|ac| format!("{}: {}", ac.id, ac.description))
                            .collect()
                    })
                    .unwrap_or_default();
                // chela#750 review F6: WorkerResult caps the summary at 500 characters, which
                // would cut a subagent's report. The agent tool names a file for the full text.
                // chela#878: last_assistant_text pre-caps its fallback at SUMMARY_MAX, so
                // new_capped never sees a cut — flag it from the full report length instead.
                let report = summary
                    .done_summary()
                    .or_else(|| summary.last_assistant_text(usize::MAX));
                // chela#897 R6: the agent tool lifts this exact line from the child's stderr log to name the fallback cause; keep byte-identical.
                if let Some(path) = std::env::var_os("CHELA_SUBAGENT_FULL_TEXT") {
                    if let Some(text) = &report {
                        if let Err(e) = std::fs::write(&path, text) {
                            eprintln!(
                                "[chela] WARNING: subagent full-text not saved to {}: {e}",
                                path.display()
                            );
                        }
                    }
                }
                let cwd_now = current_cwd_string();
                let mut result = WorkerResult::new_capped(NewResult {
                    status: result_status,
                    exit_reason: result_exit_reason,
                    exit_code: result_exit_code,
                    summary: summary
                        .done_summary()
                        .or_else(|| summary.last_assistant_text(SUMMARY_MAX))
                        .unwrap_or_else(|| {
                            eprintln!(
                                "[chela] WARNING: no summary extractable from turn (ended={:?})",
                                summary.ended
                            );
                            String::new()
                        }),
                    session_id: runtime.session_store_id().map(str::to_string),
                    pending,
                    ctx_pct: context_gauge.load(std::sync::atomic::Ordering::Relaxed),
                    cost: worker_cost,
                    duration_secs: process_start_for_result.elapsed().as_secs_f64(),
                    prompt: &prompt_for_result,
                    cwd: &cwd_now,
                });
                result.chain_depth = chain_depth;
                if report
                    .as_ref()
                    .is_some_and(|t| t.chars().count() > SUMMARY_MAX)
                {
                    result.truncated = true;
                }
                let json = match result.to_json_string() {
                    Ok(j) => j,
                    Err(e) => {
                        eprintln!("[chela] ERROR: result serialization: {e}");
                        return ExitCode::Internal;
                    }
                };
                let save = runtime.save_current_task_result_json(&json);
                if let Err(e) = &save {
                    eprintln!("[chela] WARNING: result not saved: {e}");
                } else if matches!(save, Ok(false)) && runtime.session_store_id().is_some() {
                    eprintln!("[chela] WARNING: no task row for result");
                }
                result.persisted = matches!(save, Ok(true)) && !runtime.session_store_degraded();
                if let Some(c) = write_result_or_fail(&result, rp) {
                    return c;
                }
            }
            returned_code
        }
        Err(error) => {
            let (code, error_code) = exit_outcome_for_turn_error(&error);
            // chela#758: a failed turn's responses were still billed, so its turn_end (from
            // fail_aware) carries them and closes before the task and process ends.
            let returned = fail_aware(
                &emitter,
                text_renderer.as_ref(),
                output_format,
                code,
                error_code,
                &error.to_string(),
                usage_ledger.end_turn(),
            );
            let (task_usage, task_cost) = usage_ledger.end_task();
            let worker_cost = cost_summary(task_usage.as_ref(), task_cost);
            emitter.emit_lossy(&Event::TaskEnd {
                task_number: 1,
                turns: 0,
                cost_usd: task_cost,
                duration_secs: task_start.elapsed().as_secs_f64(),
                exit_reason: Some(error_code.to_string()),
                usage: task_usage,
            });
            let (process_usage, process_cost) = usage_ledger.process();
            emitter.emit_lossy(&Event::ProcessEnd {
                tasks_completed: 0,
                total_cost_usd: process_cost,
                duration_secs: process_start.elapsed().as_secs_f64(),
                exit_code: code.code(),
                reason: None,
                usage: process_usage,
            });
            let returned = if emitter.delivery_failed() {
                ExitCode::Internal
            } else {
                returned
            };
            if let Some(ref rp) = validated_result_path {
                use chela_context::worker_result::{
                    truncate_at_char_boundary, NewResult, WorkerResult, SUMMARY_MAX,
                };
                let es = error.to_string();
                let (t, _) = truncate_at_char_boundary(&es, SUMMARY_MAX);
                let cwd_now = current_cwd_string();
                let r = WorkerResult::new_capped(NewResult {
                    status: chela_context::WorkerStatus::Error,
                    exit_reason: error_code,
                    exit_code: returned.code(),
                    summary: t.to_string(),
                    session_id: runtime.session_store_id().map(str::to_string),
                    pending: vec![],
                    ctx_pct: context_gauge.load(std::sync::atomic::Ordering::Relaxed),
                    cost: worker_cost,
                    duration_secs: process_start_for_result.elapsed().as_secs_f64(),
                    prompt: &prompt_for_result,
                    cwd: &cwd_now,
                });
                if let Some(c) = write_result_or_fail(&r, rp) {
                    return c;
                }
            }
            returned
        }
    }
}

/// chela#542: classify running vs on-disk version strings. `None` when
/// they match or either is empty/unparseable — the caller stays silent.
fn version_mismatch_warning(running: &str, on_disk: &str, exe_path: &str) -> Option<String> {
    let running = running.trim();
    let on_disk = on_disk.trim();
    // `chela --version` prints `chela <semver>` — take the last token.
    let disk_v = on_disk.split_whitespace().last()?.trim();
    if disk_v.is_empty() || running.is_empty() || running == disk_v {
        return None;
    }
    Some(format!(
        "[chela] WARNING: running v{running} but {exe_path} is v{disk_v} — restart to pick up new features"
    ))
}

/// chela#542: best-effort, non-fatal, NON-HANGING probe — spawn
/// `<current_exe> --version`, poll with a hard 2s deadline (review I-1: an
/// ops wrapper shim or half-deployed binary that never exits must not block
/// the REPL forever), compare with the compiled-in version, warn on stderr
/// before the loop. Any failure — missing exe, spawn error, deadline
/// expiry, non-zero exit, non-UTF8 — silently skips the check.
fn warn_on_binary_version_mismatch() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Ok(mut child) = std::process::Command::new(&exe)
        .arg("--version")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return;
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(_) => break None,
        }
    };
    if !status.is_some_and(|s| s.success()) {
        return;
    }
    let Some(mut stdout) = child.stdout.take() else {
        return;
    };
    // Bounded read: a version banner is a few dozen bytes; anything larger
    // than 256 is not a version string we want to parse anyway.
    use std::io::Read;
    let mut raw = vec![0_u8; 256];
    let Ok(n) = stdout.read(&mut raw) else {
        return;
    };
    let Ok(disk_version) = String::from_utf8(raw[..n].to_vec()) else {
        return;
    };
    if let Some(warning) = version_mismatch_warning(
        chela_policy::BUILD_VERSION,
        &disk_version,
        &exe.display().to_string(),
    ) {
        eprintln!("{warning}");
    }
}

#[cfg(unix)]
fn run_interactive(options: CommonOptions) -> ExitCode {
    // chela#651 P1a: framed input is a different loop entirely (reader
    // thread, demux, spools). Plain-line mode falls through UNCHANGED — the
    // golden transcript pins it byte-for-byte.
    if options.input_format.is_some() {
        return session_mode::run_framed_interactive(options);
    }
    let output_format = options.output_format;
    // chela#827 PR-A review (round 5, silent-failure-hunter): these
    // process-startup failures all run before `build_runtime` creates the
    // real event emitter, so a stream-json consumer previously learned about
    // them only via the process exit code — unlike every other fatal error
    // in this binary. Build a disposable emitter straight from the output
    // format (the same pre-runtime `build_emitter` pattern `run_one_shot`
    // uses) so these report through `Event::Error` too. No `TurnEnd` is
    // emitted (same reasoning as `on_signal_thread_dead` below): no task has
    // started yet, so pairing with one would be premature.
    let fail_startup = |error_code: &str, message: String| -> ExitCode {
        eprintln!("chela: {message}");
        let EmitterConfig { emitter, .. } = build_emitter(output_format);
        emitter.emit_lossy(&Event::Error {
            code: error_code.to_string(),
            fatal: true,
            message,
        });
        ExitCode::Internal
    };
    // chela#827 PR-A: SIGINT must reach chela even when a parent (e.g. the
    // agent-runner) launched it with HUP/INT/TERM/QUIT inherited as SIG_IGN
    // (AC-A5) — reset to SIG_DFL before blocking the terminal set.
    if let Err(error) = interactive_signals::reset_terminal_signals_to_default() {
        return fail_startup("signal_reset_failed", error.to_string());
    }
    if let Err(error) = interactive_signals::prepare_process_signals() {
        return fail_startup("signal_prepare_failed", error.to_string());
    }
    let interrupt_token = chela_kernel::interrupt::CancellationToken::new();
    if !chela_kernel::interrupt::install_session_token(&interrupt_token) {
        let message = "interrupt pre-emption unavailable (another token is installed)";
        eprintln!("chela: {message}");
        let EmitterConfig { emitter, .. } = build_emitter(output_format);
        emitter.emit_lossy(&Event::Error {
            code: "interrupt_token_unavailable".to_string(),
            fatal: false,
            message: message.to_string(),
        });
    }
    let turn_running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let signal_thread = match interactive_signals::spawn_plain_signal_thread(
        interrupt_token.clone(),
        turn_running.clone(),
    ) {
        Ok(thread) => thread,
        Err(error) => return fail_startup("signal_thread_spawn_failed", error.to_string()),
    };
    // chela#542: cheap one-shot subprocess probe before the REPL — a stale
    // in-memory binary after a deploy is the #542 confusion source.
    warn_on_binary_version_mismatch();
    let bundle = match build_runtime(options) {
        Ok(b) => b,
        Err(code) => {
            return chela_transport::startup_failed(code, output_format == OutputFormat::Text)
        }
    };
    let RuntimeBundle {
        registry,
        mut runtime,
        emitter,
        // agent identity is baked into the emitter (envelope injection, chela#280)
        agent_id: _,
        log_prompts,
        context_gauge,
        usage_ledger,
        // chela#518: mutable — /model <name> repoints pricing at the active model.
        mut model_for_pricing,
        text_renderer,
        _mcp_runtime_guard,
        skill_summaries,
        skill_files,
        is_agent_model,
        mcp_server_count,
        // chela#518: runtime model construction inputs for /model <name>.
        config,
        allowed_tools,
        use_subscription_auth,
        // chela#825: candidate clients must wire the primary's redactor.
        secret_redactor,
    } = bundle;
    // chela#832 (AC-B5): runs `kill_all()` on every exit from here on — EOF,
    // `/exit`, a stdin error, or an uncaught panic unwind.
    //
    // chela#832 review round 2 (Important, security-reviewer): this MUST be
    // declared AFTER the `RuntimeBundle` destructure above, not before it (a
    // round-1 fix got this backward and documented the wrong invariant).
    // Rust drops locals in reverse declaration order, so declaring
    // `_exit_guard` here — after `runtime` is bound — makes it drop BEFORE
    // `runtime` does. `runtime` owns the long-lived `AgentSession`
    // (chela-tools/src/lib.rs), which can hold a `TrackedGroup` for an
    // `agent_sdk` bridge subprocess (`process_group(0)`) alive for the
    // whole interactive session, not just one tool call.
    // `TrackedGroup::drop` only unregisters a pgid from the live set — it
    // never kills it — so if `runtime` dropped first, that bridge's pgid
    // would already be gone from the live set by the time `kill_all()`
    // ran, and `kill_all()` would silently find nothing to kill, orphaning
    // the bridge subprocess (and anything IT spawned under the same pgid).
    // Declaring `_exit_guard` after `runtime` instead keeps the group
    // registered until `kill_all()` has had a chance to signal it; the
    // `TrackedGroup::drop` that follows afterwards is then a no-op on an
    // already-dead pgid, which is harmless. `build_runtime` above creates
    // no `TrackedGroup` itself (verified: no `process_group`/`TrackedGroup`
    // call in that function), so its own failure path needs no guard.
    let _exit_guard = interactive_signals::ExitGuard;
    runtime.with_interrupt_token(interrupt_token.clone());
    // chela#839: the steering inbox — reader offers, kernel takes, the REPL
    // opens/closes it around each turn. The stderr acks are tty-only: a
    // FIFO-driven session stays silent on stderr (AC-6).
    let steering_inbox = Arc::new(chela_kernel::steering::SteeringInbox::default());
    runtime.with_steering_inbox(Arc::clone(&steering_inbox));
    let steering_ack = std::io::stderr().is_terminal();
    // chela#832 (AC-B3): a dead pty (EIO) mid-turn would otherwise go
    // unnoticed until the turn finishes on its own — this cancels the token
    // the instant a write fails instead of waiting for that.
    if let Err(error) = interactive_signals::spawn_delivery_watchdog(
        emitter.clone(),
        text_renderer.clone(),
        interrupt_token.clone(),
    ) {
        // chela#832 review (Important, code-reviewer + silent-failure-hunter):
        // a bare eprintln here is invisible to a stream-json consumer — the
        // same reason `fail_startup` above routes through `Event::Error`.
        // Not fatal: AC-B3's coverage degrades (a dead pty mid-turn won't be
        // noticed until the turn ends on its own), but the REPL still works.
        let message = format!("delivery watchdog not started: {error}");
        eprintln!("chela: {message}");
        emitter.emit_lossy(&Event::Error {
            code: "delivery_watchdog_spawn_failed".to_string(),
            fatal: false,
            message,
        });
    }

    // chela#827 PR-C (AC-C3): hand the spinner a
    // live handle onto the kernel's pending-tool slot as plain data, so
    // chela-transport does not need a chela-kernel dependency just to show
    // which non-preemptible tool it is waiting on (same pattern as
    // `render_context_usage` for `last_context_pct`).
    if let Some(ref renderer) = text_renderer {
        lock_renderer(renderer).set_pending_tool_handle(interrupt_token.pending_op_handle());
    }
    if let Some(ref renderer) = text_renderer {
        let mut r = lock_renderer(renderer);
        r.set_interactive(true);
        let auth_type = if is_agent_model {
            "subscription"
        } else {
            "API"
        };
        r.render_welcome(
            &model_for_pricing,
            auth_type,
            "headless",
            skill_summaries.len(),
            mcp_server_count,
        );
    }

    // chela#876 PR-A: enable bracketed paste (mode 2004) and clear ECHOCTL
    // for the session. The restore guard covers every exit through this REPL
    // loop; the signal force-exit closures restore directly, before `_exit`.
    if let Err(error) = plain_input::enable_paste_mode() {
        return fail_startup("tty_paste_mode_failed", error);
    }
    let _tty_restore = plain_input::TtyRestoreOnDrop;
    // chela#836: a dedicated reader thread owns stdin from here on (AC-8,
    // exactly one reader in the plain path) — a STOP typed mid-turn is acted
    // on at once instead of waiting for the turn to end, and every other
    // line arrives in input order on this channel.
    let input_rx = match plain_input::spawn_plain_input_thread(
        interrupt_token.clone(),
        turn_running.clone(),
        Arc::clone(&steering_inbox),
        steering_ack,
    ) {
        Ok(receiver) => receiver,
        Err(error) => return fail_startup("stdin_thread_spawn_failed", error),
    };
    let mut line = String::new();
    // chela#839 (B3): a pending steer runs ahead of queued plain lines.
    let mut pending_prompt: Option<String> = None;
    let mut credits_retry_prompt: Option<String> = None;
    let mut final_code = ExitCode::Clean;
    // chela#827 PR-A review (round 3): structured counterpart to the
    // eprintln below, so a stream-json consumer can tell a dead signal
    // thread apart from any other internal failure (silent-failure-hunter).
    let mut end_reason: Option<EndReason> = None;

    // Process-level lifecycle (chela#280): once per chela process.
    let process_start = std::time::Instant::now();
    let mut tasks_completed: u32 = 0;
    // chela#639 review: the last task failed auth and nothing succeeded since —
    // reported as exit 3 when the session ends, so drivers still see it. Only a
    // SUCCESSFUL turn clears it (a later non-auth failure keeps it set); exit 3
    // is auth-only — other failed turns keep the REPL's exit 0, as before.
    let mut auth_unresolved = false;
    emitter.emit_lossy(&Event::ProcessStart {
        model: model_for_pricing.clone(),
        cwd: std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
        version: chela_policy::BUILD_VERSION.to_string(),
        interactive: true,
        skill_count: skill_summaries.len(),
        mcp_server_count,
        parent_call_id: None,
    });

    // Render the per-task session summary. Called at every task boundary and every
    // process exit path so the summary is never skipped — a persistent REPL completes
    // multiple tasks, each of which deserves its own summary line.
    let end_ledger = usage_ledger.clone();
    // chela#870 R17: a resumed session's restored calls of unknown cost stay in the session
    // total the text prints (`/status`, the session end); `process_end` stays process-scoped.
    // chela#1004 (documented semantics, not a bug): the text total is this process's spend
    // plus only the restored UNKNOWN calls, so a resumed session never prints an exact sum
    // that hides earlier unknown cost. Restored PRICED USD is deliberately not re-added:
    // the process that spent it already reported it at its own end. `process_end` counts
    // this process alone, so the two differ by the restored unknown calls by design.
    let restored = runtime.spend();
    let restored = UsageTotals {
        calls: restored
            .usage_missing_calls
            .saturating_add(restored.unpriced_calls),
        usage_missing_calls: restored.usage_missing_calls,
        unpriced_calls: restored.unpriced_calls,
        ..UsageTotals::default()
    };
    let session_spend = move |renderer: &mut TextRenderer, (usage, cost): TurnSpend| {
        renderer.set_session_spend(cost, usage.as_ref());
        if restored.calls > 0 {
            renderer.add_turn_cost(None, Some(&restored));
        }
    };
    let render_end = |text_renderer: &Option<Arc<Mutex<TextRenderer>>>| {
        if let Some(ref renderer) = text_renderer {
            let mut renderer = lock_renderer(renderer);
            session_spend(&mut renderer, end_ledger.process());
            renderer.render_session_end();
        }
    };
    // chela#827 PR-A review (round 3): shared by the loop-top check and the
    // one right after the blocking input read below (the chela#836 reader
    // thread's channel), so both report
    // identically and can't drift apart.
    //
    // chela#827 PR-A review (round 4, silent-failure-hunter): route through
    // this codebase's structured Event::Error convention (fail_aware's
    // pattern) instead of a bare eprintln, so a stream-json consumer learns
    // about the dead collector too — not just via the terminal
    // ProcessEnd.reason. No TurnEnd here: both call sites fire either idle
    // (no turn started) or right before one starts, so pairing with
    // fail_turn's TurnEnd would be unpaired or premature.
    let on_signal_thread_dead = |text_renderer: &Option<Arc<Mutex<TextRenderer>>>| {
        let message = "signal thread died; terminal signals can no longer reach chela — exiting";
        if output_format == OutputFormat::Text {
            if let Some(renderer) = text_renderer {
                lock_renderer(renderer).render_error("signal_thread_dead", message, true);
            } else {
                eprintln!("chela: {message}");
            }
        }
        emitter.emit_lossy(&Event::Error {
            code: "signal_thread_dead".to_string(),
            fatal: true,
            message: message.to_string(),
        });
        render_end(text_renderer);
    };

    loop {
        // chela#827 PR-A review (round 1): the signal collector dying (sigwait
        // error or panic) would otherwise go undetected, leaving chela
        // uninterruptible except by SIGKILL. A death mid-turn is already
        // cancelled by PlainSignalGuard's drop; this check is the idle-time
        // half — fail closed between turns too, same as session mode's
        // terminal_condition.
        if signal_thread.is_dead() {
            on_signal_thread_dead(&text_renderer);
            end_reason = Some(EndReason::SignalThreadDead);
            final_code = ExitCode::Internal;
            break;
        }
        // Input zone: separator + status + blank + ❯ prompt
        if let Some(ref renderer) = text_renderer {
            lock_renderer(renderer).render_prompt_block();
        }
        line.clear();
        // chela#839 (B3): a pending steer beats the input queue — it runs as
        // the next prompt before any already-queued plain line.
        if let Some(text) = pending_prompt.take() {
            line.push_str(&text);
        } else {
            // chela#836: `recv()` replaces the old blocking `stdin.read_line`. A
            // closed channel means the reader thread died without sending —
            // reachable only via a panic between the read and the send. There is
            // no known panic vector today (`read_line` returns `Err` on invalid
            // UTF-8; `send` returns `Err`), and the default panic hook still
            // prints a stderr breadcrumb. Per the plan (Task 4) this is treated
            // as EOF, the same reading the loop gives `Ok(0)`: the session ends
            // cleanly instead of hanging on a dead reader. Signal-thread death,
            // by contrast, is loud (on_signal_thread_dead below) because a
            // signal collector dying leaves the process deaf to Ctrl-C.
            match input_rx.recv() {
                Ok(plain_input::PlainInput::Line(received)) => {
                    line.push_str(&received);
                }
                Ok(plain_input::PlainInput::Eof) | Err(_) => {
                    render_end(&text_renderer);
                    if text_renderer
                        .as_ref()
                        .is_some_and(|r| lock_renderer(r).delivery_failed())
                    {
                        final_code = ExitCode::Internal;
                    }
                    break;
                }
                Ok(plain_input::PlainInput::Err(e)) => {
                    final_code = fail_aware(
                        &emitter,
                        text_renderer.as_ref(),
                        output_format,
                        ExitCode::Internal,
                        "stdin",
                        &e.to_string(),
                        (None, None),
                    );
                    render_end(&text_renderer);
                    break;
                }
            }
        }
        let prompt = match classify_line(&line) {
            LineAction::Skip => continue,
            LineAction::Quit => {
                render_end(&text_renderer);
                if text_renderer
                    .as_ref()
                    .is_some_and(|r| lock_renderer(r).delivery_failed())
                {
                    final_code = ExitCode::Internal;
                }
                break;
            }
            LineAction::Retry if credits_retry_prompt.is_some() => {
                credits_retry_prompt.take().expect("checked above")
            }
            LineAction::Retry => {
                // chela#489: /retry — re-inject last failed task.
                // chela#555: scan BACKWARDS past the 0-turn exhausted husks
                // that pile up when all models 429 before responding — those
                // archive with task_state None (set_task_goal never ran) and
                // .last() found only the husk, blocking the recovery flow.
                // Clone needed data up front to avoid borrow conflict.
                let retry_info = select_retry_task(runtime.completed_tasks());
                match retry_info {
                    Some((outcome, Some(ts))) if is_retryable_outcome(outcome) => {
                        let outcome_str = outcome.as_str();
                        let pending: Vec<_> = ts
                            .acceptance_criteria
                            .iter()
                            .filter(|ac| ac.status != chela_kernel::AcStatus::Passed)
                            .map(|ac| format!("  - [{}] {}", ac.id, ac.description))
                            .collect();
                        let retry_prompt = format!(
                            "[RETRY] Resume previous task (failed: {outcome_str}). Goal: {}. \
                             {} ACs pending:\n{}",
                            ts.goal,
                            pending.len(),
                            pending.join("\n"),
                        );
                        runtime.restore_task_state(ts);
                        retry_prompt
                    }
                    // Unreachable while select_retry_task filters on
                    // task_state.is_some() — kept as the contract guard so a
                    // helper regression still lands on the right error, not
                    // the "not a failure" arm (review round). The Some(_)
                    // arm below is unreachable by the same invariant
                    // (helper only yields retryable outcomes) — both kept
                    // defensively (dev-glm S1 review round).
                    Some((outcome, None)) if is_retryable_outcome(outcome) => {
                        // chela#518 review: /retry failures were renderer-only —
                        // silent no-ops in stream-json mode, exactly where the
                        // auth-failure `/model` + `/retry` hint sends drivers. Emit the
                        // event and keep an stderr fallback for both modes.
                        emitter.emit_lossy(&Event::Error {
                            code: "retry_failed".to_string(),
                            fatal: false,
                            message: "no failed task with saved state to restore".to_string(),
                        });
                        if let Some(ref renderer) = text_renderer {
                            lock_renderer(renderer).render_error(
                                "retry",
                                "No failed task with saved state to restore.",
                                true,
                            );
                        } else {
                            eprintln!("[retry] no failed task with saved state to restore");
                        }
                        continue;
                    }
                    Some(_) => {
                        emitter.emit_lossy(&Event::Error {
                            code: "retry_failed".to_string(),
                            fatal: false,
                            message: "last task was not a failure — nothing to retry".to_string(),
                        });
                        if let Some(ref renderer) = text_renderer {
                            lock_renderer(renderer).render_error(
                                "retry",
                                "Last task was not a failure. Nothing to retry.",
                                true,
                            );
                        } else {
                            eprintln!("[retry] last task was not a failure — nothing to retry");
                        }
                        continue;
                    }
                    None => {
                        emitter.emit_lossy(&Event::Error {
                            code: "retry_failed".to_string(),
                            fatal: false,
                            message: "no retryable failed task found — nothing to retry"
                                .to_string(),
                        });
                        if let Some(ref renderer) = text_renderer {
                            lock_renderer(renderer).render_error(
                                "retry",
                                "No retryable failed task found. Nothing to retry.",
                                true,
                            );
                        } else {
                            eprintln!("[retry] no retryable failed task found — nothing to retry");
                        }
                        continue;
                    }
                }
            }
            LineAction::Model(arg) => {
                // chela#518: inspect/switch the active model — no task boundary.
                handle_model_command(
                    arg,
                    &mut runtime,
                    &mut model_for_pricing,
                    &text_renderer,
                    &emitter,
                    &config,
                    &allowed_tools,
                    use_subscription_auth,
                    &secret_redactor,
                    registry.as_ref(),
                );
                // chela#543: write_line re-arms the prompt flag — no manual
                // re_arm_prompt() needed after non-task commands.
                if let Some(ref renderer) = text_renderer {
                    lock_renderer(renderer).render_prompt_block();
                }
                continue;
            }
            LineAction::Compact(arg) => {
                // chela#844 W3-2: manual compaction, between turns — no task
                // boundary, no turn_start/turn_end. The token re-arm +
                // TurnGuard mirror a turn's so STOP/Ctrl-C cancels the
                // summariser (B6) instead of printing the idle hint; the
                // guard drops before the prompt returns.
                interrupt_token.reset();
                let turn_guard = interactive_signals::TurnGuard::begin(&turn_running);
                // chela#876 PR-A: no kernel echo while the summariser runs —
                // typed lines surface as `chela: queued` acks instead.
                let busy_echo = plain_input::BusyEcho::begin();
                // Round 1 review (the chela#827 round-4 Send-arm shape): the
                // reset above wipes PlainSignalGuard::drop-cancel, so a signal
                // thread that died during the blocking stdin read must be
                // caught here too — else this one summariser round-trip runs
                // uninterruptible before the loop-top check sees it.
                if signal_thread.is_dead() {
                    drop(busy_echo);
                    drop(turn_guard);
                    on_signal_thread_dead(&text_renderer);
                    end_reason = Some(EndReason::SignalThreadDead);
                    final_code = ExitCode::Internal;
                    break;
                }
                let report = runtime.compact_manual(arg);
                drop(busy_echo);
                drop(turn_guard);
                match report {
                    Ok(report) => report_manual_compact(&report),
                    Err(error) => {
                        report_interactive_billing_error(
                            &emitter,
                            text_renderer.as_ref(),
                            &error.to_string(),
                        );
                        if delivery_failed_any(&emitter, text_renderer.as_ref()) {
                            final_code = ExitCode::Internal;
                            break;
                        }
                    }
                }
                // Same as /model: redraw the prompt block after a non-task
                // command.
                if let Some(ref renderer) = text_renderer {
                    lock_renderer(renderer).render_prompt_block();
                }
                continue;
            }
            LineAction::Send(s) => s,
        };

        let trimmed = prompt.trim();
        if trimmed == "/status" {
            if let Some(ref renderer) = text_renderer {
                session_spend(&mut lock_renderer(renderer), usage_ledger.process());
                lock_renderer(renderer).render_status();
                lock_renderer(renderer).render_prompt_block();
            }
            continue;
        }
        if trimmed == "/skills" || trimmed == "/" {
            if let Some(ref renderer) = text_renderer {
                lock_renderer(renderer).render_skill_list(&skill_summaries, None);
                lock_renderer(renderer).render_prompt_block();
            }
            continue;
        }
        if let Some(prefix) = trimmed
            .strip_prefix("/skills ")
            .filter(|_| !trimmed.contains('\n'))
        {
            let prefix = prefix.trim();
            if !prefix.is_empty() {
                if let Some(ref renderer) = text_renderer {
                    lock_renderer(renderer).render_skill_list(&skill_summaries, Some(prefix));
                    lock_renderer(renderer).render_prompt_block();
                }
                continue;
            }
        }

        // Task-level lifecycle (chela#280): one TaskStart/TaskEnd pair per user
        // prompt, nested inside the single ProcessStart/ProcessEnd pair.
        let task_number = runtime.current_task_number();
        let task_start = std::time::Instant::now();
        let (task_prompt, task_prompt_truncated) = truncate_prompt(&prompt, log_prompts);

        // chela#827 PR-A (AC-A1): re-arm the token before every turn, mirroring
        // session mode's begin_turn; mark the turn running so a SIGINT cancels
        // it instead of just hinting (interactive_signals::plain_signal_loop).
        interrupt_token.reset();
        let turn_guard = interactive_signals::TurnGuard::begin(&turn_running);
        // chela#876 PR-A: no kernel echo while the turn runs — typed or
        // pasted lines surface as `chela: queued` acks instead of raw bytes
        // interleaved with the turn's output.
        // A new turn supersedes the last billing-blocked prompt.
        credits_retry_prompt = None;
        let busy_echo = plain_input::BusyEcho::begin();
        // chela#836: known race, shared with Ctrl-C and deliberately not
        // "fixed" — any STOP read by the reader thread before
        // `TurnGuard::begin` above sees `turn_running == false` and prints
        // the idle hint instead of cancelling. The window is not just the
        // gap between `reset()` above and `begin`: it covers every moment
        // the preceding line is still queued in the channel or being
        // dispatched (classify_line, /status, /skills). That is exactly
        // today's Ctrl-C behaviour (the plan documents it; do not close the
        // window).
        // chela#827 PR-A review (round 4, security-reviewer): a death during
        // the blocking stdin read, or any point up to here (classify_line,
        // /status, /skills), would otherwise have its PlainSignalGuard::drop
        // cancel wiped out by the reset() above, with no live collector left
        // to catch the next one. Re-check right after re-arming instead of
        // before it — this is the single point every LineAction::Send
        // reaches before a turn runs; every other LineAction continues back
        // to the loop-top check (line ~4324).
        //
        // chela#827 PR-A review (round 5, code-reviewer): the Event::TaskStart
        // emit below moved to AFTER this check (round 4 emitted it
        // unconditionally before the check, so the dead-collector break
        // emitted a TaskStart with no matching TaskEnd). TaskStart now fires
        // only once a turn is actually going to run.
        if signal_thread.is_dead() {
            drop(busy_echo);
            drop(turn_guard);
            on_signal_thread_dead(&text_renderer);
            end_reason = Some(EndReason::SignalThreadDead);
            final_code = ExitCode::Internal;
            break;
        }
        emitter.emit_lossy(&Event::TaskStart {
            task_number,
            prompt: task_prompt,
            prompt_truncated: task_prompt_truncated,
            model: Some(model_for_pricing.clone()),
        });
        // chela#839: steers are accepted until the post-turn close.
        steering_inbox.open();
        // chela#876 review R2: a multi-line paste is a prompt — never a
        // skill invocation (a pasted doc starting with "/" must reach the
        // model, not be loaded as skill instructions).
        let outcome = if let Some(name) = trimmed
            .strip_prefix('/')
            .filter(|_| !trimmed.contains('\n'))
        {
            let (skill_name, skill_args) = match name.split_once(' ') {
                Some((n, a)) => (n, a.trim()),
                None => (name, ""),
            };
            if let Some(path) = skill_files.get(skill_name) {
                match std::fs::read_to_string(path) {
                    Ok(mut content) => {
                        if let Some(ref renderer) = text_renderer {
                            lock_renderer(renderer).render_skill_loaded(skill_name);
                        }
                        if !is_agent_model {
                            content.push_str(
                                "\n\n[Tool compatibility] Available tools: \
                                 `bash` (shell), `read_file` (read), `edit_file` \
                                 (replace text in an existing file), `write_file` \
                                 (create or overwrite a file in the workspace), \
                                 `grep_search` (regex search), `glob_search` (find files \
                                 by glob), `http_fetch` (minimal HTTP GET), `done` \
                                 (end turn).",
                            );
                        }
                        let skill_context = format!(
                            "The operator loaded skill `/{skill_name}`. \
                             Follow these instructions:\n\n{content}"
                        );
                        let user_msg = if skill_args.is_empty() {
                            "ARGUMENTS: (none)".to_string()
                        } else {
                            format!("ARGUMENTS:\n{skill_args}")
                        };
                        let panic_cb = make_panic_delegation_callback(&runtime);
                        run_turn_catching_panic(
                            &emitter,
                            task_number,
                            tasks_completed,
                            &usage_ledger,
                            &task_start,
                            &process_start,
                            panic_cb,
                            || {
                                // chela#366: guard inside the closure — Drop joins
                                // the heartbeat thread before any panic-path close
                                // events land (see the one-shot site for rationale).
                                let _heartbeat = if text_renderer.is_none() {
                                    Some(emitter.start_heartbeat(context_gauge.clone()))
                                } else {
                                    None
                                };
                                runtime.run_turn_with_skill(&user_msg, &skill_context)
                            },
                        )
                    }
                    Err(e) => {
                        // chela#839 (review R1): no turn ran — close the inbox
                        // before leaving this iteration, or idle /steer would
                        // be accepted while nothing can deliver it. Leftover
                        // runs as the next prompt (B3), never lost.
                        let leftover = steering_inbox.close();
                        if !leftover.is_empty() {
                            if steering_ack {
                                interactive_signals::elog!(
                                    "chela: steering arrived after the last step; running it as the next prompt"
                                );
                            }
                            pending_prompt = Some(leftover.join("\n\n"));
                        }
                        if let Some(ref renderer) = text_renderer {
                            lock_renderer(renderer).render_error(
                                "skill",
                                &format!("could not read /{skill_name}: {e}"),
                                false,
                            );
                        }
                        // chela#827 PR-A review (round 3): `turn_guard`'s
                        // drop clears `turn_running` here — this early
                        // `continue` used to skip a manual store(false),
                        // leaving it stuck true (round-1 review); the RAII
                        // guard makes that class of bug structural.
                        //
                        // chela#827 PR-A review (round 6, code-reviewer):
                        // no turn ever ran (the failure is before
                        // run_turn_with_skill), so there's no TurnEnd to
                        // pair — just close the TaskStart emitted above and
                        // archive the task so the next prompt's TaskStart
                        // gets a fresh task_number instead of reusing this
                        // one (archive_completed_task falls back to the
                        // same bookmark current_task_number() just read
                        // when no run_turn* call ever created one).
                        //
                        // chela#827 PR-A review (round 4): mirror the
                        // AuthExpired site (chela#347 AC3) — send any
                        // pending delegation callback BEFORE
                        // archive_completed_task takes delegation_info
                        // (code-reviewer/silent-failure-hunter Important,
                        // reopens chela#346), and check delivery_failed()
                        // right after the TaskEnd emit like every other
                        // TaskEnd site in this loop (code-reviewer
                        // Important) — a broken stdout pipe is
                        // infrastructure-fatal and does not heal on a task
                        // boundary.
                        let text_failed = text_renderer
                            .as_ref()
                            .is_some_and(|r| lock_renderer(r).delivery_failed());
                        let (task_usage, task_cost) = usage_ledger.end_task();
                        emitter.emit_lossy(&Event::TaskEnd {
                            task_number,
                            turns: 0,
                            cost_usd: task_cost,
                            duration_secs: task_start.elapsed().as_secs_f64(),
                            exit_reason: Some("skill_read_failed".to_string()),
                            usage: task_usage,
                        });
                        tasks_completed += 1;
                        send_pending_delegation_callback(
                            &mut runtime,
                            &Err(chela_kernel::RuntimeError::of_known_kind(
                                format!("could not read /{skill_name}: {e}"),
                                "skill_read_failed",
                            )),
                        );
                        runtime.archive_completed_task(TaskOutcome::Failed);
                        if emitter.delivery_failed() || text_failed {
                            final_code = ExitCode::Internal;
                            break;
                        }
                        continue;
                    }
                }
            } else {
                let panic_cb = make_panic_delegation_callback(&runtime);
                run_turn_catching_panic(
                    &emitter,
                    task_number,
                    tasks_completed,
                    &usage_ledger,
                    &task_start,
                    &process_start,
                    panic_cb,
                    || {
                        // chela#366: guard inside the closure — Drop joins the
                        // heartbeat thread before any panic-path close events
                        // land (see the one-shot site for rationale).
                        let _heartbeat = if text_renderer.is_none() {
                            Some(emitter.start_heartbeat(context_gauge.clone()))
                        } else {
                            None
                        };
                        runtime.run_turn(&prompt)
                    },
                )
            }
        } else {
            let panic_cb = make_panic_delegation_callback(&runtime);
            run_turn_catching_panic(
                &emitter,
                task_number,
                tasks_completed,
                &usage_ledger,
                &task_start,
                &process_start,
                panic_cb,
                || {
                    // chela#366: guard inside the closure — Drop joins the
                    // heartbeat thread before any panic-path close events
                    // land (see the one-shot site for rationale).
                    let _heartbeat = if text_renderer.is_none() {
                        Some(emitter.start_heartbeat(context_gauge.clone()))
                    } else {
                        None
                    };
                    runtime.run_turn(&prompt)
                },
            )
        };
        // chela#827 PR-A: the turn is done — drop now, not at loop-body end,
        // so an idle SIGINT during the bookkeeping below is treated as idle
        // again, not routed as a turn-cancel.
        drop(busy_echo);
        drop(turn_guard);
        // chela#839: refuse further offers atomically. On Interrupted the
        // leftover is dropped with an always-on warning (B4); anything else
        // runs as the next prompt ahead of queued lines (B3) — never lost.
        let leftover = steering_inbox.close();
        if !leftover.is_empty() {
            if matches!(&outcome, Ok(summary) if summary.ended == TurnEnd::Interrupted) {
                interactive_signals::elog!(
                    "chela: steering dropped: turn was stopped ({})",
                    leftover.len()
                );
            } else {
                if steering_ack {
                    interactive_signals::elog!(
                        "chela: steering arrived after the last step; running it as the next prompt"
                    );
                }
                pending_prompt = Some(leftover.join("\n\n"));
            }
        }

        match outcome {
            Ok(summary) => {
                auth_unresolved = false;
                // chela#758: this turn's own spend — summary.usage is session-cumulative.
                let (turn_usage, cost) = usage_ledger.end_turn();
                let stop_reason = stop_reason_for(&summary);
                log_cache_hit_rate(&summary.usage, &model_for_pricing);
                if let Some(ref renderer) = text_renderer {
                    lock_renderer(renderer).render_turn_end(
                        stop_reason,
                        cost,
                        turn_usage.as_ref(),
                        summary.context_exhausted,
                        summary.iterations,
                    );
                }
                emitter.emit_lossy(&Event::TurnEnd {
                    stop_reason: stop_reason.to_string(),
                    cost_usd: cost,
                    context_exhausted: summary.context_exhausted,
                    usage: turn_usage,
                });
                // Task boundary (chela#280): a task ENDS when the turn ends without
                // AssistantStopped (Done/DoneFailed/ContextExhausted), or (chela#624) when
                // a delegation's callback already went out — harness-observable; archived
                // as Replied, not Done, while its work ACs are unverified. delegation_info
                // is required: /retry restores a passed callback without the delegation.
                let state = runtime.task_state();
                let callback_sent = summary.ended == TurnEnd::AssistantStopped
                    && runtime.delegation_info().is_some()
                    && state.is_some_and(TaskState::callback_passed);
                let unverified = callback_sent && !state.is_some_and(TaskState::work_acs_passed);
                let task_done =
                    !matches!(summary.ended, TurnEnd::AssistantStopped) || callback_sent;
                let text_failed = text_renderer
                    .as_ref()
                    .is_some_and(|r| lock_renderer(r).delivery_failed());
                if emitter.delivery_failed() || text_failed {
                    // Delivery failure is infrastructure-fatal — a broken stdout pipe
                    // does not heal on a task boundary.
                    let (task_usage, task_cost) = usage_ledger.end_task();
                    emitter.emit_lossy(&Event::TaskEnd {
                        task_number,
                        turns: 1,
                        cost_usd: task_cost,
                        duration_secs: task_start.elapsed().as_secs_f64(),
                        exit_reason: Some("delivery_failed".to_string()),
                        usage: task_usage,
                    });
                    tasks_completed += u32::from(task_done);
                    final_code = ExitCode::Internal;
                    render_end(&text_renderer);
                    break;
                }
                if task_done {
                    // Task completed (Done/DoneFailed/ContextExhausted, or a delegation
                    // whose callback went out) — close the lifecycle pair (chela#280).
                    let reason = if callback_sent {
                        "delegation_callback_sent"
                    } else {
                        stop_reason
                    };
                    let (task_usage, task_cost) = usage_ledger.end_task();
                    emitter.emit_lossy(&Event::TaskEnd {
                        task_number,
                        turns: 1,
                        cost_usd: task_cost,
                        duration_secs: task_start.elapsed().as_secs_f64(),
                        exit_reason: Some(reason.to_string()),
                        usage: task_usage,
                    });
                    tasks_completed += 1;
                    // chela#347 (AC3): task boundary in interactive mode —
                    // send any pending delegation callback BEFORE archive takes
                    // task_state/delegation_info.
                    let outcome_for_archive = if unverified {
                        TaskOutcome::Replied
                    } else {
                        task_outcome_for(summary.ended)
                    };
                    send_pending_delegation_callback(&mut runtime, &Ok(summary));
                    runtime.archive_completed_task(outcome_for_archive);
                    if let Some(ref renderer) = text_renderer {
                        let completed = runtime
                            .completed_tasks()
                            .last()
                            .expect("just archived task");
                        lock_renderer(renderer).render_task_separator(
                            completed.task_number,
                            completed.turns,
                            &task_cost_label(task_cost, task_usage.as_ref()),
                            completed.outcome.as_str(),
                        );
                    }
                    let text_failed = text_renderer
                        .as_ref()
                        .is_some_and(|r| lock_renderer(r).delivery_failed());
                    if emitter.delivery_failed() || text_failed {
                        final_code = ExitCode::Internal;
                        break;
                    }
                }
                // AssistantStopped: continue the loop with the same conversation.
            }
            Err(error) => {
                let (code, error_code) = exit_outcome_for_turn_error(&error);
                // chela#378: a TRANSIENT error is not a task boundary. The
                // wire failed mid-turn; run_turn already rolled its partial
                // messages back, and the conversation — turns 1..N-1 — is
                // still valid. Show the error, keep the session, let the user
                // retry with full context. Checked BEFORE the TaskEnd pair:
                // no TaskEnd, no session summary, no reset, no delegation
                // callback (the task is still live), and not counted as a
                // completed task.
                if error.is_transient() {
                    // NOT fail_aware: that helper's Error event carries
                    // `fatal: true`, which was accurate when every turn error
                    // ended the session — a transient one continues it, and a
                    // stream-json consumer reading `fatal: true` would treat
                    // a recoverable blip as process-terminal. Non-fatal Error
                    // events already have precedent (mcp_init_failed,
                    // policy_waived). The TurnEnd keeps the lifecycle pair
                    // closed (chela#280) with the same stop_reason every
                    // turn error uses.
                    if output_format == OutputFormat::Text {
                        if let Some(renderer) = text_renderer.as_ref() {
                            lock_renderer(renderer).render_error(
                                "turn_error",
                                &format!(
                                    "{error} (retryable — your context is preserved; \
                                     re-send your message to try again)"
                                ),
                                true,
                            );
                        }
                    }
                    emitter.emit_lossy(&Event::Error {
                        code: "turn_error".to_string(),
                        fatal: false,
                        message: format!(
                            "{error} (retryable — your context is preserved; \
                             re-send your message to try again)"
                        ),
                    });
                    let (turn_usage, cost) = usage_ledger.end_turn();
                    add_error_turn_cost(&text_renderer, cost, turn_usage.as_ref());
                    emitter.emit_lossy(&Event::TurnEnd {
                        stop_reason: "error".to_string(),
                        cost_usd: cost,
                        context_exhausted: false,
                        usage: turn_usage,
                    });
                    // Delivery failure is infrastructure-fatal on this path
                    // too — a broken pipe does not heal because the turn was
                    // retriable.
                    let text_failed = text_renderer
                        .as_ref()
                        .is_some_and(|r| lock_renderer(r).delivery_failed());
                    if emitter.delivery_failed() || text_failed {
                        final_code = ExitCode::Internal;
                        render_end(&text_renderer);
                        break;
                    }
                    continue;
                }
                // chela#627 (was chela#518's all-exhausted path): auth still
                // failing after the same-model 30/60/120s backoff. The turn
                // failed but the SESSION is fine — return to the prompt so the
                // operator can `/model <name>` switch and `/retry` with full
                // context; nothing switches automatically. Gated on `code`, so
                // policy-first precedence lives in exit_outcome_for_turn_error.
                if code == ExitCode::ProviderAuth {
                    auth_unresolved = true;
                    let hint = format!(
                        "{error} — authentication failed on {model_for_pricing} after retries. \
                         Use /model <name> to switch, then /retry (or re-send). Your context \
                         is preserved. If the credential expired, run `chela login` in \
                         another terminal."
                    );
                    if output_format == OutputFormat::Text {
                        if let Some(renderer) = text_renderer.as_ref() {
                            lock_renderer(renderer).render_error("turn_error", &hint, true);
                        }
                    }
                    emitter.emit_lossy(&Event::Error {
                        code: error_code.to_string(),
                        fatal: false,
                        message: hint,
                    });
                    // TurnEnd closes the turn pair the kernel already opened
                    // with on_turn_start (chela#280) — same shape as the
                    // transient branch above.
                    let (turn_usage, cost) = usage_ledger.end_turn();
                    add_error_turn_cost(&text_renderer, cost, turn_usage.as_ref());
                    emitter.emit_lossy(&Event::TurnEnd {
                        stop_reason: "error".to_string(),
                        cost_usd: cost,
                        context_exhausted: false,
                        usage: turn_usage,
                    });
                    // Close the lifecycle pair and archive so /retry finds
                    // the task state (select_retry_task accepts AuthExpired).
                    let (task_usage, task_cost) = usage_ledger.end_task();
                    emitter.emit_lossy(&Event::TaskEnd {
                        task_number,
                        turns: 0,
                        cost_usd: task_cost,
                        duration_secs: task_start.elapsed().as_secs_f64(),
                        exit_reason: Some(error_code.to_string()),
                        usage: task_usage,
                    });
                    tasks_completed += 1;
                    send_pending_delegation_callback(&mut runtime, &Err(error));
                    runtime.archive_completed_task(TaskOutcome::AuthExpired);
                    if let Some(ref renderer) = text_renderer {
                        let completed = runtime
                            .completed_tasks()
                            .last()
                            .expect("just archived task");
                        lock_renderer(renderer).render_task_separator(
                            completed.task_number,
                            completed.turns,
                            &task_cost_label(task_cost, task_usage.as_ref()),
                            completed.outcome.as_str(),
                        );
                    }
                    let text_failed = text_renderer
                        .as_ref()
                        .is_some_and(|r| lock_renderer(r).delivery_failed());
                    if emitter.delivery_failed() || text_failed {
                        final_code = ExitCode::Internal;
                        render_end(&text_renderer);
                        break;
                    }
                    continue;
                }
                if error.is_credits_exhausted() && runtime.task_state().is_none() {
                    // Billing rejected the turn before it saved any task state.
                    credits_retry_prompt = Some(prompt);
                }
                let error_message = interactive_error_advice(code, &error);
                // The task ended — with an error. Its billed responses still count:
                // the error turn_end carries them, then the pair closes before any
                // break/continue decision (chela#280).
                let turn_spend = usage_ledger.end_turn();
                add_error_turn_cost(&text_renderer, turn_spend.1, turn_spend.0.as_ref());
                let outcome = if error.is_credits_exhausted() {
                    report_interactive_billing_error(
                        &emitter,
                        text_renderer.as_ref(),
                        &error_message,
                    );
                    emit_failed_turn_end(&emitter, turn_spend);
                    code
                } else {
                    fail_aware(
                        &emitter,
                        text_renderer.as_ref(),
                        output_format,
                        code,
                        error_code,
                        &error_message,
                        turn_spend,
                    )
                };
                let (task_usage, task_cost) = usage_ledger.end_task();
                emitter.emit_lossy(&Event::TaskEnd {
                    task_number,
                    turns: 0,
                    cost_usd: task_cost,
                    duration_secs: task_start.elapsed().as_secs_f64(),
                    exit_reason: Some(error_code.to_string()),
                    usage: task_usage,
                });
                // Delivery outranks reported outcome (same precedence as
                // run_one_shot and fail_aware's own Internal demotion).
                let text_failed = text_renderer
                    .as_ref()
                    .is_some_and(|r| lock_renderer(r).delivery_failed());
                if emitter.delivery_failed() || text_failed {
                    final_code = ExitCode::Internal;
                    render_end(&text_renderer);
                    break;
                }
                // Map error to task outcome for archival.
                let error_outcome = match code {
                    ExitCode::PolicyBlock => TaskOutcome::PolicyDenied,
                    // chela#512: same archival outcome a `TurnEnd::ContextExhausted`
                    // gets — the context is gone, not the task's logic.
                    ExitCode::ContextExhausted => TaskOutcome::Exhausted,
                    _ => TaskOutcome::Failed,
                };
                tasks_completed += 1;
                // chela#382 L2: archive the failed task (callback before archive
                // takes task_state/delegation_info — same ordering as success path).
                send_pending_delegation_callback(&mut runtime, &Err(error));
                runtime.archive_completed_task(error_outcome);
                if let Some(ref renderer) = text_renderer {
                    let completed = runtime
                        .completed_tasks()
                        .last()
                        .expect("just archived task");
                    lock_renderer(renderer).render_task_separator(
                        completed.task_number,
                        completed.turns,
                        &task_cost_label(task_cost, task_usage.as_ref()),
                        completed.outcome.as_str(),
                    );
                }
                if code == ExitCode::PolicyBlock {
                    final_code = outcome;
                    render_end(&text_renderer);
                    break;
                }
                // Other errors: continue with conversation preserved.
                let text_failed = text_renderer
                    .as_ref()
                    .is_some_and(|r| lock_renderer(r).delivery_failed());
                if emitter.delivery_failed() || text_failed {
                    final_code = ExitCode::Internal;
                    break;
                }
            }
        }
    }
    // chela#839 (review R1): a steer queued as the next prompt (B3) cannot
    // run once the loop is exiting — say so instead of vanishing.
    if pending_prompt.is_some() {
        interactive_signals::elog!("chela: steering dropped: chela is exiting");
    }
    // chela#347 (AC3): interactive process exit (EOF, /exit, /quit, delivery
    // failure, auth/policy break). A delegation whose task never reached a
    // boundary above (e.g. the user quits mid-task) still owes its caller a
    // terminal signal. After the last completed task the runtime was reset,
    // so this fires only when a delegation task is STILL live — exactly the
    // lost-callback case (review R1).
    send_pending_delegation_callback(
        &mut runtime,
        &Err(chela_kernel::RuntimeError::new("session ended")),
    );
    if auth_unresolved && final_code == ExitCode::Clean {
        final_code = ExitCode::ProviderAuth;
    }
    // Process-level close: exactly one ProcessEnd per process, on every exit
    // path (loop breaks land here) — chela#280.
    let (process_usage, total_cost_usd) = usage_ledger.process();
    emitter.emit_lossy(&Event::ProcessEnd {
        tasks_completed,
        total_cost_usd,
        duration_secs: process_start.elapsed().as_secs_f64(),
        exit_code: final_code.code(),
        reason: end_reason,
        usage: process_usage,
    });
    if emitter.delivery_failed() {
        ExitCode::Internal
    } else {
        final_code
    }
}

#[derive(Debug, PartialEq)]
enum LineAction {
    Skip,
    Quit,
    Retry,
    /// chela#518: `/model` (None → show chain) or `/model <name>|--list`.
    Model(Option<String>),
    /// chela#844 W3-2: `/compact` (None → bare) or `/compact <instructions>`.
    Compact(Option<String>),
    Send(String),
}

/// Outcomes `/retry` resumes: every unfinished one — Failed, Exhausted, AuthExpired
/// (chela#627) and Replied (chela#624) — never Done or PolicyDenied (terminal).
fn is_retryable_outcome(outcome: TaskOutcome) -> bool {
    !matches!(outcome, TaskOutcome::Done | TaskOutcome::PolicyDenied)
}

/// chela#555: pick the completed task `/retry` should resume. The LAST
/// retryable task WITH saved state, scanning backwards — 0-turn husks (state
/// `None` because `set_task_goal` never ran) and later non-failures alike are
/// skipped, so the recovery flow in the auth-failure hint actually works.
fn select_retry_task(
    completed: &[chela_kernel::conversation::CompletedTask],
) -> Option<(TaskOutcome, Option<TaskState>)> {
    completed
        .iter()
        .rev()
        .filter(|t| is_retryable_outcome(t.outcome))
        .find(|t| t.task_state.is_some())
        .map(|t| (t.outcome, t.task_state.clone()))
}

/// chela#844 W3-2: one always-on stderr line per `/compact` outcome — the
/// stream-json `compact` event already carries the numbers; this is the
/// operator's terminal line, and in text mode the only surface. B3, B6 and
/// B10's exact phrasings live here.
fn report_manual_compact(report: &chela_kernel::conversation::ManualCompactReport) {
    use chela_kernel::compact::CompactionOutcome;
    // chela#844 W3-3: a PreCompact hook already printed its own reason
    // (`[chela] PreCompact blocked: {reason}`) at the point of decision —
    // and, chela#936, the `compact_blocked` notice put it in the text pane
    // through `TextObserver` — nothing else in this report is meaningful to
    // print. A fail-open hook
    // failure is NOT this case: compaction still ran, so the report below
    // still applies.
    if matches!(
        report.pre_compact_outcome,
        PreCompactOutcome::Blocked { .. }
    ) {
        return;
    }
    if report.interrupted {
        eprintln!("[chela] /compact: interrupted — history untouched, back at the prompt");
        return;
    }
    match report.outcome {
        CompactionOutcome::NothingToSummarise => {
            // Round 1 branched on the token delta; round 2 review (I1) replaced
            // it with the structural fact from `compact_session`: the fallback
            // adds a `FALLBACK_NOTICE` head while possibly dropping and
            // truncating nothing, so a REWRITE can leave the estimate unmoved or
            // HIGHER — the delta test reported "nothing to compact yet" for a
            // session that was rewritten. `rewrote_session` is the arm; the
            // true no-op (B3) keeps the old line.
            if report.rewrote_session {
                eprintln!(
                    "[chela] /compact: nothing summarisable — compacted {} -> {} est. \
                     tokens by fallback",
                    report.tokens_before, report.tokens_after
                );
            } else {
                eprintln!("[chela] /compact: nothing to compact yet");
            }
        }
        _ => {
            eprintln!(
                "[chela] /compact: {} — {} -> {} est. tokens",
                report.outcome.label(),
                report.tokens_before,
                report.tokens_after
            );
        }
    }
    if report.exhausted {
        eprintln!("[chela] /compact: still over target after compaction");
    }
}

fn classify_line(raw: &str) -> LineAction {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        LineAction::Skip
    } else if trimmed.contains('\n') {
        // chela#876 review R2: a multi-line paste is ALWAYS a prompt —
        // never a slash command (a pasted doc starting `/model `/`/compact `
        // must reach the model as the one prompt it is, not be consumed as
        // command arguments).
        LineAction::Send(trimmed.to_string())
    } else if trimmed == "/exit" || trimmed == "/quit" {
        LineAction::Quit
    } else if trimmed == "/retry" {
        LineAction::Retry
    } else if trimmed == "/model" {
        LineAction::Model(None)
    } else if let Some(arg) = trimmed.strip_prefix("/model ") {
        LineAction::Model(Some(arg.trim().to_string()))
    } else if trimmed == "/compact" {
        // chela#844 W3-2: the bare command carries no instructions.
        LineAction::Compact(None)
    } else if let Some(arg) = trimmed.strip_prefix("/compact ") {
        // B8: a whitespace-only suffix is a bare /compact; B7: every near-miss
        // (`/compacting`, `/compactx`, mid-sentence) falls through to Send.
        let arg = arg.trim();
        LineAction::Compact((!arg.is_empty()).then(|| arg.to_string()))
    } else {
        LineAction::Send(trimmed.to_string())
    }
}

/// chela#538: best-effort local auth health for one (provider, model),
/// from on-disk credential stores only — NEVER a network call. `None` when
/// the provider's credential shape cannot be judged locally (degrade to
/// omitting the tag rather than guessing).
fn model_auth_status(provider: &str, _model: &str) -> Option<bool> {
    if provider.eq_ignore_ascii_case("codex") {
        let auth = chela_providers::codex_auth_store::load_for_profile("default").ok()??;
        return Some(!auth.is_expired(30));
    }
    if provider.eq_ignore_ascii_case("grok") || provider.eq_ignore_ascii_case("xai-grok") {
        let auth = chela_providers::codex_auth_store::load_in(
            chela_providers::codex_auth_store::AuthStore::Grok,
            "default",
        )
        .ok()??;
        return Some(!auth.is_expired(30));
    }
    if provider.eq_ignore_ascii_case("anthropic") {
        // Review S2: the plain loader eprintln!s a store notice (oauth.rs
        // #38 fallback reporting) — wrong noise for a display path. The
        // _with_source variant is the quiet reader.
        let (set, _source) =
            chela_providers::oauth::load_oauth_credentials_with_source().ok()??;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        return Some(set.expires_at.is_none_or(|at| at > now));
    }
    if provider.eq_ignore_ascii_case("zai") {
        // Review I-2/Q3 (round 1): presence of the KEY is the only honest
        // local signal — GLM_BASE_URL is routing, not a credential, and
        // resolve_startup_auth() resolving to AuthSource::None still counted
        // as ok through .is_ok(). Key-present-but-invalid still reports [ok]
        // (accepted S1: validity is unknowable without a network call, and
        // this arm never claims [expired] wrongly).
        return std::env::var("GLM_API_KEY").is_ok().then_some(true);
    }
    None
}

/// chela#545: the `/model` (no-arg) body — `Current:` plus the candidate list — shared by
/// the REPL command and `--self-test`. `renderer` colors the chain; `None` is plain text.
/// chela#627: the CLI always wraps, so the list is never empty there (tests: `Current:` only).
/// `fallback_model` shows only with no active model; `--self-test` passes `""` to fail that.
fn model_summary_lines(
    client: &dyn ApiClient,
    fallback_model: &str,
    renderer: Option<&TextRenderer>,
) -> Vec<String> {
    let models = client.available_models();
    let current = client.active_model().unwrap_or(fallback_model);
    if models.is_empty() {
        return vec![format!("Current: {current}")];
    }
    // chela#538: compact chain — strip the redundant provider/ prefix (the group is
    // visible in --list); keep [active] on the current one.
    let chain = models
        .iter()
        .map(|(_provider, model, active)| match renderer {
            Some(r) => r.fmt_model_chain_entry(model, *active),
            None => format!("{model}{}", if *active { " [active]" } else { "" }),
        })
        .collect::<Vec<_>>()
        .join(&renderer.map_or_else(|| " → ".into(), TextRenderer::fmt_chain_separator));
    vec![format!("Current: {current}"), format!("Models:  {chain}")]
}

/// chela#748: the exact closure `handle_model_command` passes into
/// `apply_model_switch` — pulled out so it is unit-testable on its own.
/// `apply_model_switch`'s own tests only ever drive a scripted closure, so
/// this real `/model` build closure (which delegates to `build_bare_client`,
/// the builder both `/model` and `--fallback` share) had no coverage at all;
/// see `model_switch_build_closure_carries_extra_tools` below.
/// chela#748/#825: the glue `/model` runs before switching — reads the active
/// client's `extra_tools` and pairs it with the redactor into the build
/// closure. Extracted from `handle_model_command` (pr-test-analyzer) so a
/// test can drive the same read-and-pair the switch path executes, instead
/// of hand-replicating it.
fn model_switch_inputs<'a>(
    client: &dyn chela_kernel::ApiClient,
    config: &'a ChelaConfig,
    allowed: &'a BTreeSet<String>,
    use_subscription_auth: bool,
    secret_redactor: &'a chela_context::redactor::SecretRedactor,
) -> impl FnMut(&str) -> Result<Box<dyn chela_kernel::ApiClient>, String> + 'a {
    let extra_tools = client.extra_tools().to_vec();
    model_switch_build_closure(
        config,
        allowed,
        use_subscription_auth,
        extra_tools,
        secret_redactor,
    )
}

fn model_switch_build_closure<'a>(
    config: &'a ChelaConfig,
    allowed: &'a BTreeSet<String>,
    use_subscription_auth: bool,
    extra_tools: Vec<chela_rpc::McpToolDef>,
    secret_redactor: &'a chela_context::redactor::SecretRedactor,
) -> impl FnMut(&str) -> Result<Box<dyn chela_kernel::ApiClient>, String> + 'a {
    move |model: &str| {
        chela_tools::fallback_client::build_bare_client(
            model,
            config,
            allowed,
            use_subscription_auth,
            &extra_tools,
            secret_redactor,
        )
    }
}

/// chela#518 Phase 1/3: the `/model` REPL command — chela#627: the ONLY way the
/// active model changes. `None` shows the current model and candidate list;
/// `Some("--list")` lists every candidate grouped by provider; `Some(name)`
/// normalizes the name, switches to it when it is already a candidate, or
/// builds a new client for it (the same auth resolution `--fallback` uses),
/// appends it, and switches. A switch never resets the conversation — messages
/// are model-agnostic, so the next turn continues with full context.
///
/// Status output goes to stderr: in stream-json mode the renderer is absent
/// and stdout must stay pure NDJSON.
#[allow(clippy::too_many_arguments)]
fn handle_model_command(
    arg: Option<String>,
    runtime: &mut ConversationRuntime<Box<dyn chela_kernel::ApiClient>, ChelaToolExecutor>,
    model_for_pricing: &mut String,
    text_renderer: &Option<Arc<Mutex<TextRenderer>>>,
    emitter: &StreamEmitter,
    config: &ChelaConfig,
    allowed: &BTreeSet<String>,
    use_subscription_auth: bool,
    secret_redactor: &chela_context::redactor::SecretRedactor,
    registry: Option<&Registry>,
) {
    let out = |msg: &str| {
        if let Some(ref renderer) = text_renderer {
            lock_renderer(renderer).write_line(msg);
        } else {
            println!("{msg}");
        }
    };
    // chela#547: non-task /model output goes through render_info_block —
    // unified title/line styling and the chela#543 prompt auto re-arm.
    // (In stream-json mode the renderer is absent: plain println fallback.)
    let info = |title: &str, lines: &[&str]| {
        if let Some(ref renderer) = text_renderer {
            lock_renderer(renderer).render_info_block(title, lines);
        } else {
            println!("{title}");
            for line in lines {
                println!("{line}");
            }
        }
    };

    let Some(arg) = arg else {
        let guard = text_renderer.as_ref().map(|r| lock_renderer(r));
        let lines = model_summary_lines(
            &*runtime.api_client_mut(),
            model_for_pricing,
            guard.as_deref(),
        );
        // `guard` is a named MutexGuard — release before info() re-locks the renderer.
        drop(guard);
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        info("Model", &refs);
        return;
    };
    if arg == "--list" {
        let mut models = runtime.api_client_mut().available_models();
        models.sort_by(|a, b| a.0.cmp(&b.0));
        // chela#538: auth status per model, from the on-disk credential
        // stores only — no network call. Providers whose tokens live in
        // env vars (zai GLM: plain API key) report [ok]; codex profiles
        // check expires_at; anthropic OAuth checks the saved token set.
        // Entries are colorized via the renderer when present (#530 style);
        // the plain-text fallback keeps stream-json mode unchanged.
        let mut lines: Vec<String> =
            vec!["Models (grouped by provider, [active] = current):".to_string()];
        // Review S4 (round 1): one guard for the whole loop — per-row
        // lock/unlock was style noise (no deadlock, but the file's pattern
        // is one guard per scope).
        let mut guard = text_renderer.as_ref().map(|r| lock_renderer(r));
        let mut provider = String::new();
        for (p, model, is_active) in &models {
            let auth = model_auth_status(p, model);
            if *p != provider {
                provider = p.clone();
                let header = match &mut guard {
                    Some(r) => r.fmt_provider_header(p),
                    None => format!("{provider}:"),
                };
                lines.push(header);
            }
            let entry = match &mut guard {
                Some(r) => r.fmt_model_list_line(model, *is_active, auth),
                None => {
                    let marker = if *is_active { " [active]" } else { "" };
                    let auth_tag = match auth {
                        Some(true) => " [ok]",
                        Some(false) => " [expired]",
                        None => "",
                    };
                    format!("  {model}{marker}{auth_tag}")
                }
            };
            lines.push(entry);
        }
        lines.push("Switch with /model <name> — any known model name is accepted.".to_string());
        if let Some(registry) = registry {
            lines.push("aliases:".into());
            for (name, alias) in &registry.aliases {
                lines.push(format!(
                    "  {name} → {}{}",
                    alias.model,
                    if alias.paid { " [paid]" } else { "" }
                ));
            }
        }
        // Review C2 (round 2): `guard` is a named MutexGuard (Drop at end of
        // block, NLL does not apply) — it MUST be released before info()
        // re-locks the same non-reentrant Mutex.
        drop(guard);
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        info("Model", &refs);
        return;
    }
    if arg.is_empty() || arg.starts_with('-') {
        out(&format!(
            "[model] unknown option `{arg}` — use /model, /model --list, or /model <name>"
        ));
        return;
    }
    let normalized = chela_providers::fallback::normalize_model_name(
        &registry.map_or(arg.clone(), |r| r.resolve(&arg)),
    );
    // The startup parser hard-rejects agent/ models for --fallback (they are
    // subprocess clients outside this switching surface) — the runtime command
    // enforces the same guard so both entry points agree. chela#639 review: this
    // checked only chela/, so `/model agent/x` built an unbridged, policy-free
    // Claude Code client; build_bare_client now refuses both prefixes as well.
    if normalized.starts_with(chela_providers::AGENT_MODEL_PREFIX)
        || normalized.starts_with(chela_providers::CHELA_MODEL_PREFIX)
    {
        out(&format!(
            "[model] agent/ models cannot be switched to at runtime — restart with \
             --model {normalized}"
        ));
        return;
    }
    let from = runtime
        .api_client_mut()
        .active_model()
        .map(str::to_string)
        .unwrap_or_else(|| model_for_pricing.clone());
    if from == normalized {
        out(&format!("[model] {normalized} is already active"));
        return;
    }
    let in_chain = runtime.api_client_mut().find_model(&normalized).is_some();
    // chela#748: a candidate built for /model must carry the active client's
    // extra_tools (the `skill` tool, MCP server tools) — otherwise they
    // silently vanish on switch. Read + pairing live in
    // `model_switch_inputs` so a test can drive the same glue /model runs.
    let mut build = model_switch_inputs(
        runtime.api_client_mut().as_mut(),
        config,
        allowed,
        use_subscription_auth,
        secret_redactor,
    );
    match apply_model_switch(
        runtime.api_client_mut().as_mut(),
        &from,
        &normalized,
        &mut build,
    ) {
        Ok(to) => {
            *model_for_pricing = to.clone();
            if let Some(ref renderer) = text_renderer {
                lock_renderer(renderer).set_model_name(&to);
            }
            emitter.emit_lossy(&Event::ModelSwitch {
                from: from.clone(),
                to: to.clone(),
            });
            // chela#538: cyan banner via the renderer when present; plain
            // text keeps stream-json / no-color modes unchanged.
            // Review C1 (round 1): ONE guard — nesting lock_renderer() twice
            // in one statement deadlocks the non-reentrant Mutex 100% of the
            // time on this path.
            if let Some(ref renderer) = text_renderer {
                let mut r = lock_renderer(renderer);
                let banner = r.fmt_model_banner(&from, &to);
                r.write_line(&banner);
            } else {
                out(&format!("═══ MODEL: {from} → {to} ═══"));
            }
            if !in_chain {
                out(&format!(
                    "[model] {to} was added from its name alone — spelling and auth are \
                     verified on the first turn, not now"
                ));
            }
        }
        Err(message) => {
            if let Some(ref renderer) = text_renderer {
                lock_renderer(renderer).render_error("model", &message, true);
            } else {
                out(&format!("[model] {message}"));
            }
        }
    }
}

/// chela#518: find-or-build + switch — the outcome-producing core of
/// `/model <name>`, extracted so its failure contract is testable without a
/// whole runtime: on `Err` the caller must leave pricing, renderer, and the
/// event stream untouched, which holds because every side effect lives in the
/// caller's `Ok` arm. `build` is injected (production wraps
/// `build_bare_client`; tests inject failure) so this function owns no
/// config/auth surface. Provider-correct grouping happens inside
/// `FallbackApiClient::add_model_runtime`, matching startup `--fallback`
/// semantics.
type ClientBuilder<'a> =
    &'a mut dyn FnMut(&str) -> Result<Box<dyn chela_kernel::ApiClient>, String>;

fn apply_model_switch(
    client: &mut dyn chela_kernel::ApiClient,
    from: &str,
    normalized: &str,
    build: ClientBuilder<'_>,
) -> Result<String, String> {
    if let Some((gi, mi)) = client.find_model(normalized) {
        return client.switch_model(gi, mi);
    }
    let new_client = build(normalized).map_err(|message| {
        format!("cannot build client for {normalized}: {message} — staying on {from}")
    })?;
    client
        .add_model_runtime(new_client, normalized.to_string())
        .and_then(|()| match client.find_model(normalized) {
            Some((gi, mi)) => client.switch_model(gi, mi),
            None => Err(format!("{normalized} not found after adding it")),
        })
}

/// chela#347 (AC3): the delegation callback safety net, shared by BOTH CLI
/// entry points. If a delegation was detected and the callback AC was never
/// passed, the caller still learns the terminal state: the durable reply file
/// is the primary channel, tmux inject best-effort. Failure to send is
/// logged, never fatal — the run's own outcome stands.
///
/// Review R1 (High): this previously lived inline in `run_one_shot` only.
/// `run_turn` auto-creates delegation state mode-agnostically, so an
/// interactive session fed a delegation-prefixed first turn armed the same
/// callback AC — and then lost it on every interactive exit path (EOF,
/// `/exit`, auth/policy breaks, per-task `reset()`), reopening the exact
/// #346 gap this PR closes. The helper now runs:
/// - at the end of every `run_interactive` turn that ends a task (before
///   `runtime.reset()` clears the state), and
/// - at process exit in both modes.
fn send_pending_delegation_callback(
    runtime: &mut ConversationRuntime<Box<dyn chela_kernel::ApiClient>, ChelaToolExecutor>,
    outcome: &Result<chela_kernel::TurnSummary, chela_kernel::RuntimeError>,
) {
    let (Some(delegation), Some(state)) = (runtime.delegation_info(), runtime.task_state()) else {
        return;
    };
    let callback_sent = state
        .acceptance_criteria
        .iter()
        .any(|ac| ac.id == "callback" && ac.status == chela_context::AcStatus::Passed);
    if callback_sent {
        return;
    }
    let (outcome_word, detail) = delegation_callback_outcome(outcome, state.phase.as_str());
    match chela_kernel::send_delegation_callback(delegation, outcome_word, &detail) {
        Ok(
            chela_kernel::CallbackWriteOutcome::Wrote
            | chela_kernel::CallbackWriteOutcome::TmuxOnly,
        ) => {
            eprintln!(
                "[chela] auto-callback sent to {} [{outcome_word}]",
                delegation.caller
            );
            runtime.mark_callback_ac_passed();
        }
        Ok(chela_kernel::CallbackWriteOutcome::PreservedExisting) => {
            eprintln!(
                "[chela] auto-callback skipped for {} — existing reply preserved (first-writer-wins)",
                delegation.caller
            );
            runtime.mark_callback_ac_passed();
        }
        Err(callback_error) => {
            eprintln!("[chela] auto-callback failed: {callback_error}");
        }
    }
}

/// chela#365: pre-capture delegation info for the panic path callback.
/// Returns `None` when no delegation is active (interactive mode without delegation).
/// The returned closure sends a best-effort BLOCKED callback using only the
/// pre-captured DelegationInfo — it does NOT touch the runtime (which may be
/// in an inconsistent state mid-unwind).
fn make_panic_delegation_callback(
    runtime: &ConversationRuntime<Box<dyn chela_kernel::ApiClient>, ChelaToolExecutor>,
) -> Option<Box<dyn FnOnce()>> {
    let delegation = runtime.delegation_info()?.clone();
    let caller = delegation.caller.clone();
    Some(Box::new(move || {
        let detail = "PANIC — turn panicked before completion";
        match chela_kernel::send_delegation_callback(&delegation, "BLOCKED", detail) {
            Ok(_) => eprintln!("[chela] panic-path auto-callback sent to {caller} [BLOCKED]"),
            Err(e) => eprintln!("[chela] panic-path auto-callback failed: {e}"),
        }
    }))
}

/// Maps a failed turn onto its exit code and `error.code` (see the module doc for the L1/L2 split).
/// chela#347 (AC3): the auto-callback's (outcome, detail) pair for a finished
/// turn. DONE only for a `done`-ended success; everything else — including
/// every Err — reports BLOCKED with the failure's kind.
fn delegation_callback_outcome(
    outcome: &Result<chela_kernel::TurnSummary, chela_kernel::RuntimeError>,
    phase: &str,
) -> (&'static str, String) {
    match outcome {
        Ok(summary) if summary.ended == TurnEnd::Done => ("DONE", format!("phase={phase}")),
        Ok(_) => ("BLOCKED", format!("phase={phase}")),
        Err(error) => ("BLOCKED", format!("reason=runtime-error:{}", error.kind())),
    }
}

fn exit_outcome_for_turn_error(error: &chela_kernel::RuntimeError) -> (ExitCode, &'static str) {
    if error.policy_id().is_some() {
        (ExitCode::PolicyBlock, "policy_capability_denied")
    } else if error.is_auth_failure() {
        (ExitCode::ProviderAuth, "provider_auth")
    } else if error.is_context_exhausted_after_compaction() {
        // chela#512: overflow survived compaction — exit 4 (the same code a
        // `TurnEnd::ContextExhausted` produces) so drivers and the exit hook
        // read "context gone", not "turn failed". Re-sending cannot succeed.
        (ExitCode::ContextExhausted, "context_exhausted")
    } else if matches!(
        error.kind(),
        "paid_budget_exhausted"
            | "task_budget_exhausted"
            | "paid_budget_unavailable"
            | "credits_exhausted"
            | "child_credit_status_unknown"
    ) {
        (ExitCode::TaskFailed, error.kind())
    } else {
        (ExitCode::TaskFailed, "turn_failed")
    }
}

/// The recovery advice for a failed turn, keyed on the exit code the REPL
/// will use (chela#525). Extracted so the /clear arm is pinnable by test —
/// deleting it would fall through to the "re-send" catch-all chela#512 closed.
/// (ProviderAuth never reaches here: the REPL's chela#627 auth branch runs first.)
fn interactive_error_advice(code: ExitCode, error: &chela_kernel::RuntimeError) -> String {
    match code {
        ExitCode::PolicyBlock => "This action is denied by policy (terminal). Your conversation \
            has been saved — resume with `chela --resume`."
            .to_string(),
        // chela#512: compaction could not get the session under the window —
        // "re-send" advice would dead-loop (same payload, same 413). The
        // honest recovery is a fresh context.
        ExitCode::ContextExhausted => format!("{error} — run `/clear` or start a new session"),
        // chela#858: a bridgeless agent/ client refuses every turn — re-sending
        // cannot give it a bridge mid-session.
        _ if error.kind() == "agent-no-policy-bridge" => format!(
            "{error} — this is an internal error (please report it); restart chela to \
             rebuild the agent/ bridge"
        ),
        // chela#844 W3-3 re-plan (Invariant O): a PreCompact hook blocked the
        // auto-compaction this retry needed — this is a policy decision, not
        // an overflow `/clear` can fix; re-sending or clearing cannot change
        // the hook's verdict.
        _ if error.kind() == "compaction_blocked_by_hook" => format!(
            "{error}; fix the hook's condition (for example run /pre-compact) or remove the hook"
        ),
        // chela#639 review r2: an overflow whose retry budget ran out is wrapped
        // as retries_exhausted too — re-sending the same payload cannot fit.
        _ if error.is_context_overflow() => format!(
            "{error} — run `/clear`, or `/model <name>` to a larger-context model, then `/retry`"
        ),
        // chela#639 review: a provider outage outlasted the retries and nothing
        // switches automatically (chela#627) — point at the manual escape.
        _ if error.kind() == "retries_exhausted" => format!(
            "{error} — your conversation is preserved; re-send, or `/model <name>` to switch \
             models, then `/retry`"
        ),
        _ if error.is_credits_exhausted() => error.to_string(),
        _ => format!("{error} — your conversation is preserved; re-send your message to retry"),
    }
}

/// The exit code for a turn that completed, read from the agent's own account of how it ended.
///
/// Exit 1 means the agent REPORTED failure through `done`'s `success` field. Nothing checks
/// that report, so this code relays a claim rather than a measurement; a caller that needs
/// evidence still has to grade the run. `AssistantStopped` stays clean — a model that went
/// quiet claimed nothing either way, and reading silence as failure is a separate question
/// (chela#28). `ContextExhausted` is the one arm that is a measurement rather than a claim:
/// the harness ran out of room, and the model reported nothing at all.
///
/// PRECEDENCE, highest first, so the ordering is a property rather than an accident of control
/// flow: `delivery_failed()` → 10 (applied by the caller), `ContextExhausted` → 4, `DoneFailed`
/// → 1, `Done` / `AssistantStopped` → 0. The middle two are mutually exclusive by construction:
/// a turn that ended on `done` breaks before the compaction check ever runs.
fn exit_code_for_completed_turn(ended: TurnEnd) -> ExitCode {
    match ended {
        TurnEnd::Done | TurnEnd::AssistantStopped => ExitCode::Clean,
        TurnEnd::ContextExhausted => ExitCode::ContextExhausted,
        TurnEnd::DoneFailed => ExitCode::TaskFailed,
        // chela#651 P1a: an interrupted turn is a clean stop — the session
        // stays alive; exit 0 unless a later event says otherwise.
        TurnEnd::Interrupted => ExitCode::Clean,
        // chela#517 A3: a skipped duplicate did no work and reported no
        // failure — the run is clean; the skip is operator-visible on stderr.
        TurnEnd::DuplicateSkipped => ExitCode::Clean,
    }
}

/// chela#1132: whether the event stream or the text renderer lost a write. Deliberately NOT the
/// stderr-warning flag, which only [`final_exit_code`] may fold in (success only).
fn delivery_failed_any(
    emitter: &StreamEmitter,
    text_renderer: Option<&Arc<Mutex<TextRenderer>>>,
) -> bool {
    emitter.delivery_failed() || text_renderer.is_some_and(|r| lock_renderer(r).delivery_failed())
}

/// chela#1132: the one-shot exit code. A lost event/renderer write outranks every outcome (as
/// before). A warning lost to a broken stderr only turns a would-be success into Internal: it
/// never rewrites a Migrated, ContextExhausted or other already-reported outcome.
fn final_exit_code(base: ExitCode, stream_failed: bool, warning_lost: bool) -> ExitCode {
    if stream_failed || (warning_lost && base == ExitCode::Clean) {
        ExitCode::Internal
    } else {
        base
    }
}

fn task_outcome_for(ended: TurnEnd) -> TaskOutcome {
    match ended {
        TurnEnd::Done => TaskOutcome::Done,
        TurnEnd::DoneFailed => TaskOutcome::Failed,
        TurnEnd::AssistantStopped => TaskOutcome::Done,
        TurnEnd::ContextExhausted => TaskOutcome::Exhausted,
        // chela#517 A3: skipped duplicate — nothing was done, nothing failed.
        TurnEnd::DuplicateSkipped => TaskOutcome::Done,
        // chela#651 P1a: interrupted — the session continues; the task is not
        // failed, it simply did not finish this turn.
        TurnEnd::Interrupted => TaskOutcome::Replied,
    }
}

/// The `turn_end.stop_reason` for a turn that completed: one field, one question — how did
/// the turn end — answered in every case. Whether the context was over threshold is a
/// separate fact and travels separately, as `turn_end.context_exhausted` (chela#35; the
/// reasoning is in PATCHES.md).
///
/// `"context_exhausted"` is a value here again as of M3, and this is NOT a revert of
/// chela#35. That removed it because it OVERRODE `done` / `assistant_stopped` and destroyed
/// the ending. Here it IS the ending — the loop genuinely stopped for this reason — and it
/// overrides nothing.
/// chela#560 (AC4): AC7's measurement instrument — cache hit rate as a
/// pure function so the math is testable. Denominator is uncached +
/// cache-creation + cache-read: Anthropic's `input_tokens` is the UNCACHED
/// portion only; the three fields partition all billed input (CX2-F3).
#[must_use]
fn cache_hit_pct(usage: &chela_context::TokenUsage) -> u32 {
    let total_input =
        usage.input_tokens + usage.cache_creation_input_tokens + usage.cache_read_input_tokens;
    if total_input == 0 {
        return 0;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        (f64::from(usage.cache_read_input_tokens) / f64::from(total_input) * 100.0) as u32
    }
}

/// chela#752: the warning for a model with no pricing, `Some` the first time `model` is seen in
/// `seen` and `None` after, so a typo'd or new id is named once rather than silently "n/a".
fn unpriced_model_warning(seen: &mut HashSet<String>, model: &str) -> Option<String> {
    seen.insert(model.to_string())
        .then(|| format!("[cost] no pricing for model={model}; cost is reported as n/a"))
}

/// chela#752/#788: one call's cost at the model's own rate (Haiku 5.5's long-prompt tier
/// included); `None` (shown as "n/a") for an unpriced model, which is named on stderr once per
/// model.
fn call_cost_usd(
    usage: chela_context::TokenUsage,
    model: &str,
    table: Option<&ModelTable>,
) -> Option<f64> {
    static WARNED: std::sync::OnceLock<Mutex<HashSet<String>>> = std::sync::OnceLock::new();
    let seen = || {
        WARNED
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let Some((cost, source)) = chela_context::call_cost_usd(usage, model, table) else {
        if let Some(warning) = unpriced_model_warning(&mut seen(), model) {
            eprintln!("{warning}");
        }
        return None;
    };
    if source == chela_context::PricingSource::Registry
        && seen().insert(format!("registry:{model}"))
    {
        eprintln!("[cost] model={model} pricing_source={}", source.as_str());
    }
    Some(cost)
}

/// chela#869: `n/a` when nothing could be priced, `+ n/a` when some spend is not in the figure.
fn task_cost_label(cost: Option<f64>, usage: Option<&UsageTotals>) -> String {
    chela_transport::cost_label(cost, usage.is_some_and(|u| u.is_partial()))
}

/// chela#560 (AC4): task-cumulative cache telemetry, one stderr line per
/// completed turn, separate from the WorkerResult JSON (machine-facing).
/// Fires whenever the turn billed ANY input, so silence always means "no
/// turn ran", never "stats unknown" — a broken cache deploy shows
/// hit_rate=0%, and providers that never populate the cache fields are
/// identifiable by the model name in the line (review round 1: the old
/// nonzero-cache gate was silent exactly when caching failed to engage).
/// Figures are TASK-CUMULATIVE (the usage tracker folds turns and
/// compaction side-calls), not per-turn deltas.
fn log_cache_hit_rate(usage: &chela_context::TokenUsage, model: &str) {
    let total_input =
        usage.input_tokens + usage.cache_creation_input_tokens + usage.cache_read_input_tokens;
    if total_input == 0 {
        return;
    }
    let uncached = usage.input_tokens;
    let creation = usage.cache_creation_input_tokens;
    let read = usage.cache_read_input_tokens;
    eprintln!(
        "[cache] model={model} task-cumulative uncached={uncached} creation={creation} read={read} total={total_input} hit_rate={}%",
        cache_hit_pct(usage),
    );
}

pub(crate) fn stop_reason_for(summary: &chela_kernel::TurnSummary) -> &'static str {
    match summary.ended {
        TurnEnd::Done => "done",
        TurnEnd::DoneFailed => "done_failure",
        TurnEnd::AssistantStopped => "assistant_stopped",
        TurnEnd::ContextExhausted => "context_exhausted",
        TurnEnd::DuplicateSkipped => "duplicate_skipped",
        TurnEnd::Interrupted => "interrupted",
    }
}

/// chela#877: the stderr fallback line for [`fail_aware`] — the same
/// one-line, control-free rendering `TextRenderer::render_error` uses, since
/// `message` can carry a provider's raw error body.
fn stderr_error_line(error_code: &str, message: &str) -> String {
    format!(
        "❌ [{}] {}",
        chela_transport::scrub::scrub_one_line(error_code),
        chela_transport::scrub::scrub_one_line(message)
    )
}

/// Format-aware error handler: in text mode, renders errors to stdout via `TextRenderer`;
/// in stream-json mode, emits structured error events via `StreamEmitter` (chela#226).
fn fail_aware(
    emitter: &StreamEmitter,
    text_renderer: Option<&Arc<Mutex<TextRenderer>>>,
    output_format: OutputFormat,
    code: ExitCode,
    error_code: &str,
    message: &str,
    turn: TurnSpend,
) -> ExitCode {
    if output_format == OutputFormat::Text {
        if let Some(renderer) = text_renderer {
            lock_renderer(renderer).render_error(error_code, message, true);
        } else {
            // TextRenderer not yet built (early error) — fall back to stderr
            eprintln!("{}", stderr_error_line(error_code, message));
        }
    }
    // Delivery outranks the reported outcome — same check as run_one_shot / run_interactive.
    let failed_before = delivery_failed_any(emitter, text_renderer);
    let base = fail_turn(emitter, code, error_code, message, turn);
    if failed_before || emitter.delivery_failed() {
        ExitCode::Internal
    } else {
        base
    }
}

/// chela#871 R2 (codex AC7): a failed turn the session survives still adds its spend to the
/// text renderer's running cost, so `/status` and the session end are never exact without it.
/// R3: the cost only — no turn line is drawn, so the error turn's output is unchanged.
fn add_error_turn_cost(
    text_renderer: &Option<std::sync::Arc<std::sync::Mutex<TextRenderer>>>,
    cost: Option<f64>,
    usage: Option<&chela_transport::UsageTotals>,
) {
    if let Some(renderer) = text_renderer {
        lock_renderer(renderer).add_turn_cost(cost, usage);
    }
}

/// chela#282: wrap one `run_turn*` call so a panic inside the runtime cannot
/// truncate the NDJSON stream. Without this the panic unwinds past every
/// lifecycle emission site, and a consumer sees ProcessStart/TaskStart with no
/// close — indistinguishable from a hung process.
///
/// `AssertUnwindSafe` is honest here: the runtime is broken when this catches,
/// and it is never resumed (the panic is re-raised below). The emitter is
/// `Arc<Mutex>`-backed and still usable, the same post-panic emission
/// `HeartbeatGuard::drop` already performs for its join (`chela-transport`
/// src/lib.rs:512-528) — this extends that pattern from the heartbeat thread
/// to the turn itself.
///
/// On `Err` (payload = panic): emit `Error{fatal}` + `TurnEnd` + `TaskEnd` +
/// `ProcessEnd`, then `resume_unwind` so the panic's exit behaviour (message,
/// abort hook, code 101) is preserved exactly. The duration clocks and the
/// accumulated cost are passed in by the caller because each mode owns its
/// own `Instant`s and cost accumulator.
///
/// chela#367: `TurnEnd{stop_reason: "panic"}` closes the turn the same way
/// `fail()` closes one for a fatal error — a consumer keying on `turn_end`
/// sees the turn close instead of an unclosed turn indistinguishable from a
/// crash.
///
/// chela#370 (devlead ruling): `ProcessEnd.exit_code` is the literal `101` —
/// Rust's panic exit code, which `resume_unwind` guarantees the process will
/// actually report as `$?`. This scopes the fix to the panic path: normal
/// delivery-failure handling can still rewrite the process return after a
/// `ProcessEnd` was already emitted, so consumers must not treat wire/`$?`
/// equality as a universal invariant. `101` is deliberately not an `ExitCode`
/// variant (it is not a code chela *chooses* to exit with; it is the runtime's
/// panic code reported faithfully), and DESIGN.md §7 documents the exception.
#[allow(clippy::too_many_arguments)]
fn run_turn_catching_panic<F>(
    emitter: &StreamEmitter,
    task_number: u32,
    tasks_completed: u32,
    ledger: &UsageLedger,
    task_start: &std::time::Instant,
    process_start: &std::time::Instant,
    panic_callback: Option<Box<dyn FnOnce()>>,
    run: F,
) -> Result<TurnSummary, RuntimeError>
where
    F: FnOnce() -> Result<TurnSummary, RuntimeError>,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
        Ok(outcome) => outcome,
        Err(payload) => {
            // Mirrors HeartbeatGuard::drop's payload downcast — &str/String are
            // what panic! produces for string payloads; anything else still
            // gets a stable label instead of an empty message.
            let message = payload.downcast_ref::<&str>().map_or_else(
                || {
                    payload
                        .downcast_ref::<String>()
                        .map_or("unknown panic payload".to_string(), |s| s.clone())
                },
                ToString::to_string,
            );
            emitter.emit_lossy(&Event::Error {
                code: "panic".to_string(),
                fatal: true,
                message,
            });
            // chela#367: close the turn before closing the task/process — same
            // convention as fail(); context_exhausted is false for the same reason.
            // chela#758: the spend logged before the panic is in the ledger.
            let (turn_usage, turn_cost) = ledger.end_turn();
            emitter.emit_lossy(&Event::TurnEnd {
                stop_reason: "panic".to_string(),
                cost_usd: turn_cost,
                context_exhausted: false,
                usage: turn_usage,
            });
            let (task_usage, task_cost) = ledger.end_task();
            emitter.emit_lossy(&Event::TaskEnd {
                task_number,
                turns: 0,
                cost_usd: task_cost,
                duration_secs: task_start.elapsed().as_secs_f64(),
                exit_reason: Some("panic".to_string()),
                usage: task_usage,
            });
            // chela#369: the accumulated spend, not a total 0.0 that reads as corrupt.
            let (process_usage, total_cost_usd) = ledger.process();
            emitter.emit_lossy(&Event::ProcessEnd {
                tasks_completed,
                total_cost_usd,
                duration_secs: process_start.elapsed().as_secs_f64(),
                // chela#370: the panic exit code the process WILL report via
                // resume_unwind — literal, not ExitCode::Internal (10), so the
                // wire matches `$?` exactly.
                exit_code: 101,
                reason: None,
                usage: process_usage,
            });
            // chela#365: best-effort delegation callback on panic path —
            // the normal send_pending_delegation_callback runs AFTER this
            // function returns, but resume_unwind means it never executes.
            if let Some(callback) = panic_callback {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(callback));
            }
            std::panic::resume_unwind(payload)
        }
    }
}

/// Report a credit refusal without ending the interactive session.
fn report_interactive_billing_error(
    emitter: &StreamEmitter,
    renderer: Option<&Arc<Mutex<TextRenderer>>>,
    message: &str,
) {
    if let Some(renderer) = renderer {
        lock_renderer(renderer).render_error("credits_exhausted", message, true);
    }
    emitter.emit_lossy(&Event::Error {
        code: "credits_exhausted".to_string(),
        fatal: false,
        message: message.to_string(),
    });
}

/// Emit a terminal `error` event, then a `turn_end`, and return the code.
fn fail(emitter: &StreamEmitter, code: ExitCode, error_code: &str, message: &str) -> ExitCode {
    fail_turn(emitter, code, error_code, message, (None, None))
}

/// `fail` for a turn that may have made provider calls: its `turn_end` carries their spend.
fn fail_turn(
    emitter: &StreamEmitter,
    code: ExitCode,
    error_code: &str,
    message: &str,
    turn: TurnSpend,
) -> ExitCode {
    emitter.emit_lossy(&Event::Error {
        code: error_code.to_string(),
        fatal: true,
        message: message.to_string(),
    });
    emit_failed_turn_end(emitter, turn);
    // Delivery failure outranks an outcome the caller could not receive.
    if emitter.delivery_failed() {
        return ExitCode::Internal;
    }
    code
}

fn emit_failed_turn_end(emitter: &StreamEmitter, (usage, cost_usd): TurnSpend) {
    emitter.emit_lossy(&Event::TurnEnd {
        stop_reason: "error".to_string(),
        cost_usd,
        // A run that failed before producing a TurnSummary has no exhaustion measurement.
        // Reporting false asserts "we checked and the context was fine"; it did not get that
        // far. The field is omitted from the wire either way, which is the honest shape here.
        context_exhausted: false,
        usage,
    });
}

/// UTC date as `YYYY-MM-DD`, for the prompt's environment section.
///
/// Civil-from-days (Hinnant) rather than a date crate: one string does not justify a
/// dependency, and the LOC budget is the constraint the plan cares about.
fn today() -> String {
    let days = i64::try_from(chela_transport::unix_now() / 86_400).unwrap_or(0);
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
    format!("{year:04}-{month:02}-{day:02}")
}

/// Cap for logged prompts (chela#280). 10K chars keeps a full debuggable
/// prompt in the log while bounding log growth from pathologically long ones.
const PROMPT_LOG_LIMIT: usize = 10_000;

/// Gate + truncate a prompt for `task_start` logging (chela#280).
/// Returns `(None, false)` unless `log_prompts` (CHELA_LOG_PROMPTS=1, opt-in
/// privacy gate R1#6) — the default path logs no prompt text at all.
#[must_use]
fn truncate_prompt(prompt: &str, log_prompts: bool) -> (Option<String>, bool) {
    if !log_prompts {
        return (None, false);
    }
    if prompt.chars().count() <= PROMPT_LOG_LIMIT {
        return (Some(prompt.to_string()), false);
    }
    let truncated: String = prompt.chars().take(PROMPT_LOG_LIMIT).collect();
    (Some(truncated), true)
}

/// Emitter plus the identity/config derived from the event-log environment
/// (chela#280). `agent_id` tags every emitted event; `log_prompts` gates
/// prompt capture in `task_start` events (opt-in via `CHELA_LOG_PROMPTS=1`).
struct EmitterConfig {
    emitter: StreamEmitter,
    agent_id: String,
    log_prompts: bool,
}

/// Stdout (or log-only for text mode), optionally teed to a JSONL log file
/// (`CHELA_EVENT_LOG=1`, chela#181). In text mode, the emitter writes to `/dev/null`
/// for stdout — TextRenderer owns the real stdout (chela#226).
fn build_emitter(format: OutputFormat) -> EmitterConfig {
    let (agent_id, log_prompts) = chela_kernel::agent_config();
    let now = chela_transport::unix_now();
    let config = chela_kernel::event_log_config_if_enabled(now).unwrap_or_else(|error| {
        eprintln!("chela: bad CHELA_EVENT_LOG path ({error}); stdout only");
        None
    });
    let path = config.as_ref().map(|c| c.path.as_path());
    let emitter = match format {
        OutputFormat::Text => StreamEmitter::log_only(path, &agent_id),
        OutputFormat::StreamJson => StreamEmitter::stdout_or_logged(path, &agent_id),
    };
    EmitterConfig {
        emitter,
        agent_id,
        log_prompts,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn paid_budget_startup_warning_requires_a_cap_and_exposure() {
        use std::path::PathBuf;
        let mut ctx = chela_tools::file_ops::ConfinementContext {
            root: PathBuf::from("/workspace"),
            trusted_paths: vec![],
            paid_budget_dir: Some(PathBuf::from("/home/operator/.chela")),
        };
        assert!(super::paid_budget_warning(None, &ctx, false).is_none());
        assert!(super::paid_budget_warning(Some(50_000), &ctx, true).is_none());
        let warning = super::paid_budget_warning(Some(50_000), &ctx, false).unwrap();
        assert!(warning.contains("$0.050000") && warning.contains("modify the policy and ledger"));
        ctx.root = PathBuf::from("/home/operator");
        assert!(super::paid_budget_warning(Some(50_000), &ctx, true).is_some());
    }

    /// chela#1240: the Grok device prompt shows the code and URL, and a control character
    /// the server put in either cannot act on the terminal.
    #[test]
    fn grok_device_prompt_sanitises_server_values() {
        let line = super::grok_device_prompt("ABCD-EFGH", "https://accounts.example/device");
        assert_eq!(
            line,
            "Enter code ABCD-EFGH at https://accounts.example/device"
        );
        let line = super::grok_device_prompt("AB\x1b[2JCD", "https://x.example/\x1b]0;evil\x07");
        assert!(!line.chars().any(char::is_control), "{line:?}");
        assert!(line.contains("AB\\x1b[2JCD"), "{line}");
        assert!(
            line.contains("https://x.example/\\x1b]0;evil\\x07"),
            "{line}"
        );
    }

    // chela#1178 T4: the one stderr line a refused mode prints (pinned on every host).
    #[test]
    fn the_unsupported_mode_line_names_the_mode_and_the_issue() {
        assert_eq!(
            super::unsupported_mode_message("attach"),
            "attach is unsupported on this OS (chela#1178 T4)"
        );
    }

    // chela#1178 T4: off unix a refusal exits 2 (`PolicyBlock`), never a clean exit.
    #[cfg(not(unix))]
    #[test]
    fn a_refused_mode_exits_with_policy_block() {
        assert_eq!(
            format!("{:?}", super::refuse_unsupported_mode("attach")),
            format!("{:?}", super::exit(super::ExitCode::PolicyBlock))
        );
    }

    // chela#877: the early-error stderr fallback renders a hostile provider
    // body as inert text on one line, like `TextRenderer::render_error`.
    #[test]
    fn stderr_error_line_cannot_drive_the_terminal() {
        let line = super::stderr_error_line("provider_error", "x\x1b]52;c;ZXZpbA==\x07\ry\nz");
        assert_eq!(line, "❌ [provider_error] x]52;c;ZXZpbA== y z");
        assert!(!line.chars().any(char::is_control), "{line:?}");
        // T17 (chela#1014): a bidi override cannot reorder the line either.
        let line = super::stderr_error_line("provider_error", "ok \u{202E}gnp.exe\u{2066}");
        assert_eq!(line, "❌ [provider_error] ok gnp.exe");
    }

    #[test]
    fn compact_only_hooks_do_not_wrap_policy() {
        let section: chela_hooks::HooksSection = serde_json::from_value(serde_json::json!({
            "PreCompact": [{"command":["sh","-c","exit 2"]}]
        }))
        .unwrap();
        let engine = chela_hooks::HookEngine::new(section);
        assert!(engine.has_compact_hooks());
        assert!(
            !engine.has_hooks(),
            "policy wrapper is selected only by has_hooks"
        );
    }

    /// chela#814 (review R1 on PR #857, Important finding): calls the REAL call-site
    /// function (`super::apply_bridge_and_extra_tools`, extracted verbatim from the
    /// Anthropic arm of `build_runtime_with_emitter`), not a hand-rolled duplicate of
    /// its branching — reverting that function to plain `client.with_bridge(bridge)`
    /// (the original chela#814 bug) makes this test fail.
    #[test]
    fn anthropic_bridge_arm_carries_extra_tools() {
        use chela_kernel::ApiClient as _;

        let bridge = chela_tools::PolicyAwareBridge::new(
            chela_tools::ChelaToolExecutor::new(),
            Box::new(chela_policy::AllowAllPolicy),
            None,
        );
        let client = chela_tools::AnthropicRuntimeClient::with_auth(
            chela_providers::AuthSource::None,
            "agent/claude-sonnet-5",
            chela_kernel::LoopConfig::default(),
            std::collections::BTreeSet::new(),
        )
        .expect("agent/ model construction cannot fail");
        let extra_tools = vec![chela_rpc::McpToolDef {
            name: "bridge-tool".to_string(),
            description: "test tool".to_string(),
            input_schema: serde_json::json!({"type": "object"}),
        }];

        let client = super::apply_bridge_and_extra_tools(client, Some(bridge), extra_tools);

        assert_eq!(
            client.extra_tools().len(),
            1,
            "the bridge arm must carry extra_tools even when a bridge is also configured (chela#814)"
        );
    }

    /// chela#858 helpers: a per-test scratch dir and a bash call that touches a
    /// marker in it, so "did the call run" is a filesystem fact.
    fn agent_bridge_scratch(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("chela-858-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch dir");
        root
    }

    fn agent_bridge_touch(root: &std::path::Path) -> (std::path::PathBuf, String) {
        let marker = root.join("ran");
        let input = serde_json::json!({ "command": format!("touch '{}'", marker.display()) });
        (marker, input.to_string())
    }

    fn agent_bridge_hook(command: String) -> chela_hooks::HookConfig {
        chela_hooks::HookConfig {
            tool: "bash".to_string(),
            match_pattern: None,
            command: vec!["sh".to_string(), "-c".to_string(), command],
            timeout_secs: 5,
            fail_mode: None,
        }
    }

    #[test]
    fn secret_scan_flag_survives_agent_bridge_selection() {
        use super::{
            AllowAllPolicy, Arc, ChelaToolExecutor, HookEngine, HooksSection, PolicyContext,
        };
        // chela#651 P1c r2 / chela#858: the flag is set on the shared base builder, so
        // the runtime executor select_agent_bridge hands back on the agent/ path still
        // refuses user reads when the secret config failed to load.
        use chela_kernel::ToolExecutor as _;
        let no_hooks = HookEngine::new(HooksSection::default());
        let rule = |unavailable: bool| {
            let base = || {
                ChelaToolExecutor::new()
                    .with_redactor(chela_context::redactor::SecretRedactor::new(
                        &std::collections::HashMap::new(),
                    ))
                    .with_secret_scan_unavailable(unavailable)
            };
            let (bridge, mut executor, _rt) = super::select_agent_bridge(None, true, base, |ex| {
                super::build_agent_bridge(
                    ex,
                    Box::new(AllowAllPolicy),
                    &no_hooks,
                    PolicyContext::default(),
                    Arc::new(chela_kernel::approval::ApprovalChannel::default()),
                )
            });
            assert!(bridge.is_some(), "agent/ always gets a bridge");
            match executor.read_user_file("Cargo.toml", None, &mut |_| Ok(())) {
                Ok(_) => String::new(),
                Err(refusal) => refusal.policy_id,
            }
        };
        assert_eq!(rule(true), "read_file.secret_scan_unavailable");
        assert_ne!(rule(false), "read_file.secret_scan_unavailable");
    }

    #[test]
    fn agent_bridge_built_without_mcp() {
        use super::{
            AllowAllPolicy, Arc, ChelaToolExecutor, HookEngine, HooksSection, PolicyContext,
            PolicyEngine,
        };
        // chela#858 B1/B3 shape: the bridge main.rs now builds for an agent/ model
        // with NO MCP registry runs calls through the policy, and a denying policy
        // stops the call before it runs.
        use chela_kernel::BridgeToolHandler as _;
        let root = agent_bridge_scratch("nomcp");
        let no_hooks = HookEngine::new(HooksSection::default());
        let mut bridge = super::build_agent_bridge(
            ChelaToolExecutor::new(),
            Box::new(AllowAllPolicy),
            &no_hooks,
            PolicyContext::default(),
            Arc::new(chela_kernel::approval::ApprovalChannel::default()),
        );
        let (marker, input) = agent_bridge_touch(&root);
        let result = bridge.call_tool("bash", &input);
        assert!(
            matches!(result, chela_kernel::BridgeCallResult::Ok(_)),
            "{result:?}"
        );
        assert!(marker.exists(), "an allowed call runs");

        struct DenyBash;
        impl PolicyEngine for DenyBash {
            fn check(
                &self,
                _tool_name: &str,
                _input: &serde_json::Value,
                _ctx: Option<&PolicyContext>,
            ) -> chela_policy::PolicyDecision {
                chela_policy::PolicyDecision::Deny {
                    policy_id: "deny-858".into(),
                    reason: "denied by test policy".into(),
                }
            }
            fn policy_id(&self) -> &'static str {
                "deny-858"
            }
        }
        let root = agent_bridge_scratch("nomcp-deny");
        let mut bridge = super::build_agent_bridge(
            ChelaToolExecutor::new(),
            Box::new(DenyBash),
            &no_hooks,
            PolicyContext::default(),
            Arc::new(chela_kernel::approval::ApprovalChannel::default()),
        );
        let (marker, input) = agent_bridge_touch(&root);
        let result = bridge.call_tool("bash", &input);
        assert!(
            matches!(result, chela_kernel::BridgeCallResult::PolicyDenied { .. }),
            "{result:?}"
        );
        assert!(!marker.exists(), "a policy-denied call never runs");
    }

    #[test]
    fn every_agent_model_gets_a_bridge_mcp_or_not() {
        // chela#858 (PR #990 review): pins the ARM decision main.rs runs, not just
        // the bridge builder. Reverting `(None, true)` to "no bridge" fails here.
        use super::ChelaToolExecutor;
        let make = |executor: ChelaToolExecutor| {
            chela_tools::PolicyAwareBridge::new(
                executor,
                Box::new(chela_policy::AllowAllPolicy),
                None,
            )
        };
        let (bridge, _executor, guard) =
            super::select_agent_bridge(None, true, ChelaToolExecutor::new, make);
        assert!(bridge.is_some(), "agent/ without MCP must get a bridge");
        assert!(guard.is_none());
        let (bridge, _executor, guard) =
            super::select_agent_bridge(None, false, ChelaToolExecutor::new, make);
        assert!(bridge.is_none(), "a non-agent model never gets a bridge");
        assert!(guard.is_none());
    }

    #[test]
    fn profile_tiers_reach_the_shared_base_chain() {
        // PR #990 review (security): the agent/ bridge chain omitted `--profile`
        // tiers. Both paths now build through `policy_base_chain`; `plan` forbids
        // bash, so the chain must deny it even with an allow-all selected policy.
        use super::{AllowAllPolicy, PolicyEngine};
        let empty_config_tier = chela_policy::TierPolicy::new(
            std::collections::HashMap::new(),
            chela_policy::ToolTier::AutoAllow,
        );
        let chain = super::policy_base_chain(
            Some("plan"),
            empty_config_tier,
            Box::new(AllowAllPolicy),
            None,
        );
        let decision = chain.check("bash", &serde_json::json!({"command": "true"}), None);
        assert!(
            !matches!(decision, chela_policy::PolicyDecision::Allow),
            "--profile plan must deny bash on the shared chain: {decision:?}"
        );
        let empty_config_tier = chela_policy::TierPolicy::new(
            std::collections::HashMap::new(),
            chela_policy::ToolTier::AutoAllow,
        );
        let chain =
            super::policy_base_chain(None, empty_config_tier, Box::new(AllowAllPolicy), None);
        assert!(matches!(
            chain.check("bash", &serde_json::json!({"command": "true"}), None),
            chela_policy::PolicyDecision::Allow
        ));
    }

    // ---- chela#1192 K3: approval-channel default tier (decision matrix B1-B13) ----

    mod approval_default {
        use super::super::{
            approval_default_for_commands, bash_unavailable_notice, policy_base_chain,
            sandbox_requested, AllowAllPolicy, HeadlessPolicy, PolicyChoice, PolicyContext,
            PolicyEngine, SandboxPreset,
        };
        use chela_policy::{Approval, PolicyDecision, ToolTier};
        use serde_json::json;
        use std::collections::HashMap;

        const CRED: &str = "/home/u/.chela/credentials.json";

        fn ctx(has_credentials: bool, confinement_active: bool) -> PolicyContext {
            PolicyContext {
                has_credentials,
                credential_paths: [std::path::PathBuf::from(CRED)].into_iter().collect(),
                cwd: std::path::PathBuf::from("/work"),
                confinement_active,
                ..PolicyContext::default()
            }
        }

        fn tiers(pairs: &[(&str, ToolTier)]) -> HashMap<String, ToolTier> {
            pairs.iter().map(|(k, v)| ((*k).to_string(), *v)).collect()
        }

        /// The chain exactly as both call sites build it (direct + agent/ bridge share
        /// `approval_default_for_commands` + `policy_base_chain`).
        fn chain(
            profile: Option<&str>,
            config: &HashMap<String, ToolTier>,
            selected: Box<dyn PolicyEngine>,
            approval_channel: bool,
        ) -> chela_policy::PolicyChain {
            policy_base_chain(
                profile,
                chela_policy::TierPolicy::new(config.clone(), ToolTier::AutoAllow),
                selected,
                approval_default_for_commands(approval_channel, config),
            )
        }

        fn ls() -> serde_json::Value {
            json!({"command": "ls"})
        }

        fn asks(a: &Approval) -> bool {
            matches!(a, Approval::Ask { rule_id, .. } if rule_id == "tier.approval-required")
        }

        fn is_headless_deny(a: &Approval, id: &str) -> bool {
            matches!(a, Approval::Decided(PolicyDecision::DenyTerminal { policy_id, .. }
                | PolicyDecision::Deny { policy_id, .. }) if policy_id == id)
        }

        #[test]
        fn approval_default_asks_for_bash_without_credentials() {
            // B1
            let c = chain(None, &HashMap::new(), Box::new(HeadlessPolicy), true);
            let got = c.check_with_approval("bash", &ls(), Some(&ctx(false, false)));
            assert!(asks(&got), "{got:?}");
        }

        #[test]
        fn approval_default_never_overrides_headless_l1() {
            // B2: credentials on disk, confinement off -> terminal deny, never Ask.
            let c = chain(None, &HashMap::new(), Box::new(HeadlessPolicy), true);
            let got = c.check_with_approval("bash", &ls(), Some(&ctx(true, false)));
            assert!(
                is_headless_deny(&got, "headless.bash-capability"),
                "{got:?}"
            );
        }

        #[test]
        fn approval_default_never_overrides_headless_l2() {
            // B3: confined, but the command reads a credential path -> deny, never Ask.
            let c = chain(None, &HashMap::new(), Box::new(HeadlessPolicy), true);
            let cmd = json!({"command": format!("cat {CRED}")});
            let got = c.check_with_approval("bash", &cmd, Some(&ctx(true, true)));
            assert!(
                is_headless_deny(&got, "headless.credential-path"),
                "{got:?}"
            );
        }

        #[test]
        fn approval_default_asks_when_confined() {
            // B4
            let c = chain(None, &HashMap::new(), Box::new(HeadlessPolicy), true);
            let got = c.check_with_approval("bash", &ls(), Some(&ctx(true, true)));
            assert!(asks(&got), "{got:?}");
        }

        #[test]
        fn explicit_auto_allow_suppresses_default() {
            // B5
            let cfg = tiers(&[("bash", ToolTier::AutoAllow)]);
            let c = chain(None, &cfg, Box::new(HeadlessPolicy), true);
            let got = c.check_with_approval("bash", &ls(), Some(&ctx(false, false)));
            assert_eq!(got, Approval::Decided(PolicyDecision::Allow));
        }

        #[test]
        fn explicit_forbidden_still_terminal() {
            // B6
            let cfg = tiers(&[("bash", ToolTier::Forbidden)]);
            let c = chain(None, &cfg, Box::new(HeadlessPolicy), true);
            let got = c.check_with_approval("bash", &ls(), Some(&ctx(false, false)));
            assert!(is_headless_deny(&got, "tier.forbidden"), "{got:?}");
        }

        #[test]
        fn unrelated_tier_config_keeps_default() {
            // B7: the default is keyed on command-tool keys, not on "config empty".
            let cfg = tiers(&[("write_file", ToolTier::RequireApproval)]);
            assert!(approval_default_for_commands(true, &cfg).is_some());
            let c = chain(None, &cfg, Box::new(HeadlessPolicy), true);
            let got = c.check_with_approval("bash", &ls(), Some(&ctx(false, false)));
            assert!(asks(&got), "{got:?}");
        }

        #[test]
        fn monitor_start_asks_like_bash() {
            // B8
            let c = chain(None, &HashMap::new(), Box::new(HeadlessPolicy), true);
            let got = c.check_with_approval(
                "monitor_start",
                &json!({"command": "tail -f x"}),
                Some(&ctx(false, false)),
            );
            assert!(asks(&got), "{got:?}");
            // chela#1197: a monitor_start key does not resolve bash, so bash still asks.
            let cfg = tiers(&[("monitor_start", ToolTier::AutoAllow)]);
            assert!(
                approval_default_for_commands(true, &cfg).is_some(),
                "a monitor_start tier does not resolve bash"
            );
        }

        #[test]
        fn monitor_start_forbidden_still_asks_for_bash() {
            let cfg = tiers(&[("monitor_start", ToolTier::Forbidden)]);
            let c = chain(None, &cfg, Box::new(HeadlessPolicy), true);
            let bash = c.check_with_approval("bash", &ls(), Some(&ctx(false, false)));
            assert!(asks(&bash), "{bash:?}");
            let mon = c.check_with_approval(
                "monitor_start",
                &json!({"command": "tail -f x"}),
                Some(&ctx(false, false)),
            );
            assert!(is_headless_deny(&mon, "tier.forbidden"), "{mon:?}");
        }

        #[test]
        fn monitor_start_auto_allow_still_asks_for_bash() {
            let cfg = tiers(&[("monitor_start", ToolTier::AutoAllow)]);
            let c = chain(None, &cfg, Box::new(HeadlessPolicy), true);
            let bash = c.check_with_approval("bash", &ls(), Some(&ctx(false, false)));
            assert!(asks(&bash), "{bash:?}");
            let mon = c.check_with_approval(
                "monitor_start",
                &json!({"command": "tail -f x"}),
                Some(&ctx(false, false)),
            );
            assert_eq!(mon, Approval::Decided(PolicyDecision::Allow), "{mon:?}");
        }

        #[test]
        fn profile_review_plus_default_single_request() {
            // B9: one Ask (the first is kept), not two.
            let c = chain(
                Some("review"),
                &HashMap::new(),
                Box::new(HeadlessPolicy),
                true,
            );
            let got = c.check_with_approval("bash", &ls(), Some(&ctx(false, false)));
            assert!(asks(&got), "{got:?}");
        }

        #[test]
        fn profile_orchestrate_unchanged() {
            // B10
            let with = chain(
                Some("orchestrate"),
                &HashMap::new(),
                Box::new(AllowAllPolicy),
                true,
            );
            let without = chain(
                Some("orchestrate"),
                &HashMap::new(),
                Box::new(AllowAllPolicy),
                false,
            );
            let c = ctx(false, false);
            let a = with.check_with_approval("bash", &ls(), Some(&c));
            assert_eq!(a, without.check_with_approval("bash", &ls(), Some(&c)));
            assert!(
                matches!(a, Approval::Decided(PolicyDecision::DenyTerminal { .. })),
                "{a:?}"
            );
        }

        #[test]
        fn allow_all_with_channel_asks() {
            // B12
            let c = chain(None, &HashMap::new(), Box::new(AllowAllPolicy), true);
            let got = c.check_with_approval("bash", &ls(), Some(&ctx(true, false)));
            assert!(asks(&got), "{got:?}");
        }

        #[test]
        fn non_command_tools_are_untouched_by_the_default() {
            let c = chain(None, &HashMap::new(), Box::new(HeadlessPolicy), true);
            for tool in ["read_file", "write_file", "edit_file", "grep_search"] {
                let got = c.check_with_approval(tool, &json!({}), Some(&ctx(false, false)));
                assert_eq!(got, Approval::Decided(PolicyDecision::Allow), "{tool}");
            }
        }

        #[test]
        fn no_channel_decisions_identical_matrix() {
            // B11: without --approval-channel every decision equals the pre-change chain
            // (no injected layer), over the whole matrix of contexts, tools and configs.
            let configs = [
                HashMap::new(),
                tiers(&[("bash", ToolTier::AutoAllow)]),
                tiers(&[("bash", ToolTier::Forbidden)]),
                tiers(&[("bash", ToolTier::RequireApproval)]),
                tiers(&[("write_file", ToolTier::RequireApproval)]),
            ];
            let cred_cmd = json!({"command": format!("cat {CRED}")});
            for profile in [None, Some("review"), Some("plan"), Some("orchestrate")] {
                for cfg in &configs {
                    for (creds, conf) in [(false, false), (true, false), (true, true)] {
                        for allow_all in [false, true] {
                            let pick = || -> Box<dyn PolicyEngine> {
                                if allow_all {
                                    Box::new(AllowAllPolicy)
                                } else {
                                    Box::new(HeadlessPolicy)
                                }
                            };
                            let new = chain(profile, cfg, pick(), false);
                            // The pre-change construction, spelled out.
                            let mut old = chela_policy::PolicyChain::new()
                                .push(chela_policy::GitSafetyPolicy)
                                .push(chela_policy::BudgetPolicy);
                            if let Some(p) = profile {
                                if let Some(t) = chela_policy::profile_tiers(p) {
                                    old = old.push(chela_policy::TierPolicy::new(
                                        t,
                                        chela_policy::profile_default_tier(p),
                                    ));
                                }
                            }
                            let ct =
                                chela_policy::TierPolicy::new(cfg.clone(), ToolTier::AutoAllow);
                            if !ct.is_empty() {
                                old = old.push(ct);
                            }
                            let old = old.push_boxed(pick());
                            let c = ctx(creds, conf);
                            for (tool, input) in [
                                ("bash", ls()),
                                ("bash", cred_cmd.clone()),
                                ("monitor_start", ls()),
                                ("write_file", json!({})),
                            ] {
                                assert_eq!(
                                    new.check_with_approval(tool, &input, Some(&c)),
                                    old.check_with_approval(tool, &input, Some(&c)),
                                    "profile={profile:?} cfg={cfg:?} creds={creds} conf={conf} \
                                     allow_all={allow_all} tool={tool}"
                                );
                            }
                        }
                    }
                }
            }
        }

        #[test]
        fn default_is_off_without_the_channel() {
            assert!(approval_default_for_commands(false, &HashMap::new()).is_none());
            assert!(approval_default_for_commands(true, &HashMap::new()).is_some());
        }

        #[test]
        fn startup_warns_bash_unavailable_under_approval_channel() {
            let msg = bash_unavailable_notice(
                true,
                PolicyChoice::Headless,
                &ctx(true, false),
                false,
                None,
            )
            .expect("notice");
            assert!(msg.contains("Start with --sandbox"), "{msg}");
            assert!(msg.contains("on disk or in the environment"), "{msg}");
            assert!(msg.contains("chela#24"), "{msg}");
        }

        #[test]
        fn notice_omits_start_with_sandbox_when_sandbox_was_requested() {
            let msg = bash_unavailable_notice(
                true,
                PolicyChoice::Headless,
                &ctx(true, false),
                true,
                Some("namespace probe failed"),
            )
            .expect("notice");
            assert!(!msg.contains("Start with --sandbox"), "{msg}");
            assert!(msg.contains("was requested"), "{msg}");
            assert!(msg.contains("namespace probe failed"), "{msg}");
            let plain = bash_unavailable_notice(
                true,
                PolicyChoice::Headless,
                &ctx(true, false),
                false,
                None,
            )
            .expect("notice");
            assert!(plain.contains("Start with --sandbox"), "{plain}");
        }

        /// chela#1261: a config preset with no CLI flag is still a requested sandbox.
        #[test]
        fn notice_omits_start_with_sandbox_when_only_the_config_preset_is_set() {
            let requested = sandbox_requested(None, Some(SandboxPreset::ReadOnly));
            assert!(requested);
            assert!(!sandbox_requested(None, None));
            let msg = bash_unavailable_notice(
                true,
                PolicyChoice::Headless,
                &ctx(true, false),
                requested,
                Some("namespace probe failed"),
            )
            .expect("notice");
            assert!(!msg.contains("Start with --sandbox"), "{msg}");
            assert!(msg.contains("was requested"), "{msg}");
            assert!(msg.contains("namespace probe failed"), "{msg}");
        }

        #[test]
        fn no_notice_without_channel_or_when_bash_is_askable() {
            let c = ctx(true, false);
            assert!(
                bash_unavailable_notice(false, PolicyChoice::Headless, &c, false, None).is_none()
            );
            assert!(bash_unavailable_notice(
                true,
                PolicyChoice::Headless,
                &ctx(true, true),
                false,
                None
            )
            .is_none());
            assert!(bash_unavailable_notice(
                true,
                PolicyChoice::Headless,
                &ctx(false, false),
                false,
                None
            )
            .is_none());
            assert!(
                bash_unavailable_notice(true, PolicyChoice::AllowAll, &c, false, None).is_none()
            );
        }
    }

    #[test]
    fn agent_bridge_wraps_hooks_without_mcp() {
        use super::{
            AllowAllPolicy, Arc, ChelaToolExecutor, HookEngine, HooksSection, PolicyContext,
        };
        // chela#858 B2 + chela#859 B5: with hooks configured, the no-MCP bridge
        // carries PreToolUse (deny stops the call) AND PostToolUse (fires once).
        use chela_kernel::BridgeToolHandler as _;
        let root = agent_bridge_scratch("hooks");
        let post_log = root.join("post.log");
        let post = agent_bridge_hook(format!("cat >> '{0}'; echo >> '{0}'", post_log.display()));

        // PostToolUse only → has_hooks() is true; the call runs and the hook fires.
        let engine = HookEngine::new(HooksSection {
            post_tool_use: vec![post.clone()],
            ..Default::default()
        });
        let mut bridge = super::build_agent_bridge(
            ChelaToolExecutor::new(),
            Box::new(AllowAllPolicy),
            &engine,
            PolicyContext::default(),
            Arc::new(chela_kernel::approval::ApprovalChannel::default()),
        );
        let (marker, input) = agent_bridge_touch(&root);
        let result = bridge.call_tool("bash", &input);
        assert!(
            matches!(result, chela_kernel::BridgeCallResult::Ok(_)),
            "{result:?}"
        );
        assert!(marker.exists());
        let lines = std::fs::read_to_string(&post_log).unwrap_or_default();
        assert_eq!(
            lines.lines().filter(|l| !l.trim().is_empty()).count(),
            1,
            "PostToolUse fires once on the no-MCP bridge: {lines:?}"
        );

        // PreToolUse deny hook → the call is denied and never runs.
        let root = agent_bridge_scratch("hooks-deny");
        let engine = HookEngine::new(HooksSection {
            pre_tool_use: vec![agent_bridge_hook("echo nope-858; exit 1".to_string())],
            ..Default::default()
        });
        let mut bridge = super::build_agent_bridge(
            ChelaToolExecutor::new(),
            Box::new(AllowAllPolicy),
            &engine,
            PolicyContext::default(),
            Arc::new(chela_kernel::approval::ApprovalChannel::default()),
        );
        let (marker, input) = agent_bridge_touch(&root);
        let result = bridge.call_tool("bash", &input);
        assert!(
            matches!(result, chela_kernel::BridgeCallResult::PolicyDenied { .. }),
            "{result:?}"
        );
        assert!(!marker.exists(), "a hook-denied call never runs");
    }

    /// chela#752: an unpriced model id is named in the warning, once per id.
    #[test]
    fn unpriced_model_is_named_once_per_id() {
        let mut seen = std::collections::HashSet::new();
        let first = super::unpriced_model_warning(&mut seen, "claud-sonet-5").expect("first sight");
        assert!(first.contains("model=claud-sonet-5"), "{first}");
        assert!(first.contains("n/a"), "{first}");
        assert_eq!(
            super::unpriced_model_warning(&mut seen, "claud-sonet-5"),
            None
        );
        assert!(super::unpriced_model_warning(&mut seen, "other-model").is_some());
    }

    /// chela#752: a priced model costs at its rate; an unpriced one is `None`, not $0.
    #[test]
    fn call_cost_is_none_only_for_an_unpriced_model() {
        let usage = chela_context::TokenUsage {
            input_tokens: 1_000_000,
            output_tokens: 0,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        };
        let sonnet = super::call_cost_usd(usage, "claude-sonnet-5-5", None).expect("priced");
        assert!((sonnet - 2.0).abs() < 1e-9, "{sonnet}");
        assert_eq!(super::call_cost_usd(usage, "no-such-model", None), None);
    }

    /// chela#758/#869: a cost is `None`, never 0, when calls were made and none could be
    /// priced, and an unpriced or usage-missing call marks every total that leaves it out.
    #[test]
    fn ledger_never_prices_what_it_could_not_count() {
        let ledger = super::UsageLedger::default();
        let call = chela_context::TokenUsage {
            input_tokens: 1_000_000,
            ..Default::default()
        };
        let sonnet = Some("claude-sonnet-5-5");
        ledger.add(sonnet, None);
        let (missing, cost) = ledger.end_turn();
        assert_eq!(
            missing.map(|t| (t.calls, t.usage_missing_calls)),
            Some((1, 1))
        );
        assert_eq!(cost, None, "an all-missing turn has no cost");
        ledger.add(Some("no-such-model"), Some(&call));
        let (unpriced, cost) = ledger.end_turn();
        assert_eq!((unpriced.map(|t| t.unpriced_calls), cost), (Some(1), None));
        ledger.add(sonnet, Some(&call));
        ledger.add(sonnet, None);
        let (priced, cost) = ledger.end_turn();
        assert_eq!(priced.map(|t| t.unpriced_calls), Some(0));
        assert!((cost.expect("priced") - 2.0).abs() < 1e-9);
        let (task, task_cost) = ledger.end_task();
        let task = task.expect("task sums");
        assert_eq!(
            (task.calls, task.usage_missing_calls, task.unpriced_calls),
            (4, 2, 1)
        );
        assert!(
            (task_cost.expect("partly priced") - 2.0).abs() < 1e-9,
            "the sum of its calls' costs"
        );
        let (process, process_cost) = ledger.process();
        assert_eq!(process.map(|t| t.unpriced_calls), Some(1));
        assert!((process_cost.expect("partly priced") - 2.0).abs() < 1e-9);
        let (none, nothing) = ledger.end_task();
        assert_eq!(
            (none, nothing),
            (None, Some(0.0)),
            "a task with no call cost $0"
        );
    }

    /// chela#868: each call is priced at the model its event names, not at the turn's
    /// `model_for_pricing`; a call naming no model is unpriced (the kernel's rule too), and
    /// it is closed with its turn or task, never carried into the next one.
    #[test]
    fn ledger_prices_each_call_at_its_serving_model() {
        let ledger = super::UsageLedger::default();
        let call = chela_context::TokenUsage {
            input_tokens: 1_000_000,
            ..Default::default()
        };
        // A fallback switch mid-turn: Sonnet ($2) served one call, Opus 4.6 ($5) the next.
        ledger.add(Some("claude-sonnet-5-5"), Some(&call));
        ledger.add(Some("claude-opus-4-6"), Some(&call));
        // A model-less call is unpriced: no model is invented for it.
        ledger.add(None, Some(&call));
        let (turn, cost) = ledger.end_turn();
        assert_eq!(turn.map(|t| (t.calls, t.unpriced_calls)), Some((3, 1)));
        assert!((cost.expect("priced") - 7.0).abs() < 1e-9, "{cost:?}");
        // An unpriced primary with a priced fallback: only the fallback call is in the cost.
        ledger.add(Some("no-such-model"), Some(&call));
        ledger.add(Some("claude-sonnet-5-5"), Some(&call));
        let (turn, cost) = ledger.end_turn();
        assert_eq!(turn.map(|t| t.unpriced_calls), Some(1));
        assert!((cost.expect("partly priced") - 2.0).abs() < 1e-9);
        let (task, task_cost) = ledger.end_task();
        assert!((task_cost.expect("priced") - 9.0).abs() < 1e-9);
        assert_eq!(
            super::task_cost_label(task_cost, task.as_ref()),
            "$9.00 + n/a"
        );
        // A model-less call whose turn never closed (an error path) is in its own task as
        // unpriced, and the next task starts clean.
        ledger.add(None, Some(&call));
        let (task, task_cost) = ledger.end_task();
        assert_eq!(task.map(|t| t.unpriced_calls), Some(1));
        assert_eq!(task_cost, None);
        let _ = ledger.end_turn();
        ledger.add(Some("claude-sonnet-5-5"), Some(&call));
        let (next, next_cost) = ledger.end_task();
        assert_eq!(next.map(|t| (t.calls, t.unpriced_calls)), Some((1, 0)));
        assert!((next_cost.expect("exact") - 2.0).abs() < 1e-9);
    }

    /// chela#880: the worker result's cost is the ledger's task pair — unknown is `None`
    /// with counters, never an invented or zero figure.
    #[test]
    fn worker_cost_comes_from_the_ledger_pair() {
        let ledger = super::UsageLedger::default();
        let call = chela_context::TokenUsage {
            input_tokens: 1_000,
            output_tokens: 2_000,
            cache_creation_input_tokens: 3,
            cache_read_input_tokens: 4,
        };
        ledger.add(Some("no-such-model"), Some(&call));
        ledger.add(Some("no-such-model"), None);
        let _ = ledger.end_turn();
        let (task, usd) = ledger.end_task();
        let unknown = super::cost_summary(task.as_ref(), usd);
        assert_eq!(unknown.usd, None, "unknown, not $0");
        assert_eq!(
            (unknown.unpriced_calls, unknown.usage_missing_calls),
            (1, 1)
        );
        assert_eq!(
            (
                unknown.input_tokens,
                unknown.output_tokens,
                unknown.cache_creation_tokens,
                unknown.cache_read_tokens
            ),
            (1_000, 2_000, 3, 4)
        );
        // An unpriced primary that switched to a priced fallback reports the fallback's spend
        // only, flagged partial — not the whole task repriced at either model.
        ledger.add(Some("no-such-model"), Some(&call));
        ledger.add(Some("claude-sonnet-5-5"), Some(&call));
        let _ = ledger.end_turn();
        let (task, usd) = ledger.end_task();
        let partial = super::cost_summary(task.as_ref(), usd);
        let sonnet = super::call_cost_usd(call, "claude-sonnet-5-5", None).expect("priced");
        assert!(
            partial.usd.is_some_and(|c| (c - sonnet).abs() < 1e-12),
            "{partial:?}"
        );
        assert_eq!(partial.unpriced_calls, 1);
        assert_eq!(
            super::cost_summary(None, Some(0.0)),
            chela_context::worker_result::CostSummary::ZERO,
            "no call: the zero-call error path and the startup failure write one shape"
        );
    }

    /// chela#863/#869: the task separator's cost label — never an invented Opus-rate price for
    /// calls whose model has no known pricing, and `+ n/a` whenever some spend is not in it.
    #[test]
    fn task_cost_label_covers_boundary_cases() {
        let label = |usd: f64, u: chela_transport::UsageTotals| {
            super::task_cost_label(u.known_cost(usd), Some(&u))
        };
        let totals = |calls, usage_missing_calls, unpriced_calls| chela_transport::UsageTotals {
            calls,
            usage_missing_calls,
            unpriced_calls,
            ..Default::default()
        };
        // All calls unpriced -> "n/a", whatever `usd` holds.
        assert_eq!(label(0.0, totals(3, 0, 3)), "n/a");
        // Some calls unpriced -> priced-only total plus "n/a".
        assert_eq!(label(1.23, totals(3, 0, 2)), "$1.23 + n/a");
        // All calls priced -> plain dollar amount.
        assert_eq!(label(1.23, totals(2, 0, 0)), "$1.23");
        // No usage at all (e.g. a delivery-failure boundary before any call) -> "$0.00".
        assert_eq!(super::task_cost_label(Some(0.0), None), "$0.00");
        assert_eq!(label(0.0, totals(0, 0, 0)), "$0.00");
        // Unpriced plus usage-missing calls, none priced -> "n/a", not "$0.00 + n/a".
        assert_eq!(label(0.0, totals(3, 1, 2)), "n/a");
        // One counted call priced -> dollar total plus "n/a".
        assert_eq!(label(1.23, totals(3, 1, 1)), "$1.23 + n/a");
        // chela#869: usage-missing calls alone leave spend out of the figure too.
        assert_eq!(label(1.23, totals(2, 1, 0)), "$1.23 + n/a");
        assert_eq!(
            label(0.0, totals(2, 2, 0)),
            "n/a",
            "all-missing is unknown, not $0"
        );
    }

    /// chela#473: the subscription flag must not hijack a GLM/OpenAI/Codex primary.
    #[test]
    fn subscription_auth_is_anthropic_only() {
        assert!(super::subscription_auth_applies("claude-sonnet-5"));
        assert!(super::subscription_auth_applies("agent/claude-opus-4-6"));
        assert!(!super::subscription_auth_applies("glm-5.2"));
        assert!(!super::subscription_auth_applies("gpt-5.5"));
        assert!(!super::subscription_auth_applies("chatgpt-codex/gpt-5.5"));
    }

    // ---- chela#560 (AC4): the AC7 measurement instrument ----

    #[test]
    fn cache_hit_pct_math() {
        use super::cache_hit_pct;
        use chela_context::TokenUsage;
        // 800 read / (0 + 200 + 800) = 80%.
        let u = TokenUsage {
            input_tokens: 0,
            output_tokens: 0,
            cache_creation_input_tokens: 200,
            cache_read_input_tokens: 800,
        };
        assert_eq!(cache_hit_pct(&u), 80);
        // All read = 100%.
        let u = TokenUsage {
            input_tokens: 0,
            output_tokens: 0,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 500,
        };
        assert_eq!(cache_hit_pct(&u), 100);
        // All uncached (broken cache deploy) = 0% — the case the round-1
        // review said must be VISIBLE, not silent.
        let u = TokenUsage {
            input_tokens: 1000,
            output_tokens: 0,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        };
        assert_eq!(cache_hit_pct(&u), 0);
        // Nothing at all = 0, no divide-by-zero.
        let u = TokenUsage::default();
        assert_eq!(cache_hit_pct(&u), 0);
    }

    use super::delegation_callback_outcome;
    use super::interactive_error_advice;
    use super::select_retry_task;
    use super::{
        build_policy_context, classify_line, exit_code_for_completed_turn,
        exit_outcome_for_turn_error, known_credential_paths, path_might_hold_credentials,
        resolve_format, resolve_policy_choice, run_turn_catching_panic, status_for,
        stop_reason_for, today, truncate_prompt, validate_result_path, Cli, CommonOptions,
        LineAction, OneShotOptions, OutputFormat, PolicyChoice, TurnEnd, PROMPT_LOG_LIMIT,
    };
    use super::{call_cost_usd, UsageLedger};
    use chela_kernel::{RuntimeError, TaskOutcome, TaskState, TokenUsage, TurnSummary};
    use chela_transport::ExitCode;

    /// `Cli::parse` now does the contract §4 default-registry filesystem lookup; on a host
    /// where that file exists (this feature's own target hosts, §2) tests asserting
    /// `registry: None` would fail — CI was only green because CI containers lack it. Pin
    /// `XDG_CONFIG_HOME` to an empty scratch dir once, and clear `CHELA_MODEL_REGISTRY`.
    fn sandbox_registry_lookup() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let scratch =
                std::env::temp_dir().join(format!("chela-test-xdg-{}", std::process::id()));
            std::fs::create_dir_all(&scratch).expect("scratch xdg dir");
            std::env::set_var("XDG_CONFIG_HOME", &scratch);
            std::env::remove_var("CHELA_MODEL_REGISTRY");
        });
    }

    fn args(list: &[&str]) -> Vec<String> {
        sandbox_registry_lookup();
        list.iter().map(|s| (*s).to_string()).collect()
    }

    /// chela#651 P1b (review r1 #688): the composite forwards `on_approval_request`
    /// to both observers instead of falling to the trait's no-op default.
    #[test]
    fn the_composite_observer_forwards_approval_requests() {
        use std::sync::{Arc, Mutex};
        struct Recording(Arc<Mutex<Vec<String>>>);
        impl chela_kernel::TurnObserver for Recording {
            fn on_approval_request(&mut self, request: &chela_kernel::approval::ApprovalRequest) {
                self.0.lock().unwrap().push(request.id.clone());
            }
        }
        let (a, b) = (
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(Vec::new())),
        );
        let mut composite = super::CompositeObserver {
            a: Box::new(Recording(a.clone())),
            b: Box::new(Recording(b.clone())),
        };
        let request = chela_kernel::approval::ApprovalRequest::new(
            "approval-0".to_string(),
            "bash",
            &serde_json::json!({"command": "ls"}),
            "tier.approval-required",
            "needs approval",
        );
        chela_kernel::TurnObserver::on_approval_request(&mut composite, &request);
        assert_eq!(*a.lock().unwrap(), ["approval-0"]);
        assert_eq!(*b.lock().unwrap(), ["approval-0"]);
    }

    /// chela#957: a provider warning reaches both composed observers.
    #[test]
    fn the_composite_observer_forwards_provider_warnings() {
        use std::sync::{Arc, Mutex};
        struct Recording(Arc<Mutex<Vec<String>>>);
        impl chela_kernel::TurnObserver for Recording {
            fn on_provider_warning(&mut self, message: &str) {
                self.0.lock().unwrap().push(message.to_string());
            }
        }
        let (a, b) = (
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(Vec::new())),
        );
        let mut composite = super::CompositeObserver {
            a: Box::new(Recording(a.clone())),
            b: Box::new(Recording(b.clone())),
        };
        chela_kernel::TurnObserver::on_provider_warning(&mut composite, "dropped delta");
        assert_eq!(*a.lock().unwrap(), ["dropped delta"]);
        assert_eq!(*b.lock().unwrap(), ["dropped delta"]);
    }

    struct ClosedSink(std::io::ErrorKind);
    impl std::io::Write for ClosedSink {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(self.0, "sink closed"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::new(self.0, "sink closed"))
        }
    }

    /// chela#1132: only a would-be success is turned Internal by a lost warning.
    #[test]
    fn a_lost_warning_only_turns_success_into_internal() {
        use chela_transport::ExitCode as E;
        assert_eq!(super::final_exit_code(E::Clean, false, true), E::Internal);
        assert_eq!(super::final_exit_code(E::Clean, false, false), E::Clean);
        for kept in [E::ContextExhausted, E::Migrated, E::TaskFailed] {
            assert_eq!(super::final_exit_code(kept, false, true), kept);
            assert_eq!(super::final_exit_code(kept, true, true), E::Internal);
        }
    }

    /// chela#1132: a stderr write that fails is recorded on the emitter, not dropped; a
    /// broken pipe is not a loss.
    #[test]
    fn stream_observer_records_a_lost_warning_write() {
        let mk = || super::StreamObserver {
            emitter: chela_transport::StreamEmitter::new(
                Box::new(ClosedSink(std::io::ErrorKind::BrokenPipe)),
                "test-agent",
            ),
            context_gauge: Default::default(),
            usage: Default::default(),
            redactor: chela_context::redactor::SecretRedactor::new(&Default::default()),
            partial: None,
            wire_emitted: false,
        };
        let mut broken_pipe = mk();
        broken_pipe.warn_to(&mut ClosedSink(std::io::ErrorKind::BrokenPipe), "w");
        assert!(!broken_pipe.emitter.delivery_failed());
        let mut lost = mk();
        lost.warn_to(&mut ClosedSink(std::io::ErrorKind::StorageFull), "w");
        assert!(lost.emitter.delivery_failed());
    }

    /// chela#1126: a warning that cannot be delivered as an event falls back to a scrubbed
    /// stderr line, naming the I/O error unless the pipe merely broke; a delivered one
    /// prints nothing.
    #[test]
    fn an_undeliverable_provider_warning_falls_back_to_a_scrubbed_stderr_line() {
        let failing = chela_transport::StreamEmitter::new(
            Box::new(ClosedSink(std::io::ErrorKind::Other)),
            "test-agent",
        );
        let lines = super::provider_warning_fallback(&failing, "slow\u{1b}[2J down".to_string());
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[0].starts_with("chela: failed to emit event:")
                && lines[0].contains("sink closed"),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("provider warning") && lines[1].contains("slow"),
            "{lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains('\u{1b}')), "{lines:?}");
        assert!(failing.delivery_failed(), "the loss is also recorded");

        let broken = chela_transport::StreamEmitter::new(
            Box::new(ClosedSink(std::io::ErrorKind::BrokenPipe)),
            "test-agent",
        );
        let lines = super::provider_warning_fallback(&broken, "gone".to_string());
        assert_eq!(
            lines.len(),
            1,
            "a broken pipe prints only the warning: {lines:?}"
        );
        assert!(lines[0].contains("provider warning") && lines[0].contains("gone"));
        assert!(
            !broken.delivery_failed(),
            "a broken pipe is not a delivery failure"
        );

        let recorder = std::sync::Arc::new(EventRecorder::new());
        let working = chela_transport::StreamEmitter::new(
            Box::new(WriteInto(std::sync::Arc::clone(&recorder))),
            "test-agent",
        );
        assert!(super::provider_warning_fallback(&working, "ok".to_string()).is_empty());
    }

    /// Runs `f` with fd 2 pointing at a temp file and returns what was written to it.
    /// Only direct `io::stderr()` writes land there (the harness captures `eprintln!`), which
    /// is what the warning paths use; callers filter by a unique marker.
    #[cfg(unix)]
    fn capture_fd2(f: impl FnOnce()) -> String {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        /// Puts fd 2 back when dropped, also when `f` panics.
        struct Restore(libc::c_int);
        impl Drop for Restore {
            fn drop(&mut self) {
                // SAFETY: dup2/close on this process's own descriptors.
                unsafe {
                    libc::dup2(self.0, 2);
                    libc::close(self.0);
                }
            }
        }
        let _guard = LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A private (0600), uniquely named file, removed on drop.
        let file = tempfile::NamedTempFile::new().expect("capture file");
        let fd = std::os::fd::AsRawFd::as_raw_fd(file.as_file());
        // SAFETY: dup/dup2 on this process's own descriptors; the guard restores fd 2.
        let saved = unsafe { libc::dup(2) };
        assert!(saved >= 0);
        {
            let _restore = Restore(saved);
            unsafe { libc::dup2(fd, 2) };
            f();
        }
        std::fs::read_to_string(file.path()).unwrap_or_default()
    }

    /// B37 review: a known value split by a bidi or escape character is rejoined by the
    /// sanitiser before the redactor runs, so it is redacted on the text-mode warning line.
    #[test]
    fn a_known_value_split_by_bidi_is_redacted_in_a_provider_warning() {
        let known = format!("vk{}", "u".repeat(20));
        let secrets: std::collections::HashMap<String, String> =
            [("VK".to_string(), known.clone())].into();
        let observer = super::TextObserver {
            renderer: std::sync::Arc::new(std::sync::Mutex::new(
                chela_transport::text::TextRenderer::new(),
            )),
            tool_starts: std::collections::HashMap::new(),
            redactor: chela_context::redactor::SecretRedactor::new(&secrets),
        };
        let (head, tail) = known.split_at(10);
        for mid in ['\u{202E}', '\u{200B}'] {
            let line = observer.provider_warning_text(&format!("x {head}{mid}{tail} y"));
            assert!(!line.contains(&known) && !line.contains(head), "{line:?}");
            assert!(line.contains("[REDACTED:VK]"), "{line:?}");
        }
    }

    /// B37 (#1075): the text-mode provider-warning line, through a real fd-2 write: one
    /// line, prefixed, redacted (known value + credential shape) and control-free.
    #[cfg(unix)]
    #[test]
    fn the_text_observer_provider_warning_reaches_stderr_redacted() {
        use chela_kernel::TurnObserver;
        let known = format!("vk{}", "t".repeat(20));
        let ghp = format!("ghp_{}", "N".repeat(36));
        let secrets: std::collections::HashMap<String, String> =
            [("VK".to_string(), known.clone())].into();
        let mut observer = super::TextObserver {
            renderer: std::sync::Arc::new(std::sync::Mutex::new(
                chela_transport::text::TextRenderer::new(),
            )),
            tool_starts: std::collections::HashMap::new(),
            redactor: chela_context::redactor::SecretRedactor::new(&secrets),
        };
        let message = format!("B37MARK slow\u{1b}[2J\u{202E} {known} {ghp}");
        let text = capture_fd2(|| observer.on_provider_warning(&message));
        let marked: Vec<&str> = text.lines().filter(|l| l.contains("B37MARK")).collect();
        assert_eq!(marked.len(), 1, "{text:?}");
        assert!(
            marked[0].starts_with("[chela] provider warning: B37MARK"),
            "{text:?}"
        );
        assert!(
            !text.contains(&known) && !text.contains(&ghp) && !text.contains('\u{1b}'),
            "{text:?}"
        );
        assert!(!text.contains('\u{202E}'), "{text:?}");
        assert!(marked[0].contains("[REDACTED:"), "{text:?}");
    }

    /// B37 (#1129): a null auth key nested in an array or object keeps the structure when a
    /// sibling secret is redacted.
    #[test]
    fn redact_tool_input_null_auth_nested_keeps_structure() {
        let red = chela_context::redactor::SecretRedactor::new(&Default::default());
        let ghp = format!("ghp_{}", "G".repeat(36));
        for input in [
            format!(r#"[{{"authorization":null,"cmd":"echo {ghp}"}}]"#),
            format!(r#"{{"a":{{"x-api-key":null,"c":"{ghp}"}}}}"#),
        ] {
            let out = super::redact_tool_input(&red, &input);
            let v: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
            assert_eq!(v.is_array(), input.starts_with('['), "{out}");
            assert!(!v.is_string() && !out.contains(&ghp), "{out}");
        }
    }

    /// chela#1126 review: under `-v` with stream-json the session observer is the stream
    /// observer plus `VerboseObserver`. A delivered warning prints nothing; an undelivered
    /// one prints exactly once, and a known value that is not credential-shaped is redacted.
    #[cfg(unix)]
    #[test]
    fn a_verbose_stream_session_prints_an_undelivered_warning_once_and_redacted() {
        let secret = format!("plain{}", "q".repeat(20));
        let secrets: std::collections::HashMap<String, String> =
            [("MY_SECRET".to_string(), secret.clone())].into();
        let redactor = chela_context::redactor::SecretRedactor::new(&secrets);
        let composite = |emitter: chela_transport::StreamEmitter| {
            let stream = super::StreamObserver {
                emitter,
                context_gauge: std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0)),
                usage: UsageLedger::default(),
                redactor: redactor.clone(),
                partial: None,
                wire_emitted: false,
            };
            let out: super::SharedWriter =
                std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
            super::CompositeObserver {
                a: Box::new(stream),
                b: Box::new(super::VerboseObserver::new(redactor.clone(), out)),
            }
        };
        let message = format!("B35MARK slow {secret}");

        let recorder = std::sync::Arc::new(EventRecorder::new());
        let mut delivered = composite(chela_transport::StreamEmitter::new(
            Box::new(WriteInto(std::sync::Arc::clone(&recorder))),
            "test-agent",
        ));
        let text = capture_fd2(|| {
            chela_kernel::TurnObserver::on_provider_warning(&mut delivered, &message);
        });
        assert!(
            !text.lines().any(|l| l.contains("B35MARK")),
            "delivered: no stderr line: {text:?}"
        );
        assert_eq!(recorder.events().count(), 1);

        let mut failed = composite(chela_transport::StreamEmitter::new(
            Box::new(ClosedSink(std::io::ErrorKind::Other)),
            "test-agent",
        ));
        let text = capture_fd2(|| {
            chela_kernel::TurnObserver::on_provider_warning(&mut failed, &message);
        });
        let marked: Vec<&str> = text.lines().filter(|l| l.contains("B35MARK")).collect();
        assert_eq!(marked.len(), 1, "{text:?}");
        assert!(
            !text.contains(&secret) && marked[0].contains("[REDACTED:MY_SECRET]"),
            "{text:?}"
        );
    }

    /// chela#957: StreamObserver emits a provider warning as a non-fatal
    /// structured `error` event.
    #[test]
    fn the_stream_observer_emits_provider_warnings() {
        let recorder = std::sync::Arc::new(EventRecorder::new());
        let emitter = chela_transport::StreamEmitter::new(
            Box::new(WriteInto(std::sync::Arc::clone(&recorder))),
            "test-agent",
        );
        let mut observer = super::StreamObserver {
            emitter,
            context_gauge: std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0)),
            usage: UsageLedger::default(),
            redactor: chela_context::redactor::SecretRedactor::new(&Default::default()),
            partial: None,
            wire_emitted: false,
        };
        chela_kernel::TurnObserver::on_provider_warning(&mut observer, "dropped delta");
        let events: Vec<serde_json::Value> = recorder.events().collect();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["type"], "error");
        assert_eq!(events[0]["code"], "provider_warning");
        assert_eq!(events[0]["fatal"], false);
        assert_eq!(events[0]["message"], "dropped delta");
    }

    /// chela#1042/#1043: a `StreamObserver` over a recording emitter whose redactor knows
    /// `known` as `(name, value)` secrets; `log` swaps in the event-log file emitter (its stdout is the real one).
    fn redacting_stream_observer(
        known: &[(&str, &str)],
        log: Option<&std::path::Path>,
    ) -> (super::StreamObserver, std::sync::Arc<EventRecorder>) {
        let recorder = std::sync::Arc::new(EventRecorder::new());
        let emitter = match log {
            Some(path) => {
                chela_transport::StreamEmitter::with_log_file(path, "test-agent").expect("log file")
            }
            None => chela_transport::StreamEmitter::new(
                Box::new(WriteInto(std::sync::Arc::clone(&recorder))),
                "test-agent",
            ),
        };
        let secrets: std::collections::HashMap<String, String> = known
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let observer = super::StreamObserver {
            emitter,
            context_gauge: std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0)),
            usage: UsageLedger::default(),
            redactor: chela_context::redactor::SecretRedactor::new(&secrets),
            partial: None,
            wire_emitted: false,
        };
        (observer, recorder)
    }

    /// chela#1192 K1: with `--include-partial-messages` the deltas go out as `message_delta`
    /// events, redacted, and add up to the final `message`; through a `CompositeObserver` the
    /// hooks still arrive (chela#627 wrapper trap); a failed stream drops what it buffered.
    #[test]
    fn message_delta_events_are_redacted_and_add_up_to_the_message() {
        use chela_kernel::TurnObserver;
        let known = format!("plain{}", "z".repeat(20));
        let (mut observer, recorder) = redacting_stream_observer(&[("K", &known)], None);
        observer.partial = Some(chela_context::redactor::StreamingRedactor::new(
            observer.redactor.clone(),
        ));
        let full = format!("one\nkey {known} end\ntail");
        let mut composite = super::CompositeObserver {
            a: Box::new(observer),
            b: Box::new(chela_kernel::NoopObserver),
        };
        for chunk in [&full[..6], &full[6..20], &full[20..]] {
            composite.on_text_delta(chunk);
        }
        composite.on_text_stream_end(true);
        composite.on_assistant_text(&full);
        let events: Vec<serde_json::Value> = recorder.events().collect();
        let deltas: String = events
            .iter()
            .filter(|e| e["type"] == "message_delta")
            .map(|e| e["text"].as_str().unwrap().to_string())
            .collect();
        let message = events
            .iter()
            .find(|e| e["type"] == "message")
            .expect("message");
        assert!(!deltas.contains(&known), "{deltas}");
        assert_eq!(deltas, message["text"].as_str().unwrap());
        let first = events.iter().position(|e| e["type"] == "message_delta");
        let last = events.iter().position(|e| e["type"] == "message");
        assert!(first < last, "deltas precede the message: {events:?}");
    }

    /// chela#1192 K1: the default wire is unchanged — no `message_delta` without the flag — and
    /// a failed stream emits nothing for what it buffered.
    #[test]
    fn message_delta_is_off_by_default_and_a_failed_stream_emits_nothing() {
        use chela_kernel::TurnObserver;
        let (mut off, recorder) = redacting_stream_observer(&[], None);
        off.on_text_delta("hello\nworld\n");
        off.on_text_stream_end(true);
        assert_eq!(recorder.events().count(), 0);

        let (mut on, recorder) = redacting_stream_observer(&[], None);
        on.partial = Some(chela_context::redactor::StreamingRedactor::new(
            on.redactor.clone(),
        ));
        on.on_text_delta("partial no newline");
        on.on_text_stream_end(false);
        on.on_text_stream_end(true);
        assert_eq!(recorder.events().count(), 0);
    }

    /// chela#1192 K1: a failed or retried call that already emitted `message_delta` is
    /// retracted on the wire with one `message_delta_reset`; nothing emitted, nothing retracted.
    #[test]
    fn discarded_stream_after_emitted_text_emits_one_reset() {
        use chela_kernel::TurnObserver;
        let (mut on, recorder) = redacting_stream_observer(&[], None);
        on.partial = Some(chela_context::redactor::StreamingRedactor::new(
            on.redactor.clone(),
        ));
        on.on_text_delta("held, no newline");
        on.on_text_stream_end(false);
        assert_eq!(
            recorder.events().count(),
            0,
            "nothing emitted, nothing to retract"
        );
        on.on_text_delta("sent line\nheld");
        on.on_text_stream_end(false);
        on.on_text_stream_end(false);
        let kinds: Vec<String> = recorder
            .events()
            .map(|e| e["type"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(kinds, ["message_delta", "message_delta_reset"]);
    }

    /// chela#1192 K1: `finish()` clears the redactor's own record, so a retraction after the
    /// completed stream fails validation, or after a block boundary, must still reset once.
    #[test]
    fn retraction_after_finish_still_resets_once() {
        use chela_kernel::TurnObserver;
        let kinds = |recorder: &EventRecorder| -> Vec<String> {
            recorder
                .events()
                .map(|e| e["type"].as_str().unwrap().to_string())
                .collect()
        };
        // completed stream, then the response fails validation
        let (mut on, recorder) = redacting_stream_observer(&[], None);
        on.partial = Some(chela_context::redactor::StreamingRedactor::new(
            on.redactor.clone(),
        ));
        on.on_text_delta("sent line\ntail");
        on.on_text_stream_end(true);
        on.on_text_discard();
        on.on_text_discard();
        assert_eq!(
            kinds(&recorder),
            ["message_delta", "message_delta", "message_delta_reset"]
        );
        // a block boundary, then the attempt is abandoned
        let (mut on, recorder) = redacting_stream_observer(&[], None);
        on.partial = Some(chela_context::redactor::StreamingRedactor::new(
            on.redactor.clone(),
        ));
        on.on_text_delta("block one\n");
        on.on_text_block_end();
        // No new text after the boundary: only the block-end path's `wire_emitted` can reset.
        on.on_text_discard();
        assert_eq!(kinds(&recorder), ["message_delta", "message_delta_reset"]);
        assert_eq!(
            kinds(&recorder)
                .iter()
                .filter(|k| *k == "message_delta_reset")
                .count(),
            1
        );
        // a delivered `message` supersedes the previews: a later discard sends nothing
        let (mut on, recorder) = redacting_stream_observer(&[], None);
        on.partial = Some(chela_context::redactor::StreamingRedactor::new(
            on.redactor.clone(),
        ));
        on.on_text_delta("done line\n");
        on.on_text_stream_end(true);
        on.on_assistant_text("done line\n");
        on.on_text_discard();
        assert!(!kinds(&recorder).contains(&"message_delta_reset".to_string()));
    }

    /// chela#1192 K1 B26/B30: `on_text_discard` retracts mid-call, and the next attempt's text
    /// then streams from a clean buffer; a later call with no discard sends no reset.
    #[test]
    fn discard_between_attempts_resets_once_and_the_next_attempt_is_clean() {
        use chela_kernel::TurnObserver;
        let (mut on, recorder) = redacting_stream_observer(&[], None);
        on.partial = Some(chela_context::redactor::StreamingRedactor::new(
            on.redactor.clone(),
        ));
        on.on_text_delta("first attempt\ntail");
        on.on_text_discard();
        on.on_text_discard();
        on.on_text_delta("second attempt\n");
        on.on_text_stream_end(true);
        let seen: Vec<(String, String)> = recorder
            .events()
            .map(|e| {
                (
                    e["type"].as_str().unwrap().to_string(),
                    e["text"].as_str().unwrap_or("").to_string(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                ("message_delta".to_string(), "first attempt\n".to_string()),
                ("message_delta_reset".to_string(), String::new()),
                ("message_delta".to_string(), "second attempt\n".to_string()),
            ]
        );
    }

    /// chela#1192 K1 B31 + multi-block: a secret split across two attempts never appears (the
    /// discard resets the redactor), and a text-block boundary releases the first block's tail
    /// on its own, so a `\b`-anchored token opening the next block is redacted as in `message`.
    #[test]
    fn block_boundary_and_discard_keep_secrets_out_of_previews() {
        use chela_kernel::TurnObserver;
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuv";
        let (mut on, recorder) = redacting_stream_observer(&[], None);
        on.partial = Some(chela_context::redactor::StreamingRedactor::new(
            on.redactor.clone(),
        ));
        on.on_text_delta("word");
        on.on_text_block_end();
        on.on_text_delta(&format!("{jwt}\n"));
        on.on_text_stream_end(true);
        let wire: String = recorder
            .events()
            .filter_map(|e| e["text"].as_str().map(str::to_string))
            .collect();
        assert!(!wire.contains(jwt), "the token must be redacted: {wire}");
        assert!(wire.starts_with("word"));

        let (mut on, recorder) = redacting_stream_observer(&[], None);
        on.partial = Some(chela_context::redactor::StreamingRedactor::new(
            on.redactor.clone(),
        ));
        on.on_text_delta(&jwt[..30]);
        on.on_text_discard();
        // The retry re-streams the whole text; attempt 1's held half is gone with the reset.
        on.on_text_delta(&format!("{jwt}\n"));
        on.on_text_stream_end(true);
        let wire: String = recorder
            .events()
            .filter_map(|e| e["text"].as_str().map(str::to_string))
            .collect();
        assert!(!wire.contains(&jwt[10..]), "no part of the secret: {wire}");
    }

    #[test]
    fn include_partial_messages_flag_parses_and_defaults_off() {
        let flag = |extra: &[&str]| {
            let mut argv = vec!["--interactive"];
            argv.extend_from_slice(extra);
            match Cli::parse(&args(&argv)).unwrap() {
                Cli::Interactive(options) => options.include_partial_messages,
                other => panic!("expected interactive, got {other:?}"),
            }
        };
        assert!(flag(&["--include-partial-messages"]));
        assert!(!flag(&[]));
        let err = Cli::parse(&args(&["-p", "x", "--include-partial-messages"])).unwrap_err();
        assert!(err.contains("requires --interactive"), "{err}");
    }

    /// B16 T1 (AC1, chela#1042): stream-json `tool_result.output` carries neither a known
    /// value nor a credential shape.
    #[test]
    fn stream_tool_result_output_is_redacted() {
        use chela_kernel::TurnObserver;
        let known = format!("plain{}", "q".repeat(20));
        let ghp = format!("ghp_{}", "A".repeat(36));
        let (mut observer, recorder) = redacting_stream_observer(&[("MY_SECRET", &known)], None);
        observer.on_tool_result("t1", &format!("out {known} and {ghp}"), false);
        let events: Vec<serde_json::Value> = recorder.events().collect();
        assert_eq!(events.len(), 1, "{events:?}");
        let out = events[0]["output"].as_str().expect("output");
        assert!(!out.contains(&known) && !out.contains(&ghp), "{out}");
        assert!(out.contains("[REDACTED:"), "{out}");
    }

    /// B16 T2 (AC2, chela#1042): the event-log file line is redacted too.
    #[test]
    fn event_log_tool_result_line_is_redacted() {
        use chela_kernel::TurnObserver;
        let dir = std::env::temp_dir().join(format!("chela-b16-t2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("events.jsonl");
        let known = format!("plain{}", "r".repeat(20));
        let ghp = format!("ghp_{}", "B".repeat(36));
        let (mut observer, _recorder) = redacting_stream_observer(&[("K", &known)], Some(&log));
        observer.on_tool_result("t1", &format!("out {known} {ghp}"), false);
        observer.on_tool_call(
            "t2",
            "bash",
            &format!(r#"{{"command":"echo {known} {ghp}"}}"#),
        );
        drop(observer);
        let text = std::fs::read_to_string(&log).expect("log file");
        assert!(text.lines().count() >= 2, "{text}");
        assert!(!text.contains(&known) && !text.contains(&ghp), "{text}");
        assert!(text.contains("[REDACTED:"), "{text}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// B16 T3 (AC3, chela#1043): stream-json `tool_call.input` is redacted, stays valid
    /// JSON, and an input with no secret is byte-identical.
    #[test]
    fn stream_tool_call_input_is_redacted_and_stays_valid_json() {
        use chela_kernel::TurnObserver;
        let tok = "Z".repeat(32);
        let (mut observer, recorder) = redacting_stream_observer(&[], None);
        let bearer =
            format!(r#"{{"command":"curl -H \"Authorization: Bearer {tok}\" https://x"}}"#);
        observer.on_tool_call("t1", "bash", &bearer);
        let clean = r#"{"command":"ls  -la","n":  1}"#;
        observer.on_tool_call("t2", "bash", clean);
        // A known value holding a quote: in the JSON text it is escaped, so only the
        // string-leaf walk can find it.
        let quoted = format!("pa\"ss{}", "w".repeat(20));
        let (mut obs2, rec2) = redacting_stream_observer(&[("Q", &quoted)], None);
        let escaped = serde_json::json!({"command": format!("echo {quoted}")}).to_string();
        obs2.on_tool_call("t3", "bash", &escaped);
        // A non-JSON input is redacted as text.
        let ghp = format!("ghp_{}", "C".repeat(36));
        observer.on_tool_call("t4", "x", &format!("raw {ghp}"));

        let events: Vec<serde_json::Value> = recorder.events().collect();
        let first = events[0]["input"].as_str().unwrap();
        assert!(
            serde_json::from_str::<serde_json::Value>(first).is_ok(),
            "{first}"
        );
        assert!(!first.contains(&tok), "{first}");
        assert_eq!(
            events[1]["input"], clean,
            "no-secret input must be byte-identical"
        );
        let third: Vec<serde_json::Value> = rec2.events().collect();
        let q = third[0]["input"].as_str().unwrap();
        assert!(serde_json::from_str::<serde_json::Value>(q).is_ok(), "{q}");
        assert!(!q.contains("ss") || !q.contains(&"w".repeat(20)), "{q}");
        assert!(q.contains("[REDACTED:Q]"), "{q}");
        let raw = events[2]["input"].as_str().unwrap();
        assert!(!raw.contains(&ghp) && raw.contains("[REDACTED:"), "{raw}");
    }

    /// B16 T3b: `redact_tool_input` unit cases (auth-header key, leaf walk).
    #[test]
    fn redact_tool_input_header_keys_and_leaf_walk() {
        let red = chela_context::redactor::SecretRedactor::new(&Default::default());
        let input = r#"{"headers":{"Authorization":"opaque-value-123","X-Api-Key":"abc"},"url":"https://x"}"#;
        let out = super::redact_tool_input(&red, input);
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
        assert_eq!(
            v["headers"]["Authorization"], "[REDACTED:auth-header]",
            "{out}"
        );
        assert_eq!(v["url"], "https://x");
    }

    fn redactor_knowing(value: &str) -> chela_context::redactor::SecretRedactor {
        let secrets: std::collections::HashMap<String, String> =
            [("PIN".to_string(), value.to_string())].into();
        chela_context::redactor::SecretRedactor::new(&secrets)
    }

    /// B1 (fix round 1): a known secret held by a number leaf is redacted; JSON stays JSON.
    #[test]
    fn redact_tool_input_known_number_leaf() {
        let red = redactor_knowing("48151623420");
        let out = super::redact_tool_input(&red, r#"{"pin":48151623420,"n":7}"#);
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
        assert!(!out.contains("48151623420"), "{out}");
        assert_eq!(v["n"], 7, "a clean number stays a number: {out}");
    }

    /// B2: a number leaf and a redacted string leaf together.
    #[test]
    fn redact_tool_input_number_and_string_leaf() {
        let known = format!("vk{}", "m".repeat(20));
        let secrets: std::collections::HashMap<String, String> = [
            ("A".to_string(), "48151623420".to_string()),
            ("B".to_string(), known.clone()),
        ]
        .into();
        let red = chela_context::redactor::SecretRedactor::new(&secrets);
        let input = format!(r#"{{"pin":48151623420,"c":"{known}"}}"#);
        let out = super::redact_tool_input(&red, &input);
        assert!(
            serde_json::from_str::<serde_json::Value>(&out).is_ok(),
            "{out}"
        );
        assert!(
            !out.contains("48151623420") && !out.contains(&known),
            "{out}"
        );
    }

    /// B3: a non-string value under an auth-header key is replaced whole; null stays null.
    #[test]
    fn redact_tool_input_auth_key_non_string() {
        let red = chela_context::redactor::SecretRedactor::new(&Default::default());
        for input in [
            r#"{"authorization":123456789}"#,
            r#"{"authorization":{"v":"xyzzy"}}"#,
            r#"{"x-api-key":true}"#,
            r#"{"x-api-key":["xyzzy"]}"#,
        ] {
            let out = super::redact_tool_input(&red, input);
            let v: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
            let (_, val) = v.as_object().unwrap().iter().next().unwrap();
            assert_eq!(val, "[REDACTED:auth-header]", "{out}");
        }
        // The leaf walk keeps null (the shape-preserving result is pinned below).
        let null: serde_json::Value = serde_json::from_str(r#"{"authorization":null}"#).unwrap();
        assert_eq!(super::redact_json_leaves(&red, &null), null);
    }

    /// B21 gap 4 (chela#1075): a null under an auth-header key holds no secret, so the input
    /// is returned byte-identical (still a JSON object, never a JSON string of redacted text).
    #[test]
    fn redact_tool_input_null_auth_value_keeps_the_object_shape() {
        let red = chela_context::redactor::SecretRedactor::new(&Default::default());
        for input in [
            r#"{"authorization":null}"#,
            r#"{"headers":{"Authorization":null,"x":"y"}}"#,
            r#"{"x-api-key": null, "private-token": null}"#,
        ] {
            let out = super::redact_tool_input(&red, input);
            assert_eq!(out, input, "byte-identical");
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert!(v.is_object(), "{out}");
        }
        // A real secret next to a null auth key is still redacted and the result is an object.
        let ghp = format!("ghp_{}", "F".repeat(36));
        let out = super::redact_tool_input(
            &red,
            &format!(r#"{{"authorization":null,"cmd":"echo {ghp}"}}"#),
        );
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
        assert!(v.is_object(), "{out}");
        assert!(!out.contains(&ghp), "{out}");
        // A real value under an auth key is still replaced whole, as an object.
        let out = super::redact_tool_input(&red, &format!(r#"{{"authorization":"{ghp}"}}"#));
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
        assert_eq!(v["authorization"], "[REDACTED:auth-header]", "{out}");
    }

    /// B21 round 1: input that is not JSON (here a truncated object) is redacted as text,
    /// never wrapped, and a secret in it is hidden.
    #[test]
    fn redact_tool_input_truncated_json_is_redacted_as_text() {
        let red = chela_context::redactor::SecretRedactor::new(&Default::default());
        let ghp = format!("ghp_{}", "F".repeat(36));
        let input = format!(r#"{{"authorization":null,"cmd":"echo {ghp}"#);
        let out = super::redact_tool_input(&red, &input);
        assert!(!out.contains(&ghp), "{out}");
        assert!(
            serde_json::from_str::<serde_json::Value>(&out).is_err(),
            "text, not a JSON string: {out}"
        );
    }

    /// B4: a known secret inside an object key.
    #[test]
    fn redact_tool_input_secret_in_key() {
        let known = format!("vk{}", "q".repeat(20));
        let red = redactor_knowing(&known);
        let out = super::redact_tool_input(&red, &format!(r#"{{"{known}":1}}"#));
        assert!(
            serde_json::from_str::<serde_json::Value>(&out).is_ok(),
            "{out}"
        );
        assert!(!out.contains(&known), "{out}");
    }

    /// B5: when the text pass finds a span no leaf shows and its output is not JSON, the
    /// raw input is never returned: the redacted text comes back as a JSON string.
    #[test]
    fn redact_tool_input_never_returns_raw_when_text_pass_breaks_json() {
        // The known value holds JSON syntax (`","`), so no single leaf shows it whole but
        // the serialised text does; the text pass then yields text that is not JSON.
        let known = r#"kk12345","zz678901"#;
        let red = redactor_knowing(known);
        let input = r#"["kk12345","zz678901"]"#;
        assert_ne!(
            red.redact_for_display(input),
            input,
            "premise: text pass fires"
        );
        let out = super::redact_tool_input(&red, input);
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
        assert!(
            !out.contains("kk12345") && !out.contains("zz678901"),
            "{out}"
        );
        let _ = v;
    }

    /// B6/B7: nothing to redact is byte-identical; non-JSON is redacted as text.
    #[test]
    fn redact_tool_input_clean_and_text_inputs() {
        let known = format!("vk{}", "z".repeat(20));
        let red = redactor_knowing(&known);
        let clean = "{ \"a\" : 1,  \"b\":[true] }";
        assert_eq!(super::redact_tool_input(&red, clean), clean);
        let out = super::redact_tool_input(&red, &format!("echo {known}"));
        assert!(!out.contains(&known), "{out}");
    }

    /// Fix round 1 (I2): every free-text field a `StreamObserver` emits is redacted.
    #[test]
    fn stream_observer_redacts_every_free_text_field() {
        use chela_kernel::TurnObserver;
        let known = format!("vk{}", "r".repeat(20));
        let ghp = format!("ghp_{}", "L".repeat(36));
        let (mut observer, recorder) = redacting_stream_observer(&[("VK", &known)], None);
        let body = format!("leak {known} {ghp}");
        observer.on_assistant_text(&body);
        observer.on_policy_block("P1", &body);
        observer.on_policy_evaluated("bash", "deny", "P1", Some(&body), Some(&body));
        observer.on_policy_override("bash", "P1", "operator", &body);
        observer.on_turn_retry(1, 3, &body, 0.5);
        observer.on_provider_warning(&body);
        let events: Vec<serde_json::Value> = recorder.events().collect();
        assert_eq!(events.len(), 6, "{events:?}");
        for e in &events {
            let line = e.to_string();
            assert!(!line.contains(&known) && !line.contains(&ghp), "{line}");
            assert!(line.contains("[REDACTED:"), "{line}");
        }
    }

    /// B16 T5 (AC5, chela#1043): `[tool:]`, `[text]`, `[blocked:]` and `[verify:cmd]` lines
    /// carry no secret placed in their body. The bodies come from pure fns on the observer
    /// (stderr is not captured), which the `on_*` callbacks print unchanged.
    #[test]
    fn verbose_lines_redact_secrets_in_every_body() {
        let known = format!("vk{}", "m".repeat(20));
        let ghp = format!("ghp_{}", "K".repeat(36));
        let secrets: std::collections::HashMap<String, String> =
            [("VK".to_string(), known.clone())].into();
        let observer = super::VerboseObserver::new(
            chela_context::redactor::SecretRedactor::new(&secrets),
            std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new())),
        );
        let leaks = |body: &str| body.contains(&known) || body.contains(&ghp);
        let (_, tool) =
            observer.tool_line("bash", &format!(r#"{{"command":"echo {known} {ghp}"}}"#));
        let (_, text) = observer
            .text_line(&format!("the key is {known} {ghp}"))
            .unwrap();
        let (_, blocked) = observer.blocked_line("P1", &format!("denied {known} {ghp}"));
        let (_, verify) = observer.verify_command_line(&format!("run {known} {ghp}"));
        for (what, body) in [
            ("tool", tool),
            ("text", text),
            ("blocked", blocked),
            ("verify:cmd", verify),
        ] {
            assert!(!leaks(&body), "{what}: {body}");
            assert!(body.contains("[REDACTED:"), "{what}: {body}");
        }
    }

    /// chela#1075: a tool name, policy id and verdict are one-line, control/bidi-free and
    /// redacted wherever the verbose observer prints them.
    #[test]
    fn verbose_labels_are_sanitised_and_redacted() {
        let ghp = format!("ghp_{}", "K".repeat(36));
        let observer = super::VerboseObserver::new(
            chela_context::redactor::SecretRedactor::new(&Default::default()),
            std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new())),
        );
        let hostile = "x\u{1b}[2J\u{202E}y\nz";
        let (tool, _) = observer.tool_line(hostile, "{}");
        let (blocked, _) = observer.blocked_line(hostile, "r");
        let policy = observer.policy_evaluated_line(hostile, hostile, &format!("id-{ghp}"));
        for line in [&tool, &blocked, &policy] {
            assert!(
                !line.contains('\u{1b}') && !line.contains('\u{202E}'),
                "{line:?}"
            );
            assert!(!line.contains('\n'), "{line:?}");
            assert!(!line.contains(&ghp), "{line:?}");
        }
        assert_eq!(tool, "[tool:x[2Jy z] ");
        assert!(policy.contains("[REDACTED:github-token]"), "{policy}");
    }

    /// chela#1075 I2: empty labels name themselves, long ones are capped, and the text
    /// observer's tool-call and policy-block paths sanitise like the verbose ones.
    #[test]
    fn label_safe_caps_names_empty_and_the_text_observer_sanitises() {
        let red = chela_context::redactor::SecretRedactor::new(&Default::default());
        assert_eq!(super::label_safe(&red, "\u{1b}\u{202E}"), "<unprintable>");
        let long = super::label_safe(&red, &"a".repeat(500));
        assert_eq!(long.chars().count(), 129, "{long}");
        assert!(long.ends_with('…'));
        assert_eq!(super::label_safe(&red, "bash"), "bash");

        let renderer = std::sync::Arc::new(std::sync::Mutex::new(
            chela_transport::text::TextRenderer::new(),
        ));
        renderer.lock().unwrap().record_lines();
        let mut obs = super::TextObserver {
            renderer: renderer.clone(),
            tool_starts: std::collections::HashMap::new(),
            redactor: red,
        };
        use chela_kernel::TurnObserver;
        let ghp = format!("ghp_{}", "K".repeat(36));
        obs.on_tool_call("1", &format!("ba\u{1b}[2Jsh{ghp}"), "{}");
        obs.on_policy_block("P\u{202E}1", &format!("no\u{1b}[2J {ghp}"));
        let lines = renderer.lock().unwrap().recorded_lines().join("\n");
        assert!(
            !lines.contains('\u{1b}') && !lines.contains('\u{202E}'),
            "{lines:?}"
        );
        assert!(!lines.contains(&ghp), "{lines:?}");
    }

    /// chela#1140 (A2): a bash command carrying ESC and a `ghp_` token renders neither.
    #[test]
    fn a2_text_observer_tool_call_strips_esc_and_redacts_ghp() {
        let renderer = std::sync::Arc::new(std::sync::Mutex::new(
            chela_transport::text::TextRenderer::new(),
        ));
        renderer.lock().unwrap().record_lines();
        let mut obs = super::TextObserver {
            renderer: renderer.clone(),
            tool_starts: std::collections::HashMap::new(),
            redactor: chela_context::redactor::SecretRedactor::new(&Default::default()),
        };
        use chela_kernel::TurnObserver;
        let ghp = format!("ghp_{}", "K".repeat(36));
        obs.on_tool_call(
            "1",
            "bash",
            &format!(r#"{{"command":"curl -H \u001b[2J {ghp}"}}"#),
        );
        let lines = renderer.lock().unwrap().recorded_lines().join("\n");
        assert!(!lines.contains('\u{1b}'), "{lines:?}");
        assert!(!lines.contains("ghp"), "{lines:?}");
    }

    fn recorded_bash_call(
        redactor: chela_context::redactor::SecretRedactor,
        input: &str,
    ) -> String {
        let renderer = std::sync::Arc::new(std::sync::Mutex::new(
            chela_transport::text::TextRenderer::new(),
        ));
        renderer.lock().unwrap().record_lines();
        let mut obs = super::TextObserver {
            renderer: renderer.clone(),
            tool_starts: std::collections::HashMap::new(),
            redactor,
        };
        chela_kernel::TurnObserver::on_tool_call(&mut obs, "1", "bash", input);
        let guard = renderer.lock().unwrap();
        guard.recorded_lines().join("\n")
    }

    fn empty_redactor() -> chela_context::redactor::SecretRedactor {
        chela_context::redactor::SecretRedactor::new(&Default::default())
    }

    #[test]
    fn a2_ghp_split_by_zwsp_is_not_on_the_tool_line() {
        let token = format!("ghp_{}", "K".repeat(36));
        let (a, b) = token.split_at(20);
        let sep = '\u{200b}';
        let input = format!(r#"{{"description":"{a}{sep}{b}"}}"#);
        let lines = recorded_bash_call(empty_redactor(), &input);
        assert!(!lines.is_empty() && !lines.contains(&token), "{lines:?}");
    }

    #[test]
    fn a2_ghp_split_by_json_esc_is_not_on_the_tool_line() {
        let token = format!("ghp_{}", "K".repeat(20));
        let (a, b) = token.split_at(14);
        let input = format!(r#"{{"command":"{a}\u001b{b}"}}"#);
        let lines = recorded_bash_call(empty_redactor(), &input);
        assert!(!lines.is_empty() && !lines.contains(&token), "{lines:?}");
    }

    #[test]
    fn a2_known_value_split_by_bidi_is_not_on_the_tool_line() {
        let known = "QAKnownSyntheticValue917234567";
        let (a, b) = known.split_at(12);
        let sep = '\u{202E}';
        let input = format!(r#"{{"description":"{a}{sep}{b}"}}"#);
        let lines = recorded_bash_call(redactor_of(&[("K", known)]), &input);
        assert!(!lines.is_empty() && !lines.contains(known), "{lines:?}");
    }

    /// chela#1261: a tab in `echo a<TAB>b` stays a space. Deleting it would render `ab`.
    #[test]
    fn a2_tab_in_a_bash_command_is_a_space_on_the_tool_line() {
        let lines = recorded_bash_call(empty_redactor(), "{\"command\":\"echo a\\tb\"}");
        assert!(lines.contains("a b"), "{lines:?}");
        assert!(!lines.contains("ab"), "{lines:?}");
    }

    /// chela#1259: tab, CR and U+2028 split a `ghp_` token the way a bidi mark does.
    /// The joined form is redacted; the line shows the spaced form without the token.
    #[test]
    fn a2_ghp_split_by_tab_cr_or_line_separator_is_not_on_the_tool_line() {
        let token = format!("ghp_{}", "K".repeat(36));
        let (a, b) = token.split_at(20);
        for sep in ['\t', '\r', '\u{2028}'] {
            let input = format!(r#"{{"description":"{a}{sep}{b}"}}"#);
            let lines = recorded_bash_call(empty_redactor(), &input);
            assert!(
                !lines.is_empty() && !lines.contains("ghp_"),
                "{sep:?} {lines:?}"
            );
        }
    }

    /// chela#651 P1b: `--approval-channel` needs a framed, authenticated session and
    /// cannot ride on `--attach`.
    #[test]
    fn approval_channel_requires_framed_input_and_is_not_an_attach_flag() {
        let plain = Cli::parse(&args(&["--interactive", "--approval-channel"]));
        assert!(
            matches!(&plain, Err(m) if m.contains("--approval-channel requires --input-format")),
            "plain interactive must be refused"
        );
        let attach = Cli::parse(&args(&["--attach", "/tmp/x", "--approval-channel"]));
        assert!(matches!(&attach, Err(m) if m.contains("--approval-channel")));
        let framed = Cli::parse(&args(&[
            "--interactive",
            "--input-format",
            "stream-json",
            "--approval-channel",
        ]));
        let Ok(Cli::Interactive(options)) = framed else {
            panic!("framed --approval-channel must parse");
        };
        assert!(options.approval_channel);
        let Ok(Cli::Interactive(options)) =
            Cli::parse(&args(&["--interactive", "--input-format", "stream-json"]))
        else {
            panic!("framed input must parse");
        };
        assert!(!options.approval_channel, "off unless asked for");
        // Never silently dropped on the orchestrate/supervise/result early returns.
        for extra in [
            &["--orchestrate", "--tasks", "t.json"][..],
            &["--supervise", "-p", "x"][..],
        ] {
            let mut argv = extra.to_vec();
            argv.push("--approval-channel");
            let parsed = Cli::parse(&args(&argv));
            assert!(
                matches!(&parsed, Err(m) if m.contains("--approval-channel cannot be combined")),
                "{argv:?}"
            );
        }
    }

    /// Flag form only. The guard rejects `--model-registry` before any lookup and
    /// the flag is immune to sibling env races (flag beats env in `locate`), so
    /// this half needs no `test_env_lock`. The env-var half runs as a subprocess
    /// in `tests/model_registry.rs` — an in-process `CHELA_MODEL_REGISTRY` writer
    /// races unlocked sibling `Cli::parse` tests (chela#346 class; review round 5).
    #[test]
    fn model_registry_rejected_for_orchestrate_and_supervise() {
        for extra in [
            &["--orchestrate", "--tasks", "t.json"][..],
            &["--supervise", "-p", "x"][..],
        ] {
            let mut argv = extra.to_vec();
            argv.extend(["--model-registry", "/tmp/registry.yaml"]);
            let parsed = Cli::parse(&args(&argv));
            assert!(
                matches!(&parsed, Err(m) if m.contains("--model-registry/CHELA_MODEL_REGISTRY is not forwarded")),
                "{argv:?}"
            );
        }
    }

    /// Shared sink for chela#282 tests: records every emitted envelope line so
    /// the tests can assert on the wire stream a consumer actually sees.
    struct EventRecorder {
        text: std::sync::Mutex<String>,
    }

    impl EventRecorder {
        fn new() -> Self {
            Self {
                text: std::sync::Mutex::new(String::new()),
            }
        }

        fn append(&self, buf: &[u8]) {
            self.text
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push_str(&String::from_utf8_lossy(buf));
        }

        fn types(&self) -> Vec<String> {
            self.events()
                .map(|v| v["type"].as_str().expect("type tag").to_string())
                .collect()
        }

        /// Parsed envelopes in emission order — field-level assertions
        /// (chela#369/#370) read values out of these.
        fn events(&self) -> impl Iterator<Item = serde_json::Value> {
            self.text
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .lines()
                .map(|line| {
                    serde_json::from_str::<serde_json::Value>(line).expect("valid envelope JSON")
                })
                .collect::<Vec<_>>()
                .into_iter()
        }
    }

    /// chela#282: a panicking run_turn must emit Error{fatal} + TurnEnd +
    /// TaskEnd + ProcessEnd BEFORE the panic is resumed — the exact sequence
    /// the issue says is missing. `catch_unwind` here mirrors what the process
    /// boundary would do, so `resume_unwind` can be observed without killing
    /// the test harness.
    ///
    /// chela#367 pins turn_end{stop_reason: "panic"} in the sequence;
    /// chela#369 pins the threaded accumulated cost; chela#370 pins
    /// exit_code == 101 (the code resume_unwind guarantees as $?).
    #[test]
    fn run_turn_panic_emits_lifecycle_close_before_resume() {
        let recorder = std::sync::Arc::new(EventRecorder::new());
        let emitter = chela_transport::StreamEmitter::new(
            Box::new(WriteInto(std::sync::Arc::clone(&recorder))),
            "test-agent",
        );
        let task_start = std::time::Instant::now();
        let process_start = std::time::Instant::now();
        // chela#758: one prior task, then one logged response in the panicking turn.
        let (model, ledger) = ("claude-sonnet-5", UsageLedger::default());
        let call = chela_context::TokenUsage {
            input_tokens: 1000,
            output_tokens: 100,
            ..Default::default()
        };
        ledger.add(Some(model), Some(&call));
        let (_, prior_cost) = ledger.end_turn();
        let _ = ledger.end_task();
        let turn_cost = call_cost_usd(call, model, None).expect("priced model");

        // Silence the default hook for the intentional panic (it fires inside
        // catch_unwind, before any assert could), then restore it.
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let caught = std::panic::catch_unwind(|| {
            run_turn_catching_panic(
                &emitter,
                1,
                0,
                &ledger,
                &task_start,
                &process_start,
                None,
                || {
                    ledger.add(Some(model), Some(&call));
                    panic!("runtime exploded")
                },
            )
        });
        std::panic::set_hook(prev_hook);

        assert!(caught.is_err(), "the panic must be resumed, not swallowed");
        assert_eq!(
            recorder.types(),
            vec![
                "error".to_string(),
                "turn_end".to_string(),
                "task_end".to_string(),
                "process_end".to_string(),
            ],
            "lifecycle events must close the stream in order before resume_unwind"
        );
        let events: Vec<serde_json::Value> = recorder.events().collect();
        // Positional reads below depend on the full event-order assertion above:
        // if the sequence changes, update that assertion before indexing here.
        // chela#367: the turn closes with stop_reason "panic", context not measured
        // (false → omitted). chela#758: the response logged before the panic is priced.
        let turn_end = &events[1];
        assert_eq!(turn_end["stop_reason"], "panic", "turn_end.stop_reason");
        assert_eq!(
            turn_end["cost_usd"], turn_cost,
            "the panicking turn's logged spend"
        );
        assert_eq!(turn_end["usage"]["calls"], 1, "one logged response");
        assert!(
            turn_end.get("context_exhausted").is_none(),
            "context_exhausted omitted on panic"
        );
        // chela#369: the accumulated spend (prior task + this turn), not a hardcoded 0.0.
        let process_end = &events[3];
        assert_eq!(
            process_end["total_cost_usd"],
            prior_cost.expect("priced") + turn_cost,
            "process total sums every logged turn"
        );
        assert_eq!(process_end["usage"]["calls"], 2, "both responses");
        // chela#370: wire exit_code matches what $? will be (101, Rust's panic
        // code) — not ExitCode::Internal (10).
        assert_eq!(
            process_end["exit_code"], 101,
            "panic-path exit_code must match $?"
        );
    }

    /// chela#282 (happy path): a non-panicking turn passes through the wrapper
    /// untouched — no synthetic events, outcome intact.
    #[test]
    fn run_turn_catching_panic_passes_outcome_through() {
        let recorder = std::sync::Arc::new(EventRecorder::new());
        let emitter = chela_transport::StreamEmitter::new(
            Box::new(WriteInto(std::sync::Arc::clone(&recorder))),
            "test-agent",
        );
        let task_start = std::time::Instant::now();
        let process_start = std::time::Instant::now();

        let outcome = run_turn_catching_panic(
            &emitter,
            1,
            0,
            &UsageLedger::default(),
            &task_start,
            &process_start,
            None,
            || Err(RuntimeError::new("ordinary failure")),
        );

        assert!(outcome.is_err());
        assert!(
            recorder.types().is_empty(),
            "no lifecycle events may be emitted when the turn did not panic"
        );
    }

    /// chela#366: a guard owned by the `run_turn_catching_panic` closure
    /// must drop before the wrapper's panic-path close events. `DropHeartbeat`
    /// stands in for `HeartbeatGuard`: if a future edit moves the guard outside
    /// the closure, this heartbeat lands after `process_end` and the order pin
    /// below fails.
    #[test]
    fn closure_owned_guard_drops_before_panic_close_events() {
        let recorder = std::sync::Arc::new(EventRecorder::new());
        let emitter = chela_transport::StreamEmitter::new(
            Box::new(WriteInto(std::sync::Arc::clone(&recorder))),
            "test-agent",
        );
        let task_start = std::time::Instant::now();
        let process_start = std::time::Instant::now();

        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let caught = std::panic::catch_unwind(|| {
            run_turn_catching_panic(
                &emitter,
                1,
                0,
                &UsageLedger::default(),
                &task_start,
                &process_start,
                None,
                || {
                    let _guard = DropHeartbeat {
                        emitter: emitter.clone(),
                    };
                    panic!("runtime exploded with live guard")
                },
            )
        });
        std::panic::set_hook(prev_hook);

        assert!(caught.is_err(), "the panic must be resumed, not swallowed");
        assert_eq!(
            recorder.types(),
            vec![
                "heartbeat".to_string(),
                "error".to_string(),
                "turn_end".to_string(),
                "task_end".to_string(),
                "process_end".to_string(),
            ],
            "closure-owned guards must drop before panic close events"
        );
    }

    struct DropHeartbeat {
        emitter: chela_transport::StreamEmitter,
    }

    impl Drop for DropHeartbeat {
        fn drop(&mut self) {
            self.emitter.emit_lossy(&chela_transport::Event::Heartbeat {
                heartbeat_unix_secs: 1,
                context_pct: None,
            });
        }
    }

    /// chela#366: all four production call sites must create the heartbeat
    /// guard inside the closure passed to `run_turn_catching_panic`, before the
    /// actual runtime turn call. This is a source-level closure-body check (not
    /// a line-order window): hoisting or deleting any production guard makes
    /// that wrapper's closure body miss `start_heartbeat(` and fails.
    #[test]
    fn production_heartbeat_guards_are_inside_panic_catcher_closures() {
        const SRC: &str = include_str!("main.rs");
        let prod = SRC.split("#[cfg(test)]").next().expect("test mod exists");
        let bytes = prod.as_bytes();
        let mut sites = 0usize;
        let needle = "run_turn_catching_panic(";
        let mut cursor = 0usize;
        while let Some(rel) = prod[cursor..].find(needle) {
            let start = cursor + rel;
            let line_start = prod[..start].rfind('\n').map_or(0, |i| i + 1);
            let line = &prod[line_start..start];
            if line.trim_start().starts_with("fn ") || line.trim_start().starts_with("///") {
                cursor = start + needle.len();
                continue;
            }
            let call_end = matching_delimiter(bytes, start + needle.len() - 1, b'(', b')')
                .expect("wrapper call has balanced parens");
            let call = &prod[start..=call_end];
            let closure_rel = call
                .find("|| {")
                .expect("wrapper call passes a block closure");
            let closure_open = start + closure_rel + "|| ".len();
            let closure_close = matching_delimiter(bytes, closure_open, b'{', b'}')
                .expect("closure body has balanced braces");
            let body = &prod[closure_open + 1..closure_close];
            let heartbeat = body
                .find("start_heartbeat(")
                .expect("heartbeat guard must be created inside the wrapper closure");
            let turn = body
                .find("runtime.run_turn")
                .expect("runtime turn call must be inside the wrapper closure");
            assert!(
                heartbeat < turn,
                "heartbeat guard must be created before the runtime turn at wrapper byte {start}"
            );
            sites += 1;
            cursor = call_end + 1;
        }
        assert_eq!(sites, 4, "expected the 4 production wrapper call sites");
    }

    fn matching_delimiter(src: &[u8], open: usize, left: u8, right: u8) -> Option<usize> {
        assert_eq!(
            src[open], left,
            "matching_delimiter called at the opening delimiter"
        );
        let mut depth = 0usize;
        let mut i = open;
        while i < src.len() {
            match src[i] {
                b'/' if src.get(i + 1) == Some(&b'/') => {
                    i += 2;
                    while i < src.len() && src[i] != b'\n' {
                        i += 1;
                    }
                    continue;
                }
                b'/' if src.get(i + 1) == Some(&b'*') => {
                    i += 2;
                    while i + 1 < src.len() && !(src[i] == b'*' && src[i + 1] == b'/') {
                        i += 1;
                    }
                    i += 2;
                    continue;
                }
                b'\'' | b'"' => {
                    let quote = src[i];
                    i += 1;
                    while i < src.len() {
                        if src[i] == b'\\' {
                            i += 2;
                        } else if src[i] == quote {
                            i += 1;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                    continue;
                }
                b if b == left => depth += 1,
                b if b == right => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
            i += 1;
        }
        None
    }

    /// chela#368: every production `run_turn*` call must go through
    /// `run_turn_catching_panic` — protected by a source-level assertion,
    /// not convention. A future CLI path calling `runtime.run_turn(...)`
    /// directly re-opens the chela#282 truncated-stream class with nothing
    /// failing; this test is what fails.
    ///
    /// Invariant: in the production portion of this file (everything before
    /// `#[cfg(test)]`), the number of `.run_turn`/`.run_turn_with_skill`
    /// method calls EQUALS the number of `run_turn_catching_panic(` call
    /// sites (the `fn` definition and doc comments excluded from that
    /// count). Every legitimate new turn site adds one to each side; an
    /// unwrapped site normally adds only to the left and trips this test. This
    /// is a pragmatic source tripwire, not a Rust lexer; keep the shape simple
    /// and add a real wrapper site for every new turn execution path.
    #[test]
    fn run_turn_production_calls_are_wrapped_by_panic_catcher() {
        const SRC: &str = include_str!("main.rs");
        let prod: &str = SRC.split("#[cfg(test)]").next().expect("test mod exists");
        let mut wrapped = 0usize;
        let mut direct = 0usize;
        for line in prod.lines() {
            let t = line.trim_start();
            if t.starts_with("fn run_turn_catching_panic") || t.starts_with("///") {
                continue; // definition + doc comments, not call sites
            }
            if line.contains("run_turn_catching_panic(") {
                wrapped += 1;
            }
            if line.contains(".run_turn") {
                direct += 1;
            }
        }
        assert!(
            wrapped >= 4,
            "expected >= 4 run_turn_catching_panic production call sites, found {wrapped}"
        );
        assert_eq!(
            direct, wrapped,
            "every production .run_turn* call must sit inside a \
run_turn_catching_panic closure (chela#282/#368): {direct} direct calls vs \
{wrapped} wrapped sites — an unwrapped call site re-opens the \
truncated-stream gap"
        );
    }

    /// Sink that forwards to a shared EventRecorder — `StreamEmitter::new`
    /// takes `Box<dyn Write + Send>` and the tests hold the reader side.
    struct WriteInto(std::sync::Arc<EventRecorder>);

    impl std::io::Write for WriteInto {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.append(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    // --- chela#280: prompt gate + truncation -----------------------------------------------

    #[test]
    fn truncate_prompt_gated_off_by_default() {
        // CHELA_LOG_PROMPTS unset → no prompt text at all, no truncation flag.
        assert_eq!(truncate_prompt("secret prompt", false), (None, false));
    }

    #[test]
    fn truncate_prompt_passthrough_when_enabled() {
        assert_eq!(
            truncate_prompt("hello", true),
            (Some("hello".to_string()), false)
        );
    }

    #[test]
    fn truncate_prompt_caps_at_limit() {
        let long: String = "x".repeat(PROMPT_LOG_LIMIT + 5);
        let (Some(out), truncated) = truncate_prompt(&long, true) else {
            panic!("enabled + long must yield Some");
        };
        assert!(truncated);
        assert_eq!(out.chars().count(), PROMPT_LOG_LIMIT);
    }

    /// Mirrors `run_one_shot`'s single-measurement pattern: `resolve_policy_choice` and
    /// `build_policy_context` both take an already-measured `has_credentials`/
    /// `credential_paths` rather than measuring independently (chela#103 M1b round 3).
    fn measure_credentials() -> (std::collections::HashSet<std::path::PathBuf>, bool) {
        let paths = known_credential_paths();
        let has_credentials = paths.iter().any(|path| path_might_hold_credentials(path))
            || std::env::var_os("ANTHROPIC_API_KEY").is_some_and(|v| !v.is_empty())
            || std::env::var_os("ANTHROPIC_AUTH_TOKEN").is_some_and(|v| !v.is_empty());
        (paths, has_credentials)
    }

    #[test]
    fn exit_outcome_maps_a_policy_capability_denial_to_exit_2() {
        // chela#24's literal deliverable: this is the mapping that turns a terminal L1
        // denial into the process's actual exit code, and it had no direct test before —
        // only the pieces either side of it (RuntimeError::policy_id, run_turn aborting).
        let error = RuntimeError::policy_blocked("headless.bash-capability", "denied");
        let (code, error_code) = exit_outcome_for_turn_error(&error);
        assert_eq!(code, ExitCode::PolicyBlock);
        assert_eq!(error_code, "policy_capability_denied");
    }

    #[test]
    fn exit_outcome_maps_auth_failure_to_provider_auth() {
        let error = RuntimeError::auth("401 Unauthorized");
        let (code, error_code) = exit_outcome_for_turn_error(&error);
        assert_eq!(code, ExitCode::ProviderAuth);
        assert_eq!(error_code, "provider_auth");
    }

    #[test]
    fn exit_outcome_maps_every_other_runtime_error_to_task_failed() {
        let error = RuntimeError::new("boom");
        let (code, error_code) = exit_outcome_for_turn_error(&error);
        assert_eq!(code, ExitCode::TaskFailed);
        assert_eq!(error_code, "turn_failed");
    }

    #[test]
    fn retries_exhausted_advice_points_at_model_switch() {
        // chela#639 review: nothing fails over automatically any more, so an
        // outage that outlasts the retries must name the manual escape.
        let error = RuntimeError::exhausted_retries(RuntimeError::transient("zai returned 502"));
        let advice = super::interactive_error_advice(ExitCode::TaskFailed, &error);
        assert!(
            advice.contains("/model <name>") && advice.contains("/retry"),
            "{advice}"
        );
        let plain = super::interactive_error_advice(ExitCode::TaskFailed, &RuntimeError::new("x"));
        assert!(!plain.contains("/model"), "{plain}");
        // r2: an exhausted context-overflow retry points at /clear, not re-send.
        let overflow = RuntimeError::exhausted_retries(RuntimeError::transient(
            "zai returned 400: context_length_exceeded",
        ));
        let advice = super::interactive_error_advice(ExitCode::TaskFailed, &overflow);
        assert!(
            advice.contains("/clear") && !advice.contains("re-send"),
            "{advice}"
        );
    }

    /// chela#125: env-based credentials must trigger policy activation.
    #[test]
    fn has_credentials_detects_api_key_in_env() {
        let _lock = test_env_lock();
        let _guard_key = EnvVarGuard::set_str("ANTHROPIC_API_KEY", "sk-test");
        let _guard_home = EnvVarGuard::set("CHELA_HOME", std::path::Path::new("/nonexistent"));
        let (_, has) = measure_credentials();
        assert!(
            has,
            "ANTHROPIC_API_KEY in env must be detected as credentials"
        );
    }

    /// Serialises tests that mutate `CHELA_HOME`, which credential auto-detect reads.
    fn test_env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Restores an env var to its process-start value on drop, even if the test that set
    /// it panics partway through — a bare "restore at the end of the function" leaves the
    /// real env pointed at a (possibly deleted) temp dir for every later test if an
    /// assertion in between panics. Mirrors `chela_providers::client::PinnedCredentialSources`.
    struct EnvVarGuard {
        key: &'static str,
        previous: Option<std::ffi::OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, value: &std::path::Path) -> Self {
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, previous }
        }

        fn set_str(key: &'static str, value: &str) -> Self {
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self { key, previous }
        }

        /// chela#518 (pre-existing fix): clear a var for the test's duration.
        /// `measure_credentials` also reads ANTHROPIC_API_KEY/ANTHROPIC_AUTH_TOKEN
        /// straight from the environment, and a dev box that exports them (this
        /// ops server runs Claude Code) makes the "nothing exists yet"
        /// precondition false no matter how many HOMEs are redirected.
        fn unset(key: &'static str) -> Self {
            let previous = std::env::var_os(key);
            std::env::remove_var(key);
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(value) => std::env::set_var(self.key, value),
                None => std::env::remove_var(self.key),
            }
        }
    }

    /// Every `TurnEnd` variant, with the compiler enforcing that it IS every one.
    ///
    /// The `match` is what does that. A comment on the array literals this replaces claimed
    /// they stopped compiling when a variant was added — they did not, array literals are not
    /// exhaustiveness-checked, and chela#108's fourth variant is the change that would have
    /// slipped through. Adding a fifth now fails to compile until it is listed here.
    fn all_endings() -> Vec<TurnEnd> {
        let all = vec![
            TurnEnd::Done,
            TurnEnd::DoneFailed,
            TurnEnd::AssistantStopped,
            TurnEnd::ContextExhausted,
            TurnEnd::DuplicateSkipped,
            TurnEnd::Interrupted,
        ];
        for ended in &all {
            match ended {
                TurnEnd::Done
                | TurnEnd::DoneFailed
                | TurnEnd::AssistantStopped
                | TurnEnd::ContextExhausted
                | TurnEnd::DuplicateSkipped
                | TurnEnd::Interrupted => {}
            }
        }
        all
    }

    fn summary(ended: TurnEnd, context_exhausted: bool) -> TurnSummary {
        TurnSummary {
            assistant_messages: Vec::new(),
            tool_results: Vec::new(),
            iterations: 1,
            usage: TokenUsage::default(),
            context_exhausted,
            ended,
        }
    }

    #[test]
    fn stop_reason_distinguishes_a_finished_turn_from_an_abandoned_one() {
        // The wire label a consumer grades on. Before this, both rows below read "done".
        assert_eq!(stop_reason_for(&summary(TurnEnd::Done, false)), "done");
        assert_eq!(
            stop_reason_for(&summary(TurnEnd::AssistantStopped, false)),
            "assistant_stopped"
        );
    }

    #[test]
    fn stop_reason_carries_a_reported_failure_as_its_own_value() {
        // chela#28 on the wire. The value is ADDITIVE — `"done"` keeps meaning what it meant,
        // so a consumer matching it is unaffected — and it is a new VALUE rather than a new
        // field because `turn_end` is a closed shape for the bench stream validator.
        assert_eq!(
            stop_reason_for(&summary(TurnEnd::DoneFailed, false)),
            "done_failure"
        );
        assert_ne!(
            stop_reason_for(&summary(TurnEnd::DoneFailed, false)),
            stop_reason_for(&summary(TurnEnd::Done, false)),
            "a reported failure must not arrive as a completion"
        );
    }

    #[test]
    fn a_reported_failure_is_the_one_completed_turn_that_exits_nonzero() {
        // chela#28's ACs 6-8, and the whole point of the milestone: before this, every
        // completed turn returned `Clean` and exit 1 was reachable only from a loop error.
        //
        // Asserted as the full cross-product rather than one row, because the risk here is a
        // mapping that is right about the new variant and wrong about an old one — silently
        // turning "the assistant stopped talking" into a failed task for every existing run.
        assert_eq!(
            exit_code_for_completed_turn(TurnEnd::DoneFailed),
            ExitCode::TaskFailed,
            "done(success=false) must exit 1"
        );
        assert_eq!(
            exit_code_for_completed_turn(TurnEnd::Done),
            ExitCode::Clean,
            "done(success=true), and a done with no success field, must exit 0"
        );
        assert_eq!(
            exit_code_for_completed_turn(TurnEnd::AssistantStopped),
            ExitCode::Clean,
            "an assistant that stopped without calling done stays exit 0 — chela#28 option 3, \
             not this milestone"
        );
    }

    // AC5 / AC7. Exit 4 was defined-but-unreachable until M3; this is the mapping that makes
    // it a real process outcome, and the module doc no longer says otherwise.
    #[test]
    fn an_exhausted_context_exits_four() {
        assert_eq!(
            exit_code_for_completed_turn(TurnEnd::ContextExhausted),
            ExitCode::ContextExhausted
        );
        assert_eq!(ExitCode::ContextExhausted.code(), 4);
        assert_eq!(
            stop_reason_for(&summary(TurnEnd::ContextExhausted, true)),
            "context_exhausted"
        );
    }

    // chela#512: overflow that survived compaction must reach drivers as
    // exit 4 + "context_exhausted" — the same shape a TurnEnd::ContextExhausted
    // produces — so the exit hook reports "context gone" instead of a generic
    // turn failure whose "re-send" advice dead-loops.
    #[test]
    fn overflow_after_compaction_exits_four_as_context_exhausted() {
        let inner = chela_kernel::RuntimeError::new("413: context_length_exceeded");
        let error = chela_kernel::RuntimeError::context_exhausted_after_compaction(inner);
        assert_eq!(
            exit_outcome_for_turn_error(&error),
            (ExitCode::ContextExhausted, "context_exhausted")
        );
        assert_eq!(ExitCode::ContextExhausted.code(), 4);
    }

    // chela#525: pin the /clear advice itself. The exit-code mapping above
    // says nothing about the sentence the user sees — deleting the
    // ContextExhausted arm of `interactive_error_advice` would fall through
    // to the "re-send" catch-all (the dead loop chela#512 closed) and every
    // other test would stay green.
    #[test]
    fn context_exhausted_advice_names_clear_not_resend() {
        let inner = chela_kernel::RuntimeError::new("413: context_length_exceeded");
        let error = chela_kernel::RuntimeError::context_exhausted_after_compaction(inner);
        let advice = interactive_error_advice(ExitCode::ContextExhausted, &error);
        assert!(
            advice.contains("/clear"),
            "must advise /clear, got: {advice}"
        );
        assert!(
            !advice.contains("re-send"),
            "must not advise re-send, got: {advice}"
        );
    }

    #[test]
    fn every_exit_code_is_a_distinct_number() {
        // 4 was added between 3 and 10, where a typo lands on a code that already means
        // something else — and `ExitCode` carries explicit discriminants, so the compiler
        // would not object to two of them being equal.
        let codes: Vec<i32> = [
            ExitCode::Clean,
            ExitCode::TaskFailed,
            ExitCode::PolicyBlock,
            ExitCode::ProviderAuth,
            ExitCode::ContextExhausted,
            ExitCode::Internal,
        ]
        .iter()
        .map(|code| code.code())
        .collect();
        let mut unique = codes.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(codes, vec![0, 1, 2, 3, 4, 10]);
        assert_eq!(codes.len(), unique.len(), "two exit codes share a number");
    }

    #[test]
    fn the_wire_label_and_the_exit_code_never_disagree_about_a_turn() {
        // The two halves of what a caller is told — `turn_end.stop_reason` for a reader of the
        // stream, the exit code for a shell — are computed by SEPARATE functions from the same
        // ending. Nothing but this test makes them agree: adding a variant and mapping it to a
        // failure label in one and `Clean` in the other compiles fine, and a run would then
        // report failure on stdout while telling `&&` it succeeded.
        //
        // The equivalence is over CLEANLINESS, not over the "done_failure" string: exit 4
        // joined the non-clean exits with a label of its own, so keying on one label would
        // make this test agree with itself rather than with the mapping.
        for ended in all_endings() {
            let clean_label = matches!(
                stop_reason_for(&summary(ended, false)),
                // chela#517 A3: a skipped duplicate is clean — no work, no failure.
                // chela#651 P1a: a user interrupt is clean too — the session
                // survives, the next prompt runs, exit 0 (plan "Concurrent input").
                "done" | "assistant_stopped" | "duplicate_skipped" | "interrupted"
            );
            let clean_exit = exit_code_for_completed_turn(ended) == ExitCode::Clean;
            assert_eq!(
                clean_label, clean_exit,
                "{ended:?}: stop_reason and exit code disagree about whether this turn is clean"
            );
        }
    }

    #[test]
    fn the_ending_survives_exhaustion() {
        // The inversion of the test this replaces (chela#35). Exhaustion used to overwrite
        // both endings with "context_exhausted", so these two rows were one string on the
        // wire; the fact now travels as `turn_end.context_exhausted` instead of on top of
        // this field, and `stop_reason` answers exactly one question in every case.
        assert_eq!(stop_reason_for(&summary(TurnEnd::Done, true)), "done");
        assert_eq!(
            stop_reason_for(&summary(TurnEnd::AssistantStopped, true)),
            "assistant_stopped"
        );
    }

    #[test]
    fn stop_reason_ignores_exhaustion_entirely() {
        // Stronger than the pair above and the reason both exist: exhaustion must not change
        // this field for ANY ending, which is a claim about the whole cross-product rather
        // than about two rows of it. A precedence rule reintroduced for one variant would
        // slip past a two-case test.
        //
        // Covers `ContextExhausted` too, and that row is the interesting one: its label IS
        // "context_exhausted", but it is that because of how the turn ENDED, not because the
        // bool is set — so the bool still changes nothing.
        for ended in all_endings() {
            assert_eq!(
                stop_reason_for(&summary(ended, true)),
                stop_reason_for(&summary(ended, false)),
            );
        }
    }

    /// chela#469 part 2: a temp prompt file for the --prompt-file tests.
    fn prompt_file(name: &str, body: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("chela-469-{}-{name}", std::process::id()));
        std::fs::write(&path, body).expect("write prompt file");
        path
    }

    // chela#469 part 2: --prompt-file runs exactly the file's content (newlines and quotes
    // verbatim), so a caller can keep the prompt out of argv.
    #[test]
    fn prompt_file_is_the_one_shot_prompt() {
        let body = "line one\nsay \"DECISION:abc:SKIP\"\n";
        let path = prompt_file("ok", body);
        let parsed = Cli::parse(&args(&["--prompt-file", path.to_str().unwrap()])).expect("parse");
        let _ = std::fs::remove_file(&path);
        match parsed {
            Cli::OneShot(o) => assert_eq!(o.prompt, body),
            other => panic!("expected one-shot, got {other:?}"),
        }
    }

    #[test]
    fn prompt_file_also_feeds_supervise() {
        let path = prompt_file("sup", "supervised task");
        let file = path.to_str().unwrap();
        let parsed = Cli::parse(&args(&[
            "--supervise",
            "--prompt-file",
            file,
            "--result",
            "/tmp/x",
        ]));
        let _ = std::fs::remove_file(&path);
        match parsed.expect("parse") {
            Cli::Supervise(o) => assert_eq!(o.prompt, "supervised task"),
            other => panic!("expected supervise, got {other:?}"),
        }
    }

    #[test]
    fn prompt_file_errors_are_usage_errors() {
        let missing = "/nonexistent/chela-469-missing-prompt";
        let err = Cli::parse(&args(&["--prompt-file", missing])).unwrap_err();
        assert!(err.contains(missing), "{err}");
        let path = prompt_file("both", "x");
        let file = path.to_str().unwrap();
        let both = Cli::parse(&args(&["-p", "y", "--prompt-file", file])).unwrap_err();
        assert!(both.contains("mutually exclusive"), "{both}");
        let interactive = Cli::parse(&args(&["--interactive", "--prompt-file", file])).unwrap_err();
        assert!(interactive.contains("mutually exclusive"), "{interactive}");
        std::fs::write(&path, "  \n").unwrap();
        let empty = Cli::parse(&args(&["--prompt-file", file])).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert!(empty.contains("must not be empty"), "{empty}");
    }

    #[test]
    fn parses_the_ac3_invocation() {
        let parsed = Cli::parse(&args(&[
            "-p",
            "reply exactly OK",
            "--output-format",
            "stream-json",
        ]))
        .expect("parse");
        assert_eq!(
            parsed,
            Cli::OneShot(OneShotOptions {
                prompt: "reply exactly OK".to_string(),
                model: None,
                model_registry_path: None,
                registry: None,
                cwd: None,
                policy: None,
                auth: None,
                output_format: OutputFormat::StreamJson,
                verbose: false,
                trusted_paths: Vec::new(),
                sandbox_preset: None,
                sandbox_gh: Default::default(),
                fallback_models: Vec::new(),
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
            })
        );
    }

    #[test]
    fn parses_model_and_cwd() {
        let _env = EnvVarGuard::set_str("CHELA_VERBOSE", "");
        let parsed = Cli::parse(&args(&[
            "--prompt",
            "task",
            "--model",
            "claude-opus-5",
            "--cwd",
            "/tmp/work",
        ]))
        .expect("parse");
        assert_eq!(
            parsed,
            Cli::OneShot(OneShotOptions {
                prompt: "task".to_string(),
                model: Some("claude-opus-5".to_string()),
                model_registry_path: None,
                registry: None,
                cwd: Some("/tmp/work".to_string()),
                policy: None,
                auth: None,
                output_format: OutputFormat::StreamJson,
                verbose: false,
                trusted_paths: Vec::new(),
                sandbox_preset: None,
                sandbox_gh: Default::default(),
                fallback_models: Vec::new(),
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
            })
        );
    }

    // chela#325 AC1: a single --fallback model is parsed and threaded into
    // OneShotOptions (which build_runtime later consumes to wrap the client).
    #[test]
    fn parses_single_fallback_model() {
        let parsed = Cli::parse(&args(&[
            "--model",
            "glm-5.2",
            "--fallback",
            "claude-opus-4-6",
            "-p",
            "task",
        ]))
        .expect("parse");
        assert_eq!(
            parsed,
            Cli::OneShot(OneShotOptions {
                prompt: "task".to_string(),
                model: Some("glm-5.2".to_string()),
                model_registry_path: None,
                registry: None,
                cwd: None,
                policy: None,
                auth: None,
                output_format: OutputFormat::StreamJson,
                verbose: false,
                trusted_paths: Vec::new(),
                sandbox_preset: None,
                sandbox_gh: Default::default(),
                fallback_models: vec!["claude-opus-4-6".to_string()],
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
            })
        );
    }

    #[test]
    fn registry_alias_and_chain_resolve_in_cli_options() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../chela-providers/tests/fixtures/models.v1.yaml"
        );
        let parsed = Cli::parse(&args(&[
            "--model",
            "gpt-default",
            "--fallback",
            "glm-chain",
            "--model-registry",
            path,
            "-p",
            "task",
        ]))
        .unwrap();
        match parsed {
            Cli::OneShot(o) => {
                assert_eq!(o.model.as_deref(), Some("chatgpt-codex/gpt-6-sol"));
                assert_eq!(o.fallback_models, ["claude-sonnet-5"]);
                assert!(o.registry.is_some());
            }
            _ => panic!("expected one shot"),
        }
    }
    #[test]
    fn agent_alias_is_refused_after_resolution() {
        let dir = std::env::temp_dir().join(format!("chela-agent-alias-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("models.yaml");
        let fixture = include_str!("../../chela-providers/tests/fixtures/models.v1.yaml");
        std::fs::write(
            &path,
            fixture.replace("model: glm-5.3", "model: agent/claude-sonnet-5"),
        )
        .unwrap();
        let err = Cli::parse(&args(&[
            "-p",
            "task",
            "--fallback",
            "glm-default",
            "--model-registry",
            path.to_str().unwrap(),
        ]))
        .unwrap_err();
        assert!(
            err.contains("--fallback does not support agent/ models"),
            "{err}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn chela_model_env_uses_registry_alias() {
        let _lock = test_env_lock();
        let _env = EnvVarGuard::set_str("CHELA_MODEL", "gpt-default");
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../chela-providers/tests/fixtures/models.v1.yaml"
        );
        let parsed = Cli::parse(&args(&["-p", "task", "--model-registry", path])).unwrap();
        match parsed {
            Cli::OneShot(o) => assert_eq!(o.model.as_deref(), Some("chatgpt-codex/gpt-6-sol")),
            _ => panic!("expected one shot"),
        }
    }

    // chela#325 AC2: comma-separated values in one flag configure multiple
    // fallbacks, in order.
    #[test]
    fn parses_comma_separated_fallback_models() {
        let parsed = Cli::parse(&args(&[
            "--model",
            "claude-opus-4-6",
            "--fallback",
            "glm-5.2,gpt-5.5",
            "-p",
            "task",
        ]))
        .expect("parse");
        assert_eq!(
            parsed,
            Cli::OneShot(OneShotOptions {
                prompt: "task".to_string(),
                model: Some("claude-opus-4-6".to_string()),
                model_registry_path: None,
                registry: None,
                cwd: None,
                policy: None,
                auth: None,
                output_format: OutputFormat::StreamJson,
                verbose: false,
                trusted_paths: Vec::new(),
                sandbox_preset: None,
                sandbox_gh: Default::default(),
                fallback_models: vec!["glm-5.2".to_string(), "gpt-5.5".to_string()],
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
            })
        );
    }

    // --fallback is repeatable, like --trusted-path: each occurrence appends
    // rather than overwriting the previous one.
    #[test]
    fn fallback_flag_is_repeatable_and_accumulates() {
        let parsed = Cli::parse(&args(&[
            "-p",
            "task",
            "--fallback",
            "glm-5.2",
            "--fallback",
            "gpt-5.5",
        ]))
        .expect("parse");
        match parsed {
            Cli::OneShot(OneShotOptions {
                fallback_models, ..
            }) => {
                assert_eq!(
                    fallback_models,
                    vec!["glm-5.2".to_string(), "gpt-5.5".to_string()]
                );
            }
            other => panic!("expected OneShot, got {other:?}"),
        }
    }

    // Empty segments (trailing/leading/double commas) must not produce blank
    // model strings that would later fail provider detection.
    #[test]
    fn fallback_filters_empty_segments() {
        let parsed =
            Cli::parse(&args(&["-p", "task", "--fallback", "glm-5.2,,gpt-5.5,"])).expect("parse");
        match parsed {
            Cli::OneShot(OneShotOptions {
                fallback_models, ..
            }) => {
                assert_eq!(
                    fallback_models,
                    vec!["glm-5.2".to_string(), "gpt-5.5".to_string()]
                );
            }
            other => panic!("expected OneShot, got {other:?}"),
        }
    }

    // --fallback threads through the Interactive path too (CommonOptions),
    // not just OneShotOptions.
    #[test]
    fn fallback_flag_parses_in_interactive_mode() {
        let parsed = Cli::parse(&args(&["--interactive", "--fallback", "glm-5.2"])).expect("parse");
        match parsed {
            Cli::Interactive(CommonOptions {
                fallback_models, ..
            }) => {
                assert_eq!(fallback_models, vec!["glm-5.2".to_string()]);
            }
            other => panic!("expected Interactive, got {other:?}"),
        }
    }

    // chela#325: agent/ models are subprocess-based and build_bare_client has
    // no arm for them — this must be a hard CONFIG error at parse time, not
    // the AC4 warn-and-skip path used for auth failures.
    #[test]
    fn fallback_rejects_agent_model() {
        let error = Cli::parse(&args(&[
            "-p",
            "task",
            "--fallback",
            "agent/claude-sonnet-5",
        ]))
        .expect_err("agent/ fallback must be rejected");
        assert!(error.contains("agent/"), "{error}");
        assert!(error.contains("--fallback"), "{error}");
    }

    // The agent/ guard must catch a rejected model anywhere in a
    // comma-separated list, not just when it is first.
    #[test]
    fn fallback_rejects_agent_model_mixed_with_valid_ones() {
        let error = Cli::parse(&args(&[
            "-p",
            "task",
            "--fallback",
            "glm-5.2,agent/claude-sonnet-5",
        ]))
        .expect_err("agent/ fallback must be rejected even when not first");
        assert!(error.contains("agent/claude-sonnet-5"), "{error}");
    }

    #[test]
    fn cli_tools_flag_parses_a_list_and_is_one_shot_only() {
        let parsed = Cli::parse(&args(&[
            "-p",
            "x",
            "--tools",
            "read_file, grep_search,,",
            "--system-prompt-file",
            "/tmp/s.md",
        ]))
        .expect("parse");
        match parsed {
            Cli::OneShot(options) => {
                assert_eq!(
                    options.tools,
                    Some(vec!["read_file".to_string(), "grep_search".to_string()])
                );
                assert_eq!(
                    options.system_prompt_file,
                    Some(std::path::PathBuf::from("/tmp/s.md"))
                );
            }
            other => panic!("expected one-shot, got {other:?}"),
        }
        assert!(Cli::parse(&args(&["--interactive", "--tools", "bash"])).is_err());
        assert!(Cli::parse(&args(&["--interactive", "--system-prompt-file", "/tmp/s"])).is_err());
        assert!(Cli::parse(&args(&["-p", "x", "--tools"])).is_err());
    }

    #[test]
    fn subagent_system_prompt_replaces_instructions_keeps_environment() {
        let dir = std::env::temp_dir().join(format!("chela-750-sp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("s.md");
        std::fs::write(&file, "BODY").expect("write");
        let sections = vec![
            "intro".to_string(),
            "system".to_string(),
            chela_kernel::SYSTEM_PROMPT_DYNAMIC_BOUNDARY.to_string(),
            "env".to_string(),
            "project".to_string(),
        ];
        let out = super::subagent_system_prompt(sections.clone(), Some(&file)).expect("replaced");
        assert_eq!(out[0], "BODY");
        assert_eq!(out[2], "env");
        assert!(!out.iter().any(|s| s == "intro" || s == "system"));
        assert_eq!(
            super::subagent_system_prompt(sections.clone(), None).expect("none"),
            sections
        );
        assert!(super::subagent_system_prompt(sections, Some(&dir.join("missing"))).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn process_start_parent_call_id_reads_the_env_var() {
        std::env::set_var("CHELA_PARENT_CALL_ID", "toolu_42");
        assert_eq!(super::parent_call_id().as_deref(), Some("toolu_42"));
        std::env::set_var("CHELA_PARENT_CALL_ID", "");
        assert_eq!(super::parent_call_id(), None);
        std::env::remove_var("CHELA_PARENT_CALL_ID");
        assert_eq!(super::parent_call_id(), None);
    }

    #[test]
    fn child_inherits_the_parents_policy_flags() {
        use super::child_policy_args as args;
        let want = |p: &str| vec!["--policy".to_string(), p.to_string()];
        assert_eq!(
            args(Some(PolicyChoice::AllowAll), PolicyChoice::AllowAll),
            want("allow-all")
        );
        // A parent running headless, explicit or auto-detected, gives a headless child.
        assert_eq!(
            args(Some(PolicyChoice::Headless), PolicyChoice::Headless),
            want("headless")
        );
        assert_eq!(args(None, PolicyChoice::Headless), want("headless"));
        // No flag and no credentials: nothing to inherit, the child auto-detects too.
        assert!(args(None, PolicyChoice::AllowAll).is_empty());
    }

    #[test]
    fn parses_policy_allow_all_and_headless() {
        let parsed = Cli::parse(&args(&["-p", "x", "--policy", "allow-all"])).expect("parse");
        assert_eq!(
            parsed,
            Cli::OneShot(OneShotOptions {
                prompt: "x".to_string(),
                model: None,
                model_registry_path: None,
                registry: None,
                cwd: None,
                policy: Some(PolicyChoice::AllowAll),
                auth: None,
                output_format: OutputFormat::StreamJson,
                verbose: false,
                trusted_paths: Vec::new(),
                sandbox_preset: None,
                sandbox_gh: Default::default(),
                fallback_models: Vec::new(),
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
            })
        );

        let parsed = Cli::parse(&args(&["-p", "x", "--policy", "headless"])).expect("parse");
        assert_eq!(
            parsed,
            Cli::OneShot(OneShotOptions {
                prompt: "x".to_string(),
                model: None,
                model_registry_path: None,
                registry: None,
                cwd: None,
                policy: Some(PolicyChoice::Headless),
                auth: None,
                output_format: OutputFormat::StreamJson,
                verbose: false,
                trusted_paths: Vec::new(),
                sandbox_preset: None,
                sandbox_gh: Default::default(),
                fallback_models: Vec::new(),
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
            })
        );
    }

    #[test]
    fn rejects_an_unknown_policy() {
        let error = Cli::parse(&args(&["-p", "x", "--policy", "yolo"])).expect_err("reject");
        assert!(error.contains("allow-all"), "{error}");
        assert!(error.contains("headless"), "{error}");
    }

    #[test]
    fn auto_detect_keys_on_chelas_own_credential_store() {
        // Never the real `~/.chela` OR `~/.claude`: both CHELA_HOME and CLAUDE_CONFIG_HOME
        // are redirected to throwaway temp dirs for the duration of this test and restored
        // afterwards (even on panic, via the RAII guard), under a lock shared with any other
        // test that mutates them. Isolating only CHELA_HOME would leak this MACHINE's real
        // `~/.claude/.credentials.json` (if any) into `any_known_credential_exists`, which
        // now checks the fallback store too (gobikom/chela#114).
        let _guard = test_env_lock();
        let dir = std::env::temp_dir().join(format!(
            "chela-policy-autodetect-test-{}",
            std::process::id()
        ));
        let claude_home = std::env::temp_dir().join(format!(
            "chela-policy-autodetect-test-claude-home-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::create_dir_all(&claude_home).expect("create claude home");
        let _env = EnvVarGuard::set("CHELA_HOME", &dir);
        let _claude_env = EnvVarGuard::set("CLAUDE_CONFIG_HOME", &claude_home);
        // HOME too, since chela#222: `codex_credential_paths()` reads
        // `~/.codex/auth.json`, and this machine has a real one. Without the
        // redirect the codex credential would leak into this test's
        // "nothing exists yet" precondition.
        let _home_env = EnvVarGuard::set("HOME", &claude_home);
        // chela#518 (pre-existing fix): env-var credentials leak the same way —
        // cleared, not redirected, because "empty" is the precondition.
        let _anthropic_key = EnvVarGuard::unset("ANTHROPIC_API_KEY");
        let _anthropic_token = EnvVarGuard::unset("ANTHROPIC_AUTH_TOKEN");

        let (_, has_credentials) = measure_credentials();
        assert_eq!(
            resolve_policy_choice(None, has_credentials),
            PolicyChoice::AllowAll,
            "no credentials.json yet — allow-all"
        );

        std::fs::write(dir.join("credentials.json"), "{}").expect("write credentials.json");
        let (_, has_credentials) = measure_credentials();
        assert_eq!(
            resolve_policy_choice(None, has_credentials),
            PolicyChoice::Headless,
            "credentials.json now exists — headless"
        );

        // An explicit --policy always wins over auto-detect, even with credentials present.
        assert_eq!(
            resolve_policy_choice(Some(PolicyChoice::AllowAll), has_credentials),
            PolicyChoice::AllowAll
        );

        // chela#1240: a Grok-only login is a credential too — never allow-all.
        std::fs::remove_file(dir.join("credentials.json")).expect("remove credentials.json");
        std::fs::create_dir_all(dir.join("grok-auth")).expect("create grok-auth");
        std::fs::write(dir.join("grok-auth").join("default.json"), "{}").expect("write grok");
        let (_, has_credentials) = measure_credentials();
        assert_eq!(
            resolve_policy_choice(None, has_credentials),
            PolicyChoice::Headless,
            "grok-auth/default.json alone — headless"
        );
        assert!(known_credential_paths().contains(&dir.join("grok-auth").join("default.json")));

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&claude_home);
    }

    #[test]
    fn auto_detect_and_context_both_see_the_claude_code_fallback_credential() {
        // Widened chela#103 M1b round 2 (gobikom/chela#114): the `--policy` auto-detect
        // TRIGGER now covers the same stores `PolicyContext` already did, not only chela's
        // own — bench passes `--policy allow-all` explicitly (PR #109), so auto-detect
        // never runs for it regardless, and the narrower trigger this replaces was
        // protecting nothing while leaving a fallback-only auth configuration unpoliced.
        let _guard = test_env_lock();
        let chela_home = std::env::temp_dir().join(format!(
            "chela-policy-fallback-test-chela-home-{}",
            std::process::id()
        ));
        let claude_home = std::env::temp_dir().join(format!(
            "chela-policy-fallback-test-claude-home-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&chela_home).expect("create chela home");
        std::fs::create_dir_all(&claude_home).expect("create claude home");
        let _chela_env = EnvVarGuard::set("CHELA_HOME", &chela_home);
        let _claude_env = EnvVarGuard::set("CLAUDE_CONFIG_HOME", &claude_home);
        // HOME too, since chela#222 — see the sibling test above: this
        // machine has a real `~/.codex/auth.json` that must not leak into
        // the "neither store has a file yet" precondition.
        let _home_env = EnvVarGuard::set("HOME", &claude_home);
        // chela#518 (pre-existing fix): env-var credentials leak the same way.
        let _anthropic_key = EnvVarGuard::unset("ANTHROPIC_API_KEY");
        let _anthropic_token = EnvVarGuard::unset("ANTHROPIC_AUTH_TOKEN");

        // Neither store has a file yet.
        let (paths, has_credentials) = measure_credentials();
        assert_eq!(
            resolve_policy_choice(None, has_credentials),
            PolicyChoice::AllowAll
        );
        let ctx = build_policy_context(
            std::path::Path::new("/tmp"),
            paths,
            has_credentials,
            None,
            vec![],
            vec![],
        );
        assert!(!ctx.has_credentials, "nothing written yet: {ctx:?}");

        // Only the Claude Code fallback gets a credential.
        std::fs::write(claude_home.join(".credentials.json"), "{}").expect("write fallback cred");

        // The auto-detect TRIGGER now fires on the fallback store too.
        let (paths, has_credentials) = measure_credentials();
        assert_eq!(
            resolve_policy_choice(None, has_credentials),
            PolicyChoice::Headless,
            "trigger must cover the fallback store, not only chela's own"
        );
        let ctx = build_policy_context(
            std::path::Path::new("/tmp"),
            paths,
            has_credentials,
            None,
            vec![],
            vec![],
        );
        assert!(
            ctx.has_credentials,
            "the fallback credential must be visible to the policy context: {ctx:?}"
        );
        assert!(ctx
            .credential_paths
            .contains(&claude_home.join(".credentials.json")));

        let _ = std::fs::remove_dir_all(&chela_home);
        let _ = std::fs::remove_dir_all(&claude_home);
    }

    #[test]
    fn both_credential_stores_present_are_both_reported_and_trigger_headless() {
        // The combined case neither of the two tests above exercises alone: with BOTH
        // chela's own store and the Claude Code fallback present, auto-detect selects
        // headless and the context reports both paths.
        let _guard = test_env_lock();
        let chela_home = std::env::temp_dir().join(format!(
            "chela-policy-both-test-chela-home-{}",
            std::process::id()
        ));
        let claude_home = std::env::temp_dir().join(format!(
            "chela-policy-both-test-claude-home-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&chela_home).expect("create chela home");
        std::fs::create_dir_all(&claude_home).expect("create claude home");
        let _chela_env = EnvVarGuard::set("CHELA_HOME", &chela_home);
        let _claude_env = EnvVarGuard::set("CLAUDE_CONFIG_HOME", &claude_home);

        std::fs::write(chela_home.join("credentials.json"), "{}").expect("write chela cred");
        std::fs::write(claude_home.join(".credentials.json"), "{}").expect("write fallback cred");

        let (paths, has_credentials) = measure_credentials();
        assert_eq!(
            resolve_policy_choice(None, has_credentials),
            PolicyChoice::Headless
        );
        let ctx = build_policy_context(
            std::path::Path::new("/tmp"),
            paths,
            has_credentials,
            None,
            vec![],
            vec![],
        );
        assert!(ctx.has_credentials);
        assert!(ctx
            .credential_paths
            .contains(&chela_home.join("credentials.json")));
        assert!(ctx
            .credential_paths
            .contains(&claude_home.join(".credentials.json")));

        let _ = std::fs::remove_dir_all(&chela_home);
        let _ = std::fs::remove_dir_all(&claude_home);
    }

    #[test]
    #[cfg(unix)]
    fn path_might_hold_credentials_fails_closed_on_io_ambiguity() {
        // ELOOP, not EACCES: a self-referential symlink as an intermediate path component
        // forces the kernel to refuse resolution — portable and non-privileged (unlike
        // chmod-based EACCES, which root bypasses), exercising the "not NotFound" branch
        // path_might_hold_credentials documents as fail-closed (treated as present).
        let dir =
            std::env::temp_dir().join(format!("chela-policy-eloop-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let loop_link = dir.join("loop");
        std::os::unix::fs::symlink(&loop_link, &loop_link).expect("create self-symlink");

        let ambiguous_path = loop_link.join("credentials.json");
        assert!(
            path_might_hold_credentials(&ambiguous_path),
            "an unresolvable path must be treated as possibly holding a credential"
        );

        let _ = std::fs::remove_file(&loop_link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn accepts_stream_json_and_text_rejects_others() {
        // stream-json is accepted
        assert!(Cli::parse(&args(&["-p", "x", "--output-format", "stream-json"])).is_ok());
        // text is accepted
        assert!(Cli::parse(&args(&["-p", "x", "--output-format", "text"])).is_ok());
        // unknown formats are rejected
        let error = Cli::parse(&args(&["-p", "x", "--output-format", "json"]))
            .expect_err("json must be rejected");
        assert!(error.contains("stream-json"), "{error}");
        assert!(error.contains("text"), "{error}");
        // Omitting is fine — auto-detected from TTY.
        assert!(Cli::parse(&args(&["-p", "x"])).is_ok());
    }

    #[test]
    fn rejects_unknown_flags_rather_than_ignoring_them() {
        // Silently ignoring --outputformat would run with a format the caller did not ask
        // for, which is worse than refusing.
        let error =
            Cli::parse(&args(&["-p", "x", "--outputformat", "stream-json"])).expect_err("reject");
        assert!(error.contains("unrecognised argument"), "{error}");
    }

    #[test]
    fn requires_a_non_empty_prompt() {
        assert!(Cli::parse(&args(&["--model", "m"])).is_err());
        let error = Cli::parse(&args(&["-p", "   "])).expect_err("blank prompt");
        assert!(error.contains("must not be empty"), "{error}");
    }

    #[test]
    fn flags_needing_values_report_a_missing_one() {
        for flag in [
            "-p",
            "--prompt",
            "--model",
            "--cwd",
            "--output-format",
            "--policy",
        ] {
            let error = Cli::parse(&args(&[flag])).expect_err("missing value");
            assert!(error.contains("requires a value"), "{flag}: {error}");
        }
    }

    #[test]
    fn help_and_version_win_over_other_arguments() {
        assert_eq!(Cli::parse(&args(&["-p", "x", "--help"])), Ok(Cli::Help));
        assert_eq!(Cli::parse(&args(&["-V"])), Ok(Cli::Version));
    }

    #[test]
    fn login_takes_no_arguments() {
        assert_eq!(Cli::parse(&args(&["login"])), Ok(Cli::Login));
        assert!(Cli::parse(&args(&["login", "--model", "m"])).is_err());
    }

    #[test]
    fn login_codex_parses_and_rejects_extras() {
        assert_eq!(Cli::parse(&args(&["login", "codex"])), Ok(Cli::LoginCodex));
        assert!(Cli::parse(&args(&["login", "codex", "extra"])).is_err());
        // Unknown login targets name the supported set rather than
        // silently aliasing to the claude-sub flow.
        assert!(Cli::parse(&args(&["login", "unknown"])).is_err());
    }

    /// chela#1240: `login grok` parses, takes no extras, and the unknown-target message
    /// lists it.
    #[test]
    fn login_grok_parses_and_rejects_extras() {
        assert_eq!(Cli::parse(&args(&["login", "grok"])), Ok(Cli::LoginGrok));
        let extra = Cli::parse(&args(&["login", "grok", "x"])).expect_err("extra");
        assert!(
            extra.contains("login grok takes no further arguments"),
            "{extra}"
        );
        let unknown = Cli::parse(&args(&["login", "unknown"])).expect_err("unknown");
        assert!(
            unknown.contains("`login codex`") && unknown.contains("`login grok`"),
            "{unknown}"
        );
        assert!(super::USAGE.contains("chela login grok"));
    }

    #[test]
    fn usage_grok_parses_and_rejects_extras() {
        assert_eq!(Cli::parse(&args(&["usage", "grok"])), Ok(Cli::UsageGrok));
        let missing = Cli::parse(&args(&["usage"])).expect_err("missing");
        assert!(missing.contains("`grok`"), "{missing}");
        let unknown = Cli::parse(&args(&["usage", "codex"])).expect_err("unknown");
        assert!(unknown.contains("`grok`"), "{unknown}");
        let extra = Cli::parse(&args(&["usage", "grok", "x"])).expect_err("extra");
        assert!(extra.contains("takes no further arguments"), "{extra}");
        assert!(super::USAGE.contains("chela usage grok"));
        assert!(super::USAGE.contains("x_search"));
    }

    #[test]
    fn usage_budget_parses_and_rejects_extras() {
        assert_eq!(
            Cli::parse(&args(&["usage", "budget"])),
            Ok(Cli::UsageBudget)
        );
        let extra = Cli::parse(&args(&["usage", "budget", "--json"])).unwrap_err();
        assert!(
            extra.contains("usage budget takes no further arguments"),
            "{extra}"
        );
        assert!(Cli::parse(&args(&["usage"]))
            .unwrap_err()
            .contains("`budget`"));
        assert!(super::USAGE.contains("chela usage budget"));
    }

    #[test]
    fn empty_grok_usage_prints_and_exits_1() {
        let empty = Err(chela_providers::grok_usage::GrokUsageError::Failed(
            chela_providers::grok_usage::EMPTY_REPORT.to_string(),
        ));
        assert_eq!(super::usage_grok_exit(empty), Err(ExitCode::TaskFailed));
        assert!(super::usage_grok_exit(Ok("Credits used: 9%".to_string())).is_ok());
        let other = Err(chela_providers::grok_usage::GrokUsageError::Failed(
            "usage grok failed: Grok credential unreadable".to_string(),
        ));
        assert_eq!(super::usage_grok_exit(other), Err(ExitCode::TaskFailed));
        let auth = Err(chela_providers::grok_usage::GrokUsageError::Auth(
            "no Grok login — run `chela login grok`".to_string(),
        ));
        assert_eq!(super::usage_grok_exit(auth), Err(ExitCode::ProviderAuth));
    }

    #[test]
    fn parses_interactive_mode() {
        let parsed =
            Cli::parse(&args(&["--interactive", "--model", "claude-sonnet-5"])).expect("parse");
        assert_eq!(
            parsed,
            Cli::Interactive(CommonOptions {
                model: Some("claude-sonnet-5".to_string()),
                model_registry_path: None,
                registry: None,
                cwd: None,
                policy: None,
                auth: None,
                output_format: OutputFormat::StreamJson,
                verbose: false,
                trusted_paths: Vec::new(),
                sandbox_preset: None,
                sandbox_gh: Default::default(),
                fallback_models: Vec::new(),
                resume: false,
                continue_session: false,
                sessions: false,
                persist: true,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
                hermetic: None,
                input_format: None,
                session_dir: None,
                detach: false,
                approval_channel: false,
                include_partial_messages: false,
            })
        );
    }

    #[test]
    fn parses_bare_interactive() {
        let parsed = Cli::parse(&args(&["--interactive"])).expect("parse");
        assert_eq!(
            parsed,
            Cli::Interactive(CommonOptions {
                model: None,
                model_registry_path: None,
                registry: None,
                cwd: None,
                policy: None,
                auth: None,
                output_format: OutputFormat::StreamJson,
                verbose: false,
                trusted_paths: Vec::new(),
                sandbox_preset: None,
                sandbox_gh: Default::default(),
                fallback_models: Vec::new(),
                resume: false,
                continue_session: false,
                sessions: false,
                persist: true,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
                hermetic: None,
                input_format: None,
                session_dir: None,
                detach: false,
                approval_channel: false,
                include_partial_messages: false,
            })
        );
    }

    #[test]
    fn interactive_and_prompt_are_mutually_exclusive() {
        let error = Cli::parse(&args(&["--interactive", "-p", "task"])).expect_err("reject");
        assert!(error.contains("mutually exclusive"), "{error}");
    }

    #[test]
    fn interactive_with_cwd_and_policy() {
        let parsed = Cli::parse(&args(&[
            "--interactive",
            "--cwd",
            "/tmp/work",
            "--policy",
            "headless",
        ]))
        .expect("parse");
        assert_eq!(
            parsed,
            Cli::Interactive(CommonOptions {
                model: None,
                model_registry_path: None,
                registry: None,
                cwd: Some("/tmp/work".to_string()),
                policy: Some(PolicyChoice::Headless),
                auth: None,
                output_format: OutputFormat::StreamJson,
                verbose: false,
                trusted_paths: Vec::new(),
                sandbox_preset: None,
                sandbox_gh: Default::default(),
                fallback_models: Vec::new(),
                resume: false,
                continue_session: false,
                sessions: false,
                persist: true,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
                hermetic: None,
                input_format: None,
                session_dir: None,
                detach: false,
                approval_channel: false,
                include_partial_messages: false,
            })
        );
    }

    // Round-1 C1 + round-2 C2: the renderer mutex was re-acquired while
    // held twice (nested call in one statement; named guard across a
    // re-lock) — both hang forever in production. lock_renderer now carries
    // a re-entrancy tripwire; this test PROVES it fires instead of hanging.
    #[test]
    fn renderer_lock_tripwire_panics_on_reentry() {
        use std::sync::{Arc, Mutex};
        let renderer = Arc::new(Mutex::new(chela_transport::text::TextRenderer::new()));
        let first = super::lock_renderer(&renderer);
        // Same-thread re-acquire while `first` is held: the tripwire must
        // panic, not block.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = super::lock_renderer(&renderer);
        }));
        drop(first);
        assert!(
            result.is_err(),
            "re-entrant lock_renderer must panic (tripwire), not hang"
        );
    }

    // chela#542: warning only on a real mismatch.
    #[test]
    fn version_mismatch_warning_cases() {
        use super::version_mismatch_warning;
        // Match — silent.
        assert_eq!(
            version_mismatch_warning("1.33.1", "chela 1.33.1", "/bin/chela"),
            None
        );
        // Mismatch — actionable message names both versions + path.
        let w = version_mismatch_warning("1.32.0", "chela 1.33.0", "/home/u/ops/bin/chela")
            .expect("mismatch must warn");
        assert!(w.contains("running v1.32.0"), "{w}");
        assert!(w.contains("v1.33.0"), "{w}");
        assert!(w.contains("/home/u/ops/bin/chela"), "{w}");
        assert!(w.contains("restart"), "{w}");
        // Unparseable/empty disk output — silent, never crash.
        assert_eq!(version_mismatch_warning("1.33.1", "", "/bin/chela"), None);
        assert_eq!(
            version_mismatch_warning(
                "1.33.1",
                "
",
                "/bin/chela"
            ),
            None
        );
        // Bare semver (no `chela` prefix) still parsed.
        assert_eq!(
            version_mismatch_warning("1.33.1", "1.33.1", "/bin/chela"),
            None
        );
    }

    // chela#538: auth status is local-only; unknown providers degrade to
    // None (no tag) rather than guessing.
    #[test]
    fn model_auth_status_unknown_provider_is_none() {
        assert_eq!(super::model_auth_status("not-a-provider", "m"), None);
    }

    /// B12: the registry name `xai-grok` reads the Grok store. An unreadable file is
    /// unknown (`None`), not a definite expiry.
    #[test]
    fn model_auth_status_xai_grok_unreadable_store_is_unknown() {
        let _lock = test_env_lock();
        let home = std::env::temp_dir().join(format!(
            "chela-auth-status-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&home).expect("home");
        let guard = EnvVarGuard::set("CHELA_HOME", &home);
        let auth = chela_providers::CodexAuth {
            access_token: "fake-access-not-a-token".into(),
            refresh_token: "fake-refresh-not-a-token".into(),
            expires_at: 4_102_444_800,
            account_id: String::new(),
        };
        chela_providers::codex_auth_store::save_login_in(
            chela_providers::codex_auth_store::AuthStore::Grok,
            "default",
            &auth,
        )
        .expect("save");
        assert_eq!(
            super::model_auth_status("xai-grok", "grok-sub/grok-4.7"),
            Some(true)
        );
        assert_eq!(
            super::model_auth_status("grok", "grok-sub/grok-4.7"),
            Some(true)
        );
        let path = home.join("grok-auth").join("default.json");
        std::fs::remove_file(&path).expect("remove");
        std::fs::create_dir(&path).expect("unreadable");
        assert_eq!(
            super::model_auth_status("xai-grok", "grok-sub/grok-4.7"),
            None
        );
        drop(guard);
        std::fs::remove_dir_all(&home).ok();
    }

    // ---- chela#555: /retry backwards selection ----

    fn husk(n: u32) -> chela_kernel::conversation::CompletedTask {
        // A 0-turn exhaustion husk: no state (set_task_goal never ran).
        chela_kernel::conversation::CompletedTask {
            task_number: n,
            started_at: std::time::SystemTime::UNIX_EPOCH,
            ended_at: std::time::SystemTime::UNIX_EPOCH,
            start_turn: 0,
            end_turn: 0,
            turns: 0,
            spend: chela_context::Spend::default(),
            outcome: TaskOutcome::Exhausted,
            task_state: None,
            delegation_info: None,
        }
    }

    fn saved_state(id: &str) -> TaskState {
        TaskState {
            goal: format!("goal-{id}"),
            plan: vec![],
            acceptance_criteria: vec![],
            phase: chela_kernel::TaskPhase::Executing,
            phase_step: None,
            phase_total: None,
        }
    }

    #[test]
    fn retry_finds_state_from_earlier_task_past_husks() {
        let mut real = husk(1);
        real.task_state = Some(saved_state("one"));
        let done = chela_kernel::conversation::CompletedTask {
            outcome: TaskOutcome::Done,
            ..husk(2)
        };
        let tasks = vec![real, done, husk(3), husk(4), husk(5)];
        let (outcome, state) = select_retry_task(&tasks).expect("must find the real task");
        assert_eq!(outcome, TaskOutcome::Exhausted);
        assert_eq!(state.expect("state").goal, "goal-one");
    }

    #[test]
    fn retry_finds_latest_failed_with_state_before_earlier_exhausted() {
        // Backwards scan picks the MOST RECENT task with state, not the first.
        let mut early = husk(1);
        early.task_state = Some(saved_state("early"));
        let mut late = husk(2);
        late.outcome = TaskOutcome::Failed;
        late.task_state = Some(saved_state("late"));
        let tasks = vec![early, husk(3), late];
        let (_, state) = select_retry_task(&tasks).expect("must find late");
        assert_eq!(state.expect("state").goal, "goal-late");
    }

    #[test]
    fn retry_all_husks_no_state_is_none() {
        let tasks = vec![husk(1), husk(2), husk(3)];
        assert!(select_retry_task(&tasks).is_none());
    }

    #[test]
    fn retry_empty_list_is_none() {
        assert!(select_retry_task(&[]).is_none());
    }

    #[test]
    fn retry_done_tasks_are_skipped() {
        let mut done_only = husk(1);
        done_only.outcome = TaskOutcome::Done;
        done_only.task_state = Some(saved_state("done"));
        let tasks = vec![done_only];
        assert!(select_retry_task(&tasks).is_none(), "Done is not retryable");
    }

    #[test]
    fn retry_0_turn_husks_do_not_block_recovery() {
        // The exact #555 shape: real failed task, then N 0-turn husks.
        let mut real = husk(1);
        real.outcome = TaskOutcome::Failed;
        real.task_state = Some(saved_state("real"));
        let tasks: Vec<_> =
            std::iter::successors(Some(real), |prev| Some(husk(prev.task_number + 1)))
                .take(9)
                .collect();
        let (_, state) = select_retry_task(&tasks).expect("husks must not block");
        assert_eq!(state.expect("state").goal, "goal-real");
    }

    #[test]
    fn retry_selects_auth_expired_task_with_state() {
        // chela#627: the auth-failure hint says `/model <name>`, then `/retry`.
        let mut auth = husk(1);
        auth.outcome = TaskOutcome::AuthExpired;
        auth.task_state = Some(saved_state("auth"));
        let (outcome, state) = select_retry_task(&[auth]).expect("AuthExpired is retryable");
        assert_eq!(outcome, TaskOutcome::AuthExpired);
        assert_eq!(state.expect("state").goal, "goal-auth");
        assert!(!super::is_retryable_outcome(TaskOutcome::PolicyDenied));
    }

    #[test]
    fn classify_line_skips_empty_and_whitespace() {
        assert_eq!(classify_line(""), LineAction::Skip);
        assert_eq!(classify_line("   "), LineAction::Skip);
        assert_eq!(classify_line("\n"), LineAction::Skip);
        assert_eq!(classify_line("  \t\n  "), LineAction::Skip);
    }

    #[test]
    fn classify_line_multi_line_paste_is_always_a_prompt() {
        // chela#876 review R2: a paste containing newlines is never a slash
        // command — the whole trimmed block reaches the model as one prompt.
        assert_eq!(
            classify_line("/model gpt-5\nnotes"),
            LineAction::Send("/model gpt-5\nnotes".to_string())
        );
        assert_eq!(
            classify_line("/compact please\nsummarise this"),
            LineAction::Send("/compact please\nsummarise this".to_string())
        );
        assert_eq!(
            classify_line("/exit\nand also this"),
            LineAction::Send("/exit\nand also this".to_string())
        );
    }

    #[test]
    fn classify_line_quits_on_exit_and_quit() {
        assert_eq!(classify_line("/exit"), LineAction::Quit);
        assert_eq!(classify_line("/quit"), LineAction::Quit);
        assert_eq!(classify_line("  /exit  "), LineAction::Quit);
        assert_eq!(classify_line("/quit\n"), LineAction::Quit);
    }

    #[test]
    fn classify_line_sends_normal_input() {
        assert_eq!(
            classify_line("hello world\n"),
            LineAction::Send("hello world".to_string())
        );
        assert_eq!(
            classify_line("  say hi  \n"),
            LineAction::Send("say hi".to_string())
        );
    }

    #[test]
    fn classify_line_does_not_quit_on_partial_match() {
        assert_eq!(
            classify_line("/exit now"),
            LineAction::Send("/exit now".to_string())
        );
        assert_eq!(
            classify_line("/quitting"),
            LineAction::Send("/quitting".to_string())
        );
    }

    #[test]
    fn classify_line_retry() {
        assert_eq!(classify_line("/retry\n"), LineAction::Retry);
        assert_eq!(classify_line("  /retry  \n"), LineAction::Retry);
        assert_eq!(
            classify_line("/retry now"),
            LineAction::Send("/retry now".to_string())
        );
    }

    // chela#518
    #[test]
    fn classify_line_model() {
        assert_eq!(classify_line("/model"), LineAction::Model(None));
        assert_eq!(classify_line("/model\n"), LineAction::Model(None));
        assert_eq!(
            classify_line("/model claude-sonnet-5"),
            LineAction::Model(Some("claude-sonnet-5".to_string()))
        );
        assert_eq!(
            classify_line("/model --list\n"),
            LineAction::Model(Some("--list".to_string()))
        );
        assert_eq!(
            classify_line("/model  opus "),
            LineAction::Model(Some("opus".to_string()))
        );
        // Partial match → Send (not Model).
        assert_eq!(
            classify_line("/modelfoo"),
            LineAction::Send("/modelfoo".to_string())
        );
    }

    // chela#844 W3-2 (B7, B8)
    #[test]
    fn classify_line_compact() {
        assert_eq!(classify_line("/compact"), LineAction::Compact(None));
        assert_eq!(classify_line("/compact\n"), LineAction::Compact(None));
        // B8: whitespace-only suffix is a bare /compact.
        assert_eq!(
            classify_line("/compact   \t "),
            LineAction::Compact(None),
            "trailing whitespace must not become instructions"
        );
        assert_eq!(
            classify_line("/compact keep the API decisions"),
            LineAction::Compact(Some("keep the API decisions".to_string()))
        );
        assert_eq!(
            classify_line("/compact  two  spaces "),
            LineAction::Compact(Some("two  spaces".to_string()))
        );
        // B7: near-misses are ordinary prompts.
        assert_eq!(
            classify_line("/compacting"),
            LineAction::Send("/compacting".to_string())
        );
        assert_eq!(
            classify_line("/compactx"),
            LineAction::Send("/compactx".to_string())
        );
        assert_eq!(
            classify_line("please /compact now"),
            LineAction::Send("please /compact now".to_string())
        );
    }

    // ── chela#518: /model switch failure contract (apply_model_switch) ──

    /// Mock with injectable find/switch/add outcomes: the failure contract is
    /// that `apply_model_switch` propagates Err and performs NO side effects —
    /// pricing/renderer/event updates live in the caller's Ok arm only.
    struct NoSwitchClient {
        found: bool,
        switches: usize,
        adds: usize,
    }

    impl chela_kernel::ApiClient for NoSwitchClient {
        fn stream(
            &mut self,
            _request: chela_kernel::ApiRequest,
        ) -> Result<chela_kernel::StreamOutcome, chela_kernel::RuntimeError> {
            Err(chela_kernel::RuntimeError::new("mock: no stream"))
        }
        fn find_model(&self, _name: &str) -> Option<(usize, usize)> {
            if self.found {
                Some((7, 7))
            } else {
                None
            }
        }
        fn switch_model(&mut self, _group: usize, _model: usize) -> Result<String, String> {
            self.switches += 1;
            Err("switch refused".to_string())
        }
        fn add_model_runtime(
            &mut self,
            _client: Box<dyn chela_kernel::ApiClient>,
            _model: String,
        ) -> Result<(), String> {
            self.adds += 1;
            Err("add refused".to_string())
        }
    }

    impl NoSwitchClient {
        fn new(found: bool) -> Self {
            Self {
                found,
                switches: 0,
                adds: 0,
            }
        }
    }

    #[test]
    fn apply_model_switch_failure_propagates_and_side_effects_stay_in_caller() {
        // In-chain model, switch refused: Err propagates verbatim, exactly one
        // switch attempt, no add attempted.
        let mut client = NoSwitchClient::new(true);
        let mut build = |model: &str| Err(format!("build must not run: {model}"));
        let err = super::apply_model_switch(&mut client, "opus", "glm-5.2", &mut build)
            .expect_err("switch refusal must propagate");
        assert_eq!(err, "switch refused");
        assert_eq!(client.switches, 1);
        assert_eq!(client.adds, 0);

        // Not in chain, build fails: Err names the model AND the model stayed.
        let mut client = NoSwitchClient::new(false);
        let mut build = |_model: &str| Err("no credentials".to_string());
        let err = super::apply_model_switch(&mut client, "opus", "claude-sonnet-5", &mut build)
            .expect_err("build failure must propagate");
        assert!(
            err.contains("cannot build client for claude-sonnet-5"),
            "{err}"
        );
        assert!(err.contains("staying on opus"), "{err}");
        assert_eq!(client.switches, 0);

        // Not in chain, build succeeds, add refused: Err propagates, the built
        // client is handed over (and dropped by the mock) without a switch.
        let mut client = NoSwitchClient::new(false);
        let mut build = |_model: &str| {
            Ok(Box::new(NoSwitchClient::new(false)) as Box<dyn chela_kernel::ApiClient>)
        };
        let err = super::apply_model_switch(&mut client, "opus", "glm-5.3", &mut build)
            .expect_err("add refusal must propagate");
        assert_eq!(err, "add refused");
        assert_eq!(client.adds, 1);
        assert_eq!(client.switches, 0);
    }

    /// chela#748 (pr-test-analyzer): `apply_model_switch`'s own tests above
    /// only ever drive a scripted closure — the REAL closure `/model` builds
    /// (`super::model_switch_build_closure`, extracted from
    /// `handle_model_command` for exactly this reason) had no test coverage
    /// at all. Drives it with a real `build_bare_client` call (GLM, same
    /// pattern `chela-tools::fallback_client`'s own tests use) and asserts
    /// the candidate it returns carries the caller's `extra_tools`.
    #[test]
    fn model_switch_build_closure_carries_extra_tools() {
        let _lock = test_env_lock();
        let _guard = EnvVarGuard::set_str("GLM_API_KEY", "test-glm-key");

        let config =
            chela_kernel::ChelaConfig::defaults_in("/tmp/chela-model-switch-closure-test-home");
        let allowed: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let extra_tools = vec![chela_rpc::McpToolDef {
            name: "skill".to_string(),
            description: "invoke a skill".to_string(),
            input_schema: serde_json::json!({"type": "object"}),
        }];

        // chela#825: an empty redactor is enough here — this test exercises the
        // extra_tools carry and ignores redaction entirely, so any redactor
        // value works (the redactor carry is asserted by the chela-tools
        // fallback_client tests).
        let redactor =
            chela_context::redactor::SecretRedactor::new(&std::collections::HashMap::new());
        let mut build = super::model_switch_build_closure(
            &config,
            &allowed,
            false,
            extra_tools.clone(),
            &redactor,
        );
        let client = build("glm-5.2").unwrap_or_else(|error| panic!("build failed: {error}"));

        use chela_kernel::ApiClient as _;
        assert_eq!(client.extra_tools().len(), 1);
        assert_eq!(client.extra_tools()[0].name, "skill");
    }

    /// chela#748/#825 (pr-test-analyzer): the glue itself — reading the active
    /// client's extra_tools and pairing them with the redactor into the build
    /// closure — used to exist only inline in `handle_model_command`, so tests
    /// hand-replicated it. Drives `model_switch_inputs` with a mock client and
    /// asserts it reads the mock's tools and returns a working build closure.
    #[test]
    fn model_switch_inputs_reads_the_active_clients_tools() {
        struct ToolClient {
            tools: Vec<chela_rpc::McpToolDef>,
        }
        impl chela_kernel::ApiClient for ToolClient {
            fn stream(
                &mut self,
                _request: chela_kernel::ApiRequest,
            ) -> Result<chela_kernel::StreamOutcome, chela_kernel::RuntimeError> {
                Err(chela_kernel::RuntimeError::new("boom"))
            }
            fn extra_tools(&self) -> &[chela_rpc::McpToolDef] {
                &self.tools
            }
        }

        let _lock = test_env_lock();
        let _guard = EnvVarGuard::set_str("GLM_API_KEY", "test-glm-key");

        let config =
            chela_kernel::ChelaConfig::defaults_in("/tmp/chela-model-switch-inputs-test-home");
        let allowed: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let redactor =
            chela_context::redactor::SecretRedactor::new(&std::collections::HashMap::new());
        let client = ToolClient {
            tools: vec![chela_rpc::McpToolDef {
                name: "skill".to_string(),
                description: "invoke a skill".to_string(),
                input_schema: serde_json::json!({"type": "object"}),
            }],
        };

        let mut build = super::model_switch_inputs(&client, &config, &allowed, false, &redactor);

        let built = build("glm-5.2").unwrap_or_else(|error| panic!("build failed: {error}"));
        use chela_kernel::ApiClient as _;
        assert_eq!(
            built.extra_tools().len(),
            1,
            "the closure must build candidates carrying the tools it was given"
        );
        assert_eq!(built.extra_tools()[0].name, "skill");
    }

    #[test]
    fn sandbox_policy_requires_known_secret_separation() {
        use super::{preset_confinement_active, HeadlessPolicy, PolicyEngine, SecretsState};
        use chela_kernel::config::SandboxPreset::*;
        use chela_policy::{PolicyContext, PolicyDecision};
        use chela_tools::sandbox::SandboxStatus;
        use std::path::Path;

        let root = std::env::temp_dir().join(format!("chela-preset-policy-{}", std::process::id()));
        let parent = root.join("credentials-parent");
        let home = parent.join("chela-home");
        let ws = root.join("workspace");
        let user_home = root.join("user-home");
        let cwd_claude = root.join("claude-parent");
        let cwd_codex = root.join("codex-parent");
        for path in [&home, &ws, &user_home, &cwd_claude, &cwd_codex] {
            std::fs::create_dir_all(path).unwrap();
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(cwd_claude.join("store"), user_home.join(".claude"))
                .unwrap();
            std::os::unix::fs::symlink(cwd_codex.join("store"), user_home.join(".codex")).unwrap();
            std::fs::create_dir(cwd_claude.join("store")).unwrap();
            std::fs::create_dir(cwd_codex.join("store")).unwrap();
        }
        #[cfg(unix)]
        let alias = {
            let alias = root.join("alias");
            std::os::unix::fs::symlink(&parent, &alias).unwrap();
            alias
        };
        let ctx = PolicyContext {
            cwd: ws.clone(),
            has_credentials: true,
            credential_paths: [home.join("credentials.json")].into(),
            ..Default::default()
        };
        struct Case<'a> {
            name: &'static str,
            preset: Option<chela_kernel::config::SandboxPreset>,
            ctx: PolicyContext,
            user_home: Option<&'a Path>,
            initial_cwd: Option<&'a Path>,
            secrets: SecretsState,
            active: bool,
            expected: bool,
            warning: Option<&'static str>,
        }
        let base = || Case {
            name: "known, disjoint",
            preset: Some(WorkspaceWrite),
            ctx: ctx.clone(),
            user_home: Some(&user_home),
            initial_cwd: Some(&root),
            secrets: SecretsState::Known,
            active: true,
            expected: true,
            warning: None,
        };
        let cwd_ctx = |cwd: &Path| PolicyContext {
            cwd: cwd.into(),
            ..ctx.clone()
        };
        let contained = Some("secret path inside workspace:");
        let cases = [
            Case {
                name: "no preset",
                preset: None,
                expected: false,
                ..base()
            },
            Case {
                name: "danger full access",
                preset: Some(DangerFullAccess),
                expected: false,
                ..base()
            },
            base(),
            Case {
                name: "read only, disjoint",
                preset: Some(ReadOnly),
                ..base()
            },
            Case {
                name: "chela home parent",
                ctx: cwd_ctx(&parent),
                expected: false,
                warning: contained,
                ..base()
            },
            Case {
                name: "chela home itself",
                ctx: cwd_ctx(&home),
                expected: false,
                warning: contained,
                ..base()
            },
            #[cfg(unix)]
            Case {
                name: "Claude store parent",
                ctx: cwd_ctx(&cwd_claude),
                expected: false,
                warning: contained,
                ..base()
            },
            #[cfg(unix)]
            Case {
                name: "Codex store parent",
                ctx: cwd_ctx(&cwd_codex),
                expected: false,
                warning: contained,
                ..base()
            },
            Case {
                name: "credential inside workspace",
                ctx: PolicyContext {
                    credential_paths: [ws.join("missing/credential.json")].into(),
                    ..ctx.clone()
                },
                expected: false,
                warning: contained,
                ..base()
            },
            Case {
                name: "secret dir inside workspace",
                ctx: PolicyContext {
                    secret_dirs: vec![ws.join("missing/nested")],
                    ..ctx.clone()
                },
                expected: false,
                warning: contained,
                ..base()
            },
            Case {
                name: "secret source inside workspace",
                ctx: PolicyContext {
                    secret_source_paths: vec![ws.join(".env")],
                    ..ctx.clone()
                },
                expected: false,
                warning: contained,
                ..base()
            },
            Case {
                name: "secrets config load failed",
                secrets: SecretsState::Unknown,
                expected: false,
                warning: Some("secrets config failed to load"),
                ..base()
            },
            Case {
                name: "HOME unset",
                user_home: None,
                expected: false,
                warning: Some("HOME unset"),
                ..base()
            },
            Case {
                name: "HOME empty",
                user_home: Some(Path::new("")),
                expected: false,
                warning: Some("HOME unset"),
                ..base()
            },
            Case {
                name: "HOME relative",
                user_home: Some(Path::new("user-home")),
                expected: false,
                warning: Some("HOME unset"),
                ..base()
            },
            #[cfg(unix)]
            Case {
                name: "symlinked workspace",
                ctx: cwd_ctx(&alias),
                expected: false,
                warning: contained,
                ..base()
            },
            Case {
                name: "relative secret path without initial cwd",
                ctx: PolicyContext {
                    secret_source_paths: vec![".env".into()],
                    ..ctx.clone()
                },
                initial_cwd: None,
                expected: false,
                warning: Some("secret path could not be resolved"),
                ..base()
            },
            Case {
                name: "relative secret path resolved outside workspace",
                ctx: PolicyContext {
                    secret_source_paths: vec![".env".into()],
                    ..ctx.clone()
                },
                ..base()
            },
            Case {
                name: "filesystem unavailable",
                active: false,
                expected: false,
                warning: Some("test probe unavailable"),
                ..base()
            },
        ];
        for mut case in cases {
            let status = SandboxStatus {
                filesystem_active: case.active,
                fallback_reason: Some("test probe unavailable".into()),
                ..Default::default()
            };
            let (active, event) = preset_confinement_active(
                &case.ctx,
                &home,
                case.initial_cwd,
                case.user_home,
                case.secrets,
                case.preset,
                &status,
            );
            assert_eq!(active, case.expected, "{}", case.name);
            case.ctx.confinement_active = active;
            let decision = HeadlessPolicy.check(
                "bash",
                &serde_json::json!({"command":"true"}),
                Some(&case.ctx),
            );
            if case.expected {
                assert_eq!(decision, PolicyDecision::Allow, "{}", case.name);
            } else {
                assert!(
                    matches!(decision, PolicyDecision::DenyTerminal { .. }),
                    "{}",
                    case.name
                );
            }
            match (case.warning, event) {
                (None, None) => {}
                (
                    Some(reason),
                    Some(chela_transport::Event::Error {
                        code,
                        fatal: false,
                        message,
                    }),
                ) => {
                    assert_eq!(
                        code,
                        if case.active {
                            "sandbox_confinement_downgraded"
                        } else {
                            "sandbox_unavailable"
                        }
                    );
                    assert!(
                        message.contains(reason) && message.contains(case.preset.unwrap().as_str()),
                        "{}: {message}",
                        case.name
                    );
                }
                _ => panic!("unexpected warning result: {}", case.name),
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn sandbox_startup_warning_names_unavailable_confining_preset() {
        use super::sandbox_startup_warning;
        use chela_kernel::config::SandboxPreset::*;
        use chela_tools::sandbox::SandboxStatus;

        let mut status = SandboxStatus {
            fallback_reason: Some("test probe unavailable".into()),
            ..Default::default()
        };
        for preset in [ReadOnly, WorkspaceWrite] {
            let Some(chela_transport::Event::Error {
                code,
                fatal,
                message,
            }) = sandbox_startup_warning(Some(preset), &status)
            else {
                panic!("expected warning for {preset:?}")
            };
            assert_eq!(code, "sandbox_unavailable");
            assert!(!fatal);
            assert!(
                message.contains(preset.as_str()) && message.contains("test probe unavailable")
            );
        }
        assert!(sandbox_startup_warning(None, &status).is_none());
        assert!(sandbox_startup_warning(Some(DangerFullAccess), &status).is_none());
        status.filesystem_active = true;
        assert!(sandbox_startup_warning(Some(ReadOnly), &status).is_none());
    }

    #[test]
    fn sandbox_flag_overrides_config_and_reaches_workers() {
        use chela_kernel::config::SandboxPreset;
        let mut config = chela_kernel::ChelaConfig::defaults_in("/tmp/chela-config-test");
        let path = std::path::Path::new("config.json");
        for invalid in [
            serde_json::json!({"preset":"bogus"}),
            serde_json::json!({"preset":"read-only","extra":true}),
            serde_json::json!(["read-only"]),
        ] {
            let err = config
                .apply_file(&serde_json::json!({"sandbox":invalid}), path)
                .unwrap_err();
            assert!(matches!(
                err,
                chela_kernel::ConfigError::Field { key: "sandbox", .. }
            ));
        }
        config
            .apply_file(&serde_json::json!({"sandbox":{"preset":"read-only"}}), path)
            .unwrap();
        let Cli::OneShot(o) =
            Cli::parse(&args(&["-p", "x", "--sandbox", "workspace-write"])).unwrap()
        else {
            panic!("expected one-shot");
        };
        assert_eq!(config.sandbox_preset(), Some(SandboxPreset::ReadOnly));
        assert_eq!(
            o.sandbox_preset.or(config.sandbox_preset()),
            Some(SandboxPreset::WorkspaceWrite)
        );
        let effective = o.sandbox_preset.or(config.sandbox_preset());
        assert_eq!(
            super::agent_child_args(&[], vec![], None, None, effective, config.sandbox_gh()),
            ["--sandbox", "workspace-write"]
        );
        assert_eq!(
            super::agent_child_args(
                &[],
                vec![],
                None,
                None,
                config.sandbox_preset(),
                config.sandbox_gh()
            ),
            ["--sandbox", "read-only"]
        );
        let Cli::Orchestrate(orch) = Cli::parse(&args(&[
            "--orchestrate",
            "--tasks",
            concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"),
            "--result",
            "/tmp/chela-result",
            "--sandbox",
            "danger-full-access",
        ]))
        .unwrap() else {
            panic!("expected orchestrator");
        };
        assert_eq!(orch.passthrough, ["--sandbox", "danger-full-access"]);
        let Cli::Supervise(o) = Cli::parse(&args(&[
            "-p",
            "x",
            "--supervise",
            "--result",
            "/tmp/chela-result",
            "--sandbox",
            "read-only",
        ]))
        .unwrap() else {
            panic!("expected supervisor");
        };
        assert!(o
            .passthrough
            .windows(2)
            .any(|p| p == ["--sandbox", "read-only"]));
    }

    #[test]
    fn empty_argv_is_a_usage_error_not_a_run() {
        assert!(Cli::parse(&[]).is_err());
    }

    #[test]
    fn today_renders_an_iso_date() {
        let rendered = today();
        let parts: Vec<&str> = rendered.split('-').collect();
        assert_eq!(parts.len(), 3, "{rendered}");
        let year: i32 = parts[0].parse().expect("year");
        let month: u32 = parts[1].parse().expect("month");
        let day: u32 = parts[2].parse().expect("day");
        assert!(year >= 2026, "{rendered}");
        assert!((1..=12).contains(&month), "{rendered}");
        assert!((1..=31).contains(&day), "{rendered}");
    }

    // --- chela#181: CHELA_EVENT_LOG wiring --------------------------------------------------
    // Path/timestamp construction is `chela_kernel::event_log_path` and tested there
    // (crates/chela-kernel/src/config.rs) — only the CLI-level gate is tested here.

    #[test]
    fn build_emitter_only_creates_a_log_file_when_chela_event_log_is_1() {
        use super::build_emitter;
        // AC1 + AC4 together: unset must cost zero file I/O, `=1` must produce exactly one
        // JSONL file named with the session.
        let _guard = test_env_lock();
        let home =
            std::env::temp_dir().join(format!("chela-build-emitter-test-{}", std::process::id()));
        std::fs::create_dir_all(&home).expect("create temp home");
        let _home_env = EnvVarGuard::set("CHELA_HOME", &home);
        let _session_env = EnvVarGuard::set_str("CHELA_SESSION_NAME", "build-emitter-test");
        std::env::remove_var("CHELA_EVENT_LOG");

        let _disabled = build_emitter(OutputFormat::StreamJson);
        assert!(
            !home.join("logs").exists(),
            "CHELA_EVENT_LOG unset must not create ~/.chela/logs"
        );

        let _log_env = EnvVarGuard::set_str("CHELA_EVENT_LOG", "1");
        let _enabled = build_emitter(OutputFormat::StreamJson);
        let entries: Vec<_> = std::fs::read_dir(home.join("logs"))
            .expect("read logs dir")
            .filter_map(std::result::Result::ok)
            .collect();
        assert_eq!(entries.len(), 1, "exactly one log file must be created");
        let file_name = entries[0].file_name();
        let file_name = file_name.to_str().expect("utf8 file name");
        // chela#280: filenames are events-{agent}-{session}-{ts}-{pid}.jsonl;
        // with no CHELA_AGENT_ID set the agent segment defaults to "chela".
        assert!(
            file_name.starts_with("events-chela-build-emitter-test-"),
            "{file_name}"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    // --- chela#182: --verbose flag ---

    #[test]
    fn parses_verbose_flag() {
        let _guard = test_env_lock();
        let _env = EnvVarGuard::set_str("CHELA_VERBOSE", "");
        std::env::remove_var("CHELA_VERBOSE");

        let parsed = Cli::parse(&args(&["-p", "x", "--verbose"])).expect("parse");
        assert_eq!(
            parsed,
            Cli::OneShot(OneShotOptions {
                prompt: "x".to_string(),
                model: None,
                model_registry_path: None,
                registry: None,
                cwd: None,
                policy: None,
                auth: None,
                output_format: OutputFormat::StreamJson,
                verbose: true,
                trusted_paths: Vec::new(),
                sandbox_preset: None,
                sandbox_gh: Default::default(),
                fallback_models: Vec::new(),
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
            })
        );
    }

    #[test]
    fn parses_verbose_short_flag() {
        let _guard = test_env_lock();
        let _env = EnvVarGuard::set_str("CHELA_VERBOSE", "");
        std::env::remove_var("CHELA_VERBOSE");

        let parsed = Cli::parse(&args(&["-p", "x", "-v"])).expect("parse");
        assert_eq!(
            parsed,
            Cli::OneShot(OneShotOptions {
                prompt: "x".to_string(),
                model: None,
                model_registry_path: None,
                registry: None,
                cwd: None,
                policy: None,
                auth: None,
                output_format: OutputFormat::StreamJson,
                verbose: true,
                trusted_paths: Vec::new(),
                sandbox_preset: None,
                sandbox_gh: Default::default(),
                fallback_models: Vec::new(),
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
            })
        );
    }

    #[test]
    fn verbose_env_var_enables_verbose() {
        let _guard = test_env_lock();
        let _env = EnvVarGuard::set_str("CHELA_VERBOSE", "1");
        let parsed = Cli::parse(&args(&["-p", "x"])).expect("parse");
        assert_eq!(
            parsed,
            Cli::OneShot(OneShotOptions {
                prompt: "x".to_string(),
                model: None,
                model_registry_path: None,
                registry: None,
                cwd: None,
                policy: None,
                auth: None,
                output_format: OutputFormat::StreamJson,
                verbose: true,
                trusted_paths: Vec::new(),
                sandbox_preset: None,
                sandbox_gh: Default::default(),
                fallback_models: Vec::new(),
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
            })
        );
    }

    #[test]
    fn verbose_env_var_true_enables_verbose() {
        let _guard = test_env_lock();
        let _env = EnvVarGuard::set_str("CHELA_VERBOSE", "true");
        let parsed = Cli::parse(&args(&["-p", "x"])).expect("parse");
        assert!(matches!(
            parsed,
            Cli::OneShot(OneShotOptions { verbose: true, .. })
        ));
    }

    #[test]
    fn verbose_env_var_zero_does_not_enable() {
        let _guard = test_env_lock();
        let _env = EnvVarGuard::set_str("CHELA_VERBOSE", "0");
        let parsed = Cli::parse(&args(&["-p", "x"])).expect("parse");
        assert!(matches!(
            parsed,
            Cli::OneShot(OneShotOptions { verbose: false, .. })
        ));
    }

    #[test]
    fn verbose_with_interactive() {
        let _guard = test_env_lock();
        let _env = EnvVarGuard::set_str("CHELA_VERBOSE", "");
        std::env::remove_var("CHELA_VERBOSE");

        let parsed = Cli::parse(&args(&["--interactive", "--verbose"])).expect("parse");
        assert_eq!(
            parsed,
            Cli::Interactive(CommonOptions {
                model: None,
                model_registry_path: None,
                registry: None,
                cwd: None,
                policy: None,
                auth: None,
                output_format: OutputFormat::StreamJson,
                verbose: true,
                trusted_paths: Vec::new(),
                sandbox_preset: None,
                sandbox_gh: Default::default(),
                fallback_models: Vec::new(),
                resume: false,
                continue_session: false,
                sessions: false,
                persist: true,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
                hermetic: None,
                input_format: None,
                session_dir: None,
                detach: false,
                approval_channel: false,
                include_partial_messages: false,
            })
        );
    }

    #[test]
    fn summarize_tool_input_formats_json_object() {
        let input = r#"{"file_path":"/src/main.rs","command":"ls -la"}"#;
        let result = super::summarize_tool_input(input);
        assert!(result.contains("file_path="), "{result}");
        assert!(result.contains("command="), "{result}");
    }

    #[test]
    fn summarize_tool_input_truncates_long_values() {
        let long_val = "x".repeat(60);
        let input = format!(r#"{{"content":"{long_val}"}}"#);
        let result = super::summarize_tool_input(&input);
        assert!(
            result.contains("..."),
            "long values should be truncated: {result}"
        );
    }

    #[test]
    fn summarize_tool_input_passes_through_non_json() {
        let input = "not json at all";
        assert_eq!(super::summarize_tool_input(input), input);
    }

    #[test]
    fn summarize_tool_input_shows_overflow_count() {
        let input = r#"{"a":"1","b":"2","c":"3","d":"4","e":"5"}"#;
        let result = super::summarize_tool_input(input);
        assert!(result.contains("+2"), "should show +2 overflow: {result}");
    }

    #[test]
    fn summarize_tool_input_handles_multibyte_utf8() {
        let thai = "สวัสดีครับนี่คือข้อความภาษาไทยที่ยาวมากๆ เพื่อทดสอบ";
        let input = format!(r#"{{"content":"{thai}"}}"#);
        let result = super::summarize_tool_input(&input);
        assert!(result.contains("content="), "should contain key: {result}");
    }

    #[test]
    fn truncate_handles_multibyte_utf8() {
        let observer = super::VerboseObserver {
            out: std::sync::Arc::new(std::sync::Mutex::new(std::io::sink())),
            use_color: false,
            max_width: 30,
            redactor: chela_context::redactor::SecretRedactor::new(
                &std::collections::HashMap::new(),
            ),
        };
        let thai = "สวัสดีครับนี่คือข้อความภาษาไทยที่ยาวมาก";
        let result = observer.truncate(thai, 8);
        assert!(
            result.ends_with("..."),
            "should truncate with ellipsis: {result}"
        );
    }

    #[test]
    fn verbose_observer_redacts_before_truncate() {
        // T8 (B8, AC4): `-v` redacts the WHOLE output first, then cuts it to the
        // width — a secret straddling the cut shows no >=4-char fragment.
        let secret = format!("v{}", "y".repeat(39));
        let secrets: std::collections::HashMap<String, String> =
            [("V".to_string(), secret.clone())].into_iter().collect();
        let observer = super::VerboseObserver {
            out: std::sync::Arc::new(std::sync::Mutex::new(std::io::sink())),
            use_color: false,
            max_width: 40,
            redactor: chela_context::redactor::SecretRedactor::new(&secrets),
        };
        let ghp = format!("ghp_{}", "J".repeat(36));
        for is_error in [true, false] {
            let (tag, body) =
                observer.result_line(&format!("{}{secret}", "e".repeat(20)), is_error);
            assert_eq!(tag, if is_error { "[error] " } else { "[result] " });
            assert!(!body.contains("yyyy"), "{body}");
            let (_, body) = observer.result_line(&format!("{}{ghp}", "e".repeat(20)), is_error);
            assert!(!body.contains("JJJJ") && !body.contains("ghp_"), "{body}");
        }
    }

    /// A capture the `-v` observer writes into, readable after the call.
    #[derive(Clone, Default)]
    struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// T22 (chela#1012 review item 7): the session wiring with `-v` drives
    /// `VerboseObserver::on_tool_result` with the SESSION's redactor — a known value, a
    /// credential shape, and control/bidi bytes (item 3) never reach the writer.
    #[test]
    fn verbose_session_observer_writes_redacted_control_free_result() {
        struct Nop;
        impl chela_kernel::TurnObserver for Nop {}
        let secret = format!("plain{}", "q".repeat(20));
        let secrets: std::collections::HashMap<String, String> =
            [("MY_SECRET".to_string(), secret.clone())]
                .into_iter()
                .collect();
        let redactor = chela_context::redactor::SecretRedactor::new(&secrets);
        let ghp = format!("ghp_{}", "K".repeat(36));
        let output = format!("\x1b]52;c;ZXZpbA==\x07 {secret} \u{202E}{ghp}\u{9b}31m\rX");
        for verbose in [true, false] {
            let capture = Capture::default();
            let out: super::SharedWriter =
                std::sync::Arc::new(std::sync::Mutex::new(capture.clone()));
            let mut observer =
                super::session_observer(None, Box::new(Nop), verbose, &redactor, out);
            observer.on_tool_result("t1", &output, true);
            let written = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
            if !verbose {
                assert_eq!(written, "", "no -v, no verbose line");
                continue;
            }
            assert!(written.starts_with("[error] "), "{written:?}");
            assert!(written.contains("[REDACTED:"), "{written:?}");
            assert!(
                !written.contains(&secret) && !written.contains("KKKK"),
                "{written:?}"
            );
            let body = written.trim_end_matches('\n');
            assert!(!body.chars().any(char::is_control), "{written:?}");
            assert!(!body.contains('\u{202E}'), "{written:?}");
            assert_eq!(written.matches('\n').count(), 1, "one line: {written:?}");
        }
    }

    fn redactor_of(pairs: &[(&str, &str)]) -> chela_context::redactor::SecretRedactor {
        let secrets: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        chela_context::redactor::SecretRedactor::new(&secrets)
    }

    /// B11 r2 T3 (N1, B2): a known value or token split by a stripped character is not
    /// re-joined on the plain preview path nor on `-v` `[error]`/`[result]`; nor is a token
    /// with a NUL after every character (UTF-16LE bytes).
    #[test]
    fn display_safe_rejoined_known_value_is_redacted() {
        let known = "QAKnownSyntheticValue917234567";
        let redactor = redactor_of(&[("K", known)]);
        let tok = format!("ghp_{}", "J".repeat(36));
        let utf16: String = format!("TOKEN={tok}")
            .chars()
            .flat_map(|c| [c, '\0'])
            .collect();
        let observer = super::VerboseObserver {
            out: std::sync::Arc::new(std::sync::Mutex::new(std::io::sink())),
            use_color: false,
            max_width: 400,
            redactor: redactor.clone(),
        };
        for sep in ["\u{200B}", "\u{0}"] {
            let input = format!(
                "fail: {}{sep}{} / {}{sep}{}",
                &tok[..20],
                &tok[20..],
                &known[..9],
                &known[9..]
            );
            for shown in [
                super::display_safe(&redactor, &input),
                observer.result_line(&input, true).1,
                observer.result_line(&input, false).1,
            ] {
                assert!(
                    !shown.contains(&tok) && !shown.contains(known),
                    "{sep:?} {shown:?}"
                );
            }
        }
        for shown in [
            super::display_safe(&redactor, &utf16),
            observer.result_line(&utf16, false).1,
        ] {
            assert!(!shown.contains(&tok), "{shown:?}");
        }
    }

    /// B11 r2 T4 (B3): a known value that itself holds a TAB or CR is still redacted — the
    /// pre-sanitize pass stays (guards against sanitize-then-scrub only).
    #[test]
    fn display_safe_known_value_with_control_char_still_redacted() {
        for known in ["abc\tdefSECRETvalue", "abc\rdefSECRETvalue"] {
            let redactor = redactor_of(&[("K", known)]);
            let shown = super::display_safe(&redactor, &format!("x {known} y"));
            assert_eq!(shown, "x [REDACTED:K] y", "{known:?}");
        }
    }

    /// B11 r2 T7 (B4, B5): a colour sequence between halves is not re-joined; benign text
    /// is unchanged by `display_safe`.
    #[test]
    fn display_safe_keeps_colour_split_and_benign_text() {
        let redactor = redactor_of(&[]);
        let half = "J".repeat(18);
        assert_eq!(
            super::display_safe(&redactor, &format!("ghp_{half}\u{1b}[31m{half}")),
            format!("ghp_{half}[31m{half}")
        );
        let benign = "ไทย 👨\u{200D}💻 a\u{200C}b\nline two";
        assert_eq!(super::display_safe(&redactor, benign), benign);
    }

    /// T23 (chela#1014 review item 1): a provider warning line is control/bidi-free.
    #[test]
    fn provider_warning_line_is_control_free() {
        let line = super::provider_warning_line("x\x1b]52;c;ZXZpbA==\x07\ry\u{202E}z");
        assert_eq!(line, "[chela] provider warning: x]52;c;ZXZpbA== yz");
        // Addendum D: credential shapes are scrubbed on both stderr helpers.
        let tok = format!("ghp_{}", "P".repeat(36));
        assert_eq!(
            super::provider_warning_line(&tok),
            "[chela] provider warning: [REDACTED:github-token]"
        );
        assert_eq!(
            super::stderr_error_line("e", &format!("bad {tok}")),
            "❌ [e] bad [REDACTED:github-token]"
        );
    }

    #[test]
    fn truncate_handles_emoji() {
        let observer = super::VerboseObserver {
            out: std::sync::Arc::new(std::sync::Mutex::new(std::io::sink())),
            use_color: false,
            max_width: 10,
            redactor: chela_context::redactor::SecretRedactor::new(
                &std::collections::HashMap::new(),
            ),
        };
        let emoji = "🎉🎊🎈🎁🎂🎄🎃🎅🤶🦌🍰🧁🥂🍾";
        let result = observer.truncate(emoji, 0);
        assert!(
            result.ends_with("..."),
            "should truncate emoji safely: {result}"
        );
        assert!(
            result.chars().count() <= 10,
            "should respect budget: {result}"
        );
    }

    // --- chela#226: --output-format text + resolve_format tests ---

    #[test]
    fn resolve_format_text_explicit() {
        assert_eq!(resolve_format(Some("text"), true), Ok(OutputFormat::Text));
        assert_eq!(resolve_format(Some("text"), false), Ok(OutputFormat::Text));
    }

    #[test]
    fn resolve_format_json_explicit() {
        assert_eq!(
            resolve_format(Some("stream-json"), true),
            Ok(OutputFormat::StreamJson)
        );
        assert_eq!(
            resolve_format(Some("stream-json"), false),
            Ok(OutputFormat::StreamJson)
        );
    }

    #[test]
    fn resolve_format_auto_tty() {
        assert_eq!(resolve_format(None, true), Ok(OutputFormat::Text));
    }

    #[test]
    fn resolve_format_auto_pipe() {
        assert_eq!(resolve_format(None, false), Ok(OutputFormat::StreamJson));
    }

    #[test]
    fn resolve_format_invalid() {
        let result = resolve_format(Some("xml"), true);
        assert!(result.is_err());
        let error = result.unwrap_err();
        assert!(error.contains("stream-json"), "{error}");
        assert!(error.contains("text"), "{error}");
    }

    #[test]
    fn cli_parses_output_format_text() {
        let parsed = Cli::parse(&args(&["-p", "hello", "--output-format", "text"])).expect("parse");
        assert!(matches!(
            parsed,
            Cli::OneShot(OneShotOptions {
                output_format: OutputFormat::Text,
                ..
            })
        ));
    }
    // ---- chela#347: delegation auto-callback (AC3) ----

    fn summary_with_end(ended: TurnEnd) -> TurnSummary {
        TurnSummary {
            assistant_messages: Vec::new(),
            tool_results: Vec::new(),
            iterations: 1,
            usage: TokenUsage::default(),
            context_exhausted: false,
            ended,
        }
    }

    #[test]
    fn auto_callback_outcome_on_normal_done_exit() {
        let ok = Ok(summary_with_end(TurnEnd::Done));
        assert_eq!(
            delegation_callback_outcome(&ok, "done"),
            ("DONE", "phase=done".to_string())
        );
    }

    #[test]
    fn auto_callback_outcome_on_incomplete_exit() {
        // Ended without done → BLOCKED, phase surfaced.
        let ok = Ok(summary_with_end(TurnEnd::AssistantStopped));
        assert_eq!(
            delegation_callback_outcome(&ok, "executing"),
            ("BLOCKED", "phase=executing".to_string())
        );
    }

    #[test]
    fn auto_callback_outcome_on_runtime_error() {
        // Err path: BLOCKED + the error's machine kind (R3 fix — the hook
        // covers error exits too).
        let err = Err(RuntimeError::policy_blocked("headless.bash", "denied"));
        let (word, detail) = delegation_callback_outcome(&err, "executing");
        assert_eq!(word, "BLOCKED");
        assert!(detail.contains("policy-terminal"), "detail={detail}");
    }

    #[test]
    fn auto_callback_writes_file_end_to_end() {
        // The full AC3 data path: delegation info + unpassed callback AC →
        // send_delegation_callback writes the durable reply file.
        // test_env_lock: this test swaps HOME; without the lock a sibling
        // test's HOME mutation (EnvVarGuard in the policy-autodetect suite)
        // can land between callback.rs's two HOME reads → "prefix not found"
        // flakes under load (observed 1-in-60 on clean main, chela#346 R2).
        let _lock = test_env_lock();
        let _guard = HomeGuard;
        let home = tempfile_home();
        let delegation = chela_context::DelegationInfo {
            caller: "psak".to_string(),
            caller_tmux: None,
            reply_path: Some("~/.task-state/ping-reply/psak/e2e".to_string()),
            task_id: Some("tmux-347".to_string()),
            issue: None,
            repo: None,
            ping_form: false,
        };
        chela_kernel::send_delegation_callback(&delegation, "DONE", "phase=done")
            .expect("callback sends");
        let written =
            std::fs::read_to_string(home.join(".task-state/ping-reply/psak/e2e/reply.md"))
                .expect("reply file");
        assert!(written.contains("[DELEGATE-DONE] task=tmux-347"));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn no_callback_for_non_delegation() {
        // Non-delegation runs have no DelegationInfo — nothing to send. The
        // hook's guard is `delegation_info().is_some()`; this pins the
        // outcome helper's independence from that state (pure function).
        let ok = Ok(summary_with_end(TurnEnd::Done));
        assert_eq!(
            delegation_callback_outcome(&ok, "idle"),
            ("DONE", "phase=idle".to_string())
        );
    }

    fn tempfile_home() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "chela-bin-callback-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let old = std::env::var_os("HOME");
        std::env::set_var("HOME", &dir);
        // restore on drop via leak-guard: store old in a thread-local? Simplest:
        // the caller removes the dir; HOME restore handled by
        // BOXED_HOME_RESTORE below.
        BOXED_HOME_RESTORE.with(|slot| *slot.borrow_mut() = Some(old));
        dir
    }

    thread_local! {
        static BOXED_HOME_RESTORE: std::cell::RefCell<Option<Option<std::ffi::OsString>>> =
            const { std::cell::RefCell::new(None) };
    }

    struct HomeGuard;
    impl Drop for HomeGuard {
        fn drop(&mut self) {
            BOXED_HOME_RESTORE.with(|slot| {
                if let Some(old) = slot.borrow_mut().take() {
                    match old {
                        Some(h) => std::env::set_var("HOME", h),
                        None => std::env::remove_var("HOME"),
                    }
                }
            });
        }
    }

    /// chela#378: a transient error must map to the SAME exit classification
    /// as before (TaskFailed/turn_failed) — the transient branch in
    /// run_interactive reads `error.is_transient()` directly, not this
    /// mapping — but the interactive loop renders it as `turn_error` with no
    /// TaskEnd, no reset. This test pins the exit-mapping invariance so the
    /// new branch cannot silently change exit codes.
    #[test]
    fn exit_outcome_maps_transient_error_to_task_failed_unchanged() {
        let error = RuntimeError::transient("http error: error decoding response body");
        // The transient flag is read by run_interactive's no-reset branch,
        // NOT by this mapper — verify the mapper stays behaviour-neutral.
        assert!(error.is_transient());
        let (code, error_code) = exit_outcome_for_turn_error(&error);
        assert_eq!(code, ExitCode::TaskFailed);
        assert_eq!(error_code, "turn_failed");
    }

    #[test]
    fn worker_contract_is_exhaustive() {
        use chela_context::WorkerStatus;
        let table: Vec<(TurnEnd, WorkerStatus, i32, &str)> = vec![
            (TurnEnd::Done, WorkerStatus::Completed, 0, "done"),
            (
                TurnEnd::AssistantStopped,
                WorkerStatus::Stopped,
                0,
                "assistant_stopped",
            ),
            (TurnEnd::DoneFailed, WorkerStatus::Failed, 1, "done_failure"),
            (
                TurnEnd::ContextExhausted,
                WorkerStatus::ContextExhausted,
                4,
                "context_exhausted",
            ),
            // chela#517 A3: skipped duplicate — stopped status, clean exit,
            // own wire label.
            (
                TurnEnd::DuplicateSkipped,
                WorkerStatus::Stopped,
                0,
                "duplicate_skipped",
            ),
            // chela#651 P1a: user interrupt — stopped status, clean exit (the
            // session survives), own wire label.
            (
                TurnEnd::Interrupted,
                WorkerStatus::Stopped,
                0,
                "interrupted",
            ),
        ];
        for ended in all_endings() {
            let status = status_for(ended);
            let exit = exit_code_for_completed_turn(ended);
            let reason = stop_reason_for(&summary(ended, false));
            let expected = table
                .iter()
                .find(|(e, _, _, _)| *e == ended)
                .unwrap_or_else(|| panic!("missing table entry for {ended:?}"));
            assert_eq!(status, expected.1, "status mismatch for {ended:?}");
            assert_eq!(exit.code(), expected.2, "exit code mismatch for {ended:?}");
            assert_eq!(reason, expected.3, "exit_reason mismatch for {ended:?}");
        }
        // Error arms
        let policy_error = RuntimeError::policy_blocked("cap", "no read");
        let (code, reason) = exit_outcome_for_turn_error(&policy_error);
        assert_eq!(code, ExitCode::PolicyBlock);
        assert_eq!(reason, "policy_capability_denied");

        let auth_error = RuntimeError::auth("no key");
        let (code, reason) = exit_outcome_for_turn_error(&auth_error);
        assert_eq!(code, ExitCode::ProviderAuth);
        assert_eq!(reason, "provider_auth");

        let other_error = RuntimeError::transient("something broke");
        let (code, reason) = exit_outcome_for_turn_error(&other_error);
        assert_eq!(code, ExitCode::TaskFailed);
        assert_eq!(reason, "turn_failed");
    }

    #[test]
    fn worker_result_parse_result_ok_with_prompt() {
        let cli = Cli::parse(&args(&["-p", "hello", "--result", "/tmp/test.json"])).unwrap();
        match cli {
            Cli::OneShot(opts) => {
                assert!(opts.result_path.is_some());
                assert_eq!(
                    opts.result_path.unwrap().to_str().unwrap(),
                    "/tmp/test.json"
                );
            }
            _ => panic!("expected OneShot"),
        }
    }

    #[test]
    fn worker_result_parse_result_rejected_with_interactive() {
        let err = Cli::parse(&args(&["--interactive", "--result", "/tmp/test.json"]));
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("requires -p"));
    }

    #[test]
    fn worker_result_status_for_exhaustive_over_all_endings() {
        for ended in all_endings() {
            let _ = status_for(ended);
        }
    }

    #[test]
    fn worker_result_validate_result_path_rejects_nonexistent_parent() {
        let err = validate_result_path(
            std::path::Path::new("/nonexistent-dir-chela-412/result.json"),
            Some(std::path::Path::new("/home")),
        );
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("parent not found"));
        assert!(!std::path::Path::new("/nonexistent-dir-chela-412").exists());
    }

    #[test]
    fn worker_result_validate_result_path_rejects_directory() {
        let dir = std::env::temp_dir().join(format!("chela-412-valdir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let err = validate_result_path(&dir, Some(std::path::Path::new("/.chela-nonexistent")));
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("is a directory"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn worker_result_validate_result_path_rejects_inside_chela_home() {
        let home = std::env::temp_dir().join(format!("chela-412-home-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let result_path = home.join("result.json");
        let err = validate_result_path(&result_path, Some(&home));
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("CHELA_HOME"));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn worker_result_validate_result_path_rejects_inside_symlinked_chela_home() {
        // chela#1008: a CHELA_HOME named through a symlink is still CHELA_HOME.
        let base = std::env::temp_dir().join(format!("chela-1008-home-{}", std::process::id()));
        let real = base.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = validate_result_path(&real.join("result.json"), Some(&link));
        assert!(err.unwrap_err().contains("CHELA_HOME"));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn worker_result_validate_result_path_rejects_group_writable_no_sticky() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("chela-412-perm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = validate_result_path(
            &dir.join("r.json"),
            Some(std::path::Path::new("/.chela-nonexistent")),
        );
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("writable by others"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn worker_result_validate_result_path_removes_stale_file() {
        let dir = std::env::temp_dir().join(format!("chela-412-stale-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = dir.join("result.json");
        std::fs::write(&path, "stale").unwrap();
        assert!(path.exists());
        let resolved =
            validate_result_path(&path, Some(std::path::Path::new("/.chela-nonexistent")));
        assert!(resolved.is_ok(), "should succeed: {resolved:?}");
        assert!(!path.exists(), "stale file should be removed");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn worker_result_validate_result_path_symlink_to_dir_rejected() {
        let dir = std::env::temp_dir().join(format!("chela-412-symd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let target_dir = dir.join("subdir");
        std::fs::create_dir(&target_dir).unwrap();
        let link = dir.join("result.json");
        std::os::unix::fs::symlink(&target_dir, &link).unwrap();
        let err = validate_result_path(&link, Some(std::path::Path::new("/.chela-nonexistent")));
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("is a directory"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// chela#936 AC1: a real exit-2 PreCompact hook on a manual `/compact`
    /// puts its reason in the text pane and re-arms the prompt.
    mod compact_pane {
        use super::super::TextObserver;
        use chela_kernel::{
            ApiClient, ApiRequest, ConversationMessage, ConversationRuntime, PermissionPolicy,
            RuntimeError, Session, StreamOutcome,
        };
        use chela_transport::text::TextRenderer;
        use std::sync::{Arc, Mutex};

        struct NoCallApi;
        impl ApiClient for NoCallApi {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                Err(RuntimeError::new("a blocked /compact must not summarise"))
            }
        }

        fn recording_observer() -> (Arc<Mutex<TextRenderer>>, TextObserver) {
            recording_observer_with(&[])
        }

        /// A recording observer whose redactor knows `known` as `(name, value)` secrets.
        fn recording_observer_with(
            known: &[(&str, &str)],
        ) -> (Arc<Mutex<TextRenderer>>, TextObserver) {
            // `new()` (the only public constructor) colours only on a tty;
            // the asserts below match the text inside any colour codes.
            let mut renderer = TextRenderer::new();
            renderer.record_lines();
            let renderer = Arc::new(Mutex::new(renderer));
            let secrets: std::collections::HashMap<String, String> = known
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            let observer = TextObserver {
                renderer: renderer.clone(),
                tool_starts: std::collections::HashMap::new(),
                redactor: chela_context::redactor::SecretRedactor::new(&secrets),
            };
            (renderer, observer)
        }

        /// chela#1012: the recorded lines after one tool call whose result is `output`.
        fn error_preview(observer_known: &[(&str, &str)], output: &str, is_error: bool) -> String {
            use chela_kernel::TurnObserver;
            let (renderer, mut observer) = recording_observer_with(observer_known);
            observer.on_tool_call("t1", "bash", r#"{"command":"x"}"#);
            observer.on_tool_result("t1", output, is_error);
            let lines = renderer.lock().unwrap().recorded_lines().to_vec();
            lines.join("\n")
        }

        /// chela#1012 (AC1): no window of `min` chars of `secret` appears in `shown`.
        fn assert_no_fragment(shown: &str, secret: &str, min: usize) {
            let chars: Vec<char> = secret.chars().collect();
            for start in 0..=chars.len().saturating_sub(min) {
                let frag: String = chars[start..start + min].iter().collect();
                assert!(
                    !shown.contains(&frag),
                    "fragment {frag:?} leaked in {shown:?}"
                );
            }
        }

        #[test]
        fn text_observer_error_preview_redacts_known_value() {
            // T1 (B1): a non-pattern known value is replaced by the known-value pass.
            let secret = format!("plain{}", "q".repeat(20));
            let shown = error_preview(&[("MY_SECRET", &secret)], &format!("boom {secret}"), true);
            assert!(!shown.contains(&secret), "{shown}");
            assert!(shown.contains("[REDACTED:"), "{shown}");
        }

        #[test]
        fn text_observer_error_preview_redacts_github_token_shape() {
            // T2 (B2, AC2): an empty redactor still scrubs the ghp_/github_pat_ shapes.
            let ghp = format!("ghp_{}", "A".repeat(36));
            let shown = error_preview(&[], &format!("auth failed: {ghp}"), true);
            assert_no_fragment(&shown, &ghp, 4);
            let pat = format!("github_pat_{}", "B".repeat(40));
            let shown = error_preview(&[], &format!("x {pat}"), true);
            assert!(!shown.contains(&"B".repeat(8)), "{shown}");
        }

        #[test]
        fn text_observer_error_preview_redacts_bearer_and_auth_header() {
            // T3 (B3): bearer and Authorization header values never show.
            let tok = format!("tok{}", "Z".repeat(30));
            let shown = error_preview(&[], &format!("Authorization: Bearer {tok}"), true);
            assert!(!shown.contains(&"Z".repeat(8)), "{shown}");
            let shown = error_preview(&[], &format!("curl -H 'authorization: {tok}'"), true);
            assert!(!shown.contains(&"Z".repeat(8)), "{shown}");
        }

        #[test]
        fn error_preview_secret_straddling_cut_never_shows_prefix() {
            // T4 (B4): a 40-char known secret starting at char 50 straddles the
            // renderer's 60-char cut — no >=4-char fragment of it may show.
            let secret = format!("k{}", "w".repeat(39));
            let output = format!("{}{secret} tail", "e".repeat(50));
            let shown = error_preview(&[("K", &secret)], &output, true);
            assert_no_fragment(&shown, &secret, 4);
            // The same for a pattern-only shape (empty redactor).
            let ghp = format!("ghp_{}", "C".repeat(36));
            let output = format!("{}{ghp}", "e".repeat(50));
            let shown = error_preview(&[], &output, true);
            assert_no_fragment(&shown, &ghp, 4);
        }

        #[test]
        fn error_preview_multibyte_near_cut_is_char_safe() {
            // T6 (B6): Thai text around a redacted token near the cut renders without panic.
            let ghp = format!("ghp_{}", "D".repeat(36));
            let output = format!("{}{ghp}ทดสอบ", "ก".repeat(55));
            let shown = error_preview(&[], &output, true);
            assert!(shown.contains("ก"), "{shown}");
            assert_no_fragment(&shown, &ghp, 4);
        }

        /// B16 T4 (AC4, chela#1043): the recorded lines after one bash tool CALL with `input`.
        fn tool_call_line(known: &[(&str, &str)], input: &str) -> String {
            use chela_kernel::TurnObserver;
            let (renderer, mut observer) = recording_observer_with(known);
            observer.on_tool_call("t1", "bash", input);
            let lines = renderer.lock().unwrap().recorded_lines().to_vec();
            lines.join("\n")
        }

        #[test]
        fn text_observer_tool_call_line_redacts_bearer_and_known_value() {
            let tok = "Y".repeat(32);
            let input =
                format!(r#"{{"command":"curl -H \"Authorization: Bearer {tok}\" https://x"}}"#);
            let shown = tool_call_line(&[], &input);
            assert!(shown.contains("├─ bash:"), "{shown}");
            assert_no_fragment(&shown, &tok, 4);
            // A known value, close enough to the front to sit inside the 40-char cut.
            let known = format!("kv{}", "x".repeat(18));
            let input = format!(r#"{{"command":"echo {known}"}}"#);
            let shown = tool_call_line(&[("KV", &known)], &input);
            assert_no_fragment(&shown, &known, 4);
            // With a `description` present the description shows, the command does not.
            let input = format!(r#"{{"command":"echo {known}","description":"say hi"}}"#);
            let shown = tool_call_line(&[("KV", &known)], &input);
            assert!(shown.contains("say hi"), "{shown}");
            assert_no_fragment(&shown, &known, 4);
            // A secret typed into the description itself.
            let ghp = format!("ghp_{}", "H".repeat(36));
            let input = format!(r#"{{"command":"x","description":"use {ghp}"}}"#);
            let shown = tool_call_line(&[], &input);
            assert_no_fragment(&shown, &ghp, 4);
        }

        /// B16 T7-style: a call carrying a secret, then a success result — the count
        /// still comes from the raw output.
        #[test]
        fn tool_call_redaction_leaves_success_char_count_raw() {
            use chela_kernel::TurnObserver;
            let (renderer, mut observer) = recording_observer_with(&[]);
            let ghp = format!("ghp_{}", "J".repeat(36));
            observer.on_tool_call("t1", "bash", &format!(r#"{{"command":"echo {ghp}"}}"#));
            let output = format!("ok {ghp}");
            observer.on_tool_result("t1", &output, false);
            let shown = renderer
                .lock()
                .unwrap()
                .recorded_lines()
                .to_vec()
                .join("\n");
            assert!(
                shown.contains(&format!("({} chars)", output.chars().count())),
                "{shown}"
            );
            assert!(!shown.contains("ghp_"), "{shown}");
        }

        /// Fix round 1 (I2): assistant text, policy block, turn retry and provider warning
        /// lines of the text pane carry no secret.
        #[test]
        fn text_observer_redacts_message_policy_retry_and_warning() {
            use chela_kernel::TurnObserver;
            let known = format!("vk{}", "s".repeat(20));
            let ghp = format!("ghp_{}", "M".repeat(36));
            let (renderer, mut observer) = recording_observer_with(&[("VK", &known)]);
            let body = format!("leak {known} {ghp}");
            observer.on_assistant_text(&body);
            observer.on_policy_block("P1", &body);
            observer.on_turn_retry(1, 3, &body, 0.5);
            let shown = renderer
                .lock()
                .unwrap()
                .recorded_lines()
                .to_vec()
                .join("\n");
            assert!(!shown.contains(&known) && !shown.contains(&ghp), "{shown}");
            assert!(shown.contains("[REDACTED:"), "{shown}");
            let warning = observer.provider_warning_text(&body);
            assert!(
                !warning.contains(&known) && !warning.contains(&ghp),
                "{warning}"
            );
        }

        #[test]
        fn text_observer_success_line_unchanged() {
            // T7 (B7): a success result counts the RAW output's chars (no redaction shift).
            let ghp = format!("ghp_{}", "E".repeat(36));
            let output = format!("ok {ghp}");
            let shown = error_preview(&[], &output, false);
            let want = format!("({} chars)", output.chars().count());
            assert!(shown.contains(&want), "{shown}");
            assert!(!shown.contains("ghp_"), "{shown}");
        }

        #[test]
        fn error_preview_second_secret_shifted_into_window_redacted() {
            // T10 (B10): redacting a long first secret pulls a second one into
            // the 60-char window — the second is redacted too.
            let first = format!("ghp_{}", "F".repeat(36));
            let second = format!("ghp_{}", "G".repeat(36));
            let output = format!("{first} {second}");
            let shown = error_preview(&[], &output, true);
            assert_no_fragment(&shown, &first, 4);
            assert_no_fragment(&shown, &second, 4);
        }

        #[test]
        fn text_observer_empty_error_output_unchanged() {
            // T12 (B12): an empty error output renders the same empty reason.
            let shown = error_preview(&[], "", true);
            assert!(shown.contains("\"\""), "{shown}");
        }

        #[test]
        fn error_preview_strips_controls_after_redaction() {
            // T24 (chela#1014 review item 3): an OSC 52 / bidi / C1 first line cannot drive
            // the terminal; the redaction marker survives; only the first line is shown.
            let ghp = format!("ghp_{}", "M".repeat(36));
            let output = format!("\x1b]52;c;ZXZpbA==\x07 \u{202E}{ghp}\u{9b}\rX\nsecond line");
            let shown = error_preview(&[], &output, true);
            let last = shown.lines().last().unwrap();
            assert!(
                last.contains("]52;c;ZXZpbA== [REDACTED:github-token] X"),
                "{last:?}"
            );
            assert!(
                !shown.contains('\x1b') && !shown.contains('\x07'),
                "{shown:?}"
            );
            assert!(
                !shown.contains('\u{202E}') && !shown.contains('\u{9b}'),
                "{shown:?}"
            );
            assert!(!shown.contains("second line"), "{shown:?}");
            // Addendum C: a lone CR (not a `.lines()` break) cannot rewind the line.
            assert!(!shown.contains('\r'), "{shown:?}");
        }

        /// T28 (chela#1012 addendum F, codex QA r1 #6): a batch-suppressed run's size counts
        /// the RAW outputs, as base did — redacting the preview must not shrink it.
        #[test]
        fn batch_suppressed_size_counts_raw_output() {
            use chela_kernel::TurnObserver;
            let ghp = format!("ghp_{}", "N".repeat(36));
            let output = format!("{} {ghp}\n", "e".repeat(30)).repeat(40);
            let kb_line = |lines: Vec<String>| {
                lines
                    .into_iter()
                    .find(|l| l.contains("KB total"))
                    .expect("batch summary line")
            };
            let (renderer, mut observer) = recording_observer_with(&[]);
            for i in 0..5 {
                let id = format!("t{i}");
                observer.on_tool_call(&id, "bash", r#"{"command":"x"}"#);
                observer.on_tool_result(&id, &output, true);
            }
            observer.on_tool_call("t9", "read_file", r#"{"path":"x"}"#);
            let got = kb_line(renderer.lock().unwrap().recorded_lines().to_vec());
            let mut base = TextRenderer::new();
            base.record_lines();
            for _ in 0..5 {
                base.render_tool_call("bash", r#"{"command":"x"}"#);
                base.render_tool_result(&output, true, std::time::Duration::ZERO);
            }
            base.render_tool_call("read_file", r#"{"path":"x"}"#);
            let want = kb_line(base.recorded_lines().to_vec());
            let size = |l: &str| l[l.find('(').unwrap()..l.find("KB").unwrap()].to_string();
            assert_eq!(size(&got), size(&want), "{got} vs {want}");
            assert!(
                want.contains(&format!(
                    "({:.1}KB",
                    (3 * output.chars().count()) as f64 / 1024.0
                )),
                "{want}"
            );
        }

        #[test]
        fn suppressed_error_prints_no_content() {
            // T13 (B13): a batch-suppressed error result prints no content at all.
            use chela_kernel::TurnObserver;
            let (renderer, mut observer) = recording_observer();
            let ghp = format!("ghp_{}", "H".repeat(36));
            for i in 0..5 {
                let id = format!("t{i}");
                observer.on_tool_call(&id, "bash", &format!(r#"{{"command":"cat f{i}"}}"#));
                observer.on_tool_result(&id, &format!("fail {ghp}"), true);
            }
            observer.on_tool_call("z", "read_file", r#"{"path":"x"}"#);
            let shown = renderer.lock().unwrap().recorded_lines().join("\n");
            assert!(!shown.contains("ghp_"), "{shown}");
            assert!(!shown.contains(&"H".repeat(4)), "{shown}");
        }

        #[test]
        fn text_observer_renders_compact_blocked_reason() {
            use chela_kernel::TurnObserver;
            let (renderer, mut observer) = recording_observer();
            observer.on_compact_notice("compact_blocked", Some("state.yaml stale"), "manual");
            let lines = renderer.lock().unwrap().recorded_lines().to_vec();
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(
                lines[0].contains("✗ /compact blocked by PreCompact hook: state.yaml stale"),
                "{lines:?}"
            );
        }

        #[test]
        fn manual_compact_blocked_by_exit2_hook_reaches_the_text_pane() {
            let (renderer, observer) = recording_observer();
            renderer.lock().unwrap().render_prompt_block();
            let hooks: chela_hooks::HooksSection = serde_json::from_value(serde_json::json!({
                "PreCompact": [{"command": ["sh", "-c", "echo 'gate: handoff 3h old' >&2; exit 2"]}]
            }))
            .unwrap();
            let mut session = Session::new();
            for _ in 0..10 {
                session.push(ConversationMessage::user_text("x".repeat(4_000)));
            }
            let mut runtime = ConversationRuntime::new(
                session,
                NoCallApi,
                chela_kernel::StaticToolExecutor::new(),
                PermissionPolicy::allow_all(),
                vec!["system".to_string()],
            )
            .with_hook_engine(chela_hooks::HookEngine::new(hooks))
            .with_observer(Box::new(observer));
            let report = runtime.compact_manual(None).unwrap();
            assert!(matches!(
                report.pre_compact_outcome,
                chela_hooks::PreCompactOutcome::Blocked { .. }
            ));
            let mut r = renderer.lock().unwrap();
            let lines = r.recorded_lines().to_vec();
            assert!(
                lines
                    .iter()
                    .any(|l| l
                        .contains("✗ /compact blocked by PreCompact hook: gate: handoff 3h old")),
                "{lines:?}"
            );
            // The REPL's `render_prompt_block()` after `/compact` now draws a
            // fresh prompt (the notice re-armed it).
            let before = lines.len();
            r.render_prompt_block();
            assert!(r.recorded_lines().len() > before, "no fresh prompt drawn");
        }
    }

    mod hook_a_integration {
        use chela_context::SessionStore;
        use chela_kernel::{
            ApiClient, ApiRequest, AssistantEvent, ConversationRuntime, PermissionPolicy,
            RuntimeError, Session, StreamOutcome, SystemPromptBuilder, TaskOutcome, TokenUsage,
            TurnEnd, DONE_TOOL,
        };
        use std::path::PathBuf;

        struct DoneApiClient;
        impl ApiClient for DoneApiClient {
            fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                Ok(StreamOutcome {
                    events: vec![
                        AssistantEvent::ToolUse {
                            id: "t1".to_string(),
                            name: DONE_TOOL.to_string(),
                            input: r#"{"summary":"x","success":true}"#.to_string(),
                        },
                        AssistantEvent::Usage(TokenUsage::default()),
                        AssistantEvent::MessageStop,
                    ],
                    provider_finished: true,
                })
            }
        }

        fn temp_store(name: &str) -> (PathBuf, SessionStore) {
            let dir =
                std::env::temp_dir().join(format!("chela-412-hook-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("sessions.db");
            let store = SessionStore::open_or_create(&path, "m", "/tmp").unwrap();
            (dir, store)
        }

        fn make_runtime(
            store: Option<SessionStore>,
        ) -> ConversationRuntime<DoneApiClient, chela_kernel::StaticToolExecutor> {
            let prompt = SystemPromptBuilder::new()
                .with_project_context(chela_kernel::ProjectContext {
                    cwd: PathBuf::from("/tmp"),
                    current_date: "2026-09-04".to_string(),
                    git_status: None,
                    git_diff: None,
                    instruction_files: Vec::new(),
                })
                .with_os("linux", "6.8")
                .build();
            let executor = chela_kernel::StaticToolExecutor::new()
                .register(DONE_TOOL, |_| Ok("done".to_string()));
            let mut runtime = ConversationRuntime::new(
                Session::new(),
                DoneApiClient,
                executor,
                PermissionPolicy::allow_all(),
                prompt,
            );
            if let Some(s) = store {
                runtime = runtime.with_session_store(s);
            }
            runtime
        }

        fn run_turn_guarded(
            runtime: &mut ConversationRuntime<DoneApiClient, chela_kernel::StaticToolExecutor>,
        ) -> chela_kernel::TurnSummary {
            let t0 = std::time::Instant::now();
            let result = runtime.run_turn("do the thing").expect("turn");
            let secs = t0.elapsed().as_secs();
            assert!(secs < 30, "run_turn took {secs}s — mock missing DONE_TOOL?");
            result
        }

        #[test]
        fn hook_a_with_store_persists_result() {
            let (dir, store) = temp_store("persist");
            let session_id = store.session_id().to_string();
            let mut runtime = make_runtime(Some(store));

            let summary = run_turn_guarded(&mut runtime);
            assert_eq!(summary.ended, TurnEnd::Done);
            assert_eq!(summary.done_summary(), Some("x".to_string()));

            runtime.archive_completed_task(TaskOutcome::Done);
            assert_eq!(runtime.completed_tasks().len(), 1);

            let json = r#"{"test":"result"}"#;
            let saved = runtime.save_current_task_result_json(json).unwrap();
            assert!(saved, "should save to task row — proves AC-412-B");
            assert!(!runtime.session_store_degraded());
            assert_eq!(runtime.session_store_id(), Some(session_id.as_str()));
            std::fs::remove_dir_all(&dir).unwrap();
        }

        #[test]
        fn hook_a_without_store_not_persisted() {
            let mut runtime = make_runtime(None);

            let summary = run_turn_guarded(&mut runtime);
            assert_eq!(summary.ended, TurnEnd::Done);

            runtime.archive_completed_task(TaskOutcome::Done);

            let saved = runtime.save_current_task_result_json(r#"{}"#).unwrap();
            assert!(!saved, "no store → Ok(false)");
            assert!(runtime.session_store_id().is_none());
        }
    }

    // ---- chela#578: select_mcp_servers ----

    fn test_mcp_entry(autoload: bool) -> chela_kernel::config::McpServerEntry {
        chela_kernel::config::McpServerEntry {
            command: Some("test".to_string()),
            url: None,
            auth_token: None,
            args: vec![],
            env: std::collections::HashMap::new(),
            cwd: None,
            timeout_secs: None,
            autoload,
        }
    }

    #[test]
    fn select_mcp_all_default() {
        let mut all = std::collections::HashMap::new();
        all.insert("a".to_string(), test_mcp_entry(true));
        all.insert("b".to_string(), test_mcp_entry(true));
        let selected = super::select_mcp_servers(&all, None);
        assert_eq!(selected.len(), 2);
    }

    #[test]
    fn select_mcp_by_allowlist() {
        let mut all = std::collections::HashMap::new();
        all.insert("a".to_string(), test_mcp_entry(false));
        all.insert("b".to_string(), test_mcp_entry(true));
        let list = vec!["a".to_string()];
        let selected = super::select_mcp_servers(&all, Some(&list));
        assert_eq!(selected.len(), 1);
        assert!(
            selected.contains_key("a"),
            "--mcp flag overrides autoload=false"
        );
    }

    #[test]
    fn select_mcp_by_autoload_false() {
        let mut all = std::collections::HashMap::new();
        all.insert("a".to_string(), test_mcp_entry(true));
        all.insert("b".to_string(), test_mcp_entry(false));
        let selected = super::select_mcp_servers(&all, None);
        assert_eq!(selected.len(), 1);
        assert!(selected.contains_key("a"));
        assert!(!selected.contains_key("b"), "autoload=false excluded");
    }

    #[test]
    fn select_mcp_unknown_name_excluded() {
        let mut all = std::collections::HashMap::new();
        all.insert("real".to_string(), test_mcp_entry(true));
        let list = vec!["real".to_string(), "bogus".to_string()];
        let selected = super::select_mcp_servers(&all, Some(&list));
        assert_eq!(selected.len(), 1);
        assert!(selected.contains_key("real"));
        assert!(!selected.contains_key("bogus"));
    }
}
