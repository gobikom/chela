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

use chela_context::{ModelTable, Selected, SessionStore};
use chela_hooks::{
    validate_compact_hooks, validate_hooks, validate_post_compact_hooks, HookEngine,
    HookPolicyEngine, HooksSection, PreCompactOutcome,
};
use chela_kernel::config::{SandboxGh, SandboxPreset, SandboxTmux};
use chela_kernel::{
    AcStatus, ApiClient, ChelaConfig, ConversationRuntime, RuntimeError, Session, SkillRegistry,
    TaskOutcome, TaskState, TurnEnd, TurnObserver, TurnSummary,
};
use chela_policy::{
    AllowAllPolicy, BudgetPolicy, GitSafetyPolicy, HeadlessPolicy, PhasePolicyLayer, PolicyChain,
    PolicyContext, PolicyEngine, SelfTestPolicy,
};
use chela_providers::model_registry::{self, Lookup, Registry};
use chela_providers::{classify_auth_failure, resolve_startup_auth};
use chela_tools::msg_send::MSG_SEND_TOOL;
use chela_tools::{AnthropicRuntimeClient, ChelaToolExecutor};
use chela_transport::text::TextRenderer;
use chela_transport::{EndReason, Event, ExitCode, StreamEmitter, UsageTotals};
use sha2::{Digest, Sha256};

/// chela#651 P1a (L2 I2): best-effort diagnostics only — never let a failed `eprintln!` turn a
/// signal-handling bug into a panic (session mode's stderr can be a log file on a full disk).
/// Defined here, ahead of the `mod` items, so it is in scope in every module on every OS.
macro_rules! elog {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

mod intent_nudge;
#[cfg(unix)]
mod interactive_signals;
mod lifetime;
mod logs;
#[cfg(unix)]
mod mcp_cli;
mod msg;
mod outcome;
mod sessions;
mod tasks_cli;
use outcome::{Reply, Terminal};
#[cfg(unix)]
mod plain_input;
mod proactive;
mod proposals;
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
    chela models [--json]      # Configured models and registry aliases
    chela auth status [--json] # Local sign-in status; no credential values
    chela usage --json         # Usage status across providers
    chela usage grok [--json]  # Grok subscription credit usage (no account identity)
    chela usage budget        # current host paid-API budget (read-only)
    chela sessions search <q> [--all-cwd] [--raw] [--limit N]
    chela sessions show <id> [--all-cwd] [--full]
    chela tasks list [--status S] [--batch B] [--queue Q] [--limit N] [--all-cwd] [--json]
    chela tasks show <id> [--all-cwd] [--json]   # read-only task ledger view
    chela tasks approve <id> [--actor NAME] [--all-cwd]  # approve a gate-blocked task (re-queues it)
    chela tasks deny <id> [--reason TEXT] [--actor NAME] [--all-cwd]  # deny a gate-blocked task (re-queues it)
    chela msg send --to <session-id> [--from L] [--key K] [--all-cwd] (<body> | -)
    chela msg list [--pending|--state S] [--limit N] [--all-cwd] [--json]
    chela msg show <id> [--all-cwd] [--json] | chela msg cancel <id> [--all-cwd]
    chela --self-test         # post-deploy smoke test — exit 0 = pass, 1 = fail (details on stderr)
    chela mcp list|add|remove|check|enable|disable|test\n    chela --help | --version

OPTIONS:
    -p, --prompt <task>       Task to run (required for a one-shot run)
        --prompt-file <path>  Read the task from a file instead (keeps it out of argv)
        --interactive         Multi-turn mode: read prompts from stdin, one per line.
                          Conversation state persists across turns. Ends on done, EOF, /exit, or /quit.
                          REPL: /model [--list|<name>] switches models (the only way they change),
                          /retry resumes the last failed task,
                          /compact [instructions] summarises the conversation now (between turns),
                          /bg lists background work; /queue lists queued lines (terminal only).
                          A line that is exactly `STOP` or `/stop` cancels the
                          running turn (same as a first Ctrl-C).
                          `/steer <text>` mid-turn injects <text> into the
                          running turn at its next step boundary; while idle
                          it runs as an ordinary prompt.
        --continue [<id>]     Resume the latest session interactively; with <id> and --result,
                          continue that session one-shot (optionally with -p/--prompt-file
                          as the next instruction)
        --output-format <f>   Output format: stream-json | text (default: text if TTY, stream-json if piped)
        --model <model>       Override the configured model. Prefix agent/ to use
                          Claude Code subscription auth (e.g. agent/claude-sonnet-5),
                          or chatgpt-codex/ to use a ChatGPT subscription
                          (e.g. chatgpt-codex/gpt-5.5), or grok-sub/ to use a Grok subscription
                          (e.g. grok-sub/grok-4.7) — see AUTH
        --sandbox <preset>    Operator sandbox: read-only | workspace-write | danger-full-access
                          Operator verify commands run outside the sandbox.
        --allow-tmux <socket> Grant confined Bash one named tmux socket (Linux only, off by
                          default). WARNING: a granted socket lets the model run UNCONFINED
                          commands on the host (tmux run-shell/new-window/send-keys) and
                          reach other tmux servers, including this agent's own; the #1307
                          'cannot type into its own pane' invariant does NOT hold while it
                          is active. Grant only a dedicated worker server you are willing
                          to expose. Inert when Bash runs unconfined. See README.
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
        --no-user-instructions  Skip ~/.claude/CLAUDE.md and parent-directory instruction files
                          (cwd files only; not agent/ models). Also CHELA_NO_USER_INSTRUCTIONS=1, the form agent-tool children inherit.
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
    let recovery = Recovery::default();
    lifetime::Lifetime::panic_boundary(
        || recovery.armed.get().map(|(life, format)| (life, *format)),
        || run_cli(&args, &recovery),
        |life, format, end, detail| {
            stderr_line("panic", detail);
            let fallback = || fallback_one_shot_emitter(format);
            let emitter = recovery.emitter.get().cloned().unwrap_or_else(fallback);
            let code = finish_one_shot(life, &emitter, end, format, Some(detail), || ());
            #[cfg(not(target_os = "linux"))]
            chela_providers::process_group::kill_all();
            exit(code)
        },
    )
}

/// P-ONE-SHOT-PANIC-BOUNDARY (A6.34): what `main`'s boundary reads after an unwind.
/// `armed` is set the moment `Lifetime::arm` succeeds, `emitter` once the strict
/// one-shot emitter is built.
#[derive(Default)]
struct Recovery {
    armed: std::cell::OnceCell<(lifetime::Lifetime, OutputFormat)>,
    emitter: std::cell::OnceCell<StreamEmitter>,
}

/// The CLI after the pre-arm setup. `main` runs it only inside its panic boundary, so
/// every path that holds an armed lifetime (parse reads, `Err`, one-shot) is covered.
fn run_cli(args: &[String], recovery: &Recovery) -> ProcessExitCode {
    let mut requested_format = None;
    let mut arm_failed = false;
    let parsed = Cli::parse_with_arm(args, &mut requested_format, |wall, format| {
        arm_failed = true;
        let started = std::time::Instant::now();
        let home = chela_kernel::default_home().map_err(|e| e.to_string())?;
        let (agent, _) = chela_kernel::agent_config();
        let probe = lifetime::RunStop(home, proactive::session_name(&agent));
        let life = lifetime::Lifetime::arm(started, wall, Some(Arc::new(probe)))
            .map_err(|e| format!("cannot arm proactive lifetime: {e}"))?;
        // `arm` is FnOnce, so the cell is still empty here.
        let _ = recovery.armed.set((life, format));
        Ok(())
    });
    match parsed {
        Ok(Cli::Help) => {
            // Append only to explicit help so legacy parse-error stderr stays byte-identical.
            print!("{USAGE}\nPROACTIVE ONE-SHOT:\n    -p <task> --proactive --proactive-max-wall <duration>\n    Use -p - to read stdin. STOP exits 8; the wall limit exits 9.\n");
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
        Ok(Cli::Models {
            json,
            model,
            fallbacks,
        }) => status_exit(run_models_status(json, model, fallbacks)),
        Ok(Cli::AuthStatus { json }) => status_exit(run_auth_status(json)),
        Ok(Cli::UsageAll) => status_exit(run_usage_status(true)),
        Ok(Cli::UsageGrok { json: true }) => status_exit(run_usage_status(false)),
        Ok(Cli::UsageGrok { json: false }) => match run_usage_grok_command() {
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
        Ok(Cli::Sessions(options)) => exit(sessions::run(options)),
        Ok(Cli::Tasks(options)) => exit(tasks_cli::run(options)),
        Ok(Cli::Msg(options)) => exit(msg::run(options)),
        Ok(Cli::Store(cmd)) => exit(run_store(cmd)),
        #[cfg(unix)]
        Ok(Cli::Mcp(args)) => ProcessExitCode::from(mcp_cli::run(&args)),
        // chela#1178 T4: the MCP config editor relies on unix file modes, O_NOFOLLOW and
        // flock; it refuses off unix rather than editing a config without them.
        #[cfg(not(unix))]
        Ok(Cli::Mcp(_)) => refuse_unsupported_mode("mcp"),
        Ok(Cli::OneShot(options)) => {
            let code = run_one_shot_bounded(options, recovery);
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
                continue_from: None,
            };
            ProcessExitCode::from(
                u8::try_from(chela_orchestrate::supervise::run_supervise(args)).unwrap_or(10),
            )
        }
        Err(message) => {
            if matches!(args.first().map(String::as_str), Some("models" | "auth"))
                || (args.first().is_some_and(|arg| arg == "usage")
                    && matches!(args.get(1).map(String::as_str), Some("grok" | "--json"))
                    && args.iter().any(|arg| arg == "--json"))
            {
                // Status parsing never starts a session or opens an event log.
                eprintln!("chela: {message}");
                return exit(ExitCode::PolicyBlock);
            }
            if let Some((life, format)) = recovery.armed.get() {
                life.latch(Terminal::USAGE);
                let emitter = recovery
                    .emitter
                    .get_or_init(|| strict_one_shot_emitter(*format, life));
                stderr_line("usage", &message);
                exit(finish_one_shot(
                    life,
                    emitter,
                    Terminal::USAGE,
                    *format,
                    Some(&message),
                    || (),
                ))
            } else if args
                .first()
                .is_some_and(|arg| matches!(arg.as_str(), "sessions" | "tasks" | "msg"))
            {
                // chela#996 (and chela#1388 tasks): every sessions error, including one that also names a
                // one-shot flag, is rejected here. Building an emitter would create
                // logs/ under CHELA_EVENT_LOG=1.
                let mut note = Vec::new();
                let redactor = sessions::load_session_redactor(&mut note);
                eprint!("{}", String::from_utf8_lossy(&note));
                let message = redactor.one_line_safe(&message);
                eprintln!("chela: {message}\n");
                eprint!("{USAGE}");
                exit(ExitCode::Internal)
            } else if args.iter().any(|arg| arg == "--proactive-max-wall")
                || (args.iter().any(|arg| arg == "--proactive")
                    && !args.iter().any(|arg| arg == "--interactive"))
            {
                let format =
                    resolve_format(requested_format.as_deref(), std::io::stdout().is_terminal())
                        .unwrap_or(OutputFormat::StreamJson);
                let (code, kind) = if arm_failed {
                    (ExitCode::Internal, "lifetime-arm")
                } else {
                    (ExitCode::PolicyBlock, "usage")
                };
                stderr_line(kind, &message);
                exit(fail(&build_emitter(format).emitter, code, kind, &message))
            } else {
                usage_failure(&message)
            }
        }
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

fn model_registry_home() -> std::path::PathBuf {
    non_empty_env("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| non_empty_env("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| std::path::PathBuf::from("/tmp/.config"))
}

/// Resolve the registry once, before provider construction and fallback validation.
fn resolve_models(
    model: &mut Option<String>,
    fallbacks: &mut Vec<String>,
    flag: Option<&std::path::Path>,
) -> Result<Option<Registry>, String> {
    let lookup = model_registry::locate(
        flag,
        non_empty_env("CHELA_MODEL_REGISTRY"),
        model_registry_home(),
    );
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
            && !name.starts_with("deepseek-")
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
    /// chela#899 3b.3b: one named tmux socket, bound only into confined bash.
    sandbox_tmux: SandboxTmux,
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
    /// chela#1192 K6: --no-user-instructions / CHELA_NO_USER_INSTRUCTIONS: no ~/.claude/CLAUDE.md, no parent walk.
    no_user_instructions: bool,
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
    /// chela#1011 UX5b: append the intent-line nudge to the system prompt. Set only for
    /// plain-line `--interactive` text sessions (see `intent_nudge`); `false` everywhere else.
    intent_nudge: bool,
    /// chela#1202: `--approval-parent-tools <csv>` (internal, hidden) — this process is a child of
    /// an attended parent and decides as the parent does, under the parent's frozen approval set
    /// and a gate that always refuses. Never set together with `approval_channel`.
    approval_parent_tools: Option<std::collections::BTreeSet<String>>,
    /// chela#999 PR-1: `--proactive` — timers and background completions may
    /// start a turn at idle (plain `--interactive` only; off by default).
    proactive: bool,
    /// chela#999 PR-2: the session limits of a `--proactive` run (`--proactive-max-*`).
    proactive_limits: chela_tools::budget::Limits,
    /// chela#999 PR-3: `--proactive-raise-limits` — a resumed budget may be widened.
    proactive_raise_limits: bool,
    /// chela#999 PR-5: `--unattended [--idle-min N]` — the idle minutes after which an
    /// action needing approval becomes a proposal. `None`: the flag is off.
    unattended_idle_min: Option<u32>,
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
    /// chela#899 3b.3b: one named tmux socket, bound only into confined bash.
    sandbox_tmux: SandboxTmux,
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
    /// chela#1192 K6: --no-user-instructions / CHELA_NO_USER_INSTRUCTIONS: no ~/.claude/CLAUDE.md, no parent walk.
    no_user_instructions: bool,
    /// chela#1202: see `CommonOptions::approval_parent_tools`.
    approval_parent_tools: Option<std::collections::BTreeSet<String>>,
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
    Models {
        json: bool,
        model: Option<String>,
        fallbacks: Vec<String>,
    },
    AuthStatus {
        json: bool,
    },
    UsageAll,
    /// chela#1240 PR-3: Grok subscription credit usage.
    UsageGrok {
        json: bool,
    },
    UsageBudget,
    /// chela#545: post-deploy smoke test.
    SelfTest,
    Logs(logs::LogsOptions),
    /// chela#996: read-only FTS search and replay. Never opens a write connection.
    Sessions(sessions::SessionsOptions),
    /// chela#1388 P1-b: read-only task ledger view. Never opens a write connection.
    Tasks(tasks_cli::TasksOptions),
    /// chela#43 P2-c1: operator mailbox; list/show read-only, send/cancel via the mailbox API.
    Msg(msg::MsgOptions),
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
    fn parse_with_arm(
        args: &[String],
        output_format: &mut Option<String>,
        arm: impl FnOnce(std::time::Duration, OutputFormat) -> Result<(), String>,
    ) -> Result<Self, String> {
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
        if args[0] == "models" {
            return parse_models_status(&args[1..]);
        }
        if args[0] == "auth" {
            return match &args[1..] {
                [target] if target == "status" => Ok(Self::AuthStatus { json: false }),
                [target, flag] if target == "status" && flag == "--json" => {
                    Ok(Self::AuthStatus { json: true })
                }
                _ => Err("supported: `auth status [--json]`".into()),
            };
        }
        if args[0] == "usage" {
            if args.len() == 2 && args[1] == "--json" {
                return Ok(Self::UsageAll);
            }
            if args.len() == 3 && args[1] == "grok" && args[2] == "--json" {
                return Ok(Self::UsageGrok { json: true });
            }
            if args
                .get(1)
                .is_some_and(|target| target == "--json" || target == "grok")
                && args.iter().any(|arg| arg == "--json")
            {
                return Err("supported: `usage --json` or `usage grok --json`".into());
            }
            const TARGETS: &str = "supported: `grok`, `budget`";
            let target = args
                .get(1)
                .filter(|target| !target.is_empty())
                .ok_or_else(|| format!("usage requires a target — {TARGETS}"))?;
            let command = match target.as_str() {
                "grok" => Self::UsageGrok { json: false },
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
        if args[0] == "sessions" {
            let options = sessions::SessionsOptions::parse(&args[1..])?;
            return Ok(Self::Sessions(options));
        }
        if args[0] == "tasks" {
            return Ok(Self::Tasks(tasks_cli::TasksOptions::parse(&args[1..])?));
        }
        if args[0] == "msg" {
            return Ok(Self::Msg(msg::MsgOptions::parse(&args[1..])?));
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
        let mut sandbox_tmux = SandboxTmux::default();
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
        let mut approval_parent_tools: Option<std::collections::BTreeSet<String>> = None;
        let mut proactive = false;
        let mut wall = None;
        let mut proactive_limits = chela_tools::budget::Limits::default();
        let mut budget_flag = false;
        let mut proactive_raise_limits = false;
        let mut unattended = false;
        let mut idle_min: Option<u32> = None;
        let mut include_partial_messages = false;
        let mut no_user_instructions = false;
        let mut from_seq: Option<u64> = None;
        let mut steal = false;
        let mut attach_dir: Option<std::path::PathBuf> = None;

        let mut unsupported_proactive_control = None;
        let mut index = 0;
        while index < args.len() {
            let arg = args[index].as_str();
            if matches!(
                arg,
                "--unattended"
                    | "--idle-min"
                    | "--proactive-raise-limits"
                    | "--proactive-max-spawns"
                    | "--proactive-max-wakes"
                    | "--proactive-max-forks"
                    | "--proactive-max-usd"
                    | "--proactive-max-tokens"
                    | "--run-budget"
            ) {
                unsupported_proactive_control.get_or_insert(arg);
            }
            let value = |name: &str| -> Result<String, String> {
                args.get(index + 1)
                    .filter(|value| !value.starts_with('-'))
                    .cloned()
                    .ok_or_else(|| format!("{name} requires a value"))
            };
            match arg {
                "-p" | "--prompt" => {
                    if args.get(index + 1).is_some_and(|arg| arg == "-")
                        && args.iter().any(|arg| arg == "--proactive")
                    {
                        prompt = Some("-".into());
                    } else {
                        prompt = Some(value("--prompt")?);
                    }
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
                "--allow-tmux" => {
                    // chela#899 3b.3b: one named socket, validated at startup below.
                    sandbox_tmux.socket = Some(value("--allow-tmux")?);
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
                    *output_format = Some(value("--output-format")?);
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
                "--no-user-instructions" => {
                    no_user_instructions = true;
                    index += 1;
                }
                // chela#1202: internal; the parent's frozen approval set (may be empty).
                "--approval-parent-tools" => {
                    approval_parent_tools = Some(
                        value("--approval-parent-tools")?
                            .split(',')
                            .filter(|tool| !tool.is_empty())
                            .map(str::to_string)
                            .collect(),
                    );
                    index += 2;
                }
                "--proactive" => {
                    proactive = true;
                    index += 1;
                }
                "--proactive-raise-limits" => {
                    proactive_raise_limits = true;
                    index += 1;
                }
                "--unattended" => {
                    unattended = true;
                    index += 1;
                }
                "--idle-min" => {
                    idle_min = Some(proposals::parse_idle_min(&value("--idle-min")?)?);
                    index += 2;
                }
                "--proactive-max-wall" => {
                    wall =
                        Some(chela_kernel::wake::parse_dur(&value(arg)?).ok_or(
                            "--proactive-max-wall requires a positive duration (up to 24h)",
                        )?);
                    index += 2;
                }
                "--proactive-max-wakes" => {
                    proactive_limits.max_wakes = parse_budget_count(
                        "--proactive-max-wakes",
                        &value("--proactive-max-wakes")?,
                    )?;
                    budget_flag = true;
                    index += 2;
                }
                "--proactive-max-spawns" => {
                    proactive_limits.max_spawns = parse_budget_count(
                        "--proactive-max-spawns",
                        &value("--proactive-max-spawns")?,
                    )?;
                    budget_flag = true;
                    index += 2;
                }
                "--proactive-max-forks" => {
                    proactive_limits.max_forks = parse_budget_count(
                        "--proactive-max-forks",
                        &value("--proactive-max-forks")?,
                    )?;
                    budget_flag = true;
                    index += 2;
                }
                "--proactive-max-usd" => {
                    proactive_limits.max_usd =
                        Some(parse_budget_usd(&value("--proactive-max-usd")?)?);
                    budget_flag = true;
                    index += 2;
                }
                "--proactive-max-tokens" => {
                    let text = value("--proactive-max-tokens")?;
                    proactive_limits.max_tokens = Some(text.parse::<u64>().map_err(|_| {
                        "--proactive-max-tokens must be a non-negative integer".to_string()
                    })?);
                    budget_flag = true;
                    index += 2;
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
        let one_shot_proactive = proactive && !interactive;
        if wall.is_some() && !one_shot_proactive {
            return Err("--proactive-max-wall needs a proactive one-shot run".into());
        }
        if one_shot_proactive {
            if orchestrate
                || supervise
                || resume
                || result_path.is_some()
                || continue_session
                || sessions
                || input_format.is_some()
                || session_dir.is_some()
                || detach
                || attach_dir.is_some()
                || from_seq.is_some()
                || steal
                || approval_channel
            {
                return Err(
                    "--proactive needs plain --interactive or a standalone one-shot run".into(),
                );
            }
            if prompt.is_some() && prompt_file.is_some() {
                return Err("-p/--prompt and --prompt-file are mutually exclusive".into());
            }
            if let Some(flag) = unsupported_proactive_control {
                return Err(format!(
                    "{flag} not supported for one-shot until PR-6b (chela#999)"
                ));
            }
            if prompt.is_none() && prompt_file.is_none() {
                return Err("proactive one-shot requires -p/--prompt or --prompt-file".into());
            }
            let format = resolve_format(output_format.as_deref(), std::io::stdout().is_terminal())?;
            arm(
                wall.ok_or("proactive one-shot requires --proactive-max-wall")?,
                format,
            )?;
        }
        if !one_shot_proactive && prompt.as_deref() == Some("-") {
            return Err("--prompt requires a value".into());
        }
        if one_shot_proactive && prompt.as_deref() == Some("-") {
            use std::io::Read;
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .map_err(|e| format!("stdin: {e}"))?;
            prompt = Some(text);
        }
        // Keep the legacy file-read ordering and error messages.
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
        sandbox_tmux.validate()?;
        let verbose = verbose
            || std::env::var("CHELA_VERBOSE")
                .ok()
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let no_user_instructions = no_user_instructions
            || std::env::var("CHELA_NO_USER_INSTRUCTIONS")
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
        if budget_flag && !proactive {
            return Err("--proactive-max-* needs --proactive".to_string());
        }
        if proactive_raise_limits && !proactive {
            return Err("--proactive-raise-limits needs --proactive".to_string());
        }
        if unattended && !proactive {
            return Err("--unattended needs --proactive".to_string());
        }
        if idle_min.is_some() && !unattended {
            return Err("--idle-min needs --unattended".to_string());
        }
        // chela#999 PR-1: plain --interactive only in this version.
        if proactive && (session_flag || orchestrate || supervise || result_path.is_some()) {
            return Err("--proactive needs plain --interactive in this version".to_string());
        }
        // chela#1202: `--approval-parent-tools` is a spawned child's own flag (it legitimately
        // pairs with `--result`), but the orchestrate/supervise/attach modes never read it.
        if approval_parent_tools.is_some() && (orchestrate || supervise || attach_dir.is_some()) {
            return Err(
                "--approval-parent-tools cannot be combined with --orchestrate, --supervise or --attach"
                    .to_string(),
            );
        }
        if session_flag && (orchestrate || supervise || result_path.is_some()) {
            return Err(
                "--input-format/--session-dir/--detach/--attach/--from-seq/--steal/--approval-channel cannot be combined with --orchestrate, --supervise or --result"
                    .to_string(),
            );
        }

        // `--continue <id>` is a one-shot continuation; --orchestrate/--supervise would
        // drop it (and its goal-bearing session guards) on their early returns.
        if continue_session_id.is_some() && (orchestrate || supervise) {
            return Err(
                "--continue <id> cannot be combined with --orchestrate or --supervise; continue that session one-shot with --continue <id> --result <path>, or drop the <id>"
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
            if no_user_instructions {
                passthrough.push("--no-user-instructions".to_string()); // chela#1192 K6
            }
            if let Some(preset) = sandbox_preset {
                passthrough.extend(["--sandbox".to_string(), preset.as_str().to_string()]);
            }
            passthrough.extend(sandbox_gh.flags());
            passthrough.extend(sandbox_tmux.flags());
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
            if no_user_instructions {
                passthrough.push("--no-user-instructions".to_string()); // chela#1192 K6
            }
            if let Some(preset) = sandbox_preset {
                passthrough.extend(["--sandbox".to_string(), preset.as_str().to_string()]);
            }
            passthrough.extend(sandbox_gh.flags());
            passthrough.extend(sandbox_tmux.flags());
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
            // chela#1398 amendment 1: an explicit --interactive with a named
            // continuation and a prompt is still refused, with the same text the
            // interactive/prompt rule below uses. Without this the early OneShot
            // return would silently ignore the operator's --interactive.
            if interactive && prompt.is_some() {
                return Err(
                    "--interactive and -p/--prompt (or --prompt-file) are mutually exclusive"
                        .to_string(),
                );
            }
            // chela#1398 amendment 1: -p/--prompt-file is the continuation's next
            // instruction. Absent, the turn stays `[continuation]` and the task
            // context comes from seed_from_prior's system_context.
            let prompt = match prompt {
                Some(text) if text.trim().is_empty() => {
                    return Err("-p/--prompt or --prompt-file must not be empty".to_string())
                }
                Some(text) => text,
                None => "[continuation]".to_string(),
            };
            return Ok(Self::OneShot(OneShotOptions {
                prompt,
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
                sandbox_tmux,
                fallback_models,
                result_path,
                continue_session_id,
                profile: profile.clone(),
                mcp_allowlist: mcp_allowlist.clone(),
                recall_server: recall_server.clone(),
                tools: tools.clone(),
                system_prompt_file: system_prompt_file.clone(),
                no_user_instructions,
                approval_parent_tools: approval_parent_tools.clone(),
            }));
        }

        // chela#1074 G4: a named session is continued only one-shot (above); never silently
        // resume a different (the latest) session instead. --continue without an id stays
        // interactive (set above).
        if continue_session_id.is_some() && result_path.is_none() {
            return Err(
                "--continue <id> requires --result <path> (one-shot continuation); use \
                 --continue without an id to resume the latest session interactively"
                    .to_string(),
            );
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
        if approval_channel && approval_parent_tools.is_some() {
            return Err(
                "--approval-parent-tools is internal and cannot be combined with --approval-channel"
                    .to_string(),
            );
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
                sandbox_tmux,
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
                // chela#1086 M2: a non-UTF-8 or unknown value keeps the nudge on.
                intent_nudge: intent_nudge::intent_nudge_applies(
                    true,
                    input_format.is_some(),
                    resolved_format == OutputFormat::Text,
                    std::env::var_os("CHELA_INTENT_NUDGE").as_deref(),
                ),
                no_user_instructions,
                input_format,
                session_dir,
                detach,
                approval_channel,
                approval_parent_tools: approval_parent_tools.clone(),
                proactive,
                proactive_limits,
                proactive_raise_limits,
                unattended_idle_min: unattended.then(|| idle_min.unwrap_or(10)),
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
            sandbox_tmux,
            fallback_models,
            result_path,
            continue_session_id: None,
            profile,
            mcp_allowlist,
            recall_server,
            tools,
            system_prompt_file,
            no_user_instructions,
            approval_parent_tools,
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

fn parse_models_status(args: &[String]) -> Result<Cli, String> {
    const USAGE: &str = "supported: `models [--model <id>] [--fallback <id[,id]>] [--json]`";
    let (json, args) = match args.split_last() {
        Some((last, rest)) if last == "--json" => (true, rest),
        _ => (false, args),
    };
    let mut model = None;
    let mut fallbacks = Vec::new();
    let (pairs, remainder) = args.as_chunks::<2>();
    for pair in pairs {
        if pair[1].is_empty() || pair[1].starts_with('-') {
            return Err(USAGE.into());
        }
        match pair[0].as_str() {
            "--model" if model.is_none() => model = Some(pair[1].clone()),
            "--fallback" => fallbacks.extend(
                pair[1]
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            ),
            _ => return Err(USAGE.into()),
        }
    }
    if !remainder.is_empty() {
        return Err(USAGE.into());
    }
    Ok(Cli::Models {
        json,
        model,
        fallbacks,
    })
}

fn status_exit(code: i32) -> ProcessExitCode {
    ProcessExitCode::from(u8::try_from(code).unwrap_or(10))
}

fn write_status_json(value: &serde_json::Value) -> i32 {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    if serde_json::to_writer(&mut out, value).is_err()
        || writeln!(out).is_err()
        || out.flush().is_err()
    {
        eprintln!("chela: could not write status JSON");
        return 1;
    }
    0
}

fn run_models_status(json: bool, model: Option<String>, fallbacks: Vec<String>) -> i32 {
    use chela_providers::{provider_name_for_model, ProviderKind};
    let Ok(config) = ChelaConfig::load() else {
        eprintln!("chela: could not load model configuration");
        return 10;
    };
    let (registry, registry_status) = match model_registry::locate(
        None,
        non_empty_env("CHELA_MODEL_REGISTRY"),
        model_registry_home(),
    ) {
        Lookup::Missing | Lookup::ExplicitMissing(_) => (None, "missing"),
        Lookup::Found(path) => match model_registry::load(&path) {
            Ok(registry) => (Some(registry), "ok"),
            Err(_) => (None, "invalid"),
        },
    };
    let strip_prefix = |id: String| match id.strip_prefix(chela_providers::CHELA_MODEL_PREFIX) {
        Some(id) => id.to_owned(),
        None => id,
    };
    let resolve = |name: &str| {
        strip_prefix(
            registry
                .as_ref()
                .map_or_else(|| name.to_owned(), |r| r.resolve(name)),
        )
    };
    let active = resolve(model.as_deref().unwrap_or_else(|| config.model()));
    let mut models = vec![active.clone()];
    for name in fallbacks {
        match registry.as_ref().and_then(|r| r.fallback(&name)) {
            Some(chain) => models.extend(chain.into_iter().map(strip_prefix)),
            None => models.push(resolve(&name)),
        }
    }
    if let Some(registry) = &registry {
        models.extend(registry.aliases.keys().map(|name| resolve(name)));
    }
    let mut seen = std::collections::HashSet::new();
    models.retain(|id| seen.insert(id.clone()));
    let mut groups = Vec::new();
    for provider in ProviderKind::ALL {
        let label = provider.label();
        let items: Vec<_> = models
            .iter()
            .filter(|id| provider_name_for_model(id) == label)
            .collect();
        if items.is_empty() {
            continue;
        }
        if json {
            let rows: Vec<_> = items
                .iter()
                .map(|id| serde_json::json!({"model": id, "active": **id == active}))
                .collect();
            groups.push(serde_json::json!({"provider": label, "models": rows}));
        } else {
            println!("{label}:");
            for id in items {
                let tag = if *id == active { " [active]" } else { "" };
                println!("  {}{tag}", chela_transport::scrub::scrub_one_line(id));
            }
        }
    }
    if json {
        write_status_json(&serde_json::json!({"providers": groups, "registry": registry_status}))
    } else {
        0
    }
}

struct AuthRow {
    provider: &'static str,
    signed_in: Option<bool>,
    source: &'static str,
}

fn provider_auth_rows() -> Vec<AuthRow> {
    use chela_providers::codex_auth_store::{load_in, AuthStore};
    use chela_providers::ProviderKind;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    ProviderKind::ALL
        .into_iter()
        .map(|provider| {
            let env_set = || {
                if provider != ProviderKind::Anthropic {
                    return std::env::var_os(provider.api_key_env()).is_some_and(|v| !v.is_empty());
                }
                // As the startup resolver reads them: a non-UTF-8 value is unreadable, not set.
                let names = [Some(provider.api_key_env()), provider.auth_token_env()];
                let vars: Vec<_> = names.into_iter().flatten().map(std::env::var).collect();
                !vars
                    .iter()
                    .any(|v| matches!(v, Err(std::env::VarError::NotUnicode(_))))
                    && vars
                        .iter()
                        .any(|v| v.as_ref().is_ok_and(|v| !v.trim().is_empty()))
            };
            let env = || {
                if env_set() {
                    (Some(true), "env")
                } else {
                    (Some(false), "none")
                }
            };
            let (signed_in, source) = match provider {
                ProviderKind::Anthropic => match chela_providers::oauth::peek_oauth_expiry() {
                    Ok(Some(expiry)) if expiry.is_none_or(|expiry| expiry > now) => {
                        (Some(true), "oauth")
                    }
                    // An env key still authenticates when the stored login is expired or unreadable.
                    Ok(Some(_)) if env_set() => env(),
                    Ok(Some(_)) => (Some(false), "oauth_expired"),
                    Ok(None) => env(),
                    Err(_) if env_set() => env(),
                    Err(_) => (None, "unknown"),
                },
                ProviderKind::ChatGptCodex | ProviderKind::Grok => {
                    let store = if provider == ProviderKind::Grok {
                        AuthStore::Grok
                    } else {
                        AuthStore::Codex
                    };
                    match load_in(store, "default") {
                        Ok(Some(auth)) if auth.is_expired(30) => {
                            (Some(false), "device_auth_expired")
                        }
                        Ok(Some(_)) => (Some(true), "device_auth"),
                        Ok(None) => (Some(false), "none"),
                        Err(_) => (None, "unknown"),
                    }
                }
                _ => env(),
            };
            AuthRow {
                provider: provider.label(),
                signed_in,
                source,
            }
        })
        .collect()
}

fn run_auth_status(json: bool) -> i32 {
    let rows = provider_auth_rows();
    if json {
        let providers: Vec<_> = rows
            .into_iter()
            .map(|row| {
                serde_json::json!({
                    "provider": row.provider, "signed_in": row.signed_in, "source": row.source
                })
            })
            .collect();
        return write_status_json(&serde_json::json!({"providers": providers}));
    }
    for row in rows {
        let status = match row.signed_in {
            Some(true) => "signed in",
            Some(false) => "signed out",
            None => "unknown",
        };
        println!("{}: {} ({})", row.provider, status, row.source);
    }
    0
}

fn run_usage_status(all: bool) -> i32 {
    use chela_providers::{
        codex_auth_store::{load_in, AuthStore},
        grok_usage, ProviderKind,
    };
    let error =
        |kind| serde_json::json!({"provider": "grok", "status": "error", "error_kind": kind});
    let (grok, code) = match load_in(AuthStore::Grok, "default") {
        Ok(None) => (
            serde_json::json!({"provider": "grok", "status": "signed_out"}),
            3,
        ),
        Err(_) => (error("parse"), 1),
        Ok(Some(_)) => match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Err(_) => (error("network"), 1),
            Ok(runtime) => match runtime.block_on(grok_usage::fetch_usage()) {
                Ok(report) => match serde_json::to_value(report) {
                    Ok(serde_json::Value::Object(mut fields)) => {
                        fields.insert("provider".into(), "grok".into());
                        fields.insert("status".into(), "ok".into());
                        (serde_json::Value::Object(fields), 0)
                    }
                    _ => (error("parse"), 1),
                },
                Err(err) => (error(err.kind()), err.exit_status()),
            },
        },
    };
    if !all {
        let write = write_status_json(&grok);
        return if write == 0 { code } else { write };
    }
    let providers: Vec<_> = ProviderKind::ALL
        .into_iter()
        .map(|provider| {
            if provider == ProviderKind::Grok {
                grok.clone()
            } else {
                serde_json::json!({"provider": provider.label(), "status": "unsupported"})
            }
        })
        .collect();
    write_status_json(&serde_json::json!({"providers": providers}))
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
        Err(error) => { eprintln!("chela: {error}"); Err(match error { chela_providers::grok_usage::GrokUsageError::Auth(_) => ExitCode::ProviderAuth, chela_providers::grok_usage::GrokUsageError::Failed(_) | chela_providers::grok_usage::GrokUsageError::Parse(_) => ExitCode::TaskFailed }) }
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
        // PR #1353 tester r6: the JSON view too, so a value split by a spelled-out break
        // (`\u000a`, `\n`, `\r\n` as text) is masked before any summary cuts it.
        Value::String(s) => Value::String(redactor.redact_for_display_json(s)),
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
                    (redactor.redact_for_display_json(k), v)
                })
                .collect(),
        ),
        Value::Null => Value::Null,
    }
}

/// B65 review r1 S3a: a provider id the redactor changed, as a placeholder unique to
/// the raw id. The 8 hex digits are the first of SHA-256 over the raw id: a correlation
/// tag, not a secret (the id was already on the wire as a token shape). The same raw id
/// maps to the same placeholder on `tool_call`, `tool_result` and the subagent events,
/// so two different token-shaped ids no longer collapse to one marker. An id the
/// redactor leaves unchanged is returned as itself.
fn wire_id(redactor: &chela_context::redactor::SecretRedactor, id: &str) -> String {
    let redacted = redactor.redact_for_display(id);
    if redacted == id {
        return id.to_string();
    }
    let digest = Sha256::digest(id.as_bytes());
    let mut hex = String::with_capacity(8);
    for byte in &digest[..4] {
        hex.push_str(&format!("{byte:02x}"));
    }
    format!("[REDACTED:id-{hex}]")
}

/// B65 review r1 S3c: a tool name on the wire, credential-SHAPE scrub only. Known-value
/// redaction stays off, so a registered secret equal to a common word (`bash`) cannot
/// rewrite the tool name.
fn wire_tool_name(name: &str) -> String {
    chela_transport::scrub::scrub_one_line(name)
}

/// JSON strings and keys through `SecretRedactor::redact_separated` (chela#1261) so
/// `\u001b` is a real control first; a non-JSON input is redacted as text there, its
/// JSON-escaped spellings included (BUX-3 #1114 item 1).
fn fold_tool_input(redactor: &chela_context::redactor::SecretRedactor, input: &str) -> String {
    fn walk(
        redactor: &chela_context::redactor::SecretRedactor,
        value: &serde_json::Value,
    ) -> serde_json::Value {
        match value {
            serde_json::Value::String(s) => serde_json::Value::String(redactor.redact_separated(s)),
            serde_json::Value::Array(items) => {
                serde_json::Value::Array(items.iter().map(|v| walk(redactor, v)).collect())
            }
            serde_json::Value::Object(map) => serde_json::Value::Object(
                map.iter()
                    .map(|(k, v)| (redactor.redact_separated(k), walk(redactor, v)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(input) else {
        return redactor.redact_separated(input);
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
        // BUX-3 #1114 item 1: a JSON-escaped spelling of a known value is masked too.
        return redactor.redact_for_display_json(input);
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
    /// chela#999 PR-2: the `--proactive` session budget, fed one cost per provider call.
    budget: Option<Arc<chela_tools::budget::ProactiveBudget>>,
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
    fn price(&mut self, usage: chela_context::TokenUsage, model: Option<&str>, flat: bool) {
        // chela#1288 F1: a flat-subscription call is priced at 0, counted and not unpriced.
        if flat {
            return;
        }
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
    fn with_table(
        table: Option<Arc<ModelTable>>,
        budget: Option<Arc<chela_tools::budget::ProactiveBudget>>,
    ) -> Self {
        Self(Arc::new(Mutex::new(LedgerState {
            table,
            budget,
            ..LedgerState::default()
        })))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, LedgerState> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    // No test-only gate here: the source-scanning tests cut main.rs at the first one to find
    // production code, so one (or its text) above them hides the call sites they count.
    #[cfg_attr(not(test), allow(dead_code))]
    fn add(&self, model: Option<&str>, usage: Option<&chela_context::TokenUsage>) {
        self.add_call(model, usage, false);
    }

    /// `add`, with `flat` marking a call on a flat-subscription endpoint (cost 0).
    fn add_call(&self, model: Option<&str>, usage: Option<&chela_context::TokenUsage>, flat: bool) {
        let tokens = usage.map(|u| {
            let (cw, cr) = (u.cache_creation_input_tokens, u.cache_read_input_tokens);
            [u.input_tokens, u.output_tokens, cw, cr]
        });
        let mut state = self.state();
        state.turn.add(tokens);
        state.task.add(tokens);
        state.process.add(tokens);
        if let Some(usage) = usage {
            state.price(*usage, model, flat);
        }
        if let Some(budget) = &state.budget {
            // One report per provider call; a call with no usage has an unknown cost.
            match usage {
                None => budget.add_cost_from(None, None, "a model call reported no usage"),
                Some(u) => {
                    let used = u64::from(u.input_tokens) + u64::from(u.output_tokens);
                    let cost = if flat {
                        Some(0.0)
                    } else {
                        model.and_then(|m| call_cost_usd(*u, m, state.table.as_deref()))
                    };
                    budget.add_cost_from(cost, Some(used), "a model call had no price");
                }
            }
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
        self.on_provider_call(iteration, model, side_call, usage, false);
    }

    fn on_provider_call(
        &mut self,
        iteration: Option<u32>,
        model: Option<&str>,
        side_call: bool,
        usage: Option<&chela_context::TokenUsage>,
        flat: bool,
    ) {
        self.usage.add_call(model, usage, flat);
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
        // B65 #1352: a provider id or tool name can carry a token. Review r1 S3a: a changed
        // id becomes a placeholder unique to the raw id, so tool_call and tool_result still
        // correlate. S3c: the name is shape-scrubbed only, never known-value redacted.
        self.emitter.emit_lossy(&Event::ToolCall {
            id: wire_id(&self.redactor, id),
            name: wire_tool_name(name),
            input: redact_tool_input(&self.redactor, input),
        });
    }

    fn on_tool_result(&mut self, id: &str, output: &str, is_error: bool) {
        // `output` is already rendered by chela-context; nothing is reformatted here beyond
        // chela#1042: the whole text is redacted for every sink the emitter writes; BUX-3
        // #1114 item 1: JSON-escaped spellings of a known value included. B65 #1352: `id`
        // too, as the same placeholder `on_tool_call` used (review r1 S3a).
        self.emitter.emit_lossy(&Event::ToolResult {
            id: wire_id(&self.redactor, id),
            output: self.redactor.redact_for_display_json(output),
            is_error,
        });
    }

    fn on_policy_block(&mut self, policy_id: &str, reason: &str) {
        // B65 #1352: `reason` is JSON-aware, so an escaped spelling of a secret is masked.
        self.emitter.emit_lossy(&Event::PolicyBlock {
            policy_id: policy_id.to_string(),
            reason: self.redactor.redact_for_display_json(reason),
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
            // Review r1 S3c: shape scrub only, so a registered `bash` cannot rewrite it.
            tool_name: wire_tool_name(tool_name),
            verdict: verdict.to_string(),
            policy_id: policy_id.to_string(),
            reason: reason.map(|s| self.redactor.redact_for_display_json(s)),
            input_summary: input_summary.map(|s| self.redactor.redact_for_display_json(s)),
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
            tool_name: wire_tool_name(tool_name),
            original_policy_id: original_policy_id.to_string(),
            override_source: override_source.to_string(),
            override_reason: self.redactor.redact_for_display_json(override_reason),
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
    /// chela#1192 K4: a kernel advisory note is its own non-fatal `error` event, not tool output.
    fn on_kernel_note(&mut self, code: &str, message: &str) {
        let message = self.redactor.redact_for_display(message);
        self.emitter.emit_lossy(&Event::Error {
            code: code.to_string(),
            fatal: false,
            message,
            class: None,
        });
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
            class: None,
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
    fn on_provider_call(
        &mut self,
        iteration: Option<u32>,
        model: Option<&str>,
        side_call: bool,
        usage: Option<&chela_context::TokenUsage>,
        flat: bool,
    ) {
        self.a
            .on_provider_call(iteration, model, side_call, usage, flat);
        call_b_safe!(
            self,
            on_provider_call,
            iteration,
            model,
            side_call,
            usage,
            flat
        );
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
    fn on_tool_display(&mut self, id: &str, display: &chela_context::ToolDisplay) {
        self.a.on_tool_display(id, display);
        call_b_safe!(self, on_tool_display, id, display);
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
    fn on_kernel_note(&mut self, code: &str, message: &str) {
        self.a.on_kernel_note(code, message);
        call_b_safe!(self, on_kernel_note, code, message);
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

/// chela#1012 + chela#1014: tool output as the terminal may show it; one implementation,
/// `SecretRedactor::display_safe` (BUX-3 #1142). Line breaks stay.
fn display_safe(redactor: &chela_context::redactor::SecretRedactor, output: &str) -> String {
    redactor.display_safe(output)
}

/// chela#1075: a tool name, policy id or verdict as a one-line label — an id can come from
/// config or an MCP server, so it is made control/bidi-free and redacted like any other text.
fn label_safe(redactor: &chela_context::redactor::SecretRedactor, label: &str) -> String {
    const MAX: usize = 128;
    // BUX-3 tester r2: redacted on the raw label before a separator folds into a space.
    let shown = redactor.one_line_safe(label);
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
            displays: Default::default(),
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

/// chela#1011 UX6: the turn ended — redraw a pinned block without the hint row.
fn refresh_status_block(text_renderer: &Option<Arc<Mutex<TextRenderer>>>) {
    if let Some(renderer) = text_renderer {
        lock_renderer(renderer).refresh_status_block();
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

/// A provider warning redacted on its raw text (BUX-3 tester r2: a value a tab or CR splits),
/// then made one control/bidi-free line and redacted again, so a known value split by an
/// escape or bidi character is rejoined before the redactor looks for it.
fn redacted_warning(redactor: &chela_context::redactor::SecretRedactor, message: &str) -> String {
    redactor.one_line_safe(message)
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
        class: None,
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
    /// chela#1142: the executor's display-safe preview per call id, taken by its result;
    /// cleared at every turn start so an orphan never attaches to a later call.
    displays: HashMap<String, chela_context::ToolDisplay>,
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
        self.displays.clear();
        lock_renderer(&self.renderer).render_turn_start(turn);
    }
    fn on_tool_display(&mut self, id: &str, display: &chela_context::ToolDisplay) {
        self.displays.insert(id.to_string(), display.clone());
    }
    fn on_tool_call(&mut self, id: &str, name: &str, input: &str) {
        self.tool_starts
            .insert(id.to_string(), std::time::Instant::now());
        let shown = redact_tool_input(&self.redactor, &fold_tool_input(&self.redactor, input));
        lock_renderer(&self.renderer).render_tool_call(
            id,
            &label_safe(&self.redactor, name),
            &shown,
        );
    }
    fn on_tool_result(&mut self, id: &str, output: &str, is_error: bool) {
        // chela#1011 UX2 v2: `tool_starts` is only a timer; the renderer matches the
        // result to its call by this id (an unknown id, e.g. a skill step, shows in full).
        let elapsed = self
            .tool_starts
            .remove(id)
            .map_or(std::time::Duration::ZERO, |start| start.elapsed());
        // chela#1012: redact the whole output first, so the renderer's 60-char cut never
        // shows a prefix of a secret (B4/B10), and strip controls/bidi (chela#1014). Every
        // size — the success `(N chars)` and the batch aggregate (addendum F) — counts the
        // raw output, so those lines stay byte-identical (B7).
        let shown = if is_error {
            display_safe(&self.redactor, output)
        } else {
            String::new()
        };
        let display = self.displays.remove(id);
        let mut renderer = lock_renderer(&self.renderer);
        // chela#567: a milestone the executor proved from this call's typed result.
        if let Some(m) = display.as_ref().and_then(|d| d.milestone) {
            renderer.note_milestone(m);
        }
        renderer.render_tool_result_display(
            id,
            output,
            &shown,
            is_error,
            elapsed,
            display.as_ref(),
        );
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
        let reason = self.redactor.one_line_safe(reason);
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

/// PR #1353 tester r6: the first `n` chars of `s`, cut back to the start of a
/// `[REDACTED…]` marker the cut would split.
fn take_keeping_markers(s: &str, n: usize) -> &str {
    let end = s.char_indices().nth(n).map_or(s.len(), |(i, _)| i);
    match s[..end].rfind('[') {
        Some(at) if s[at..].starts_with("[REDACTED") && !s[at..end].contains(']') => &s[..at],
        _ => &s[..end],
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
                                let truncated = take_keeping_markers(s, 37);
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

/// chela#43 P3-b1b (I2): the subagent ceiling over the parent's FINAL effective capabilities,
/// the only source of a child's `--tools` and capability flags (`admit` → `render`). Roots are
/// the confinement's canonical ones: the default task-state root (first) as `task_state_root`
/// (chela#114), the operator's own as `trusted_paths` (the legacy argv passed them as typed).
/// The sandbox is the effective one, flag over config (R4). `session` (the parent's final store)
/// gives the child its mailbox, else a stale inherited id is removed (C28). The child program
/// is the running binary (approved). Err: the confinement is not the startup shape (default
/// root first, then one per `--trusted-path`), so its roots cannot be split safely.
#[allow(clippy::too_many_arguments)]
fn subagent_ceiling(
    options: &CommonOptions,
    config: &chela_kernel::ChelaConfig,
    allowed: &BTreeSet<String>,
    policy: PolicyChoice,
    confinement: &chela_tools::file_ops::ConfinementContext,
    gh: &SandboxGh,
    tmux: &SandboxTmux,
    approval_tools: BTreeSet<String>,
    session: Option<&SessionStore>,
    // chela#43 P3-a2b-2 (I2-budget): the paid-API task guard, the one the paid-budget client
    // also holds (same Arc), so a child's carve and the parent's spend share one task cap.
    budget: Option<&std::sync::Arc<chela_context::paid_budget::TaskGuard>>,
) -> Result<chela_kernel::capability::Ceiling, String> {
    use chela_kernel::capability::PolicyLevel;
    let Some((task_state_root, roots)) = (confinement.trusted_paths.split_first())
        .filter(|(_, rest)| rest.len() == options.trusted_paths.len())
    else {
        return Err(format!(
            "confinement holds {} roots, expected the default root plus {} trusted paths",
            confinement.trusted_paths.len(),
            options.trusted_paths.len()
        ));
    };
    let caps = chela_kernel::capability::Capabilities {
        tools: allowed.clone(),
        policy: [PolicyLevel::AllowAll, PolicyLevel::Headless]
            [usize::from(policy == PolicyChoice::Headless)],
        policy_explicit: options.policy.is_some(),
        profile: options.profile.clone(),
        trusted_paths: roots.to_vec(),
        task_state_root: Some(task_state_root.clone()),
        // chela#131 v3: the child inherits this exact mailbox root (render-owned env).
        ping_reply_root: confinement.mailbox_root().map(std::path::Path::to_path_buf),
        sandbox: (options.sandbox_preset.or(config.sandbox_preset()))
            .map(|s| s.as_str().to_owned()),
        gh_flags: gh.flags(),
        tmux_flags: tmux.flags(),
        approval_tools,
        attended: options.approval_channel || options.approval_parent_tools.is_some(),
        subscription_auth: options.auth == Some(AuthChoice::Subscription),
        session_id: session.map(|s| s.session_id().to_owned()),
    };
    let ceiling =
        chela_kernel::capability::Ceiling::new(caps, chela_tools::agent_defs::chela_tool_name);
    let ceiling = match budget {
        Some(guard) => {
            let (ceiling, share) =
                ceiling.with_budget(guard.clone(), config.subagent_budget_share());
            if share.adjusted {
                eprintln!(
                    "[agents] WARNING: subagent budget share {} adjusted to {} (allowed range (0, 1])",
                    share.requested, share.effective
                );
            }
            ceiling
        }
        None => {
            // chela#149 A2: without `paid_budget_usd_per_period` no task guard exists, so a
            // configured `task_budget_usd` caps neither this session nor its subagents.
            if config.paid_budget().task_cap_micros.is_some() {
                eprintln!("[agents] WARNING: task_budget_usd is set but paid_budget_usd_per_period is not: no task budget is enforced, subagents are uncapped");
            }
            ceiling
        }
    };
    for tool in ceiling.dropped_tools() {
        eprintln!("[agents] WARNING: tool {tool:?} is not one CLI token: no subagent gets it");
    }
    Ok(ceiling)
}

/// chela#43 P3-a2b-2 (I2-budget): the one wiring site of the paid-API task guard. The client
/// gets it, and the returned `Arc` (the same allocation, `Arc::ptr_eq`) is the one the
/// subagent ceiling carves from, so the parent's paid calls and every child's carve draw on
/// one task balance. The parity test calls this function, not a copy of it.
fn share_paid_budget(
    client: chela_providers::fallback::FallbackApiClient,
    guard: Option<Arc<chela_context::paid_budget::TaskGuard>>,
) -> (
    chela_providers::fallback::FallbackApiClient,
    Option<Arc<chela_context::paid_budget::TaskGuard>>,
) {
    (client.with_paid_budget(guard.clone()), guard)
}

/// chela#43 P3-b1b A1 (I2): a subagent (the kernel's render sets
/// [`chela_kernel::capability::SUBAGENT_ENV`]) takes `--trusted-path` roots only in the canonical
/// form its parent checked just before exec. One that resolves elsewhere now was swapped after
/// that check: refused before any tool runs, with the resolve error's kind when it has one. An
/// early clear message only: safety is [`subagent_confinement`] storing the strings verbatim.
/// Without the marker, typed (relative, symlinked) roots stay valid. (`Path` equality ignores
/// `.` components and a trailing `/`, which cannot redirect a root.)
fn subagent_roots_canonical(subagent: bool, roots: &[String]) -> Result<(), String> {
    for r in roots.iter().filter(|_| subagent) {
        match std::fs::canonicalize(r) {
            Ok(c) if c == std::path::Path::new(r.as_str()) => {}
            Ok(_) => {
                return Err(format!(
                "subagent trusted path is not canonical (moved since the parent checked it): {r:?}"
            ))
            }
            Err(e) => {
                return Err(format!(
                    "subagent trusted path is not canonical: {r:?} does not resolve ({}): {e}",
                    e.kind()
                ))
            }
        }
    }
    Ok(())
}

/// chela#131 v3: the ping-reply mailbox root, derived ONCE at startup. A subagent takes the
/// exact string its parent rendered ([`chela_kernel::capability::PING_REPLY_ROOT_ENV`],
/// checked canonical at admit) and derives nothing; otherwise `<scratch>/task-state/
/// ping-reply` when hermetic, else `<HOME>/.task-state/ping-reply` from the one read of HOME
/// here (the cross-tool `/ping` convention; `CHELA_HOME` is not consulted), made and proved
/// its own real path. Any failure turns the mailbox off: the `Err` is the cause, which the
/// caller prints once as a warning and stores, so every mailbox consumer refuses naming it
/// (chela#131 A1, M6); the session itself still starts.
fn startup_mailbox_root(
    subagent: bool,
    hermetic: bool,
    task_state_root: Option<&std::path::Path>,
) -> Result<std::path::PathBuf, String> {
    use chela_kernel::capability::PING_REPLY_ROOT_ENV;
    use chela_tools::file_ops::{establish_mailbox_root, mailbox_root_from};
    if subagent {
        match std::env::var_os(PING_REPLY_ROOT_ENV).map(std::path::PathBuf::from) {
            Some(root) if root.is_absolute() => Ok(root),
            Some(_) => Err(format!("{PING_REPLY_ROOT_ENV} is not absolute")),
            // chela#131 A1 (M2): the parent's mailbox was off, or its root was gone at spawn.
            None => Err(
                "off in the parent session (its mailbox was off, or its root was missing when \
                 this subagent was spawned)"
                    .to_string(),
            ),
        }
    } else if hermetic {
        task_state_root
            .ok_or_else(|| "no hermetic scratch task-state root".to_string())
            .and_then(|ts| mailbox_root_from(Some(ts), None))
            .and_then(|lexical| establish_mailbox_root(&lexical))
    } else {
        let home = std::env::var_os("HOME");
        mailbox_root_from(None, home.as_deref())
            .and_then(|lexical| establish_mailbox_root(&lexical))
    }
}

/// chela#131 A1 (M6): the one startup warning for a mailbox that is off, naming the cause.
fn mailbox_off_warning(cause: &str) -> String {
    format!(
        "[mailbox] WARNING: the ping-reply mailbox is off ({cause}); agent_send, await_reply, \
         ping_reply and the delegation callback's reply file refuse"
    )
}

/// The file-tool confinement over the default task-state root (first) and `trusted`. Without
/// the marker (`rendered` is `None`): every root resolved once here, unchanged CLI behaviour.
fn startup_confinement(
    default_root: &std::path::Path,
    trusted: &[String],
    rendered: Option<(Option<std::ffi::OsString>, Option<std::ffi::OsString>)>,
) -> Result<chela_tools::file_ops::ConfinementContext, String> {
    match rendered {
        Some((root, ids)) => subagent_confinement(default_root, trusted, root, ids),
        None => {
            let roots = std::iter::once(default_root.to_path_buf())
                .chain(trusted.iter().map(std::path::PathBuf::from));
            chela_tools::file_ops::ConfinementContext::with_trusted(roots.collect())
                .map_err(|e| e.to_string())
        }
    }
}

/// chela#114 P3-b1c (I2-roots): a subagent's roots are exactly the canonical strings its
/// parent verified, stored verbatim (`from_verified`, never resolved again). In order, before
/// any tool or model use: the rendered default root ([`TASK_STATE_ROOT_ENV`]) must be present
/// and equal this process's own default resolved now (`computed`: HOME and CHELA_HOME are
/// pinned to the parent's); each `--trusted-path` must still be canonical; the roots' `dev:ino`
/// must equal the parent's ([`ROOT_IDS_ENV`]). Any miss refuses the start.
///
/// [`TASK_STATE_ROOT_ENV`]: chela_kernel::capability::TASK_STATE_ROOT_ENV
/// [`ROOT_IDS_ENV`]: chela_kernel::capability::ROOT_IDS_ENV
fn subagent_confinement(
    computed: &std::path::Path,
    trusted: &[String],
    rendered: Option<std::ffi::OsString>,
    rendered_ids: Option<std::ffi::OsString>,
) -> Result<chela_tools::file_ops::ConfinementContext, String> {
    use chela_kernel::capability::{root_id, ROOT_IDS_ENV, TASK_STATE_ROOT_ENV};
    let rendered = std::path::PathBuf::from(rendered.ok_or_else(|| {
        format!("subagent started without {TASK_STATE_ROOT_ENV}: launch it through the agent tool")
    })?);
    let own = std::fs::canonicalize(computed).map_err(|e| {
        let kind = e.kind();
        format!("subagent default trusted root {computed:?} does not resolve ({kind}): {e}")
    })?;
    if own != rendered {
        let why = match std::fs::canonicalize(&rendered) {
            Ok(c) if c == rendered => "HOME or CHELA_HOME differ from the parent's".to_owned(),
            Ok(_) => "the root moved or became a symlink since the parent checked it".to_owned(),
            Err(e) => format!("the parent's root does not resolve ({})", e.kind()),
        };
        return Err(format!(
            "subagent default trusted root {computed:?} resolves to {own:?}, not the parent's \
             {rendered:?}: {why}"
        ));
    }
    subagent_roots_canonical(true, trusted)?;
    let roots: Vec<std::path::PathBuf> = std::iter::once(rendered)
        .chain(trusted.iter().map(std::path::PathBuf::from))
        .collect();
    let rendered_ids = rendered_ids.ok_or_else(|| {
        format!("subagent started without {ROOT_IDS_ENV}: launch it through the agent tool")
    })?;
    let rendered_ids = rendered_ids.to_str().ok_or_else(|| {
        format!("{ROOT_IDS_ENV} is not valid UTF-8: cannot match it against the held roots")
    })?;
    // Count first: a short or long list is a missing/extra id, not "replaced since" (chela#132).
    let count = if rendered_ids.is_empty() {
        0
    } else {
        rendered_ids.split(',').count()
    };
    if count != roots.len() {
        return Err(format!(
            "{ROOT_IDS_ENV} names {count} root(s) but the subagent holds {}",
            roots.len()
        ));
    }
    let mut held = rendered_ids.split(',');
    for root in &roots {
        let gone = |e: std::io::Error| format!("subagent trusted root {root:?}: {e}");
        if held.next() != Some(root_id(root).map_err(gone)?.as_str()) {
            return Err(format!(
                "subagent trusted root {root:?} is not the object the parent checked \
                 ({ROOT_IDS_ENV}): it was replaced since"
            ));
        }
    }
    chela_tools::file_ops::ConfinementContext::from_verified(roots).map_err(|e| e.to_string())
}

/// chela#750: a child gets the parent's resolved policy (an auto-detected allow-all passes none).
/// The legacy argv builders below are the parity oracle for `subagent_ceiling` + `render`.
#[cfg(test)]
fn child_policy_args(explicit: Option<PolicyChoice>, resolved: PolicyChoice) -> Vec<String> {
    match (explicit, resolved) {
        (None, PolicyChoice::AllowAll) => Vec::new(),
        _ => vec!["--policy".to_string(), policy_flag(resolved).to_string()],
    }
}

#[cfg(test)]
fn agent_child_args(
    trusted_paths: &[String],
    mut policy_args: Vec<String>,
    profile: Option<&str>,
    auth: Option<AuthChoice>,
    sandbox_preset: Option<SandboxPreset>,
    sandbox_gh: &SandboxGh,
    sandbox_tmux: &SandboxTmux,
) -> Vec<String> {
    let mut args: Vec<String> = trusted_paths
        .iter()
        .flat_map(|p| ["--trusted-path".to_string(), p.clone()])
        .collect();
    if let Some(preset) = sandbox_preset {
        args.extend(["--sandbox".to_string(), preset.as_str().to_string()]);
    }
    args.extend(sandbox_gh.flags());
    args.extend(sandbox_tmux.flags());
    args.append(&mut policy_args);
    if let Some(profile) = profile {
        args.extend(["--profile".to_string(), profile.to_string()]);
    }
    if auth == Some(AuthChoice::Subscription) {
        args.extend(["--auth".to_string(), "subscription".to_string()]);
    }
    args
}

/// chela#1202: the child's argv tail. `--approval-parent-tools` carries the parent's approval set
/// iff the parent is attended (`--approval-channel`) or is itself such a child (nesting), so an
/// unattended parent's argv is byte-identical to before.
#[cfg(test)]
fn child_passthrough(
    mut args: Vec<String>,
    attended: bool,
    approval_tools: &std::collections::BTreeSet<String>,
) -> Vec<String> {
    if attended {
        args.extend([
            "--approval-parent-tools".to_string(),
            approval_tools.iter().cloned().collect::<Vec<_>>().join(","),
        ]);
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
    approval_tiers: Option<std::collections::HashMap<String, chela_policy::ToolTier>>,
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
    // Keep the selected policy: a terminal deny still wins over an Ask.
    if let Some(tiers) = approval_tiers {
        chain = chain.push(chela_policy::TierPolicy::new(
            tiers,
            chela_policy::ToolTier::AutoAllow,
        ));
    }
    chain.push_boxed(selected)
}

fn spawn_approval_tools(
    enabled: &std::collections::BTreeSet<String>,
    chain: &PolicyChain,
) -> std::collections::BTreeSet<String> {
    enabled
        .iter()
        .filter(|tool| {
            !matches!(
                chain.check(tool, &serde_json::Value::Null, None),
                chela_policy::PolicyDecision::Allow
            )
        })
        .cloned()
        .collect()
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

/// chela#1202: a spawned child uses the frozen parent approval set.
fn frozen_approval_tiers(
    parent_tools: &std::collections::BTreeSet<String>,
) -> Option<std::collections::HashMap<String, chela_policy::ToolTier>> {
    (!parent_tools.is_empty()).then(|| {
        parent_tools
            .iter()
            .map(|tool| (tool.clone(), chela_policy::ToolTier::RequireApproval))
            .collect()
    })
}

/// chela#1281 L1: the approval layer source. A spawned child always uses its frozen parent
/// set (never main's default); only a top-level session falls back to main's rule.
fn approval_tiers_for(
    parent_tools: Option<&std::collections::BTreeSet<String>>,
    approval_channel: bool,
    tool_tiers: &std::collections::HashMap<String, chela_policy::ToolTier>,
) -> Option<std::collections::HashMap<String, chela_policy::ToolTier>> {
    match parent_tools {
        Some(parent) => frozen_approval_tiers(parent),
        None => approval_default_for_commands(approval_channel, tool_tiers),
    }
}

/// chela#1202: the one policy stack both the direct path and the agent/ bridge run:
/// PhasePolicyLayer(OverridePolicy?(base chain)). One builder so the two cannot drift.
/// Invariant: phase restrictions wrap overrides, so a phase cannot be overridden.
fn policy_stack(
    base: PolicyChain,
    config_overrides: chela_policy::ConfigOverrides,
    human_override: Option<String>,
) -> Box<dyn PolicyEngine> {
    let with_overrides: Box<dyn PolicyEngine> =
        if !config_overrides.is_empty() || human_override.is_some() {
            Box::new(chela_policy::OverridePolicy::new(
                Box::new(base),
                config_overrides,
                human_override,
            ))
        } else {
            Box::new(base)
        };
    Box::new(PhasePolicyLayer::new(with_overrides))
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
    unattended: Option<&proposals::Unattended>,
) -> chela_tools::PolicyAwareBridge {
    let has_hooks = hook_engine.has_hooks();
    let policy: Box<dyn PolicyEngine> = if has_hooks {
        Box::new(HookPolicyEngine::new(policy, hook_engine.clone()))
    } else {
        policy
    };
    let policy = propose_wrap(unattended, policy);
    let bridge = chela_tools::PolicyAwareBridge::new(executor, policy, Some(policy_context))
        .with_approval_channel(approval_channel);
    if has_hooks {
        bridge.with_hook_engine(hook_engine.clone())
    } else {
        bridge
    }
}

/// chela#999 PR-5: the outermost layer of an `--unattended` session; otherwise `policy`.
fn propose_wrap(
    unattended: Option<&proposals::Unattended>,
    policy: Box<dyn PolicyEngine>,
) -> Box<dyn PolicyEngine> {
    match unattended {
        Some(u) => u.wrap(policy),
        None => policy,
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
            class: None,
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
        class: None,
    })
}

struct RuntimeBundle {
    registry: Option<Registry>,
    runtime: ConversationRuntime<Box<dyn chela_kernel::ApiClient>, ChelaToolExecutor>,
    emitter: StreamEmitter,
    /// Agent identity is baked into the emitter at construction (envelope
    /// injection, chela#280); chela#999 PR-1 reads it for `STOP-<session>`.
    agent_id: String,
    log_prompts: bool,
    context_gauge: Arc<AtomicU8>,
    usage_ledger: UsageLedger,
    model_for_pricing: String,
    text_renderer: Option<Arc<Mutex<TextRenderer>>>,
    /// chela#1011 UX4: the tray / `/bg` view, installed next to the pending-tool handle.
    background_view: chela_transport::text::BackgroundHandle,
    _mcp_runtime_guard: Option<tokio::runtime::Runtime>,
    skill_summaries: Vec<(String, String)>,
    skill_count: usize,
    skills: Vec<chela_transport::SkillEntry>,
    instructions: Vec<chela_transport::InstructionLayer>,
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
    /// chela#999 PR-1: the --proactive hub and the background-agent pool.
    wake_hub: Option<Arc<chela_kernel::wake::WakeHub>>,
    background: Option<Arc<chela_tools::subagent::Background>>,
    /// chela#999 PR-2: the session budget of a `--proactive` run.
    budget: Option<Arc<chela_tools::budget::ProactiveBudget>>,
    /// chela#999 PR-5: `--unattended` — the idle clock and the proposal store.
    unattended: Option<proposals::Unattended>,
    /// chela#43 P6-d d2: the effective ledger watch switch (off when hermetic).
    ledger_watch: chela_kernel::config::LedgerWatchMode,
}

/// chela#999 PR-2: a `--proactive-max-*` count; `0` is valid and means none of that kind.
fn parse_budget_count(flag: &str, text: &str) -> Result<u32, String> {
    text.parse::<u32>()
        .map_err(|_| format!("{flag} must be a non-negative integer"))
}

/// chela#999 PR-2: `--proactive-max-usd` is finite and not negative.
fn parse_budget_usd(text: &str) -> Result<f64, String> {
    text.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .ok_or_else(|| "--proactive-max-usd must be a finite number, 0 or more".to_string())
}

/// chela#999 PR-1/PR-4: `wake_after` and `goal_status` exist only in a --proactive session.
fn proactive_tool_names(proactive: bool) -> Vec<String> {
    if proactive {
        vec![
            chela_tools::wake_after_spec().name,
            chela_tools::goal_status_spec().name,
        ]
    } else {
        Vec::new()
    }
}

/// chela#999 PR-1/PR-4: offer `wake_after` and `goal_status` only when enabled (T-OFF).
fn push_wake_tool(extra_tools: &mut Vec<chela_rpc::McpToolDef>, allowed: &BTreeSet<String>) {
    for spec in [
        chela_tools::wake_after_spec(),
        chela_tools::goal_status_spec(),
    ] {
        if allowed.contains(&spec.name) {
            extra_tools.push(chela_rpc::McpToolDef {
                name: spec.name,
                description: spec.description,
                input_schema: spec.input_schema,
            });
        }
    }
}

/// chela#43 P2-c2b (B10): the child's `msg_send` route, only with the subagent marker, a
/// non-empty parent session id, `msg_send` in `--tools` and the parent's call id (the dedupe
/// namespace, B9). Mail goes to the session DB this process uses, as `sender`, from `cwd`.
fn child_mailbox(
    subagent: bool,
    tools: Option<&[String]>,
    parent_session: Option<String>,
    parent_call: Option<String>,
    (db_path, cwd, sender): (&Path, &str, &str),
) -> Option<chela_tools::msg_send::MailboxSender> {
    let granted = tools.is_some_and(|t| t.iter().any(|t| t == MSG_SEND_TOOL));
    let parent_session_id = parent_session.filter(|s| !s.is_empty() && subagent && granted)?;
    Some(chela_tools::msg_send::MailboxSender::new(
        parent_session_id,
        sender.to_owned(),
        cwd.to_owned(),
        parent_call?,
        db_path.to_path_buf(),
    ))
}

/// chela#129 (B14): whether a `tool_tiers` key names no built-in tool. `msg_send` is a
/// built-in tool registered only for a subagent child, so a parent naming it is not a typo.
fn unknown_tier_tool(tool_name: &str, allowed: &BTreeSet<String>) -> bool {
    !tool_name.starts_with("mcp__") && !allowed.contains(tool_name) && tool_name != MSG_SEND_TOOL
}

/// #122 R2 (B14): the parent's startup warning when it offers `agent` and the shared config
/// does not auto-allow `msg_send`: its children cannot ask for approval, so their mail is
/// refused. The parent says so, since a child's stderr is not shown.
fn msg_send_tier_warning(
    agent_offered: bool,
    tier: Option<chela_policy::ToolTier>,
    default: chela_policy::ToolTier,
) -> Option<&'static str> {
    let refused = tier.unwrap_or(default) != chela_policy::ToolTier::AutoAllow;
    (agent_offered && refused).then_some("[agents] WARNING: tool_tiers does not auto-allow `msg_send`; a subagent cannot ask for approval, so its mail to this session will be refused")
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

/// chela#999 PR-12: with the `agent` tool on, the spawn table goes right before the dynamic
/// boundary (cache-stable), or at the end when there is none, with a notice to print
/// (chela#1191); with it off the sections are returned unchanged.
fn with_spawn_policy(
    mut sections: Vec<String>,
    agent: bool,
) -> (Vec<String>, Option<&'static str>) {
    if !agent {
        return (sections, None);
    }
    let boundary = sections
        .iter()
        .position(|s| s == chela_kernel::SYSTEM_PROMPT_DYNAMIC_BOUNDARY);
    // chela#1373: one placement helper, shared with the `/model` rebuild.
    chela_kernel::place_spawn_policy(&mut sections);
    let notice =
        "[agents] system prompt has no dynamic boundary; the spawn policy is appended at the end";
    (sections, boundary.is_none().then_some(notice))
}

fn subagent_event_sink(
    emitter: StreamEmitter,
    hub: Option<Arc<chela_kernel::wake::WakeHub>>,
    redactor: chela_context::redactor::SecretRedactor,
) -> chela_tools::subagent::NoteSink {
    use chela_tools::subagent::SubagentNote;
    Arc::new(move |note| {
        let required = matches!(&note, SubagentNote::Decision { .. });
        let event = match note {
            SubagentNote::Decision {
                attempt_id,
                source,
                decision,
            } => {
                use chela_tools::spawn_gate::{Chosen, Down};
                Event::SpawnDecision {
                    // Review r1 S3b: the same placeholder a tool_call id gets.
                    attempt_id: wire_id(&redactor, &attempt_id),
                    source: source.into(),
                    reason: decision.reason.into(),
                    chosen: match decision.chosen {
                        Chosen::Subagent => "subagent",
                        Chosen::Fork => "fork",
                    }
                    .into(),
                    downgraded_to: match decision.downgraded_to {
                        Down::None => "none",
                        Down::Subagent => "subagent",
                        Down::Proposal => "proposal",
                        Down::Refused => "refused",
                    }
                    .into(),
                }
            }
            // chela#1059 L10: like every budget line this is emitted lossily; a non-BrokenPipe
            // failure marks delivery failed (exit Internal) and `proactive_state` stays the record.
            SubagentNote::BudgetCharge {
                call_id,
                kind,
                spent,
                max,
            } => Event::BudgetCharge {
                call_id: Some(wire_id(&redactor, &call_id)),
                kind: kind.to_string(),
                spent,
                max,
            },
            SubagentNote::BudgetExhausted { reason } => {
                proactive::on_budget_exhausted(&reason, hub.as_deref())
            }
            SubagentNote::Start {
                call_id,
                subagent_type,
                model,
                child_agent_id,
            } => Event::SubagentStart {
                // Review r1 S3b: correlates with the parent's tool_call id.
                call_id: wire_id(&redactor, &call_id),
                // B65 #1352: model-controlled metadata is redacted before it reaches the wire.
                subagent_type: redactor.redact_for_display(&subagent_type),
                model,
                child_agent_id: redactor.redact_for_display(&child_agent_id),
            },
            SubagentNote::End {
                call_id,
                status,
                duration_secs,
                cost_usd,
                child_log,
            } => Event::SubagentEnd {
                call_id: wire_id(&redactor, &call_id),
                status: status.to_string(),
                duration_secs,
                cost_usd,
                child_log: child_log.map(|log| redactor.redact_for_display(&log)),
            },
        };
        if required {
            emitter.emit_required(&event).map_err(|error| {
                chela_kernel::ToolError::new(format!("spawn decision delivery failed: {error}"))
            })
        } else {
            emitter.emit_lossy(&event);
            Ok(())
        }
    })
}

/// chela#1346: the model-mode guidance sections a session starts with — the
/// planning guidance for a direct-API model and the intent nudge when this
/// session enabled it (plain interactive text, not hermetic). Built through the
/// SAME kernel builder a crossing `/model` switch rebuilds from, so a switched
/// session matches a fresh one on the new model.
fn session_model_guidance(
    is_agent_model: bool,
    intent_nudge_on: bool,
    hermetic: bool,
) -> Vec<String> {
    chela_kernel::model_guidance_sections(
        is_agent_model,
        (intent_nudge_on && !hermetic).then_some(intent_nudge::INTENT_NUDGE),
    )
}

fn build_runtime(options: CommonOptions) -> Result<RuntimeBundle, ExitCode> {
    build_runtime_with_emitter(options, None, None)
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

fn mcp_server_config(
    entry: &chela_kernel::config::McpServerEntry,
    verbose: bool,
) -> chela_rpc::McpServerConfig {
    chela_rpc::McpServerConfig {
        command: entry.command.clone(),
        url: entry.url.clone(),
        auth_token: entry.auth_token.clone(),
        args: entry.args.clone(),
        env: entry.env.clone(),
        cwd: entry.cwd.clone(),
        timeout_secs: entry.timeout_secs,
        verbose,
    }
}

/// chela#651 P1a: map runtime construction failures through the session emitter.
fn build_mcp_runtime(
    life: Option<&lifetime::Lifetime>,
    emitter: &StreamEmitter,
) -> Result<tokio::runtime::Runtime, ExitCode> {
    mcp_runtime_or_fail(life.is_some(), emitter, tokio::runtime::Runtime::new())
}

/// A6.32 M1: a proactive runtime failure is a startup failure and latches nothing; the
/// caller publishes INTERNAL with `last_fatal_error` as its detail.
fn mcp_runtime_or_fail(
    proactive: bool,
    emitter: &StreamEmitter,
    runtime: std::io::Result<tokio::runtime::Runtime>,
) -> Result<tokio::runtime::Runtime, ExitCode> {
    if !proactive {
        return Ok(runtime.expect("tokio runtime for MCP"));
    }
    runtime.map_err(|error| {
        fail(
            emitter,
            ExitCode::Internal,
            "mcp_runtime_failed",
            &error.to_string(),
        )
    })
}

/// The startup warning for a failed secrets load. The loader's message is
/// position-only, so this never carries a config value.
fn secret_config_warning(error: &str) -> String {
    format!("[chela] WARNING: secret config load failed: {error}")
}

/// chela#1378 fix r1 (F1): the text renderer with the registered-secret display redactor
/// installed. Built HERE, in the shared constructor, so interactive, one-shot `-p` text
/// and orchestrator children all redact provider-error text, not only interactive mode.
fn text_renderer_for(
    output_format: OutputFormat,
    life_guard: Option<&lifetime::Lifetime>,
    redactor: &chela_context::redactor::SecretRedactor,
) -> Option<Arc<Mutex<TextRenderer>>> {
    if output_format != OutputFormat::Text {
        return None;
    }
    let mut renderer = TextRenderer::new();
    if let Some(life) = life_guard {
        renderer = renderer.with_strict_delivery(Arc::new(life.clone()));
    }
    let error_secrets = redactor.clone();
    renderer.set_display_redactor(Arc::new(move |text: &str| {
        error_secrets.redact_for_display(text)
    }));
    Some(Arc::new(Mutex::new(renderer)))
}

/// chela#1433 r1 I4: apply `--cwd`, then pin the session root at once, before the
/// rest of the build (config, MCP startup) can run, so the pin is the directory the
/// session was started in. A failed pin is logged (reads then refuse `root_unpinned`);
/// an already-pinned root is kept silently.
fn apply_cwd_and_pin(
    cwd: Option<&str>,
    chdir: impl FnOnce(&str) -> std::io::Result<()>,
    pin: impl FnOnce() -> std::io::Result<bool>,
) -> std::io::Result<()> {
    if let Some(dir) = cwd {
        chdir(dir)?;
    }
    if let Err(error) = pin() {
        elog!("chela: the session root could not be pinned ({error}); read_file will refuse");
    }
    Ok(())
}

fn build_runtime_with_emitter(
    options: CommonOptions,
    emitter: Option<StreamEmitter>,
    lifetime: Option<&lifetime::Lifetime>,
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

    if let Err(error) = apply_cwd_and_pin(
        options.cwd.as_deref(),
        |dir| std::env::set_current_dir(dir),
        chela_tools::install_session_root,
    ) {
        let dir = options.cwd.as_deref().unwrap_or_default();
        return Err(fail(
            &emitter,
            ExitCode::Internal,
            "bad_cwd",
            &format!("--cwd {dir}: {error}"),
        ));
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
        .clone()
        .resolve(config.sandbox_gh())
        .map_err(|error| fail(&emitter, ExitCode::Internal, "sandbox_gh_conflict", error))?;

    // chela#899 3b.3b: resolve the one tmux grant (flag over config). A granted tmux socket
    // is NOT a read-only view: a client that reaches it can run UNCONFINED commands on the
    // host (tmux run-shell/new-window/send-keys) and can reach other servers, including
    // this agent's own (see README). Validate it only when a confining preset is active: a
    // grant is meaningful only for a confined run, and unconfined it is inert (there is no
    // sandbox to bind into, and the model already has host access). Launch re-validates,
    // so a child that moved into the target server refuses too.
    let mut sandbox_tmux = options
        .sandbox_tmux
        .clone()
        .resolve(config.sandbox_tmux())
        .map_err(|error| fail(&emitter, ExitCode::Internal, "sandbox_tmux_invalid", error))?;
    sandbox_tmux
        .validate()
        .map_err(|error| fail(&emitter, ExitCode::Internal, "sandbox_tmux_invalid", error))?;
    let tmux_confined = matches!(
        options.sandbox_preset.or(config.sandbox_preset()),
        Some(SandboxPreset::ReadOnly | SandboxPreset::WorkspaceWrite)
    );
    if let (Some(path), true) = (&sandbox_tmux.socket, tmux_confined) {
        let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("/"));
        let canonical = chela_tools::sandbox::validate_tmux_socket(
            path,
            std::env::var("TMUX").ok().as_deref(),
            &cwd,
        )
        .map_err(|error| fail(&emitter, ExitCode::Internal, "sandbox_tmux", &error))?;
        // Bind exactly what was validated, not the operator's spelling of it.
        sandbox_tmux.socket = Some(canonical);
    }

    // chela#286: compose git safety + budget + tier + selected policy into a chain,
    // then wrap with PhasePolicyLayer for plan/act mode. Built after config load
    // because TierPolicy reads tool_tiers from config.
    // Share the same approval layer between direct and agent/ bridge paths.
    let approval_tiers = approval_tiers_for(
        options.approval_parent_tools.as_ref(),
        options.approval_channel,
        config.tool_tiers(),
    );
    // One builder for the direct path and the agent/ bridge, so `forced` cannot drift apart.
    let base_chain_for = |selected: Box<dyn PolicyEngine>| {
        policy_base_chain(
            options.profile.as_deref(),
            chela_policy::TierPolicy::new(config.tool_tiers().clone(), config.default_tier()),
            selected,
            approval_tiers.clone(),
        )
    };
    let chain = base_chain_for(selected_policy);
    // chela#286 Step 6: OverridePolicy, then PhasePolicyLayer (see `policy_stack`).
    let mut policy_engine = policy_stack(
        chain,
        chela_policy::load_config_overrides(config.home()),
        std::env::var("CHELA_POLICY_OVERRIDE").ok(),
    );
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
    // chela#999 PR-5: outermost, around hooks too; absent without --unattended (AC2).
    let unattended = options
        .unattended_idle_min
        .map(proposals::Unattended::after_idle);
    let policy_engine = propose_wrap(unattended.as_ref(), policy_engine);

    let model = {
        let raw = options.model.clone().unwrap_or_else(|| {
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
    // chela#131 A3: one derivation (`default_task_state_root`), shared with the tests.
    let (task_state_root, warning) =
        chela_tools::file_ops::default_task_state_root(options.hermetic.as_deref());
    if let Some(warning) = warning {
        // chela#132: name the fallback rather than granting a silent $HOME or `/` root.
        eprintln!("{warning}");
    }
    use chela_kernel::capability as cap;
    let rendered = std::env::var_os(cap::SUBAGENT_ENV).map(|_| {
        let var = std::env::var_os;
        (var(cap::TASK_STATE_ROOT_ENV), var(cap::ROOT_IDS_ENV))
    });
    let subagent = rendered.is_some();
    // chela#114 A1: a subagent creates nothing under an unverified root; its parent already
    // created and checked this one, so a missing one is refused by the check below.
    let created = match rendered {
        None => std::fs::create_dir_all(&task_state_root),
        Some(_) => Ok(()),
    };
    if let Err(error) = created {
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
    let confinement = match startup_confinement(&task_state_root, &options.trusted_paths, rendered)
    {
        Ok(ctx) => ctx,
        Err(error) => return Err(fail(&emitter, ExitCode::Internal, "trusted_path", &error)),
    };
    use chela_tools::file_ops::ConfinementContext;
    // chela#131 v3 (mailbox-root-single-source): the ping-reply mailbox root, fixed ONCE here
    // and stored beside the task-state root; every reply-path consumer takes it from there.
    let mailbox = startup_mailbox_root(
        subagent,
        options.hermetic.is_some(),
        confinement.task_state_root(),
    );
    if let Err(cause) = &mailbox {
        eprintln!("{}", mailbox_off_warning(cause));
    }
    let confinement = ConfinementContext {
        paid_budget_dir: config
            .paid_budget_host_home()
            .map(|home| home.join(".chela")),
        mailbox_root: mailbox.as_ref().ok().cloned(),
        mailbox_off: mailbox.as_ref().err().cloned(),
        ..confinement
    };
    // chela#131 v3 (C3): the delegation callback writes its reply file under this stored
    // mailbox root, the one the tools use (or names the same cause). Set once per process,
    // here, from the confinement.
    let stored = confinement
        .mailbox()
        .map(std::path::Path::to_path_buf)
        .map_err(str::to_owned);
    if STORED_MAILBOX_ROOT.set(stored).is_err() {
        eprintln!("[mailbox] WARNING: the callback's mailbox root was already recorded; kept");
    }
    let hermetic = options.hermetic.is_some(); // chela#629: --self-test never looks above its scratch dir
    let scope = instruction_scope(hermetic, options.no_user_instructions);
    let (mut system_prompt, layers) = match chela_kernel::prompt::load_system_prompt_with_layers(
        &cwd,
        today(),
        std::env::consts::OS,
        "",
        &model,
        scope,
        Some(&config),
    ) {
        Ok((prompt, layers)) => {
            match subagent_system_prompt(prompt, options.system_prompt_file.as_deref()) {
                Ok(prompt) => (prompt, layers),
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
    // chela#347 (AC6) + chela#1011 UX5b, one builder since chela#1346: the planning
    // guidance and the intent nudge a session starts with come from
    // `model_guidance_sections`, the same builder a crossing `/model` switch rebuilds
    // from — so a switched session matches a fresh one on the new model.
    system_prompt.extend(session_model_guidance(
        is_agent_model,
        options.intent_nudge,
        hermetic,
    ));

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
    // chela#1373: a `/model` switch rebuilds the spawn policy from this flag.
    let agent_tool_offered = agent_spec.is_some();
    let (sections, notice) = with_spawn_policy(system_prompt, agent_tool_offered);
    system_prompt = sections;
    if let Some(notice) = notice {
        eprintln!("{notice}");
    }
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
    allowed.extend(proactive_tool_names(options.proactive));
    // chela#43 P2-c2b (I5-child-mail): a child launched with its parent's session mails it.
    let mailbox = child_mailbox(
        subagent,
        options.tools.as_deref(),
        std::env::var(chela_kernel::capability::PARENT_SESSION_ENV).ok(),
        parent_call_id(),
        (&store_path, &cwd.to_string_lossy(), &agent_id),
    );
    allowed.extend(mailbox.as_ref().map(|_| MSG_SEND_TOOL.to_string()));
    allowed.retain(|name| !hermetic || name == "bash"); // chela#625: --self-test offers the probe tool only

    for tool_name in config.tool_tiers().keys() {
        if unknown_tier_tool(tool_name, &allowed) {
            eprintln!(
                "[policy] WARNING: tool_tiers lists `{tool_name}` but no built-in tool \
                 with that name exists — the tier will never match. Check for typos."
            );
        }
    }

    let mail_tier = config.tool_tiers().get(MSG_SEND_TOOL).copied();
    if let Some(w) = msg_send_tier_warning(agent_tool_offered, mail_tier, config.default_tier()) {
        eprintln!("{w}");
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
                .map(|(name, entry)| (name.clone(), mcp_server_config(entry, options.verbose)))
                .collect();
        let rt = build_mcp_runtime(lifetime, &emitter)?;
        match rt.block_on(chela_rpc::McpRegistry::from_config_while(
            &mcp_configs,
            || lifetime.is_none_or(lifetime::Lifetime::admit_mcp),
        )) {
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
                    class: None,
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
            eprintln!("{}", secret_config_warning(&e));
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
            class: None,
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
            class: None,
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
    // chela#1202: a child of an attended parent gets a gate that always refuses. With a gate the
    // channel decides on the parent's approval path (`check_with_approval`: no override applies),
    // so the child is never looser than the parent. One Arc: the runtime and the bridge share it.
    debug_assert!(
        !(options.approval_channel && options.approval_parent_tools.is_some()),
        "--approval-channel and --approval-parent-tools are mutually exclusive (parse-time)"
    );
    if options.approval_parent_tools.is_some() {
        approval_channel.install(Box::new(chela_kernel::approval::RefuseGate));
    }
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
            .with_sandbox_tmux(sandbox_tmux.clone())
            .with_confinement(confinement.clone())
            .with_content_store(content_store.clone())
            .with_redactor(secret_redactor.clone())
            .with_mailbox(mailbox.clone())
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
        let bridge_chain = base_chain_for(bridge_selected);
        policy_stack(
            bridge_chain,
            chela_policy::load_config_overrides(config.home()),
            std::env::var("CHELA_POLICY_OVERRIDE").ok(),
        )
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
                unattended.as_ref(),
            )
        },
    );
    _mcp_runtime_guard = mcp_runtime;
    // Capture summaries + file paths before the registry is moved into the executor.
    let skill_summaries = skill_registry.summaries();
    let (skill_count, entries) = skill_registry.listing();
    let skills = entries
        .into_iter()
        .map(|(name, source)| chela_transport::SkillEntry {
            name,
            source: source.as_str().into(),
        })
        .collect();
    // A duplicate can be present without contributing any text of its own.
    let instructions = if layers
        .iter()
        .any(|layer| layer.loaded || layer.read_failed || layer.deduplicated)
    {
        layers
            .into_iter()
            .map(|layer| chela_transport::InstructionLayer {
                kind: layer.kind.as_str().into(),
                loaded: layer.loaded,
                file_count: layer.file_count,
                deduplicated: layer.deduplicated,
            })
            .collect()
    } else {
        Vec::new()
    };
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
    // chela#999 PR-1: hoisted so the wake thread can see finished background agents.
    let background = agent_spec.as_ref().map(|_| {
        let (max, queue) = chela_tools::subagent::background_limits(
            std::env::var_os("CHELA_AGENT_MAX_BACKGROUND").as_deref(),
            std::env::var_os("CHELA_AGENT_BACKGROUND_QUEUE").as_deref(),
        );
        Arc::new(chela_tools::subagent::Background::with_limits(max, queue))
    });
    // chela#999 PR-2: the hub and the session budget exist before the runner, which charges it.
    let wake_hub = options.proactive.then(|| {
        Arc::new(chela_kernel::wake::WakeHub::new(
            chela_kernel::wake::MIN_WAKE_GAP,
        ))
    });
    let budget = options.proactive.then(|| {
        Arc::new(chela_tools::budget::ProactiveBudget::new(
            options.proactive_limits.clone(),
        ))
    });
    // chela#999 PR-1: one hub per --proactive session; armed later by the REPL.
    let executor = match &wake_hub {
        Some(hub) => executor.with_wake(Arc::clone(hub)),
        None => executor,
    };
    // chela#1011 UX4: running background agents and monitors as plain data for the
    // tray and `/bg` (chela-transport needs no chela-tools dependency).
    // `background` is `None` when subagents are disabled: no agents, monitors only.
    let monitor_snapshot = executor.monitor_snapshot();
    let agents_view = background.clone();
    let bg_redactor = secret_redactor.clone();
    let background_view: chela_transport::text::BackgroundHandle = Arc::new(move || {
        let now = std::time::Instant::now();
        let entries = agents_view
            .as_ref()
            .map(|b| b.snapshot())
            .unwrap_or_default()
            .into_iter();
        entries
            .chain(monitor_snapshot.entries())
            .map(|e| bg_view(e, now, &bg_redactor))
            .collect()
    });
    // Add skill tool spec to extra_tools so the provider sends it to the model.
    let mut extra_tools = extra_tools;
    push_wake_tool(&mut extra_tools, &allowed);
    if mailbox.is_some() && allowed.contains(MSG_SEND_TOOL) {
        let spec = chela_tools::msg_send::msg_send_spec();
        extra_tools.push(chela_rpc::McpToolDef {
            name: spec.name,
            description: spec.description,
            input_schema: spec.input_schema,
        });
    }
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
        chela_providers::ProviderKind::OpenAI
        | chela_providers::ProviderKind::GLM
        | chela_providers::ProviderKind::DeepSeek
        | chela_providers::ProviderKind::OpenCode => {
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
                        class: None,
                    });
                }),
        )
    });
    let (api_client, subagent_budget) = share_paid_budget(
        chela_tools::fallback_client::wrap_with_fallback(
            api_client,
            &model_for_pricing,
            &options.fallback_models,
            &config,
            &allowed,
            use_subscription_auth,
            &secret_redactor,
        ),
        paid_budget,
    );
    let api_client: Box<dyn chela_kernel::ApiClient> = Box::new(api_client);

    let cwd_str = cwd.to_string_lossy();
    if lifetime.and_then(lifetime::Lifetime::checkpoint).is_some() {
        return Err(ExitCode::Internal);
    }
    let (mut session_store, resumed_session_store) = select_session_store(
        options.persist,
        options.resume,
        options.continue_session,
        &store_path,
        &model_for_pricing,
        &cwd_str,
        options.proactive,
        &emitter,
    )
    .map_err(|m| fail(&emitter, ExitCode::PolicyBlock, "session-select-failed", &m))?;
    if let Some(store) = session_store.as_ref().filter(|_| resumed_session_store) {
        if let Err(e) = resumed_handoff_head_check(store, std::env::current_dir()) {
            let site = if options.resume {
                "--resume"
            } else {
                "--continue"
            };
            let msg = format!("{site} (session {}): {e} — aborting", store.session_id());
            eprintln!("[chela] ERROR: {msg}");
            return Err(fail(
                &emitter,
                ExitCode::PolicyBlock,
                "head-check-failed",
                &msg,
            ));
        }
    }
    if lifetime.is_some() && session_store.is_none() {
        return Err(fail(
            &emitter,
            ExitCode::Internal,
            "session-store-unavailable",
            "proactive one-shot requires a writable session store",
        ));
    }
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
                    match store.fresh_guard(options.proactive) {
                        Ok(None) => {}
                        Ok(Some(reason)) => {
                            return Err(fail(
                                &emitter,
                                ExitCode::PolicyBlock,
                                "session-select-failed",
                                &format!("session load: {reason}; load error: {error}"),
                            ));
                        }
                        Err(e) => {
                            return Err(fail(
                                &emitter,
                                ExitCode::PolicyBlock,
                                "session-select-failed",
                                &format!("session load: cannot prove that the named session has no goal or proactive budget ({e}; load error: {error}); repair the session database or start without --resume/--continue"),
                            ));
                        }
                    }
                    eprintln!("[chela] WARNING: session load failed: {error} — starting fresh session (old session preserved on disk)");
                    session_store = open_fresh_session_store(
                        &store_path,
                        &model_for_pricing,
                        &cwd_str,
                        &emitter,
                    );
                    (Session::new(), 0)
                }
            }
        } else {
            (Session::new(), 0)
        }
    } else {
        (Session::new(), 0)
    };

    // chela#43 P3-b1b-2 (I2-live): after the last store re-open, so a child mails the FINAL session.
    let executor = match &background {
        Some(background) => {
            if session_store.is_none() {
                eprintln!("[agents] note: this session has no session store (--no-persist or it could not open), so sub-agents get no mailbox to send to");
            }
            // chela#1202: computed once; the spawn gate and the child's argv carry the same set.
            let approval_tools = spawn_approval_tools(
                &allowed,
                &base_chain_for(match policy_choice {
                    PolicyChoice::AllowAll => Box::new(AllowAllPolicy),
                    PolicyChoice::Headless => Box::new(HeadlessPolicy),
                }),
            );
            let ceiling = subagent_ceiling(
                &options,
                &config,
                &allowed,
                policy_choice,
                &confinement,
                &sandbox_gh,
                &sandbox_tmux,
                approval_tools,
                session_store.as_ref(),
                subagent_budget.as_ref(),
            );
            // Probe once: a field that cannot be granted refuses every spawn, so the agent tool
            // is not wired at all (its calls answer "not available") and the reason is printed.
            // chela#149 A2: a task budget refusal is per spawn (a later task resets the cap), so
            // it is reported with its own remedy and never disables the agent tool.
            let probed = ceiling.and_then(|c| {
                use chela_kernel::capability::CeilingViolation as V;
                match c.admit(&chela_kernel::capability::Request::default()) {
                    Ok(_) => Ok(c),
                    Err(v @ (V::BudgetExhausted | V::Budget(_))) => {
                        eprintln!("[agents] note: {v} at startup (raise task_budget_usd or end the task); the agent tool stays available");
                        Ok(c)
                    }
                    Err(v) => Err(v.to_string()),
                }
            });
            match probed.map(|c| (c, std::env::current_exe())) {
                Err(why) => {
                    // chela#132: a shape error is an internal invariant, not a config hint.
                    let hint = if why.starts_with("confinement holds ") {
                        "(internal invariant: the ceiling was built from a mismatched root list)"
                    } else {
                        "(fix the trusted paths, profile or sandbox and restart chela)"
                    };
                    eprintln!("[agents] WARNING: agent tool unavailable, every spawn would be refused: {why} {hint}");
                    executor
                }
                Ok((ceiling, Ok(chela_bin))) => {
                    executor.with_subagents(chela_tools::subagent::SubagentContext {
                        chela_bin,
                        parent_model: model_for_pricing.clone(),
                        parent_agent_id: agent_id.clone(),
                        ceiling,
                        registry: agent_registry,
                        stall: chela_tools::subagent::STALL,
                        caller_timeout_floor: chela_tools::subagent::caller_timeout_floor(
                            std::env::var_os("CHELA_AGENT_MIN_TIMEOUT_SECS").as_deref(),
                        ),
                        logs_dir: None,
                        cancel: None,
                        on_note: Some(subagent_event_sink(
                            emitter.clone(),
                            wake_hub.clone(),
                            secret_redactor.clone(),
                        )),
                        attendance: unattended
                            .as_ref()
                            .map(proposals::Unattended::spawn_attendance),
                        background: Arc::clone(background),
                        budget: budget.clone(),
                    })
                }
                Ok((_, Err(error))) => {
                    eprintln!("[agents] agent tool unavailable: cannot resolve own path: {error}");
                    executor
                }
            }
        }
        None => executor,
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
    // chela#43 P6-b: shadow mode hands the ledger digest to compaction hooks; hermetic runs
    // read no ledger.
    .with_ledger_digest(effective_ledger_digest(
        config.ledger_digest(),
        hermetic,
        &mut std::io::stderr(),
    ))
    .with_max_iterations(config.loop_config().max_iterations)
    .with_max_retries(config.loop_config().max_retries)
    .with_verify_config(config.verify_config().clone())
    // chela#1346: keep the nudge text the session may add so a crossing `/model`
    // switch can rebuild the model-mode guidance sections exactly.
    .with_intent_nudge((options.intent_nudge && !hermetic).then_some(intent_nudge::INTENT_NUDGE))
    // chela#1373: a `/model` switch needs to know whether the spawn policy
    // belongs in the prompt, so a direct model gets it back after an agent
    // model dropped it.
    .with_agent_tool_offered(agent_tool_offered)
    .with_model_table(model_table.clone());

    // chela#43 P6-d d2: the ledger watch switch this run may use (hermetic forces it off).
    let ledger_watch_mode =
        effective_ledger_watch(config.ledger_watch(), hermetic, &mut std::io::stderr());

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
                .map(|(name, entry)| (name.clone(), mcp_server_config(entry, options.verbose)))
                .collect();
        if !memory_mcp_configs.is_empty() {
            let memory_rt = if lifetime.is_some() {
                build_mcp_runtime(lifetime, &emitter)?
            } else {
                tokio::runtime::Runtime::new().expect("tokio runtime for memory MCP")
            };
            match memory_rt.block_on(chela_rpc::McpRegistry::from_config_while(
                &memory_mcp_configs,
                || lifetime.is_none_or(lifetime::Lifetime::admit_mcp),
            )) {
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
                        class: None,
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
    // chela#999 PR-3: bind the budget to the store actually used, before any charge.
    bind_proactive_budget(
        budget.as_deref().filter(|_| options.proactive),
        session_store.as_ref(),
        options.persist,
        options.proactive_raise_limits,
        &emitter,
    );
    if let Some(u) = &unattended {
        u.attach(session_store.as_ref());
    }
    if let Some(store) = session_store.take() {
        runtime = runtime.with_session_store(store);
    }
    refuse_unloaded_goal(&emitter, runtime.goal_load_error())?;
    let context_gauge = Arc::new(AtomicU8::new(0));
    let usage_ledger = UsageLedger::with_table(model_table, budget.clone());

    // Observer wiring: text mode uses TextObserver (renders to stdout),
    // stream-json mode uses StreamObserver (emits NDJSON to stdout).
    let text_renderer = text_renderer_for(options.output_format, lifetime, &secret_redactor);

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
        background_view,
        _mcp_runtime_guard,
        skill_summaries,
        skill_count,
        skills,
        instructions,
        skill_files,
        is_agent_model,
        mcp_server_count,
        config: config.clone(),
        allowed_tools: allowed.clone(),
        use_subscription_auth,
        secret_redactor,
        wake_hub,
        background,
        budget,
        unattended,
        ledger_watch: ledger_watch_mode,
    })
}

/// chela#1079: the start-up call site of the ledger attach, so tests run the real wiring.
fn bind_proactive_budget(
    budget: Option<&chela_tools::budget::ProactiveBudget>,
    store: Option<&chela_context::store::SessionStore>,
    persist: bool,
    raise: bool,
    emitter: &chela_transport::StreamEmitter,
) {
    let Some(budget) = budget else { return };
    let ledger = store.map(|s| s.proactive_ledger().map_err(|e| e.to_string()));
    match attach_proactive_ledger(budget, ledger, persist, raise) {
        Some(restore) => log_proactive_restore(&restore, Some(budget), emitter),
        None => elog!("[proactive] budget is not persisted (persistence is off)"),
    }
}

/// chela#999 PR-3 (LEDGER-OR-CLOSED): bind the budget to the store actually used. With
/// persistence on, no store is a failure and closes the budget; with it off, memory-only.
fn attach_proactive_ledger(
    budget: &chela_tools::budget::ProactiveBudget,
    ledger: Option<Result<chela_context::store::ProactiveLedger, String>>,
    persist: bool,
    raise: bool,
) -> Option<chela_tools::budget::Restore> {
    let closed = |problem: String| {
        budget.close(&problem);
        Some(chela_tools::budget::Restore {
            problem: Some(problem),
            ..chela_tools::budget::Restore::default()
        })
    };
    match ledger {
        Some(Ok(ledger)) => Some(budget.attach_ledger(ledger, raise)),
        Some(Err(error)) => closed(format!("proactive state unavailable: {error}")),
        None if persist => {
            closed("proactive state unavailable: session store could not be opened".to_string())
        }
        None => None,
    }
}

/// chela#999 PR-3: tell the operator what the restore did.
fn log_proactive_restore(
    restore: &chela_tools::budget::Restore,
    budget: Option<&chela_tools::budget::ProactiveBudget>,
    emitter: &chela_transport::StreamEmitter,
) {
    if let Some(problem) = &restore.problem {
        elog!("[proactive] {problem}: no new wakes or agents this session; check the session database (chela --sessions), or, if this was a resume, start a new session without --resume/--continue");
        // Marks the budget notified, so the first later refusal does not emit a second one. The
        // event carries the full problem (the close reason is its short form), scrubbed, one line.
        if budget
            .and_then(chela_tools::budget::ProactiveBudget::note_exhausted)
            .is_some()
        {
            let reason = chela_transport::scrub::scrub_one_line(problem);
            emitter.emit_lossy(&chela_transport::Event::BudgetExhausted { reason });
        }
    }
    for (name, stored) in &restore.clamped {
        elog!("[proactive] {name} kept at stored {stored} (use --proactive-raise-limits to raise)");
    }
    if let Some((from, to)) = &restore.raised {
        elog!("[proactive] limits raised: {from:?} -> {to:?}");
        emitter.emit_lossy(&chela_transport::Event::BudgetRaised {
            from: from.into(),
            to: to.into(),
        });
    }
    if let Some(reason) = &restore.kept_closed {
        elog!("[proactive] stayed closed: {reason} (a raise lifts only a reached limit)");
    }
    if restore.resumed {
        if let Some(budget) = budget {
            elog!("[proactive] budget restored: {}", budget.status());
        }
    }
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
    // A bare filename has an empty parent: that is the current directory.
    let parent = if parent.as_os_str().is_empty() {
        std::path::Path::new(".")
    } else {
        parent
    };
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

/// chela#1074 M4: write the error `WorkerResult` of a run that stopped (the summary is capped by
/// `new_capped`); `Some` with the exit code to return when the write failed.
#[allow(clippy::too_many_arguments)]
fn error_result(
    rp: &ValidatedResult,
    exit_reason: &str,
    code: ExitCode,
    summary: String,
    session_id: Option<String>,
    ctx_pct: u8,
    cost: chela_context::worker_result::CostSummary,
    start: std::time::Instant,
    prompt: &str,
) -> Option<ExitCode> {
    use chela_context::worker_result::{NewResult, WorkerResult};
    let r = WorkerResult::new_capped(NewResult {
        status: chela_context::WorkerStatus::Error,
        exit_reason,
        exit_code: code.code(),
        summary,
        session_id,
        pending: vec![],
        ctx_pct,
        cost,
        duration_secs: start.elapsed().as_secs_f64(),
        prompt,
        cwd: &current_cwd_string(),
    });
    write_result_or_fail(&r, rp)
}

fn terminal_for_exit(code: ExitCode) -> Terminal {
    match code {
        ExitCode::Clean => Terminal::DONE,
        ExitCode::TaskFailed => Terminal::TASK_FAILED,
        ExitCode::PolicyBlock => Terminal::USAGE,
        ExitCode::Budget => Terminal::BUDGET,
        ExitCode::Stopped => Terminal::STOP,
        ExitCode::MaxWall => Terminal::WALL,
        _ => Terminal::fatal(code, 9).unwrap_or(Terminal::INTERNAL),
    }
}

fn published_exit(reply: Reply) -> ExitCode {
    let terminal = match reply {
        Reply::Committed { code, .. } | Reply::Final(code) | Reply::Forced(code) => code,
        _ => unreachable!("only the one-shot owner finalizes"),
    };
    match terminal.code() {
        0 => ExitCode::Clean,
        1 => ExitCode::TaskFailed,
        2 => ExitCode::PolicyBlock,
        3 => ExitCode::ProviderAuth,
        4 => ExitCode::ContextExhausted,
        5 => ExitCode::Migrated,
        6 => ExitCode::Budget,
        7 => ExitCode::Blocked,
        8 => ExitCode::Stopped,
        9 => ExitCode::MaxWall,
        _ => ExitCode::Internal,
    }
}

fn strict_one_shot_emitter(format: OutputFormat, life: &lifetime::Lifetime) -> StreamEmitter {
    let emitter = build_emitter(format).emitter;
    // Built here directly as stdout or log-only, never as a spool or held emitter.
    match emitter.clone().with_strict_delivery(Arc::new(life.clone())) {
        Ok(strict) => strict,
        Err(error) => {
            life.latch(Terminal::DELIVERY_FAILED);
            stderr_line("strict delivery", &error.to_string());
            emitter
        }
    }
}

fn finish_one_shot(
    life: &lifetime::Lifetime,
    emitter: &StreamEmitter,
    candidate: Terminal,
    format: OutputFormat,
    detail: Option<&str>,
    teardown: impl FnOnce(),
) -> ExitCode {
    published_exit(life.finish(
        emitter,
        candidate,
        (
            None,
            Event::ProcessEnd {
                tasks_completed: 0,
                total_cost_usd: None,
                duration_secs: 0.0,
                exit_code: 0,
                reason: None,
                usage: None,
            },
            detail,
        ),
        format == OutputFormat::Text,
        |_| {
            teardown();
            Ok(())
        },
        diagnose_one_shot,
    ))
}

fn diagnose_one_shot(kind: &str, error: &std::io::Error) {
    stderr_line(kind, &error.to_string());
}

/// P-FINALIZE-NO-PANIC (A6.32): `eprintln!` panics when stderr is broken, so every
/// proactive diagnostic writes through here and ignores the result.
fn stderr_line(kind: &str, detail: &str) {
    let _ = writeln!(std::io::stderr(), "{}", stderr_error_line(kind, detail));
}

/// P-ONE-SHOT-PANIC-BOUNDARY (A6.33, A6.34): `main`'s boundary covers this whole call.
/// The emitter is built into `recovery` (`build_emitter` can panic on its stderr warning);
/// once built, a later panic finishes through that same emitter.
fn run_one_shot_bounded(options: OneShotOptions, recovery: &Recovery) -> ExitCode {
    let Some((life, _)) = recovery.armed.get() else {
        return run_one_shot_with_lifetime(options, None, None);
    };
    let format = options.output_format;
    let emitter = recovery
        .emitter
        .get_or_init(|| strict_one_shot_emitter(format, life));
    run_one_shot_with_lifetime(options, Some(life), Some(emitter.clone()))
}

/// A6.33: the emitter for a panic while the strict one was being built. It reads no
/// event-log config, so the terminal goes to stdout (stream-json) or nowhere but stderr.
fn fallback_one_shot_emitter(format: OutputFormat) -> StreamEmitter {
    let (agent_id, _) = chela_kernel::agent_config();
    match format {
        OutputFormat::Text => StreamEmitter::log_only(None, &agent_id),
        OutputFormat::StreamJson => StreamEmitter::stdout(&agent_id),
    }
}

/// chela#43 P6-b: the ledger digest mode a run uses. A hermetic run reads no ledger, so it
/// forces `off` (saying so on `err` when the configuration asked for more).
fn effective_ledger_digest(
    configured: chela_kernel::config::LedgerDigestMode,
    hermetic: bool,
    err: &mut dyn std::io::Write,
) -> chela_kernel::config::LedgerDigestMode {
    use chela_kernel::config::LedgerDigestMode::Off;
    if hermetic && configured != Off {
        let _ = writeln!(err, "[chela] note: hermetic mode forces ledger_digest off");
    }
    if hermetic {
        Off
    } else {
        configured
    }
}

/// chela#43 P6-d d2: the ledger watch switch a run uses. A hermetic run reads no ledger, so it
/// forces `off` (saying so on `err` when the configuration asked for more).
fn effective_ledger_watch(
    configured: chela_kernel::config::LedgerWatchMode,
    hermetic: bool,
    err: &mut dyn std::io::Write,
) -> chela_kernel::config::LedgerWatchMode {
    use chela_kernel::config::LedgerWatchMode::Off;
    if hermetic && configured != Off {
        let _ = writeln!(err, "[chela] note: hermetic mode forces ledger_watch off");
    }
    if hermetic {
        Off
    } else {
        configured
    }
}

/// chela#43 P6-d d2: the ledger watch thread exists only with `ledger_watch = on`; the
/// caller's armed `--proactive` branch (and its store/cwd match) decides the rest.
fn ledger_watch_active(mode: chela_kernel::config::LedgerWatchMode) -> bool {
    mode == chela_kernel::config::LedgerWatchMode::On
}

/// chela#1192 K6: `--self-test` (hermetic) wins over `--no-user-instructions`.
fn instruction_scope(hermetic: bool, no_user: bool) -> chela_kernel::InstructionScope {
    use chela_kernel::InstructionScope;
    match (hermetic, no_user) {
        (true, _) => InstructionScope::Hermetic,
        (false, true) => InstructionScope::Project,
        (false, false) => InstructionScope::Full,
    }
}

/// chela#1202: the one-shot → common options conversion, its own function so a test can pin that
/// every field (the parent's approval set included) survives it.
fn one_shot_common(
    options: OneShotOptions,
    output_format: OutputFormat,
    has_result_path: bool,
    has_lifetime: bool,
) -> CommonOptions {
    CommonOptions {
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
        sandbox_tmux: options.sandbox_tmux,
        fallback_models: options.fallback_models,
        resume: false,
        continue_session: false,
        sessions: false,
        persist: has_result_path || has_lifetime,
        profile: options.profile,
        mcp_allowlist: options.mcp_allowlist,
        recall_server: options.recall_server,
        tools: options.tools,
        system_prompt_file: options.system_prompt_file,
        hermetic: None,
        no_user_instructions: options.no_user_instructions,
        input_format: None,
        session_dir: None,
        detach: false,
        approval_channel: false,
        intent_nudge: false,
        approval_parent_tools: options.approval_parent_tools,
        proactive: has_lifetime,
        proactive_limits: chela_tools::budget::Limits::default(),
        proactive_raise_limits: false,
        unattended_idle_min: None,
        include_partial_messages: false,
    }
}

fn run_one_shot_with_lifetime(
    options: OneShotOptions,
    lifetime: Option<&lifetime::Lifetime>,
    lifetime_emitter: Option<StreamEmitter>,
) -> ExitCode {
    if let (Some(life), Some(emitter)) = (lifetime, &lifetime_emitter) {
        if let Some(end) = life.checkpoint() {
            return finish_one_shot(life, emitter, end, options.output_format, None, || ());
        }
    }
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

    let common = one_shot_common(
        options,
        output_format,
        validated_result_path.is_some(),
        lifetime.is_some(),
    );
    let bundle = match build_runtime_with_emitter(common, lifetime_emitter.clone(), lifetime) {
        Ok(b) => b,
        Err(code) => {
            if let (Some(life), Some(emitter)) = (lifetime, &lifetime_emitter) {
                let terminal = terminal_for_exit(code);
                if terminal != Terminal::DONE && terminal != Terminal::TASK_FAILED {
                    life.latch(terminal);
                }
                let detail = chela_transport::last_fatal_error();
                if output_format == OutputFormat::Text {
                    if let Some(detail) = &detail {
                        stderr_line("startup", detail);
                    }
                }
                let detail = detail.as_deref();
                return finish_one_shot(life, emitter, terminal, output_format, detail, || ());
            }
            // chela#626: a text-mode startup failure names its cause on stderr — first, so a
            // failed result write below cannot skip it.
            let code = chela_transport::startup_failed(code, output_format == OutputFormat::Text);
            if let Some(ref rp) = validated_result_path {
                let summary =
                    chela_transport::last_fatal_error().unwrap_or_else(|| "startup stopped".into());
                let zero = chela_context::worker_result::CostSummary::ZERO;
                let start = process_start_for_result;
                if let Some(c) = error_result(
                    rp,
                    "startup",
                    code,
                    summary,
                    None,
                    0,
                    zero,
                    start,
                    &prompt_for_result,
                ) {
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
        // chela#1011 UX4: one-shot mode has no `/bg` and no pinned block to tray.
        background_view: _,
        _mcp_runtime_guard,
        skill_summaries: _,
        skill_count,
        skills,
        instructions,
        skill_files: _,
        is_agent_model: _,
        mcp_server_count,
        // chela#518: one-shot mode has no REPL — runtime switching inputs unused.
        config: _,
        allowed_tools: _,
        use_subscription_auth: _,
        // chela#825/#1378 fix r1: one-shot mode never switches models, but the redactor
        // is now used to redact provider-error text in the emitted error events.
        secret_redactor,
        // chela#999 PR-1: --proactive is plain --interactive only.
        wake_hub: _,
        background: _,
        budget: _,
        unattended: _,
        ledger_watch: _,
    } = bundle;
    if let Some(life) = lifetime {
        if let Some(end) = life.checkpoint() {
            return finish_one_shot(life, &emitter, end, output_format, None, move || {
                drop(runtime);
                drop(text_renderer);
                drop(_mcp_runtime_guard);
            });
        }
        chela_kernel::interrupt::install_session_token(&life.token);
        runtime.with_interrupt_token(life.token.clone());
        runtime.enable_goal_check();
    }

    // chela#412: seed from a prior session when --continue <id> is given.
    // Uses load_for_continue directly (not seed_from_prior) because
    // build_runtime already created a session row — seed_from_prior would
    // create a second, orphaned one.
    let mut chain_depth: u32 = 0;
    // chela#1074 M4: every refusal on the `--continue <id> --result` path below writes the result file.
    // Its `session_id` is null: the refused run did no work, and naming its empty session would
    // invite a `--continue` that starts fresh without the goal the refusal protected.
    let refuse = |code: ExitCode, error_code: &str, msg: &str| -> ExitCode {
        let code = fail(&emitter, code, error_code, msg);
        let (zero, start) = (
            chela_context::worker_result::CostSummary::ZERO,
            process_start_for_result,
        );
        validated_result_path
            .as_ref()
            .and_then(|rp| {
                let m = msg.to_string();
                error_result(
                    rp,
                    error_code,
                    code,
                    m,
                    None,
                    0,
                    zero,
                    start,
                    &prompt_for_result,
                )
            })
            .unwrap_or(code)
    };
    if let Some(ref prior_id) = continue_session_id {
        if let Some(store) = runtime.session_store() {
            match store.load_for_continue(prior_id) {
                Ok(ctx) => {
                    if let Some(e) = &ctx.goal_error {
                        let msg = format!(
                            "--continue {prior_id}: the parent session goal could not be read: {e} — aborting"
                        );
                        return refuse(ExitCode::PolicyBlock, "goal-load-failed", &msg);
                    }
                    // HEAD check (AC-J): verify worktree matches the handoff SHA.
                    // chela#1214: no git spawn where the OS cannot supervise it; the check is
                    // refused, not skipped. chela#1223: an unreadable head (or cwd) is refused too.
                    if let Some(ref expected_sha) = ctx.handoff_commit_sha {
                        if let Err(e) = handoff_head_check(expected_sha, std::env::current_dir()) {
                            let msg = format!("--continue {prior_id}: {e} — aborting");
                            eprintln!("[chela] ERROR: {msg}");
                            return refuse(ExitCode::PolicyBlock, "head-check-failed", &msg);
                        }
                    }

                    let migrate_config = chela_orchestrate::migrate::MigrateConfig::default();
                    let new_depth = ctx.chain_depth + 1;
                    if new_depth >= migrate_config.max_chain_depth {
                        if let Err(m) = chain_depth_fresh_allowed(ctx.goal.is_some()) {
                            return refuse(ExitCode::PolicyBlock, "session-select-failed", &m);
                        }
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
                        // chela#888 P3a: the child session inherits the parent's durable goal.
                        if let Some(goal) = ctx.goal {
                            let by = ctx.goal_set_by.as_deref().unwrap_or_default();
                            if let Err(e) = runtime.adopt_goal(&goal, by) {
                                let msg = format!(
                                    "--continue {prior_id}: goal not carried over: {e} — aborting"
                                );
                                return refuse(ExitCode::PolicyBlock, "goal-load-failed", &msg);
                            }
                        }
                        eprintln!(
                            "[chela] continued from session {prior_id} (chain depth {chain_depth})"
                        );
                    }
                }
                Err(e) => {
                    let proof = missing_session_proof(&e);
                    if let Err(m) = fresh_allowed("--continue <id>", proof) {
                        return refuse(ExitCode::PolicyBlock, "session-select-failed", &m);
                    }
                    eprintln!(
                        "[chela] WARNING: could not load session {prior_id}: {e} — running fresh"
                    );
                }
            }
        } else if let Err(m) = fresh_allowed("--continue <id>", Err("no session store".into())) {
            return refuse(ExitCode::PolicyBlock, "session-select-failed", &m);
        }
    }

    let goal_baseline = lifetime.map(|_| {
        let cwd = std::env::current_dir()
            .map_err(|error| stderr_line("goal", &format!("goal base cwd unknown: {error}")))
            .ok();
        let head = proactive::head_for_goal(cwd.as_deref());
        runtime.set_one_shot_goal_base(head.clone());
        (
            head,
            runtime.goal_state() == Some(&chela_kernel::wake::GoalState::Done),
            cwd,
        )
    });
    if let Some(life) = lifetime {
        if let Some(end) = life.checkpoint() {
            return finish_one_shot(life, &emitter, end, output_format, None, move || {
                drop(runtime);
                drop(text_renderer);
                drop(_mcp_runtime_guard);
            });
        }
    }

    let process_start = std::time::Instant::now();
    // Process-level lifecycle: once per chela process (chela#280).
    emitter.emit_lossy(&Event::ProcessStart {
        provider: Some(chela_providers::provider_name_for_model(&model_for_pricing).into()),
        model: model_for_pricing.clone(),
        cwd: std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
        version: chela_policy::BUILD_VERSION.to_string(),
        interactive: false,
        skill_count,
        skills,
        instructions,
        mcp_server_count,
        parent_call_id: parent_call_id(),
        input_events: false,
    });
    // Task-level lifecycle: once per user prompt. In one-shot mode the task
    // and the process overlap — both pairs are emitted (chela#280).
    let task_start = std::time::Instant::now();
    let (task_prompt, task_prompt_truncated) = truncate_prompt(&prompt_for_result, log_prompts);
    emitter.emit_lossy(&Event::TaskStart {
        task_number: 1,
        prompt: task_prompt,
        prompt_truncated: task_prompt_truncated,
        model: Some(model_for_pricing.clone()),
        wake_source: None,
    });

    // chela#282: a panicking run_turn must still close both lifecycle
    // levels before the panic continues out of the process.
    let panic_cb = make_panic_delegation_callback(&runtime);
    let outcome = if let Some(life) = lifetime {
        let turn_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // chela#366: the heartbeat guard lives INSIDE the closure so its Drop
            // joins the heartbeat thread before the panic path emits the close
            // events — the same no-heartbeat-after-turn_end guarantee the normal
            // path has. Outside the closure the guard would only drop during the
            // unwind, leaving a window where a heartbeat lands after process_end.
            // Text mode: no heartbeat (TextRenderer has its own spinner).
            let _heartbeat = text_renderer
                .is_none()
                .then(|| emitter.start_heartbeat(context_gauge.clone()));
            runtime.run_turn(prompt_for_result.clone())
        }));
        let (code, detail, completed) = match turn_result {
            Ok(outcome) => {
                let code = match &outcome {
                    Ok(summary) => exit_code_for_completed_turn(summary.ended),
                    Err(error) => exit_outcome_for_turn_error(error).0,
                };
                let terminal = terminal_for_exit(code);
                if !matches!(terminal, Terminal::DONE | Terminal::TASK_FAILED) {
                    life.latch(terminal);
                }
                let _ = life.checkpoint();
                send_pending_delegation_callback(&mut runtime, &outcome);
                let (usage, cost_usd) = usage_ledger.end_turn();
                match outcome {
                    Ok(summary) => {
                        let reason = stop_reason_for(&summary);
                        if let Some(renderer) = &text_renderer {
                            lock_renderer(renderer).render_turn_end(
                                reason,
                                cost_usd,
                                usage.as_ref(),
                                summary.context_exhausted,
                                summary.iterations,
                            );
                        }
                        emitter.emit_lossy(&Event::TurnEnd {
                            stop_reason: reason.into(),
                            cost_usd,
                            context_exhausted: summary.context_exhausted,
                            usage,
                        });
                        (
                            terminal,
                            None,
                            code == ExitCode::Clean && summary.ended != TurnEnd::Interrupted,
                        )
                    }
                    Err(error) => {
                        let detail = error.to_string();
                        fail_aware(
                            &emitter,
                            text_renderer.as_ref(),
                            output_format,
                            code,
                            exit_outcome_for_turn_error(&error).1,
                            &detail,
                            (usage, cost_usd),
                            Some(turn_error_class(&error)),
                            &secret_redactor,
                        );
                        (terminal, Some(detail), false)
                    }
                }
            }
            Err(payload) => {
                life.latch(Terminal::DELIVERY_FAILED);
                // A6.32 M3: the payload is the detail; finish sanitizes it.
                let text = lifetime::panic_text(&*payload);
                let detail = format!("panic during task turn: {text}");
                emitter.fail_closed_lost_event();
                let (usage, cost_usd) = usage_ledger.end_turn();
                emitter.emit_lossy(&Event::TurnEnd {
                    stop_reason: "panic".into(),
                    cost_usd,
                    context_exhausted: false,
                    usage,
                });
                if let Some(callback) = panic_cb {
                    if let Err(payload) =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(callback))
                    {
                        let text = lifetime::panic_text(&*payload);
                        stderr_line("delegation-callback", &format!("panicked: {text}"));
                    }
                }
                (Terminal::DELIVERY_FAILED, Some(detail), false)
            }
        };
        let (code, detail) = if life.checkpoint().is_none() && completed {
            let goal = runtime
                .session_store()
                .map(|store| store.load_goal())
                .transpose();
            match goal {
                Err(error) => {
                    // A6.33: a goal-store read error is internal, not a delivery failure.
                    life.latch(Terminal::INTERNAL);
                    let detail = format!("goal-probe-failed: {error}");
                    stderr_line("goal", &detail);
                    (Terminal::INTERNAL, Some(detail))
                }
                Ok(_) => {
                    if let Some((head, was_done, cwd)) = goal_baseline {
                        if let Some(event) = proactive::after_turn(
                            &mut runtime,
                            head.as_deref(),
                            was_done,
                            false,
                            cwd.as_deref(),
                        ) {
                            emitter.emit_lossy(&event);
                        }
                    }
                    (code, detail)
                }
            }
        } else {
            (code, detail)
        };
        let (usage, cost_usd) = usage_ledger.end_task();
        let task = Event::TaskEnd {
            task_number: 1,
            turns: u32::from(completed),
            cost_usd,
            duration_secs: task_start.elapsed().as_secs_f64(),
            exit_reason: None,
            usage,
        };
        let (usage, total_cost_usd) = usage_ledger.process();
        let end = Event::ProcessEnd {
            tasks_completed: u32::from(completed),
            total_cost_usd,
            duration_secs: process_start.elapsed().as_secs_f64(),
            exit_code: 0,
            reason: None,
            usage,
        };
        return published_exit(life.finish(
            &emitter,
            code,
            (Some(task), end, detail.as_deref()),
            output_format == OutputFormat::Text,
            |_| {
                drop(runtime);
                drop(text_renderer);
                drop(_mcp_runtime_guard);
                Ok(())
            },
            diagnose_one_shot,
        ));
    } else {
        run_turn_catching_panic(
            &emitter,
            1,
            0,
            &usage_ledger,
            &task_start,
            &process_start,
            panic_cb,
            || {
                let _heartbeat = text_renderer
                    .is_none()
                    .then(|| emitter.start_heartbeat(context_gauge.clone()));
                runtime.run_turn(prompt_for_result.clone())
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
                Some(turn_error_class(&error)),
                &secret_redactor,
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
                use chela_context::worker_result::{truncate_at_char_boundary, SUMMARY_MAX};
                let es = error.to_string();
                let (t, _) = truncate_at_char_boundary(&es, SUMMARY_MAX);
                if let Some(c) = error_result(
                    rp,
                    error_code,
                    returned,
                    t.to_string(),
                    runtime.session_store_id().map(str::to_string),
                    context_gauge.load(std::sync::atomic::Ordering::Relaxed),
                    worker_cost,
                    process_start_for_result,
                    &prompt_for_result,
                ) {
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
            class: None,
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
            class: None,
        });
    }
    let turn_running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    // chela#542: cheap one-shot subprocess probe before the REPL — a stale
    // in-memory binary after a deploy is the #542 confusion source.
    warn_on_binary_version_mismatch();
    // chela#1086: set only for a plain-line text session (it never is for stream-json).
    let intent_nudge_on = options.intent_nudge;
    if intent_nudge_on {
        let env = std::env::var_os("CHELA_INTENT_NUDGE");
        if let intent_nudge::Nudge::OnUnrecognised(value) = intent_nudge::parse_env(env.as_deref())
        {
            elog!("{}", intent_nudge::unrecognised_warning(&value));
        }
    }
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
        // agent identity is baked into the emitter (envelope injection, chela#280);
        // chela#999 PR-1 also names the session STOP file after it.
        agent_id,
        log_prompts,
        context_gauge,
        usage_ledger,
        // chela#518: mutable — /model <name> repoints pricing at the active model.
        mut model_for_pricing,
        text_renderer,
        background_view,
        _mcp_runtime_guard,
        skill_summaries,
        skill_count,
        skills,
        instructions,
        skill_files,
        is_agent_model,
        mcp_server_count,
        // chela#518: runtime model construction inputs for /model <name>.
        config,
        allowed_tools,
        use_subscription_auth,
        // chela#825: candidate clients must wire the primary's redactor.
        secret_redactor,
        wake_hub,
        background,
        budget,
        unattended,
        ledger_watch: ledger_watch_mode,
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
            class: None,
        });
    }

    // S2 (chela#1360): a forced exit (second Ctrl-C / SIGTERM) flushes queued agent notes
    // before `_exit`; installed before the signal thread's terminal-interrupt hook can fire.
    interactive_signals::set_force_exit_flush(text_renderer.as_ref().map(Arc::downgrade));
    // chela#1011 UX6: lines waiting; previews and the hint row need a tty on stdin and stderr.
    let tty_pair = steering_ack && std::io::stdin().is_terminal();
    let input_queue = Arc::new(plain_input::InputQueue::new(tty_pair));
    // chela#1345: spawned here, after the queue, so an idle Ctrl-C's note reaches the
    // renderer's note hook (above the pinned block) instead of raw stderr.
    let signal_thread = match interactive_signals::spawn_plain_signal_thread(
        interrupt_token.clone(),
        turn_running.clone(),
        Arc::clone(&input_queue),
    ) {
        Ok(thread) => thread,
        Err(error) => return fail_startup("signal_thread_spawn_failed", error.to_string()),
    };
    // chela#827 PR-C (AC-C3): hand the spinner a
    // live handle onto the kernel's pending-tool slot as plain data, so
    // chela-transport does not need a chela-kernel dependency just to show
    // which non-preemptible tool it is waiting on (same pattern as
    // `render_context_usage` for `last_context_pct`).
    if let Some(ref renderer) = text_renderer {
        lock_renderer(renderer).set_pending_tool_handle(interrupt_token.pending_op_handle());
        // chela#1011 UX4: same plain-data injection for the background tray and `/bg`.
        lock_renderer(renderer).set_background_handle(background_view);
        if tty_pair {
            let (running, queue) = (Arc::clone(&turn_running), Arc::clone(&input_queue));
            let hint = move || running.load(Ordering::SeqCst).then(|| queue.depth());
            lock_renderer(renderer).set_input_hint_handle(Arc::new(hint));
            // chela#1078 M2: the hint's `⧗ N queued` follows the depth without a re-pin.
            // The stdin thread never goes through `lock_renderer`'s re-entrance tripwire;
            // `refresh_shared` bounds its wait, recovers poison, and cannot panic.
            let weak = Arc::downgrade(renderer);
            input_queue.set_on_change(Box::new(move || {
                if let Some(renderer) = weak.upgrade() {
                    chela_transport::text::refresh_shared(&renderer);
                }
            }));
            // chela#1345: its notes (queued, STOP, steer) print above the pinned block.
            let (weak, left) = (
                Arc::downgrade(renderer),
                lock_renderer(renderer).prompt_left_handle(),
            );
            input_queue.set_on_note(Box::new(move |note: Option<&str>| {
                weak.upgrade()
                    .is_some_and(|r| chela_transport::text::note_shared(&r, &left, note))
            }));
        }
        // chela#1011 UX1: the spinner's ctx % turns red at the auto-compact point —
        // keep in step with `should_compact` (chela-context/src/usage.rs:751, above 80.0).
        const AUTO_COMPACT_PCT: u8 = 80;
        lock_renderer(renderer).set_compact_threshold(AUTO_COMPACT_PCT);
        // chela#567: the milestone row (config `milestones`, `CHELA_MILESTONES`).
        lock_renderer(renderer).set_milestones(config.milestones());
        // chela#759 AGENT-PROGRESS-DISPLAY-ONLY: live child rows and finish lines; the
        // hook only touches the renderer (nothing the model sees). R2 I2: child notes are
        // queued and written above the rows (a busy renderer keeps them queued); S2
        // (chela#1360) drains them on every exit (post-loop and forced), so a busy
        // renderer no longer loses them. Raw stderr only once the renderer is gone.
        if let Some(bg) = background.as_ref().filter(|_| config.agent_progress()) {
            let (kids, secrets) = (Arc::clone(bg), secret_redactor.clone());
            lock_renderer(renderer).set_agent_handle(Arc::new(move || {
                let now = std::time::Instant::now();
                let views = kids.children().into_iter();
                views.map(|c| agent_view(c, now, &secrets)).collect()
            }));
            let (weak, secrets) = (Arc::downgrade(renderer), secret_redactor.clone());
            let inbox = lock_renderer(renderer).agent_done_inbox();
            let notes = lock_renderer(renderer).agent_note_inbox();
            let queue = Arc::clone(&notes);
            bg.set_on_display(
                Arc::new(move |event| {
                    use chela_tools::subagent::ChildEvent;
                    match event {
                        ChildEvent::Done(done) => {
                            let mut queued = inbox.lock().unwrap_or_else(|e| e.into_inner());
                            queued.push(agent_done_view(done, &secrets));
                        }
                        ChildEvent::Note => {
                            let renderer = weak.upgrade();
                            chela_transport::text::deliver_notes(renderer.as_deref(), &queue);
                            return;
                        }
                        ChildEvent::Changed => {}
                    }
                    if let Some(renderer) = weak.upgrade() {
                        chela_transport::text::refresh_shared(&renderer);
                    }
                }),
                notes,
            );
        }
    }
    if let Some(ref renderer) = text_renderer {
        let mut r = lock_renderer(renderer);
        r.set_interactive(true);
        // chela#1086 M3: `/status` says whether the nudge reached the system prompt
        // (`apply_intent_nudge` skips agent/ models).
        r.set_intent_nudge(intent_nudge_on && !is_agent_model);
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
    // chela#1013: `input_received` / `input_taken` only on request and only
    // in stream-json, so every other consumer's stdout is unchanged.
    let input_events = (output_format == OutputFormat::StreamJson
        && std::env::var("CHELA_INPUT_EVENTS").as_deref() == Ok("1"))
    .then(|| Arc::new(plain_input::InputEvents::new(emitter.clone())));
    let (input_rx, wake_sender) = match plain_input::spawn_plain_input_thread(
        interrupt_token.clone(),
        turn_running.clone(),
        Arc::clone(&steering_inbox),
        steering_ack,
        Arc::clone(&input_queue),
        input_events.clone(),
    ) {
        Ok(pair) => pair,
        Err(error) => return fail_startup("stdin_thread_spawn_failed", error),
    };
    // chela#999 PR-4: `goal_status` and the goal bookkeeping exist only with --proactive.
    let goal_check = wake_hub.is_some();
    if goal_check {
        runtime.enable_goal_check();
    }
    // Amendment R1-fix: an unreadable cwd is said once; only the goal base / diff degrade.
    let cwd = match std::env::current_dir() {
        Ok(dir) => Some(dir),
        Err(e) => {
            if goal_check {
                elog!(
                    "chela: [proactive] cwd unreadable ({e}): goal base commit and diff disabled"
                );
            }
            None
        }
    };
    let mut held_reported: Option<String> = None;
    // chela#999 PR-1: --proactive arms the hub unless a STOP file is present.
    let setup = wake_hub
        .map(|hub| proactive::setup(hub, config.home().clone(), &agent_id, background, budget));
    // chela#1041: `/proactive resume` lifts a latched hard STOP, armed or not.
    let halt_control = setup.as_ref().map(proactive::Setup::control);
    let (proactive, unarmed) = match setup {
        Some(proactive::Setup::Armed(p)) => (Some(p), None),
        Some(proactive::Setup::Unarmed(u)) => (None, Some(u)),
        None => (None, None),
    };
    let _ledger_watch = match &proactive {
        Some(p) => {
            // chela#43 P2-c2a: the wake thread also offers mail (its own probe).
            if let Err(error) = proactive::spawn_wake_thread(
                p,
                turn_running.clone(),
                wake_sender,
                interrupt_token.clone(),
                proactive::MailPoll::of(&runtime),
            ) {
                return fail_startup("wake_thread_spawn_failed", error);
            }
            // chela#43 P6-d d2: the ledger watch runs only in an armed --proactive session
            // with the switch on (never hermetic) and a session store.
            let store = runtime.session_store();
            if ledger_watch_active(ledger_watch_mode) {
                match (store, cwd.as_deref()) {
                    (Some(store), Some(dir)) => {
                        match proactive::spawn_ledger_watch(store, p, dir) {
                            Ok(guard) => Some(guard),
                            Err(error) => {
                                elog!("[proactive] ledger watch off: {error}");
                                None
                            }
                        }
                    }
                    (None, _) => {
                        elog!("[proactive] ledger watch off: no session store");
                        None
                    }
                    (_, None) => {
                        elog!("[proactive] ledger watch off: cwd unreadable");
                        None
                    }
                }
            } else {
                None
            }
        }
        // Only the reader may hold a sender, so a closed channel still means EOF.
        None => {
            drop(wake_sender);
            // chela#1048: a STOP file at start leaves the hub unarmed, but a hard
            // STOP is still enforced for the whole session.
            if let Some(u) = unarmed {
                if let Err(error) =
                    proactive::spawn_halt_thread(u, turn_running.clone(), interrupt_token.clone())
                {
                    return fail_startup("halt_thread_spawn_failed", error);
                }
            }
            None
        }
    };
    let mut stop_reported = (chela_kernel::wake::Stop::None, false);
    let mut line = String::new();
    // chela#839 (B3): a pending steer runs ahead of queued plain lines.
    let mut pending_prompt: Option<String> = None;
    // chela#1013: the `input_seq` of the first steer in `pending_prompt`.
    let mut pending_seq: u64 = 0;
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
        provider: Some(chela_providers::provider_name_for_model(&model_for_pricing).into()),
        model: model_for_pricing.clone(),
        cwd: std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
        version: chela_policy::BUILD_VERSION.to_string(),
        interactive: true,
        skill_count,
        skills,
        instructions,
        mcp_server_count,
        parent_call_id: None,
        input_events: input_events.is_some(),
    });
    if let Some(events) = &input_events {
        events.start();
    }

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
            class: None,
        });
        render_end(text_renderer);
    };

    // chela#1349: lines the REPL received but never dispatched because `/exit` was typed
    // during the turn; reported once after the loop.
    let mut not_run: Vec<String> = Vec::new();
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
        // chela#1349: `/exit` or `/quit` typed during the turn — dispatch nothing still
        // queued; the post-loop drain reports each line once.
        if input_queue.exit_requested() {
            break;
        }
        // Input zone: separator + status + blank + ❯ prompt
        if let Some(ref renderer) = text_renderer {
            lock_renderer(renderer).render_prompt_block();
        }
        line.clear();
        // chela#999 PR-2: a cost report that passed a cap closes the budget; say so once.
        if let Some(p) = proactive.as_ref() {
            for note in proactive::budget_closed_event(p.budget.as_deref(), &p.hub) {
                emitter.emit_lossy(&note);
            }
        }
        // chela#999 PR-4: an operator action made the goal active again — wakes may run.
        if let Some(p) = proactive.as_ref() {
            let gate = proactive::goal_gate(
                runtime.session_store(),
                runtime.goal_state(),
                runtime.goal().is_some(),
            );
            if gate.is_ok() {
                p.goal_held.store(false, Ordering::SeqCst);
                held_reported = None;
            }
        }
        // chela#999 PR-1: set only when this turn is a wake turn.
        let mut wake_source: Option<String> = None;
        // chela#839 (B3): a pending steer beats the input queue — it runs as
        // the next prompt before any already-queued plain line.
        let mut taken_from = plain_input::Taken::Line;
        if let Some(text) = pending_prompt.take() {
            // chela#1011 UX6: never on the channel, so no `input_queue` take.
            line.push_str(&text);
            taken_from = plain_input::Taken::Steer(pending_seq);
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
            // chela#999 PR-1: a `Wake` nudge is resolved here — a waiting line
            // first, then the STOP files, then the hub (Invariant PROACTIVE-BOUNDED).
            let received = loop {
                let input = input_rx.recv();
                // chela#999 PR-1 v2: one STOP read per recv, reported before any
                // input is consumed (enforcement is the wake thread's halt flag).
                let stop = proactive.as_ref().map(|p| {
                    // chela#1041: the effective level (a latched hard STOP has no path).
                    let (stop, path, _) = p.stop_state();
                    if proactive::stop_changed((stop, path.is_some()), &mut stop_reported)
                        && stop != chela_kernel::wake::Stop::None
                    {
                        let event = proactive::stop_event(stop, path.as_deref(), &interrupt_token);
                        if let Event::ProactiveStop { hard, path } = &event {
                            eprintln!("{}", proactive::latched_line(*hard, path));
                        }
                        emitter.emit_lossy(&event);
                    }
                    stop
                });
                let (Ok(plain_input::PlainInput::Wake), Some(p), Some(stop)) =
                    (&input, proactive.as_ref(), stop)
                else {
                    break input;
                };
                p.nudged.store(false, Ordering::SeqCst);
                let goal = proactive::goal_gate(
                    runtime.session_store(),
                    runtime.goal_state(),
                    runtime.goal().is_some(),
                );
                match proactive::next_after_wake(
                    &input_rx,
                    &p.hub,
                    std::time::Instant::now(),
                    stop,
                    &goal,
                ) {
                    proactive::AfterWake::Input(next) => break Ok(next),
                    proactive::AfterWake::Stopped => {}
                    proactive::AfterWake::Held(reason) => {
                        p.goal_held.store(true, Ordering::SeqCst);
                        if proactive::held_changed(Some(&reason), &mut held_reported) {
                            eprintln!("[proactive] wakes held: {reason}");
                            emitter.emit_lossy(&Event::GoalHeld { reason });
                        }
                    }
                    proactive::AfterWake::Turn(event) => {
                        // chela#999 PR-2: charge the wake before its turn.
                        if !wake_gate(p.budget.as_deref(), &p.hub, &emitter) {
                            continue;
                        }
                        eprintln!("{}", proactive::announce(&event));
                        wake_source = Some(chela_kernel::wake::source_tag(&event));
                        break Ok(plain_input::PlainInput::Line(
                            chela_kernel::wake::render_with(&event, true),
                        ));
                    }
                    proactive::AfterWake::Nothing => {}
                }
            };
            // chela#1349: the turn ended between the reader's `/exit` and this recv — a
            // line was already waiting. Dispatch nothing more; a user-queued line just
            // taken joins the post-loop report. A proactive wake turn synthesized here
            // (`wake_source` set) was never queued, so it is never reported.
            if input_queue.exit_requested() {
                let taken = match received {
                    Ok(plain_input::PlainInput::Line(text)) => Some(text),
                    _ => None,
                };
                not_run.extend(exit_race_not_run(taken, wake_source.is_some()));
                break;
            }
            match received {
                Ok(plain_input::PlainInput::Line(received)) => {
                    // The queue take is `note_take`'s, after the wake check.
                    line.push_str(&received);
                }
                // Only a --proactive session has a wake sender.
                Ok(plain_input::PlainInput::Wake) => continue,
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
                        None,
                        &secret_redactor,
                    );
                    render_end(&text_renderer);
                    break;
                }
            }
        }
        // chela#999 PR-5: only a human line (a prompt or any slash command) resets idle.
        if let Some(u) = &unattended {
            u.on_line(wake_source.is_some());
        }
        // chela#999 PR-1: a wake turn's text is never a slash command.
        let action = if wake_source.is_some() {
            LineAction::Send(line.trim().to_string())
        } else {
            classify_line(&line)
        };
        // chela#1013: one `input_taken` per line taken, before anything it runs. A
        // chela#999 wake turn is not an input line: no queue take, no `input_taken`.
        note_take(
            wake_source.is_some(),
            taken_from,
            &input_queue,
            input_events.as_deref(),
            // `/proactive` is answered when armed, or disarmed with a halt control.
            input_kind(
                &action,
                proactive.is_some() || halt_control.is_some(),
                unattended.is_some(),
            ),
        );
        let prompt = match action {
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
                            class: None,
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
                            class: None,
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
                            class: None,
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
            LineAction::Goal(arg) => {
                // chela#888 P3a: show / set / clear the durable goal, between turns — no task
                // boundary, no turn events.
                eprintln!("{}", handle_goal_command(arg.as_deref(), &mut runtime));
                // chela#999 PR-4 (G12): a new goal's base is HEAD now.
                if goal_check {
                    let head = proactive::head_for_goal(cwd.as_deref());
                    proactive::sync_goal_base(&mut runtime, head.as_deref());
                }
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
                refresh_status_block(&text_renderer);
                match report {
                    Ok(report) => report_manual_compact(&report, &text_renderer),
                    Err(error) => {
                        report_interactive_billing_error(
                            &emitter,
                            text_renderer.as_ref(),
                            &error.to_string(),
                            None,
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
        // chela#999 PR-1: `/proactive` exists only in a --proactive session (chela#1041:
        // armed or not, for `resume`).
        if let Some(reply) = proactive_arg(trimmed).and_then(|arg| {
            let now = std::time::Instant::now();
            proactive::repl_command(arg, proactive.as_ref(), halt_control.as_ref(), now)
        }) {
            eprintln!("{reply}");
            if let Some(ref renderer) = text_renderer {
                lock_renderer(renderer).render_prompt_block();
            }
            continue;
        }
        // chela#999 PR-5: `/proposals` exists only in an --unattended session.
        if let (Some(u), Some(arg)) = (&unattended, proposals::proposals_arg(trimmed)) {
            let run = |id, tool: &str, input: &str| {
                proposals::Unattended::replay(&mut runtime, id, tool, input)
            };
            let redact = |t: &str| secret_redactor.redact(t);
            eprintln!("{}", proposals::command(arg, u, run, redact));
            if let Some(ref renderer) = text_renderer {
                lock_renderer(renderer).render_prompt_block();
            }
            continue;
        }
        if trimmed == "/status" {
            if let Some(ref renderer) = text_renderer {
                session_spend(&mut lock_renderer(renderer), usage_ledger.process());
                lock_renderer(renderer).render_status();
                lock_renderer(renderer).render_prompt_block();
            }
            continue;
        }
        if trimmed == "/bg" {
            if let Some(ref renderer) = text_renderer {
                lock_renderer(renderer).render_bg_list();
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

        // chela#999 PR-4: a wake turn must answer the self-check; a human line reopens the
        // goal (G11). One `rev-parse` per turn for the base commit.
        let head_before = goal_check
            .then(|| proactive::head_for_goal(cwd.as_deref()))
            .flatten();
        let goal_was_done =
            goal_check && proactive::before_turn(&mut runtime, wake_source.is_some());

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
            wake_source: wake_source.take(),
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
                        // chela#763: Claude Code parity — the model reads the
                        // skill with `$ARGUMENTS` resolved, before the tool
                        // compatibility suffix is appended.
                        content = chela_kernel::skill_engine::substitute_arguments_text(
                            &content, skill_args,
                        );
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
                        let leftover;
                        (leftover, pending_seq) = close_steering(&steering_inbox, &input_events);
                        if !leftover.is_empty() {
                            if steering_ack {
                                elog!(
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
        if goal_check {
            let failed = !matches!(&outcome, Ok(summary) if summary.ended != TurnEnd::Interrupted);
            let done = proactive::after_turn(
                &mut runtime,
                head_before.as_deref(),
                goal_was_done,
                failed,
                cwd.as_deref(),
            );
            if let Some(event) = done {
                emitter.emit_lossy(&event);
            }
        }
        refresh_status_block(&text_renderer);
        // chela#839: refuse further offers atomically. On Interrupted the
        // leftover is dropped with an always-on warning (B4); anything else
        // runs as the next prompt ahead of queued lines (B3) — never lost.
        let leftover;
        (leftover, pending_seq) = close_steering(&steering_inbox, &input_events);
        if !leftover.is_empty() {
            if matches!(&outcome, Ok(summary) if summary.ended == TurnEnd::Interrupted) {
                elog!(
                    "chela: steering dropped: turn was stopped ({})",
                    leftover.len()
                );
            } else {
                if steering_ack {
                    note_above_block(
                        text_renderer.as_deref(),
                        "chela: steering arrived after the last step; running it as the next prompt",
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
                if let Some(line) = cache_hit_line(&summary.usage, &model_for_pricing) {
                    note_above_block(text_renderer.as_deref(), &line);
                }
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
                    let message = transient_turn_error_message(&error, &secret_redactor);
                    if output_format == OutputFormat::Text {
                        if let Some(renderer) = text_renderer.as_ref() {
                            lock_renderer(renderer).render_error("turn_error", &message, true);
                        }
                    }
                    emitter.emit_lossy(&Event::Error {
                        code: "turn_error".to_string(),
                        fatal: false,
                        message,
                        class: Some(turn_error_class(&error)),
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
                    let hint = auth_failure_hint(&error, &model_for_pricing, &secret_redactor);
                    if output_format == OutputFormat::Text {
                        if let Some(renderer) = text_renderer.as_ref() {
                            lock_renderer(renderer).render_error("turn_error", &hint, true);
                        }
                    }
                    emitter.emit_lossy(&Event::Error {
                        code: error_code.to_string(),
                        fatal: false,
                        message: hint,
                        class: Some(turn_error_class(&error)),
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
                        Some(turn_error_class(&error)),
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
                        Some(turn_error_class(&error)),
                        &secret_redactor,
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
    // chela#1349: every line still queued when the session ends is reported once, so a
    // typed line is never dropped silently (the TUI's `closed()` wording, plain prefix).
    while let Ok(item) = input_rx.try_recv() {
        if let plain_input::PlainInput::Line(text) = item {
            not_run.push(text);
        }
    }
    for note in not_run_exit_lines(not_run) {
        note_above_block(text_renderer.as_deref(), &note);
    }
    // S2 (chela#1360): every loop break lands here; drain notes the renderer still holds
    // before the process ends (a forced `_exit` has its own flush hook).
    if let Some(ref renderer) = text_renderer {
        chela_transport::text::flush_notes_shared(renderer);
    }
    // chela#839 (review R1): a steer queued as the next prompt (B3) cannot
    // run once the loop is exiting — say so instead of vanishing.
    if pending_prompt.is_some() {
        elog!("chela: steering dropped: chela is exiting");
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
    /// chela#888 P3a: `/goal` (None → show), `/goal clear`, or `/goal <text>`.
    Goal(Option<String>),
    Send(String),
}

/// chela#888 P3a: run one `/goal` command against the runtime; returns the line to print.
/// `/goal clear` clears, so a goal whose text is literally "clear" cannot be set from the REPL.
fn handle_goal_command<C, T>(arg: Option<&str>, runtime: &mut ConversationRuntime<C, T>) -> String
where
    C: chela_kernel::ApiClient,
    T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
{
    match arg {
        None => match (runtime.goal(), runtime.goal_load_error()) {
            // Continuation lines are indented so a multi-line goal cannot forge a `[chela]` line.
            (Some(goal), _) => format!("[chela] goal: {}", goal.replace('\n', "\n    ")),
            (None, Some(e)) => format!("[chela] goal: could not be loaded ({e})"),
            (None, None) => "[chela] goal: none set".to_string(),
        },
        Some("clear") => match runtime.clear_goal() {
            Ok(true) => "[chela] goal cleared".to_string(),
            Ok(false) => "[chela] goal: none set".to_string(),
            Err(e) => format!("[chela] /goal: {e}"),
        },
        Some(text) => match runtime.set_goal(text, "operator") {
            Ok(true) => "[chela] goal set".to_string(),
            Ok(false) => "[chela] goal set (not persisted)".to_string(),
            Err(e) => format!("[chela] /goal: {e}"),
        },
    }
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
fn report_manual_compact(
    report: &chela_kernel::conversation::ManualCompactReport,
    text_renderer: &Option<Arc<Mutex<TextRenderer>>>,
) {
    use chela_kernel::compact::CompactionOutcome;
    // chela#759 r4 I1: through the renderer, above any pinned block (raw stderr would
    // land under it and the next re-pin would erase a line); raw with no renderer.
    let say = |line: &str| match text_renderer {
        Some(renderer) => lock_renderer(renderer).write_note(line),
        None => eprintln!("{line}"),
    };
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
        say("[chela] /compact: interrupted — history untouched, back at the prompt");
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
                say(&format!(
                    "[chela] /compact: nothing summarisable — compacted {} -> {} est. \
                     tokens by fallback",
                    report.tokens_before, report.tokens_after
                ));
            } else {
                say("[chela] /compact: nothing to compact yet");
            }
        }
        _ => {
            say(&format!(
                "[chela] /compact: {} — {} -> {} est. tokens",
                report.outcome.label(),
                report.tokens_before,
                report.tokens_after
            ));
        }
    }
    if report.exhausted {
        say("[chela] /compact: still over target after compaction");
    }
}

/// chela#839/#1013: closes the steering inbox after a turn; with input events
/// on, under their lock (with the first leftover steer's `input_seq`).
fn close_steering(
    inbox: &chela_kernel::steering::SteeringInbox,
    events: &Option<Arc<plain_input::InputEvents>>,
) -> (Vec<String>, u64) {
    match events {
        Some(events) => events.close_inbox(inbox),
        None => (inbox.close(), 0),
    }
}

/// chela#1013 × chela#999 (BUX-1): the REPL took a line. A wake turn's line was
/// synthesized from the hub, never sent on the channel, so it neither takes a
/// queued line's depth nor its `input_seq`, and emits no `input_taken` (it is
/// identified by `task_start.wake_source`). A leftover-steer prompt was never on
/// the channel either (chela#1011 UX6), so only `Taken::Line` pops the queue.
fn note_take(
    wake: bool,
    taken_from: plain_input::Taken,
    queue: &plain_input::InputQueue,
    events: Option<&plain_input::InputEvents>,
    kind: chela_transport::InputKind,
) {
    if wake {
        return;
    }
    if matches!(taken_from, plain_input::Taken::Line) {
        queue.pop_front();
    }
    if let Some(events) = events {
        events.taken(taken_from, kind);
    }
}

/// chela#1013: the `input_taken.kind` of a classified line. A `Send` that the
/// REPL answers itself (`/status`, `/bg`, `/skills`, `/`, `/skills <prefix>`,
/// `/proactive …` when proactive, `/proposals …` when unattended) is a command;
/// `/retry` and `/goal` are commands even when they start a task. Mirrors the
/// single-line command dispatch after `classify_line` in `run_interactive`:
/// change both together.
fn input_kind(
    action: &LineAction,
    proactive: bool,
    unattended: bool,
) -> chela_transport::InputKind {
    use chela_transport::InputKind;
    match action {
        LineAction::Skip => InputKind::Skip,
        LineAction::Quit => InputKind::Quit,
        LineAction::Retry | LineAction::Model(_) | LineAction::Compact(_) | LineAction::Goal(_) => {
            InputKind::Command
        }
        LineAction::Send(s) => {
            let t = s.trim();
            let skills_prefix = t
                .strip_prefix("/skills ")
                .is_some_and(|p| !t.contains('\n') && !p.trim().is_empty());
            if matches!(t, "/status" | "/bg" | "/skills" | "/")
                || skills_prefix
                || (proactive && proactive_arg(t).is_some())
                || (unattended && proposals::proposals_arg(t).is_some())
            {
                InputKind::Command
            } else {
                InputKind::Turn
            }
        }
    }
}

/// chela#999 PR-1: the argument of a one-line `/proactive[ <arg>]`.
fn proactive_arg(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix("/proactive")?;
    (!trimmed.contains('\n') && (rest.is_empty() || rest.starts_with(' '))).then(|| rest.trim())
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
    } else if trimmed == "/goal" || trimmed.starts_with("/goal ") {
        // chela#888 P3a: every near-miss (`/goals`, `/goalx`, mid-sentence) falls through to Send.
        // chela#1074: only plain spaces are trimmed, so a separator or control after (or before)
        // `/goal` reaches the goal validator, which refuses it; it is never a bare `/goal`.
        let plain =
            |c: char| c.is_whitespace() && !c.is_control() && !matches!(c, '\u{2028}' | '\u{2029}');
        let ascii = |c: char| c.is_ascii_whitespace() || c == '\u{000B}';
        let line = raw.trim_matches(ascii);
        let (lead, rest) = line.split_at(line.find("/goal").unwrap_or(0));
        let arg = if lead.chars().all(plain) {
            rest["/goal".len()..].trim_matches(|c: char| ascii(c) || plain(c))
        } else {
            line
        };
        LineAction::Goal((!arg.is_empty()).then(|| arg.to_string()))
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
    // chela#1346: ONE resolver for every `/model` success path. It still refuses
    // to BUILD a new agent/ or chela/ client (chela#639), but allows a switch to
    // an agent/ candidate already in the chain, and rebuilds the model-mode
    // guidance on any agent/direct crossing.
    match switch_model_with_guidance(runtime, &mut build, &normalized, model_for_pricing) {
        ModelSwitch::Switched { from, to, in_chain } => {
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
        ModelSwitch::Message(message) => {
            out(&message);
        }
        ModelSwitch::Failed(message) => {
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

/// chela#1346: the outcome of resolving one `/model <name>` request once the name
/// is normalized. Every successful switch — including a return to an `agent/`
/// model already in the chain — comes from [`switch_model_with_guidance`], so
/// exactly ONE crossing check rebuilds the model-mode guidance sections.
enum ModelSwitch {
    Switched {
        from: String,
        to: String,
        in_chain: bool,
    },
    /// An ordinary refusal; `message` is already the `[model]` line to print.
    Message(String),
    /// `apply_model_switch` failed; the caller renders this like an error.
    Failed(String),
}

/// chela#1346: apply a `/model <name>` switch and rebuild the model-mode
/// guidance sections when (and only when) it crosses the agent/direct boundary.
///
/// chela#639 still refuses to BUILD a new `agent/` or `chela/` client at runtime,
/// but a candidate already in the chain may be switched back to — that is the
/// direct → `agent/` direction the rebuild exists for, and it must not be
/// skipped by an early return. Both directions share the crossing check here.
fn switch_model_with_guidance(
    runtime: &mut ConversationRuntime<Box<dyn chela_kernel::ApiClient>, ChelaToolExecutor>,
    build: ClientBuilder<'_>,
    normalized: &str,
    fallback_model: &str,
) -> ModelSwitch {
    let in_chain = runtime.api_client_mut().find_model(normalized).is_some();
    if normalized.starts_with(chela_providers::CHELA_MODEL_PREFIX)
        || (normalized.starts_with(chela_providers::AGENT_MODEL_PREFIX) && !in_chain)
    {
        return ModelSwitch::Message(format!(
            "[model] agent/ models cannot be switched to at runtime — restart with --model {normalized}"
        ));
    }
    let from = runtime
        .api_client_mut()
        .active_model()
        .map(str::to_string)
        .unwrap_or_else(|| fallback_model.to_string());
    if from == normalized {
        return ModelSwitch::Message(format!("[model] {normalized} is already active"));
    }
    match apply_model_switch(runtime.api_client_mut().as_mut(), &from, normalized, build) {
        Ok(to) => {
            let to_agent = to.starts_with(chela_providers::AGENT_MODEL_PREFIX);
            // chela#1373: rebuild on EVERY successful switch, so the environment
            // `Model:` line and the spawn policy match a fresh session on `to`
            // (a direct→direct switch used to skip this and keep the old id).
            runtime.rebuild_model_guidance(&to, to_agent);
            ModelSwitch::Switched { from, to, in_chain }
        }
        Err(message) => ModelSwitch::Failed(message),
    }
}

/// chela#131 v3 (C3): the stored ping-reply mailbox root (`ConfinementContext::mailbox`),
/// recorded once at startup; the delegation callback's only reply root, the same value the
/// tools use, or the same off cause (chela#131 A1, M6). Unset (a session built without
/// confinement) or off: the callback writes no reply file and its inject says so
/// (`FileSkipped`).
static STORED_MAILBOX_ROOT: std::sync::OnceLock<Result<std::path::PathBuf, String>> =
    std::sync::OnceLock::new();

/// The stored mailbox root for the callback, or the cause there is none.
fn stored_mailbox_root() -> Result<&'static std::path::Path, &'static str> {
    match STORED_MAILBOX_ROOT.get() {
        Some(Ok(root)) => Ok(root.as_path()),
        Some(Err(cause)) => Err(cause.as_str()),
        None => Err(chela_tools::file_ops::NO_CONFINEMENT),
    }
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
    let root = stored_mailbox_root();
    match chela_kernel::send_delegation_callback(delegation, root, outcome_word, &detail) {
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
        // chela#131 v3: never "sent" without a file. The sender's inject named the refusal,
        // so the AC is passed (a re-send would repeat the same refusal), but the log says the
        // reply file was NOT written.
        Ok(chela_kernel::CallbackWriteOutcome::FileSkipped(reason)) => {
            eprintln!(
                "[chela] auto-callback: inject delivered to {} [{outcome_word}], reply file NOT \
                 written: {reason}",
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
        let root = stored_mailbox_root();
        match chela_kernel::send_delegation_callback(&delegation, root, "BLOCKED", detail) {
            Ok(chela_kernel::CallbackWriteOutcome::FileSkipped(reason)) => eprintln!(
                "[chela] panic-path auto-callback: inject delivered to {caller} [BLOCKED], \
                 reply file NOT written: {reason}"
            ),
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
            | "model_unavailable"
    ) {
        (ExitCode::TaskFailed, error.kind())
    } else {
        (ExitCode::TaskFailed, "turn_failed")
    }
}

/// chela#1299: the structured class a turn-failure `error` event carries — the exit-outcome
/// code, and whether re-sending unchanged may succeed (transient or rate limited; a context
/// overflow needs `/clear` first).
fn turn_error_class(error: &chela_kernel::RuntimeError) -> chela_transport::ErrorClass {
    chela_transport::ErrorClass {
        kind: exit_outcome_for_turn_error(error).1.to_string(),
        retryable: error.is_transient() || error.is_rate_limited(),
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
    if let Some(line) = cache_hit_line(usage, model) {
        eprintln!("{line}");
    }
}

/// The `[cache]` line, `None` when the turn billed no input.
fn cache_hit_line(usage: &chela_context::TokenUsage, model: &str) -> Option<String> {
    let total_input =
        usage.input_tokens + usage.cache_creation_input_tokens + usage.cache_read_input_tokens;
    if total_input == 0 {
        return None;
    }
    let uncached = usage.input_tokens;
    let creation = usage.cache_creation_input_tokens;
    let read = usage.cache_read_input_tokens;
    Some(format!(
        "[cache] model={model} task-cumulative uncached={uncached} creation={creation} read={read} total={total_input} hit_rate={}%",
        cache_hit_pct(usage),
    ))
}

/// chela#1349 review S2: the line the `/exit` race should report as `not run (exit)`,
/// or `None` when the line taken is not a user-queued prompt. A proactive wake turn
/// synthesized during the race (`wake`) was never queued, so it is never reported.
fn exit_race_not_run(line: Option<String>, wake: bool) -> Option<String> {
    if wake {
        None
    } else {
        line
    }
}

/// chela#1349: queued lines the REPL never ran, each reported once as
/// `chela: not run (exit): <preview>`. Control lines (commands and STOP) are skipped,
/// as the TUI's `closed()` skips cancel/STOP lines.
fn not_run_exit_lines(lines: impl IntoIterator<Item = String>) -> Vec<String> {
    lines
        .into_iter()
        .filter(|text| {
            !plain_input::is_stop_word(text.trim())
                && matches!(classify_line(text), LineAction::Send(_))
        })
        .map(|text| format!("chela: not run (exit): {}", plain_input::ack_preview(&text)))
        .collect()
}

/// chela#1345: a REPL stderr note printed above the pinned status block (raw below
/// it, the next re-pin would leave a stale header and erase the note).
fn note_above_block(renderer: Option<&Mutex<TextRenderer>>, note: &str) {
    match renderer {
        Some(renderer) => lock_renderer(renderer).write_note(note),
        None => elog!("{note}"),
    }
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

/// chela#1378 fix r2 (S3): [`fail_aware`]'s early stderr fallback — registered secret
/// values redacted first, then the credential-pattern scrub of [`stderr_error_line`].
fn fail_aware_stderr_line(
    error_code: &str,
    message: &str,
    redactor: &chela_context::redactor::SecretRedactor,
) -> String {
    stderr_error_line(error_code, &redactor.redact_for_display(message))
}

/// chela#1378 fix r2: the interactive transient turn-error message (render and the
/// non-fatal `Event::Error`), with a provider-echoed registered secret value redacted
/// for stream-json stdout and the JSONL event log.
fn transient_turn_error_message(
    error: &impl std::fmt::Display,
    redactor: &chela_context::redactor::SecretRedactor,
) -> String {
    redactor.redact_for_display(&format!(
        "{error} (retryable — your context is preserved; \
         re-send your message to try again)"
    ))
}

/// chela#1378 fix r1 (F3): the final auth-failure hint, with the provider error text
/// redacted for the registered-secret display sinks (the terminal render and the
/// stream-json `Event::Error`). The model-facing turn result is unchanged.
fn auth_failure_hint(
    error: &impl std::fmt::Display,
    model: &str,
    redactor: &chela_context::redactor::SecretRedactor,
) -> String {
    let hint = format!(
        "{error} — authentication failed on {model} after retries. \
         Use /model <name> to switch, then /retry (or re-send). Your context \
         is preserved. If the credential expired, run `chela login` in \
         another terminal."
    );
    redactor.redact_for_display(&hint)
}

/// Format-aware error handler: in text mode, renders errors to stdout via `TextRenderer`;
/// in stream-json mode, emits structured error events via `StreamEmitter` (chela#226).
/// chela#1299: `class` is the turn-failure class, `None` for a non-turn error.
#[allow(clippy::too_many_arguments)]
fn fail_aware(
    emitter: &StreamEmitter,
    text_renderer: Option<&Arc<Mutex<TextRenderer>>>,
    output_format: OutputFormat,
    code: ExitCode,
    error_code: &str,
    message: &str,
    turn: TurnSpend,
    class: Option<chela_transport::ErrorClass>,
    redactor: &chela_context::redactor::SecretRedactor,
) -> ExitCode {
    if output_format == OutputFormat::Text {
        if let Some(renderer) = text_renderer {
            lock_renderer(renderer).render_error(error_code, message, true);
        } else {
            // TextRenderer not yet built (early error) — fall back to stderr
            eprintln!("{}", fail_aware_stderr_line(error_code, message, redactor));
        }
    }
    // Delivery outranks the reported outcome — same check as run_one_shot / run_interactive.
    let failed_before = delivery_failed_any(emitter, text_renderer);
    let base = fail_turn(
        emitter,
        code,
        error_code,
        message,
        turn,
        class,
        Some(redactor),
    );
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
                class: None,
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

/// SESSION-SELECT-FAILCLOSED: a fresh session may replace a session the user named only when
/// the store proved that the named session has no goal (`Ok(false)`); a goal, or no proof, refuses.
fn fresh_allowed(site: &str, named_goal: Result<bool, String>) -> Result<(), String> {
    match named_goal {
        Ok(false) => Ok(()),
        Ok(true) => Err(format!(
            "{site}: the named session has a goal and a fresh session would drop it; continue that session's goal, or start without --resume/--continue"
        )),
        Err(e) => Err(format!(
            "{site}: cannot prove that the named session has no goal ({e}); repair the session database or start without --resume/--continue"
        )),
    }
}

/// chela#1074 L-hint: at the chain-depth limit the named session cannot be continued, so the
/// generic "continue that session's goal" remedy does not apply; same decision as `fresh_allowed`.
fn chain_depth_fresh_allowed(named_has_goal: bool) -> Result<(), String> {
    fresh_allowed("--continue <id>: chain depth", Ok(named_has_goal)).map_err(|_| {
        "--continue <id>: the chain depth limit was reached, so the named session cannot be \
         continued, and it has a goal that a fresh session would drop; start a new session \
         without --continue and set the goal again"
            .to_string()
    })
}

/// F7: only "no such session" proves there is no goal to drop; any other load error does not.
fn missing_session_proof(e: &chela_context::StoreError) -> Result<bool, String> {
    match e {
        chela_context::StoreError::Io(io) if io.kind() == std::io::ErrorKind::NotFound => Ok(false),
        other => Err(other.to_string()),
    }
}

fn open_fresh_session_store(
    path: &Path,
    model: &str,
    cwd: &str,
    emitter: &StreamEmitter,
) -> Option<SessionStore> {
    SessionStore::open_or_create(path, model, cwd)
        .map(Some)
        .unwrap_or_else(|error| {
            eprintln!("[chela] WARNING: session persistence unavailable: {error}");
            // chela#1074 M5: a stream consumer can mark the run unpersisted without scraping stderr.
            let errno = match &error {
                chela_context::StoreError::Io(e) => e.raw_os_error().unwrap_or(0),
                _ => 0,
            };
            emitter.emit_lossy(&Event::SessionNote {
                kind: "session_store_unavailable".to_string(),
                path: path.display().to_string(),
                errno,
            });
            None
        })
}

/// chela#1223 M3: the one fail-closed HEAD check for every resume of a session that recorded a
/// handoff commit (`--continue <id> --result`, and `--continue`/`--resume` selection).
fn handoff_head_check(
    expected_sha: &str,
    cwd: std::io::Result<std::path::PathBuf>,
) -> Result<(), String> {
    match cwd {
        Ok(cwd) => chela_orchestrate::continue_session::verify_handoff_head(
            chela_policy::process_registry::process_tree_supervision_supported(),
            expected_sha,
            &cwd,
        )
        .map_err(|e| e.to_string()),
        Err(e) => Err(format!(
            "cannot resolve the working directory to verify handoff commit {expected_sha}: {e}"
        )),
    }
}

/// chela#1223 M3b: `--continue`/`--resume` selection resumes the cwd's latest session, which can
/// be a migrated one; its handoff commit gets the same check. An unreadable row refuses too.
fn resumed_handoff_head_check(
    store: &SessionStore,
    cwd: std::io::Result<std::path::PathBuf>,
) -> Result<(), String> {
    let ctx = store
        .load_for_continue(store.session_id())
        .map_err(|e| format!("cannot read the session's handoff commit: {e}"))?;
    match ctx.handoff_commit_sha {
        Some(sha) => handoff_head_check(&sha, cwd),
        None => Ok(()),
    }
}

/// Pick the session store (F0-F4). Returns `(store, resumed)`; `--resume` wins over `--continue`.
/// SESSION-SELECT-PROOF: the store selects, claims or proves-and-replaces in ONE transaction;
/// `proactive` also requires that the replaced session has no proactive budget row.
#[allow(clippy::too_many_arguments)]
fn select_session_store(
    persist: bool,
    resume: bool,
    continue_latest: bool,
    path: &Path,
    model: &str,
    cwd: &str,
    proactive: bool,
    emitter: &StreamEmitter,
) -> Result<(Option<SessionStore>, bool), String> {
    if !persist || !(resume || continue_latest) {
        return Ok((
            persist
                .then(|| open_fresh_session_store(path, model, cwd, emitter))
                .flatten(),
            false,
        ));
    }
    let site = if resume { "--resume" } else { "--continue" };
    match SessionStore::select_for_resume(path, cwd, model, proactive) {
        Ok(Selected::Resumed(store)) => Ok((Some(store), true)),
        Ok(Selected::Fresh(store)) => {
            eprintln!("[chela] WARNING: no resumable session available (none found, or the latest is in use by another live chela process and holds no goal) — starting fresh");
            Ok((Some(store), false))
        }
        Ok(Selected::Refused(reason)) => Err(format!("{site}: {reason}")),
        Err(error) => Err(format!(
            "{site}: session selection failed: cannot prove that no goal or proactive budget would be dropped ({error}); repair the session database or start without --resume/--continue"
        )),
    }
}

/// GOAL-LOAD-FAILCLOSED host side: a runtime whose stored goal could not be loaded is never
/// served (no turn, no REPL, no session loop) — the process exits `PolicyBlock` with the reason.
fn refuse_unloaded_goal(
    emitter: &StreamEmitter,
    goal_load_error: Option<&str>,
) -> Result<(), ExitCode> {
    match goal_load_error {
        None => Ok(()),
        Some(e) => Err(fail(
            emitter,
            ExitCode::PolicyBlock,
            "goal-load-failed",
            &format!(
                "the stored session goal could not be loaded ({e}); \
                 repair the session database or start a new session"
            ),
        )),
    }
}

/// Report a credit refusal without ending the interactive session.
fn report_interactive_billing_error(
    emitter: &StreamEmitter,
    renderer: Option<&Arc<Mutex<TextRenderer>>>,
    message: &str,
    class: Option<chela_transport::ErrorClass>,
) {
    if let Some(renderer) = renderer {
        lock_renderer(renderer).render_error("credits_exhausted", message, true);
    }
    emitter.emit_lossy(&Event::Error {
        code: "credits_exhausted".to_string(),
        fatal: false,
        message: message.to_string(),
        class,
    });
}

/// Emit a terminal `error` event, then a `turn_end`, and return the code.
///
/// Both are emitted so a consumer keying on `turn_end` still sees the turn close — an error
/// that ends the stream without one is indistinguishable from a crash.
fn fail(emitter: &StreamEmitter, code: ExitCode, error_code: &str, message: &str) -> ExitCode {
    fail_turn(emitter, code, error_code, message, (None, None), None, None)
}

/// `fail` for a turn that may have made provider calls: its `turn_end` carries their spend.
fn fail_turn(
    emitter: &StreamEmitter,
    code: ExitCode,
    error_code: &str,
    message: &str,
    turn: TurnSpend,
    class: Option<chela_transport::ErrorClass>,
    redactor: Option<&chela_context::redactor::SecretRedactor>,
) -> ExitCode {
    // chela#1378 fix r1 (F2): a provider HTTP-error body can echo a registered secret
    // value. Redact the emitted message so stream-json stdout and the JSONL event log
    // (both formats) never carry it. `None` for early setup paths with no secrets.
    let message = match redactor {
        Some(redactor) => redactor.redact_for_display(message),
        None => message.to_string(),
    };
    emitter.emit_lossy(&Event::Error {
        code: error_code.to_string(),
        fatal: true,
        message,
        class,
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

/// chela#1011 UX4: one running agent or monitor as the tray and `/bg` show it.
/// chela#1053 M1 / BUX-1 S2: every label, agent registry names included, goes through
/// the monitor path's own function with the session's known secrets (BUX-3 #1347 L5),
/// so an agent label holding a registered value is masked and a secret split by a
/// zero-width character is joined before the second pass looks (monitor labels were
/// already redacted by their own redactor; another pass is a no-op on them).
/// BUX-2 r1 (C2): an agent's id is the provider's `call_id`, so its display copy goes
/// through the same path with the session's known secrets as well.
fn bg_view(
    e: chela_tools::subagent::BgEntry,
    now: std::time::Instant,
    secrets: &chela_context::redactor::SecretRedactor,
) -> chela_transport::text::BgView {
    use chela_transport::text::{BgView, BgViewKind};
    let since = |t: std::time::Instant| now.saturating_duration_since(t);
    BgView {
        kind: match e.kind {
            chela_tools::subagent::BgKind::Agent => BgViewKind::Agent,
            chela_tools::subagent::BgKind::Monitor => BgViewKind::Monitor,
        },
        age: since(e.started),
        idle: (e.last_activity != e.started).then(|| since(e.last_activity)),
        id: chela_tools::monitor::display_label(&e.id, Some(secrets)),
        label: chela_tools::monitor::display_label(&e.label, Some(secrets)),
    }
}

/// chela#759: a running child as its live row shows it. The label and the last tool name
/// are model-controlled, so both take `bg_view`'s path (`display_label` with the session's
/// known secrets); the renderer cuts them after that, never before.
fn agent_view(
    c: chela_tools::subagent::ChildProgress,
    now: std::time::Instant,
    secrets: &chela_context::redactor::SecretRedactor,
) -> chela_transport::text::AgentView {
    chela_transport::text::AgentView {
        label: chela_tools::monitor::display_label(&c.label, Some(secrets)),
        background: c.background,
        tools: c.tools,
        last_tool: c
            .last_tool
            .map(|t| chela_tools::monitor::display_label(&t, Some(secrets))),
        age: now.saturating_duration_since(c.started),
    }
}

/// chela#759: a finished child's line data: the label by the same path, fixed status words.
fn agent_done_view(
    d: chela_tools::subagent::ChildDone,
    secrets: &chela_context::redactor::SecretRedactor,
) -> chela_transport::text::AgentDoneView {
    chela_transport::text::AgentDoneView {
        label: chela_tools::monitor::display_label(&d.label, Some(secrets)),
        background: d.background,
        tools: d.tools,
        took: d.took,
        cost: d.cost,
        status: d.status,
    }
}

/// chela#1059 item 9b: the wake arm's one decision — charge, emit the note, and say
/// whether the turn may run. Extracted from the REPL loop so the refusing path is
/// testable; behaviour is unchanged.
fn wake_gate(
    budget: Option<&chela_tools::budget::ProactiveBudget>,
    hub: &chela_kernel::wake::WakeHub,
    emitter: &StreamEmitter,
) -> bool {
    let (go, note) = proactive::charge_wake(budget, hub);
    if let Some(note) = note {
        emitter.emit_lossy(&note);
    }
    go
}

#[cfg(test)]
mod tests {
    #[test]
    fn hermetic_forces_the_ledger_digest_off() {
        use chela_kernel::config::LedgerDigestMode::{Off, On, Shadow};
        for (mode, hermetic, want, says) in [
            (Shadow, true, Off, true),
            (On, true, Off, true),
            (Off, true, Off, false),
            (Shadow, false, Shadow, false),
            (On, false, On, false),
        ] {
            let mut err = Vec::new();
            assert_eq!(
                crate::effective_ledger_digest(mode, hermetic, &mut err),
                want
            );
            assert_eq!(!err.is_empty(), says, "{mode:?} {hermetic}");
        }
    }

    #[test]
    fn hermetic_forces_the_ledger_watch_off_and_only_an_armed_proactive_session_watches() {
        use chela_kernel::config::LedgerWatchMode::{Off, On};
        for (mode, hermetic, want, says) in [
            (On, true, Off, true),
            (Off, true, Off, false),
            (On, false, On, false),
            (Off, false, Off, false),
        ] {
            let mut err = Vec::new();
            assert_eq!(
                crate::effective_ledger_watch(mode, hermetic, &mut err),
                want
            );
            assert_eq!(!err.is_empty(), says, "{mode:?} {hermetic}");
        }
        assert!(crate::ledger_watch_active(On));
        assert!(!crate::ledger_watch_active(Off), "off: no thread");
    }

    #[test]
    fn paid_budget_startup_warning_requires_a_cap_and_exposure() {
        use std::path::PathBuf;
        let mut ctx = chela_tools::file_ops::ConfinementContext {
            root: PathBuf::from("/workspace"),
            trusted_paths: vec![],
            paid_budget_dir: Some(PathBuf::from("/home/operator/.chela")),
            mailbox_root: None,
            mailbox_off: None,
        };
        assert!(super::paid_budget_warning(None, &ctx, false).is_none());
        assert!(super::paid_budget_warning(Some(50_000), &ctx, true).is_none());
        let warning = super::paid_budget_warning(Some(50_000), &ctx, false).unwrap();
        assert!(warning.contains("$0.050000") && warning.contains("modify the policy and ledger"));
        ctx.root = PathBuf::from("/home/operator");
        assert!(super::paid_budget_warning(Some(50_000), &ctx, true).is_some());
    }

    /// chela#43 P3-d2 (T14b): the env a worker child is rendered (`CHELA_TASK_BUDGET_USD` = the
    /// carve, the four `CHELA_PAID_BUDGET_*` policy keys) re-parses through the real startup
    /// config into a paid-budget ledger and the same task cap.
    #[test]
    fn t14b_worker_budget_env_builds_a_paid_budget_ledger_and_task_cap() {
        use chela_context::paid_budget::{micros_to_usd, BudgetMode};
        let _lock = test_env_lock();
        let tmp = tempfile::tempdir().expect("tempdir");
        let chela_home = tmp.path().join(".chela");
        let _home = EnvVarGuard::set("HOME", tmp.path());
        let _chela_home = EnvVarGuard::set("CHELA_HOME", &chela_home);
        let carve_micros = 250_i64;
        let carve = micros_to_usd(carve_micros);
        let _task = EnvVarGuard::set_str("CHELA_TASK_BUDGET_USD", &carve);
        let _mode = EnvVarGuard::set_str("CHELA_PAID_BUDGET_MODE", "warn");
        let _period = EnvVarGuard::set_str("CHELA_PAID_BUDGET_PERIOD", "month");
        let _usd = EnvVarGuard::set_str("CHELA_PAID_BUDGET_USD_PER_PERIOD", "10");
        let _warn = EnvVarGuard::set_str("CHELA_PAID_BUDGET_WARN_PERCENT", "[60, 90]");
        let config = chela_kernel::ChelaConfig::load().expect("config load");
        assert!(config.paid_budget_ledger().expect("ledger").is_some());
        assert_eq!(config.paid_budget().task_cap_micros, Some(carve_micros));
        assert_eq!(config.paid_budget().period_cap_micros, Some(10_000_000));
        assert_eq!(config.paid_budget().warn_percent, [60, 90]);
        assert_eq!(config.paid_budget().mode, BudgetMode::Warn);
    }

    /// chela#1433 r1 I4: the session root is pinned immediately after `--cwd` is applied
    /// (so the pin is that directory, before config or MCP startup run), with no `--cwd`
    /// it is pinned as launched, and a failed `--cwd` pins nothing. Mutant: pin in the
    /// framed loop after the build (this helper never pins).
    #[test]
    fn the_session_root_is_pinned_right_after_the_cwd_is_applied() {
        let calls = std::cell::RefCell::new(Vec::new());
        let run = |cwd: Option<&str>, chdir_ok: bool| {
            calls.borrow_mut().clear();
            let result = super::apply_cwd_and_pin(
                cwd,
                |dir| {
                    calls.borrow_mut().push(format!("chdir {dir}"));
                    if chdir_ok {
                        Ok(())
                    } else {
                        Err(std::io::Error::from(std::io::ErrorKind::NotFound))
                    }
                },
                || {
                    calls.borrow_mut().push("pin".to_string());
                    Ok(true)
                },
            );
            (result.is_ok(), calls.borrow().clone())
        };
        assert_eq!(
            run(Some("/w/x"), true),
            (true, vec!["chdir /w/x".to_string(), "pin".to_string()])
        );
        assert_eq!(run(None, true), (true, vec!["pin".to_string()]));
        assert_eq!(
            run(Some("/nope"), false),
            (false, vec!["chdir /nope".to_string()])
        );
        // A failed pin does not fail the build: reads refuse `root_unpinned` instead.
        let failed = super::apply_cwd_and_pin(None, |_| Ok(()), || Err(std::io::Error::other("x")));
        assert!(failed.is_ok());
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

    /// chela#1059 item 9b: the wake arm's decision is one function; a refused charge
    /// emits its note once, disarms the hub, and returns false so the arm `continue`s.
    #[test]
    fn wake_gate_refuses_and_notes() {
        use std::sync::{Arc, Mutex};

        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("lock").extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let out = Arc::new(Mutex::new(Vec::new()));
        let emitter =
            chela_transport::StreamEmitter::new(Box::new(Sink(Arc::clone(&out))), "test-agent");
        let hub = chela_kernel::wake::WakeHub::new(chela_kernel::wake::MIN_WAKE_GAP);
        hub.arm();
        let budget = chela_tools::budget::ProactiveBudget::new(chela_tools::budget::Limits {
            max_wakes: 0,
            ..Default::default()
        });
        assert!(!super::wake_gate(Some(&budget), &hub, &emitter));
        assert!(!hub.armed(), "a refused wake disarms the hub");
        let written = String::from_utf8(out.lock().expect("lock").clone()).expect("utf8");
        assert!(written.contains("budget_exhausted"), "{written}");
        assert!(written.contains("max_wakes 0 reached"), "{written}");

        // A budget that admits the wake: true, and exactly one charge event for it.
        let charged_out = Arc::new(Mutex::new(Vec::new()));
        let charged_emitter = chela_transport::StreamEmitter::new(
            Box::new(Sink(Arc::clone(&charged_out))),
            "test-agent",
        );
        let charged = chela_tools::budget::ProactiveBudget::new(chela_tools::budget::Limits {
            max_wakes: 2,
            ..Default::default()
        });
        let charged_hub = chela_kernel::wake::WakeHub::new(chela_kernel::wake::MIN_WAKE_GAP);
        charged_hub.arm();
        assert!(super::wake_gate(
            Some(&charged),
            &charged_hub,
            &charged_emitter
        ));
        let charged_written =
            String::from_utf8(charged_out.lock().expect("lock").clone()).expect("utf8");
        let charges: Vec<serde_json::Value> = charged_written
            .lines()
            .map(|line| serde_json::from_str(line).expect("one JSON event per line"))
            .filter(|event: &serde_json::Value| event["type"] == "budget_charge")
            .collect();
        assert_eq!(charges.len(), 1, "{charged_written}");
        assert_eq!(charges[0]["kind"], "wake");
        assert_eq!(charges[0]["spent"], 1);
        assert_eq!(charges[0]["max"], 2);

        // No budget: free, and nothing is emitted.
        let free = Arc::new(Mutex::new(Vec::new()));
        let free_emitter =
            chela_transport::StreamEmitter::new(Box::new(Sink(Arc::clone(&free))), "test-agent");
        assert!(super::wake_gate(None, &hub, &free_emitter));
        assert!(free.lock().expect("lock").is_empty());
    }

    impl super::Cli {
        fn parse(args: &[String]) -> Result<Self, String> {
            Self::parse_with_arm(args, &mut None, |_, _| Ok(()))
        }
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
                    None,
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
            None,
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
            None,
        );
        let (marker, input) = agent_bridge_touch(&root);
        let result = bridge.call_tool("bash", &input);
        assert!(
            matches!(result, chela_kernel::BridgeCallResult::PolicyDenied { .. }),
            "{result:?}"
        );
        assert!(!marker.exists(), "a policy-denied call never runs");
    }

    fn bash_requires_approval() -> chela_policy::TierPolicy {
        chela_policy::TierPolicy::new(
            [("bash".to_string(), chela_policy::ToolTier::RequireApproval)].into(),
            chela_policy::ToolTier::AutoAllow,
        )
    }

    /// chela#999 PR-5 (deviation 1): the propose layer sits outside the hooks, so an
    /// unattended call a PreToolUse hook denies stores no proposal; one it passes does.
    #[test]
    fn unattended_hook_deny_stores_no_proposal() {
        use super::{HookEngine, HookPolicyEngine, HooksSection, PolicyEngine};
        let root = agent_bridge_scratch("pr5-hook");
        let store =
            chela_context::SessionStore::open_or_create(&root.join("s.db"), "m", "/tmp/pr5-hook")
                .expect("store");
        let u = super::proposals::Unattended::always_unattended();
        assert!(u.attach(Some(&store)));
        let input = serde_json::json!({"command": "ls"});
        for (hook, rows) in [("exit 2", 0), ("exit 0", 1)] {
            let hooks = HookEngine::new(HooksSection {
                pre_tool_use: vec![agent_bridge_hook(hook.to_string())],
                ..HooksSection::default()
            });
            let policy = super::propose_wrap(
                Some(&u),
                Box::new(HookPolicyEngine::new(
                    Box::new(bash_requires_approval()),
                    hooks,
                )),
            );
            let decision = policy.check("bash", &input, None);
            assert!(
                matches!(decision, chela_policy::PolicyDecision::Deny { .. }),
                "{decision:?}"
            );
            let stored = store
                .proposal_book()
                .expect("book")
                .list()
                .expect("list")
                .len();
            assert_eq!(stored, rows, "{hook}: {decision:?}");
        }
    }

    /// chela#999 PR-5: the agent/ bridge is wrapped too: an unattended approval-needing
    /// call is stored as a proposal and never runs.
    #[test]
    fn unattended_agent_bridge_proposes_and_never_runs() {
        use super::{Arc, ChelaToolExecutor, HookEngine, HooksSection, PolicyContext};
        use chela_kernel::BridgeToolHandler as _;
        let root = agent_bridge_scratch("pr5-bridge");
        let store =
            chela_context::SessionStore::open_or_create(&root.join("s.db"), "m", "/tmp/pr5-bridge")
                .expect("store");
        let u = super::proposals::Unattended::always_unattended();
        assert!(u.attach(Some(&store)));
        let mut bridge = super::build_agent_bridge(
            ChelaToolExecutor::new(),
            Box::new(bash_requires_approval()),
            &HookEngine::new(HooksSection::default()),
            PolicyContext::default(),
            Arc::new(chela_kernel::approval::ApprovalChannel::default()),
            Some(&u),
        );
        let (marker, input) = agent_bridge_touch(&root);
        let result = bridge.call_tool("bash", &input);
        assert!(
            format!("{result:?}").contains("proposed, not executed (proposal #1)"),
            "{result:?}"
        );
        assert!(!marker.exists(), "a proposal never runs");
        assert_eq!(
            store
                .proposal_book()
                .expect("book")
                .list()
                .expect("list")
                .len(),
            1
        );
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

    fn spawn_tier_case(profile: Option<&str>, tool: &str, tiers: chela_policy::TierPolicy) {
        let enabled = [tool.to_owned()].into_iter().collect();
        assert_eq!(
            super::spawn_approval_tools(
                &enabled,
                &super::policy_base_chain(profile, tiers, Box::new(super::AllowAllPolicy), None)
            ),
            enabled
        );
    }

    #[test]
    fn t_a2_default_tier_counts() {
        spawn_tier_case(
            None,
            "read_file",
            chela_policy::TierPolicy::new(
                Default::default(),
                chela_policy::ToolTier::RequireApproval,
            ),
        );
    }

    #[test]
    fn t_a2_bash_alias_counts() {
        spawn_tier_case(
            None,
            "monitor_start",
            chela_policy::TierPolicy::new(
                [("bash".into(), chela_policy::ToolTier::RequireApproval)].into(),
                chela_policy::ToolTier::AutoAllow,
            ),
        );
    }

    #[test]
    fn t_a2_profile_tier_counts() {
        spawn_tier_case(
            Some("review"),
            "bash",
            chela_policy::TierPolicy::new(Default::default(), chela_policy::ToolTier::AutoAllow),
        );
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
            None,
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
            None,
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

    /// chela#1288 F1: the call the kernel reports as flat (OpenCode Go) is counted at cost 0 in
    /// the ledger that feeds task_end / turn_end / process_end, through the observer the kernel
    /// actually calls (`on_provider_call`, also for a failed call and through the composite);
    /// the same model on a metered call stays priced, and a flat call is not "unpriced".
    #[test]
    fn flat_call_costs_zero_in_the_ledger_and_metered_stays_priced() {
        use chela_kernel::TurnObserver;
        let call = chela_context::TokenUsage {
            input_tokens: 1_000_000,
            ..Default::default()
        };
        let observer = || super::StreamObserver {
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
        let model = Some("claude-sonnet-5-5");

        let mut flat = observer();
        flat.on_provider_call(Some(1), model, false, Some(&call), true);
        flat.on_provider_call(None, model, true, None, true);
        let (usage, cost) = flat.usage.end_task();
        assert_eq!(cost, Some(0.0), "{usage:?}");
        let usage = usage.expect("two calls counted");
        assert_eq!((usage.unpriced_calls, usage.usage_missing_calls), (0, 1));
        assert_eq!(flat.usage.process().1, Some(0.0));

        let mut metered = observer();
        metered.on_provider_call(Some(1), model, false, Some(&call), false);
        assert!(metered.usage.end_task().1.is_some_and(|c| c > 1.0));
        // The legacy entry point is metered.
        let mut legacy = observer();
        legacy.on_provider_usage(Some(1), model, false, Some(&call));
        assert!(legacy.usage.end_task().1.is_some_and(|c| c > 1.0));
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
        exit_outcome_for_turn_error, handle_goal_command, known_credential_paths,
        path_might_hold_credentials, resolve_format, resolve_policy_choice,
        run_turn_catching_panic, status_for, stop_reason_for, today, truncate_prompt,
        validate_result_path, Cli, CommonOptions, LineAction, OneShotOptions, OutputFormat,
        PolicyChoice, TurnEnd, PROMPT_LOG_LIMIT,
    };
    use super::{call_cost_usd, UsageLedger};
    use super::{error_result, fresh_allowed, missing_session_proof, select_session_store};
    use chela_context::SessionStore;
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

    #[cfg(unix)]
    #[test]
    fn t35_cli_replay_event_order_runs() {
        spawn_replay(false, false, false);
    }

    #[cfg(unix)]
    #[test]
    fn t35_cli_replay_event_order_denied() {
        spawn_replay(true, false, false);
    }

    #[cfg(unix)]
    #[test]
    fn t35_cli_replay_runs_while_unattended() {
        spawn_replay(false, true, false);
    }

    #[cfg(unix)]
    #[test]
    fn t35_cli_replay_without_grant_reproposes() {
        spawn_replay(false, true, true);
    }

    /// The parent ceiling the spawn tests run under: `read_file`, `bash`, `agent`; `bash`
    /// needs approval; `child` (a fake chela) approved.
    #[cfg(unix)]
    fn test_ceiling(child: &std::path::Path) -> chela_kernel::capability::Ceiling {
        let caps = chela_kernel::capability::Capabilities {
            tools: ["read_file".into(), "bash".into(), "agent".into()].into(),
            policy: chela_kernel::capability::PolicyLevel::AllowAll,
            policy_explicit: false,
            profile: None,
            trusted_paths: vec![],
            task_state_root: None,
            ping_reply_root: None,
            sandbox: None,
            gh_flags: vec![],
            tmux_flags: vec![],
            approval_tools: ["bash".into()].into(),
            attended: false,
            subscription_auth: false,
            session_id: None,
        };
        let ceiling =
            chela_kernel::capability::Ceiling::new(caps, chela_tools::agent_defs::chela_tool_name);
        ceiling
            .with_programs(&[child.to_owned()])
            .expect("absolute")
    }

    #[cfg(unix)]
    fn spawn_replay(deny: bool, always_unattended: bool, different_input: bool) {
        use chela_kernel::{ApiClient, ApiRequest, RuntimeError, StreamOutcome, ToolExecutor};
        use chela_policy::{TierPolicy, ToolTier};
        use chela_tools::budget::ProactiveBudget;
        use chela_tools::subagent::{SubagentContext, STALL};
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        struct NoApi;
        impl ApiClient for NoApi {
            fn stream(&mut self, _: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                panic!("proposal must not call the model")
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let child = dir.path().join("child");
        std::fs::write(&child, "#!/bin/sh\nwhile [ $# -gt 0 ]; do\nif [ \"$1\" = --result ]; then printf '{\"summary\":\"replayed\"}' > \"$2\"; fi\nshift\ndone\n").unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store =
            chela_context::SessionStore::open_or_create(&dir.path().join("s.db"), "m", "/tmp")
                .unwrap();
        let unattended = if always_unattended {
            super::proposals::Unattended::always_unattended()
        } else {
            super::proposals::Unattended::after_idle(60)
        };
        assert!(unattended.attach(Some(&store)));
        let recorder = Arc::new(EventRecorder::new());
        let emitter =
            chela_transport::StreamEmitter::new(Box::new(WriteInto(recorder.clone())), "test");
        let budget = Arc::new(ProactiveBudget::new(Default::default()));
        let spawn_context = || SubagentContext {
            chela_bin: child.clone(),
            parent_model: "m".into(),
            parent_agent_id: "p".into(),
            ceiling: test_ceiling(&child),
            registry: Default::default(),
            stall: STALL,
            caller_timeout_floor: STALL,
            logs_dir: Some(dir.path().into()),
            cancel: None,
            on_note: Some(super::subagent_event_sink(
                emitter.clone(),
                None,
                chela_context::redactor::SecretRedactor::new(&Default::default()),
            )),
            background: Arc::default(),
            budget: Some(budget.clone()),
            attendance: Some(unattended.spawn_attendance()),
        };
        let mut tool = chela_tools::ChelaToolExecutor::new().with_subagents(spawn_context());
        let input = r#"{"subagent_type":"fork","description":"d","prompt":"p"}"#;
        if !always_unattended {
            unattended.expire_attendance();
        }
        let out = tool.execute_call("unattended", "agent", input).unwrap();
        let rows = store.proposal_book().unwrap().list().unwrap();
        assert_eq!(rows.len(), 1);
        let id = rows[0].id;
        assert_eq!(out, format!("proposed, not executed (proposal #{id})"));
        assert_eq!(budget.spent().spawns, 0);
        let invalid = tool.execute_call("invalid", "agent", "{");
        assert!(invalid.is_err());
        assert_eq!(budget.spent().spawns, 0);
        let tier = if deny {
            ToolTier::Forbidden
        } else {
            ToolTier::RequireApproval
        };
        let policy = unattended.wrap(Box::new(TierPolicy::new(
            [("agent".into(), tier)].into(),
            ToolTier::AutoAllow,
        )));
        let observer = super::StreamObserver {
            emitter: emitter.clone(),
            context_gauge: Arc::default(),
            usage: Default::default(),
            redactor: chela_context::redactor::SecretRedactor::new(&Default::default()),
            partial: None,
            wire_emitted: false,
        };
        let mut rt = chela_kernel::ConversationRuntime::new(
            chela_context::Session::new(),
            NoApi,
            tool,
            policy,
            vec![],
        )
        .with_observer(Box::new(observer));
        let mut command = |line: &str| {
            let arg = super::proposals::proposals_arg(line).unwrap();
            super::proposals::command(
                arg,
                &unattended,
                |id, name, input| {
                    if different_input {
                        // Dispatch directly so the independent policy pass cannot mask
                        // SpawnReplay's rejection of a different payload for the same ID.
                        let mut changed: serde_json::Value = serde_json::from_str(input).unwrap();
                        changed["prompt"] = serde_json::json!("different prompt");
                        let output = Arc::new(spawn_context())
                            .dispatch(&format!("proposal-{id}"), &changed.to_string())
                            .unwrap();
                        chela_kernel::ApprovedOutcome::Ran { ok: true, output }
                    } else {
                        super::proposals::Unattended::replay(&mut rt, id, name, input)
                    }
                },
                str::to_string,
            )
        };
        command(&format!("/proposals show {id}"));
        let out = command(&format!("/proposals approve {id}"));
        assert!(rt.session().messages.is_empty());
        let rows = store.proposal_book().unwrap().list().unwrap();
        if different_input {
            assert_eq!(rows.len(), 2, "{out}");
            assert_eq!(rows[0].id, id);
            assert_eq!(rows[0].status, "refused");
            assert_eq!(rows[1].status, "open");
            let mut expected: serde_json::Value = serde_json::from_str(&rows[0].input).unwrap();
            expected["prompt"] = serde_json::json!("different prompt");
            assert_eq!(rows[1].input, expected.to_string());
            assert_eq!(budget.spent().spawns, 0);
            assert_eq!(
                recorder.types(),
                ["spawn_decision", "spawn_decision", "spawn_decision"]
            );
            let replay = recorder.events().last().unwrap();
            assert_eq!(replay["attempt_id"], format!("proposal-{id}"));
            assert_eq!(replay["downgraded_to"], "proposal");
            return;
        }
        assert_eq!(rows.len(), 1, "replay must not create another proposal");
        assert_eq!(rows[0].id, id);
        assert_eq!(rows[0].status, if deny { "refused" } else { "executed" });
        assert_eq!(budget.spent().spawns, if deny { 0 } else { 1 });
        let events: Vec<_> = recorder.events().collect();
        assert_eq!(events[0]["type"], "spawn_decision");
        assert_eq!(events[0]["downgraded_to"], "proposal");
        assert_eq!(events[0]["attempt_id"], "unattended");
        assert_eq!(events[0]["source"], "model");
        assert_eq!(events[0]["chosen"], "fork");
        assert_eq!(events[0]["reason"], "unattended");
        assert_eq!(events[1]["type"], "spawn_decision");
        assert_eq!(events[1]["downgraded_to"], "refused");
        assert_eq!(events[1]["attempt_id"], "invalid");
        assert_eq!(events[1]["reason"], "invalid_input");
        assert_eq!(events[2]["type"], "policy_evaluated");
        if deny {
            assert!(out.contains("refused"));
            assert_eq!(
                recorder.types(),
                [
                    "spawn_decision",
                    "spawn_decision",
                    "policy_evaluated",
                    "policy_block"
                ]
            );
        } else {
            assert!(
                out.contains("executed") && out.contains("replayed"),
                "{out}"
            );
            assert_eq!(
                recorder.types(),
                [
                    "spawn_decision",
                    "spawn_decision",
                    "policy_evaluated",
                    "spawn_decision",
                    "budget_charge",
                    "subagent_start",
                    "subagent_end"
                ]
            );
            assert_eq!(events[3]["attempt_id"], format!("proposal-{id}"));
            assert_eq!(events[3]["source"], "model");
            assert_eq!(events[3]["downgraded_to"], "subagent");
            assert_eq!(events[3]["reason"], "fork_unavailable");
            assert_eq!(events[4]["call_id"], events[3]["attempt_id"]);
            assert_eq!(events[5]["call_id"], events[3]["attempt_id"]);
            assert_eq!(events[6]["call_id"], events[3]["attempt_id"]);
        }
    }

    /// chela#999 b2: a runner wired to an event recorder, with a child that always succeeds.
    #[cfg(unix)]
    fn fanout_runner(
        dir: &std::path::Path,
        max_spawns: u32,
        attendance: Option<chela_tools::subagent::SpawnAttendance>,
    ) -> (
        chela_tools::subagent::SubagentContext,
        std::sync::Arc<EventRecorder>,
        chela_transport::StreamEmitter,
        std::sync::Arc<chela_tools::budget::ProactiveBudget>,
    ) {
        use chela_tools::budget::{Limits, ProactiveBudget};
        use chela_tools::subagent::{Background, SubagentContext, STALL};
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;
        let child = dir.join("child");
        std::fs::write(&child, "#!/bin/sh\nwhile [ $# -gt 0 ]; do\nif [ \"$1\" = --result ]; then printf '{\"summary\":\"done\"}' > \"$2\"; fi\nshift\ndone\n").unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o700)).unwrap();
        let recorder = Arc::new(EventRecorder::new());
        let emitter =
            chela_transport::StreamEmitter::new(Box::new(WriteInto(recorder.clone())), "test");
        let budget = Arc::new(ProactiveBudget::new(Limits {
            max_spawns,
            ..Limits::default()
        }));
        let ctx = SubagentContext {
            chela_bin: child.clone(),
            parent_model: "m".into(),
            parent_agent_id: "p".into(),
            ceiling: test_ceiling(&child),
            registry: Default::default(),
            stall: STALL,
            caller_timeout_floor: STALL,
            logs_dir: Some(dir.into()),
            cancel: None,
            on_note: Some(super::subagent_event_sink(
                emitter.clone(),
                None,
                chela_context::redactor::SecretRedactor::new(&Default::default()),
            )),
            // Three run at once, so items 3 and 4 are queued and gated at their start.
            background: Arc::new(Background::with_limits(3, 8)),
            budget: Some(budget.clone()),
            attendance,
        };
        (ctx, recorder, emitter, budget)
    }

    #[cfg(unix)]
    const FAN5: &str = r#"{"subagent_type":"fork","description":"d","prompt":"p","items":["a","b","c","d","e"],"run_in_background":true}"#;

    /// T-ORDER-FANOUT: per `<call_id>#<i>`, one spawn_decision before its charge and start;
    /// a refused item (active or queued) has neither.
    #[cfg(unix)]
    #[test]
    fn t_order_fanout_events() {
        let dir = tempfile::tempdir().unwrap();
        let (ctx, recorder, _, budget) = fanout_runner(dir.path(), 3, None);
        let ctx = std::sync::Arc::new(ctx);
        ctx.dispatch("fan", FAN5).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !ctx.background.has_done() && std::time::Instant::now() < deadline {
            ctx.background.wait(std::time::Duration::from_millis(200));
        }
        let notices = ctx.background.take();
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(
            notices[0].starts_with(
                "Fan-out round fan (fork) finished: spawned=5 ok=3 failed=0 refused=2"
            ),
            "{notices:?}"
        );
        let events: Vec<serde_json::Value> = recorder.events().collect();
        for i in 0..5 {
            let id = format!("fan#{i}");
            let at = |ty: &str, key: &str| -> Vec<usize> {
                (0..events.len())
                    .filter(|&n| events[n]["type"] == ty && events[n][key] == id.as_str())
                    .collect()
            };
            let decision = at("spawn_decision", "attempt_id");
            assert_eq!(decision.len(), 1, "{id}: {events:?}");
            let (charge, start) = (
                at("budget_charge", "call_id"),
                at("subagent_start", "call_id"),
            );
            if i < 3 {
                assert_eq!((charge.len(), start.len()), (1, 1), "{id}: {events:?}");
                assert!(
                    decision[0] < charge[0] && charge[0] < start[0],
                    "{id}: {events:?}"
                );
            } else {
                assert!(charge.is_empty() && start.is_empty(), "{id}: {events:?}");
                assert_eq!(events[decision[0]]["downgraded_to"], "refused");
                assert_eq!(events[decision[0]]["reason"], "budget");
            }
        }
        assert_eq!(budget.spent().spawns, 3);
    }

    /// T-OUTERBATCH (B9): outer `agent` = RequireApproval while unattended stores the whole
    /// batch as one canonical row; nothing reaches the spawn gate; approve is refused.
    #[cfg(unix)]
    #[test]
    fn t_fanout_outer_policy_whole_batch() {
        check_fanout_outer_policy(true);
    }

    /// T-OUTERBATCH (B10): without an explicit background flag, replay fails validation.
    #[cfg(unix)]
    #[test]
    fn t_fanout_outer_policy_whole_batch_omitted_flag() {
        check_fanout_outer_policy(false);
    }

    #[cfg(unix)]
    fn check_fanout_outer_policy(background: bool) {
        use chela_kernel::{ApiClient, ApiRequest, AssistantEvent, RuntimeError, StreamOutcome};
        use chela_policy::{TierPolicy, ToolTier};
        struct Script(Vec<Vec<AssistantEvent>>);
        impl ApiClient for Script {
            fn stream(&mut self, _: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                if self.0.is_empty() {
                    return Err(RuntimeError::new("script exhausted"));
                }
                Ok(StreamOutcome {
                    events: self.0.remove(0),
                    provider_finished: true,
                })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store =
            chela_context::SessionStore::open_or_create(&dir.path().join("s.db"), "m", "/tmp")
                .unwrap();
        let unattended = super::proposals::Unattended::always_unattended();
        assert!(unattended.attach(Some(&store)));
        let (ctx, recorder, emitter, budget) =
            fanout_runner(dir.path(), 5, Some(unattended.spawn_attendance()));
        let policy = unattended.wrap(Box::new(TierPolicy::new(
            [("agent".into(), ToolTier::RequireApproval)].into(),
            ToolTier::AutoAllow,
        )));
        let mut batch = FAN5.replace(r#","d","e""#, "");
        if !background {
            batch = batch.replace(",\"run_in_background\":true", "");
        }
        let script = Script(vec![
            vec![
                AssistantEvent::ToolUse {
                    id: "batch".into(),
                    name: "agent".into(),
                    input: batch,
                },
                AssistantEvent::MessageStop,
            ],
            vec![
                AssistantEvent::TextDelta("noted".into()),
                AssistantEvent::MessageStop,
            ],
        ]);
        let mut rt = chela_kernel::ConversationRuntime::new(
            chela_context::Session::new(),
            script,
            chela_tools::ChelaToolExecutor::new().with_subagents(ctx),
            policy,
            vec![],
        )
        .with_observer(Box::new(super::StreamObserver {
            emitter,
            context_gauge: std::sync::Arc::default(),
            usage: Default::default(),
            redactor: chela_context::redactor::SecretRedactor::new(&Default::default()),
            partial: None,
            wire_emitted: false,
        }));
        rt.run_turn("fan out").unwrap();
        let rows = store.proposal_book().unwrap().list().unwrap();
        assert_eq!(rows.len(), 1);
        let row: serde_json::Value = serde_json::from_str(&rows[0].input).unwrap();
        assert_eq!(row.to_string(), rows[0].input, "canonical");
        assert_eq!(row["items"].as_array().unwrap().len(), 3);
        assert_eq!(
            row.get("run_in_background"),
            background.then_some(&serde_json::Value::Bool(true))
        );
        let launched = |types: Vec<String>| {
            types
                .iter()
                .any(|t| t == "subagent_start" || t == "budget_charge")
        };
        assert!(!recorder.types().iter().any(|t| t == "spawn_decision"));
        assert!(!launched(recorder.types()), "{:?}", recorder.types());
        assert_eq!(budget.spent().spawns, 0);
        let id = rows[0].id;
        let mut command = |line: &str| {
            super::proposals::command(
                super::proposals::proposals_arg(line).unwrap(),
                &unattended,
                |id, name, input| super::proposals::Unattended::replay(&mut rt, id, name, input),
                str::to_string,
            )
        };
        command(&format!("/proposals show {id}"));
        let out = command(&format!("/proposals approve {id}"));
        let rows = store.proposal_book().unwrap().list().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, id);
        assert_eq!(rows[0].input, row.to_string());
        let decisions: Vec<_> = recorder
            .events()
            .filter(|event| event["type"] == "spawn_decision")
            .collect();
        if background {
            assert!(out.contains("proposal.background"), "{out}");
            assert_eq!(rows[0].status, "refused");
            assert!(decisions.is_empty(), "{decisions:?}");
        } else {
            assert!(
                out.contains("items requires run_in_background: true"),
                "{out}"
            );
            assert_eq!(rows[0].status, "failed");
            assert_eq!(decisions.len(), 1, "{decisions:?}");
            assert_eq!(decisions[0]["reason"], "invalid_input");
        }
        assert!(!launched(recorder.types()), "{:?}", recorder.types());
        assert_eq!(budget.spent().spawns, 0);
    }

    fn prompt_sections() -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();
        chela_kernel::load_system_prompt(
            dir.path(),
            "2026-11-30",
            "linux",
            "",
            "m",
            chela_kernel::InstructionScope::Hermetic,
        )
        .unwrap()
    }

    /// T37: with the `agent` tool off the system prompt is unchanged, byte for byte.
    #[test]
    fn t37_prompt_agent_off_identical() {
        let base = prompt_sections();
        let (off, notice) = super::with_spawn_policy(base.clone(), false);
        assert_eq!(notice, None);
        assert_eq!(off.concat().as_bytes(), base.concat().as_bytes());
        assert_eq!(off, base);
        assert!(!off.iter().any(|s| s == chela_kernel::SPAWN_POLICY));
    }

    /// chela#1191: no boundary: the policy is still installed (at the end) and the notice says so.
    #[test]
    fn t37_prompt_without_boundary_appends_policy_and_says_so() {
        let sections: Vec<String> = vec!["static instructions".into(), "dynamic content".into()];
        let (on, notice) = super::with_spawn_policy(sections.clone(), true);
        assert_eq!(on[..2], sections[..]);
        assert_eq!(on.len(), 3);
        assert_eq!(on[2], chela_kernel::SPAWN_POLICY);
        assert!(
            notice.is_some_and(|n| n.starts_with("[agents] ") && n.contains("no dynamic boundary"))
        );
        let (off, notice) = super::with_spawn_policy(sections.clone(), false);
        assert_eq!((off, notice), (sections, None));
    }

    /// T37: with it on, the table sits right before the boundary and nothing after moved.
    #[test]
    fn t37_prompt_agent_on_table_before_boundary() {
        let base = prompt_sections();
        let at = base
            .iter()
            .position(|s| s == chela_kernel::SYSTEM_PROMPT_DYNAMIC_BOUNDARY)
            .unwrap();
        let (on, notice) = super::with_spawn_policy(base.clone(), true);
        assert_eq!(notice, None);
        assert_eq!(on[..at], base[..at]);
        assert_eq!(on[at], chela_kernel::SPAWN_POLICY);
        assert_eq!(on[at + 1..], base[at..]);
        assert!(chela_kernel::SPAWN_POLICY.starts_with("# Spawn decision policy"));
        assert!(chela_kernel::SPAWN_POLICY.ends_with(
            "The harness may narrow your choice (fork→subagent, →proposal, →refused); a refusal names its reason."
        ));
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
            displays: Default::default(),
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
            displays: Default::default(),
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

    /// chela#1011 UX5b (B3/B5): only plain-line `--interactive` with text output gets the
    /// nudge. The env is read, never set (parallel tests), so B3 compares against the pure fn.
    #[test]
    fn intent_nudge_is_set_only_for_plain_interactive_text() {
        let env = std::env::var_os("CHELA_INTENT_NUDGE");
        let nudge = |argv: &[&str]| match Cli::parse(&args(argv)) {
            Ok(Cli::Interactive(options)) => options.intent_nudge,
            other => panic!("expected Interactive for {argv:?}, got {other:?}"),
        };
        let on = crate::intent_nudge::parse_env(env.as_deref()) != crate::intent_nudge::Nudge::Off;
        assert_eq!(
            nudge(&["--interactive", "--output-format", "text"]),
            on,
            "B3"
        );
        let stream = ["--interactive", "--output-format", "stream-json"];
        assert!(!nudge(&stream), "B5 explicit stream-json");
        // chela#1086 M1: the bare `--interactive` default follows the test host's TTY, so
        // B5's default case is pinned on the pure resolver instead.
        assert!(
            !crate::intent_nudge::intent_nudge_applies(true, false, false, None),
            "B5 stream-json default"
        );
        let framed = [
            "--interactive",
            "--input-format",
            "stream-json",
            "--output-format",
            "text",
        ];
        assert!(!nudge(&framed), "B4 framed");
    }

    /// chela#1011 UX5b (B6/B7): `-p` runs (incl. `--result`, `--tools`, `--system-prompt-file`)
    /// parse as one-shot, whose `CommonOptions` are built with `intent_nudge: false`; the
    /// child-only flags are refused on `--interactive`.
    #[test]
    fn intent_nudge_never_reaches_one_shot_or_children() {
        for argv in [
            &["-p", "x", "--output-format", "text"][..],
            &["-p", "x", "--output-format", "stream-json"][..],
            &["-p", "x", "--output-format", "text", "--result", "r.json"][..],
            &["-p", "x", "--tools", "bash"][..],
            &["-p", "x", "--system-prompt-file", "s.md"][..],
        ] {
            let parsed = Cli::parse(&args(argv));
            assert!(
                matches!(parsed, Ok(Cli::OneShot(_))),
                "{argv:?}: {parsed:?}"
            );
        }
        for flag in [
            &["--tools", "bash"][..],
            &["--system-prompt-file", "s.md"][..],
        ] {
            let argv = [&["--interactive", "--output-format", "text"][..], flag].concat();
            assert!(Cli::parse(&args(&argv)).is_err(), "{argv:?}");
        }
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

    /// chela#1192 K4: a kernel note is one non-fatal `error` event (redacted), never tool
    /// output; through a `CompositeObserver` both halves get it (chela#627 wrapper trap).
    #[test]
    fn stream_observer_kernel_note_is_a_nonfatal_error() {
        use chela_kernel::TurnObserver;
        fn wire(recorder: &EventRecorder) -> Vec<(String, String, bool, String)> {
            recorder
                .events()
                .map(|e| {
                    (
                        e["type"].as_str().unwrap_or_default().to_string(),
                        e["code"].as_str().unwrap_or_default().to_string(),
                        e["fatal"].as_bool().unwrap_or(true),
                        e["message"].as_str().unwrap_or_default().to_string(),
                    )
                })
                .collect()
        }
        let known = format!("plain{}", "z".repeat(20));
        let (mut on, recorder) = redacting_stream_observer(&[("K", &known)], None);
        on.on_kernel_note("goal_nudge", &format!("note text {known}"));
        assert_eq!(
            wire(&recorder),
            vec![(
                "error".to_string(),
                "goal_nudge".to_string(),
                false,
                "note text [REDACTED:K]".to_string()
            )]
        );

        #[derive(Default)]
        struct Notes(std::rc::Rc<std::cell::RefCell<Vec<(String, String)>>>);
        impl TurnObserver for Notes {
            fn on_kernel_note(&mut self, code: &str, message: &str) {
                self.0.borrow_mut().push((code.into(), message.into()));
            }
        }
        let (stream, recorder) = redacting_stream_observer(&[], None);
        let notes = Notes::default();
        let seen = std::rc::Rc::clone(&notes.0);
        let mut composite = super::CompositeObserver {
            a: Box::new(stream),
            b: Box::new(notes),
        };
        composite.on_kernel_note("unplanned_edit_warning", "edit note");
        assert_eq!(
            wire(&recorder),
            vec![(
                "error".to_string(),
                "unplanned_edit_warning".to_string(),
                false,
                "edit note".to_string()
            )]
        );
        assert_eq!(
            *seen.borrow(),
            vec![(
                "unplanned_edit_warning".to_string(),
                "edit note".to_string()
            )]
        );
    }

    /// chela#1295 (B50 site): a kernel note goes through the emitter's scrub, so it is one
    /// control/bidi-free line and carries no `class`.
    #[test]
    fn kernel_note_is_flattened_to_one_scrubbed_line() {
        let (mut on, recorder) = redacting_stream_observer(&[], None);
        chela_kernel::TurnObserver::on_kernel_note(
            &mut on,
            "goal_nudge",
            "line one\n\u{1b}[2Jline two\u{202e} sk-ant-api03-AbCdEfGhIjKlMnOpQrStUv",
        );
        let events: Vec<serde_json::Value> = recorder.events().collect();
        assert_eq!(events.len(), 1);
        assert_eq!(
            (events[0]["message"].clone(), events[0].get("kind").cloned()),
            (
                serde_json::json!("line one [2Jline two [REDACTED:api-key]"),
                None
            )
        );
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
        on.on_text_delta("block one");
        on.on_text_block_end();
        // Nothing emitted before the boundary; the block end releases the text, and only its
        // `wire_emitted` lets the discard reset (chela#1209 M1).
        on.on_text_discard();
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
                ("message_delta".to_string(), "block one".to_string()),
                ("message_delta_reset".to_string(), String::new()),
            ]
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

    /// PR #1353 r11 (I1): a Thai password (vowel and tone marks are zero-width) that a TAB
    /// splits in a tool input is masked on the tool-call display path
    /// (`TextObserver::on_tool_call`: `fold_tool_input`, then `redact_tool_input`), as on main.
    #[test]
    fn tool_input_display_masks_a_tab_split_thai_password() {
        let red = redactor_knowing("ที่ลับpass77");
        for input in [
            r#"{"command":"mysql -pที่ล\tับpass77"}"#,
            r#"{"command":"mysql -pที่ลับ\rpass77 -e x"}"#,
            "{\"command\":\"mysql -pที่\u{2028}ลับpass77\"}",
        ] {
            let shown = super::redact_tool_input(&red, &super::fold_tool_input(&red, input));
            let v: serde_json::Value = serde_json::from_str(&shown).expect("valid JSON");
            let command = v["command"].as_str().unwrap_or_default();
            assert!(command.starts_with("mysql -p[REDACTED:"), "{shown}");
            for leak in ["ลับ", "pass77"] {
                assert!(!command.contains(leak), "{leak} in {shown}");
            }
        }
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

    /// B65 S3 (#1352): a `ghp_`-shaped tool-call id is masked on the stream-json wire.
    #[test]
    fn stream_json_tool_call_id_and_name_are_redacted() {
        use chela_kernel::TurnObserver;
        let ghp = format!("ghp_{}", "L".repeat(36));
        let (mut observer, recorder) = redacting_stream_observer(&[], None);
        observer.on_tool_call(&ghp, &format!("bash-{ghp}"), "{}");
        observer.on_tool_result(&ghp, "ok", false);
        let wire = recorder
            .events()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!wire.contains(&ghp), "{wire}");
        assert!(wire.contains("[REDACTED:github-token]"), "{wire}");
    }

    /// B65 review r1 S3a: two different token-shaped tool-call ids do not collapse to one
    /// marker. Each becomes `[REDACTED:id-<8 hex>]`, the first 8 hex of SHA-256 of the raw
    /// id, and the same raw id maps to the same placeholder on `tool_call` and `tool_result`.
    /// An id the redactor leaves unchanged stays itself.
    #[test]
    fn redacted_tool_call_ids_stay_unique_and_correlate() {
        use chela_kernel::TurnObserver;
        let a = format!("ghp_{}", "A".repeat(36));
        let b = format!("ghp_{}", "B".repeat(36));
        let (mut observer, recorder) = redacting_stream_observer(&[], None);
        observer.on_tool_call(&a, "bash", "{}");
        observer.on_tool_result(&a, "ok", false);
        observer.on_tool_call(&b, "bash", "{}");
        observer.on_tool_result(&b, "ok", false);
        observer.on_tool_call("plain-id", "bash", "{}");
        let events: Vec<serde_json::Value> = recorder.events().collect();
        let id_of = |n: usize| events[n]["id"].as_str().unwrap().to_string();
        let (call_a, result_a, call_b, result_b) = (id_of(0), id_of(1), id_of(2), id_of(3));
        assert_eq!(call_a, result_a, "{events:?}");
        assert_eq!(call_b, result_b, "{events:?}");
        assert_ne!(call_a, call_b, "two ids collapsed: {events:?}");
        for id in [&call_a, &call_b] {
            assert!(
                id.starts_with("[REDACTED:id-") && id.ends_with(']') && id.len() == 22,
                "{id}"
            );
            assert!(id[13..21].chars().all(|c| c.is_ascii_hexdigit()), "{id}");
        }
        assert!(!events.iter().any(|e| {
            let line = e.to_string();
            line.contains(&a) || line.contains(&b)
        }));
        assert_eq!(id_of(4), "plain-id");
        assert_eq!(call_a, super::wire_id(&observer.redactor, &a));
    }

    /// B65 review r1 S3b: a token-shaped subagent `call_id` and `attempt_id` use the same
    /// placeholder as the parent's `tool_call` id, so the lifecycle events still correlate.
    #[test]
    fn subagent_ids_use_the_tool_call_placeholder() {
        use chela_kernel::TurnObserver;
        use chela_tools::spawn_gate::{Chosen, Decision, Down};
        use chela_tools::subagent::SubagentNote;
        let id = format!("ghp_{}", "C".repeat(36));
        let (mut observer, recorder) = redacting_stream_observer(&[], None);
        observer.on_tool_call(&id, "agent", "{}");
        let redactor = chela_context::redactor::SecretRedactor::new(&Default::default());
        let sink = super::subagent_event_sink(observer.emitter.clone(), None, redactor);
        sink(SubagentNote::Decision {
            attempt_id: id.clone(),
            source: "model",
            decision: Decision {
                chosen: Chosen::Subagent,
                downgraded_to: Down::None,
                reason: "allowed",
            },
        })
        .unwrap();
        sink(SubagentNote::BudgetCharge {
            call_id: id.clone(),
            kind: "spawn",
            spent: 1,
            max: 4,
        })
        .unwrap();
        sink(SubagentNote::Start {
            call_id: id.clone(),
            subagent_type: "explore".into(),
            model: "m".into(),
            child_agent_id: "child".into(),
        })
        .unwrap();
        sink(SubagentNote::End {
            call_id: id.clone(),
            status: "ok",
            duration_secs: 0.1,
            cost_usd: None,
            child_log: None,
        })
        .unwrap();
        let events: Vec<serde_json::Value> = recorder.events().collect();
        let parent = events[0]["id"].as_str().unwrap();
        assert!(parent.starts_with("[REDACTED:id-"), "{events:?}");
        assert_eq!(events[1]["attempt_id"], parent, "{events:?}");
        assert_eq!(events[2]["call_id"], parent, "{events:?}");
        assert_eq!(events[3]["call_id"], parent, "{events:?}");
        assert_eq!(events[4]["call_id"], parent, "{events:?}");
        assert!(!events.iter().any(|e| e.to_string().contains(&id)));
    }

    /// B65 review r1 S3c: a token-shaped tool name is shape-scrubbed, and a registered
    /// secret equal to the word `bash` does not rewrite the tool name `bash`.
    #[test]
    fn tool_names_are_shape_scrubbed_not_known_value_redacted() {
        use chela_kernel::TurnObserver;
        let ghp = format!("ghp_{}", "N".repeat(36));
        let (mut observer, recorder) = redacting_stream_observer(&[("WORD", "bash")], None);
        observer.on_tool_call("t1", &format!("run-{ghp}"), "{}");
        observer.on_tool_call("t2", "bash", "{}");
        observer.on_policy_evaluated("bash", "allow", "P1", None, None);
        observer.on_policy_override("bash", "P1", "operator", "ok");
        let events: Vec<serde_json::Value> = recorder.events().collect();
        let name = events[0]["name"].as_str().unwrap();
        assert!(
            name.contains("[REDACTED:github-token]") && !name.contains(&ghp),
            "{events:?}"
        );
        for event in events.iter().skip(1) {
            let field = event
                .get("name")
                .or_else(|| event.get("tool_name"))
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            assert_eq!(field, "bash", "a registered `bash` rewrote it: {events:?}");
        }
    }

    /// B65 S4 (#1352): a registered secret as subagent metadata never reaches the NDJSON.
    #[test]
    fn subagent_lifecycle_metadata_is_redacted() {
        use chela_tools::subagent::SubagentNote;
        let known = format!("vk{}", "s".repeat(20));
        let secrets: std::collections::HashMap<String, String> =
            [("VK".to_string(), known.clone())].into();
        let redactor = chela_context::redactor::SecretRedactor::new(&secrets);
        let recorder = std::sync::Arc::new(EventRecorder::new());
        let emitter = chela_transport::StreamEmitter::new(
            Box::new(WriteInto(std::sync::Arc::clone(&recorder))),
            "test-agent",
        );
        let sink = super::subagent_event_sink(emitter, None, redactor);
        sink(SubagentNote::Start {
            call_id: "c1".into(),
            subagent_type: known.clone(),
            model: "m".into(),
            child_agent_id: known.clone(),
        })
        .unwrap();
        sink(SubagentNote::End {
            call_id: "c1".into(),
            status: "ok",
            duration_secs: 0.1,
            cost_usd: None,
            child_log: Some(known.clone()),
        })
        .unwrap();
        let wire = recorder
            .events()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!wire.contains(&known), "{wire}");
        assert!(wire.contains("[REDACTED:VK]"), "{wire}");
    }

    /// B65 S5 (#1352): a registered secret as a JSON key, split by an escaped `\n`,
    /// is masked in `tool_use.input`.
    #[test]
    fn json_key_split_by_an_escaped_newline_is_masked() {
        let known = format!("vk{}", "k".repeat(20));
        let red = redactor_knowing(&known);
        let (head, tail) = known.split_at(4);
        let input = format!(r#"{{"{head}\n{tail}":"value"}}"#);
        let out = super::redact_tool_input(&red, &input);
        assert!(!out.contains(&known[..6]), "{out}");
        assert!(!out.contains(&known[known.len() - 6..]), "{out}");
        assert!(out.contains("[REDACTED:"), "{out}");
    }

    /// B65 S6 (#1352): a bash command holding a registered value with a real TAB, LF or
    /// quote leaves no fragment in `policy_evaluated.input_summary`.
    #[test]
    fn policy_input_summary_masks_a_separator_holding_value() {
        use chela_kernel::TurnObserver;
        let tab = "sektab\tvalue777";
        let nl = "seknl\nvalue888";
        let quoted = "sek\"quote777";
        let (mut observer, recorder) =
            redacting_stream_observer(&[("TAB", tab), ("NL", nl), ("Q", quoted)], None);
        // The summary carries the JSON spelling (`\t`, `\n`, `\"`), not the raw value.
        for body in [
            r#"{"command":"bash -c 'sektab\tvalue777'"}"#,
            r#"{"command":"bash -c 'seknl\nvalue888'"}"#,
            r#"{"command":"bash -c 'sek\"quote777'"}"#,
        ] {
            observer.on_policy_evaluated("bash", "allow", "P1", Some(body), Some(body));
            observer.on_policy_block("P1", body);
            observer.on_policy_override("bash", "P1", "operator", body);
        }
        let events: Vec<serde_json::Value> = recorder.events().collect();
        let summaries: Vec<String> = events
            .iter()
            .filter(|e| e["type"] == "policy_evaluated")
            .map(|e| e["input_summary"].as_str().unwrap_or_default().to_string())
            .collect();
        assert_eq!(summaries.len(), 3, "{events:?}");
        // Review r1: `reason` and `override_reason` mask the same fragments.
        let reasons: Vec<String> = events
            .iter()
            .filter(|e| e["type"] == "policy_evaluated" || e["type"] == "policy_block")
            .map(|e| e["reason"].as_str().unwrap_or_default().to_string())
            .collect();
        let overrides: Vec<String> = events
            .iter()
            .filter(|e| e["type"] == "policy_override")
            .map(|e| {
                e["override_reason"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string()
            })
            .collect();
        assert_eq!((reasons.len(), overrides.len()), (6, 3), "{events:?}");
        for field in summaries.iter().chain(&reasons).chain(&overrides) {
            for frag in ["sektab", "value777", "seknl", "value888", "quote777"] {
                assert!(!field.contains(frag), "{frag} in {field:?}");
            }
            assert!(field.contains("[REDACTED:"), "{field:?}");
        }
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
            displays: Default::default(),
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
            displays: Default::default(),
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
            displays: Default::default(),
            renderer: renderer.clone(),
            tool_starts: std::collections::HashMap::new(),
            redactor,
        };
        chela_kernel::TurnObserver::on_tool_call(&mut obs, "1", "bash", input);
        let guard = renderer.lock().unwrap();
        guard.recorded_lines().join("\n")
    }

    /// BUX-1 §5.1: byte-exact golden files under `tests/golden/bux/`, rows right-trimmed;
    /// `CHELA_UPDATE_GOLDEN=1` rewrites them. Shared with `plain_input`'s tests.
    pub(crate) mod bux_golden {
        pub(crate) fn assert_golden(name: &str, actual: &str) {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/golden/bux")
                .join(name);
            let mut rows: Vec<&str> = actual.lines().map(str::trim_end).collect();
            rows.push("");
            let actual = rows.join("\n");
            if std::env::var_os("CHELA_UPDATE_GOLDEN").is_some_and(|v| v == "1") {
                std::fs::create_dir_all(path.parent().expect("dir")).expect("golden dir");
                std::fs::write(&path, &actual).expect("write golden");
                return;
            }
            let expected = std::fs::read_to_string(&path).unwrap_or_else(|e| {
                panic!(
                    "golden {}: {e} (CHELA_UPDATE_GOLDEN=1 writes it)",
                    path.display()
                )
            });
            if expected != actual {
                let (e, a): (Vec<&str>, Vec<&str>) =
                    (expected.lines().collect(), actual.lines().collect());
                let at = (0..e.len().max(a.len()))
                    .find(|&i| e.get(i) != a.get(i))
                    .unwrap_or(0);
                panic!(
                    "golden {name} differs at line {}:\n  expected: {:?}\n  actual:   {:?}\n(CHELA_UPDATE_GOLDEN=1 rewrites it)",
                    at + 1,
                    e.get(at),
                    a.get(at)
                );
            }
        }
    }

    /// BUX-1 S2 / chela#1053 M1: an agent label whose `ghp_` token is split by U+200B
    /// inside its prefix is normalised THEN scrubbed, so neither the tray nor `/bg`
    /// shows the joined token.
    #[test]
    fn agent_label_is_normalised_before_it_is_scrubbed() {
        use chela_transport::text::{bg_list_lines, tray_line};
        let tail = "Q".repeat(36);
        let now = std::time::Instant::now();
        for split in [
            "g\u{200B}hp_",
            "gh\u{200B}p_",
            "ghp\u{200B}_",
            "gh\u{200D}p_",
        ] {
            let entry = chela_tools::subagent::BgEntry {
                id: "call_7".to_string(),
                kind: chela_tools::subagent::BgKind::Agent,
                label: format!("rev {split}{tail}"),
                started: now,
                last_activity: now,
            };
            let none = chela_context::redactor::SecretRedactor::new(&Default::default());
            let view = super::bg_view(entry, now, &none);
            let tray = tray_line(std::slice::from_ref(&view), 200).expect("tray");
            let list = bg_list_lines(std::slice::from_ref(&view), 200).join("\n");
            for shown in [&view.label, &tray, &list] {
                assert!(
                    !shown.contains("ghp_") && !shown.contains(&tail),
                    "{split:?}: {shown}"
                );
            }
            assert!(
                view.label.contains("[REDACTED:github-token]"),
                "{}",
                view.label
            );
        }
    }

    /// BUX-3 #1347 L5: an agent label goes through the session redactor, so a
    /// registered value used as an agent name is masked in the tray and `/bg`.
    #[test]
    fn bg_view_redacts_a_registered_secret_agent_label() {
        let secrets: std::collections::HashMap<String, String> =
            [("BUX_SECRET".to_string(), "sekritvalue123456".to_string())].into();
        let redactor = chela_context::redactor::SecretRedactor::new(&secrets);
        let now = std::time::Instant::now();
        let entry = chela_tools::subagent::BgEntry {
            id: "call_1".to_string(),
            kind: chela_tools::subagent::BgKind::Agent,
            label: "sekritvalue123456".to_string(),
            started: now,
            last_activity: now,
        };
        let view = super::bg_view(entry, now, &redactor);
        assert_eq!(view.label, "[REDACTED:BUX_SECRET]");
    }

    /// BUX-4 M-G: a milestone on a call's display ticks the row when its result arrives.
    #[test]
    fn text_observer_notes_a_milestone() {
        use chela_kernel::TurnObserver;
        let (renderer, mut obs) = bux3_text_observer(80);
        {
            let mut r = renderer.lock().unwrap();
            r.pin_tty_for_tests();
            r.set_milestones(true);
            r.render_task_status(chela_transport::text::TaskStatus {
                label: "Ship".into(),
                phase: "executing".into(),
                phase_step: None,
                phase_total: None,
                acs: vec![(
                    "ac1".into(),
                    "tests".into(),
                    chela_transport::text::AcMark::Pending,
                )],
            });
        }
        obs.on_tool_call("t1", "bash", r#"{"command":"cargo test"}"#);
        let display = chela_context::ToolDisplay {
            status: chela_context::ResultStatus::Clean,
            preview: chela_context::Preview::Unavailable,
            milestone: Some(chela_context::Milestone::Tests),
        };
        obs.on_tool_display("t1", &display);
        obs.on_tool_result("t1", "{}", false);
        let block = renderer.lock().unwrap().pin_tty_for_tests().to_vec();
        assert_eq!(block[1], "  ○ PR  ✓ test  ○ lint  ○ CI", "{block:?}");
    }

    /// BUX-4 canaries: a child label and a last tool name holding a secret.
    fn bux4_child(label: &str, last: &str) -> chela_tools::subagent::ChildProgress {
        chela_tools::subagent::ChildProgress {
            label: label.into(),
            background: true,
            tools: 3,
            last_tool: Some(last.into()),
            started: std::time::Instant::now(),
        }
    }

    const BUX4_TOKEN: &str = "g\u{FE0F}hp_abcdefghijklmnopqrstuvwxyz0123456789";

    /// §5.4: `agent_view` takes exactly `bg_view`'s label path, so it masks what main masks.
    #[test]
    fn agent_view_matches_bg_view_redaction() {
        let redactor = bux3_redactor();
        let now = std::time::Instant::now();
        let canaries = [
            "sekritvalue123456",
            "sek\u{FE0F}ritvalue123456",
            "sek\u{200B}ritvalue123456",
            "sek\u{200D}ritvalue123456",
            BUX4_TOKEN,
            "sektab\tvalue777",
            "seknl\nvalue888",
            "sektab\\tvalue777",
            "x \"sekritvalue123456\" y",
        ];
        for text in canaries {
            let entry = chela_tools::subagent::BgEntry {
                id: "c".into(),
                kind: chela_tools::subagent::BgKind::Agent,
                label: text.into(),
                started: now,
                last_activity: now,
            };
            let bg = super::bg_view(entry, now, &redactor).label;
            let view = super::agent_view(bux4_child(text, text), now, &redactor);
            assert_eq!(view.label, bg, "{text:?}");
            assert_eq!(view.last_tool.as_deref(), Some(bg.as_str()), "{text:?}");
        }
        let view = super::agent_view(bux4_child("sekritvalue123456", BUX4_TOKEN), now, &redactor);
        assert_eq!(view.label, "[REDACTED:BUX_SECRET]");
        assert_eq!(view.last_tool.as_deref(), Some("[REDACTED:github-token]"));
    }

    /// G4-C1: live rows and finish lines of a child named by a secret whose last tool names
    /// are split or shaped secrets: markers whole, no canary fragment.
    #[test]
    fn g4_c1_agent_view_secret() {
        let redactor = bux3_redactor();
        let now = std::time::Instant::now();
        for (w, h) in [(80, 24), (120, 40)] {
            let lasts = ["sek\u{200D}ritvalue123456", BUX4_TOKEN, "sektab\tvalue777"];
            let views: Vec<_> = lasts
                .iter()
                .map(|last| {
                    super::agent_view(bux4_child("sekritvalue123456", last), now, &redactor)
                })
                .collect();
            let mut rows = chela_transport::text::agent_rows(&views, w, 4);
            for status in ["ok", "error"] {
                let done = chela_tools::subagent::ChildDone {
                    label: "sekritvalue123456".into(),
                    background: true,
                    tools: 3,
                    took: std::time::Duration::from_secs(42),
                    cost: Some(0.5),
                    status,
                };
                let view = super::agent_done_view(done, &redactor);
                rows.extend(chela_transport::text::agent_done_line(&view, w));
            }
            let text = rows.join("\n");
            for marker in [
                "[REDACTED:BUX_SECRET]",
                "[REDACTED:github-token]",
                "[REDACTED:BUX_TAB]",
            ] {
                assert!(text.contains(marker), "{marker}: {text}");
            }
            bux3_no_canary(&text);
            bux_golden::assert_golden(&format!("agent-view-secret.{w}x{h}.txt"), &text);
        }
    }

    /// BUX-2 r1 (C2): an agent id is the provider's `call_id`; a registered secret or a
    /// token-shaped value used as one never reaches the tray or `/bg`.
    #[test]
    fn agent_id_is_redacted_in_the_tray_and_bg() {
        use chela_transport::text::{bg_list_lines, tray_line};
        let secret = "sekritvalue123456";
        let token = format!("ghp_{}", "Q".repeat(36));
        let secrets: std::collections::HashMap<String, String> =
            [("BUX_SECRET".to_string(), secret.to_string())].into();
        let redactor = chela_context::redactor::SecretRedactor::new(&secrets);
        let now = std::time::Instant::now();
        for id in [secret.to_string(), format!("call_{secret}"), token.clone()] {
            let entry = chela_tools::subagent::BgEntry {
                id: id.clone(),
                kind: chela_tools::subagent::BgKind::Agent,
                label: "reviewer".to_string(),
                started: now,
                last_activity: now,
            };
            let view = super::bg_view(entry, now, &redactor);
            for cols in [80, 120, 200] {
                let tray = tray_line(std::slice::from_ref(&view), cols).unwrap_or_default();
                let list = bg_list_lines(std::slice::from_ref(&view), cols).join("\n");
                for shown in [&view.id, &tray, &list] {
                    for raw in [secret, "sekrit", &token, "ghp_"] {
                        assert!(!shown.contains(raw), "{id:?} at {cols}: {shown}");
                    }
                }
            }
            assert!(view.id.contains("[REDACTED:"), "{}", view.id);
        }
    }

    /// G-T3 (BUX-1 S1, B51 chela#1075): a bash command holding a known secret and a
    /// `ghp_` token goes through `TextObserver::on_tool_call` (fold + redact +
    /// `label_safe`) into a collapsing run; the late error's reason holds the secret too.
    /// No secret reaches the call line, the `+N more calls` row or the late-error line.
    #[test]
    fn g_t3_redacted_tool_lines() {
        let secret = "sekritvalue123456";
        let token = format!("ghp_{}", "Q".repeat(36));
        for (w, h) in [(80, 24), (120, 40)] {
            let renderer = std::sync::Arc::new(std::sync::Mutex::new(
                chela_transport::text::TextRenderer::new(),
            ));
            renderer.lock().unwrap().pin_display_for_tests(w);
            renderer.lock().unwrap().record_lines();
            renderer.lock().unwrap().render_turn_start(1);
            let secrets: std::collections::HashMap<String, String> =
                [("BUX_SECRET".to_string(), secret.to_string())].into();
            let mut obs = super::TextObserver {
                displays: Default::default(),
                renderer: renderer.clone(),
                tool_starts: std::collections::HashMap::new(),
                redactor: chela_context::redactor::SecretRedactor::new(&secrets),
            };
            let input = format!(
                r#"{{"command":"curl -u bux:{secret} -H 'Authorization: token {token}' https://x"}}"#
            );
            for id in ["c1", "c2", "c3", "c4"] {
                chela_kernel::TurnObserver::on_tool_call(&mut obs, id, "bash", &input);
            }
            // The timer is re-stamped right before the result, so it reads 0.1s.
            let started = std::time::Instant::now() - std::time::Duration::from_millis(110);
            obs.tool_starts.insert("c1".to_string(), started);
            chela_kernel::TurnObserver::on_tool_result(&mut obs, "c1", "ok", false);
            chela_kernel::TurnObserver::on_assistant_text(&mut obs, "Calling the API.");
            let error = format!("curl: (22) 401 for bux:{secret} with {token}\nmore");
            chela_kernel::TurnObserver::on_tool_result(&mut obs, "c4", &error, true);
            let text = renderer.lock().unwrap().recorded_lines().join("\n");
            assert!(!text.contains(secret) && !text.contains("sekrit"), "{text}");
            assert!(!text.contains("ghp_"), "{text}");
            assert!(text.contains("[REDACTED"), "{text}");
            assert!(text.contains("a collapsed call failed"), "{text}");
            bux_golden::assert_golden(&format!("redacted-tool-lines.{w}x{h}.txt"), &text);
        }
    }

    fn bux3_redactor() -> chela_context::redactor::SecretRedactor {
        let secrets: std::collections::HashMap<String, String> = [
            ("BUX_SECRET", "sekritvalue123456"),
            ("BUX_TAB", "sektab\tvalue777"),
            ("BUX_NL", "seknl\nvalue888"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        chela_context::redactor::SecretRedactor::new(&secrets)
    }

    /// BUX-3 canary scan: no 6-char window of any canary in `text` once zero-width
    /// characters are removed; every marker is whole.
    fn bux3_no_canary(text: &str) {
        let seen = chela_transport::text::visible_one_line(text);
        let token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        for canary in [
            "sekritvalue123456",
            "sektabvalue777",
            "seknlvalue888",
            token,
        ] {
            let chars: Vec<char> = canary.chars().collect();
            for window in chars.windows(6) {
                let frag: String = window.iter().collect();
                assert!(!seen.contains(&frag), "{frag:?} in {text}");
            }
        }
        for line in text.lines() {
            let opens = line.matches("[REDACTED").count();
            assert_eq!(opens, line.matches("[REDACTED:").count(), "{line}");
            if let Some(at) = line.rfind("[REDACTED:") {
                assert!(line[at..].contains(']'), "split marker: {line}");
            }
        }
    }

    fn bux3_text_observer(
        w: usize,
    ) -> (
        std::sync::Arc<std::sync::Mutex<chela_transport::text::TextRenderer>>,
        super::TextObserver,
    ) {
        let renderer = std::sync::Arc::new(std::sync::Mutex::new(
            chela_transport::text::TextRenderer::new(),
        ));
        renderer.lock().unwrap().pin_display_for_tests(w);
        renderer.lock().unwrap().record_lines();
        renderer.lock().unwrap().render_turn_start(1);
        let obs = super::TextObserver {
            displays: Default::default(),
            renderer: renderer.clone(),
            tool_starts: std::collections::HashMap::new(),
            redactor: bux3_redactor(),
        };
        (renderer, obs)
    }

    /// G3-C1 + G3-T4 (chela#1142): previews through `TextObserver` with a real redactor:
    /// a known value; U+FE0F, U+200B and U+200D splits; a VS16-split token; tab- and
    /// newline-in-value secrets; and a bash output over its budget whose secret sits past
    /// the model's cut (the real executor builds that display). No canary fragment.
    #[test]
    fn g3_c1_text_observer_preview() {
        use chela_kernel::TurnObserver;
        let redactor = bux3_redactor();
        let mut executor = chela_tools::ChelaToolExecutor::new()
            .with_redactor(redactor.clone())
            .with_budgets(chela_context::ToolOutputBudgets::default().with_budget("bash", 300));
        let printf = format!(
            "printf '%s\\n%s' '{}' 'tail sekritvalue123456 end'",
            "x".repeat(400)
        );
        let model = chela_kernel::ToolExecutor::execute(
            &mut executor,
            "bash",
            &serde_json::json!({ "command": printf }).to_string(),
        )
        .expect("bash runs");
        assert!(
            !model.contains("tail [REDACTED"),
            "past the model cut: {model}"
        );
        let over_budget =
            chela_kernel::ToolExecutor::take_display(&mut executor).expect("a display");
        let token_tail = "hp_abcdefghijklmnopqrstuvwxyz0123456789";
        let sources = [
            (
                "bash",
                "cat k.txt",
                "key sekritvalue123456 end\n".to_string(),
            ),
            (
                "read_file",
                "vs.txt",
                "sek\u{FE0F}ritvalue123456\n".to_string(),
            ),
            (
                "bash",
                "cat zw1.txt",
                "sek\u{200B}ritvalue123456\n".to_string(),
            ),
            (
                "read_file",
                "zw2.txt",
                "sek\u{200D}ritvalue123456\n".to_string(),
            ),
            ("bash", "cat gh.txt", format!("g\u{FE0F}{token_tail}\n")),
            ("read_file", "tab.txt", "sektab\tvalue777\n".to_string()),
            ("bash", "cat nl.txt", "seknl\nvalue888\n".to_string()),
        ];
        for (w, h) in [(80, 24), (120, 40)] {
            let (renderer, mut obs) = bux3_text_observer(w);
            for (i, (tool, arg, source)) in sources.iter().enumerate() {
                let id = format!("c{i}");
                let input = if *tool == "bash" {
                    serde_json::json!({ "command": arg })
                } else {
                    serde_json::json!({ "path": arg })
                };
                obs.on_tool_call(&id, tool, &input.to_string());
                let display = chela_context::ToolDisplay {
                    status: chela_context::ResultStatus::Clean,
                    preview: redactor.preview(source),
                    milestone: None,
                };
                obs.on_tool_display(&id, &display);
                // Re-stamped right before the result, so the row reads 0.1s (as G-T3).
                obs.tool_starts.insert(
                    id.clone(),
                    std::time::Instant::now() - std::time::Duration::from_millis(110),
                );
                obs.on_tool_result(&id, source, false);
            }
            obs.on_tool_call("big", "read_file", r#"{"path":"big.txt"}"#);
            obs.on_tool_display("big", &over_budget);
            obs.tool_starts.insert(
                "big".to_string(),
                std::time::Instant::now() - std::time::Duration::from_millis(110),
            );
            obs.on_tool_result("big", &model, false);
            let text = renderer.lock().unwrap().recorded_lines().join("\n");
            assert!(
                text.contains("│     key [REDACTED:BUX_SECRET] end"),
                "{text}"
            );
            assert!(text.contains("│     [REDACTED:github-token]"), "{text}");
            assert!(text.contains("│     [REDACTED:BUX_TAB]"), "{text}");
            assert!(text.contains("│     [REDACTED:BUX_NL]"), "{text}");
            assert!(
                text.contains("│     tail [REDACTED:BUX_SECRET] end"),
                "{text}"
            );
            assert_eq!(text.matches("[REDACTED:BUX_SECRET]").count(), 5, "{text}");
            bux3_no_canary(&text);
            bux_golden::assert_golden(&format!("text-observer-preview.{w}x{h}.txt"), &text);
        }
    }

    /// T-P8 (chela#1142): a display is used once, by its own id; a turn start drops one
    /// that never got its result.
    #[test]
    fn text_observer_drops_orphan_displays_at_turn_start() {
        use chela_kernel::TurnObserver;
        let (renderer, mut obs) = bux3_text_observer(80);
        let display = chela_context::ToolDisplay {
            status: chela_context::ResultStatus::Exit(2),
            preview: chela_context::Preview::Lines {
                lines: vec!["orphan".into()],
                more: 0,
            },
            milestone: None,
        };
        obs.on_tool_display("x1", &display);
        obs.on_turn_start(2);
        obs.on_tool_call("x1", "read_file", r#"{"path":"a"}"#);
        obs.on_tool_result("x1", "ok", false);
        let text = renderer.lock().unwrap().recorded_lines().join("\n");
        assert!(
            !text.contains("orphan") && !text.contains("exit 2"),
            "{text}"
        );
        assert!(text.contains("│  └─ ✓ (2 chars)"), "{text}");
    }

    /// BUX-3 #1114 item 1: a stream-json tool result whose pretty JSON holds a known value
    /// in its escaped spelling (`\t`) is masked on the wire.
    #[test]
    fn stream_observer_masks_json_escaped_known_values() {
        use chela_kernel::TurnObserver;
        struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let out = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut obs = super::StreamObserver {
            emitter: chela_transport::StreamEmitter::new(Box::new(Sink(out.clone())), "t"),
            context_gauge: Default::default(),
            usage: Default::default(),
            redactor: bux3_redactor(),
            partial: None,
            wire_emitted: false,
        };
        let pretty = serde_json::to_string_pretty(&serde_json::json!({
            "stdout": "a sektab\tvalue777 b\nseknl\nvalue888\n", "stderr": "",
        }))
        .unwrap();
        assert!(pretty.contains(r"sektab\tvalue777"), "{pretty}");
        obs.on_tool_result("c1", &pretty, false);
        let wire = String::from_utf8(out.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(wire.trim()).expect("one event");
        let output = event["output"].as_str().expect("output");
        assert!(output.contains("[REDACTED:BUX_TAB]"), "{output}");
        assert!(output.contains("[REDACTED:BUX_NL]"), "{output}");
        for raw in ["sektab", "value777", "seknl", "value888"] {
            assert!(!output.contains(raw), "{output}");
        }
    }

    /// BUX-3 review r1 I1 + I2: `-v` (the result line) and the stream-json result mask a
    /// value split by an escaped zero-width char or tab; `-v` also masks a multi-line value
    /// across a CRLF, an escape or a zero-width char before the newline.
    #[test]
    fn verbose_and_stream_json_mask_escaped_splits_and_respelled_breaks() {
        use chela_kernel::TurnObserver;
        struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let verbose = super::VerboseObserver {
            out: std::sync::Arc::new(std::sync::Mutex::new(std::io::sink())),
            use_color: false,
            max_width: 400,
            redactor: bux3_redactor(),
        };
        for esc in [r"\u200b", r"\u200d", r"\ufe0f", r"\t"] {
            let input = format!(r#"{{"stdout": "x sek{esc}ritvalue123456 y"}}"#);
            for err in [false, true] {
                let shown = verbose.result_line(&input, err).1;
                assert!(shown.contains("[REDACTED:BUX_SECRET]"), "{shown}");
            }
            let out = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let mut obs = super::StreamObserver {
                emitter: chela_transport::StreamEmitter::new(Box::new(Sink(out.clone())), "t"),
                context_gauge: Default::default(),
                usage: Default::default(),
                redactor: bux3_redactor(),
                partial: None,
                wire_emitted: false,
            };
            obs.on_tool_result("c1", &input, false);
            let wire = String::from_utf8(out.lock().unwrap().clone()).unwrap();
            let event: serde_json::Value = serde_json::from_str(wire.trim()).expect("event");
            let output = event["output"].as_str().expect("output");
            assert_eq!(output, r#"{"stdout": "x [REDACTED:BUX_SECRET] y"}"#);
        }
        for brk in ["\r\n", "\u{1b}\n", "\u{200B}\n"] {
            let input = format!("x seknl{brk}value888 y");
            let shown = verbose.result_line(&input, false).1;
            assert_eq!(shown, "x [REDACTED:BUX_NL] y", "{input:?}");
        }
    }

    /// G3-C2 (#1347 L5): an agent whose label is a registered value, through `bg_view`.
    #[test]
    fn g3_c2_bg_view_agent_secret() {
        let now = std::time::Instant::now();
        let entry = chela_tools::subagent::BgEntry {
            id: "call_1".to_string(),
            kind: chela_tools::subagent::BgKind::Agent,
            label: "sekritvalue123456".to_string(),
            started: now,
            last_activity: now,
        };
        let view = super::bg_view(entry, now, &bux3_redactor());
        for (w, h) in [(80, 24), (120, 40)] {
            let mut rows = vec![
                chela_transport::text::tray_line(std::slice::from_ref(&view), w)
                    .unwrap_or_default(),
            ];
            rows.extend(chela_transport::text::bg_list_lines(
                std::slice::from_ref(&view),
                w,
            ));
            let text = rows.join("\n");
            assert!(text.contains("[REDACTED:BUX_SECRET]"), "{text}");
            bux3_no_canary(&text);
            bux_golden::assert_golden(&format!("bg-view-agent-secret.{w}x{h}.txt"), &text);
        }
    }

    /// G3-B1 (#1347): tray and `/bg` with four monitor labels (a VS16-split known value, a
    /// VS16-split token, tab- and newline-in-value secrets), labelled as the monitor path
    /// does, plus an agent named by a registered value through `bg_view`. No fragment.
    #[test]
    fn g3_b1_tray_bg_canary() {
        let redactor = bux3_redactor();
        let now = std::time::Instant::now();
        let labels = [
            "vs sek\u{FE0F}ritvalue123456".to_string(),
            "gh g\u{FE0F}hp_abcdefghijklmnopqrstuvwxyz0123456789".to_string(),
            "tab sektab\tvalue777".to_string(),
            "nl seknl\nvalue888".to_string(),
        ];
        let mut views: Vec<chela_transport::text::BgView> = labels
            .iter()
            .enumerate()
            .map(|(i, label)| chela_transport::text::BgView {
                kind: chela_transport::text::BgViewKind::Monitor,
                id: format!("{:08}", i + 1),
                label: chela_tools::monitor::display_label(label, Some(&redactor)),
                age: std::time::Duration::from_secs(30),
                idle: None,
            })
            .collect();
        let agent = chela_tools::subagent::BgEntry {
            id: "call_1".to_string(),
            kind: chela_tools::subagent::BgKind::Agent,
            label: "sekritvalue123456".to_string(),
            started: now,
            last_activity: now,
        };
        views.push(super::bg_view(agent, now, &redactor));
        // The renderer's own second layer, on a raw label no producer pass saw.
        views.push(chela_transport::text::BgView {
            kind: chela_transport::text::BgViewKind::Monitor,
            id: "00000006".into(),
            label: labels[1].clone(),
            age: std::time::Duration::from_secs(30),
            idle: None,
        });
        for (w, h) in [(80, 24), (120, 40)] {
            let mut rows = vec![chela_transport::text::tray_line(&views, w).unwrap_or_default()];
            rows.extend(chela_transport::text::bg_list_lines(&views, w));
            let text = rows.join("\n");
            for name in ["BUX_SECRET", "github-token", "BUX_TAB", "BUX_NL"] {
                assert!(text.contains(&format!("[REDACTED:{name}]")), "{text}");
            }
            bux3_no_canary(&text);
            bux_golden::assert_golden(&format!("tray-bg-canary.{w}x{h}.txt"), &text);
        }
    }

    /// G3-B1b (BUX-3 tester r3, #1347): a registered value split in a monitor label by a
    /// raw TAB, CR or LF, twice, next to a multibyte char, or by an escaped TAB, CR or
    /// U+200B is rejoined before cleaning: tray and `/bg` show a marker and no fragment.
    #[test]
    fn g3_b1b_split_monitor_labels() {
        let redactor = bux3_redactor();
        for label in [
            "tab sekrit\tvalue123456",
            "cr sekrit\rvalue123456",
            "lf sekrit\nvalue123456",
            "crlf sekrit\r\nvalue123456",
            "two sek\trit\nvalue123456",
            "mb ไทยsekrit\tvalue123456é",
            "mb2 é sek\u{200B}rit\tvalue123456",
            r"esc-t sekrit\tvalue123456",
            r"esc-r sekrit\rvalue123456",
            "esc-zw sekrit\\u200bvalue123456",
        ] {
            let views = [chela_transport::text::BgView {
                kind: chela_transport::text::BgViewKind::Monitor,
                id: "00000001".into(),
                label: chela_tools::monitor::display_label(label, Some(&redactor)),
                age: std::time::Duration::from_secs(30),
                idle: None,
            }];
            for w in [80, 120] {
                let tray = chela_transport::text::tray_line(&views, w).unwrap_or_default();
                let bg = chela_transport::text::bg_list_lines(&views, w).join("\n");
                assert!(bg.contains("[REDACTED:BUX_SECRET]"), "{label:?} -> {bg}");
                bux3_no_canary(&bg);
                // The tray may elide the marker at its width; it still shows no fragment.
                let seen = chela_transport::text::visible_one_line(&tray);
                for window in "sekritvalue123456".as_bytes().windows(6) {
                    let frag = std::str::from_utf8(window).unwrap();
                    assert!(!seen.contains(frag), "{label:?} -> {tray}");
                }
            }
        }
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

    /// Production code in this file ends where the unit-test module begins; a `#[cfg(test)]`
    /// item above it (the legacy argv oracle) is not where production ends.
    const TESTS_MOD: &str = "\n#[cfg(test)]\nmod tests {";

    /// chela#1223 M3: the one-shot `--continue` path runs the shared fail-closed HEAD check,
    /// not its own inline `rev-parse` (which skipped the check when the head was unreadable).
    #[test]
    fn continue_path_uses_the_shared_head_check() {
        const SRC: &str = include_str!("main.rs");
        let prod = SRC.split(TESTS_MOD).next().expect("test mod exists");
        let helper = concat!("continue_session::verify_handoff_head", "(");
        let inline = concat!("\"rev-parse\", ", "\"HEAD\"");
        assert_eq!(prod.matches(helper).count(), 1);
        assert_eq!(prod.matches(inline).count(), 0);
        // the refusal is a stream-json `error` too, like the sibling goal-load refusal; the
        // `--continue`/`--resume` selection route (chela#1223 M3b) refuses the same way
        assert_eq!(
            prod.matches(concat!("\"head-check", "-failed\"")).count(),
            2
        );
        // both routes share one cwd-resolving check; the selection route runs it on resume
        // " handoff_head_check(": the definition, the `--result` call, and the resumed check's call
        assert_eq!(prod.matches(concat!(" handoff_head", "_check(")).count(), 3);
        assert_eq!(
            prod.matches(concat!("resumed_handoff", "_head_check("))
                .count(),
            2
        );
    }

    /// chela#1223 M3b: `--continue`/`--resume` selection can resume a migrated session, so a
    /// recorded handoff commit gets the same fail-closed check (exact diagnostics).
    #[test]
    fn a_resumed_session_with_a_handoff_commit_gets_the_head_check() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("chela-resume-head-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&dir).expect("fresh dir");
        let cwd = dir.display().to_string();
        let store =
            chela_context::store::SessionStore::open_or_create(&dir.join("s.db"), "m", &cwd)
                .expect("store");
        assert_eq!(
            super::resumed_handoff_head_check(&store, Ok(dir.clone())),
            Ok(())
        );
        store
            .mark_migrated(store.session_id(), "summary", Some("abc123"))
            .expect("migrated");
        assert_eq!(chela_context::repo_top_level(&dir), None);
        assert_eq!(
            super::resumed_handoff_head_check(&store, Ok(dir.clone())),
            Err(format!(
                "cannot read the git HEAD in {cwd} to verify handoff commit abc123: run from \
                 inside the repository at that commit, or start a fresh run without --continue"
            ))
        );
        assert_eq!(
            super::resumed_handoff_head_check(&store, Err(std::io::Error::other("gone"))),
            Err(
                "cannot resolve the working directory to verify handoff commit abc123: gone"
                    .to_string()
            )
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1041/#1156 (B52): the REPL routes `/proactive` through `repl_command` (resume
    /// works armed or not), reports the EFFECTIVE STOP level with `latched_line`, and the
    /// help no longer claims the forced exit leaves MCP children running.
    #[test]
    fn proactive_resume_wiring_and_help() {
        const SRC: &str = include_str!("main.rs");
        let prod = SRC.split(TESTS_MOD).next().expect("test mod exists");
        assert_eq!(prod.matches("forced exit may leave").count(), 0);
        assert_eq!(prod.matches("proactive::repl_command(").count(), 1);
        assert_eq!(prod.matches("proactive::command(").count(), 0);
        assert_eq!(prod.matches("proactive::latched_line(").count(), 1);
        assert_eq!(prod.matches("p.stop_state()").count(), 1);
        assert_eq!(prod.matches("proactive::stop_state(").count(), 0);
        assert_eq!(prod.matches("proactive::Setup::control").count(), 1);
    }

    /// chela#1078 M4: the hint row is redrawn after `/compact` and at every turn end
    /// (exactly those two sites), the queue hook is installed once, and the REPL help
    /// names `/bg` and `/queue`.
    #[test]
    fn status_block_refresh_wiring_and_help() {
        const SRC: &str = include_str!("main.rs");
        let prod = SRC.split(TESTS_MOD).next().expect("test mod exists");
        assert_eq!(
            prod.matches("refresh_status_block(&text_renderer)").count(),
            2
        );
        assert_eq!(prod.matches("input_queue.set_on_change(").count(), 1);
        assert!(super::USAGE.contains("/bg lists background work; /queue lists queued lines"));
    }

    /// chela#366: all four production call sites must create the heartbeat
    /// guard inside the closure passed to `run_turn_catching_panic`, before the
    /// actual runtime turn call. This is a source-level closure-body check (not
    /// a line-order window): hoisting or deleting any production guard makes
    /// that wrapper's closure body miss `start_heartbeat(` and fails.
    #[test]
    fn production_heartbeat_guards_are_inside_panic_catcher_closures() {
        const SRC: &str = include_str!("main.rs");
        let prod = SRC.split(TESTS_MOD).next().expect("test mod exists");
        let bytes = prod.as_bytes();
        let mut sites = 0usize;
        let legacy = "run_turn_catching_panic(";
        let proactive = "let turn_result = std::panic::catch_unwind(";
        let mut cursor = 0usize;
        while let Some((start, needle)) = [legacy, proactive]
            .into_iter()
            .filter_map(|needle| {
                prod[cursor..]
                    .find(needle)
                    .map(|rel| (cursor + rel, needle))
            })
            .min_by_key(|(start, _)| *start)
        {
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
        assert_eq!(
            sites, 5,
            "expected four legacy sites and one proactive site"
        );
    }

    /// A6.32 boundary 4 (M2): every runtime/renderer/MCP-guard drop in the proactive one-shot
    /// sits inside the teardown argument of a finish call, so none runs before Claim.
    #[test]
    fn one_shot_drops_run_inside_the_guarded_teardown() {
        const SRC: &str = include_str!("main.rs");
        let start = SRC
            .find("\nfn run_one_shot_with_lifetime(")
            .expect("fn exists");
        let body = &SRC[start..start + SRC[start..].find("\n}\n").expect("fn end")];
        let calls: Vec<(usize, usize)> = ["finish_one_shot(", "life.finish("]
            .iter()
            .flat_map(|needle| body.match_indices(needle).map(|(at, n)| at + n.len() - 1))
            .map(|open| {
                let close = matching_delimiter(body.as_bytes(), open, b'(', b')').unwrap();
                (open, close)
            })
            .collect();
        let drops: Vec<usize> = body.match_indices("drop(").map(|(at, _)| at).collect();
        assert_eq!(drops.len(), 9, "three teardowns of three drops each");
        for at in drops {
            assert!(
                calls.iter().any(|&(open, close)| open < at && at < close),
                "drop outside a finish teardown: {}",
                &body[at..at + 40]
            );
        }
    }

    /// A6.34 boundary 2: `main` enters the one panic boundary before parse, so no path in
    /// `main` holds an armed lifetime outside it. Arming, parsing and every dispatch arm run
    /// in `run_cli`, which only the boundary's body calls; no second boundary is nested.
    #[test]
    fn main_owns_the_one_shot_panic_boundary() {
        const SRC: &str = include_str!("main.rs");
        let prod = &SRC[..SRC
            .find("\n#[cfg(test)]\nmod tests {")
            .expect("tests module")];
        let fn_body = |name: &str| {
            let start = prod.find(name).expect("fn exists");
            &prod[start..start + prod[start..].find("\n}\n").expect("fn end")]
        };
        // chela#999 sync: main 1.49.1 split `main` into a wrapper (`run_main`, then the final
        // warning flush) and `run_main`, which now holds the boundary.
        assert!(fn_body("\nfn main() -> ProcessExitCode {").contains("run_main()"));
        let main = fn_body("\nfn run_main() -> ProcessExitCode {");
        let call = main
            .find("lifetime::Lifetime::panic_boundary(")
            .expect("main calls the boundary");
        let open = call + main[call..].find('(').unwrap();
        let close = matching_delimiter(main.as_bytes(), open, b'(', b')').unwrap();
        let (inside, outside) = (&main[open..close], [&main[..call], &main[close..]].concat());
        assert!(inside.contains("|| run_cli(&args, &recovery)"));
        for needle in ["life", "recovery.", "parse_with_arm", "Cli::"] {
            assert!(
                !outside.contains(needle),
                "`{needle}` outside main's boundary"
            );
        }
        assert_eq!(prod.matches("panic_boundary(").count(), 1, "one boundary");
        let run_cli = fn_body("\nfn run_cli(");
        for (needle, uses) in [
            ("run_cli(", 2),
            ("parse_with_arm(", 2),
            ("Lifetime::arm(", 1),
        ] {
            assert_eq!(prod.matches(needle).count(), uses, "{needle}");
            assert!(
                run_cli.contains(needle) || inside.contains(needle),
                "{needle}"
            );
        }
        assert!(!run_cli.contains("catch_unwind") && !main.contains("catch_unwind"));
    }

    /// A6.32 boundary 5 (M1): a proactive tokio-runtime failure is a startup failure. It
    /// records no delivery failure (no DELIVERY_FAILED latch), returns Internal, which
    /// publishes INTERNAL, and leaves its cause as the detail.
    #[test]
    fn proactive_mcp_runtime_failure_is_internal_with_detail() {
        use std::sync::{atomic::Ordering::Relaxed, Arc};
        struct Recorder(std::sync::atomic::AtomicUsize);
        impl chela_transport::FailureRecorder for Recorder {
            fn record(&self, _: chela_transport::DeliveryFailure) {
                self.0.fetch_add(1, Relaxed);
            }
        }
        let recorder = Arc::new(Recorder(Default::default()));
        let events = Arc::new(EventRecorder::new());
        let emitter =
            chela_transport::StreamEmitter::new(Box::new(WriteInto(events.clone())), "test")
                .with_strict_delivery(recorder.clone())
                .unwrap();
        let error = std::io::Error::other("no worker threads");
        let code = super::mcp_runtime_or_fail(true, &emitter, Err(error)).unwrap_err();
        assert_eq!(code, ExitCode::Internal);
        assert_eq!(super::terminal_for_exit(code), super::Terminal::INTERNAL);
        assert_eq!(recorder.0.load(Relaxed), 0);
        let error = events.events().find(|e| e["type"] == "error").unwrap();
        assert_eq!(error["code"], "mcp_runtime_failed");
        assert_eq!(error["message"], "no worker threads");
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
        let prod: &str = SRC.split(TESTS_MOD).next().expect("test mod exists");
        let mut wrapped = 0usize;
        let mut direct = 0usize;
        for line in prod.lines() {
            let t = line.trim_start();
            if t.starts_with("fn run_turn_catching_panic") || t.starts_with("///") {
                continue; // definition + doc comments, not call sites
            }
            if line.contains("run_turn_catching_panic(")
                || line.contains("let turn_result = std::panic::catch_unwind(")
            {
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

    /// chela#1299: `kind` is the exit-outcome code; `retryable` is transient or rate limited.
    #[test]
    fn turn_error_class_reads_exit_outcome_and_transience() {
        let class = |kind: &str, retryable| chela_transport::ErrorClass {
            kind: kind.to_string(),
            retryable,
        };
        let cases = [
            (RuntimeError::new("x"), class("turn_failed", false)),
            (RuntimeError::transient("x"), class("turn_failed", true)),
            (RuntimeError::auth("x"), class("provider_auth", false)),
            (
                RuntimeError::policy_blocked("p", "r"),
                class("policy_capability_denied", false),
            ),
            (
                RuntimeError::rate_limited("x", None),
                class("turn_failed", true),
            ),
            (
                RuntimeError::credits_exhausted("p", "p/m", "d"),
                class("credits_exhausted", false),
            ),
            (
                RuntimeError::context_exhausted_after_compaction(RuntimeError::transient("x")),
                class("context_exhausted", false),
            ),
            (
                RuntimeError::of_known_kind("x", "model_unavailable"),
                class("model_unavailable", false),
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(super::turn_error_class(&error), expected, "{error}");
        }
        // chela#1309 (Q7 A): exit 1, like every other failed turn.
        assert_eq!(
            super::exit_outcome_for_turn_error(&RuntimeError::of_known_kind(
                "x",
                "model_unavailable"
            )),
            (ExitCode::TaskFailed, "model_unavailable")
        );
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
        let _k6_lock = test_env_lock();
        let _k6 = EnvVarGuard::unset("CHELA_NO_USER_INSTRUCTIONS"); // chela#1192: a dev may export it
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
                sandbox_tmux: Default::default(),
                fallback_models: Vec::new(),
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
                no_user_instructions: false,
                approval_parent_tools: None,
            })
        );
    }

    #[test]
    fn parses_model_and_cwd() {
        let _k6_lock = test_env_lock();
        let _k6 = EnvVarGuard::unset("CHELA_NO_USER_INSTRUCTIONS"); // chela#1192: a dev may export it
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
                sandbox_tmux: Default::default(),
                fallback_models: Vec::new(),
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
                no_user_instructions: false,
                approval_parent_tools: None,
            })
        );
    }

    /// chela#899 3b.3b: `--allow-tmux` parses in one-shot, interactive and the
    /// supervise/orchestrate passthrough (the child re-validates it).
    #[test]
    fn allow_tmux_flag_parses_and_reaches_children() {
        let path = "/tmp/tmux-1000/worker";
        let has_grant = |args: &[String]| {
            args.windows(2)
                .any(|w| w[0] == "--allow-tmux" && w[1] == path)
        };

        match Cli::parse(&args(&["-p", "x", "--allow-tmux", path])).expect("parse") {
            Cli::OneShot(options) => {
                assert_eq!(options.sandbox_tmux.socket.as_deref(), Some(path))
            }
            other => panic!("expected one-shot, got {other:?}"),
        }
        match Cli::parse(&args(&["--interactive", "--allow-tmux", path])).expect("parse") {
            Cli::Interactive(options) => {
                assert_eq!(options.sandbox_tmux.socket.as_deref(), Some(path))
            }
            other => panic!("expected interactive, got {other:?}"),
        }

        let Cli::Supervise(sup) = Cli::parse(&args(&[
            "-p",
            "x",
            "--supervise",
            "--result",
            "/tmp/r",
            "--allow-tmux",
            path,
        ]))
        .expect("parse") else {
            panic!("expected supervise");
        };
        assert!(has_grant(&sup.passthrough), "{:?}", sup.passthrough);

        let tasks = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        let Cli::Orchestrate(orch) = Cli::parse(&args(&[
            "--orchestrate",
            "--tasks",
            tasks,
            "--result",
            "/tmp/r",
            "--allow-tmux",
            path,
        ]))
        .expect("parse") else {
            panic!("expected orchestrate");
        };
        assert!(has_grant(&orch.passthrough), "{:?}", orch.passthrough);
    }

    // chela#325 AC1: a single --fallback model is parsed and threaded into
    // OneShotOptions (which build_runtime later consumes to wrap the client).
    #[test]
    fn parses_single_fallback_model() {
        let _k6_lock = test_env_lock();
        let _k6 = EnvVarGuard::unset("CHELA_NO_USER_INSTRUCTIONS"); // chela#1192: a dev may export it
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
                sandbox_tmux: Default::default(),
                fallback_models: vec!["claude-opus-4-6".to_string()],
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
                no_user_instructions: false,
                approval_parent_tools: None,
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
        let _k6_lock = test_env_lock();
        let _k6 = EnvVarGuard::unset("CHELA_NO_USER_INSTRUCTIONS"); // chela#1192: a dev may export it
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
                sandbox_tmux: Default::default(),
                fallback_models: vec!["glm-5.2".to_string(), "gpt-5.5".to_string()],
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
                no_user_instructions: false,
                approval_parent_tools: None,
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
        let _k6_lock = test_env_lock();
        let _k6 = EnvVarGuard::unset("CHELA_NO_USER_INSTRUCTIONS"); // chela#1192: a dev may export it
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
                sandbox_tmux: Default::default(),
                fallback_models: Vec::new(),
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
                no_user_instructions: false,
                approval_parent_tools: None,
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
                sandbox_tmux: Default::default(),
                fallback_models: Vec::new(),
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
                no_user_instructions: false,
                approval_parent_tools: None,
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
        assert_eq!(
            Cli::parse(&args(&["usage", "grok"])),
            Ok(Cli::UsageGrok { json: false })
        );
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
    fn sessions_subcommand_parses_and_help_names_it() {
        assert!(matches!(
            Cli::parse(&args(&["sessions", "search", "alpha"])),
            Ok(Cli::Sessions(_))
        ));
        assert!(Cli::parse(&args(&["sessions", "show", "abc", "--all-cwd"])).is_ok());
        assert!(Cli::parse(&args(&["sessions"])).is_err());
        assert!(super::USAGE.contains("chela sessions search"));
        assert!(super::USAGE.contains("chela sessions show"));
    }

    #[test]
    fn tasks_subcommand_parses_and_usage_names_it() {
        assert!(matches!(
            Cli::parse(&args(&["tasks", "list"])),
            Ok(Cli::Tasks(_))
        ));
        assert!(Cli::parse(&args(&["tasks", "show", "3", "--json"])).is_ok());
        assert!(Cli::parse(&args(&["tasks"])).is_err());
        assert!(Cli::parse(&args(&["tasks", "list", "--limit", "0"])).is_err());
        assert!(super::USAGE.contains("chela tasks list"));
        assert!(super::USAGE.contains("chela tasks show"));
    }

    #[test]
    fn msg_subcommand_parses_and_usage_names_it() {
        let msg = Cli::parse(&args(&["msg", "send", "--to", "s", "-"]));
        assert!(matches!(msg, Ok(Cli::Msg(_))) && Cli::parse(&args(&["msg"])).is_err());
        for cmd in ["send", "list", "show", "cancel"] {
            assert!(super::USAGE.contains(&format!("chela msg {cmd}")), "{cmd}");
        }
    }

    /// B13: a sessions usage error and a rejected raw query create no event log.
    #[test]
    fn sessions_errors_write_no_event_log() {
        let _lock = test_env_lock();
        let home = std::env::temp_dir().join(format!(
            "chela-b58-nolog-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let _home = EnvVarGuard::set("CHELA_HOME", &home);
        let _log = EnvVarGuard::set_str("CHELA_EVENT_LOG", "1");
        let _session = EnvVarGuard::set_str("CHELA_SESSION_NAME", "b58-nolog");
        let _xdg = EnvVarGuard::set("XDG_CONFIG_HOME", &home.join("xdg-empty"));
        let recovery = super::Recovery::default();
        let _ = super::run_cli(
            &["sessions".into(), "search".into(), "   ".into()],
            &recovery,
        );
        assert!(
            !home.join("logs").exists(),
            "empty query must not create an event log"
        );
        let db = home.join("sessions.db");
        let cwd = std::env::current_dir().unwrap();
        let mut store =
            chela_context::store::SessionStore::open_or_create(&db, "m", &cwd.to_string_lossy())
                .unwrap();
        let mut session = chela_context::Session::new();
        session.push(chela_context::ConversationMessage::user_text("alpha"));
        store
            .save_turn(&session, 1, &chela_context::Spend::default())
            .unwrap();
        drop(store);
        let before = dir_tree(&home);
        let _ = super::run_cli(
            &[
                "sessions".into(),
                "search".into(),
                "foo\"".into(),
                "--raw".into(),
            ],
            &recovery,
        );
        assert!(!home.join("logs").exists(), "rejected search created logs/");
        assert_eq!(dir_tree(&home), before, "rejected search created a file");
        for extra in [
            vec!["sessions", "search", "x", "--proactive"],
            vec!["sessions", "search", "x", "--proactive-max-wall", "5"],
        ] {
            let owned: Vec<String> = extra.iter().map(|s| (*s).to_string()).collect();
            let _ = super::run_cli(&owned, &recovery);
            assert!(
                !home.join("logs").exists(),
                "{extra:?} created an event log"
            );
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    fn dir_tree(dir: &std::path::Path) -> Vec<String> {
        let mut names = Vec::new();
        fn walk(dir: &std::path::Path, prefix: &str, out: &mut Vec<String>) {
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            entries.sort();
            for path in entries {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                let rel = if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}/{name}")
                };
                out.push(rel.clone());
                if path.is_dir() {
                    walk(&path, &rel, out);
                }
            }
        }
        walk(dir, "", &mut names);
        names
    }

    /// S2: a secrets-load error is one scrubbed warning, and the search still runs.
    #[test]
    fn sessions_secrets_load_error_warns_and_continues() {
        let _lock = test_env_lock();
        let home = std::env::temp_dir().join(format!(
            "chela-b58-sec-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let config_root = home.join(format!("xdg{}", '\u{1b}'));
        let config_dir = config_root.join("chela");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(config_dir.join("secrets.yaml"), "{{{{").unwrap();
        let db = home.join("sessions.db");
        let cwd = std::env::current_dir().unwrap();
        let cwd_str = cwd.to_string_lossy().into_owned();
        {
            let mut store =
                chela_context::store::SessionStore::open_or_create(&db, "m", &cwd_str).unwrap();
            let mut session = chela_context::Session::new();
            session.push(chela_context::ConversationMessage::user_text("alpha only"));
            store
                .save_turn(&session, 1, &chela_context::Spend::default())
                .unwrap();
        }
        let _home = EnvVarGuard::set("CHELA_HOME", &home);
        let _xdg = EnvVarGuard::set("XDG_CONFIG_HOME", &config_root);
        let _log = EnvVarGuard::unset("CHELA_EVENT_LOG");
        let mut warning = Vec::new();
        let redactor = super::sessions::load_session_redactor(&mut warning);
        let warning = String::from_utf8(warning).unwrap();
        assert!(
            warning.contains("pattern scrub"),
            "missing secrets warning: {warning}"
        );
        assert!(!warning.contains('\u{1b}'), "{warning:?}");
        assert!(
            redactor.is_empty(),
            "a failed load must not register secrets"
        );
        let recovery = super::Recovery::default();
        let code = super::run_cli(
            &["sessions".into(), "search".into(), "alpha".into()],
            &recovery,
        );
        assert_eq!(code, std::process::ExitCode::SUCCESS);
        let _ = std::fs::remove_dir_all(&home);
    }

    /// B58 fix round 6 (tester F1): the startup warning for a native JSON
    /// secrets error carries a position only, never a value.
    #[test]
    fn secret_config_warning_does_not_echo_a_json_value() {
        let home = std::env::temp_dir().join(format!(
            "chela-b58-r6-warn-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        for (name, content, value) in [
            (
                "shape.json",
                r#"{"sources":["R6WrongJSONShapeSecret_453921"]}"#,
                "R6WrongJSONShapeSecret_453921",
            ),
            (
                "syntax.json",
                r#"{"sources":["R6MalformedJSONSecret_89657203"]}"#,
                "R6MalformedJSONSecret_89657203",
            ),
        ] {
            let path = home.join(name);
            std::fs::write(&path, content).unwrap();
            let error = match chela_kernel::secrets::load_secrets(Some(&path)) {
                Ok(_) => panic!("{name} must fail"),
                Err(error) => error,
            };
            let warning = super::secret_config_warning(&error);
            assert!(!warning.contains(value), "{name}: {warning}");
            let chars: Vec<char> = value.chars().collect();
            for window in chars.windows(6) {
                let fragment: String = window.iter().collect();
                assert!(
                    !warning.contains(&fragment),
                    "{name} leaked {fragment}: {warning}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&home);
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
        let _k6_lock = test_env_lock();
        let _k6 = EnvVarGuard::unset("CHELA_NO_USER_INSTRUCTIONS"); // chela#1192: a dev may export it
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
                sandbox_tmux: Default::default(),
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
                no_user_instructions: false,
                input_format: None,
                session_dir: None,
                detach: false,
                approval_channel: false,
                intent_nudge: false,
                approval_parent_tools: None,
                proactive: false,
                proactive_limits: chela_tools::budget::Limits::default(),
                proactive_raise_limits: false,
                unattended_idle_min: None,
                include_partial_messages: false,
            })
        );
    }

    #[test]
    fn parses_bare_interactive() {
        let _k6_lock = test_env_lock();
        let _k6 = EnvVarGuard::unset("CHELA_NO_USER_INSTRUCTIONS"); // chela#1192: a dev may export it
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
                sandbox_tmux: Default::default(),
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
                no_user_instructions: false,
                input_format: None,
                session_dir: None,
                detach: false,
                approval_channel: false,
                intent_nudge: false,
                approval_parent_tools: None,
                proactive: false,
                proactive_limits: chela_tools::budget::Limits::default(),
                proactive_raise_limits: false,
                unattended_idle_min: None,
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
        let _k6_lock = test_env_lock();
        let _k6 = EnvVarGuard::unset("CHELA_NO_USER_INSTRUCTIONS"); // chela#1192: a dev may export it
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
                sandbox_tmux: Default::default(),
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
                no_user_instructions: false,
                input_format: None,
                session_dir: None,
                detach: false,
                approval_channel: false,
                intent_nudge: false,
                approval_parent_tools: None,
                proactive: false,
                proactive_limits: chela_tools::budget::Limits::default(),
                proactive_raise_limits: false,
                unattended_idle_min: None,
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

    /// chela#1013 (B10): every classified line maps to one `input_taken.kind`.
    #[test]
    fn input_kind_names_turns_commands_skips_and_quits() {
        use chela_transport::InputKind;
        let kind = |line: &str| super::input_kind(&classify_line(line), false, false);
        assert_eq!(kind("  "), InputKind::Skip);
        assert_eq!(kind("/exit"), InputKind::Quit);
        for command in [
            "/retry",
            "/model",
            "/model x",
            "/compact",
            "/status",
            "/bg",
            "/skills",
            "/",
            "/skills re",
        ] {
            assert_eq!(kind(command), InputKind::Command, "{command}");
        }
        for turn in ["hello", "/skills x\ny", "/status please", "/review"] {
            assert_eq!(kind(turn), InputKind::Turn, "{turn}");
        }
        // BUX-1: `/goal` is always a command; `/proactive` and `/proposals` only in the
        // session that answers them (otherwise they reach the model as a turn).
        assert_eq!(kind("/goal x"), InputKind::Command);
        assert_eq!(kind("/goal"), InputKind::Command);
        let with = |line: &str, proactive, unattended| {
            super::input_kind(&classify_line(line), proactive, unattended)
        };
        assert_eq!(with("/proactive status", true, false), InputKind::Command);
        assert_eq!(with("/proactive status", false, false), InputKind::Turn);
        assert_eq!(with("/proposals list", false, true), InputKind::Command);
        assert_eq!(with("/proposals list", false, false), InputKind::Turn);
        assert_eq!(with("/proposals list", true, false), InputKind::Turn);
    }

    /// chela#999 PR-4 (G16, AC7): `goal_status` is offered with `wake_after`, only when
    /// --proactive allowed them.
    #[test]
    fn goal_status_tool_only_with_proactive() {
        let mut tools = Vec::new();
        crate::push_wake_tool(&mut tools, &std::collections::BTreeSet::new());
        assert!(tools.is_empty());
        let allowed =
            std::collections::BTreeSet::from(["wake_after".to_string(), "goal_status".to_string()]);
        crate::push_wake_tool(&mut tools, &allowed);
        let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["wake_after", "goal_status"]);
        // the allow-list build_runtime_with_emitter extends
        assert!(crate::proactive_tool_names(false).is_empty());
        assert_eq!(
            crate::proactive_tool_names(true),
            ["wake_after".to_string(), "goal_status".to_string()]
        );
    }

    /// chela#999 PR-1 T-OFF: without --proactive there is no `wake_after`
    /// tool and `/proactive status` is an ordinary prompt; the flag is plain
    /// --interactive only.
    #[test]
    fn proactive_is_off_by_default() {
        let mut tools = Vec::new();
        crate::push_wake_tool(&mut tools, &std::collections::BTreeSet::new());
        assert!(tools.is_empty());
        crate::push_wake_tool(
            &mut tools,
            &std::collections::BTreeSet::from(["wake_after".to_string()]),
        );
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "wake_after");
        assert_eq!(
            classify_line("/proactive status"),
            LineAction::Send("/proactive status".to_string())
        );
        assert_eq!(crate::proactive_arg("/proactive status"), Some("status"));
        assert_eq!(crate::proactive_arg("/proactive"), Some(""));
        assert_eq!(crate::proactive_arg("/proactivex"), None);
        assert_eq!(crate::proactive_arg("/proactive off\nmore"), None);
        let parsed = Cli::parse(&args(&["--interactive", "--proactive"]));
        assert!(matches!(&parsed, Ok(Cli::Interactive(o)) if o.proactive));
        let parsed = Cli::parse(&args(&["--interactive"]));
        assert!(matches!(&parsed, Ok(Cli::Interactive(o)) if !o.proactive));
        assert!(matches!(
            Cli::parse(&args(&["--proactive", "-p", "x"])),
            Err(message) if message.contains("requires --proactive-max-wall")
        ));
        for argv in [
            &[
                "--interactive",
                "--proactive",
                "--input-format",
                "stream-json",
            ][..],
            &[
                "--supervise",
                "--proactive",
                "-p",
                "x",
                "--result",
                "/tmp/r",
            ][..],
        ] {
            let parsed = Cli::parse(&args(argv));
            assert!(
                matches!(&parsed, Err(m) if m.contains("--proactive needs plain --interactive")),
                "{argv:?}"
            );
        }
    }

    /// chela#1074 G4 (T7): `--continue <id>` names a session, so without `--result` (the only
    /// way to continue a named session) it is refused instead of resuming the latest one.
    #[test]
    fn continue_with_an_id_requires_result() {
        let want = "--continue <id> requires --result <path> (one-shot continuation); use \
                    --continue without an id to resume the latest session interactively";
        for argv in [
            &["--continue", "abc"][..],
            &["--interactive", "--continue", "abc"][..],
            &["--continue", "abc", "--model", "m"][..],
        ] {
            assert_eq!(Cli::parse(&args(argv)), Err(want.to_string()), "{argv:?}");
        }
        // The one-shot continuation is unchanged.
        let parsed = Cli::parse(&args(&["--continue", "abc", "--result", "/tmp/r"]));
        assert!(
            matches!(&parsed, Ok(Cli::OneShot(o)) if o.continue_session_id.as_deref() == Some("abc")),
            "{parsed:?}"
        );
    }

    fn temp_prompt(text: &str, tag: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "chela-w3a-p-{tag}-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::write(&path, text).expect("prompt file");
        path
    }

    /// P1 (B1): `-p` text with `--continue <id> --result` becomes the continuation's
    /// prompt. Mutation: restore the mutual-exclusion rejection.
    #[test]
    fn continuation_accepts_a_prompt() {
        let parsed = Cli::parse(&args(&[
            "--continue",
            "abc",
            "--result",
            "/tmp/r",
            "-p",
            "task",
        ]));
        let Ok(Cli::OneShot(o)) = parsed else {
            panic!("expected a one-shot continuation: {parsed:?}");
        };
        assert_eq!(o.prompt, "task");
        assert_eq!(o.continue_session_id.as_deref(), Some("abc"));
    }

    /// P2 (B2): `--prompt-file` text becomes the continuation's prompt.
    #[test]
    fn continuation_accepts_a_prompt_file() {
        let file = temp_prompt("from the file\nsecond line", "file");
        let parsed = Cli::parse(&args(&[
            "--continue",
            "abc",
            "--result",
            "/tmp/r",
            "--prompt-file",
            file.to_str().expect("utf8"),
        ]));
        let Ok(Cli::OneShot(o)) = parsed else {
            panic!("expected a one-shot continuation: {parsed:?}");
        };
        assert_eq!(o.prompt, "from the file\nsecond line");
        assert_eq!(o.continue_session_id.as_deref(), Some("abc"));
        let _ = std::fs::remove_file(&file);
    }

    /// P3 (B3): no prompt keeps the `[continuation]` placeholder.
    #[test]
    fn continuation_without_a_prompt_stays_the_placeholder() {
        let parsed = Cli::parse(&args(&["--continue", "abc", "--result", "/tmp/r"]));
        let Ok(Cli::OneShot(o)) = parsed else {
            panic!("expected a one-shot continuation: {parsed:?}");
        };
        assert_eq!(o.prompt, "[continuation]");
    }

    /// P4 (B4): a blank prompt is refused exactly as an ordinary one-shot refuses it.
    #[test]
    fn continuation_refuses_a_blank_prompt() {
        let want = "-p/--prompt or --prompt-file must not be empty";
        for argv in [
            &["--continue", "abc", "--result", "/tmp/r", "-p", "   "][..],
            &["--continue", "abc", "--result", "/tmp/r", "-p", ""][..],
        ] {
            assert_eq!(Cli::parse(&args(argv)), Err(want.to_string()), "{argv:?}");
        }
        let blank = temp_prompt("  \n\t ", "blank");
        let parsed = Cli::parse(&args(&[
            "--continue",
            "abc",
            "--result",
            "/tmp/r",
            "--prompt-file",
            blank.to_str().expect("utf8"),
        ]));
        assert_eq!(parsed, Err(want.to_string()));
        let _ = std::fs::remove_file(&blank);
    }

    /// P7: an explicit `--interactive` with a named continuation, `--result` and a
    /// prompt is still refused with the interactive/prompt text — the early OneShot
    /// arm must not swallow it. Mutation: drop the guard inside the continuation arm.
    #[test]
    fn interactive_with_a_named_continuation_and_prompt_is_refused() {
        let want = "--interactive and -p/--prompt (or --prompt-file) are mutually exclusive";
        assert_eq!(
            Cli::parse(&args(&[
                "--interactive",
                "--continue",
                "abc",
                "--result",
                "/tmp/r",
                "-p",
                "x",
            ])),
            Err(want.to_string())
        );
        let file = temp_prompt("x", "p7");
        assert_eq!(
            Cli::parse(&args(&[
                "--interactive",
                "--continue",
                "abc",
                "--result",
                "/tmp/r",
                "--prompt-file",
                file.to_str().expect("utf8"),
            ])),
            Err(want.to_string())
        );
        let _ = std::fs::remove_file(&file);
        // The unambiguous one-shot still parses.
        let parsed = Cli::parse(&args(&[
            "--continue",
            "abc",
            "--result",
            "/tmp/r",
            "-p",
            "x",
        ]));
        assert!(
            matches!(&parsed, Ok(Cli::OneShot(o)) if o.prompt == "x"),
            "{parsed:?}"
        );
    }

    /// P5 (B5): `--continue` without an id stays interactive, so `-p` is still
    /// refused there (the new prompt acceptance is one-shot only).
    #[test]
    fn continue_without_an_id_still_refuses_a_prompt() {
        let want = "--interactive and -p/--prompt (or --prompt-file) are mutually exclusive";
        assert_eq!(
            Cli::parse(&args(&["--continue", "-p", "x"])),
            Err(want.to_string())
        );
        let file = temp_prompt("x", "p5");
        assert_eq!(
            Cli::parse(&args(&[
                "--continue",
                "--prompt-file",
                file.to_str().expect("utf8"),
            ])),
            Err(want.to_string())
        );
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn continue_with_an_id_refuses_orchestrate_and_supervise() {
        let want = "--continue <id> cannot be combined with --orchestrate or --supervise; continue that session one-shot with --continue <id> --result <path>, or drop the <id>";
        for flag in ["--orchestrate", "--supervise"] {
            let argv = [
                "--continue",
                "abc",
                "--result",
                "/tmp/r",
                flag,
                "--tasks",
                "/tmp/t",
            ];
            assert_eq!(Cli::parse(&args(&argv)), Err(want.to_string()), "{argv:?}");
        }
    }

    /// chela#1074 L-hint (T9): the chain-depth refusal names the depth limit, not "continue
    /// that session's goal"; with no goal a fresh run is still allowed.
    #[test]
    fn chain_depth_refusal_names_its_own_remedy() {
        assert_eq!(super::chain_depth_fresh_allowed(false), Ok(()));
        let m = super::chain_depth_fresh_allowed(true).unwrap_err();
        assert!(m.contains("the chain depth limit was reached"), "{m}");
        assert!(m.contains("has a goal"), "{m}");
        assert!(!m.contains("continue that session's goal"), "{m}");
        assert!(super::USAGE.contains("--continue [<id>]"));
    }

    /// chela#1074 G4 (T8 pin): `--continue` without an id still resumes the latest session
    /// interactively, also when the next argument is a flag.
    #[test]
    fn continue_without_an_id_stays_interactive() {
        for argv in [&["--continue"][..], &["--continue", "--model", "m"][..]] {
            let parsed = Cli::parse(&args(argv));
            assert!(
                matches!(&parsed, Ok(Cli::Interactive(o)) if o.continue_session),
                "{argv:?}: {parsed:?}"
            );
        }
    }

    /// chela#1074 invariant arm (1): a proactive one-shot never resumes a session, so the
    /// resume load-error fallback (which may leave no store) is unreachable with a lifetime.
    #[test]
    fn proactive_one_shot_cannot_resume_or_continue() {
        for extra in [
            &["--resume"][..],
            &["--continue"][..],
            &["--continue", "abc", "--result", "/tmp/r"][..],
        ] {
            let mut argv = vec!["--proactive", "--proactive-max-wall", "5m", "-p", "x"];
            argv.extend_from_slice(extra);
            let parsed = Cli::parse(&args(&argv));
            assert!(parsed.is_err(), "{argv:?}: {parsed:?}");
        }
    }

    /// chela#999 PR-2 T-BAD: the five limit flags, their values and their precondition.
    #[test]
    fn proactive_limit_flags_parse_and_reject_bad_values() {
        let parsed = Cli::parse(&args(&[
            "--interactive",
            "--proactive",
            "--proactive-max-wakes",
            "2",
            "--proactive-max-spawns",
            "0",
            "--proactive-max-forks",
            "3",
            "--proactive-max-usd",
            "0.5",
            "--proactive-max-tokens",
            "1000",
        ]));
        let Ok(Cli::Interactive(o)) = &parsed else {
            panic!("{parsed:?}")
        };
        let l = &o.proactive_limits;
        assert_eq!((l.max_wakes, l.max_spawns, l.max_forks), (2, 0, 3));
        assert_eq!((l.max_usd, l.max_tokens), (Some(0.5), Some(1000)));
        let parsed = Cli::parse(&args(&["--interactive", "--proactive"]));
        assert!(
            matches!(&parsed, Ok(Cli::Interactive(o)) if o.proactive_limits.max_wakes == 50
                && o.proactive_limits.max_spawns == 20 && o.proactive_limits.max_forks == 20
                && o.proactive_limits.max_usd.is_none() && o.proactive_limits.max_tokens.is_none())
        );
        let parsed = Cli::parse(&args(&["--interactive", "--proactive-max-wakes", "2"]));
        assert!(
            matches!(&parsed, Err(m) if m.contains("--proactive-max-* needs --proactive")),
            "{parsed:?}"
        );
        for (flag, bad) in [
            ("--proactive-max-wakes", "-1"),
            ("--proactive-max-spawns", "x"),
            ("--proactive-max-forks", "1.5"),
            ("--proactive-max-usd", "-0.1"),
            ("--proactive-max-usd", "NaN"),
            ("--proactive-max-usd", "inf"),
            ("--proactive-max-tokens", "-5"),
        ] {
            let parsed = Cli::parse(&args(&["--interactive", "--proactive", flag, bad]));
            assert!(
                matches!(&parsed, Err(m) if m.contains(flag)),
                "{flag} {bad}: {parsed:?}"
            );
        }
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

    /// chela#1011 UX4 T25: `/bg` alone is a single line the REPL branch handles; a paste
    /// whose first line is `/bg` goes to the model whole.
    #[test]
    fn classify_line_bg_alone_and_in_a_paste() {
        assert_eq!(classify_line("/bg\n"), LineAction::Send("/bg".to_string()));
        assert_eq!(
            classify_line("/bg\nwhat is still running?"),
            LineAction::Send("/bg\nwhat is still running?".to_string())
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

    // chela#888 P3a (B12)
    #[test]
    fn classify_line_goal() {
        assert_eq!(classify_line("/goal"), LineAction::Goal(None));
        // chela#1074 (tester r1): `/goal` keeps a separator at either edge of its text, so the
        // goal validator sees it and refuses it; only ASCII whitespace is trimmed.
        for (line, arg) in [
            ("/goal \u{2028}x", "\u{2028}x"),
            ("/goal x\u{2029}", "x\u{2029}"),
            ("/goal \u{200D}x  ", "\u{200D}x"),
            ("\u{2028}/goal x", "\u{2028}/goal x"),
            // An ordinary Unicode space before `/goal` (NBSP, CJK input) is dropped, as before.
            ("\u{00A0}/goal x", "x"),
            ("\u{3000}/goal clear", "clear"),
        ] {
            assert_eq!(
                classify_line(line),
                LineAction::Goal(Some(arg.to_string())),
                "{line:?}"
            );
        }
        assert_eq!(classify_line("/goal\n"), LineAction::Goal(None));
        assert_eq!(classify_line("/goal  "), LineAction::Goal(None));
        assert_eq!(
            classify_line("/goal ship it"),
            LineAction::Goal(Some("ship it".to_string()))
        );
        assert_eq!(
            classify_line("/goal clear"),
            LineAction::Goal(Some("clear".to_string()))
        );
        for near_miss in ["/goals", "/goalx", "x /goal", "/goal\u{a0}x", "/goal-set"] {
            assert_eq!(
                classify_line(near_miss),
                LineAction::Send(near_miss.to_string()),
                "{near_miss:?} must reach the model"
            );
        }
        assert_eq!(
            classify_line("/goal a\nb"),
            LineAction::Send("/goal a\nb".to_string()),
            "a multi-line paste is a prompt, never a command"
        );
    }

    // chela#888 P3a: show / set / clear / error lines of the `/goal` handler.
    #[test]
    fn handle_goal_command_show_set_clear_and_error() {
        struct NoApi;
        impl chela_kernel::ApiClient for NoApi {
            fn stream(
                &mut self,
                _request: chela_kernel::ApiRequest,
            ) -> Result<chela_kernel::StreamOutcome, chela_kernel::RuntimeError> {
                unreachable!("/goal never calls the model")
            }
        }
        let mut runtime = chela_kernel::ConversationRuntime::new(
            chela_context::Session::new(),
            NoApi,
            chela_kernel::StaticToolExecutor::new(),
            chela_kernel::PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        );
        assert_eq!(
            handle_goal_command(None, &mut runtime),
            "[chela] goal: none set"
        );
        assert_eq!(
            handle_goal_command(Some("clear"), &mut runtime),
            "[chela] goal: none set"
        );
        assert_eq!(
            handle_goal_command(Some("ship it"), &mut runtime),
            "[chela] goal set (not persisted)"
        );
        assert_eq!(
            handle_goal_command(None, &mut runtime),
            "[chela] goal: ship it"
        );
        let too_long = "x".repeat(chela_kernel::conversation::MAX_GOAL_CHARS + 1);
        let line = handle_goal_command(Some(&too_long), &mut runtime);
        assert!(
            line.starts_with("[chela] /goal: goal is 2001 characters"),
            "{line}"
        );
        assert_eq!(
            runtime.goal(),
            Some("ship it"),
            "a rejected set changes nothing"
        );
        assert_eq!(
            handle_goal_command(Some("clear"), &mut runtime),
            "[chela] goal cleared"
        );
        assert_eq!(runtime.goal(), None);
        // chela#1074 (tester r2): `/goal ` followed only by a separator or NEL is not a bare
        // `/goal`; the line reaches the validator and is refused with its exact message.
        for line in [
            "/goal \u{2028}",
            "/goal \u{2029}",
            "/goal \u{0085}",
            "/goal\u{2028}",
        ] {
            let LineAction::Goal(arg) = classify_line(line) else {
                panic!("{line:?} is not a /goal line");
            };
            assert_eq!(
                handle_goal_command(arg.as_deref(), &mut runtime),
                "[chela] /goal: goal must not contain control or invisible characters",
                "{line:?}"
            );
        }
        // Plain Unicode spaces are still spaces: around the text, and as the whole argument.
        for (line, arg) in [
            ("/goal \u{00A0}", None),
            ("/goal \u{3000}", None),
            ("/goal clear\u{00A0}", Some("clear")),
            ("\u{3000}/goal clear", Some("clear")),
            ("\u{00A0}/goal x", Some("x")),
        ] {
            assert_eq!(
                classify_line(line),
                LineAction::Goal(arg.map(str::to_string)),
                "{line:?}"
            );
        }
        assert_eq!(runtime.goal(), None, "nothing was set");
    }

    // chela#888 P3a (B8, AC7): a write that cannot persist is reported and changes nothing.
    #[test]
    fn goal_write_failure_is_reported_and_changes_neither_memory_nor_row() {
        struct NoApi;
        impl chela_kernel::ApiClient for NoApi {
            fn stream(
                &mut self,
                _request: chela_kernel::ApiRequest,
            ) -> Result<chela_kernel::StreamOutcome, chela_kernel::RuntimeError> {
                unreachable!()
            }
        }
        let dir = std::env::temp_dir().join(format!("chela-goal-wfail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sessions.db");
        let store =
            chela_context::SessionStore::open_or_create(&path, "m", "/tmp/chela-goal-wfail")
                .unwrap();
        let session_id = store.session_id().to_string();
        let mut runtime = chela_kernel::ConversationRuntime::new(
            chela_context::Session::new(),
            NoApi,
            chela_kernel::StaticToolExecutor::new(),
            chela_kernel::PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        )
        .with_session_store(store);
        assert_eq!(
            handle_goal_command(Some("old"), &mut runtime),
            "[chela] goal set"
        );
        // another process takes the session over
        let other = rusqlite::Connection::open(&path).unwrap();
        other
            .execute(
                "UPDATE sessions SET owner_token='stolen' WHERE id=?1",
                [&session_id],
            )
            .unwrap();
        let line = handle_goal_command(Some("new"), &mut runtime);
        assert!(line.starts_with("[chela] /goal: goal not saved"), "{line}");
        let line = handle_goal_command(Some("clear"), &mut runtime);
        assert!(
            line.starts_with("[chela] /goal: goal not cleared"),
            "{line}"
        );
        assert_eq!(runtime.goal(), Some("old"), "memory unchanged");
        let row: String = other
            .query_row(
                "SELECT goal FROM goals WHERE session_id=?1",
                [&session_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(row, "old", "row unchanged");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// cwd used by the session-select tests.
    const SC: &str = "/tmp/chela-select-cwd";

    /// A sessions.db path in a unique dir; `bad` makes its parent a regular file (opens fail).
    fn db(tag: &str, bad: bool) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("chela-sel-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("f"), b"x").unwrap();
        d.join(if bad { "f/s.db" } else { "s.db" })
    }
    fn quiet() -> chela_transport::StreamEmitter {
        chela_transport::StreamEmitter::log_only(None, "test")
    }
    /// chela#1074 M5: a store that cannot be opened is a `session_note`, not only a stderr line.
    #[test]
    fn fresh_store_failure_emits_a_session_note() {
        let recorder = std::sync::Arc::new(EventRecorder::new());
        let emitter =
            chela_transport::StreamEmitter::new(Box::new(WriteInto(recorder.clone())), "test");
        let p = db("m5", true);
        let got = select_session_store(true, false, false, &p, "m", SC, false, &emitter)
            .map(|(s, r)| (s.is_some(), r));
        assert_eq!(got, Ok((false, false)));
        let notes: Vec<serde_json::Value> = recorder
            .events()
            .filter(|e| e["type"] == "session_note")
            .collect();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert_eq!(notes[0]["kind"], "session_store_unavailable");
        assert_eq!(notes[0]["path"], p.display().to_string());
        assert_eq!(notes[0]["errno"], libc::EEXIST);
    }
    fn sel(p: &std::path::Path, resume: bool) -> Result<(bool, bool), String> {
        select_session_store(true, resume, !resume, p, "m", SC, false, &quiet())
            .map(|(s, r)| (s.is_some(), r))
    }
    fn sel_p(p: &std::path::Path) -> Result<(bool, bool), String> {
        select_session_store(true, true, false, p, "m", SC, true, &quiet())
            .map(|(s, r)| (s.is_some(), r))
    }
    fn proactive_row(p: &std::path::Path, id: &str, closed: Option<&str>) {
        rusqlite::Connection::open(p)
            .unwrap()
            .execute(
                "INSERT INTO proactive_state (session_id, wakes, spawns, forks, usd, tokens, cost_unknown, usd_unknown, tokens_unknown, closed, max_wakes, max_spawns, max_forks, updated_at) VALUES (?1,0,0,0,0,0,0,0,0,?2,1,1,1,'2030-01-01T00:00:00Z')",
                rusqlite::params![id, closed],
            )
            .unwrap();
    }
    fn live(p: &std::path::Path, goal: bool) -> SessionStore {
        let mut s = SessionStore::open_or_create(p, "m", SC).unwrap();
        if goal {
            s.set_goal("keep me", "operator").unwrap();
        }
        s
    }
    fn drop_table(p: &std::path::Path, t: &str) {
        rusqlite::Connection::open(p)
            .unwrap()
            .execute(&format!("DROP TABLE {t}"), [])
            .unwrap();
    }

    // SESSION-SELECT-FAILCLOSED: the verdict arms, then one test per fresh-fallback site.
    #[test]
    fn fresh_allowed_verdict_arms() {
        assert!(fresh_allowed("s", Ok(false)).is_ok());
        assert_eq!(
            fresh_allowed("s", Ok(true)),
            Err("s: the named session has a goal and a fresh session would drop it; continue that session's goal, or start without --resume/--continue".to_string())
        );
        assert!(fresh_allowed("s", Err("boom".into()))
            .unwrap_err()
            .contains("boom"));
    }
    #[test]
    fn select_plain_start_is_fresh() {
        let p = db("plain", false);
        assert!(
            select_session_store(true, false, false, &p, "m", SC, false, &quiet())
                .unwrap()
                .0
                .is_some()
        );
        assert!(
            select_session_store(false, true, false, &p, "m", SC, false, &quiet())
                .unwrap()
                .0
                .is_none()
        );
    }
    #[test]
    fn select_resume_without_session_is_fresh() {
        assert_eq!(sel(&db("r0", false), true), Ok((true, false)));
    }
    #[test]
    fn select_resume_refuses_live_owned_goal() {
        let p = db("r1", false);
        let _l = live(&p, true);
        assert!(sel(&p, true).unwrap_err().contains("has a goal"));
    }
    #[test]
    fn select_resume_allows_live_owned_without_goal() {
        let p = db("r2", false);
        let _l = live(&p, false);
        assert_eq!(sel(&p, true), Ok((true, false)));
    }
    #[test]
    fn select_resume_refuses_store_error() {
        assert!(sel(&db("r3", true), true)
            .unwrap_err()
            .contains("cannot prove"));
    }
    #[test]
    fn select_continue_without_session_is_fresh() {
        assert_eq!(sel(&db("c0", false), false), Ok((true, false)));
    }
    #[test]
    fn select_continue_refuses_live_owned_goal() {
        let p = db("c1", false);
        let _l = live(&p, true);
        assert!(sel(&p, false).unwrap_err().starts_with("--continue"));
    }
    #[test]
    fn select_continue_refuses_store_error() {
        assert!(sel(&db("c3", true), false)
            .unwrap_err()
            .contains("cannot prove"));
    }
    // B7/B8: under --proactive a live-owned row with a proactive_state row (open or closed)
    // refuses; without --proactive the same row falls back fresh.
    #[test]
    fn select_proactive_resume_refuses_live_owned_proactive_row() {
        for closed in [None, Some("done")] {
            let p = db("p7", false);
            let l = live(&p, false);
            proactive_row(&p, l.session_id(), closed);
            let e = sel_p(&p).unwrap_err();
            assert!(e.starts_with("--resume") && e.contains("proactive"), "{e}");
            assert_eq!(sel(&p, true), Ok((true, false)), "B8: no --proactive");
        }
    }
    // B9: the load-error site asks the claimed store's own guard.
    #[test]
    fn load_error_site_guard_checks_goal_and_proactive() {
        let p = db("f5", false);
        let mut s = live(&p, false);
        assert_eq!(s.fresh_guard(true).unwrap(), None);
        proactive_row(&p, s.session_id(), None);
        assert!(s.fresh_guard(true).unwrap().is_some());
        assert_eq!(s.fresh_guard(false).unwrap(), None);
        s.set_goal("keep me", "operator").unwrap();
        assert!(s.fresh_guard(false).unwrap().is_some());
        drop_table(&p, "goals");
        assert!(s.fresh_guard(false).is_err());
    }
    #[test]
    fn fresh_at_chain_depth_needs_no_goal() {
        assert!(fresh_allowed("depth", Ok(false)).is_ok());
        assert!(fresh_allowed("depth", Ok(true)).is_err());
    }
    #[test]
    fn continue_id_not_found_is_fresh_other_errors_refuse() {
        let p = db("f7", false);
        let s = live(&p, false);
        assert_eq!(
            missing_session_proof(&s.load_for_continue("x").unwrap_err()),
            Ok(false)
        );
        drop_table(&p, "sessions");
        assert!(missing_session_proof(&s.load_for_continue("x").unwrap_err()).is_err());
    }
    #[test]
    fn continue_id_without_store_refuses() {
        assert!(fresh_allowed("--continue <id>", Err("no session store".into())).is_err());
    }

    // chela#888 P3a review R1: an unreadable stored goal is reported and never overwritten;
    // control characters are refused; a multi-line goal cannot forge a `[chela]` line.
    #[test]
    fn goal_load_failure_is_reported_and_blocks_overwrite() {
        struct NoApi;
        impl chela_kernel::ApiClient for NoApi {
            fn stream(
                &mut self,
                _request: chela_kernel::ApiRequest,
            ) -> Result<chela_kernel::StreamOutcome, chela_kernel::RuntimeError> {
                unreachable!()
            }
        }
        let dir = std::env::temp_dir().join(format!("chela-goal-lfail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sessions.db");
        let store =
            chela_context::SessionStore::open_or_create(&path, "m", "/tmp/chela-goal-lfail")
                .unwrap();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute("DROP TABLE goals", [])
            .unwrap();
        let mut runtime = chela_kernel::ConversationRuntime::new(
            chela_context::Session::new(),
            NoApi,
            chela_kernel::StaticToolExecutor::new(),
            chela_kernel::PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        )
        .with_session_store(store);
        assert!(runtime.goal_load_error().is_some());
        let shown = handle_goal_command(None, &mut runtime);
        assert!(
            shown.starts_with("[chela] goal: could not be loaded"),
            "{shown}"
        );
        for arg in [Some("new"), Some("clear")] {
            let line = handle_goal_command(arg, &mut runtime);
            assert!(line.contains("not overwriting"), "{line}");
        }
        assert_eq!(runtime.goal(), None);
        // GOAL-LOAD-FAILCLOSED (T3/T4/T7/T8): no turn runs (NoApi would panic), the host maps
        // the refusal to a policy block.
        let err = runtime.run_turn("go").unwrap_err();
        assert_eq!(err.policy_id(), Some("goal-load-failed"));
        assert!(err.to_string().contains("could not be loaded"), "{err}");
        let err = runtime.run_turn_with_skill("go", "skill").unwrap_err();
        assert_eq!(err.policy_id(), Some("goal-load-failed"));
        assert_eq!(exit_outcome_for_turn_error(&err).0, ExitCode::PolicyBlock);
        // T5: the read tool never says "no goal" while the load error is set.
        let (text, is_err) = runtime.handle_goal_tool("get_goal", "{}");
        assert!(is_err && text.contains("could not be loaded"), "{text}");
        assert!(!text.contains("No session goal is set"), "{text}");
        // T6: every writer refuses and the stored state is untouched.
        let (text, is_err) = runtime.handle_goal_tool("set_goal", r#"{"goal":"x"}"#);
        assert!(is_err && text.contains("not overwriting"), "{text}");
        assert!(runtime
            .set_goal("x", "operator")
            .unwrap_err()
            .contains("not overwriting"));
        assert!(runtime
            .clear_goal()
            .unwrap_err()
            .contains("not overwriting"));
        assert!(runtime
            .adopt_goal("x", "operator")
            .unwrap_err()
            .contains("not overwriting"));
        assert_eq!(runtime.goal(), None);
        // B3: `compact_manual` is the third entry point that could reach a provider
        // (run_turn, run_turn_with_skill, compact_manual): refused, NoApi never called.
        let report = runtime
            .compact_manual(None)
            .expect("goal-load refusal report");
        assert!(
            matches!(
                &report.pre_compact_outcome,
                chela_hooks::PreCompactOutcome::Blocked { reason } if reason.contains("could not be loaded")
            ),
            "{:?}",
            report.pre_compact_outcome
        );
        assert!(!report.rewrote_session);
        assert_eq!(report.tokens_before, report.tokens_after);
        // B5: the host refuses to serve the runtime at its single build site.
        let emitter = chela_transport::StreamEmitter::log_only(None, "test");
        assert_eq!(
            super::refuse_unloaded_goal(&emitter, runtime.goal_load_error()),
            Err(ExitCode::PolicyBlock)
        );
        assert_eq!(super::refuse_unloaded_goal(&emitter, None), Ok(()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn goal_rejects_control_chars_and_indents_multiline_display() {
        struct NoApi;
        impl chela_kernel::ApiClient for NoApi {
            fn stream(
                &mut self,
                _request: chela_kernel::ApiRequest,
            ) -> Result<chela_kernel::StreamOutcome, chela_kernel::RuntimeError> {
                unreachable!()
            }
        }
        let mut runtime = chela_kernel::ConversationRuntime::new(
            chela_context::Session::new(),
            NoApi,
            chela_kernel::StaticToolExecutor::new(),
            chela_kernel::PermissionPolicy::allow_all(),
            vec!["system".to_string()],
        );
        for bad in ["a\u{1b}[31mb", "a\u{202e}b", "a\u{7}b", "a\u{0}b"] {
            let line = handle_goal_command(Some(bad), &mut runtime);
            assert!(line.contains("control or invisible"), "{bad:?}: {line}");
        }
        assert_eq!(runtime.goal(), None);
        assert_eq!(
            handle_goal_command(Some("line one\n[chela] forged"), &mut runtime),
            "[chela] goal set (not persisted)"
        );
        assert_eq!(
            handle_goal_command(None, &mut runtime),
            "[chela] goal: line one\n    [chela] forged"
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

    // ── chela#1346 review round 1: a crossing /model switch rebuilds guidance ──

    /// The model-mode sections a fresh session starts with, built by the SAME
    /// function `build_runtime` uses (`session_model_guidance`), so a switched
    /// prompt can be compared against a genuinely fresh one.
    fn fresh_prompt(is_agent_model: bool) -> Vec<String> {
        let mut prompt = vec!["identity".to_string(), "tail".to_string()];
        prompt.extend(super::session_model_guidance(is_agent_model, true, false));
        prompt
    }

    /// A chain-backed mock so the REAL resolver (`switch_model_with_guidance`) can
    /// move between a direct model and an `agent/` model already in the chain. It
    /// records every request so a turn's system prompt can be asserted.
    type SeenRequests = std::rc::Rc<std::cell::RefCell<Vec<chela_kernel::ApiRequest>>>;
    type TestRuntime = chela_kernel::ConversationRuntime<
        Box<dyn chela_kernel::ApiClient>,
        super::ChelaToolExecutor,
    >;

    struct ChainModelClient {
        active: String,
        candidates: Vec<String>,
        seen: SeenRequests,
    }

    impl chela_kernel::ApiClient for ChainModelClient {
        fn stream(
            &mut self,
            request: chela_kernel::ApiRequest,
        ) -> Result<chela_kernel::StreamOutcome, chela_kernel::RuntimeError> {
            self.seen.borrow_mut().push(request);
            Ok(chela_kernel::StreamOutcome {
                events: vec![
                    chela_kernel::AssistantEvent::TextDelta("ok".to_string()),
                    chela_kernel::AssistantEvent::MessageStop,
                ],
                provider_finished: true,
            })
        }
        fn active_model(&self) -> Option<&str> {
            Some(&self.active)
        }
        fn find_model(&self, name: &str) -> Option<(usize, usize)> {
            self.candidates
                .iter()
                .position(|c| c == name)
                .map(|i| (0, i))
        }
        fn switch_model(&mut self, _group: usize, model: usize) -> Result<String, String> {
            self.active = self.candidates[model].clone();
            Ok(self.active.clone())
        }
    }

    fn chain_runtime(
        active: &str,
        candidates: &[&str],
        system_prompt: Vec<String>,
        nudge: Option<&str>,
    ) -> (TestRuntime, SeenRequests) {
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let client: Box<dyn chela_kernel::ApiClient> = Box::new(ChainModelClient {
            active: active.to_string(),
            candidates: candidates.iter().map(|c| (*c).to_string()).collect(),
            seen: seen.clone(),
        });
        let runtime = super::ConversationRuntime::new(
            chela_kernel::Session::new(),
            client,
            super::ChelaToolExecutor::new(),
            chela_kernel::PermissionPolicy::allow_all(),
            system_prompt,
        )
        .with_intent_nudge(nudge);
        (runtime, seen)
    }

    /// I1 (review round 1): a `/model` switch across the agent/direct boundary
    /// rebuilds the model-mode sections in the NEXT request — in BOTH directions,
    /// through the real resolver. Before the fix the direct → agent direction hit
    /// the agent guard's early return and never rebuilt.
    #[test]
    fn a_crossing_model_switch_rebuilds_guidance_both_directions() {
        let nudge = super::intent_nudge::INTENT_NUDGE;
        let direct_prompt = fresh_prompt(false);
        let (mut runtime, seen) = chain_runtime(
            "glm-5.2",
            &["glm-5.2", "agent/claude-opus-4-6"],
            direct_prompt.clone(),
            Some(nudge),
        );
        let mut build = |_: &str| -> Result<Box<dyn chela_kernel::ApiClient>, String> {
            Err("must not build an in-chain model".to_string())
        };

        // direct -> agent
        match super::switch_model_with_guidance(
            &mut runtime,
            &mut build,
            "agent/claude-opus-4-6",
            "glm-5.2",
        ) {
            super::ModelSwitch::Switched { to, .. } => {
                assert_eq!(to, "agent/claude-opus-4-6")
            }
            _ => panic!("direct -> agent must switch"),
        }
        runtime.run_turn("to agent").expect("turn");
        let agent_prompt = seen
            .borrow()
            .last()
            .expect("a request")
            .system_prompt
            .clone();
        assert_eq!(
            agent_prompt,
            fresh_prompt(true),
            "agent sections, section by section"
        );
        assert!(
            !agent_prompt
                .iter()
                .any(|s| s == chela_kernel::PLANNING_GUIDANCE),
            "an agent/ model gets no planning guidance"
        );
        assert!(
            !agent_prompt.iter().any(|s| s == nudge),
            "no direct-mode nudge"
        );

        // agent -> direct
        match super::switch_model_with_guidance(&mut runtime, &mut build, "glm-5.2", "agent/x") {
            super::ModelSwitch::Switched { to, .. } => assert_eq!(to, "glm-5.2"),
            _ => panic!("agent -> direct must switch"),
        }
        runtime.run_turn("back to direct").expect("turn");
        let back_prompt = seen
            .borrow()
            .last()
            .expect("a request")
            .system_prompt
            .clone();
        assert_eq!(back_prompt, direct_prompt, "the direct sections come back");
        assert_eq!(
            back_prompt,
            fresh_prompt(false),
            "matches a fresh direct session"
        );
    }

    /// A `/model` request for an `agent/` model that is NOT in the chain is still
    /// refused (chela#639) and leaves the prompt untouched.
    #[test]
    fn switching_to_an_unbuilt_agent_model_is_still_refused() {
        let nudge = super::intent_nudge::INTENT_NUDGE;
        let (mut runtime, _seen) =
            chain_runtime("glm-5.2", &["glm-5.2"], fresh_prompt(false), Some(nudge));
        let mut build = |_: &str| -> Result<Box<dyn chela_kernel::ApiClient>, String> {
            Err("must not build".to_string())
        };
        match super::switch_model_with_guidance(
            &mut runtime,
            &mut build,
            "agent/claude-opus-4-6",
            "glm-5.2",
        ) {
            super::ModelSwitch::Message(message) => assert!(
                message.contains("cannot be switched to at runtime"),
                "{message}"
            ),
            _ => panic!("a new agent/ client must stay refused"),
        }
    }

    /// I2 (review round 1): session start and a crossing switch build the
    /// model-mode sections from the same builder, so "fresh A, switch to B"
    /// equals "fresh B" section by section — both directions, REAL nudge text.
    #[test]
    fn a_switched_session_prompt_matches_a_fresh_session_in_both_directions() {
        let nudge = super::intent_nudge::INTENT_NUDGE;

        // fresh direct -> switch to agent == fresh agent
        let mut prompt = fresh_prompt(false);
        chela_kernel::rebuild_model_guidance(&mut prompt, true, Some(nudge));
        assert_eq!(prompt, fresh_prompt(true), "direct -> agent");

        // fresh agent -> switch to direct == fresh direct
        let mut prompt = fresh_prompt(true);
        chela_kernel::rebuild_model_guidance(&mut prompt, false, Some(nudge));
        assert_eq!(prompt, fresh_prompt(false), "agent -> direct");
    }

    /// Session start's exact sections: agent/ gets nothing, a direct model gets
    /// planning guidance then the real nudge, and opt-out and --self-test drop
    /// only the nudge. (Moved from the deleted `apply_intent_nudge` tests.)
    #[test]
    fn session_model_guidance_has_exact_sections() {
        let nudge = super::intent_nudge::INTENT_NUDGE;
        assert!(super::session_model_guidance(true, true, false).is_empty());
        assert_eq!(
            super::session_model_guidance(false, true, false),
            vec![
                chela_kernel::PLANNING_GUIDANCE.to_string(),
                nudge.to_string()
            ]
        );
        assert_eq!(
            super::session_model_guidance(false, false, false),
            vec![chela_kernel::PLANNING_GUIDANCE.to_string()],
            "opted out: planning only"
        );
        assert_eq!(
            super::session_model_guidance(false, true, true),
            vec![chela_kernel::PLANNING_GUIDANCE.to_string()],
            "hermetic: planning only"
        );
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
                        ..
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
                ..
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
        let _k6_lock = test_env_lock();
        let _k6 = EnvVarGuard::unset("CHELA_NO_USER_INSTRUCTIONS"); // chela#1192: a dev may export it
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
            super::agent_child_args(
                &[],
                vec![],
                None,
                None,
                effective,
                config.sandbox_gh(),
                config.sandbox_tmux()
            ),
            ["--sandbox", "workspace-write"]
        );
        assert_eq!(
            super::agent_child_args(
                &[],
                vec![],
                None,
                None,
                config.sandbox_preset(),
                config.sandbox_gh(),
                config.sandbox_tmux()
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
        let _k6 = EnvVarGuard::unset("CHELA_NO_USER_INSTRUCTIONS"); // chela#1192: a dev may export it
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
                sandbox_tmux: Default::default(),
                fallback_models: Vec::new(),
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
                no_user_instructions: false,
                approval_parent_tools: None,
            })
        );
    }

    #[test]
    fn parses_verbose_short_flag() {
        let _guard = test_env_lock();
        let _k6 = EnvVarGuard::unset("CHELA_NO_USER_INSTRUCTIONS"); // chela#1192: a dev may export it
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
                sandbox_tmux: Default::default(),
                fallback_models: Vec::new(),
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
                no_user_instructions: false,
                approval_parent_tools: None,
            })
        );
    }

    #[test]
    fn verbose_env_var_enables_verbose() {
        let _guard = test_env_lock();
        let _k6 = EnvVarGuard::unset("CHELA_NO_USER_INSTRUCTIONS"); // chela#1192: a dev may export it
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
                sandbox_tmux: Default::default(),
                fallback_models: Vec::new(),
                result_path: None,
                continue_session_id: None,
                profile: None,
                mcp_allowlist: None,
                recall_server: None,
                tools: None,
                system_prompt_file: None,
                no_user_instructions: false,
                approval_parent_tools: None,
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

    /// chela#1192 K6: the flag and its env alias, in both run modes.
    #[test]
    fn no_user_instructions_flag_and_env_alias() {
        let _guard = test_env_lock();
        let _env = EnvVarGuard::unset("CHELA_NO_USER_INSTRUCTIONS");
        let one_shot = |argv: &[&str]| match Cli::parse(&args(argv)).expect("parse") {
            Cli::OneShot(o) => o.no_user_instructions,
            other => panic!("{other:?}"),
        };
        let Cli::Interactive(i) =
            Cli::parse(&args(&["--interactive", "--no-user-instructions"])).expect("parse")
        else {
            panic!("interactive")
        };
        assert!(i.no_user_instructions);
        assert!(one_shot(&["-p", "x", "--no-user-instructions"]));
        assert!(!one_shot(&["-p", "x"]));
        for (value, expected) in [
            ("1", true),
            ("TRUE", true),
            ("true", true),
            ("0", false),
            ("", false),
        ] {
            let _v = EnvVarGuard::set_str("CHELA_NO_USER_INSTRUCTIONS", value);
            assert_eq!(one_shot(&["-p", "x"]), expected, "env {value:?}");
        }
    }

    /// chela#1192 K6 (review r1): --orchestrate / --supervise children get the flag, never drop it.
    #[test]
    fn no_user_instructions_reaches_orchestrate_and_supervise_children() {
        let _guard = test_env_lock();
        let _env = EnvVarGuard::unset("CHELA_NO_USER_INSTRUCTIONS");
        let tasks = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        let Cli::Orchestrate(orch) = Cli::parse(&args(&[
            "--orchestrate",
            "--tasks",
            tasks,
            "--result",
            "/tmp/r",
            "--no-user-instructions",
        ]))
        .expect("parse") else {
            panic!("orchestrate")
        };
        assert_eq!(orch.passthrough, ["--no-user-instructions"]);
        let Cli::Supervise(sup) = Cli::parse(&args(&[
            "-p",
            "x",
            "--supervise",
            "--result",
            "/tmp/r",
            "--no-user-instructions",
        ]))
        .expect("parse") else {
            panic!("supervise")
        };
        assert_eq!(sup.passthrough, ["--no-user-instructions"]);
        let _v = EnvVarGuard::set_str("CHELA_NO_USER_INSTRUCTIONS", "1");
        let Cli::Supervise(env) =
            Cli::parse(&args(&["-p", "x", "--supervise", "--result", "/tmp/r"])).expect("parse")
        else {
            panic!("supervise")
        };
        assert_eq!(env.passthrough, ["--no-user-instructions"]);
    }

    #[test]
    fn instruction_scope_table() {
        use chela_kernel::InstructionScope::{Full, Hermetic, Project};
        assert_eq!(crate::instruction_scope(false, false), Full);
        assert_eq!(crate::instruction_scope(false, true), Project);
        assert_eq!(crate::instruction_scope(true, false), Hermetic);
        assert_eq!(crate::instruction_scope(true, true), Hermetic);
    }

    #[test]
    fn verbose_with_interactive() {
        let _guard = test_env_lock();
        let _k6 = EnvVarGuard::unset("CHELA_NO_USER_INSTRUCTIONS"); // chela#1192: a dev may export it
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
                sandbox_tmux: Default::default(),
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
                no_user_instructions: false,
                input_format: None,
                session_dir: None,
                detach: false,
                approval_channel: false,
                intent_nudge: false,
                approval_parent_tools: None,
                proactive: false,
                proactive_limits: chela_tools::budget::Limits::default(),
                proactive_raise_limits: false,
                unattended_idle_min: None,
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

    /// PR #1353 tester r6 (B / verbose): a `-v` tool row masks a known value split by an
    /// escaped line break at its start, its end, or several, before the summary cuts the
    /// input: no 6-char window of the value, every other byte kept, markers whole.
    #[test]
    fn verbose_tool_row_masks_split_secrets() {
        let k = "kL9qP2mN8vR4sT6wX3yZ7bD5";
        let secrets: std::collections::HashMap<String, String> =
            [("K".to_string(), k.to_string())].into_iter().collect();
        let observer = super::VerboseObserver {
            out: std::sync::Arc::new(std::sync::Mutex::new(std::io::sink())),
            use_color: false,
            max_width: 400,
            redactor: chela_context::redactor::SecretRedactor::new(&secrets),
        };
        let cases = [
            (
                r"true 'HEAD-kL9qP2mN8vR4\u000asT6wX3yZ7bD5'",
                "true 'HEAD-[REDACTED:K]'",
            ),
            (
                r"true 'kL9qP2mN8vR4\u000asT6wX3yZ7bD5-TAIL'",
                "true '[REDACTED:K]-TAIL'",
            ),
            (
                r"true 'HEAD-kL9qP2mN8vR4\nsT6wX3yZ7bD5'",
                "true 'HEAD-[REDACTED:K]'",
            ),
            (
                r"true 'HEAD-kL9qP2mN8vR4\r\nsT6wX3yZ7bD5'",
                "true 'HEAD-[REDACTED:K]'",
            ),
            (
                r"true 'KEEP-kL9qP2\nmN8vR4\u000asT6wX3\r\nyZ7bD5-END'",
                "true 'KEEP-[REDACTED:K]-END'",
            ),
            (
                r"true 'KEEP-kL9qP2mN8vR4sT6wX3yZ7bD5-END'",
                "true 'KEEP-[REDACTED:K]-END'",
            ),
        ];
        for (command, want) in cases {
            let input = serde_json::json!({ "command": command }).to_string();
            let (prefix, body) = observer.tool_line("bash", &input);
            assert_eq!(prefix, "[tool:bash] ");
            assert_eq!(body, format!("command=\"{want}\""), "{command}");
            let chars: Vec<char> = k.chars().collect();
            for window in chars.windows(6) {
                let frag: String = window.iter().collect();
                assert!(!body.contains(&frag), "{frag:?} in {body}");
            }
        }
        // A long redacted value is cut after the redaction and never splits a marker.
        let command = format!("{}{k}{}", "x".repeat(30), "y".repeat(30));
        let input = serde_json::json!({ "command": command }).to_string();
        let body = observer.tool_line("bash", &input).1;
        assert_eq!(body, format!("command=\"{}...\"", "x".repeat(30)));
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

    /// The first line a fresh emitter over a `Capture` wrote, after `emit` ran.
    fn first_wire_line(emit: impl FnOnce(&chela_transport::StreamEmitter)) -> serde_json::Value {
        let capture = Capture::default();
        let emitter = chela_transport::StreamEmitter::new(Box::new(capture.clone()), "t");
        emit(&emitter);
        let out = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        serde_json::from_str(out.lines().next().expect("a line")).expect("json")
    }

    /// chela#1299: `fail_turn` puts the class on its fatal `error`; `fail` (startup) does not.
    #[test]
    fn fail_turn_carries_the_class() {
        let v = first_wire_line(|emitter| {
            let class = chela_transport::ErrorClass {
                kind: "turn_failed".to_string(),
                retryable: false,
            };
            let code = ExitCode::TaskFailed;
            super::fail_turn(
                emitter,
                code,
                "turn_failed",
                "boom",
                (None, None),
                Some(class),
                None,
            );
        });
        assert_eq!(
            (
                v["code"].clone(),
                v["fatal"].clone(),
                v["kind"].clone(),
                v["retryable"].clone()
            ),
            (
                serde_json::json!("turn_failed"),
                serde_json::json!(true),
                serde_json::json!("turn_failed"),
                serde_json::json!(false)
            )
        );
        let v = first_wire_line(|emitter| {
            super::fail(emitter, ExitCode::Internal, "usage", "bad flag");
        });
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["agent", "code", "fatal", "message", "seq", "ts", "type"]
        );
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

    /// BUX-3 tester r2: a contiguous value split by a RAW tab, CR, CRLF, VT or FF is masked
    /// on `-v` (`[result]`/`[error]`), a label and a provider warning: each is redacted on
    /// the raw text before cleaning folds the separator into a space.
    #[test]
    fn raw_separator_split_value_is_masked_on_verbose_and_labels() {
        let secret = "left13right13";
        let redactor = redactor_of(&[("R2", secret)]);
        let observer = super::VerboseObserver {
            out: std::sync::Arc::new(std::sync::Mutex::new(std::io::sink())),
            use_color: false,
            max_width: 400,
            redactor: redactor.clone(),
        };
        for sep in ["\t", "\r", "\r\n", "\u{b}", "\u{c}"] {
            let input = format!("x left13{sep}right13 y");
            for shown in [
                super::display_safe(&redactor, &input),
                observer.result_line(&input, true).1,
                observer.result_line(&input, false).1,
                super::label_safe(&redactor, &input),
                super::redacted_warning(&redactor, &input),
            ] {
                assert!(shown.contains("[REDACTED:R2]"), "{sep:?} {shown:?}");
                let seen = chela_transport::text::visible_one_line(&shown);
                let chars: Vec<char> = secret.chars().collect();
                for w in chars.windows(6) {
                    let frag: String = w.iter().collect();
                    assert!(!seen.contains(&frag), "{sep:?} {frag:?} in {shown:?}");
                }
            }
        }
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
        // test_env_lock: this test swaps HOME and CHELA_HOME (env mutation).
        let _lock = test_env_lock();
        let _guard = HomeGuard;
        let home = tempfile_home();
        let delegation = |reply: &std::path::Path| chela_context::DelegationInfo {
            caller: "psak".to_string(),
            caller_tmux: None,
            reply_path: Some(reply.display().to_string()),
            task_id: Some("tmux-347".to_string()),
            issue: None,
            repo: None,
            ping_form: false,
        };
        // chela#131 v3 B1: CHELA_HOME apart from HOME. The mailbox root is the one startup
        // fixes (`startup_mailbox_root`): `<HOME>/.task-state/ping-reply`, never the
        // CHELA_HOME-derived task-state root; the reply lands under it.
        let home = home.canonicalize().expect("canonical HOME");
        let _home = EnvVarGuard::set("HOME", &home);
        let chela_home = home.join("apart/x/.chela");
        let _ch = EnvVarGuard::set("CHELA_HOME", &chela_home);
        let (task_state, _) = chela_tools::file_ops::default_task_state_root(None);
        assert_eq!(task_state, home.join("apart/x/.task-state"));
        let root =
            crate::startup_mailbox_root(false, false, Some(&task_state)).expect("mailbox root");
        assert_eq!(root, home.join(".task-state/ping-reply"));
        let reply = root.join("psak/e2e");
        let sent = chela_kernel::send_delegation_callback(
            &delegation(&reply),
            Ok(&root),
            "DONE",
            "phase=done",
        );
        assert_eq!(sent, Ok(chela_kernel::CallbackWriteOutcome::Wrote));
        let written = std::fs::read_to_string(reply.join("reply.md")).expect("reply file");
        assert!(written.contains("[DELEGATE-DONE] task=tmux-347"));
        assert!(
            !task_state.exists(),
            "the CHELA_HOME-derived task-state root must not be used"
        );
        // A path under the CHELA_HOME-derived root is outside the mailbox: refused.
        let under_task_state = task_state.join("ping-reply/psak/e2e");
        let refused = chela_kernel::send_delegation_callback(
            &delegation(&under_task_state),
            Ok(&root),
            "DONE",
            "x",
        )
        .expect_err("outside the mailbox root");
        assert!(
            refused.contains("outside the ping-reply mailbox root"),
            "{refused}"
        );
        assert!(!task_state.exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    /// chela#131 v3: the startup sources of the mailbox root — hermetic scratch, a subagent's
    /// rendered value taken verbatim (HOME not read), and B3: HOME unset or relative turns the
    /// mailbox off (`None`), a rendered value that is missing or relative too.
    #[test]
    fn startup_mailbox_root_sources() {
        use chela_kernel::capability::PING_REPLY_ROOT_ENV;
        let _lock = test_env_lock();
        let _guard = HomeGuard;
        let home = tempfile_home().canonicalize().expect("canonical");
        let scratch_ts = home.join("scratch/task-state");
        let hermetic = crate::startup_mailbox_root(false, true, Some(&scratch_ts));
        assert_eq!(hermetic, Ok(scratch_ts.join("ping-reply")));
        assert!(scratch_ts.join("ping-reply").is_dir(), "made at startup");
        assert!(
            !home.join(".task-state").exists(),
            "HOME not used when hermetic"
        );
        {
            let _parent = EnvVarGuard::set_str(PING_REPLY_ROOT_ENV, "/parent/ping-reply");
            let _h = EnvVarGuard::set_str("HOME", "relative");
            assert_eq!(
                crate::startup_mailbox_root(true, false, None),
                Ok(std::path::PathBuf::from("/parent/ping-reply"))
            );
        }
        // chela#131 A1-B6: every off cause is named, in one warning.
        let off = |subagent, hermetic| {
            let cause = crate::startup_mailbox_root(subagent, hermetic, None)
                .expect_err("the mailbox is off");
            let warning = crate::mailbox_off_warning(&cause);
            assert_eq!(warning.lines().count(), 1, "{warning}");
            assert!(warning.contains(&cause), "{warning}");
            cause
        };
        {
            let _parent = EnvVarGuard::set_str(PING_REPLY_ROOT_ENV, "rel/ping-reply");
            assert!(off(true, false).contains("is not absolute"));
        }
        std::env::remove_var(PING_REPLY_ROOT_ENV);
        // A1-B4: off in the parent (the key removed at render) — the child names it.
        assert!(off(true, false).contains("off in the parent session"));
        assert!(off(false, true).contains("no hermetic scratch"));
        {
            let _h = EnvVarGuard::set_str("HOME", "relative-home");
            assert!(off(false, false).contains("HOME is not absolute"));
        }
        {
            let dotdot = format!("{}/a/../b", home.display());
            let _h = EnvVarGuard::set_str("HOME", &dotdot);
            assert!(off(false, false).contains("`..` component"));
            assert!(!home.join("a").exists(), "nothing created for a `..` HOME");
        }
        #[cfg(unix)]
        {
            let real = home.join("real-home");
            std::fs::create_dir_all(&real).expect("real home");
            let link = home.join("link-home");
            std::os::unix::fs::symlink(&real, &link).expect("link home");
            let _h = EnvVarGuard::set("HOME", &link);
            assert!(off(false, false).contains("symlinked component in HOME"));
            assert!(
                !real.join(".task-state").exists(),
                "nothing created through the symlinked HOME"
            );
        }
        std::env::remove_var("HOME");
        assert!(off(false, false).contains("HOME is unset"));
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

    /// chela#1412: a bare filename (empty parent) validates against the current directory.
    #[test]
    fn worker_result_validate_result_path_accepts_a_bare_filename() {
        let name = format!("chela-1412-bare-{}.json", std::process::id());
        // The cwd's own mode (a group-writable checkout) may still refuse; only the empty
        // parent must not be reported as missing.
        match validate_result_path(
            std::path::Path::new(&name),
            Some(std::path::Path::new("/.chela-nonexistent")),
        ) {
            Ok(rp) => assert_eq!(rp.path.file_name().unwrap().to_str().unwrap(), name),
            Err(e) => assert!(!e.contains("parent not found"), "{e}"),
        }
    }

    /// chela#1412: the exact `--result` argument the `sessions` resume hint prints is accepted.
    #[test]
    fn sessions_resume_hint_result_path_passes_the_validator() {
        let id = format!("1412-hint-{}", std::process::id());
        let hint = crate::sessions::resume_hint(&id);
        let arg = hint
            .rsplit_once("--result ")
            .expect("hint names --result")
            .1;
        if let Err(e) = validate_result_path(
            std::path::Path::new(arg),
            Some(std::path::Path::new("/.chela-nonexistent")),
        ) {
            assert!(
                !e.contains("parent not found"),
                "hint {hint:?} rejected: {e}"
            );
        }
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

    /// chela#1074 M4: the shared error writer: status, reason, code and summary (capped).
    #[test]
    fn error_result_writes_status_error_with_reason() {
        let dir = std::env::temp_dir().join(format!("chela-1074-m4-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("r.json");
        let home = dir.join("home");
        let rp = validate_result_path(&path, Some(&home)).expect("valid path");
        let read = || -> serde_json::Value {
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
        };
        let zero = chela_context::worker_result::CostSummary::ZERO;
        let start = std::time::Instant::now();
        let msg = "--continue x: refused";
        let wrote = error_result(
            &rp,
            "session-select-failed",
            ExitCode::PolicyBlock,
            msg.into(),
            Some("sid".into()),
            0,
            zero.clone(),
            start,
            "p",
        );
        assert_eq!(wrote, None);
        let v = read();
        assert_eq!(v["status"], "error");
        assert_eq!(v["exit_reason"], "session-select-failed");
        assert_eq!(v["exit_code"], 2);
        assert_eq!(v["summary"], msg);
        assert_eq!(v["session_id"], "sid");
        assert_eq!(v["truncated"], false);
        let long = "é".repeat(600);
        assert_eq!(
            error_result(
                &rp,
                "head-check-failed",
                ExitCode::PolicyBlock,
                long,
                None,
                0,
                zero,
                start,
                "p"
            ),
            None
        );
        let v = read();
        assert_eq!(v["summary"].as_str().unwrap().chars().count(), 500);
        assert_eq!(v["truncated"], true);
        // A write that fails turns the refusal's code into Internal (the caller returns it).
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            error_result(
                &rp,
                "head-check-failed",
                ExitCode::PolicyBlock,
                "x".into(),
                None,
                0,
                chela_context::worker_result::CostSummary::ZERO,
                start,
                "p"
            ),
            Some(ExitCode::Internal)
        );
        let _ = std::fs::remove_dir_all(&dir);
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
                displays: Default::default(),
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
                    .find(|l| l.contains("more call"))
                    .expect("batch summary line")
            };
            let (renderer, mut observer) = recording_observer_with(&[]);
            for i in 0..5 {
                let id = format!("t{i}");
                observer.on_tool_call(&id, "bash", &format!(r#"{{"command":"cat f{i}.rs"}}"#));
                observer.on_tool_result(&id, &output, true);
            }
            renderer
                .lock()
                .unwrap()
                .render_turn_end("done", None, None, false, 5);
            let got = kb_line(renderer.lock().unwrap().recorded_lines().to_vec());
            let mut base = TextRenderer::new();
            base.record_lines();
            for i in 0..5 {
                let id = format!("t{i}");
                base.render_tool_call(&id, "bash", &format!(r#"{{"command":"cat f{i}.rs"}}"#));
                base.render_tool_result(&id, &output, true, std::time::Duration::ZERO);
            }
            base.render_turn_end("done", None, None, false, 5);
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

    fn pr3_store(name: &str) -> (std::path::PathBuf, chela_context::store::SessionStore) {
        let dir = std::env::temp_dir().join(format!(
            "chela-pr3-{name}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("sessions.db");
        let store =
            chela_context::store::SessionStore::open_or_create(&path, "m", "/tmp/chela-pr3")
                .expect("store");
        (path, store)
    }

    fn pr3_budget() -> chela_tools::budget::ProactiveBudget {
        chela_tools::budget::ProactiveBudget::new(chela_tools::budget::Limits {
            max_wakes: 5,
            ..chela_tools::budget::Limits::default()
        })
    }

    fn pr3_row(
        store: &chela_context::store::SessionStore,
    ) -> Option<chela_context::store::StoredProactive> {
        store
            .proactive_ledger()
            .expect("ledger")
            .load()
            .expect("load")
    }

    /// T-RES-OFF (B5): a session that never attaches a budget leaves the stored row alone.
    #[test]
    fn proactive_budget_off_session_leaves_the_row_alone() {
        let (_p, store) = pr3_store("off");
        let first = pr3_budget();
        first.attach_ledger(store.proactive_ledger().expect("l"), false);
        first.charge(chela_tools::budget::Kind::Wake).expect("wake");
        let before = pr3_row(&store);
        assert!(before.is_some());
        // A later non-proactive resume builds no budget and calls no ledger method.
        assert_eq!(pr3_row(&store), before);
    }

    /// T-NOSTORE (B13): a budget never attached to a ledger stays memory-only and open.
    #[test]
    fn proactive_budget_without_a_store_is_not_persisted() {
        let b = pr3_budget();
        assert!(b.exhausted().is_none());
        assert!(b.charge(chela_tools::budget::Kind::Wake).is_ok());
    }

    /// T22 (B6): `/retry` selects a task and injects a prompt; it charges nothing and writes no row.
    #[test]
    fn proactive_budget_retry_selection_changes_no_counter() {
        let (_p, store) = pr3_store("retry");
        let b = pr3_budget();
        b.attach_ledger(store.proactive_ledger().expect("l"), false);
        b.charge(chela_tools::budget::Kind::Wake).expect("wake");
        let (spent, row) = (b.spent(), pr3_row(&store));
        let mut real = husk(1);
        real.task_state = Some(saved_state("one"));
        assert!(select_retry_task(&[real]).is_some());
        assert_eq!((b.spent(), pr3_row(&store)), (spent, row));
    }

    /// T-WFAIL (B10): a failed write refuses the charge, leaves the counter and closes once.
    #[test]
    fn proactive_budget_failed_write_refuses_and_closes() {
        let (path, store) = pr3_store("wfail");
        let b = pr3_budget();
        b.attach_ledger(store.proactive_ledger().expect("l"), false);
        b.charge(chela_tools::budget::Kind::Wake).expect("wake");
        rusqlite::Connection::open(&path)
            .expect("open")
            .execute_batch("DROP TABLE proactive_state;")
            .expect("drop");
        let refused = b
            .charge(chela_tools::budget::Kind::Wake)
            .expect_err("write fails");
        assert!(
            refused.reason.starts_with("proactive state write failed"),
            "{refused:?}"
        );
        assert!(refused.first);
        assert_eq!(b.spent().wakes, 1, "counter unchanged");
        let again = b
            .charge(chela_tools::budget::Kind::Spawn)
            .expect_err("closed");
        assert!(!again.first);
    }

    fn pr3_deny_writes(path: &std::path::Path, update_only: bool) {
        let mut sql = "CREATE TRIGGER deny_u BEFORE UPDATE ON proactive_state \
                       BEGIN SELECT RAISE(ABORT,'denied'); END;"
            .to_string();
        if !update_only {
            sql.push_str(
                "CREATE TRIGGER deny_i BEFORE INSERT ON proactive_state \
                 BEGIN SELECT RAISE(ABORT,'denied'); END;",
            );
        }
        rusqlite::Connection::open(path)
            .expect("open")
            .execute_batch(&sql)
            .expect("triggers");
    }

    /// T-R1a (B-a): persistence on and no store closes the budget.
    #[test]
    fn proactive_budget_persist_on_without_store_is_closed() {
        let b = pr3_budget();
        let r = super::attach_proactive_ledger(&b, None, true, false).expect("restore");
        assert_eq!(
            r.problem.as_deref(),
            Some("proactive state unavailable: session store could not be opened")
        );
        assert!(b.charge(chela_tools::budget::Kind::Wake).is_err());
        assert!(b.exhausted().is_some());
    }

    /// chela#1079 gap (c): the start-up wiring itself (`bind_proactive_budget`, the one
    /// non-test caller of `attach_proactive_ledger`): it writes the row, restores and raises
    /// through the store it is given, closes with no store, and leaves a non-proactive row alone.
    #[test]
    fn proactive_budget_startup_wiring_attaches_through_the_store() {
        let events = |f: &dyn Fn(&chela_transport::StreamEmitter)| {
            let recorder = std::sync::Arc::new(EventRecorder::new());
            f(&chela_transport::StreamEmitter::new(
                Box::new(WriteInto(recorder.clone())),
                "test",
            ));
            recorder
                .events()
                .map(|e| e["type"].as_str().expect("type").to_string())
                .collect::<Vec<_>>()
        };
        let one_wake = || {
            chela_tools::budget::ProactiveBudget::new(chela_tools::budget::Limits {
                max_wakes: 1,
                ..chela_tools::budget::Limits::default()
            })
        };
        // Not proactive: nothing attached, nothing written.
        let (_p, store) = pr3_store("wiring-off");
        assert!(
            events(&|e| super::bind_proactive_budget(None, Some(&store), true, false, e))
                .is_empty()
        );
        assert_eq!(pr3_row(&store), None);
        // Proactive with a store: the row is written before any charge, and a charge reaches it.
        let first = one_wake();
        assert!(events(&|e| super::bind_proactive_budget(
            Some(&first),
            Some(&store),
            true,
            false,
            e
        ))
        .is_empty());
        assert_eq!(pr3_row(&store).expect("row").wakes, 0);
        first.charge(chela_tools::budget::Kind::Wake).expect("wake");
        assert!(first.charge(chela_tools::budget::Kind::Wake).is_err());
        // A resume restores the close; a raise through the same wiring lifts it.
        let resumed = one_wake();
        events(&|e| super::bind_proactive_budget(Some(&resumed), Some(&store), true, false, e));
        assert_eq!(resumed.exhausted().as_deref(), Some("max_wakes 1 reached"));
        let raised = pr3_budget();
        let seen =
            events(&|e| super::bind_proactive_budget(Some(&raised), Some(&store), true, true, e));
        assert_eq!(seen, ["budget_raised"]);
        raised
            .charge(chela_tools::budget::Kind::Wake)
            .expect("raised");
        assert_eq!(pr3_row(&store).expect("row").wakes, 2);
        // Persistence on and no store: closed, reported once.
        let lone = pr3_budget();
        let seen = events(&|e| super::bind_proactive_budget(Some(&lone), None, true, false, e));
        assert_eq!(seen, ["budget_exhausted"]);
        assert!(lone.charge(chela_tools::budget::Kind::Wake).is_err());
        // Persistence off and no store: memory only.
        let free = pr3_budget();
        assert!(
            events(&|e| super::bind_proactive_budget(Some(&free), None, false, false, e))
                .is_empty()
        );
        assert!(free.charge(chela_tools::budget::Kind::Wake).is_ok());
    }

    /// T-R1b (B-b): persistence off and no store stays memory-only.
    #[test]
    fn proactive_budget_persist_off_without_store_is_memory_only() {
        let b = pr3_budget();
        assert!(super::attach_proactive_ledger(&b, None, false, false).is_none());
        assert!(b.charge(chela_tools::budget::Kind::Wake).is_ok());
    }

    /// T-R1c (B-c): a ledger that cannot be opened closes the budget.
    #[test]
    fn proactive_budget_ledger_open_error_closes() {
        let b = pr3_budget();
        let r = super::attach_proactive_ledger(&b, Some(Err("x".to_string())), true, false)
            .expect("restore");
        assert_eq!(r.problem.as_deref(), Some("proactive state unavailable: x"));
        assert!(b.charge(chela_tools::budget::Kind::Wake).is_err());
    }

    /// chela#1074 (#1077 R1): a restore problem reaches the stream as one `budget_exhausted`;
    /// the first later refusal is not flagged `first`, so it is not emitted twice.
    #[test]
    fn restore_problem_emits_budget_exhausted_once() {
        let recorder = std::sync::Arc::new(EventRecorder::new());
        let emitter =
            chela_transport::StreamEmitter::new(Box::new(WriteInto(recorder.clone())), "test");
        let b = pr3_budget();
        let r = super::attach_proactive_ledger(&b, Some(Err("x".to_string())), true, false)
            .expect("restore");
        super::log_proactive_restore(&r, Some(&b), &emitter);
        let exhausted: Vec<serde_json::Value> = recorder
            .events()
            .filter(|e| e["type"] == "budget_exhausted")
            .collect();
        assert_eq!(exhausted.len(), 1, "{exhausted:?}");
        assert_eq!(exhausted[0]["reason"], "proactive state unavailable: x");
        let err = b
            .charge(chela_tools::budget::Kind::Wake)
            .expect_err("closed");
        assert_eq!(
            (err.reason.as_str(), err.first),
            ("proactive state unavailable: x", false)
        );
    }

    /// chela#1074 (tester r2): the restore event carries the full problem (scrubbed, one line),
    /// not only the short close reason.
    #[test]
    fn restore_problem_event_carries_the_full_detail() {
        let (path, store) = pr3_store("r-detail");
        let first = pr3_budget();
        first.attach_ledger(store.proactive_ledger().expect("l"), false);
        rusqlite::Connection::open(&path)
            .expect("db")
            .execute("UPDATE proactive_state SET wakes='bad'", [])
            .expect("corrupt");
        let recorder = std::sync::Arc::new(EventRecorder::new());
        let emitter =
            chela_transport::StreamEmitter::new(Box::new(WriteInto(recorder.clone())), "test");
        let b = pr3_budget();
        let r = super::attach_proactive_ledger(
            &b,
            Some(Ok(store.proactive_ledger().expect("l"))),
            true,
            false,
        )
        .expect("restore");
        super::log_proactive_restore(&r, Some(&b), &emitter);
        let reasons: Vec<String> = recorder
            .events()
            .filter(|e| e["type"] == "budget_exhausted")
            .map(|e| e["reason"].as_str().expect("reason").to_string())
            .collect();
        assert_eq!(
            reasons,
            ["stored proactive state unreadable: Invalid column type Text at index: 0, name: wakes"]
        );
        // A multi-line problem is one line on the wire.
        let recorder = std::sync::Arc::new(EventRecorder::new());
        let emitter =
            chela_transport::StreamEmitter::new(Box::new(WriteInto(recorder.clone())), "test");
        let b = pr3_budget();
        let r = super::attach_proactive_ledger(&b, Some(Err("a\nb".to_string())), true, false)
            .expect("restore");
        super::log_proactive_restore(&r, Some(&b), &emitter);
        let reason: Vec<String> = recorder
            .events()
            .filter(|e| e["type"] == "budget_exhausted")
            .map(|e| e["reason"].as_str().expect("reason").to_string())
            .collect();
        assert_eq!(reason.len(), 1);
        assert!(
            !reason[0].contains('\n') && reason[0].starts_with("proactive state unavailable: a"),
            "{reason:?}"
        );
    }

    /// chela#1059 L5: the parent's own model calls name what made their cost unknown.
    #[test]
    fn parent_call_cost_unknown_names_its_trigger() {
        let usage = chela_context::TokenUsage {
            input_tokens: 3,
            ..Default::default()
        };
        for (usage, cause) in [
            (None, "a model call reported no usage"),
            (Some(usage), "a model call had no price"),
        ] {
            let b = std::sync::Arc::new(chela_tools::budget::ProactiveBudget::new(
                chela_tools::budget::Limits {
                    max_usd: Some(1.0),
                    ..chela_tools::budget::Limits::default()
                },
            ));
            let ledger = super::UsageLedger::with_table(None, Some(b.clone()));
            ledger.add(Some("no-such-model"), usage.as_ref());
            assert_eq!(
                b.exhausted(),
                Some(format!("cost unknown ({cause}) with a max_usd cap set"))
            );
        }
    }

    /// T-R2 (B-d): a failed add_cost write is reported once and shows in status.
    #[test]
    fn proactive_budget_add_cost_write_failure_is_reported() {
        let (path, store) = pr3_store("r2");
        let b = pr3_budget();
        b.attach_ledger(store.proactive_ledger().expect("l"), false);
        b.charge(chela_tools::budget::Kind::Wake).expect("wake");
        pr3_deny_writes(&path, false);
        b.add_cost(Some(0.1), Some(5));
        assert!(b.status().contains("spend not saved"), "{}", b.status());
        assert_eq!(b.note_unsaved().len(), 1);
        assert!(b.note_unsaved().is_empty());
        assert_eq!(b.spent().tokens, 5);
    }

    /// T-R3 (B-e): a failed reopen reports no raise and closes the budget.
    #[test]
    fn proactive_budget_failed_reopen_reports_no_raise() {
        let (path, store) = pr3_store("r3");
        let first = chela_tools::budget::ProactiveBudget::new(chela_tools::budget::Limits {
            max_wakes: 1,
            ..chela_tools::budget::Limits::default()
        });
        first.attach_ledger(store.proactive_ledger().expect("l"), false);
        first.charge(chela_tools::budget::Kind::Wake).expect("wake");
        assert!(first.charge(chela_tools::budget::Kind::Wake).is_err());
        pr3_deny_writes(&path, true);
        let b = pr3_budget();
        let r = b.attach_ledger(store.proactive_ledger().expect("l"), true);
        assert!(r.raised.is_none(), "{r:?}");
        assert!(r.problem.is_some());
        assert!(b.exhausted().is_some());
        assert!(b.status().contains("spend not saved"), "{}", b.status());
    }

    /// T-R4 (B-f): a failed close save is recorded and reported.
    #[test]
    fn proactive_budget_close_save_failure_is_reported() {
        let (path, store) = pr3_store("r4");
        let b = pr3_budget();
        b.attach_ledger(store.proactive_ledger().expect("l"), false);
        pr3_deny_writes(&path, false);
        b.close("stop");
        assert_eq!(b.note_unsaved().len(), 1);
        assert!(b.status().contains("spend not saved"), "{}", b.status());
    }

    /// B8: an unreadable row starts the budget closed and overwrites nothing.
    #[test]
    fn proactive_budget_corrupt_row_starts_closed() {
        let (path, store) = pr3_store("corrupt");
        let first = pr3_budget();
        first.attach_ledger(store.proactive_ledger().expect("l"), false);
        first.charge(chela_tools::budget::Kind::Wake).expect("wake");
        rusqlite::Connection::open(&path)
            .expect("open")
            .execute("UPDATE proactive_state SET usd=-1", [])
            .expect("corrupt");
        let again = pr3_budget();
        let restore = again.attach_ledger(store.proactive_ledger().expect("l"), false);
        assert!(restore.problem.is_some());
        assert_eq!(
            again.exhausted().as_deref(),
            Some("stored proactive state unreadable")
        );
        let raw: i64 = rusqlite::Connection::open(&path)
            .expect("open")
            .query_row("SELECT wakes FROM proactive_state", [], |r| r.get(0))
            .expect("row");
        assert_eq!(raw, 1, "nothing overwritten");
    }

    /// chela#999 PR-5 T-flags: `--unattended` needs `--proactive`, `--idle-min` needs
    /// `--unattended` and is 1..=1440; the default idle limit is 10 minutes.
    #[test]
    fn unattended_flags_are_validated() {
        let err = |a: &[&str], needle: &str| {
            let parsed = Cli::parse(&args(a));
            assert!(
                matches!(&parsed, Err(m) if m.contains(needle)),
                "{a:?}: {parsed:?}"
            );
        };
        err(
            &["--interactive", "--unattended"],
            "--unattended needs --proactive",
        );
        err(
            &["--interactive", "--proactive", "--idle-min", "5"],
            "--idle-min needs --unattended",
        );
        for bad in ["0", "abc", "1441", "2.5"] {
            err(
                &[
                    "--interactive",
                    "--proactive",
                    "--unattended",
                    "--idle-min",
                    bad,
                ],
                "--idle-min must be",
            );
        }
        err(
            &[
                "--interactive",
                "--proactive",
                "--unattended",
                "--idle-min",
                "-1",
            ],
            "--idle-min requires a value",
        );
        let idle = |a: &[&str]| match Cli::parse(&args(a)) {
            Ok(Cli::Interactive(o)) => o.unattended_idle_min,
            other => panic!("{a:?}: {other:?}"),
        };
        assert_eq!(idle(&["--interactive", "--proactive"]), None);
        assert_eq!(
            idle(&["--interactive", "--proactive", "--unattended"]),
            Some(10)
        );
        assert_eq!(
            idle(&[
                "--interactive",
                "--proactive",
                "--unattended",
                "--idle-min",
                "1440"
            ]),
            Some(1440)
        );
    }

    /// chela#999 PR-5 AC2: without `--unattended` the chain is the one given, unwrapped.
    #[test]
    fn no_unattended_means_no_propose_layer() {
        use super::{
            proposals, AllowAllPolicy, HookEngine, HookPolicyEngine, HooksSection, PolicyChain,
            PolicyEngine,
        };
        let chain: Box<dyn PolicyEngine> = Box::new(PolicyChain::new());
        assert_eq!(super::propose_wrap(None, chain).policy_id(), "chain");
        let hooks: Box<dyn PolicyEngine> = Box::new(HookPolicyEngine::new(
            Box::new(AllowAllPolicy),
            HookEngine::new(HooksSection::default()),
        ));
        let u = proposals::Unattended::always_unattended();
        let wrapped = super::propose_wrap(Some(&u), hooks);
        let input = serde_json::json!({});
        assert_eq!(wrapped.policy_id(), "hook-policy", "forwards the inner id");
        assert!(matches!(
            wrapped.check("read_file", &input, None),
            chela_policy::PolicyDecision::Allow
        ));
    }

    /// T-FLAG: the raise flag needs `--proactive`; with it the option is set.
    #[test]
    fn proactive_budget_raise_flag_needs_proactive() {
        let parsed = Cli::parse(&args(&["--interactive", "--proactive-raise-limits"]));
        assert!(
            matches!(&parsed, Err(m) if m.contains("--proactive-raise-limits needs --proactive")),
            "{parsed:?}"
        );
        let parsed = Cli::parse(&args(&[
            "--interactive",
            "--proactive",
            "--proactive-raise-limits",
        ]));
        assert!(
            matches!(&parsed, Ok(Cli::Interactive(o)) if o.proactive_raise_limits),
            "{parsed:?}"
        );
        let parsed = Cli::parse(&args(&["--interactive", "--proactive"]));
        assert!(matches!(&parsed, Ok(Cli::Interactive(o)) if !o.proactive_raise_limits));
    }
}

/// chela#1202: a spawned child of an attended parent is never looser than the parent.
/// Invariant: every tool in the parent's approval set is decided in the child on the approval path
/// (`ApprovalChannel::decide` with a refusing gate), where no override and no tier source applies.
#[cfg(test)]
mod t1202_tests {
    use super::*;
    use chela_kernel::approval::{ApprovalChannel, RefuseGate};
    use chela_policy::{ConfigOverrides, OverrideEntry, PolicyDecision, ToolTier};
    use std::collections::{BTreeSet, HashMap};

    /// chela#1378 fix r1: capture the first wire line an emit closure writes.
    fn first_wire_line(emit: impl FnOnce(&chela_transport::StreamEmitter)) -> serde_json::Value {
        struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let sink = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let emitter = chela_transport::StreamEmitter::new(Box::new(Sink(sink.clone())), "t");
        emit(&emitter);
        let out = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
        serde_json::from_str(out.lines().next().expect("a line")).expect("json")
    }

    fn parse_cli(args: &[String]) -> Result<Cli, String> {
        Cli::parse_with_arm(args, &mut None, |_, _| Ok(()))
    }

    const TIER: &str = "tier.approval-required";

    fn set(tools: &[&str]) -> BTreeSet<String> {
        tools.iter().map(|t| (*t).to_string()).collect()
    }

    fn overrides(policy_id: &str) -> ConfigOverrides {
        ConfigOverrides::new(vec![OverrideEntry {
            policy_id: policy_id.to_string(),
            reason: "t1202".to_string(),
            expires: None,
        }])
    }

    fn cfg(pairs: &[(&str, ToolTier)], default: ToolTier) -> chela_policy::TierPolicy {
        let tiers: HashMap<String, ToolTier> =
            pairs.iter().map(|(k, v)| ((*k).to_string(), *v)).collect();
        chela_policy::TierPolicy::new(tiers, default)
    }

    /// The child's engine built by the SAME functions `build_runtime_with_emitter` uses.
    fn engine(
        profile: Option<&str>,
        tier: chela_policy::TierPolicy,
        forced: &BTreeSet<String>,
        ov: ConfigOverrides,
        human: Option<&str>,
    ) -> Box<dyn PolicyEngine> {
        let base = policy_base_chain(
            profile,
            tier,
            Box::new(AllowAllPolicy),
            frozen_approval_tiers(forced),
        );
        policy_stack(base, ov, human.map(str::to_string))
    }

    /// Decided as the child decides it: through a channel with the refusing gate installed.
    fn child_decide(engine: &dyn PolicyEngine, tool: &str, input: &str) -> PolicyDecision {
        let channel = ApprovalChannel::default();
        channel.install(Box::new(RefuseGate));
        channel
            .decide(engine, tool, input.to_string(), None, &mut |_| {})
            .0
    }

    fn denied_by(d: &PolicyDecision, id: &str) -> bool {
        matches!(d, PolicyDecision::Deny { policy_id, .. } | PolicyDecision::DenyTerminal { policy_id, .. } if policy_id == id)
    }

    const LS: &str = r#"{"command":"ls"}"#;

    #[test]
    fn t1202_env_override_cannot_lift_child_approval() {
        let e = engine(
            None,
            cfg(&[], ToolTier::AutoAllow),
            &set(&["bash"]),
            ConfigOverrides::default(),
            Some(TIER),
        );
        assert!(denied_by(&child_decide(e.as_ref(), "bash", LS), TIER));
        // Control: the same engine on the no-gate `check` path IS lifted, so the test bites.
        assert_eq!(
            chela_kernel::evaluate_policy(e.as_ref(), "bash", LS, None),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn t1202_config_override_file_cannot_lift_child_approval() {
        let e = engine(
            None,
            cfg(&[], ToolTier::AutoAllow),
            &set(&["bash"]),
            overrides(TIER),
            None,
        );
        assert!(denied_by(&child_decide(e.as_ref(), "bash", LS), TIER));
        assert_eq!(
            chela_kernel::evaluate_policy(e.as_ref(), "bash", LS, None),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn t1202_disk_tier_auto_allow_cannot_lift_forced_tier() {
        let e = engine(
            None,
            cfg(&[("bash", ToolTier::AutoAllow)], ToolTier::AutoAllow),
            &set(&["bash"]),
            ConfigOverrides::default(),
            None,
        );
        assert!(denied_by(&child_decide(e.as_ref(), "bash", LS), TIER));
    }

    #[test]
    fn t1202_profile_tier_cannot_lift_forced_tier() {
        for profile in ["implement", "review"] {
            let e = engine(
                Some(profile),
                cfg(&[], ToolTier::AutoAllow),
                &set(&["bash"]),
                ConfigOverrides::default(),
                None,
            );
            let d = child_decide(e.as_ref(), "bash", LS);
            assert!(!matches!(d, PolicyDecision::Allow), "{profile}: {d:?}");
        }
    }

    #[test]
    fn t1202_non_command_tool_in_parent_set_is_denied() {
        let input = r#"{"path":"a.txt","content":"x"}"#;
        let e = engine(
            None,
            cfg(&[], ToolTier::AutoAllow),
            &set(&["write_file"]),
            ConfigOverrides::default(),
            Some(TIER),
        );
        assert!(denied_by(
            &child_decide(e.as_ref(), "write_file", input),
            TIER
        ));
    }

    #[test]
    fn t1202_tool_outside_parent_set_unchanged() {
        let e = engine(
            None,
            cfg(&[], ToolTier::AutoAllow),
            &set(&["bash"]),
            ConfigOverrides::default(),
            None,
        );
        assert_eq!(
            child_decide(e.as_ref(), "read_file", r#"{"path":"README.md"}"#),
            PolicyDecision::Allow
        );
        let empty = engine(
            None,
            cfg(&[], ToolTier::AutoAllow),
            &set(&[]),
            ConfigOverrides::default(),
            None,
        );
        assert_eq!(
            child_decide(empty.as_ref(), "bash", LS),
            PolicyDecision::Allow,
            "an empty set forces nothing"
        );
    }

    #[test]
    fn t1202_terminal_deny_stays_terminal_in_child() {
        let e = engine(
            None,
            cfg(&[], ToolTier::AutoAllow),
            &set(&["bash"]),
            ConfigOverrides::default(),
            None,
        );
        let d = child_decide(e.as_ref(), "bash", r#"{"command":"git push origin main"}"#);
        assert!(
            matches!(
                d,
                PolicyDecision::Deny { .. } | PolicyDecision::DenyTerminal { .. }
            ),
            "{d:?}"
        );
        assert!(
            !denied_by(&d, TIER),
            "the git-safety deny wins, it never reaches the gate: {d:?}"
        );
    }

    #[test]
    fn t1202_non_object_input_denied() {
        let e = engine(
            None,
            cfg(&[], ToolTier::AutoAllow),
            &set(&["bash"]),
            ConfigOverrides::default(),
            Some(TIER),
        );
        for input in ["[1]", "\"ls\"", "not json"] {
            let d = child_decide(e.as_ref(), "bash", input);
            assert!(!matches!(d, PolicyDecision::Allow), "{input}: {d:?}");
        }
    }

    #[test]
    fn t1202_parse_approval_parent_tools() {
        let parsed = parse_cli(&[
            "-p".to_string(),
            "x".to_string(),
            "--approval-parent-tools".to_string(),
            "write_file,bash".to_string(),
        ]);
        let Ok(Cli::OneShot(o)) = parsed else {
            panic!("must parse: {parsed:?}")
        };
        assert_eq!(o.approval_parent_tools, Some(set(&["bash", "write_file"])));
        let empty = parse_cli(&[
            "-p".to_string(),
            "x".to_string(),
            "--approval-parent-tools".to_string(),
            String::new(),
        ]);
        assert!(
            matches!(&empty, Ok(Cli::OneShot(o)) if o.approval_parent_tools == Some(BTreeSet::new())),
            "{empty:?}"
        );
        let none = parse_cli(&["-p".to_string(), "x".to_string()]);
        assert!(matches!(&none, Ok(Cli::OneShot(o)) if o.approval_parent_tools.is_none()));
        let both = parse_cli(
            &[
                "--interactive",
                "--input-format",
                "stream-json",
                "--approval-channel",
                "--approval-parent-tools",
                "bash",
            ]
            .map(String::from),
        );
        assert!(
            matches!(&both, Err(m) if m.contains("cannot be combined")),
            "{both:?}"
        );
        let missing = parse_cli(&[
            "-p".to_string(),
            "x".to_string(),
            "--approval-parent-tools".to_string(),
        ]);
        assert!(missing.is_err(), "flag without value");
        for mode in [
            ["--orchestrate"].as_slice(),
            &["--supervise"],
            &["--attach", "/x"],
        ] {
            let mut args: Vec<String> = mode.iter().map(|s| s.to_string()).collect();
            args.extend(["--approval-parent-tools", "bash"].map(String::from));
            let r = parse_cli(&args);
            assert!(
                matches!(&r, Err(m) if m.contains("--approval-parent-tools cannot be combined")),
                "{mode:?}: {r:?}"
            );
        }
    }

    #[test]
    fn t1202_one_shot_conversion_keeps_parent_tools() {
        let Ok(Cli::OneShot(o)) =
            parse_cli(&["-p", "x", "--approval-parent-tools", "bash"].map(String::from))
        else {
            panic!("must parse")
        };
        let mut o = o;
        o.no_user_instructions = true; // chela#1192 K6: the field survives the conversion too.
        let common = one_shot_common(o, OutputFormat::Text, false, false);
        assert!(common.no_user_instructions);
        assert_eq!(common.approval_parent_tools, Some(set(&["bash"])));
        assert!(!common.approval_channel, "a child is never itself attended");
    }

    #[test]
    fn t1202_child_passthrough_carries_set_only_when_attended() {
        let base = vec!["--policy".to_string(), "headless".to_string()];
        let tools = set(&["write_file", "bash"]);
        assert_eq!(
            child_passthrough(base.clone(), false, &tools),
            base,
            "unattended argv is unchanged"
        );
        let attended = child_passthrough(base.clone(), true, &tools);
        assert_eq!(&attended[..2], &base[..]);
        assert_eq!(
            &attended[2..],
            ["--approval-parent-tools", "bash,write_file"]
        );
        let none = child_passthrough(Vec::new(), true, &BTreeSet::new());
        assert_eq!(
            none,
            ["--approval-parent-tools", ""],
            "an empty set is still passed"
        );
    }

    #[test]
    fn t1202_approval_set_sources() {
        let parent = set(&["write_file"]);
        assert_eq!(
            frozen_approval_tiers(&parent).unwrap(),
            HashMap::from([("write_file".into(), ToolTier::RequireApproval)]),
            "the parent set is frozen"
        );
        assert!(frozen_approval_tiers(&set(&[])).is_none());
        assert!(approval_default_for_commands(false, &HashMap::new()).is_none());
        let k3 = approval_default_for_commands(true, &HashMap::new()).unwrap();
        assert!(k3.contains_key("bash") && k3.keys().all(|t| chela_policy::is_command_tool(t)));
    }

    #[test]
    fn t1202_nested_child_set_is_superset() {
        let s = set(&["bash", "write_file"]);
        let enabled: BTreeSet<String> =
            ["bash", "write_file", "read_file"].map(String::from).into();
        // A child built with set S (permissive config and selected policy): its own set ⊇ S.
        let own = spawn_approval_tools(
            &enabled,
            &policy_base_chain(
                None,
                cfg(&[], ToolTier::AutoAllow),
                Box::new(AllowAllPolicy),
                frozen_approval_tiers(&s),
            ),
        );
        assert!(own.is_superset(&s), "{own:?}");
        assert!(!own.contains("read_file"));
    }

    #[test]
    fn t1281_l1_approval_source_wiring() {
        let none = HashMap::new();
        let child = approval_tiers_for(Some(&set(&["write_file"])), true, &none).unwrap();
        assert_eq!(
            child,
            HashMap::from([("write_file".into(), ToolTier::RequireApproval)]),
            "a child never gets main's default"
        );
        assert!(!child.contains_key("bash"));
        assert!(
            approval_tiers_for(Some(&set(&[])), true, &none).is_none(),
            "empty parent set: none, not main's default"
        );
        let main = approval_tiers_for(None, true, &none).unwrap();
        assert_eq!(main.get("bash"), Some(&ToolTier::RequireApproval));
        assert!(approval_tiers_for(None, false, &none).is_none());
    }

    /// chela#1349: queued prompts are reported once as not run; control lines (commands
    /// and STOP) are skipped, and the preview flattens multi-line input.
    #[test]
    fn not_run_exit_lines_reports_prompts_and_skips_control_lines() {
        let lines = vec![
            "a".to_string(),
            "b".to_string(),
            "/exit".to_string(),
            "STOP".to_string(),
            "/model glm".to_string(),
            "one\ntwo".to_string(),
        ];
        assert_eq!(
            super::not_run_exit_lines(lines),
            [
                "chela: not run (exit): a",
                "chela: not run (exit): b",
                "chela: not run (exit): one two",
            ]
        );
    }

    /// chela#1349: an over-long queued line is reported with the same 80-char preview
    /// (and `…`) the queued ack uses.
    #[test]
    fn not_run_exit_lines_uses_the_ack_preview() {
        let long = "x".repeat(90);
        assert_eq!(
            super::not_run_exit_lines(vec![long]),
            [format!("chela: not run (exit): {}…", "x".repeat(80))]
        );
    }

    /// chela#1349 review S2: the `/exit` race reports only a user-queued line. A
    /// proactive wake turn synthesized during the race was never queued, so it is
    /// never reported as `not run (exit)`.
    #[test]
    fn exit_race_never_reports_a_synthesized_wake_turn() {
        let wake = Some("proactive: CI is red".to_string());
        assert_eq!(super::exit_race_not_run(wake.clone(), true), None);
        assert_eq!(
            super::exit_race_not_run(wake, false),
            Some("proactive: CI is red".to_string())
        );
        assert_eq!(super::exit_race_not_run(None, false), None);
    }

    /// chela#1378: a provider HTTP-error body that echoes a registered secret value is
    /// masked on the error line by the redactor the binary installs on the renderer.
    #[test]
    fn render_error_redacts_a_registered_secret_value() {
        let redactor =
            chela_context::redactor::SecretRedactor::new(&std::collections::HashMap::from([(
                "MY_KEY".to_string(),
                "QaSyntheticBlueCedar7174".to_string(),
            )]));
        let mut renderer = chela_transport::text::TextRenderer::new();
        renderer.pin_display_for_tests(120);
        renderer.record_lines();
        let secrets = redactor.clone();
        renderer.set_display_redactor(std::sync::Arc::new(move |text: &str| {
            secrets.redact_for_display(text)
        }));
        renderer.render_error(
            "provider",
            "HTTP 400: invalid key QaSyntheticBlueCedar7174",
            true,
        );
        let line = renderer
            .recorded_lines()
            .last()
            .cloned()
            .unwrap_or_default();
        assert!(line.contains("[REDACTED:MY_KEY]"), "{line}");
        assert!(!line.contains("QaSyntheticBlueCedar7174"), "{line}");
    }

    /// chela#1378 fix r1 (F1): the renderer built by the shared constructor (used by
    /// one-shot `-p` text, interactive and orchestrator children) redacts a registered
    /// secret echoed by a provider error, and leaves a non-secret byte-identical.
    #[test]
    fn one_shot_text_renderer_masks_registered_secret_values() {
        let redactor =
            chela_context::redactor::SecretRedactor::new(&std::collections::HashMap::from([(
                "MY_KEY".to_string(),
                "QaSyntheticBlueCedar7174".to_string(),
            )]));
        let renderer = super::text_renderer_for(super::OutputFormat::Text, None, &redactor)
            .expect("text mode builds a renderer");
        let mut r = renderer.lock().expect("lock");
        r.pin_display_for_tests(120);
        r.record_lines();
        r.render_error(
            "provider",
            "HTTP 400: invalid key QaSyntheticBlueCedar7174",
            true,
        );
        assert_eq!(
            r.recorded_lines(),
            ["✗ [provider] HTTP 400: invalid key [REDACTED:MY_KEY]"]
        );
        r.render_error(
            "provider",
            "HTTP 400: invalid key QaOrdinaryBlueMaple7174",
            true,
        );
        assert_eq!(
            r.recorded_lines().last().unwrap(),
            "✗ [provider] HTTP 400: invalid key QaOrdinaryBlueMaple7174"
        );
    }

    /// chela#1378 fix r1 (F2): a turn error's `Event::Error` message is redacted for the
    /// registered-secret sinks (stream-json stdout and the JSONL event log); a non-secret
    /// message is byte-identical.
    #[test]
    fn fail_turn_redacts_a_registered_secret_value() {
        let redactor =
            chela_context::redactor::SecretRedactor::new(&std::collections::HashMap::from([(
                "MY_KEY".to_string(),
                "QaSyntheticBlueCedar7174".to_string(),
            )]));
        let v = first_wire_line(|emitter| {
            super::fail_turn(
                emitter,
                super::ExitCode::TaskFailed,
                "turn_failed",
                "provider echo: QaSyntheticBlueCedar7174",
                (None, None),
                None,
                Some(&redactor),
            );
        });
        assert_eq!(v["message"], "provider echo: [REDACTED:MY_KEY]");
        let plain = first_wire_line(|emitter| {
            super::fail_turn(
                emitter,
                super::ExitCode::TaskFailed,
                "turn_failed",
                "provider echo: QaOrdinaryBlueMaple7174",
                (None, None),
                None,
                Some(&redactor),
            );
        });
        assert_eq!(plain["message"], "provider echo: QaOrdinaryBlueMaple7174");
    }

    /// chela#1378 fix r2: the interactive transient turn-error `Event::Error` message
    /// (stream-json stdout and the JSONL event log) masks a registered secret value and
    /// leaves non-secret text byte-identical.
    #[test]
    fn transient_turn_error_message_redacts_a_registered_secret_value() {
        let redactor =
            chela_context::redactor::SecretRedactor::new(&std::collections::HashMap::from([(
                "MY_KEY".to_string(),
                "QaSyntheticBlueCedar7174".to_string(),
            )]));
        let v = first_wire_line(|emitter| {
            emitter.emit_lossy(&chela_transport::Event::Error {
                code: "turn_error".to_string(),
                fatal: false,
                message: super::transient_turn_error_message(
                    &"HTTP 503 echo: QaSyntheticBlueCedar7174",
                    &redactor,
                ),
                class: None,
            });
        });
        let message = v["message"].as_str().expect("message");
        assert!(message.contains("[REDACTED:MY_KEY]"), "{message}");
        assert!(!message.contains("QaSyntheticBlueCedar7174"), "{message}");
        assert_eq!(
            super::transient_turn_error_message(
                &"HTTP 503 echo: QaOrdinaryBlueMaple7174",
                &redactor
            ),
            "HTTP 503 echo: QaOrdinaryBlueMaple7174 (retryable — your context is preserved; \
             re-send your message to try again)"
        );
    }

    /// chela#1378 fix r2 (S3): `fail_aware`'s early stderr fallback masks a registered
    /// secret value (not only credential patterns) and leaves non-secret text unchanged.
    #[test]
    fn fail_aware_stderr_line_redacts_a_registered_secret_value() {
        let redactor =
            chela_context::redactor::SecretRedactor::new(&std::collections::HashMap::from([(
                "MY_KEY".to_string(),
                "QaSyntheticBlueCedar7174".to_string(),
            )]));
        let line = super::fail_aware_stderr_line(
            "provider_error",
            "HTTP 400 echo: QaSyntheticBlueCedar7174",
            &redactor,
        );
        assert!(line.contains("[REDACTED:MY_KEY]"), "{line}");
        assert!(!line.contains("QaSyntheticBlueCedar7174"), "{line}");
        assert_eq!(
            super::fail_aware_stderr_line(
                "provider_error",
                "HTTP 400 echo: QaOrdinaryBlueMaple7174",
                &redactor,
            ),
            "❌ [provider_error] HTTP 400 echo: QaOrdinaryBlueMaple7174"
        );
    }

    /// chela#1378 fix r1 (F3): the final auth-failure hint redacts the provider error text
    /// and leaves a non-secret value unchanged.
    #[test]
    fn auth_failure_hint_redacts_a_registered_secret_value() {
        let redactor =
            chela_context::redactor::SecretRedactor::new(&std::collections::HashMap::from([(
                "MY_KEY".to_string(),
                "QaSyntheticBlueCedar7174".to_string(),
            )]));
        let hint = super::auth_failure_hint(
            &"401 echo: QaSyntheticBlueCedar7174",
            "claude-opus-5",
            &redactor,
        );
        assert!(hint.contains("[REDACTED:MY_KEY]"), "{hint}");
        assert!(!hint.contains("QaSyntheticBlueCedar7174"), "{hint}");
        let plain = super::auth_failure_hint(
            &"401 echo: QaOrdinaryBlueMaple7174",
            "claude-opus-5",
            &redactor,
        );
        assert!(plain.contains("QaOrdinaryBlueMaple7174"), "{plain}");
    }
}

/// chela#43 P3-b1b (I2): the subagent ceiling built from the parent's effective state renders
/// what the legacy argv builders did, and only main.rs mints one.
#[cfg(test)]
#[cfg(unix)]
mod p3b1b_ceiling_tests {
    use super::*;
    use chela_kernel::capability::{Ceiling, Request, SpawnRequest};
    use chela_tools::file_ops::ConfinementContext;
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::time::Duration;

    fn interactive(flags: &[&str]) -> CommonOptions {
        let argv: Vec<String> = ["--interactive"]
            .iter()
            .chain(flags)
            .map(|a| (*a).into())
            .collect();
        match Cli::parse_with_arm(&argv, &mut None, |_, _| Ok(())) {
            Ok(Cli::Interactive(o)) => o,
            other => panic!("interactive options: {other:?}"),
        }
    }

    fn set(tools: &[&str]) -> BTreeSet<String> {
        tools.iter().map(|t| (*t).to_owned()).collect()
    }

    fn config() -> chela_kernel::ChelaConfig {
        chela_kernel::ChelaConfig::defaults_in("/tmp/chela-config-test")
    }

    /// The real confinement over `typed` (the default root `ts` first), as startup builds it.
    fn confinement(ts: &Path, typed: &[String]) -> ConfinementContext {
        let roots = std::iter::once(ts.to_owned()).chain(typed.iter().map(PathBuf::from));
        ConfinementContext::with_trusted(roots.collect()).unwrap()
    }

    /// `subagent_ceiling` with the policy auto-detected allow-all, no roots and no gh, tmux or
    /// approval set.
    fn plain(tools: &BTreeSet<String>) -> Ceiling {
        plain_in(tools, None)
    }

    fn plain_in(tools: &BTreeSet<String>, session: Option<&SessionStore>) -> Ceiling {
        let (gh, tmux, c) = (SandboxGh::default(), SandboxTmux::default(), config());
        let roots = confinement(Path::new("/"), &[]);
        let o = interactive(&[]);
        subagent_ceiling(
            &o,
            &c,
            tools,
            PolicyChoice::AllowAll,
            &roots,
            &gh,
            &tmux,
            set(&[]),
            session,
            None,
        )
        .unwrap()
    }

    /// A `/bin/sh` stand-in for chela that prints its argv, NUL-separated.
    fn dump_script(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("dump");
        std::fs::write(&path, "#!/bin/sh\nprintf '%s\\0' \"$@\"\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// The argv the inheriting grant (narrowed to `keep`) execs, through the guarded spawn.
    fn rendered(ceiling: Ceiling, dump: &Path, keep: Option<&BTreeSet<String>>) -> Vec<String> {
        let ceiling = ceiling.with_programs(&[dump.into()]).unwrap();
        let mut grant = ceiling.admit(&Request::default()).expect("admit");
        if let Some(keep) = keep {
            grant = grant.narrow_tools(keep);
        }
        let mut req = SpawnRequest::new(dump);
        (req.stdin, req.stdout) = (Some(Stdio::null()), Some(Stdio::piped()));
        // ETXTBSY: another test's fork may briefly hold the just-written script open.
        let child = grant.render().spawn_with(req, |s| loop {
            match s.spawn() {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                other => return other,
            }
        });
        let (child, _reserve) = child.expect("spawn").into_parts();
        let out = child.wait_with_output().unwrap().stdout;
        let out = String::from_utf8(out).unwrap();
        out.split_terminator('\0').map(str::to_owned).collect()
    }

    /// A greedy pairwise cover: every pair of values of any two axes is in some row.
    fn pairwise(radix: &[usize]) -> Vec<Vec<usize>> {
        let digits = |mut i: usize| radix.iter().map(|r| (i % r, i /= r).0).collect::<Vec<_>>();
        let all: Vec<Vec<usize>> = (0..radix.iter().product()).map(digits).collect();
        let pairs = |row: &[usize]| -> Vec<[usize; 4]> {
            let n = row.len();
            (0..n)
                .flat_map(|a| (a + 1..n).map(move |b| [a, row[a], b, row[b]]))
                .collect()
        };
        let covers: Vec<Vec<[usize; 4]>> = all.iter().map(|r| pairs(r)).collect();
        let mut open: HashSet<[usize; 4]> = covers.iter().flatten().copied().collect();
        let mut rows = Vec::new();
        while !open.is_empty() {
            let best = (0..all.len())
                .max_by_key(|&i| covers[i].iter().filter(|p| open.contains(*p)).count())
                .unwrap();
            open.retain(|p| !covers[best].contains(p));
            rows.push(all[best].clone());
        }
        rows
    }

    /// The ceiling renders, byte for byte, `--tools` + the legacy `child_passthrough(
    /// agent_child_args(..))` over a pairwise cover of every input axis.
    #[test]
    fn granted_argv_matches_legacy_builder_matrix() {
        use PolicyChoice::{AllowAll, Headless};
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let dirs = ["task-state", "a", "b"].map(|d| base.join(d));
        dirs.iter()
            .for_each(|d| std::fs::create_dir_all(d).unwrap());
        let dump = dump_script(&base);
        let policies = [
            (None, AllowAll),
            (None, Headless),
            (Some(AllowAll), AllowAll),
            (Some(Headless), Headless),
        ];
        let presets = [
            None,
            Some(SandboxPreset::ReadOnly),
            Some(SandboxPreset::WorkspaceWrite),
            Some(SandboxPreset::DangerFullAccess),
        ];
        let gh = [
            SandboxGh::default(),
            SandboxGh {
                enabled: Some(false),
                token_file: None,
            },
            SandboxGh {
                enabled: None,
                token_file: Some("/t".into()),
            },
        ];
        let allowed = set(&["agent", "bash", "msg_send", "read_file"]);
        let rows = pairwise(&[4, 2, 2, 3, 4, 3, 2, 3, 2]);
        assert!((16..=24).contains(&rows.len()), "{}", rows.len());
        for row in rows {
            let (explicit, policy) = policies[row[0]];
            let mut o = interactive(&[]);
            o.policy = explicit;
            o.profile = (row[1] == 1).then(|| "plan".to_owned());
            o.auth = (row[2] == 1).then_some(AuthChoice::Subscription);
            o.trusted_paths = dirs[1..=row[3]]
                .iter()
                .map(|d| d.display().to_string())
                .collect();
            o.sandbox_preset = presets[row[4]];
            let tmux = SandboxTmux {
                socket: (row[6] == 1).then(|| "/sock".to_owned()),
            };
            o.approval_channel = row[7] == 1;
            o.approval_parent_tools = (row[7] == 2).then(|| set(&["bash"]));
            let approval = [set(&[]), set(&["bash", "write_file"])][row[8]].clone();
            let roots = confinement(&dirs[0], &o.trusted_paths);
            let ceiling = subagent_ceiling(
                &o,
                &config(),
                &allowed,
                policy,
                &roots,
                &gh[row[5]],
                &tmux,
                approval.clone(),
                None,
                None,
            )
            .unwrap();
            let legacy = agent_child_args(
                &o.trusted_paths,
                child_policy_args(explicit, policy),
                o.profile.as_deref(),
                o.auth,
                o.sandbox_preset,
                &gh[row[5]],
                &tmux,
            );
            let legacy = child_passthrough(legacy, row[7] != 0, &approval);
            let want = [
                vec!["--tools".to_owned(), "bash,read_file".to_owned()],
                legacy,
            ]
            .concat();
            assert_eq!(rendered(ceiling, &dump, None), want, "row {row:?}");
        }
        // An empty intersection still passes the flag, with an empty list.
        assert_eq!(
            rendered(plain(&allowed), &dump, Some(&set(&[]))),
            ["--tools", ""]
        );
    }

    /// The call site's inputs as startup builds them (parsed flags, a config file, the real
    /// confinement over a symlinked and a `..` trusted path) land in the right fields: roots
    /// canonical, not as typed (the one intended difference from the legacy argv), and R4: a
    /// sandbox set only in config reaches the child, while the flag still wins.
    #[test]
    fn subagent_ceiling_wires_the_parsed_options() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (real, link, ts) = (base.join("real"), base.join("link"), base.join("ts"));
        [&real, &ts]
            .iter()
            .for_each(|d| std::fs::create_dir_all(d).unwrap());
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let (link, dotted) = (
            link.display().to_string(),
            format!("{}/../real", real.display()),
        );
        let flags = [
            "--trusted-path",
            &link,
            "--trusted-path",
            &dotted,
            "--policy",
            "headless",
        ];
        let more = [
            "--profile",
            "plan",
            "--auth",
            "subscription",
            "--approval-parent-tools",
            "",
        ];
        let mut o = interactive(&[&flags[..], &more].concat());
        let mut config = config();
        let preset = serde_json::json!({"sandbox": {"preset": "read-only"}});
        config
            .apply_file(&preset, Path::new("config.json"))
            .unwrap();
        let gh = SandboxGh {
            enabled: Some(false),
            token_file: None,
        };
        let tmux = SandboxTmux {
            socket: Some("/sock".into()),
        };
        let roots = confinement(&ts, &o.trusted_paths);
        let (tools, approval) = (set(&["agent", "bash", "read_file"]), set(&["bash"]));
        let real = real.display().to_string();
        let mut want = [
            "--tools",
            "bash,read_file",
            "--trusted-path",
            &real,
            "--trusted-path",
            &real,
            "--sandbox",
            "read-only",
        ]
        .map(String::from)
        .to_vec();
        want.extend(
            [
                "--no-gh",
                "--allow-tmux",
                "/sock",
                "--policy",
                "headless",
                "--profile",
                "plan",
            ]
            .map(String::from),
        );
        want.extend(
            ["--auth", "subscription", "--approval-parent-tools", "bash"].map(String::from),
        );
        for (flag, preset) in [
            (None, "read-only"),
            (Some(SandboxPreset::WorkspaceWrite), "workspace-write"),
        ] {
            o.sandbox_preset = flag;
            want[7] = preset.to_owned();
            let c = subagent_ceiling(
                &o,
                &config,
                &tools,
                PolicyChoice::Headless,
                &roots,
                &gh,
                &tmux,
                approval.clone(),
                None,
                None,
            )
            .unwrap();
            assert_eq!(rendered(c, &dump_script(&base), None), want);
        }
    }

    /// Every tool the parent registers reaches the ceiling unchanged (no normalisation or
    /// token check drops one), except `agent` and `msg_send`, which a child never holds.
    #[test]
    fn ceiling_matches_parent_registry() {
        let mut allowed: BTreeSet<String> = chela_tools::chela_tool_specs()
            .iter()
            .map(|s| s.name.clone())
            .collect();
        allowed.extend(proactive_tool_names(true));
        allowed.extend(["agent", "msg_send", "skill", "x_search"].map(String::from));
        let ceiling = plain(&allowed);
        allowed.retain(|t| t != "agent" && t != "msg_send");
        assert_eq!(ceiling.tools(), &allowed);
    }

    /// #122 R2 (B14): the parent warns at startup when it offers `agent` and `msg_send` is not
    /// auto-allowed (named or by the default tier); never without the agent tool.
    #[test]
    fn parent_warns_when_children_mail_needs_approval() {
        use chela_policy::ToolTier::{AutoAllow, Forbidden, RequireApproval};
        assert!(msg_send_tier_warning(true, Some(RequireApproval), AutoAllow).is_some());
        assert!(msg_send_tier_warning(true, Some(Forbidden), AutoAllow).is_some());
        assert!(msg_send_tier_warning(true, None, RequireApproval).is_some());
        assert!(msg_send_tier_warning(true, Some(AutoAllow), RequireApproval).is_none());
        assert!(msg_send_tier_warning(true, None, AutoAllow).is_none());
        assert!(msg_send_tier_warning(false, Some(RequireApproval), AutoAllow).is_none());
    }

    /// chela#129 (B14): a `tool_tiers` key naming `msg_send` is not a typo — the tool is
    /// built-in (registered for a child), so a parent naming it must not print the warning.
    #[test]
    fn msg_send_tier_is_not_a_typo() {
        let allowed: BTreeSet<String> = chela_tools::chela_tool_specs()
            .iter()
            .map(|s| s.name.clone())
            .collect();
        assert!(!unknown_tier_tool("msg_send", &allowed));
        assert!(!unknown_tier_tool("mcp__x__y", &allowed));
        assert!(unknown_tier_tool("msg_sned", &allowed));
    }

    /// I5-child-mail (B10): `msg_send` is registered only with the subagent marker, a
    /// non-empty parent session id, `msg_send` in `--tools` and the parent's call id; the route
    /// is the launch's, never the model's. Mutation f5 (no marker check) reds this.
    #[test]
    fn msg_send_only_registered_with_marker_and_env_and_grant() {
        let tools = ["read_file".to_owned(), "msg_send".to_owned()];
        let at = (Path::new("/db/s.db"), "/w", "parent-rev");
        let sid = || Some("S1".to_owned());
        let call = || Some("toolu_7".to_owned());
        let m = child_mailbox(true, Some(&tools), sid(), call(), at).expect("registered");
        let got = (m.parent_session_id(), m.parent_call_id(), m.sender());
        assert_eq!(got, ("S1", "toolu_7", "parent-rev"));
        assert_eq!((m.cwd(), m.db_path()), ("/w", at.0));
        let refused = [
            child_mailbox(false, Some(&tools), sid(), call(), at),
            child_mailbox(true, Some(&tools[..1]), sid(), call(), at),
            child_mailbox(true, None, sid(), call(), at),
            child_mailbox(true, Some(&tools), None, call(), at),
            child_mailbox(true, Some(&tools), Some(String::new()), call(), at),
            child_mailbox(true, Some(&tools), sid(), None, at),
        ];
        assert!(refused.iter().all(Option::is_none));
    }

    /// P3-b1b-2 (I2-live, mutation f): the ceiling is built from the parent's FINAL session
    /// store: after every select / re-open, and the store is never replaced afterwards.
    #[test]
    fn ceiling_built_after_final_session_store() {
        const SRC: &str = include_str!("main.rs");
        let body = SRC.split("fn build_runtime_with_emitter(").nth(1).unwrap();
        let body = body.split("\n}\n").next().unwrap();
        let at = |s: &str| body.find(s).unwrap_or_else(|| panic!("{s}"));
        let ceiling = at("subagent_ceiling(");
        assert!(at("select_session_store(") < ceiling);
        assert!(body.rfind("open_fresh_session_store(").unwrap() < ceiling);
        assert!(ceiling < at("ConversationRuntime::new("));
        let call = body[ceiling..].split(");").next().unwrap();
        assert!(call.contains("session_store.as_ref()"), "{call}");
        assert!(
            !body[ceiling..].contains("session_store ="),
            "re-opened after"
        );
        // A re-opened store (the load-failure path) is a new session: the child gets its id.
        let tmp = tempfile::tempdir().unwrap();
        let (db, cwd) = (tmp.path().join("s.db"), tmp.path().display().to_string());
        let first = SessionStore::open_or_create(&db, "m", &cwd).unwrap();
        let last = SessionStore::open_or_create(&db, "m", &cwd).unwrap();
        assert_ne!(first.session_id(), last.session_id());
        let dump = tmp.path().canonicalize().unwrap().join("dump-sid");
        let sh = "#!/bin/sh\nprintf '%s\\0' \"$@\" \"${CHELA_PARENT_SESSION_ID-unset}\"\n";
        std::fs::write(&dump, sh).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dump, std::fs::Permissions::from_mode(0o755)).unwrap();
        let argv = rendered(plain_in(&set(&["bash"]), Some(&last)), &dump, None);
        assert_eq!(argv[..2], ["--tools", "bash,msg_send"]);
        assert_eq!(argv.last().map(String::as_str), Some(last.session_id()));
    }

    /// A1: a subagent's roots must be canonical (a root swapped after its parent's check is
    /// refused); without the marker, typed roots are unchanged CLI behaviour.
    #[test]
    fn subagent_trusted_roots_must_be_canonical() {
        let tail = |p: &str| p.rsplit('/').next().unwrap_or_default().to_owned();
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().canonicalize().unwrap();
        let link = real.with_extension("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let (real, link) = (real.display().to_string(), link.display().to_string());
        assert_eq!(
            subagent_roots_canonical(true, std::slice::from_ref(&real)),
            Ok(())
        );
        for typed in [
            link.clone(),
            "rel".into(),
            format!("{real}/../{}", tail(&real)),
        ] {
            let err = subagent_roots_canonical(true, &[real.clone(), typed.clone()]).unwrap_err();
            assert!(
                err.contains("not canonical") && err.contains(&typed),
                "{err}"
            );
            // A root that does not resolve keeps its error kind (R2 low).
            assert_eq!(typed == "rel", err.contains("entity not found"), "{err}");
            assert_eq!(subagent_roots_canonical(false, &[typed]), Ok(()));
        }
        let _ = std::fs::remove_file(&link);
    }

    /// `dev:ino` of each root, read here with `MetadataExt` (the oracle for `root_ids`).
    fn ids(roots: &[&Path]) -> std::ffi::OsString {
        use std::os::unix::fs::MetadataExt;
        let id =
            |p: &&Path| std::fs::symlink_metadata(p).map(|m| format!("{}:{}", m.dev(), m.ino()));
        roots
            .iter()
            .map(id)
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .join(",")
            .into()
    }

    /// A canonical base with real dirs `ts` (the default root) and `real` (a trusted root).
    fn root_dirs() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let (ts, real) = (base.join("ts"), base.join("real"));
        [&ts, &real]
            .iter()
            .for_each(|d| std::fs::create_dir(d).unwrap());
        (tmp, ts, real)
    }

    /// chela#114 B2 (I2-roots, mutation r1): the child's roots are the rendered strings, stored
    /// byte for byte. Spelled with a trailing `/.`, each passes every check as the same root
    /// (`Path` equality) while a second resolution would rewrite its bytes; and
    /// `from_verified` keeps a symlink as given.
    #[test]
    fn child_stores_rendered_roots_verbatim() {
        let (_tmp, ts, real) = root_dirs();
        let spelled = |p: &Path| format!("{}/.", p.display());
        let trusted = [spelled(&real)];
        let got = subagent_confinement(
            &ts,
            &trusted,
            Some(spelled(&ts).into()),
            Some(ids(&[&ts, &real])),
        )
        .unwrap();
        let stored: Vec<&std::ffi::OsStr> =
            got.trusted_paths.iter().map(|p| p.as_os_str()).collect();
        assert_eq!(
            stored,
            [spelled(&ts), spelled(&real)].map(std::ffi::OsString::from)
        );
        let link = real.with_file_name("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let got = ConfinementContext::from_verified(vec![link.clone()]).unwrap();
        assert_eq!(got.trusted_paths, [link]);
        assert!(ConfinementContext::from_verified(vec!["rel".into()]).is_err());
    }

    /// chela#114 B4 (mutation r2): the child refuses unless the rendered default root is present
    /// and equals its own default resolved now, and says which way it differs.
    #[test]
    fn child_default_root_must_equal_the_rendered_one() {
        let (_tmp, ts, real) = root_dirs();
        let check = |computed: &Path, rendered: Option<&Path>| {
            let rendered = rendered.map(|r| r.as_os_str().to_owned());
            subagent_confinement(computed, &[], rendered, Some(ids(&[&ts]))).map(|_| ())
        };
        assert_eq!(check(&ts, Some(&ts)), Ok(()));
        let absent = check(&ts, None).unwrap_err();
        assert!(
            absent.contains("CHELA_SUBAGENT_TASK_STATE_ROOT"),
            "{absent}"
        );
        let home = check(&real, Some(&ts)).unwrap_err();
        assert!(home.contains("HOME or CHELA_HOME differ"), "{home}");
        // `ln -s / <default root>` after the parent rendered it.
        std::fs::rename(&ts, ts.with_extension("moved")).unwrap();
        std::os::unix::fs::symlink("/", &ts).unwrap();
        let swapped = check(&ts, Some(&ts)).unwrap_err();
        assert!(swapped.contains("moved or became a symlink"), "{swapped}");
        let gone = check(&ts.with_extension("gone"), Some(&ts)).unwrap_err();
        assert!(
            gone.contains("does not resolve (entity not found)"),
            "{gone}"
        );
    }

    /// chela#114 B5 (mutation r4): a real directory renamed into a root's place keeps the root's
    /// canonical string, so only the `dev:ino` the parent rendered catches it.
    #[test]
    fn root_inode_binding_mismatch_refused() {
        // The task-state root (index 0) and a trusted root, each swapped in turn (A1).
        for swap in 0..2 {
            let (_tmp, ts, real) = root_dirs();
            let trusted = [real.display().to_string()];
            let check = |rendered_ids: Option<std::ffi::OsString>| {
                let ts_os = Some(ts.clone().into());
                subagent_confinement(&ts, &trusted, ts_os, rendered_ids).map(|_| ())
            };
            let held = ids(&[&ts, &real]);
            assert_eq!(check(Some(held.clone())), Ok(()));
            let target = [&ts, &real][swap];
            std::fs::rename(target, target.with_extension("old")).unwrap();
            std::fs::create_dir(target).unwrap();
            let err = check(Some(held)).unwrap_err();
            let named = format!("{target:?} is not the object the parent checked");
            assert!(err.contains(&named), "{err}");
            let err = check(None).unwrap_err();
            assert!(err.contains("without CHELA_SUBAGENT_ROOT_IDS"), "{err}");
        }
    }

    /// chela#114 B6: without the marker the roots are resolved once as before (symlinked and
    /// `..` roots allowed, stored canonical); with it, nothing is accepted unrendered.
    #[test]
    fn cli_without_marker_unchanged() {
        let (_tmp, ts, real) = root_dirs();
        let link = real.with_file_name("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let typed = [
            link.display().to_string(),
            format!("{}/../real", ts.display()),
        ];
        let got = startup_confinement(&ts, &typed, None).unwrap();
        assert_eq!(got.trusted_paths, [ts.clone(), real.clone(), real.clone()]);
        assert!(startup_confinement(&ts, &typed, Some((None, None))).is_err());
    }

    /// The lines of `src` outside `#[cfg(test)]` items, by rustfmt's layout (`cargo fmt
    /// --check` gates it): a multi-line item ends at the first later line at the attribute's
    /// indent that closes it (`}`, or `)`/`]` ending a statement); a signature continuation
    /// (`) -> T {`, `where`, `{`) stays inside, and any other line starts the next item.
    fn production_lines(src: &str) -> Vec<&str> {
        let indent = |l: &str| l.len() - l.trim_start().len();
        let (mut out, mut skip) = (Vec::new(), None::<usize>);
        let mut lines = src.lines().peekable();
        while let Some(line) = lines.next() {
            let t = line.trim_start();
            if let Some(at) = skip {
                let statement_end = t.starts_with([')', ']']) && t.ends_with([';', ',']);
                let inside = t.starts_with([')', ']', '{']) || t.starts_with("where");
                if t.is_empty() || indent(line) > at || (inside && !statement_end) {
                    continue;
                }
                skip = None;
                if t.starts_with('}') || statement_end {
                    continue;
                }
            }
            if t.starts_with("#[cfg(test)]") || t.starts_with("#[cfg(all(test") {
                let at = indent(line);
                while lines
                    .peek()
                    .is_some_and(|l| l.trim_start().starts_with("#["))
                {
                    lines.next();
                }
                let header = lines.next().unwrap_or_default().trim_end();
                if !(header.ends_with(';') || header.ends_with(',')) {
                    skip = Some(at);
                }
                continue;
            }
            out.push(line);
        }
        out
    }

    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// I2: a ceiling is built from the parent's real state only in main.rs. Outside
    /// `#[cfg(test)]` code no other source file under `crates/*/src` names `Ceiling::new(`
    /// or a `Capabilities {` literal (capability.rs defines them).
    #[test]
    fn capabilities_minted_only_in_main() {
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let mut files = Vec::new();
        for krate in std::fs::read_dir(crates).unwrap() {
            let src = krate.unwrap().path().join("src");
            if src.is_dir() {
                rust_files(&src, &mut files);
            }
        }
        let mut minting = Vec::new();
        for file in &files {
            let text = std::fs::read_to_string(file).unwrap();
            let prod = production_lines(&text);
            let hits = |needle: &str| prod.iter().filter(|l| l.contains(needle)).count();
            if hits("Ceiling::new(") + hits("Capabilities {") > 0 {
                minting.push(file.strip_prefix(crates).unwrap().display().to_string());
            }
        }
        minting.sort();
        assert_eq!(
            minting,
            ["chela-kernel/src/capability.rs", "chela/src/main.rs"]
        );
        let main = std::fs::read_to_string(crates.join("chela/src/main.rs")).unwrap();
        let prod = production_lines(&main);
        assert!(
            prod.iter().any(|l| l.contains("Ceiling::new(")),
            "the scan sees main's mint"
        );
        let src = "#[cfg(test)]\nfn t(\n    a: u8,\n) -> u8 {\n    Ceiling::new(x)\n}\nfn p() {}\n";
        assert_eq!(production_lines(src), ["fn p() {}"]);
    }

    /// chela#43 P3-a2b-2 (I2-budget): the subagent ceiling carves from the SAME guard Arc the
    /// paid-budget client holds, so the parent's spend and each child's carve share one task
    /// cap. Mutation (ceiling given a different or no guard) reds the ptr_eq.
    #[test]
    fn subagent_ceiling_shares_the_paid_budget_guard_arc() {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        use chela_providers::fallback::FallbackApiClient;
        struct NoApi;
        impl ApiClient for NoApi {
            fn stream(
                &mut self,
                _request: chela_kernel::ApiRequest,
            ) -> Result<chela_kernel::StreamOutcome, RuntimeError> {
                unreachable!("not streamed in this test")
            }
        }
        let tmp = tempfile::tempdir().unwrap();
        let ledger = BudgetLedger::new(tmp.path().join("budget.db"), 1_000_000);
        let paid_budget: Option<Arc<TaskGuard>> =
            Some(Arc::new(TaskGuard::new(ledger, None, Some(100))));
        // The real wiring site: main calls this same function.
        let (client, subagent_budget) = share_paid_budget(
            FallbackApiClient::new("provider".into(), Box::new(NoApi), "m".into()),
            paid_budget,
        );
        let (gh, tmux, c) = (SandboxGh::default(), SandboxTmux::default(), config());
        let roots = confinement(Path::new("/"), &[]);
        let o = interactive(&[]);
        let ceiling = subagent_ceiling(
            &o,
            &c,
            &set(&["bash"]),
            PolicyChoice::AllowAll,
            &roots,
            &gh,
            &tmux,
            set(&[]),
            None,
            subagent_budget.as_ref(),
        )
        .unwrap();
        let client_guard = client
            .paid_budget_guard()
            .expect("the client holds the guard");
        let ceiling_guard = ceiling
            .budget_guard()
            .expect("the ceiling carved from a guard");
        assert!(Arc::ptr_eq(client_guard, ceiling_guard));
        assert!(Arc::ptr_eq(
            ceiling_guard,
            subagent_budget.as_ref().unwrap()
        ));
        // One balance: the child's carve comes out of the guard the parent's calls use.
        let grant = ceiling.admit(&Request::default()).unwrap();
        assert_eq!(client_guard.remaining(), Some(75));
        drop(grant);
        assert_eq!(client_guard.remaining(), Some(100));
    }

    /// chela#43 P3-a2b-2 (I2-budget) integration: a real ceiling over a ledger-backed task
    /// guard spawns 2 children through the real subagent runner. The carves the children
    /// actually read from their env stay within the cap, and the second child's carve is the
    /// default share (0.25) of what the first child's charge left.
    #[test]
    fn two_children_with_a_ledger_stay_within_the_cap_and_share_what_remains() {
        use chela_context::paid_budget::{BudgetLedger, TaskGuard};
        use chela_tools::agent_defs::AgentRegistry;
        use chela_tools::subagent::{caller_timeout_floor, SubagentContext};
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        for dir in ["proj/.claude/agents", "logs"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        std::fs::write(
            base.join("proj/.claude/agents/rev.md"),
            "---\nname: rev\ndescription: reviews\ntools: Read\nmodel: sonnet\n---\nYou review.",
        )
        .unwrap();
        let carves = base.join("carves");
        let bin = base.join("fake-chela");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"${{CHELA_TASK_BUDGET_USD-unset}}\" >> '{}'\n\
                 while [ $# -gt 0 ]; do [ \"$1\" = --result ] && R=\"$2\"; shift; done\n\
                 echo '{{\"summary\":\"ok\"}}' > \"$R\"\n",
                carves.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cap: i64 = 1_000_000;
        let ledger = BudgetLedger::new(base.join("budget.db"), 1_000_000);
        let guard = Arc::new(TaskGuard::new(ledger, None, Some(cap)));
        let (gh, tmux, c) = (SandboxGh::default(), SandboxTmux::default(), config());
        let roots = confinement(Path::new("/"), &[]);
        let o = interactive(&[]);
        let ceiling = subagent_ceiling(
            &o,
            &c,
            &set(&["bash", "read_file"]),
            PolicyChoice::AllowAll,
            &roots,
            &gh,
            &tmux,
            set(&[]),
            None,
            Some(&guard),
        )
        .unwrap()
        .with_programs(std::slice::from_ref(&bin))
        .unwrap();
        let ctx = SubagentContext {
            chela_bin: bin,
            parent_model: "claude-sonnet-5".to_string(),
            parent_agent_id: "parent".to_string(),
            ceiling,
            registry: AgentRegistry::discover(&base.join("proj"), None),
            stall: Duration::from_secs(20),
            caller_timeout_floor: caller_timeout_floor(None),
            logs_dir: Some(base.join("logs")),
            cancel: None,
            on_note: None,
            background: Arc::default(),
            budget: None,
            attendance: None,
        };
        let call = r#"{"subagent_type":"rev","description":"d","prompt":"look"}"#;
        ctx.run_blocking("c1", call).expect("first child runs");
        ctx.run_blocking("c2", call).expect("second child runs");
        let seen: Vec<i64> = std::fs::read_to_string(&carves)
            .unwrap()
            .lines()
            .map(|l| l.parse::<f64>().unwrap())
            .map(|usd| chela_context::paid_budget::cap_micros(usd).unwrap())
            .collect();
        assert_eq!(seen.len(), 2, "two children read a carve");
        let share = c.subagent_budget_share();
        let first = (cap as f64 * share).floor() as i64;
        let second = ((cap - first) as f64 * share).floor() as i64;
        assert_eq!(seen, [first, second], "cap={cap} share={share}");
        assert!(seen.iter().sum::<i64>() <= cap, "{seen:?} over {cap}");
        // Both carves were charged to the one guard: what remains is cap minus both.
        assert_eq!(guard.remaining(), Some(cap - first - second));
    }
}
