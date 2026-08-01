//! chela — headless one-shot agent runner.
//!
//! ```text
//! chela -p "<task>" --output-format stream-json [--model <m>] [--cwd <dir>]
//! chela login
//! ```
//!
//! Exit codes per design §7: 0 clean, 1 task failed, 3 provider auth failure, 10 internal.
//! `chela_transport::ExitCode::PolicyBlock` (2) exists but this binary never returns it —
//! a policy denial becomes an `is_error` tool_result and the turn continues; whether a
//! denial should instead terminate the run with exit 2 is what M1b's headless-policy
//! ruling decides (chela#103/chela#24). 4 (context exhausted after compact) remains
//! entirely unimplemented — compaction is unrelated to this milestone.

use std::collections::{BTreeSet, HashSet};
use std::process::ExitCode as ProcessExitCode;

use chela_kernel::{
    load_system_prompt, ChelaConfig, ConversationRuntime, Session, TurnEnd, TurnObserver,
};
use chela_policy::{AllowAllPolicy, PolicyContext, PolicyEngine};
use chela_providers::{classify_auth_failure, resolve_startup_auth_source};
use chela_tools::{AnthropicRuntimeClient, ChelaToolExecutor};
use chela_transport::{Event, ExitCode, StreamEmitter};

const USAGE: &str = "\
chela — the lean, learning agent harness

USAGE:
    chela -p <task> [--output-format stream-json] [--model <model>] [--cwd <dir>]
    chela login
    chela --help | --version

OPTIONS:
    -p, --prompt <task>       Task to run (required for a one-shot run)
        --output-format <f>   Output format. v0 supports: stream-json (default)
        --model <model>       Override the configured model.
                          Prefix agent/ to use Claude Code subscription auth
                          (e.g. --model agent/claude-sonnet-5)
        --cwd <dir>           Run with this working directory
        --policy <p>          Policy engine: allow-all | headless.
                          Default: headless if chela's own credential store
                          exists, allow-all otherwise.
    -h, --help                Print this help
    -V, --version             Print the version

EXIT CODES:
    0   clean
    1   task failed
    3   provider auth failure
    10  internal error
";

fn main() -> ProcessExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    match Cli::parse(&args) {
        Ok(Cli::Help) => {
            print!("{USAGE}");
            ProcessExitCode::SUCCESS
        }
        Ok(Cli::Version) => {
            println!("chela {}", env!("CARGO_PKG_VERSION"));
            ProcessExitCode::SUCCESS
        }
        Ok(Cli::Login) => match run_login_command() {
            Ok(()) => ProcessExitCode::SUCCESS,
            Err(code) => exit(code),
        },
        Ok(Cli::OneShot(options)) => exit(run_one_shot(options)),
        Err(message) => {
            // Usage errors go to stderr so they never pollute the event stream on stdout —
            // a consumer parsing stdout as NDJSON must not receive prose.
            eprintln!("chela: {message}\n");
            eprint!("{USAGE}");
            exit(ExitCode::Internal)
        }
    }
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

#[derive(Debug, PartialEq)]
struct OneShotOptions {
    prompt: String,
    model: Option<String>,
    cwd: Option<String>,
    policy: Option<PolicyChoice>,
}

#[derive(Debug, PartialEq)]
enum Cli {
    Help,
    Version,
    Login,
    OneShot(OneShotOptions),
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
        if args.iter().any(|a| a == "-h" || a == "--help") {
            return Ok(Self::Help);
        }
        if args.iter().any(|a| a == "-V" || a == "--version") {
            return Ok(Self::Version);
        }
        if args[0] == "login" {
            if args.len() > 1 {
                return Err(format!("login takes no arguments, got {:?}", &args[1..]));
            }
            return Ok(Self::Login);
        }

        let mut prompt = None;
        let mut model = None;
        let mut cwd = None;
        let mut output_format = None;
        let mut policy = None;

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
                "--model" => {
                    model = Some(value("--model")?);
                    index += 2;
                }
                "--cwd" => {
                    cwd = Some(value("--cwd")?);
                    index += 2;
                }
                "--output-format" => {
                    output_format = Some(value("--output-format")?);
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
                other => return Err(format!("unrecognised argument: {other}")),
            }
        }

        if let Some(format) = output_format.as_deref() {
            if format != "stream-json" {
                return Err(format!(
                    "unsupported --output-format {format:?}; v0 supports stream-json"
                ));
            }
        }

        let prompt = prompt.ok_or_else(|| "-p/--prompt is required".to_string())?;
        if prompt.trim().is_empty() {
            return Err("-p/--prompt must not be empty".to_string());
        }

        Ok(Self::OneShot(OneShotOptions {
            prompt,
            model,
            cwd,
            policy,
        }))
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

/// Maps kernel turn callbacks onto wire events, so each is emitted when it happens rather
/// than reconstructed from the summary afterwards.
struct StreamObserver {
    emitter: StreamEmitter,
}

impl TurnObserver for StreamObserver {
    fn on_turn_start(&mut self, turn: u32) {
        self.emitter.emit_lossy(&Event::TurnStart { turn });
    }

    fn on_assistant_text(&mut self, text: &str) {
        self.emitter.emit_lossy(&Event::Message {
            text: text.to_string(),
        });
    }

    fn on_tool_call(&mut self, id: &str, name: &str, input: &str) {
        self.emitter.emit_lossy(&Event::ToolCall {
            id: id.to_string(),
            name: name.to_string(),
            input: input.to_string(),
        });
    }

    fn on_tool_result(&mut self, id: &str, output: &str, is_error: bool) {
        // `output` is already rendered by chela-context; nothing is reformatted here.
        self.emitter.emit_lossy(&Event::ToolResult {
            id: id.to_string(),
            output: output.to_string(),
            is_error,
        });
    }

    fn on_policy_block(&mut self, policy_id: &str, reason: &str) {
        self.emitter.emit_lossy(&Event::PolicyBlock {
            policy_id: policy_id.to_string(),
            reason: reason.to_string(),
        });
    }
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

/// Chela's own credential store — `$CHELA_HOME/credentials.json`.
///
/// Deliberately NOT `~/.claude/.credentials.json` (the Claude CLI token bench ro-binds
/// into the sandbox): keying the `--policy` auto-detect TRIGGER on that path would make
/// every bench run auto-select `headless`, wrecking the bench gate. `PolicyContext` below
/// is a different question ("does a credential exist at all") and does include it.
///
/// `unwrap_or(false)` on an unresolvable `$CHELA_HOME`/`HOME` is safe only because
/// `run_one_shot` calls `ChelaConfig::load()` moments later, which fails on that exact
/// precondition — this function does not independently guard against it.
fn chela_own_credentials_exist() -> bool {
    chela_providers::credentials_path()
        .map(|path| path_might_hold_credentials(&path))
        .unwrap_or(false)
}

/// `--policy` absent → `headless` if chela's own credential store exists, else
/// `allow-all`. Explicit `--policy` always wins.
fn resolve_policy_choice(explicit: Option<PolicyChoice>) -> PolicyChoice {
    explicit.unwrap_or_else(|| {
        if chela_own_credentials_exist() {
            PolicyChoice::Headless
        } else {
            PolicyChoice::AllowAll
        }
    })
}

/// Facts a policy engine may need, gathered once per run.
///
/// Unlike `chela_own_credentials_exist`'s narrower auto-detect trigger, this covers every
/// store the auth resolver can read from — chela's own AND the read-only Claude Code
/// fallback — so a run authenticating purely via the fallback (bench's own shape) still
/// reports `has_credentials: true` instead of "nothing to protect". Like that function,
/// this assumes `ChelaConfig::load()` already ruled out an unresolvable `$CHELA_HOME`.
fn build_policy_context(cwd: &std::path::Path) -> PolicyContext {
    let mut credential_paths: HashSet<_> =
        chela_providers::credentials_path().into_iter().collect();
    credential_paths.extend(chela_providers::claude_code_credential_paths());
    let has_credentials = credential_paths
        .iter()
        .any(|path| path_might_hold_credentials(path));
    PolicyContext {
        has_credentials,
        credential_paths,
        cwd: cwd.to_path_buf(),
        // chela's own sandbox (crates/chela-tools/src/sandbox.rs) — `SandboxConfig::enabled`
        // defaults to `None` (off), and main.rs has no flag yet that overrides it per run.
        // `false` here reports only that *chela's own* confinement is off; it says nothing
        // about an external wrapper (e.g. an operator-run bwrap), which must not be detected
        // or inferred — that would be a claim this code cannot back up.
        confinement_active: false,
    }
}

fn run_one_shot(options: OneShotOptions) -> ExitCode {
    let emitter = StreamEmitter::stdout();

    // Resolved before any auth/provider setup: a headless run this build cannot actually
    // enforce must not proceed far enough to touch a real credential.
    let policy_choice = resolve_policy_choice(options.policy);
    let policy_engine: Box<dyn PolicyEngine> = match policy_choice {
        PolicyChoice::AllowAll => Box::new(AllowAllPolicy),
        PolicyChoice::Headless => {
            // Hard error rather than a warn-and-degrade-to-allow-all: this is precisely the
            // branch credential auto-detect exists to route real, credentialed runs into, so
            // silently substituting allow-all here would defeat the entire auto-detect —
            // both branches would end up allow-all, with only one of them saying so. M1a
            // brief Task 4 offers this as the acceptable alternative to a warned degrade.
            return fail(
                &emitter,
                ExitCode::Internal,
                "policy_not_implemented",
                "the headless policy engine is not implemented yet (chela#103 M1b); pass \
                 --policy allow-all to run without it once M1b lands headless enforcement",
            );
        }
    };

    if let Some(dir) = &options.cwd {
        if let Err(error) = std::env::set_current_dir(dir) {
            return fail(
                &emitter,
                ExitCode::Internal,
                "bad_cwd",
                &format!("--cwd {dir}: {error}"),
            );
        }
    }

    let config = match ChelaConfig::load() {
        Ok(config) => config,
        Err(error) => return fail(&emitter, ExitCode::Internal, "config", &error.to_string()),
    };
    let model = options.model.unwrap_or_else(|| config.model().to_string());

    // Auth is resolved here, separately from every other startup step, so an auth failure
    // is reportable as exit 3 rather than being flattened into a generic internal error.
    let auth = match resolve_startup_auth_source(|| Ok(config.oauth().cloned())) {
        Ok(auth) => auth,
        Err(error) => {
            let (code, message) = classify_auth_failure(&error);
            return fail(&emitter, ExitCode::ProviderAuth, code, &message);
        }
    };

    let cwd = match std::env::current_dir() {
        Ok(cwd) => cwd,
        Err(error) => return fail(&emitter, ExitCode::Internal, "cwd", &error.to_string()),
    };
    let system_prompt = match load_system_prompt(&cwd, today(), std::env::consts::OS, "") {
        Ok(prompt) => prompt,
        Err(error) => return fail(&emitter, ExitCode::Internal, "prompt", &error.to_string()),
    };

    let allowed: BTreeSet<String> = chela_tools::chela_tool_specs()
        .iter()
        .map(|spec| spec.name.to_string())
        .collect();
    let api_client = match AnthropicRuntimeClient::with_auth(
        auth,
        model,
        config.loop_config().clone(),
        allowed.clone(),
    ) {
        Ok(client) => client,
        Err(error) => return fail(&emitter, ExitCode::Internal, "provider_init", &error),
    };

    let mut runtime = ConversationRuntime::new(
        Session::new(),
        api_client,
        ChelaToolExecutor::new().with_allowed_tools(allowed),
        policy_engine,
        system_prompt,
    )
    .with_policy_context(build_policy_context(&cwd))
    .with_max_iterations(config.loop_config().max_iterations)
    .with_observer(Box::new(StreamObserver {
        emitter: emitter.clone(),
    }));

    // Heartbeats run for the whole turn, which is where the provider call blocks and where
    // a stall would otherwise be invisible to the bench stall detector.
    let outcome = {
        let _heartbeat = emitter.start_heartbeat(None);
        runtime.run_turn(options.prompt)
    };

    match outcome {
        Ok(summary) => {
            let cost = summary.usage.estimate_cost_usd().total_cost_usd();
            let stop_reason = stop_reason_for(&summary);
            emitter.emit_lossy(&Event::TurnEnd {
                stop_reason: stop_reason.to_string(),
                cost_usd: Some(cost),
                context_exhausted: summary.context_exhausted,
            });
            // Exit 0 must mean the stream was DELIVERED, not merely that the turn logically
            // succeeded. A consumer whose stdout hit ENOSPC received no turn_end, and
            // reporting success there would tell it the run was fine when it never saw the
            // result. v0 has no verify phase, so a delivered completed turn is a clean exit.
            //
            // EXIT 1 IS UNREACHABLE HERE, and M3 did not change that. (It IS reachable from
            // the `Err` arm below — a loop error is a failed task. What no completed turn can
            // produce is exit 1.) M3 wired `done` as the loop's terminal event, but `done`'s
            // schema carries only a summary — it has no field in which a model can report
            // that the task FAILED — so a completed turn and an abandoned one arrive here
            // identically. Inventing that field to make an earlier version of this comment
            // come true would have been the wrong repair; deferred to v1, options recorded in
            // chela#28.
            //
            // The distinction that DOES exist rides the event stream, per M2's split between
            // a coarse exit code and an actionable `code`/`stop_reason`: see
            // `stop_reason_for`, which emits "assistant_stopped" rather than "done" for a turn
            // nothing claimed to finish.
            if emitter.delivery_failed() {
                ExitCode::Internal
            } else {
                ExitCode::Clean
            }
        }
        Err(error) => fail(
            &emitter,
            ExitCode::TaskFailed,
            "turn_failed",
            &error.to_string(),
        ),
    }
}

/// The `turn_end.stop_reason` for a turn that completed.
///
/// `"done"` used to be emitted for EVERY non-exhausted turn, so a run where the agent simply
/// stopped talking was labelled identically to one where it called `done`. That is the
/// completed-versus-abandoned conflation this whole milestone is about, arriving on the wire
/// as a false claim — and M4 grades runs from exactly this field.
///
/// Exhaustion no longer takes precedence here, and no longer needs to (chela#35). It used to:
/// both endings arrived as `"context_exhausted"` and the `TurnEnd` fact was dropped, which was
/// lossy on purpose because one string could carry only one of the two facts. It now travels
/// as `turn_end.context_exhausted`, so this field answers one question — how did the turn end —
/// and answers it in every case.
///
/// WIRE CHANGE, stated because it is not additive: an exhausted turn now reports `"done"` or
/// `"assistant_stopped"` where it previously reported `"context_exhausted"`. A consumer that
/// tested `stop_reason == "context_exhausted"` must read the new field instead. Nothing is
/// lost — the urgency the old precedence protected is still on the wire, and now beside the
/// ending rather than on top of it.
fn stop_reason_for(summary: &chela_kernel::TurnSummary) -> &'static str {
    match summary.ended {
        TurnEnd::Done => "done",
        TurnEnd::AssistantStopped => "assistant_stopped",
    }
}

/// Emit a terminal `error` event, then a `turn_end`, and return the code.
///
/// Both are emitted so a consumer keying on `turn_end` still sees the turn close — an error
/// that ends the stream without one is indistinguishable from a crash.
fn fail(emitter: &StreamEmitter, code: ExitCode, error_code: &str, message: &str) -> ExitCode {
    emitter.emit_lossy(&Event::Error {
        code: error_code.to_string(),
        fatal: true,
        message: message.to_string(),
    });
    emitter.emit_lossy(&Event::TurnEnd {
        stop_reason: "error".to_string(),
        cost_usd: None,
        // A run that failed before producing a TurnSummary has no exhaustion measurement.
        // Reporting false asserts "we checked and the context was fine"; it did not get that
        // far. The field is omitted from the wire either way, which is the honest shape here.
        context_exhausted: false,
    });
    // If the error itself could not be delivered, the caller learns nothing from the exit
    // code we intended — so an undeliverable stream outranks the logical failure.
    if emitter.delivery_failed() {
        return ExitCode::Internal;
    }
    code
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

#[cfg(test)]
mod tests {
    use super::{
        build_policy_context, path_might_hold_credentials, resolve_policy_choice, stop_reason_for,
        today, Cli, OneShotOptions, PolicyChoice, TurnEnd,
    };
    use chela_kernel::{TokenUsage, TurnSummary};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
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
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(value) => std::env::set_var(self.key, value),
                None => std::env::remove_var(self.key),
            }
        }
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
        for ended in [TurnEnd::Done, TurnEnd::AssistantStopped] {
            assert_eq!(
                stop_reason_for(&summary(ended, true)),
                stop_reason_for(&summary(ended, false)),
            );
        }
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
                cwd: None,
                policy: None,
            })
        );
    }

    #[test]
    fn parses_model_and_cwd() {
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
                cwd: Some("/tmp/work".to_string()),
                policy: None,
            })
        );
    }

    #[test]
    fn parses_policy_allow_all_and_headless() {
        let parsed = Cli::parse(&args(&["-p", "x", "--policy", "allow-all"])).expect("parse");
        assert_eq!(
            parsed,
            Cli::OneShot(OneShotOptions {
                prompt: "x".to_string(),
                model: None,
                cwd: None,
                policy: Some(PolicyChoice::AllowAll),
            })
        );

        let parsed = Cli::parse(&args(&["-p", "x", "--policy", "headless"])).expect("parse");
        assert_eq!(
            parsed,
            Cli::OneShot(OneShotOptions {
                prompt: "x".to_string(),
                model: None,
                cwd: None,
                policy: Some(PolicyChoice::Headless),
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
        // Never the real `~/.chela`: CHELA_HOME is redirected to a throwaway temp dir for
        // the duration of this test and restored afterwards (even on panic, via the RAII
        // guard), under a lock shared with any other test that mutates it.
        let _guard = test_env_lock();
        let dir = std::env::temp_dir().join(format!(
            "chela-policy-autodetect-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let _env = EnvVarGuard::set("CHELA_HOME", &dir);

        assert_eq!(
            resolve_policy_choice(None),
            PolicyChoice::AllowAll,
            "no credentials.json yet — allow-all"
        );

        std::fs::write(dir.join("credentials.json"), "{}").expect("write credentials.json");
        assert_eq!(
            resolve_policy_choice(None),
            PolicyChoice::Headless,
            "credentials.json now exists — headless"
        );

        // An explicit --policy always wins over auto-detect, even with credentials present.
        assert_eq!(
            resolve_policy_choice(Some(PolicyChoice::AllowAll)),
            PolicyChoice::AllowAll
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_context_reports_credentials_from_the_claude_code_fallback_too() {
        // The `--policy` auto-detect TRIGGER stays keyed on chela's own store only (bench
        // safety — see `chela_own_credentials_exist`'s doc comment). But `PolicyContext`
        // must not undercount a credential the auth resolver will actually use: a run
        // authenticating purely via the Claude Code fallback (bench's own shape — it
        // ro-binds that path, not `$CHELA_HOME`) must still report `has_credentials: true`.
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

        // Neither store has a file yet.
        assert_eq!(resolve_policy_choice(None), PolicyChoice::AllowAll);
        let ctx = build_policy_context(std::path::Path::new("/tmp"));
        assert!(!ctx.has_credentials, "nothing written yet: {ctx:?}");

        // Only the Claude Code fallback gets a credential.
        std::fs::write(claude_home.join(".credentials.json"), "{}").expect("write fallback cred");

        // The auto-detect TRIGGER is unaffected — still allow-all.
        assert_eq!(
            resolve_policy_choice(None),
            PolicyChoice::AllowAll,
            "trigger must stay keyed on chela's own store only"
        );
        // But the CONTEXT now correctly reports a credential exists.
        let ctx = build_policy_context(std::path::Path::new("/tmp"));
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
    fn both_credential_stores_present_are_both_reported_and_the_trigger_stays_on_chelas_own() {
        // The combined case neither of the two tests above exercises alone: with BOTH
        // chela's own store and the Claude Code fallback present, the auto-detect trigger
        // must still key on chela's own store only (not "does any store exist"), while the
        // context must report both paths.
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

        assert_eq!(
            resolve_policy_choice(None),
            PolicyChoice::Headless,
            "trigger keys on chela's own store, which is present here too"
        );
        let ctx = build_policy_context(std::path::Path::new("/tmp"));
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
    fn stream_json_is_the_only_accepted_output_format() {
        let error = Cli::parse(&args(&["-p", "x", "--output-format", "json"]))
            .expect_err("json must be rejected");
        assert!(error.contains("stream-json"), "{error}");
        // Omitting it is fine — stream-json is the default.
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
}
