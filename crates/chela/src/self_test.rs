//! chela#545: `chela --self-test` — post-deploy smoke test.
//!
//! Three checks against a freshly started runtime, then exit 0 (all pass) or 1 (any fail,
//! per-check detail on stderr): `/model` shows the configured model as active, `/status`
//! has the `MCP` line with no server connected, and an "echo test" task yields a tool call
//! plus its result. The whole run is bounded by [`TIMEOUT`] and is hermetic — every startup
//! write lands in a scratch dir removed on exit, no session is persisted, and no MCP server
//! is connected.

use std::io::Write;
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use chela_context::ContentBlock;
use chela_kernel::{ApiClient, ConversationRuntime, SkillPreparer, ToolExecutor};
use chela_transport::last_fatal_error;

use super::{build_runtime, lock_renderer, model_summary_lines, CommonOptions, OutputFormat};

/// Hard ceiling for the whole run; the acceptance criterion is < 30 s.
const TIMEOUT: Duration = Duration::from_secs(25);
const ECHO_PROMPT: &str =
    "Self-test: run the shell command `echo test` with the bash tool, then reply with its output.";

type Check = (&'static str, Result<(), String>);

/// chela#383: `--self-test [--model <id>] [--json]`.
#[derive(Debug, Default, PartialEq)]
pub struct Args {
    model: Option<String>,
    json: bool,
}

/// A model id taken from argv or the environment: printable ASCII, no leading `-`, bounded.
fn plain_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && !id.starts_with('-')
        && id.bytes().all(|b| b.is_ascii_graphic())
}

impl Args {
    /// `args` is the whole command line; `--self-test` must appear exactly once.
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let (mut out, mut seen, mut it) = (Self::default(), false, args.iter());
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--self-test" if !seen => seen = true,
                "--json" if !out.json => out.json = true,
                "--model" if out.model.is_none() => match it.next() {
                    Some(id) if plain_id(id) => out.model = Some(id.clone()),
                    _ => return Err("--self-test: --model needs a model id".to_string()),
                },
                "--self-test" | "--json" | "--model" => {
                    return Err(format!("--self-test: {arg} given twice"));
                }
                _ => return Err("--self-test takes no other arguments".to_string()),
            }
        }
        Ok(out)
    }
}

/// What the JSON line reports beyond the checks; filled in by the worker thread.
#[derive(Default)]
struct Meta {
    model: Option<String>,
    provider: Option<&'static str>,
    /// Fixed code for a startup failure; `None` while startup has not failed.
    reason: Option<&'static str>,
    /// Wall time of the echo turn; `None` if it never finished.
    latency: Option<Duration>,
}

type Shared = Arc<Mutex<Meta>>;

fn meta(shared: &Shared) -> std::sync::MutexGuard<'_, Meta> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn has_line(lines: &[String], needle: &str, what: &str) -> Result<(), String> {
    if lines.iter().any(|l| l.contains(needle)) {
        Ok(())
    } else {
        Err(format!("no `{needle}` line in {what} output: {lines:?}"))
    }
}

/// chela#626: the active model must BE the configured one — not merely render a line.
fn check_model(lines: &[String], configured: &str) -> Result<(), String> {
    let want = format!("Current: {configured}");
    (lines.first() == Some(&want))
        .then_some(())
        .ok_or_else(|| format!("active model is not the configured `{configured}`: {lines:?}"))
}

/// chela#626: the self-test allowlist is empty, so any connected MCP server is a failure.
fn check_status(lines: &[String], mcp_servers: usize) -> Result<(), String> {
    has_line(lines, "MCP", "/status")?;
    (mcp_servers == 0)
        .then_some(())
        .ok_or_else(|| format!("{mcp_servers} MCP server(s) connected under an empty allowlist"))
}

fn check_echo<C: ApiClient, T: ToolExecutor + SkillPreparer>(
    runtime: &mut ConversationRuntime<C, T>,
) -> Result<(), String> {
    let s = runtime.run_turn(ECHO_PROMPT).map_err(|e| match e.kind() {
        "max-iterations" => "echo task failed: model kept calling tools past the iteration cap \
                             (refused or repeated calls?)"
            .to_string(),
        _ => format!("echo task failed: {e}"),
    })?;
    let blocks = |m: &[chela_context::ConversationMessage]| -> Vec<ContentBlock> {
        m.iter().flat_map(|m| m.blocks.clone()).collect()
    };
    let called_bash = blocks(&s.assistant_messages)
        .iter()
        .any(|b| matches!(b, ContentBlock::ToolUse { name, .. } if name == "bash"));
    let clip = |o: &str| o.chars().take(200).collect::<String>();
    let (mut echoed, mut first_err) = (false, None);
    for b in blocks(&s.tool_results) {
        if let ContentBlock::ToolResult {
            output, is_error, ..
        } = b
        {
            if is_error {
                first_err
                    .get_or_insert_with(|| format!("tool result was an error: {}", clip(&output)));
                continue;
            }
            // bash returns JSON: judge its `stdout`, as a whole line (the cwd contains "test").
            let stdout = serde_json::from_str::<serde_json::Value>(&output)
                .ok()
                .and_then(|v| v["stdout"].as_str().map(str::to_owned))
                .unwrap_or(output);
            echoed |= stdout.lines().any(|l| l.trim() == "test");
        }
    }
    // A refused call (e.g. a non-bash tool) is named even when no bash call was made.
    (echoed && called_bash).then_some(()).ok_or_else(|| {
        first_err.unwrap_or_else(|| match called_bash {
            true => "no tool result with an echoed `test` line".to_string(),
            false => "model answered without making a `bash` tool call".to_string(),
        })
    })
}

/// Run the three checks, emitting each result as soon as it is known. `model`/`status` are
/// what the REPL shows; `configured`/`mcp_servers` are the state they must reflect.
fn run_checks<C: ApiClient, T: ToolExecutor + SkillPreparer>(
    (model, configured): (&[String], &str),
    (status, mcp_servers): (&[String], usize),
    runtime: &mut ConversationRuntime<C, T>,
    emit: &mut dyn FnMut(Check),
) {
    emit(("/model", check_model(model, configured)));
    emit(("/status", check_status(status, mcp_servers)));
    emit(("echo task", check_echo(runtime)));
}

/// Run `work` on a worker thread, giving up after `timeout` (the thread dies with the process).
/// Checks arrive one at a time, so a timeout keeps every result that finished before it
/// (chela#626). `None` marks a normal finish; a closed channel without it is a panic.
fn run_with_timeout<F>(timeout: Duration, work: F) -> Vec<Check>
where
    F: FnOnce(&mut dyn FnMut(Check)) + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        work(&mut |check| {
            let _ = tx.send(Some(check));
        });
        let _ = tx.send(None);
    });
    let deadline = std::time::Instant::now() + timeout;
    let mut checks = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let why = match rx.recv_timeout(left) {
            Ok(Some(check)) => {
                checks.push(check);
                continue;
            }
            Ok(None) if checks.is_empty() => "worker finished without running a check".to_string(),
            Ok(None) => return checks,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                format!("timed out after {}s", timeout.as_secs())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => "worker panicked (see stderr)".to_string(),
        };
        checks.push(("self-test", Err(why)));
        return checks;
    }
}

/// Print one `PASS`/`FAIL` line per check to `out`; the exit code is 1 if any failed.
fn report(checks: &[Check], out: &mut impl Write) -> u8 {
    // No checks at all is a broken run, not a pass.
    let failed = checks.is_empty() || checks.iter().any(|(_, r)| r.is_err());
    for (name, result) in checks {
        let _ = match result {
            Ok(()) => writeln!(out, "self-test: PASS {name}"),
            Err(detail) => writeln!(out, "self-test: FAIL {name}: {detail}"),
        };
    }
    let _ = writeln!(out, "self-test: {}", if failed { "FAILED" } else { "OK" });
    u8::from(failed)
}

/// Scratch dir for the run's startup writes; removed on drop. Created fresh under the OS
/// temp dir with a unique name, so the recursive delete can only ever touch what we made.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new() -> std::io::Result<Self> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path =
            std::env::temp_dir().join(format!("chela-self-test-{}-{nanos}", std::process::id()));
        #[cfg(unix)]
        {
            std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
                .create(&path)?;
            Ok(Self(path))
        }
        // chela#1178 T4: a private (0700) scratch dir cannot be made off unix; refuse
        // rather than run the self-test in a world-readable one.
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "self-test scratch directory needs unix file modes (chela#1178 T4)",
            ))
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Providers whose credential is read from a file under HOME/CHELA_HOME, not the environment.
fn file_backed(model: &str) -> bool {
    use chela_providers::ProviderKind::{ChatGptCodex, Grok};
    matches!(
        chela_providers::ProviderKind::detect(model),
        ChatGptCodex | Grok
    )
}

/// Startup + checks against the real provider, all inside `scratch`.
fn real_checks(
    (scratch, requested): (std::path::PathBuf, Option<String>),
    shared: &Shared,
    emit: &mut dyn FnMut(Check),
) {
    // Credential first for a precise message; later failures are named by last_fatal_error.
    let startup = |emit: &mut dyn FnMut(Check), code: &'static str, reason: String| {
        meta(shared).reason = Some(code);
        emit(("startup", Err(reason)));
    };
    let config = match chela_kernel::ChelaConfig::load() {
        Ok(c) => c,
        Err(e) => return startup(emit, "config", format!("config: {e}")),
    };
    let options = CommonOptions {
        model: requested,
        model_registry_path: None,
        registry: None,
        cwd: Some(scratch.to_string_lossy().into_owned()),
        policy: Some(super::PolicyChoice::AllowAll), // inner engine; SelfTestPolicy gates outside it
        auth: None,
        output_format: OutputFormat::Text,
        verbose: false,
        trusted_paths: Vec::new(),
        sandbox_preset: None,
        sandbox_gh: chela_kernel::config::SandboxGh::default(),
        sandbox_tmux: chela_kernel::config::SandboxTmux::default(),
        fallback_models: Vec::new(),
        resume: false,
        continue_session: false,
        continue_id: None,
        sessions: false,
        persist: false,
        profile: None,
        mcp_allowlist: Some(Vec::new()),
        recall_server: None,
        tools: None,
        system_prompt_file: None,
        hermetic: Some(scratch),
        no_user_instructions: false,
        input_format: None,
        session_dir: None,
        detach: false,
        approval_channel: false,
        allow_set_model: false,
        allow_chat_commands: false,
        approval_commands_auto: false,
        intent_nudge: false,
        approval_parent_tools: None,
        hooks_fingerprint: None,
        proactive: false,
        proactive_limits: chela_tools::budget::Limits::default(),
        proactive_raise_limits: false,
        unattended_idle_min: None,
        include_partial_messages: false,
        include_tool_progress: false,
        sandbox_default: Default::default(),
    };
    // chela#383: the same resolution as a normal run, used for the credential check, the
    // runtime and the report alike, so what is checked is what is run.
    let (model, is_agent) = super::resolve_model_and_mode(&options, &config);
    {
        let mut m = meta(shared);
        m.model = plain_id(&model).then(|| model.clone());
        m.provider = (!is_agent).then(|| chela_providers::ProviderKind::detect(&model).label());
    }
    // chela#383: their credential is a file under HOME/CHELA_HOME that `build_runtime` would
    // import and refresh outside the scratch dir, so a caller passing argv may not select them.
    // Only `--model` is refused: a configured (CHELA_MODEL) one behaves as it always did.
    if options.model.is_some() && !is_agent && file_backed(&model) {
        let why = "subscription models (chatgpt-codex/, grok-sub/) are not supported with --model — set CHELA_MODEL";
        return startup(emit, "unsupported_model", why.into());
    }
    if let Err(e) = chela_providers::resolve_startup_auth(&model) {
        let (code, msg) = chela_providers::classify_auth_failure(&e);
        return startup(emit, code, format!("provider unavailable ({code}): {msg}"));
    }
    let bundle = match build_runtime(options, false) {
        Ok(b) => b,
        Err(code) => {
            let cause = last_fatal_error().unwrap_or_else(|| "cause unknown".into());
            let why = format!("runtime init failed (exit code {}): {cause}", code.code());
            return startup(emit, "runtime_init", why);
        }
    };
    // chela#625: agent/ models (also chela/agent/…) run tools in the Claude Code subprocess,
    // out of SelfTestPolicy's reach. Decided on resolved routing, before any turn starts it.
    if bundle.is_agent_model {
        let why = "agent/ models are not supported — set CHELA_MODEL to an API model";
        return startup(emit, "unsupported_model", why.into());
    }
    let mut runtime = bundle.runtime;
    // No fallback name: an unset active model must show as a mismatch, not as the config.
    let model = model_summary_lines(&*runtime.api_client_mut(), "", None);
    // The client reports the NORMALIZED name (`sonnet` → `claude-sonnet-5`): compare to that.
    let configured = chela_providers::normalize_model_name(&bundle.model_for_pricing);
    let (mcp, skills) = (bundle.mcp_server_count, bundle.skill_summaries.len());
    let status = bundle.text_renderer.map_or_else(Vec::new, |renderer| {
        let mut r = lock_renderer(&renderer);
        // "API": agent/ (subscription) models returned above.
        r.set_session_info(&configured, "API", "self-test", skills, mcp);
        r.status_lines()
    });
    // The echo turn runs between the `/status` and `echo task` results: time exactly that.
    let mut turn_start = None;
    run_checks(
        (&model, &configured),
        (&status, mcp),
        &mut runtime,
        &mut |check| {
            match check.0 {
                "/status" => turn_start = Some(Instant::now()),
                "echo task" => meta(shared).latency = turn_start.map(|t| t.elapsed()),
                _ => {}
            }
            emit(check);
        },
    );
}

/// The fixed reason code of a failed run; `None` for a pass. Never a message body.
fn reason_code(checks: &[Check], shared: &Shared) -> Option<String> {
    let (name, result) = checks.iter().find(|(_, r)| r.is_err())?;
    Some(match (*name, result) {
        ("startup", _) => meta(shared).reason.unwrap_or("startup").to_string(),
        ("self-test", Err(why)) if why.starts_with("timed out") => "timeout".to_string(),
        ("self-test", _) => "worker_failed".to_string(),
        ("/model", _) => "check_failed:model".to_string(),
        ("/status", _) => "check_failed:status".to_string(),
        _ => "check_failed:echo".to_string(),
    })
}

/// The one JSON object printed on stdout by `--json`: fixed words, a validated model id,
/// a provider label and a number — never a message body, path or credential.
fn json_line(checks: &[Check], shared: &Shared) -> String {
    let reason = reason_code(checks, shared);
    let m = meta(shared);
    let ms = m
        .latency
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let ok = reason.is_none() && !checks.is_empty();
    serde_json::json!({
        "ok": ok,
        "model": m.model,
        "provider": m.provider,
        "reason": reason.or_else(|| (!ok).then(|| "worker_failed".to_string())),
        "latency_ms": ms,
    })
    .to_string()
}

/// chela#383: with `--json`, stdout carries the result object and nothing else. The echo
/// turn writes its progress to fd 1 (its own and its `bash` child's), so point fd 1 at
/// `/dev/null` for the whole run and keep the original stdout, close-on-exec, for the object.
/// `None` (no `/dev/null`, no spare fd) means stdout cannot be guaranteed clean: refuse.
#[cfg(unix)]
fn claim_stdout() -> Option<std::fs::File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let null = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .ok()?;
    let _ = std::io::stdout().flush();
    // SAFETY: fcntl/dup2 act on descriptors this process owns; the duplicate is a fresh fd
    // that is wrapped by exactly one `File`, and `null` stays open across the dup2 call.
    unsafe {
        let saved = libc::fcntl(1, libc::F_DUPFD_CLOEXEC, 3);
        if saved < 0 {
            return None;
        }
        if libc::dup2(null.as_raw_fd(), 1) < 0 {
            libc::close(saved);
            return None;
        }
        Some(std::fs::File::from_raw_fd(saved))
    }
}

#[cfg(not(unix))]
fn claim_stdout() -> Option<std::fs::File> {
    None
}

/// Entry point for `chela --self-test`; returns the process exit code.
pub fn run(args: Args) -> u8 {
    let shared = Shared::default();
    let mut json_out = None;
    if args.json {
        json_out = claim_stdout();
        if json_out.is_none() {
            chela_transport::feprintln!(
                "self-test: FAIL startup: cannot keep stdout clean for --json"
            );
            return 1;
        }
    }
    let scratch = match Scratch::new() {
        Ok(s) => s,
        Err(e) => {
            chela_transport::feprintln!("self-test: FAIL startup: cannot create scratch dir: {e}");
            if let Some(out) = json_out.as_mut() {
                meta(&shared).reason = Some("scratch");
                let failed: [Check; 1] = [("startup", Err(String::new()))];
                let _ = writeln!(out, "{}", json_line(&failed, &shared));
            }
            return 1;
        }
    };
    let dir = scratch.0.clone();
    // Set before the worker thread exists (chela#279). An opt-in event log, and the content
    // store (CHELA_STORE_DIR wins over CHELA_HOME), would otherwise write outside the scratch dir.
    std::env::remove_var("CHELA_EVENT_LOG");
    std::env::set_var("CHELA_STORE_DIR", dir.join("store"));
    // A model that keeps retrying refused calls ends the turn, not the 25 s budget.
    std::env::set_var("CHELA_MAX_ITERATIONS", "4");
    let worker = Arc::clone(&shared);
    let checks = run_with_timeout(TIMEOUT, move |emit| {
        real_checks((dir, args.model), &worker, emit);
    });
    let code = report(
        &checks,
        &mut chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
    );
    if let Some(out) = json_out.as_mut() {
        let _ = writeln!(out, "{}", json_line(&checks, &shared));
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_context::Session;
    use chela_kernel::{
        ApiRequest, AssistantEvent, PermissionPolicy, RuntimeError, StaticToolExecutor,
        StreamOutcome, ToolError,
    };

    /// Fake provider: replays `script` one response per `stream` call, then errors.
    struct Fake {
        script: Vec<Result<Vec<AssistantEvent>, String>>,
    }

    impl ApiClient for Fake {
        fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            if self.script.is_empty() {
                return Err(RuntimeError::new("script exhausted"));
            }
            self.script
                .remove(0)
                .map(|events| StreamOutcome {
                    events,
                    provider_finished: true,
                })
                .map_err(RuntimeError::new)
        }
    }

    fn echo() -> StaticToolExecutor {
        StaticToolExecutor::new().register("bash", |_| Ok("test\n".to_string()))
    }

    fn failing() -> StaticToolExecutor {
        StaticToolExecutor::new().register("bash", |_| Err(ToolError::new("bash exploded")))
    }

    fn runtime<T: ToolExecutor + SkillPreparer>(
        script: Vec<Result<Vec<AssistantEvent>, String>>,
        tools: T,
    ) -> ConversationRuntime<Fake, T> {
        ConversationRuntime::new(
            Session::new(),
            Fake { script },
            tools,
            PermissionPolicy::allow_all(),
            vec!["test".to_string()],
        )
    }

    fn tool_call() -> Result<Vec<AssistantEvent>, String> {
        Ok(vec![
            AssistantEvent::ToolUse {
                id: "t1".into(),
                name: "bash".into(),
                input: r#"{"command":"echo test"}"#.into(),
            },
            AssistantEvent::MessageStop,
        ])
    }

    fn reply(text: &str) -> Result<Vec<AssistantEvent>, String> {
        Ok(vec![
            AssistantEvent::TextDelta(text.into()),
            AssistantEvent::MessageStop,
        ])
    }

    fn lines(s: &[&str]) -> Vec<String> {
        s.iter().map(|l| (*l).to_string()).collect()
    }

    /// A client whose active model is `active` (or none), as the CLI's wrapper reports it.
    struct Active(Option<&'static str>);

    impl ApiClient for Active {
        fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            Err(RuntimeError::new("unused"))
        }
        fn active_model(&self) -> Option<&str> {
            self.0
        }
    }

    // chela#626 AC2: /model passes only when the ACTIVE model is the configured one.
    #[test]
    fn model_check_asserts_the_active_model() {
        assert!(check_model(&lines(&["Current: claude-x"]), "claude-x").is_ok());
        let err = check_model(&lines(&["Current: glm-5.2"]), "claude-x").unwrap_err();
        assert!(err.contains("not the configured `claude-x`"), "{err}");
        assert!(check_model(&lines(&["Chain: a → b"]), "claude-x").is_err());
    }

    // chela#626 AC2: the same helper and the same empty fallback as real_checks — a matching
    // active model passes; a different or MISSING one fails (no fallback name to hide it).
    #[test]
    fn model_check_on_the_repl_helper_output() {
        let shown = |a| model_summary_lines(&Active(a), "", None);
        assert!(check_model(&shown(Some("claude-x")), "claude-x").is_ok());
        assert!(check_model(&shown(Some("glm-5.2")), "claude-x").is_err());
        assert!(check_model(&shown(None), "claude-x").is_err());
        // Exact match: a model whose name merely starts with the configured one fails.
        assert!(check_model(&shown(Some("claude-x-2")), "claude-x").is_err());
    }

    /// A wrapped client's candidate chain: `a`, `b` (active), `c`.
    struct Chain;

    impl ApiClient for Chain {
        fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
            Err(RuntimeError::new("unused"))
        }
        fn active_model(&self) -> Option<&str> {
            Some("b")
        }
        fn available_models(&self) -> Vec<(String, String, bool)> {
            [("a", false), ("b", true), ("c", false)]
                .map(|(m, on)| ("p".to_string(), m.to_string(), on))
                .to_vec()
        }
    }

    // chela#626 (PR #648 review): the de-duplicated chain renderer — both arms. Plain text
    // marks the active model and joins with ` → `; a coloured renderer styles the same chain.
    #[test]
    fn model_summary_renders_the_chain_in_both_arms() {
        let want = vec![
            "Current: b".to_string(),
            "Models:  a → b [active] → c".to_string(),
        ];
        assert_eq!(model_summary_lines(&Chain, "", None), want);
        // Renderer arm: the same chain built from that renderer's own formatters (coloured
        // or not, depending on the test's terminal).
        let r = chela_transport::text::TextRenderer::new();
        let entries = ["a", "b", "c"].map(|m| r.fmt_model_chain_entry(m, m == "b"));
        let chain = format!("Models:  {}", entries.join(&r.fmt_chain_separator()));
        assert_eq!(
            model_summary_lines(&Chain, "", Some(&r)),
            vec!["Current: b".to_string(), chain]
        );
    }

    // chela#626 AC2: /status needs the MCP line AND zero connected servers — checked
    // against the real renderer's output.
    #[test]
    fn status_check_asserts_no_mcp_server() {
        let status = |n| {
            let mut r = chela_transport::text::TextRenderer::new();
            r.set_session_info("m", "API", "self-test", 0, n);
            r.status_lines()
        };
        assert!(check_status(&status(0), 0).is_ok());
        let err = check_status(&status(2), 2).unwrap_err();
        assert!(err.contains("2 MCP server(s) connected"), "{err}");
        assert!(check_status(&lines(&["  Model   m"]), 0)
            .unwrap_err()
            .contains("MCP"));
    }

    // AC1: the echo task passes only with a tool call AND a good result.
    #[test]
    fn echo_passes_with_tool_call_and_result() {
        let mut rt = runtime(vec![tool_call(), reply("test")], echo());
        assert_eq!(check_echo(&mut rt), Ok(()));
    }

    #[test]
    fn echo_fails_without_tool_call() {
        let mut rt = runtime(vec![reply("I refuse")], echo());
        assert!(check_echo(&mut rt)
            .unwrap_err()
            .contains("without making a `bash` tool call"));
    }

    #[test]
    fn echo_fails_on_tool_error() {
        let mut rt = runtime(vec![tool_call(), reply("oops")], failing());
        let err = check_echo(&mut rt).unwrap_err();
        assert!(
            err.contains("tool result was an error") && err.contains("bash exploded"),
            "{err}"
        );
    }

    // A result that merely mentions `test` (a path, a message) is not an echo.
    #[test]
    fn echo_fails_when_result_lacks_a_test_line() {
        let noisy = StaticToolExecutor::new()
            .register("bash", |_| Ok("/tmp/chela-self-test-1-2\n".to_string()));
        let mut rt = runtime(vec![tool_call(), reply("done")], noisy);
        let err = check_echo(&mut rt).unwrap_err();
        assert!(err.contains("echoed `test` line"), "{err}");
    }

    // The tool call must be `bash`, not just any tool.
    #[test]
    fn echo_fails_when_the_tool_is_not_bash() {
        let other = Ok(vec![
            AssistantEvent::ToolUse {
                id: "t1".into(),
                name: "read_file".into(),
                input: "{}".into(),
            },
            AssistantEvent::MessageStop,
        ]);
        let tools = StaticToolExecutor::new().register("read_file", |_| Ok("test\n".to_string()));
        let mut rt = runtime(vec![other, reply("done")], tools);
        assert!(check_echo(&mut rt)
            .unwrap_err()
            .contains("`bash` tool call"));
    }

    #[test]
    fn echo_clips_model_controlled_output_in_failure_detail() {
        let big =
            StaticToolExecutor::new().register("bash", |_| Err(ToolError::new("x".repeat(5000))));
        let mut rt = runtime(vec![tool_call(), reply("oops")], big);
        assert!(check_echo(&mut rt).unwrap_err().len() < 300);
    }

    // A failed first call followed by a good retry still passes.
    #[test]
    fn echo_passes_when_a_retry_succeeds_after_an_error() {
        let flaky = std::sync::atomic::AtomicBool::new(false);
        let tools = StaticToolExecutor::new().register("bash", move |_| {
            if flaky.swap(true, std::sync::atomic::Ordering::SeqCst) {
                Ok("test\n".to_string())
            } else {
                Err(ToolError::new("first call fails"))
            }
        });
        let mut rt = runtime(vec![tool_call(), tool_call(), reply("ok")], tools);
        assert_eq!(check_echo(&mut rt), Ok(()));
    }

    // No checks at all is a broken run, not a pass.
    #[test]
    fn empty_report_is_a_failure() {
        let mut out = Vec::new();
        assert_eq!(report(&[], &mut out), 1);
        assert!(String::from_utf8(out)
            .unwrap()
            .contains("self-test: FAILED"));
    }

    // A worker panic is reported as such, not as a timeout.
    #[test]
    fn worker_panic_is_not_reported_as_a_timeout() {
        let checks = run_with_timeout(Duration::from_secs(5), |_| panic!("boom"));
        let err = checks[0].1.as_ref().unwrap_err();
        assert!(
            err.contains("panicked") && !err.contains("timed out"),
            "{err}"
        );
    }

    // Design note: an unavailable provider is a clear failure, not a hang.
    #[test]
    fn echo_fails_clearly_when_provider_errors() {
        let mut rt = runtime(vec![Err("provider unavailable: 503".into())], echo());
        let err = check_echo(&mut rt).unwrap_err();
        assert!(
            err.contains("echo task failed") && err.contains("503"),
            "{err}"
        );
    }

    // AC2: exit 0 = all pass; exit 1 = any failure, per-check detail on the writer.
    #[test]
    fn report_exit_codes_and_details() {
        let mut out = Vec::new();
        let ok: Vec<Check> = vec![("a", Ok(())), ("b", Ok(()))];
        assert_eq!(report(&ok, &mut out), 0);
        assert!(String::from_utf8(out).unwrap().contains("self-test: OK"));

        let mut out = Vec::new();
        let bad: Vec<Check> = vec![("a", Ok(())), ("b", Err("boom".into()))];
        assert_eq!(report(&bad, &mut out), 1);
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("PASS a") && text.contains("FAIL b: boom"),
            "{text}"
        );
    }

    fn full_run(rt: &mut ConversationRuntime<Fake, StaticToolExecutor>) -> Vec<Check> {
        let mut checks = Vec::new();
        let (model, status) = (lines(&["Current: m"]), lines(&["  MCP  0 servers"]));
        run_checks((&model, "m"), (&status, 0), rt, &mut |c| checks.push(c));
        checks
    }

    #[test]
    fn full_run_with_fake_provider_exits_zero() {
        let mut rt = runtime(vec![tool_call(), reply("test")], echo());
        assert_eq!(report(&full_run(&mut rt), &mut Vec::new()), 0);
    }

    #[test]
    fn full_run_with_broken_provider_exits_one() {
        let mut rt = runtime(vec![Err("down".into())], echo());
        assert_eq!(report(&full_run(&mut rt), &mut Vec::new()), 1);
    }

    // AC3: a hung check is cut off at the timeout and reported as a failure.
    #[test]
    fn hung_check_times_out_as_failure() {
        let start = std::time::Instant::now();
        let checks = run_with_timeout(Duration::from_millis(100), |_| {
            std::thread::sleep(Duration::from_secs(30));
        });
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(report(&checks, &mut Vec::new()), 1);
        assert!(checks[0].1.as_ref().unwrap_err().contains("timed out"));
    }

    // chela#626: a panic after some checks keeps them, then says it panicked.
    #[test]
    fn panic_after_checks_keeps_them() {
        let checks = run_with_timeout(Duration::from_secs(5), |emit| {
            emit(("/model", Ok(())));
            emit(("/status", Ok(())));
            panic!("boom");
        });
        assert_eq!(checks.len(), 3, "{checks:?}");
        assert!(checks[0].1.is_ok() && checks[1].1.is_ok());
        assert!(checks[2].1.as_ref().unwrap_err().contains("panicked"));
    }

    // A worker that finishes without running any check is a named failure, not a bare FAILED.
    #[test]
    fn a_run_with_no_checks_names_the_cause() {
        let checks = run_with_timeout(Duration::from_secs(5), |_| {});
        let mut out = Vec::new();
        assert_eq!(report(&checks, &mut out), 1);
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("FAIL self-test: worker finished without running a check"),
            "{text}"
        );
    }

    // chela#625: a refused non-bash call is named, not reported as "no bash call".
    #[test]
    fn a_refused_call_is_named_in_the_echo_failure() {
        let other = Ok(vec![
            AssistantEvent::ToolUse {
                id: "t1".into(),
                name: "write_file".into(),
                input: "{}".into(),
            },
            AssistantEvent::MessageStop,
        ]);
        let tools = StaticToolExecutor::new().register("write_file", |_| {
            Err(ToolError::new("--self-test allows only"))
        });
        let mut rt = runtime(vec![other, reply("done")], tools);
        let err = check_echo(&mut rt).unwrap_err();
        assert!(
            err.contains("tool result was an error") && err.contains("--self-test allows only"),
            "{err}"
        );
    }

    // chela#626: a timeout keeps the results that finished before it.
    #[test]
    fn timeout_keeps_earlier_results() {
        let (release, parked) = mpsc::channel::<()>();
        let checks = run_with_timeout(Duration::from_secs(1), move |emit| {
            emit(("/model", Ok(())));
            emit(("/status", Err("no MCP line".into())));
            let _ = parked.recv(); // parked until the test drops `release`
        });
        drop(release);
        let mut out = Vec::new();
        assert_eq!(report(&checks, &mut out), 1);
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("PASS /model")
                && text.contains("FAIL /status: no MCP line")
                && text.contains("FAIL self-test: timed out"),
            "{text}"
        );
    }

    #[test]
    fn fast_check_returns_its_results() {
        let checks = run_with_timeout(Duration::from_secs(5), |emit| emit(("x", Ok(()))));
        assert_eq!(report(&checks, &mut Vec::new()), 0);
    }

    #[test]
    fn timeout_is_under_the_thirty_second_budget() {
        assert!(TIMEOUT < Duration::from_secs(30));
    }

    // AC4: the scratch dir is gone after the run.
    #[test]
    fn scratch_dir_is_removed_on_drop() {
        let scratch = Scratch::new().unwrap();
        let path = scratch.0.clone();
        std::fs::write(path.join("f"), "x").unwrap();
        assert!(path.exists());
        drop(scratch);
        assert!(!path.exists());
    }

    fn argv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_string()).collect()
    }

    // chela#383: any order, at most one of each, a plain model id; everything else is usage.
    #[test]
    fn args_parse_in_any_order_and_refuse_the_rest() {
        let ok = |a: &[&str]| Args::parse(&argv(a));
        assert_eq!(ok(&["--self-test"]), Ok(Args::default()));
        let want = Args {
            model: Some("m-1".into()),
            json: true,
        };
        assert_eq!(ok(&["--self-test", "--model", "m-1", "--json"]), Ok(want));
        assert_eq!(
            ok(&["--json", "--model", "m-1", "--self-test"]),
            Ok(Args {
                model: Some("m-1".into()),
                json: true
            })
        );
        for bad in [
            &["--self-test", "--model"][..],
            &["--self-test", "--model", ""],
            &["--self-test", "--model", "--json"],
            &["--self-test", "--model", "a b"],
            &["--self-test", "--model", "a\u{200b}b"],
            &["--self-test", "--model", "a", "--model", "b"],
            &["--self-test", "--json", "--json"],
            &["--self-test", "--self-test"],
            &["--self-test", "x"],
        ] {
            assert!(ok(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            ok(&["--self-test", "-p", "hi"]).unwrap_err(),
            "--self-test takes no other arguments"
        );
    }

    fn shared(model: Option<&str>, reason: Option<&'static str>, ms: Option<u64>) -> Shared {
        let m = Meta {
            model: model.map(str::to_string),
            provider: Some("anthropic"),
            reason,
            latency: ms.map(Duration::from_millis),
        };
        Arc::new(Mutex::new(m))
    }

    // chela#383: the reason is a fixed code per failure family — never the failure's text.
    #[test]
    fn reason_codes_are_fixed_words() {
        let secret = "sk-secret body /srv/x".to_string();
        let sh = shared(None, Some("provider_auth"), None);
        let case = |c: Check| reason_code(&[c], &sh);
        assert_eq!(
            case(("startup", Err(secret.clone()))).as_deref(),
            Some("provider_auth")
        );
        assert_eq!(
            case(("/model", Err(secret.clone()))).as_deref(),
            Some("check_failed:model")
        );
        assert_eq!(
            case(("/status", Err(secret.clone()))).as_deref(),
            Some("check_failed:status")
        );
        assert_eq!(
            case(("echo task", Err(secret.clone()))).as_deref(),
            Some("check_failed:echo")
        );
        let timed = ("self-test", Err("timed out after 25s".to_string()));
        assert_eq!(case(timed).as_deref(), Some("timeout"));
        assert_eq!(
            case(("self-test", Err(secret))).as_deref(),
            Some("worker_failed")
        );
        assert_eq!(case(("echo task", Ok(()))), None);
    }

    #[test]
    fn json_line_has_the_documented_shape_and_no_detail() {
        let pass = [("echo task", Ok(()))];
        let v: serde_json::Value =
            serde_json::from_str(&json_line(&pass, &shared(Some("m"), None, Some(7)))).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"ok": true, "model": "m", "provider": "anthropic", "reason": null, "latency_ms": 7})
        );
        let fail: [Check; 1] = [("echo task", Err("sk-leak /srv/x".into()))];
        let line = json_line(&fail, &shared(None, None, None));
        assert!(
            !line.contains("sk-leak") && !line.contains("/srv"),
            "{line}"
        );
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            (&v["ok"], &v["model"], &v["latency_ms"]),
            (
                &false.into(),
                &serde_json::Value::Null,
                &serde_json::Value::Null
            )
        );
        // No checks at all is a failure, never `ok`.
        let v: serde_json::Value =
            serde_json::from_str(&json_line(&[], &shared(None, None, None))).unwrap();
        assert_eq!(
            (&v["ok"], &v["reason"]),
            (&false.into(), &"worker_failed".into())
        );
    }

    // chela#383: a model id that is not plain printable ASCII is never echoed.
    #[test]
    fn subscription_providers_are_file_backed_and_others_are_not() {
        for m in ["chatgpt-codex/gpt-5.5", "grok-sub/grok-4"] {
            assert!(file_backed(m), "{m}");
        }
        for m in [
            "claude-opus-5",
            "gpt-5",
            "glm-5.2",
            "deepseek-v4",
            "opencode/x",
        ] {
            assert!(!file_backed(m), "{m}");
        }
    }

    #[test]
    fn plain_id_refuses_control_and_unicode_shapes() {
        assert!(plain_id("claude-opus-5") && plain_id("opencode/glm-5.2") && plain_id("a[1m]"));
        for bad in [
            "",
            "-x",
            "a b",
            "a\nb",
            "a\0b",
            "a\u{200b}b",
            "a\u{202e}b",
            "a\u{ad}b",
            "\u{e0041}",
            "é",
        ] {
            assert!(!plain_id(bad), "{bad:?}");
        }
        assert!(!plain_id(&"a".repeat(129)));
    }
}
