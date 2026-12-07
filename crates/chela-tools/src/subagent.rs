//! Blocking runner for the `agent` tool (chela#750). Written fresh.
//!
//! One call = one isolated `chela -p` child process: the definition body as its system
//! prompt, `--tools` the intersection of the definition and the parent's final enabled
//! set (never `agent`), the parent's policy flags (`--policy`, `--trusted-path`,
//! `--profile`, passed through as `passthrough`), no approval channel (a child has no human
//! to ask, so a tool that needs approval is denied at once), its own events log linked by
//! `CHELA_PARENT_CALL_ID`. The child's final
//! text comes back as the tool result; a crash, a stall, a caller cap or an empty result is
//! an error. No default wall-clock cap: a child is killed only when its events log shows no
//! progress for [`STALL`] (heartbeats do not count), or when the caller set `timeout_secs`.

use std::collections::BTreeSet;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicU64;
#[cfg(unix)]
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use chela_kernel::interrupt::CancellationToken;
#[cfg(unix)]
use chela_kernel::interrupt::TERM_GRACE;
use chela_kernel::{RuntimeError, ToolError};
use chela_providers::process_group::TrackedGroup;
use serde::Deserialize;
use serde_json::json;

use crate::agent_defs::{allowed_for, resolve_model, AgentRegistry};

/// A child with no tool_call / tool_result / turn_end / message event for this long is killed.
pub const STALL: Duration = Duration::from_secs(600);
/// Default minimum for an explicitly supplied caller timeout.
pub const AGENT_MIN_TIMEOUT_SECS: u64 = 1800;
/// The events log is scanned once per this many polls (the file is read incrementally).
const SCAN_EVERY: u32 = 10;
const STDERR_TAIL: u64 = 2048;
/// The parent reads at most this much of the child's events log for the fatal message.
const EVENTS_TAIL: u64 = 64 * 1024;
/// A fatal line longer than the window is read back to its start, up to this many bytes.
const FATAL_LINE_CAP: u64 = 1024 * 1024;
const FATAL_LOOKBACK_CHUNK: u64 = 8 * 1024;
/// chela#912: the parent reads at most this much of the child's full final text.
const FULL_TEXT_CAP: usize = 256 * 1024;
const POLL: Duration = Duration::from_millis(25);
/// Bound on reaping a killed leader. An unbounded `wait` hangs the turn when SIGKILL misses.
const REAP_GRACE: Duration = Duration::from_millis(500);
static SEQ: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static TEST_LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn agents_log(line: String) {
    eprintln!("{line}");
    #[cfg(test)]
    TEST_LOG
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(line);
}

/// Lifecycle notes the binary turns into `subagent_start` / `subagent_end` events
/// (chela-tools does not depend on chela-transport).
#[derive(Debug, Clone)]
pub enum SubagentNote {
    Start {
        call_id: String,
        subagent_type: String,
        model: String,
        child_agent_id: String,
    },
    End {
        call_id: String,
        status: &'static str,
        duration_secs: f64,
        cost_usd: Option<f64>,
        child_log: Option<String>,
    },
}

pub struct SubagentContext {
    pub chela_bin: PathBuf,
    pub parent_model: String,
    pub parent_agent_id: String,
    /// The parent's FINAL enabled tool set: a child can never exceed it.
    pub enabled: BTreeSet<String>,
    /// The parent's policy and scope flags for the child (`--policy`, `--trusted-path`,
    /// `--profile`, ...). The runner adds no `--policy` of its own: the child is never
    /// looser than the parent. It is never given `--approval-channel` either.
    pub passthrough: Vec<String>,
    pub registry: AgentRegistry,
    /// No-progress limit ([`STALL`] in production; tests shrink it).
    pub stall: Duration,
    /// Operator floor for explicit model caps. Missing model caps remain unset.
    pub caller_timeout_floor: Duration,
    /// Where the child's events log lives; `None` = `<chela home>/logs` (tests point it elsewhere).
    pub logs_dir: Option<PathBuf>,
    /// An extra token (tests). The process-wide session token is always honoured too.
    pub cancel: Option<CancellationToken>,
    pub on_note: Option<Arc<dyn Fn(SubagentNote) + Send + Sync>>,
    /// Background agents: running count and finished-but-unreported notices.
    pub background: Arc<Background>,
}

/// Background agents (chela#750 B9). `running` counts threads still waiting on a child;
/// `done` holds a rendered notice for each one that finished and was not yet reported.
#[derive(Default)]
pub struct Background {
    state: Mutex<BackgroundState>,
    changed: Condvar,
}

#[derive(Default)]
struct BackgroundState {
    running: usize,
    done: Vec<String>,
    credit_stop: Option<(String, RuntimeError)>,
}

impl BackgroundState {
    fn ready(&self) -> bool {
        !self.done.is_empty() || self.credit_stop.is_some()
    }
}

impl Background {
    fn lock(&self) -> MutexGuard<'_, BackgroundState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Something is running, or finished and not yet reported.
    #[must_use]
    pub fn outstanding(&self) -> bool {
        let state = self.lock();
        state.running > 0 || state.ready()
    }

    pub(crate) fn take_credit_stop(&self) -> Option<RuntimeError> {
        let (id, stop) = self.lock().credit_stop.take()?;
        agents_log(format!(
            "[agents] credit stop from background agent {id} applied"
        ));
        Some(stop)
    }

    /// Drain every finished notice. Completions that arrive together leave together, so
    /// the model is woken once for them.
    pub fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.lock().done)
    }

    /// Block up to `timeout` for a finished notice or terminal stop.
    pub fn wait(&self, timeout: Duration) -> bool {
        let state = self.lock();
        if state.ready() || state.running == 0 {
            return state.ready();
        }
        let (state, _) = self
            .changed
            .wait_timeout(state, timeout)
            .unwrap_or_else(PoisonError::into_inner);
        state.ready()
    }

    fn finish(&self, id: String, result: Result<String, RuntimeError>) {
        let mut state = self.lock();
        state.running = state.running.saturating_sub(1);
        match result {
            Ok(notice) => state.done.push(notice),
            Err(stop) if state.credit_stop.is_none() => {
                agents_log(format!("[agents] background agent {id} hit a credit stop"));
                state.credit_stop = Some((id, stop));
            }
            Err(stop) => agents_log(format!(
                "[agents] background agent {id} credit stop dropped: {} (one already pending)",
                stop.kind()
            )),
        }
        self.changed.notify_all();
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentInput {
    subagent_type: String,
    #[allow(dead_code)]
    description: String,
    prompt: String,
    #[serde(default)]
    run_in_background: bool,
    model: Option<String>,
    /// Optional total cap in seconds; absent = no total cap (only the stall rule applies).
    timeout_secs: Option<u64>,
}

#[derive(Deserialize)]
struct ChildResult {
    // The one-shot --result writer already puts the structured turn error here.
    #[serde(default)]
    exit_reason: Option<String>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    cost: Option<ChildCost>,
    /// `WorkerResult::capped()` sets this when it cut anything: the 500-character summary,
    /// the decisions or pending lists, or a git-sanitized field (chela#912).
    #[serde(default)]
    truncated: bool,
}

#[derive(Deserialize)]
struct ChildCost {
    usd: Option<f64>,
    #[serde(default)]
    unpriced_calls: u32,
    #[serde(default)]
    usage_missing_calls: u32,
}

impl ChildCost {
    /// chela#869/#880: `subagent_end` carries only an exact child cost. A partial one (some
    /// calls unpriced or without usage) is left out, like an unknown one — the child's own
    /// log keeps the priced part and the counters.
    fn exact_usd(&self) -> Option<f64> {
        self.usd
            .filter(|_| self.unpriced_calls == 0 && self.usage_missing_calls == 0)
    }
}

fn parse_input(input: &str) -> Result<AgentInput, ToolError> {
    let parsed: AgentInput = serde_json::from_str(input)
        .map_err(|e| ToolError::new(format!("invalid agent input: {e}")))?;
    if parsed.timeout_secs == Some(0) {
        return Err(ToolError::new(
            "invalid agent input: timeout_secs must be at least 1",
        ));
    }
    Ok(parsed)
}

/// Read the operator's optional positive timeout floor, using the default on bad input.
#[must_use]
pub fn caller_timeout_floor(raw: Option<&std::ffi::OsStr>) -> Duration {
    if let Some(raw) = raw {
        let seconds = raw
            .to_str()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .filter(|&seconds| seconds > 0);
        if let Some(seconds) = seconds {
            return Duration::from_secs(seconds);
        }
        eprintln!("[agents] CHELA_AGENT_MIN_TIMEOUT_SECS must be a positive integer; using {AGENT_MIN_TIMEOUT_SECS}");
    }
    Duration::from_secs(AGENT_MIN_TIMEOUT_SECS)
}

fn effective_caller_cap(
    requested_secs: Option<u64>,
    floor: Duration,
    warn: impl FnOnce(u64, u64),
) -> Option<Duration> {
    let secs = requested_secs?;
    let requested = Duration::from_secs(secs);
    if requested < floor {
        warn(secs, floor.as_secs());
    }
    Some(requested.max(floor))
}

/// Incremental reader of the child's events log: true when a NEW progress event appeared.
/// Only tool_call, tool_result, turn_end and message count; heartbeats are liveness, not work.
#[derive(Default)]
struct Progress {
    path: Option<PathBuf>,
    offset: u64,
    partial: Vec<u8>,
}

impl Progress {
    fn advance(&mut self, logs: &Path, pid: u32) -> bool {
        #[derive(Deserialize)]
        struct Ev {
            r#type: String,
        }
        if self.path.is_none() {
            self.path = find_log_in(logs, pid).map(PathBuf::from);
        }
        let Some(mut file) = self.path.as_ref().and_then(|p| std::fs::File::open(p).ok()) else {
            return false;
        };
        if std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(self.offset)).is_err() {
            return false;
        }
        let mut fresh = Vec::new();
        if file.read_to_end(&mut fresh).is_err() {
            return false;
        }
        self.offset += fresh.len() as u64;
        self.partial.extend_from_slice(&fresh);
        let Some(end) = self.partial.iter().rposition(|b| *b == b'\n') else {
            return false;
        };
        let complete: Vec<u8> = self.partial.drain(..=end).collect();
        complete.split(|b| *b == b'\n').any(|line| {
            serde_json::from_slice::<Ev>(line).is_ok_and(|ev| {
                matches!(
                    ev.r#type.as_str(),
                    "tool_call" | "tool_result" | "turn_end" | "message"
                )
            })
        })
    }
}

/// A private scratch dir under the OS temp dir (never inside the repo), removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    #[cfg(not(unix))]
    fn new() -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "a private scratch dir is unsupported on this OS",
        ))
    }

    #[cfg(unix)]
    fn new() -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!(
            "chela-subagent-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn safe_id(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

impl SubagentContext {
    fn note(&self, note: SubagentNote) {
        if let Some(sink) = &self.on_note {
            sink(note);
        }
    }

    /// Run one subagent to completion.
    ///
    /// # Errors
    /// Unknown type, background mode (not supported yet), a spawn failure, a non-zero
    /// exit, a timeout, an interrupt, or an empty result.
    pub fn run_blocking(&self, call_id: &str, input: &str) -> Result<String, ToolError> {
        let input = parse_input(input)?;
        if input.run_in_background {
            return Err(ToolError::new(
                "run_blocking does not take run_in_background; use dispatch",
            ));
        }
        self.run_parsed(call_id, input)
    }

    /// One call as the model made it: a background call returns `{agent_id, status}` at
    /// once and its completion arrives later through [`Background::take`]; any other
    /// call blocks for the result. An unknown type is refused here, not later.
    ///
    /// # Errors
    /// As [`Self::run_blocking`].
    pub fn dispatch(self: &Arc<Self>, call_id: &str, input: &str) -> Result<String, ToolError> {
        let parsed = parse_input(input)?;
        if !parsed.run_in_background {
            return self.run_parsed(call_id, parsed);
        }
        let kind = self
            .registry
            .resolve(&parsed.subagent_type)
            .map_err(ToolError::new)?
            .name
            .clone();
        self.background.lock().running += 1;
        let (ctx, id) = (Arc::clone(self), call_id.to_string());
        let spawned = std::thread::Builder::new()
            .name(format!("subagent-{call_id}"))
            .spawn(move || {
                // A panic must still be reported: `running` only goes down in `finish`, and
                // the turn waits for it (review F1).
                let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    ctx.run_parsed(&id, parsed)
                }));
                let result = match ran {
                    Ok(Ok(text)) => Ok(format!(
                        "Background agent {id} ({kind}) finished: ok\n{text}"
                    )),
                    Ok(Err(error)) => match error.credit_stop() {
                        Some(stop) => Err(stop),
                        None => Ok(format!(
                            "Background agent {id} ({kind}) finished: error\n{error}"
                        )),
                    },
                    Err(_) => Err(ToolError::child_credit_status_unknown()
                        .credit_stop()
                        .expect("credit-status-unknown is a stop")),
                };
                ctx.background.finish(id, result);
            });
        if let Err(error) = spawned {
            self.background.lock().running -= 1;
            return Err(ToolError::new(format!(
                "cannot start a background thread: {error}"
            )));
        }
        Ok(json!({"agent_id": call_id, "status": "running"}).to_string())
    }

    /// Several calls at once (B8). Results are in the order of `calls`.
    pub fn dispatch_all(
        self: &Arc<Self>,
        calls: &[(String, String, String)],
    ) -> Vec<Result<String, ToolError>> {
        std::thread::scope(|scope| {
            let handles: Vec<_> = calls
                .iter()
                .map(|(id, _, input)| scope.spawn(move || self.dispatch(id, input)))
                .collect();
            handles
                .into_iter()
                .zip(calls)
                .map(|(handle, (id, _, _))| {
                    handle.join().unwrap_or_else(|_| {
                        agents_log(format!("[agents] subagent {id} worker panicked"));
                        Err(ToolError::child_credit_status_unknown())
                    })
                })
                .collect()
        })
    }

    fn run_parsed(&self, call_id: &str, input: AgentInput) -> Result<String, ToolError> {
        self.run_parsed_if(
            chela_policy::process_registry::process_tree_supervision_supported(),
            call_id,
            input,
        )
    }

    /// chela#1178 T4: refuses before the scratch dir and the spawn when the OS cannot
    /// supervise the process tree, so no subagent runs outside the group kill that reaps it.
    /// `supported` is a parameter so a test can drive the refusal on Linux.
    fn run_parsed_if(
        &self,
        supported: bool,
        call_id: &str,
        input: AgentInput,
    ) -> Result<String, ToolError> {
        if !supported {
            return Err(ToolError::new(
                "subagents are refused on this OS: process-tree supervision is unsupported",
            ));
        }
        let def = self
            .registry
            .resolve(&input.subagent_type)
            .map_err(ToolError::new)?;
        let (tools, dropped) = allowed_for(def, &self.enabled);
        let model = resolve_model(
            input.model.as_deref(),
            def.model.as_deref(),
            &self.parent_model,
        );
        let child_agent_id = safe_id(&format!("{}-{}", self.parent_agent_id, def.name));
        let scratch = Scratch::new().map_err(|e| ToolError::new(format!("scratch dir: {e}")))?;
        let write = |name: &str, text: &str| -> Result<PathBuf, ToolError> {
            let path = scratch.0.join(name);
            std::fs::write(&path, text)
                .map_err(|e| ToolError::new(format!("cannot write {name}: {e}")))?;
            Ok(path)
        };
        let prompt_file = write("prompt.md", &input.prompt)?;
        let system_file = write("system.md", &def.body)?;
        let result_path = scratch.0.join("result.json");
        let stderr_path = scratch.0.join("stderr.log");
        let full_text_path = scratch.0.join("full.txt");

        let mut cmd = Command::new(&self.chela_bin);
        cmd.arg("--prompt-file").arg(&prompt_file);
        cmd.arg("--result").arg(&result_path);
        cmd.arg("--model").arg(&model);
        cmd.arg("--tools")
            .arg(tools.iter().cloned().collect::<Vec<_>>().join(","));
        cmd.arg("--system-prompt-file").arg(&system_file);
        cmd.args(&self.passthrough);
        cmd.env("CHELA_EVENT_LOG", "1")
            .env("CHELA_SUBAGENT_FULL_TEXT", &full_text_path)
            .env("CHELA_PARENT_CALL_ID", call_id)
            .env("CHELA_AGENT_ID", &child_agent_id)
            .env("CHELA_SESSION_NAME", &child_agent_id);
        let stderr = std::fs::File::create(&stderr_path)
            .map_err(|e| ToolError::new(format!("cannot create stderr log: {e}")))?;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr);
        #[cfg(unix)]
        cmd.process_group(0);
        die_with_parent(&mut cmd)?;

        self.note(SubagentNote::Start {
            call_id: call_id.to_string(),
            subagent_type: def.name.clone(),
            model: model.clone(),
            child_agent_id: child_agent_id.clone(),
        });
        let started = Instant::now();
        // One closing note for every path, spawn failure included: a start with no end
        // would read as a pass still running (review F4).
        let end = |status: &'static str, cost_usd: Option<f64>, child_log: Option<String>| {
            self.note(SubagentNote::End {
                call_id: call_id.to_string(),
                status,
                duration_secs: started.elapsed().as_secs_f64(),
                cost_usd,
                child_log,
            });
        };
        if chela_providers::process_group::shutting_down() {
            end("error", None, None);
            let refused = chela_providers::process_group::shutdown_refusal();
            return Err(ToolError::new(format!(
                "cannot start {}: {refused}",
                self.chela_bin.display()
            )));
        }
        let mut child = spawn_with_retry(&mut cmd).map_err(|e| {
            end("error", None, None);
            ToolError::new(format!("cannot start {}: {e}", self.chela_bin.display()))
        })?;
        let pid = child.id();
        // Tracked from the spawn on, not from the wait (chela#1008): a one-shot exit's
        // sweep must not miss a child that is already running.
        // chela#1010: refused once shutdown has begun — the registration killed the
        // group; reap the leader and fail the call.
        let group = TrackedGroup::new(pid).map_err(|refused| {
            let note = kill_and_reap(&mut child);
            end("error", None, None);
            ToolError::new(with_note(
                format!("cannot start {}: {refused}", self.chela_bin.display()),
                note,
            ))
        })?;
        let cap = effective_caller_cap(
            input.timeout_secs,
            self.caller_timeout_floor,
            |requested, floor| {
                eprintln!("[agents] timeout_secs {requested} raised to floor {floor}")
            },
        );
        let outcome = self.wait(&mut child, cap, group);
        // After the wait: the child creates its log during startup, so a lookup right
        // after spawn would usually find nothing.
        let child_log = find_log_in(&self.logs(), pid);
        let result_read = std::fs::read_to_string(&result_path);
        let result: Option<ChildResult> = match &result_read {
            Ok(text) => match serde_json::from_str(text) {
                Ok(result) => Some(result),
                Err(err) => {
                    agents_log(format!(
                        "[agents] child result {} unreadable: {:?} at line {} column {}",
                        result_path.display(),
                        err.classify(),
                        err.line(),
                        err.column()
                    ));
                    None
                }
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                agents_log(format!(
                    "[agents] child result {} unreadable: {:?}",
                    result_path.display(),
                    err.kind()
                ));
                None
            }
        };
        let cost = result
            .as_ref()
            .and_then(|r| r.cost.as_ref())
            .and_then(ChildCost::exact_usd);
        let finish = |status: &'static str| end(status, cost, child_log.clone());
        let fail = |status: &'static str, message: String| {
            finish(status);
            Err(ToolError::new(message))
        };
        if !matches!(&outcome, Wait::Exited(exit) if exit.success()) {
            let exited = matches!(&outcome, Wait::Exited(_));
            let (status, detail) = match outcome {
                Wait::Exited(exit) => (
                    "error",
                    exit.code().map_or_else(
                        || format!("killed by signal {}", exit_signal(&exit)),
                        |code| format!("exited {code}"),
                    ),
                ),
                Wait::Stalled(note) => (
                    "timeout",
                    with_note(
                        format!("stalled: no progress for {}s", self.stall.as_secs()),
                        note,
                    ),
                ),
                Wait::CapReached(cap, note) => (
                    "timeout",
                    with_note(
                        format!("timed out after {}s (caller cap)", cap.as_secs()),
                        note,
                    ),
                ),
                Wait::Cancelled(note) => {
                    return fail("interrupted", with_note("interrupted".to_string(), note));
                }
                Wait::Failed(e) => {
                    return fail("error", format!("waiting for the subagent failed: {e}"));
                }
            };
            let result_reason = result.as_ref().and_then(|r| r.exit_reason.as_deref());
            let events = child_log
                .as_deref()
                .map(|path| fatal_error(Path::new(path)));
            let event_reason = events.as_ref().and_then(|event| event.as_ref().ok()?.0);
            if let Some(stop) = child_credit_stop(result_reason, event_reason, exited) {
                finish("error");
                return Err(stop);
            }
            if exited && result_reason.is_none_or(str::is_empty) && !matches!(events, Some(Ok(_))) {
                let reason = if events.is_none() {
                    "missing"
                } else {
                    "unreadable"
                };
                eprintln!("[chela] child {pid} ({status}): no readable exit reason in result.json and events log {reason}; stopping parent turn");
                finish(status);
                return Err(ToolError::child_credit_status_unknown());
            }
            if exited {
                let diagnostic = exit_detail(
                    &tail_of(&stderr_path),
                    events.map_or(Ok(None), |event| event.map(|(_, message)| message)),
                );
                return fail(status, format!("child {detail}: {diagnostic}"));
            }
            return fail(status, detail);
        }
        // chela#912 (review #897 R2): distinguish a read or parse failure from a
        // genuinely empty summary — a swallowed error here makes the fell_back
        // warning unreachable and hides the cause behind one "empty result".
        let result = match result_read {
            Ok(text) => match serde_json::from_str::<ChildResult>(&text) {
                Ok(r) => r,
                Err(e) => {
                    return fail(
                        "error",
                        format!(
                            "result.json unparseable at {}: {:?} at line {} column {}",
                            result_path.display(),
                            e.classify(),
                            e.line(),
                            e.column()
                        ),
                    )
                }
            },
            Err(e) => {
                return fail(
                    "error",
                    format!("cannot read result.json at {}: {e}", result_path.display()),
                )
            }
        };
        // The full final text, when the child wrote it (capped at 256 KiB); else the
        // 500-character WorkerResult summary, flagged when it was cut. An absent file
        // is the normal fell-back case; any other read failure is named in the warning
        // below rather than looking like a save the child skipped.
        let mut read_error = None;
        // chela#912: a full text past the cap is cut, and the cut is named below (B6a R1:
        // even when the kept part is blank and the summary stands in).
        let mut full_cut = false;
        let full = match std::fs::read(&full_text_path) {
            Ok(b) => {
                full_cut = b.len() > FULL_TEXT_CAP;
                Some(String::from_utf8_lossy(&b[..b.len().min(FULL_TEXT_CAP)]).into_owned())
                    .filter(|t| !t.trim().is_empty())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                read_error = Some(e);
                None
            }
        };
        let fell_back = full.is_none();
        let truncated = fell_back && result.truncated;
        let summary = full.unwrap_or(result.summary);
        if summary.trim().is_empty() {
            // chela#897 R3 (silent-failure-hunter): the child's "no summary extractable"
            // diagnostic dies with the Scratch dir on this path — carry its stderr tail
            // the way the non-zero-exit path already does.
            let tail = tail_of(&stderr_path);
            if tail.is_empty() {
                return fail("error", "empty result".to_string());
            }
            return fail("error", format!("empty result: {tail}"));
        }
        finish("ok");
        let mut out = format!("[subagent {} · {model}", def.name);
        if let Some(log) = &child_log {
            out.push_str(&format!(" · log {log}"));
        }
        out.push(']');
        if !dropped.is_empty() {
            out.push_str(&format!(
                "\n[warning: tools not available to this subagent and dropped: {}]",
                dropped.join(", ")
            ));
        }
        if fell_back {
            // chela#878: the child's save warning dies with the Scratch dir — the parent names the fallback.
            // chela#897 R3 (silent-failure-hunter): a read failure is not a save failure —
            // an unreadable full text must not read as one the child skipped.
            // chela#897 R6: one builder for every arm, so the fallback always names a cause.
            out.push_str(&format!(
                "\n{}",
                fallback_warning(read_error.as_ref(), &stderr_path)
            ));
        }
        if full_cut {
            out.push_str("\n[warning: the subagent's full text was cut at 256 KiB]");
        }
        if truncated {
            out.push_str(
                "\n[warning: the subagent's result was truncated (summary cap, list caps, or a \
                 trimmed or sanitized git field)]",
            );
        }
        out.push('\n');
        out.push_str(summary.trim());
        Ok(out)
    }

    fn logs(&self) -> PathBuf {
        self.logs_dir.clone().unwrap_or_else(|| {
            chela_kernel::default_home().map_or_else(|_| PathBuf::from("."), |h| h.join("logs"))
        })
    }

    fn wait(&self, child: &mut Child, cap: Option<Duration>, group: TrackedGroup) -> Wait {
        let pid = child.id();
        let pgid = pid as i32;
        let (logs, began) = (self.logs(), Instant::now());
        let (mut progress, mut last_progress, mut tick) = (Progress::default(), began, 0u32);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Wait::Exited(status),
                Ok(None) => {}
                Err(e) => return Wait::Failed(e.to_string()),
            }
            // Read per poll, not captured at build: the process-wide token (session
            // mode, or plain --interactive, chela#827 PR-A) is installed after this build (chela#750 review F2).
            let cancelled = self
                .cancel
                .as_ref()
                .or_else(|| chela_kernel::interrupt::session_token())
                .is_some_and(CancellationToken::is_cancelled);
            if tick % SCAN_EVERY == 0 && progress.advance(&logs, pid) {
                last_progress = Instant::now();
            }
            tick = tick.wrapping_add(1);
            let capped = cap.filter(|c| began.elapsed() >= *c);
            let stalled = last_progress.elapsed() >= self.stall;
            if cancelled || capped.is_some() || stalled {
                let note = terminate(child, pgid);
                drop(group);
                return match capped {
                    _ if cancelled => Wait::Cancelled(note),
                    Some(c) => Wait::CapReached(c, note),
                    None => Wait::Stalled(note),
                };
            }
            std::thread::sleep(POLL);
        }
    }
}

fn child_credit_stop(
    result_reason: Option<&str>,
    event_reason: Option<&str>,
    exited: bool,
) -> Option<ToolError> {
    let reasons = [result_reason, event_reason];
    if reasons.contains(&Some("credits_exhausted")) {
        Some(ToolError::child_credits_exhausted())
    } else if exited && reasons.contains(&Some("child_credit_status_unknown")) {
        Some(ToolError::child_credit_status_unknown())
    } else {
        None
    }
}

enum Wait {
    Exited(std::process::ExitStatus),
    Stalled(Option<String>),
    CapReached(Duration, Option<String>),
    Cancelled(Option<String>),
    Failed(String),
}

/// A SIGKILLed or crashed parent runs no handler, and the child is in its own process
/// group, so nothing else would signal it. On Linux the kernel does it: SIGKILL to the
/// child when the parent thread that spawned it exits. That thread is the tool-executor
/// thread, which lives as long as the blocking call.
/// chela#1234: a negative `prctl` must fail the spawn. Ignoring it starts a child that
/// can outlive its parent.
#[cfg(target_os = "linux")]
fn pdeathsig_result(rc: libc::c_int) -> std::io::Result<()> {
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn die_with_parent(cmd: &mut Command) -> Result<(), ToolError> {
    // SAFETY: only async-signal-safe calls (prctl, getppid, _exit) between fork and exec.
    unsafe {
        let parent = libc::getpid();
        cmd.pre_exec(move || {
            pdeathsig_result(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL))?;
            // The parent may have died before prctl took effect.
            if libc::getppid() != parent {
                libc::_exit(1);
            }
            Ok(())
        });
    }
    Ok(())
}

/// chela#1008: macOS has no `PR_SET_PDEATHSIG`. The child watches its parent itself
/// ([`watch_parent_from_env`], armed first thing in `main`), so a parent that dies by any
/// means (a signal, SIGKILL, a panic, a crash) takes the subagent and its groups down.
#[cfg(target_os = "macos")]
fn die_with_parent(cmd: &mut Command) -> Result<(), ToolError> {
    cmd.env(PARENT_PID_ENV, std::process::id().to_string());
    Ok(())
}

/// No parent-death mechanism here, so no subagent: one could outlive its parent (fail closed).
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn die_with_parent(_cmd: &mut Command) -> Result<(), ToolError> {
    Err(ToolError::new(
        "subagents are refused on this OS: there is no way to stop one outliving its parent",
    ))
}

/// The pid a macOS subagent watches (chela#1008); set only by [`die_with_parent`].
#[cfg(target_os = "macos")]
pub const PARENT_PID_ENV: &str = "CHELA_SUBAGENT_PARENT_PID";

/// chela#1008: the child half of the macOS [`die_with_parent`]. With [`PARENT_PID_ENV`]
/// set, a kqueue `EVFILT_PROC`/`NOTE_EXIT` watch on that pid SIGKILLs this process's
/// tracked groups and its own group when the parent exits; a parent already gone (or a
/// watch that breaks) does the same. Call before any thread exists (it removes the var)
/// and after the inherited-fd sweep (it keeps a kqueue fd).
///
/// # Errors
/// The watch could not be armed: the caller must not run.
#[cfg(target_os = "macos")]
pub fn watch_parent_from_env() -> Result<(), String> {
    let Some(raw) = std::env::var_os(PARENT_PID_ENV) else {
        return Ok(());
    };
    // A bash command or a nested subagent has a parent of its own.
    std::env::remove_var(PARENT_PID_ENV);
    let parent = raw
        .to_str()
        .and_then(|s| s.parse::<libc::pid_t>().ok())
        .filter(|pid| *pid > 1)
        .ok_or_else(|| format!("{PARENT_PID_ENV} is not a process id: {raw:?}"))?;
    // SAFETY: kqueue takes no arguments.
    let kq = unsafe { libc::kqueue() };
    if kq < 0 {
        return Err(format!("kqueue: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: an all-zero kevent is a valid value; the fields set below complete it.
    let mut change: libc::kevent = unsafe { std::mem::zeroed() };
    change.ident = parent as libc::uintptr_t;
    change.filter = libc::EVFILT_PROC;
    change.flags = libc::EV_ADD | libc::EV_ONESHOT;
    change.fflags = libc::NOTE_EXIT;
    // SAFETY: one valid change record, no event buffer, no timeout.
    if unsafe { libc::kevent(kq, &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) } < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            die_with_group(); // the parent is already gone
        }
        return Err(format!("kevent(EVFILT_PROC, {parent}): {error}"));
    }
    // SAFETY: getppid takes no arguments. The parent may have exited before the watch.
    if unsafe { libc::getppid() } != parent {
        die_with_group();
    }
    std::thread::Builder::new()
        .name("parent-watch".into())
        .spawn(move || loop {
            // SAFETY: as above; one zeroed slot for the event.
            let mut event: libc::kevent = unsafe { std::mem::zeroed() };
            let n =
                unsafe { libc::kevent(kq, std::ptr::null(), 0, &mut event, 1, std::ptr::null()) };
            if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            die_with_group(); // the parent exited, or the watch broke: fail closed
        })
        .map_err(|e| format!("parent-watch thread: {e}"))?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn die_with_group() -> ! {
    chela_providers::process_group::kill_all();
    // SAFETY: getpgrp/getpid take no arguments; kill(0) signals this process's own group,
    // and only when it leads that group (spawned with process_group(0)), so a hand-set
    // variable cannot signal a shell's job.
    unsafe {
        if libc::getpgrp() == libc::getpid() {
            libc::kill(0, libc::SIGKILL);
        }
        libc::_exit(1)
    }
}

/// The signal that ended a process; off unix a status always has a code, so 0.
fn exit_signal(exit: &std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        exit.signal().unwrap_or(0)
    }
    #[cfg(not(unix))]
    {
        let _ = exit;
        0
    }
}

/// `try_wait` without a real [`Child`], so a test can prove the reap deadline.
trait PollWait {
    fn poll_exit(&mut self) -> std::io::Result<bool>;
}

impl PollWait for Child {
    fn poll_exit(&mut self) -> std::io::Result<bool> {
        Ok(self.try_wait()?.is_some())
    }
}

fn reap_bounded(child: &mut impl PollWait, grace: Duration) -> std::io::Result<bool> {
    let deadline = Instant::now() + grace;
    loop {
        if child.poll_exit()? {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(POLL);
    }
}

fn terminate_note(reaped: bool, mut errors: Vec<String>) -> Option<String> {
    if !reaped {
        errors.push("not reaped".to_string());
    }
    (!errors.is_empty()).then(|| errors.join("; "))
}

fn with_note(message: String, note: Option<String>) -> String {
    match note {
        Some(note) => format!("{message} ({note})"),
        None => message,
    }
}

/// SIGKILL the leader and reap it within [`REAP_GRACE`]. `None` when that worked.
fn kill_and_reap(child: &mut Child) -> Option<String> {
    let mut errors = Vec::new();
    if let Some(error) = child.kill().err() {
        errors.push(format!("kill failed: {error}"));
    }
    match reap_bounded(child, REAP_GRACE) {
        Ok(reaped) => terminate_note(reaped, errors),
        Err(error) => {
            errors.push(format!("wait failed: {error}"));
            terminate_note(false, errors)
        }
    }
}

/// `None` when the signal landed or the group is already gone (ESRCH).
#[cfg(unix)]
fn signal_group(pgid: i32, sig: libc::c_int) -> Option<String> {
    // SAFETY: kill(2) on a group this process created. ESRCH means the group is gone.
    let rc = unsafe { libc::kill(-pgid, sig) };
    if rc == 0 {
        return None;
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        None
    } else {
        Some(format!("kill({sig}) failed: {error}"))
    }
}

/// Signal 0. A recycled pgid must not receive SIGKILL (chela#1234).
#[cfg(unix)]
fn group_alive(pgid: i32) -> bool {
    // SAFETY: signal 0 probes the group this process created; ESRCH means it is gone.
    unsafe { libc::kill(-pgid, 0) == 0 }
}

/// chela#1178 T4: no group exists off unix (`run_parsed_if` refuses before the spawn), so
/// the only thing to do is not leave the child running. The reap is still bounded.
#[cfg(not(unix))]
fn terminate(child: &mut Child, _pgid: i32) -> Option<String> {
    kill_and_reap(child)
}

/// SIGTERM the group, [`TERM_GRACE`] for it to exit, then SIGKILL only if the group is
/// still alive, then a bounded reap. The note names a kill error or a leader still running.
#[cfg(unix)]
fn terminate(child: &mut Child, pgid: i32) -> Option<String> {
    let mut errors = Vec::new();
    if let Some(error) = signal_group(pgid, libc::SIGTERM) {
        errors.push(error);
    }
    let deadline = Instant::now() + TERM_GRACE;
    let mut reaped = false;
    while Instant::now() < deadline && !reaped {
        match child.try_wait() {
            Ok(Some(_)) => reaped = true,
            Ok(None) => std::thread::sleep(POLL),
            Err(error) => {
                errors.push(format!("wait failed: {error}"));
                break;
            }
        }
    }
    if group_alive(pgid) {
        if let Some(error) = signal_group(pgid, libc::SIGKILL) {
            errors.push(error);
        }
    }
    if !reaped {
        match reap_bounded(child, REAP_GRACE) {
            Ok(done) => reaped = done,
            Err(error) => errors.push(format!("wait failed: {error}")),
        }
    }
    terminate_note(reaped, errors)
}

#[cfg(test)]
thread_local! {
    /// Counts real spawn attempts on this thread, so a test shows a refusal spawned nothing.
    static SUBAGENT_SPAWNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// ETXTBSY: another thread's fork can briefly hold a just-written script open.
fn spawn_with_retry(cmd: &mut Command) -> std::io::Result<Child> {
    let mut tries = 0;
    // Once per call, not per ETXTBSY retry: a retry is the same attempt.
    #[cfg(test)]
    SUBAGENT_SPAWNS.with(|n| n.set(n.get() + 1));
    loop {
        match cmd.spawn() {
            #[cfg(unix)]
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < 5 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            other => return other,
        }
    }
}

/// The last `STDERR_TAIL` bytes of the child's stderr log. chela#912: an unreadable log is
/// named, never an empty tail that leaves `child exited 10: ` with no diagnostics.
fn tail_of(path: &Path) -> String {
    let read = || -> std::io::Result<Vec<u8>> {
        let mut file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        if len > STDERR_TAIL {
            std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(len - STDERR_TAIL))?;
        }
        let mut buf = Vec::new();
        file.take(STDERR_TAIL).read_to_end(&mut buf)?;
        Ok(buf)
    };
    match read() {
        Ok(buf) => String::from_utf8_lossy(&buf).trim().to_string(),
        Err(e) => format!("[stderr log unreadable: {e}]"),
    }
}

/// The `message` of the last `"type":"error"` event with `"fatal":true` in the last
/// [`EVENTS_TAIL`] bytes of the child's events file. Capped at 512 bytes on a char
/// boundary. `Ok(None)` is no fatal string message in that window. A single fatal line
/// that does not fit is `Ok(Some("<fatal event truncated: line exceeds N bytes>"))`,
/// including one the writer ended with `\n`.
/// `Err` names an unreadable log. A later fatal whose `message` is not a string does
/// not clear an earlier string message. No other field is returned.
#[cfg(test)]
fn fatal_error_message(path: &Path) -> Result<Option<String>, String> {
    fatal_error(path).map(|(_, message)| message)
}

fn is_fatal_error(value: &serde_json::Value) -> bool {
    value.get("type").and_then(|v| v.as_str()) == Some("error")
        && value.get("fatal").and_then(|v| v.as_bool()) == Some(true)
}

fn credit_stop_code(value: &serde_json::Value) -> Option<&'static str> {
    if !is_fatal_error(value) {
        return None;
    }
    match value.get("code")?.as_str()? {
        "credits_exhausted" => Some("credits_exhausted"),
        "child_credit_status_unknown" => Some("child_credit_status_unknown"),
        _ => None,
    }
}

/// Also detect terminal credit-stop codes independently of the diagnostic message.
fn fatal_error(path: &Path) -> Result<(Option<&'static str>, Option<String>), String> {
    const CAP: usize = 512;
    let unreadable = |e| format!("[events log unreadable: {e}]");
    let (mut buf, seeked, len) = read_events_tail(path).map_err(unreadable)?;
    // The event writer always terminates a line. A cut fatal is checked whether or
    // not that newline (and later short lines) landed inside the window.
    let cut = drop_unaligned_prefix(&mut buf, seeked)
        .map(|fragment| read_cut_line(path, len, &fragment))
        .transpose()
        .map_err(unreadable)?;
    let mut credit_stop = cut.as_ref().and_then(|(line, complete)| {
        if !complete {
            return contains_fatal_mark(line).then_some("child_credit_status_unknown");
        }
        credit_stop_code(&serde_json::from_slice(line).ok()?)
    });
    let cut_fatal = cut
        .as_ref()
        .is_some_and(|(line, _)| contains_fatal_mark(line));
    let text = String::from_utf8_lossy(&buf);
    let mut message = None;
    for line in text.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if credit_stop != Some("credits_exhausted") {
            credit_stop = credit_stop_code(&value).or(credit_stop);
        }
        if is_fatal_error(&value) {
            if let Some(msg) = value.get("message").and_then(|v| v.as_str()) {
                message = Some(msg.to_string());
            }
        }
    }
    let capped = message.map(|text| {
        if text.len() <= CAP {
            text
        } else {
            let mut end = CAP;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text[..end].to_string()
        }
    });
    // Precedence: a later aligned fatal string wins, including when the cut line is
    // also fatal. The cut line is reported only where this would otherwise be Ok(None).
    let message = capped.or_else(|| {
        cut_fatal.then(|| format!("<fatal event truncated: line exceeds {EVENTS_TAIL} bytes>"))
    });
    Ok((credit_stop, message))
}

fn read_events_tail(path: &Path) -> std::io::Result<(Vec<u8>, bool, u64)> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let seeked = len > EVENTS_TAIL;
    if seeked {
        std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(len - EVENTS_TAIL - 1))?;
    }
    let mut buf = Vec::new();
    file.take(EVENTS_TAIL + u64::from(seeked))
        .read_to_end(&mut buf)?;
    Ok((buf, seeked, len))
}

/// Drops a partial first line when the window starts mid-line.
///
/// `None` when the window is aligned: the file is at most [`EVENTS_TAIL`] bytes, or
/// the byte before the window is `\n`. Otherwise the in-window bytes of that cut
/// line (not including its `\n`), whether or not the window contains a newline.
/// Those bytes are removed from `buf`, so the caller parses only aligned lines.
fn drop_unaligned_prefix(buf: &mut Vec<u8>, seeked: bool) -> Option<Vec<u8>> {
    if !seeked {
        return None;
    }
    if buf.first() == Some(&b'\n') {
        buf.drain(..1.min(buf.len()));
        return None;
    }
    buf.drain(..usize::from(!buf.is_empty()));
    let newline = buf.iter().position(|&b| b == b'\n');
    let end = newline.unwrap_or(buf.len());
    let cut = buf[..end].to_vec();
    match newline {
        Some(i) => {
            buf.drain(..=i);
        }
        None => buf.clear(),
    }
    Some(cut)
}

fn has_byte_mark(bytes: &[u8], marks: &[&[u8]]) -> bool {
    marks
        .iter()
        .any(|mark| bytes.windows(mark.len()).any(|window| window == *mark))
}

/// Compact and spaced `"type":"error"` plus `"fatal":true`. The fatal word alone is not enough.
fn contains_fatal_mark(bytes: &[u8]) -> bool {
    has_byte_mark(bytes, &[br#""type":"error""#, br#""type": "error""#])
        && has_byte_mark(bytes, &[br#""fatal":true"#, br#""fatal": true"#])
}

/// Read the cut line back to the previous newline, capped at [`FATAL_LINE_CAP`].
fn read_cut_line(path: &Path, len: u64, window: &[u8]) -> std::io::Result<(Vec<u8>, bool)> {
    let start = len.saturating_sub(EVENTS_TAIL);
    if start == 0 {
        return Ok((window.to_vec(), true));
    }
    let mut file = std::fs::File::open(path)?;
    let mut chunks = Vec::new();
    let mut pos = start;
    let mut complete = false;
    while pos > 0 && start - pos < FATAL_LINE_CAP {
        let chunk = FATAL_LOOKBACK_CHUNK
            .min(pos)
            .min(FATAL_LINE_CAP - (start - pos));
        if chunk == 0 {
            break;
        }
        pos -= chunk;
        std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(pos))?;
        let mut buf = vec![0u8; chunk as usize];
        file.read_exact(&mut buf)?;
        if let Some(i) = buf.iter().rposition(|&b| b == b'\n') {
            chunks.push(buf[i + 1..].to_vec());
            complete = true;
            break;
        }
        chunks.push(buf);
    }
    let mut line = Vec::new();
    for chunk in chunks.iter().rev() {
        line.extend_from_slice(chunk);
    }
    line.extend_from_slice(window);
    Ok((line, complete || pos == 0))
}

/// Detail after a non-zero child exit. `Ok(Some)` keeps today's wording; `Err` is
/// the unreadable-log note, alone when stderr is empty.
fn exit_detail(tail: &str, fatal: Result<Option<String>, String>) -> String {
    match fatal {
        Ok(Some(message)) if tail.is_empty() => message,
        Ok(Some(message)) => format!("{tail} (fatal: {message})"),
        Ok(None) => tail.to_string(),
        Err(note) if tail.is_empty() => note,
        Err(note) => format!("{tail} {note}"),
    }
}

/// The child's events file, named `events-<agent>-<session>-<ts>-<pid>.jsonl`.
fn find_log_in(logs: &Path, pid: u32) -> Option<String> {
    let suffix = format!("-{pid}.jsonl");
    std::fs::read_dir(logs)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().ends_with(&suffix))
        })
        .map(|p| p.display().to_string())
}

/// The child's save-failure line, taken from its stderr log while the scratch dir
/// still exists (read before `Scratch` drops). Returns the LAST line containing
/// `subagent full-text not saved to`, with the `[chela] WARNING: ` prefix stripped
/// and capped at 512 bytes on a char boundary. `Err` = the log itself could not be
/// read; `Ok(None)` = the log has no such line.
fn save_failure_line(path: &Path) -> Result<Option<String>, std::io::Error> {
    const SAVE_LINE_CAP: usize = 512;
    let marker = "subagent full-text not saved to";
    let text = std::fs::read_to_string(path)?;
    let line = text.lines().rev().find(|l| l.contains(marker)).map(|l| {
        l.trim()
            .strip_prefix("[chela] WARNING: ")
            .unwrap_or(l.trim())
    });
    Ok(line.map(|l| {
        if l.len() <= SAVE_LINE_CAP {
            l.to_string()
        } else {
            let mut end = SAVE_LINE_CAP;
            while !l.is_char_boundary(end) {
                end -= 1;
            }
            l[..end].to_string()
        }
    }))
}

/// The one builder of the subagent summary-fallback warning (chela#897 R6). Arms in
/// priority order: (a) the parent's own read error; else (b) the child's save-failure
/// line from its stderr log; else (c) `no cause recorded` (or `stderr log unreadable`
/// when the log itself cannot be read). The child's side of the coupling is the
/// byte-identical `[chela] WARNING: subagent full-text not saved to` eprintln in
/// main.rs — rewording it drops the cause from arm (b), which T1 pins.
fn fallback_warning(read_error: Option<&std::io::Error>, stderr_path: &Path) -> String {
    let base = "[warning: the subagent's full text is unavailable — showing the summary]";
    if let Some(e) = read_error {
        return format!("{base} (read failed: {e})");
    }
    match save_failure_line(stderr_path) {
        Ok(Some(line)) => format!("{base} ({line})"),
        Ok(None) => format!("{base} (no cause recorded)"),
        Err(e) => format!("{base} (no cause recorded; stderr log unreadable: {e})"),
    }
}

#[allow(clippy::mixed_attributes_style)]
#[cfg(test)]
mod tests {
    #![cfg(unix)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    struct Fixture {
        dir: PathBuf,
    }

    impl Fixture {
        fn new(tag: &str, script: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("chela-750-sub-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("proj/.claude/agents")).expect("dirs");
            std::fs::write(
                dir.join("proj/.claude/agents/rev.md"),
                "---\nname: rev\ndescription: reviews\ntools: Read, Write\nmodel: sonnet\n---\nYou review.",
            )
            .expect("def");
            let bin = dir.join("fake-chela");
            std::fs::write(
                &bin,
                format!(
                    "#!/bin/sh\necho \"$@\" > \"{}/argv\"\n{script}\n",
                    dir.display()
                ),
            )
            .expect("script");
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
            Self { dir }
        }

        fn ctx(&self) -> SubagentContext {
            SubagentContext {
                chela_bin: self.dir.join("fake-chela"),
                parent_model: "claude-sonnet-5".to_string(),
                parent_agent_id: "parent".to_string(),
                enabled: ["read_file", "bash", "agent"]
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                passthrough: vec!["--trusted-path".to_string(), "/x".to_string()],
                registry: AgentRegistry::discover(&self.dir.join("proj"), None),
                stall: Duration::from_secs(20),
                caller_timeout_floor: caller_timeout_floor(None),
                logs_dir: Some(self.dir.join("logs")),
                cancel: None,
                on_note: None,
                background: Arc::default(),
            }
        }

        fn argv(&self) -> String {
            std::fs::read_to_string(self.dir.join("argv")).expect("argv")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    const CALL: &str = r#"{"subagent_type":"rev","description":"d","prompt":"look"}"#;
    /// Writes `{"summary":"<text>"}` to the `--result` path the runner passed.
    fn writes(summary: &str) -> String {
        format!(
            "while [ $# -gt 0 ]; do [ \"$1\" = --result ] && R=\"$2\"; shift; done\n\
             echo '{{\"status\":\"completed\",\"summary\":\"{summary}\",\"cost\":{{\"usd\":0.5}}}}' > \"$R\""
        )
    }

    /// chela#1178 T4: with process-tree supervision unsupported, `run_parsed_if` refuses
    /// before any spawn; the positive control shows the same call spawns when supported,
    /// so a zero count is not a counter that never moves.
    #[test]
    fn run_refuses_before_spawn_when_unsupported() {
        let f = Fixture::new("gate", "exit 0");
        let input: AgentInput = serde_json::from_str(CALL).expect("input");
        let before = SUBAGENT_SPAWNS.with(std::cell::Cell::get);
        let refused = f.ctx().run_parsed_if(false, "c", input);
        assert!(refused.is_err_and(|e| e.to_string().contains("unsupported")));
        assert_eq!(SUBAGENT_SPAWNS.with(std::cell::Cell::get), before);
        let input: AgentInput = serde_json::from_str(CALL).expect("input");
        let _ = f.ctx().run_parsed_if(true, "c", input);
        assert_eq!(SUBAGENT_SPAWNS.with(std::cell::Cell::get), before + 1);
    }

    #[test]
    fn child_success_returns_summary_with_header_and_dropped_warning() {
        let f = Fixture::new("ok", &writes("all good"));
        let out = f.ctx().run_blocking("toolu_1", CALL).expect("ok");
        assert!(out.starts_with("[subagent rev · claude-sonnet-5"), "{out}");
        assert!(out.contains("dropped: write_file"), "{out}");
        assert!(out.ends_with("all good"), "{out}");
    }

    #[test]
    fn child_log_is_found_by_pid_suffix_only() {
        let f = Fixture::new("logs", "exit 0");
        let logs = f.dir.join("logs");
        std::fs::create_dir_all(&logs).expect("logs");
        std::fs::write(logs.join("events-a-b-20261030T000000-4242.jsonl"), "").expect("w");
        std::fs::write(logs.join("events-a-b-20261030T000000-14242.jsonl"), "").expect("w");
        let found = find_log_in(&logs, 4242).expect("found");
        assert!(
            found.ends_with("-4242.jsonl") && !found.contains("14242"),
            "{found}"
        );
        assert!(find_log_in(&logs, 99).is_none());
        assert!(find_log_in(&f.dir.join("nope"), 4242).is_none());
    }

    #[test]
    fn the_full_final_text_wins_over_the_capped_summary() {
        let script = format!(
            "{}\nprintf '%s' \"$CHELA_SUBAGENT_FULL_TEXT\" > \"$0.where\"\n\
             echo 'the whole report, longer than 500 characters END' > \"$CHELA_SUBAGENT_FULL_TEXT\"",
            writes("cut").replace("\"cost\"", "\"truncated\":true,\"cost\"")
        );
        let f = Fixture::new("full", &script);
        let out = f.ctx().run_blocking("c", CALL).expect("ok");
        assert!(out.ends_with("END"), "{out}");
        assert!(
            !out.contains("result was truncated") && !out.contains("cut at 256 KiB"),
            "no warning when the full text came: {out}"
        );
        let named = std::fs::read_to_string(f.dir.join("fake-chela.where")).expect("where");
        assert!(
            named.ends_with("full.txt") && !named.contains("proj"),
            "outside the repo: {named}"
        );
    }

    #[test]
    fn truncated_child_result_is_flagged_in_the_header() {
        let script = writes("cut").replace("\"cost\"", "\"truncated\":true,\"cost\"");
        let f = Fixture::new("trunc", &script);
        let out = f.ctx().run_blocking("c", CALL).expect("ok");
        assert!(
            out.contains("result was truncated (summary cap, list caps, or a trimmed or sanitized git field)"),
            "{out}"
        );
        assert!(out.ends_with("cut"), "{out}");
    }

    /// chela#912 (1): a full text past 256 KiB is cut, and the cut is named — the parent
    /// never takes a cut text for the whole report.
    #[test]
    fn a_full_text_past_the_cap_is_cut_and_named() {
        let script = format!(
            "{}\nhead -c {} /dev/zero | tr '\\0' x > \"$CHELA_SUBAGENT_FULL_TEXT\"",
            writes("short"),
            FULL_TEXT_CAP + 10
        );
        let f = Fixture::new("fullcap", &script);
        let out = f.ctx().run_blocking("c", CALL).expect("ok");
        assert!(
            out.contains("full text was cut at 256 KiB"),
            "{}",
            &out[..300]
        );
        let body = out.rsplit('\n').next().expect("body");
        assert!(body.len() == FULL_TEXT_CAP && body.bytes().all(|b| b == b'x'));
        let at_cap = format!(
            "{}\nhead -c {FULL_TEXT_CAP} /dev/zero | tr '\\0' x > \"$CHELA_SUBAGENT_FULL_TEXT\"",
            writes("short")
        );
        let f = Fixture::new("fullcap-exact", &at_cap);
        let out = f.ctx().run_blocking("c", CALL).expect("ok");
        assert!(!out.contains("cut at 256 KiB"), "exactly the cap is whole");
        // B6a R1 (review): a kept part that is all whitespace falls back to the summary,
        // and the cut is still named.
        let blank = format!(
            "{}\n{{ head -c {FULL_TEXT_CAP} /dev/zero | tr '\\0' ' '; echo END; }} > \"$CHELA_SUBAGENT_FULL_TEXT\"",
            writes("short")
        );
        let f = Fixture::new("fullcap-blank", &blank);
        let out = f.ctx().run_blocking("c", CALL).expect("ok");
        assert!(out.contains("full text was cut at 256 KiB"), "{out}");
        assert!(out.ends_with("short"), "{out}");
    }

    /// chela#912 (2): an unreadable stderr log is named, never an empty tail.
    #[test]
    fn tail_of_names_an_unreadable_log() {
        let missing = std::env::temp_dir()
            .join(format!("chela-912-tail-{}", std::process::id()))
            .join("no-such-dir")
            .join("stderr.log");
        let tail = tail_of(&missing);
        assert!(tail.starts_with("[stderr log unreadable: "), "{tail}");
        let path = stderr_log("tail-ok", &format!("{}END\n", "y".repeat(5000)));
        let tail = tail_of(&path);
        assert!(
            tail.ends_with("END") && tail.len() as u64 <= STDERR_TAIL,
            "{tail}"
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[test]
    fn child_argv_is_scoped_and_carries_the_parents_flags() {
        let f = Fixture::new("argv", &writes("x"));
        f.ctx().run_blocking("toolu_9", CALL).expect("ok");
        let argv = f.argv();
        // Exactly `read_file`: the definition's `Write` is not in the parent set, `bash`
        // is not in the definition, and `agent` is never passed down.
        assert!(
            argv.contains("--tools read_file --system-prompt-file"),
            "{argv}"
        );
        assert!(argv.contains("--system-prompt-file"), "{argv}");
        assert!(
            argv.contains("--model claude-sonnet-5"),
            "model alias resolved: {argv}"
        );
        assert!(argv.contains("--trusted-path /x"), "{argv}");
        assert!(
            argv.contains("--prompt-file"),
            "prompt stays out of argv: {argv}"
        );
        assert!(!argv.contains("look"), "{argv}");
        assert!(
            !argv.contains("--approval-channel"),
            "a child has no approval channel: {argv}"
        );
    }

    #[test]
    fn child_argv_carries_the_parents_policy_flags_verbatim() {
        for flags in [
            vec!["--policy", "allow-all", "--profile", "readonly"],
            vec!["--policy", "headless", "--trusted-path", "/x"],
        ] {
            let f = Fixture::new("policy", &writes("x"));
            let mut ctx = f.ctx();
            ctx.passthrough = flags.iter().map(ToString::to_string).collect();
            ctx.run_blocking("toolu_p", CALL).expect("ok");
            let argv = f.argv();
            assert!(argv.contains(&flags.join(" ")), "{flags:?} in {argv}");
            assert_eq!(argv.matches("--policy").count(), 1, "one policy: {argv}");
        }
    }

    #[test]
    fn child_gets_no_policy_flag_the_parent_did_not_have() {
        // The runner itself never adds `--policy`: with none passed down, none is sent.
        let f = Fixture::new("nopolicy", &writes("x"));
        let mut ctx = f.ctx();
        ctx.passthrough.clear();
        ctx.run_blocking("toolu_n", CALL).expect("ok");
        assert!(!f.argv().contains("--policy"), "{}", f.argv());
    }

    /// Writes a structured non-credit failure without an events log.
    fn failed_result(stderr: &str) -> String {
        format!(
            r#"while [ $# -gt 0 ]; do [ "$1" = --result ] && R="$2"; shift; done
               echo '{{"status":"error","exit_reason":"provider_auth","exit_code":3}}' > "$R"
               printf '%s' '{stderr}' >&2
               exit 3"#,
        )
    }

    #[test]
    fn child_crash_is_tool_error() {
        let f = Fixture::new("crash", &failed_result("boom"));
        let error = f
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("crash")
            .to_string();
        assert!(
            error.contains("exited 3") && error.contains("boom"),
            "{error}"
        );
    }

    struct ParentProvider {
        input: String,
        sends: usize,
    }

    impl chela_kernel::ApiClient for ParentProvider {
        fn stream(
            &mut self,
            request: chela_kernel::ApiRequest,
        ) -> Result<chela_kernel::StreamOutcome, RuntimeError> {
            use chela_context::ContentBlock;
            use chela_kernel::AssistantEvent;
            let mut pending = std::collections::BTreeSet::new();
            for block in request.messages.iter().flat_map(|m| &m.blocks) {
                match block {
                    ContentBlock::ToolUse { id, .. } => assert!(pending.insert(id)),
                    ContentBlock::ToolResult { tool_use_id, .. } => {
                        assert!(pending.remove(tool_use_id));
                    }
                    ContentBlock::Text { .. } => {}
                }
            }
            assert!(
                pending.is_empty(),
                "provider request has unmatched tool calls: {pending:?}"
            );
            self.sends += 1;
            let mut events = if self.sends == 1 {
                vec![
                    AssistantEvent::ToolUse {
                        id: "c".to_string(),
                        name: "agent".to_string(),
                        input: self.input.clone(),
                    },
                    AssistantEvent::ToolUse {
                        id: "pending".to_string(),
                        name: "read_file".to_string(),
                        input: r#"{"path":"missing","offset":0,"limit":1}"#.to_string(),
                    },
                ]
            } else {
                vec![AssistantEvent::TextDelta(
                    "unexpected follow-up".to_string(),
                )]
            };
            events.push(AssistantEvent::MessageStop);
            Ok(chela_kernel::StreamOutcome {
                events,
                provider_finished: true,
            })
        }
    }

    #[test]
    fn child_credit_stop_makes_zero_further_parent_sends() {
        for (tag, event, background, expected_sends) in [
            (
                "credit-stop",
                r#"{"type":"error","fatal":true,"code":"credits_exhausted","message":"child-only diagnostic"}"#,
                false,
                1,
            ),
            (
                "credit-stop-background",
                r#"{"type":"error","fatal":true,"code":"credits_exhausted","message":"child-only diagnostic"}"#,
                true,
                0,
            ),
            (
                "credit-text-only",
                r#"{"type":"error","fatal":true,"code":"other","message":"credits_exhausted"}"#,
                false,
                2,
            ),
            (
                "credit-nonfatal",
                r#"{"type":"error","fatal":false,"code":"credits_exhausted","message":"warning"}"#,
                false,
                2,
            ),
        ] {
            let f = Fixture::new(tag, &logging(&format!("echo '{event}' > \"$L\"\nexit 1")));
            let mut ctx = f.ctx();
            if background {
                let mut input: serde_json::Value = serde_json::from_str(CALL).expect("call");
                input["run_in_background"] = json!(true);
                let background_ctx = Arc::new(f.ctx());
                background_ctx
                    .dispatch("bg", &input.to_string())
                    .expect("spawn");
                assert!(background_ctx.background.wait(Duration::from_secs(5)));
                // Simulate a child that finished between parent turns.
                ctx.background = Arc::clone(&background_ctx.background);
            }
            assert_parent_sends(ctx, tag, expected_sends);
        }
    }

    #[test]
    fn first_background_credit_stop_keeps_its_agent_id() {
        let bg = Background::default();
        bg.finish(
            "first".into(),
            Err(ToolError::child_credit_status_unknown()
                .credit_stop()
                .unwrap()),
        );
        bg.finish(
            "second".into(),
            Err(RuntimeError::credits_exhausted(
                "fixture",
                "model",
                "no credits",
            )),
        );
        assert_eq!(bg.lock().credit_stop.as_ref().unwrap().0, "first");
        assert_eq!(
            bg.take_credit_stop().unwrap().kind(),
            "child_credit_status_unknown"
        );
        assert!(bg.take_credit_stop().is_none());
    }

    #[test]
    fn child_cut_fatal_event_stops_parent() {
        let script = format!(
            r#"{{
            printf '%s' '{{"message":"'
            head -c {} /dev/zero | tr '\000' x
            printf '%s\n' '","code":"credits_exhausted","type":"error","fatal":true}}'
        }} > "$L"
        exit 1"#,
            FATAL_LINE_CAP + EVENTS_TAIL
        );
        let f = Fixture::new("cut-fatal", &logging(&script));
        assert_parent_stop(f.ctx(), "child_credit_status_unknown");
    }

    #[test]
    fn child_credit_stop_survives_stall_and_caller_cap() {
        for (stall, cap) in [(1, None), (30, Some(1))] {
            let f = Fixture::new("credit-hang", &logging(
                "echo '{\"type\":\"error\",\"fatal\":true,\"code\":\"credits_exhausted\"}' > \"$L\"\nsleep 30",
            ));
            let mut ctx = f.ctx();
            ctx.stall = Duration::from_secs(stall);
            ctx.caller_timeout_floor = Duration::from_secs(1);
            let mut input: serde_json::Value = serde_json::from_str(CALL).unwrap();
            input["timeout_secs"] = json!(cap);
            let error = ctx
                .run_blocking("c", &input.to_string())
                .expect_err("child hung");
            assert_eq!(
                error.credit_stop().expect("terminal stop").kind(),
                "credits_exhausted"
            );
        }
    }

    #[test]
    fn child_timeout_without_confirmed_credits_keeps_ordinary_error() {
        for (stall, cap, expected) in [
            (1, None, "stalled: no progress for 1s"),
            (30, Some(1), "timed out after 1s (caller cap)"),
        ] {
            for script in [
                "sleep 30".to_string(),
                logging("mkdir \"$L\"\nsleep 30"),
                logging("echo '{\"type\":\"error\",\"fatal\":true,\"code\":\"child_credit_status_unknown\"}' > \"$L\"\nsleep 30"),
            ] {
                let f = Fixture::new("timeout-no-credit", &script);
                let mut ctx = f.ctx();
                ctx.stall = Duration::from_secs(stall);
                ctx.caller_timeout_floor = Duration::from_secs(1);
                let mut input: serde_json::Value = serde_json::from_str(CALL).unwrap();
                input["timeout_secs"] = json!(cap);
                let error = ctx.run_blocking("c", &input.to_string()).expect_err("child hung");
                assert_eq!(error.to_string(), expected);
                assert!(error.credit_stop().is_none());
            }
        }
    }

    #[test]
    fn child_credit_result_stops_parent_without_events_log() {
        let f = Fixture::new(
            "credit-result",
            r#"while [ $# -gt 0 ]; do [ "$1" = --result ] && R="$2"; shift; done
               echo '{"status":"error","exit_reason":"credits_exhausted","exit_code":1}' > "$R"
               exit 1"#,
        );
        assert_parent_sends(f.ctx(), "credit-result", 1);
    }

    #[test]
    fn child_without_result_or_events_log_stops_parent() {
        let f = Fixture::new("missing-events", "exit 1");
        assert_parent_stop(f.ctx(), "child_credit_status_unknown");
    }

    #[test]
    fn child_without_result_and_with_unreadable_events_log_stops_parent() {
        let f = Fixture::new("unreadable-events", &logging("mkdir \"$L\"\nexit 1"));
        assert_parent_stop(f.ctx(), "child_credit_status_unknown");
    }

    fn assert_parent_stop(ctx: SubagentContext, kind: &str) {
        assert_parent_outcome(ctx, kind, 1, Some(kind));
    }

    fn assert_parent_sends(ctx: SubagentContext, tag: &str, expected_sends: usize) {
        assert_parent_outcome(
            ctx,
            tag,
            expected_sends,
            (expected_sends <= 1).then_some("credits_exhausted"),
        );
    }

    fn assert_parent_outcome(
        ctx: SubagentContext,
        tag: &str,
        expected_sends: usize,
        stop: Option<&str>,
    ) {
        let mut runtime = chela_kernel::ConversationRuntime::new(
            chela_context::Session::new(),
            ParentProvider {
                input: CALL.to_string(),
                sends: 0,
            },
            crate::ChelaToolExecutor::new().with_subagents(ctx),
            chela_kernel::PermissionPolicy::allow_all(),
            vec![],
        )
        .with_max_retries(2);
        let result = runtime.run_turn("go");
        assert_eq!(runtime.api_client_ref().sends, expected_sends, "{tag}");
        if let Some(kind) = stop {
            let error = result.expect_err("child failure must stop the parent");
            assert_eq!(error.kind(), kind);
            assert!(!error.to_string().contains("child-only diagnostic"));
            if expected_sends == 1 {
                runtime
                    .run_turn("try again")
                    .expect("follow-up has no orphan tool calls");
                assert_eq!(runtime.api_client_ref().sends, 2);
            }
        } else {
            assert!(result.is_ok(), "{tag}: {result:?}");
        }
    }

    /// chela#1173: a child that dies on a fatal provider error writes it only to its events
    /// log. An empty stderr tail must still carry that message, and no other event field.
    #[test]
    fn fatal_provider_auth_event_fills_an_empty_stderr_tail() {
        let leak = "fake-token-DO-NOT-PRINT";
        let message = "provider_auth: credential missing";
        let earlier =
            r#"{"type":"error","code":"provider_auth","fatal":true,"message":"earlier-fatal"}"#;
        let fatal = format!(
            r#"{{"type":"error","code":"provider_auth","fatal":true,"message":"{message}","leak":"{leak}"}}"#
        );
        let empty = Fixture::new(
            "fatal-empty",
            &logging(&format!(
                "echo '{earlier}' > \"$L\"\necho '{fatal}' >> \"$L\"\nexit 3"
            )),
        );
        let error = empty
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("exit 3")
            .to_string();
        assert_eq!(error, format!("child exited 3: {message}"));
        assert!(
            !error.contains(leak) && !error.contains("earlier-fatal"),
            "{error}"
        );

        let both = Fixture::new(
            "fatal-both",
            &logging(&format!("echo '{fatal}' > \"$L\"\necho boom >&2\nexit 3")),
        );
        let error = both
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("exit 3")
            .to_string();
        assert_eq!(error, format!("child exited 3: boom (fatal: {message})"));
        assert_eq!(error.matches("(fatal:").count(), 1, "{error}");
        assert!(!error.contains(leak), "{error}");
    }

    /// No events file, or a file with no fatal error, keeps the stderr text alone.
    #[test]
    fn child_exit_without_a_fatal_event_keeps_the_stderr_text() {
        let none = Fixture::new("nofile", &failed_result(""));
        let error = none
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("exit 3")
            .to_string();
        assert_eq!(error, "child exited 3: ");

        let body = "echo '{\"type\":\"error\",\"code\":\"provider_auth\",\"fatal\":false,\"message\":\"should-not-use\"}' > \"$L\"\necho boom >&2\nexit 3";
        let nonfatal = Fixture::new("nonfatal", &logging(body));
        let error = nonfatal
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("exit 3")
            .to_string();
        assert_eq!(error, "child exited 3: boom");
        assert!(
            !error.contains("should-not-use") && !error.contains("fatal:"),
            "{error}"
        );
    }

    #[test]
    fn fatal_error_message_is_the_last_fatal_capped_and_never_panics() {
        let dir = std::env::temp_dir().join(format!(
            "chela-1173-fatal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let missing = fatal_error_message(&dir.join("missing.jsonl")).expect_err("missing");
        assert!(missing.contains("events log unreadable"), "{missing}");
        let dir_err = fatal_error_message(&dir).expect_err("directory");
        assert!(
            dir_err.contains("events log unreadable"),
            "a directory is a read error: {dir_err}"
        );
        let path = dir.join("events.jsonl");
        let mut long = "m".repeat(511);
        long.push('é');
        std::fs::write(
            &path,
            format!(
                "not json\n{{\"type\":\"error\",\"fatal\":false,\"message\":\"skip\"}}\n{{\"type\":\"error\",\"fatal\":true,\"message\":\"{long}\"}}\n"
            ),
        )
        .expect("write");
        let got = fatal_error_message(&path).expect("read").expect("fatal");
        assert_eq!(got, "m".repeat(511));
        assert!(!got.contains('é') && !got.contains("skip"), "{got}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn scratch(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "chela-fatal-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    /// chela#1173 (C1): a bad byte on another line does not hide the fatal message.
    /// `read_to_string` would error and lose it.
    #[test]
    fn c1_invalid_utf8_on_another_line_keeps_the_fatal_message() {
        let dir = scratch("c1");
        let path = dir.join("events.jsonl");
        let mut bytes = b"bad-\xff-line\n".to_vec();
        bytes.extend_from_slice(br#"{"type":"error","fatal":true,"message":"kept"}"#);
        bytes.push(b'\n');
        std::fs::write(&path, bytes).expect("write");
        assert_eq!(
            fatal_error_message(&path).expect("read").as_deref(),
            Some("kept")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1173 (C2): only the last [`EVENTS_TAIL`] bytes are read.
    #[test]
    fn c2_fatal_message_is_read_only_from_the_events_tail() {
        let pad = b"{\"type\":\"message\",\"text\":\"pad\"}\n";
        let mut body = Vec::new();
        while (body.len() as u64) < EVENTS_TAIL + 16 * 1024 {
            body.extend_from_slice(pad);
        }
        let dir = scratch("c2-end");
        let path = dir.join("events.jsonl");
        let mut at_end = body.clone();
        at_end.extend_from_slice(br#"{"type":"error","fatal":true,"message":"at-end"}"#);
        at_end.push(b'\n');
        std::fs::write(&path, &at_end).expect("write");
        assert!(path.metadata().expect("meta").len() > EVENTS_TAIL);
        assert_eq!(
            fatal_error_message(&path).expect("read").as_deref(),
            Some("at-end")
        );
        let _ = std::fs::remove_dir_all(&dir);

        let dir = scratch("c2-start");
        let path = dir.join("events.jsonl");
        let mut at_start = br#"{"type":"error","fatal":true,"message":"at-start"}"#.to_vec();
        at_start.push(b'\n');
        at_start.extend_from_slice(&body);
        std::fs::write(&path, &at_start).expect("write");
        assert_eq!(fatal_error_message(&path).expect("read"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fatal_error_message_dev_zero_symlink_returns_none() {
        let dir = scratch("devzero");
        let path = dir.join("zero.jsonl");
        std::os::unix::fs::symlink("/dev/zero", &path).expect("link");
        assert_eq!(fatal_error_message(&path).expect("bounded"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fatal_line_starting_at_events_tail_is_kept() {
        let line = "{\"type\":\"error\",\"fatal\":true,\"message\":\"boundary-hit\"}\n";
        let mut body = b"\n".to_vec();
        body.extend_from_slice(line.as_bytes());
        body.resize(1 + EVENTS_TAIL as usize, b'x');
        assert_eq!((body.len() as u64) - EVENTS_TAIL, 1);
        let dir = scratch("boundary");
        let path = dir.join("events.jsonl");
        std::fs::write(&path, &body).expect("write");
        assert_eq!(
            fatal_error_message(&path).expect("read").as_deref(),
            Some("boundary-hit")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1259: the window starts mid-line. The partial line is not parsed, so the
    /// message is not `split-line`. The cut line still carries both fatal marks, so it
    /// is the truncated report (the aligned `y`s would otherwise be `Ok(None)`).
    #[test]
    fn fatal_line_split_across_the_events_tail_is_not_parsed() {
        let json_line = b"{\"type\":\"error\",\"fatal\":true,\"message\":\"split-line\"}\n";
        let later_len = EVENTS_TAIL as usize - json_line.len();
        let mut body = b"{\"type\":\"message\",\"text\":\"earlier\"}\n".to_vec();
        body.extend_from_slice(b"xx");
        body.extend_from_slice(json_line);
        body.extend(std::iter::repeat_n(b'y', later_len));
        let json_at = body.len() - EVENTS_TAIL as usize;
        assert_eq!(body[json_at], b'{');
        assert_eq!(body[json_at - 1], b'x');
        let dir = scratch("midline");
        let path = dir.join("events.jsonl");
        std::fs::write(&path, &body).expect("write");
        let got = fatal_error_message(&path)
            .expect("read")
            .expect("cut fatal");
        assert!(
            got.contains("truncated") && got.contains(&EVENTS_TAIL.to_string()),
            "{got}"
        );
        assert_ne!(got, "split-line");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1259: `take(STDERR_TAIL)` bounds a stderr symlink to `/dev/zero`.
    #[test]
    fn tail_of_dev_zero_symlink_returns_within_the_cap() {
        let dir = scratch("stderr-zero");
        let path = dir.join("stderr");
        std::os::unix::fs::symlink("/dev/zero", &path).expect("link");
        let (tx, rx) = std::sync::mpsc::channel();
        let path2 = path.clone();
        std::thread::spawn(move || {
            let _ = tx.send(tail_of(&path2));
        });
        let tail = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("tail_of hung");
        assert!(tail.len() as u64 <= STDERR_TAIL, "{}", tail.len());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1259: a fatal line longer than the window is named, not reported as absent.
    #[test]
    fn fatal_line_longer_than_events_tail_is_named_truncated() {
        let head = b"{\"type\":\"error\",\"fatal\":true,\"message\":\"";
        let tail = b"\"}";
        let len = EVENTS_TAIL as usize + 100;
        let mut body = Vec::with_capacity(len);
        body.extend_from_slice(head);
        body.extend(std::iter::repeat_n(b'm', len - head.len() - tail.len()));
        body.extend_from_slice(tail);
        assert_eq!(body.len(), len);
        assert!(!body.contains(&b'\n'));
        let dir = scratch("truncated");
        let path = dir.join("events.jsonl");
        std::fs::write(&path, &body).expect("write");
        let got = fatal_error_message(&path)
            .expect("read")
            .expect("truncated");
        assert!(
            got.contains("truncated") && got.contains(&EVENTS_TAIL.to_string()),
            "{got}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One line of `EVENTS_TAIL + 600` bytes ending in `\n`, as `write_locked` emits.
    fn write_overlong(name: &str, parts: &[&[u8]]) -> (std::path::PathBuf, std::path::PathBuf) {
        let len = EVENTS_TAIL as usize + 600;
        let fixed: usize = parts.iter().map(|p| p.len()).sum();
        let mut body = Vec::with_capacity(len);
        body.extend_from_slice(parts[0]);
        body.extend(std::iter::repeat_n(b'x', len - fixed - 1));
        for part in &parts[1..] {
            body.extend_from_slice(part);
        }
        body.push(b'\n');
        assert_eq!(body.len(), len);
        assert_eq!(body.last().copied(), Some(b'\n'));
        assert!(!body[..body.len() - 1].contains(&b'\n'));
        let dir = scratch(name);
        let path = dir.join("events.jsonl");
        std::fs::write(&path, &body).expect("write");
        (dir, path)
    }

    /// chela#1262: a fatal line of `EVENTS_TAIL + 600` bytes that ends with `\n`.
    #[test]
    fn newline_terminated_overlong_fatal_line_is_named_truncated() {
        let (dir, path) = write_overlong(
            "nl-fatal",
            &[br#"{"type":"error","fatal":true,"message":""#, br#""}"#],
        );
        let got = fatal_error_message(&path)
            .expect("read")
            .expect("truncated");
        assert!(
            got.contains("truncated") && got.contains(&EVENTS_TAIL.to_string()),
            "{got}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1262: the same overlong fatal line, then one short non-fatal line.
    #[test]
    fn newline_terminated_overlong_fatal_then_a_short_line_is_named_truncated() {
        let (dir, path) = write_overlong(
            "nl-fatal-then-short",
            &[br#"{"type":"error","fatal":true,"message":""#, br#""}"#],
        );
        let mut body = std::fs::read(&path).expect("read body");
        body.extend_from_slice(br#"{"type":"message","text":"later"}"#);
        body.push(b'\n');
        std::fs::write(&path, &body).expect("rewrite");
        let got = fatal_error_message(&path)
            .expect("read")
            .expect("truncated");
        assert!(
            got.contains("truncated") && got.contains(&EVENTS_TAIL.to_string()),
            "{got}"
        );
        assert!(!got.contains("later"), "{got}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1262: a newline-terminated overlong line that is not a fatal error.
    #[test]
    fn newline_terminated_overlong_non_fatal_line_is_absent() {
        let (dir, path) = write_overlong(
            "nl-nonfatal",
            &[br#"{"type":"tool_result","output":"plain"}"#, br#""}"#],
        );
        assert_eq!(fatal_error_message(&path).expect("read"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1261: the fatal marks sit 600 bytes before the window, past the old 512 lookback.
    #[test]
    fn fatal_line_mark_past_the_old_lookback_is_named_truncated() {
        let (dir, path) = write_overlong(
            "truncated-600",
            &[br#"{"type":"error","fatal":true,"message":""#, br#""}"#],
        );
        let got = fatal_error_message(&path)
            .expect("read")
            .expect("truncated");
        assert!(
            got.contains("truncated") && got.contains(&EVENTS_TAIL.to_string()),
            "{got}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1261: `"fatal":true` inside a tool_result string is not a fatal error event.
    #[test]
    fn non_fatal_line_quoting_fatal_true_is_not_a_fatal_event() {
        let (dir, path) = write_overlong(
            "false-fatal",
            &[
                br#"{"type":"tool_result","output":""#,
                br#""fatal":true"#,
                br#""}"#,
            ],
        );
        assert_eq!(fatal_error_message(&path).expect("read"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1234: reverting the reap deadline to an unbounded wait hangs this test.
    #[test]
    fn reap_bounded_returns_within_the_grace_when_the_child_never_exits() {
        struct NeverExits;
        impl PollWait for NeverExits {
            fn poll_exit(&mut self) -> std::io::Result<bool> {
                Ok(false)
            }
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let started = Instant::now();
            let reaped = reap_bounded(&mut NeverExits, REAP_GRACE).expect("poll");
            let _ = tx.send((reaped, started.elapsed()));
        });
        let (reaped, took) = rx
            .recv_timeout(REAP_GRACE + Duration::from_secs(2))
            .expect("reap_bounded hung");
        assert!(!reaped);
        assert!(took < REAP_GRACE + Duration::from_secs(1), "{took:?}");
    }

    #[test]
    fn terminate_note_names_a_leader_that_was_not_reaped() {
        assert_eq!(
            terminate_note(false, Vec::new()).as_deref(),
            Some("not reaped")
        );
        assert_eq!(terminate_note(true, Vec::new()), None);
        let note = terminate_note(false, vec!["kill(9) failed: boom".to_string()]).unwrap();
        assert!(
            note.contains("not reaped") && note.contains("kill(9)"),
            "{note}"
        );
        assert_eq!(
            with_note("interrupted".to_string(), Some("not reaped".to_string())),
            "interrupted (not reaped)"
        );
    }

    /// chela#1234: a child that ignores SIGTERM is reaped inside the grace, not left running.
    #[test]
    fn terminate_reaps_a_sigterm_ignoring_child_within_the_bound() {
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", "trap '' TERM; sleep 30"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        let mut child = cmd.spawn().expect("spawn");
        let pid = child.id();
        std::thread::sleep(Duration::from_millis(200));
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let started = Instant::now();
            let note = terminate(&mut child, pid as i32);
            let _ = tx.send((note, started.elapsed()));
        });
        let bound = TERM_GRACE + REAP_GRACE + Duration::from_secs(3);
        let (note, took) = match rx.recv_timeout(bound) {
            Ok(got) => got,
            Err(_) => {
                // SAFETY: the hung leader must not outlive the test.
                unsafe { libc::kill(pid as i32, libc::SIGKILL) };
                panic!("terminate hung");
            }
        };
        assert!(
            took < TERM_GRACE + REAP_GRACE + Duration::from_secs(2),
            "{took:?}"
        );
        let note = note.unwrap_or_default();
        assert!(!note.contains("not reaped"), "{note}");
        assert!(!alive(&pid.to_string()), "child survived");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pdeathsig_result_fails_closed_on_a_negative_prctl() {
        assert!(pdeathsig_result(0).is_ok());
        assert!(pdeathsig_result(-1).is_err());
    }

    /// chela#1173 (C3): a later fatal with a non-string message keeps the earlier string.
    #[test]
    fn c3_non_string_fatal_message_keeps_the_earlier_string() {
        let dir = scratch("c3");
        let path = dir.join("events.jsonl");
        std::fs::write(
            &path,
            "{\"type\":\"error\",\"fatal\":true,\"message\":\"first\"}\n\
             {\"type\":\"error\",\"fatal\":true,\"message\":42}\n",
        )
        .expect("write");
        assert_eq!(
            fatal_error_message(&path).expect("read").as_deref(),
            Some("first")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1173 (C4): a missing file or a directory is named, not a silent miss.
    #[test]
    fn c4_unreadable_events_log_is_named() {
        let dir = scratch("c4");
        let missing = fatal_error_message(&dir.join("missing.jsonl")).expect_err("missing");
        assert!(missing.contains("events log unreadable"), "{missing}");
        let as_dir = fatal_error_message(&dir).expect_err("directory");
        assert!(as_dir.contains("events log unreadable"), "{as_dir}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// chela#1173 (C5): the four exit-detail arms.
    #[test]
    fn c5_exit_detail_composes_tail_and_fatal() {
        let note = "[events log unreadable: boom]".to_string();
        assert_eq!(exit_detail("", Err(note.clone())), note);
        assert_eq!(
            exit_detail("tail", Err(note.clone())),
            format!("tail {note}")
        );
        assert_eq!(exit_detail("", Ok(Some("msg".to_string()))), "msg");
        assert_eq!(exit_detail("tail", Ok(None)), "tail");
    }

    /// A fake child that writes its events log (`events-fake-s-0-<pid>.jsonl`) the way the real
    /// one does: `$$` is the pid the runner sees, because the script is not exec'd.
    fn logging(body: &str) -> String {
        format!(
            "mkdir -p \"{d}/logs\"; L=\"{d}/logs/events-fake-s-0-$$.jsonl\"\n{body}",
            d = "$(dirname \"$0\")"
        )
    }

    fn alive(pid: &str) -> bool {
        // SAFETY: signal 0 only probes for existence.
        unsafe { libc::kill(pid.trim().parse().expect("pid"), 0) == 0 }
    }

    /// Test (d): the child's pid was written by the script; it must be reaped, never orphaned.
    fn assert_reaped(f: &Fixture) {
        let pid = std::fs::read_to_string(f.dir.join("pid")).expect("pid file");
        assert!(!alive(&pid), "orphan child {pid} survived");
    }

    #[test]
    fn a_child_that_keeps_making_progress_is_not_killed_by_a_default_limit() {
        // (a) 3s of tool events against a 2s stall limit and NO total cap: never killed.
        let f = Fixture::new(
            "progress",
            &logging(&format!(
                "echo $$ > \"$(dirname \"$0\")/pid\"\ni=0; while [ $i -lt 12 ]; do echo '{{\"type\":\"tool_call\"}}' >> \"$L\"; echo '{{\"type\":\"heartbeat\"}}' >> \"$L\"; sleep 0.25; i=$((i+1)); done\n{}",
                writes("done")
            )),
        );
        let mut ctx = f.ctx();
        ctx.stall = Duration::from_secs(2);
        let out = ctx
            .run_blocking("c", CALL)
            .expect("progress is not a stall");
        assert!(out.contains("done"), "{out}");
        assert_reaped(&f);
    }

    #[test]
    fn a_heartbeat_only_child_is_killed_at_the_stall_limit_and_reaped() {
        // (b) + (d)
        let f = Fixture::new(
            "stall",
            &logging("echo $$ > \"$(dirname \"$0\")/pid\"\nwhile :; do echo '{\"type\":\"heartbeat\"}' >> \"$L\"; sleep 0.2; done"),
        );
        let mut ctx = f.ctx();
        ctx.stall = Duration::from_secs(1);
        let started = Instant::now();
        let error = ctx.run_blocking("c", CALL).expect_err("stall").to_string();
        assert_eq!(error, "stalled: no progress for 1s");
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_reaped(&f);
    }

    #[test]
    fn explicit_timeout_uses_the_floor_and_warns_once_only_when_raised() {
        let floor = Duration::from_secs(AGENT_MIN_TIMEOUT_SECS);
        for (requested, expected) in [
            (None, None),
            (Some(1), Some(1800)),
            (Some(120), Some(1800)),
            (Some(1799), Some(1800)),
            (Some(1800), Some(1800)),
            (Some(3600), Some(3600)),
        ] {
            let mut warning = None;
            let effective = effective_caller_cap(requested, floor, |requested, floor| {
                assert!(warning.replace((requested, floor)).is_none());
            });
            assert_eq!(effective, expected.map(Duration::from_secs));
            assert_eq!(
                warning,
                requested
                    .filter(|secs| *secs < 1800)
                    .map(|secs| (secs, 1800))
            );
        }
    }

    #[test]
    fn operator_configures_a_positive_timeout_floor() {
        for (raw, secs) in [
            (None, 1800),
            (Some("900"), 900),
            (Some("3600"), 3600),
            (Some("0"), 1800),
            (Some("invalid"), 1800),
        ] {
            assert_eq!(
                caller_timeout_floor(raw.map(std::ffi::OsStr::new)),
                Duration::from_secs(secs)
            );
        }
    }

    #[test]
    fn timeout_secs_fires_with_the_caller_cap_message_and_reaps() {
        // (c) + (d): the child keeps making progress, so only the caller's cap can fire.
        let f = Fixture::new(
            "cap",
            &logging("echo $$ > \"$(dirname \"$0\")/pid\"\nwhile :; do echo '{\"type\":\"tool_result\"}' >> \"$L\"; sleep 0.2; done"),
        );
        let mut ctx = f.ctx();
        ctx.stall = Duration::from_secs(30);
        ctx.caller_timeout_floor = Duration::from_secs(2);
        let input = r#"{"subagent_type":"rev","description":"d","prompt":"p","timeout_secs":1}"#;
        let error = ctx.run_blocking("c", input).expect_err("cap").to_string();
        assert_eq!(error, "timed out after 2s (caller cap)");
        assert_reaped(&f);
    }

    #[test]
    fn a_background_agent_follows_the_same_stall_rule() {
        // (4) background shares run_parsed; the notice carries the stall text.
        let f = Fixture::new(
            "bgstall",
            &logging("echo $$ > \"$(dirname \"$0\")/pid\"\n: > \"$L\"\nsleep 30"),
        );
        let mut ctx = f.ctx();
        ctx.stall = Duration::from_secs(1);
        let ctx = Arc::new(ctx);
        let input = r#"{"subagent_type":"rev","description":"d","prompt":"p","run_in_background":true,"timeout_secs":1}"#;
        ctx.dispatch("bg", input).expect("started");
        assert!(ctx.background.wait(Duration::from_secs(10)));
        let notice = ctx.background.take().join("\n");
        assert!(notice.contains("stalled: no progress for 1s"), "{notice}");
        assert_reaped(&f);
    }

    #[test]
    fn timeout_secs_zero_is_refused() {
        let f = Fixture::new("zero", &writes("x"));
        let input = r#"{"subagent_type":"rev","description":"d","prompt":"p","timeout_secs":0}"#;
        assert!(f.ctx().run_blocking("c", input).is_err());
        assert!(!f.dir.join("argv").exists());
    }

    #[test]
    fn empty_result_is_tool_error() {
        let f = Fixture::new("empty", &writes(""));
        let error = f
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("empty")
            .to_string();
        assert!(error.contains("empty result"), "{error}");
        let g = Fixture::new("missing", "exit 0");
        let error = g
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("missing")
            .to_string();
        // chela#912: a child that exits 0 without writing result.json is a read
        // failure, not a summary the parent chose to show — name the missing file.
        assert!(error.contains("cannot read result.json"), "{error}");
        let h = Fixture::new(
            "garbage",
            "while [ $# -gt 0 ]; do [ \"$1\" = --result ] && R=\"$2\"; shift; done\n\
             echo 'not json' > \"$R\"",
        );
        let error = h
            .ctx()
            .run_blocking("c", CALL)
            .expect_err("garbage")
            .to_string();
        // chela#897 R3 (code-reviewer): the parse-error arm is as loud as the read arm.
        assert!(error.contains("result.json unparseable at"), "{error}");
    }

    #[test]
    fn general_purpose_runs_without_a_definition_file_and_never_gets_agent() {
        let f = Fixture::new("gp", &writes("done"));
        std::fs::remove_dir_all(f.dir.join("proj/.claude")).expect("no agents dir");
        let input = r#"{"subagent_type":"general-purpose","description":"d","prompt":"p"}"#;
        let out = f.ctx().run_blocking("c", input).expect("built-in runs");
        assert!(out.contains("done"), "{out}");
        let argv = f.argv();
        assert!(
            argv.contains("--tools bash,read_file --system-prompt-file"),
            "{argv}"
        );
    }

    #[test]
    fn unknown_type_and_background_and_extra_fields_are_refused() {
        let f = Fixture::new("refuse", &writes("x"));
        let unknown = r#"{"subagent_type":"nope","description":"d","prompt":"p"}"#;
        let error = f
            .ctx()
            .run_blocking("c", unknown)
            .expect_err("unknown")
            .to_string();
        assert!(error.contains("unknown subagent_type \"nope\""), "{error}");
        let background =
            r#"{"subagent_type":"rev","description":"d","prompt":"p","run_in_background":true}"#;
        assert!(f.ctx().run_blocking("c", background).is_err());
        let isolation =
            r#"{"subagent_type":"rev","description":"d","prompt":"p","isolation":"worktree"}"#;
        assert!(f.ctx().run_blocking("c", isolation).is_err());
        assert!(
            !f.dir.join("argv").exists(),
            "no child may start for a refused call"
        );
    }

    #[test]
    fn cancel_kills_the_child() {
        let f = Fixture::new("cancel", "sleep 30");
        let mut ctx = f.ctx();
        let token = CancellationToken::new();
        ctx.cancel = Some(token.clone());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            token.cancel();
        });
        let error = ctx.run_blocking("c", CALL).expect_err("cancel");
        assert_eq!(error.to_string(), "interrupted");
        assert!(error.credit_stop().is_none());
    }

    fn ctx_arc(f: &Fixture) -> Arc<SubagentContext> {
        Arc::new(f.ctx())
    }

    fn call_for(id: &str, extra: &str) -> (String, String, String) {
        (
            id.to_string(),
            "agent".to_string(),
            format!(r#"{{"subagent_type":"rev","description":"d","prompt":"look"{extra}}}"#),
        )
    }

    #[test]
    fn parallel_batch_runs_concurrently_in_order() {
        // Each child sleeps 2 s then reports its own pid-free marker: three in a row
        // would take 6 s; together they take about 2.
        let script = format!("sleep 2\n{}", writes("done"));
        let f = Fixture::new("parallel", &script);
        let ctx = ctx_arc(&f);
        let calls = vec![call_for("c1", ""), call_for("c2", ""), call_for("c3", "")];
        let started = Instant::now();
        let results = ctx.dispatch_all(&calls);
        let took = started.elapsed();
        assert_eq!(results.len(), 3);
        assert!(
            results
                .iter()
                .all(|r| r.as_ref().is_ok_and(|t| t.ends_with("done"))),
            "{results:?}"
        );
        assert!(
            took < Duration::from_secs(5),
            "ran one after another: {took:?}"
        );
        assert!(took >= Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn batch_results_follow_call_order_not_finish_order() {
        // The first call is slow, the second fast; the slow one must still be first.
        let script = "while [ $# -gt 0 ]; do [ \"$1\" = --result ] && R=\"$2\"; [ \"$1\" = --prompt-file ] && P=\"$2\"; shift; done\n\
                      if grep -q slow \"$P\"; then sleep 2; fi\n\
                      echo \"{\\\"status\\\":\\\"completed\\\",\\\"summary\\\":\\\"$(cat $P)\\\"}\" > \"$R\"";
        let f = Fixture::new("order", script);
        let ctx = ctx_arc(&f);
        let slow = (
            "s".to_string(),
            "agent".to_string(),
            r#"{"subagent_type":"rev","description":"d","prompt":"slow"}"#.to_string(),
        );
        let fast = (
            "f".to_string(),
            "agent".to_string(),
            r#"{"subagent_type":"rev","description":"d","prompt":"fast"}"#.to_string(),
        );
        let results = ctx.dispatch_all(&[slow, fast]);
        let texts: Vec<String> = results.into_iter().map(|r| r.expect("ok")).collect();
        assert!(texts[0].ends_with("slow"), "{texts:?}");
        assert!(texts[1].ends_with("fast"), "{texts:?}");
    }

    #[test]
    fn one_failing_call_in_a_batch_does_not_hide_the_others() {
        let f = Fixture::new("mixed", &writes("fine"));
        let ctx = ctx_arc(&f);
        let bad = (
            "bad".to_string(),
            "agent".to_string(),
            r#"{"subagent_type":"nope","description":"d","prompt":"p"}"#.to_string(),
        );
        let results = ctx.dispatch_all(&[call_for("ok", ""), bad]);
        assert!(results[0].is_ok());
        assert!(results[1]
            .as_ref()
            .is_err_and(|e| e.to_string().contains("unknown subagent_type")));
    }

    #[test]
    fn background_returns_id_at_once_and_the_completion_is_reported_once() {
        let script = format!("sleep 2\n{}", writes("later"));
        let f = Fixture::new("background", &script);
        let ctx = ctx_arc(&f);
        let started = Instant::now();
        let out = ctx
            .dispatch("bg1", &call_for("bg1", r#","run_in_background":true"#).2)
            .expect("started");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "did not return at once"
        );
        let value: serde_json::Value = serde_json::from_str(&out).expect("json");
        assert_eq!(value["agent_id"], "bg1");
        assert_eq!(value["status"], "running");
        assert!(ctx.background.outstanding());
        assert!(ctx.background.take().is_empty(), "nothing finished yet");
        assert!(
            ctx.background.wait(Duration::from_secs(20)),
            "the completion arrives"
        );
        let notices = ctx.background.take();
        assert_eq!(notices.len(), 1);
        assert!(
            notices[0].starts_with("Background agent bg1 (rev) finished: ok")
                && notices[0].ends_with("later"),
            "{notices:?}"
        );
        assert!(ctx.background.take().is_empty(), "reported once");
        assert!(!ctx.background.outstanding());
    }

    #[test]
    fn background_failure_is_reported_as_an_error_not_dropped() {
        let f = Fixture::new("bgfail", &failed_result(""));
        let ctx = ctx_arc(&f);
        ctx.dispatch("bg2", &call_for("bg2", r#","run_in_background":true"#).2)
            .expect("started");
        assert!(ctx.background.wait(Duration::from_secs(20)));
        let notices = ctx.background.take();
        assert!(
            notices[0].starts_with("Background agent bg2 (rev) finished: error"),
            "{notices:?}"
        );
        assert!(notices[0].contains("exited 3"), "{notices:?}");
    }

    #[test]
    fn malformed_background_result_is_reported_as_an_error() {
        let f = Fixture::new(
            "bg-malformed",
            &logging(
                r#"while [ $# -gt 0 ]; do [ "$1" = --result ] && R="$2"; shift; done
            printf '%s' "$R" > "$(dirname "$0")/result-path"
            echo '{not json' > "$R"
            echo '{"type":"error","fatal":true,"code":"provider_auth","message":"fixture error"}' > "$L"
            exit 3"#,
            ),
        );
        let ctx = ctx_arc(&f);
        ctx.dispatch("bad", &call_for("bad", r#","run_in_background":true"#).2)
            .expect("started");
        assert!(ctx.background.wait(Duration::from_secs(20)));
        let notices = ctx.background.take();
        assert!(
            notices[0].starts_with("Background agent bad (rev) finished: error"),
            "{notices:?}"
        );
        assert!(notices[0].contains("exited 3"), "{notices:?}");
        assert_result_logged(&f, "Syntax at line");
    }

    fn test_logs() -> Vec<String> {
        TEST_LOG
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn assert_result_logged(f: &Fixture, diagnostic: &str) {
        let path = std::fs::read_to_string(f.dir.join("result-path")).unwrap();
        let expected = format!("[agents] child result {path} unreadable: {diagnostic}");
        assert!(path.ends_with("/result.json"));
        let logs = test_logs();
        assert!(logs.iter().any(|line| line.starts_with(&expected)));
    }

    #[test]
    fn unreadable_result_logs_path_and_error_kind() {
        let f = Fixture::new(
            "unreadable-result",
            r#"
            while [ $# -gt 0 ]; do [ "$1" = --result ] && R="$2"; shift; done
            printf '%s' "$R" > "$(dirname "$0")/result-path"
            mkdir "$R""#,
        );
        let outcome = f.ctx().run_blocking("unreadable-result", CALL);
        let error = outcome.expect_err("unreadable result.json is a tool error");
        assert!(error.credit_stop().is_none());
        assert!(
            error.to_string().contains("cannot read result.json at"),
            "{error}"
        );
        assert_result_logged(&f, "IsADirectory");
    }

    #[test]
    fn background_logs_applied_and_dropped_credit_stops() {
        let bg = Background::default();
        let stop = || {
            ToolError::child_credit_status_unknown()
                .credit_stop()
                .unwrap()
        };
        bg.finish("log-first".into(), Err(stop()));
        bg.finish("log-second".into(), Err(stop()));
        assert!(bg.take_credit_stop().is_some());
        let logs = test_logs();
        for diagnostic in [
            "background agent log-first hit a credit stop",
            "credit stop from background agent log-first applied",
            "background agent log-second credit stop dropped: child_credit_status_unknown",
        ] {
            assert!(
                logs.iter().any(|line| line.contains(diagnostic)),
                "missing {diagnostic}"
            );
        }
    }

    #[test]
    fn dispatch_all_panic_is_a_credit_status_unknown_stop() {
        let f = Fixture::new("dispatch-panic", &writes("x"));
        let mut ctx = f.ctx();
        ctx.on_note = Some(Arc::new(|_| panic!("fixture audit sink panicked")));
        let results = Arc::new(ctx).dispatch_all(&[call_for("dispatch-panic", "")]);
        let stop = results[0].as_ref().unwrap_err().credit_stop().unwrap();
        assert_eq!(stop.kind(), "child_credit_status_unknown");
        let logs = test_logs();
        assert!(logs
            .iter()
            .any(|line| line == "[agents] subagent dispatch-panic worker panicked"));
    }

    #[test]
    fn background_unknown_type_is_refused_before_anything_starts() {
        let f = Fixture::new("bgunknown", &writes("x"));
        let ctx = ctx_arc(&f);
        let error = ctx
            .dispatch(
                "bg3",
                r#"{"subagent_type":"nope","description":"d","prompt":"p","run_in_background":true}"#,
            )
            .expect_err("refused")
            .to_string();
        assert!(error.contains("unknown subagent_type"), "{error}");
        assert!(!ctx.background.outstanding());
        assert!(!f.dir.join("argv").exists());
    }

    #[test]
    fn a_background_thread_that_panics_is_reported_not_waited_on_forever() {
        let f = Fixture::new("bgpanic", &writes("x"));
        let mut ctx = f.ctx();
        // A panic anywhere in the run (here: the audit sink) must not leave `running` up.
        ctx.on_note = Some(Arc::new(|_| panic!("sink exploded")));
        let ctx = Arc::new(ctx);
        ctx.dispatch("bg9", &call_for("bg9", r#","run_in_background":true"#).2)
            .expect("started");
        assert!(
            ctx.background.wait(Duration::from_secs(10)),
            "a panicked background agent was never reported; the turn would wait forever"
        );
        let mut parent = f.ctx();
        parent.background = ctx.background.clone();
        assert_parent_outcome(parent, "bgpanic", 0, Some("child_credit_status_unknown"));
    }

    #[test]
    fn background_wait_does_not_hang_when_nothing_is_running() {
        let bg = Background::default();
        let started = Instant::now();
        assert!(!bg.wait(Duration::from_secs(5)));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_failed_spawn_still_closes_the_audit_pair() {
        let f = Fixture::new("nospawn", "exit 0");
        let seen: Arc<Mutex<Vec<SubagentNote>>> = Arc::default();
        let mut ctx = f.ctx();
        ctx.chela_bin = f.dir.join("does-not-exist");
        let sink = Arc::clone(&seen);
        ctx.on_note = Some(Arc::new(move |n| sink.lock().expect("lock").push(n)));
        let error = ctx
            .run_blocking("toolu_8", CALL)
            .expect_err("no spawn")
            .to_string();
        assert!(error.contains("cannot start"), "{error}");
        let notes = seen.lock().expect("lock");
        assert_eq!(notes.len(), 2, "every start has an end: {notes:?}");
        assert!(
            matches!(&notes[1], SubagentNote::End { call_id, status: "error", .. }
            if call_id == "toolu_8")
        );
    }

    #[test]
    fn lifecycle_notes_carry_status_and_call_id() {
        let f = Fixture::new("notes", "exit 3");
        let seen: Arc<Mutex<Vec<SubagentNote>>> = Arc::default();
        let mut ctx = f.ctx();
        let sink = Arc::clone(&seen);
        ctx.on_note = Some(Arc::new(move |n| sink.lock().expect("lock").push(n)));
        let _ = ctx.run_blocking("toolu_7", CALL);
        let notes = seen.lock().expect("lock");
        assert!(
            matches!(&notes[0], SubagentNote::Start { call_id, subagent_type, .. }
            if call_id == "toolu_7" && subagent_type == "rev")
        );
        assert!(
            matches!(&notes[1], SubagentNote::End { call_id, status: "error", .. }
            if call_id == "toolu_7")
        );
    }

    /// chela#869/#880 R1: a child whose result counts unpriced or usage-missing calls ends
    /// with no `cost_usd` — its partial figure is never reported as exact.
    #[test]
    fn partial_child_cost_is_not_reported_as_exact() {
        let end_cost = |cost: &str| {
            let script = writes("x").replace(r#"{"usd":0.5}"#, cost);
            let f = Fixture::new("cost", &script);
            let seen: Arc<Mutex<Vec<SubagentNote>>> = Arc::default();
            let mut ctx = f.ctx();
            let sink = Arc::clone(&seen);
            ctx.on_note = Some(Arc::new(move |n| sink.lock().expect("lock").push(n)));
            ctx.run_blocking("toolu_c", CALL).expect("ok");
            let notes = seen.lock().expect("lock");
            match notes.last() {
                Some(SubagentNote::End { cost_usd, .. }) => *cost_usd,
                other => panic!("no end note: {other:?}"),
            }
        };
        assert_eq!(end_cost(r#"{"usd":0.5}"#), Some(0.5), "exact");
        assert_eq!(end_cost(r#"{"usd":0.5,"unpriced_calls":1}"#), None);
        assert_eq!(end_cost(r#"{"usd":0.5,"usage_missing_calls":2}"#), None);
        assert_eq!(end_cost(r#"{"usd":null,"unpriced_calls":3}"#), None);
    }

    fn stderr_log(tag: &str, content: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("chela-897-r6-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("tempdir");
        let path = dir.join("stderr.log");
        std::fs::write(&path, content).expect("write stderr log");
        path
    }

    const SAVE_LINE: &str =
        "[chela] WARNING: subagent full-text not saved to /tmp/x/full.txt: Is a directory (os error 21)";

    /// T1 (chela#897 R6): save failed, parent read fine — the warning carries the
    /// child's save line with the OS error text, without the child's prefix.
    #[test]
    fn fallback_warning_names_the_child_save_line_when_the_parent_read_is_fine() {
        let path = stderr_log("t1", &format!("noise before\n{SAVE_LINE}\nnoise after\n"));
        let w = fallback_warning(None, &path);
        assert!(w.contains("full-text not saved to"), "{w}");
        assert!(w.contains("os error 21"), "{w}");
        assert!(!w.contains("[chela] WARNING:"), "{w}");
        assert!(!w.contains("(read failed:"), "{w}");
        let dir = path.parent().expect("parent");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// T3 (chela#897 R6): no matching save line and no read error — the cause-free
    /// warning is replaced by the literal `no cause recorded`.
    #[test]
    fn fallback_warning_says_no_cause_recorded_without_a_save_line() {
        let path = stderr_log("t3", "an unrelated child line\nanother one\n");
        let w = fallback_warning(None, &path);
        assert!(w.contains("(no cause recorded)"), "{w}");
        let dir = path.parent().expect("parent");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// T4 (chela#897 R6): the matching line comes early in a log larger than
    /// STDERR_TAIL — a plain `tail_of` would miss it; the helper must not.
    #[test]
    fn save_failure_line_is_found_even_when_a_tail_would_miss_it() {
        let filler = "x".repeat(4096);
        let path = stderr_log(
            "t4",
            &format!("subagent full-text not saved to /tmp/early: boom\n{filler}\n"),
        );
        let line = save_failure_line(&path)
            .expect("log readable")
            .expect("save line present");
        assert!(line.contains("/tmp/early"), "{line}");
        let dir = path.parent().expect("parent");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Priority (chela#897 R6): with both a read error and a save line, arm (a) wins.
    #[test]
    fn a_read_error_wins_over_the_child_save_line() {
        let path = stderr_log("prio", &format!("{SAVE_LINE}\n"));
        let e = std::io::Error::from_raw_os_error(21);
        let w = fallback_warning(Some(&e), &path);
        assert!(w.contains("(read failed:"), "{w}");
        assert!(!w.contains("full-text not saved to"), "{w}");
        let dir = path.parent().expect("parent");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The stderr log itself is unreadable — the cause is named, never a silent empty.
    #[test]
    fn fallback_warning_names_an_unreadable_stderr_log() {
        let path = std::env::temp_dir()
            .join(format!("chela-897-r6-missing-{}", std::process::id()))
            .join("no-such-dir")
            .join("stderr.log");
        let w = fallback_warning(None, &path);
        assert!(
            w.contains("(no cause recorded; stderr log unreadable:"),
            "{w}"
        );
    }

    /// Design 1's cap: a save line longer than 512 bytes is cut on a char boundary.
    #[test]
    fn save_failure_line_is_capped_at_512_bytes_on_a_char_boundary() {
        let long = format!(
            "subagent full-text not saved to /p: {}\u{2026}",
            "\u{e9}".repeat(600)
        );
        let path = stderr_log("cap", &long);
        let line = save_failure_line(&path)
            .expect("log readable")
            .expect("save line present");
        assert!(line.len() <= 512, "{}", line.len());
        assert!(line.is_char_boundary(line.len()));
        let dir = path.parent().expect("parent");
        let _ = std::fs::remove_dir_all(dir);
    }
}
