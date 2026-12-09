//! chela#999 PR-5: unattended mode. `--unattended` plus no human line for `--idle-min`
//! minutes turns each action that needs approval into a stored proposal
//! ([`chela_policy::ProposePolicy`]); `/proposals` lists, shows, approves or rejects them.
//!
//! Invariant (approve, A2): a proposal executes at most once, and only the exact stored
//! input the operator was shown in full. After approve the row is terminal, or the operator
//! is told on screen and in the log that it is stuck, with the command that closes it.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use chela_context::store::{ProposalBook, ProposalRow};
use chela_context::SessionStore;
use chela_kernel::ApprovedOutcome;
use chela_policy::{ApprovalPass, Attendance, PolicyEngine, ProposalSink, ProposePolicy};
use chela_transport::text::sanitize_one_line;

/// The longest outcome kept in the row and printed.
const OUTCOME_MAX_CHARS: usize = 4000;
/// The longest input `/proposals list` prints; longer ones need `/proposals show`.
const LIST_INPUT_CHARS: usize = 200;

/// `--idle-min`: whole minutes, 1 to 1440 (one day).
pub(crate) fn parse_idle_min(text: &str) -> Result<u32, String> {
    text.parse::<u32>()
        .ok()
        .filter(|n| (1..=1440).contains(n))
        .ok_or_else(|| "--idle-min must be a whole number of minutes from 1 to 1440".to_string())
}

/// The time of the last human line. Wakes, timers and background completions never touch it.
pub(crate) struct IdleClock {
    last: Mutex<Instant>,
    idle: Option<Duration>,
}

impl IdleClock {
    fn new(idle: Option<Duration>) -> Self {
        Self {
            last: Mutex::new(Instant::now()),
            idle,
        }
    }

    fn touch(&self) {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }
}

impl Attendance for IdleClock {
    fn unattended(&self) -> bool {
        let last = *self.last.lock().unwrap_or_else(PoisonError::into_inner);
        self.idle.is_none_or(|idle| last.elapsed() >= idle)
    }
}

/// Writes proposals to the session store once it is attached; before that (or with
/// persistence off) every record fails, so the action is denied, never run.
#[derive(Default)]
pub(crate) struct StoreSink {
    book: Mutex<Option<ProposalBook>>,
}

impl StoreSink {
    fn with<T>(&self, f: impl FnOnce(&ProposalBook) -> Result<T, String>) -> Result<T, String> {
        let book = self.book.lock().unwrap_or_else(PoisonError::into_inner);
        book.as_ref()
            .map_or_else(|| Err("the session store is not available".to_string()), f)
    }
}

impl ProposalSink for StoreSink {
    /// The model reads a fixed reason; the store error goes to the operator log.
    fn record(&self, tool: &str, input: &str, rule_id: &str, reason: &str) -> Result<i64, String> {
        self.with(|b| {
            b.insert(tool, input, reason, rule_id)
                .map_err(|e| e.to_string())
        })
        .map_err(|e| {
            elog!("[proactive] proposal not stored: {e}");
            "see the operator log".to_string()
        })
    }
}

/// The unattended switch of one session: its idle clock, its proposal store, the one-shot
/// approval of `/proposals approve`, and the inputs shown in full (`/proposals show`).
#[derive(Clone)]
pub(crate) struct Unattended {
    clock: Arc<IdleClock>,
    sink: Arc<StoreSink>,
    pass: Arc<ApprovalPass>,
    replay: chela_tools::subagent::SpawnReplay,
    shown: Arc<Mutex<HashMap<i64, u64>>>,
}

impl Unattended {
    /// `--unattended --idle-min <minutes>`.
    pub(crate) fn after_idle(minutes: u32) -> Self {
        Self::with_idle(Some(Duration::from_secs(u64::from(minutes) * 60)))
    }

    /// A scheduled run (PR-8/PR-9): unattended from the first call. No CLI caller yet.
    #[allow(dead_code)]
    pub(crate) fn always_unattended() -> Self {
        Self::with_idle(None)
    }

    fn with_idle(idle: Option<Duration>) -> Self {
        Self {
            clock: Arc::new(IdleClock::new(idle)),
            sink: Arc::new(StoreSink::default()),
            pass: Arc::new(ApprovalPass::default()),
            replay: Default::default(),
            shown: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Route stored agent calls through the ID-aware executor; other tools keep their replay path.
    pub(crate) fn replay<
        C: chela_kernel::ApiClient,
        T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
    >(
        runtime: &mut chela_kernel::ConversationRuntime<C, T>,
        id: i64,
        tool: &str,
        input: &str,
    ) -> ApprovedOutcome {
        if tool == chela_tools::agent_defs::AGENT_TOOL {
            // Background completions wake the model and enter its history. Refuse
            // rather than changing the input the operator reviewed and approved.
            if serde_json::from_str::<serde_json::Value>(input).is_ok_and(|value| {
                value
                    .get("run_in_background")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
            }) {
                return ApprovedOutcome::Refused {
                    policy_id: "proposal.background".into(),
                    reason: "Approved agent proposals cannot run in the background".into(),
                };
            }
            runtime.run_approved_call(&format!("proposal-{id}"), tool, input)
        } else {
            runtime.run_approved_tool(tool, input)
        }
    }

    pub(crate) fn mark_attended(&self) {
        self.clock.touch();
    }

    pub(crate) fn proposal_sink(&self) -> Arc<dyn ProposalSink> {
        self.sink.clone()
    }

    #[cfg(test)]
    #[cfg(unix)]
    pub(crate) fn expire_attendance(&self) {
        *self.clock.last.lock().unwrap() = Instant::now() - self.clock.idle.unwrap();
    }

    pub(crate) fn spawn_attendance(&self) -> chela_tools::subagent::SpawnAttendance {
        chela_tools::subagent::SpawnAttendance {
            attendance: self.clock.clone(),
            replay: self.replay.clone(),
            sink: self.proposal_sink(),
        }
    }

    /// Wraps the complete chain, hooks included (a hook deny stores nothing).
    pub(crate) fn wrap(&self, inner: Box<dyn PolicyEngine>) -> Box<dyn PolicyEngine> {
        Box::new(ProposePolicy::new(
            inner,
            self.clock.clone(),
            self.proposal_sink(),
            self.pass.clone(),
        ))
    }

    /// Binds the proposals to the session store; without one every proposal is denied.
    pub(crate) fn attach(&self, store: Option<&SessionStore>) -> bool {
        match store.map(SessionStore::proposal_book) {
            Some(Ok(book)) => {
                *self.sink.book.lock().unwrap_or_else(PoisonError::into_inner) = Some(book);
                return true;
            }
            Some(Err(e)) => elog!("[proactive] proposals unavailable ({e}): approval-needing actions are denied while unattended"),
            None => elog!("[proactive] proposals are not stored (persistence is off): approval-needing actions are denied while unattended"),
        }
        false
    }

    /// A line arrived; only a human one (not a wake) resets the idle clock.
    pub(crate) fn on_line(&self, wake: bool) {
        if !wake {
            self.mark_attended();
        }
    }
}

/// The argument of a one-line `/proposals[ <arg>]`.
pub(crate) fn proposals_arg(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix("/proposals")?;
    (!trimmed.contains('\n') && (rest.is_empty() || rest.starts_with(' '))).then(|| rest.trim())
}

/// Runs `/proposals list|show <id>|approve <id>|reject <id>` and returns the text to print.
/// `run` executes an approved proposal; `redact` cleans text before it is shown or stored.
pub(crate) fn command(
    arg: &str,
    u: &Unattended,
    run: impl FnOnce(i64, &str, &str) -> ApprovedOutcome,
    redact: impl Fn(&str) -> String,
) -> String {
    let mut words = arg.split_whitespace();
    let verb = words.next().unwrap_or("list");
    let raw = words.next();
    let id = raw.map(|w| w.trim_start_matches('#').parse::<i64>());
    let result = match (verb, id, words.next()) {
        ("list", None, None) => u.sink.with(|b| list(b, &redact)),
        ("show", Some(Ok(id)), None) => show(u, id, &redact),
        ("approve", Some(Ok(id)), None) => approve(u, id, run, &redact),
        ("reject", Some(Ok(id)), None) => u.sink.with(|b| reject(b, id)),
        ("show" | "approve" | "reject", Some(Err(_)), None) => Err(format!(
            "invalid proposal id '{}'",
            display(raw.unwrap_or_default())
        )),
        _ => Err("usage: /proposals [list] | show <id> | approve <id> | reject <id>".to_string()),
    };
    result.unwrap_or_else(|e| format!("[proposals] {e}"))
}

fn list(book: &ProposalBook, redact: &impl Fn(&str) -> String) -> Result<String, String> {
    let rows = book.list().map_err(|e| e.to_string())?;
    if rows.is_empty() {
        return Ok("[proposals] none in this session".to_string());
    }
    let line = |r: &ProposalRow| {
        let input = redact(&r.input);
        let note = if input.chars().count() > LIST_INPUT_CHARS {
            format!(" (clipped: /proposals show {})", r.id)
        } else {
            String::new()
        };
        let input = display(&clip(&input, LIST_INPUT_CHARS));
        let tool = display(&r.tool);
        format!(
            "#{} {} {} {tool} {input}{note}",
            r.id, r.status, r.created_at
        )
    };
    Ok(rows.iter().map(line).collect::<Vec<_>>().join("\n"))
}

/// The full redacted input, one sanitised line per top-level field; marks it shown.
fn show(u: &Unattended, id: i64, redact: &impl Fn(&str) -> String) -> Result<String, String> {
    let row = u.sink.with(|b| get(b, id))?;
    let fields = match serde_json::from_str::<serde_json::Value>(&row.input) {
        Ok(serde_json::Value::Object(map)) => map
            .iter()
            .map(|(k, v)| format!("  {}: {}", display(k), display(&redact(&v.to_string()))))
            .collect(),
        _ => vec![format!("  {}", display(&redact(&row.input)))],
    };
    u.shown
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(id, input_hash(&row.input));
    let head = format!("#{id} {} {}", row.status, display(&row.tool));
    Ok(std::iter::once(head)
        .chain(fields)
        .collect::<Vec<_>>()
        .join("\n"))
}

/// B12e + A2: only a row shown in full is claimed (`open→approved`); the lock is released
/// while the tool runs under a one-shot pass for exactly this call; the end state is then
/// written, and a failed write is reported with the command that closes the row.
fn approve(
    u: &Unattended,
    id: i64,
    run: impl FnOnce(i64, &str, &str) -> ApprovedOutcome,
    redact: &impl Fn(&str) -> String,
) -> Result<String, String> {
    let row = u.sink.with(|b| get(b, id))?;
    if row.status != "open" {
        return Err(format!("proposal #{id} is {}", row.status));
    }
    let shown = u
        .shown
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&id)
        .copied();
    if shown != Some(input_hash(&row.input)) {
        return Err(format!(
            "proposal #{id}: run /proposals show {id} first (approve runs only an input shown in full)"
        ));
    }
    let row = u.sink.with(|b| claim(b, id, &row.input))?;
    let outcome = {
        struct Clear<'a>(&'a Unattended);
        impl Drop for Clear<'_> {
            fn drop(&mut self) {
                self.0.pass.clear();
                self.0.replay.clear();
            }
        }
        u.pass.grant(id, &row.tool, &row.input);
        let _clear = Clear(u);
        if row.tool == chela_tools::agent_defs::AGENT_TOOL {
            u.replay.grant(format!("proposal-{id}"), &row.input);
        }
        match run(id, &row.tool, &row.input) {
            ApprovedOutcome::Ran { ok: true, output }
                if row.tool == chela_tools::agent_defs::AGENT_TOOL
                    && output
                        .strip_prefix("proposed, not executed (proposal #")
                        .and_then(|tail| tail.strip_suffix(')'))
                        .is_some_and(|id| id.parse::<i64>().is_ok()) =>
            {
                ApprovedOutcome::Refused {
                    policy_id: "spawn_gate".into(),
                    reason: output,
                }
            }
            outcome => outcome,
        }
    };
    let (to, text) = match outcome {
        ApprovedOutcome::Refused { policy_id, reason } => (
            "refused",
            display(&redact(&format!("{policy_id}: {reason}"))),
        ),
        ApprovedOutcome::Ran { ok, output } => (
            if ok { "executed" } else { "failed" },
            clip(&redact(&output), OUTCOME_MAX_CHARS)
                .lines()
                .map(display)
                .collect::<Vec<_>>()
                .join("\n"),
        ),
    };
    let saved = u.sink.with(|b| {
        b.transition(id, "approved", to, Some(&text))
            .map_err(|e| e.to_string())
    });
    if saved == Ok(true) {
        return Ok(format!("[proposals] #{id} {to}\n{text}"));
    }
    let why = saved
        .err()
        .unwrap_or_else(|| "its status had changed".to_string());
    elog!("[proposals] #{id} {to}, but its status was not saved: {why}");
    Ok(format!(
        "[proposals] #{id} {to}, but its status was not saved ({why}); close it with /proposals reject {id}\n{text}"
    ))
}

/// `open→rejected`, or closes a row stuck in `approved` as `failed`.
fn reject(book: &ProposalBook, id: i64) -> Result<String, String> {
    let move_to = |from, to, note| {
        book.transition(id, from, to, note)
            .map_err(|e| e.to_string())
    };
    if move_to("open", "rejected", None)? {
        return Ok(format!("[proposals] #{id} rejected"));
    }
    if move_to(
        "approved",
        "failed",
        Some("closed by the operator; its result was not saved"),
    )? {
        return Ok(format!(
            "[proposals] #{id} closed as failed (its result was not saved)"
        ));
    }
    Err(format!("proposal #{id} is {}", get(book, id)?.status))
}

fn get(book: &ProposalBook, id: i64) -> Result<ProposalRow, String> {
    book.get(id)
        .map_err(|e| format!("proposal #{id} could not be read: {e}"))?
        .ok_or_else(|| format!("no proposal #{id} in this session"))
}

/// Moves `id` from `open` to `approved` only while it still holds `input`.
fn claim(book: &ProposalBook, id: i64, input: &str) -> Result<ProposalRow, String> {
    let row = get(book, id)?;
    if row.input != input {
        return Err(format!("proposal #{id} changed since it was shown"));
    }
    if book
        .transition(id, "open", "approved", None)
        .map_err(|e| e.to_string())?
    {
        return Ok(row);
    }
    Err(format!("proposal #{id} is {}", get(book, id)?.status))
}

fn input_hash(input: &str) -> u64 {
    let mut h = DefaultHasher::new();
    input.hash(&mut h);
    h.finish()
}

/// One terminal-safe line: control characters folded, Unicode format characters (bidi
/// overrides, zero-width, tag characters) dropped.
fn display(text: &str) -> String {
    sanitize_one_line(text)
        .chars()
        .filter(|&c| !is_format(c))
        .collect()
}

fn is_format(c: char) -> bool {
    matches!(c as u32,
        0xAD | 0x600..=0x605 | 0x61C | 0x6DD | 0x70F | 0x180E | 0x200B..=0x200F
        | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB
        | 0xE0001 | 0xE0020..=0xE007F)
}

fn clip(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_policy::{PolicyChain, TierPolicy, ToolTier};
    use std::cell::RefCell;

    #[test]
    fn t35_approve_replay_runs() {
        approved_agent_replay(ToolTier::RequireApproval, true, false);
    }

    #[test]
    fn t35_approve_replay_denied() {
        approved_agent_replay(ToolTier::Forbidden, false, false);
    }

    #[test]
    fn agent_replay_that_re_proposes_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_at(&dir.path().join("s.db"), "/tmp/reproposed-agent");
        let u = attached(&store);
        let id = u
            .proposal_sink()
            .record(
                "agent",
                r#"{"subagent_type":"fork","description":"d","prompt":"p"}"#,
                "test",
                "stored directly",
            )
            .unwrap();
        command(&format!("show {id}"), &u, never, redact);
        let out = command(
            &format!("approve {id}"),
            &u,
            ran("proposed, not executed (proposal #9)"),
            redact,
        );
        assert!(
            out.contains("refused") && out.contains("spawn_gate"),
            "{out}"
        );
        let original = row(&store, id);
        assert_eq!(original.status, "refused");
        assert_eq!(
            original.outcome.as_deref(),
            Some("spawn_gate: proposed, not executed (proposal #9)")
        );
    }

    #[test]
    fn t35_approve_replay_refuses_background() {
        approved_agent_replay(ToolTier::RequireApproval, false, true);
    }

    fn approved_agent_replay(tier: ToolTier, allow: bool, background: bool) {
        use chela_kernel::{
            ApiClient, ApiRequest, ConversationRuntime, RuntimeError, SkillExecution,
            SkillPreparer, StreamOutcome, ToolError, ToolExecutor, TurnObserver,
        };
        struct NoApi;
        impl ApiClient for NoApi {
            fn stream(&mut self, _: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
                panic!("approval must not call the model")
            }
        }
        type Trace = std::rc::Rc<RefCell<Vec<String>>>;
        struct ReplayProbe(Trace);
        impl ToolExecutor for ReplayProbe {
            fn execute(&mut self, _: &str, _: &str) -> Result<String, ToolError> {
                panic!("agent requires execute_call")
            }
            fn execute_call(
                &mut self,
                id: &str,
                tool: &str,
                input: &str,
            ) -> Result<String, ToolError> {
                self.0
                    .borrow_mut()
                    .push(format!("execute_call:{id}:{tool}:{input}"));
                Ok("approved output".into())
            }
        }
        impl SkillPreparer for ReplayProbe {
            fn prepare_skill(&self, _: &str) -> Result<SkillExecution, ToolError> {
                panic!("approval must not prepare a skill")
            }
        }
        impl TurnObserver for ReplayProbe {
            fn on_policy_evaluated(
                &mut self,
                tool: &str,
                verdict: &str,
                _: &str,
                _: Option<&str>,
                _: Option<&str>,
            ) {
                self.0
                    .borrow_mut()
                    .push(format!("policy_evaluated:{tool}:{verdict}"));
            }
            fn on_policy_block(&mut self, _: &str, _: &str) {
                self.0.borrow_mut().push("policy_block".into());
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = store_at(&dir.path().join("s.db"), "/tmp/approved-agent");
        let u = attached(&store);
        *u.clock.last.lock().unwrap() = Instant::now() - Duration::from_secs(3601);
        assert!(u.clock.unattended());
        let input = if background {
            r#"{"subagent_type":"review","description":"review docs","prompt":"read docs","run_in_background":true}"#
        } else {
            r#"{"subagent_type":"review","description":"review docs","prompt":"read docs"}"#
        };
        let id = u
            .proposal_sink()
            .record("agent", input, "test", "stored directly")
            .unwrap();
        let policy = u.wrap(Box::new(TierPolicy::new(
            [("agent".into(), tier)].into(),
            ToolTier::AutoAllow,
        )));
        let trace = Trace::default();
        let mut runtime = ConversationRuntime::new(
            chela_context::Session::new(),
            NoApi,
            ReplayProbe(trace.clone()),
            policy,
            vec![],
        )
        .with_observer(Box::new(ReplayProbe(trace.clone())));
        command(
            proposals_arg(&format!("/proposals show {id}")).unwrap(),
            &u,
            never,
            redact,
        );
        // The REPL touches the clock for every line before dispatching a command.
        u.on_line(false);
        let result = command(
            proposals_arg(&format!("/proposals approve {id}")).unwrap(),
            &u,
            |id, tool, input| {
                assert!(!u.clock.unattended());
                Unattended::replay(&mut runtime, id, tool, input)
            },
            redact,
        );
        assert!(runtime.session().messages.is_empty());
        let trace = trace.borrow();
        if allow {
            assert_eq!(
                &trace[..],
                [
                    "policy_evaluated:agent:allow".to_string(),
                    format!("execute_call:proposal-{id}:agent:{input}")
                ]
            );
            assert_eq!(row(&store, id).status, "executed");
            assert!(result.contains("approved output"));
        } else if background {
            assert!(trace.is_empty(), "background replay must not dispatch");
            assert_eq!(row(&store, id).status, "refused");
            assert!(result.contains("proposal.background"));
        } else {
            assert_eq!(trace.len(), 2);
            assert!(trace[0].starts_with("policy_evaluated:agent:deny"));
            assert_eq!(trace[1], "policy_block");
            assert_eq!(row(&store, id).status, "refused");
        }
    }

    fn db(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("chela-proposals-{name}-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("s.db")
    }

    fn store_at(path: &std::path::Path, cwd: &str) -> SessionStore {
        SessionStore::open_or_create(path, "m", cwd).unwrap()
    }

    fn attached(store: &SessionStore) -> Unattended {
        let u = Unattended::after_idle(60);
        assert!(u.attach(Some(store)));
        u
    }

    fn redact(t: &str) -> String {
        t.replace("hunter2", "[REDACTED]")
    }

    fn row(store: &SessionStore, id: i64) -> ProposalRow {
        store.proposal_book().unwrap().get(id).unwrap().unwrap()
    }

    fn never(_: i64, _: &str, _: &str) -> ApprovedOutcome {
        panic!("must not run")
    }

    fn ran(output: &str) -> impl FnOnce(i64, &str, &str) -> ApprovedOutcome + '_ {
        move |_: i64, _: &str, _: &str| ApprovedOutcome::Ran {
            ok: true,
            output: output.to_string(),
        }
    }

    /// T12e: approve runs the stored input exactly once and records executed / failed /
    /// refused; a second approve runs nothing.
    #[test]
    fn approve_runs_once_and_records_the_end_state() {
        let s = store_at(&db("approve"), "/tmp/prop-approve");
        let u = attached(&s);
        let input = r#"{"command":"echo hunter2"}"#;
        let id = u.sink.record("bash", input, "tier.bash", "asks").unwrap();
        assert!(command(&format!("show {id}"), &u, never, redact).contains("[REDACTED]"));
        let calls = RefCell::new(Vec::new());
        let run = |_: i64, tool: &str, input: &str| {
            calls
                .borrow_mut()
                .push((tool.to_string(), input.to_string()));
            ApprovedOutcome::Ran {
                ok: true,
                output: "hunter2\x1b[31m done\u{202e}".into(),
            }
        };
        let out = command(&format!("approve {id}"), &u, run, redact);
        assert!(
            out.starts_with(&format!("[proposals] #{id} executed")),
            "{out}"
        );
        assert!(!out.contains("hunter2") && !out.contains('\x1b') && !out.contains('\u{202e}'));
        assert_eq!(calls.borrow().clone(), vec![("bash".into(), input.into())]);
        let r = row(&s, id);
        assert_eq!(r.status, "executed");
        assert!(r.outcome.is_some_and(|o| o.contains("[REDACTED]")));
        let again = command(&format!("approve #{id}"), &u, never, redact);
        assert_eq!(again, format!("[proposals] proposal #{id} is executed"));

        let id = u.sink.record("bash", "{}", "r", "x").unwrap();
        command(&format!("show {id}"), &u, never, redact);
        let fail = |_: i64, _: &str, _: &str| ApprovedOutcome::Ran {
            ok: false,
            output: "exit 1".into(),
        };
        assert!(command(&format!("approve {id}"), &u, fail, redact).contains("failed"));
        assert_eq!(row(&s, id).status, "failed");
        let id = u.sink.record("bash", "{}", "r", "x").unwrap();
        command(&format!("show {id}"), &u, never, redact);
        let refuse = |_: i64, _: &str, _: &str| ApprovedOutcome::Refused {
            policy_id: "git-safety".into(),
            reason: "push hunter2 to main".into(),
        };
        let out = command(&format!("approve {id}"), &u, refuse, redact);
        assert!(
            out.contains("refused") && out.contains("git-safety: push [REDACTED]"),
            "{out}"
        );
        assert_eq!(row(&s, id).status, "refused");
    }

    /// A2: approve before `show` is refused; the shown mark is bound to the input, so a
    /// row whose input changed after it was shown is refused too.
    #[test]
    fn approve_needs_the_exact_input_shown() {
        let path = db("shown");
        let s = store_at(&path, "/tmp/prop-shown");
        let u = attached(&s);
        let id = u
            .sink
            .record("bash", r#"{"command":"ls"}"#, "r", "x")
            .unwrap();
        let out = command(&format!("approve {id}"), &u, never, redact);
        assert!(
            out.contains(&format!("run /proposals show {id} first")),
            "{out}"
        );
        assert_eq!(row(&s, id).status, "open");
        command(&format!("show {id}"), &u, never, redact);
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(
                "UPDATE proposals SET input='{\"command\":\"rm -rf /\"}' WHERE id=?1",
                [id],
            )
            .unwrap();
        let out = command(&format!("approve {id}"), &u, never, redact);
        assert!(out.contains("show"), "{out}");
        let shown = command(&format!("show {id}"), &u, never, redact);
        assert!(shown.contains("command: \"rm -rf /\""), "{shown}");
        assert!(command(&format!("approve {id}"), &u, ran("ok"), redact).contains("executed"));
    }

    /// A2: a failed final write still prints the output and names the command that closes
    /// the row; `reject` then closes the stuck `approved` row as `failed`.
    #[test]
    fn a_failed_final_write_leaves_a_closable_row() {
        let path = db("fault");
        let s = store_at(&path, "/tmp/prop-fault");
        let u = attached(&s);
        let id = u.sink.record("bash", "{}", "r", "x").unwrap();
        command(&format!("show {id}"), &u, never, redact);
        let fault = |_: i64, _: &str, _: &str| {
            rusqlite::Connection::open(&path)
                .unwrap()
                .execute_batch(
                    "CREATE TRIGGER fault BEFORE UPDATE ON proposals WHEN NEW.status='executed'
                     BEGIN SELECT RAISE(ABORT, 'injected fault'); END;",
                )
                .unwrap();
            ApprovedOutcome::Ran {
                ok: true,
                output: "the output".into(),
            }
        };
        let out = command(&format!("approve {id}"), &u, fault, redact);
        assert!(out.contains("injected fault"), "{out}");
        assert!(
            out.contains(&format!("close it with /proposals reject {id}")),
            "{out}"
        );
        assert!(out.ends_with("the output"), "{out}");
        assert_eq!(row(&s, id).status, "approved");
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("DROP TRIGGER fault")
            .unwrap();
        let closed = command(&format!("reject {id}"), &u, never, redact);
        assert!(closed.contains("closed as failed"), "{closed}");
        assert_eq!(row(&s, id).status, "failed");
    }

    /// Invariant + A2, integration: a wake turn proposes through the real wrapper and
    /// store; approve goes through the same wrapper under its one-shot pass and runs once,
    /// while a wake turn calling meanwhile with the same input still only proposes.
    #[test]
    fn approve_through_the_wrapper_while_a_wake_turn_runs() {
        let s = store_at(&db("wrap"), "/tmp/prop-wrap");
        let u = Unattended::always_unattended();
        assert!(u.attach(Some(&s)));
        let tiers = [("bash".to_string(), ToolTier::RequireApproval)];
        let policy = u.wrap(Box::new(
            PolicyChain::new().push(TierPolicy::new(tiers.into(), ToolTier::AutoAllow)),
        ));
        let input = serde_json::json!({"command": "ls"});
        assert!(matches!(
            policy.check("bash", &input, None),
            chela_policy::PolicyDecision::Deny { .. }
        ));
        command("show 1", &u, never, redact);
        let runs = RefCell::new(0);
        let run = |_: i64, tool: &str, stored: &str| {
            let wake = policy.check("bash", &input, None);
            assert!(format!("{wake:?}").contains("proposal #2"), "{wake:?}");
            let approval =
                chela_kernel::evaluate_with_approval(policy.as_ref(), tool, stored, None);
            assert!(
                matches!(approval, chela_policy::Approval::Ask { .. }),
                "{approval:?}"
            );
            *runs.borrow_mut() += 1;
            ApprovedOutcome::Ran {
                ok: true,
                output: "ok".into(),
            }
        };
        assert!(command("approve 1", &u, run, redact).contains("executed"));
        assert_eq!(*runs.borrow(), 1);
        let rows = s.proposal_book().unwrap().list().unwrap();
        let states: Vec<_> = rows.iter().map(|r| (r.id, r.status.as_str())).collect();
        assert_eq!(states, vec![(1, "executed"), (2, "open")]);
        let after =
            chela_kernel::evaluate_with_approval(policy.as_ref(), "bash", &input.to_string(), None);
        assert!(
            format!("{after:?}").contains("proposal #3"),
            "the pass is one-shot: {after:?}"
        );
    }

    /// T12f: reject is a CAS too; unknown ids, bad ids and another session's ids change nothing.
    #[test]
    fn reject_and_unknown_ids() {
        let path = db("reject");
        let s = store_at(&path, "/tmp/prop-reject");
        let u = attached(&s);
        let id = u.sink.record("bash", "{}", "r", "x").unwrap();
        assert_eq!(
            command(&format!("reject {id}"), &u, never, redact),
            format!("[proposals] #{id} rejected")
        );
        assert_eq!(
            command(&format!("reject {id}"), &u, never, redact),
            format!("[proposals] proposal #{id} is rejected")
        );
        assert_eq!(
            command(&format!("approve {id}"), &u, never, redact),
            format!("[proposals] proposal #{id} is rejected")
        );
        assert_eq!(
            command("approve 999", &u, never, redact),
            "[proposals] no proposal #999 in this session"
        );
        let other = store_at(&path, "/tmp/prop-other");
        let other_id = attached(&other)
            .sink
            .record("bash", "{}", "r", "x")
            .unwrap();
        let out = command(&format!("reject {other_id}"), &u, never, redact);
        assert_eq!(
            out,
            format!("[proposals] no proposal #{other_id} in this session")
        );
        assert_eq!(row(&other, other_id).status, "open");
        assert_eq!(
            command("approve x\u{1b}", &u, never, redact),
            "[proposals] invalid proposal id 'x'"
        );
        assert!(command("approve 1 2", &u, never, redact).contains("usage"));
        let listed = command("list", &u, never, redact);
        assert!(listed.starts_with(&format!("#{id} rejected ")), "{listed}");
        assert!(!listed.contains(&format!("#{other_id} ")), "{listed}");
    }

    /// `list` clips long inputs and says how to see them in full; format characters such
    /// as bidi overrides never reach the terminal.
    #[test]
    fn list_marks_clipped_rows_and_strips_format_characters() {
        let s = store_at(&db("list"), "/tmp/prop-list");
        let u = attached(&s);
        let long = format!("{{\"command\":\"echo {}\u{202e}\"}}", "a".repeat(300));
        let id = u.sink.record("bash", &long, "r", "x").unwrap();
        let short = u
            .sink
            .record("bash", "{\"command\":\"ls\u{2066}\"}", "r", "x")
            .unwrap();
        let listed = command("", &u, never, redact);
        assert!(
            listed.contains(&format!("(clipped: /proposals show {id})")),
            "{listed}"
        );
        assert!(!listed.contains(&format!("(clipped: /proposals show {short})")));
        assert!(!listed.contains('\u{202e}') && !listed.contains('\u{2066}'));
        let shown = command(&format!("show {id}"), &u, never, redact);
        assert!(
            shown.contains(&"a".repeat(300)) && !shown.contains('\u{202e}'),
            "{shown}"
        );
    }

    /// B12c and attach: no store → every record fails with a fixed model-facing reason;
    /// an attached store records.
    #[test]
    fn attach_arms_and_fail_closed_sink() {
        let u = Unattended::after_idle(1);
        assert!(!u.attach(None));
        assert_eq!(
            u.sink.record("bash", "{}", "r", "x"),
            Err("see the operator log".to_string())
        );
        assert_eq!(
            command("list", &u, never, redact),
            "[proposals] the session store is not available"
        );
        let s = store_at(&db("attach"), "/tmp/prop-attach");
        assert!(u.attach(Some(&s)));
        assert_eq!(u.sink.record("bash", "{}", "r", "x"), Ok(1));
    }

    /// Only a human line resets the idle clock; a wake never does.
    #[test]
    fn only_a_human_line_resets_the_idle_clock() {
        let u = Unattended::after_idle(1);
        let last = || *u.clock.last.lock().unwrap();
        let start = last();
        std::thread::sleep(Duration::from_millis(5));
        u.on_line(true);
        assert_eq!(last(), start, "a wake does not touch the clock");
        u.on_line(false);
        assert!(last() > start, "a human line does");
        assert!(!u.clock.unattended());
        assert!(Unattended::with_idle(Some(Duration::ZERO))
            .clock
            .unattended());
        assert!(Unattended::always_unattended().clock.unattended());
    }

    #[test]
    fn flag_and_command_parsing() {
        assert_eq!(parse_idle_min("1"), Ok(1));
        assert_eq!(parse_idle_min("1440"), Ok(1440));
        for bad in ["0", "1441", "x", " 5", ""] {
            assert!(parse_idle_min(bad).is_err(), "{bad}");
        }
        assert_eq!(proposals_arg("/proposals"), Some(""));
        assert_eq!(proposals_arg("/proposals approve 3"), Some("approve 3"));
        assert_eq!(proposals_arg("/proposalsx"), None);
    }
}
