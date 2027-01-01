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

pub(crate) const HARD_STOP_REFUSAL: &str =
    "a hard STOP is in force; remove its file, then `/proactive resume`";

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
            elog!("{}", record_failure_line(tool, rule_id, input, &e));
            "see the operator log".to_string()
        })
    }
}

/// chela#1109 M4: the operator-log line for a proposal that could not be stored; the hash is
/// the one `/proposals show` binds an approval to.
fn record_failure_line(tool: &str, rule: &str, input: &str, error: &str) -> String {
    format!(
        "[proactive] proposal not stored (tool={}, rule={}, input_hash={:016x}): {error}",
        render(tool),
        render(rule),
        input_hash(input)
    )
}

const PROPOSALS_PREFIX: &str = "[proposals] ";

/// chela#1109 M5: the line for a store error in operation `op` (logged and printed).
fn store_error_line(op: &str, error: &str) -> String {
    format!("{PROPOSALS_PREFIX}{op} failed: {error}")
}

/// Logs [`store_error_line`] and returns it without the `[proposals] ` prefix `command` adds.
fn store_err(op: &str, error: impl std::fmt::Display) -> String {
    let line = store_error_line(op, &error.to_string());
    elog!("{line}");
    line[PROPOSALS_PREFIX.len()..].to_string()
}

/// chela#1109 M6: one line per row stuck in `approved`, in id order; `None` without one.
fn stuck_notice(rows: &[ProposalRow]) -> Option<String> {
    let mut ids: Vec<i64> = rows
        .iter()
        .filter(|r| r.status == "approved")
        .map(|r| r.id)
        .collect();
    ids.sort_unstable();
    let lines: Vec<String> = ids
        .iter()
        .map(|id| {
            format!(
                "[proactive] proposal #{id} is stuck in approved (the tool may have run); close it with /proposals reject {id}"
            )
        })
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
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

    /// Runs an approved proposal, or refuses it while a hard STOP is in force: not every tool
    /// obeys a cancelled token. Stored agent calls go through the ID-aware executor.
    pub(crate) fn replay<
        C: chela_kernel::ApiClient,
        T: chela_kernel::ToolExecutor + chela_kernel::SkillPreparer,
    >(
        runtime: &mut chela_kernel::ConversationRuntime<C, T>,
        id: i64,
        tool: &str,
        input: &str,
        halt: Option<&crate::proactive::HaltControl>,
    ) -> ApprovedOutcome {
        if halt.is_some_and(crate::proactive::HaltControl::held) {
            return ApprovedOutcome::Refused {
                policy_id: "proactive.hard_stop".into(),
                reason: HARD_STOP_REFUSAL.into(),
            };
        }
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

    pub(crate) fn attendance(&self) -> Arc<dyn Attendance> {
        self.clock.clone()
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
                match book.list() {
                    Ok(rows) => {
                        if let Some(notice) = stuck_notice(&rows) {
                            elog!("{notice}");
                        }
                    }
                    Err(e) => elog!("{}", store_error_line("list", &e.to_string())),
                }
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
#[cfg(test)]
pub(crate) fn command(
    arg: &str,
    u: &Unattended,
    run: impl FnOnce(i64, &str, &str) -> ApprovedOutcome,
    redact: impl Fn(&str) -> String,
) -> String {
    command_reply(arg, u, run, redact).1
}

pub(crate) fn command_reply(
    arg: &str,
    u: &Unattended,
    run: impl FnOnce(i64, &str, &str) -> ApprovedOutcome,
    redact: impl Fn(&str) -> String,
) -> (&'static str, String) {
    let mut words = arg.split_whitespace();
    let verb = words.next().unwrap_or("list");
    let raw = words.next();
    let id = raw.map(|w| w.trim_start_matches('#').parse::<i64>());
    let result = match (verb, id, words.next()) {
        ("list", None, None) => u.sink.with(|b| list(b, &redact)).map(|text| ("ok", text)),
        ("show", Some(Ok(id)), None) => show(u, id, &redact).map(|text| ("ok", text)),
        ("approve", Some(Ok(id)), None) => approve(u, id, run, &redact),
        ("reject", Some(Ok(id)), None) => u.sink.with(|b| reject(b, id)).map(|text| ("ok", text)),
        ("show" | "approve" | "reject", Some(Err(_)), None) => Err(format!(
            "invalid proposal id '{}'",
            render(raw.unwrap_or_default())
        )),
        _ => Err("usage: /proposals [list] | show <id> | approve <id> | reject <id>".to_string()),
    };
    result.unwrap_or_else(|e| ("failed", format!("[proposals] {e}")))
}

fn list(book: &ProposalBook, redact: &impl Fn(&str) -> String) -> Result<String, String> {
    let rows = book.list().map_err(|e| store_err("list", e))?;
    if rows.is_empty() {
        return Ok("[proposals] none in this session".to_string());
    }
    let line = |r: &ProposalRow| {
        let input = redacted_text(&r.input, redact);
        let (shown, note) = match input.char_indices().nth(LIST_INPUT_CHARS) {
            Some((at, _)) => (
                format!("{}…", render(&input[..at])),
                format!(" (clipped: /proposals show {})", r.id),
            ),
            None => (render(&input), String::new()),
        };
        let stuck = if r.status == "approved" {
            format!(" (stuck? /proposals reject {})", r.id)
        } else {
            String::new()
        };
        format!(
            "#{} {} {} {} {shown}{note}{stuck}",
            r.id,
            r.status,
            r.created_at,
            render(&r.tool)
        )
    };
    Ok(rows.iter().map(line).collect::<Vec<_>>().join("\n"))
}

/// Compact JSON of `value` with every decoded string and key passed through `redact`, so a
/// secret holding a quote or backslash is matched as typed, not as its JSON-escaped form.
/// Members are written one by one, never collected into a map: two keys that redact alike
/// both stay visible.
fn redacted_json(value: &serde_json::Value, redact: &impl Fn(&str) -> String) -> String {
    use serde_json::Value;
    let string = |s: &str| serde_json::to_string(&redact(s)).unwrap_or_default();
    match value {
        Value::String(s) => string(s),
        Value::Array(items) => {
            let items: Vec<String> = items.iter().map(|v| redacted_json(v, redact)).collect();
            format!("[{}]", items.join(","))
        }
        Value::Object(map) => {
            let members: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{}:{}", string(k), redacted_json(v, redact)))
                .collect();
            format!("{{{}}}", members.join(","))
        }
        other => other.to_string(),
    }
}

/// `raw` JSON text with every string token redacted on its decoded value. A token the redactor
/// leaves alone keeps its stored bytes (escapes and all); whitespace and duplicates stay.
/// Accepted limitation: a token that does contain a secret is re-written from its decoded,
/// redacted form, so the spelling of its non-secret characters (escapes) is normalised; that
/// whole token is masked territory.
fn redacted_raw_json(raw: &str, redact: &impl Fn(&str) -> String) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.char_indices();
    while let Some((start, c)) = chars.next() {
        if c != '"' {
            out.push(c);
            continue;
        }
        let mut end = raw.len();
        let mut escaped = false;
        for (i, d) in chars.by_ref() {
            if escaped {
                escaped = false;
            } else if d == '\\' {
                escaped = true;
            } else if d == '"' {
                end = i + 1;
                break;
            }
        }
        let token = &raw[start..end];
        match serde_json::from_str::<String>(token) {
            Ok(decoded) => {
                let redacted = redact(&decoded);
                if redacted == decoded {
                    out.push_str(token);
                } else {
                    out.push_str(&serde_json::to_string(&redacted).unwrap_or_default());
                }
            }
            Err(_) => out.push_str(token),
        }
    }
    out
}

/// The redacted compact text of a stored input: JSON is redacted decoded; anything else as is.
fn redacted_text(input: &str, redact: &impl Fn(&str) -> String) -> String {
    match serde_json::from_str::<serde_json::Value>(input) {
        Ok(value) => redact(&redacted_json(&value, redact)),
        Err(_) => redact(input),
    }
}

/// One field value for the consent view and the char count of its redacted JSON text. A string
/// is shown quoted, with `"` and `\` escaped; any other type as its (escaped) JSON text.
fn render_value(value: &serde_json::Value, redact: &impl Fn(&str) -> String) -> (String, usize) {
    match value {
        serde_json::Value::String(s) => {
            let decoded = redact(s);
            let json_chars = serde_json::to_string(&decoded).map_or(0, |j| j.chars().count());
            (format!("\"{}\"", render_with(&decoded, true)), json_chars)
        }
        other => {
            let text = redact(&redacted_json(other, redact));
            (render(&text), text.chars().count())
        }
    }
}

/// The full redacted input, one escaped line per top-level field with its char count; marks
/// it shown.
fn show(u: &Unattended, id: i64, redact: &impl Fn(&str) -> String) -> Result<String, String> {
    let row = u.sink.with(|b| get(b, id))?;
    let (count, fields): (Option<usize>, Vec<String>) =
        match serde_json::from_str::<serde_json::Value>(&row.input) {
            Ok(serde_json::Value::Object(map)) => (
                Some(map.len()),
                map.iter()
                    .map(|(k, v)| {
                        let (text, chars) = render_value(v, redact);
                        format!("  {}: {text} ({chars} chars)", render(&redact(k)))
                    })
                    .collect(),
            ),
            _ => {
                let text = redacted_text(&row.input, redact);
                (
                    None,
                    vec![format!(
                        "  {} ({} chars)",
                        render(&text),
                        text.chars().count()
                    )],
                )
            }
        };
    u.shown
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(id, input_hash(&row.input));
    // The lines above come from the parsed value, so two stored texts that parse alike (extra
    // whitespace, a duplicate key, another number spelling) would print alike. A model-made
    // row is always canonical; any valid JSON that is not gets its whole stored text as one
    // escaped `raw:` line (redacted first), so the view is lossless over the stored bytes.
    // Text that is not JSON is already shown whole above.
    let reserialised = serde_json::from_str::<serde_json::Value>(&row.input)
        .ok()
        .map(|v| v.to_string());
    let raw = reserialised
        .filter(|canonical| *canonical != row.input)
        .map(|_| {
            let text = redact(&redacted_raw_json(&row.input, redact));
            format!("  raw: {} ({} chars)", render(&text), text.chars().count())
        });
    let n = count.map_or_else(String::new, |n| format!(" ({n} fields)"));
    let head = format!("#{id} {} {}{n}", row.status, render(&row.tool));
    Ok(std::iter::once(head)
        .chain(fields)
        .chain(raw)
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
) -> Result<(&'static str, String), String> {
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
        ApprovedOutcome::Refused { policy_id, reason } => {
            ("refused", redact(&format!("{policy_id}: {reason}")))
        }
        ApprovedOutcome::Ran { ok, output } => (
            if ok { "executed" } else { "failed" },
            clip_marked(&redact(&output), OUTCOME_MAX_CHARS),
        ),
    };
    // The stored outcome keeps the clipped output byte for byte; the printed copy escapes
    // control characters visibly (nothing dropped) and is prefixed, so an output line cannot pass for a `[proposals]` line.
    let printed = printable_output(&text);
    let saved = u.sink.with(|b| {
        b.transition(id, "approved", to, Some(&text))
            .map_err(|e| e.to_string())
    });
    if saved == Ok(true) {
        let code = match to {
            "executed" => "ok",
            "refused" => "refused",
            _ => "failed",
        };
        return Ok((code, format!("[proposals] #{id} {to}{printed}")));
    }
    let why = saved
        .err()
        .unwrap_or_else(|| "its status had changed".to_string());
    elog!("[proposals] #{id} {to}, but its status was not saved: {why}");
    Ok(("failed", format!(
        "[proposals] #{id} {to}, but its status was not saved ({why}); close it with /proposals reject {id}{printed}"
    )))
}

/// `open→rejected`, or closes a row stuck in `approved` as `failed`. The tool may have run
/// (that is how a row gets stuck), so the label says so.
fn reject(book: &ProposalBook, id: i64) -> Result<String, String> {
    let move_to = |from, to, note| {
        book.transition(id, from, to, note)
            .map_err(|e| store_err(&format!("move #{id} {from}->{to}"), e))
    };
    if move_to("open", "rejected", None)? {
        return Ok(format!("[proposals] #{id} rejected"));
    }
    if move_to(
        "approved",
        "failed",
        Some("closed by the operator; the tool may have run, and its result was not saved"),
    )? {
        return Ok(format!(
            "[proposals] #{id} closed as failed (the tool may have run; its result was not saved)"
        ));
    }
    Err(format!("proposal #{id} is {}", get(book, id)?.status))
}

fn get(book: &ProposalBook, id: i64) -> Result<ProposalRow, String> {
    book.get(id)
        .map_err(|e| store_err(&format!("get #{id}"), e))?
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

/// chela#1109: the injective consent-view rendering. Printable ASCII is raw; a backslash is
/// `\\` (so `\u{..}` text is always a real escape); a space is raw only between two ASCII
/// graphic characters; every other character, controls and all non-ASCII, is `\u{hex}`.
/// Nothing is dropped or folded, so two different inputs never print the same (before
/// redaction: two inputs that differ only in a redacted secret print alike by design).
fn render(text: &str) -> String {
    render_with(text, false)
}

/// [`render`], optionally also escaping `"` (as `\"`) for a quoted string value.
fn render_with(text: &str, escape_quote: bool) -> String {
    use std::fmt::Write as _;
    let chars: Vec<char> = text.chars().collect();
    let graphic = |at: Option<usize>| {
        at.and_then(|i| chars.get(i))
            .is_some_and(char::is_ascii_graphic)
    };
    let mut out = String::with_capacity(text.len());
    for (i, &c) in chars.iter().enumerate() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' if escape_quote => out.push_str("\\\""),
            ' ' if graphic(i.checked_sub(1)) && graphic(Some(i + 1)) => out.push(' '),
            c if c.is_ascii_graphic() => out.push(c),
            c => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
        }
    }
    out
}

/// The printed copy of an executed tool's output (not the consent view): one `  | ` line per
/// output line. Nothing is dropped: a tab is `\t`, a CR `\r`, a backslash `\\`, any other
/// control, bidi, zero-width or tag character `\u{hex}`, and a final line feed shows as `\n`
/// at the end of the last line. Empty output prints no line.
fn printable_output(text: &str) -> String {
    use std::fmt::Write as _;
    if text.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    let ends_with_lf = text.ends_with('\n');
    let body = text.strip_suffix('\n').unwrap_or(text);
    for line in body.split('\n') {
        out.push_str("\n  | ");
        for c in line.chars() {
            match c {
                '\t' => out.push_str("\\t"),
                '\r' => out.push_str("\\r"),
                '\\' => out.push_str("\\\\"),
                c if c.is_control() || is_format(c) => {
                    let _ = write!(out, "\\u{{{:x}}}", c as u32);
                }
                c => out.push(c),
            }
        }
    }
    if ends_with_lf {
        out.push_str("\\n");
    }
    out
}

/// The shared invisible and format predicate (`chela_transport::text`: bidi, zero-width,
/// invisible operators, soft hyphen, combining grapheme joiner, BOM, tags, ...) plus the
/// joiners and Arabic number signs that predicate keeps for text rendering.
fn is_format(c: char) -> bool {
    chela_transport::text::is_bidi_or_invisible(c)
        || matches!(c as u32, 0x600..=0x605 | 0x6DD | 0x200C | 0x200D | 0xE0000)
}

/// The first `max` chars; a longer text gets `\n[clipped at <max> chars]` after them.
fn clip_marked(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((at, _)) => format!("{}\n[clipped at {max} chars]", &text[..at]),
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
                Unattended::replay(&mut runtime, id, tool, input, None)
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
        assert_eq!(
            command(&format!("approve {id}"), &u, fail, redact),
            format!("[proposals] #{id} failed\n  | exit 1")
        );
        assert_eq!(row(&s, id).status, "failed");
        let id = u.sink.record("bash", "{}", "r", "x").unwrap();
        command(&format!("show {id}"), &u, never, redact);
        let refuse = |_: i64, _: &str, _: &str| ApprovedOutcome::Refused {
            policy_id: "git-safety".into(),
            reason: "push hunter2 to main".into(),
        };
        let out = command(&format!("approve {id}"), &u, refuse, redact);
        assert_eq!(
            out,
            format!("[proposals] #{id} refused\n  | git-safety: push [REDACTED] to main")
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
        let (code, out) = command_reply(&format!("approve {id}"), &u, fault, redact);
        assert_eq!(code, "failed");
        assert!(out.contains("injected fault"), "{out}");
        assert!(
            out.contains(&format!("close it with /proposals reject {id}")),
            "{out}"
        );
        assert!(out.ends_with("  | the output"), "{out}");
        assert_eq!(row(&s, id).status, "approved");
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("DROP TRIGGER fault")
            .unwrap();
        let flagged = command("list", &u, never, redact);
        assert!(
            flagged.ends_with(&format!(" (stuck? /proposals reject {id})")),
            "{flagged}"
        );
        let closed = command(&format!("reject {id}"), &u, never, redact);
        assert_eq!(
            closed,
            format!(
                "[proposals] #{id} closed as failed (the tool may have run; its result was not saved)"
            )
        );
        let closed_row = row(&s, id);
        assert_eq!(closed_row.status, "failed");
        assert_eq!(
            closed_row.outcome.as_deref(),
            Some("closed by the operator; the tool may have run, and its result was not saved")
        );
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
            assert_eq!(
                wake,
                chela_policy::PolicyDecision::Deny {
                    policy_id: "propose".into(),
                    reason: "proposed, not executed (proposal #2)".into()
                }
            );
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
        assert_eq!(
            after,
            chela_policy::Approval::Decided(chela_policy::PolicyDecision::Deny {
                policy_id: "propose".into(),
                reason: "no approval pass for this call; it was not recorded".into()
            }),
            "the pass is one-shot and the approval path stores nothing"
        );
        assert_eq!(s.proposal_book().unwrap().list().unwrap().len(), 2);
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
            "[proposals] invalid proposal id 'x\\u{1b}'"
        );
        assert!(command("approve 1 2", &u, never, redact).contains("usage"));
        let listed = command("list", &u, never, redact);
        assert!(listed.starts_with(&format!("#{id} rejected ")), "{listed}");
        assert!(!listed.contains(&format!("#{other_id} ")), "{listed}");
    }

    /// `list` clips long inputs and says how to see them in full; format characters such
    /// as bidi overrides never reach the terminal.
    #[test]
    fn list_marks_clipped_rows_and_escapes_format_characters() {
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
        assert!(
            listed.contains("ls\\u{2066}\"}"),
            "the short row shows the escaped character: {listed}"
        );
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

    /// Stores `input` as proposal #1 and returns what `/proposals show 1` prints.
    fn shown(input: &str) -> String {
        shown_with(input, redact)
    }

    fn shown_with(input: &str, redactor: impl Fn(&str) -> String) -> String {
        let s = store_at(&db("render"), "/tmp/prop-render");
        let u = attached(&s);
        u.sink.record("bash", input, "r", "x").unwrap();
        command("show 1", &u, never, redactor)
    }

    fn cmd(input: &str) -> String {
        format!(r#"{{"command":"{input}"}}"#)
    }

    /// chela#1109 (AC-1109-1): exact consent-view text, literals not computed by `render`.
    #[test]
    fn render_exact_lines() {
        let head = "#1 open bash (1 fields)\n";
        assert_eq!(
            shown(&cmd("ls -la")),
            format!("{head}  command: \"ls -la\" (8 chars)")
        );
        assert_eq!(
            shown(&cmd("ls -la          ")),
            format!(
                "{head}  command: \"ls -la{}\" (18 chars)",
                "\\u{20}".repeat(10)
            )
        );
        assert_eq!(
            shown(&cmd("ls\u{3164}")),
            format!("{head}  command: \"ls\\u{{3164}}\" (5 chars)")
        );
        for (glyph, escaped) in [
            ("\u{2800}", "\\u{2800}"),
            ("\u{3000}", "\\u{3000}"),
            ("\u{fe0f}", "\\u{fe0f}"),
            ("\u{0301}", "\\u{301}"),
            ("\u{200b}", "\\u{200b}"),
            ("\u{202e}", "\\u{202e}"),
            ("\u{0085}", "\\u{85}"),
            ("\u{007f}", "\\u{7f}"),
        ] {
            // U+0085 and U+007F are not escaped by JSON, so they reach the renderer as is
            assert_eq!(
                shown(&cmd(&format!("ls{glyph}"))),
                format!("{head}  command: \"ls{escaped}\" (5 chars)"),
                "{escaped}"
            );
        }
        assert_eq!(shown("plain text"), "#1 open bash\n  plain text (10 chars)");
        assert_eq!(
            shown(r#"{"command":""}"#),
            format!("{head}  command: \"\" (2 chars)")
        );
        assert_eq!(
            shown(r#"{"a":1,"b":[1,"x y"]}"#),
            "#1 open bash (2 fields)\n  a: 1 (1 chars)\n  b: [1,\"x y\"] (9 chars)"
        );
    }

    /// chela#1109 (AC-1109-1): a decoy and each attack print differently, and the attack's
    /// hidden part is visible as an escape.
    #[test]
    fn render_is_injective_over_attack_shapes() {
        let decoy = shown(&cmd("ls -la"));
        let attacks = [
            (
                cmd("ls -la          "),
                "\\u{20}\\u{20}\\u{20}\\u{20}\\u{20}\\u{20}\\u{20}\\u{20}\\u{20}\\u{20}\"",
            ),
            (cmd("ls -la\u{3164}"), "ls -la\\u{3164}\""),
            (cmd("ls -la\u{200b}"), "ls -la\\u{200b}\""),
            (cmd("ls -la\u{0085}"), "ls -la\\u{85}\""),
        ];
        for (attack, escape) in attacks {
            let out = shown(&attack);
            assert_ne!(out, decoy, "{attack}");
            assert!(out.contains(escape), "{out}");
        }
        let out = shown(r#"{"command":"rm -rf x","zz":"command: \"ls -la\""}"#);
        assert_ne!(out, decoy);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3, "{out}");
        assert_eq!(lines[0], "#1 open bash (2 fields)");
        assert_eq!(lines[1], "  command: \"rm -rf x\" (10 chars)");
        assert_eq!(lines[2], "  zz: \"command: \\\"ls -la\\\"\" (21 chars)");
    }

    #[test]
    fn render_literal_backslash_differs_from_escape() {
        let typed = shown(&format!(r#"{{"command":"a{}u{{3164}}"}}"#, r"\\"));
        let glyph = shown(&cmd("a\u{3164}"));
        assert_ne!(typed, glyph);
        assert_eq!(
            typed,
            "#1 open bash (1 fields)\n  command: \"a\\\\u{3164}\" (12 chars)"
        );
        assert_eq!(
            glyph,
            "#1 open bash (1 fields)\n  command: \"a\\u{3164}\" (4 chars)"
        );
    }

    /// chela#1109 (AC-1109-2): the redactor sees the decoded value, not its JSON-escaped text.
    #[test]
    fn show_redacts_decoded_value_not_json_text() {
        let redactor = |t: &str| t.replace("p\"w", "[REDACTED]");
        let input = r#"{"command":"echo p\"w"}"#;
        assert_eq!(
            shown_with(input, redactor),
            "#1 open bash (1 fields)\n  command: \"echo [REDACTED]\" (17 chars)"
        );
        let s = store_at(&db("redact-list"), "/tmp/prop-redact-list");
        let u = attached(&s);
        u.sink.record("bash", input, "r", "x").unwrap();
        let listed = command("list", &u, never, redactor);
        assert!(listed.contains("echo [REDACTED]"), "{listed}");
        assert!(
            !listed.contains("p\\\"w") && !listed.contains("p\"w"),
            "{listed}"
        );
    }

    /// chela#1109 (AC-1109-4): a stuck `approved` row is flagged in `list` and on resume.
    #[test]
    fn list_flags_a_stuck_approved_row() {
        let path = db("stuck-list");
        let s = store_at(&path, "/tmp/prop-stuck-list");
        let u = attached(&s);
        let id = u.sink.record("bash", "{}", "r", "x").unwrap();
        let open = u.sink.record("bash", "{}", "r", "x").unwrap();
        s.proposal_book()
            .unwrap()
            .transition(id, "open", "approved", None)
            .unwrap();
        let listed = command("list", &u, never, redact);
        let lines: Vec<&str> = listed.lines().collect();
        assert_eq!(lines.len(), 2, "{listed}");
        assert!(
            lines[0].starts_with(&format!("#{id} approved "))
                && lines[0].ends_with(&format!(" {{}} (stuck? /proposals reject {id})")),
            "{listed}"
        );
        assert!(
            lines[1].starts_with(&format!("#{open} open ")) && lines[1].ends_with(" {}"),
            "{listed}"
        );
    }

    #[test]
    fn stuck_notice_names_every_approved_row() {
        let row = |id: i64, status: &str| ProposalRow {
            id,
            tool: "bash".into(),
            input: "{}".into(),
            reason: String::new(),
            risk: String::new(),
            status: status.into(),
            created_at: String::new(),
            outcome: None,
        };
        let rows = [
            row(5, "approved"),
            row(2, "open"),
            row(3, "approved"),
            row(4, "executed"),
        ];
        assert_eq!(
            stuck_notice(&rows),
            Some(
                "[proactive] proposal #3 is stuck in approved (the tool may have run); close it with /proposals reject 3\n[proactive] proposal #5 is stuck in approved (the tool may have run); close it with /proposals reject 5"
                    .to_string()
            )
        );
        assert_eq!(stuck_notice(&rows[1..2]), None);
        assert_eq!(stuck_notice(&[]), None);
    }

    /// chela#1109 (AC-1109-6): a clipped outcome says so, stored and printed; exactly the
    /// limit is untouched.
    #[test]
    fn approve_marks_a_clipped_outcome() {
        for (len, clipped) in [(4000usize, false), (4001, true)] {
            let s = store_at(&db("clip"), "/tmp/prop-clip");
            let u = attached(&s);
            let id = u.sink.record("bash", "{}", "r", "x").unwrap();
            command(&format!("show {id}"), &u, never, redact);
            let out = "a".repeat(len);
            let printed = command(&format!("approve {id}"), &u, ran(&out), redact);
            let stored = row(&s, id).outcome.unwrap();
            if clipped {
                assert_eq!(
                    stored,
                    format!("{}\n[clipped at 4000 chars]", "a".repeat(4000))
                );
                assert!(
                    printed.ends_with("\n  | [clipped at 4000 chars]"),
                    "{printed}"
                );
            } else {
                assert_eq!(stored, out);
                assert!(printed.ends_with(&format!("  | {out}")), "{printed}");
                assert!(!printed.contains("clipped"));
            }
        }
    }

    /// chela#1109 (AC-1109-7): output lines are prefixed so none can pass for a status line.
    #[test]
    fn approve_prefixes_output_lines() {
        let s = store_at(&db("prefix"), "/tmp/prop-prefix");
        let u = attached(&s);
        let id = u.sink.record("bash", "{}", "r", "x").unwrap();
        command(&format!("show {id}"), &u, never, redact);
        let printed = command(
            &format!("approve {id}"),
            &u,
            ran("a\n[proposals] #9 executed\nb"),
            redact,
        );
        assert_eq!(
            printed,
            "[proposals] #1 executed\n  | a\n  | [proposals] #9 executed\n  | b"
        );
        assert_eq!(
            row(&s, id).outcome.as_deref(),
            Some("a\n[proposals] #9 executed\nb")
        );
    }

    #[test]
    fn record_failure_line_names_tool_rule_and_hash() {
        let input = r#"{"command":"ls"}"#;
        assert_eq!(
            record_failure_line("ba\u{3164}sh", "tier.bash", input, "disk full"),
            format!(
                "[proactive] proposal not stored (tool=ba\\u{{3164}}sh, rule=tier.bash, input_hash={:016x}): disk full",
                input_hash(input)
            )
        );
    }

    #[test]
    fn store_error_line_names_the_operation() {
        assert_eq!(
            store_error_line("list", "boom"),
            "[proposals] list failed: boom"
        );
        assert_eq!(
            store_error_line("get #7", "boom"),
            "[proposals] get #7 failed: boom"
        );
        assert_eq!(
            store_error_line("move #7 open->rejected", "boom"),
            "[proposals] move #7 open->rejected failed: boom"
        );
    }

    /// Leading, interior, trailing and lone spaces, newline, ESC and tab, and a hostile key.
    #[test]
    fn render_escapes_spaces_controls_and_hostile_keys() {
        let head = "#1 open bash (1 fields)\n";
        for (input, shown_text, chars) in [
            (" ls", "\\u{20}ls", 5),
            ("a  b", "a\\u{20}\\u{20}b", 6),
            ("ls ", "ls\\u{20}", 5),
            (" ", "\\u{20}", 3),
        ] {
            assert_eq!(
                shown(&cmd(input)),
                format!("{head}  command: \"{shown_text}\" ({chars} chars)")
            );
        }
        assert_eq!(
            shown(r#"{"command":"ls\nrm"}"#),
            format!("{head}  command: \"ls\\u{{a}}rm\" (8 chars)")
        );
        assert_eq!(
            shown(r#"{"command":"a\u001bb\tc"}"#),
            format!("{head}  command: \"a\\u{{1b}}b\\u{{9}}c\" (13 chars)")
        );
        assert_eq!(
            shown(r#"{"a\n  command: \"ls -la\"":1}"#),
            format!("{head}  a\\u{{a}}\\u{{20}}\\u{{20}}command: \"ls -la\": 1 (1 chars)")
        );
    }

    /// Keys, arrays and nested objects are redacted decoded too, in `show` and in `list`.
    #[test]
    fn nested_and_key_redaction_matches_decoded_secrets() {
        let redactor = |t: &str| t.replace("p\"w", "[REDACTED]");
        let input = r#"{"args":["p\"w"],"p\"w":{"k":"p\"w"}}"#;
        assert_eq!(
            shown_with(input, redactor),
            "#1 open bash (2 fields)\n  args: [\"[REDACTED]\"] (14 chars)\n  [REDACTED]: {\"k\":\"[REDACTED]\"} (18 chars)"
        );
        let s = store_at(&db("redact-nested"), "/tmp/prop-redact-nested");
        let u = attached(&s);
        u.sink.record("bash", input, "r", "x").unwrap();
        let listed = command("list", &u, never, redactor);
        assert!(
            !listed.contains("p\\\"w") && !listed.contains("p\"w"),
            "{listed}"
        );
        assert!(listed.contains("[REDACTED]"), "{listed}");
    }

    /// A store error is logged and printed under the operation that failed.
    #[test]
    fn a_failing_store_names_the_operation() {
        let path = db("op-fault");
        let s = store_at(&path, "/tmp/prop-op-fault");
        let u = attached(&s);
        let id = u.sink.record("bash", "{}", "r", "x").unwrap();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER fault BEFORE UPDATE ON proposals
                 BEGIN SELECT RAISE(ABORT, 'injected fault'); END;",
            )
            .unwrap();
        let out = command(&format!("reject {id}"), &u, never, redact);
        assert!(
            out.starts_with(&format!("[proposals] move #{id} open->rejected failed: ")),
            "{out}"
        );
        assert!(out.contains("injected fault"), "{out}");
        assert_eq!(row(&s, id).status, "open");
    }

    /// Two stored texts that parse alike but differ in bytes do not share a view: the whole
    /// stored text follows as an escaped `raw:` line.
    #[test]
    fn show_distinguishes_stored_texts_that_parse_alike() {
        assert_eq!(
            shown(r#"{"command":"x"}"#),
            "#1 open bash (1 fields)\n  command: \"x\" (3 chars)"
        );
        assert_eq!(
            shown(r#"{ "command": "x" }"#),
            "#1 open bash (1 fields)\n  command: \"x\" (3 chars)\n  raw: { \"command\": \"x\" } (18 chars)"
        );
        // duplicate keys: the parsed view keeps the last, the raw line keeps both members
        assert_eq!(
            shown(r#"{"a":1,"a":2}"#),
            "#1 open bash (1 fields)\n  a: 2 (1 chars)\n  raw: {\"a\":1,\"a\":2} (13 chars)"
        );
        assert_eq!(
            shown(r#"{"a":2}"#),
            "#1 open bash (1 fields)\n  a: 2 (1 chars)"
        );
        // arrays and scalars that differ only in whitespace
        let views: Vec<String> = ["[1]", "[ 1]", "[1 ]", "[ 1 ]", "1", " 1"]
            .iter()
            .map(|t| shown(t))
            .collect();
        assert_eq!(views[0], "#1 open bash\n  [1] (3 chars)");
        assert_eq!(
            views[1],
            "#1 open bash\n  [1] (3 chars)\n  raw: [ 1] (4 chars)"
        );
        assert_eq!(
            views[2],
            "#1 open bash\n  [1] (3 chars)\n  raw: [1 ] (4 chars)"
        );
        assert_eq!(
            views[3],
            "#1 open bash\n  [1] (3 chars)\n  raw: [ 1 ] (5 chars)"
        );
        assert_eq!(views[4], "#1 open bash\n  1 (1 chars)");
        assert_eq!(
            views[5],
            "#1 open bash\n  1 (1 chars)\n  raw: \\u{20}1 (2 chars)"
        );
        for i in 0..views.len() {
            for j in i + 1..views.len() {
                assert_ne!(views[i], views[j], "{i} vs {j}");
            }
        }
    }

    /// The raw line is redacted too: a secret with a quote, written as a JSON escape, is masked.
    #[test]
    fn raw_line_redacts_decoded_string_tokens() {
        let redactor = |t: &str| t.replace("p\"w", "[REDACTED]");
        assert_eq!(
            shown_with(r#"{ "command": "echo p\"w" }"#, redactor),
            "#1 open bash (1 fields)\n  command: \"echo [REDACTED]\" (17 chars)\n  raw: { \"command\": \"echo [REDACTED]\" } (32 chars)"
        );
    }

    /// Redacted keys that collide are all still shown, including inside a nested object.
    #[test]
    fn redacted_nested_keys_keep_every_member() {
        let redactor = |t: &str| t.replace("p\"w", "[REDACTED]");
        let input = r#"{"args":{"[REDACTED]":2,"p\"w":1}}"#;
        assert_eq!(
            shown_with(input, redactor),
            "#1 open bash (1 fields)\n  args: {\"[REDACTED]\":2,\"[REDACTED]\":1} (31 chars)"
        );
        let s = store_at(&db("redact-dup"), "/tmp/prop-redact-dup");
        let u = attached(&s);
        u.sink.record("bash", input, "r", "x").unwrap();
        let listed = command("list", &u, never, redactor);
        assert!(
            listed.contains(r#"{"args":{"[REDACTED]":2,"[REDACTED]":1}}"#),
            "{listed}"
        );
    }

    /// Clipping keeps the retained bytes (LF, TAB) exactly in the store, and the printed copy
    /// shows them as escapes instead of dropping them.
    #[test]
    fn clip_keeps_retained_bytes_at_the_boundary() {
        let a = "a".repeat(3999);
        let cases = [
            (
                format!("{a}\n"),
                format!("{a}\n"),
                format!("[proposals] #1 executed\n  | {a}\\n"),
            ),
            (
                format!("{a}\tb"),
                format!("{a}\t\n[clipped at 4000 chars]"),
                format!("[proposals] #1 executed\n  | {a}\\t\n  | [clipped at 4000 chars]"),
            ),
        ];
        for (out, stored_want, printed_want) in cases {
            let s = store_at(&db("clip-bytes"), "/tmp/prop-clip-bytes");
            let u = attached(&s);
            let id = u.sink.record("bash", "{}", "r", "x").unwrap();
            command(&format!("show {id}"), &u, never, redact);
            let printed = command(&format!("approve {id}"), &u, ran(&out), redact);
            assert_eq!(row(&s, id).outcome.unwrap(), stored_want);
            assert_eq!(printed, printed_want);
        }
    }

    /// The printed output never carries a raw control sequence, and nothing is dropped.
    #[test]
    fn printed_output_escapes_controls_without_dropping() {
        assert_eq!(printable_output(""), "");
        assert_eq!(
            printable_output("a\tb\r\x1b[31m\\ \u{202e}\u{200d}\nz\n"),
            "\n  | a\\tb\\r\\u{1b}[31m\\\\ \\u{202e}\\u{200d}\n  | z\\n"
        );
        assert_eq!(printable_output("\n"), "\n  | \\n");
        assert_eq!(printable_output("a\u{34f}b"), "\n  | a\\u{34f}b");
        assert_eq!(
            printable_output("a\u{2064}b\u{e0041}"),
            "\n  | a\\u{2064}b\\u{e0041}"
        );
        assert_eq!(printable_output("ไทย"), "\n  | ไทย");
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
