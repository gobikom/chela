//! Cwd-scoped batch intake and a ledger-only read model over the supervisor.
use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use chela_context::ledger::{
    self, EventKind, Ledger, LedgerError, ListFilter, NewTask, SystemClock, TaskRow, TaskStatus,
};
use chela_context::mailbox;
use chela_context::redactor::SecretRedactor;
use chela_context::worker_result::CostSummary;
use chela_context::{open_read_only, SessionStore};
use chela_kernel::config::SandboxPreset;
use chela_kernel::gate::sanitize_text;
use chela_kernel::supervisor::TickOutcome;
use chela_transport::ExitCode;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};

use crate::batch_lock;
use crate::orchestrate_issues;
use crate::supervisor_cli::{
    self, LoopHooks, SupervisorCliOptions, SupervisorExit, WorkerChoice, ORCHESTRATE_PREFIX,
};
use crate::tasks_cli::{
    first_human_decision, gate_request, irreversible_approval_check, irreversible_repeat,
    worker_label,
};

const FILE_MAX: u64 = 1024 * 1024;
/// #254: the report's mail line. Rows are joined by dispatch id from the `mail_dispatch` side
/// table; the producers are the supervisor nudge and the #266 `--mail-to` worker-output bridge.
fn mail_line(rows: Option<usize>) -> String {
    match rows {
        None => "mail: not available (store predates dispatch-correlated mail)".into(),
        Some(0) => "mail: 0 rows joined by dispatch id (producers: supervisor nudge, --mail-to worker output)".into(),
        Some(n) => format!("mail: {n} rows joined by dispatch id (bodies not shown)"),
    }
}
const FOREIGN_SCOPE: &str = "chela gates dispatch and result acceptance only; tool calls inside the Claude harness are not gated by chela";
const NATIVE_SCOPE: &str = "chela gates dispatch, result acceptance, and recognized Git/GitHub CLI commands in bash/monitor_start (a command-text check); it checks agent launches lexically in bash, monitor_start, and skill run, and refuses native delegation tools in supervised children (see README \"Irreversible actions in supervised children\")";

/// Where a batch comes from: a JSON file, or GitHub issues fetched through `--gh-bin` (#253).
#[derive(Debug, PartialEq)]
pub(crate) enum Source {
    File(PathBuf),
    Issues(Issues),
}

#[derive(Debug, PartialEq)]
pub(crate) struct Issues {
    numbers: Vec<u64>,
    repo: String,
    batch_id: String,
    gh_bin: PathBuf,
    /// The subagent type for the in-process worker; foreign workers take none.
    agent: Option<String>,
    allow_external: bool,
}

#[derive(Debug, PartialEq)]
pub(crate) enum OrchestrateOptions {
    Batch {
        source: Source,
        worker: WorkerChoice,
        bin: Option<PathBuf>,
        quiet: bool,
        no_commands: bool,
        /// chela#652: the least sandbox level of this batch's workers.
        sandbox: Option<SandboxPreset>,
        sandbox_default: bool,
        gate_file: Option<PathBuf>,
        /// chela#282: concurrent supervisor slots, 1..=8 (1 = today's single loop).
        max_parallel: u8,
        /// #266: the session that receives each accepted worker result as mail (opt-in).
        mail_to: Option<Box<str>>,
    },
    Report {
        id: String,
        json: bool,
    },
    Help,
    List {
        json: bool,
    },
}

const EXTERNAL_WORKER: &str =
    "--no-commands needs the in-process worker: an external worker's tools cannot be limited";

const EXTERNAL_SANDBOX: &str =
    "--sandbox needs the in-process worker: an external worker cannot be confined";

impl OrchestrateOptions {
    pub(crate) fn parse(args: &[String]) -> Result<Self, String> {
        // The top-level CLI handles ordinary help before parsing this command.
        // In the paths that reach us first, --report consumes even a flag-shaped ID.
        let mut words = args.iter().map(String::as_str);
        while let Some(word) = words.next() {
            match word {
                "--report" => {
                    words.next();
                }
                "-h" | "--help" => return Ok(Self::Help),
                _ => {}
            }
        }
        let mut flags = HashMap::new();
        let mut args = args.iter().map(String::as_str);
        while let Some(flag) = args.next() {
            let value = match flag {
                "--sandbox-default" | "--quiet" | "--json" | "--no-commands" | "--list" => "",
                "--allow-external-author" => "",
                "--batch" | "--report" | "--worker" | "--claude-bin" | "--gate-file"
                | "--issues" | "--repo" | "--batch-id" | "--gh-bin" | "--agent"
                | "--max-parallel" | "--mail-to" | "--sandbox" => args
                    .next()
                    .filter(|v| !v.is_empty() && (flag == "--report" || !v.starts_with("--")))
                    .ok_or_else(|| format!("chela orchestrate: {flag} requires a value"))?,
                _ => return Err(format!("chela orchestrate: unknown argument: {flag}")),
            };
            if flags.insert(flag, value).is_some() {
                return Err(format!("chela orchestrate: duplicate flag {flag}"));
            }
        }
        if flags.remove("--list").is_some() {
            let json = flags.remove("--json").is_some();
            return if flags.is_empty() {
                Ok(Self::List { json })
            } else {
                Err("chela orchestrate: flags do not match the selected mode".into())
            };
        }
        let usage = |e: String| format!("chela orchestrate: {e}");
        let mode = (
            flags.remove("--batch"),
            flags.remove("--report"),
            flags.remove("--issues"),
        );
        let parsed =
            match mode {
                (Some(_), None, None) | (None, None, Some(_)) => {
                    let worker = flags
                        .remove("--worker")
                        .map_or(WorkerChoice::InProcess, WorkerChoice::from_name);
                    let bin = flags.remove("--claude-bin").map(WorkerChoice::parse_bin);
                    let bin = bin.transpose().map_err(usage)?;
                    worker.validate_bin(bin.is_some()).map_err(usage)?;
                    let no_commands = flags.remove("--no-commands").is_some();
                    if no_commands && worker != WorkerChoice::InProcess {
                        return Err(usage(EXTERNAL_WORKER.into()));
                    }
                    let sandbox = flags.remove("--sandbox").map(str::parse::<SandboxPreset>);
                    let sandbox =
                        (sandbox.transpose()).map_err(|e| usage(format!("--sandbox: {e}")))?;
                    let sandbox_default = flags.remove("--sandbox-default").is_some();
                    if sandbox_default && sandbox.is_some() {
                        return Err(usage("--sandbox-default conflicts with --sandbox".into()));
                    }
                    if (sandbox.is_some() || sandbox_default) && worker != WorkerChoice::InProcess {
                        return Err(usage(EXTERNAL_SANDBOX.into()));
                    }
                    let source = match mode {
                        (Some(path), ..) => Source::File(path.into()),
                        (_, _, Some(list)) => {
                            Source::Issues(Self::issues(list, &mut flags, &worker).map_err(usage)?)
                        }
                        _ => unreachable!(),
                    };
                    Self::Batch {
                        source,
                        worker,
                        bin,
                        quiet: flags.remove("--quiet").is_some(),
                        no_commands,
                        sandbox,
                        sandbox_default: sandbox_default && !no_commands,
                        gate_file: flags.remove("--gate-file").map(PathBuf::from),
                        max_parallel: flags
                            .remove("--max-parallel")
                            .map_or(Ok(1), parse_parallel)
                            .map_err(usage)?,
                        mail_to: flags
                            .remove("--mail-to")
                            .map(parse_mail_to)
                            .transpose()
                            .map_err(usage)?,
                    }
                }
                (None, Some(id), None) if valid_id(id) => Self::Report {
                    id: id.into(),
                    json: flags.remove("--json").is_some(),
                },
                _ => return Err(
                    "chela orchestrate: specify --batch FILE, --issues N,..., --report BATCH_ID or --list"
                        .into(),
                ),
            };
        if !flags.is_empty() {
            return Err("chela orchestrate: flags do not match the selected mode".into());
        }
        Ok(parsed)
    }

    /// chela#281: the batch id and a one-line summary of a start request, read the way the
    /// child will read it. `--report` is not a start.
    pub(crate) fn start_summary(&self) -> Result<(String, String), String> {
        let Self::Batch { source, worker, .. } = self else {
            return Err(match self {
                Self::List { .. } => "use chela orchestrate --list outside the REPL",
                _ => "use /orchestrate status ID, not --report",
            }
            .into());
        };
        let name = match worker {
            WorkerChoice::InProcess => "in-process",
            WorkerChoice::ExecClaude => "exec-claude",
            WorkerChoice::Named(n) => n,
        };
        let (id, what) = match source {
            Source::File(path) => {
                // A FIFO or device would block the REPL thread in the read below.
                if !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
                    return Err(format!("{}: not a regular file", path.display()));
                }
                let b = load_batch(path, worker).map_err(|e| format!("{}: {e}", path.display()))?;
                (b.batch_id, format!("{} tasks", b.tasks.len()))
            }
            Source::Issues(i) => (i.batch_id.clone(), format!("{} issues", i.numbers.len())),
        };
        Ok((id, format!("worker {name}, {what}")))
    }

    fn issues(
        list: &str,
        flags: &mut HashMap<&str, &str>,
        worker: &WorkerChoice,
    ) -> Result<Issues, String> {
        let mut need = |flag: &str| {
            flags
                .remove(flag)
                .ok_or_else(|| format!("--issues requires {flag}"))
        };
        let repo = need("--repo")?.to_string();
        let batch_id = need("--batch-id")?.to_string();
        let gh_bin = orchestrate_issues::parse_gh_bin(need("--gh-bin")?)?;
        if !orchestrate_issues::valid_repo(&repo) {
            return Err("--repo must be OWNER/NAME".into());
        }
        if !valid_id(&batch_id) {
            return Err("--batch-id must match [A-Za-z0-9._-]{1,64}".into());
        }
        let agent = flags.remove("--agent").map(str::to_string);
        match (worker, &agent) {
            (WorkerChoice::InProcess, None) => {
                return Err("the in-process worker needs --agent NAME (the subagent type)".into())
            }
            (WorkerChoice::InProcess, Some(a)) if !valid_id(a) => {
                return Err("--agent must match [A-Za-z0-9._-]{1,64}".into())
            }
            (WorkerChoice::InProcess, _) => {}
            (_, Some(_)) => return Err("--agent applies only to the in-process worker".into()),
            _ => {}
        }
        Ok(Issues {
            numbers: orchestrate_issues::parse_numbers(list)?,
            repo,
            batch_id,
            gh_bin,
            agent,
            allow_external: flags.remove("--allow-external-author").is_some(),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    batch_id: String,
    max_attempts: Option<u32>,
    #[serde(deserialize_with = "decode_tasks")]
    tasks: Vec<BatchTask>,
}

fn decode_tasks<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<BatchTask>, D::Error> {
    Vec::<&RawValue>::deserialize(d)?
        .into_iter()
        .map(|raw| {
            if !raw.get().starts_with('{') {
                return Err(serde::de::Error::custom("task must be a JSON object"));
            }
            serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchTask {
    key: String,
    spec: Box<RawValue>,
    max_attempts: Option<u32>,
}

fn valid_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn load_batch(path: &Path, worker: &WorkerChoice) -> Result<Batch, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(FILE_MAX + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > FILE_MAX {
        return Err("file exceeds 1 MiB".into());
    }
    if !bytes.trim_ascii_start().starts_with(b"{") {
        return Err("batch must be a JSON object".into());
    }
    let batch: Batch = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    validate_batch(batch, worker)
}

/// The checks every batch passes, whether it came from a file or from issues.
fn validate_batch(batch: Batch, worker: &WorkerChoice) -> Result<Batch, String> {
    if !valid_id(&batch.batch_id) {
        return Err("batch_id must match [A-Za-z0-9._-]{1,64}".into());
    }
    if !(1..=500).contains(&batch.tasks.len()) {
        return Err("batch must contain 1..=500 tasks".into());
    }
    let valid_attempts = |n: u32| (1..=100).contains(&n);
    if !valid_attempts(batch.max_attempts.unwrap_or(3)) {
        return Err("max_attempts must be 1..=100".into());
    }
    let validate = match worker {
        WorkerChoice::InProcess => chela_tools::worker_inproc::validate_spec_json,
        _ => chela_tools::worker_exec::validate_spec_json,
    };
    let mut keys = BTreeSet::new();
    for task in &batch.tasks {
        let error = |e: &str| format!("task {}: {e}", task.key);
        if !valid_id(&task.key) {
            return Err(error("key must match [A-Za-z0-9._-]{1,64}"));
        }
        if !keys.insert(&task.key) {
            return Err(error("duplicate key"));
        }
        if !valid_attempts(task.max_attempts.unwrap_or(3)) {
            return Err(error("max_attempts must be 1..=100"));
        }
        if task.spec.get().len() > 64 * 1024 {
            return Err(error("spec exceeds 64 KiB"));
        }
        if !task.spec.get().starts_with('{') {
            return Err(error("spec must be a JSON object"));
        }
        validate(task.spec.get()).map_err(|e| error(&e))?;
    }
    Ok(batch)
}

/// One stderr line saying a resume does not behave as this command line suggests. The behaviour
/// itself never changes: the recorded batch wins.
fn warn_resume_differs(err: &mut dyn Write, note: &str) {
    let _ = writeln!(err, "orchestrate: {note}");
}

/// The flags of an `--issues` resume that disagree with the recorded spec: `--repo` and
/// `--agent` are read back from it; `--allow-external-author` is not recorded, so passing it
/// can only be ignored.
fn resume_differences(recorded_spec: &str, i: &Issues) -> Vec<String> {
    let spec: Value = serde_json::from_str(recorded_spec).unwrap_or_default();
    let agent = spec["agent"]["subagent_type"].as_str();
    let prompt = spec["agent"]["prompt"]
        .as_str()
        .or_else(|| spec["prompt"].as_str())
        .unwrap_or_default();
    let repo = prompt
        .lines()
        .next()
        .and_then(|first| first.rsplit_once(" of "))
        .map(|(_, repo)| repo.trim_end_matches('.'));
    let note = |flag: &str, recorded: &str, new: &str| {
        format!("resume uses the recorded {flag} ({recorded}); the new value {new} is ignored")
    };
    let mut out = Vec::new();
    if let Some(repo) = repo.filter(|repo| !repo.eq_ignore_ascii_case(&i.repo)) {
        out.push(note("--repo", repo, &i.repo));
    }
    if agent != i.agent.as_deref() {
        out.push(note(
            "--agent",
            agent.unwrap_or("none"),
            i.agent.as_deref().unwrap_or("none"),
        ));
    }
    if i.allow_external {
        out.push(note("--allow-external-author", "not recorded", "true"));
    }
    out
}

/// A-L3 (#264): did an earlier run of this batch decide with an operator rules file?
fn gate_file_used_before(id: &str) -> bool {
    let check = || -> Result<bool, String> {
        let Some(rows) = recorded_rows(id)? else {
            return Ok(false);
        };
        let db = open_read_only(&SessionStore::default_path()).map_err(|e| e.to_string())?;
        for row in rows {
            let events = ledger::events_of_kind(&db, row.id, EventKind::GateDecision)
                .map_err(|e| e.to_string())?;
            for event in events {
                let payload: Value = serde_json::from_str(&event.payload_json).unwrap_or_default();
                if payload["by"]
                    .as_str()
                    .is_some_and(|by| by.starts_with("rules:"))
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    };
    check().unwrap_or(false)
}

/// #253: the batch for `--issues`. A batch already recorded in the ledger is rebuilt from its
/// stored specs without any fetch; otherwise each issue is fetched, checked and fenced, and
/// nothing is returned unless every one passed (all or nothing, before any ledger write).
fn intake(
    i: &Issues,
    worker: &WorkerChoice,
    gate_file: Option<&Path>,
    r: &SecretRedactor,
    err: &mut dyn Write,
) -> Result<Batch, String> {
    // An unloadable gate file refuses the run before any `gh` call (I3-orch c).
    if let Some(Err(e)) = gate_file.map(chela_kernel::gate_rules::load_rules) {
        return Err(e);
    }
    let id = &i.batch_id;
    let wanted: BTreeSet<String> = i.numbers.iter().map(|n| format!("issue-{n}")).collect();
    let raw = |spec: String| RawValue::from_string(spec).map_err(|e| e.to_string());
    let tasks = if let Some(rows) = recorded_rows(id)? {
        let have: BTreeSet<String> = rows
            .iter()
            .filter_map(|row| row.dedupe_key.clone())
            .collect();
        if have != wanted {
            let join = |a: &BTreeSet<String>, b: &BTreeSet<String>| {
                a.difference(b).cloned().collect::<Vec<_>>().join(",")
            };
            return Err(format!(
                "batch {id} membership changed (added: {}; removed: {}); use a new batch_id",
                join(&wanted, &have),
                join(&have, &wanted)
            ));
        }
        let _ = writeln!(
            err,
            "[chela] orchestrate {id}: using recorded snapshot (no fetch)"
        );
        if let Some(first) = rows.first() {
            for note in resume_differences(&first.spec_json, i) {
                warn_resume_differs(err, &safe_reason(r, &note));
            }
        }
        rows.into_iter()
            .map(|row| {
                Ok(BatchTask {
                    key: row.dedupe_key.unwrap_or_default(),
                    spec: raw(row.spec_json)?,
                    max_attempts: Some(row.max_attempts),
                })
            })
            .collect::<Result<Vec<_>, String>>()?
    } else {
        let mut tasks = Vec::new();
        let mut fetched = Vec::new();
        for &n in &i.numbers {
            let issue = orchestrate_issues::fetch(&i.gh_bin, &i.repo, n, i.allow_external)?;
            let prompt = orchestrate_issues::prompt(&i.repo, &issue)?;
            let spec = orchestrate_issues::spec(i.agent.as_deref(), n, &prompt);
            let title = safe_reason(r, &orchestrate_issues::clean_title(&issue.title));
            fetched.push(format!(
                "[chela] orchestrate {id}: fetched #{n} \"{title}\" ({} bytes, author {})",
                issue.body.len(),
                safe_reason(r, &issue.association)
            ));
            tasks.push(BatchTask {
                key: format!("issue-{n}"),
                spec: raw(spec)?,
                max_attempts: None,
            });
        }
        // Reported only now that every issue passed: a refused intake took nothing in.
        for line in fetched {
            let _ = writeln!(err, "{line}");
        }
        tasks
    };
    validate_batch(
        Batch {
            batch_id: id.clone(),
            max_attempts: None,
            tasks,
        },
        worker,
    )
}

/// The tasks already recorded for batch `id` in this cwd, in ledger order; `None` when there
/// is no store, no ledger or no row, so the caller fetches.
fn recorded_rows(id: &str) -> Result<Option<Vec<TaskRow>>, String> {
    let path = SessionStore::default_path();
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let cwd = ledger::canonical_cwd(&cwd).map_err(|e| e.to_string())?;
    if !path.is_file() {
        return Ok(None);
    }
    let db = open_read_only(&path).map_err(|e| e.to_string())?;
    if !ledger::tables_present(&db).map_err(|e| e.to_string())? {
        return Ok(None);
    }
    let scope = Scope {
        cwd: cwd.as_str(),
        id,
    };
    let rows = scope.rows(&db)?;
    if rows.is_empty() {
        return Ok(None);
    }
    scope.keys(&rows).ok_or_else(|| {
        format!(
            "queue {} holds rows that are not in this batch",
            scope.queue()
        )
    })?;
    Ok(Some(rows))
}

struct Scope<'a> {
    cwd: &'a str,
    id: &'a str,
}

impl Scope<'_> {
    fn queue(&self) -> String {
        format!("{ORCHESTRATE_PREFIX}{}", self.id)
    }

    #[rustfmt::skip] // Keep the selector adjacent to its scope parameters.
    fn rows(&self, db: &Connection) -> Result<Vec<TaskRow>, String> {
        let filter = ListFilter { cwd: Some(self.cwd.into()), queue: Some(self.queue()), limit: 1000, ..ListFilter::default() };
        let mut rows = ledger::list(db, &filter).map_err(|e| e.to_string())?;
        if rows.len() == 1000 {
            return Err(format!("queue {} exceeds the complete read limit", self.queue()));
        }
        rows.sort_unstable_by_key(|row| row.id);
        Ok(rows)
    }

    fn keys<'a>(&self, rows: &'a [TaskRow]) -> Option<BTreeSet<&'a str>> {
        rows.iter()
            .map(|row| {
                (row.batch_id.as_deref() == Some(self.id))
                    .then_some(row.dedupe_key.as_deref())
                    .flatten()
            })
            .collect()
    }

    fn submit(&self, db: &mut Connection, batch: &Batch, label: &str) -> Result<(), String> {
        let keys: BTreeSet<_> = batch.tasks.iter().map(|task| task.key.as_str()).collect();
        let old = self.rows(db)?;
        let queue = self.queue();
        let old_keys = self
            .keys(&old)
            .ok_or_else(|| format!("queue {queue} holds rows that are not in this batch file"))?;
        if !old.is_empty() && old_keys != keys {
            let differences = |a: &BTreeSet<&str>, b: &BTreeSet<&str>| {
                a.difference(b).copied().collect::<Vec<_>>().join(",")
            };
            return Err(format!(
                "batch {} membership changed (added: {}; removed: {}); use a new batch_id",
                self.id,
                differences(&keys, &old_keys),
                differences(&old_keys, &keys)
            ));
        }
        for row in &old {
            for event in ledger::events_of_kind(db, row.id, EventKind::DispatchStarted)
                .map_err(|e| e.to_string())?
            {
                let event: Value = serde_json::from_str(&event.payload_json).unwrap_or_default();
                if let Some(previous) = event["worker"]
                    .as_str()
                    .filter(|v| *v != "unknown" && *v != label)
                {
                    return Err(format!(
                        "batch {} was dispatched with worker {previous}; rerun with that worker",
                        self.id
                    ));
                }
            }
        }
        let tasks: Vec<_> = batch
            .tasks
            .iter()
            .map(|task| NewTask {
                cwd: self.cwd.into(),
                queue: self.queue(),
                batch_id: Some(self.id.into()),
                dedupe_key: Some(task.key.clone()),
                spec_json: task.spec.get().into(),
                max_attempts: task.max_attempts.or(batch.max_attempts).unwrap_or(3),
            })
            .collect();
        Ledger::new(db, &SystemClock).submit_batch(&tasks, "orchestrate").map_err(|e| {
            match &e {
                LedgerError::Batch { index, source } if matches!(**source, LedgerError::DedupeConflict { .. }) => {
                    let key = &batch.tasks[*index].key;
                    format!("task {key}: spec, max_attempts or batch differs from the recorded batch (byte comparison); use a new batch_id")
                }
                _ => e.to_string(),
            }
        })?;
        if self.keys(&self.rows(db)?).as_ref() != Some(&keys) {
            return Err(format!(
                "batch {} was modified concurrently; not driving",
                self.id
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
struct Counts {
    done: usize,
    failed: usize,
    cancelled: usize,
    waiting: usize,
    stuck: usize,
    active: usize,
    queued: usize,
}

impl Counts {
    #[rustfmt::skip]
    fn progress(self, id: &str, total: usize, err: &mut dyn Write) {
        let Self { done, failed, cancelled, waiting, stuck, active, queued } = self;
        let _ = writeln!(err, "[chela] orchestrate {id}: {done}/{total} done · {failed} failed · {cancelled} cancelled · {waiting} waiting · {stuck} stuck · {active} active · {queued} queued");
    }

    fn settled(self) -> Option<ExitCode> {
        (self.active == 0 && self.queued == 0).then_some(if self.waiting > 0 {
            ExitCode::Blocked
        } else if self.stuck + self.failed + self.cancelled > 0 {
            ExitCode::TaskFailed
        } else {
            ExitCode::Clean
        })
    }
}

struct Snapshot {
    tasks: Vec<(TaskRow, &'static str, Option<Value>)>,
    counts: Counts,
}

impl Snapshot {
    fn read(rows: Vec<TaskRow>, db: &Connection) -> Result<Self, String> {
        let mut counts = Counts::default();
        let mut tasks = Vec::new();
        for task in rows {
            let request = if task.status == TaskStatus::Blocked {
                gate_request(db, &task).map_err(|e| e.to_string())?
            } else {
                None
            };
            let (status, count) = match task.status {
                TaskStatus::Done => ("done", &mut counts.done),
                TaskStatus::Failed => ("failed", &mut counts.failed),
                TaskStatus::Cancelled => ("cancelled", &mut counts.cancelled),
                TaskStatus::Leased | TaskStatus::Running => ("active", &mut counts.active),
                TaskStatus::Blocked if request.is_some() => ("waiting", &mut counts.waiting),
                TaskStatus::Queued if task.attempt < task.max_attempts => {
                    ("queued", &mut counts.queued)
                }
                TaskStatus::Queued | TaskStatus::Blocked => ("stuck", &mut counts.stuck),
            };
            *count += 1;
            tasks.push((task, status, request));
        }
        Ok(Self { tasks, counts })
    }
}

/// `--max-parallel N`: digits only, 1..=8.
fn parse_parallel(value: &str) -> Result<u8, String> {
    let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
    value
        .parse::<u8>()
        .ok()
        .filter(|n| digits && (1..=8).contains(n))
        .ok_or_else(|| "--max-parallel must be an integer 1..=8".into())
}

/// #266 `--mail-to SESSION_ID`: `[A-Za-z0-9._:-]{1,128}`.
pub(crate) fn parse_mail_to(value: &str) -> Result<Box<str>, String> {
    let ok = (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b));
    ok.then(|| value.into())
        .ok_or_else(|| "--mail-to must match [A-Za-z0-9._:-]{1,128}".into())
}

/// #266: the inbound X6 bridge. After a completion commits, an accepted (`done`) task's result
/// summary is mailed to the operator-named session through `mailbox::send_worker_output`
/// (bounded, fenced, labelled as data). A failure is one stderr token and never fails the batch.
/// `supervisor run --mail-to` drives this same bridge.
pub(crate) struct MailBridge {
    to: String,
    cwd: Option<ledger::CanonCwd>,
}

impl MailBridge {
    pub(crate) fn new(to: Box<str>) -> Self {
        Self {
            to: to.into(),
            cwd: None,
        }
    }

    /// Before any submit or lease: the addressee must exist in the run's own cwd.
    pub(crate) fn check(&mut self, db: &Connection, cwd: &str) -> Result<(), String> {
        let own = ledger::canonical_cwd(Path::new(cwd)).map_err(|e| e.to_string())?;
        match mailbox::check_recipient(db, &self.to, &own) {
            Ok(()) => {
                self.cwd = Some(own);
                Ok(())
            }
            Err(mailbox::MailError::UnknownRecipient) => {
                Err(format!("--mail-to: no session {} in this cwd", self.to))
            }
            Err(e) => Err(format!("--mail-to: {e}")),
        }
    }

    /// Mail task `id`'s accepted output; `Ok(false)` when it is not `done` (nothing to mail).
    pub(crate) fn on_completed(
        &self,
        db: &Connection,
        path: &Path,
        id: i64,
    ) -> Result<bool, &'static str> {
        let q =
            "SELECT status, CASE WHEN length(CAST(result_json AS BLOB)) <= ?2 THEN result_json \
                 END, length(CAST(result_json AS BLOB)) > ?2 FROM ledger_tasks WHERE id=?1";
        let cap = i64::try_from(mailbox::WORKER_RESULT_READ_MAX).unwrap_or(i64::MAX);
        let row = db.query_row(q, rusqlite::params![id, cap], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<bool>>(2)?,
            ))
        });
        let (status, json, over) = row.map_err(|_| "mail-error")?;
        if status != TaskStatus::Done.as_str() {
            return Ok(false);
        }
        if over == Some(true) {
            return Err("too-large");
        }
        let q =
            "SELECT dispatch_id FROM ledger_events WHERE task_id=?1 AND kind='dispatch_started' \
                 AND dispatch_id IS NOT NULL ORDER BY id DESC LIMIT 1";
        let dispatch: String = db
            .query_row(q, [id], |r| r.get(0))
            .map_err(|_| "no-dispatch")?;
        let summary = json.as_deref().and_then(mailbox::worker_summary);
        let out = mailbox::WorkerOutput {
            to: &self.to,
            cwd: self.cwd.clone().ok_or("mail-error")?,
            task_id: id,
            dispatch_id: &dispatch,
            text: summary.as_deref().unwrap_or(""),
        };
        let sent = mailbox::MailStore::open_writer(path)
            .and_then(|mut w| mailbox::send_worker_output(w.conn(), &SystemClock, &out));
        sent.map(|_| true).map_err(|e| match e {
            mailbox::MailError::UnknownRecipient => "unknown-session",
            mailbox::MailError::MailboxFull => "mailbox-full",
            mailbox::MailError::RateLimited { .. } => "rate-limited",
            mailbox::MailError::DedupeConflict { .. } => "conflict",
            _ => "mail-error",
        })
    }
}

/// Whether `cwd` or an ancestor holds a `.git` entry (a directory, or a file for a worktree).
fn in_git_work_tree(cwd: &str) -> bool {
    Path::new(cwd)
        .ancestors()
        .any(|dir| dir.join(".git").exists())
}

/// A chat default fills an empty record; an explicit flag can tighten it.
#[rustfmt::skip] // compact: chela crate LOC budget
fn asked_level(
    path: &Path,
    id: &str,
    flag: Option<SandboxPreset>,
    sandbox_default: bool,
    worker: &WorkerChoice,
    err: &mut dyn Write,
    r: &SecretRedactor,
) -> Result<(Option<SandboxPreset>, Option<batch_lock::BatchLock>), SupervisorExit> {
    let cwd = std::env::current_dir().map_err(|e| e.to_string()).and_then(|cwd| ledger::canonical_cwd(&cwd).map_err(|e| e.to_string()))
        .map_err(|e| diagnostic(err, r, ExitCode::TaskFailed, &e))?;
    let home = path.parent().unwrap_or(Path::new("."));
    // Repair the home without opening the store or running startup before an early lock.
    let take_lock = |err: &mut dyn Write| {
        SessionStore::prepare_home(path).map_err(|e| diagnostic(err, r, ExitCode::TaskFailed, &format!("session store: {e}")))?;
        driver_lock(home, cwd.as_str(), id, err, r)
    };
    // Explicit sandboxes and the chat default need the lock before startup. A recorded
    // level on an unflagged resume is read below, then re-read if it needs the lock too.
    let mut lock = (sandbox_default || (*worker == WorkerChoice::InProcess && flag.is_some()))
        .then(|| take_lock(err)).transpose()?;
    let read_level = |err: &mut dyn Write| batch_lock::peek_level(home, cwd.as_str(), id)
        .map_err(|e| diagnostic(err, r, ExitCode::TaskFailed, &e));
    let mut recorded = read_level(err)?;
    if lock.is_none() && *worker == WorkerChoice::InProcess && recorded.is_some() {
        lock = Some(take_lock(err)?);
        recorded = read_level(err)?;
    }
    if sandbox_default {
        return Ok((recorded.or(Some(SandboxPreset::WorkspaceWrite)), lock));
    }
    let asked = batch_lock::strictest(recorded, flag);
    if *worker != WorkerChoice::InProcess && asked.is_some_and(SandboxPreset::restricts_filesystem)
    {
        let msg = format!("batch {id} was started with a sandbox level; an external worker cannot be confined");
        return Err(diagnostic(err, r, ExitCode::TaskFailed, &msg));
    }
    if let (Some(flag), Some(kept)) = (flag, asked.filter(|_| asked != flag)) {
        let (flag, kept) = (flag.as_str(), kept.as_str());
        let _ = writeln!(err, "[chela] orchestrate {id}: this batch was started with --sandbox {kept}; --sandbox {flag} does not loosen it (use a new batch_id)");
    }
    Ok((asked, lock))
}

struct Observer {
    batch: Batch,
    max_parallel: u8,
    path: PathBuf,
    cwd: String,
    quiet: bool,
    db: Option<Connection>,
    redactor: SecretRedactor,
    previous: Option<Counts>,
    failures: u8,
    report: Option<BatchReport>,
    /// The batch driver lock (chela#256), held until the process ends.
    lock: Option<batch_lock::BatchLock>,
    /// #266: the `--mail-to` bridge, when the operator asked for one.
    bridge: Option<MailBridge>,
}

#[rustfmt::skip] // compact: chela crate LOC budget
fn driver_lock(home: &Path, cwd: &str, id: &str, err: &mut dyn Write, r: &SecretRedactor) -> Result<batch_lock::BatchLock, SupervisorExit> {
    match batch_lock::acquire(home, cwd, id) {
        Ok((file, _)) => Ok(file),
        Err(batch_lock::LockError::Busy(lock)) => Err(diagnostic(err, r, ExitCode::PolicyBlock, &format!("another chela orchestrate is driving batch {id} (lock {}); not driving", lock.display()))),
        Err(batch_lock::LockError::Io(e)) => Err(diagnostic(err, r, ExitCode::TaskFailed, &format!("cannot take the batch driver lock: {e}"))),
    }
}

impl LoopHooks for Observer {
    fn before_loop(
        &mut self,
        writer: &mut Connection,
        cwd: &str,
        label: &str,
        r: &SecretRedactor,
        err: &mut dyn Write,
        sandbox: Option<SandboxPreset>,
    ) -> Result<(), SupervisorExit> {
        let id = &self.batch.batch_id;
        let scope = Scope { cwd, id };
        // One driver per batch, taken before any ledger write (chela#256).
        let home = self.path.parent().unwrap_or(Path::new("."));
        if self.lock.is_none() {
            self.lock = Some(driver_lock(home, cwd, id, err, r)?);
        }
        let db =
            Connection::open_with_flags(&self.path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|e| diagnostic(err, r, ExitCode::TaskFailed, &e.to_string()))?;
        if let Some(bridge) = &mut self.bridge {
            (bridge.check(writer, cwd))
                .map_err(|e| diagnostic(err, r, ExitCode::PolicyBlock, &e))?;
        }
        let lock = self.lock.as_mut().expect("driver lock acquired above");
        // Recheck both records under lock: another run may have tightened them since we chose.
        let recorded =
            (lock.read_level()).map_err(|e| diagnostic(err, r, ExitCode::TaskFailed, &e))?;
        if batch_lock::strictest(sandbox, recorded) != sandbox {
            let msg = "another run asked for a stricter sandbox level; run this again";
            return Err(diagnostic(err, r, ExitCode::TaskFailed, msg));
        }
        // If we crash during submission, a resume must keep this level. A level the records
        // already hold is not copied: on a case-insensitive disk it can be another batch's.
        let appended = (lock.record_level(sandbox.filter(|_| recorded != sandbox)))
            .map_err(|e| diagnostic(err, r, ExitCode::TaskFailed, &e))?;
        let before = appended.and_then(|_| scope.rows(writer).ok());
        if let Err(mut e) = scope.submit(writer, &self.batch, label) {
            // Submit can refuse after commit. Keep the stricter level unless both reads agree.
            if let Some(len) = appended.filter(|_| {
                before.is_some_and(|before| scope.rows(writer).is_ok_and(|after| before == after))
            }) {
                if let Err(restore) = lock.restore_record(len) {
                    e.push_str(&format!("; {restore}"));
                }
            }
            return Err(diagnostic(err, r, ExitCode::PolicyBlock, &e));
        }
        self.redactor = r.clone();
        self.cwd = cwd.into();
        self.db = Some(db);
        let scope_note = if label.starts_with("exec-claude") {
            FOREIGN_SCOPE
        } else {
            NATIVE_SCOPE
        };
        let _ = writeln!(
            err,
            "[chela] orchestrate {id}: worker {label} — gate scope: {scope_note}"
        );
        let n = self.max_parallel;
        if n > 1 {
            if !self.quiet {
                let _ = writeln!(err, "[chela] orchestrate {id}: max parallel {n}");
            }
            if in_git_work_tree(cwd) {
                let _ = writeln!(err, "[chela] orchestrate {id}: warning: {n} tasks may run at once in one git checkout; keep them file-disjoint or have each task use its own branch or worktree");
            }
        }
        self.after_tick(&TickOutcome::Waiting, err)
            .map_or(Ok(()), Err)
    }

    fn after_tick(&mut self, outcome: &TickOutcome, err: &mut dyn Write) -> Option<SupervisorExit> {
        let id = &self.batch.batch_id;
        let db = self.db.as_ref()?;
        if let (Some(bridge), TickOutcome::Completed(task)) = (&self.bridge, outcome) {
            if let Err(token) = bridge.on_completed(db, &self.path, *task) {
                let _ = writeln!(
                    err,
                    "[chela] orchestrate {id}: task {task} output not mailed ({token})"
                );
            }
        }
        let scope = Scope { cwd: &self.cwd, id };
        let read = || {
            let txn = db.unchecked_transaction().map_err(|e| e.to_string())?;
            let snapshot = Snapshot::read(scope.rows(&txn)?, &txn)?;
            let exit = matches!(outcome, TickOutcome::Idle)
                .then(|| snapshot.counts.settled())
                .flatten();
            let report = exit
                .filter(|_| !snapshot.tasks.is_empty())
                .map(|_| BatchReport::read(&txn, id, &snapshot, &self.redactor))
                .transpose()
                .map_err(|e| e.to_string())?;
            Ok::<_, String>((snapshot, exit, report))
        };
        let (snapshot, exit, report) = match read() {
            Ok(data) => data,
            Err(e) => {
                self.failures += 1;
                let _ = writeln!(
                    err,
                    "[chela] orchestrate {id}: status read failed: {}",
                    safe_reason(&self.redactor, &e)
                );
                return (self.failures >= 5).then_some(SupervisorExit::Code(ExitCode::Internal));
            }
        };
        self.failures = 0;
        if snapshot.tasks.is_empty() {
            return Some(diagnostic(
                err,
                &self.redactor,
                ExitCode::Internal,
                &format!("batch {id} is empty after intake"),
            ));
        }
        if !self.quiet && (self.previous != Some(snapshot.counts) || exit.is_some()) {
            snapshot.counts.progress(id, snapshot.tasks.len(), err);
        }
        self.previous = Some(snapshot.counts);
        let code = exit?;
        if code != ExitCode::Blocked {
            for (task, _, _) in snapshot
                .tasks
                .iter()
                .filter(|(_, status, _)| *status == "stuck")
            {
                let reason = safe_reason(
                    &self.redactor,
                    task.reason.as_deref().unwrap_or("attempts exhausted"),
                );
                let state = if task.status == TaskStatus::Blocked {
                    "blocked"
                } else {
                    "stuck"
                };
                let _ = writeln!(err, "orchestrate {id}: stuck: task {} {state} ({reason}) and no gate approval can resolve it", task.id);
            }
        }
        self.report = report;
        Some(SupervisorExit::Code(code))
    }
}

fn safe_reason(r: &SecretRedactor, s: &str) -> String {
    let safe = report_safe_text(r, s);
    safe[..safe.floor_char_boundary(chela_kernel::REASON_MAX_BYTES)].to_owned()
}

fn report_mask(r: &SecretRedactor, text: &str) -> String {
    use chela_transport::scrub::{final_mask, replace_spans};
    // Newlines and tabs take one byte in either view, so the masks found on
    // the cleaned one-line view apply directly to the text with line breaks.
    let clean = sanitize_text(text, usize::MAX);
    let spans = r.display_json_sink_spans(&clean.replace(['\n', '\t'], " "));
    let safe = if spans.is_empty() {
        text.to_owned()
    } else {
        replace_spans(&clean, spans)
    };
    final_mask(&safe).into_owned()
}

fn report_safe_text(r: &SecretRedactor, text: &str) -> String {
    let safe = sanitize_text(&r.one_line_safe(text), usize::MAX).replace(['\n', '\t'], " ");
    // Gate cleaning can turn a joiner into the space inside a configured value.
    report_mask(r, &r.one_line_safe(&safe))
}

fn report_preview(r: &SecretRedactor, text: &str) -> Option<String> {
    let safe = report_safe_text(r, text);
    (!safe.trim().is_empty())
        .then(|| crate::sessions::cap_at(&safe, chela_kernel::REASON_MAX_BYTES))
}

fn report_title(r: &SecretRedactor, spec_json: &str) -> Option<String> {
    let spec: Value = serde_json::from_str(spec_json).ok()?;
    let agent = &spec["agent"];
    // Mask the full source before selecting a line so a cross-line secret is not cut in two.
    let prompt = spec["prompt"]
        .as_str()
        .or_else(|| agent["prompt"].as_str())
        .map(|s| report_mask(r, &r.display_safe(s)));
    prompt
        .as_deref()
        .and_then(orchestrate_issues::prompt_title)
        .and_then(|s| report_preview(r, s))
        .or_else(|| {
            agent["description"]
                .as_str()
                .and_then(|s| report_preview(r, s))
        })
        .or_else(|| {
            prompt
                .as_deref()?
                .lines()
                .find_map(|s| report_preview(r, s))
        })
}

fn diagnostic(
    err: &mut dyn Write,
    r: &SecretRedactor,
    code: ExitCode,
    msg: &str,
) -> SupervisorExit {
    let _ = writeln!(err, "chela orchestrate: {}", safe_reason(r, msg));
    SupervisorExit::Code(code)
}

fn payloads(rows: &[ledger::PayloadEventRow]) -> HashMap<i64, Value> {
    rows.iter()
        .map(|e| {
            let payload = serde_json::from_str(&e.payload_json).unwrap_or_default();
            (e.id, payload)
        })
        .collect()
}

struct BatchReport {
    id: String,
    tasks: Vec<Value>,
    counts: Counts,
    elapsed_ms: Option<i64>,
    usd: Option<f64>,
    partial: bool,
    foreign: bool,
    native: bool,
    /// Rows joined by dispatch id; `None` when the store has no `mail_dispatch` table.
    mail: Option<usize>,
}

impl BatchReport {
    fn read(
        db: &Connection,
        id: &str,
        snapshot: &Snapshot,
        r: &SecretRedactor,
    ) -> Result<Self, LedgerError> {
        let mut report = Self {
            id: r.one_line_safe(id),
            tasks: Vec::new(),
            counts: snapshot.counts,
            elapsed_ms: None,
            usd: None,
            partial: false,
            foreign: false,
            native: false,
            mail: None,
        };
        let tasks = &snapshot.tasks;
        let first = tasks.iter().map(|(task, _, _)| task.created_ms).min();
        let last = tasks.iter().try_fold(0, |max, (task, _, _)| {
            task.terminal_ms.map(|ms| max.max(ms))
        });
        report.elapsed_ms = last
            .zip(first)
            .map(|(last, first)| last.saturating_sub(first));
        for (task, status, request) in tasks {
            let pick = |p: &Value, key| r.one_line_safe(p[key].as_str().unwrap_or("unknown"));
            let events = ledger::events(db, task.id)?;
            let started_ms = events
                .iter()
                .find(|e| e.kind.is_none() && e.to_status == TaskStatus::Leased)
                .map(|e| e.at_ms);
            let payloads_for = |kind| ledger::events_of_kind(db, task.id, kind);
            let starts = payloads(&payloads_for(EventKind::DispatchStarted)?);
            let budgets = payloads(&payloads_for(EventKind::BudgetObservation)?);
            let rows = payloads_for(EventKind::GateDecision)?;
            let gates = payloads(&rows);
            // Preserve raw IDs for joins; sanitize only when projecting to the view.
            let mut dispatches = Vec::<(&str, Option<&Value>, Vec<Value>, Vec<Value>)>::new();
            for e in &events {
                let gate = gates.get(&e.id);
                let human = gate.is_some_and(|p| p["human"] == true);
                let attributed = if human {
                    gate.and_then(|p| p["approves_dispatch_id"].as_str())
                } else {
                    e.dispatch_id.as_deref()
                };
                let (start, budget) = (starts.get(&e.id), budgets.get(&e.id));
                if start.is_none() && gate.is_none() && budget.is_none() {
                    continue;
                }
                let d = attributed.unwrap_or("unknown");
                let idx = dispatches
                    .iter()
                    .position(|(id, ..)| *id == d)
                    .unwrap_or(dispatches.len());
                if idx == dispatches.len() {
                    dispatches.push((d, None, Vec::new(), Vec::new()));
                }
                let (_, started, decisions, observations) = &mut dispatches[idx];
                if start.is_some() {
                    *started = start;
                }
                if let Some(p) = gate {
                    decisions.push(json!({"event_id": e.id, "point": pick(p, "point"), "decision": pick(p, "decision"), "by": pick(p, "by"),
                        "actor": r.one_line_safe(&e.actor), "human": human, "reason": safe_reason(r, p["reason"].as_str().unwrap_or("unknown")),
                        "consumed_human_event": p["consumed_human_event"].as_i64(), "approves_dispatch_id": p["approves_dispatch_id"].as_str().map(|s| r.one_line_safe(s)),
                        "action": p["action"].as_str().map(|s| r.one_line_safe(s)), "command": p["command"].as_str().map(|s| r.one_line_safe(s)), "command_sha256": p["command_sha256"].as_str().map(|s| r.one_line_safe(s))}));
                }
                if let Some(p) = budget {
                    observations.push(json!({"event_id": e.id, "phase": pick(p, "phase"), "carved_micros": p["carved_micros"].as_u64(),
                        "reported_actual_micros": p["reported_actual_micros"].as_u64(), "partial": p["partial"].as_bool(), "overrun_micros": p["overrun_micros"].as_u64()}));
                }
            }
            let ids: Vec<&str> = dispatches.iter().map(|(id, ..)| *id).collect();
            let mail = mailbox::dispatch_mail(db, &ids).map_err(|e| match e {
                mailbox::MailError::Store(s) => LedgerError::Store(s),
                _ => LedgerError::InvalidSpec("mail join failed".into()),
            })?;
            report.mail = report
                .mail
                .or(mail.as_ref().map(|_| 0))
                .map(|n| n + mail.as_ref().map_or(0, Vec::len));
            let dispatches: Vec<_> = dispatches.into_iter().map(|(id, start, decisions, observations)| {
                let worker = start.map_or_else(|| "unknown".into(), |p| worker_label(p, r));
                let foreign = worker.starts_with("exec-claude");
                report.foreign |= foreign;
                report.native |= matches!(worker.as_str(), "in-process" | "inproc");
                let budget = if foreign { "n/a (foreign)" } else if observations.is_empty() { "not recorded" } else { "reported" };
                json!({"id": r.one_line_safe(id), "attempt": start.and_then(|p| p["attempt"].as_u64()), "worker": worker,
                    "launched": start.is_some(), "gate_decisions": decisions, "budget": budget, "budget_observations": observations,
                    "mail": mail.iter().flatten().filter(|m| m.dispatch_id == id).map(|m| json!({"id": m.mail_id, "seq": m.seq,
                        "sender": r.one_line_safe(&m.sender), "state": r.one_line_safe(&m.state)})).collect::<Vec<_>>()})
            }).collect();
            let stored = task
                .result_json
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok());
            // chela#478: only a holder's failed completion writes the reason and the result in
            // one step. `cancel`, `block`, lease exhaustion and gate denial set a reason
            // without necessarily replacing an earlier result.
            let together = task.status == TaskStatus::Failed
                && !task.reason.as_deref().is_some_and(|reason| {
                    reason == "lease_exhausted" || reason.starts_with("gate_denied:")
                });
            let title = report_title(r, &task.spec_json);
            let summary = stored.as_ref().and_then(|v| v["summary"].as_str());
            let answer = summary
                .filter(|_| task.status == TaskStatus::Done)
                .and_then(|s| report_preview(r, s));
            let detail = summary.filter(|s| together && !s.trim().is_empty());
            let cost = stored.as_ref().and_then(|v| {
                CostSummary::deserialize(v.get("cost").filter(|c| c.is_object())?).ok()
            });
            let partial = cost.as_ref().is_none_or(|c| {
                c.usd.is_none() || c.unpriced_calls > 0 || c.usage_missing_calls > 0
            });
            report.partial |= partial;
            if let Some(usd) = cost.as_ref().and_then(|c| c.usd) {
                report.usd = Some(report.usd.unwrap_or_default() + usd);
            }
            let approval = request.as_ref().and_then(|p| {
                let verdict = first_human_decision(&rows, p["point"].as_str()?, p["dispatch_id"].as_str()?);
                let command = p["command"].as_str().map(|s| r.one_line_safe(s));
                let irreversible = p["point"] == "irreversible";
                let refusal = match verdict {
                    Some("deny") => Some("a human deny verdict is already recorded"),
                    Some("malformed") => Some("the recorded human verdict is malformed"),
                    _ if irreversible => irreversible_approval_check(p, command.as_deref()).err(),
                    _ => None,
                };
                let repeat = verdict.is_none() && irreversible && refusal.is_none() && irreversible_repeat(&events, &rows, p);
                let id = task.id;
                Some(json!({"review": format!("chela tasks show {id}"), "verdict": verdict,
                    "deny": matches!(verdict, None | Some("deny")).then(|| format!("chela tasks deny {id} --reason \"<why>\"")),
                    "approve": refusal.is_none().then(|| format!("chela tasks approve {id}{}", if repeat { " --repeat" } else { "" })),
                    "not_approvable": refusal.map(|s| safe_reason(r, s))}))
            });
            report.tasks.push(json!({"id": task.id, "key": r.one_line_safe(task.dedupe_key.as_deref().unwrap_or("unknown")), "status": status,
                "attempt": task.attempt, "max_attempts": task.max_attempts, "dispatches": dispatches, "approval": approval,
                "title": title, "answer": answer,
                "created_ms": task.created_ms, "started_ms": started_ms, "ended_ms": task.terminal_ms,
                "latest_reason": task.current_reason().map(|s| safe_reason(r, s)), "latest_detail": detail.map(|s| safe_reason(r, s)), "latest_reported_cost": cost, "cost_partial": partial}));
        }
        Ok(report)
    }

    fn render_json(&self, out: &mut dyn Write) -> std::io::Result<()> {
        let mut scope = serde_json::Map::new();
        if self.native {
            scope.insert("in-process".into(), json!(NATIVE_SCOPE));
        }
        if self.foreign {
            scope.insert("exec-claude".into(), json!(FOREIGN_SCOPE));
        }
        let Counts {
            done,
            failed,
            cancelled,
            waiting,
            stuck,
            active,
            queued,
        } = self.counts;
        let view = json!({
            "batch_id": self.id, "tasks": self.tasks, "elapsed_ms": self.elapsed_ms,
            "mail": mail_line(self.mail), "gate_scope": scope,
            "totals": {"done":done, "failed":failed, "cancelled":cancelled, "waiting":waiting,
                "stuck":stuck, "active":active, "queued":queued,
                "reported_usd":self.usd, "cost_partial":self.partial},
        });
        serde_json::to_writer(&mut *out, &view)?;
        writeln!(out)
    }

    #[rustfmt::skip] // Keep the formatting calls together within the LOC budget.
    fn render(&self, out: &mut dyn Write) -> std::io::Result<()> {
        writeln!(out, "== report {} ==", self.id)?;
        let partial = |yes| if yes { " (partial)" } else { "" };
        fn text(v: &Value) -> &str { v.as_str().unwrap_or("unknown") }
        fn number(v: &Value) -> String { v.as_u64().map_or_else(|| "unknown".into(), |n| n.to_string()) }
        fn items(v: &Value) -> impl Iterator<Item = &Value> { v.as_array().into_iter().flatten() }
        for t in &self.tasks {
            writeln!(out, "{} #{} {} attempts {}/{}", text(&t["key"]), t["id"], text(&t["status"]), t["attempt"], t["max_attempts"])?;
            for d in items(&t["dispatches"]) {
                let worker = if d["launched"] == true { text(&d["worker"]) } else { "not launched" };
                writeln!(out, "  dispatch {} ({worker}) attempt {} · budget: {}", text(&d["id"]), number(&d["attempt"]), text(&d["budget"]))?;
                for g in items(&d["gate_decisions"]) {
                    let human_id = if g["human"] == true { format!(" · human event {}", g["event_id"]) } else { String::new() };
                    writeln!(out, "    gate {} {} (by {}){human_id}", text(&g["point"]), text(&g["decision"]), text(&g["by"]))?;
                    if let Some(command) = g["command"].as_str() {
                        writeln!(out, "      irreversible {} {command} (sha256 {})", text(&g["action"]), text(&g["command_sha256"]))?;
                    }
                    if let Some(event) = g["consumed_human_event"].as_i64() {
                        writeln!(out, "      consumed human event {event}")?;
                    }
                }
                for m in items(&d["mail"]) {
                    writeln!(out, "    mail #{} seq {} from {} ({})", m["id"], m["seq"], text(&m["sender"]), text(&m["state"]))?;
                }
                for b in items(&d["budget_observations"]) {
                    writeln!(out, "    budget observation {}: reported actual micros {}", text(&b["phase"]), number(&b["reported_actual_micros"]))?;
                }
            }
            if let Some(reason) = t["latest_reason"].as_str() {
                let detail = t["latest_detail"].as_str().map(|d| format!(" — {d}")).unwrap_or_default();
                writeln!(out, "  latest reason: {reason}{detail}")?;
            }
            let cost = &t["latest_reported_cost"];
            if !cost.is_null() {
                writeln!(out, "  latest cost (reported): {} · tokens {}/{}{}", usd(cost["usd"].as_f64()), cost["input_tokens"], cost["output_tokens"], partial(t["cost_partial"] == true))?;
            }
            let a = &t["approval"];
            if !a.is_null() {
                writeln!(out, "  review: {}", text(&a["review"]))?;
                if let Some(cmd) = a["approve"].as_str() { writeln!(out, "  approve: {cmd}")?; }
                else { writeln!(out, "  (not approvable: {})", text(&a["not_approvable"]))?; }
                if let Some(cmd) = a["deny"].as_str() {
                    let recovery = if a["verdict"] == "deny" { " (recovery)" } else { "" };
                    writeln!(out, "  deny{recovery}: {cmd}")?;
                }
            }
        }
        let Counts { done, failed, cancelled, waiting, stuck, active, queued } = self.counts;
        let elapsed = self.elapsed_ms.map_or_else(|| "n/a (unsettled)".into(), |ms| format!("{ms} ms (ledger span)"));
        writeln!(out, "totals: {done} done · {failed} failed · {cancelled} cancelled · {waiting} waiting · {stuck} stuck · {active} active · {queued} queued · reported usd {}{} · elapsed {elapsed}", usd(self.usd), partial(self.partial))?;
        if self.native { writeln!(out, "gate scope (in-process): {NATIVE_SCOPE}")?; }
        if self.foreign { writeln!(out, "gate scope (exec-claude): {FOREIGN_SCOPE}")?; }
        writeln!(out, "{}", mail_line(self.mail))
    }
}

fn usd(n: Option<f64>) -> String {
    n.map_or_else(
        || "unknown".into(),
        |n| {
            format!("{n:.6}")
                .trim_end_matches('0')
                .trim_end_matches('.')
                .into()
        },
    )
}

pub(crate) fn run(options: OrchestrateOptions) -> SupervisorExit {
    if let OrchestrateOptions::Help = options {
        if std::io::stdout().is_terminal() {
            chela_transport::fprint!("{}", crate::terminal_ux::short_help());
        } else {
            chela_transport::fprint!(
                "{}",
                crate::terminal_ux::full_help(crate::USAGE, crate::LOGIN_JSON_HELP)
            );
        }
        return SupervisorExit::Code(ExitCode::Clean);
    }
    let mut err = chela_transport::scrub::FinalMaskWriter::new(std::io::stderr());
    let mut out = chela_transport::scrub::FinalMaskWriter::new(std::io::stdout().lock());
    let pattern = chela_kernel::secrets::redactor_with_env(&HashMap::new(), std::env::vars_os());
    let (report, exit, redactor, json) = match options {
        OrchestrateOptions::Batch {
            source,
            worker,
            bin,
            quiet,
            gate_file,
            max_parallel,
            mail_to,
            no_commands,
            sandbox,
            sandbox_default,
        } => {
            // Inherited by every child; this process runs no model tools.
            if no_commands {
                std::env::set_var(chela_tools::NO_COMMANDS_ENV, "1");
            }
            if std::env::var_os(chela_tools::NO_COMMANDS_ENV).is_some() {
                if let Some(why) = crate::protected_folder::refusal() {
                    let code = crate::protected_folder::CODE;
                    let _ = writeln!(err, "chela orchestrate: {code}: {why}");
                    return SupervisorExit::ProtectedFolder;
                }
            }
            let batch = match &source {
                Source::File(path) => {
                    load_batch(path, &worker).map_err(|e| format!("{}: {e}", path.display()))
                }
                Source::Issues(i) => intake(i, &worker, gate_file.as_deref(), &pattern, &mut err),
            };
            let batch = match batch {
                Ok(batch) => batch,
                Err(msg) => return diagnostic(&mut err, &pattern, ExitCode::PolicyBlock, &msg),
            };
            let path = SessionStore::default_path();
            let id = &batch.batch_id;
            #[rustfmt::skip]
            let (sandbox, lock) = match asked_level(&path, id, sandbox, sandbox_default, &worker, &mut err, &pattern) {
                Ok(level) => level,
                Err(exit) => return exit,
            };
            let mut options = SupervisorCliOptions::for_batch(&batch.batch_id, worker, bin)
                .with_parallel(max_parallel)
                .with_sandbox(sandbox);
            match gate_file
                .as_deref()
                .map(chela_kernel::gate_rules::load_rules)
            {
                None => {
                    let _ = writeln!(
                        err,
                        "[chela] orchestrate {id}: gate: default (no --gate-file)"
                    );
                    if gate_file_used_before(id) {
                        warn_resume_differs(&mut err, "this batch used a gate file before; resuming without --gate-file applies the default gate to new dispatches");
                    }
                }
                Some(Ok(rules)) => {
                    let (n, id_str) = (
                        rules.len(),
                        chela_kernel::gate::Gate::id(&rules).to_string(),
                    );
                    let plural = if n == 1 { "" } else { "s" };
                    let _ = writeln!(
                        err,
                        "[chela] orchestrate {id}: gate {id_str} ({n} rule{plural})"
                    );
                    options = options.with_gate(rules);
                }
                Some(Err(e)) => return diagnostic(&mut err, &pattern, ExitCode::PolicyBlock, &e),
            }
            let mut hooks = Observer {
                batch,
                max_parallel,
                path,
                cwd: String::new(),
                quiet,
                db: None,
                redactor: pattern,
                previous: None,
                failures: 0,
                report: None,
                lock,
                bridge: mail_to.map(MailBridge::new),
            };
            let exit = supervisor_cli::run_hooked(options, &mut hooks);
            if exit == SupervisorExit::Signal {
                return exit;
            }
            (hooks.report, exit, hooks.redactor, false)
        }
        OrchestrateOptions::List { json } => {
            let r = chela_kernel::secrets::load_secrets(None).map_or(pattern, |s| s.redactor);
            let list = match list_only(&SessionStore::default_path(), &r, &mut err) {
                Ok(list) => list,
                Err(e) => return diagnostic(&mut err, &r, ExitCode::TaskFailed, &e),
            };
            return match list.render(json, &mut out) {
                Ok(()) => SupervisorExit::Code(ExitCode::Clean),
                Err(e) => diagnostic(&mut err, &r, ExitCode::Internal, &e.to_string()),
            };
        }
        OrchestrateOptions::Help => unreachable!(),
        OrchestrateOptions::Report { id, json } => {
            let r = chela_kernel::secrets::load_secrets(None).map_or(pattern, |s| s.redactor);
            match report_only(&SessionStore::default_path(), &id, &r, &mut err) {
                Ok(report) => (Some(report), SupervisorExit::Code(ExitCode::Clean), r, json),
                Err(exit) => return exit,
            }
        }
    };
    if let Some(report) = report {
        let rendered = if json {
            report.render_json(&mut out)
        } else {
            report.render(&mut out)
        };
        if let Err(e) = rendered {
            return diagnostic(&mut err, &redactor, ExitCode::Internal, &e.to_string());
        }
    }
    exit
}

const BATCH_LIST_LIMIT: usize = 200;

#[derive(Default, serde::Serialize)]
struct BatchList {
    batches: Vec<Value>,
    truncated: bool,
}

impl BatchList {
    #[rustfmt::skip]
    fn render(&self, json: bool, out: &mut dyn Write) -> std::io::Result<()> {
        if json {
            serde_json::to_writer(&mut *out, self)?;
            return writeln!(out);
        }
        for batch in &self.batches {
            let id = batch["batch_id"].as_str().unwrap_or_default();
            if let Some(error) = batch["error"].as_str() {
                writeln!(out, "{id}: error: {error}")?;
                continue;
            }
            let counts = &batch["counts"];
            writeln!(out, "{id}: {} tasks · {} done · {} failed · {} cancelled · {} waiting · {} stuck · {} active · {} queued · created_ms {} · updated_ms {}",
                batch["tasks"], counts["done"], counts["failed"], counts["cancelled"], counts["waiting"], counts["stuck"], counts["active"], counts["queued"], batch["created_ms"], batch["updated_ms"])?;
        }
        let count = self.batches.len();
        let noun = if count == 1 { "batch" } else { "batches" };
        if self.truncated {
            writeln!(out, "list truncated to {count} {noun}")?;
        }
        writeln!(out, "{count} {noun}")
    }
}

fn read_cwd() -> Result<ledger::CanonCwd, String> {
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    ledger::canonical_cwd(&cwd).map_err(|e| e.to_string())
}

fn list_only(path: &Path, r: &SecretRedactor, err: &mut dyn Write) -> Result<BatchList, String> {
    let cwd = read_cwd()?;
    let mut list = BatchList::default();
    if !path.is_file() {
        return Ok(list);
    }
    let db = open_read_only(path).map_err(|e| e.to_string())?;
    let txn = db.unchecked_transaction().map_err(|e| e.to_string())?;
    if !ledger::tables_present(&txn).map_err(|e| e.to_string())? {
        return Ok(list);
    }
    let read = || -> rusqlite::Result<Vec<Option<String>>> {
        let mut stmt = txn.prepare(
            "SELECT batch_id FROM ledger_tasks WHERE cwd=?1 AND batch_id IS NOT NULL \
             GROUP BY batch_id ORDER BY MIN(created_ms) DESC, batch_id LIMIT ?2",
        )?;
        let rows = stmt.query_map((cwd.as_str(), BATCH_LIST_LIMIT + 1), |row| {
            // Tasks are looked up by a text id, so an id of another type would match none.
            Ok(row.get_ref(0)?.as_str().ok().map(str::to_owned))
        })?;
        rows.collect()
    };
    let raw_ids = read().map_err(|e| e.to_string())?;
    list.truncated = raw_ids.len() > BATCH_LIST_LIMIT;
    let unreadable = raw_ids.iter().filter(|id| id.is_none()).count();
    if unreadable != 0 {
        let what = if unreadable == 1 {
            "batch with an unreadable id was"
        } else {
            "batches with unreadable ids were"
        };
        let at_least = if list.truncated { "at least " } else { "" };
        let _ = writeln!(
            err,
            "chela orchestrate: {at_least}{unreadable} {what} left out"
        );
    }
    for id in raw_ids.into_iter().flatten().take(BATCH_LIST_LIMIT) {
        let read_batch = || {
            let filter = ListFilter {
                cwd: Some(cwd.as_str().into()),
                batch_id: Some(id.clone()),
                limit: 1000,
                ..ListFilter::default()
            };
            let rows = ledger::list(&txn, &filter).map_err(|e| e.to_string())?;
            if rows.len() == 1000 {
                return Err("batch exceeds the complete read limit".into());
            }
            Snapshot::read(rows, &txn)
        };
        let shown = r.one_line_safe(&id);
        list.batches.push(match read_batch() {
            Ok(snapshot) => {
                let tasks = &snapshot.tasks;
                json!({"batch_id": shown, "tasks": tasks.len(), "counts": snapshot.counts,
                    "created_ms": tasks.iter().map(|(t, ..)| t.created_ms).min(),
                    "updated_ms": tasks.iter().map(|(t, ..)| t.updated_ms).max()})
            }
            Err(e) => json!({"batch_id": shown, "error": safe_reason(r, &e)}),
        });
    }
    Ok(list)
}

fn report_only(
    path: &Path,
    id: &str,
    r: &SecretRedactor,
    err: &mut dyn Write,
) -> Result<BatchReport, SupervisorExit> {
    let mut fail = |msg: String| diagnostic(err, r, ExitCode::TaskFailed, &msg);
    let cwd = read_cwd().map_err(&mut fail)?;
    let scope = Scope {
        cwd: cwd.as_str(),
        id,
    };
    if let Some(e) = chela_context::store::refused_home(path) {
        return Err(fail(e.to_string()));
    }
    if !path.is_file() {
        let path = path.display();
        return Err(fail(format!("no session store at {path}")));
    }
    let db = open_read_only(path).map_err(|e| fail(e.to_string()))?;
    let txn = db
        .unchecked_transaction()
        .map_err(|e| fail(e.to_string()))?;
    if !ledger::tables_present(&txn).map_err(|e| fail(e.to_string()))? {
        let path = path.display();
        return Err(fail(format!("no complete task ledger in {path}")));
    }
    let rows = scope.rows(&txn).map_err(&mut fail)?;
    if rows.is_empty() {
        return Err(fail(format!("no such batch {id} in this cwd")));
    }
    if rows.iter().any(|row| row.batch_id.as_deref() != Some(id)) {
        let queue = scope.queue();
        let msg = format!("queue {queue} holds rows from outside batch {id}");
        return Err(diagnostic(err, r, ExitCode::PolicyBlock, &msg));
    }
    let snapshot = Snapshot::read(rows, &txn).map_err(&mut fail)?;
    BatchReport::read(&txn, id, &snapshot, r).map_err(|e| fail(e.to_string()))
}

/// chela#281: the text of `--report ID` for the REPL; the failure is the diagnostic text.
pub(crate) fn report_text(id: &str, r: &SecretRedactor) -> Result<String, String> {
    if !valid_id(id) {
        return Err("batch id must match [A-Za-z0-9._-]{1,64}".into());
    }
    let mut err = Vec::new();
    let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_string();
    match report_only(&SessionStore::default_path(), id, r, &mut err) {
        Ok(report) => {
            let mut out = Vec::new();
            report.render(&mut out).map_err(|e| e.to_string())?;
            Ok(text(&out))
        }
        Err(_) => Err(text(&err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chela_kernel::{
        capability::{Capabilities, Ceiling, Enforces, Granted, PolicyLevel},
        interrupt::CancellationToken,
        supervisor::SupervisorConfig,
        worker::{Collected, InstantClock, Job, Liveness, Worker, WorkerError},
    };
    use std::{
        sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        time::{Duration, Instant},
    };

    #[test]
    fn orchestrate_help_wins_without_consuming_a_report_id() {
        use crate::Cli;
        let parse_cli = |args: &[&str]| {
            let args = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
            Cli::parse_with_arm(&args, &mut None, |_, _| Ok(()))
        };
        for args in [
            ["orchestrate", "--report", "--list", "--help"],
            ["orchestrate", "-h", "--report", "--list"],
        ] {
            let parsed = parse_cli(&args);
            assert!(
                matches!(
                    parsed,
                    Ok(Cli::Help | Cli::OrchestrateBatch(OrchestrateOptions::Help))
                ),
                "{parsed:?}"
            );
        }
        assert!(
            matches!(parse("--report --help"), Ok(OrchestrateOptions::Report { id, .. }) if id == "--help")
        );
        assert!(parse_cli(&["orchestrate", "--report", "--help", "--list"]).is_err());
        assert!(matches!(
            parse_cli(&["orchestrate", "--report", "--help"]),
            Ok(Cli::Help)
        ));
    }

    #[test]
    fn report_title_skips_invisible_lines_and_marks_a_mask_safe_cut() {
        let secret = "fictional-secret-value-for-tests";
        let r = SecretRedactor::new(&HashMap::from([("TEST_KEY".into(), secret.into())]));
        let head = "é".repeat(96);
        let spec = json!({"prompt": format!("\u{200b}\n{head} {secret} tail")});
        assert_eq!(
            report_title(&r, &spec.to_string()),
            Some(format!("{head} …"))
        );
    }

    #[test]
    fn report_answer_omits_blanks_and_marks_a_mask_safe_cut() {
        let f = Fixture::new();
        assert_eq!(f.drive("done").0, SupervisorExit::Code(ExitCode::Clean));
        let db = f.db();
        let mut snapshot = Snapshot::read(f.scope().rows(&db).unwrap(), &db).unwrap();
        let secret = "fictional-secret-value-for-tests";
        let r = SecretRedactor::new(&HashMap::from([("TEST_KEY".into(), secret.into())]));
        let head = "é".repeat(96);
        for (summary, expected) in [
            (" \t\u{200b}".into(), Value::Null),
            (format!("{head} {secret} tail"), json!(format!("{head} …"))),
        ] {
            snapshot.tasks[0].0.result_json = Some(json!({"summary": summary}).to_string());
            let report = BatchReport::read(&db, "batch", &snapshot, &r).unwrap();
            assert_eq!(report.tasks[0]["answer"], expected);
        }
    }

    fn cleaned_value_fixture() -> SecretRedactor {
        SecretRedactor::new(&HashMap::from([(
            "TEST_KEY".into(),
            "fictional-value for-tests".into(),
        )]))
    }

    #[test]
    fn report_title_masks_a_value_formed_by_gate_cleaning() {
        let r = cleaned_value_fixture();
        let spec = json!({"prompt": "Title: fictional-value\u{200d}for-tests"});
        assert_eq!(
            report_title(&r, &spec.to_string()).as_deref(),
            Some("Title: [REDACTED:TEST_KEY]")
        );
    }

    #[test]
    fn report_answer_masks_a_value_formed_by_gate_cleaning() {
        let f = Fixture::new();
        assert_eq!(f.drive("done").0, SupervisorExit::Code(ExitCode::Clean));
        let db = f.db();
        let mut snapshot = Snapshot::read(f.scope().rows(&db).unwrap(), &db).unwrap();
        snapshot.tasks[0].0.result_json =
            Some(json!({"summary": "Answer: fictional-value\u{200d}for-tests"}).to_string());
        let report = BatchReport::read(&db, "batch", &snapshot, &cleaned_value_fixture()).unwrap();
        assert_eq!(report.tasks[0]["answer"], "Answer: [REDACTED:TEST_KEY]");
    }

    #[test]
    fn safe_reason_masks_a_value_formed_by_gate_cleaning() {
        assert_eq!(
            safe_reason(
                &cleaned_value_fixture(),
                "Reason: fictional-value\u{200d}for-tests"
            ),
            "Reason: [REDACTED:TEST_KEY]"
        );
    }

    #[test]
    fn report_preview_masks_an_unregistered_docker_token_before_the_cut() {
        let r = SecretRedactor::new(&HashMap::new());
        let head = format!("{} ", "x".repeat(179));
        let text = format!("{head}dckr_pat_Fake0123456789abcDEFghiJK tail");
        assert_eq!(r.one_line_safe(&text), text);
        assert_eq!(report_preview(&r, &text), Some(format!("{head}…")));
    }

    #[test]
    fn report_title_ignores_later_title_lines_in_handwritten_prompts() {
        let r = SecretRedactor::new(&HashMap::new());
        let spec = json!({"prompt": "Handwritten prompt\nTitle: x"});
        assert_eq!(
            report_title(&r, &spec.to_string()).as_deref(),
            Some("Handwritten prompt")
        );
    }

    #[test]
    fn single_batch_uses_singular() {
        let list = BatchList {
            batches: vec![json!({"batch_id": "one", "error": "test"})],
            truncated: false,
        };
        let mut out = Vec::new();
        list.render(false, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap().lines().last(),
            Some("1 batch")
        );
    }

    #[test]
    fn report_title_prefers_the_agent_description_to_the_prompt() {
        let r = SecretRedactor::new(&HashMap::new());
        let spec = json!({"agent": {"subagent_type": "writer", "description": "Write the docs", "prompt": "Task instructions"}});
        assert_eq!(
            report_title(&r, &spec.to_string()).as_deref(),
            Some("Write the docs")
        );
        let mut spec = spec;
        spec["agent"]["description"] = json!(" \t");
        assert_eq!(
            report_title(&r, &spec.to_string()).as_deref(),
            Some("Task instructions")
        );
    }

    #[test]
    fn report_title_masks_secrets_before_selecting_a_line() {
        let r = SecretRedactor::new(&HashMap::from([(
            "test-secret".into(),
            "secret-prefix\nsecret-suffix".into(),
        )]));
        let spec = json!({"prompt": "Work on secret-prefix\nsecret-suffix\nMore instructions"});
        assert_eq!(
            report_title(&r, &spec.to_string()).as_deref(),
            Some("Work on [REDACTED:test-secret]")
        );
    }

    #[test]
    fn report_title_masks_the_cleaned_prompt_before_selecting_a_line() {
        let r = cleaned_value_fixture();
        let spec = json!({"prompt": "Work on fictional-value\nfor-tests\nMore instructions"});
        assert_eq!(
            report_title(&r, &spec.to_string()).as_deref(),
            Some("Work on [REDACTED:TEST_KEY]")
        );
    }

    #[test]
    fn report_title_is_none_for_blank_or_malformed_input() {
        let r = SecretRedactor::new(&HashMap::new());
        for spec in [
            "{",
            "{}",
            r#"{"prompt":"\n \t","title":"Ignore the legacy key"}"#,
            r#"{"prompt":"\u0000"}"#,
            r#"{"agent":{"description":" \t","prompt":"\n"}}"#,
        ] {
            assert_eq!(report_title(&r, spec), None, "{spec}");
        }
    }

    #[test]
    fn list_leaves_out_an_unreadable_batch_id_and_lists_the_rest() {
        use rusqlite::params;
        let _lock = crate::tests::test_env_lock();
        let cwd = ledger::canonical_cwd(&std::env::current_dir().unwrap())
            .unwrap()
            .as_str()
            .to_owned();
        let fx = Fixture::new();
        let mut db = fx.db();
        Ledger::new(&mut db, &SystemClock)
            .submit(
                &NewTask {
                    cwd: cwd.clone(),
                    queue: "orchestrate:good".into(),
                    batch_id: Some("good".into()),
                    dedupe_key: Some("k".into()),
                    spec_json: "{}".into(),
                    max_attempts: 1,
                },
                "test",
            )
            .unwrap();
        // The second id is valid text, but it is stored as a blob.
        for (key, bad) in [("k1", b"bad\xff".to_vec()), ("k2", b"badblob".to_vec())] {
            db.execute(
                "INSERT INTO ledger_tasks (cwd, queue, batch_id, dedupe_key, spec_json, status, attempt, max_attempts, created_ms, updated_ms) \
                 VALUES (?1, ?2, ?3, ?4, '{}', 'queued', 0, 1, 1, 1)",
                params![cwd, "orchestrate:bad", bad, key],
            )
            .unwrap();
        }
        drop(db);
        let r = SecretRedactor::new(&HashMap::new());
        let mut err = Vec::new();
        let list = list_only(&fx.path(), &r, &mut err).unwrap();
        let mut out = Vec::new();
        list.render(false, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        let err = String::from_utf8(err).unwrap();
        assert!(out.contains("good: 1 tasks"), "{out}");
        assert!(!out.contains("bad"), "{out}");
        assert!(
            err.contains("2 batches with unreadable ids were left out"),
            "{err}"
        );
        assert!(
            !err.as_bytes().contains(&0xff),
            "raw id bytes leaked: {err:?}"
        );
    }

    fn list_cwd() -> String {
        ledger::canonical_cwd(&std::env::current_dir().unwrap())
            .unwrap()
            .as_str()
            .to_owned()
    }

    fn insert_readable_batch(db: &Connection, cwd: &str, id: &str, created_ms: i64) {
        db.execute(
            "INSERT INTO ledger_tasks (cwd, queue, batch_id, spec_json, status, attempt, max_attempts, created_ms, updated_ms) \
             VALUES (?1, 'orchestrate:list', ?2, '{}', 'queued', 0, 1, ?3, ?3)",
            rusqlite::params![cwd, id, created_ms],
        )
        .unwrap();
    }

    fn insert_unreadable_batch(db: &Connection, cwd: &str, id: &[u8], key: &str, created_ms: i64) {
        db.execute(
            "INSERT INTO ledger_tasks (cwd, queue, batch_id, dedupe_key, spec_json, status, attempt, max_attempts, created_ms, updated_ms) \
             VALUES (?1, 'orchestrate:list', ?2, ?3, '{}', 'queued', 0, 1, ?4, ?4)",
            rusqlite::params![cwd, id, key, created_ms],
        )
        .unwrap();
    }

    fn render_list(list: &BatchList, err: &[u8]) -> (String, String) {
        let mut out = Vec::new();
        list.render(false, &mut out).unwrap();
        (
            String::from_utf8(out).unwrap(),
            String::from_utf8(err.to_vec()).unwrap(),
        )
    }

    #[test]
    fn list_truncation_counts_only_the_rows_it_read_and_names_the_shown_count() {
        let _lock = crate::tests::test_env_lock();
        let cwd = list_cwd();
        let fx = Fixture::new();
        let db = fx.db();
        for i in 1..=199 {
            insert_readable_batch(&db, &cwd, &format!("b{i:03}"), i);
        }
        insert_unreadable_batch(&db, &cwd, b"bad\x01", "k1", 1_001);
        insert_unreadable_batch(&db, &cwd, b"bad\x02", "k2", 1_002);
        // Older than every row above: outside the 201-row read, so the read count is
        // incomplete and the report must say "at least".
        insert_unreadable_batch(&db, &cwd, b"bad\x03", "k3", 0);
        drop(db);
        let r = SecretRedactor::new(&HashMap::new());
        let mut err = Vec::new();
        let list = list_only(&fx.path(), &r, &mut err).unwrap();
        let (out, err) = render_list(&list, &err);
        assert_eq!(list.batches.len(), 199);
        assert_eq!(out.lines().last(), Some("199 batches"), "{out}");
        assert!(
            out.contains("list truncated to 199 batches"),
            "the truncated line must name the batches shown: {out}"
        );
        assert!(
            err.contains("chela orchestrate: at least 2 batches with unreadable ids were left out"),
            "the count covers only the rows read: {err}"
        );
        assert!(
            !err.as_bytes().contains(&0x01),
            "raw id bytes leaked: {err:?}"
        );
    }

    #[test]
    fn list_treats_a_text_batch_id_with_broken_utf8_as_unreadable() {
        let _lock = crate::tests::test_env_lock();
        let cwd = list_cwd();
        let fx = Fixture::new();
        let db = fx.db();
        insert_readable_batch(&db, &cwd, "good", 0);
        db.execute(
            "INSERT INTO ledger_tasks (cwd, queue, batch_id, dedupe_key, spec_json, status, attempt, max_attempts, created_ms, updated_ms) \
             VALUES (?1, 'orchestrate:list', CAST(x'626164ff' AS TEXT), 'k1', '{}', 'queued', 0, 1, 1, 1)",
            rusqlite::params![cwd],
        )
        .unwrap();
        drop(db);
        let r = SecretRedactor::new(&HashMap::new());
        let mut err = Vec::new();
        let list = list_only(&fx.path(), &r, &mut err).unwrap();
        let (out, err) = render_list(&list, &err);
        assert!(out.contains("good: 1 tasks"), "{out}");
        assert!(!out.contains("bad"), "{out}");
        assert_eq!(
            err,
            "chela orchestrate: 1 batch with an unreadable id was left out\n"
        );
        assert!(
            !err.as_bytes().contains(&0xff),
            "raw id bytes leaked: {err:?}"
        );
    }

    #[test]
    fn list_reports_one_unreadable_batch_id_in_the_singular() {
        let _lock = crate::tests::test_env_lock();
        let cwd = list_cwd();
        let fx = Fixture::new();
        let db = fx.db();
        insert_unreadable_batch(&db, &cwd, b"badblob", "k1", 1);
        drop(db);
        let r = SecretRedactor::new(&HashMap::new());
        let mut err = Vec::new();
        let list = list_only(&fx.path(), &r, &mut err).unwrap();
        let (out, err) = render_list(&list, &err);
        assert_eq!(out, "0 batches\n");
        assert_eq!(
            err,
            "chela orchestrate: 1 batch with an unreadable id was left out\n"
        );
    }

    #[test]
    fn list_limit_holds_with_and_without_unreadable_ids() {
        let _lock = crate::tests::test_env_lock();
        let cwd = list_cwd();
        let r = SecretRedactor::new(&HashMap::new());

        let at_limit = Fixture::new();
        let db = at_limit.db();
        for i in 0..200 {
            insert_readable_batch(&db, &cwd, &format!("b{i:03}"), i);
        }
        drop(db);
        let mut err = Vec::new();
        let list = list_only(&at_limit.path(), &r, &mut err).unwrap();
        let (out, err) = render_list(&list, &err);
        assert!(!list.truncated);
        assert_eq!(list.batches.len(), 200);
        assert!(!out.contains("truncated"), "{out}");
        assert!(err.is_empty(), "{err}");

        let over_limit = Fixture::new();
        let db = over_limit.db();
        for i in 0..201 {
            insert_readable_batch(&db, &cwd, &format!("b{i:03}"), i);
        }
        drop(db);
        let mut err = Vec::new();
        let list = list_only(&over_limit.path(), &r, &mut err).unwrap();
        let (out, err) = render_list(&list, &err);
        assert!(list.truncated);
        assert_eq!(list.batches.len(), 200);
        assert!(out.contains("list truncated to 200 batches"), "{out}");
        assert_eq!(out.lines().last(), Some("200 batches"), "{out}");
        assert!(err.is_empty(), "{err}");

        let with_unreadable = Fixture::new();
        let db = with_unreadable.db();
        for i in 0..200 {
            insert_readable_batch(&db, &cwd, &format!("b{i:03}"), i);
        }
        insert_unreadable_batch(&db, &cwd, b"bad\xff", "k1", 1_000);
        drop(db);
        let mut err = Vec::new();
        let list = list_only(&with_unreadable.path(), &r, &mut err).unwrap();
        let (out, err) = render_list(&list, &err);
        assert!(list.truncated);
        // 201 rows read: one unreadable and 200 readable, and the readable cap is 200.
        assert_eq!(list.batches.len(), 200);
        assert!(out.contains("list truncated to 200 batches"), "{out}");
        assert!(
            err.contains("chela orchestrate: at least 1 batch with an unreadable id was left out"),
            "{err}"
        );
    }

    struct Fixture {
        dir: tempfile::TempDir,
        cwd: String,
        dispatches: AtomicUsize,
        granted: AtomicBool,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let cwd = dir.path().canonicalize().unwrap().to_str().unwrap().into();
            let this = Self {
                dir,
                cwd,
                dispatches: AtomicUsize::new(0),
                granted: AtomicBool::new(false),
            };
            chela_context::store::ensure_schema(&this.db()).unwrap();
            this
        }
        fn path(&self) -> PathBuf {
            self.dir.path().join("db")
        }
        fn db(&self) -> Connection {
            Connection::open(self.path()).unwrap()
        }
        fn scope(&self) -> Scope<'_> {
            Scope {
                cwd: &self.cwd,
                id: "batch",
            }
        }
        fn observer(&self) -> Observer {
            Observer {
                batch: serde_json::from_str(
                    r#"{"batch_id":"batch", "tasks":[{"key":"a", "spec":{}}]}"#,
                )
                .unwrap(),
                max_parallel: 1,
                path: self.path(),
                cwd: self.cwd.clone(),
                quiet: false,
                db: None,
                redactor: SecretRedactor::new(&HashMap::new()),
                previous: None,
                failures: 0,
                report: None,
                lock: None,
                bridge: None,
            }
        }
        fn drive(&self, mode: &'static str) -> (SupervisorExit, String, String) {
            let mut observer = self.observer();
            let mut writer = self.db();
            let mut err = Vec::new();
            let r = observer.redactor.clone();
            observer
                .before_loop(&mut writer, &self.cwd, "in-process", &r, &mut err, None)
                .unwrap();
            let opts = SupervisorCliOptions::for_batch("batch", WorkerChoice::InProcess, None);
            let cfg = SupervisorConfig {
                cwd: self.cwd.clone(),
                queue: self.scope().queue(),
                owner: "test".into(),
                lease_ttl_ms: 3000,
                heartbeat_every_ms: 1000,
            };
            let ceiling = Ceiling::new(
                Capabilities {
                    tools: Default::default(),
                    policy: PolicyLevel::AllowAll,
                    policy_explicit: true,
                    profile: None,
                    trusted_paths: vec![],
                    task_state_root: None,
                    ping_reply_root: None,
                    sandbox: None,
                    gh_flags: vec![],
                    tmux_flags: vec![],
                    approval_tools: Default::default(),
                    attended: false,
                    subscription_auth: false,
                    session_id: None,
                },
                str::to_owned,
            );
            let cadence = InstantClock::new();
            let token = CancellationToken::new();
            let exit = supervisor_cli::run_loop(
                &opts,
                writer,
                &ceiling,
                Injected { fx: self, mode },
                cfg,
                &cadence,
                &token,
                &cadence,
                Duration::from_secs(1),
                &r,
                &mut err,
                Some("in-process".into()),
                &mut observer,
            );
            let mut out = Vec::new();
            observer.report.unwrap().render(&mut out).unwrap();
            (
                exit,
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            )
        }
        fn verdict(&self, allow: bool) {
            let args = if allow {
                vec!["approve", "1"]
            } else {
                vec!["deny", "1", "--reason", "no"]
            };
            let opts = crate::tasks_cli::TasksOptions::parse(
                &args.into_iter().map(str::to_owned).collect::<Vec<_>>(),
            )
            .unwrap();
            assert_eq!(
                crate::tasks_cli::run_with(
                    &opts,
                    &self.path(),
                    &self.cwd,
                    &self.observer().redactor,
                    &mut Vec::new(),
                    &mut Vec::new()
                ),
                ExitCode::Clean
            );
        }
    }

    struct Injected<'a> {
        fx: &'a Fixture,
        mode: &'static str,
    }
    impl Worker for Injected<'_> {
        type Handle = ();
        fn kind(&self) -> &'static str {
            "inproc"
        }
        fn enforces(&self) -> Enforces {
            Enforces::ALL
        }
        fn dispatch(&mut self, job: &Job, _: Granted) -> Result<(), WorkerError> {
            self.fx.dispatches.fetch_add(1, SeqCst);
            self.fx
                .granted
                .store(job.irreversible_grant.is_some(), SeqCst);
            Ok(())
        }
        fn heartbeat(&mut self, _: &()) -> Liveness {
            Liveness::Exited
        }
        fn cancel(&mut self, _: &()) -> Result<(), WorkerError> {
            Ok(())
        }
        fn collect(&mut self, _: &()) -> Collected {
            let requests = if matches!(self.mode, "gate" | "unapprovable")
                && !self.fx.granted.load(SeqCst)
            {
                vec![
                    json!({"tool":"bash", "action":"git_push", "command":"git push origin topic", "approvable": self.mode == "gate"}),
                ]
            } else {
                vec![]
            };
            let (status, reason, code) = if self.mode == "generic" {
                ("blocked", "awaiting_approval:7", 7)
            } else {
                ("completed", "done", 0)
            };
            Collected::Result(serde_json::from_value(json!({ "schema": 1, "task_id":"1", "status":status,
                "exit_reason":reason, "exit_code":code, "summary":"ok", "artifacts":[], "decisions":[], "pending":[],
                "chain_depth":0, "context_pct_at_exit":0, "cost":CostSummary::ZERO, "duration_secs":0,
                "truncated":false, "persisted":false, "irreversible_requests":requests })).unwrap())
        }
    }

    fn parse(line: &str) -> Result<OrchestrateOptions, String> {
        let args: Vec<String> = line.split_whitespace().map(String::from).collect();
        OrchestrateOptions::parse(&args)
    }

    /// chela#461 V17: an argument outside the grammar is named in the error.
    #[test]
    fn an_unknown_argument_is_named() {
        for (line, word) in [("--batch f.json --model y", "--model"), ("stray", "stray")] {
            assert_eq!(
                parse(line).unwrap_err(),
                format!("chela orchestrate: unknown argument: {word}")
            );
        }
    }

    /// #266: the bridge mails only a `done` task, refuses an over-cap stored result inside SQL
    /// (nothing read, nothing mailed), names a missing dispatch, and labels a result with no
    /// readable summary; its addressee must exist in the batch's own cwd.
    #[test]
    fn mail_bridge_reads_only_a_bounded_done_result() {
        let fx = Fixture::new();
        let db = fx.db();
        let q = "INSERT INTO sessions (id, created_at, updated_at, model, cwd) VALUES (?1, 't', 't', 'm', ?2)";
        db.execute(q, ["parent", fx.cwd.as_str()]).unwrap();
        db.execute(q, ["away", "/"]).unwrap();
        let mut away = MailBridge {
            to: "away".into(),
            cwd: None,
        };
        assert_eq!(
            away.check(&db, &fx.cwd).unwrap_err(),
            "--mail-to: no session away in this cwd"
        );
        let mut bridge = MailBridge {
            to: "parent".into(),
            cwd: None,
        };
        bridge.check(&db, &fx.cwd).unwrap();
        let task = |status: &str, json: Option<String>, dispatch: &[&str]| -> i64 {
            let q = "INSERT INTO ledger_tasks (cwd, queue, spec_json, status, created_ms, \
                     updated_ms) VALUES (?1, 'q', '{}', 'queued', 1, 1)";
            db.execute(q, [&fx.cwd]).unwrap();
            let id = db.last_insert_rowid();
            let q = "INSERT INTO ledger_events (task_id, from_status, to_status, attempt, actor, \
                     at_ms, kind, dispatch_id, idempotency_key) VALUES (?1, 'queued', 'queued', 0, \
                     's', 1, 'dispatch_started', ?2, ?2)";
            for d in dispatch {
                db.execute(q, rusqlite::params![id, d]).unwrap();
            }
            let q = "UPDATE ledger_tasks SET status=?2, attempt=1, result_json=?3 WHERE id=?1";
            db.execute(q, rusqlite::params![id, status, json]).unwrap();
            id
        };
        let bodies = || -> Vec<String> {
            let mut stmt = db
                .prepare("SELECT body FROM mail_messages ORDER BY id")
                .unwrap();
            stmt.query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let path = fx.path();
        let ok = task(
            "done",
            Some(r#"{"summary":"all good"}"#.into()),
            &["d-0", "d-1"],
        );
        assert_eq!(bridge.on_completed(&db, &path, ok), Ok(true));
        let failed = task("failed", Some(r#"{"summary":"nope"}"#.into()), &["d-2"]);
        assert_eq!(bridge.on_completed(&db, &path, failed), Ok(false));
        let big = format!(
            r#"{{"summary":"x","pad":"{}"}}"#,
            "p".repeat(mailbox::WORKER_RESULT_READ_MAX)
        );
        let over = task("done", Some(big), &["d-3"]);
        assert_eq!(bridge.on_completed(&db, &path, over), Err("too-large"));
        let head = r#"{"summary":"edge","pad":""#;
        let pad = "p".repeat(mailbox::WORKER_RESULT_READ_MAX - head.len() - 2);
        let edge = task("done", Some(format!("{head}{pad}\"}}")), &["d-5"]);
        assert_eq!(
            bridge.on_completed(&db, &path, edge),
            Ok(true),
            "exactly at the cap"
        );
        let lost = task("done", Some(r#"{"summary":"x"}"#.into()), &[]);
        assert_eq!(bridge.on_completed(&db, &path, lost), Err("no-dispatch"));
        let junk = task("done", Some("{[".into()), &["d-4"]);
        assert_eq!(bridge.on_completed(&db, &path, junk), Ok(true));
        let again = bridge.on_completed(&db, &path, junk);
        assert_eq!(again, Ok(true), "a retry reuses the row");
        let got = bodies();
        assert_eq!(got.len(), 3, "{got:?}");
        assert!(
            got[0].contains(&format!("task {ok}, dispatch d-1.")),
            "newest dispatch: {got:?}"
        );
        assert!(
            got[0].ends_with(":\nall good") && got[1].ends_with(":\nedge"),
            "{got:?}"
        );
        assert!(got[2].ends_with(":\n(no summary)"), "{got:?}");
        assert!(
            got[2].contains(&format!("task {junk}, dispatch d-4")),
            "{got:?}"
        );
    }

    /// #266: `--mail-to` takes one session id, `[A-Za-z0-9._:-]{1,128}`, batch/issues only.
    #[test]
    fn mail_to_parses_one_session_id() {
        let to = |line: &str| match parse(line) {
            Ok(OrchestrateOptions::Batch { mail_to, .. }) => mail_to,
            other => panic!("{line}: {other:?}"),
        };
        assert_eq!(to("--batch f.json"), None);
        assert_eq!(
            to("--batch f.json --mail-to s-1:a.b_C").as_deref(),
            Some("s-1:a.b_C")
        );
        let long = "a".repeat(128);
        assert_eq!(
            to(&format!("--batch f.json --mail-to {long}")),
            Some(long.into())
        );
        let fixed = "chela orchestrate: --mail-to must match [A-Za-z0-9._:-]{1,128}";
        for bad in ["a/b", "x'y", "é", &"a".repeat(129)] {
            let line = format!("--batch f.json --mail-to {bad}");
            assert_eq!(parse(&line).unwrap_err(), fixed, "{bad}");
        }
        let need = "chela orchestrate: --mail-to requires a value";
        assert_eq!(parse("--batch f.json --mail-to").unwrap_err(), need);
        assert_eq!(parse("--batch f.json --mail-to --quiet").unwrap_err(), need);
        let twice = "chela orchestrate: duplicate flag --mail-to";
        assert_eq!(
            parse("--batch f.json --mail-to a --mail-to b").unwrap_err(),
            twice
        );
        let mode = "chela orchestrate: flags do not match the selected mode";
        assert_eq!(parse("--report r --mail-to a").unwrap_err(), mode);
    }

    /// chela#652: `--no-commands` is a batch flag, in-process worker only.
    #[test]
    fn no_commands_parses_for_the_in_process_worker_only() {
        let off = |line: &str| match parse(line) {
            Ok(OrchestrateOptions::Batch { no_commands, .. }) => no_commands,
            other => panic!("{line}: {other:?}"),
        };
        assert!(!off("--batch f.json"));
        assert!(off("--batch f.json --no-commands"));
        assert!(off("--no-commands --batch f.json --worker in-process"));
        for line in [
            "--batch f.json --no-commands --worker exec-claude --claude-bin /bin/sh",
            "--batch f.json --no-commands --worker named",
        ] {
            let error = parse(line).unwrap_err();
            assert!(error.contains("needs the in-process worker"), "{error}");
        }
        let mode = "chela orchestrate: flags do not match the selected mode";
        assert_eq!(parse("--report r --no-commands").unwrap_err(), mode);
    }

    /// chela#652: `--sandbox` takes the chat's presets, for in-process batches only.
    #[test]
    fn sandbox_parses_every_preset_for_the_in_process_worker_only() {
        let level = |line: &str| match parse(line) {
            Ok(OrchestrateOptions::Batch { sandbox, .. }) => sandbox,
            other => panic!("{line}: {other:?}"),
        };
        assert_eq!(level("--batch f.json"), None);
        for preset in SandboxPreset::ALL {
            let line = format!("--batch f.json --sandbox {}", preset.as_str());
            assert_eq!(level(&line), Some(preset));
            let error = parse(&format!("{line} --worker named")).unwrap_err();
            assert!(error.contains("needs the in-process worker"), "{error}");
        }
        for (line, wanted) in [
            ("--batch f.json --sandbox", "requires a value"),
            (
                "--batch f.json --sandbox none",
                "--sandbox: expected read-only",
            ),
            ("--batch f.json --sandbox Read-Only", "--sandbox: expected"),
            (
                "--report r --sandbox read-only",
                "do not match the selected",
            ),
            (
                "--batch f.json --sandbox read-only --sandbox-default",
                "conflicts with --sandbox",
            ),
            (
                "--batch f.json --worker exec-claude --claude-bin /bin/sh --sandbox-default",
                "needs the in-process worker",
            ),
            (
                "--batch f.json --sandbox read-only --sandbox read-only",
                "duplicate flag --sandbox",
            ),
        ] {
            let error = parse(line).unwrap_err();
            assert!(error.contains(wanted), "{line}: {error}");
        }
    }

    #[test]
    #[rustfmt::skip]
    fn chat_default_only_fills_an_empty_sandbox_record() {
        let fx = Fixture::new();
        let cwd = ledger::canonical_cwd(&std::env::current_dir().unwrap()).unwrap();
        for (id, record) in [("empty", None), ("open", Some(SandboxPreset::DangerFullAccess)), ("closed", Some(SandboxPreset::ReadOnly))] {
            let (mut file, path) = batch_lock::acquire(fx.dir.path(), cwd.as_str(), id).unwrap();
            file.record_level(record).unwrap();
            drop(file);
            let mut err = Vec::new();
            let (level, lock) = asked_level(&fx.path(), id, None, true, &WorkerChoice::InProcess, &mut err, &fx.observer().redactor).unwrap();
            assert_eq!(level, record.or(Some(SandboxPreset::WorkspaceWrite)));
            assert!(err.is_empty() && lock.is_some());
            assert_eq!(std::fs::read_to_string(path).unwrap(), record.map_or_else(String::new, |level| format!("{}\n", level.as_str())));
        }
    }

    #[test]
    fn no_commands_leaves_the_sandbox_record_empty() {
        let mut fx = Fixture::new();
        fx.cwd = ledger::canonical_cwd(&std::env::current_dir().unwrap())
            .unwrap()
            .as_str()
            .to_owned();
        let mut observer = fx.observer();
        let r = observer.redactor.clone();
        let mut err = Vec::new();
        let OrchestrateOptions::Batch {
            sandbox,
            sandbox_default,
            worker,
            ..
        } = parse("--batch f.json --no-commands --sandbox-default").unwrap()
        else {
            panic!("expected a batch");
        };
        let (sandbox, lock) = asked_level(
            &fx.path(),
            "batch",
            sandbox,
            sandbox_default,
            &worker,
            &mut err,
            &r,
        )
        .unwrap();
        observer.lock = lock;
        observer
            .before_loop(&mut fx.db(), &fx.cwd, "in-process", &r, &mut err, sandbox)
            .unwrap();
        assert_eq!(
            batch_lock::peek_level(fx.dir.path(), &fx.cwd, "batch").unwrap(),
            None
        );
    }

    #[test]
    fn a_legacy_sandbox_level_is_kept_but_not_copied() {
        let fx = Fixture::new();
        let mut observer = fx.observer();
        let (mut lock, current) = batch_lock::acquire(fx.dir.path(), &fx.cwd, "batch").unwrap();
        let old = fx.dir.path().join("legacy.lock");
        std::fs::write(&old, "read-only\n").unwrap();
        lock.legacy = Some(std::fs::File::open(&old).unwrap());
        observer.lock = Some(lock);
        let writer = &mut fx.db();
        let path = current.clone();
        writer
            .create_scalar_function(
                "sandbox_record",
                0,
                rusqlite::functions::FunctionFlags::SQLITE_UTF8,
                move |_| Ok(std::fs::read_to_string(&path).unwrap()),
            )
            .unwrap();
        writer
            .execute_batch(
                "CREATE TEMP TRIGGER check_record BEFORE INSERT ON ledger_tasks BEGIN
                SELECT CASE WHEN sandbox_record() != ''
                    THEN RAISE(ABORT, 'legacy sandbox was copied') END;
                END;",
            )
            .unwrap();
        let r = observer.redactor.clone();
        let mut err = Vec::new();
        let result = observer.before_loop(
            writer,
            &fx.cwd,
            "in-process",
            &r,
            &mut err,
            Some(SandboxPreset::ReadOnly),
        );
        assert!(result.is_ok(), "{}", String::from_utf8_lossy(&err));
        assert_eq!(std::fs::read_to_string(current).unwrap(), "");
        assert_eq!(std::fs::read_to_string(old).unwrap(), "read-only\n");
    }

    #[test]
    fn sandbox_is_on_disk_during_submit_and_refusal_restores_the_record() {
        for older in ["", "danger-full-access\nworkspace-write\n"] {
            let fx = Fixture::new();
            let (lock, path) = batch_lock::acquire(fx.dir.path(), &fx.cwd, "batch").unwrap();
            std::fs::write(&path, older).unwrap();
            let mut observer = fx.observer();
            observer.lock = Some(lock);
            let mut writer = fx.db();
            let record_path = path.clone();
            writer
                .create_scalar_function(
                    "sandbox_record",
                    0,
                    rusqlite::functions::FunctionFlags::SQLITE_UTF8,
                    move |_| Ok(std::fs::read_to_string(&record_path).unwrap()),
                )
                .unwrap();
            writer
                .execute_batch(&format!(
                    "CREATE TEMP TRIGGER refuse BEFORE INSERT ON ledger_tasks BEGIN
                   SELECT CASE WHEN sandbox_record() = '{older}read-only\n'
                     THEN RAISE(ABORT, 'refused with the sandbox recorded')
                     ELSE RAISE(ABORT, 'sandbox was not recorded') END;
                 END;"
                ))
                .unwrap();
            let r = observer.redactor.clone();
            let mut err = Vec::new();
            let exit = observer.before_loop(
                &mut writer,
                &fx.cwd,
                "in-process",
                &r,
                &mut err,
                Some(SandboxPreset::ReadOnly),
            );
            assert_eq!(exit, Err(SupervisorExit::Code(ExitCode::PolicyBlock)));
            let err = String::from_utf8(err).unwrap();
            assert!(err.contains("refused with the sandbox recorded"), "{err}");
            assert_eq!(std::fs::read_to_string(path).unwrap(), older);
        }
    }

    #[test]
    fn equal_sandbox_repairs_a_cut_record_and_leaves_it_unchanged_on_repeated_start() {
        let fx = Fixture::new();
        let (lock, path) = batch_lock::acquire(fx.dir.path(), &fx.cwd, "batch").unwrap();
        let recorded = b"workspace-write\nread-only\n";
        std::fs::write(&path, b"workspace-write\nread-on").unwrap();
        let mut observer = fx.observer();
        observer.lock = Some(lock);
        let mut writer = fx.db();
        let r = observer.redactor.clone();
        for call in 1..=2 {
            observer
                .before_loop(
                    &mut writer,
                    &fx.cwd,
                    "in-process",
                    &r,
                    &mut Vec::new(),
                    Some(SandboxPreset::ReadOnly),
                )
                .unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), recorded, "call {call}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sandbox_restore_failure_reaches_the_refusal_diagnostic() {
        use std::os::fd::FromRawFd;

        let fx = Fixture::new();
        let mut observer = fx.observer();
        // SAFETY: the name is NUL-terminated, and a successful call returns an owned fd.
        let fd = unsafe {
            libc::memfd_create(
                c"sandbox-record".as_ptr(),
                libc::MFD_ALLOW_SEALING | libc::MFD_CLOEXEC,
            )
        };
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: fd was just created and has not been transferred.
        let current = unsafe { File::from_raw_fd(fd) };
        observer.lock = Some(batch_lock::BatchLock {
            current,
            legacy: None,
        });
        // SAFETY: fd is open and F_ADD_SEALS takes an integer. This allows appending but not rollback.
        let sealed = unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, libc::F_SEAL_SHRINK) };
        assert_eq!(sealed, 0, "{}", std::io::Error::last_os_error());
        let mut writer = fx.db();
        writer
            .execute_batch(
                "CREATE TEMP TRIGGER refuse BEFORE INSERT ON ledger_tasks BEGIN
                   SELECT RAISE(ABORT, 'submission refused');
                 END;",
            )
            .unwrap();
        let r = observer.redactor.clone();
        let mut err = Vec::new();
        let exit = observer.before_loop(
            &mut writer,
            &fx.cwd,
            "in-process",
            &r,
            &mut err,
            Some(SandboxPreset::ReadOnly),
        );
        assert_eq!(exit, Err(SupervisorExit::Code(ExitCode::PolicyBlock)));
        let err = String::from_utf8(err).unwrap();
        assert!(err.contains("submission refused"), "{err}");
        assert!(
            err.contains("; could not restore the batch's sandbox record: "),
            "{err}"
        );
    }

    // One scoped row makes this non-deterministic SQLite function run once per scope read.
    // The TEMP view is private to the writer; other connections see the real ledger.
    fn probe_ledger_reads(
        writer: &Connection,
        mut probe: impl FnMut(usize) -> rusqlite::Result<()> + Send + 'static,
    ) {
        let mut read = 0;
        writer
            .create_scalar_function(
                "probe_ledger_read",
                1,
                rusqlite::functions::FunctionFlags::SQLITE_UTF8,
                move |_| {
                    read += 1;
                    probe(read)?;
                    Ok(true)
                },
            )
            .unwrap();
        writer
            .execute_batch(
                "CREATE TEMP VIEW ledger_tasks AS
                 SELECT * FROM main.ledger_tasks WHERE probe_ledger_read(id);",
            )
            .unwrap();
    }

    fn refuse_changed_membership(fx: &Fixture, writer: &mut Connection) {
        let mut observer = fx.observer();
        observer.batch.tasks[0].key = "different".into();
        let mut err = Vec::new();
        assert_eq!(
            observer.before_loop(
                writer,
                &fx.cwd,
                "in-process",
                &observer.redactor.clone(),
                &mut err,
                Some(SandboxPreset::ReadOnly),
            ),
            Err(SupervisorExit::Code(ExitCode::PolicyBlock))
        );
        let err = String::from_utf8(err).unwrap();
        assert!(err.contains("membership changed"), "{err}");
    }

    #[test]
    fn sandbox_stays_recorded_when_refused_submit_changes_only_status() {
        let fx = Fixture::new();
        let mut writer = fx.db();
        let scope = fx.scope();
        scope
            .submit(&mut writer, &fx.observer().batch, "in-process")
            .unwrap();
        let mut expected = scope.rows(&writer).unwrap();
        assert_eq!(expected.len(), 1);
        assert_eq!(expected[0].status, TaskStatus::Queued);
        let id = expected[0].id;
        let other = fx.db();
        probe_ledger_reads(&writer, move |read| {
            // Let a peer update the row during submit's own read, before its refusal.
            if read == 2 {
                assert_eq!(
                    other.execute(
                        "UPDATE ledger_tasks SET status='cancelled' WHERE id=?1",
                        [id]
                    )?,
                    1
                );
            }
            Ok(())
        });
        refuse_changed_membership(&fx, &mut writer);
        expected[0].status = TaskStatus::Cancelled;
        assert_eq!(scope.rows(&fx.db()).unwrap(), expected);
        assert_eq!(
            batch_lock::peek_level(fx.dir.path(), &fx.cwd, "batch").unwrap(),
            Some(SandboxPreset::ReadOnly)
        );
    }

    fn sandbox_stays_recorded_when_ledger_read_fails(fail_on: usize) {
        let fx = Fixture::new();
        let mut writer = fx.db();
        let scope = fx.scope();
        scope
            .submit(&mut writer, &fx.observer().batch, "in-process")
            .unwrap();
        let before = scope.rows(&writer).unwrap();
        assert_eq!(before.len(), 1);
        let failed = std::sync::Arc::new(AtomicBool::new(false));
        let probe_failed = failed.clone();
        probe_ledger_reads(&writer, move |read| {
            if read == fail_on {
                probe_failed.store(true, SeqCst);
                return Err(rusqlite::Error::UserFunctionError(Box::new(
                    std::io::Error::other("injected ledger read failure"),
                )));
            }
            Ok(())
        });
        refuse_changed_membership(&fx, &mut writer);
        assert!(failed.load(SeqCst), "did not fail ledger read {fail_on}");
        assert_eq!(scope.rows(&fx.db()).unwrap(), before);
        assert_eq!(
            batch_lock::peek_level(fx.dir.path(), &fx.cwd, "batch").unwrap(),
            Some(SandboxPreset::ReadOnly)
        );
    }

    #[test]
    fn sandbox_stays_recorded_when_pre_submit_ledger_read_fails() {
        sandbox_stays_recorded_when_ledger_read_fails(1);
    }

    #[test]
    fn sandbox_stays_recorded_when_post_refusal_ledger_read_fails() {
        // The middle read is the successful membership check inside submit.
        sandbox_stays_recorded_when_ledger_read_fails(3);
    }

    #[test]
    fn sandbox_stays_recorded_when_submit_refuses_after_commit() {
        let fx = Fixture::new();
        let mut writer = fx.db();
        writer
            .execute_batch(
                "CREATE TEMP TRIGGER add_foreign_task AFTER INSERT ON ledger_tasks
                 WHEN NEW.batch_id = 'batch' BEGIN
                   INSERT INTO ledger_tasks (cwd, queue, batch_id, dedupe_key, spec_json,
                                             status, created_ms, updated_ms)
                   VALUES (NEW.cwd, NEW.queue, 'other', 'foreign', '{}', 'queued', 1, 1);
                 END;",
            )
            .unwrap();
        let start = |writer: &mut Connection, sandbox| {
            let mut observer = fx.observer();
            let r = observer.redactor.clone();
            let mut err = Vec::new();
            let exit = observer.before_loop(writer, &fx.cwd, "in-process", &r, &mut err, sandbox);
            (exit, String::from_utf8(err).unwrap())
        };
        let (exit, err) = start(&mut writer, Some(SandboxPreset::ReadOnly));
        assert_eq!(exit, Err(SupervisorExit::Code(ExitCode::PolicyBlock)));
        assert!(err.contains("was modified concurrently"), "{err}");
        let rows = fx.scope().rows(&fx.db()).unwrap();
        let batches: Vec<_> = rows.iter().map(|row| row.batch_id.as_deref()).collect();
        assert_eq!(batches, [Some("batch"), Some("other")]);
        assert_eq!(
            batch_lock::peek_level(fx.dir.path(), &fx.cwd, "batch").unwrap(),
            Some(SandboxPreset::ReadOnly)
        );

        let (exit, err) = start(&mut fx.db(), Some(SandboxPreset::WorkspaceWrite));
        assert_eq!(exit, Err(SupervisorExit::Code(ExitCode::TaskFailed)));
        assert!(err.contains("stricter sandbox level"), "{err}");
    }

    /// chela#652: a stricter level recorded after this run chose its own refuses the run before
    /// any row; the level a run was built with is recorded for the next one.
    #[test]
    fn a_level_recorded_meanwhile_refuses_a_looser_run() {
        let fx = Fixture::new();
        let start = |sandbox| {
            let mut observer = fx.observer();
            let r = observer.redactor.clone();
            let mut err = Vec::new();
            let exit =
                observer.before_loop(&mut fx.db(), &fx.cwd, "in-process", &r, &mut err, sandbox);
            (exit, String::from_utf8(err).unwrap())
        };
        let rows = || -> i64 {
            (fx.db()
                .query_row("SELECT count(*) FROM ledger_tasks", [], |row| row.get(0)))
            .unwrap()
        };
        let peek = || batch_lock::peek_level(fx.dir.path(), &fx.cwd, "batch").unwrap();
        let (mut lock, _) = batch_lock::acquire(fx.dir.path(), &fx.cwd, "batch").unwrap();
        lock.record_level(Some(SandboxPreset::WorkspaceWrite))
            .unwrap();
        drop(lock);
        for looser in [None, Some(SandboxPreset::DangerFullAccess)] {
            let (exit, err) = start(looser);
            assert_eq!(exit, Err(SupervisorExit::Code(ExitCode::TaskFailed)));
            assert!(err.contains("stricter sandbox level"), "{err}");
            assert_eq!((rows(), peek()), (0, Some(SandboxPreset::WorkspaceWrite)));
        }
        let mut rejected = fx.observer();
        start(Some(SandboxPreset::WorkspaceWrite)).0.unwrap();
        rejected.batch.tasks[0].key = "different".into();
        let r = rejected.redactor.clone();
        #[rustfmt::skip]
        let denied = rejected.before_loop(&mut fx.db(), &fx.cwd, "in-process", &r, &mut Vec::new(), Some(SandboxPreset::ReadOnly));
        assert!(denied.is_err());
        assert_eq!(peek(), Some(SandboxPreset::WorkspaceWrite));
        drop(rejected);
        assert_eq!(start(Some(SandboxPreset::ReadOnly)).0, Ok(()));
        assert_eq!((rows(), peek()), (1, Some(SandboxPreset::ReadOnly)));
    }

    /// chela#282 T1: `--max-parallel` is digits only, 1..=8, once, and batch/issues only.
    #[test]
    fn max_parallel_parses_only_one_to_eight() {
        let parallel = |line: &str| match parse(line) {
            Ok(OrchestrateOptions::Batch { max_parallel, .. }) => max_parallel,
            other => panic!("{line}: {other:?}"),
        };
        assert_eq!(parallel("--batch f.json"), 1);
        assert_eq!(parallel("--batch f.json --max-parallel 1"), 1);
        assert_eq!(parallel("--batch f.json --max-parallel 3"), 3);
        assert_eq!(parallel("--max-parallel 8 --batch f.json"), 8);
        let fixed = "chela orchestrate: --max-parallel must be an integer 1..=8";
        for bad in ["0", "9", "-1", "3x", "+3", "256", "1.5", "99999999999"] {
            let line = format!("--batch f.json --max-parallel {bad}");
            assert_eq!(parse(&line).unwrap_err(), fixed, "{bad}");
        }
        assert_eq!(
            parse("--batch f.json --max-parallel").unwrap_err(),
            "chela orchestrate: --max-parallel requires a value"
        );
        assert_eq!(
            parse("--batch f.json --max-parallel 2 --max-parallel 2").unwrap_err(),
            "chela orchestrate: duplicate flag --max-parallel"
        );
        assert_eq!(
            parse("--report b --max-parallel 2").unwrap_err(),
            "chela orchestrate: flags do not match the selected mode"
        );
    }

    #[test]
    fn git_work_tree_is_found_through_ancestors_and_worktree_files() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("a/b");
        std::fs::create_dir_all(&sub).unwrap();
        // The temp dir may itself sit under a repository; only assert the positive cases.
        std::fs::write(dir.path().join(".git"), "gitdir: elsewhere\n").unwrap();
        assert!(in_git_work_tree(sub.to_str().unwrap()));
        assert!(in_git_work_tree(dir.path().to_str().unwrap()));
    }

    #[test]
    fn gate_wait_exit_7() {
        for mode in ["gate", "unapprovable"] {
            let f = Fixture::new();
            let (code, report, err) = f.drive(mode);
            assert_eq!(code, SupervisorExit::Code(ExitCode::Blocked));
            assert!(err.contains(NATIVE_SCOPE));
            assert!(report.contains("deny: chela tasks deny 1 --reason \"<why>\""));
            assert!(report.contains("review: chela tasks show 1"));
            assert_eq!(
                report.contains("approve: chela tasks approve 1"),
                mode == "gate"
            );
            if mode == "unapprovable" {
                assert!(
                    report.contains("not approvable: child_did_not_mark_approvable"),
                    "{report}"
                );
            }
            let row = ledger::get(&f.db(), 1).unwrap().unwrap();
            assert!(row
                .reason
                .as_deref()
                .unwrap()
                .starts_with("awaiting_approval:gate:irreversible:"));
            assert!(gate_request(&f.db(), &row).unwrap().is_some());
            assert_eq!(f.dispatches.load(SeqCst), 1);
        }
    }

    #[test]
    fn report_after_recorded_allow_offers_only_approval_recovery() {
        let f = Fixture::new();
        assert_eq!(f.drive("gate").0, SupervisorExit::Code(ExitCode::Blocked));
        let mut db = f.db();
        let row = ledger::get(&db, 1).unwrap().unwrap();
        let request = gate_request(&db, &row).unwrap().unwrap();
        let dispatch = request["dispatch_id"].as_str().unwrap();
        // Model the durable verdict having committed before the separate unblock.
        Ledger::new(&mut db, &SystemClock).append_event(1, EventKind::GateDecision,
            &json!({"point":"irreversible", "decision":"allow", "human":true, "approves_dispatch_id":dispatch}).to_string(),
            Some(dispatch), "allow", "operator").unwrap();
        let snapshot = Snapshot::read(vec![row], &db).unwrap();
        let report = BatchReport::read(&db, "rel", &snapshot, &f.observer().redactor).unwrap();
        let mut out = Vec::new();
        report.render(&mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(!out.contains("chela tasks deny 1"), "{out}");
        assert!(out.contains("chela tasks approve 1"), "{out}");
        assert!(report.tasks[0]["approval"]["deny"].is_null());
    }

    #[test]
    fn deny_resume_terminal_no_relaunch() {
        let f = Fixture::new();
        assert_eq!(f.drive("gate").0, SupervisorExit::Code(ExitCode::Blocked));
        let before = ledger::events(&f.db(), 1).unwrap();
        let started = before
            .iter()
            .find(|e| e.kind.as_deref() == Some("dispatch_started"))
            .unwrap();
        f.verdict(false);
        let (exit, text, _) = f.drive("gate");
        assert_eq!(exit, SupervisorExit::Code(ExitCode::TaskFailed));
        let reason = text
            .lines()
            .find(|line| line.contains("latest reason:"))
            .unwrap();
        assert_eq!(reason.trim(), "latest reason: gate_denied:human:no");
        assert_eq!(f.dispatches.load(SeqCst), 1);
        let row = ledger::get(&f.db(), 1).unwrap().unwrap();
        assert!(row.reason.unwrap().starts_with("gate_denied:"));
        assert_eq!(
            ledger::events(&f.db(), 1)
                .unwrap()
                .iter()
                .filter(|e| e.kind.is_none() && e.to_status.is_terminal())
                .count(),
            1
        );
        assert_eq!(
            ledger::events_of_kind(&f.db(), 1, EventKind::DispatchStarted)
                .unwrap()
                .len(),
            1
        );
        let gates = payloads(&ledger::events_of_kind(&f.db(), 1, EventKind::GateDecision).unwrap());
        let verdict = gates.values().find(|v| v["human"] == true).unwrap();
        assert_eq!(
            verdict["approves_dispatch_id"].as_str(),
            started.dispatch_id.as_deref()
        );
    }

    #[test]
    fn approve_resume_done_with_grant() {
        let f = Fixture::new();
        assert_eq!(f.drive("gate").0, SupervisorExit::Code(ExitCode::Blocked));
        f.verdict(true);
        assert_eq!(f.drive("gate").0, SupervisorExit::Code(ExitCode::Clean));
        assert_eq!(f.dispatches.load(SeqCst), 2);
        assert!(f.granted.load(SeqCst));
    }

    #[test]
    fn generic_block_is_stuck() {
        let f = Fixture::new();
        let (code, report, err) = f.drive("generic");
        assert_eq!(code, SupervisorExit::Code(ExitCode::TaskFailed));
        assert!(err.contains("orchestrate batch: stuck: task 1 blocked (awaiting_approval:7) and no gate approval can resolve it"));
        assert!(report.contains("a #1 stuck"));
        assert_eq!(
            ledger::get(&f.db(), 1).unwrap().unwrap().status,
            TaskStatus::Blocked
        );
    }

    #[test]
    fn mixed_precedence() {
        let mut counts = Counts {
            done: 1,
            failed: 1,
            waiting: 1,
            ..Counts::default()
        };
        assert_eq!(counts.settled(), Some(ExitCode::Blocked));
        counts.waiting = 0;
        assert_eq!(counts.settled(), Some(ExitCode::TaskFailed));
    }

    #[test]
    fn peer_lease_not_settled() {
        let f = Fixture::new();
        let mut db = f.db();
        f.scope()
            .submit(&mut db, &f.observer().batch, "in-process")
            .unwrap();
        let start = Instant::now();
        Ledger::new(&mut db, &SystemClock)
            .lease_next(&f.cwd, &f.scope().queue(), "peer", 1500)
            .unwrap()
            .unwrap();
        assert_eq!(f.drive("done").0, SupervisorExit::Code(ExitCode::Clean));
        assert!(start.elapsed() >= Duration::from_millis(1400));
        assert_eq!(f.dispatches.load(SeqCst), 1);
        assert_eq!(ledger::get(&db, 1).unwrap().unwrap().attempt, 2);
    }

    #[test]
    fn signal_precedence() {
        struct CancelOnIdle<'a>(&'a CancellationToken);
        impl LoopHooks for CancelOnIdle<'_> {
            fn after_tick(
                &mut self,
                tick: &TickOutcome,
                _: &mut dyn Write,
            ) -> Option<SupervisorExit> {
                assert!(matches!(tick, TickOutcome::Idle));
                self.0.cancel();
                Some(SupervisorExit::Code(ExitCode::Clean))
            }
        }
        let f = Fixture::new();
        let clock = InstantClock::new();
        let token = CancellationToken::new();
        let cfg = SupervisorConfig {
            cwd: f.cwd.clone(),
            queue: f.scope().queue(),
            owner: "test".into(),
            lease_ttl_ms: 3000,
            heartbeat_every_ms: 1000,
        };
        let ceiling =
            crate::foreign_supervisor_ceiling(&std::env::current_exe().unwrap(), false).unwrap();
        let exit = supervisor_cli::run_loop(
            &SupervisorCliOptions::for_batch("batch", WorkerChoice::InProcess, None),
            f.db(),
            &ceiling,
            Injected {
                fx: &f,
                mode: "done",
            },
            cfg,
            &clock,
            &token,
            &clock,
            Duration::ZERO,
            &f.observer().redactor,
            &mut Vec::new(),
            None,
            &mut CancelOnIdle(&token),
        );
        assert_eq!(exit, SupervisorExit::Signal);
    }

    #[test]
    fn snapshot_overflow_cannot_settle() {
        let f = Fixture::new();
        let mut db = f.db();
        let mut ledger = Ledger::new(&mut db, &SystemClock);
        let queue = f.scope().queue();
        for i in 0..1000 {
            let id = ledger
                .submit(
                    &NewTask {
                        cwd: f.cwd.clone(),
                        queue: queue.clone(),
                        batch_id: Some("batch".into()),
                        dedupe_key: Some(i.to_string()),
                        spec_json: "{}".into(),
                        max_attempts: 1,
                    },
                    "test",
                )
                .unwrap()
                .id;
            ledger.cancel(id, "test", "fixture terminal").unwrap();
        }
        let mut observer = f.observer();
        observer.db = Some(f.db());
        let mut err = Vec::new();
        for read in 1..=5 {
            let exit = observer.after_tick(&TickOutcome::Idle, &mut err);
            assert_eq!(
                exit,
                (read == 5).then_some(SupervisorExit::Code(ExitCode::Internal)),
                "read {read}"
            );
            assert!(observer.report.is_none(), "read {read} published a report");
        }
        assert_eq!(ExitCode::Internal.code(), 10);
        assert_eq!(
            String::from_utf8(err)
                .unwrap()
                .matches(
                    "status read failed: queue orchestrate:batch exceeds the complete read limit"
                )
                .count(),
            5
        );
    }

    #[test]
    fn snapshot_read_errors() {
        let f = Fixture::new();
        f.drive("done");
        let mut observer = f.observer();
        let mut err = Vec::new();
        let bad = || Connection::open_in_memory().unwrap();
        observer.db = Some(bad());
        for _ in 0..2 {
            assert_eq!(observer.after_tick(&TickOutcome::Idle, &mut err), None);
        }
        observer.db = Some(f.db());
        assert_eq!(
            observer.after_tick(&TickOutcome::Idle, &mut err),
            Some(SupervisorExit::Code(ExitCode::Clean))
        );
        observer.db = Some(bad());
        for _ in 0..4 {
            assert_eq!(observer.after_tick(&TickOutcome::Idle, &mut err), None);
        }
        assert_eq!(
            observer.after_tick(&TickOutcome::Idle, &mut err),
            Some(SupervisorExit::Code(ExitCode::Internal))
        );
        assert_eq!(
            String::from_utf8(err)
                .unwrap()
                .matches("status read failed:")
                .count(),
            7
        );
    }

    #[test]
    fn resume_differences_read_the_recorded_repo_and_agent() {
        let issues = |repo: &str, agent: Option<&str>, external| Issues {
            numbers: vec![1],
            repo: repo.into(),
            batch_id: "b".into(),
            gh_bin: "/bin/gh".into(),
            agent: agent.map(Into::into),
            allow_external: external,
        };
        let prompt = "You are working on GitHub issue #1 of o/r.\nmore";
        let native = serde_json::json!({"agent": {"subagent_type": "writer", "description": "issue #1", "prompt": prompt}}).to_string();
        let foreign = serde_json::json!({ "prompt": prompt }).to_string();
        assert!(resume_differences(&native, &issues("O/r", Some("writer"), false)).is_empty());
        assert!(resume_differences(&foreign, &issues("o/r", None, false)).is_empty());
        assert_eq!(
            resume_differences(&native, &issues("o/r", Some("editor"), false)),
            ["resume uses the recorded --agent (writer); the new value editor is ignored"]
        );
        assert_eq!(
            resume_differences(&foreign, &issues("o/x", Some("writer"), true)),
            [
                "resume uses the recorded --repo (o/r); the new value o/x is ignored",
                "resume uses the recorded --agent (none); the new value writer is ignored",
                "resume uses the recorded --allow-external-author (not recorded); the new value true is ignored",
            ]
        );
    }
}
