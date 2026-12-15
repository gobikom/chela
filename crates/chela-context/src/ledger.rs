//! Durable task ledger (chela#1388 P1): tasks and their audit events in the session DB.
//!
//! **Invariant: I1 — at most one terminal transition, decided on the ledger's own clock.**
//! A `ledger_tasks` row enters a terminal status (`done`, `failed`, `cancelled`) at most once;
//! afterwards its row can no longer be updated or deleted (DB triggers, not Rust code, enforce
//! this), and a task is only ever *born* `queued` with `attempt = 0`. Every accepted status
//! change writes one `ledger_events` row in the same transaction. This module (P1-a1a) holds the
//! schema's Rust side: types and the clock; intake and reads (P1-a1b) live here. The lease
//! state machine that makes the terminal transition arrives in P1-a2.
//!
//! **Clock.** Mutators never accept a caller-supplied `now`: they sample the [`LedgerClock`]
//! *after* the `BEGIN IMMEDIATE` write lock is held, so a request that waited on the lock is
//! judged at the moment it was serialized. Times are absolute ms stamps; there is no monotonic
//! guarantee across processes, and a backward step only lengthens a live lease.
//!
//! **Scheduling namespace.** `(cwd, queue)` is the scheduling key, `cwd` being the submitter's
//! canonical directory. Dedupe never spans it: the same queue name in two cwds is two queues.
//!
//! Intake duplicate rule: identity = `(cwd, queue, dedupe_key)`; match = byte-equal `spec_json`
//! AND equal `batch_id` AND equal `max_attempts`. Existing identity + match → reuse
//! (`created: false`, whatever the row's status); existing identity + no match →
//! `DedupeConflict`. A `None` key never dedupes.

use std::collections::HashSet;
use std::fmt::{Display, Formatter};
#[cfg(test)]
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};

use crate::store::StoreError;

const MAX_SPEC_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub enum LedgerError {
    NotFound,
    AlreadyTerminal,
    StaleLease,
    InvalidTransition {
        from: TaskStatus,
        to: TaskStatus,
    },
    DedupeConflict {
        id: i64,
    },
    /// Item `index` of a batch failed; the whole batch was rolled back.
    Batch {
        index: usize,
        source: Box<LedgerError>,
    },
    InvalidSpec(String),
    SpecTooLarge,
    InvalidTtl,
    Entropy(std::io::Error),
    Store(StoreError),
}

impl Display for LedgerError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "ledger: no such task"),
            Self::AlreadyTerminal => write!(f, "ledger: task is already terminal"),
            Self::StaleLease => write!(f, "ledger: lease is stale, expired or not held"),
            Self::InvalidTransition { from, to } => {
                write!(f, "ledger: cannot move a task from {from} to {to}")
            }
            Self::DedupeConflict { id } => write!(
                f,
                "ledger: dedupe key already used by task {id} with a different spec, batch or max_attempts"
            ),
            Self::Batch { index, .. } => write!(f, "ledger: batch item {index} failed"),
            Self::InvalidSpec(why) => write!(f, "ledger: invalid task: {why}"),
            Self::SpecTooLarge => write!(f, "ledger: spec_json exceeds {MAX_SPEC_BYTES} bytes"),
            Self::InvalidTtl => write!(f, "ledger: lease ttl must be positive and not overflow"),
            Self::Entropy(e) => write!(f, "ledger: no OS entropy for a lease token: {e}"),
            Self::Store(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LedgerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Batch { source, .. } => Some(source.as_ref()),
            Self::Entropy(e) => Some(e),
            Self::Store(e) => Some(e),
            _ => None,
        }
    }
}

impl From<StoreError> for LedgerError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<rusqlite::Error> for LedgerError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Store(StoreError::Sql(e))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStatus {
    Queued,
    Leased,
    Running,
    Blocked,
    Done,
    Failed,
    Cancelled,
}

impl TaskStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Leased => "leased",
            Self::Running => "running",
            Self::Blocked => "blocked",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "queued" => Self::Queued,
            "leased" => Self::Leased,
            "running" => Self::Running,
            "blocked" => Self::Blocked,
            "done" => Self::Done,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => return None,
        })
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Done | Self::Failed | Self::Cancelled)
    }
}

impl Display for TaskStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Source of the ledger's time, in ms since the Unix epoch.
pub trait LedgerClock {
    fn now_ms(&self) -> i64;
}

/// The production clock: the wall clock. A clock before 1970 reads as 0.
pub struct SystemClock;

impl LedgerClock for SystemClock {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
    }
}

/// A settable clock for tests; atomic so one instance can be shared across threads.
#[cfg(test)]
pub struct FakeClock(AtomicI64);

#[cfg(test)]
impl FakeClock {
    pub fn new(ms: i64) -> Self {
        Self(AtomicI64::new(ms))
    }
    pub fn set(&self, ms: i64) {
        self.0.store(ms, Ordering::SeqCst);
    }
    pub fn advance(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

#[cfg(test)]
impl LedgerClock for FakeClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTask {
    /// Canonical (realpath) directory of the submitter; half of the scheduling key.
    pub cwd: String,
    /// Non-empty, at most 256 bytes.
    pub queue: String,
    /// `None` never dedupes.
    pub dedupe_key: Option<String>,
    pub batch_id: Option<String>,
    /// A JSON object, at most 64 KiB.
    pub spec_json: String,
    /// 1..=100.
    pub max_attempts: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Intake {
    pub id: i64,
    /// `false` when an identical earlier submission was reused.
    pub created: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskRow {
    pub id: i64,
    pub cwd: String,
    pub queue: String,
    pub dedupe_key: Option<String>,
    pub batch_id: Option<String>,
    pub spec_json: String,
    pub status: TaskStatus,
    pub attempt: u32,
    pub max_attempts: u32,
    pub lease_token: Option<String>,
    pub lease_owner: Option<String>,
    pub lease_expires_ms: Option<i64>,
    pub result_json: Option<String>,
    pub reason: Option<String>,
    pub created_ms: i64,
    pub updated_ms: i64,
    pub terminal_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRow {
    pub id: i64,
    pub task_id: i64,
    pub from_status: Option<TaskStatus>,
    pub to_status: TaskStatus,
    pub attempt: u32,
    pub actor: String,
    pub detail: Option<String>,
    pub at_ms: i64,
}

/// Filters for `list`; every `Some` narrows in SQL, before `limit`.
#[derive(Debug, Clone)]
pub struct ListFilter {
    pub cwd: Option<String>,
    pub queue: Option<String>,
    pub status: Option<TaskStatus>,
    pub batch_id: Option<String>,
    /// Newest first; clamped to 1..=1000.
    pub limit: u32,
}

impl Default for ListFilter {
    fn default() -> Self {
        Self {
            cwd: None,
            queue: None,
            status: None,
            batch_id: None,
            limit: 100,
        }
    }
}

/// The ledger's write handle: one `BEGIN IMMEDIATE` transaction per call, timestamps from
/// `clock` sampled after the write lock is held.
pub struct Ledger<'a> {
    db: &'a mut Connection,
    clock: &'a dyn LedgerClock,
}

/// Invariant I1-intake: each created row is born `queued`, `attempt = 0`, with exactly one
/// `NULL → queued` event in the same transaction; an existing identity is reused on Match or
/// refused with `DedupeConflict`, whatever its status; a batch is all-or-nothing.
impl<'a> Ledger<'a> {
    pub fn new(db: &'a mut Connection, clock: &'a dyn LedgerClock) -> Self {
        Self { db, clock }
    }

    /// One task. A failure returns its cause, not `Batch { index: 0 }`.
    pub fn submit(&mut self, t: &NewTask, actor: &str) -> Result<Intake, LedgerError> {
        match self.submit_batch(std::slice::from_ref(t), actor) {
            Ok(mut v) => v.pop().ok_or(LedgerError::NotFound),
            Err(LedgerError::Batch { source, .. }) => Err(*source),
            Err(e) => Err(e),
        }
    }

    /// Every item or none: the first failing item rolls the whole batch back and is reported
    /// as `Batch { index, source }`. The same identity twice in one batch is refused.
    pub fn submit_batch(
        &mut self,
        ts: &[NewTask],
        actor: &str,
    ) -> Result<Vec<Intake>, LedgerError> {
        if actor.is_empty() {
            return Err(LedgerError::InvalidSpec("actor must not be empty".into()));
        }
        let tx = crate::store::write_transaction(self.db)?;
        let now = self.clock.now_ms();
        let mut seen: HashSet<(&str, &str, &str)> = HashSet::new();
        let mut out = Vec::with_capacity(ts.len());
        for (index, t) in ts.iter().enumerate() {
            let fail = |e: LedgerError| LedgerError::Batch {
                index,
                source: Box::new(e),
            };
            validate(t).map_err(fail)?;
            if let Some(key) = t.dedupe_key.as_deref() {
                if !seen.insert((t.cwd.as_str(), t.queue.as_str(), key)) {
                    // The first occurrence was inserted or reused above, so the row exists.
                    let found = prior(&tx, t, key).and_then(|p| p.ok_or(LedgerError::NotFound));
                    let id = found.map_err(fail)?.0;
                    return Err(fail(LedgerError::DedupeConflict { id }));
                }
            }
            out.push(intake_one(&tx, t, actor, now).map_err(fail)?);
        }
        tx.commit()?;
        Ok(out)
    }
}

/// The row holding identity `(t.cwd, t.queue, key)`: id, spec_json, batch_id, max_attempts.
type Prior = (i64, String, Option<String>, i64);

fn prior(tx: &Connection, t: &NewTask, key: &str) -> Result<Option<Prior>, LedgerError> {
    Ok(tx
        .query_row(
            "SELECT id, spec_json, batch_id, max_attempts FROM ledger_tasks \
             WHERE cwd=?1 AND queue=?2 AND dedupe_key=?3",
            params![t.cwd, t.queue, key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?)
}

fn intake_one(tx: &Connection, t: &NewTask, actor: &str, now: i64) -> Result<Intake, LedgerError> {
    if let Some(key) = t.dedupe_key.as_deref() {
        if let Some((id, spec, batch, max)) = prior(tx, t, key)? {
            let matches =
                spec == t.spec_json && batch == t.batch_id && max == i64::from(t.max_attempts);
            return if matches {
                Ok(Intake { id, created: false })
            } else {
                Err(LedgerError::DedupeConflict { id })
            };
        }
    }
    tx.execute(
        "INSERT INTO ledger_tasks (cwd, queue, dedupe_key, batch_id, spec_json, status, attempt, \
         max_attempts, created_ms, updated_ms) VALUES (?1,?2,?3,?4,?5,'queued',0,?6,?7,?7)",
        params![
            t.cwd,
            t.queue,
            t.dedupe_key,
            t.batch_id,
            t.spec_json,
            t.max_attempts,
            now
        ],
    )?;
    let id = tx.last_insert_rowid();
    tx.execute(
        "INSERT INTO ledger_events (task_id, from_status, to_status, attempt, actor, detail, \
         at_ms) VALUES (?1, NULL, 'queued', 0, ?2, NULL, ?3)",
        params![id, actor, now],
    )?;
    Ok(Intake { id, created: true })
}

/// Pure checks before any SQL. Messages name the field and the rule, never the content.
fn validate(t: &NewTask) -> Result<(), LedgerError> {
    let bad = |why: &str| Err(LedgerError::InvalidSpec(why.into()));
    if t.cwd.is_empty() {
        return bad("cwd must not be empty");
    }
    if t.queue.is_empty() || t.queue.len() > 256 {
        return bad("queue must be 1..=256 bytes");
    }
    if t.dedupe_key.as_deref() == Some("") {
        return bad("dedupe_key must not be empty; use None for no key");
    }
    if t.batch_id.as_deref() == Some("") {
        return bad("batch_id must not be empty; use None for no batch");
    }
    if !(1..=100).contains(&t.max_attempts) {
        return bad("max_attempts must be 1..=100");
    }
    if t.spec_json.len() > MAX_SPEC_BYTES {
        return Err(LedgerError::SpecTooLarge);
    }
    if serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&t.spec_json).is_err() {
        return bad("spec_json must be a JSON object");
    }
    Ok(())
}

const TASK_COLS: &str = "id, cwd, queue, dedupe_key, batch_id, spec_json, status, attempt, \
    max_attempts, lease_token, lease_owner, lease_expires_ms, result_json, reason, created_ms, \
    updated_ms, terminal_ms";

const EVENT_COLS: &str = "id, task_id, from_status, to_status, attempt, actor, detail, at_ms";

fn bad_col(idx: usize, why: String) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        idx,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::other(why)),
    )
}

fn status_col(r: &rusqlite::Row, idx: usize) -> rusqlite::Result<TaskStatus> {
    let s: String = r.get(idx)?;
    TaskStatus::parse(&s).ok_or_else(|| bad_col(idx, format!("unknown task status {s:?}")))
}

fn u32_col(r: &rusqlite::Row, idx: usize) -> rusqlite::Result<u32> {
    let v: i64 = r.get(idx)?;
    u32::try_from(v).map_err(|_| bad_col(idx, format!("value {v} out of u32 range")))
}

fn task_row(r: &rusqlite::Row) -> rusqlite::Result<TaskRow> {
    Ok(TaskRow {
        id: r.get(0)?,
        cwd: r.get(1)?,
        queue: r.get(2)?,
        dedupe_key: r.get(3)?,
        batch_id: r.get(4)?,
        spec_json: r.get(5)?,
        status: status_col(r, 6)?,
        attempt: u32_col(r, 7)?,
        max_attempts: u32_col(r, 8)?,
        lease_token: r.get(9)?,
        lease_owner: r.get(10)?,
        lease_expires_ms: r.get(11)?,
        result_json: r.get(12)?,
        reason: r.get(13)?,
        created_ms: r.get(14)?,
        updated_ms: r.get(15)?,
        terminal_ms: r.get(16)?,
    })
}

fn event_row(r: &rusqlite::Row) -> rusqlite::Result<EventRow> {
    let from = r.get::<_, Option<String>>(2)?.map(|_| status_col(r, 2));
    Ok(EventRow {
        id: r.get(0)?,
        task_id: r.get(1)?,
        from_status: from.transpose()?,
        to_status: status_col(r, 3)?,
        attempt: u32_col(r, 4)?,
        actor: r.get(5)?,
        detail: r.get(6)?,
        at_ms: r.get(7)?,
    })
}

/// One task by id; `None` when absent. Reads take no write lock.
pub fn get(db: &Connection, id: i64) -> Result<Option<TaskRow>, LedgerError> {
    let sql = format!("SELECT {TASK_COLS} FROM ledger_tasks WHERE id=?1");
    Ok(db.query_row(&sql, [id], task_row).optional()?)
}

/// Tasks matching every `Some` filter, newest first, at most `clamp(limit, 1, 1000)`.
pub fn list(db: &Connection, f: &ListFilter) -> Result<Vec<TaskRow>, LedgerError> {
    let sql = format!(
        "SELECT {TASK_COLS} FROM ledger_tasks WHERE (?1 IS NULL OR cwd=?1) \
         AND (?2 IS NULL OR queue=?2) AND (?3 IS NULL OR status=?3) \
         AND (?4 IS NULL OR batch_id=?4) ORDER BY id DESC LIMIT ?5"
    );
    let status = f.status.map(TaskStatus::as_str);
    let limit = f.limit.clamp(1, 1000);
    let mut stmt = db.prepare(&sql)?;
    let rows = stmt
        .query_map(params![f.cwd, f.queue, status, f.batch_id, limit], task_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// A task's events, oldest first; empty for an unknown id.
pub fn events(db: &Connection, task_id: i64) -> Result<Vec<EventRow>, LedgerError> {
    let sql = format!("SELECT {EVENT_COLS} FROM ledger_events WHERE task_id=?1 ORDER BY id ASC");
    let mut stmt = db.prepare(&sql)?;
    let rows = stmt
        .query_map([task_id], event_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Whether both ledger tables exist (an older DB opened read-only has neither).
pub fn tables_present(db: &Connection) -> Result<bool, LedgerError> {
    let n: i64 = db.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' \
         AND name COLLATE NOCASE IN ('ledger_tasks','ledger_events')",
        [],
        |r| r.get(0),
    )?;
    Ok(n == 2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{ensure_schema, install_ledger, LEDGER_TRIGGERS};
    use std::path::PathBuf;

    const UPD_MSG: &str = "ledger: terminal task is final (update)";
    const DEL_MSG: &str = "ledger: terminal task is final (delete)";
    const REP_INS_MSG: &str = "ledger: terminal task is final (replace by insert)";
    const REP_UPD_MSG: &str = "ledger: terminal task is final (replace by update)";
    const BORN_MSG: &str = "ledger: tasks are born queued";

    fn temp_db(name: &str) -> PathBuf {
        static N: AtomicI64 = AtomicI64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "chela-ledger-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("sessions.db")
    }

    fn open(name: &str) -> Connection {
        let db = Connection::open(temp_db(name)).unwrap();
        ensure_schema(&db).unwrap();
        db
    }

    fn count(db: &Connection, table: &str) -> i64 {
        db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }

    fn ledger_objects(db: &Connection, kind: &str) -> i64 {
        db.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type=?1 AND name LIKE 'ledger_%'",
            [kind],
            |r| r.get(0),
        )
        .unwrap()
    }

    fn raw_insert(db: &Connection, status: &str, attempt: i64) -> rusqlite::Result<usize> {
        db.execute(
            "INSERT INTO ledger_tasks (cwd, queue, spec_json, status, attempt, created_ms, \
             updated_ms) VALUES ('/w','q','{}',?1,?2,1,1)",
            params![status, attempt],
        )
    }

    /// A queued row with a dedupe key; returns its id.
    fn queued(db: &Connection, key: &str) -> i64 {
        db.execute(
            "INSERT INTO ledger_tasks (cwd, queue, dedupe_key, spec_json, status, attempt, \
             created_ms, updated_ms) VALUES ('/w','q',?1,'{}','queued',0,1,1)",
            [key],
        )
        .unwrap();
        db.last_insert_rowid()
    }

    /// Force a row terminal behind the API's back (the API cannot yet; P1-a2 adds it), by
    /// flipping it while the terminal-final trigger is absent from this connection.
    fn make_terminal(db: &Connection, id: i64, status: &str) {
        db.execute_batch("DROP TRIGGER IF EXISTS ledger_tasks_terminal_final")
            .unwrap();
        db.execute(
            "UPDATE ledger_tasks SET status=?2, terminal_ms=5 WHERE id=?1",
            params![id, status],
        )
        .unwrap();
        ensure_schema(db).unwrap();
    }

    fn err_text(r: rusqlite::Result<usize>) -> String {
        r.unwrap_err().to_string()
    }

    #[test]
    fn status_round_trips_and_knows_terminals() {
        let all = [
            TaskStatus::Queued,
            TaskStatus::Leased,
            TaskStatus::Running,
            TaskStatus::Blocked,
            TaskStatus::Done,
            TaskStatus::Failed,
            TaskStatus::Cancelled,
        ];
        for s in all {
            assert_eq!(TaskStatus::parse(s.as_str()), Some(s));
        }
        assert_eq!(TaskStatus::parse("nope"), None);
        let terminals = all.map(TaskStatus::is_terminal);
        assert_eq!(terminals, [false, false, false, false, true, true, true]);
    }

    #[test]
    fn clocks_report_time() {
        let c = FakeClock::new(10);
        c.advance(5);
        assert_eq!(c.now_ms(), 15);
        c.set(3);
        assert_eq!(c.now_ms(), 3);
        assert!(SystemClock.now_ms() > 1_600_000_000_000);
    }

    #[test]
    fn schema_created_on_fresh_db() {
        let db = open("fresh");
        let cols: Vec<String> = db
            .prepare("PRAGMA table_info(ledger_tasks)")
            .unwrap()
            .query_map([], |r| r.get(1))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for c in ["cwd", "queue", "dedupe_key", "lease_token", "terminal_ms"] {
            assert!(cols.contains(&c.to_string()), "missing {c}");
        }
        assert_eq!(ledger_objects(&db, "table"), 2);
        assert_eq!(ledger_objects(&db, "trigger"), 5);
    }

    #[test]
    fn schema_idempotent_on_reopen() {
        let path = temp_db("reopen");
        let before = {
            let db = Connection::open(&path).unwrap();
            ensure_schema(&db).unwrap();
            queued(&db, "k");
            (count(&db, "ledger_tasks"), count(&db, "ledger_events"))
        };
        let db = Connection::open(&path).unwrap();
        ensure_schema(&db).unwrap();
        ensure_schema(&db).unwrap();
        assert_eq!(
            before,
            (count(&db, "ledger_tasks"), count(&db, "ledger_events"))
        );
        let n: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'ledger_%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 2 + 2 + 5); // tables, indexes, triggers
    }

    /// B14: a DB from an older chela (no ledger tables) gains them without touching the rest.
    #[test]
    fn older_db_gains_ledger_tables_and_keeps_others() {
        let db = Connection::open(temp_db("older")).unwrap();
        db.execute_batch("CREATE TABLE tasks (id INTEGER PRIMARY KEY, note TEXT)")
            .unwrap();
        db.execute("INSERT INTO tasks (note) VALUES ('keep')", [])
            .unwrap();
        assert_eq!(ledger_objects(&db, "table"), 0);
        ensure_schema(&db).unwrap();
        assert_eq!(ledger_objects(&db, "table"), 2);
        let note: String = db
            .query_row("SELECT note FROM tasks", [], |r| r.get(0))
            .unwrap();
        assert_eq!(note, "keep");
    }

    fn assert_frozen(db: &Connection, id: i64, tasks: i64, evs: i64) {
        let status: String = db
            .query_row("SELECT status FROM ledger_tasks WHERE id=?1", [id], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(TaskStatus::parse(&status).unwrap().is_terminal());
        assert_eq!(
            (count(db, "ledger_tasks"), count(db, "ledger_events")),
            (tasks, evs)
        );
    }

    #[test]
    fn trigger_blocks_raw_update_of_terminal_row() {
        let db = open("trg-update");
        for status in ["done", "failed", "cancelled"] {
            let id = queued(&db, status);
            make_terminal(&db, id, status);
            let (t, e) = (count(&db, "ledger_tasks"), count(&db, "ledger_events"));
            let r = db.execute(
                "UPDATE ledger_tasks SET reason='x', attempt=0 WHERE id=?1",
                [id],
            );
            assert!(err_text(r).contains(UPD_MSG));
            assert_frozen(&db, id, t, e);
            let reason: Option<String> = db
                .query_row("SELECT reason FROM ledger_tasks WHERE id=?1", [id], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(reason, None);
        }
    }

    #[test]
    fn trigger_blocks_raw_delete_of_terminal_row() {
        let db = open("trg-delete");
        let id = queued(&db, "k");
        make_terminal(&db, id, "done");
        let r = db.execute("DELETE FROM ledger_tasks WHERE id=?1", [id]);
        assert!(err_text(r).contains(DEL_MSG));
        assert_frozen(&db, id, 1, 0);
        // A non-terminal row may still be deleted: the trigger is scoped to terminal rows.
        let live = queued(&db, "live");
        assert_eq!(
            db.execute("DELETE FROM ledger_tasks WHERE id=?1", [live])
                .unwrap(),
            1
        );
    }

    #[test]
    fn trigger_blocks_raw_inserts_that_are_not_born_queued() {
        let db = open("trg-insert");
        assert!(err_text(raw_insert(&db, "done", 0)).contains(BORN_MSG)); // B19a
        assert!(err_text(raw_insert(&db, "queued", 1)).contains(BORN_MSG)); // B19b
        assert_eq!(count(&db, "ledger_tasks"), 0);
        assert_eq!(raw_insert(&db, "queued", 0).unwrap(), 1);
    }

    #[test]
    fn replace_cannot_remove_a_terminal_row() {
        let db = open("trg-replace");
        let id = queued(&db, "k");
        make_terminal(&db, id, "done");
        let other = queued(&db, "o");
        let (t, e) = (count(&db, "ledger_tasks"), count(&db, "ledger_events"));
        let ins = "INSERT OR REPLACE INTO ledger_tasks (cwd, queue, dedupe_key, spec_json, \
                   status, attempt, created_ms, updated_ms) VALUES ('/w','q','k','{}','queued',0,1,1)";
        assert!(err_text(db.execute(ins, [])).contains(REP_INS_MSG));
        let by_id = "REPLACE INTO ledger_tasks (id, cwd, queue, spec_json, status, attempt, \
                     created_ms, updated_ms) VALUES (?1,'/x','y','{}','queued',0,1,1)";
        assert!(err_text(db.execute(by_id, [id])).contains(REP_INS_MSG));
        let upd_key = "UPDATE OR REPLACE ledger_tasks SET dedupe_key='k' WHERE id=?1";
        assert!(err_text(db.execute(upd_key, [other])).contains(REP_UPD_MSG));
        let upd_id = "UPDATE OR REPLACE ledger_tasks SET id=?2 WHERE id=?1";
        assert!(err_text(db.execute(upd_id, [other, id])).contains(REP_UPD_MSG));
        assert_frozen(&db, id, t, e);
        // Non-conflicting writes still work: only a terminal victim is guarded.
        assert_eq!(
            db.execute("UPDATE ledger_tasks SET reason='x' WHERE id=?1", [other])
                .unwrap(),
            1
        );
    }

    #[test]
    fn update_trigger_is_scoped_and_blocks_resurrection() {
        let db = open("trg-scope");
        for status in ["done", "failed", "cancelled"] {
            let id = queued(&db, status);
            make_terminal(&db, id, status);
            let r = db.execute("UPDATE ledger_tasks SET status='queued' WHERE id=?1", [id]);
            assert!(err_text(r).contains(UPD_MSG));
            let r = db.execute("DELETE FROM ledger_tasks WHERE id=?1", [id]);
            assert!(err_text(r).contains(DEL_MSG));
        }
        let live = queued(&db, "live");
        let n = db.execute("UPDATE ledger_tasks SET reason='x' WHERE id=?1", [live]);
        assert_eq!(n.unwrap(), 1);
    }

    fn trigger_sql(db: &Connection, name: &str) -> String {
        db.query_row("SELECT sql FROM sqlite_master WHERE name=?1", [name], |r| {
            r.get(0)
        })
        .unwrap()
    }

    /// Every guard fires with its own message, so each stays observable.
    fn assert_all_five_guard(db: &Connection, id: i64, other: i64) {
        let r = db.execute("UPDATE ledger_tasks SET reason='x' WHERE id=?1", [id]);
        assert!(err_text(r).contains(UPD_MSG));
        let r = db.execute("DELETE FROM ledger_tasks WHERE id=?1", [id]);
        assert!(err_text(r).contains(DEL_MSG));
        assert!(err_text(raw_insert(db, "done", 0)).contains(BORN_MSG));
        let r = db.execute(
            "REPLACE INTO ledger_tasks (id, cwd, queue, spec_json, status, attempt, created_ms, \
             updated_ms) VALUES (?1,'/x','y','{}','queued',0,1,1)",
            [id],
        );
        assert!(err_text(r).contains(REP_INS_MSG));
        let r = db.execute(
            "UPDATE OR REPLACE ledger_tasks SET id=?2 WHERE id=?1",
            [other, id],
        );
        assert!(err_text(r).contains(REP_UPD_MSG));
    }

    #[test]
    fn stale_trigger_body_replaced_all_five() {
        let db = open("trg-stale");
        let id = queued(&db, "k");
        make_terminal(&db, id, "done");
        let other = queued(&db, "o");
        // Plant a weaker same-named trigger for each of the five (an older build's leftovers).
        for (name, _) in LEDGER_TRIGGERS {
            db.execute_batch(&format!(
                "DROP TRIGGER {name}; CREATE TRIGGER {name} BEFORE DELETE ON ledger_tasks \
                 WHEN 0 BEGIN SELECT 1; END"
            ))
            .unwrap();
        }
        assert!(db
            .execute("UPDATE ledger_tasks SET reason='x' WHERE id=?1", [id])
            .is_ok());
        ensure_schema(&db).unwrap();
        for (name, sql) in LEDGER_TRIGGERS {
            assert_eq!(trigger_sql(&db, name), sql, "{name}");
        }
        assert_all_five_guard(&db, id, other);
    }

    #[test]
    fn failed_first_install_leaves_no_ledger_object() {
        // Invariant I1-install: a table is never committed without its triggers. A fresh file
        // whose install fails on its last trigger must show no ledger table or trigger, to the
        // installing connection and to a second one.
        let path = temp_db("fresh-fail");
        let db = Connection::open(&path).unwrap();
        db.pragma_update(None, "journal_mode", "WAL").unwrap();
        let broken = "CREATE TRIGGER ledger_tasks_broken BEFORE UPDATE ON no_such_table \
                      BEGIN SELECT 1; END";
        let plan = [LEDGER_TRIGGERS[0], ("ledger_tasks_broken", broken)];
        let e = install_ledger(&db, &plan).unwrap_err().to_string();
        assert!(
            e.contains("ledger_tasks_broken"),
            "error must name the trigger: {e}"
        );
        assert!(db.is_autocommit());
        let other = Connection::open(&path).unwrap();
        for c in [&db, &other] {
            assert_eq!(ledger_objects(c, "table"), 0);
            assert_eq!(ledger_objects(c, "trigger"), 0);
        }
    }

    #[test]
    fn missing_index_is_recreated_without_touching_triggers() {
        let db = open("idx-missing");
        db.execute_batch("DROP INDEX ledger_tasks_sched").unwrap();
        ensure_schema(&db).unwrap();
        assert_eq!(ledger_objects(&db, "index"), 2);
        for (name, sql) in LEDGER_TRIGGERS {
            assert_eq!(trigger_sql(&db, name), sql, "{name}");
        }
    }

    #[test]
    fn near_miss_trigger_body_is_replaced() {
        let db = open("near-miss");
        for (name, sql) in LEDGER_TRIGGERS {
            let near = sql.replacen("ledger:", "ledgr:", 1);
            assert_ne!(near, sql);
            db.execute_batch(&format!("DROP TRIGGER {name}; {near}"))
                .unwrap();
            ensure_schema(&db).unwrap();
            assert_eq!(trigger_sql(&db, name), sql, "{name}");
        }
    }

    #[test]
    fn ensure_schema_concurrent_two_connections() {
        let path = temp_db("concurrent");
        // The WAL switch on a fresh file can fail BUSY without waiting (pre-existing, outside the
        // ledger), so the race under test starts from a WAL file with no ledger objects.
        let first = Connection::open(&path).unwrap();
        first.pragma_update(None, "journal_mode", "WAL").unwrap();
        let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
        let runs: Vec<_> = (0..2)
            .map(|_| {
                let (path, gate) = (path.clone(), gate.clone());
                std::thread::spawn(move || {
                    let db = Connection::open(path).unwrap();
                    gate.wait();
                    (0..20)
                        .map(|_| ensure_schema(&db).map_err(|e| e.to_string()))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        for run in runs {
            for (i, r) in run.join().unwrap().into_iter().enumerate() {
                assert_eq!(r, Ok(()), "iteration {i}");
            }
        }
        let db = Connection::open(&path).unwrap();
        assert_eq!(ledger_objects(&db, "trigger"), 5);
        for (name, sql) in LEDGER_TRIGGERS {
            assert_eq!(trigger_sql(&db, name), sql, "{name}");
        }
    }

    #[test]
    fn install_is_atomic_on_failure() {
        let db = open("atomic");
        let id = queued(&db, "k");
        make_terminal(&db, id, "done");
        let weak = "CREATE TRIGGER ledger_tasks_terminal_final BEFORE UPDATE ON ledger_tasks \
                    WHEN 0 BEGIN SELECT 1; END";
        let broken = "CREATE TRIGGER ledger_tasks_broken BEFORE UPDATE ON no_such_table \
                      BEGIN SELECT 1; END";
        let plan = [
            ("ledger_tasks_terminal_final", weak),
            ("ledger_tasks_broken", broken),
        ];
        let e = install_ledger(&db, &plan).unwrap_err().to_string();
        assert!(e.contains("ledger_tasks_broken"), "{e}");
        assert!(
            db.is_autocommit(),
            "the failed install left a transaction open"
        );
        // The first replacement was rolled back: the strong guard is still installed.
        assert_eq!(trigger_sql(&db, LEDGER_TRIGGERS[0].0), LEDGER_TRIGGERS[0].1);
        let r = db.execute("UPDATE ledger_tasks SET reason='x' WHERE id=?1", [id]);
        assert!(err_text(r).contains(UPD_MSG));
    }

    #[test]
    fn fast_path_takes_no_write_lock() {
        let path = temp_db("fastpath");
        let holder = Connection::open(&path).unwrap();
        ensure_schema(&holder).unwrap();
        let probe = Connection::open(&path).unwrap();
        probe
            .busy_timeout(std::time::Duration::from_millis(100))
            .unwrap();
        holder.execute_batch("BEGIN IMMEDIATE").unwrap();
        let t = std::time::Instant::now();
        install_ledger(&probe, &LEDGER_TRIGGERS).unwrap();
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
        // Contrast: with a stale trigger the same call needs the write lock and reports busy.
        holder.execute_batch("ROLLBACK").unwrap();
        holder
            .execute_batch(&format!(
                "DROP TRIGGER {0}; CREATE TRIGGER {0} BEFORE DELETE ON ledger_tasks WHEN 0 \
                 BEGIN SELECT 1; END; BEGIN IMMEDIATE",
                LEDGER_TRIGGERS[0].0
            ))
            .unwrap();
        let e = install_ledger(&probe, &LEDGER_TRIGGERS)
            .unwrap_err()
            .to_string();
        assert!(e.contains("locked") || e.contains("busy"), "{e}");
    }

    #[test]
    fn born_queued_rejects_every_non_queued_status_and_nonzero_attempt() {
        let db = open("trg-born");
        for status in [
            "running",
            "blocked",
            "done",
            "failed",
            "cancelled",
            "leased",
        ] {
            assert!(
                err_text(raw_insert(&db, status, 0)).contains(BORN_MSG),
                "{status}"
            );
        }
        for attempt in [1, -1] {
            assert!(err_text(raw_insert(&db, "queued", attempt)).contains(BORN_MSG));
        }
    }

    #[test]
    fn terminal_guard_is_scoped_to_its_dedupe_identity() {
        let db = open("trg-ident");
        let id = queued(&db, "k");
        make_terminal(&db, id, "done");
        let ins = |cwd: &str, q: &str| {
            db.execute(
                "INSERT INTO ledger_tasks (cwd, queue, dedupe_key, spec_json, status, attempt, \
                 created_ms, updated_ms) VALUES (?1,?2,'k','{}','queued',0,1,1)",
                params![cwd, q],
            )
        };
        assert_eq!(ins("/w2", "q").unwrap(), 1);
        assert_eq!(ins("/w", "q2").unwrap(), 1);
        let live = queued(&db, "live");
        let n = db.execute(
            "INSERT OR REPLACE INTO ledger_tasks (id, cwd, queue, dedupe_key, spec_json, status, \
             attempt, created_ms, updated_ms) VALUES (?1,'/w','q','live','{}','queued',0,1,2)",
            [live],
        );
        assert_eq!(n.unwrap(), 1);
        assert_eq!(
            db.execute(
                "UPDATE ledger_tasks SET dedupe_key='live2' WHERE id=?1",
                [live]
            )
            .unwrap(),
            1
        );
    }

    // ---- P1-a1b: intake and reads ----

    fn task(key: Option<&str>, spec: &str) -> NewTask {
        NewTask {
            cwd: "/w".into(),
            queue: "q".into(),
            dedupe_key: key.map(Into::into),
            batch_id: None,
            spec_json: spec.into(),
            max_attempts: 3,
        }
    }

    fn counts(db: &Connection) -> (i64, i64) {
        (count(db, "ledger_tasks"), count(db, "ledger_events"))
    }

    fn submit(db: &mut Connection, t: &NewTask) -> Result<Intake, LedgerError> {
        let clock = FakeClock::new(1_000);
        Ledger::new(db, &clock).submit(t, "test")
    }

    fn batch(db: &mut Connection, ts: &[NewTask]) -> Result<Vec<Intake>, LedgerError> {
        let clock = FakeClock::new(1_000);
        Ledger::new(db, &clock).submit_batch(ts, "test")
    }

    fn invalid(r: Result<Intake, LedgerError>) -> bool {
        matches!(r, Err(LedgerError::InvalidSpec(_)))
    }

    #[test]
    fn submit_creates_queued_row_and_one_event() {
        let mut db = open("in-born");
        let i = submit(&mut db, &task(Some("k"), r#"{"a":1}"#)).unwrap();
        assert!(i.created);
        let row = get(&db, i.id).unwrap().unwrap();
        assert_eq!((row.status, row.attempt), (TaskStatus::Queued, 0));
        assert_eq!(counts(&db), (1, 1));
        let ev = events(&db, i.id).unwrap();
        assert_eq!(ev.len(), 1);
        assert_eq!(
            (ev[0].from_status, ev[0].to_status),
            (None, TaskStatus::Queued)
        );
        assert_eq!((ev[0].attempt, ev[0].actor.as_str()), (0, "test"));
        assert_eq!(ev[0].detail, None);
    }

    #[test]
    fn submit_same_identity_match_reuses() {
        let mut db = open("in-reuse");
        let t = task(Some("k"), r#"{"a":1}"#);
        let first = submit(&mut db, &t).unwrap();
        let before = get(&db, first.id).unwrap();
        let again = submit(&mut db, &t).unwrap();
        assert_eq!(
            again,
            Intake {
                id: first.id,
                created: false
            }
        );
        assert_eq!(counts(&db), (1, 1));
        assert_eq!(get(&db, first.id).unwrap(), before);
    }

    #[test]
    fn submit_same_key_different_spec_conflicts() {
        let mut db = open("in-conflict");
        let id = submit(&mut db, &task(Some("k"), r#"{"a":1}"#)).unwrap().id;
        let r = submit(&mut db, &task(Some("k"), r#"{"a":2}"#));
        assert!(matches!(r, Err(LedgerError::DedupeConflict { id: c }) if c == id));
        assert_eq!(counts(&db), (1, 1));
    }

    #[test]
    fn submit_same_key_different_batch_or_attempts_conflicts() {
        let mut db = open("in-conflict2");
        let t = task(Some("k"), "{}");
        let id = submit(&mut db, &t).unwrap().id;
        let other_batch = NewTask {
            batch_id: Some("b".into()),
            ..t.clone()
        };
        let r = submit(&mut db, &other_batch);
        assert!(matches!(r, Err(LedgerError::DedupeConflict { id: c }) if c == id));
        let other_max = NewTask {
            max_attempts: 4,
            ..t
        };
        let r = submit(&mut db, &other_max);
        assert!(matches!(r, Err(LedgerError::DedupeConflict { id: c }) if c == id));
        assert_eq!(counts(&db), (1, 1));
    }

    #[test]
    fn submit_reuses_terminal_row_on_match() {
        let mut db = open("in-terminal");
        let t = task(Some("k"), "{}");
        let id = submit(&mut db, &t).unwrap().id;
        make_terminal(&db, id, "done");
        let before = get(&db, id).unwrap();
        assert_eq!(submit(&mut db, &t).unwrap(), Intake { id, created: false });
        assert_eq!(get(&db, id).unwrap(), before);
        // B22c: same identity, changed max_attempts → conflict.
        let r = submit(
            &mut db,
            &NewTask {
                max_attempts: 5,
                ..t
            },
        );
        assert!(matches!(r, Err(LedgerError::DedupeConflict { id: c }) if c == id));
        assert_eq!(counts(&db), (1, 1));
    }

    #[test]
    fn submit_batch_rejects_in_batch_duplicate() {
        let mut db = open("in-dup");
        let t = task(Some("k"), "{}");
        let r = batch(&mut db, &[t.clone(), t]);
        match r {
            Err(LedgerError::Batch { index, source }) => {
                assert_eq!(index, 1);
                assert!(matches!(*source, LedgerError::DedupeConflict { .. }));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(counts(&db), (0, 0));
    }

    #[test]
    fn submit_batch_rolls_back_on_bad_item() {
        let mut db = open("in-rollback");
        submit(&mut db, &task(Some("held"), r#"{"a":1}"#)).unwrap();
        let before = counts(&db);
        let ok = task(Some("new"), "{}");
        let r = batch(&mut db, &[ok.clone(), task(None, "[]")]);
        assert!(matches!(r, Err(LedgerError::Batch { index: 1, ref source })
            if matches!(**source, LedgerError::InvalidSpec(_))));
        assert_eq!(counts(&db), before);
        let clash = task(Some("held"), r#"{"a":2}"#);
        let r = batch(&mut db, &[ok.clone(), task(None, "{}"), clash]);
        assert!(matches!(r, Err(LedgerError::Batch { index: 2, ref source })
            if matches!(**source, LedgerError::DedupeConflict { .. })));
        assert_eq!(counts(&db), before);
        assert_eq!(batch(&mut db, &[ok]).unwrap().len(), 1);
    }

    #[test]
    fn submit_batch_same_key_two_queues_ok() {
        let mut db = open("in-queues");
        let a = task(Some("k"), "{}");
        let b = NewTask {
            queue: "q2".into(),
            ..a.clone()
        };
        let got = batch(&mut db, &[a, b]).unwrap();
        assert!(got.iter().all(|i| i.created));
        assert_ne!(got[0].id, got[1].id);
        assert_eq!(counts(&db), (2, 2));
    }

    #[test]
    fn submit_keyless_never_dedupes() {
        let mut db = open("in-keyless");
        let t = task(None, "{}");
        let got = batch(&mut db, &[t.clone(), t]).unwrap();
        assert!(got.iter().all(|i| i.created));
        assert_eq!(counts(&db), (2, 2));
    }

    #[test]
    fn same_key_two_cwds_are_two_tasks() {
        let mut db = open("in-cwds");
        let a = task(Some("k"), r#"{"a":1}"#);
        let b = NewTask {
            cwd: "/other".into(),
            spec_json: r#"{"b":1}"#.into(),
            ..a.clone()
        };
        let ia = submit(&mut db, &a).unwrap();
        let ib = submit(&mut db, &b).unwrap();
        assert!(ia.created && ib.created && ia.id != ib.id);
        let f = ListFilter {
            cwd: Some("/w".into()),
            ..ListFilter::default()
        };
        let rows = list(&db, &f).unwrap();
        assert_eq!(rows.iter().map(|r| r.id).collect::<Vec<_>>(), vec![ia.id]);
    }

    #[test]
    fn submit_rejects_max_attempts_out_of_range() {
        let mut db = open("in-max");
        for m in [0, 101] {
            assert!(invalid(submit(
                &mut db,
                &NewTask {
                    max_attempts: m,
                    ..task(None, "{}")
                }
            )));
        }
        for m in [1, 100] {
            assert!(submit(
                &mut db,
                &NewTask {
                    max_attempts: m,
                    ..task(None, "{}")
                }
            )
            .is_ok());
        }
    }

    #[test]
    fn submit_rejects_non_object_spec() {
        let mut db = open("in-object");
        for spec in ["[]", r#""x""#, "1", "{", "", "null"] {
            let r = submit(&mut db, &task(None, spec));
            match r {
                Err(LedgerError::InvalidSpec(why)) => {
                    assert_eq!(why, "spec_json must be a JSON object");
                }
                other => panic!("{spec}: {other:?}"),
            }
        }
        assert_eq!(counts(&db), (0, 0));
    }

    #[test]
    fn submit_spec_size_cap_boundary() {
        let mut db = open("in-size");
        let body = |n: usize| format!(r#"{{"x":"{}"}}"#, "a".repeat(n - 8));
        let exact = body(MAX_SPEC_BYTES);
        assert_eq!(exact.len(), MAX_SPEC_BYTES);
        assert!(submit(&mut db, &task(None, &exact)).is_ok());
        let over = body(MAX_SPEC_BYTES + 1);
        assert!(matches!(
            submit(&mut db, &task(None, &over)),
            Err(LedgerError::SpecTooLarge)
        ));
        // Size is checked before parse: an oversized non-object is still SpecTooLarge.
        let junk = "x".repeat(MAX_SPEC_BYTES + 1);
        assert!(matches!(
            submit(&mut db, &task(None, &junk)),
            Err(LedgerError::SpecTooLarge)
        ));
        assert_eq!(counts(&db), (1, 1));
    }

    #[test]
    fn submit_rejects_bad_queue_or_cwd() {
        let mut db = open("in-queue");
        let t = task(None, "{}");
        assert!(invalid(submit(
            &mut db,
            &NewTask {
                queue: String::new(),
                ..t.clone()
            }
        )));
        assert!(invalid(submit(
            &mut db,
            &NewTask {
                queue: "q".repeat(257),
                ..t.clone()
            }
        )));
        assert!(invalid(submit(
            &mut db,
            &NewTask {
                cwd: String::new(),
                ..t.clone()
            }
        )));
        assert!(submit(
            &mut db,
            &NewTask {
                queue: "q".repeat(256),
                ..t.clone()
            }
        )
        .is_ok());
        let clock = FakeClock::new(1);
        assert!(invalid(Ledger::new(&mut db, &clock).submit(&t, "")));
        assert_eq!(counts(&db), (1, 1));
    }

    #[test]
    fn submit_rejects_empty_key_strings() {
        let mut db = open("in-empty");
        let t = task(Some(""), "{}");
        assert!(invalid(submit(&mut db, &t)));
        let t = NewTask {
            batch_id: Some(String::new()),
            ..task(None, "{}")
        };
        assert!(invalid(submit(&mut db, &t)));
        assert_eq!(counts(&db), (0, 0));
    }

    #[test]
    fn get_and_events_unknown_id() {
        let db = open("rd-unknown");
        assert_eq!(get(&db, 42).unwrap(), None);
        assert!(events(&db, 42).unwrap().is_empty());
    }

    #[test]
    fn list_filters_and_orders_newest_first() {
        let mut db = open("rd-list");
        let mk = |cwd: &str, q: &str, b: Option<&str>| NewTask {
            cwd: cwd.into(),
            queue: q.into(),
            dedupe_key: None,
            batch_id: b.map(Into::into),
            spec_json: "{}".into(),
            max_attempts: 3,
        };
        let ids: Vec<i64> = batch(
            &mut db,
            &[
                mk("/a", "q1", Some("b1")),
                mk("/a", "q2", None),
                mk("/b", "q1", Some("b1")),
                mk("/a", "q1", None),
            ],
        )
        .unwrap()
        .iter()
        .map(|i| i.id)
        .collect();
        make_terminal(&db, ids[3], "done");
        let pick =
            |f: ListFilter| -> Vec<i64> { list(&db, &f).unwrap().iter().map(|r| r.id).collect() };
        let d = ListFilter::default;
        assert_eq!(pick(d()), vec![ids[3], ids[2], ids[1], ids[0]]);
        assert_eq!(
            pick(ListFilter {
                cwd: Some("/a".into()),
                ..d()
            }),
            vec![ids[3], ids[1], ids[0]]
        );
        assert_eq!(
            pick(ListFilter {
                queue: Some("q1".into()),
                ..d()
            }),
            vec![ids[3], ids[2], ids[0]]
        );
        assert_eq!(
            pick(ListFilter {
                batch_id: Some("b1".into()),
                ..d()
            }),
            vec![ids[2], ids[0]]
        );
        assert_eq!(
            pick(ListFilter {
                status: Some(TaskStatus::Queued),
                ..d()
            }),
            vec![ids[2], ids[1], ids[0]]
        );
        let combined = ListFilter {
            cwd: Some("/a".into()),
            queue: Some("q1".into()),
            status: Some(TaskStatus::Queued),
            ..d()
        };
        assert_eq!(pick(combined), vec![ids[0]]);
        // Filters apply before LIMIT: the one /b row is found even with limit 1.
        assert_eq!(
            pick(ListFilter {
                cwd: Some("/b".into()),
                limit: 1,
                ..d()
            }),
            vec![ids[2]]
        );
    }

    #[test]
    fn list_limit_is_clamped() {
        let mut db = open("rd-limit");
        let ts: Vec<NewTask> = (0..1001).map(|_| task(None, "{}")).collect();
        batch(&mut db, &ts).unwrap();
        let n = |limit| {
            list(
                &db,
                &ListFilter {
                    limit,
                    ..ListFilter::default()
                },
            )
            .unwrap()
            .len()
        };
        assert_eq!(n(0), 1);
        assert_eq!(n(5000), 1000);
        assert_eq!(n(7), 7);
    }

    #[test]
    fn tables_present_probe() {
        let db = Connection::open(temp_db("rd-probe")).unwrap();
        db.execute_batch("CREATE TABLE sessions (id TEXT PRIMARY KEY)")
            .unwrap();
        assert!(!tables_present(&db).unwrap());
        ensure_schema(&db).unwrap();
        assert!(tables_present(&db).unwrap());
        // SQLite names are case-insensitive: an upper-case pair counts, one table alone does not.
        let upper = Connection::open_in_memory().unwrap();
        upper
            .execute_batch("CREATE TABLE LEDGER_TASKS (x)")
            .unwrap();
        assert!(!tables_present(&upper).unwrap());
        upper
            .execute_batch("CREATE TABLE Ledger_Events (x)")
            .unwrap();
        assert!(tables_present(&upper).unwrap());
    }

    /// A clock that records whether the ledger's write lock was held when it was sampled, by
    /// trying to take it from a second connection.
    struct LockProbeClock {
        path: PathBuf,
        held: std::cell::Cell<Option<bool>>,
    }

    impl LedgerClock for LockProbeClock {
        fn now_ms(&self) -> i64 {
            let probe = Connection::open(&self.path).unwrap();
            probe.busy_timeout(std::time::Duration::ZERO).unwrap();
            let held = probe.execute_batch("BEGIN IMMEDIATE").is_err();
            if !held {
                probe.execute_batch("ROLLBACK").unwrap();
            }
            self.held.set(Some(held));
            5_000
        }
    }

    #[test]
    fn submit_samples_clock_under_the_write_lock() {
        let path = temp_db("in-lock-clock");
        let mut db = Connection::open(&path).unwrap();
        ensure_schema(&db).unwrap();
        let clock = LockProbeClock {
            path,
            held: std::cell::Cell::new(None),
        };
        let id = Ledger::new(&mut db, &clock)
            .submit(&task(None, "{}"), "test")
            .unwrap()
            .id;
        assert_eq!(clock.held.get(), Some(true));
        assert_eq!(get(&db, id).unwrap().unwrap().created_ms, 5_000);
    }

    #[test]
    fn errors_never_carry_spec_content() {
        const MARK: &str = "SPEC-MARKER-91c4";
        let mut db = open("in-mark");
        let spec = |v: &str| format!(r#"{{"m":"{MARK}-{v}"}}"#);
        submit(&mut db, &task(Some("k"), &spec("a"))).unwrap();
        let mut errs = vec![
            submit(&mut db, &task(Some("k"), &spec("b"))).unwrap_err(),
            batch(
                &mut db,
                &[task(None, &spec("c")), task(Some("k"), &spec("d"))],
            )
            .unwrap_err(),
            submit(&mut db, &task(None, &format!(r#"["{MARK}"]"#))).unwrap_err(),
            submit(&mut db, &task(None, &MARK.repeat(MAX_SPEC_BYTES))).unwrap_err(),
        ];
        let dup = task(Some("d"), &spec("e"));
        errs.push(batch(&mut db, &[dup.clone(), dup]).unwrap_err());
        assert!(matches!(errs[1], LedgerError::Batch { index: 1, .. }));
        for e in &errs {
            for text in [e.to_string(), format!("{e:?}")] {
                assert!(!text.contains(MARK), "{text}");
            }
        }
        assert_eq!(counts(&db), (1, 1));
    }

    #[test]
    fn submit_rejects_empty_actor() {
        let mut db = open("in-actor");
        let clock = FakeClock::new(1);
        let mut ledger = Ledger::new(&mut db, &clock);
        let t = task(None, "{}");
        assert!(matches!(
            ledger.submit(&t, ""),
            Err(LedgerError::InvalidSpec(_))
        ));
        let r = ledger.submit_batch(&[t], "");
        assert!(matches!(r, Err(LedgerError::InvalidSpec(_))));
        assert_eq!(counts(&db), (0, 0));
    }

    #[test]
    fn row_mapper_rejects_unknown_status() {
        let db = Connection::open_in_memory().unwrap();
        let sql = "SELECT 1, '/w', 'q', NULL, NULL, '{}', 'bogus', 0, 3, NULL, NULL, NULL, NULL, \
                   NULL, 1, 1, NULL";
        let r = db.query_row(sql, [], task_row);
        assert!(
            matches!(r, Err(rusqlite::Error::FromSqlConversionFailure(6, _, _))),
            "{r:?}"
        );
        let r = db.query_row(
            "SELECT 1, 1, 'nope', 'queued', 0, 'a', NULL, 1",
            [],
            event_row,
        );
        assert!(
            matches!(r, Err(rusqlite::Error::FromSqlConversionFailure(2, _, _))),
            "{r:?}"
        );
        let r = db.query_row(
            "SELECT 1, 1, NULL, 'queued', -1, 'a', NULL, 1",
            [],
            event_row,
        );
        assert!(
            matches!(r, Err(rusqlite::Error::FromSqlConversionFailure(4, _, _))),
            "{r:?}"
        );
    }

    #[test]
    fn submit_stamps_ledger_clock() {
        let mut db = open("in-clock");
        let clock = FakeClock::new(0);
        clock.set(77_000);
        let id = Ledger::new(&mut db, &clock)
            .submit(&task(None, "{}"), "test")
            .unwrap()
            .id;
        let row = get(&db, id).unwrap().unwrap();
        assert_eq!((row.created_ms, row.updated_ms), (77_000, 77_000));
        assert_eq!(events(&db, id).unwrap()[0].at_ms, 77_000);
    }

    #[test]
    fn reads_do_not_take_write_lock() {
        let path = temp_db("rd-lock");
        let mut writer = Connection::open(&path).unwrap();
        ensure_schema(&writer).unwrap();
        let id = submit(&mut writer, &task(None, "{}")).unwrap().id;
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let reader = Connection::open(&path).unwrap();
        reader
            .busy_timeout(std::time::Duration::from_millis(50))
            .unwrap();
        let t = std::time::Instant::now();
        assert!(get(&reader, id).unwrap().is_some());
        assert_eq!(list(&reader, &ListFilter::default()).unwrap().len(), 1);
        assert_eq!(events(&reader, id).unwrap().len(), 1);
        assert!(tables_present(&reader).unwrap());
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
        assert!(!writer.is_autocommit(), "the writer still holds its lock");
        writer.execute_batch("ROLLBACK").unwrap();
    }
}
