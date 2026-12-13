//! Durable task ledger (chela#1388 P1): tasks and their audit events in the session DB.
//!
//! **Invariant: I1 — at most one terminal transition, decided on the ledger's own clock.**
//! A `ledger_tasks` row enters a terminal status (`done`, `failed`, `cancelled`) at most once;
//! afterwards its row can no longer be updated or deleted (DB triggers, not Rust code, enforce
//! this), and a task is only ever *born* `queued` with `attempt = 0`. Every accepted status
//! change writes one `ledger_events` row in the same transaction. This module (P1-a1a) holds the
//! schema's Rust side: types and the clock; intake and reads follow in P1-a1b. The lease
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

use std::fmt::{Display, Formatter};
#[cfg(test)]
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{ensure_schema, install_ledger, LEDGER_TRIGGERS};
    use rusqlite::{params, Connection};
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
}
