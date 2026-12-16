//! Mailbox (chela#1388 P2-a1a): durable child → parent messages in the session DB.
//!
//! **Invariant: I5-store.** A `mail_messages` row is born `pending` with `attempts = 0` and no
//! delivered fields. Its identity columns (`id, addressed_session_id, sender, cwd, cross_cwd,
//! dedupe_key, body, created_ms`) never change. It leaves `pending` at most once, to exactly one
//! of `delivered`, `cancelled` or `poisoned`, and a non-pending row can be neither updated nor
//! deleted (nor replaced). While pending, `attempts` only grows by 1, and reaching 5 means
//! `poisoned`. `state = 'delivered'` holds exactly when all three delivered fields are set. DB
//! triggers and CHECKs enforce all of this (`store::MAIL_TRIGGERS`), verified by full SQL text
//! on each open. `send`, `cancel`, the bump and the ack come in P2-a1b and P2-a2. A body is
//! never logged, nor put in an error or in `Debug` output.

use std::fmt::{Debug, Display, Formatter};

use rusqlite::{Connection, OptionalExtension};

use crate::store::StoreError;

/// Where a mail row is in its life. Every state but `Pending` is terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailState {
    Pending,
    Delivered,
    Cancelled,
    Poisoned,
}

impl MailState {
    pub const ALL: [Self; 4] = [
        Self::Pending,
        Self::Delivered,
        Self::Cancelled,
        Self::Poisoned,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::Cancelled => "cancelled",
            Self::Poisoned => "poisoned",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|st| st.as_str() == s)
    }

    pub fn is_terminal(self) -> bool {
        self != Self::Pending
    }
}

/// One `mail_messages` row. `Debug` prints the body's length, never its text.
#[derive(Clone, PartialEq, Eq)]
pub struct MailRow {
    pub id: i64,
    /// The session the sender addressed; the idempotency namespace (R2 F4).
    pub addressed_session_id: String,
    pub sender: String,
    /// The sender's canonical cwd.
    pub cwd: String,
    /// Sent with `--all-cwd`: may be pulled by a session in another cwd.
    pub cross_cwd: bool,
    pub dedupe_key: Option<String>,
    pub body: String,
    pub created_ms: i64,
    pub state: MailState,
    pub attempts: u32,
    pub delivered_msg_id: Option<i64>,
    pub delivered_session_id: Option<String>,
    pub delivered_at_ms: Option<i64>,
    pub terminal_reason: Option<String>,
}

impl Debug for MailRow {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailRow")
            .field("id", &self.id)
            .field("addressed_session_id", &self.addressed_session_id)
            .field("sender", &self.sender)
            .field("dedupe_key", &self.dedupe_key)
            .field("body_bytes", &self.body.len())
            .field("state", &self.state)
            .field("attempts", &self.attempts)
            .field("delivered_msg_id", &self.delivered_msg_id)
            .field("delivered_session_id", &self.delivered_session_id)
            .finish_non_exhaustive()
    }
}

/// Mailbox errors. None carries a body. The send-path variants (unknown recipient, invalid
/// message, dedupe conflict, rate limit, full mailbox, clock) arrive with `send` in P2-a1b.
#[derive(Debug)]
pub enum MailError {
    Store(StoreError),
}

impl Display for MailError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for MailError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(e) => Some(e),
        }
    }
}

impl From<StoreError> for MailError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<rusqlite::Error> for MailError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Store(StoreError::Sql(e))
    }
}

const MAIL_COLS: &str = "id, addressed_session_id, sender, cwd, cross_cwd, dedupe_key, body, \
    created_ms, state, attempts, delivered_msg_id, delivered_session_id, delivered_at_ms, \
    terminal_reason";

fn mail_row(r: &rusqlite::Row) -> rusqlite::Result<MailRow> {
    let state: String = r.get(8)?;
    let bad = Box::new(std::io::Error::other(format!(
        "unknown mail state {state:?}"
    )));
    Ok(MailRow {
        id: r.get(0)?,
        addressed_session_id: r.get(1)?,
        sender: r.get(2)?,
        cwd: r.get(3)?,
        cross_cwd: r.get(4)?,
        dedupe_key: r.get(5)?,
        body: r.get(6)?,
        created_ms: r.get(7)?,
        state: MailState::parse(&state).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, bad)
        })?,
        attempts: r.get(9)?,
        delivered_msg_id: r.get(10)?,
        delivered_session_id: r.get(11)?,
        delivered_at_ms: r.get(12)?,
        terminal_reason: r.get(13)?,
    })
}

/// One mail row by id; `None` when absent. Reads take no write lock.
pub fn get(db: &Connection, id: i64) -> Result<Option<MailRow>, MailError> {
    let sql = format!("SELECT {MAIL_COLS} FROM mail_messages WHERE id=?1");
    Ok(db.query_row(&sql, [id], mail_row).optional()?)
}

#[cfg(test)]
mod tests {
    use super::MailState::{Cancelled, Delivered, Pending, Poisoned};
    use super::*;
    use crate::store::{ensure_schema, install_mailbox, install_mailbox_locked, mail_drift};
    use crate::store::{MAIL_INDEXES, MAIL_TRIGGERS};

    const MOVE: &str = "mail: only a pending row changes, by an allowed transition";
    const DELIVER: &str = "state='delivered', delivered_msg_id=7, delivered_session_id='s1', \
                           delivered_at_ms=9";

    /// Test helper: a pending row keyed `key`.
    fn test_insert(db: &Connection, key: Option<&str>) -> i64 {
        let sql = "INSERT INTO mail_messages (addressed_session_id, sender, cwd, dedupe_key, \
                   body, created_ms) VALUES ('s1', 'kid', '/w', ?1, 'hello', 1)";
        db.execute(sql, [key]).unwrap();
        db.last_insert_rowid()
    }

    /// Test helper: the ack's shape (P2-a2); it changes no row unless the row is pending.
    fn test_ack(db: &Connection, id: i64, at: i64) -> rusqlite::Result<usize> {
        let sql = "UPDATE mail_messages SET state='delivered', delivered_msg_id=?2, \
                   delivered_session_id='s1', delivered_at_ms=?2 WHERE id=?1 AND state='pending'";
        db.execute(sql, [id, at])
    }

    /// Test helper: one attempt; the fifth poisons the row in the same UPDATE.
    fn test_bump(db: &Connection, id: i64) -> usize {
        let sql = "UPDATE mail_messages SET attempts=attempts+1, state=CASE WHEN attempts>=4 \
                   THEN 'poisoned' ELSE 'pending' END WHERE id=?1 AND state='pending'";
        db.execute(sql, [id]).unwrap()
    }

    fn mem() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        install_mailbox(&db).unwrap();
        db
    }

    fn temp_db(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("chela-mail-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir); // a fresh file, even under a reused pid
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("sessions.db")
    }

    fn update(db: &Connection, id: i64, set: &str) -> rusqlite::Result<usize> {
        db.execute(&format!("UPDATE mail_messages SET {set} WHERE id=?1"), [id])
    }

    fn err(r: rusqlite::Result<usize>) -> String {
        r.unwrap_err().to_string()
    }

    fn row(db: &Connection, id: i64) -> MailRow {
        get(db, id).unwrap().unwrap()
    }

    /// A fresh row (with its own dedupe key) moved to `state`; a poisoned row has 5 attempts.
    fn row_in(db: &Connection, state: MailState) -> i64 {
        let id = test_insert(db, Some(&format!("k{}", db.last_insert_rowid())));
        match state {
            Pending => {}
            Delivered => assert_eq!(test_ack(db, id, 9).unwrap(), 1),
            Cancelled => assert_eq!(update(db, id, "state='cancelled'").unwrap(), 1),
            Poisoned => (0..5).for_each(|_| assert_eq!(test_bump(db, id), 1)),
        }
        id
    }

    fn object_sql(db: &Connection, name: &str) -> String {
        let q = "SELECT sql FROM sqlite_master WHERE name=?1";
        db.query_row(q, [name], |r| r.get(0)).unwrap()
    }

    fn batch(db: &Connection, sql: &str) {
        db.execute_batch(sql).unwrap();
    }

    fn install_err(db: &Connection) -> String {
        install_mailbox(db).unwrap_err().to_string()
    }

    fn note(kind: &str, name: &str) -> String {
        format!("mailbox {kind} {name} was missing or stale, replaced")
    }

    /// A repaired guard is reported by name; a fresh install reports nothing.
    fn repair_notes(db: &Connection) -> Vec<String> {
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        let notes = install_mailbox_locked(db).unwrap();
        db.execute_batch("COMMIT").unwrap();
        notes
    }

    #[test]
    fn state_round_trips_and_debug_hides_body() {
        for s in MailState::ALL {
            assert_eq!(MailState::parse(s.as_str()), Some(s));
            assert_eq!(s.is_terminal(), s != Pending);
        }
        assert_eq!(MailState::parse("failed"), None);
        let db = mem();
        let id = row_in(&db, Delivered);
        let shown = format!("{:?}", row(&db, id));
        assert!(!shown.contains("hello") && shown.contains("body_bytes: 5"));
        assert!(get(&db, id + 1).unwrap().is_none());
    }

    /// R2 F3, one case per line: `<ok from a fresh pending row><ok from a pending row at 4
    /// attempts> <SET clause>` (Y/N).
    const MOVES: &str = "YN attempts=attempts+1
NN attempts=attempts+2
NN attempts=attempts-1
NN state='pending'
NY state='poisoned', attempts=5
NY state='poisoned', attempts=attempts+1
NN state='poisoned'
YY state='delivered', delivered_msg_id=7, delivered_session_id='s1', delivered_at_ms=9
NN state='delivered', delivered_msg_id=7
NN delivered_msg_id=7, delivered_session_id='s1', delivered_at_ms=9
YY state='cancelled'
YY state='cancelled', terminal_reason='operator'
NN state='cancelled', attempts=attempts+1
NN attempts=attempts+1, terminal_reason='x'
NN state='bogus'";

    /// Every allowed move passes; every other update, from every state, aborts and leaves the
    /// row as it was. Each identity change rides on an otherwise allowed move.
    #[test]
    fn transition_table() {
        let mut cases: Vec<(bool, bool, String)> = MOVES
            .lines()
            .map(|l| (&l[..1] == "Y", &l[1..2] == "Y", l[3..].to_string()))
            .collect();
        let identity = "id=id+1000;addressed_session_id='s2';sender='x';cwd='/x';cross_cwd=1;\
                        dedupe_key='k-x';dedupe_key=NULL;body='forged';created_ms=created_ms+1";
        for c in identity.split(';') {
            for ok in ["attempts=attempts+1", "state='cancelled'", DELIVER] {
                cases.push((false, false, format!("{ok}, {c}")));
            }
        }
        let db = mem();
        let froms = MailState::ALL
            .map(|s| (s, false))
            .into_iter()
            .chain([(Pending, true)]);
        for (fresh_ok, at4_ok, set) in &cases {
            for (from, at4) in froms.clone() {
                let id = row_in(&db, from);
                (0..if at4 { 4 } else { 0 }).for_each(|_| assert_eq!(test_bump(&db, id), 1));
                let (before, r) = (row(&db, id), update(&db, id, set));
                let ok = from == Pending && if at4 { *at4_ok } else { *fresh_ok };
                assert_eq!(r.is_ok(), ok, "{from:?} at4={at4}: {set}: {r:?}");
                if !ok {
                    assert_eq!(row(&db, id), before, "{from:?}: {set}");
                }
            }
        }
    }

    #[test]
    fn born_pending_only() {
        let db = mem();
        let r = row(&db, test_insert(&db, None));
        let born = (r.state, r.attempts, r.delivered_msg_id, r.terminal_reason);
        assert_eq!(born, (Pending, 0, None, None));
        let bad = "state|'delivered';state|'cancelled';state|'poisoned';attempts|1;\
                   delivered_msg_id|7;delivered_session_id|'s1';delivered_at_ms|9;\
                   terminal_reason|'x';state, delivered_msg_id, delivered_session_id, \
                   delivered_at_ms|'delivered', 7, 's1', 9";
        for (cols, vals) in bad.split(';').filter_map(|c| c.split_once('|')) {
            let sql = format!(
                "INSERT INTO mail_messages (addressed_session_id, sender, cwd, body, created_ms, \
                 {cols}) VALUES ('s1', 'kid', '/w', 'b', 1, {vals})"
            );
            let e = err(db.execute(&sql, []));
            assert!(e.contains("mail: rows are born pending"), "{cols}: {e}");
        }
    }

    /// Mutation (l): without the `OLD.state <> 'pending'` arm a terminal row re-enters an allowed
    /// arm (delivered → delivered elsewhere; cancelled or poisoned → cancelled).
    #[test]
    fn terminal_rows_frozen_update() {
        let db = mem();
        for from in [Delivered, Cancelled, Poisoned] {
            let id = row_in(&db, from);
            let before = row(&db, id);
            let nulls = "delivered_msg_id=NULL, delivered_session_id=NULL, delivered_at_ms=NULL";
            let cancel = format!("state='cancelled', {nulls}");
            let redeliver = "delivered_msg_id=8, delivered_session_id='s2', delivered_at_ms=10";
            for set in ["state=state", "terminal_reason='late'", &cancel, redeliver] {
                assert!(err(update(&db, id, set)).contains(MOVE), "{from:?}: {set}");
            }
            assert_eq!(row(&db, id), before);
        }
    }

    /// A terminal row survives DELETE and `INSERT OR REPLACE` (which deletes without firing
    /// DELETE triggers) by id or by dedupe identity; a pending row may go either way.
    #[test]
    fn terminal_rows_frozen_delete() {
        let db = mem();
        let ins = "INSERT OR REPLACE INTO mail_messages (id, addressed_session_id, sender, cwd, \
                   dedupe_key, body, created_ms)";
        for from in MailState::ALL {
            let id = row_in(&db, from);
            let key = row(&db, id).dedupe_key;
            let by_id = format!("{ins} VALUES (?1, 's1', 'kid', '/w', NULL, 'b', 2)");
            let by_key = format!("{ins} VALUES (NULL, 's1', 'kid', '/w', ?1, 'b', 2)");
            let rs = [
                db.execute(&by_id, [id]),
                db.execute(&by_key, [&key]),
                db.execute("DELETE FROM mail_messages WHERE id=?1", [id]),
            ];
            for (r, how) in rs.into_iter().zip(["(replace)", "(replace)", "(delete)"]) {
                if from.is_terminal() {
                    let want = format!("mail: terminal rows are final {how}");
                    assert!(
                        err(r).contains(&want) && row(&db, id).state == from,
                        "{want}"
                    );
                } else {
                    assert_eq!(r.unwrap(), 1, "{how}");
                }
            }
        }
    }

    /// The CHECKs alone (transition trigger dropped) tie `delivered` to all three fields.
    #[test]
    fn delivered_fields_check() {
        let db = mem();
        db.execute_batch("DROP TRIGGER mail_transition").unwrap();
        let id = row_in(&db, Pending);
        for set in [
            "state='delivered'",
            "state='delivered', delivered_msg_id=7",
            "state='delivered', delivered_msg_id=7, delivered_at_ms=9",
            "delivered_msg_id=7, delivered_session_id='s1', delivered_at_ms=9",
            "state='cancelled', delivered_msg_id=7, delivered_session_id='s1', delivered_at_ms=9",
        ] {
            let e = err(update(&db, id, set));
            assert!(e.contains("CHECK constraint failed"), "{set}: {e}");
        }
        assert_eq!(update(&db, id, DELIVER).unwrap(), 1);
    }

    #[test]
    fn attempts_bump_only_plus_one() {
        let db = mem();
        let id = row_in(&db, Pending);
        for n in 1..=4 {
            for set in "attempts=attempts+2;attempts=attempts;attempts=attempts-1".split(';') {
                assert!(err(update(&db, id, set)).contains(MOVE), "{n}: {set}");
            }
            assert_eq!((test_bump(&db, id), row(&db, id).attempts), (1, n));
        }
    }

    #[test]
    fn fifth_bump_poisons() {
        let db = mem();
        let id = row_in(&db, Pending);
        (0..4).for_each(|_| assert_eq!(test_bump(&db, id), 1));
        assert!(err(update(&db, id, "attempts=5")).contains(MOVE));
        assert_eq!(test_bump(&db, id), 1);
        let r = row(&db, id);
        assert_eq!((r.state, r.attempts, test_bump(&db, id)), (Poisoned, 5, 0));
    }

    /// Mutation (a): drop `state='pending'` from the ack WHERE and the trigger's terminal arm.
    #[test]
    fn double_ack_is_refused() {
        let db = mem();
        let id = row_in(&db, Pending);
        assert_eq!(test_ack(&db, id, 9).unwrap(), 1);
        let first = row(&db, id);
        match test_ack(&db, id, 10) {
            Ok(n) => assert_eq!(n, 0),
            Err(e) => assert!(e.to_string().contains(MOVE), "{e}"),
        }
        assert_eq!(row(&db, id), first);
    }

    #[test]
    fn install_fresh() {
        let db = Connection::open_in_memory().unwrap();
        assert!(repair_notes(&db).is_empty(), "a fresh install is silent");
        for (name, sql) in MAIL_INDEXES.iter().chain(&MAIL_TRIGGERS) {
            assert_eq!(object_sql(&db, name), *sql);
        }
    }

    #[test]
    fn install_repairs_stale_trigger() {
        let db = mem();
        for (name, sql) in MAIL_TRIGGERS {
            let near = sql.replacen("mail:", "mial:", 1);
            batch(&db, &format!("DROP TRIGGER {name}; {near}"));
            assert_eq!(repair_notes(&db), [note("trigger", name)]);
            assert_eq!(object_sql(&db, name), sql);
        }
        let (name, _) = MAIL_TRIGGERS[0];
        batch(&db, &format!("DROP TRIGGER {name}"));
        assert_eq!(repair_notes(&db), [note("trigger", name)]);
        assert!(repair_notes(&db).is_empty(), "repair is idempotent");
    }

    /// Mutation m-idx: compare indexes by name only → the same-named stale index is kept.
    #[test]
    fn install_repairs_stale_index() {
        let db = mem();
        let plant = "DROP INDEX mail_dedupe; \
            CREATE INDEX mail_dedupe ON mail_messages(addressed_session_id, sender, dedupe_key)";
        batch(&db, plant);
        assert!(mail_drift(&db).unwrap().is_some());
        assert_eq!(repair_notes(&db), [note("index", "mail_dedupe")]);
        assert_eq!(object_sql(&db, "mail_dedupe"), MAIL_INDEXES[0].1);
        batch(&db, "DROP INDEX mail_rate");
        assert_eq!(repair_notes(&db), [note("index", "mail_rate")]);
        // Duplicate keys make the unique rebuild a named conflict, rolled back.
        batch(&db, plant);
        (0..2).for_each(|_| _ = test_insert(&db, Some("k")));
        let e = install_err(&db);
        assert!(e.contains("rows that index mail_dedupe rejects"), "{e}");
        assert!(db.is_autocommit() && mail_drift(&db).unwrap().is_some());
    }

    /// A wrong-type object holding a mailbox name is a named conflict; it is never dropped.
    #[test]
    fn install_named_conflict_for_view() {
        for (kind, name, found) in [
            ("table", "mail_messages", "view"),
            ("index", "mail_pending", "view"),
            ("index", "mail_rate", "table"),
        ] {
            let db = mem();
            let block = match found {
                "view" => format!("CREATE VIEW {name} AS SELECT 1"),
                _ => format!("CREATE TABLE {name} (x)"),
            };
            batch(&db, &format!("DROP {kind} {name}; {block}"));
            let e = install_err(&db);
            let want = format!("mailbox {kind} {name} is blocked by a {found} of that name");
            assert!(e.contains(&want) && db.is_autocommit(), "{e}");
            let q = "SELECT type FROM sqlite_master WHERE name=?1 AND type<>'trigger'";
            let kept: String = db.query_row(q, [name], |r| r.get(0)).unwrap();
            assert_eq!(kept, found);
        }
    }

    #[test]
    fn install_concurrent_two_connections() {
        let path = temp_db("concurrent");
        // A fresh file's WAL switch can fail BUSY without waiting (outside the mailbox).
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
                        .collect()
                })
            })
            .collect();
        for run in runs {
            let results: Vec<_> = run.join().unwrap();
            assert!(results.iter().all(Result::is_ok), "{results:?}");
        }
        assert!(mail_drift(&first).unwrap().is_none());
    }

    #[test]
    fn install_fast_path_takes_no_write_lock() {
        let path = temp_db("fastpath");
        let holder = Connection::open(&path).unwrap();
        ensure_schema(&holder).unwrap();
        let probe = Connection::open(&path).unwrap();
        probe.pragma_update(None, "busy_timeout", 100).unwrap();
        holder.execute_batch("BEGIN IMMEDIATE").unwrap();
        install_mailbox(&probe).unwrap();
        // Contrast: with a stale trigger the same call needs the write lock and reports busy.
        holder.execute_batch("ROLLBACK").unwrap();
        let (name, sql) = MAIL_TRIGGERS[0];
        let near = sql.replacen("mail:", "mial:", 1);
        let stale = format!("DROP TRIGGER {name}; {near}; BEGIN IMMEDIATE");
        batch(&holder, &stale);
        let e = install_err(&probe);
        assert!(e.contains("locked") || e.contains("busy"), "{e}");
    }
}
