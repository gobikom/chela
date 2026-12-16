//! Mailbox (chela#1388 P2-a1a): durable child → parent messages in the session DB.
//!
//! **Invariant: I5-store.** A `mail_messages` row is born `pending` with `attempts = 0` and no
//! delivered fields. Its identity columns (`id, addressed_session_id, sender, cwd, cross_cwd,
//! dedupe_key, body, created_ms`) never change. It leaves `pending` at most once, to exactly one
//! of `delivered`, `cancelled` or `poisoned`, and a non-pending row can be neither updated nor
//! deleted (nor replaced). While pending, `attempts` only grows by 1, and reaching 5 means
//! `poisoned`. `state = 'delivered'` holds exactly when all three delivered fields are set. DB
//! triggers and CHECKs enforce all of this (`store::MAIL_TRIGGERS`), verified by full SQL text
//! on each open. A REPLACE onto any existing row is refused, and `poisoned` holds exactly when
//! `attempts = 5` (#89). `cancel` and the bump come in P2-a1c, the ack in P2-a2. A body is never
//! logged, nor put in an error or in `Debug` output.
//!
//! **Invariant: I5-send** (P2-a1b). For one `(addressed_session_id, sender, dedupe_key)` with a
//! key, at most one row exists in any state, and the key is never resolved through migration
//! (R2 F4). A byte-equal retry returns that row (`created: false`); another body is
//! `DedupeConflict` and writes nothing; a NULL key never dedupes. The dedupe hit is answered
//! before the caps (B29); a send over a cap writes nothing. An absent recipient and one in
//! another cwd without `cross_cwd` are the same `UnknownRecipient`, so a send cannot probe.

use std::fmt::{Debug, Display, Formatter};

use rusqlite::{params, Connection, OptionalExtension};

use crate::ledger::{LedgerClock, LedgerError};
use crate::store::{cwd_equivalent, write_transaction, StoreError};

/// Largest body `send` accepts, in bytes.
pub const MAIL_BODY_MAX: usize = 16_384;
/// The sender label is cut to this many characters after control characters are removed.
pub const SENDER_MAX_CHARS: usize = 80;
/// The rate windows, on the ledger clock.
pub const RATE_WINDOW_MS: i64 = 60_000;
pub const RATE_PER_SENDER_PER_MIN: i64 = 30;
pub const RATE_PER_RECIPIENT_PER_MIN: i64 = 120;
/// Pending rows one addressed session may hold.
pub const PENDING_MAX: i64 = 256;

/// One message to send. `sender` and `body` are untrusted: never logged, never in an error, and
/// no `Debug`, so neither can reach a log by accident.
#[derive(Clone, PartialEq, Eq)]
pub struct NewMail {
    /// The session addressed: the dedupe namespace, never resolved through migration (R2 F4).
    pub addressed_session_id: String,
    pub sender: String,
    /// The sender's canonical cwd; it must match the recipient's unless `cross_cwd`.
    pub cwd: String,
    pub cross_cwd: bool,
    pub dedupe_key: Option<String>,
    pub body: String,
}

/// The row a send wrote (`created`) or reused (a byte-equal retry of the same dedupe key).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent {
    pub id: i64,
    pub created: bool,
}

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

/// Mailbox errors. None carries a sender or a body.
#[derive(Debug)]
#[non_exhaustive]
pub enum MailError {
    /// No such session, or one in another cwd without `cross_cwd`: one variant and one text.
    UnknownRecipient,
    /// Names the field and the rule, never the content.
    InvalidMessage(&'static str),
    /// `id` holds the dedupe identity with a different body; nothing was written.
    DedupeConflict {
        id: i64,
    },
    RateLimited {
        retry_after_ms: i64,
    },
    /// The recipient already holds `PENDING_MAX` pending rows.
    MailboxFull,
    Clock(&'static str),
    Store(StoreError),
}

impl Display for MailError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownRecipient => write!(f, "mail: no such recipient session"),
            Self::InvalidMessage(why) => write!(f, "mail: invalid message: {why}"),
            Self::DedupeConflict { id } => write!(
                f,
                "mail: dedupe key already used by mail {id} with a different body"
            ),
            Self::RateLimited { retry_after_ms } => {
                write!(f, "mail: rate limited, retry in {retry_after_ms} ms")
            }
            Self::MailboxFull => write!(f, "mail: recipient has {PENDING_MAX} pending messages"),
            Self::Clock(why) => write!(f, "mail: clock unreadable: {why}"),
            Self::Store(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for MailError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(e) => Some(e),
            _ => None,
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

/// Send `mail` to its addressed session (I5-send, module docs): one `BEGIN IMMEDIATE`
/// transaction with the clock read after the lock, then the recipient and cwd rule, the dedupe
/// identity (before the caps, B29), the rate and pending caps, and the INSERT.
pub fn send(
    db: &mut Connection,
    clock: &dyn LedgerClock,
    mail: &NewMail,
) -> Result<Sent, MailError> {
    let sender = validate(mail)?;
    let tx = write_transaction(db)?;
    let now = clock.now_ms().map_err(|e| match e {
        LedgerError::Clock(why) => MailError::Clock(why),
        _ => MailError::Clock("unreadable"),
    })?;
    let to = mail.addressed_session_id.as_str();
    let q = "SELECT cwd FROM sessions WHERE id=?1";
    let cwd: Option<String> = tx.query_row(q, [to], |r| r.get(0)).optional()?;
    // Absent, and present in another cwd, are one answer, so a send cannot probe for a session.
    if !cwd.is_some_and(|c| mail.cross_cwd || cwd_equivalent(&c, &mail.cwd)) {
        return Err(MailError::UnknownRecipient);
    }
    if let Some(sent) = prior(&tx, mail, &sender)? {
        return Ok(sent);
    }
    check_caps(&tx, to, &sender, now)?;
    let ins = tx.execute(
        "INSERT INTO mail_messages (addressed_session_id, sender, cwd, cross_cwd, dedupe_key, \
         body, created_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            to,
            sender,
            mail.cwd,
            mail.cross_cwd,
            mail.dedupe_key,
            mail.body,
            now
        ],
    );
    if let Err(e) = ins {
        // Defensive: under the write lock `prior` already saw any row the no-replace guard or
        // the unique index refuses; should one appear anyway, classify it rather than leak SQL.
        return prior(&tx, mail, &sender)?.ok_or_else(|| e.into());
    }
    let id = tx.last_insert_rowid();
    tx.commit()?;
    Ok(Sent { id, created: true })
}

/// Pure checks before any SQL; returns the cleaned sender. Messages name the rule, never content.
fn validate(mail: &NewMail) -> Result<String, MailError> {
    let bad = |why| Err(MailError::InvalidMessage(why));
    if mail.body.is_empty() || mail.body.len() > MAIL_BODY_MAX {
        return bad("body must be 1..=16384 bytes");
    }
    let key_ok = |k: &str| {
        (1..=128).contains(&k.len())
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    };
    if !mail.dedupe_key.as_deref().is_none_or(key_ok) {
        return bad("dedupe_key must match [A-Za-z0-9._:-]{1,128}");
    }
    if mail.cwd.is_empty() {
        return bad("cwd must not be empty");
    }
    // `wake::clean_label`'s rule, mirrored until P2-a1c moves it here.
    let sender: String = mail
        .sender
        .chars()
        .filter(|c| !c.is_control())
        .take(SENDER_MAX_CHARS)
        .collect();
    if sender.is_empty() {
        return bad("sender must not be empty once control characters are removed");
    }
    Ok(sender)
}

/// The row already holding `mail`'s dedupe identity, in any state: reused when its body is
/// byte-equal, else `DedupeConflict`. A NULL key never dedupes.
fn prior(tx: &Connection, mail: &NewMail, sender: &str) -> Result<Option<Sent>, MailError> {
    let Some(key) = mail.dedupe_key.as_deref() else {
        return Ok(None);
    };
    let q = "SELECT id, body FROM mail_messages WHERE addressed_session_id=?1 AND sender=?2 \
             AND dedupe_key=?3";
    let args = params![mail.addressed_session_id, sender, key];
    let hit: Option<(i64, String)> = tx
        .query_row(q, args, |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    match hit {
        Some((id, body)) if body == mail.body => Ok(Some(Sent { id, created: false })),
        Some((id, _)) => Err(MailError::DedupeConflict { id }),
        None => Ok(None),
    }
}

/// The rate caps over the last `RATE_WINDOW_MS` (per sender, then per recipient), then the
/// pending cap. `retry_after_ms` is when the oldest row in the full window leaves it.
fn check_caps(tx: &Connection, to: &str, sender: &str, now: i64) -> Result<(), MailError> {
    let q = "SELECT COUNT(*), MIN(created_ms), COUNT(CASE WHEN sender=?2 THEN 1 END), \
             MIN(CASE WHEN sender=?2 THEN created_ms END) FROM mail_messages \
             WHERE addressed_session_id=?1 AND created_ms > ?3";
    let since = now.saturating_sub(RATE_WINDOW_MS);
    let (all, oldest, mine, my_oldest): (i64, Option<i64>, i64, Option<i64>) =
        tx.query_row(q, params![to, sender, since], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?;
    let limited = |first: Option<i64>| MailError::RateLimited {
        retry_after_ms: first.map_or(1, |f| {
            f.saturating_add(RATE_WINDOW_MS).saturating_sub(now).max(1)
        }),
    };
    if mine >= RATE_PER_SENDER_PER_MIN {
        return Err(limited(my_oldest));
    }
    if all >= RATE_PER_RECIPIENT_PER_MIN {
        return Err(limited(oldest));
    }
    let q = "SELECT COUNT(*) FROM mail_messages WHERE addressed_session_id=?1 AND state='pending'";
    let pending: i64 = tx.query_row(q, [to], |r| r.get(0))?;
    if pending >= PENDING_MAX {
        return Err(MailError::MailboxFull);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::MailState::{Cancelled, Delivered, Pending, Poisoned};
    use super::*;
    use crate::ledger::FakeClock;
    use crate::store::{ensure_schema, install_mailbox, install_mailbox_locked, mail_drift};
    use crate::store::{SessionStore, MAIL_INDEXES, MAIL_TRIGGERS};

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

    /// Every row survives `INSERT OR REPLACE` (which deletes without firing DELETE triggers) by
    /// id or by dedupe identity (#89); a terminal row also survives DELETE, a pending one not.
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
            let replace = "mail: rows are final (replace)";
            let wants = [replace, replace, "mail: terminal rows are final (delete)"];
            for (r, want) in rs.into_iter().zip(wants) {
                if from.is_terminal() || want == replace {
                    let e = err(r);
                    assert!(e.contains(want), "{from:?}: {e}");
                } else {
                    assert_eq!(r.unwrap(), 1, "{want}");
                }
            }
            let kept = get(&db, id).unwrap().map(|r| r.state);
            assert_eq!(kept, from.is_terminal().then_some(from));
        }
    }

    /// #89 + mutation m-rep: a REPLACE onto a pending row (by id, by dedupe identity, or a
    /// plain INSERT of its key) is refused, so `attempts` and the body survive.
    #[test]
    fn replace_onto_pending_refused() {
        let db = mem();
        let id = row_in(&db, Pending);
        (0..4).for_each(|_| assert_eq!(test_bump(&db, id), 1));
        let before = row(&db, id);
        let key = before.dedupe_key.clone();
        let cols = "(id, addressed_session_id, sender, cwd, dedupe_key, body, created_ms)";
        for verb in ["INSERT OR REPLACE", "INSERT"] {
            let by_id = format!(
                "{verb} INTO mail_messages {cols} VALUES (?1, 's1', 'kid', '/w', NULL, 'b', 2)"
            );
            let by_key = format!(
                "{verb} INTO mail_messages {cols} VALUES (NULL, 's1', 'kid', '/w', ?1, 'b', 2)"
            );
            for r in [db.execute(&by_id, [id]), db.execute(&by_key, [&key])] {
                let e = err(r);
                assert!(e.contains("mail: rows are final (replace)"), "{verb}: {e}");
            }
        }
        assert_eq!(row(&db, id), before);
    }

    /// #89: the transition trigger states `poisoned ⇔ attempts = 5` on its own, so it holds
    /// even with the `poisoned` arm of the CASE weakened.
    #[test]
    fn poisoned_requires_five_attempts() {
        let db = mem();
        let weak = MAIL_TRIGGERS[0]
            .1
            .replace("NEW.attempts IS 5 AND OLD.attempts = 4", "1");
        assert_ne!(weak, MAIL_TRIGGERS[0].1);
        batch(&db, &format!("DROP TRIGGER mail_transition; {weak}"));
        for n in 0..=4 {
            let id = row_in(&db, Pending);
            (0..n).for_each(|_| assert_eq!(test_bump(&db, id), 1));
            for set in ["state='poisoned'", "state='poisoned', attempts=attempts+1"] {
                let ok = n == 4 && set.contains('+');
                let r = update(&db, id, set);
                assert_eq!(r.is_ok(), ok, "at {n}: {set}: {r:?}");
            }
        }
        let q = "SELECT COUNT(*) FROM mail_messages WHERE (state='poisoned') <> (attempts=5)";
        assert_eq!(db.query_row(q, [], |r| r.get::<_, i64>(0)).unwrap(), 0);
    }

    /// #89: the install's post-condition re-reads every guard's SQL. A TEMP table of the same
    /// name captures the unqualified index DDL, so main is left without its guards and the
    /// install refuses to commit.
    #[test]
    fn post_install_reverifies_sql() {
        let db = Connection::open_in_memory().unwrap();
        batch(
            &db,
            "CREATE TEMP TABLE mail_messages (id INTEGER PRIMARY KEY, addressed_session_id, \
             sender, cwd, cross_cwd, dedupe_key, body, created_ms, state, attempts, \
             delivered_msg_id, delivered_session_id, delivered_at_ms, terminal_reason)",
        );
        let e = install_err(&db);
        assert!(
            e.contains("does not match its expected SQL after install"),
            "{e}"
        );
        let q = "SELECT COUNT(*) FROM main.sqlite_master WHERE name LIKE 'mail%'";
        let left: i64 = db.query_row(q, [], |r| r.get(0)).unwrap();
        assert!(db.is_autocommit() && left == 0, "rolled back: {left}");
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
        // Duplicate keys (planted past the no-replace guard) make the unique rebuild a named
        // conflict, rolled back.
        batch(
            &db,
            &format!("{plant}; DROP TRIGGER mail_no_replace_terminal"),
        );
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

    /// A session DB holding `s1` in `/w` and `s2` in `/other`.
    fn sdb() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        ensure_schema(&db).unwrap();
        let q = "INSERT INTO sessions (id, created_at, updated_at, model, cwd) \
                 VALUES (?1, 't', 't', 'm', ?2)";
        for s in [["s1", "/w"], ["s2", "/other"]] {
            db.execute(q, s).unwrap();
        }
        db
    }

    fn mail(to: &str, key: Option<&str>, body: &str) -> NewMail {
        NewMail {
            addressed_session_id: to.into(),
            sender: "kid".into(),
            cwd: "/w".into(),
            cross_cwd: false,
            dedupe_key: key.map(Into::into),
            body: body.into(),
        }
    }

    fn rows(db: &Connection) -> i64 {
        db.query_row("SELECT COUNT(*) FROM mail_messages", [], |r| r.get(0))
            .unwrap()
    }

    fn sent(id: i64, created: bool) -> Sent {
        Sent { id, created }
    }

    /// B1: no such session, with or without `cross_cwd`.
    #[test]
    fn send_unknown_recipient() {
        let (mut db, clock) = (sdb(), FakeClock::new(1));
        let mut m = mail("nope", None, "hi");
        for cross in [false, true] {
            m.cross_cwd = cross;
            let r = send(&mut db, &clock, &m);
            assert!(matches!(r, Err(MailError::UnknownRecipient)), "{r:?}");
        }
        assert_eq!(rows(&db), 0);
    }

    /// B1c + mutation m-cwd: another cwd answers exactly as an absent session does.
    #[test]
    fn send_other_cwd_same_text_as_absent() {
        let (mut db, clock) = (sdb(), FakeClock::new(1));
        let absent = send(&mut db, &clock, &mail("nope", None, "hi")).unwrap_err();
        let other = send(&mut db, &clock, &mail("s2", None, "hi")).unwrap_err();
        assert!(matches!(other, MailError::UnknownRecipient), "{other:?}");
        assert_eq!(other.to_string(), absent.to_string());
        assert_eq!(format!("{other:?}"), format!("{absent:?}"));
        assert_eq!(rows(&db), 0);
    }

    #[test]
    fn send_cross_cwd_allowed_with_flag() {
        let (mut db, clock) = (sdb(), FakeClock::new(1));
        let mut m = mail("s2", None, "hi");
        m.cross_cwd = true;
        let s = send(&mut db, &clock, &m).unwrap();
        let r = row(&db, s.id);
        assert_eq!((s.created, r.cross_cwd, r.cwd.as_str()), (true, true, "/w"));
    }

    /// B2: a byte-equal retry reuses the row; the cleaned sender is the namespace.
    #[test]
    fn send_duplicate_reuses() {
        let (mut db, clock) = (sdb(), FakeClock::new(7));
        let first = send(&mut db, &clock, &mail("s1", Some("k"), "hi")).unwrap();
        let mut again = mail("s1", Some("k"), "hi");
        again.sender = "k\u{7}id".into();
        clock.advance(5);
        assert_eq!(
            send(&mut db, &clock, &again).unwrap(),
            sent(first.id, false)
        );
        let r = row(&db, first.id);
        let got = (r.sender.as_str(), r.body.as_str(), r.created_ms, r.state);
        assert_eq!(got, ("kid", "hi", 7, Pending));
        assert_eq!((rows(&db), first.created), (1, true));
        // Cleaning: control characters removed, then cut to 80 characters.
        let mut long = mail("s1", None, "hi");
        long.sender = format!("\u{1b}{}", "é".repeat(100));
        let id = send(&mut db, &clock, &long).unwrap().id;
        assert_eq!(row(&db, id).sender, "é".repeat(SENDER_MAX_CHARS));
    }

    /// B3 + mutation (g): another body under the same identity is a conflict and writes nothing.
    #[test]
    fn send_same_key_other_body_conflicts() {
        let (mut db, clock) = (sdb(), FakeClock::new(1));
        let id = send(&mut db, &clock, &mail("s1", Some("k"), "hi"))
            .unwrap()
            .id;
        let e = send(&mut db, &clock, &mail("s1", Some("k"), "secret")).unwrap_err();
        assert!(
            matches!(e, MailError::DedupeConflict { id: got } if got == id),
            "{e:?}"
        );
        assert!(!e.to_string().contains("secret") && !format!("{e:?}").contains("secret"));
        assert_eq!((rows(&db), row(&db, id).body.as_str()), (1, "hi"));
        // Another sender or recipient is another namespace.
        let mut m = mail("s1", Some("k"), "secret");
        m.sender = "other".into();
        assert!(send(&mut db, &clock, &m).unwrap().created);
    }

    /// B3t: a terminal row still holds its key; never a raw trigger error.
    #[test]
    fn send_same_key_after_terminal_reuses_or_conflicts() {
        let (mut db, clock) = (sdb(), FakeClock::new(1));
        for (i, state) in [Delivered, Cancelled, Poisoned].into_iter().enumerate() {
            let key = format!("t{i}");
            let id = send(&mut db, &clock, &mail("s1", Some(&key), "hi"))
                .unwrap()
                .id;
            match state {
                Delivered => assert_eq!(test_ack(&db, id, 9).unwrap(), 1),
                Cancelled => assert_eq!(update(&db, id, "state='cancelled'").unwrap(), 1),
                _ => (0..5).for_each(|_| assert_eq!(test_bump(&db, id), 1)),
            }
            let same = send(&mut db, &clock, &mail("s1", Some(&key), "hi"));
            assert_eq!(same.unwrap(), sent(id, false), "{state:?}");
            let other = send(&mut db, &clock, &mail("s1", Some(&key), "x"));
            let e = other.unwrap_err();
            assert!(
                matches!(e, MailError::DedupeConflict { id: got } if got == id),
                "{e:?}"
            );
            assert_eq!(row(&db, id).state, state);
        }
        assert_eq!(rows(&db), 3);
    }

    /// B4
    #[test]
    fn send_null_key_never_dedupes() {
        let (mut db, clock) = (sdb(), FakeClock::new(1));
        let a = send(&mut db, &clock, &mail("s1", None, "hi")).unwrap();
        let b = send(&mut db, &clock, &mail("s1", None, "hi")).unwrap();
        assert!(a.created && b.created && a.id != b.id);
        assert_eq!(rows(&db), 2);
    }

    /// B5: every bad field is `InvalidMessage`, naming the rule, with no row.
    #[test]
    fn send_invalid_body_or_key() {
        let (mut db, clock) = (sdb(), FakeClock::new(1));
        let big = "b".repeat(MAIL_BODY_MAX);
        let mut bad = vec![mail("s1", None, ""), mail("s1", None, &format!("{big}b"))];
        for k in ["", "a b", "ü", "k/1", &"k".repeat(129)] {
            bad.push(mail("s1", Some(k), "hi"));
        }
        let mut m = mail("s1", None, "hi");
        m.sender = "\u{7}\u{1b}\n".into();
        bad.push(m.clone());
        m.cwd = String::new();
        bad.push(m);
        for m in &bad {
            let e = send(&mut db, &clock, m).unwrap_err();
            assert!(matches!(e, MailError::InvalidMessage(_)), "{e:?}");
        }
        assert_eq!(rows(&db), 0);
        let key = "aZ09._:-".repeat(16);
        assert!(
            send(&mut db, &clock, &mail("s1", Some(&key), &big))
                .unwrap()
                .created
        );
    }

    #[test]
    fn send_clock_error_writes_nothing() {
        struct Broken;
        impl LedgerClock for Broken {
            fn now_ms(&self) -> Result<i64, LedgerError> {
                Err(LedgerError::Clock("test"))
            }
        }
        let mut db = sdb();
        let e = send(&mut db, &Broken, &mail("s1", None, "hi")).unwrap_err();
        assert!(
            matches!(e, MailError::Clock("test")) && db.is_autocommit(),
            "{e:?}"
        );
        assert_eq!(rows(&db), 0);
    }

    /// Sends `n` NULL-keyed mails from `sender` to `s1`; each must succeed.
    fn burst(db: &mut Connection, clock: &FakeClock, sender: &str, n: usize) {
        let mut m = mail("s1", None, "hi");
        m.sender = sender.into();
        for _ in 0..n {
            assert!(send(db, clock, &m).unwrap().created);
        }
    }

    fn limited(r: Result<Sent, MailError>) -> i64 {
        match r {
            Err(MailError::RateLimited { retry_after_ms }) => retry_after_ms,
            r => panic!("{r:?}"),
        }
    }

    /// B6a: the 31st from one sender within 60 s, on the ledger clock.
    #[test]
    fn send_rate_cap_per_sender() {
        let (mut db, clock) = (sdb(), FakeClock::new(1_000));
        burst(&mut db, &clock, "kid", 30);
        clock.advance(10_000);
        assert_eq!(
            limited(send(&mut db, &clock, &mail("s1", None, "hi"))),
            50_000
        );
        burst(&mut db, &clock, "other", 1);
        clock.advance(50_000);
        burst(&mut db, &clock, "kid", 1);
        assert_eq!(rows(&db), 32);
    }

    /// B6b: the 121st for one recipient within 60 s, whatever the sender.
    #[test]
    fn send_rate_cap_per_recipient() {
        let (mut db, clock) = (sdb(), FakeClock::new(1_000));
        for s in ["a", "b", "c", "d"] {
            burst(&mut db, &clock, s, 30);
        }
        let mut m = mail("s1", None, "hi");
        m.sender = "e".into();
        assert_eq!(limited(send(&mut db, &clock, &m)), RATE_WINDOW_MS);
        // Another recipient has its own window.
        let mut other = mail("s2", None, "hi");
        other.cross_cwd = true;
        assert!(send(&mut db, &clock, &other).unwrap().created);
        assert_eq!(rows(&db), 121);
    }

    /// Fills `s1` with `PENDING_MAX` old pending rows (outside every rate window).
    fn fill_pending(db: &Connection) {
        let q = "INSERT INTO mail_messages (addressed_session_id, sender, cwd, body, created_ms) \
                 VALUES ('s1', 'old', '/w', 'b', 0)";
        (0..PENDING_MAX).for_each(|_| _ = db.execute(q, []).unwrap());
    }

    /// B6c: 256 pending is full; a terminal row frees a slot.
    #[test]
    fn send_mailbox_full_256_pending() {
        let (mut db, clock) = (sdb(), FakeClock::new(1_000_000));
        fill_pending(&db);
        let r = send(&mut db, &clock, &mail("s1", None, "hi"));
        assert!(matches!(r, Err(MailError::MailboxFull)), "{r:?}");
        assert_eq!(update(&db, 1, "state='cancelled'").unwrap(), 1);
        assert!(
            send(&mut db, &clock, &mail("s1", None, "hi"))
                .unwrap()
                .created
        );
        assert_eq!(rows(&db), PENDING_MAX + 1);
    }

    /// B29 + mutation m-cap: a duplicate is answered before any cap.
    #[test]
    fn send_duplicate_beats_caps() {
        let (mut db, clock) = (sdb(), FakeClock::new(1_000));
        let first = send(&mut db, &clock, &mail("s1", Some("k"), "hi")).unwrap();
        burst(&mut db, &clock, "kid", 29);
        limited(send(&mut db, &clock, &mail("s1", Some("k2"), "hi")));
        let dup = send(&mut db, &clock, &mail("s1", Some("k"), "hi"));
        assert_eq!(dup.unwrap(), sent(first.id, false));
        let e = send(&mut db, &clock, &mail("s1", Some("k"), "x")).unwrap_err();
        assert!(matches!(e, MailError::DedupeConflict { .. }), "{e:?}");
        clock.advance(RATE_WINDOW_MS);
        fill_pending(&db);
        let dup = send(&mut db, &clock, &mail("s1", Some("k"), "hi"));
        assert_eq!(dup.unwrap(), sent(first.id, false));
    }

    /// B40 + mutation (n): the key lives in the addressed session's namespace, so a retry to A
    /// after A migrates to B reuses A's row rather than following the migration.
    #[test]
    fn send_dedupe_survives_migration() {
        let path = temp_db("migrate");
        let store = SessionStore::open_or_create(&path, "m", "/w").unwrap();
        let a = store.session_id().to_string();
        let mut db = Connection::open(&path).unwrap();
        db.pragma_update(None, "busy_timeout", 5000).unwrap();
        let clock = FakeClock::new(1);
        let first = send(&mut db, &clock, &mail(&a, Some("K"), "hi")).unwrap();
        let (b, _) = store.create_continued_session(&a, 0, "m", "/w").unwrap();
        store.mark_migrated(&a, "handoff", None).unwrap();
        let q = "SELECT status FROM sessions WHERE id=?1";
        let status: String = db.query_row(q, [&a], |r| r.get(0)).unwrap();
        assert_eq!(status, "migrated");
        let again = send(&mut db, &clock, &mail(&a, Some("K"), "hi"));
        assert_eq!(again.unwrap(), sent(first.id, false));
        assert_eq!((rows(&db), row(&db, first.id).addressed_session_id), (1, a));
        // B's own namespace is separate: the same key to B is a new row.
        assert!(
            send(&mut db, &clock, &mail(&b, Some("K"), "hi"))
                .unwrap()
                .created
        );
    }
}
