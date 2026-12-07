//! Persistent paid-API accounting in integer micro-USD.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};

use crate::usage::{call_pricing, ModelTable, TokenUsage};

const TTL: i64 = 3600;

#[derive(Debug)]
pub enum BudgetError {
    Exhausted,
    UnknownPricing,
    InvalidAmount,
    Clock,
    ForeignReservation,
    TaskExhausted,
    Storage(rusqlite::Error),
}

impl std::fmt::Display for BudgetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exhausted => f.write_str("period cap exhausted"),
            Self::TaskExhausted => f.write_str("task cap exhausted"),
            Self::UnknownPricing => f.write_str("unknown model pricing"),
            Self::InvalidAmount => f.write_str("invalid amount or missing output bound"),
            Self::Clock => f.write_str("invalid system clock"),
            Self::ForeignReservation => f.write_str("reservation belongs to another ledger"),
            Self::Storage(error) => {
                let cause = match error.sqlite_error_code() {
                    Some(
                        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked,
                    ) => "ledger locked",
                    Some(rusqlite::ErrorCode::CannotOpen) => "cannot open ledger",
                    Some(rusqlite::ErrorCode::PermissionDenied) => "ledger permission denied",
                    Some(
                        rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase,
                    ) => "ledger corrupt",
                    _ => "ledger storage failed",
                };
                // SQLite diagnostics can contain raw schema names or values from the ledger.
                match error.sqlite_error_code() {
                    Some(code) => write!(f, "{cause} ({code:?})"),
                    None => f.write_str(cause),
                }
            }
        }
    }
}

impl std::error::Error for BudgetError {}

impl From<rusqlite::Error> for BudgetError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(error)
    }
}

fn micros(amount: f64) -> Result<i64, BudgetError> {
    if (0.0..i64::MAX as f64).contains(&amount) {
        Ok(amount as i64)
    } else {
        Err(BudgetError::InvalidAmount)
    }
}

/// Round caps down, never increasing the configured allowance.
pub fn cap_micros(usd: f64) -> Result<i64, BudgetError> {
    micros((usd * 1_000_000.0).floor())
}

pub fn actual_micros(usd: f64) -> Result<i64, BudgetError> {
    if usd < 0.0 {
        return Err(BudgetError::InvalidAmount);
    }
    micros((usd * 1_000_000.0).ceil())
}

/// The caller supplies upper bounds for the full wire input and output.
/// Rates in USD per million tokens are numerically micro-USD per token.
pub fn estimate_micros(
    model: &str,
    table: Option<&ModelTable>,
    input_bound: u32,
    max_output: u32,
) -> Result<i64, BudgetError> {
    let (p, _) = call_pricing(
        TokenUsage {
            input_tokens: input_bound,
            ..TokenUsage::default()
        },
        model,
        table,
    )
    .ok_or(BudgetError::UnknownPricing)?;
    let rates = [
        p.input_cost_per_million,
        p.cache_creation_cost_per_million,
        p.cache_read_cost_per_million,
    ];
    if rates
        .iter()
        .chain([&p.output_cost_per_million])
        .any(|rate| !rate.is_finite() || *rate < 0.0)
    {
        return Err(BudgetError::InvalidAmount);
    }
    let input_rate = rates.into_iter().fold(0.0, f64::max);
    micros(
        (f64::from(input_bound) * input_rate + f64::from(max_output) * p.output_cost_per_million)
            .ceil(),
    )
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum BudgetMode {
    #[default]
    Enforce,
    Warn,
}

pub fn format_usd(micros: i128) -> String {
    let amount = micros.unsigned_abs();
    let sign = if micros < 0 { "-" } else { "" };
    format!("{sign}${}.{:06}", amount / 1_000_000, amount % 1_000_000)
}

/// Post-reservation metadata, returned only after the transaction commits.
#[derive(Debug, Clone)]
pub struct BudgetNotice {
    pub period: String,
    pub cap: i64,
    pub used: i128,
    pub crossed_percent: Vec<u8>,
    pub would_refuse: bool,
}

/// An unsettled reservation remains charged at the estimate, even after expiry.
#[derive(Debug)]
#[must_use]
pub struct Reservation {
    id: i64,
    path: PathBuf,
    estimate: i64,
    notice: BudgetNotice,
}

impl Reservation {
    pub fn notice(&self) -> &BudgetNotice {
        &self.notice
    }
}

/// Current-period amounts in micro-USD. Remaining is zero at or above the cap.
#[derive(Debug, PartialEq, Eq)]
pub struct BudgetSnapshot {
    pub period: String,
    pub cap: i64,
    pub settled: i128,
    pub reserved_live: i128,
    pub remaining: i64,
    pub warnings_emitted: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
pub enum Settlement {
    KnownUnbilled,
    Ambiguous,
    ActualMicros(i64),
}

pub trait SendGuard: Send + Sync {
    #[must_use = "handle the reservation or budget refusal before sending"]
    fn reserve(&self, estimate_micros: i64) -> Result<Reservation, BudgetError>;
    fn settle(&self, reservation: Reservation, settlement: Settlement)
        -> Result<bool, BudgetError>;
    fn pricing(&self) -> Option<&ModelTable> {
        None
    }
    fn path(&self) -> Option<&std::path::Path> {
        None
    }
    fn warning(&self, _code: &'static str, _line: &str) {}
}

type BudgetWarning = Box<dyn Fn(&'static str, &str) + Send + Sync>;

pub struct TaskGuard {
    ledger: BudgetLedger,
    pricing: Option<std::sync::Arc<ModelTable>>,
    cap: Option<i64>,
    spent: std::sync::Mutex<i64>,
    warning: Option<BudgetWarning>,
}

impl TaskGuard {
    pub fn new(
        ledger: BudgetLedger,
        pricing: Option<std::sync::Arc<ModelTable>>,
        cap: Option<i64>,
    ) -> Self {
        Self {
            ledger,
            pricing,
            cap,
            spent: std::sync::Mutex::new(0),
            warning: None,
        }
    }
    pub fn with_warning(
        mut self,
        emit: impl Fn(&'static str, &str) + Send + Sync + 'static,
    ) -> Self {
        self.warning = Some(Box::new(emit));
        self
    }
    pub fn reset(&self) {
        *self.spent.lock().unwrap() = 0;
    }
}

impl SendGuard for TaskGuard {
    fn reserve(&self, estimate: i64) -> Result<Reservation, BudgetError> {
        let mut spent = self.spent.lock().unwrap();
        let next = spent.saturating_add(estimate);
        if self.cap.is_some_and(|cap| next > cap) {
            return Err(BudgetError::TaskExhausted);
        }
        let hold = self.ledger.reserve(estimate)?;
        *spent = next;
        Ok(hold)
    }
    fn settle(
        &self,
        reservation: Reservation,
        settlement: Settlement,
    ) -> Result<bool, BudgetError> {
        let estimate = reservation.estimate;
        let actual = match settlement {
            Settlement::ActualMicros(n) => n,
            Settlement::KnownUnbilled => 0,
            Settlement::Ambiguous => estimate,
        };
        let mut spent = self.spent.lock().unwrap();
        let changed = self.ledger.settle(reservation, settlement)?;
        if changed {
            *spent = spent.saturating_sub(estimate).saturating_add(actual);
        }
        Ok(changed)
    }
    fn pricing(&self) -> Option<&ModelTable> {
        self.pricing.as_deref()
    }
    fn path(&self) -> Option<&std::path::Path> {
        Some(&self.ledger.path)
    }
    fn warning(&self, code: &'static str, line: &str) {
        if let Some(emit) = &self.warning {
            emit(code, line);
        }
    }
}

/// All processes in the same budget must point to the same database.
/// Construction is lazy: the filesystem is untouched until the first reserve.
pub struct BudgetLedger {
    path: PathBuf,
    cap: i64,
    warn_percent: Vec<u8>,
    mode: BudgetMode,
}

impl BudgetLedger {
    pub fn new(path: PathBuf, cap_micros: i64) -> Self {
        Self {
            path,
            cap: cap_micros,
            warn_percent: Vec::new(),
            mode: BudgetMode::default(),
        }
    }

    pub fn with_policy(mut self, warn_percent: Vec<u8>, mode: BudgetMode) -> Self {
        self.warn_percent = warn_percent;
        self.mode = mode;
        self
    }

    /// Read a consistent Bangkok-month view without creating or migrating the ledger.
    /// `now` is Unix time in seconds; `None` means the ledger file is absent.
    pub fn snapshot(&self, now: i64) -> Result<Option<BudgetSnapshot>, BudgetError> {
        let opened = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY);
        let mut conn = match opened {
            Ok(conn) => conn,
            Err(err)
                if err.sqlite_error_code() == Some(rusqlite::ErrorCode::CannotOpen)
                    && std::fs::metadata(&self.path)
                        .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound) =>
            {
                return Ok(None);
            }
            Err(err) => return Err(err.into()),
        };
        conn.busy_timeout(Duration::from_secs(5))?;
        let tx = conn.transaction()?;
        let period = period_at(&tx, now)?;
        let has_table = |name: &str| {
            tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
                [name],
                |row| row.get::<_, bool>(0),
            )
        };
        let (settled, reserved_live) = if has_table("paid_calls")? {
            balances(&tx, &period, now)?
        } else {
            (0, 0)
        };
        // A pre-E3 ledger has no warnings table until the first write.
        let warnings_emitted = if has_table("paid_warnings")? {
            let mut query =
                tx.prepare("SELECT percent FROM paid_warnings WHERE period = ?1 ORDER BY percent")?;
            let rows = query.query_map([&period], |row| row.get(0))?;
            rows.collect::<Result<_, _>>()?
        } else {
            Vec::new()
        };
        Ok(Some(BudgetSnapshot {
            period,
            cap: self.cap,
            settled,
            reserved_live,
            remaining: (i128::from(self.cap) - settled - reserved_live).max(0) as i64,
            warnings_emitted,
        }))
    }

    fn connect(&self) -> Result<Connection, BudgetError> {
        let conn = Connection::open(&self.path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS paid_calls (
                 id INTEGER PRIMARY KEY,
                 period TEXT NOT NULL,
                 pid INTEGER NOT NULL,
                 amount INTEGER NOT NULL CHECK(amount >= 0),
                 expires INTEGER
             );
             CREATE INDEX IF NOT EXISTS paid_calls_period ON paid_calls(period);
             CREATE TABLE IF NOT EXISTS paid_warnings (
                 period TEXT NOT NULL,
                 percent INTEGER NOT NULL,
                 PRIMARY KEY (period, percent)
             );",
        )?;
        Ok(conn)
    }

    #[cfg(test)]
    fn reserve_at(&self, estimate: i64, now: i64) -> Result<Reservation, BudgetError> {
        self.reserve_with_clock(estimate, || Ok(now))
    }

    fn reserve_with_clock(
        &self,
        estimate: i64,
        now: impl FnOnce() -> Result<i64, BudgetError>,
    ) -> Result<Reservation, BudgetError> {
        if estimate < 0 || self.cap < 0 {
            return Err(BudgetError::InvalidAmount);
        }
        let mut conn = self.connect()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = now()?;
        let period = period_at(&tx, now)?;
        let (settled, reserved_live) = balances(&tx, &period, now)?;
        let used = settled + reserved_live + i128::from(estimate);
        let would_refuse = used > i128::from(self.cap);
        tx.execute(
            "UPDATE paid_calls SET expires = NULL WHERE expires <= ?1",
            [now],
        )?;
        if would_refuse && self.mode == BudgetMode::Enforce {
            tx.commit()?;
            return Err(BudgetError::Exhausted);
        }
        tx.execute(
            "INSERT INTO paid_calls (period, pid, amount, expires) VALUES (?1, ?2, ?3, ?4)",
            params![period, std::process::id(), estimate, now + TTL],
        )?;
        let id = tx.last_insert_rowid();
        let mut crossed_percent = Vec::new();
        for &percent in &self.warn_percent {
            if used >= i128::from(self.cap) * i128::from(percent) / 100
                && tx.execute(
                    "INSERT OR IGNORE INTO paid_warnings (period, percent) VALUES (?1, ?2)",
                    params![period, percent],
                )? != 0
            {
                crossed_percent.push(percent);
            }
        }
        tx.commit()?;
        Ok(Reservation {
            id,
            path: self.path.clone(),
            estimate,
            notice: BudgetNotice {
                period,
                cap: self.cap,
                used,
                crossed_percent,
                would_refuse,
            },
        })
    }

    fn settle_at(
        &self,
        reservation: Reservation,
        settlement: Settlement,
        now: i64,
    ) -> Result<bool, BudgetError> {
        if reservation.path != self.path {
            return Err(BudgetError::ForeignReservation);
        }
        let amount = match settlement {
            Settlement::KnownUnbilled => Some(0),
            Settlement::Ambiguous => None,
            Settlement::ActualMicros(value) if value >= 0 => Some(value),
            Settlement::ActualMicros(_) => return Err(BudgetError::InvalidAmount),
        };
        let changed = self.connect()?.execute(
            "UPDATE paid_calls SET amount = COALESCE(?1, amount), expires = NULL
             WHERE id = ?2 AND expires > ?3",
            params![amount, reservation.id, now],
        )?;
        Ok(changed != 0)
    }
}

// Bangkok uses UTC+07:00 year-round; retain expired estimates in their original month.
fn period_at(conn: &Connection, now: i64) -> Result<String, rusqlite::Error> {
    conn.query_row(
        "SELECT strftime('%Y-%m', ?1, 'unixepoch', '+7 hours')",
        [now],
        |row| row.get(0),
    )
}

fn balances(conn: &Connection, period: &str, now: i64) -> Result<(i128, i128), rusqlite::Error> {
    // Shadow mode may accumulate more than SQLite's integer SUM can hold.
    let mut query = conn.prepare("SELECT amount, expires FROM paid_calls WHERE period = ?1")?;
    let mut rows = query.query([period])?;
    let (mut settled, mut live) = (0, 0);
    while let Some(row) = rows.next()? {
        let amount = i128::from(row.get::<_, i64>(0)?);
        let expires: Option<i64> = row.get(1)?;
        if expires.is_some_and(|expires| expires > now) {
            live += amount;
        } else {
            settled += amount;
        }
    }
    Ok((settled, live))
}

fn now_seconds() -> Result<i64, BudgetError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .ok_or(BudgetError::Clock)
}

impl SendGuard for BudgetLedger {
    fn reserve(&self, estimate_micros: i64) -> Result<Reservation, BudgetError> {
        self.reserve_with_clock(estimate_micros, now_seconds)
    }

    fn settle(
        &self,
        reservation: Reservation,
        settlement: Settlement,
    ) -> Result<bool, BudgetError> {
        self.settle_at(reservation, settlement, now_seconds()?)
    }
    fn path(&self) -> Option<&std::path::Path> {
        Some(&self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Barrier;

    // 2026-12-01 00:00:00 +07:00.
    const DECEMBER: i64 = 1_796_058_000;

    struct Db(PathBuf);

    impl Db {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "chela-budget-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }

        fn ledger(&self) -> BudgetLedger {
            BudgetLedger::new(self.0.join("budget.db"), 50)
        }
    }

    impl Drop for Db {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn live_reservations_keep_ambiguous_spend_and_refund_known_rejections() {
        let db = Db::new();
        let ledger = db.ledger();
        for (estimate, settlement, balance) in [
            (30, Settlement::Ambiguous, 30),
            (20, Settlement::KnownUnbilled, 30),
        ] {
            let hold = ledger.reserve_at(estimate, DECEMBER).unwrap();
            let duplicate = Reservation {
                notice: hold.notice.clone(),
                path: hold.path.clone(),
                ..hold
            };
            let settle = |hold, outcome| ledger.settle_at(hold, outcome, DECEMBER).unwrap();
            assert!(settle(hold, settlement));
            assert!(!settle(duplicate, Settlement::ActualMicros(1)));
            let amount: i64 = ledger
                .connect()
                .unwrap()
                .query_row("SELECT sum(amount) FROM paid_calls", [], |r| r.get(0))
                .unwrap();
            assert_eq!(amount, balance);
        }
    }

    #[test]
    fn task_cap_resets_without_refunding_host_spend() {
        let db = Db::new();
        let guard = TaskGuard::new(db.ledger(), None, Some(30));
        let first = guard.reserve(25).unwrap();
        guard.settle(first, Settlement::ActualMicros(20)).unwrap();
        assert!(matches!(guard.reserve(11), Err(BudgetError::TaskExhausted)));
        guard.reset();
        let _reservation = guard.reserve(30).unwrap();
        guard.reset();
        assert!(matches!(guard.reserve(1), Err(BudgetError::Exhausted)));
    }

    #[test]
    fn b1_exact_cap() {
        let db = Db::new();
        let ledger = db.ledger();
        let first = ledger.reserve_at(30, DECEMBER).unwrap();
        ledger
            .settle_at(first, Settlement::ActualMicros(20), DECEMBER)
            .unwrap();
        assert!(ledger.reserve_at(30, DECEMBER).is_ok());
    }

    #[test]
    fn b2_one_micro_over() {
        let db = Db::new();
        let ledger = db.ledger();
        let _reservation = ledger.reserve_at(30, DECEMBER).unwrap();
        assert!(matches!(
            ledger.reserve_at(21, DECEMBER),
            Err(BudgetError::Exhausted)
        ));
    }

    #[test]
    fn b3_concurrent_connections() {
        let db = Db::new();
        db.ledger().connect().unwrap();
        let barrier = Barrier::new(2);
        // Hold the writer lock until both reserve calls are in flight. IMMEDIATE
        // waits before taking a read snapshot; DEFERRED can read a stale snapshot.
        let mut conn = db.ledger().connect().unwrap();
        let writer = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let (ready, started) = std::sync::mpsc::channel();
        let results = std::thread::scope(|scope| {
            let run = || {
                let ledger = db.ledger();
                barrier.wait();
                ready.send(()).unwrap();
                ledger.reserve_at(50, DECEMBER)
            };
            let threads = [scope.spawn(run), scope.spawn(run)];
            started.recv().unwrap();
            started.recv().unwrap();
            std::thread::sleep(Duration::from_millis(100));
            writer.commit().unwrap();
            threads.map(|t| t.join().unwrap())
        });
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(BudgetError::Exhausted)))
                .count(),
            1
        );
    }

    #[test]
    fn b4_expiry_charges_estimate_once() {
        let db = Db::new();
        let ledger = db.ledger();
        let first = ledger.reserve_at(30, DECEMBER).unwrap();
        let later = DECEMBER + TTL;
        let _reservation = ledger.reserve_at(20, later).unwrap();
        ledger
            .settle_at(first, Settlement::KnownUnbilled, later)
            .unwrap();
        let expired: (i64, Option<i64>) = ledger
            .connect()
            .unwrap()
            .query_row(
                "SELECT amount, expires FROM paid_calls WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(expired, (30, None));
        assert!(matches!(
            ledger.reserve_at(1, later),
            Err(BudgetError::Exhausted)
        ));
    }

    #[test]
    fn settle_after_expiry_without_sweep_keeps_estimate() {
        let db = Db::new();
        let ledger = db.ledger();
        let hold = ledger.reserve_at(30, DECEMBER).unwrap();
        assert!(!ledger
            .settle_at(hold, Settlement::KnownUnbilled, DECEMBER + TTL)
            .unwrap());
        let amount: i64 = ledger
            .connect()
            .unwrap()
            .query_row("SELECT amount FROM paid_calls", [], |row| row.get(0))
            .unwrap();
        assert_eq!(amount, 30);
    }

    #[test]
    fn b5_reopen_preserves_settled_balance() {
        let db = Db::new();
        {
            let ledger = db.ledger();
            let first = ledger.reserve_at(50, DECEMBER).unwrap();
            ledger
                .settle_at(first, Settlement::ActualMicros(45), DECEMBER)
                .unwrap();
        }
        assert!(matches!(
            db.ledger().reserve_at(6, DECEMBER),
            Err(BudgetError::Exhausted)
        ));
    }

    #[test]
    fn b6_bangkok_rollover_preserves_audit() {
        let db = Db::new();
        let ledger = db.ledger();
        let _reservation = ledger.reserve_at(50, DECEMBER - 1).unwrap();
        let _reservation = ledger.reserve_at(50, DECEMBER).unwrap();
        let periods: String = ledger
            .connect()
            .unwrap()
            .query_row(
                "SELECT group_concat(period) FROM (SELECT period FROM paid_calls ORDER BY id)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(periods, "2026-11,2026-12");
    }

    #[test]
    fn b7c_cache_writes_fit_reserve() {
        assert_eq!(actual_micros(0.000_000_1).unwrap(), 1);
        let mut table = ModelTable::default();
        table.insert(
            "unpriced-example",
            crate::ModelEntry {
                pricing: Some(crate::ModelPricing {
                    input_cost_per_million: 2.0,
                    output_cost_per_million: 10.0,
                    cache_creation_cost_per_million: 4.0,
                    cache_read_cost_per_million: 0.2,
                }),
                context_window: None,
            },
        );
        let model = "unpriced-example";
        let usage = TokenUsage {
            cache_creation_input_tokens: 200,
            output_tokens: 30,
            ..TokenUsage::default()
        };
        let actual = crate::call_cost_usd(usage, model, Some(&table)).unwrap().0;
        assert_eq!(
            estimate_micros(model, Some(&table), 200, 30).unwrap(),
            (actual * 1_000_000.0).ceil() as i64
        );
    }

    #[test]
    fn b9_threshold_is_once_per_period() {
        let db = Db::new();
        let ledger = db.ledger().with_policy(vec![50], BudgetMode::Enforce);
        for (now, amount, crossed) in [
            (DECEMBER - 1, 24, &[][..]),
            (DECEMBER - 1, 1, &[50][..]),
            (DECEMBER - 1, 1, &[][..]),
            (DECEMBER, 25, &[50][..]),
        ] {
            let hold = ledger.reserve_at(amount, now).unwrap();
            assert_eq!(hold.notice().crossed_percent, crossed);
        }
    }

    #[test]
    fn b9_concurrent_connections_claim_threshold_once() {
        let db = Db::new();
        let ledger = || db.ledger().with_policy(vec![80], BudgetMode::Enforce);
        let _reservation = ledger().reserve_at(39, DECEMBER).unwrap();
        let barrier = Barrier::new(2);
        let notices = std::thread::scope(|scope| {
            let reserve = || {
                let ledger = ledger();
                barrier.wait();
                ledger.reserve_at(1, DECEMBER).unwrap().notice
            };
            [scope.spawn(reserve), scope.spawn(reserve)].map(|t| t.join().unwrap())
        });
        assert_eq!(
            notices
                .into_iter()
                .flat_map(|n| n.crossed_percent)
                .collect::<Vec<_>>(),
            [80]
        );
        let snapshot = ledger().snapshot(DECEMBER).unwrap().unwrap();
        assert_eq!(snapshot.warnings_emitted, [80]);
    }

    #[test]
    fn b9_refusal_does_not_claim_threshold() {
        let db = Db::new();
        let ledger = db.ledger().with_policy(vec![95], BudgetMode::Enforce);
        assert!(matches!(
            ledger.reserve_at(51, DECEMBER),
            Err(BudgetError::Exhausted)
        ));
        let snapshot = ledger.snapshot(DECEMBER).unwrap().unwrap();
        assert!(snapshot.warnings_emitted.is_empty());
        let hold = ledger.reserve_at(47, DECEMBER).unwrap();
        assert_eq!(hold.notice().crossed_percent, [95]);
    }

    #[test]
    fn b9_large_threshold_uses_integer_micros() {
        let db = Db::new();
        let ledger = BudgetLedger::new(db.0.join("budget.db"), i64::MAX)
            .with_policy(vec![95], BudgetMode::Enforce);
        let threshold = 8_762_203_435_012_037_016;
        let below = ledger.reserve_at(threshold - 1, DECEMBER).unwrap();
        assert!(below.notice().crossed_percent.is_empty());
        let at = ledger.reserve_at(1, DECEMBER).unwrap();
        assert_eq!(at.notice().crossed_percent, [95]);
    }

    #[test]
    fn snapshot_missing_and_empty() {
        let db = Db::new();
        let ledger = db.ledger();
        assert_eq!(ledger.snapshot(DECEMBER).unwrap(), None);
        assert!(!ledger.path.exists());
        ledger.connect().unwrap();
        assert_eq!(
            ledger.snapshot(DECEMBER).unwrap().unwrap(),
            BudgetSnapshot {
                period: "2026-12".into(),
                cap: 50,
                settled: 0,
                reserved_live: 0,
                remaining: 50,
                warnings_emitted: vec![],
            }
        );
    }

    #[test]
    fn snapshot_counts_expired_as_settled_without_mutation_or_migration() {
        let db = Db::new();
        let ledger = db.ledger();
        let _reservation = ledger.reserve_at(50, DECEMBER - 1).unwrap();
        let hold = ledger.reserve_at(20, DECEMBER).unwrap();
        ledger
            .settle_at(hold, Settlement::ActualMicros(8), DECEMBER)
            .unwrap();
        let _reservation = ledger.reserve_at(15, DECEMBER).unwrap();
        let _reservation = ledger.reserve_at(10, DECEMBER + 1).unwrap();
        let conn = ledger.connect().unwrap();
        conn.execute("DROP TABLE paid_warnings", []).unwrap();
        assert_eq!(
            ledger.snapshot(DECEMBER + TTL).unwrap().unwrap(),
            BudgetSnapshot {
                period: "2026-12".into(),
                cap: 50,
                settled: 23,
                reserved_live: 10,
                remaining: 17,
                warnings_emitted: vec![],
            }
        );
        let expires: i64 = conn
            .query_row("SELECT expires FROM paid_calls WHERE id = 3", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(expires, DECEMBER + TTL);
        assert!(conn.prepare("SELECT * FROM paid_warnings").is_err());
    }

    #[test]
    fn shadow_records_each_over_cap_reserve_without_overflow() {
        let db = Db::new();
        let ledger = db.ledger().with_policy(vec![95], BudgetMode::Warn);
        for (estimate, would_refuse, crossed) in [
            (25, false, &[][..]),
            (i64::MAX, true, &[95][..]),
            (1, true, &[][..]),
        ] {
            let hold = ledger.reserve_at(estimate, DECEMBER).unwrap();
            assert_eq!(hold.notice().would_refuse, would_refuse);
            assert_eq!(hold.notice().crossed_percent, crossed);
        }
        let snapshot = ledger.snapshot(DECEMBER).unwrap().unwrap();
        assert_eq!(snapshot.reserved_live, i128::from(i64::MAX) + 26);
        assert_eq!(snapshot.remaining, 0);
    }

    #[test]
    fn task_cap_still_enforces_in_shadow_mode() {
        let db = Db::new();
        let ledger = db.ledger().with_policy(vec![], BudgetMode::Warn);
        let guard = TaskGuard::new(ledger, None, Some(60));
        assert!(guard.reserve(55).unwrap().notice().would_refuse);
        assert!(matches!(guard.reserve(6), Err(BudgetError::TaskExhausted)));
    }

    #[test]
    fn b12_unknown_model_fails_closed() {
        assert!(matches!(
            estimate_micros("unpriced-example", None, 200, 30),
            Err(BudgetError::UnknownPricing)
        ));
    }
}
