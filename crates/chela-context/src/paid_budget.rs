//! Persistent paid-API accounting in integer micro-USD.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, TransactionBehavior};

use crate::usage::{call_pricing, ModelTable, TokenUsage};

const TTL: i64 = 3600;

#[derive(Debug)]
pub enum BudgetError {
    Exhausted,
    UnknownPricing,
    InvalidAmount,
    Storage(rusqlite::Error),
}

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

/// An unsettled reservation remains charged at the estimate, even after expiry.
#[derive(Debug)]
pub struct Reservation {
    id: i64,
    path: PathBuf,
}

#[derive(Debug, Clone, Copy)]
pub enum Settlement {
    KnownUnbilled,
    Ambiguous,
    ActualMicros(i64),
}

pub trait SendGuard: Send + Sync {
    fn reserve(&self, estimate_micros: i64) -> Result<Reservation, BudgetError>;
    fn settle(&self, reservation: Reservation, settlement: Settlement) -> Result<(), BudgetError>;
}

/// All processes in the same budget must point to the same database.
/// Construction is lazy: the filesystem is untouched until the first reserve.
pub struct BudgetLedger {
    path: PathBuf,
    cap: i64,
}

impl BudgetLedger {
    pub fn new(path: PathBuf, cap_micros: i64) -> Self {
        Self {
            path,
            cap: cap_micros,
        }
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
             CREATE INDEX IF NOT EXISTS paid_calls_period ON paid_calls(period);",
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
        let period: String = tx.query_row(
            "SELECT strftime('%Y-%m', ?1, 'unixepoch', '+7 hours')",
            [now],
            |row| row.get(0),
        )?;
        // Bangkok uses UTC+07:00 year-round; retain expired estimates in their original month.
        let total: i64 = tx.query_row(
            "SELECT COALESCE(SUM(amount), 0) FROM paid_calls WHERE period = ?1",
            [&period],
            |row| row.get(0),
        )?;
        tx.execute(
            "UPDATE paid_calls SET expires = NULL WHERE expires <= ?1",
            [now],
        )?;
        if total
            .checked_add(estimate)
            .is_none_or(|next| next > self.cap)
        {
            tx.commit()?;
            return Err(BudgetError::Exhausted);
        }
        tx.execute(
            "INSERT INTO paid_calls (period, pid, amount, expires) VALUES (?1, ?2, ?3, ?4)",
            params![period, std::process::id(), estimate, now + TTL],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(Reservation {
            id,
            path: self.path.clone(),
        })
    }

    fn settle_at(
        &self,
        reservation: Reservation,
        settlement: Settlement,
        now: i64,
    ) -> Result<(), BudgetError> {
        if reservation.path != self.path {
            return Err(BudgetError::InvalidAmount);
        }
        let amount = match settlement {
            Settlement::KnownUnbilled => Some(0),
            Settlement::Ambiguous => None,
            Settlement::ActualMicros(value) if value >= 0 => Some(value),
            Settlement::ActualMicros(_) => return Err(BudgetError::InvalidAmount),
        };
        self.connect()?.execute(
            "UPDATE paid_calls SET amount = COALESCE(?1, amount), expires = NULL
             WHERE id = ?2 AND expires > ?3",
            params![amount, reservation.id, now],
        )?;
        Ok(())
    }
}

fn now_seconds() -> Result<i64, BudgetError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .ok_or(BudgetError::InvalidAmount)
}

impl SendGuard for BudgetLedger {
    fn reserve(&self, estimate_micros: i64) -> Result<Reservation, BudgetError> {
        self.reserve_with_clock(estimate_micros, now_seconds)
    }

    fn settle(&self, reservation: Reservation, settlement: Settlement) -> Result<(), BudgetError> {
        self.settle_at(reservation, settlement, now_seconds()?)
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
        ledger.reserve_at(30, DECEMBER).unwrap();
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
        ledger.reserve_at(20, later).unwrap();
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
        ledger.reserve_at(50, DECEMBER - 1).unwrap();
        ledger.reserve_at(50, DECEMBER).unwrap();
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
    fn b12_unknown_model_fails_closed() {
        assert!(matches!(
            estimate_micros("unpriced-example", None, 200, 30),
            Err(BudgetError::UnknownPricing)
        ));
    }
}
