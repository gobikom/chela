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
    UnsafePath(&'static str),
    LedgerIo(&'static str, std::io::ErrorKind),
    MissingInput(&'static str),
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
            Self::InvalidAmount => f.write_str("invalid amount"),
            Self::MissingInput(input) => write!(f, "missing estimate input: {input}"),
            Self::UnsafePath(reason) => write!(f, "ledger path refused: {reason}"),
            Self::LedgerIo(op, kind) => write!(f, "ledger unavailable: {op} failed ({kind})"),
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

/// The configured allowance as the decimal the operator wrote, floored at six places
/// ($2.01 is 2_010_000; a `* 1e6` through f64 gave 2_009_999). In the opposite direction,
/// [`actual_micros`] ceils spend. Contract: the input is already an f64, so a cap is floored
/// exactly when written with at most 15 significant digits; a longer literal is rounded by the
/// f64 parse first (2.0099999999999999 is 2.01), which can land a micro above what was written.
pub fn cap_micros(usd: f64) -> Result<i64, BudgetError> {
    if !usd.is_finite() || usd < 0.0 {
        return Err(BudgetError::InvalidAmount);
    }
    // f64 Display is the shortest round-trip decimal and never uses an exponent.
    let text = usd.abs().to_string();
    let (whole, fraction) = text.split_once('.').unwrap_or((&text, ""));
    let whole: i64 = whole.parse().map_err(|_| BudgetError::InvalidAmount)?;
    let fraction: i64 = format!("{fraction:0<6}")[..6]
        .parse()
        .map_err(|_| BudgetError::InvalidAmount)?;
    whole
        .checked_mul(1_000_000)
        .and_then(|whole| whole.checked_add(fraction))
        .ok_or(BudgetError::InvalidAmount)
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

/// The plain USD decimal for `micros`: no currency sign, no exponent, six fraction digits.
/// It is the inverse of [`cap_micros`] for a child to read back: `cap_micros` of the parsed
/// f64 is the same micro-USD for every amount whose decimal has at most 15 significant
/// digits (the same f64 round-trip contract `cap_micros` states). Used for the rendered
/// `CHELA_TASK_BUDGET_USD` of a child carve (chela#1388 P3-a2b).
pub fn micros_to_usd(micros: i64) -> String {
    let amount = micros.unsigned_abs();
    let sign = if micros < 0 { "-" } else { "" };
    format!("{sign}{}.{:06}", amount / 1_000_000, amount % 1_000_000)
}

/// Convert a reported observation, not an amount used for budget enforcement.
/// Round half up for nonnegative USD and saturate at the integer limits; a non-finite
/// amount (NaN, ±infinity) is unknown (`None`), never 0 or the integer limit.
pub fn reported_actual_micros(usd: f64) -> Option<i64> {
    usd.is_finite()
        .then(|| (usd.max(0.0) * 1_000_000.0).round() as i64)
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
    nonce: i64,
    path: PathBuf,
    estimate: i64,
    notice: BudgetNotice,
    /// Set only by `TaskGuard::reserve`; the ledger ignores it.
    task_generation: Option<u64>,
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

/// The one task balance (chela#1388 R3). I-budget (admission): every `reserve` and `carve` is
/// admitted only if `spent + carved + live_reserved + e <= cap` at admission. Settlement records
/// actuals truthfully, so `spent` may exceed the cap; an in-flight call can overrun by
/// `actual - estimate`.
///
/// I2-budget across resets (chela#149 Amendment A2, D1): a reset is immediate (new generation,
/// `spent = 0`) and never frees what a live child can still spend: carves not yet started stay
/// in `carved`, and the charges of children still running move to `live_reserved`, released
/// when each child's [`ChildReserve`] drops. A reset never erases spend made after it.
#[derive(Debug, Default)]
///
/// Ownership (chela#145 item 10): the caller of [`Carve::charge`] owns the returned
/// [`ChildReserve`] until the child is reaped. `live` and `running` are bookkeeping of that
/// ownership, not an authority: a reserve dropped early frees what the child can still spend.
/// [`TaskGuard::reset`] never frees them; only the matching reserve drop does.
struct Balance {
    spent: i64,
    /// Carves admitted and not yet charged or refunded, of any generation.
    carved: i64,
    /// Positive carves not yet charged or refunded. Zero-value carves hold nothing and are not
    /// counted (chela#47.4). Owned by the [`Carve`] until it is charged or dropped.
    live: usize,
    /// Charges of this generation's children that are still running; already inside `spent`.
    running: i64,
    /// Charges of children of an earlier generation that are still running (chela#145 item 3).
    live_reserved: i64,
    /// Micro-USD of reserves leaked by [`ChildReserve::leak`] over the life of this guard. It
    /// only grows: a leaked reserve is never freed, so it stays inside `live_reserved` (or
    /// `running`) for good.
    leaked: i64,
    /// The part of `leaked` an earlier [`TaskGuard::reset`] already reported.
    leaked_reported: i64,
    generation: u64,
}

/// `*slot -= amount`, floored at zero; `true` when the floor absorbed a negative result, which
/// is accounting drift (chela#145 item 2). An exact release down to zero is not drift.
fn sub_floor(slot: &mut i64, amount: i64) -> bool {
    let next = *slot - amount;
    *slot = next.max(0);
    next < 0
}

impl Balance {
    /// Release one carve of `micros`; `true` when either counter clamped. A zero-value carve
    /// holds nothing and never counted as live, so it cannot clamp `live`.
    fn release_carve(&mut self, micros: i64) -> bool {
        let mut drift = sub_floor(&mut self.carved, micros);
        if micros > 0 {
            drift |= self.live == 0;
            self.live = self.live.saturating_sub(1);
        }
        drift
    }

    /// Everything the current task cannot use; `None` on overflow (no sum saturates, #47.4).
    fn used(&self) -> Option<i64> {
        self.spent
            .checked_add(self.carved)?
            .checked_add(self.live_reserved)
    }
}

/// What [`TaskGuard::reset`] left held for live children (chela#47.1, A2 D1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetOutcome {
    /// Micro-USD held by children not yet started or still running, NOT counting leaked
    /// reserves (see [`Self::leaked`]): each is freed when its child is confirmed reaped.
    pub held_by_live_children: i64,
    /// Micro-USD of reserves leaked over the life of the guard (never freed, so this only
    /// grows). The new task's remaining allowance is the cap less `held_by_live_children` and
    /// this, for good. Zero when nothing leaked.
    pub leaked: i64,
    /// The part of [`Self::leaked`] that leaked since the previous `reset`, so a caller can
    /// report a leak once instead of at every later task end. Zero when nothing new leaked.
    pub newly_leaked: i64,
}

/// A read-only view of the task balance, for tests under the `test-hooks` feature (chela#47.4).
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BalanceView {
    pub spent: i64,
    pub carved: i64,
    pub live: usize,
    pub running: i64,
    pub live_reserved: i64,
    pub generation: u64,
}

pub struct TaskGuard {
    ledger: BudgetLedger,
    pricing: Option<std::sync::Arc<ModelTable>>,
    cap: Option<i64>,
    // Held across the ledger call on purpose: cap check, reservation and `spent` bump are
    // one atomic step. Narrowing the lock lets two threads pass the check (over-admission).
    balance: std::sync::Mutex<Balance>,
    warning: Option<BudgetWarning>,
    /// Set by the first clamp that absorbs drift, so `budget_drift` is reported once (chela#145
    /// item 2) and a recurring drift cannot flood the emitter.
    drift_logged: std::sync::atomic::AtomicBool,
    /// Test seam (chela#139 fix round 1, A1): run by [`Self::remaining`] after it releases the
    /// balance lock and before it returns, so a test can force a competing carve into the
    /// window between a caller's `remaining()` read and its `carve()` call (B7).
    #[cfg(any(test, feature = "test-hooks"))]
    after_remaining: Option<Box<dyn Fn() + Send + Sync>>,
}

/// The cap and balance only: the ledger path and the warning closure stay out of `Debug`.
impl std::fmt::Debug for TaskGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let balance = self
            .balance
            .try_lock()
            .ok()
            .map(|b| (b.spent, b.carved, b.live_reserved, b.generation));
        f.debug_struct("TaskGuard")
            .field("cap", &self.cap)
            .field("balance", &balance)
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "test-hooks"))]
impl From<&Balance> for BalanceView {
    fn from(b: &Balance) -> Self {
        Self {
            spent: b.spent,
            carved: b.carved,
            live: b.live,
            running: b.running,
            live_reserved: b.live_reserved,
            generation: b.generation,
        }
    }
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
            balance: std::sync::Mutex::new(Balance::default()),
            warning: None,
            drift_logged: std::sync::atomic::AtomicBool::new(false),
            #[cfg(any(test, feature = "test-hooks"))]
            after_remaining: None,
        }
    }

    /// chela#139 fix round 1 (A1): install the test seam that runs at the end of
    /// [`Self::remaining`], after the balance lock is released.
    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn with_after_remaining_hook(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.after_remaining = Some(Box::new(hook));
        self
    }
    pub fn with_warning(
        mut self,
        emit: impl Fn(&'static str, &str) + Send + Sync + 'static,
    ) -> Self {
        self.warning = Some(Box::new(emit));
        self
    }
    /// The balance, recovering the inner value of a poisoned lock (chela#145 items 1 and 5):
    /// every update under it is a few plain integer writes, and a panic on the admit, charge
    /// or reset path must not turn into a second panic or a refund of a running child.
    fn lock_balance(&self) -> std::sync::MutexGuard<'_, Balance> {
        self.balance
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Report once, on the first real clamp, that the balance drifted (chela#145 item 2). Called
    /// after the balance lock is released, so the emitter never runs under it.
    fn note_drift(&self, clamped: bool, site: &str) {
        if clamped
            && !self
                .drift_logged
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            self.warning(
                "budget_drift",
                &format!("task budget balance drifted: a {site} release went below zero and was clamped; later drift is not logged"),
            );
        }
    }

    /// Start a new task period, atomically under the balance lock, now (chela#149 A2, D1). It
    /// never fails and never waits: carves not yet started stay held in `carved`, and the
    /// charges of this task's children still running move to `live_reserved`, so the new task
    /// cannot spend what a live child can (I2-budget). Unsettled reservations are not released
    /// or refunded here: their holds stay in the period ledger, and a later settle of one is
    /// generation-gated away from the new balance.
    ///
    /// Ownership (chela#145 item 10): a reset does not end any child. The caller of
    /// [`Carve::charge`] owns the [`ChildReserve`] until the child is reaped; only dropping it
    /// releases what the reset moved to `live_reserved`.
    pub fn reset(&self) -> ResetOutcome {
        let mut balance = self.lock_balance();
        balance.live_reserved = balance.live_reserved.saturating_add(balance.running);
        balance.running = 0;
        balance.spent = 0;
        balance.generation += 1;
        let held = balance.carved.saturating_add(balance.live_reserved);
        let newly_leaked = balance.leaked.saturating_sub(balance.leaked_reported);
        balance.leaked_reported = balance.leaked;
        ResetOutcome {
            held_by_live_children: held.saturating_sub(balance.leaked).max(0),
            leaked: balance.leaked,
            newly_leaked,
        }
    }

    /// The remaining task allowance in micro-USD, or `None` when there is no task cap (the
    /// child is uncapped, D-a). `Some(0)` once `spent + carved` reaches or exceeds the cap.
    #[must_use]
    pub fn remaining(&self) -> Option<i64> {
        let cap = self.cap?;
        let value = {
            let used = self.lock_balance().used().unwrap_or(i64::MAX);
            cap.saturating_sub(used).max(0)
        };
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(hook) = &self.after_remaining {
            hook();
        }
        Some(value)
    }

    #[cfg(any(test, feature = "test-hooks"))]
    #[must_use]
    pub fn balance(&self) -> BalanceView {
        BalanceView::from(&*self.lock_balance())
    }

    /// Take part of the remaining task allowance for a child. `Some(m)` needs
    /// `spent + carved + m <= cap`; `None` takes the whole remainder (`TaskExhausted` at 0).
    /// With no task cap, `Some(m)` is recorded unchecked and `None` yields a zero carve.
    ///
    /// No sum here saturates (chela#47.4): a saturated `used + m` would compare equal to a cap
    /// of `i64::MAX` and admit past the cap; overflow is `TaskExhausted` instead.
    pub fn carve(self: &std::sync::Arc<Self>, want: Option<i64>) -> Result<Carve, BudgetError> {
        let mut balance = self.lock_balance();
        let used = balance.used();
        let micros = match (self.cap, want) {
            (_, Some(m)) if m <= 0 => return Err(BudgetError::InvalidAmount),
            (Some(cap), _) if used.is_none_or(|u| u >= cap) => {
                return Err(BudgetError::TaskExhausted)
            }
            (Some(cap), Some(m)) if used.and_then(|u| u.checked_add(m)).is_none_or(|s| s > cap) => {
                return Err(BudgetError::TaskExhausted)
            }
            (Some(cap), None) => cap - used.expect("used < cap checked above"),
            (None, None) => 0,
            (_, Some(m)) => m,
        };
        balance.carved = balance
            .carved
            .checked_add(micros)
            .ok_or(BudgetError::TaskExhausted)?;
        if micros > 0 {
            balance.live += 1;
        }
        Ok(Carve {
            guard: self.clone(),
            micros,
            generation: balance.generation,
            done: false,
        })
    }
}

/// A child's share of the task balance. Exactly one of `charge` (spawned) or drop (refund).
#[must_use]
#[derive(Debug)]
pub struct Carve {
    guard: std::sync::Arc<TaskGuard>,
    micros: i64,
    /// The task generation the carve was admitted in: its charge belongs to that task.
    generation: u64,
    done: bool,
}

impl Carve {
    pub fn micros(&self) -> i64 {
        self.micros
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The child started: the carve can no longer be refunded. Charged to the task it was
    /// admitted in (`spent`, when that task is still the current one), and held until the
    /// returned [`ChildReserve`] drops, so a reset while the child runs keeps it reserved.
    pub fn charge(mut self) -> ChildReserve {
        let mut balance = self.guard.lock_balance();
        let drift = balance.release_carve(self.micros);
        if self.generation == balance.generation {
            balance.spent = balance.spent.saturating_add(self.micros);
            balance.running = balance.running.saturating_add(self.micros);
        } else {
            balance.live_reserved = balance.live_reserved.saturating_add(self.micros);
        }
        drop(balance);
        // Before the emitter runs: a panicking callback must not let `Drop` release it twice.
        self.done = true;
        self.guard.note_drift(drift, "carve");
        ChildReserve {
            guard: self.guard.clone(),
            micros: self.micros,
            generation: self.generation,
        }
    }
}

impl Drop for Carve {
    fn drop(&mut self) {
        if !self.done {
            // `lock_balance` recovers a poisoned lock: a panic in a drop during an unwind (a
            // panicking spawn closure in `spawn_with`) would abort (chela#139 fix round 1, A1).
            let mut balance = self.guard.lock_balance();
            let drift = balance.release_carve(self.micros);
            drop(balance);
            self.guard.note_drift(drift, "carve");
        }
    }
}

/// A charged carve whose child is still running (chela#149 A2, D1; closes the charged-child
/// gap of chela#145 item 3). Dropping it says the child ended: its charge stays in the spend
/// of the task it was admitted in, and is no longer held against any later task.
#[derive(Debug)]
#[must_use = "dropping it frees the child's reserve"]
pub struct ChildReserve {
    guard: std::sync::Arc<TaskGuard>,
    micros: i64,
    generation: u64,
}

impl ChildReserve {
    /// Keep the reserve charged for the life of the process (fail closed), and record that it
    /// leaked so a reset can say so. For a child not confirmed reaped.
    pub fn leak(self) {
        let mut balance = self.guard.lock_balance();
        balance.leaked = balance.leaked.saturating_add(self.micros);
        drop(balance);
        std::mem::forget(self);
    }
}

impl Drop for ChildReserve {
    fn drop(&mut self) {
        let mut balance = self.guard.lock_balance();
        let drift = if self.generation == balance.generation {
            sub_floor(&mut balance.running, self.micros)
        } else {
            sub_floor(&mut balance.live_reserved, self.micros)
        };
        drop(balance);
        self.guard.note_drift(drift, "child reserve");
    }
}

impl SendGuard for TaskGuard {
    fn reserve(&self, estimate: i64) -> Result<Reservation, BudgetError> {
        let mut balance = self.lock_balance();
        let used = balance.used();
        let next_spent = balance.spent.checked_add(estimate);
        // Explicit `>= cap` first: once the allowance is gone even a zero estimate is refused.
        // No sum here saturates (chela#139 fix round 1, A1, the same family as #47.4): a
        // saturated `used + estimate` would compare equal to a cap of `i64::MAX` and admit
        // past the cap; overflow is `TaskExhausted` instead.
        if self.cap.is_some_and(|cap| {
            used.is_none_or(|u| u >= cap)
                || used
                    .and_then(|u| u.checked_add(estimate))
                    .is_none_or(|s| s > cap)
        }) {
            return Err(BudgetError::TaskExhausted);
        }
        let next_spent = next_spent.ok_or(BudgetError::TaskExhausted)?;
        let mut hold = self.ledger.reserve(estimate)?;
        balance.spent = next_spent;
        hold.task_generation = Some(balance.generation);
        Ok(hold)
    }
    fn settle(
        &self,
        reservation: Reservation,
        settlement: Settlement,
    ) -> Result<bool, BudgetError> {
        let estimate = reservation.estimate;
        let generation = reservation.task_generation;
        let actual = match settlement {
            Settlement::ActualMicros(n) => n,
            Settlement::KnownUnbilled => 0,
            Settlement::Ambiguous => estimate,
        };
        let mut balance = self.lock_balance();
        let changed = self.ledger.settle(reservation, settlement)?;
        if generation != Some(balance.generation) {
            // The period ledger already recorded this settle above and stays truthful; a
            // reservation from before a reset never touches the new generation's balance.
            let current_generation = balance.generation;
            drop(balance);
            self.warning(
                "budget_stale_settle",
                &format!(
                    "settle of a pre-reset reservation: the period ledger recorded it, the task \
                     balance is unchanged (estimate={estimate} actual={actual} \
                     generation={generation:?} current_generation={current_generation} \
                     changed={changed})"
                ),
            );
            return Ok(changed);
        }
        if !changed {
            // The ledger kept the estimate charged (expired or replaced row): `spent` already
            // holds that estimate, so the task balance is left as it is.
            return Ok(false);
        }
        balance.spent = balance
            .spent
            .saturating_sub(estimate)
            .saturating_add(actual)
            .max(0);
        let overrun = actual > estimate
            && self
                .cap
                .is_some_and(|cap| balance.used().is_none_or(|used| used > cap));
        drop(balance);
        if overrun {
            self.warning(
                "budget_overrun",
                "settled spend pushed the task past its cap",
            );
        }
        Ok(true)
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

    #[cfg(unix)]
    fn open_private(&self) -> Result<Connection, BudgetError> {
        use std::fs::{self, DirBuilder, OpenOptions, Permissions};
        use std::io::ErrorKind::{AlreadyExists, NotFound};
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

        let io = |op: &'static str| move |e: std::io::Error| BudgetError::LedgerIo(op, e.kind());
        let dir = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        if matches!(fs::symlink_metadata(dir), Err(e) if e.kind() == NotFound) {
            match DirBuilder::new().recursive(true).mode(0o700).create(dir) {
                Ok(()) => (),
                Err(e) if e.kind() == AlreadyExists => (),
                Err(e) => return Err(io("create ledger directory")(e)),
            }
        }
        // Resolve ancestors (e.g. macOS /tmp) without resolving the protected leaf.
        // Residual: the dir can still be swapped for a symlink between the checks
        // below and the open (same-user only); O_NOFOLLOW and SQLITE_OPEN_NOFOLLOW
        // are only relied on for the final path component.
        let dir = if let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) {
            let parent = if parent.as_os_str().is_empty() {
                std::path::Path::new(".")
            } else {
                parent
            };
            parent
                .canonicalize()
                .map_err(io("resolve ledger parent"))?
                .join(name)
        } else {
            dir.canonicalize().map_err(io("resolve ledger directory"))?
        };
        if fs::symlink_metadata(&dir)
            .map_err(io("stat ledger directory"))?
            .is_symlink()
        {
            return Err(BudgetError::UnsafePath("ledger directory is a symlink"));
        }
        let name = self
            .path
            .file_name()
            .ok_or(BudgetError::UnsafePath("ledger path has no file name"))?;
        let path = dir.join(name);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    BudgetError::UnsafePath("ledger file is a symlink")
                } else {
                    BudgetError::LedgerIo("open ledger file", e.kind())
                }
            })?;
        if file
            .metadata()
            .map_err(io("stat ledger file"))?
            .permissions()
            .mode()
            & 0o077
            != 0
        {
            file.set_permissions(Permissions::from_mode(0o600))
                .map_err(io("tighten ledger file mode"))?;
        }
        drop(file);
        Ok(Connection::open_with_flags(
            path,
            OpenFlags::default() | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?)
    }

    fn connect(&self) -> Result<Connection, BudgetError> {
        #[cfg(unix)]
        let conn = self.open_private()?;
        #[cfg(not(unix))]
        let conn = Connection::open(&self.path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS paid_calls (
                 id INTEGER PRIMARY KEY,
                 period TEXT NOT NULL,
                 pid INTEGER NOT NULL,
                 amount INTEGER NOT NULL CHECK(amount >= 0),
                 expires INTEGER,
                 nonce INTEGER
             );
             CREATE INDEX IF NOT EXISTS paid_calls_period ON paid_calls(period);
             CREATE TABLE IF NOT EXISTS paid_warnings (
                 period TEXT NOT NULL,
                 percent INTEGER NOT NULL,
                 PRIMARY KEY (period, percent)
             );",
        )?;
        add_nonce_column(&conn)?;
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
        let (nonce, expires) = (reservation_nonce(), now + TTL);
        tx.execute(
            "INSERT INTO paid_calls (period, pid, amount, expires, nonce) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![period, std::process::id(), estimate, expires, nonce],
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
            nonce,
            path: self.path.clone(),
            estimate,
            task_generation: None,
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
        // A recreated database can reuse the id, pid, expiry and estimate; the
        // per-reservation nonce is what identifies the row this reservation inserted.
        let changed = self.connect()?.execute(
            "UPDATE paid_calls SET amount = COALESCE(?1, amount), expires = NULL
             WHERE id = ?2 AND nonce = ?4 AND expires > ?3",
            params![amount, reservation.id, now, reservation.nonce],
        )?;
        Ok(changed != 0)
    }
}

fn has_nonce(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT count(*) FROM pragma_table_info('paid_calls') WHERE name = 'nonce'",
        [],
        |row| row.get::<_, i64>(0),
    )
    .map(|count| count > 0)
}

/// Adds the settle-identity column to a ledger created before it existed. Rows
/// without a nonce are never settled; their estimates expire as before.
fn add_nonce_column(conn: &Connection) -> Result<(), BudgetError> {
    if has_nonce(conn)? {
        return Ok(());
    }
    alter_outcome(
        conn.execute("ALTER TABLE paid_calls ADD COLUMN nonce INTEGER", []),
        || has_nonce(conn),
    )
}

/// Another process may add the column between the check and the ALTER: a failed ALTER is
/// fine only when a recheck proves the column exists. Otherwise the ALTER error is returned,
/// including when the recheck itself fails (chela#1275).
fn alter_outcome(
    alter: rusqlite::Result<usize>,
    recheck: impl FnOnce() -> rusqlite::Result<bool>,
) -> Result<(), BudgetError> {
    match alter {
        Ok(_) => Ok(()),
        Err(error) => match recheck() {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(error.into()),
        },
    }
}

/// A per-reservation identity that does not repeat across ledger recreation:
/// `RandomState` keys come from OS randomness, mixed with a process counter and time.
fn reservation_nonce() -> i64 {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    hasher.write_u32(std::process::id());
    hasher.write_u128(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    i64::from_ne_bytes(hasher.finish().to_ne_bytes())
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

    /// chela#1265 K4 B6: the guard estimate switches to the long-prompt tier at the same
    /// threshold as settlement. Estimate = largest input-side rate x bound + max_output x output rate.
    #[test]
    fn terra_estimate_switches_tier_at_272k() {
        // 272_000 * 1.25 (cache write, the largest base rate) + 100 * 5.0.
        assert_eq!(
            estimate_micros("gpt-6.1-terra", None, 272_000, 100).unwrap(),
            340_500
        );
        // 272_001 * 2.5 + 100 * 7.5, rounded up.
        assert_eq!(
            estimate_micros("gpt-6.1-terra", None, 272_001, 100).unwrap(),
            680_753
        );
    }

    #[test]
    fn cap_is_the_written_decimal_and_actual_ceils() {
        for (usd, expected) in [
            (2.01, 2_010_000),
            (0.1, 100_000),
            (0.000_001, 1),
            (0.000_000_9, 0),
            (0.1 + 0.2, 300_000),
            (1.0, 1_000_000),
            (100.0, 100_000_000),
            (0.05, 50_000),
            (-0.0, 0),
        ] {
            assert_eq!(cap_micros(usd).unwrap(), expected, "{usd}");
        }
        for usd in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, 1e30] {
            assert!(
                matches!(cap_micros(usd), Err(BudgetError::InvalidAmount)),
                "{usd}"
            );
        }
        // The 15-significant-digit contract: these round-trip exactly, so they floor exactly.
        for (usd, expected) in [
            (9_999_999.999_999, 9_999_999_999_999),
            (123_456.789_012, 123_456_789_012),
            (99_999_999.999_999_9, 99_999_999_999_999),
        ] {
            assert_eq!(cap_micros(usd).unwrap(), expected, "{usd}");
        }
        // Beyond 15 digits the f64 parse rounds first: documented limitation, pinned.
        let long: f64 = "2.0099999999999999".parse().unwrap();
        assert_eq!(cap_micros(long).unwrap(), 2_010_000);
        assert_eq!(
            cap_micros(10_000_000_000.000_001).unwrap(),
            10_000_000_000_000_002
        );
        // Two profiles that wrote the same decimal compare equal, and print as written.
        assert_eq!(cap_micros(2.01).unwrap(), cap_micros(2.010).unwrap());
        assert_eq!(
            format_usd(i128::from(cap_micros(2.01).unwrap())),
            "$2.010000"
        );
        assert!(actual_micros(2.01).unwrap() >= 2_010_000);
    }

    #[cfg(unix)]
    #[test]
    fn connect_creates_private_dir_and_file() {
        use std::os::unix::fs::PermissionsExt;
        let db = Db::new();
        let dir = db.0.join(".chela");
        let path = dir.join("budget.db");
        BudgetLedger::new(path.clone(), 50).connect().unwrap();
        for (path, mode) in [(dir, 0o700), (path, 0o600)] {
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, mode);
        }
    }

    #[cfg(unix)]
    #[test]
    fn connect_refuses_symlinked_dir_and_db() {
        use std::{fs, os::unix::fs::symlink};
        let db = Db::new();
        let dir = db.0.join(".chela");
        let path = dir.join("budget.db");
        let target = db.0.join("target");
        fs::create_dir(&target).unwrap();
        let ledger = BudgetLedger::new(path.clone(), 50);
        symlink(&target, &dir).unwrap();
        assert!(matches!(
            ledger.connect(),
            Err(BudgetError::UnsafePath("ledger directory is a symlink"))
        ));
        assert!(!target.join("budget.db").exists());
        fs::remove_file(&dir).unwrap();
        fs::create_dir(&dir).unwrap();
        let target = target.join("budget.db");
        fs::write(&target, b"fixture").unwrap();
        symlink(&target, &path).unwrap();
        assert!(matches!(
            ledger.connect(),
            Err(BudgetError::UnsafePath("ledger file is a symlink"))
        ));
        assert_eq!(fs::read(target).unwrap(), b"fixture");
    }

    #[cfg(unix)]
    #[test]
    fn connect_tightens_existing_world_readable_db() {
        use std::{fs, os::unix::fs::PermissionsExt};
        let db = Db::new();
        let ledger = db.ledger();
        fs::set_permissions(&db.0, fs::Permissions::from_mode(0o755)).unwrap();
        fs::File::create(&ledger.path).unwrap();
        fs::set_permissions(&ledger.path, fs::Permissions::from_mode(0o644)).unwrap();
        ledger.connect().unwrap();
        assert_eq!(
            ledger.path.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(db.0.metadata().unwrap().permissions().mode() & 0o777, 0o755);
    }

    #[test]
    fn stale_reservation_never_settles_a_recreated_row() {
        let db = Db::new();
        let ledger = db.ledger();
        let stale = ledger.reserve_at(50, DECEMBER).unwrap();
        std::fs::remove_file(&ledger.path).unwrap();
        for name in ["budget.db-wal", "budget.db-shm"] {
            match std::fs::remove_file(db.0.join(name)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => panic!("{e}"),
                _ => (),
            }
        }
        let fresh = ledger.reserve_at(50, DECEMBER + 10).unwrap();
        assert_eq!(stale.id, fresh.id);
        assert!(!ledger
            .settle_at(stale, Settlement::ActualMicros(0), DECEMBER + 10)
            .unwrap());
        assert!(matches!(
            ledger.reserve_at(1, DECEMBER + 10),
            Err(BudgetError::Exhausted)
        ));
    }

    #[test]
    fn stale_reservation_never_settles_a_recreated_row_with_other_amount() {
        // A recreated row with another amount, same id and expiry.
        let db = Db::new();
        let ledger = db.ledger();
        let stale = ledger.reserve_at(50, DECEMBER).unwrap();
        std::fs::remove_file(&ledger.path).unwrap();
        for name in ["budget.db-wal", "budget.db-shm"] {
            match std::fs::remove_file(db.0.join(name)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => panic!("{e}"),
                _ => (),
            }
        }
        // Same id, pid and expiry window start; only the amount differs.
        let fresh = ledger.reserve_at(40, DECEMBER).unwrap();
        assert_eq!(stale.id, fresh.id);
        assert!(!ledger
            .settle_at(stale, Settlement::ActualMicros(0), DECEMBER + 10)
            .unwrap());
        assert!(matches!(
            ledger.reserve_at(11, DECEMBER + 10),
            Err(BudgetError::Exhausted)
        ));
    }

    #[test]
    fn stale_reservation_never_settles_a_recreated_row_with_same_tuple() {
        // Same process, same second, same estimate: only the nonce differs.
        let db = Db::new();
        let ledger = db.ledger();
        let stale = ledger.reserve_at(50, DECEMBER).unwrap();
        std::fs::remove_file(&ledger.path).unwrap();
        for name in ["budget.db-wal", "budget.db-shm"] {
            match std::fs::remove_file(db.0.join(name)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => panic!("{e}"),
                _ => (),
            }
        }
        let fresh = ledger.reserve_at(50, DECEMBER).unwrap();
        assert_eq!((stale.id, stale.estimate), (fresh.id, fresh.estimate));
        assert!(!ledger
            .settle_at(stale, Settlement::ActualMicros(0), DECEMBER + 10)
            .unwrap());
        let row: (i64, Option<i64>) = ledger
            .connect()
            .unwrap()
            .query_row("SELECT amount, expires FROM paid_calls", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(row, (50, Some(DECEMBER + TTL)));
        assert!(ledger
            .settle_at(fresh, Settlement::ActualMicros(7), DECEMBER + 10)
            .unwrap());
    }

    #[test]
    fn ledger_without_nonce_column_is_migrated() {
        let db = Db::new();
        let ledger = db.ledger();
        drop(ledger.connect().unwrap());
        std::fs::remove_file(&ledger.path).unwrap();
        Connection::open(&ledger.path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE paid_calls (
                     id INTEGER PRIMARY KEY, period TEXT NOT NULL, pid INTEGER NOT NULL,
                     amount INTEGER NOT NULL CHECK(amount >= 0), expires INTEGER);
                 INSERT INTO paid_calls (period, pid, amount, expires) VALUES ('2026-12', 1, 9, 1);",
            )
            .unwrap();
        let hold = ledger.reserve_at(5, DECEMBER).unwrap();
        assert!(ledger
            .settle_at(hold, Settlement::ActualMicros(3), DECEMBER)
            .unwrap());
        let total: i64 = ledger
            .connect()
            .unwrap()
            .query_row("SELECT sum(amount) FROM paid_calls", [], |r| r.get(0))
            .unwrap();
        assert_eq!(total, 12);
    }

    #[test]
    fn ledger_io_is_unavailable_and_unsafe_path_is_refused() {
        assert_eq!(
            BudgetError::LedgerIo("open ledger file", std::io::ErrorKind::PermissionDenied)
                .to_string(),
            "ledger unavailable: open ledger file failed (permission denied)"
        );
        assert!(
            BudgetError::LedgerIo("create ledger directory", std::io::ErrorKind::StorageFull)
                .to_string()
                .starts_with("ledger unavailable: create ledger directory failed (")
        );
        assert_eq!(
            BudgetError::UnsafePath("ledger file is a symlink").to_string(),
            "ledger path refused: ledger file is a symlink"
        );
    }

    fn sqlite_err(code: std::os::raw::c_int, msg: &str) -> rusqlite::Error {
        rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(code), Some(msg.into()))
    }

    #[test]
    fn concurrent_alter_lost_race_is_ok() {
        // Real SQLite: the column already exists, so the ALTER fails with "duplicate column".
        let db = Db::new();
        let ledger = db.ledger();
        let conn = ledger.connect().unwrap();
        let alter = conn.execute("ALTER TABLE paid_calls ADD COLUMN nonce INTEGER", []);
        assert!(
            alter
                .as_ref()
                .unwrap_err()
                .to_string()
                .contains("duplicate column"),
            "{alter:?}"
        );
        assert!(alter_outcome(alter, || has_nonce(&conn)).is_ok());
    }

    #[test]
    fn failed_alter_keeps_its_error_when_the_recheck_fails_or_finds_no_column() {
        let alter = || {
            Err(sqlite_err(
                rusqlite::ffi::SQLITE_READONLY,
                "attempt to write a readonly database",
            ))
        };
        for recheck in [
            Ok(false),
            Err(sqlite_err(rusqlite::ffi::SQLITE_BUSY, "database is locked")),
        ] {
            match alter_outcome(alter(), || recheck) {
                Err(BudgetError::Storage(e)) => {
                    assert_eq!(
                        e.sqlite_error_code(),
                        Some(rusqlite::ErrorCode::ReadOnly),
                        "{e}"
                    );
                }
                other => panic!("expected the ALTER error, got {other:?}"),
            }
        }
    }

    #[test]
    fn successful_alter_skips_the_recheck() {
        assert!(alter_outcome(Ok(0), || panic!("recheck must not run")).is_ok());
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
        let second = guard.reserve(30).unwrap();
        guard.reset();
        guard.settle(second, Settlement::Ambiguous).unwrap();
        assert!(matches!(guard.reserve(1), Err(BudgetError::Exhausted)));
    }

    /// chela#1269: the lock held across the ledger call keeps the task cap atomic. Eight
    /// threads race for a cap of three estimates: exactly three win, and settling them
    /// unbilled, also concurrently, returns `spent` to zero.
    #[test]
    fn task_guard_concurrent_reserves_admit_exactly_cap_over_estimate() {
        let db = Db::new();
        let ledger = BudgetLedger::new(db.0.join("budget.db"), 10_000);
        let guard = TaskGuard::new(ledger, None, Some(30));
        let barrier = Barrier::new(8);
        let results: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        guard.reserve(10)
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let (admitted, refused): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_ok);
        assert_eq!(admitted.len(), 3);
        assert_eq!(refused.len(), 5);
        assert!(refused
            .iter()
            .all(|r| matches!(r, Err(BudgetError::TaskExhausted))));
        std::thread::scope(|scope| {
            let threads: Vec<_> = admitted
                .into_iter()
                .map(|hold| {
                    let guard = &guard;
                    scope.spawn(move || {
                        guard
                            .settle(hold.unwrap(), Settlement::KnownUnbilled)
                            .unwrap()
                    })
                })
                .collect();
            for thread in threads {
                assert!(thread.join().unwrap());
            }
        });
        assert!(guard.reserve(30).is_ok(), "spent is back to zero");
    }

    /// chela#1269: with no task cap the ledger cap alone binds, and the refused reserves
    /// leave `spent` unchanged (a bump on refusal would later under-admit).
    #[test]
    fn task_guard_concurrent_reserves_respect_the_ledger_cap() {
        let db = Db::new();
        let ledger = BudgetLedger::new(db.0.join("budget.db"), 30);
        let guard = TaskGuard::new(ledger, None, None);
        let barrier = Barrier::new(8);
        let results: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        guard.reserve(10)
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 3);
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(BudgetError::Exhausted)))
                .count(),
            5
        );
        for hold in results.into_iter().flatten() {
            guard.settle(hold, Settlement::Ambiguous).unwrap();
        }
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

    #[test]
    fn deepseek_and_opencode_estimates_are_priced() {
        // 1M in at 0.30 plus 1M out at 1.20 (flash), in micro-USD.
        assert_eq!(
            estimate_micros("deepseek-flash", None, 1_000_000, 1_000_000).unwrap(),
            1_500_000
        );
        assert!(estimate_micros("opencode/deepseek-v4-pro", None, 100, 10).unwrap() > 0);
        // A zero price is valid: the free model reserves nothing.
        assert_eq!(
            estimate_micros("opencode/deepseek-v4.1-flash-free", None, 1000, 1000).unwrap(),
            0
        );
    }

    // ---- chela#1388 P3-a2a: task balance (admission + generation) ----

    fn guard10(db: &Db) -> std::sync::Arc<TaskGuard> {
        let ledger = BudgetLedger::new(db.0.join("budget.db"), 1_000_000);
        std::sync::Arc::new(TaskGuard::new(ledger, None, Some(10)))
    }

    fn with_warnings(
        db: &Db,
    ) -> (
        std::sync::Arc<TaskGuard>,
        std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
    ) {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = seen.clone();
        let ledger = BudgetLedger::new(db.0.join("budget.db"), 1_000_000);
        let guard = TaskGuard::new(ledger, None, Some(10))
            .with_warning(move |code, _| sink.lock().unwrap().push(code));
        (std::sync::Arc::new(guard), seen)
    }

    /// C42: an upward settle is recorded truthfully; once `spent + carved >= cap` nothing is
    /// admitted, not even an estimate of 0.
    #[test]
    fn c42_upward_settle_recorded_then_admission_closed() {
        let db = Db::new();
        let (guard, seen) = with_warnings(&db);
        let parent = guard.reserve(6).unwrap();
        let child = guard.carve(Some(4)).unwrap();
        guard.settle(parent, Settlement::ActualMicros(7)).unwrap();
        {
            let b = guard.balance.lock().unwrap();
            assert_eq!((b.spent, b.carved), (7, 4));
        }
        assert_eq!(*seen.lock().unwrap(), ["budget_overrun"]);
        assert!(matches!(guard.reserve(1), Err(BudgetError::TaskExhausted)));
        assert!(matches!(guard.reserve(0), Err(BudgetError::TaskExhausted)));
        assert!(matches!(
            guard.carve(Some(1)),
            Err(BudgetError::TaskExhausted)
        ));
        drop(child);
    }

    /// C42b: at exactly `spent + carved == cap` a zero estimate is still refused (`>= cap`).
    #[test]
    fn c42b_zero_estimate_refused_at_exactly_the_cap() {
        let db = Db::new();
        let guard = guard10(&db);
        let _parent = guard.reserve(6).unwrap();
        let _child = guard.carve(Some(4)).unwrap();
        assert!(matches!(guard.reserve(0), Err(BudgetError::TaskExhausted)));
        assert!(matches!(guard.carve(None), Err(BudgetError::TaskExhausted)));
    }

    /// C44: a downward settle frees exactly the difference for admission.
    #[test]
    fn c44_downward_settle_frees_exactly_the_difference() {
        let db = Db::new();
        let guard = guard10(&db);
        let hold = guard.reserve(8).unwrap();
        guard.settle(hold, Settlement::ActualMicros(3)).unwrap();
        assert_eq!(guard.carve(None).unwrap().micros(), 7);
    }

    fn period_now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    /// C45: an abandoned (never settled) reservation does not block reset. The next task gets a
    /// clean allowance and the period ledger still accounts for the old hold.
    #[test]
    fn c45_abandoned_reservation_does_not_block_reset() {
        let db = Db::new();
        let guard = guard10(&db);
        let abandoned = guard.reserve(8).unwrap();
        guard.reset();
        {
            let b = guard.balance.lock().unwrap();
            assert_eq!((b.spent, b.carved, b.generation), (0, 0, 1));
        }
        assert_eq!(guard.carve(None).unwrap().micros(), 10);
        let snap = guard.ledger.snapshot(period_now()).unwrap().unwrap();
        assert_eq!(snap.reserved_live, 8);
        drop(abandoned);
        let snap = guard.ledger.snapshot(period_now()).unwrap().unwrap();
        assert_eq!(snap.reserved_live, 8);
    }

    /// C45b: a zero-value carve (uncapped guard) is inert and does not veto reset.
    #[test]
    fn c45b_zero_carve_does_not_veto_reset() {
        let db = Db::new();
        let ledger = BudgetLedger::new(db.0.join("budget.db"), 1_000_000);
        let guard = std::sync::Arc::new(TaskGuard::new(ledger, None, None));
        let zero = guard.carve(None).unwrap();
        assert_eq!(zero.micros(), 0);
        guard.reset();
        drop(zero);
    }

    /// C46 (A2 D1): a reset with a carve not yet started is immediate and keeps the carve held;
    /// the carve's later charge belongs to the old task, not to the new task's spend.
    #[test]
    fn c46_reset_keeps_an_outstanding_carve_held() {
        let db = Db::new();
        let guard = guard10(&db);
        let child = guard.carve(Some(5)).unwrap();
        assert_eq!(guard.reset().held_by_live_children, 5);
        assert_eq!(guard.remaining(), Some(5));
        let running = child.charge();
        let b = guard.balance();
        assert_eq!((b.spent, b.carved, b.live_reserved), (0, 0, 5));
        drop(running);
        assert_eq!(guard.remaining(), Some(10));
    }

    /// C47: the first (changed == true) late settle of a pre-reset reservation reaches the
    /// period ledger with its actual, and never touches the new task's balance.
    #[test]
    fn c47_late_settle_after_reset_is_ledgered_not_balanced() {
        let db = Db::new();
        let (guard, seen) = with_warnings(&db);
        let old = guard.reserve(8).unwrap();
        guard.reset();
        let fresh = guard.reserve(3).unwrap();
        assert!(guard.settle(old, Settlement::ActualMicros(6)).unwrap());
        {
            let b = guard.balance.lock().unwrap();
            assert_eq!((b.spent, b.carved, b.generation), (3, 0, 1));
        }
        let snap = guard.ledger.snapshot(period_now()).unwrap().unwrap();
        assert_eq!((snap.settled, snap.reserved_live), (6, 3));
        assert_eq!(*seen.lock().unwrap(), ["budget_stale_settle"]);
        assert_eq!(guard.carve(None).unwrap().micros(), 7);
        guard.settle(fresh, Settlement::KnownUnbilled).unwrap();
    }

    /// C48: a late old-generation settle (even above its estimate) leaves a new-generation
    /// reserve's remaining allowance unchanged; a duplicate settle is refused by the ledger.
    #[test]
    fn c48_new_generation_reserve_survives_late_old_settle() {
        let db = Db::new();
        let guard = guard10(&db);
        let old = guard.reserve(5).unwrap();
        let duplicate = Reservation {
            notice: old.notice.clone(),
            path: old.path.clone(),
            ..old
        };
        guard.reset();
        let fresh = guard.reserve(3).unwrap();
        assert!(guard.settle(old, Settlement::ActualMicros(9)).unwrap());
        assert!(!guard
            .settle(duplicate, Settlement::ActualMicros(9))
            .unwrap());
        assert_eq!(guard.carve(None).unwrap().micros(), 7);
        let snap = guard.ledger.snapshot(period_now()).unwrap().unwrap();
        assert_eq!(snap.settled, 9);
        guard.settle(fresh, Settlement::KnownUnbilled).unwrap();
    }

    /// C48b: a current-generation settle the ledger rejects leaves `spent` at the estimate and
    /// does not block the following reset.
    #[test]
    fn c48b_failed_current_settle_keeps_estimate_and_reset_succeeds() {
        let db = Db::new();
        let guard = guard10(&db);
        let hold = guard.reserve(6).unwrap();
        let err = guard.settle(hold, Settlement::ActualMicros(-1));
        assert!(matches!(err, Err(BudgetError::InvalidAmount)));
        assert_eq!(guard.balance.lock().unwrap().spent, 6);
        guard.reset();
        assert_eq!(guard.carve(None).unwrap().micros(), 10);
    }

    #[test]
    fn f232_reported_actual_micros_non_finite_is_none() {
        for usd in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(reported_actual_micros(usd), None);
        }
        assert_eq!(reported_actual_micros(1.25), Some(1_250_000));
        assert_eq!(reported_actual_micros(-1.0), Some(0));
        assert_eq!(reported_actual_micros(1e300), Some(i64::MAX));
    }

    #[test]
    fn p4e_t9_carve_generation_stays_at_admission() {
        let db = Db::new();
        let guard = guard10(&db);
        guard.reset();
        let generation = guard.balance().generation;
        let carve = guard.carve(Some(10)).unwrap();
        guard.reset();
        assert_ne!(generation, guard.balance().generation);
        assert_eq!(carve.generation(), generation);
    }

    #[test]
    fn carve_drop_refunds_and_charge_is_exactly_once() {
        let db = Db::new();
        let guard = guard10(&db);
        drop(guard.carve(Some(4)).unwrap());
        assert_eq!(guard.carve(None).unwrap().micros(), 10);
        let child = guard.carve(Some(4)).unwrap();
        drop(child.charge());
        let b = guard.balance.lock().unwrap();
        assert_eq!((b.spent, b.carved), (4, 0));
    }

    /// chela#139 fix round 1 (A1, the same family as #47.4): `reserve` is checked too. With a
    /// cap of `i64::MAX`, a saturating `used + estimate` reads `i64::MAX == cap` and admits
    /// past the cap; overflow is `TaskExhausted` instead (capped and uncapped guards alike).
    #[test]
    fn reserve_checked_add_no_saturation_bypass() {
        let db = Db::new();
        let ledger = BudgetLedger::new(db.0.join("budget.db"), i64::MAX);
        let capped = std::sync::Arc::new(TaskGuard::new(ledger, None, Some(i64::MAX)));
        let held = capped.reserve(i64::MAX - 1).unwrap();
        assert!(matches!(capped.reserve(2), Err(BudgetError::TaskExhausted)));
        assert_eq!(capped.balance().spent, i64::MAX - 1);
        let exact = capped.reserve(1).unwrap();
        assert_eq!(capped.balance().spent, i64::MAX);
        assert!(matches!(capped.reserve(0), Err(BudgetError::TaskExhausted)));
        drop(exact);
        drop(held);

        let db = Db::new();
        let ledger = BudgetLedger::new(db.0.join("budget.db"), i64::MAX);
        let uncapped = std::sync::Arc::new(TaskGuard::new(ledger, None, None));
        let held = uncapped.reserve(i64::MAX - 1).unwrap();
        assert!(matches!(
            uncapped.reserve(2),
            Err(BudgetError::TaskExhausted)
        ));
        assert_eq!(uncapped.balance().spent, i64::MAX - 1);
        drop(held);
    }

    /// chela#139 fix round 1 (A1): a poisoned balance lock must not panic in `Carve::drop`
    /// (a panic there during an unwind would abort); the inner value is recovered.
    #[test]
    fn carve_drop_recovers_a_poisoned_lock() {
        let db = Db::new();
        let guard = guard10(&db);
        let child = guard.carve(Some(4)).unwrap();
        let poisoner = guard.clone();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = poisoner.balance.lock().unwrap();
            panic!("poison the balance lock");
        }));
        assert!(panicked.is_err());
        assert!(guard.balance.is_poisoned());
        drop(child); // must not panic
        let b = guard
            .balance
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!((b.carved, b.live), (0, 0));
    }

    /// The env decimal rendered for a child round-trips to the same micro-USD through the
    /// child's own parser (`cap_micros` after a JSON number parse).
    #[test]
    fn micros_to_usd_round_trips_through_cap_micros() {
        let cases = [
            1_i64,
            5,
            500_000,
            999_999,
            1_000_000,
            2_010_000,
            25_000_000,
            123_456_789,
        ];
        for micros in cases {
            let text = micros_to_usd(micros);
            let usd: f64 = text.parse().expect("decimal");
            assert_eq!(cap_micros(usd).unwrap(), micros, "{text}");
            assert!(!text.contains('$') && !text.contains('e'), "{text}");
        }
        assert_eq!(micros_to_usd(2_010_000), "2.010000");
        assert_eq!(micros_to_usd(1), "0.000001");
    }

    #[test]
    fn remaining_is_none_without_a_cap_and_reports_the_remainder() {
        let db = Db::new();
        let ledger = BudgetLedger::new(db.0.join("budget.db"), 1_000_000);
        let uncapped = TaskGuard::new(ledger, None, None);
        assert_eq!(uncapped.remaining(), None);

        let guard = guard10(&db);
        assert_eq!(guard.remaining(), Some(10));
        let child = guard.carve(Some(4)).unwrap();
        assert_eq!(guard.remaining(), Some(6));
        let parent = guard.reserve(3).unwrap();
        assert_eq!(guard.remaining(), Some(3));
        drop(child.charge());
        assert_eq!(guard.remaining(), Some(3)); // charged: spend grew by 4, carve released
        guard.settle(parent, Settlement::ActualMicros(8)).unwrap();
        assert_eq!(guard.remaining(), Some(0)); // spent 7 - 3 + 8 = 12, past the 10 cap
    }

    /// chela#47.4: the admission sum is `checked_add`. With a cap of `i64::MAX`, a saturating
    /// `used + m` reads `i64::MAX == cap` and admits past the cap; overflow is exhaustion.
    #[test]
    fn checked_add_no_saturation_bypass() {
        let path = PathBuf::from("/nonexistent/paid-budget-test.db");
        let ledger = BudgetLedger::new(path.clone(), 1_000_000);
        let capped = std::sync::Arc::new(TaskGuard::new(ledger, None, Some(i64::MAX)));
        let all_but_one = capped.carve(Some(i64::MAX - 1)).unwrap();
        assert!(matches!(
            capped.carve(Some(2)),
            Err(BudgetError::TaskExhausted)
        ));
        assert_eq!(capped.balance().carved, i64::MAX - 1);
        let exact = capped.carve(Some(1)).unwrap();
        assert_eq!(capped.balance().carved, i64::MAX);
        assert!(matches!(
            capped.carve(Some(1)),
            Err(BudgetError::TaskExhausted)
        ));
        drop(exact);
        drop(all_but_one);
        assert_eq!((capped.balance().carved, capped.balance().live), (0, 0));

        // Without a cap a saturating `carved` would lose the hold: a later drop would take
        // from an allowance it never added. Overflow is refused there too.
        let ledger = BudgetLedger::new(path, 1_000_000);
        let uncapped = std::sync::Arc::new(TaskGuard::new(ledger, None, None));
        let held = uncapped.carve(Some(i64::MAX - 1)).unwrap();
        assert!(matches!(
            uncapped.carve(Some(2)),
            Err(BudgetError::TaskExhausted)
        ));
        drop(held);
        assert_eq!((uncapped.balance().carved, uncapped.balance().live), (0, 0));
    }

    /// chela#47.3: the warning names the estimate, actual, generations and whether the ledger
    /// changed, and never calls the settle "ignored" (the period ledger records it truthfully).
    #[test]
    fn stale_settle_warning_names_amounts_generation_and_changed() {
        let db = Db::new();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = seen.clone();
        let ledger = BudgetLedger::new(db.0.join("budget.db"), 1_000_000);
        let guard = TaskGuard::new(ledger, None, Some(10))
            .with_warning(move |code, line| sink.lock().unwrap().push((code, line.to_owned())));
        let guard = std::sync::Arc::new(guard);
        let old = guard.reserve(8).unwrap();
        let duplicate = Reservation {
            notice: old.notice.clone(),
            path: old.path.clone(),
            ..old
        };
        guard.reset();
        let fresh = guard.reserve(3).unwrap();
        assert!(guard.settle(old, Settlement::ActualMicros(6)).unwrap());
        assert!(!guard
            .settle(duplicate, Settlement::ActualMicros(6))
            .unwrap());
        guard.settle(fresh, Settlement::KnownUnbilled).unwrap();
        let lines = seen.lock().unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        for (code, line) in lines.iter() {
            assert_eq!(*code, "budget_stale_settle");
            for field in [
                "estimate=8",
                "actual=6",
                "generation=Some(0)",
                "current_generation=1",
            ] {
                assert!(line.contains(field), "{field} missing from {line:?}");
            }
            assert!(!line.contains("ignored"), "{line:?}");
        }
        assert!(lines[0].1.contains("changed=true"), "{:?}", lines[0].1);
        assert!(lines[1].1.contains("changed=false"), "{:?}", lines[1].1);
    }

    #[test]
    fn live_count_tracks_positive_carves_only() {
        let db = Db::new();
        let guard = guard10(&db);
        let child = guard.carve(Some(4)).unwrap();
        assert_eq!((guard.balance().carved, guard.balance().live), (4, 1));
        drop(child);
        assert_eq!((guard.balance().carved, guard.balance().live), (0, 0));
        // A zero-value carve (no cap) is inert and never counts as live.
        let ledger = BudgetLedger::new(db.0.join("budget.db"), 1_000_000);
        let uncapped = std::sync::Arc::new(TaskGuard::new(ledger, None, None));
        let zero = uncapped.carve(None).unwrap();
        assert_eq!(uncapped.balance().live, 0);
        assert_eq!(uncapped.reset().held_by_live_children, 0);
        drop(zero);
    }

    /// chela#353: a leaked reserve is reported by `reset` and stays held; a freed one is not.
    #[test]
    fn leaked_reserve_is_reported_and_stays_held() {
        let db = Db::new();
        let guard = guard10(&db);
        let freed = guard.carve(Some(2)).unwrap().charge();
        assert_eq!(guard.reset().leaked, 0);
        drop(freed);
        guard.carve(Some(4)).unwrap().charge().leak();
        let outcome = guard.reset();
        assert_eq!(
            (
                outcome.held_by_live_children,
                outcome.leaked,
                outcome.newly_leaked
            ),
            (0, 4, 4)
        );
        // The leak is lifetime and monotonic: still held, still counted, but reported once.
        let again = guard.reset();
        assert_eq!(
            (
                again.held_by_live_children,
                again.leaked,
                again.newly_leaked
            ),
            (0, 4, 0)
        );
        assert_eq!(guard.remaining(), Some(6));
        // A live child and a later leak are told apart; the live one is not counted as leaked.
        let live = guard.carve(Some(1)).unwrap().charge();
        guard.carve(Some(2)).unwrap().charge().leak();
        let mixed = guard.reset();
        assert_eq!(
            (
                mixed.held_by_live_children,
                mixed.leaked,
                mixed.newly_leaked
            ),
            (1, 6, 2)
        );
        drop(live);
    }

    /// A2-B1 (I2-budget across resets): a reset while a charged child runs keeps its charge
    /// reserved, so the new task's spend plus every live reserve stays within the cap; when the
    /// child is confirmed reaped its reserve is freed and the new task's own spend is untouched.
    /// Mutation: a reset that drops `running` instead of moving it to `live_reserved` reds this.
    #[test]
    fn a2_b1_reset_keeps_a_running_child_reserved_until_it_is_confirmed_reaped() {
        let db = Db::new();
        let guard = guard10(&db);
        let running = guard.carve(Some(4)).unwrap().charge();
        let parent = guard.reserve(3).unwrap();
        assert_eq!(guard.remaining(), Some(3));
        assert_eq!(guard.reset().held_by_live_children, 4);
        assert_eq!(guard.remaining(), Some(6));
        let fresh = guard.reserve(6).unwrap();
        assert!(matches!(guard.reserve(1), Err(BudgetError::TaskExhausted)));
        assert!(matches!(
            guard.carve(Some(1)),
            Err(BudgetError::TaskExhausted)
        ));
        let b = guard.balance();
        assert_eq!((b.spent, b.live_reserved, b.generation), (6, 4, 1));
        assert!(b.spent + b.carved + b.live_reserved <= 10);
        drop(running);
        let b = guard.balance();
        assert_eq!((b.spent, b.live_reserved, b.running), (6, 0, 0));
        assert_eq!(guard.remaining(), Some(4));
        guard.settle(parent, Settlement::Ambiguous).unwrap(); // pre-reset: stale, no effect
        guard.settle(fresh, Settlement::ActualMicros(5)).unwrap();
        assert_eq!(guard.balance().spent, 5);
    }

    /// A2-B2: with no live child a reset is immediate and full.
    #[test]
    fn a2_b2_reset_with_no_live_child_is_immediate_and_full() {
        let db = Db::new();
        let guard = guard10(&db);
        drop(guard.carve(Some(3)).unwrap().charge()); // the child already ended
        let parent = guard.reserve(5).unwrap();
        assert_eq!(guard.remaining(), Some(2));
        assert_eq!(guard.reset().held_by_live_children, 0);
        assert_eq!(guard.remaining(), Some(10));
        assert_eq!(guard.balance().generation, 1);
        guard.settle(parent, Settlement::KnownUnbilled).unwrap();
    }

    /// A2-B3: the new task's settles after a reset are never stale or lost, even while an old
    /// carve is outstanding and is charged or refunded later. Mutation: the old deferred reset
    /// (`spent = 0` and a new generation when the last carve ends) reds this.
    #[test]
    fn a2_b3_new_task_settles_after_a_reset_are_kept() {
        let db = Db::new();
        for charge in [true, false] {
            let (guard, seen) = with_warnings(&db);
            let old = guard.carve(Some(4)).unwrap();
            guard.reset();
            let fresh = guard.reserve(3).unwrap();
            let (running, refund_later) = if charge {
                (Some(old.charge()), None)
            } else {
                (None, Some(old))
            };
            guard.settle(fresh, Settlement::ActualMicros(2)).unwrap();
            let b = guard.balance();
            assert_eq!((b.spent, b.generation), (2, 1), "charge={charge}");
            assert!(seen.lock().unwrap().is_empty(), "charge={charge}");
            drop((running, refund_later));
            assert_eq!(guard.remaining(), Some(8), "charge={charge}");
        }
    }

    /// A2-B4: two threads ending the last children at once release each reserve exactly once
    /// (charged children across a reset, and carves refunded before they start).
    #[test]
    fn a2_b4_concurrent_ends_release_each_reserve_once() {
        let db = Db::new();
        for _ in 0..20 {
            let guard = guard10(&db);
            let a = guard.carve(Some(3)).unwrap().charge();
            let b = guard.carve(Some(2)).unwrap().charge();
            let c = guard.carve(Some(1)).unwrap();
            let d = guard.carve(Some(1)).unwrap();
            guard.reset();
            assert_eq!(guard.remaining(), Some(3));
            let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
            let ends = [(a, c), (b, d)].map(|(running, carve)| {
                let gate = gate.clone();
                std::thread::spawn(move || {
                    gate.wait();
                    drop(running);
                    drop(carve);
                })
            });
            for end in ends {
                end.join().unwrap();
            }
            let v = guard.balance();
            let all = (v.spent, v.carved, v.live, v.running, v.live_reserved);
            assert_eq!(all, (0, 0, 0, 0, 0));
            assert_eq!(guard.remaining(), Some(10));
        }
    }

    /// chela#145 items 1 and 5: a poisoned balance lock never panics the admit, charge or reset
    /// path; the inner value is recovered.
    #[test]
    fn poisoned_lock_is_recovered_on_admit_charge_and_reset() {
        let db = Db::new();
        let guard = guard10(&db);
        let poisoner = guard.clone();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = poisoner.balance.lock().unwrap();
            panic!("poison the balance lock");
        }));
        assert!(panicked.is_err() && guard.balance.is_poisoned());
        assert_eq!(guard.remaining(), Some(10));
        let running = guard.carve(Some(4)).unwrap().charge();
        assert_eq!(guard.reset().held_by_live_children, 4);
        let hold = guard.reserve(1).unwrap();
        guard.settle(hold, Settlement::KnownUnbilled).unwrap();
        drop(running);
        assert_eq!(guard.balance().live_reserved, 0);
    }

    /// chela#145 item 2: a clamp that really absorbs drift warns once (`budget_drift`); the
    /// balanced drop of a healthy carve stays silent. Forcing `carved` to zero while two
    /// carves are live makes both drops clamp: one warning, not two.
    #[test]
    fn carve_clamp_warns_once_on_drift() {
        let db = Db::new();
        let (guard, seen) = with_warnings(&db);
        let healthy = guard.carve(Some(3)).unwrap();
        drop(healthy);
        assert!(seen.lock().unwrap().is_empty(), "a balanced drop is silent");
        let (first, second) = (guard.carve(Some(3)).unwrap(), guard.carve(Some(3)).unwrap());
        guard.balance.lock().unwrap().carved = 0;
        drop(first);
        drop(second);
        assert_eq!(*seen.lock().unwrap(), ["budget_drift"]);
    }

    /// chela#145 item 2 (review L3): the `live == 0` underflow of a positive carve, and the
    /// clamp of a reserve release, are drift too; each reports once and an exact release is silent.
    #[test]
    fn live_underflow_and_reserve_clamp_report_drift() {
        let db = Db::new();
        let (guard, seen) = with_warnings(&db);
        let carve = guard.carve(Some(3)).unwrap();
        guard.balance.lock().unwrap().live = 0;
        drop(carve);
        assert_eq!(*seen.lock().unwrap(), ["budget_drift"]);
        let (guard, seen) = with_warnings(&db);
        let reserve = guard.carve(Some(3)).unwrap().charge();
        assert!(seen.lock().unwrap().is_empty());
        guard.balance.lock().unwrap().running = 0;
        drop(reserve);
        assert_eq!(*seen.lock().unwrap(), ["budget_drift"]);
    }
}
