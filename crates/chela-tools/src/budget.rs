//! chela#999 PR-2: the session budget of a `--proactive` run.
//!
//! One [`ProactiveBudget`] per root session, shared by `Arc` between the REPL (wakes,
//! the parent's own model spend) and the subagent runner (spawns, child cost). A wake or
//! a child start is charged BEFORE it starts, check and increment under one lock. Once a
//! limit is reached the budget is closed for good: every later charge is refused, running
//! children finish, and the close is reported once (the one refusal flagged `first`, or the
//! turn-end or restore check through `note_exhausted`) as one `budget_exhausted` event. Spent counters never decrease. With a USD or token cap
//! set, a cost that cannot be known closes the budget (fail closed).

use chela_context::store::{ProactiveLedger, StoreError, StoredProactive};
use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard};

/// Defaults when the operator sets nothing. No USD cap and no token cap by default.
pub const DEFAULT_MAX_WAKES: u32 = 50;
pub const DEFAULT_MAX_SPAWNS: u32 = 20;
pub const DEFAULT_MAX_FORKS: u32 = 20;

/// What one charge pays for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Wake,
    Spawn,
    Fork,
}

/// Operator limits. A count of `0` means none of that kind, never unlimited.
#[derive(Clone, Debug, PartialEq)]
pub struct Limits {
    pub max_wakes: u32,
    pub max_spawns: u32,
    pub max_forks: u32,
    pub max_usd: Option<f64>,
    pub max_tokens: Option<u64>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_wakes: DEFAULT_MAX_WAKES,
            max_spawns: DEFAULT_MAX_SPAWNS,
            max_forks: DEFAULT_MAX_FORKS,
            max_usd: None,
            max_tokens: None,
        }
    }
}

impl From<&Limits> for chela_transport::BudgetLimits {
    fn from(l: &Limits) -> Self {
        Self {
            max_wakes: l.max_wakes,
            max_spawns: l.max_spawns,
            max_forks: l.max_forks,
            max_usd: l.max_usd,
            max_tokens: l.max_tokens,
        }
    }
}

/// What the session has used so far.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Spent {
    pub wakes: u32,
    pub spawns: u32,
    pub forks: u32,
    pub usd: f64,
    pub tokens: u64,
    /// Any cost, in dollars or tokens, that could not be measured. Status only.
    pub cost_unknown: bool,
    /// A dollar figure that could not be measured: closes a `max_usd` cap.
    pub usd_unknown: bool,
    /// A token count that could not be measured: closes a `max_tokens` cap.
    pub tokens_unknown: bool,
}

/// A refused charge. `first` is true for exactly one refusal per budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub reason: String,
    pub first: bool,
}

/// chela#999 PR-3: what `attach_ledger` found and did, for the caller to log.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Restore {
    /// A stored row was found and its spent counters now count.
    pub resumed: bool,
    /// `(limit name, stored value)` where the stored limit was narrower than requested and won.
    pub clamped: Vec<(&'static str, String)>,
    /// `(stored, requested)` when `raise` widened at least one limit.
    pub raised: Option<(Limits, Limits)>,
    /// A raise stored the new limits but left a non-limit close in place, with this reason.
    pub kept_closed: Option<String>,
    /// Why the budget was closed instead of restored (unreadable row, late attach, failed write).
    pub problem: Option<String>,
}

#[derive(Default)]
struct State {
    limits: Limits,
    spent: Spent,
    closed: Option<String>,
    notified: bool,
    ledger: Option<ProactiveLedger>,
    /// The failed ledger write that started the current unsaved condition, for status.
    unsaved: Option<String>,
    /// Unsaved conditions not yet reported at a turn end, oldest first.
    unreported: Vec<UnsavedNote>,
    /// chela#1338: the row on disk may be behind memory; the next retry writes it again.
    pending: bool,
    /// Another process took the session: nothing is written after that.
    lost: bool,
    /// What first made the USD and the token figure unknown (memory only), for the close reason.
    unknown_cause: [Option<&'static str>; 2],
}

/// One unsaved condition, reported once at a turn end (chela#1338).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsavedNote {
    /// The failed write that started it, or the lost session owner that ended its retries.
    pub reason: String,
    /// The row may still be behind memory; false once a later full write caught it up.
    pub pending: bool,
}

/// A failed ledger write, and whether it was a lost session owner (never retried).
struct WriteFailed {
    reason: String,
    lost: bool,
}

impl From<StoreError> for WriteFailed {
    fn from(e: StoreError) -> Self {
        Self {
            lost: matches!(e, StoreError::OwnershipLost),
            reason: format!("proactive state write failed: {e}"),
        }
    }
}

impl State {
    fn stored(&self) -> StoredProactive {
        stored(&self.limits, &self.spent, self.closed.clone())
    }

    /// Write-through: the next state must be on disk before it is accepted. No ledger: memory
    /// only. Every caller writes at least the state in memory, so a success catches the row up
    /// (chela#1386 F3). After a lost owner nothing is written.
    fn persist(&mut self, spent: &Spent, closed: &Option<String>) -> Result<(), WriteFailed> {
        let Some(ledger) = &self.ledger else {
            return Ok(());
        };
        if self.lost {
            return Err(StoreError::OwnershipLost.into());
        }
        ledger.save(&stored(&self.limits, spent, closed.clone()))?;
        self.pending = false;
        for note in &mut self.unreported {
            note.pending = false;
        }
        Ok(())
    }

    /// A failed write starts a new unsaved condition unless one is open; a lost owner is a
    /// condition of its own even then (chela#1386 F2), and is the last one recorded.
    fn record_unsaved(&mut self, failed: &WriteFailed) {
        if self.lost {
            return;
        }
        if !self.pending || failed.lost {
            self.unsaved = Some(failed.reason.clone());
            self.unreported.push(UnsavedNote {
                reason: failed.reason.clone(),
                pending: true,
            });
            self.pending = true;
        }
        self.lost = failed.lost;
    }

    /// Write the whole state; success catches up a row left behind by a failed write.
    fn sync(&mut self) {
        let (spent, closed) = (self.spent.clone(), self.closed.clone());
        if let Err(failed) = self.persist(&spent, &closed) {
            self.record_unsaved(&failed);
        }
    }

    /// chela#1338: write again what a failed write left only in memory (the save is
    /// monotone, so a repeat is harmless). A lost session owner is never retried.
    fn retry_unsaved(&mut self) {
        if self.pending && !self.lost {
            self.sync();
        }
    }

    /// Close in memory and, best effort, on disk; a failed write cannot reopen anything, but
    /// it is recorded so the operator is told the disk row may still be open.
    fn close_with(&mut self, reason: String) {
        if self.closed.is_none() {
            self.closed = Some(reason);
        }
        self.sync();
    }
}

fn stored(limits: &Limits, spent: &Spent, closed: Option<String>) -> StoredProactive {
    StoredProactive {
        wakes: spent.wakes,
        spawns: spent.spawns,
        forks: spent.forks,
        usd: spent.usd,
        tokens: spent.tokens,
        cost_unknown: spent.cost_unknown,
        usd_unknown: spent.usd_unknown,
        tokens_unknown: spent.tokens_unknown,
        closed,
        max_wakes: limits.max_wakes,
        max_spawns: limits.max_spawns,
        max_forks: limits.max_forks,
        max_usd: limits.max_usd,
        max_tokens: limits.max_tokens,
    }
}

fn limits_of(row: &StoredProactive) -> Limits {
    Limits {
        max_wakes: row.max_wakes,
        max_spawns: row.max_spawns,
        max_forks: row.max_forks,
        max_usd: row.max_usd,
        max_tokens: row.max_tokens,
    }
}

fn spent_of(row: &StoredProactive) -> Spent {
    Spent {
        wakes: row.wakes,
        spawns: row.spawns,
        forks: row.forks,
        usd: row.usd,
        tokens: row.tokens,
        cost_unknown: row.cost_unknown,
        usd_unknown: row.usd_unknown,
        tokens_unknown: row.tokens_unknown,
    }
}

/// The narrower of two optional caps; a cap beats no cap.
fn narrower<T: PartialOrd + Copy>(stored: Option<T>, requested: Option<T>) -> Option<T> {
    match (stored, requested) {
        (Some(a), Some(b)) => Some(if a < b { a } else { b }),
        (a, b) => a.or(b),
    }
}

/// True when `requested` is wider than `stored` (a bigger count, a higher cap, or a cap removed).
fn wider<T: PartialOrd + Copy>(stored: Option<T>, requested: Option<T>) -> bool {
    match (stored, requested) {
        (Some(_), None) => true,
        (Some(a), Some(b)) => b > a,
        (None, _) => false,
    }
}

/// chela#1074 (D2): what readers see, published by every lock holder on release. Readers never
/// take the state lock, so a ledger write held up by another connection does not stall them.
#[derive(Clone, Default)]
struct View {
    limits: Limits,
    spent: Spent,
    closed: Option<String>,
    cap: Option<String>,
    unsaved: Option<String>,
}

pub struct ProactiveBudget {
    state: Mutex<State>,
    view: RwLock<View>,
}

/// The state lock; dropping it publishes the state as it is (also during an unwind).
struct Guard<'a> {
    g: MutexGuard<'a, State>,
    view: &'a RwLock<View>,
}

impl Deref for Guard<'_> {
    type Target = State;
    fn deref(&self) -> &State {
        &self.g
    }
}

impl DerefMut for Guard<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.g
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let s = &*self.g;
        let v = View {
            limits: s.limits.clone(),
            spent: s.spent.clone(),
            closed: s.closed.clone(),
            cap: ProactiveBudget::cap_reason(s),
            unsaved: s.unsaved.clone().filter(|_| s.pending),
        };
        *self.view.write().unwrap_or_else(PoisonError::into_inner) = v;
    }
}

impl ProactiveBudget {
    /// A budget with no ledger: memory only (a session without a store).
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        let b = Self {
            state: Mutex::new(State {
                limits,
                ..State::default()
            }),
            view: RwLock::default(),
        };
        drop(b.lock());
        b
    }

    /// The limits now in force (a restored session may have narrower ones than requested).
    #[must_use]
    pub fn limits(&self) -> Limits {
        self.view().limits.clone()
    }

    /// A lock a panicked holder leaves usable (the steering.rs pattern).
    fn lock(&self) -> Guard<'_> {
        Guard {
            g: self.state.lock().unwrap_or_else(PoisonError::into_inner),
            view: &self.view,
        }
    }

    fn view(&self) -> RwLockReadGuard<'_, View> {
        self.view.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Rule 2: a USD or token cap reached, or a cost unknown while one is set.
    fn cap_reason(state: &State) -> Option<String> {
        let (limits, spent) = (&state.limits, &state.spent);
        let cause = |i: usize| state.unknown_cause[i].unwrap_or("a cost report before this resume");
        if let Some(max) = limits.max_usd {
            if spent.usd_unknown {
                return Some(format!(
                    "cost unknown ({}) with a max_usd cap set",
                    cause(0)
                ));
            }
            if spent.usd >= max {
                return Some(format!("max_usd {max} reached"));
            }
        }
        if let Some(max) = limits.max_tokens {
            if spent.tokens_unknown {
                return Some(format!(
                    "cost unknown ({}) with a max_tokens cap set",
                    cause(1)
                ));
            }
            if spent.tokens >= max {
                return Some(format!("max_tokens {max} reached"));
            }
        }
        None
    }

    /// Whether `reason` is a limit this spend actually reached.
    ///
    /// The text must be exactly what [`Self::cap_reason`] or the count refusal writes:
    /// `max_wakes` / `max_spawns` / `max_forks` / `max_usd` / `max_tokens`, one space, the
    /// number in that formatter's spelling, then ` reached`. The matching counter must be
    /// at least that number, so a later cap or a clamped limit does not hide a real close,
    /// and a string that only looks like one (a write error, a trailing space, a count this
    /// spend never hit) stays closed.
    fn is_held_limit_close(spent: &Spent, reason: &str) -> bool {
        let Some(body) = reason.strip_suffix(" reached") else {
            return false;
        };
        let Some((name, number)) = body.split_once(' ') else {
            return false;
        };
        if number.is_empty() || number.contains(' ') {
            return false;
        }
        let same = |text: &str, shown: &str| text == shown;
        match name {
            "max_wakes" => number
                .parse::<u32>()
                .ok()
                .filter(|n| same(number, &format!("{n}")))
                .is_some_and(|n| spent.wakes >= n),
            "max_spawns" => number
                .parse::<u32>()
                .ok()
                .filter(|n| same(number, &format!("{n}")))
                .is_some_and(|n| spent.spawns >= n),
            "max_forks" => number
                .parse::<u32>()
                .ok()
                .filter(|n| same(number, &format!("{n}")))
                .is_some_and(|n| spent.forks >= n),
            "max_tokens" => number
                .parse::<u64>()
                .ok()
                .filter(|n| same(number, &format!("{n}")))
                .is_some_and(|n| spent.tokens >= n),
            "max_usd" => number
                .parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && same(number, &format!("{n}")))
                .is_some_and(|n| spent.usd >= n),
            _ => false,
        }
    }

    fn refuse(state: &mut State, reason: String) -> Refusal {
        let first = !state.notified;
        state.notified = true;
        Refusal { reason, first }
    }

    /// Bind the budget to the session's ledger and restore what it holds (PROACTIVE-DURABLE).
    /// Never fails: anything it cannot trust closes the budget and is named in `problem`.
    /// Only a budget that has charged nothing and has no ledger can take one.
    pub fn attach_ledger(&self, ledger: ProactiveLedger, raise: bool) -> Restore {
        let mut state = self.lock();
        let s = &state.spent;
        let pristine = s.wakes == 0
            && s.spawns == 0
            && s.forks == 0
            && s.tokens == 0
            && s.usd == 0.0
            && !s.cost_unknown
            && !s.usd_unknown
            && !s.tokens_unknown
            && state.closed.is_none();
        if state.ledger.is_some() || !pristine {
            let problem = "proactive ledger attached late (internal ordering error: restart the session and report it)".to_string();
            state.close_with(problem.clone());
            return Restore {
                problem: Some(problem),
                ..Restore::default()
            };
        }
        let requested = state.limits.clone();
        let row = match ledger.load() {
            Ok(row) => row,
            Err(e) => {
                let problem = format!("stored proactive state unreadable: {e}");
                state.close_with("stored proactive state unreadable".to_string());
                return Restore {
                    problem: Some(problem),
                    ..Restore::default()
                };
            }
        };
        let mut restore = Restore::default();
        let write = match row {
            None => {
                state.ledger = Some(ledger);
                let spent = state.spent.clone();
                state.persist(&spent, &None)
            }
            Some(row) => {
                restore.resumed = true;
                let held = limits_of(&row);
                // A stored USD or token cap whose flag is not given again is kept, not removed.
                let raised_to = Limits {
                    max_usd: requested.max_usd.or(held.max_usd),
                    max_tokens: requested.max_tokens.or(held.max_tokens),
                    ..requested.clone()
                };
                let any_wider = raised_to.max_wakes > held.max_wakes
                    || raised_to.max_spawns > held.max_spawns
                    || raised_to.max_forks > held.max_forks
                    || wider(held.max_usd, raised_to.max_usd)
                    || wider(held.max_tokens, raised_to.max_tokens);
                state.spent = spent_of(&row);
                state.closed = row.closed.clone();
                if raise && any_wider {
                    // chela#1338: a raise lifts a reached limit only. A close for an
                    // unreadable row, a late attach or a failed write stays, with its reason.
                    let kept = row
                        .closed
                        .clone()
                        .filter(|reason| !Self::is_held_limit_close(&state.spent, reason));
                    state.limits = raised_to.clone();
                    state.closed = match kept {
                        Some(reason) => {
                            restore.kept_closed = Some(reason.clone());
                            Some(reason)
                        }
                        None => Self::cap_reason(&state),
                    };
                    let stored = state.stored();
                    let result = ledger.reopen(&stored).map_err(WriteFailed::from);
                    if result.is_ok() {
                        restore.raised = Some((held, raised_to));
                    }
                    state.ledger = Some(ledger);
                    result
                } else {
                    let l = Limits {
                        max_wakes: held.max_wakes.min(requested.max_wakes),
                        max_spawns: held.max_spawns.min(requested.max_spawns),
                        max_forks: held.max_forks.min(requested.max_forks),
                        max_usd: narrower(held.max_usd, requested.max_usd),
                        max_tokens: narrower(held.max_tokens, requested.max_tokens),
                    };
                    for (name, kept, asked) in [
                        ("max_wakes", held.max_wakes, requested.max_wakes),
                        ("max_spawns", held.max_spawns, requested.max_spawns),
                        ("max_forks", held.max_forks, requested.max_forks),
                    ] {
                        if kept < asked {
                            restore.clamped.push((name, kept.to_string()));
                        }
                    }
                    if let Some(cap) = held.max_usd.filter(|c| wider(Some(*c), requested.max_usd)) {
                        restore.clamped.push(("max_usd", cap.to_string()));
                    }
                    if let Some(cap) = held
                        .max_tokens
                        .filter(|c| wider(Some(*c), requested.max_tokens))
                    {
                        restore.clamped.push(("max_tokens", cap.to_string()));
                    }
                    state.limits = l;
                    state.ledger = Some(ledger);
                    let (spent, closed) = (state.spent.clone(), state.closed.clone());
                    state.persist(&spent, &closed)
                }
            }
        };
        if let Err(failed) = write {
            state.record_unsaved(&failed);
            state.close_with(failed.reason.clone());
            restore.problem = Some(failed.reason);
        }
        restore
    }

    /// Close the budget for `reason` (no-op if already closed). It does not touch the `first`
    /// latch: the next refused charge still carries the one exhausted notification.
    pub fn close(&self, reason: &str) {
        self.lock().close_with(reason.to_string());
    }

    fn refusal_reason(state: &State, kind: Kind) -> Option<String> {
        state
            .closed
            .clone()
            .or_else(|| Self::cap_reason(state))
            .or_else(|| {
                let (used, max, name) = match kind {
                    Kind::Wake => (state.spent.wakes, state.limits.max_wakes, "max_wakes"),
                    Kind::Spawn => (state.spent.spawns, state.limits.max_spawns, "max_spawns"),
                    Kind::Fork => (state.spent.forks, state.limits.max_forks, "max_forks"),
                };
                (used >= max).then(|| format!("{name} {max} reached"))
            })
    }

    #[must_use]
    pub fn would_refuse(&self, kind: Kind) -> Option<String> {
        Self::refusal_reason(&self.lock(), kind)
    }

    pub(crate) fn confirm_refusal(&self, kind: Kind) -> Option<Refusal> {
        let mut state = self.lock();
        let reason = Self::refusal_reason(&state, kind)?;
        if state.closed.is_none() {
            state.close_with(reason.clone());
        }
        Some(Self::refuse(&mut state, reason))
    }

    /// Charge under one lock, persisting before admission. A refused charge must stop the start.
    #[must_use = "a refused charge must stop the start"]
    pub fn charge(&self, kind: Kind) -> Result<Spent, Refusal> {
        let mut state = self.lock();
        state.retry_unsaved();
        if let Some(reason) = Self::refusal_reason(&state, kind) {
            if state.closed.is_none() {
                state.close_with(reason.clone());
            }
            return Err(Self::refuse(&mut state, reason));
        }
        let mut next = state.spent.clone();
        match kind {
            Kind::Wake => next.wakes += 1,
            Kind::Spawn => next.spawns += 1,
            Kind::Fork => next.forks += 1,
        }
        if let Err(failed) = state.persist(&next, &None) {
            state.record_unsaved(&failed);
            state.closed = Some(failed.reason.clone());
            return Err(Self::refuse(&mut state, failed.reason));
        }
        state.spent = next;
        Ok(state.spent.clone())
    }

    /// Add one measured cost. `None`, or a negative or non-finite USD figure, marks the
    /// cost unknown. Never subtracts. A cost already incurred is kept in memory even when it
    /// cannot be written; the budget then closes.
    pub fn add_cost(&self, usd: Option<f64>, tokens: Option<u64>) {
        self.add_cost_from(usd, tokens, "a cost report");
    }

    /// `add_cost`, naming what reported it: the first unknown figure's `cause` is in the close reason.
    pub fn add_cost_from(&self, usd: Option<f64>, tokens: Option<u64>, cause: &'static str) {
        let mut state = self.lock();
        match usd.filter(|v| v.is_finite() && *v >= 0.0) {
            Some(v) => state.spent.usd += v,
            None => {
                state.spent.usd_unknown = true;
                state.spent.cost_unknown = true;
                state.unknown_cause[0].get_or_insert(cause);
            }
        }
        match tokens {
            Some(t) => state.spent.tokens = state.spent.tokens.saturating_add(t),
            None => {
                state.spent.tokens_unknown = true;
                state.spent.cost_unknown = true;
                state.unknown_cause[1].get_or_insert(cause);
            }
        }
        let (spent, closed) = (state.spent.clone(), state.closed.clone());
        if let Err(failed) = state.persist(&spent, &closed) {
            state.record_unsaved(&failed);
            if state.closed.is_none() {
                state.closed = Some(failed.reason);
            }
        }
    }

    /// A USD or token cap passed, or unknown for a capped kind. Count limits are not read,
    /// so a start already charged is not stopped because a later call used the count up.
    #[must_use]
    pub fn cost_closed(&self) -> Option<String> {
        Self::cap_reason(&self.lock())
    }

    /// The close reason, if the budget is closed or a cap was passed by `add_cost`.
    #[must_use]
    pub fn exhausted(&self) -> Option<String> {
        let mut state = self.lock();
        state.retry_unsaved();
        if state.closed.is_none() {
            if let Some(reason) = Self::cap_reason(&state) {
                state.close_with(reason);
            }
        }
        state.closed.clone()
    }

    /// The close reason once, the first time the budget is found exhausted and nobody was
    /// told yet. The turn-end path asks this instead of keeping a flag of its own.
    #[must_use]
    pub fn note_exhausted(&self) -> Option<String> {
        let mut state = self.lock();
        if state.closed.is_none() {
            if let Some(reason) = Self::cap_reason(&state) {
                state.close_with(reason);
            }
        }
        if state.notified {
            return None;
        }
        state.notified = state.closed.is_some();
        state.closed.clone()
    }

    #[must_use]
    pub fn spent(&self) -> Spent {
        self.view().spent.clone()
    }

    /// The one-line state, for the start-up line and `/proactive status`. One snapshot read:
    /// it never waits for a ledger write and never closes anything.
    #[must_use]
    pub fn status(&self) -> String {
        let v = self.view().clone();
        let (s, l, reason) = (&v.spent, &v.limits, v.closed.clone().or(v.cap.clone()));
        let usd = l.max_usd.map_or_else(
            || format!("usd {:.2}", s.usd),
            |m| format!("usd {:.2}/{m:.2}", s.usd),
        );
        let tokens = l.max_tokens.map_or_else(
            || "tokens no cap".to_string(),
            |m| {
                format!(
                    "tokens {}/{m} (input+output, cached input not counted)",
                    s.tokens
                )
            },
        );
        let head = reason.map_or_else(
            || "budget:".to_string(),
            |r| format!("budget exhausted ({r}) ·"),
        );
        let partial = if s.cost_unknown {
            " · some cost unknown, spend is understated"
        } else {
            ""
        };
        let unsaved = v
            .unsaved
            .as_ref()
            .map_or_else(String::new, |r| format!(" · spend not saved ({r})"));
        format!(
            "{head} wakes {}/{} · spawns {}/{} · forks {}/{} · {usd} · {tokens}{partial}{unsaved}",
            s.wakes, l.max_wakes, s.spawns, l.max_spawns, s.forks, l.max_forks
        )
    }

    /// chela#1338: write again a state a failed write left only in memory. A no-op when
    /// nothing is pending or the session owner was lost; the turn-end path calls it.
    pub fn retry_unsaved(&self) {
        self.lock().retry_unsaved();
    }

    /// Each unsaved condition once, oldest first, and whether the row is still behind for it;
    /// the turn-end path reports them.
    #[must_use]
    pub fn note_unsaved(&self) -> Vec<UnsavedNote> {
        std::mem::take(&mut self.lock().unreported)
    }

    /// The tool error the model sees on a refused start.
    #[must_use]
    pub fn limit_error(reason: &str) -> String {
        // Raising limits is the remedy only for a reached limit, not for a write failure or an unknown cost.
        let hint = if reason.starts_with("max_") {
            ": they can resume with --proactive-raise-limits and higher --proactive-max-* limits"
        } else if reason.starts_with("cost unknown") {
            ": they must start a new session (raising the limits does not reopen an unknown-cost close)"
        } else if reason.starts_with("proactive state write failed")
            || reason.starts_with("stored proactive state unreadable")
        {
            ": they must fix the session database and start a new session"
        } else {
            "."
        };
        format!("proactive_budget_exhausted: {reason}; no new agent can start in this session. Tell the operator{hint}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn limits(wakes: u32, spawns: u32, forks: u32) -> Limits {
        Limits {
            max_wakes: wakes,
            max_spawns: spawns,
            max_forks: forks,
            ..Limits::default()
        }
    }

    /// chela#1074: `budget_raised` carries the limits as wire fields, not Debug text.
    #[test]
    fn limits_convert_to_wire_fields() {
        use chela_transport::BudgetLimits;
        let l = Limits {
            max_usd: Some(0.5),
            ..limits(1, 2, 3)
        };
        assert_eq!(
            BudgetLimits::from(&l),
            BudgetLimits {
                max_wakes: 1,
                max_spawns: 2,
                max_forks: 3,
                max_usd: Some(0.5),
                max_tokens: None,
            }
        );
    }

    #[test]
    fn defaults_are_50_20_20_with_no_money_cap() {
        let d = Limits::default();
        assert_eq!((d.max_wakes, d.max_spawns, d.max_forks), (50, 20, 20));
        assert_eq!((d.max_usd, d.max_tokens), (None, None));
    }

    /// T27 (B27): the fork limit refuses the second fork; after any close every kind is refused.
    #[test]
    fn t27_fork_limit_then_sticky_close() {
        let b = ProactiveBudget::new(limits(5, 5, 1));
        assert!(b.charge(Kind::Fork).is_ok());
        let refused = b.charge(Kind::Fork).expect_err("second fork");
        assert_eq!(refused.reason, "max_forks 1 reached");
        for kind in [Kind::Wake, Kind::Spawn, Kind::Fork] {
            let again = b.charge(kind).expect_err("closed");
            assert_eq!(again.reason, "max_forks 1 reached");
            assert!(!again.first);
        }
    }

    /// `0` means none of that kind and is never read as unlimited.
    #[test]
    fn zero_limit_refuses_the_first_charge_of_that_kind() {
        let b = ProactiveBudget::new(limits(0, 3, 3));
        assert_eq!(
            b.charge(Kind::Wake).expect_err("none").reason,
            "max_wakes 0 reached"
        );
        let b = ProactiveBudget::new(limits(3, 0, 3));
        assert!(b.charge(Kind::Wake).is_ok());
        assert_eq!(
            b.charge(Kind::Spawn).expect_err("none").reason,
            "max_spawns 0 reached"
        );
    }

    /// T-ONE (B-ONE): many refusals from many threads and kinds, exactly one `first`.
    #[test]
    fn t_one_exactly_one_first_refusal() {
        let b = Arc::new(ProactiveBudget::new(limits(1, 1, 1)));
        let _ = b.charge(Kind::Spawn);
        let firsts: usize = std::thread::scope(|s| {
            let hs: Vec<_> = (0..8)
                .map(|i| {
                    let b = Arc::clone(&b);
                    s.spawn(move || {
                        let kind = [Kind::Wake, Kind::Spawn, Kind::Fork][i % 3];
                        (0..20)
                            .filter(|_| b.charge(kind).is_err_and(|r| r.first))
                            .count()
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().expect("join")).sum()
        });
        assert_eq!(firsts, 1);
        assert_eq!(b.note_exhausted(), None, "already told by the refusal");
    }

    /// T-MONO (unit part): spent never decreases, whatever is added.
    #[test]
    fn t_mono_spent_never_decreases() {
        let b = ProactiveBudget::new(limits(5, 5, 5));
        let _ = b.charge(Kind::Spawn);
        b.add_cost(Some(0.25), Some(100));
        let before = b.spent();
        b.add_cost(Some(-1.0), Some(0));
        b.add_cost(Some(f64::NAN), None);
        b.add_cost(Some(f64::INFINITY), Some(1));
        let after = b.spent();
        assert!(after.usd >= before.usd && after.tokens >= before.tokens);
        assert!(after.spawns >= before.spawns && after.cost_unknown && after.usd_unknown);
    }

    /// T-RACE (B-RACE): 16 threads, 5 left, exactly 5 succeed.
    #[test]
    fn t_race_exactly_k_succeed() {
        let b = Arc::new(ProactiveBudget::new(limits(0, 5, 0)));
        let ok: usize = std::thread::scope(|s| {
            let hs: Vec<_> = (0..16)
                .map(|_| {
                    let b = Arc::clone(&b);
                    s.spawn(move || usize::from(b.charge(Kind::Spawn).is_ok()))
                })
                .collect();
            hs.into_iter().map(|h| h.join().expect("join")).sum()
        });
        assert_eq!(ok, 5);
        assert_eq!(b.spent().spawns, 5);
    }

    /// T7 (unit part): unknown cost with a cap closes; without a cap nothing closes.
    #[test]
    fn t7_unknown_cost_closes_only_with_a_cap() {
        let capped = ProactiveBudget::new(Limits {
            max_usd: Some(1.0),
            ..Limits::default()
        });
        assert!(capped.charge(Kind::Spawn).is_ok());
        capped.add_cost_from(None, None, "a test call");
        capped.add_cost_from(None, None, "a later call");
        assert_eq!(
            capped.exhausted().as_deref(),
            Some("cost unknown (a test call) with a max_usd cap set")
        );
        let refused = capped.charge(Kind::Spawn).expect_err("closed");
        assert!(refused.reason.contains("cost unknown") && refused.first);

        let tokens = ProactiveBudget::new(Limits {
            max_tokens: Some(10),
            ..Limits::default()
        });
        tokens.add_cost(None, Some(3));
        assert!(tokens.exhausted().is_none(), "tokens known, USD unpriced");
        tokens.add_cost_from(Some(0.1), None, "a token-less call");
        assert_eq!(
            tokens.charge(Kind::Wake).expect_err("unknown").reason,
            "cost unknown (a token-less call) with a max_tokens cap set"
        );
        let usd = ProactiveBudget::new(Limits {
            max_usd: Some(5.0),
            ..Limits::default()
        });
        usd.add_cost(Some(0.1), None);
        assert!(usd.exhausted().is_none(), "USD known, tokens missing");

        let free = ProactiveBudget::new(Limits::default());
        free.add_cost(None, None);
        assert!(free.charge(Kind::Spawn).is_ok() && free.exhausted().is_none());
    }

    /// T6 (unit part): a USD cap passed by `add_cost` reads as exhausted before the next charge.
    #[test]
    fn t6_usd_cap_passed_by_add_cost_is_exhausted_at_once() {
        let b = ProactiveBudget::new(Limits {
            max_usd: Some(0.10),
            ..Limits::default()
        });
        assert!(b.exhausted().is_none());
        b.add_cost(Some(0.25), Some(10));
        assert_eq!(b.exhausted().as_deref(), Some("max_usd 0.1 reached"));
        assert_eq!(b.note_exhausted().as_deref(), Some("max_usd 0.1 reached"));
        assert_eq!(b.note_exhausted(), None, "once");
        assert!(!b.charge(Kind::Wake).expect_err("closed").first);
    }

    /// `cost_closed` reads the cost caps only: a used-up count is not a cost close.
    #[test]
    fn cost_closed_ignores_the_counts() {
        let b = ProactiveBudget::new(Limits {
            max_spawns: 1,
            max_tokens: Some(50),
            ..Limits::default()
        });
        assert!(b.charge(Kind::Spawn).is_ok() && b.charge(Kind::Spawn).is_err());
        assert!(b.exhausted().is_some() && b.cost_closed().is_none());
        b.add_cost(Some(0.0), Some(50));
        assert_eq!(b.cost_closed().as_deref(), Some("max_tokens 50 reached"));
        assert!(b.status().contains("forks 0/20"));
        b.add_cost(None, Some(0));
        assert!(b.status().ends_with("spend is understated"));
    }

    /// chela#1059 (AC-1059-1): the token count states what it counts.
    #[test]
    fn status_labels_the_token_count() {
        let b = ProactiveBudget::new(Limits {
            max_wakes: 2,
            max_tokens: Some(100),
            ..Limits::default()
        });
        assert_eq!(
            b.status(),
            "budget: wakes 0/2 · spawns 0/20 · forks 0/20 · usd 0.00 · tokens 0/100 (input+output, cached input not counted)"
        );
    }

    #[test]
    fn status_and_error_texts() {
        let b = ProactiveBudget::new(Limits {
            max_wakes: 2,
            max_usd: Some(0.5),
            ..Limits::default()
        });
        assert_eq!(
            b.status(),
            "budget: wakes 0/2 · spawns 0/20 · forks 0/20 · usd 0.00/0.50 · tokens no cap"
        );
        let _ = b.charge(Kind::Wake);
        let _ = b.charge(Kind::Wake);
        let _ = b.charge(Kind::Wake);
        assert!(b
            .status()
            .starts_with("budget exhausted (max_wakes 2 reached) · wakes 2/2"));
        assert_eq!(
            ProactiveBudget::limit_error("max_spawns 20 reached"),
            "proactive_budget_exhausted: max_spawns 20 reached; no new agent can start in this session. Tell the operator: they can resume with --proactive-raise-limits and higher --proactive-max-* limits"
        );
        // Only a reached limit names the raise; raising limits is not the remedy for other closes.
        // chela#1059 item 7: an unknown cost and a write failure each name an action the
        // operator can take.
        assert_eq!(
            ProactiveBudget::limit_error("proactive state write failed: disk I/O error"),
            "proactive_budget_exhausted: proactive state write failed: disk I/O error; no new agent can start in this session. Tell the operator: they must fix the session database and start a new session"
        );
        assert_eq!(
            ProactiveBudget::limit_error("cost unknown (a child call had no price) with a max_usd cap set"),
            "proactive_budget_exhausted: cost unknown (a child call had no price) with a max_usd cap set; no new agent can start in this session. Tell the operator: they must start a new session (raising the limits does not reopen an unknown-cost close)"
        );
    }

    /// chela#1059 item 7: the refusal text names the action an operator can take, not
    /// only "Tell the operator". Pinned exactly: the model reads this string.
    #[test]
    fn refusal_for_unknown_cost_names_an_action() {
        assert_eq!(
            ProactiveBudget::limit_error("cost unknown (a child was stopped before it exited) with a max_usd cap set"),
            "proactive_budget_exhausted: cost unknown (a child was stopped before it exited) with a max_usd cap set; no new agent can start in this session. Tell the operator: they must start a new session (raising the limits does not reopen an unknown-cost close)"
        );
        assert_eq!(
            ProactiveBudget::limit_error("stored proactive state unreadable"),
            "proactive_budget_exhausted: stored proactive state unreadable; no new agent can start in this session. Tell the operator: they must fix the session database and start a new session"
        );
    }

    // chela#999 PR-3: the budget with a ledger on a real session store.
    use chela_context::store::SessionStore;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn store_in_new_dir(name: &str) -> (PathBuf, SessionStore) {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "chela-budget-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("sessions.db");
        let store = SessionStore::open_or_create(&path, "m", "/tmp/chela-budget").expect("store");
        (path, store)
    }

    fn attached(name: &str, l: Limits) -> (PathBuf, SessionStore, ProactiveBudget) {
        let (path, store) = store_in_new_dir(name);
        let b = ProactiveBudget::new(l);
        let restore = b.attach_ledger(store.proactive_ledger().expect("ledger"), false);
        assert_eq!(restore, Restore::default(), "first attach, no row");
        (path, store, b)
    }

    fn stored(store: &SessionStore) -> chela_context::store::StoredProactive {
        store
            .proactive_ledger()
            .expect("ledger")
            .load()
            .expect("load")
            .expect("row")
    }

    /// T-WRITE-FIRST (B7): when `charge` returns Ok, a second connection already reads it.
    #[test]
    fn t_write_first_charge_is_on_disk_before_ok() {
        let (_p, store, b) = attached("write-first", limits(5, 5, 5));
        assert_eq!(stored(&store).wakes, 0, "first row written at attach");
        b.charge(Kind::Wake).expect("wake");
        b.charge(Kind::Spawn).expect("spawn");
        let row = stored(&store);
        assert_eq!((row.wakes, row.spawns, row.forks), (1, 1, 0));
        b.add_cost(Some(0.25), Some(7));
        let row = stored(&store);
        assert_eq!((row.usd, row.tokens), (0.25, 7));
    }

    /// T-RES-EXH (B1): an exhausted budget is exhausted again after a restart.
    #[test]
    fn t_res_exh_closed_budget_stays_closed_on_resume() {
        let (_p, store, b) = attached("res-exh", limits(1, 5, 5));
        b.charge(Kind::Wake).expect("wake");
        let refused = b.charge(Kind::Wake).expect_err("second wake");
        assert_eq!(refused.reason, "max_wakes 1 reached");
        let again = ProactiveBudget::new(limits(1, 5, 5));
        let restore = again.attach_ledger(store.proactive_ledger().expect("ledger"), false);
        assert!(restore.resumed && restore.problem.is_none(), "{restore:?}");
        assert_eq!(again.spent().wakes, 1);
        for kind in [Kind::Wake, Kind::Spawn, Kind::Fork] {
            let r = again.charge(kind).expect_err("closed");
            assert_eq!(r.reason, "max_wakes 1 reached");
        }
        assert_eq!(stored(&store).wakes, 1);
    }

    /// T-RES-LOWER (B2): a restored counter is the stored one, never lower.
    #[test]
    fn t_res_lower_spent_comes_from_the_row() {
        let (_p, store, b) = attached("res-lower", limits(9, 9, 9));
        for _ in 0..3 {
            b.charge(Kind::Wake).expect("wake");
        }
        b.charge(Kind::Fork).expect("fork");
        b.add_cost(Some(1.5), Some(40));
        let again = ProactiveBudget::new(limits(9, 9, 9));
        again.attach_ledger(store.proactive_ledger().expect("ledger"), false);
        let s = again.spent();
        assert_eq!((s.wakes, s.forks, s.usd, s.tokens), (3, 1, 1.5, 40));
        again.charge(Kind::Wake).expect("wake");
        assert_eq!(stored(&store).wakes, 4);
    }

    /// T-RES-CLAMP (B3): without the raise flag a stored limit is never widened.
    #[test]
    fn t_res_clamp_stored_limits_win_when_narrower() {
        let (_p, store) = store_in_new_dir("res-clamp");
        let first = ProactiveBudget::new(Limits {
            max_usd: Some(1.0),
            ..limits(2, 3, 4)
        });
        first.attach_ledger(store.proactive_ledger().expect("ledger"), false);
        let again = ProactiveBudget::new(limits(9, 9, 9));
        let restore = again.attach_ledger(store.proactive_ledger().expect("ledger"), false);
        let l = again.limits();
        assert_eq!((l.max_wakes, l.max_spawns, l.max_forks), (2, 3, 4));
        assert_eq!(
            l.max_usd,
            Some(1.0),
            "a stored cap is kept when none is asked"
        );
        let names: Vec<_> = restore.clamped.iter().map(|c| c.0).collect();
        assert_eq!(names, ["max_wakes", "max_spawns", "max_forks", "max_usd"]);
        assert!(restore.raised.is_none());
        // A narrower request narrows the stored limit too.
        let tight = ProactiveBudget::new(limits(1, 3, 4));
        tight.attach_ledger(store.proactive_ledger().expect("ledger"), false);
        assert_eq!(tight.limits().max_wakes, 1);
        assert_eq!(stored(&store).max_wakes, 1);
    }

    /// T-RES-RAISE (B4): the raise flag applies the new limits, once, and re-derives `closed`.
    #[test]
    fn t_res_raise_widens_and_reopens() {
        let (_p, store, b) = attached("res-raise", limits(1, 5, 5));
        b.charge(Kind::Wake).expect("wake");
        b.charge(Kind::Wake).expect_err("closed at 1");
        let again = ProactiveBudget::new(limits(3, 5, 5));
        let restore = again.attach_ledger(store.proactive_ledger().expect("ledger"), true);
        let (from, to) = restore.raised.clone().expect("raised");
        assert_eq!((from.max_wakes, to.max_wakes), (1, 3));
        assert!(restore.kept_closed.is_none(), "a limit close is lifted");
        assert!(again.exhausted().is_none(), "reopened");
        again.charge(Kind::Wake).expect("second wake");
        assert_eq!(stored(&store).max_wakes, 3);
        // Not wider: the flag changes nothing and the close stays.
        let (_p2, store2, c) = attached("res-raise-same", limits(1, 5, 5));
        c.charge(Kind::Wake).expect("wake");
        c.charge(Kind::Wake).expect_err("closed");
        let same = ProactiveBudget::new(limits(1, 5, 5));
        let r = same.attach_ledger(store2.proactive_ledger().expect("ledger"), true);
        assert!(r.raised.is_none());
        assert!(same.exhausted().is_some());
        // A wider cap that the spend has already passed closes again.
        let (_p3, store3, d) = attached(
            "res-raise-cap",
            Limits {
                max_usd: Some(0.5),
                ..limits(5, 5, 5)
            },
        );
        d.add_cost(Some(0.6), Some(1));
        let wide = ProactiveBudget::new(Limits {
            max_usd: Some(0.55),
            ..limits(5, 5, 5)
        });
        let r = wide.attach_ledger(store3.proactive_ledger().expect("ledger"), true);
        assert!(r.raised.is_some());
        assert_eq!(wide.exhausted().as_deref(), Some("max_usd 0.55 reached"));
    }

    /// chela#1074 (#1077 R1): a raise keeps a stored USD or token cap whose flag is not repeated.
    #[test]
    fn raise_keeps_a_stored_cap_not_given_again() {
        let (_p, store, b) = attached(
            "raise-keeps-cap",
            Limits {
                max_usd: Some(0.5),
                ..limits(1, 5, 5)
            },
        );
        b.charge(Kind::Wake).expect("wake");
        let again = ProactiveBudget::new(limits(3, 5, 5));
        let restore = again.attach_ledger(store.proactive_ledger().expect("ledger"), true);
        assert_eq!(again.limits().max_usd, Some(0.5));
        assert_eq!(again.limits().max_wakes, 3);
        let (from, to) = restore.raised.expect("raised");
        assert_eq!((from.max_usd, to.max_usd), (Some(0.5), Some(0.5)));
        assert_eq!(stored(&store).max_usd, Some(0.5));
        assert_eq!(stored(&store).max_wakes, 3);
        // Leaving out only the cap is not a raise: nothing is widened.
        let same = ProactiveBudget::new(limits(3, 5, 5));
        let r = same.attach_ledger(store.proactive_ledger().expect("ledger"), true);
        assert_eq!(r.raised, None);
        assert_eq!(same.limits().max_usd, Some(0.5));
    }

    /// chela#1074 (D2, B1): a reader does not wait for a ledger write held up by another
    /// connection; it sees the last committed state.
    #[test]
    fn status_does_not_wait_for_a_ledger_write() {
        use std::time::{Duration, Instant};
        let (path, _store, b) = attached("reader-snapshot", limits(5, 5, 5));
        let b = Arc::new(b);
        let lock = rusqlite::Connection::open(&path).expect("second connection");
        lock.execute_batch("BEGIN EXCLUSIVE")
            .expect("hold the write lock");
        let writer = {
            let b = Arc::clone(&b);
            std::thread::spawn(move || b.charge(Kind::Wake).is_ok())
        };
        std::thread::sleep(Duration::from_millis(200));
        let t = Instant::now();
        let s = b.status();
        let waited = t.elapsed();
        let (spent, limits) = (b.spent(), b.limits());
        lock.execute_batch("COMMIT").expect("release");
        let wrote = writer.join().expect("join");
        assert!(waited < Duration::from_millis(500), "{waited:?}");
        assert!(wrote, "the held write completes");
        assert!(s.starts_with("budget: wakes 0/5 ·"), "{s}");
        assert_eq!((spent.wakes, limits.max_wakes), (0, 5));
        assert_eq!(b.spent().wakes, 1);
    }

    /// chela#1074 (D2, B5): every mutation publishes the state it committed.
    #[test]
    fn snapshot_matches_state_after_every_mutation() {
        let (_p, store, b) = attached("snapshot", limits(2, 5, 5));
        let spent = |w, s, usd, tokens| Spent {
            wakes: w,
            spawns: s,
            usd,
            tokens,
            ..Spent::default()
        };
        assert_eq!(
            (b.spent(), b.limits()),
            (spent(0, 0, 0.0, 0), limits(2, 5, 5))
        );
        b.charge(Kind::Wake).expect("wake");
        assert_eq!(b.spent(), spent(1, 0, 0.0, 0));
        b.charge(Kind::Spawn).expect("spawn");
        b.add_cost(Some(0.25), Some(9));
        assert_eq!(b.spent(), spent(1, 1, 0.25, 9));
        assert_eq!(b.note_exhausted(), None);
        b.close("operator");
        assert!(
            b.status()
                .starts_with("budget exhausted (operator) · wakes 1/2"),
            "{}",
            b.status()
        );
        // A restore publishes the stored row and limits.
        let again = ProactiveBudget::new(limits(9, 9, 9));
        again.attach_ledger(store.proactive_ledger().expect("ledger"), false);
        assert_eq!(
            (again.spent(), again.limits()),
            (spent(1, 1, 0.25, 9), limits(2, 5, 5))
        );
        assert!(again.status().starts_with("budget exhausted (operator) ·"));
    }

    /// chela#1074 (D2, B5): a panic while the state lock is held still publishes the state as
    /// it is, and the budget stays usable (poison recovered).
    #[test]
    fn a_panic_under_the_lock_still_publishes_and_the_budget_stays_usable() {
        let b = ProactiveBudget::new(limits(5, 5, 5));
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut g = b.lock();
            g.spent.wakes = 3;
            panic!("holder panicked");
        }));
        assert!(panicked.is_err());
        assert_eq!(b.spent().wakes, 3);
        assert!(
            b.status().starts_with("budget: wakes 3/5 ·"),
            "{}",
            b.status()
        );
        assert_eq!(b.charge(Kind::Wake).expect("usable").wakes, 4);
        assert_eq!(b.spent().wakes, 4);
    }

    /// chela#1074 (D2, B4): `status` shows a passed cap but is a pure read: it writes nothing.
    #[test]
    fn status_shows_a_passed_cap_without_closing_it() {
        let (_p, store, b) = attached(
            "status-read-only",
            Limits {
                max_usd: Some(0.5),
                ..limits(5, 5, 5)
            },
        );
        b.add_cost(Some(0.6), Some(1));
        assert!(
            b.status()
                .starts_with("budget exhausted (max_usd 0.5 reached) · wakes 0/5"),
            "{}",
            b.status()
        );
        assert_eq!(stored(&store).closed, None, "a read does not close the row");
        assert_eq!(b.exhausted().as_deref(), Some("max_usd 0.5 reached"));
        assert_eq!(
            stored(&store).closed.as_deref(),
            Some("max_usd 0.5 reached")
        );
    }

    /// T-NOSTORE (B13): without a ledger the budget is the PR-2 budget.
    #[test]
    fn t_nostore_budget_without_ledger_is_memory_only() {
        let b = ProactiveBudget::new(limits(1, 1, 1));
        b.charge(Kind::Wake).expect("wake");
        assert_eq!(
            b.charge(Kind::Wake).expect_err("full").reason,
            "max_wakes 1 reached"
        );
        b.close("later");
        assert_eq!(b.exhausted().as_deref(), Some("max_wakes 1 reached"));
    }

    /// T-ATTACH-LATE: a ledger cannot be attached after a charge.
    #[test]
    fn t_attach_late_after_a_charge_closes() {
        let (_p, store) = store_in_new_dir("attach-late");
        let b = ProactiveBudget::new(limits(5, 5, 5));
        b.charge(Kind::Wake).expect("wake");
        let restore = b.attach_ledger(store.proactive_ledger().expect("ledger"), false);
        assert_eq!(
            restore.problem.as_deref(),
            Some("proactive ledger attached late (internal ordering error: restart the session and report it)")
        );
        assert_eq!(
            b.exhausted().as_deref(),
            Some("proactive ledger attached late (internal ordering error: restart the session and report it)")
        );
        assert!(store
            .proactive_ledger()
            .expect("ledger")
            .load()
            .expect("load")
            .is_none());
    }

    /// chela#1338: an open row raised to wider limits stays open, as before.
    #[test]
    fn raise_of_an_open_row_stays_open() {
        let (_p, store, b) = attached("raise-open", limits(2, 5, 5));
        b.charge(Kind::Wake).expect("wake");
        assert!(b.exhausted().is_none(), "the row is open");
        let again = ProactiveBudget::new(limits(5, 5, 5));
        let restore = again.attach_ledger(store.proactive_ledger().expect("ledger"), true);
        assert!(restore.raised.is_some());
        assert!(restore.kept_closed.is_none());
        assert!(again.exhausted().is_none());
        again.charge(Kind::Wake).expect("still open");
        assert_eq!(stored(&store).max_wakes, 5);
        assert_eq!(stored(&store).closed, None);
    }

    /// chela#1338: a raise must not clear a close that is not a reached limit.
    /// The row holds the failed-write reason `charge` records (`record_unsaved` /
    /// `close_with`); wider limits are asked for and must be stored, but the close stays.
    #[test]
    fn raise_keeps_a_non_limit_close() {
        let reason = "proactive state write failed: disk I/O error";
        let (_p, store, b) = attached("raise-keeps-close", limits(1, 5, 5));
        b.charge(Kind::Wake).expect("wake");
        b.close(reason);
        assert_eq!(stored(&store).closed.as_deref(), Some(reason));
        let again = ProactiveBudget::new(limits(4, 5, 5));
        let restore = again.attach_ledger(store.proactive_ledger().expect("ledger"), true);
        assert_eq!(restore.kept_closed.as_deref(), Some(reason));
        assert!(restore.raised.is_some(), "the new limits were asked for");
        assert_eq!(
            again.exhausted().as_deref(),
            Some(reason),
            "a raise reopened a non-limit close"
        );
        assert_eq!(stored(&store).closed.as_deref(), Some(reason));
        assert_eq!(
            stored(&store).max_wakes,
            4,
            "the new limits are still stored"
        );
        let refused = again.charge(Kind::Wake).expect_err("still closed");
        assert_eq!(refused.reason, reason);
    }

    /// chela#1059 item 7 / plan r2: the cost-unknown hint says a raise does not reopen that
    /// close, so this pins the behaviour to the text: a raise keeps it (`kept_closed`), the
    /// budget is closed again from the stored unknown flags, and the next charge is refused
    /// with the same reason.
    #[test]
    fn raise_keeps_a_cost_unknown_close() {
        let (_p, store, b) = attached(
            "raise-keeps-cost-unknown",
            Limits {
                max_usd: Some(1.0),
                ..limits(1, 5, 5)
            },
        );
        b.charge(Kind::Wake).expect("wake");
        b.add_cost_from(None, None, "a child was stopped before it exited");
        let reason = "cost unknown (a child was stopped before it exited) with a max_usd cap set";
        assert_eq!(b.exhausted().as_deref(), Some(reason));
        assert_eq!(stored(&store).closed.as_deref(), Some(reason));
        let again = ProactiveBudget::new(Limits {
            max_usd: Some(5.0),
            ..limits(4, 5, 5)
        });
        let restore = again.attach_ledger(store.proactive_ledger().expect("ledger"), true);
        assert_eq!(restore.kept_closed.as_deref(), Some(reason));
        assert!(restore.raised.is_some(), "the new limits were asked for");
        assert_eq!(
            again.exhausted().as_deref(),
            Some(reason),
            "a raise reopened a cost-unknown close, but the refusal text says it cannot"
        );
        assert_eq!(stored(&store).closed.as_deref(), Some(reason));
        assert_eq!(stored(&store).max_usd, Some(5.0), "the raise is stored");
        assert_eq!(
            again.charge(Kind::Wake).expect_err("still closed").reason,
            reason
        );
    }

    /// chela#1338: an unreadable-row close and a late-attach close survive a raise.
    #[test]
    fn raise_keeps_unreadable_and_late_attach_closes() {
        for reason in [
            "stored proactive state unreadable",
            "proactive ledger attached late (internal ordering error: restart the session and report it)",
        ] {
            let (_p, store, b) = attached("raise-keeps-safety", limits(2, 5, 5));
            b.charge(Kind::Wake).expect("wake");
            b.close(reason);
            let again = ProactiveBudget::new(limits(6, 5, 5));
            let restore = again.attach_ledger(store.proactive_ledger().expect("ledger"), true);
            assert_eq!(restore.kept_closed.as_deref(), Some(reason), "{reason}");
            assert_eq!(again.exhausted().as_deref(), Some(reason), "{reason}");
            assert_eq!(stored(&store).closed.as_deref(), Some(reason), "{reason}");
            assert_eq!(stored(&store).max_wakes, 6, "{reason}");
            assert_eq!(
                again.charge(Kind::Wake).expect_err("closed").reason,
                reason,
                "{reason}"
            );
        }
    }

    /// chela#1338 fix r1: tokens closed the row, then USD passed its cap too. A raise of
    /// both must reopen. The stored reason is the token one, not the USD one recomputed now.
    #[test]
    fn raise_reopens_when_a_later_cap_hides_the_stored_limit() {
        let (_p, store, b) = attached(
            "raise-hidden-cap",
            Limits {
                max_usd: Some(1.0),
                max_tokens: Some(1),
                ..limits(5, 5, 5)
            },
        );
        b.add_cost(Some(0.0), Some(1));
        assert_eq!(b.exhausted().as_deref(), Some("max_tokens 1 reached"));
        b.add_cost(Some(1.0), Some(0));
        assert_eq!(
            stored(&store).closed.as_deref(),
            Some("max_tokens 1 reached")
        );
        let again = ProactiveBudget::new(Limits {
            max_usd: Some(9.0),
            max_tokens: Some(9),
            ..limits(5, 5, 5)
        });
        let restore = again.attach_ledger(store.proactive_ledger().expect("ledger"), true);
        assert!(
            restore.kept_closed.is_none(),
            "a later cap hid the stored limit: {restore:?}"
        );
        assert!(again.exhausted().is_none(), "{:?}", again.exhausted());
        assert_eq!(stored(&store).closed, None);
        assert_eq!(stored(&store).max_tokens, Some(9));
    }

    /// chela#1338 fix r1: a count close survives a clamp, then a raise must still lift it.
    /// The stored reason names the limit that was reached, not the narrower limit now held.
    #[test]
    fn raise_reopens_a_count_close_after_a_clamp() {
        let (_p, store, b) = attached("raise-after-clamp", limits(2, 5, 5));
        b.charge(Kind::Wake).expect("first");
        b.charge(Kind::Wake).expect("second");
        assert_eq!(
            b.charge(Kind::Wake).expect_err("full").reason,
            "max_wakes 2 reached"
        );
        assert_eq!(
            stored(&store).closed.as_deref(),
            Some("max_wakes 2 reached")
        );
        let clamped = ProactiveBudget::new(limits(1, 5, 5));
        let clamped_restore =
            clamped.attach_ledger(store.proactive_ledger().expect("ledger"), false);
        assert!(clamped_restore.raised.is_none());
        assert_eq!(clamped.limits().max_wakes, 1);
        assert_eq!(stored(&store).max_wakes, 1);
        assert_eq!(
            stored(&store).closed.as_deref(),
            Some("max_wakes 2 reached")
        );
        let again = ProactiveBudget::new(limits(9, 5, 5));
        let restore = again.attach_ledger(store.proactive_ledger().expect("ledger"), true);
        assert!(
            restore.kept_closed.is_none(),
            "the clamp hid the count that was reached: {restore:?}"
        );
        assert!(again.exhausted().is_none(), "{:?}", again.exhausted());
        again.charge(Kind::Wake).expect("reopened");
        assert_eq!(stored(&store).max_wakes, 9);
        assert_eq!(stored(&store).closed, None);
    }

    /// chela#1338 fix r1: `max_wakes 2 reached` is not a limit close when only 1 wake was spent.
    #[test]
    fn raise_keeps_a_count_close_the_spend_never_reached() {
        let reason = "max_wakes 2 reached";
        let (_p, store, b) = attached("raise-near-miss", limits(5, 5, 5));
        b.charge(Kind::Wake).expect("one");
        b.close(reason);
        let again = ProactiveBudget::new(limits(9, 5, 5));
        let restore = again.attach_ledger(store.proactive_ledger().expect("ledger"), true);
        assert_eq!(restore.kept_closed.as_deref(), Some(reason));
        assert_eq!(again.exhausted().as_deref(), Some(reason));
        assert_eq!(stored(&store).closed.as_deref(), Some(reason));
        assert_eq!(again.charge(Kind::Wake).expect_err("closed").reason, reason);
    }

    /// Make every write to the budget row fail (`deny_writes`) or succeed again (`allow_writes`).
    fn deny_writes(path: &std::path::Path) {
        rusqlite::Connection::open(path)
            .expect("open")
            .execute_batch(
                "CREATE TRIGGER deny_u BEFORE UPDATE ON proactive_state BEGIN SELECT RAISE(ABORT,'denied'); END;
                 CREATE TRIGGER deny_i BEFORE INSERT ON proactive_state BEGIN SELECT RAISE(ABORT,'denied'); END;",
            )
            .expect("triggers");
    }

    fn allow_writes(path: &std::path::Path) {
        rusqlite::Connection::open(path)
            .expect("open")
            .execute_batch("DROP TRIGGER deny_u; DROP TRIGGER deny_i;")
            .expect("drop triggers");
    }

    /// chela#1338 item 2 (I-1): a charge whose write failed closed the budget in memory only.
    /// Once writes work again, the next charge or exhausted check writes that close, so a
    /// resume never reads an open row for a budget this process closed.
    #[test]
    fn a_failed_charge_write_is_retried_and_the_close_reaches_disk() {
        let (path, store, b) = attached("retry-charge", limits(5, 5, 5));
        b.charge(Kind::Wake).expect("wake");
        deny_writes(&path);
        let refused = b.charge(Kind::Wake).expect_err("write fails");
        assert!(
            refused.reason.starts_with("proactive state write failed"),
            "{refused:?}"
        );
        assert_eq!(
            stored(&store).closed,
            None,
            "the failed write left the row open"
        );
        assert!(b.status().contains("spend not saved"), "{}", b.status());
        assert_eq!(
            b.exhausted().as_deref(),
            Some(refused.reason.as_str()),
            "still denied"
        );
        assert_eq!(stored(&store).closed, None);
        allow_writes(&path);
        assert_eq!(b.exhausted().as_deref(), Some(refused.reason.as_str()));
        let row = stored(&store);
        assert_eq!(
            row.closed.as_deref(),
            Some(refused.reason.as_str()),
            "close retried"
        );
        assert_eq!(row.wakes, b.spent().wakes);
        assert!(!b.status().contains("spend not saved"), "{}", b.status());
        let again = ProactiveBudget::new(limits(5, 5, 5));
        again.attach_ledger(store.proactive_ledger().expect("ledger"), false);
        assert_eq!(again.exhausted().as_deref(), Some(refused.reason.as_str()));
        assert!(again.charge(Kind::Wake).is_err(), "a resume stays closed");
    }

    /// chela#1338 item 2 (I-1): a cost kept in memory after a failed write is written by the
    /// next charge, with the close, and the counters on disk are at least the ones in memory.
    #[test]
    fn a_failed_cost_write_is_retried_by_the_next_charge() {
        let (path, store, b) = attached("retry-cost", limits(5, 5, 5));
        b.charge(Kind::Spawn).expect("spawn");
        deny_writes(&path);
        b.add_cost(Some(0.4), Some(30));
        assert_eq!((stored(&store).usd, stored(&store).tokens), (0.0, 0));
        allow_writes(&path);
        let refused = b
            .charge(Kind::Wake)
            .expect_err("closed by the failed write");
        let (row, spent) = (stored(&store), b.spent());
        assert_eq!(row.closed.as_deref(), Some(refused.reason.as_str()));
        assert!(
            row.usd >= spent.usd && row.tokens >= spent.tokens,
            "{row:?}"
        );
        assert!(
            row.spawns >= spent.spawns && row.wakes >= spent.wakes,
            "{row:?}"
        );
        assert_eq!((row.usd, row.tokens), (0.4, 30));
    }

    /// chela#1338 item 2: with nothing pending a retry writes nothing (a denied write would
    /// otherwise be recorded as unsaved).
    #[test]
    fn a_retry_with_nothing_pending_writes_nothing() {
        let (path, _store, b) = attached("retry-noop", limits(5, 5, 5));
        b.charge(Kind::Wake).expect("wake");
        deny_writes(&path);
        b.retry_unsaved();
        assert!(b.exhausted().is_none());
        assert_eq!(b.note_unsaved(), [], "no write was tried");
        assert!(!b.status().contains("spend not saved"), "{}", b.status());
    }

    /// chela#1079 gap (b) and chela#1338 item 2: another process takes the session. The next
    /// budget write records the lost owner, the budget fails closed, status says so, and the
    /// write is never retried, even once the owner token would let it through again.
    #[test]
    fn a_lost_owner_closes_the_budget_and_is_never_retried() {
        let (path, store, b) = attached("owner-lost", limits(5, 5, 5));
        b.charge(Kind::Wake).expect("wake");
        let db = rusqlite::Connection::open(&path).expect("second connection");
        let owner: String = db
            .query_row(
                "SELECT owner_token FROM sessions WHERE id=?1",
                [store.session_id()],
                |r| r.get(0),
            )
            .expect("owner");
        let set_owner = |token: &str| {
            db.execute(
                "UPDATE sessions SET owner_token=?1 WHERE id=?2",
                [token, store.session_id()],
            )
            .expect("owner token")
        };
        set_owner("stolen");
        let refused = b.charge(Kind::Spawn).expect_err("owner lost");
        assert!(
            refused.reason.contains("session ownership was taken"),
            "{refused:?}"
        );
        assert_eq!(b.exhausted().as_deref(), Some(refused.reason.as_str()));
        assert!(
            b.status().contains(
                "spend not saved (proactive state write failed: session ownership was taken"
            ),
            "{}",
            b.status()
        );
        assert_eq!(
            b.note_unsaved(),
            [UnsavedNote {
                reason: refused.reason.clone(),
                pending: true
            }]
        );
        set_owner(&owner);
        b.retry_unsaved();
        b.add_cost(Some(0.1), Some(3));
        b.close("operator stop");
        assert!(b.charge(Kind::Wake).is_err() && b.exhausted().is_some());
        let row = stored(&store);
        assert_eq!(
            (row.wakes, row.spawns, row.tokens, row.closed),
            (1, 0, 0, None),
            "nothing written after a lost owner"
        );
        assert!(b.status().contains("spend not saved"), "{}", b.status());
        assert_eq!(b.note_unsaved(), [], "reported once");
    }

    /// chela#1386 F2: the owner is lost while a failed write waits for its retry. The retry
    /// records the loss as a condition of its own (status names it), and nothing is retried.
    #[test]
    fn an_owner_lost_during_a_pending_retry_is_its_own_condition() {
        let (path, store, b) = attached("owner-lost-pending", limits(5, 5, 5));
        b.charge(Kind::Wake).expect("wake");
        deny_writes(&path);
        let refused = b.charge(Kind::Wake).expect_err("write fails");
        assert_eq!(b.note_unsaved().len(), 1);
        allow_writes(&path);
        rusqlite::Connection::open(&path)
            .expect("open")
            .execute(
                "UPDATE sessions SET owner_token='stolen' WHERE id=?1",
                [store.session_id()],
            )
            .expect("owner");
        b.retry_unsaved();
        let lost = format!(
            "proactive state write failed: {}",
            StoreError::OwnershipLost
        );
        assert_eq!(
            b.note_unsaved(),
            [UnsavedNote {
                reason: lost.clone(),
                pending: true
            }]
        );
        assert!(
            b.status().contains(&format!("spend not saved ({lost})")),
            "{}",
            b.status()
        );
        b.retry_unsaved();
        assert_eq!(b.exhausted().as_deref(), Some(refused.reason.as_str()));
        assert_eq!(b.note_unsaved(), [], "once");
        assert_eq!(stored(&store).closed, None, "never retried");
    }

    /// chela#1386 F3: a later full write catches the row up and ends the unsaved condition; a
    /// failure after that is a new condition. Each is reported once, the first as caught up.
    #[test]
    fn a_write_that_catches_the_row_up_ends_the_unsaved_condition() {
        let (path, store, b) = attached("caught-up", limits(5, 5, 5));
        deny_writes(&path);
        b.add_cost(Some(0.1), Some(10));
        allow_writes(&path);
        b.add_cost(Some(0.1), Some(22));
        assert_eq!(stored(&store).tokens, 32);
        assert!(!b.status().contains("spend not saved"), "{}", b.status());
        rusqlite::Connection::open(&path)
            .expect("open")
            .execute_batch(
                "CREATE TRIGGER deny_u BEFORE UPDATE ON proactive_state \
                 BEGIN SELECT RAISE(ABORT,'second denial'); END;",
            )
            .expect("trigger");
        b.add_cost(Some(0.1), Some(5));
        let notes = b.note_unsaved();
        assert_eq!(
            notes
                .iter()
                .map(|n| (n.reason.as_str(), n.pending))
                .collect::<Vec<_>>(),
            [
                ("proactive state write failed: denied", false),
                ("proactive state write failed: second denial", true),
            ]
        );
        assert!(b.status().contains("second denial"), "{}", b.status());
        assert_eq!(b.note_unsaved(), []);
    }

    /// chela#1079 gap (a): the `usd_unknown` and `tokens_unknown` flags go through save and
    /// restore at the budget level, also when the write that carried them failed and was retried.
    #[test]
    fn unknown_cost_flags_round_trip_through_save_and_restore() {
        let caps = Limits {
            max_usd: Some(1.0),
            max_tokens: Some(100),
            ..limits(5, 5, 5)
        };
        let (_p, store, b) = attached("unknown-round-trip", caps.clone());
        b.add_cost(None, Some(1));
        let row = stored(&store);
        assert!((row.usd_unknown, row.tokens_unknown, row.cost_unknown) == (true, false, true));
        let again = ProactiveBudget::new(caps.clone());
        again.attach_ledger(store.proactive_ledger().expect("ledger"), false);
        let s = again.spent();
        assert!((s.usd_unknown, s.tokens_unknown, s.cost_unknown) == (true, false, true));
        assert_eq!(
            again.exhausted().as_deref(),
            Some("cost unknown (a cost report before this resume) with a max_usd cap set")
        );
        // The token flag, carried by a write that failed and was retried.
        let (path, store, c) = attached(
            "unknown-retried",
            Limits {
                max_usd: None,
                ..caps.clone()
            },
        );
        deny_writes(&path);
        c.add_cost(Some(0.1), None);
        allow_writes(&path);
        assert!(c.exhausted().is_some());
        let row = stored(&store);
        assert!((row.usd_unknown, row.tokens_unknown, row.cost_unknown) == (false, true, true));
        let resumed = ProactiveBudget::new(Limits {
            max_usd: None,
            ..caps
        });
        resumed.attach_ledger(store.proactive_ledger().expect("ledger"), false);
        let s = resumed.spent();
        assert!((s.usd_unknown, s.tokens_unknown) == (false, true));
        assert!(resumed.exhausted().is_some());
    }

    /// T-ATTACH-TWICE: a second ledger is refused and closes the budget.
    #[test]
    fn t_attach_twice_closes() {
        let (_p, store, b) = attached("attach-twice", limits(5, 5, 5));
        let restore = b.attach_ledger(store.proactive_ledger().expect("ledger"), false);
        assert_eq!(
            restore.problem.as_deref(),
            Some("proactive ledger attached late (internal ordering error: restart the session and report it)")
        );
        assert!(b.exhausted().is_some());
    }
}
