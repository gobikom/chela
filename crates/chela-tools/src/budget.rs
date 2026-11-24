//! chela#999 PR-2: the session budget of a `--proactive` run.
//!
//! One [`ProactiveBudget`] per root session, shared by `Arc` between the REPL (wakes,
//! the parent's own model spend) and the subagent runner (spawns, child cost). A wake or
//! a child start is charged BEFORE it starts, check and increment under one lock. Once a
//! limit is reached the budget is closed for good: every later charge is refused, running
//! children finish, and exactly one refusal is flagged `first` so the session logs exactly
//! one `budget_exhausted` event. Spent counters never decrease. With a USD or token cap
//! set, a cost that cannot be known closes the budget (fail closed).

use std::sync::{Mutex, MutexGuard, PoisonError};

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

#[derive(Default)]
struct State {
    spent: Spent,
    closed: Option<String>,
    notified: bool,
}

pub struct ProactiveBudget {
    limits: Limits,
    state: Mutex<State>,
}

impl ProactiveBudget {
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            state: Mutex::default(),
        }
    }

    #[must_use]
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// A lock a panicked holder leaves usable (the steering.rs pattern).
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Rule 2: a USD or token cap reached, or a cost unknown while one is set.
    fn cap_reason(&self, spent: &Spent) -> Option<String> {
        if let Some(max) = self.limits.max_usd {
            if spent.usd_unknown {
                return Some("cost unknown with a max_usd cap set".to_string());
            }
            if spent.usd >= max {
                return Some(format!("max_usd {max} reached"));
            }
        }
        if let Some(max) = self.limits.max_tokens {
            if spent.tokens_unknown {
                return Some("cost unknown with a max_tokens cap set".to_string());
            }
            if spent.tokens >= max {
                return Some(format!("max_tokens {max} reached"));
            }
        }
        None
    }

    fn refuse(state: &mut State, reason: String) -> Refusal {
        let first = !state.notified;
        state.notified = true;
        Refusal { reason, first }
    }

    /// Charge one wake, spawn or fork before it starts. All under one lock.
    ///
    /// # Errors
    /// The budget is closed, a cap is reached or unknown, or the kind's count is used up.
    #[must_use = "a refused charge must stop the start"]
    pub fn charge(&self, kind: Kind) -> Result<Spent, Refusal> {
        let mut state = self.lock();
        if let Some(reason) = state.closed.clone() {
            return Err(Self::refuse(&mut state, reason));
        }
        let reason = self.cap_reason(&state.spent).or_else(|| {
            let (used, max, name) = match kind {
                Kind::Wake => (state.spent.wakes, self.limits.max_wakes, "max_wakes"),
                Kind::Spawn => (state.spent.spawns, self.limits.max_spawns, "max_spawns"),
                Kind::Fork => (state.spent.forks, self.limits.max_forks, "max_forks"),
            };
            (used >= max).then(|| format!("{name} {max} reached"))
        });
        if let Some(reason) = reason {
            state.closed = Some(reason.clone());
            return Err(Self::refuse(&mut state, reason));
        }
        match kind {
            Kind::Wake => state.spent.wakes += 1,
            Kind::Spawn => state.spent.spawns += 1,
            Kind::Fork => state.spent.forks += 1,
        }
        Ok(state.spent.clone())
    }

    /// Add one measured cost. `None`, or a negative or non-finite USD figure, marks the
    /// cost unknown. Never subtracts.
    pub fn add_cost(&self, usd: Option<f64>, tokens: Option<u64>) {
        let mut state = self.lock();
        match usd.filter(|v| v.is_finite() && *v >= 0.0) {
            Some(v) => state.spent.usd += v,
            None => {
                state.spent.usd_unknown = true;
                state.spent.cost_unknown = true;
            }
        }
        match tokens {
            Some(t) => state.spent.tokens = state.spent.tokens.saturating_add(t),
            None => {
                state.spent.tokens_unknown = true;
                state.spent.cost_unknown = true;
            }
        }
    }

    /// A USD or token cap passed, or unknown for a capped kind. Count limits are not read,
    /// so a start already charged is not stopped because a later call used the count up.
    #[must_use]
    pub fn cost_closed(&self) -> Option<String> {
        let spent = self.spent();
        self.cap_reason(&spent)
    }

    /// The close reason, if the budget is closed or a cap was passed by `add_cost`.
    #[must_use]
    pub fn exhausted(&self) -> Option<String> {
        let mut state = self.lock();
        if state.closed.is_none() {
            state.closed = self.cap_reason(&state.spent);
        }
        state.closed.clone()
    }

    /// True once, the first time the budget is found exhausted and nobody was told yet.
    /// The turn-end path asks this instead of keeping a flag of its own.
    #[must_use]
    pub fn note_exhausted(&self) -> bool {
        let mut state = self.lock();
        if state.closed.is_none() {
            state.closed = self.cap_reason(&state.spent);
        }
        let first = state.closed.is_some() && !state.notified;
        if first {
            state.notified = true;
        }
        first
    }

    #[must_use]
    pub fn spent(&self) -> Spent {
        self.lock().spent.clone()
    }

    /// The one-line state, for the start-up line and `/proactive status`.
    #[must_use]
    pub fn status(&self) -> String {
        let reason = self.exhausted();
        let (s, l) = (self.spent(), &self.limits);
        let usd = l.max_usd.map_or_else(
            || format!("usd {:.2}", s.usd),
            |m| format!("usd {:.2}/{m:.2}", s.usd),
        );
        let tokens = l.max_tokens.map_or_else(
            || "tokens no cap".to_string(),
            |m| format!("tokens {}/{m}", s.tokens),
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
        format!(
            "{head} wakes {}/{} · spawns {}/{} · forks {}/{} · {usd} · {tokens}{partial}",
            s.wakes, l.max_wakes, s.spawns, l.max_spawns, s.forks, l.max_forks
        )
    }

    /// The tool error the model sees on a refused start.
    #[must_use]
    pub fn limit_error(reason: &str) -> String {
        format!("proactive_budget_exhausted: {reason}; no new agent can start in this session")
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
        assert!(!b.note_exhausted(), "already told by the refusal");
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
        capped.add_cost(None, None);
        assert_eq!(
            capped.exhausted().as_deref(),
            Some("cost unknown with a max_usd cap set")
        );
        let refused = capped.charge(Kind::Spawn).expect_err("closed");
        assert!(refused.reason.contains("cost unknown") && refused.first);

        let tokens = ProactiveBudget::new(Limits {
            max_tokens: Some(10),
            ..Limits::default()
        });
        tokens.add_cost(None, Some(3));
        assert!(tokens.exhausted().is_none(), "tokens known, USD unpriced");
        tokens.add_cost(Some(0.1), None);
        assert!(tokens
            .charge(Kind::Wake)
            .expect_err("unknown")
            .reason
            .contains("max_tokens"));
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
        assert!(b.note_exhausted());
        assert!(!b.note_exhausted(), "once");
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
            "proactive_budget_exhausted: max_spawns 20 reached; no new agent can start in this session"
        );
    }
}
