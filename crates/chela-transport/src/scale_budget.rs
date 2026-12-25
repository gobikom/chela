//! Linear-time check shared by the scrub and redactor scale tests (chela#164).
//!
//! One algorithm, one budget rule and one floor for every "n versus k*n" timing test in
//! chela-transport, chela-tui and chela-context, so a loaded runner cannot flake one copy
//! while another stays tuned. This is the one source file: chela-transport declares it as a
//! `#[cfg(test)]` module, and chela-tui and chela-context pull the same file in with
//! `#[path]` under `#[cfg(test)]`. No dependency edge is added, nothing ships in a release
//! build, and chela-tui keeps its windows build (its chela-transport dev-dependency is
//! unix-only, so a crate edge could not carry this).
#![cfg(test)]
#![allow(dead_code)] // each crate that includes the file uses only part of it

use std::time::Duration;

/// The single-run bound that only a hang crosses (chela#1295, chela#1401).
pub const HANG_BOUND: Duration = Duration::from_secs(30);

/// The best (minimum) of `runs` timings from `timer`; stops at the first run over `bound`
/// and returns that run (chela#1417). Takes the timer as a closure so a test can fake it.
pub fn best_of_bounded(
    mut timer: impl FnMut() -> Duration,
    runs: usize,
    bound: Duration,
) -> Duration {
    let mut best: Option<Duration> = None;
    for _ in 0..runs {
        let t = timer();
        if t > bound {
            return t;
        }
        best = Some(best.map_or(t, |b| b.min(t)));
    }
    best.unwrap_or_default()
}

/// The small size must never cost this much; a runaway there fails at once (chela#62).
pub const SMALL_BOUND: Duration = Duration::from_secs(5);
/// Measurement rounds for `scales_linearly`; each round only adds samples.
pub const SCALE_ROUNDS: usize = 8;
/// After `SCALE_MIN_ROUNDS` rounds, a still-failing check stops once it has run for its
/// budget, so a real quadratic reports well under a minute instead of running every round.
/// A passing check never reaches this: it stops at its first passing round. The budget is
/// `SCALE_BUDGET_ROUNDS` times the measured small-size round (never under this floor), so
/// a loaded host that slows every sample also stretches the budget (chela#370).
pub const SCALE_BUDGET_FLOOR: Duration = Duration::from_secs(20);
pub const SCALE_BUDGET_ROUNDS: u32 = 30;
pub const SCALE_MIN_ROUNDS: usize = 3;

/// Why `scales_linearly` failed. `big` is `None` when the small size already overran.
/// `ratio` is the measured big/small time ratio (0 when there is no big sample or no small
/// one), so a flake shows how far over the bound it was.
#[derive(Debug, PartialEq)]
pub struct ScaleFail {
    pub small: Duration,
    pub big: Option<Duration>,
    pub ratio: f64,
}

impl ScaleFail {
    pub fn new(small: Duration, big: Option<Duration>) -> Self {
        // No ratio without both samples: a zero small time (the 1 MiB ceiling has no
        // small-size run) would divide by ~0 and print a meaningless ~3e10 (chela#370).
        let ratio = match big {
            Some(b) if !small.is_zero() => b.as_secs_f64() / small.as_secs_f64(),
            _ => 0.0,
        };
        Self { small, big, ratio }
    }
}

/// Linear-time check that does not flake on a loaded host (chela#62, chela#74). `run(n)`
/// times one scrub of size `n`. The small and big minimums are kept across rounds, so
/// extra samples can only lower them, and the check passes on the first round whose
/// minimums satisfy `big < small * ratio`. There is no slack: the bound is exactly the
/// ratio, as sensitive as the single-sample checks it replaces. A load spike needs to hit
/// every sample of every round to fail it, while a real quadratic fails all rounds. A
/// small-size run over `SMALL_BOUND`, or a big-size run over `HANG_BOUND`, fails at once.
pub fn scales_linearly(
    run: impl FnMut(usize) -> Duration,
    small: usize,
    big: usize,
    ratio: u32,
) -> Result<(), ScaleFail> {
    let origin = std::time::Instant::now();
    scales_linearly_with(run, small, big, ratio, SCALE_BUDGET_FLOOR, || {
        origin.elapsed()
    })
}

/// The wall budget of a still-failing check: `SCALE_BUDGET_ROUNDS` times the wall time of
/// its first small-size round, and never under `floor` (chela#370).
pub fn scale_budget(small_round: Duration, floor: Duration) -> Duration {
    small_round.saturating_mul(SCALE_BUDGET_ROUNDS).max(floor)
}

/// `scales_linearly` with the budget floor and the wall clock given (time since any fixed
/// origin), so a test can drive both without sleeping (chela#370).
pub fn scales_linearly_with(
    mut run: impl FnMut(usize) -> Duration,
    small: usize,
    big: usize,
    ratio: u32,
    floor: Duration,
    mut clock: impl FnMut() -> Duration,
) -> Result<(), ScaleFail> {
    let (mut s, mut b) = (Duration::MAX, Duration::MAX);
    let started = clock();
    let mut budget = floor;
    for round in 1..=SCALE_ROUNDS {
        let round_start = clock();
        s = s.min(best_of_bounded(|| run(small), 3, SMALL_BOUND));
        if round == 1 {
            budget = scale_budget(clock() - round_start, floor);
        }
        if s > SMALL_BOUND {
            return Err(ScaleFail::new(s, None));
        }
        b = b.min(best_of_bounded(|| run(big), 2, HANG_BOUND));
        if b > HANG_BOUND || b < s.saturating_mul(ratio) {
            return if b > HANG_BOUND {
                Err(ScaleFail::new(s, Some(b)))
            } else {
                Ok(())
            };
        }
        if round >= SCALE_MIN_ROUNDS && clock() - started > budget {
            break;
        }
    }
    Err(ScaleFail::new(s, Some(b)))
}
