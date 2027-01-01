use super::{step, ExitCode, Op, Outcome, Reply, Terminal as T};
use std::collections::{HashSet, VecDeque};

// A6.1 wire layout, deliberately independent of the production state helpers.
const OPEN: u64 = 0;
const LATCHED: u64 = 1;
const WRITING: u64 = 2;
const SENT: u64 = 3;
const FAILED: u64 = 4;

#[derive(Clone, Copy, Debug)]
struct State {
    phase: u64,
    outcome: T,
    pending: Option<T>,
    owner: bool,
    forcing: bool,
}

impl State {
    fn decode(word: u64) -> Self {
        let pending = ((word >> 16) & 511) as u16;
        Self {
            phase: word & 7,
            outcome: T(((word >> 3) & 511) as u16),
            pending: (pending != 0).then_some(T(pending)),
            owner: word & (1 << 32) != 0,
            forcing: word & (1 << 33) != 0,
        }
    }

    fn encode(self) -> u64 {
        self.phase
            | (u64::from(self.outcome.0) << 3)
            | (u64::from(self.pending.map_or(0, |t| t.0)) << 16)
            | (u64::from(self.owner) << 32)
            | (u64::from(self.forcing) << 33)
    }

    fn watchdog(self) -> T {
        match (self.phase, self.outcome) {
            (OPEN, _) => WALL,
            (WRITING, DONE) => self.pending.unwrap_or(WALL),
            (_, code) => code,
        }
    }
}

const DONE: T = literal_terminal(0, 1);
const BUDGET: T = literal_terminal(6, 2);
const STOP: T = literal_terminal(8, 3);
const WALL: T = literal_terminal(9, 4);
const DELIVERY_FAILED: T = literal_terminal(10, 5);
const WRITE_FAILED: T = literal_terminal(10, 6);
const CANCEL: [T; 3] = [STOP, WALL, BUDGET];
// Numeric exit codes from chela-transport/src/lib.rs:666–676 (A6.13).
const FATAL_CODES: [(ExitCode, u16); 4] = [
    (ExitCode::ProviderAuth, 3),
    (ExitCode::ContextExhausted, 4),
    (ExitCode::Migrated, 5),
    (ExitCode::Blocked, 7),
];

const fn literal_terminal(code: u16, reason: u16) -> T {
    T(code | (reason << 4))
}

// The same list drives enumeration and the exhaustive literal-code match.
fn all_exit_codes() -> impl Iterator<Item = (ExitCode, u16)> {
    macro_rules! codes {
        ($($variant:ident => $code:literal),+ $(,)?) => {{
            fn literal_code(kind: ExitCode) -> u16 {
                match kind {
                    $(ExitCode::$variant => $code,)+
                }
            }
            [$(ExitCode::$variant,)+].into_iter().map(|kind| (kind, literal_code(kind)))
        }};
    }
    codes! {
        Clean => 0, TaskFailed => 1, PolicyBlock => 2, ProviderAuth => 3,
        ContextExhausted => 4, Migrated => 5, Budget => 6, Blocked => 7, Internal => 10,
        Stopped => 8, MaxWall => 9, ReplyUndelivered => 11, Interrupted => 130,
    }
}

// Enumerate length-N words as base-three digit sequences (including repeats).
const fn batches<const N: usize, const COUNT: usize>() -> [[T; N]; COUNT] {
    assert!(COUNT == 3_usize.pow(N as u32));
    let mut words = [[STOP; N]; COUNT];
    let mut i = 0;
    while i < COUNT {
        let mut digits = i;
        let mut slot = 0;
        while slot < N {
            words[i][slot] = CANCEL[digits % 3];
            digits /= 3;
            slot += 1;
        }
        i += 1;
    }
    words
}

fn spec_step(mut s: State, op: Op) -> (State, Reply) {
    use Op::*;
    let reply = match (op, s.phase, s.forcing) {
        // T1e: the checkpoint alphabet contains cancellation samples only.
        (ObserveMany([]), _, _) => Reply::Ok,
        (ObserveMany([event]), _, _) => return spec_step(s, Observe(*event)),
        (ObserveMany(events), _, _) => {
            let winner = [8, 9, 6]
                .into_iter()
                .find_map(|code| events.iter().find(|t| t.0 & 15 == code).copied());
            // no cancellation member: the implementation gives every member priority 0 and the
            // first one wins (chela#1168, outcome.rs T1e)
            return spec_step(s, Observe(winner.unwrap_or(events[0])));
        }
        (Observe(t), OPEN, false) => {
            s.phase = LATCHED;
            s.outcome = t;
            Reply::Ok
        } // T1a
        (Observe(_), LATCHED, false) => Reply::Lost(s.outcome), // T1b
        (Observe(t), WRITING, false)
            if s.outcome == DONE && s.pending.is_none() && CANCEL.contains(&t) =>
        {
            s.pending = Some(t);
            Reply::Ok // T1c
        }
        (Observe(_), _, _) => Reply::Lost(if s.forcing { s.watchdog() } else { s.outcome }), // T1d
        (Claim, OPEN | LATCHED, false) if !s.owner => {
            s.owner = true;
            Reply::Ok
        } // T2a
        (Claim, OPEN | LATCHED | WRITING, false) => Reply::InProgress,                       // T2b
        (Claim, SENT | FAILED, false) => Reply::Final(s.outcome),                            // T2c
        (Claim, _, true) => Reply::Forced(s.watchdog()),                                     // T2d
        (Admit(candidate), OPEN | LATCHED, false) if s.owner => {
            if s.phase == OPEN {
                s.outcome = candidate;
            }
            s.phase = WRITING;
            Reply::Admitted(s.outcome) // T3
        }
        (Commit, WRITING, false) => {
            s.phase = SENT;
            Reply::Committed {
                code: s.outcome,
                pending: s.pending.take(),
            } // T4
        }
        (Fail, WRITING, false) => {
            if s.outcome == DONE {
                s.outcome = s.pending.unwrap_or(WRITE_FAILED);
            }
            s.pending = None;
            s.phase = FAILED;
            Reply::Final(s.outcome) // T5
        }
        (Force, _, _) => {
            s.forcing = true;
            Reply::Forced(s.watchdog())
        } // T6
        (Admit(_) | Commit | Fail, _, true) => Reply::Forced(s.watchdog()), // T3–T5 lose
        _ => Reply::InProgress, // Outside owner-operation preconditions; no state change.
    };
    (s, reply)
}

#[test]
fn rows_match_spec_over_reachable_space() {
    use Op::*;
    let mut ops = vec![Claim, Commit, Fail, Force];
    for t in [DONE, STOP, WALL, BUDGET, DELIVERY_FAILED, WRITE_FAILED]
        .into_iter()
        .chain(
            FATAL_CODES
                .into_iter()
                .flat_map(|(_, code)| (1..=31).map(move |reason| literal_terminal(code, reason))),
        )
    {
        ops.push(Admit(t));
        if t != DONE {
            ops.push(Observe(t));
        }
    }
    const SINGLETONS: [[T; 1]; 3] = batches();
    const PAIRS: [[T; 2]; 9] = batches();
    const TRIPLES: [[T; 3]; 27] = batches();
    const QUADS: [[T; 4]; 81] = batches();
    const QUINTS: [[T; 5]; 243] = batches();
    ops.push(ObserveMany(&[]));
    ops.extend(SINGLETONS.iter().map(|batch| ObserveMany(batch)));
    ops.extend(PAIRS.iter().map(|batch| ObserveMany(batch)));
    ops.extend(TRIPLES.iter().map(|batch| ObserveMany(batch)));
    // chela#1168: accepted batches longer than the checkpoint's 1 to 2 events
    ops.extend(QUADS.iter().map(|batch| ObserveMany(batch)));
    ops.extend(QUINTS.iter().map(|batch| ObserveMany(batch)));
    let seed = Outcome::default().word();
    assert_eq!(seed, 0, "default must be the literal Open word");
    let mut visited = HashSet::from([seed]);
    let mut queue = VecDeque::from([seed]);
    let mut phases = HashSet::new();
    while let Some(word) = queue.pop_front() {
        let s = State::decode(word);
        let expected = (s.phase != OPEN).then_some(s.outcome);
        let snapshot = Outcome::from_word(word);
        assert_eq!(super::latched(word), expected, "pure query: {s:?}");
        assert_eq!(snapshot.latched(), expected, "atomic query: {s:?}");
        assert_eq!(snapshot.word(), word, "query changed the word: {s:?}");
        phases.insert((s.phase, s.owner, s.forcing));
        for &op in &ops {
            let (next, reply) = spec_step(s, op);
            let outcome = Outcome::from_word(word);
            let actual = outcome.apply(op);
            assert_eq!(
                (outcome.word(), actual),
                (next.encode(), reply),
                "{s:?} × {op:?}"
            );
            if visited.insert(next.encode()) {
                queue.push_back(next.encode());
                assert!(
                    visited.len() <= 8 * 512 * 512 * 4,
                    "packed state space exceeded"
                );
            }
        }
    }
    for phase in OPEN..=FAILED {
        for forcing in [false, true] {
            assert!(phases.contains(&(phase, true, forcing)));
            // Publishing, Published and Resolved are reachable only after claiming ownership.
            assert_eq!(phases.contains(&(phase, false, forcing)), phase <= LATCHED);
        }
    }
    chela_transport::fprintln!(
        "{} reachable words × {} operations",
        visited.len(),
        ops.len()
    );
}

/// chela#1168 (AC-1168-2): a batch with members outside STOP, WALL and BUDGET latches by the
/// spec "STOP, then WALL, then BUDGET; with none of those, the first member".
#[test]
fn non_cancellation_batches_match_spec() {
    let cases: [(&[T], T); 6] = [
        (&[DELIVERY_FAILED], DELIVERY_FAILED),
        (&[WRITE_FAILED, DELIVERY_FAILED], WRITE_FAILED),
        (&[DELIVERY_FAILED, STOP], STOP),
        (&[STOP, WRITE_FAILED], STOP),
        (&[T::TASK_FAILED, WALL, BUDGET], WALL),
        (&[BUDGET, DELIVERY_FAILED, STOP, WALL], STOP),
    ];
    for (batch, winner) in cases {
        let op = Op::ObserveMany(batch);
        let (expected_state, expected_reply) = spec_step(State::decode(0), op);
        let outcome = Outcome::default();
        let reply = outcome.apply(op);
        assert_eq!(
            (outcome.word(), reply),
            (expected_state.encode(), expected_reply),
            "{batch:?}"
        );
        assert_eq!(reply, Reply::Ok, "{batch:?}");
        assert_eq!(outcome.latched(), Some(winner), "{batch:?}");
        assert_eq!(
            outcome.word(),
            LATCHED | (u64::from(winner.0) << 3),
            "{batch:?}: latched, no owner, no pending"
        );
    }
}

/// chela#1168 (AC-1168-3): DONE inside a longer batch breaks the contract wherever it sits.
#[cfg(debug_assertions)]
#[test]
fn observe_many_with_done_at_any_position_violates_contract() {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    static BATCHES: [[T; 4]; 4] = [
        [DONE, WALL, BUDGET, STOP],
        [STOP, DONE, BUDGET, STOP],
        [STOP, WALL, DONE, STOP],
        [STOP, WALL, BUDGET, DONE],
    ];
    let mut panics = 0;
    for (position, batch) in BATCHES.iter().enumerate() {
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _ = Outcome::default().apply(Op::ObserveMany(batch));
        }));
        let payload = result.expect_err("DONE in a batch must panic in a debug build");
        let text = payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(ToString::to_string))
            .unwrap_or_default();
        assert!(
            text.contains("DONE is only an Admit candidate"),
            "position {position}: {text}"
        );
        panics += 1;
    }
    assert_eq!(panics, 4);
}

#[test]
fn apply_retries_after_contending_writer() {
    let outcome = Outcome::default();
    let contending = spec_step(State::decode(0), Op::Observe(STOP)).0;
    let op = Op::Claim;
    let (expected, reply) = spec_step(contending, op);
    super::CONTENDING_WORD.with(|word| word.set(Some(contending.encode())));
    let actual = outcome.apply(op);
    assert_eq!((outcome.word(), actual), (expected.encode(), reply));
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "DONE is only an Admit candidate")]
fn observe_done_violates_contract() {
    let _ = Outcome::default().apply(Op::Observe(T::DONE));
}

#[test]
fn budget_then_wall_selects_wall_when_open_or_publishing_clean() {
    let sample = Op::ObserveMany(&[BUDGET, WALL]);
    let (latched, reply) = step(0, sample);
    assert_eq!(reply, Reply::Ok);
    assert_eq!(State::decode(latched).outcome.0 & 15, 9);

    let (owned, claim) = step(0, Op::Claim);
    assert_eq!(claim, Reply::Ok);
    let (publishing, admit) = step(owned, Op::Admit(DONE));
    assert_eq!(admit, Reply::Admitted(DONE));
    let (pending, reply) = step(publishing, sample);
    assert_eq!(reply, Reply::Ok);
    assert_eq!(State::decode(pending).outcome, DONE);
    assert_eq!(State::decode(pending).pending.unwrap().0 & 15, 9);
}

#[test]
fn fatal_acceptance_matches_literal_domain() {
    for (kind, code) in all_exit_codes() {
        for reason in 0..=u16::MAX {
            let expected = (matches!(code, 3 | 4 | 5 | 7) && (1..=31).contains(&reason))
                .then_some((code, reason));
            let actual = T::fatal(kind, reason).map(|t| (t.code(), t.reason()));
            assert_eq!(
                actual, expected,
                "fatal domain for {kind:?}, reason {reason}"
            );
        }
    }
}

#[test]
fn a627_new_terminal_values_follow_existing_rows() {
    use Op::*;
    for (value, code, reason) in [(T::TASK_FAILED, 1, 7), (T::USAGE, 2, 8)] {
        assert_eq!(value, literal_terminal(code, reason));
        assert_eq!((value.code(), value.reason()), (code, reason));
        assert!(![DONE, BUDGET, STOP, WALL, DELIVERY_FAILED, WRITE_FAILED].contains(&value));
        assert_ne!(T::TASK_FAILED, T::USAGE);
    }
    for stop_first in [true, false] {
        let (owned, _) = step(0, Claim);
        let (first, second, expected) = if stop_first {
            (Observe(STOP), Admit(T::TASK_FAILED), STOP)
        } else {
            (Admit(T::TASK_FAILED), Observe(STOP), T::TASK_FAILED)
        };
        let (word, _) = step(owned, first);
        let (word, _) = step(word, second);
        assert_eq!(
            step(word, Commit).1,
            Reply::Committed {
                code: expected,
                pending: None
            }
        );
    }
    for (first, second) in [(T::USAGE, WALL), (WALL, T::USAGE)] {
        let (word, _) = step(0, Observe(first));
        assert_eq!(step(word, Observe(second)), (word, Reply::Lost(first)));
    }
}

#[test]
fn terminal_codes_and_reasons_survive_packing_and_arbitration() {
    use Op::*;
    let constants = [
        (T::DONE, 0, 1),
        (T::BUDGET, 6, 2),
        (T::STOP, 8, 3),
        (T::WALL, 9, 4),
        (T::DELIVERY_FAILED, 10, 5),
        (T::WRITE_FAILED, 10, 6),
    ];
    for (kind, _) in FATAL_CODES {
        assert_eq!(T::fatal(kind, 0), None, "invalid reason 0 for {kind:?}");
        assert_eq!(T::fatal(kind, 32), None, "invalid reason 32 for {kind:?}");
    }
    let fatals = FATAL_CODES.into_iter().flat_map(|(kind, code)| {
        (1..=31).map(move |reason| (T::fatal(kind, reason).unwrap(), code, reason))
    });
    for (value, code, reason) in constants.into_iter().chain(fatals) {
        let expected = literal_terminal(code, reason);
        assert_eq!(value, expected, "packed terminal for ({code}, {reason})");
        assert_eq!((value.code(), value.reason()), (code, reason));
        let word = if code == 0 {
            // DONE is legal only as an Admit candidate; publish it before Force.
            let (owned, claim) = step(0, Claim);
            assert_eq!(claim, Reply::Ok);
            let (publishing, admit) = step(owned, Admit(value));
            assert_eq!(admit, Reply::Admitted(expected));
            let (published, commit) = step(publishing, Commit);
            assert_eq!(
                commit,
                Reply::Committed {
                    code: expected,
                    pending: None
                }
            );
            published
        } else {
            let (latched, reply) = step(0, Observe(value));
            assert_eq!(reply, Reply::Ok);
            latched
        };
        assert_eq!(State::decode(word).outcome, expected);
        assert_eq!(step(word, Observe(STOP)), (word, Reply::Lost(expected)));
        let (forced, reply) = step(word, Force);
        assert_eq!(reply, Reply::Forced(expected));
        assert_eq!(step(forced, Observe(STOP)), (forced, Reply::Lost(expected)));
    }
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "DONE is only an Admit candidate")]
fn observe_many_with_done_violates_contract() {
    let _ = Outcome::default().apply(Op::ObserveMany(&[STOP, DONE]));
}

#[test]
fn forced_clean_publication_loses_to_watchdog_code() {
    for pending in [None, Some(T::STOP)] {
        let o = Outcome::default();
        assert_eq!(o.apply(Op::Claim), Reply::Ok);
        assert_eq!(o.apply(Op::Admit(T::DONE)), Reply::Admitted(T::DONE));
        if let Some(code) = pending {
            assert_eq!(o.apply(Op::Observe(code)), Reply::Ok);
        }
        let exit = pending.unwrap_or(T::WALL);
        assert_eq!(o.apply(Op::Force), Reply::Forced(exit));
        assert_eq!(o.apply(Op::Observe(T::WALL)), Reply::Lost(exit));
    }
}
