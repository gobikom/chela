//! One-word outcome arbitration for a bounded one-shot.
use chela_transport::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering::*};

const OPEN: u64 = 0;
const COMMITTED: u64 = 1;
const PUBLISHING: u64 = 2;
const PUBLISHED: u64 = 3;
const RESOLVED: u64 = 4;
const OWNER: u64 = 1 << 32;
const FORCING: u64 = 1 << 33;
const PACKED: u64 = 0x1ff;
const PENDING: u32 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Terminal(u16);

impl Terminal {
    pub const DONE: Self = Self::new(0, 1);
    pub const BUDGET: Self = Self::new(6, 2);
    pub const STOP: Self = Self::new(8, 3);
    pub const WALL: Self = Self::new(9, 4);
    pub const DELIVERY_FAILED: Self = Self::new(10, 5);
    pub const WRITE_FAILED: Self = Self::new(10, 6);
    pub const TASK_FAILED: Self = Self::new(1, 7);
    pub const USAGE: Self = Self::new(2, 8);
    pub const INTERNAL: Self = Self::new(10, 10);

    const fn new(code: u16, reason: u16) -> Self {
        Self(code | (reason << 4))
    }

    /// Fatal exit codes from `chela-transport/src/lib.rs:666–676`.
    /// The caller supplies a nonzero, five-bit stable reason identifier.
    pub fn fatal(code: ExitCode, reason: u16) -> Option<Self> {
        (matches!(
            code,
            ExitCode::ProviderAuth
                | ExitCode::ContextExhausted
                | ExitCode::Migrated
                | ExitCode::Blocked
        ) && (1..=31).contains(&reason))
        .then(|| Self::new(code.code() as u16, reason))
    }

    pub fn reason(self) -> u16 {
        self.0 >> 4
    }

    pub fn code(self) -> u16 {
        self.0 & 15
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Op {
    Observe(Terminal),
    ObserveMany(&'static [Terminal]),
    Claim,
    Admit(Terminal),
    Commit,
    Fail,
    Force,
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    Ok,
    Lost(Terminal),
    InProgress,
    Final(Terminal),
    Admitted(Terminal),
    Committed {
        code: Terminal,
        pending: Option<Terminal>,
    },
    Forced(Terminal),
}

fn phase(word: u64) -> u64 {
    word & 7
}
fn terminal(word: u64) -> Terminal {
    Terminal(((word >> 3) & PACKED) as u16)
}
fn pending(word: u64) -> Option<Terminal> {
    let bits = (word >> PENDING) & PACKED;
    (bits != 0).then_some(Terminal(bits as u16))
}
fn with_outcome(word: u64, phase: u64, terminal: Terminal) -> u64 {
    (word & OWNER) | phase | (u64::from(terminal.0) << 3)
}

pub(crate) fn latched(word: u64) -> Option<Terminal> {
    (phase(word) != OPEN).then(|| terminal(word))
}

pub(crate) fn stage_two(word: u64) -> Terminal {
    match phase(word) {
        OPEN => Terminal::WALL,
        PUBLISHING if terminal(word).code() == 0 => pending(word).unwrap_or(Terminal::WALL),
        _ => terminal(word),
    }
}

pub(crate) fn step(word: u64, op: Op) -> (u64, Reply) {
    use Op::*;
    if let ObserveMany(events) = op {
        // T1e: max_by_key on reversed input preserves the first equal-priority event.
        return events
            .iter()
            .rev()
            .max_by_key(|event| match event.code() {
                8 => 3,
                9 => 2,
                6 => 1,
                _ => 0,
            })
            .map_or((word, Reply::Ok), |event| step(word, Observe(*event)));
    }
    let current = terminal(word);
    let owner = word & OWNER != 0;
    if matches!(op, Force) {
        // T6
        return (word | FORCING, Reply::Forced(stage_two(word)));
    }
    if word & FORCING != 0 {
        let forced = stage_two(word);
        return (
            word,
            if matches!(op, Observe(_)) {
                Reply::Lost(forced)
            } else {
                Reply::Forced(forced)
            },
        );
    }
    match (op, phase(word)) {
        (Observe(event), OPEN) => (with_outcome(word, COMMITTED, event), Reply::Ok), // T1a
        (Observe(event), PUBLISHING)
            if current.code() == 0
                && pending(word).is_none()
                && matches!(event.code(), 6 | 8 | 9) =>
        {
            (word | (u64::from(event.0) << PENDING), Reply::Ok) // T1c
        }
        (Observe(_), _) => (word, Reply::Lost(current)), // T1b/d
        (Claim, OPEN | COMMITTED) if !owner => (word | OWNER, Reply::Ok), // T2a
        (Claim, PUBLISHED | RESOLVED) => (word, Reply::Final(current)), // T2c
        (Admit(candidate), phase @ (OPEN | COMMITTED)) if owner => {
            // T3
            let code = if phase == OPEN { candidate } else { current };
            (with_outcome(word, PUBLISHING, code), Reply::Admitted(code))
        }
        (Commit, PUBLISHING) if owner => (
            with_outcome(word, PUBLISHED, current),
            Reply::Committed {
                code: current,
                pending: pending(word),
            },
        ), // T4
        (Fail, PUBLISHING) if owner => {
            // T5
            let code = if current.code() == 0 {
                pending(word).unwrap_or(Terminal::WRITE_FAILED)
            } else {
                current
            };
            (with_outcome(word, RESOLVED, code), Reply::Final(code))
        }
        // Only Claim uses InProgress as a contention reply. Owner operations
        // reaching this fallback violate their caller precondition.
        _ => (word, Reply::InProgress),
    }
}

#[cfg(test)]
thread_local! {
    static CONTENDING_WORD: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
type CommitProbe = Box<dyn Fn() + Send + Sync>;

#[derive(Default)]
pub(crate) struct Outcome(AtomicU64, #[cfg(test)] std::sync::OnceLock<CommitProbe>);

impl Outcome {
    #[cfg(test)]
    fn from_word(word: u64) -> Self {
        Self(AtomicU64::new(word), Default::default())
    }

    #[cfg(test)]
    pub(crate) fn before_commit(&self, probe: impl Fn() + Send + Sync + 'static) {
        assert!(self.1.set(Box::new(probe)).is_ok());
    }

    #[cfg(test)]
    pub(crate) fn word(&self) -> u64 {
        self.0.load(Acquire)
    }

    pub fn latched(&self) -> Option<Terminal> {
        latched(self.0.load(Acquire))
    }

    pub fn apply(&self, op: Op) -> Reply {
        #[cfg(test)]
        if matches!(op, Op::Commit) {
            if let Some(probe) = self.1.get() {
                probe();
            }
        }
        debug_assert!(
            match op {
                Op::Observe(t) => t != Terminal::DONE,
                Op::ObserveMany(ts) => !ts.contains(&Terminal::DONE),
                _ => true,
            },
            "DONE is only an Admit candidate"
        );
        let mut prior = self.0.load(Acquire);
        loop {
            #[cfg(test)]
            if let Some(contending) = CONTENDING_WORD.with(std::cell::Cell::take) {
                self.0.store(contending, Release);
            }
            let next = step(prior, op).0;
            match self.0.compare_exchange(prior, next, AcqRel, Acquire) {
                Ok(_) => break,
                Err(word) => prior = word,
            }
        }
        step(prior, op).1
    }
}

#[cfg(test)]
mod spec_tests;
