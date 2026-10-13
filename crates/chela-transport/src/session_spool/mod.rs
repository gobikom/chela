//! chela#651 P1a: session-dir spools, framed input, HMAC authentication, and the
//! always-running input reader.
//!
//! Everything here is **opt-in**: nothing constructs a [`session::SessionSpool`] or
//! parses a framed input line unless the CLI asked for `--session-dir` /
//! `--input-format stream-json`. Plain-line `--interactive` mode never touches this
//! module; its only wire change is the additive envelope `seq`, which the
//! golden-transcript test in this crate pins against the pre-P1a line format.
//!
//! # Ownership map (plan v18.3, "Traced ownership")
//!
//! - seq assignment + spool writes: [`crate::StreamEmitter`] (this crate)
//! - frame parse / MAC verify / epoch fence / bounded ingress: [`input`] (this crate)
//! - reader thread + demux + work queue: [`reader`] (this crate)
//! - `CancellationToken`, interrupt plumbing: chela-kernel
//! - `--detach` bootstrap, `--attach` replay: the `chela` binary crate

pub mod approvals;
pub mod input;
pub mod plans;
pub mod reader;
pub mod session;

/// Line length bound for the input spool (plan 5a): a line over 64 KiB is rejected
/// on length alone, before any parsing or MAC work, so per-line verification cost
/// is O(64 KiB) at most.
pub const INPUT_LINE_MAX_BYTES: usize = 64 * 1024;

/// The input spool fails closed past this size (plan 5a): the kernel first emits
/// `process_end {reason: input_spool_overflow}` and only then takes the terminal
/// path (exit 10).
pub const INPUT_SPOOL_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// The work queue is a bounded FIFO (plan "Demux"): 64 entries, overflow rejected
/// with an ack, never dropped silently.
pub const WORK_QUEUE_CAPACITY: usize = 64;

/// Aggregate bound for `input_rejected` / `attach_rejected` events: at most one
/// of each per second; a pending batch is flushed when the reader exits.
pub const REJECT_AGGREGATE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);
