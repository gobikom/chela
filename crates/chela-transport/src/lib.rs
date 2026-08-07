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

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// Heartbeat cadence. The bench stall detector measures chela by the same rules it
/// measured the baselines, and its threshold is 35s — so 30s leaves headroom for a
/// scheduling hiccup without tripping it (approved plan, M4/AC7).
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// ARI stream events.
///
/// `#[non_exhaustive]`: additive variants must not break consumers (binding requirement
/// from the plan's "v1/v2 design inputs" §1). v1/v2 add `thinking`, `policy_block`,
/// `approval_request`, `compact`, and `message_in`; a consumer matching on this enum must
/// carry a wildcard arm, and a consumer *parsing* the wire format must tolerate an
/// unrecognised `type` rather than failing the stream.
///
/// v0 emits the seven variants below. The others are named in design §7 and are absent
/// here rather than stubbed, so nothing claims support it does not have.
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
    },
    ToolResult {
        id: String,
        /// Already rendered by chela-context. Not truncated here.
        output: String,
        is_error: bool,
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
    Message {
        text: String,
    },
    Heartbeat {
        ts: u64,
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
    },
    Error {
        code: String,
        fatal: bool,
        message: String,
    },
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
    Internal = 10,
}

impl ExitCode {
    #[must_use]
    pub fn code(self) -> i32 {
        self as i32
    }
}

/// Serialises events as newline-delimited JSON to a shared sink.
///
/// Cloneable and thread-safe so the heartbeat thread and the main turn can write to the
/// same stdout without interleaving a partial line.
#[derive(Clone)]
pub struct StreamEmitter {
    sink: Arc<Mutex<Box<dyn Write + Send>>>,
    /// Set when any emit failed for a reason other than the consumer going away.
    ///
    /// Exists because `emit_lossy` used to discard the `Result` while the caller derived its
    /// exit code purely from the logical outcome — so a genuinely completed turn could exit 0
    /// with the consumer's stdout never having received `turn_end`. For a binary whose entire
    /// contract is NDJSON on stdout, exit 0 has to mean the stream was DELIVERED, not that the
    /// turn logically succeeded.
    delivery_failed: Arc<AtomicBool>,
}

impl StreamEmitter {
    #[must_use]
    pub fn new(sink: Box<dyn Write + Send>) -> Self {
        Self {
            sink: Arc::new(Mutex::new(sink)),
            delivery_failed: Arc::new(AtomicBool::new(false)),
        }
    }

    #[must_use]
    pub fn stdout() -> Self {
        Self::new(Box::new(io::stdout()))
    }

    /// Write one event as a single line and flush.
    ///
    /// # Errors
    /// Returns the underlying I/O error. Flushing per line is required, not an
    /// optimisation choice: a consumer tailing the stream to detect a stall cannot
    /// distinguish "no events yet" from "events buffered in our process".
    pub fn emit(&self, event: &Event) -> io::Result<()> {
        // Serialise before taking the lock so a serialisation failure cannot poison it.
        let mut line = serde_json::to_string(event)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        line.push('\n');

        let mut sink = self
            .sink
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sink.write_all(line.as_bytes())?;
        sink.flush()
    }

    /// Emit, recording any failure that is not the consumer going away.
    ///
    /// A broken pipe is deliberately NOT a delivery failure: the consumer chose to stop
    /// reading (`| head` is the ordinary case), and failing the process for that would break
    /// normal use. Every other error — ENOSPC, EIO, a closed file descriptor — means the
    /// stream did not reach the consumer, and the caller must not report success. Check
    /// [`Self::delivery_failed`] before returning a success code.
    pub fn emit_lossy(&self, event: &Event) {
        match self.emit(event) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
            Err(error) => {
                eprintln!("chela: failed to emit event: {error}");
                self.delivery_failed.store(true, Ordering::Relaxed);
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
        self.delivery_failed.store(true, Ordering::Relaxed);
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
                    let context_pct = if raw == 0 { None } else { Some(raw) };
                    emitter.emit_lossy(&Event::Heartbeat {
                        ts: unix_now(),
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
                eprintln!("chela: the heartbeat thread panicked; the stream may be incomplete");
                self.emitter.note_delivery_failure();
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

#[cfg(test)]
mod tests {
    use super::{Event, ExitCode, StreamEmitter, HEARTBEAT_INTERVAL};
    use std::io::Write;
    use std::sync::atomic::AtomicU8;
    use std::sync::{Arc, Mutex};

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

    fn emitter() -> (StreamEmitter, Recorder) {
        let recorder = Recorder::default();
        (StreamEmitter::new(Box::new(recorder.clone())), recorder)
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
    fn every_event_carries_a_snake_case_type_tag() {
        let (emitter, recorder) = emitter();
        let events = [
            Event::TurnStart { turn: 1 },
            Event::ToolCall {
                id: "t1".to_string(),
                name: "read_file".to_string(),
                input: "{}".to_string(),
            },
            Event::ToolResult {
                id: "t1".to_string(),
                output: "contents".to_string(),
                is_error: false,
            },
            Event::PolicyBlock {
                policy_id: "headless".to_string(),
                reason: "bash is not permitted".to_string(),
            },
            Event::Message {
                text: "hi".to_string(),
            },
            Event::Heartbeat {
                ts: 1,
                context_pct: Some(12),
            },
            Event::TurnEnd {
                stop_reason: "done".to_string(),
                cost_usd: Some(0.01),
                context_exhausted: false,
            },
            Event::Error {
                code: "provider_auth".to_string(),
                fatal: true,
                message: "no credential".to_string(),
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
                ts: 7,
                context_pct: None,
            })
            .expect("emit");
        emitter
            .emit(&Event::TurnEnd {
                stop_reason: "done".to_string(),
                cost_usd: None,
                context_exhausted: false,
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
        let emitter = StreamEmitter::new(Box::new(FullSink));
        assert!(!emitter.delivery_failed(), "clean before any emit");

        emitter.emit_lossy(&Event::TurnEnd {
            stop_reason: "done".to_string(),
            cost_usd: None,
            context_exhausted: false,
        });

        assert!(
            emitter.delivery_failed(),
            "an ENOSPC write must be recorded as a delivery failure"
        );
    }

    #[test]
    fn a_broken_pipe_is_not_a_delivery_failure() {
        // The consumer chose to stop reading — `| head` is the ordinary case. Failing the
        // process for that would break normal use.
        let emitter = StreamEmitter::new(Box::new(BrokenSink));
        emitter.emit_lossy(&Event::Message {
            text: "x".to_string(),
        });
        assert!(!emitter.delivery_failed());
    }

    #[test]
    fn delivery_state_is_shared_across_clones() {
        // The heartbeat thread holds a clone; a failure there must be visible to the caller
        // that decides the exit code.
        let emitter = StreamEmitter::new(Box::new(FullSink));
        let clone = emitter.clone();
        clone.emit_lossy(&Event::Heartbeat {
            ts: 1,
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
}
