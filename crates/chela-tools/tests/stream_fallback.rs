//! `AnthropicRuntimeClient::stream`'s non-streaming retry: when the provider does not finish
//! the stream, the client retries the same request without streaming and uses that instead.
//!
//! # Why this needs a socket when the rest of the M3 harness deliberately avoids one
//!
//! The retry lives inside `stream()`, past the point any in-process seam can reach: it needs a
//! first response that ends mid-stream and a second that succeeds. `tests/tool_loop.rs` drives
//! the mapping directly because the mapping is a pure function; this path is not one. A test
//! that only checked the *predicate* would prove the predicate and leave the wiring — which is
//! exactly what regressed — unproven.
//!
//! So: a loopback HTTP server serving two canned responses. No network, no credential, no
//! provider. The cost is one socket and ~200 lines; the alternative is asserting by inspection
//! that a call site is correct, which is what let this break in the first place.
//!
//! # What regressed, and what these two tests pin
//!
//! The retry was gated on `events.iter().any(MessageStop)` — true for the stop the mapper
//! SYNTHESISES as well as for a real one. When an unterminated tool block started being emitted
//! rather than silently dropped (PR #29 review round 1), that synthesis began matching, and a
//! truncated tool-only stream stopped retrying: the half-received JSON became a permanent
//! `ToolUse` in session history. The gate now asks the raw wire events instead.
//!
//! - `a_truncated_stream_falls_back_to_a_non_streaming_request` — the regression.
//! - `a_stream_that_finishes_does_not_pay_for_a_second_request` — the other half, without which
//!   "always retry" would pass the first test while doubling every request we make.
//!
//! # Why the complete-stream case scripts a response it must never need
//!
//! It carries a second canned response the correct code never requests. That looks redundant
//! and is not: without it, an unconditional-retry regression finds the server thread already
//! gone, dies at connection-refused after the client's own retries, and the failure reads as a
//! network problem rather than as "chela made a request it should not have". With it, the
//! second request is answered and the run fails on `request_count`, which says what broke.
//!
//! This was corrected after PR #29 review round 3 pointed out that a disclosure of mine named
//! the count assertion as the kill mechanism when the real one was `ECONNREFUSED` — the claim
//! was written from the test NAME that went red rather than from the failure output. A
//! falsifiability claim that was not itself read off the evidence is the defect this file's
//! subject matter is about, one level up.
//!
//! # What actually makes teardown fast
//!
//! Both tests finish in ~0.01s, and the read timeout is NOT what does that. TWO mechanisms fire
//! in series, sub-millisecond apart:
//!
//! 1. `client` is declared after `server`, so it drops FIRST, tearing down reqwest's connection
//!    pool and closing the socket — the server's blocked read gets an instant EOF and
//!    `serve_connection` returns.
//! 2. The server thread then goes back to `accept` and parks. `CannedServer::drop` is what ends
//!    that: stop flag, then the wake-up connect. Without step 2 the run would still hang after
//!    step 1 had done its work.
//!
//! The 5s read timeout is the secondary bound, for a peer that opens a socket and then says
//! nothing. Proven rather than asserted: review round 4 inverted the drop order and the run went
//! from 0.01s to 5.43s, engaging exactly that timeout.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use chela_kernel::{
    ApiClient, ApiRequest, AssistantEvent, ConversationMessage, LiveSink, LoopConfig,
};
use chela_providers::{AuthSource, Credential};
use chela_tools::AnthropicRuntimeClient;

/// A tool block that starts and delta-streams but never gets its `content_block_stop`, and no
/// `message_stop` — i.e. the provider hung up mid-message.
const TRUNCATED_SSE: &str = concat!(
    "event: content_block_start\n",
    r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_cut","name":"read_file","input":{}}}"#,
    "\n\n",
    "event: content_block_delta\n",
    r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"path\": \"greet"}}"#,
    "\n\n",
);

/// The same message, complete, as the non-streaming endpoint returns it.
const COMPLETE_JSON: &str = concat!(
    r#"{"id":"msg_retry","type":"message","role":"assistant","#,
    r#""content":[{"type":"tool_use","id":"toolu_whole","name":"read_file","input":{"path":"greeting.txt"}}],"#,
    r#""model":"claude-opus-5","stop_reason":"tool_use","stop_sequence":null,"#,
    r#""usage":{"input_tokens":11,"output_tokens":7}}"#,
);

/// A stream that finishes properly, carrying one complete tool call.
const COMPLETE_SSE: &str = concat!(
    "event: content_block_start\n",
    r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_ok","name":"read_file","input":{}}}"#,
    "\n\n",
    "event: content_block_delta\n",
    r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"path\": \"greeting.txt\"}"}}"#,
    "\n\n",
    "event: content_block_stop\n",
    r#"data: {"type":"content_block_stop","index":0}"#,
    "\n\n",
    "event: message_stop\n",
    r#"data: {"type":"message_stop"}"#,
    "\n\n",
);

/// chela#1209 M2: a text block that streams one delta, then the provider hangs up: no
/// `content_block_stop` and no `message_stop`.
const TRUNCATED_TEXT_SSE: &str = concat!(
    "event: message_start\n",
    r#"data: {"type":"message_start","message":{"id":"msg_cut","type":"message","role":"assistant","content":[],"model":"claude-opus-5","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":11,"output_tokens":1}}}"#,
    "\n\n",
    "event: content_block_start\n",
    r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
    "\n\n",
    "event: content_block_delta\n",
    r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"partial"}}"#,
    "\n\n",
);

/// The non-streaming retry's complete text message.
const COMPLETE_TEXT_JSON: &str = concat!(
    r#"{"id":"msg_text","type":"message","role":"assistant","#,
    r#""content":[{"type":"text","text":"final"}],"#,
    r#""model":"claude-opus-5","stop_reason":"end_turn","stop_sequence":null,"#,
    r#""usage":{"input_tokens":11,"output_tokens":2}}"#,
);

/// A loopback server that replies with `responses[n]` to the nth request it receives.
///
/// Counts requests rather than connections: reqwest keeps the connection alive, so the retry
/// usually arrives on the same socket, and counting connections would silently measure the
/// wrong thing.
struct CannedServer {
    port: u16,
    requests: Arc<AtomicUsize>,
    /// How many responses the script holds, so teardown can tell "the server finished its work
    /// and shut down" from "the server should still have been listening".
    scripted: usize,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl CannedServer {
    fn start(responses: Vec<(&'static str, &'static str)>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let requests = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let counter = Arc::clone(&requests);
        let stop_flag = Arc::clone(&stop);
        let scripted = responses.len();

        let handle = std::thread::spawn(move || {
            // One connection at a time is enough: the client is sequential.
            for stream in listener.incoming() {
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { break };
                serve_connection(stream, &responses, &counter);
                if counter.load(Ordering::SeqCst) >= responses.len() {
                    break;
                }
            }
        });

        Self {
            port,
            requests,
            scripted,
            stop,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn request_count(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

impl Drop for CannedServer {
    fn drop(&mut self) {
        // THE STOP FLAG IS NOT BELT-AND-BRACES, it is what makes this test able to fail.
        //
        // The first version had only the wake-up connect below. When the client makes FEWER
        // requests than the script holds — which is exactly what the regression this file
        // guards looks like — the accept loop had not reached its `counter >= len` exit, so it
        // went straight back to `accept`, the wake-up connection carried no request, and
        // `join` blocked forever. Verified the hard way: the mutation run that should have
        // produced a red test hung for seven minutes instead.
        //
        // A test that hangs rather than fails reports nothing, and it hangs precisely in the
        // case it exists to detect. Same shape as the M2 flood test, which is why it is
        // written down rather than just fixed.
        //
        // THE BACKSTOP ITSELF MUST NOT FAIL SILENTLY. The stop flag is only observed after
        // `accept` returns, and the wake-up connect below is the only thing that makes it
        // return. If that connect fails, nothing bounds `accept`, `join` blocks forever, and
        // discarding its error would have made the hang indistinguishable from a slow test —
        // the exact silence this file exists to avoid, reintroduced in the machinery meant to
        // prevent it (PR #29 review round 3).
        //
        // THIS IS A MITIGATION, NOT A FIX, and the distinction belongs here rather than only in
        // a review. The unbounded `accept` wait is still present; what this converts is a SILENT
        // hang into a loud one. The real bound is a job-level timeout, which is chela#36.
        //
        // WHICH CASE ARE WE IN? Warning unconditionally on a failed connect was worse than
        // useless (review round 4): a connect to a still-listening loopback socket essentially
        // always succeeds via the kernel's backlog, without user-space `accept` running at all.
        // So the connect fails only once the listener is ALREADY GONE — the benign case, where
        // no wake-up was needed. The old message fired on every green run while asserting "may
        // still be parked", which is false exactly when it prints. A warning that cries wolf on
        // every pass trains the reader to skim it, and then the one time it is real it is
        // skimmed too: noise is how silence is achieved at scale.
        //
        // The discriminator is the request counter, not `is_finished()`: the counter is
        // incremented before the server thread decides to break, so "served the whole script"
        // is a settled fact rather than a race against thread teardown.
        self.stop.store(true, Ordering::SeqCst);
        let wake_up = TcpStream::connect(("127.0.0.1", self.port));

        if let Some(handle) = self.handle.take() {
            if let Err(error) = wake_up {
                let served = self.requests.load(Ordering::SeqCst);
                if served < self.scripted {
                    // The script was NOT exhausted, so the server should still have been in its
                    // accept loop with the listener open. A refused connect here is unexplained,
                    // and it is the combination under which `join` can block forever.
                    eprintln!(
                        "stream_fallback: wake-up connect to 127.0.0.1:{} failed ({error}) after \
                         only {served}/{} scripted requests — the server should still have been \
                         listening, thread finished = {}. The join below is UNBOUNDED and may \
                         block; see chela#36 for the job-level timeout that would bound it.",
                        self.port,
                        self.scripted,
                        handle.is_finished()
                    );
                }
                // Otherwise: the script ran out, the thread broke out of its loop and dropped
                // the listener, and the connect had nothing to wake. Expected — say nothing.
            }

            // A panicked server thread otherwise reports nothing: the test asserts on the
            // request count, which a dead server simply stops incrementing.
            if let Err(panic) = handle.join() {
                let reason = panic
                    .downcast_ref::<&str>()
                    .map(std::string::ToString::to_string)
                    .or_else(|| panic.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "<non-string panic payload>".to_string());
                eprintln!("stream_fallback: the canned server thread PANICKED: {reason}");
            }
        }
    }
}

fn serve_connection(
    mut stream: TcpStream,
    responses: &[(&'static str, &'static str)],
    counter: &Arc<AtomicUsize>,
) {
    loop {
        let Some(()) = read_one_request(&mut stream) else {
            return;
        };
        let index = counter.fetch_add(1, Ordering::SeqCst);
        let Some((content_type, body)) = responses.get(index) else {
            // More requests than the script has answers for. Closing the socket surfaces as a
            // client error rather than as a hang, which is what a test wants.
            let _ = stream.shutdown(Shutdown::Both);
            return;
        };

        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\
             connection: keep-alive\r\n\r\n{body}",
            body.len()
        );
        if stream.write_all(response.as_bytes()).is_err() || stream.flush().is_err() {
            return;
        }
        if index + 1 >= responses.len() {
            return;
        }
    }
}

/// Read one HTTP request off `stream`, headers and body. Returns `None` at EOF.
///
/// The body has to be consumed even though nothing inspects it: leaving it buffered makes the
/// next `read_one_request` on a keep-alive connection parse the leftovers as a request line.
fn read_one_request(stream: &mut TcpStream) -> Option<()> {
    // Bounded so a peer that opens a socket and says nothing cannot park this thread, and
    // mirrored on the write side for a client that stops reading mid-response once the socket
    // buffer fills. A failure to SET either bound is reported rather than collapsed into "no
    // request": it leaves this thread unbounded, which is the condition the whole file is
    // about, and `?` alone would have hidden it behind an ordinary end-of-stream.
    for (label, outcome) in [
        (
            "read",
            stream.set_read_timeout(Some(std::time::Duration::from_secs(5))),
        ),
        (
            "write",
            stream.set_write_timeout(Some(std::time::Duration::from_secs(5))),
        ),
    ] {
        if let Err(error) = outcome {
            eprintln!(
                "stream_fallback: could not set the socket {label} timeout ({error}) — this \
                 server thread is now unbounded on {label}s"
            );
            return None;
        }
    }
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut content_length = 0usize;
    let mut saw_request_line = false;

    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return saw_request_line.then_some(());
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        saw_request_line = true;
        if let Some(value) = trimmed
            .strip_prefix("content-length:")
            .or_else(|| trimmed.strip_prefix("Content-Length:"))
        {
            content_length = value.trim().parse().ok()?;
        }
    }

    if content_length > 0 {
        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body).ok()?;
    }
    Some(())
}

fn runtime_client(server: &CannedServer) -> AnthropicRuntimeClient {
    AnthropicRuntimeClient::with_auth(
        AuthSource::ApiKey(Credential::new("test-key-not-a-credential")),
        "claude-opus-5",
        LoopConfig::default(),
        BTreeSet::from(["read_file".to_string()]),
    )
    .expect("runtime client")
    .with_base_url(server.base_url())
}

fn one_turn_request() -> ApiRequest {
    ApiRequest {
        system_prompt: vec!["integration".to_string()],
        task_state: None,
        ledger_block: None,
        turn_skill: None,
        messages: vec![ConversationMessage::user_text("read the greeting")],
    }
}

fn tool_uses(events: &[AssistantEvent]) -> Vec<(&str, &str)> {
    events
        .iter()
        .filter_map(|event| match event {
            AssistantEvent::ToolUse { id, input, .. } => Some((id.as_str(), input.as_str())),
            _ => None,
        })
        .collect()
}

#[test]
fn a_truncated_stream_falls_back_to_a_non_streaming_request() {
    let server = CannedServer::start(vec![
        ("text/event-stream", TRUNCATED_SSE),
        ("application/json", COMPLETE_JSON),
    ]);
    let mut client = runtime_client(&server);

    let events = client
        .stream(one_turn_request())
        .expect("a truncated stream must be recovered, not surfaced as a failure");

    assert_eq!(
        server.request_count(),
        2,
        "the client must have retried without streaming"
    );

    // The decisive assertion: the tool call we keep is the COMPLETE one from the retry, not the
    // half-received `toolu_cut` the truncated stream produced. Before the gate was fixed this
    // returned `toolu_cut` with input `{"path": "greet` — permanently, into session history.
    let calls = tool_uses(&events.events);
    assert_eq!(calls.len(), 1, "exactly one tool call survives: {calls:?}");
    assert_eq!(calls[0].0, "toolu_whole", "kept the truncated call instead");
    assert_eq!(calls[0].1, r#"{"path":"greeting.txt"}"#);
    assert!(
        !calls[0].1.contains("greet\""),
        "half-received JSON reached the caller: {}",
        calls[0].1
    );
}

#[test]
fn a_stream_that_finishes_does_not_pay_for_a_second_request() {
    // The other half of the gate. Without this, "retry unconditionally" would satisfy the test
    // above while doubling every request chela makes and discarding every streamed turn.
    // The second entry must never be reached. It exists so that a regression asking for it
    // gets ANSWERED and fails on the count assertion below, instead of dying at
    // connection-refused against a server thread that has already exited.
    let server = CannedServer::start(vec![
        ("text/event-stream", COMPLETE_SSE),
        ("application/json", COMPLETE_JSON),
    ]);
    let mut client = runtime_client(&server);

    let events = client
        .stream(one_turn_request())
        .expect("a complete stream must be used as-is");

    assert_eq!(
        server.request_count(),
        1,
        "a finished stream must not trigger the non-streaming retry"
    );
    let calls = tool_uses(&events.events);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "toolu_ok");
    assert_eq!(calls[0].1, r#"{"path": "greeting.txt"}"#);
}

/// Records one `stream_live` call's sink traffic in order.
#[derive(Default)]
struct Rec(Vec<String>);
impl LiveSink for Rec {
    fn delta(&mut self, text: &str) {
        self.0.push(format!("d:{text}"));
    }
    fn discard(&mut self) {
        self.0.push("discard".to_string());
    }
    fn boundary(&mut self) {
        self.0.push("boundary".to_string());
    }
}

/// chela#1209 M2: Anthropic `stream_live` hands the truncated stream's text to the sink, then
/// abandons it exactly once before the non-streaming retry, whose text is what the call keeps.
#[test]
fn a_truncated_stream_abandons_its_live_text_once() {
    let server = CannedServer::start(vec![
        ("text/event-stream", TRUNCATED_TEXT_SSE),
        ("application/json", COMPLETE_TEXT_JSON),
    ]);
    let mut client = runtime_client(&server);
    let mut rec = Rec::default();

    let outcome = client
        .stream_live(one_turn_request(), &mut rec)
        .expect("a truncated stream must be recovered");

    assert_eq!(rec.0, ["d:partial", "discard"]);
    assert_eq!(server.request_count(), 2);
    let text: String = outcome
        .events
        .iter()
        .filter_map(|event| match event {
            AssistantEvent::TextDelta(text) => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(text, "final");
}
