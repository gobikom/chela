//! chela#386: `tool_progress` through the real executor and the real bash capture loop.
//!
//! Its own test binary: the session interrupt token is process-wide (first install wins), so
//! every test here takes one lock and resets it.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use chela_kernel::interrupt::{install_session_token, CancellationToken};
use chela_kernel::ToolExecutor;
use chela_tools::bash_progress::ProgressSink;
use chela_tools::ChelaToolExecutor;

fn lock() -> (MutexGuard<'static, ()>, CancellationToken) {
    static LOCK: Mutex<()> = Mutex::new(());
    static TOKEN: OnceLock<CancellationToken> = OnceLock::new();
    let guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let token = TOKEN.get_or_init(CancellationToken::new).clone();
    assert!(install_session_token(&token), "one token per binary");
    token.reset();
    (guard, token)
}

type Seen = Arc<Mutex<Vec<(String, String, Instant)>>>;

fn collecting() -> (ProgressSink, Seen) {
    let seen: Seen = Arc::default();
    let into = seen.clone();
    let sink: ProgressSink = Arc::new(move |id, chunk| {
        into.lock()
            .unwrap()
            .push((id.to_string(), chunk.to_string(), Instant::now()));
    });
    (sink, seen)
}

fn run(sink: Option<ProgressSink>, id: &str, command: &str, timeout_ms: u64) -> (String, Duration) {
    let mut executor = ChelaToolExecutor::new();
    if let Some(sink) = sink {
        executor = executor.with_progress_sink(sink);
    }
    let input = serde_json::json!({ "command": command, "timeout": timeout_ms }).to_string();
    let started = Instant::now();
    let result = executor.execute_call(id, "bash", &input);
    (format!("{result:?}"), started.elapsed())
}

/// A command that prints a line a second for 3 s.
const TICKER: &str = "for i in 1 2 3; do echo line-$i; sleep 1; done; echo done";

#[test]
fn a_running_command_emits_progress_then_the_normal_result() {
    let (_lock, _token) = lock();
    let (sink, seen) = collecting();
    let (result, _) = run(Some(sink), "call-7", TICKER, 20_000);
    assert!(
        result.contains("line-1") && result.contains("done"),
        "{result}"
    );
    let seen = seen.lock().unwrap();
    assert!(seen.len() >= 2, "{seen:?}");
    assert!(seen.iter().all(|(id, _, _)| id == "call-7"));
    assert_eq!(seen[0].1, "line-1");
    assert!(
        seen.iter().all(|(_, chunk, _)| chunk.lines().count() <= 3),
        "{seen:?}"
    );
}

#[test]
fn the_final_result_is_identical_with_and_without_the_sink() {
    let (_lock, _token) = lock();
    let (sink, _seen) = collecting();
    let command = "printf 'a\\nb\\n'; sleep 1.2; printf 'c\\n'; echo err >&2; exit 3";
    let (with, _) = run(Some(sink), "c1", command, 20_000);
    let (without, _) = run(None, "c1", command, 20_000);
    assert_eq!(with, without);
}

#[test]
fn no_sink_means_no_progress_and_a_sink_ignores_other_tools() {
    let (_lock, _token) = lock();
    let (sink, seen) = collecting();
    let mut executor = ChelaToolExecutor::new().with_progress_sink(sink);
    let input = serde_json::json!({"path": "/nonexistent-progress-test"}).to_string();
    let _ = executor.execute_call("c2", "read_file", &input);
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn a_timeout_kills_the_command_as_without_the_flag() {
    let (_lock, _token) = lock();
    let (sink, seen) = collecting();
    let command = "echo started; sleep 1.1; echo two; sleep 1.1; echo three; sleep 30";
    let (with, took) = run(Some(sink), "c3", command, 3_500);
    let (without, base) = run(None, "c3", command, 3_500);
    assert_eq!(with, without);
    assert!(
        with.contains("timeout") || with.contains("exceeded"),
        "{with}"
    );
    assert!(took < Duration::from_secs(8), "{took:?} vs {base:?}");
    assert!(!seen.lock().unwrap().is_empty());
}

#[test]
fn the_output_cap_ends_the_command_as_without_the_flag() {
    let (_lock, _token) = lock();
    let (sink, _seen) = collecting();
    let command = "yes progress-line | head -c 12000000";
    let (with, took) = run(Some(sink), "c4", command, 60_000);
    let (without, _) = run(None, "c4", command, 60_000);
    for result in [&with, &without] {
        assert!(
            result.contains("output exceeded"),
            "{}",
            &result[..result.len().min(400)]
        );
    }
    assert!(took < Duration::from_secs(30), "{took:?}");
}

#[test]
fn an_interrupt_ends_the_command_as_without_the_flag() {
    let (_lock, token) = lock();
    let (sink, seen) = collecting();
    let cancel = token.clone();
    let seen_for_canceller = seen.clone();
    let canceller = std::thread::spawn(move || {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            if !seen_for_canceller.lock().unwrap().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        cancel.cancel();
    });
    let (with, took) = run(
        Some(sink),
        "c5",
        "echo up; sleep 1.2; echo up2; sleep 1.2; echo up3; sleep 30",
        60_000,
    );
    canceller.join().unwrap();
    token.reset();
    assert!(with.contains("nterrupted"), "{with}");
    assert!(took < Duration::from_secs(10), "{took:?}");
    assert!(
        !seen.lock().unwrap().is_empty(),
        "the interrupt waited for a chunk"
    );
}

#[test]
fn a_slow_sink_does_not_delay_the_command_or_the_result() {
    let (_lock, _token) = lock();
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let slow: ProgressSink = Arc::new(move |_, _| {
        counted.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_secs(20));
    });
    let (_, base) = run(None, "c6", TICKER, 20_000);
    let (_, slowed) = run(Some(slow), "c6", TICKER, 20_000);
    assert!(
        slowed < base + Duration::from_secs(2),
        "slow sink: {slowed:?}, no sink: {base:?}"
    );
    assert!(calls.load(Ordering::SeqCst) >= 1);
}

#[test]
fn nothing_is_delivered_after_the_result() {
    let (_lock, _token) = lock();
    let (sink, seen) = collecting();
    let (_, _) = run(Some(sink), "c7", TICKER, 20_000);
    let at_return = seen.lock().unwrap().len();
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(seen.lock().unwrap().len(), at_return);
}

#[test]
fn concurrent_calls_keep_their_own_ids_and_buffers() {
    let (_lock, _token) = lock();
    let (sink, seen) = collecting();
    let handles: Vec<_> = ["x1", "x2", "x3"]
        .into_iter()
        .map(|id| {
            let sink = sink.clone();
            std::thread::spawn(move || {
                let command = format!("for i in 1 2; do echo {id}-$i; sleep 1; done");
                run(Some(sink), id, &command, 20_000);
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    let seen = seen.lock().unwrap();
    assert!(seen.len() >= 3, "{seen:?}");
    for (id, chunk, _) in seen.iter() {
        assert!(
            chunk.lines().all(|l| l.starts_with(id.as_str())),
            "{id}: {chunk}"
        );
    }
}

#[test]
fn a_secret_and_a_key_block_never_reach_a_chunk() {
    let (_lock, _token) = lock();
    let (sink, seen) = collecting();
    let secret = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
    let command = format!(
        "echo b1; sleep 1.2; echo b2; sleep 1.2; echo token {secret}; echo err-{secret} >&2; sleep 1.2; \
         echo '-----BEGIN RSA PRIVATE KEY-----'; echo MIIEowIBAAKCAQEAxxxx; sleep 1.2; echo after"
    );
    let (result, _) = run(Some(sink), "c8", &command, 20_000);
    assert!(result.contains("after"), "{result}");
    let seen = seen.lock().unwrap();
    assert!(!seen.is_empty());
    for (_, chunk, _) in seen.iter() {
        assert!(!chunk.contains("0123456789abcdef"), "{chunk}");
        assert!(
            !chunk.contains("MIIEow") && !chunk.contains("BEGIN"),
            "{chunk}"
        );
    }
}

// ---- round 2 (#411): the chunk is read back from the same pipeline as the final result ----

fn run_redacted(command: &str, id: &str) -> (String, Vec<String>) {
    use chela_context::redactor::SecretRedactor;
    let redactor = SecretRedactor::new(&std::collections::HashMap::new());
    let (sink, seen) = collecting();
    let mut executor = ChelaToolExecutor::new()
        .with_redactor(redactor.clone())
        .with_progress_sink(sink);
    let input = serde_json::json!({ "command": command, "timeout": 30_000 }).to_string();
    let result = executor.execute_call(id, "bash", &input);
    let output = result.unwrap_or_else(|error| format!("{error:?}"));
    let wire = redactor.redact_for_display_json(&output);
    let chunks = seen.lock().unwrap().iter().map(|s| s.1.clone()).collect();
    (wire, chunks)
}

/// A canary the final `tool_result` masks (an 8-char window of it is gone from the wire
/// output) must not be in any chunk.
fn assert_no_leak(wire: &str, chunks: &[String], canary: &str) {
    let all = chunks.join("\u{1}");
    let mut masked = 0;
    for window in canary.as_bytes().windows(8) {
        let window = std::str::from_utf8(window).unwrap();
        if wire.contains(window) {
            continue;
        }
        masked += 1;
        assert!(
            !all.contains(window),
            "{window:?} is masked in {wire:?} but in {chunks:?}"
        );
    }
    assert!(masked > 0, "the final did not mask the canary: {wire}");
}

/// C1 (round 1): a multibyte line over 4 KiB panicked out of `execute_call`.
#[test]
fn multibyte_output_over_4_kib_neither_panics_nor_changes_the_result() {
    let (_lock, _token) = lock();
    let (sink, _seen) = collecting();
    let command = "for i in $(seq 1 2500); do printf 'é'; done; echo; sleep 1.2; \
                   for i in $(seq 1 1500); do printf 'ก'; done; echo; sleep 1.2; echo end";
    let (with, _) = run(Some(sink), "c9", command, 30_000);
    let (without, _) = run(None, "c9", command, 30_000);
    assert_eq!(with, without);
    assert!(with.contains("end"), "{with}");
}

#[test]
fn a_zero_width_private_key_marker_is_not_streamed() {
    let (_lock, _token) = lock();
    let command = "printf 'start\\n-----BE\\xe2\\x80\\x8bGIN PRIVATE KEY-----\\n\
                   MIIEowIBAAKCAQEAcanaryBodyLine01\\nMIIEowIBAAKCAQEAcanaryBodyLine02\\n\
                   -----END PRIVATE KEY-----\\n'; sleep 1.3; echo x; sleep 1.3; echo y; sleep 1.3; echo z";
    let (wire, chunks) = run_redacted(command, "c10");
    assert!(!chunks.is_empty(), "progress should have started");
    assert_no_leak(&wire, &chunks, "MIIEowIBAAKCAQEAcanaryBodyLine01");
    assert_no_leak(&wire, &chunks, "MIIEowIBAAKCAQEAcanaryBodyLine02");
}

#[test]
fn a_private_key_split_across_the_streams_is_not_streamed() {
    let (_lock, _token) = lock();
    let command = "echo start; echo '-----BEGIN PRIVATE KEY-----'; \
                   echo MIIEowIBAAKCAQEAsplitBodyLine0001 >&2; sleep 1.3; \
                   echo MIIEowIBAAKCAQEAsplitBodyLine0002 >&2; sleep 1.3; echo y; sleep 1.3; echo z";
    let (wire, chunks) = run_redacted(command, "c11");
    assert_no_leak(&wire, &chunks, "MIIEowIBAAKCAQEAsplitBodyLine0001");
    assert_no_leak(&wire, &chunks, "MIIEowIBAAKCAQEAsplitBodyLine0002");
}

#[test]
fn a_multi_line_quoted_value_is_not_streamed() {
    let (_lock, _token) = lock();
    let command = "printf 'DB_PASSWORD=\"abc123Xq\\ncorrect-horse-battery-staple-9X\"\\n'; \
                   sleep 1.3; echo x; sleep 1.3; echo y; sleep 1.3; echo z";
    let (wire, chunks) = run_redacted(command, "c12");
    assert_no_leak(&wire, &chunks, "correct-horse-battery-staple-9X");
    assert_no_leak(&wire, &chunks, "abc123Xq");
}

/// B Medium (round 1): a sink call already past the closed check finished after the result.
#[test]
fn no_delivery_finishes_after_the_call_returns() {
    let (_lock, _token) = lock();
    let ends: Arc<Mutex<Vec<Instant>>> = Arc::default();
    let into = ends.clone();
    let sink: ProgressSink = Arc::new(move |_, _| {
        std::thread::sleep(Duration::from_millis(150));
        into.lock().unwrap().push(Instant::now());
    });
    let command = "echo a; sleep 1.1; echo b; sleep 1.1; echo c; sleep 1.1; echo d";
    let mut executor = ChelaToolExecutor::new().with_progress_sink(sink);
    let input = serde_json::json!({ "command": command, "timeout": 30_000 }).to_string();
    let _ = executor.execute_call("c13", "bash", &input);
    let returned = Instant::now();
    std::thread::sleep(Duration::from_millis(500));
    let ends = ends.lock().unwrap();
    assert!(!ends.is_empty());
    assert!(
        ends.iter().all(|at| *at <= returned),
        "a delivery ended after the return"
    );
}
