//! chela#386: the live, redacted tail of a running `bash` call, for the `tool_progress` event.
//!
//! Invariant: no byte the final redacted `tool_result` output would mask is ever handed to the
//! sink, and enabling progress never changes the child's lifecycle or the final output. Three
//! rules carry it:
//!
//! * Whole lines only, redacted by [`StreamingRedactor`] (the K1 `message_delta` rule: every
//!   handed-out byte is a prefix of `redact_for_display(<everything seen>)`), one per stream
//!   because the final output redacts stdout and stderr separately.
//! * Fail closed: a lane stops for good on a `-----BEGIN` line, an overlong line, a redactor
//!   latch, or more than [`LANE_RAW_CAP`] bytes (which also bounds the redaction cost: the work
//!   runs at most once per [`MIN_INTERVAL`], over at most that many bytes per stream).
//! * Off the capture loop: the loop only appends to a buffer; the sink runs on its own thread
//!   (no pipe fds), fed through a bounded channel that drops when full.

use chela_context::redactor::{SecretRedactor, StreamingRedactor};
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// `(call id, redacted chunk)`. Must not block the caller for long; it runs on its own thread.
pub type ProgressSink = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// At most one event per call in this window.
pub const MIN_INTERVAL: Duration = Duration::from_secs(1);
/// A chunk is at most this long, cut on a char boundary after redaction.
pub const MAX_CHUNK_BYTES: usize = 1024;
const TAIL_LINES: usize = 3;
/// Raw bytes one stream may feed before its progress stops (the final result still arrives).
const LANE_RAW_CAP: usize = 256 * 1024;
/// A line longer than this without a newline stops its stream's progress.
const LINE_CAP: usize = 64 * 1024;
const QUEUE: usize = 8;

/// Which pipe a read came from.
#[derive(Clone, Copy, Debug)]
pub enum Stream {
    Out,
    Err,
}

struct Lane {
    redactor: StreamingRedactor,
    pending: Vec<u8>,
    total: usize,
    line: usize,
    dead: bool,
}

impl Lane {
    fn new(redactor: &SecretRedactor) -> Self {
        Self {
            redactor: StreamingRedactor::new_folded(redactor.clone()),
            pending: Vec::new(),
            total: 0,
            line: 0,
            dead: false,
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        if self.dead {
            return;
        }
        self.total += bytes.len();
        let mut parts = bytes.split(|b| *b == b'\n').peekable();
        while let Some(part) = parts.next() {
            self.line += part.len();
            if self.line > LINE_CAP {
                self.stop();
                return;
            }
            if parts.peek().is_some() {
                self.line = 0;
            }
        }
        if self.total > LANE_RAW_CAP {
            self.stop();
            return;
        }
        self.pending.extend_from_slice(bytes);
    }

    fn stop(&mut self) {
        self.dead = true;
        self.pending = Vec::new();
    }

    /// The newly safe redacted text of the complete lines buffered so far.
    fn drain(&mut self) -> Option<String> {
        if self.dead {
            return None;
        }
        let end = self.pending.iter().rposition(|b| *b == b'\n')? + 1;
        let complete: Vec<u8> = self.pending.drain(..end).collect();
        // `\n` ends any partial UTF-8 sequence, so this decodes as the final output does.
        let text = String::from_utf8_lossy(&complete);
        if text.to_ascii_lowercase().contains("-----begin") {
            self.stop();
            return None;
        }
        let out = self.redactor.push(&text);
        if self.redactor.latched() {
            self.stop();
            return None;
        }
        out
    }
}

/// The per-call state the capture loop feeds.
pub struct ProgressTap {
    id: String,
    sink: ProgressSink,
    out: Lane,
    err: Lane,
    last: Option<Instant>,
    tx: Option<SyncSender<String>>,
    closed: Arc<AtomicBool>,
}

impl ProgressTap {
    fn new(sink: ProgressSink, id: &str, redactor: &SecretRedactor) -> Self {
        Self {
            id: id.to_string(),
            sink,
            out: Lane::new(redactor),
            err: Lane::new(redactor),
            last: None,
            tx: None,
            closed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// One read from the child. Cheap: appends, and every [`MIN_INTERVAL`] redacts and queues.
    pub fn feed(&mut self, stream: Stream, bytes: &[u8], now: Instant) {
        if let Some(chunk) = self.step(stream, bytes, now) {
            self.queue(chunk);
        }
    }

    /// [`Self::feed`] without the sink: the chunk that is due, if any.
    fn step(&mut self, stream: Stream, bytes: &[u8], now: Instant) -> Option<String> {
        match stream {
            Stream::Out => self.out.feed(bytes),
            Stream::Err => self.err.feed(bytes),
        }
        if self
            .last
            .is_some_and(|at| now.saturating_duration_since(at) < MIN_INTERVAL)
        {
            return None;
        }
        let mut text = self.out.drain().unwrap_or_default();
        text.push_str(&self.err.drain().unwrap_or_default());
        let chunk = tail(&text)?;
        self.last = Some(now);
        Some(chunk)
    }

    fn queue(&mut self, chunk: String) {
        if self.tx.is_none() {
            let (tx, rx) = sync_channel::<String>(QUEUE);
            let (sink, id, closed) = (self.sink.clone(), self.id.clone(), self.closed.clone());
            let spawned = std::thread::Builder::new()
                .name("chela-tool-progress".into())
                .spawn(move || {
                    while let Ok(chunk) = rx.recv() {
                        if closed.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            sink(&id, &chunk);
                        }));
                    }
                });
            if spawned.is_err() {
                self.out.stop();
                self.err.stop();
                return;
            }
            self.tx = Some(tx);
        }
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(chunk);
        }
    }
}

impl Drop for ProgressTap {
    /// The call is over: whatever is still queued is dropped, so no event follows the result.
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
    }
}

/// The last [`TAIL_LINES`] non-blank lines of `text`, cut to [`MAX_CHUNK_BYTES`].
fn tail(text: &str) -> Option<String> {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let from = lines.len().saturating_sub(TAIL_LINES);
    let joined = lines[from..].join("\n");
    (!joined.is_empty()).then(|| truncate_chunk(&joined))
}

/// `text` cut to [`MAX_CHUNK_BYTES`] on a char boundary.
#[must_use]
pub fn truncate_chunk(text: &str) -> String {
    let mut end = text.len().min(MAX_CHUNK_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

thread_local! {
    static SLOT: RefCell<Option<ProgressTap>> = const { RefCell::new(None) };
}

/// Holds the tap for the bash call run on this thread; clears it when the call returns.
pub struct ProgressScope(());

/// Arms progress for the next `bash` capture on this thread. Only that capture takes the tap.
#[must_use]
pub fn install(sink: ProgressSink, id: &str, redactor: Option<&SecretRedactor>) -> ProgressScope {
    let empty = SecretRedactor::new(&HashMap::new());
    let tap = ProgressTap::new(sink, id, redactor.unwrap_or(&empty));
    SLOT.with(|slot| *slot.borrow_mut() = Some(tap));
    ProgressScope(())
}

impl Drop for ProgressScope {
    fn drop(&mut self) {
        SLOT.with(|slot| slot.borrow_mut().take());
    }
}

pub(crate) fn take() -> Option<ProgressTap> {
    SLOT.with(|slot| slot.borrow_mut().take())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tap_with(known: &[(&str, &str)]) -> ProgressTap {
        let secrets: HashMap<String, String> = known
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let sink: ProgressSink = Arc::new(|_, _| {});
        ProgressTap::new(sink, "call-1", &SecretRedactor::new(&secrets))
    }

    fn at(base: Instant, secs: u64) -> Instant {
        base + Duration::from_secs(secs)
    }

    #[test]
    fn a_partial_trailing_line_is_never_emitted() {
        let (mut tap, t0) = (tap_with(&[]), Instant::now());
        assert_eq!(tap.step(Stream::Out, b"half a li", t0), None);
        assert_eq!(tap.step(Stream::Out, b"ne", at(t0, 2)), None);
        assert_eq!(
            tap.step(Stream::Out, b"\nnext part", at(t0, 4)).as_deref(),
            Some("half a line")
        );
    }

    #[test]
    fn the_chunk_is_the_last_three_complete_lines_since_the_previous_emit() {
        let (mut tap, t0) = (tap_with(&[]), Instant::now());
        assert_eq!(
            tap.step(Stream::Out, b"a\nb\nc\nd\ne\n", t0).as_deref(),
            Some("c\nd\ne")
        );
        // Throttled: kept, not lost, and not repeated once it goes out.
        assert_eq!(tap.step(Stream::Out, b"f\n", at(t0, 0)), None);
        assert_eq!(
            tap.step(Stream::Out, b"g\n", at(t0, 2)).as_deref(),
            Some("f\ng")
        );
        assert_eq!(tap.step(Stream::Out, b"", at(t0, 4)), None);
    }

    #[test]
    fn at_most_one_event_per_second_by_the_injected_clock() {
        let (mut tap, t0) = (tap_with(&[]), Instant::now());
        let mut emitted = 0;
        for tick in 0..40u64 {
            let now = t0 + Duration::from_millis(tick * 100);
            emitted += usize::from(tap.step(Stream::Out, b"line\n", now).is_some());
        }
        assert_eq!(emitted, 4, "4 s of output at 10 reads a second");
    }

    #[test]
    fn stderr_is_tailed_and_redacted_like_stdout() {
        let key = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
        let (mut tap, t0) = (tap_with(&[]), Instant::now());
        let chunk = tap
            .step(Stream::Err, format!("oops {key}\n").as_bytes(), t0)
            .unwrap();
        assert!(!chunk.contains("0123456789abcdef"), "{chunk}");
        assert!(chunk.starts_with("oops [REDACTED"), "{chunk}");
    }

    #[test]
    fn a_known_value_split_across_reads_is_masked_or_held() {
        let known = "k-9f8e7d6c5b4a3921";
        let (mut tap, t0) = (tap_with(&[("K", known)]), Instant::now());
        let mut out = String::new();
        let text = format!("start {known} end\nmore\n");
        for (i, byte) in text.bytes().enumerate() {
            let now = t0 + Duration::from_secs(i as u64 * 2);
            out.extend(tap.step(Stream::Out, &[byte], now));
        }
        assert!(!out.contains("9f8e7d"), "{out}");
        assert!(out.contains("[REDACTED:K]"), "{out}");
    }

    #[test]
    fn truncation_is_after_redaction_on_a_char_boundary() {
        let (mut tap, t0) = (tap_with(&[]), Instant::now());
        let line = format!("{}\n", "é".repeat(2000));
        let chunk = tap.step(Stream::Out, line.as_bytes(), t0).unwrap();
        assert!(chunk.len() <= MAX_CHUNK_BYTES, "{}", chunk.len());
        assert!(chunk.chars().all(|c| c == 'é'));
        assert_eq!(truncate_chunk(&"x".repeat(5000)).len(), MAX_CHUNK_BYTES);
    }

    #[test]
    fn a_secret_cut_by_the_byte_bound_is_still_masked() {
        let key = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
        let (mut tap, t0) = (tap_with(&[]), Instant::now());
        // Offsets around the bound: the token starts just before, on and after byte 1024.
        for pad in 1015..1030 {
            let line = format!("{}{key}\n", "p".repeat(pad));
            let chunk = tap.step(Stream::Out, line.as_bytes(), at(t0, pad as u64 * 2));
            let chunk = chunk.unwrap();
            assert!(chunk.len() <= MAX_CHUNK_BYTES);
            assert!(!chunk.contains("ghp_0123"), "pad {pad}: {chunk}");
        }
    }

    #[test]
    fn a_private_key_block_latches_the_stream() {
        let (mut tap, t0) = (tap_with(&[]), Instant::now());
        assert_eq!(
            tap.step(Stream::Out, b"before\n", t0).as_deref(),
            Some("before")
        );
        let pem = b"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nmore\n";
        assert_eq!(tap.step(Stream::Out, pem, at(t0, 2)), None);
        assert_eq!(tap.step(Stream::Out, b"after\n", at(t0, 4)), None);
        // The other stream is its own lane and goes on.
        assert_eq!(
            tap.step(Stream::Err, b"warn\n", at(t0, 6)).as_deref(),
            Some("warn")
        );
    }

    #[test]
    fn an_overlong_line_without_a_newline_latches_the_stream() {
        let (mut tap, t0) = (tap_with(&[]), Instant::now());
        let big = vec![b'x'; 40 * 1024];
        assert_eq!(tap.step(Stream::Out, &big, t0), None);
        assert_eq!(tap.step(Stream::Out, &big, at(t0, 2)), None);
        assert_eq!(tap.step(Stream::Out, b"\nok\n", at(t0, 4)), None);
    }

    #[test]
    fn a_stream_over_the_raw_cap_stops_and_cannot_be_woken() {
        let (mut tap, t0) = (tap_with(&[]), Instant::now());
        let line = format!("{}\n", "y".repeat(8000));
        let mut sent = 0;
        let mut last_before_cap = None;
        for i in 0..60u64 {
            let got = tap.step(Stream::Out, line.as_bytes(), at(t0, i * 2));
            if sent <= LANE_RAW_CAP {
                last_before_cap = last_before_cap.or(got.clone());
            } else {
                assert_eq!(got, None, "read {i}");
            }
            sent += line.len();
        }
        assert!(last_before_cap.is_some());
    }

    #[test]
    fn a_token_straddling_the_line_cap_is_never_sent_raw() {
        let key = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
        let t0 = Instant::now();
        for (i, len) in (LINE_CAP - 3..=LINE_CAP + 3).enumerate() {
            let mut tap = tap_with(&[]);
            let line = format!("{}{key}\n", "p".repeat(len - key.len()));
            let mut sent = String::new();
            for (k, read) in line.as_bytes().chunks(60 * 1024).enumerate() {
                let now = at(t0, (i * 10 + k) as u64 * 2);
                sent.extend(tap.step(Stream::Out, read, now));
            }
            assert!(!sent.contains("ghp_0123456789"), "len {len}: {sent:.80}");
        }
    }

    /// The sink runs on its own thread: a sink that sleeps neither delays `feed` nor outlives
    /// the call's right to emit.
    #[test]
    fn a_slow_sink_does_not_delay_the_feed() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = calls.clone();
        let sink: ProgressSink = Arc::new(move |_, _| {
            seen.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_secs(3));
        });
        let mut tap = ProgressTap::new(sink, "c", &SecretRedactor::new(&HashMap::new()));
        let t0 = Instant::now();
        for i in 0..50u64 {
            tap.feed(Stream::Out, b"line\n", t0 + Duration::from_secs(i * 2));
        }
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "{:?}",
            t0.elapsed()
        );
        drop(tap);
    }

    #[test]
    fn nothing_is_delivered_after_the_tap_is_dropped() {
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let tx = std::sync::Mutex::new(tx);
        let sink: ProgressSink = Arc::new(move |_, chunk| {
            let _ = tx.lock().unwrap().send(chunk.to_string());
        });
        let mut tap = ProgressTap::new(sink, "c", &SecretRedactor::new(&HashMap::new()));
        let t0 = Instant::now();
        tap.feed(Stream::Out, b"one\n", t0);
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), "one");
        drop(tap);
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    }

    /// SUPERSET (security-superset checklist, dev run): a seeded generator writes outputs with
    /// canaries onto stdout and stderr, split at random read boundaries (and 1-byte reads), with
    /// a read on every second so nothing is throttled. For every canary the FINAL redaction
    /// masks, no 8-byte window of it may appear in any chunk.
    #[test]
    fn no_masked_canary_byte_reaches_a_chunk_for_any_read_split() {
        const SEEDS: [u64; 6] = [11, 2027, 90_210, 4_000_001, 77_777_777, 123_456_789_123];
        let known = "Zq9-known-secret-value-4417";
        let secrets: HashMap<String, String> = [("KNOWN".to_string(), known.to_string())]
            .into_iter()
            .collect();
        let redactor = SecretRedactor::new(&secrets);
        let mut checked = 0;
        for seed in SEEDS {
            let mut rng = Lcg(seed);
            for round in 0..10 {
                let text = generate(&mut rng, known);
                // Lines on one stream or the other, read in random pieces.
                let one_byte = round % 5 == 0;
                let mut tap = ProgressTap::new(Arc::new(|_, _| {}), "c", &redactor);
                let t0 = Instant::now();
                let mut chunks = String::new();
                let mut tick = 0;
                for (stream, piece) in split_reads(&mut rng, &text, one_byte) {
                    tick += 2;
                    chunks.extend(tap.step(stream, piece.as_bytes(), at(t0, tick)));
                    chunks.push('\u{1}');
                }
                // What the final output masks: both streams redacted as the wire does. A
                // window of the source that is visible in a chunk but gone from the final view
                // was masked there: a leak, whatever shape it has.
                let finals = final_view(&redactor, &text);
                for (_, line) in &text {
                    for window in line.as_bytes().windows(8) {
                        let Ok(window) = std::str::from_utf8(window) else {
                            continue;
                        };
                        if finals.contains(window) {
                            continue;
                        }
                        checked += 1;
                        assert!(
                            !chunks.contains(window),
                            "seed {seed} round {round}: {window:?} of {line:?} is masked in the final output but in {:?} (run {text:?})",
                            chunks.replace('\u{1}', "")
                        );
                    }
                }
            }
        }
        assert!(
            checked > 500,
            "the generator must keep exercising masked canaries: {checked}"
        );
    }

    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 33
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// The lines of one run, each on one of the two streams.
    fn generate(rng: &mut Lcg, known: &str) -> Vec<(Stream, String)> {
        let tok = |rng: &mut Lcg, n: usize| -> String {
            const A: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            (0..n)
                .map(|_| A[rng.below(A.len() as u64) as usize] as char)
                .collect()
        };
        let mut lines = Vec::new();
        for _ in 0..(3 + rng.below(12)) {
            let stream = if rng.below(3) == 0 {
                Stream::Err
            } else {
                Stream::Out
            };
            let line = match rng.below(20) {
                0 => {
                    let t = format!("ghp_{}", tok(rng, 36));
                    format!("token {t} used")
                }
                1 => {
                    format!("export K={known}")
                }
                2 => {
                    let t = tok(rng, 30);
                    format!("Authorization: Bearer {t}")
                }
                3 => {
                    let t = format!("AKIA{}", tok(rng, 16).to_uppercase());
                    format!("aws_access_key_id = {t}")
                }
                4 => {
                    // Key on one line, value on the next (a cross-line shape).
                    let t = tok(rng, 24);
                    lines.push((stream_of(rng), "password:".to_string()));
                    t
                }
                5 => {
                    let t = tok(rng, 28);
                    format!("https://user:{t}@host.example/path")
                }
                6 => {
                    let t = tok(rng, 40);
                    format!("\"api_key\": \"{t}\"")
                }
                7 => {
                    let t = tok(rng, 32);
                    format!("--x-token={t} --y-secret={t}")
                }
                8 => {
                    // A known value cut by a line break.
                    let (a, b) = known.split_at(1 + rng.below(known.len() as u64 - 2) as usize);
                    lines.push((stream, a.to_string()));
                    b.to_string()
                }
                9 => format!("-----BEGIN PRIVATE KEY-----\n{}", tok(rng, 64)),
                10 => {
                    // A known value with a zero-width, bidi or NUL char inside it.
                    let at = 1 + rng.below(known.len() as u64 - 2) as usize;
                    let junk = [
                        "\u{200b}",
                        "\u{202e}",
                        "\0",
                        "\u{ad}",
                        "\u{2060}",
                        "\u{e0041}",
                        "\u{600}",
                        "\u{605}",
                        "\u{200d}",
                        "\u{feff}",
                    ][rng.below(10) as usize];
                    format!("v={}{junk}{}", &known[..at], &known[at..])
                }
                11 => {
                    // A known value split by a spelled-out `\n` or `\t`, or a `%20`.
                    let at = 1 + rng.below(known.len() as u64 - 2) as usize;
                    let sep = ["\\n", "\\t", "%20", "\\ ", "\u{a0}"][rng.below(5) as usize];
                    format!("{}{sep}{}", &known[..at], &known[at..])
                }
                12 => {
                    // A header folded onto a continuation line.
                    let t = tok(rng, 30);
                    lines.push((stream, "Authorization:".to_string()));
                    format!("  Bearer {t}")
                }
                13 => {
                    // An unterminated quote and a chained key.
                    let t = tok(rng, 26);
                    format!("a.b.token=\"{t}")
                }
                14 => {
                    // CRLF between the halves of a known value.
                    let (a, b) = known.split_at(1 + rng.below(known.len() as u64 - 2) as usize);
                    lines.push((stream, format!("{a}\r")));
                    b.to_string()
                }
                15 => {
                    // A value many lines after its key (YAML block).
                    let t = tok(rng, 24);
                    lines.push((stream, "client_secret: |".to_string()));
                    lines.push((stream, String::new()));
                    lines.push((stream, "   ".to_string()));
                    format!("  {t}")
                }
                16 => {
                    // A known value one char per line.
                    for ch in known.chars().take(known.chars().count() - 1) {
                        lines.push((stream, ch.to_string()));
                    }
                    known.chars().last().unwrap().to_string()
                }
                _ => format!("benign {} password_hint {}", tok(rng, 8), rng.below(1000)),
            };
            lines.push((stream, line));
        }
        lines
    }

    fn stream_of(rng: &mut Lcg) -> Stream {
        if rng.below(3) == 0 {
            Stream::Err
        } else {
            Stream::Out
        }
    }

    /// Cuts each stream's text into reads; the order of the two streams interleaves by line.
    fn split_reads(
        rng: &mut Lcg,
        lines: &[(Stream, String)],
        one_byte: bool,
    ) -> Vec<(Stream, String)> {
        let mut reads = Vec::new();
        for (stream, line) in lines {
            let bytes = format!("{line}\n").into_bytes();
            let mut at = 0;
            while at < bytes.len() {
                let step = if one_byte {
                    1
                } else {
                    1 + rng.below(23) as usize
                };
                let end = (at + step).min(bytes.len());
                // Keep a read on a char boundary so a `String` can carry it (the tap takes bytes).
                let mut end = end;
                while !String::from_utf8_lossy(&bytes[at..end])
                    .chars()
                    .all(|c| c != '\u{fffd}')
                {
                    end += 1;
                }
                reads.push((
                    *stream,
                    String::from_utf8_lossy(&bytes[at..end]).into_owned(),
                ));
                at = end;
            }
        }
        reads
    }

    /// The final redaction of each stream, joined: what `tool_result` would mask.
    fn final_view(redactor: &SecretRedactor, lines: &[(Stream, String)]) -> String {
        let (mut out, mut err) = (String::new(), String::new());
        for (stream, line) in lines {
            let sink = match stream {
                Stream::Out => &mut out,
                Stream::Err => &mut err,
            };
            sink.push_str(line);
            sink.push('\n');
        }
        format!(
            "{}\u{1}{}",
            redactor.redact_for_display_json(&out),
            redactor.redact_for_display_json(&err)
        )
    }
}
