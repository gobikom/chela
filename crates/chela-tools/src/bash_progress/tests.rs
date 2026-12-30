use super::*;
use crate::bash::BashCommandOutput;

fn redactor(known: &[(&str, &str)]) -> SecretRedactor {
    let secrets: HashMap<String, String> = known
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    SecretRedactor::new(&secrets)
}

/// The tap and the worker without the thread: what `feed` hands over is what `run` gets.
struct Sim {
    tap: ProgressTap,
    work: Progress,
    cur: (String, String),
    seq: u64,
}

impl Sim {
    fn new(known: &[(&str, &str)]) -> Self {
        let r = redactor(known);
        Self {
            tap: ProgressTap::new(Arc::new(|_, _, _| {}), "call-1", Some(&r)),
            work: Progress::new(Some(r.clone()), r),
            cur: Default::default(),
            seq: 0,
        }
    }

    fn step(&mut self, stream: Stream, bytes: &[u8], now: Instant) -> Option<String> {
        self.tap.append(stream, bytes);
        let (seq, out, err) = self.tap.snapshot(now)?;
        self.seq = seq;
        self.cur = (
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        );
        self.work.run(self.seq, &self.cur.0, &self.cur.1)
    }

    /// The worker's quiet-second re-check: the same snapshot, the same number.
    fn recheck(&mut self) -> Option<String> {
        self.work.run(self.seq, &self.cur.0, &self.cur.1)
    }

    /// More input (a blank line on stdout) a second later: a new snapshot, so a second look.
    fn settle(&mut self) -> Option<String> {
        let now = self.tap.last.unwrap() + Duration::from_secs(2);
        self.step(Stream::Out, b"\n", now)
    }
}

fn at(base: Instant, secs: u64) -> Instant {
    base + Duration::from_secs(secs)
}

#[test]
fn a_partial_trailing_line_is_never_emitted() {
    let (mut sim, t0) = (Sim::new(&[]), Instant::now());
    assert_eq!(sim.step(Stream::Out, b"half a li", t0), None);
    assert_eq!(sim.step(Stream::Out, b"ne", at(t0, 2)), None);
    sim.step(Stream::Out, b"\nnext part", at(t0, 4));
    assert_eq!(sim.settle().as_deref(), Some("half a line"));
}

#[test]
fn a_line_is_sent_once_two_snapshots_agree_and_not_repeated() {
    let (mut sim, t0) = (Sim::new(&[]), Instant::now());
    assert_eq!(sim.step(Stream::Out, b"a\nb\nc\n", t0), None);
    assert_eq!(
        sim.step(Stream::Out, b"d\ne\n", at(t0, 2)).as_deref(),
        Some("a\nb\nc")
    );
    assert_eq!(
        sim.step(Stream::Out, b"f\n", at(t0, 4)).as_deref(),
        Some("d\ne")
    );
    assert_eq!(sim.step(Stream::Out, b"", at(t0, 6)), None);
}

#[test]
fn a_quiet_command_shows_its_last_line_once_new_input_arrives() {
    let (mut sim, t0) = (Sim::new(&[]), Instant::now());
    assert_eq!(sim.step(Stream::Out, b"only line\n", t0), None);
    assert_eq!(sim.recheck(), None);
    assert_eq!(sim.settle().as_deref(), Some("only line"));
}

#[test]
fn at_most_one_snapshot_per_second_by_the_injected_clock() {
    let (mut sim, t0) = (Sim::new(&[]), Instant::now());
    let mut attempts = 0;
    for tick in 0..40u64 {
        let now = t0 + Duration::from_millis(tick * 100);
        sim.tap.append(Stream::Out, b"line\n");
        attempts += usize::from(sim.tap.snapshot(now).is_some());
    }
    assert_eq!(attempts, 4, "4 s of output at 10 reads a second");
}

#[test]
fn the_clock_advances_on_an_attempt_that_found_nothing_to_show() {
    let (mut sim, t0) = (Sim::new(&[]), Instant::now());
    sim.tap.append(Stream::Out, b"\n\n\n");
    assert!(sim.tap.snapshot(t0).is_some());
    sim.tap.append(Stream::Out, b"\n");
    assert!(sim.tap.snapshot(t0 + Duration::from_millis(900)).is_none());
}

#[test]
fn stderr_is_tailed_and_redacted_like_stdout() {
    let key = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
    let (mut sim, t0) = (Sim::new(&[]), Instant::now());
    sim.step(Stream::Err, format!("oops {key}\n").as_bytes(), t0);
    let chunk = sim.settle().unwrap();
    assert!(!chunk.contains("0123456789abcdef"), "{chunk}");
    assert!(chunk.starts_with("oops [REDACTED"), "{chunk}");
}

#[test]
fn a_known_value_split_across_reads_is_masked_or_held() {
    let known = "k-9f8e7d6c5b4a3921";
    let (mut sim, t0) = (Sim::new(&[("K", known)]), Instant::now());
    let mut out = String::new();
    let text = format!("start {known} end\nmore\n");
    for (i, byte) in text.bytes().enumerate() {
        out.extend(sim.step(Stream::Out, &[byte], t0 + Duration::from_secs(i as u64 * 2)));
        out.extend(sim.recheck());
    }
    assert!(!out.contains("9f8e7d"), "{out}");
    assert!(out.contains("[REDACTED:K]"), "{out}");
}

/// M1 (round 1): `safe_end` was not re-checked after rounding down to a line start, so `X`
/// (26 of 27 chars of a registered value) went out in `X\nbX\n` + `b\n`.
#[test]
fn a_registered_value_wrapped_over_lines_is_never_released_in_part() {
    let known = format!("{}b", "Xq7Lm2Vn9Kp4Rt6Wy8Zc3Hd5J");
    let x = &known[..known.len() - 1];
    for eol in ["\n", "\r\n"] {
        let (mut sim, t0) = (Sim::new(&[("V", &known)]), Instant::now());
        let mut out = String::new();
        out.extend(sim.step(Stream::Out, format!("{x}{eol}b{x}{eol}").as_bytes(), t0));
        out.extend(sim.recheck());
        out.extend(sim.step(Stream::Out, format!("b{eol}").as_bytes(), at(t0, 2)));
        out.extend(sim.recheck());
        assert!(!out.contains(&x[..12]), "{eol:?}: {out:?}");
    }
}

#[test]
fn truncation_is_after_redaction_on_a_char_boundary() {
    let (mut sim, t0) = (Sim::new(&[]), Instant::now());
    let line = format!("{}\n", "é".repeat(2000));
    sim.step(Stream::Out, line.as_bytes(), t0);
    let chunk = sim.settle().unwrap();
    assert!(chunk.len() <= MAX_CHUNK_BYTES, "{}", chunk.len());
    assert!(chunk.chars().all(|c| c == 'é'));
    assert_eq!(truncate_chunk(&"x".repeat(5000)).len(), MAX_CHUNK_BYTES);
}

/// C1 (round 1): any multibyte text past 4 KiB panicked in the old tap.
#[test]
fn multibyte_lines_past_4_kib_and_64_kib_are_fine() {
    let (mut sim, t0) = (Sim::new(&[]), Instant::now());
    let mut sent = 0;
    for i in 0..40u64 {
        let line = format!("{} {i}\n", "ก".repeat(300 + i as usize * 7));
        sent += line.len();
        sim.step(Stream::Out, line.as_bytes(), at(t0, i * 2));
        sim.recheck();
    }
    assert!(sent > 12_000);
    assert!(!sim.tap.dead && !sim.work.dead);
    let line = format!("{}\n", "é".repeat(2500));
    sim.step(Stream::Out, line.as_bytes(), at(t0, 200));
    assert!(sim.recheck().is_some() || !sim.work.dead);
}

#[test]
fn a_secret_cut_by_the_byte_bound_is_still_masked() {
    let key = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
    let t0 = Instant::now();
    for pad in 1015..1030 {
        let mut sim = Sim::new(&[]);
        let line = format!("{}{key}\n", "p".repeat(pad));
        sim.step(Stream::Out, line.as_bytes(), t0);
        let chunk = sim.settle().unwrap();
        assert!(chunk.len() <= MAX_CHUNK_BYTES);
        assert!(!chunk.contains("ghp_0123"), "pad {pad}: {chunk}");
    }
}

/// The ingest scrub and the final wire mask know shapes the display rules do not; a chunk
/// goes through both, and before the byte cut.
#[test]
fn shapes_only_the_ingest_scrub_or_the_final_mask_know_are_masked_before_the_cut() {
    let t0 = Instant::now();
    for key in [
        concat!("xox", "c-1234567890-abcdefGHIJKL"),
        concat!("sq0", "atp-0123456789abcdefABCDEF"),
    ] {
        for pad in [0, 990, 999, 1010] {
            let mut sim = Sim::new(&[]);
            let line = format!("{} {key}\n", "p".repeat(pad));
            sim.step(Stream::Out, line.as_bytes(), t0);
            let chunk = sim.settle().unwrap();
            assert!(chunk.len() <= MAX_CHUNK_BYTES);
            assert!(!chunk.contains(&key[..8]), "pad {pad}: {chunk}");
        }
    }
}

/// A known value spelled with a literal `\n` equals the JSON form of two printed lines. A shape
/// mask over its first half must not hide the match from the pass that masks both halves.
#[test]
fn a_known_value_in_its_json_spelling_is_masked_before_a_shape_cuts_it() {
    let token = concat!("xox", "c-1234567890-abcdefGHIJKL");
    let known = format!("{token}\\nPrivateCanary");
    let (mut sim, t0) = (Sim::new(&[("K", &known)]), Instant::now());
    let mut out = String::new();
    out.extend(sim.step(
        Stream::Out,
        format!("{token}\nPrivateCanary\n").as_bytes(),
        t0,
    ));
    out.extend(sim.settle());
    out.extend(sim.step(Stream::Out, b"after\n", at(t0, 4)));
    out.extend(sim.settle());
    assert!(!out.contains("PrivateCanary"), "{out}");
}

/// The same spelling, with the lines of the value arriving seconds apart: no line of it is
/// sent while the rest can still come, and lines that turn out to be no value are sent then.
#[test]
fn lines_of_a_known_value_in_its_json_spelling_are_held_until_it_is_complete() {
    for (last, sent) in [("OmegaCanary", false), ("unrelated", true)] {
        let known = r#"Alpha\tCanary\nsay \"Middle\"\nOmegaCanary"#;
        let (mut sim, t0) = (Sim::new(&[("K", known)]), Instant::now());
        let mut out = String::new();
        out.extend(sim.step(Stream::Out, b"before\nAlpha\tCanary\n", t0));
        out.extend(sim.step(Stream::Err, b"one\n", at(t0, 2)));
        out.extend(sim.step(Stream::Out, b"say \"Middle\"\n", at(t0, 4)));
        out.extend(sim.step(Stream::Err, b"two\n", at(t0, 6)));
        assert!(out.contains("before"), "{out}");
        assert!(!out.contains("Canary") && !out.contains("Middle"), "{out}");
        let line = format!("{last}\nafter\n");
        out.extend(sim.step(Stream::Out, line.as_bytes(), at(t0, 8)));
        out.extend(sim.step(Stream::Err, b"three\n", at(t0, 10)));
        assert_eq!(out.contains("Middle"), sent, "{out}");
        assert!(!out.contains("OmegaCanary"), "{out}");
    }
}

/// The result withholds the whole text when a token run beside a mask is split by a hidden
/// character; progress then shows nothing either.
#[test]
fn text_the_result_withholds_as_a_whole_is_not_shown() {
    let (mut sim, t0) = (Sim::new(&[]), Instant::now());
    let mut out = String::new();
    let line = "[REDACTED:github-token]Mint\u{200b}Birch93\n";
    out.extend(sim.step(Stream::Out, line.as_bytes(), t0));
    out.extend(sim.settle());
    out.extend(sim.step(Stream::Out, b"after\n", at(t0, 4)));
    out.extend(sim.settle());
    assert_eq!(out, "");
}

#[test]
fn a_private_key_block_shows_nothing_of_its_body_on_either_stream() {
    let (mut sim, t0) = (Sim::new(&[]), Instant::now());
    let mut out = String::new();
    out.extend(sim.step(Stream::Out, b"before\n", t0));
    out.extend(sim.settle());
    let pem = b"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nmore\n";
    out.extend(sim.step(Stream::Out, pem, at(t0, 2)));
    out.extend(sim.step(Stream::Err, b"MIIEowIBBBKCAQEB\n", at(t0, 4)));
    out.extend(sim.recheck());
    assert_eq!(out, "before");
}

#[test]
fn an_overlong_line_without_a_newline_stops_progress() {
    let (mut sim, t0) = (Sim::new(&[]), Instant::now());
    let big = vec![b'x'; 40 * 1024];
    assert_eq!(sim.step(Stream::Out, &big, t0), None);
    assert_eq!(sim.step(Stream::Out, &big, at(t0, 2)), None);
    assert_eq!(sim.step(Stream::Out, b"\nok\n", at(t0, 4)), None);
    assert!(sim.tap.dead);
}

#[test]
fn a_stream_over_the_raw_cap_stops_and_cannot_be_woken() {
    let (mut sim, t0) = (Sim::new(&[]), Instant::now());
    let line = format!("{}\n", "y".repeat(30_000));
    let mut sent = 0;
    for i in 0..20u64 {
        sim.step(Stream::Out, line.as_bytes(), at(t0, i * 2));
        sim.recheck();
        sent += line.len();
        if sent > RAW_CAP {
            assert!(sim.tap.dead, "read {i}");
        }
    }
    assert_eq!(sim.step(Stream::Out, b"late\n", at(t0, 500)), None);
}

#[test]
fn a_line_already_sent_that_later_redacts_differently_stops_the_call() {
    let (mut sim, t0) = (Sim::new(&[]), Instant::now());
    let mut out = String::new();
    out.extend(sim.step(Stream::Out, b"first\nsecond\n", t0));
    out.extend(sim.step(Stream::Out, b"third\n", at(t0, 2)));
    assert_eq!(out, "first\nsecond");
    // A stdout header the final masks to the end of the document, stderr included.
    sim.step(Stream::Out, b"-----BEGIN PRIVATE KEY-----\n", at(t0, 4));
    assert!(sim.work.dead);
    assert_eq!(sim.step(Stream::Out, b"x\n", at(t0, 6)), None);
}

#[test]
fn a_panic_in_the_tap_stops_progress_and_does_not_escape() {
    let mut tap = ProgressTap::new(Arc::new(|_, _, _| {}), "c", None);
    tap.boom = true;
    tap.feed(Stream::Out, b"a\n", Instant::now());
    assert!(tap.dead);
    tap.boom = false;
    tap.feed(Stream::Out, b"b\n", Instant::now());
    assert!(tap.out.is_empty());
}

#[test]
fn the_document_reads_back_with_escapes() {
    let doc = format!("{HEAD}a\\nb \\\"q\\\" \\u00e9 \\\\{MID}e\\tr{END}: null}}");
    assert_eq!(
        split_document(&doc),
        Some(("a\nb \"q\" é \\".into(), "e\tr".into()))
    );
    assert_eq!(split_document(&format!("{HEAD}a[REDACTED:x]")), None);
}

/// The sink runs on its own thread: a sink that sleeps neither delays `feed` nor outlives
/// the call's right to emit.
#[test]
fn a_slow_sink_does_not_delay_the_feed_or_the_drop() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = calls.clone();
    let sink: ProgressSink = Arc::new(move |_, _, _| {
        seen.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_secs(3));
    });
    let mut tap = ProgressTap::new(sink, "c", None);
    let t0 = Instant::now();
    for i in 0..50u64 {
        tap.feed(Stream::Out, b"line\n", t0 + Duration::from_secs(i * 2));
    }
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "{:?}",
        t0.elapsed()
    );
    std::thread::sleep(Duration::from_millis(1500));
    let dropped = Instant::now();
    drop(tap);
    assert!(
        dropped.elapsed() < Duration::from_secs(1),
        "{:?}",
        dropped.elapsed()
    );
}

#[test]
fn nothing_is_delivered_after_the_tap_is_dropped() {
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let tx = Mutex::new(tx);
    let sink: ProgressSink = Arc::new(move |_, chunk, _| {
        let _ = tx.lock().unwrap().send(chunk.to_string());
    });
    let mut tap = ProgressTap::new(sink, "c", None);
    let t0 = Instant::now();
    tap.feed(Stream::Out, b"one\n", t0);
    std::thread::sleep(Duration::from_millis(500));
    tap.feed(Stream::Out, b"two\n", t0 + Duration::from_secs(2));
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), "one");
    drop(tap);
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
}

// ---- SUPERSET: the oracle is the REAL final document -------------------------------------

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

/// Registered values; a run uses each at most once, so a window names one line.
const KNOWNS: [&str; 6] = [
    "Zq9-known-secret-value-4417",
    "Rt5-another-private-token-8802",
    "Kp3-third-hidden-credential-1190",
    "Ym7-fourth-sensitive-string-6623",
    "Wd2-fifth-guarded-material-3358",
    "Hn8-sixth-confidential-value-9071",
];
const KNOWN_ENTRIES: [(&str, &str); 6] = [
    ("K0", KNOWNS[0]),
    ("K1", KNOWNS[1]),
    ("K2", KNOWNS[2]),
    ("K3", KNOWNS[3]),
    ("K4", KNOWNS[4]),
    ("K5", KNOWNS[5]),
];

/// One run: its lines (each on a stream) and the canaries in them.
struct Run {
    lines: Vec<(Stream, String)>,
    /// Each canary with the stream it was written on.
    canaries: Vec<(Stream, String)>,
    used: usize,
}

fn tok(rng: &mut Lcg, n: usize) -> String {
    const A: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    (0..n)
        .map(|_| A[rng.below(A.len() as u64) as usize] as char)
        .collect()
}

fn generate(rng: &mut Lcg) -> Run {
    let mut run = Run {
        lines: Vec::new(),
        canaries: Vec::new(),
        used: 0,
    };
    if rng.below(2) == 0 {
        let s = side(rng);
        run.lines.push((s, "starting up".into()));
    }
    for _ in 0..(3 + rng.below(10)) {
        let s = side(rng);
        let line = |run: &mut Run, s: Stream, text: String| run.lines.push((s, text));
        let mut pick = rng.below(30);
        let known = KNOWNS[run.used.min(KNOWNS.len() - 1)];
        if matches!(pick, 1 | 8 | 11 | 12 | 15) {
            if run.used >= KNOWNS.len() {
                pick = 99;
            } else {
                run.used += 1;
                run.canaries.push((s, known.to_string()));
            }
        }
        match pick {
            0 => {
                let t = format!("ghp_{}", tok(rng, 36));
                line(&mut run, s, format!("token {t} used"));
                run.canaries.push((s, t));
            }
            1 => line(&mut run, s, format!("export K={known}")),
            2 => {
                let t = tok(rng, 30);
                line(&mut run, s, format!("Authorization: Bearer {t}"));
                run.canaries.push((s, t));
            }
            3 => {
                let t = format!("AKIA{}", tok(rng, 16).to_uppercase());
                line(&mut run, s, format!("aws_access_key_id = {t}"));
                run.canaries.push((s, t));
            }
            4 => {
                let t = tok(rng, 24);
                line(&mut run, s, "password:".into());
                line(&mut run, s, t.clone());
                run.canaries.push((s, t));
            }
            5 => {
                let t = tok(rng, 28);
                line(&mut run, s, format!("https://user:{t}@host.example/path"));
                run.canaries.push((s, t));
            }
            6 => {
                let t = tok(rng, 40);
                line(&mut run, s, format!("\"api_key\": \"{t}\""));
                run.canaries.push((s, t));
            }
            7 => {
                let t = tok(rng, 32);
                line(&mut run, s, format!("--x-token={t} --y-secret={t}"));
                run.canaries.push((s, t));
            }
            8 => {
                let at = 1 + rng.below(known.len() as u64 - 2) as usize;
                line(&mut run, s, known[..at].to_string());
                line(&mut run, s, known[at..].to_string());
            }
            9 => {
                // A plain private key block, on one stream or split over both.
                let body = [tok(rng, 64), tok(rng, 64)];
                let s2 = if rng.below(2) == 0 { s } else { side(rng) };
                line(&mut run, s, "-----BEGIN PRIVATE KEY-----".into());
                line(&mut run, s2, body[0].clone());
                line(&mut run, s2, body[1].clone());
                if rng.below(2) == 0 {
                    line(&mut run, s2, "-----END PRIVATE KEY-----".into());
                }
                run.canaries.extend(body.map(|b| (s2, b)));
            }
            10 => {
                // A zero-width char inside the marker.
                let zw = ["\u{200b}", "\u{200c}", "\u{200d}", "\u{2060}", "\u{feff}"]
                    [rng.below(5) as usize];
                let marker = [
                    "-----BE{}GIN",
                    "-----{}BEGIN",
                    "-----BEGIN{} PRIVATE KEY-----",
                ][rng.below(3) as usize]
                    .replace("{}", zw);
                let marker = if marker.contains("PRIVATE") {
                    marker
                } else {
                    format!("{marker} PRIVATE KEY-----")
                };
                let body = [tok(rng, 48), tok(rng, 48)];
                let s2 = if rng.below(2) == 0 { s } else { side(rng) };
                line(&mut run, s, marker);
                line(&mut run, s2, body[0].clone());
                line(&mut run, s2, body[1].clone());
                if rng.below(2) == 0 {
                    line(&mut run, s2, "-----END PRIVATE KEY-----".into());
                }
                run.canaries.extend(body.map(|b| (s2, b)));
            }
            11 => {
                let at = 1 + rng.below(known.len() as u64 - 2) as usize;
                let junk = [
                    "\u{200b}", "\u{202e}", "\0", "\u{ad}", "\u{2060}", "\u{feff}",
                ][rng.below(6) as usize];
                line(
                    &mut run,
                    s,
                    format!("v={}{junk}{}", &known[..at], &known[at..]),
                );
            }
            12 => {
                let at = 1 + rng.below(known.len() as u64 - 2) as usize;
                let sep = ["\\n", "\\t", "%20", "\\ ", "\u{a0}"][rng.below(5) as usize];
                line(
                    &mut run,
                    s,
                    format!("{}{sep}{}", &known[..at], &known[at..]),
                );
            }
            13 => {
                let t = tok(rng, 30);
                line(&mut run, s, "Authorization:".into());
                line(&mut run, s, format!("  Bearer {t}"));
                run.canaries.push((s, t));
            }
            14 => {
                let t = tok(rng, 26);
                line(&mut run, s, format!("a.b.token=\"{t}"));
                run.canaries.push((s, t));
            }
            15 => {
                let at = 1 + rng.below(known.len() as u64 - 2) as usize;
                line(&mut run, s, format!("{}\r", &known[..at]));
                line(&mut run, s, known[at..].to_string());
            }
            16 => {
                // A value many lines after its key, an indented block key included.
                let t = tok(rng, 24);
                let indent = ["", "    ", "\t"][rng.below(3) as usize];
                line(&mut run, s, format!("{indent}client_secret: |"));
                for _ in 0..rng.below(4) {
                    line(
                        &mut run,
                        s,
                        ["", "   ", "    sibling: x"][rng.below(3) as usize].into(),
                    );
                }
                line(&mut run, s, format!("  {t}"));
                run.canaries.push((s, t));
            }
            17 => {
                // A quoted value over two or three lines.
                let t = [tok(rng, 8), tok(rng, 24), tok(rng, 12)];
                let key =
                    ["DB_PASSWORD", "password:", "api_key=", "SECRET_TOKEN"][rng.below(4) as usize];
                let quote = ["\"", "'"][rng.below(2) as usize];
                let sep = if key.ends_with(['=', ':']) { " " } else { "=" };
                let sep = if key.ends_with('=') { "" } else { sep };
                line(&mut run, s, format!("{key}{sep}{quote}{}", t[0]));
                line(&mut run, s, t[1].clone());
                if rng.below(2) == 0 {
                    line(&mut run, s, format!("{}{quote}", t[2]));
                }
                run.canaries.extend(t.map(|b| (s, b)));
            }
            18 => {
                let t = tok(rng, 24);
                line(&mut run, s, "$TOKEN:".into());
                line(&mut run, s, t.clone());
                run.canaries.push((s, t));
            }
            19 => {
                // A literal backslash-n inside a value.
                let t = [tok(rng, 20), tok(rng, 20)];
                line(&mut run, s, format!("client_secret={}\\n{}", t[0], t[1]));
                run.canaries.extend(t.map(|b| (s, b)));
            }
            20 => {
                // An unterminated shape early in the run, the rest of the stream under it.
                line(&mut run, s, format!("x=\"{}", tok(rng, 10)));
                let t = tok(rng, 24);
                line(&mut run, s, format!("later token ghp_{t}{}", tok(rng, 12)));
                run.canaries.push((s, t));
            }
            21 => {
                // Multibyte text, sometimes well past 4 KiB.
                let n = [3, 40, 700, 2400][rng.below(4) as usize];
                let word = ["ก", "é", "日本語", "😀"][rng.below(4) as usize];
                let t = tok(rng, 30);
                line(&mut run, s, format!("{} token=ghp_{t}", word.repeat(n)));
                run.canaries.push((s, t));
            }
            22 => {
                let t = tok(rng, 28);
                line(
                    &mut run,
                    s,
                    format!("{{\"password\": \"{t}\", \"ok\": true}}"),
                );
                run.canaries.push((s, t));
            }
            _ => line(
                &mut run,
                s,
                format!("benign {} password_hint {}", tok(rng, 8), rng.below(1000)),
            ),
        }
    }
    run
}

fn side(rng: &mut Lcg) -> Stream {
    if rng.below(3) == 0 {
        Stream::Err
    } else {
        Stream::Out
    }
}

/// The reads of a run: each stream's lines in pieces of random size (or one byte each).
fn reads(rng: &mut Lcg, lines: &[(Stream, String)], one_byte: bool) -> Vec<(Stream, Vec<u8>)> {
    let mut reads = Vec::new();
    for (stream, line) in lines {
        let bytes = format!("{line}\n").into_bytes();
        let mut at = 0;
        while at < bytes.len() {
            let step = if one_byte {
                1
            } else {
                1 + rng.below(40) as usize
            };
            let end = (at + step).min(bytes.len());
            reads.push((*stream, bytes[at..end].to_vec()));
            at = end;
        }
    }
    reads
}

/// The real final: the call's own redaction, the one serialisation, the exact pass over it, the
/// ingest scrub, the wire's whole-text redaction and the final mask, built here from the public pieces and not through `progress_document`.
fn final_document(r: &SecretRedactor, out: &str, err: &str) -> String {
    let output = BashCommandOutput {
        stdout: r.redact_with_incomplete_guard(out, false),
        stderr: r.redact_with_incomplete_guard(err, false),
        raw_output_path: None,
        interrupted: false,
        is_image: None,
        background_task_id: None,
        backgrounded_by_user: None,
        assistant_auto_backgrounded: None,
        dangerously_disable_sandbox: None,
        return_code_interpretation: None,
        no_output_expected: Some(false),
        structured_content: None,
        persisted_output_path: None,
        persisted_output_size: None,
        sandbox_status: None,
        output_truncated: Some(false),
    };
    let text = r.redact(&serde_json::to_string_pretty(&output).unwrap());
    let text = chela_transport::scrub::credential_scrub(&text);
    let text = chela_transport::scrub::whole_text(|| r.redact_for_display_json(&text));
    chela_transport::scrub::final_mask(&text).into_owned()
}

fn streams(lines: &[(Stream, String)]) -> (String, String) {
    let (mut out, mut err) = (String::new(), String::new());
    for (stream, line) in lines {
        let into = if matches!(stream, Stream::Out) {
            &mut out
        } else {
            &mut err
        };
        into.push_str(line);
        into.push('\n');
    }
    (out, err)
}

#[derive(Default)]
struct Tally {
    runs: usize,
    windows: usize,
    masked: usize,
    leaks: usize,
    chunks: usize,
    stopped: usize,
}

/// Runs one seed; every leak found is returned for the assertion message.
///
/// A window leaks when a chunk shows it and the real final document masks it. One class is
/// exempt, because nothing can prevent it: stderr text a LATER stdout opener (an unterminated
/// key block or quote) swallows, since the document puts `stdout` first. For a stderr canary
/// the document is therefore also built with the stdout the call had when the chunk went out,
/// and a window that document shows is not a leak.
fn superset(seed: u64, runs: usize) -> (Tally, Vec<String>) {
    let mut tally = Tally::default();
    let mut leaks = Vec::new();
    let r = redactor(&KNOWN_ENTRIES);
    let mut rng = Lcg(seed);
    for round in 0..runs {
        let case = generate(&mut rng);
        let one_byte = round % 7 == 0;
        let mut sim = Sim::new(&KNOWN_ENTRIES);
        let t0 = Instant::now();
        // Each chunk with the stdout (complete lines) seen when it went out.
        let mut chunks: Vec<(String, String)> = Vec::new();
        let mut now = 0u64;
        for (stream, piece) in reads(&mut rng, &case.lines, one_byte) {
            now += [0, 50, 400, 1100, 1700][rng.below(5) as usize];
            if let Some(chunk) = sim.step(stream, &piece, t0 + Duration::from_millis(now)) {
                chunks.push((chunk, sim.cur.0.clone()));
            }
            if rng.below(4) == 0 {
                if let Some(chunk) = sim.recheck() {
                    chunks.push((chunk, sim.cur.0.clone()));
                }
            }
        }
        tally.runs += 1;
        tally.chunks += chunks.len();
        tally.stopped += usize::from(sim.work.dead || sim.tap.dead);
        let (out, err) = streams(&case.lines);
        let finals = final_document(&r, &out, &err);
        let earlier: Vec<String> = chunks
            .iter()
            .map(|(_, seen)| final_document(&r, seen, &err))
            .collect();
        for (lane, canary) in &case.canaries {
            for window in canary.as_bytes().windows(8) {
                let Ok(window) = std::str::from_utf8(window) else {
                    continue;
                };
                tally.windows += 1;
                if finals.contains(window) {
                    continue;
                }
                tally.masked += 1;
                for (i, (chunk, _)) in chunks.iter().enumerate() {
                    let exempt = matches!(lane, Stream::Err) && earlier[i].contains(window);
                    if chunk.contains(window) && !exempt {
                        tally.leaks += 1;
                        leaks.push(format!(
                            "seed {seed} run {round}: {window:?} of {canary:?} ({lane:?}) is \
                             masked in the final document but in chunk {chunk:?}; lines {:?}",
                            case.lines
                        ));
                    }
                }
            }
        }
    }
    (tally, leaks)
}

/// Seeds and runs per seed come from `CHELA_SUPERSET_SEEDS` (comma list) and
/// `CHELA_SUPERSET_RUNS`; the defaults keep the unit run short.
#[test]
fn no_canary_the_final_document_masks_reaches_a_chunk() {
    let seeds: Vec<u64> = std::env::var("CHELA_SUPERSET_SEEDS")
        .ok()
        .map(|v| v.split(',').filter_map(|s| s.trim().parse().ok()).collect())
        .unwrap_or_else(|| vec![11, 2027, 90_210, 4_000_001]);
    let runs: usize = std::env::var("CHELA_SUPERSET_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8);
    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = seeds
            .iter()
            .map(|seed| scope.spawn(move || superset(*seed, runs)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut total = Tally::default();
    let mut leaks = Vec::new();
    for (tally, found) in results {
        total.runs += tally.runs;
        total.windows += tally.windows;
        total.masked += tally.masked;
        total.leaks += tally.leaks;
        total.chunks += tally.chunks;
        total.stopped += tally.stopped;
        leaks.extend(found);
    }
    chela_transport::feprintln!(
        "superset: {} seeds x {runs} runs = {} runs; canary windows {}, masked in the final {}, \
         chunks {}, runs that stopped progress {}, LEAKED windows {}",
        seeds.len(),
        total.runs,
        total.windows,
        total.masked,
        total.chunks,
        total.stopped,
        total.leaks
    );
    assert!(
        leaks.is_empty(),
        "{} leaks, first: {}",
        leaks.len(),
        leaks[0]
    );
    assert!(
        total.masked > 100,
        "the generator must keep masking canaries: {}",
        total.masked
    );
    assert!(
        total.chunks > 20,
        "progress must still flow: {}",
        total.chunks
    );
}

/// Round 2 review B: the quiet-second re-check ran on the SAME snapshot and counted as the
/// second look, so a stderr key body read before the stdout `-----BEGIN` written first went
/// out. The two reads are fed in the bad order, no timing involved.
#[test]
fn a_recheck_of_the_same_snapshot_is_not_a_second_look() {
    let (mut sim, t0) = (Sim::new(&[]), Instant::now());
    assert_eq!(
        sim.step(Stream::Err, b"MIIEowIBAAKCAQEAsplitBody0001\n", t0),
        None
    );
    assert_eq!(sim.recheck(), None, "an unchanged snapshot");
    assert_eq!(sim.recheck(), None);
    // The stdout header, written first, is read second; the final masks the body.
    let out = sim.step(Stream::Out, b"-----BEGIN PRIVATE KEY-----\n", at(t0, 2));
    assert_eq!(out, None);
    assert_eq!(sim.recheck(), None);
    assert!(sim.work.dead || sim.work.emitted[1].is_empty());
}
