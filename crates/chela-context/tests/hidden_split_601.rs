//! chela#601: a display sink withholds a whole text when a registered value or a vendor token in
//! it, split by something no screen shows (a terminal sequence, a control, format or zero-width
//! char, raw or spelled as an escape), would still show; else its output is what it was.
use chela_context::redactor::{SecretRedactor, StreamingRedactor};
use chela_transport::scrub;
use std::time::{Duration, Instant};

const BODY: &str = "aB3dE6gH9jK2mN5pQ8sT1vW4xY7zC0fL3rU6";
const REGISTERED: &str = "registered-secret-value-77";

/// What splits a key: raw chars, whole sequences, sequences without their ESC, written escapes.
const GAPS: &[&str] = &[
    "\u{200B}",
    "\u{2060}",
    "\u{AD}",
    "\u{FEFF}",
    "\u{34F}",
    "\u{FE0F}",
    "\u{180E}",
    "\u{180B}",
    "\u{3164}",
    "\u{301}",
    "\u{200D}",
    "\u{200C}",
    "\u{1b}",
    "\0",
    "\u{b}",
    "\u{1b}[31m",
    "\u{1b}[2K",
    "\u{1b}]0;t\u{7}",
    "\u{1b}]0;t\u{1b}\\",
    "\u{1b}(B",
    "\u{9b}1m",
    "[31m",
    "\\u200b",
    "\\u0000",
    "\\u00ad",
    "\\u001b[31m",
    "\\x1b[31m",
    "\\u001b]0;t\\u0007",
];

fn redactor() -> SecretRedactor {
    SecretRedactor::new(&[("K".to_string(), REGISTERED.to_string())].into())
}

type Sink<'a> = (&'static str, bool, Box<dyn Fn(&str) -> String + 'a>);

/// Name, whether it knows registered values, and the sink.
fn sinks(r: &SecretRedactor) -> Vec<Sink<'_>> {
    vec![
        ("one_line", false, Box::new(scrub::scrub_one_line)),
        ("display", true, Box::new(|t| r.redact_for_display(t))),
        ("json", true, Box::new(|t| r.redact_for_display_json(t))),
        ("safe", true, Box::new(|t| r.display_safe(t))),
        ("one_line_safe", true, Box::new(|t| r.one_line_safe(t))),
        ("separated", true, Box::new(|t| r.redact_separated(t))),
    ]
}

/// `text` through `sink`: `None` when it is what the sink gave before, else the label of the
/// one marker that stands for all of it. Anything else fails.
fn withheld(name: &str, sink: &dyn Fn(&str) -> String, text: &str) -> Option<String> {
    let (old, new) = (scrub::without_hidden(|| sink(text)), sink(text));
    if new == old {
        return None;
    }
    let label = new.strip_prefix("[REDACTED:");
    let label = label.and_then(|l| l.strip_suffix(']')).unwrap_or("[");
    assert!(!label.contains(['[', ']']), "{name} {text:?}: {new:?}");
    Some(label.to_string())
}

fn shows(out: &str, secret: &str, len: usize) -> bool {
    let mut parts = secret.as_bytes().windows(len);
    parts.any(|w| out.contains(std::str::from_utf8(w).unwrap()))
}

#[test]
fn a_split_vendor_token_or_registered_value_withholds_the_text_in_every_sink() {
    let r = redactor();
    let keys = [
        ("ghp_", "github-token"),
        ("github_pat_", "github-token"),
        ("sk-ant-", "api-key"),
        ("sk-", "api-key"),
        ("glpat-", "gitlab-token"),
        ("xoxb-", "slack-token"),
        ("xapp-1-", "slack-token"),
        ("AIza", "google-api-key"),
        ("", "K"),
    ];
    for (name, knows, sink) in sinks(&r) {
        for (head, label) in keys.iter().filter(|(head, _)| knows || !head.is_empty()) {
            let (body, len) = match *head {
                "" => (REGISTERED, 4),
                "AIza" => (&BODY[..35], 8),
                _ => (BODY, 8),
            };
            let mut fired = 0;
            for gap in GAPS {
                for at in [3, 6] {
                    let (a, b) = body.split_at(at);
                    let text = format!("bad key {head}{a}{gap}{b} end");
                    match withheld(name, &sink, &text) {
                        Some(got) => {
                            assert_eq!(got, *label, "{name} {text:?}");
                            let old = scrub::without_hidden(|| sink(&text));
                            assert!(shows(&old, body, 3), "{name} {text:?}: {old:?}");
                            fired += 1;
                        }
                        None => assert!(!shows(&sink(&text), body, len), "{name} {text:?}"),
                    }
                }
            }
            assert!(fired > 0, "{name} {head:?} never withheld");
        }
    }
}

/// What the rule leaves to chela#601: a text is never lost to a guess, or for a word behind a
/// token that is masked already.
#[test]
fn what_is_no_certain_find_changes_no_sink() {
    let r = redactor();
    for (name, _, sink) in sinks(&r) {
        for gap in GAPS {
            for text in [
                format!("build ok{gap}step 3 of 7{gap} passed"),
                format!("Authorization: Bear{gap}er {BODY}"),
                format!("pass{gap}word={BODY}"),
                format!("ghp_{BODY}{gap}next word"),
                format!("task{gap}-abcdefghijklmnopqrstuvw"),
                format!("{gap}ghp_{BODY}{gap} {REGISTERED}{gap}"),
                format!("{gap}password=]\\\r{REGISTERED} a"),
                format!("{gap}x {}", REGISTERED.replace("-v", "\0-v")),
            ] {
                assert_eq!(withheld(name, &sink, &text), None, "{name} {text:?}");
            }
        }
    }
}

/// Texts a second pass once read differently after a mask on part of them: each sink gives its
/// old output or one marker, so whatever reads it next shows no more than before.
#[test]
fn a_later_pass_shows_no_more_than_before() {
    let r = redactor();
    let v = "Zq8Kd3Rt6Wm1Xb";
    let tail = &BODY[..22];
    let mut texts = vec![
        format!("[mpasswd=\"\n{v}"),
        format!("\\x17Authorization:Bearer \n{v}"),
        format!("passw\u{c}d=\"\n{v}"),
        format!("\\u200bAuthorization:r\n{v}"),
        format!("ghp_{tail}\u{200D}bearer {BODY}"),
        format!("glptt-{BODY}\u{200D}Authori\u{200D}zation={v}"),
    ];
    for before in ["ghp_", "sk-", "xoxb-", "xoxp-", "xapp-"] {
        for prefix in ["sq0atp-", "sq0csp-", "dckr_pat_"] {
            texts.push(format!("{before}{}\u{200B}{prefix}{tail}", &BODY[..20]));
        }
    }
    for text in &texts {
        for (first, _, a) in sinks(&r) {
            withheld(first, &a, text);
            for (second, _, b) in sinks(&r) {
                let both = |t: &str| scrub::final_mask(&b(&a(t))).into_owned();
                let old = scrub::without_hidden(|| both(text));
                for secret in [v, tail, BODY] {
                    let more = shows(&both(text), secret, 6) && !shows(&old, secret, 6);
                    assert!(!more, "{first}, {second}: {text:?}");
                }
            }
        }
    }
}

/// A part of a text is never withheld alone: its whole is read by a later pass.
#[test]
fn a_stream_keeps_its_old_text() {
    let text = format!("a ghp_{}[31m{} b", &BODY[..6], &BODY[6..]);
    let r = redactor();
    let mut stream = StreamingRedactor::new(r.clone());
    let sent = stream.push(&text).unwrap_or_default() + &stream.finish().unwrap_or_default();
    assert_eq!(sent, scrub::without_hidden(|| r.redact_for_display(&text)));
    assert_eq!(r.redact_for_display(&text), "[REDACTED:github-token]");
    let line = |t: &str| format!("a: {}", scrub::scrub_one_line(t));
    let out = scrub::withhold_split(&text, &line, &|_, _| Vec::new());
    assert_eq!(out, "[REDACTED:github-token]");
}

/// Unfinished strings, long runs of openers, and many tokens with one shown head: four times
/// the text may not cost sixteen times the time. The least of three runs, so load on the
/// machine does not fail it.
#[test]
fn the_hidden_scan_is_linear() {
    let cost = |text: &str| -> Duration {
        let run = |_| {
            let at = Instant::now();
            let sink = |t: &str| t.replace("\u{200B}", " ");
            std::hint::black_box(scrub::withhold_split(text, &sink, &|_, _| Vec::new()));
            at.elapsed()
        };
        (0..3).map(run).min().unwrap()
    };
    let units = [
        "\u{1b}]x",
        "\\u001b]x",
        "\\x1bPx",
        "\u{9d}x",
        "\\\\",
        "\\",
        "\u{1b}[",
        "\u{9b}1",
        "[1;",
        "&zwn",
        "\\u001b[1",
        "\u{1b}   ",
        "ghp_AAAA#\u{200B}bbbbbbbbbbbbbbbbbb ",
    ];
    for unit in units {
        let text = |n: usize| -> String {
            let units = (0..n).map(|i| unit.replace('#', &format!("{i:06}")));
            units.collect()
        };
        let small = cost(&text(8_000)).max(Duration::from_micros(200));
        let big = cost(&text(32_000));
        assert!(big < small * 10, "{unit:?}: {small:?} -> {big:?}");
    }
}
