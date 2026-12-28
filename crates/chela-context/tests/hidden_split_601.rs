//! chela#601: a credential split by something no screen shows (a terminal sequence, a control,
//! format or zero-width char, raw or spelled as an escape) is masked by every display sink.
use chela_context::redactor::SecretRedactor;
use chela_transport::{scrub, text};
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
    let error = move |t: &str| text::error_line("c", t, &|t: &str| r.redact_for_display(t));
    vec![
        ("one_line", false, Box::new(scrub::scrub_one_line)),
        ("display", true, Box::new(|t| r.redact_for_display(t))),
        ("json", true, Box::new(|t| r.redact_for_display_json(t))),
        ("safe", true, Box::new(|t| r.display_safe(t))),
        ("one_line_safe", true, Box::new(|t| r.one_line_safe(t))),
        ("separated", true, Box::new(|t| r.redact_separated(t))),
        ("error", true, Box::new(error)),
    ]
}

#[test]
fn a_key_split_by_a_hidden_gap_is_masked_in_every_sink() {
    let r = redactor();
    let keys = [
        ("ghp_", BODY),
        ("github_pat_", BODY),
        ("sk-ant-", BODY),
        ("sk-", BODY),
        ("glpat-", BODY),
        ("xoxb-", BODY),
        ("Authorization: Bearer ", BODY),
        ("", REGISTERED),
    ];
    let mut shown = Vec::new();
    for (name, knows, sink) in sinks(&r) {
        for (head, tail) in keys.iter().filter(|(head, _)| knows || !head.is_empty()) {
            for gap in GAPS {
                for at in [0, 6, 14, 24] {
                    if head.is_empty() && at == 0 {
                        continue;
                    }
                    let (a, b) = tail.split_at(at);
                    let out = sink(&format!("bad key {head}{a}{gap}{b} end"));
                    let part = |w: &[u8]| out.contains(std::str::from_utf8(w).unwrap());
                    if tail.as_bytes().windows(8).any(part) || !out.contains("bad key") {
                        shown.push(format!("{name} {head}@{at} {gap:?}: {out:?}"));
                    }
                }
            }
        }
    }
    assert!(
        shown.is_empty(),
        "{} shown:\n{}",
        shown.len(),
        shown.join("\n")
    );
}

/// The spans of the joiner-free view land where they did before the other views were read:
/// placed in one set, the last mask moved and the token after it showed.
#[test]
fn a_new_mask_never_moves_a_joiner_mask() {
    let text = "Authorization\u{7}: Bearer TOK{Authorization: \u{1b}[12Bearer TOK\u{200d} z";
    let out = scrub::scrub_one_line(text);
    assert!(!out.contains("TOK"), "{out:?}");
}

/// An error line is masked more than once: a mask the first pass adds may not take along the
/// key the next one reads.
#[test]
fn an_error_line_shows_no_more_than_without_the_hidden_reading() {
    let r = redactor();
    let text = "\u{200d}passwd=\"\nAIzaCOZOBprxNiOhtzL8veAi0hGyvDBG75N3shy&efresh\"passwd:(\\u001b]\n\\007&";
    let line = || text::error_line("c", text, &|t: &str| r.redact_for_display(t));
    let old = scrub::without_hidden(line);
    assert!(!old.contains("efresh"), "{old:?}");
    assert_eq!(line(), old);
}

#[test]
fn hidden_gaps_in_text_without_a_key_change_no_mask() {
    let r = redactor();
    for (name, _, sink) in sinks(&r) {
        for gap in GAPS {
            let out = sink(&format!("build ok{gap}step 3 of 7{gap} passed"));
            assert!(!out.contains("REDACTED"), "{name} {gap:?}: {out:?}");
        }
    }
}

/// Unfinished strings and long runs of openers: four times the text may not cost sixteen
/// times the time. The least of three runs, so load on the machine does not fail it.
#[test]
fn the_hidden_scan_is_linear() {
    let cost = |text: &str| -> Duration {
        let run = |_| {
            let at = Instant::now();
            std::hint::black_box(scrub::hidden_views(text));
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
    ];
    for unit in units {
        let small = cost(&unit.repeat(8_000)).max(Duration::from_micros(200));
        let big = cost(&unit.repeat(32_000));
        assert!(big < small * 10, "{unit:?}: {small:?} -> {big:?}");
    }
}
