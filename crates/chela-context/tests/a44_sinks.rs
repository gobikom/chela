//! chela#44 rule A through every display sink of [`SecretRedactor`]: over generated inputs,
//! (S) no sink shows a byte origin/main's full sink hides, and (A) a value a key in the shared credential
//! set owns is hidden whatever its length. Seeds and runs from `CHELA_SUPERSET_SEEDS` /
//! `CHELA_SUPERSET_RUNS` (default one seed, 400 runs).

use chela_context::redactor::SecretRedactor;
use chela_transport::scrub::without_rule_a;
use std::collections::HashMap;

/// Visible text of a sink result: its markers dropped.
fn bare(t: &str) -> String {
    let mut out = String::new();
    let mut rest = t;
    while let Some(at) = rest.find("[REDACTED:") {
        out.push_str(&rest[..at]);
        match rest[at..].find(']') {
            Some(end) => rest = &rest[at + end + 1..],
            None => {
                rest = &rest[at..];
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

/// `head` shows no byte `main` hides: its visible text is part of main's, in order.
fn hides_what_main_hides(main: &str, head: &str) -> bool {
    let mut m = bare(main).chars().collect::<Vec<_>>().into_iter();
    bare(head).chars().all(|c| m.any(|d| d == c))
}

/// One generated input and the planted value a key in N owns (outside the exception set).
fn generate(next: &mut impl FnMut(usize) -> usize) -> (String, Option<String>) {
    const KEYS: [&str; 14] = [
        "token",
        "TOKEN",
        "secret",
        "pwd",
        "api_key",
        "apikey",
        "api-key",
        "password",
        "passphrase",
        "x_signature",
        "db_password",
        "build_token",
        "client_secret",
        "db.secret",
    ];
    const DECOYS: [&str; 5] = [
        "token_count",
        "tokens",
        "api_key_env",
        "retry",
        "secret_name",
    ];
    const BEFORE: [&str; 9] = [
        "",
        "x ",
        "export ",
        "?a=1&",
        "{\"cmd\":\"",
        "\n",
        "\\n",
        "[REDACTED:x] ",
        "\t",
    ];
    const AFTER: [&str; 9] = [
        "",
        " ",
        "  # keep",
        "&b=2",
        ";echo ok",
        "\n",
        "\"}",
        " cmd",
        "\u{b}next",
    ];
    const ALPHA: &[u8] = b"QVXJZ%";
    // The first character is never `%`: no value is only printf placeholders (exempt).
    let value: String = (0..1 + next(40))
        .map(|k| ALPHA[next(ALPHA.len() - usize::from(k == 0))] as char)
        .collect();
    let decoy = next(5) == 0;
    let key = if decoy {
        DECOYS[next(DECOYS.len())]
    } else {
        KEYS[next(KEYS.len())]
    };
    let (form, planted) = match next(8) {
        0 => (format!("\"{key}\":\"{value}\""), true),
        1 => (format!("{key}: \"{value}\""), true),
        2 => (format!("{key}='{value}'"), true),
        3 => (format!("{key} = {value}"), false),
        4 => (format!("{key}: {value}"), false),
        _ => (format!("{key}={value}"), true),
    };
    let text = format!(
        "{}{form}{}",
        BEFORE[next(BEFORE.len())],
        AFTER[next(AFTER.len())]
    );
    // A mask shape (`XXX`, round 3) is an exemption, not a planted value.
    let shape = value.len() >= 3 && value.bytes().all(|c| c == b'X');
    (text, (planted && !decoy && !shape).then_some(value))
}

#[test]
fn a44_every_sink_is_a_superset_of_main_and_hides_short_values() {
    let redactor = SecretRedactor::new(&HashMap::new());
    type SinkFn = fn(&SecretRedactor, &str) -> String;
    let sinks: [(&str, SinkFn); 5] = [
        ("display", |r, t| r.redact_for_display(t)),
        ("display_json", |r, t| r.redact_for_display_json(t)),
        ("display_safe", |r, t| r.display_safe(t)),
        ("one_line_safe", |r, t| r.one_line_safe(t)),
        ("separated", |r, t| r.redact_separated(t)),
    ];
    let seeds: Vec<u64> = std::env::var("CHELA_SUPERSET_SEEDS")
        .ok()
        .map(|v| v.split(',').filter_map(|x| x.trim().parse().ok()).collect())
        .unwrap_or_else(|| vec![44]);
    let runs: usize = std::env::var("CHELA_SUPERSET_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(400);
    let (mut total, mut planted, mut superset_fail, mut leaks) = (0, 0, 0, 0);
    for seed in seeds {
        let mut state = seed;
        let mut next = move |n: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((state >> 33) % n as u64) as usize
        };
        for _ in 0..runs {
            let (text, value) = generate(&mut next);
            total += 1;
            planted += usize::from(value.is_some());
            for (name, sink) in sinks {
                // The reference is origin/main's FULL sink (every rule but rule A), not Main's rules
                // alone (review A round 3b I2).
                let main = without_rule_a(|| sink(&redactor, &text));
                let head = sink(&redactor, &text);
                if !hides_what_main_hides(&main, &head) {
                    superset_fail += 1;
                    eprintln!("SUPERSET {name} {text:?}: main {main:?} / head {head:?}");
                }
                if value
                    .as_ref()
                    .is_some_and(|v| bare(&head).contains(v.as_str()))
                {
                    leaks += 1;
                    eprintln!("LEAK {name} {text:?} -> {head:?}");
                }
            }
        }
    }
    eprintln!(
        "a44 sinks: {total} inputs x 5 sinks, {planted} planted, {superset_fail} superset \
         failures, {leaks} leaks"
    );
    assert_eq!(superset_fail, 0);
    assert_eq!(leaks, 0);
    assert!(
        planted * 2 > total,
        "too few planted rows: {planted}/{total}"
    );
}

/// Round 3 (review B I1): one multibyte input (é / 語 / 🔑 / a combining mark next to every
/// quote and escape form) and the value rule A must hide.
fn generate_multibyte(next: &mut impl FnMut(usize) -> usize) -> (String, String) {
    const KEYS: [&str; 5] = ["token", "passphrase", "pwd", "api_key", "x_secret"];
    const MB: [&str; 6] = ["é", "語", "🔑", "e\u{301}", "ü", "Q"];
    const FORMS: [(&str, &str); 10] = [
        ("\"", "\""),
        ("'", "'"),
        ("\\\"", "\""),
        ("\\'", "'"),
        ("\\\"", "\\\""),
        ("\\\\\"", "\""),
        ("", ""),
        ("$'", "'"),
        ("\"\"", ""),
        ("x\"", "\""),
    ];
    const AFTER: [&str; 6] = ["", "\n", " tail", "\"}", "\r\n", "Ω"];
    let value: String = (0..1 + next(5)).map(|_| MB[next(MB.len())]).collect();
    let (open, close) = FORMS[next(FORMS.len())];
    let text = format!(
        "{}{}={open}{value}{close}{}",
        ["", "x ", "\\n"][next(3)],
        KEYS[next(KEYS.len())],
        AFTER[next(AFTER.len())]
    );
    (text, value)
}

#[test]
fn a44_r3_multibyte_values_never_panic_or_leak_in_any_sink() {
    let redactor = SecretRedactor::new(&HashMap::new());
    type SinkFn = fn(&SecretRedactor, &str) -> String;
    let sinks: [(&str, SinkFn); 6] = [
        ("display", |r, t| r.redact_for_display(t)),
        ("display_json", |r, t| r.redact_for_display_json(t)),
        ("display_safe", |r, t| r.display_safe(t)),
        ("one_line_safe", |r, t| r.one_line_safe(t)),
        ("separated", |r, t| r.redact_separated(t)),
        ("incomplete_guard", |r, t| {
            r.redact_with_incomplete_guard(t, true)
        }),
    ];
    let seeds: Vec<u64> = std::env::var("CHELA_SUPERSET_SEEDS")
        .ok()
        .map(|v| v.split(',').filter_map(|x| x.trim().parse().ok()).collect())
        .unwrap_or_else(|| vec![3]);
    let runs: usize = std::env::var("CHELA_SUPERSET_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(400);
    let (mut total, mut superset_fail, mut leaks) = (0, 0, 0);
    for seed in seeds {
        let mut state = seed;
        let mut next = move |n: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((state >> 33) % n as u64) as usize
        };
        for _ in 0..runs {
            let (text, value) = generate_multibyte(&mut next);
            total += 1;
            for (name, sink) in sinks {
                // The reference is origin/main's FULL sink (every rule but rule A), not Main's rules
                // alone (review A round 3b I2).
                let main = without_rule_a(|| sink(&redactor, &text));
                let head = sink(&redactor, &text);
                if !hides_what_main_hides(&main, &head) {
                    superset_fail += 1;
                    eprintln!("SUPERSET {name} {text:?}: main {main:?} / head {head:?}");
                }
                // The incomplete guard is a known-value and cut guard, not a pattern sink.
                if name != "incomplete_guard" && bare(&head).contains(value.as_str()) {
                    leaks += 1;
                    eprintln!("LEAK {name} {text:?} -> {head:?}");
                }
            }
        }
    }
    eprintln!(
        "a44 multibyte sinks: {total} inputs x 6 sinks (no panic), {superset_fail} superset \
         failures, {leaks} leaks (5 pattern sinks)"
    );
    assert_eq!((superset_fail, leaks), (0, 0));
}

/// Review A round 3b I2: a `password` key whose quoted value runs into an auth header. On
/// origin/main the later rules masked the header's tail; rule A must not take that away.
/// Every variant, every sink, against origin/main's full sink output.
#[test]
fn a44_r3b_password_then_header_family_keeps_main_s_masks() {
    let redactor = SecretRedactor::new(&HashMap::new());
    type SinkFn = fn(&SecretRedactor, &str) -> String;
    let sinks: [(&str, SinkFn); 5] = [
        ("display", |r, t| r.redact_for_display(t)),
        ("display_json", |r, t| r.redact_for_display_json(t)),
        ("display_safe", |r, t| r.display_safe(t)),
        ("one_line_safe", |r, t| r.one_line_safe(t)),
        ("separated", |r, t| r.redact_separated(t)),
    ];
    let keys = [
        "password\":\"",
        "\"password\":\"abc ",
        "password=\"",
        "password: \"",
        "pwd\":\"",
    ];
    let mids = [" \"", "\"", " ", "\" "];
    let headers = [
        "Authorization=",
        "Proxy-Authorization=",
        "Authorization: ",
        "x-api-key=",
    ];
    let openers = ["\"{\"", "\"Bearer {\"", "{", "\"", "\"Basic "];
    let tails = ["hunter2SECRET", "TAILSECRET tail", "hunter2SECRET \\"];
    // Round 3c (review B delta I): a backslash anywhere before (a JSON escape, a lone `\`).
    let prefixes = ["", "\\", "{\"a\":\"\\n\",\"", "C:\\dir "];
    let (mut total, mut fail) = (0, 0);
    for k in keys
        .iter()
        .flat_map(|k| prefixes.map(|p| format!("{p}{k}")))
    {
        for m in mids {
            for h in headers {
                for o in openers {
                    // Debug keeps one tail (the run stays short); release reads both.
                    for t in &tails[..if cfg!(debug_assertions) { 1 } else { 3 }] {
                        let text = format!("{k}{m}{h}{o}{t}");
                        for (name, sink) in sinks {
                            total += 1;
                            let main = without_rule_a(|| sink(&redactor, &text));
                            let head = sink(&redactor, &text);
                            if !hides_what_main_hides(&main, &head) {
                                fail += 1;
                                eprintln!("REGRESS {name} {text:?}: main {main:?} / head {head:?}");
                            }
                        }
                    }
                }
            }
        }
    }
    eprintln!("a44 r3b family: {total} sink runs, {fail} regressions vs full main");
    assert_eq!(fail, 0);
}

/// Round 3c: the main floor as a property. Over random inputs (the generated rows and the
/// password/header family, each after a random prefix that holds a backslash or not), every
/// sink's visible bytes are a part of the visible bytes of origin/main's full rule set.
#[test]
fn a44_r3c_every_sink_keeps_main_s_masks_over_random_inputs() {
    let redactor = SecretRedactor::new(&HashMap::new());
    type SinkFn = fn(&SecretRedactor, &str) -> String;
    let sinks: [(&str, SinkFn); 5] = [
        ("display", |r, t| r.redact_for_display(t)),
        ("display_json", |r, t| r.redact_for_display_json(t)),
        ("display_safe", |r, t| r.display_safe(t)),
        ("one_line_safe", |r, t| r.one_line_safe(t)),
        ("separated", |r, t| r.redact_separated(t)),
    ];
    const PREFIX: [&str; 9] = [
        "C:\\dir ",
        "\\x ",
        "",
        "\\",
        "\\\\",
        "{\"a\":\"\\n\",\"",
        "x\\y ",
        "\\\"",
        "a\\tb ",
    ];
    const KEYS: [&str; 6] = ["password", "passwd", "pwd", "token", "x_secret", "api_key"];
    const SEP: [&str; 4] = ["\":\"", "=\"", ": \"", "\":\"abc "];
    const MIDS: [&str; 5] = [" \"", "\"", " ", "\" ", ""];
    const HEADERS: [&str; 4] = [
        "Authorization=",
        "Proxy-Authorization=",
        "Authorization: ",
        "x-api-key=",
    ];
    const OPENERS: [&str; 5] = ["\"{\"", "\"Bearer {\"", "{", "\"", "\"Basic "];
    let seeds: Vec<u64> = std::env::var("CHELA_SUPERSET_SEEDS")
        .ok()
        .map(|v| v.split(',').filter_map(|x| x.trim().parse().ok()).collect())
        .unwrap_or_else(|| vec![44]);
    let runs: usize = std::env::var("CHELA_SUPERSET_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(400);
    let (mut total, mut fail) = (0, 0);
    for seed in seeds {
        let mut state = seed;
        let mut next = move |n: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            ((state >> 33) % n as u64) as usize
        };
        for _ in 0..runs {
            let prefix = PREFIX[next(PREFIX.len())];
            let body = if next(2) == 0 {
                generate(&mut next).0
            } else {
                format!(
                    "{}{}{}{}{}SECRETVAL{}",
                    KEYS[next(KEYS.len())],
                    SEP[next(SEP.len())],
                    MIDS[next(MIDS.len())],
                    HEADERS[next(HEADERS.len())],
                    OPENERS[next(OPENERS.len())],
                    ["", " tail", "\"}", "\n", " \\", "\\x"][next(6)]
                )
            };
            let suffix = ["", "", " \\", "\\x"][next(4)];
            let text = format!("{prefix}{body}{suffix}");
            total += 1;
            for (name, sink) in sinks {
                let main = without_rule_a(|| sink(&redactor, &text));
                let head = sink(&redactor, &text);
                if !hides_what_main_hides(&main, &head) {
                    fail += 1;
                    eprintln!("REGRESS {name} {text:?}: main {main:?} / head {head:?}");
                }
            }
        }
    }
    eprintln!("a44 r3c floor: {total} inputs x 5 sinks, {fail} regressions vs full main");
    assert_eq!(fail, 0);
}
