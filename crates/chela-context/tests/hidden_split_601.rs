//! chela#601: the same sinks, with and without an explicit final-display scope.
use chela_context::redactor::{SecretRedactor, StreamingRedactor};
use chela_transport::scrub::{scrub_one_line, whole_text};

#[test]
fn ordinary_display_masks_split_values() {
    let r = SecretRedactor::new(&[("K".into(), "Qa7SyntheticBlueCedar7174".into())].into());
    for hidden in ["\u{fe0f}", r"\u2060", "\x1b]0;title\x07", "\u{9b}31m"] {
        let input = format!("before Qa7Synthetic{hidden}BlueCedar7174 after");
        for sink in [
            SecretRedactor::redact_for_display,
            SecretRedactor::redact_for_display_json,
            SecretRedactor::display_safe,
            SecretRedactor::one_line_safe,
            SecretRedactor::redact_separated,
        ] {
            assert_eq!(sink(&r, &input), "before [REDACTED:K] after", "{hidden:?}");
        }
        let mut stream = StreamingRedactor::new(r.clone());
        let mut shown = stream.push(&input).unwrap_or_default();
        shown.extend(stream.finish());
        assert_eq!(shown, "before [REDACTED:K] after");
    }
}

#[test]
fn display_sinks_only_withhold_in_scope() {
    let r = SecretRedactor::new(&Default::default());
    let sinks: [&dyn Fn(&str) -> String; 6] = [
        &scrub_one_line,
        &|t| r.redact_for_display(t),
        &|t| r.redact_for_display_json(t),
        &|t| r.display_safe(t),
        &|t| r.one_line_safe(t),
        &|t| r.redact_separated(t),
    ];
    let split = format!("start ghp_{}[1;31m{} end", "K7".repeat(4), "q9".repeat(14));
    for sink in sinks {
        assert_eq!(sink(&split), split);
        assert_eq!(whole_text(|| sink(&split)), "[REDACTED:unaligned]");
        for unchanged in ["ไทย 👨\u{200D}💻", "ordinary [31m text"] {
            assert_eq!(whole_text(|| sink(unchanged)), sink(unchanged));
        }
    }

    let (head, tail) = ("xY".repeat(6), "z9".repeat(6));
    let name = format!("ghp_{}] arbitrary", "F7".repeat(15));
    let r = SecretRedactor::new(&[(name, format!("{head}{tail}"))].into());
    let split = format!("start {head}[1;31m{tail} end");
    assert_eq!(r.redact_for_display(&split), split);
    assert_eq!(
        whole_text(|| r.redact_for_display(&split)),
        "[REDACTED:unaligned]"
    );
    let mark = "[REDACTED:unaligned]";
    assert_eq!(
        whole_text(|| r.redact_for_display(mark)),
        r.redact_for_display(mark)
    );
}

#[test]
fn whole_text_checks_bracketed_prose() {
    let vendor = format!("ghp_K7[31m{}", "q9".repeat(14));
    let cases = [
        ("[REDACTED:note {value}]", vendor.as_str()),
        ("[REDACTED:note {value}]", "Qa7Synthetic[31mBlueCedar7174"),
        (r#"["[REDACTED:note {value}"]"#, vendor.as_str()),
    ];
    let r = SecretRedactor::new(&[("K".into(), "Qa7SyntheticBlueCedar7174".into())].into());
    let shown = cases.map(|(template, value)| {
        let text = template.replace("{value}", value);
        [
            SecretRedactor::redact_for_display,
            SecretRedactor::redact_for_display_json,
        ]
        .map(|sink| {
            assert_eq!(sink(&r, &text), text);
            whole_text(|| sink(&r, &text))
        })
    });
    assert_eq!(shown, [["[REDACTED:unaligned]"; 2]; 3]);
}

fn check_bracketed_output(text: &str, expected: &str) {
    let r = SecretRedactor::new(
        &[
            ("ZERO_WIDTH".into(), "zerowidth-Kj55".into()),
            (
                "TABBED".into(),
                "tabbedvalueQw83zZghp_OCq5X2a9ts38xx97fGQn".into(),
            ),
        ]
        .into(),
    );
    for sink in [
        SecretRedactor::redact_for_display,
        SecretRedactor::redact_for_display_json,
        SecretRedactor::display_safe,
        SecretRedactor::one_line_safe,
        SecretRedactor::redact_separated,
    ] {
        assert_eq!(whole_text(|| sink(&r, text)), expected);
    }
    let mut stream = StreamingRedactor::new(r);
    let mut shown = String::new();
    for (i, c) in text.char_indices() {
        shown.extend(whole_text(|| stream.push(&text[i..i + c.len_utf8()])));
    }
    shown.extend(whole_text(|| stream.finish()));
    assert_eq!(shown, expected);
}

#[test]
fn unknown_bracket_before_split_vendor_value() {
    let text = "[REDACTED:e]sk-j-7D3sOoe8TJP8AAjp6\u{200d}W";
    let expected = "[REDACTED:unaligned]";
    check_bracketed_output(text, expected);
    assert_eq!(whole_text(|| scrub_one_line(text)), expected);
}

#[test]
fn unknown_bracket_contains_split_registered_value() {
    check_bracketed_output(
        r"[REDACTED:zerow\x1bidth-Kj55]github_pat_KnDaBOYW12ZmktChot7N",
        "[REDACTED:unaligned]",
    );
}

#[test]
fn unknown_bracket_before_split_registered_value() {
    check_bracketed_output(
        "[REDACTED:e]tabbedvalueQw83zZghp_\u{200c}OCq5X2a9ts38xx97fGQn",
        "[REDACTED:unaligned]",
    );
}

#[test]
fn unknown_bracket_without_split_value_is_unchanged() {
    let text = "[REDACTED:e] ordinary [31m text";
    check_bracketed_output(text, text);
    assert_eq!(whole_text(|| scrub_one_line(text)), text);
}

#[test]
fn whole_text_skips_registered_masks() {
    let r = SecretRedactor::new(&[("K".into(), "Qa7SyntheticBlueCedar7174".into())].into());
    let text = r"before Qa7Synthetic\u200bBlueCedar7174 after";
    assert_eq!(
        whole_text(|| r.redact_for_display_json(text)),
        "before [REDACTED:K] after"
    );
}

#[test]
fn marker_adjacent_to_hidden_and_a_token() {
    let r = SecretRedactor::new(&[("K".into(), ["Qa7Synthetic", "BlueCedar7174"].concat())].into());
    let boundary = |text: &str| whole_text(|| r.redact_for_display_json(text));
    let token = "Q7w9-_C4";
    for marker in ["[REDACTED:github-token]", "[REDACTED:K]"] {
        for hidden in ["\x1b[0m", "\u{200b}", "\r", "\x1b[0m\u{200b}\r", "\u{ffa0}"] {
            for text in [
                format!("{marker}{hidden}{token}"),
                format!("{token}{hidden}{marker}"),
            ] {
                assert_eq!(r.redact_for_display_json(&text), text);
                assert_eq!(boundary(&text), "[REDACTED:unaligned]", "{text:?}");
            }
        }
        for suffix in [
            "\x1b[0m longword",
            "\x1b[0m\nlongword",
            "\x1b[0m\tlongword",
            "\x1b[0m.longword",
            "\x1b[0mshorter",
            "\r\nlongword",
            "longword",
        ] {
            let text = format!("{marker}{suffix}");
            assert_eq!(boundary(&text), text);
        }
    }
    let no_marker = "ordinary\u{200b}longword";
    assert_eq!(boundary(no_marker), no_marker);
    let forged = "[REDACTED:never-written][0mordinarylongword";
    assert_eq!(whole_text(|| scrub_one_line(forged)), forged);
    let genuine = forged.replace("never-written", "github-token");
    assert_eq!(
        whole_text(|| scrub_one_line(&genuine)),
        "[REDACTED:unaligned]"
    );
}

#[test]
fn registered_prefix_leaves_a_split_run_at_any_offset() {
    let prefix = ["Cobalt", "Orchid", "74"].concat();
    let rest = ["Mint", "Birch", "93", "Lavender"].concat();
    let r = SecretRedactor::new(
        &[
            ("PREFIX".into(), prefix.clone()),
            ("WHOLE".into(), format!("{prefix}{rest}")),
        ]
        .into(),
    );
    for offset in [0, 1, 4, 10] {
        let (head, tail) = rest.split_at(offset);
        let source = format!("{prefix}{head}\\x0b{tail}");
        let shown = format!("[REDACTED:PREFIX]{head}\\x0b{tail}");
        assert_eq!(r.redact_for_display_json(&source), shown, "{offset}");
        assert_eq!(
            whole_text(|| r.withhold("plain", &|_| shown.clone())),
            "[REDACTED:unaligned]",
            "marker run at offset {offset}",
        );
        assert_eq!(
            whole_text(|| r.redact_for_display_json(&source)),
            "[REDACTED:unaligned]",
            "final sink at offset {offset}",
        );
    }
}

#[test]
fn consecutive_sinks_keep_the_scope() {
    let split = format!("ghp_{}[1;31m{}", "K7".repeat(4), "q9".repeat(14));
    whole_text(|| {
        for _ in 0..2 {
            assert_eq!(scrub_one_line(&split), "[REDACTED:unaligned]");
        }
    });
    assert_eq!(scrub_one_line(&split), split);
}

#[test]
fn scope_restores_after_panic_and_is_inert_in_a_subagent() {
    let split = format!("ghp_{}[1;31m{}", "K7".repeat(4), "q9".repeat(14));
    if std::env::var_os("CHELA_SUBAGENT").is_some() {
        assert_eq!(whole_text(|| scrub_one_line(&split)), split);
        return;
    }
    let panic = std::panic::catch_unwind(|| whole_text(|| panic!("unwind the scope"))).unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"unwind the scope"));
    assert_eq!(scrub_one_line(&split), split);
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "scope_restores_after_panic_and_is_inert_in_a_subagent",
        ])
        .env("CHELA_SUBAGENT", "")
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stdout)
    );
}
