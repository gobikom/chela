//! chela#601: the same sinks, with and without an explicit final-display scope.
use chela_context::redactor::SecretRedactor;
use chela_transport::scrub::{scrub_one_line, whole_text};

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
