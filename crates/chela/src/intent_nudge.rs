//! chela#1011 UX5b: the intent-line nudge. Plain `--interactive` text sessions ask the model
//! for one short sentence of intent before a batch of tool calls; the pane already prints
//! assistant text between tool calls. A fixed constant (no runtime data), opt-out via
//! `CHELA_INTENT_NUDGE`. Every other session's system prompt is unchanged.

/// The nudge section, appended after the planning guidance. At most 3 lines, no placeholder.
pub(crate) const INTENT_NUDGE: &str = "\
Before a batch of tool calls, write one short sentence saying what you are about to do next.
Keep it to that single plain line: the next action, not a plan or a walkthrough.
Skip it for a single quick call.";

/// chela#1086 M2: what `CHELA_INTENT_NUDGE` says.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Nudge {
    On,
    Off,
    /// Set to something that is not a known value: the nudge stays on, and startup
    /// says so once (the raw value, for the warning).
    OnUnrecognised(String),
}

/// `CHELA_INTENT_NUDGE`: only `0`, `false`, `off` or `no` (any case, trimmed) turn it off.
/// Unset, empty, `1`, `true`, `on` or `yes` leave it on quietly; any other value, non-UTF-8
/// included, leaves it on and is reported ([`unrecognised_warning`]).
pub(crate) fn parse_env(env: Option<&std::ffi::OsStr>) -> Nudge {
    let Some(raw) = env else {
        return Nudge::On;
    };
    let Some(value) = raw.to_str() else {
        return Nudge::OnUnrecognised("<non-UTF-8>".to_string());
    };
    let v = value.trim();
    let is = |set: &[&str]| set.iter().any(|o| v.eq_ignore_ascii_case(o));
    if is(&["0", "false", "off", "no"]) {
        Nudge::Off
    } else if v.is_empty() || is(&["1", "true", "on", "yes"]) {
        Nudge::On
    } else {
        Nudge::OnUnrecognised(value.to_string())
    }
}

/// The one startup line for an unrecognised value: one safe line, at most 32 chars of it.
pub(crate) fn unrecognised_warning(value: &str) -> String {
    let shown: String = chela_transport::text::sanitize_one_line(value)
        .chars()
        .take(32)
        .collect();
    format!(
        "chela: CHELA_INTENT_NUDGE={shown} not recognised; the intent nudge stays on (use 0/false/off/no)"
    )
}

/// Parse-time gate: plain-line (not framed) `--interactive` with text output, not opted out.
pub(crate) fn intent_nudge_applies(
    interactive: bool,
    framed: bool,
    text_output: bool,
    env: Option<&std::ffi::OsStr>,
) -> bool {
    interactive && !framed && text_output && parse_env(env) != Nudge::Off
}

/// Appends [`INTENT_NUDGE`] for a direct-API, non-hermetic session that has it enabled;
/// otherwise leaves `prompt` untouched.
pub(crate) fn apply_intent_nudge(
    prompt: &mut Vec<String>,
    enabled: bool,
    is_agent_model: bool,
    hermetic: bool,
) {
    if enabled && !is_agent_model && !hermetic {
        prompt.push(INTENT_NUDGE.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Vec<String> {
        vec![
            "identity".to_string(),
            chela_kernel::PLANNING_GUIDANCE.to_string(),
        ]
    }

    /// B1: bounded — at most 3 lines and 320 bytes, no placeholder or template characters.
    #[test]
    fn nudge_text_is_bounded_and_has_no_placeholders() {
        assert!(INTENT_NUDGE.lines().count() <= 3, "{INTENT_NUDGE}");
        assert!(INTENT_NUDGE.len() <= 320, "{} bytes", INTENT_NUDGE.len());
        for c in ['{', '}', '$', '<', '>'] {
            assert!(!INTENT_NUDGE.contains(c), "contains {c:?}");
        }
    }

    /// B2: asks for one short sentence and never for hidden reasoning.
    #[test]
    fn nudge_text_asks_for_one_sentence_not_reasoning() {
        let lower = INTENT_NUDGE.to_lowercase();
        for banned in ["step by step", "chain of thought", "reasoning", "think"] {
            assert!(!lower.contains(banned), "contains {banned:?}");
        }
        assert!(lower.contains("one short sentence"));
    }

    fn os(v: &str) -> Option<&std::ffi::OsStr> {
        Some(std::ffi::OsStr::new(v))
    }

    /// B3/B4/B5 truth table: only interactive + plain-line + text turns it on.
    #[test]
    fn applies_only_to_plain_interactive_text() {
        assert!(intent_nudge_applies(true, false, true, None), "B3");
        assert!(!intent_nudge_applies(true, true, true, None), "B4 framed");
        assert!(
            !intent_nudge_applies(true, false, false, None),
            "B5 stream-json"
        );
        assert!(!intent_nudge_applies(false, false, true, None), "one-shot");
        assert!(
            !intent_nudge_applies(true, false, true, os("off")),
            "opt-out"
        );
    }

    /// B8: the explicit off values, any case, surrounding whitespace trimmed.
    #[test]
    fn explicit_off_values_disable() {
        for v in [
            "0", "false", "off", "no", "FALSE", "Off", "NO", " 0 ", "\toff\n", " OFF ",
        ] {
            assert_eq!(parse_env(os(v)), Nudge::Off, "{v:?} must disable");
        }
    }

    /// B9: unset, empty and the known on values leave it on quietly.
    #[test]
    fn known_on_values_keep_it_on() {
        assert_eq!(parse_env(None), Nudge::On);
        for v in ["1", "true", "on", "", "  ", "yes", "TRUE"] {
            assert_eq!(parse_env(os(v)), Nudge::On, "{v:?} must keep it on");
        }
    }

    /// chela#1086 M2: a misspelled or non-UTF-8 value stays on, but is reported once.
    #[test]
    fn unrecognised_values_stay_on_and_are_reported() {
        for v in ["of", "nope", "00", "disable"] {
            assert_eq!(
                parse_env(os(v)),
                Nudge::OnUnrecognised(v.to_string()),
                "{v:?}"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let raw = std::ffi::OsStr::from_bytes(b"\xff");
            assert_eq!(
                parse_env(Some(raw)),
                Nudge::OnUnrecognised("<non-UTF-8>".to_string())
            );
        }
        let warning = unrecognised_warning(&format!("o\u{1b}[2Jf{}", "x".repeat(60)));
        assert!(!warning.contains('\u{1b}'), "{warning:?}");
        assert!(warning.contains("not recognised; the intent nudge stays on"));
        assert!(warning.len() < 160, "value capped at 32 chars: {warning}");
    }

    /// B10: disabled leaves the Vec byte-identical.
    #[test]
    fn disabled_leaves_prompt_unchanged() {
        let mut prompt = base();
        apply_intent_nudge(&mut prompt, false, false, false);
        assert_eq!(prompt, base());
    }

    /// B11: agent/ models and --self-test never get it.
    #[test]
    fn agent_model_and_hermetic_leave_prompt_unchanged() {
        let mut prompt = base();
        apply_intent_nudge(&mut prompt, true, true, false);
        assert_eq!(prompt, base(), "agent/ model");
        apply_intent_nudge(&mut prompt, true, false, true);
        assert_eq!(prompt, base(), "hermetic");
    }

    /// B12: exactly one element, equal to the constant, after the planning guidance.
    #[test]
    fn enabled_appends_exactly_the_nudge_after_planning_guidance() {
        let mut prompt = base();
        apply_intent_nudge(&mut prompt, true, false, false);
        assert_eq!(prompt.len(), base().len() + 1);
        assert_eq!(prompt[..2], base()[..]);
        assert_eq!(prompt[2], INTENT_NUDGE);
        assert_eq!(prompt[1], chela_kernel::PLANNING_GUIDANCE);
    }
}
