//! What the plain chat and a framed session (chela#609) share of `/goal` and `/compact`.
use chela_hooks::PreCompactOutcome;
use chela_kernel::compact::CompactionOutcome;
use chela_kernel::conversation::ManualCompactReport;
use chela_kernel::{ApiClient, ConversationRuntime, SkillPreparer, ToolExecutor};

/// The `command_reply` code of a `/goal` answer.
pub(crate) fn goal_code<C: ApiClient, T: ToolExecutor + SkillPreparer>(
    reply: &str,
    runtime: &ConversationRuntime<C, T>,
) -> &'static str {
    if reply.starts_with("[chela] /goal: goal not ")
        || runtime.goal().is_none() && runtime.goal_load_error().is_some()
    {
        "failed" // the store
    } else if reply.starts_with("[chela] /goal:") {
        "refused"
    } else {
        "ok"
    }
}

/// chela#844 W3-2: the `command_reply` code and the text of one `/compact` outcome; the
/// stream-json `compact` event already carries the numbers. B3, B6 and B10's exact phrasings
/// live here.
pub(crate) fn compact_reply(report: &ManualCompactReport) -> (&'static str, String) {
    // Nothing else in the report of a blocked attempt is meaningful. A fail-open hook failure
    // is NOT this case: compaction still ran.
    if let PreCompactOutcome::Blocked { reason } = &report.pre_compact_outcome {
        return ("blocked", format!("[chela] /compact: blocked — {reason}"));
    }
    if report.interrupted {
        let text = "[chela] /compact: interrupted — history untouched, back at the prompt";
        return ("interrupted", text.to_string());
    }
    let (before, after) = (report.tokens_before, report.tokens_after);
    let (code, mut text) = match report.outcome {
        // `rewrote_session`, never the token delta: a fallback rewrite can leave the estimate
        // unmoved or HIGHER.
        CompactionOutcome::NothingToSummarise if report.rewrote_session => (
            "ok",
            format!(
                "[chela] /compact: nothing summarisable — compacted {before} -> {after} est. \
                 tokens by fallback"
            ),
        ),
        CompactionOutcome::NothingToSummarise => (
            "nothing_to_compact",
            "[chela] /compact: nothing to compact yet".to_string(),
        ),
        _ => (
            "ok",
            format!(
                "[chela] /compact: {} — {before} -> {after} est. tokens",
                report.outcome.label()
            ),
        ),
    };
    if report.exhausted {
        text.push_str("\n[chela] /compact: still over target after compaction");
    }
    (code, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_compact_outcome_has_its_code_and_a_block_its_reason() {
        let mut report = ManualCompactReport {
            outcome: CompactionOutcome::NothingToSummarise,
            tokens_before: 9,
            tokens_after: 4,
            exhausted: false,
            interrupted: false,
            rewrote_session: false,
            pre_compact_outcome: PreCompactOutcome::Allow,
        };
        assert_eq!(compact_reply(&report).0, "nothing_to_compact");
        (report.rewrote_session, report.exhausted) = (true, true);
        let (code, text) = compact_reply(&report);
        assert_eq!((code, text.lines().count()), ("ok", 2));
        assert!(text.contains("compacted 9 -> 4 est. tokens by fallback"));
        report.interrupted = true;
        assert_eq!(compact_reply(&report).0, "interrupted");
        let reason = "not now".to_string();
        report.pre_compact_outcome = PreCompactOutcome::Blocked { reason };
        let blocked = "[chela] /compact: blocked — not now".to_string();
        assert_eq!(compact_reply(&report), ("blocked", blocked));
    }
}
