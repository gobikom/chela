//! What the plain chat and a framed session (chela#609) share of `/goal`, `/compact` and `/retry`.
use chela_hooks::PreCompactOutcome;
use chela_kernel::compact::CompactionOutcome;
use chela_kernel::conversation::ManualCompactReport;
use chela_kernel::{AcStatus, ApiClient, ConversationRuntime, RuntimeError, SkillPreparer};
use chela_kernel::{TaskOutcome, TaskState, ToolExecutor, TurnEnd, TurnSummary};
use chela_transport::ExitCode;

type Payload = serde_json::Map<String, serde_json::Value>;

/// The prompt that resumes a failed task and the state to restore for it, or why there is
/// none: the `retry_failed` message, then the renderer's text.
pub(crate) fn resume(
    found: Option<(TaskOutcome, Option<TaskState>)>,
) -> Result<(String, TaskState), [&'static str; 2]> {
    match found {
        Some((outcome, Some(ts))) if crate::is_retryable_outcome(outcome) => {
            let pending: Vec<_> = ts
                .acceptance_criteria
                .iter()
                .filter(|ac| ac.status != AcStatus::Passed)
                .map(|ac| format!("  - [{}] {}", ac.id, ac.description))
                .collect();
            let prompt = format!(
                "[RETRY] Resume previous task (failed: {}). Goal: {}. {} ACs pending:\n{}",
                outcome.as_str(),
                ts.goal,
                pending.len(),
                pending.join("\n"),
            );
            Ok((prompt, ts))
        }
        Some((outcome, None)) if crate::is_retryable_outcome(outcome) => Err([
            "no failed task with saved state to restore",
            "No failed task with saved state to restore.",
        ]),
        Some(_) => Err([
            "last task was not a failure — nothing to retry",
            "Last task was not a failure. Nothing to retry.",
        ]),
        None => Err([
            "no retryable failed task found — nothing to retry",
            "No retryable failed task found. Nothing to retry.",
        ]),
    }
}

/// The outcome a task that ended with `error` is remembered by.
pub(crate) fn error_task_outcome(error: &RuntimeError) -> TaskOutcome {
    match crate::exit_outcome_for_turn_error(error).0 {
        ExitCode::PolicyBlock => TaskOutcome::PolicyDenied,
        // chela#512: same archival outcome a `TurnEnd::ContextExhausted`
        // gets — the context is gone, not the task's logic.
        ExitCode::ContextExhausted => TaskOutcome::Exhausted,
        ExitCode::ProviderAuth => TaskOutcome::AuthExpired,
        _ => TaskOutcome::Failed,
    }
}

/// Goal and criteria make a task; its phase, its steps and what has passed are progress.
fn same_task(a: &TaskState, b: &TaskState) -> bool {
    let criteria = |t: &TaskState| -> Vec<_> {
        let all = t.acceptance_criteria.iter();
        all.map(|ac| (ac.id.clone(), ac.description.clone()))
            .collect()
    };
    a.goal == b.goal && criteria(a) == criteria(b)
}

/// How the last prompt of a framed session ended. That loop never archives a task, so this is
/// what `/retry` goes by.
#[derive(Default)]
pub(crate) struct LastPrompt {
    last: Option<(TaskOutcome, Option<TaskState>)>,
    /// The prompt billing refused before it saved any task state: sent again as it was.
    resend: Option<Payload>,
    /// The live task state when a task ended: a later prompt did not set it.
    closed: Option<TaskState>,
    /// A later prompt was refused for its skill or an attachment, and never ran.
    pub(crate) refused: bool,
}

impl LastPrompt {
    /// Remember a finished turn. As in the plain chat, a transient error and a skipped
    /// duplicate end no task, and a failure without a task keeps an earlier one resumable.
    /// `tasks` is the live state, then the one a rollback took away. The prompt's own task is
    /// the first that had not ended before, or that had failed and went on in this prompt.
    pub(crate) fn ended(
        &mut self,
        payload: &Payload,
        result: &Result<TurnSummary, RuntimeError>,
        tasks: [Option<&TaskState>; 2],
    ) {
        let outcome = match result {
            Ok(summary) if summary.ended == TurnEnd::DuplicateSkipped => return,
            Err(error) if error.is_transient() => return,
            Ok(summary) => crate::task_outcome_for(summary.ended),
            Err(error) => error_task_outcome(error),
        };
        (self.resend, self.refused) = (None, false);
        let failed = match &self.last {
            Some((o, Some(s))) if crate::is_retryable_outcome(*o) => Some(s),
            _ => None,
        };
        let is_own = |s: &&TaskState| match &self.closed {
            Some(c) if same_task(c, s) => c != *s && failed.is_some_and(|f| same_task(f, s)),
            _ => true,
        };
        let own = tasks.into_iter().flatten().find(is_own).cloned();
        let keep = own.is_none() && failed.is_some() && crate::is_retryable_outcome(outcome);
        if own.is_none() && matches!(result, Err(e) if e.is_credits_exhausted()) {
            self.resend = Some(payload.clone());
        }
        if !matches!(result, Ok(s) if s.ended == TurnEnd::AssistantStopped) {
            self.closed = tasks[0].cloned();
        }
        if !keep {
            self.last = Some((outcome, own));
        }
    }

    /// The payload of the prompt `/retry` runs, and the task state to restore for it.
    pub(crate) fn retry(&mut self) -> Result<(Payload, Option<TaskState>), [&'static str; 2]> {
        if self.refused {
            let message = "a prompt was refused before it ran — nothing to retry";
            return Err([message, message]);
        }
        if let Some(payload) = self.resend.clone() {
            return Ok((payload, None));
        }
        let (text, state) = resume(self.last.clone())?;
        self.closed = None;
        let payload = Payload::from_iter([("text".to_string(), text.into())]);
        Ok((payload, Some(state)))
    }
}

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

    fn turn(ended: TurnEnd) -> Result<TurnSummary, RuntimeError> {
        Ok(TurnSummary {
            assistant_messages: Vec::new(),
            tool_results: Vec::new(),
            iterations: 1,
            usage: chela_kernel::TokenUsage::default(),
            context_exhausted: false,
            ended,
        })
    }

    fn failed(kind: &'static str) -> Result<TurnSummary, RuntimeError> {
        Err(RuntimeError::of_known_kind("no", kind))
    }

    fn payload(text: &str) -> Payload {
        Payload::from_iter([("text".to_string(), text.into())])
    }

    /// The text `/retry` would run now, or its refusal.
    fn retry(last: &mut LastPrompt) -> String {
        match last.retry() {
            Ok((payload, _)) => payload["text"].as_str().expect("text").to_string(),
            Err([message, _]) => message.to_string(),
        }
    }

    const NOT_FAILED: &str = "last task was not a failure — nothing to retry";
    const NO_STATE: &str = "no failed task with saved state to restore";

    #[test]
    fn each_ending_decides_what_retry_does() {
        let (a, p) = (TaskState::new("a"), payload("p"));
        let resumed = |how| {
            format!("[RETRY] Resume previous task (failed: {how}). Goal: a. 0 ACs pending:\n")
        };
        let policy = Err(RuntimeError::policy_blocked("rule", "no"));
        for (result, expected) in [
            (turn(TurnEnd::Done), NOT_FAILED.to_string()),
            (turn(TurnEnd::AssistantStopped), NOT_FAILED.to_string()),
            (policy, NOT_FAILED.to_string()),
            (turn(TurnEnd::DoneFailed), resumed("failed")),
            (turn(TurnEnd::Interrupted), resumed("replied")),
            (turn(TurnEnd::ContextExhausted), resumed("exhausted")),
            (failed("turn_failed"), resumed("failed")),
            (failed("credits_exhausted"), resumed("failed")),
        ] {
            let mut last = LastPrompt::default();
            last.ended(&p, &result, [Some(&a), None]);
            assert_eq!(retry(&mut last), expected, "{result:?}");
        }
    }

    #[test]
    fn a_finished_goal_is_not_resumed_and_an_open_one_is() {
        let (a, p) = (TaskState::new("a"), payload("p"));
        let mut last = LastPrompt::default();
        last.ended(&p, &turn(TurnEnd::Done), [Some(&a), None]);
        last.ended(&p, &failed("turn_failed"), [Some(&a), None]);
        assert_eq!(retry(&mut last), NO_STATE);
        let mut last = LastPrompt::default();
        last.ended(&p, &turn(TurnEnd::AssistantStopped), [Some(&a), None]);
        last.ended(&p, &failed("turn_failed"), [Some(&a), None]);
        assert!(retry(&mut last).contains("Goal: a."));
        // The retried turn owns the task again.
        last.ended(&p, &turn(TurnEnd::Interrupted), [Some(&a), None]);
        assert!(retry(&mut last).contains("(failed: replied)"));
    }

    #[test]
    fn a_transient_error_a_duplicate_and_a_failure_without_a_task_keep_the_failed_one() {
        let (a, p) = (TaskState::new("a"), payload("p"));
        let mut last = LastPrompt::default();
        last.ended(&p, &failed("turn_failed"), [Some(&a), None]);
        for result in [
            Err(RuntimeError::transient("later")),
            turn(TurnEnd::DuplicateSkipped),
            failed("turn_failed"),
        ] {
            last.ended(&p, &result, [Some(&a), None]);
            assert!(last
                .retry()
                .is_ok_and(|(_, state)| state.as_ref() == Some(&a)));
            last.closed = Some(a.clone());
        }
        last.ended(&p, &turn(TurnEnd::AssistantStopped), [Some(&a), None]);
        let later = Err(RuntimeError::transient("later"));
        last.ended(&p, &later, [Some(&TaskState::new("b")), None]);
        assert_eq!(retry(&mut last), NOT_FAILED);
    }

    #[test]
    fn a_failed_prompt_owns_a_task_only_if_none_like_it_had_finished() {
        let (a, b, p) = (TaskState::new("a"), TaskState::new("b"), payload("p"));
        let mut moved = a.clone();
        (moved.phase_step, moved.phase_total) = (Some(1), Some(3));
        let mut last = LastPrompt::default();
        last.ended(&p, &turn(TurnEnd::Done), [Some(&a), None]);
        last.ended(&p, &turn(TurnEnd::Interrupted), [Some(&moved), None]);
        assert_eq!(retry(&mut last), NO_STATE);
        // The same goal with a new criterion is another task.
        let mut wider = a.clone();
        wider.acceptance_criteria = vec![chela_kernel::AcceptanceCriterion {
            id: "ac1".to_string(),
            description: "tests pass".to_string(),
            status: AcStatus::Pending,
        }];
        last.ended(&p, &turn(TurnEnd::Interrupted), [Some(&wider), None]);
        assert!(retry(&mut last).contains("[ac1] tests pass"));
        last.ended(&p, &turn(TurnEnd::Done), [Some(&a), None]);
        // The rollback of a failed turn brings the finished goal back.
        last.ended(&p, &failed("turn_failed"), [Some(&a), Some(&b)]);
        assert_eq!(last.retry().expect("b").1.as_ref(), Some(&b));
        // A failed goal that went on is resumed from where it is now, an open one as it was.
        let mut last = LastPrompt::default();
        last.ended(&p, &failed("turn_failed"), [Some(&a), None]);
        last.ended(&p, &turn(TurnEnd::Interrupted), [Some(&moved), None]);
        assert_eq!(last.retry().expect("a").1.as_ref(), Some(&moved));
        last.ended(&p, &failed("turn_failed"), [Some(&a), Some(&b)]);
        assert_eq!(last.retry().expect("a").1.as_ref(), Some(&a));
    }

    #[test]
    fn a_prompt_billing_refused_before_a_task_is_kept_until_a_prompt_ends() {
        let mut last = LastPrompt::default();
        last.ended(&payload("p"), &failed("credits_exhausted"), [None; 2]);
        for result in [
            Err(RuntimeError::transient("later")),
            turn(TurnEnd::DuplicateSkipped),
        ] {
            last.ended(&payload("q"), &result, [None; 2]);
            assert_eq!(last.retry(), Ok((payload("p"), None)));
        }
        last.refused = true;
        assert!(retry(&mut last).contains("refused before it ran"));
        last.ended(&payload("q"), &turn(TurnEnd::AssistantStopped), [None; 2]);
        assert_eq!(retry(&mut last), NOT_FAILED);
    }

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
