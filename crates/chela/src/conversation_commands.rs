//! What the plain chat and a framed session (chela#609) share of `/goal`, `/compact` and `/retry`.
use chela_hooks::PreCompactOutcome;
use chela_kernel::compact::CompactionOutcome;
use chela_kernel::conversation::ManualCompactReport;
use chela_kernel::{AcStatus, ApiClient, ConversationRuntime, RuntimeError, SkillPreparer};
use chela_kernel::{TaskOutcome, TaskState, ToolExecutor, TurnEnd, TurnSummary};
use chela_transport::ExitCode;

pub(crate) fn is_file_command(name: &str) -> bool {
    matches!(name, "changes" | "diff" | "undo" | "redo")
}

pub(crate) fn file_command_line(line: &str) -> Option<(&str, &str)> {
    let line = line.strip_prefix('/')?;
    let (name, args) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    (is_file_command(name) && chela_transport::session_spool::reader::one_typed_line(line))
        .then_some((name, args.trim()))
}

fn replay_args(args: &str) -> Result<(Option<u32>, Vec<String>), &'static str> {
    if !chela_transport::session_spool::reader::command_args_ok(args) {
        return Err("Expected one line of file arguments");
    }
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut had_quotes = false;
    let mut chars = args.chars().chain(std::iter::once(' ')).peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if quoted && matches!(chars.peek(), Some('"' | '\\')) => {
                word.push(chars.next().unwrap());
            }
            '"' => {
                quoted = !quoted;
                had_quotes = true;
            }
            ch if ch.is_whitespace() && !quoted => {
                if had_quotes || !word.is_empty() {
                    tokens.push((std::mem::take(&mut word), had_quotes));
                    had_quotes = false;
                }
            }
            ch => word.push(ch),
        }
    }
    if quoted {
        return Err("Unclosed double quote in file arguments");
    }
    let mut tokens = tokens.into_iter().peekable();
    let number = match tokens.peek() {
        Some((s, false)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => Some(
            tokens
                .next()
                .unwrap()
                .0
                .parse()
                .map_err(|_| "Turn number is out of range")?,
        ),
        _ => None,
    };
    Ok((number, tokens.map(|(path, _)| path).collect()))
}

pub(crate) fn run_file_command<C: ApiClient, T: ToolExecutor + SkillPreparer>(
    name: &str,
    args: &str,
    runtime: &mut ConversationRuntime<C, T>,
    redactor: &chela_context::redactor::SecretRedactor,
    emitter: &chela_transport::StreamEmitter,
    reply_json: bool,
) {
    use chela_transport::{Event, TurnFileResult};
    let sink = reply_json.then_some(emitter);
    let reply = |code, text: &str| {
        crate::orchestrate_repl::say_coded(redactor, sink, name, Some(code), text)
    };
    if name == "changes" {
        if args.is_empty() {
            reply("ok", &chela_tools::turn_files::changes());
        } else {
            reply("refused", "Usage: /changes");
        }
        return;
    }
    if name == "diff" {
        let result = replay_args(args)
            .map_err(|reason| format!("{reason}\nUsage: /diff [N] [path ...]"))
            .and_then(|(n, paths)| chela_tools::turn_files::diff(n, &paths, redactor));
        match result {
            Ok((code, text)) => reply(code, &text),
            Err(reason) => reply("refused", &reason),
        }
        return;
    }
    let redo = name == "redo";
    let parsed = replay_args(args);
    let mut turn = parsed.as_ref().ok().and_then(|(n, _)| *n);
    let mut files = Vec::new();
    let (code, text) = match parsed
        .map_err(str::to_string)
        .and_then(|(n, paths)| chela_tools::turn_files::replay(redo, n, &paths))
    {
        Ok(report) => {
            turn = Some(report.turn);
            let applied = report
                .files
                .iter()
                .filter(|(_, result)| matches!(result.as_str(), "undone" | "redone"))
                .count();
            if applied != 0 {
                runtime.mark_reads_stale();
                runtime
                    .user_shell_ledger()
                    .file_replay(report.turn, redo, applied);
            }
            let mut text = format!("Turn {}", report.turn);
            for (path, result) in report.files {
                let label = chela_tools::turn_files::quote_path(&path);
                text += &format!("\n  {label}: {result}");
                files.push(TurnFileResult {
                    path: redactor.one_line_safe(&path),
                    result,
                });
            }
            if report.redo_lost != 0 {
                text += &format!(
                    "\nRedo was dropped for {} file change(s) (memory limit).",
                    report.redo_lost
                );
            }
            (
                if applied == files.len() {
                    "ok"
                } else if applied == 0 {
                    "refused"
                } else {
                    "partial"
                },
                text,
            )
        }
        Err(error) => ("refused", error),
    };
    emitter.emit_lossy(&Event::TurnFiles {
        turn,
        action: name.to_string(),
        files,
    });
    reply(code, &text);
}

#[cfg(test)]
#[test]
fn file_command_arguments_preserve_quoted_paths() {
    let (name, args) = file_command_line(r#"/undo 3 "some file" src/main.rs"#).unwrap();
    assert_eq!(name, "undo");
    assert_eq!(
        replay_args(args).unwrap(),
        (Some(3), vec!["some file".into(), "src/main.rs".into()])
    );
    assert_eq!(replay_args(r#""42""#).unwrap(), (None, vec!["42".into()]));
    let path = r#"บันทึก "review"\draft\"#;
    let quoted = chela_tools::turn_files::quote_path(path);
    assert_eq!(replay_args(&quoted).unwrap(), (None, vec![path.into()]));
    assert_eq!(
        replay_args(r#""some\file" two\\slashes"#).unwrap(),
        (None, vec![r"some\file".into(), r"two\\slashes".into()])
    );
    assert!(replay_args("3 \"not closed").is_err());
    assert!(file_command_line("/undoing").is_none());
    assert!(file_command_line("/undo\u{2028}3").is_none());
}

type Payload = serde_json::Map<String, serde_json::Value>;

/// chela#555: the task `/retry` resumes, of the tasks that ended: the LAST retryable one WITH
/// saved state. Husks without a state and later successes alike are skipped, so the recovery
/// flow in the auth-failure hint works.
pub(crate) fn last_retryable<'a>(
    ended: impl DoubleEndedIterator<Item = (TaskOutcome, Option<&'a TaskState>)>,
) -> Option<(TaskOutcome, TaskState)> {
    ended
        .rev()
        .filter(|(outcome, _)| crate::is_retryable_outcome(*outcome))
        .find_map(|(outcome, state)| Some((outcome, state?.clone())))
}

pub(crate) fn resume_prompt(outcome: TaskOutcome, ts: &TaskState) -> String {
    let pending: Vec<_> = ts
        .acceptance_criteria
        .iter()
        .filter(|ac| ac.status != AcStatus::Passed)
        .map(|ac| format!("  - [{}] {}", ac.id, ac.description))
        .collect();
    format!(
        "{}{}). Goal: {}. {}{}{}",
        crate::sessions::RETRY_PROMPT_HEAD,
        outcome.as_str(),
        ts.goal,
        pending.len(),
        crate::sessions::RETRY_PROMPT_LIST,
        pending.join("\n"),
    )
}

/// The outcome of the task that a turn ended, or `None` if it goes on (chela#280): a duplicate
/// ends nothing. `AssistantStopped` only ends a task when a delegation's callback already went
/// out: as Replied, not Done, while its work ACs are unverified. `delegation_info`
/// is required: `/retry` restores a passed callback without the delegation.
pub(crate) fn ended_task_outcome<C: ApiClient, T: ToolExecutor + SkillPreparer>(
    ended: TurnEnd,
    runtime: &ConversationRuntime<C, T>,
) -> Option<TaskOutcome> {
    if ended == TurnEnd::DuplicateSkipped {
        return None;
    }
    if ended == TurnEnd::AssistantStopped {
        runtime.delegation_info()?;
        let state = runtime.task_state().filter(|s| s.callback_passed())?;
        if !state.work_acs_passed() {
            return Some(TaskOutcome::Replied);
        }
    }
    Some(crate::task_outcome_for(ended))
}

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

/// Goal snapshots and provider resends for a framed session, which does not archive tasks.
#[derive(Default)]
pub(crate) struct Retry {
    failed: Vec<(TaskOutcome, TaskState)>,
    prompt: PromptRetry<Payload>,
    /// The last prompt was refused for its skill or an attachment, and never ran.
    refused: bool,
    last_failure_was_wake: bool,
}

pub(crate) fn record_failure_origin<C: ApiClient, T: ToolExecutor + SkillPreparer>(
    last_failure_was_wake: &mut bool,
    wake: bool,
    result: &Result<TurnSummary, RuntimeError>,
    runtime: &ConversationRuntime<C, T>,
) {
    if match result {
        Err(_) => true,
        Ok(summary) => {
            ended_task_outcome(summary.ended, runtime).is_some_and(crate::is_retryable_outcome)
        }
    } {
        *last_failure_was_wake = wake;
    }
}

impl Retry {
    /// Ends the turn's task where the plain chat archives it.
    pub(crate) fn turn_ended<C: ApiClient, T: ToolExecutor + SkillPreparer>(
        &mut self,
        payload: Option<&Payload>,
        result: &Result<TurnSummary, RuntimeError>,
        runtime: &mut ConversationRuntime<C, T>,
        retried_goal: Option<&str>,
    ) {
        let wake = payload.is_none();
        if let Some(payload) = payload {
            self.refused = false;
            self.prompt.record(result, runtime, || {
                let mut prompt = payload.clone();
                prompt.remove("steer_ids");
                prompt
            });
        }
        if matches!(result, Ok(s) if s.ended == TurnEnd::DuplicateSkipped) {
            return;
        }
        record_failure_origin(&mut self.last_failure_was_wake, wake, result, runtime);
        let outcome = match result {
            Err(error) if error.is_transient() => None,
            Err(error) => Some(error_task_outcome(error)),
            Ok(summary) => ended_task_outcome(summary.ended, runtime),
        };
        if let Some(goal) = retried_goal.filter(|goal| retry_goal_succeeded(goal, result, runtime))
        {
            self.failed.retain(|(_, state)| state.goal != goal);
        }
        let Some(outcome) = outcome else { return };
        // Wakes leave the framed task lifecycle alone unless they end a retryable typed task.
        if wake && (runtime.task_created_by_wake() || !crate::is_retryable_outcome(outcome)) {
            return;
        }
        let task = runtime
            .end_task()
            .filter(|_| !runtime.task_created_by_wake());
        if let Some(task) = task.filter(|_| crate::is_retryable_outcome(outcome)) {
            self.failed.retain(|(_, state)| state.goal != task.goal);
            self.failed.push((outcome, task));
        }
    }

    pub(crate) fn refuse_prompt(&mut self) {
        self.prompt = PromptRetry::default();
        self.refused = true;
    }

    /// The payload of the prompt to run, and the task state to restore for it.
    pub(crate) fn prompt(&self) -> Result<(Payload, Option<TaskState>), &'static str> {
        if self.refused {
            return Err("the last prompt was refused before it ran — nothing to retry");
        }
        if let Some(payload) = &self.prompt.resend {
            return Ok((payload.clone(), None));
        }
        let (outcome, state) = self.failed.last().cloned().ok_or_else(|| {
            nothing_to_retry(self.last_failure_was_wake, self.prompt.context_overflow)
        })?;
        let text = resume_prompt(outcome, &state).into();
        Ok((
            Payload::from_iter([("text".to_string(), text)]),
            Some(state),
        ))
    }
}

/// Resend state for the latest typed prompt, separate from saved task goals.
#[derive(Default)]
pub(crate) struct PromptRetry<P> {
    pub(crate) resend: Option<P>,
    pub(crate) context_overflow: bool,
}

impl<P> PromptRetry<P> {
    pub(crate) fn record<C: ApiClient, T: ToolExecutor + SkillPreparer>(
        &mut self,
        result: &Result<TurnSummary, RuntimeError>,
        runtime: &ConversationRuntime<C, T>,
        prompt: impl FnOnce() -> P,
    ) {
        self.context_overflow = matches!(result, Err(error) if retry_needs_smaller_context(error));
        self.resend = match result {
            Err(error) if resend_failed_prompt(error, runtime) => Some(prompt()),
            Ok(summary)
                if summary.ended == TurnEnd::Interrupted
                    && summary.tool_results.is_empty() // a resend would run the tools again
                    && runtime.task_state().is_none_or(|state| state.ended) =>
            {
                Some(prompt())
            }
            _ => None,
        };
    }
}

fn resend_failed_prompt<C: ApiClient, T: ToolExecutor + SkillPreparer>(
    error: &RuntimeError,
    runtime: &ConversationRuntime<C, T>,
) -> bool {
    (runtime.task_created_by_wake() || runtime.task_state().is_none_or(|state| state.ended))
        && !retry_needs_smaller_context(error)
        && (error.is_auth_failure()
            || error.is_transient()
            || error.is_rate_limited()
            || error.is_provider_budget_exhausted()
            || matches!(
                error.kind(),
                "provider_response"
                    | "retries_exhausted"
                    | "rate_limit_retries_exhausted"
                    | "credits_exhausted"
            ))
}

pub(crate) fn retry_goal_succeeded<C: ApiClient, T: ToolExecutor + SkillPreparer>(
    goal: &str,
    result: &Result<TurnSummary, RuntimeError>,
    runtime: &ConversationRuntime<C, T>,
) -> bool {
    matches!(result, Ok(turn) if turn.ended == TurnEnd::Done
        || (turn.ended == TurnEnd::AssistantStopped && runtime.task_goal_set_this_turn()))
        && runtime.task_state().is_some_and(|state| state.goal == goal)
}

fn retry_needs_smaller_context(error: &RuntimeError) -> bool {
    error.is_context_overflow() || error.is_context_exhausted_after_compaction()
}

pub(crate) fn nothing_to_retry(wake: bool, context_overflow: bool) -> &'static str {
    if wake {
        "The last failed turn was a wake, which cannot be retried."
    } else if context_overflow {
        "The failed prompt was too large to resend unchanged. Shorten it, run `/compact`, or switch to a larger-context model with `/model <name>`, then send it again."
    } else {
        "no retryable failed task found — nothing to retry"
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

    #[cfg(unix)]
    #[test]
    fn diff_does_not_invalidate_cached_reads_or_notify_the_model() {
        struct Untouched;
        impl ApiClient for Untouched {
            fn stream(
                &mut self,
                _: chela_kernel::ApiRequest,
            ) -> Result<chela_kernel::StreamOutcome, RuntimeError> {
                panic!("diff reached the model")
            }
        }
        impl SkillPreparer for Untouched {
            fn prepare_skill(
                &self,
                _: &str,
            ) -> Result<chela_kernel::SkillExecution, chela_kernel::ToolError> {
                panic!("diff prepared a skill")
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let ctx = chela_tools::file_ops::ConfinementContext {
            root,
            trusted_paths: vec![],
            paid_budget_dir: None,
            mailbox_root: None,
            mailbox_off: None,
        };
        chela_tools::turn_files::install(ctx.clone());
        chela_tools::turn_files::start_turn(1);
        chela_tools::file_ops::write_file_with_ctx("note", "text\n", &ctx).unwrap();
        chela_tools::turn_files::end_turn();
        let mut executor = chela_tools::ChelaToolExecutor::new().with_confinement(ctx.clone());
        let read_input = r#"{"path":"note"}"#;
        let first = executor.execute("read_file", read_input).unwrap();
        assert!(first.contains("text"));
        let seeded = executor.execute("read_file", read_input).unwrap();
        assert!(
            seeded.contains("identical to an earlier"),
            "the read cache was not seeded: {seeded}"
        );
        let mut runtime = ConversationRuntime::new(
            chela_context::Session::new(),
            Untouched,
            executor,
            chela_kernel::PermissionPolicy::allow_all(),
            vec!["system".into()],
        );
        let emitter = chela_transport::StreamEmitter::new(Box::new(std::io::sink()), "test");
        let r = chela_context::redactor::SecretRedactor::new(&Default::default());
        let patch = chela_tools::turn_files::diff(None, &[], &r).unwrap();
        assert_eq!(patch.0, "ok");
        assert!(patch.1.contains("+text\n"));
        run_file_command("diff", "", &mut runtime, &r, &emitter, true);
        let after = runtime
            .tool_executor_mut()
            .execute("read_file", read_input)
            .unwrap();
        assert!(
            after.contains("identical to an earlier"),
            "/diff invalidated the seeded cached read: {after}"
        );
        assert_eq!(
            runtime.user_shell_ledger().prompt_with_shared("next"),
            "next"
        );
        assert_eq!(chela_tools::turn_files::diff(None, &[], &r).unwrap(), patch);
    }

    #[test]
    fn a_retry_names_how_the_task_failed_and_what_is_left_of_it() {
        let mut task = TaskState::new("a");
        task.acceptance_criteria = [("ac1", AcStatus::Passed), ("ac2", AcStatus::Failed)]
            .map(|(id, status)| chela_kernel::AcceptanceCriterion {
                id: id.to_string(),
                description: "tests pass".to_string(),
                status,
            })
            .into();
        let policy = error_task_outcome(&RuntimeError::policy_blocked("rule", "no"));
        let failed = error_task_outcome(&RuntimeError::of_known_kind("no", "turn_failed"));
        let ended = [(failed, Some(&task)), (policy, Some(&task)), (failed, None)];
        let (outcome, state) = last_retryable(ended.into_iter()).expect("the first");
        assert_eq!(
            resume_prompt(outcome, &state),
            "[RETRY] Resume previous task (failed: failed). Goal: a. 1 ACs pending:\n  \
             - [ac2] tests pass"
        );
        assert_eq!(last_retryable([(policy, Some(&task))].into_iter()), None);
    }

    #[test]
    fn a_task_ends_with_the_outcome_that_the_archive_gets() {
        struct Fails;
        impl ApiClient for Fails {
            fn stream(
                &mut self,
                _: chela_kernel::ApiRequest,
            ) -> Result<chela_kernel::StreamOutcome, RuntimeError> {
                Err(RuntimeError::of_known_kind("no", "turn_failed"))
            }
        }
        let gone = RuntimeError::of_known_kind("too long", "turn_failed");
        let gone = RuntimeError::context_exhausted_after_compaction(gone);
        assert_eq!(error_task_outcome(&gone), TaskOutcome::Exhausted);

        const DELEGATED: &str = "IMPLEMENT TASK (delegated by caller)\n\n\
            Task ID:  t-1\nReply:    ~/.task-state/ping-reply/caller/t-1\n";
        let (passed, pending) = (AcStatus::Passed, AcStatus::Pending);
        for (prompt, callback, work, want) in [
            (DELEGATED, passed, passed, Some(TaskOutcome::Done)),
            (DELEGATED, passed, pending, Some(TaskOutcome::Replied)),
            (DELEGATED, pending, passed, None),
            // `/retry` restores a passed callback without the delegation.
            ("go on", passed, passed, None),
        ] {
            let mut runtime = ConversationRuntime::new(
                chela_context::Session::new(),
                Fails,
                chela_kernel::StaticToolExecutor::new(),
                chela_kernel::PermissionPolicy::allow_all(),
                vec!["system".to_string()],
            );
            runtime.run_turn(prompt).expect_err("the turn fails");
            let mut task = TaskState::new("a");
            task.acceptance_criteria = [("ac1", work), ("callback", callback)]
                .map(|(id, status)| chela_kernel::AcceptanceCriterion {
                    id: id.to_string(),
                    description: String::new(),
                    status,
                })
                .into();
            runtime.restore_task_state(task);
            assert_eq!(runtime.delegation_info().is_some(), prompt == DELEGATED);
            let outcome = ended_task_outcome(TurnEnd::AssistantStopped, &runtime);
            assert_eq!(outcome, want, "{callback:?} {work:?}");
            assert_eq!(
                ended_task_outcome(TurnEnd::DuplicateSkipped, &runtime),
                None
            );
            let mut retry = Retry {
                failed: vec![(TaskOutcome::Failed, TaskState::new("previous"))],
                prompt: PromptRetry {
                    resend: Some(Payload::new()),
                    context_overflow: false,
                },
                refused: true,
                last_failure_was_wake: false,
            };
            let skipped = Ok(TurnSummary {
                ended: TurnEnd::DuplicateSkipped,
                assistant_messages: vec![],
                tool_results: vec![],
                iterations: 0,
                usage: Default::default(),
                context_exhausted: false,
            });
            let cases = [
                (Ok(TurnEnd::DoneFailed), true),
                (Ok(TurnEnd::ContextExhausted), true),
                (Ok(TurnEnd::Interrupted), true),
                (Ok(TurnEnd::Done), false),
                (Ok(TurnEnd::DuplicateSkipped), false),
                (Err(RuntimeError::of_known_kind("no", "turn_failed")), true),
                (Err(RuntimeError::transient("try later")), true),
                (
                    Err(RuntimeError::of_known_kind("limit", "max-iterations")),
                    true,
                ),
            ];
            for (end, failed) in cases {
                let result = end.map(|ended| TurnSummary {
                    ended,
                    ..skipped.as_ref().unwrap().clone()
                });
                for wake in [false, true] {
                    let mut origin = !wake;
                    record_failure_origin(&mut origin, wake, &result, &runtime);
                    assert_eq!(origin, if failed { wake } else { !wake });
                }
            }
            retry.turn_ended(Some(&Payload::new()), &skipped, &mut runtime, None);
            assert!(!retry.refused);
            assert!(!runtime.task_state().unwrap().ended);
            assert!(retry.prompt.resend.is_none());
            assert_eq!(retry.failed.pop().unwrap().1.goal, "previous");

            runtime.end_task();
            let mut prompt = PromptRetry::default();
            let interrupted = Ok(TurnSummary {
                ended: TurnEnd::Interrupted,
                ..skipped.as_ref().unwrap().clone()
            });
            prompt.record(&interrupted, &runtime, || "interrupted prompt");
            assert_eq!(prompt.resend, Some("interrupted prompt"));
            let after_tool = Ok(TurnSummary {
                tool_results: vec![chela_kernel::ConversationMessage::tool_result(
                    "t", "bash", "ok", false,
                )],
                ..interrupted.as_ref().unwrap().clone()
            });
            prompt.record(&after_tool, &runtime, || "interrupted prompt");
            assert_eq!(prompt.resend, None, "the tool already ran");
            let mut payload = serde_json::from_value(serde_json::json!({
                "text": "again", "skill": "tidy", "attachments": ["notes.md"],
                "steer_ids": ["a", "b"]
            }))
            .unwrap();
            retry.turn_ended(
                Some(&payload),
                &Err(RuntimeError::credits_exhausted("p", "m")),
                &mut runtime,
                None,
            );
            payload.remove("steer_ids");
            assert_eq!(retry.prompt().unwrap().0, payload);
        }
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
