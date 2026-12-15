//! chela#1432 r1 M5: the policy input summary is redacted before its 200-char cut with
//! the REAL executor's registered-secret redactor, not a test stub's. The summary is the
//! kernel's own, captured by an observer before the CLI's second redaction pass.

use chela_context::redactor::SecretRedactor;
use chela_context::Session;
use chela_kernel::{
    ApiClient, ApiRequest, AssistantEvent, ConversationRuntime, RuntimeError, StreamOutcome,
    TurnObserver,
};
use chela_tools::ChelaToolExecutor;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

const VALUE: &str = "QzXj7wvkPLm3RtY9";

/// One tool call, then text.
struct OneCall(Option<String>);
impl ApiClient for OneCall {
    fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
        let events = match self.0.take() {
            Some(input) => vec![
                AssistantEvent::ToolUse {
                    id: "c1".into(),
                    name: "bash".into(),
                    input,
                },
                AssistantEvent::MessageStop,
            ],
            None => vec![
                AssistantEvent::TextDelta("ok".into()),
                AssistantEvent::MessageStop,
            ],
        };
        Ok(StreamOutcome {
            events,
            provider_finished: true,
        })
    }
}

struct Summaries(Rc<RefCell<Vec<String>>>);
impl TurnObserver for Summaries {
    fn on_policy_evaluated(
        &mut self,
        tool: &str,
        _verdict: &str,
        _policy_id: &str,
        _reason: Option<&str>,
        summary: Option<&str>,
    ) {
        if tool == "bash" {
            self.0
                .borrow_mut()
                .push(summary.unwrap_or_default().to_string());
        }
    }
}

fn fragment(summary: &str) -> Option<String> {
    let chars: Vec<char> = VALUE.chars().collect();
    chars
        .windows(4)
        .map(|w| w.iter().collect::<String>())
        .find(|w| summary.contains(w.as_str()))
}

/// A `{"command": …}` input whose VALUE starts at char `at` (straddling 200 for 185..200).
fn command_at(at: usize) -> (String, String) {
    let command = format!("{}{VALUE} tail", ".".repeat(at - r#"{"command":""#.len()));
    let input = serde_json::json!({ "command": command }).to_string();
    assert_eq!(input.find(VALUE), Some(at));
    (command, input)
}

fn runtime(
    input: Option<String>,
    seen: &Rc<RefCell<Vec<String>>>,
) -> ConversationRuntime<OneCall, ChelaToolExecutor> {
    let secrets = HashMap::from([("TOKEN_A".to_string(), VALUE.to_string())]);
    // Every tool is forbidden: the call is summarised and refused, nothing runs.
    let deny_all = chela_policy::TierPolicy::new(HashMap::new(), chela_policy::ToolTier::Forbidden);
    ConversationRuntime::new(
        Session::new(),
        OneCall(input),
        ChelaToolExecutor::new().with_redactor(SecretRedactor::new(&secrets)),
        Box::new(deny_all) as Box<dyn chela_policy::PolicyEngine>,
        vec!["system".to_string()],
    )
    .with_observer(Box::new(Summaries(Rc::clone(seen))))
}

/// The dispatch and human-gate summaries, with the real executor, leave no ≥4-char
/// fragment of a registered value that straddles the cut. Mutant: `ChelaToolExecutor::
/// display_redactor` returns `None` (the cut leaves the value's head).
#[test]
fn the_real_executor_redacts_the_summary_before_the_cut() {
    for at in 185..=200 {
        let (command, input) = command_at(at);
        let seen = Rc::new(RefCell::new(Vec::new()));
        // A forbidden call ends the turn with an error; its summary was already reported.
        let _ = runtime(Some(input), &seen).run_turn("go");
        let _ = runtime(None, &seen).run_user_shell(&command);
        let seen = seen.borrow();
        assert_eq!(seen.len(), 2, "dispatch and human gate @ {at}: {seen:?}");
        for summary in seen.iter() {
            assert_eq!(fragment(summary), None, "@ {at}: {summary}");
        }
    }
}
