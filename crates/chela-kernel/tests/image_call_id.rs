//! chela#10: an image is attached only to the result of the call that returned it.

use std::sync::{Arc, Mutex};

use chela_context::session::{ImageMediaType, ToolImage};
use chela_kernel::{
    ApiClient, ApiRequest, AssistantEvent, ContentBlock, ConversationRuntime, PermissionPolicy,
    RuntimeError, Session, SkillExecution, SkillPreparer, StreamOutcome, ToolError, ToolExecutor,
};

/// Each send is the next scripted tool call, then plain text.
struct Calls(Vec<(&'static str, &'static str, &'static str)>);

impl ApiClient for Calls {
    fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
        let mut events: Vec<AssistantEvent> = if self.0.is_empty() {
            vec![AssistantEvent::TextDelta("done".into())]
        } else {
            let (id, name, input) = self.0.remove(0);
            vec![AssistantEvent::ToolUse {
                id: id.into(),
                name: name.into(),
                input: input.into(),
            }]
        };
        events.push(AssistantEvent::MessageStop);
        Ok(StreamOutcome {
            events,
            provider_finished: true,
        })
    }
}

/// Leaves one image, then fails with a credit stop, which ends the turn before any attach.
struct Stops(Arc<Mutex<Vec<ToolImage>>>);

impl ToolExecutor for Stops {
    fn execute(&mut self, _tool_name: &str, _input: &str) -> Result<String, ToolError> {
        let image = ToolImage::new(ImageMediaType::Png, "AAAA".to_string(), 3).unwrap();
        *self.0.lock().unwrap() = vec![image];
        Err(ToolError::child_credits_exhausted())
    }

    fn take_images(&mut self) -> Vec<ToolImage> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

impl SkillPreparer for Stops {
    fn prepare_skill(&self, _input: &str) -> Result<SkillExecution, ToolError> {
        Err(ToolError::new("no skills"))
    }
}

#[test]
fn a_stopped_calls_image_never_joins_another_calls_result() {
    let mut runtime = ConversationRuntime::new(
        Session::new(),
        Calls(vec![
            ("t1", "mcp__shots__take", "{}"),
            ("t2", "report_phase", r#"{"phase":"executing"}"#),
        ]),
        Stops(Arc::default()),
        PermissionPolicy::allow_all(),
        vec!["test".to_string()],
    )
    .with_max_iterations(4);
    runtime.run_turn("shoot").expect_err("the credit stop");
    runtime.run_turn("report").expect("the next turn");
    let messages = &runtime.session().messages;
    assert!(messages.iter().flat_map(|m| &m.blocks).any(|b| matches!(
        b,
        ContentBlock::ToolResult { tool_use_id, is_error: false, .. } if tool_use_id == "t2"
    )));
    assert!(!messages
        .iter()
        .flat_map(|m| &m.blocks)
        .any(|b| matches!(b, ContentBlock::Image(_))));
}
