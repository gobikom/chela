//! chela#10: an MCP tool's images reach the session as `Image` blocks after the tool result,
//! go out with the next request, and never reach the session file or a failed result.

use std::sync::{Arc, Mutex};

use chela_context::session::{ImageMediaType, ToolImage};
use chela_kernel::{
    ApiClient, ApiRequest, AssistantEvent, ContentBlock, ConversationRuntime, PermissionPolicy,
    RuntimeError, Session, SkillExecution, SkillPreparer, StreamOutcome, ToolError, ToolExecutor,
};

/// The first 16 bytes of a PNG (signature + IHDR start), base64.
const PNG_B64: &str = "iVBORw0KGgoAAAANSUhEUg==";

fn png() -> ToolImage {
    ToolImage::new(ImageMediaType::Png, PNG_B64.to_string(), 16).unwrap()
}

/// Turn 1 calls the tool, turn 2 ends; every request is kept.
struct Scripted {
    sends: usize,
    requests: Arc<Mutex<Vec<ApiRequest>>>,
}

impl ApiClient for Scripted {
    fn stream(&mut self, request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
        self.requests.lock().unwrap().push(request);
        self.sends += 1;
        let events = if self.sends == 1 {
            vec![
                AssistantEvent::ToolUse {
                    id: "t1".into(),
                    name: "mcp__shots__take".into(),
                    input: "{}".into(),
                },
                AssistantEvent::MessageStop,
            ]
        } else {
            vec![
                AssistantEvent::TextDelta("done".into()),
                AssistantEvent::MessageStop,
            ]
        };
        Ok(StreamOutcome {
            events,
            provider_finished: true,
        })
    }
}

/// Returns one image per call; `fail` makes the call an error that still left an image.
struct Shots {
    fail: bool,
    pending: Vec<ToolImage>,
}

impl ToolExecutor for Shots {
    fn execute(&mut self, _tool_name: &str, _input: &str) -> Result<String, ToolError> {
        self.pending = vec![png()];
        if self.fail {
            return Err(ToolError::new("boom"));
        }
        Ok(png().placeholder())
    }

    fn take_images(&mut self) -> Vec<ToolImage> {
        std::mem::take(&mut self.pending)
    }
}

impl SkillPreparer for Shots {
    fn prepare_skill(&self, _input: &str) -> Result<SkillExecution, ToolError> {
        Err(ToolError::new("no skills"))
    }
}

fn run(fail: bool) -> (Session, Vec<ApiRequest>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let mut runtime = ConversationRuntime::new(
        Session::new(),
        Scripted {
            sends: 0,
            requests: Arc::clone(&requests),
        },
        Shots {
            fail,
            pending: Vec::new(),
        },
        PermissionPolicy::allow_all(),
        vec!["test".to_string()],
    )
    .with_max_iterations(4);
    let _ = runtime.run_turn("take a screenshot");
    let requests = std::mem::take(&mut *requests.lock().unwrap());
    (runtime.session().clone(), requests)
}

fn images_of(blocks: &[ContentBlock]) -> usize {
    blocks
        .iter()
        .filter(|b| matches!(b, ContentBlock::Image(_)))
        .count()
}

#[test]
fn mcp_image_follows_its_result_and_goes_out_with_the_next_request() {
    let (session, requests) = run(false);
    let tool = session
        .messages
        .iter()
        .find(|m| matches!(m.blocks.first(), Some(ContentBlock::ToolResult { .. })))
        .expect("a tool result");
    assert!(
        matches!(tool.blocks.as_slice(), [ContentBlock::ToolResult { output, .. }, ContentBlock::Image(image)]
            if output == "[image: png, 16 bytes]" && image.base64() == PNG_B64),
        "{:?}",
        tool.blocks
    );
    assert_eq!(requests.len(), 2);
    let sent: usize = requests[1]
        .messages
        .iter()
        .map(|m| images_of(&m.blocks))
        .sum();
    assert_eq!(sent, 1, "the second request carries the image");
    let file = session.to_json().render();
    assert!(!file.contains(PNG_B64), "never persisted: {file}");
    assert!(file.contains("[image: png, 16 bytes]"));
}

#[test]
fn an_error_result_keeps_no_image() {
    let (session, _) = run(true);
    let images: usize = session.messages.iter().map(|m| images_of(&m.blocks)).sum();
    assert_eq!(images, 0);
}
