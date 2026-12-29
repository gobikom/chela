//! chela#10: a held image must not end a turn that would continue without it.

use chela_context::session::{ImageMediaType, ToolImage};
use chela_context::{ContentBlock, TokenUsage};
use chela_kernel::{
    ApiClient, ApiRequest, AssistantEvent, ConversationRuntime, PermissionPolicy, RuntimeError,
    Session, SkillExecution, SkillPreparer, StreamOutcome, ToolError, ToolExecutor, TurnEnd,
};

/// One batch of four tool calls, then a plain answer. A summary request gets a short summary.
struct Api {
    turns: usize,
    provider_tokens: u32,
}

impl ApiClient for Api {
    fn stream(&mut self, request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
        let summary = request
            .system_prompt
            .first()
            .is_some_and(|s| s.starts_with("You compress"));
        let mut events = vec![];
        if summary {
            events.push(AssistantEvent::TextDelta("short summary".into()));
        } else {
            self.turns += 1;
            if self.turns == 1 {
                for i in 0..4 {
                    events.push(AssistantEvent::ToolUse {
                        id: format!("t{i}"),
                        name: if i == 3 {
                            "mcp__s__shot".into()
                        } else {
                            "mcp__s__read".into()
                        },
                        input: format!("{{\"i\":{i}}}"),
                    });
                }
                events.push(AssistantEvent::Usage(TokenUsage {
                    input_tokens: self.provider_tokens,
                    output_tokens: 50,
                    cache_creation_input_tokens: 0,
                    cache_read_input_tokens: 0,
                }));
            } else {
                events.push(AssistantEvent::TextDelta("finished".into()));
            }
        }
        events.push(AssistantEvent::MessageStop);
        Ok(StreamOutcome {
            events,
            provider_finished: true,
        })
    }
}

struct Tools {
    images: Vec<ToolImage>,
    chars: usize,
}

impl ToolExecutor for Tools {
    fn execute(&mut self, name: &str, _input: &str) -> Result<String, ToolError> {
        if name.ends_with("shot") {
            self.images = vec![ToolImage::new(ImageMediaType::Png, "AAAA".into(), 3).unwrap()];
            return Ok("shot".into());
        }
        Ok("x".repeat(self.chars))
    }

    fn take_images(&mut self) -> Vec<ToolImage> {
        std::mem::take(&mut self.images)
    }
}

impl SkillPreparer for Tools {
    fn prepare_skill(&self, _input: &str) -> Result<SkillExecution, ToolError> {
        Err(ToolError::new("none"))
    }
}

/// How the turn ended and how many images the session still holds.
fn run(history_tokens: usize, chars: usize) -> (TurnEnd, usize) {
    let mut session = Session::new();
    for _ in 0..10 {
        session.push(chela_context::ConversationMessage::user_text(
            "h".repeat(history_tokens / 10 * 4),
        ));
    }
    let mut runtime = ConversationRuntime::new(
        session,
        Api {
            turns: 0,
            provider_tokens: 105_000,
        },
        Tools {
            images: vec![],
            chars,
        },
        PermissionPolicy::allow_all(),
        vec!["test".into()],
    )
    .with_context_window(128_000)
    .with_max_iterations(5);
    let summary = runtime.run_turn("go").unwrap();
    let images = runtime
        .session()
        .messages
        .iter()
        .flat_map(|m| &m.blocks)
        .filter(|b| matches!(b, ContentBlock::Image(_)))
        .count();
    (summary.ended, images)
}

// The text is cut to its own allowance, so the image still fits beside it. The case where it
// does not fit and is dropped is in `chela_context::compaction`.
#[test]
fn a_held_image_does_not_exhaust_dense_context_at_ratio_three() {
    assert_eq!(run(35_000, 29_000), (TurnEnd::AssistantStopped, 1));
}

#[test]
fn a_held_image_does_not_exhaust_dense_context_at_ratio_three_and_a_half() {
    assert_eq!(run(30_000, 25_000), (TurnEnd::AssistantStopped, 1));
}

#[test]
fn the_newest_image_survives_a_compaction_it_fits() {
    assert_eq!(run(35_000, 1_000), (TurnEnd::AssistantStopped, 1));
}
