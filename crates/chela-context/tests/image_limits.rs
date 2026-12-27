//! chela#10: images count toward the context estimate and a session's image bytes are bounded.

use chela_context::session::{ImageMediaType, ToolImage};
use chela_context::{
    compact, estimate_messages_tokens, ContentBlock, ConversationMessage, Session,
};

/// One image, billed at this many tokens (Anthropic's per-image maximum).
const IMAGE_TOKENS: usize = 4_784;
const SESSION_BYTES: usize = 15 * 1024 * 1024;

fn image(len: usize) -> ToolImage {
    ToolImage::new(ImageMediaType::Png, "A".repeat(len.div_ceil(3) * 4), len).unwrap()
}

fn shot(id: &str, sizes: &[usize]) -> ConversationMessage {
    let mut message = ConversationMessage::tool_result(id, "mcp__s__shot", "shot", false);
    message.attach_tool_images(sizes.iter().map(|len| image(*len)).collect());
    message
}

fn call(id: &str) -> ConversationMessage {
    ConversationMessage::assistant(vec![ContentBlock::ToolUse {
        id: id.to_string(),
        name: "mcp__s__shot".to_string(),
        input: "{}".to_string(),
    }])
}

fn image_lens(messages: &[ConversationMessage]) -> Vec<usize> {
    messages
        .iter()
        .flat_map(|m| &m.blocks)
        .filter_map(|b| match b {
            ContentBlock::Image(image) => Some(image.decoded_len()),
            _ => None,
        })
        .collect()
}

fn output(message: &ConversationMessage) -> &str {
    match &message.blocks[0] {
        ContentBlock::ToolResult { output, .. } => output,
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_image_counts_in_the_estimate() {
    let plain = estimate_messages_tokens(&[shot("t1", &[])], false);
    let one = estimate_messages_tokens(&[shot("t1", &[3])], false);
    assert_eq!(one, plain + IMAGE_TOKENS);
}

#[test]
fn only_the_images_a_request_can_carry_are_counted() {
    let plain = estimate_messages_tokens(&[shot("t1", &[])], false);
    let many = estimate_messages_tokens(&[shot("t1", &[3; 25])], false);
    assert_eq!(many, plain + 20 * IMAGE_TOKENS);
}

#[test]
fn a_session_drops_its_oldest_images_over_the_byte_limit_and_says_so() {
    let five = ToolImage::MAX_BYTES;
    let mut session = Session::new();
    for id in ["a", "b", "c"] {
        session.push(shot(id, &[five]));
    }
    assert_eq!(image_lens(&session.messages), [five; 3], "at the limit");
    assert_eq!(five * 3, SESSION_BYTES);
    session.push(shot("d", &[3]));
    assert_eq!(image_lens(&session.messages), [five, five, 3]);
    assert!(
        output(&session.messages[0]).starts_with("[chela: an image of this result was dropped"),
        "{}",
        output(&session.messages[0])
    );
    assert!(output(&session.messages[0]).ends_with("shot"));
    assert_eq!(output(&session.messages[1]), "shot");
    // The note is part of the saved result; the bytes never are.
    let file = session.to_json().render();
    assert!(file.contains("was dropped") && !file.contains("AAAAAAAA"));
}

#[test]
fn one_result_over_the_limit_keeps_its_newest_images_and_one_note() {
    let five = ToolImage::MAX_BYTES;
    let mut session = Session::new();
    session.push(shot("a", &[five, five, five, five - 3, five - 6]));
    assert_eq!(image_lens(&session.messages), [five, five - 3, five - 6]);
    session.push(shot("b", &[five]));
    assert_eq!(image_lens(&session.messages), [five - 3, five - 6, five]);
    assert_eq!(
        output(&session.messages[0]).matches("was dropped").count(),
        1
    );
}

#[test]
fn compaction_drops_old_images_before_messages() {
    let messages: Vec<_> = ["a", "b", "c", "d"]
        .iter()
        .flat_map(|id| [call(id), shot(id, &[3])])
        .collect();
    let kept = compact(&messages, 2 * IMAGE_TOKENS, 2, false);
    assert_eq!(
        kept.len(),
        messages.len(),
        "no message is lost for an image"
    );
    assert_eq!(image_lens(&kept).len(), 1);
    assert_eq!(kept.last(), messages.last(), "the newest image stays");
    assert!(output(&kept[1]).contains("was dropped"));
    assert!(estimate_messages_tokens(&kept, false) <= 2 * IMAGE_TOKENS);
}

#[test]
fn compaction_drops_the_newest_image_only_when_the_result_cannot_fit() {
    let messages = [call("a"), shot("a", &[3, 3, 3])];
    let kept = compact(&messages, 10, 2, false);
    assert!(image_lens(&kept).is_empty());
    assert!(output(&kept[1]).contains("was dropped"));

    let fits = estimate_messages_tokens(&[call("a"), shot("a", &[3])], false) + 50;
    assert_eq!(image_lens(&compact(&messages, fits, 2, false)).len(), 1);
}

#[test]
fn an_image_that_exactly_fits_is_kept() {
    let messages = [call("a"), shot("a", &[3])];
    let exact = estimate_messages_tokens(&messages, false);
    assert_eq!(compact(&messages, exact, 2, false), messages);
}

#[test]
fn an_unknown_window_keeps_the_newest_image() {
    let messages = [call("a"), shot("a", &[3, 3])];
    assert_eq!(image_lens(&compact(&messages, 0, 2, false)).len(), 1);
}

#[test]
fn an_under_budget_session_keeps_every_image() {
    let messages = [call("a"), shot("a", &[3, 3])];
    assert_eq!(compact(&messages, 100_000, 2, false), messages);
}

#[test]
fn compaction_drops_history_before_the_newest_image() {
    let messages = [
        ConversationMessage::user_text("h".repeat(4 * IMAGE_TOKENS)),
        call("a"),
        shot("a", &[3, 3]),
    ];
    let fits = estimate_messages_tokens(&[call("a"), shot("a", &[3])], false) + 50;
    let kept = compact(&messages, fits, 2, false);
    assert_eq!((kept.len(), image_lens(&kept).len()), (2, 1));
}
