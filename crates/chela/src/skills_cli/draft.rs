//! The tools section of `chela skills create --from-last-task` (chela#45): names and counts from
//! the newest stored session of this folder that used a tool. No text of the session is copied.
use super::{redactor, Failure};
use chela_context::store::{list_sessions, SessionStore};
use chela_context::{
    open_read_only, session_messages, CanonicalCwd, ContentBlock, ConversationMessage, MessageRole,
};
use chela_transport::scrub::final_mask;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

const NO_TASK: Failure = (1, "no_task");
const IO: Failure = (3, "io_error");

pub(super) fn tools_used(cwd: &Path) -> Result<String, Failure> {
    let cwd = CanonicalCwd::resolve(cwd).map_err(|_| (3, "cwd_unresolved"))?;
    let path = SessionStore::default_path();
    if !path.try_exists().map_err(|_| IO)? {
        return Err(NO_TASK);
    }
    let db = open_read_only(&path).map_err(|_| IO)?;
    let (sessions, _) = list_sessions(&db, Some(&cwd)).map_err(|_| IO)?;
    for session in sessions {
        let transcript = session_messages(&db, &session.id, Some(&cwd)).map_err(|_| IO)?;
        let mut counts = BTreeMap::<String, usize>::new();
        for stored in transcript.messages {
            let message = ConversationMessage::from_stored(&stored.message_json).map_err(|_| IO)?;
            if message.role != MessageRole::Assistant {
                continue;
            }
            let called = message.blocks.into_iter().filter_map(|block| match block {
                ContentBlock::ToolUse { name, .. } => Some(name),
                _ => None,
            });
            for name in message.bridge_tools.into_iter().chain(called) {
                if is_tool_name(&name) {
                    *counts.entry(name).or_default() += 1;
                }
            }
        }
        if !counts.is_empty() {
            return Ok(render(counts));
        }
    }
    Err(NO_TASK)
}

/// The shape providers allow. A model can write anything as a name; other text is never shown.
fn is_tool_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn render(counts: BTreeMap<String, usize>) -> String {
    let redactor = redactor();
    let mut text = "\n## Tools the last task used\n\n".to_owned();
    for (name, count) in counts {
        let name = redactor.one_line_safe(&name);
        let _ = writeln!(text, "- {}: {count}", final_mask(&name));
    }
    text
}
