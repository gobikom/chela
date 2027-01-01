//! The tools section of `chela skills create --from-last-task` (chela#45): tool names from
//! the newest stored session of this folder that used a tool. No text of the session is copied.
//! No counts: an `agent/` turn is stored with each tool name once.
use super::{redactor, Failure};
use chela_context::store::{list_sessions, SessionStore};
use chela_context::{
    open_read_only, session_messages, CanonicalCwd, ContentBlock, ConversationMessage, MessageRole,
};
use chela_transport::scrub::final_mask;
use std::collections::BTreeSet;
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
    // A row that cannot be read is skipped, as in `sessions list`.
    for session in sessions {
        let transcript = session_messages(&db, &session.id, Some(&cwd)).map_err(|_| IO)?;
        let mut names = BTreeSet::<String>::new();
        for stored in transcript.messages {
            let message = ConversationMessage::from_stored(&stored.message_json).map_err(|_| IO)?;
            if message.role != MessageRole::Assistant {
                continue;
            }
            let called = message.blocks.into_iter().filter_map(|block| match block {
                ContentBlock::ToolUse { name, .. } => Some(name),
                _ => None,
            });
            names.extend(message.bridge_tools.into_iter().chain(called));
        }
        if !names.is_empty() {
            names.retain(|name| is_tool_name(name));
            return render(names);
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

fn render(names: BTreeSet<String>) -> Result<String, Failure> {
    if names.is_empty() {
        return Err(NO_TASK);
    }
    let redactor = redactor();
    let mut text = "\n## Tools the last task used\n\n".to_owned();
    for name in names {
        let _ = writeln!(text, "- {}", final_mask(&redactor.one_line_safe(&name)));
    }
    Ok(text)
}
