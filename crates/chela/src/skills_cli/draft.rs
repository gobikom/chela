//! Draft a disabled project skill from a stored task, without replaying the session.
use super::import::{write_file, Target};
use super::{classify, Failure};
use crate::mcp_cli::{edit_config_locked, lock_config};
use crate::sessions::{chat_entry, cut_keeping_markers, is_compaction_head};
use chela_context::compaction::before_truncation_notice;
use chela_context::redactor::SecretRedactor;
use chela_context::store::{list_sessions_with_limit, SessionStore};
use chela_context::{
    open_read_only, session_messages, CanonicalCwd, ContentBlock, ConversationMessage,
    MessageOrigin, MessageRole,
};
use chela_kernel::{secrets::load_secrets, wake::WAKE_PROMPT_HEAD};
use chela_transport::scrub::final_mask;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

/// Heads of prompts that a program delivers as user text: wake-ups, agent pings, replies, mail.
const DELIVERED_HEADS: [&str; 4] = [
    WAKE_PROMPT_HEAD,
    "[Ping from ",
    "[Reply from ",
    "[chela mail #",
];

const NO_TASK: Failure = (1, "no_task");
const IO: Failure = (3, "io_error");
const SECRETS_UNAVAILABLE: Failure = (3, "secrets_unavailable");

pub(super) fn write(
    home: &Path,
    cwd: &Path,
    name: &str,
    target: Target<'_>,
) -> Result<(), Failure> {
    let cwd = CanonicalCwd::resolve(cwd).map_err(|_| (3, "cwd_unresolved"))?;
    // Missing values are load errors. The reserved-key override warning still loads the value.
    let secrets = load_secrets(None).map_err(|_| SECRETS_UNAVAILABLE)?;
    if secrets.unread_line {
        return Err(SECRETS_UNAVAILABLE);
    }
    let text = last_task(name, &cwd, &secrets.redactor)?;
    publish_disabled(home, name, || {
        target.write(|dir| write_file(&dir.join("SKILL.md"), text.as_bytes()))?;
        Ok(())
    })
}

fn publish_disabled(
    home: &Path,
    name: &str,
    publish: impl FnOnce() -> Result<(), Failure>,
) -> Result<(), Failure> {
    std::fs::create_dir_all(home).map_err(|_| IO)?;
    // Keep other config editors (including `enable`) out until publication or rollback.
    let lock = lock_config(home).map_err(classify)?;
    let added = edit_config_locked(
        home,
        &lock,
        || {},
        |object| super::set_disabled(object, name, true),
    )
    .map_err(classify)?;
    let result = publish();
    if result.is_err() && added {
        edit_config_locked(
            home,
            &lock,
            || {},
            |object| super::set_disabled(object, name, false),
        )
        .map_err(classify)?;
    }
    result
}

fn last_task(name: &str, cwd: &CanonicalCwd, redactor: &SecretRedactor) -> Result<String, Failure> {
    let path = SessionStore::default_path();
    if !path.try_exists().map_err(|_| IO)? {
        return Err(NO_TASK);
    }
    let db = open_read_only(&path).map_err(|_| IO)?;
    let (sessions, _) = list_sessions_with_limit(&db, Some(cwd), usize::MAX).map_err(|_| IO)?;
    for session in sessions {
        let transcript = session_messages(&db, &session.id, Some(cwd)).map_err(|_| IO)?;
        let (mut prompt, mut counts) = (None, BTreeMap::new());
        for stored in transcript.messages {
            let message = ConversationMessage::from_stored(&stored.message_json).map_err(|_| IO)?;
            match message.role {
                MessageRole::User
                    if prompt.is_none()
                        && message.origin == MessageOrigin::Prompt
                        && !is_compaction_head(&message) =>
                {
                    prompt = chat_entry(&message)
                        .map(|(_, text, _)| text)
                        .filter(|text| {
                            let text = text.trim_start();
                            !text.is_empty() && !DELIVERED_HEADS.iter().any(|h| text.starts_with(h))
                        });
                }
                MessageRole::Assistant => {
                    for name in message.bridge_tools {
                        *counts.entry(name).or_insert(0) += 1;
                    }
                    for block in message.blocks {
                        if let ContentBlock::ToolUse { name, .. } = block {
                            // Match the provider tool-name shape; never render arbitrary fields as a name.
                            if (1..=64).contains(&name.len())
                                && name
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                            {
                                *counts.entry(name).or_insert(0) += 1;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(prompt) = prompt {
            return Ok(render(name, &prompt, counts, redactor));
        }
    }
    Err(NO_TASK)
}

fn render(
    name: &str,
    prompt: &str,
    counts: BTreeMap<String, usize>,
    redactor: &SecretRedactor,
) -> String {
    // An already-cut stored prompt might end inside a secret. Do not disclose its prefix.
    let safe = if before_truncation_notice(prompt).is_some() {
        "(Earlier request was shortened in the session and cannot be shown safely.)".into()
    } else {
        redactor.one_line_safe(prompt)
    };
    let safe = final_mask(&safe);
    let mut shown = match safe.char_indices().nth(2000) {
        Some(_) => {
            let end = safe
                .char_indices()
                .nth(1999)
                .expect("more than 2000 characters")
                .0;
            format!("{}…", cut_keeping_markers(&safe, end))
        }
        None => safe.into_owned(),
    };
    let (mut run, mut longest) = (0, 2);
    for byte in shown.bytes() {
        run = if byte == b'`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat(longest + 1);
    if shown.is_empty() {
        shown.push_str("(No visible text.)");
    }
    let mut text = format!(
        "---\nname: \"{name}\"\ndescription: Replace this with a short description of the skill.\n---\n\n\
         ## Earlier request\n\nThis is the earlier request. Read it and rewrite it into steps.\n\n{fence}\n{shown}\n{fence}\n\n\
         ## Tools used\n\n"
    );
    if counts.is_empty() {
        text.push_str("None.\n");
    }
    for (name, count) in counts {
        let name = redactor.one_line_safe(&name);
        let _ = writeln!(text, "- {}: {count}", final_mask(&name));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp_cli::read_config;

    #[test]
    fn config_is_disabled_and_locked_at_publication_and_rollback_owns_its_entry() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path();
        for already_disabled in [false, true] {
            if already_disabled {
                std::fs::write(home.join("config.json"), r#"{"disabled_skills":["draft"]}"#)
                    .unwrap();
            }
            assert_eq!(
                publish_disabled(home, "draft", || {
                    assert!(read_config(home)
                        .unwrap()
                        .disabled_skills()
                        .contains("draft"));
                    let lock = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(home.join(".config.json.lock"))
                        .unwrap();
                    assert!(matches!(
                        lock.try_lock(),
                        Err(std::fs::TryLockError::WouldBlock)
                    ));
                    Err(IO)
                }),
                Err(IO)
            );
            assert_eq!(
                read_config(home)
                    .unwrap()
                    .disabled_skills()
                    .contains("draft"),
                already_disabled
            );
        }
    }
}
