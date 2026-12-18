//! chela#347 Tier 1: delegation instruction parsing.
//!
//! A delegated task arrives as free text — the caller (another agent) drops an
//! instruction block into our stdin that carries who sent it, where to reply,
//! and what the task is. This module turns that text into a
//! [`DelegationInfo`] so the kernel can pre-create a `TaskState` and enforce a
//! completion callback (the #346 gap: callbacks were silently lost when the
//! agent forgot them).
//!
//! Prefix detection is deliberately strict (input must START with a known
//! delegation marker after trimming) — a body that merely mentions
//! "delegated by" mid-prose is not a delegation and must not create a task.
//!
//! The field extraction helper ([`extract_prefix_field`]) is shared with
//! chela-kernel's `parse_ping_prefix` (R3 layering fix): both parsers split
//! `key:value` fields inside a bracketed/labelled header, and one helper means
//! the two cannot drift apart.

/// Metadata extracted from a delegation instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationInfo {
    /// Who delegated the task (e.g. `"psak"`).
    pub caller: String,
    /// The caller's tmux session, if the instruction names one.
    pub caller_tmux: Option<String>,
    /// Durable reply-file path (primary callback channel, chela#302 contract).
    pub reply_path: Option<String>,
    /// The caller's task id, if present.
    pub task_id: Option<String>,
    /// Issue reference (e.g. `"gobikom/chela#347"`), if present.
    pub issue: Option<String>,
    /// Repository path (e.g. `"/home/x/repos/chela"`), if present.
    pub repo: Option<String>,
    /// Whether the delegation arrived in `[Ping from ...]` bracket form,
    /// which populates PingContext and enables `ping_reply`. Plain-form
    /// delegations (`IMPLEMENT TASK (delegated by ...)`) do NOT populate
    /// PingContext, so the model must use write_file for the reply.
    pub ping_form: bool,
}

impl DelegationInfo {
    /// Whether this delegation's turn will have PingContext populated,
    /// enabling `ping_reply`. False for plain labelled delegations.
    pub fn has_ping_context(&self) -> bool {
        self.ping_form
    }
}

/// Known delegation prefixes. `[Ping from` is included because a ping that
/// carries a reply path delegates the obligation to answer it.
/// The marker forms. Entries 1-3 need a trailing space in the match arms
/// below (bare-word false positives: "delegated by" must be followed by a
/// caller), so they are stored WITHOUT it here and the arms add it — the
/// array drives `recognised` so the table and the check cannot drift
/// (review R1: three entries were previously unread decoration).
const DELEGATION_PREFIXES: [&str; 4] = [
    "IMPLEMENT TASK (delegated by",
    "delegated by ",
    "[Ping from ",
    "[Asked by ",
];

/// Extract a `key:value` field from a `|`-separated header body.
///
/// `body` is the raw text between a bracketed prefix's markers. Returns the first
/// non-empty match, ' '-trimmed only (a tab stays for check_target, chela#316). Public so
/// `chela_kernel::parse_ping_prefix` uses the same extraction rather than its
/// own copy (R3 layering fix: one helper, two parsers, no drift).
#[must_use]
pub fn extract_prefix_field(body: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}:");
    for field in body.split('|') {
        let field = field.trim_matches(' ');
        if let Some(value) = field.strip_prefix(&prefix) {
            let value = value.trim_matches(' ');
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// Parse a delegation instruction into [`DelegationInfo`].
///
/// Recognised shapes:
///
/// ```text
/// IMPLEMENT TASK (delegated by psak)
/// ...
/// Caller tmux: cw-x
/// Reply: /home/u/.task-state/ping-reply/psak/abc
/// Task ID: tmux-347
/// Issue: gobikom/chela#347
/// Project: /path/to/repo
/// ```
///
/// and the ping bracket form:
///
/// ```text
/// [Ping from psak | tmux:cw-x | reply:/home/u/.task-state/ping-reply/psak/abc]
/// ```
///
/// The reply path is kept as sent. chela#131 v3: the consumers (the delegation callback and
/// `ping_reply`) accept only the ABSOLUTE `$HOME/.task-state/ping-reply/<caller>/<id>` form
/// inside the session's ping-reply mailbox root; a `~/...` path is never expanded and is
/// refused (the sender's inject names the refusal). The `~` fixtures below test the parser
/// only.
///
/// Returns `None` unless the input starts with a known prefix AND a caller
/// name can be extracted — a prefix without a caller is not a delegation.
#[must_use]
pub fn parse_delegation(input: &str) -> Option<DelegationInfo> {
    let trimmed = input.trim_start();
    let is_ping_form = trimmed.starts_with("[Ping from ") || trimmed.starts_with("[Asked by ");
    let mut info = DelegationInfo {
        caller: String::new(),
        caller_tmux: None,
        reply_path: None,
        task_id: None,
        issue: None,
        repo: None,
        ping_form: is_ping_form,
    };

    if !DELEGATION_PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
        return None;
    }
    if let Some(after) = trimmed.strip_prefix(DELEGATION_PREFIXES[0]) {
        // after is " psak)\n..." — caller ends at ')'
        let rest = after.strip_prefix(' ').unwrap_or(after);
        let end = rest.find(')')?;
        info.caller = rest[..end].trim().to_string();
        parse_labelled_fields(rest, &mut info);
    } else if trimmed.starts_with("[Ping from ") || trimmed.starts_with("[Asked by ") {
        // Bracketed form: fields are '|'-separated inside [...]
        let open = trimmed.find('[')?;
        let rest = &trimmed[open + 1..];
        let end = rest.find(']')?;
        let body = &rest[..end];
        // Strip the leading "Ping from " / "Asked by " marker so the caller
        // is the first bare field.
        let body = body
            .strip_prefix("Ping from ")
            .or_else(|| body.strip_prefix("Asked by "))
            .unwrap_or(body);
        parse_bracketed_body(body, &mut info);
    } else if let Some(rest) = trimmed.strip_prefix("delegated by ") {
        // Plain "delegated by psak\n..." — caller ends at newline.
        let end = rest.find('\n').unwrap_or(rest.len());
        info.caller = rest[..end].trim().to_string();
        parse_labelled_fields(rest, &mut info);
    }

    if info.caller.is_empty() {
        return None;
    }
    Some(info)
}

/// Parse `Key: value` labelled lines (the instruction-body format used by the
/// delegate-dev skill) into `info`.
fn parse_labelled_fields(text: &str, info: &mut DelegationInfo) {
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("Caller tmux:") {
            info.caller_tmux = non_empty(v.trim());
        } else if let Some(v) = line.strip_prefix("Reply:") {
            info.reply_path = non_empty(v.trim());
        } else if let Some(v) = line.strip_prefix("Task ID:") {
            info.task_id = non_empty(v.trim());
        } else if let Some(v) = line.strip_prefix("Issue:") {
            info.issue = non_empty(v.trim());
        } else if let Some(v) = line.strip_prefix("Project:") {
            info.repo = non_empty(v.trim());
        }
    }
}

/// Parse the `caller | tmux:x | reply:y` bracketed body (ping form).
fn parse_bracketed_body(body: &str, info: &mut DelegationInfo) {
    for field in body.split('|') {
        let field = field.trim();
        if let Some(v) = field.strip_prefix("tmux:") {
            info.caller_tmux = non_empty(v.trim());
        } else if let Some(v) = field.strip_prefix("reply:") {
            info.reply_path = non_empty(v.trim());
        } else if let Some(v) = field.strip_prefix("task:") {
            info.task_id = non_empty(v.trim());
        } else if info.caller.is_empty() && !field.is_empty() && !field.contains(':') {
            info.caller = field.to_string();
        }
    }
}

fn non_empty(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL_INSTRUCTION: &str = "\
IMPLEMENT TASK (delegated by psak)

Issue:    gobikom/chela#347
Project:  /home/openclaw/repos/agents/chela
Plan:     .prp-output/plans/chela-347.plan.md
Caller:   psak
Caller tmux: cw-claude-2068646-6
Task ID:  tmux-347-task-awareness
Reply:    ~/.task-state/ping-reply/psak/347-delegate

INSTRUCTIONS:
1. Do the thing.
";

    #[test]
    fn parse_delegation_extracts_all_fields() {
        let info = parse_delegation(FULL_INSTRUCTION).expect("prefix recognised");
        assert_eq!(info.caller, "psak");
        assert_eq!(info.caller_tmux.as_deref(), Some("cw-claude-2068646-6"));
        assert_eq!(
            info.reply_path.as_deref(),
            Some("~/.task-state/ping-reply/psak/347-delegate")
        );
        assert_eq!(info.task_id.as_deref(), Some("tmux-347-task-awareness"));
        assert_eq!(info.issue.as_deref(), Some("gobikom/chela#347"));
        assert_eq!(
            info.repo.as_deref(),
            Some("/home/openclaw/repos/agents/chela")
        );
    }

    #[test]
    fn parse_delegation_ping_bracket_form() {
        let info =
            parse_delegation("[Ping from psak | tmux:cw-1 | reply:~/.task-state/r/psak/a1] hi")
                .expect("ping prefix recognised");
        assert_eq!(info.caller, "psak");
        assert_eq!(info.caller_tmux.as_deref(), Some("cw-1"));
        assert_eq!(info.reply_path.as_deref(), Some("~/.task-state/r/psak/a1"));
    }

    #[test]
    fn parse_delegation_asked_by_form() {
        let info = parse_delegation("[Asked by dora | reply:~/.task-state/r/dora/x] q?")
            .expect("asked-by prefix recognised");
        assert_eq!(info.caller, "dora");
        assert_eq!(info.reply_path.as_deref(), Some("~/.task-state/r/dora/x"));
        assert_eq!(info.caller_tmux, None);
    }

    #[test]
    fn parse_delegation_plain_delegated_by_form() {
        let info = parse_delegation("delegated by dora\nReply: ~/.task-state/r/dora/x\nbody")
            .expect("plain prefix recognised");
        assert_eq!(info.caller, "dora");
        assert_eq!(info.reply_path.as_deref(), Some("~/.task-state/r/dora/x"));
    }

    #[test]
    fn parse_delegation_rejects_non_delegation_text() {
        assert!(parse_delegation("just a normal prompt").is_none());
        // Mid-prose mention is NOT a delegation (strict prefix match).
        assert!(parse_delegation("we talked about delegated by X earlier").is_none());
    }

    #[test]
    fn parse_delegation_requires_caller() {
        // Prefix present but caller empty → None.
        assert!(parse_delegation("IMPLEMENT TASK (delegated by )\nbody").is_none());
        assert!(parse_delegation("[Ping from ] no caller").is_none());
    }

    #[test]
    fn extract_prefix_field_shared_helper() {
        let body = "psak | tmux:cw-1 | reply:~/.task-state/r";
        assert_eq!(extract_prefix_field(body, "tmux").as_deref(), Some("cw-1"));
        assert_eq!(
            extract_prefix_field(body, "reply").as_deref(),
            Some("~/.task-state/r")
        );
        // Bare field (no colon) is not matched by key lookup.
        assert_eq!(extract_prefix_field(body, "caller"), None);
        // Empty value → None, not Some("").
        assert_eq!(extract_prefix_field("a | tmux:  | b", "tmux"), None);
        // chela#316 (tester round 3): only the format's ASCII-space padding is trimmed;
        // a tab or control char stays in the value for check_target to refuse.
        assert_eq!(
            extract_prefix_field("a | tmux: receiver\t | b", "tmux").as_deref(),
            Some("receiver\t")
        );
        assert_eq!(
            extract_prefix_field("a |  tmux:  receiver  | b", "tmux").as_deref(),
            Some("receiver")
        );
    }

    #[test]
    fn all_prefixes_are_known_good() {
        // Guards the const against accidental edit: exactly the four markers
        // the plan names.
        assert_eq!(DELEGATION_PREFIXES.len(), 4);
        assert_eq!(DELEGATION_PREFIXES[0], "IMPLEMENT TASK (delegated by");
    }
}
