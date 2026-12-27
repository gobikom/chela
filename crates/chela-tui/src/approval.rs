//! Pending `approval_request` state and the `approval_answer` frame body that answers it
//! (chela#651 P1b, AC-649-K). With `--answer-approvals` the body is signed and sent through
//! `wire`; in the default mode nothing is sent.

use crate::thai_words::action_display;
use serde_json::{json, Value};

/// Tool names whose `command` a person may edit. The wire `approval_request` event carries no
/// `editable` flag; chela takes an edit when the original input has a string `command` (its
/// `SessionGate::ask`), which `command_of` reads back from the action.
const EDITABLE_TOOLS: &[&str] = &["bash", "monitor_start"];

pub struct PendingApproval {
    /// Raw wire value, never sanitized: `answer_json` echoes it to the kernel.
    pub request_id: String,
    pub tool: String,
    /// Raw wire action, never sanitized: y/a approve it, so the card shows it
    /// through `action_display`, which escapes what it cannot paint (#984).
    pub action: String,
    /// Raw wire value, never sanitized, like `request_id` (#987).
    pub action_hash: String,
    pub tier: String,
    pub rule: String,
    pub reason: String,
    pub editable: bool,
    pub editing: bool,
    /// The user's unsent input-box draft, stashed when `e` enters edit mode so
    /// `Esc` can restore it instead of discarding it (the edit buffer is
    /// otherwise indistinguishable from an ordinary abandoned draft).
    pub saved_draft: Option<String>,
    /// Wire fields that were missing, not a string, or empty where a value is
    /// required (#976). A card built from defaults cannot be allowed or edited:
    /// only n/d (deny) and esc work on it.
    pub malformed: Vec<&'static str>,
    /// What `e` puts in the edit buffer: the `command` of the action (`command_of`), then what
    /// the user made of it. Enter sends exactly the buffer.
    pub edit_seed: String,
    /// chela#1075 B21: `action` with credential shapes masked (the producer's `action_display`
    /// or the light scrub of `action`); `None` when nothing was masked. What the card and the
    /// transcript show. `action` and `action_hash` stay as sent.
    pub display_action: Option<String>,
    /// Like `display_action`, for `reason`.
    pub display_reason: Option<String>,
    /// How many `[REDACTED:` markers the shown copies (`shown_action` + `shown_reason`) hold.
    pub hidden_parts: usize,
    /// chela#471: the step ids of a proposed plan; the answer is then a `plan_decision`.
    pub plan: Option<Vec<String>>,
}

/// Fixed, non-sensitive text for a card refused because its action is not fully shown.
pub const DENY_ONLY_MASKED: &str =
    "part of this action is hidden, so it cannot be inspected in full: deny only (n/d)";

const MARK: &str = "[REDACTED:";

/// The `[REDACTED:<label>]` marker at the start of `s`, if one is complete.
fn marker_len(s: &str) -> Option<usize> {
    let rest = s.strip_prefix(MARK)?;
    let n = rest
        .bytes()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
        .count();
    (n > 0 && rest.as_bytes().get(n) == Some(&b']')).then_some(MARK.len() + n + 1)
}

/// Number of complete `[REDACTED:<label>]` markers in `s`.
pub fn count_markers(s: &str) -> usize {
    let at = s.match_indices(MARK);
    at.filter(|(i, _)| marker_len(&s[*i..]).is_some()).count()
}

/// The command in an action, which chela writes as `<tool>: <input as JSON>`. chela puts an
/// edited command into that same input, so its other fields stay. `None`, so no edit, when the
/// action does not read that way or holds a `[REDACTED` mark, or when the box cannot hold the
/// command as it is (a tab, a hidden character, an `é`): enter would be refused.
fn command_of(tool: &str, action: &str) -> Option<String> {
    let input = action.strip_prefix(tool)?.strip_prefix(": ")?;
    let input: Value = serde_json::from_str(input).ok()?;
    let command = input["command"].as_str()?;
    let whole = command.split('\n').all(|l| action_display(l) == l);
    (whole && !action.contains("[REDACTED")).then(|| command.to_string())
}

impl PendingApproval {
    pub fn new(
        request_id: String,
        tool: String,
        action: String,
        action_hash: String,
        tier: String,
        rule: String,
        reason: String,
    ) -> Self {
        // `tool` is the raw wire name: one that only looks like `bash` once control
        // chars are stripped (`ba\u{1b}sh`) is not editable (#1006 R1).
        let known = EDITABLE_TOOLS.contains(&tool.as_str());
        let command = known.then(|| command_of(&tool, &action)).flatten();
        Self {
            request_id,
            tool,
            editable: command.is_some(),
            edit_seed: command.unwrap_or_default(),
            action,
            action_hash,
            tier,
            rule,
            reason,
            editing: false,
            saved_draft: None,
            malformed: Vec::new(),
            display_action: None,
            display_reason: None,
            hidden_parts: 0,
            plan: None,
        }
    }

    /// The action as the card and transcript show it: the masked copy when there is one.
    pub fn shown_action(&self) -> &str {
        self.display_action.as_deref().unwrap_or(&self.action)
    }

    /// chela#1248: why this card can only be denied, when the approver cannot inspect the
    /// whole action: its shown copy differs from the raw action (masked or scrubbed). A
    /// fixed text, never the action. A reason-only mask does not count.
    pub fn deny_only_reason(&self) -> Option<&'static str> {
        self.display_action.is_some().then_some(DENY_ONLY_MASKED)
    }

    /// The reason as the card shows it.
    pub fn shown_reason(&self) -> &str {
        self.display_reason.as_deref().unwrap_or(&self.reason)
    }

    /// The `approval_answer` frame body this decision would send, per DESIGN §7:
    /// `{request_id, action_hash, decision: allow|allow_session|edit|deny, edited_command?}`.
    /// A plan is accepted with every step, or cancelled.
    pub fn answer_json(&self, decision: &str, edited_command: Option<&str>) -> Value {
        if let Some(ids) = &self.plan {
            let (id, hash) = (&self.request_id, &self.action_hash);
            let mut obj = json!({"type": "plan_decision", "plan_id": id, "plan_hash": hash});
            if decision == "deny" {
                obj["decision"] = json!("cancel");
            } else {
                obj["decisions"] = ids.iter().map(|id| (id.clone(), "approve")).collect();
            }
            return obj;
        }
        let mut obj = json!({
            "type": "approval_answer",
            "request_id": self.request_id,
            "action_hash": self.action_hash,
            "decision": decision,
        });
        if let Some(cmd) = edited_command {
            obj["edited_command"] = json!(cmd);
        }
        obj
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(tool: &str) -> PendingApproval {
        PendingApproval::new(
            "req1".into(),
            tool.into(),
            chela_policy::normalised_action(tool, &json!({"command": "rm -rf /tmp/x"})),
            "deadbeef".into(),
            "require_approval".into(),
            "r1".into(),
            "destructive".into(),
        )
    }

    /// B21: the shown copy is the masked one when set; the raw action and the answer's hash
    /// are untouched.
    #[test]
    fn shown_copy_prefers_the_masked_display_and_leaves_the_answer_alone() {
        let mut a = pending("bash");
        let built = r#"bash: {"command":"rm -rf /tmp/x"}"#;
        assert_eq!(a.shown_action(), built);
        assert_eq!(a.shown_reason(), "destructive");
        a.display_action = Some("rm [REDACTED:x]".into());
        a.display_reason = Some("masked".into());
        assert_eq!(a.shown_action(), "rm [REDACTED:x]");
        assert_eq!(a.shown_reason(), "masked");
        assert_eq!(a.action, built);
        let v: serde_json::Value = a.answer_json("allow", None);
        assert_eq!(v["action_hash"], "deadbeef");
    }

    /// chela#1248: only a masked action makes a card deny-only; a plain one and a
    /// reason-only mask keep the normal flow.
    #[test]
    fn masked_action_is_deny_only_reason_mask_is_not() {
        let mut a = pending("bash");
        assert!(a.deny_only_reason().is_none());
        a.display_reason = Some("masked [REDACTED:x]".into());
        assert!(a.deny_only_reason().is_none());
        a.display_action = Some("rm [REDACTED:x]".into());
        let why = a.deny_only_reason().expect("deny only");
        assert!(!why.contains("rm"));
    }

    #[test]
    fn editable_only_for_known_command_tools() {
        assert!(pending("bash").editable);
        assert!(!pending("read_file").editable);
    }

    #[test]
    fn answer_json_carries_request_id_hash_and_decision() {
        let v: serde_json::Value = pending("bash").answer_json("allow", None);
        assert_eq!(v["type"], "approval_answer");
        assert_eq!(v["request_id"], "req1");
        assert_eq!(v["action_hash"], "deadbeef");
        assert_eq!(v["decision"], "allow");
        assert!(v.get("edited_command").is_none());
    }

    #[test]
    fn edit_decision_carries_edited_command() {
        let v: serde_json::Value = pending("bash").answer_json("edit", Some("rm /tmp/x"));
        assert_eq!(v["decision"], "edit");
        assert_eq!(v["edited_command"], "rm /tmp/x");
    }

    #[test]
    fn deny_and_allow_session_round_trip() {
        for decision in ["deny", "allow_session"] {
            let v: serde_json::Value = pending("bash").answer_json(decision, None);
            assert_eq!(v["decision"], decision);
        }
    }

    /// Review R1 (#1116): a bare fragment is not a marker, so it is not counted.
    #[test]
    fn count_follows_complete_markers_only() {
        assert_eq!(count_markers("echo '[REDACTED:'"), 0);
        assert_eq!(count_markers("a [REDACTED:t] b [REDACTED:u]"), 2);
    }
}
