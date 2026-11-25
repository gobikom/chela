//! Pending `approval_request` state and the `approval_answer` JSON shape it would
//! send (chela#651 P1b, AC-649-K). The authenticated channel that actually delivers
//! an answer live is T3's — same deferral as `main.rs`'s plain-line `submit`, whose
//! own comment already says "Multi-line prompts need the framed input (P1a); T3
//! wires it." T2 renders the card and builds the exact JSON; nothing is sent yet.

use serde_json::json;

/// Tool names the kernel is known to treat as editable (their original input has a
/// string `command` field — `crates/chela/src/session_mode.rs`'s `SessionGate::ask`).
/// The wire `approval_request` event carries no `editable` flag of its own — only the
/// kernel, which built the original input, can tell — so this is a local guess from
/// the tool name. A wrong guess only changes which key the card offers; sending `edit`
/// for a tool the kernel does not consider editable would come back `malformed` once
/// T3 wires live delivery, same as any other protocol mismatch at that boundary.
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
    /// `edit_seed` differs from `action`: `sanitize` replaced or removed characters
    /// (tabs, `\r`, other line breaks, control characters), so the edit does not
    /// start from the agent's exact text. `e` says what was replaced (#981, #987).
    pub seed_changed: bool,
    /// What `e` puts in the edit buffer: `action` through `sanitize`. The card and
    /// y/a use the raw `action`, escaped where shown (#984); the edit cannot, since
    /// the edit refuses any char that needs an escape.
    pub edit_seed: String,
    /// chela#1075 B21: `action` with credential shapes masked (the producer's `action_display`
    /// or the light scrub of `action`); `None` when nothing was masked. What the card and the
    /// transcript show. `action`, `action_hash` and `edit_seed` stay as sent.
    pub display_action: Option<String>,
    /// Like `display_action`, for `reason`.
    pub display_reason: Option<String>,
    /// How many parts the display copies hide (the producer's count, else the scrub's).
    pub hidden_parts: usize,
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
        let editable = EDITABLE_TOOLS.contains(&tool.as_str());
        Self {
            request_id,
            tool,
            edit_seed: action.clone(),
            action,
            action_hash,
            tier,
            rule,
            reason,
            editable,
            editing: false,
            saved_draft: None,
            malformed: Vec::new(),
            seed_changed: false,
            display_action: None,
            display_reason: None,
            hidden_parts: 0,
        }
    }

    /// The action as the card and transcript show it: the masked copy when there is one.
    pub fn shown_action(&self) -> &str {
        self.display_action.as_deref().unwrap_or(&self.action)
    }

    /// The reason as the card shows it.
    pub fn shown_reason(&self) -> &str {
        self.display_reason.as_deref().unwrap_or(&self.reason)
    }

    /// The `approval_answer` frame body this decision would send, per DESIGN §7:
    /// `{request_id, action_hash, decision: allow|allow_session|edit|deny, edited_command?}`.
    pub fn answer_json(&self, decision: &str, edited_command: Option<&str>) -> String {
        let mut obj = json!({
            "type": "approval_answer",
            "request_id": self.request_id,
            "action_hash": self.action_hash,
            "decision": decision,
        });
        if let Some(cmd) = edited_command {
            obj["edited_command"] = json!(cmd);
        }
        obj.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(tool: &str) -> PendingApproval {
        PendingApproval::new(
            "req1".into(),
            tool.into(),
            "rm -rf /tmp/x".into(),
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
        assert_eq!(a.shown_action(), "rm -rf /tmp/x");
        assert_eq!(a.shown_reason(), "destructive");
        a.display_action = Some("rm [REDACTED:x]".into());
        a.display_reason = Some("masked".into());
        assert_eq!(a.shown_action(), "rm [REDACTED:x]");
        assert_eq!(a.shown_reason(), "masked");
        assert_eq!(a.action, "rm -rf /tmp/x");
        let v: serde_json::Value = serde_json::from_str(&a.answer_json("allow", None)).unwrap();
        assert_eq!(v["action_hash"], "deadbeef");
    }

    #[test]
    fn editable_only_for_known_command_tools() {
        assert!(pending("bash").editable);
        assert!(!pending("read_file").editable);
    }

    #[test]
    fn answer_json_carries_request_id_hash_and_decision() {
        let v: serde_json::Value =
            serde_json::from_str(&pending("bash").answer_json("allow", None)).unwrap();
        assert_eq!(v["type"], "approval_answer");
        assert_eq!(v["request_id"], "req1");
        assert_eq!(v["action_hash"], "deadbeef");
        assert_eq!(v["decision"], "allow");
        assert!(v.get("edited_command").is_none());
    }

    #[test]
    fn edit_decision_carries_edited_command() {
        let v: serde_json::Value =
            serde_json::from_str(&pending("bash").answer_json("edit", Some("rm /tmp/x"))).unwrap();
        assert_eq!(v["decision"], "edit");
        assert_eq!(v["edited_command"], "rm /tmp/x");
    }

    #[test]
    fn deny_and_allow_session_round_trip() {
        for decision in ["deny", "allow_session"] {
            let v: serde_json::Value =
                serde_json::from_str(&pending("bash").answer_json(decision, None)).unwrap();
            assert_eq!(v["decision"], decision);
        }
    }
}
