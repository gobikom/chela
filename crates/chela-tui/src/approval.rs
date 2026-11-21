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
    pub request_id: String,
    pub tool: String,
    pub action: String,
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
    /// The wire action had characters `sanitize` removed or replaced (control
    /// characters, `\r`, tabs), so the edit buffer, seeded from `action`, is not the
    /// agent's exact text. `e` says so before the user sends it (#981).
    pub seed_changed: bool,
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
        let editable = EDITABLE_TOOLS.contains(&tool.as_str());
        Self {
            request_id,
            tool,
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
        }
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
