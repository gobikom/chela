//! chela#257: the operator's gate rule file for `chela orchestrate --gate-file`.
//!
//! A [`RuleGate`] is a pure, in-process [`Gate`]: it matches the gate point (and, for
//! irreversible actions, the action token) by exact string equality and answers `allow`,
//! `need_human` or `deny`. The most severe matching rule wins; no match answers `Allow`.
//! Under [`crate::gate::Composed`] that can only *restrict*: dispatch and accept already
//! default to allow, and an irreversible `Allow` still needs a human CLI approval because the
//! rule gate is never registered as an approver.
//!
//! The file is read once, strictly: a symlink, a non-regular file, another owner, a group- or
//! world-writable file, more than 64 KiB, invalid UTF-8, an unknown key, point, action or
//! decision, or more than 256 rules is an error that names the line. A gate that cannot be
//! loaded refuses the run; it is never read as "no gate".
//!
//! ```toml
//! [[rule]]
//! point = "irreversible"        # dispatch | accept | irreversible
//! action = "git_push"           # optional, irreversible only
//! decision = "deny"             # allow | need_human | deny
//! reason = "no pushes from batches"   # optional
//! ```

use std::io::Read;
use std::path::Path;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use toml::Spanned;

use crate::gate::{
    sanitize_reason, Gate, GateCtx, GateDecision, GateError, GatePoint, IRREVERSIBLE_ACTIONS,
};

/// At most this many rules in one file.
pub const MAX_RULES: usize = 256;
const MAX_BYTES: u64 = 64 * 1024;
const REASON_MAX_CHARS: usize = 120;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    point: GatePoint,
    action: Option<String>,
    decision: GateDecision,
}

/// The loaded rules and the audit id `rules:<8 hex of sha256(file)>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleGate {
    id: String,
    rules: Vec<Rule>,
}

impl RuleGate {
    /// How many rules the file held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

impl Gate for RuleGate {
    fn id(&self) -> &str {
        &self.id
    }

    fn decide(&self, ctx: &GateCtx<'_>) -> Result<GateDecision, GateError> {
        let mut best = GateDecision::Allow;
        for rule in &self.rules {
            let hit =
                rule.point == ctx.point && rule.action.as_deref().is_none_or(|a| a == ctx.action);
            if hit && rule.decision.severity() > best.severity() {
                best = rule.decision.clone();
            }
        }
        Ok(best)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(default)]
    rule: Vec<RawRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    point: Spanned<String>,
    action: Option<Spanned<String>>,
    decision: Spanned<String>,
    reason: Option<Spanned<String>>,
}

fn line_of(text: &str, offset: usize) -> usize {
    let end = offset.min(text.len());
    text.as_bytes()[..end]
        .iter()
        .filter(|b| **b == b'\n')
        .count()
        + 1
}

/// Read and validate the rule file at the absolute `path`.
///
/// # Errors
/// A one-line message starting `gate file`, with `line N` where the problem is in the text.
pub fn load_rules(path: &Path) -> Result<RuleGate, String> {
    let bytes = read_private(path)?;
    let text = String::from_utf8(bytes).map_err(|_| "gate file: not valid UTF-8".to_string())?;
    parse_rules(&text)
}

fn read_private(path: &Path) -> Result<Vec<u8>, String> {
    let err = |why: &str| format!("gate file: {why}");
    if !path.is_absolute() {
        return Err(err("path must be absolute"));
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err(err("must be a regular file, not a symlink or directory")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(err("file not found")),
        Err(_) => return Err(err("cannot inspect the file")),
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|_| err("cannot open the file"))?;
    let meta = file
        .metadata()
        .map_err(|_| err("cannot inspect the opened file"))?;
    if !meta.is_file() {
        return Err(err("must be a regular file, not a symlink or directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: getuid has no arguments or memory preconditions.
        if meta.uid() != unsafe { libc::getuid() } {
            return Err(err("must be owned by the current user"));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(err("must not be group- or world-writable"));
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| err("cannot read the file"))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(err("larger than 64 KiB"));
    }
    Ok(bytes)
}

fn parse_rules(text: &str) -> Result<RuleGate, String> {
    let at = |offset: usize, why: &str| {
        format!(
            "gate file: line {}: {}",
            line_of(text, offset),
            sanitize_reason(why)
        )
    };
    let raw: RawFile =
        toml::from_str(text).map_err(|e| at(e.span().map_or(0, |s| s.start), e.message()))?;
    if raw.rule.is_empty() {
        return Err(at(0, "no [[rule]] entries"));
    }
    if raw.rule.len() > MAX_RULES {
        return Err(at(0, "more than 256 rules"));
    }
    let mut rules = Vec::with_capacity(raw.rule.len());
    for r in &raw.rule {
        let point = match r.point.get_ref().as_str() {
            "dispatch" => GatePoint::Dispatch,
            "accept" => GatePoint::Accept,
            "irreversible" => GatePoint::Irreversible,
            _ => {
                return Err(at(
                    r.point.span().start,
                    "point must be dispatch, accept or irreversible",
                ))
            }
        };
        let action = match &r.action {
            None => None,
            Some(a)
                if point == GatePoint::Irreversible
                    && IRREVERSIBLE_ACTIONS.contains(&a.get_ref().as_str()) =>
            {
                Some(a.get_ref().clone())
            }
            Some(a) if point == GatePoint::Irreversible => {
                return Err(at(a.span().start, "unknown irreversible action"));
            }
            Some(a) => {
                return Err(at(
                    a.span().start,
                    "action is only valid with point = \"irreversible\"",
                ))
            }
        };
        let reason = match &r.reason {
            Some(s) => sanitize_reason(
                &s.get_ref()
                    .chars()
                    .take(REASON_MAX_CHARS)
                    .collect::<String>(),
            ),
            None => "gate_rule".to_string(),
        };
        let decision = match r.decision.get_ref().as_str() {
            "allow" => GateDecision::Allow,
            "need_human" => GateDecision::NeedHuman(reason),
            "deny" => GateDecision::Deny(reason),
            _ => {
                return Err(at(
                    r.decision.span().start,
                    "decision must be allow, need_human or deny",
                ))
            }
        };
        rules.push(Rule {
            point,
            action,
            decision,
        });
    }
    let digest = format!("{:x}", Sha256::digest(text.as_bytes()));
    Ok(RuleGate {
        id: format!("rules:{}", &digest[..8]),
        rules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::Composed;

    const POINTS: [GatePoint; 3] = [
        GatePoint::Dispatch,
        GatePoint::Accept,
        GatePoint::Irreversible,
    ];

    fn ctx<'a>(point: GatePoint, action: &'a str) -> GateCtx<'a> {
        GateCtx {
            point,
            task_id: Some(1),
            dispatch_id: Some("d"),
            action,
            chain: &[],
        }
    }

    fn rule(point: &str, action: Option<&str>, decision: &str) -> String {
        let action = action.map_or(String::new(), |a| format!("action = \"{a}\"\n"));
        format!("[[rule]]\npoint = \"{point}\"\n{action}decision = \"{decision}\"\n")
    }

    #[test]
    fn parses_and_names_the_file() {
        let g = parse_rules(&rule("dispatch", None, "deny")).unwrap();
        assert_eq!((g.len(), g.is_empty()), (1, false));
        assert!(g.id().starts_with("rules:") && g.id().len() == 14);
        assert_ne!(
            g.id(),
            parse_rules(&rule("accept", None, "deny")).unwrap().id()
        );
    }

    #[test]
    fn most_severe_matching_rule_wins_and_exact_match_only() {
        let text = [
            rule("irreversible", Some("git_push"), "need_human"),
            rule("irreversible", Some("git_push"), "deny"),
            rule("irreversible", Some("gh_release"), "allow"),
        ]
        .concat();
        let g = parse_rules(&text).unwrap();
        assert!(matches!(
            g.decide(&ctx(GatePoint::Irreversible, "git_push")),
            Ok(GateDecision::Deny(_))
        ));
        assert_eq!(
            g.decide(&ctx(GatePoint::Irreversible, "git_push2")),
            Ok(GateDecision::Allow)
        );
        assert_eq!(
            g.decide(&ctx(GatePoint::Dispatch, "git_push")),
            Ok(GateDecision::Allow)
        );
    }

    #[test]
    fn errors_name_the_line() {
        for (text, want) in [
            ("[[rule]]\npoint = \"x\"\ndecision = \"deny\"\n", "line 2"),
            (
                "\n\n[[rule]]\npoint = \"dispatch\"\ndecision = \"nope\"\n",
                "line 5",
            ),
            (
                "[[rule]]\npoint = \"dispatch\"\ndecision = \"deny\"\ncolor = 1\n",
                "line 4",
            ),
            ("", "no [[rule]]"),
        ] {
            let e = parse_rules(text).unwrap_err();
            assert!(
                e.starts_with("gate file: line ") && e.contains(want),
                "{text:?}: {e}"
            );
        }
    }

    #[test]
    fn rule_cap() {
        let ok = rule("dispatch", None, "allow").repeat(MAX_RULES);
        assert_eq!(parse_rules(&ok).unwrap().len(), MAX_RULES);
        assert!(parse_rules(&format!("{ok}{}", rule("dispatch", None, "allow"))).is_err());
    }

    #[test]
    fn hostile_input_is_bounded_and_never_upgrades() {
        let g = parse_rules(&rule("irreversible", Some("git_push"), "deny")).unwrap();
        let long = "a".repeat(1 << 20);
        for action in [long.as_str(), "", "\0", "\u{202e}git_push", "git_push\n"] {
            assert_eq!(
                g.decide(&ctx(GatePoint::Irreversible, action)),
                Ok(GateDecision::Allow)
            );
        }
        let text = format!(
            "[[rule]]\npoint = \"dispatch\"\ndecision = \"deny\"\nreason = \"x\\u001b[31m{}\"\n",
            "r".repeat(500)
        );
        let Ok(GateDecision::Deny(r)) = parse_rules(&text)
            .unwrap()
            .decide(&ctx(GatePoint::Dispatch, "dispatch"))
        else {
            panic!()
        };
        assert!(r.len() <= 120 && !r.contains('\u{1b}'));
    }

    #[test]
    fn composed_is_never_less_restrictive_than_default() {
        let mut actions: Vec<&str> = IRREVERSIBLE_ACTIONS.to_vec();
        actions.push("unknown_action");
        for decision in ["allow", "need_human", "deny"] {
            for rule_action in IRREVERSIBLE_ACTIONS.iter().map(|a| Some(*a)).chain([None]) {
                let mut text = rule("irreversible", rule_action, decision);
                text += &rule("dispatch", None, decision);
                text += &rule("accept", None, decision);
                let gate = parse_rules(&text).unwrap();
                let composed = Composed::new(vec![Box::new(gate)]);
                for point in POINTS {
                    for action in &actions {
                        let got = composed.decide(&ctx(point, action)).decision.severity();
                        let base = Composed::default_policy()
                            .decide(&ctx(point, action))
                            .decision
                            .severity();
                        assert!(got >= base, "{point:?} {action} {decision}: {got} < {base}");
                    }
                }
            }
        }
    }

    #[test]
    fn action_list_is_unique() {
        let mut sorted = IRREVERSIBLE_ACTIONS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), IRREVERSIBLE_ACTIONS.len());
        assert!(IRREVERSIBLE_ACTIONS.contains(&"git_push"));
    }

    #[test]
    fn loader_refuses_unsafe_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("g.toml");
        std::fs::write(&p, rule("dispatch", None, "deny")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_rules(&p).is_ok());
        let link = dir.path().join("l.toml");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(load_rules(&link).unwrap_err().contains("regular file"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o620)).unwrap();
        assert!(load_rules(&p).unwrap_err().contains("writable"));
        assert!(load_rules(Path::new("g.toml"))
            .unwrap_err()
            .contains("absolute"));
        assert!(load_rules(&dir.path().join("none"))
            .unwrap_err()
            .contains("not found"));
    }
}
