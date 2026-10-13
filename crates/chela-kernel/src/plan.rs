//! chela#651 P1d (K7): `propose_plan`, offered only with `--approval-channel` (and
//! refused without a gate). Advisory: it does not gate the tools the model calls.

use crate::approval::{PlanAnswer, PlanStep};

pub const PROPOSE_PLAN: &str = "propose_plan";
pub const PROPOSE_PLAN_DESCRIPTION: &str = "Propose an ordered plan to the user and wait \
for their decision. Each step is approved or skipped; execute only the approved steps, in \
order. Use it before multi-step work.";
const MAX_STEPS: usize = 32;
const MAX_ID: usize = 64;
const MAX_TITLE: usize = 200;
/// Inclusive ranges removed from step titles before anyone sees or hashes them:
/// general categories Cc and Cf, Default_Ignorable_Code_Point, U+2800 and
/// U+2028..U+2029 (Unicode 16.0; the test checks every code point).
const STRIPPED: [u32; 56] = [
    0x0, 0x1F, 0x7F, 0x9F, 0xAD, 0xAD, 0x34F, 0x34F, 0x600, 0x605, 0x61C, 0x61C, 0x6DD, 0x6DD,
    0x70F, 0x70F, 0x890, 0x891, 0x8E2, 0x8E2, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180F,
    0x200B, 0x200F, 0x2028, 0x202E, 0x2060, 0x206F, 0x2800, 0x2800, 0x3164, 0x3164, 0xFE00, 0xFE0F,
    0xFEFF, 0xFEFF, 0xFFA0, 0xFFA0, 0xFFF0, 0xFFFB, 0x110BD, 0x110BD, 0x110CD, 0x110CD, 0x13430,
    0x1343F, 0x1BCA0, 0x1BCA3, 0x1D173, 0x1D17A, 0xE0000, 0xE0FFF,
];

fn stripped(c: char) -> bool {
    let c = u32::from(c);
    STRIPPED
        .chunks(2)
        .any(|range| (range[0]..=range[1]).contains(&c))
}

#[must_use]
pub fn propose_plan_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "properties": {"steps": {"type": "array", "minItems": 1, "maxItems": MAX_STEPS,
            "items": {"type": "object", "required": ["id", "title"], "properties": {
                "id": {"type": "string", "description": "short unique id: letters, digits, . _ -"},
                "title": {"type": "string"}}}}},
        "required": ["steps"]
    })
}

/// 1–32 steps; unique ids of 1–64 `[A-Za-z0-9._-]`; titles 1–200 chars after
/// [`STRIPPED`] code points are removed.
///
/// # Errors
/// The tool error the model sees.
pub fn parse_proposal(input: &str) -> Result<Vec<PlanStep>, String> {
    let value: serde_json::Value =
        serde_json::from_str(input).map_err(|e| format!("invalid propose_plan input: {e}"))?;
    let steps = value
        .get("steps")
        .and_then(serde_json::Value::as_array)
        .filter(|steps| (1..=MAX_STEPS).contains(&steps.len()))
        .ok_or(format!(
            "propose_plan needs \"steps\": 1 to {MAX_STEPS} items"
        ))?;
    let mut parsed: Vec<PlanStep> = Vec::with_capacity(steps.len());
    for (at, step) in steps.iter().enumerate() {
        let field = |name| step.get(name).and_then(serde_json::Value::as_str);
        let id = field("id").filter(|id| {
            (1..=MAX_ID).contains(&id.len())
                && id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        });
        let title: Option<String> =
            field("title").map(|t| t.chars().filter(|c| !stripped(*c)).collect());
        let title = title.filter(|t| !t.trim().is_empty() && t.chars().count() <= MAX_TITLE);
        let (Some(id), Some(title)) = (id, title) else {
            return Err(format!(
                "step {} needs an \"id\" (1-{MAX_ID} of A-Z a-z 0-9 . _ -) and a \"title\" of 1-{MAX_TITLE} characters after control and invisible characters are removed",
                at + 1
            ));
        };
        if parsed.iter().any(|step| step.id == id) {
            return Err(format!("duplicate step id \"{id}\""));
        }
        parsed.push(PlanStep {
            id: id.to_string(),
            title,
        });
    }
    Ok(parsed)
}

/// The tool result the model sees, and whether it is an error.
#[must_use]
pub fn proposal_result(answer: Option<PlanAnswer>) -> (String, bool) {
    match answer {
        None => (
            "plan mode needs --approval-channel; continue without a plan".into(),
            true,
        ),
        Some(PlanAnswer::Approved {
            plan_id,
            approved,
            skipped,
        }) => (
            format!(
                "The user approved {plan_id}. Execute these steps, in order: {}. Skipped: {}.",
                approved.join(", "),
                if skipped.is_empty() {
                    "none".into()
                } else {
                    skipped.join(", ")
                }
            ),
            false,
        ),
        Some(PlanAnswer::Declined { plan_id }) => (
            format!("The user declined {plan_id}. Do not execute it; ask how to proceed."),
            true,
        ),
        Some(PlanAnswer::Deny(cause)) => (cause.reason(PROPOSE_PLAN), true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::DenyCause;

    #[test]
    fn a_proposal_is_validated_before_anyone_sees_it() {
        let steps = parse_proposal(
            r#"{"steps":[{"id":"s1","title":"Add\u001b[2J parser"},{"id":"s-2","title":"ทดสอบ"}]}"#,
        )
        .expect("valid");
        assert_eq!(
            steps[0].title, "Add[2J parser",
            "control characters stripped"
        );
        assert_eq!(steps[1].title, "ทดสอบ");
        // Bidi controls, a Tag-block run, U+061C, U+1D173 and a Mongolian
        // variation selector are removed; the human approves the bytes hashed.
        let hidden = parse_proposal(
            r#"{"steps":[{"id":"s1","title":"rm\u202e\u2066x\u061c\udb40\udc41\ud834\udd73\u180by"}]}"#,
        )
        .expect("valid");
        assert_eq!(hidden[0].title, "rmxy");
        let long = format!(
            r#"{{"steps":[{{"id":"s1","title":"{}"}}]}}"#,
            "x".repeat(300)
        );
        let error = parse_proposal(&long).expect_err("over 200 characters is refused");
        assert!(error.starts_with("step 1 needs"), "{error}");
        let at_cap = format!(
            r#"{{"steps":[{{"id":"s1","title":"{}"}}]}}"#,
            "x".repeat(200)
        );
        assert_eq!(
            parse_proposal(&at_cap).expect("200 is allowed")[0]
                .title
                .len(),
            MAX_TITLE
        );
        let many: Vec<String> = (0..33)
            .map(|n| format!(r#"{{"id":"s{n}","title":"t"}}"#))
            .collect();
        for bad in [
            "not json".to_string(),
            r#"{"steps":[]}"#.into(),
            format!(r#"{{"steps":[{}]}}"#, many.join(",")),
            r#"{"steps":[{"id":"s1","title":"a"},{"id":"s1","title":"b"}]}"#.into(),
            r#"{"steps":[{"id":"s 1","title":"a"}]}"#.into(),
            r#"{"steps":[{"id":"s1","title":" \n "}]}"#.into(),
            r#"{"steps":[{"id":1,"title":"a"}]}"#.into(),
            // A title of Hangul fillers only is empty once stripped.
            r#"{"steps":[{"id":"s1","title":"\u3164\u115f\uffa0"}]}"#.into(),
            // Ids are never stripped, so a newline or ESC in one is refused.
            r#"{"steps":[{"id":"s\n1","title":"a"}]}"#.into(),
            r#"{"steps":[{"id":"s\u001b1","title":"a"}]}"#.into(),
        ] {
            assert!(parse_proposal(&bad).is_err(), "{bad}");
        }
    }

    /// The table equals Cc + Cf + Default_Ignorable_Code_Point + U+2800 +
    /// U+2028..U+2029 at every code point (mutant M-P11: drop a range).
    #[test]
    fn the_stripped_table_matches_unicode_at_every_code_point() {
        let class = regex::Regex::new(
            r"^[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\x{2800}\x{2028}\x{2029}]$",
        )
        .expect("class");
        let mut buf = [0u8; 4];
        for c in (0..=0x10_FFFF).filter_map(char::from_u32) {
            assert_eq!(
                stripped(c),
                class.is_match(c.encode_utf8(&mut buf)),
                "U+{:04X}",
                u32::from(c)
            );
        }
        for vector in [
            0x61C, 0x115F, 0x1160, 0x180B, 0x200B, 0x200F, 0x202A, 0x202E, 0x2066, 0x2069, 0x3164,
            0xFE0F, 0xFFA0, 0xE0001, 0xE0020, 0xE007F, 0xE0100, 0x1D173,
        ] {
            assert!(
                stripped(char::from_u32(vector).expect("char")),
                "U+{vector:04X}"
            );
        }
        assert!(!stripped('ท') && !stripped('a') && !stripped(' '));
    }

    #[test]
    fn only_an_approval_is_a_successful_result() {
        let approved = proposal_result(Some(PlanAnswer::Approved {
            plan_id: "plan-1".into(),
            approved: vec!["s1".into(), "s3".into()],
            skipped: vec!["s2".into()],
        }));
        assert_eq!(
            approved,
            (
                "The user approved plan-1. Execute these steps, in order: s1, s3. Skipped: s2."
                    .into(),
                false
            )
        );
        for answer in [
            None,
            Some(PlanAnswer::Declined {
                plan_id: "plan-1".into(),
            }),
            Some(PlanAnswer::Deny(DenyCause::Timeout { secs: 600 })),
            Some(PlanAnswer::Deny(DenyCause::Interrupted)),
        ] {
            assert!(proposal_result(answer.clone()).1, "{answer:?}");
        }
    }
}
