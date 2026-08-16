//! chela#303: L2 skill engine — the PARSER half.
//!
//! Execution is driven by the conversation runtime (`conversation.rs`), which
//! owns policy and the observer; this module only turns skill markdown into a
//! structured step sequence so that execution has something well-defined to
//! drive. Keeping parse and execute apart is what makes the security story
//! checkable: every bash step the runtime runs is one it can name by line
//! number in this file's output, and none of them is code this module chose
//! to interpret differently.
//!
//! Deliberately no regex dependency here — the crate sits below chela-tools
//! in the graph and the grammar (fenced blocks) is a two-state scan.

use std::collections::BTreeMap;

/// One parsed step of a skill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillStep {
    /// A ```bash fenced block — executable by the runtime through the normal
    /// bash tool path (policy, timeout, budgets, observer). `line` is the
    /// 1-based line of the OPENING fence, the anchor the runtime's step ids
    /// and error messages cite.
    Bash { code: String, line: usize },
    /// Any other content — prose between blocks, or a NON-bash fenced block
    /// (```rust, ```json, …), which is data for the model, never executed.
    Instruction { text: String, line: usize },
}

/// Parse skill markdown into an ordered step sequence.
///
/// ```bash blocks become [`SkillStep::Bash`]; everything else — including
/// other fenced code blocks — becomes [`SkillStep::Instruction`], because
/// only bash is executable ground and treating a rust doc-example as bash is
/// how a parser becomes an arbitrary-code-execution bug.
#[must_use]
pub fn parse_skill(content: &str) -> Vec<SkillStep> {
    let mut steps = Vec::new();
    let mut lines = content.lines().enumerate().peekable();
    let mut prose = String::new();
    let mut prose_start = 0usize;

    let flush_prose = |steps: &mut Vec<SkillStep>, prose: &mut String, start: usize| {
        if !prose.trim().is_empty() {
            steps.push(SkillStep::Instruction {
                text: prose.trim().to_string(),
                line: start + 1,
            });
        }
        prose.clear();
    };

    while let Some((line_no, line)) = lines.next() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```bash") {
            flush_prose(&mut steps, &mut prose, prose_start);
            let bash_line = line_no;
            let mut code = String::new();
            for (_, inner) in lines.by_ref() {
                if inner.trim_start().starts_with("```") {
                    break;
                }
                if !code.is_empty() {
                    code.push('\n');
                }
                code.push_str(inner);
            }
            if !code.trim().is_empty() {
                steps.push(SkillStep::Bash {
                    code,
                    // bash_line is the 0-based enumerate index of the fence;
                    // +1 makes it the 1-based line users see in editors.
                    line: bash_line + 1,
                });
            }
        } else if trimmed.starts_with("```") {
            // Non-bash fenced block: consumed as prose so its fence lines and
            // body stay together in ONE Instruction step.
            if prose.is_empty() {
                prose_start = line_no;
            }
            prose.push_str(line);
            prose.push('\n');
            for (_, inner) in lines.by_ref() {
                prose.push_str(inner);
                prose.push('\n');
                if inner.trim_start().starts_with("```") {
                    break;
                }
            }
        } else {
            if prose.is_empty() {
                prose_start = line_no;
            }
            prose.push_str(line);
            prose.push('\n');
        }
    }
    flush_prose(&mut steps, &mut prose, prose_start);
    steps
}

/// Substitute `${VAR}` (and `$VAR`) patterns from `args` in a bash block.
///
/// Unknown `${…}` tokens are left UNTOUCHED: the block may legitimately use
/// shell variables of its own, and blanking them would change what runs.
/// Whether the substituted command is ALLOWED to run is not this function's
/// question — the runtime routes every step through the policy engine, the
/// same as a model-typed bash call.
///
/// Review R1, two hardening properties this now guarantees:
/// 1. SINGLE PASS over the template — a substituted value is never rescanned,
///    so an arg containing literal `${OTHER}` text cannot be re-interpreted as
///    another variable reference (second-order template injection).
/// 2. Values are POSIX single-quote escaped before splicing, so metacharacters
///    in caller-controlled arg text (`;`, backticks, `$( )`, quotes) cannot
///    break out of whatever quoting the skill author wrote. Skills that need
///    unquoted expansion can shell-expand `$VAR` themselves via `env`.
#[must_use]
pub fn substitute_args(code: &str, args: &BTreeMap<String, String>) -> String {
    if args.is_empty() || code.is_empty() {
        return code.to_string();
    }
    let mut result = String::with_capacity(code.len());
    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            // ${NAME} form
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if let Some((end, name)) = brace_var_end(code, i + 2) {
                    if let Some(value) = args.get(&name) {
                        result.push_str(&shell_single_quote(value));
                        i = end;
                        continue;
                    }
                }
            }
            // $NAME form (alphanumeric/underscore name)
            if let Some((end, name)) = bare_var_end(code, i + 1) {
                if let Some(value) = args.get(&name) {
                    result.push_str(&shell_single_quote(value));
                    i = end;
                    continue;
                }
            }
        }
        // advance one CHAR, not one byte — the template may be non-ASCII
        let ch_len = code[i..].chars().next().map_or(1, char::len_utf8);
        result.push_str(&code[i..i + ch_len]);
        i += ch_len;
    }
    result
}

/// End of a `${NAME}` body starting at `start`, as (index_after_closing, name).
fn brace_var_end(code: &str, start: usize) -> Option<(usize, String)> {
    let rest = &code[start..];
    let end_rel = rest.find('}')?;
    let name = &rest[..end_rel];
    if is_var_name(name) {
        Some((start + end_rel + 1, name.to_string()))
    } else {
        None
    }
}

/// End of a bare `$NAME`, as (index_after_name, name). Empty names return None.
fn bare_var_end(code: &str, start: usize) -> Option<(usize, String)> {
    let rest = &code[start..];
    let len = rest
        .char_indices()
        .take_while(|(_, c)| c.is_ascii_alphanumeric() || *c == '_')
        .map(|(i, c)| i + c.len_utf8())
        .last()
        .unwrap_or(0);
    if len == 0 {
        return None;
    }
    Some((start + len, rest[..len].to_string()))
}

/// POSIX single-quote a value: `'` becomes `'\''` and the whole is wrapped in
/// quotes. An empty value becomes `''` (a defined empty word, not nothing).
#[must_use]
fn shell_single_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn is_var_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Map a skill invocation's args string onto the variables skills reference.
///
/// The convention the workspace's skills already use: first token is the
/// target agent / subject, the remainder is the question or payload. `$1`/`$2`
/// mirror shell positional names so bash-shaped blocks read naturally.
#[must_use]
pub fn args_map_from(args: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut parts = args.splitn(2, ' ');
    if let Some(first) = parts.next().filter(|p| !p.is_empty()) {
        map.insert("1".to_string(), first.to_string());
        map.insert("TARGET_AGENT".to_string(), first.to_string());
    }
    if let Some(rest) = parts.next().filter(|p| !p.is_empty()) {
        map.insert("2".to_string(), rest.to_string());
        map.insert("QUESTION".to_string(), rest.to_string());
    }
    if !args.is_empty() {
        map.insert("ARGS".to_string(), args.to_string());
    }
    map
}

#[cfg(test)]
mod tests {
    use super::{args_map_from, parse_skill, substitute_args, SkillStep};

    #[test]
    fn prose_only_skill_is_one_instruction() {
        let steps = parse_skill("# Title\n\nSome instructions.\n");
        assert_eq!(
            steps,
            vec![SkillStep::Instruction {
                text: "# Title\n\nSome instructions.".to_string(),
                line: 1
            }]
        );
    }

    #[test]
    fn bash_block_becomes_a_bash_step_with_its_line() {
        // `line` is the 1-based line of the OPENING fence (line 3 in this
        // fixture): the stable anchor for the block, since the first code line
        // shifts whenever the fence gains a language suffix.
        let steps = parse_skill("# Preamble\n\n```bash\necho hi\n```\n\nAfter.\n");
        assert_eq!(steps.len(), 3, "{steps:?}");
        assert!(
            matches!(&steps[1], SkillStep::Bash { code, line } if code == "echo hi" && *line == 3)
        );
        assert!(matches!(&steps[2], SkillStep::Instruction { .. }));
    }

    #[test]
    fn non_bash_code_blocks_are_instructions_not_bash() {
        let steps = parse_skill("```rust\nlet x = 1;\n```\n");
        assert_eq!(steps.len(), 1);
        assert!(
            matches!(&steps[0], SkillStep::Instruction { text, .. } if text.contains("let x = 1;"))
        );
    }

    #[test]
    fn mixed_content_preserves_order() {
        let markdown = "Intro\n\n```bash\na\n```\nMiddle\n\n```bash\nb\n```\nEnd\n";
        let steps = parse_skill(markdown);
        let kinds: Vec<&str> = steps
            .iter()
            .map(|s| match s {
                SkillStep::Bash { .. } => "bash",
                SkillStep::Instruction { .. } => "prose",
            })
            .collect();
        assert_eq!(kinds, vec!["prose", "bash", "prose", "bash", "prose"]);
    }

    #[test]
    fn argument_substitution_replaces_known_and_keeps_unknown() {
        // Values are single-quote escaped (review R1): a plain word reads the
        // same, but metacharacters can no longer break out of the author's
        // quoting.
        let mut args = std::collections::BTreeMap::new();
        args.insert("TARGET_AGENT".to_string(), "vera".to_string());
        let substituted = substitute_args("echo ${TARGET_AGENT} ${UNKNOWN} $TARGET_AGENT", &args);
        assert_eq!(substituted, "echo 'vera' ${UNKNOWN} 'vera'");
    }

    #[test]
    fn substituted_values_are_shell_escaped() {
        // Review R1: a quote in the arg must not terminate the quoted word.
        let mut args = std::collections::BTreeMap::new();
        args.insert("QUESTION".to_string(), "it's; rm -rf /".to_string());
        let substituted = substitute_args("echo ${QUESTION}", &args);
        // 'it'\''s; rm -rf /' — the apostrophe is escaped, the semicolon is
        // inert inside the quotes.
        let expected = ["echo ", "'it", "'", "\\'", "'", "s; rm -rf /", "'"].concat();
        assert_eq!(substituted, expected);
    }

    #[test]
    fn substituted_values_are_not_rescanned_as_variables() {
        // Review R1: single-pass — a value containing literal ${TARGET_AGENT}
        // stays literal text, never re-expanded.
        let mut args = std::collections::BTreeMap::new();
        args.insert("1".to_string(), "${TARGET_AGENT}".to_string());
        args.insert("TARGET_AGENT".to_string(), "real".to_string());
        let substituted = substitute_args("echo ${1}", &args);
        assert_eq!(substituted, "echo '${TARGET_AGENT}'");
    }

    #[test]
    fn args_map_follows_the_positional_convention() {
        let map = args_map_from("psak what ships next?");
        assert_eq!(map.get("1").map(String::as_str), Some("psak"));
        assert_eq!(map.get("TARGET_AGENT").map(String::as_str), Some("psak"));
        assert_eq!(map.get("2").map(String::as_str), Some("what ships next?"));
        assert_eq!(
            map.get("QUESTION").map(String::as_str),
            Some("what ships next?")
        );
        assert_eq!(
            map.get("ARGS").map(String::as_str),
            Some("psak what ships next?")
        );
    }

    #[test]
    fn empty_bash_block_is_dropped() {
        let steps = parse_skill("Before\n\n```bash\n\n```\nAfter\n");
        assert_eq!(steps.len(), 2);
        assert!(steps
            .iter()
            .all(|s| matches!(s, SkillStep::Instruction { .. })));
    }
}
