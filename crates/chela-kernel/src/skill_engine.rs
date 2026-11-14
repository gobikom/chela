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
    /// A ```bash run fenced block — executable by the runtime through the normal
    /// bash tool path (policy, timeout, budgets, observer). `line` is the
    /// 1-based line of the OPENING fence, the anchor the runtime's step ids
    /// and error messages cite.
    Bash { code: String, line: usize },
    /// Any other content — prose between blocks, or any fenced block without
    /// the `run` marker (```rust, ```json, a plain ```bash, …), which is data
    /// for the model, never executed.
    Instruction { text: String, line: usize },
}

/// Parse skill markdown into an ordered step sequence.
///
/// Only a fence whose info string is `bash` followed by the token `run`
/// (```` ```bash run ````) becomes a [`SkillStep::Bash`]; everything else —
/// including a plain ```` ```bash ```` block — becomes
/// [`SkillStep::Instruction`].
///
/// Running is opt-in (SO#1603): skills written for Claude Code use ```bash
/// blocks as TEMPLATES the agent fills in (`<skill dir>`, `{NUMBER}`) and
/// picks from by judgment. Measured on 2026-11-14, 275 of 539 installed bash
/// blocks carried unfilled placeholders; running them eagerly stopped every
/// such skill at its first guard. Treating a block the author did not mark as
/// executable is how a parser becomes an arbitrary-code-execution bug.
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
        if is_runnable_bash_fence(trimmed) {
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

/// Whether an opening fence line (already left-trimmed) marks a bash block the
/// author asked chela to run: info string first token `bash`, and a later
/// whitespace-separated token exactly `run`.
fn is_runnable_bash_fence(trimmed: &str) -> bool {
    let Some(info) = trimmed.strip_prefix("```") else {
        return false;
    };
    let mut tokens = info.split_whitespace();
    tokens.next() == Some("bash") && tokens.any(|token| token == "run")
}

/// SO#1603 review R1: how many fenced blocks look like bash (first info token
/// starts with `bash`, any case) but are not marked `run`, so were not run.
/// Same two-state fence scan as [`parse_skill`]: a fence line that closes a
/// block is never counted as an opening one.
#[must_use]
pub fn count_unrun_bash_blocks(content: &str) -> usize {
    let (mut count, mut in_fence) = (0, false);
    for line in content.lines() {
        let trimmed = line.trim_start();
        let Some(info) = trimmed.strip_prefix("```") else {
            continue;
        };
        in_fence = !in_fence;
        let first = info.split_whitespace().next().unwrap_or("");
        if in_fence
            && first.to_ascii_lowercase().starts_with("bash")
            && !is_runnable_bash_fence(trimmed)
        {
            count += 1;
        }
    }
    count
}

/// The note a skill result carries when [`count_unrun_bash_blocks`] is
/// non-zero, so the model can tell "not run" from "ran and printed nothing".
#[must_use]
pub fn unrun_bash_note(count: usize) -> Option<String> {
    (count > 0).then(|| {
        format!(
            "[chela] {count} bash block(s) in this skill were not run: only a block fenced as \
             ```bash run executes. The others are templates; fill them in and run them with \
             the bash tool if the task needs them."
        )
    })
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
    use super::{
        args_map_from, count_unrun_bash_blocks, parse_skill, substitute_args, unrun_bash_note,
        SkillStep,
    };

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
        let steps = parse_skill("# Preamble\n\n```bash run\necho hi\n```\n\nAfter.\n");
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
        let markdown = "Intro\n\n```bash run\na\n```\nMiddle\n\n```bash run\nb\n```\nEnd\n";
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
        let steps = parse_skill("Before\n\n```bash run\n\n```\nAfter\n");
        assert_eq!(steps.len(), 2);
        assert!(steps
            .iter()
            .all(|s| matches!(s, SkillStep::Instruction { .. })));
    }

    fn bash_codes(markdown: &str) -> Vec<String> {
        parse_skill(markdown)
            .into_iter()
            .filter_map(|s| match s {
                SkillStep::Bash { code, .. } => Some(code),
                SkillStep::Instruction { .. } => None,
            })
            .collect()
    }

    // SO#1603 B1: a plain ```bash block is a template for the model — kept
    // whole, in order, never run. Perturbation: restore the old
    // `starts_with("```bash")` test and this goes red.
    #[test]
    fn plain_bash_block_is_an_instruction_not_a_step() {
        let md =
            "Fill in:\n\n```bash\nSKILL_DIR='<skill dir>'\n[[ -d \"$SKILL_DIR\" ]]\n```\nDone.\n";
        let steps = parse_skill(md);
        assert_eq!(steps.len(), 1, "{steps:?}");
        assert!(matches!(&steps[0], SkillStep::Instruction { text, .. }
            if text.contains("```bash\nSKILL_DIR='<skill dir>'") && text.ends_with("Done.")));
    }

    // B2 + B3: the marker may carry extra whitespace and other tokens.
    #[test]
    fn run_marker_variants_are_steps() {
        assert_eq!(bash_codes("```bash run\na\n```\n"), vec!["a"]);
        assert_eq!(bash_codes("```bash   run\nb\n```\n"), vec!["b"]);
        assert_eq!(bash_codes("```bash title=x run\nc\n```\n"), vec!["c"]);
        assert_eq!(bash_codes("  ```bash run\t\nd\n  ```\n"), vec!["d"]);
    }

    // B4: near-misses never run.
    #[test]
    fn near_miss_markers_are_not_steps() {
        for fence in [
            "```bashrun",
            "```bash-run",
            "```shell run",
            "```sh run",
            "```bash running",
            "```bash norun",
            "```run bash",
        ] {
            let md = format!("{fence}\necho no\n```\n");
            assert!(bash_codes(&md).is_empty(), "{fence} must not run");
        }
    }

    // B5: no marked block anywhere → no Bash step, so the runtime takes the
    // raw-markdown pass-through path (has_bash_steps = false).
    #[test]
    fn skill_without_run_blocks_has_no_bash_steps() {
        let md = "# s\n\n```bash\na\n```\n\n```bash\nb\n```\n";
        assert!(parse_skill(md)
            .iter()
            .all(|s| matches!(s, SkillStep::Instruction { .. })));
    }

    // B6: mixed — only the marked block runs; the template stays in the
    // prose, in order, and a template's closing fence does not swallow the
    // marked block after it.
    #[test]
    fn mixed_plain_and_run_blocks_run_only_the_marked_one() {
        let md = "A\n\n```bash\ntemplate <x>\n```\nB\n\n```bash run\nreal\n```\nC\n";
        let steps = parse_skill(md);
        let kinds: Vec<&str> = steps
            .iter()
            .map(|s| match s {
                SkillStep::Bash { .. } => "bash",
                SkillStep::Instruction { .. } => "prose",
            })
            .collect();
        assert_eq!(kinds, vec!["prose", "bash", "prose"], "{steps:?}");
        assert!(
            matches!(&steps[0], SkillStep::Instruction { text, .. } if text.contains("template <x>"))
        );
        assert_eq!(bash_codes(md), vec!["real"]);
    }

    // R1 silent demotion: unrun bash-looking blocks are counted (near-misses
    // included); marked blocks, other languages and closing fences are not.
    #[test]
    fn unrun_bash_blocks_are_counted() {
        assert_eq!(
            count_unrun_bash_blocks("```bash\na\n```\n```bash run\nb\n```\n"),
            1
        );
        assert_eq!(
            count_unrun_bash_blocks("```BASH run\na\n```\n```bash,run\nb\n```\n```rust\nc\n```\n"),
            2
        );
        assert_eq!(count_unrun_bash_blocks("```text\nx\n```bash\n"), 0);
        assert!(unrun_bash_note(0).is_none());
        assert!(unrun_bash_note(2).is_some_and(|n| n.contains("2 bash block(s)")));
    }
}
