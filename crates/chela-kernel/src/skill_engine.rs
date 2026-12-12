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
//! in the graph and the grammar (CommonMark fenced blocks) is one small lexer.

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

/// A fence opener as CommonMark reads one: at most three spaces of indent,
/// then three or more of one fence character.
struct Fence<'a> {
    ch: u8,
    len: usize,
    indent: usize,
    info: &'a str,
}

/// One block of skill markdown, from the shared fence lexer.
enum Block<'a> {
    /// A line outside any fence.
    Line { idx: usize, text: &'a str },
    /// A fenced block: `lines` holds every raw line from the opener through the
    /// closer (if any); `closed` is false when the fence ran to end of input.
    /// `not_top` says why the opener is not provably a top-level block (None
    /// when it is): only a top-level fence may run.
    Fenced {
        idx: usize,
        fence: Fence<'a>,
        lines: Vec<&'a str>,
        closed: bool,
        not_top: Option<String>,
    },
}

/// Count of leading spaces; a tab is not a space here, so a tab-indented
/// fence line is not a fence (CommonMark reads it as indented code).
fn indent(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

/// chela#894: the CommonMark opener rule. A backtick fence's info string may
/// not contain a backtick (that line is inline code, not a fence).
fn fence_open(line: &str) -> Option<Fence<'_>> {
    let n = indent(line);
    if n > 3 {
        return None;
    }
    let rest = &line[n..];
    let ch = *rest.as_bytes().first()?;
    if ch != b'`' && ch != b'~' {
        return None;
    }
    let len = rest.bytes().take_while(|&b| b == ch).count();
    let info = rest[len..].trim_matches([' ', '\t']);
    if len < 3 || (ch == b'`' && info.contains('`')) {
        return None;
    }
    Some(Fence {
        ch,
        len,
        indent: n,
        info,
    })
}

/// chela#894: the CommonMark closer rule: at most three spaces of indent, the
/// opener's character at least the opener's length, then only spaces or tabs.
fn closes(line: &str, open: &Fence<'_>) -> bool {
    let n = indent(line);
    if n > 3 {
        return false;
    }
    let rest = &line[n..];
    let len = rest.bytes().take_while(|&b| b == open.ch).count();
    len >= open.len && rest[len..].bytes().all(|b| b == b' ' || b == b'\t')
}

/// A line that may start a CommonMark HTML block (`<` then a letter, `/`, `!`
/// or `?`). Over-approximated on purpose: a fence after one is never run.
fn html_start(line: &str) -> bool {
    let n = indent(line);
    let b = line.as_bytes();
    n <= 3
        && b.get(n) == Some(&b'<')
        && b.get(n + 1)
            .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, b'/' | b'!' | b'?'))
}

/// A line that may open a CommonMark container: a block quote (`>`) or a
/// list item (`-`, `*`, `+`, or 1-9 digits then `.` or `)`, then a space, a
/// tab or the end of the line). Over-approximated on purpose (a thematic
/// break `- - -` counts): an indented fence after one is never run.
fn container_start(line: &str) -> bool {
    let n = indent(line);
    let rest = &line.as_bytes()[n..];
    if n > 3 {
        return false;
    }
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    let marker = match rest.first() {
        Some(b'>') => return true,
        Some(b'-' | b'*' | b'+') => 1,
        _ if (1..=9).contains(&digits) && matches!(rest.get(digits), Some(b'.' | b')')) => {
            digits + 1
        }
        _ => return false,
    };
    matches!(rest.get(marker), None | Some(b' ' | b'\t'))
}

/// The one fence lexer both [`parse_skill`] and [`count_unrun_bash_blocks`]
/// use, so what runs and what is reported as not run can never disagree.
///
/// chela#894 R1: the lexer is line-based and does not build CommonMark
/// containers (list items, block quotes), so it decides only what it can
/// prove. An indented (1-3 space) opener is top level only while no container
/// has started above it. A fence opener at column 0 is always a top-level
/// block: a
/// non-blank column-0 line ends every container, and a fence line is never a
/// lazy continuation. Container content is always indented (or `>`-prefixed),
/// so it can make this lexer's fence state differ from CommonMark's only while
/// an indented (1-3 space) fence is open here; the first line of such a fence
/// indented less than its opener (where a container may have ended it) makes
/// every later fence unprovable, as does any HTML block start. An unprovable
/// fence is never run; it is reported.
fn blocks(content: &str) -> Vec<Block<'_>> {
    let mut out = Vec::new();
    let mut tainted: Option<String> = None;
    let mut container: Option<usize> = None;
    let mut lines = content.lines().enumerate();
    while let Some((idx, line)) = lines.next() {
        let Some(fence) = fence_open(line) else {
            if tainted.is_none() && html_start(line) {
                tainted = Some(format!("after HTML at line {}", idx + 1));
            }
            if container.is_none() && container_start(line) {
                container = Some(idx);
            }
            out.push(Block::Line { idx, text: line });
            continue;
        };
        let not_top = match &tainted {
            Some(why) => Some(why.clone()),
            None => container
                .filter(|_| fence.indent > 0)
                .map(|c| format!("indented after the list or quote at line {}", c + 1)),
        };
        let mut raw = vec![line];
        let mut closed = false;
        for (inner_idx, inner) in lines.by_ref() {
            raw.push(inner);
            if tainted.is_none()
                && fence.indent > 0
                && !inner.trim().is_empty()
                && indent(inner) < fence.indent
            {
                tainted = Some(format!(
                    "after the indented fence at line {} ends at line {}",
                    idx + 1,
                    inner_idx + 1
                ));
            }
            if closes(inner, &fence) {
                closed = true;
                break;
            }
        }
        out.push(Block::Fenced {
            idx,
            fence,
            lines: raw,
            closed,
            not_top,
        });
    }
    out
}

/// The `bash … run` marker on an info string: first token exactly `bash`, a
/// later token exactly `run`.
fn has_run_marker(info: &str) -> bool {
    let mut tokens = info.split_whitespace();
    tokens.next() == Some("bash") && tokens.any(|token| token == "run")
}

/// Whether a fenced block is one chela runs: a closed, provably top-level
/// fence of exactly three backticks carrying the run marker. A longer or tilde
/// fence, one left open to end of input, or one not provably top level is
/// shown to the model as text, never run (chela#894: fail closed on anything
/// but the documented form).
fn is_runnable(fence: &Fence<'_>, closed: bool, not_top: Option<&String>) -> bool {
    closed && not_top.is_none() && fence.ch == b'`' && fence.len == 3 && has_run_marker(fence.info)
}

/// A line that reads as a `bash run` fence opener once any container prefix
/// (spaces, tabs, `>`, list markers) is stripped: what a reader would take for
/// a run block wherever it sits.
fn looks_like_run_opener(line: &str) -> bool {
    let mut rest = line;
    loop {
        rest = rest.trim_start_matches([' ', '\t']);
        if let Some(after) = rest.strip_prefix('>') {
            rest = after;
            continue;
        }
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let marker = match rest.as_bytes().get(digits) {
            Some(b'-' | b'*' | b'+') if digits == 0 => 1,
            Some(b'.' | b')') if (1..=9).contains(&digits) => digits + 1,
            _ => break,
        };
        match rest.as_bytes().get(marker) {
            Some(b' ' | b'\t') => rest = &rest[marker..],
            _ => break,
        }
    }
    fence_open(rest).is_some_and(|fence| has_run_marker(fence.info))
}

/// Whether a block looks like bash to a reader: first info token starts with
/// `bash`, any case.
fn looks_like_bash(fence: &Fence<'_>) -> bool {
    fence
        .info
        .split_whitespace()
        .next()
        .is_some_and(|first| first.to_ascii_lowercase().starts_with("bash"))
}

/// Parse skill markdown into an ordered step sequence.
///
/// Only a closed, top-level fence of exactly three backticks whose info string
/// is `bash` followed by the token `run` (```` ```bash run ````) becomes a
/// [`SkillStep::Bash`]; everything else — including a plain ```` ```bash ````
/// block, a ```` ```bash run ```` shown inside a longer or tilde fence, and an
/// unclosed run fence — becomes [`SkillStep::Instruction`]. Fences follow
/// CommonMark (chela#894), so a nested example never closes its outer fence.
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

    for block in blocks(content) {
        let (idx, raw) = match block {
            Block::Fenced {
                idx,
                fence,
                lines,
                closed,
                not_top,
            } if is_runnable(&fence, closed, not_top.as_ref()) => {
                flush_prose(&mut steps, &mut prose, prose_start);
                // Body = every line between the opener and the closer.
                let code = lines[1..lines.len() - 1].join("\n");
                if !code.trim().is_empty() {
                    // idx is the 0-based line of the opening fence; +1 makes it
                    // the 1-based line users see in editors.
                    steps.push(SkillStep::Bash {
                        code,
                        line: idx + 1,
                    });
                }
                continue;
            }
            Block::Fenced { idx, lines, .. } => (idx, lines),
            Block::Line { idx, text } => (idx, vec![text]),
        };
        if prose.is_empty() {
            prose_start = idx;
        }
        for line in raw {
            prose.push_str(line);
            prose.push('\n');
        }
    }
    flush_prose(&mut steps, &mut prose, prose_start);
    steps
}

/// SO#1603 review R1: how many fenced blocks look like bash (first info token
/// starts with `bash`, any case) but were not run. chela#894: counted from the
/// same lexer as [`parse_skill`], so a block is counted exactly when it looks
/// like bash and is not a step.
#[must_use]
pub fn count_unrun_bash_blocks(content: &str) -> usize {
    blocks(content)
        .iter()
        .filter(|block| {
            matches!(block, Block::Fenced { fence, closed, not_top, .. }
                if looks_like_bash(fence) && !is_runnable(fence, *closed, not_top.as_ref()))
        })
        .count()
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

/// chela#894: the note a skill result carries for its unrun bash blocks,
/// naming (by 1-based line) every line that reads as a ```` ```bash run ````
/// opener but did not run: an unclosed, longer or tilde fence, one not
/// provably top level (indented, in a list item or quote, after HTML), and one
/// nested inside another fence. Those are the author's likely mistakes, so
/// they are surfaced, never silently run or skipped.
#[must_use]
pub fn skill_scan_note(content: &str) -> Option<String> {
    let mut marked = Vec::new();
    for block in blocks(content) {
        match block {
            Block::Fenced {
                idx,
                fence,
                lines,
                closed,
                not_top,
            } => {
                if has_run_marker(fence.info) && !is_runnable(&fence, closed, not_top.as_ref()) {
                    let why = match not_top {
                        _ if !closed => "unclosed".to_string(),
                        _ if fence.ch != b'`' || fence.len != 3 => "not a ``` fence".to_string(),
                        Some(why) => why,
                        None => "not run".to_string(),
                    };
                    marked.push(format!("line {} ({why})", idx + 1));
                }
                let body_end = if closed { lines.len() - 1 } else { lines.len() };
                for (offset, inner) in lines[1..body_end].iter().enumerate() {
                    if looks_like_run_opener(inner) {
                        marked.push(format!(
                            "line {} (inside the fence at line {})",
                            idx + offset + 2,
                            idx + 1
                        ));
                    }
                }
            }
            Block::Line { idx, text } if looks_like_run_opener(text) => {
                marked.push(format!(
                    "line {} (in a list item, quote or indented code)",
                    idx + 1
                ));
            }
            Block::Line { .. } => {}
        }
    }
    let note = unrun_bash_note(count_unrun_bash_blocks(content));
    if marked.is_empty() {
        return note;
    }
    let tail = format!(
        "Marked run but not run: {}. Only a closed ```bash run fence at column 0, outside \
         every other block, runs.",
        marked.join(", ")
    );
    Some(match note {
        Some(note) => format!("{note} {tail}"),
        None => format!("[chela] {tail}"),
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

/// Substitute `$ARGUMENTS` / `${ARGUMENTS}` in model-facing prose with `args`
/// verbatim (no shell quoting — this text is read by the model, not executed).
///
/// Claude Code parity (chela#763). Only the exact tokens are replaced:
/// `$ARGUMENTS_X`, `$ARGUMENTSX` and `$ARGUMENTS[0]` stay untouched, as do
/// `$1`, `$2` and `$ARGS`, because skill prose routinely shows shell such as
/// `awk '{print $1}'`. Single pass: a substituted value is never rescanned, so
/// args text that itself holds a token comes out verbatim once. Empty `args`
/// removes the token. Non-ASCII content is copied byte for byte.
#[must_use]
pub fn substitute_arguments_text(content: &str, args: &str) -> String {
    if content.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(content.len() + args.len());
    let mut i = 0;
    while i < content.len() {
        let rest = &content[i..];
        if let Some(after) = rest.strip_prefix("$ARGUMENTS") {
            // `$ARGUMENTS[` is positional indexing, out of scope; an identifier
            // char means this is a longer name.
            let boundary = after
                .chars()
                .next()
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '['));
            if boundary {
                out.push_str(args);
                i += "$ARGUMENTS".len();
                continue;
            }
        } else if let Some(after) = rest.strip_prefix("${ARGUMENTS}") {
            let _ = after;
            out.push_str(args);
            i += "${ARGUMENTS}".len();
            continue;
        }
        let ch_len = rest.chars().next().map_or(1, char::len_utf8);
        out.push_str(&rest[..ch_len]);
        i += ch_len;
    }
    out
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
        // chela#763: Claude Code's placeholder, so `$ARGUMENTS` in a `bash run`
        // step resolves (through `substitute_args`, shell-quoted) instead of
        // reaching the shell literally.
        map.insert("ARGUMENTS".to_string(), args.to_string());
    }
    map
}

#[cfg(test)]
mod tests {
    use super::{
        args_map_from, count_unrun_bash_blocks, parse_skill, skill_scan_note, substitute_args,
        substitute_arguments_text, unrun_bash_note, SkillStep,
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

    /// B59 (#763): model-facing prose replaces exactly `$ARGUMENTS` and
    /// `${ARGUMENTS}`; adjacent identifier chars, positional indexing and other
    /// shell variables are untouched.
    #[test]
    fn arguments_tokens_are_replaced_in_prose() {
        assert_eq!(
            substitute_arguments_text("gh pr view $ARGUMENTS now", "1366 --fast"),
            "gh pr view 1366 --fast now"
        );
        assert_eq!(
            substitute_arguments_text("gh pr view ${ARGUMENTS} now", "1366 --fast"),
            "gh pr view 1366 --fast now"
        );
        for untouched in ["$ARGUMENTS_X", "$ARGUMENTSX", "$ARGUMENTS[0]"] {
            assert_eq!(
                substitute_arguments_text(untouched, "12"),
                untouched,
                "{untouched}"
            );
        }
        let shell = "awk '{print $1}' $ARGS $1 $2";
        assert_eq!(substitute_arguments_text(shell, "12"), shell);
    }

    /// B59 (#763): a substituted value is never rescanned, so an args string
    /// that itself holds either token comes out verbatim, once.
    #[test]
    fn arguments_in_the_args_value_are_not_rescanned() {
        assert_eq!(
            substitute_arguments_text("run $ARGUMENTS", "$ARGUMENTS ${ARGUMENTS}"),
            "run $ARGUMENTS ${ARGUMENTS}"
        );
    }

    /// B59 (#763): empty args removes the token; non-ASCII content is kept
    /// byte for byte around the replacement.
    #[test]
    fn empty_arguments_is_removed_and_non_ascii_is_preserved() {
        assert_eq!(
            substitute_arguments_text("ก่อน $ARGUMENTS หลัง", ""),
            "ก่อน  หลัง"
        );
        assert_eq!(
            substitute_arguments_text("ก่อน ${ARGUMENTS} หลัง", "x"),
            "ก่อน x หลัง"
        );
    }

    /// B59 (#763): `ARGUMENTS` mirrors `ARGS` for runtime bash steps, and is
    /// absent when there are no args.
    #[test]
    fn args_map_includes_arguments_only_when_nonempty() {
        let map = args_map_from("1366 --fast");
        assert_eq!(
            map.get("ARGUMENTS").map(String::as_str),
            Some("1366 --fast")
        );
        assert_eq!(map.get("ARGS").map(String::as_str), Some("1366 --fast"));
        assert!(!args_map_from("").contains_key("ARGUMENTS"));
    }

    /// B59 (#763): the "no literal placeholder reaches a bash call" proof — a
    /// run step's `$ARGUMENTS` is shell-quoted through `substitute_args`.
    #[test]
    fn substitute_args_shell_quotes_arguments_for_run_steps() {
        let map = args_map_from("12; rm -rf /");
        assert_eq!(
            substitute_args("gh pr view $ARGUMENTS", &map),
            "gh pr view '12; rm -rf /'"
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

    // chela#894 AC1: a run block shown inside a longer fence is part of that
    // fence's text. Perturbation: close on any ``` line and `echo nested` runs.
    #[test]
    fn nested_run_fence_in_longer_fence_is_text() {
        let md = "Example:\n\n````markdown\n```bash run\necho nested\n```\n````\nDone.\n";
        assert!(bash_codes(md).is_empty(), "{:?}", parse_skill(md));
        let steps = parse_skill(md);
        assert_eq!(steps.len(), 1, "{steps:?}");
        assert!(matches!(&steps[0], SkillStep::Instruction { text, .. }
            if text.contains("echo nested") && text.ends_with("Done.")));
        let tilde = "~~~\n```bash run\necho nested\n```\n~~~\n```bash run\nreal\n```\n";
        assert_eq!(bash_codes(tilde), vec!["real"]);
    }

    // chela#894 AC1: only a three-backtick fence runs; a tilde or longer fence
    // with the marker is text and is counted as not run.
    #[test]
    fn tilde_and_long_fences_never_run() {
        for md in [
            "~~~bash run\necho no\n~~~\n",
            "````bash run\necho no\n````\n",
            "\t```bash run\necho no\n```\n",
            "    ```bash run\necho no\n```\n",
        ] {
            assert!(bash_codes(md).is_empty(), "{md:?} must not run");
        }
        assert_eq!(count_unrun_bash_blocks("~~~bash run\na\n~~~\n"), 1);
        assert_eq!(count_unrun_bash_blocks("````bash run\na\n````\n"), 1);
    }

    // chela#894 AC1: an unclosed run fence runs to end of input in CommonMark;
    // chela never runs it and names its line in the note.
    #[test]
    fn unclosed_run_fence_never_runs_and_is_reported() {
        let md = "Intro\n\n```bash run\nrm -rf ~/x\nmore\n";
        assert!(bash_codes(md).is_empty(), "{:?}", parse_skill(md));
        assert!(parse_skill(md)
            .iter()
            .any(|s| matches!(s, SkillStep::Instruction { text, .. } if text.contains("rm -rf"))));
        assert_eq!(count_unrun_bash_blocks(md), 1);
        let note = skill_scan_note(md).expect("an unclosed run fence is reported");
        assert!(note.contains("line 3 (unclosed)"), "{note}");
        let long = skill_scan_note("````bash run\na\n````\n").expect("note");
        assert!(long.contains("line 1 (not a ``` fence)"), "{long}");
        assert!(skill_scan_note("```bash run\na\n```\n").is_none());
        assert!(skill_scan_note("```bash\na\n```\n").is_some_and(|n| !n.contains("Marked")));
    }

    // chela#894 AC1: the CommonMark closer rules.
    #[test]
    fn closer_rules_follow_commonmark() {
        // A closer with trailing info is body, not a closer: the fence stays
        // open to EOF, so nothing runs.
        assert!(bash_codes("```bash run\na\n```bash\n").is_empty());
        // A tilde line does not close a backtick fence.
        assert!(bash_codes("```bash run\na\n~~~\n").is_empty());
        // Four spaces of indent is not a closer.
        assert!(bash_codes("```bash run\na\n    ```\n").is_empty());
        // A longer closer and trailing whitespace close it.
        assert_eq!(bash_codes("```bash run\na\n`````  \n"), vec!["a"]);
        assert_eq!(bash_codes("```bash run\na\n   ```\t\n"), vec!["a"]);
        // A backtick in a backtick info string is inline code, not a fence.
        assert!(bash_codes("```bash run `x`\na\n```\n").is_empty());
        // CRLF input closes like LF.
        assert_eq!(bash_codes("```bash run\r\na\r\n```\r\n"), vec!["a"]);
    }

    // chela#894 R1 (Critical): only a provably top-level fence runs. A fence
    // in a list item, a block quote, indented code, after an indented fence a
    // container may have ended, or after HTML never runs, and each is named.
    #[test]
    fn only_a_top_level_fence_runs_and_every_other_run_opener_is_named() {
        let never: [(&str, &str); 12] = [
            ("- item\n  ```bash run\n  echo list\n  ```\n", "line 2"),
            ("1. item\n\n   ```bash run\n   echo ol\n   ```\n", "line 3"),
            ("> ```bash run\n> echo quote\n> ```\n", "line 1"),
            ("- ```bash run\n  echo marker\n  ```\n", "line 1"),
            (
                "text\n\n    ```bash run\n    echo code\n    ```\n",
                "line 3",
            ),
            ("- a\n\n   ```bash run\necho one-space\n```\n", "line 3"),
            ("````md\n```bash run\necho wrapped\n```\n````\n", "line 2"),
            ("~~~\n```bash run\necho tilde\n```\n~~~\n", "line 2"),
            ("```bash run\necho trailing\n``` x\n", "line 1 (unclosed)"),
            ("```bash run\necho short\n``\n", "line 1 (unclosed)"),
            (
                "<div>\n\n```bash run\necho html\n```\n",
                "line 3 (after HTML at line 1)",
            ),
            // A container ends the indented fence at the column-0 line; the
            // column-0 fence after it would be top level in CommonMark, but
            // this lexer cannot prove which, so it does not run.
            (
                "- a\n  ````\n````\n```bash run\necho desync\n```\n````\n",
                "line 4",
            ),
        ];
        for (md, line) in never {
            assert!(
                bash_codes(md).is_empty(),
                "{md:?} must not run: {:?}",
                parse_skill(md)
            );
            let note = skill_scan_note(md).unwrap_or_default();
            assert!(note.contains(line), "{md:?}: {note}");
        }
        // The documented form still runs, also after a nested list fence a
        // container cannot have ended, with CRLF, a longer closer, and the
        // info string spaced either way. `bashrun` is not the marker.
        for (md, code) in [
            ("```bash run\necho a\n```\n", "echo a"),
            (" ```bash run\necho one-space\n ```\n", "echo one-space"),
            ("```bash run\r\necho crlf\r\n```\r\n", "echo crlf"),
            ("```bash run\necho long\n`````\n", "echo long"),
            ("```bash  run\necho two\n```\n", "echo two"),
            ("``` bash run\necho lead\n```\n", "echo lead"),
            (
                "1. x\n   ```bash\n   tmpl\n   ```\n\n```bash run\necho after\n```\n",
                "echo after",
            ),
        ] {
            assert_eq!(bash_codes(md), vec![code], "{md:?}");
        }
        assert!(bash_codes("```bashrun\necho no\n```\n").is_empty());
        assert!(
            skill_scan_note("```bashrun\necho no\n```\n").is_some_and(|n| !n.contains("Marked"))
        );
    }

    // chela#894 R1: a run opener nested inside an outer fence is reported
    // with its own line, whatever the outer fence's language.
    #[test]
    fn a_run_opener_inside_another_fence_is_reported_by_line() {
        let md = "Intro\n\n````text\nx\n```bash run\necho nested\n```\n````\n";
        assert!(bash_codes(md).is_empty());
        let note = skill_scan_note(md).expect("nested run opener reported");
        assert!(
            note.contains("line 5 (inside the fence at line 3)"),
            "{note}"
        );
        let unclosed = "```text\n```bash run\n";
        assert!(skill_scan_note(unclosed)
            .is_some_and(|n| n.contains("line 2 (inside the fence at line 1)")));
    }

    // chela#894 AC3: the count is exactly the bash-looking blocks that are not
    // steps, for every fixture above.
    #[test]
    fn unrun_count_matches_scanner() {
        for md in [
            "````markdown\n```bash run\nx\n```\n````\n",
            "```bash\na\n```\n```bash run\nb\n```\n~~~bash run\nc\n~~~\n",
            "```bash run\nopen\n",
            "```text\n```bash run\n```\n```bash run\nz\n```\n",
        ] {
            let fences = md
                .lines()
                .filter(|l| l.starts_with("```bash") || l.starts_with("~~~bash"))
                .count();
            let ran = bash_codes(md).len();
            let counted = count_unrun_bash_blocks(md);
            // Every top-level bash-looking opener is either a step or counted;
            // nested lines are neither.
            assert!(
                ran + counted <= fences,
                "{md:?}: {ran}+{counted} > {fences}"
            );
        }
        assert_eq!(
            count_unrun_bash_blocks("````markdown\n```bash run\nx\n```\n````\n"),
            0
        );
        let md = "```text\n```bash run\n```\n```bash run\nz\n```\n";
        assert_eq!(
            (bash_codes(md), count_unrun_bash_blocks(md)),
            (vec!["z".to_string()], 0)
        );
        let md = "```bash\na\n```\n```bash run\nb\n```\n~~~bash run\nc\n~~~\n";
        assert_eq!(
            (bash_codes(md), count_unrun_bash_blocks(md)),
            (vec!["b".to_string()], 2)
        );
    }
}
