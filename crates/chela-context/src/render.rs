//! Tool-output rendering and truncation.
//!
//! This module is the ONLY place tool output is turned into the text the model
//! sees. Nothing in `chela-tools` or `chela-kernel` may render or truncate tool
//! output itself — the v1 token-discipline logic (rtk absorption) plugs in here,
//! so the whole surface has to be one crate (approved plan, "v0 non-foreclosure
//! requirements" §2).
//!
//! Upstream claw-code rendered tool output with a bare `serde_json::
//! to_string_pretty` at each call site and applied no output ceiling; the
//! ceiling and the single entry point are chela additions (see PATCHES.md).

use std::collections::BTreeMap;

use serde::Serialize;

/// Ceiling applied to a tool this table says nothing about, in characters.
///
/// Picked to bound one pathological tool call (a `grep` over a vendored tree, a
/// `bash` build log) without touching the ordinary case. Since M5 it is the
/// fallback rather than the universal ceiling: named tools carry their own
/// budget ([`ToolOutputBudgets`]) and the trigger for tightening those budgets
/// is real token accounting, but every ceiling here is still counted in
/// characters. See [`ToolOutputBudgets::tightened`] for why that mix is safe.
pub const DEFAULT_MAX_OUTPUT_CHARS: usize = 30_000;

/// A budget of 0 means "never truncate this tool".
///
/// Deliberately the same sentinel [`truncate_output`] already honours, rather
/// than a second one: two ways to say "unbounded" is two things to keep in step.
pub const NO_TRUNCATION: usize = 0;

/// Occupancy (percent of the context window) at which budgets start halving.
///
/// Endpoint convention, pinned by test on both sides: strictly below this is
/// full, exactly this is halved.
pub const HALVE_AT_PCT: u8 = 50;

/// Occupancy STRICTLY above which budgets quarter.
///
/// Endpoint convention, pinned by test on both sides: exactly this is halved,
/// one percent more is quartered. Matches `TokenBudget::should_compact`, which
/// is also strictly-above-80.
pub const QUARTER_ABOVE_PCT: u8 = 80;

/// Percent of a truncation budget spent on the head; the rest goes to the tail.
///
/// 60/40 rather than an even split because the two halves answer different
/// questions. The head anchors *what the output is* — the command, the file
/// header, the first matches — while the tail carries *the outcome*: a build
/// log's failure, a test runner's summary, an exit status. Head-only truncation
/// (what this module did before M5) is at its most misleading exactly when the
/// tail was the answer, so the tail gets a real share; the head keeps the larger
/// one because output that never identifies itself is harder to act on.
pub const HEAD_PERCENT: usize = 60;

/// Smallest split worth making — must be large enough that the handover from
/// head-only to middle-split does not collapse kept content.
///
/// Head-only keeps `max_chars` characters (notice rides on top). Middle-split
/// keeps `max_chars - notice_len` characters (notice is reserved). At the
/// boundary, head-only keeps ~`notice_len` more than middle-split would. Setting
/// this at or above `notice_len` (~140 chars) ensures the middle path keeps at
/// least as much content as the head-only path did one budget step below.
///
/// 200 gives comfortable margin above the notice length and is still far below
/// the smallest shipped budget (grep_search quartered at 5,000).
const MIN_SPLIT_CHARS: usize = 200;

/// Notice for a middle cut — the head+tail case.
///
/// Three facts are load-bearing and none is optional: how much was dropped,
/// that it went missing from the MIDDLE, and that the text after this point is
/// the end of the output rather than its continuation. Without the third, a
/// model reads across the seam and draws conclusions from two fragments it
/// believes are contiguous.
fn middle_notice(dropped: usize, total: usize) -> String {
    format!(
        "\n\n[chela: tool output truncated — {dropped} of {total} chars dropped from the middle; \
         what follows is the END of the output, not a continuation]\n\n"
    )
}

/// Notice for a head-only cut, where the loss runs to the end of the output.
///
/// Appended rather than inserted, which is truthful here in a way it would not
/// be for a middle cut: nothing follows, so there is no seam to mislead anyone.
fn end_notice(dropped: usize, total: usize) -> String {
    format!("\n\n[chela: tool output truncated — {dropped} of {total} chars dropped from the end]")
}

/// Outcome of rendering one tool result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedOutput {
    /// The text handed to the model.
    pub text: String,
    /// Characters dropped by the ceiling; 0 when nothing was cut.
    pub truncated_chars: usize,
    /// chela#1142: the complete pre-budget text, moved here (not copied) when the ceiling
    /// cut it; `None` when `text` is already complete. Display only, never the model's.
    pub source: Option<String>,
}

impl RenderedOutput {
    #[must_use]
    pub fn was_truncated(&self) -> bool {
        self.truncated_chars > 0
    }
}

/// Render a serialisable tool output at the default ceiling.
///
/// # Errors
/// Returns the serialisation error message if `value` cannot be encoded.
pub fn render_tool_output<T: Serialize>(value: &T) -> Result<RenderedOutput, String> {
    render_tool_output_with_limit(value, DEFAULT_MAX_OUTPUT_CHARS)
}

/// Render a serialisable tool output at an explicit ceiling.
///
/// A `max_chars` of 0 disables truncation.
///
/// # Errors
/// Returns the serialisation error message if `value` cannot be encoded.
pub fn render_tool_output_with_limit<T: Serialize>(
    value: &T,
    max_chars: usize,
) -> Result<RenderedOutput, String> {
    let rendered = serde_json::to_string_pretty(value).map_err(|error| error.to_string())?;
    Ok(truncate_output(rendered, max_chars))
}

/// Apply the output ceiling to already-rendered text, keeping head AND tail.
///
/// Truncation is char-boundary safe and always says how much it dropped — a
/// silently shortened tool result is indistinguishable from a real one, which
/// is how models end up confidently wrong about file contents.
///
/// The cut takes the first [`HEAD_PERCENT`]% of the budget from the front and
/// the remainder from the back, with the notice BETWEEN them. Each side is then
/// snapped inward to a line boundary so neither half ends mid-line, falling back
/// to the raw character cut when there is no newline to snap to — see
/// [`head_slice`]/[`tail_slice`], where that fallback is the difference between
/// a truncated minified blob and an empty one.
///
/// A `max_chars` of 0 ([`NO_TRUNCATION`]) disables truncation entirely.
///
/// # Degenerate budgets
///
/// Below roughly the length of the notice itself there is no middle split that
/// both fits and says anything, so the cut falls back to head-only with the
/// notice at the END — truthful there, because nothing follows it and so there
/// is no seam to misread.
///
/// In that regime the ceiling is **best-effort and is knowingly exceeded**: the
/// whole budget goes to content and the notice rides on top, so the result runs
/// over `max_chars` by exactly the notice's length. A ceiling smaller than one
/// sentence cannot be honoured while still saying anything, and the alternatives
/// are worse — see the branch's own comment. Callers who need a hard cap on the
/// returned string must not set a budget in this range; the shipped budgets are
/// three orders of magnitude above it.
#[must_use]
pub fn truncate_output(text: String, max_chars: usize) -> RenderedOutput {
    cut_output(text, max_chars, &[], None)
}

/// [`truncate_output`] for text a redactor has already masked: `marks` are the byte ranges
/// of those markers in `masked`, `source` is the complete pre-mask text kept for display.
/// The size is checked on `masked`, and a cut never lands inside a marker.
#[must_use]
pub fn truncate_output_masked(
    source: String,
    masked: String,
    marks: &[std::ops::Range<usize>],
    max_chars: usize,
) -> RenderedOutput {
    cut_output(masked, max_chars, marks, Some(source))
}

fn cut_output(
    text: String,
    max_chars: usize,
    marks: &[std::ops::Range<usize>],
    source: Option<String>,
) -> RenderedOutput {
    if max_chars == NO_TRUNCATION {
        return RenderedOutput {
            text,
            truncated_chars: 0,
            source: None,
        };
    }

    let total_chars = text.chars().count();
    if total_chars <= max_chars {
        return RenderedOutput {
            text,
            truncated_chars: 0,
            source: None,
        };
    }

    // The notice costs budget too, so it is reserved before the split rather than
    // added afterwards. `dropped` can never exceed `total_chars`, so a notice
    // rendered with `total_chars` in both slots is a worst case: this can only
    // over-reserve, and only by the difference in digit width.
    let reserve = middle_notice(total_chars, total_chars).chars().count();
    let available = max_chars.saturating_sub(reserve);

    // Degenerate budget: the notice alone would crowd out the content, so a
    // middle split would report a seam around nothing. Cut head-only instead and
    // put the notice at the end, which is honest for a cut that runs to the end.
    if available < MIN_SPLIT_CHARS {
        // The notice is NOT reserved out of the budget here, unlike the middle-cut
        // path — the whole budget goes to content and the notice rides on top, so
        // the result overruns by exactly the notice's length.
        //
        // That is deliberate. Reserving in this band means spending most of a
        // sub-sentence budget describing content there is no room to include, and
        // every rule that honours the number instead breaks something worse: a
        // plain reserve keeps ZERO characters below the notice length, and a
        // conditional one is NON-MONOTONE — with a ~78-char notice, a budget of 78
        // would keep 78 characters while a budget of 79 kept 1, so raising the
        // ceiling would collapse the output.
        //
        // A ceiling smaller than one sentence is not a meaningful ceiling, so the
        // overrun is bounded and stated rather than enforced away. Unreachable with
        // the shipped budgets: the smallest, `grep_search` quartered, is 5_000
        // against a threshold near 142.
        let mut cut = text
            .char_indices()
            .nth(max_chars)
            .map_or(text.len(), |(i, _)| i);
        if let Some(mark) = marks.iter().find(|m| m.start < cut && cut < m.end) {
            cut = mark.start;
        }
        let kept = text[..cut].to_string();
        let truncated_chars = total_chars - kept.chars().count();
        return RenderedOutput {
            text: format!("{kept}{}", end_notice(truncated_chars, total_chars)),
            truncated_chars,
            source: Some(source.unwrap_or(text)),
        };
    }

    // head + tail can never overlap: their sum is `available`, which is strictly
    // below `total_chars` (it is below `max_chars`, which is below `total_chars`).
    let head_budget = available * HEAD_PERCENT / 100;
    let mut head = head_slice(&text, head_budget);
    let head_end = head.len();
    if let Some(mark) = marks
        .iter()
        .find(|m| m.start < head_end && head_end < m.end)
    {
        head.truncate(mark.start);
    }
    let mut tail = tail_slice(&text, available - head_budget);
    let tail_start = text.len() - tail.len();
    if let Some(mark) = marks
        .iter()
        .find(|m| m.start < tail_start && tail_start < m.end)
    {
        tail = text[mark.end..].to_string();
    }
    let truncated_chars = total_chars - head.chars().count() - tail.chars().count();

    let cut = format!(
        "{head}{}{tail}",
        middle_notice(truncated_chars, total_chars)
    );
    RenderedOutput {
        text: cut,
        truncated_chars,
        source: Some(source.unwrap_or(text)),
    }
}

/// First `chars_wanted` characters, snapped back to the last line boundary.
///
/// Returns the raw character cut when snapping would return nothing — output
/// with no newline in range (one minified JSON blob, one `base64` dump) is
/// exactly the pathological input this ceiling exists for, and an inward snap
/// with no boundary to find would drop all of it.
fn head_slice(text: &str, chars_wanted: usize) -> String {
    let head = text.chars().take(chars_wanted).collect::<String>();
    match head.rfind('\n') {
        // `idx` is the byte offset of an ASCII newline, so it is a char boundary.
        Some(idx) if idx > 0 => head[..idx].to_string(),
        _ => head,
    }
}

/// Last `chars_wanted` characters, snapped forward to the next line boundary.
///
/// Same no-newline fallback as [`head_slice`], for the same reason.
fn tail_slice(text: &str, chars_wanted: usize) -> String {
    let skip = text.chars().count().saturating_sub(chars_wanted);
    let tail = text.chars().skip(skip).collect::<String>();
    match tail.find('\n') {
        // `idx + 1` clears the ASCII newline, so it too is a char boundary. The
        // length guard keeps a trailing-newline-only tail from snapping to empty.
        Some(idx) if idx + 1 < tail.len() => tail[idx + 1..].to_string(),
        _ => tail,
    }
}

/// Per-tool ceilings on rendered tool output, in characters.
///
/// Configurable in the sense that matters here — the call site holds a value
/// rather than a literal — without adding CLI surface: `crates/chela` is at its
/// LOC budget and a flag per tool would buy nothing the overrides do not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutputBudgets {
    per_tool: BTreeMap<String, usize>,
    unknown_tool: usize,
}

impl Default for ToolOutputBudgets {
    /// The v1 defaults.
    ///
    /// Note these *raise* the ceiling for `bash` and `read_file` against the flat
    /// 30k that preceded them, and lower it only for `grep_search`; below
    /// [`HALVE_AT_PCT`] occupancy this admits more output than before, by intent —
    /// the discipline comes from tightening under pressure, not from a low floor.
    ///
    /// Tool names are spelled as the tool surface spells them (`grep_search`,
    /// `edit_file`). `done` is written as a literal rather than imported from the
    /// kernel's `DONE_TOOL`: this crate is the workspace's base layer and depends
    /// on no other chela crate. An unknown name is not an error here, so a drifted
    /// spelling would silently fall back to [`DEFAULT_MAX_OUTPUT_CHARS`] rather
    /// than fail — which is why chela-tools, the crate that can see both this table
    /// and the tool surface, pins them in
    /// `every_tool_in_the_surface_has_its_own_budget`.
    fn default() -> Self {
        Self {
            per_tool: [
                ("bash", 50_000),
                ("read_file", 100_000),
                // chela#594: batch reader — up to 10 files, 32K char content cap
                // enforced in the tool; budget matches the tool's own ceiling.
                ("read_files", 50_000),
                ("grep_search", 20_000),
                ("edit_file", DEFAULT_MAX_OUTPUT_CHARS),
                // chela#290: write_file echoes the content it wrote, so it takes
                // edit_file's ceiling; glob_search returns a path list like
                // grep_search; http_fetch bodies are bash-sized payloads.
                ("write_file", DEFAULT_MAX_OUTPUT_CHARS),
                ("glob_search", 20_000),
                ("http_fetch", 50_000),
                ("web_search", 50_000),
                // chela#302: ping_reply returns a tiny status envelope (path +
                // tmux outcome), not an echoed payload.
                ("ping_reply", 20_000),
                // chela#309/#310: agent_send echoes the delivered message
                // head (10k-char input ceiling) plus delivery status;
                // agent_list renders the live roster JSON.
                // chela#517 A1: await_reply — agent_send-sized reply envelope.
                ("agent_send", 20_000),
                ("agent_list", 20_000),
                ("await_reply", 20_000),
                // chela#311/#312: report_phase returns a one-line ack;
                // agent_status returns a small JSON status envelope.
                ("report_phase", 20_000),
                // chela#285: task-state tools return tiny acknowledgements or
                // gate errors; they are model-facing control-plane calls, not
                // payload echoes.
                ("set_task_goal", 20_000),
                ("update_task_ac", 20_000),
                ("task_phase", 20_000),
                // chela#888 P3a: goal tools return a short ack or the goal text (<= 2000 chars).
                ("get_goal", 20_000),
                ("set_goal", 20_000),
                ("agent_status", 20_000),
                // chela#610: monitor_check pages are pre-budgeted at 32K in the
                // tool; the render ceiling covers the envelope + metadata lines.
                ("monitor_check", 40_000),
                // start/stop return an id line / a final page + status envelope.
                ("monitor_start", 20_000),
                ("monitor_stop", 20_000),
                // chela#440: content store tools — peek/store return small
                // manifests; load returns full content (hard-capped in the tool).
                ("content_store", 2_000),
                ("content_peek", 2_000),
                ("content_load", NO_TRUNCATION),
                ("done", NO_TRUNCATION),
            ]
            .into_iter()
            .map(|(tool, budget)| (tool.to_string(), budget))
            .collect(),
            unknown_tool: DEFAULT_MAX_OUTPUT_CHARS,
        }
    }
}

impl ToolOutputBudgets {
    /// This table's own budget for `tool`, or `None` if it has no entry.
    ///
    /// The distinction [`Self::for_tool`] cannot express. `for_tool` answers "what
    /// ceiling applies", which is all a caller needs, and it deliberately answers
    /// for an unlisted tool too. But that makes a returned value ambiguous about
    /// its own PROVENANCE: `DEFAULT_MAX_OUTPUT_CHARS` may be this table's answer
    /// for a tool it lists, or the fallback for one it does not.
    ///
    /// That ambiguity was harmless while no listed tool took the fallback value,
    /// and stopped being harmless the moment one did (chela#131 capped `edit_file`
    /// at exactly `DEFAULT_MAX_OUTPUT_CHARS`, chela#140). Anything asking "is this
    /// tool actually in the table?" — the spelling-drift guard in `chela-tools`
    /// above all — has to ask here, not infer it from a value.
    #[must_use]
    pub fn configured_budget(&self, tool: &str) -> Option<usize> {
        self.per_tool.get(tool).copied()
    }

    /// Budget for `tool`, or [`DEFAULT_MAX_OUTPUT_CHARS`] if it has none.
    ///
    /// The fallback is emphatically NOT 0. A `usize` default of 0 reads as "no
    /// budget configured" and behaves as "unbounded output" — a fail-open reached
    /// by the most idiomatic lookup line available, so it is spelled out here.
    #[must_use]
    pub fn for_tool(&self, tool: &str) -> usize {
        self.configured_budget(tool).unwrap_or(self.unknown_tool)
    }

    /// Override one tool's budget.
    #[must_use]
    pub fn with_budget(mut self, tool: &str, max_chars: usize) -> Self {
        self.per_tool.insert(tool.to_string(), max_chars);
        self
    }

    /// These budgets, tightened for the context occupancy of the current turn.
    ///
    /// Full below [`HALVE_AT_PCT`], halved through [`QUARTER_ABOVE_PCT`],
    /// quartered above it.
    ///
    /// # Units
    ///
    /// The trigger is real provider token counts (`TokenBudget`); the ceiling it
    /// selects is a character count with no tokenizer behind it. Mixing an
    /// authoritative signal with a proxy is safe here only because nothing in this
    /// path *terminates* on the proxy: truncation shapes one tool result and the
    /// model can re-read the file, re-run the command, narrow the grep. Do not add
    /// a give-up predicate keyed on these numbers.
    #[must_use]
    pub fn tightened(&self, context_pct: u8) -> Self {
        let divisor = match context_pct {
            pct if pct < HALVE_AT_PCT => 1,
            pct if pct <= QUARTER_ABOVE_PCT => 2,
            _ => 4,
        };
        Self {
            per_tool: self
                .per_tool
                .iter()
                .map(|(tool, budget)| (tool.clone(), tighten(*budget, divisor)))
                .collect(),
            unknown_tool: tighten(self.unknown_tool, divisor),
        }
    }
}

/// Divide one budget, without letting either end of the range change meaning.
///
/// 0 stays 0: dividing "never truncate" must not produce a small positive
/// ceiling. A small positive budget clamps at 1 rather than reaching 0, because
/// 0 is the disable sentinel — quartering a 3-char ceiling into "unbounded"
/// would be a fail-open that tightens its way into no limit at all.
fn tighten(budget: usize, divisor: usize) -> usize {
    if budget == NO_TRUNCATION {
        NO_TRUNCATION
    } else {
        (budget / divisor).max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        middle_notice, render_tool_output, render_tool_output_with_limit, truncate_output,
        ToolOutputBudgets, DEFAULT_MAX_OUTPUT_CHARS, HALVE_AT_PCT, MIN_SPLIT_CHARS, NO_TRUNCATION,
        QUARTER_ABOVE_PCT,
    };
    use serde::Serialize;

    #[derive(Serialize)]
    struct Payload {
        content: String,
    }

    #[test]
    fn renders_pretty_json_untouched_when_under_the_ceiling() {
        let rendered = render_tool_output(&Payload {
            content: "hello".to_string(),
        })
        .expect("payload should render");

        assert!(!rendered.was_truncated());
        assert_eq!(rendered.truncated_chars, 0);
        assert!(rendered.text.contains(r#""content": "hello""#));
    }

    /// Text whose head and tail are individually identifiable after a cut.
    ///
    /// The two markers sit on their own lines so a line-boundary snap keeps them
    /// whole; the filler between them is what the ceiling is expected to eat.
    fn marked_output(filler_chars: usize) -> String {
        format!("HEADMARK\n{}\nTAILMARK", "f".repeat(filler_chars))
    }

    /// The kept text either side of the middle notice, with the notice removed.
    ///
    /// Splits on the notice's closing delimiter, not just its opening: splitting
    /// on the opening alone leaves the rest of the notice sitting in the "tail",
    /// which makes every assertion about the tail's first characters test the
    /// notice's wording instead of the cut.
    fn halves_around_the_notice(text: &str) -> (&str, &str) {
        const OPEN: &str = "\n\n[chela:";
        const CLOSE: &str = "]\n\n";
        let start = text.find(OPEN).expect("notice present");
        let end = start + text[start..].find(CLOSE).expect("notice terminated") + CLOSE.len();
        (&text[..start], &text[end..])
    }

    #[test]
    fn truncates_over_ceiling_and_reports_the_loss() {
        let rendered = render_tool_output_with_limit(
            &Payload {
                content: "x".repeat(5_000),
            },
            400,
        )
        .expect("payload should render");

        assert!(rendered.was_truncated());
        assert!(rendered.truncated_chars > 0);
        assert!(rendered.text.contains("tool output truncated"));
        assert!(rendered.text.contains("chars dropped from the middle"));
    }

    #[test]
    fn truncation_keeps_the_tail_not_just_the_head() {
        let rendered = truncate_output(marked_output(10_000), 400);

        assert!(rendered.was_truncated());
        assert!(
            rendered.text.contains("HEADMARK"),
            "head lost: {}",
            rendered.text
        );
        assert!(
            rendered.text.contains("TAILMARK"),
            "tail lost — this is the whole point of M5: {}",
            rendered.text
        );
    }

    #[test]
    fn the_notice_sits_between_the_head_and_the_tail() {
        let rendered = truncate_output(marked_output(10_000), 400);

        let head = rendered.text.find("HEADMARK").expect("head kept");
        let notice = rendered
            .text
            .find("tool output truncated")
            .expect("notice present");
        let tail = rendered.text.find("TAILMARK").expect("tail kept");

        // Ordering, not mere presence. A notice appended after a head+tail cut
        // would satisfy "contains" while telling the model the seam is somewhere
        // it is not — which is worse than not warning it at all.
        assert!(
            head < notice && notice < tail,
            "expected head < notice < tail, got {head} / {notice} / {tail}: {}",
            rendered.text
        );
    }

    #[test]
    fn each_side_snaps_to_a_line_boundary() {
        let rendered = truncate_output(marked_output(10_000), 400);
        let (head, tail) = halves_around_the_notice(&rendered.text);

        assert_eq!(head, "HEADMARK", "head should not end mid-line");
        assert!(
            tail.ends_with("TAILMARK") && !tail.contains('f'),
            "tail should not begin mid-line: {tail}"
        );
    }

    #[test]
    fn newline_free_input_still_yields_a_non_empty_head_and_tail() {
        // One minified JSON blob / base64 dump: snapping inward finds no boundary,
        // so a naive implementation keeps nothing and the result is just a notice.
        let rendered = truncate_output(format!("H{}T", "x".repeat(10_000)), 400);

        let (head, tail) = halves_around_the_notice(&rendered.text);

        assert!(head.starts_with('H'), "head empty or wrong: {head:?}");
        assert!(tail.ends_with('T'), "tail empty or wrong: {tail:?}");
        assert!(
            head.len() > 1 && tail.len() > 1,
            "a side collapsed to nothing"
        );
    }

    #[test]
    fn tail_truncation_is_char_boundary_safe() {
        // The head equivalent of this is `truncation_is_char_boundary_safe`. A tail
        // cut is a SECOND place a string gets sliced, and `&s[n..]` on a byte index
        // panics mid-codepoint — so the tail needs its own multi-byte case.
        let rendered = truncate_output("ก".repeat(1_000), 400);

        let (_, tail) = halves_around_the_notice(&rendered.text);
        assert!(tail.ends_with('ก'), "tail mangled: {tail:?}");
        assert!(tail.chars().all(|c| c == 'ก'), "tail mangled: {tail:?}");
    }

    #[test]
    fn the_notice_is_paid_for_out_of_the_budget() {
        let max_chars = 400;
        let rendered = truncate_output(marked_output(10_000), max_chars);

        // Reserving the notice up front is what keeps the finished result inside
        // the ceiling; appending it afterwards would overrun every budget by its
        // own length.
        assert!(
            rendered.text.chars().count() <= max_chars,
            "result overran its budget: {} chars",
            rendered.text.chars().count()
        );
    }

    #[test]
    fn a_budget_too_small_to_split_falls_back_to_a_head_only_cut() {
        // The notice alone exceeds this budget. A middle split here would report a
        // seam around no content at all, so the cut runs to the end instead — and
        // says so, because for a head-only cut a trailing notice is truthful.
        let rendered = truncate_output(marked_output(10_000), 20);

        assert!(rendered.was_truncated());
        assert!(rendered.text.starts_with("HEADMARK"));
        assert!(rendered.text.contains("chars dropped from the end"));
        assert!(!rendered.text.contains("from the middle"));
    }

    #[test]
    fn a_head_only_cut_overruns_its_budget_by_exactly_the_notice() {
        // The deliberate exception, pinned so it stays a decision rather than
        // drifting into an accident. The budget buys content; the notice is added
        // on top. What matters is that the overrun is BOUNDED and equal to the
        // notice — an unbounded or budget-proportional overrun would be a defect.
        for max_chars in [1_usize, 20, 78, 100, 130] {
            let rendered = truncate_output("x".repeat(5_000), max_chars);

            let (content, notice) = rendered
                .text
                .split_once("\n\n[chela:")
                .expect("notice present");
            assert_eq!(
                content.chars().count(),
                max_chars,
                "the whole budget should go to content at max_chars={max_chars}"
            );
            assert_eq!(
                rendered.text.chars().count(),
                max_chars + notice.chars().count() + "\n\n[chela:".chars().count(),
                "overrun should be exactly the notice at max_chars={max_chars}"
            );
            assert_eq!(rendered.truncated_chars, 5_000 - max_chars);
        }
    }

    #[test]
    fn kept_content_never_shrinks_as_the_budget_grows_within_a_path() {
        // Monotonicity holds WITHIN each path, which is the part this module gets to
        // choose. It deliberately does NOT hold across the handover between them:
        // the middle-cut path reserves its notice out of the budget and the head-only
        // path does not, so the first budget that reaches the middle path keeps
        // `reserve` fewer characters than the last one that did not. Asserting global
        // monotonicity would be asserting something this design cannot deliver — the
        // only way to get it is to stop reserving in the middle path, which is the
        // behaviour the whole ceiling exists to provide.
        //
        // What holds globally instead is the bound, pinned by the test below.
        const TOTAL: usize = 5_000;
        // Derived, not guessed: the first budget large enough to reach the middle
        // path. Hard-coding it would silently stop testing the boundary the moment
        // the notice wording changed by a character.
        let handover = middle_notice(TOTAL, TOTAL).chars().count() + MIN_SPLIT_CHARS;

        for band in [1..handover, handover..600] {
            let mut previous = 0;
            for max_chars in band {
                let kept = TOTAL - truncate_output("x".repeat(TOTAL), max_chars).truncated_chars;
                assert!(
                    kept >= previous,
                    "raising the budget to {max_chars} cut kept content {previous} -> {kept}"
                );
                previous = kept;
            }
        }
    }

    #[test]
    fn the_result_never_exceeds_the_budget_by_more_than_one_notice() {
        // The invariant that DOES hold for every budget, including the degenerate
        // band where the ceiling is knowingly exceeded. An overrun that grew with
        // the input, or was unbounded, would be a real defect; a constant one is
        // the documented cost of always saying what happened.
        const TOTAL: usize = 5_000;
        let ceiling = middle_notice(TOTAL, TOTAL).chars().count();

        for max_chars in 1..=600_usize {
            let rendered = truncate_output("x".repeat(TOTAL), max_chars);
            let len = rendered.text.chars().count();
            assert!(
                len <= max_chars + ceiling,
                "budget {max_chars} produced {len} chars, over the {ceiling}-char allowance"
            );
        }
    }

    #[test]
    fn handover_does_not_collapse_kept_content() {
        const TOTAL: usize = 20_000;
        let reserve = middle_notice(TOTAL, TOTAL).chars().count();
        let handover = reserve + MIN_SPLIT_CHARS;
        let before = TOTAL - truncate_output("x".repeat(TOTAL), handover - 1).truncated_chars;
        let after = TOTAL - truncate_output("x".repeat(TOTAL), handover).truncated_chars;
        assert!(
            after * 2 >= before,
            "crossing the handover at {handover} collapsed kept content: {before} -> {after}"
        );
    }

    #[test]
    fn the_notice_numbers_match_what_was_actually_dropped() {
        // AC5 is about the notice telling the TRUTH, not merely having the right
        // wording. Parsing the figures back out is what separates the two: a
        // digit-width slip in the reserve arithmetic would keep every `contains`
        // assertion green while reporting the wrong loss.
        let total = 10_018; // marked_output(10_000): 8 + 1 + 10_000 + 1 + 8
        let rendered = truncate_output(marked_output(10_000), 400);

        let figures = rendered
            .text
            .split_once("truncated — ")
            .expect("notice present")
            .1
            .split_once(" chars dropped")
            .expect("notice terminated")
            .0
            .to_string();
        let (dropped, of_total) = figures.split_once(" of ").expect("N of M");

        assert_eq!(of_total.parse::<usize>().expect("M parses"), total);
        assert_eq!(
            dropped.parse::<usize>().expect("N parses"),
            rendered.truncated_chars,
            "the notice reports a different loss than RenderedOutput does"
        );

        let (head, tail) = halves_around_the_notice(&rendered.text);
        assert_eq!(
            total - head.chars().count() - tail.chars().count(),
            rendered.truncated_chars,
            "reported loss does not match the text actually kept"
        );
    }

    #[test]
    fn tightening_applies_to_the_unknown_tool_fallback_too() {
        // The fallback is a separate field from the per-tool map, so a refactor
        // that tightens the map alone would leave every unlisted tool at full
        // budget under pressure — silently, since nothing else reads this path.
        let budgets = ToolOutputBudgets::default();

        assert_eq!(budgets.for_tool("not_a_tool"), DEFAULT_MAX_OUTPUT_CHARS);
        assert_eq!(
            budgets.tightened(HALVE_AT_PCT).for_tool("not_a_tool"),
            DEFAULT_MAX_OUTPUT_CHARS / 2
        );
        assert_eq!(
            budgets.tightened(u8::MAX).for_tool("not_a_tool"),
            DEFAULT_MAX_OUTPUT_CHARS / 4
        );
    }

    #[test]
    fn zero_limit_disables_truncation() {
        let rendered = truncate_output("x".repeat(10_000), 0);
        assert!(!rendered.was_truncated());
        assert_eq!(rendered.text.chars().count(), 10_000);
    }

    #[test]
    fn truncation_is_char_boundary_safe() {
        // 6 multi-byte chars, ceiling of 3 — a byte-wise cut would panic here.
        let rendered = truncate_output("กขคงจฉ".to_string(), 3);
        assert!(rendered.text.starts_with("กขค"));
        assert_eq!(rendered.truncated_chars, 3);
    }

    #[test]
    fn default_ceiling_is_the_documented_one() {
        assert_eq!(DEFAULT_MAX_OUTPUT_CHARS, 30_000);
    }

    #[test]
    fn default_budgets_match_the_v1_table() {
        let budgets = ToolOutputBudgets::default();

        assert_eq!(budgets.for_tool("bash"), 50_000);
        assert_eq!(budgets.for_tool("read_file"), 100_000);
        assert_eq!(budgets.for_tool("grep_search"), 20_000);
        assert_eq!(budgets.for_tool("edit_file"), DEFAULT_MAX_OUTPUT_CHARS);
        assert_eq!(budgets.for_tool("write_file"), DEFAULT_MAX_OUTPUT_CHARS);
        assert_eq!(budgets.for_tool("glob_search"), 20_000);
        assert_eq!(budgets.for_tool("http_fetch"), 50_000);
        assert_eq!(budgets.for_tool("set_task_goal"), 20_000);
        assert_eq!(budgets.for_tool("update_task_ac"), 20_000);
        assert_eq!(budgets.for_tool("task_phase"), 20_000);
        assert_eq!(budgets.for_tool("get_goal"), 20_000);
        assert_eq!(budgets.for_tool("set_goal"), 20_000);
        assert_eq!(budgets.for_tool("done"), NO_TRUNCATION);
    }

    #[test]
    fn done_is_never_truncated() {
        let budgets = ToolOutputBudgets::default();
        let huge = "x".repeat(200_000);
        let rendered = truncate_output(huge, budgets.for_tool("done"));
        assert!(!rendered.was_truncated());
        assert_eq!(rendered.text.chars().count(), 200_000);
    }

    #[test]
    fn edit_file_is_truncated_at_default_ceiling() {
        let budgets = ToolOutputBudgets::default();
        let huge = "x".repeat(200_000);
        let rendered = truncate_output(huge, budgets.for_tool("edit_file"));
        assert!(rendered.was_truncated());
        assert!(rendered.text.chars().count() <= DEFAULT_MAX_OUTPUT_CHARS);
    }

    #[test]
    fn configured_budget_separates_a_listed_tool_from_a_fallthrough() {
        // The distinction `for_tool` cannot express, and the reason this method
        // exists. `edit_file` is LISTED at exactly the fallback value (chela#131),
        // so a caller reading only `for_tool` sees the same number for a tool in
        // the table and a tool absent from it. That ambiguity is what made the
        // spelling-drift guard in chela-tools fire on a correct table (chela#140).
        let budgets = ToolOutputBudgets::default();

        assert_eq!(budgets.for_tool("edit_file"), DEFAULT_MAX_OUTPUT_CHARS);
        assert_eq!(budgets.for_tool("not_a_tool"), DEFAULT_MAX_OUTPUT_CHARS);
        assert_eq!(
            budgets.for_tool("edit_file"),
            budgets.for_tool("not_a_tool"),
            "fixture: these must be indistinguishable through `for_tool`, or this \
             test is not exercising the ambiguity it exists for"
        );

        assert_eq!(
            budgets.configured_budget("edit_file"),
            Some(DEFAULT_MAX_OUTPUT_CHARS),
            "a listed tool must report its own budget, fallback-valued or not"
        );
        assert_eq!(
            budgets.configured_budget("not_a_tool"),
            None,
            "an unlisted tool must report absence, not the fallback value"
        );
    }

    #[test]
    fn an_override_becomes_a_configured_entry() {
        let budgets = ToolOutputBudgets::default().with_budget("brand_new_tool", 7);
        assert_eq!(budgets.configured_budget("brand_new_tool"), Some(7));
    }

    #[test]
    fn an_unknown_tool_falls_back_to_the_default_ceiling() {
        let budgets = ToolOutputBudgets::default();

        // Asserted BY VALUE. "non-zero" would pass for a lookup that fell back to
        // some other number, and 0 specifically would mean "unbounded" — an
        // unlisted tool getting no ceiling at all is the fail-open this guards.
        assert_eq!(budgets.for_tool("not_a_tool"), DEFAULT_MAX_OUTPUT_CHARS);
        assert_ne!(budgets.for_tool("not_a_tool"), NO_TRUNCATION);
    }

    #[test]
    fn budgets_halve_at_fifty_and_quarter_strictly_above_eighty() {
        let budgets = ToolOutputBudgets::default();
        let bash = |pct| budgets.tightened(pct).for_tool("bash");

        // Both sides of BOTH boundaries. Checking only 40/65/90 would pass for an
        // implementation that is off by one at every threshold.
        assert_eq!(bash(0), 50_000);
        assert_eq!(bash(HALVE_AT_PCT - 1), 50_000, "49% must still be full");
        assert_eq!(bash(HALVE_AT_PCT), 25_000, "50% must be halved");
        assert_eq!(bash(QUARTER_ABOVE_PCT), 25_000, "80% must still be halved");
        assert_eq!(bash(QUARTER_ABOVE_PCT + 1), 12_500, "81% must be quartered");
        // Occupancy can exceed 100% — the cast that produces this value saturates.
        assert_eq!(bash(u8::MAX), 12_500);
    }

    #[test]
    fn done_stays_untruncated_under_quartering() {
        let quartered = ToolOutputBudgets::default().tightened(u8::MAX);
        assert_eq!(quartered.for_tool("done"), NO_TRUNCATION);
    }

    #[test]
    fn edit_file_tightens_under_quartering() {
        let quartered = ToolOutputBudgets::default().tightened(u8::MAX);
        assert!(quartered.for_tool("edit_file") < DEFAULT_MAX_OUTPUT_CHARS);
        assert!(quartered.for_tool("edit_file") > 0);
    }

    #[test]
    fn tightening_a_tiny_budget_clamps_at_one_rather_than_disabling_it() {
        let tiny = ToolOutputBudgets::default().with_budget("bash", 3);

        // The mirror of the test above: 3/4 == 0 in integer division, and 0 is the
        // disable sentinel — so a budget could tighten its way into no limit at all.
        assert_eq!(tiny.tightened(u8::MAX).for_tool("bash"), 1);
        assert_ne!(tiny.tightened(u8::MAX).for_tool("bash"), NO_TRUNCATION);
    }

    #[test]
    fn overrides_replace_a_single_budget_and_leave_the_rest() {
        let budgets = ToolOutputBudgets::default().with_budget("bash", 7);

        assert_eq!(budgets.for_tool("bash"), 7);
        assert_eq!(budgets.for_tool("read_file"), 100_000);
    }

    #[test]
    fn truncation_notices_are_distinguishable_from_compactions() {
        // Two truncators run in one long session: this one caps what ENTERS the
        // session, compaction's caps what SURVIVES it. An operator reading a
        // transcript has to be able to tell which one fired.
        let ours = truncate_output("x".repeat(10_000), 400).text;
        let theirs = crate::compaction::COMPACTION_TRUNCATION_NOTICE;

        assert!(!ours.contains(theirs), "notices are not distinguishable");
        assert!(ours.contains("[chela: tool output truncated"));
        assert!(theirs.contains("[...truncated by chela"));
    }

    /// BUX-3 T-P1: the complete text moves into `source` exactly when the ceiling cut it
    /// (both cut branches); an uncut text has none.
    #[test]
    fn truncate_output_keeps_the_complete_source_only_when_it_cut() {
        let text = format!("{}\n{}", "a".repeat(5_000), "b".repeat(5_000));
        let cut = truncate_output(text.clone(), 1_000);
        assert!(cut.was_truncated());
        assert_eq!(cut.source.as_deref(), Some(text.as_str()));
        let head_only = truncate_output(text.clone(), 20);
        assert!(head_only.was_truncated());
        assert_eq!(head_only.source.as_deref(), Some(text.as_str()));
        assert_eq!(truncate_output(text.clone(), 20_000).source, None);
        assert_eq!(truncate_output(text, NO_TRUNCATION).source, None);
    }
}
