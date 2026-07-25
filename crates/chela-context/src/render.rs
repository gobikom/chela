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

use serde::Serialize;

/// Default ceiling on a single rendered tool result, in characters.
///
/// Picked to bound one pathological tool call (a `grep` over a vendored tree, a
/// `bash` build log) without touching the ordinary case. v1 replaces the flat
/// ceiling with real token accounting.
pub const DEFAULT_MAX_OUTPUT_CHARS: usize = 30_000;

const TRUNCATION_NOTICE: &str = "\n\n[chela: tool output truncated";

/// Outcome of rendering one tool result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedOutput {
    /// The text handed to the model.
    pub text: String,
    /// Characters dropped by the ceiling; 0 when nothing was cut.
    pub truncated_chars: usize,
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

/// Apply the output ceiling to already-rendered text.
///
/// Truncation is char-boundary safe and always says how much it dropped — a
/// silently shortened tool result is indistinguishable from a real one, which
/// is how models end up confidently wrong about file contents.
#[must_use]
pub fn truncate_output(text: String, max_chars: usize) -> RenderedOutput {
    if max_chars == 0 {
        return RenderedOutput {
            text,
            truncated_chars: 0,
        };
    }

    let total_chars = text.chars().count();
    if total_chars <= max_chars {
        return RenderedOutput {
            text,
            truncated_chars: 0,
        };
    }

    let truncated_chars = total_chars - max_chars;
    let mut kept = text.chars().take(max_chars).collect::<String>();
    kept.push_str(&format!(
        "{TRUNCATION_NOTICE}: {truncated_chars} of {total_chars} chars dropped]"
    ));

    RenderedOutput {
        text: kept,
        truncated_chars,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        render_tool_output, render_tool_output_with_limit, truncate_output,
        DEFAULT_MAX_OUTPUT_CHARS,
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

    #[test]
    fn truncates_over_ceiling_and_reports_the_loss() {
        let rendered = render_tool_output_with_limit(
            &Payload {
                content: "x".repeat(500),
            },
            50,
        )
        .expect("payload should render");

        assert!(rendered.was_truncated());
        assert!(rendered.truncated_chars > 0);
        assert!(rendered.text.contains("tool output truncated"));
        assert!(rendered.text.contains("chars dropped]"));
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
}
