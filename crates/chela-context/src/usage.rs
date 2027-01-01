use crate::session::Session;

const DEFAULT_INPUT_COST_PER_MILLION: f64 = 15.0;
const DEFAULT_OUTPUT_COST_PER_MILLION: f64 = 75.0;
const DEFAULT_CACHE_CREATION_COST_PER_MILLION: f64 = 18.75;
const DEFAULT_CACHE_READ_COST_PER_MILLION: f64 = 1.5;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ModelPricing {
    pub input_cost_per_million: f64,
    pub output_cost_per_million: f64,
    pub cache_creation_cost_per_million: f64,
    pub cache_read_cost_per_million: f64,
}

impl ModelPricing {
    #[must_use]
    pub const fn fallback_tier() -> Self {
        Self {
            input_cost_per_million: DEFAULT_INPUT_COST_PER_MILLION,
            output_cost_per_million: DEFAULT_OUTPUT_COST_PER_MILLION,
            cache_creation_cost_per_million: DEFAULT_CACHE_CREATION_COST_PER_MILLION,
            cache_read_cost_per_million: DEFAULT_CACHE_READ_COST_PER_MILLION,
        }
    }

    /// Anthropic Sonnet 4.x list pricing. Sonnet 5 and later: [`Self::sonnet_5`].
    #[must_use]
    pub const fn sonnet() -> Self {
        Self {
            input_cost_per_million: 3.0,
            output_cost_per_million: 15.0,
            cache_creation_cost_per_million: 3.75,
            cache_read_cost_per_million: 0.30,
        }
    }

    /// Anthropic Sonnet 5 list pricing: $2 / $10 per MTok, 5-minute cache
    /// write 1.25x, cache read 0.1x ($0.20). Sonnet 5.5: [`Self::sonnet_5_5`].
    #[must_use]
    pub const fn sonnet_5() -> Self {
        Self {
            input_cost_per_million: 2.0,
            output_cost_per_million: 10.0,
            cache_creation_cost_per_million: 2.5,
            cache_read_cost_per_million: 0.20,
        }
    }

    /// Anthropic Sonnet 5.5 list pricing: same as Sonnet 5 except cache reads,
    /// which are 0.05x input ($0.10), per footnote 2 of the pricing page (chela#794).
    #[must_use]
    pub const fn sonnet_5_5() -> Self {
        Self {
            cache_read_cost_per_million: 0.10,
            ..Self::sonnet_5()
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenUsage {
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub cache_creation_input_tokens: u32,
    pub cache_read_input_tokens: u32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UsageCostEstimate {
    pub input_cost_usd: f64,
    pub output_cost_usd: f64,
    pub cache_creation_cost_usd: f64,
    pub cache_read_cost_usd: f64,
}

impl UsageCostEstimate {
    #[must_use]
    pub fn total_cost_usd(self) -> f64 {
        self.input_cost_usd
            + self.output_cost_usd
            + self.cache_creation_cost_usd
            + self.cache_read_cost_usd
    }
}

#[must_use]
pub fn pricing_for_model(model: &str) -> Option<ModelPricing> {
    let normalized = model.to_ascii_lowercase();
    // ChatGPT subscription models (chela#222): flat-rate subscription with no
    // per-token billing. Return None so the UI shows "n/a" instead of a
    // misleading "$0.00" — the user IS paying via their subscription, just
    // not per-token.
    // contains, not starts_with: the exact match below strips every path prefix.
    if normalized.contains("chatgpt-codex/") || normalized.contains("grok-sub/") {
        return None;
    }
    // agent-devops#1382: exact ids, so a variant ("-pro", "-legal") never gets these rates by substring.
    // Ahead of the glm-5.3 branch, whose contains("glm-5.3") billed glm-5.3-flash at ~9x.
    // (input, output, cache write, cache read) per 1M, from the vendor pages read 2026-11-15:
    // docs.z.ai/guides/overview/pricing (cache write = cached input, as for glm-5.3) and
    // developers.openai.com/api/docs/models/gpt-6.1-terra (standard tier, prompts up to 272K input).
    let id = normalized
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .trim_end_matches("[1m]");
    if id.is_empty() {
        return None;
    }
    // OpenCode proxies many vendors: only its DeepSeek rows are priced. Any other `opencode/`
    // id is unpriced, so the budget guard fails closed instead of billing it at a vendor
    // substring rate below (`opencode/gpt-5.5-pro` is not gpt-5, `opencode/glm-5.2` is not z.ai).
    if normalized.starts_with("opencode/") && !id.starts_with("deepseek-") {
        return None;
    }
    let exact = match id {
        "glm-5.3-flash" => Some((0.15, 0.50, 0.03, 0.03)),
        "glm-5.3-flashx" => Some((0.37, 1.25, 0.075, 0.075)),
        "gpt-6.1-terra" => Some((1.0, 5.0, 1.25, 0.05)),
        // developers.openai.com/api/docs/models/gpt-6.2-sol, read 2027-01-02, same tiers as terra.
        "gpt-6.2-sol" => Some((2.0, 10.0, 2.5, 0.10)),
        // api-docs.deepseek.com/quick_start/pricing and opencode.ai/docs/zen, read 2026-12-08;
        // DeepSeek PEAK rates used as the conservative bound (off-peak is half); no cache-write
        // charge, so cache write = input rate. `deepseek-v4-flash` is the legacy alias, billed as Flash.
        "deepseek-flash" | "deepseek-v4-flash" => Some((0.30, 1.20, 0.30, 0.006)),
        // One id for two vendors (`id` is taken after the last `/`): DeepSeek direct is
        // 1.32 / 3.96 / cached 0.044, OpenCode 1.74 / 3.48 / cached 0.145. The per-component
        // max bounds both, so the budget guard never under-reserves either route.
        "deepseek-v4-pro" => Some((1.74, 3.96, 1.74, 0.145)),
        // OpenCode list price, ignoring its temporary discount.
        "deepseek-v4.1-flash" => Some((0.30, 1.20, 0.30, 0.0024)),
        "deepseek-v4.1-flash-free" => Some((0.0, 0.0, 0.0, 0.0)),
        _ => None,
    };
    if let Some((input, output, write, read)) = exact {
        return Some(ModelPricing {
            input_cost_per_million: input,
            output_cost_per_million: output,
            cache_creation_cost_per_million: write,
            cache_read_cost_per_million: read,
        });
    }
    // Claude list prices per generation (chela#766). Cache write is the 5-minute
    // rate (1.25x input), which is what chela's ephemeral cache_control uses.
    // chela#788: dotted Claude ids (`opus-5.5`) price like dashed ones; glm keeps its dots.
    let claude = normalized.replace("[1m]", "").replace('.', "-");
    if claude.contains("haiku-5") {
        // Haiku 5.5 rate for prompts of 100K tokens or fewer; above: `call_cost_usd`.
        return Some(ModelPricing {
            input_cost_per_million: 0.1,
            output_cost_per_million: 0.5,
            cache_creation_cost_per_million: 0.125,
            cache_read_cost_per_million: 0.01,
        });
    }
    if claude.contains("haiku") {
        return Some(ModelPricing {
            input_cost_per_million: 1.0,
            output_cost_per_million: 5.0,
            cache_creation_cost_per_million: 1.25,
            cache_read_cost_per_million: 0.1,
        });
    }
    if claude.contains("opus") {
        // chela#788: the tier follows the parsed version — 5.5 is $4 / $20, 4.5 and later
        // $5 / $25, older or unversioned Opus $15 / $75.
        let version = opus_version(&claude);
        let (input, output, write, read) = match version {
            Some((5, 5)) => (4.0, 20.0, 5.0, 0.2),
            v if v >= Some((4, 5)) => (5.0, 25.0, 6.25, 0.5),
            _ => (15.0, 75.0, 18.75, 1.5),
        };
        return Some(ModelPricing {
            input_cost_per_million: input,
            output_cost_per_million: output,
            cache_creation_cost_per_million: write,
            cache_read_cost_per_million: read,
        });
    }
    // Ahead of "sonnet-5": "sonnet-5-5".contains("sonnet-5") would match the 0.1x tier.
    if claude.contains("sonnet-5-5") {
        return Some(ModelPricing::sonnet_5_5());
    }
    if claude.contains("sonnet-5") {
        return Some(ModelPricing::sonnet_5());
    }
    if claude.contains("sonnet") {
        return Some(ModelPricing::sonnet());
    }
    // glm-5.3/5.2/5.1: confirmed z.ai pricing (https://docs.z.ai/guides/overview/pricing, 2026-09-26).
    // Ahead of the glm-5/glm-4 branch: "glm-5.3".contains("glm-5") would match the old tier.
    // Exact family id only: an unlisted variant (glm-5.3-flash-preview) is unpriced, so the
    // "[cost] no pricing" warning fires instead of a sibling's rate (agent-devops#1382).
    if ["glm-5.3", "glm-5.2", "glm-5.1"]
        .iter()
        .any(|f| id.starts_with(f))
    {
        if !matches!(id, "glm-5.3" | "glm-5.2" | "glm-5.1") {
            return None;
        }
        return Some(ModelPricing {
            input_cost_per_million: 1.40,
            output_cost_per_million: 4.40,
            cache_creation_cost_per_million: 0.26,
            cache_read_cost_per_million: 0.26,
        });
    }
    if normalized.contains("glm-5") || normalized.contains("glm-4") {
        return Some(ModelPricing {
            input_cost_per_million: 1.00,
            output_cost_per_million: 3.20,
            cache_creation_cost_per_million: 1.00,
            cache_read_cost_per_million: 0.20,
        });
    }
    if normalized.contains("gpt-5") || normalized.contains("gpt-4o") {
        return Some(ModelPricing {
            input_cost_per_million: 2.50,
            output_cost_per_million: 10.0,
            cache_creation_cost_per_million: 2.50,
            cache_read_cost_per_million: 1.25,
        });
    }
    None
}

/// chela#788: `(major, minor)` after the first `opus-`. Each component is its leading digits,
/// so a glued suffix (`4-5:thinking`, `4-5@20251101`) does not hide the minor; a component of
/// more than two digits is a date (`opus-4-20250514`), never a version.
fn opus_version(id: &str) -> Option<(u32, u32)> {
    let rest = &id[id.find("opus-")? + "opus-".len()..];
    let mut parts = rest.split('-').map(|p| {
        let digits = &p[..p.find(|c: char| !c.is_ascii_digit()).unwrap_or(p.len())];
        digits.parse::<u32>().ok().filter(|_| digits.len() <= 2)
    });
    let major = parts.next().flatten()?;
    Some((major, parts.next().flatten().unwrap_or(0)))
}

/// Builtin Haiku 5 bills a prompt (input + cache write + cache read) over this many tokens at
/// its long-prompt rate (chela#788).
const HAIKU_5_LONG_PROMPT_TOKENS: u64 = 100_000;

/// chela#1265: builtin gpt-6.1-terra bills a prompt over this many tokens at 2x input and
/// cache rates and 1.5x output for the whole request. Source, read 2026-12-09:
/// https://developers.openai.com/api/docs/models/gpt-6.1-terra ("Prompts with more than 272K
/// input tokens are priced at 2x input and cache rates and 1.5x output for the full request").
/// 272_000, not 272 Ki: the lower bound errs toward the higher rate. gpt-6.2-sol has the same
/// rule (its model page, read 2027-01-02).
const TERRA_LONG_PROMPT_TOKENS: u64 = 272_000;

/// chela#788: one provider call's cost at `model`'s rates, and where the price came from;
/// `None` for an unpriced model. Priced per call because Haiku 5's long-prompt tier applies to
/// each request's own prompt size; a registry price is honoured flat, as declared.
#[must_use]
pub fn call_cost_usd(
    usage: TokenUsage,
    model: &str,
    table: Option<&ModelTable>,
) -> Option<(f64, PricingSource)> {
    let (pricing, source) = call_pricing(usage, model, table)?;
    let cost = usage
        .estimate_cost_usd_with_pricing(pricing)
        .total_cost_usd();
    Some((cost, source))
}

/// The rates [`call_cost_usd`] applies to this one call.
pub(crate) fn call_pricing(
    usage: TokenUsage,
    model: &str,
    table: Option<&ModelTable>,
) -> Option<(ModelPricing, PricingSource)> {
    let (mut pricing, source) = pricing_for(model, table)?;
    let prompt = u64::from(usage.input_tokens)
        + u64::from(usage.cache_creation_input_tokens)
        + u64::from(usage.cache_read_input_tokens);
    if source == PricingSource::Builtin
        && prompt > HAIKU_5_LONG_PROMPT_TOKENS
        && model
            .to_ascii_lowercase()
            .replace('.', "-")
            .contains("haiku-5")
    {
        pricing = ModelPricing {
            input_cost_per_million: 0.5,
            output_cost_per_million: 2.5,
            cache_creation_cost_per_million: 0.625,
            cache_read_cost_per_million: 0.05,
        };
    }
    if source == PricingSource::Builtin
        && prompt > TERRA_LONG_PROMPT_TOKENS
        && model
            .to_ascii_lowercase()
            .rsplit('/')
            .next()
            .is_some_and(|id| {
                matches!(id.trim_end_matches("[1m]"), "gpt-6.1-terra" | "gpt-6.2-sol")
            })
    {
        pricing.input_cost_per_million *= 2.0;
        pricing.cache_creation_cost_per_million *= 2.0;
        pricing.cache_read_cost_per_million *= 2.0;
        pricing.output_cost_per_million *= 1.5;
    }
    Some((pricing, source))
}

/// chela#884/#870: spend summed call by call, each at the model that served it, with the calls
/// it could not price. `known_usd` is `None` — unknown, never $0 — when calls were made and
/// none was priced; with `unpriced_calls` or `usage_missing_calls` > 0 a figure is partial.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Spend {
    pub usd: f64,
    pub calls: u32,
    pub usage_missing_calls: u32,
    pub unpriced_calls: u32,
}

impl Spend {
    /// `calls` calls of unknown cost: a restored session whose spend was never recorded.
    #[must_use]
    pub fn unknown(calls: u32) -> Self {
        Self {
            calls,
            unpriced_calls: calls,
            ..Self::default()
        }
    }

    /// Adds one provider call (`None` = it carried no usage block) priced at `model`. A call
    /// naming no model is unpriced, as in the bin ledger: no model is invented for it.
    pub fn add(
        &mut self,
        usage: Option<TokenUsage>,
        model: Option<&str>,
        table: Option<&ModelTable>,
    ) {
        self.calls = self.calls.saturating_add(1);
        let Some(usage) = usage else {
            self.usage_missing_calls = self.usage_missing_calls.saturating_add(1);
            return;
        };
        match model
            .and_then(|m| call_cost_usd(usage, m, table))
            .map(|(c, _)| c)
        {
            Some(c) => self.usd += c,
            None => self.unpriced_calls = self.unpriced_calls.saturating_add(1),
        }
    }

    #[must_use]
    pub fn priced_calls(&self) -> u32 {
        self.calls
            .saturating_sub(self.usage_missing_calls)
            .saturating_sub(self.unpriced_calls)
    }

    /// Adds one call on a flat-subscription endpoint (OpenCode Go): priced, at 0. A call that
    /// carried no usage block is still counted as missing, as in [`Self::add`].
    pub fn add_flat(&mut self, usage: Option<TokenUsage>) {
        self.calls = self.calls.saturating_add(1);
        if usage.is_none() {
            self.usage_missing_calls = self.usage_missing_calls.saturating_add(1);
        }
    }

    #[must_use]
    pub fn known_usd(&self) -> Option<f64> {
        (self.calls == 0 || self.priced_calls() > 0).then_some(self.usd)
    }

    /// The spend added since `start` (a bookmark taken from this same accumulator).
    #[must_use]
    pub fn since(&self, start: &Self) -> Self {
        Self {
            usd: (self.usd - start.usd).max(0.0),
            calls: self.calls.saturating_sub(start.calls),
            usage_missing_calls: self
                .usage_missing_calls
                .saturating_sub(start.usage_missing_calls),
            unpriced_calls: self.unpriced_calls.saturating_sub(start.unpriced_calls),
        }
    }
}

impl TokenUsage {
    #[must_use]
    pub fn total_tokens(self) -> u32 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_creation_input_tokens)
            .saturating_add(self.cache_read_input_tokens)
    }

    #[must_use]
    pub fn estimate_cost_usd(self) -> UsageCostEstimate {
        self.estimate_cost_usd_with_pricing(ModelPricing::fallback_tier())
    }

    #[must_use]
    pub fn estimate_cost_usd_with_pricing(self, pricing: ModelPricing) -> UsageCostEstimate {
        UsageCostEstimate {
            input_cost_usd: cost_for_tokens(self.input_tokens, pricing.input_cost_per_million),
            output_cost_usd: cost_for_tokens(self.output_tokens, pricing.output_cost_per_million),
            cache_creation_cost_usd: cost_for_tokens(
                self.cache_creation_input_tokens,
                pricing.cache_creation_cost_per_million,
            ),
            cache_read_cost_usd: cost_for_tokens(
                self.cache_read_input_tokens,
                pricing.cache_read_cost_per_million,
            ),
        }
    }

    #[must_use]
    pub fn summary_lines(self, label: &str) -> Vec<String> {
        self.summary_lines_for_model(label, None)
    }

    #[must_use]
    pub fn summary_lines_for_model(self, label: &str, model: Option<&str>) -> Vec<String> {
        // chela#884 R1: the per-call pricing path; no model or an unpriced one is n/a, never
        // an estimate at a default tier.
        let cost = model
            .and_then(|m| call_pricing(self, m, None))
            .map(|(pricing, _)| self.estimate_cost_usd_with_pricing(pricing));
        let usd = |pick: fn(UsageCostEstimate) -> f64| {
            cost.map_or_else(|| "n/a".to_string(), |c| format_usd(pick(c)))
        };
        let model_suffix =
            model.map_or_else(String::new, |model_name| format!(" model={model_name}"));
        let pricing_suffix = if cost.is_none() && model.is_some() {
            " pricing=unpriced"
        } else {
            ""
        };
        vec![
            format!(
                "{label}: total_tokens={} input={} output={} cache_write={} cache_read={} estimated_cost={}{}{}",
                self.total_tokens(),
                self.input_tokens,
                self.output_tokens,
                self.cache_creation_input_tokens,
                self.cache_read_input_tokens,
                usd(UsageCostEstimate::total_cost_usd),
                model_suffix,
                pricing_suffix,
            ),
            format!(
                "  cost breakdown: input={} output={} cache_write={} cache_read={}",
                usd(|c| c.input_cost_usd),
                usd(|c| c.output_cost_usd),
                usd(|c| c.cache_creation_cost_usd),
                usd(|c| c.cache_read_cost_usd),
            ),
        ]
    }
}

fn cost_for_tokens(tokens: u32, usd_per_million_tokens: f64) -> f64 {
    f64::from(tokens) / 1_000_000.0 * usd_per_million_tokens
}

#[must_use]
pub fn format_usd(amount: f64) -> String {
    format!("${amount:.2}")
}

/// Fallback context window when no model-specific size is known.
pub const DEFAULT_CONTEXT_WINDOW: u32 = 1_000_000;

/// chela#472: phrases that identify a context-overflow error regardless of
/// provider. Shared between `fallback::classify()` (error routing) and
/// `RuntimeError::is_context_overflow()` (compact+retry trigger) so both
/// layers agree on what constitutes an overflow.
pub const CONTEXT_OVERFLOW_PHRASES: &[&str] = &[
    "context_length_exceeded",
    "context length exceeded",
    "input exceeds the context window",
    "maximum context length",
    "failed to buffer the request body",
    "body: length limit exceeded",
];

/// Whether an error text says that the conversation is too large: one of the phrases, or a
/// provider's own 413 (not about an image or a rate limit) or 400 that opens with
/// "prompt/input is too long", also as the last error of an exhausted retry or compaction.
#[must_use]
pub fn is_context_overflow_text(text: &str) -> bool {
    let text = text.to_lowercase();
    if CONTEXT_OVERFLOW_PHRASES.iter().any(|p| text.contains(p)) {
        return true;
    }
    let own = text.trim_start_matches("retries exhausted: ");
    let own = own.trim_start_matches("context too large even after compaction: ");
    let Some((provider, answer)) = own.split_once(" returned ") else {
        return false;
    };
    let detail = answer.split_once(": ").map_or("", |(_, detail)| detail);
    let opens = |p: &str| detail.starts_with(p) || detail.contains(&format!("\"{p}"));
    !provider.contains(':')
        && (answer.starts_with("413")
            && !["image", "rate limit", "rate_limit"]
                .iter()
                .any(|p| answer.contains(p))
            || answer.starts_with("400")
                && (opens("prompt is too long") || opens("input is too long")))
}

#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};

static UNKNOWN_GROK_WINDOW_WARNED: AtomicBool = AtomicBool::new(false);
#[cfg(test)]
static UNKNOWN_GROK_WINDOW_WARNS: AtomicUsize = AtomicUsize::new(0);

fn unknown_grok_window_message(model: &str) -> String {
    format!(
        "unknown grok-sub model `{model}` has no context window; using the default {DEFAULT_CONTEXT_WINDOW}"
    )
}

/// One stderr line per process for a `grok-sub/` id with no known window.
fn warn_unknown_grok_window(model: &str) {
    if UNKNOWN_GROK_WINDOW_WARNED.swap(true, Ordering::Relaxed) {
        return;
    }
    #[cfg(test)]
    UNKNOWN_GROK_WINDOW_WARNS.fetch_add(1, Ordering::Relaxed);
    chela_transport::feprintln!("{}", unknown_grok_window_message(model));
}

/// Context window size for a known model, falling back to [`DEFAULT_CONTEXT_WINDOW`].
///
/// Under `test-hooks`, `CHELA_TEST_CONTEXT_WINDOW` overrides the model-based lookup
/// so CI can exercise the context-exhaustion path without burning real tokens.
pub fn context_window_for_model(model: &str) -> u32 {
    #[cfg(feature = "test-hooks")]
    if let Ok(val) = std::env::var("CHELA_TEST_CONTEXT_WINDOW") {
        match val.parse::<u32>() {
            Ok(n) => return n,
            Err(e) => panic!(
                "CHELA_TEST_CONTEXT_WINDOW={val:?} is not a valid u32: {e} — \
                 test-hook misconfiguration must fail loud"
            ),
        }
    }
    let grok_route = model.starts_with("grok-sub/");
    let name = model
        .strip_prefix("agent/")
        .or_else(|| model.strip_prefix("chela/"))
        .or_else(|| model.strip_prefix("chatgpt-codex/"))
        .or_else(|| model.strip_prefix("grok-sub/"))
        .unwrap_or(model);
    if name.contains("[1m]") && !name.starts_with("glm") {
        return 1_000_000;
    }
    match name {
        n if n.starts_with("claude-opus-5") => 1_000_000,
        n if n.starts_with("claude-sonnet-5") => 1_000_000,
        n if n.starts_with("claude-fable-5") => 1_000_000,
        n if n.starts_with("claude-haiku-4") => 200_000,
        n if n.starts_with("gpt-5") => 1_000_000,
        // chela#505: gpt-6-astra reports context_window 272_000 in the Codex
        // models cache (max_context_window 872_000 is experimental-gated and
        // unsupported, so it must NOT be advertised here). Must match BEFORE
        // any gpt-6 -> gpt-5 family fallback ever appears; kept explicit.
        n if n.starts_with("gpt-6") => 272_000,
        n if n.starts_with("gpt-4o") => 128_000,
        // chela#571: bare glm-5.3 tested to 419K tokens (2026-09-25).
        // [1m] suffix is NOT valid on Zhipu API — stripped before sending.
        n if n.starts_with("glm") => 420_000,
        // Grok family, window not yet measured, chela#1251
        n if n.starts_with("grok") => DEFAULT_CONTEXT_WINDOW,
        _ => {
            if grok_route {
                warn_unknown_grok_window(model);
            }
            DEFAULT_CONTEXT_WINDOW
        }
    }
}

/// Where a price or window came from (agent-devops#1382).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PricingSource {
    Registry,
    Builtin,
}

impl PricingSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Registry => "registry",
            Self::Builtin => "builtin",
        }
    }
}

/// One registry `models:` entry; each field falls back to the builtin table on its own.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ModelEntry {
    pub pricing: Option<ModelPricing>,
    pub context_window: Option<u32>,
}

/// Registry-declared pricing and windows, keyed by lowercase model id (not alias).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ModelTable(std::collections::BTreeMap<String, ModelEntry>);

impl ModelTable {
    pub fn insert(&mut self, id: &str, entry: ModelEntry) {
        self.0.insert(id.to_ascii_lowercase(), entry);
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// First entry holding `field` among the exact id and, for a `[1m]` id, the bare id.
    /// Exactly one provider prefix is stripped and nothing else: no substring or prefix match.
    fn lookup<T>(&self, model: &str, field: impl Fn(&ModelEntry) -> Option<T>) -> Option<T> {
        let lower = model.to_ascii_lowercase();
        let id = ["agent/", "zai/", "chela/", "chatgpt-codex/", "grok-sub/"]
            .iter()
            .find_map(|p| lower.strip_prefix(p))
            .unwrap_or(&lower);
        let bare = id.strip_suffix("[1m]");
        let found = [Some(id), bare]
            .into_iter()
            .flatten()
            .find_map(|key| self.0.get(key).and_then(&field));
        found
    }
}

/// The registry's price for exactly `model`, else the builtin's, else `None` (never 0).
/// Subscription routes stay unpriced, as in [`pricing_for_model`].
#[must_use]
pub fn pricing_for(
    model: &str,
    table: Option<&ModelTable>,
) -> Option<(ModelPricing, PricingSource)> {
    if model.to_ascii_lowercase().contains("chatgpt-codex/")
        || model.to_ascii_lowercase().contains("grok-sub/")
    {
        return None;
    }
    table
        .and_then(|t| t.lookup(model, |e| e.pricing))
        .map(|p| (p, PricingSource::Registry))
        .or_else(|| pricing_for_model(model).map(|p| (p, PricingSource::Builtin)))
}

/// The registry's window for exactly `model`, else the builtin's.
#[must_use]
pub fn context_window_for(model: &str, table: Option<&ModelTable>) -> (u32, PricingSource) {
    // Under test-hooks the env override wins over the registry, as it does over the builtin.
    #[cfg(feature = "test-hooks")]
    if std::env::var_os("CHELA_TEST_CONTEXT_WINDOW").is_some() {
        return (context_window_for_model(model), PricingSource::Builtin);
    }
    table
        .and_then(|t| t.lookup(model, |e| e.context_window))
        .map(|w| (w, PricingSource::Registry))
        .unwrap_or_else(|| (context_window_for_model(model), PricingSource::Builtin))
}

/// Reports how full the model's context window currently is, and whether that
/// occupancy warrants compaction.
///
/// `context_usage_pct` is a **percent in `0.0..=100.0+`**, not a `0.0..=1.0`
/// fraction — `should_compact()` fires on `> 80.0`, not `> 0.8`.
///
/// Contract for implementors: `input_tokens_used`/`context_usage_pct` MUST
/// reflect current context occupancy — the LATEST turn's input-side tokens
/// (including cache creation/read), NOT a cumulative sum across turns. The
/// Anthropic API re-sends the entire conversation every turn, so cumulative
/// would exceed the window (and 100%) after a handful of turns in any long
/// conversation regardless of real occupancy, making the signal meaningless.
pub trait TokenBudget {
    /// Input-side tokens occupying the context right now (current turn's
    /// input + cache_creation + cache_read) — not a running total.
    fn input_tokens_used(&self) -> u32;
    fn output_tokens_used(&self) -> u32;
    fn context_window_size(&self) -> u32;
    /// `input_tokens_used() / context_window_size() * 100`, as a percent
    /// (`0.0..=100.0+`), not a `0.0..=1.0` fraction.
    fn context_usage_pct(&self) -> f32;
    fn should_compact(&self) -> bool;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageTracker {
    latest_turn: TokenUsage,
    cumulative: TokenUsage,
    turns: u32,
    context_window: u32,
}

// Manual, not `#[derive(Default)]`: the derive would give `context_window: 0`,
// which silently makes `context_usage_pct()` return 0.0 forever instead of a
// real percentage.
impl Default for UsageTracker {
    fn default() -> Self {
        Self {
            latest_turn: TokenUsage::default(),
            cumulative: TokenUsage::default(),
            turns: 0,
            context_window: DEFAULT_CONTEXT_WINDOW,
        }
    }
}

impl UsageTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn from_session(session: &Session) -> Self {
        let mut tracker = Self::new();
        for message in &session.messages {
            if let Some(usage) = message.usage {
                tracker.record(usage);
            }
        }
        tracker
    }

    /// Record a CONVERSATION turn: its tokens land in the cumulative total and its
    /// input side becomes the context-occupancy measure.
    pub fn record(&mut self, usage: TokenUsage) {
        self.latest_turn = usage;
        self.turns = self.turns.saturating_add(1);
        self.add_to_cumulative(usage);
    }

    /// Record a SIDE CALL — a provider round-trip that is not a conversation turn,
    /// today only compaction's summarisation request.
    ///
    /// Its tokens are folded into the cumulative total, because it costs real money
    /// and the reported cost has to stay honest. It deliberately does NOT touch
    /// `latest_turn` or the turn count.
    ///
    /// Routing it through [`Self::record`] instead is the chela#108 trap: `latest_turn`
    /// is what [`TokenBudget::input_tokens_used`] reads, so the summariser's own small
    /// numbers would BECOME the measured occupancy. Occupancy would read near-zero
    /// immediately after every compaction, [`TokenBudget::should_compact`] would go
    /// quiet, and the loop would believe it had unlimited room — right up to the
    /// provider's context-length error.
    pub fn record_side_call(&mut self, usage: TokenUsage) {
        self.add_to_cumulative(usage);
    }

    fn add_to_cumulative(&mut self, usage: TokenUsage) {
        self.cumulative.input_tokens = self
            .cumulative
            .input_tokens
            .saturating_add(usage.input_tokens);
        self.cumulative.output_tokens = self
            .cumulative
            .output_tokens
            .saturating_add(usage.output_tokens);
        self.cumulative.cache_creation_input_tokens = self
            .cumulative
            .cache_creation_input_tokens
            .saturating_add(usage.cache_creation_input_tokens);
        self.cumulative.cache_read_input_tokens = self
            .cumulative
            .cache_read_input_tokens
            .saturating_add(usage.cache_read_input_tokens);
    }

    #[must_use]
    pub fn current_turn_usage(&self) -> TokenUsage {
        self.latest_turn
    }

    #[must_use]
    pub fn cumulative_usage(&self) -> TokenUsage {
        self.cumulative
    }

    #[must_use]
    pub fn turns(&self) -> u32 {
        self.turns
    }

    /// Builder form of [`Self::set_context_window`].
    #[must_use]
    pub fn with_context_window(mut self, window: u32) -> Self {
        self.context_window = window;
        self
    }

    pub fn set_context_window(&mut self, window: u32) {
        self.context_window = window;
    }

    /// chela#489: rough check whether the remaining context window budget
    /// can likely accommodate another turn. Returns false when the context
    /// is >= 90% occupied, meaning a retry would almost certainly hit the
    /// provider's limit again.
    #[must_use]
    pub fn estimate_retry_budget_ok(&self) -> bool {
        if self.context_window == 0 {
            return true;
        }
        let input_used = self
            .latest_turn
            .input_tokens
            .saturating_add(self.latest_turn.cache_creation_input_tokens)
            .saturating_add(self.latest_turn.cache_read_input_tokens);
        let pct = f64::from(input_used) / f64::from(self.context_window) * 100.0;
        pct < 90.0
    }
}

impl TokenBudget for UsageTracker {
    // Context occupancy = every input-side token of the most recent turn.
    // Cache reads/creations occupy the window exactly like fresh input does.
    //
    // Deliberately the LATEST turn, not `cumulative`: the Anthropic API
    // re-sends the entire conversation every turn, so the latest turn's input
    // side *is* how full the context currently is. Summing every turn instead
    // would make `context_usage_pct()` exceed 100% after a handful of turns in
    // any long conversation, regardless of real occupancy.
    fn input_tokens_used(&self) -> u32 {
        self.latest_turn
            .input_tokens
            .saturating_add(self.latest_turn.cache_creation_input_tokens)
            .saturating_add(self.latest_turn.cache_read_input_tokens)
    }

    fn output_tokens_used(&self) -> u32 {
        self.latest_turn.output_tokens
    }

    fn context_window_size(&self) -> u32 {
        self.context_window
    }

    /// Percent, `0.0..=100.0+`. Returns `0.0` when the window is `0` (no divide by zero).
    fn context_usage_pct(&self) -> f32 {
        if self.context_window == 0 {
            return 0.0;
        }
        (f64::from(self.input_tokens_used()) / f64::from(self.context_window) * 100.0) as f32
    }

    /// True when occupancy is STRICTLY above 80%.
    fn should_compact(&self) -> bool {
        self.context_usage_pct() > 80.0
    }
}

#[cfg(test)]
mod tests {
    use super::{
        call_cost_usd, context_window_for, context_window_for_model, pricing_for,
        pricing_for_model, ModelEntry, ModelPricing, ModelTable, PricingSource, Spend,
    };

    fn prompt(input: u32, cache_read: u32) -> TokenUsage {
        TokenUsage {
            input_tokens: input,
            output_tokens: 1_000_000,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: cache_read,
        }
    }

    /// chela#788 item 1: Haiku 5 bills a prompt over 100K tokens (input + cache) at
    /// $0.50 / $2.50; at or under 100K the base $0.10 / $0.50 rate holds.
    #[test]
    fn call_cost_prices_haiku_5_long_prompts_at_the_upper_tier() {
        let cost = |u| call_cost_usd(u, "claude-haiku-5-5", None).map(|(c, _)| c);
        let short = cost(prompt(100_000, 0)).expect("priced");
        assert!((short - (0.01 + 0.5)).abs() < 1e-9, "{short}");
        let long = cost(prompt(100_001, 0)).expect("priced");
        assert!(
            (long - (100_001.0 * 0.5 / 1e6 + 2.5)).abs() < 1e-9,
            "{long}"
        );
        // Cache reads count toward the prompt size and bill at the long-prompt cache rate.
        let cached = cost(prompt(1, 100_000)).expect("priced");
        assert!(
            (cached - (0.5 / 1e6 + 0.1 * 0.05 + 2.5)).abs() < 1e-9,
            "{cached}"
        );
        // Other models are unaffected by prompt size.
        let sonnet = call_cost_usd(prompt(200_000, 0), "claude-sonnet-5", None).unwrap();
        assert!((sonnet.0 - (0.4 + 10.0)).abs() < 1e-9, "{sonnet:?}");
        assert_eq!(call_cost_usd(prompt(1, 0), "no-such-model", None), None);
    }

    fn terra_usage(input: u32, cache_write: u32, cache_read: u32, output: u32) -> TokenUsage {
        TokenUsage {
            input_tokens: input,
            output_tokens: output,
            cache_creation_input_tokens: cache_write,
            cache_read_input_tokens: cache_read,
        }
    }

    /// chela#1265 K4: gpt-6.1-terra bills a prompt over 272K tokens at 2x input and cache rates
    /// and 1.5x output for the whole request; at 272_000 the base 1.0 / 5.0 holds.
    #[test]
    fn terra_prices_prompts_over_272k_at_the_upper_tier() {
        let cost = |u| call_cost_usd(u, "gpt-6.1-terra", None).map(|(c, _)| c);
        let at = cost(terra_usage(272_000, 0, 0, 1_000)).expect("priced");
        assert!((at - (0.272 + 0.005)).abs() < 1e-9, "{at}");
        let over = cost(terra_usage(272_001, 0, 0, 1_000)).expect("priced");
        assert!((over - (0.544_002 + 0.0075)).abs() < 1e-9, "{over}");
    }

    /// Refs #24: gpt-6.2-sol has its own base rates and the same long-prompt rule as terra;
    /// other ids with the name inside, and the subscription route, stay unpriced.
    #[test]
    fn sol_prices_both_tiers_for_the_exact_id_only() {
        let cost = |u, m| call_cost_usd(u, m, None).map(|(c, _)| c);
        let base = cost(terra_usage(100_000, 10_000, 50_000, 1_000), "gpt-6.2-sol").unwrap();
        assert!((base - (0.2 + 0.025 + 0.005 + 0.01)).abs() < 1e-9, "{base}");
        let at = cost(terra_usage(272_000, 0, 0, 1_000), "gpt-6.2-sol").unwrap();
        assert!((at - (0.544 + 0.01)).abs() < 1e-9, "{at}");
        let over = cost(terra_usage(1, 0, 272_000, 1_000), "GPT-6.2-Sol[1m]").unwrap();
        assert!((over - (0.000_004 + 0.0544 + 0.015)).abs() < 1e-9, "{over}");
        for id in ["gpt-6.2-sol-pro", "gpt-6-sol", "chatgpt-codex/gpt-6.2-sol"] {
            assert_eq!(cost(terra_usage(1, 0, 0, 1), id), None, "{id}");
        }
    }

    /// B3: cache read and write tokens count toward the prompt, and bill at the doubled cache rates.
    #[test]
    fn terra_cache_tokens_count_toward_the_long_prompt_tier() {
        let cost = |u| call_cost_usd(u, "gpt-6.1-terra", None).map(|(c, _)| c);
        let read = cost(terra_usage(1, 0, 272_000, 0)).expect("priced");
        assert!((read - (0.000_002 + 0.0272)).abs() < 1e-9, "{read}");
        let write = cost(terra_usage(1, 272_000, 0, 0)).expect("priced");
        assert!((write - (0.000_002 + 0.68)).abs() < 1e-9, "{write}");
        // A prompt of exactly 272_000 across the three kinds stays at the base rates.
        let edge = cost(terra_usage(1, 0, 271_999, 0)).expect("priced");
        assert!(
            (edge - (0.000_001 + 271_999.0 * 0.05 / 1e6)).abs() < 1e-9,
            "{edge}"
        );
    }

    /// B4/B5: exact ids only; a registry price is honoured flat; failover to the same id is symmetric.
    #[test]
    fn terra_tier_applies_to_the_exact_builtin_id_only() {
        let long = terra_usage(300_000, 0, 0, 0);
        assert_eq!(call_cost_usd(long, "gpt-6.1-terra-pro", None), None);
        assert_eq!(
            call_cost_usd(long, "chatgpt-codex/gpt-6.1-terra", None),
            None
        );
        let (base, source) = call_cost_usd(long, "gpt-6.1-terra", None).expect("priced");
        assert_eq!(source, PricingSource::Builtin);
        assert!((base - 0.6).abs() < 1e-9, "{base}");
        let (alias, _) = call_cost_usd(long, "agent/GPT-6.1-Terra[1m]", None).expect("priced");
        assert!((alias - base).abs() < 1e-12, "{alias}");
        // Failover to the same id never prices the served model above the requested one.
        assert!(alias <= base, "served {alias} vs requested {base}");
        // A declared price is flat, as for Haiku 5.
        let t = table(&[("gpt-6.1-terra", Some(3.0), None)]);
        let (declared, source) = call_cost_usd(long, "gpt-6.1-terra", Some(&t)).expect("priced");
        assert_eq!(source, PricingSource::Registry);
        assert!((declared - 0.9).abs() < 1e-9, "{declared}");
    }

    /// chela#788 item 2: the Opus tier follows the parsed version, not a fixed list.
    #[test]
    fn opus_tier_is_parsed_from_the_version() {
        let input = |m: &str| pricing_for_model(m).map(|p| p.input_cost_per_million);
        for m in [
            "claude-opus-4-5",
            "claude-opus-4-9",
            "claude-opus-4-10",
            "claude-opus-5",
            "claude-opus-5-1",
            "claude-opus-6",
            "claude-opus-4-9-20270101",
            "agent/claude-opus-4-6[1m]",
            // chela#788 R1: a suffix glued to the minor still reads the minor.
            "claude-opus-4.5:beta",
            "claude-opus-4-5:thinking",
            "claude-opus-4-5@20251101",
            "claude-opus-4-10@20271101",
        ] {
            assert_eq!(input(m), Some(5.0), "{m}");
        }
        for m in ["claude-opus-5-5", "claude-opus-5-5-20270101"] {
            assert_eq!(input(m), Some(4.0), "{m}");
        }
        for m in [
            "claude-opus-4",
            "claude-opus-4-1",
            "claude-opus-4-20250514",
            "claude-3-opus-20240229",
            "claude-opus-4@20250514",
            "opus",
        ] {
            assert_eq!(input(m), Some(15.0), "{m}");
        }
    }

    /// chela#788 item 3: a dotted Claude id prices like its dashed form.
    #[test]
    fn dotted_claude_ids_price_like_dashed_ones() {
        for (dotted, dashed) in [
            ("claude-opus-5.5", "claude-opus-5-5"),
            ("opus-4.10", "opus-4-10"),
            ("claude-sonnet-5.5", "claude-sonnet-5-5"),
            ("claude-haiku-5.5", "claude-haiku-5-5"),
        ] {
            assert_eq!(
                pricing_for_model(dotted),
                pricing_for_model(dashed),
                "{dotted}"
            );
        }
        assert_eq!(
            pricing_for_model("claude-opus-5.5").map(|p| p.input_cost_per_million),
            Some(4.0)
        );
    }

    /// chela#1288 F1: a flat-subscription call is priced at 0, not unknown, and a call with
    /// no usage block is still usage-missing.
    #[test]
    fn spend_add_flat_is_free_but_still_counted() {
        let usage = TokenUsage {
            input_tokens: 1_000_000,
            ..TokenUsage::default()
        };
        let mut spend = Spend::default();
        spend.add_flat(Some(usage));
        assert_eq!(spend.known_usd(), Some(0.0));
        assert_eq!((spend.calls, spend.unpriced_calls), (1, 0));
        spend.add_flat(None);
        assert_eq!((spend.calls, spend.usage_missing_calls), (2, 1));
        assert_eq!(spend.known_usd(), Some(0.0));
    }

    /// chela#884: a spend is unknown (`None`), never $0, when calls were made and none was
    /// priced; partial figures keep their counters.
    #[test]
    fn spend_known_usd_is_none_only_when_calls_but_none_priced() {
        let call = TokenUsage {
            input_tokens: 1_000_000,
            ..TokenUsage::default()
        };
        assert_eq!(
            Spend::default().known_usd(),
            Some(0.0),
            "no call is a real $0"
        );
        let mut s = Spend::default();
        s.add(Some(call), Some("chatgpt-codex/gpt-6"), None);
        s.add(None, Some("claude-sonnet-5"), None);
        assert_eq!(s.known_usd(), None, "unpriced + missing only: unknown");
        assert_eq!(
            (s.calls, s.unpriced_calls, s.usage_missing_calls),
            (2, 1, 1)
        );
        let start = s;
        s.add(Some(call), Some("claude-sonnet-5-5"), None);
        assert!((s.known_usd().expect("partial") - 2.0).abs() < 1e-9);
        assert_eq!(s.priced_calls(), 1);
        let task = s.since(&start);
        assert_eq!(
            (task.calls, task.unpriced_calls, task.priced_calls()),
            (1, 0, 1)
        );
        assert!((task.usd - 2.0).abs() < 1e-9);
        // A model-less call is unpriced, as in the bin ledger: no model is invented.
        let mut none = Spend::default();
        none.add(Some(call), None, None);
        assert_eq!((none.known_usd(), none.unpriced_calls), (None, 1));
        assert_eq!(Spend::unknown(3).known_usd(), None);
        assert_eq!(Spend::unknown(0).known_usd(), Some(0.0));
    }

    fn rate(n: f64) -> ModelPricing {
        ModelPricing {
            input_cost_per_million: n,
            output_cost_per_million: n,
            cache_creation_cost_per_million: n,
            cache_read_cost_per_million: n,
        }
    }

    fn table(rows: &[(&str, Option<f64>, Option<u32>)]) -> ModelTable {
        let mut t = ModelTable::default();
        for (id, price, window) in rows {
            let entry = ModelEntry {
                pricing: price.map(rate),
                context_window: *window,
            };
            t.insert(id, entry);
        }
        t
    }

    fn price_of(model: &str, t: &ModelTable) -> Option<(f64, PricingSource)> {
        pricing_for(model, Some(t)).map(|(p, s)| (p.input_cost_per_million, s))
    }

    #[test]
    fn registry_lookup_is_exact_never_prefix_or_substring() {
        // B1, B2: a declared id never prices another id that merely starts with it.
        let t = table(&[
            ("glm-5.3", Some(9.0), Some(7)),
            ("opus-5", Some(9.0), Some(7)),
        ]);
        let flash = pricing_for_model("glm-5.3-flash");
        assert_eq!(
            pricing_for("glm-5.3-flash", Some(&t)),
            flash.map(|p| (p, PricingSource::Builtin))
        );
        assert_eq!(
            context_window_for("glm-5.3-flash", Some(&t)),
            (
                context_window_for_model("glm-5.3-flash"),
                PricingSource::Builtin
            )
        );
        assert_eq!(
            pricing_for("claude-opus-5-5", Some(&t)).map(|(_, s)| s),
            Some(PricingSource::Builtin)
        );
        assert_eq!(
            price_of("opus-5.5", &t).map(|(_, s)| s),
            Some(PricingSource::Builtin)
        );
    }

    #[test]
    fn registry_lookup_strips_only_1m_and_one_known_prefix() {
        let t = table(&[
            ("glm-5.3", Some(2.0), Some(500)),
            ("glm-5.3[1m]", None, Some(900)),
        ]);
        // B3: pricing from the bare id, window from the [1m] entry when it declares one.
        assert_eq!(
            price_of("glm-5.3[1m]", &t),
            Some((2.0, PricingSource::Registry))
        );
        assert_eq!(context_window_for("glm-5.3[1m]", Some(&t)).0, 900);
        let bare = table(&[("glm-5.3", Some(2.0), Some(500))]);
        assert_eq!(context_window_for("glm-5.3[1m]", Some(&bare)).0, 500);
        // B4: one provider prefix, then exact; an unknown prefix is not stripped.
        assert_eq!(
            price_of("zai/glm-5.3", &t),
            Some((2.0, PricingSource::Registry))
        );
        assert_eq!(
            price_of("agent/GLM-5.3", &t),
            Some((2.0, PricingSource::Registry))
        );
        assert_eq!(
            price_of("other/glm-5.3", &t).map(|(_, s)| s),
            Some(PricingSource::Builtin)
        );
        // B9: lookup is case-insensitive.
        assert_eq!(
            price_of("GLM-5.3", &t),
            Some((2.0, PricingSource::Registry))
        );
    }

    #[test]
    fn registry_subscription_route_stays_unpriced_but_is_sized() {
        // B5
        let t = table(&[("gpt-6-sol", Some(3.0), Some(123_000))]);
        assert_eq!(pricing_for("chatgpt-codex/gpt-6-sol", Some(&t)), None);
        assert_eq!(
            context_window_for("chatgpt-codex/gpt-6-sol", Some(&t)),
            (123_000, PricingSource::Registry)
        );
    }

    #[test]
    fn registry_fields_fall_back_independently_and_never_to_zero() {
        // B8
        let price_only = table(&[("glm-5.3", Some(2.0), None)]);
        assert_eq!(
            context_window_for("glm-5.3", Some(&price_only)),
            (context_window_for_model("glm-5.3"), PricingSource::Builtin)
        );
        let window_only = table(&[("glm-5.3", None, Some(5))]);
        assert_eq!(
            pricing_for("glm-5.3", Some(&window_only)),
            pricing_for_model("glm-5.3").map(|p| (p, PricingSource::Builtin))
        );
        assert_eq!(pricing_for("brand-new-model", Some(&window_only)), None);
    }

    #[test]
    fn registry_and_literal_names_share_one_entry() {
        // B6: the table is keyed by model id, so alias and literal resolve to the same row.
        let t = table(&[("glm-5.3-flash", Some(0.5), Some(1_000_000))]);
        assert_eq!(
            price_of("glm-5.3-flash", &t),
            price_of("zai/glm-5.3-flash", &t)
        );
        assert_eq!(
            price_of("glm-5.3-flash", &t),
            Some((0.5, PricingSource::Registry))
        );
    }

    #[test]
    fn no_registry_is_byte_identical_to_the_builtin_table() {
        // B7 / AC3: ids frozen from every arm of the builtin tables on origin/main.
        const IDS: &[&str] = &[
            "claude-haiku-5-5",
            "claude-haiku-4-5",
            "claude-opus-5-5",
            "claude-opus-5",
            "claude-opus-4-6",
            "claude-opus-4-1",
            "claude-sonnet-5-5",
            "claude-sonnet-5",
            "claude-sonnet-4-5",
            "claude-fable-5-1",
            "glm-5.3",
            "glm-5.3[1m]",
            "glm-5.2",
            "glm-5.1",
            "glm-5",
            "glm-4.6",
            "glm-5.3-flash",
            "glm-5.3-flashx",
            "glm-5.3-flash-preview",
            "gpt-5",
            "gpt-5.5",
            "gpt-4o",
            "gpt-6.1-terra",
            "gpt-6-sol",
            "agent/claude-opus-4-6",
            "zai/glm-5.3",
            "chatgpt-codex/gpt-6-sol",
            "unknown-model",
            "claude-sonnet-5[1m]",
            "",
        ];
        let empty = ModelTable::default();
        for id in IDS {
            for t in [None, Some(&empty)] {
                assert_eq!(
                    pricing_for(id, t),
                    pricing_for_model(id).map(|p| (p, PricingSource::Builtin)),
                    "{id}"
                );
                assert_eq!(
                    context_window_for(id, t),
                    (context_window_for_model(id), PricingSource::Builtin),
                    "{id}"
                );
            }
        }
        let terra = pricing_for_model("gpt-6.1-terra").expect("priced");
        assert_eq!(terra.input_cost_per_million.to_bits(), 1.0_f64.to_bits());
    }

    use super::{format_usd, TokenBudget, TokenUsage, UsageTracker};
    use super::{CONTEXT_OVERFLOW_PHRASES, DEFAULT_CONTEXT_WINDOW};
    use crate::session::{ContentBlock, ConversationMessage, MessageRole, Session};

    #[test]
    fn chatgpt_codex_models_no_pricing() {
        // Flat-rate subscription (chela#222) — None so UI shows "n/a",
        // not a misleading "$0.00".
        assert!(pricing_for_model("chatgpt-codex/gpt-5.5").is_none());
        assert!(pricing_for_model("chatgpt-codex/gpt-5.4").is_none());
    }

    #[test]
    fn grok_sub_models_are_unpriced() {
        // Subscription route, same as chatgpt-codex/: shown as n/a.
        assert!(pricing_for_model("grok-sub/grok-4.7").is_none());
        assert!(pricing_for("grok-sub/grok-4.7", None).is_none());
    }

    /// B13: an unknown `grok-sub/` id uses the default window and warns once.
    /// A known family under that prefix (`gpt-5`, `grok-*`), and a non-grok unknown id, do not warn.
    #[test]
    fn unknown_grok_sub_model_uses_the_default_window_and_warns_once() {
        use std::sync::atomic::Ordering;
        super::UNKNOWN_GROK_WINDOW_WARNED.store(false, Ordering::Relaxed);
        super::UNKNOWN_GROK_WINDOW_WARNS.store(0, Ordering::Relaxed);
        assert_eq!(context_window_for_model("grok-sub/gpt-5.5"), 1_000_000);
        assert_eq!(
            context_window_for_model("grok-sub/grok-4.7"),
            DEFAULT_CONTEXT_WINDOW
        );
        assert_eq!(
            context_window_for_model("unknown-model"),
            DEFAULT_CONTEXT_WINDOW
        );
        assert_eq!(super::UNKNOWN_GROK_WINDOW_WARNS.load(Ordering::Relaxed), 0);
        assert_eq!(
            context_window_for_model("grok-sub/brand-new-id"),
            DEFAULT_CONTEXT_WINDOW
        );
        assert_eq!(super::UNKNOWN_GROK_WINDOW_WARNS.load(Ordering::Relaxed), 1);
        let message = super::unknown_grok_window_message("grok-sub/brand-new-id");
        assert!(message.contains("grok-sub/brand-new-id"), "{message}");
        assert!(
            message.contains(&DEFAULT_CONTEXT_WINDOW.to_string()),
            "{message}"
        );
        assert_eq!(
            context_window_for_model("grok-sub/another-new-id"),
            DEFAULT_CONTEXT_WINDOW
        );
        assert_eq!(super::UNKNOWN_GROK_WINDOW_WARNS.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn chatgpt_codex_context_window_strips_prefix() {
        // The prefix strips to the underlying GPT family window.
        assert_eq!(
            context_window_for_model("chatgpt-codex/gpt-5.5"),
            context_window_for_model("gpt-5.5")
        );
        assert_eq!(context_window_for_model("chatgpt-codex/gpt-5.5"), 1_000_000);
        assert_eq!(
            context_window_for_model("chatgpt-codex/gpt-4o-mini"),
            128_000
        );
    }

    #[test]
    fn gpt6_astra_context_window_is_272k_not_experimental_max() {
        // chela#505: models cache (client 0.154.0, 2026-09-19) reports
        // context_window 272_000; max_context_window 872_000 exists but
        // supports_experimental_context is false — advertising 872k would
        // delay compaction until the API starts rejecting requests.
        assert_eq!(context_window_for_model("gpt-6-astra"), 272_000);
        assert_eq!(
            context_window_for_model("chatgpt-codex/gpt-6-astra"),
            272_000
        );
    }

    #[test]
    fn gpt5_6_variants_keep_1m_window() {
        // gpt-5.6-sol / gpt-5.6-terra start with "gpt-5" — the existing arm
        // covers them. Pinned so a future gpt-5-specific narrowing cannot
        // silently strand the 5.6 family on the default.
        assert_eq!(context_window_for_model("gpt-5.6-sol"), 1_000_000);
        assert_eq!(context_window_for_model("gpt-5.6-terra"), 1_000_000);
        assert_eq!(
            context_window_for_model("chatgpt-codex/gpt-5.6-sol"),
            1_000_000
        );
        assert_eq!(
            context_window_for_model("chatgpt-codex/gpt-5.6-terra"),
            1_000_000
        );
    }

    #[test]
    fn tracks_true_cumulative_usage() {
        let mut tracker = UsageTracker::new();
        tracker.record(TokenUsage {
            input_tokens: 10,
            output_tokens: 4,
            cache_creation_input_tokens: 2,
            cache_read_input_tokens: 1,
        });
        tracker.record(TokenUsage {
            input_tokens: 20,
            output_tokens: 6,
            cache_creation_input_tokens: 3,
            cache_read_input_tokens: 2,
        });

        assert_eq!(tracker.turns(), 2);
        assert_eq!(tracker.current_turn_usage().input_tokens, 20);
        assert_eq!(tracker.current_turn_usage().output_tokens, 6);
        assert_eq!(tracker.cumulative_usage().output_tokens, 10);
        assert_eq!(tracker.cumulative_usage().input_tokens, 30);
        assert_eq!(tracker.cumulative_usage().total_tokens(), 48);
    }

    #[test]
    fn computes_cost_summary_lines() {
        let usage = TokenUsage {
            input_tokens: 1_000_000,
            output_tokens: 500_000,
            cache_creation_input_tokens: 100_000,
            cache_read_input_tokens: 200_000,
        };

        let cost = usage.estimate_cost_usd();
        assert_eq!(format_usd(cost.input_cost_usd), "$15.00");
        assert_eq!(format_usd(cost.output_cost_usd), "$37.50");
        let lines = usage.summary_lines_for_model("usage", Some("claude-sonnet-4-20250514"));
        // Sonnet rates: 3.00 + 7.50 + 0.375 + 0.06 = 10.935
        assert!(lines[0].contains("estimated_cost=$10.9"));
        assert!(lines[0].contains("model=claude-sonnet-4-20250514"));
        assert!(lines[1].contains("cache_read=$0.06"));
    }

    #[test]
    fn claude_prices_follow_the_model_generation() {
        // (model, input, output, cache write, cache read) per MTok, Anthropic list prices.
        let table = [
            ("claude-sonnet-5-5", 2.0, 10.0, 2.5, 0.10),
            ("claude-sonnet-5", 2.0, 10.0, 2.5, 0.20),
            ("claude-sonnet-4-5-20250929", 3.0, 15.0, 3.75, 0.30),
            ("claude-sonnet-4-20250514", 3.0, 15.0, 3.75, 0.30),
            ("claude-3-5-sonnet-20241022", 3.0, 15.0, 3.75, 0.30),
            ("claude-opus-5-5", 4.0, 20.0, 5.0, 0.20),
            ("claude-opus-5", 5.0, 25.0, 6.25, 0.50),
            ("claude-opus-4-6", 5.0, 25.0, 6.25, 0.50),
            ("claude-opus-4-5-20251101", 5.0, 25.0, 6.25, 0.50),
            ("claude-opus-4-1-20250805", 15.0, 75.0, 18.75, 1.5),
            ("claude-3-opus-20240229", 15.0, 75.0, 18.75, 1.5),
            ("claude-haiku-5-5", 0.10, 0.50, 0.125, 0.01),
            ("claude-haiku-4-5-20251001", 1.0, 5.0, 1.25, 0.1),
        ];
        for (model, input, output, write, read) in table {
            let p = pricing_for_model(model).unwrap_or_else(|| panic!("{model} unpriced"));
            assert_eq!(
                (
                    p.input_cost_per_million,
                    p.output_cost_per_million,
                    p.cache_creation_cost_per_million,
                    p.cache_read_cost_per_million
                ),
                (input, output, write, read),
                "{model}"
            );
        }
        assert_eq!(
            pricing_for_model("claude-sonnet-5-5"),
            Some(ModelPricing::sonnet_5_5())
        );
        assert_eq!(
            pricing_for_model("agent/claude-sonnet-5-5[1m]"),
            Some(ModelPricing::sonnet_5_5())
        );
        assert_eq!(
            pricing_for_model("claude-sonnet-5"),
            Some(ModelPricing::sonnet_5())
        );
        assert_eq!(
            pricing_for_model("claude-sonnet-4-6"),
            Some(ModelPricing::sonnet())
        );
        // Unknown-model fallback keeps the highest (old Opus) rates, so cost is never understated.
        assert_eq!(
            Some(ModelPricing::fallback_tier()),
            pricing_for_model("claude-opus-4-1")
        );
        assert_eq!(pricing_for_model("totally-unknown-model"), None);
    }

    #[test]
    fn supports_model_specific_pricing() {
        let usage = TokenUsage {
            input_tokens: 1_000_000,
            output_tokens: 500_000,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        };

        let haiku = pricing_for_model("claude-haiku-4-5-20251001").expect("haiku pricing");
        let opus = pricing_for_model("claude-opus-4-1").expect("opus pricing");
        let haiku_cost = usage.estimate_cost_usd_with_pricing(haiku);
        let opus_cost = usage.estimate_cost_usd_with_pricing(opus);
        assert_eq!(format_usd(haiku_cost.total_cost_usd()), "$3.50");
        assert_eq!(format_usd(opus_cost.total_cost_usd()), "$52.50");
    }

    #[test]
    fn glm_context_window_stays_below_provider_wall() {
        assert_eq!(context_window_for_model("glm-5.3[1m]"), 420_000);
        assert_eq!(context_window_for_model("glm-5.3"), 420_000);
        assert_eq!(context_window_for_model("agent/glm-5.3[1m]"), 420_000);
        assert_eq!(context_window_for_model("claude-opus-5[1m]"), 1_000_000);
    }

    #[test]
    fn glm_5x_pricing_confirmed() {
        // z.ai pricing confirmed 2026-09-26: https://docs.z.ai/guides/overview/pricing
        // GLM-5.3/5.2/5.1: $1.40/$4.40 input/output, $0.26 cached input
        let p53 = pricing_for_model("glm-5.3").expect("glm-5.3 pricing");
        let p52 = pricing_for_model("glm-5.2").expect("glm-5.2 pricing");
        let p51 = pricing_for_model("glm-5.1").expect("glm-5.1 pricing");
        assert_eq!(p53.input_cost_per_million, 1.40);
        assert_eq!(p53.output_cost_per_million, 4.40);
        assert_eq!(p53.cache_creation_cost_per_million, 0.26);
        assert_eq!(p53.cache_read_cost_per_million, 0.26);
        // All three share the same tier
        assert_eq!(p53.input_cost_per_million, p52.input_cost_per_million);
        assert_eq!(p53.input_cost_per_million, p51.input_cost_per_million);
        // Substring trap: "glm-5.3".contains("glm-5") is true —
        // without a specific branch first, 5.3 lands in the old glm-5/4 tier.
        let p_old = pricing_for_model("glm-4.6").expect("glm-4.6 pricing");
        assert_eq!(p_old.input_cost_per_million, 1.00);
        assert_eq!(p_old.output_cost_per_million, 3.20);
    }

    #[test]
    fn glm_flash_and_gpt_6_1_terra_exact_pricing() {
        // agent-devops#1382, vendor pages read 2026-11-15 (see pricing_for_model).
        let price = |m: &str| {
            let p = pricing_for_model(m).unwrap_or_else(|| panic!("{m} must be priced"));
            (
                p.input_cost_per_million,
                p.output_cost_per_million,
                p.cache_creation_cost_per_million,
                p.cache_read_cost_per_million,
            )
        };
        assert_eq!(price("glm-5.3-flash"), (0.15, 0.50, 0.03, 0.03));
        assert_eq!(price("glm-5.3-flashx"), (0.37, 1.25, 0.075, 0.075));
        assert_eq!(price("gpt-6.1-terra"), (1.0, 5.0, 1.25, 0.05));
        // Prefix and [1m] suffix forms resolve to the same id.
        assert_eq!(price("agent/glm-5.3-flash[1m]"), price("glm-5.3-flash"));
        assert_eq!(price("GLM-5.3-FlashX"), price("glm-5.3-flashx"));
        // Substring trap closed: bare glm-5.3 keeps its own tier, flash no longer inherits it.
        assert_eq!(price("glm-5.3"), (1.40, 4.40, 0.26, 0.26));
        // Exact ids only: an unlisted variant is never billed at terra's rate; the
        // subscription route stays unpriced.
        assert!(pricing_for_model("gpt-6.1-terra-pro").is_none());
        assert!(pricing_for_model("chatgpt-codex/gpt-6.1-terra").is_none());
        assert!(pricing_for_model("openai/chatgpt-codex/gpt-6.1-terra").is_none());
        assert_eq!(price("ZAI/GLM-5.3-FlashX[1M]"), price("glm-5.3-flashx"));
        for m in ["glm-5.3[1m]", "zai/glm-5.3", "glm-5.2", "glm-5.1"] {
            assert_eq!(price(m), (1.40, 4.40, 0.26, 0.26), "{m}");
        }
        // Unlisted glm-5.x variants and empty ids are unpriced, not billed a sibling's rate.
        for m in [
            "glm-5.3-flash-preview",
            "glm-5.3-air",
            "glm-5.2-flash",
            "glm-5.3-flash/",
        ] {
            assert!(pricing_for_model(m).is_none(), "{m}");
        }
    }

    #[test]
    fn marks_unknown_model_pricing_as_fallback() {
        let usage = TokenUsage {
            input_tokens: 100,
            output_tokens: 100,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        };
        let lines = usage.summary_lines_for_model("usage", Some("custom-model"));
        assert!(lines[0].contains("estimated_cost=n/a"), "{lines:?}");
        assert!(lines[0].contains("pricing=unpriced"));
        assert!(lines[1].contains("cache_read=n/a"));
        // chela#884 R1 (S5): Haiku 5's long-prompt tier applies here as on every surface.
        let long = TokenUsage {
            input_tokens: 100_001,
            ..TokenUsage::default()
        };
        let lines = long.summary_lines_for_model("usage", Some("claude-haiku-5"));
        let (want, _) = call_cost_usd(long, "claude-haiku-5", None).expect("priced");
        assert!(
            lines[0].contains(&format!("estimated_cost={}", format_usd(want))),
            "{lines:?}"
        );
    }

    #[test]
    fn reconstructs_usage_from_session_messages() {
        let session = Session::with_messages(
            1,
            vec![ConversationMessage {
                bridge_tools: Vec::new(),
                id: 1,
                origin: crate::session::MessageOrigin::Prompt,
                mail_ids: Vec::new(),
                role: MessageRole::Assistant,
                blocks: vec![ContentBlock::Text {
                    text: "done".to_string(),
                }],
                usage: Some(TokenUsage {
                    input_tokens: 5,
                    output_tokens: 2,
                    cache_creation_input_tokens: 1,
                    cache_read_input_tokens: 0,
                }),
            }],
        );

        let tracker = UsageTracker::from_session(&session);
        assert_eq!(tracker.turns(), 1);
        assert_eq!(tracker.cumulative_usage().total_tokens(), 8);
    }

    #[test]
    fn default_window_is_the_documented_constant() {
        // Guards the manual-`Default` trap: the derive would silently give 0.
        let tracker = UsageTracker::new();
        assert_eq!(tracker.context_window_size(), DEFAULT_CONTEXT_WINDOW);
    }

    #[test]
    fn context_usage_pct_tracks_latest_turn_not_cumulative() {
        let mut tracker = UsageTracker::new().with_context_window(1_000);
        tracker.record(TokenUsage {
            input_tokens: 100,
            output_tokens: 10,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        });
        tracker.record(TokenUsage {
            input_tokens: 100,
            output_tokens: 10,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        });
        tracker.record(TokenUsage {
            input_tokens: 300,
            output_tokens: 10,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        });

        // Cumulative input would be 500/1000 = 50%. Latest-turn-only is 300/1000 = 30%.
        assert_eq!(tracker.cumulative_usage().input_tokens, 500);
        assert_eq!(tracker.context_usage_pct(), 30.0);
    }

    #[test]
    fn should_compact_is_false_at_79_pct_and_true_at_81_pct() {
        let mut low = UsageTracker::new().with_context_window(100);
        low.record(TokenUsage {
            input_tokens: 79,
            output_tokens: 0,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        });
        assert!(!low.should_compact());

        let mut high = UsageTracker::new().with_context_window(100);
        high.record(TokenUsage {
            input_tokens: 81,
            output_tokens: 0,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        });
        assert!(high.should_compact());
    }

    #[test]
    fn should_compact_is_false_exactly_at_80_pct_boundary() {
        let mut tracker = UsageTracker::new().with_context_window(100);
        tracker.record(TokenUsage {
            input_tokens: 80,
            output_tokens: 0,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        });
        assert_eq!(tracker.context_usage_pct(), 80.0);
        assert!(!tracker.should_compact());
    }

    #[test]
    fn zero_context_window_yields_zero_pct_no_panic() {
        let mut tracker = UsageTracker::new().with_context_window(0);
        tracker.record(TokenUsage {
            input_tokens: 500,
            output_tokens: 10,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        });
        let pct = tracker.context_usage_pct();
        assert_eq!(pct, 0.0);
        assert!(!pct.is_nan());
        assert!(pct.is_finite());
        assert!(!tracker.should_compact());
    }

    #[test]
    fn input_tokens_used_includes_cache_creation_and_cache_read() {
        let mut tracker = UsageTracker::new();
        tracker.record(TokenUsage {
            input_tokens: 100,
            output_tokens: 5,
            cache_creation_input_tokens: 20,
            cache_read_input_tokens: 30,
        });
        assert_eq!(tracker.input_tokens_used(), 150);
        assert_eq!(tracker.output_tokens_used(), 5);
    }

    #[test]
    fn set_context_window_updates_in_place() {
        let mut tracker = UsageTracker::new();
        tracker.set_context_window(42);
        assert_eq!(tracker.context_window_size(), 42);
    }

    #[test]
    fn input_tokens_used_saturates_instead_of_overflowing() {
        let mut tracker = UsageTracker::new();
        tracker.record(TokenUsage {
            input_tokens: u32::MAX,
            output_tokens: 0,
            cache_creation_input_tokens: 1,
            cache_read_input_tokens: 1,
        });
        assert_eq!(tracker.input_tokens_used(), u32::MAX);
    }

    #[test]
    fn should_compact_boundary_holds_at_realistic_context_window_scale() {
        // The 79/80/81 boundary tests above use window=100, where the f64->f32
        // cast in context_usage_pct() is a no-op. Prove the cast is still exact
        // at the DEFAULT_CONTEXT_WINDOW scale this substrate actually ships with.
        let mut at_boundary = UsageTracker::new().with_context_window(DEFAULT_CONTEXT_WINDOW);
        at_boundary.record(TokenUsage {
            input_tokens: DEFAULT_CONTEXT_WINDOW * 80 / 100,
            output_tokens: 0,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        });
        assert_eq!(at_boundary.context_usage_pct(), 80.0);
        assert!(!at_boundary.should_compact());

        let mut just_over = UsageTracker::new().with_context_window(DEFAULT_CONTEXT_WINDOW);
        just_over.record(TokenUsage {
            input_tokens: DEFAULT_CONTEXT_WINDOW * 80 / 100 + 1,
            output_tokens: 0,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 0,
        });
        assert!(just_over.should_compact());
    }

    #[test]
    fn context_overflow_phrases_match_413_payload_too_large() {
        let msg = "anthropic api returned 413 Payload Too Large: Failed to buffer the request body: length limit exceeded";
        let lower = msg.to_lowercase();
        assert!(
            CONTEXT_OVERFLOW_PHRASES.iter().any(|p| lower.contains(p)),
            "413 error message must match CONTEXT_OVERFLOW_PHRASES"
        );
    }

    #[test]
    fn context_overflow_phrases_match_real_provider_errors() {
        let real_errors = [
            "error (context_length_exceeded): Your input exceeds the context window of this model.",
            "This request would exceed the maximum context length of 200000 tokens.",
            "anthropic api returned 413 Payload Too Large: Failed to buffer the request body: length limit exceeded",
            "glm returned 400: input exceeds the context window for glm-5.2",
        ];
        for msg in &real_errors {
            let lower = msg.to_lowercase();
            assert!(
                CONTEXT_OVERFLOW_PHRASES.iter().any(|p| lower.contains(p)),
                "real provider error must match: {msg:?}"
            );
        }
    }

    #[test]
    fn context_overflow_phrases_no_false_positive_on_unrelated() {
        let unrelated = [
            "authentication expired — re-run chela login",
            "rate limit exceeded, retry after 30s",
            "header length limit exceeded",
            "URI length limit exceeded by proxy",
        ];
        for msg in &unrelated {
            let lower = msg.to_lowercase();
            assert!(
                !CONTEXT_OVERFLOW_PHRASES.iter().any(|p| lower.contains(p)),
                "must not false-match: {msg:?}"
            );
        }
    }

    #[test]
    fn deepseek_and_opencode_models_have_builtin_pricing() {
        let rates = |model: &str| {
            let (p, source) = pricing_for(model, None).unwrap_or_else(|| panic!("{model}"));
            assert_eq!(source, PricingSource::Builtin);
            (
                p.input_cost_per_million,
                p.output_cost_per_million,
                p.cache_creation_cost_per_million,
                p.cache_read_cost_per_million,
            )
        };
        let flash = (0.30, 1.20, 0.30, 0.006);
        assert_eq!(rates("deepseek-flash"), flash);
        assert_eq!(rates("deepseek-v4-flash"), flash);
        let pro = (1.74, 3.96, 1.74, 0.145);
        assert_eq!(rates("deepseek-v4-pro"), pro);
        assert_eq!(rates("opencode/deepseek-v4-pro"), pro);
        assert_eq!(
            rates("opencode/deepseek-v4.1-flash"),
            (0.30, 1.20, 0.30, 0.0024)
        );
        assert_eq!(
            rates("opencode/deepseek-v4.1-flash-free"),
            (0.0, 0.0, 0.0, 0.0)
        );
        // The free model is priced at zero, not unpriced: cost shows $0, not n/a.
        let usage = TokenUsage {
            input_tokens: 1000,
            output_tokens: 1000,
            ..TokenUsage::default()
        };
        let (cost, _) = call_cost_usd(usage, "opencode/deepseek-v4.1-flash-free", None).unwrap();
        assert_eq!(cost, 0.0);
        let (cost, _) = call_cost_usd(usage, "deepseek-flash", None).unwrap();
        assert!(cost > 0.0);
        // Other OpenCode upstreams are unpriced (fail closed), never a vendor substring rate.
        for id in [
            "opencode/gpt-5.5-pro",
            "opencode/glm-5.2",
            "opencode/glm-5.3-flash",
            "opencode/claude-opus-5",
        ] {
            assert!(pricing_for(id, None).is_none(), "{id}");
        }
        assert!(pricing_for("opencode/deepseek-v4.1-flash", None).is_some());
        // A neighbouring unlisted id stays unpriced.
        assert!(pricing_for("deepseek-v4-flash-preview", None).is_none());
    }
}
