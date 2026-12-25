//! AC8 (chela#103 M4) — the native API path against a real Anthropic-compatible endpoint.
//!
//! # OPT-IN. This test is `#[ignore]`d and CI never runs it.
//!
//! It needs a live credential, which must not be in the repository, so a run without one has
//! to pass rather than fail — otherwise every fork and every CI job goes red for lacking a
//! secret they were never given. `#[ignore]` is how that is expressed; the cost is that the
//! test proves nothing until someone opts in:
//!
//! ```text
//! set -a; . ~/.secrets/zai.env; set +a
//! ANTHROPIC_API_KEY="$ZAI_API_KEY" ANTHROPIC_BASE_URL=https://api.z.ai/api/anthropic \
//!   cargo test -p chela-tools --test zai_native_api -- --ignored --nocapture
//! ```
//!
//! # What it proves that the unit tests cannot
//!
//! Everything else about the direct HTTP path is asserted in-process, against a loopback socket
//! serving canned bytes (`tests/stream_fallback.rs`) or against the mapping functions directly
//! (`tests/tool_loop.rs`). Those prove chela's half of the contract. They cannot prove that the
//! bytes chela actually sends are accepted by a real Anthropic-compatible server — the header
//! name, the `anthropic-version` value, the request shape and the SSE framing are all
//! agreements with someone else's implementation, and a canned server agrees with whatever we
//! send it by construction.
//!
//! z.ai rather than api.anthropic.com deliberately: it exercises `ANTHROPIC_BASE_URL` (AC4) and
//! `x-api-key` (AC1) together, which is the configuration the milestone is about — a native API
//! provider that is not Anthropic. It also costs a fraction of a cent instead of subscription
//! quota, which is the whole point of M4.
//!
//! # Reading the credential
//!
//! From the environment, never from a file this test knows the path of, and never printed. If
//! `ANTHROPIC_API_KEY` is unset the test fails with a message naming the variable and not its
//! value — it does not skip, because a silently-skipping opt-in test is indistinguishable from
//! one that ran.

use std::collections::BTreeSet;

use chela_kernel::{ApiClient, ApiRequest, AssistantEvent, ConversationMessage, LoopConfig};
use chela_providers::AuthSource;
use chela_tools::AnthropicRuntimeClient;

/// AC1, AC4, AC5, AC6 — one live turn over the direct HTTP path.
///
/// Asserts, in order: the credential resolves from the environment alone (AC1/AC3 — no store is
/// involved and none exists in this process's configuration), the request reaches the
/// `ANTHROPIC_BASE_URL` override (AC4), the response arrives as streamed events (AC5), and the
/// usage figures are real (AC6).
///
/// **AC6 is asserted HERE and not on the wire, on purpose.** `turn_end` carries `cost_usd` and
/// nothing else in the bench contract (`bench/validate_stream.py`; chela#758's wire counts are
/// learned there in the bench PR, as bench/ changes only there). The `Usage` event
/// this asserts on is the same value that feeds `TokenBudget` and the cost figure, so it is the
/// place the counts are observable at all.
#[test]
#[ignore = "opt-in: needs a live z.ai credential in ANTHROPIC_API_KEY — see the module doc"]
fn a_live_zai_turn_streams_text_and_reports_usage() {
    let key = std::env::var("ANTHROPIC_API_KEY")
        .expect("set ANTHROPIC_API_KEY (its value is deliberately never printed by this test)");
    assert!(
        !key.is_empty(),
        "ANTHROPIC_API_KEY is set but empty — chela treats that as unset"
    );
    let base_url = std::env::var("ANTHROPIC_BASE_URL")
        .expect("set ANTHROPIC_BASE_URL=https://api.z.ai/api/anthropic");
    assert!(
        base_url.contains("z.ai"),
        "this test bills the endpoint it is pointed at; refusing to run against {base_url}"
    );

    // Resolved from the environment, exactly as `run_one_shot` does it. Constructing
    // `AuthSource::ApiKey` by hand here would skip the resolution this milestone changed.
    let auth = AuthSource::from_env().expect("ANTHROPIC_API_KEY must resolve without a store");
    assert!(
        auth.api_key().is_some(),
        "an API key in the environment must resolve to the x-api-key path, not a bearer token"
    );

    let mut client = AnthropicRuntimeClient::with_auth(
        auth,
        "glm-4.6",
        LoopConfig::default(),
        BTreeSet::from(["done".to_string()]),
    )
    .expect("runtime client");

    let events = client
        .stream(ApiRequest {
            system_prompt: vec!["Answer in as few words as possible.".to_string()],
            task_state: None,
            ledger_block: None,
            turn_skill: None,
            messages: vec![ConversationMessage::user_text("reply with exactly: OK")],
        })
        .expect("a live turn against z.ai must succeed");

    let text: String = events
        .events
        .iter()
        .filter_map(|event| match event {
            AssistantEvent::TextDelta(delta) => Some(delta.as_str()),
            _ => None,
        })
        .collect();
    let usage = events.events.iter().find_map(|event| match event {
        AssistantEvent::Usage(usage) => Some(usage),
        _ => None,
    });

    assert!(
        text.contains("OK")
            || events
                .events
                .iter()
                .any(|e| matches!(e, AssistantEvent::ToolUse { .. })),
        "the turn produced neither text nor a tool call: {events:?}"
    );

    let usage = usage.expect("AC6: the turn must report usage, not silently omit it");
    assert!(
        usage.input_tokens > 0,
        "input tokens must be counted, got {}",
        usage.input_tokens
    );
    assert!(
        usage.output_tokens > 0,
        "output tokens must be counted, got {}",
        usage.output_tokens
    );

    // Printed so an opt-in run shows what it actually cost. No credential is rendered.
    println!(
        "z.ai turn ok — input {} / output {} tokens",
        usage.input_tokens, usage.output_tokens
    );
}
