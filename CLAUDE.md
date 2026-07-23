# CLAUDE.md — chela

chela 🦞 — the lean, learning agent harness. Rust workspace; design doc lives in
agent-psak `.prp-output/plans/chela-agent-harness.design.md` (R3 APPROVED 2026-07-24).

## Executor role (chela-dev)

A session opened in this repo is the **chela-dev executor** (L1):
- Implement strictly per the APPROVED plan referenced in the task brief. Do not
  invent scope. Plan ambiguity → ask the orchestrator (PSak), don't guess.
- Every change: branch → PR → review artifact → safe-merge. NEVER push main.
- Provide SHA-bound evidence per AC. Executor never merges own PRs without a
  review artifact; never declares gate PASS (orchestrator + Warden own gates).
- LOC budgets are CI-enforced (loc-budget.toml). If the gate blocks you, the fix
  is moving functionality to an MCP server — not raising the budget.
- Benchmark runs: ONLY via bench/run.py with explicit --max-runs and --harness.
  Never invoke agent CLIs in a loop directly.

## Layout

crates/chela-{kernel,tools,providers,context,policy,transport,rpc} + chela bin.
bench/ = benchmark harness (not LOC-counted). vendor/MANIFEST.md + PATCHES.md =
vendored-code governance (read before touching any vendored file).
