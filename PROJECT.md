# PROJECT.md — chela

## What & Why
**One-liner:** Lean (CI-enforced LOC budgets, total ceiling 50 180), learning agent harness in Rust — replaces Claude Code/Codex for OpenClaw pool agents.
**Status:** active — 2026-11-08 (main 0c91aea99, PR #829, closes #825): a model switch (`/model`) or `--fallback` hop carries everything the primary session was built with — its extra tools (#748) and its secret redactor (#825) — across the Anthropic/Codex reload paths; a failed reload retains the old carrying client, and the carry tests are mutation-verified (dropping the redactor from an arm fails that arm's test with its exact carry-loss message). Previous: active — 2026-11-07 (post-v1.40.2 main, PR #823, closes #808): kernel interrupt-window bounding (#675 Medium follow-ups, one invariant unit). Verify commands run in their own process group with bounded teardown — SIGTERM → 5s grace → probe-gated group SIGKILL → bounded reap (500ms) → bounded drains (10MiB / 2s) — so a `setsid` escapee cannot hang a turn; a cancel inside the tool loop can no longer start batch work (window bounded at `enter_tool` with per-call fall-through, every refused `tool_use` still gets a wire tool_result); verify outcomes carry honesty markers — partial, lost and capture-capped output plus passing-command caveats surface in Failed / Interrupted / Passed results instead of silent success. chela-kernel at its exact 9516 LOC budget; total ceiling unchanged at 54 978. Previous: v1.40.2 (2026-11-03): patch release shipping three merged fixes in one fleet deploy, and correcting the version drift of the deployed binary (it was built from db5ae7e but reported 1.40.1). The kernel warns about editing without a plan once per task instead of repeatedly (#789). The static system prompt is cached apart from the per-session sections (#790, chela#766). Sonnet 5.5 cache reads are priced at $0.10/MTok, not $0.20 (#797, closes #794). Previous: v1.40.1 (2026-10-31): per-call token usage in the events log (#758, PR #770): a `provider_usage` event per API call, and `turn_end` / `task_end` / `process_end` carry the four token counts, the call count and `usage_missing_calls` (a call without usage is counted, never read as zero). The quota auto-switch is removed (#767, PR #768): a quota 429 fails the turn on the configured model and the next turn re-probes it, so chela never switches models by itself (restores #627 (PR #639)). Open follow-ups: #769 (fallback tests, non-retryable quota 429, quota exit code), #771. Previous: v1.40.0 (2026-10-31): the `agent` tool (chela#750; #751, #753, #757, #761) lets a session run subagents defined in agent defs: blocking by default, several `agent` calls in one turn run in parallel, an opt-in background mode wakes the parent once with the finished result, and a child inherits the parent's policy. A child is killed only after 600 s with no tool or message event (heartbeats do not count), instead of a fixed 1800 s cap; `timeout_secs` adds an optional total cap, absent means none. Cost is priced per model (#755): Sonnet at $3 / $15 per MTok instead of the Opus tier, task-archive cost follows the active model, and an unpriced model id is named once on stderr instead of a silent n/a. Open follow-ups: #762 (cost-warning Medium/Low findings: raw model id in the log, an unpriced task counted as $0.00, warned-set growth), #763 (built-in `/prp-core:prp-review` leaves `{NUMBER}` unsubstituted in shell steps), #758 (events log: record per-turn token usage incl. cache read/write). Previous: v1.39.20 (2026-10-14) epic #651 P1d-2, plan mode (K7): `plan_step` / `plan_decision` step reports
**Owner:** นุด (decisions) / PSak (architect+orchestrator) / DevLead-claude (executor)

## Problem
- Pool agents depend on closed harnesses (Claude Code/Codex) we cannot extend or instrument
- thclaws (177K LOC monolith) stalls on multi-step tasks; not lean enough to be the kernel
- Half of agent CLAUDE.md hard rules exist because harnesses lack mechanisms — prose drifts, code doesn't

## Key Decisions (all นุด, 2026-07-24)
- Name/repo: chela, private-first, MIT OR Apache-2.0 dual
- Kernel skeleton: vendor-pin claw-code (loop/tools) + thclaws (providers/auth/compaction/confine) — SHAs in vendor/MANIFEST.md, mods logged in PATCHES.md, monthly upstream review
- v0 provider: claude-sub (subscription auth — same mechanism as prod dev-thclaws, risk accepted)
- Benchmark-first: no kernel code before baselines (15 approved tasks × 3 runs × 3 harnesses)
- CLI tiers: headless (v0) → plain REPL for tmux pool (v1) → rich TUI (v4, committed-deferred)

## Architecture (5 layers — chela replaces exactly one box)
openclaw gateway (keep) → soul-orchestra/pool (keep) → **chela kernel (new)** → providers (vendored) → learning loop (Oracle/Soul MCP + auto-skills)

## Constraints
- Per-crate + total LOC budgets CI-enforced (loc-budget.toml; total ceiling 54 978 as of epic #651 Phase 2 T1 (50 478 + the chela-tui cap of 4 500, raised in the same PR that added the crate); raised only in the PR that first uses it, with a per-issue justification row (rationale + measured numbers) that Merger judges under merger-policy `by_class.loc_bump` (chela#668 decision 3, 2026-10-12); a `[total]` raise is also bounded by `by_class.envelope_raise` (chela#729, 2026-10-14): Merger self-raises it up to +2% of `original` in `loc-envelope.toml` on the default branch, never of the last raise, and with no such file no envelope binds — see `.claude/skills/gate/rules/chela.yaml` `dev_process.loc_budget`) — feature overflow goes to MCP servers, never in-binary. Estimate LOC post-`cargo fmt` on a scratch branch; plan estimates have run 2.3× low.
- Gate rules for this repo: `.claude/skills/gate/rules/chela.yaml` (G0 local / G1 CI / G2 VPS headless — no staging/prod). Every new `crates/` file needs a `vendor/MANIFEST.md` written-fresh row (vendor-audit gate). Changes under `.claude/skills/gate/**` need the `gate-rules-change` label or the `gate-rules-guard` check fails (#417).
- Every harness git shell-out goes through `chela_context::git_cmd::{hardened_git, hardened_git_diff}`, or chela-policy's dependency-free twin `hardened_git()` in `crates/chela-policy/src/lib.rs` (kept in step by hand — chela-policy depends on nothing chela) (#418) — never a bare `Command::new("git")`. `--no-optional-locks` covers `status` only (not `diff`) and `--attr-source` does not cover `.git/info/attributes`, so hooks and attributes are disabled explicitly rather than relied on.
- Session store: `CHELA_HOME/sessions.db` if `CHELA_HOME` set (#431), else `XDG_DATA_HOME/chela/sessions.db` (default `~/.local/share/chela`). Config/credentials always under `CHELA_HOME`.
- MCP-only list: memory, code-intel, channels, media, browser, SSO, dashboards
- Baselines on trusted-SUT scope only until #3-thread adversarial follow-ups land

## Baselines (locked 2026-07-25 — bench/results/2026-07-25/REPORT.md)
claude-code 80.0% (p95 230s) | thclaws 73.3% (p95 179s, 0 stalls — folklore falsified) |
codex-ref 57.8%. chela targets: v0 ≥60%, v1 ≥73.3% + 0 unrec stalls + p95 ≤345s, parity 80.0%.

## Key Files
docs/DESIGN.md (canonical design, R3) · docs/EVAL-STANDARDS.md (fixture/checker bar) ·
bench/run.py (runner: sandbox/caps/scope/diffs) · .prp-output/reviews/ (review artifacts)
