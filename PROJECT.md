# PROJECT.md — chela

## What & Why
**One-liner:** Lean (≤25K LOC), learning agent harness in Rust — replaces Claude Code/Codex for OpenClaw pool agents.
**Status:** active — v1.15.0 (2026-08-19): 3-tier Task Awareness + Built-in Skills (#347). Auto TaskState from delegation, turn-based nudge, edit-before-plan warning, 4 built-in skills (plan/implement/review-agents/review-fix), durable delegation callback with traversal-safe path validation, tmux pane title updates. 8 review rounds, verify-before-done gate hardened (done tool blocked before executor, empty ACs rejected, first-writer-wins reply). v1.14.0: Task State Machine (#285). v1.13.x: observability (#311/#312), fallback (#328). Dynamic loop termination (#350): iteration cap is now a 10_000 safety backstop; context exhaustion is the operational terminator. Bridge-mode delegation callback credit (#346): agent/ ping_reply now satisfies the callback AC (scoped caller+reply_path match), closing the duplicate-auto-callback gap. Next: #348 persistent status line, #352 callback log accuracy.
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
- Binary ≤ 25K LOC, per-crate budgets CI-enforced (loc-budget.toml) — feature overflow goes to MCP servers, never in-binary
- MCP-only list: memory, code-intel, channels, media, browser, SSO, dashboards
- Baselines on trusted-SUT scope only until #3-thread adversarial follow-ups land

## Baselines (locked 2026-07-25 — bench/results/2026-07-25/REPORT.md)
claude-code 80.0% (p95 230s) | thclaws 73.3% (p95 179s, 0 stalls — folklore falsified) |
codex-ref 57.8%. chela targets: v0 ≥60%, v1 ≥73.3% + 0 unrec stalls + p95 ≤345s, parity 80.0%.

## Key Files
docs/DESIGN.md (canonical design, R3) · docs/EVAL-STANDARDS.md (fixture/checker bar) ·
bench/run.py (runner: sandbox/caps/scope/diffs) · .prp-output/reviews/ (review artifacts)
