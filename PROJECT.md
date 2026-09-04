# PROJECT.md — chela

## What & Why
**One-liner:** Lean (≤25K LOC), learning agent harness in Rust — replaces Claude Code/Codex for OpenClaw pool agents.
**Status:** active — v1.23.0 (2026-09-05): **Session Orchestration Phase 1 — Worker protocol SHIPPED** (#412, PR #420 → 520476d). `chela -p … --result <path>` writes a schema-1 `WorkerResult` JSON (atomic, 0600, size-capped, `persisted` flag) + the same JSON on the SQLite `tasks.result_json` row; documented exit-code contract (0/1/2/3/4/10, panic 101 = no file); hardened `git_state` (rev-parse only); `test-hooks` cargo feature for the panic-arm CI case. Gated: Warden pre-implement r3 + dev-local PASS, 4 review rounds to 0/0/0, merger-bot approved. Before that: v1.22.0 Memory as Loop Phase (#288, PR #411+#413) and Policy Engine (#286). Epic #283 ~29/31. Next: #412 Phase 2 (`--continue`, compact-then-migrate, `--supervise`) — needs its own plan + LOC approval row; deferred hardening #421; Tracks 5-8; #348 status line.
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
- Per-crate + total LOC budgets CI-enforced (loc-budget.toml; total cap 29 500 as of v1.23.0, raised only by นุด with a per-issue justification row — see `.claude/skills/gate/rules/chela.yaml` `dev_process.loc_budget`) — feature overflow goes to MCP servers, never in-binary. Estimate LOC post-`cargo fmt` on a scratch branch; plan estimates have run 2.3× low.
- Gate rules for this repo: `.claude/skills/gate/rules/chela.yaml` (G0 local / G1 CI / G2 VPS headless — no staging/prod). Every new `crates/` file needs a `vendor/MANIFEST.md` written-fresh row (vendor-audit gate).
- Session store lives under `XDG_DATA_HOME/chela/sessions.db` (default `~/.local/share/chela`), not `CHELA_HOME` (credentials/config).
- MCP-only list: memory, code-intel, channels, media, browser, SSO, dashboards
- Baselines on trusted-SUT scope only until #3-thread adversarial follow-ups land

## Baselines (locked 2026-07-25 — bench/results/2026-07-25/REPORT.md)
claude-code 80.0% (p95 230s) | thclaws 73.3% (p95 179s, 0 stalls — folklore falsified) |
codex-ref 57.8%. chela targets: v0 ≥60%, v1 ≥73.3% + 0 unrec stalls + p95 ≤345s, parity 80.0%.

## Key Files
docs/DESIGN.md (canonical design, R3) · docs/EVAL-STANDARDS.md (fixture/checker bar) ·
bench/run.py (runner: sandbox/caps/scope/diffs) · .prp-output/reviews/ (review artifacts)
