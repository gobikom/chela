# PROJECT.md — chela

## What & Why
**One-liner:** Lean (CI-enforced LOC budgets, total ceiling 29 800), learning agent harness in Rust — replaces Claude Code/Codex for OpenClaw pool agents.
**Status:** active — v1.23.0 (2026-09-06): **Session Orchestration Phase 1 complete** (#412). Core: PR #420 (WorkerResult + `--result` + exit-code contract). Hardening: #417 gate-rules guard (PR #425), #418 git hardening (PR #428), #421 random tmp suffix (PR #429), #426 CI integrity guard (PR #434). Follow-ups: #423 done tool bridged on agent/claude path + summary fallback + cache cost fields, #424 CHELA_TEST_CONTEXT_WINDOW test hook, #431 SessionStore CHELA_HOME alignment (PR #435). Open: #421 item 1 (TOCTOU openat → Phase 3), #430. WorkerResult schema 1: atomic 0600 write, size-capped, `persisted` flag, cache token fields; `done` bridged on all provider paths; summary fallback to last assistant text; exit-code contract (0/1/2/3/4/10, panic 101); `test-hooks` feature for panic-arm + context-window CI cases. Before that: v1.22.0 Memory (#288) + Policy Engine (#286). Epic #283 ~29/31. Next: #412 Phase 2 (`--continue`, `--supervise`; folds in #421 item 1) — needs plan + LOC row (1 line free at 29 799/29 800); Tracks 5-8; #348 status line.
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
- Per-crate + total LOC budgets CI-enforced (loc-budget.toml; total ceiling 29 800 as of 2026-09-06 after #423/#424/#431 rows, main at 29 799; raised only by นุด with a per-issue justification row — see `.claude/skills/gate/rules/chela.yaml` `dev_process.loc_budget`) — feature overflow goes to MCP servers, never in-binary. Estimate LOC post-`cargo fmt` on a scratch branch; plan estimates have run 2.3× low.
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
