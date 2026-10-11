# PROJECT.md — chela

## What & Why
**One-liner:** Lean (CI-enforced LOC budgets, total ceiling 48 100), learning agent harness in Rust — replaces Claude Code/Codex for OpenClaw pool agents.
**Status:** active — v1.39.5 (2026-10-11): epic #651 P1a (PR #664): framed `--input-format stream-json` input with HMAC-SHA256-authenticated frames (`auth_init` key, epoch-fenced `attach_hello`), the authoritative `--session-dir` event/input spools (fail-closed on any spool write error, exit 10), self-daemonising `--detach` with a readiness pipe, `--attach`/`--from-seq` replay, bounded ingress (64 KiB lines, aggregated `input_rejected`), a sigwait signal thread; an `interrupt` ends the turn at the next poll point; P1a-int (PR #669) adds per-class pre-emption — the provider stream is dropped, bash and the `agent/` subprocess are torn down as a process group (SIGTERM → 5 s → SIGKILL), other tools are reported as `interrupt_pending`, and a second terminal signal exits at once. Session mode is opt-in; plain `--interactive` is byte-for-byte unchanged. Previous: v1.39.4 (2026-10-10): #469 part 2 — `chela orchestrate` passes its LLM-decision prompt (nonce + untrusted worker output) through a `create_new` 0600 file in the 0700 decision dir via the new `--prompt-file` flag, never argv (`/proc/<pid>/cmdline`); an unwritable prompt fails closed (ABORT, no spawn, dir removed) (PR #658). Previous: v1.39.3 (2026-10-09): #654 monitor `dropped_bytes` now reports only bytes that will never be delivered — live checks no longer count evictions of already-delivered bytes, and finished results count spans no check reached, live drops carried across `take_for_worker`, and a stream left out of a full finished cap (PR #656). Previous: v1.39.2 (2026-10-09): #633 ac38 — the monitor silently lost output bytes when a `monitor_check` landed mid-line (`BoundedBuffer::front_abs` counted the partial line); fixed with deterministic regression tests that drive the production `check_handle` (PR #652). Previous: v1.39.1 (2026-10-08): #624 interactive delegated tasks auto-close once their callback went out (PR #643) — archived Done only if every work AC passed, else the new `replied` outcome (`/retry`-able); #626 `--self-test` startup failures print the recorded `[code] message` cause (was: "only in the event log"), its `/model` and `/status` checks assert the client's active model equals the configured one (aliases normalised) and 0 MCP servers (self-test allowlist is empty), and text-mode `-p`/`--interactive` startup failures are no longer silent (PR #648); #469 part 1: the LLM-decision dir is created 0700 with a random suffix and an existing dir means ABORT (PR #646) — part 2 (prompt via stdin; argv still shows it in `/proc/<pid>/cmdline`) is open; CI: `actions/checkout` pinned to a SHA and bench rule B moved to a base-pinned `pull_request_target` guard (PR #647), removing the two blockers to merger's GATE-INTEGRITY-VERIFIED for chela gate-integrity PRs; #633 ac8/ac12/ac26 monitor tests made hermetic (PR #650). Previous: v1.39.0 #627 manual-only model switching (PR #639) — no automatic failover, `/model` works without `--fallback`, auth 401/403 retried on the same model 30/60/120 s then REPL keeps the session / `-p` exits 3. LOC budgets: kernel 8830, tools 10740, transport 4780, providers 7300, context 4300, chela 7030, policy 2780, orchestrate 1710, total 48100 (epic #651 Phase 1, นุด decision N6 = #651 comment 6109350774, landed by P1a-int PR #669 — replaces N5; within 48100 per-crate caps may be rebalanced without asking; Phase 2 T1 adds a chela-tui row with cap C ≤ 4500 and raises the total by exactly C). Epic #651: P1a merged (PR #664, v1.39.5, deployed to the fleet); P1a-int in review (PR #669); budget decision N6 (#651) replaces N5 from #669 onward. Next: no carryover (#469 and #654 closed); open work is tracked in GitHub issues.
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
- Per-crate + total LOC budgets CI-enforced (loc-budget.toml; total ceiling 48 100 as of 2026-10-11 (นุด N6; epic #651 T1 raises it by the chela-tui cap it commits, at most 4 500); raised only by นุด with a per-issue justification row — see `.claude/skills/gate/rules/chela.yaml` `dev_process.loc_budget`) — feature overflow goes to MCP servers, never in-binary. Estimate LOC post-`cargo fmt` on a scratch branch; plan estimates have run 2.3× low.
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
