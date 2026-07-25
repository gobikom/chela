# chela 🦞

**The lean, learning agent harness.**

chela replaces Claude Code / Codex CLI as the runtime for OpenClaw pool agents:
a Rust kernel ≤ 25K LOC (CI-enforced) that moves guardrails, task state, and
verify-before-done from prompt prose into kernel code. Full rationale and
architecture: [docs/DESIGN.md](docs/DESIGN.md) (R3, peer-approved 2026-07-24).

## Status

| Milestone | State |
|---|---|
| Phase 0 — scaffold, CI LOC gate, vendor governance | ✅ complete (9/9 ACs) |
| Benchmark harness + OS sandbox (bwrap) | ✅ complete (#3, #5 closed) |
| Smoke (B1/B2, real claude-code, sandboxed) | ✅ both passed |
| Benchmark suite (15 source-pinned tasks + spoof library) | ✅ complete (#9-#12) |
| Baseline campaign (135 runs, 3 arms, 0 stalls) | ✅ complete — [results](bench/results/2026-07-25/REPORT.md) |
| v0 kernel (Plan B) | ⏳ next — targets: v0 ≥60%, v1 ≥73.3% (thclaws bar), parity 80.0% |

## Layout

- `crates/` — kernel workspace stubs (budgets: `loc-budget.toml`, gate: `scripts/loc-gate.sh`)
- `bench/` — benchmark runner (`run.py`), tasks, fixtures; standards in
  [docs/EVAL-STANDARDS.md](docs/EVAL-STANDARDS.md)
- `vendor/MANIFEST.md` + `NOTICE` + `PATCHES.md` — vendored-code governance (claw-code + thclaws pins)
- `CLAUDE.md` — chela-dev executor role for agent sessions in this repo

## Bench quickstart

```bash
python3 bench/run.py --tasks bench/tasks/smoke --max-runs 2 --harness claude-code
# caps + sandbox are code-enforced: --max-runs/--harness required, bwrap mandatory
# for real harnesses (--no-sandbox is operator-only), verify runs network-off
```

## License

MIT OR Apache-2.0. Private during incubation (decision 2026-07-24).
