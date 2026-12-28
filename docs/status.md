# Status

| Milestone | State |
|---|---|
| Phase 0 — scaffold, CI LOC gate, vendor governance | ✅ complete (9/9 ACs) |
| Benchmark harness + OS sandbox (bwrap) | ✅ complete (#3, #5 closed) |
| Smoke (B1/B2, real claude-code, sandboxed) | ✅ both passed |
| Benchmark suite (15 tasks on synthetic fixtures + spoof library) | ✅ complete (#9-#12) |
| Baseline campaign (135 runs, 3 arms, 0 stalls) | ✅ complete (stored results removed from the tree, see bench/README.md History) |
| M0 — Token Accounting Substrate | ✅ shipped (#105) |
| M1a — Policy Engine Substrate | ✅ shipped (#110) |
| M1b — Headless Policy Enforcement | ✅ shipped (#113) |
| M2 — Exit Codes (done + exit 1) | ✅ shipped (#115) |
| M3 — Context Compaction + exit 4 | ✅ shipped (#119) |
| M4 — Provider Selection (env-only) | ✅ shipped (#124) |
| M5 — Per-tool Output Truncation | ✅ shipped (#130) |
| M6 — Tool-result Cache | ✅ shipped (#135) |
| v2 Smarter Core tracks (#283, v1.14–v1.22) | ✅ ~29/31 |
| v1.23.0 — Session Orchestration Phase 1: worker protocol `--result` (#412) | ✅ shipped (PR #420) |
| Post-Phase-1 hardening: gate-rules guard (#417), hardened git (#418), random tmp suffix (#421) | ✅ shipped (PRs #425/#428/#429) |
| #412 Phase 2 — `--continue`, `--supervise` | ⏳ next |
