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
- Destructive probing happens OUTSIDE the repo. Any probe that creates or deletes
  directories runs in a scratch dir (`mktemp -d`), never inside the tree — not even
  transiently, and not even in a directory you created. "I will delete only what I
  made" is not a safety property when `rm -rf` takes a parent: a probe fixture built
  inside `bench/fixtures/` cost 33 real files in the working tree. Copy what the
  probe needs into scratch and run it there.

## Layout

crates/chela-{kernel,tools,providers,context,policy,transport,rpc} + chela bin.
bench/ = benchmark harness (not LOC-counted). vendor/MANIFEST.md + PATCHES.md =
vendored-code governance (read before touching any vendored file).

<!-- PRP-FRAMEWORK:BEGIN v2.13.0 (managed by prp-framework — do not edit manually) -->
## PRP Workflow

| Action | Command | Description |
|--------|---------|-------------|
| Plan | `/prp-core:prp-plan` | Create implementation plan |
| Implement | `/prp-core:prp-implement` | Execute plan with validation |
| Review | `/prp-core:prp-review-agents` | Multi-agent PR review |
| Commit | `/prp-core:prp-commit` | Smart commit with context |
| PR | `/prp-core:prp-pr` | Create PR from branch |
| Cleanup | `/prp-core:prp-cleanup` | Post-merge branch cleanup |
| Full workflow | `/prp-core:prp-run-all` | Plan → Implement → PR → Review |

Artifacts: `.prp-output/` | All commands: `/prp-core:prp-*`, `/prp-mkt:prp-*`, `/prp-bot:prp-*`
<!-- PRP-FRAMEWORK:END -->
