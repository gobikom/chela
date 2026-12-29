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

## Remote/cloud executor checklist

For any session that implements here without the goko runner (a Claude Code cloud
session, another machine). Each item is a gate that was first caught by CI, a reviewer
or the merger instead of by the executor, during chela#545 and after it:
- Before every push: `tools/prepush-fast.sh` (cargo config refusal, fmt, LOC, vendor audit, clippy,
  touched-crate tests). It is a fast subset; the next item still applies.
- **macOS:** `tools/local-gates.sh` does not run there. It exits 2 at once on
  `os.waitid`, which is Linux-only. Even with that shimmed, 19 steps failed on the
  dev Mac (chela#1284) because the steps assume the goko runner's tools: the Mac's
  system Python 3.9 lacks `-P` and bash is 3.2. Do not patch or
  shim it locally. On a Mac, run
  `tools/prepush-fast.sh`, open the PR, and treat CI's `check` job as the full gate.
  In the PR body, write "local-gates: not run (macOS); CI `check` is the gate" in place
  of the LOCAL-GATES block. The orchestrator can still run it on goko.
- Merge or rebase onto current `origin/main`, then run `tools/local-gates.sh` before
  opening the PR. It runs every `run:` step of CI's `check-gates` job (the gates and self-tests),
  then the workspace tests once (`bash scripts/ci-test.sh` borrowed from the matrix job
  `check-test`, unpartitioned; `--job check-gates` runs the gates alone), in order, read from
  `.github/workflows/ci.yml` (`--list` shows them). Off the goko runner the workflow's
  PATH does not exist, so add `--caller-path`; the result is then at most PARTIAL.
  Commit first: a dirty tree, or a HEAD behind `origin/main`, is at most PARTIAL. Paste
  the whole `LOCAL-GATES summary` block into the PR: HEAD SHA, tree state, every `note:`
  line and every step not PASS.
  - Exit 0 is the only pass. Exit 3 (PARTIAL) names what was not verified. Off goko it
    is expected, and only these reasons are acceptable: `--caller-path`, and the
    `vars` handling below. Fix any other reason and re-run: commit (dirty tree),
    rebase (behind main), `git fetch origin main` or, in a shallow clone,
    `git fetch --unshallow origin main` (distance to main unknown).
  - Exit 2 is a refusal (nothing ran) or an internal error (no verdict). Without `gh`
    auth, `${{ vars.EXPECTED_BLOBS_SHA256 }}` cannot be resolved: export the value
    yourself (named in a `note:`; PARTIAL), or `--skip` both steps that read it — the
    `vendor verify …` and `vendor audit self-test` steps, names exactly as `--list`
    prints them — and report them unverified.
  - It covers the `check-gates` job and one unpartitioned run of `check-test`'s workspace tests only. `bench-separation` runs on every non-draft PR in CI (skipped while the PR is a draft, like the other gates).
  - A step that exits 0 but printed workflow-command annotations (`::notice::`,
    `::warning::`, `::error::`) reads `ADVISORY`, with each annotation listed under it.
    It still counts as a pass; act on what the annotation says. `DRIFT (advisory): … run:
    bash ci/update-loc-baselines.sh --apply` means the test-LOC baselines drifted: fix them
    per the loc-budget.toml convention (it is never a gate-dependency failure).
  - An output-relay `note:` makes the result PARTIAL (exit 3, not a pass; a failed step
    still makes it exit 1). It is not one of the acceptable PARTIAL reasons above. Paste the
    note verbatim and act on which one it is:
    - "step output could not be copied to this script's stdout": our own stdout failed (e.g.
      the run was piped into `head`). The log is incomplete, but annotations were still
      collected. Re-run with stdout to a file or a terminal.
    - "output relay still open 5s after the step ended (a process it left holds the pipe)":
      the step leaked a background process. Later output and annotations were not seen. Fix
      the step; re-running will not help.
    - "the output relay failed": reading the step's output failed. Annotations after that
      point are missing. Report the step unverified; never count it as a pass.
  - It runs the branch's code with your privileges; it is not a sandbox.
- A step that fails only on your host is **unverified on the runner**, not
  "pre-existing". Say so and leave it to the orchestrator to run it on goko.
- A cap raise may be a new file `loc-budget.d/<NNN>-<slug>.toml` (a comment line, then a budgets
  table of non-negative per-crate deltas added to the base row) instead of an edit of the shared row, so
  parallel PRs do not conflict; format and rules are in the `loc-budget.toml` header. Folding the
  fragments into the base rows is a separate periodic PR.
- A new `PATCHES.md` row is a new file `patches.d/<NNN>-<slug>.md` holding exactly one `| YYYY-MM-DD | file | change | why |` line (no `|` inside a cell, no tabs; a deleted file is written `removed:<path>`), not an append to `PATCHES.md`; `scripts/vendor-audit.sh` validates the shape and reads both as one log.
- Never edit `[budgets]` in `loc-budget.toml` except as a justified bump; the total is the sum of the row caps (`scripts/loc-gate.sh`), so bump only the crate row(s), exactly. If
  the LOC gate blocks you, report the per-crate numbers from `scripts/loc-gate.sh` in the
  PR. A cap raise lands in the PR that first uses it, with a comment next to each raised
  row naming the issue, the rationale and the measured before/after LOC; Merger decides it
  (soul-orchestra merger-policy `by_class.loc_bump`, chela#668 decision 3) and no approval
  from นุด is involved. Adding one new crate is such a bump too (measured from zero,
  soul-orchestra#1319). A PR that removes or renames a crate or budget key, adds more than one
  crate, lowers a cap, or changes the LOC counter or its CI files is not. Raising the sum of the row caps is
  also bounded by an epic's envelope (soul-orchestra merger-policy `by_class.envelope_raise`,
  chela#729). The ORIGINAL is `original` in `loc-envelope.toml` on the default branch, and
  Merger self-raises the sum of the row caps only up to +2% of it, never of the last raise. Such a PR names
  the epic and the ACs that need the code, records an honest-trim attempt, and leaves
  `loc-envelope.toml` alone. A raise beyond 2% is a STOP for the epic owner. Only a PR that
  changes `loc-envelope.toml` and nothing else, judged on a decision of นุด typed in the merger
  session, moves the ORIGINAL. With no `loc-envelope.toml` no envelope binds. Never move code between crates to fit a cap. `[test_loc_baseline]` changes only through `ci/update-loc-baselines.sh
  --apply`, with the `# old -> new (chela#N): why` comment it asks for, and flagged in
  the PR for review.
- Gate rules (`/gate`, `dev_process.*`) live in the agent's installed gate skill (e.g. `~/.claude/skills/gate/rules/`), not in this repo: no `.claude/` tree is tracked (`ci/test-vendored-skills.sh`).
- Every new `*.rs` under `crates/*/src` needs a row in `vendor/MANIFEST.md` — for new
  code, `| crates/<crate>/src/<file>.rs | <purpose, no pipe characters> |` under
  "Written fresh" (`scripts/vendor-audit.sh` fails without it).
- Reference issues as `Refs #N` (`Refs owner/repo#N` for another repo) only. Never put
  fix/fixes/fixed, close/closes/closed or resolve/resolves/resolved — with or without a
  colon — before an issue reference in a commit or PR text: GitHub closes that issue on
  merge, even across repos (chela#629 was closed that way).
- The review artifact `.prp-output/reviews/pr-<N>-agents-review*.md` must carry the
  headings `### Critical Issues (N found)` and `### Important Issues (N found)`, N the
  real count; `safe-merge` refuses the merge without a number there.
- State what you could not verify. An unrun gate reported as green costs a review round.

## Layout

crates/chela-{kernel,tools,providers,context,policy,transport,rpc} + chela bin.
bench/ = benchmark harness (not LOC-counted). vendor/MANIFEST.md + PATCHES.md =
vendored-code governance (read before touching any vendored file).

<!-- PRP-FRAMEWORK:BEGIN v2.13.1 (managed by prp-framework — do not edit manually) -->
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
