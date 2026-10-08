#!/usr/bin/env bash
# Goodhart guard 3 — adversarial separation of implementation and evaluation.
#
# The party that writes the kernel must not be the party that writes the benchmark
# grading it. Two rules, both mechanical:
#   A. No single PR touches both crates/** and bench/**.
#   B. bench/** is only touched from a branch named bench/*.
#
# A third thing is FLAGGED here, not gated: `.github/**` is executable gate logic (this
# script included), and it being ungated by rules A/B was the compounding factor chela#21
# named alongside the digest-anchor hole. This cannot hard-fail on a `.github/` edit —
# every legitimate workflow change, including the one that added this note, would then be
# unmergeable — so it prints a visible NOTE in the job output instead, for a reviewer to see
# beside the result rather than needing to know to look. `scripts/workflow-injection-gate.sh`
# covers a DIFFERENT surface (`${{ }}` expression injection inside `run:` blocks); it does
# not flag a `.github/` edit merely for existing, so this is not redundant with it.
#
# Usage: bench-separation-gate.sh <base-ref> <head-ref> [branch-name | --no-branch-rule]
# Locally, branch-name defaults to the current branch. In CI (ci.yml, a pull_request run)
# the gate is called with --no-branch-rule: rule B keys on PR metadata (the branch name),
# and merger-policy GATE-INTEGRITY-VERIFIED forbids PR metadata steering a pull_request
# check. Rule B is enforced instead by .github/workflows/bench-branch-guard.yml, a
# pull_request_target workflow that runs base-branch code only (chela#647).
# Operates on the git repository in the CURRENT directory (unlike loc-gate.sh, which reads
# repo files and so cd's to its own root) — run it from the repo root you mean to check.
set -euo pipefail

BASE=${1:?usage: bench-separation-gate.sh <base-ref> <head-ref> [branch-name]}
HEAD=${2:?usage: bench-separation-gate.sh <base-ref> <head-ref> [branch-name]}
BRANCH=${3:-$(git rev-parse --abbrev-ref HEAD)}
BRANCH_RULE=1
if [ "$BRANCH" = "--no-branch-rule" ]; then
  BRANCH_RULE=0
fi

CHANGED=$(git diff --name-only "$BASE" "$HEAD")
if [ -z "$CHANGED" ]; then
  echo "BENCH-SEPARATION ok: no changed files between $BASE and $HEAD"
  exit 0
fi

TOUCHES_CRATES=$(printf '%s\n' "$CHANGED" | grep -c '^crates/' || true)
TOUCHES_BENCH=$(printf '%s\n' "$CHANGED" | grep -c '^bench/' || true)
TOUCHES_WORKFLOWS=$(printf '%s\n' "$CHANGED" | grep -c '^\.github/' || true)
FAIL=0

if [ "$TOUCHES_WORKFLOWS" -gt 0 ]; then
  echo "BENCH-SEPARATION NOTE: this PR touches .github/ ($TOUCHES_WORKFLOWS files) —"
  echo "  executable gate logic, never safe-class (see CLAUDE.md). Flagged, not failed: a"
  echo "  hard fail here would make every legitimate workflow edit unmergeable. Requires"
  echo "  human review of the diff."
  printf '%s\n' "$CHANGED" | grep -E '^\.github/' | sed 's/^/    /'
fi

if [ "$TOUCHES_CRATES" -gt 0 ] && [ "$TOUCHES_BENCH" -gt 0 ]; then
  echo "BENCH-SEPARATION FAIL: this PR touches both crates/ ($TOUCHES_CRATES files) and bench/ ($TOUCHES_BENCH files)."
  echo "  Implementation and evaluation must not change together — an executor that can edit"
  echo "  the checker grading it can pass by editing the checker. Split into two PRs."
  printf '%s\n' "$CHANGED" | grep -E '^(crates|bench)/' | sed 's/^/    /'
  FAIL=1
fi

# `producer | grep -q` would report the producer's SIGPIPE as a pipeline failure under
# pipefail (this bit vendor-audit.sh) — match against a here-string instead.
if [ "$BRANCH_RULE" -eq 0 ]; then
  echo "BENCH-SEPARATION NOTE: rule B (bench/** only from a bench/* branch) not checked here —"
  echo "  enforced by the bench-branch-guard workflow (pull_request_target)."
elif [ "$TOUCHES_BENCH" -gt 0 ] && ! grep -qE '^bench/' <<<"$BRANCH"; then
  echo "BENCH-SEPARATION FAIL: bench/ touched from branch '$BRANCH', which is not bench/*."
  echo "  Benchmark changes ship in a PSak-authored PR on a bench/* branch with devlead-codex review."
  FAIL=1
fi

if [ "$FAIL" -eq 0 ]; then
  echo "BENCH-SEPARATION ok: crates=$TOUCHES_CRATES bench=$TOUCHES_BENCH workflows=$TOUCHES_WORKFLOWS branch=$BRANCH"
fi
exit $FAIL
