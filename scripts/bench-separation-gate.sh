#!/usr/bin/env bash
# Goodhart guard 3 — adversarial separation of implementation and evaluation.
#
# The party that writes the kernel must not be the party that writes the benchmark
# grading it. Two rules, both mechanical:
#   A. No single PR touches both crates/** and bench/**.
#   B. bench/** is only touched from a branch named bench/*.
#
# Usage: bench-separation-gate.sh <base-ref> <head-ref> [branch-name]
# In CI, branch-name comes from the PR head ref; locally it defaults to the current branch.
# Operates on the git repository in the CURRENT directory (unlike loc-gate.sh, which reads
# repo files and so cd's to its own root) — run it from the repo root you mean to check.
set -euo pipefail

BASE=${1:?usage: bench-separation-gate.sh <base-ref> <head-ref> [branch-name]}
HEAD=${2:?usage: bench-separation-gate.sh <base-ref> <head-ref> [branch-name]}
BRANCH=${3:-$(git rev-parse --abbrev-ref HEAD)}

CHANGED=$(git diff --name-only "$BASE" "$HEAD")
if [ -z "$CHANGED" ]; then
  echo "BENCH-SEPARATION ok: no changed files between $BASE and $HEAD"
  exit 0
fi

TOUCHES_CRATES=$(printf '%s\n' "$CHANGED" | grep -c '^crates/' || true)
TOUCHES_BENCH=$(printf '%s\n' "$CHANGED" | grep -c '^bench/' || true)
FAIL=0

if [ "$TOUCHES_CRATES" -gt 0 ] && [ "$TOUCHES_BENCH" -gt 0 ]; then
  echo "BENCH-SEPARATION FAIL: this PR touches both crates/ ($TOUCHES_CRATES files) and bench/ ($TOUCHES_BENCH files)."
  echo "  Implementation and evaluation must not change together — an executor that can edit"
  echo "  the checker grading it can pass by editing the checker. Split into two PRs."
  printf '%s\n' "$CHANGED" | grep -E '^(crates|bench)/' | sed 's/^/    /'
  FAIL=1
fi

# `producer | grep -q` would report the producer's SIGPIPE as a pipeline failure under
# pipefail (this bit vendor-audit.sh) — match against a here-string instead.
if [ "$TOUCHES_BENCH" -gt 0 ] && ! grep -qE '^bench/' <<<"$BRANCH"; then
  echo "BENCH-SEPARATION FAIL: bench/ touched from branch '$BRANCH', which is not bench/*."
  echo "  Benchmark changes ship in a PSak-authored PR on a bench/* branch with devlead-codex review."
  FAIL=1
fi

if [ "$FAIL" -eq 0 ]; then
  echo "BENCH-SEPARATION ok: crates=$TOUCHES_CRATES bench=$TOUCHES_BENCH branch=$BRANCH"
fi
exit $FAIL
