#!/usr/bin/env bash
# Goodhart guard 3, rule B (chela#647): bench/** may only change from a bench/* branch.
#
# Called by .github/workflows/bench-branch-guard.yml (pull_request_target — the BASE
# branch's copy of this script runs, so a PR cannot edit the rule that judges it). Rule A
# (crates/ and bench/ never change together) stays in scripts/bench-separation-gate.sh.
#
# Usage: bench-branch-check.sh <files.tsv> <expected-count> <branch-name>
#   files.tsv       one line per changed file: "<filename>\t<previous_filename or empty>"
#                   (the GitHub PR-files API, so renames OUT of bench/ count too)
#   expected-count  the PR's changed_files from the API — the list must be complete
#   branch-name     the PR head ref, passed as data (never evaluated)
#
# Fails closed: an incomplete list (count mismatch) or a PR at/over the API's 3000-file
# listing cap is a FAIL, never a pass — files past the cap would be invisible.
set -euo pipefail

FILES=${1:?usage: bench-branch-check.sh <files.tsv> <expected-count> <branch-name>}
EXPECTED=${2:?usage: bench-branch-check.sh <files.tsv> <expected-count> <branch-name>}
BRANCH=${3:?usage: bench-branch-check.sh <files.tsv> <expected-count> <branch-name>}
MAX_LISTED=3000

# At most 6 digits: a longer value would overflow `[ -ge ]`, whose error reads as false.
if ! [[ "$EXPECTED" =~ ^[0-9]{1,6}$ ]]; then
  echo "BENCH-BRANCH FAIL: expected file count is not a number: '$EXPECTED'"
  exit 1
fi
# An unreadable list must fail here: below, grep's error would leave LISTED empty and the
# `[ -ne ]` test would error out as false — a pass.
if ! [ -f "$FILES" ] || ! [ -r "$FILES" ]; then
  echo "BENCH-BRANCH FAIL: changed-file list '$FILES' is missing or unreadable"
  exit 1
fi
if [ "$EXPECTED" -ge "$MAX_LISTED" ]; then
  echo "BENCH-BRANCH FAIL: the PR changes $EXPECTED files; the PR-files API lists at most"
  echo "  $MAX_LISTED, so bench/ edits could be hidden past the cap. Split the PR."
  exit 1
fi
LISTED=$(grep -c '' "$FILES" || true)
# Belt and braces: a count that is not a number (an I/O error after the guard) is a FAIL.
[[ "$LISTED" =~ ^[0-9]+$ ]] || { echo "BENCH-BRANCH FAIL: could not count '$FILES'"; exit 1; }
if [ "$LISTED" -ne "$EXPECTED" ]; then
  echo "BENCH-BRANCH FAIL: listed $LISTED changed files but the PR reports $EXPECTED —"
  echo "  the list is incomplete, so rule B cannot be judged."
  exit 1
fi

# Both columns: the new path and, for renames, the old path.
BENCH=$(tr '\t' '\n' < "$FILES" | grep -c '^bench/' || true)
[[ "$BENCH" =~ ^[0-9]+$ ]] || { echo "BENCH-BRANCH FAIL: could not scan '$FILES'"; exit 1; }
if [ "$BENCH" -gt 0 ] && ! grep -qE '^bench/' <<<"$BRANCH"; then
  echo "BENCH-BRANCH FAIL: bench/ touched ($BENCH paths) from branch '$BRANCH', which is not bench/*."
  echo "  Benchmark changes ship in a PSak-authored PR on a bench/* branch with devlead-codex review."
  exit 1
fi
echo "BENCH-BRANCH ok: files=$LISTED bench paths=$BENCH branch=$BRANCH"
