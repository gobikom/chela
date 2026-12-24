#!/usr/bin/env bash
# CI integrity guard (chela#426) — CI workflows and their meta-tests live INSIDE the repo.
#
# `.github/workflows/` holds the CI pipeline; `ci/test-gates-wired.sh`,
# `ci/test-gate-dependencies.sh`, `scripts/workflow-injection-gate.sh` and the workflow
# ref-write gate (`scripts/workflow-ref-write-gate.sh` + its self-test, chela#713) are the meta-tests
# that verify the pipeline's own wiring and integrity. `scripts/ci-selftest-scope.sh` and its
# self-test decide which gate self-tests a PR runs (batch BCI), so they are guarded too, as is
# `ci/test-vendored-skills.sh`, which keeps agent skill trees out of the repo (B2-P0). The local
# readers of `ci/rust-toolchain.version` (`.githooks/pre-commit`, `tools/local-gates.sh`,
# `tools/prepush-fast.sh`) and their self-tests (`ci/test-prepush-fast.sh`,
# `ci/test-local-gates.sh`, `ci/test-ci-provision.sh`) are guarded too (#164), as are the LOC
# and vendor-audit gates CI runs from the PR checkout, their self-tests and baseline updaters,
# and the patch log the audit reads (`PATCHES.md`, `patches.d/`) (#164 c3.3, c4.1). An
# unlabelled PR can edit any of these in the same diff they gate, silently weakening CI
# without visible acknowledgement. This guard
# fails any PR that touches those paths — or the guard itself (see GUARDED_FILES) — unless the
# PR carries the `ci-change` label.
#
# Same security model as gate-rules-guard.sh:
#   - `pull_request_target` so the PR cannot neuter the guard in its own diff.
#   - `ubuntu-latest` so sibling ci.yml jobs cannot plant hooks (see LIMIT 4 in
#     gate-rules-guard.sh for the full reasoning).
#   - No code from the PR head is ever executed: fetched as git objects, read via `git diff`.
#
# The gate-rules-guard (chela#417) already covers the gate skill layout under any agent root
# (`<root>/skills/gate/`, pointers) and its own files with the `gate-rules-change` label. A
# file under `.github/workflows/` that is ALSO in gate-rules-guard's GUARDED_FILES (e.g.
# `gate-rules-guard.yml`) will require both labels — correct, as it is both a CI change and a
# gate-rules change.
#
# LIMITS (same class as gate-rules-guard.sh, stated for completeness):
#   1. Acknowledgement gate, not independent-reviewer gate. Label added by the PR author.
#   2. CI-green binding through safe-merge. A merge-time label assertion (ops#99 pattern) can
#      close the --skip-ci-check gap for these paths too.
#   3. Workflow and script from BASE branch (pull_request_target). Own files in GUARDED_FILES.
#   4. Process-level isolation via ubuntu-latest. See gate-rules-guard.sh LIMIT 4.
#
# Usage: ci-integrity-guard.sh <base-ref> <head-ref>
#   HAS_LABEL  env, "true" when the PR carries the `ci-change` label. Same semantics as
#              gate-rules-guard.sh: live lookup, exact string match, fail-closed.
set -euo pipefail

usage() { echo "usage: ci-integrity-guard.sh <base-ref> <head-ref>   (env HAS_LABEL=true|false)" >&2; exit 2; }
[ $# -eq 2 ] || usage
BASE=$1
HEAD=$2
[ -n "$BASE" ] && [ -n "$HEAD" ] || usage

CI_PREFIX='.github/workflows/'
# Directory prefixes: anything at any depth below, and the bare directory itself (a symlink
# swap of the whole directory shows up as the bare path).
GUARDED_DIRS=("$CI_PREFIX" patches.d/)
LABEL='ci-change'
GUARDED_FILES=(
  ci/test-gates-wired.sh
  ci/test-gate-dependencies.sh
  scripts/workflow-injection-gate.sh
  scripts/workflow-ref-write-gate.sh
  ci/test-workflow-ref-write-gate.sh
  scripts/ci-integrity-guard.sh
  ci/test-ci-integrity-guard.sh
  ci/test-guard-workflow.sh
  .github/workflows/gate-rules-guard.yml
  scripts/ci-selftest-scope.sh
  ci/test-ci-selftest-scope.sh
  # CI-HOSTED: the runs-on Invariant check and the hosted provisioning (review M1).
  ci/test-runs-on-split.sh
  # chela#272: the shape guard for the release workflow.
  ci/test-release-workflow.sh
  ci/test-release-publish.sh
  tools/release-publish.sh
  scripts/ci-provision.sh
  scripts/ci-test.sh
  # chela#43: the target-kind split of the threaded test parts, and its self-test.
  scripts/ci-test-parts.sh
  ci/test-ci-test-parts.sh
  ci/provision-toolchain.sh
  # B2-P0: the gate that keeps agent skill trees (.claude/, .codex/) out of the repo.
  ci/test-vendored-skills.sh
  # #164: local readers of ci/rust-toolchain.version.
  .githooks/pre-commit
  tools/local-gates.sh
  tools/prepush-fast.sh
  ci/test-prepush-fast.sh
  ci/test-local-gates.sh
  ci/test-ci-provision.sh
  # #164 c3.3: the LOC gate (and the counter it runs), its self-test and baseline updaters.
  scripts/loc-gate.sh
  scripts/loc-count.py
  ci/test-loc-gate.sh
  ci/update-loc-baselines.sh
  .githooks/update-loc-baselines.sh
  # #164 c4.1 (chela#84 residual): the vendor audit, its self-test and the log it reads
  # (patches.d/ is in GUARDED_DIRS).
  scripts/vendor-audit.sh
  ci/test-vendor-audit.sh
  PATCHES.md
)
# fold_path <path>: sets FOLDED to the name as a case-insensitive filesystem sees it (#164
# c3.1). On a default macOS or Windows checkout `Tools/local-gates.sh` IS tools/local-gates.sh,
# so an exact compare lets the variant through. ASCII case is folded, and so are the three
# non-ASCII letters that land on an ASCII one there: U+017F long s (APFS s, NTFS S), U+212A
# Kelvin sign (APFS k) and U+0131 dotless i (NTFS I). Folding more than a filesystem does only
# adds paths to the guarded set: fail closed. Kept byte-identical in gate-rules-guard.sh
# (ci/test-ci-integrity-guard.sh asserts it).
fold_path() {
  FOLDED=${1//$'\xc5\xbf'/s}
  FOLDED=${FOLDED//$'\xe2\x84\xaa'/k}
  FOLDED=${FOLDED//$'\xc4\xb1'/i}
  FOLDED=${FOLDED,,}
}
FOLDED_FILES=()
for g in "${GUARDED_FILES[@]}"; do fold_path "$g"; FOLDED_FILES+=("$FOLDED"); done
# is_guarded <path>: under a GUARDED_DIRS prefix (or the bare directory), or one of
# GUARDED_FILES matched whole — both compared case-folded.
is_guarded() {
  local g d
  fold_path "$1"
  for d in "${GUARDED_DIRS[@]}"; do
    case "$FOLDED" in "$d"?* | "${d%/}") return 0 ;; esac
  done
  for g in "${FOLDED_FILES[@]}"; do [ "$FOLDED" = "$g" ] && return 0; done
  return 1
}
git_ro() { git -c core.hooksPath=/dev/null -c core.fsmonitor=false "$@"; }

LIST=$(mktemp) || { echo "CI-INTEGRITY-GUARD FAIL: could not create scratch file for diff output"; exit 1; }
trap 'rm -f "$LIST"' EXIT
if ! git_ro -c core.quotepath=false diff --no-renames --name-only -z "$BASE...$HEAD" > "$LIST"; then
  echo "CI-INTEGRITY-GUARD FAIL: git diff $BASE...$HEAD failed — cannot tell whether CI changed, so refusing"
  exit 1
fi

MATCHED=()
TOTAL=0
while IFS= read -r -d '' path; do
  TOTAL=$((TOTAL + 1))
  if is_guarded "$path"; then MATCHED+=("$path"); fi
done < "$LIST"

if [ "${#MATCHED[@]}" -eq 0 ]; then
  echo "CI-INTEGRITY-GUARD ok: $TOTAL changed file(s) between $BASE and $HEAD, none under ${GUARDED_DIRS[*]} or among the guarded files"
  exit 0
fi

if [ "${HAS_LABEL:-}" = "true" ]; then
  echo "CI-INTEGRITY-GUARD ok: CI infrastructure changed and the PR carries the '$LABEL' label:"
  printf '    %q\n' "${MATCHED[@]}"
  exit 0
fi

echo "CI-INTEGRITY-GUARD FAIL: this PR changes CI infrastructure (${GUARDED_DIRS[*]} or guarded gate files) without the '$LABEL' label:"
printf '    %q\n' "${MATCHED[@]}"
echo "  CI workflows and the meta-tests that verify their wiring are executable gate logic."
echo "  A change to them must be visible as such on the PR, not ride along in an unrelated diff."
echo "  Either:"
echo "    - add the '$LABEL' label to the PR (the check re-runs on label events and reads the"
echo "      live label state), then make sure the review artifact covers the CI diff; or"
echo "    - move the CI change out of this PR."
exit 1
