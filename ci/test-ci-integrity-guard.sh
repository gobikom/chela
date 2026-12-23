#!/usr/bin/env bash
# Self-test for the CI integrity guard (chela#426). Throwaway commits in a scratch clone; the
# working tree is never touched. Pure bash + git — no third-party module, no jq.
#
# Mirrors test-gate-rules-guard.sh: every rejection asserts on the guard's OUTPUT as well as
# its exit status (a guard that dies for an unrelated reason exits non-zero too).
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=$(pwd)
GATE="$REPO/scripts/ci-integrity-guard.sh"
SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT

git -c core.hooksPath=/dev/null clone --quiet --no-hardlinks --shared "$REPO" "$SCRATCH/work" \
  || { echo "SELF-TEST FAIL: could not create the scratch clone"; exit 1; }
cd "$SCRATCH/work"
git config user.email selftest@chela.local
git config user.name "chela self-test"
mkdir -p "$SCRATCH/no-hooks"
git config core.hooksPath "$SCRATCH/no-hooks"
BASE=$(git rev-parse HEAD)
CI_DIR='.github/workflows'

commit_on() { # $1 = branch, $2... = files to touch
  git checkout --quiet -b "$1" "$BASE"
  shift
  for f in "$@"; do mkdir -p "$(dirname "$f")"; echo "# self-test" >> "$f"; git add -f -- "$f"; done
  git commit --quiet --no-verify -m "self-test"
}

fail() { echo "SELF-TEST FAIL: $*"; exit 1; }

REJECT_OUT=""
expect_reject() { # $1 = why, $2 = substring that must appear
  local ec=0
  REJECT_OUT=$(env -u HAS_LABEL "$GATE" "$BASE" HEAD 2>&1) || ec=$?
  [ "$ec" -ne 0 ] || fail "guard allowed: $1"
  [ "$ec" -eq 1 ] || fail "guard rejected ($1) with exit $ec, expected 1 (policy-fail): $REJECT_OUT"
  grep -q 'CI-INTEGRITY-GUARD FAIL' <<<"$REJECT_OUT" || fail "guard rejected ($1) but not for its own reason: $REJECT_OUT"
  grep -qF -- "$2" <<<"$REJECT_OUT" || fail "guard rejected ($1) without naming '$2': $REJECT_OUT"
}
expect_ok() { # $1 = why, $2 = base ref (optional)
  local out
  out=$(env -u HAS_LABEL "$GATE" "${2:-$BASE}" HEAD 2>&1) || fail "guard rejected: $1: $out"
  grep -q '^CI-INTEGRITY-GUARD ok:' <<<"$out" || fail "guard passed ($1) without its ok line: $out"
}

# 1. No CI change: allowed.
commit_on feat/no-ci crates/chela-transport/src/__cig_a.rs
out=$(HAS_LABEL=false "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a PR that never touched CI: $out"
grep -q '^CI-INTEGRITY-GUARD ok: 1 changed file' <<<"$out" || fail "ok line did not report the file count: $out"
expect_ok "an unlabelled PR that never touched CI"

# 2. Workflow change + label: allowed.
commit_on feat/ci-labelled "$CI_DIR/__cig_b.yml"
out=$(HAS_LABEL=true "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a labelled CI change: $out"
grep -q '__cig_b.yml' <<<"$out" || fail "guard passed a labelled CI change without naming the file: $out"

# 3. Workflow change, label absent: rejected.
commit_on feat/ci-silent "$CI_DIR/__cig_c.yml"
expect_reject "an unlabelled workflow change" "__cig_c.yml"
grep -q 'ci-change' <<<"$REJECT_OUT" || fail "guard rejected without telling the author which label to add: $REJECT_OUT"

# 4. Only the exact string `true` counts.
for v in false TRUE True yes 1 'true ' ' true' 'true
'; do
  if out=$(HAS_LABEL="$v" "$GATE" "$BASE" HEAD 2>&1); then fail "guard accepted HAS_LABEL='$v' as labelled"; fi
  grep -q 'CI-INTEGRITY-GUARD FAIL' <<<"$out" || fail "HAS_LABEL='$v' was rejected for the wrong reason: $out"
done

# 5. Path precision: look-alikes outside .github/workflows/ must not trigger.
commit_on feat/lookalike docs/.github/workflows/__cig_d.yml .github/actions/__cig_d.yml
expect_ok "look-alike paths outside $CI_DIR/"
# But a file nested deeper UNDER .github/workflows/ triggers.
commit_on feat/nested "$CI_DIR/sub/__cig_e.yml"
expect_reject "a workflow file nested one directory deeper" "sub/__cig_e.yml"

# 6. Merge-base diff: a CI change on the BASE branch is not the PR's change.
git checkout --quiet -b base-moved "$BASE"
mkdir -p "$CI_DIR"
echo "# base moved" >> "$CI_DIR/__cig_f.yml"
git add -f -- "$CI_DIR/__cig_f.yml"
git commit --quiet --no-verify -m "base moved"
git checkout --quiet feat/no-ci
expect_ok "a base-branch CI change must not be attributed to the PR" base-moved

# 7. Guarded meta-test files: unlabelled edits rejected.
for own in ci/test-gates-wired.sh ci/test-gate-dependencies.sh scripts/workflow-injection-gate.sh \
           scripts/workflow-ref-write-gate.sh ci/test-workflow-ref-write-gate.sh ci/test-guard-workflow.sh \
           scripts/ci-selftest-scope.sh ci/test-ci-selftest-scope.sh \
           ci/test-runs-on-split.sh scripts/ci-provision.sh scripts/ci-test.sh ci/provision-toolchain.sh \
           scripts/ci-test-parts.sh ci/test-ci-test-parts.sh \
           ci/test-vendored-skills.sh ci/test-release-workflow.sh \
           ci/test-release-publish.sh tools/release-publish.sh; do
  commit_on "feat/meta-$(basename "$own" | tr -c 'A-Za-z0-9\n' '-')" "$own"
  expect_reject "an unlabelled edit to $own" "$own"
done

# 7a. #164: the local readers of ci/rust-toolchain.version are guarded too. Unlabelled edit is
# rejected; the same edit with the label passes and names the file.
for own in .githooks/pre-commit tools/local-gates.sh tools/prepush-fast.sh \
           ci/test-prepush-fast.sh ci/test-local-gates.sh ci/test-ci-provision.sh; do
  commit_on "feat/reader-$(basename "$own" | tr -c 'A-Za-z0-9\n' '-')" "$own"
  expect_reject "an unlabelled edit to $own" "$own"
  out=$(HAS_LABEL=true "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a labelled edit to $own: $out"
  grep -qF "$own" <<<"$out" || fail "guard passed a labelled edit without naming $own: $out"
done

# 7a2. A newly guarded path deleted, or renamed away, is still a CI change (proves --no-renames).
git checkout --quiet -b feat/reader-delete "$BASE"
git rm --quiet -- tools/local-gates.sh
git commit --quiet --no-verify -m "self-test"
expect_reject "a deleted pin reader" "tools/local-gates.sh"
git checkout --quiet -b feat/reader-rename "$BASE"
git mv tools/prepush-fast.sh tools/prepush-relocated.sh
git commit --quiet --no-verify -m "self-test"
expect_reject "a pin reader renamed away" "tools/prepush-fast.sh"

# 7b. F2: the same toolchain-installer edit with the label passes and names the file.
commit_on feat/meta-provision-labelled ci/provision-toolchain.sh
out=$(HAS_LABEL=true "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a labelled edit to ci/provision-toolchain.sh: $out"
grep -qF 'ci/provision-toolchain.sh' <<<"$out" || fail "guard passed a labelled edit without naming ci/provision-toolchain.sh: $out"

# 8. The guard's own files are guarded.
for own in scripts/ci-integrity-guard.sh ci/test-ci-integrity-guard.sh .github/workflows/gate-rules-guard.yml; do
  commit_on "feat/own-$(basename "$own" | tr -c 'A-Za-z0-9\n' '-')" "$own"
  expect_reject "an unlabelled edit to $own" "$own"
done
# Look-alikes of own files are ordinary.
commit_on feat/own-lookalike scripts/ci-integrity-guard.sh.bak docs/scripts/ci-integrity-guard.sh
expect_ok "look-alikes of the guard's own files"

# 9. A workflow file renamed out of .github/workflows/ is still a CI change (proves --no-renames).
git checkout --quiet -b feat/rename-out "$BASE"
git mv "$CI_DIR/ci.yml" ci-relocated.yml
git commit --quiet --no-verify -m "self-test"
expect_reject "a workflow file renamed out of $CI_DIR/" "ci.yml"

# 10. A guarded file deleted outright is still a CI change.
git checkout --quiet -b feat/delete-guarded "$BASE"
git rm --quiet -- scripts/workflow-injection-gate.sh
git commit --quiet --no-verify -m "self-test"
expect_reject "a deleted guarded file" "workflow-injection-gate.sh"

# 11. Filenames with non-ASCII and control characters still match.
commit_on feat/non-ascii "$CI_DIR/__cig_règles.yml"
expect_reject "a workflow file with a non-ASCII name" "gles.yml"
commit_on feat/control-char "$CI_DIR/__cig_tab	name.yml"
expect_reject "a workflow file with a tab in its name" "name.yml"

# 12. The workflows directory replaced by a symlink.
git checkout --quiet -b feat/ci-symlink "$BASE"
git rm -r --quiet -- "$CI_DIR"
ln -s /nonexistent "$CI_DIR"
git add -f -- "$CI_DIR"
git commit --quiet --no-verify -m "self-test"
expect_reject "the workflows directory replaced by a symlink" "$CI_DIR"

# 13. Usage errors: missing or empty arguments exit 2.
ec=0; out=$("$GATE" 2>&1) || ec=$?
[ "$ec" -eq 2 ] || fail "no arguments exited $ec, expected 2"
grep -q '^usage: ci-integrity-guard.sh' <<<"$out" || fail "no-argument call did not print the usage line: $out"
ec=0; "$GATE" "$BASE" > /dev/null 2>&1 || ec=$?
[ "$ec" -eq 2 ] || fail "one argument exited $ec, expected 2"
ec=0; "$GATE" "" HEAD > /dev/null 2>&1 || ec=$?
[ "$ec" -eq 2 ] || fail "empty base ref exited $ec, expected 2"
ec=0; "$GATE" "$BASE" "" > /dev/null 2>&1 || ec=$?
[ "$ec" -eq 2 ] || fail "empty head ref exited $ec, expected 2"

# 14. An unresolvable ref exits 1 with its own message and does not evaluate refs as code.
rm -f "$SCRATCH/pwned"
ec=0; out=$("$GATE" "\$(touch $SCRATCH/pwned)" HEAD 2>&1) || ec=$?
[ "$ec" -eq 1 ] || fail "a garbage base ref exited $ec, expected 1: $out"
grep -q 'CI-INTEGRITY-GUARD FAIL: git diff' <<<"$out" || fail "an unresolvable ref was not reported as a diff failure: $out"
[ -e "$SCRATCH/pwned" ] && fail "a ref argument was evaluated as code"

echo "SELF-TEST ok: ci-integrity guard passes clean PRs and labelled CI changes; rejects silent changes to .github/workflows/, meta-tests, renames out of the guard tree, deletions, C-quotable filenames and edits to its own files (matched whole); matches only the exact label flag and the exact path prefix; diffs from the merge-base; fails closed on usage (2) and diff (1) errors; treats refs as data"
