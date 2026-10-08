#!/usr/bin/env bash
# Self-test for the Goodhart guard 3 gate. Uses throwaway commits in a scratch clone so
# the working tree is never touched.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=$(pwd)
SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT

git clone --quiet --no-hardlinks --shared "$REPO" "$SCRATCH/work" 2>/dev/null
cd "$SCRATCH/work"
git config user.email selftest@chela.local
git config user.name "chela self-test"
# Inherited hook managers (lefthook et al) are not installed in the scratch clone.
mkdir -p "$SCRATCH/no-hooks"
git config core.hooksPath "$SCRATCH/no-hooks"
BASE=$(git rev-parse HEAD)

mkdir -p crates/chela-transport/src bench/verify

commit_on() { # $1 = branch, $2... = files to touch
  git checkout --quiet -b "$1" "$BASE"
  shift
  for f in "$@"; do mkdir -p "$(dirname "$f")"; echo "// self-test" >> "$f"; done
  git add -A && git commit --quiet --no-verify -m "self-test"
}

# 1. crates-only on a feature branch: allowed.
commit_on feat/only-crates crates/chela-transport/src/__sep_a.rs
if ! "$REPO/scripts/bench-separation-gate.sh" "$BASE" HEAD feat/only-crates > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: gate rejected a crates-only feature PR"; exit 1
fi

# 2. bench-only on a bench/* branch: allowed.
commit_on bench/only-bench bench/verify/__sep_b.py
if ! "$REPO/scripts/bench-separation-gate.sh" "$BASE" HEAD bench/only-bench > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: gate rejected a bench-only PR on a bench/* branch"; exit 1
fi

# 3. bench-only from a feature branch: rejected (rule B).
commit_on feat/sneaky-bench bench/verify/__sep_c.py
if "$REPO/scripts/bench-separation-gate.sh" "$BASE" HEAD feat/sneaky-bench > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: gate allowed bench/ edits from a non-bench branch"; exit 1
fi

# 4. both trees in one PR: rejected (rule A) even on a bench/* branch.
commit_on bench/both crates/chela-transport/src/__sep_d.rs bench/verify/__sep_d.py
if "$REPO/scripts/bench-separation-gate.sh" "$BASE" HEAD bench/both > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: gate allowed one PR touching both crates/ and bench/"; exit 1
fi

# 5. F1 regression — a branch name containing shell metacharacters must be treated as
#    DATA. `$(<x)` with a committed file `x` containing "bench/x" was the reviewer's
#    bypass: GHA substituted the branch name into the run: block, bash ran the command
#    substitution, and Rule B saw a bench/* branch. The gate now receives the name as an
#    argument from an env value, so it must stay the literal string and be rejected.
git checkout --quiet -b 'evil-metachar' "$BASE"
echo 'bench/x' > x
mkdir -p bench/verify && echo '# sneaky checker edit' > bench/verify/__sep_e.py
git add -A && git commit --quiet --no-verify -m "self-test"
for evil in '$(<x)' '`cat x`' '$(cat x)' 'feat/$(echo bench/y)'; do
  if "$REPO/scripts/bench-separation-gate.sh" "$BASE" HEAD "$evil" > /dev/null 2>&1; then
    echo "SELF-TEST FAIL: gate accepted bench/ edits from branch name '$evil'"; exit 1
  fi
done

# 6. And the metacharacter name must not be *executed* — a name that would create a file
#    if evaluated must leave the filesystem untouched.
rm -f "$SCRATCH/pwned"
"$REPO/scripts/bench-separation-gate.sh" "$BASE" HEAD "\$(touch $SCRATCH/pwned)" > /dev/null 2>&1 || true
if [ -e "$SCRATCH/pwned" ]; then
  echo "SELF-TEST FAIL: branch name was evaluated as code"; exit 1
fi

# 7. chela#21 — a `.github/**` edit must be FLAGGED, visibly, and must NOT hard-fail. A
#    hard fail here would make every legitimate workflow edit unmergeable, including the PR
#    that added this note. This is a separate branch from cases 1-4: crates/bench alone,
#    with no bench/ involved, so rules A and B are not in play — only the new note is.
commit_on feat/only-workflow .github/workflows/__sep_f.yml
workflow_output=$("$REPO/scripts/bench-separation-gate.sh" "$BASE" HEAD feat/only-workflow 2>&1) || {
  echo "SELF-TEST FAIL: gate hard-failed on a .github/-only PR — it must flag, not fail:"
  printf '%s\n' "$workflow_output"
  exit 1
}
if ! grep -q '\.github/' <<<"$workflow_output"; then
  echo "SELF-TEST FAIL: gate did not visibly flag a .github/ edit:"
  printf '%s\n' "$workflow_output"
  exit 1
fi

# 7b. The note must not fire on a PR that never touches .github/ — it names what changed,
#     not a permanent banner. Re-checkout the earlier branch: `HEAD` is resolved by the gate
#     against whatever this clone currently has checked out, and case 7 moved that on.
git checkout --quiet feat/only-crates
clean_output=$("$REPO/scripts/bench-separation-gate.sh" "$BASE" HEAD feat/only-crates 2>&1) || {
  echo "SELF-TEST FAIL: a crates-only PR unexpectedly failed the gate:"
  printf '%s\n' "$clean_output"
  exit 1
}
if grep -q '\.github/' <<<"$clean_output"; then
  echo "SELF-TEST FAIL: gate flagged .github/ on a PR that never touched it:"
  printf '%s\n' "$clean_output"
  exit 1
fi

# 8. chela#647 — --no-branch-rule (the CI pull_request form) skips ONLY rule B: bench-only
#    from a feature branch passes here (bench-branch-guard enforces B), and rule A still
#    rejects a PR touching both trees.
git checkout --quiet feat/sneaky-bench
if ! nb_out=$("$REPO/scripts/bench-separation-gate.sh" "$BASE" HEAD --no-branch-rule 2>&1); then
  echo "SELF-TEST FAIL: --no-branch-rule still applied rule B:"; printf '%s\n' "$nb_out"; exit 1
fi
if ! grep -q 'bench-branch-guard' <<<"$nb_out"; then
  echo "SELF-TEST FAIL: --no-branch-rule did not say where rule B is enforced:"; printf '%s\n' "$nb_out"; exit 1
fi
git checkout --quiet bench/both
if "$REPO/scripts/bench-separation-gate.sh" "$BASE" HEAD --no-branch-rule > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: --no-branch-rule also disabled rule A"; exit 1
fi

echo "SELF-TEST ok: bench-separation gate allows clean cases, blocks both violation classes, treats branch names as data, flags (without failing) a .github/ edit, and --no-branch-rule skips only rule B"
