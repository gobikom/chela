#!/usr/bin/env bash
# Self-test for scripts/ci-target-dir.sh (chela#708): each arm, and every refusal, observed.
set -euo pipefail
cd "$(dirname "$0")/.."
SCRIPT="$PWD/scripts/ci-target-dir.sh"
SCRATCH=$(mktemp -d)
trap 'rm -rf -- "${SCRATCH:?}"' EXIT
FAILS=0
CASES=0
fail() { echo "CI-TARGET-DIR-TEST FAIL: $*"; FAILS=$((FAILS + 1)); }
pass() { echo "CI-TARGET-DIR-TEST ok:   $*"; }

# run <case> <expected-exit> NAME=value... — a bare environment plus the given variables.
run() {
  local name=$1 want=$2 got=0
  shift 2
  CASES=$((CASES + 1))
  OUT=$(cd "$SCRATCH/checkout" && env -i PATH="$PATH" HOME="$SCRATCH/home" "$@" bash "$SCRIPT" 2>&1) || got=$?
  if [ "$got" -ne "$want" ]; then
    fail "$name: exit $got, expected $want: $OUT"
    return 1
  fi
}
mkdir -p "$SCRATCH/home" "$SCRATCH/checkout"

# CI arm: the per-runner dir is created, exported once, and logged.
for runner in goko-runner-chela goko-runner-chela-2; do
  envf="$SCRATCH/env-$runner"
  : > "$envf"
  if run "ci-$runner" 0 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf"; then
    want="$SCRATCH/home/.cache/chela-ci/$runner/target"
    if [ "$(cat "$envf")" != "CARGO_TARGET_DIR=$want" ]; then fail "ci-$runner: GITHUB_ENV holds '$(cat "$envf")'"
    elif [ ! -d "$want" ]; then fail "ci-$runner: $want was not created"
    elif ! printf '%s\n' "$OUT" | grep -qxF "cargo target dir for runner $runner: $want"; then fail "ci-$runner: log line missing"
    else pass "ci-$runner: own dir $want, exported and logged"; fi
  fi
done
# The two runners never share a dir.
[ "$(cat "$SCRATCH/env-goko-runner-chela")" != "$(cat "$SCRATCH/env-goko-runner-chela-2")" ] &&
  pass "ci-distinct: the two runners get different dirs" || fail "ci-distinct: both runners got the same dir"

# CI arm refusals: nothing exported, no dir under .cache.
for bad in '' . .. 'a b' 'x;rm' '../x' 'a/b' "$(printf 'a\nCARGO_TARGET_DIR=/tmp')"; do
  envf="$SCRATCH/env-bad"
  : > "$envf"
  rm -rf -- "${SCRATCH:?}/home/.cache"
  label=$(printf '%q' "$bad")
  if run "ci-refuse-$label" 1 GITHUB_ACTIONS=true RUNNER_NAME="$bad" GITHUB_ENV="$envf"; then
    if [ -s "$envf" ]; then fail "ci-refuse-$label: GITHUB_ENV was written"
    elif [ -e "$SCRATCH/home/.cache" ]; then fail "ci-refuse-$label: a dir was created"
    else pass "ci-refuse-$label: refused, nothing exported"; fi
  fi
done
if run "ci-refuse-unset-runner" 1 GITHUB_ACTIONS=true GITHUB_ENV="$SCRATCH/env-bad"; then
  pass "ci-refuse-unset-runner: RUNNER_NAME unset is refused"
fi
if run "ci-refuse-no-github-env" 1 GITHUB_ACTIONS=true RUNNER_NAME=goko-runner-chela; then
  pass "ci-refuse-no-github-env: GITHUB_ENV unset is refused"
fi

# Local arm: no CARGO_TARGET_DIR — the checkout's own target/, nothing exported or created.
rm -rf -- "${SCRATCH:?}/home/.cache"
if run "local" 0; then
  if ! printf '%s\n' "$OUT" | grep -qxF "cargo target dir (local run, this checkout): $SCRATCH/checkout/target"; then
    fail "local: log line missing or wrong: $OUT"
  elif [ -e "$SCRATCH/home/.cache" ]; then fail "local: a dir under .cache was created"
  else pass "local: this checkout's own target/"; fi
fi
# Local arm: a shared CARGO_TARGET_DIR that leaked in is refused, not used.
if run "local-refuse-shared" 1 CARGO_TARGET_DIR="$SCRATCH/home/.cache/chela-ci/target"; then
  pass "local-refuse-shared: an inherited CARGO_TARGET_DIR is refused"
fi
# GITHUB_ACTIONS other than "true" is the local arm (only the runner sets "true").
if run "local-not-true" 0 GITHUB_ACTIONS=false RUNNER_NAME=goko-runner-chela; then
  if printf '%s\n' "$OUT" | grep -q 'local run'; then pass "local-not-true: GITHUB_ACTIONS=false takes the local arm"
  else fail "local-not-true: wrong arm: $OUT"; fi
fi

echo
if [ "$FAILS" -ne 0 ]; then
  echo "CI-TARGET-DIR-TEST FAILED: $FAILS of $CASES case(s) failed"
  exit 1
fi
echo "CI-TARGET-DIR-TEST ok: $CASES case(s) pass"
