#!/usr/bin/env bash
# Self-test for tools/local-gates.sh (chela#631).
#
# The tool states four invariants in its header (I1-I4). Each group below breaks one way an
# invariant could be false while the tool still printed a green line:
#   I1  a step reads as PASS without having run CI's command, shell and environment —
#       wrong shell flags, wrong env precedence, a PATH wider than the workflow's, the wrong
#       working directory;
#   I2  exit 0 while something was not verified — a skip, a failure hidden behind a skip,
#       an interrupt, a timeout, a killed step, an unknown HEAD, a dirty tree, a HEAD behind
#       origin/main, a tree the steps changed, a process a step left running;
#   I3  code from the branch running before the first step (a module at the repo root, a
#       binary on a relative PATH entry), a refusal after a step already ran, or none;
#   I4  a caller variable (a credential, GITHUB_ACTIONS) reaching a step, or a value taken
#       from outside the workflow without the summary saying so.
# Refusal cases assert the REASON, not only exit 2: a precheck failing for an unrelated
# reason would otherwise make every refusal case pass vacuously.
#
# Every fixture, marker and stub lives in a scratch dir; steps under test only write there,
# and run-mode cases use a copy of the tool inside a scratch git repository (see below).
#
# Exit codes: 0 = all cases pass, 1 = a case failed, 2 = this test could not run.
set -euo pipefail
# #164 round 2 (A-I1): python 3.11+ (CI) keeps the cwd and a script's own directory off
# sys.path, so a PR-planted json.py / yaml.py / re.py cannot replace a module the python in
# this file imports. Not -I: -I also drops PYTHONPATH, which the gate-dependency self-test uses to
# simulate a missing PyYAML, and the user site, where a local PyYAML may live.
export PYTHONSAFEPATH=1
# A GIT_DIR/GIT_INDEX_FILE exported by a hook or `git rebase --exec` would point the fixture's
# git calls (commit, reset --hard, update-ref) at the developer's real repository.
while IFS= read -r var; do unset "$var"; done < <(compgen -e | grep '^GIT_' || true)
cd "$(dirname "${BASH_SOURCE[0]}")/.." || { echo "LOCAL-GATES-TEST FAILED: cannot cd"; exit 2; }
REPO=$(pwd -P)
REAL_TOOL="$REPO/tools/local-gates.sh"
SCRATCH=$(mktemp -d)
SCRATCH=$(cd "$SCRATCH" && pwd -P)
trap 'rm -rf "$SCRATCH"' EXIT

FAILS=0
CASES=0
fail() { echo "LOCAL-GATES-TEST FAIL: $*"; FAILS=$((FAILS + 1)); }
pass() { echo "LOCAL-GATES-TEST ok:   $*"; }
cant_run() { echo "LOCAL-GATES-TEST FAILED: $*"; exit 2; }

python3 -c 'import yaml' 2>/dev/null ||
  cant_run "PyYAML is unavailable, so the expected step list cannot be computed and nothing
  can be compared. Install ci/gate-requirements.txt."

# Stubs for the prerequisites, so the run-mode cases need neither a Rust toolchain nor GNU
# coreutils on whatever host runs this. The prerequisite cases build their own PATH.
STUBS="$SCRATCH/stubs"
mkdir -p "$STUBS"
printf '#!/bin/sh\nexit 0\n' > "$STUBS/cargo"
printf '#!/bin/sh\necho "timeout (GNU coreutils) 9.4"\n' > "$STUBS/timeout"
printf '#!/bin/sh\necho "gh stub: no variables here" >&2\nexit 1\n' > "$STUBS/gh"
chmod +x "$STUBS"/*

# A PATH holding only what the tool itself needs, so the host's real tools are out of reach.
MIN="$SCRATCH/minpath"
mkdir -p "$MIN"
for tool in bash python3 git dirname; do
  real=$(command -v "$tool") || cant_run "$tool not found"
  ln -s "$real" "$MIN/$tool"
done

# Hermetic: run-mode cases use a copy of the tool in a scratch git repository that is clean,
# committed and level with its origin/main — so exit 0 is reachable whatever state the
# checkout running this test is in (a CI merge ref is shallow and has no origin/main; a
# developer tree may be dirty). The tree-state cases at the end then change it on purpose.
GITREPO="$SCRATCH/gitrepo"
mkdir -p "$GITREPO/tools"
cp "$REAL_TOOL" "$GITREPO/tools/"
echo 'tracked' > "$GITREPO/tracked.txt"
g() { git -C "$GITREPO" -c user.name=t -c user.email=t@t -c commit.gpgsign=false \
        -c init.defaultBranch=main "$@" >/dev/null 2>&1 || cant_run "git $* failed in the fixture repo"; }
g init -q
g add -A
g commit -q -m one
g update-ref refs/remotes/origin/main HEAD
GITREPO=$(cd "$GITREPO" && pwd -P)
TOOL="$GITREPO/tools/local-gates.sh"

# run_tool <case> <expected-exit> [tool args...] — output in $OUT. Extra env via RUN_ENV
# (an array of NAME=value), PATH via RUN_PATH (default: stubs first, then the host PATH).
RUN_ENV=()
run_tool() {
  local name=$1 want=$2
  shift 2
  CASES=$((CASES + 1))
  local got=0
  OUT=$(env ${RUN_ENV[@]+"${RUN_ENV[@]}"} PATH="${RUN_PATH:-$STUBS:$PATH}" \
        "$MIN/bash" "$TOOL" "$@" 2>&1) || got=$?
  RUN_ENV=()
  RUN_PATH=
  if [ "$got" -ne "$want" ]; then
    fail "$name: exit $got, expected $want"
    printf '%s\n' "$OUT" | tail -15 | sed 's/^/    | /'
    return 1
  fi
  return 0
}
# Fed by a here-string, never `printf | grep -q`: under pipefail grep -q's early exit
# turns printf's EPIPE into a false "no match" on a large OUT (chela#736).
has() { grep -qE -- "$1" <<<"$OUT"; }

# Fixtures name the scratch dir as @SCRATCH@: steps get the runner's bare environment, not
# this script's, so an exported variable would not reach them. A fixture that does not open
# with its own `env:` gets a workflow PATH (stubs + the shell's dir), as ci.yml has one: a
# workflow without PATH is at most PARTIAL (see no-workflow-path).
BASEPATH=$(dirname "$(command -v bash)"):/usr/bin:/bin
FIXPATH="$STUBS:$BASEPATH"
wf() {
  local body
  body=$(sed "s|@SCRATCH@|$SCRATCH|g")
  case "$body" in
    env:*) printf '%s\n' "$body" ;;
    *) printf 'env:\n  PATH: %s\n%s\n' "$FIXPATH" "$body" ;;
  esac > "$SCRATCH/$1.yml"
}
wf_raw() { sed "s|@SCRATCH@|$SCRATCH|g" > "$SCRATCH/$1.yml"; }
marker() { [ -e "$SCRATCH/m-$1" ]; }
reset_markers() { rm -f "$SCRATCH"/m-*; }

# --- listing: --list is exactly the check-gates job's run steps, in order -----------------
# chela#43: `check` is an aggregate; the gates the tool runs by default are `check-gates`.
EXPECTED=$(python3 - <<'PY'
import yaml
job = yaml.safe_load(open(".github/workflows/ci.yml"))["jobs"]["check-gates"]
# Default run = the gates + the workspace tests once: check-test's one ci-test.sh step is
# appended (a pre-split `check` ran `cargo test` last; so does this).
test_job = yaml.safe_load(open(".github/workflows/ci.yml"))["jobs"]["check-test"]
tests = [s for s in test_job["steps"] if "scripts/ci-test.sh" in s.get("run", "")]
assert len(tests) == 1
for i, s in enumerate([s for s in job["steps"] if "run" in s] + tests, 1):
    print(f"{i}\t{s.get('name') or 'Run ' + s['run'].strip().splitlines()[0]}")
PY
) || cant_run "the check-gates job of .github/workflows/ci.yml could not be read"
# A count taken with no YAML parser at all, so a misreading shared by the tool and the
# comparison above cannot make the two agree: step-level `run:` keys inside the check-gates job.
RAW_COUNT=$(awk '/^  check-gates:/{f=1;next} f&&/^  [A-Za-z_-]+:/{f=0} f&&/^ +(- )?run:/{n++} END{print n+0}' \
            .github/workflows/ci.yml)
TOOL_RUN=$TOOL
TOOL=$REAL_TOOL
if run_tool "list-real" 0 --list; then
  have=$(printf '%s\n' "$OUT" | wc -l | tr -d ' ')
  if [ -z "$EXPECTED" ]; then fail "list-real: the expected list is empty — the comparison would be vacuous"
  elif [ "$OUT" != "$EXPECTED" ]; then
    fail "list-real: --list differs from the check job's run steps"
    diff <(printf '%s\n' "$EXPECTED") <(printf '%s\n' "$OUT") | sed 's/^/    | /' || true
  elif [ "$have" -ne $((RAW_COUNT + 1)) ]; then fail "list-real: $have steps listed, $RAW_COUNT run: keys in check-gates + the 1 test step"
  else pass "list-real: --list equals all $have steps: the check-gates run steps then the workspace-tests step (parsed and raw count)"; fi
fi

PLANTED_AT=$(python3 - "$SCRATCH/planted.yml" <<'PY'
import sys, yaml
doc = yaml.safe_load(open(".github/workflows/ci.yml"))
steps = doc["jobs"]["check-gates"]["steps"]
steps.insert(3, {"name": "planted step", "run": "true"})
yaml.safe_dump(doc, open(sys.argv[1], "w"), sort_keys=False)
print(sum(1 for s in steps[:4] if "run" in s))
PY
) || cant_run "could not build the planted workflow"
if run_tool "list-planted" 0 --list --workflow "$SCRATCH/planted.yml"; then
  if ! has "^${PLANTED_AT}	planted step$"; then fail "list-planted: not listed at position $PLANTED_AT"
  elif [ "$(printf '%s\n' "$OUT" | wc -l)" -ne $(( $(printf '%s\n' "$EXPECTED" | wc -l) + 1 )) ]; then
    fail "list-planted: count is not the real count + 1"
  else pass "list-planted: a step added to a copy of ci.yml is listed, in position"; fi
fi

TOOL=$TOOL_RUN

wf unnamed <<'YML'
jobs:
  check:
    steps:
      - run: |
          echo first line
          echo second line
YML
if run_tool "list-unnamed" 0 --list --workflow "$SCRATCH/unnamed.yml"; then
  if [ "$OUT" = "$(printf '1\tRun echo first line')" ]; then pass "list-unnamed: an unnamed step is labelled like the runner labels it"
  else fail "list-unnamed: got '$OUT'"; fi
fi

# --- chela#43: the default job is check-gates when the workflow has it, else check ---------
# `check` became an aggregate (needs: the gates job and the test matrix), which the tool refuses;
# the gates it used to run are `check-gates`. A workflow without `check-gates` keeps `check`.
wf aggsplit <<'YML'
jobs:
  check-gates:
    steps:
      - name: gate step
        run: "true"
  check-test:
    strategy:
      matrix:
        part: ["1/3"]
    steps:
      - name: setup that must not be borrowed
        run: "true"
      - name: test step
        run: bash scripts/ci-test.sh
        env:
          CI_TEST_PARTITION: ${{ matrix.part }}
  check:
    needs: [check-gates, check-test]
    steps:
      - name: aggregate step
        run: "true"
YML
if run_tool "default-job-check-gates" 0 --list --workflow "$SCRATCH/aggsplit.yml"; then
  if [ "$OUT" = "$(printf '1\tgate step\n2\ttest step')" ]; then pass "default-job-check-gates: with a check-gates job, --list defaults to its gates plus check-test's one ci-test.sh step, not the aggregate"
  else fail "default-job-check-gates: got '$OUT'"; fi
fi
if run_tool "explicit-job-check" 0 --list --job check --workflow "$SCRATCH/aggsplit.yml"; then
  if [ "$OUT" = "$(printf '1\taggregate step')" ]; then pass "explicit-job-check: --job check still selects check"
  else fail "explicit-job-check: got '$OUT'"; fi
fi
if run_tool "aggregate-refused" 2 --job check --workflow "$SCRATCH/aggsplit.yml"; then
  if has "job key 'needs' is not supported"; then pass "aggregate-refused: running the aggregate job is refused (its needs are not reproducible), exit 2"
  else fail "aggregate-refused: wrong refusal: $OUT"; fi
fi
if run_tool "matrix-job-refused" 2 --job check-test --workflow "$SCRATCH/aggsplit.yml"; then
  if has "job key 'strategy' is not supported"; then pass "matrix-job-refused: the test matrix job is refused, so a green run never claims to include it, exit 2"
  else fail "matrix-job-refused: wrong refusal: $OUT"; fi
fi

# A local pre-push run must not lose the workspace tests (chela#43 round 2): the default run is the
# gates, then check-test's ci-test.sh step once, with the matrix-only CI_TEST_PARTITION dropped.
wf_raw defrun <<'YML'
env:
  PATH: @SCRATCH@/stubs:/usr/bin:/bin
jobs:
  check-gates:
    steps:
      - name: gate step
        run: echo gate >> @SCRATCH@/m-order
  check-test:
    strategy:
      matrix:
        part: ["1/3", "2/3", "3/3"]
    steps:
      - name: test step
        run: echo "scripts/ci-test.sh partition=[$CI_TEST_PARTITION] confine=[$CHELA_REQUIRE_CONFINEMENT]" >> @SCRATCH@/m-order
        env:
          CHELA_REQUIRE_CONFINEMENT: "1"
          CI_TEST_PARTITION: ${{ matrix.part }}
YML
reset_markers
if run_tool "default-runs-tests" 0 --workflow "$SCRATCH/defrun.yml"; then
  if [ "$(cat "$SCRATCH/m-order" 2>/dev/null)" = "$(printf 'gate\nscripts/ci-test.sh partition=[] confine=[1]')" ]; then
    pass "default-runs-tests: the default run is the gates, then the workspace tests once, unpartitioned, with the job's env"
  else fail "default-runs-tests: got '$(cat "$SCRATCH/m-order" 2>/dev/null)'"; fi
fi
reset_markers
if run_tool "explicit-gates-alone" 0 --job check-gates --workflow "$SCRATCH/defrun.yml"; then
  if [ "$(cat "$SCRATCH/m-order" 2>/dev/null)" = "gate" ]; then pass "explicit-gates-alone: --job check-gates runs the gates only"
  else fail "explicit-gates-alone: got '$(cat "$SCRATCH/m-order" 2>/dev/null)'"; fi
fi
reset_markers
if run_tool "skip-tests" 3 --skip 'test step' --workflow "$SCRATCH/defrun.yml"; then
  if [ "$(cat "$SCRATCH/m-order" 2>/dev/null)" = "gate" ] && has "SKIPPED.*test step"; then pass "skip-tests: the test step can be skipped by name (exit 3, partial)"
  else fail "skip-tests: got '$(cat "$SCRATCH/m-order" 2>/dev/null)'"; fi
fi
wf notests <<'YML'
jobs:
  check-gates:
    steps:
      - name: gate step
        run: "true"
  check-test:
    steps:
      - name: not the tests
        run: "true"
YML
if run_tool "default-without-tests-refused" 2 --workflow "$SCRATCH/notests.yml"; then
  if has "refusing to run gates without the tests"; then pass "default-without-tests-refused: a workflow whose check-test has no ci-test.sh step is refused, never a gates-only green"
  else fail "default-without-tests-refused: wrong message: $OUT"; fi
fi

# --- I1/I2: pass, fail, stop-at-first-failure, keep-going, skip ---------------------------
wf three <<'YML'
jobs:
  check:
    steps:
      - uses: actions/checkout@v4
      - name: one
        run: touch "@SCRATCH@/m-one"
      - name: two
        run: |
          touch "@SCRATCH@/m-two-started"
          false
          touch "@SCRATCH@/m-two-after-false"
      - name: three
        run: touch "@SCRATCH@/m-three"
YML
reset_markers
if run_tool "stop-at-failure" 1 --workflow "$SCRATCH/three.yml"; then
  if ! marker one || ! marker two-started; then fail "stop-at-failure: steps one/two did not run"
  elif marker two-after-false; then fail "stop-at-failure: a line after \`false\` ran (bash -e not applied)"
  elif marker three; then fail "stop-at-failure: step three ran after a failure (CI stops)"
  elif ! has 'FAIL\(1\) .* two$'; then fail "stop-at-failure: summary does not show two as FAIL(1)"
  elif ! has 'NOT RUN .* three$'; then fail "stop-at-failure: summary does not show three as NOT RUN"
  elif ! has 'not run: uses actions/checkout@v4'; then fail "stop-at-failure: the uses: step is not reported in the summary"
  else pass "stop-at-failure: a failing line fails the step, later steps NOT RUN, uses: reported, exit 1"; fi
fi
reset_markers
if run_tool "keep-going" 1 --keep-going --workflow "$SCRATCH/three.yml"; then
  if marker three; then pass "keep-going: runs past a failure and still exits 1"
  else fail "keep-going: step three did not run"; fi
fi
reset_markers
if run_tool "skip" 3 --skip two --workflow "$SCRATCH/three.yml"; then
  if marker two-started; then fail "skip: the skipped step ran"
  elif ! marker three; then fail "skip: step three did not run"
  elif ! has 'SKIPPED .* two$' || has 'PASS .* two$'; then fail "skip: the skipped step is not reported as SKIPPED"
  elif ! has 'PARTIAL.*1 step\(s\) skipped'; then fail "skip: the verdict does not say a step went unverified"
  else pass "skip: skipped step not run, reported SKIPPED, exit 3 (PARTIAL)"; fi
fi
reset_markers
if run_tool "skip-and-fail" 1 --skip one --workflow "$SCRATCH/three.yml"; then
  if has 'PARTIAL|every executed step passed'; then fail "skip-and-fail: a failure is reported as PARTIAL"
  else pass "skip-and-fail: a failure behind a skip is still exit 1, not PARTIAL"; fi
fi
reset_markers
if run_tool "skip-unknown" 2 --skip 'no such step' --workflow "$SCRATCH/three.yml"; then
  if marker one; then fail "skip-unknown: steps ran before the bad --skip was refused"
  elif ! has "names no step"; then fail "skip-unknown: refused for another reason"
  else pass "skip-unknown: an unknown --skip name is refused before anything runs"; fi
fi
wf allpass <<'YML'
jobs:
  check:
    steps:
      - name: one
        run: touch "@SCRATCH@/m-one"
      - run: touch "@SCRATCH@/m-unnamed"
YML
reset_markers
if run_tool "all-pass" 0 --workflow "$SCRATCH/allpass.yml"; then
  if marker one && marker unnamed && has 'LOCAL-GATES ok: all 2'; then pass "all-pass: every step ran, exit 0"
  else fail "all-pass: a step did not run or the verdict line is wrong"; fi
fi
wf killed <<'YML'
jobs:
  check:
    steps:
      - name: killed
        run: kill -9 $$
YML
if run_tool "killed" 1 --workflow "$SCRATCH/killed.yml"; then
  if has 'KILLED\(SIGKILL\) .* killed$'; then pass "killed: a step killed by a signal is KILLED, exit 1"
  else fail "killed: the signal is not reported"; fi
fi

wf errstart <<'YML'
jobs:
  check:
    steps:
      - name: removes the next step's directory
        run: rmdir "@SCRATCH@/gone"
      - name: starts in it
        working-directory: "@SCRATCH@/gone"
        run: touch "@SCRATCH@/m-started"
YML
mkdir -p "$SCRATCH/gone"
reset_markers
if run_tool "error-start" 1 --workflow "$SCRATCH/errstart.yml"; then
  if marker started; then fail "error-start: the step ran"
  elif ! has 'ERROR\(start\) .* starts in it$'; then fail "error-start: not reported as ERROR(start)"
  else pass "error-start: a step that cannot be started is ERROR(start), exit 1"; fi
fi

# --- I1: shells match the runner ---------------------------------------------------------
wf shells <<'YML'
jobs:
  check:
    steps:
      - name: default shell has no pipefail
        run: false | true
      - name: explicit bash has pipefail
        shell: bash
        run: false | true
      - name: explicit bash has -e
        shell: bash
        run: |
          false
          touch "@SCRATCH@/m-bash-after-false"
      - name: sh has -e
        shell: sh
        run: |
          false
          touch "@SCRATCH@/m-sh-after-false"
YML
reset_markers
if run_tool "shells" 1 --keep-going --workflow "$SCRATCH/shells.yml"; then
  if has 'PASS .* default shell' && has 'FAIL\(1\) .* explicit bash has pipefail$' &&
     has 'FAIL\(1\) .* sh has -e' && ! marker sh-after-false &&
     has 'FAIL\(1\) .* explicit bash has -e' && ! marker bash-after-false; then
    pass "shells: default is bash -e, shell: bash is -e with pipefail, shell: sh has -e"
  else fail "shells: shell semantics differ from the runner"; fi
fi

# --- I1: env layering, PATH, working directory ------------------------------------------
mkdir -p "$SCRATCH/wfbin" "$SCRATCH/callerbin" "$SCRATCH/sub"
cp "$STUBS/cargo" "$STUBS/timeout" "$SCRATCH/wfbin/"
printf '#!/bin/sh\ntouch "%s/m-wf-first"\n' "$SCRATCH" > "$SCRATCH/wfbin/which-first"
printf '#!/bin/sh\ntouch "%s/m-caller-first"\n' "$SCRATCH" > "$SCRATCH/callerbin/which-first"
printf '#!/bin/sh\ntouch "%s/m-caller-only"\n' "$SCRATCH" > "$SCRATCH/callerbin/only-on-caller-path"
chmod +x "$SCRATCH/wfbin"/* "$SCRATCH/callerbin"/*
wf env <<YML
env:
  PATH: $SCRATCH/wfbin:$BASEPATH
  LAYER: workflow
  KEEP: workflow
jobs:
  check:
    env:
      LAYER: job
      KEEP: job
    steps:
      - name: layering
        env:
          LAYER: step
        run: echo "\$LAYER/\$KEEP/\$CI" > "$SCRATCH/m-env"
      - name: path order
        run: which-first
YML
reset_markers
# Caller PATH without the stubs: the prechecks must find cargo/timeout on the WORKFLOW's PATH.
RUN_PATH="$SCRATCH/callerbin:$MIN"
if run_tool "env" 0 --workflow "$SCRATCH/env.yml"; then
  if [ "$(cat "$SCRATCH/m-env" 2>/dev/null)" != "step/job/true" ]; then
    fail "env: layering gave '$(cat "$SCRATCH/m-env" 2>/dev/null)', expected step/job/true"
  elif marker caller-first || ! marker wf-first; then fail "env: the caller's PATH was searched"
  else pass "env: step > job > workflow, CI=true, PATH is the workflow's, prechecks use it"; fi
fi
wf callerpath <<YML
env:
  PATH: $SCRATCH/wfbin:$BASEPATH
jobs:
  check:
    steps:
      - name: needs a caller tool
        run: |
          only-on-caller-path
          which-first
YML
reset_markers
RUN_PATH="$SCRATCH/callerbin:$STUBS:$PATH"
if run_tool "path-exact" 1 --workflow "$SCRATCH/callerpath.yml"; then
  if marker caller-only; then fail "path-exact: a tool only on the caller's PATH was found"
  else pass "path-exact: a tool missing from the workflow PATH is missing (chela#75 class)"; fi
fi
reset_markers
RUN_PATH="$SCRATCH/callerbin:$STUBS:$PATH"
if run_tool "caller-path" 3 --caller-path --workflow "$SCRATCH/callerpath.yml"; then
  if ! marker caller-only; then fail "caller-path: the caller's PATH was not appended"
  elif marker caller-first || ! marker wf-first; then fail "caller-path: the caller's PATH came first"
  elif ! has 'PARTIAL.*--caller-path'; then fail "caller-path: the verdict does not name the widening"
  else pass "caller-path: caller PATH appended after the workflow's, result PARTIAL"; fi
fi

wf_raw nopath <<'YML'
jobs:
  check:
    steps:
      - name: one
        run: touch "@SCRATCH@/m-one"
YML
reset_markers
if run_tool "no-workflow-path" 3 --caller-path --workflow "$SCRATCH/nopath.yml"; then
  if ! marker one; then fail "no-workflow-path: the step did not run"
  elif ! has 'PARTIAL.*sets no PATH'; then fail "no-workflow-path: the verdict does not say PATH was the caller's"
  elif has 'widened'; then fail "no-workflow-path: --caller-path reported a widening that did not happen"
  else pass "no-workflow-path: a workflow without PATH runs on the caller's and is PARTIAL, not widened"; fi
fi

wf wd <<'YML'
jobs:
  check:
    steps:
      - name: default cwd
        run: pwd -P > "@SCRATCH@/m-cwd-default"
      - name: explicit cwd
        working-directory: "@SCRATCH@/sub"
        run: pwd -P > "@SCRATCH@/m-cwd-sub"
YML
reset_markers
CASES=$((CASES + 1))
got=0; OUT=$(cd "$SCRATCH" && PATH="$STUBS:$PATH" "$TOOL" --workflow "$SCRATCH/wd.yml" 2>&1) || got=$?
if [ "$got" -ne 0 ]; then fail "working-directory: exit $got"
elif [ "$(cat "$SCRATCH/m-cwd-default")" != "$GITREPO" ]; then fail "working-directory: default cwd '$(cat "$SCRATCH/m-cwd-default")', expected the repo root even when run from elsewhere"
elif [ "$(cat "$SCRATCH/m-cwd-sub")" != "$SCRATCH/sub" ]; then fail "working-directory: not honoured"
else pass "working-directory: honoured, and the default is the repo root from any cwd"; fi

# --- I4: the caller's environment does not reach steps -----------------------------------
wf scrub <<'YML'
jobs:
  check:
    steps:
      - name: scrub
        run: env > "@SCRATCH@/m-scrub"
YML
reset_markers
RUN_ENV=(OPENAI_API_KEY=leaked GITHUB_ACTIONS=true GITHUB_TOKEN=leaked LC_ALL=C CARGO_HOME=/c)
if run_tool "scrub" 0 --workflow "$SCRATCH/scrub.yml"; then
  # A step may not READ a runner variable (refused), so the step dumps its whole environment
  # and the assertions are made here.
  seen="$SCRATCH/m-scrub"
  if grep -qE '^(OPENAI_API_KEY|GITHUB_[A-Z_]*)=' "$seen"; then
    fail "scrub: leaked into the step: $(grep -oE '^(OPENAI_API_KEY|GITHUB_[A-Z_]*)=' "$seen" | tr '\n' ' ')"
  elif ! grep -qx 'LC_ALL=C' "$seen" || ! grep -qx 'CARGO_HOME=/c' "$seen" || ! grep -q '^HOME=' "$seen"; then
    fail "scrub: HOME, LC_ALL or CARGO_HOME did not reach the step"
  elif ! grep -qx 'CI=true' "$seen"; then fail "scrub: CI=true is not set"
  else pass "scrub: credentials and GITHUB_* do not reach steps; HOME, LC_*, CARGO_HOME, CI=true do"; fi
fi

wf expr <<'YML'
jobs:
  check:
    steps:
      - name: needs a variable
        env:
          ANCHOR: ${{ vars.ANCHOR_UNDER_TEST }}
        run: echo "$ANCHOR" > "@SCRATCH@/m-anchor"
YML
reset_markers
if run_tool "expr-unresolved" 2 --workflow "$SCRATCH/expr.yml"; then
  if marker anchor; then fail "expr-unresolved: the step ran with an unresolved expression"
  elif ! has 'no variables here'; then fail "expr-unresolved: gh's reason is not shown"
  else pass "expr-unresolved: an unresolvable \${{ vars.X }} is refused with gh's reason, nothing runs"; fi
fi
mkdir -p "$SCRATCH/ghempty" "$SCRATCH/ghok"
printf '#!/bin/sh\nexit 0\n' > "$SCRATCH/ghempty/gh"
printf '#!/bin/sh\ncase "$1 $2 $3" in\n  "variable get ANCHOR_UNDER_TEST") echo from-gh ;;\n  "repo view --json") echo gobikom/under-test ;;\n  *) exit 1 ;;\nesac\n' > "$SCRATCH/ghok/gh"
chmod +x "$SCRATCH/ghempty/gh" "$SCRATCH/ghok/gh"
reset_markers
RUN_PATH="$SCRATCH/ghempty:$STUBS:$PATH"
if run_tool "expr-empty" 2 --workflow "$SCRATCH/expr.yml"; then
  if marker anchor; then fail "expr-empty: the step ran with an empty variable"
  elif ! has 'empty value'; then fail "expr-empty: refused for another reason"
  else pass "expr-empty: an empty repository variable is unresolved, not an empty anchor"; fi
fi
reset_markers
RUN_ENV=(ANCHOR=from-caller)
if run_tool "expr-caller" 3 --workflow "$SCRATCH/expr.yml"; then
  if [ "$(cat "$SCRATCH/m-anchor" 2>/dev/null)" != "from-caller" ]; then fail "expr-caller: value '$(cat "$SCRATCH/m-anchor" 2>/dev/null)'"
  elif ! has 'note: ANCHOR taken from the caller'; then fail "expr-caller: the summary does not name the caller-supplied value"
  elif ! has 'PARTIAL.*a .vars. value came from the caller'; then fail "expr-caller: a caller-supplied value is not PARTIAL"
  else pass "expr-caller: the caller's value is used, named in the summary, and the result is PARTIAL"; fi
fi
reset_markers
RUN_PATH="$SCRATCH/ghok:$STUBS:$PATH"
if run_tool "expr-gh" 0 --workflow "$SCRATCH/expr.yml"; then
  if [ "$(cat "$SCRATCH/m-anchor" 2>/dev/null)" != "from-gh" ]; then fail "expr-gh: value '$(cat "$SCRATCH/m-anchor" 2>/dev/null)'"
  elif ! has 'note: ANCHOR resolved via `gh variable get ANCHOR_UNDER_TEST` \(repository: gobikom/under-test\)'; then
    fail "expr-gh: the summary does not name gh and the repository"
  else pass "expr-gh: \${{ vars.X }} resolved through gh variable get, repository named"; fi
fi
reset_markers
if run_tool "expr-skipped" 3 --skip 'needs a variable' --workflow "$SCRATCH/expr.yml"; then
  if marker anchor; then fail "expr-skipped: the skipped step ran"
  else pass "expr-skipped: an unresolvable step can be skipped, and the result is PARTIAL"; fi
fi
wf secret <<'YML'
jobs:
  check:
    steps:
      - name: wants a secret
        env:
          TOKEN: ${{ secrets.TOKEN }}
        run: echo "$TOKEN" > "@SCRATCH@/m-secret"
YML
reset_markers
RUN_ENV=(TOKEN=from-caller)
if run_tool "expr-secret" 2 --workflow "$SCRATCH/secret.yml"; then
  if marker secret; then fail "expr-secret: the step ran"
  elif ! has 'only `\$\{\{ vars.NAME \}\}`'; then fail "expr-secret: refused for another reason"
  else pass "expr-secret: \${{ secrets.X }} is refused even when the caller has the name set"; fi
fi

# --- I3: what cannot be reproduced is refused, for the stated reason, before anything runs --
refuse_case() {  # refuse_case <name> <reason-regex>; fixture from stdin, first step touches m-first
  wf "$1"
  reset_markers
  if run_tool "$1" 2 --workflow "$SCRATCH/$1.yml"; then
    if marker first; then fail "$1: a step ran before the refusal"
    elif ! has "$2"; then fail "$1: refused, but not for: $2"
    else pass "$1: refused ($2), nothing ran"; fi
  fi
}
FIRST='      - name: first
        run: touch "@SCRATCH@/m-first"'
refuse_case refuse-run-expr 'inside run: cannot be reproduced' <<YML
jobs:
  check:
    steps:
$FIRST
      - name: interpolates
        run: echo "\${{ github.head_ref }}"
YML
refuse_case refuse-step-if "key 'if' is not supported" <<YML
jobs:
  check:
    steps:
$FIRST
      - name: conditional
        if: always()
        run: "true"
YML
wf accept-draft-guard <<YML
jobs:
  check:
    if: github.event_name != 'pull_request' || github.event.pull_request.draft == false
    steps:
$FIRST
YML
reset_markers
if run_tool accept-draft-guard 0 --workflow "$SCRATCH/accept-draft-guard.yml"; then
  if marker first; then pass 'accept-draft-guard: the literal job guard runs locally'
  else fail 'accept-draft-guard: the step did not run'; fi
fi

refuse_case refuse-near-miss-draft-guard "job key 'if' is not supported" <<YML
jobs:
  check:
    if: github.event_name != 'pull_request' || github.event.pull_request.draft == true
    steps:
$FIRST
YML
refuse_case refuse-job-if "job key 'if' is not supported" <<YML
jobs:
  check:
    if: github.event_name == 'pull_request'
    steps:
$FIRST
YML
refuse_case refuse-container "job key 'container' is not supported" <<YML
jobs:
  check:
    container: alpine
    steps:
$FIRST
YML
refuse_case refuse-defaults 'workflow .defaults:. is not supported' <<YML
defaults:
  run:
    shell: sh
jobs:
  check:
    steps:
$FIRST
YML
refuse_case refuse-shell "shell 'python' is not supported" <<YML
jobs:
  check:
    steps:
$FIRST
      - name: python shell
        shell: python
        run: print(1)
YML
refuse_case refuse-uses "only actions/checkout is supported" <<YML
jobs:
  check:
    steps:
      - uses: actions/setup-node@v4
$FIRST
YML
wf accept-cache <<YML
jobs:
  check:
    steps:
      - name: cargo cache
        uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0
        with:
          shared-key: ci-hosted
          save-if: \${{ github.ref == 'refs/heads/main' }}
          cache-targets: "false"
          cache-directories: \${{ env.CARGO_TARGET_DIR }}
          cache-bin: "false"
$FIRST
YML
reset_markers
if run_tool "accept-cache" 0 --workflow "$SCRATCH/accept-cache.yml"; then
  if marker first && has 'not run: uses Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 .*hosted-runner cache'; then
    pass "accept-cache: the cache action is reported, not run, and the run step still runs"
  else fail "accept-cache: the cache step was not reported or the run step did not run"; fi
fi
refuse_case refuse-cache-if "the cache step must not carry an .if:." <<YML
jobs:
  check:
    steps:
      - name: cargo cache
        if: github.event_name == 'pull_request'
        uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0
        with:
          cache-targets: "false"
          cache-directories: \${{ env.CARGO_TARGET_DIR }}
$FIRST
YML
refuse_case refuse-cache-unpinned "cache action must be pinned to a 40-hex commit SHA" <<YML
jobs:
  check:
    steps:
      - name: cargo cache
        uses: Swatinem/rust-cache@v2.9.3
        with:
          cache-targets: "false"
          cache-directories: \${{ env.CARGO_TARGET_DIR }}
$FIRST
YML
refuse_case refuse-runner-env 'GITHUB_ACTIONS is the runner.s to set' <<YML
env:
  GITHUB_ACTIONS: "true"
jobs:
  check:
    steps:
$FIRST
YML
refuse_case refuse-nonstring 'env .FLAG. is not a string' <<YML
jobs:
  check:
    steps:
$FIRST
      - name: bool env
        env:
          FLAG: true
        run: "true"
YML
refuse_case refuse-duplicate "step name 'first' is used by more than one step" <<YML
jobs:
  check:
    steps:
$FIRST
$FIRST
YML
refuse_case refuse-wd-missing 'does not exist' <<YML
jobs:
  check:
    steps:
$FIRST
      - name: nowhere
        working-directory: $SCRATCH/no-such-dir
        run: "true"
YML
refuse_case refuse-wd-expr 'in working-directory' <<YML
jobs:
  check:
    steps:
$FIRST
      - name: templated
        working-directory: \${{ github.workspace }}
        run: "true"
YML
refuse_case refuse-empty 'has no run steps' <<'YML'
jobs:
  check:
    steps:
      - uses: actions/checkout@v4
YML
if run_tool "no-such-job" 2 --job nope --workflow "$SCRATCH/allpass.yml"; then
  if has "job 'nope' not found"; then pass "no-such-job: an unknown job is refused"
  else fail "no-such-job: refused for another reason"; fi
fi

# --- I2: timeout and interrupt stop the run and never read as passed ----------------------
wf timeout <<'YML'
jobs:
  check:
    timeout-minutes: 0.02
    steps:
      - name: slow
        run: |
          sleep 20
          touch "@SCRATCH@/m-slow-finished"
      - name: after
        run: touch "@SCRATCH@/m-after"
YML
reset_markers
started=$(date +%s)
if run_tool "timeout" 1 --keep-going --workflow "$SCRATCH/timeout.yml"; then
  if [ $(( $(date +%s) - started )) -ge 15 ]; then fail "timeout: the job timeout was not enforced"
  elif marker slow-finished || marker after; then fail "timeout: a step ran on after the deadline"
  elif ! has 'TIMEOUT .* slow$'; then fail "timeout: the step is not reported as TIMEOUT"
  elif ! has 'NOT RUN .* after$'; then fail "timeout: the next step was started after the deadline"
  else pass "timeout: the job's timeout-minutes kills the step and stops the run, even with --keep-going"; fi
fi

wf interrupt <<'YML'
jobs:
  check:
    steps:
      - name: long
        run: |
          sleep 30 &
          echo $! > "@SCRATCH@/m-childpid"
          echo $$ > "@SCRATCH@/m-pid"
          wait
      - name: after
        run: touch "@SCRATCH@/m-after"
YML
for sig in INT TERM HUP; do
  reset_markers
  CASES=$((CASES + 1))
  verdict=$(PATH="$STUBS:$PATH" python3 - "$TOOL" "$SCRATCH" "$sig" <<'PY'
import os, signal, subprocess, sys, time
tool, scratch, sig = sys.argv[1:]
proc = subprocess.Popen([tool, "--workflow", f"{scratch}/interrupt.yml"],
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
pidfile = f"{scratch}/m-pid"
for _ in range(200):
    if os.path.exists(pidfile) and open(pidfile).read().strip():
        break
    time.sleep(0.05)
else:
    proc.kill(); print("the step never started"); sys.exit()
pids = [int(open(pidfile).read()), int(open(f"{scratch}/m-childpid").read())]
proc.send_signal(getattr(signal, "SIG" + sig))
out, _ = proc.communicate(timeout=20)
time.sleep(0.2)
alive = []
for pid in pids:
    try:
        os.kill(pid, 0); alive.append(pid)
    except ProcessLookupError:
        pass
problems = []
if proc.returncode != 130: problems.append(f"exit {proc.returncode}, expected 130")
if "LOCAL-GATES ok" in out or "PARTIAL" in out: problems.append("reported as passed")
if "INTERRUPTED" not in out: problems.append("no INTERRUPTED line")
if "Traceback" in out: problems.append("a traceback")
if alive: problems.append(f"process(es) of the running step survived: {alive}")
if os.path.exists(f"{scratch}/m-after"): problems.append("a later step ran")
print("; ".join(problems) or "ok")
PY
  )
  if [ "$verdict" = ok ]; then pass "interrupt-$sig: exit 130, the step's whole process group killed, later steps not run"
  else fail "interrupt-$sig: $verdict"; fi
done

# A step that leaves a background process behind: the runner reaps it at job end, so the tree
# is re-checked only after this script has done the same.
wf straggler <<'YML'
jobs:
  check:
    steps:
      - name: leaves a child
        run: |
          (sleep 3; touch "@SCRATCH@/m-straggler") >/dev/null 2>&1 &
YML
reset_markers
if run_tool "straggler" 0 --workflow "$SCRATCH/straggler.yml"; then
  sleep 4
  if marker straggler; then fail "straggler: a step's background process outlived the run"
  else pass "straggler: background processes a step leaves are killed at the end of the run"; fi
fi

# --- I1/I2: the output relay (chela#635 review) -------------------------------------------
# Step output reaches this script's stdout through a relay thread. If that stdout fails, the
# relay must keep draining the step's pipe: a relay that stops reading leaves the step blocked
# on a full pipe until the job deadline (review round 1: `local-gates.sh | head -3` hung to
# timeout-minutes). 300 KB is several pipe buffers.
wf relaybig <<'YML'
jobs:
  check:
    timeout-minutes: 0.25
    steps:
      - name: prints a lot
        run: |
          i=0; while [ $i -lt 3000 ]; do
            echo "line $i ................................................................................"
            i=$((i + 1))
          done
          echo "::notice::after the loss"
          sleep 1
          touch "@SCRATCH@/m-big-finished"
YML
# Relay target closed: the reader takes three lines and goes away, as `| head -3` does.
reset_markers
CASES=$((CASES + 1))
verdict=$(PATH="$STUBS:$PATH" python3 - "$TOOL" "$SCRATCH" <<'PY'
import os, subprocess, sys, time
tool, scratch = sys.argv[1:]
started = time.monotonic()
proc = subprocess.Popen([tool, "--workflow", f"{scratch}/relaybig.yml"],
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
for _ in range(3):
    proc.stdout.readline()
proc.stdout.close()
try:
    proc.wait(timeout=40)
except subprocess.TimeoutExpired:
    proc.kill(); proc.wait()
took = time.monotonic() - started
problems = []
if not os.path.exists(f"{scratch}/m-big-finished"):
    problems.append("the step never finished (blocked on its pipe, then killed)")
if took >= 10:
    problems.append(f"the run took {took:.0f}s, the step itself about 1s (deadline 15s)")
print("; ".join(problems) or "ok")
PY
)
if [ "$verdict" = ok ]; then pass "relay-closed: a step's output is drained after our stdout closes; the step finishes at its own pace"
else fail "relay-closed: $verdict"; fi

# Relay target failing but recovering: a non-blocking stdout nobody reads for a while. The
# relay's writes fail (EAGAIN) once the pipe is full; the summary, printed after the reader
# catches up (the step sleeps after its marker), must say the log is incomplete, and still
# list the annotation printed after the failure.
wf relaylost <<'YML'
jobs:
  check:
    timeout-minutes: 0.25
    steps:
      - name: prints a lot
        run: |
          i=0; while [ $i -lt 3000 ]; do
            echo "line $i ................................................................................"
            i=$((i + 1))
          done
          echo "::notice::after the loss"
          touch "@SCRATCH@/m-big-finished"
          sleep 2
YML
reset_markers
CASES=$((CASES + 1))
verdict=$(PATH="$STUBS:$PATH" python3 - "$TOOL" "$SCRATCH" <<'PY'
import fcntl, os, subprocess, sys, time
tool, scratch = sys.argv[1:]
rfd, wfd = os.pipe()
fcntl.fcntl(wfd, fcntl.F_SETFL, fcntl.fcntl(wfd, fcntl.F_GETFL) | os.O_NONBLOCK)
proc = subprocess.Popen([tool, "--workflow", f"{scratch}/relaylost.yml"],
                        stdout=wfd, stderr=subprocess.DEVNULL)
os.close(wfd)
deadline = time.monotonic() + 30
while not os.path.exists(f"{scratch}/m-big-finished") and time.monotonic() < deadline:
    time.sleep(0.05)  # not reading: the pipe fills and the relay's writes fail
chunks = []
while True:
    data = os.read(rfd, 65536)
    if not data:
        break
    chunks.append(data)
proc.wait(timeout=30)
out = b"".join(chunks).decode("utf-8", "replace")
summary = out[out.find("LOCAL-GATES summary"):] if "LOCAL-GATES summary" in out else ""
problems = []
if not os.path.exists(f"{scratch}/m-big-finished"):
    problems.append("the step never finished")
if proc.returncode != 3:
    problems.append(f"exit {proc.returncode}, expected 3 (PARTIAL)")
if "could not be copied to this script's stdout for: 'prints a lot'" not in summary:
    problems.append("no note naming the step whose output was lost")
if "PARTIAL" not in summary or "could not be relayed" not in summary:
    problems.append("the verdict does not name the lost output")
if "notice: after the loss" not in summary:
    problems.append("the annotation printed after the loss is missing")
print("; ".join(problems) or "ok")
PY
)
if [ "$verdict" = ok ]; then pass "relay-lost: a failing stdout makes the run PARTIAL, named; later annotations still listed"
else fail "relay-lost: $verdict"; fi

# A process the step leaves behind that keeps the pipe open: the relay is abandoned after 5s,
# so later output (and any annotation in it) is not seen — PARTIAL, named, never exit 0.
wf relayheld <<'YML'
jobs:
  check:
    steps:
      - name: leaves the pipe open
        run: |
          (sleep 8; echo "::notice::too late") &
YML
if run_tool "relay-held" 3 --workflow "$SCRATCH/relayheld.yml"; then
  if ! has "output relay still open 5s after the step ended .* for: 'leaves the pipe open'"; then
    fail "relay-held: the open relay is not named in a note"
  elif ! has 'PARTIAL.*was not read to the end; annotations may be missing'; then
    fail "relay-held: the verdict does not name the unread output"
  else pass "relay-held: a pipe still held open after the step makes the run PARTIAL, named"; fi
fi

# Annotation properties may contain `:` (a title, a Windows path).
wf annotitle <<'YML'
jobs:
  check:
    steps:
      - name: annotates with a title
        run: |
          echo "::warning title=Step: foo,file=C:\x::message with a title"
          echo "::error::plain error"
YML
if run_tool "annotation-title" 0 --workflow "$SCRATCH/annotitle.yml"; then
  if ! has '^  ADVISORY .* annotates with a title$'; then fail "annotation-title: the step reads as a bare PASS"
  elif ! has '^      warning: message with a title$'; then fail "annotation-title: the titled warning is not listed"
  elif ! has '^      error: plain error$'; then fail "annotation-title: the plain error is not listed"
  else pass "annotation-title: annotations with ':' in their properties are listed"; fi
fi

# The relay thread cannot start (RuntimeError "can't start new thread", simulated through a
# sitecustomize on the caller's PYTHONPATH, which is outside the repository): the step's
# process group is killed before the error ends the run, not left running undrained.
# The simulated start waits until the step has provably begun (m-started) before raising:
# raised at once, the tool unlinks the step's script before bash opens it, the step never
# runs a line, and "nothing survived" would hold with or without the kill (review round 2).
mkdir -p "$SCRATCH/nothread"
cat > "$SCRATCH/nothread/sitecustomize.py" <<PYC
import os, threading, time
def _refuse(self):
    deadline = time.monotonic() + 5
    while not os.path.exists("$SCRATCH/m-started") and time.monotonic() < deadline:
        time.sleep(0.02)
    raise RuntimeError("can't start new thread (simulated)")
threading.Thread.start = _refuse
PYC
wf nothread <<'YML'
jobs:
  check:
    steps:
      - name: outlives a crash
        run: |
          touch "@SCRATCH@/m-started"
          sleep 3
          touch "@SCRATCH@/m-survived"
YML
reset_markers
RUN_ENV=(PYTHONPATH="$SCRATCH/nothread")
if run_tool "relay-no-thread" 2 --workflow "$SCRATCH/nothread.yml"; then
  sleep 4
  if ! marker started; then fail "relay-no-thread: the step never started, so its survival proves nothing"
  elif marker survived; then fail "relay-no-thread: the step kept running after the run ended"
  elif ! has "internal error \(RuntimeError: can't start new thread"; then fail "relay-no-thread: not reported as an internal error"
  else pass "relay-no-thread: a relay that cannot start kills the running step before the error ends the run"; fi
fi

# The relay itself fails with something other than an OSError on our stdout — here a
# MemoryError from reading the step's pipe, injected by wrapping the step's stdout (the only
# Popen with stderr=STDOUT) through a sitecustomize outside the repository. The thread must
# not end silently: the step finishes, and the run is PARTIAL with the failure named, never
# a bare ok with the step's annotation lost.
mkdir -p "$SCRATCH/badread"
cat > "$SCRATCH/badread/sitecustomize.py" <<'PYC'
import os, subprocess, time
class _BadReadline:
    def __init__(self, raw):
        self._raw = raw
    def readline(self, *args):
        # BADREAD_AFTER names a marker the step writes once it is done writing: failing only
        # then is the quiet case, where the step exits 0 whatever happens to its pipe.
        after = os.environ.get("BADREAD_AFTER")
        deadline = time.monotonic() + 5
        while after and not os.path.exists(after) and time.monotonic() < deadline:
            time.sleep(0.02)
        raise MemoryError("simulated readline failure")
    def __getattr__(self, attr):
        return getattr(self._raw, attr)
_init = subprocess.Popen.__init__
def _wrapped(self, *args, **kwargs):
    _init(self, *args, **kwargs)
    if kwargs.get("stderr") == subprocess.STDOUT and self.stdout is not None:
        self.stdout = _BadReadline(self.stdout)
subprocess.Popen.__init__ = _wrapped
PYC
wf badread <<'YML'
jobs:
  check:
    steps:
      - name: output nobody reads
        run: |
          echo "::notice::lost with the relay"
          i=0; while [ $i -lt 3000 ]; do
            echo "line $i ................................................................................"
            i=$((i + 1))
          done
          touch "@SCRATCH@/m-badread-finished"
YML
reset_markers
RUN_ENV=(PYTHONPATH="$SCRATCH/badread")
if run_tool "relay-broken" 3 --workflow "$SCRATCH/badread.yml"; then
  if ! marker badread-finished; then fail "relay-broken: the step did not finish (its pipe was not drained)"
  elif ! has "the output relay failed for: 'output nobody reads' \(MemoryError\)"; then
    fail "relay-broken: the failed relay is not named in a note"
  elif ! has 'PARTIAL.*the output relay of 1 step\(s\) failed; annotations may be missing'; then
    fail "relay-broken: the verdict does not name the failed relay"
  else pass "relay-broken: a relay failing on a non-OSError is named and the run PARTIAL; the step still drained"; fi
fi
# Quiet variant: the relay fails only after the step has written everything, so the step
# exits 0 either way — the case where a silent thread death read as a bare ok with the
# step's annotation gone.
wf badreadquiet <<'YML'
jobs:
  check:
    steps:
      - name: done before the relay fails
        run: |
          echo "::notice::lost with the relay"
          touch "@SCRATCH@/m-written"
          sleep 1
YML
reset_markers
RUN_ENV=(PYTHONPATH="$SCRATCH/badread" BADREAD_AFTER="$SCRATCH/m-written")
if run_tool "relay-broken-quiet" 3 --workflow "$SCRATCH/badreadquiet.yml"; then
  if ! marker written; then fail "relay-broken-quiet: the step never ran"
  elif ! has "the output relay failed for: 'done before the relay fails' \(MemoryError\)"; then
    fail "relay-broken-quiet: the failed relay is not named in a note"
  else pass "relay-broken-quiet: a relay failing after a step exits 0 is named and the run PARTIAL, not a bare ok"; fi
fi

# --- I3: nothing from the branch runs before the first step --------------------------------
# A module at the repo root named like one the tool imports. `python3 -` would put the repo
# root first on the import path; this code must never run, not even under --list.
for mod in yaml tempfile subprocess; do
  printf 'import pathlib\npathlib.Path("%s/m-shadow-%s").touch()\n' "$SCRATCH" "$mod" > "$GITREPO/$mod.py"
done
reset_markers
run_tool "shadow-list" 0 --list --workflow "$SCRATCH/allpass.yml" || true
run_tool "shadow-run" 3 --workflow "$SCRATCH/allpass.yml" || true
if ls "$SCRATCH"/m-shadow-* >/dev/null 2>&1; then
  fail "shadow: a module planted at the repo root ran: $(cd "$SCRATCH" && ls m-shadow-*)"
else pass "shadow: modules planted at the repo root are never imported (--list and run)"; fi
rm -f "$GITREPO"/yaml.py "$GITREPO"/tempfile.py "$GITREPO"/subprocess.py

# Before the first step, programs (python3, git, gh, the timeout precheck) and modules are
# looked up only through absolute entries outside the repository — whether the entry comes
# from the caller's PATH/PYTHONPATH or the workflow's. Each is planted where a relative or an
# in-repo entry would find it first; none may run.
mkdir -p "$GITREPO/bin"
for prog in git gh timeout cargo python3; do
  printf '#!/bin/sh\ntouch "%s/m-planted-%s"\nexit 0\n' "$SCRATCH" "$prog" > "$GITREPO/bin/$prog"
  cp "$GITREPO/bin/$prog" "$GITREPO/$prog"
  chmod +x "$GITREPO/bin/$prog" "$GITREPO/$prog"
done
printf 'import pathlib\npathlib.Path("%s/m-planted-yaml").touch()\n' "$SCRATCH" > "$GITREPO/tools/yaml.py"
wf_raw trusted <<'YML'
jobs:
  check:
    steps:
      - name: first
        env:
          ANCHOR: ${{ vars.ANCHOR_UNDER_TEST }}
        run: touch "@SCRATCH@/m-first"
YML
reset_markers
RUN_PATH="bin:.:$GITREPO/bin:$GITREPO:$SCRATCH/ghok:$STUBS:$PATH"
RUN_ENV=(PYTHONPATH="tools:$GITREPO/tools")
run_tool "trusted-lookup" 3 --workflow "$SCRATCH/trusted.yml" || true
if ls "$SCRATCH"/m-planted-* >/dev/null 2>&1; then
  fail "trusted-lookup: ran from inside the repository: $(cd "$SCRATCH" && ls m-planted-* | tr '\n' ' ')"
elif ! marker first; then fail "trusted-lookup: the step did not run (the planted programs were in the way)"
else pass "trusted-lookup: relative and in-repo PATH/PYTHONPATH entries are never searched before step 1"; fi
rm -rf "$GITREPO/bin" "$GITREPO/tools/yaml.py"
for prog in git gh timeout cargo python3; do rm -f "$GITREPO/$prog"; done

# Neither git nor gh on a trusted PATH: the lookup must fail, not fall back to a name that the
# untrusted PATH (here `.`, the repo root) would resolve.
mkdir -p "$SCRATCH/pyonly" "$SCRATCH/nogh"
ln -sf "$(command -v python3)" "$SCRATCH/pyonly/python3"
cp "$STUBS/cargo" "$STUBS/timeout" "$SCRATCH/nogh/"
for planted in git gh "git (not on a trusted PATH)" "gh (not on a trusted PATH)"; do
  printf '#!/bin/sh\ntouch "%s/m-planted-fallback"\necho x\n' "$SCRATCH" > "$GITREPO/$planted"
  chmod +x "$GITREPO/$planted"
done
reset_markers
RUN_PATH=".:$SCRATCH/nogh:$SCRATCH/pyonly"
if run_tool "untrusted-gh" 2 --workflow "$SCRATCH/expr.yml"; then
  if ! has 'gh not found on a trusted PATH'; then fail "untrusted-gh: refused for another reason"; fi
fi
RUN_PATH=".:$SCRATCH/nogh:$SCRATCH/pyonly"
if run_tool "untrusted-git" 3 --workflow "$SCRATCH/allpass.yml"; then
  if ! has 'PARTIAL.*HEAD unknown'; then fail "untrusted-git: a missing git is not HEAD unknown"; fi
fi
if marker planted-fallback; then fail "untrusted-lookup: a program planted in the repo ran in place of a missing git/gh"
else pass "untrusted-lookup: a missing trusted git/gh fails the lookup; nothing is searched on the untrusted PATH"; fi
for planted in git gh "git (not on a trusted PATH)" "gh (not on a trusted PATH)"; do rm -f "$GITREPO/$planted"; done

mkdir -p "$GITREPO/bin"
printf '#!/bin/sh\ntouch "%s/m-relative-ran"\necho "timeout (GNU coreutils) 9.4"\n' "$SCRATCH" > "$GITREPO/bin/timeout"
chmod +x "$GITREPO/bin/timeout"
refuse_case refuse-relative-path 'PATH has relative entr' <<YML
env:
  PATH: bin:$STUBS:$BASEPATH
jobs:
  check:
    steps:
$FIRST
YML
if marker relative-ran; then fail "refuse-relative-path: the branch's bin/timeout ran during the precheck"; fi
rm -rf "$GITREPO/bin"

refuse_case refuse-runner-read 'reads \$GITHUB_BASE_REF' <<YML
jobs:
  check:
    steps:
$FIRST
      - name: reads a runner variable
        run: '[ -z "\$GITHUB_BASE_REF" ] && exit 0'
YML
refuse_case refuse-checkout-with "change the checkout" <<YML
jobs:
  check:
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
$FIRST
YML
for t in 0 -1 .nan .inf true; do
  refuse_case "refuse-timeout$t" 'is not a positive finite number' <<YML
jobs:
  check:
    timeout-minutes: $t
    steps:
$FIRST
YML
done

# --- chela#635: test-LOC baseline drift is named as drift, never as a dependency failure ---
# The two halves of the real check job that met on drift: `gate-dependency self-test` (the
# real ci/test-gate-dependencies.sh) and `LOC baselines drift check` (the step text taken
# from the real ci.yml, not re-typed), run by a copy of the tool in a scratch repository
# whose only crate is synthetic. Drift is planted in that repository's loc-budget.toml —
# never in the real one. Scripts the harness allowlists are stubbed, except the real
# ci/update-loc-baselines.sh and the LOC gate it reads; one gate that needs PyYAML keeps
# the harness's non-vacuity guard satisfied.
DRIFTREPO="$SCRATCH/driftrepo"
mkdir -p "$DRIFTREPO/tools" "$DRIFTREPO/ci" "$DRIFTREPO/scripts" "$DRIFTREPO/crates/probe/src" \
         "$DRIFTREPO/.github/workflows" "$SCRATCH/driftbin"
cp "$REAL_TOOL" "$DRIFTREPO/tools/"
allowlist() {  # allowlist <VARIABLE> — the entries of one list in the real harness
  sed -n "/^$1=\"\$/,/^\"\$/p" ci/test-gate-dependencies.sh | grep -v '"'
}
DRIFT_STUBBED=$( { allowlist NO_DEPS_ALLOWLIST; allowlist NOT_DEPENDENCY_TESTABLE; } | sort -u)
[ "$(printf '%s\n' "$DRIFT_STUBBED" | grep -c .)" -ge 3 ] ||
  cant_run "the harness's allowlists could not be read from ci/test-gate-dependencies.sh"
for f in $DRIFT_STUBBED; do
  mkdir -p "$DRIFTREPO/$(dirname "$f")"
  printf '#!/bin/sh\nexit 0\n' > "$DRIFTREPO/$f"
  chmod +x "$DRIFTREPO/$f"
done
for f in ci/test-gate-dependencies.sh ci/update-loc-baselines.sh scripts/loc-gate.sh scripts/loc-count.py \
         scripts/ci-selftest-scope.sh; do
  cp -p "$f" "$DRIFTREPO/$f"
done
printf '#!/bin/sh\npython3 -c "import yaml"\n' > "$DRIFTREPO/ci/needs-yaml.sh"
chmod +x "$DRIFTREPO/ci/needs-yaml.sh"
printf 'pub fn probe() -> u32 {\n    1\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn probe() {\n        assert_eq!(super::probe(), 1);\n    }\n}\n' \
  > "$DRIFTREPO/crates/probe/src/lib.rs"
drift_budget() {  # drift_budget <test-LOC baseline>
  printf '[budgets]\nprobe = 1000\n\n[test_loc_baseline]\nprobe = %s\n' "$1" \
    > "$DRIFTREPO/loc-budget.toml"
}
drift_budget 0
DRIFT_TEST_LOC=$("$DRIFTREPO/scripts/loc-gate.sh" 2>&1 |
  sed -n 's/^LOC-GATE ok: *probe = [0-9]* \/ [0-9]* (excluded \([0-9][0-9]*\) test LOC.*/\1/p') || true
[ -n "$DRIFT_TEST_LOC" ] && [ "$DRIFT_TEST_LOC" -gt 0 ] ||
  cant_run "the drift fixture's test LOC could not be read from scripts/loc-gate.sh"
# cargo for the tool's precheck only (no step builds); the host's real GNU timeout and the
# python3 this test runs with (PyYAML present, checked at the top).
printf '#!/bin/sh\nexit 0\n' > "$SCRATCH/driftbin/cargo"
chmod +x "$SCRATCH/driftbin/cargo"
DRIFT_PATH="$SCRATCH/driftbin:$(dirname "$(command -v python3)"):$BASEPATH"
python3 - "$DRIFTREPO/.github/workflows/ci.yml" "$DRIFT_PATH" <<'PY' ||
import sys, yaml
out, path = sys.argv[1:]
steps = yaml.safe_load(open(".github/workflows/ci.yml"))["jobs"]["check-gates"]["steps"]
want = ["gate-dependency self-test", "LOC baselines drift check (advisory, chela#574)"]
picked = [s for s in steps if s.get("name") in want]
if [s["name"] for s in picked] != want:
    sys.exit(f"steps {want} not found, in that order, in the real check job")
yaml.safe_dump({"env": {"PATH": path},
                "jobs": {"check": {"steps": [{"name": s["name"], "run": s["run"]} for s in picked]}}},
               open(out, "w"), sort_keys=False, allow_unicode=True)
PY
  cant_run "the drift fixture's workflow could not be built from the real check job"
dg() { git -C "$DRIFTREPO" -c user.name=t -c user.email=t@t -c commit.gpgsign=false \
         -c init.defaultBranch=main "$@" >/dev/null 2>&1 || cant_run "git $* failed in the drift repo"; }
drift_commit() {  # drift_commit <message> — commit everything, level with origin/main
  dg add -A
  dg commit -q -m "$1"
  dg update-ref refs/remotes/origin/main HEAD
}
dg init -q
drift_budget "$DRIFT_TEST_LOC"
drift_commit synced
summary() { printf '%s\n' "$OUT" | sed -n '/^LOCAL-GATES summary/,$p'; }
DEPS_WORDING='allowlisted as dependency-free but exits non-zero'
SAVED_TOOL=$TOOL
TOOL="$DRIFTREPO/tools/local-gates.sh"
mkdir -p "$SCRATCH/drift-home"

# Control: in sync, nothing is named — the drift wording is not printed unconditionally.
RUN_ENV=(HOME="$SCRATCH/drift-home")
if run_tool "drift-control" 0; then
  if grep -qE 'ADVISORY|DRIFT' <<<"$(summary)"; then fail "drift-control: drift reported on synced baselines"
  elif ! grep -qE '^  PASS .*LOC baselines drift check' <<<"$(summary)"; then fail "drift-control: the drift step is not PASS"
  elif ! grep -qE '^  PASS .*gate-dependency self-test' <<<"$(summary)"; then fail "drift-control: the harness step is not PASS"
  else pass "drift-control: synced baselines — both steps PASS, no drift named, exit 0"; fi
fi

# Drift planted: the summary names it and the fix; the harness does not mistake it for a
# dependency problem; the advisory step still does not fail the run.
drift_budget $((DRIFT_TEST_LOC + 1))
drift_commit drifted
RUN_ENV=(HOME="$SCRATCH/drift-home")
if run_tool "drift-named" 0; then
  if grep -qF "$DEPS_WORDING" <<<"$OUT"; then
    fail "drift-named: drift reported as a gate-dependency failure"
  elif ! grep -qE '^  PASS .*gate-dependency self-test' <<<"$(summary)"; then
    fail "drift-named: the gate-dependency step did not pass on drift alone"
  elif ! grep -qE '^  ADVISORY .*LOC baselines drift check' <<<"$(summary)"; then
    fail "drift-named: the drift step reads as a bare PASS in the summary"
  elif ! grep -qF 'DRIFT (advisory)' <<<"$(summary)" || ! grep -qF 'bash ci/update-loc-baselines.sh --apply' <<<"$(summary)"; then
    fail "drift-named: the summary does not name the drift and the fix command"
  else pass "drift-named: drift is ADVISORY with 'DRIFT (advisory)' and the --apply command in the summary; the harness passes; exit 0"; fi
fi

# The other arm: a REAL dependency problem in the same script is still caught, and named as
# one — the harness was not weakened to get drift past it. Baselines back in sync, so the
# only thing wrong is the dependency.
drift_budget "$DRIFT_TEST_LOC"
sed -i 's/^set -euo pipefail$/&\npython3 -c "import yaml"/' "$DRIFTREPO/ci/update-loc-baselines.sh"
grep -qx 'python3 -c "import yaml"' "$DRIFTREPO/ci/update-loc-baselines.sh" ||
  cant_run "could not plant the dependency in the drift repo's update-loc-baselines.sh"
drift_commit needs-yaml
RUN_ENV=(HOME="$SCRATCH/drift-home")
if run_tool "drift-real-dep" 1; then
  if ! grep -qF "ci/update-loc-baselines.sh is $DEPS_WORDING" <<<"$OUT"; then
    fail "drift-real-dep: a real dependency problem is not reported by the harness"
  elif ! grep -qE '^  FAIL\(2\) .*gate-dependency self-test' <<<"$(summary)"; then
    fail "drift-real-dep: the harness step did not fail"
  else pass "drift-real-dep: a third-party import in update-loc-baselines.sh still fails the harness, named as a dependency problem"; fi
fi
TOOL=$SAVED_TOOL

# --- chela#708: a local gate run builds into its own checkout's target/, never a shared dir ---
# #706 set CARGO_TARGET_DIR in the workflow's env:, which this tool composes into every step,
# so local runs on goko shared CI's dir and ran a binary a CI job had built seconds earlier.
# Two halves: the real workflow's env layers set no CARGO_TARGET_DIR, and the real `ensure
# cargo target cache dir` step (its text taken from ci.yml, run with the real
# scripts/ci-target-dir.sh) is reproducible here and takes the local arm, even with a shared
# dir and the runner's variables in the caller's environment.
CASES=$((CASES + 1))
if python3 - <<'PY'
import sys, yaml
wf = yaml.safe_load(open(".github/workflows/ci.yml"))
layers = [("workflow", wf.get("env") or {}), ("job check-gates", wf["jobs"]["check-gates"].get("env") or {})]
layers += [("step " + repr(s.get("name")), s.get("env") or {}) for s in wf["jobs"]["check-gates"]["steps"]]
bad = [where for where, env in layers if "CARGO_TARGET_DIR" in env]
sys.exit("CARGO_TARGET_DIR set in: " + ", ".join(bad) if bad else 0)
PY
then pass "no-shared-target-env: no env: layer of the real check job sets CARGO_TARGET_DIR"
else fail "no-shared-target-env: the real workflow sets CARGO_TARGET_DIR, which this tool would compose into every local step"
fi

TDREPO="$SCRATCH/tdrepo"
mkdir -p "$TDREPO/tools" "$TDREPO/scripts" "$TDREPO/.github/workflows"
cp "$REAL_TOOL" "$TDREPO/tools/"
cp -p scripts/ci-target-dir.sh "$TDREPO/scripts/"
python3 - "$TDREPO/.github/workflows/ci.yml" "$FIXPATH" "$SCRATCH/m-tdprobe" <<'PY' ||
import sys, yaml
out, path, probe = sys.argv[1:]
steps = yaml.safe_load(open(".github/workflows/ci.yml"))["jobs"]["check-gates"]["steps"]
ensure = [s for s in steps if s.get("name") == "ensure cargo target cache dir"]
if len(ensure) != 1:
    sys.exit("step 'ensure cargo target cache dir' not found exactly once in the real check job")
yaml.safe_dump({"env": {"PATH": path},
                "jobs": {"check": {"steps": [
                    {"name": ensure[0]["name"], "run": ensure[0]["run"]},
                    {"name": "probe", "run": 'printf "%s|%s\\n" "${CARGO_TARGET_DIR:-unset}" "$PWD" > ' + probe}]}}},
               open(out, "w"), sort_keys=False, allow_unicode=True)
PY
  cant_run "the target-dir fixture's workflow could not be built from the real check job"
tdg() { git -C "$TDREPO" -c user.name=t -c user.email=t@t -c commit.gpgsign=false \
          -c init.defaultBranch=main "$@" >/dev/null 2>&1 || cant_run "git $* failed in the target-dir repo"; }
tdg init -q
tdg add -A
tdg commit -q -m one
tdg update-ref refs/remotes/origin/main HEAD
TDREPO=$(cd "$TDREPO" && pwd -P)
SAVED_TOOL=$TOOL
TOOL="$TDREPO/tools/local-gates.sh"
reset_markers
RUN_ENV=(CARGO_TARGET_DIR="$SCRATCH/shared/chela-ci/target" GITHUB_ACTIONS=true
         RUNNER_NAME=goko-runner-chela GITHUB_ENV="$SCRATCH/leaked-github-env")
if run_tool "target-dir-local" 0; then
  if has 'reads \$\{?(GITHUB|RUNNER)_'; then fail "target-dir-local: the ensure step was refused for reading a runner variable"
  elif ! grep -qE '^  PASS .*ensure cargo target cache dir' <<<"$(summary)"; then fail "target-dir-local: the ensure step is not PASS"
  elif ! has "cargo target dir \(local run, this checkout\): $TDREPO/target"; then fail "target-dir-local: the step did not take the local arm"
  elif [ "$(cat "$SCRATCH/m-tdprobe" 2>/dev/null)" != "unset|$TDREPO" ]; then
    fail "target-dir-local: a later step saw CARGO_TARGET_DIR/PWD '$(cat "$SCRATCH/m-tdprobe" 2>/dev/null)', expected 'unset|$TDREPO'"
  elif [ -e "$SCRATCH/shared" ] || [ -e "$SCRATCH/leaked-github-env" ]; then fail "target-dir-local: the caller's shared dir or GITHUB_ENV was used"
  else pass "target-dir-local: the real ensure step runs here, takes the local arm, and no later step inherits the caller's shared CARGO_TARGET_DIR"; fi
fi
TOOL=$SAVED_TOOL

# --- I2: the result is bound to the commit CI would test --------------------------------
wf touchtree <<YML
jobs:
  check:
    steps:
      - name: writes into the tree
        run: touch "$GITREPO/made-by-a-step"
YML
wf edittracked <<YML
jobs:
  check:
    steps:
      - name: edits a tracked file
        run: echo edited >> "$GITREPO/tracked.txt"
YML
SHA=$(git -C "$GITREPO" rev-parse --short=12 HEAD)
reset_markers
if run_tool "tree-clean" 0 --workflow "$SCRATCH/allpass.yml"; then
  if ! has "HEAD $SHA, working tree clean at start"; then fail "tree-clean: HEAD/clean not reported"
  elif ! has 'HEAD is 0 commit\(s\) behind origin/main'; then fail "tree-clean: the distance to origin/main is not reported"
  else pass "tree-clean: HEAD SHA, clean tree and 0 behind origin/main reported, exit 0"; fi
fi
g commit -q --allow-empty -m two
g update-ref refs/remotes/origin/main HEAD
g reset -q --hard HEAD~1
# A local branch spelled like the remote-tracking ref: the short name `origin/main` would
# resolve to it (level with HEAD) and hide the distance.
g branch origin/main HEAD
if run_tool "tree-behind" 3 --workflow "$SCRATCH/allpass.yml"; then
  if has 'PARTIAL.*HEAD is 1 commit\(s\) behind origin/main'; then pass "tree-behind: a HEAD behind origin/main is PARTIAL"
  else fail "tree-behind: the distance is not named in the verdict"; fi
fi
g branch -D origin/main
g update-ref refs/remotes/origin/main HEAD
wf movehead <<YML
jobs:
  check:
    steps:
      - name: commits
        run: git -C "$GITREPO" -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -q --allow-empty -m moved
YML
if run_tool "tree-moved" 3 --workflow "$SCRATCH/movehead.yml"; then
  if has 'PARTIAL.*HEAD moved during the run'; then pass "tree-moved: a step that moves HEAD makes the result PARTIAL"
  else fail "tree-moved: the moved HEAD is not named"; fi
fi
g reset -q --hard HEAD~1
g config status.showUntrackedFiles no  # the tool must see untracked files regardless
touch "$GITREPO/untracked"
if run_tool "tree-dirty" 3 --workflow "$SCRATCH/allpass.yml"; then
  if has 'working tree DIRTY at start' && has 'PARTIAL.*uncommitted changes at start'; then
    pass "tree-dirty: an untracked file makes the tree DIRTY and the result PARTIAL"
  else fail "tree-dirty: DIRTY or PARTIAL not reported"; fi
fi
rm -f "$GITREPO/untracked"
if run_tool "tree-changed" 3 --workflow "$SCRATCH/touchtree.yml"; then
  if has 'PARTIAL.*the steps changed the working tree'; then pass "tree-changed: a step adding a file makes the result PARTIAL"
  else fail "tree-changed: the change is not named"; fi
fi
rm -f "$GITREPO/made-by-a-step"
if run_tool "tree-edited" 3 --workflow "$SCRATCH/edittracked.yml"; then
  if has 'PARTIAL.*the steps changed the working tree'; then pass "tree-edited: a step editing a tracked file makes the result PARTIAL"
  else fail "tree-edited: the change is not named"; fi
fi
g checkout -q -- tracked.txt
git -C "$GITREPO" rev-parse HEAD > "$GITREPO/.git/shallow"
if run_tool "tree-shallow" 3 --workflow "$SCRATCH/allpass.yml"; then
  if has 'PARTIAL.*distance to origin/main unknown \(shallow clone\)'; then pass "tree-shallow: a shallow clone's distance to main is unknown, PARTIAL"
  else fail "tree-shallow: the shallow clone is not named"; fi
fi
rm -f "$GITREPO/.git/shallow"
g update-ref -d refs/remotes/origin/main
if run_tool "tree-no-main" 3 --workflow "$SCRATCH/allpass.yml"; then
  if has 'PARTIAL.*distance to origin/main unknown \(no origin/main ref\)'; then
    pass "tree-no-main: a clean tree with no origin/main to compare against is PARTIAL"
  else fail "tree-no-main: the unknown distance is not named in the verdict"; fi
fi
rm -rf "$GITREPO/.git"
# A repository above the checkout must not stand in for the missing one.
git -C "$SCRATCH" init -q >/dev/null 2>&1 &&
  git -C "$SCRATCH" -c user.name=t -c user.email=t@t -c commit.gpgsign=false \
      commit -q --allow-empty -m outer >/dev/null 2>&1 || cant_run "could not build the outer repository"
if run_tool "tree-unknown" 3 --workflow "$SCRATCH/allpass.yml"; then
  if ! has 'PARTIAL.*HEAD unknown'; then fail "tree-unknown: the missing HEAD is not named"
  elif ! has 'behind origin/main: unknown'; then fail "tree-unknown: an unknown distance to main is silent"
  else pass "tree-unknown: no commit to bind to makes the result PARTIAL; distance to main unknown, said so"; fi
fi

# --- I3: missing prerequisites are refusals, never skips ----------------------------------
prereq() {  # prereq <case> <extra-dir-or-empty> <must-name>
  reset_markers
  wf_raw "$1" <<YML
env:
  PATH: ${2:+$2:}$MIN
jobs:
  check:
    steps:
      - name: one
        run: touch "@SCRATCH@/m-one"
YML
  if run_tool "$1" 2 --workflow "$SCRATCH/$1.yml"; then
    if marker one; then fail "$1: a step ran despite the missing prerequisite"
    elif ! has "$3"; then fail "$1: output does not name $3"
    else pass "$1: missing $3 refused with exit 2, nothing ran"; fi
  fi
}
mkdir -p "$SCRATCH/onlytimeout" "$SCRATCH/bsdtimeout"
cp "$STUBS/timeout" "$SCRATCH/onlytimeout/timeout"
cp "$STUBS/cargo" "$SCRATCH/bsdtimeout/cargo"
printf '#!/bin/sh\necho "usage: timeout [-s signal] duration command" >&2\nexit 1\n' > "$SCRATCH/bsdtimeout/timeout"
chmod +x "$SCRATCH/bsdtimeout/timeout"
prereq "prereq-cargo" "$SCRATCH/onlytimeout" "cargo"
prereq "prereq-gnu-timeout" "$SCRATCH/bsdtimeout" "GNU timeout"
wf noshell <<YML
env:
  PATH: $SCRATCH/wfbin
jobs:
  check:
    steps:
      - name: one
        run: touch "$SCRATCH/m-one"
YML
reset_markers
if run_tool "prereq-shell" 2 --workflow "$SCRATCH/noshell.yml"; then
  if marker one; then fail "prereq-shell: the step ran"
  elif ! has 'bash is not on its PATH'; then fail "prereq-shell: refused for another reason"
  else pass "prereq-shell: a shell missing from the step's PATH is refused, nothing ran"; fi
fi
mkdir -p "$SCRATCH/noyaml"
echo 'raise ImportError("simulated missing PyYAML")' > "$SCRATCH/noyaml/yaml.py"
RUN_ENV=(PYTHONPATH="$SCRATCH/noyaml")
if run_tool "prereq-pyyaml" 2 --list; then
  if has 'PyYAML'; then pass "prereq-pyyaml: missing PyYAML refused with exit 2"
  else fail "prereq-pyyaml: refused for another reason"; fi
fi

# --- chela#164 b.3: the toolchain pin reaches the steps ------------------------------------
# With RUSTUP_TOOLCHAIN unset the tool exports it from ci/rust-toolchain.version, and
# PASSTHROUGH carries it into every step; a caller's value is kept and reaches the step the
# same way; a malformed pin is refused (exit 2) before any step. Each case gets its own clean
# scratch repository whose committed tree holds the pin. `env -u` matters: CI exports
# RUSTUP_TOOLCHAIN to the step that runs this test.
wf pinenv <<'YML'
jobs:
  check:
    steps:
      - name: pin
        run: echo "RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN-<unset>}" > "@SCRATCH@/m-pin"
YML
pin_case() {  # <case> <printf format of the pin bytes> <expected exit> <expected step line> [NAME=value...]
  local name=$1 fmt=$2 want=$3 line=$4 repo got=0
  shift 4
  CASES=$((CASES + 1))
  repo="$SCRATCH/pinrepo-$CASES"
  mkdir -p "$repo/tools" "$repo/ci"
  cp "$REAL_TOOL" "$repo/tools/"
  # shellcheck disable=SC2059 # the format is the case's literal pin bytes
  printf "$fmt" > "$repo/ci/rust-toolchain.version"
  git -C "$repo" -c user.name=t -c user.email=t@t -c commit.gpgsign=false -c init.defaultBranch=main \
    init -q >/dev/null 2>&1 &&
    git -C "$repo" add -A >/dev/null 2>&1 &&
    git -C "$repo" -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -q -m pin >/dev/null 2>&1 &&
    git -C "$repo" update-ref refs/remotes/origin/main HEAD >/dev/null 2>&1 ||
    cant_run "could not build the pin fixture repo for $name"
  reset_markers
  OUT=$(env -u RUSTUP_TOOLCHAIN "$@" PATH="$STUBS:$PATH" "$MIN/bash" "$repo/tools/local-gates.sh" \
        --workflow "$SCRATCH/pinenv.yml" 2>&1) || got=$?
  if [ "$got" -ne "$want" ]; then fail "$name: exit $got, expected $want"; printf '%s\n' "$OUT" | tail -15 | sed 's/^/    | /'
  elif [ "$want" -ne 0 ]; then
    if marker pin; then fail "$name: the step ran on a refused pin"
    elif ! has 'LOCAL-GATES FAILED: ci/rust-toolchain.version does not pin an exact version'; then fail "$name: refused for another reason: $OUT"
    else pass "$name: refused before any step, exit $want"; fi
  elif [ "$(cat "$SCRATCH/m-pin" 2>/dev/null)" != "$line" ]; then fail "$name: the step saw '$(cat "$SCRATCH/m-pin" 2>/dev/null)', expected '$line'"
  else pass "$name: the step saw $line"; fi
}
pin_case "pin-exported" '1.98.1\n' 0 'RUSTUP_TOOLCHAIN=1.98.1'
pin_case "pin-crlf" '1.98.1\r\n' 0 'RUSTUP_TOOLCHAIN=1.98.1'
pin_case "pin-caller-kept" '1.98.1\n' 0 'RUSTUP_TOOLCHAIN=1.97.0' RUSTUP_TOOLCHAIN=1.97.0
pin_case "pin-malformed" '1.98\n' 2 ''
pin_case "pin-two-lines" '1.98.1\njunk\n' 2 ''
pin_case "pin-leading-junk" 'junk\n1.98.1\n' 2 ''
pin_case "pin-prefixed" 'x1.98.1\n' 2 ''

# chela#736: has() finds an early match in a large OUT on every run. It used to read
# printf through a pipe, and pipefail turned grep -q's early exit into a false miss.
SAVED_OUT=$OUT
OUT="sigpipe-needle"$'\n'"$(seq 300000)"
misses=0
for _ in $(seq 100); do has 'sigpipe-needle' || misses=$((misses + 1)); done
if [ "$misses" -eq 0 ]; then pass "has-early-match: 100/100 runs find an early match in a large OUT"
else fail "has-early-match: $misses/100 runs missed an early match in a large OUT"; fi
OUT=$SAVED_OUT

echo
if [ "$FAILS" -ne 0 ]; then
  echo "LOCAL-GATES-TEST FAILED: $FAILS of $CASES case(s) failed"
  exit 1
fi
echo "LOCAL-GATES-TEST ok: $CASES case(s) pass"
