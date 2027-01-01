#!/usr/bin/env bash
# CI-HOSTED Invariant: no job a PR-derived event can start resolves to a self-hosted runner,
# ci.yml has no self-hosted runner AT ALL (every job is the literal `ubuntu-24.04` on pull_request,
# push and workflow_dispatch), and the three gate check names, their events and the draft guard
# are unchanged. bench.yml keeps its pull_request-hosted / push-goko split (benchmarks need
# stable hardware): G5 pins it.
#
# What this is: a guard against ACCIDENTAL regressions in this repo's own workflows (a later
# edit that puts a job back on goko, or adds a trigger the split does not cover). It is NOT
# a boundary against a hostile PR: for pull_request GitHub runs the workflow file from the PR's
# own merge ref, so a fork can rewrite runs-on, and its job starts on the runner it names before
# this self-test (a step of the same job) can run. The real control is outside this repo: the
# goko runner group restricted to push/workflow_dispatch use (no fork PR workflows on
# self-hosted runners) and "require approval for all outside collaborators" for fork workflows.
# Both are go-public preconditions owned by the operator (plan ci-hosted-plan.md §12).
#
# PR-derived events (can carry PR code or be raised from a PR): pull_request,
# pull_request_target, pull_request_review, pull_request_review_comment, merge_group,
# workflow_run. Every job of every workflow with any of them is judged. Fail closed: a shape
# not listed here is a failure, so a new shape has to be added here, in review, before it can
# ship.
#   S1  a literal label or list: every label must be GitHub-hosted (ubuntu-*, macos-*,
#       windows-*). `self-hosted` or a custom label fails.
#   S2  exactly ${{ github.event_name == 'pull_request' && '<hosted>' || fromJSON('<json>') }}:
#       the pull_request branch must be one hosted label (a non-empty literal, so `&&`
#       cannot fall through to the `||` side). <json> is what every OTHER event gets, so S2
#       is allowed only when the workflow's PR-derived triggers are exactly {pull_request};
#       with any other PR-derived trigger the job must use S1 or S3.
#   S3  ${{ matrix.<key> }}: the matrix value is a literal list (judged as S1) or an
#       expression that reads only github.event_name and the PR's label names, calls only
#       fromJSON/contains, and whose every literal is classified (#164): a literal the matrix can
#       resolve to (a JSON list or a bare string) must be hosted labels, a context or literal may
#       only be compared (== / != / contains()), and a token or position the classifier does
#       not know fails closed.
# A job-level `uses:` (reusable workflow) fails: its runner is not visible here.
# On top: the gate jobs keep their ids (= check names), events and guards (G1-G4), bench.yml's
# events (G6) and its pull_request-hosted / push-goko runs-on (G5) are pinned, as G2 pins ci.yml's.
# chela#43 (CI wall time) split the old `check` job in three and the `linux-repeat` passes in parts:
# `check-gates` (every gate and self-test), `check-test` (nextest in 3 parts) and the aggregate
# `check` (the required context); `linux-repeat-shard` is a matrix of pass x part. G1, G3, G7, G8,
# G10, G11, G12, G13 and G14 below carry that, and M151-M232 prove each new rule rejects what it
# should (one group per Invariant: I1 coverage, I2 required contexts, I3 completeness, I4 guards).
# G7 pins the cargo cache step of `check-gates`, `check-test` and `linux-repeat-shard`: no `if:`, a
# pinned shared-key per job (`ci-hosted-gates` for the gates; `ci-hosted` for the test builds, which
# `check-test` and the shards share), `save-if` exactly CACHE_SAVE_IF[job] (the gates save only on
# main; `check-test` saves only on main and only from part 1, so three parts do not race one key;
# `linux-repeat-shard` never saves), plus the SHA pin, target shape and `cache-bin: "false"`.
# G8 pins the `linux-repeat-shard` job (chela#43): the literal runner `ubuntu-24.04`, the `if:`
# (pull_request non-draft, or push), `permissions: {contents: read}`, a timeout in 25..35 (about
# 1.9x the measured 16 min shard), SHA-pinned actions, no secrets or tokens, the exact strategy
# (`fail-fast: false`, matrix of 3 shards on a pull_request and 1 on a push), REPEAT_COUNT "1",
# a parsed coverage property (shards x REPEAT_COUNT = 3 full passes on a pull_request, 1 on a
# push), the part matrix (exactly 1/N..N/N, each once: every pass runs every part, so one pass is the
# whole workspace), the `partition completeness` step (I3: scripts/ci-test-parts.sh check, before the
# build: every target kind of the workspace is selected by a part), and
# the whole text of the repeat step: loop count, exit-status propagation (any failing iteration fails the job), `--exact`
# and no `--skip` at all (chela#366: the threaded runner runs the same tests as `check`).
# G13 pins the aggregate jobs `linux-repeat` and `check` (the required check contexts, so branch
# protection is unchanged): `linux-repeat` needs exactly the shard job, `check` exactly `check-gates`
# and `check-test`; `always()` AND the same guard as the jobs they aggregate; red unless every result
# is `success`, one step, no checkout, cache or secret.
# G14 pins `check-test`: the part matrix is exactly 1/N..N/N (a literal list, no include/exclude),
# part K reaches scripts/ci-test.sh as CI_TEST_PARTITION=${{ matrix.part }} (never a literal), and
# the step is exactly `bash scripts/ci-test.sh`, so over the parts every nextest test runs once.
# G11 is the structural contract for the whole file (chela#362 fix r2): per job and step, no
# continue-on-error, only allowlisted `if:` strings, env keys, step keys and `with:` keys, no
# runner env-file writes in a `run:`, per-job timeout and job set pinned.
# G10 pins the rest of chela#362 fix r1: linux-repeat-shard's four setup steps stay byte-identical to
# check's, every actions/checkout sets `persist-credentials: false`, and the vendor audit
# step fetches its upstreams first and requires thclaws and claw-code (chela#367).
# G9 pins ci.yml as a whole: every job runs-on the literal `ubuntu-24.04` (so no self-hosted or
# goko label, and no expression), the string self-hosted / goko appears nowhere in the parsed
# workflow, the workflow and every job carry exactly `permissions: {contents: read}`, and no
# `secrets`, GITHUB_TOKEN, `github.token` or `token:` input exists anywhere (push to main runs
# the same jobs).
# G12 (chela#371) pins every step of every job, each job minus its steps, and the workflow-level
# name/on/env/permissions/concurrency, by hash of the full parsed mapping (run, env, with, uses, ...).
# That is the parsed workflow text, not every byte of ci.yml (comments are not pinned) and not the
# scripts a step runs: G16 requires each repository file a run: names to be in the GUARDED_FILES of
# scripts/ci-integrity-guard.sh (the `ci-change` label), one level deep.
# G16 also pins (RUN_PINS, #164) every OTHER workflow and composite action whole, by exact parsed
# value, as G12 does for ci.yml: every step in order (run: and uses:), every job key and every top-level
# key. A change of any parsed value, or of the order of a list, fails until it is re-pinned here under
# ci-change; comments, YAML presentation and the order of mapping keys are not in the pin. No bash is parsed.
# G19 (#164) refuses anything directly in .github/workflows/ that this check does not load: a dot-named
# file, an oddly cased name, a subdirectory. G20 (#164) refuses a workflow or action file that is a symlink.
# The workflow files are loaded with a loader that rejects duplicate YAML keys (M112-M114) and,
# since PyYAML reads YAML 1.1 and GitHub YAML 1.2, everything the two could read differently: a
# plain `on:` is the key "on" (so `on:` plus `"on":` is a duplicate), and `074`, `off`, `1e3`, `On`,
# an explicit tag, a timestamp or a non-string key is refused with a named error (M250-M260).
# G18 (#164 r503.1) pins that every gate runs before the first step that compiles or runs PR code.
# Mutations M1-M457 below prove each rule rejects what it should.
# Plain `python3` (not -I: that drops the PYTHONPATH shim of ci/test-gate-dependencies.sh and a
# user-site PyYAML), with PYTHONSAFEPATH and a first-line sys.path guard so no module is read from
# the cwd (M274); missing PyYAML fails closed.
#
# Usage: test-runs-on-split.sh                run the check and its mutations
#        test-runs-on-split.sh --print-pins   print RUN_PINS for the files as they are now (no check)
set -euo pipefail
MODE=${1:-}
if [ $# -gt 1 ] || { [ $# -eq 1 ] && [ "$MODE" != --print-pins ]; }; then
  echo "RUNS-ON-SPLIT FAIL: usage: test-runs-on-split.sh [--print-pins]"
  exit 2
fi
# #164 round 2 (A-I1): python 3.11+ (CI) keeps the cwd and a script's own directory off
# sys.path, so a PR-planted json.py / yaml.py / re.py cannot replace a module the python in
# this file imports. Not -I: -I also drops PYTHONPATH, which the gate-dependency self-test uses to
# simulate a missing PyYAML, and the user site, where a local PyYAML may live.
export PYTHONSAFEPATH=1
cd "$(dirname "$0")/.."

# #164 chela#519 (A-M1, B-L1): RUNS_ON_SPLIT_TRACKED_LIST replaces what G16 treats as tracked. Only
# the M274 scratch run (which has no .git and sets RUNS_ON_SPLIT_SHADOW_CHILD) may use it; set
# anywhere else it is refused with a named exit 2, never silently ignored or honoured.
if [ -n "${RUNS_ON_SPLIT_TRACKED_LIST+x}" ] && [ -z "${RUNS_ON_SPLIT_SHADOW_CHILD:-}" ]; then
  echo "RUNS-ON-SPLIT FAIL: RUNS_ON_SPLIT_TRACKED_LIST is set outside the M274 scratch run (refused, exit 2)"
  exit 2
fi

# What the scratch runs below need, copied to $1: the check's own inputs, and every tracked action file
# wherever it is, because composite_actions() reads each one (M452). Links are copied as links.
scratch_copy() {
  local f
  cp -R .github ci scripts Cargo.toml "$1/"
  git ls-files -z -- ':(glob)**/action.yml' ':(glob)**/action.yaml' | while IFS= read -r -d '' f; do
    if { [ -f "$f" ] || [ -L "$f" ]; } && [ ! -e "$1/$f" ] && [ ! -L "$1/$f" ]; then
      mkdir -p "$(dirname "$1/$f")"
      cp -P "./$f" "$1/$f"
    fi
  done
}

# M274 (#164 round 2, A-I1): a module shadow a PR plants (json.py, yaml.py, re.py, ... in the repo
# root, ci/ or scripts/) must not change this gate's result. A stdin script gets the cwd as
# sys.path[0], so without the guard below `import json` would run the PR's file. The real run is
# repeated in a scratch copy with every shadow planted; it must reach the same ok line.
if [ -z "${RUNS_ON_SPLIT_SHADOW_CHILD:-}" ] && [ -z "$MODE" ]; then
  shadow=$(mktemp -d "${TMPDIR:-/tmp}/runs-on-split-shadow.XXXXXX")
  trap 'rm -rf "$shadow"' EXIT
  scratch_copy "$shadow"
  # the copy has no .git: G16 reads the tracked tree from this list (`git ls-files -z` of the real repo)
  git ls-files -z > "$shadow/.tracked-list"
  for d in "$shadow" "$shadow/ci" "$shadow/scripts"; do
    for m in json yaml re hashlib copy glob os sitecustomize; do
      printf 'import sys\nprint("RUNS-ON-SPLIT SHADOWED: %s.py ran")\nsys.exit(0)\n' "$m" > "$d/$m.py"
    done
  done
  rc=0
  out=$(cd "$shadow" && RUNS_ON_SPLIT_SHADOW_CHILD=1 RUNS_ON_SPLIT_TRACKED_LIST="$shadow/.tracked-list" bash ci/test-runs-on-split.sh 2>&1) || rc=$?
  if [ "$rc" -ne 0 ] || grep -q 'SHADOWED' <<<"$out" || ! grep -q '^RUNS-ON-SPLIT ok: Invariant holds' <<<"$out"; then
    echo "RUNS-ON-SPLIT FAIL: M274 the run in a scratch copy with planted module shadows did not reach the ok line (exit $rc):"
    printf '%s\n' "$out" | grep -E '^  G[0-9]' | head -10 || true  # what the check itself found, if anything
    printf '%s\n' "$out" | tail -5
    exit 1
  fi
  echo "RUNS-ON-SPLIT ok:   M274 planted json/yaml/re/... .py in the root, ci/ and scripts/ change nothing"

  # M317 (#164 chela#519 A-M1): the override without the scratch-run marker is a named exit 2.
  # RUNS_ON_SPLIT_M317 stops the inner run from repeating this row if the refusal ever stopped working.
  rc=0
  if [ -n "${RUNS_ON_SPLIT_M317:-}" ]; then
    echo "RUNS-ON-SPLIT FAIL: M317 the inner run was not refused at the top of the script"; exit 1
  fi
  out=$(RUNS_ON_SPLIT_M317=1 RUNS_ON_SPLIT_TRACKED_LIST=/dev/null bash ci/test-runs-on-split.sh 2>&1) || rc=$?
  if [ "$rc" -ne 2 ] || ! grep -q 'RUNS_ON_SPLIT_TRACKED_LIST is set outside the M274 scratch run' <<<"$out"; then
    echo "RUNS-ON-SPLIT FAIL: M317 RUNS_ON_SPLIT_TRACKED_LIST set without the scratch-run marker was not a named exit 2 (exit $rc):"
    printf '%s\n' "$out" | tail -3
    exit 1
  fi
  echo "RUNS-ON-SPLIT ok:   M317 RUNS_ON_SPLIT_TRACKED_LIST outside the scratch run is refused (exit 2)"

  # M449 (#164): an argument other than --print-pins is a named exit 2, never a silent skip of the check.
  rc=0
  out=$(bash ci/test-runs-on-split.sh --print-pin 2>&1) || rc=$?
  if [ "$rc" -ne 2 ] || ! grep -q 'usage: test-runs-on-split.sh' <<<"$out"; then
    echo "RUNS-ON-SPLIT FAIL: M449 an unknown argument was not a named exit 2 (exit $rc)"
    exit 1
  fi
  echo "RUNS-ON-SPLIT ok:   M449 an unknown argument is refused (exit 2)"

  # M306 (#164 chela#516 A2-M1): G16 classifies against the TRACKED tree. A scratch git repo holds the
  # tracked files; an untracked `target/` directory and untracked files named like words of a ci.yml
  # run: (build, check, test, part) sit beside them. They are not in the checkout CI sees, so the run
  # must still reach the ok line. (Red on base: lexists matched them, "cannot classify 'target'".)
  untracked=$(mktemp -d "${TMPDIR:-/tmp}/runs-on-split-untracked.XXXXXX")
  # M452 (#164): the copy is taken from a scratch repo that also has an action outside .github/, ci/ and
  # scripts/, pinned with --print-pins. The copy must hold it, so the M306 run proves that a pinned action
  # at any path leaves every row green. M455 (#164): a second one sits under vendor/, a directory the M306
  # setup makes itself. M456 (#545 668-7): so do one under target/ and one in a directory named like a
  # word of a ci.yml run: (part), because G16 lets a word name a directory of pinned action files only.
  planted=$(mktemp -d "${TMPDIR:-/tmp}/runs-on-split-planted.XXXXXX")
  trap 'rm -rf "$shadow" "$untracked" "$planted"' EXIT
  scratch_copy "$planted"
  mkdir -p "$planted/m452 dir/act" "$planted/vendor/m455" "$planted/target/m456" "$planted/part/m456"
  printf '%s\n' 'name: m452' 'runs:' '  using: composite' '  steps:' '    - run: "true"' '      shell: bash' > "$planted/m452 dir/act/action.yml"
  for d in vendor/m455 target/m456 part/m456; do cp "$planted/m452 dir/act/action.yml" "$planted/$d/action.yml"; done
  git -C "$planted" init -q
  git -C "$planted" -c core.excludesFile=/dev/null add -f -A
  bash "$planted/ci/test-runs-on-split.sh" --print-pins > "$planted/.pins"
  awk 'FNR == NR { pins = pins $0 "\n"; next }
       /^RUN_PINS = \{$/ { printf "%s", pins; skip = 1 }
       !skip { print }
       /^\}$/ { skip = 0 }' "$planted/.pins" ci/test-runs-on-split.sh > "$planted/ci/test-runs-on-split.sh"
  (cd "$planted" && scratch_copy "$untracked")
  if [ ! -f "$untracked/m452 dir/act/action.yml" ] || [ ! -f "$untracked/vendor/m455/action.yml" ] \
    || [ ! -f "$untracked/target/m456/action.yml" ] || [ ! -f "$untracked/part/m456/action.yml" ] || ! grep -q "^    'm452 dir/act/action.yml': {" "$untracked/ci/test-runs-on-split.sh"; then
    echo "RUNS-ON-SPLIT FAIL: M452 a pinned action outside .github/, ci/ and scripts/ is not in the scratch copy"
    exit 1
  fi
  git -C "$untracked" init -q
  git -C "$untracked" -c core.excludesFile=/dev/null add -f -A
  mkdir -p "$untracked/target" "$untracked/vendor"  # -p: a pinned action may already sit in one (M455)
  : > "$untracked/target/debug.log"
  for w in build check test part parts step run; do [ -d "$untracked/$w" ] || : > "$untracked/$w"; done
  rc=0
  out=$(cd "$untracked" && RUNS_ON_SPLIT_SHADOW_CHILD=1 bash ci/test-runs-on-split.sh 2>&1) || rc=$?
  if [ "$rc" -ne 0 ] || ! grep -q '^RUNS-ON-SPLIT ok: Invariant holds' <<<"$out"; then
    echo "RUNS-ON-SPLIT FAIL: M306/M452 an untracked target/, untracked files named like ci.yml words, or a pinned action outside .github/ made the run fail (exit $rc):"
    printf '%s\n' "$out" | tail -5
    exit 1
  fi
  echo "RUNS-ON-SPLIT ok:   M306 an untracked target/ directory and untracked files change nothing"
  echo "RUNS-ON-SPLIT ok:   M452 a pinned action outside .github/, ci/ and scripts/ leaves every row green"
  echo "RUNS-ON-SPLIT ok:   M455 so does a pinned action under vendor/"
  echo "RUNS-ON-SPLIT ok:   M456 so does a pinned action under target/ or in a directory named like a run: word"
fi

python3 - "$MODE" <<'PY'
import sys
if sys.path and sys.path[0] in ("", "."):  # #164 r2 (A-I1): never import from the cwd, the repo root
    del sys.path[0]
import copy, glob, hashlib, json, os, re, sys

try:
    import yaml
except ImportError:
    print("RUNS-ON-SPLIT FAIL: PyYAML is required (fail closed)")
    sys.exit(2)

HOSTED = re.compile(r"^(ubuntu|macos|windows)-(latest|[0-9][0-9.]*)$")
S2 = re.compile(r"^\$\{\{ github\.event_name == 'pull_request' && '([^']*)' \|\| fromJSON\('([^']*)'\) \}\}$")
S3 = re.compile(r"^\$\{\{ matrix\.([A-Za-z_][A-Za-z0-9_-]*) \}\}$")
EXPR = re.compile(r"^\$\{\{(.*)\}\}$", re.S)
LITERAL = re.compile(r"'((?:[^']|'')*)'")
CONTEXT = re.compile(r"\b(github|vars|inputs|env|secrets|needs|steps|runner|matrix|strategy|job)\.[A-Za-z0-9_.*-]*")
CALL = re.compile(r"\b([A-Za-z]+)\(")
MATRIX_CONTEXTS = {"github.event_name", "github.event.pull_request.labels.*.name"}
MATRIX_CALLS = {"fromJSON", "contains"}
# #164 round 2 (A-M2): closed lists. Every trigger GitHub documents is KNOWN; only TRUSTED ones
# (raised by a push to this repo, a schedule or a maintainer) skip the runs-on analysis, so every
# other known event, issue_comment and check_run included, is judged as PR-derived. A trigger
# outside KNOWN_EVENTS is refused: it cannot skip the analysis by being new.
KNOWN_EVENTS = {
    "branch_protection_rule", "check_run", "check_suite", "create", "delete", "deployment",
    "deployment_status", "discussion", "discussion_comment", "fork", "gollum", "issue_comment",
    "issues", "label", "merge_group", "milestone", "page_build", "public", "pull_request",
    "pull_request_review", "pull_request_review_comment", "pull_request_target", "push",
    "registry_package", "release", "repository_dispatch", "schedule", "status", "watch",
    "workflow_call", "workflow_dispatch", "workflow_run"}
TRUSTED_EVENTS = {"push", "schedule", "workflow_dispatch"}
PR_EVENTS = KNOWN_EVENTS - TRUSTED_EVENTS
GOKO = ["self-hosted", "goko"]
CI_ON = {"pull_request": {"types": ["opened", "synchronize", "reopened", "ready_for_review"]},
         "push": {"branches": ["main"]}, "workflow_dispatch": None}
BENCH_PATHS = ["bench/**", "ci/**", "scripts/**", "tools/**", ".github/workflows/**"]
BENCH_ON = {"pull_request": {"paths": BENCH_PATHS},
            "push": {"branches": ["main"], "paths": BENCH_PATHS}}
DRAFT_GUARD = "github.event_name != 'pull_request' || github.event.pull_request.draft == false"
BENCH_IF = "github.event_name == 'pull_request' && github.event.pull_request.draft == false"  # chela#329
CACHE_USES = re.compile(r"^Swatinem/rust-cache@[0-9a-f]{40}$")
LR_ID = "linux-repeat-shard"  # the matrix job: one threaded test pass per shard, in parts
AGG_ID = "linux-repeat"  # the aggregate job: the required check context
# chela#43 (CI wall time): `check` is an aggregate of two jobs, like `linux-repeat`.
GATES_ID = "check-gates"  # every gate and self-test (the former `check` minus its test step)
TEST_ID = "check-test"  # the nextest suite, one matrix entry per part
CHECK_ID = "check"  # the aggregate job: the required check context
LR_IF = ("(github.event_name == 'pull_request' && github.event.pull_request.draft == false)"
         " || github.event_name == 'push'")
LR_REPEAT = "1"
LR_MATRIX = "${{ fromJSON(github.event_name == 'pull_request' && '[1,2,3]' || '[1]') }}"
LR_PARTS = ["1/2", "2/2"]  # unit tests / integration tests + doctests (scripts/ci-test-parts.sh)
LR_STRATEGY = {"fail-fast": False, "matrix": {"shard": LR_MATRIX, "part": LR_PARTS}}
TEST_PARTS = ["1/3", "2/3", "3/3"]  # nextest `--partition hash:K/3`
TEST_STRATEGY = {"fail-fast": False, "matrix": {"part": TEST_PARTS}}
PART_RE = re.compile(r"^([1-9][0-9]{0,2})/([1-9][0-9]{0,2})$")


def parts_problem(parts):
    """None when `parts` is exactly 1/N..N/N for one N, each once; else why not (I1, I3)."""
    if not isinstance(parts, list) or not parts or not all(isinstance(p, str) for p in parts):
        return f"{parts!r} is not a literal list of 'K/N' strings"
    found = [PART_RE.match(p) for p in parts]
    if not all(found):
        return f"{parts!r} holds an entry that is not 'K/N' (decimal, no sign, no leading zero)"
    counts = {int(m.group(2)) for m in found}
    if len(counts) != 1:
        return f"{parts!r} mixes part counts {sorted(counts)}"
    n = counts.pop()
    ks = sorted(int(m.group(1)) for m in found)
    if ks != list(range(1, n + 1)):
        return f"{parts!r} is not each of 1/{n}..{n}/{n} exactly once (parts run: {ks})"
    return None
LR_MATRIX_RE = re.compile(
    r"^\$\{\{ fromJSON\(github\.event_name == 'pull_request' && '(\[[0-9,]*\])' \|\| '(\[[0-9,]*\])'\) \}\}$")
LR_PASSES = {"pull_request": 3, "push": 1}  # full test passes per event: shards x REPEAT_COUNT
AGG_IF = "always() && (" + LR_IF + ")"
AGG_RUN = """if [ "$SHARD_RESULT" != "success" ]; then
  echo "::error::linux-repeat shards finished with result: $SHARD_RESULT"
  exit 1
fi
"""
AGG_JOB = {
    "needs": "linux-repeat-shard",
    "if": AGG_IF,
    "runs-on": "ubuntu-24.04",
    "permissions": {"contents": "read"},
    "timeout-minutes": 5,
    "steps": [{"name": "require every shard to succeed",
               "env": {"SHARD_RESULT": "${{ needs.linux-repeat-shard.result }}"},
               "run": AGG_RUN}],
}
# The target selection of a part comes from scripts/ci-test-parts.sh (which proves the table covers
# every target kind of the workspace); an empty selection fails the step rather than falling
# through to cargo's default (everything). Every invocation is `cargo test --workspace`.
LR_INVS = """invs=$(bash scripts/ci-test-parts.sh invocations "$TEST_PART")
mapfile -t inv_lines <<< "$invs"
if [ -z "${inv_lines[0]}" ]; then
  echo "::error::no target selection for part $TEST_PART"
  exit 1
fi
"""
LR_PART_ENV = {"TEST_PART": "${{ matrix.part }}"}
LR_COMPLETE_STEP = "partition completeness (chela#43)"
LR_COMPLETE_RUN = "bash scripts/ci-test-parts.sh check"
LR_BUILD_RUN = LR_INVS + """for inv in "${inv_lines[@]}"; do
  read -r -a sel <<< "$inv"
  case " $inv " in *" --doc "*) continue ;; esac
  cargo test --workspace --locked --no-fail-fast --no-run "${sel[@]}"
done
"""
LR_RUN = LR_INVS + """failed=0
for i in $(seq 1 "$REPEAT_COUNT"); do
  echo "::group::cargo test run $i of $REPEAT_COUNT"
  for inv in "${inv_lines[@]}"; do
    read -r -a sel <<< "$inv"
    if ! cargo test --workspace --locked --no-fail-fast "${sel[@]}" -- --exact; then
      echo "::error::cargo test run $i of $REPEAT_COUNT failed ($inv)"
      failed=$((failed + 1))
    fi
  done
  echo "::endgroup::"
done
if [ "$failed" -ne 0 ]; then
  echo "::error::$failed cargo test invocation(s) failed"
  exit 1
fi
"""
SAME_SETUP = ("provision runner", "toolchain", "ensure cargo target cache dir",
              "install tmux for the confined-tmux test")
SETUP_JOBS = (GATES_ID, TEST_ID, LR_ID)  # the jobs whose SAME_SETUP steps must be identical
# job -> (cache save-if, shared-key). Two cache families (chela#43): `ci-hosted-gates` is the clippy
# and gate-test builds (saved on main by check-gates); `ci-hosted` is the test builds (saved on main
# by check-test part 1, restored by every check-test part and every linux-repeat-shard).
CACHE_SAVE_IF = {GATES_ID: "${{ github.ref == 'refs/heads/main' }}",
                 TEST_ID: "${{ github.ref == 'refs/heads/main' && matrix.part == '1/3' }}",
                 LR_ID: "false"}
CACHE_KEY = {GATES_ID: "ci-hosted-gates", TEST_ID: "ci-hosted", LR_ID: "ci-hosted"}
# The aggregate `check` (the required context): needs both jobs, red unless both succeeded.
CHECK_IF = "always() && (" + DRAFT_GUARD + ")"
CHECK_RUN = """failed=0
if [ "$GATES_RESULT" != "success" ]; then
  echo "::error::check-gates finished with result: $GATES_RESULT"
  failed=1
fi
if [ "$TEST_RESULT" != "success" ]; then
  echo "::error::check-test parts finished with result: $TEST_RESULT"
  failed=1
fi
if [ "$failed" -ne 0 ]; then
  exit 1
fi
"""
CHECK_JOB = {
    "needs": [GATES_ID, TEST_ID],
    "if": CHECK_IF,
    "runs-on": "ubuntu-24.04",
    "permissions": {"contents": "read"},
    "timeout-minutes": 5,
    "steps": [{"name": "require every check part to succeed",
               "env": {"GATES_RESULT": "${{ needs.check-gates.result }}",
                       "TEST_RESULT": "${{ needs.check-test.result }}"},
               "run": CHECK_RUN}],
}
TEST_RUN = "bash scripts/ci-test.sh"
TEST_ENV = {"CHELA_REQUIRE_CONFINEMENT": "1", "CI_TEST_PARTITION": "${{ matrix.part }}"}
TOKEN_RE = re.compile(r"\bsecrets\b|GITHUB_TOKEN|github\.token|github\[|toJSON\(\s*(github|secrets|env)"
                      r"|\"[A-Za-z-]*-?token\"\s*:", re.I)
# G11: ci.yml-wide structural contract (chela#362 fix r2). Not a text pin of any one step: for
# EVERY job and step, only the keys, conditions, env keys and env-file writes listed here exist.
# A new shape therefore fails closed until it is added here, in review.
# No boolean `True` key: the loader reads a plain `on:` as "on" (#164 chela#387), so a True key here
# can only come from an in-memory edit, and fails.
WF_KEYS = {"name", "on", "permissions", "concurrency", "env", "jobs"}
WF_ENV = {"PATH"}
JOB_CONTRACT = {  # job id -> (allowed job keys, allowed job env keys, exact timeout or None)
    GATES_ID: ({"if", "permissions", "runs-on", "steps", "timeout-minutes"}, set(), 60),
    TEST_ID: ({"if", "permissions", "runs-on", "steps", "timeout-minutes", "strategy"}, set(), 30),
    CHECK_ID: ({"if", "needs", "permissions", "runs-on", "steps", "timeout-minutes"}, set(), 5),
    LR_ID: ({"if", "permissions", "runs-on", "steps", "timeout-minutes", "env", "strategy"},
            {"CHELA_REQUIRE_CONFINEMENT", "REPEAT_COUNT"}, None),
    AGG_ID: ({"if", "needs", "permissions", "runs-on", "steps", "timeout-minutes"}, set(), 5),
    "bench-separation": ({"if", "permissions", "runs-on", "steps", "timeout-minutes"}, set(), 5),
}
JOB_IFS = {DRAFT_GUARD, BENCH_IF, LR_IF, AGG_IF, CHECK_IF}
STEP_IFS = set()  # no step-level `if:` is in use; `save-if` is a `with:` input, not an `if:`
STEP_KEYS = {"name", "run", "uses", "with", "env", "shell"}
STEP_SHELLS = {"vendor verify (digest + audit share one BLOBS.sha read \u2014 chela#84)": "bash"}
STEP_ENV = {  # step label (name, else uses) -> allowed step env keys; other steps allow none
    "cargo test": {"CHELA_REQUIRE_CONFINEMENT", "CI_TEST_PARTITION"},
    "require every shard to succeed": {"SHARD_RESULT"},
    "require every check part to succeed": {"GATES_RESULT", "TEST_RESULT"},
    "build test binaries once": {"TEST_PART"},
    "cargo test repeat": {"TEST_PART"},
    "vendor verify (digest + audit share one BLOBS.sha read \u2014 chela#84)":
        {"EXPECTED_BLOBS_SHA256", "VENDOR_AUDIT_REQUIRE_UPSTREAM"},
    "vendor audit self-test": {"EXPECTED_BLOBS_SHA256"},
    "executor/bench separation gate": {"BASE_REF"},
}
WITH_KEYS = {"actions/checkout": {"persist-credentials", "fetch-depth"},
             "Swatinem/rust-cache": {"shared-key", "save-if", "cache-targets", "cache-directories", "cache-bin"}}
ENV_WRITE_OK = set()  # step names whose `run:` may write GITHUB_ENV / GITHUB_PATH / GITHUB_OUTPUT
ENV_WRITE = re.compile(r"GITHUB_(ENV|PATH|OUTPUT|STATE)\b|::(set-env|add-path|set-output|save-state)")
LR_ACTION = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
CARGO_CMD = re.compile(r"\bcargo\s+(fmt|clippy|check|test)\b|\bscripts/ci-test\.sh\b")
# G18 (#164 r503.1, r550): in check-gates, every gate and gate self-test runs BEFORE the first step
# that may compile or run the PR's crates. A build.rs or proc macro runs as the runner user: it can
# rewrite the checkout (vendor/, BLOBS.sha, any guarded script), shim a tool in the runner-writable
# ~/.cargo/bin that is first on PATH, or leave a process running for the later steps of the job.
# Closed classification (fail closed, r550 M1): every step is in exactly one of PRE_BOUNDARY (an
# explicit allowlist of steps known not to build), PR_CODE_STEPS (may build: clippy, the product
# tests that `cargo build`, the gate-dependency self-test that runs them, and `cargo fmt`, an
# external subcommand a `.cargo/config.toml` alias can turn into `cargo run`) or AFTER_PR_CODE_OK
# (decide no verdict). An unclassified step fails. No PRE_BOUNDARY step may follow a step that is
# not PRE_BOUNDARY. A PRE_BOUNDARY step's run: may not invoke a build tool, bare or by path (#164 r550
# follow-up: `~/.cargo/bin/cargo build`, `/usr/bin/make`; only the exact lines in PRE_TOOL_OK), use a
# $CARGO/$RUSTC/$MAKE variable, or name a script a PR_CODE step runs; and it may carry no `uses:` but
# the one PRE_BOUNDARY_USES pins for its label (an action on a step that keeps an allowlisted name).
PRE_BOUNDARY = {
    "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "provision runner", "toolchain",
    "ensure cargo target cache dir", "cargo cache", "install gate dependencies", "install tmux for the confined-tmux test",
    "workflow injection gate", "workflow injection self-test", "workflow ref-write gate (chela#713)",
    "workflow ref-write self-test (chela#713)", "gates-wired self-test",
    "PR-guard workflow shape self-test (Actions-cost batch)", "runs-on split self-test (CI-HOSTED)",
    "release workflow shape self-test (chela#272)", "release-publish self-test (chela#272)",
    "portability summary self-test (chela#164)", "ci-provision self-test (CI-HOSTED)",
    "ci-test-parts self-test (chela#43)", "claim-drift gate", "claim-drift self-test",
    "vendored-skills gate", "LOC gate", "LOC gate self-test", "fetch vendored upstreams at their pins",
    "vendor verify (digest + audit share one BLOBS.sha read \u2014 chela#84)", "vendor audit self-test",
    "vendor step-ordering red-proof (chela#84)", "local-gates self-test (chela#631)",
    "ci-target-dir self-test (chela#708)", "prepush-fast self-test", "ci-selftest-scope self-test (batch BCI)",
}
PR_CODE_STEPS = {
    "cargo fmt", "gate-dependency self-test", "cargo clippy", "auth negative test (AC4)",
    "worker result contract test (chela#412 P1)", "policy headless enforcement test (chela#103 M1b)",
    "orchestrate black-box test (chela#412 Phase 3)", "session-dir CLI contract test (chela#651 P1a)",
    "plan mode end to end (chela#651 P1d)",
}
AFTER_PR_CODE_OK = {
    "busy-paste repro script (chela#876, self-skipping)": "self-skips in CI (no CHELA_BIN): runs nothing",
    "LOC baselines drift check (advisory, chela#574)": "advisory; ci/test-local-gates.sh reads it after the gate-dependency self-test",
}
# Kept identical to BUILD_TOOL in ci/test-vendor-ordering-redproof.sh.
# A tool name not glued to a word, `.` or `-` before it (so a `/`, a path, still counts) or to a word or `-`
# after it (so `cargo.exe` counts, as it did before #164 r550).
BUILD_TOOL = re.compile(r"(?<![\w.-])(?:cargo(?:-[\w-]+)?|rustc|rustdoc|rustup|clippy-driver|g?make)(?![\w-])"
                        r"|\$\{?(?:CARGO|RUSTC|MAKE)\b")
# Whole lines, from the toolchain step: built-in version flags no alias can replace, and string literals.
PRE_TOOL_OK = {"cargo --version", "got=$(rustc --version)", 'want="rustc $pin "',
               '*) echo "::error::rustc reports \'$got\', expected $pin"; exit 1 ;;'}
PRE_BOUNDARY_USES = {  # PRE_BOUNDARY label -> the only `uses:` that step may carry; other labels: none
    "actions/checkout@11d5960a326750d5838078e36cf38b85af677262": "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
    "cargo cache": "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0",
}
SCRIPT_WORD = re.compile(r"(?:ci|scripts|tools)/[\w./-]+")

# G12 (chela#371, widened in fix round 1): the workflow TEXT of ci.yml is pinned, field by field
# of the parsed mapping (#164 chela#387: not "the whole of ci.yml": YAML comments are not pinned,
# and neither is what a script a step calls contains; G16 below covers those scripts).
# For every step of every job, the SHA-256 of its full mapping as PyYAML parsed it
# (canon(): json.dumps(x, sort_keys=True, separators=(",", ":"))), keyed by step name (a step
# with no name: by its `uses:` string), in step order. So run, env, with, uses, shell, if, id,
# timeout-minutes and any field added later are all covered: a literal EXPECTED_BLOBS_SHA256 in
# place of the repository variable, CHELA_REQUIRE_CONFINEMENT "0", another rust-cache SHA or an
# edited bench-separation step each change a hash. Also pinned the same way: each job's mapping
# minus `steps` (JOB_PINS) and the workflow-level name / on / env / permissions / concurrency
# (WF_PINS). A changed, added, removed or reordered step fails until its entry is updated here,
# in review. The values hashed are what the strict loader (UniqueKeyLoader) returns, which refuses
# any scalar YAML 1.1 and 1.2 read differently, so the hash is of what GitHub reads too.
# Regenerate: python3 - <<'X'
#   import yaml,hashlib,json; d=yaml.safe_load(open('.github/workflows/ci.yml')); d['on']=d.pop(True)
#   h=lambda x: hashlib.sha256(json.dumps(x,sort_keys=True,separators=(',',':')).encode()).hexdigest()
#   print({j:{(s.get('name') or s.get('uses')):h(s) for s in v['steps']} for j,v in d['jobs'].items()})
#   print({j:h({k:x for k,x in v.items() if k!='steps'}) for j,v in d['jobs'].items()})
#   print({k:h(d.get(k)) for k in ('name','on','env','permissions','concurrency')})
# X
class CanonError(Exception):
    """A value G12 cannot hash (not JSON: a date, a set, mixed-type keys). Named, never a traceback
    (#164 chela#387); the strict loader already refuses such values, so this is defence in depth."""


def canon(x):
    try:
        return hashlib.sha256(json.dumps(x, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    except (TypeError, ValueError) as err:
        raise CanonError(f"value cannot be hashed for G12: {err}") from None


STEP_PINS_CHECK = {
    'actions/checkout@11d5960a326750d5838078e36cf38b85af677262': 'e2832866ea44f894dfacfeaba3d6ca66585772cf73fe123d5b5ca6d661db3bf0',
    'provision runner': '5b52e450bd0fe81e40674375220330dd8bf8b8bfbb56d5efd52e18398a2a9a3d',
    'toolchain': '7e801e9d9bba9f40f8a2200c8f2b38fad1298a287c751a3a0d34c82c8670ccc7',
    'ensure cargo target cache dir': '404d61e9e5bbc3a06d94051ba9662a3a692294785127669d6e7357f96943237f',
    'cargo cache': '7ae6fe3f63d3318ed39713b84aaf264fe666a0cb47b2c4513d852f29705f70f3',
    'install gate dependencies': 'e276b24a90f0893e2925e2f766b5aa5ac7c820c258793007fd2af9f035fd2bd6',
    'install tmux for the confined-tmux test': '3e8b248066a9818e39ca420017616de4b18f47b3b03a1f8fa6f5662f5ab8cd6c',
    'workflow injection gate': 'd6ec2abf35e9a5cbf742e6bb29fbff1e44f715457f143f6c21701806495bd17d',
    'workflow injection self-test': '89996ec346b0a1588e2266d06539a18c23dad02ef0fbccaa54ca453485ef3340',
    'workflow ref-write gate (chela#713)': 'dbc8ae4e6355f04e7d225099753d9b47de21ae08a8716937200038ccd080e38f',
    'workflow ref-write self-test (chela#713)': '00e35b134bfc84a274cc48607f66131bd3e75225c708e08cff4e9d95a5142a6c',
    'gates-wired self-test': '8adf39862ec7ef817d31dedc34f02572b75d333dbd6c767f510ae83a0683d869',
    'PR-guard workflow shape self-test (Actions-cost batch)': '66c96153c88659a648c655e6640b8fb8f293223b1dbdd94fecc95f5fdc4cf66a',
    'runs-on split self-test (CI-HOSTED)': '0370048a282a2f781008966521e7e373a4198e45551ec98ecd5438eb9e7b822b',
    'release workflow shape self-test (chela#272)': '6d0265060a56fe0a4e1f1376afc52207ab59ae59b2b04e4638d331fe4c21d04d',
    'release-publish self-test (chela#272)': '9732061635afdfc989a717af5a27d91089c3de1ee47e375d330397d8df17dc7e',
    'portability summary self-test (chela#164)': 'e85cd093d3e1c1f9a23f11773fe010191617fe217dc1c43c5fd673a7b8a25884',
    'ci-provision self-test (CI-HOSTED)': 'e81940dba0b1abb0ca2640ec7c1affe3d26b51e922542255830d40b2128da2cb',
    'ci-test-parts self-test (chela#43)': 'a253b545b9e639435a22996594a05bf8c3402bcfe8e5a51c84da419c56adafc7',
    'claim-drift gate': '35a162443a28aa0fc868b610ee2d9849249e47b225c5906337288f4ebc5e1a83',
    'claim-drift self-test': 'd06687bf867a31429ce79729083fe78e340951d037733c6e9d60125f5eaeb5e6',
    'vendored-skills gate': '25e631acfa57f5348160e9a484c53319419a295d2fec035af07e069fe1424730',
    'LOC gate': '92d22d7beb9875832cb79e10957ae4fa9034f94d24f91ee7811199a3fb543414',
    'LOC gate self-test': '9a291462c54d5b3ebec7be219e42777c8034a78f628ad423f9f7563519ab7d7c',
    'fetch vendored upstreams at their pins': '797ba628b62baba8337c78a728466e97d8b56b6c81523b0fdc11a3d4ac3ae830',
    'vendor verify (digest + audit share one BLOBS.sha read — chela#84)': 'dcdece1e897c35d865995bbf78987ee30bc10890100e3277507ad5af3a462cee',
    'vendor audit self-test': 'c3b4e1e0828ae58ad255515e24223c825f8fc9e73b41f3a05adbb360ccb003b9',
    'vendor step-ordering red-proof (chela#84)': '2ffef5b0b43f6d11a2fe436eb67581452e5cd8e7d08ac2fecb2edbce06557932',
    'local-gates self-test (chela#631)': '287d3c90e12aab5852ceaf7d2652ce20c1013af593d39eb52f9b904edc988a3b',
    'ci-target-dir self-test (chela#708)': '461e4ba216db9bde5f17fd9b29eb726640390ecba7f81bdfb5260e162b88eae7',
    'prepush-fast self-test': '40d9cee9d367fafa1db4a41ca5ebfdb2d31ccc9856e51ce8b20314497615cbc7',
    'ci-selftest-scope self-test (batch BCI)': '8a4ccf3f8e9b269d7b306af3d5da71b06390678b96007f031d8a21ce8da5c5ff',
    'cargo fmt': 'ea0804a81102e28473dd49c558b22121e1e66fe053b511ed70c400943de1a0f6',
    'gate-dependency self-test': 'ec9ccee85e0dc0625528cfb4a08b2f413db85aabf228d1891c071b794f5ff724',
    'cargo clippy': '7fabd9b7a4c79f505e1b10a35cbf2e02f02d5306f07115aaa844891e6e34a76c',
    'busy-paste repro script (chela#876, self-skipping)': '817f9a135c0a57aeeb34db4e41e637a3d007ad9dfa8aa84f4831f31342fa183a',
    'LOC baselines drift check (advisory, chela#574)': 'ad93934f42cae130bf4e71ac6a2c6fc79898bd3d3f301ed8f27190435f4bf6ec',
    'auth negative test (AC4)': 'a3aed73654f699fb269016f52d16aef5bac2dfd999927b0a0ea0ba4d436e9423',
    'worker result contract test (chela#412 P1)': 'fb3c03d42836df5b864a48577cc58602ed8a3bce6880e19b506e6e293524e493',
    'policy headless enforcement test (chela#103 M1b)': '4720cf6c0158017896cc00353f8f917f998f4b2f6b357cc3d5ffa146505c65b3',
    'orchestrate black-box test (chela#412 Phase 3)': 'ee12269493cd6c5b8f9fa6f90f3a434ff957e951f4157c05b9f4c44135695fcf',
    'session-dir CLI contract test (chela#651 P1a)': '55cb786bb21937c28deed4d73ace9a94120e28ba0cd0ff42e15c8b7bdc9784d8',
    'plan mode end to end (chela#651 P1d)': '334756ddf89bfb71882fc19b08b074724ee0a8ea230d10d554ffa8ecf39f0f38',
}
STEP_PINS_LR = {
    'actions/checkout@11d5960a326750d5838078e36cf38b85af677262': 'e2832866ea44f894dfacfeaba3d6ca66585772cf73fe123d5b5ca6d661db3bf0',
    'provision runner': '5b52e450bd0fe81e40674375220330dd8bf8b8bfbb56d5efd52e18398a2a9a3d',
    'toolchain': '7e801e9d9bba9f40f8a2200c8f2b38fad1298a287c751a3a0d34c82c8670ccc7',
    'ensure cargo target cache dir': '404d61e9e5bbc3a06d94051ba9662a3a692294785127669d6e7357f96943237f',
    'cargo cache': 'a772869d3a901600f7d4ae9451bbe53ccb4445df83ff328df96cb68a301038ee',
    'install tmux for the confined-tmux test': '3e8b248066a9818e39ca420017616de4b18f47b3b03a1f8fa6f5662f5ab8cd6c',
    'partition completeness (chela#43)': '69236a6dc1d0ab13d21ebc203c69c04fd1bfe7011b69e51d3e122154d9078b98',
    'build test binaries once': '21f46949b972978ec835498ad4425d8d6145440a6e7c3e1c41087c88d86d9949',
    'cargo test repeat': 'ce2d61949f37116fea10c758f738ebdc12d64ced34e0a059c63c16bf891a4c79',
}
STEP_PINS_BENCH = {
    'actions/checkout@11d5960a326750d5838078e36cf38b85af677262': '22103c7b71f6c198d2e5da423880c9e19fe5f4e0322294375aba82cba775082d',
    'executor/bench separation gate': 'e2e900f0a2574c9015114092510eecc8ee58e5020573f9dad1772f0b99ca62dc',
    'bench separation self-test': '4e542d483669e33a45640f671ade1f539b4a0b20cf86f3c963d0258d504eef9b',
    'bench branch-rule self-test (chela#647)': 'ca5ecec91e02054b141faab5604680bc604a0db6485e9b8cf658f4d37f41eca7',
}
STEP_PINS_TEST = {
    'actions/checkout@11d5960a326750d5838078e36cf38b85af677262': 'e2832866ea44f894dfacfeaba3d6ca66585772cf73fe123d5b5ca6d661db3bf0',
    'provision runner': '5b52e450bd0fe81e40674375220330dd8bf8b8bfbb56d5efd52e18398a2a9a3d',
    'toolchain': '7e801e9d9bba9f40f8a2200c8f2b38fad1298a287c751a3a0d34c82c8670ccc7',
    'ensure cargo target cache dir': '404d61e9e5bbc3a06d94051ba9662a3a692294785127669d6e7357f96943237f',
    'cargo cache': '169f9a63718cc837a76edca54f9fe91dd4154ed4b79386ea6e4c14767eb6ae9f',
    'install tmux for the confined-tmux test': '3e8b248066a9818e39ca420017616de4b18f47b3b03a1f8fa6f5662f5ab8cd6c',
    'cargo test': '6117efd44b10883db3484fad16fd9fdd71d4e5b2d7ad269bc32bb19b6822fd1e',
}
STEP_PINS_CHECKAGG = {
    'require every check part to succeed': '8b44586b7dfc61525c2705123d6a67c7607e7f5e306ae248dc0382fd29d7f920',
}
STEP_PINS_AGG = {
    'require every shard to succeed': '8ecc6a26dd2f9f92b9166c382de886689b81bc83487577a52b562d58cfac0ab2',
}
STEP_PINS = {GATES_ID: STEP_PINS_CHECK, TEST_ID: STEP_PINS_TEST, CHECK_ID: STEP_PINS_CHECKAGG,
             LR_ID: STEP_PINS_LR, AGG_ID: STEP_PINS_AGG, "bench-separation": STEP_PINS_BENCH}
JOB_PINS = {
    'check': '0fb07304cd05819873c0a704466cc3c1fc73d0af36b605cf54f7ca8c423f1b5c',
    'check-gates': 'a2716dab4a783dca855152cfcad03902b92209dcbbfc06e262d80e3af4b3755f',
    'check-test': '03c42b2c4f825a8ff563adf80ac10ba5f39fd57ed803147799f59853d69afdb9',
    'linux-repeat-shard': '07b441e6cae96ac9c41d22c80e990a38e4ea23373515a6db3b3154097f16742f',
    'linux-repeat': 'ca47b119130ef5c32711e5cb66a063e8cd58d43c0424a333a4f0dca0faae05a2',
    'bench-separation': '8a5fca6f90cc528403dbc61113d6bca4f7fe011c7d1b672b0dd1af1eea3da189',
}
WF_PINS = {
    'name': 'ef173e6ef1eadabebf697a84c0c819b54cd6176f87a2d15098eb6316e5d84b12',
    'on': '4d66111a10ea8102c8da15e3969ea8d447af7dfb9148a0cd3083b17fe4bcc2ba',
    'env': 'cc39a45d97e39f4baa470365c41ed7045cdcb0a5d69d2aab6aabdeb1fb07fc7b',
    'permissions': 'd8d6aceb1abc41990618a503082c3badcca8897feee0976f222af5b74e30bec2',
    'concurrency': '9edcb85136ae3d3fe16c1387b0d2de32ce4fa781d0be2b2434ed5e8a637fe476',
}
USES_SHA = re.compile(r"^(actions/checkout|Swatinem/rust-cache)@[0-9a-f]{40}$")
TAG_USES_ALLOW = frozenset()
# G16 (#164 chela#391): G12 pins the run: TEXT, not the scripts that text runs. Those are pinned by
# the existing acknowledgement gate: every repository file a ci.yml run: names must be one of
# GUARDED_FILES in scripts/ci-integrity-guard.sh, so a PR that edits one needs the `ci-change`
# label (that guard runs from the BASE branch under pull_request_target, so a PR cannot also drop
# the entry unlabelled). Every path-like token of every run: is classified, closed: a guarded repo
# file, a RUN_DATA file (with why it is not guarded) or a RUN_NOT_PATHS word. Anything else fails,
# including a script named without a directory and a non-canonical path (`./ci/x`, `a/../b`).
# LIMIT: one level. What a guarded script itself calls is not followed here (the scripts it calls
# are mostly guarded too), nor the crates a step builds and tests.
GUARD_SCRIPT = "scripts/ci-integrity-guard.sh"
RUN_DATA = {  # repo files a run: READS as data, and why they are not GUARDED_FILES
    # ci/rust-toolchain.version is not here: it is in GUARDED_FILES since 164-c3.2, and an entry in
    # both would let RUN_DATA answer first. G16 refuses any overlap (RUN_DATA must stay unguarded data).
    "ci/gate-requirements.txt": "the gate Python deps, pinned by version and hash (not label-guarded)",
    "vendor/claw-code-f77886a/BLOBS.sha": "bound by vars.EXPECTED_BLOBS_SHA256, outside any PR checkout",
}
RUN_NOT_PATHS = {  # path-like words of the run: texts that are not repository files
    "/dev/null", "/bin/tmux", "/usr/bin/tmux",  # system paths
    "origin/$BASE_REF",  # a git ref (bench-separation gate)
    "setuptools/wheel/Cython/packaging",  # a shell comment in the gate-dependency install step
    "vendor",  # a word of an error message in the vendor verify step
}
# #164 round 2 (B-M1): the token regex alone is open (`cd ci && bash helper`, `python3 -m ci.x`,
# `find ... -exec`, base64). One closure on top: every shell word that is an existing path from the
# repo root is classified like a path token. The INDIRECTION word list that used to sit here (a
# judgement of the bash text) is gone (#164 option A, 2026-12-27): what a run: says is now accepted
# because its exact text is pinned (G12 for ci.yml, RUN_PINS below for every other workflow) and the
# pin moved under review, never because a reader of the bash judged it safe. No bash is parsed.
RUN_TOKEN = re.compile(r"[^\s'\"`;|&()<>=]*/[^\s'\"`;|&()<>=]*|[^\s'\"`;|&()<>=/]+\.(?:sh|bash|py|pl|rb)\b")

# G16 RUN_PINS (#164): every workflow other than ci.yml (ci.yml is G12's), and every tracked composite
# action, is pinned WHOLE, in three parts so that a failure says where the change is:
#   '@top'  the SHA-256 of canon() of every top-level key but `jobs` (name, on, permissions, env, defaults,
#           concurrency and any other); for an action every key but `runs`
#   job id  (the SHA-256 of the job mapping minus `steps`: if, needs, strategy, permissions, runs-on,
#           services, container, continue-on-error and any other key; then the ORDERED list of ALL its
#           steps, each as (label, SHA-256 of the whole step mapping): run and uses steps alike).
#           An action has one "job", `runs`. A label is the step's name, else its `uses:`.
# No key is listed by name in the code, so a key GitHub adds later is pinned too.
# What is compared, with no normalisation but sorted mapping keys: the value the strict loader (UniqueKeyLoader)
# returns, which is what the runner receives; the key `on` is the string "on" there. Not the file bytes:
# a YAML presentation change that gives the same value (block style, indentation, a comment outside a
# scalar) is not a change of what runs. Workflow files, and action.yml / action.yaml files, are under the
# ci-change rule too (scripts/ci-integrity-guard.sh). Line endings: a CR anywhere in a workflow or action
# file is refused at load (strict_load: exit 2), so a CRLF file never reaches the pin. A character a
# reviewer cannot tell from a plain space or from nothing (see invisible()) that reaches a value, by a YAML
# escape or as it is, changes the hash, and is refused even when re-pinned.
# Closed table: a workflow or job with no entry, an added, removed, renamed or reordered step, a changed
# step, job or top-level key, and a pin that matches nothing (a removed job or workflow file) all fail.
# Removing a step fails too, until it is re-pinned: dropping a gate is a change a reviewer must see.
# LIMIT: what a pinned step reaches is not pinned: the script a run: calls, the Dockerfile or JavaScript
# of a local action, a reusable workflow or action of another repository (its `uses:` ref is pinned).
# YAML comments are not pinned either.
# Review checklist for a re-pin (this file is in GUARDED_FILES, so the PR needs ci-change): no ${{ }}
# interpolated into run: text, every script it names is guarded, no new network fetch or `curl | sh`, no PYTHON* or BASH_ENV env, python run as `python3 -I` or PYTHONSAFEPATH=1,
# every `uses:` at a 40-hex SHA, no wider `permissions:`, no weaker `if:` or `continue-on-error:`.
# Regenerate: bash ci/test-runs-on-split.sh --print-pins
#   prints the whole table (composite actions included) as it must stand below, computed by the code
#   that checks it. A new action file must be tracked (`git add`) to be seen. M437 pins that the output is this text.
RUN_PINS = {
    '.github/workflows/bench.yml': {
        '@top': '0ed82dc6c7d609d3ca823cf5ac956af1c3827501956bbda1d79b499b350300b8',
        'bench': ('81aa9a441622fce74313bbea7574c6099428ff72a4fdaed9ee59aa3cfb298848', [
            ('actions/checkout@11d5960a326750d5838078e36cf38b85af677262', 'e2832866ea44f894dfacfeaba3d6ca66585772cf73fe123d5b5ca6d661db3bf0'),
            ('provision runner', '9179ee3240027011c20c515ac3c2a33095ba823e44e39e8059662371b51c408b'),
            ('install gate dependencies', 'ddab4fec753b832ad7fdee18caea0b1fc661ea7ff3e4e457809ae3adda634e95'),
            ('bench tests', '7ff4a4cc2e972dc70b62e66b49ffbb0c56daa905e05a9e566b05e1b0a80ae2e5'),
        ]),
    },
    '.github/workflows/gate-rules-guard.yml': {
        '@top': '5da65a55166c2c2668058f9cce3dec66ab336a946d726777a065dddb782b4b45',
        'gate-rules-guard': ('9e0f951e6bceb41814be7e67f5cfe5cf5d808315af99a39bc312cbce1c7f0cfb', [
            ('actions/checkout@11d5960a326750d5838078e36cf38b85af677262', '551f68b57de937d70d92309f63f0575c80badcc4344e238c9d7f0eebc9f28cf5'),
            ('fetch PR head (objects only — never checked out, never executed)', 'b071ba2310c52796d99784d8a85d11071173eaa0af1353565818e8bf435cbca1'),
            ('gate-rules guard', '434af222710153bc61d7f9c8c514d0cf3f8294a72ce569d530340a3f82a88b4e'),
            ('gate-rules guard self-test', 'a50f28986e97a8eb03f111114a56c55bf470baf2c478e958be0719db065a190c'),
            ('ci-integrity guard', '2f671c164ac7f37210d8c8cea52feddc830c36c61398b4be99d29d55d7a772c5'),
            ('ci-integrity guard self-test', '8f6722fecc0463ac8f69d00341d696025cfc622e7c995c5eb9006da667259592'),
            ('bench/** only from a bench/* branch (chela#647)', '52cb8584a149185173803faa98e2afc689b6934cc629cba4cf1c860bab5111d6'),
            ('guard-workflow golden self-test', 'b4bb994233e2a0f374d22186097084a17308969d0ddb7c8d47517170d4c80c83'),
        ]),
    },
    '.github/workflows/portability.yml': {
        '@top': '2f5ead7cbceda55131d15bfa76b5cb73a6fe99dce44e14985eff9e6511b3fc0f',
        'portability': ('1b3640ad6defd90969edcea402f5c02a11c29afdd5bc8a95abe4f63afe1f29bc', [
            ('actions/checkout@11d5960a326750d5838078e36cf38b85af677262', 'e2832866ea44f894dfacfeaba3d6ca66585772cf73fe123d5b5ca6d661db3bf0'),
            ('Provision toolchain', '6a53441b1f74eca9f12f935b0021da8ea28a3f3da119d2dff747802ec8bcffb1'),
            ('Show hosted toolchain', '69e34d656df6ed1922c56b25b47894e7605fc57dedede65faf2d557f31936445'),
            ('Build workspace', 'bce3407aebb43fccf5f4b0be602efeae3bd0b92794b358edca29ff48f232e91c'),
            ('Test workspace', '655fae3bfe4890c2dd8b6ec8ecd9989cb8843c466c748c42ae672b4974507177'),
            ('Summarize portability', 'bf381c90cfe0c7e0d9c70043a139ff1261385a38a113442abfa8574c265e21ed'),
            ('Upload full logs', 'd9211a694ebf40239926bf346676ade220d797644546b8cf3228936ec861f72c'),
            ('Portability verdict', 'a720d99a1fc405b76b435f8faec19c4af9a4da1676feab3d4fd6484ddefd1090'),
        ]),
    },
    '.github/workflows/release.yml': {
        '@top': '2633b0b7eb51ee3e5d97df3303e705ce125e895d8d70cc37378e1ad70d738886',
        'verify': ('8a0b7b6947db0b339473028ab6dbc8483d2bbb872c97d6fccbb744c075502948', [
            ('Validate the requested tag', '8cc069379241609bea93c7e991126facf148bf676f7b7d53018fd9ba188b7a56'),
            ('actions/checkout@11d5960a326750d5838078e36cf38b85af677262', '80bb848b1dc6252ac09952c92ebd58f38767a614157d9402295dc24437ed3a68'),
            ('Verify tag, branch and version', '0ec54ed2808d89f55efa1b4e78759de4378f66e8176e14e52306c27d5fcc6872'),
        ]),
        'build': ('b6615f99e3f3482512b5fbe9d5a7dbe7b4129e0f8d901d710106a95029f5e2ed', [
            ('actions/checkout@11d5960a326750d5838078e36cf38b85af677262', 'cec7aaf45abc0a66ebd5da3b4de69e4b72a89877779f442938ed9aded88e83ac'),
            ('Provision toolchain', '1f6e3597c2447bf6b55515181b7ad4854fea1ce58e70b3664735b971030c84b3'),
            ('Add target', '0ee139119dca5713d2acefcf56103a6c684527afea8729627d4ab586af83ee33'),
            ('Build', '8a0f5251c077f654044a8c7b362c683afc46964e1e65d745bfdd3af2b1557741'),
            ('Smoke test', 'd643cf8505dad3e7f434357803c3b884944c4043e1abe520e237d4058a21570f'),
            ('Package', 'c58361eed54028fac6f9930efb3c06dcbe5114676721bc78a691e12947228efe'),
            ('actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02', '4df51c892292da310fd41fe41664536d0ae982777f773d02b78bdd73c9c9c171'),
        ]),
        'attest': ('a01a539820ebd2e4782e424de9af4a0a06b6c8a4de5739cb20a2e2c49f216731', [
            ('actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333', '861c57dea69bc85bb022d137da0deca1b7cf70ac3f0ed475ec9079bec251f3ca'),
            ('Check the artifacts and write SHA256SUMS', '5ad6d74c4124aab7fd70fcb8c9da7a3870e6f0f3f9bacb434c86736412ab054f'),
            ('Attest aarch64-apple-darwin', 'da2031cc307e9e5c25d8f2b6d262d5d6ea63e500816fd5f88e0086436580862a'),
            ('Attest aarch64-unknown-linux-gnu', '198c8f9e9fcd5810de9745eb612eb1b00a27a46070e71345d882fcecce0331a2'),
            ('Attest x86_64-apple-darwin', 'aea1dfe88d2e0f0e778dcad2ac5f2b889002568eccf8be72ba0c495d83b454f2'),
            ('Attest x86_64-unknown-linux-gnu', '59e3c7b7d0818f2c816532afe2232cb30c3924d288121fff82c56df764f47552'),
            ('Attest SHA256SUMS', '90c3650086ccb719a5f15776249bf8f8f5c1acc27ae4682f5b71a86e00798f31'),
            ('Keep the Sigstore bundles', '1dd9aca53774fce50acbcaa443ee1d3d6ab7da4baab638c46bb3ab826fe7bc66'),
            ('actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02', '730e402b28453eebaefbc024ba2a50eab540dc4ef53e236e0b9f2622cf3ddb50'),
        ]),
    },
    '.github/workflows/tui-matrix.yml': {
        '@top': '38a9be2d3fef79a4a9af5906ab60e00e1b52d28c7d56a6a118a37d92b1c0253c',
        'tui-matrix': ('236dc76a6f4df82212d9c83725d54976bc9c31c20a14df6fbc2e19aad66c9acd', [
            ('actions/checkout@11d5960a326750d5838078e36cf38b85af677262', 'e2832866ea44f894dfacfeaba3d6ca66585772cf73fe123d5b5ca6d661db3bf0'),
            ('provision toolchain', '939b6777a1ec825ff39662169ba043fa9ab5510dc5a66afec0aa221b85b3edc6'),
            ('toolchain', 'c36ed61c51cfd9b8d67c57a8b97015956667781d0c696d00beab09ceb8f5d91e'),
            ('build chela-tui', 'ac31672a028b55fed741ec2d0676550f660b7dc807c0709d21081128caa8dd2f'),
            ('test chela-tui', 'bee120d81c016aa0a41bf708af8ed2c1420e1dfdcb2611528fc77915c779e5b9'),
        ]),
    },
}
RUN_PIN_MAX_DEPTH = 32  # the one depth authority: a deeper value is refused before canon() recurses
RUN_PIN_REGEN = "re-pin in RUN_PINS under ci-change (see its Regenerate: comment)"
WF_DIR = ".github/workflows"
ACTION_NAMES = ("action.yml", "action.yaml")


def pin_depth_ok(x):
    """True when x nests no deeper than RUN_PIN_MAX_DEPTH. Iterative, so no input can exhaust the stack."""
    stack = [(x, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > RUN_PIN_MAX_DEPTH:
            return False
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)
    return True


def pin_hash(x):
    """canon() behind the depth cap; None when x cannot be hashed (too deep, or not JSON)."""
    if not pin_depth_ok(x):
        return None
    try:
        return canon(x)
    except CanonError:
        return None


# Blank or zero-width characters whose category is a letter, mark or symbol: the combining grapheme
# joiner, the Hangul and Khmer fillers, the Mongolian and the variation selectors, the braille blank.
BLANK_LOOKING = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0"
                           "\U000e0100-\U000e01ef]")


NOT_PLAIN = re.compile(r"[^\n\t -~]")  # the only characters invisible() has to look up


def invisible(text):
    """The first character of a text a reviewer cannot see, or cannot tell from a plain space, in a diff;
    or None. Control, format, surrogate and private-use characters, every separator but U+0020 (U+00A0,
    U+2028, U+2029, ...) and BLANK_LOOKING; newline and tab are allowed."""
    import unicodedata
    for ch in NOT_PLAIN.findall(text):
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Zs", "Zl", "Zp") or BLANK_LOOKING.match(ch):
            return ch
    return None


def invisible_in(x):
    """invisible() over every key and string value of x, or None. Iterative; a value deeper than
    RUN_PIN_MAX_DEPTH is not entered, because pin_hash() refuses it."""
    stack = [(x, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str) and invisible(node):
            return invisible(node)
        if depth <= RUN_PIN_MAX_DEPTH and isinstance(node, dict):
            stack.extend((v, depth + 1) for kv in node.items() for v in kv)
        elif depth <= RUN_PIN_MAX_DEPTH and isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)
    return None


def pin_parts(path, doc):
    """(top, jobs) of a workflow or composite action: together the whole of doc. jobs is None when it is
    not a mapping. The path decides, not the content: a file directly in WF_DIR is a workflow."""
    if not isinstance(doc, dict):
        return {}, None
    if os.path.dirname(path) == WF_DIR:
        jobs = doc.get("jobs")
        return {k: v for k, v in doc.items() if k != "jobs"}, jobs if isinstance(jobs, dict) else None
    return {k: v for k, v in doc.items() if k != "runs"}, {"runs": doc.get("runs")}


def job_parts(job):
    """(the job minus its steps, [(label, step)]). A `steps` that is not a list stays in the first part."""
    if not isinstance(job, dict) or not isinstance(job.get("steps"), list):
        return job, []
    labelled = []
    for i, st in enumerate(job["steps"]):
        names = [st.get(k) for k in ("name", "uses") if isinstance(st.get(k), str)] if isinstance(st, dict) else []
        labelled.append((names[0] if names else f"(unnamed step {i})", st))
    return {k: v for k, v in job.items() if k != "steps"}, labelled


def pin_entry(path, doc):
    """The RUN_PINS entry of one file as it is now."""
    top, jobs = pin_parts(path, doc)
    entry = {"@top": pin_hash(top)}
    for jid, job in (jobs or {}).items():
        rest, steps = job_parts(job)
        entry[jid] = (pin_hash(rest), [(label, pin_hash(st)) for label, st in steps])
    return entry


def render_pins(table):
    """RUN_PINS as source text, byte for byte as it stands in this file (--print-pins, M437)."""
    out = ["RUN_PINS = {"]
    for path, entry in sorted(table.items()):
        out += [f"    {path!r}: {{", f"        '@top': {entry['@top']!r},"]
        for jid, pin in entry.items():
            if jid != "@top":
                out.append(f"        {jid!r}: ({pin[0]!r}, [")
                out += [f"            ({label!r}, {sha!r})," for label, sha in pin[1]]
                out.append("        ]),")
        out.append("    },")
    return "\n".join(out + ["}"]) + "\n"


def pin_scopes(docs):
    """What RUN_PINS covers: every workflow but ci.yml, and every composite action."""
    scopes = {path: doc for path, doc in composite_actions().items() if os.path.dirname(path) != WF_DIR}
    scopes.update((path, doc) for path, doc in docs.items() if path != WF_DIR + "/ci.yml")
    return scopes


def invisible_problems(path, doc):
    """G16: no key or value of a workflow or action holds an invisible character, pinned or not."""
    found = []
    top, jobs = pin_parts(path, doc)
    ch = invisible_in(top)
    if ch:
        found.append(f"G16 {path}: a top-level key holds the invisible character U+{ord(ch):04X} (refused even when pinned)")
    for jid, job in (jobs or {}).items():
        rest, steps = job_parts(job)
        ch = invisible_in([jid, rest])
        if ch:
            found.append(f"G16 {path} job {jid!a}: a job key holds the invisible character U+{ord(ch):04X} "
                         "(refused even when pinned)")
        for label, st in steps:
            ch = invisible_in(st)
            if ch:
                found.append(f"G16 {path} job {jid} step {label!a}: holds the invisible character U+{ord(ch):04X} "
                             "(refused even when pinned)")
    return found


def unloaded_workflows(tracked, loaded):
    """G19: the tracked entries directly in the workflow directory (any letter case) that were not loaded.
    GitHub runs a dot-named workflow file (seen in public repositories, 2026-12-28), and glob skips it.
    tracked holds directories too, so a subdirectory is refused by its own name: no workflow belongs there."""
    return [f"G19 {path}: in the workflow directory but not loaded by this check (GitHub runs dot-named "
            "workflow files too): a workflow needs a plain lower-case *.yml name, and a subdirectory or any "
            "other file belongs elsewhere" for path in sorted(tracked)
            if os.path.dirname(path).lower() == WF_DIR and path not in loaded]


def linked_files(tracked, loaded):
    """G20: every workflow or action file, or the workflow directory itself, that is a symlink. The loader
    follows a link, so its pin would hold for the target's text while the tracked file is only a path."""
    paths = {".github", WF_DIR} | set(loaded) | {p for p in tracked if os.path.basename(p) in ACTION_NAMES}
    return [f"G20 {path}: is a symlink: a workflow or action must be a regular file" for path in sorted(paths)
            if os.path.islink(path)]


def run_pin_problems(scopes, pins):
    """G16 RUN_PINS: scopes maps a path to its parsed document; pins is RUN_PINS."""
    found = []
    for path in sorted(set(pins) - set(scopes)):
        found.append(f"G16 RUN_PINS entry {path} matches no workflow (stale pin): {RUN_PIN_REGEN}")
    for path, doc in sorted(scopes.items()):
        found += invisible_problems(path, doc)
        top, jobs = pin_parts(path, doc)
        if jobs is None:
            found.append(f"G16 {path}: jobs is not a mapping")
            continue
        if path not in pins:
            found.append(f"G16 {path}: a workflow with no RUN_PINS entry (closed table): {RUN_PIN_REGEN}")
            continue
        pin, now = pins[path], pin_entry(path, doc)
        if now["@top"] is None or now["@top"] != pin.get("@top"):
            found.append(f"G16 {path}: a top-level key changed (keys now {sorted(top)}; pinned "
                         f"{str(pin.get('@top'))[:8]}, now {str(now['@top'])[:8]}): {RUN_PIN_REGEN}")
        for jid in sorted(set(pin) - set(jobs) - {"@top"}):
            found.append(f"G16 RUN_PINS entry {path}/{jid} matches no job (stale pin): {RUN_PIN_REGEN}")
        for jid, job in jobs.items():
            rest, steps = job_parts(job)
            if not isinstance(job, dict):
                found.append(f"G16 {path} job {jid}: not a mapping")
                continue
            if "steps" in job and not isinstance(job["steps"], list):
                found.append(f"G16 {path} job {jid}: steps is not a list")
            for label, st in steps:
                if not isinstance(st, dict):
                    found.append(f"G16 {path} job {jid}: a step is not a mapping")
                elif "run" in st and not isinstance(st["run"], str):
                    found.append(f"G16 {path} job {jid} step {label!r}: run: is not a string")
            if jid not in pin or jid == "@top":
                found.append(f"G16 {path} job {jid}: a job with no RUN_PINS entry (closed table; steps "
                             f"{[label for label, _ in steps]}): {RUN_PIN_REGEN}")
                continue
            (sha, shas), (want, wants) = now[jid], pin[jid]
            if sha is None or sha != want:
                found.append(f"G16 {path} job {jid}: a job key other than steps changed (keys now {sorted(rest)}; "
                             f"pinned {str(want)[:8]}, now {str(sha)[:8]}): {RUN_PIN_REGEN}")
            labels, pinned = [label for label, _ in shas], [label for label, _ in wants]
            if labels != pinned:
                found.append(f"G16 {path} job {jid}: step list changed (new {[l for l in labels if l not in pinned]}, "
                             f"missing {[l for l in pinned if l not in labels]}, or reordered): {RUN_PIN_REGEN}")
                continue
            for (label, sha), (_, want) in zip(shas, wants):
                if sha is None or sha != want:
                    found.append(f"G16 {path} job {jid} step {label!r}: step changed (pinned {str(want)[:8]}, "
                                 f"now {str(sha)[:8]}): {RUN_PIN_REGEN}")
    return found


class GuardListError(Exception):
    """GUARDED_FILES could not be read from the guard script: G16 cannot run, so it fails closed."""


def parse_guarded(text):
    """The GUARDED_FILES bash array of scripts/ci-integrity-guard.sh: one bare path per line,
    `#` comments allowed. Any other shape is refused (GuardListError), never read loosely."""
    m = re.search(r"^GUARDED_FILES=\(\n(.*?)^\)$", text, re.S | re.M)
    if not m:
        raise GuardListError(f"{GUARD_SCRIPT}: no GUARDED_FILES=( ... ) array")
    files = set()
    for line in m.group(1).splitlines():
        entry = line.split("#", 1)[0].strip()
        if entry and not re.fullmatch(r"[A-Za-z0-9_.][A-Za-z0-9_./-]*", entry):
            raise GuardListError(f"{GUARD_SCRIPT}: GUARDED_FILES entry {entry!r} is not one bare path")
        if entry:
            files.add(entry)
    if not files:
        raise GuardListError(f"{GUARD_SCRIPT}: GUARDED_FILES is empty")
    return frozenset(files)


class TrackedListError(Exception):
    """The tracked tree could not be read (`git ls-files`): G16 cannot classify, so it fails closed."""


def read_tracked():
    """Every tracked path, read once from the git index, plus each directory above one. G16 classifies
    words against this, not the filesystem (#164 chela#516 A2-M1): an untracked `target/` or a stray
    local file is not part of what CI checks out, so it must not decide the verdict. A tracked path
    is classified exactly as when the filesystem was read. RUNS_ON_SPLIT_TRACKED_LIST names a file
    with the same `git ls-files -z` bytes: the scratch copies of the M274 and M306 runs have no .git."""
    import subprocess
    listing = os.environ.get("RUNS_ON_SPLIT_TRACKED_LIST")
    if listing is not None and not os.environ.get("RUNS_ON_SPLIT_SHADOW_CHILD"):
        # Only the M274 child (which has no .git) may replace the tracked list. Anywhere else the
        # variable could hide a tracked path from G16, so it is refused, not ignored (A-M1, B-L1).
        raise TrackedListError("RUNS_ON_SPLIT_TRACKED_LIST is set outside the M274 scratch run (refused, exit 2)")
    try:
        if listing:
            raw = open(listing, "rb").read()
        else:
            raw = subprocess.run(["git", "ls-files", "-z"], check=True, capture_output=True).stdout
    except (OSError, subprocess.SubprocessError) as err:
        raise TrackedListError(f"cannot read the tracked tree: {err}") from None
    paths = set()
    for item in raw.split(b"\0"):
        if not item:
            continue
        path = item.decode("utf-8", errors="surrogateescape")  # retain undecodable names for directory checks
        paths.add(path)
        parts = path.split("/")
        paths.update("/".join(parts[:i]) for i in range(1, len(parts)))
    if not paths:
        raise TrackedListError("the tracked tree is empty")
    return frozenset(paths)


def is_tracked(word):
    """True when the word names a tracked file, or a directory holding one (a trailing slash is the same dir)."""
    return word in TRACKED or (word.endswith("/") and word.rstrip("/") in TRACKED)


def only_pinned_actions(word):
    """True when the word names a tracked directory whose every tracked file is an action file with an entry
    in RUN_PINS (#545 668-7). Nothing in it is unreviewed, so a run: word that happens to be its name (an
    ignored `target`, a word of a message) says nothing. Any other file in it, or no pin, and it is a path."""
    prefix = word.rstrip("/") + "/"
    below = {p for p in TRACKED if p.startswith(prefix)}
    files = below - {p[:i] for p in below for i, ch in enumerate(p) if ch == "/"}
    return bool(files) and all(not re.search(r"[\udc80-\udcff]", p) and os.path.basename(p) in ACTION_NAMES
                               and p in RUN_PINS for p in files)


# G17 (#164 chela#519 B-I1): a python in a workflow run: puts the cwd (the checkout root) first on
# sys.path unless it is isolated, so a PR-added root yaml.py / json.py / pytest.py would run before
# any gate. Every python / python3 / pythonX.Y command word in a run: line of every workflow (and
# every tracked composite action) must carry -I or -P among its options before the script
# (-c, -m, `-` or a file), or be prefixed with PYTHONSAFEPATH=1 on the same command.
PYTHON_WORD = re.compile(r"^(?:\S*/)?python(?:3(?:\.[0-9]+)?)?$")
ISOLATING = re.compile(r"^-[A-Za-z]*[IP][A-Za-z]*$")


def python_problems(run):
    """The unisolated python command words of a run: text, as (line, why) pairs."""
    bad = []
    for line in run.splitlines():
        if line.lstrip().startswith("#"):
            continue
        toks = line.split()
        for i, tok in enumerate(toks):
            if not PYTHON_WORD.match(tok):
                continue
            if i and toks[i - 1] == "PYTHONSAFEPATH=1":
                continue
            isolated = False
            for opt in toks[i + 1:]:
                if ISOLATING.match(opt):
                    isolated = True
                    break
                if not opt.startswith("-") or opt == "-":
                    break  # the -c / -m argument or the script starts here: later flags are not python's
            if not isolated:
                bad.append(line.strip())
    return bad


def composite_actions():
    """Every tracked composite action (action.yml / action.yaml at any depth), read by load(), the strict
    file loader the workflows go through: a file it refuses (duplicate key, ambiguous scalar, CR) is exit 2."""
    found = {}
    for path in sorted(TRACKED):
        if os.path.basename(path) in ACTION_NAMES and os.path.isfile(path):
            found[path] = load(path)
    return found


def run_path_problem(tok):
    if tok in RUN_NOT_PATHS or tok in RUN_DATA:
        return None
    parts = tok.split("/")
    if len(parts) > 1 and all(p not in ("", ".", "..") for p in parts) and os.path.isfile(tok):
        if tok in GUARDED:
            return None
        return f"{tok} is a repository file a run: names, but not in {GUARD_SCRIPT} GUARDED_FILES"
    return f"cannot classify {tok!r} (not a canonical guarded repo path, RUN_DATA or RUN_NOT_PATHS)"


def triggers(doc):
    on = doc.get("on")
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return set(on)
    return set(on or {})


def hosted_labels(value, where):
    labels = [value] if isinstance(value, str) else value
    if not isinstance(labels, list) or not labels:
        return [f"{where}: runs-on {value!r} is not a label or a non-empty list"]
    return [f"{where}: label {l!r} is not GitHub-hosted" for l in labels
            if not isinstance(l, str) or not HOSTED.match(l)]


# The tokens a matrix expression may hold (#164 70.1). Anything else (a number, `[`, `.`, another
# context or function) is a token the classifier cannot place, and fails closed.
MATRIX_TOKEN = re.compile(r"\s+|'(?:[^']|'')*'|&&|\|\||==|!=|!|\(|\)|,|fromJSON\b|contains\b"
                          r"|github\.event\.pull_request\.labels\.\*\.name\b|github\.event_name\b")


def matrix_expr(expr, where):
    """S3 matrix value: every literal is classified by its position, so a bare string label is
    judged like a JSON list (#164 70.1). A literal in a VALUE position (start, after `(`, `&&` or
    `||`) is what the matrix resolves to: a JSON list of hosted labels, or one hosted label. A
    literal next to == / != or inside contains() is only compared. Contexts are read only as
    comparands: github.event_name next to == / !=, the label names as contains()'s first argument."""
    body = EXPR.match(expr)
    if not body:
        return [f"{where}: matrix value {expr!r} is neither a list nor an expression"]
    body = body.group(1)
    found = []
    for ctx in sorted(set(m.group(0) for m in CONTEXT.finditer(LITERAL.sub("''", body)))):
        if ctx not in MATRIX_CONTEXTS:
            found.append(f"{where}: matrix expression reads {ctx}")
    for fn in sorted(set(CALL.findall(LITERAL.sub("''", body)))):
        if fn not in MATRIX_CALLS:
            found.append(f"{where}: matrix expression calls {fn}()")
    toks, pos = [], 0
    while pos < len(body):
        m = MATRIX_TOKEN.match(body, pos)
        if not m:
            return found + [f"{where}: matrix expression: cannot classify {body[pos:pos + 20]!r} (fail closed)"]
        if m.group(0).strip():
            toks.append(m.group(0))
        pos = m.end()
    values, opens = 0, []  # opens: one entry per open `(`, True when it is contains()'s
    for i, tok in enumerate(toks):
        prev = toks[i - 1] if i else None
        nxt = toks[i + 1] if i + 1 < len(toks) else None
        if tok in ("fromJSON", "contains"):
            if nxt != "(":
                found.append(f"{where}: matrix expression: cannot classify {tok!r} not called")
        elif tok == "(":
            opens.append(prev == "contains")
        elif tok == ")":
            if not opens:
                found.append(f"{where}: matrix expression: cannot classify an unbalanced ')'")
            else:
                opens.pop()
        elif tok == "github.event_name":
            if "==" not in (prev, nxt) and "!=" not in (prev, nxt):
                found.append(f"{where}: matrix expression reads github.event_name outside a comparison")
        elif tok.startswith("github."):
            if not (prev == "(" and opens and opens[-1] and nxt == ","):
                found.append(f"{where}: matrix expression reads {tok} outside contains() (as its first argument)")
        elif tok.startswith("'"):
            lit = tok[1:-1].replace("''", "'")
            if prev in ("==", "!=") or nxt in ("==", "!=") or (opens and opens[-1] and prev in ("(", ",")):
                continue  # a comparand: compared, never a runner label
            if prev not in (None, "(", "&&", "||"):
                found.append(f"{where}: matrix expression: cannot classify the literal {lit!r} after {prev!r}")
                continue
            values += 1
            if lit.startswith("["):
                try:
                    found += hosted_labels(json.loads(lit), where)
                except ValueError:
                    found.append(f"{where}: matrix literal {lit!r} is not JSON")
            elif not HOSTED.match(lit):
                found.append(f"{where}: matrix value {lit!r} is not GitHub-hosted")
    if opens:
        found.append(f"{where}: matrix expression: cannot classify an unclosed '('")
    if not values:
        found.append(f"{where}: matrix expression has no label value (a JSON list or a hosted label)")
    return found


def runs_on(job, where, pr_triggers):
    if "uses" in job:
        return [f"{where}: a reusable workflow job; its runner is not visible here"]
    value = job.get("runs-on")
    if isinstance(value, dict):
        return [f"{where}: runs-on group/labels form is not supported"]
    if isinstance(value, str) and "${{" in value:
        m = S2.match(value)
        if m:
            if pr_triggers != {"pull_request"}:
                return [f"{where}: S2 needs the PR-derived triggers to be exactly ['pull_request'],"
                        f" got {sorted(pr_triggers)}: every other event resolves to {m.group(2)}"]
            return hosted_labels(m.group(1), where + " (pull_request branch)")
        m = S3.match(value)
        if m:
            strategy = job.get("strategy")
            if strategy is not None and not isinstance(strategy, dict):
                return [f"{where}: strategy {strategy!r} is not a mapping"]
            matrix = (strategy or {}).get("matrix")
            if isinstance(matrix, str):
                return [f"{where}: the whole matrix is an expression"]
            if not isinstance(matrix, dict) or m.group(1) not in matrix:
                return [f"{where}: matrix.{m.group(1)} is not defined"]
            found = []
            for extra in ("include", "exclude"):
                if extra in matrix:
                    found.append(f"{where}: matrix {extra} is not supported")
            val = matrix[m.group(1)]
            if isinstance(val, str):
                return found + matrix_expr(val, where)
            return found + hosted_labels(val, where)
        return [f"{where}: runs-on expression {value!r} is not an allowed shape"]
    return hosted_labels(value, where)


def check(docs):
    found = []
    for path, doc in sorted(docs.items()):
        if not isinstance(doc, dict):
            found.append(f"{path}: not a mapping")
            continue
        unknown = set(map(str, triggers(doc))) - KNOWN_EVENTS
        if unknown:
            found.append(f"{path}: unknown trigger(s) {sorted(unknown)}: not in KNOWN_EVENTS (fail closed)")
        pr_triggers = set(map(str, triggers(doc))) - TRUSTED_EVENTS
        if not pr_triggers:
            continue
        for jid, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                found.append(f"{path} job {jid}: not a mapping")
                continue
            found += runs_on(job, f"{path} job {jid}", pr_triggers)
    ci = docs.get(".github/workflows/ci.yml") or {}
    jobs = ci.get("jobs") or {}
    # G1: the gate jobs exist under their ids, which are their check names (no name: override).
    for path, jid in ((".github/workflows/ci.yml", CHECK_ID),
                      (".github/workflows/ci.yml", GATES_ID),
                      (".github/workflows/ci.yml", TEST_ID),
                      (".github/workflows/ci.yml", "bench-separation"),
                      (".github/workflows/gate-rules-guard.yml", "gate-rules-guard")):
        job = ((docs.get(path) or {}).get("jobs") or {}).get(jid)
        if not isinstance(job, dict):
            found.append(f"G1 {path}: gate job {jid} is missing")
        elif "name" in job:
            found.append(f"G1 {path}: gate job {jid} has a name: override ({job['name']!r})")
    # G2: ci.yml's events.
    on = ci.get("on")
    if on != CI_ON:
        found.append(f"G2 ci.yml events changed: {on!r}")
    # G3: the draft guard and the bench-separation guard.
    for gid in (GATES_ID, TEST_ID):
        if (jobs.get(gid) or {}).get("if") != DRAFT_GUARD:
            found.append(f"G3 {gid} draft guard changed: {(jobs.get(gid) or {}).get('if')!r}")
    if (jobs.get(CHECK_ID) or {}).get("if") != CHECK_IF:
        found.append(f"G3 check draft guard changed: {(jobs.get(CHECK_ID) or {}).get('if')!r}")
    if (jobs.get("bench-separation") or {}).get("if") != BENCH_IF:
        found.append("G3 bench-separation guard changed")
    # G4: gate-rules-guard keeps its one trusted trigger.
    grg = docs.get(".github/workflows/gate-rules-guard.yml") or {}
    if triggers(grg) != {"pull_request_target"}:
        found.append(f"G4 gate-rules-guard.yml events changed: {sorted(map(str, triggers(grg)))}")
    # G6: bench.yml's events, pinned like G2 pins ci.yml's.
    bench = docs.get(".github/workflows/bench.yml") or {}
    bon = bench.get("on")
    if bon != BENCH_ON:
        found.append(f"G6 bench.yml events changed: {bon!r}")
    # G5: bench's trusted events stay on goko (ci.yml no longer has any goko run: G9).
    for path, jid in ((".github/workflows/bench.yml", "bench"),):
        value = (((docs.get(path) or {}).get("jobs") or {}).get(jid) or {}).get("runs-on")
        m = S2.match(value) if isinstance(value, str) else None
        if not m:
            found.append(f"G5 {path} job {jid}: runs-on is not the pull_request/goko split: {value!r}")
        elif json.loads(m.group(2)) != GOKO:
            found.append(f"G5 {path} job {jid}: push/workflow_dispatch runner is {m.group(2)}, not {GOKO}")
    # G7: the cargo cache step of `check` and of `linux-repeat`: exactly one each, SHA-pinned,
    # after the ensure-target-dir step and before the first cargo command, with no `if:`, the
    # shared key (linux-repeat restores check's cache), `save-if` exactly CACHE_SAVE_IF[job]
    # (check: only on main, so PR runs never write a cache and cannot evict main's; linux-repeat:
    # never), caching CARGO_TARGET_DIR via cache-directories (an absolute workspaces target is
    # nested by path.join in v2.9.3) and leaving cache-bin off. No other job may cache.
    for gid, want_save in CACHE_SAVE_IF.items():
        want_key = CACHE_KEY[gid]
        gjob = jobs.get(gid)
        gsteps = gjob.get("steps") if isinstance(gjob, dict) else None
        if not isinstance(gsteps, list):
            gsteps = []
        caches = [s for s in gsteps
                  if isinstance(s, dict) and str(s.get("uses", "")).startswith("Swatinem/rust-cache@")]
        if len(caches) != 1:
            found.append(f"G7 ci.yml {gid}: expected exactly one Swatinem/rust-cache step, found {len(caches)}")
            continue
        cstep = caches[0]
        cwith = cstep.get("with") or {}
        if "if" in cstep:
            found.append(f"G7 ci.yml {gid} cache step must have no `if:`, got {cstep.get('if')!r}")
        if cwith.get("save-if") != want_save:
            found.append(f"G7 ci.yml {gid} cache step save-if must be {want_save!r}, got {cwith.get('save-if')!r}")
        if cwith.get("shared-key") != want_key:
            found.append(f"G7 ci.yml {gid} cache step shared-key must be {want_key!r}, got {cwith.get('shared-key')!r}")
        if not CACHE_USES.match(str(cstep.get("uses", ""))):
            found.append(f"G7 ci.yml {gid} cache step uses {cstep.get('uses')!r} is not a 40-hex commit SHA pin")
        ensure_at = next((i for i, s in enumerate(gsteps)
                          if isinstance(s, dict) and s.get("name") == "ensure cargo target cache dir"), None)
        cargo_at = next((i for i, s in enumerate(gsteps)
                         if isinstance(s, dict) and "run" in s
                         and CARGO_CMD.search(str(s.get("run", "")))), None)
        pos = gsteps.index(cstep)
        if ensure_at is None or pos < ensure_at:
            found.append(f"G7 ci.yml {gid} cache step must come after 'ensure cargo target cache dir'")
        if cargo_at is None or pos > cargo_at:
            found.append(f"G7 ci.yml {gid} cache step must come before the first cargo command")
        if cwith.get("cache-directories") != "${{ env.CARGO_TARGET_DIR }}":
            found.append(f"G7 ci.yml {gid} cache step must cache env.CARGO_TARGET_DIR")
        if cwith.get("cache-targets") != "false":
            found.append(
                f"G7 ci.yml {gid} cache step must keep cache-targets 'false', got {cwith.get('cache-targets')!r}")
        if "workspaces" in cwith:
            found.append(f"G7 ci.yml {gid} cache step must not set workspaces (path.join nests an absolute target)")
        if cwith.get("cache-bin") != "false":
            found.append(f"G7 ci.yml {gid} cache step must set cache-bin 'false', got {cwith.get('cache-bin')!r}")
    for jid, job in jobs.items():
        if jid in CACHE_SAVE_IF or not isinstance(job, dict):
            continue
        if any(isinstance(s, dict) and str(s.get("uses", "")).startswith("Swatinem/rust-cache@")
               for s in job.get("steps") or []):
            found.append(f"G7 ci.yml {jid}: only {sorted(CACHE_SAVE_IF)} may use a rust-cache step")
    # G8: the linux-repeat job can only ever run on a GitHub-hosted VM, with read-only token
    # permissions, no secrets or tokens, a bounded runtime, SHA-pinned actions, and a repeat
    # step whose loop count, exit status, `--exact` and the absence of any `--skip` are pinned (a changed one is a guard
    # failure, so the "x3, not masked" property is checked, not only claimed).
    lr = jobs.get(LR_ID)
    if not isinstance(lr, dict):
        found.append(f"G8 ci.yml: job {LR_ID} is missing")
    else:
        if lr.get("runs-on") != "ubuntu-24.04":
            found.append(f"G8 ci.yml {LR_ID}: runs-on must be the literal 'ubuntu-24.04', got {lr.get('runs-on')!r}")
        if lr.get("if") != LR_IF:
            found.append(f"G8 ci.yml {LR_ID}: if must be {LR_IF!r}, got {lr.get('if')!r}")
        if lr.get("permissions") != {"contents": "read"}:
            found.append(f"G8 ci.yml {LR_ID}: permissions must be exactly contents: read, got {lr.get('permissions')!r}")
        tm = lr.get("timeout-minutes")
        if not isinstance(tm, int) or isinstance(tm, bool) or not 25 <= tm <= 35:
            found.append(f"G8 ci.yml {LR_ID}: timeout-minutes must be an int in 25..35 (about 1.9x the measured 16m shard), got {tm!r}")
        if "name" in lr:
            found.append(f"G8 ci.yml {LR_ID}: name: override ({lr['name']!r})")
        if TOKEN_RE.search(json.dumps(lr)):
            found.append(f"G8 ci.yml {LR_ID}: must not reference secrets, GITHUB_TOKEN, github.token or a token: input")
        if lr.get("strategy") != LR_STRATEGY:
            found.append(f"G8 ci.yml {LR_ID}: strategy must be exactly {LR_STRATEGY!r}, got {lr.get('strategy')!r}")
        # Coverage property: the matrix expression is parsed, not only compared. Shards x
        # REPEAT_COUNT must be 3 full passes on a pull_request and 1 on a push, on distinct shards.
        mexpr = ((lr.get("strategy") or {}).get("matrix") or {}).get("shard")
        mm = LR_MATRIX_RE.match(mexpr) if isinstance(mexpr, str) else None
        rc = (lr.get("env") or {}).get("REPEAT_COUNT")
        if not mm or not isinstance(rc, str) or not rc.isdigit():
            found.append(f"G8 ci.yml {LR_ID}: coverage: matrix {mexpr!r} or REPEAT_COUNT {rc!r} is not parseable")
        else:
            for event, entries in (("pull_request", json.loads(mm.group(1))), ("push", json.loads(mm.group(2)))):
                if len(set(entries)) != len(entries) or len(entries) * int(rc) != LR_PASSES[event]:
                    found.append(f"G8 ci.yml {LR_ID}: coverage: {event} runs {len(set(entries))} shards x "
                                 f"REPEAT_COUNT {rc}, must be {LR_PASSES[event]} full passes")
        # Coverage, second half: every pass runs EVERY part (the part matrix is exactly 1/N..N/N,
        # each once), so one pass is the whole workspace. A dropped or repeated part is a hole or
        # a double run.
        pproblem = parts_problem(((lr.get("strategy") or {}).get("matrix") or {}).get("part"))
        if pproblem:
            found.append(f"G8 ci.yml {LR_ID}: coverage: part matrix {pproblem}")
        lenv = lr.get("env") or {}
        if lenv.get("REPEAT_COUNT") != LR_REPEAT:
            found.append(f"G8 ci.yml {LR_ID}: env REPEAT_COUNT must be {LR_REPEAT!r}, got {lenv.get('REPEAT_COUNT')!r}")
        if lenv.get("CHELA_REQUIRE_CONFINEMENT") != "1":
            found.append(f"G8 ci.yml {LR_ID}: env CHELA_REQUIRE_CONFINEMENT must be '1'")
        repeat = [s for s in lr.get("steps") or [] if isinstance(s, dict) and s.get("name") == "cargo test repeat"]
        if len(repeat) != 1 or repeat[0].get("run") != LR_RUN:
            found.append(f"G8 ci.yml {LR_ID}: the `cargo test repeat` step must be exactly one step with the pinned "
                         "loop, exit status and `--exact`, with no `--skip` (nothing is skipped)")
        elif set(repeat[0]) != {"name", "env", "run"} or repeat[0].get("env") != LR_PART_ENV:
            found.append(f"G8 ci.yml {LR_ID}: the `cargo test repeat` step must have only name, env and run keys, "
                         f"env exactly {LR_PART_ENV!r} (every part runs ITS part, not a fixed one)")
        # I3: the completeness step exists once, runs unconditionally before the build, and the build
        # step selects the same part from the same table.
        lsteps = [st for st in lr.get("steps") or [] if isinstance(st, dict)]
        lnames = [st.get("name") for st in lsteps]
        comp = [st for st in lsteps if st.get("name") == LR_COMPLETE_STEP]
        if len(comp) != 1 or comp[0].get("run") != LR_COMPLETE_RUN or set(comp[0]) != {"name", "run"}:
            found.append(f"G8 ci.yml {LR_ID}: coverage: step {LR_COMPLETE_STEP!r} must exist once, with only name and "
                         f"run, run exactly {LR_COMPLETE_RUN!r} (the partition is checked, not assumed)")
        elif "build test binaries once" not in lnames or lnames.index(LR_COMPLETE_STEP) > lnames.index("build test binaries once"):
            found.append(f"G8 ci.yml {LR_ID}: coverage: the partition completeness step must come before the build")
        build = [st for st in lsteps if st.get("name") == "build test binaries once"]
        if len(build) != 1 or build[0].get("run") != LR_BUILD_RUN or build[0].get("env") != LR_PART_ENV \
                or set(build[0]) != {"name", "env", "run"}:
            found.append(f"G8 ci.yml {LR_ID}: the `build test binaries once` step must select its part with the pinned "
                         "script call and env, and build exactly the selected targets")
        for step in lr.get("steps") or []:
            use = step.get("uses") if isinstance(step, dict) else None
            if use is not None and not LR_ACTION.match(str(use)):
                found.append(f"G8 ci.yml {LR_ID}: action {use!r} is not a 40-hex commit SHA pin")
    # G13: the aggregate job `linux-repeat` (the required check context) is pinned whole: it needs
    # exactly the shard job, runs under `always()` AND the same pull_request-non-draft-or-push
    # guard (so a draft gets no run and a failed shard still reports), turns anything but
    # `success` into a failure, reads the result through env (never `${{ }}` in `run:`), and has
    # no checkout, cache, secret or token.
    agg = jobs.get(AGG_ID)
    if not isinstance(agg, dict):
        found.append(f"G13 ci.yml: job {AGG_ID} is missing")
    else:
        if agg != AGG_JOB:
            found.append(f"G13 ci.yml {AGG_ID}: the job must be exactly the pinned aggregate, got {agg!r}")
        if TOKEN_RE.search(json.dumps(agg)):
            found.append(f"G13 ci.yml {AGG_ID}: must not reference secrets, GITHUB_TOKEN, github.token or a token: input")
        for st in agg.get("steps") or []:
            if isinstance(st, dict) and "${{" in str(st.get("run", "")):
                found.append(f"G13 ci.yml {AGG_ID}: a run: text must not interpolate ${{{{ }}}}")
    # G13 (chela#43), second aggregate: `check`, the required context, needs exactly `check-gates` and
    # `check-test`, runs under always() AND the draft guard, and is red unless BOTH results are
    # `success` (a failed, cancelled or skipped need is red). It reads the results through env, has
    # no checkout, cache, secret or token.
    chk = jobs.get(CHECK_ID)
    if not isinstance(chk, dict):
        found.append(f"G13 ci.yml: job {CHECK_ID} is missing (the required check context)")
    else:
        if chk != CHECK_JOB:
            found.append(f"G13 ci.yml {CHECK_ID}: the job must be exactly the pinned aggregate of {GATES_ID} and "
                         f"{TEST_ID}, got {chk!r}")
        if TOKEN_RE.search(json.dumps(chk)):
            found.append(f"G13 ci.yml {CHECK_ID}: must not reference secrets, GITHUB_TOKEN, github.token or a token: input")
        for st in chk.get("steps") or []:
            if isinstance(st, dict) and "${{" in str(st.get("run", "")):
                found.append(f"G13 ci.yml {CHECK_ID}: a run: text must not interpolate ${{{{ }}}}")
    # G14 (chela#43): the nextest parts. check-test runs the whole nextest suite as the part matrix
    # (1/N..N/N, each once, a literal list), part K passes K/N to scripts/ci-test.sh through env, and
    # the step is exactly the script call. So over the parts every test runs once, and a dropped,
    # repeated or fixed part is a failure here, not a silent hole in coverage.
    tj = jobs.get(TEST_ID)
    if not isinstance(tj, dict):
        found.append(f"G14 ci.yml: job {TEST_ID} is missing")
    else:
        if tj.get("strategy") != TEST_STRATEGY:
            found.append(f"G14 ci.yml {TEST_ID}: strategy must be exactly {TEST_STRATEGY!r}, got {tj.get('strategy')!r}")
        tproblem = parts_problem(((tj.get("strategy") or {}).get("matrix") or {}).get("part"))
        if tproblem:
            found.append(f"G14 ci.yml {TEST_ID}: coverage: part matrix {tproblem}")
        tsteps = [st for st in tj.get("steps") or [] if isinstance(st, dict) and st.get("name") == "cargo test"]
        if len(tsteps) != 1 or tsteps[0].get("run") != TEST_RUN or tsteps[0].get("env") != TEST_ENV \
                or set(tsteps[0]) != {"name", "env", "run"}:
            found.append(f"G14 ci.yml {TEST_ID}: coverage: the `cargo test` step must be exactly one step running "
                         f"{TEST_RUN!r} with env {TEST_ENV!r} (CI_TEST_PARTITION is the matrix part, never a literal)")
        if "name" in tj:
            found.append(f"G14 ci.yml {TEST_ID}: name: override ({tj['name']!r})")
        if TOKEN_RE.search(json.dumps(tj)):
            found.append(f"G14 ci.yml {TEST_ID}: must not reference secrets, GITHUB_TOKEN, github.token or a token: input")
    # G10: the setup steps are byte-identical across check-gates, check-test and linux-repeat-shard (no
    # drift between the copies), every checkout drops the token from .git/config, and the vendor audit
    # step gets its upstreams fetched first and requires thclaws and claw-code (a missing upstream fails).
    def step_by_name(jid, name):
        job = jobs.get(jid)
        for st in (job.get("steps") if isinstance(job, dict) else None) or []:
            if isinstance(st, dict) and st.get("name") == name:
                return st
        return None
    for name in SAME_SETUP:
        copies = [step_by_name(jid, name) for jid in SETUP_JOBS]
        if any(c is None for c in copies) or any(c.get("run") != copies[0].get("run") or set(c) != set(copies[0])
                                                 for c in copies):
            found.append(f"G10 ci.yml: setup step {name!r} must exist in {', '.join(SETUP_JOBS)} and be identical")
    for jid, job in jobs.items():
        for st in (job.get("steps") if isinstance(job, dict) else None) or []:
            if isinstance(st, dict) and str(st.get("uses", "")).startswith("actions/checkout@") \
                    and (st.get("with") or {}).get("persist-credentials") is not False:
                found.append(f"G10 ci.yml {jid}: actions/checkout must set persist-credentials: false")
    csteps = [st for st in (jobs.get(GATES_ID) or {}).get("steps") or [] if isinstance(st, dict)]
    names = [st.get("name") for st in csteps]
    fetch_n, vend_n = "fetch vendored upstreams at their pins", "vendor verify (digest + audit share one BLOBS.sha read \u2014 chela#84)"
    if fetch_n not in names or vend_n not in names or names.index(fetch_n) > names.index(vend_n):
        found.append("G10 ci.yml check-gates: the fetch-upstreams step must exist and come before the vendor verify step")
    else:
        if csteps[names.index(fetch_n)].get("run") != "bash scripts/ci-fetch-upstreams.sh":
            found.append("G10 ci.yml check-gates: the fetch-upstreams step must run bash scripts/ci-fetch-upstreams.sh")
        if (csteps[names.index(vend_n)].get("env") or {}).get("VENDOR_AUDIT_REQUIRE_UPSTREAM") != "thclaws,claw-code":
            found.append("G10 ci.yml check-gates: the vendor verify step must set VENDOR_AUDIT_REQUIRE_UPSTREAM: thclaws,claw-code")
    # G18: gates before PR code (see PRE_BOUNDARY above).
    labels = [str(n or st.get("uses")) for st, n in zip(csteps, names)]
    if not any(l in PR_CODE_STEPS for l in labels):
        found.append("G18 ci.yml check-gates: no PR_CODE_STEPS step found (the classification is stale)")
    build_scripts = {w for st, l in zip(csteps, labels) if l in PR_CODE_STEPS
                     for w in SCRIPT_WORD.findall(str(st.get("run", "")))} - {"scripts/ci-selftest-scope.sh"}
    boundary = next((i for i, l in enumerate(labels) if l not in PRE_BOUNDARY), len(labels))
    for i, (st, label) in enumerate(zip(csteps, labels)):
        if label not in PRE_BOUNDARY and label not in PR_CODE_STEPS and label not in AFTER_PR_CODE_OK:
            found.append(f"G18 ci.yml check-gates step {label!r}: unclassified (not in PRE_BOUNDARY, PR_CODE_STEPS "
                         "or AFTER_PR_CODE_OK): treated as PR code, fail closed")
        if label not in PRE_BOUNDARY:
            continue
        if i > boundary:
            found.append(f"G18 ci.yml check-gates step {label!r}: a gate below {labels[boundary]!r}, which may run "
                         "PR code that can rewrite what it checks")
        if "uses" in st and st["uses"] != PRE_BOUNDARY_USES.get(label):
            found.append(f"G18 ci.yml check-gates step {label!r}: uses {st['uses']!r} above the boundary, not the "
                         "action pinned for this step")
        run = str(st.get("run", ""))
        bad = [ln.strip() for ln in run.splitlines() if BUILD_TOOL.search(ln) and ln.strip() not in PRE_TOOL_OK]
        if bad:
            found.append(f"G18 ci.yml check-gates step {label!r}: runs cargo above the boundary: {bad[0]!r}")
        named = sorted(set(SCRIPT_WORD.findall(run)) & build_scripts)
        if named:
            found.append(f"G18 ci.yml check-gates step {label!r}: names {named} that a PR_CODE step runs")
    # G11: the structural contract. Parsed YAML, every job and step; see JOB_CONTRACT above.
    # (a) continue-on-error nowhere. (b) `if:` only from the exact allowlists. (c) env only for
    # allowlisted keys. (d) no run: text that writes the runner env files, unless the step is
    # allowlisted. (e) timeout and runs-on pinned per job. Scripts a step calls are not read
    # here (ci-provision.sh writes GITHUB_ENV by design); only the workflow text is.
    if set(ci) - WF_KEYS:
        found.append(f"G11 ci.yml: workflow keys {sorted(map(str, set(ci) - WF_KEYS))} are not allowed")
    if set(ci.get("env") or {}) != WF_ENV:
        found.append(f"G11 ci.yml: workflow env keys must be exactly {sorted(WF_ENV)}, got {sorted(map(str, ci.get('env') or {}))}")
    if set(jobs) != set(JOB_CONTRACT):
        found.append(f"G11 ci.yml: jobs must be exactly {sorted(JOB_CONTRACT)}, got {sorted(jobs)}")
    for jid, job in jobs.items():
        if not isinstance(job, dict):
            continue
        keys, env_keys, want_timeout = JOB_CONTRACT.get(jid, (set(), set(), None))
        if "continue-on-error" in job:
            found.append(f"G11 ci.yml job {jid}: continue-on-error is not allowed")
        if set(job) - keys:
            found.append(f"G11 ci.yml job {jid}: job keys {sorted(set(job) - keys)} are not allowed")
        if job.get("if") is not None and job.get("if") not in JOB_IFS:
            found.append(f"G11 ci.yml job {jid}: job if {job.get('if')!r} is not on the allowlist")
        if set(job.get("env") or {}) - env_keys:
            found.append(f"G11 ci.yml job {jid}: job env keys {sorted(set(job.get('env') or {}) - env_keys)} are not allowed")
        if want_timeout is not None and job.get("timeout-minutes") != want_timeout:
            found.append(f"G11 ci.yml job {jid}: timeout-minutes must be {want_timeout}, got {job.get('timeout-minutes')!r}")
        for st in job.get("steps") or []:
            if not isinstance(st, dict):
                found.append(f"G11 ci.yml job {jid}: a step is not a mapping")
                continue
            label = str(st.get("name") or st.get("uses"))
            if "continue-on-error" in st:
                found.append(f"G11 ci.yml job {jid} step {label!r}: continue-on-error is not allowed")
            if set(st) - STEP_KEYS:
                found.append(f"G11 ci.yml job {jid} step {label!r}: step keys {sorted(set(st) - STEP_KEYS)} are not allowed")
            if "if" in st and st["if"] not in STEP_IFS:
                found.append(f"G11 ci.yml job {jid} step {label!r}: step if {st['if']!r} is not on the allowlist")
            if "shell" in st and STEP_SHELLS.get(label) != st["shell"]:
                found.append(f"G11 ci.yml job {jid} step {label!r}: shell {st['shell']!r} is not allowed")
            if set(st.get("env") or {}) - STEP_ENV.get(label, set()):
                found.append(f"G11 ci.yml job {jid} step {label!r}: env keys "
                             f"{sorted(set(st.get('env') or {}) - STEP_ENV.get(label, set()))} are not allowed")
            if ENV_WRITE.search(str(st.get("run", ""))) and label not in ENV_WRITE_OK:
                found.append(f"G11 ci.yml job {jid} step {label!r}: run: writes a runner env file (GITHUB_ENV/PATH/OUTPUT)")
            use = str(st.get("uses", ""))
            for action, allowed in WITH_KEYS.items():
                if use.startswith(action + "@") and set(st.get("with") or {}) - allowed:
                    found.append(f"G11 ci.yml job {jid} step {label!r}: with keys "
                                 f"{sorted(set(st.get('with') or {}) - allowed)} are not allowed")
    # G12 (chela#371): every `uses:` is SHA-pinned to an allowlisted action, and every step of
    # check and linux-repeat keeps its exact name, order and `run:` text (pinned by SHA-256).
    for jid, job in jobs.items():
        for st in (job.get("steps") if isinstance(job, dict) else None) or []:
            use = st.get("uses") if isinstance(st, dict) else None
            if use is not None and not USES_SHA.match(str(use)) and str(use) not in TAG_USES_ALLOW:
                found.append(f"G12 ci.yml {jid}: uses {use!r} is not an allowlisted action at a 40-hex SHA")
    for jid, pins in STEP_PINS.items():
        steps = [st for st in ((jobs.get(jid) or {}).get("steps") or []) if isinstance(st, dict)]
        labels = [str(st.get("name") or st.get("uses")) for st in steps]
        if labels != list(pins):
            added = [l for l in labels if l not in pins]
            gone = [l for l in pins if l not in labels]
            found.append(f"G12 ci.yml {jid}: step list/order changed (new {added}, missing {gone})")
            continue
        for st, label in zip(steps, labels):
            if canon(st) != pins[label]:
                found.append(f"G12 ci.yml {jid} step {label!r}: the step mapping differs from the pinned one "
                             "(run, env, with, uses, shell, if or any other field)")
    for jid, job in jobs.items():
        if not isinstance(job, dict):
            continue
        if jid not in JOB_PINS:
            found.append(f"G12 ci.yml job {jid}: not a pinned job")
        elif canon({k: v for k, v in job.items() if k != "steps"}) != JOB_PINS[jid]:
            found.append(f"G12 ci.yml job {jid}: the job mapping (minus steps) differs from the pinned one")
    for key, want in WF_PINS.items():
        if canon(ci.get(key)) != want:
            found.append(f"G12 ci.yml workflow `{key}` differs from the pinned one")
    # G16: every repo file a run: names is guarded by the ci-change label (see GUARD_SCRIPT above).
    for jid, job in jobs.items():
        for st in (job.get("steps") if isinstance(job, dict) else None) or []:
            run = st.get("run") if isinstance(st, dict) else None
            run = run if isinstance(run, str) else ""
            words = {w for w in re.split(r"[\s'\"`;|&()<>={}$,]+", run) if w and is_tracked(w) and not only_pinned_actions(w)}
            for tok in sorted(set(RUN_TOKEN.findall(run)) | words):
                problem = run_path_problem(tok)
                if problem and problem.startswith("cannot"):
                    found.append(f"G16 ci.yml: {problem} in job {jid} step {str(st.get('name') or st.get('uses'))!r}")
                elif problem:
                    found.append(f"G16 ci.yml: {problem} (job {jid}): an unlabelled PR could change what CI runs")
    for overlap in sorted(set(RUN_DATA) & GUARDED):
        found.append(f"G16 ci.yml: {overlap} is in RUN_DATA but also in GUARDED_FILES: drop the RUN_DATA entry")
    # G16 RUN_PINS: every other workflow and composite action is pinned whole (see RUN_PINS).
    found += invisible_problems(WF_DIR + "/ci.yml", ci)
    found += run_pin_problems(pin_scopes(docs), RUN_PINS)
    # G19: no file of the workflow directory is left unread.
    found += unloaded_workflows(TRACKED, docs)
    # G20: no workflow or action file is a symlink.
    found += linked_files(TRACKED, docs)
    # G17: every python in every workflow run: (and composite action) is isolated.
    scopes = [(path, (doc.get("jobs") or {}).values()) for path, doc in sorted(docs.items()) if isinstance(doc, dict)]
    for path, action in sorted(composite_actions().items()):
        scopes.append((path, [action.get("runs") or {}] if isinstance(action, dict) else []))
    for path, jobs_of in scopes:
        for job in jobs_of:
            for st in (job.get("steps") if isinstance(job, dict) else None) or []:
                run = st.get("run") if isinstance(st, dict) else None
                for line in python_problems(run if isinstance(run, str) else ""):
                    found.append(f"G17 {path}: python not isolated (needs -I, -P or PYTHONSAFEPATH=1): {line!r} "
                                 f"in step {str(st.get('name') or st.get('uses'))!r}")
    # G9: ci.yml has no self-hosted runner at all, on any event, and is read-only with no secrets.
    for jid, job in jobs.items():
        if not isinstance(job, dict):
            continue
        if job.get("runs-on") != "ubuntu-24.04":
            found.append(f"G9 ci.yml job {jid}: runs-on must be the literal 'ubuntu-24.04', got {job.get('runs-on')!r}")
        if job.get("permissions") != {"contents": "read"}:
            found.append(f"G9 ci.yml job {jid}: permissions must be exactly contents: read, got {job.get('permissions')!r}")
    if ci.get("permissions") != {"contents": "read"}:
        found.append(f"G9 ci.yml: workflow permissions must be exactly contents: read, got {ci.get('permissions')!r}")
    dump = json.dumps(ci)
    for word in ("self-hosted", "goko"):
        if word in dump:
            found.append(f"G9 ci.yml: `{word}` must not appear anywhere in the workflow")
    if TOKEN_RE.search(dump):
        found.append("G9 ci.yml: must not reference secrets, GITHUB_TOKEN, github.token or a token: input (push to main runs these jobs)")
    return found


YAML_TAG = "tag:yaml.org,2002:"
CORE_TAGS = {YAML_TAG + t for t in ("str", "int", "float", "bool", "null", "seq", "map")}


def yaml12(value):
    """What the YAML 1.2 core schema reads a plain scalar as (GitHub's parser is YAML 1.2)."""
    for pattern, read in ((r"~|null|Null|NULL|", lambda v: None),
                          (r"true|True|TRUE", lambda v: True),
                          (r"false|False|FALSE", lambda v: False),
                          (r"[-+]?[0-9]+", lambda v: int(v, 10)),
                          (r"0o[0-7]+", lambda v: int(v[2:], 8)),
                          (r"0x[0-9a-fA-F]+", lambda v: int(v[2:], 16)),
                          (r"[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?", float),
                          (r"[-+]?\.(inf|Inf|INF)", lambda v: float(v.replace(".", "", 1))),
                          (r"\.(nan|NaN|NAN)", lambda v: float("nan"))):
        if re.fullmatch(pattern, value):
            return read(value)
    return value


class UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that raises on a duplicate mapping key (chela#371 a). PyYAML otherwise keeps
    the LAST value silently, so `timeout-minutes: 5` ... `timeout-minutes: 60` would be read as
    60 here while a reader of the file sees 5 first.
    #164 (chela#387): PyYAML reads YAML 1.1, GitHub YAML 1.2, so this loader refuses every input the
    two could read differently instead of guessing GitHub's reading: a plain scalar whose 1.1 and 1.2
    values differ (`074`, `off`, `1e3`, `On`), an explicit tag, a type outside the 1.2 core schema (a
    timestamp) and a mapping key that is not a string (also the unhashable ones). The one exception is
    the plain key `on`, read as the string "on" as GitHub does, so `on:` and `"on":` are ONE key and
    both together are a duplicate.
    #164: an alias is refused as it is parsed. No workflow here uses one, and a few lines of nested
    aliases expand to millions of nodes in every later walk (pins, hashes, the character scan)."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            event = self.peek_event()
            target = self.anchors.get(event.anchor)
            # A collection gets its end_mark when it is complete, so none yet: the alias is inside it.
            kind = "a recursive alias" if target is not None and target.end_mark is None else "an alias"
            raise yaml.composer.ComposerError(
                None, None, f"{kind} (*{event.anchor}) is refused: write the value out", event.start_mark)
        return super().compose_node(parent, index)

    def construct_object(self, node, deep=False):
        if node not in self.constructed_objects:
            plain = isinstance(node, yaml.ScalarNode) and node.style is None
            implicit = self.resolve(type(node), node.value, (plain, not plain)) \
                if isinstance(node, yaml.ScalarNode) else self.resolve(type(node), None, (True, False))
            if node.tag != implicit and id(node) not in self.on_keys:
                raise yaml.constructor.ConstructorError(
                    None, None, f"explicit YAML tag {node.tag!r} (refused: GitHub may read it otherwise)",
                    node.start_mark)
            if node.tag not in CORE_TAGS:
                raise yaml.constructor.ConstructorError(
                    None, None, f"{node.value!r} is not a plain YAML 1.2 type (PyYAML reads it as {node.tag})",
                    node.start_mark)
            if plain and id(node) not in self.on_keys:
                v11, v12 = super().construct_object(node, deep=deep), yaml12(node.value)
                if type(v11) is not type(v12) or repr(v11) != repr(v12):
                    raise yaml.constructor.ConstructorError(
                        None, None, f"YAML 1.1 and 1.2 read {node.value!r} differently ({v11!r} vs {v12!r}): quote it",
                        node.start_mark)
        return super().construct_object(node, deep=deep)

    def construct_mapping(self, node, deep=False):
        for key_node, _ in node.value:
            if isinstance(key_node, yaml.ScalarNode) and key_node.style is None and key_node.value == "on" \
                    and key_node.tag == self.resolve(yaml.ScalarNode, "on", (True, False)):  # no explicit tag
                key_node.tag = YAML_TAG + "str"
                self.on_keys.add(id(key_node))
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise yaml.constructor.ConstructorError(
                    None, None, f"mapping key of type {type(key).__name__} is not a string", key_node.start_mark)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate mapping key {key!r}", key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


# #164 round 2 (A-M1, B-L1): what the scanner, not scalar resolution, reads differently. NEL,
# U+2028 and U+2029 are line breaks for YAML 1.1 (PyYAML) and content for 1.2; a CR is refused
# with them (#508 does the same); a %YAML / %TAG directive changes how the rest is read.
SCANNER_SPLIT = re.compile("[\r\x85\u2028\u2029]")
DIRECTIVE = re.compile(r"^%", re.M)


def strict_load(text):
    bad = SCANNER_SPLIT.search(text)
    if bad:
        raise yaml.YAMLError(f"character {bad.group(0)!r} at offset {bad.start()}: YAML 1.1 and 1.2 "
                             "split lines differently there (or a CR); refused")
    if DIRECTIVE.search(text):
        raise yaml.YAMLError("a %YAML or %TAG directive is refused")
    loader = UniqueKeyLoader(text)
    loader.on_keys = set()
    try:
        return loader.get_single_data()
    except ValueError as err:  # PyYAML's own int()/float() on a scalar like `0x_`
        raise yaml.YAMLError(f"a scalar PyYAML cannot read: {err}") from None
    finally:
        loader.dispose()


def load(path):
    try:
        with open(path, "rb") as handle:
            return strict_load(handle.read().decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as err:
        print(f"RUNS-ON-SPLIT FAIL: {path}: not loadable (duplicate key, merge key, a value YAML 1.1 and 1.2 "
              f"read differently, an alias, or bad YAML): "
              f"{str(err).splitlines()[0]}")
        sys.exit(2)


docs = {p: load(p) for p in sorted(glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml"))}
for p in (".github/workflows/ci.yml", ".github/workflows/bench.yml", ".github/workflows/gate-rules-guard.yml"):
    if p not in docs:
        print(f"RUNS-ON-SPLIT FAIL: {p} is missing")
        sys.exit(2)

try:
    GUARDED = parse_guarded(open(GUARD_SCRIPT).read())
except (OSError, GuardListError) as err:
    print(f"RUNS-ON-SPLIT FAIL: G16 cannot read the guard list: {err} (fail closed)")
    sys.exit(2)
try:
    TRACKED = read_tracked()
except TrackedListError as err:
    print(f"RUNS-ON-SPLIT FAIL: G16 {err} (fail closed)")
    sys.exit(2)
if sys.argv[1:] == ["--print-pins"]:
    print(render_pins({path: pin_entry(path, doc) for path, doc in pin_scopes(docs).items()}), end="")
    sys.exit(0)
fails = 0
try:
    real = check(docs)
except CanonError as err:
    print(f"RUNS-ON-SPLIT FAIL: .github/workflows/ci.yml: {err} (fail closed)")
    sys.exit(2)
except (AttributeError, TypeError, KeyError) as err:  # a shape a rule did not expect: named, exit 2
    print(f"RUNS-ON-SPLIT FAIL: a workflow has a shape this guard cannot read ({type(err).__name__}: {err}) (fail closed)")
    sys.exit(2)
if real:
    fails += 1
    print("RUNS-ON-SPLIT FAIL: the real workflows break the Invariant:")
    for line in real:
        print(f"  {line}")
else:
    print(f"RUNS-ON-SPLIT ok:   real workflows ({len(docs)} files): no job a PR-derived event starts can resolve to self-hosted; gates unchanged")


def mutate(name, path, edit, expect):
    global fails
    d = copy.deepcopy(docs)
    edit(d[path])
    got = check(d)
    if any(expect in line for line in got):
        print(f"RUNS-ON-SPLIT ok:   {name} rejected")
    else:
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: {name} was not rejected (wanted {expect!r}): {got}")


def set_job(jid, key, value):
    def edit(doc):
        doc["jobs"][jid][key] = value
    return edit


CI, BENCH = ".github/workflows/ci.yml", ".github/workflows/bench.yml"
SPLIT = "${{ github.event_name == 'pull_request' && 'ubuntu-24.04' || fromJSON('[\"self-hosted\",\"goko\"]') }}"
mutate("M1 check on [self-hosted, goko] (main's shape)", CI, set_job(GATES_ID, "runs-on", GOKO), "not GitHub-hosted")
mutate("M2 bench on [self-hosted, goko] (main's shape)", BENCH, set_job("bench", "runs-on", GOKO), "not GitHub-hosted")
mutate("M3 branches swapped", CI, set_job(GATES_ID, "runs-on",
       "${{ github.event_name != 'pull_request' && 'ubuntu-24.04' || fromJSON('[\"self-hosted\",\"goko\"]') }}"), "not an allowed shape")
mutate("M4 self-hosted on the pull_request branch", CI, set_job(GATES_ID, "runs-on",
       "${{ github.event_name == 'pull_request' && 'self-hosted' || fromJSON('[\"self-hosted\",\"goko\"]') }}"), "not GitHub-hosted")
mutate("M5 empty pull_request branch (falls through to ||)", CI, set_job(GATES_ID, "runs-on",
       "${{ github.event_name == 'pull_request' && '' || fromJSON('[\"self-hosted\",\"goko\"]') }}"), "not GitHub-hosted")
mutate("M6 runs-on read from vars", CI, set_job(GATES_ID, "runs-on", "${{ vars.RUNNER }}"), "not an allowed shape")
mutate("M7 hosted label list with goko", CI, set_job("bench-separation", "runs-on", ["ubuntu-latest", "goko"]), "not GitHub-hosted")


def tui_vars(doc):
    doc["jobs"]["tui-matrix"]["strategy"]["matrix"]["os"] = "${{ fromJSON(vars.OS) }}"


def tui_self(doc):
    doc["jobs"]["tui-matrix"]["strategy"]["matrix"]["os"] = ["ubuntu-latest", "self-hosted"]


def grg_self(doc):
    doc["jobs"]["gate-rules-guard"]["runs-on"] = GOKO


def bench_push_hosted(doc):
    doc["jobs"]["bench"]["runs-on"] = SPLIT.replace('["self-hosted","goko"]', '["ubuntu-24.04"]')


mutate("M8 matrix read from vars", ".github/workflows/tui-matrix.yml", tui_vars, "reads vars.OS")
mutate("M9 matrix list with self-hosted", ".github/workflows/tui-matrix.yml", tui_self, "not GitHub-hosted")
mutate("M10 pull_request_target job on goko", ".github/workflows/gate-rules-guard.yml", grg_self, "not GitHub-hosted")
mutate("M11 draft guard dropped", CI, set_job(GATES_ID, "if", "github.event_name != 'pull_request'"), "G3")
mutate("M12 check renamed", CI, set_job(GATES_ID, "name", "Check"), "G1")
mutate("M13 bench push moved off goko", BENCH, bench_push_hosted, "G5")


def reusable(doc):
    doc["jobs"][GATES_ID] = {"uses": "./.github/workflows/other.yml"}


mutate("M14 reusable workflow job", CI, reusable, "reusable workflow")


def add_trigger(event):
    def edit(doc):
        doc["on"] = {**doc["on"], event: None}
    return edit


def grg_split(doc):
    doc["jobs"]["gate-rules-guard"]["runs-on"] = SPLIT


mutate("M15 bench on S2 also triggered by pull_request_target", BENCH, add_trigger("pull_request_target"), "S2 needs")
mutate("M16 bench on S2 also triggered by pull_request_review", BENCH, add_trigger("pull_request_review"), "S2 needs")
mutate("M17 pull_request_target job on S2 (resolves to goko)", ".github/workflows/gate-rules-guard.yml", grg_split, "S2 needs")
mutate("M18 bench events changed (workflow_dispatch added)", BENCH, add_trigger("workflow_dispatch"), "G6")


def cache_step(doc):
    return next(s for s in doc["jobs"][GATES_ID]["steps"]
                if str(s.get("uses", "")).startswith("Swatinem/rust-cache@"))


def cache_pr_only(doc):
    cache_step(doc)["if"] = "github.event_name == 'pull_request'"


def cache_save_if_off(doc):
    cache_step(doc)["with"]["save-if"] = "false"


def cache_save_if_pr_only(doc):
    cache_step(doc)["with"]["save-if"] = "${{ github.event_name == 'pull_request' }}"


def cache_broaden_if(doc):
    cache_step(doc)["if"] = "github.event_name != 'push'"


def cache_unpin(doc):
    cache_step(doc)["uses"] = "Swatinem/rust-cache@v2.9.3"


def cache_wrong_dir(doc):
    cache_step(doc)["with"]["cache-targets"] = "true"
    cache_step(doc)["with"]["cache-directories"] = ""


def cache_targets_flipped(doc):
    cache_step(doc)["with"]["cache-targets"] = "true"


def cache_bin_on(doc):
    cache_step(doc)["with"]["cache-bin"] = "true"


mutate("M19 cache step gated to pull_request (would not save on push to main)", CI, cache_pr_only, "G7")
mutate("M20 cache step condition broadened to all but push", CI, cache_broaden_if, "G7")
mutate("M21 cache action not SHA-pinned", CI, cache_unpin, "G7")
mutate("M22 cache step stops caching CARGO_TARGET_DIR", CI, cache_wrong_dir, "G7")
mutate("M23 cache-targets flipped alone", CI, cache_targets_flipped, "G7")
mutate("M24 cache-bin turned on", CI, cache_bin_on, "G7")
mutate("M34 cache save-if false", CI, cache_save_if_off, "G7")
mutate("M35 cache save-if pull_request only", CI, cache_save_if_pr_only, "G7")

def lr_set(key, value):
    def edit(doc):
        doc["jobs"][LR_ID][key] = value
    return edit


def lr_secret(doc):
    doc["jobs"][LR_ID]["steps"][0]["env"] = {"T": "${{ secrets.X }}"}


def lr_unpin(doc):
    doc["jobs"][LR_ID]["steps"][0]["uses"] = "actions/checkout@v4"


def lr_removed(doc):
    del doc["jobs"][LR_ID]


mutate("M25 linux-repeat on self-hosted", CI, lr_set("runs-on", GOKO), "not GitHub-hosted")
mutate("M26 linux-repeat on the goko split", CI, lr_set("runs-on", SPLIT), "G8")
mutate("M27 linux-repeat no longer PR-only", CI, lr_set("if", None), "G8")
mutate("M28 linux-repeat permissions widened", CI, lr_set("permissions", {"contents": "write"}), "G8")
mutate("M29 linux-repeat timeout dropped", CI, lr_set("timeout-minutes", None), "G8")
mutate("M30 linux-repeat references secrets", CI, lr_secret, "G8")
mutate("M31 linux-repeat action not SHA-pinned", CI, lr_unpin, "G8")
mutate("M32 linux-repeat removed", CI, lr_removed, "G8")
mutate("M33 linux-repeat reusable workflow", CI, lambda d: d["jobs"].__setitem__(LR_ID, {"uses": "./x.yml"}), "reusable workflow")



# G9: ci.yml has no self-hosted runner at all.
def add_job(runs_on, **extra):
    def edit(doc):
        doc["jobs"]["extra"] = {"runs-on": runs_on, "permissions": {"contents": "read"},
                                "steps": [{"run": "true"}], **extra}
    return edit


mutate("M36 check on the old pull_request/goko split", CI, set_job(GATES_ID, "runs-on", SPLIT), "G9")
mutate("M37 check on [self-hosted, goko]", CI, set_job(GATES_ID, "runs-on", GOKO), "G9")
mutate("M38 check on a hosted label plus self-hosted", CI, set_job(GATES_ID, "runs-on", ["ubuntu-24.04", "self-hosted"]), "G9")
mutate("M39 check on ubuntu-latest (not the literal ubuntu-24.04)", CI, set_job(GATES_ID, "runs-on", "ubuntu-latest"), "G9")
mutate("M40 bench-separation back on ubuntu-latest", CI, set_job("bench-separation", "runs-on", "ubuntu-latest"), "G9")
mutate("M41 new push-only job on [self-hosted, goko]", CI,
       add_job(GOKO, **{"if": "github.event_name == 'push'"}), "G9")
mutate("M42 new job on bare self-hosted", CI, add_job("self-hosted"), "not GitHub-hosted")
mutate("M43 new job on a custom self-hosted label", CI, add_job("goko-runner-chela"), "G9")
mutate("M44 new job with the goko split expression", CI, add_job(SPLIT), "G9")
mutate("M45 check permissions widened", CI, set_job(GATES_ID, "permissions", {"contents": "write"}), "G9")
mutate("M46 check permissions dropped", CI, set_job(GATES_ID, "permissions", None), "G9")
mutate("M47 workflow permissions widened", CI, lambda d: d.__setitem__("permissions", {"contents": "read", "id-token": "write"}), "G9")
mutate("M48 check step reads a secret", CI,
       lambda d: d["jobs"][GATES_ID]["steps"][0].__setitem__("env", {"T": "${{ secrets.X }}"}), "G9")
mutate("M49 check step reads GITHUB_TOKEN", CI,
       lambda d: d["jobs"][GATES_ID]["steps"][0].__setitem__("env", {"T": "${{ github.token }} GITHUB_TOKEN"}), "G9")
mutate("M50 self-hosted label hidden in a matrix", CI,
       lambda d: d["jobs"][GATES_ID].__setitem__("strategy", {"matrix": {"os": ["self-hosted"]}}), "G9")

# chela#362 fix r1: guards for the repeat step, both cache steps, token references, the setup
# duplication, persist-credentials and the vendor upstream fetch.
def step_named(doc, jid, name):
    return next(st for st in doc["jobs"][jid]["steps"] if st.get("name") == name)


def lr_run_edit(old, new):
    def edit(doc):
        st = step_named(doc, LR_ID, "cargo test repeat")
        assert old in st["run"], old
        st["run"] = st["run"].replace(old, new, 1)
    return edit


def lr_cache(doc):
    return next(st for st in doc["jobs"][LR_ID]["steps"] if str(st.get("uses", "")).startswith("Swatinem/rust-cache@"))


mutate("M51 linux-repeat loop reduced to one run", CI, lr_run_edit('seq 1 "$REPEAT_COUNT"', "seq 1 1"), "G8")
mutate("M52 linux-repeat masks a failing run (exit 0)", CI, lr_run_edit("  exit 1\n", "  exit 0\n"), "G8")
mutate("M53 linux-repeat failure count not incremented", CI, lr_run_edit("failed=$((failed + 1))", "true"), "G8")
mutate("M54 linux-repeat skips a test by exact name again (chela#366)", CI,
       lr_run_edit("-- --exact;", "-- --exact \\\n       --skip t9_text_mode_is_byte_identical_with_the_env_set;"), "G8")
mutate("M55 linux-repeat --exact removed (substring skips)", CI, lr_run_edit(" --exact", ""), "G8")
mutate("M56 linux-repeat skips a whole family by a substring", CI,
       lr_run_edit("-- --exact;", "-- --exact --skip run_summary;"), "G8")
mutate("M57 linux-repeat-shard REPEAT_COUNT 3 (9 passes on a pull_request)", CI,
       lambda d: d["jobs"][LR_ID]["env"].__setitem__("REPEAT_COUNT", "3"), "G8")
mutate("M58 linux-repeat-shard REPEAT_COUNT back to the old per-event expression", CI,
       lambda d: d["jobs"][LR_ID]["env"].__setitem__("REPEAT_COUNT", "${{ github.event_name == 'pull_request' && '3' || '1' }}"), "G8")
mutate("M59 linux-repeat PR-only again (no threaded run on push to main)", CI,
       lr_set("if", "github.event_name == 'pull_request' && github.event.pull_request.draft == false"), "G8")
mutate("M60 linux-repeat runs on a draft pull_request", CI,
       lr_set("if", "github.event_name == 'pull_request' || github.event_name == 'push'"), "G8")
mutate("M61 linux-repeat-shard timeout back to the old 60", CI, lr_set("timeout-minutes", 60), "G8")
mutate("M62 linux-repeat-shard timeout below the 25 floor", CI, lr_set("timeout-minutes", 10), "G8")
mutate("M63 linux-repeat cache saves (save-if dropped)", CI, lambda d: lr_cache(d)["with"].pop("save-if"), "G7")
mutate("M64 linux-repeat cache save-if true", CI, lambda d: lr_cache(d)["with"].__setitem__("save-if", "true"), "G7")
mutate("M65 linux-repeat cache gated with if", CI, lambda d: lr_cache(d).__setitem__("if", "always()"), "G7")
mutate("M66 linux-repeat cache key diverges from check's", CI,
       lambda d: lr_cache(d)["with"].__setitem__("shared-key", "linux-repeat"), "G7")
mutate("M67 linux-repeat cache step removed", CI,
       lambda d: d["jobs"][LR_ID]["steps"].remove(lr_cache(d)), "G7")
mutate("M68 check cache saves on every ref (PR runs write the cache)", CI,
       lambda d: cache_step(d)["with"].pop("save-if"), "G7")
mutate("M69 check cache shared-key dropped", CI, lambda d: cache_step(d)["with"].pop("shared-key"), "G7")
mutate("M70 bench-separation gains a cache step", CI,
       lambda d: d["jobs"]["bench-separation"]["steps"].append({"uses": "Swatinem/rust-cache@" + "a" * 40}), "G7")
mutate("M71 github.token alone in a check step", CI,
       lambda d: d["jobs"][GATES_ID]["steps"][0].__setitem__("env", {"T": "${{ github.token }}"}), "G9")
mutate("M72 token: input on a check step", CI,
       lambda d: d["jobs"][GATES_ID]["steps"][0].__setitem__("with", {"token": "abc"}), "G9")
mutate("M73 github.token in linux-repeat", CI,
       lambda d: d["jobs"][LR_ID]["steps"][0].__setitem__("env", {"T": "${{ github.token }}"}), "G8")
mutate("M74 linux-repeat toolchain step drifts from check's", CI,
       lambda d: step_named(d, LR_ID, "toolchain").__setitem__("run", "cargo --version"), "G10")
mutate("M75 check tmux step drifts from linux-repeat's", CI,
       lambda d: step_named(d, GATES_ID, "install tmux for the confined-tmux test").__setitem__("run", "true"), "G10")
mutate("M76 linux-repeat provision step removed", CI,
       lambda d: d["jobs"][LR_ID]["steps"].remove(step_named(d, LR_ID, "provision runner")), "G10")
mutate("M77 check checkout keeps credentials", CI,
       lambda d: d["jobs"][GATES_ID]["steps"][0].pop("with"), "G10")
mutate("M78 linux-repeat checkout persists credentials", CI,
       lambda d: d["jobs"][LR_ID]["steps"][0]["with"].__setitem__("persist-credentials", True), "G10")
mutate("M79 bench-separation checkout keeps credentials", CI,
       lambda d: d["jobs"]["bench-separation"]["steps"][0]["with"].pop("persist-credentials"), "G10")
VEND = "vendor verify (digest + audit share one BLOBS.sha read \u2014 chela#84)"
mutate("M80 vendor verify no longer requires thclaws", CI,
       lambda d: step_named(d, GATES_ID, VEND)["env"].pop("VENDOR_AUDIT_REQUIRE_UPSTREAM"), "G10")
mutate("M81 vendor upstream fetch step removed", CI,
       lambda d: d["jobs"][GATES_ID]["steps"].remove(step_named(d, GATES_ID, "fetch vendored upstreams at their pins")), "G10")
mutate("M82 vendor upstream fetch moved after the audit", CI,
       lambda d: d["jobs"][GATES_ID]["steps"].append(
           d["jobs"][GATES_ID]["steps"].pop(d["jobs"][GATES_ID]["steps"].index(
               step_named(d, GATES_ID, "fetch vendored upstreams at their pins")))), "G10")
mutate("M83 vendor fetch step runs something else", CI,
       lambda d: step_named(d, GATES_ID, "fetch vendored upstreams at their pins").__setitem__("run", "true"), "G10")


# chela#362 fix r2: G11, the structural contract (delta review A's surviving shapes first).
def step_set(jid, name, key, value):
    def edit(doc):
        step_named(doc, jid, name)[key] = value
    return edit


def job_env_add(jid, key, value):
    def edit(doc):
        doc["jobs"][jid].setdefault("env", {})[key] = value
    return edit


CARGO_TEST, CLIPPY = "cargo test", "cargo clippy"
mutate("M84 continue-on-error on the linux-repeat job", CI, set_job(LR_ID, "continue-on-error", True), "G11")
mutate("M85 continue-on-error on the check job", CI, set_job(GATES_ID, "continue-on-error", True), "G11")
mutate("M86 continue-on-error on check's cargo clippy", CI, step_set(GATES_ID, CLIPPY, "continue-on-error", True), "G11")
mutate("M87 continue-on-error on vendor verify", CI, step_set(GATES_ID, VEND, "continue-on-error", True), "G11")
mutate("M88 continue-on-error as an expression", CI,
       step_set(GATES_ID, CLIPPY, "continue-on-error", "${{ github.event_name == 'push' }}"), "G11")
mutate("M89 if: false on check-test's cargo test", CI, step_set(TEST_ID, CARGO_TEST, "if", "false"), "G11")
mutate("M90 if: false (string) on the linux-repeat build step", CI, step_set(LR_ID, "build test binaries once", "if", "false"), "G11")
mutate("M91a bench-separation draft clause removed (chela#329)", CI,
       set_job("bench-separation", "if", "github.event_name == 'pull_request'"), "G3 bench-separation guard changed")
mutate("M91b bench-separation runs on push again", CI,
       set_job("bench-separation", "if", "github.event_name != 'pull_request' || github.event.pull_request.draft == false"),
       "G3 bench-separation guard changed")
mutate("M91 job if widened on bench-separation", CI, set_job("bench-separation", "if", "github.event_name != 'push'"), "G11")
mutate("M92 RUST_TEST_THREADS in linux-repeat env", CI, job_env_add(LR_ID, "RUST_TEST_THREADS", "1"), "G11")
mutate("M93 BASH_ENV in linux-repeat env", CI, job_env_add(LR_ID, "BASH_ENV", "/tmp/x"), "G11")
mutate("M94 LD_PRELOAD in a job env on check", CI, job_env_add(GATES_ID, "LD_PRELOAD", "/tmp/x.so"), "G11")
mutate("M95 RUSTFLAGS in the workflow env", CI, lambda d: d["env"].__setitem__("RUSTFLAGS", "--cap-lints allow"), "G11")
mutate("M96 PATH-like override RUSTC_WRAPPER in a step env", CI,
       lambda d: step_named(d, TEST_ID, CARGO_TEST)["env"].__setitem__("RUSTC_WRAPPER", "true"), "G11")
mutate("M97 GITHUB_ACTIONS=false on the vendor verify step", CI,
       lambda d: step_named(d, GATES_ID, VEND)["env"].__setitem__("GITHUB_ACTIONS", "false"), "G11")
mutate("M98 GITHUB_ENV write of REPEAT_COUNT in a new step", CI,
       lambda d: d["jobs"][LR_ID]["steps"].insert(1, {"name": "x", "run": "echo REPEAT_COUNT=1 >> $GITHUB_ENV"}), "G11")
mutate("M99 GITHUB_PATH write via braces", CI,
       lambda d: step_set(GATES_ID, "cargo fmt", "run", 'echo /tmp/evil >> "${GITHUB_PATH}"')(d), "G11")
mutate("M100 deprecated ::set-env command", CI,
       lambda d: step_set(GATES_ID, "cargo fmt", "run", "echo '::set-env name=A::b'")(d), "G11")
mutate("M101 check timeout raised to 1000", CI, set_job(GATES_ID, "timeout-minutes", 1000), "G11")
mutate("M102 defaults.run.shell on linux-repeat", CI, set_job(LR_ID, "defaults", {"run": {"shell": "bash {0}"}}), "G11")
mutate("M103 container on linux-repeat", CI, set_job(LR_ID, "container", "evil:latest"), "G11")
mutate("M104 needs on linux-repeat", CI, set_job(LR_ID, "needs", ["bench-separation"]), "G11")
# M105 (was: any matrix on linux-repeat is forbidden) is now: the shard matrix may not change.
LR_STRAT = "${{ fromJSON(github.event_name == 'pull_request' && '%s' || '%s') }}"
mutate("M105 shard matrix replaced by an unrelated one", CI,
       set_job(LR_ID, "strategy", {"fail-fast": False, "matrix": {"x": [1]}}), "G8")
mutate("M127 shard matrix has 2 shards on a pull_request", CI,
       set_job(LR_ID, "strategy", {"fail-fast": False, "matrix": {"shard": LR_STRAT % ("[1,2]", "[1]")}}), "G8 ci.yml linux-repeat-shard: coverage")
mutate("M128 shard matrix has 3 shards on a push to main", CI,
       set_job(LR_ID, "strategy", {"fail-fast": False, "matrix": {"shard": LR_STRAT % ("[1,2,3]", "[1,2,3]")}}), "G8 ci.yml linux-repeat-shard: coverage")
mutate("M129 shard matrix repeats a shard id (3 entries, 2 distinct)", CI,
       set_job(LR_ID, "strategy", {"fail-fast": False, "matrix": {"shard": LR_STRAT % ("[1,1,2]", "[1]")}}), "G8 ci.yml linux-repeat-shard: coverage")
mutate("M130 shard strategy fail-fast true", CI,
       set_job(LR_ID, "strategy", {"fail-fast": True, "matrix": {"shard": LR_MATRIX}}), "G8")
mutate("M131 shard strategy removed", CI, lambda d: d["jobs"][LR_ID].pop("strategy"), "G8")
mutate("M132 shard strategy gains max-parallel", CI,
       set_job(LR_ID, "strategy", {**LR_STRATEGY, "max-parallel": 1}), "G8")
mutate("M133 shard matrix gains include", CI,
       set_job(LR_ID, "strategy", {"fail-fast": False, "matrix": {"shard": LR_MATRIX, "include": [{"shard": 9}]}}), "G8")


# G13: the aggregate job `linux-repeat`.
def agg_set(key, value):
    def edit(doc):
        doc["jobs"][AGG_ID][key] = value
    return edit


def agg_step(doc):
    return doc["jobs"][AGG_ID]["steps"][0]


mutate("M134 aggregate removed (required context never reports)", CI, lambda d: d["jobs"].pop(AGG_ID), "G13")
mutate("M135 aggregate if without the pull_request/push guard (runs on a draft)", CI,
       agg_set("if", "always()"), "G13")
mutate("M136 aggregate if without always() (skipped when a shard fails)", CI,
       agg_set("if", LR_IF), "G13")
mutate("M137 aggregate needs removed", CI, lambda d: d["jobs"][AGG_ID].pop("needs"), "G13")
mutate("M138 aggregate needs another job", CI, agg_set("needs", "check"), "G13")
mutate("M139 aggregate checks != failure instead of == success", CI,
       lambda d: agg_step(d).__setitem__("run", agg_step(d)["run"].replace('!= "success"', '== "failure"')), "G13")
mutate("M140 aggregate interpolates the result inside run:", CI,
       lambda d: agg_step(d).__setitem__("run", agg_step(d)["run"].replace('"$SHARD_RESULT"', '"${{ needs.linux-repeat-shard.result }}"')), "G13 ci.yml linux-repeat: a run: text must not interpolate")
mutate("M141 aggregate exits 0", CI,
       lambda d: agg_step(d).__setitem__("run", agg_step(d)["run"].replace("exit 1", "exit 0")), "G13")
mutate("M142 aggregate reads the wrong needs result", CI,
       lambda d: agg_step(d)["env"].__setitem__("SHARD_RESULT", "${{ needs.check.result }}"), "G13")
mutate("M143 aggregate gains a checkout step", CI,
       lambda d: d["jobs"][AGG_ID]["steps"].insert(0, {"uses": "actions/checkout@" + "a" * 40}), "G13")
mutate("M144 aggregate gains a cache step", CI,
       lambda d: d["jobs"][AGG_ID]["steps"].append({"uses": "Swatinem/rust-cache@" + "a" * 40}), "G7")
mutate("M145 aggregate step reads a secret", CI,
       lambda d: agg_step(d)["env"].__setitem__("T", "${{ secrets.X }}"), "G13")
mutate("M146 aggregate continue-on-error", CI, agg_set("continue-on-error", True), "G11")
mutate("M147 aggregate renamed (required context lost)", CI, agg_set("name", "linux-repeat-ok"), "G13")
mutate("M148 aggregate timeout raised", CI, agg_set("timeout-minutes", 60), "G11")
mutate("M149 aggregate permissions widened", CI, agg_set("permissions", {"contents": "write"}), "G13")
mutate("M150 aggregate on another runner", CI, agg_set("runs-on", "ubuntu-latest"), "G13")
mutate("M106 extra rust-cache input (lookup-only)", CI,
       lambda d: lr_cache(d)["with"].__setitem__("lookup-only", "true"), "G11")
mutate("M107 workflow-level defaults", CI, lambda d: d.__setitem__("defaults", {"run": {"shell": "bash {0}"}}), "G11")
mutate("M108 github['token'] reference", CI,
       lambda d: d["jobs"][GATES_ID]["steps"][0].__setitem__("env", {"T": "${{ github['token'] }}"}), "G9")
mutate("M109 toJSON(github) reference", CI,
       lambda d: d["jobs"][GATES_ID]["steps"][0].__setitem__("env", {"T": "${{ toJSON(github) }}"}), "G9")
mutate("M110 github-token: input", CI,
       lambda d: d["jobs"][GATES_ID]["steps"][0].__setitem__("with", {"github-token": "x"}), "G9")
mutate("M111 unknown step key (working-directory)", CI, step_set(GATES_ID, "cargo fmt", "working-directory", "/"), "G11")


# chela#371: duplicate YAML keys (text-level: a parsed dict cannot hold one) and G12.
def dup_text(old, new):
    text = open(CI).read()
    assert text.count(old) >= 1, old
    return text.replace(old, new, 1)


def mutate_text(name, text):
    global fails
    plain = yaml.safe_load(text)  # the stock loader accepts it: the guard is what rejects it
    try:
        strict_load(text)
    except yaml.YAMLError as err:
        print(f"RUNS-ON-SPLIT ok:   {name} rejected ({str(err).splitlines()[2].strip()})")
        return
    fails += 1
    print(f"RUNS-ON-SPLIT FAIL: {name} was not rejected by the duplicate-key loader (stock loader read {type(plain).__name__})")


mutate_text("M112 duplicate timeout-minutes in a job", dup_text("    timeout-minutes: 5\n", "    timeout-minutes: 600\n    timeout-minutes: 5\n"))
mutate_text("M113 duplicate top-level permissions", dup_text("\njobs:\n", "\npermissions:\n  contents: write\n\njobs:\n"))
mutate_text("M114 duplicate step key (run)", dup_text("      - name: cargo fmt\n", "      - name: cargo fmt\n        run: 'true'\n"))
mutate("M115 clippy masked with || true", CI,
       lambda d: step_set(GATES_ID, CLIPPY, "run", step_named(d, GATES_ID, CLIPPY)["run"].rstrip("\n") + " || true\n")(d), "G12")
mutate("M116 new unpinned `uses: x/y@main` step", CI,
       lambda d: d["jobs"][GATES_ID]["steps"].append({"uses": "x/y@main"}), "G12")
mutate("M117 allowlisted action at a tag, not a SHA", CI,
       lambda d: d["jobs"][GATES_ID]["steps"][0].__setitem__("uses", "actions/checkout@v4"), "G12")
mutate("M118 SHA-pinned but not an allowlisted action", CI,
       lambda d: d["jobs"][LR_ID]["steps"].append({"uses": "evil/act@" + "a" * 40}), "G12")
mutate("M119 edited run text (gate self-test step)", CI,
       lambda d: step_set(GATES_ID, "claim-drift gate", "run", step_named(d, GATES_ID, "claim-drift gate")["run"] + "echo x\n")(d), "G12")
mutate("M120 a step reordered", CI,
       lambda d: d["jobs"][GATES_ID]["steps"].insert(1, d["jobs"][GATES_ID]["steps"].pop(2)), "G12")
mutate("M121 linux-repeat build step edited", CI,
       lambda d: step_set(LR_ID, "build test binaries once", "run", "cargo --version\n")(d), "G12")

mutate("M122 literal EXPECTED_BLOBS_SHA256 in place of the repo variable", CI,
       lambda d: step_named(d, GATES_ID, VEND)["env"].__setitem__("EXPECTED_BLOBS_SHA256", "0" * 64), "G12")
mutate("M123 CHELA_REQUIRE_CONFINEMENT 0 on cargo test", CI,
       lambda d: step_named(d, TEST_ID, CARGO_TEST)["env"].__setitem__("CHELA_REQUIRE_CONFINEMENT", "0"), "G12")
mutate("M124 a different 40-hex rust-cache SHA", CI,
       lambda d: cache_step(d).__setitem__("uses", "Swatinem/rust-cache@" + "a" * 40), "G12")
mutate("M125 edited bench-separation step", CI,
       lambda d: d["jobs"]["bench-separation"]["steps"][-1].__setitem__("run", "echo pwn; " + str(d["jobs"]["bench-separation"]["steps"][-1].get("run", "true"))), "G12")
mutate("M126 changed job-level permissions on bench-separation", CI,
       lambda d: d["jobs"]["bench-separation"].__setitem__("permissions", {"contents": "read", "actions": "read"}), "G12")

# ---- chela#43 (CI wall time): the check split into check-gates / check-test / check, and the
# linux-repeat passes into parts. One group per Invariant, each row a mutation the guard must reject.

def test_set(key, value):
    return set_job(TEST_ID, key, value)


def test_part_matrix(parts):
    return test_set("strategy", {"fail-fast": False, "matrix": {"part": parts}})


def step_cache(doc, jid):
    return next(st for st in doc["jobs"][jid]["steps"] if str(st.get("uses", "")).startswith("Swatinem/rust-cache@"))


def lr_part_matrix(parts):
    return set_job(LR_ID, "strategy", {"fail-fast": False, "matrix": {"shard": LR_MATRIX, "part": parts}})


def chk_set(key, value):
    def edit(doc):
        doc["jobs"][CHECK_ID][key] = value
    return edit


def chk_step(doc):
    return doc["jobs"][CHECK_ID]["steps"][0]


def test_cargo_step(doc):
    return step_named(doc, TEST_ID, CARGO_TEST)


def lr_env_set(key, value):
    def edit(doc):
        doc["jobs"][LR_ID]["env"][key] = value
    return edit


def lr_step_edit(name, key, value):
    def edit(doc):
        step_named(doc, LR_ID, name)[key] = value
    return edit


# I1 (coverage unchanged), nextest side: every part runs, each once, with its own K/N.
mutate("M151 check-test part 3/3 dropped (a third of the tests never run)", CI,
       test_part_matrix(["1/3", "2/3"]), "G14 ci.yml check-test: coverage: part matrix")
mutate("M152 check-test part 2/3 repeated, 3/3 gone", CI,
       test_part_matrix(["1/3", "2/3", "2/3"]), "G14 ci.yml check-test: coverage: part matrix")
mutate("M153 check-test parts of two different N (1/3, 2/3, 3/4)", CI,
       test_part_matrix(["1/3", "2/3", "3/4"]), "mixes part counts")
mutate("M154 check-test part 0/3 (not a part)", CI,
       test_part_matrix(["0/3", "1/3", "2/3"]), "not 'K/N'")
mutate("M155 check-test part matrix is an expression, not a literal list", CI,
       test_part_matrix("${{ fromJSON('[\"1/3\",\"2/3\"]') }}"), "G14 ci.yml check-test: coverage: part matrix")
mutate("M156 check-test matrix gains include", CI,
       test_set("strategy", {"fail-fast": False, "matrix": {"part": TEST_PARTS, "include": [{"part": "9/9"}]}}), "G14 ci.yml check-test: strategy")
mutate("M157 check-test matrix gains exclude (drops a part at run time)", CI,
       test_set("strategy", {"fail-fast": False, "matrix": {"part": TEST_PARTS, "exclude": [{"part": "3/3"}]}}), "G14 ci.yml check-test: strategy")
mutate("M158 check-test fail-fast true", CI,
       test_set("strategy", {"fail-fast": True, "matrix": {"part": TEST_PARTS}}), "G14 ci.yml check-test: strategy")
mutate("M159 check-test strategy removed (one unpartitioned job, no matrix)", CI,
       lambda d: d["jobs"][TEST_ID].pop("strategy"), "G14 ci.yml check-test: strategy")
mutate("M160 check-test passes a fixed partition (every part runs 1/3)", CI,
       lambda d: test_cargo_step(d)["env"].__setitem__("CI_TEST_PARTITION", "1/3"), "G14 ci.yml check-test: coverage: the `cargo test` step")
mutate("M161 check-test partition env removed (each part runs everything)", CI,
       lambda d: test_cargo_step(d)["env"].pop("CI_TEST_PARTITION"), "G14 ci.yml check-test: coverage: the `cargo test` step")
mutate("M162 check-test runs nextest inline with a filter", CI,
       lambda d: test_cargo_step(d).__setitem__("run", "cargo nextest run --workspace --partition hash:${{ matrix.part }} -E 'not test(x)'\n"), "G14 ci.yml check-test: coverage: the `cargo test` step")
mutate("M163 check-test cargo test step masked with || true", CI,
       lambda d: test_cargo_step(d).__setitem__("run", "bash scripts/ci-test.sh || true"), "G14 ci.yml check-test: coverage: the `cargo test` step")
mutate("M164 check-test CHELA_REQUIRE_CONFINEMENT dropped", CI,
       lambda d: test_cargo_step(d)["env"].pop("CHELA_REQUIRE_CONFINEMENT"), "G14 ci.yml check-test: coverage: the `cargo test` step")
mutate("M165 check-test cargo test step removed", CI,
       lambda d: d["jobs"][TEST_ID]["steps"].remove(test_cargo_step(d)), "G14 ci.yml check-test: coverage: the `cargo test` step")
mutate("M166 check-test is skipped on push (draft guard replaced)", CI,
       test_set("if", "github.event_name == 'pull_request'"), "G3 check-test draft guard changed")
mutate("M167 check-test job removed", CI, lambda d: d["jobs"].pop(TEST_ID), "G1 .github/workflows/ci.yml")
mutate("M168 check-test continue-on-error", CI, test_set("continue-on-error", True), "G11")
mutate("M169 check-test timeout raised", CI, test_set("timeout-minutes", 300), "G11")
mutate("M170 check-test on self-hosted", CI, test_set("runs-on", GOKO), "not GitHub-hosted")
mutate("M171 check-test permissions widened", CI, test_set("permissions", {"contents": "write"}), "G9")
mutate("M172 check-test step reads a secret", CI,
       lambda d: d["jobs"][TEST_ID]["steps"][0].__setitem__("env", {"T": "${{ secrets.X }}"}), "G14")
mutate("M173 check-test checkout persists credentials", CI,
       lambda d: d["jobs"][TEST_ID]["steps"][0]["with"].__setitem__("persist-credentials", True), "G10")
mutate("M174 check-test toolchain step drifts from check-gates'", CI,
       lambda d: step_named(d, TEST_ID, "toolchain").__setitem__("run", "cargo --version"), "G10")
mutate("M175 check-gates provision step drifts from check-test's", CI,
       lambda d: step_named(d, GATES_ID, "provision runner").__setitem__("run", "true"), "G10")
mutate("M176 check-test action not SHA-pinned", CI,
       lambda d: d["jobs"][TEST_ID]["steps"][0].__setitem__("uses", "actions/checkout@v4"), "G12")

# I2 (required contexts unchanged): `check` is red unless both check-gates and every check-test part.
mutate("M177 aggregate check removed (the required context never reports)", CI, lambda d: d["jobs"].pop(CHECK_ID), "G1 .github/workflows/ci.yml")
mutate("M178 aggregate check needs only check-gates (test failures never turn it red)", CI, chk_set("needs", [GATES_ID]), "G13 ci.yml check")
mutate("M179 aggregate check needs only check-test", CI, chk_set("needs", [TEST_ID]), "G13 ci.yml check")
mutate("M180 aggregate check needs removed (runs at once, reads empty results)", CI, lambda d: d["jobs"][CHECK_ID].pop("needs"), "G13 ci.yml check")
mutate("M181 aggregate check if without always() (skipped when a part fails)", CI,
       chk_set("if", DRAFT_GUARD), "G13 ci.yml check")
mutate("M182 aggregate check if without the draft guard (runs on a draft)", CI, chk_set("if", "always()"), "G13 ci.yml check")
mutate("M183 aggregate check accepts a skipped test job (only `failure` is red)", CI,
       lambda d: chk_step(d).__setitem__("run", chk_step(d)["run"].replace('"$TEST_RESULT" != "success"', '"$TEST_RESULT" == "failure"')), "G13 ci.yml check")
mutate("M184 aggregate check accepts a cancelled gates job (only `failure` is red)", CI,
       lambda d: chk_step(d).__setitem__("run", chk_step(d)["run"].replace('"$GATES_RESULT" != "success"', '"$GATES_RESULT" == "failure"')), "G13 ci.yml check")
mutate("M185 aggregate check ignores the test result", CI,
       lambda d: chk_step(d).__setitem__("run", chk_step(d)["run"].replace('  failed=1\nfi\nif [ "$failed"', '  true\nfi\nif [ "$failed"')), "G13 ci.yml check")
mutate("M186 aggregate check exits 0", CI,
       lambda d: chk_step(d).__setitem__("run", chk_step(d)["run"].replace("  exit 1\n", "  exit 0\n")), "G13 ci.yml check")
mutate("M187 aggregate check reads the wrong need", CI,
       lambda d: chk_step(d)["env"].__setitem__("TEST_RESULT", "${{ needs.check-gates.result }}"), "G13 ci.yml check")
mutate("M188 aggregate check interpolates a result inside run:", CI,
       lambda d: chk_step(d).__setitem__("run", chk_step(d)["run"].replace('"$TEST_RESULT"', '"${{ needs.check-test.result }}"')), "G13 ci.yml check: a run: text must not interpolate")
mutate("M189 aggregate check renamed (required context lost)", CI, chk_set("name", "check-ok"), "G1 .github/workflows/ci.yml")
mutate("M190 aggregate check gains a checkout step", CI,
       lambda d: d["jobs"][CHECK_ID]["steps"].insert(0, {"uses": "actions/checkout@" + "a" * 40}), "G13 ci.yml check")
mutate("M191 aggregate check continue-on-error", CI, chk_set("continue-on-error", True), "G11")
mutate("M192 aggregate check on another runner", CI, chk_set("runs-on", "ubuntu-latest"), "G13 ci.yml check")
mutate("M193 aggregate check step reads a secret", CI,
       lambda d: chk_step(d)["env"].__setitem__("T", "${{ secrets.X }}"), "G13 ci.yml check")
mutate("M194 check-gates job removed (its gates never run, check would see an empty need)", CI,
       lambda d: d["jobs"].pop(GATES_ID), "G1 .github/workflows/ci.yml")
mutate("M195 check-gates draft guard dropped", CI, set_job(GATES_ID, "if", None), "G3 check-gates draft guard changed")
mutate("M196 check-gates gains a name override (the check name is the job id)", CI, set_job(GATES_ID, "name", "gates"), "G1 .github/workflows/ci.yml")

# I3 (partition completeness is checked, not assumed), libtest side.
mutate("M197 linux-repeat part 2/2 dropped (half of every pass never runs)", CI,
       lr_part_matrix(["1/2"]), "G8 ci.yml linux-repeat-shard: coverage: part matrix")
mutate("M198 linux-repeat part 1/2 repeated, 2/2 gone", CI,
       lr_part_matrix(["1/2", "1/2"]), "G8 ci.yml linux-repeat-shard: coverage: part matrix")
mutate("M199 linux-repeat parts of two different N (1/2, 2/3)", CI,
       lr_part_matrix(["1/2", "2/3"]), "mixes part counts")
mutate("M200 linux-repeat part matrix is an expression", CI,
       lr_part_matrix("${{ fromJSON('[\"1/2\"]') }}"), "G8 ci.yml linux-repeat-shard: coverage: part matrix")
mutate("M201 linux-repeat matrix has no part axis (every shard runs whole, or none)", CI,
       set_job(LR_ID, "strategy", {"fail-fast": False, "matrix": {"shard": LR_MATRIX}}), "G8 ci.yml linux-repeat-shard: coverage: part matrix")
mutate("M202 linux-repeat matrix gains exclude (drops a part at run time)", CI,
       set_job(LR_ID, "strategy", {"fail-fast": False, "matrix": {"shard": LR_MATRIX, "part": LR_PARTS, "exclude": [{"part": "2/2"}]}}), "G8")
mutate("M203 completeness step removed", CI,
       lambda d: d["jobs"][LR_ID]["steps"].remove(step_named(d, LR_ID, LR_COMPLETE_STEP)), "G8 ci.yml linux-repeat-shard: coverage: step")
mutate("M204 completeness step masked with || true", CI,
       lr_step_edit(LR_COMPLETE_STEP, "run", LR_COMPLETE_RUN + " || true"), "G8 ci.yml linux-repeat-shard: coverage: step")
mutate("M205 completeness step runs something else", CI,
       lr_step_edit(LR_COMPLETE_STEP, "run", "true"), "G8 ci.yml linux-repeat-shard: coverage: step")
mutate("M206 completeness step made conditional", CI,
       lr_step_edit(LR_COMPLETE_STEP, "if", "github.event_name == 'push'"), "G8 ci.yml linux-repeat-shard: coverage: step")
mutate("M207 completeness step moved after the build", CI,
       lambda d: d["jobs"][LR_ID]["steps"].append(d["jobs"][LR_ID]["steps"].pop(
           d["jobs"][LR_ID]["steps"].index(step_named(d, LR_ID, LR_COMPLETE_STEP)))), "G8 ci.yml linux-repeat-shard: coverage: the partition completeness step must come before the build")
mutate("M208 repeat step runs a fixed part (every job runs part 1)", CI,
       lambda d: step_named(d, LR_ID, "cargo test repeat")["env"].__setitem__("TEST_PART", "1/2"), "G8 ci.yml linux-repeat-shard: the `cargo test repeat` step")
mutate("M209 repeat step env removed (empty part)", CI,
       lambda d: step_named(d, LR_ID, "cargo test repeat").pop("env"), "G8 ci.yml linux-repeat-shard: the `cargo test repeat` step")
mutate("M210 repeat step selects no target kind (the selection dropped: everything in every part)", CI,
       lr_run_edit('"${sel[@]}" -- --exact', "-- --exact"), "G8 ci.yml linux-repeat-shard: the `cargo test repeat` step")
mutate("M211 repeat step no longer fails on an empty target selection", CI,
       lr_run_edit('if [ -z "${inv_lines[0]}" ]; then', "if false; then"), "G8 ci.yml linux-repeat-shard: the `cargo test repeat` step")
mutate("M212 repeat step selects from the wrong part", CI,
       lr_run_edit('invocations "$TEST_PART"', 'invocations 1/2'), "G8 ci.yml linux-repeat-shard: the `cargo test repeat` step")
mutate("M213 build step builds the whole workspace in every part (not the part)", CI,
       lr_step_edit("build test binaries once", "run", "cargo test --workspace --locked --no-fail-fast --no-run"), "G8 ci.yml linux-repeat-shard: the `build test binaries once` step")
mutate("M214 build step env removed", CI,
       lambda d: step_named(d, LR_ID, "build test binaries once").pop("env"), "G8 ci.yml linux-repeat-shard: the `build test binaries once` step")
# Why a kind split (chela#43 round 4): a `-p` part unifies features over the selected packages only,
# so external crates resolved differently from `--workspace`. Every invocation must say `--workspace`.
mutate("M237 repeat step goes back to a -p package selection (no --workspace)", CI,
       lr_run_edit('cargo test --workspace --locked', 'cargo test --locked'), "G8 ci.yml linux-repeat-shard: the `cargo test repeat` step")
mutate("M238 build step drops --workspace", CI,
       lambda d: step_named(d, LR_ID, "build test binaries once").__setitem__("run", step_named(d, LR_ID, "build test binaries once")["run"].replace("--workspace ", "", 1)), "G8 ci.yml linux-repeat-shard: the `build test binaries once` step")
mutate("M239 repeat step runs the doctests in every invocation (--doc appended)", CI,
       lr_run_edit('"${sel[@]}" -- --exact', '"${sel[@]}" --doc -- --exact'), "G8 ci.yml linux-repeat-shard: the `cargo test repeat` step")
mutate("M240 repeat step gains --skip", CI,
       lr_run_edit('"${sel[@]}" -- --exact', '"${sel[@]}" -- --exact --skip slow'), "G8 ci.yml linux-repeat-shard: the `cargo test repeat` step")
mutate("M241 build step builds the doctest invocation too (skip removed)", CI,
       lambda d: step_named(d, LR_ID, "build test binaries once").__setitem__("run", step_named(d, LR_ID, "build test binaries once")["run"].replace('  case " $inv " in *" --doc "*) continue ;; esac\n', "", 1)), "G8 ci.yml linux-repeat-shard: the `build test binaries once` step")
# The feature-unification env var is nightly-only (a silent no-op on stable): the guard is the
# split by kind (M237-M241) and the knob must not creep back.
mutate("M218 another env knob in the shard job (RUSTFLAGS)", CI, job_env_add(LR_ID, "RUSTFLAGS", "--cap-lints allow"), "G11")
mutate("M219 the no-op feature-unification knob added to the shard job", CI,
       job_env_add(LR_ID, "CARGO_RESOLVER_FEATURE_UNIFICATION", "workspace"), "G11")
mutate("M220 the no-op feature-unification knob added to check-test", CI,
       job_env_add(TEST_ID, "CARGO_RESOLVER_FEATURE_UNIFICATION", "workspace"), "G11")

# I1/I5: passes per event unchanged (3 on a pull_request, 1 on a push) with the parts added.
mutate("M221 push to main runs 3 passes of 2 parts", CI,
       set_job(LR_ID, "strategy", {"fail-fast": False, "matrix": {"shard": LR_STRAT % ("[1,2,3]", "[1,2,3]"), "part": LR_PARTS}}), "G8 ci.yml linux-repeat-shard: coverage: push runs 3 shards")
mutate("M222 a pull_request runs 2 passes of 2 parts", CI,
       set_job(LR_ID, "strategy", {"fail-fast": False, "matrix": {"shard": LR_STRAT % ("[1,2]", "[1]"), "part": LR_PARTS}}), "G8 ci.yml linux-repeat-shard: coverage: pull_request runs 2 shards")
mutate("M223 linux-repeat aggregate no longer needs the shard job", CI, agg_set("needs", GATES_ID), "G13")

# I4 (the guards keep their intent): cache families, one per job, with the pinned save rule.
mutate("M224 check-gates cache shares the test-build key (one family, last saver wins)", CI,
       lambda d: cache_step(d)["with"].__setitem__("shared-key", "ci-hosted"), "G7 ci.yml check-gates cache step shared-key")
mutate("M225 check-test cache saves on every ref (PR runs write a cache)", CI,
       lambda d: step_cache(d, TEST_ID)["with"].__setitem__("save-if", "true"), "G7 ci.yml check-test cache step save-if")
mutate("M226 check-test cache saves from every part on main (three racing saves)", CI,
       lambda d: step_cache(d, TEST_ID)["with"].__setitem__("save-if", "${{ github.ref == 'refs/heads/main' }}"), "G7 ci.yml check-test cache step save-if")
mutate("M227 check-test cache key diverges from linux-repeat-shard's", CI,
       lambda d: step_cache(d, TEST_ID)["with"].__setitem__("shared-key", "ci-hosted-gates"), "G7 ci.yml check-test cache step shared-key")
mutate("M228 check-test cache step gated with if", CI,
       lambda d: step_cache(d, TEST_ID).__setitem__("if", "always()"), "G7 ci.yml check-test cache step must have no `if:`")
mutate("M229 check-test cache step removed", CI,
       lambda d: d["jobs"][TEST_ID]["steps"].remove(step_cache(d, TEST_ID)), "G7 ci.yml check-test: expected exactly one")
mutate("M230 check-test cache step moved after the test run", CI,
       lambda d: d["jobs"][TEST_ID]["steps"].append(d["jobs"][TEST_ID]["steps"].pop(d["jobs"][TEST_ID]["steps"].index(step_cache(d, TEST_ID)))), "G7 ci.yml check-test cache step must come before the first cargo command")
mutate("M231 check aggregate gains a cache step", CI,
       lambda d: d["jobs"][CHECK_ID]["steps"].append({"uses": "Swatinem/rust-cache@" + "a" * 40}), "G7")
mutate("M232 check-gates reads a token", CI,
       lambda d: d["jobs"][GATES_ID]["steps"][0].__setitem__("env", {"T": "${{ github.token }}"}), "G9")

# G15 (chela#43 review L1): doctests run in part 1 ONLY. nextest does not run doctests, so
# scripts/ci-test.sh runs `cargo test --workspace --locked --doc` once; over K=1..N that is exactly
# once only if the gate is `K == 1`. Doctests in every part would triple the cost, in none would
# lose coverage. ci/test-ci-provision.sh P18 exercises the behaviour; this pins the text, so the
# rule is also caught by the guard that reads ci.yml.
DOC_RULES = (
    '[ "$part_k" -eq 1 ] || run_doctests=0',
    'if [ "$run_doctests" -eq 1 ]; then\n  cargo test --workspace --locked --doc\nfi',
)


def doctest_problems(text):
    return [f"G15 scripts/ci-test.sh: missing the doctests-in-part-1-only rule line {r!r}"
            for r in DOC_RULES if r not in text] + (
        [] if text.count("cargo test --workspace --locked --doc") == 1 else ["G15 scripts/ci-test.sh: the doctest command must appear exactly once"])


CITEST = open("scripts/ci-test.sh").read()
if doctest_problems(CITEST):
    fails += 1
    print("RUNS-ON-SPLIT FAIL: " + "; ".join(doctest_problems(CITEST)))
else:
    print("RUNS-ON-SPLIT ok:   scripts/ci-test.sh runs the doctests in part 1 only (G15)")
for name, edit in (
    ("M233 doctests run in every part", lambda t: t.replace('[ "$part_k" -eq 1 ] || run_doctests=0', ':', 1)),
    ("M234 doctests run in part 2, not 1", lambda t: t.replace('"$part_k" -eq 1', '"$part_k" -eq 2', 1)),
    ("M235 doctests never run", lambda t: t.replace('if [ "$run_doctests" -eq 1 ]; then', 'if false; then', 1)),
    ("M236 doctests run twice", lambda t: t + "cargo test --workspace --locked --doc\n"),
):
    mutated = edit(CITEST)
    assert mutated != CITEST, name
    if doctest_problems(mutated):
        print(f"RUNS-ON-SPLIT ok:   {name} rejected")
    else:
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: {name} was not rejected")


# #164 P15 (70.1): every string literal of a matrix expression is classified, not only the JSON
# lists. A literal in a VALUE position (after &&, ||, `(` or at the start) is a runner label and must
# be hosted; a literal compared with == / != or searched by contains() is a comparand; anything the
# classifier cannot place fails closed.
TUI = ".github/workflows/tui-matrix.yml"


def tui_os(expr):
    def edit(doc):
        doc["jobs"]["tui-matrix"]["strategy"]["matrix"]["os"] = expr
    return edit


mutate("M242 bare 'self-hosted' literal as a matrix value next to a hosted list", TUI,
       tui_os("${{ github.event_name == 'push' && 'self-hosted' || fromJSON('[\"ubuntu-latest\"]') }}"),
       "matrix value 'self-hosted' is not GitHub-hosted")
mutate("M243 cond && 'self-hosted' || fromJSON('[\"ubuntu-24.04\"]') (mixed shape)", TUI,
       tui_os("${{ contains(github.event.pull_request.labels.*.name, 'x') && 'self-hosted' || fromJSON('[\"ubuntu-24.04\"]') }}"),
       "matrix value 'self-hosted' is not GitHub-hosted")
mutate("M244 a custom runner label as a bare value", TUI,
       tui_os("${{ github.event_name == 'push' && 'goko' || fromJSON('[\"ubuntu-latest\"]') }}"),
       "matrix value 'goko' is not GitHub-hosted")
mutate("M245 the PR's label names read as the matrix VALUE", TUI,
       tui_os("${{ github.event_name == 'push' && github.event.pull_request.labels.*.name || fromJSON('[\"ubuntu-latest\"]') }}"),
       "reads github.event.pull_request.labels.*.name outside contains()")
mutate("M246 github.event_name read as the matrix VALUE", TUI,
       tui_os("${{ github.event_name == 'push' && github.event_name || fromJSON('[\"ubuntu-latest\"]') }}"),
       "reads github.event_name outside a comparison")
mutate("M247 a token the classifier does not know (a number)", TUI,
       tui_os("${{ 1 && fromJSON('[\"ubuntu-latest\"]') }}"), "cannot classify")
mutate("M248 a literal in a position the classifier does not know (after !)", TUI,
       tui_os("${{ !'self-hosted' || fromJSON('[\"ubuntu-latest\"]') }}"), "cannot classify")
mutate("M249 a known function name not called", TUI,
       tui_os("${{ contains || fromJSON('[\"ubuntu-latest\"]') }}"), "cannot classify")
mutate("M269 an unbalanced ')'", TUI,
       tui_os("${{ fromJSON('[\"ubuntu-latest\"]')) }}"), "cannot classify an unbalanced ')'")
mutate("M270 an unclosed '('", TUI,
       tui_os("${{ fromJSON('[\"ubuntu-latest\"]' }}"), "cannot classify an unclosed '('")
mutate("M271 an expression with no label value at all", TUI,
       tui_os("${{ github.event_name == 'push' }}"), "has no label value")


# #164 P15 (387.1, 387.2, 387.5): the loader refuses what PyYAML (YAML 1.1) and GitHub (YAML 1.2)
# could read differently, and every refusal is a clean YAMLError, never a raw traceback.
def mutate_load(name, text, expect):
    global fails
    try:
        strict_load(text)
    except yaml.YAMLError as err:
        if expect in str(err):
            print(f"RUNS-ON-SPLIT ok:   {name} rejected ({str(err).splitlines()[0]})")
            return
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: {name} rejected for another reason (wanted {expect!r}): {str(err).splitlines()[0]}")
        return
    except Exception as err:  # noqa: BLE001 — the point of the row: no raw exception escapes
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: {name} raised a raw {type(err).__name__}, not a named YAML error: {err}")
        return
    fails += 1
    print(f"RUNS-ON-SPLIT FAIL: {name} was not rejected by the loader")


ON_PR_TARGET = "\n\"on\":\n  pull_request_target:\n"
mutate_load("M250 a quoted \"on\": next to the unquoted on: (two trigger maps)",
            open(CI).read() + ON_PR_TARGET, "duplicate mapping key 'on'")
mutate_load("M251 the real triggers under \"on\": and pull_request_target under on:",
            dup_text("\non:\n", "\n\"on\":\n").replace("\njobs:\n", "\non:\n  pull_request_target:\n\njobs:\n", 1),
            "duplicate mapping key 'on'")
mutate_load("M252 timeout-minutes: 074 (YAML 1.1 octal 60, YAML 1.2 decimal 74)",
            dup_text("    timeout-minutes: 5\n", "    timeout-minutes: 074\n"), "YAML 1.1 and 1.2 read")
mutate_load("M253 persist-credentials: off (YAML 1.1 false, YAML 1.2 the string 'off')",
            dup_text("persist-credentials: false", "persist-credentials: off"), "YAML 1.1 and 1.2 read")
mutate_load("M254 timeout-minutes: 1e3 (YAML 1.1 a string, YAML 1.2 a float)",
            dup_text("    timeout-minutes: 5\n", "    timeout-minutes: 1e3\n"), "YAML 1.1 and 1.2 read")
mutate_load("M255 On: as a top-level key (YAML 1.1 true, YAML 1.2 the string 'On')",
            dup_text("\non:\n", "\nOn:\n"), "YAML 1.1 and 1.2 read")
mutate_load("M256 a timestamp value (YAML 1.1 date, YAML 1.2 string)",
            dup_text("    timeout-minutes: 5\n", "    timeout-minutes: 5\n    env: {X: 2026-01-01}\n"), "not a plain YAML 1.2 type")
mutate_load("M257 an explicit tag (!!str 074)",
            dup_text("    timeout-minutes: 5\n", "    timeout-minutes: !!str 074\n"), "explicit YAML tag")
mutate_load("M258 an integer mapping key",
            dup_text("    timeout-minutes: 5\n", "    timeout-minutes: 5\n    env: {1: x}\n"), "is not a string")
mutate_load("M259 an unhashable (sequence) mapping key: a clean error, not a traceback",
            dup_text("    timeout-minutes: 5\n", "    timeout-minutes: 5\n    env:\n      ? [a, b]\n      : x\n"), "is not a string")


def canon_named():
    import datetime
    try:
        canon({"d": datetime.date(2026, 1, 1)})
    except Exception as err:  # noqa: BLE001
        return type(err).__name__ == "CanonError", type(err).__name__
    return False, "no error"


cn_ok, cn_what = canon_named()
if cn_ok:
    print("RUNS-ON-SPLIT ok:   M260 a value G12 cannot hash raises the named CanonError")
else:
    fails += 1
    print(f"RUNS-ON-SPLIT FAIL: M260 a value G12 cannot hash gave {cn_what}, not the named CanonError")

# #164 P15 (387.1, 387.3): `on` is one key; the workflow name is pinned.
mutate("M261 triggers moved to 'on' and pull_request_target put under the boolean key", CI,
       lambda d: (d.__setitem__("on", d.pop(True, d.get("on"))), d.__setitem__(True, {"pull_request_target": None})),
       "G11 ci.yml: workflow keys")
mutate("M262 workflow name changed", CI, lambda d: d.__setitem__("name", "ci-renamed"), "G12 ci.yml workflow `name`")


# #164 P15 (391.5): G16, the scripts ci.yml runs are guarded by scripts/ci-integrity-guard.sh.
def mutate_guard(name, edit_guard, edit_doc, expect):
    global fails, GUARDED
    saved = globals().get("GUARDED", frozenset())
    GUARDED = edit_guard(saved)
    try:
        d = copy.deepcopy(docs)
        edit_doc(d[CI])
        got = check(d)
    finally:
        GUARDED = saved
    if any(expect in line for line in got):
        print(f"RUNS-ON-SPLIT ok:   {name} rejected")
    else:
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: {name} was not rejected (wanted {expect!r})")


def add_run(text):
    return lambda d: d["jobs"][GATES_ID]["steps"].append({"name": "extra", "run": text})


mutate_guard("M263 a script ci.yml runs is not in GUARDED_FILES", lambda g: g - {"scripts/claim-drift-gate.sh"},
             lambda d: None, "G16 ci.yml: scripts/claim-drift-gate.sh")
mutate_guard("M313 the portability summary self-test is not in GUARDED_FILES", lambda g: g - {"ci/test-portability-summary.sh"},
             lambda d: None, "G16 ci.yml: ci/test-portability-summary.sh")
mutate_guard("M264 a run: calls an unguarded repo script", lambda g: g,
             add_run("bash scripts/gate-rules-guard.sh\n"), "G16 ci.yml: scripts/gate-rules-guard.sh")
mutate_guard("M265 a run: names a path that is neither a repo file nor allowlisted", lambda g: g,
             add_run("bash scripts/not-there.sh\n"), "G16 ci.yml: cannot classify")
mutate_guard("M266 a run: calls a script by bare name", lambda g: g,
             add_run("bash gate.sh\n"), "G16 ci.yml: cannot classify")
mutate_guard("M267 an allowlisted data file read through a different path", lambda g: g,
             add_run("cat ./ci/rust-toolchain.version\n"), "G16 ci.yml: cannot classify")
try:
    parse_guarded("GUARDED_DIRS=()\n")
    fails += 1
    print("RUNS-ON-SPLIT FAIL: M268 a guard script with no GUARDED_FILES array was read as a guard list")
except Exception as err:  # noqa: BLE001
    if type(err).__name__ == "GuardListError":
        print("RUNS-ON-SPLIT ok:   M268 a guard script with no GUARDED_FILES array is refused (GuardListError)")
    else:
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: M268 gave {type(err).__name__}, not GuardListError")
for gname, gtext in (("M272 a GUARDED_FILES entry that is not one bare path", "GUARDED_FILES=(\n  ci/x.sh\n  a b\n)\n"),
                     ("M273 an empty GUARDED_FILES array", "GUARDED_FILES=(\n  # nothing\n)\n")):
    try:
        parse_guarded(gtext)
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: {gname} was read as a guard list")
    except GuardListError:
        print(f"RUNS-ON-SPLIT ok:   {gname} is refused (GuardListError)")


# #164 round 2 (B-M2, A-M1, B-L1, L2, L7): loader rows a deletion must not survive.
mutate_load("M275 0o17 (YAML 1.2 octal 15, YAML 1.1 the string '0o17')",
            dup_text("    timeout-minutes: 5\n", "    timeout-minutes: 0o17\n"), "YAML 1.1 and 1.2 read")
mutate_load("M276 a second YAML document after the workflow", open(CI).read() + "---\nname: other\n",
            "expected a single document")
ACCEPT = {"a": 26, "b": -5, "c": float("inf"), "d": float("nan"), "e": 0.5, "f": None, "g": True}
try:
    got_accept = strict_load("a: 0x1A\nb: -5\nc: .inf\nd: .nan\ne: .5\nf: ~\ng: true\n")
except Exception as err:  # noqa: BLE001
    got_accept = f"{type(err).__name__}: {err}"
if repr(got_accept) == repr(ACCEPT):
    print("RUNS-ON-SPLIT ok:   M277 0x1A, -5, .inf, .nan, .5, ~ and true load with the value both readers give")
else:
    fails += 1
    print(f"RUNS-ON-SPLIT FAIL: M277 scalars both readers agree on were not loaded as {ACCEPT!r}: {got_accept!r}")
try:
    canon({"x": float("nan")})
    fails += 1
    print("RUNS-ON-SPLIT FAIL: M278 a NaN was hashed (JSON has no NaN)")
except CanonError:
    print("RUNS-ON-SPLIT ok:   M278 a NaN raises the named CanonError")
except Exception as err:  # noqa: BLE001
    fails += 1
    print(f"RUNS-ON-SPLIT FAIL: M278 a NaN gave {type(err).__name__}, not CanonError")
for mname, ch in (("M279 NEL (U+0085)", "\x85"), ("M280 U+2028", "\u2028"), ("M281 U+2029", "\u2029")):
    mutate_load(f"{mname} inside a comment (a line break for PyYAML, comment text for YAML 1.2)",
                dup_text("\njobs:\n", f"\n# note{ch}x-hidden: 1\njobs:\n"), "split lines differently")
mutate_load("M282 a CR line ending", open(CI).read().replace("\n", "\r\n", 3), "split lines differently")
mutate_load("M283 a %YAML 1.1 directive", "%YAML 1.1\n---\n" + open(CI).read(), "directive")
mutate_load("M284 a %TAG directive", "%TAG !e! tag:example.com,2000:\n---\n" + open(CI).read(), "directive")
mutate_load("M285 a recursive alias", open(CI).read() + "x-loop: &loop [*loop]\n", "recursive alias")
mutate_load("M286 0x_ (PyYAML's own int() fails): a named error", dup_text("    timeout-minutes: 5\n", "    timeout-minutes: 0x_\n"),
            "cannot read")
mutate_load("M287 an explicit tag on the on key (!!str on:)", dup_text("\non:\n", "\n!!str on:\n"), "explicit YAML tag")


def load_named(raw):
    import tempfile
    with tempfile.NamedTemporaryFile("wb", suffix=".yml", delete=False) as handle:
        handle.write(raw)
    import contextlib, io
    said = io.StringIO()
    try:
        with contextlib.redirect_stdout(said):
            load(handle.name)
    except SystemExit as err:
        return err.code == 2 and "not loadable" in said.getvalue(), f"exit {err.code}: {said.getvalue().strip()}"
    except Exception as err:  # noqa: BLE001
        return False, f"raw {type(err).__name__}"
    finally:
        os.unlink(handle.name)
    return False, "loaded"


nu_ok, nu_what = load_named(b"name: x\non: push\njobs: {}\n# \xff\n")
if nu_ok:
    print("RUNS-ON-SPLIT ok:   M288 a non-UTF-8 workflow is a named exit 2")
else:
    fails += 1
    print(f"RUNS-ON-SPLIT FAIL: M288 a non-UTF-8 workflow gave {nu_what}, not a named exit 2")


# #164 round 2 (A-M2): every known trigger outside push/schedule/workflow_dispatch is judged; an
# unknown one is refused.
def tui_events(on, os_list):
    def edit(doc):
        doc["on"] = on
        doc.pop(True, None)
        doc["jobs"]["tui-matrix"]["strategy"]["matrix"]["os"] = os_list
    return edit


for ev in ("issue_comment", "check_run", "pull_request_review", "pull_request_review_comment", "pull_request_target"):
    mutate(f"M289 a self-hosted job on {ev}", TUI, tui_events({ev: None}, ["self-hosted"]), "not GitHub-hosted")
mutate("M290 an unknown trigger", TUI, tui_events({"frobnicate": None}, ["ubuntu-latest"]), "unknown trigger")

mutate_guard("M305 a repo-root file named without a slash", lambda g: g, add_run("cat Cargo.toml\n"),
             "G16 ci.yml: cannot classify 'Cargo.toml'")

# #164 chela#516 A2-M1: G16 classifies words against the tracked tree, fail closed on a tracked path.
mutate_guard("M307 a tracked directory named without a slash (ci)", lambda g: g,
             add_run("ls ci\n"), "G16 ci.yml: cannot classify 'ci'")
mutate_guard("M308 a tracked directory named without a slash (scripts)", lambda g: g,
             add_run("ls scripts\n"), "G16 ci.yml: cannot classify 'scripts'")


def tracked_without(drop):
    global TRACKED
    saved = TRACKED
    TRACKED = frozenset(saved - drop)
    try:
        d = copy.deepcopy(docs)
        add_run("cat Cargo.toml\n")(d[CI])
        return check(d)
    finally:
        TRACKED = saved


# Cargo.toml exists in this checkout; only the tracked tree decides, not the filesystem.
if any("cannot classify 'Cargo.toml'" in l for l in tracked_without(set())) and \
        not any("Cargo.toml" in l for l in tracked_without({"Cargo.toml"})):
    print("RUNS-ON-SPLIT ok:   M310 a word is classified when the path is tracked and ignored when it is not, whatever is on disk")
else:
    fails += 1
    print("RUNS-ON-SPLIT FAIL: M310 G16 does not follow the tracked tree")


def tracked_with(files, pinned, word):
    """check()'s G16 classification of `word` with these extra tracked paths and pins."""
    global TRACKED, RUN_PINS
    saved = TRACKED, RUN_PINS
    TRACKED = saved[0] | set(files) | {f[:i] for f in files for i, ch in enumerate(f) if ch == "/"}
    RUN_PINS = {**saved[1], **{f: {} for f in pinned}}
    try:
        d = copy.deepcopy(docs)
        add_run(f"ls {word}\n")(d[CI])
        return [l for l in check(d) if f"cannot classify {word!r}" in l]
    finally:
        TRACKED, RUN_PINS = saved


# M457 (#545 668-7): only a bare word naming a directory of pinned action files is exempt.
ACT = "m457dir/a/action.yml"
BYTE_ACT = "m457dir/\udcff/action.yml"
for tname, files, pinned, suffix, red in (
        ("a directory holding only pinned action files", [ACT, "m457dir/action.yaml"], [ACT, "m457dir/action.yaml"], "", False),
        ("the same directory with a trailing slash", [ACT, "m457dir/action.yaml"], [ACT, "m457dir/action.yaml"], "/", True),
        ("an action file that is not pinned", [ACT], [], "", True),
        ("a script beside a pinned action", [ACT, "m457dir/a/run.sh"], [ACT], "", True),
        ("an undecodable name beside a pinned action", [ACT, "m457dir/\udcff.txt"], [ACT], "", True),
        ("a pinned action with an undecodable path", [BYTE_ACT], [BYTE_ACT], "", True),
        ("a pinned file that is not an action", ["m457dir/x.yml"], ["m457dir/x.yml"], "", True),
        ("a file of that name", ["m457dir"], ["m457dir"], "", True)):
    if bool(tracked_with(files, pinned, "m457dir" + suffix)) is red:
        print(f"RUNS-ON-SPLIT ok:   M457 {tname}: a word that names it is {'refused' if red else 'accepted'}")
    else:
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: M457 {tname}: a word that names it is not {'refused' if red else 'accepted'}")
for tname, tdata in (("M311 an unreadable git index", None), ("M312 an empty tracked list", b"")):
    os.environ["RUNS_ON_SPLIT_TRACKED_LIST"] = "/nonexistent/tracked-list" if tdata is None else "/dev/null"
    was_child = os.environ.get("RUNS_ON_SPLIT_SHADOW_CHILD")
    os.environ["RUNS_ON_SPLIT_SHADOW_CHILD"] = "1"
    try:
        read_tracked()
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: {tname} was read as a tracked tree")
    except TrackedListError:
        print(f"RUNS-ON-SPLIT ok:   {tname} is refused (TrackedListError)")
    finally:
        os.environ.pop("RUNS_ON_SPLIT_TRACKED_LIST", None)
        if was_child is None:
            os.environ.pop("RUNS_ON_SPLIT_SHADOW_CHILD", None)
        else:
            os.environ["RUNS_ON_SPLIT_SHADOW_CHILD"] = was_child


# M457 through the reader of the tracked-file list, not only a mocked TRACKED set: an
# undecodable name beside a pinned action must reach only_pinned_actions as a surrogate escape
# (read_tracked decodes with surrogateescape). Dropping it would leave the directory looking
# all-pinned, so the word would be accepted instead of refused.
import tempfile
with tempfile.TemporaryDirectory() as td:
    listing = os.path.join(td, "tracked-list")
    with open(listing, "wb") as fh:
        fh.write(ACT.encode() + b"\0m457dir/\xff.txt\0")
    saved_env = {k: os.environ.get(k) for k in ("RUNS_ON_SPLIT_TRACKED_LIST", "RUNS_ON_SPLIT_SHADOW_CHILD")}
    os.environ["RUNS_ON_SPLIT_TRACKED_LIST"] = listing
    os.environ["RUNS_ON_SPLIT_SHADOW_CHILD"] = "1"
    try:
        read = read_tracked()
    finally:
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    saved = TRACKED, RUN_PINS
    TRACKED = read
    RUN_PINS = {**saved[1], ACT: {}}
    try:
        d = copy.deepcopy(docs)
        add_run("ls m457dir\n")(d[CI])
        got = [l for l in check(d) if "cannot classify 'm457dir'" in l]
    finally:
        TRACKED, RUN_PINS = saved
if got:
    print("RUNS-ON-SPLIT ok:   M457 the reader keeps an undecodable name beside a pinned action: a word that names it is refused")
else:
    fails += 1
    print("RUNS-ON-SPLIT FAIL: M457 read_tracked dropped an undecodable name beside a pinned action")


def gate_step_edit(name, key, value):
    def edit(doc):
        step_named(doc, GATES_ID, name)[key] = value
    return edit


PORT_STEP = "portability summary self-test (chela#164)"
mutate("M314 the portability summary self-test step is removed", CI,
       lambda d: d["jobs"][GATES_ID]["steps"].remove(step_named(d, GATES_ID, PORT_STEP)), f"G12 ci.yml {GATES_ID}: step list/order changed")
mutate("M315 the portability summary self-test is masked with || true", CI,
       gate_step_edit(PORT_STEP, "run", "ci/test-portability-summary.sh || true"), f"G12 ci.yml {GATES_ID} step {PORT_STEP!r}")
mutate("M316 the portability summary self-test runs something else", CI,
       gate_step_edit(PORT_STEP, "run", "true"), f"G12 ci.yml {GATES_ID} step {PORT_STEP!r}")

# #164 chela#519 (A-M1, B-L1): the tracked-list override without the scratch-run marker is refused.
was_child = os.environ.pop("RUNS_ON_SPLIT_SHADOW_CHILD", None)
os.environ["RUNS_ON_SPLIT_TRACKED_LIST"] = "/dev/null"
try:
    read_tracked()
    fails += 1
    print("RUNS-ON-SPLIT FAIL: M318 RUNS_ON_SPLIT_TRACKED_LIST without the scratch-run marker was honoured")
except TrackedListError as err:
    if "outside the M274 scratch run" in str(err):
        print("RUNS-ON-SPLIT ok:   M318 RUNS_ON_SPLIT_TRACKED_LIST without the scratch-run marker is refused (TrackedListError)")
    else:
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: M318 refused for another reason: {err}")
finally:
    os.environ.pop("RUNS_ON_SPLIT_TRACKED_LIST", None)
    if was_child is not None:
        os.environ["RUNS_ON_SPLIT_SHADOW_CHILD"] = was_child


# #164 chela#519 (B-I1): G17, every python in a workflow run: is isolated.
def g17(name, run, expect_bad, path=CI, job=None):
    global fails
    d = copy.deepcopy(docs)
    if path == CI:
        d[CI]["jobs"][GATES_ID]["steps"].append({"name": "extra", "run": run})
    else:
        jid = job or next(iter(d[path]["jobs"]))
        d[path]["jobs"][jid]["steps"].append({"name": "extra", "run": run})
    got = [l for l in check(d) if l.startswith("G17")]
    if bool(got) == expect_bad:
        print(f"RUNS-ON-SPLIT ok:   {name} {'rejected' if expect_bad else 'accepted'}")
    else:
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: {name} was {'accepted' if expect_bad else 'rejected'}: {got}")


BENCH = ".github/workflows/bench.yml"
REL = ".github/workflows/release.yml"
g17("M319 python3 -c with no isolation", "python3 -c 'import yaml'\n", True)
g17("M320 the probe in an if", "if python3 -c 'import yaml' 2>/dev/null; then exit 0; fi\n", True)
g17("M321 python3 -m pytest with no isolation (bench.yml)", "python3 -m pytest bench -q\n", True, BENCH)
g17("M322 a heredoc python3 - with no isolation (release.yml)", "python3 - <<'PY'\nprint(1)\nPY\n", True, REL)
g17("M323 a versioned interpreter path", "/usr/bin/python3.12 -c 'x'\n", True)
g17("M324 plain python", "python script.py\n", True)
g17("M325 -I after the -c argument is the script's flag, not python's", "python3 -c 'x' -I\n", True)
g17("M326 -I after -m is the module's flag", "python3 -m pytest -I\n", True)
g17("M327 PYTHONSAFEPATH=0 is no isolation", "PYTHONSAFEPATH=0 python3 -c 'x'\n", True)
g17("M328 a second python on a line whose first is isolated", "python3 -I -c 'a' && python3 -c 'b'\n", True)
g17("M329 python3 -I -c is accepted", "python3 -I -c 'import yaml'\n", False)
g17("M330 python3 -P -c is accepted", "python3 -P -c 'import yaml'\n", False)
g17("M331 PYTHONSAFEPATH=1 python3 -m is accepted", "PYTHONSAFEPATH=1 python3 -m pytest bench\n", False)
g17("M332 python3 -I - heredoc is accepted", "python3 -I - <<'PY'\nprint(1)\nPY\n", False)
g17("M333 a comment line naming python3 -c is not a command", "# python3 -c 'x'\napt-get install python3-yaml\n", False)
g17("M334 combined flags -Ic are isolating", "python3 -Ic 'import yaml'\n", False)

# Regression (B-I1): the dependency probes of the real workflows, run in a directory holding a planted
# root yaml.py, must not import it. (Red on the unisolated `python3 -c 'import yaml'` probe.)
# No PYTHON* variable may reach the probe: this script exports PYTHONSAFEPATH=1 itself, and on python
# 3.11+ (CI) that alone keeps the cwd off sys.path, which made an UNISOLATED probe look safe (M336 blind,
# M335 vacuous). The probe runs from the planted dir (cwd=tmp) with the interpreter's own defaults.
def probe_imports_planted(run_text):
    import subprocess, tempfile
    ran = []
    for line in run_text.splitlines():
        if "import yaml" not in line or "python" not in line:
            continue
        body = line.strip()
        if body.startswith("if ") and body.endswith(" fi"):
            body = body.replace("then exit 0; fi", "then :; fi")
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "yaml.py"), "w") as plant:
                plant.write("open('planted-ran', 'w').close()\n")
            subprocess.run(["bash", "-c", body], cwd=tmp, capture_output=True,
                           env={k: v for k, v in os.environ.items() if not k.startswith("PYTHON")})
            if os.path.exists(os.path.join(tmp, "planted-ran")):
                ran.append(line.strip())
    return ran


for wf_path in (CI, BENCH):
    hits = 0
    for job in docs[wf_path]["jobs"].values():
        for st in job.get("steps") or []:
            if st.get("name") == "install gate dependencies":
                hits += 1
                ran = probe_imports_planted(st.get("run", ""))
                if ran:
                    fails += 1
                    print(f"RUNS-ON-SPLIT FAIL: M335 a root yaml.py was imported by {wf_path} probe(s): {ran}")
                else:
                    print(f"RUNS-ON-SPLIT ok:   M335 a planted root yaml.py is not imported by the {wf_path} dependency probes")
    if hits != 1:
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: M335 {wf_path} has {hits} 'install gate dependencies' steps, want 1")
if not probe_imports_planted("python3 -c 'import yaml'\n"):
    fails += 1
    print("RUNS-ON-SPLIT FAIL: M336 the planted-module harness did not see an unisolated probe import it (the row is blind)")
else:
    print("RUNS-ON-SPLIT ok:   M336 the planted-module harness catches an unisolated probe")

# #164 r503.1: G18, every gate runs before the first step that compiles or runs PR code.
def move_step(name, after):
    """Move gates step `name` to just after step `after` (None: to the end)."""
    def edit(d):
        steps = d["jobs"][GATES_ID]["steps"]
        st = steps.pop(steps.index(step_named(d, GATES_ID, name)))
        steps.insert(len(steps) if after is None else steps.index(step_named(d, GATES_ID, after)) + 1, st)
    return edit


G18 = "G18 ci.yml check-gates step"
mutate("M337 vendor verify after cargo clippy (main's shape before #164 r503.1)", CI, move_step(VEND, CLIPPY), f"{G18} {VEND!r}")
mutate("M338 the gate-dependency self-test back above vendor verify", CI,
       move_step("gate-dependency self-test", "ci-test-parts self-test (chela#43)"), f"{G18} {VEND!r}")
mutate("M339 the LOC gate at the end of the job", CI, move_step("LOC gate", None), f"{G18} 'LOC gate'")
mutate("M340 an unclassified step appended after the product tests", CI,
       lambda d: d["jobs"][GATES_ID]["steps"].append({"name": "late gate", "run": "scripts/loc-gate.sh"}), f"{G18} 'late gate'")
mutate("M341 a cargo build step above the boundary", CI,
       lambda d: d["jobs"][GATES_ID]["steps"].insert(8, {"name": "early build", "run": "cargo build --locked"}),
       f"{G18} 'early build': unclassified")
mutate("M342 no PR-code step left (stale classification)", CI,
       lambda d: d["jobs"][GATES_ID].__setitem__("steps", [s for s in d["jobs"][GATES_ID]["steps"]
                                                          if s.get("name") not in PR_CODE_STEPS]),
       "G18 ci.yml check-gates: no PR_CODE_STEPS step found")

# r550 M1: the reviewer's shapes, each inserted as a step `early` above the claim-drift gate (unclassified),
# and the same shapes inside a classified PRE_BOUNDARY step (the content rule).
def early(step):
    return lambda d: d["jobs"][GATES_ID]["steps"].insert(
        d["jobs"][GATES_ID]["steps"].index(step_named(d, GATES_ID, "claim-drift gate")), dict(step, name="early"))


for mid, shape in (("M343", {"run": "cargo -q build --locked"}), ("M344", {"run": "cargo --locked build"}),
                   ("M345", {"uses": "actions-rs/cargo@" + "0" * 40, "with": {"command": "build"}}),
                   ("M346", {"run": "CARGO=cargo; $CARGO build"}), ("M347", {"run": "ci/test-auth-negative.sh"})):
    mutate(f"{mid} an unclassified build step above the boundary: {shape}", CI, early(shape), f"{G18} 'early': unclassified")
CD = "claim-drift gate"
for mid, run, why in (("M348", "cargo -q build --locked && scripts/claim-drift-gate.sh", "runs cargo above"),
                      ("M349", "ci/test-auth-negative.sh", "names ['ci/test-auth-negative.sh']"),
                      ("M350", "${CARGO:-cargo} build; scripts/claim-drift-gate.sh", "runs cargo above"),
                      ("M353", "cargo fmt --all --check && scripts/claim-drift-gate.sh", "runs cargo above"),
                      ("M354", "cargo fmt --all --check\nscripts/claim-drift-gate.sh\n", "runs cargo above")):
    mutate(f"{mid} a PRE_BOUNDARY step that builds: {run!r}", CI, gate_step_edit(CD, "run", run), f"{G18} {CD!r}: {why}")
# #164 r550 follow-up: a build tool called by path or through a variable in a PRE_BOUNDARY step, and a
# `uses:` on a step that keeps a PRE_BOUNDARY name.
for n, run in enumerate(("~/.cargo/bin/cargo build --locked", "$HOME/.cargo/bin/cargo build", "\"$HOME/.cargo/bin/cargo\" build",
                         "${CARGO_HOME}/bin/cargo build", "./cargo build", "~/.cargo/bin/cargo-clippy", "/usr/bin/make -C crates",
                         "make", "rustc build.rs", "~/.cargo/bin/rustc -vV", "$RUSTC -vV", "${MAKE:-make} all",
                         "x=1; /home/runner/.cargo/bin/cargo build", "true && ~/.cargo/bin/cargo build",
                         "scripts/claim-drift-gate.sh\n~/.cargo/bin/cargo build")):
    mutate(f"M{355 + n} a PRE_BOUNDARY step runs a build tool by path or variable: {run!r}", CI,
           gate_step_edit(CD, "run", run), f"{G18} {CD!r}: runs cargo above the boundary: {run.splitlines()[-1]!r}")


def uses_on(label, use):
    def edit(d):
        st = next(s for s in d["jobs"][GATES_ID]["steps"] if str(s.get("name") or s.get("uses")) == label)
        st["name"], st["uses"] = label, use
    return edit


for n, (label, use) in enumerate(((CD, "actions-rs/cargo@" + "0" * 40),
                                  ("toolchain", "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0"),
                                  ("cargo cache", "Swatinem/rust-cache@" + "1" * 40),
                                  ("cargo cache", "actions/checkout@11d5960a326750d5838078e36cf38b85af677262"),
                                  ("actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "actions/checkout@" + "2" * 40))):
    mutate(f"M{370 + n} a `uses:` on the PRE_BOUNDARY step {label!r}: {use}", CI, uses_on(label, use),
           f"{G18} {label!r}: uses {use!r} above the boundary")
mutate("M375 a PRE_BOUNDARY step runs cargo.exe (main's CARGO_WORD read it; keep it read)", CI,
       gate_step_edit(CD, "run", "cargo.exe build"), f"{G18} {CD!r}: runs cargo above the boundary: 'cargo.exe build'")
# Look-alikes BUILD_TOOL must not read as a build tool.
for text in ("ls ~/.cargo/bin", "du -sh \"$CARGO_HOME\"", "cmake --version", "scripts/make-x.sh", "echo makefile",
             "cat .cargo/config.toml", "rm -rf target/old-cargo", "x=$CARGO_TARGET_DIR", "echo remake"):
    if BUILD_TOOL.search(text):
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: BUILD_TOOL reads the look-alike {text!r} as a build tool")
print("RUNS-ON-SPLIT ok:   BUILD_TOOL leaves the look-alikes alone")
mutate("M351 the LOC gate directly below the first PR-code step (off-by-one)", CI,
       move_step("LOC gate", "cargo fmt"), f"{G18} 'LOC gate': a gate below")
mutate("M352 cargo fmt back above the boundary (aliasable, r550 I1)", CI,
       move_step("cargo fmt", "vendored-skills gate"), f"{G18} 'LOC gate': a gate below 'cargo fmt'")

mutate("M291 a strategy that is not a mapping (named, no traceback)", TUI,
       lambda d: d["jobs"]["tui-matrix"].__setitem__("strategy", "${{ fromJSON(vars.S) }}"), "is not a mapping")

# #164 c3.2 (RUN_DATA): an entry that is also guarded is refused (RUN_DATA answers first, so the
# overlap would hide that the file is guarded).
RUN_DATA["ci/rust-toolchain.version"] = "re-added for M376"
try:
    got = check(copy.deepcopy(docs))
finally:
    RUN_DATA.pop("ci/rust-toolchain.version", None)
if any("ci/rust-toolchain.version is in RUN_DATA but also in GUARDED_FILES" in l for l in got):
    print("RUNS-ON-SPLIT ok:   M376 a guarded file listed in RUN_DATA rejected")
else:
    fails += 1
    print("RUNS-ON-SPLIT FAIL: M376 a guarded file listed in RUN_DATA was not rejected")

# #164 (G16 RUN_PINS): every workflow other than ci.yml, and every composite action, is pinned whole.
def run_pin_row(name, edit, expect, pins=None, actions=None):
    """edit(d) changes a deep copy of every workflow; expect is a substring of a G16 line, or None
    when no G16 line may appear. pins replaces RUN_PINS, actions composite_actions(), for the row."""
    global fails, RUN_PINS, composite_actions
    saved = (RUN_PINS, composite_actions)
    if pins is not None:
        RUN_PINS = pins
    if actions is not None:
        composite_actions = lambda: actions  # noqa: E731
    try:
        d = copy.deepcopy(docs)
        edit(d)
        got = [l for l in check(d) if l.startswith("G16")]
    finally:
        RUN_PINS, composite_actions = saved
    ok = (not got) if expect is None else any(expect in l for l in got)
    if ok:
        print(f"RUNS-ON-SPLIT ok:   {name} {'accepted' if expect is None else 'rejected'}")
    else:
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: {name} was {'rejected' if expect is None else 'not rejected'} "
              f"(wanted {expect!r}): {got}")


def bench_step(d, name):
    return next(s for s in d[BENCH]["jobs"]["bench"]["steps"] if s.get("name") == name)


def set_bench(name, key, value):
    return lambda d: bench_step(d, name).__setitem__(key, value)


def repinned(edit, base=None):
    """RUN_PINS (or base) re-pinned to whatever edit leaves in the workflows (a reviewer's re-pin). Only
    workflow pins are recomputed or dropped: the pin of a composite action stays."""
    d = copy.deepcopy(docs)
    edit(d)
    pins = {p: pin for p, pin in (RUN_PINS if base is None else base).items() if os.path.dirname(p) != WF_DIR}
    pins.update((path, pin_entry(path, doc)) for path, doc in d.items() if path != CI)
    return pins


BT, PROV, IGD = "bench tests", "provision runner", "install gate dependencies"
CHANGED = f"G16 {BENCH} job bench step"
LISTED = f"G16 {BENCH} job bench: step list changed"
# M292-M304 used to test the INDIRECTION word list (dropped): the same shapes are now rejected by the pin.
for iname, itext in (("M292 cd", "cd ci && bash helper"), ("M293 python3 -m", "python3 -m ci.gate_helper"),
                     ("M294 find -exec", "find ci -name 'x*' -exec bash {} \\;"), ("M295 base64", "echo Y2k= | base64 -d | bash"),
                     ("M296 make", "make -C ci gate"), ("M297 xargs", "ls | xargs -n1 bash"),
                     ("M298 eval", "eval \"$X\""), ("M299 source", "source ci/lib"), ("M300 a dot command", ". ci/lib"),
                     ("M301 $( )", "bash \"$(echo ci/x)\""), ("M302 a backtick", "bash `echo ci/x`"),
                     ("M303 bash -c", "bash -c 'true'"), ("M304 a heredoc", "bash <<EOF")):
    run_pin_row(f"{iname} in bench.yml's pinned bench tests run:", set_bench(BT, "run", itext + "\n"),
                f"{CHANGED} {BT!r}: step changed")
run_pin_row("M377 one byte of a pinned bench.yml run: edited", lambda d: bench_step(d, PROV).__setitem__(
    "run", bench_step(d, PROV)["run"] + "true\n"), f"{CHANGED} {PROV!r}: step changed")
run_pin_row("M378 a run: step added to bench.yml", lambda d: d[BENCH]["jobs"]["bench"]["steps"].append(
    {"name": "extra", "run": "true\n"}), f"{LISTED} (new ['extra']")
EDIT = set_bench(BT, "run", "python3 -I -m pytest bench -q\n")
run_pin_row("M379 the same edit re-pinned in RUN_PINS", EDIT, None, pins=repinned(EDIT))
run_pin_row("M380 a trailing space on a line of a pinned run:", lambda d: bench_step(d, IGD).__setitem__(
    "run", bench_step(d, IGD)["run"].replace("\n", " \n", 1)), f"{CHANGED} {IGD!r}: step changed")
run_pin_row("M381 a tab in place of a space in a pinned run:", lambda d: bench_step(d, PROV).__setitem__(
    "run", bench_step(d, PROV)["run"].replace(" ", "\t", 1)), f"{CHANGED} {PROV!r}: step changed")
run_pin_row("M382 `|` read as `|-` (the final newline dropped)", lambda d: bench_step(d, IGD).__setitem__(
    "run", bench_step(d, IGD)["run"].rstrip("\n")), f"{CHANGED} {IGD!r}: step changed")
mutate_load("M383 bench.yml with CRLF line endings (refused at load, never reaches the pin)",
            open(BENCH).read().replace("\n", "\r\n"), "split lines differently")
# A CR reaches a value only through a YAML escape ("\r" in a double-quoted scalar): the loader passes it.
CR_RUN = strict_load('run: "true\\r\\necho x\\n"\n')["run"]
CR_EDIT = set_bench(PROV, "run", CR_RUN)
run_pin_row("M384 a CR from a YAML \\r escape in a run:, even re-pinned", CR_EDIT,
            f"{CHANGED} {PROV!r}: holds the invisible character U+000D", pins=repinned(CR_EDIT))
RLO_EDIT = set_bench(PROV, "run", "echo safe \u202e;hs.live\n")
run_pin_row("M385 a U+202E bidi override in a run:, even re-pinned", RLO_EDIT,
            f"{CHANGED} {PROV!r}: holds the invisible character U+202E", pins=repinned(RLO_EDIT))
NEW_WF = ".github/workflows/new.yml"
ADD_WF = lambda d: d.__setitem__(NEW_WF, {"name": "new", "on": {"push": None}, "jobs": {  # noqa: E731
    "j": {"runs-on": "ubuntu-24.04", "steps": [{"name": "s", "run": "true\n"}]}}})
run_pin_row("M386 a new workflow file with a run:", ADD_WF, f"G16 {NEW_WF}: a workflow with no RUN_PINS entry")
run_pin_row("M387 the new workflow file once pinned", ADD_WF, None, pins=repinned(ADD_WF))
run_pin_row("M388 a new workflow file with only uses: steps", lambda d: d.__setitem__(NEW_WF, {
    "name": "new", "on": {"push": None}, "jobs": {"j": {"runs-on": "ubuntu-24.04", "steps": [
        {"uses": "actions/checkout@11d5960a326750d5838078e36cf38b85af677262"}]}}}),
    f"G16 {NEW_WF}: a workflow with no RUN_PINS entry")
run_pin_row("M389 a pinned run: step removed (decided: fails until re-pinned)", lambda d: d[BENCH]["jobs"]["bench"]["steps"].remove(
    bench_step(d, "install gate dependencies")), f"{LISTED} (new [], missing ['install gate dependencies']")
REMOVE = lambda d: d[BENCH]["jobs"]["bench"]["steps"].remove(bench_step(d, "install gate dependencies"))  # noqa: E731
run_pin_row("M389b the removal re-pinned", REMOVE, None, pins=repinned(REMOVE))


def swap_bench(d):
    steps = d[BENCH]["jobs"]["bench"]["steps"]
    a, b = steps.index(bench_step(d, PROV)), steps.index(bench_step(d, BT))
    steps[a], steps[b] = steps[b], steps[a]


run_pin_row("M390 two pinned run: steps reordered", swap_bench, f"{LISTED} (new [], missing [], or reordered)")
run_pin_row("M391 a pinned run: step renamed", set_bench(BT, "name", "bench tests 2"), f"{LISTED} (new ['bench tests 2']")
run_pin_row("M392 a pinned job removed (stale pin)", lambda d: d[REL]["jobs"].pop("attest"),
            f"G16 RUN_PINS entry {REL}/attest matches no job (stale pin)")
run_pin_row("M393 a pinned workflow file removed (stale pin)", lambda d: d.pop(".github/workflows/portability.yml"),
            "G16 RUN_PINS entry .github/workflows/portability.yml matches no workflow (stale pin)")
run_pin_row("M394 BASH_ENV in a pinned step's env (the text unchanged)", set_bench(PROV, "env", {"BASH_ENV": "ci/x.sh"}),
            f"{CHANGED} {PROV!r}: step changed")
run_pin_row("M395 a pinned step's shell changed (the text unchanged)", set_bench(PROV, "shell", "python {0}"),
            f"{CHANGED} {PROV!r}: step changed")
run_pin_row("M396 a pinned step's working-directory set (the text unchanged)", set_bench(PROV, "working-directory", "ci"),
            f"{CHANGED} {PROV!r}: step changed")
run_pin_row("M397 BASH_ENV in the workflow env", lambda d: d[BENCH]["env"].__setitem__("BASH_ENV", "ci/x.sh"),
            f"G16 {BENCH}: a top-level key changed")
run_pin_row("M398 a job defaults.run.shell", lambda d: d[BENCH]["jobs"]["bench"].__setitem__(
    "defaults", {"run": {"shell": "python {0}"}}), f"G16 {BENCH} job bench: a job key other than steps changed")
run_pin_row("M399 a job container", lambda d: d[TUI]["jobs"]["tui-matrix"].__setitem__("container", "evil:latest"),
            f"G16 {TUI} job tui-matrix: a job key other than steps changed")
run_pin_row("M400 a new job with a run: in a pinned workflow", lambda d: d[BENCH]["jobs"].__setitem__(
    "bench2", {"runs-on": "ubuntu-24.04", "steps": [{"name": "s", "run": "true\n"}]}),
    f"G16 {BENCH} job bench2: a job with no RUN_PINS entry")
ACTION = ".github/actions/x/action.yml"
run_pin_row("M401 a composite action with a run: and no pin", lambda d: None,
            f"G16 {ACTION}: a workflow with no RUN_PINS entry",
            actions={ACTION: {"runs": {"using": "composite", "steps": [{"name": "s", "run": "true\n", "shell": "bash"}]}}})
run_pin_row("M402 a run: that is not a string", set_bench(PROV, "run", ["true"]), f"{CHANGED} {PROV!r}: run: is not a string")
run_pin_row("M403 a U+202E bidi override in a ci.yml run:", lambda d: d[CI]["jobs"][GATES_ID]["steps"].append(
    {"name": "extra", "run": "echo \u202e\n"}), "G16 .github/workflows/ci.yml job check-gates step 'extra': holds the invisible character U+202E")


def presentation_only():
    """bench.yml with one block scalar rewritten as the equivalent JSON string: same value, other bytes."""
    text = open(BENCH).read()
    root = yaml.compose(text)
    jobs = next(v for k, v in root.value if k.value == "jobs")
    bench = next(v for k, v in jobs.value if k.value == "bench")
    steps = next(v for k, v in bench.value if k.value == "steps")
    for step in steps.value:
        pairs = {k.value: v for k, v in step.value}
        if getattr(pairs.get("name"), "value", None) == PROV:
            node = pairs["run"]
            return text[:node.start_mark.index] + json.dumps(node.value) + "\n" + text[node.end_mark.index:]
    raise AssertionError("no provision runner step")


PRES = strict_load(presentation_only())
if PRES != docs[BENCH]:
    fails += 1
    print("RUNS-ON-SPLIT FAIL: M404 the presentation-only rewrite changed the parsed value (the row is wrong)")
else:
    run_pin_row("M404 a YAML presentation change with the same value (no normalisation needed)",
                lambda d: d.__setitem__(BENCH, copy.deepcopy(PRES)), None)
guard_text = open(GUARD_SCRIPT).read()
if "ci/test-runs-on-split.sh" in GUARDED and "CI_PREFIX='.github/workflows/'" in guard_text \
        and re.search(r"^GUARDED_BASENAMES=\(.*\baction\.yml action\.yaml\)$", guard_text, re.M):
    print("RUNS-ON-SPLIT ok:   M405 RUN_PINS (this file), every workflow and every action file are guarded by ci-change")
else:
    fails += 1
    print("RUNS-ON-SPLIT FAIL: M405 RUN_PINS, the workflows or the action files are not guarded by ci-change")


# M406 no panic: run_pin_problems on deep, short and random UTF-8 input, on a 256 KiB-stack thread.
def no_panic_inputs():
    import random
    rng = random.Random(164)
    deep = "x"
    for _ in range(10000):
        deep = {"k": deep}
    deep_list = []
    for _ in range(10000):
        deep_list = [deep_list]
    texts = ["", "a", "\n", "\x00", "\ud7ff", "\U0010ffff"]
    for _ in range(200):
        texts.append("".join(chr(rng.choice([rng.randrange(0x20, 0x7f), rng.randrange(0x80, 0xd800),
                                             rng.randrange(0xe000, 0x110000), rng.randrange(0, 0x20)]))
                             for _ in range(rng.randrange(0, 40))))
    yield {BENCH: {"jobs": {"bench": {"env": deep, "steps": [{"name": "s", "run": "x", "env": deep_list}]}}}}
    yield {BENCH: {"env": deep_list, "jobs": {}}}
    yield {BENCH: None}
    yield {BENCH: {"jobs": {"bench": None, "b": {"steps": None}, "c": {"steps": [None, 1, "x", {"run": None}]}}}}
    for t in texts:
        yield {BENCH: {"jobs": {"bench": {"steps": [{"name": t, "run": t}, {"run": t, "env": {t: t}}]}}}, t: {"jobs": {t: {}}}}


def no_panic():
    import threading
    out = []

    def body():
        try:
            for scope in no_panic_inputs():
                if not isinstance(run_pin_problems(scope, RUN_PINS), list):
                    out.append("not a list")
        except BaseException as err:  # noqa: BLE001 — the point of the row
            out.append(f"{type(err).__name__}: {err}"[:200])
    old = threading.stack_size(256 * 1024)
    try:
        t = threading.Thread(target=body)
        t.start()
        t.join()
    finally:
        threading.stack_size(old)
    return out


panics = no_panic()
if panics:
    fails += 1
    print(f"RUNS-ON-SPLIT FAIL: M406 run_pin_problems raised on deep/short/random input: {panics[0]}")
else:
    print("RUNS-ON-SPLIT ok:   M406 run_pin_problems returns findings, never raises, on deep/short/random UTF-8 input (256 KiB stack)")

# #622 round 1: reject rows for shapes the head already refused with no row of their own.
run_pin_row("M407 workflow-level defaults changed", lambda d: d[BENCH].__setitem__(
    "defaults", {"run": {"working-directory": "ci"}}), f"G16 {BENCH}: a top-level key changed")
run_pin_row("M408 a job-level env changed", lambda d: d[BENCH]["jobs"]["bench"].__setitem__(
    "env", {"BASH_ENV": "ci/x.sh"}), f"G16 {BENCH} job bench: a job key other than steps changed")
run_pin_row("M409 a step with an empty run: added", lambda d: d[BENCH]["jobs"]["bench"]["steps"].append(
    {"name": "extra", "run": ""}), f"{LISTED} (new ['extra']")
run_pin_row("M410 a step that is not a mapping", lambda d: d[BENCH]["jobs"]["bench"]["steps"].append("true"),
            f"G16 {BENCH} job bench: a step is not a mapping")


# #622 round 1: composite actions read from real files by the real composite_actions(). Each file is
# pinned to what a lenient reader (yaml.safe_load) makes of it, so only the loader can refuse it.
def action_file_row(name, raw, refused=None, finding=None, link=False):
    """refused: a named exit 2 whose text holds it. finding: a check() line holding it. Neither: accepted.
    link: the action file is a symlink to a file with the text raw."""
    global fails, TRACKED, RUN_PINS
    import contextlib, io, tempfile
    saved, said, code, got = (TRACKED, RUN_PINS), io.StringIO(), None, []
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "action.yml")
        with open(path + ".target" if link else path, "wb") as handle:
            handle.write(raw)
        if link:
            os.symlink("action.yml.target", path)
        TRACKED = saved[0] | {path}
        RUN_PINS = {**saved[1], path: pin_entry(path, yaml.safe_load(raw.replace(b"\r\n", b"\n")))}
        try:
            with contextlib.redirect_stdout(said):
                got = check(copy.deepcopy(docs))
        except SystemExit as err:
            code = err.code
        finally:
            TRACKED, RUN_PINS = saved
    out = said.getvalue()
    if refused is not None:
        ok = code == 2 and f"{path}: not loadable" in out and refused in out
    elif finding is not None:
        ok = code is None and any(path in l and finding in l for l in got)
    else:
        ok = code is None and not got
    if ok:
        print(f"RUNS-ON-SPLIT ok:   {name} {'accepted' if refused is None and finding is None else 'rejected'}")
    else:
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: {name}: wanted refused={refused!r} finding={finding!r}, "
              f"got exit {code}, said {out.strip()!r}, findings {got}")


ACTION_OK = (b"name: x\nruns:\n  using: composite\n  steps:\n    - name: s\n      shell: bash\n      run: |\n        true\n")
action_file_row("M411 a composite action file with a duplicate run: key",
                ACTION_OK.replace(b"      run: |\n", b"      run: echo hidden\n      run: |\n"), refused="duplicate mapping key 'run'")
action_file_row("M412 a composite action file with raw CR line endings", ACTION_OK.replace(b"\n", b"\r\n"),
                refused="split lines differently")
action_file_row("M413 a composite action file with a scalar YAML 1.1 and 1.2 read differently",
                ACTION_OK.replace(b"      shell: bash\n", b"      shell: bash\n      continue-on-error: off\n"),
                refused="YAML 1.1 and 1.2 read 'off' differently")
action_file_row("M414 a well-formed pinned composite action file", ACTION_OK)
action_file_row("M415 G17 still reads a composite action file (unisolated python)",
                ACTION_OK.replace(b"        true\n", b"        python3 -c 'x'\n"), finding="python not isolated")

# #164: the whole job, the top-level keys, the uses: steps and the whole action are pinned.
def bench_job(key, value):
    return lambda d: d[BENCH]["jobs"]["bench"].__setitem__(key, value)


def bench_uses(d):
    return next(s for s in d[BENCH]["jobs"]["bench"]["steps"] if "uses" in s)


JOB_KEY, TOP_KEY = f"G16 {BENCH} job bench: a job key other than steps changed", f"G16 {BENCH}: a top-level key changed"
for mname, key, value in (("M416", "if", "always()"), ("M417", "continue-on-error", True), ("M418", "needs", []),
                          ("M419", "strategy", {"fail-fast": False}), ("M420", "permissions", {"contents": "write"}),
                          ("M421", "services", {"db": {"image": "x"}}), ("M422", "runs-on", "ubuntu-22.04"),
                          ("M423", "outputs", {"o": "x"}), ("M424", "timeout-minutes", 359),
                          ("M425", "concurrency", "x"), ("M426", "environment", "prod"),
                          ("M427", "a-key-github-adds-later", "x")):
    run_pin_row(f"{mname} bench.yml's job key {key} changed", bench_job(key, value), JOB_KEY)
for mname, key, value in (("M428", "on", {"workflow_dispatch": None}), ("M429", "permissions", {"contents": "write"}),
                          ("M430", "concurrency", "x"), ("M431", "name", "other")):
    run_pin_row(f"{mname} bench.yml's top-level key {key} changed", lambda d: d[BENCH].__setitem__(key, value), TOP_KEY)
USES = bench_uses(docs)
USES_LABEL = USES.get("name") or USES["uses"]
run_pin_row("M432 a uses: step's with: changed", lambda d: bench_uses(d).__setitem__("with", {"ref": "x"}),
            f"{CHANGED} {USES_LABEL!r}: step changed")
run_pin_row("M433 a uses: step at another ref", lambda d: bench_uses(d).__setitem__("uses", "actions/checkout@" + "0" * 40),
            f"G16 {BENCH} job bench")
run_pin_row("M434 a uses: step added", lambda d: d[BENCH]["jobs"]["bench"]["steps"].append(
    {"uses": "x/y@" + "0" * 40}), f"{LISTED} (new ['x/y@{'0' * 40}']")
run_pin_row("M435 a uses: step moved below the run: steps", lambda d: d[BENCH]["jobs"]["bench"]["steps"].append(
    d[BENCH]["jobs"]["bench"]["steps"].pop(d[BENCH]["jobs"]["bench"]["steps"].index(bench_uses(d)))),
    f"{LISTED} (new [], missing [], or reordered)")
JOB_EDIT = bench_job("timeout-minutes", 359)
run_pin_row("M436 a changed job key once re-pinned", JOB_EDIT, None, pins=repinned(JOB_EDIT))

# M437: --print-pins (render_pins) gives the table of this file, byte for byte, and an action is in it.
self_text = open("ci/test-runs-on-split.sh", encoding="utf-8").read()
table_text = re.search(r"^RUN_PINS = \{\n.*?^\}\n", self_text, re.S | re.M).group(0)
if render_pins({path: pin_entry(path, doc) for path, doc in pin_scopes(docs).items()}) == table_text:
    print("RUNS-ON-SPLIT ok:   M437 --print-pins reproduces the RUN_PINS table exactly")
else:
    fails += 1
    print("RUNS-ON-SPLIT FAIL: M437 --print-pins does not reproduce the RUN_PINS table (order, format or a value)")

# M438-M441: a composite action, pinned whole; a workflow re-pin leaves its pin alone (M379, M387 and
# M389b stay green once the repository has one).
ACTION_DOC = {"name": "x", "inputs": {"i": {"default": "1"}}, "runs": {"using": "composite", "steps": [
    {"name": "s", "run": "true\n", "shell": "bash"}, {"uses": "x/y@" + "0" * 40}]}}
WITH_ACTION = {**RUN_PINS, ACTION: pin_entry(ACTION, ACTION_DOC)}


def action_row(name, edit_action, expect, edit=lambda d: None):
    doc = copy.deepcopy(ACTION_DOC)
    edit_action(doc)
    run_pin_row(name, edit, expect, pins=repinned(edit, WITH_ACTION), actions={**composite_actions(), ACTION: doc})


for mname, edit in (("M379", EDIT), ("M387", ADD_WF), ("M389b", REMOVE)):
    action_row(f"M438 {mname}'s re-pin with a pinned composite action in the tree", lambda a: None, None, edit)
action_row("M439 a composite action's inputs changed", lambda a: a["inputs"]["i"].__setitem__("default", "2"),
           f"G16 {ACTION}: a top-level key changed")
action_row("M440 a composite action's runs.using changed", lambda a: a["runs"].__setitem__("using", "node20"),
           f"G16 {ACTION} job runs: a job key other than steps changed")
action_row("M441 a uses: step of a composite action changed", lambda a: a["runs"]["steps"][1].__setitem__("with", {"k": "v"}),
           f"G16 {ACTION} job runs step 'x/y@{'0' * 40}': step changed")

# M442, M443: an unread entry of the workflow directory, a subdirectory included (TRACKED holds the
# directory itself; the file in it is not named a second time); a loaded file and other places are fine.
G19_BAD = [".github/workflows/.new.yml", ".github/workflows/.new.yaml", ".github/workflows/New.YML",
           ".GitHub/Workflows/new.yml", ".github/workflows/sub"]
got = unloaded_workflows(set(docs) | set(G19_BAD) | {".github/workflows", ".github/workflows/sub/n.yml", "docs/.a.yml"}, docs)
if [l.split(":")[0] for l in got] == [f"G19 {p}" for p in sorted(G19_BAD)]:
    print("RUNS-ON-SPLIT ok:   M442 a dot-named or oddly cased workflow file and a subdirectory are refused, no other file is")
else:
    fails += 1
    print(f"RUNS-ON-SPLIT FAIL: M442 the unread workflow files are not exactly the ones refused: {got}")
saved_tracked = TRACKED
TRACKED = TRACKED | {G19_BAD[0]}
try:
    got = check(copy.deepcopy(docs))
finally:
    TRACKED = saved_tracked
if any(l.startswith(f"G19 {G19_BAD[0]}") for l in got):
    print("RUNS-ON-SPLIT ok:   M443 check() refuses a tracked dot-named workflow file")
else:
    fails += 1
    print("RUNS-ON-SPLIT FAIL: M443 check() did not refuse a tracked dot-named workflow file")

# M444-M446: characters a reviewer cannot tell from a space or from nothing, refused even when re-pinned.
for code in (0x00A0, 0x2028, 0x2029, 0x2003, 0x3000, 0x2800, 0x3164, 0xFE0F, 0xE000):
    BLANK_EDIT = set_bench(PROV, "run", f"echo a{chr(code)}b\n")
    run_pin_row(f"M444 U+{code:04X} in a run:, even re-pinned", BLANK_EDIT,
                f"{CHANGED} {PROV!r}: holds the invisible character U+{code:04X}", pins=repinned(BLANK_EDIT))
IF_EDIT, TOP_EDIT = bench_job("if", "a\u00a0b"), lambda d: d[BENCH].__setitem__("run-name", "a\u2028b")
run_pin_row("M445 U+00A0 in a job key, even re-pinned", IF_EDIT,
            f"G16 {BENCH} job 'bench': a job key holds the invisible character U+00A0", pins=repinned(IF_EDIT))
run_pin_row("M446 U+2028 in a top-level key, even re-pinned", TOP_EDIT,
            f"G16 {BENCH}: a top-level key holds the invisible character U+2028", pins=repinned(TOP_EDIT))
STEPS_EDIT = bench_job("steps", {"a": 1})
run_pin_row("M447 a steps: that is not a list", STEPS_EDIT, JOB_KEY)
run_pin_row("M448 a steps: that is not a list, even re-pinned", STEPS_EDIT, f"G16 {BENCH} job bench: steps is not a list",
            pins=repinned(STEPS_EDIT))

# M453, M454: a symlink with unchanged text behind it is refused: an action file (a real link), then a
# workflow, ci.yml and the directories above them (islink() answers for one path at a time).
action_file_row("M453 a pinned composite action file that is a symlink", ACTION_OK, finding="is a symlink", link=True)
real_islink = os.path.islink
for lpath in (BENCH, CI, WF_DIR, ".github"):
    os.path.islink = lambda p: p == lpath
    try:
        got = [l for l in check(copy.deepcopy(docs)) if l.startswith("G20")]
    finally:
        os.path.islink = real_islink
    if [l.split(":")[0] for l in got] == [f"G20 {lpath}"]:
        print(f"RUNS-ON-SPLIT ok:   M454 {lpath} as a symlink rejected")
    else:
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: M454 {lpath} as a symlink was not the one finding: {got}")

# M450, M451: every alias is refused while parsing, so nested ones never reach a walk that expands them.
mutate_load("M450 an alias that is not recursive", open(CI).read() + "x-a: &a [k]\nx-b: *a\n", "an alias (*a) is refused")
mutate_load("M451 sixteen levels of nested aliases", open(CI).read() + "x-0: &a0 [k, k]\n"
            + "".join(f"x-{i}: &a{i} [*a{i - 1}, *a{i - 1}]\n" for i in range(1, 17)), "an alias (*a0) is refused")

if fails:
    print(f"RUNS-ON-SPLIT FAILED: {fails} problem(s)")
    sys.exit(1)
print("RUNS-ON-SPLIT ok: Invariant holds and every mutation is rejected")
PY
