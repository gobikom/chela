#!/usr/bin/env bash
# Self-test for scripts/ci-selftest-scope.sh (batch BCI): which gate self-tests a pull_request
# runs, proven three ways.
#
#   T1  decision table: for a list of changed paths, the EXACT set of self-tests that run.
#       Product-only and docs-only changes run none; a gate script runs the self-tests that
#       exercise it; a workflow, the filter itself or anything in the ALWAYS set runs all.
#   T2  end to end, in scratch git repos (never the tree): the wrapper's own merge-diff
#       scoping, every fail-safe branch (push, workflow_dispatch, not in Actions, unreachable
#       parents, single parent, empty merge), exit-code pass-through and its refusals.
#   T1b coverage: every tracked scripts/ ci/ tools/ vendor/ crates/ docs/ file that a
#       self-test names is inside that self-test's trigger set, so a newly read file cannot
#       be forgotten. (Files only a gate script names are not scanned: gate scripts name many
#       files in comments they never read; those a self-test depends on are listed by hand.)
#   T3  wiring over the real .github/workflows/ci.yml: every mapped self-test is wrapped
#       exactly once and nothing else is behind the wrapper (no scripts/ gate, no cargo step,
#       not the LOC gate, no --decide/--keys); a wrapped step is one plain run: line with no
#       if:, continue-on-error, shell, working-directory or env other than
#       EXPECTED_BLOBS_SHA256; ci.yml sets no GITHUB_*/GIT_*/LC_ALL env and no defaults:;
#       workflow_dispatch is a trigger; the gate-dependency trigger set is byte-identical to
#       the harness's GATE_PATH_RE.
#
# bash + git + coreutils/awk; no python, no jq/yq, no network.
# Exit codes: 0 = clean, 1 = a case failed, 2 = this test could not run.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=$(pwd)
# Fixture repos must never resolve to the tree (a hook or local-gates may export these).
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY
TOOL="$REPO/scripts/ci-selftest-scope.sh"
WORKFLOW="$REPO/.github/workflows/ci.yml"
SCRATCH=$(mktemp -d)
trap 'rm -rf -- "${SCRATCH:?}"' EXIT
FAILS=0
CASES=0
fail() { echo "SELFTEST-SCOPE-TEST FAIL: $*"; FAILS=$((FAILS + 1)); }
pass() { echo "SELFTEST-SCOPE-TEST ok:   $*"; }
cant_run() { echo "SELFTEST-SCOPE-TEST FAILED: $*"; exit 2; }

[ -x "$TOOL" ] || cant_run "$TOOL is missing or not executable"
ALL=$("$TOOL" --keys) || cant_run "--keys failed"
[ "$(printf '%s\n' "$ALL" | grep -c .)" -ge 10 ] || cant_run "--keys listed fewer than 10 self-tests: $ALL"

# ── T1: decision table ──────────────────────────────────────────────────────────────────────
# runs_for <paths...> — the sorted keys that would run for exactly these changed paths.
runs_for() {
  local list="$SCRATCH/paths" key verdict out=""
  : >"$list"
  [ $# -eq 0 ] || printf '%s\n' "$@" >"$list"
  while IFS= read -r key; do
    verdict=$("$TOOL" --decide "$key" "$list") || { echo "ERROR"; return; }
    case "$verdict" in
      RUN*) out="$out$key"$'\n' ;;
      SKIP) ;;
      *) echo "ERROR"; return ;;
    esac
  done <<<"$ALL"
  printf '%s' "$out" | sort
}
# expect <case> <expected: ALL | NONE | space-separated keys> <paths...>
expect() {
  local name=$1 want=$2 got
  shift 2
  CASES=$((CASES + 1))
  case "$want" in
    ALL) want=$(printf '%s\n' "$ALL" | sort) ;;
    NONE) want="" ;;
    *) want=$(printf '%s\n' $want | sort) ;;
  esac
  got=$(runs_for "$@")
  if [ "$got" = "$want" ]; then
    pass "T1 $name"
  else
    fail "T1 $name: expected [$(echo $want)] got [$(echo $got)]"
  fi
}
GD=ci/test-gate-dependencies.sh
expect product-only NONE crates/chela/src/lib.rs crates/chela-kernel/src/turn.rs crates/chela/tests/x.rs
expect docs-only "ci/test-claim-drift.sh" docs/SELF-TEST.md docs/PAID-BUDGET.md
expect docs-and-product "ci/test-claim-drift.sh" docs/EVAL-STANDARDS.md crates/chela-tools/src/read.rs bench/run.py
expect lookalike-under-docs "ci/test-claim-drift.sh" docs/scripts/loc-gate.sh crates/a/ci/x.sh
expect claim-drift-docs-page "ci/test-claim-drift.sh" docs/sandbox.md
expect claim-drift-clippy-config "ci/test-claim-drift.sh ci/test-gate-dependencies.sh" clippy.toml
expect claim-drift-test-support "ci/test-claim-drift.sh" test-support/x.sh
expect gate-script-loc "$GD ci/test-loc-gate.sh ci/test-local-gates.sh ci/test-prepush-fast.sh" scripts/loc-gate.sh
expect gate-script-injection "$GD ci/test-workflow-injection.sh" scripts/workflow-injection-gate.sh
expect gate-script-vendor-audit "$GD ci/test-vendor-audit.sh ci/test-vendor-ordering-redproof.sh ci/test-prepush-fast.sh ci/test-claim-drift.sh" scripts/vendor-audit.sh
expect gate-script-ci-target-dir "$GD ci/test-ci-target-dir.sh ci/test-local-gates.sh" scripts/ci-target-dir.sh
expect gate-script-ci-test "$GD ci/test-local-gates.sh" scripts/ci-test.sh
expect cargo-config-refusal "$GD ci/test-prepush-fast.sh" ci/refuse-cargo-config.sh
expect tool-prepush "$GD ci/test-prepush-fast.sh" tools/prepush-fast.sh
expect tool-local-gates "$GD ci/test-local-gates.sh ci/test-claim-drift.sh" tools/local-gates.sh
expect unmapped-gate-script "$GD" scripts/bench-separation-gate.sh
expect workflow ALL .github/workflows/bench.yml
expect workflow-ci ALL .github/workflows/ci.yml crates/chela/src/lib.rs
expect github-other ALL .github/CODEOWNERS
expect filter-script ALL scripts/ci-selftest-scope.sh
expect filter-self-test ALL ci/test-ci-selftest-scope.sh
expect gate-requirements ALL ci/gate-requirements.txt
expect gitmodules ALL .gitmodules
expect gitattributes ALL .gitattributes
expect gitattributes-nested ALL crates/chela-policy/.gitattributes
expect loc-budget "$GD ci/test-loc-gate.sh ci/test-claim-drift.sh" loc-budget.toml
expect loc-budget-fragment "$GD ci/test-loc-gate.sh ci/test-claim-drift.sh" loc-budget.d/100-x.toml
expect patches-fragment "$GD ci/test-claim-drift.sh ci/test-vendor-audit.sh" patches.d/100-x.md
expect patches-log "$GD ci/test-claim-drift.sh ci/test-vendor-audit.sh" PATCHES.md
expect vendor-manifest "$GD ci/test-vendor-audit.sh ci/test-vendor-ordering-redproof.sh ci/test-claim-drift.sh" vendor/MANIFEST.md
expect claim-drift-data "ci/test-claim-drift.sh" README.md docs/DESIGN.md crates/chela-providers/src/oauth.rs
expect cargo-toml "ci/test-claim-drift.sh" Cargo.toml
expect vendor-audit-data "ci/test-vendor-audit.sh" crates/chela-transport/src/lib.rs crates/chela-providers/src/sse.rs
expect action-anywhere "ci/test-workflow-injection.sh ci/test-workflow-ref-write-gate.sh" crates/x/action.yaml
expect action-under-tools "$GD ci/test-workflow-injection.sh ci/test-workflow-ref-write-gate.sh" tools/x/action.yml
expect ref-write-fixture "$GD ci/test-workflow-ref-write-gate.sh" ci/fixtures/workflow-ref-write/x.yml
expect gate-path-cargo-lock "$GD" Cargo.lock
expect harness-gate-path-re "$GD ci/test-local-gates.sh ci/test-ci-selftest-scope.sh" ci/test-gate-dependencies.sh
expect gate-path-claude "$GD" .claude/skills/gate/SKILL.md
expect empty-diff ALL
expect control-char ALL "docs/a$(printf '\t')b.md"
expect non-ascii-byte ALL "docs/a$(printf '\377')b.md"
expect non-ascii-utf8 ALL "docs/$(printf '\303\251').md"
# Every mapped self-test runs when its own file changes.
while IFS= read -r key; do
  CASES=$((CASES + 1))
  printf '%s\n' "$key" >"$SCRATCH/self"
  case "$("$TOOL" --decide "$key" "$SCRATCH/self")" in
    RUN*) pass "T1 self-trigger $key" ;;
    *) fail "T1 self-trigger: $key does not run when $key itself changes" ;;
  esac
done <<<"$ALL"
# An unknown self-test is refused, never decided: exit 2 and the reason.
CASES=$((CASES + 1))
rc=0; out=$("$TOOL" --decide ci/test-not-mapped.sh "$SCRATCH/self" 2>&1) || rc=$?
if [ "$rc" = 2 ] && grep -qF "not a mapped self-test" <<<"$out"; then
  pass "T1 --decide refuses an unmapped self-test"
else
  fail "T1 --decide on an unmapped self-test: exit $rc, output: $out"
fi
# A last line without a newline is still a changed path.
CASES=$((CASES + 1))
printf 'scripts/loc-gate.sh' >"$SCRATCH/nonl"
case "$("$TOOL" --decide ci/test-loc-gate.sh "$SCRATCH/nonl")" in
  RUN*) pass "T1 --decide reads a last line without a newline" ;;
  *) fail "T1 --decide dropped a last line without a newline" ;;
esac

# ── T1b: every tree file a self-test names is in its trigger set ──────────────────────────
TRACKED=$(git -C "$REPO" ls-files -- scripts ci tools vendor crates docs) || cant_run "git ls-files failed"
[ -n "$TRACKED" ] || cant_run "git ls-files listed nothing under scripts/ ci/ tools/ vendor/ crates/ docs/"
names_in() {  # names_in <file>: tracked tree paths the file mentions
  grep -oE '(scripts|ci|tools|vendor|crates|docs)/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*' "$1" \
    | sed 's/[.]*$//' | sort -u | grep -xF -f <(printf '%s\n' "$TRACKED") || true
}
while IFS= read -r key; do
  [ -f "$REPO/$key" ] || { fail "T1b mapped self-test $key does not exist"; continue; }
  # This file names paths as decision-table DATA, not as files it reads; what it does read
  # (the wrapper, ci.yml, ci/test-gate-dependencies.sh) is asserted by the T1 rows above.
  [ "$key" = ci/test-ci-selftest-scope.sh ] && continue
  named=$(names_in "$REPO/$key")
  CASES=$((CASES + 1))
  if [ -z "$named" ]; then
    fail "T1b $key names no tracked file at all — the extraction is broken or the test moved"
    continue
  fi
  missing=""
  while IFS= read -r path; do
    printf '%s\n' "$path" >"$SCRATCH/named"
    case "$("$TOOL" --decide "$key" "$SCRATCH/named")" in
      RUN*) ;;
      *) missing="$missing $path" ;;
    esac
  done <<<"$named"
  if [ -z "$missing" ]; then
    pass "T1b $key: every tracked file it names triggers it ($(printf '%s\n' "$named" | grep -c .) named)"
  else
    fail "T1b $key: named tracked file(s) outside its trigger set:$missing"
  fi
done <<<"$ALL"

# ── T2: end to end in scratch repos ─────────────────────────────────────────────────────────
g() { local d=$1; shift; git -C "$d" -c user.name=t -c user.email=t@t -c commit.gpgsign=false "$@"; }
# fixture <dir> <path the PR branch touches | ""> — base commit carries an executable stub at
# ci/test-loc-gate.sh (so the stub itself is never in the diff); "" = single-parent history.
fixture() {
  local d=$1
  mkdir -p "$d/ci" "$d/scripts" || cant_run "fixture $d: mkdir"
  git -C "$d" init -q || cant_run "fixture $d: init"
  git -C "$d" symbolic-ref HEAD refs/heads/main || cant_run "fixture $d: symbolic-ref"
  printf '#!/bin/sh\necho "stub-ran LC_ALL=${LC_ALL-unset}" >"$MARK"\nexit "${STUB_RC:-0}"\n' >"$d/ci/test-loc-gate.sh" || cant_run "fixture $d: stub"
  chmod +x "$d/ci/test-loc-gate.sh" || cant_run "fixture $d: chmod"
  g "$d" add -A || cant_run "fixture $d: add"
  g "$d" commit -q -m base || cant_run "fixture $d: commit base"
  if [ -z "$2" ]; then
    echo y >"$d/other" || cant_run "fixture $d: write"
    g "$d" add other || cant_run "fixture $d: add other"
    g "$d" commit -q -m second || cant_run "fixture $d: commit second"
    return
  fi
  g "$d" checkout -q -b br || cant_run "fixture $d: branch"
  mkdir -p "$d/$(dirname "$2")" || cant_run "fixture $d: mkdir path"
  echo x >"$d/$2" || cant_run "fixture $d: write path"
  g "$d" add -- "$2" || cant_run "fixture $d: add path"
  g "$d" commit -q -m branch || cant_run "fixture $d: commit branch"
  g "$d" checkout -q main || cant_run "fixture $d: checkout main"
  echo y >"$d/other" || cant_run "fixture $d: write other"
  g "$d" add other || cant_run "fixture $d: add other"
  g "$d" commit -q -m main2 || cant_run "fixture $d: commit main2"
  g "$d" merge -q --no-ff -m merge br || cant_run "fixture $d: merge"
}
# e2e <case> <dir> <event|""> <actions|""> <want-exit> <want-mark: ran|none> <want-text|""> <cmd...>
e2e() {
  local name=$1 d=$2 ev=$3 act=$4 want_rc=$5 want_mark=$6 want_text=$7 rc=0 out mark
  shift 7
  CASES=$((CASES + 1))
  mark="$SCRATCH/mark-$CASES"
  rm -f "$mark"
  local sha=${E2E_SHA:-}
  [ -n "$sha" ] || sha=$(git -C "$d" rev-parse HEAD) || cant_run "rev-parse in $d"
  out=$(cd "$d" && env -u GITHUB_EVENT_NAME -u GITHUB_ACTIONS -u GITHUB_SHA -u LC_ALL GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
        GITHUB_SHA="$sha" ${SHIM_DIFF:+SHIM_DIFF=$SHIM_DIFF} ${E2E_LC:+LC_ALL=$E2E_LC} \
        MARK="$mark" ${ev:+GITHUB_EVENT_NAME=$ev} ${act:+GITHUB_ACTIONS=$act} ${STUB_RC:+STUB_RC=$STUB_RC} \
        ${E2E_PATH:+PATH=$E2E_PATH} \
        "$TOOL" "$@" 2>&1) || rc=$?
  local got_mark=none
  [ -f "$mark" ] && got_mark=ran
  if [ "$rc" != "$want_rc" ]; then
    fail "T2 $name: exit $rc, expected $want_rc; output: $out"
  elif [ "$got_mark" != "$want_mark" ]; then
    fail "T2 $name: self-test $got_mark, expected $want_mark; output: $out"
  elif [ -n "$want_text" ] && ! grep -qF -- "$want_text" <<<"$out"; then
    fail "T2 $name: output lacks '$want_text'; output: $out"
  elif [ -n "${WANT_MARK:-}" ] && ! grep -qxF -- "$WANT_MARK" "$mark"; then
    fail "T2 $name: the self-test saw '$(cat "$mark")', expected '$WANT_MARK'"
  else
    pass "T2 $name"
  fi
}
fixture "$SCRATCH/product" crates/x/src/lib.rs
fixture "$SCRATCH/gate" scripts/loc-gate.sh
fixture "$SCRATCH/single" ""
STUB_RC=""
E2E_PATH=""
E2E_SHA=""
SHIM_DIFF=""
E2E_LC=""
WANT_MARK=""
e2e product-pr-skips "$SCRATCH/product" pull_request true 0 none "::notice" ci/test-loc-gate.sh
e2e product-pr-skips-via-bash "$SCRATCH/product" pull_request true 0 none "::notice" bash ci/test-loc-gate.sh
e2e gate-pr-runs "$SCRATCH/gate" pull_request true 0 ran "trigger-path scripts/loc-gate.sh" ci/test-loc-gate.sh
e2e push-runs "$SCRATCH/product" push true 0 ran "event=push" ci/test-loc-gate.sh
e2e dispatch-runs "$SCRATCH/product" workflow_dispatch true 0 ran "event=workflow_dispatch" ci/test-loc-gate.sh
e2e event-unset-runs "$SCRATCH/product" "" true 0 ran "event=unset" ci/test-loc-gate.sh
e2e not-actions-runs "$SCRATCH/product" pull_request "" 0 ran "not-actions" ci/test-loc-gate.sh
e2e single-parent-runs "$SCRATCH/single" pull_request true 0 ran "not-a-merge parents=1" ci/test-loc-gate.sh
STUB_RC=7
e2e exit-code-propagates "$SCRATCH/gate" pull_request true 7 ran "" ci/test-loc-gate.sh
e2e exit-code-propagates-local "$SCRATCH/product" pull_request "" 7 ran "" ci/test-loc-gate.sh
STUB_RC=""
# Empty merge: `-s ours` leaves the tree equal to parent 1, so nothing is proved.
d="$SCRATCH/empty"; fixture "$d" crates/x/src/lib.rs
g "$d" reset -q --hard HEAD^1 && g "$d" merge -q --no-ff -s ours -m ours br || cant_run "could not build the empty-merge fixture"
e2e empty-merge-runs "$d" pull_request true 0 ran "diff-empty" ci/test-loc-gate.sh
# Shallow checkout whose origin is unreachable: parents cannot be fetched.
(export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
 git clone -q --depth=1 "file://$SCRATCH/product" "$SCRATCH/shallow-bad" 2>/dev/null
 git -C "$SCRATCH/shallow-bad" remote set-url origin "$SCRATCH/does-not-exist") || cant_run "could not build the shallow fixture"
e2e shallow-unreachable-runs "$SCRATCH/shallow-bad" pull_request true 0 ran "fetch" ci/test-loc-gate.sh
# The Actions shape: shallow, parents deepened by SHA from origin, then scoped.
(export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
 git clone -q --depth=1 "file://$SCRATCH/product" "$SCRATCH/shallow-ok" 2>/dev/null) || cant_run "could not build the shallow-ok fixture"
e2e shallow-deepened-skips "$SCRATCH/shallow-ok" pull_request true 0 none "::notice" ci/test-loc-gate.sh
# The exact shape ci.yml uses for the gate-dependency step (and every other wrapped step).
e2e wrapped-product-skips "$SCRATCH/product" pull_request true 0 none "::notice" ci/test-loc-gate.sh
e2e wrapped-dotslash-skips "$SCRATCH/product" pull_request true 0 none "::notice" ./ci/test-loc-gate.sh
e2e wrapped-gate-runs "$SCRATCH/gate" pull_request true 0 ran "trigger-path scripts/loc-gate.sh" ci/test-loc-gate.sh
STUB_RC=5
e2e wrapped-exit-code-propagates "$SCRATCH/gate" pull_request true 5 ran "" ci/test-loc-gate.sh extra-arg
STUB_RC=""
e2e actions-not-true-runs "$SCRATCH/product" pull_request false 0 ran "not-actions" ci/test-loc-gate.sh
# Three parents is not the merge GitHub makes.
d="$SCRATCH/octopus"; fixture "$d" ""
{ g "$d" checkout -q -b b1 && echo 1 >"$d/f1" && g "$d" add f1 && g "$d" commit -q -m b1 \
  && g "$d" checkout -q main && g "$d" checkout -q -b b2 && echo 2 >"$d/f2" && g "$d" add f2 \
  && g "$d" commit -q -m b2 && g "$d" checkout -q main && g "$d" merge -q --no-ff -m m b1 b2 >/dev/null; } \
  || cant_run "could not build the octopus fixture"
e2e octopus-runs "$d" pull_request true 0 ran "not-a-merge parents=3" ci/test-loc-gate.sh
# git diff failing after the parents resolve, and mktemp failing: both run the self-test.
REAL_GIT=$(command -v git) || cant_run "git not on PATH"
mkdir -p "$SCRATCH/shim-git" "$SCRATCH/shim-mktemp" "$SCRATCH/shim-mktemp2" || cant_run "shim dirs"
printf '#!/bin/sh\nfor a in "$@"; do [ "$a" = diff ] && { echo "shim: diff refused" >&2; exit 1; }; done\nexec "%s" "$@"\n' "$REAL_GIT" \
  >"$SCRATCH/shim-git/git" || cant_run "git shim"
printf '#!/bin/sh\necho "shim: mktemp refused" >&2\nexit 1\n' >"$SCRATCH/shim-mktemp/mktemp" || cant_run "mktemp shim"
chmod +x "$SCRATCH/shim-git/git" "$SCRATCH/shim-mktemp/mktemp" || cant_run "shim chmod"
E2E_PATH="$SCRATCH/shim-git:$PATH"
e2e diff-failure-runs "$SCRATCH/product" pull_request true 0 ran "diff-failed" ci/test-loc-gate.sh
E2E_PATH="$SCRATCH/shim-mktemp:$PATH"
e2e mktemp-failure-runs "$SCRATCH/product" pull_request true 0 ran "mktemp failed" ci/test-loc-gate.sh
# git diff exiting 0 with odd output: an unterminated last record is still a path, an empty
# record is never "no change".
mkdir -p "$SCRATCH/shim-diffout" || cant_run "shim dir"
printf '#!/bin/sh\nfor a in "$@"; do [ "$a" = diff ] && { cat "$SHIM_DIFF"; exit 0; }; done\nexec "%s" "$@"\n' "$REAL_GIT" \
  >"$SCRATCH/shim-diffout/git" && chmod +x "$SCRATCH/shim-diffout/git" || cant_run "diff-output shim"
printf 'crates/a.rs\0scripts/loc-gate.sh' >"$SCRATCH/diff-unterminated" || cant_run "diff fixture"
printf 'crates/a.rs\0\0' >"$SCRATCH/diff-empty-record" || cant_run "diff fixture"
printf 'crates/a.rs\0docs/x.md\0' >"$SCRATCH/diff-product" || cant_run "diff fixture"
E2E_PATH="$SCRATCH/shim-diffout:$PATH"
SHIM_DIFF="$SCRATCH/diff-product"
e2e shim-product-skips "$SCRATCH/product" pull_request true 0 none "this PR's 2 changed file(s)" ci/test-loc-gate.sh
printf 'crates/a.rs\0docs/x.md' >"$SCRATCH/diff-product-unterminated" || cant_run "diff fixture"
SHIM_DIFF="$SCRATCH/diff-product-unterminated"
e2e shim-product-unterminated-skips "$SCRATCH/product" pull_request true 0 none "this PR's 2 changed file(s)" ci/test-loc-gate.sh
SHIM_DIFF="$SCRATCH/diff-unterminated"
e2e unterminated-last-record-runs "$SCRATCH/product" pull_request true 0 ran "trigger-path scripts/loc-gate.sh" ci/test-loc-gate.sh
SHIM_DIFF="$SCRATCH/diff-empty-record"
e2e empty-record-runs "$SCRATCH/product" pull_request true 0 ran "empty-path" ci/test-loc-gate.sh
SHIM_DIFF=""
E2E_PATH=""
# The second mktemp failing also runs the self-test.
REAL_MKTEMP=$(command -v mktemp) || cant_run "mktemp not on PATH"
printf '#!/bin/sh\nn=$(cat "%s" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" >"%s"\n[ "$n" -ge 2 ] && { echo "shim: second mktemp refused" >&2; exit 1; }\nexec "%s" "$@"\n' \
  "$SCRATCH/mktemp-count" "$SCRATCH/mktemp-count" "$REAL_MKTEMP" >"$SCRATCH/shim-mktemp2/mktemp" \
  || cant_run "second-mktemp shim"
chmod +x "$SCRATCH/shim-mktemp2/mktemp" || cant_run "second-mktemp shim chmod"
rm -f "$SCRATCH/mktemp-count"
E2E_PATH="$SCRATCH/shim-mktemp2:$PATH"
e2e second-mktemp-failure-runs "$SCRATCH/product" pull_request true 0 ran "mktemp failed" ci/test-loc-gate.sh
E2E_PATH=""
# Not a git checkout at all: rev-parse fails, the self-test runs.
mkdir -p "$SCRATCH/plain/ci" && cp -p "$SCRATCH/product/ci/test-loc-gate.sh" "$SCRATCH/plain/ci/" || cant_run "plain dir"
E2E_SHA=0000000000000000000000000000000000000000
e2e not-a-repo-runs "$SCRATCH/plain" pull_request true 0 ran "rev-parse-failed" ci/test-loc-gate.sh
E2E_SHA=""
# The self-test gets the caller's exported locale back, not the wrapper's LC_ALL=C. (An unset
# caller LC_ALL is not observable from the child either way, so only the set case is pinned.)
E2E_LC=en_US.UTF-8
WANT_MARK="stub-ran LC_ALL=en_US.UTF-8"
e2e locale-restored-set "$SCRATCH/gate" pull_request true 0 ran "" ci/test-loc-gate.sh
E2E_LC=""
WANT_MARK=""
# A trigger file renamed OUT of its trigger path still counts (--no-renames lists the source).
d="$SCRATCH/rename"; fixture "$d" ""
{ mkdir -p "$d/scripts" "$d/docs" && seq 1 50 >"$d/scripts/loc-gate.sh" && g "$d" add -A && g "$d" commit -q -m gate \
  && g "$d" checkout -q -b br && g "$d" mv scripts/loc-gate.sh docs/moved.md && g "$d" commit -q -m mv \
  && g "$d" checkout -q main && echo z >"$d/other2" && g "$d" add other2 && g "$d" commit -q -m main3 \
  && g "$d" merge -q --no-ff -m merge br; } || cant_run "could not build the rename fixture"
e2e rename-out-of-trigger-runs "$d" pull_request true 0 ran "trigger-path scripts/loc-gate.sh" ci/test-loc-gate.sh
# A .gitmodules already on main with `ignore = all` cannot hide a gitlink the PR adds at a
# trigger path (--ignore-submodules=none).
d="$SCRATCH/gitlink"; fixture "$d" ""
{ printf '[submodule "x"]\n\tpath = scripts/loc-gate.sh\n\turl = ./x\n\tignore = all\n' >"$d/.gitmodules" \
  && g "$d" add .gitmodules && g "$d" commit -q -m gitmodules && g "$d" checkout -q -b br \
  && g "$d" update-index --add --cacheinfo "160000,$(g "$d" rev-parse HEAD),scripts/loc-gate.sh" \
  && mkdir -p "$d/crates" && echo x >"$d/crates/a.rs" && g "$d" add crates/a.rs && g "$d" commit -q -m gitlink \
  && g "$d" checkout -q main && echo z >"$d/other2" && g "$d" add other2 && g "$d" commit -q -m main3 \
  && g "$d" merge -q --no-ff -m merge br; } || cant_run "could not build the gitlink fixture"
e2e gitlink-hidden-by-gitmodules-runs "$d" pull_request true 0 ran "trigger-path scripts/loc-gate.sh" ci/test-loc-gate.sh
# HEAD must be the merge commit the runner names: any other 2-parent commit is not trusted.
E2E_SHA=0000000000000000000000000000000000000000
e2e head-not-merge-sha-runs "$SCRATCH/product" pull_request true 0 ran "head-not-merge-sha" ci/test-loc-gate.sh
E2E_SHA=""
# A real merge diff with a non-ASCII path (valid UTF-8 é; the raw invalid byte is a T1 row,
# since some filesystems refuse it as a name): never scoped.
d="$SCRATCH/nonascii"; fixture "$d" "docs/$(printf '\303\251').md"
e2e non-ascii-path-runs "$d" pull_request true 0 ran "non-printable-or-non-ascii-path" ci/test-loc-gate.sh
# A real merge diff with a control character in a path: never scoped.
d="$SCRATCH/cntrl"; fixture "$d" "docs/a$(printf '\t')b.md"
e2e control-char-path-runs "$d" pull_request true 0 ran "non-printable-or-non-ascii-path" ci/test-loc-gate.sh
# Refusals: nothing runs, exit 2, whatever the scope would have been.
e2e refuses-no-args "$SCRATCH/product" push true 2 none "usage"
e2e refuses-a-gate "$SCRATCH/product" push true 2 none "not a mapped self-test" scripts/loc-gate.sh
e2e refuses-gate-before-key "$SCRATCH/product" push true 2 none "not a mapped self-test" scripts/loc-gate.sh ci/test-loc-gate.sh
e2e refuses-cargo "$SCRATCH/product" pull_request true 2 none "not a mapped self-test" cargo test
e2e refuses-unmapped-test "$SCRATCH/product" push true 2 none "not a mapped self-test" ci/test-not-mapped.sh
e2e refuses-slot-wrapper-prefix "$SCRATCH/product" pull_request true 2 none "not a mapped self-test" bash scripts/ci-heavy.sh ci/test-loc-gate.sh
e2e refuses-bash-c "$SCRATCH/product" push true 2 none "not a mapped self-test" bash -c 'true' ci/test-loc-gate.sh

# ── T3: wiring over the real ci.yml ─────────────────────────────────────────────────────────
[ -f "$WORKFLOW" ] || cant_run "$WORKFLOW is missing"
WRAPPED=$(grep -E '^ +run: .*scripts/ci-selftest-scope\.sh' "$WORKFLOW" || true)
[ -n "$WRAPPED" ] || cant_run "no step in ci.yml runs scripts/ci-selftest-scope.sh"
# Each wrapped line names exactly one key; every key is wrapped exactly once.
NAMED=""
while IFS= read -r line; do
  hits=""
  for word in $line; do
    grep -qxF -- "${word#./}" <<<"$ALL" && hits="$hits${word#./}"$'\n'
  done
  if [ "$(printf '%s' "$hits" | grep -c .)" -ne 1 ]; then
    fail "T3 a wrapped step does not name exactly one mapped self-test: $line"
  fi
  NAMED="$NAMED$hits"
done <<<"$WRAPPED"
CASES=$((CASES + 1))
if [ "$(printf '%s' "$NAMED" | sort)" = "$(printf '%s\n' "$ALL" | sort)" ]; then
  pass "T3 every mapped self-test is wrapped exactly once in ci.yml ($(printf '%s\n' "$ALL" | grep -c .) steps)"
else
  fail "T3 wrapped steps [$(echo $NAMED)] differ from the mapped self-tests [$(echo $ALL)]"
fi
# Product checks and the LOC gate stay unconditional: present, and never behind the wrapper.
for want in 'run: cargo fmt --all --check' \
            'run: cargo clippy --workspace --all-targets --locked -- -D warnings' \
            'run: bash scripts/ci-test.sh' \
            'run: scripts/loc-gate.sh'; do
  CASES=$((CASES + 1))
  if grep -qxE " +$(printf '%s' "$want" | sed 's/[][\.*^$+?(){}|]/\\&/g')" "$WORKFLOW"; then
    pass "T3 unconditional: ${want#run: }"
  else
    fail "T3 product check missing or changed in ci.yml: ${want#run: }"
  fi
done
CASES=$((CASES + 1))
if grep -E '^ +run: .*scripts/ci-selftest-scope\.sh' "$WORKFLOW" | grep -qE 'cargo |scripts/loc-gate\.sh'; then
  fail "T3 a product check runs behind scripts/ci-selftest-scope.sh"
else
  pass "T3 no product check runs behind the wrapper"
fi
# A wrapped step is one plain command: no `|| true`, no pipe or list that could hide a failed
# self-test, and no step `if:` or `continue-on-error`.
CASES=$((CASES + 1))
if printf '%s\n' "$WRAPPED" | grep -qE '[|;&]'; then
  fail "T3 a wrapped run: line holds a shell operator: $(printf '%s\n' "$WRAPPED" | grep -E '[|;&]')"
else
  pass "T3 every wrapped run: line is one plain command"
fi
CASES=$((CASES + 1))
# Whole step blocks (from one "      - " to the next, or the end of the job): a wrapped step
# may carry no if: / continue-on-error anywhere (first key included), its run: must be a
# one-line scalar, and nothing after run: may continue it.
bad_steps=$(awk '
  function flush(   n, i, after, L) {
    if (first != "" && blk ~ /(^|\n) +(- )?run: [^\n]*scripts\/ci-selftest-scope\.sh/) {
      if (blk ~ /(^|\n) +(- )?(if|continue-on-error|shell|working-directory):/) print "if/continue-on-error/shell/working-directory: " first
      # env: only the one value the vendor audit self-test needs; nothing that steers the
      # wrapper (PATH, GITHUB_*, GIT_*, LC_ALL) or the shell of the self-test.
      n = split(blk, E, "\n")
      for (i = 1; i <= n; i++)
        if (E[i] ~ /^          [A-Za-z_][A-Za-z0-9_]*:/ && E[i] !~ /^          EXPECTED_BLOBS_SHA256:/) print "step env key: " first " -> " E[i]
      if (blk ~ /(^|\n) +(- )?run: *[|>]/) print "block-scalar run: " first
      n = split(blk, L, "\n"); after = 0
      for (i = 1; i <= n; i++) {
        if (L[i] ~ /^ +(- )?run: /) { after = 1; continue }
        if (after && L[i] !~ /^ *$/ && L[i] !~ /^ *#/ && L[i] !~ /^        (name|id|timeout-minutes):/) print "after run: " first " -> " L[i]
      }
    }
    blk = ""
  }
  /^      - / { flush(); first = $0 }
  /^  [A-Za-z]/ { flush(); first = "" }
  { blk = blk $0 "\n" }
  END { flush() }' "$WORKFLOW")
if [ -z "$bad_steps" ]; then
  pass "T3 every wrapped step is one plain run: line with no if:, continue-on-error, shell, working-directory or foreign env"
else
  fail "T3 wrapped step shape: $bad_steps"
fi
# The word after the wrapper is a self-test (optionally behind bash/sh), never an option: --decide/--keys exit 0 without running anything.
CASES=$((CASES + 1))
bad_first=""
while IFS= read -r line; do
  rest=${line#*scripts/ci-selftest-scope.sh}
  set -- $rest
  [ "${1:-}" = bash ] || [ "${1:-}" = sh ] && shift
  grep -qxF -- "${1:-}" <<<"$ALL" || bad_first="$bad_first [$line]"
done <<<"$WRAPPED"
set --
if [ -z "$bad_first" ]; then
  pass "T3 every wrapped step hands the wrapper a self-test, never an option"
else
  fail "T3 wrapped step(s) whose command is not a mapped self-test:$bad_first"
fi
# Neither the workflow nor the job may set what the wrapper reads, or change the step shell.
CASES=$((CASES + 1))
bad_env=$(grep -nE '^ *(GITHUB_[A-Z_]+|LC_ALL|GIT_[A-Z_]+):|^ *defaults:' "$WORKFLOW" || true)
if [ -z "$bad_env" ]; then
  pass "T3 ci.yml sets no GITHUB_*/GIT_*/LC_ALL env and no defaults:"
else
  fail "T3 ci.yml sets env or defaults the wrapper depends on: $bad_env"
fi
# Behind the wrapper, the only scripts/ path allowed is the wrapper itself: no gate.
CASES=$((CASES + 1))
extra=$(printf '%s\n' "$WRAPPED" | grep -oE 'scripts/[A-Za-z0-9_.-]+' | grep -vxE 'scripts/ci-selftest-scope\.sh' || true)
if [ -z "$extra" ]; then
  pass "T3 no scripts/ gate runs behind the wrapper"
else
  fail "T3 scripts/ path(s) behind the wrapper: $(echo $extra)"
fi
# Triggers: PRs, push to main, and workflow_dispatch so the self-tests can be run on demand.
CASES=$((CASES + 1))
ON=$(sed -n '/^on:/,/^[a-z]/p' "$WORKFLOW")
if grep -qx '  pull_request:' <<<"$ON" && grep -qx '  push:' <<<"$ON" && grep -qx '  workflow_dispatch:' <<<"$ON"; then
  pass "T3 ci.yml triggers: pull_request, push, workflow_dispatch"
else
  fail "T3 ci.yml must trigger on pull_request, push and workflow_dispatch; on: block was: $ON"
fi
# The gate-dependency harness's own PR scoping is FULL whenever the wrapper runs it on a PR:
# same regex, byte for byte.
CASES=$((CASES + 1))
a=$(grep -m1 '^GATE_PATH_RE=' "$REPO/ci/test-gate-dependencies.sh" || true)
b=$(grep -m1 '^GATE_PATH_RE=' "$TOOL" || true)
if [ -n "$a" ] && [ "$a" = "$b" ]; then
  pass "T3 GATE_PATH_RE identical in the wrapper and ci/test-gate-dependencies.sh"
else
  fail "T3 GATE_PATH_RE differs: harness [$a] wrapper [$b]"
fi

if [ "$FAILS" -ne 0 ]; then
  echo "SELFTEST-SCOPE-TEST FAILED: $FAILS of $CASES case(s)"
  exit 1
fi
echo "SELFTEST-SCOPE-TEST ok: $CASES case(s) — decision table, end-to-end scoping and refusals, ci.yml wiring"
