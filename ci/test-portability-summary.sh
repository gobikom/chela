#!/usr/bin/env bash
# Self-test for .github/workflows/portability.yml 16.1 / 16.2 (#164 chela#517; follow-up c1fu1):
#   16.1  the "Build workspace" and "Test workspace" steps write the `completed=true` marker once
#         cargo has returned, pass or fail, and still exit with cargo's own status;
#   16.2  the "Summarize portability" step reads its logs strictly: a grep that exits 2 (an
#         unreadable log) fails the step, one that exits 1 (no match) does not, and the "did not
#         complete" lines appear exactly when the step failed or was cancelled WITHOUT the marker.
# It runs those `run:` blocks the way GitHub does (`bash --noprofile --norc -eo pipefail`) against
# a fake cargo and fixture logs. Then each rule is mutated, one edit at a time, in a copy of the
# block; every mutant must fail at least one case, so a rule no case exercises cannot go unnoticed.
# Bash (3.2 compatible) drives the cases; python3 is used only to read the workflow and to apply
# the mutations. Python is isolated: PYTHONSAFEPATH=1 and a first-line sys.path guard (no module is
# read from the cwd, the same pattern as ci/test-runs-on-split.sh); absolute PYTHONPATH entries
# are kept so ci/test-gate-dependencies.sh can hide PyYAML. Missing PyYAML fails closed (exit 2).
# Exit codes: 0 = clean, 1 = a case or mutation failed, 2 = could not check. Never a skip.
set -euo pipefail
export PYTHONSAFEPATH=1
cd "$(dirname "$0")/.."
WF=.github/workflows/portability.yml
[ -f "$WF" ] || { echo "PORTABILITY-SUMMARY FAIL: $WF is missing"; exit 2; }

work=$(mktemp -d "${TMPDIR:-/tmp}/portability-summary.XXXXXX")
trap 'rm -rf "$work"' EXIT

PYBODY=
IFS= read -r -d '' PYBODY <<'END_OF_PY' || true
import os, sys
if sys.path and sys.path[0] in ("", "."):  # never import from the cwd, the repo root
    del sys.path[0]
sys.path[:0] = [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if os.path.isabs(p)]
try:
    import yaml
except ImportError:
    print("PORTABILITY-SUMMARY FAIL: PyYAML is required (fail closed)")
    sys.exit(2)

wf, outdir = sys.argv[1], sys.argv[2]
mut = sys.argv[3] if len(sys.argv) > 3 else ""

# id: (script, text that must occur exactly once, replacement, the rule it deletes)
SUMM_BUILD_LINE = '[[ "$BUILD" == failure || "$BUILD" == cancelled ]] && [[ "$BUILD_COMPLETED" != true ]]'
SUMM_TEST_LINE = '[[ "$TEST" == failure || "$TEST" == cancelled ]] && [[ "$TEST_COMPLETED" != true ]]'
MUT = {
    "M1-build-no-marker": ("build", "echo 'completed=true' >> \"$GITHUB_OUTPUT\"\n", "", "16.1 the build marker"),
    "M1b-test-no-marker": ("test", "echo 'completed=true' >> \"$GITHUB_OUTPUT\"\n", "", "16.1 the test marker"),
    "M1c-build-marker-before-cargo": ("build", "echo 'completed=true' >> \"$GITHUB_OUTPUT\"\n", "",
                                      "16.1 the marker is written once cargo has returned"),
    "M1d-build-swallow-status": ("build", 'exit "$status"', "exit 0", "16.1 the step exits with cargo's status"),
    "M2-rc-gt-2": ("summ", "(( rc > 1 ))", "(( rc > 2 ))", "16.2 grep status 2 fails the step"),
    "M3-swallow": ("summ", 'found=$(grep "$@") || rc=$?', 'found=$(grep "$@") || true', "16.2 grep status is kept"),
    "M4-no-build-incomplete-line": ("summ", "echo 'Build step did not complete; it may have timed out or been killed.'", ":",
                                    "16.2 the build did-not-complete line"),
    "M4b-no-test-incomplete-line": ("summ", "echo 'Test step did not complete; it may have timed out or been killed.'", ":",
                                    "16.2 the test did-not-complete line"),
    "M5-error-returns": ("summ", 'exit "$rc"\n', 'return 0\n', "16.2 the failing grep exits the step"),
    "M6-rc-gt-0": ("summ", "(( rc > 1 ))", "(( rc > 0 ))", "16.2 grep status 1 (no match) is fine"),
    "X2-build-no-cancelled": ("summ", SUMM_BUILD_LINE, '[[ "$BUILD" == failure ]] && [[ "$BUILD_COMPLETED" != true ]]',
                              "16.2 the cancelled branch of the build line"),
    "X3-test-no-cancelled": ("summ", SUMM_TEST_LINE, '[[ "$TEST" == failure ]] && [[ "$TEST_COMPLETED" != true ]]',
                             "16.2 the cancelled branch of the test line"),
    "X4-build-ignores-marker": ("summ", SUMM_BUILD_LINE, '[[ "$BUILD" == failure || "$BUILD" == cancelled ]]',
                                "16.2 the line needs the marker to be absent"),
    "X5-test-ignores-marker": ("summ", SUMM_TEST_LINE, '[[ "$TEST" == failure || "$TEST" == cancelled ]]',
                               "16.2 the line needs the marker to be absent"),
    "X6-sort-unique-dropped": ("summ", "sort -u | sed 's/^/    /'; fi\n  fi\n} >>",
                               "cat | sed 's/^/    /'; fi\n  fi\n} >>",
                               "16.2 failing tests are listed once each, sorted"),
}
# Wiring mutations (#164 chela#519 A-M2/B-M1): an edit to the YAML AROUND the run: blocks. Each is
# (step, key, subkey, new value); a value of None deletes the key. The wiring case must reject each.
BUILD, TEST, SUMM, PROV = "Build workspace", "Test workspace", "Summarize portability", "Provision toolchain"
DEL = None
WMUT = {
    "W1-conclusion-for-outcome": (SUMM, "env", "BUILD", "${{ steps.build.conclusion }}"),
    "W2-build-completed-from-test": (SUMM, "env", "BUILD_COMPLETED", "${{ steps.test.outputs.completed }}"),
    "W3-test-completed-removed": (SUMM, "env", "TEST_COMPLETED", DEL),
    "W3b-test-completed-from-build": (SUMM, "env", "TEST_COMPLETED", "${{ steps.build.outputs.completed }}"),
    "W3c-test-outcome-from-build": (SUMM, "env", "TEST", "${{ steps.build.outcome }}"),
    "W3d-extra-env-key": (SUMM, "env", "BASH_ENV", "/dev/null"),
    "W4-build-id-renamed": (BUILD, "id", None, "build2"),
    "W4b-test-id-renamed": (TEST, "id", None, "test2"),
    "W4c-provision-id-renamed": (PROV, "id", None, "prov"),
    "W5-summary-shell-dropped": (SUMM, "shell", None, DEL),
    "W6-build-shell-dropped": (BUILD, "shell", None, DEL),
    "W6b-test-shell-dropped": (TEST, "shell", None, DEL),
    "W7-summary-if-removed": (SUMM, "if", None, DEL),
    "W7b-test-if-removed": (TEST, "if", None, DEL),
    "W7c-build-if-added": (BUILD, "if", None, "success()"),
    "W8-build-continue-on-error-removed": (BUILD, "continue-on-error", None, DEL),
    "W8b-test-continue-on-error-removed": (TEST, "continue-on-error", None, DEL),
    "W8c-summary-continue-on-error-added": (SUMM, "continue-on-error", None, True),
}
ALWAYS_IF = "always() && steps.provision.outcome == 'success'"
WIRING = {  # every key of the step except name, run and timeout-minutes
    PROV: {"id": "provision", "shell": "bash"},
    BUILD: {"id": "build", "continue-on-error": True, "shell": "bash"},
    TEST: {"id": "test", "if": ALWAYS_IF, "continue-on-error": True, "shell": "bash"},
    SUMM: {"if": ALWAYS_IF, "shell": "bash", "env": {
        "BUILD": "${{ steps.build.outcome }}", "BUILD_COMPLETED": "${{ steps.build.outputs.completed }}",
        "TEST": "${{ steps.test.outcome }}", "TEST_COMPLETED": "${{ steps.test.outputs.completed }}",
        "OS": "${{ runner.os }}"}},
}
if mut == "--list":
    print("\n".join(list(MUT) + list(WMUT)))
    sys.exit(0)

doc = yaml.safe_load(open(wf))
steps = doc["jobs"]["portability"]["steps"]
want = {"build": "Build workspace", "test": "Test workspace", "summ": "Summarize portability"}
run = {}
for key, name in want.items():
    hits = [s.get("run") for s in steps if isinstance(s, dict) and s.get("name") == name]
    if len(hits) != 1 or not isinstance(hits[0], str):
        print(f"PORTABILITY-SUMMARY FAIL: the step {name!r} must exist exactly once with a run: block (found {len(hits)})")
        sys.exit(2)
    run[key] = hits[0]
import copy
wsteps = copy.deepcopy(steps)
if mut in WMUT:
    wname, wkey, wsub, wval = WMUT[mut]
    target = next(st for st in wsteps if st.get("name") == wname)
    holder = target if wsub is None else target.setdefault(wkey, {})
    field = wkey if wsub is None else wsub
    if wval is None:
        holder.pop(field, None)
    else:
        holder[field] = wval
wiring = []
for wname, want in WIRING.items():
    hits = [st for st in wsteps if isinstance(st, dict) and st.get("name") == wname]
    if len(hits) != 1:
        wiring.append(f"{wname}: {len(hits)} steps with this name")
        continue
    got = {k: v for k, v in hits[0].items() if k not in ("name", "run", "timeout-minutes", "uses", "with")}
    if got != want:
        wiring.append(f"{wname}: the step's wiring is {got!r}, want {want!r}")
with open(os.path.join(outdir, "wiring.txt"), "w") as handle:
    handle.write("\n".join(wiring))
if mut in MUT:
    which, a, b, _ = MUT[mut]
    if run[which].count(a) != 1:
        print(f"PORTABILITY-SUMMARY FAIL: mutation {mut}: the text it edits occurs {run[which].count(a)} times in {which} (want 1)")
        sys.exit(2)
    run[which] = run[which].replace(a, b)
    if mut == "M1c-build-marker-before-cargo":
        run[which] = run[which].replace("status=0\n", "status=0\necho 'completed=true' >> \"$GITHUB_OUTPUT\"\n", 1)
for key, text in run.items():
    with open(os.path.join(outdir, key + ".sh"), "w") as handle:
        handle.write(text)
END_OF_PY

pyrun() { python3 -c "$PYBODY" "$@"; }

fails=0
case_ok() { echo "PORTABILITY-SUMMARY ok:   $1"; }
case_fail() { echo "PORTABILITY-SUMMARY FAIL: $1"; fails=$((fails + 1)); }
# check <name> <0|1>: ok when 1
check() { if [ "$2" = 1 ]; then case_ok "$1"; else case_fail "$1"; fi; }

# gh_step <script> <dir> [VAR=value ...]: the step the way GitHub runs it. Sets $rc, $err.
gh_step() {
  local script=$1 dir=$2; shift 2
  rc=0
  (cd "$dir" && env "$@" "$BASH" --noprofile --norc -eo pipefail "$script") >"$dir/stdout" 2>"$dir/stderr" || rc=$?
}

# run_cases <scriptdir>: every case against build.sh, test.sh and summ.sh in that dir. Sets $nfail.
run_cases() {
  local sd=$1 d code fb out sm
  nfail=0
  local before=$fails
  # 16.1: the marker, for the build and the test step, whatever cargo returns.
  for step in build test; do
    for code in 101 0; do
      d=$(mktemp -d "$work/case.XXXXXX"); fb=$d/fb; mkdir "$fb"
      printf '#!/bin/sh\n[ -s "$GITHUB_OUTPUT" ] && : > early\necho compiling\nexit %s\n' "$code" > "$fb/cargo"; chmod 755 "$fb/cargo"
      out=$d/out; : > "$out"
      gh_step "$sd/$step.sh" "$d" "PATH=$fb:$PATH" "GITHUB_OUTPUT=$out"
      if [ "$rc" -eq "$code" ] && [ "$(cat "$out")" = "completed=true" ] && [ -f "$d/$step.log" ] && [ ! -e "$d/early" ]; then
        check "$step step, cargo exit $code: marker written only after cargo returned, step exits $code, log kept" 1
      else
        check "$step step, cargo exit $code: marker written only after cargo returned, step exits $code, log kept (rc=$rc out=$(tr '\n' ' ' < "$out"))" 0
      fi
    done
  done
  # The wiring around the run: blocks (ids, shell, if, continue-on-error, the summary's env sources).
  if [ -f "$sd/wiring.txt" ] && [ ! -s "$sd/wiring.txt" ]; then
    check "W0 the step ids, shell, if, continue-on-error and the summary env sources are exactly as pinned" 1
  else
    check "W0 the step ids, shell, if, continue-on-error and the summary env sources are exactly as pinned ($(head -c 160 "$sd/wiring.txt" 2>/dev/null | tr '\n' ' '))" 0
  fi

  # 16.2: the summary.
  local LOGS_OK_B="warning: x" LOGS_OK_T="test a ... ok"
  mkcase() { # mkcase -> $d with default logs and an empty summary file; $sm
    d=$(mktemp -d "$work/case.XXXXXX"); sm=$d/summary; : > "$sm"
  }
  base_env() { echo "OS=macOS BUILD=success BUILD_COMPLETED=true TEST=success TEST_COMPLETED=true GITHUB_STEP_SUMMARY=$sm"; }
  # shellcheck disable=SC2046
  run_summ() { gh_step "$sd/summ.sh" "$d" $(base_env) "$@"; }

  mkcase  # S1 build killed (failure, no marker): says it did not complete, step still exits 0
  run_summ BUILD=failure BUILD_COMPLETED= TEST=failure TEST_COMPLETED=
  check "S1 build failed without the marker: 'Build step did not complete', step exits 0" \
    "$([ "$rc" -eq 0 ] && grep -q 'Build step did not complete' "$sm" && echo 1 || echo 0)"
  check "S1b test failed without the marker: 'Test step did not complete'" \
    "$(grep -q 'Test step did not complete' "$sm" && echo 1 || echo 0)"

  mkcase  # S7 the cancelled branch
  run_summ BUILD=cancelled BUILD_COMPLETED= TEST=skipped TEST_COMPLETED=
  check "S7 build cancelled without the marker: 'Build step did not complete', step exits 0" \
    "$([ "$rc" -eq 0 ] && grep -q 'Build step did not complete' "$sm" && echo 1 || echo 0)"
  check "S7b test skipped: no 'Test step did not complete'" \
    "$(grep -q 'Test step did not complete' "$sm" && echo 0 || echo 1)"
  mkcase
  run_summ BUILD=success TEST=cancelled TEST_COMPLETED=
  check "S8 test cancelled without the marker: 'Test step did not complete', step exits 0" \
    "$([ "$rc" -eq 0 ] && grep -q 'Test step did not complete' "$sm" && echo 1 || echo 0)"
  check "S8b build success: no 'Build step did not complete'" \
    "$(grep -q 'Build step did not complete' "$sm" && echo 0 || echo 1)"

  mkcase  # S2 completed with errors: errors listed, no did-not-complete line
  printf 'error[E0425]: nope\n  --> x\nerror: could not compile `foo` (lib)\n' > "$d/build.log"
  run_summ BUILD=failure TEST=failure
  check "S2 build failed WITH the marker: no 'did not complete' line, the errors are listed" \
    "$([ "$rc" -eq 0 ] && ! grep -q 'did not complete' "$sm" && grep -q 'could not compile `foo`' "$sm" && grep -q 'error\[E0425\]: nope' "$sm" && echo 1 || echo 0)"
  check "S2b a failed test WITH the marker (test.log missing): no 'Test step did not complete'" \
    "$(grep -q 'Test step did not complete' "$sm" && echo 0 || echo 1)"

  mkcase  # S3 unreadable build.log: grep status 2 fails the step
  printf '%s\n' "$LOGS_OK_B" > "$d/build.log"; printf '%s\n' "$LOGS_OK_T" > "$d/test.log"; chmod 000 "$d/build.log"
  run_summ
  chmod 644 "$d/build.log"
  if [ "$(id -u)" = 0 ]; then
    echo "PORTABILITY-SUMMARY note: running as root, an unreadable log stays readable; S3 uses a directory named build.log instead"
    rm -f "$d/build.log"; mkdir "$d/build.log"; : > "$sm"; run_summ
  fi
  check "S3 unreadable build.log (grep status 2): the step fails with an ::error::grep line" \
    "$([ "$rc" -ne 0 ] && grep -q '::error::grep' "$d/stderr" && echo 1 || echo 0)"

  mkcase  # S4 no matches: grep status 1 is fine
  printf '%s\n' "$LOGS_OK_B" > "$d/build.log"; printf '%s\n' "$LOGS_OK_T" > "$d/test.log"
  run_summ
  check "S4 no matches (grep status 1): the step exits 0 and says build OK, tests OK" \
    "$([ "$rc" -eq 0 ] && grep -q 'build OK, tests OK' "$sm" && grep -q 'Failing tests' "$sm" && echo 1 || echo 0)"

  mkcase  # S5 failing tests listed once each, sorted
  : > "$d/build.log"
  printf 'test b ... FAILED\ntest a ... FAILED\ntest a ... FAILED\nerror: test failed, to rerun pass `-p x`\n' > "$d/test.log"
  run_summ TEST=failure
  check "S5 failing tests are listed once each, sorted" \
    "$([ "$rc" -eq 0 ] && [ "$(grep -c '^    test a ... FAILED' "$sm")" = 1 ] && [ "$(grep -n 'test a ...' "$sm" | head -1 | cut -d: -f1)" -lt "$(grep -n 'test b ...' "$sm" | head -1 | cut -d: -f1)" ] && echo 1 || echo 0)"

  mkcase  # S6 unreadable test.log
  printf '%s\n' "$LOGS_OK_B" > "$d/build.log"; printf '%s\n' "$LOGS_OK_T" > "$d/test.log"; chmod 000 "$d/test.log"
  run_summ
  chmod 644 "$d/test.log"
  if [ "$(id -u)" = 0 ]; then
    rm -f "$d/test.log"; mkdir "$d/test.log"; : > "$sm"; run_summ
  fi
  check "S6 unreadable test.log (grep status 2): the step fails" "$([ "$rc" -ne 0 ] && echo 1 || echo 0)"
  nfail=$((fails - before))
}

# Real workflow: every case must pass.
mkdir "$work/real"
pyrun "$WF" "$work/real" || { rc=$?; echo "PORTABILITY-SUMMARY FAIL: could not read the workflow steps (exit $rc)"; exit 2; }
run_cases "$work/real"
real_fails=$nfail

# Mutations: each must make at least one case fail. The mutant's own fail lines are not counted
# as failures of this test, only reported once as "rejected".
mutants=$(pyrun "$WF" "$work" --list) || exit 2
for m in $mutants; do
  mkdir "$work/mut-$m"
  pyrun "$WF" "$work/mut-$m" "$m" || { echo "PORTABILITY-SUMMARY FAIL: mutation $m could not be applied"; exit 2; }
  saved=$fails
  run_cases "$work/mut-$m" > "$work/mut-$m.out"
  killed=$nfail
  fails=$saved
  if [ "$killed" -gt 0 ]; then
    echo "PORTABILITY-SUMMARY ok:   $m rejected ($killed case(s) failed: $(grep -m1 'FAIL:' "$work/mut-$m.out" | sed 's/^PORTABILITY-SUMMARY FAIL: //' | cut -c1-70))"
  else
    echo "PORTABILITY-SUMMARY FAIL: mutation $m was not rejected by any case"
    fails=$((fails + 1))
  fi
done

if [ "$fails" -ne 0 ]; then
  echo "PORTABILITY-SUMMARY FAILED: $fails problem(s)"
  exit 1
fi
echo "PORTABILITY-SUMMARY ok: portability.yml 16.1/16.2 hold and every mutation is rejected"
