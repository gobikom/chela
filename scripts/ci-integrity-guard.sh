#!/usr/bin/env bash
# CI integrity guard (chela#426) — CI workflows and their meta-tests live INSIDE the repo.
#
# `.github/workflows/` holds the CI pipeline; `ci/test-gates-wired.sh`,
# `ci/test-gate-dependencies.sh`, `scripts/workflow-injection-gate.sh` and the workflow
# ref-write gate (`scripts/workflow-ref-write-gate.sh` + its self-test, chela#713) are the meta-tests
# that verify the pipeline's own wiring and integrity. `scripts/ci-selftest-scope.sh` and its
# self-test decide which gate self-tests a PR runs (batch BCI), so they are guarded too, as is
# `ci/test-vendored-skills.sh`, which keeps agent skill trees out of the repo (B2-P0). The toolchain
# pin `ci/rust-toolchain.version` itself is guarded, so a toolchain bump needs the label (#164 c3.2),
# and so are its local readers (`.githooks/pre-commit`, `tools/local-gates.sh`,
# `tools/prepush-fast.sh`) and their self-tests (`ci/test-prepush-fast.sh`,
# `ci/test-local-gates.sh`, `ci/test-ci-provision.sh`) (#164), as are the LOC
# and vendor-audit gates CI runs from the PR checkout, their self-tests and baseline updaters,
# and the patch log the audit reads (`PATCHES.md`, `patches.d/`) (#164 c3.3, c4.1), and every
# other script a ci.yml `run:` names (#164 chela#391: G16 in ci/test-runs-on-split.sh keeps the
# list complete), and every local action (`action.yml` / `action.yaml` at any depth, and
# `.github/actions/`) (#164). An unlabelled PR can edit any of these in the same diff they
# gate, silently weakening CI without visible acknowledgement. This guard
# fails any PR that touches those paths — or the guard itself (see GUARDED_FILES) — unless the
# PR carries the `ci-change` label.
#
# APPEND_ONLY_FILES (chela#8): `loc-budget.toml` is append-only for an unlabelled PR. Adding lines
# anywhere is open (a new crate's row, a history comment), but a PR that deletes or edits an
# existing line, deletes the file, or changes its type or mode counts as a guarded change and
# needs `ci-change`; so does any other path whose case fold is that name. That keeps raises in
# `loc-budget.d/` fragments (still open), and makes cap lowering, fragment consolidation and the
# test-baseline sync visible on the PR. Judged from the merge-base: its lines must be a subsequence
# of the head's lines, byte for byte (raw blobs, no diff driver or attribute involved).
# An added line may not be a TOML table header (first non-blank character `[`): a second
# `[budgets]` or `[test_loc_baseline]` inserted above the real one would shadow its rows.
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
# Byte semantics for every match and fold below (#164 c3.1 round 2): `${x,,}` and glob classes
# follow LC_CTYPE, so without this the verdict would depend on the runner's locale (a Turkic
# locale lowercases `I` to U+0131; a UTF-8 one folds U+212A to `k`, C does not).
export LC_ALL=C

usage() { echo "usage: ci-integrity-guard.sh <base-ref> <head-ref>   (env HAS_LABEL=true|false)" >&2; exit 2; }
[ $# -eq 2 ] || usage
BASE=$1
HEAD=$2
[ -n "$BASE" ] && [ -n "$HEAD" ] || usage

CI_PREFIX='.github/workflows/'
# Directory prefixes: anything at any depth below, and the bare directory itself (a symlink
# swap of the whole directory shows up as the bare path).
# .github/actions/ (#164): local actions, whatever a workflow step there runs (action file, script, Dockerfile).
GUARDED_DIRS=("$CI_PREFIX" .github/actions/ patches.d/)
# #164 r550 I1: what cargo and rustup read as configuration, at any depth (cargo reads
# `.cargo/config` and `.cargo/config.toml` in the cwd and every parent; rustup reads
# rust-toolchain / rust-toolchain.toml the same way). A PR-added `[alias] fmt = ["run", ...]`
# makes `cargo fmt` build and run PR code; a `build.rustc-wrapper` does the same for builds.
# Any path with a `.cargo` component, or whose last component is one of GUARDED_BASENAMES.
GUARDED_COMPONENTS=(.cargo)
# action.yml / action.yaml (#164): a composite action at any depth runs in the job of the workflow that
# uses it; ci/test-runs-on-split.sh pins it (RUN_PINS) and this makes its edit need the label.
GUARDED_BASENAMES=(rust-toolchain rust-toolchain.toml action.yml action.yaml)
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
  ci/test-portability-summary.sh
  tools/release-publish.sh
  scripts/ci-provision.sh
  scripts/ci-test.sh
  # chela#43: the target-kind split of the threaded test parts, and its self-test.
  scripts/ci-test-parts.sh
  ci/test-ci-test-parts.sh
  ci/provision-toolchain.sh
  ci/refuse-cargo-config.sh
  # B2-P0: the gate that keeps agent skill trees (.claude/, .codex/) out of the repo.
  ci/test-vendored-skills.sh
  # #164 c3.2: the toolchain pin itself, so a bump needs `ci-change`.
  ci/rust-toolchain.version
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
  # #164 round 2: the BLOBS digest check ci.yml runs right before the audit, and the
  # vendor-ordering red-proof it runs through ci-selftest-scope.sh.
  scripts/vendor-blobs-digest.sh
  ci/test-vendor-ordering-redproof.sh
  # #164 (chela#391, G16 in ci/test-runs-on-split.sh): every other script a ci.yml run: names. G12
  # pins the step text; this pins what the text runs. ci/test-runs-on-split.sh fails while one is missing.
  ci/test-auth-negative.sh
  ci/test-bench-branch-check.sh
  ci/test-bench-separation.sh
  ci/test-ci-target-dir.sh
  ci/test-claim-drift.sh
  ci/test-orchestrate.sh
  ci/test-plan-mode.sh
  ci/test-policy-headless-enforcement.sh
  ci/test-session-dir.sh
  ci/test-worker-result.sh
  ci/test-workflow-injection.sh
  scripts/bench-separation-gate.sh
  scripts/ci-fetch-upstreams.sh
  scripts/ci-target-dir.sh
  scripts/claim-drift-gate.sh
  scripts/repro-busy-paste.sh
  # #164 round 2 (A-M3, B-L4): one level down, what two of those guarded tests run or test.
  ci/stub-chela-orchestrate.sh
  scripts/bench-branch-check.sh
  # #164 r501.2: the review routing for .github/** (routing only today, see the file). GitHub reads
  # the first of .github/, the root and docs/, so a PR could add a root or docs/ copy once the
  # .github/ one is gone; all three names are guarded.
  .github/CODEOWNERS
  CODEOWNERS
  docs/CODEOWNERS
)
# fold_path <path>: sets FOLDED to the path with ASCII A-Z folded to a-z (LC_ALL=C above makes
# `,,` ASCII-only). A default macOS or Windows checkout is case-insensitive, so `Tools/local-gates.sh`
# IS tools/local-gates.sh there and an exact compare would let the variant through (#164 c3.1).
# Non-ASCII aliases are not folded here, see is_alias_name. Kept byte-identical in both guards
# (ci/test-ci-integrity-guard.sh asserts it).
fold_path() {
  FOLDED=${1,,}
}
# is_alias_name <path>: true when a checkout may map the name onto a different, possibly
# guarded, file, so the path counts as guarded whatever it is called. Fail closed by structure,
# not by a per-character list (round 1 listed three letters; APFS also folds U+00DF, U+1E9E and the
# U+FB00-FB06 ligatures, so `ci/te<U+FB06>-loc-gate.sh` is ci/test-loc-gate.sh on a Mac):
#   - any non-ASCII byte (Unicode case folding and normalisation, HFS+ ignorable and other
#     zero-width code points). main tracks no non-ASCII path, so ordinary PRs never hit it.
#   - a component ending in `.` or a space (Win32 drops those: `PATCHES.md.` is PATCHES.md).
# Not covered: Windows 8.3 short names (`TOOLS~1`). Kept byte-identical in both guards.
is_alias_name() {
  case "$1" in *[![:ascii:]]*) return 0 ;; esac
  case "$1/" in *[.\ ]/*) return 0 ;; esac
  return 1
}
APPEND_ONLY_FILES=(loc-budget.toml)
FOLDED_FILES=()
fold_guarded_files() {
  local g
  for g in "${GUARDED_FILES[@]}"; do fold_path "$g"; FOLDED_FILES+=("$FOLDED"); done
}
fold_guarded_files
# is_guarded <path>: an alias name (is_alias_name), under a GUARDED_DIRS prefix (or the bare
# directory), a GUARDED_COMPONENTS component or GUARDED_BASENAMES name at any depth, or one of
# GUARDED_FILES matched whole; all but the alias rule compare case-folded.
is_guarded() {
  local g d
  is_alias_name "$1" && return 0
  fold_path "$1"
  for d in "${GUARDED_DIRS[@]}"; do
    case "$FOLDED" in "$d"?* | "${d%/}") return 0 ;; esac
  done
  for d in "${GUARDED_COMPONENTS[@]}"; do
    case "/$FOLDED/" in */"$d"/*) return 0 ;; esac
  done
  for d in "${GUARDED_BASENAMES[@]}"; do
    case "/$FOLDED" in */"$d") return 0 ;; esac
  done
  for g in "${FOLDED_FILES[@]}"; do [ "$FOLDED" = "$g" ] && return 0; done
  return 1
}
git_ro() { git -c core.hooksPath=/dev/null -c core.fsmonitor=false "$@"; }

# append_only_problem <path>: for a path in APPEND_ONLY_FILES, prints why the PR's change is not a
# pure append (and returns 0), or prints nothing and returns 1 when every merge-base line is still
# there, unedited and in order. Any doubt (a git call failing, a blob it cannot compare) is a
# problem. A path whose case fold names an append-only file but is not that exact path is always
# a problem: a case-insensitive checkout writes it onto the real file.
append_only_problem() {
  local p=$1 f g mb modes side dels hdr res
  fold_path "$p"; f=$FOLDED
  for g in "${APPEND_ONLY_FILES[@]}"; do
    fold_path "$g"
    [ "$f" = "$FOLDED" ] || continue
    [ "$p" = "$g" ] || { echo "a case variant of the append-only $g"; return 0; }
    mb=$(git_ro merge-base "$BASE" "$HEAD" 2>/dev/null) || { echo "no merge-base to compare $g with"; return 0; }
    modes=$(git_ro --literal-pathspecs ls-tree "$mb" -- "$g" 2>/dev/null | cut -c1-12)/$(git_ro --literal-pathspecs ls-tree "$HEAD" -- "$g" 2>/dev/null | cut -c1-12)
    [ "$modes" = "100644 blob /100644 blob " ] || { echo "$g is not a regular file on both sides (${modes// /})"; return 0; }
    # Both blobs are read raw (no diff driver, attribute or algorithm can change the answer). The
    # merge-base lines must be a subsequence of the head lines, byte for byte (a greedy match is
    # exact for that); the first one that is not is named. A NUL byte, where awk implementations
    # differ, fails closed.
    git_ro cat-file blob "$mb:$g" > "$LIST.base" 2>/dev/null && git_ro cat-file blob "$HEAD:$g" > "$LIST.head" 2>/dev/null \
      || { echo "cannot read $g on both sides"; return 0; }
    for side in base head; do
      tr -d '\000' < "$LIST.$side" | cmp -s - "$LIST.$side" || { echo "$g holds a NUL byte ($side)"; return 0; }
    done
    # An added line (a head line the greedy match did not take) must not be a TOML table header:
    # a line whose first non-blank character is `[` (#8 r613f M1). An inserted second `[budgets]` or
    # `[test_loc_baseline]` above the real one would shadow every row below it with no deleted line.
    res=$(awk 'FILENAME == ARGV[1] { b[++nb] = $0; next }
               p < nb && ("" $0) == ("" b[p + 1]) { p++; next }
               !hdr && $0 ~ /^[ \t\r\f\v]*\[/ { hdr = FNR }
               END { print (p < nb ? p + 1 : 0) " " (hdr ? hdr : 0) }' "$LIST.base" "$LIST.head" 2>/dev/null) || res=""
    case $res in [0-9]*' '[0-9]*) ;; *) echo "cannot compare the two sides of $g"; return 0 ;; esac
    dels=${res%% *} hdr=${res#* }
    case $dels$hdr in *[!0-9]*) echo "cannot compare the two sides of $g"; return 0 ;; esac
    [ "$dels" -eq 0 ] || { echo "$g: line $dels of the merge-base is deleted or edited (it is append-only)"; return 0; }
    [ "$hdr" -eq 0 ] || { echo "$g: added line $hdr is a table header (only rows and comments may be added unlabelled)"; return 0; }
    return 1
  done
  return 1
}

LIST=$(mktemp) || { echo "CI-INTEGRITY-GUARD FAIL: could not create scratch file for diff output"; exit 1; }
trap 'rm -f "$LIST" "$LIST.base" "$LIST.head"' EXIT
if ! git_ro -c core.quotepath=false diff --no-renames --name-only -z "$BASE...$HEAD" > "$LIST"; then
  echo "CI-INTEGRITY-GUARD FAIL: git diff $BASE...$HEAD failed — cannot tell whether CI changed, so refusing"
  exit 1
fi

MATCHED=()
APPEND_ONLY_WHY=()
TOTAL=0
while IFS= read -r -d '' path; do
  TOTAL=$((TOTAL + 1))
  if is_guarded "$path"; then
    MATCHED+=("$path")
  elif why=$(append_only_problem "$path"); then
    MATCHED+=("$path")
    APPEND_ONLY_WHY+=("$why")
  fi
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
if [ "${#APPEND_ONLY_WHY[@]}" -gt 0 ]; then
  echo "  Append-only (chela#8): a PR may add rows and comments to ${APPEND_ONLY_FILES[*]}, not delete or edit lines or add a table header:"
  printf '    %s\n' "${APPEND_ONLY_WHY[@]}"
  echo "  Raise a cap with a loc-budget.d/ fragment instead; lowering a cap or consolidating needs the label."
fi
echo "  (A non-ASCII name, or a path component ending in '.' or a space, always counts: a checkout"
echo "  can map it onto a guarded file.)"
echo "  CI workflows and the meta-tests that verify their wiring are executable gate logic."
echo "  A change to them must be visible as such on the PR, not ride along in an unrelated diff."
echo "  Either:"
echo "    - add the '$LABEL' label to the PR (the check re-runs on label events and reads the"
echo "      live label state), then make sure the review artifact covers the CI diff; or"
echo "    - move the CI change out of this PR."
exit 1
