#!/usr/bin/env bash
# Gate-rules guard (chela#417) — the rules that gate this repo live INSIDE it.
#
# `.claude/skills/gate/` holds the rules (`rules/*.yaml`: `merge.required`, the LOC-budget
# policy, the review-artifact requirement) AND the code that loads and enforces them
# (`scripts/*.ts`, `SKILL.md`). All of it is force-added (`.claude/` is gitignored), so the
# same executor PR it constrains can edit it, and nothing mechanical noticed. This guard
# fails any PR that touches that tree — or the guard itself (see GUARDED_FILES) — unless the
# PR carries the `gate-rules-change` label: an explicit, visible acknowledgement on the PR,
# beside the diff, that a gate change is intended. The prose rule in `chela.yaml`
# (`merge.rules`: "any change to gate rules gets multi-agent review, never a review bypass")
# is the policy; this is its mechanical half.
#
# LIMITS, stated so nobody mistakes the control for more than it is:
#   1. It is an ACKNOWLEDGEMENT gate, not an independent-reviewer gate. The label is added by
#      whoever opens the PR. Code-owner review would be the independent control, and today it
#      cannot bite here for the reasons `.github/CODEOWNERS` already states: branch protection
#      on `main` is not enabled (`gh api repos/gobikom/chela/branches/main/protection` → 404),
#      and GitHub never requests review from a PR's own author, who is the sole author of every
#      PR in this repo. What this guard closes is the SILENT edit: a gate change riding along
#      in an unrelated PR without anyone saying so.
#   2. The check binds at merge only through safe-merge's CI-green gate, which an agent may
#      bypass with an audited `--skip-ci-check`. A label assertion inside safe-merge itself is
#      tracked as gobikom/ops#99; until then a red check costs one audited flag, not a merge.
#   3. The workflow file and this script are taken from the BASE branch (`pull_request_target`);
#      the PR's copy of either is never executed, and the guard's own files are in
#      GUARDED_FILES, so editing them is itself a gated change. The PR head is fetched as
#      objects only and read through `git diff --name-only`.
#   4. That base-branch guarantee is PROCESS-level. It holds only on an ephemeral runner: on
#      this repo's shared self-hosted runners a sibling ci.yml job executes head code as the
#      same user, in the same workspace and $HOME, and can plant a global git hook that fires
#      inside this job's own checkout. The workflow therefore runs on a GitHub-hosted runner,
#      and every git call below disables hooks and fsmonitor as belt-and-braces. Moving the
#      job back to `[self-hosted, openclaw]` reopens that hole (PR #425 security review).
#
# Usage: gate-rules-guard.sh <base-ref> <head-ref>
#   HAS_LABEL  env, "true" when the PR carries the label. The workflow computes it at RUN time
#              from the live PR (`gh pr view --json labels`), not from the event payload — a
#              `synchronize` run and a `labeled` run can race, and a payload snapshot taken
#              before the label was added reported `false` minutes after it existed (PR #425).
#              Anything other than the exact string `true` — unset, empty, `false`, `TRUE`,
#              `yes` — counts as NOT labelled.
# Diff is `base...head` (merge-base), so commits that landed on the base branch after the PR
# branched are not attributed to the PR. `--no-renames`: with rename detection a `git mv` out
# of the gate tree lists only the destination and the removal vanishes. `-z`: names arrive as
# raw NUL-terminated bytes (git never C-quotes under -z), so a non-ASCII or control-character
# filename cannot slip past the prefix match by being quoted (`"...\303\240..."` no longer
# starts with `.`). `core.quotepath=false` is belt-and-braces for the same property.
# No grep anywhere in the decision: the prefix match is a `case` and the own-files match is a
# string comparison, so there is no "no match" exit status to confuse with "grep failed".
# Operates on the git repository in the CURRENT directory.
set -euo pipefail

usage() { echo "usage: gate-rules-guard.sh <base-ref> <head-ref>   (env HAS_LABEL=true|false)" >&2; exit 2; }
[ $# -eq 2 ] || usage
BASE=$1
HEAD=$2
[ -n "$BASE" ] && [ -n "$HEAD" ] || usage

GATE_PREFIX='.claude/skills/gate/'
LABEL='gate-rules-change'
# The guard's own files. A change to any of them is a change to what gets gated. Matched
# whole — `scripts/gate-rules-guard.sh.bak` or `docs/scripts/gate-rules-guard.sh` is not one.
GUARDED_FILES=(scripts/gate-rules-guard.sh ci/test-gate-rules-guard.sh .github/workflows/gate-rules-guard.yml)
is_guarded_file() {
  local g
  for g in "${GUARDED_FILES[@]}"; do [ "$1" = "$g" ] && return 0; done
  return 1
}
# LIMIT 4: no hooks, no fsmonitor, on every git call this script makes.
git_ro() { git -c core.hooksPath=/dev/null -c core.fsmonitor=false "$@"; }

LIST=$(mktemp)
trap 'rm -f "$LIST"' EXIT
if ! git_ro -c core.quotepath=false diff --no-renames --name-only -z "$BASE...$HEAD" > "$LIST"; then
  echo "GATE-RULES-GUARD FAIL: git diff $BASE...$HEAD failed — cannot tell whether the gate changed, so refusing"
  exit 1
fi

MATCHED=()
TOTAL=0
while IFS= read -r -d '' path; do
  TOTAL=$((TOTAL + 1))
  case "$path" in
    # Anything under the tree, and the bare path itself (a directory turned into a symlink
    # shows up as an added entry with no trailing slash).
    "$GATE_PREFIX"?* | "${GATE_PREFIX%/}") MATCHED+=("$path") ;;
    *) if is_guarded_file "$path"; then MATCHED+=("$path"); fi ;;
  esac
done < "$LIST"

if [ "${#MATCHED[@]}" -eq 0 ]; then
  echo "GATE-RULES-GUARD ok: $TOTAL changed file(s) between $BASE and $HEAD, none under $GATE_PREFIX or among the guard's own files"
  exit 0
fi

if [ "${HAS_LABEL:-}" = "true" ]; then
  echo "GATE-RULES-GUARD ok: the gate changed and the PR carries the '$LABEL' label:"
  printf '    %q\n' "${MATCHED[@]}"
  exit 0
fi

echo "GATE-RULES-GUARD FAIL: this PR changes the gate that constrains this repo ($GATE_PREFIX or the guard itself) without the '$LABEL' label:"
printf '    %q\n' "${MATCHED[@]}"
echo "  Gate rules and the code that enforces them are config that constrains the executor. A"
echo "  change to them must be visible as such on the PR, not ride along in an unrelated diff."
echo "  Either:"
echo "    - add the '$LABEL' label to the PR (the check re-runs on label events and reads the"
echo "      live label state), then make sure the multi-agent review artifact covers the gate"
echo "      diff — never a review bypass; or"
echo "    - move the gate change out of this PR."
exit 1
