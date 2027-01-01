#!/usr/bin/env bash
# Gate self-test PR scoping (batch BCI). Gate change approved by the operator 2026-12-10: run
# gate self-tests on PRs only when gate files change.
#
# A gate SELF-TEST tests CI tooling (a gate script, a workflow, the LOC counter), not the
# product. On a pull_request whose merge diff touches none of the paths listed for a self-test
# below, its step skips it. Residual, stated: a few self-tests also copy a whole tree (such as
# crates/) whose content is not listed (see triggers()); a product change can in principle
# change their result, and the push-to-main run is where that would show. Gates themselves and product
# checks (fmt, clippy, check, cargo test, the LOC gate, the product black-box tests) are
# never run through this wrapper: it refuses any command that is not a mapped self-test.
#
# Invariant: a self-test is skipped ONLY on a pull_request inside Actions whose merge diff
# (HEAD^1..HEAD of the merge commit GitHub checks out) was computed, is non-empty, has only
# printable-ASCII paths, and matches neither the ALWAYS set nor that self-test's own trigger
# set. Push to main, workflow_dispatch, any other event, a run outside Actions (local-gates)
# and every uncertainty run it. A change to this file or its self-test runs every self-test.
#
# Inputs: runner-set GITHUB_ACTIONS, GITHUB_EVENT_NAME and GITHUB_SHA (HEAD must be that
# merge commit), the checkout's git objects, and a depth-2 fetch of HEAD's parents from origin
# when the checkout is shallow. Nothing from the event payload (title, body, labels, branch
# name) is read: PR metadata must not steer a check (merger-policy GATE-INTEGRITY-VERIFIED).
# The diff method is the one pr_scope in ci/test-gate-dependencies.sh already uses.
#
# Usage:
#   ci-selftest-scope.sh [bash|sh] <self-test> [args…]
#       Run the step's command unless the self-test is scoped out of this PR, in which case a
#       ::notice:: names the skip and the step exits 0. The command's exit status is the
#       step's (exec). Any other command shape exits 2 without running anything.
#   ci-selftest-scope.sh --decide <self-test> <paths-file>
#       Pure decision over a newline-separated list of changed paths: prints `RUN <reason>`
#       or `SKIP`. Used by the self-test's decision table.
#   ci-selftest-scope.sh --keys
#       Print the mapped self-tests, one per line.
# Self-test: ci/test-ci-selftest-scope.sh
set -euo pipefail
# Bytewise matching: under a UTF-8 locale an invalid byte sequence matches no regex, which
# would read as "no trigger path" (review round 2). Non-ASCII paths also RUN, below. This
# assignment covers bash's own matching; the few child tools that read paths get LC_ALL=C on
# their own command line. The caller's LC_ALL is restored before the self-test is exec'd.
if [ "${LC_ALL+set}" = set ]; then CALLER_LC_ALL=$LC_ALL; else CALLER_LC_ALL=__unset__; fi
LC_ALL=C
restore_locale() {
  if [ "$CALLER_LC_ALL" = __unset__ ]; then unset LC_ALL; else LC_ALL=$CALLER_LC_ALL; fi
}

# Any match runs EVERY self-test: workflows and the rest of .github/, this filter and its
# self-test, the CI slot wrapper every heavy step goes through, the gate Python requirements.
# .gitmodules changes what git diff reports (`ignore = all` hides a gitlink) and a
# .gitattributes at any depth changes the checked-out bytes of files it does not list (eol,
# encoding), so both run everything too.
ALWAYS_RE='^\.github/|^scripts/ci-selftest-scope\.sh$|^ci/test-ci-selftest-scope\.sh$|^ci/gate-requirements\.txt$|^\.gitmodules$|(^|/)\.gitattributes$'
# A local action can be named from a workflow anywhere in the tree; both workflow gates read them.
ACTION_RE='(^|/)action\.ya?ml$'
# Byte-identical to ci/test-gate-dependencies.sh (asserted by the self-test), so whenever the
# gate-dependency harness runs on a PR its own pr_scope is FULL.
GATE_PATH_RE='^(scripts|ci|tools|\.github|\.githooks|\.claude|\.codex|\.cargo|vendor|loc-budget\.d|patches\.d)/|^(Cargo\.lock|loc-budget\.toml|PATCHES\.md|\.?clippy\.toml|\.?rustfmt\.toml)$|^rust-toolchain'

KEYS='ci/test-workflow-injection.sh
ci/test-workflow-ref-write-gate.sh
ci/test-gate-dependencies.sh
ci/test-claim-drift.sh
ci/test-loc-gate.sh
ci/test-vendor-audit.sh
ci/test-vendor-ordering-redproof.sh
ci/test-local-gates.sh
ci/test-ci-target-dir.sh
ci/test-prepush-fast.sh
ci/test-ci-selftest-scope.sh'

# The paths each self-test exercises: its own file, the scripts it tests, and every tree file
# it copies, reads or mutates by name (the self-test checks that every scripts/ ci/ tools/
# vendor/ crates/ docs/ file a self-test or the gate script it tests names is covered).
# Whole-tree copies are not listed: crates/ in ci/test-loc-gate.sh; scripts/ ci/ crates/
# vendor/ in ci/test-vendor-audit.sh; scripts/ ci/ crates/ .github/ tools/ in
# ci/test-claim-drift.sh (its docs/ and test-support/ copies ARE listed: the gate searches both).
# ci/test-gate-dependencies.sh runs every gate and self-test against the real checkout, so its
# result can also depend on files outside GATE_PATH_RE. The gates'
# real-tree checks run unwrapped on every PR (LOC gate, vendor verify, claim-drift gate and the
# rest); a self-test regression that only such a change exposes shows first on the push-to-main
# run.
triggers() {
  case "$1" in
    ci/test-workflow-injection.sh)
      printf '%s' '^scripts/workflow-injection-gate\.sh$|^ci/test-workflow-injection\.sh$|'"$ACTION_RE" ;;
    ci/test-workflow-ref-write-gate.sh)
      printf '%s' '^scripts/workflow-ref-write-gate\.sh$|^ci/test-workflow-ref-write-gate\.sh$|^ci/fixtures/workflow-ref-write/|'"$ACTION_RE" ;;
    ci/test-gate-dependencies.sh)
      printf '%s' "$GATE_PATH_RE" ;;
    ci/test-claim-drift.sh)
      printf '%s' '^scripts/claim-drift-gate\.sh$|^ci/test-claim-drift\.sh$|^scripts/vendor-blobs-digest\.sh$|^scripts/vendor-audit\.sh$|^ci/test-vendor-audit\.sh$|^tools/local-gates\.sh$|^(CLAUDE|PROJECT|README|PATCHES)\.md$|^NOTICE$|^Cargo\.toml$|^loc-budget\.toml$|^loc-budget\.d/|^patches\.d/|^vendor/MANIFEST\.md$|^docs/|^test-support/|^clippy\.toml$|^crates/chela-providers/src/oauth\.rs$|^crates/chela-tools/src/bash\.rs$' ;;
    ci/test-loc-gate.sh)
      printf '%s' '^scripts/loc-gate\.sh$|^scripts/loc-count\.py$|^ci/test-loc-gate\.sh$|^loc-budget\.toml$|^loc-budget\.d/|^crates/chela-policy/src/lib\.rs$|^crates/chela-rpc/src/lib\.rs$' ;;
    ci/test-vendor-audit.sh)
      printf '%s' '^scripts/vendor-audit\.sh$|^scripts/vendor-blobs-digest\.sh$|^ci/test-vendor-audit\.sh$|^vendor/|^PATCHES\.md$|^patches\.d/|^NOTICE$|^crates/chela-transport/src/|^crates/chela-providers/src/sse\.rs$|^crates/chela-context/src/usage\.rs$' ;;
    ci/test-vendor-ordering-redproof.sh)
      printf '%s' '^scripts/vendor-audit\.sh$|^scripts/vendor-blobs-digest\.sh$|^ci/test-vendor-audit\.sh$|^ci/test-vendor-ordering-redproof\.sh$|^vendor/' ;;
    ci/test-local-gates.sh)
      printf '%s' '^tools/local-gates\.sh$|^ci/test-local-gates\.sh$|^ci/test-gate-dependencies\.sh$|^ci/update-loc-baselines\.sh$|^scripts/loc-gate\.sh$|^scripts/loc-count\.py$|^scripts/ci-target-dir\.sh$|^scripts/ci-test\.sh$|^ci/rust-toolchain\.version$' ;;
    ci/test-ci-target-dir.sh)
      printf '%s' '^scripts/ci-target-dir\.sh$|^ci/test-ci-target-dir\.sh$' ;;
    ci/test-prepush-fast.sh)
      printf '%s' '^tools/prepush-fast\.sh$|^ci/test-prepush-fast\.sh$|^scripts/vendor-audit\.sh$|^scripts/loc-gate\.sh$|^ci/rust-toolchain\.version$|^ci/provision-toolchain\.sh$|^ci/refuse-cargo-config\.sh$' ;;
    ci/test-ci-selftest-scope.sh)
      # It also reads the harness, to assert GATE_PATH_RE is identical in both files.
      printf '%s' "$ALWAYS_RE"'|^ci/test-gate-dependencies\.sh$' ;;
    *) return 1 ;;
  esac
}

is_key() { printf '%s\n' "$KEYS" | grep -qxF -- "$1"; }

die() { echo "::error::ci-selftest-scope: $*" >&2; exit 2; }

# decide <key> <NUL-separated paths file> — prints `RUN <reason>` or `SKIP`.
# Every doubt is RUN: an empty list, an empty record, a path with any byte outside printable
# ASCII, an unterminated last record (still checked), a list the loop cannot open or did not
# read to the end (record count differs from the file's). A regex
# status 2 (the engine rejecting a pattern) is RUN too; the patterns are static and the
# self-test's table exercises every one, so that branch is defence only.
decide() {
  local key=$1 list=$2 own path rc n=0 want
  own=$(triggers "$key") || die "'$key' is not a mapped self-test"
  [ -s "$list" ] || { echo "RUN diff-empty"; return; }
  while IFS= read -r -d '' path || [ -n "$path" ]; do
    n=$((n + 1))
    [ -n "$path" ] || { echo "RUN empty-path"; return; }
    case "$path" in *[![:print:]]*|*[![:ascii:]]*) echo "RUN non-printable-or-non-ascii-path"; return ;; esac
    rc=0; [[ $path =~ $ALWAYS_RE ]] || rc=$?
    [ "$rc" -le 1 ] || { echo "RUN regex-error"; return; }
    [ "$rc" -eq 1 ] || { echo "RUN always-path $path"; return; }
    rc=0; [[ $path =~ $own ]] || rc=$?
    [ "$rc" -le 1 ] || { echo "RUN regex-error"; return; }
    [ "$rc" -eq 1 ] || { echo "RUN trigger-path $path"; return; }
  done <"$list" || { echo "RUN list-unreadable"; return; }
  # Every record was printable ASCII, so one record per line after tr (a last line without a
  # newline is still counted by grep -c '').
  want=$(LC_ALL=C tr '\0' '\n' <"$list" | LC_ALL=C grep -c '') || { echo "RUN list-unreadable"; return; }
  [ "$n" = "$want" ] || { echo "RUN list-short-read read=$n records=$want"; return; }
  echo SKIP
}

# merge_diff <out-file> <err-file> — writes the PR's merge diff (NUL-separated) and returns 0,
# or prints the reason it cannot and returns 1. Mirrors pr_scope in ci/test-gate-dependencies.sh,
# and also requires HEAD to be GITHUB_SHA (the merge commit a pull_request run checks out): a
# checkout of some other 2-parent commit would diff the wrong pair.
merge_diff() {
  local out=$1 err=$2 parents sha
  [ "${GITHUB_ACTIONS:-}" = true ] || { echo "not-actions"; return 1; }
  [ "${GITHUB_EVENT_NAME:-}" = pull_request ] || { echo "event=${GITHUB_EVENT_NAME:-unset}"; return 1; }
  sha=$(git rev-parse HEAD 2>"$err") || { echo "rev-parse-failed: $(head -n1 "$err")"; return 1; }
  [ -n "${GITHUB_SHA:-}" ] && [ "$sha" = "${GITHUB_SHA:-}" ] \
    || { echo "head-not-merge-sha head=$sha GITHUB_SHA=${GITHUB_SHA:-unset}"; return 1; }
  # Parents come from the raw commit object: a shallow checkout hides them from rev-list.
  parents=$(git cat-file commit HEAD 2>/dev/null \
    | awk '/^$/ {exit} /^parent / {n++} END {print n+0}') || parents=""
  [ "$parents" = 2 ] || { echo "not-a-merge parents=${parents:-unknown}"; return 1; }
  if ! git cat-file -e 'HEAD^1^{commit}' 2>/dev/null; then
    # Best effort; the check below decides. Its stderr is kept for the RUN line.
    git fetch --no-tags --quiet --depth=2 origin "$sha" >/dev/null 2>"$err" || true
  fi
  git cat-file -e 'HEAD^1^{commit}' 2>/dev/null || { echo "fetch: $(head -n1 "$err")"; return 1; }
  # -z: no C-quoting. --no-renames: a file moved out of a trigger path still counts.
  # --ignore-submodules=none: a PR's own .gitmodules cannot hide a gitlink change.
  git -c core.quotePath=false diff -z --no-renames --ignore-submodules=none --name-only HEAD^1 HEAD \
    >"$out" 2>"$err" \
    || { echo "diff-failed: $(head -n1 "$err")"; return 1; }
  return 0
}

case "${1:-}" in
  --keys)
    [ $# -eq 1 ] || die "usage: --keys takes no argument"
    printf '%s\n' "$KEYS"
    exit 0 ;;
  --decide)
    [ $# -eq 3 ] || die "usage: --decide <self-test> <paths-file>"
    [ -f "$3" ] && [ -r "$3" ] || die "--decide: '$3' is not a readable file"
    tmp=$(mktemp) || die "mktemp failed"
    trap 'rm -f "$tmp" "$tmp.lines"' EXIT
    # Newline-separated in, NUL-separated to decide(); blank lines carry no path. grep ends
    # its last output line with a newline even when the input's last line has none; exit 1
    # (no line at all) is an empty list.
    rc=0; LC_ALL=C grep -av '^$' -- "$3" >"$tmp.lines" || rc=$?
    [ "$rc" -le 1 ] || die "--decide: cannot read '$3'"
    LC_ALL=C tr '\n' '\0' <"$tmp.lines" >"$tmp" || die "--decide: tr failed"
    decide "$2" "$tmp"
    exit 0 ;;
  "")
    die "usage: ci-selftest-scope.sh [bash|sh] <self-test> [args…]" ;;
esac

# Resolve the key from the command's shape, never from a free search of argv: a gate placed
# in front of a self-test must not inherit that self-test's scoping.
words=("$@")
i=0
skip_interp() { case "${words[$i]:-}" in bash|sh) i=$((i + 1)) ;; esac; }
skip_interp
key=${words[$i]:-}
key=${key#./}
is_key "$key" || die "'${words[$i]:-}' is not a mapped self-test; only gate self-tests run through this wrapper (command: $*)"

diff_file=$(mktemp) || { echo "CI-SELFTEST-SCOPE run: $key (mktemp failed)"; restore_locale; exec -- "$@"; }
err_file=$(mktemp) || { rm -f "$diff_file"; echo "CI-SELFTEST-SCOPE run: $key (mktemp failed)"; restore_locale; exec -- "$@"; }
trap 'rm -f "$diff_file" "$err_file"' EXIT
reason=""
if reason=$(merge_diff "$diff_file" "$err_file"); then
  reason=$(decide "$key" "$diff_file")
else
  reason="RUN $reason"
fi

if [ "$reason" = SKIP ]; then
  # Records are printable ASCII here (decide() checked), so one per line after tr.
  count=$(LC_ALL=C tr '\0' '\n' <"$diff_file" | LC_ALL=C grep -c '') || count='?'
  echo "::notice title=self-test not run on this PR::$key — none of the paths it exercises is among this PR's $count changed file(s). It runs on every push to main, on workflow_dispatch and locally (scripts/ci-selftest-scope.sh)."
  exit 0
fi
rm -f "$diff_file" "$err_file"
trap - EXIT
echo "CI-SELFTEST-SCOPE run: $key (${reason#RUN })"
restore_locale
exec -- "$@"
