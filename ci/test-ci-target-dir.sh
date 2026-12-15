#!/usr/bin/env bash
# Self-test for scripts/ci-target-dir.sh (chela#708): each arm, and every refusal, observed.
# agent-devops#1347 item 2: the CI-arm cap — under/at/over, the trim order, every refusal
# (bad cap values, symlinks, a missing du) — T1-T8 below. chela#925: every ::error:: value is
# one CR-free line and mkdir -p failure is annotated — T12-T16; chela#708 item 3: that failure
# also names the nearest existing ancestor, what it is and its disk usage, and a probe that
# cannot run never changes its exit — T16, T16b-T16e; chela#1026: the walk ends on a relative
# path too and df's whole stderr is shown — T16f, T16g; every control byte is shown
# visibly, xpg_echo cannot split a line, and a control byte in GITHUB_ENV is refused — T17-T19. Sizes use whole 1M files so
# `du -sm`, which rounds the total up, is deterministic on any block size.
set -euo pipefail
cd "$(dirname "$0")/.."
SCRIPT="$PWD/scripts/ci-target-dir.sh"
SCRATCH=$(mktemp -d)
trap 'rm -rf -- "${SCRATCH:?}"' EXIT
FAILS=0
CASES=0
SKIPS=""
fail() { echo "CI-TARGET-DIR-TEST FAIL: $*"; FAILS=$((FAILS + 1)); }
pass() { echo "CI-TARGET-DIR-TEST ok:   $*"; }

# agent-devops#1227: the host PATH minus every dir that holds an sccache. The CI arm exports
# RUSTC_WRAPPER when sccache is on PATH, and the hosts that run this test have it installed,
# so a case that pins GITHUB_ENV or the output exactly must not see it. A case that passes
# its own PATH= still wins (env applies the later assignment).
NOSCCACHE_PATH=""
IFS=: read -r -a host_path_dirs <<<"$PATH"
for d in "${host_path_dirs[@]}"; do
  [ -x "$d/sccache" ] || NOSCCACHE_PATH="${NOSCCACHE_PATH:+$NOSCCACHE_PATH:}$d"
done
if PATH="$NOSCCACHE_PATH" command -v sccache >/dev/null 2>&1; then
  echo "CI-TARGET-DIR-TEST FAIL: sccache still resolves on the stripped PATH ($NOSCCACHE_PATH)"
  exit 1
fi

# run <case> <expected-exit> NAME=value... — a bare environment plus the given variables.
run() {
  local name=$1 want=$2 got=0
  shift 2
  CASES=$((CASES + 1))
  OUT=$(cd "$SCRATCH/checkout" && env -i PATH="$NOSCCACHE_PATH" HOME="$SCRATCH/home" "$@" bash "$SCRIPT" 2>&1) || got=$?
  if [ "$got" -ne "$want" ]; then
    fail "$name: exit $got, expected $want: $OUT"
    return 1
  fi
}
mkdir -p "$SCRATCH/home" "$SCRATCH/checkout"

# CI arm: the per-runner dir is created, exported once, and logged. PATH is pinned to a
# scratch dir without sccache so the case observes the script alone (the sccache export
# has its own dedicated cases below); the host running this test may well have sccache.
mkdir -p "$SCRATCH/bin-no"
for runner in goko-runner-chela goko-runner-chela-2; do
  envf="$SCRATCH/env-$runner"
  : > "$envf"
  if run "ci-$runner" 0 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" PATH="$SCRATCH/bin-no:/usr/bin:/bin"; then
    want="$SCRATCH/home/.cache/chela-ci/$runner/target"
    if [ "$(cat "$envf")" != "CARGO_TARGET_DIR=$want" ]; then fail "ci-$runner: GITHUB_ENV holds '$(cat "$envf")'"
    elif [ ! -d "$want" ]; then fail "ci-$runner: $want was not created"
    elif ! grep -qxF "cargo target dir for runner $runner: $want" <<<"$OUT"; then fail "ci-$runner: log line missing"
    else pass "ci-$runner: own dir $want, exported and logged"; fi
  fi
done
# The two runners never share a dir.
[ "$(cat "$SCRATCH/env-goko-runner-chela")" != "$(cat "$SCRATCH/env-goko-runner-chela-2")" ] &&
  pass "ci-distinct: the two runners get different dirs" || fail "ci-distinct: both runners got the same dir"

# agent-devops#1227: the sccache export. Hermetic — a scratch bin decides presence, so
# the test observes both arms regardless of whether the host running it has sccache.
mkdir -p "$SCRATCH/bin-yes"
printf '#!/bin/sh\nexit 0\n' > "$SCRATCH/bin-yes/sccache" && chmod +x "$SCRATCH/bin-yes/sccache"
envf="$SCRATCH/env-sccache"
: > "$envf"
if run "ci-sccache-yes" 0 GITHUB_ACTIONS=true RUNNER_NAME=goko-runner-chela GITHUB_ENV="$envf" PATH="$SCRATCH/bin-yes:/usr/bin:/bin"; then
  if [ "$(cat "$envf")" = "CARGO_TARGET_DIR=$SCRATCH/home/.cache/chela-ci/goko-runner-chela/target
RUSTC_WRAPPER=sccache" ]; then
    pass "ci-sccache-yes: RUSTC_WRAPPER=sccache exported after the target dir"
  else fail "ci-sccache-yes: GITHUB_ENV holds '$(cat "$envf")'"; fi
fi
envf="$SCRATCH/env-nosccache"
: > "$envf"
if run "ci-sccache-no" 0 GITHUB_ACTIONS=true RUNNER_NAME=goko-runner-chela GITHUB_ENV="$envf" PATH="$SCRATCH/bin-no:/usr/bin:/bin"; then
  if grep -q '^RUSTC_WRAPPER=' "$envf"; then
    fail "ci-sccache-no: RUSTC_WRAPPER exported without sccache: '$(cat "$envf")'"
  elif grep -qxF "sccache not found; compiling without a shared compiler cache" <<<"$OUT"; then
    pass "ci-sccache-no: no RUSTC_WRAPPER, absence logged"
  else fail "ci-sccache-no: absence log line missing: $OUT"; fi
fi
# Refusals must hold with sccache present too — a broken compiler cache cannot become a
# bypass vector through the refusal arms.
envf="$SCRATCH/env-bad"
: > "$envf"
if run "ci-refuse-unsafe-with-sccache" 1 GITHUB_ACTIONS=true RUNNER_NAME='x;rm' GITHUB_ENV="$envf" PATH="$SCRATCH/bin-yes:/usr/bin:/bin"; then
  if [ -s "$envf" ]; then fail "ci-refuse-unsafe-with-sccache: GITHUB_ENV was written"
  else pass "ci-refuse-unsafe-with-sccache: refused before any sccache export"; fi
fi

# CI arm refusals: nothing exported, no dir under .cache.
for bad in '' . .. 'a b' 'x;rm' '../x' 'a/b' "$(printf 'a\nCARGO_TARGET_DIR=/tmp')"; do
  envf="$SCRATCH/env-bad"
  : > "$envf"
  rm -rf -- "${SCRATCH:?}/home/.cache"
  label=$(printf '%q' "$bad")
  if run "ci-refuse-$label" 1 GITHUB_ACTIONS=true RUNNER_NAME="$bad" GITHUB_ENV="$envf"; then
    if [ -s "$envf" ]; then fail "ci-refuse-$label: GITHUB_ENV was written"
    elif [ -e "$SCRATCH/home/.cache" ]; then fail "ci-refuse-$label: a dir was created"
    elif [ "$(grep -c '' <<<"$OUT")" -ne 1 ] || [[ "$OUT" != '::error::'* ]] || [[ "$OUT" == *$'\r'* ]]; then
      fail "ci-refuse-$label: the refusal is not one CR-free ::error:: line (chela#925): $OUT"
    else pass "ci-refuse-$label: refused, nothing exported, one ::error:: line"; fi
  fi
done
if run "ci-refuse-unset-runner" 1 GITHUB_ACTIONS=true GITHUB_ENV="$SCRATCH/env-bad"; then
  pass "ci-refuse-unset-runner: RUNNER_NAME unset is refused"
fi
if run "ci-refuse-no-github-env" 1 GITHUB_ACTIONS=true RUNNER_NAME=goko-runner-chela; then
  pass "ci-refuse-no-github-env: GITHUB_ENV unset is refused"
fi

# CI-HOSTED: the GitHub-hosted arm (RUNNER_ENVIRONMENT=github-hosted). The VM is fresh and
# single-use, so the dir is $RUNNER_TEMP/target: outside the workspace (the claim-drift gate
# scans every top-level entry of the checkout), no per-runner cache, no cap. A hosted
# RUNNER_NAME has spaces ("GitHub Actions 2") and is not used. Every refusal exports nothing.
mkdir -p "$SCRATCH/runner-temp" "$SCRATCH/workspace"
hosted() { # hosted <case> <expected-exit> NAME=value... — the hosted runner's variables plus these
  local name=$1 want=$2
  shift 2
  rm -rf -- "${SCRATCH:?}/home/.cache"
  run "$name" "$want" GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
    RUNNER_NAME='GitHub Actions 2' GITHUB_WORKSPACE="$SCRATCH/workspace" "$@"
}
envf="$SCRATCH/env-hosted"
: > "$envf"
if hosted hosted-ok 0 RUNNER_TEMP="$SCRATCH/runner-temp" GITHUB_ENV="$envf" PATH="$SCRATCH/bin-yes:/usr/bin:/bin"; then
  if [ "$(cat "$envf")" != "CARGO_TARGET_DIR=$SCRATCH/runner-temp/target" ]; then fail "hosted-ok: GITHUB_ENV holds '$(cat "$envf")'"
  elif [ ! -d "$SCRATCH/runner-temp/target" ]; then fail "hosted-ok: the dir was not created"
  elif [ -e "$SCRATCH/home/.cache" ]; then fail "hosted-ok: the self-hosted cache dir was created"
  elif ! grep -qxF "cargo target dir (GitHub-hosted runner): $SCRATCH/runner-temp/target" <<<"$OUT"; then fail "hosted-ok: log line missing: $OUT"
  else pass "hosted-ok: \$RUNNER_TEMP/target, exported alone (no sccache), logged"; fi
fi
# Each refusal: exit 1, one CR-free ::error:: line, nothing exported, nothing created.
hosted_refused() { # hosted_refused <case> NAME=value...
  local name=$1
  shift
  envf="$SCRATCH/env-hosted-bad"
  : > "$envf"
  [ -L "$SCRATCH/runner-temp/target" ] || rm -rf -- "${SCRATCH:?}/runner-temp/target"
  if hosted "$name" 1 GITHUB_ENV="$envf" "$@"; then
    if [ -s "$envf" ]; then fail "$name: GITHUB_ENV was written"
    elif [ -e "$SCRATCH/runner-temp/target" ] && [ ! -L "$SCRATCH/runner-temp/target" ]; then fail "$name: a dir was created"
    elif [ -e "$SCRATCH/home/.cache" ]; then fail "$name: the self-hosted cache dir was created"
    elif [ "$(grep -c '' <<<"$OUT")" -ne 1 ] || [[ "$OUT" != '::error::'* ]] || [[ "$OUT" == *$'\r'* ]]; then
      fail "$name: the refusal is not one CR-free ::error:: line: $OUT"
    else pass "$name: refused, nothing exported, one ::error:: line"; fi
  fi
}
hosted_refused hosted-refuse-no-runner-temp
hosted_refused hosted-refuse-relative-runner-temp RUNNER_TEMP=runner-temp
hosted_refused hosted-refuse-control-runner-temp RUNNER_TEMP="$SCRATCH/runner-temp"$'\n''::notice::forged'
hosted_refused hosted-refuse-in-workspace RUNNER_TEMP="$SCRATCH/workspace/tmp"
hosted_refused hosted-refuse-is-workspace RUNNER_TEMP="$SCRATCH/workspace"
hosted_refused hosted-refuse-no-workspace RUNNER_TEMP="$SCRATCH/runner-temp" GITHUB_WORKSPACE=
ln -s "$SCRATCH/workspace" "$SCRATCH/runner-temp/target"
hosted_refused hosted-refuse-symlink RUNNER_TEMP="$SCRATCH/runner-temp"
rm -f -- "$SCRATCH/runner-temp/target"
if hosted hosted-refuse-no-github-env 1 RUNNER_TEMP="$SCRATCH/runner-temp"; then
  if [ -e "$SCRATCH/runner-temp/target" ]; then fail "hosted-refuse-no-github-env: a dir was created"
  else pass "hosted-refuse-no-github-env: GITHUB_ENV unset is refused"; fi
fi
# Only the exact value github-hosted selects the hosted arm: anything else is the self-hosted
# arm, whose RUNNER_NAME check still refuses a name with spaces.
envf="$SCRATCH/env-hosted-bad"
: > "$envf"
if run hosted-not-exact 1 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=self-hosted RUNNER_NAME='GitHub Actions 2' \
  RUNNER_TEMP="$SCRATCH/runner-temp" GITHUB_WORKSPACE="$SCRATCH/workspace" GITHUB_ENV="$envf"; then
  if [ -s "$envf" ]; then fail "hosted-not-exact: GITHUB_ENV was written"
  elif ! grep -q "RUNNER_NAME 'GitHub Actions 2' is empty or unsafe" <<<"$OUT"; then fail "hosted-not-exact: wrong refusal: $OUT"
  else pass "hosted-not-exact: RUNNER_ENVIRONMENT=self-hosted keeps the per-runner arm"; fi
fi
# Outside GitHub Actions the hosted marker means nothing: the local arm.
if run hosted-local 0 RUNNER_ENVIRONMENT=github-hosted RUNNER_TEMP="$SCRATCH/runner-temp"; then
  if grep -q 'local run' <<<"$OUT" && [ ! -e "$SCRATCH/runner-temp/target" ]; then pass "hosted-local: no GITHUB_ACTIONS=true -> local arm"
  else fail "hosted-local: wrong arm: $OUT"; fi
fi

# Local arm: no CARGO_TARGET_DIR — the checkout's own target/, nothing exported or created.
rm -rf -- "${SCRATCH:?}/home/.cache"
if run "local" 0; then
  if ! grep -qxF "cargo target dir (local run, this checkout): $SCRATCH/checkout/target" <<<"$OUT"; then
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
  if grep -q 'local run' <<<"$OUT"; then pass "local-not-true: GITHUB_ACTIONS=false takes the local arm"
  else fail "local-not-true: wrong arm: $OUT"; fi
fi

# --- agent-devops#1347 item 2: the cap on the CI arm -------------------------
# Each case rebuilds a fresh $HOME/.cache/chela-ci/$RUNNER/target under SCRATCH. One
# helper builds exactly-1M files: du -sm rounds the TOTAL up, so with 1M files and >=1M
# margins the observed MB is the same on 4K and 64K filesystems alike.
mfile() { head -c 1048576 /dev/zero > "$1"; }
fresh_cap_case() { # fresh home + empty GITHUB_ENV; sets runner/dir/envf
  rm -rf -- "${SCRATCH:?}/home/.cache"
  envf="$SCRATCH/env-cap"; : > "$envf"
  runner=goko-runner-chela
  dir="$SCRATCH/home/.cache/chela-ci/$runner/target"
}

# T1: under the cap — nothing removed; the log states the size and the cap.
fresh_cap_case
mkdir -p "$dir/debug/deps"; mfile "$dir/debug/deps/a"
if run cap-T1-under 0 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" CHELA_CI_TARGET_CAP_MB=5; then
  if ! grep -qF 'cargo target dir for runner goko-runner-chela: 2M (cap 5M)' <<<"$OUT"; then
    fail "cap-T1: size-and-cap log line missing: $OUT"
  elif [ ! -f "$dir/debug/deps/a" ]; then
    fail "cap-T1: a file was removed under the cap"
  else pass "cap-T1: 2M under cap 5M — untouched, size and cap logged"; fi
fi

# T2: over the cap, and incremental/ alone brings it under — deps/ is kept.
fresh_cap_case
mkdir -p "$dir/debug/incremental" "$dir/debug/deps" "$dir/release/incremental"
for f in f1 f2 f3; do mfile "$dir/debug/incremental/$f"; done
mfile "$dir/release/incremental/r1"
for f in a b c; do mfile "$dir/debug/deps/$f"; done
if run cap-T2-incremental 0 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" CHELA_CI_TARGET_CAP_MB=5; then
  if [ -e "$dir/debug/incremental" ] || [ -e "$dir/release/incremental" ]; then
    fail "cap-T2: incremental dirs were not removed"
  elif [ ! -f "$dir/debug/deps/a" ]; then
    fail "cap-T2: deps/ was removed"
  elif ! grep -qF '8M > cap 5M; removed incremental -> 4M' <<<"$OUT"; then
    fail "cap-T2: trim log line missing: $OUT"
  elif ! grep -q '^CARGO_TARGET_DIR=' "$envf"; then
    fail "cap-T2: GITHUB_ENV was not written"
  else pass "cap-T2: 8M -> 4M via incremental, deps/ kept, exported"; fi
fi

# T3: over the cap with nothing incremental to drop — the dir is emptied but stays a dir,
# and the export still happens (a cold build, not a broken job).
fresh_cap_case
mkdir -p "$dir/debug/deps"
for i in 1 2 3 4 5 6 7; do mfile "$dir/debug/deps/a$i"; done
if run cap-T3-emptied 0 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" CHELA_CI_TARGET_CAP_MB=5; then
  if [ ! -d "$dir" ]; then
    fail "cap-T3: the target dir itself was removed"
  elif [ -n "$(find "$dir" -mindepth 1 -print -quit)" ]; then
    fail "cap-T3: the dir was not emptied"
  elif ! grep -qF '8M > cap 5M; emptied -> 1M' <<<"$OUT"; then
    fail "cap-T3: emptied log line missing: $OUT"
  elif ! grep -q '^CARGO_TARGET_DIR=' "$envf"; then
    fail "cap-T3: GITHUB_ENV was not written"
  else pass "cap-T3: 8M -> emptied (dir kept), exported"; fi
fi

# T4: exactly at the cap — the comparison is `>`, so the dir is untouched.
fresh_cap_case
mkdir -p "$dir/debug/deps"
for i in 1 2 3; do mfile "$dir/debug/deps/a$i"; done
if run cap-T4-at-cap 0 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" CHELA_CI_TARGET_CAP_MB=4; then
  if [ ! -f "$dir/debug/deps/a1" ]; then
    fail "cap-T4: a dir at exactly the cap was trimmed"
  elif ! grep -qF 'cargo target dir for runner goko-runner-chela: 4M (cap 4M)' <<<"$OUT"; then
    fail "cap-T4: size-and-cap log line missing: $OUT"
  else pass "cap-T4: 4M at cap 4M — untouched (> comparison)"; fi
fi

# T5: a cap that is not 1..9999999 MB — 0, abc, -5, empty — fails the job and removes
# nothing. Set-but-empty is a typo, not "use the default": the default must come from the
# variable being UNSET, which the next case pins at 16384.
for bad in 0 abc -5 ''; do
  fresh_cap_case
  mkdir -p "$dir/debug/deps"; mfile "$dir/debug/deps/a"
  label=$(printf '%q' "$bad")
  if run "cap-T5-bad-$label" 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" CHELA_CI_TARGET_CAP_MB="$bad"; then
    if [ ! -f "$dir/debug/deps/a" ]; then
      fail "cap-T5-bad-$label: a file was removed despite refusing the cap"
    elif [ -s "$envf" ]; then
      fail "cap-T5-bad-$label: GITHUB_ENV was written despite refusing the cap"
    elif ! grep -q '::error::' <<<"$OUT"; then
      fail "cap-T5-bad-$label: no ::error:: annotation: $OUT"
    else pass "cap-T5-bad-$label: refused, nothing removed"; fi
  fi
done
fresh_cap_case
mkdir -p "$dir/debug/deps"; mfile "$dir/debug/deps/a"
if run cap-T5-unset-default 0 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf"; then
  if ! grep -qF 'cap 16384M' <<<"$OUT"; then
    fail "cap-T5-unset: default cap not logged: $OUT"
  elif [ ! -f "$dir/debug/deps/a" ]; then
    fail "cap-T5-unset: a file was removed under the default cap"
  elif [ "$(cat "$envf")" != "CARGO_TARGET_DIR=$dir" ]; then
    fail "cap-T5-unset: GITHUB_ENV is not exactly one export of $dir: '$(cat "$envf")'"
  else pass "cap-T5-unset: unset CHELA_CI_TARGET_CAP_MB means the 16384 default, nothing removed, one export"; fi
fi

# T6: a symlink at the target dir or its parent is refused — never rm through a link.
fresh_cap_case
mkdir -p "$SCRATCH/real-target/debug/deps"; mfile "$SCRATCH/real-target/debug/deps/a"
mkdir -p "$(dirname "$dir")"; ln -s "$SCRATCH/real-target" "$dir"
if run cap-T6-dir-symlink 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf"; then
  if [ ! -f "$SCRATCH/real-target/debug/deps/a" ]; then
    fail "cap-T6-dir-symlink: the link target was modified"
  elif [ ! -L "$dir" ]; then
    fail "cap-T6-dir-symlink: the symlink did not survive"
  else pass "cap-T6-dir-symlink: refused, link target untouched"; fi
fi
fresh_cap_case
mkdir -p "$SCRATCH/real-parent/target"; mfile "$SCRATCH/real-parent/target/keep"
mkdir -p "$SCRATCH/home/.cache/chela-ci"; ln -s "$SCRATCH/real-parent" "$SCRATCH/home/.cache/chela-ci/$runner"
if run cap-T6-parent-symlink 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf"; then
  if [ ! -f "$SCRATCH/real-parent/target/keep" ]; then
    fail "cap-T6-parent-symlink: the link target was modified"
  elif [ ! -L "$SCRATCH/home/.cache/chela-ci/$runner" ]; then
    fail "cap-T6-parent-symlink: the symlink did not survive"
  else pass "cap-T6-parent-symlink: refused, link target untouched"; fi
fi

# T7: du itself is unavailable — the job continues (a size probe must not fail the build),
# the skip is a ::warning:: in the log, and nothing is removed. The cap is set below what
# the tree measures, so this only passes because the size is unknown.
fresh_cap_case
mkdir -p "$dir/debug/deps"; mfile "$dir/debug/deps/a"
DUSHIM="$SCRATCH/du-shim"; mkdir -p "$DUSHIM"
printf '#!/bin/sh\necho "du: simulated unavailable" >&2\nexit 1\n' > "$DUSHIM/du"; chmod +x "$DUSHIM/du"
if run cap-T7-du-missing 0 PATH="$DUSHIM:$PATH" GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" CHELA_CI_TARGET_CAP_MB=1; then
  if ! grep -q '::warning::' <<<"$OUT"; then
    fail "cap-T7: no ::warning:: for the unknown size: $OUT"
  elif [ ! -f "$dir/debug/deps/a" ]; then
    fail "cap-T7: a file was removed despite the unknown size"
  elif ! grep -q '^CARGO_TARGET_DIR=' "$envf"; then
    fail "cap-T7: GITHUB_ENV was not written"
  else pass "cap-T7: du missing -> warning, nothing removed, exported"; fi
fi

# T8: the #708 cases above (both runners, the refusals, the local arm) are this same file's
# earlier cases — they keep running unchanged in the same invocation.

# --- review R1 fixes: deeper symlink levels, du exit codes, no-op logs -------------
# T6c: a symlink at target/debug (a level the trim rm traverses) is refused and the
# link target is untouched — the R1 High finding's regression case.
fresh_cap_case
mkdir -p "$SCRATCH/victim/incremental"; mfile "$SCRATCH/victim/incremental/keep"
mkdir -p "$dir"; ln -s "$SCRATCH/victim" "$dir/debug"
for i in 1 2 3; do mfile "$dir/root$i"; done
if run cap-T6c-debug-symlink 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf"; then
  if [ ! -f "$SCRATCH/victim/incremental/keep" ]; then
    fail "cap-T6c: the trim removed files through the target/debug symlink"
  elif [ ! -L "$dir/debug" ]; then
    fail "cap-T6c: the symlink did not survive"
  elif [ ! -e "$dir/root1" ]; then
    fail "cap-T6c: the refusal must come before any removal, but content was trimmed"
  else pass "cap-T6c: target/debug symlink refused before any removal, victim untouched"; fi
fi

# T6d: $HOME/.cache itself is a link — refused, nothing created through it.
fresh_cap_case
mkdir -p "$SCRATCH/realcache"; mfile "$SCRATCH/realcache/keep"
ln -s "$SCRATCH/realcache" "$SCRATCH/home/.cache"
if run cap-T6d-cache-symlink 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf"; then
  if [ -e "$SCRATCH/realcache/chela-ci" ]; then
    fail "cap-T6d: a dir was created through the ~/.cache symlink"
  elif [ ! -L "$SCRATCH/home/.cache" ]; then
    fail "cap-T6d: the symlink did not survive"
  else pass "cap-T6d: ~/.cache symlink refused before mkdir, nothing created through it"; fi
fi

# T6e: the parent-level symlink refusal now comes BEFORE mkdir -p — the runner-level link
# creates no target/ inside the link target.
fresh_cap_case
mkdir -p "$SCRATCH/real-parent-e"   # unique: T6's own case already made real-parent/target
mkdir -p "$SCRATCH/home/.cache/chela-ci"; ln -s "$SCRATCH/real-parent-e" "$SCRATCH/home/.cache/chela-ci/$runner"
if run cap-T6e-parent-before-mkdir 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf"; then
  if [ -e "$SCRATCH/real-parent-e/target" ]; then
    fail "cap-T6e: mkdir ran through the runner-level symlink before the refusal"
  else pass "cap-T6e: runner-level symlink refused before mkdir -p"; fi
fi

# T9: du exits 1 with a numeric stdout (unreadable subdir) — the size is NOT trusted:
# a ::warning:: names the exit code, nothing is removed, the export still happens.
fresh_cap_case
mkdir -p "$dir/debug/deps" "$dir/lockdir"
for i in 1 2 3; do mfile "$dir/debug/deps/a$i"; done
chmod 000 "$dir/lockdir"
t9_ran=0
run cap-T9-du-partial 0 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" CHELA_CI_TARGET_CAP_MB=1 && t9_ran=1
# Restored on every branch (chela#925): a mismatched exit used to leave lockdir at 000.
chmod 755 "$dir/lockdir"
if [ "$t9_ran" -eq 1 ]; then
  if ! grep -qF '::warning::cargo target dir for runner goko-runner-chela: size unknown (du exit 1' <<<"$OUT"; then
    fail "cap-T9: the du-exit-1 warning with exit code is missing: $OUT"
  elif [ ! -f "$dir/debug/deps/a1" ]; then
    fail "cap-T9: content was removed on an untrusted measurement"
  elif ! grep -q '^CARGO_TARGET_DIR=' "$envf"; then
    fail "cap-T9: GITHUB_ENV was not written"
  else pass "cap-T9: du rc=1 + numeric stdout -> warning (exit named), nothing removed, exported"; fi
fi

# T10: over the cap with NO incremental dirs — no "removed incremental" line is logged
# (the rm was a no-op), and the dir is emptied directly.
fresh_cap_case
mkdir -p "$dir/debug/deps"
for i in 1 2 3; do mfile "$dir/debug/deps/a$i"; done
if run cap-T10-no-incremental 0 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" CHELA_CI_TARGET_CAP_MB=1; then
  if grep -q 'removed incremental' <<<"$OUT"; then
    fail "cap-T10: a no-op trim logged 'removed incremental': $OUT"
  elif ! grep -qF '4M > cap 1M; emptied -> 1M' <<<"$OUT"; then
    fail "cap-T10: the emptied log line is missing: $OUT"
  elif [ -n "$(find "$dir" -mindepth 1 -print -quit)" ]; then
    fail "cap-T10: the dir was not emptied"
  else pass "cap-T10: no-op stage (a) logs nothing false; emptied directly"; fi
fi

# T11: a ::warning:: reason carrying a CR (or multiline du output) stays on one log line.
fresh_cap_case
mkdir -p "$dir/debug/deps"; mfile "$dir/debug/deps/a"
DUSHIM="$SCRATCH/du-shim2"; mkdir -p "$DUSHIM"
printf '#!/bin/sh\nprintf "line1\\r\\nline2\\n" >&2\nexit 1\n' > "$DUSHIM/du"; chmod +x "$DUSHIM/du"
if run cap-T11-warning-single-line 0 PATH="$DUSHIM:$PATH" GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" CHELA_CI_TARGET_CAP_MB=1; then
  WLINE=$(grep '::warning::' <<<"$OUT" | head -n1)
  if [ "$(grep -c '::warning::' <<<"$OUT")" -ne 1 ]; then
    fail "cap-T11: warning not exactly one line: $OUT"
  elif [[ "$WLINE" == *$'\r'* ]]; then
    fail "cap-T11: CR not stripped from the warning: $WLINE"
  else pass "cap-T11: multiline du failure -> single CR-free warning line"; fi
fi

# --- chela#925: values in ::error:: lines are one line, CR-free; mkdir has its annotation ---
# one_error_line <case> — OUT holds exactly one line, it is an ::error:: line, no CR, and no
# other workflow command was forged.
one_error_line() {
  if [ "$(grep -c '' <<<"$OUT")" -ne 1 ]; then fail "$1: not exactly one output line: $OUT"; return 1; fi
  if [[ "$OUT" != '::error::'* ]]; then fail "$1: not an ::error:: line: $OUT"; return 1; fi
  if [[ "$OUT" == *$'\r'* ]]; then fail "$1: CR in the annotation: $OUT"; return 1; fi
}

# T12: a cap carrying LF + a forged ::add-mask:: stays inside the one ::error:: line.
fresh_cap_case
mkdir -p "$dir/debug/deps"; mfile "$dir/debug/deps/a"
if run cap-T12-cap-lf 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" CHELA_CI_TARGET_CAP_MB=$'5\n::add-mask::x'; then
  if one_error_line cap-T12; then
    if ! grep -qF "CHELA_CI_TARGET_CAP_MB '5\\n::add-mask::x'" <<<"$OUT"; then
      fail "cap-T12: the LF is not shown as a visible \\n: $OUT"
    elif [ -s "$envf" ] || [ ! -f "$dir/debug/deps/a" ]; then
      fail "cap-T12: exported or removed despite refusing the cap"
    else pass "cap-T12: LF in the cap -> one ::error:: line, no forged command"; fi
  fi
fi

# T13: a cap carrying CR (would overwrite the line in a terminal) is shown as \r.
fresh_cap_case
if run cap-T13-cap-cr 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" CHELA_CI_TARGET_CAP_MB=$'5\r6'; then
  if one_error_line cap-T13; then
    if grep -qF "CHELA_CI_TARGET_CAP_MB '5\\r6'" <<<"$OUT"; then
      pass "cap-T13: CR in the cap -> visible \\r on one ::error:: line"
    else fail "cap-T13: the CR is not shown as a visible \\r: $OUT"; fi
  fi
fi

# T14: a HOME carrying LF (every path the script echoes or exports is built from it) is
# refused before anything is created or exported, on one ::error:: line.
H14="$SCRATCH/home14"$'\n''::warning::forged'
mkdir -p "$H14"
envf14="$SCRATCH/env-t14"; : > "$envf14"
CASES=$((CASES + 1)); got=0
OUT=$(cd "$SCRATCH/checkout" && env -i PATH="$PATH" HOME="$H14" GITHUB_ACTIONS=true RUNNER_NAME=goko-runner-chela GITHUB_ENV="$envf14" bash "$SCRIPT" 2>&1) || got=$?
if [ "$got" -ne 1 ]; then fail "cap-T14-home-lf: exit $got, expected 1: $OUT"
elif one_error_line cap-T14; then
  if [ -s "$envf14" ]; then fail "cap-T14: GITHUB_ENV was written"
  elif [ -e "$H14/.cache" ]; then fail "cap-T14: a dir was created under the LF HOME"
  elif ! grep -qF 'home14\n::warning::forged' <<<"$OUT"; then fail "cap-T14: the LF is not shown as \\n: $OUT"
  else pass "cap-T14: LF in HOME refused, nothing created or exported, one ::error:: line"; fi
fi

# T15: the local arm's inherited CARGO_TARGET_DIR carrying LF + a forged ::warning:: stays on
# the one ::error:: line.
if run local-T15-cargo-target-dir-lf 1 CARGO_TARGET_DIR=$'/x\n::warning::forged'; then
  if one_error_line local-T15; then
    if grep -qF '(/x\n::warning::forged)' <<<"$OUT"; then
      pass "local-T15: LF in CARGO_TARGET_DIR -> one ::error:: line, no forged command"
    else fail "local-T15: the LF is not shown as \\n: $OUT"; fi
  fi
fi

# T16: mkdir -p of the target dir fails (chela-ci is a regular file, not a link) — an
# ::error:: annotation, exit 1, nothing exported.
fresh_cap_case
mkdir -p "$SCRATCH/home/.cache"; : > "$SCRATCH/home/.cache/chela-ci"
if run cap-T16-mkdir-fails 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf"; then
  if ! grep -qF "::error::could not create $dir;" <<<"$OUT"; then
    fail "cap-T16: no ::error:: annotation for the mkdir failure: $OUT"
  elif [ -s "$envf" ]; then fail "cap-T16: GITHUB_ENV was written despite the mkdir failure"
  else pass "cap-T16: mkdir -p failure -> ::error::, exit 1, nothing exported"; fi
  # chela#708 item 3: the failure says why — the nearest existing ancestor, what it is, and
  # the disk it is on — on plain lines, so the ::error:: stays the one annotation.
  if [ "$(grep -c '^::' <<<"$OUT")" -ne 1 ]; then
    fail "cap-T16-diag: the diagnostics added an annotation line: $OUT"
  elif ! grep -qxF "mkdir diagnostics: nearest existing ancestor $SCRATCH/home/.cache/chela-ci: exists, not a directory" <<<"$OUT"; then
    fail "cap-T16-diag: the nearest existing ancestor is not named as a non-directory: $OUT"
  elif ! grep -qE "^mkdir diagnostics: disk for $SCRATCH/home/.cache/chela-ci: (.*[0-9]+%.*|df unavailable \(exit [0-9]+\)(: .+)?)$" <<<"$OUT"; then
    fail "cap-T16-diag: no disk usage line (or explicit df unavailable): $OUT"
  else pass "cap-T16-diag: mkdir failure names the non-directory ancestor and its disk usage, one annotation"; fi
fi

# T16b: an existing but unwritable ancestor is named as such (skipped as root, where -w is
# always true, so the case would assert nothing).
if [ "$(id -u)" -ne 0 ]; then
  fresh_cap_case
  mkdir -p "$SCRATCH/home/.cache"; chmod 555 "$SCRATCH/home/.cache"
  if run cap-T16b-unwritable 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf"; then
    if ! grep -qxF "mkdir diagnostics: nearest existing ancestor $SCRATCH/home/.cache: directory, not writable" <<<"$OUT"; then
      fail "cap-T16b: the unwritable ancestor is not named: $OUT"
    elif [ -s "$envf" ]; then fail "cap-T16b: GITHUB_ENV was written despite the mkdir failure"
    else pass "cap-T16b: unwritable ancestor named, exit 1, nothing exported"; fi
  fi
  chmod 755 "$SCRATCH/home/.cache"
  # T16d: an ancestor without the search (x) bit is named as not searchable, not as a
  # writable directory (mkdir fails with EACCES while -d and -w both hold).
  fresh_cap_case
  mkdir -p "$SCRATCH/home/.cache"; chmod 600 "$SCRATCH/home/.cache"
  if run cap-T16d-unsearchable 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf"; then
    if ! grep -qxF "mkdir diagnostics: nearest existing ancestor $SCRATCH/home/.cache: directory, not searchable" <<<"$OUT"; then
      fail "cap-T16d: the unsearchable ancestor is not named as such: $OUT"
    elif [ "$(grep -c '^::' <<<"$OUT")" -ne 1 ]; then fail "cap-T16d: not exactly one annotation line: $OUT"
    elif [ -s "$envf" ]; then fail "cap-T16d: GITHUB_ENV was written despite the mkdir failure"
    else pass "cap-T16d: unsearchable ancestor named, exit 1, nothing exported"; fi
  fi
  chmod 755 "$SCRATCH/home/.cache"
else
  SKIPS="$SKIPS cap-T16b cap-T16d"
  echo "CI-TARGET-DIR-TEST skip: cap-T16b, cap-T16d (running as root: permission bits do not bind)"
fi

# T16c: a diagnostic probe that cannot run never changes the mkdir-failure exit. With every
# PATH command except dirname available, the script still exits exactly 1 with one ::error::
# line and nothing exported (chela#708 item 3; Codex AC r1 finding 1: exit was 127).
fresh_cap_case
mkdir -p "$SCRATCH/home/.cache"; : > "$SCRATCH/home/.cache/chela-ci"
nodn="$SCRATCH/no-dirname-bin"; mkdir -p "$nodn"
IFS=: read -r -a path_dirs <<<"$PATH"
for d in "${path_dirs[@]}"; do
  [ -d "$d" ] || continue
  for f in "$d"/*; do
    b=${f##*/}
    [ "$b" = dirname ] && continue
    [ -x "$f" ] && [ ! -e "$nodn/$b" ] && ln -s "$f" "$nodn/$b"
  done
done
if [ -e "$nodn/dirname" ]; then fail "cap-T16c: fixture still has dirname"
elif run cap-T16c-no-dirname 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" PATH="$nodn"; then
  if [ "$(grep -c '^::' <<<"$OUT")" -ne 1 ] || ! grep -qF "::error::could not create $dir;" <<<"$OUT"; then
    fail "cap-T16c: not exactly the one mkdir ::error:: line: $OUT"
  elif [ -s "$envf" ]; then fail "cap-T16c: GITHUB_ENV was written despite the mkdir failure"
  else pass "cap-T16c: no dirname on PATH -> still exit 1, one ::error::, nothing exported"; fi
fi

# T16e: a failing df keeps the exit at 1 and its own message is shown, not just its exit code.
fresh_cap_case
mkdir -p "$SCRATCH/home/.cache"; : > "$SCRATCH/home/.cache/chela-ci"
rm -f -- "$nodn/df"
printf '%s\n' '#!/bin/sh' 'echo "df: stale file handle" >&2' 'exit 9' > "$nodn/df"; chmod 755 "$nodn/df"
if run cap-T16e-df-fails 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" PATH="$nodn"; then
  if ! grep -qxF "mkdir diagnostics: disk for $SCRATCH/home/.cache/chela-ci: df unavailable (exit 9): df: stale file handle" <<<"$OUT"; then
    fail "cap-T16e: df's own error is not shown: $OUT"
  elif [ "$(grep -c '^::' <<<"$OUT")" -ne 1 ]; then fail "cap-T16e: not exactly one annotation line: $OUT"
  elif [ -s "$envf" ]; then fail "cap-T16e: GITHUB_ENV was written despite the mkdir failure"
  else pass "cap-T16e: df failure shows its message, exit 1, nothing exported"; fi
fi

# --- chela#925 AC r1: every control byte is neutralised, echo options cannot undo it ------
# HOSTILE carries ESC (a CSI colour), BEL, U+009B (the one-byte C1 CSI), DEL and Thai; the
# annotation must carry SAFE — each control visible, the Thai byte for byte.
HOSTILE=$'\e[31m\a\xc2\x9b\x7f''โควต้า'
SAFE='\x1b[31m\x07\u009b\x7fโควต้า'
# exact_line <case> <want> — OUT is exactly the one line <want>, compared byte for byte.
exact_line() {
  if [ "$OUT" = "$2" ]; then pass "$1: exact bytes, every control visible, Thai kept"
  else fail "$1: got $(printf '%q' "$OUT"), want $(printf '%q' "$2")"; fi
}

# T16g (chela#1026 item 2): df's whole stderr is shown, not its first line only — on the one
# diagnostics line, CR, LF and ESC visible, and a `::warning::` inside it never starts a line.
fresh_cap_case
mkdir -p "$SCRATCH/home/.cache"; : > "$SCRATCH/home/.cache/chela-ci"
rm -f -- "$nodn/df"
printf '%s\n' '#!/bin/sh' 'printf "df: first line\r\n\033[31msecond line\n::warning::forged\n" >&2' 'exit 9' > "$nodn/df"; chmod 755 "$nodn/df"
if run cap-T16g-df-multiline 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" PATH="$nodn"; then
  if ! grep -qxF "mkdir diagnostics: disk for $SCRATCH/home/.cache/chela-ci: df unavailable (exit 9): df: first line\r\n\x1b[31msecond line\n::warning::forged" <<<"$OUT"; then
    fail "cap-T16g: df's multi-line error is not shown whole on one escaped line: $OUT"
  elif [ "$(grep -c '^::' <<<"$OUT")" -ne 1 ]; then fail "cap-T16g: not exactly one annotation line: $OUT"
  elif [[ "$OUT" == *$'\r'* ]] || [[ "$OUT" == *$'\033'* ]]; then fail "cap-T16g: a raw CR or ESC reached the log: $OUT"
  elif [ -s "$envf" ]; then fail "cap-T16g: GITHUB_ENV was written despite the mkdir failure"
  else pass "cap-T16g: multi-line df stderr shown whole on one line, CR/LF/ESC visible, one annotation"; fi
fi
rm -f -- "$nodn/df"

# T16f (chela#1026 item 1): a relative HOME that does not exist, from a cwd nothing can be
# created in. The parent walk reaches a path with no slash left; it must stop there (at `.`)
# instead of looping. The script runs under a watchdog: a hang is a failure, not a stuck job.
# Skipped as root, where mkdir in a mode-0555 directory succeeds.
if [ "$(id -u)" -ne 0 ]; then
  fresh_cap_case
  ro="$SCRATCH/ro-cwd"; mkdir -p "$ro"; chmod 555 "$ro"
  CASES=$((CASES + 1))
  (cd "$ro" && exec env -i PATH="$PATH" HOME=relative-missing GITHUB_ACTIONS=true \
    RUNNER_NAME="$runner" GITHUB_ENV="$envf" bash "$SCRIPT") > "$SCRATCH/t16f.out" 2>&1 &
  t16f_pid=$!
  (sleep 20; kill -9 "$t16f_pid" 2>/dev/null) > /dev/null 2>&1 &
  t16f_dog=$!
  t16f_rc=0; wait "$t16f_pid" 2>/dev/null || t16f_rc=$?
  kill "$t16f_dog" 2>/dev/null || true; wait "$t16f_dog" 2>/dev/null || true
  OUT=$(cat "$SCRATCH/t16f.out")
  chmod 755 "$ro"
  if [ "$t16f_rc" -ne 1 ]; then
    fail "cap-T16f: exit $t16f_rc, expected 1 (137 = killed by the 20s watchdog: the parent walk hung): $OUT"
  elif [ "$(grep -c '^::' <<<"$OUT")" -ne 1 ] || ! grep -qxF "::error::could not create relative-missing/.cache/chela-ci/$runner/target; the cargo target dir cannot be used" <<<"$OUT"; then
    fail "cap-T16f: not exactly the one mkdir ::error:: line: $OUT"
  elif ! grep -qxF "mkdir diagnostics: nearest existing ancestor .: directory, not writable" <<<"$OUT"; then
    fail "cap-T16f: the walk did not end at the current directory: $OUT"
  elif [ -s "$envf" ]; then fail "cap-T16f: GITHUB_ENV was written despite the mkdir failure"
  else pass "cap-T16f: relative missing HOME -> one ::error::, exit 1, no hang, nothing exported"; fi
else
  SKIPS="$SKIPS cap-T16f"
  echo "CI-TARGET-DIR-TEST skip: cap-T16f (running as root: mkdir in a mode-0555 directory succeeds)"
fi

# T17: the hostile value in each named variable, one case per variable.
fresh_cap_case
if run cap-T17-cap 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf" CHELA_CI_TARGET_CAP_MB="$HOSTILE"; then
  exact_line cap-T17-cap "::error::CHELA_CI_TARGET_CAP_MB '$SAFE' is not 1..9999999 MB; refusing to run with the cargo target dir unbounded"
fi
fresh_cap_case
if run ci-T17-runner-name 1 GITHUB_ACTIONS=true RUNNER_NAME="$HOSTILE" GITHUB_ENV="$envf"; then
  exact_line ci-T17-runner-name "::error::RUNNER_NAME '$SAFE' is empty or unsafe; refusing a shared cargo target dir"
fi
fresh_cap_case
if run cap-T17-home 1 HOME="$SCRATCH/h$HOSTILE" GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf"; then
  exact_line cap-T17-home "::error::HOME '$SCRATCH/h$SAFE' contains a control character; refusing to build the cargo target dir path from it"
fi
if run local-T17-cargo-target-dir 1 CARGO_TARGET_DIR="/x$HOSTILE"; then
  exact_line local-T17-cargo-target-dir "::error::CARGO_TARGET_DIR is set (/x$SAFE) outside GitHub Actions; a local gate run builds into its own checkout's target/, never a dir another run can share"
fi

# T18: under BASHOPTS=xpg_echo an echo would expand the visible \n (and a literal \n in the
# value) back into a line break and forge a ::notice:: line; printf '%s\n' does not.
if run local-T18-xpg-echo 1 BASHOPTS=xpg_echo CARGO_TARGET_DIR=$'/x\n::notice::forged''\n::notice::literal'; then
  exact_line local-T18-xpg-echo '::error::CARGO_TARGET_DIR is set (/x\n::notice::forged\n::notice::literal) outside GitHub Actions; a local gate run builds into its own checkout'"'"'s target/, never a dir another run can share'
fi
fresh_cap_case
mkdir -p "$dir/debug/deps"; mfile "$dir/debug/deps/a"
if run cap-T18-xpg-echo-ok 0 BASHOPTS=xpg_echo GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$envf"; then
  if [ "$(cat "$envf")" = "CARGO_TARGET_DIR=$dir" ] && grep -qxF "cargo target dir for runner $runner: $dir" <<<"$OUT"; then
    pass "cap-T18-xpg-echo-ok: the success path is unchanged under xpg_echo"
  else fail "cap-T18-xpg-echo-ok: export or log changed under xpg_echo: $OUT"; fi
fi

# chela#1014 (plan T18): a bare C1 byte (0x9b CSI, 0x85 NEL) not led by 0xc2, and an overlong
# form of 0x9b, are not well-formed UTF-8 — each byte shows as a visible \xHH; Thai is kept.
STRAY=$'ไทย\x9bก\x85ข\xe0\x82\x9bค'
if run local-1014-stray-c1 1 CARGO_TARGET_DIR="/x$STRAY"; then
  exact_line local-1014-stray-c1 '::error::CARGO_TARGET_DIR is set (/xไทย\x9bก\x85ข\xe0\x82\x9bค) outside GitHub Actions; a local gate run builds into its own checkout'"'"'s target/, never a dir another run can share'
fi

# T19: a GITHUB_ENV path carrying LF (bash would name it raw in its own redirection error) is
# refused before any redirection: one exact ::error:: line, nothing on stderr, nothing written.
fresh_cap_case
G19="$SCRATCH/missing"$'\n''::notice::forged/env'
if run cap-T19-github-env-lf 1 GITHUB_ACTIONS=true RUNNER_NAME="$runner" GITHUB_ENV="$G19"; then
  exact_line cap-T19-github-env-lf "::error::GITHUB_ENV '$SCRATCH/missing\n::notice::forged/env' contains a control character; refusing to write the cargo target dir export through it"
  if [ -e "$SCRATCH/home/.cache" ]; then fail "cap-T19: a dir was created despite the refusal"; fi
fi

echo
if [ "$FAILS" -ne 0 ]; then
  echo "CI-TARGET-DIR-TEST FAILED: $FAILS of $CASES case(s) failed"
  exit 1
fi
if [ -n "$SKIPS" ]; then
  echo "CI-TARGET-DIR-TEST ok: $CASES case(s) pass; skipped:$SKIPS"
else
  echo "CI-TARGET-DIR-TEST ok: $CASES case(s) pass"
fi
