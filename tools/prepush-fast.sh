#!/usr/bin/env bash
# Fast pre-push check: the cheap, high-yield subset of CI's `check-gates` and `check-test` jobs. Run it before every
# push; run tools/local-gates.sh before opening the PR. It does NOT replace either.
#
#   1. ci/refuse-cargo-config.sh (a tracked .cargo, refused before cargo could read it)
#   2. cargo fmt --all --check
#   3. scripts/loc-gate.sh
#   4. scripts/vendor-audit.sh
#   5. cargo clippy --workspace --all-targets --locked -- -D warnings
#   6. cargo test --locked -p <pkg> for each crates/<dir> the branch touches, renames
#      included (--workspace when a build input outside crates/ changed — Cargo.toml,
#      Cargo.lock, .cargo/, rust-toolchain*, ci/rust-toolchain.version,
#      ci/provision-toolchain.sh, clippy/rustfmt config, vendor/ — or the diff cannot be
#      computed; skipped when nothing of the kind changed). Crates that depend
#      on a touched crate are NOT tested; CI's full test run covers them.
#
# Usage: tools/prepush-fast.sh [--dry-run] [--base <ref>]     (default base: origin/main)
#   --dry-run  print the commands that would run, run nothing.
#
# The toolchain is pinned to ci/rust-toolchain.version: when RUSTUP_TOOLCHAIN is unset this
# script exports it (same semver check as ci/provision-toolchain.sh), so fmt/clippy/test run
# on the same compiler as CI instead of the host's default (chela#146 R1).
#
# Stops at the first failing step and exits with that step's status.
# Bash 3.2 compatible (the dev Mac): no mapfile, no ${var,,}.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ -z "${RUSTUP_TOOLCHAIN:-}" ] && [ -f ci/rust-toolchain.version ]; then
  pin=$(cat ci/rust-toolchain.version)
  pin=${pin%$'\r'}
  if ! [[ "$pin" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "PREPUSH-FAST: ci/rust-toolchain.version does not pin an exact version (got '$pin')" >&2
    exit 2
  fi
  export RUSTUP_TOOLCHAIN="$pin"
fi

DRY=0
BASE=origin/main
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1 ;;
    --base) shift; BASE=${1:?--base needs a ref} ;;
    *) echo "usage: tools/prepush-fast.sh [--dry-run] [--base <ref>]" >&2; exit 2 ;;
  esac
  shift
done

# Which packages to test. Anything uncertain widens to the workspace, never narrows.
# -z + core.quotePath=false: no path is C-quoted (a quoted name matches no case arm).
# --no-renames: a file moved OUT of a crate still names that crate.
TEST_SCOPE=none   # none | workspace | packages
PKGS=""
DIFF_LIST=$(mktemp)
trap 'rm -f "$DIFF_LIST"' EXIT
if ! git -c core.quotePath=false diff -z --no-renames --name-only "$BASE"...HEAD >"$DIFF_LIST"; then
  echo "PREPUSH-FAST: cannot diff against $BASE (see the git error above); testing the whole workspace"
  TEST_SCOPE=workspace
else
  while IFS= read -r -d '' path; do
    case "$path" in
      # Build inputs outside crates/: every crate may be affected.
      Cargo.toml|Cargo.lock|.cargo/*|rust-toolchain*|ci/rust-toolchain.version|ci/provision-toolchain.sh|clippy.toml|.clippy.toml|rustfmt.toml|.rustfmt.toml|vendor/*)
        TEST_SCOPE=workspace ;;
      crates/*/*)
        dir=${path#crates/}; dir=${dir%%/*}
        manifest=crates/$dir/Cargo.toml
        if [ ! -f "$manifest" ]; then
          TEST_SCOPE=workspace   # crate removed or moved: cannot name its package
          continue
        fi
        pkg=$(sed -n 's/^name = "\(.*\)"$/\1/p' "$manifest" | head -1)
        if [ -z "$pkg" ]; then TEST_SCOPE=workspace; continue; fi
        case " $PKGS " in *" $pkg "*) ;; *) PKGS="$PKGS $pkg" ;; esac
        [ "$TEST_SCOPE" = workspace ] || TEST_SCOPE=packages
        ;;
    esac
  done <"$DIFF_LIST"
fi

step() {  # $1 = name, rest = command
  local name=$1 start status=0
  shift
  if [ "$DRY" = 1 ]; then
    echo "PREPUSH-FAST would run: $name: $*"
    return 0
  fi
  start=$SECONDS
  "$@" || status=$?
  if [ "$status" -eq 0 ]; then
    echo "PREPUSH-FAST ok: $name ($((SECONDS - start))s)"
  else
    echo "PREPUSH-FAST FAIL: $name ($((SECONDS - start))s, exit $status)"
    echo "PREPUSH-FAST: fast subset only — CI and tools/local-gates.sh remain the gate"
    exit "$status"
  fi
}

step cargo-config bash ci/refuse-cargo-config.sh
step fmt cargo fmt --all --check
step loc-gate scripts/loc-gate.sh
step vendor-audit scripts/vendor-audit.sh
step clippy cargo clippy --workspace --all-targets --locked -- -D warnings
case "$TEST_SCOPE" in
  workspace) step test cargo test --locked --workspace ;;
  packages)
    args=""
    for pkg in $PKGS; do args="$args -p $pkg"; done
    # $args is word-split on purpose: a flat list of `-p <pkg>` pairs.
    # shellcheck disable=SC2086
    step test cargo test --locked $args
    ;;
  none) echo "PREPUSH-FAST --: test (no crate changed against $BASE)" ;;
esac

echo "PREPUSH-FAST: fast subset only — CI and tools/local-gates.sh remain the gate"
