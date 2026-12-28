#!/usr/bin/env bash
# Provision a GitHub-hosted runner for ci.yml `check` and bench.yml (CI-HOSTED).
#
# Every ci.yml job runs on an ubuntu-24.04 hosted VM (pull_request, push and workflow_dispatch);
# bench.yml runs pull_request on a hosted VM and push on the self-hosted goko runner, which is
# provisioned by hand. This script is what makes a fresh hosted VM equivalent for the steps
# that follow. Three cases, from variables the runner sets
# (tools/local-gates.sh passes none of them through to a step):
#   local run (no GITHUB_ACTIONS=true)   a NO-OP after the .cargo refusal (ci/refuse-cargo-config.sh),
#                                        which every case runs first.
#   self-hosted runner (goko)            step 3 only: install the toolchain pinned by
#                                        ci/rust-toolchain.version and export RUSTUP_TOOLCHAIN,
#                                        so goko's push-to-main run never depends on rustup
#                                        auto-installing it (fix round 2, review I3). Idempotent;
#                                        rustup's default toolchain is not changed. With
#                                        --system (bench), nothing.
#   GitHub-hosted (RUNNER_ENVIRONMENT=github-hosted)   every step below.
#
# The branching lives here, not in the workflow, because local-gates refuses a step `if:`,
# any `uses:` other than a bare actions/checkout, and a run: that reads runner variables.
#
# In order (hosted, unless a step says otherwise):
#   1. apt: tmux, bubblewrap, util-linux, lsof (the confined-tmux test, bwrap sandbox tests,
#      unshare/script/pivot_root, process probes), python3-yaml (the YAML-parsing gates) and
#      python3-pytest (bench.yml), all from the image's signed Ubuntu archive;
#   2. unprivileged user namespaces: Ubuntu 24.04's AppArmor restricts them by default, and
#      the sandbox tests need them;
#   3. the Rust toolchain pinned by ci/rust-toolchain.version (via ci/provision-toolchain.sh:
#      channel and components; NOT rust-toolchain.toml, which chela-deploy rule I9 refuses),
#      via the runner's rustup; exports RUSTUP_TOOLCHAIN and checks that rustc now reports
#      that version (EVERY runner);
#   4. (removed in B2-P0: bun, which only the vendored gate-skill tests used; nothing is
#      downloaded any more);
#   5. room for the debug link (fix round 1: hosted `cargo test` died linking chela-kernel's
#      lib test with `ld terminated with signal 7 [Bus error]`, the linker's mmap'd output
#      hitting a full disk): remove the image's preinstalled SDKs this repo never uses
#      (dotnet, Android, GHC, CodeQL) and its docker images, printing `df -h` before and
#      after; then export, through GITHUB_ENV, CARGO_PROFILE_DEV_DEBUG and
#      CARGO_PROFILE_TEST_DEBUG = line-tables-only (file:line in backtraces, a fraction of
#      the full DWARF). Hosted only, like everything here: goko's builds are unchanged.
#      CARGO_BUILD_JOBS is left at its default (the vCPU count): the failure was disk, not
#      parallelism.
# --system does 1 and 2 only: bench.yml builds no Rust, and its PATH holds no cargo dir. Idempotent: a second run re-checks and reinstalls nothing that is already right.
#
# usage: scripts/ci-provision.sh [--system]         provision (or no-op when not hosted)
# Self-test: ci/test-ci-provision.sh.
set -euo pipefail
# CDPATH would resolve the relative `cd` below against a caller-chosen directory (a job env:
# CDPATH sends `cd scripts/..` elsewhere); unset it first (chela#164).
unset CDPATH
cd "$(dirname "$0")/.."

system_only=false
if [ "$#" -eq 1 ] && [ "$1" = "--system" ]; then
  system_only=true
elif [ "$#" -ne 0 ]; then
  echo "usage: $0 [--system]" >&2
  exit 2
fi

# 0. Every run, local ones included: no tracked .cargo, before any cargo call (#164).
bash ci/refuse-cargo-config.sh

hosted=false
[ "${RUNNER_ENVIRONMENT:-}" = "github-hosted" ] && hosted=true
if [ "${GITHUB_ACTIONS:-}" != "true" ] || { [ "$hosted" = false ] && [ "$system_only" = true ]; }; then
  echo "ci-provision: not a GitHub-hosted runner; nothing to provision"
  exit 0
fi

if [ "$hosted" = true ]; then
  # 1. apt packages.
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends tmux bubblewrap util-linux lsof python3-yaml python3-pytest

  # 2. Unprivileged user namespaces.
  sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
  if [ -e /proc/sys/kernel/unprivileged_userns_clone ]; then
    sudo sysctl -w kernel.unprivileged_userns_clone=1
  fi
fi

if [ "$system_only" = true ]; then
  echo "ci-provision: system packages and sysctls only (--system)"
  exit 0
fi

# 3. Rust toolchain. ci/rust-toolchain.version is the single source of the version; the shared
# script installs it, checks rustc, and exports RUSTUP_TOOLCHAIN for every later step.
bash ci/provision-toolchain.sh
if [ "$hosted" = false ]; then
  echo "ci-provision: self-hosted runner: pinned toolchain only"
  exit 0
fi

# 5. Disk for the debug link, and smaller debug info.
if [ -z "${GITHUB_ENV:-}" ] || [ "${GITHUB_ENV//[[:cntrl:]]/}" != "$GITHUB_ENV" ]; then
  printf '%s\n' "::error::GITHUB_ENV is unset or holds a control character; the cargo debug-info settings cannot reach later steps"
  exit 1
fi
echo "ci-provision: disk before cleanup:"
df -h /
# The removals are independent, so run them concurrently (rm of ~119 s serially) and check
# each one's exit status: a failed removal still fails the script, as the single rm did, and
# a failed docker prune is still only a warning.
pids=()
for sdk in /usr/share/dotnet /usr/local/lib/android /opt/ghc /opt/hostedtoolcache/CodeQL; do
  sudo rm -rf "$sdk" &
  pids+=("$!")
done
if command -v docker >/dev/null 2>&1; then
  { docker image prune -af >/dev/null || echo "::warning::docker image prune failed (daemon down?); continuing without it"; } &
  prune_pid=$!
fi
rm_failed=0
for pid in "${pids[@]}"; do
  wait "$pid" || rm_failed=1
done
[ -z "${prune_pid:-}" ] || wait "$prune_pid" || true
if [ "$rm_failed" -ne 0 ]; then
  echo "::error::ci-provision: removing an unused SDK directory failed"
  exit 1
fi
echo "ci-provision: disk after cleanup:"
df -h /
printf '%s\n' CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only >> "$GITHUB_ENV"
echo "ci-provision: CARGO_PROFILE_DEV_DEBUG/CARGO_PROFILE_TEST_DEBUG=line-tables-only exported"
