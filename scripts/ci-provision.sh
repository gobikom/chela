#!/usr/bin/env bash
# Provision a GitHub-hosted runner for ci.yml `check` and bench.yml (CI-HOSTED).
#
# pull_request jobs run on ubuntu-24.04 hosted VMs; push and workflow_dispatch stay on the
# self-hosted goko runner, which is provisioned by hand. This script is what makes a fresh
# hosted VM equivalent for the steps that follow. Three cases, from variables the runner sets
# (tools/local-gates.sh passes none of them through to a step):
#   local run (no GITHUB_ACTIONS=true)   a NO-OP.
#   self-hosted runner (goko)            step 3 only: install the toolchain pinned by
#                                        rust-toolchain.toml, so goko's push-to-main run never
#                                        depends on rustup auto-installing it (fix round 2,
#                                        review I3). Idempotent; rustup's default toolchain is
#                                        not changed. With --system (bench), nothing.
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
#   3. the Rust toolchain pinned by rust-toolchain.toml (channel and components), via the
#      runner's rustup, and checks that rustc now reports that version (EVERY runner);
#   4. bun BUN_VERSION into $HOME/.bun/bin (the vendored-skills gate hard-fails without bun):
#      the release zip is checked against BUN_SHA256 BEFORE anything is unpacked. No
#      `curl | bash`; a mismatch fails the job and installs nothing;
#   5. room for the debug link (fix round 1: hosted `cargo test` died linking chela-kernel's
#      lib test with `ld terminated with signal 7 [Bus error]`, the linker's mmap'd output
#      hitting a full disk): remove the image's preinstalled SDKs this repo never uses
#      (dotnet, Android, GHC, CodeQL) and its docker images, printing `df -h` before and
#      after; then export, through GITHUB_ENV, CARGO_PROFILE_DEV_DEBUG and
#      CARGO_PROFILE_TEST_DEBUG = line-tables-only (file:line in backtraces, a fraction of
#      the full DWARF). Hosted only, like everything here: goko's builds are unchanged.
#      CARGO_BUILD_JOBS is left at its default (the vCPU count): the failure was disk, not
#      parallelism.
# --system does 1 and 2 only: bench.yml builds no Rust and runs no bun, and its PATH holds
# neither. Idempotent: a second run re-checks and reinstalls nothing that is already right.
#
# usage: scripts/ci-provision.sh [--system]         provision (or no-op when not hosted)
#        scripts/ci-provision.sh --verify FILE SHA  exit 0 iff FILE's SHA-256 is SHA (self-test)
# Self-test: ci/test-ci-provision.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

BUN_VERSION=1.3.10
# SHA-256 of bun-v1.3.10/bun-linux-x64.zip, as published in that release's SHASUMS256.txt
# and re-computed over the downloaded file.
BUN_SHA256=f57bc0187e39623de716ba3a389fda5486b2d7be7131a980ba54dc7b733d2e08
BUN_URL="https://github.com/oven-sh/bun/releases/download/bun-v$BUN_VERSION/bun-linux-x64.zip"

# verify FILE SHA: the file's SHA-256 equals SHA (64 lowercase hex). Anything else, an
# unreadable file included, is a refusal.
verify() {
  local file=$1 want=$2 got
  if ! [[ "$want" =~ ^[0-9a-f]{64}$ ]]; then
    printf '%s\n' "::error::expected SHA-256 '$want' is not 64 lowercase hex digits"
    return 1
  fi
  # sha256sum on Linux; shasum -a 256 where only that exists (macOS self-test runs).
  if ! got=$(sha256sum -- "$file" 2>/dev/null || shasum -a 256 "$file" 2>/dev/null); then
    printf '%s\n' "::error::could not hash $file"
    return 1
  fi
  got=${got%% *}
  if [ "$got" != "$want" ]; then
    printf '%s\n' "::error::SHA-256 mismatch for $file: got $got, expected $want"
    return 1
  fi
}

if [ "${1:-}" = "--verify" ]; then
  [ "$#" -eq 3 ] || { echo "usage: $0 --verify FILE SHA256" >&2; exit 2; }
  verify "$2" "$3"
  exit
fi
system_only=false
if [ "$#" -eq 1 ] && [ "$1" = "--system" ]; then
  system_only=true
elif [ "$#" -ne 0 ]; then
  echo "usage: $0 [--system | --verify FILE SHA256]" >&2
  exit 2
fi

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

# 3. Rust toolchain. rust-toolchain.toml is the single source of the version.
channel=$(sed -n 's/^channel = "\([0-9][0-9.]*\)"$/\1/p' rust-toolchain.toml)
if ! [[ "$channel" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  printf '%s\n' "::error::rust-toolchain.toml does not pin an exact channel (got '$channel')"
  exit 1
fi
# `toolchain install` never touches rustup's default; on an installed toolchain it is a no-op.
rustup toolchain install "$channel" --profile minimal -c rustfmt -c clippy
rustc_version=$(rustc --version)
case "$rustc_version" in
  "rustc $channel "*) echo "ci-provision: $rustc_version" ;;
  *) printf '%s\n' "::error::rustc reports '$rustc_version', expected $channel"; exit 1 ;;
esac
if [ "$hosted" = false ]; then
  echo "ci-provision: self-hosted runner: pinned toolchain only"
  exit 0
fi

# 4. bun, pinned and checksummed.
bun_dir="$HOME/.bun/bin"
if [ -x "$bun_dir/bun" ] && [ "$("$bun_dir/bun" --version 2>/dev/null)" = "$BUN_VERSION" ]; then
  echo "ci-provision: bun $BUN_VERSION already installed"
else
  work=$(mktemp -d)
  trap 'rm -rf -- "${work:?}"' EXIT
  curl -fsSL --proto '=https' --retry 3 -o "$work/bun.zip" "$BUN_URL"
  verify "$work/bun.zip" "$BUN_SHA256"
  unzip -q "$work/bun.zip" -d "$work/unpacked"
  mkdir -p -- "$bun_dir"
  install -m 0755 "$work/unpacked/bun-linux-x64/bun" "$bun_dir/bun"
fi
if [ "$(command -v bun || true)" != "$bun_dir/bun" ]; then
  printf '%s\n' "::error::bun on PATH is '$(command -v bun || true)', not $bun_dir/bun; is $bun_dir on the workflow PATH?"
  exit 1
fi
echo "ci-provision: bun $("$bun_dir/bun" --version)"

# 5. Disk for the debug link, and smaller debug info.
if [ -z "${GITHUB_ENV:-}" ] || [ "${GITHUB_ENV//[[:cntrl:]]/}" != "$GITHUB_ENV" ]; then
  printf '%s\n' "::error::GITHUB_ENV is unset or holds a control character; the cargo debug-info settings cannot reach later steps"
  exit 1
fi
echo "ci-provision: disk before cleanup:"
df -h /
sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc /opt/hostedtoolcache/CodeQL
if command -v docker >/dev/null 2>&1; then
  docker image prune -af >/dev/null || echo "::warning::docker image prune failed (daemon down?); continuing without it"
fi
echo "ci-provision: disk after cleanup:"
df -h /
printf '%s\n' CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only >> "$GITHUB_ENV"
echo "ci-provision: CARGO_PROFILE_DEV_DEBUG/CARGO_PROFILE_TEST_DEBUG=line-tables-only exported"
