#!/usr/bin/env bash
# Provision the Rust toolchain pinned by ci/rust-toolchain.version (chela#146).
#
# The pin is a plain data file, NOT rust-toolchain.toml: chela-deploy (ops, containment rule I9)
# refuses any tree that carries a path matching its pathspecs `**/.cargo`, `**/.cargo/**`,
# `**/rust-toolchain` or `**/rust-toolchain.toml` (ci/test-ci-provision.sh B4 runs the same
# ones), because a toolchain file can select a toolchain whose unstable keys run tree-controlled
# code at build time. This script is the CI reader of the pin, not the only one (the other
# readers are listed below). It installs the pinned toolchain (minimal profile, rustfmt and
# clippy), checks that rustc reports it, and exports RUSTUP_TOOLCHAIN to $GITHUB_ENV so every
# later step of the job uses it without changing rustup's default (goko's default stays stable).
# A failed install or a failed `rustc --version` fails the script before anything is exported.
#
# Outside GitHub Actions (GITHUB_ACTIONS != true) it only refuses a tracked .cargo, so tools/local-gates.sh runs
# it without touching the developer's rustup. Local tooling pins the same version itself when
# RUSTUP_TOOLCHAIN is unset: tools/local-gates.sh, tools/prepush-fast.sh and
# .githooks/pre-commit all export it from ci/rust-toolchain.version (after the same semver
# check). A plain shell can do the same with
# `export RUSTUP_TOOLCHAIN=$(cat ci/rust-toolchain.version)` or `cargo +<version>`. In
# ci.yml (check-gates, check-test, linux-repeat-shard), portability.yml and tui-matrix.yml a
# toolchain step after provisioning reads the pin again, to assert that rustc reports it;
# release.yml's build job has no such step.
#
# Called by scripts/ci-provision.sh (ci.yml, every runner) and directly by tui-matrix.yml,
# portability.yml (GitHub-hosted Linux/macOS/Windows) and release.yml.
# Self-test: ci/test-ci-provision.sh.
set -euo pipefail
# CDPATH would resolve the relative `cd` below against a caller-chosen directory (a job env:
# CDPATH sends `cd scripts/..` elsewhere); unset it first (chela#164).
unset CDPATH
cd "$(dirname "$0")/.."

# No tracked .cargo, before any cargo call; every run, local ones included (#164).
bash ci/refuse-cargo-config.sh

if [ "${GITHUB_ACTIONS:-}" != "true" ]; then
  echo "provision-toolchain: not in GitHub Actions; nothing to provision"
  exit 0
fi

if [ ! -f ci/rust-toolchain.version ]; then
  printf '%s\n' "::error::ci/rust-toolchain.version is missing; cannot pin the Rust toolchain"
  exit 1
fi
version=$(cat ci/rust-toolchain.version)
version=${version%$'\r'}
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  printf '%s\n' "::error::ci/rust-toolchain.version does not pin an exact version (got '$version')"
  exit 1
fi

# A bad GITHUB_ENV is refused before the install, not after a network round trip (chela#146 R1).
if [ -z "${GITHUB_ENV:-}" ] || [ "${GITHUB_ENV//[[:cntrl:]]/}" != "$GITHUB_ENV" ]; then
  printf '%s\n' "::error::GITHUB_ENV is unset or holds a control character; RUSTUP_TOOLCHAIN cannot reach later steps"
  exit 1
fi

# `toolchain install` never touches rustup's default; on an installed toolchain it is a no-op.
# Both checks are explicit, not left to `set -e`: a failure must fail the step with a message,
# never fall through to the export (chela#164 b.2).
if ! rustup toolchain install "$version" --profile minimal -c rustfmt -c clippy; then
  printf '%s\n' "::error::rustup toolchain install $version failed"
  exit 1
fi
export RUSTUP_TOOLCHAIN="$version"
if ! rustc_version=$(rustc --version); then
  printf '%s\n' "::error::rustc --version failed under RUSTUP_TOOLCHAIN=$version"
  exit 1
fi
case "$rustc_version" in
  "rustc $version "*) echo "provision-toolchain: $rustc_version" ;;
  *) printf '%s\n' "::error::rustc reports '$rustc_version', expected $version"; exit 1 ;;
esac
# Git Bash on Windows reports GITHUB_ENV as a D:\... path; forward slashes let bash append to it.
printf 'RUSTUP_TOOLCHAIN=%s\n' "$version" >> "${GITHUB_ENV//\\//}"
