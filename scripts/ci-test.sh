#!/usr/bin/env bash
# The `cargo test` step of ci.yml `check`, one script so the runner decides, not the workflow
# (tools/local-gates.sh refuses a step `if:` and a run: that reads runner variables).
#
#   GitHub-hosted runner (the pull_request arm of the runs-on split): install the pinned
#       cargo-nextest, then `cargo nextest run --workspace --no-fail-fast` and the doctests
#       (`cargo test --workspace --doc`; nextest does not run doctests).
#   anywhere else (goko push run, a local tools/local-gates.sh run): plain
#       `cargo test --workspace --locked`, exactly the command this step ran before nextest.
#       goko is provisioned by hand and keeps the proven runner until nextest has run there;
#       a local run needs no nextest install.
#
# The two runners differ: nextest runs every test in its own process, `cargo test` runs them
# as threads of one process. Env-mutating tests (chela#279) must hold under both, so the rule:
# a test that calls set_var/remove_var takes the crate's `test_env_lock` and restores the
# variable with a drop guard, or runs the check in a child process (re-exec current_exe with
# the variables set on the child `Command` only). Never a bare set_var.
#
# cargo-nextest is a prebuilt release binary pinned by exact version AND sha256 (never
# `cargo install`: a 2-3 minute compile; never a floating "latest"; no third-party action).
# To bump: take the new tag's x86_64-unknown-linux-gnu .tar.gz digest from
#   gh api repos/nextest-rs/nextest/releases/tags/cargo-nextest-<ver> --jq '.assets[].digest'
# and change both values below. Self-test: ci/test-ci-provision.sh (P15-P17).
set -euo pipefail
cd "$(dirname "$0")/.."

NEXTEST_VERSION=0.9.154
NEXTEST_SHA256=4168dffaa1d41dd9490c7027e4f59fe654d0a139cebcc96bf418d42c7c4b0e31

if [ "${GITHUB_ACTIONS:-}" != "true" ] || [ "${RUNNER_ENVIRONMENT:-}" != "github-hosted" ]; then
  exec cargo test --workspace --locked
fi

asset="cargo-nextest-${NEXTEST_VERSION}-x86_64-unknown-linux-gnu.tar.gz"
url="https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${NEXTEST_VERSION}/${asset}"
dir=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/nextest.XXXXXX")
curl -fsSL --retry 3 --retry-delay 2 -o "$dir/$asset" "$url"
if ! (cd "$dir" && printf '%s  %s\n' "$NEXTEST_SHA256" "$asset" | sha256sum -c -); then
  printf '%s\n' "::error::cargo-nextest ${NEXTEST_VERSION}: sha256 mismatch; refusing to run it"
  exit 1
fi
tar -xzf "$dir/$asset" -C "$dir" cargo-nextest
export PATH="$dir:$PATH"
cargo nextest --version

cargo nextest run --workspace --locked --no-fail-fast
cargo test --workspace --locked --doc
