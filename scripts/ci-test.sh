#!/usr/bin/env bash
# The `cargo test` step of ci.yml `check`, one script so the runner decides, not the workflow
# (tools/local-gates.sh refuses a step `if:` and a run: that reads runner variables).
#
#   GitHub-hosted runner (every ci.yml event: pull_request, push to main, workflow_dispatch): install the pinned
#       cargo-nextest, then `cargo nextest run --workspace --no-fail-fast` and the doctests
#       (`cargo test --workspace --doc`; nextest does not run doctests).
#       With CI_TEST_PARTITION=K/N (ci.yml `check-test`, one matrix entry per K) the run is one
#       part of N: `--partition hash:K/N`, and the doctests run in part 1 only. Over K=1..N every
#       test runs exactly once and the doctests exactly once (chela#43). nextest's hash
#       partition puts a new crate or test in exactly one part without any list here, and a part
#       that selects no test fails (nextest's default `--no-tests=fail`), so a part cannot go
#       green having run nothing. ci/test-runs-on-split.sh (G14) pins that the matrix is exactly
#       1/N..N/N for one N. CI_TEST_PARTITION unset runs everything (an unpartitioned run).
#   anywhere else (a local tools/local-gates.sh run): plain
#       `cargo test --workspace --locked`, exactly the command this step ran before nextest.
#       A local run needs no nextest install and ignores CI_TEST_PARTITION.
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

# CI_TEST_PARTITION: K/N, 1 <= K <= N, plain decimal. Anything else is refused before any
# download: a malformed value must not silently run the whole suite in every part, nor none.
part_args=()
run_doctests=1
if [ -n "${CI_TEST_PARTITION:-}" ]; then
  if ! [[ "$CI_TEST_PARTITION" =~ ^([1-9][0-9]{0,2})/([1-9][0-9]{0,2})$ ]]; then
    printf '%s\n' "::error::CI_TEST_PARTITION='${CI_TEST_PARTITION}' is not K/N with 1 <= K <= N"
    exit 1
  fi
  part_k=${BASH_REMATCH[1]}
  part_n=${BASH_REMATCH[2]}
  if [ "$part_k" -gt "$part_n" ]; then
    printf '%s\n' "::error::CI_TEST_PARTITION='${CI_TEST_PARTITION}' is not K/N with 1 <= K <= N"
    exit 1
  fi
  part_args=(--partition "hash:${part_k}/${part_n}")
  [ "$part_k" -eq 1 ] || run_doctests=0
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

cargo nextest run --workspace --locked --no-fail-fast ${part_args[@]+"${part_args[@]}"}
if [ "$run_doctests" -eq 1 ]; then
  cargo test --workspace --locked --doc
fi
