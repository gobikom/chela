#!/usr/bin/env bash
# Choose the cargo target dir for one gate run (chela#708).
#
# Invariant: a test binary executed by a gate run — a CI runner's job, or a
# tools/local-gates.sh run — was compiled into that run's own target dir. #706 (chela#667)
# set one workflow-level CARGO_TARGET_DIR, so goko-runner-chela, goko-runner-chela-2 and every
# local-gates run on goko shared it, and one ran binaries another had built, with
# env!("CARGO_MANIFEST_DIR") baked to the other checkout (run 38374250347: "path escapes the
# workspace").
#
# Two arms, chosen by GITHUB_ACTIONS (the runner sets it; tools/local-gates.sh never passes it
# through to a step):
#   CI     one persistent dir per runner, $HOME/.cache/chela-ci/$RUNNER_NAME/target, exported
#          to later steps via GITHUB_ENV. Successive jobs on one runner reuse it (the #667
#          incremental cache). An empty or unsafe RUNNER_NAME, or no GITHUB_ENV, fails the job:
#          never a shared fallback.
#   local  cargo builds into this checkout's own target/. A CARGO_TARGET_DIR that reached the
#          step anyway would be shared with whoever set it, so it is refused, not used.
# Self-test: ci/test-ci-target-dir.sh; the local arm through local-gates is a case in
# ci/test-local-gates.sh.
set -euo pipefail

if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
  case "${RUNNER_NAME:-}" in
    '' | . | .. | *[!A-Za-z0-9._-]*)
      echo "::error::RUNNER_NAME '${RUNNER_NAME:-}' is empty or unsafe; refusing a shared cargo target dir"
      exit 1 ;;
  esac
  if [ -z "${GITHUB_ENV:-}" ]; then
    echo "::error::GITHUB_ENV is unset; the cargo target dir cannot reach later steps"
    exit 1
  fi
  dir="$HOME/.cache/chela-ci/$RUNNER_NAME/target"
  mkdir -p "$dir"
  echo "CARGO_TARGET_DIR=$dir" >> "$GITHUB_ENV"
  echo "cargo target dir for runner $RUNNER_NAME: $dir"
else
  if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    echo "::error::CARGO_TARGET_DIR is set ($CARGO_TARGET_DIR) outside GitHub Actions; a local gate run builds into its own checkout's target/, never a dir another run can share"
    exit 1
  fi
  echo "cargo target dir (local run, this checkout): $PWD/target"
fi
