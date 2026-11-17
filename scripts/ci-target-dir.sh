#!/usr/bin/env bash
# Choose the cargo target dir for one gate run (chela#708), and cap its size
# (agent-devops#1347 item 2).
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
#          never a shared fallback. Before the export the dir is capped at
#          CHELA_CI_TARGET_CAP_MB MB (default 16384, under the host's 20G disk-hygiene cap, so
#          the host cap is a backstop that rarely fires): incremental dirs first, then the
#          whole dir emptied to a cold build. Per #708 the dir belongs to this runner alone,
#          and a runner runs one job at a time, so the trim races nothing and needs no
#          busy/idle guessing — strictly safer than the host-side after-the-fact cap. Every
#          path component from $HOME/.cache down to the debug/release levels the trim rm's
#          traverse is link-checked before anything is created, measured or removed.
#   local  cargo builds into this checkout's own target/. A CARGO_TARGET_DIR that reached the
#          step anyway would be shared with whoever set it, so it is refused, not used. No
#          cap here: this arm never touches the shared cache dirs.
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
  cache="$HOME/.cache/chela-ci"
  dir="$cache/$RUNNER_NAME/target"
  # `${VAR-16384}` with no colon is deliberate: set-but-empty is a typo, not "use the
  # default", and a typo must fail the job — a cap that silently disables itself would be
  # worse than no cap.
  cap=${CHELA_CI_TARGET_CAP_MB-16384}
  if ! [[ "$cap" =~ ^[1-9][0-9]{0,6}$ ]]; then
    echo "::error::CHELA_CI_TARGET_CAP_MB '$cap' is not 1..9999999 MB; refusing to run with the cargo target dir unbounded"
    exit 1
  fi
  # Path safety before anything is created, measured or removed: every component the trim
  # rm's traverse, from $HOME/.cache down to the debug/release levels — mkdir -p and rm -rf
  # both follow links, so nothing runs before the whole path is known link-free.
  for p in "$HOME/.cache" "$cache" "$cache/$RUNNER_NAME" "$dir" "$dir/debug" "$dir/release"; do
    if [ -L "$p" ]; then
      echo "::error::$p is a symlink; refusing to trim the cargo target dir through it"
      exit 1
    fi
  done
  mkdir -p "$dir"
  # du's exit code is part of the measurement: GNU du prints a size AND exits 1 when a
  # subdir is unreadable, so a numeric stdout alone never proves the total. Parameter
  # expansion parses the captured output — a printf|head|cut pipeline can SIGPIPE under
  # pipefail and kill the job with no annotation at all.
  measure() { # $1 = dir; sets M_RC, M_MB (numeric-or-empty), M_REASON (first line, no CR)
    M_RC=0; M_OUT=$(du -sm -- "$1" 2>&1) || M_RC=$?
    M_MB=${M_OUT%%$'\n'*}; M_MB=${M_MB%%$'\t'*}
    M_REASON=${M_OUT%%$'\n'*}; M_REASON=${M_REASON//$'\r'/}
  }
  measure "$dir"
  if [ "$M_RC" -ne 0 ] || ! [[ "$M_MB" =~ ^[0-9]+$ ]]; then
    # A cache-size probe must not fail the build, but the skip has to be visible in the log.
    echo "::warning::cargo target dir for runner $RUNNER_NAME: size unknown (du exit $M_RC: $M_REASON); not trimmed"
  elif [ "$M_MB" -le "$cap" ]; then
    echo "cargo target dir for runner $RUNNER_NAME: ${M_MB}M (cap ${cap}M)"
  else
    size_mb=$M_MB
    cur=$size_mb
    if [ -e "$dir/debug/incremental" ] || [ -e "$dir/release/incremental" ]; then
      # Cheapest to rebuild first; re-measure before deciding anything more.
      if ! rm -rf -- "$dir/debug/incremental" "$dir/release/incremental"; then
        echo "::error::could not remove $dir incremental dirs; a partial trim is an unknown state"
        exit 1
      fi
      measure "$dir"
      if [ "$M_RC" -ne 0 ] || ! [[ "$M_MB" =~ ^[0-9]+$ ]]; then
        echo "::warning::cargo target dir for runner $RUNNER_NAME: size unknown after trim (du exit $M_RC: $M_REASON); not trimmed further"
        cur=""
      else
        echo "cargo target dir for runner $RUNNER_NAME: ${size_mb}M > cap ${cap}M; removed incremental -> ${M_MB}M"
        cur=$M_MB
      fi
    fi
    if [ -n "$cur" ] && [ "$cur" -gt "$cap" ]; then
      # Cold build: empty the dir but keep the dir itself, so the export below stays valid.
      if ! find "$dir" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +; then
        echo "::error::could not empty $dir; a partial trim is an unknown state"
        exit 1
      fi
      measure "$dir"
      if [ "$M_RC" -ne 0 ] || ! [[ "$M_MB" =~ ^[0-9]+$ ]]; then
        echo "::warning::cargo target dir for runner $RUNNER_NAME: size unknown after emptying (du exit $M_RC: $M_REASON)"
      else
        echo "cargo target dir for runner $RUNNER_NAME: ${cur}M > cap ${cap}M; emptied -> ${M_MB}M"
      fi
    fi
  fi
  if ! echo "CARGO_TARGET_DIR=$dir" >> "$GITHUB_ENV"; then
    echo "::error::could not write CARGO_TARGET_DIR to GITHUB_ENV; later steps cannot receive the cargo target dir"
    exit 1
  fi
  echo "cargo target dir for runner $RUNNER_NAME: $dir"
else
  if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    echo "::error::CARGO_TARGET_DIR is set ($CARGO_TARGET_DIR) outside GitHub Actions; a local gate run builds into its own checkout's target/, never a dir another run can share"
    exit 1
  fi
  echo "cargo target dir (local run, this checkout): $PWD/target"
fi
