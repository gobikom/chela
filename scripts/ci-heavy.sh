#!/usr/bin/env bash
# A slot failure before launch must not prevent the gate from running. After
# launch, the gate's status is authoritative, including 126, 127 and signals.
set -euo pipefail
if (( $# == 0 )); then
  echo '::error::ci-heavy usage: ci-heavy.sh <command> [args…]' >&2
  exit 2
fi

warn() { printf '::warning::ci-slot unavailable (%s) — running unthrottled\n' "$1" >&2; }
slot=${HOME:-}/ops/bin/ci-slot
if [[ -z ${HOME:-} || ! -f $slot || ! -x $slot ]]; then
  warn 'missing or not executable'
  exec -- "$@"
fi

# Resolve symlinks before comparing paths; never stage a marker in the checkout.
workspace=$(git rev-parse --show-toplevel 2>/dev/null) || workspace=$PWD
if ! workspace=$(cd -- "$workspace" && pwd -P) ||
   ! tmp=$(cd -- "${RUNNER_TEMP:-${TMPDIR:-/tmp}}" 2>/dev/null && pwd -P); then
  warn 'temp directory unavailable'
  exec -- "$@"
fi
if [[ $tmp == "$workspace" || $tmp == "${workspace%/}/"* ]]; then
  warn 'temp directory inside workspace'
  exec -- "$@"
fi
if ! marker=$(mktemp -- "${tmp%/}/ci-heavy.XXXXXX"); then
  warn 'mktemp failed'
  exec -- "$@"
fi
# Separate open descriptions keep independent offsets. Unlink before launching:
# a temp cleaner cannot erase the signal, and no cleanup can replace gate status.
if ! { exec {marker_in}<"$marker" {marker_out}>"$marker"; } || ! rm -f -- "$marker"; then
  warn 'could not prepare start marker'
  exec -- "$@"
fi

# ci-slot runs its child synchronously and passes its status through. Close both
# marker descriptors before exec so the gate itself cannot change the decision.
rc=0
"$slot" --exclusive chela-ci --max-wait 600 -- bash -c '
  marker_out=$1 marker_in=$2
  shift 2
  printf "started\n" >&"$marker_out" || exit 1
  exec {marker_out}>&- {marker_in}<&-
  exec -- "$@"
' ci-heavy-start "$marker_out" "$marker_in" "$@" || rc=$?
started=
IFS= read -r started <&"$marker_in" || :
exec {marker_out}>&- {marker_in}<&-
if [[ $started == started ]]; then
  exit "$rc"
fi
warn "slot failed before start, rc=$rc"
exec -- "$@"
