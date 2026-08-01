#!/usr/bin/env bash
# chela#103 M1a: credentials present + no --policy -> auto-detect selects `headless`, which
# is not implemented yet, so THIS MUST be a hard error (exit 10, ExitCode::Internal) rather
# than a silent degrade to allow-all.
#
# Pinned here on purpose after CI caught the exit code by accident: M1a initially broke
# ci/test-auth-negative.sh's credential-planting cases because they ran the binary without
# --policy and got routed into this exact hard-error path instead of the auth-negative path
# they were testing. That script now pins --policy allow-all explicitly (policy selection is
# orthogonal to what it verifies); THIS script is what actually asserts the hard-error
# behaviour deliberately, so a future change to it shows up as an intended diff here rather
# than as an accidental break somewhere else.
set -euo pipefail
cd "$(dirname "$0")/.."

command -v cargo > /dev/null || {
  echo "POLICY-HARD-ERROR FAILED: cargo not on PATH — cannot build the binary under test"
  exit 2
}

SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT

echo "POLICY-HARD-ERROR: building chela"
cargo build --quiet -p chela
BIN=$(pwd)/target/debug/chela
[ -x "$BIN" ] || {
  echo "POLICY-HARD-ERROR FAILED: $BIN not built or not executable"
  exit 2
}

FAIL=0

# Auto-detect only checks the credential file EXISTS, not that it parses or is valid — a
# corrupt or expired credential must still route into headless, same as a good one would.
# The content here is deliberately not a real credential: this case must never reach auth.
HOME_WITH_CREDS="$SCRATCH/home-with-creds"
mkdir -p "$HOME_WITH_CREDS"
printf '{}' > "$HOME_WITH_CREDS/credentials.json"

rc=0
env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN \
    CHELA_HOME="$HOME_WITH_CREDS" \
    CLAUDE_CONFIG_HOME="$SCRATCH/no-claude-store" \
    "$BIN" -p "reply exactly OK" --output-format stream-json \
    > "$SCRATCH/out" 2> "$SCRATCH/err" || rc=$?

if [ "$rc" -ne 10 ]; then
  echo "POLICY-HARD-ERROR FAIL: expected exit 10 (Internal) when headless auto-selects, got $rc"
  FAIL=1
fi

if ! grep -q '"type":"error"' "$SCRATCH/out"; then
  echo "POLICY-HARD-ERROR FAIL: no error event on stdout"
  sed 's/^/    /' "$SCRATCH/out"
  FAIL=1
elif ! grep -q '"code":"policy_not_implemented"' "$SCRATCH/out"; then
  echo "POLICY-HARD-ERROR FAIL: error event's code must name the cause"
  sed 's/^/    /' "$SCRATCH/out"
  FAIL=1
fi

if ! grep -q "headless" "$SCRATCH/out"; then
  echo "POLICY-HARD-ERROR FAIL: the message must name the policy that is not implemented"
  sed 's/^/    /' "$SCRATCH/out"
  FAIL=1
fi

if grep -qE "panicked at|RUST_BACKTRACE" "$SCRATCH/out" "$SCRATCH/err"; then
  echo "POLICY-HARD-ERROR FAIL: process panicked"
  grep -nE "panicked at|RUST_BACKTRACE" "$SCRATCH/out" "$SCRATCH/err" | sed 's/^/    /'
  FAIL=1
fi

# Explicit --policy allow-all must NOT hit the hard error even with the same credential
# present — the hard error is specific to auto-detected headless, not to credentials
# existing at all. The planted `{}` has no usable OAuth key and CLAUDE_CONFIG_HOME points
# at a store that does not exist, so this run reaches the ordinary "no credential" auth
# path: exit 3 (provider_auth), the same outcome ci/test-auth-negative.sh's "absent" case
# asserts.
rc2=0
env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN \
    CHELA_HOME="$HOME_WITH_CREDS" \
    CLAUDE_CONFIG_HOME="$SCRATCH/no-claude-store" \
    "$BIN" -p "reply exactly OK" --output-format stream-json --policy allow-all \
    > "$SCRATCH/allowall.out" 2> "$SCRATCH/allowall.err" || rc2=$?
if [ "$rc2" -ne 3 ]; then
  echo "POLICY-HARD-ERROR FAIL: --policy allow-all should reach the ordinary auth-failure path (exit 3), got $rc2"
  FAIL=1
fi
if grep -q "policy_not_implemented" "$SCRATCH/allowall.out"; then
  echo "POLICY-HARD-ERROR FAIL: --policy allow-all must not hit the headless hard error"
  sed 's/^/    /' "$SCRATCH/allowall.out"
  FAIL=1
fi
if grep -qE "panicked at|RUST_BACKTRACE" "$SCRATCH/allowall.out" "$SCRATCH/allowall.err"; then
  echo "POLICY-HARD-ERROR FAIL: process panicked"
  grep -nE "panicked at|RUST_BACKTRACE" "$SCRATCH/allowall.out" "$SCRATCH/allowall.err" | sed 's/^/    /'
  FAIL=1
fi

if [ "$FAIL" -eq 0 ]; then
  echo "POLICY-HARD-ERROR ok: auto-detected headless is a hard error (exit 10, policy_not_implemented, names 'headless'); explicit --policy allow-all is unaffected"
else
  exit 1
fi
