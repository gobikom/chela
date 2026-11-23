#!/usr/bin/env bash
# chela#103 M1b: `HeadlessPolicy` replaces M1a's hard error. This file used to be named
# test-policy-headless-hard-error.sh and pinned exit 10 / "policy_not_implemented" for
# auto-detected headless — that behaviour is exactly what M1b removes, so keeping the old
# filename or the old assertions here would itself be a claim-drift instance of the kind
# scripts/claim-drift-gate.sh exists to catch elsewhere.
#
# What THIS script proves is CLI wiring only: auto-detected `headless` now reaches the same
# ordinary startup path as any other policy engine (here, the offline auth-failure path,
# since neither case below has a usable credential) rather than short-circuiting into the
# removed hard error. It does NOT exercise L1 capability denial or L2's credential-negative
# matrix — those need a `bash` tool call to actually happen, which requires a live model
# turn this offline CI script cannot drive. That coverage lives in
# crates/chela-policy/src/lib.rs (`HeadlessPolicy` unit tests) and
# crates/chela-kernel/src/conversation.rs (the terminal-denial runtime test).
set -euo pipefail
cd "$(dirname "$0")/.."

command -v cargo > /dev/null || {
  echo "POLICY-ENFORCEMENT FAILED: cargo not on PATH — cannot build the binary under test"
  exit 2
}

SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT

echo "POLICY-ENFORCEMENT: building chela"
cargo build --quiet -p chela
BIN="${CARGO_TARGET_DIR:-$(pwd)/target}/debug/chela"
[ -x "$BIN" ] || {
  echo "POLICY-ENFORCEMENT FAILED: $BIN not built or not executable (CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-unset, so ./target in this checkout})"
  exit 2
}

FAIL=0

# Auto-detect only checks the credential file EXISTS, not that it parses or is valid — a
# corrupt or expired credential must still route into headless, same as a good one would.
# The content here is deliberately not a real credential: this case must never reach auth
# successfully either way, so the interesting assertion is what it does NOT do (hard-error).
HOME_WITH_CREDS="$SCRATCH/home-with-creds"
mkdir -p "$HOME_WITH_CREDS"
printf '{}' > "$HOME_WITH_CREDS/credentials.json"
chmod 600 "$HOME_WITH_CREDS/credentials.json"

rc=0
env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN \
    CHELA_HOME="$HOME_WITH_CREDS" \
    CLAUDE_CONFIG_HOME="$SCRATCH/no-claude-store" \
    "$BIN" -p "reply exactly OK" --output-format stream-json \
    > "$SCRATCH/out" 2> "$SCRATCH/err" || rc=$?

# The M1a hard error is gone: auto-detected headless now reaches the ordinary auth path
# (exit 3, provider_auth) exactly as --policy allow-all does below — same outcome
# ci/test-auth-negative.sh's "absent" case asserts, since `{}` has no usable OAuth key.
if [ "$rc" -ne 3 ]; then
  echo "POLICY-ENFORCEMENT FAIL: expected exit 3 (provider_auth) for auto-detected headless with no usable credential, got $rc"
  FAIL=1
fi

if grep -q "policy_not_implemented" "$SCRATCH/out"; then
  echo "POLICY-ENFORCEMENT FAIL: auto-detected headless must not hit the removed hard error"
  sed 's/^/    /' "$SCRATCH/out"
  FAIL=1
fi

if ! grep -q '"type":"error"' "$SCRATCH/out" || ! grep -q '"code":"provider_auth"' "$SCRATCH/out"; then
  echo "POLICY-ENFORCEMENT FAIL: expected a provider_auth error event on stdout"
  sed 's/^/    /' "$SCRATCH/out"
  FAIL=1
fi

if grep -qE "panicked at|RUST_BACKTRACE" "$SCRATCH/out" "$SCRATCH/err"; then
  echo "POLICY-ENFORCEMENT FAIL: process panicked"
  grep -nE "panicked at|RUST_BACKTRACE" "$SCRATCH/out" "$SCRATCH/err" | sed 's/^/    /'
  FAIL=1
fi

# Explicit --policy allow-all, same credential present: unaffected by any of the above,
# reaches the identical ordinary auth-failure path.
rc2=0
env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN \
    CHELA_HOME="$HOME_WITH_CREDS" \
    CLAUDE_CONFIG_HOME="$SCRATCH/no-claude-store" \
    "$BIN" -p "reply exactly OK" --output-format stream-json --policy allow-all \
    > "$SCRATCH/allowall.out" 2> "$SCRATCH/allowall.err" || rc2=$?
if [ "$rc2" -ne 3 ]; then
  echo "POLICY-ENFORCEMENT FAIL: --policy allow-all should reach the ordinary auth-failure path (exit 3), got $rc2"
  FAIL=1
fi
if grep -qE "panicked at|RUST_BACKTRACE" "$SCRATCH/allowall.out" "$SCRATCH/allowall.err"; then
  echo "POLICY-ENFORCEMENT FAIL: process panicked"
  grep -nE "panicked at|RUST_BACKTRACE" "$SCRATCH/allowall.out" "$SCRATCH/allowall.err" | sed 's/^/    /'
  FAIL=1
fi

if [ "$FAIL" -eq 0 ]; then
  echo "POLICY-ENFORCEMENT ok: auto-detected headless reaches the ordinary startup path (exit 3, provider_auth, no hard error); explicit --policy allow-all is unaffected"
else
  exit 1
fi
