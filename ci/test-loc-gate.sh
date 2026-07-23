#!/usr/bin/env bash
# Self-test (Plan A T2 / AC2): prove loc-gate exits nonzero on an over-budget fixture.
# Generates a temp over-budget file, asserts failure, cleans up. Never leaves artifacts.
set -euo pipefail
cd "$(dirname "$0")/.."
DUMMY=crates/chela-transport/src/__locgate_dummy.rs
trap 'rm -f "$DUMMY"' EXIT
seq 1 2000 | sed 's/^/const _X/;s/$/: u8 = 0;/' > "$DUMMY"
if scripts/loc-gate.sh > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: gate passed an over-budget crate"; exit 1
fi
rm -f "$DUMMY"; trap - EXIT
scripts/loc-gate.sh > /dev/null
echo "SELF-TEST ok: gate fails over-budget and passes clean tree"
