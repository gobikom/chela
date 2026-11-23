#!/usr/bin/env bash
# chela#412 Phase 1: Black-box test for --result worker protocol.
# Cases 1-4 exercise the startup/error/panic/default-features paths.
set -euo pipefail
cd "$(dirname "$0")/.."

command -v cargo > /dev/null || {
  echo "WORKER-RESULT FAILED: cargo not on PATH"
  exit 2
}

SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT

echo "WORKER-RESULT: building default chela (debug)"
cargo build --quiet -p chela
BIN="${CARGO_TARGET_DIR:-$(pwd)/target}/debug/chela"
# The test-hooks build goes in a persistent subdir of the same target dir, not in $SCRATCH:
# a fresh dir meant a cold full build of chela on every call (~250-400 s under CI load), and
# CI calls this script twice per run (its own step + the gate-dependency self-test). Its own
# dir keeps the feature build from invalidating the default one; per-runner ownership follows
# CARGO_TARGET_DIR (chela#708). Local runs: ./target/test-hooks.
HOOKS_TARGET="${CARGO_TARGET_DIR:-$(pwd)/target}/test-hooks"
[ -x "$BIN" ] || {
  echo "WORKER-RESULT FAILED: $BIN not built or not executable (CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-unset, so ./target in this checkout})"
  exit 2
}

FAIL=0

run_case() {
  local name="$1"
  shift
  echo "--- case: $name ---"
  if "$@"; then
    echo "PASS: $name"
  else
    echo "FAIL: $name"
    FAIL=1
  fi
}

case1_startup_error() {
  local dir="$SCRATCH/case1"
  mkdir -p "$dir"
  chmod 700 "$dir"
  local rc=0
  env -i HOME="$dir" CHELA_HOME="$dir/.chela" PATH="$PATH" \
    "$BIN" -p "x" --result "$dir/r.json" --output-format stream-json \
    > "$dir/out.ndjson" 2>"$dir/err.txt" || rc=$?
  [ "$rc" -eq 3 ] || { echo "expected exit 3, got $rc"; return 1; }
  [ -f "$dir/r.json" ] || { echo "result file missing"; return 1; }
  local status; status=$(jq -r .status "$dir/r.json") || { echo "jq failed"; return 1; }
  [ "$status" = "error" ] || { echo "status=$status, expected error"; return 1; }
  local reason; reason=$(jq -r .exit_reason "$dir/r.json") || { echo "jq failed"; return 1; }
  [ "$reason" = "startup" ] || { echo "exit_reason=$reason, expected startup"; return 1; }
  local code; code=$(jq -r .exit_code "$dir/r.json") || { echo "jq failed"; return 1; }
  [ "$code" = "3" ] || { echo "exit_code=$code, expected 3"; return 1; }
  local sid; sid=$(jq -r .session_id "$dir/r.json") || { echo "jq failed"; return 1; }
  [ "$sid" = "null" ] || { echo "session_id=$sid, expected null"; return 1; }
  local persisted; persisted=$(jq -r .persisted "$dir/r.json") || { echo "jq failed"; return 1; }
  [ "$persisted" = "false" ] || { echo "persisted=$persisted, expected false"; return 1; }
  local schema; schema=$(jq -r .schema "$dir/r.json") || { echo "jq failed"; return 1; }
  [ "$schema" = "1" ] || { echo "schema=$schema, expected 1"; return 1; }
  # No tmp files
  local tmps; tmps=$(find "$dir" -name "*.tmp" | wc -l)
  [ "$tmps" -eq 0 ] || { echo "tmp files found: $tmps"; return 1; }
  # File mode
  local mode; mode=$(stat -c %a "$dir/r.json")
  [ "$mode" = "600" ] || { echo "mode=$mode, expected 600"; return 1; }
  # No panic text
  if grep -qE "panicked at|RUST_BACKTRACE|note: run with" "$dir/out.ndjson" "$dir/err.txt" 2>/dev/null; then
    echo "panic text found in output"
    return 1
  fi
  return 0
}

case2_parse_errors() {
  local dir="$SCRATCH/case2"
  mkdir -p "$dir"
  # --result requires -p
  local rc=0
  env -i HOME="$dir" PATH="$PATH" \
    "$BIN" --interactive --result "$dir/x" \
    > "$dir/out1.txt" 2>"$dir/err1.txt" || rc=$?
  [ "$rc" -ne 0 ] || { echo "expected non-zero exit for --interactive --result"; return 1; }
  if ! grep -q "requires -p" "$dir/err1.txt"; then
    echo "missing 'requires -p' message"
    return 1
  fi
  # nonexistent parent dir
  rc=0
  env -i HOME="$dir" CHELA_HOME="$dir/.chela" PATH="$PATH" \
    "$BIN" -p "x" --result "/nonexistent-dir-chela-412/r.json" --output-format stream-json \
    > "$dir/out2.ndjson" 2>"$dir/err2.txt" || rc=$?
  [ "$rc" -eq 10 ] || { echo "expected exit 10 for bad path, got $rc"; return 1; }
  [ ! -d "/nonexistent-dir-chela-412" ] || { echo "directory was created"; return 1; }
  # No panic text
  if grep -qE "panicked at|RUST_BACKTRACE|note: run with" "$dir/out2.ndjson" "$dir/err2.txt" 2>/dev/null; then
    echo "panic text found in output"
    return 1
  fi
  return 0
}

case3_panic_arm() {
  echo "WORKER-RESULT: building test-hooks chela (debug)"
  cargo build --quiet -p chela --features test-hooks --target-dir "$HOOKS_TARGET"
  local BIN_HOOKS="$HOOKS_TARGET/debug/chela"
  [ -x "$BIN_HOOKS" ] || {
    echo "FAIL: feature binary $BIN_HOOKS not built or not executable (--target-dir $HOOKS_TARGET)"
    return 1
  }
  local dir="$SCRATCH/case3"
  mkdir -p "$dir"
  chmod 700 "$dir"
  # Pre-create a stale result
  echo '{"status":"completed"}' > "$dir/r.json"
  local rc=0
  env -i HOME="$dir" CHELA_HOME="$dir/.chela" PATH="$PATH" \
    CHELA_TEST_PANIC_TURN=1 ANTHROPIC_API_KEY=test-key-dummy \
    "$BIN_HOOKS" -p "x" --result "$dir/r.json" --output-format stream-json \
    --model claude-sonnet-4-20250514 \
    > "$dir/out.ndjson" 2>"$dir/err.txt" || rc=$?
  [ "$rc" -eq 101 ] || { echo "expected exit 101, got $rc"; return 1; }
  # Stale file should be gone (startup removal)
  [ ! -f "$dir/r.json" ] || { echo "stale r.json should have been removed"; return 1; }
  # No tmp residue
  local tmps; tmps=$(find "$dir" -name "*.tmp" | wc -l)
  [ "$tmps" -eq 0 ] || { echo "tmp files found: $tmps"; return 1; }
  # Panic text SHOULD be present
  if ! grep -qE "panicked at|RUST_BACKTRACE|note: run with" "$dir/err.txt" 2>/dev/null; then
    echo "panic text expected but not found"
    return 1
  fi
  return 0
}

case4_default_no_hook() {
  local hook_literal="chela test-hooks: CHELA_TEST_PANIC_TURN"
  local BIN_HOOKS="$HOOKS_TARGET/debug/chela"
  if grep -q "$hook_literal" "$BIN" 2>/dev/null; then
    echo "default binary contains hook literal"
    return 1
  fi
  if ! grep -q "$hook_literal" "$BIN_HOOKS" 2>/dev/null; then
    echo "hooks binary does NOT contain hook literal"
    return 1
  fi
  return 0
}

run_case "case1: startup error (Hook C)" case1_startup_error
run_case "case2: parse errors" case2_parse_errors
run_case "case3: panic arm (feature build)" case3_panic_arm
run_case "case4: default binary has no hook" case4_default_no_hook

echo ""
if [ "$FAIL" -eq 0 ]; then
  echo "WORKER-RESULT: ALL PASSED"
else
  echo "WORKER-RESULT: SOME FAILED"
  exit 1
fi
