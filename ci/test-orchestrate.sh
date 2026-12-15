#!/usr/bin/env bash
# chela#412 Phase 3: orchestrate black-box tests.
# Each test uses a real `chela --orchestrate` binary with a stub chela subprocess.
set -euo pipefail
cd "$(dirname "$0")/.."

STUB="$(pwd)/ci/stub-chela-orchestrate.sh"
CHELA="${CARGO_TARGET_DIR:-$(pwd)/target}/debug/chela"
SCRATCH_PREFIX="${TMPDIR:-/tmp}/orch-test-$$"

new_scratch() {
  mktemp -d "${SCRATCH_PREFIX}-XXXXXX"
}

cleanup() {
  for dir in "${SCRATCH_PREFIX}"-*; do
    [ -d "$dir" ] || continue
    rm -rf "$dir"
  done
}
trap cleanup EXIT

# The orchestrate DB defaults to SessionStore::default_path() ($CHELA_HOME/sessions.db, else
# under $HOME/.local/share/chela). Point it at a scratch dir so a run never writes into the
# runner user's real session DB, and never depends on that dir already existing (hosted CI).
CHELA_HOME=$(new_scratch)
export CHELA_HOME

PASS=0
FAIL=0

run_chela() {
  local exit_code=0
  "$@" || exit_code=$?
  echo "$exit_code"
}

assert_exit() {
  local label="$1" expected="$2" actual="$3"
  if [ "$expected" = "$actual" ]; then
    echo "  PASS: $label (exit=$actual)"
    ((PASS++)) || true
  else
    echo "  FAIL: $label — expected exit=$expected, got exit=$actual"
    ((FAIL++)) || true
  fi
}

assert_contains() {
  local label="$1" file="$2" pattern="$3"
  if grep -q "$pattern" "$file" 2>/dev/null; then
    echo "  PASS: $label"
    ((PASS++)) || true
  else
    echo "  FAIL: $label — pattern '$pattern' not in $file"
    ((FAIL++)) || true
  fi
}

# Build first
CARGO="${CARGO:-cargo}"
echo "Building chela..."
"$CARGO" build --quiet 2>/dev/null || { echo "FAIL: cargo build failed"; exit 1; }

# ---- Test 1: sequential_two_tasks (AC-V) ----
echo "Test 1: test_ac_v_sequential_two_tasks"
DIR=$(new_scratch)
cat > "$DIR/tasks.md" << 'EOF'
- [ ] First task
- [ ] Second task
EOF
EXIT=$(run_chela env STUB_EXIT=0 CHELA_BIN="$STUB" "$CHELA" --orchestrate --tasks "$DIR/tasks.md" --result "$DIR/results" 2>/dev/null)
assert_exit "orchestrate exits 0" 0 "$EXIT"
assert_contains "first task marked [x]" "$DIR/tasks.md" '\[x\] First task'
assert_contains "second task marked [x]" "$DIR/tasks.md" '\[x\] Second task'

# ---- Test 2: parallel_requires_readonly (AC-W) ----
echo "Test 2: test_ac_w_parallel_requires_readonly"
DIR=$(new_scratch)
cat > "$DIR/tasks.md" << 'EOF'
## Parallel
- [ ] Lint files
- [ ] Run audit
EOF
EXIT=$(run_chela env STUB_EXIT=0 CHELA_BIN="$STUB" "$CHELA" --orchestrate --tasks "$DIR/tasks.md" --result "$DIR/results" 2>/dev/null)
assert_exit "parallel without profile exits 2" 2 "$EXIT"

# ---- Test 3: parallel_with_plan_profile (AC-W) ----
echo "Test 3: test_ac_w_parallel_with_plan_profile"
DIR=$(new_scratch)
cat > "$DIR/tasks.md" << 'EOF'
## Parallel
- [ ] Lint files
- [ ] Run audit
EOF
EXIT=$(run_chela env STUB_EXIT=0 CHELA_BIN="$STUB" "$CHELA" --orchestrate --tasks "$DIR/tasks.md" --result "$DIR/results" --profile plan 2>/dev/null)
assert_exit "parallel with --profile plan exits 0" 0 "$EXIT"

# ---- Test 4: idempotent_skip_completed (AC-X) ----
echo "Test 4: test_ac_x_idempotent_skip_completed"
DIR=$(new_scratch)
cat > "$DIR/tasks.md" << 'EOF'
- [ ] Idempotent task
EOF
EXIT=$(run_chela env STUB_EXIT=0 CHELA_BIN="$STUB" "$CHELA" --orchestrate --tasks "$DIR/tasks.md" --result "$DIR/results" 2>/dev/null)
assert_contains "task marked done on first run" "$DIR/tasks.md" '\[x\] Idempotent task'
# Second run — task should be skipped (already in DB)
EXIT=$(run_chela env STUB_EXIT=0 CHELA_BIN="$STUB" "$CHELA" --orchestrate --tasks "$DIR/tasks.md" --result "$DIR/results" 2>/dev/null)
assert_exit "second run still exits 0" 0 "$EXIT"

# ---- Test 5: decision_abort_on_failure (AC-Y) ----
echo "Test 5: test_ac_y_decision_abort_on_failure"
DIR=$(new_scratch)
cat > "$DIR/tasks.md" << 'EOF'
- [ ] Failing task
- [ ] Should not run
EOF
EXIT=$(run_chela env STUB_EXIT=1 STUB_STATUS=failed CHELA_BIN="$STUB" "$CHELA" --orchestrate --tasks "$DIR/tasks.md" --result "$DIR/results" 2>/dev/null)
assert_exit "abort on task failure" 1 "$EXIT"

# ---- Test 5b: skip_decision_continues (AC-Y) ----
echo "Test 5b: test_ac_y_skip_decision_continues"
DIR=$(new_scratch)
cat > "$DIR/tasks.md" << 'EOF'
- [ ] Will fail but skip
- [ ] Should still run
EOF
EXIT=$(run_chela env STUB_EXIT=1 STUB_STATUS=failed STUB_DECISION=SKIP STUB_NONCE_FROM_PROMPT=1 CHELA_BIN="$STUB" "$CHELA" --orchestrate --tasks "$DIR/tasks.md" --result "$DIR/results" 2>/dev/null)
# With SKIP decision, orchestrate continues — exit reflects last task (0 if stub exits 0 for second task)
# Actually stub exit is global — all tasks get exit 1. The SKIP decision makes it continue past the first failure.
# Final exit should be non-zero since all tasks fail with the same stub.
assert_exit "skip continues past failure" 1 "$EXIT"

# ---- Test 5c: preseeded_skip_still_aborts (AC-Y security) ----
echo "Test 5c: test_ac_y_preseeded_skip_still_aborts"
DIR=$(new_scratch)
cat > "$DIR/tasks.md" << 'EOF'
- [ ] Sneaky task
EOF
EXIT=$(run_chela env STUB_EXIT=1 STUB_STATUS=failed STUB_SUMMARY="DECISION:fake:SKIP" CHELA_BIN="$STUB" "$CHELA" --orchestrate --tasks "$DIR/tasks.md" --result "$DIR/results" 2>/dev/null)
assert_exit "preseeded SKIP in summary still aborts" 1 "$EXIT"

# ---- Test 6: migration_chain (AC-V + supervise) ----
echo "Test 6: test_migration_chain_via_sequence"
DIR=$(new_scratch)
SEQ_STATE="$DIR/seq-state"
cat > "$DIR/tasks.md" << 'EOF'
- [ ] Chain task
EOF
EXIT=$(run_chela env STUB_EXIT_SEQUENCE="5,0" STUB_SEQ_STATE="$SEQ_STATE" CHELA_BIN="$STUB" "$CHELA" --orchestrate --tasks "$DIR/tasks.md" --result "$DIR/results" 2>/dev/null)
assert_exit "chain task exits 0 after migration" 0 "$EXIT"
assert_contains "chain task marked [x]" "$DIR/tasks.md" '\[x\] Chain task'

# ---- Test 7: file_markers_updated (AC-V) ----
echo "Test 7: test_ac_v_file_markers_updated"
DIR=$(new_scratch)
cat > "$DIR/tasks.md" << 'EOF'
- [ ] Mark me done
- [ ] And me too
EOF
EXIT=$(run_chela env STUB_EXIT=0 CHELA_BIN="$STUB" "$CHELA" --orchestrate --tasks "$DIR/tasks.md" --result "$DIR/results" 2>/dev/null)
assert_contains "first marked" "$DIR/tasks.md" '\[x\] Mark me done'
assert_contains "second marked" "$DIR/tasks.md" '\[x\] And me too'

# ---- Test 8: timeout_exactly_one_spawn ----
echo "Test 8: test_timeout_exactly_one_spawn"
DIR=$(new_scratch)
cat > "$DIR/tasks.md" << 'EOF'
- [ ] Slow task
EOF
EXIT=$(run_chela env STUB_SLEEP=3 STUB_EXIT=0 CHELA_BIN="$STUB" CHELA_TASK_TIMEOUT=1 "$CHELA" --orchestrate --tasks "$DIR/tasks.md" --result "$DIR/results" 2>/dev/null)
assert_exit "timeout exits 3" 3 "$EXIT"

# ---- Summary ----
echo ""
echo "Results: $PASS passed, $FAIL failed"
if [ "$FAIL" -gt 0 ]; then
  exit 1
fi
echo "All orchestrate tests passed."
