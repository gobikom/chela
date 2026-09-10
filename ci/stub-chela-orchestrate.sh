#!/bin/bash
# Stub chela binary for orchestrate CI tests (chela#412 Phase 3).
# Writes canned WorkerResult JSON to --result path based on env vars.
# STUB_EXIT: exit code (default 0)
# STUB_EXIT_SEQUENCE: comma-separated exits for chain simulation (e.g. "5,0")
# STUB_STATUS: WorkerResult status (default "completed")
# STUB_SUMMARY: summary text (default "task done")
# STUB_NONCE_FROM_PROMPT: if "1", extract nonce from -p arg for decision tests
# STUB_SLEEP: sleep this many seconds before exit (for timeout tests)
set -euo pipefail

RESULT_PATH=""
PROMPT=""
PREV=""
for arg in "$@"; do
    [ "$PREV" = "--result" ] && RESULT_PATH="$arg"
    [ "$PREV" = "-p" ] && PROMPT="$arg"
    PREV="$arg"
done

# STUB_EXIT_SEQUENCE drives migration chains (e.g. "5,0" = exit 5 then 0)
if [ -n "${STUB_EXIT_SEQUENCE:-}" ]; then
    SEQ_FILE="${STUB_SEQ_STATE:-/tmp/stub-seq-$$}"
    CALL_NUM=$(cat "$SEQ_FILE" 2>/dev/null || echo 0)
    EXIT_CODE=$(echo "$STUB_EXIT_SEQUENCE" | cut -d',' -f$((CALL_NUM + 1)))
    [ -z "$EXIT_CODE" ] && EXIT_CODE=0
    echo $((CALL_NUM + 1)) > "$SEQ_FILE"
else
    EXIT_CODE="${STUB_EXIT:-0}"
fi

# Extract nonce from prompt for decision stub tests
NONCE=""
if [ "${STUB_NONCE_FROM_PROMPT:-0}" = "1" ] && [ -n "$PROMPT" ]; then
    NONCE=$(echo "$PROMPT" | grep -oP 'DECISION:\K[^:]+' | head -1)
fi
SUMMARY="${STUB_SUMMARY:-task done}"
[ -n "$NONCE" ] && SUMMARY="DECISION:${NONCE}:${STUB_DECISION:-ABORT}"

# Write result to RESULT_PATH (it's a directory for orchestrate, write result-0.json inside)
if [ -n "$RESULT_PATH" ]; then
    if [ -d "$RESULT_PATH" ]; then
        RESULT_FILE="$RESULT_PATH/result-0.json"
    else
        mkdir -p "$(dirname "$RESULT_PATH")"
        RESULT_FILE="$RESULT_PATH"
    fi
    cat > "$RESULT_FILE" <<EOJSON
{"schema":1,"task_id":"stub12345678","session_id":"s_stub","status":"${STUB_STATUS:-completed}","exit_reason":"done","exit_code":$EXIT_CODE,"summary":"${SUMMARY}","artifacts":[],"decisions":[],"pending":[],"truncated":false,"cost":{"input_tokens":10,"output_tokens":5,"cache_read_tokens":0},"git":{"branch":"main","head":"abc1234","dirty":false},"persisted":true,"chain_depth":0,"context_pct_at_exit":15,"duration_secs":1.5}
EOJSON
fi
# Optional sleep for timeout tests
if [ -n "${STUB_SLEEP:-}" ]; then
    sleep "$STUB_SLEEP"
fi
exit "$EXIT_CODE"
