#!/usr/bin/env bash
# chela#876 PR-A scripted repro: paste during a busy plain --interactive turn.
#
# Reproduces and then proves the fix for issue #876: with the fix, a multi-line
# bracketed paste made while a turn runs is delivered as ONE next turn with its
# newlines kept; without it, every pasted line becomes its own prompt.
#
# Requirements (each checked at runtime; the script SKIPs when one is absent):
#   - CHELA_REPRO=1   explicit opt-in: the busy turn is a REAL model call
#   - tmux
#   - a built chela binary (CHELA_BIN or cargo build first)
#   - when opted in, working provider credentials for CHELA_REPRO_MODEL
#     (default chatgpt-codex/gpt-6.2-sol) — no stub provider ships in plain mode (chela#876)
#
# Usage: CHELA_REPRO=1 scripts/repro-busy-paste.sh
set -euo pipefail

SESSION="repro876-$$"   # hyphen: tmux rewrites a dot to '_' at creation but NOT in -t lookups
DIR="$(mktemp -d /tmp/repro876.XXXXXX)"
CAP="$DIR/capture.txt"
MODEL="${CHELA_REPRO_MODEL:-chatgpt-codex/gpt-6.2-sol}"
CHELA_BIN="${CHELA_BIN:-$(pwd)/target/debug/chela}"

cleanup() {
    tmux kill-session -t "$SESSION" 2>/dev/null || true
    rm -rf "$DIR"
}
trap cleanup EXIT

[ "${CHELA_REPRO:-0}" = "1" ] || { echo "SKIP: set CHELA_REPRO=1 to opt into a live model run"; exit 0; }
command -v tmux >/dev/null || { echo "SKIP: tmux not present"; exit 0; }
[ -x "$CHELA_BIN" ] || { echo "SKIP: no chela binary at $CHELA_BIN (cargo build first)"; exit 0; }

capture() {
    tmux capture-pane -p -t "$SESSION" > "$CAP" 2>/dev/null ||
        { echo "FAIL: tmux session died unexpectedly"; exit 1; }
    grep -v '^chela: queued' "$CAP" > "$CAP.filtered"
}

tmux new-session -d -s "$SESSION" -c "$DIR" "$CHELA_BIN" --interactive --model "$MODEL"

# Wait for the idle prompt; a missing prompt means startup failed.
PROMPT_SEEN=0
for _ in $(seq 1 60); do
    capture
    if grep -q "❯" "$CAP.filtered"; then PROMPT_SEEN=1; break; fi
    sleep 1
done
[ "$PROMPT_SEEN" = 1 ] || {
    echo "FAIL: chela never showed an idle prompt in 60s — check credentials/startup"
    exit 1
}

# Start a turn, then paste a multi-line block WHILE it runs (bracketed paste,
# so the buffer's newlines are kept) — the busy-paste path of #876.
# The buffer must NOT contain the bracket markers: chela enables mode 2004,
# so `paste-buffer -p` wraps the buffer itself. Pre-marking it double-wraps
# the stream — the inner markers become paste-body text and the stray outer
# end marker leaks through as a junk second prompt (found by running this
# script against a live pane).
tmux send-keys -t "$SESSION" -l "Count slowly from 1 to 30, one number per sentence."
tmux send-keys -t "$SESSION" Enter
sleep 2   # let the turn start (spinner visible)
printf '%s' $'PASTE_A\nPASTE_B\nPASTE_C' | tmux load-buffer -
tmux paste-buffer -t "$SESSION" -p   # -p: tmux adds the bracket wrapper (mode 2004 is on)
sleep 1
tmux send-keys -t "$SESSION" Enter

# The turn must have been BUSY when the paste arrived: the `chela: queued`
# ack is the proof (checked on the UNfiltered capture). Without this, a turn
# that ended before the paste landed would exercise the idle path and still
# satisfy every assertion below (chela#876 review R2).
sleep 1
capture
grep -q '^chela: queued' "$CAP" || {
    echo "FAIL: turn was not busy when the paste arrived (no queued ack)"
    exit 1
}

# Wait for the busy turn AND the pasted turn to finish. The pasted block must
# appear OUTSIDE the ack lines (the filtered capture) — ack-only matches never
# break this loop, so a PASS requires the queued paste to have run as a turn.
TURN_SEEN=0
for _ in $(seq 1 300); do
    capture
    if grep -q "PASTE_B" "$CAP.filtered" && grep -qE "complete|❯" "$CAP.filtered"; then
        TURN_SEEN=1
        break
    fi
    sleep 1
done
[ "$TURN_SEEN" = 1 ] || {
    echo "FAIL: the queued paste never ran as a turn in 300s (only acked)"
    exit 1
}

capture
FAIL=0
grep -q "PASTE_A" "$CAP.filtered" || { echo "FAIL: pasted text never ran as a turn"; FAIL=1; }
grep -q "PASTE_B" "$CAP.filtered" || { echo "FAIL: pasted newlines were not kept"; FAIL=1; }
grep -q "PASTE_C" "$CAP.filtered" || { echo "FAIL: pasted block was split"; FAIL=1; }

# The paste must appear as ONE prompt: PASTE_A/B/C consecutive lines under a
# single task header, not three separate turns (checked on the filtered
# capture so the ack line can never satisfy it).
if grep -qE "PASTE_B.*❯|❯.*PASTE_A" "$CAP.filtered"; then
    echo "FAIL: paste split across prompts (pre-fix behaviour)"; FAIL=1
fi

[ "$FAIL" -eq 0 ] && echo "PASS: busy paste delivered as one turn, newlines kept"
exit "$FAIL"
