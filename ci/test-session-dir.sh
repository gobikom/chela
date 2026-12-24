#!/usr/bin/env bash
# chela#651 P1a: session-dir mode CLI contract test. Every case is OFFLINE and
# deterministic — no credential, no network, no model turn. Every chela run reads a
# SCRATCH CHELA_HOME (no config.json, so no MCP server, no hook, no override): the
# runner's own ~/.chela config is never loaded (chela#674). The one case that starts a
# detached daemon ends it with a signed `end` frame, and the EXIT trap kills it if any
# assertion stops the script first.
#
# What this proves (and what it deliberately does NOT):
#   PROVES   the argv-validation matrix for --session-dir / --input-format / --detach /
#            --attach / --from-seq / --steal: exit 10 + a `usage` error event, before any
#            runtime work; that --attach refuses a dir that is not a private chela session
#            (no spools, or not mode 0700); that --attach on a dead-pid session whose last
#            event is not process_end reports the failure instead of tailing forever; that
#            replay without --from-seq includes seq 0 and --from-seq N forwards only seq > N;
#            that framed stdout mode fails closed (exit 10) when stdout cannot be written.
#   ALSO PROVES the fork/setsid detach bootstrap end to end: the parent prints the
#            `detached` line with the child's pid; the child creates the dir (0700),
#            kernel.log (0600) and the pid file; the first spool line is the runtime
#            emitter's process_start at seq 0; an unauthenticated junk line is counted
#            into an aggregated input_rejected, not acked; and a REAL signed `end` frame
#            (HMAC-SHA256 over the canonical JSON, computed in python stdlib as an
#            independent cross-implementation check of the hand-rolled Rust HMAC +
#            canonical JSON) is acked and drives the child to a last event of process_end
#            with exit_code 0 and no reason, and `status: ended`.
#   DOES NOT exercise a live model turn, interrupt during a turn, the RLIMIT spool
#            failure, or the reader/queue internals — those are Rust tests:
#            chela-transport (lib.rs spool latch + golden; session_spool/{input,reader,
#            session}.rs), chela-kernel (conversation.rs interrupt tests) and
#            crates/chela/src/session_mode.rs (input-spool overflow).
#
# Dependencies: bash, cargo, grep, stat, and python3 STANDARD LIBRARY only (hmac, hashlib,
# base64, json) for the signed end frame — no third-party module, no jq/yq.
#
# Exit codes: 0 = all assertions held, 1 = an assertion failed, 2 = harness could not run.
set -euo pipefail
# #164 round 2 (A-I1): python 3.11+ (CI) keeps the cwd and a script's own directory off
# sys.path, so a PR-planted json.py / yaml.py / re.py cannot replace a module the python in
# this file imports. Not -I: -I also drops PYTHONPATH, which the gate-dependency self-test uses to
# simulate a missing PyYAML, and the user site, where a local PyYAML may live.
export PYTHONSAFEPATH=1
cd "$(dirname "$0")/.."

command -v cargo > /dev/null || {
    echo "SESSION-DIR FAILED: cargo not on PATH — cannot build the binary under test"
    exit 2
}
command -v python3 > /dev/null || {
    echo "SESSION-DIR FAILED: python3 not on PATH — cannot sign the end frame"
    exit 2
}

SCRATCH="$(mktemp -d)"
DAEMON_PID=""
# chela#674: without this every run loaded the invoking user's ~/.chela/config.json. On
# the CI runner that config names two HTTP MCP servers (timeouts 30 s and 45 s), which
# the detached child connects to inside build_runtime, BEFORE it writes process_start;
# a slow server outlasted the bounded wait below and left the spool empty.
export CHELA_HOME="$SCRATCH/chela-home"
export CLAUDE_CONFIG_HOME="$SCRATCH/no-claude-store"
mkdir -m 700 "$CHELA_HOME"
cleanup() {
    if [ -n "$DAEMON_PID" ] && kill -0 "$DAEMON_PID" 2>/dev/null; then
        kill -KILL "$DAEMON_PID" 2>/dev/null || true
    fi
    rm -rf "$SCRATCH"
}
trap cleanup EXIT

echo "SESSION-DIR: building chela"
cargo build --quiet --locked -p chela
BIN="${CARGO_TARGET_DIR:-$(pwd)/target}/debug/chela"
[ -x "$BIN" ] || {
    echo "SESSION-DIR FAILED: $BIN not built or not executable (CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-unset, so ./target in this checkout})"
    exit 2
}

FAIL=0
fail() {
    echo "SESSION-DIR FAIL: $1"
    shift
    for file in "$@"; do show "$file"; done
    FAIL=1
}

# show <file>: the first 40 lines, indented, labelled; a missing or empty file says so
# instead of printing nothing (chela#674: the failing run's output could not tell an
# empty spool from a missing one).
show() {
    if [ ! -e "$1" ]; then
        echo "    --- $1: MISSING"
    elif [ ! -s "$1" ]; then
        echo "    --- $1: EMPTY (0 bytes)"
    else
        echo "    --- $1 (first 40 of $(wc -l < "$1") lines):"
        head -n 40 "$1" | sed 's/^/    /'
    fi
}

run_chela() { # run_chela <stdin-file> <args...>; sets RC, output in $SCRATCH/out + err
    local input="$1"; shift
    RC=0
    env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN "$BIN" "$@" \
        > "$SCRATCH/out" 2> "$SCRATCH/err" < "$input" || RC=$?
}

# Usage-class assertions: exit 10 with a structured usage error event on stdout.
usage_case() {
    local desc="$1"; shift
    run_chela /dev/null "$@"
    if [ "$RC" -ne 10 ]; then
        fail "$desc — expected exit 10, got $RC" "$SCRATCH/err" "$SCRATCH/out"
    elif ! grep -q '"type":"error"' "$SCRATCH/out" || ! grep -q '"code":"usage"' "$SCRATCH/out"; then
        fail "$desc — expected a usage error event on stdout" "$SCRATCH/out"
    elif grep -qE "panicked at|RUST_BACKTRACE" "$SCRATCH/out" "$SCRATCH/err"; then
        fail "$desc — process panicked" "$SCRATCH/err"
    else
        echo "SESSION-DIR ok: $desc (exit 10, usage error event)"
    fi
}

usage_case "--session-dir without --input-format is rejected" \
    --interactive --session-dir "$SCRATCH/s1"
usage_case "--input-format without --interactive is rejected" \
    -p "hi" --input-format stream-json
usage_case "--input-format json (unsupported value) is rejected" \
    --interactive --input-format json
usage_case "--detach without --session-dir is rejected" \
    --interactive --detach
usage_case "--from-seq without --attach is rejected" \
    --from-seq 3
usage_case "--steal without --attach is rejected" \
    --steal
usage_case "--attach with -p is rejected" \
    --attach "$SCRATCH/s2" -p "hi"
usage_case "--attach with --session-dir is rejected" \
    --attach "$SCRATCH/s3" --session-dir "$SCRATCH/s4" --input-format stream-json
usage_case "--attach with --detach is rejected" \
    --attach "$SCRATCH/s5" --detach

# A private session-dir fixture, shaped like the kernel creates one: dir 0700, the two
# spools and the attach lock 0600, and a pid file.
make_session() { # make_session <dir> <pid> < events
    mkdir -m 700 "$1"
    cat > "$1/events.ndjson"
    : > "$1/input.ndjson"
    : > "$1/attach.lock"
    chmod 600 "$1/events.ndjson" "$1/input.ndjson" "$1/attach.lock"
    printf '%s\n' "$2" > "$1/pid"
}

# Attach refuses a dir that is not a private chela session.
mkdir -m 700 "$SCRATCH/no-spool-dir"
run_chela /dev/null --attach "$SCRATCH/no-spool-dir"
if [ "$RC" -ne 1 ] || ! grep -q "events.ndjson" "$SCRATCH/err"; then
    fail "attach to a dir without spools — expected exit 1 naming events.ndjson (got $RC)" "$SCRATCH/err"
else
    echo "SESSION-DIR ok: attach to a dir without spools exits 1 naming events.ndjson"
fi
printf '%s\n' '{"seq":0,"type":"process_start"}' | make_session "$SCRATCH/open-session" 4194304
chmod 755 "$SCRATCH/open-session"
run_chela /dev/null --attach "$SCRATCH/open-session"
if [ "$RC" -ne 1 ] || ! grep -q "mode 0700" "$SCRATCH/err"; then
    fail "attach to a 0755 session dir — expected exit 1 naming mode 0700 (got $RC)" "$SCRATCH/err"
else
    echo "SESSION-DIR ok: attach refuses a session dir that is not mode 0700"
fi

# Attach to a dead-pid session that never wrote process_end: the failure report fires
# (exit 1) instead of tailing an abandoned spool forever. stdin stays OPEN (a fifo held by
# a sleeper) so only the dead-pid path can end the attach.
printf '%s\n' '{"seq":0,"type":"process_start"}' | make_session "$SCRATCH/dead-session" 4194304
mkfifo "$SCRATCH/held-stdin"
sleep 30 > "$SCRATCH/held-stdin" &
HOLDER=$!
run_chela "$SCRATCH/held-stdin" --attach "$SCRATCH/dead-session"
kill "$HOLDER" 2>/dev/null || true
if [ "$RC" -ne 1 ] || ! grep -q "no process_end" "$SCRATCH/err"; then
    fail "attach to dead session — expected exit 1 with the failure report (got $RC)" "$SCRATCH/err" "$SCRATCH/out"
else
    echo "SESSION-DIR ok: attach to a dead-pid session without process_end reports failure"
fi

# Replay of a cleanly ended session: without --from-seq every event INCLUDING seq 0 is
# replayed; with --from-seq 1 only seq > 1. Exit 0 either way.
make_session "$SCRATCH/ended-session" 4194304 <<'LINES'
{"seq":0,"type":"process_start"}
{"seq":1,"type":"turn_start"}
{"seq":2,"type":"process_end","exit_code":0}
LINES
run_chela /dev/null --attach "$SCRATCH/ended-session"
if [ "$RC" -ne 0 ] || ! grep -q '"seq":0,' "$SCRATCH/out" || ! grep -q '"seq":2,' "$SCRATCH/out"; then
    fail "attach replay without --from-seq — expected exit 0 and seq 0..2 (got $RC)" "$SCRATCH/err" "$SCRATCH/out"
else
    echo "SESSION-DIR ok: --attach without --from-seq replays everything, seq 0 included"
fi
run_chela /dev/null --attach "$SCRATCH/ended-session" --from-seq 1
if [ "$RC" -ne 0 ]; then
    fail "attach replay --from-seq 1 — expected exit 0, got $RC" "$SCRATCH/err" "$SCRATCH/out"
elif grep -qE '"seq":(0|1),' "$SCRATCH/out" || ! grep -q '"seq":2,' "$SCRATCH/out"; then
    fail "--from-seq 1 must replay seq 2 only" "$SCRATCH/out"
else
    echo "SESSION-DIR ok: --attach --from-seq 1 replays only seq > 1"
fi

# The dead-pid end of a follow, with stdin held OPEN so only the pid check can end it:
# a clean process_end (exit_code 0) exits 0; a fail-closed one (exit_code 10 with a
# reason) exits 1 and names the mapped cause — never "the session has ended".
attach_held() { # attach_held <dir>; sets RC
    mkfifo "$SCRATCH/held-$1-stdin"
    sleep 30 > "$SCRATCH/held-$1-stdin" &
    local holder=$!
    run_chela "$SCRATCH/held-$1-stdin" --attach "$SCRATCH/$1"
    kill "$holder" 2>/dev/null || true
}
attach_held ended-session
if [ "$RC" -ne 0 ] || ! grep -q "the session has ended" "$SCRATCH/err"; then
    fail "attach to a cleanly ended dead-pid session — expected exit 0 (got $RC)" "$SCRATCH/err"
else
    echo "SESSION-DIR ok: attach to a cleanly ended session exits 0 via the dead-pid check"
fi
make_session "$SCRATCH/failed-session" 4194304 <<'LINES'
{"seq":0,"type":"process_start"}
{"seq":1,"type":"process_end","exit_code":10,"reason":"input_spool_overflow"}
LINES
attach_held failed-session
if [ "$RC" -ne 1 ] || ! grep -q "input spool exceeded 64 MiB" "$SCRATCH/err" \
    || grep -q "the session has ended" "$SCRATCH/err"; then
    fail "attach to a fail-closed session — expected exit 1 naming the mapped cause (got $RC)" "$SCRATCH/err"
else
    echo "SESSION-DIR ok: attach to a fail-closed session exits 1 naming the cause"
fi

# Framed stdout mode with stdout on /dev/full: every event write fails with ENOSPC, so the
# session must fail closed (exit 10) at once — not run on, and never exit 0. stdin stays
# open (a sleeping writer) so a stdin EOF cannot be what ends it.
KEY_LINE='{"type":"auth_init","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}'
mkfifo "$SCRATCH/full-stdin"
{ printf '%s\n' "$KEY_LINE"; exec sleep 30; } > "$SCRATCH/full-stdin" &
WRITER=$!
RC=0
START=$SECONDS
env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN -u GLM_API_KEY \
    OPENAI_API_KEY=dummy-offline-key-no-model-turn \
    "$BIN" --interactive --input-format stream-json \
    < "$SCRATCH/full-stdin" > /dev/full 2> "$SCRATCH/full-err" || RC=$?
ELAPSED=$((SECONDS - START))
kill "$WRITER" 2>/dev/null || true
# The marker is printed only when the session ENDED because of the delivery failure
# (process_end.reason delivery_failed); auth_init and startup exits never reach it, and
# any other ending cause prints its own cause instead.
if [ "$RC" -ne 10 ] || [ "$ELAPSED" -ge 20 ] \
    || ! grep -q "event delivery failed — session is fail-closed" "$SCRATCH/full-err"; then
    fail "framed stdout to /dev/full — expected exit 10 with the delivery-failure marker before stdin closes (got $RC after ${ELAPSED}s)" "$SCRATCH/full-err"
else
    echo "SESSION-DIR ok: framed stdout delivery failure fails closed (exit 10 in ${ELAPSED}s)"
fi

# Spool on a full disk AND stderr unwritable (L2 I2): `ulimit -f 0` makes every spool
# write EFBIG (chela ignores SIGXFSZ), stderr is /dev/full. The fail-closed path must not
# depend on stderr: exit 10, never a panic (101). An invalid registry deliberately
# triggers an advisory diagnostic before the spool opens, even on a clean runner.
printf '%s\n' '[' > "$SCRATCH/invalid-model-registry.yaml"
mkfifo "$SCRATCH/fsz-stdin"
{ printf '%s\n' "$KEY_LINE"; exec sleep 30; } > "$SCRATCH/fsz-stdin" &
WRITER=$!
RC=0
START=$SECONDS
( ulimit -f 0; exec env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN -u GLM_API_KEY \
    OPENAI_API_KEY=dummy-offline-key-no-model-turn \
    "$BIN" --model-registry "$SCRATCH/invalid-model-registry.yaml" \
    --interactive --input-format stream-json --session-dir "$SCRATCH/fsz" \
    < "$SCRATCH/fsz-stdin" > /dev/null 2> /dev/full ) || RC=$?
ELAPSED=$((SECONDS - START))
kill "$WRITER" 2>/dev/null || true
if [ "$RC" -ne 10 ] || [ "$ELAPSED" -ge 20 ] || [ -s "$SCRATCH/fsz/events.ndjson" ]; then
    fail "spool EFBIG with stderr on /dev/full — expected exit 10, empty spool (got $RC after ${ELAPSED}s)"
else
    echo "SESSION-DIR ok: spool write failure with unwritable stderr fails closed (exit 10, no panic)"
fi

# Detach integration: auth_init crosses the parent's stdin (consumed pre-fork); every
# later line goes to the INPUT SPOOL the detached child tails. The feeder first appends an
# unauthenticated junk line, then an `end` frame signed with python's own HMAC +
# canonical JSON (sorted keys, compact separators), independently of the Rust code.
DET="$SCRATCH/detach-session"
KEY_B64="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="   # 32 zero bytes
DETACH_RC=0
(
  python3 - "$KEY_B64" "$DET" <<'PYEOF'
import base64, hashlib, hmac, json, os, sys, time
key = base64.b64decode(sys.argv[1])
def sign(frame):
    canonical = json.dumps(frame, sort_keys=True, separators=(",", ":"))
    mac = hmac.new(key, canonical.encode(), hashlib.sha256).digest()
    frame["mac"] = base64.b64encode(mac).decode()
    return json.dumps(frame, separators=(",", ":"))
print(json.dumps({"type": "auth_init", "key": sys.argv[1]}))
sys.stdout.flush()
spool = sys.argv[2] + "/input.ndjson"
for _ in range(40):  # bounded wait for the child to create the spools
    if os.path.exists(spool):
        break
    time.sleep(0.25)
with open(spool, "a") as handle:
    handle.write('{"type":"prompt","id":"junk","epoch":0,"n":1,"mac":"forged"}\n')
    handle.write(sign({"type": "end", "id": "t-end", "epoch": 0, "n": 1}) + "\n")
time.sleep(0.5)
PYEOF
) | env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN -u GLM_API_KEY \
      OPENAI_API_KEY=dummy-offline-key-no-model-turn \
      "$BIN" --interactive --input-format stream-json --session-dir "$DET" --detach \
      > "$SCRATCH/detach-out" 2> "$SCRATCH/detach-err" || DETACH_RC=$?
DAEMON_PID="$(sed -n 's/.*"type":"detached","pid":\([0-9]*\).*/\1/p' "$SCRATCH/detach-out")"
if [ "$DETACH_RC" -ne 0 ] || [ -z "$DAEMON_PID" ]; then
    fail "--detach bootstrap — expected exit 0 and a detached line with a pid (exit $DETACH_RC)" \
        "$SCRATCH/detach-out" "$SCRATCH/detach-err"
else
    echo "SESSION-DIR ok: --detach prints the detached line (pid $DAEMON_PID, parent exit 0)"
fi
# Bounded wait (60 s) for the child to exit. The child writes process_end before it
# exits, so once it is gone the spool is final and the checks below read all of it
# (process_end last included). A child still running at the bound is reported as
# such, never a silent fall-through into those checks (chela#674).
DAEMON_ALIVE=yes
WAITED=0
for _ in $(seq 1 120); do
    if [ -n "$DAEMON_PID" ] && ! kill -0 "$DAEMON_PID" 2>/dev/null; then
        DAEMON_ALIVE=no
        break
    fi
    sleep 0.5
    WAITED=$((WAITED + 1))
done
LAST="$(tail -n 1 "$DET/events.ndjson" 2>/dev/null || true)"
if [ -z "$DAEMON_PID" ]; then
    :   # the bootstrap failure is already reported above
elif [ "$DAEMON_ALIVE" = yes ]; then
    fail "detached child (pid $DAEMON_PID) still running after $((WAITED / 2)) s — it never consumed the signed end frame" \
        "$DET/events.ndjson" "$DET/kernel.log" "$SCRATCH/detach-err"
elif [ ! -d "$DET" ]; then
    fail "--detach child never created the session dir"
elif [ "$(stat -c %a "$DET")" != 700 ] || [ "$(stat -c %a "$DET/kernel.log")" != 600 ]; then
    fail "session dir must be 0700 and kernel.log 0600 (got $(stat -c %a "$DET") / $(stat -c %a "$DET/kernel.log" 2>/dev/null))"
elif [ "$(cat "$DET/pid" 2>/dev/null)" != "$DAEMON_PID" ]; then
    fail "pid file must hold the detached pid $DAEMON_PID" "$DET/pid"
elif ! grep -q '^{"seq":0,.*"type":"process_start"' <<<"$(sed -n 1p "$DET/events.ndjson")"; then
    # process_start is emitted through the runtime bundle's own emitter (the one the
    # kernel's turn observer holds): seq 0 in the spool proves they are the same emitter.
    # Holds for this run's options only: a non-fatal startup event (policy_waived,
    # mcp_init_failed) can still take seq 0 first — tracked in chela#678.
    fail "first spool line must be process_start at seq 0 (runtime emitter == spool)" \
        "$DET/events.ndjson" "$DET/kernel.log"
elif ! grep -q '"mcp_server_count":0' <<<"$(sed -n 1p "$DET/events.ndjson")"; then
    # Hermeticity guard (chela#674): the scratch CHELA_HOME has no MCP server, so a
    # non-zero count means the run read a real config again.
    fail "process_start must report mcp_server_count 0 (scratch CHELA_HOME, no MCP)" \
        "$DET/events.ndjson" "$DET/kernel.log"
elif ! grep -q '"input_id":"t-end","status":"accepted"' "$DET/events.ndjson"; then
    fail "the signed end frame must be acked accepted" "$DET/events.ndjson" "$DET/kernel.log"
elif ! grep -q '"type":"input_rejected","count":1,' "$DET/events.ndjson" \
    || grep -q '"input_id":"junk"' "$DET/events.ndjson"; then
    fail "the junk line must be aggregated into input_rejected, never acked" "$DET/events.ndjson"
elif ! grep -q '"type":"process_end"' <<<"$LAST" \
    || ! grep -q '"exit_code":0' <<<"$LAST" \
    || grep -q '"reason"' <<<"$LAST"; then
    fail "last event must be process_end with exit_code 0 and no reason" "$DET/events.ndjson" "$DET/kernel.log"
elif [ "$(cat "$DET/status" 2>/dev/null)" != ended ]; then
    fail "status must be ended" "$DET/status" "$DET/kernel.log"
else
    echo "SESSION-DIR ok: detached child acks the signed end, aggregates junk, ends clean (status ended)"
fi

if [ "$FAIL" -ne 0 ]; then
    echo "SESSION-DIR FAILED: one or more assertions failed"
    exit 1
fi
echo "SESSION-DIR ok: all session-dir CLI contract assertions held"
