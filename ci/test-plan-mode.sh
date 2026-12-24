#!/usr/bin/env bash
# chela#651 P1d (AC-649-AG, AC-649-U protocol half): plan mode end to end against a
# real chela binary. A python3 STANDARD LIBRARY mock provider (http.server) scripts
# the model; the client side signs every frame with python's own HMAC-SHA256 over
# canonical JSON, independently of the Rust code. Offline and deterministic: no
# credential, no network beyond 127.0.0.1, a scratch CHELA_HOME.
#
# What this proves:
#   with --approval-channel, propose_plan and plan_step are offered; a proposal is
#   decided once (plan_resolved approved, the model is told the approved steps);
#   plan_step reports become plan_progress; a retry of a step that has not failed is
#   invalid_transition; a retry and a step cancel reach the model as notes in the next
#   request; a plan cancel replaces the step notes with one plan note; the session
#   ends with process_end exit_code 0; without the flag neither tool is offered.
#
# Usage: ci/test-plan-mode.sh            (builds and tests target/debug/chela)
#        CHELA_BIN=/path/to/chela ci/test-plan-mode.sh   (G2: an installed binary)
#
# Dependencies: bash, cargo (unless CHELA_BIN is set) and python3 STANDARD LIBRARY.
# Exit codes: 0 = all assertions held, 1 = an assertion failed or the harness broke mid-run
# (reported with each chela's exit status and stderr tail), 2 = harness could not run.
set -euo pipefail
# #164 round 2 (A-I1): python 3.11+ (CI) keeps the cwd and a script's own directory off
# sys.path, so a PR-planted json.py / yaml.py / re.py cannot replace a module the python in
# this file imports. Not -I: -I also drops PYTHONPATH, which the gate-dependency self-test uses to
# simulate a missing PyYAML, and the user site, where a local PyYAML may live.
export PYTHONSAFEPATH=1
cd "$(dirname "$0")/.."

command -v python3 > /dev/null || {
    echo "PLAN-MODE FAILED: python3 not on PATH"
    exit 2
}
if [ -n "${CHELA_BIN:-}" ]; then
    BIN="$CHELA_BIN"
    BIN_SRC="CHELA_BIN override"
else
    command -v cargo > /dev/null || {
        echo "PLAN-MODE FAILED: cargo not on PATH — cannot build the binary under test"
        exit 2
    }
    cargo build --quiet --locked -p chela
    BIN="${CARGO_TARGET_DIR:-$(pwd)/target}/debug/chela"
    BIN_SRC="cargo build; CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-unset, so ./target in this checkout}"
fi
[ -f "$BIN" ] && [ -x "$BIN" ] || {
    echo "PLAN-MODE FAILED: $BIN not built or not an executable file (from $BIN_SRC)"
    exit 2
}
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"  # chela runs from a scratch cwd

SCRATCH="$(mktemp -d)"
trap 'rm -rf "$SCRATCH"' EXIT
mkdir -m 700 "$SCRATCH/chela-home" "$SCRATCH/home"

python3 - "$BIN" "$SCRATCH" <<'PYEOF'
import base64, collections, hashlib, hmac, http.server, json, os, queue, signal, subprocess, sys, threading, traceback

BIN, SCRATCH = sys.argv[1], sys.argv[2]
KEY_B64 = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
KEY = base64.b64decode(KEY_B64)
STEPS = [{"id": "s1", "title": "Add parser"}, {"id": "s2", "title": "Docs"}]
failures = []


def check(ok, what):
    print(("PLAN-MODE ok:   " if ok else "PLAN-MODE FAIL: ") + what)
    if not ok:
        failures.append(what)


def sse(blocks, stop):
    start = {"type": "message_start", "message": {"id": "m", "type": "message",
             "role": "assistant", "content": [], "model": "mock", "stop_reason": None,
             "stop_sequence": None, "usage": {"input_tokens": 5, "output_tokens": 1}}}
    delta = {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
             "usage": {"input_tokens": 5, "output_tokens": 2}}
    out = "event: message_start\ndata: " + json.dumps(start) + "\n\n" + blocks
    out += "event: message_delta\ndata: " + json.dumps(delta) + "\n\n"
    return out + 'event: message_stop\ndata: {"type":"message_stop"}\n\n'


def tool_call(name, args):
    blocks = [
        {"type": "content_block_start", "index": 0,
         "content_block": {"type": "tool_use", "id": "toolu_1", "name": name, "input": {}}},
        {"type": "content_block_delta", "index": 0,
         "delta": {"type": "input_json_delta", "partial_json": json.dumps(args)}},
        {"type": "content_block_stop", "index": 0},
    ]
    events = ["content_block_start", "content_block_delta", "content_block_stop"]
    return sse("".join(f"event: {e}\ndata: {json.dumps(b)}\n\n" for e, b in zip(events, blocks)), "tool_use")


def text():
    blocks = [
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"}},
        {"type": "content_block_stop", "index": 0},
    ]
    events = ["content_block_start", "content_block_delta", "content_block_stop"]
    return sse("".join(f"event: {e}\ndata: {json.dumps(b)}\n\n" for e, b in zip(events, blocks)), "end_turn")


# Reply n answers a request that already carries n tool results; later ones are text.
SCRIPT = [
    tool_call("propose_plan", {"steps": STEPS}),
    tool_call("plan_step", {"step_id": "s1", "status": "started"}),
    tool_call("plan_step", {"step_id": "s1", "status": "failed"}),
]
BODIES = []


MOCK_ERRORS = []  # a mock-provider failure is reported, never only a timeout


class Mock(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            self.answer()
        except Exception as e:  # recorded, reported by stop() and asserted at the end
            MOCK_ERRORS.append(f"{type(e).__name__}: {str(e)[:200]}")

    def answer(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0))).decode()
        BODIES.append(body)
        n = body.count('"type":"tool_result"')
        reply = (SCRIPT[n] if n < len(SCRIPT) else text()).encode()
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("content-length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *args):
        pass


try:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mock)
except OSError as e:
    print(f"PLAN-MODE FAILED: the mock provider could not bind 127.0.0.1: {e!r}")
    raise SystemExit(2)
threading.Thread(target=server.serve_forever, daemon=True).start()


def session(channel):
    env = {"PATH": os.environ.get("PATH", ""), "HOME": SCRATCH + "/home",
           "CHELA_HOME": SCRATCH + "/chela-home", "CLAUDE_CONFIG_HOME": SCRATCH + "/none",
           "TMPDIR": SCRATCH, "CHELA_MODEL": "claude-opus-5", "ANTHROPIC_API_KEY": "sk-ant-mock",
           "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{server.server_port}"}
    args = [BIN, "--interactive", "--input-format", "stream-json", "--policy", "allow-all"]
    if channel:
        args.append("--approval-channel")
    try:  # its own process group, so a kill also reaches anything it spawned
        proc = subprocess.Popen(args, cwd=SCRATCH, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, errors="replace", start_new_session=True)
    except OSError as e:
        stop(f"cannot run {BIN}: {e!r}", code=2)
    events, stderr_tail = queue.Queue(), collections.deque(maxlen=20)
    threading.Thread(target=read_events, args=(proc, events), daemon=True).start()
    drain = threading.Thread(target=drain_stderr, args=(proc, stderr_tail), daemon=True)
    drain.start()
    return proc, events, stderr_tail, drain


def drain_stderr(proc, tail):
    """Keep chela's last stderr lines; a reader failure is itself kept, never silent."""
    try:
        for line in proc.stderr:
            tail.append(line.rstrip())
    except Exception as e:
        tail.append(f"(stderr reader failed: {e!r})")


EOF = object()  # the reader saw chela close stdout


def read_events(proc, events):
    """Every JSON event in order, then EOF. A line that is not JSON, or a reader error,
    is queued as ("bad", text) and ends the reader, so a wait fails at once with the cause."""
    try:
        for line in proc.stdout:
            if line.startswith("{"):
                try:
                    events.put(json.loads(line))
                except json.JSONDecodeError:
                    events.put(("bad", "unparseable event line: " + line.rstrip()[:300]))
                    return
    except Exception as e:  # a decode error or a closed pipe: report it, never die silently
        events.put(("bad", f"stdout reader failed: {e!r}"))
        return
    events.put(EOF)


LIVE = []  # every chela this run started, reported on any failure


def stop(why, code=1, record=True):
    """Every failure ends here, wherever it was raised: the cause, then each chela's exit
    status and stderr tail, then the mock's errors. Never raises anything but SystemExit."""
    try:
        if record:
            check(False, why)
        else:
            print("PLAN-MODE " + why)
        for c in LIVE:
            c.report()
        for line in MOCK_ERRORS:
            print("PLAN-MODE mock: " + line)
    except Exception as e:
        print(f"PLAN-MODE note: reporting the failure failed: {e!r}")
    print(f"PLAN-MODE FAILED: {max(len(failures), 1)} assertion(s)")
    raise SystemExit(code)


class Client:
    def __init__(self, channel):
        self.proc, self.events, self.stderr_tail, self.drain = session(channel)
        self.n, self.seen = 0, []
        LIVE.append(self)
        self.write(json.dumps({"type": "auth_init", "key": KEY_B64}), "auth_init")

    def fail(self, why):
        stop(why)

    def report(self):
        """chela's exit status (stopping its process group if it still runs), any cause the
        reader queued and its stderr tail. Never raises."""
        try:
            status = self.proc.poll()
            if status is None:
                try:
                    status = self.proc.wait(timeout=2)  # it may be exiting right now
                except subprocess.TimeoutExpired:
                    self.kill()
                    status = "still running, killed by the harness"
            self.drain.join(timeout=5)
            print(f"PLAN-MODE chela exit status: {status}")
            if self.drain.is_alive():
                print("PLAN-MODE note: chela's stderr is still held open; the tail may be incomplete")
            while True:
                try:
                    e = self.events.get_nowait()
                except queue.Empty:
                    break
                if isinstance(e, tuple):
                    print("PLAN-MODE also queued: " + e[1])
            for line in list(self.stderr_tail):
                print("PLAN-MODE chela stderr: " + line)
        except Exception as e:
            print(f"PLAN-MODE note: reporting chela's state failed: {e!r}")

    def kill(self):
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except OSError:
            pass  # already gone
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            print(f"PLAN-MODE note: chela pid {self.proc.pid} did not die after SIGKILL")

    def write(self, line, what):
        try:
            self.proc.stdin.write(line + "\n")
            self.proc.stdin.flush()
        except (BrokenPipeError, ValueError):
            self.fail(f"chela's stdin is closed; could not send {what}")

    def send(self, frame):
        self.n += 1
        frame = dict(frame, epoch=0, n=self.n)
        canonical = json.dumps(frame, sort_keys=True, separators=(",", ":"))
        frame["mac"] = base64.b64encode(hmac.new(KEY, canonical.encode(), hashlib.sha256).digest()).decode()
        self.write(json.dumps(frame, separators=(",", ":")), frame["type"])

    def wait(self, what, match, timeout=60):
        """The first event, seen or new, that matches and was not returned before."""
        for e in self.seen:
            if not e.get("_taken") and match(e):
                e["_taken"] = True
                return e
        while True:
            try:
                e = self.events.get(timeout=timeout)
            except queue.Empty:
                self.fail(f"timed out waiting for {what}")
            if e is EOF:
                self.fail(f"chela closed stdout while waiting for {what}")
            if isinstance(e, tuple):
                self.fail(f"{e[1]} (while waiting for {what})")
            self.seen.append(e)
            if match(e):
                e["_taken"] = True
                return e

    def finish(self):
        self.send({"type": "end", "id": "end"})
        self.wait("process_end", lambda e: e.get("type") == "process_end")
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.fail("chela did not exit within 30s of process_end")
        return self.proc.returncode


def healthy(c, label, rejected):
    """After finish(): every turn ended normally, nothing failed without the test asking for
    it (an error, a retry, a rejected input), and the only rejected acks are `rejected`."""
    ends = [e.get("stop_reason") for e in c.seen if e.get("type") == "turn_end"]
    check(bool(ends) and all(r in ("assistant_stopped", "done") for r in ends),
          f"{label}: every turn ended normally (stop_reason {ends})")
    # --policy allow-all announces, once and non-fatally, that it waives headless enforcement.
    waived = lambda e: e.get("type") == "error" and e.get("code") == "policy_waived" and e.get("fatal") is False
    bad = [e for e in c.seen if e.get("type") in ("error", "turn_retry", "input_rejected") and not waived(e)]
    check(not bad, f"{label}: no error, turn_retry or input_rejected event beyond policy_waived ({bad})")
    acks = [(e.get("input_id"), e.get("reason")) for e in c.seen
            if e.get("type") == "input_ack" and e.get("status") == "rejected"]
    check(acks == rejected, f"{label}: rejected acks are exactly {rejected} (got {acks})")


def kind(k):
    return lambda e: e.get("type") == k


def progress(status, step=None):
    return lambda e: e.get("type") == "plan_progress" and e.get("status") == status and e.get("step_id") == step


def ack(i):
    return lambda e: e.get("type") == "input_ack" and e.get("input_id") == i


def main():
    # --- with the channel -----------------------------------------------------------------
    c = Client(True)
    c.wait("process_start", kind("process_start"))
    c.send({"type": "prompt", "id": "p1", "text": "plan it"})
    proposal = c.wait("plan_proposed", kind("plan_proposed"))
    plan_id, plan_hash = proposal["plan_id"], proposal["plan_hash"]
    check('"name":"propose_plan"' in BODIES[0] and '"name":"plan_step"' in BODIES[0],
          "with --approval-channel both plan tools are offered")
    c.send({"type": "plan_decision", "id": "d1", "plan_id": plan_id, "plan_hash": plan_hash,
            "decisions": {"s1": "approve", "s2": "approve"}})
    resolved = c.wait("plan_resolved", kind("plan_resolved"))
    check(resolved.get("outcome") == "approved" and resolved.get("approved") == ["s1", "s2"],
          "plan_resolved approved with both steps")
    c.wait("s1 started", progress("started", "s1"))
    c.wait("s1 failed", progress("failed", "s1"))
    c.wait("turn_end 1", kind("turn_end"))
    c.send({"type": "plan_decision", "id": "d2", "plan_id": plan_id, "step_id": "s2", "decision": "retry"})
    check(c.wait("ack d2", ack("d2")).get("reason") == "invalid_transition",
          "a retry of a step that has not failed is invalid_transition")
    c.send({"type": "plan_decision", "id": "d3", "plan_id": plan_id, "step_id": "s1", "decision": "retry"})
    c.wait("s1 retry", progress("retry_requested", "s1"))
    c.send({"type": "plan_decision", "id": "d4", "plan_id": plan_id, "step_id": "s2", "decision": "cancel"})
    c.wait("s2 cancelled", progress("cancelled", "s2"))
    c.send({"type": "prompt", "id": "p2", "text": "go on"})
    c.wait("turn_end 2", kind("turn_end"))
    body = BODIES[-1]
    check(f"[plan] {plan_id} step s1: the user asked to retry it." in body
          and f"[plan] {plan_id} step s2: the user cancelled this step." in body,
          "the retry and the step cancel reach the model as notes")
    c.send({"type": "plan_decision", "id": "d5", "plan_id": plan_id, "step_id": "s1", "decision": "cancel"})
    c.wait("s1 cancelled", progress("cancelled", "s1"))
    c.send({"type": "plan_decision", "id": "d6", "plan_id": plan_id, "decision": "cancel"})
    c.wait("plan cancelled", progress("cancelled"))
    c.send({"type": "prompt", "id": "p3", "text": "and now"})
    c.wait("turn_end 3", kind("turn_end"))
    body = BODIES[-1]
    check(f"[plan] {plan_id}: the user cancelled the plan; stop executing its steps." in body
          and f"[plan] {plan_id} step s1: the user cancelled this step." not in body,
          "a plan cancel replaces the step notes with one plan note")
    code = c.finish()
    end = [e for e in c.seen if e.get("type") == "process_end"][-1]
    check(code == 0 and end.get("exit_code") == 0, f"process_end exit_code 0 and exit status 0 (got {code})")
    check(sum(1 for e in c.seen if e.get("type") == "plan_resolved") == 1, "exactly one plan_resolved")
    healthy(c, "with the channel", [("d2", "invalid_transition")])

    # --- without the channel --------------------------------------------------------------
    BODIES.clear()
    c = Client(False)
    c.wait("process_start", kind("process_start"))
    c.send({"type": "prompt", "id": "p1", "text": "plan it"})
    c.wait("turn_end", kind("turn_end"))
    check('"name":"propose_plan"' not in BODIES[0] and '"name":"plan_step"' not in BODIES[0],
          "without --approval-channel neither plan tool is offered")
    check(not any(e.get("type", "").startswith("plan_") for e in c.seen), "no plan event without the channel")
    code = c.finish()
    end = [e for e in c.seen if e.get("type") == "process_end"][-1]
    check(code == 0 and end.get("exit_code") == 0, f"without the channel: process_end exit_code 0 and exit status 0 (got {code})")
    healthy(c, "without the channel", [])
    check(not MOCK_ERRORS, "the mock provider served every request: " + "; ".join(MOCK_ERRORS))

    server.shutdown()
    if failures:
        stop(f"{len(failures)} assertion(s) failed; chela's state follows", record=False)
    print("PLAN-MODE ok: plan mode holds end to end against " + BIN)


try:
    main()
except SystemExit:
    raise
except Exception as e:  # a harness fault mid-run is reported like any failure, never a bare traceback
    for line in traceback.format_exc().rstrip().splitlines():
        print("PLAN-MODE traceback: " + line)
    stop(f"unexpected harness error: {e!r}")
PYEOF
