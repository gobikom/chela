#!/usr/bin/env python3
"""Validate a chela stream-json event stream against the design §7 v0 subset.

Usage:
    validate_stream.py < stream.ndjson
    validate_stream.py stream.ndjson

Exit 0 when the stream is valid, 1 when it is not, 2 when the validator could not run.

Written by chela-dev (L1) for AC3 and handed to PSak as a patch: bench/ is outside the
executor's write scope, and the separation gate correctly rejects an executor commit there.

DESIGN NOTE — why unknown event types are ACCEPTED but unknown FIELDS are not.
The ARI event enum is `#[non_exhaustive]`: v1/v2 add `thinking`, `policy_block`,
`approval_request`, `compact` and `message_in`, and a validator that rejected them would
fail every future chela version. So an unrecognised `type` is reported as info, not error.
Within a KNOWN event, though, an unexpected field means the emitter and this schema have
drifted, which is worth failing on while the schema is still cheap to change.

DESIGN NOTE — the structural rules, and why each is scoped the way it is.
Review found three cases this validator ACCEPTED that it was written to reject. All three
were the same shape: a check that exists but does not reach the case it was aimed at. The
rules below are therefore written against the emitter's ACTUAL behaviour, verified in
crates/chela/src/main.rs and crates/chela-kernel/src/conversation.rs, not against an
assumed stream shape:

  * `turn_start` is emitted PER LOOP ITERATION, so many are normal and none is required
    to be first.
  * `turn_end` is emitted ONCE, outside the loop, on every exit path including failure.
  * After `turn_end`, only lifecycle close events are allowed: `task_end` then
    `process_end` (chela#372). Any other event after `turn_end` is still an error.
  * A run that fails BEFORE the first iteration emits `error` then `turn_end` and no
    `turn_start` at all. That is chela's real behaviour on an auth failure, so "a turn
    must have opened" is required only when the stream does not carry a fatal error.
    Requiring it unconditionally would reject chela's own AC4 output.
"""

import json
import sys

# type -> (required fields, optional fields)
SCHEMA = {
    "turn_start": ({"turn"}, set()),
    "tool_call": ({"id", "name", "input"}, set()),
    "tool_result": ({"id", "output", "is_error"}, {"status"}),
    "message": ({"text"}, set()),
    "heartbeat": ({"ts"}, {"context_pct"}),
    "turn_end": ({"stop_reason"}, {"cost_usd", "context_exhausted", "usage"}),
    # chela#1314 / #1299: a turn-failure `error` also carries `kind` and `retryable`
    # (ErrorClass, flattened). Other errors omit both. See _ERROR_KINDS.
    "error": ({"code", "fatal", "message"}, {"kind", "retryable"}),
    # chela#869: the close cost is omitted when calls were made and none could be priced
    # (unknown cost is never $0) -- see _UNKNOWN_COST below.
    "task_end": (
        {"task_number", "turns", "duration_secs"},
        {"cost_usd", "exit_reason", "usage"},
    ),
    "process_end": (
        {"tasks_completed", "duration_secs", "exit_code"},
        {"total_cost_usd", "reason", "usage"},
    ),
    # chela#758: one per provider response; the four counts are absent when the response
    # carried no usage block (usage_missing says so).
    "provider_usage": (
        set(),
        {"iteration", "model", "side_call", "input_tokens", "output_tokens",
         "cache_creation_input_tokens", "cache_read_input_tokens", "usage_missing"},
    ),
    "task_start": ({"task_number"}, {"prompt", "prompt_truncated", "model"}),
}

# Envelope fields every emitted line carries (the events-log writer adds them to each event).
ENVELOPE = {"seq", "ts", "agent"}

# chela#1299: `error.kind` is the exit-outcome code from
# `exit_outcome_for_turn_error` (crates/chela/src/main.rs). The six named arms plus
# `turn_failed` (the else) are the documented set; a budget or credit code is whatever
# `RuntimeError::kind()` that arm returns. Source of the wire shape: ErrorClass is
# flattened onto the error event at crates/chela-transport/src/lib.rs:148; the test
# `turn_failure_class_serializes_inline` (lib.rs:4478) shows both keys on the wire.
# chela#394: tool_result.status is {"code": <one of these>} plus one integer for exit/signal.
_STATUS_CODES = {
    "ok": None,
    "exit": "exit",
    "timeout": None,
    "interrupted": None,
    "signal": "signal",
    "blocked": None,
    "error": None,
}


def _status_problem(status):
    """Why a tool_result status is malformed, or None."""
    code = status.get("code")
    if not isinstance(code, str) or code not in _STATUS_CODES:
        return f"code {code!r} is not in the documented set"
    extra = _STATUS_CODES[code]
    allowed = {"code"} | ({extra} if extra else set())
    if set(status) != allowed:
        return f"fields {sorted(status)} do not match code {code!r} (expected {sorted(allowed)})"
    if extra and (isinstance(status[extra], bool) or not isinstance(status[extra], int)):
        return f"{extra} is not an integer"
    return None


_ERROR_KINDS = frozenset({
    "turn_failed",
    "provider_auth",
    "policy_capability_denied",
    "context_exhausted",
    "paid_budget_exhausted",
    "task_budget_exhausted",
    "paid_budget_unavailable",
    "credits_exhausted",
    "child_credit_status_unknown",
    "model_unavailable",
})

TYPES = {
    "turn_start": {"turn": int},
    "tool_call": {"id": str, "name": str, "input": str},
    "tool_result": {"id": str, "output": str, "is_error": bool, "status": dict},
    "message": {"text": str},
    "heartbeat": {"ts": int, "context_pct": int},
    "turn_end": {"stop_reason": str, "cost_usd": (int, float), "context_exhausted": bool,
                 "usage": dict},
    "error": {"code": str, "fatal": bool, "message": str, "kind": str, "retryable": bool},
    "task_end": {
        "task_number": int,
        "turns": int,
        "cost_usd": (int, float),
        "duration_secs": (int, float),
        "exit_reason": str,
        "usage": dict,
    },
    "process_end": {
        "tasks_completed": int,
        "total_cost_usd": (int, float),
        "duration_secs": (int, float),
        "exit_code": int,
        "reason": str,
        "usage": dict,
    },
    "provider_usage": {
        "iteration": int,
        "model": str,
        "side_call": bool,
        "input_tokens": int,
        "output_tokens": int,
        "cache_creation_input_tokens": int,
        "cache_read_input_tokens": int,
        "usage_missing": bool,
    },
    "task_start": {"task_number": int, "prompt": str, "prompt_truncated": bool, "model": str},
}

# Close events whose cost chela omits when it is unknown (chela#869): an omitted cost is
# valid only when the close made calls and none of them could be priced -- every call
# unpriced or without usage (chela's known_cost rule). A partial close keeps its cost.
_UNKNOWN_COST = {"task_end": "cost_usd", "process_end": "total_cost_usd"}
_UNKNOWN_COUNTERS = ("unpriced_calls", "usage_missing_calls")


def _count(usage, key):
    """A usage counter: absent -> 0, a nonnegative int -> itself, anything else -> None."""
    if key not in usage:
        return 0
    value = usage[key]
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _cost_may_be_omitted(event):
    """A close may omit its cost only when every call is unknown.

    The two unknown counters are disjoint, so they must add up to exactly `calls` (> 0).
    A malformed counter (negative, non-int, bool) never establishes that, and neither does
    an impossible total such as calls=1, unpriced_calls=2.
    """
    usage = event.get("usage")
    if not isinstance(usage, dict) or "calls" not in usage:
        return False
    counts = [_count(usage, k) for k in ("calls", *_UNKNOWN_COUNTERS)]
    if None in counts:
        return False
    calls, *unknown = counts
    return calls > 0 and sum(unknown) == calls


# Events allowed after turn_end (lifecycle close tail).
_CLOSE_EVENTS = {"task_end", "process_end"}


def _expects_number(expected):
    """True when a field is declared numeric, whether as `int` or as a tuple.

    The previous bool guard fired only when `expected is int`, so it covered every numeric
    field EXCEPT `turn_end.cost_usd` — the one declared `(int, float)`, and the only one it
    needed to reach. `isinstance(True, (int, float))` is True, so a JSON bool sailed through
    both checks. Asking the question about the declaration rather than about one spelling of
    it is what makes this cover the tuple case.
    """
    candidates = expected if isinstance(expected, tuple) else (expected,)
    return any(candidate in (int, float) for candidate in candidates)


def _type_name(expected):
    if isinstance(expected, tuple):
        return " or ".join(candidate.__name__ for candidate in expected)
    return expected.__name__


def validate(stream):
    """Return (errors, notes, counts) for an iterable of lines."""
    errors, notes, counts = [], [], {}
    closed_at = None
    saw_fatal_error = False

    for lineno, raw in enumerate(stream, start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"line {lineno}: not valid JSON ({exc})")
            continue
        if not isinstance(event, dict):
            errors.append(f"line {lineno}: event is {type(event).__name__}, expected object")
            continue

        kind = event.get("type")
        if kind is None:
            errors.append(f"line {lineno}: event has no 'type' field")
            continue
        counts[kind] = counts.get(kind, 0) + 1

        # `turn_end` CLOSES the turn; lifecycle close events (task_end, process_end)
        # may follow in the tail. Any other event after turn_end is malformed. Close events
        # still go through the schema check below.
        if closed_at is not None and kind not in _CLOSE_EVENTS:
            errors.append(
                f"line {lineno}: {kind} appears after turn_end (line {closed_at}) — "
                "only task_end and process_end are allowed after the turn closes"
            )
            continue
        if kind == "turn_end":
            closed_at = lineno
        if kind == "error" and event.get("fatal") is True:
            saw_fatal_error = True

        if kind not in SCHEMA:
            # Forward compatibility: the enum is non_exhaustive by design.
            notes.append(f"line {lineno}: unknown event type {kind!r} (accepted, additive)")
            continue

        required, optional = SCHEMA[kind]
        present = set(event) - {"type"} - ENVELOPE
        for field in sorted(required - present):
            errors.append(f"line {lineno}: {kind} is missing required field {field!r}")
        for field in sorted(present - required - optional):
            errors.append(f"line {lineno}: {kind} has unexpected field {field!r}")
        cost_field = _UNKNOWN_COST.get(kind)
        if cost_field and cost_field not in event and not _cost_may_be_omitted(event):
            errors.append(
                f"line {lineno}: {kind} omits {cost_field!r} but its usage prices a call "
                "(calls > unpriced_calls + usage_missing_calls) -- an omitted cost means unknown"
            )
        for field, expected in TYPES[kind].items():
            if field not in event:
                continue
            value = event[field]
            # bool is a subclass of int in Python, so this must be asked BEFORE isinstance.
            if _expects_number(expected) and isinstance(value, bool):
                errors.append(
                    f"line {lineno}: {kind}.{field} is bool, expected {_type_name(expected)}"
                )
                continue
            if not isinstance(value, expected):
                errors.append(
                    f"line {lineno}: {kind}.{field} is {type(value).__name__}, "
                    f"expected {_type_name(expected)}"
                )
        if kind == "tool_result" and isinstance(event.get("status"), dict):
            problem = _status_problem(event["status"])
            if problem:
                errors.append(f"line {lineno}: tool_result.status {problem}")
        if kind == "error" and "kind" in event and isinstance(event["kind"], str):
            if event["kind"] not in _ERROR_KINDS:
                errors.append(
                    f"line {lineno}: error.kind {event['kind']!r} is not in the documented set"
                )

    if not counts:
        errors.append("stream contained no events — nothing was validated")
        return errors, notes, counts

    if "turn_end" not in counts:
        # A stream that stops without turn_end is indistinguishable from a crash.
        errors.append("stream has no turn_end event — the turn never closed")
    # A turn that never opened. Scoped deliberately: chela emits `error` + `turn_end` with no
    # `turn_start` when it fails before the first iteration, which is correct and is exactly
    # what AC4 produces. Only a stream claiming ordinary progress must have opened a turn.
    if "turn_start" not in counts and not saw_fatal_error:
        errors.append(
            "stream has no turn_start event and no fatal error — the turn never opened"
        )

    return errors, notes, counts


def main():
    try:
        if len(sys.argv) > 2:
            print("usage: validate_stream.py [stream.ndjson]", file=sys.stderr)
            return 2
        if len(sys.argv) == 2:
            with open(sys.argv[1], encoding="utf-8") as handle:
                errors, notes, counts = validate(handle)
        else:
            errors, notes, counts = validate(sys.stdin)
    except OSError as exc:
        print(f"VALIDATE-STREAM FAILED: {exc}", file=sys.stderr)
        return 2

    for note in notes:
        print(f"VALIDATE-STREAM note: {note}")
    for error in errors:
        print(f"VALIDATE-STREAM FAIL: {error}")

    total = sum(counts.values())
    summary = ", ".join(f"{kind}={n}" for kind, n in sorted(counts.items()))
    if errors:
        print(f"VALIDATE-STREAM FAILED: {len(errors)} problem(s) across {total} event(s)")
        return 1
    print(f"VALIDATE-STREAM ok: {total} events valid ({summary})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
