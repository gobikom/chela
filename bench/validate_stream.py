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
    It is terminal: nothing may follow it.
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
    "tool_result": ({"id", "output", "is_error"}, set()),
    "message": ({"text"}, set()),
    "heartbeat": ({"ts"}, {"context_pct"}),
    "turn_end": ({"stop_reason"}, {"cost_usd", "context_exhausted"}),
    "error": ({"code", "fatal", "message"}, set()),
}

TYPES = {
    "turn_start": {"turn": int},
    "tool_call": {"id": str, "name": str, "input": str},
    "tool_result": {"id": str, "output": str, "is_error": bool},
    "message": {"text": str},
    "heartbeat": {"ts": int, "context_pct": int},
    "turn_end": {"stop_reason": str, "cost_usd": (int, float), "context_exhausted": bool},
    "error": {"code": str, "fatal": bool, "message": str},
}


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

        # `turn_end` CLOSES the stream; it does not merely appear in it. A consumer keying on
        # it to stop reading will silently discard anything that follows, so a continuation is
        # malformed in a way that costs the reader data rather than just tidiness.
        if closed_at is not None:
            errors.append(
                f"line {lineno}: {kind} appears after turn_end (line {closed_at}) — "
                "the turn is closed and a consumer will have stopped reading"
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
        present = set(event) - {"type"}
        for field in sorted(required - present):
            errors.append(f"line {lineno}: {kind} is missing required field {field!r}")
        for field in sorted(present - required - optional):
            errors.append(f"line {lineno}: {kind} has unexpected field {field!r}")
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
