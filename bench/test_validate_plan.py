"""Tests for the plan events and `tool_call.step_id` in bench/validate_stream.py (chela#34).

The fixtures are bench-owned copies of the golden streams the transport crate pins (same
bytes when this was written), so bench never reads from crates/.
"""

import copy
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate_stream  # noqa: E402

SAMPLES = Path(__file__).resolve().parent / "stream-samples"


def load(name):
    return [json.loads(line) for line in (SAMPLES / name).read_text().splitlines()]


def check(events):
    errors, notes, _ = validate_stream.validate(json.dumps(e) for e in events)
    return errors, notes


@pytest.mark.parametrize("name", ["plan_events.jsonl", "plan_step_events.jsonl"])
def test_golden_streams_validate_with_no_unknown_type_note(name):
    errors, notes = check(load(name))
    assert errors == [], errors
    assert not [n for n in notes if "'plan'" in n or "'plan_step_status'" in n], notes


def test_stream_without_plan_events_or_step_id_stays_valid():
    old = [e for e in load("plan_step_events.jsonl") if e["type"] in (
        "turn_start", "tool_call", "tool_result", "turn_end")]
    assert any("step_id" in e for e in old)
    for event in old:
        event.pop("step_id", None)
    errors, notes = check(old)
    assert errors == [] and notes == []


def mutated(name, index, **changes):
    events = copy.deepcopy(load(name))
    for key, value in changes.items():
        if value is KeyError:
            events[index].pop(key)
        else:
            events[index][key] = value
    return events


def test_step_id_must_be_a_string_naming_a_step_of_the_latest_plan():
    # index 4 is the first tool_call (step_id s1)
    errors, _ = check(mutated("plan_step_events.jsonl", 4, step_id=1))
    assert any("tool_call.step_id is int" in e for e in errors), errors
    errors, _ = check(mutated("plan_step_events.jsonl", 4, step_id="s9"))
    assert any("not a step of the latest plan" in e for e in errors), errors
    errors, _ = check(mutated("plan_step_events.jsonl", 4, step_id=KeyError))
    assert errors == [], errors


def test_plan_status_outside_the_closed_set_is_rejected():
    events = copy.deepcopy(load("plan_step_events.jsonl"))
    events[3]["steps"][0]["status"] = "started"
    errors, _ = check(events)
    assert any("not in the closed set" in e for e in errors), errors


def test_plan_step_shape_is_checked():
    events = copy.deepcopy(load("plan_step_events.jsonl"))
    events[3]["steps"][0]["extra"] = 1
    events[3]["steps"][1]["id"] = "s1"
    del events[3]["steps"][2]["title"]
    events[3]["steps"].append("x")
    errors, _ = check(events)
    joined = "\n".join(errors)
    for needle in ("unexpected field 'extra'", "is repeated", "missing 'title'", "expected object"):
        assert needle in joined, errors


def test_plan_task_may_be_null_but_not_a_bool_or_string():
    events = mutated("plan_step_events.jsonl", 2, task=None)
    assert check(events)[0] == []
    for bad in (True, "1"):
        errors, _ = check(mutated("plan_step_events.jsonl", 2, task=bad))
        assert any("plan.task is" in e for e in errors), errors


def test_plan_revision_never_falls():
    events = mutated("plan_step_events.jsonl", 3, revision=0)
    errors, _ = check(events)
    assert any("a revision only rises" in e for e in errors), errors


def test_plan_replay_may_repeat_a_revision():
    events = load("plan_events.jsonl")
    assert any(e.get("replay") for e in events)
    assert check(events)[0] == []


def test_turn_end_with_an_open_step_is_rejected():
    events = copy.deepcopy(load("plan_step_events.jsonl"))
    events[-2]["steps"][2]["status"] = "pending"
    errors, _ = check(events)
    assert any("leaves plan step(s) ['s3'] pending" in e for e in errors), errors
    events[-2]["steps"][2]["status"] = "in_progress"
    errors, _ = check(events)
    assert any("leaves plan step(s) ['s3'] pending" in e for e in errors), errors


def test_plan_step_status_fields_and_closed_sets():
    errors, _ = check(mutated("plan_step_events.jsonl", 12, status="started"))
    assert any("plan_step_status.status 'started'" in e for e in errors), errors
    errors, _ = check(mutated("plan_step_events.jsonl", 12, source="guessed"))
    assert any("plan_step_status.source 'guessed'" in e for e in errors), errors
    errors, _ = check(mutated("plan_step_events.jsonl", 12, id=KeyError))
    assert any("missing required field 'id'" in e for e in errors), errors
    errors, _ = check(mutated("plan_step_events.jsonl", 12, extra=1))
    assert any("unexpected field 'extra'" in e for e in errors), errors


def test_unhashable_plan_values_are_diagnostics_not_exceptions():
    """A list or dict where a string belongs (from malformed JSON) is reported, never raised."""
    cases = [
        (3, lambda e: e["steps"][0].__setitem__("status", [])),
        (3, lambda e: e["steps"][0].__setitem__("status", {})),
        (3, lambda e: e["steps"][0].__setitem__("id", [])),
        (12, lambda e: e.__setitem__("status", [])),
        (12, lambda e: e.__setitem__("source", {})),
        (12, lambda e: e.__setitem__("id", [])),
    ]
    for index, mutate in cases:
        events = copy.deepcopy(load("plan_step_events.jsonl"))
        mutate(events[index])
        errors, _ = check(events)
        assert errors, (index, events[index])


def test_unhashable_values_at_turn_end_and_in_the_step_id_set():
    # A malformed status in the plan the turn_end is judged against (membership test), and a
    # malformed id in the plan a tool_call's step_id is resolved against (set construction).
    events = copy.deepcopy(load("plan_step_events.jsonl"))
    events[-2]["steps"][2]["status"] = []
    errors, _ = check(events)
    assert any("plan.steps[2].status" in e for e in errors), errors
    events = copy.deepcopy(load("plan_step_events.jsonl"))
    events[3]["steps"][2]["id"] = []
    errors, _ = check(events)
    assert any("plan.steps[2].id is not a string" in e for e in errors), errors
    assert any("tool_call.step_id" in e or "line" in e for e in errors)


def test_step_id_without_a_plan_is_rejected_and_without_a_step_id_is_accepted():
    call = {"type": "tool_call", "id": "c", "name": "bash", "input": "{}"}
    result = {"type": "tool_result", "id": "c", "output": "ok", "is_error": False}
    stream = [{"type": "turn_start", "turn": 1}, call, result,
              {"type": "turn_end", "stop_reason": "done"}]
    assert check(stream)[0] == []
    stream[1] = {**call, "step_id": "s1"}
    errors, _ = check(stream)
    assert any("no plan was emitted before it" in e for e in errors), errors
