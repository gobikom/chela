"""Tests for bench/run.py and bench/validate_stream.py (chela#766 PR-2).

pytest, no network, no real harness: real arms are exercised through their argv/env builders
and a shell stand-in. Run: python3 -m pytest bench/test_run.py
"""
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run  # noqa: E402
import validate_stream  # noqa: E402

FAIR_ARMS = ("claude-code", "chela-native", "chela-glm", "claude-code-glm")
CC_RESULT = {"type": "result", "subtype": "success", "num_turns": 3, "total_cost_usd": 0.25,
             "usage": {"input_tokens": 10, "output_tokens": 20, "cache_read_input_tokens": 60,
                       "cache_creation_input_tokens": 30}}
CC_INIT = {"type": "system", "subtype": "init", "model": "claude-sonnet-5-5",
           "mcp_servers": [], "skills": ["debug"]}
CHELA_END = {"type": "process_end", "tasks_completed": 1, "total_cost_usd": 0.09,
             "duration_secs": 9.1, "exit_code": 0,
             "usage": {"input_tokens": 8, "output_tokens": 218, "cache_creation_input_tokens": 20536,
                       "cache_read_input_tokens": 40204, "calls": 3, "usage_missing_calls": 0}}


needs_bwrap = pytest.mark.skipif(not run.sandbox_available(), reason="bwrap not installed")


@pytest.fixture(autouse=True)
def sandbox_on(monkeypatch):
    """run.main sets the NO_SANDBOX global; reset it so no test inherits another's value."""
    monkeypatch.setattr(run, "NO_SANDBOX", False)


@pytest.fixture
def ctx(tmp_path):
    binary = tmp_path / "chela-pinned"
    binary.write_text("#!/bin/sh\n")
    return {"cap": 80, "chela_bin": str(binary), "nice": 0, "rep": 1,
            "identity": {"harness_version": "x 1.0", "harness_sha256": "ab" * 32}}


def write_task(d: Path, tid: str) -> Path:
    p = d / f"{tid}.yaml"
    p.write_text(f"id: {tid}\nprompt: \"write 'dummy-harness-ran' to harness-output.txt\"\n"
                 "verify_cmd: \"grep -q dummy-harness-ran harness-output.txt\"\ntimeout_secs: 60\n")
    return p


def run_main(monkeypatch, *argv):
    monkeypatch.setattr(sys, "argv", ["run.py", *argv])
    run.main()


# --- driver ---------------------------------------------------------------------------

def test_dummy_run_records_turn_cap_and_rep(tmp_path, monkeypatch):
    write_task(tmp_path, "t1")
    write_task(tmp_path, "t2")
    out = tmp_path / "out.jsonl"
    run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "dummy", "--max-runs", "1",
             "--out", str(out), "--no-sandbox")
    recs = [json.loads(line) for line in out.read_text().splitlines()]
    assert len(recs) == 1 and recs[0]["passed"]
    assert recs[0]["turn_cap"] == 80 and recs[0]["rep"] == 1
    assert recs[0]["sandbox"] is False


@pytest.mark.parametrize("arm", FAIR_ARMS)
def test_no_sandbox_is_refused_for_fair_arms(tmp_path, monkeypatch, arm):
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run.subprocess, "Popen", lambda *a, **k: pytest.fail("spawned"))
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", arm, "--max-runs", "1",
                 "--out", str(tmp_path / "o.jsonl"), "--no-sandbox")
    assert "--no-sandbox is refused" in str(e.value.code)


@pytest.mark.parametrize("chela_bin", [None, "~/ops/bin/chela"])
def test_chela_arms_require_a_pinned_binary(tmp_path, monkeypatch, chela_bin):
    write_task(tmp_path, "t1")
    argv = ["--tasks", str(tmp_path), "--harness", "chela-native", "--max-runs", "1",
            "--out", str(tmp_path / "o.jsonl")]
    if chela_bin:
        argv += ["--chela-bin", os.path.expanduser(chela_bin)]
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, *argv)
    assert e.value.code not in (0, None)


# --- env_pass ---------------------------------------------------------------------------

def test_missing_env_var_records_env_missing_and_never_spawns(tmp_path, monkeypatch, ctx):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr(run.subprocess, "Popen", lambda *a, **k: pytest.fail("spawned"))
    task = run.load_task(write_task(tmp_path, "t1"))
    rec = run.run_one(task, "claude-code", tmp_path, ctx)
    assert rec["error"] == "env_missing:ANTHROPIC_API_KEY" and rec["passed"] is False


def test_env_values_reach_the_harness_but_never_the_record(tmp_path, monkeypatch, ctx):
    canary = "sk-canary-value-0042"
    monkeypatch.setenv("ANTHROPIC_API_KEY", canary)
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    script = ("test \"$ANTHROPIC_API_KEY\" = " + canary + " && echo dummy-harness-ran > harness-output.txt; "
              "echo '" + json.dumps(CC_INIT) + "'; echo '" + json.dumps(CC_RESULT) + "'")
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", script])
    task = run.load_task(write_task(tmp_path, "t1"))
    rec = run.run_one(task, "claude-code", tmp_path, ctx)
    assert rec["passed"] is True, rec
    assert canary not in json.dumps(rec)
    assert rec["cost_usd"] == 0.25 and rec["metrics_source"] == "result"
    assert rec["harness_exit_code"] == 0 and rec["sandbox"] is False
    assert "harness_error" not in rec


def test_harness_exit_code_and_result_error_are_recorded(tmp_path, monkeypatch, ctx):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    err = {**CC_RESULT, "subtype": "error_max_turns", "is_error": True}
    script = "echo '" + json.dumps(CC_INIT) + "'; echo '" + json.dumps(err) + "'; exit 3"
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", script])
    task = run.load_task(write_task(tmp_path, "t1"))
    rec = run.run_one(task, "claude-code", tmp_path, ctx)
    assert rec["harness_exit_code"] == 3
    assert rec["harness_error"] == "result:error_max_turns"


# --- invariant: arms differ only in binary, model and env_pass names ----------------------

@needs_bwrap
def test_claude_code_profiles_bind_no_credentials_and_no_claude_json(tmp_path, ctx):
    fake_env = {**os.environ, "ANTHROPIC_API_KEY": "x", "GLM_API_KEY": "x", "GLM_BASE_URL": "x",
                "ANTHROPIC_BASE_URL": "x", "ANTHROPIC_AUTH_TOKEN": "x"}
    for arm in FAIR_ARMS:
        cmd, _ = run.build_run_cmd(arm, "P", tmp_path, ctx, environ=fake_env)
        joined = " ".join(cmd)
        assert ".claude.json" not in joined and ".credentials.json" not in joined, arm


@needs_bwrap
def test_fair_arms_differ_only_in_binary_model_and_env_names(tmp_path, ctx):
    shapes, names = {}, {}
    allowed = {"ANTHROPIC_API_KEY", "GLM_API_KEY", "GLM_BASE_URL", "ANTHROPIC_BASE_URL",
               "ANTHROPIC_AUTH_TOKEN", "CHELA_MAX_ITERATIONS"}
    fake_env = {**os.environ, **{n: "x" for n in allowed}}
    for arm in FAIR_ARMS:
        cmd, env = run.build_run_cmd(arm, "SAME PROMPT", tmp_path, ctx, environ=fake_env)
        assert cmd[0] == "bwrap", arm  # the sandbox really wraps every fair arm
        env_names = set(env)
        meta = run.ARM_META[arm]
        binds = {os.path.expanduser("~/.npm-global"), ctx["chela_bin"]}
        shape, i = [], 0
        while i < len(cmd):  # drop the harness-binary bind, normalise binary + model
            if cmd[i] == "--ro-bind" and cmd[i + 1] in binds:
                i += 3
                continue
            tok = cmd[i]
            shape.append("<MODEL>" if tok == meta["model"] else
                         "<BIN>" if tok in ("claude", ctx["chela_bin"]) else tok)
            i += 1
        shapes[arm] = shape
        names[arm] = env_names
        assert "SAME PROMPT" in cmd  # same turn cap: argv flag (CC) or the fixed env (chela)
        assert str(ctx["cap"]) in cmd or env.get("CHELA_MAX_ITERATIONS") == str(ctx["cap"]), arm
    sandbox = {arm: s[:s.index("<BIN>")] for arm, s in shapes.items()}
    assert len({tuple(s) for s in sandbox.values()}) == 1, sandbox
    assert shapes["claude-code"] == shapes["claude-code-glm"]
    assert shapes["chela-native"] == shapes["chela-glm"]
    base = set(run.harness_env())
    for arm, env_names in names.items():
        assert env_names - base <= allowed, arm
        assert env_names - base == set(run.ARM_META[arm]["env_pass"]) | (
            {"CHELA_MAX_ITERATIONS"} if run.ARM_META[arm]["metrics"] == "chela" else set()), arm


# --- metrics --------------------------------------------------------------------------

def test_cc_metrics_from_result_event():
    m = run.extract_metrics("cc", [CC_INIT, CC_RESULT])
    assert m["metrics_source"] == "result" and m["api_calls"] == 3
    assert m["api_calls_kind"] == "num_turns" and m["cost_usd"] == 0.25
    assert m["tokens"] == {"input": 10, "output": 20, "cache_read": 60, "cache_creation": 30}
    assert m["cache_hit_pct"] == 60.0 and m["mcp_server_count"] == 0 and m["skill_count"] == 1
    assert "metrics_missing" not in m


def test_chela_metrics_from_process_end_with_subagent_cost():
    sub = {"type": "subagent_end", "call_id": "c", "status": "ok", "duration_secs": 1.0,
           "cost_usd": 0.05}
    start = {"type": "process_start", "model": "claude-sonnet-5-5", "cwd": "/", "version": "1.40.1",
             "interactive": False, "skill_count": 0, "mcp_server_count": 0}
    m = run.extract_metrics("chela", [start, sub, CHELA_END])
    assert m["metrics_source"] == "process_end" and m["api_calls"] == 3
    assert m["cost_usd"] == 0.09 and m["subagent_cost_usd"] == 0.05
    assert m["usage_missing_calls"] == 0 and m["tokens"]["cache_read"] == 40204
    assert m["mcp_server_count"] == 0 and m["skill_count"] == 0


@pytest.mark.parametrize("field", ["usage_missing_calls", "unpriced_calls"])
def test_chela_partial_usage_marks_metrics_missing(field):
    end = {**CHELA_END, "usage": {**CHELA_END["usage"], field: 2}}
    m = run.extract_metrics("chela", [end])
    assert m[field] == 2 and m["metrics_partial"] is True and m["metrics_missing"] is True


def test_config_flags_from_reported_mcp_count():
    init = {**CC_INIT, "mcp_servers": [{"name": "host-server"}]}
    assert run.extract_metrics("cc", [init, CC_RESULT])["config_not_empty"] is True
    m = run.extract_metrics("cc", [CC_RESULT])
    assert m["config_unverified"] is True and "config_not_empty" not in m
    clean = run.extract_metrics("cc", [CC_INIT, CC_RESULT])
    assert "config_unverified" not in clean and "config_not_empty" not in clean


def test_harness_outcome_from_stream():
    assert run.harness_outcome("cc", [CC_RESULT]) == {}
    fatal = {"type": "error", "code": "auth_failed", "fatal": True, "message": "m"}
    assert run.harness_outcome("chela", [fatal])["harness_error"] == "error:auth_failed"
    o = run.harness_outcome("chela", [{**CHELA_END, "exit_code": 1}])
    assert o == {"harness_reported_exit_code": 1, "harness_error": "exit_code:1"}
    assert run.harness_outcome("chela", [CHELA_END]) == {"harness_reported_exit_code": 0}


@pytest.mark.parametrize("kind", ["cc", "chela"])
def test_absent_source_event_marks_metrics_missing_never_zero(kind):
    m = run.extract_metrics(kind, [{"type": "message", "text": "hi"}])
    assert m["metrics_missing"] is True
    for field in ("tokens", "cost_usd", "api_calls", "cache_hit_pct", "metrics_source"):
        assert field not in m


# --- validate_stream ----------------------------------------------------------------------

def test_validator_accepts_post_758_stream_with_envelope():
    env = {"seq": 0, "ts": "2026-10-31T12:33:47.392Z", "agent": "chela"}
    lines = [
        {**env, "type": "task_start", "task_number": 1, "model": "claude-sonnet-5-5"},
        {**env, "type": "turn_start", "turn": 1},
        {**env, "type": "provider_usage", "iteration": 1, "model": "m", "input_tokens": 4,
         "output_tokens": 51, "cache_creation_input_tokens": 1, "cache_read_input_tokens": 0},
        {**env, "type": "turn_end", "stop_reason": "assistant_stopped", "cost_usd": 0.1,
         "usage": CHELA_END["usage"]},
        {**env, "type": "task_end", "task_number": 1, "turns": 1, "cost_usd": 0.1,
         "duration_secs": 1.0, "usage": CHELA_END["usage"]},
        {**env, **CHELA_END},
    ]
    errors, _, _ = validate_stream.validate(json.dumps(x) for x in lines)
    assert errors == []
    bad = [{"type": "turn_start", "turn": 1}, {"type": "turn_end", "stop_reason": "x", "bogus": 1}]
    errors, _, _ = validate_stream.validate(json.dumps(x) for x in bad)
    assert any("bogus" in e for e in errors)


def test_validator_checks_close_events_after_turn_end():
    lines = [{"type": "turn_start", "turn": 1}, {"type": "turn_end", "stop_reason": "x"},
             {"type": "task_end", "task_number": 1, "turns": 1, "cost_usd": "free",
              "duration_secs": 1.0},
             {"type": "process_end", "tasks_completed": 1, "total_cost_usd": 0.1,
              "duration_secs": 1.0, "exit_code": 0, "bogus": 1}]
    errors, _, _ = validate_stream.validate(json.dumps(x) for x in lines)
    assert any("task_end.cost_usd" in e for e in errors), errors
    assert any("bogus" in e for e in errors), errors
