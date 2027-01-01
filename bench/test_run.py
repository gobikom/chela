"""Tests for bench/run.py, bench/report.py and bench/validate_stream.py (chela#766 PR-2).

pytest, no network, no real harness: real arms are exercised through their argv/env builders
and a shell stand-in. Run: python3 -m pytest bench/test_run.py
"""
import hashlib
import json
import os
import re
import shutil
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import report  # noqa: E402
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
    monkeypatch.setattr(run, "SECRETS", {})  # likewise SECRETS, set by run.main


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


# --- campaign driver ------------------------------------------------------------------

def test_plan_runs_interleaves_rep_then_task_then_harness():
    order = [(r, t, h) for r, t, h in run.plan_runs(["t1", "t2"], ["a", "b"], 2)]
    assert order == [(1, "t1", "a"), (1, "t1", "b"), (1, "t2", "a"), (1, "t2", "b"),
                     (2, "t1", "a"), (2, "t1", "b"), (2, "t2", "a"), (2, "t2", "b")]


def test_max_runs_below_campaign_size_aborts_before_any_run(tmp_path, monkeypatch):
    write_task(tmp_path, "t1")
    write_task(tmp_path, "t2")
    out = tmp_path / "out.jsonl"
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "dummy", "--reps", "2",
                 "--max-runs", "3", "--out", str(out))
    assert e.value.code not in (0, None)
    assert not out.exists()


def test_dummy_campaign_records_in_interleaved_order(tmp_path, monkeypatch):
    write_task(tmp_path, "t1")
    write_task(tmp_path, "t2")
    out = tmp_path / "out.jsonl"
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "dummy", "--reps", "2",
             "--max-runs", "4", "--out", str(out), "--no-sandbox")
    recs = _jsonl(out)
    assert [(r["rep"], r["task_id"]) for r in recs] == [(1, "t1"), (1, "t2"), (2, "t1"), (2, "t2")]
    assert all(r["passed"] for r in recs)
    assert all(r["load1_at_start"] == 0.5 and r["turn_cap"] == 80 for r in recs)
    assert all(r["sandbox"] is False for r in recs)


def test_multi_arm_campaign_shares_one_ctx_and_probes_identity_once_per_arm(tmp_path, monkeypatch):
    write_task(tmp_path, "t1")
    write_task(tmp_path, "t2")
    probes, calls = [], []
    monkeypatch.setattr(run, "harness_identity", lambda b: probes.append(b) or {"harness_version": b})
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    monkeypatch.setattr(run, "sandbox_available", lambda: True)  # host-independent preflight

    def fake_run_one(task, harness, fixture_root, ctx):
        calls.append((ctx["rep"], task["id"], harness, fixture_root, dict(ctx)))
        return {"task_id": task["id"], "harness": harness, "rep": ctx["rep"], "passed": True}
    monkeypatch.setattr(run, "run_one", fake_run_one)
    run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "dummy,claude-code", "--reps", "2",
             "--max-runs", "8", "--out", str(tmp_path / "o.jsonl"), "--nice", "7")
    assert [c[:3] for c in calls] == [(r, t, h) for r in (1, 2) for t in ("t1", "t2")
                                      for h in ("dummy", "claude-code")]
    shared = {(c[4]["cap"], c[4]["nice"], c[4]["chela_bin"], c[4]["load1"], str(c[3])) for c in calls}
    assert shared == {(80, 7, None, 0.5, "bench/fixtures")}
    assert run.NO_SANDBOX is False
    assert len(probes) == len(set(probes)) == len([h for h in ("dummy", "claude-code")
                                                   if h in run.ARM_META])
    cc = [c[4]["identity"] for c in calls if c[2] == "claude-code"]
    assert cc and all(i == cc[0] for i in cc) and cc[0] is not None


@pytest.mark.parametrize("harness", ["", "dummy,nope", "dummy,dummy"])
def test_harness_list_rejects_empty_unknown_and_repeated_arms(tmp_path, monkeypatch, harness):
    write_task(tmp_path, "t1")
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", harness, "--max-runs", "9",
                 "--out", str(tmp_path / "o.jsonl"))
    assert "--harness" in str(e.value.code)


def test_load_gate_waits_then_runs_or_skips():
    seq = iter([8.0, 8.0, 3.0])
    slept = []
    ok, load = run.wait_for_load(6.0, 1800, read=lambda: next(seq), sleep=slept.append)
    assert ok and load == 3.0 and len(slept) == 2
    ok, load = run.wait_for_load(6.0, 0, read=lambda: 9.0, sleep=slept.append)
    assert not ok and load == 9.0


def test_load_gate_skip_is_recorded_and_campaign_continues(tmp_path, monkeypatch):
    write_task(tmp_path, "t1")
    write_task(tmp_path, "t2")
    out = tmp_path / "out.jsonl"
    loads = iter([99.0, 0.5])
    monkeypatch.setattr(run, "read_load1", lambda: next(loads))
    run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "dummy", "--max-runs", "2",
             "--out", str(out), "--no-sandbox", "--load-wait-max", "0")
    first, second = _jsonl(out)
    assert first["task_id"] == "t1" and first["skipped"] == "load" and first["load1_at_start"] == 99.0
    assert second["task_id"] == "t2" and "skipped" not in second and second["passed"] is True


@pytest.mark.parametrize("arm", FAIR_ARMS)
def test_no_sandbox_is_refused_for_fair_arms(tmp_path, monkeypatch, arm):
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run.subprocess, "Popen", lambda *a, **k: pytest.fail("spawned"))
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", arm, "--max-runs", "1",
                 "--out", str(tmp_path / "o.jsonl"), "--no-sandbox")
    assert "--no-sandbox is refused" in str(e.value.code)


def test_no_sandbox_is_refused_when_any_listed_arm_is_fair(tmp_path, monkeypatch):
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run.subprocess, "Popen", lambda *a, **k: pytest.fail("spawned"))
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "dummy,claude-code",
                 "--max-runs", "2", "--out", str(tmp_path / "o.jsonl"), "--no-sandbox")
    assert "--no-sandbox is refused for claude-code" in str(e.value.code)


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


def _scoped_task(tmp_path):
    p = write_task(tmp_path, "t1")
    p.write_text(p.read_text() + "allowed_edits: [\"harness-output.txt\"]\n")
    return run.load_task(p)


def _scope_run(tmp_path, monkeypatch, ctx, arm, extra_writes):
    for n in ("ANTHROPIC_API_KEY", "GLM_API_KEY", "GLM_BASE_URL"):
        monkeypatch.setenv(n, "x")
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    end = CHELA_END if arm.startswith("chela") else CC_RESULT
    writes = "".join(f"mkdir -p $(dirname {w}) && echo c > {w}; " for w in extra_writes)
    script = (writes + "echo dummy-harness-ran > harness-output.txt; "
              "echo '" + json.dumps(CC_INIT) + "'; echo '" + json.dumps(end) + "'")
    monkeypatch.setitem(run.HARNESSES, arm, lambda p, c: ["sh", "-c", script])
    return run.run_one(_scoped_task(tmp_path), arm, tmp_path, ctx)


@pytest.mark.parametrize("arm", ["chela-native", "chela-glm"])
def test_chela_sandbox_dirs_are_exempt_but_recorded(tmp_path, monkeypatch, ctx, arm):
    rec = _scope_run(tmp_path, monkeypatch, ctx, arm,
                     [".sandbox-home/.npm/_logs/x.log", ".sandbox-tmp/node-compile-cache/y"])
    assert rec["passed"] is True, rec
    assert rec["scope_exempt_changes"] == [".sandbox-home/.npm/_logs/x.log",
                                           ".sandbox-tmp/node-compile-cache/y"]
    assert rec["scope_exempt_count"] == 2


def test_scope_violation_names_a_file_with_a_newline_by_repr(tmp_path, monkeypatch, ctx):
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    script = ("echo dummy-harness-ran > harness-output.txt; printf x > \"$(printf 'a\\nb')\"; "
              "echo '" + json.dumps(CC_INIT) + "'; echo '" + json.dumps(CC_RESULT) + "'")
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", script])
    rec_ = run.run_one(_scoped_task(tmp_path), "claude-code", tmp_path, ctx)
    assert rec_["verify"].startswith("SCOPE_VIOLATION") and rec_["passed"] is False
    assert "\n" not in rec_["verify"] and "a\\nb" in rec_["verify"]  # one line, name by repr


@pytest.mark.parametrize("arm", ["chela-native", "chela-glm"])
def test_chela_exempt_record_keeps_total_past_the_sample(tmp_path, monkeypatch, ctx, arm):
    many = [f".sandbox-home/.npm/_cacache/f{i:02d}" for i in range(25)]
    rec = _scope_run(tmp_path, monkeypatch, ctx, arm, many + [".sandbox-tmp/z"])
    assert rec["passed"] is True, rec
    assert len(rec["scope_exempt_changes"]) == 20
    assert rec["scope_exempt_count"] == 26


@pytest.mark.parametrize("arm", ["chela-native", "chela-glm"])
def test_chela_exemption_does_not_cover_other_paths(tmp_path, monkeypatch, ctx, arm):
    rec = _scope_run(tmp_path, monkeypatch, ctx, arm,
                     [".sandbox-home/ok", "stray.txt", ".sandbox-homeX/evil"])
    assert rec["passed"] is False
    assert rec["verify"].startswith("SCOPE_VIOLATION")
    assert "stray.txt" in rec["verify"] and ".sandbox-homeX/evil" in rec["verify"]
    assert ".sandbox-home/ok" not in rec["verify"]


@pytest.mark.parametrize("arm", ["chela-native", "claude-code"])
def test_vitest_cache_is_exempt_but_recorded(tmp_path, monkeypatch, ctx, arm):
    # #795: s3/b4 chela-native runs failed SCOPE_VIOLATION on this cache alone
    cache = ["packages/api/node_modules/.vitest-cache/results.json",
             "node_modules/.vitest-cache/v/x"]
    rec = _scope_run(tmp_path, monkeypatch, ctx, arm, cache)
    assert rec["passed"] is True, rec
    assert rec["scope_exempt_changes"] == sorted(cache)
    assert rec["scope_exempt_count"] == 2


@pytest.mark.parametrize("arm", ["chela-native", "claude-code"])
def test_vitest_exemption_does_not_cover_other_node_modules(tmp_path, monkeypatch, ctx, arm):
    rec = _scope_run(tmp_path, monkeypatch, ctx, arm,
                     ["packages/api/node_modules/.vitest-cache/ok",
                      "packages/api/node_modules/ioredis/index.js",
                      ".vitest-cache/x",
                      "node_modules/x/.vitest-cache/y"])
    assert rec["passed"] is False
    for f in ("node_modules/ioredis/index.js", "'.vitest-cache/x'",
              "node_modules/x/.vitest-cache/y"):
        assert f in rec["verify"], (f, rec["verify"])
    assert ".vitest-cache/ok" not in rec["verify"]


def test_sandbox_dir_exemption_is_chela_only(tmp_path, monkeypatch, ctx):
    rec = _scope_run(tmp_path, monkeypatch, ctx, "claude-code", [".sandbox-home/x"])
    assert rec["passed"] is False and ".sandbox-home/x" in rec["verify"]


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


def test_validator_accepts_turn_failure_class_and_rejects_a_wrong_type():
    """chela#1314: error.kind and error.retryable (#1299) are allowed, and typed."""
    good = [
        {"type": "turn_start", "turn": 1},
        {"type": "error", "code": "turn_error", "fatal": False, "message": "boom",
         "kind": "turn_failed", "retryable": True},
        {"type": "turn_end", "stop_reason": "turn_failed"},
    ]
    errors, _, _ = validate_stream.validate(json.dumps(x) for x in good)
    assert errors == [], errors
    # A startup error still omits both keys.
    bare = [
        {"type": "error", "code": "auth_failed", "fatal": True, "message": "m"},
        {"type": "turn_end", "stop_reason": "error"},
    ]
    errors, _, _ = validate_stream.validate(json.dumps(x) for x in bare)
    assert errors == [], errors
    bad_kind = [
        {"type": "turn_start", "turn": 1},
        {"type": "error", "code": "turn_error", "fatal": False, "message": "boom",
         "kind": 1, "retryable": True},
        {"type": "turn_end", "stop_reason": "turn_failed"},
    ]
    errors, _, _ = validate_stream.validate(json.dumps(x) for x in bad_kind)
    assert any("error.kind is int" in e for e in errors), errors
    bad_retry = [
        {"type": "turn_start", "turn": 1},
        {"type": "error", "code": "turn_error", "fatal": False, "message": "boom",
         "kind": "turn_failed", "retryable": "yes"},
        {"type": "turn_end", "stop_reason": "turn_failed"},
    ]
    errors, _, _ = validate_stream.validate(json.dumps(x) for x in bad_retry)
    assert any("error.retryable is str" in e for e in errors), errors
    unknown = [
        {"type": "turn_start", "turn": 1},
        {"type": "error", "code": "turn_error", "fatal": False, "message": "boom",
         "kind": "not_a_real_kind", "retryable": False},
        {"type": "turn_end", "stop_reason": "turn_failed"},
    ]
    errors, _, _ = validate_stream.validate(json.dumps(x) for x in unknown)
    assert any("not in the documented set" in e for e in errors), errors


def test_validator_checks_tool_result_status():
    """chela#394: status is optional; a known code with its integer passes, others fail."""
    def run(status):
        event = {"type": "tool_result", "id": "t1", "output": "o", "is_error": True}
        if status is not None:
            event["status"] = status
        lines = [{"type": "turn_start", "turn": 1}, event,
                 {"type": "turn_end", "stop_reason": "x"}]
        return validate_stream.validate(json.dumps(x) for x in lines)[0]

    for good in (None, {"code": "ok"}, {"code": "exit", "exit": 2},
                 {"code": "signal", "signal": 9}, {"code": "timeout"},
                 {"code": "interrupted"}, {"code": "blocked"}, {"code": "error"}):
        assert run(good) == [], good
    assert any("not in the documented set" in e for e in run({"code": "weird"}))
    assert any("not an integer" in e for e in run({"code": "exit", "exit": "2"}))
    assert any("not an integer" in e for e in run({"code": "exit", "exit": True}))
    assert any("do not match" in e for e in run({"code": "exit"}))
    assert any("do not match" in e for e in run({"code": "ok", "exit": 2}))
    assert any("tool_result.status is str" in e for e in run("ok"))


def test_validator_checks_close_events_after_turn_end():
    lines = [{"type": "turn_start", "turn": 1}, {"type": "turn_end", "stop_reason": "x"},
             {"type": "task_end", "task_number": 1, "turns": 1, "cost_usd": "free",
              "duration_secs": 1.0},
             {"type": "process_end", "tasks_completed": 1, "total_cost_usd": 0.1,
              "duration_secs": 1.0, "exit_code": 0, "bogus": 1}]
    errors, _, _ = validate_stream.validate(json.dumps(x) for x in lines)
    assert any("task_end.cost_usd" in e for e in errors), errors
    assert any("bogus" in e for e in errors), errors



@pytest.mark.parametrize("counter", ["unpriced_calls", "usage_missing_calls"])
def test_validator_accepts_omitted_close_cost_only_when_unknown(counter):
    """chela#869: task_end/process_end omit their cost when no call could be priced."""
    usage = {"calls": 1, "unpriced_calls": 0, "usage_missing_calls": 0}
    unknown = {**usage, counter: 1}

    def stream(close_usage, **cost):
        return [
            {"type": "turn_start", "turn": 1},
            {"type": "turn_end", "stop_reason": "x"},
            {"type": "task_end", "task_number": 1, "turns": 1, "duration_secs": 1.0,
             "usage": close_usage, **cost.get("task", {})},
            {"type": "process_end", "tasks_completed": 1, "duration_secs": 1.0,
             "exit_code": 0, "usage": close_usage, **cost.get("process", {})},
        ]

    errors, _, _ = validate_stream.validate(json.dumps(x) for x in stream(unknown))
    assert errors == []
    # Every call priced: an omitted cost would read as unknown when it is not.
    errors, _, _ = validate_stream.validate(json.dumps(x) for x in stream(usage))
    assert any("task_end omits 'cost_usd'" in e for e in errors), errors
    assert any("process_end omits 'total_cost_usd'" in e for e in errors), errors
    # Present costs are still type-checked (a partial close keeps its priced figure).
    bad = {"task": {"cost_usd": True}, "process": {"total_cost_usd": "n/a"}}
    errors, _, _ = validate_stream.validate(json.dumps(x) for x in stream(unknown, **bad))
    assert any("task_end.cost_usd is bool" in e for e in errors), errors
    assert any("process_end.total_cost_usd is str" in e for e in errors), errors
    # A partial close (some calls priced) keeps its cost: omitting it is an error.
    partial = {"calls": 3, "unpriced_calls": 0, "usage_missing_calls": 0, counter: 1}
    errors, _, _ = validate_stream.validate(json.dumps(x) for x in stream(partial))
    assert any("task_end omits 'cost_usd'" in e for e in errors), errors
    assert any("process_end omits 'total_cost_usd'" in e for e in errors), errors
    # No call at all costs a present 0.0, never an omitted cost.
    errors, _, _ = validate_stream.validate(json.dumps(x) for x in stream({"calls": 0}))
    assert any("task_end omits 'cost_usd'" in e for e in errors), errors
    # Malformed usage never waives the cost: impossible totals and invalid counters
    # (devlead-codex review of #1005) must still require a present cost on both closes.
    for malformed in (
        {"calls": 1, "unpriced_calls": 2},
        {"calls": 1, "unpriced_calls": 1, "usage_missing_calls": 1},
        {"calls": 1, "unpriced_calls": 1, "usage_missing_calls": True},
        {"calls": 1, "unpriced_calls": 1, "usage_missing_calls": -1},
        {"calls": 1, "unpriced_calls": 1, "usage_missing_calls": "0"},
        {"calls": 1, "unpriced_calls": 1.0},
        {"calls": True, "unpriced_calls": 1},
        {"unpriced_calls": 1},
    ):
        errors, _, _ = validate_stream.validate(json.dumps(x) for x in stream(malformed))
        assert any("task_end omits 'cost_usd'" in e for e in errors), (malformed, errors)
        assert any("process_end omits 'total_cost_usd'" in e for e in errors), (malformed, errors)
    # Absent optional counters still default to zero: both unknown kinds together is valid.
    mixed = {"calls": 2, "unpriced_calls": 1, "usage_missing_calls": 1}
    errors, _, _ = validate_stream.validate(json.dumps(x) for x in stream(mixed))
    assert errors == [], errors
    errors, _, _ = validate_stream.validate(json.dumps(x) for x in stream({"calls": 1, counter: 1}))
    assert errors == [], errors

# --- report ------------------------------------------------------------------------------
# The fair-comparison gate (chela#777): a report that breaks the invariant stops unless
# --allow-mixed.

ARMS3 = ["claude-code", "chela-native", "chela-glm"]
TOK = {"input": 1, "output": 1, "cache_read": 2, "cache_creation": 1}


def rec(arm, rep, passed, task="t1", **extra):
    """A clean counted record, shaped like run_one's output for a real arm."""
    return {"task_id": task, "harness": arm, "rep": rep, "passed": passed, "wall_secs": 10.0 * rep,
            "cost_usd": 0.1, "tokens": dict(TOK), "harness_exit_code": 0, "sandbox": True,
            "harness_sha256": "ab" * 32, "turn_cap": 80, "model": f"model-{arm}",
            "model_reported": f"model-{arm}", "task_timeout_secs": 60,
            "task_sha256": _hex(f"t-{task}"), "fixture_sha256": _hex(f"f-{task}"),
            "fixture_digest_version": 2, **extra}


def _hex(s):
    return hashlib.sha256(s.encode()).hexdigest()


def render_recs(tmp_path, recs, arms=ARMS3, allow_mixed=False):
    f = tmp_path / "r.jsonl"
    f.write_text("\n".join(json.dumps(r) for r in recs))
    return report.render(report.load([f]), arms, allow_mixed)


def test_clean_multi_arm_report_has_no_banner_and_exits_zero(tmp_path, monkeypatch, capsys):
    recs = [rec(a, r, True, task=t) for a in ARMS3 for r in (1, 2) for t in ("t1", "t2")]
    md = render_recs(tmp_path, recs)
    assert "MIXED" not in md and "UNVERIFIED" not in md and "WARNING" not in md
    assert "## Paired deltas per task" in md and "## Weakened runs" not in md
    f = _write(tmp_path, recs)  # complete file with its trailer: exit 4 is for a warned report
    monkeypatch.setattr(sys, "argv", ["report.py", str(f)])
    report.main()  # returns: exit 0
    assert "## Per-arm totals" in capsys.readouterr().out


def _main_exit(tmp_path, monkeypatch, recs, *argv, trailer=True):
    # a complete campaign_end trailer, as run.py writes: without one the report warns (exit 4)
    f = _write(tmp_path, recs, trailer=trailer)
    monkeypatch.setattr(sys, "argv", ["report.py", str(f), *argv])
    try:
        report.main()
    except SystemExit as e:
        return e.code
    return 0


def test_report_exit_codes_tell_clean_mixed_and_stopped_apart(tmp_path, monkeypatch, capsys):
    clean = [rec("claude-code", 1, True)]
    assert _main_exit(tmp_path, monkeypatch, clean, "--arms", "claude-code") == 0
    assert "MIXED" not in capsys.readouterr().out
    weak = [rec("claude-code", 1, True, turn_cap=None)]  # a weakened counted run
    # printed MIXED report under --allow-mixed: 3 (not 0), and the report was printed
    assert _main_exit(tmp_path, monkeypatch, weak, "--arms", "claude-code", "--allow-mixed") == 3
    assert "**MIXED:" in capsys.readouterr().out
    # stopped without --allow-mixed: the text exit (1)
    code = _main_exit(tmp_path, monkeypatch, weak, "--arms", "claude-code")
    assert isinstance(code, str) and "pass --allow-mixed" in code
    # an arm with no counted run stays the text exit (1), also when the report is MIXED
    empty = [rec("claude-code", 1, True, turn_cap=None),
             {"task_id": "t1", "harness": "chela-native", "rep": 1, "error": "boom", "passed": False}]
    code = _main_exit(tmp_path, monkeypatch, empty, "--arms", "claude-code,chela-native",
                      "--allow-mixed")
    assert isinstance(code, str) and "no counted run for chela-native" in code


def test_weakened_runs_are_reported_before_an_empty_arm(tmp_path, monkeypatch):
    """B18 T1b (#1031 mutant): with a weakened counted run AND an arm with no counted run, and no
    --allow-mixed, the stop names the fair-comparison invariant, not the empty arm."""
    recs = [rec("claude-code", 1, True, turn_cap=None),
            {"task_id": "t1", "harness": "chela-native", "rep": 1, "error": "boom", "passed": False}]
    code = _main_exit(tmp_path, monkeypatch, recs, "--arms", "claude-code,chela-native")
    assert isinstance(code, str) and "fair-comparison invariant" in code
    assert "no counted run" not in code


def test_report_render_says_whether_it_is_mixed(tmp_path):
    """B15 round 1 (F4): main reads the MIXED fact from render, not from line 3 of its text."""
    assert render_recs(tmp_path, [rec("claude-code", 1, True)], ["claude-code"]).mixed is False
    weak = [rec("claude-code", 1, True, turn_cap=None)]
    assert render_recs(tmp_path, weak, ["claude-code"], allow_mixed=True).mixed is True


def test_report_exit_code_4_for_a_report_with_warnings(tmp_path, monkeypatch, capsys):
    """B18 P2 (#1061): a printed, not MIXED report that carries a WARNING line exits 4, never 0.
    Precedence: 1 (stopped / empty arm) > 3 (MIXED) > 4 (warnings) > 0 (clean)."""
    clean = [rec("claude-code", 1, True)]
    # no campaign_end trailer: a WARNING at the top, so exit 4 and the warning is printed
    assert _main_exit(tmp_path, monkeypatch, clean, "--arms", "claude-code", trailer=False) == 4
    out = capsys.readouterr().out
    assert "WARNING:" in out and "trailer" in out
    # a complete file is clean: 0
    assert _main_exit(tmp_path, monkeypatch, clean, "--arms", "claude-code") == 0
    assert "WARNING" not in capsys.readouterr().out
    # MIXED beats warnings: 3
    weak = [rec("claude-code", 1, True, turn_cap=None)]
    assert _main_exit(tmp_path, monkeypatch, weak, "--arms", "claude-code", "--allow-mixed",
                      trailer=False) == 3
    # an empty arm beats both: the text exit
    empty = [rec("claude-code", 1, True),
             {"task_id": "t1", "harness": "chela-native", "rep": 1, "error": "boom", "passed": False}]
    code = _main_exit(tmp_path, monkeypatch, empty, "--arms", "claude-code,chela-native",
                      "--allow-mixed", trailer=False)
    assert isinstance(code, str) and "no counted run for chela-native" in code


def test_report_excluded_cost_cell_stars_a_partial_subagent_cost(tmp_path):
    """B15 round 1 (F5)."""
    excluded = {"task_id": "t1", "harness": "chela-native", "rep": 2, "passed": False,
                "error": "infra_error:OSError: x", "subagent_cost_usd": 0.07,
                "subagent_cost_missing": 1}
    md = render_recs(tmp_path, [rec("chela-native", 1, True), excluded], ["chela-native"],
                     allow_mixed=True)
    row = next(ln for ln in md.splitlines() if ln.startswith("| chela-native | 1/1 |"))
    assert row.endswith("| 0.0700* |"), row


def test_task_id_int_and_str_are_one_task(tmp_path):
    # the same task spelled 1 and "1" pairs across arms and is counted once per cell
    recs = [rec("claude-code", 1, True, task=1), rec("chela-native", 1, False, task="1")]
    md = render_recs(tmp_path, recs, ARMS3[:2], allow_mixed=True)
    assert "| 1 | 1/1 | 0/1 |" in md and "n=1" in md
    assert "n/a (n=0)" not in md
    dup = [rec("claude-code", 1, True, task=1), rec("claude-code", 1, False, task="1")]
    with pytest.raises(SystemExit, match="duplicate record"):
        render_recs(tmp_path, dup, ["claude-code"], allow_mixed=True)
    # a task agreed on its fixture hash under one spelling is checked against the other too
    split = [rec("claude-code", 1, True, task=1), rec("claude-code", 2, True, task="1",
                                                      fixture_sha256=_hex("other"))]
    md = render_recs(tmp_path, split, ["claude-code"], allow_mixed=True)
    assert "fixture\\_sha256 (task 1)" in md


def test_allow_unfair_is_gone(tmp_path, monkeypatch):
    f = tmp_path / "r.jsonl"
    f.write_text(json.dumps(rec("claude-code", 1, True)) + "\n")
    monkeypatch.setattr(sys, "argv", ["report.py", str(f), "--allow-unfair"])
    with pytest.raises(SystemExit) as e:
        report.main()
    assert e.value.code == 2  # argparse: unrecognized argument
    assert not hasattr(report, "BANNER")


SHARED_ALT = {"turn_cap": 10, "sandbox": None, "task_timeout_secs": 30,
              "task_sha256": _hex("t-other"), "fixture_sha256": _hex("f-other")}


@pytest.mark.parametrize("key", sorted(SHARED_ALT))
def test_gate_stops_on_shared_key_disagreement_across_arms(tmp_path, monkeypatch, key):
    # each arm is internally consistent; only the arms differ (R3: caps 80, 10 and 80 merged)
    recs = [rec(a, r, True) for a in ARMS3 for r in (1, 2)]
    for r in recs:
        if r["harness"] == "chela-native":
            r[key] = SHARED_ALT[key]
    with pytest.raises(SystemExit) as e:
        render_recs(tmp_path, recs)
    msg = str(e.value.code)
    assert "fair-comparison invariant" in msg and key in msg and "--allow-mixed" in msg
    md = render_recs(tmp_path, recs, allow_mixed=True)
    assert "## Shared keys that differ" in md and f"- {report._md(key)}" in md
    monkeypatch.setattr(sys, "argv", ["report.py", str(tmp_path / "r.jsonl")])
    with pytest.raises(SystemExit) as e:
        report.main()
    assert e.value.code not in (0, None)


def test_shared_task_keys_may_differ_between_tasks_but_cap_may_not(tmp_path):
    recs = [rec(a, 1, True, task=t) for a in ARMS3 for t in ("t1", "t2")]
    for r in recs:
        if r["task_id"] == "t2":
            r["task_timeout_secs"] = 600
    render_recs(tmp_path, recs)  # different tasks: different prompt, fixture and timeout
    for r in recs:
        if r["task_id"] == "t2":
            r["turn_cap"] = 40  # same arms, but the cap is campaign-wide
    with pytest.raises(SystemExit, match="turn_cap"):
        render_recs(tmp_path, recs)


@pytest.mark.parametrize("key,value", [("harness_sha256", "cd" * 32), ("model", "other"),
                                       ("model_reported", "claude-haiku-4")])
def test_gate_stops_on_arm_key_disagreement(tmp_path, key, value):
    recs = [rec("claude-code", 1, True), rec("claude-code", 2, True, **{key: value})]
    if key == "model":
        recs[1]["model_reported"] = value  # a configured-model change, reported as configured
    with pytest.raises(SystemExit) as e:
        render_recs(tmp_path, recs, ["claude-code"])
    assert "claude-code" in str(e.value.code) and key in str(e.value.code)
    md = render_recs(tmp_path, recs, ["claude-code"], allow_mixed=True)
    assert "## Mixed arms: 1" in md and f"- claude-code: {report._md(key)} = " in md


@pytest.mark.parametrize("arm", ["claude-code", "chela-native"])
def test_reported_model_must_match_configured(tmp_path, arm):
    assert report.flags(rec(arm, 1, True)) == []
    fallback = rec(arm, 1, True, model_reported="claude-haiku-4")  # R3: haiku-vs-sonnet fallback
    assert report.flags(fallback) == ["model_reported=claude-haiku-4"]
    missing = rec(arm, 1, True)
    del missing["model_reported"]
    assert report.flags(missing) == ["model_reported=missing"]
    nomodel = rec("codex", 1, True)  # not an ARM_META arm: no configured model to compare
    del nomodel["model"], nomodel["model_reported"]
    assert report.flags(nomodel) == []
    with pytest.raises(SystemExit, match="1 counted run"):
        render_recs(tmp_path, [rec(arm, 1, True), {**fallback, "rep": 2}], [arm])


def test_unclassified_key_stops_the_report(tmp_path):
    assert report.flags(rec("claude-code", 1, True, zz=1)) == ["unclassified_key=zz"]
    with pytest.raises(SystemExit, match="weakened"):
        render_recs(tmp_path, [rec("claude-code", 1, True, zz=1)], ["claude-code"])
    # an excluded run is in no number, so it is not gated
    gone = {"task_id": "t1", "harness": "claude-code", "rep": 2, "error": "boom", "passed": False,
            "zz": 1}
    render_recs(tmp_path, [rec("claude-code", 1, True), gone], ["claude-code"])
    md = render_recs(tmp_path, [rec("claude-code", 1, True, zz=1)], ["claude-code"],
                     allow_mixed=True)
    assert "- t1 / claude-code / rep 1: unclassified\\_key=zz" in md


# every run-scope WEAKENING signal stops the report on its own (chela#777 item 3, R2 table)
WEAK_SAMPLES = {
    "config_not_empty": True, "config_unverified": True, "init_malformed": True,
    "metrics_partial": True, "metrics_missing": True, "usage_missing_calls": 2,
    "unpriced_calls": 1, "subagent_cost_missing": 1, "timed_out": True, "stall_events": 1,
    "harness_error": "x", "harness_exit_code": -9, "harness_reported_exit_code": 1,
    "harness_version_error": "OSError", "harness_sha256": None, "stream_data_complete": False,
    "stream_parse_errors": 3, "stream_info_lines": -1, "stream_drain_error": "OSError[5]", "stderr_read_error": "OSError[5]", "stream_no_events": True, "sandbox": False,
    "verify": "VERIFY_TIMEOUT", "model_reported": "claude-haiku-4", "turn_cap": None,
    "task_timeout_secs": None, "task_sha256": None, "fixture_sha256": None,
    "fixture_digest_version": 1,
    "scope_exempt_removed_before_verify": {"dirs": ["x"]}, "unserializable_keys": ["x"],
    "unserializable_error": "TypeError", "infra_signature": True, "model": None,
    "fixture_hash_incomplete": "size_cap",
    "scope_exempt_changes": [".sandbox-home/.npm/x"], "skill_count": 2,
    "scope_unreadable": ["x"],
    "killpg_error": "group still alive after SIGKILL", "tree_changed_after_hash": ["late.txt"],
}


def test_weak_samples_cover_every_run_scoped_signal():
    assert set(WEAK_SAMPLES) == {k for k, s, _ in report.WEAKENING if s == "run"}


@pytest.mark.parametrize("key", sorted(WEAK_SAMPLES))
def test_each_weakening_signal_alone_stops_the_report(tmp_path, key):
    arm = "chela-native" if key == "skill_count" else "claude-code"  # skills weaken chela only
    assert report.flags(rec(arm, 1, True)) == []
    bad = rec(arm, 2, True, **{key: WEAK_SAMPLES[key]})
    assert report.flags(bad), key
    with pytest.raises(SystemExit, match="1 counted run"):
        render_recs(tmp_path, [rec(arm, 1, True), bad], [arm])


@pytest.mark.parametrize("key,value", [
    ("sandbox", None), ("sandbox", "missing"), ("harness_exit_code", "missing"),
    ("harness_exit_code", None), ("harness_exit_code", True), ("harness_sha256", "missing"),
    ("verify", "REJECTED_CMD"), ("verify", "UNREADABLE_AFTER_RUN: a.py"),
    ("verify", "EXEMPT_DIR_NOT_REMOVED"), ("turn_cap", "missing"),
    ("task_timeout_secs", "missing"), ("task_sha256", "missing"), ("fixture_sha256", "missing"),
    ("fixture_digest_version", "missing"), ("fixture_digest_version", None),
    ("fixture_digest_version", 3),
    ("model", "missing"), ("model_reported", "missing"), ("model_reported", None)])
def test_unknown_values_flag_too(key, value):
    r = rec("claude-code", 1, True)
    if value == "missing":
        del r[key]
    else:
        r[key] = value
    assert report.flags(r), (key, value)


@pytest.mark.parametrize("key,value", [
    ("stream_parse_errors", 0), ("subagent_cost_usd", 0.0), ("harness_reported_exit_code", 0),
    ("harness_reported_exit_code", None), ("verify", "exit1"), ("stall_events", 0),
    ("verify", "exit0"), ("stream_data_complete", True), ("infra_signature", False),
    ("usage_missing_calls", 0), ("timed_out", False)])
def test_boundary_values_do_not_flag(key, value):
    assert report.flags(rec("claude-code", 1, True, **{key: value})) == []


def test_dummy_alone_is_clean_but_not_comparable_to_a_real_arm(tmp_path):
    d = rec("dummy", 1, True, sandbox=False)
    del d["harness_sha256"], d["model"], d["model_reported"]
    assert report.flags(d) == []
    render_recs(tmp_path, [d], ["dummy"])
    # an unsandboxed dummy beside a sandboxed arm: the shared sandbox key differs
    with pytest.raises(SystemExit, match="sandbox"):
        render_recs(tmp_path, [d, rec("claude-code", 1, True)], ["claude-code", "dummy"])


def test_allow_mixed_prints_banner_and_lists(tmp_path):
    crashed = rec("claude-code", 2, False, harness_exit_code=-9, metrics_missing=True)
    del crashed["cost_usd"], crashed["tokens"]
    recs = [rec("claude-code", 1, True), crashed, rec("chela-native", 1, True, turn_cap=40),
            rec("chela-native", 2, True, turn_cap=40)]
    md = render_recs(tmp_path, recs, ARMS3[:2], allow_mixed=True)
    assert md.splitlines()[2].startswith("**MIXED: the fair-comparison invariant (chela#777)")
    assert "## Weakened runs: 1" in md
    assert "- t1 / claude-code / rep 2: metrics\\_missing, harness\\_exit\\_code=-9" in md
    assert "## Shared keys that differ" in md and "turn\\_cap = 40 / 80" in md
    assert "| claude-code | 1/2 | 0 | 1 |" in md


def _runtime_record_keys(tmp_path, monkeypatch, ctx):
    """Keys of records from real run_one write paths (R2), incl. keys run.py builds from loops
    over field names, and the keys serialize_record adds."""
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    task = run.load_task(write_task(tmp_path, "t1"))
    recs = [run.run_one(task, "dummy", tmp_path, ctx)]

    def fake(arm, lines, tail=""):
        script = "; ".join(f"echo '{ln}'" for ln in lines) + tail
        monkeypatch.setitem(run.HARNESSES, arm, lambda p, c: ["sh", "-c", script])

    fake("claude-code", [json.dumps(CC_INIT), json.dumps(CC_RESULT)])
    recs.append(run.run_one(task, "claude-code", tmp_path, ctx))
    start = {"type": "process_start", "model": "m", "skill_count": 0, "mcp_server_count": 1}
    end = {**CHELA_END, "exit_code": 1,
           "usage": {**CHELA_END["usage"], "usage_missing_calls": 1, "unpriced_calls": 1}}
    fake("chela-native", [json.dumps(start),
                          json.dumps({"type": "subagent_end", "cost_usd": 0.01}),
                          json.dumps({"type": "subagent_end"}),
                          json.dumps({"type": "error", "code": "c", "fatal": True}),
                          json.dumps({"type": "heartbeat", "ts": 1}),
                          json.dumps({"type": "heartbeat", "ts": 5}),
                          "{not json", json.dumps(end)])
    recs.append(run.run_one(task, "chela-native", tmp_path, ctx))
    fake("claude-code", [], tail="sleep 5")
    recs.append(run.run_one(dict(task, timeout_secs=0), "claude-code", tmp_path, ctx))
    monkeypatch.delenv("ANTHROPIC_API_KEY")
    recs.append(run.run_one(task, "claude-code", tmp_path, ctx))
    recs.append(run.harness_identity("sh"))
    recs.append(run.harness_identity(str(tmp_path / "no-such-binary")))
    recs.append(json.loads(run.serialize_record({**recs[1], "bad": float("nan")},
                                                {"K": "secret-value-123"})))
    return set().union(*recs) - {"bad"}


def test_record_keys_from_run_one_are_classified(tmp_path, monkeypatch, ctx):
    classes = [report.METRIC_KEYS, report.EXCLUSION_KEYS, report.INFO_KEYS, report.WEAKENING_KEYS]
    for i, a in enumerate(classes):  # exactly one class per key
        for b in classes[i + 1:]:
            assert not a & b, a & b
    keys = _runtime_record_keys(tmp_path, monkeypatch, ctx)
    assert {"task_sha256", "fixture_sha256", "task_timeout_secs", "turn_cap", "timed_out",
            "unserializable_keys", "mcp_server_count", "usage_missing_calls"} <= keys
    unclassified = keys - set().union(*classes)
    assert not unclassified, f"run.py writes keys report.py does not classify: {unclassified}"


def test_run_one_records_fair_shared_keys(tmp_path, monkeypatch, ctx):
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    task = run.load_task(write_task(tmp_path, "t1"))
    a = run.run_one(task, "dummy", tmp_path, ctx)
    b = run.run_one(task, "dummy", tmp_path, {**ctx, "rep": 2})
    assert a["task_timeout_secs"] == 60 and a["turn_cap"] == 80
    assert len(a["task_sha256"]) == 64 and len(a["fixture_sha256"]) == 64
    assert a["fixture_digest_version"] == run.FIXTURE_DIGEST_VERSION == 2  # T8
    for k in ("task_sha256", "fixture_sha256", "task_timeout_secs"):
        assert a[k] == b[k], k  # same task, same fixture: same values
    edited = run.run_one(dict(task, prompt=task["prompt"] + " now"), "dummy", tmp_path, ctx)
    assert edited["task_sha256"] != a["task_sha256"]
    (tmp_path / "fx").mkdir()
    (tmp_path / "fx" / "a.txt").write_text("one")
    fx1 = run.run_one(dict(task, fixture="fx"), "dummy", tmp_path, ctx)["fixture_sha256"]
    (tmp_path / "fx" / "a.txt").write_text("two")  # same task file, different fixture content
    fx2 = run.run_one(dict(task, fixture="fx"), "dummy", tmp_path, ctx)["fixture_sha256"]
    assert len({a["fixture_sha256"], fx1, fx2}) == 3
    assert report.flags(a) == []
    # the recorded timeout is the task's, not a constant
    assert run.run_one(dict(task, timeout_secs=7), "dummy", tmp_path, ctx)["task_timeout_secs"] == 7

# --- structural Verified-by: every record write in run.py has a class (chela#777 item 4) ------

RECORD_NAMES = {"rec", "m", "o", "out", "body"}  # names run.py builds run records in
RECORD_RETURNS = {"harness_identity"}  # functions whose returned dict is merged into a record
# Writes whose key the scan cannot read, pinned to the exact expression. Each is allowed only
# because its keys are covered elsewhere:
NON_LITERAL_OK = {
    # harness_identity's returns are scanned (RECORD_RETURNS); m and o are scanned record names
    ("run_one", "rec", "update", "ctx.get('identity') or {}"),
    ("run_one", "rec", "update", "extract_metrics(meta['metrics'], metric_events, secrets)"),
    ("run_one", "rec", "update", "harness_outcome(meta['metrics'], metric_events, secrets)"),
    ("run_one", "rec", "update", "analyze_stderr(raw_err, secrets)"),  # its `out` dict literal is scanned (B34)
    # the partial record is a copy of rec, whose writes are scanned; main merges it back
    ("run_one", "bench_partial_rec", "attr", "dict(rec)"),
    ("run_one", "rec", "call", "dict"),
    ("main", "rec", "=", "**getattr(e, 'bench_partial_rec', {})"),
    # main's rec is run_one's record, or the written line read back
    ("main", "rec", "=", "run_one(task, harness, Path(a.fixture_root), ctx)"),
    ("main", "rec", "=", "json.loads(line)"),
    ("main", "rec", "call", "run_cost"),  # reads cost fields without changing the record
    ("main", "rec", "call", "serialize_record"),  # reads rec, returns a new line
    # serialize_record copies the keys of the record it was given; _redact_body rewrites values
    ("serialize_record", "body", "subscript", "k"),
    ("serialize_record", "body", "=", "dict(rec)"),
    ("serialize_record", "rec", "call", "dict"),
    ("serialize_record", "body", "=", "_redact_body(body, secrets, hits)"),
    ("serialize_record", "body", "=", "_redact_body(body, secrets, set())"),
    ("serialize_record", "body", "call", "_redact_body"),
    ("serialize_record", "body", "call", "json.dumps"),
    ("serialize_record", "rec", "call", "json.dumps"),
    # not records: a path list, the --out file handle, a mount path
    ("fixture_claude_files", "out", "=", "[]"),
    ("fixture_claude_files", "out", "method", "out.append(str(rel))"),
    ("fixture_claude_files", "out", "call", "sorted"),
    ("main", "out", "method", "out.flush()"),
    ("main", "out", "method", "out.write(line + '\\n')"),
    ("main", "out", "method", "out.write(serialize_record(trailer, SECRETS) + '\\n')"),
    ("sandbox_cmd", "m", "call", "os.path.expanduser"),
}


READ_ONLY_METHODS = {"get", "items", "keys", "values", "copy"}  # calls on a record that write nothing


def _loop_literals(parents, n, var):
    """The string values var takes in an enclosing `for ... in (<literal tuple>)`, or None."""
    import ast
    p = parents.get(n)
    while p is not None:
        if isinstance(p, ast.For) and isinstance(p.iter, (ast.Tuple, ast.List)):
            t = p.target
            if isinstance(t, ast.Name) and t.id == var:
                idx = None
            elif isinstance(t, ast.Tuple) and any(isinstance(e, ast.Name) and e.id == var
                                                  for e in t.elts):
                idx = next(i for i, e in enumerate(t.elts) if isinstance(e, ast.Name)
                           and e.id == var)
            else:
                p = parents.get(p)
                continue
            vals = []
            for e in p.iter.elts:
                if idx is not None:
                    if not isinstance(e, ast.Tuple) or len(e.elts) != len(t.elts):
                        return None
                    e = e.elts[idx]
                if not (isinstance(e, ast.Constant) and isinstance(e.value, str)):
                    return None
                vals.append(e.value)
            return vals
        p = parents.get(p)
    return None


def _record_writes(src):
    """(keys, non_literal): string keys every function in src writes into a record-named dict,
    and the (function, name, kind, expression) writes whose key the scan cannot read. Anything
    the scan cannot resolve is non-literal, so it fails unless NON_LITERAL_OK pins it: an alias
    of a record, a method or dict.* call that may write it, setattr on it, a helper that is
    handed it, an assignment of a non-literal value to a record name, and the exception's
    bench_partial_rec (main merges it into the written record)."""
    import ast
    keys, non_literal = set(), set()

    def lit(d, fn, name, kind):
        # string keys of a dict literal; a computed key or a {**x} spread is a write the scan
        # cannot read (QA r1 #7), so it is reported like any other non-literal write
        out = set()
        for k, v in zip(d.keys, d.values):
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                out.add(k.value)
            else:
                non_literal.add((fn, name, kind, "**" + ast.unparse(v) if k is None
                                 else ast.unparse(k)))
        return out

    def rec_name(n):
        return isinstance(n, ast.Name) and n.id in RECORD_NAMES

    def sink(fn, kind, v):  # a value that becomes (part of) a written record
        if isinstance(v, ast.Dict):
            return lit(v, fn, "bench_partial_rec", kind)
        non_literal.add((fn, "bench_partial_rec", kind, ast.unparse(v)))
        return set()

    tree = ast.parse(src)
    parents = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for n in ast.walk(fn):
            if isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Store) and rec_name(n.value):
                if isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str):
                    keys.add(n.slice.value)
                    continue
                vals = (_loop_literals(parents, n, n.slice.id)
                        if isinstance(n.slice, ast.Name) else None)
                if vals is not None:  # for field in ("a", "b"): m[field] = ...
                    keys.update(vals)
                else:
                    non_literal.add((fn.name, n.value.id, "subscript", ast.unparse(n.slice)))
            elif isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Attribute) and t.attr == "bench_partial_rec":
                        keys |= sink(fn.name, "attr", n.value)
                if rec_name(n.value) and not all(rec_name(t) and t.id == n.value.id
                                                 for t in n.targets):
                    non_literal.add((fn.name, n.value.id, "alias", ast.unparse(n)))
                if any(rec_name(t) for t in n.targets):
                    name = next(t.id for t in n.targets if rec_name(t))
                    if isinstance(n.value, ast.Dict):
                        keys |= lit(n.value, fn.name, name, "=")
                    else:  # rec = rec | {...}, rec = helper(...): keys the scan cannot read
                        non_literal.add((fn.name, name, "=", ast.unparse(n.value)))
            elif isinstance(n, ast.AugAssign) and rec_name(n.target):
                if isinstance(n.value, ast.Dict):
                    keys |= lit(n.value, fn.name, n.target.id, "|=")
                else:
                    non_literal.add((fn.name, n.target.id, "|=", ast.unparse(n.value)))
            elif (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                  and rec_name(n.func.value)):
                name, attr = n.func.value.id, n.func.attr
                if attr in READ_ONLY_METHODS:
                    continue
                if attr == "setdefault":
                    a = n.args[0] if n.args else None
                    if isinstance(a, ast.Constant) and isinstance(a.value, str):
                        keys.add(a.value)
                    else:
                        non_literal.add((fn.name, name, "setdefault",
                                         ast.unparse(a) if a else ""))
                elif attr == "update":
                    for kw in n.keywords:
                        if kw.arg is None:
                            non_literal.add((fn.name, name, "update",
                                             "**" + ast.unparse(kw.value)))
                        else:
                            keys.add(kw.arg)
                    for a in n.args:
                        if isinstance(a, ast.Dict):
                            keys |= lit(a, fn.name, name, "update")
                        else:
                            non_literal.add((fn.name, name, "update", ast.unparse(a)))
                else:  # rec.__setitem__(k, v), rec.__ior__(...), anything else
                    non_literal.add((fn.name, name, "method", ast.unparse(n)))
            elif isinstance(n, ast.Call):
                callee = ast.unparse(n.func)
                if callee == "setattr" and n.args:
                    if rec_name(n.args[0]):
                        non_literal.add((fn.name, n.args[0].id, "setattr", ast.unparse(n)))
                    elif (len(n.args) == 3 and isinstance(n.args[1], ast.Constant)
                          and n.args[1].value == "bench_partial_rec"):
                        keys |= sink(fn.name, "setattr", n.args[2])
                    elif len(n.args) == 3 and not isinstance(n.args[1], ast.Constant):
                        non_literal.add((fn.name, "?", "setattr", ast.unparse(n)))
                    continue
                for a in [*n.args, *(kw.value for kw in n.keywords)]:
                    a = a.value if isinstance(a, ast.Starred) else a
                    if rec_name(a):  # dict.update(rec, ...), helper(rec): may write it
                        non_literal.add((fn.name, a.id, "call", callee))
            if (fn.name in RECORD_RETURNS and isinstance(n, ast.Return)
                    and isinstance(n.value, ast.Dict)):
                keys |= lit(n.value, fn.name, "return", "return")
            elif (isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "dumps"
                  and n.args and isinstance(n.args[0], ast.Dict)):
                keys |= lit(n.args[0], fn.name, "dumps", "dumps")
    return keys, non_literal


def _classes():
    return [report.METRIC_KEYS, report.EXCLUSION_KEYS, report.INFO_KEYS, report.WEAKENING_KEYS]


def test_record_key_scan_every_run_py_write_is_classified():
    keys, non_literal = _record_writes(Path(run.__file__).read_text())
    assert {"harness_exit_code", "verify", "skipped", "error", "task_sha256", "fixture_sha256",
            "init_malformed", "unserializable_keys", "harness_version_error", "harness_error",
            "harness_reported_exit_code", "harness_sha256", "harness_started",
            # resolved from the literal tuples of the for loops in extract_metrics
            "mcp_server_count", "skill_count", "usage_missing_calls", "unpriced_calls"} <= keys
    assert not non_literal - NON_LITERAL_OK, non_literal - NON_LITERAL_OK
    # no stale entry: each pinned expression still exists, so a new one cannot hide behind it
    assert not NON_LITERAL_OK - non_literal, NON_LITERAL_OK - non_literal
    unclassified = keys - set().union(*_classes())
    assert not unclassified, f"run.py writes keys report.py does not classify: {unclassified}"


def test_record_key_scan_scaffolding_is_pinned():
    assert RECORD_NAMES == {"rec", "m", "o", "out", "body"}
    assert RECORD_RETURNS == {"harness_identity"}
    assert READ_ONLY_METHODS == {"get", "items", "keys", "values", "copy"}


@pytest.mark.parametrize("write,why", [
    ('rec.update({"zz": 1})', "unclassified"), ('rec |= {"zz": 1}', "unclassified"),
    ('rec.setdefault("zz", 1)', "unclassified"), ('rec.update(zz=1)', "unclassified"),
    ('rec.update(extra)', "update:extra"), ('rec[name] = 1', "subscript:name"),
    ('rec |= extra', "|=:extra"), ('rec.update(**extra)', "update:**extra"),
    ('rec.setdefault(name, 1)', "setdefault:name"),
    # QA r1 #7: a computed key or a spread inside a dict literal was dropped by lit()
    ('rec.update({name: 1})', "update:name"), ('rec.update({**extra})', "update:**extra"),
    ('rec |= {name: 1}', "|=:name"), ('rec |= {**extra}', "|=:**extra"),
    ('rec = {**extra, "task_id": 1}', "=:**extra"), ('rec = {name: 1}', "=:name")])
def test_record_key_scan_catches_a_write_in_a_branch_no_fixture_runs(write, why):
    # R3: rec.update({"zz": 1}) in the SCOPE_VIOLATION branch passed the R2 runtime-only test
    src = Path(run.__file__).read_text()
    anchor = '                rec["verify"] = f"SCOPE_VIOLATION: {sorted(violations)[:5]}"\n'
    assert src.count(anchor) == 1
    keys, non_literal = _record_writes(src.replace(anchor, anchor + "                "
                                                    + write + "\n"))
    if why == "unclassified":
        assert "zz" in keys and "zz" not in set().union(*_classes())
    else:
        assert ("run_one", "rec", *why.split(":", 1)) in non_literal - NON_LITERAL_OK


# Review of #1032 I3 / QA R2: writes the scan could not see. Each must be reported, so it fails
# the structural test unless pinned. (expected entry, or "zz" for a key that must be unclassified)
SCOPE_ANCHOR = '                rec["verify"] = f"SCOPE_VIOLATION: {sorted(violations)[:5]}"\n'


def _splice(write, anchor=SCOPE_ANCHOR, replace=False):
    src = Path(run.__file__).read_text()
    assert src.count(anchor) == 1
    return _record_writes(src.replace(anchor, write if replace else anchor + write))


@pytest.mark.parametrize("write,entry", [
    ("r = rec; r['zz'] = 1", ("run_one", "rec", "alias", "r = rec")),  # QA ast-alias
    ("dict.update(rec, {'zz': 1})", ("run_one", "rec", "call", "dict.update")),  # ast-dict-update
    ("dict.__setitem__(rec, 'zz', 1)", ("run_one", "rec", "call", "dict.__setitem__")),
    ("rec = rec | {'zz': 1}", ("run_one", "rec", "=", "rec | {'zz': 1}")),
    ("rec = helper(rec)", ("run_one", "rec", "=", "helper(rec)")),
    ("rec.__setitem__('zz', 1)", ("run_one", "rec", "method", "rec.__setitem__('zz', 1)")),
    ("rec.__ior__({'zz': 1})", ("run_one", "rec", "method", "rec.__ior__({'zz': 1})")),
    ("setattr(rec, 'zz', 1)", ("run_one", "rec", "setattr", "setattr(rec, 'zz', 1)")),
    ("helper(rec)", ("run_one", "rec", "call", "helper")),
    ("helper(x=rec)", ("run_one", "rec", "call", "helper")),
    ("helper(*[1], rec)", ("run_one", "rec", "call", "helper")),
])
def test_record_key_scan_catches_indirect_writes(write, entry):
    keys, non_literal = _splice("                " + write + "\n")
    assert entry in non_literal - NON_LITERAL_OK, non_literal - NON_LITERAL_OK


def test_record_key_scan_treats_bench_partial_rec_as_a_sink():
    # QA ast-setattr-exception: main merges the exception's partial record into the written one
    anchor = "        e.bench_partial_rec = dict(rec)\n"
    for write in ('        setattr(e, "bench_partial_rec", {**rec, "zz": 1})\n',
                  '        e.bench_partial_rec = {**rec, "zz": 1}\n'):
        keys, non_literal = _splice(write, anchor, replace=True)
        assert "zz" in keys and "zz" not in set().union(*_classes())
        assert any(e[1:3] in (("bench_partial_rec", "setattr"), ("bench_partial_rec", "attr"))
                   and e[3] == "**rec" for e in non_literal - NON_LITERAL_OK), non_literal
    keys, non_literal = _splice("        setattr(e, name, rec)\n", anchor, replace=True)
    assert ("run_one", "rec", "setattr", "setattr(e, name, rec)") not in NON_LITERAL_OK
    assert non_literal - NON_LITERAL_OK


@pytest.mark.parametrize("old,new,expect", [
    # a new name in the literal tuple is a key like any other: it must be classified
    ('for field in ("usage_missing_calls", "unpriced_calls"):',
     'for field in ("usage_missing_calls", "unpriced_calls", "zz"):', "zz"),
    ('for key, field in (("mcp_servers", "mcp_server_count"), ("skills", "skill_count")):',
     'for key, field in (("mcp_servers", "mcp_server_count"), ("skills", "zz")):', "zz"),
    # a loop the scan cannot read is a non-literal write
    ('for field in ("usage_missing_calls", "unpriced_calls"):',
     'for field in FIELDS:', ("extract_metrics", "m", "subscript", "field")),
    ('for field in ("usage_missing_calls", "unpriced_calls"):',
     'for field in ("usage_missing_calls", name):', ("extract_metrics", "m", "subscript", "field")),
])
def test_record_key_scan_resolves_literal_loop_fields(old, new, expect):
    keys, non_literal = _splice(new, old, replace=True)
    if expect == "zz":
        assert "zz" in keys and "zz" not in set().union(*_classes())
        assert not non_literal - NON_LITERAL_OK
    else:
        assert expect in non_literal - NON_LITERAL_OK


@pytest.mark.parametrize("key,value", [("metrics_partial", True), ("usage_missing_calls", 1),
                                       ("unpriced_calls", 2), ("stream_data_complete", False),
                                       ("subagent_cost_missing", 1)])
def test_partial_cost_signals_star_the_cost(tmp_path, key, value):
    recs = [rec("claude-code", 1, True), rec("claude-code", 2, True, **{key: value})]
    md = render_recs(tmp_path, recs, ["claude-code"], allow_mixed=True)
    # both costs summed as a lower bound; $ per pass from the full-cost run only
    assert "| 0.2000* | 0.1000* |" in md, key
    md = render_recs(tmp_path, recs[:1], ["claude-code"])
    assert "| 0.1000 | 0.1000 |" in md


def test_error_after_harness_start_counts_as_weakened_fail(tmp_path):
    # chela#777 item 6: the harness ran (it has an exit code), then the driver failed
    late = rec("claude-code", 2, False, error="infra_error:PermissionError: [Errno 13] x")
    early = {"task_id": "t1", "harness": "claude-code", "rep": 3, "passed": False,
             "error": "env_missing:ANTHROPIC_API_KEY"}  # no harness ran: still excluded
    assert report.flags(late) == ["error_after_harness_start"]
    with pytest.raises(SystemExit, match="1 counted run"):
        render_recs(tmp_path, [rec("claude-code", 1, True), late, early], ["claude-code"])
    md = render_recs(tmp_path, [rec("claude-code", 1, True), late, early], ["claude-code"],
                     allow_mixed=True)
    assert "| claude-code | 1/2 | 1 | 1 |" in md  # counted as a fail, not excluded
    assert "## Runs excluded from counts: 1" in md and "env\\_missing" in md
    assert "- t1 / claude-code / rep 2: error\\_after\\_harness\\_start" in md


@pytest.mark.parametrize("arm,extra,want", [
    ("claude-code", {"scope_exempt_changes": ["a/__pycache__/x.pyc"], "scope_exempt_count": 1},
     []),
    # chela's own .sandbox-home is a declared by-product (review of #1032 I2); claude-code's is not
    ("chela-native", {"scope_exempt_changes": [".sandbox-home/.npm/x", "b/__pycache__/y.pyc"],
                      "scope_exempt_count": 2}, []),
    ("claude-code", {"scope_exempt_changes": [".sandbox-home/.npm/x", "b/__pycache__/y.pyc"],
                     "scope_exempt_count": 2}, ["scope_exempt_changes=1"]),
    ("claude-code", {"scope_exempt_changes": [f"a/__pycache__/{i}.pyc" for i in range(20)],
                     "scope_exempt_count": 25}, ["scope_exempt_changes=unknown"]),
    ("chela-native", {"skill_count": 3}, ["skill_count=3"]),
    ("chela-glm", {"skill_count": 2}, ["skill_count=2"]),
    ("chela-glm", {"skill_count": 0}, []),
    ("claude-code", {"skill_count": 18}, []),  # Claude Code bundles skills by design
])
def test_scope_exempt_beyond_pycache_and_chela_skills_weaken(arm, extra, want):
    assert report.flags(rec(arm, 1, True, **extra)) == want

def test_report_counts_passes_and_paired_deltas(tmp_path):
    recs = [rec(a, rep, p) for a, ps in (("claude-code", [1, 1, 1]), ("chela-native", [1, 0, 0]),
                                         ("chela-glm", [0, 1, 0])) for rep, p in enumerate(map(bool, ps), 1)]
    md = render_recs(tmp_path, recs)
    assert "| t1 | 3/3 | 1/3 | 1/3 |" in md
    assert "| t1 | +66.7 (n=3) | +0.0 (n=3) |" in md
    assert "these deltas pair 3 rep(s) per task" in md
    assert "## Runs excluded from counts: 0" in md
    assert ("| claude-code | 3/3 | 0 | 0 | 20.0 | 30.0 | 3 | 3 | 6 | 3 | 50.0 | 0.3000 | 0.1000 | 0 "
            "| - |") in md
    lines = md.splitlines()
    i = next(n for n, ln in enumerate(lines) if ln.startswith("| arm |"))
    header, sep = lines[i], lines[i + 1]
    assert header.count("|") == sep.count("|")


def test_report_pairs_deltas_by_rep_and_counts_excluded_per_arm(tmp_path):
    recs = [rec("claude-code", r, True) for r in (1, 2, 3)]
    recs += [rec("chela-native", 1, True), rec("chela-native", 2, False),
             {"task_id": "t1", "harness": "chela-native", "rep": 3, "error": "boom", "passed": False}]
    recs += [rec("chela-glm", r, False) for r in (1, 2)]
    recs.append({"task_id": "t1", "harness": "chela-glm", "rep": 3, "skipped": "load", "passed": False})
    md = render_recs(tmp_path, recs)
    assert "| t1 | 3/3 | 1/2 (+1 excluded) | 0/2 (+1 excluded) |" in md
    # reps 1-2 only: claude-code 2/2 vs chela-native 1/2; chela-native 1/2 vs chela-glm 0/2
    assert "| t1 | +50.0 (n=2) | +50.0 (n=2) |" in md
    assert "with fewer reps the band is wider" in md
    assert "| chela-native | 1/2 | 1 |" in md
    assert "## Runs excluded from counts: 2" in md


def test_report_missing_metrics_are_not_summed_as_zero(tmp_path):
    recs = [rec("claude-code", 1, True),
            {**rec("claude-code", 2, True), "tokens": None, "metrics_missing": True}]
    del recs[1]["cost_usd"]
    md = render_recs(tmp_path, recs, ["claude-code"], allow_mixed=True)
    # partial cost: a lower bound, and $ per pass over the one run with a full cost
    assert "| claude-code | 2/2 | 0 | 1 | 15.0 | 20.0 | 1 | 1 | 2 | 1 | 50.0 | 0.1000* | 0.1000* | 1 |" in md
    gone = [{**rec("claude-code", 1, True), "tokens": None, "metrics_missing": True}]
    del gone[0]["cost_usd"]
    md = render_recs(tmp_path, gone, ["claude-code"], allow_mixed=True)
    # no run reported a cost or tokens: "-", never 0
    assert "| claude-code | 1/1 | 0 | 1 | 10.0 | 10.0 | - | - | - | - | - | - | - | 1 | - |" in md


def test_report_cost_cells_dash_and_star(tmp_path):
    recs = [rec("chela-native", 1, True, subagent_cost_usd=0.0),
            rec("chela-native", 2, True, subagent_cost_usd=0.05, subagent_cost_missing=1)]
    md = render_recs(tmp_path, recs, ["chela-native"], allow_mixed=True)
    # 0.1 + 0.15 summed; $ per pass from rep 1 only (rep 2's subagent cost is incomplete)
    assert "| 0.2500* | 0.1000* |" in md
    assert "- t1 / chela-native / rep 2: subagent\\_cost\\_missing=1" in md
    assert "rep 1:" not in md  # subagent_cost_usd=0 is a real value, not a flag
    md = render_recs(tmp_path, recs[:1], ["chela-native"])
    assert "| 0.1000 | 0.1000 |" in md  # complete: no star


def test_report_refuses_duplicates_bad_lines_and_unmatched_arms(tmp_path, monkeypatch):
    with pytest.raises(SystemExit) as e:
        render_recs(tmp_path, [rec("claude-code", 1, True), rec("claude-code", 1, False)],
                    allow_mixed=True)
    assert "duplicate record" in str(e.value.code)
    errored = {"task_id": "t1", "harness": "claude-code", "rep": 1, "error": "boom", "passed": False}
    with pytest.raises(SystemExit) as e:  # an errored run and its re-run in one file
        render_recs(tmp_path, [errored, rec("claude-code", 1, True)], ["claude-code"])
    assert "duplicate record" in str(e.value.code)
    f = tmp_path / "bad.jsonl"
    f.write_text("[1, 2]\n")
    with pytest.raises(SystemExit) as e:
        report.load([f])
    assert "not a JSON object" in str(e.value.code)
    f.write_text(json.dumps(rec("dummy", 1, True)) + "\n")
    monkeypatch.setattr(sys, "argv", ["report.py", str(f), "--arms", "claude-code"])
    with pytest.raises(SystemExit) as e:
        report.main()
    assert "no record matches --arms" in str(e.value.code)
    md = render_recs(tmp_path, [rec("claude-code", 1, True), rec("dummy", 1, True)], ["claude-code"])
    assert "## Runs of arms not in --arms: 1 (dummy)" in md


# --- B9b: chela#774 / #776 / #779 follow-ups -------------------------------------------------

def _jsonl(path):
    """Records only: the campaign_end trailer is checked by its own tests."""
    return [r for r in (json.loads(ln) for ln in Path(path).read_text().splitlines())
            if not r.get("campaign_end")]


def _trailer(path):
    return json.loads(Path(path).read_text().splitlines()[-1])


# #774 M + L: the families' tail flags are pinned, so a policy change cannot slip in unseen.
def test_fair_arm_tail_flags_are_pinned_per_family(ctx):
    for arm in FAIR_ARMS:
        argv = run.HARNESSES[arm]("P", ctx)
        env = run.arm_env(arm, ctx, {n: "x" for n in run.ARM_META[arm]["env_pass"]})
        if run.ARM_META[arm]["metrics"] == "cc":
            i = argv.index("--permission-mode")
            assert argv[i + 1] == "acceptEdits", arm
            assert argv[argv.index("--max-turns") + 1] == str(ctx["cap"]), arm
            assert "CHELA_MAX_ITERATIONS" not in env, arm
        else:
            assert argv[argv.index("--policy") + 1] == "allow-all", arm
            assert "--max-turns" not in argv and "--permission-mode" not in argv, arm
            assert env["CHELA_MAX_ITERATIONS"] == str(ctx["cap"]), arm


def test_cc_permission_denials_are_recorded():
    res = {**CC_RESULT, "permission_denials": [{"tool_name": "Bash"}, {"tool_name": "Bash"}]}
    assert run.extract_metrics("cc", [CC_INIT, res])["permission_denials"] == 2
    assert run.extract_metrics("cc", [CC_INIT, {**CC_RESULT, "permission_denials": []}])[
        "permission_denials"] == 0
    assert "permission_denials" not in run.extract_metrics("cc", [CC_INIT, CC_RESULT])


# #774 M: _num accepts finite values only.
@pytest.mark.parametrize("v", [float("inf"), float("-inf"), float("nan"), -1, True, "1"])
def test_num_rejects_non_finite(v):
    assert run._num(v) is None
    m = run.extract_metrics("cc", [CC_INIT, {**CC_RESULT, "total_cost_usd": v}])
    assert "cost_usd" not in m and m["metrics_missing"] is True


def test_num_accepts_finite_and_bounds_huge_ints():
    assert run._num(0.25) == 0.25 and run._num(10 ** 15) == 10 ** 15
    assert run._num(10 ** 400) is None and run._int(10 ** 400) is None


# #774 M + #776 driver L: the fallback keeps every field that serializes and names the rest.
def test_unserializable_record_keeps_serializable_fields():
    rec = {"task_id": "t1", "harness": "claude-code", "rep": 1, "passed": True,
           "wall_secs": 3.0, "odd": float("inf"), "obj": {1, 2}}
    out = json.loads(run.serialize_record(rec))
    assert out["passed"] is True and out["wall_secs"] == 3.0 and out["task_id"] == "t1"
    assert sorted(out["unserializable_keys"]) == ["obj", "odd"]
    assert out["unserializable_error"] in ("ValueError", "TypeError")
    assert out["metrics_missing"] is True and "error" not in out


# #776 "Not this PR" security item: a secret the system under test writes into a watched file never reaches the JSONL.
def test_env_values_in_edit_diff_are_redacted(tmp_path, monkeypatch, ctx):
    canary = "sk-canary-value-0042"
    monkeypatch.setenv("ANTHROPIC_API_KEY", canary)
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    script = ("echo \"$ANTHROPIC_API_KEY\" > harness-output.txt; echo dummy-harness-ran >> harness-output.txt; "
              "echo '" + json.dumps(CC_INIT) + "'; echo '" + json.dumps(CC_RESULT) + "'")
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", script])
    rec = run.run_one(_scoped_task(tmp_path), "claude-code", tmp_path, ctx)
    assert canary in rec["edit_diff"]  # run_one keeps it in memory; serialisation redacts it
    line = run.serialize_record(rec, {"ANTHROPIC_API_KEY": canary})
    assert canary not in line
    out = json.loads(line)
    assert "<redacted>" in out["edit_diff"]
    assert out["redacted_env"] == ["ANTHROPIC_API_KEY"]
    keyed = json.loads(run.serialize_record({"stream_event_counts": {canary: 1}, "passed": True},
                                            {"ANTHROPIC_API_KEY": canary}))
    assert canary not in json.dumps(keyed)


def test_campaign_redacts_env_pass_values(tmp_path, monkeypatch):
    canary = "sk-canary-value-0042"
    monkeypatch.setenv("ANTHROPIC_API_KEY", canary)
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    monkeypatch.setattr(run, "harness_identity", lambda b: {"harness_version": "x"})
    monkeypatch.setattr(run, "run_one", lambda t, h, f, c: {
        "task_id": t["id"], "harness": h, "rep": c["rep"], "passed": True, "edit_diff": canary})
    out = tmp_path / "o.jsonl"
    run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "claude-code", "--max-runs", "1",
             "--out", str(out))
    assert canary not in out.read_text()


# #774 M + #776 R4 L: infra errors carry a traceback and load; bugs stop the campaign loudly.
def test_infra_error_record_has_traceback_and_load(tmp_path, monkeypatch, capsys):
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)

    def boom(*a):
        raise OSError("disk gone")
    monkeypatch.setattr(run, "run_one", boom)
    out = tmp_path / "o.jsonl"
    with pytest.raises(SystemExit) as e:  # nothing counted -> non-zero
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "dummy", "--max-runs", "1",
                 "--out", str(out), "--no-sandbox")
    assert e.value.code not in (0, None)
    (r,) = _jsonl(out)
    assert r["error"] == "infra_error:OSError: disk gone" and r["passed"] is False
    assert "Traceback" in r["traceback"] and r["load1_at_start"] == 0.5
    assert "disk gone" in capsys.readouterr().err


def test_programming_error_aborts_campaign_with_trailer(tmp_path, monkeypatch):
    write_task(tmp_path, "t1")
    write_task(tmp_path, "t2")
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    monkeypatch.setattr(run, "run_one", lambda *a: {}["bug"])
    out = tmp_path / "o.jsonl"
    with pytest.raises(KeyError):
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "dummy", "--max-runs", "2",
                 "--out", str(out), "--no-sandbox")
    t = _trailer(out)
    assert t["campaign_end"] is True and t["planned"] == 2 and t["attempted"] == 0
    assert t["complete"] is False


def test_bwrap_preflight_refuses_before_any_run(tmp_path, monkeypatch):
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "sandbox_available", lambda: False)
    monkeypatch.setattr(run, "run_one", lambda *a: pytest.fail("ran"))
    out = tmp_path / "o.jsonl"
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "codex", "--max-runs", "1",
                 "--out", str(out))
    assert "bwrap" in str(e.value.code) and not out.exists()


# #774 L: an undefined cache-hit % and a malformed init are explicit, never silently absent.
def test_cache_hit_pct_undefined_and_malformed_init_are_explicit():
    zero = {**CC_RESULT, "usage": {"input_tokens": 0, "output_tokens": 5,
                                   "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0}}
    m = run.extract_metrics("cc", [CC_INIT, zero])
    assert "cache_hit_pct" in m and m["cache_hit_pct"] is None
    bad = {**CC_INIT, "mcp_servers": {"x": 1}, "skills": 3}
    m = run.extract_metrics("cc", [bad, CC_RESULT])
    assert m["init_malformed"] == ["mcp_servers", "skills"] and m["config_unverified"] is True
    assert "skill_count" not in m


# #774 L + #776 R6 L: an unreadable binary is recorded; --version runs with the scrubbed env.
def test_harness_identity_survives_unreadable_binary_and_uses_scrubbed_env(tmp_path, monkeypatch):
    b = tmp_path / "harness"
    b.write_text("#!/bin/sh\necho v1\n")
    b.chmod(0o755)
    real_open = open

    def deny(p, *a, **k):
        if str(p) == str(b):
            raise PermissionError(13, "denied")
        return real_open(p, *a, **k)
    monkeypatch.setattr("builtins.open", deny)
    assert run.harness_identity(str(b)) == {"harness_version_error": "unreadable: PermissionError"}
    monkeypatch.setattr("builtins.open", real_open)
    seen = {}
    monkeypatch.setenv("GH_TOKEN", "leak")

    def fake_run(argv, **kw):
        seen.update(kw)
        return run.subprocess.CompletedProcess(argv, 0, "v1\n", "")
    monkeypatch.setattr(run.subprocess, "run", fake_run)
    ident = run.harness_identity(str(b))
    assert ident["harness_version"] == "v1" and "GH_TOKEN" not in seen["env"]
    assert seen["env"]["GH_CONFIG_DIR"] == "/nonexistent"


# #776 R4 M: the load gate says what it is waiting for and when it gives up.
def test_load_gate_prints_wait_and_skip():
    lines = []
    seq = iter([8.0, 3.0])
    assert run.wait_for_load(6.0, 60, read=lambda: next(seq), sleep=lambda s: None,
                             log=lines.append)[0]
    assert len(lines) == 1 and "8.00" in lines[0] and "6.0" in lines[0] and "60" in lines[0]
    lines.clear()
    assert not run.wait_for_load(6.0, 0, read=lambda: 9.0, sleep=lambda s: None,
                                 log=lines.append)[0]
    assert any("skip" in ln for ln in lines)
    quiet = []
    run.wait_for_load(6.0, 60, read=lambda: 1.0, log=quiet.append)
    assert quiet == []


# #776 R4 M: a failed identity probe stops fair arms and is warned about for the others.
def test_identity_error_aborts_fair_arms_and_warns_others(tmp_path, monkeypatch, capsys):
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    monkeypatch.setattr(run, "harness_identity", lambda b: {"harness_version_error": "PermissionError"})
    monkeypatch.setattr(run, "run_one", lambda *a: pytest.fail("ran"))
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "claude-code", "--max-runs", "1",
                 "--out", str(tmp_path / "o.jsonl"))
    assert "claude-code" in str(e.value.code) and "PermissionError" in str(e.value.code)
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    monkeypatch.setattr(run, "run_one", lambda t, h, f, c: {"task_id": t["id"], "harness": h,
                                                             "rep": c["rep"], "passed": True})
    run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "chela-agent-sdk", "--max-runs", "1",
             "--out", str(tmp_path / "o2.jsonl"))
    assert "WARNING: chela-agent-sdk" in capsys.readouterr().err


# #776 R4 M: an empty task set is a failure.
def test_empty_task_set_exits_non_zero(tmp_path, monkeypatch):
    (tmp_path / "empty").mkdir()
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path / "empty"), "--harness", "dummy",
                 "--max-runs", "1", "--out", str(tmp_path / "o.jsonl"))
    assert "no task" in str(e.value.code)


# #776 R6 L: two task files with one id are refused up front.
def test_duplicate_task_ids_are_refused(tmp_path, monkeypatch):
    write_task(tmp_path, "t1")
    (tmp_path / "sub").mkdir()
    write_task(tmp_path / "sub", "t1")
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "dummy", "--max-runs", "9",
                 "--out", str(tmp_path / "o.jsonl"), "--no-sandbox")
    assert "'t1'" in str(e.value.code) and "both" in str(e.value.code)


# #776 R6 M + L: totals at the end, a trailer record, and a non-zero exit when nothing counted.
def test_campaign_totals_trailer_and_exit_code(tmp_path, monkeypatch, capsys):
    write_task(tmp_path, "t1")
    write_task(tmp_path, "t2")
    out = tmp_path / "o.jsonl"
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "dummy", "--max-runs", "2",
             "--out", str(out), "--no-sandbox")
    t = _trailer(out)
    assert (t["planned"], t["attempted"], t["counted"], t["skipped"], t["errored"]) == (2, 2, 2, 0, 0)
    assert t["complete"] is True
    assert "runs: planned 2, attempted 2, counted 2, skipped 0, errored 0" in capsys.readouterr().out
    out2 = tmp_path / "o2.jsonl"
    monkeypatch.setattr(run, "read_load1", lambda: 99.0)
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "dummy", "--max-runs", "2",
                 "--out", str(out2), "--no-sandbox", "--load-wait-max", "0")
    assert "no run was counted" in str(e.value.code)
    assert _trailer(out2)["skipped"] == 2


# #779 M: an allowed_edits entry or fixture file under an exempt prefix is refused at load.
@pytest.mark.parametrize("entry", [".codex/x", ".sandbox-home/a", "./.thclaws/s", "src/__pycache__/m.pyc",
                                   "node_modules/.vitest-cache/r", ".sandbox-home/", ".codex",
                                   "./.sandbox-tmp", ".sandbox-root/x", ".sandbox-root"])
def test_allowed_edits_under_exempt_prefix_is_refused(tmp_path, entry):
    p = write_task(tmp_path, "t1")
    p.write_text(p.read_text() + f"allowed_edits: [\"ok.txt\", \"{entry}\"]\n")
    with pytest.raises(SystemExit) as e:
        run.load_task(p)
    assert "scope-exempt" in str(e.value.code) and "#779" in str(e.value.code)


def test_fixture_file_under_exempt_prefix_is_refused(tmp_path, monkeypatch):
    fx = tmp_path / "fixtures" / "f1"
    (fx / ".sandbox-tmp").mkdir(parents=True)
    (fx / ".sandbox-tmp" / "planted").write_text("x")
    (fx / "ok.txt").write_text("x")
    tasks = tmp_path / "tasks"
    tasks.mkdir()
    p = write_task(tasks, "t1")
    p.write_text(p.read_text() + "fixture: f1\n")
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tasks), "--harness", "dummy", "--max-runs", "1",
                 "--out", str(tmp_path / "o.jsonl"), "--no-sandbox",
                 "--fixture-root", str(tmp_path / "fixtures"))
    assert ".sandbox-tmp/planted" in str(e.value.code)


# #779 L: exempt dirs are deleted after the scope record and before verify.
@pytest.mark.parametrize("arm", ["chela-native", "chela-glm"])
def test_exempt_dirs_are_removed_before_verify(tmp_path, monkeypatch, ctx, arm):
    p = write_task(tmp_path, "t1")
    # a recursive verify that a planted file under .sandbox-home/ would satisfy
    p.write_text(p.read_text().replace("grep -q dummy-harness-ran harness-output.txt",
                                       "grep -rq planted-marker .")
                 + "allowed_edits: [\"harness-output.txt\"]\n")
    task = run.load_task(p)
    for n in ("ANTHROPIC_API_KEY", "GLM_API_KEY", "GLM_BASE_URL"):
        monkeypatch.setenv(n, "x")
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    script = ("mkdir -p .sandbox-home/.npm && echo planted-marker > .sandbox-home/.npm/p; "
              "echo dummy-harness-ran > harness-output.txt; echo '" + json.dumps(CHELA_END) + "'")
    monkeypatch.setitem(run.HARNESSES, arm, lambda p, c: ["sh", "-c", script])
    rec = run.run_one(task, arm, tmp_path, ctx)
    assert rec["scope_exempt_count"] == 1  # still recorded first
    assert rec["scope_exempt_removed"] == [".sandbox-home/"]
    assert rec["passed"] is False and rec["verify"] == "exit1"
    # QA r1 #4: the failure says the exempt dirs were removed first, not just "exit1"
    assert rec["scope_exempt_removed_before_verify"] == {"dirs": [".sandbox-home/"],
                                                         "verify": "exit1"}


# --- B9b report (chela#776) -------------------------------------------------------------------

@pytest.mark.parametrize("field,value,msg", [
    ("passed", None, "'passed'"), ("passed", 1, "'passed'"), ("task_id", None, "'task_id'"),
    ("task_id", ["a"], "'task_id'"), ("rep", True, "'rep'"), ("rep", "1", "'rep'"),
    ("harness", 3, "'harness'"), ("wall_secs", "10", "'wall_secs'"), ("cost_usd", "x", "'cost_usd'"),
    ("stall_events", [], "'stall_events'"), ("tokens", {"input": "1"}, "'tokens'"),
    ("tokens", [1], "'tokens'")])
def test_report_load_validates_record_fields(tmp_path, field, value, msg):
    r = rec("claude-code", 1, True)
    r[field] = value
    f = tmp_path / "r.jsonl"
    f.write_text(json.dumps(rec("claude-code", 2, True)) + "\n" + json.dumps(r) + "\n")
    with pytest.raises(SystemExit) as e:
        report.load([f])
    assert f"{f}:2:" in str(e.value.code) and msg in str(e.value.code)


def test_report_load_accepts_int_task_ids_and_rejects_a_missing_task_id(tmp_path):
    r = {"task_id": 7, "harness": "claude-code", "rep": 1, "passed": False, "tokens": None}
    md = render_recs(tmp_path, [r, rec("claude-code", 1, True, task="b1")], ["claude-code"],
                     allow_mixed=True)
    assert "| 7 |" in md and "| b1 |" in md
    r2 = dict(r)
    del r2["task_id"]
    with pytest.raises(SystemExit) as e:
        render_recs(tmp_path, [r2], ["claude-code"], allow_mixed=True)
    assert "'task_id'" in str(e.value.code)


def test_report_warns_and_exits_when_an_arm_has_no_counted_run(tmp_path, monkeypatch, capsys):
    recs = [rec("claude-code", 1, True),
            {"task_id": "t1", "harness": "chela-native", "rep": 1, "error": "boom", "passed": False}]
    with pytest.raises(SystemExit, match="no counted run for chela-native"):
        render_recs(tmp_path, recs, ARMS3[:2])
    md = render_recs(tmp_path, recs, ARMS3[:2], allow_mixed=True)
    assert "WARNING: chela-native has no counted run (1 excluded)" in md
    f = tmp_path / "r.jsonl"
    monkeypatch.setattr(sys, "argv", ["report.py", str(f), "--arms", "claude-code,chela-native",
                                      "--allow-mixed"])
    with pytest.raises(SystemExit) as e:
        report.main()
    assert "chela-native" in str(e.value.code)
    assert "WARNING: chela-native" in capsys.readouterr().out  # printed before the exit


def test_report_escapes_markdown_in_record_text(tmp_path):
    bad = {"task_id": "t1|x\n# H", "harness": "claude-code", "rep": 1, "passed": False,
           "error": "error:a|b\n## injected <img>"}
    md = render_recs(tmp_path, [rec("claude-code", 2, True), bad], ["claude-code"])
    assert "\n## injected" not in md and "\n# H" not in md and "<img>" not in md
    assert "a\\|b" in md and "t1\\|x" in md


def test_report_excluded_list_is_limited_to_arms(tmp_path):
    recs = [rec("claude-code", 1, True),
            {"task_id": "t1", "harness": "codex", "rep": 1, "error": "boom", "passed": False},
            {"task_id": "t1", "harness": "claude-code", "rep": 2, "skipped": "load", "passed": False}]
    md = render_recs(tmp_path, recs, ["claude-code"])
    assert "## Runs excluded from counts: 1" in md and "codex / rep" not in md
    assert "## Runs of arms not in --arms: 1 (codex)" in md


def test_report_deltas_cover_every_arm_with_named_labels(tmp_path):
    arms4 = ["claude-code", "claude-code-glm", "chela-glm", "chela-native"]
    md = render_recs(tmp_path, [rec(a, 1, True) for a in arms4], arms4)
    head = next(ln for ln in md.splitlines() if ln.startswith("| task | claude-code −"))
    assert head.count("−") == 3
    assert "claude-code − claude-code-glm (model gap, pp)" in head
    assert "claude-code-glm − chela-glm (harness gap, pp)" in head
    assert "chela-glm − chela-native (model gap, pp)" in head  # order-insensitive lookup (D7)
    md = render_recs(tmp_path, [rec(a, 1, True) for a in ("chela-glm", "claude-code")],
                     ["chela-glm", "claude-code"])
    assert "chela-glm − claude-code (pp)" in md and "harness gap" not in md


def test_report_marks_partial_wall_stats(tmp_path):
    r2 = rec("claude-code", 2, True)
    del r2["wall_secs"]
    md = render_recs(tmp_path, [rec("claude-code", 1, True), r2], ["claude-code"])
    assert "| 10.0 (1 of 2 runs) | 10.0 (1 of 2 runs) |" in md


def test_report_flags_missing_or_short_trailer(tmp_path):
    f = tmp_path / "r.jsonl"
    end = {"campaign_end": True, "planned": 3, "attempted": 1, "counted": 1, "skipped": 0,
           "errored": 0, "complete": False}
    for body, expect in ((None, "no campaign_end trailer"), (end, "1 of 3 planned runs"),
                         ({**end, "planned": 1, "complete": True}, None)):
        lines = [json.dumps(rec("claude-code", 1, True))] + ([json.dumps(body)] if body else [])
        f.write_text("\n".join(lines) + "\n")
        notes = []
        recs = report.load([f], notes)
        assert len(recs) == 1  # the trailer is not a record
        md = report.render(recs, ["claude-code"], notes=notes)
        if expect:
            assert any(expect in n for n in notes) and report._md(f"WARNING: {f}") in md
        else:
            assert notes == [] and "WARNING" not in md


# --- B9b fix round 1 (QA r1 + review of #1027) --------------------------------------------------

KEY = "sk-ant-straddle-0123456789abcdefghijklmn"  # 40 characters


def _campaign(tmp_path, monkeypatch, run_one, harness="claude-code"):
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    monkeypatch.setattr(run, "harness_identity", lambda b: {"harness_version": "x"})
    monkeypatch.setattr(run, "run_one", run_one)
    out = tmp_path / "o.jsonl"
    try:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", harness, "--max-runs", "1",
                 "--out", str(out))
    except SystemExit:
        pass
    return out


# QA r1 #1a: a value too short to redact refuses the campaign before any run.
def test_short_env_pass_value_refuses_campaign(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "short7x")
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    monkeypatch.setattr(run, "harness_identity", lambda b: {"harness_version": "x"})
    monkeypatch.setattr(run, "run_one", lambda *a: pytest.fail("ran"))
    out = tmp_path / "o.jsonl"
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "claude-code",
                 "--max-runs", "1", "--out", str(out))
    assert "ANTHROPIC_API_KEY" in str(e.value.code) and "short7x" not in str(e.value.code)
    assert not out.exists()


# QA r1 #1b: a value equal to its own var name survives neither the marker nor redacted_env.
def test_value_equal_to_its_name_is_never_written():
    name = "ANTHROPIC_API_KEY"
    line = run.serialize_record({"task_id": "t1", "harness": "claude-code", "rep": 1,
                                 "passed": True, "edit_diff": f"+{name}\n"}, {name: name})
    assert name not in line
    assert json.loads(line)["redacted_env"] == ["<redacted>"]


# QA r1 #2a: a value split over lines of a watched file withholds that file's diff.
def test_split_secret_in_watched_file_withholds_the_diff(tmp_path, monkeypatch, ctx):
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    script = (f"printf '%s\\n%s\\ndummy-harness-ran\\n' '{KEY[:20]}' '{KEY[20:]}' > harness-output.txt; "
              "echo '" + json.dumps(CC_INIT) + "'; echo '" + json.dumps(CC_RESULT) + "'")
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", script])
    rec_ = run.run_one(_scoped_task(tmp_path), "claude-code", tmp_path,
                       {**ctx, "secrets": {"ANTHROPIC_API_KEY": KEY}})
    line = run.serialize_record(rec_, {"ANTHROPIC_API_KEY": KEY})
    assert KEY[:20] not in line and KEY[20:] not in line
    out = json.loads(line)
    assert out["edit_diff_withheld"] == ["harness-output.txt"]
    assert "contained an env_pass value" in out["edit_diff"]
    f = tmp_path / "r.jsonl"
    f.write_text(line + "\n")
    md = report.render(report.load([f]), ["claude-code"], allow_mixed=True)  # NO_SANDBOX run
    assert "edit\\_diff\\_withheld" in md


# QA r1 #2b + review C1: caps run after redaction, so a value straddling a cut never leaks.
@pytest.mark.parametrize("field,cut,tail", [("edit_diff", 20000, False), ("error", 500, False),
                                            ("traceback", 4000, True)])
def test_value_straddling_a_cap_is_redacted(field, cut, tail):
    pad = "x" * (cut - 10)
    text = KEY + pad if tail else pad + KEY
    line = run.serialize_record({"task_id": "t1", "harness": "claude-code", "rep": 1,
                                 "passed": False, field: text}, {"K": KEY})
    out = json.loads(line)
    assert len(out[field]) <= cut
    for frag in (KEY[:10], KEY[-10:], KEY[5:15]):
        assert frag not in line
    assert out["redacted_env"] == ["K"]


def test_value_clipped_elsewhere_is_redacted():
    # stream fields are clipped in run_one (model_reported at 80, event kinds at 64)
    rec_ = {"model_reported": ("m:" + KEY)[:30], "kind": KEY[-25:] + "...", "passed": True}
    line = run.serialize_record(rec_, {"B": KEY})
    assert KEY[:28] not in line and KEY[-25:] not in line
    assert json.loads(line)["model_reported"] == "m:<redacted>"


def test_tuples_are_redacted_and_the_longest_value_goes_first():
    short, long_ = KEY[:20], KEY  # longest first: the long one leaves no remainder
    rec_ = {"t": ("a", KEY), "s": "x" + long_ + "y", "passed": True}
    line = run.serialize_record(rec_, {"A": short, "B": long_})
    assert KEY[:20] not in line and KEY[20:] not in line
    assert json.loads(line)["s"] == "x<redacted>y"


# QA r1 #2c + review suggestion 1: the console never shows a value, and nor does the record.
def test_console_and_record_are_redacted_on_the_exception_path(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)

    def boom(*a):
        raise OSError(f"cannot open {KEY}")
    out = _campaign(tmp_path, monkeypatch, boom)
    cap = capsys.readouterr()
    assert KEY not in cap.out and KEY not in cap.err and KEY not in out.read_text()
    assert "<redacted>" in cap.err and "<redacted>" in cap.out


# QA r1 #3: every committed results sample still loads; no rep, no pairing. The samples are synthetic
# (bench/result-samples/campaigns, see bench/result-samples/README.md): one per earlier campaign file,
# with that file's record shapes and fairness pattern, so each legacy record format stays covered.
# Records of retired tasks were renamed to live task ids or, where a file already used every live
# id, dropped: that is why the weakened counts below are lower than the original campaigns'.
RESULTS = sorted((Path(__file__).resolve().parent / "result-samples" / "campaigns").glob("*.jsonl"))


# The strict outcome of each committed file, pinned (review of #1031 I2): the reason, not just
# "it stopped". None: the file is fair and renders without --allow-mixed.
W = "the fair-comparison invariant (chela#777) does not hold: "
RESULTS_STRICT = {
    "campaigns/2026-07-25-claude-code.jsonl": W + "27 counted run(s) weakened",
    "campaigns/2026-07-25-codex.jsonl": W + "27 counted run(s) weakened",
    "campaigns/2026-07-25-thclaws.jsonl": W + "27 counted run(s) weakened",
    "campaigns/2026-07-30-chela-m5-campaign.jsonl": W + "28 counted run(s) weakened",
    "campaigns/2026-07-30-chela-spot-pass-r2.jsonl": W + "10 counted run(s) weakened",
    "campaigns/2026-07-30-chela-spot-pass-r3.jsonl": W + "6 counted run(s) weakened",
    "campaigns/2026-07-30-chela-spot-pass-r4.jsonl": W + "10 counted run(s) weakened",
    "campaigns/2026-07-30-chela-spot-pass-r5.jsonl": W + "10 counted run(s) weakened",
    "campaigns/2026-07-30-chela-spot-pass-r6.jsonl": W + "10 counted run(s) weakened",
    "campaigns/2026-07-30-chela-spot-pass-r7.jsonl": W + "10 counted run(s) weakened",
    "campaigns/2026-08-08-rep1.jsonl": W + "10 counted run(s) weakened",
    "campaigns/2026-08-08-rep2.jsonl": W + "10 counted run(s) weakened",
    "campaigns/2026-08-08-rep3.jsonl": W + "10 counted run(s) weakened",
    "campaigns/2026-08-08-smoke.jsonl": W + "1 counted run(s) weakened",
    "campaigns/2026-08-08-spot-check.jsonl": W + "10 counted run(s) weakened",
    "campaigns/2026-11-01-ac1-smoke-attempt1.jsonl": "no counted run for claude-code",
    "campaigns/2026-11-01-ac1-smoke-rerun.jsonl": W + "2 counted run(s) weakened",
    "campaigns/2026-11-01-ac1-smoke.jsonl": W + "7 counted run(s) weakened",
    "campaigns/2026-11-01-ac2-canary.jsonl": W + "1 counted run(s) weakened",
    "campaigns/2026-11-01-phase1-infra-rerun.jsonl": "duplicate record for task batch3-r1-prisma-map",
    "campaigns/2026-11-01-phase1-merged.jsonl": W + "108 counted run(s) weakened; claude-code-glm runs "
                                          "disagree on harness_sha256",
    "campaigns/2026-11-01-phase1.jsonl": W + "108 counted run(s) weakened; claude-code runs disagree on "
                                   "model_reported; claude-code-glm runs disagree on model_reported",
    "campaigns/2026-11-02-fixture-proof.jsonl": W + "2 counted run(s) weakened",
    "campaigns/2026-11-02-phase1-chela-native-v2.jsonl": W + "27 counted run(s) weakened",
    "campaigns/2026-11-03-c3-chela-native.jsonl": W + "9 counted run(s) weakened",
    "campaigns/2026-11-03-c3-claude-code.jsonl": W + "6 counted run(s) weakened",
}


def test_results_strict_table_covers_every_file():
    assert set(RESULTS_STRICT) == {f"{p.parent.name}/{p.name}" for p in RESULTS}


@pytest.mark.parametrize("path", RESULTS, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_every_committed_results_file_loads(path):
    recs = report.load([path], [])
    assert recs
    arms = sorted({r["harness"] for r in recs})
    want = RESULTS_STRICT[f"{path.parent.name}/{path.name}"]
    # none of them weakens for an unclassified key: a new driver key would change that
    assert not [f for r in recs for f in report.flags(r) if f.startswith("unclassified_key")]
    if want is None:
        report.render(recs, arms)
        return
    with pytest.raises(SystemExit) as e:
        report.render(recs, arms)
    assert str(e.value.code).startswith("report: " + want), str(e.value.code)
    if want.startswith("duplicate record"):  # a re-run of one rep in one file; refused at base too
        with pytest.raises(SystemExit, match="duplicate record"):
            report.render(recs, arms, allow_mixed=True)
        return
    md = report.render(recs, arms, allow_mixed=True)  # --allow-mixed renders a loadable file
    assert "## Pass counts" in md and ("**MIXED:" in md) == want.startswith(W)


def test_legacy_records_without_rep_are_counted_but_never_paired(tmp_path):
    recs = [{"task_id": "t1", "harness": a, "passed": True} for a in ARMS3[:2]]
    md = render_recs(tmp_path, recs, ARMS3[:2], allow_mixed=True)
    assert "| t1 | 1/1 | 1/1 |" in md and "n/a (n=0)" in md
    assert "2 counted run(s) have no rep" in md


# QA r1 #5: a --version that exits non-zero is an identity error, so a fair arm aborts.
def test_identity_probe_that_exits_non_zero_is_an_error(tmp_path, monkeypatch):
    b = tmp_path / "fake-claude"
    b.write_text("#!/bin/sh\necho 'fake 9.9' >&2\nexit 47\n")
    b.chmod(0o755)
    assert run.harness_identity(str(b))["harness_version_error"] == "exit47"
    assert "harness_version" not in run.harness_identity(str(b))
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: [str(b)])
    monkeypatch.setattr(run, "run_one", lambda *a: pytest.fail("ran"))
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "claude-code",
                 "--max-runs", "1", "--out", str(tmp_path / "o.jsonl"))
    assert "exit47" in str(e.value.code)


# QA r1 #7: links, inline code and emphasis in record text render literally.
def test_report_escapes_links_code_and_emphasis(tmp_path):
    bad = {"task_id": "[x](http://e.test) `c` *e* _u_", "harness": "claude-code", "rep": 1,
           "passed": True}
    md = render_recs(tmp_path, [bad], ["claude-code"], allow_mixed=True)
    assert "\\[x\\](http://e.test) \\`c\\` \\*e\\* \\_u\\_" in md
    assert "[x](http" not in md


# Review I1: other JSONL readers skip run.py's trailer.
def test_regrade_tally_skips_the_campaign_end_trailer(tmp_path):
    import subprocess
    f = tmp_path / "r.jsonl"
    f.write_text(json.dumps(rec("claude-code", 1, True)) + "\n"
                 + json.dumps({"campaign_end": True, "planned": 1, "attempted": 1}) + "\n")
    regrade = Path(__file__).resolve().parent / "verify" / "regrade.py"
    r = subprocess.run([sys.executable, str(regrade), "--tally", str(f)], capture_output=True,
                       text=True)
    assert r.returncode == 0, r.stderr
    assert "TOTAL" in r.stdout and "1    1" in r.stdout


# Review I2: a campaign appended after a complete one and killed is flagged.
def test_report_flags_records_after_the_last_trailer(tmp_path):
    end = {"campaign_end": True, "planned": 1, "attempted": 1, "counted": 1, "skipped": 0,
           "errored": 0, "complete": True}
    f = tmp_path / "r.jsonl"
    f.write_text("\n".join(json.dumps(x) for x in (rec("claude-code", 1, True), end,
                                                    rec("claude-code", 2, True))) + "\n")
    notes = []
    report.load([f], notes)
    assert any("after the last campaign_end trailer" in n for n in notes)


# Review I3: a huge count neither aborts the campaign nor overflows the report.
def test_huge_ints_are_malformed_not_overflow(tmp_path):
    big = {**CC_RESULT, "total_cost_usd": 10 ** 400,
           "usage": {"input_tokens": 10 ** 400, "output_tokens": 1,
                     "cache_read_input_tokens": 10 ** 400, "cache_creation_input_tokens": 0}}
    m = run.extract_metrics("cc", [CC_INIT, big])
    assert "tokens" not in m and "cost_usd" not in m and "cache_hit_pct" not in m
    f = tmp_path / "r.jsonl"
    f.write_text(json.dumps(rec("claude-code", 1, True, cost_usd=10 ** 400)) + "\n")
    with pytest.raises(SystemExit) as e:
        report.load([f])
    assert "'cost_usd'" in str(e.value.code)


def test_subagent_cost_sum_beyond_the_bound_is_malformed_not_written(tmp_path):
    subs = [{"type": "subagent_end", "call_id": str(i), "status": "ok", "cost_usd": 10 ** 15}
            for i in range(2)]
    m = run.extract_metrics("chela", [*subs, CHELA_END])
    # each value is in range, the sum (2e15) is not: dropped, counted like a malformed cost
    # B18 P4: both dropped events are counted, not one (#1061)
    assert "subagent_cost_usd" not in m and m["subagent_cost_missing"] == 2
    mixed = run.extract_metrics("chela", [{"type": "subagent_end", "cost_usd": -1}, *subs, CHELA_END])
    assert "subagent_cost_usd" not in mixed and mixed["subagent_cost_missing"] == 3
    r = rec("chela-native", 1, True, **{k: v for k, v in m.items() if k in
                                         ("subagent_cost_usd", "subagent_cost_missing")})
    f = tmp_path / "r.jsonl"
    f.write_text(json.dumps(r) + "\n")
    (loaded,) = report.load([f])  # the reporter does not refuse the file
    assert loaded["subagent_cost_missing"] == 2
    # a sum at the bound is still written
    ok = run.extract_metrics("chela", [{"type": "subagent_end", "cost_usd": 10 ** 15}, CHELA_END])
    assert ok["subagent_cost_usd"] == 10 ** 15 and "subagent_cost_missing" not in ok


def test_report_excluded_cost_cell_shows_a_subagent_only_cost(tmp_path):
    excluded = {"task_id": "t1", "harness": "chela-native", "rep": 2, "passed": False,
                "error": "infra_error:OSError: x", "subagent_cost_usd": 0.07}
    md = render_recs(tmp_path, [rec("chela-native", 1, True), excluded], ["chela-native"],
                     allow_mixed=True)
    row = next(ln for ln in md.splitlines() if ln.startswith("| chela-native | 1/1 |"))
    assert row.endswith("| 0.0700 |"), row
    # the counted-run cost cell does not gain the subagent-only cost
    assert "| 0.1000 | 0.1000 |" in row


# Review I4: a post-harness infra error keeps what the run measured, cost included.
def test_infra_error_keeps_the_partial_record(tmp_path, monkeypatch, ctx):
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    script = ("echo dummy-harness-ran > harness-output.txt; "
              "echo '" + json.dumps(CC_INIT) + "'; echo '" + json.dumps(CC_RESULT) + "'")
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", script])

    def gone(*a):
        raise OSError("verify env gone")
    monkeypatch.setattr(run, "verify_env", gone)
    with pytest.raises(OSError) as e:
        run.run_one(run.load_task(write_task(tmp_path, "t1")), "claude-code", tmp_path, ctx)
    partial = e.value.bench_partial_rec
    assert partial["cost_usd"] == 0.25 and partial["harness_exit_code"] == 0

    def boom(t, h, f, c):
        err = OSError("late")
        err.bench_partial_rec = partial
        raise err
    (tmp_path / "c").mkdir()
    out = _campaign(tmp_path / "c", monkeypatch, boom)
    (r,) = _jsonl(out)
    assert r["error"] == "infra_error:OSError: late" and r["passed"] is False
    assert r["cost_usd"] == 0.25 and r["tokens"] == partial["tokens"]
    f = tmp_path / "r.jsonl"
    f.write_text(json.dumps(r) + "\n")
    with pytest.raises(SystemExit, match="1 counted run"):
        report.render(report.load([f]), ["claude-code"])
    md = report.render(report.load([f]), ["claude-code"], allow_mixed=True)
    row = next(ln for ln in md.splitlines() if ln.startswith("| claude-code |"))
    # the harness ran, so the error is a counted, weakened fail (chela#777 item 6): its cost is
    # in "cost $", not "excluded cost $"
    assert row.startswith("| claude-code | 0/1 | 0 | 1 |") and row.endswith("| 0.2500 | - | 0 | - |")
    assert "error\\_after\\_harness\\_start" in md


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads mode 000")
def test_unreadable_file_the_run_left_fails_the_run(tmp_path, monkeypatch, ctx):
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    script = ("echo dummy-harness-ran > harness-output.txt; echo s > locked; chmod 000 locked; "
              "echo '" + json.dumps(CC_INIT) + "'; echo '" + json.dumps(CC_RESULT) + "'")
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", script])
    rec_ = run.run_one(_scoped_task(tmp_path), "claude-code", tmp_path, ctx)
    assert rec_["passed"] is False and rec_["verify"].startswith("UNREADABLE_AFTER_RUN")
    assert "error" not in rec_ and rec_["cost_usd"] == 0.25


def _locked_dir_run(tmp_path, monkeypatch, ctx, script_tail):
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    made = []
    real = run.tempfile.mkdtemp
    monkeypatch.setattr(run.tempfile, "mkdtemp", lambda *a, **k: made.append(real(*a, **k)) or made[-1])
    script = ("echo dummy-harness-ran > harness-output.txt; " + script_tail + "; echo '"
              + json.dumps(CC_INIT) + "'; echo '" + json.dumps(CC_RESULT) + "'")
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", script])
    return run.run_one(_scoped_task(tmp_path), "claude-code", tmp_path, ctx), made


def _unlock(paths):
    for root in paths:
        for dp, dns, _ in os.walk(root):
            for d in dns:
                os.chmod(os.path.join(dp, d), 0o755)
        if os.path.isdir(root):
            os.chmod(root, 0o755)
        shutil.rmtree(root, ignore_errors=True)


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads mode 000")
def test_unreadable_directory_the_run_left_fails_the_run(tmp_path, monkeypatch, ctx):
    made = []
    try:
        rec_, made = _locked_dir_run(tmp_path, monkeypatch, ctx,
                                     "mkdir sub; echo s > sub/hidden; chmod 000 sub")
        assert rec_["passed"] is False and rec_["verify"].startswith("UNREADABLE_AFTER_RUN")
        assert "sub" in rec_["verify"]
        assert "error" not in rec_ and rec_["cost_usd"] == 0.25
        # T1b: the locked directory did not leak the temp tree
        assert made and not any(os.path.exists(m) for m in made)
    finally:
        _unlock(made)


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads mode 000")
def test_unreadable_nested_directory_the_run_left_fails_the_run(tmp_path, monkeypatch, ctx):
    made = []
    try:
        rec_, made = _locked_dir_run(tmp_path, monkeypatch, ctx,
                                     "mkdir -p a/b; echo s > a/b/hidden; chmod 000 a/b")
        assert rec_["passed"] is False and rec_["verify"].startswith("UNREADABLE_AFTER_RUN")
        assert not any(os.path.exists(m) for m in made)
    finally:
        _unlock(made)


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads mode 000")
def test_workdir_itself_locked_by_the_run_is_not_an_infra_error(tmp_path, monkeypatch, ctx):
    made = []
    try:
        rec_, made = _locked_dir_run(tmp_path, monkeypatch, ctx, "chmod 000 .")
        assert rec_["passed"] is False and rec_["verify"].startswith("UNREADABLE_AFTER_RUN")
        assert "error" not in rec_
        assert not any(os.path.exists(m) for m in made)
    finally:
        _unlock(made)


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads mode 000")
def test_tree_hashes_records_an_unreadable_directory(tmp_path):
    d = tmp_path / "w"
    (d / "sub").mkdir(parents=True)
    (d / "sub" / "f").write_text("x")
    (d / "ok").write_text("y")
    (d / "sub").chmod(0)
    try:
        h = run.tree_hashes(d)
    finally:
        (d / "sub").chmod(0o755)
    assert h["sub"] == "unreadable:PermissionError" and "ok" in h


# --- B15 fix round 1 (F3): _rmtree_unlocked never follows a symlink, restores every directory ----

_NOT_ROOT = pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads mode 000")


@_NOT_ROOT
def test_rmtree_unlocked_does_not_chmod_through_a_symlink(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "f").write_text("x")
    outside.chmod(0)
    work = tmp_path / "work"
    work.mkdir()
    (work / "link").symlink_to(outside)
    try:
        run._rmtree_unlocked(work)
        assert not work.exists()
        assert stat.S_IMODE(os.lstat(outside).st_mode) == 0
    finally:
        outside.chmod(0o755)


@_NOT_ROOT
def test_rmtree_unlocked_removes_a_read_only_directory_with_children(tmp_path):
    work = tmp_path / "work"
    (work / "ro").mkdir(parents=True)
    (work / "ro" / "f").write_text("x")
    (work / "ro").chmod(0o500)
    try:
        run._rmtree_unlocked(work)
        assert not work.exists()
    finally:
        if (work / "ro").exists():
            (work / "ro").chmod(0o755)


def test_rmtree_unlocked_warns_when_the_path_survives(tmp_path, monkeypatch, capsys):
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.setattr(run.shutil, "rmtree", lambda *a, **k: None)
    run._rmtree_unlocked(work)
    err = capsys.readouterr().err
    assert "WARNING" in err and str(work) in err


# --- B9b fix round 2 (QA r2 Criticals 1-3) -------------------------------------------------------

def run_cli(monkeypatch, *argv):
    monkeypatch.setattr(sys, "argv", ["run.py", *argv])
    run.cli()


# QA r2 #1: the short-value refusal names the var, never the value, even one that is a word of
# a diagnostic ("value" was one in round 1; "short" is one now).
@pytest.mark.parametrize("value", ["value", "short"])
def test_short_value_refusal_never_echoes_the_value(tmp_path, monkeypatch, capsys, value):
    monkeypatch.setenv("ANTHROPIC_API_KEY", value)
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "run_one", lambda *a: pytest.fail("ran"))
    out = tmp_path / "o.jsonl"
    with pytest.raises(SystemExit) as e:
        run_cli(monkeypatch, "--tasks", str(tmp_path), "--harness", "claude-code",
                "--max-runs", "1", "--out", str(out))
    msg = str(e.value.code)
    assert "ANTHROPIC_API_KEY" in msg and value not in msg
    assert value not in capsys.readouterr().err and not out.exists()


# QA r2 #1: a value that is the driver's own text ("attempted", a trailer key and a word of the
# summary) is refused before any output, and the trailer serializer fails closed on it.
def test_value_that_is_driver_text_never_reaches_trailer_or_summary(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "attempted")
    out = _campaign(tmp_path, monkeypatch, lambda *a: pytest.fail("ran"))
    cap = capsys.readouterr()
    assert not out.exists() and "attempted" not in cap.out + cap.err
    trailer = run.serialize_record({"campaign_end": True, "planned": 1, "attempted": 1},
                                   {"ANTHROPIC_API_KEY": "attempted"})
    assert "attempted" not in trailer


# QA r2 #1: an unexpected exception's message and traceback are scrubbed; the exit is non-zero.
def test_unexpected_exception_traceback_is_scrubbed(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    monkeypatch.setattr(run, "harness_identity", lambda b: {"harness_version": "x"})

    def bug(*a):
        raise TypeError(f"unexpected {KEY}")
    monkeypatch.setattr(run, "run_one", bug)
    out = tmp_path / "o.jsonl"
    with pytest.raises(SystemExit) as e:
        run_cli(monkeypatch, "--tasks", str(tmp_path), "--harness", "claude-code",
                "--max-runs", "1", "--out", str(out))
    cap = capsys.readouterr()
    assert e.value.code == 1
    assert KEY not in cap.out + cap.err + out.read_text()
    assert "TypeError" in cap.err and "<redacted>" in cap.err
    assert _trailer(out)["complete"] is False


# QA r2 #2: a value split by a newline in an exception message is withheld from record and console.
def test_newline_split_value_in_an_error_is_withheld(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)

    def boom(*a):
        raise OSError(f"cannot open {KEY[:20]}\n{KEY[20:]}")
    out = _campaign(tmp_path, monkeypatch, boom)
    cap = capsys.readouterr()
    for half in (KEY[:20], KEY[20:]):
        assert half not in cap.out + cap.err + out.read_text()
    (r,) = _jsonl(out)
    assert r["error"] == run.WITHHELD and r["traceback"] == run.WITHHELD
    assert {"error", "traceback"} <= set(r["withheld_fields"]) and r["passed"] is False
    md = report.render(report.load([out]), ["claude-code"], allow_mixed=True)
    assert "withheld\\_fields" in md


# QA r2 #2: a value split over two watched files withholds every changed file's diff.
def test_value_split_over_two_watched_files_withholds_the_diff(tmp_path, monkeypatch, ctx):
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    p = write_task(tmp_path, "t1")
    p.write_text(p.read_text() + 'allowed_edits: ["a.txt", "b.txt", "harness-output.txt"]\n')
    task = run.load_task(p)
    script = (f"echo '{KEY[:20]}' > a.txt; echo '{KEY[20:]}' > b.txt; "
              "echo dummy-harness-ran > harness-output.txt; "
              "echo '" + json.dumps(CC_INIT) + "'; echo '" + json.dumps(CC_RESULT) + "'")
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", script])
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    rec_ = run.run_one(task, "claude-code", tmp_path, {**ctx, "secrets": {"ANTHROPIC_API_KEY": KEY}})
    assert sorted(rec_["edit_diff_withheld"]) == ["a.txt", "b.txt", "harness-output.txt"]
    line = run.serialize_record(rec_, {"ANTHROPIC_API_KEY": KEY})
    assert KEY[:20] not in line and KEY[20:] not in line


# QA r2 #3: every clip site redacts the full text first, so no 5-character fragment survives a cut.
def _frag_cases(tmp_path):
    pad = lambda cap: "x" * (cap - 5) + KEY  # the cut would leave KEY[:5]
    cases = {
        "model_cc_80": lambda: run.extract_metrics(
            "cc", [{**CC_INIT, "model": pad(80)}, CC_RESULT])["model_reported"],
        "model_chela_80": lambda: run.extract_metrics(
            "chela", [{"type": "process_start", "model": pad(80)}, CHELA_END])["model_reported"],
        "error_code_60": lambda: run.harness_outcome(
            "chela", [{"type": "error", "fatal": True, "code": pad(60)}])["harness_error"],
        "result_subtype_60": lambda: run.harness_outcome(
            "cc", [{**CC_RESULT, "subtype": pad(60), "is_error": True}])["harness_error"],
    }

    def version():
        b = tmp_path / "harness-bin"
        b.write_text(f"#!/bin/sh\necho '{pad(200)}'\n")
        b.chmod(0o755)
        return run.harness_identity(str(b))["harness_version"]

    def symlink():
        fp = tmp_path / "watched.txt"
        fp.symlink_to(pad(120))
        return run.snap_text(fp)
    cases.update(version_200=version, symlink_120=symlink)
    return cases


@pytest.mark.parametrize("site", ["model_cc_80", "model_chela_80", "error_code_60",
                                  "result_subtype_60", "version_200", "symlink_120"])
def test_no_fragment_survives_a_clip_site(tmp_path, monkeypatch, site):
    monkeypatch.setattr(run, "SECRETS", {"ANTHROPIC_API_KEY": KEY})
    text = _frag_cases(tmp_path)[site]()
    # the cut lands inside the marker: it is dropped whole, never left as "<reda" (#1029)
    assert KEY[:5] not in text
    assert not any(text.endswith(m[:k]) for m in (run.REDACTED, run.WITHHELD)
                   for k in range(1, len(m)))


@pytest.mark.parametrize("marker", ["<redacted>", "<withheld: secret>"])
@pytest.mark.parametrize("tail", [False, True])
def test_a_cap_never_cuts_a_redaction_marker_in_two(monkeypatch, marker, tail):
    monkeypatch.setattr(run, "scrub", lambda text, secrets=None: text)  # text is already scrubbed
    for cap in range(20, 40):
        for cut in range(1, len(marker)):  # the cap lands `cut` characters into the marker
            text = ("a" * (cap - cut) + marker + "b" * 50) if not tail else \
                   ("b" * 50 + marker + "a" * (cap - len(marker) + cut))
            out = run.redact_then_clip(text, cap, tail=tail)
            assert len(out) <= cap
            for k in range(1, len(marker)):  # no proper fragment of the marker at the cut edge
                assert not (not tail and out.endswith(marker[:k]) and not out.endswith(marker))
                assert not (tail and out.startswith(marker[k:]) and not out.startswith(marker))
    whole = run.redact_then_clip("x" * 5 + marker + "y" * 30, 5 + len(marker))
    assert whole.endswith(marker)  # a marker that fits whole is kept whole
    assert run.redact_then_clip("plain text", 100) == "plain text"


def test_no_fragment_survives_the_event_kind_cap(tmp_path, monkeypatch, ctx):
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    kind = "x" * 59 + KEY  # the 64 cut would leave KEY[:5] as a stream_event_counts key
    script = ("echo dummy-harness-ran > harness-output.txt; echo '" + json.dumps({"type": kind})
              + "'; echo '" + json.dumps(CC_INIT) + "'; echo '" + json.dumps(CC_RESULT) + "'")
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", script])
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    rec_ = run.run_one(_scoped_task(tmp_path), "claude-code", tmp_path,
                       {**ctx, "secrets": {"ANTHROPIC_API_KEY": KEY}})
    assert not any(KEY[:5] in k for k in rec_["stream_event_counts"])


# QA r2 #4 (optional, tiny): a value that starts with a key name never renames that key.
def test_record_keys_are_never_redacted():
    line = run.serialize_record({"task_id": "t1", "harness": "claude-code", "rep": 1,
                                 "passed": True, "note": "task_id-synthetic"},
                                {"K": "task_id-synthetic"})
    out = json.loads(line)
    assert out["task_id"] == "t1" and out["note"] == "<redacted>"


# --- B9b fix round 3 (R3 replay variants) -------------------------------------------------------

# R3 #1: argparse echoes an unknown argument on stderr before the campaign starts; it is scrubbed.
def test_parser_echo_of_an_argument_is_scrubbed(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    with pytest.raises(SystemExit) as e:
        run_cli(monkeypatch, "--tasks", str(tmp_path), "--harness", "claude-code",
                "--max-runs", "1", f"--bogus={KEY}")
    cap = capsys.readouterr()
    assert e.value.code == 2 and KEY not in cap.out + cap.err and "<redacted>" in cap.err


def _watched_run(tmp_path, monkeypatch, ctx, parts):
    """Each part written to its own watched file, in watch order; returns record and JSONL line."""
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    names = [f"w{i}.txt" for i in range(len(parts))]
    p = write_task(tmp_path, "t1")
    p.write_text(p.read_text() + f"allowed_edits: {json.dumps(names + ['harness-output.txt'])}\n")
    writes = "".join(f"echo '{part}' > {n}; " for n, part in zip(names, parts))
    script = (writes + "echo dummy-harness-ran > harness-output.txt; "
              "echo '" + json.dumps(CC_INIT) + "'; echo '" + json.dumps(CC_RESULT) + "'")
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", script])
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    sec = {"ANTHROPIC_API_KEY": KEY}
    rec_ = run.run_one(run.load_task(p), "claude-code", tmp_path, {**ctx, "secrets": sec})
    return rec_, names, run.serialize_record(rec_, sec)


def _reconstructable(line):
    return run._covered(KEY, "\x00".join(run._squash(t) for t in run._strings(json.loads(line))))


# R3 #2: three fragments in permuted watch order are covered together: every diff is withheld.
def test_three_permuted_fragments_over_watched_files_withhold_every_diff(tmp_path, monkeypatch,
                                                                         ctx):
    rec_, names, line = _watched_run(tmp_path, monkeypatch, ctx, [KEY[:14], KEY[27:], KEY[14:27]])
    assert set(names) <= set(rec_["edit_diff_withheld"])
    assert not _reconstructable(line)


# R3 #2: one file with the whole value is withheld, and so are two files holding its halves.
def test_whole_value_file_plus_two_half_files_withhold_every_diff(tmp_path, monkeypatch, ctx):
    rec_, names, line = _watched_run(tmp_path, monkeypatch, ctx, [KEY, KEY[:20], KEY[20:]])
    assert set(names) <= set(rec_["edit_diff_withheld"])
    assert KEY[:20] not in line and KEY[20:] not in line and not _reconstructable(line)


# R3 #3: the version output is scrubbed whole before its first line is taken and clipped ...
def test_version_split_over_lines_leaves_no_fragment(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "SECRETS", {"ANTHROPIC_API_KEY": KEY})
    b = tmp_path / "harness-bin"
    b.write_text(f"#!/bin/sh\nprintf '%s\\n%s\\n' '{'x' * 195 + KEY[:5]}' '{KEY[5:]}'\n")
    b.chmod(0o755)
    assert KEY[:5] not in run.harness_identity(str(b))["harness_version"]


# ... and a record whose fields together cover a value (version ends in its first 5 characters,
# the model holds the rest) is never written: it fails closed to redaction_failed.
def test_version_and_model_fragments_covering_a_value_fail_closed():
    line = run.serialize_record({"task_id": "t1", "harness": "claude-code", "rep": 1,
                                 "passed": True, "harness_version": "x" * 195 + KEY[:5],
                                 "model_reported": f"m:{KEY[5:]}:z"},
                                {"ANTHROPIC_API_KEY": KEY})
    out = json.loads(line)
    assert out == {"task_id": "t1", "harness": "claude-code", "rep": 1,
                   "error": "redaction_failed", "passed": False}


# --- B10 fix round 1 (QA r1 on #1031/#1032): fail-closed typed validation --------------------

def _write(tmp_path, rows, trailer=True):
    """rows: dicts (json.dumps) or raw JSON text lines; a consistent trailer is appended."""
    f = tmp_path / "r.jsonl"
    lines = [r if isinstance(r, str) else json.dumps(r) for r in rows]
    if trailer:
        lines.append(json.dumps(_trailer_for(rows)))
    f.write_text("\n".join(lines) + "\n")
    return f


def _trailer_for(rows):
    """The trailer run.py writes after these rows: skipped, else errored, else counted."""
    c = {"skipped": 0, "errored": 0, "counted": 0}
    for r in rows:
        try:
            d = r if isinstance(r, dict) else json.loads(r)
        except ValueError:
            d = {}
        d = d if isinstance(d, dict) else {}
        c["skipped" if d.get("skipped") else "errored" if d.get("error") else "counted"] += 1
    n = len(rows)
    return {"campaign_end": True, "planned": n, "attempted": n, **c, "complete": True}


# QA R2 #3: each file's trailer must describe the rows it follows, counted as the driver does
TWO = [rec("claude-code", 1, True), rec("chela-native", 1, True)]


@pytest.mark.parametrize("claim", [
    {"planned": 4, "attempted": 4, "counted": 4},  # trailer-claims-missing-rows
    {"counted": 1, "errored": 1},  # trailer-wrong-category
    {"counted": 1, "skipped": 1},
    {"planned": 3, "attempted": 1, "counted": 1, "complete": False},  # fewer than written
])
def test_trailer_must_match_its_segment(tmp_path, claim):
    rows = [json.dumps(r) for r in TWO] + [json.dumps({**_trailer_for(TWO), **claim})]
    _load_stops(tmp_path, rows, "trailer claims .* but the rows since the previous trailer",
                trailer=False)


def test_trailer_reconciles_per_segment_with_driver_categories(tmp_path):
    late = rec("claude-code", 2, False, error="infra_error:X", harness_exit_code=1)
    skip = {"task_id": "t1", "harness": "chela-native", "rep": 2, "skipped": "load",
            "passed": False}
    seg1, seg2 = TWO, [late, skip]  # a late error is "errored" to the driver, not "counted"
    lines = [json.dumps(r) for r in seg1] + [json.dumps(_trailer_for(seg1))] + [
        json.dumps(r) for r in seg2] + [json.dumps(_trailer_for(seg2))]
    f = tmp_path / "r.jsonl"
    f.write_text("\n".join(lines) + "\n")
    assert len(report.load([f], [])) == 4
    # the second trailer counts only its own segment: totals for the whole file stop
    lines[-1] = json.dumps(_trailer_for(seg1 + seg2))
    f.write_text("\n".join(lines) + "\n")
    with pytest.raises(SystemExit, match=r"r.jsonl:6: campaign_end trailer claims"):
        report.load([f], [])


# QA R2 #5: run.py writes exit codes as ints only; false would pass a == 0 test as a clean exit
@pytest.mark.parametrize("key", ["harness_exit_code", "harness_reported_exit_code"])
@pytest.mark.parametrize("value", [False, True, "0", 0.0])
def test_exit_codes_must_be_integers(tmp_path, key, value):
    _load_stops(tmp_path, [rec(a, 1, True, **{key: value}) for a in ("claude-code", "chela-native")],
                f"'{key}' must be an integer")


def test_integer_exit_codes_load(tmp_path):
    f = _write(tmp_path, [rec("chela-native", 1, False, harness_reported_exit_code=3,
                              harness_exit_code=None)])
    assert len(report.load([f], [])) == 1


# QA R2 minor: an integer past the parser's digit limit is a file:line diagnostic, not a traceback
@pytest.mark.skipif(not hasattr(sys, "get_int_max_str_digits"), reason="no int digit limit")
def test_oversized_integer_is_a_file_line_diagnostic(tmp_path):
    big = "9" * (sys.get_int_max_str_digits() + 100)
    row = json.dumps(rec("claude-code", 1, True)).replace('"turn_cap": 80', f'"turn_cap": {big}')
    assert big in row
    _load_stops(tmp_path, [row], "bad JSON: .*limit")


def _load_stops(tmp_path, rows, match, trailer=True):
    f = _write(tmp_path, rows, trailer)
    with pytest.raises(SystemExit) as e:
        report.load([f], [])
    msg = str(e.value.code)
    assert msg.startswith(f"report: {f}:") and re.search(match, msg), msg
    return msg


# QA #1, #2, #8: a matching but invalid value is no agreement. Both arms carry the value, so
# equality alone would pass; the typed check stops at file:line.
INVALID_SHARED = [
    ("turn_cap", "80"), ("turn_cap", True), ("turn_cap", 0), ("turn_cap", 80.0),
    ("task_timeout_secs", "inf"), ("task_timeout_secs", "nan"), ("task_timeout_secs", "60"),
    ("task_timeout_secs", 0), ("task_timeout_secs", -1), ("task_timeout_secs", True),
    ("task_sha256", ""), ("task_sha256", "t-t1"),
    ("task_sha256", "AB" * 32), ("fixture_sha256", ""), ("fixture_sha256", "ef" * 31),
    ("fixture_digest_version", 0), ("fixture_digest_version", "2"),
    ("fixture_digest_version", True), ("fixture_digest_version", 2.0),
    ("harness_sha256", "x"), ("sandbox", "true"), ("sandbox", 1), ("model", 1), ("model", ""),
    ("model", "  "), ("model_reported", True), ("model_reported", ""),
    ("stream_data_complete", 0), ("stream_data_complete", "false"),
    ("stream_data_complete", None)]


@pytest.mark.parametrize("key,value", INVALID_SHARED)
def test_invalid_comparison_value_stops_at_load(tmp_path, key, value):
    rows = [rec("claude-code", 1, True, **{key: value}), rec("chela-native", 1, True,
                                                            **{key: value})]
    _load_stops(tmp_path, rows, rf":1: '{key}' must be")


@pytest.mark.parametrize("const", ["Infinity", "-Infinity", "NaN"])
def test_bare_non_finite_json_stops_at_load(tmp_path, const):
    line = json.dumps(rec("claude-code", 1, True)).replace('"task_timeout_secs": 60',
                                                           f'"task_timeout_secs": {const}')
    assert const in line
    _load_stops(tmp_path, [line], rf":1: non-standard JSON constant {re.escape(const)}")


@pytest.mark.parametrize("dup", ['"turn_cap": 40, ', '"metrics_partial": true, '])
def test_duplicate_key_stops_at_load(tmp_path, dup):
    # QA #3: json.loads keeps the last value, so the first (40, or a weakening) would vanish
    row = rec("chela-native", 1, True, **({"metrics_partial": False} if "metrics" in dup else {}))
    line = "{" + dup + json.dumps(row)[1:]
    _load_stops(tmp_path, [json.dumps(rec("claude-code", 1, True)), line],
                r":2: duplicate key '(turn_cap|metrics_partial)'")
    nested = json.dumps(rec("claude-code", 1, True)).replace('"tokens": {',
                                                             '"tokens": {"input": 9, ')
    _load_stops(tmp_path, [nested], r":1: duplicate key 'input'")


@pytest.mark.parametrize("arm", ["claude-code", "chela-native"])
def test_both_model_identities_missing_stops(tmp_path, arm):
    # QA #2: with neither key the old run check had nothing to compare and stayed silent
    bare = rec(arm, 1, True)
    del bare["model"], bare["model_reported"]
    assert report.flags(bare) == ["model=missing", "model_reported=missing"]
    other = [rec(a, 1, True) for a in ARMS3[:2] if a != arm]
    with pytest.raises(SystemExit, match="1 counted run"):
        render_recs(tmp_path, other + [bare], ARMS3[:2])


@pytest.mark.parametrize("arm", ["claude-code", "chela-native"])
def test_absent_and_null_model_reported_differ_within_an_arm(tmp_path, arm):
    # QA #2: _vals mapped absent and null to the same "null"
    a, b = rec(arm, 2, True), rec(arm, 3, True, model_reported=None)
    del a["model_reported"]
    assert len(report._vals([a, b], "model_reported")) == 2
    assert report._vals([a], "model_reported") == [report.ABSENT]
    md = render_recs(tmp_path, [rec("claude-code", 1, True), rec("chela-native", 1, True), a, b],
                     ARMS3[:2], allow_mixed=True)
    assert f"- {arm}: " in md and "model\\_reported = " in md


def test_model_compare_is_type_strict():
    # QA #2: True == 1 in Python; load() rejects both, and the check never coerces
    assert report._model_reported(True, {"harness": "claude-code", "model": 1})
    assert report._model_reported("m", {"harness": "claude-code", "model": "m"}) is None


TRAILER = {"campaign_end": True, "planned": 2, "attempted": 2, "counted": 2, "skipped": 0,
           "errored": 0, "complete": True}


@pytest.mark.parametrize("trailer,match", [
    # QA #4: a run row with campaign_end added was skipped as a trailer
    ({**rec("chela-native", 9, True, turn_cap=40, metrics_partial=True), **TRAILER},
     "keys a trailer does not: .*harness"),
    ({**TRAILER, "future_weaken": True}, "keys a trailer does not: future_weaken"),
    ({**TRAILER, "campaign_end": False}, "campaign_end true"),
    ({**TRAILER, "campaign_end": "yes"}, "campaign_end true"),
    ({**TRAILER, "complete": "true"}, "complete true or false"),
    ({**TRAILER, "planned": True}, "as integers"), ({**TRAILER, "counted": "2"}, "as integers"),
    ({k: v for k, v in TRAILER.items() if k != "errored"}, "as integers"),
    ({**TRAILER, "counted": 1}, "do not add up"), ({**TRAILER, "attempted": 3, "counted": 3,
                                                    "planned": 2}, "do not add up"),
    # QA #13: complete false while every planned run was attempted (and the reverse)
    ({**TRAILER, "complete": False}, "'complete' contradicts"),
    ({**TRAILER, "planned": 3}, "'complete' contradicts")])
def test_campaign_end_row_must_be_exactly_the_trailer(tmp_path, trailer, match):
    rows = [rec("claude-code", 1, True), rec("chela-native", 1, True), json.dumps(trailer)]
    _load_stops(tmp_path, rows, ":3: .*" + match, trailer=False)


def test_driver_trailer_shapes_load(tmp_path):
    skip = {"task_id": "t1", "harness": "claude-code", "rep": 2, "skipped": "load",
            "passed": False}
    err = {"task_id": "t1", "harness": "claude-code", "rep": 3, "error": "infra_error:X",
           "passed": False}
    for rows in ([rec("claude-code", 1, True)], [skip, err], [rec("claude-code", 1, True), err]):
        for planned in (len(rows), len(rows) + 2):  # complete, and interrupted
            t = {**_trailer_for(rows), "planned": planned, "complete": planned == len(rows)}
            f = _write(tmp_path, rows + [json.dumps(t)], trailer=False)
            assert len(report.load([f], [])) == len(rows)


def test_empty_arm_stops_before_any_table(tmp_path, monkeypatch, capsys):
    # QA #11: strict printed warnings, pass counts and n/a deltas, then exited 1
    skipped = {"task_id": "t1", "harness": "chela-native", "rep": 1, "skipped": "load",
               "load1_at_start": 9.0, "passed": False}  # as run.py writes a load skip
    f = _write(tmp_path, [rec("claude-code", 1, True), skipped])
    monkeypatch.setattr(sys, "argv", ["report.py", str(f), "--arms", "claude-code,chela-native"])
    with pytest.raises(SystemExit) as e:
        report.main()
    assert "no counted run for chela-native" in str(e.value.code)
    assert capsys.readouterr().out == ""
    monkeypatch.setattr(sys, "argv", ["report.py", str(f), "--arms", "claude-code,chela-native",
                                      "--allow-mixed"])
    with pytest.raises(SystemExit):  # still non-zero, but with the report to read
        report.main()
    assert "WARNING: chela-native has no counted run (1 excluded)" in capsys.readouterr().out


def test_fixture_digest_hashes_whole_files(tmp_path, monkeypatch):
    # QA #6: tree_hashes reads only the head + size of a large file; two fixtures that differ
    # past the head shared one fixture_sha256
    monkeypatch.setattr(run, "TREE_HASH_MAX", 8)
    a, b = tmp_path / "a", tmp_path / "b"
    for d, tail in ((a, b"A"), (b, b"B")):
        d.mkdir()
        (d / "fixture.bin").write_bytes(b"x" * 70000 + tail)  # past the 64 KiB head
        # tree_hashes mixes mtime_ns into an over-cap file's hash; pin it, or the two writes
        # land in different nanoseconds on a slower host and the hashes differ (goko, PR #1147)
        os.utime(d / "fixture.bin", ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000))
    assert run.tree_hashes(a) == run.tree_hashes(b)  # the bounded scope hash collides
    assert run.fixture_digest(a)[0] != run.fixture_digest(b)[0]
    assert run.fixture_digest(a) == run.fixture_digest(a) and len(run.fixture_digest(a)[0]) == 64
    (b / "fixture.bin").write_bytes(b"x" * 70000 + b"A")
    assert run.fixture_digest(a) == run.fixture_digest(b)
    (b / "fixture.bin").rename(b / "renamed.bin")
    assert run.fixture_digest(a) != run.fixture_digest(b)
    monkeypatch.setattr(run, "FIXTURE_HASH_MAX", 70000)
    assert run.fixture_digest(a) == (None, "size_cap")


def _fx_pair(tmp_path):
    a, b = tmp_path / "fa", tmp_path / "fb"
    for d in (a, b):
        (d / "sub").mkdir(parents=True)
        (d / "entry").write_text("#!/bin/sh\n")
        (d / "entry").chmod(0o600)
    return a, b


# QA R2 #2: copytree keeps the mode and empty directories, and a task can observe both
def test_fixture_digest_covers_executable_bits(tmp_path):
    a, b = _fx_pair(tmp_path)
    assert run.fixture_digest(a) == run.fixture_digest(b)
    (b / "entry").chmod(0o700)
    assert run.fixture_digest(a)[0] != run.fixture_digest(b)[0]
    (b / "entry").chmod(0o644)  # only the executable bits are identity, not read/write
    assert run.fixture_digest(a) == run.fixture_digest(b)


def test_fixture_digest_covers_empty_directories(tmp_path):
    a, b = _fx_pair(tmp_path)
    (b / "empty").mkdir()
    assert run.fixture_digest(a)[0] != run.fixture_digest(b)[0]
    (a / "empty").mkdir()
    assert run.fixture_digest(a) == run.fixture_digest(b)
    (a / "sub" / "empty").mkdir()  # the same name at another depth is another entry
    (b / "empty").rmdir()
    (b / "sub" / "x").mkdir()
    assert run.fixture_digest(a)[0] != run.fixture_digest(b)[0]


@pytest.mark.parametrize("change", ["mode", "dir"])
def test_run_one_fixture_identity_sees_mode_and_empty_dirs(tmp_path, monkeypatch, ctx, change):
    # the QA repro: same task, same relative fixture path, two fixture roots
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    task = run.load_task(write_task(tmp_path, "t1"))
    roots = [tmp_path / "ra", tmp_path / "rb"]
    for r in roots:
        (r / "fx").mkdir(parents=True)
        (r / "fx" / "entry").write_text("x")
        (r / "fx" / "entry").chmod(0o600)
    if change == "mode":
        (roots[1] / "fx" / "entry").chmod(0o700)
    else:
        (roots[1] / "fx" / "empty").mkdir()
    a, b = (run.run_one(dict(task, fixture="fx"), "dummy", r, ctx) for r in roots)
    assert a["task_sha256"] == b["task_sha256"]
    assert a["fixture_sha256"] != b["fixture_sha256"]


def test_report_and_driver_share_one_digest_version_constant():
    """B18 P6 (#1061): one definition, imported by both, so they cannot drift apart."""
    import fixture_version
    assert (run.FIXTURE_DIGEST_VERSION is report.FIXTURE_DIGEST_VERSION
            is fixture_version.FIXTURE_DIGEST_VERSION)
    here = Path(__file__).resolve().parent
    for name in ("run.py", "report.py"):
        src = (here / name).read_text()
        assert "FIXTURE_DIGEST_VERSION =" not in src, name
        assert "CURRENT_FIXTURE_DIGEST_VERSION" not in src, name


def test_a_digest_of_unknown_version_never_agrees_with_a_current_one(tmp_path):
    # T8: a digest with no version (written before the exec-bit/empty-dir algorithm) is weakened
    old = rec("claude-code", 1, True)
    del old["fixture_digest_version"]
    assert "fixture_digest_version=missing" in report.flags(old)
    assert report.flags(rec("claude-code", 1, True)) == []
    # the same digest value under two versions is not "agreed": the task key differs
    a, b = rec("claude-code", 1, True), rec("claude-code", 2, True, fixture_digest_version=1)
    assert any(k.startswith("fixture_digest_version (task") for k in
               report.shared_mixed([a, b]))
    with pytest.raises(SystemExit, match="weakened|disagree"):
        render_recs(tmp_path, [a, b], ["claude-code"])
    # a row with neither field is what it was: only fixture_sha256=unknown
    neither = rec("claude-code", 1, True)
    del neither["fixture_digest_version"], neither["fixture_sha256"]
    assert report.flags(neither) == ["fixture_sha256=unknown"]


def test_unhashable_fixture_records_why_and_weakens(tmp_path, monkeypatch, ctx):
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    task = run.load_task(write_task(tmp_path, "t1"))
    (tmp_path / "fx").mkdir()
    (tmp_path / "fx" / "big.txt").write_text("y" * 64)
    monkeypatch.setattr(run, "FIXTURE_HASH_MAX", 16)
    r = run.run_one(dict(task, fixture="fx"), "dummy", tmp_path, ctx)
    assert r["fixture_sha256"] is None and r["fixture_hash_incomplete"] == "size_cap"
    assert "fixture_hash_incomplete=size_cap" in report.flags(r)


def test_qa_clean_controls_do_not_stop(tmp_path, monkeypatch, capsys):
    # the clean*.jsonl shapes: two arms; per-task timeouts that differ between tasks; four arms
    two = [rec("claude-code", 1, True), rec("chela-native", 1, True)]
    per_task = two + [rec(a, 1, True, task="t2", task_timeout_secs=120)
                      for a in ("claude-code", "chela-native")]
    four = ["claude-code", "chela-native", "chela-glm", "claude-code-glm"]
    for rows, arms in ((two, four[:2]), (per_task, four[:2]),
                       ([rec(a, 1, True) for a in four], four)):
        f = _write(tmp_path, rows)
        notes = []
        md = report.render(report.load([f], notes), arms, notes=notes)
        assert notes == [] and "MIXED" not in md and "WARNING" not in md and "(n=1)" in md
        monkeypatch.setattr(sys, "argv", ["report.py", str(f), "--arms", ",".join(arms)])
        report.main()  # exit 0
        assert "## Paired deltas per task" in capsys.readouterr().out


# task_sha256 covers every input that makes two runs the same task (review of #1031 I1): one
# changed input, one changed digest. verify_script counts by its CONTENT (the grader), not its path.
DIGEST_BASE = {"prompt": "fix it", "verify_cmd": "npm test", "verify_script": "verify/t.sh",
               "allowed_edits": ["src/"], "fixture": "fixtures/a"}


def _digest_root(tmp_path, script=b"exit 0\n"):
    (tmp_path / "verify").mkdir(exist_ok=True)
    (tmp_path / "verify" / "t.sh").write_bytes(script)
    return tmp_path


@pytest.mark.parametrize("key,value", [
    ("prompt", "fix it now"),
    ("verify_cmd", "npm test -- --run"),
    ("verify_script", "verify/u.sh"),
    ("allowed_edits", ["src/", "test/"]),
    ("fixture", "fixtures/b"),
])
def test_task_digest_changes_with_each_input(tmp_path, key, value):
    root = _digest_root(tmp_path)
    (root / "verify" / "u.sh").write_bytes(b"exit 0\n")  # same content: the path alone counts
    base = run.task_digest(dict(DIGEST_BASE), root)
    assert run.task_digest(dict(DIGEST_BASE), root) == base
    assert run.task_digest(dict(DIGEST_BASE, **{key: value}), root) != base


def test_task_digest_changes_with_verify_script_content(tmp_path):
    base = run.task_digest(dict(DIGEST_BASE), _digest_root(tmp_path))
    changed = run.task_digest(dict(DIGEST_BASE), _digest_root(tmp_path, b"exit 1\n"))
    assert changed != base


def test_task_digest_unreadable_verify_script_differs(tmp_path):
    base = run.task_digest(dict(DIGEST_BASE), _digest_root(tmp_path))
    (tmp_path / "verify" / "t.sh").unlink()
    assert run.task_digest(dict(DIGEST_BASE), tmp_path) != base


def test_task_digest_unreadable_verify_script_names_the_error(tmp_path):
    """B18 T1a (#1031 mutant): an unreadable verify script digests as `unreadable:<ErrorName>`,
    so a missing script and a directory in its place are different identities."""
    root = _digest_root(tmp_path)
    readable = run.task_digest(dict(DIGEST_BASE), root)
    (root / "verify" / "t.sh").unlink()
    missing = run.task_digest(dict(DIGEST_BASE), root)
    (root / "verify" / "t.sh").mkdir()
    as_dir = run.task_digest(dict(DIGEST_BASE), root)
    assert len({readable, missing, as_dir}) == 3

    def expect(name):
        ident = {k: DIGEST_BASE.get(k) for k in run.TASK_DIGEST_KEYS}
        ident["verify_script_sha256"] = f"unreadable:{name}"
        blob = json.dumps(ident, sort_keys=True, default=str)
        return hashlib.sha256(blob.encode()).hexdigest()
    assert missing == expect("FileNotFoundError")
    assert as_dir == expect("IsADirectoryError")


def test_task_digest_ignores_keys_outside_the_task_identity(tmp_path):
    root = _digest_root(tmp_path)
    base = run.task_digest(dict(DIGEST_BASE), root)
    assert run.task_digest(dict(DIGEST_BASE, timeout_secs=7, id="other"), root) == base


# QA R2 probes, run through the strict CLI: each must exit non-zero with nothing on stdout
def _probe_rows(name):
    two = [rec("claude-code", 1, True), rec("chela-native", 1, True)]
    rows = {
        "schema-bool-exit": [dict(r, harness_reported_exit_code=False) for r in two],
        "trailer-claims-missing-rows": two + [{**_trailer_for(two), "planned": 4,
                                               "attempted": 4, "counted": 4}],
        "trailer-wrong-category": two + [{**_trailer_for(two), "counted": 1, "errored": 1}],
    }
    if name in rows:
        return [json.dumps(r) for r in rows[name]]
    big = "9" * (sys.get_int_max_str_digits() + 100)  # schema-int-parser-limit
    return [json.dumps(two[0]).replace('"turn_cap": 80', f'"turn_cap": {big}'),
            json.dumps(two[1]), json.dumps(_trailer_for(two))]


R2_PROBES_STOP = ["schema-bool-exit", "trailer-claims-missing-rows", "trailer-wrong-category"] + (
    ["schema-int-parser-limit"] if hasattr(sys, "get_int_max_str_digits") else [])


def _cli(tmp_path, monkeypatch, capsys, lines, *extra):
    f = tmp_path / "probe.jsonl"
    f.write_text("\n".join(lines) + "\n")
    monkeypatch.setattr(sys, "argv", ["report.py", str(f), "--arms", "claude-code,chela-native",
                                      *extra])
    try:
        report.main()
        code = 0
    except SystemExit as e:
        code = e.code
    return code, capsys.readouterr().out


@pytest.mark.parametrize("name", R2_PROBES_STOP)
def test_r2_probe_stops_strict_with_empty_stdout(tmp_path, monkeypatch, capsys, name):
    code, out = _cli(tmp_path, monkeypatch, capsys, _probe_rows(name))
    assert code not in (0, None) and out == "", (code, out)


def test_r2_clean_control_renders(tmp_path, monkeypatch, capsys):
    two = [rec("claude-code", 1, True), rec("chela-native", 1, True)]
    code, out = _cli(tmp_path, monkeypatch, capsys,
                     [json.dumps(r) for r in two] + [json.dumps(_trailer_for(two))])
    assert code in (0, None) and "## Pass counts" in out and "MIXED" not in out


# --- B10 fix round 1, PR-2 (QA r1 #5, #9, #10, #12) -------------------------------------------

def test_kill_group_never_signals_our_own_group(monkeypatch):
    sent = []
    monkeypatch.setattr(run.os, "killpg", lambda *a: sent.append(a))
    for pid in (0, 1, -1, None, True, os.getpgrp()):
        run._kill_group(pid)
    assert sent == []
    run._kill_group(10 ** 9)
    assert sent == [(10 ** 9, run.signal.SIGKILL)]


def test_failure_after_spawn_before_exit_is_a_counted_fail(tmp_path, monkeypatch, ctx):
    # QA #5: Popen succeeded, then os.set_blocking raised; the partial record had no exit code,
    # so the run was excluded and the report stayed clean
    import subprocess
    import types
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    spawned = []

    def fake_popen(cmd, **kw):
        spawned.append(cmd)
        return types.SimpleNamespace(stdout=types.SimpleNamespace(fileno=lambda: 0), pid=0,
                                     poll=lambda: 0, wait=lambda: 0, returncode=0)

    def boom(fd, flag):
        raise OSError("synthetic post-spawn setup failure")
    monkeypatch.setattr(run, "subprocess", types.SimpleNamespace(**{**vars(subprocess),
                                                                    "Popen": fake_popen}))
    monkeypatch.setattr(run, "os", types.SimpleNamespace(**{**vars(os), "set_blocking": boom}))
    task = run.load_task(write_task(tmp_path, "t1"))
    with pytest.raises(OSError) as e:
        run.run_one(task, "dummy", tmp_path, ctx)
    partial = e.value.bench_partial_rec
    assert spawned and partial["harness_started"] is True and "harness_exit_code" not in partial
    # the record main() writes for it (bench/run.py, infra_error)
    late = {**partial, "error": "infra_error:OSError: synthetic", "passed": False}
    assert not report._excluded(late)
    assert "error_after_harness_start" in report.flags(late)
    early = {k: v for k, v in late.items() if k != "harness_started"}  # never spawned
    assert report._excluded(early)
    clean = [dict(partial, rep=r, passed=True, harness_exit_code=0) for r in (2, 3)]
    for c in clean:
        del c["harness_started"]
    with pytest.raises(SystemExit, match="1 counted run"):
        render_recs(tmp_path, clean + [late], ["dummy"])
    md = render_recs(tmp_path, clean + [late], ["dummy"], allow_mixed=True)
    assert "| dummy | 2/3 | 0 | 1 |" in md


def test_harness_started_is_written_by_run_one(tmp_path, monkeypatch, ctx):
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    r = run.run_one(run.load_task(write_task(tmp_path, "t1")), "dummy", tmp_path, ctx)
    assert r["harness_started"] is True and "harness_started" in report.INFO_KEYS


def test_skip_or_error_once_the_harness_started_is_counted(tmp_path):
    # QA #5 (late-skipped.jsonl): an exit-marked row that also carries skipped was hidden
    late = rec("chela-native", 2, False, error="infra_error:OSError: x", skipped="load")
    assert not report._excluded(late)
    assert {"error_after_harness_start", "skipped_after_harness_start"} <= set(report.flags(late))
    with pytest.raises(SystemExit, match="1 counted run"):
        render_recs(tmp_path, [rec("chela-native", 1, True), late], ["chela-native"])


@pytest.mark.parametrize("extra", [{"scope_exempt_count": 5, "scope_exempt_changes": []},
                                   {"scope_exempt_count": 5},
                                   {"scope_exempt_count": 3,
                                    "scope_exempt_changes": ["a/__pycache__/x.pyc"]}])
def test_exempt_count_beyond_its_sample_weakens(tmp_path, extra):
    # QA #9: a positive count with an empty or absent sample returned before the count check
    bad = rec("chela-native", 2, True, **extra)
    assert report.flags(bad) == ["scope_exempt_changes=unknown"]
    with pytest.raises(SystemExit, match="1 counted run"):
        render_recs(tmp_path, [rec("chela-native", 1, True), bad], ["chela-native"])


@pytest.mark.parametrize("extra", [{"scope_exempt_count": 0, "scope_exempt_changes": []},
                                   {"scope_exempt_count": 0},
                                   {"scope_exempt_count": 1,
                                    "scope_exempt_changes": ["a/__pycache__/x.pyc"]}])
def test_exempt_count_matching_its_sample_does_not_weaken(extra):
    assert report.flags(rec("chela-native", 1, True, **extra)) == []


@pytest.mark.parametrize("extra,match", [
    ({"scope_exempt_changes": 3}, "'scope_exempt_changes' must be a list of strings"),
    ({"scope_exempt_changes": "a.pyc"}, "'scope_exempt_changes' must be a list of strings"),
    ({"scope_exempt_changes": [1]}, "'scope_exempt_changes' must be a list of strings"),
    ({"scope_exempt_count": "5"}, "'scope_exempt_count' must be an integer"),
    ({"scope_exempt_count": True}, "'scope_exempt_count' must be an integer"),
    ({"scope_exempt_count": -1}, "'scope_exempt_count' must be an integer"),
    ({"scope_exempt_count": 1, "scope_exempt_changes": ["a", "b"]}, "smaller than its sample"),
    ({"scope_unreadable_count": 2}, "'scope_unreadable_count' has no sample"),
    ({"scope_unreadable_count": 2, "scope_unreadable": []}, "'scope_unreadable_count' has no sample"),
    ({"scope_unreadable_count": 1, "scope_unreadable": ["a", "b"]}, "'scope_unreadable_count' is smaller than its sample"),
    ({"harness_started": False}, "'harness_started' must be true"),
    ({"harness_started": 1}, "'harness_started' must be true")])
def test_malformed_scope_and_start_fields_stop_at_load(tmp_path, extra, match):
    # QA #12: a number for scope_exempt_changes was a TypeError traceback, even with --allow-mixed
    _load_stops(tmp_path, [rec("claude-code", 1, True), rec("chela-native", 1, True, **extra)],
                ":2: .*" + re.escape(match))


@pytest.mark.parametrize("extra", [{"scope_unreadable_count": 2, "scope_unreadable": ["a", "b"]},
                                   {"scope_unreadable_count": 5, "scope_unreadable": ["a", "b"]}])
def test_valid_scope_unreadable_row_is_accepted(extra):
    assert report._invalid(rec("chela-native", 1, True, **extra)) is None


@pytest.mark.parametrize("extra", [{"error": "infra_error:OSError: synthetic"},
                                   {"error": "env_missing:X", "harness_exit_code": None},
                                   {"skipped": "load"}])
def test_error_or_skip_with_passed_true_stops_at_load(tmp_path, extra):
    # QA #10: a late error marked passed:true counted as a pass under --allow-mixed
    row = rec("chela-native", 2, True, **extra)
    if extra.get("harness_exit_code", 0) is None:
        del row["harness_exit_code"]
    _load_stops(tmp_path, [rec("chela-native", 1, True), row],
                ":2: a record with an 'error' or 'skipped' must have 'passed' false")


# --- B10 fix round 2 (review of #1032 + QA R2) on the structural PR -------------------------------

def _split_fragments(**extra):
    # version ends in the first 5 characters of the value, the model holds the rest: the line
    # cannot be written whole, so serialize_record falls back to redaction_failed
    return run.serialize_record({"task_id": "t1", "harness": "claude-code", "rep": 2,
                                 "passed": False, "harness_version": "x" * 195 + KEY[:5],
                                 "model_reported": f"m:{KEY[5:]}:z", **extra},
                                {"ANTHROPIC_API_KEY": KEY})


# review of #1032 I1 / QA R2 #1: the fallback keeps the lifecycle markers (ints and true only)
def test_redaction_fallback_keeps_start_and_exit_markers():
    out = json.loads(_split_fragments(harness_started=True, harness_exit_code=1,
                                      harness_reported_exit_code=2, error="infra_error:X"))
    assert out == {"task_id": "t1", "harness": "claude-code", "rep": 2, "harness_started": True,
                   "harness_exit_code": 1, "harness_reported_exit_code": 2,
                   "error": "redaction_failed", "passed": False}
    # non-int / non-true shapes are not copied: nothing but the markers' safe forms survives
    out = json.loads(_split_fragments(harness_started="yes", harness_exit_code=True,
                                      harness_reported_exit_code="0"))
    assert out == {"task_id": "t1", "harness": "claude-code", "rep": 2,
                   "error": "redaction_failed", "passed": False}


def test_redaction_fallback_after_start_is_a_counted_weakened_fail(tmp_path):
    late = json.loads(_split_fragments(harness_started=True, error="infra_error:X"))
    recs = [rec("claude-code", 1, True), rec("chela-native", 1, True), late,
            rec("chela-native", 2, True)]
    assert not report._excluded(late) and "error_after_harness_start" in report.flags(late)
    with pytest.raises(SystemExit, match="1 counted run\\(s\\) weakened"):
        render_recs(tmp_path, recs, ["claude-code", "chela-native"])
    md = render_recs(tmp_path, recs, ["claude-code", "chela-native"], allow_mixed=True)
    assert "| claude-code | 1/2 |" in md  # counted as a fail, not excluded


# QA R2 #1 belt: a redaction_failed record without markers may have started (older driver)
def test_redaction_failed_without_markers_is_never_excluded(tmp_path, monkeypatch, capsys):
    bare = {"task_id": "t1", "harness": "claude-code", "rep": 2, "error": "redaction_failed",
            "passed": False}  # probes/started-serializer-fallback.jsonl
    assert not report._excluded(bare)
    assert "redaction_failed_start_unknown" in report.flags(bare)
    assert "error_after_harness_start" not in report.flags(bare)
    rows = [rec("claude-code", 1, True), rec("chela-native", 1, True), bare]
    code, out = _cli(tmp_path, monkeypatch, capsys, [json.dumps(r) for r in rows]
                     + [json.dumps(_trailer_for(rows))])
    assert code not in (0, None) and out == "" and "weakened" in str(code)
    # a pre-start error of another kind is still excluded
    assert report._excluded({**bare, "error": "env_missing"})


# review of #1032 I2: run.py's declared by-products (one shared definition) do not weaken
def test_scope_exempt_is_one_definition():
    import scope_exempt
    assert run.is_scope_exempt is scope_exempt.is_scope_exempt is report.is_scope_exempt
    assert run.arm_prefixes is report.arm_prefixes
    assert not any("scope_exempt" in p for p in run.HARNESS_PROFILES.values())
    assert run.ALL_EXEMPT_PREFIXES == (".codex/", ".sandbox-home/", ".sandbox-root/", ".sandbox-tmp/",
                                       ".thclaws/")


@pytest.mark.parametrize("arm,paths,label", [
    ("chela-native", [".sandbox-home/.npm/x", ".sandbox-tmp/y"], None),
    ("chela-glm", [".sandbox-home/.npm/x"], None),
    ("codex", [".codex/state.json"], None),
    ("thclaws", [".thclaws/s"], None),
    ("claude-code", ["a/__pycache__/m.pyc", "node_modules/.vitest-cache/r.json"], None),
    ("chela-native", ["src/node_modules/.vitest-cache/r"], None),
    # outside the arm's declared list: another arm's state dir, a patched dependency
    ("claude-code", [".sandbox-home/.npm/x"], "scope_exempt_changes=1"),
    ("chela-native", [".codex/state.json", "__pycache__/m.pyc"], "scope_exempt_changes=1"),
    ("codex", ["node_modules/left-pad/index.js"], "scope_exempt_changes=1"),
    ("codex", ["a/not__pycache__x", "b/.vitest-cache/r", "c"], "scope_exempt_changes=3"),
    ("chela", [".sandbox-home/x"], "scope_exempt_changes=1"),  # legacy arm: no declared dirs
])
def test_exempt_changes_weaken_only_outside_the_declared_list(arm, paths, label):
    r = rec(arm, 1, True, scope_exempt_changes=paths, scope_exempt_count=len(paths))
    want = [label] if label else []
    assert [f for f in report.flags(r) if f.startswith("scope_exempt_changes")] == want
    outside = sum(not run.is_scope_exempt(f, run.arm_prefixes(arm)) for f in paths)
    assert want == ([f"scope_exempt_changes={outside}"] if outside else [])  # the driver agrees


def test_exempt_count_beyond_the_sample_is_still_unknown():
    r = rec("chela-native", 1, True, scope_exempt_changes=[".sandbox-home/a"],
            scope_exempt_count=40)
    assert "scope_exempt_changes=unknown" in report.flags(r)


# QA R2 #4: a repeated sample path would stand in for an unsampled change
def test_scope_sample_with_a_repeat_stops(tmp_path, monkeypatch, capsys):
    dup = dict(rec("chela-native", 1, True), scope_exempt_count=2,
               scope_exempt_changes=["__pycache__/one", "__pycache__/one"])
    _load_stops(tmp_path, [rec("claude-code", 1, True), dup],
                "'scope_exempt_changes' repeats a path")
    rows = [rec("claude-code", 1, True), dup]
    code, out = _cli(tmp_path, monkeypatch, capsys, [json.dumps(r) for r in rows]
                     + [json.dumps(_trailer_for(rows))])
    assert code not in (0, None) and out == ""
    # probes/scope-clean-sample.jsonl: two distinct by-products, counted in full, render clean
    clean = dict(dup, scope_exempt_changes=["__pycache__/one", "__pycache__/two"])
    rows = [rec("claude-code", 1, True), clean]
    code, out = _cli(tmp_path, monkeypatch, capsys, [json.dumps(r) for r in rows]
                     + [json.dumps(_trailer_for(rows))])
    assert code in (0, None) and "## Pass counts" in out and "MIXED" not in out


# --- B18 (#1061): redact_then_clip bound, empty directories, doubly unreadable paths -----------

@pytest.mark.parametrize("tail", [False, True])
@pytest.mark.parametrize("cap", [0, -1])
def test_clip_with_a_non_positive_cap_returns_nothing(tail, cap):
    """B18 P5: s[-0:] is the whole string; a cap of 0 or less keeps nothing, either direction."""
    secret = "sk-ant-" + "a1b2c3d4" * 4
    text = f"hello {secret} world"
    assert run.redact_then_clip(text, cap, {"K": secret}, tail=tail) == ""
    assert run.redact_then_clip(text, cap, tail=tail) == ""


def test_tree_hashes_records_an_empty_directory(tmp_path):
    """B18 P3b: an empty directory is a `dir:empty` entry; the root itself is never one."""
    root = tmp_path / "w"
    (root / "a" / "empty").mkdir(parents=True)
    (root / "a" / "f").write_text("x")
    (root / "top").mkdir()
    assert run.tree_hashes(root)["a/empty"] == "dir:empty"
    assert run.tree_hashes(root)["top"] == "dir:empty"
    assert "a" not in run.tree_hashes(root) and "." not in run.tree_hashes(root)
    bare = tmp_path / "bare"
    bare.mkdir()
    assert run.tree_hashes(bare) == {}  # an empty root has no entry
    (root / "link").symlink_to(root / "top")  # a symlink to a directory stays a symlink entry
    assert run.tree_hashes(root)["link"].startswith("symlink:")


def test_empty_directory_the_run_created_is_a_scope_violation(tmp_path, monkeypatch, ctx):
    rec_, _ = _locked_dir_run(tmp_path, monkeypatch, ctx, "mkdir emptydir")
    assert rec_["passed"] is False and rec_["verify"].startswith("SCOPE_VIOLATION")
    assert "emptydir" in rec_["verify"]


_ARM_STATE_DIRS = [("chela-native", ".sandbox-home"), ("chela-native", ".sandbox-tmp"),
                   ("chela-glm", ".sandbox-home"), ("chela-glm", ".sandbox-tmp"),
                   ("chela-native", ".sandbox-root"), ("chela-glm", ".sandbox-root"),
                   ("chela-codex", ".sandbox-root"),
                   ("codex", ".codex"), ("thclaws", ".thclaws")]


def _arm_script_run(tmp_path, monkeypatch, ctx, arm, tail):
    for n in ("ANTHROPIC_API_KEY", "GLM_API_KEY", "GLM_BASE_URL"):
        monkeypatch.setenv(n, "x")
    if arm in run.AUTH_KIND:
        # A paired arm stages its login: give it a fake one, never the operator's real store.
        # Beside tmp_path, not in it: tmp_path is the task root whose tree is scope-checked.
        homes = tmp_path.parent / (tmp_path.name + "-homes")
        homes.mkdir()
        _fake_homes(homes, monkeypatch)
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    end = CHELA_END if arm.startswith("chela") else CC_RESULT
    script = (tail + "echo dummy-harness-ran > harness-output.txt; echo '"
              + json.dumps(CC_INIT) + "'; echo '" + json.dumps(end) + "'")
    monkeypatch.setitem(run.HARNESSES, arm, lambda p, c: ["sh", "-c", script])
    return run.run_one(_scoped_task(tmp_path), arm, tmp_path, ctx)


@pytest.mark.parametrize("arm,state", _ARM_STATE_DIRS)
def test_empty_arm_state_dir_the_run_created_is_not_a_scope_violation(tmp_path, monkeypatch, ctx, arm, state):
    """B18 fix round 1: `dir:empty` is recorded under the bare name (no trailing slash)."""
    rec_ = _arm_script_run(tmp_path, monkeypatch, ctx, arm, f"mkdir {state}; ")
    assert rec_["passed"] is True, rec_
    assert rec_["scope_exempt_changes"] == [state] and rec_["scope_exempt_count"] == 1


@pytest.mark.parametrize("arm,state", _ARM_STATE_DIRS)
@pytest.mark.parametrize("direction", ["filled_to_empty", "empty_to_filled"])
def test_arm_state_dir_emptied_or_filled_is_not_a_scope_violation(tmp_path, monkeypatch, ctx, arm, state, direction):
    real = run.tree_hashes
    calls = []

    def fake(root):
        calls.append(1)
        h = real(root)
        if (direction == "filled_to_empty") == (len(calls) == 1):
            h[state + "/f"] = "h"
        else:
            h[state] = "dir:empty"
        return h
    monkeypatch.setattr(run, "tree_hashes", fake)
    rec_ = _arm_script_run(tmp_path, monkeypatch, ctx, arm, "")
    assert rec_["passed"] is True, rec_


def test_another_arms_empty_state_dir_is_still_a_scope_violation(tmp_path, monkeypatch, ctx):
    rec_ = _arm_script_run(tmp_path, monkeypatch, ctx, "chela-native", "mkdir .codex; ")
    assert rec_["passed"] is False and rec_["verify"].startswith("SCOPE_VIOLATION")
    assert ".codex" in rec_["verify"]


def test_a_regular_file_named_like_a_state_dir_is_still_a_scope_violation(tmp_path, monkeypatch, ctx):
    rec_ = _arm_script_run(tmp_path, monkeypatch, ctx, "chela-native", "echo x > .sandbox-tmp; ")
    assert rec_["passed"] is False and rec_["verify"].startswith("SCOPE_VIOLATION")
    assert ".sandbox-tmp" in rec_["verify"]


def test_changed_entries_keeps_a_created_or_removed_empty_directory():
    assert run._changed_entries({}, {"d": "dir:empty"}) == {"d"}
    assert run._changed_entries({"d": "dir:empty"}, {}) == {"d"}
    assert run._changed_entries({"a": "h"}, {"a": "h"}) == set()
    assert run._changed_entries({"a": "h"}, {"a": "g"}) == {"a"}


def test_changed_entries_ignores_an_empty_directory_that_gained_a_file():
    """B18 T3g: the fixture's empty dir got an allowed file; only the file is a change."""
    assert run._changed_entries({"d": "dir:empty"}, {"d/f": "h"}) == {"d/f"}


def test_changed_entries_ignores_an_emptied_directory():
    """B18 T3h: the run deleted a fixture file and left its directory empty; the file is the change."""
    assert run._changed_entries({"d/f": "h"}, {"d": "dir:empty"}) == {"d/f"}


def _both_unreadable(monkeypatch, names):
    real = run.tree_hashes
    monkeypatch.setattr(run, "tree_hashes",
                        lambda root: {**real(root), **{n: "unreadable:PermissionError" for n in names}})


def test_path_unreadable_before_and_after_is_recorded_not_ignored(tmp_path, monkeypatch, ctx):
    """B18 T3a/T3b: pre == post made the scope check skip it; the record names a sample of 5 and
    the total, and the run carries on (a failure here would blame the agent, D1)."""
    _both_unreadable(monkeypatch, [f"locked{i}" for i in range(7)])  # dirs and files alike
    rec_ = _scope_run(tmp_path, monkeypatch, ctx, "claude-code", [])
    assert rec_["passed"] is True, rec_
    assert rec_["scope_unreadable"] == [f"locked{i}" for i in range(5)]
    assert rec_["scope_unreadable_count"] == 7


def test_one_unreadable_path_is_recorded_as_such(tmp_path, monkeypatch, ctx):
    _both_unreadable(monkeypatch, ["locked"])
    rec_ = _scope_run(tmp_path, monkeypatch, ctx, "claude-code", [])
    assert rec_["scope_unreadable"] == ["locked"] and rec_["scope_unreadable_count"] == 1


def test_no_scope_unreadable_key_when_nothing_is_unreadable(tmp_path, monkeypatch, ctx):
    """B18 T3c: existing archives and records are unchanged."""
    rec_ = _scope_run(tmp_path, monkeypatch, ctx, "claude-code", [])
    assert rec_["passed"] is True
    assert "scope_unreadable" not in rec_ and "scope_unreadable_count" not in rec_


def test_report_weakens_a_run_with_scope_unreadable(tmp_path):
    """B18 T3d: the new keys are classified: the run is weakened by name, never unclassified."""
    r = rec("claude-code", 1, True, scope_unreadable=["locked"], scope_unreadable_count=1)
    f = tmp_path / "r.jsonl"
    f.write_text(json.dumps(r) + "\n")
    (loaded,) = report.load([f])
    labels = report.flags(loaded)
    assert "scope_unreadable=1" in labels
    assert not [x for x in labels if x.startswith("unclassified_key")]
    md = report.render([loaded], ["claude-code"], allow_mixed=True)
    assert "scope\\_unreadable=1" in md
    bad = rec("claude-code", 1, True, scope_unreadable="x", scope_unreadable_count=-1)
    f.write_text(json.dumps(bad) + "\n")
    with pytest.raises(SystemExit):
        report.load([f])


# --- B23: paired arms chela-codex / codex-sol (same model, two harnesses) -------------------

PAIRED = ("chela-codex", "codex-sol")
FAKE_AT, FAKE_RT = "fake-access-token-0123456789", "fake-refresh-token-9876543210"
FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.c2ln"


def _chela_auth(at=FAKE_AT, rt=FAKE_RT):
    return json.dumps({"access_token": at, "refresh_token": rt, "expires_at": 1,
                       "account_id": "fake-account-abcdef"})


def _codex_auth(at=FAKE_AT, rt=FAKE_RT):
    return json.dumps({"auth_mode": "chatgpt", "tokens": {
        "access_token": at, "refresh_token": rt, "id_token": FAKE_JWT, "account_id": "fake-acct-1"}})


def _fake_homes(tmp_path, monkeypatch, chela_home_set=True):
    """A fake HOME with a ~/.codex login and a CHELA_HOME elsewhere that holds a codex-auth login
    plus other chela state and a second profile."""
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    (home / ".codex" / "auth.json").write_text(_codex_auth())
    (home / ".codex" / "config.toml").write_text('model = "other"\n[mcp_servers.x]\n')
    ch = (tmp_path / "elsewhere" / "chela-home") if chela_home_set else (home / ".chela")
    (ch / "codex-auth").mkdir(parents=True)
    (ch / "codex-auth" / "default.json").write_text(_chela_auth())
    (ch / "codex-auth" / "other.json").write_text(_chela_auth("other-profile-token-000"))
    (ch / "sessions").mkdir()
    (ch / "oauth-creds.json").write_text("not-a-real-secret")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    if chela_home_set:
        monkeypatch.setenv("CHELA_HOME", str(ch))
    else:
        monkeypatch.delenv("CHELA_HOME", raising=False)
    return home, ch


def _binds(cmd):
    """(flag, src, dst) for every bind of a bwrap argv."""
    return [(cmd[i], cmd[i + 1], cmd[i + 2]) for i in range(len(cmd))
            if cmd[i] in ("--bind", "--ro-bind")]


BYPASS = "--dangerously-bypass-approvals-and-sandbox"
WS = ["-s", "workspace-write"]


def test_paired_arm_argv_pins_one_model(ctx):
    chela = run.HARNESSES["chela-codex"]("PROMPT", ctx)
    assert chela == [ctx["chela_bin"], "-p", "PROMPT", "--output-format", "stream-json",
                     "--model", "chatgpt-codex/gpt-6.2-sol", "--policy", "allow-all"]
    sol = run.HARNESSES["codex-sol"]("PROMPT", ctx)
    assert sol == ["codex", "exec", "--json", "-m", "gpt-6.2-sol", *WS, "--skip-git-repo-check",
                   "PROMPT"]  # B26: --json (codex-cli 0.172.0 prints events as JSONL)
    # the unpinned reference arm is unchanged
    assert run.HARNESSES["codex"]("PROMPT", ctx) == [
        "codex", "exec", *WS, "--skip-git-repo-check", "PROMPT"]
    # codex-cli 0.172.0 removed --full-auto; neither arm may pass it any more (B25)
    # F1: codex's own workspace-write sandbox, nested in bwrap; the bypass flag is gone
    for a in ("codex", "codex-sol"):
        argv = run.HARNESSES[a]("P", ctx)
        assert "--full-auto" not in argv and BYPASS not in argv
        assert argv[argv.index("-s") + 1] == "workspace-write"
    assert not hasattr(run, "CODEX_BYPASS")


def test_codex_arms_still_refuse_no_sandbox(tmp_path, monkeypatch):
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "run_one", lambda *a, **k: pytest.fail("no run may start"))
    # the paired arms, and plain codex (defense in depth: an explicit set, no argv probe)
    for arm in ("codex-sol", "chela-codex", "codex"):
        with pytest.raises(SystemExit) as e:
            run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", arm, "--no-sandbox",
                     "--max-runs", "5")
        assert "--no-sandbox is refused" in str(e.value.code)


def _paired_argv_without_auth_binds(arm, tmp_path, ctx, stage):
    """The full bwrap argv of an arm with its arm-specific binds (its auth stage, the pinned
    chela binary, the codex npm dir) and its harness argv removed."""
    cmd = run.sandbox_cmd(["HARNESS"], tmp_path, True, auth=True, harness=arm,
                          chela_bin=ctx["chela_bin"], auth_stage=stage)
    own = {str(stage), ctx["chela_bin"], os.path.expanduser("~/.npm-global")}
    out, i = [], 0
    while i < len(cmd):
        if cmd[i] in ("--bind", "--ro-bind") and (cmd[i + 1].startswith(str(stage))
                                                  or cmd[i + 1] in own):
            i += 3
            continue
        out.append(cmd[i])
        i += 1
    return out


def test_paired_arms_share_sandbox_prompt_model_and_limits(tmp_path, monkeypatch, ctx):
    _fake_homes(tmp_path, monkeypatch)
    stage = tmp_path / "stage"
    # the full sandbox argv, auth binds removed, is identical (no sandbox_available() skip: the
    # argv builder runs without bwrap)
    shapes = {a: _paired_argv_without_auth_binds(a, tmp_path, ctx, stage) for a in PAIRED}
    assert shapes["chela-codex"] == shapes["codex-sol"]
    argv = {a: run.HARNESSES[a]("SAME PROMPT", ctx) for a in PAIRED}
    assert all(v.count("SAME PROMPT") == 1 for v in argv.values())
    wire = {a: v[v.index("--model") + 1] if "--model" in v else v[v.index("-m") + 1]
            for a, v in argv.items()}
    assert wire["chela-codex"] == run.CHELA_CODEX_PREFIX + wire["codex-sol"]
    assert wire["codex-sol"] == run.PAIR_MODEL == "gpt-6.2-sol"
    assert run.ARM_META["chela-codex"]["model"] == wire["chela-codex"]
    assert not set(PAIRED) & set(run.FAIR_ARMS) and set(PAIRED) == run.PAIRED_ARMS
    assert report.PAIRED_ARMS == run.PAIRED_ARMS and report.FAIR_ARMS == run.FAIR_ARMS
    # turn cap: chela via the fixed env; codex has no flag, and its record says so
    assert run.arm_env("chela-codex", ctx, {})["CHELA_MAX_ITERATIONS"] == str(ctx["cap"])
    assert "CHELA_MAX_ITERATIONS" not in run.arm_env("codex-sol", ctx, {})


def _stub_run_one(tmp_path, monkeypatch, arm, ctx, script="echo ok", verify_cmd="test -f a.txt",
                  **task_extra):
    """run_one with the harness argv replaced by a shell script; returns (record, seen) where
    seen holds the timeout the driver recorded and the fixture tree the stub saw."""
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    monkeypatch.setitem(run.HARNESSES, arm, lambda p, c: ["sh", "-c", script + "; ls -R . > /dev/null"])
    fx = tmp_path / "fx"
    (fx / "f").mkdir(parents=True, exist_ok=True)
    (fx / "f" / "a.txt").write_text("x")
    task = {"id": "t1", "prompt": "p", "fixture": "f", "verify_cmd": verify_cmd,
            "timeout_secs": 77, **task_extra}
    return run.run_one(task, arm, fx, ctx)


def test_paired_arms_get_the_same_timeout_and_fixture(tmp_path, monkeypatch, ctx):
    _fake_homes(tmp_path, monkeypatch)
    recs = {a: _stub_run_one(tmp_path, monkeypatch, a, {**ctx, "secrets": {}}) for a in PAIRED}
    for key in ("task_timeout_secs", "fixture_sha256", "task_sha256", "fixture_digest_version"):
        assert recs["chela-codex"][key] == recs["codex-sol"][key] is not None, key
    assert recs["chela-codex"]["task_timeout_secs"] == 77
    assert recs["chela-codex"]["turn_cap"] == ctx["cap"] and recs["codex-sol"]["turn_cap"] is None


def test_chela_codex_is_pinned_and_oauth_only(tmp_path, monkeypatch, ctx):
    assert "chela-codex" in run.PINNED_CHELA_ARMS and "codex-sol" not in run.PINNED_CHELA_ARMS
    assert run.ARM_META["chela-codex"]["metrics"] == "chela"
    assert run.ARM_META["chela-codex"]["env_pass"] == []
    home, ch = _fake_homes(tmp_path, monkeypatch)
    env = run.arm_env("chela-codex", ctx, {"ANTHROPIC_API_KEY": "k" * 20})
    assert env["CHELA_HOME"] == str(home / ".chela")  # the sandbox path, never the real one
    assert "ANTHROPIC_API_KEY" not in env and "GLM_API_KEY" not in env
    assert "CHELA_HOME" not in run.arm_env("codex-sol", ctx, {})
    # codex honours CODEX_HOME (codex-rs/utils/home-dir find_codex_home): pointed at the stage
    assert run.arm_env("codex-sol", ctx, {})["CODEX_HOME"] == str(home / ".codex")
    with pytest.raises(ValueError, match="needs --chela-bin"):
        run.sandbox_cmd(["x"], tmp_path, True, auth=True, harness="chela-codex",
                        auth_stage=tmp_path)


@pytest.mark.parametrize("chela_home_set", [True, False])
def test_chela_codex_stages_only_default_json_and_never_binds_the_real_store(
        tmp_path, monkeypatch, ctx, chela_home_set):
    home, ch = _fake_homes(tmp_path, monkeypatch, chela_home_set)
    stage, src, paths = run.stage_auth("chela-codex")
    try:
        assert src == ch / "codex-auth" / "default.json"
        assert sorted(p.name for p in Path(stage).rglob("*") if p.is_file()) == ["default.json"]
        assert (Path(stage) / "codex-auth" / "default.json").read_text() == _chela_auth()
        assert stat.S_IMODE(os.stat(stage).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(Path(stage) / "codex-auth" / "default.json").st_mode) == 0o600
        cmd = run.sandbox_cmd(["chela"], tmp_path, True, auth=True, harness="chela-codex",
                              chela_bin=ctx["chela_bin"], auth_stage=stage)
        binds = _binds(cmd)
        assert ("--bind", str(stage / "codex-auth"), str(home / ".chela" / "codex-auth")) in binds
        assert ("--ro-bind", ctx["chela_bin"], ctx["chela_bin"]) in binds
        assert {b[1] for b in binds if b[0] == "--bind"} == {str(stage / "codex-auth"),
                                                              str(tmp_path)}
        sources = [b[1] for b in binds]
        for real in (str(ch), str(home / ".codex"), str(ch / "codex-auth")):
            assert real not in sources, real
        assert "oauth-creds" not in " ".join(cmd) and "other.json" not in " ".join(cmd)
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def test_codex_sol_stages_auth_json_without_config(tmp_path, monkeypatch, ctx):
    home, ch = _fake_homes(tmp_path, monkeypatch)
    stage, src, paths = run.stage_auth("codex-sol")
    try:
        assert sorted(p.name for p in Path(stage).rglob("*") if p.is_file()) == ["auth.json"]
        assert not list(Path(stage).rglob("config.toml"))  # the operator's MCP/profile config
        cmd = run.sandbox_cmd(["codex"], tmp_path, True, auth=True, harness="codex-sol",
                              auth_stage=stage)
        binds = _binds(cmd)
        assert ("--bind", str(stage / "codex"), str(home / ".codex")) in binds
        assert {b[1] for b in binds if b[0] == "--bind"} == {str(stage / "codex"), str(tmp_path)}
        joined = " ".join(cmd)
        assert "codex-auth" not in joined and str(ch) not in joined and ".chela" not in joined
        assert str(home / ".codex") not in [b[1] for b in binds]
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    with pytest.raises(ValueError, match="needs a staged auth dir"):
        run.sandbox_cmd(["codex"], tmp_path, True, auth=True, harness="codex-sol")


def test_stage_writeback_accepts_valid_and_rejects_garbage(tmp_path, monkeypatch):
    _fake_homes(tmp_path, monkeypatch)
    secrets = {}
    for arm, rel in (("chela-codex", "codex-auth/default.json"), ("codex-sol", "codex/auth.json")):
        stage, src, paths = run.stage_auth(arm)
        staged = Path(stage) / rel
        refreshed = (_chela_auth("new-access-token-AAAA1111", "new-refresh-token-BBBB2222")
                     if arm == "chela-codex" else
                     _codex_auth("new-access-token-AAAA1111", "new-refresh-token-BBBB2222"))
        staged.write_text(refreshed)
        assert run.finish_auth(arm, stage, src, paths, secrets) == "written"
        assert src.read_text() == refreshed and not Path(stage).exists()
        assert "new-access-token-AAAA1111" in secrets.values()  # a refreshed token is redacted too
        before = src.read_text()
        for bad in ('{"access_token": "x', "garbage", "[]", "{}",
                    json.dumps({"access_token": "", "refresh_token": "r" * 12, "account_id": "a"}),
                    json.dumps({"access_token": "a" * 12})):  # a token field is gone
            stage, src, paths = run.stage_auth(arm)
            (Path(stage) / rel).write_text(bad)
            assert run.finish_auth(arm, stage, src, paths, secrets) == "rejected", bad
            assert src.read_text() == before and not Path(stage).exists()
        stage, src, paths = run.stage_auth(arm)
        assert run.finish_auth(arm, stage, src, paths, secrets) == "unchanged"


def test_run_one_stages_cleans_up_and_records_writeback(tmp_path, monkeypatch, ctx):
    _fake_homes(tmp_path, monkeypatch)
    made = []
    real = run.stage_auth
    monkeypatch.setattr(run, "stage_auth", lambda h: made.append(real(h)) or made[-1])
    rec = _stub_run_one(tmp_path, monkeypatch, "chela-codex", {**ctx, "secrets": {}})
    assert rec["auth_writeback"] == "unchanged" and len(made) == 1
    assert not Path(made[0][0]).exists()
    # a failure after staging still removes the stage
    monkeypatch.setattr(run, "build_run_cmd", lambda *a, **k: (_ for _ in ()).throw(OSError("x")))
    with pytest.raises(OSError):
        _stub_run_one(tmp_path, monkeypatch, "codex-sol", {**ctx, "secrets": {}})
    assert not Path(made[1][0]).exists()


def _main_paired(tmp_path, monkeypatch, arms, *extra):
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    calls = []
    monkeypatch.setattr(run, "run_one", lambda *a: calls.append(a) or {
        "task_id": "t1", "harness": a[1], "rep": a[3]["rep"], "passed": True})
    monkeypatch.setattr(run, "harness_identity", lambda b: {"harness_version": "v"})
    run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", arms, "--max-runs", "9",
             "--out", str(tmp_path / "o.jsonl"), *extra)
    return calls


def _bin(tmp_path):
    b = tmp_path / "pinned"
    b.write_text("#!/bin/sh\n")
    b.chmod(0o755)
    return str(b)


@pytest.mark.parametrize("what", ["missing", "badjson", "probe", "relative", "symlink"])
def test_preflight_refuses_before_any_run(tmp_path, monkeypatch, what):
    home, ch = _fake_homes(tmp_path, monkeypatch)
    arm = "chela-codex"
    if what == "missing":
        (ch / "codex-auth" / "default.json").unlink()
    elif what == "badjson":
        (ch / "codex-auth" / "default.json").write_text("{" + FAKE_AT)
    elif what == "relative":
        monkeypatch.setenv("CHELA_HOME", "rel/chela")
    elif what == "symlink":
        real = tmp_path / "realdir"
        (ch / "codex-auth").rename(real)
        (ch / "codex-auth").symlink_to(real)
    probe = {"harness_version_error": "exit1"} if what == "probe" else {"harness_version": "v"}
    monkeypatch.setattr(run, "harness_identity", lambda b: probe)
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    monkeypatch.setattr(run, "run_one", lambda *a: pytest.fail("a run was spent"))
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", arm, "--max-runs", "1",
                 "--chela-bin", _bin(tmp_path), "--out", str(tmp_path / "o.jsonl"))
    msg = str(e.value.code)
    assert msg.startswith("refused:") and arm in msg
    assert FAKE_AT not in msg and FAKE_RT not in msg
    assert not (tmp_path / "o.jsonl").exists()


def test_preflight_codex_sol_needs_a_login_and_passes_when_present(tmp_path, monkeypatch):
    home, ch = _fake_homes(tmp_path, monkeypatch)
    assert run.paired_preflight("codex-sol", {"harness_version": "v"}) == []
    assert run.paired_preflight("chela-codex", {"harness_version": "v"}) == []
    (home / ".codex" / "auth.json").unlink()
    bad = run.paired_preflight("codex-sol", {"harness_version": "v"})
    assert len(bad) == 1 and "codex login" in bad[0]
    monkeypatch.setenv("CODEX_HOME", "relative")
    assert any("absolute" in m for m in run.paired_preflight("codex-sol", {}))


def test_main_loads_auth_tokens_into_secrets_and_scrubs_them(tmp_path, monkeypatch):
    _fake_homes(tmp_path, monkeypatch)
    calls = _main_paired(tmp_path, monkeypatch, "codex-sol")
    assert FAKE_AT in run.SECRETS.values() and FAKE_RT in run.SECRETS.values()
    assert run.scrub(f"diff {FAKE_AT} end") == f"diff {run.REDACTED} end"
    assert run.serialize_record({"edit_diff": f"+ {FAKE_RT}"}, run.SECRETS).count(FAKE_RT) == 0
    assert len(calls) == 1


def test_jwt_shaped_text_is_withheld():
    assert run.scrub(f"error: bad token {FAKE_JWT}") == run.WITHHELD
    line = json.loads(run.serialize_record({"error": f"x {FAKE_JWT}", "passed": False}, {}))
    assert line["error"] == run.WITHHELD and "eyJ" not in json.dumps(line)
    assert run.scrub("an eyJ-less diff, a.b.c is fine") == "an eyJ-less diff, a.b.c is fine"


AUTH_FAIL = "Error: HTTP 401 Unauthorized from the provider\n"


def test_auth_failure_is_infra_and_excluded_from_the_pass_rate(tmp_path, monkeypatch, ctx):
    _fake_homes(tmp_path, monkeypatch)
    rec = _stub_run_one(tmp_path, monkeypatch, "chela-codex", {**ctx, "secrets": {}},
                        script=f"printf '{AUTH_FAIL}'; exit 3")
    assert rec["infra_signature"] == "auth" and rec["error"] == "infra_error:auth"
    assert rec["passed"] is False and rec["harness_started"] is True
    ok = _stub_run_one(tmp_path, monkeypatch, "chela-codex", {**ctx, "secrets": {}},
                       script="exit 3")  # an ordinary failure is a counted fail
    assert "infra_signature" not in ok
    early = _stub_run_one(tmp_path, monkeypatch, "chela-codex", {**ctx, "secrets": {}},
                          script=f"printf '{AUTH_FAIL}'; exit 0")  # exit 0: not infra
    assert "infra_signature" not in early
    # text from earlier in the run (a task about HTTP 401 or logins) is not scanned
    old = _stub_run_one(tmp_path, monkeypatch, "chela-codex", {**ctx, "secrets": {}},
                        script=f"printf '{AUTH_FAIL}'; head -c 3000 /dev/zero | tr '\\0' x; exit 3")
    assert "infra_signature" not in old
    good = rec_for_report("chela-codex", 1, True)
    infra = rec_for_report("chela-codex", 2, False, infra_signature="auth", error="infra_error:auth")
    assert report._excluded(infra) and not report._excluded(good)
    md = render_recs(tmp_path, [good, infra], ["chela-codex"])
    assert "1/1" in md and "infra\\_error:auth" in md


def rec_for_report(arm, rep, passed, **kw):
    r = {"task_id": "t1", "harness": arm, "rep": rep, "passed": passed, "wall_secs": 5.0,
         "harness_started": True, "harness_exit_code": 0, "sandbox": True,
         "harness_sha256": "ab" * 32, "model": "chatgpt-codex/gpt-6.2-sol",
         "model_reported": "chatgpt-codex/gpt-6.2-sol", "turn_cap": 80,
         "task_timeout_secs": 60, "task_sha256": "cd" * 32, "fixture_sha256": "ef" * 32,
         "fixture_digest_version": report.FIXTURE_DIGEST_VERSION, "mcp_server_count": 0,
         "skill_count": 0, "tokens": {"input": 1, "output": 2, "cache_read": 3, "cache_creation": 4},
         "api_calls": 2, "cost_usd": 0.1}
    r.update(kw)
    return r


def test_two_auth_failures_in_a_row_stop_the_arm(tmp_path, monkeypatch, capsys):
    _fake_homes(tmp_path, monkeypatch)
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    monkeypatch.setattr(run, "harness_identity", lambda b: {"harness_version": "v"})
    seen = []

    def fake(task, harness, root, ctx):
        seen.append((harness, ctx["rep"]))
        bad = harness == "codex-sol"
        return {"task_id": "t1", "harness": harness, "rep": ctx["rep"], "passed": False,
                **({"infra_signature": "auth", "error": "infra_error:auth"} if bad else {})}
    monkeypatch.setattr(run, "run_one", fake)
    # B43 (#1061 S4): the stopped arm has no counted run and the plan is cut short: exit 5, rows stay
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "codex-sol,dummy", "--reps", "5",
                 "--max-runs", "20", "--out", str(tmp_path / "o.jsonl"))
    assert e.value.code == run.EXIT_CAMPAIGN_INCOMPLETE == 5
    assert "no run was counted for codex-sol" in capsys.readouterr().err
    assert [r for h, r in seen if h == "codex-sol"] == [1, 2]
    assert [r for h, r in seen if h == "dummy"] == [1, 2, 3, 4, 5]
    assert _trailer(tmp_path / "o.jsonl")["complete"] is False


def test_unpriced_chela_codex_is_not_weakened_but_other_problems_are(tmp_path):
    unpriced = rec_for_report("chela-codex", 1, True, unpriced_calls=2, metrics_partial=True,
                              metrics_missing=True, cost_unpriced_expected=True)
    del unpriced["cost_usd"]
    assert report.flags(unpriced) == []
    md = render_recs(tmp_path, [unpriced, {**unpriced, "rep": 2}], ["chela-codex"])
    assert "unpriced" in md and "MIXED" not in md
    for extra in ({"harness_exit_code": 1}, {"usage_missing_calls": 1}, {"unpriced_calls": 1},
                  {"cost_unpriced_expected": False}, {"cost_usd": 0.2}):
        assert report.flags({**unpriced, **extra}), extra
    # the driver marks it only when every call was unpriced and nothing else is missing
    m = {"tokens": {}, "api_calls": 2, "unpriced_calls": 2}
    assert run.cost_unpriced_expected(m)
    assert not run.cost_unpriced_expected({**m, "unpriced_calls": 1})
    assert not run.cost_unpriced_expected({**m, "usage_missing_calls": 1})
    assert not run.cost_unpriced_expected({**m, "subagent_cost_missing": 1})


def test_codex_sol_record_is_honest(tmp_path, monkeypatch, ctx):
    _fake_homes(tmp_path, monkeypatch)
    sol = _stub_run_one(tmp_path, monkeypatch, "codex-sol", {**ctx, "secrets": {}})
    assert sol["harness_sha256"] == ctx["identity"]["harness_sha256"]
    assert sol["model"] == run.PAIR_MODEL and sol["metrics_unavailable"] is True
    assert sol["turn_cap"] is None and sol["turn_cap_unsupported"] is True
    assert "tokens" not in sol and "cost_usd" not in sol and "model_reported" not in sol
    plain = _stub_run_one(tmp_path, monkeypatch, "codex", {**ctx, "secrets": {}}) \
        if False else None
    assert plain is None
    assert run.NO_TURN_CAP_ARMS == {"codex", "codex-sol", "codex-openai"}
    chela = rec_for_report("chela-codex", 1, True)
    solr = rec_for_report("codex-sol", 1, True, turn_cap=None, turn_cap_unsupported=True,
                          model=run.PAIR_MODEL, metrics_unavailable=True)
    for k in ("tokens", "api_calls", "cost_usd", "model_reported", "mcp_server_count",
              "skill_count"):
        solr.pop(k, None)
    assert report.flags(solr) == []
    md = render_recs(tmp_path, [chela, solr], ["chela-codex", "codex-sol"])
    assert "codex-sol: no turn cap, no token/cost metrics" in md and "MIXED" not in md
    assert "(harness gap, pp)" in md


def test_report_refuses_paired_with_fair_arms_and_label_is_order_insensitive(tmp_path):
    recs = [rec_for_report("chela-codex", 1, True), rec("claude-code", 1, True)]
    with pytest.raises(SystemExit, match="paired arms and fair arms.*chela-codex.*claude-code"):
        render_recs(tmp_path, recs, ["claude-code", "chela-codex"])
    md = render_recs(tmp_path, recs, ["claude-code", "chela-codex"], allow_mixed=True)
    assert "MIXED" in md
    pair = [rec_for_report("chela-codex", 1, True), rec_for_report("codex-sol", 1, True)]
    pair[1].update(turn_cap=None, turn_cap_unsupported=True, metrics_unavailable=True)
    for arms in (["chela-codex", "codex-sol"], ["codex-sol", "chela-codex"]):
        assert "harness gap" in render_recs(tmp_path, pair, arms)


def test_paired_arms_refuse_no_sandbox(tmp_path, monkeypatch):
    write_task(tmp_path, "t1")
    for arm in PAIRED:
        with pytest.raises(SystemExit) as e:
            run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", arm, "--max-runs", "1",
                     "--no-sandbox", "--chela-bin", "/nonexistent")
        assert "--no-sandbox is refused for " + arm in str(e.value.code)


def test_chela_codex_requires_pinned_chela_bin(tmp_path, monkeypatch):
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "chela-codex",
                 "--max-runs", "1")
    assert "--chela-bin is required" in str(e.value.code)


def test_paired_scope_exempt_dirs_and_gap_label():
    assert run.arm_prefixes("chela-codex") == run.arm_prefixes("chela-native")
    assert run.arm_prefixes("codex-sol") == run.arm_prefixes("codex") == (".codex/",)
    assert report.GAP_LABELS[("chela-codex", "codex-sol")] == "harness gap"


# --- B25: .sandbox-root, usage-error infra, paired report default ------------------------------
@pytest.mark.parametrize("arm", ["chela-native", "chela-glm", "chela-codex"])
def test_sandbox_root_files_are_exempt_and_lookalikes_are_violations(tmp_path, monkeypatch, ctx, arm):
    _fake_homes(tmp_path, monkeypatch)
    ok = _scope_run(tmp_path, monkeypatch, ctx, arm, [".sandbox-root/x"])
    assert ok["passed"] is True, ok
    assert ok["scope_exempt_changes"] == [".sandbox-root/x"]
    for bad in (".sandbox-rootx/y", "sandbox-root/y"):
        r = _scope_run(tmp_path, monkeypatch, ctx, arm, [bad])
        assert r["passed"] is False and r["verify"].startswith("SCOPE_VIOLATION"), (bad, r)


def test_sandbox_root_is_not_exempt_for_other_arms():
    assert run.is_scope_exempt(".sandbox-root/x", run.arm_prefixes("chela-codex"))
    assert not run.is_scope_exempt(".sandbox-root/x", run.arm_prefixes("codex-sol"))
    assert not run.is_scope_exempt(".sandbox-rootx/x", run.arm_prefixes("chela-codex"))


USAGE_ERR = "error: unexpected argument '--full-auto' found\n"


FAILING = "test -f nope.txt"  # verify that fails, so a usage signature is not hidden by a pass


@pytest.mark.parametrize("arm", ["codex-sol", "codex", "chela-codex"])
def test_cli_usage_error_is_infra(tmp_path, monkeypatch, ctx, arm):
    _fake_homes(tmp_path, monkeypatch)
    rec_ = _stub_run_one(tmp_path, monkeypatch, arm, {**ctx, "secrets": {}},
                         script=f"printf \"{USAGE_ERR}\" >&2; exit 2", verify_cmd=FAILING)
    assert rec_["infra_signature"] == "harness_usage"
    assert rec_["error"] == "infra_error:harness_usage" and rec_["passed"] is False
    assert report._excluded(rec_ | {"task_id": "t1"})


def test_usage_error_regex_is_clap_format_on_line_starts():
    for ok in ("error: unexpected argument '--x' found\n", "x\nerror: unrecognized subcommand 'y'\n",
               "error: invalid value 'q' for '--model <M>'\n", "Usage: codex exec [OPTIONS]\n"):
        assert run.USAGE_RE.search(ok), ok
    for bad in ("I saw an invalid value for the field", "the agent said error: unexpected argument 'x'",
                "see usage: codex", "unexpected argument"):
        assert not run.USAGE_RE.search(bad), bad


def test_usage_error_slow_run_with_small_stream_is_still_infra(tmp_path, monkeypatch, ctx):
    # F3: no wall-time gate; the size of the stream decides, however long the run took
    _fake_homes(tmp_path, monkeypatch)
    rec_ = _stub_run_one(tmp_path, monkeypatch, "codex-sol", {**ctx, "secrets": {}},
                         script=f"sleep 2; printf \"{USAGE_ERR}\"; exit 2", verify_cmd=FAILING)
    assert not hasattr(run, "USAGE_MAX_SECS")
    assert rec_["infra_signature"] == "harness_usage"


def test_usage_error_in_a_large_stream_or_prose_or_ok_exit_stays_a_task_fail(tmp_path, monkeypatch, ctx):
    _fake_homes(tmp_path, monkeypatch)
    c = {**ctx, "secrets": {}}
    big = _stub_run_one(tmp_path, monkeypatch, "codex-sol", c, verify_cmd=FAILING,
                        script="head -c 5000 /dev/zero | tr '\\0' x; echo; "
                               f"printf \"{USAGE_ERR}\"; exit 2")
    assert "infra_signature" not in big
    prose = _stub_run_one(tmp_path, monkeypatch, "codex-sol", c, verify_cmd=FAILING,
                          script="echo 'the agent hit an invalid value for x mid line'; exit 2")
    assert "infra_signature" not in prose
    ok = _stub_run_one(tmp_path, monkeypatch, "codex-sol", c, script="exit 2", verify_cmd=FAILING)
    assert "infra_signature" not in ok
    zero = _stub_run_one(tmp_path, monkeypatch, "codex-sol", c, verify_cmd=FAILING,
                         script=f"printf \"{USAGE_ERR}\"; exit 0")
    assert "infra_signature" not in zero


def test_usage_signature_with_verify_exit0_is_not_infra(tmp_path, monkeypatch, ctx):
    _fake_homes(tmp_path, monkeypatch)
    r = _stub_run_one(tmp_path, monkeypatch, "codex-sol", {**ctx, "secrets": {}},
                      script=f"printf \"{USAGE_ERR}\"; exit 2")  # a.txt exists: verify passes
    assert r["verify"] == "exit0" and "infra_signature" not in r and "error" not in r


def test_usage_signature_with_a_change_and_no_allowed_edits_is_not_infra(tmp_path, monkeypatch, ctx):
    _fake_homes(tmp_path, monkeypatch)
    r = _stub_run_one(tmp_path, monkeypatch, "codex-sol", {**ctx, "secrets": {}}, verify_cmd=FAILING,
                      script=f"echo y > new.txt; printf \"{USAGE_ERR}\"; exit 2")
    assert "infra_signature" not in r and r["passed"] is False


def test_usage_signature_with_only_exempt_changes_is_still_infra(tmp_path, monkeypatch, ctx):
    _fake_homes(tmp_path, monkeypatch)
    r = _stub_run_one(tmp_path, monkeypatch, "codex-sol", {**ctx, "secrets": {}}, verify_cmd=FAILING,
                      script=f"mkdir -p .codex && echo y > .codex/s; printf \"{USAGE_ERR}\"; exit 2")
    assert r["infra_signature"] == "harness_usage"


def _usage_scoped(tmp_path, monkeypatch, ctx, arm, script):
    _fake_homes(tmp_path, monkeypatch)
    return _stub_run_one(tmp_path, monkeypatch, arm, {**ctx, "secrets": {}}, verify_cmd=FAILING,
                         script=script, allowed_edits=["a.txt"])


def test_usage_run_that_changed_a_file_outside_allowed_edits_is_a_counted_fail(tmp_path, monkeypatch, ctx):
    r = _usage_scoped(tmp_path, monkeypatch, ctx, "codex-sol",
                      f"echo y > other.txt; printf \"{USAGE_ERR}\"; exit 2")
    assert r["verify"].startswith("SCOPE_VIOLATION") and r["passed"] is False
    assert "infra_signature" not in r and "error" not in r
    assert not report._excluded(r | {"task_id": "t1"})


def test_usage_run_with_an_unreadable_path_is_a_counted_fail(tmp_path, monkeypatch, ctx):
    if os.geteuid() == 0:
        pytest.skip("root reads everything")
    r = _usage_scoped(tmp_path, monkeypatch, ctx, "codex-sol",
                      f"echo y > locked.txt; chmod 000 locked.txt; printf \"{USAGE_ERR}\"; exit 2")
    assert r["verify"].startswith("UNREADABLE_AFTER_RUN") and "infra_signature" not in r


def test_auth_signature_with_a_scope_violation_is_a_counted_fail(tmp_path, monkeypatch, ctx):
    r = _usage_scoped(tmp_path, monkeypatch, ctx, "codex-sol",
                      "echo y > other.txt; echo 'error: 401 unauthorized'; exit 1")
    assert r["verify"].startswith("SCOPE_VIOLATION") and r["passed"] is False
    assert "infra_signature" not in r and "error" not in r


def test_usage_error_with_edits_stays_a_task_fail(tmp_path, monkeypatch, ctx):
    _fake_homes(tmp_path, monkeypatch)
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    monkeypatch.setitem(run.HARNESSES, "codex-sol",
                        lambda p, c: ["sh", "-c", f"echo y > a.txt; printf \"{USAGE_ERR}\"; exit 2"])
    fx = tmp_path / "fx"
    (fx / "f").mkdir(parents=True)
    (fx / "f" / "a.txt").write_text("x")
    task = {"id": "t1", "prompt": "p", "fixture": "f", "verify_cmd": FAILING,
            "timeout_secs": 77, "allowed_edits": ["a.txt"]}
    r = run.run_one(task, "codex-sol", fx, {**ctx, "secrets": {}})
    assert r.get("edit_diff") and "infra_signature" not in r


def test_one_usage_error_stops_the_arm(tmp_path, monkeypatch, capsys):
    _fake_homes(tmp_path, monkeypatch)
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    monkeypatch.setattr(run, "harness_identity", lambda b: {"harness_version": "v"})
    seen = []

    def fake(task, harness, root, ctx):
        seen.append((harness, ctx["rep"]))
        bad = harness == "codex-sol"
        return {"task_id": "t1", "harness": harness, "rep": ctx["rep"], "passed": False,
                **({"infra_signature": "harness_usage", "error": "infra_error:harness_usage"}
                   if bad else {})}
    monkeypatch.setattr(run, "run_one", fake)
    # B43 (#1061 S4): the stopped arm has no counted run and the plan is cut short: exit 5, rows stay
    with pytest.raises(SystemExit) as e:
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "codex-sol,dummy", "--reps", "5",
                 "--max-runs", "20", "--out", str(tmp_path / "o.jsonl"))
    assert e.value.code == run.EXIT_CAMPAIGN_INCOMPLETE == 5
    assert "no run was counted for codex-sol" in capsys.readouterr().err
    assert [r for h, r in seen if h == "codex-sol"] == [1]
    assert [r for h, r in seen if h == "dummy"] == [1, 2, 3, 4, 5]


def test_report_default_arms_fall_back_to_the_paired_arms_present(tmp_path, monkeypatch, capsys):
    recs = [rec_for_report(a, r, True) for a in ("codex-sol", "chela-codex") for r in (1, 2)]
    _main_exit(tmp_path, monkeypatch, recs)
    out = capsys.readouterr().out
    assert "chela-codex" in out and "codex-sol" in out
    assert out.index("| task | chela-codex | codex-sol |") >= 0  # PAIRED order, not file order
    only = [rec_for_report("codex-sol", r, True) for r in (1, 2)]
    _main_exit(tmp_path, monkeypatch, only)
    assert "codex-sol" in capsys.readouterr().out


def test_report_no_matching_record_never_exits_zero(tmp_path, monkeypatch):
    recs = [rec_for_report("codex", 1, True), rec_for_report("codex-sol", 1, True)]
    code = _main_exit(tmp_path, monkeypatch, recs)  # default arms; codex is not a paired arm
    assert code not in (0, None) and "no record matches" in str(code)
    code = _main_exit(tmp_path, monkeypatch, [rec_for_report("codex-sol", 1, True)],
                      "--arms", "claude-code")
    assert code not in (0, None) and "--arms chela-codex,codex-sol" in str(code)


@pytest.mark.parametrize("arm", ["chela-native", "chela-codex"])
@pytest.mark.parametrize("bare", [".sandbox-root", ".sandbox-home", ".sandbox-tmp"])
def test_report_does_not_weaken_a_bare_arm_state_dir(arm, bare):
    r = rec(arm, 1, True, scope_exempt_changes=[bare], scope_exempt_count=1)
    assert [f for f in report.flags(r) if f.startswith("scope_exempt_changes")] == []
    r = rec(arm, 1, True, scope_exempt_changes=[bare + "x"], scope_exempt_count=1)
    assert "scope_exempt_changes=1" in report.flags(r)


def test_bare_state_dir_helper_is_shared_by_run_and_report():
    from scope_exempt import is_bare_state_dir
    assert is_bare_state_dir(".sandbox-root", run.arm_prefixes("chela-codex"))
    assert not is_bare_state_dir(".sandbox-root", run.arm_prefixes("codex-sol"))
    assert not is_bare_state_dir(".sandbox-rootx", run.arm_prefixes("chela-codex"))
    assert not is_bare_state_dir(".sandbox-root", ())


def test_report_says_which_arms_it_chose_on_the_paired_fallback(tmp_path, monkeypatch, capsys):
    recs = [rec_for_report(a, r, True) for a in ("codex-sol", "chela-codex") for r in (1, 2)]
    _main_exit(tmp_path, monkeypatch, recs)
    cap = capsys.readouterr()
    assert "arms chosen: chela-codex,codex-sol (no default arm present)" in cap.err
    assert "WARNING" not in cap.out
    fair = [rec("claude-code", 1, True)]
    _main_exit(tmp_path, monkeypatch, fair)
    assert "arms chosen" not in capsys.readouterr().err


def test_report_warns_when_only_one_paired_arm_has_records(tmp_path, monkeypatch, capsys):
    only = [rec_for_report("codex-sol", r, True) for r in (1, 2)]
    code = _main_exit(tmp_path, monkeypatch, only)
    cap = capsys.readouterr()
    assert code == report.EXIT_WARNINGS
    assert "arms chosen: codex-sol" in cap.err
    assert "WARNING: only codex-sol has records; no records for chela-codex" in cap.out


def test_stop_counts_come_from_infra_stop_after(tmp_path, monkeypatch):
    # two auth records stop the arm (INFRA_STOP_AFTER["auth"]); a usage record stops it at once
    assert run.INFRA_STOP_AFTER == {"auth": run.AUTH_STOP_AFTER, "harness_usage": 1}
    monkeypatch.setitem(run.INFRA_STOP_AFTER, "auth", 3)
    _fake_homes(tmp_path, monkeypatch)
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    monkeypatch.setattr(run, "harness_identity", lambda b: {"harness_version": "v"})
    seen = []

    def fake(task, harness, root, ctx):
        seen.append(ctx["rep"])
        return {"task_id": "t1", "harness": harness, "rep": ctx["rep"], "passed": False,
                "infra_signature": "auth", "error": "infra_error:auth"}
    monkeypatch.setattr(run, "run_one", fake)
    with pytest.raises(SystemExit, match="no run was counted"):
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "codex-sol", "--reps", "6",
                 "--max-runs", "20", "--out", str(tmp_path / "o.jsonl"))
    assert seen == [1, 2, 3]
