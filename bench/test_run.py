"""Tests for bench/run.py, bench/report.py and bench/validate_stream.py (chela#766 PR-2).

pytest, no network, no real harness: real arms are exercised through their argv/env builders
and a shell stand-in. Run: python3 -m pytest bench/test_run.py
"""
import json
import os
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
# The fairness gate is chela#777; until then multi-arm reports need --allow-unfair.

ARMS3 = ["claude-code", "chela-native", "chela-glm"]
TOK = {"input": 1, "output": 1, "cache_read": 2, "cache_creation": 1}


def rec(arm, rep, passed, task="t1", **extra):
    """A counted record, shaped like run_one's output for a real arm."""
    return {"task_id": task, "harness": arm, "rep": rep, "passed": passed, "wall_secs": 10.0 * rep,
            "cost_usd": 0.1, "tokens": dict(TOK), **extra}


def render_recs(tmp_path, recs, arms=ARMS3, allow_unfair=True):
    f = tmp_path / "r.jsonl"
    f.write_text("\n".join(json.dumps(r) for r in recs))
    return report.render(report.load([f]), arms, allow_unfair)


def test_multi_arm_report_stops_without_allow_unfair(tmp_path, monkeypatch):
    recs = [rec(a, 1, True) for a in ARMS3]
    with pytest.raises(SystemExit) as e:
        render_recs(tmp_path, recs, allow_unfair=False)
    assert "chela#777" in str(e.value.code) and "--allow-unfair" in str(e.value.code)
    f = tmp_path / "r.jsonl"
    monkeypatch.setattr(sys, "argv", ["report.py", str(f)])  # default --arms is three arms
    with pytest.raises(SystemExit) as e:
        report.main()
    assert e.value.code not in (0, None)
    for arms in (ARMS3[:2], ["claude-code", "dummy"]):
        with pytest.raises(SystemExit):
            render_recs(tmp_path, recs, arms, allow_unfair=False)


def test_every_report_starts_with_the_unverified_banner(tmp_path):
    one = render_recs(tmp_path, [rec("claude-code", 1, True)], ["claude-code"], allow_unfair=False)
    many = render_recs(tmp_path, [rec(a, 1, True) for a in ARMS3])
    for md in (one, many):
        assert md.splitlines()[2] == report.BANNER
        assert "Do not publish" in report.BANNER and "chela#777" in report.BANNER
    assert "## Paired deltas per task (unverified, chela#777)" in many


def test_report_counts_passes_and_paired_deltas(tmp_path):
    recs = [rec(a, rep, p) for a, ps in (("claude-code", [1, 1, 1]), ("chela-native", [1, 0, 0]),
                                         ("chela-glm", [0, 1, 0])) for rep, p in enumerate(map(bool, ps), 1)]
    md = render_recs(tmp_path, recs)
    assert "| t1 | 3/3 | 1/3 | 1/3 |" in md
    assert "| t1 | +66.7 (n=3) | +0.0 (n=3) |" in md
    assert "these deltas pair 3 rep(s) per task" in md
    assert "## Runs excluded from counts: 0" in md
    assert "| claude-code | 3/3 | 0 | 20.0 | 30.0 | 3 | 3 | 6 | 3 | 50.0 | 0.3000 | 0 |" in md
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
    gone = [{**rec("claude-code", 1, True), "tokens": None, "metrics_missing": True}]
    del gone[0]["cost_usd"]
    md = render_recs(tmp_path, gone, ["claude-code"])
    # no run reported a cost or tokens: "-", never 0
    assert "| claude-code | 1/1 | 0 | 10.0 | 10.0 | - | - | - | - | - | - | 1 |" in md


def test_report_refuses_duplicates_bad_lines_and_unmatched_arms(tmp_path, monkeypatch):
    with pytest.raises(SystemExit) as e:
        render_recs(tmp_path, [rec("claude-code", 1, True), rec("claude-code", 1, False)])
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
                                   "./.sandbox-tmp"])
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


def test_report_load_accepts_missing_fields_and_int_task_ids(tmp_path):
    r = {"task_id": 7, "harness": "claude-code", "rep": 1, "passed": False, "tokens": None}
    md = render_recs(tmp_path, [r, rec("claude-code", 1, True, task="b1")], ["claude-code"],
                     allow_unfair=False)
    assert "| 7 |" in md and "| b1 |" in md
    r2 = dict(r)
    del r2["task_id"]
    with pytest.raises(SystemExit) as e:
        render_recs(tmp_path, [r2], ["claude-code"], allow_unfair=False)
    assert "'task_id'" in str(e.value.code)


def test_report_warns_and_exits_when_an_arm_has_no_counted_run(tmp_path, monkeypatch, capsys):
    recs = [rec("claude-code", 1, True),
            {"task_id": "t1", "harness": "chela-native", "rep": 1, "error": "boom", "passed": False}]
    md = render_recs(tmp_path, recs, ARMS3[:2])
    assert "WARNING: chela-native has no counted run (1 excluded)" in md
    f = tmp_path / "r.jsonl"
    monkeypatch.setattr(sys, "argv", ["report.py", str(f), "--arms", "claude-code,chela-native",
                                      "--allow-unfair"])
    with pytest.raises(SystemExit) as e:
        report.main()
    assert "chela-native" in str(e.value.code)
    assert "WARNING: chela-native" in capsys.readouterr().out  # printed before the exit


def test_report_escapes_markdown_in_record_text(tmp_path):
    bad = {"task_id": "t1|x\n# H", "harness": "claude-code", "rep": 1, "passed": False,
           "error": "error:a|b\n## injected <img>"}
    md = render_recs(tmp_path, [rec("claude-code", 2, True), bad], ["claude-code"], allow_unfair=False)
    assert "\n## injected" not in md and "\n# H" not in md and "<img>" not in md
    assert "a\\|b" in md and "t1\\|x" in md


def test_report_excluded_list_is_limited_to_arms(tmp_path):
    recs = [rec("claude-code", 1, True),
            {"task_id": "t1", "harness": "codex", "rep": 1, "error": "boom", "passed": False},
            {"task_id": "t1", "harness": "claude-code", "rep": 2, "skipped": "load", "passed": False}]
    md = render_recs(tmp_path, recs, ["claude-code"], allow_unfair=False)
    assert "## Runs excluded from counts: 1" in md and "codex / rep" not in md
    assert "## Runs of arms not in --arms: 1 (codex)" in md


def test_report_deltas_cover_every_arm_with_named_labels(tmp_path):
    arms4 = ["claude-code", "claude-code-glm", "chela-glm", "chela-native"]
    md = render_recs(tmp_path, [rec(a, 1, True) for a in arms4], arms4)
    head = next(ln for ln in md.splitlines() if ln.startswith("| task | claude-code −"))
    assert head.count("−") == 3
    assert "claude-code − claude-code-glm (model gap, pp)" in head
    assert "claude-code-glm − chela-glm (harness gap, pp)" in head
    assert "chela-glm − chela-native (pp)" in head  # no positional label for an unknown pair
    md = render_recs(tmp_path, [rec(a, 1, True) for a in ("chela-glm", "claude-code")],
                     ["chela-glm", "claude-code"])
    assert "chela-glm − claude-code (pp)" in md and "harness gap" not in md


def test_report_marks_partial_wall_stats(tmp_path):
    r2 = rec("claude-code", 2, True)
    del r2["wall_secs"]
    md = render_recs(tmp_path, [rec("claude-code", 1, True), r2], ["claude-code"], allow_unfair=False)
    assert "| 10.0 (1 of 2 runs) | 10.0 (1 of 2 runs) |" in md


def test_report_flags_missing_or_short_trailer(tmp_path):
    f = tmp_path / "r.jsonl"
    end = {"campaign_end": True, "planned": 3, "attempted": 1, "counted": 1, "skipped": 0,
           "errored": 0, "complete": False}
    for body, expect in ((None, "no campaign_end trailer"), (end, "1 of 3 planned runs"),
                         ({**end, "attempted": 3, "complete": True}, None)):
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
    md = report.render(report.load([f]), ["claude-code"])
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


# QA r1 #3: every committed results file that loaded at base still loads; no rep, no pairing.
RESULTS = sorted((Path(__file__).resolve().parent / "results").rglob("*.jsonl"))


@pytest.mark.parametrize("path", RESULTS, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_every_committed_results_file_loads(path):
    recs = report.load([path], [])
    assert recs
    arms = sorted({r["harness"] for r in recs})
    if path.name == "phase1-infra-rerun.jsonl":  # holds a re-run of one rep; refused at base too
        with pytest.raises(SystemExit, match="duplicate record"):
            report.render(recs, arms, allow_unfair=True)
        return
    report.render(recs, arms, allow_unfair=True)


def test_legacy_records_without_rep_are_counted_but_never_paired(tmp_path):
    recs = [{"task_id": "t1", "harness": a, "passed": True} for a in ARMS3[:2]]
    md = render_recs(tmp_path, recs, ARMS3[:2])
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
    md = render_recs(tmp_path, [bad], ["claude-code"], allow_unfair=False)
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
    md = report.render(report.load([f]), ["claude-code"])
    row = next(ln for ln in md.splitlines() if ln.startswith("| claude-code |"))
    assert row.endswith("| 0.2500 |")  # excluded cost, kept in the totals table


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
    md = report.render(report.load([out]), ["claude-code"], allow_unfair=True)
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
    assert KEY[:5] not in text and "<reda" in text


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
