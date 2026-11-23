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
    recs = [json.loads(line) for line in out.read_text().splitlines()]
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
    first, second = [json.loads(line) for line in out.read_text().splitlines()]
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
                                         ("chela-glm", [0, 1, 0])) for rep, p in enumerate(ps, 1)]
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
