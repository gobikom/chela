"""Offline API-key pair and cost-cap regressions. No real CLI or network."""
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import report
import run
from test_run import CHELA_END, ctx, rec_for_report, run_main, sandbox_on, write_task  # noqa: F401


ARMS = ("chela-openai", "codex-openai")
FAKE_KEY = "made-up-openai-key-for-n24"
HOST_ALIAS = "unrelated-fake-codex-key-for-n24"
REAL_RUN_ONE = run.run_one


@pytest.fixture
def campaign(tmp_path, monkeypatch, ctx):
    task = write_task(tmp_path, "t1")
    out = tmp_path / "out.jsonl"
    monkeypatch.setenv("OPENAI_API_KEY", FAKE_KEY)
    monkeypatch.setenv("CODEX_API_KEY", HOST_ALIAS)
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    monkeypatch.setattr(run, "read_load1", lambda: 0.1)
    monkeypatch.setattr(run, "harness_identity", lambda _: ctx["identity"])
    monkeypatch.setattr(run, "stage_auth", lambda *_: pytest.fail("must not stage OAuth"))
    monkeypatch.setattr(run, "paired_preflight", lambda *_: pytest.fail("must not read OAuth"))
    monkeypatch.setattr(run, "run_one", lambda *_: pytest.fail("must not start a run"))
    Path(ctx["chela_bin"]).chmod(0o700)

    def drive(*opts, arms="dummy", reps=1):
        run_main(monkeypatch, "--tasks", str(task), "--out", str(out), "--harness", arms,
                 "--chela-bin", ctx["chela_bin"], "--nice", "0", "--reps", str(reps),
                 "--max-runs", str(reps * len(arms.split(","))), *opts)

    return drive, out


def test_insufficient_headroom_before_first_run(campaign):
    drive, out = campaign
    with pytest.raises(SystemExit) as e:
        drive("--max-cost-usd", "0.59")
    assert e.value.code == 5
    assert [json.loads(line) for line in out.read_text().splitlines()] == [
        {"campaign_end": True, "planned": 1, "attempted": 0, "counted": 0, "skipped": 0,
         "errored": 0, "complete": False, "stopped": "cost_cap", "spent_usd": 0}]
    notes = []
    assert report.load([out], notes) == []
    assert "cost_cap" in notes[0]


@pytest.mark.parametrize("flag", ["--max-cost-usd", "--run-reserve-usd"])
@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf"])
def test_invalid_amount_refused(campaign, flag, value):
    drive, out = campaign
    with pytest.raises(SystemExit, match=f"{flag} must be finite and > 0"):
        drive(f"{flag}={value}")
    assert not out.exists()


@pytest.mark.parametrize("arm", ARMS)
def test_key_arms_require_cap_and_sandbox(campaign, arm):
    drive, out = campaign
    with pytest.raises(SystemExit, match="--max-cost-usd is required"):
        drive(arms=arm)
    with pytest.raises(SystemExit, match="--no-sandbox is refused"):
        drive("--max-cost-usd", "1", "--no-sandbox", arms=arm)
    assert not out.exists()


@pytest.mark.parametrize("other", ["codex-sol", "chela-native"])
def test_key_campaign_must_be_separate(campaign, other):
    drive, out = campaign
    with pytest.raises(SystemExit, match="separately"):
        drive("--max-cost-usd", "1", arms=f"chela-openai,{other}")
    assert not out.exists()


@pytest.mark.parametrize("costs,cap,reserve,attempted,spent,stop,charges", [
    ([{"cost_usd": .1, "subagent_cost_usd": .1}] * 4, "0.8", "0.6", 2, .4, "cost_cap", []),
    ([{"cost_usd": .7}] * 4, "1.35", "0.6", 1, .7, "cost_cap", []),
    ([{"cost_usd": .8}] * 4, "0.6", "0.6", 1, .8, "cost_cap", []),
    ([{"cost_usd": .1}, {}, {"cost_usd": .1}], "2", "0.4", 2, .5, "unknown_cost", [.4]),
    ([{"timed_out": True, "cost_usd": .01}, {"cost_usd": .1}], "5", "0.6", 1, .6, "unknown_cost", [.6]),
    ([{"cost_usd": .1}, {"harness_exit_code": 1, "cost_usd": .01}], "2", "0.4", 2, .5, None, [.4]),
], ids=["mid-with-helpers-and-equality", "raised-reserve", "can-overshoot", "unknown-mid", "timeout-first",
        "unknown-last"])
def test_cost_schedule(campaign, monkeypatch, costs, cap, reserve, attempted, spent, stop, charges):
    drive, out = campaign
    called = []

    def fake(task, arm, root, context):
        called.append(context["rep"])
        return {"task_id": task["id"], "harness": arm, "rep": context["rep"], "passed": False,
                "harness_started": True, **costs[context["rep"] - 1]}

    monkeypatch.setattr(run, "run_one", fake)
    args = ("--max-cost-usd", cap, "--run-reserve-usd", reserve)
    if stop:
        with pytest.raises(SystemExit) as e:
            drive(*args, reps=len(costs))
        assert e.value.code == 5
    else:
        drive(*args, reps=len(costs))
    assert called == list(range(1, attempted + 1))
    records = report.load([out])
    trailer = json.loads(out.read_text().splitlines()[-1])
    assert trailer["attempted"] == attempted and trailer.get("stopped") == stop
    assert trailer["spent_usd"] == spent
    assert [r["cost_reserve_charged_usd"] for r in records if "cost_reserve_charged_usd" in r] == charges


@pytest.mark.parametrize("cost,cell", [
    ({"cost_usd": .25, "usage_missing_calls": 1, "cost_reserve_charged_usd": .6}, "0.2500*"),
    ({"cost_usd": None, "subagent_cost_usd": .25, "cost_reserve_charged_usd": .6}, "0.2500*"),
    ({"cost_usd": None, "cost_reserve_charged_usd": .6}, "-*"), ({"cost_usd": None}, "-"),
    ({"cost_usd": .25}, "0.2500")])
def test_partial_cost_of_an_excluded_run_is_marked(cost, cell):
    late = rec_for_report(ARMS[0], 1, False, error="infra_error:auth", infra_signature="auth", **cost)
    full = rec_for_report(ARMS[0], 2, True, cost_usd=.2)
    text = report.render([late, full], [ARMS[0]], allow_mixed=True)
    row = next(ln for ln in text.splitlines() if ln.startswith(f"| {ARMS[0]} | 1/1"))
    assert row.endswith(f"| {cell} |"), row
    lost = rec_for_report(ARMS[0], 3, False, error="infra_error:auth", infra_signature="auth",
                          cost_usd=None, cost_reserve_charged_usd=.6)
    text = report.render([late, lost, full], [ARMS[0]], allow_mixed=True)
    row = next(ln for ln in text.splitlines() if ln.startswith(f"| {ARMS[0]} | 1/1"))
    assert row.endswith("-* |" if cell.startswith("-") else "| 0.2500* |"), row


def test_stderr_still_open_at_the_join_limit_is_incomplete_even_if_the_reader_then_ends(monkeypatch):
    monkeypatch.setattr(run, "STDERR_JOIN_SECS", .05)

    class Late(run._StderrReader):
        def _read(self):  # the line comes only after the reader was told to stop, and is dropped
            while not self._stop_now:
                time.sleep(.005)
            return b"provider warning: cut"

        def is_alive(self):  # asked after the stop, the thread is already gone
            if self._stop_now:
                threading.Thread.join(self)
            return super().is_alive()

    r, w = os.pipe()
    os.close(w)
    reader = Late(os.fdopen(r, "rb"), 100)
    reader.start()
    assert reader.collect() == (b"", False, True)


@pytest.mark.parametrize("inp,cached,output,dollars", [
    (100_000, 40_000, 5_000, .102),
    (272_000, 72_000, 10_000, .3036),
    (272_001, 72_001, 10_000, .5822001),
    (10, 11, 1, None),
    (0, 0, 1, None),
])
def test_codex_cost_arithmetic(inp, cached, output, dollars):
    usage = {"input_tokens": inp, "cached_input_tokens": cached, "output_tokens": output}
    assert run.codex_cost_estimate(usage) == (pytest.approx(dollars) if dollars is not None else None), usage


def test_new_argv_and_writable_codex_home_without_login(ctx, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "operator-codex"))
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    env = {"OPENAI_API_KEY": FAKE_KEY, "CODEX_API_KEY": HOST_ALIAS}
    chela, ce = run.build_run_cmd(ARMS[0], "P", tmp_path / "work", ctx, env)
    codex, co = run.build_run_cmd(ARMS[1], "P", tmp_path / "work", ctx, env)
    assert chela[-9:] == [ctx["chela_bin"], "-p", "P", "--output-format", "stream-json", "--model",
                          "gpt-6.1-terra", "--policy", "allow-all"]
    assert codex[-11:] == ["codex", "exec", "--json", "-m", "gpt-6.1-terra", "-s", "workspace-write",
                          "--web-search", "disabled", "--skip-git-repo-check", "P"]
    assert chela[0] == codex[0] == "bwrap"
    assert ce["OPENAI_API_KEY"] == co["CODEX_API_KEY"] == FAKE_KEY
    assert "CODEX_API_KEY" not in ce and "OPENAI_API_KEY" not in co
    assert ce["CHELA_MAX_ITERATIONS"] == "80" and "CHELA_MAX_ITERATIONS" not in co
    home_dir = codex.index("--dir")
    assert codex[home_dir + 1] == co["CODEX_HOME"]
    tmpfs = next(i for i in range(len(codex)) if codex[i:i + 2] == ["--tmpfs", "/tmp"])
    assert tmpfs < home_dir and co["CODEX_HOME"].startswith("/tmp/")
    assert str(tmp_path / ".codex") not in codex and str(tmp_path / "operator-codex") not in codex
    assert env["CODEX_API_KEY"] == HOST_ALIAS
    assert run.arm_prefixes("chela-openai") == run.arm_prefixes("chela-codex")
    assert not run.arm_prefixes("codex-openai")  # its state is outside the fixture


@pytest.mark.parametrize("arm,child_var", [(ARMS[0], "OPENAI_API_KEY"), (ARMS[1], "CODEX_API_KEY")])
def test_key_redacted_through_real_driver_and_fake_child(campaign, monkeypatch, capsys, arm, child_var):
    drive, out = campaign
    events = ([CHELA_END] if arm == ARMS[0] else
              [{"type": "turn.started"}, {"type": "turn.completed", "usage": {
                  "input_tokens": 100, "cached_input_tokens": 40, "output_tokens": 5}}])
    shell = ("printf '%s\\n' " + " ".join(f"'{json.dumps(ev)}'" for ev in events) + "; "
             f'printf "warning: %s\\n" "${child_var}" >&2')
    monkeypatch.setitem(run.HARNESSES, arm, lambda *_: ["sh", "-c", shell])
    monkeypatch.setattr(run, "sandbox_cmd", lambda argv, *_a, **_kw: argv)

    def check(task, harness, root, context):
        argv, env = run.build_run_cmd(harness, task["prompt"], root, context)
        assert context["secrets"][child_var] == env[child_var] == FAKE_KEY
        assert all(FAKE_KEY not in arg and HOST_ALIAS not in arg for arg in argv)
        return REAL_RUN_ONE(task, harness, root, context)

    monkeypatch.setattr(run, "run_one", check)
    drive("--max-cost-usd", "1", arms=arm)
    stdout, stderr = capsys.readouterr()
    assert all(key not in stdout + stderr + out.read_text() for key in (FAKE_KEY, HOST_ALIAS))
    record, trailer = [json.loads(line) for line in out.read_text().splitlines()]
    assert record["model"] == "gpt-6.1-terra" and not record.get("auth_writeback")
    assert "<redacted>" in str(record["stderr_warning_samples"])
    if arm == ARMS[1]:
        assert "cost_usd" not in record and record["turn_cap"] is None
        assert record["cost_estimated_usd"] == pytest.approx(.000102)
        assert trailer["spent_usd"] == .6  # the least charge
    else:
        assert record["cost_usd"] == .09 and record["turn_cap"] == 80


@pytest.mark.parametrize("arm", ARMS)
@pytest.mark.parametrize("var,value", [("OPENAI_API_KEY", FAKE_KEY), ("CODEX_API_KEY", HOST_ALIAS)])
def test_key_redacted_from_exceptions_and_argparse(campaign, monkeypatch, capsys, arm, var, value):
    drive, out = campaign
    monkeypatch.setenv(var, value)
    with pytest.raises(SystemExit) as e:
        drive("--max-cost-usd", "2", "--" + value, arms=arm)
    assert e.value.code == 2

    def crash(*_):
        raise RuntimeError(value)

    monkeypatch.setattr(run, "run_one", crash)
    with pytest.raises(SystemExit):
        drive("--max-cost-usd", "2", arms=arm)
    stdout, stderr = capsys.readouterr()
    assert all(key not in stdout + stderr + out.read_text() for key in (FAKE_KEY, HOST_ALIAS))
    assert "<redacted>" in stderr and "<redacted>" in out.read_text()


@pytest.mark.parametrize("arm,reported,charge", [
    (ARMS[0], {"cost_usd": 4.0, "subagent_cost_usd": .8}, 4.8),
    (ARMS[0], {"subagent_cost_usd": 4.8}, 4.8),
    (ARMS[1], {"codex_usage": {"input_tokens": 1_000_000, "cached_input_tokens": 0,
                               "output_tokens": 300_000}}, 4.75),
])
def test_incomplete_run_charges_reported_spend(campaign, monkeypatch, arm, reported, charge):
    drive, out = campaign

    def fake(task, harness, root, context):
        return {"task_id": task["id"], "harness": harness, "rep": context["rep"], "passed": False,
                "harness_started": True, "harness_exit_code": 1,
                **reported}

    monkeypatch.setattr(run, "run_one", fake)
    with pytest.raises(SystemExit) as e:
        drive("--max-cost-usd", "6", arms=arm, reps=3)
    assert e.value.code == 5
    first, trailer = map(json.loads, out.read_text().splitlines())
    assert first["cost_reserve_charged_usd"] == charge, first["cost_reserve_charged_usd"]
    assert "cost_estimated_usd" not in first  # failed Codex usage is priced only for the charge
    assert trailer["spent_usd"] == charge and trailer["stopped"] == "unknown_cost"


@pytest.mark.parametrize("helper_cost,spent", [(.5, .6), (.7, .79)])
def test_helper_cost_counts_when_a_key_matches_an_event_name(campaign, monkeypatch, helper_cost, spent):
    drive, out = campaign
    monkeypatch.setenv("CODEX_API_KEY", "made-up-host-key-subage")  # its end is the start of the type
    events = [{"type": "subagent_start", "call_id": "a"},
              {"type": "subagent_end", "call_id": "a", "cost_usd": helper_cost}, CHELA_END]
    shell = "printf '%s\\n' " + " ".join(f"'{json.dumps(ev)}'" for ev in events)
    monkeypatch.setitem(run.HARNESSES, ARMS[0], lambda *_: ["sh", "-c", shell])
    monkeypatch.setattr(run, "sandbox_cmd", lambda argv, *_a, **_kw: argv)
    monkeypatch.setattr(run, "run_one", REAL_RUN_ONE)
    with pytest.raises(SystemExit) as e:  # a helper's cut-off stream shows only in its own log
        drive("--max-cost-usd", "5", arms=ARMS[0], reps=2)
    assert e.value.code == 5
    record, trailer = map(json.loads, out.read_text().splitlines())
    assert trailer["spent_usd"] == spent and trailer["stopped"] == "unknown_cost"
    counts = record["stream_event_counts"]
    assert set(counts.values()) == {1} and len(counts) == 3, counts
    assert "subagent_start" not in counts, counts  # the written label is redacted


@pytest.mark.parametrize("extra", [
    "printf '%s\n' '" + json.dumps({"type": "subagent_start", "call_id": "a"}) + "'; ",
    "printf '%s\n' '" + json.dumps({"type": "subagent_end", "call_id": "a", "cost_usd": .02}) + "'; ",
    "echo '[compact] trigger=auto' >&2; ", "echo '[x] provider warning: cut' >&2; ",
    "echo 'WARNING: provider cached_tokens Some(2) > prompt_tokens 1; clamped' >&2; ",
    "head -c 40000000 /dev/zero >&2; ", "", "echo '[chela] a plain note' >&2; ",
    "printf '%s\n' '" + json.dumps({"type": "turn_retry", "attempt": 1, "max": 2}) + "'; ",
    "echo 'chela: WARNING tool call running WITHOUT filesystem confinement' >&2; ",
], ids=["helper-start", "helper-end", "compaction", "provider-warning", "usage-warning", "long-stderr", "clean",
        "note", "retry-event", "plain-warning"])
def test_each_sign_of_unseen_chela_spend_stops_alone(campaign, monkeypatch, extra):
    drive, out = campaign
    shell = extra + "printf '%s\n' '" + json.dumps(CHELA_END) + "'"
    monkeypatch.setitem(run.HARNESSES, ARMS[0], lambda *_: ["sh", "-c", shell])
    monkeypatch.setattr(run, "sandbox_cmd", lambda argv, *_a, **_kw: argv)
    monkeypatch.setattr(run, "run_one", REAL_RUN_ONE)
    if extra == "" or "plain note" in extra or "confinement" in extra:
        drive("--max-cost-usd", "5", arms=ARMS[0], reps=2)
        assert json.loads(out.read_text().splitlines()[-1])["spent_usd"] == 1.2  # twice the least charge
        return
    with pytest.raises(SystemExit) as e:
        drive("--max-cost-usd", "5", arms=ARMS[0], reps=2)
    assert e.value.code == 5
    assert json.loads(out.read_text().splitlines()[-1])["stopped"] == "unknown_cost"


@pytest.mark.parametrize("extra,stops", [
    ("echo 'Reading prompt from stdin...' >&2; ", False),
    ("echo 'Reconnecting... 1/5' >&2; ", False),  # the least charge covers it
    ("head -c 40000000 /dev/zero >&2; ", True),
    ("printf '%s\n' '{\"type\": \"turn.started\"}'; ", True),
], ids=["note", "reconnect", "long-stderr", "turn-without-an-end"])
def test_each_sign_of_unseen_codex_spend_stops_alone(campaign, monkeypatch, extra, stops):
    drive, out = campaign
    usage = {"input_tokens": 100, "cached_input_tokens": 40, "output_tokens": 5}
    events = [{"type": "turn.started"}, {"type": "turn.completed", "usage": usage}]
    shell = "printf '%s\n' " + " ".join(f"'{json.dumps(ev)}'" for ev in events) + "; " + extra
    monkeypatch.setitem(run.HARNESSES, ARMS[1], lambda *_: ["sh", "-c", shell])
    monkeypatch.setattr(run, "sandbox_cmd", lambda argv, *_a, **_kw: argv)
    monkeypatch.setattr(run, "run_one", REAL_RUN_ONE)
    if stops:
        with pytest.raises(SystemExit) as e:
            drive("--max-cost-usd", "5", arms=ARMS[1], reps=2)
        assert e.value.code == 5
    else:
        drive("--max-cost-usd", "5", arms=ARMS[1], reps=2)
    trailer = json.loads(out.read_text().splitlines()[-1])
    assert (trailer["attempted"], trailer.get("stopped"), trailer["spent_usd"]) == (
        (1, "unknown_cost", .6) if stops else (2, None, 1.2))


@pytest.mark.parametrize("arm", ARMS)
def test_a_known_low_cost_is_charged_as_the_reserve_so_the_cap_bounds_the_runs(campaign, monkeypatch, arm):
    drive, out = campaign
    cost = {"cost_usd": .01, "usage_missing_calls": 0} if arm == ARMS[0] else {"cost_estimated_usd": .01}
    monkeypatch.setattr(run, "run_one", lambda task, harness, root, context: {
        "task_id": task["id"], "harness": harness, "rep": context["rep"], "passed": False,
        "harness_started": True, **cost})
    with pytest.raises(SystemExit) as e:
        drive("--max-cost-usd", "1.5", arms=arm, reps=3)
    assert e.value.code == 5
    trailer = json.loads(out.read_text().splitlines()[-1])
    assert (trailer["attempted"], trailer["spent_usd"], trailer["stopped"]) == (2, 1.2, "cost_cap")


@pytest.mark.parametrize("arm", ARMS)
def test_a_stderr_that_was_not_read_in_full_stops_alone(campaign, monkeypatch, arm):
    drive, out = campaign
    events = ([CHELA_END] if arm == ARMS[0] else [{"type": "turn.started"}, {
        "type": "turn.completed", "usage": {"input_tokens": 100, "cached_input_tokens": 40, "output_tokens": 5}}])
    shell = "printf '%s\n' " + " ".join(f"'{json.dumps(ev)}'" for ev in events)
    monkeypatch.setitem(run.HARNESSES, arm, lambda *_: ["sh", "-c", shell])
    monkeypatch.setattr(run, "sandbox_cmd", lambda argv, *_a, **_kw: argv)
    monkeypatch.setattr(run, "run_one", REAL_RUN_ONE)
    collect = run._StderrReader.collect
    monkeypatch.setattr(run._StderrReader, "collect", lambda self, *a, **k: (*collect(self, *a, **k)[:2], True))
    with pytest.raises(SystemExit) as e:
        drive("--max-cost-usd", "5", arms=arm, reps=2)
    assert e.value.code == 5
    assert json.loads(out.read_text().splitlines()[-1])["stopped"] == "unknown_cost"


@pytest.mark.parametrize("message", [
    "stream ended without finish_reason \u2014 response may be truncated", "a new warning"])
def test_chela_error_event_makes_the_cost_unknown(campaign, monkeypatch, message):
    drive, out = campaign
    events = [{"type": "error", "code": "provider_warning", "fatal": False, "message": message},
              CHELA_END]
    shell = "printf '%s\\n' " + " ".join(f"'{json.dumps(ev)}'" for ev in events)
    monkeypatch.setitem(run.HARNESSES, ARMS[0], lambda *_: ["sh", "-c", shell])
    monkeypatch.setattr(run, "sandbox_cmd", lambda argv, *_a, **_kw: argv)
    monkeypatch.setattr(run, "run_one", REAL_RUN_ONE)
    with pytest.raises(SystemExit) as e:
        drive("--max-cost-usd", "5", arms=ARMS[0], reps=2)
    assert e.value.code == 5
    record, trailer = map(json.loads, out.read_text().splitlines())
    assert record["cost_reserve_charged_usd"] == .6 and trailer["stopped"] == "unknown_cost"


def test_codex_token_only_run_is_priced(campaign, monkeypatch):
    drive, out = campaign
    usage = {"input_tokens": 1_000_000, "cached_input_tokens": 0, "output_tokens": 300_000}
    items = ["reasoning", "command_execution", "file_change", "todo_list", "agent_message"]
    events = [{"type": "thread.started", "thread_id": "t"}, {"type": "turn.started"},
              *({"type": "item.completed", "item": {"type": i}} for i in items),
              {"type": "turn.completed", "usage": usage}]
    shell = "printf '%s\\n' " + " ".join(f"'{json.dumps(ev)}'" for ev in events)
    monkeypatch.setitem(run.HARNESSES, ARMS[1], lambda *_: ["sh", "-c", shell])
    monkeypatch.setattr(run, "sandbox_cmd", lambda argv, *_a, **_kw: argv)
    monkeypatch.setattr(run, "run_one", REAL_RUN_ONE)
    drive("--max-cost-usd", "5", arms=ARMS[1])
    record, trailer = map(json.loads, out.read_text().splitlines())
    assert "cost_reserve_charged_usd" not in record and trailer["spent_usd"] == 4.75


@pytest.mark.parametrize("matched,counters", [
    (False, {}), (True, {}), (None, {}), (None, {"usage_missing_calls": "1"}),
    (None, {"unpriced_calls": None}), (None, None)])
def test_chela_cost_is_known_only_without_a_helper_and_with_plain_counters(campaign, monkeypatch,
                                                                         matched, counters):
    drive, out = campaign
    events = [{"type": "subagent_start", "call_id": "a"},
              {"type": "subagent_end", "call_id": "a" if matched else "b", "cost_usd": .02},
              {**CHELA_END, "usage": {**CHELA_END["usage"], **(counters or {})}}]
    if matched is None:  # no helper: only the counters decide
        del events[:2]
    if counters is None:  # an older chela without the counter
        events[-1]["usage"].pop("usage_missing_calls")
    shell = "printf '%s\\n' " + " ".join(f"'{json.dumps(ev)}'" for ev in events)
    monkeypatch.setitem(run.HARNESSES, ARMS[0], lambda *_: ["sh", "-c", shell])
    monkeypatch.setattr(run, "sandbox_cmd", lambda argv, *_a, **_kw: argv)
    monkeypatch.setattr(run, "run_one", REAL_RUN_ONE)
    drive("--max-cost-usd", "1", arms=ARMS[0])
    record, trailer = map(json.loads, out.read_text().splitlines())
    assert record.get("subagent_cost_missing", 0) == (1 if matched is False else 0), record.get("subagent_cost_missing")
    # a counter that is not a plain number leaves the cost unknown
    known = matched is None and counters == {}
    assert trailer["spent_usd"] == .6 and ("cost_reserve_charged_usd" in record) is not known


@pytest.mark.parametrize("error", [AssertionError, KeyboardInterrupt, RuntimeError])
def test_post_spawn_exception_reaps_and_charges(campaign, monkeypatch, error):
    drive, out = campaign
    actions = []

    class Child:
        pid = 1234
        stdout = type("Pipe", (), {"fileno": lambda self: 99})()

        def wait(self):
            actions.append("wait")

    def fail(*_):
        raise error("after spawn")

    monkeypatch.setattr(run, "run_one", REAL_RUN_ONE)
    monkeypatch.setattr(run.subprocess, "Popen", lambda *_a, **_kw: Child())
    monkeypatch.setattr(run.os, "set_blocking", fail)
    monkeypatch.setattr(run.os, "killpg", lambda pid, sig: actions.append((pid, sig)))
    monkeypatch.setattr(run, "_group_dead", lambda pid: True)
    with pytest.raises(SystemExit if error is RuntimeError else error) as e:
        drive("--max-cost-usd", "1", arms=ARMS[1])
    if error is RuntimeError:
        assert "no run was counted" in str(e.value)
    trailer = json.loads(out.read_text().splitlines()[-1])
    assert (trailer["spent_usd"], actions) == (
        .6, [(1234, signal.SIGKILL), "wait", (1234, signal.SIGKILL)]), (trailer["spent_usd"], actions)
    if error is not RuntimeError:
        assert trailer["attempted"] == 0 and trailer["error"] == error.__name__


def test_pre_spawn_failure_neither_charged_nor_stops(campaign, monkeypatch):
    drive, out = campaign
    monkeypatch.delenv("OPENAI_API_KEY")

    def fake(task, harness, root, context):
        if context["rep"] == 1:
            return REAL_RUN_ONE(task, harness, root, context)  # env_missing before spawning
        return {"task_id": task["id"], "harness": harness, "rep": context["rep"], "passed": False,
                "harness_started": True, "harness_exit_code": 1}

    monkeypatch.setattr(run, "run_one", fake)
    with pytest.raises(SystemExit) as e:
        drive("--max-cost-usd", "5", arms=ARMS[1], reps=4)
    assert e.value.code == 5
    rows = list(map(json.loads, out.read_text().splitlines()))
    assert rows[0]["error"] == "env_missing:OPENAI_API_KEY"
    assert "cost_reserve_charged_usd" not in rows[0], rows[0].get("cost_reserve_charged_usd")
    assert rows[-1]["attempted"] == 2 and rows[-1]["spent_usd"] == .6
    assert rows[-1]["stopped"] == "unknown_cost"


@pytest.mark.parametrize("costs,cap,spent,warning", [
    ([.8], "0.6", .8, "cost_cap"),
    ([.1, None], "5", .7, "unknown_cost"),
    ([.6, .1], "0.6", .6, None),  # a between-run stop is not a final-run warning
    ([.6], "0.6", .6, ""),
])
def test_last_run_cost_warning(campaign, monkeypatch, capsys, costs, cap, spent, warning):
    drive, out = campaign

    def fake(task, harness, root, context):
        return {"task_id": task["id"], "harness": harness, "rep": context["rep"], "passed": False,
                "harness_started": True, "cost_usd": costs[context["rep"] - 1]}

    monkeypatch.setattr(run, "run_one", fake)
    if warning is None:
        with pytest.raises(SystemExit) as e:
            drive("--max-cost-usd", cap, reps=len(costs))
        assert e.value.code == 5
    else:
        drive("--max-cost-usd", cap, reps=len(costs))
    trailer = json.loads(out.read_text().splitlines()[-1])
    assert trailer["spent_usd"] == spent
    assert trailer["complete"] is (warning is not None)
    assert trailer.get("stopped") == ("cost_cap" if warning is None else None)
    warnings = [line for line in capsys.readouterr().err.splitlines() if line.startswith("WARNING:")]
    assert len(warnings) == bool(warning), warnings
    if warning:
        assert warning in warnings[0]


def test_host_helpers_do_not_receive_paid_keys(tmp_path, monkeypatch, ctx):
    fixture = tmp_path / "fixture"
    (fixture / ".git").mkdir(parents=True)
    monkeypatch.setenv("OPENAI_API_KEY", FAKE_KEY)
    monkeypatch.setenv("CODEX_API_KEY", HOST_ALIAS)
    monkeypatch.setenv("BENCH_HELPER_CANARY", "keep this")
    git_envs, probe_envs = [], []

    def record_env(argv, *, env=None, **_):
        if argv[0] == "git":
            git_envs.append(dict(os.environ if env is None else env))
            return SimpleNamespace(stdout="origin\n")
        probe_envs.append(env)
        return SimpleNamespace(stdout="fake version\n", returncode=0)

    def stop(*_):
        raise RuntimeError("stop before spawning")

    monkeypatch.setattr(run.subprocess, "run", record_env)
    monkeypatch.setattr(run, "build_run_cmd", stop)
    task = {"id": "t1", "prompt": "P", "fixture": "fixture"}
    run.harness_identity(ctx["chela_bin"])
    with pytest.raises(RuntimeError, match="stop before spawning"):
        REAL_RUN_ONE(task, "dummy", tmp_path, ctx)
    keys = {"OPENAI_API_KEY", "CODEX_API_KEY"}
    expected = {k: v for k, v in os.environ.items() if k not in keys}
    assert len(git_envs) == 4
    leaked = [sorted(keys & env.keys()) for env in git_envs]
    assert not any(leaked), leaked
    assert git_envs == [expected] * 4
    assert probe_envs == [run.harness_env()]
    assert not keys & probe_envs[0].keys()


@pytest.mark.parametrize("extra", [
    [{"type": "turn.started"}, {"type": "turn.completed"}],
    [{"type": "turn.started"}, {"type": "turn.completed", "usage": {
        "input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0}}],
    [{"type": "error", "message": "reconnecting"}],
    [{"type": "turn.failed"}],
    [{"type": "item.completed", "item": {"type": "collab_tool_call", "tool": "spawn_agent"}}],
    [{"type": "item.completed", "item": {"type": "web_search", "query": "q"}}],
    [{"type": "item.started", "item": {"type": "made_up"}}],
    [{"type": "item.completed"}],
    [{"type": "made.up"}],
], ids=["missing-usage", "zero-usage", "error-event", "failed-turn", "helper",
        "web-search", "new-item", "no-item", "new-event"])
def test_codex_incomplete_stream_charges_reported_usage(campaign, monkeypatch, extra):
    drive, out = campaign
    usage = {"input_tokens": 1_000_000, "cached_input_tokens": 0, "output_tokens": 300_000}
    events = [{"type": "turn.started"}, {"type": "turn.completed", "usage": usage}, *extra]
    shell = "printf '%s\\n' " + " ".join(f"'{json.dumps(ev)}'" for ev in events)
    monkeypatch.setitem(run.HARNESSES, ARMS[1], lambda *_: ["sh", "-c", shell])
    monkeypatch.setattr(run, "sandbox_cmd", lambda argv, *_a, **_kw: argv)
    monkeypatch.setattr(run, "run_one", REAL_RUN_ONE)
    drive("--max-cost-usd", "5", arms=ARMS[1])
    record, trailer = map(json.loads, out.read_text().splitlines())
    assert (record.get("cost_reserve_charged_usd"), trailer["spent_usd"]) == (4.75, 4.75), (
        record.get("cost_reserve_charged_usd"), trailer["spent_usd"])
    assert record["metrics_missing"] is True and "cost_estimated_usd" not in record
    assert record["codex_usage"] == {**usage, "turns": 1}
    unparsed = extra[-1]["type"] == "turn.completed"
    assert record.get("codex_usage_unparsed", False) is unparsed
    assert report._codex_usage(record) is None


@pytest.mark.parametrize("arm,events", [
    (ARMS[0], [{"type": "turn_end", "cost_usd": 4.75}]),
    (ARMS[1], [{"type": "turn.started"},
               {"type": "turn.completed", "usage": {"input_tokens": 1_000_000, "output_tokens": 620_000}},
               {"type": "turn.started"},
               {"type": "turn.completed",
                "usage": {"input_tokens": 10, "cached_input_tokens": 0, "output_tokens": 1}}]),
], ids=["chela-killed-before-its-end-event", "codex-turn-without-a-cached-count"])
def test_no_run_starts_after_spend_the_driver_could_not_count(campaign, monkeypatch, arm, events):
    drive, out = campaign
    shell = "printf '%s\\n' " + " ".join(f"'{json.dumps(ev)}'" for ev in events)
    monkeypatch.setitem(run.HARNESSES, arm, lambda *_: ["sh", "-c", shell])
    monkeypatch.setattr(run, "sandbox_cmd", lambda argv, *_a, **_kw: argv)
    monkeypatch.setattr(run, "run_one", REAL_RUN_ONE)
    with pytest.raises(SystemExit) as e:
        drive("--max-cost-usd", "5", arms=arm, reps=2)
    assert e.value.code == 5
    trailer = json.loads(out.read_text().splitlines()[-1])
    assert (trailer["attempted"], trailer["stopped"]) == (1, "unknown_cost"), trailer


def test_failed_cleanup_charges_the_run_and_stops(campaign, monkeypatch):
    drive, out = campaign
    events = [{"type": "turn.started"}, {"type": "turn.completed", "usage": {
        "input_tokens": 1_000_000, "cached_input_tokens": 0, "output_tokens": 300_000}}]
    shell = "printf '%s\\n' " + " ".join(f"'{json.dumps(ev)}'" for ev in events)
    remove = run._rmtree_unlocked

    def fail(path):
        remove(path)
        raise RuntimeError("cleanup failed")

    monkeypatch.setitem(run.HARNESSES, ARMS[1], lambda *_: ["sh", "-c", shell])
    monkeypatch.setattr(run, "sandbox_cmd", lambda argv, *_a, **_kw: argv)
    monkeypatch.setattr(run, "_rmtree_unlocked", fail)
    monkeypatch.setattr(run, "run_one", REAL_RUN_ONE)
    with pytest.raises(SystemExit):
        drive("--max-cost-usd", "5", arms=ARMS[1], reps=2)
    trailer = json.loads(out.read_text().splitlines()[-1])
    assert (trailer["attempted"], trailer["spent_usd"], trailer.get("stopped")) == (1, 4.75, "unknown_cost")


def test_interrupted_run_charges_reported_cost(campaign, monkeypatch):
    drive, out = campaign

    def interrupted(_task, arm, _root, _context):
        exc = KeyboardInterrupt()
        exc.bench_partial_rec = {"harness": arm, "harness_started": True, "cost_usd": .8}
        raise exc

    monkeypatch.setattr(run, "run_one", interrupted)
    with pytest.raises(KeyboardInterrupt):
        drive("--max-cost-usd", "1", arms=ARMS[0])
    trailer = json.loads(out.read_text())
    assert (trailer["spent_usd"], trailer["attempted"], trailer["error"]) == (.8, 0, "KeyboardInterrupt")


def test_report_marks_reserve_charged_cost_incomplete():
    chela = rec_for_report(ARMS[0], 1, True, cost_usd=.2, cost_reserve_charged_usd=.6)
    full = rec_for_report(ARMS[0], 2, True)
    codex = rec_for_report(ARMS[1], 1, True, cost_usd=None, cost_estimated_usd=.05,
                           cost_reserve_charged_usd=.6, metrics_unavailable=True,
                           turn_cap=None, turn_cap_unsupported=True)
    text = report.render([chela, full, codex], ARMS, allow_mixed=True)
    assert "| 0.3000* | 0.1000* |" in text
    assert "| 0.0500* (estimate; 1/1 runs) | - |" in text
    del codex["cost_estimated_usd"]
    text = report.render([codex], [ARMS[1]], allow_mixed=True)
    assert "| -* | - |" in text


def test_paid_segment_requires_spend_in_its_own_trailer(tmp_path):
    p = tmp_path / "runs.jsonl"
    trailer = dict(campaign_end=True, complete=True, planned=1, attempted=1, counted=1, skipped=0, errored=0)
    older = rec_for_report("chela-codex", 1, True)
    paid = rec_for_report(ARMS[0], 1, True)

    def write(*rows):
        p.write_text("\n".join(map(json.dumps, rows)))

    write(paid, dict(trailer, spent_usd=.1), older, trailer)
    assert report.load([p]) == [paid, older]
    write(paid, dict(trailer, spent_usd=.1), older, trailer, paid, trailer)
    with pytest.raises(SystemExit, match=r":6: .*spent_usd"):
        report.load([p])


def test_report_warns_about_a_last_run_of_unknown_cost(tmp_path):
    p, older = tmp_path / "runs.jsonl", tmp_path / "older.jsonl"
    trailer = dict(campaign_end=True, complete=True, planned=2, attempted=2, counted=1, skipped=0, errored=1,
                   spent_usd=.7)
    good = rec_for_report(ARMS[0], 1, True)
    lost = rec_for_report(ARMS[0], 2, False, error="infra_error:auth", cost_reserve_charged_usd=.6)
    p.write_text("\n".join(map(json.dumps, [good, lost, trailer])))
    older.write_text("\n".join(map(json.dumps, [good, dict(trailer, planned=1, attempted=1, errored=0)])))
    notes = []
    report.load([p, older], notes)
    assert len(notes) == 1 and "runs.jsonl" in notes[0] and "not the real bill" in notes[0], notes


def test_host_key_redacted_from_invalid_harness_list(campaign):
    drive, _ = campaign
    with pytest.raises(SystemExit) as e:
        drive(arms=f"codex-openaix,{HOST_ALIAS},{FAKE_KEY}")
    message = str(e.value)
    assert "--harness: unknown or repeated arm" in message
    assert HOST_ALIAS not in message and FAKE_KEY not in message, message


@pytest.mark.parametrize("value,reason", [("x9!", "too short"), ("attempted", "text that run.py")])
def test_host_key_gets_same_redaction_checks(campaign, monkeypatch, value, reason):
    drive, out = campaign
    monkeypatch.setenv("CODEX_API_KEY", value)
    with pytest.raises(SystemExit, match=reason) as e:
        drive("--max-cost-usd", "1", arms=ARMS[1])
    assert "CODEX_API_KEY" in str(e.value) and value not in str(e.value)
    assert not out.exists()


def test_openai_report_pair_default_selection_estimate_and_no_mixing(tmp_path, monkeypatch, capsys):
    chela = rec_for_report(ARMS[0], 1, True, model="gpt-6.1-terra", model_reported="gpt-6.1-terra")
    codex = rec_for_report(ARMS[1], 1, True, model="gpt-6.1-terra", model_reported=None,
                           metrics_unavailable=True, turn_cap=None, turn_cap_unsupported=True,
                           cost_usd=None, cost_estimated_usd=.05)
    p = tmp_path / "r.jsonl"
    p.write_text("\n".join(map(json.dumps, [chela, codex])))
    monkeypatch.setattr(sys, "argv", ["report.py", str(p)])
    with pytest.raises(SystemExit) as e:
        report.main()
    assert e.value.code == report.EXIT_WARNINGS  # deliberately no trailer
    stdout, stderr = capsys.readouterr()
    assert "chela-openai,codex-openai" in stderr
    assert "chela-openai − codex-openai (harness gap, pp)" in stdout
    assert "0.0500 (estimate; 1/1 runs)" in stdout
    header = next(line for line in stdout.splitlines() if "$ per pass" in line and line.startswith("|"))
    cells = [cell.strip() for cell in header.split("|")]
    codex_row = next(line for line in stdout.splitlines() if line.startswith("| codex-openai | 1/1 |"))
    assert codex_row.split("|")[cells.index("$ per pass")].strip() == "-"
    assert "codex-openai − chela-openai (harness gap, pp)" in report.render([chela, codex], ARMS[::-1])
    for other in ("codex-sol", "chela-native"):
        with pytest.raises(SystemExit, match="OpenAI API-key arms mixed"):
            report.render([chela], [ARMS[0], other])
        with p.open("a") as f:
            f.write("\n" + json.dumps(rec_for_report(other, 1, True)))
        with pytest.raises(SystemExit, match="select --arms explicitly"):
            report.main()
