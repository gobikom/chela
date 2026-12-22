"""B43 tests (chela#1061): the B15 leftovers that were still open: an arm with no counted run exits
non-zero (S4), the trailer names the run that aborted the campaign (S5), load_task rejects a bad field
type up front (S9), an arm without an identity probe warns (S13), the codex and thclaws state dirs are
removed before verify (S8).

Fake data only, no model, no network. Run in the Colima VM: python3 -m pytest bench/test_b43.py
"""
import json
import sys
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))

import report  # noqa: E402
import run  # noqa: E402
from conftest import requires_private_corpus  # noqa: E402
from test_run import (CC_INIT, CC_RESULT, TRAILER, _fake_homes, _jsonl, _trailer, ctx, rec,  # noqa: E402,F401
                      run_main, sandbox_on, write_task)


# --- S4: one arm without a counted run is a non-zero exit ---------------------------------------------

def _two_arm_campaign(tmp_path, monkeypatch, bad_arm):
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)

    def fake(task, harness, root, ctx_):
        r = {"task_id": "t1", "harness": harness, "rep": ctx_["rep"], "passed": True}
        if harness == bad_arm:
            r.update(error="infra_error:auth", passed=False)
        return r
    monkeypatch.setattr(run, "run_one", fake)
    out = tmp_path / "o.jsonl"
    argv = ["--tasks", str(tmp_path), "--harness", "dummy,codex", "--max-runs", "2", "--out", str(out)]
    return out, argv


def _cli_code(monkeypatch, argv):
    """The exit code a shell would see: through cli(), the scrub guard of the script entry point."""
    monkeypatch.setattr(sys, "argv", ["run.py", *argv])
    with pytest.raises(SystemExit) as e:
        run.cli()
    return e.value.code


def test_an_arm_with_no_counted_run_exits_5_when_another_arm_counted(tmp_path, monkeypatch, capsys):
    out, argv = _two_arm_campaign(tmp_path, monkeypatch, "codex")
    assert _cli_code(monkeypatch, argv) == 5
    err = capsys.readouterr().err
    assert "no run was counted for codex" in err and "for dummy" not in err
    assert {r["harness"] for r in _jsonl(out)} == {"dummy", "codex"}  # both arms' rows are kept
    assert _trailer(out)["complete"] is True


def test_an_arm_stopped_after_a_counted_run_exits_5_with_an_incomplete_trailer(tmp_path, monkeypatch, capsys):
    # codex-sol is a paired arm: its preflight reads the login. A fake one, beside the task root,
    # never the operator's real ~/.codex.
    homes = tmp_path.parent / (tmp_path.name + "-homes")
    homes.mkdir()
    _fake_homes(homes, monkeypatch)
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "sandbox_available", lambda: True)
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    monkeypatch.setattr(run, "harness_identity", lambda b: {"harness_version": "v"})
    seen = []

    def fake(task, harness, root, ctx_):
        seen.append(ctx_["rep"])
        base = {"task_id": "t1", "harness": harness, "rep": ctx_["rep"]}
        if ctx_["rep"] == 1:
            return {**base, "passed": True}
        return {**base, "passed": False, "infra_signature": "harness_usage", "error": "infra_error:x"}
    monkeypatch.setattr(run, "run_one", fake)
    out = tmp_path / "o.jsonl"
    code = _cli_code(monkeypatch, ["--tasks", str(tmp_path), "--harness", "codex-sol", "--reps", "5",
                                   "--max-runs", "5", "--out", str(out)])
    assert code == 5 and seen == [1, 2]
    t = _trailer(out)
    assert t["complete"] is False and t["counted"] == 1 and "aborted_at" not in t
    assert "of 5 planned runs were attempted" in capsys.readouterr().err


def test_zero_counted_and_refusals_keep_their_text_exit(tmp_path, monkeypatch):
    out, argv = _two_arm_campaign(tmp_path, monkeypatch, "codex")
    monkeypatch.setattr(run, "run_one", lambda t, h, r, c: {"task_id": "t1", "harness": h, "rep": c["rep"],
                                                            "passed": False, "error": "infra_error:x"})
    assert isinstance(_cli_code(monkeypatch, argv), str)  # no run counted at all: the text exit (1)
    assert isinstance(_cli_code(monkeypatch, ["--tasks", str(tmp_path), "--harness", "nope",
                                              "--max-runs", "1"]), str)  # a refusal


def test_every_arm_counted_exits_zero(tmp_path, monkeypatch):
    out, argv = _two_arm_campaign(tmp_path, monkeypatch, "none")
    run_main(monkeypatch, *argv)
    assert _trailer(out)["counted"] == 2


# --- S13: an arm outside the identity table says so ---------------------------------------------------

def test_arm_without_an_identity_probe_warns_and_dummy_does_not(tmp_path, monkeypatch, capsys):
    out, argv = _two_arm_campaign(tmp_path, monkeypatch, "none")
    run_main(monkeypatch, *argv)
    err = capsys.readouterr().err
    assert "WARNING: codex: no harness identity is probed" in err and "WARNING: dummy:" not in err


# --- S5: the trailer names the run that aborted the campaign ------------------------------------------

def test_aborted_campaign_trailer_names_the_run_and_the_error_class(tmp_path, monkeypatch):
    write_task(tmp_path, "t1")
    write_task(tmp_path, "t2")
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    calls = []

    def fake(task, harness, root, ctx_):
        calls.append(task["id"])
        if len(calls) == 2:
            raise KeyError("secret-looking-message")
        return {"task_id": task["id"], "harness": harness, "rep": ctx_["rep"], "passed": True}
    monkeypatch.setattr(run, "run_one", fake)
    out = tmp_path / "o.jsonl"
    with pytest.raises(KeyError):
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "dummy", "--max-runs", "2",
                 "--out", str(out), "--no-sandbox")
    t = _trailer(out)
    assert t["aborted_at"] == "t2/dummy/r1" and t["error"] == "KeyError"  # the class, never the message
    assert "secret-looking-message" not in out.read_text()
    assert (t["attempted"], t["complete"]) == (1, False)
    notes = []
    report.load([out], notes)
    assert any("campaign incomplete: 1 of 2" in n and "aborted at 't2/dummy/r1': 'KeyError'" in n
               for n in notes)


def test_failure_after_the_counters_still_names_the_run(tmp_path, monkeypatch):
    """An exception in the console line, after the counters moved, still records where it happened."""
    write_task(tmp_path, "t1")
    write_task(tmp_path, "t2")
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    monkeypatch.setattr(run, "run_one", lambda t, h, r, c: {"task_id": t["id"], "harness": h,
                                                            "rep": c["rep"], "passed": True})
    real = run._say

    def boom(msg, file=None):
        if str(msg).startswith("r1 t1"):
            raise OSError("pipe closed")
        return real(msg, file=file)
    monkeypatch.setattr(run, "_say", boom)
    out = tmp_path / "o.jsonl"
    with pytest.raises(OSError):
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "dummy", "--max-runs", "2",
                 "--out", str(out), "--no-sandbox")
    t = _trailer(out)
    assert t["aborted_at"] == "t1/dummy/r1" and t["error"] == "OSError" and t["complete"] is False


def test_the_last_run_failing_in_its_console_line_never_pairs_complete_with_abort_keys(tmp_path, monkeypatch):
    write_task(tmp_path, "t1")
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    monkeypatch.setattr(run, "run_one", lambda t, h, r, c: {"task_id": "t1", "harness": h,
                                                            "rep": c["rep"], "passed": True})
    real = run._say

    def boom(msg, file=None):
        if str(msg).startswith("r1 t1"):
            raise OSError("x")
        return real(msg, file=file)
    monkeypatch.setattr(run, "_say", boom)
    out = tmp_path / "o.jsonl"
    with pytest.raises(OSError):
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "dummy", "--max-runs", "1",
                 "--out", str(out), "--no-sandbox")
    t = _trailer(out)
    assert t["complete"] is True and "aborted_at" not in t and report._bad_trailer(t) is None


def test_complete_campaign_trailer_has_no_abort_keys(tmp_path, monkeypatch):
    out, argv = _two_arm_campaign(tmp_path, monkeypatch, "none")
    run_main(monkeypatch, *argv)
    assert not {"aborted_at", "error"} & set(_trailer(out))


@pytest.mark.parametrize("extra,why", [
    ({"aborted_at": "t/a/r1"}, "together"),
    ({"error": "KeyError"}, "together"),
    ({"aborted_at": "", "error": "KeyError"}, "as strings"),
    ({"aborted_at": 1, "error": "KeyError"}, "as strings"),
    ({"aborted_at": "t/a/r1", "error": "KeyError"}, "incomplete campaign"),  # TRAILER says complete
])
def test_report_rejects_a_malformed_abort_pair(extra, why):
    assert why in report._bad_trailer({**TRAILER, **extra})


def test_report_accepts_the_abort_pair_on_an_incomplete_trailer():
    t = {**TRAILER, "attempted": 1, "counted": 1, "complete": False, "aborted_at": "t/a/r1",
         "error": "KeyError"}
    assert report._bad_trailer(t) is None


# --- S9: load_task checks field types up front --------------------------------------------------------

@pytest.mark.parametrize("line,field", [
    ("fixture: 5", "fixture"), ("fixture: [a]", "fixture"), ("timeout_secs: abc", "timeout_secs"),
    ("timeout_secs: 0", "timeout_secs"), ("timeout_secs: -3", "timeout_secs"),
    ("timeout_secs: true", "timeout_secs"), ("timeout_secs: 1.5", "timeout_secs"),
    ("allowed_edits: a.txt", "allowed_edits"), ("allowed_edits: 5", "allowed_edits"),
    ("allowed_edits: {a: 1}", "allowed_edits"),
    ("verify_cmd: 7", "verify_cmd"), ("verify_cmd: ''", "verify_cmd"), ("verify_script: [x]", "verify_script"),
])
def test_load_task_rejects_a_bad_field_type(tmp_path, line, field):
    p = write_task(tmp_path, "t1")
    key = line.split(":")[0]
    text = "\n".join(ln for ln in p.read_text().splitlines() if not ln.startswith(key + ":"))
    p.write_text(text + "\n" + line + "\n")
    with pytest.raises(SystemExit) as e:
        run.load_task(p)
    assert field in str(e.value.code) and ("field '" + field + "'" in str(e.value.code)
                                           or "must be a list" in str(e.value.code))


@pytest.mark.parametrize("line", ["allowed_edits: [a.txt]", "allowed_edits: []", "allowed_edits:"])
def test_load_task_accepts_a_list_empty_list_or_missing_allowed_edits(tmp_path, line):
    p = write_task(tmp_path, "t1")
    p.write_text(p.read_text() + line + "\n")
    run.load_task(p)


def test_load_task_rejects_a_non_string_prompt_and_accepts_a_good_task(tmp_path):
    p = write_task(tmp_path, "t1")
    assert run.load_task(p)["id"] == "t1"
    p.write_text(p.read_text().replace("prompt:", "prompt: [1]\nold:", 1))
    with pytest.raises(SystemExit, match="field 'prompt'"):
        run.load_task(p)


@requires_private_corpus
def test_every_shipped_task_still_loads():
    paths = sorted((BENCH / "tasks").rglob("*.yaml"))
    assert paths
    for p in paths:
        run.load_task(p)


# --- S8: the codex and thclaws state dirs are removed before verify ----------------------------------

@pytest.mark.parametrize("arm,state", [("codex", ".codex"), ("thclaws", ".thclaws")])
def test_codex_and_thclaws_state_dirs_are_removed_before_verify(tmp_path, monkeypatch, ctx, arm, state):
    p = write_task(tmp_path, "t1")
    p.write_text(p.read_text().replace("grep -q dummy-harness-ran harness-output.txt",
                                       "grep -rq planted-marker .")
                 + "allowed_edits: [\"harness-output.txt\"]\n")
    task = run.load_task(p)
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    script = (f"mkdir -p {state}/x && echo planted-marker > {state}/x/p; "
              "echo dummy-harness-ran > harness-output.txt; echo '" + json.dumps(CC_INIT) + "'; echo '"
              + json.dumps(CC_RESULT) + "'")
    monkeypatch.setitem(run.HARNESSES, arm, lambda pr, c: ["sh", "-c", script])
    r = run.run_one(task, arm, tmp_path, ctx)
    assert r["scope_exempt_removed"] == [state + "/"]
    assert r["passed"] is False and r["verify"] == "exit1"  # the planted file did not satisfy verify
