"""B34 tests (chela#1123): the harness's stderr is captured apart from stdout. Fake data only, no
model, no network, no real harness. Run in the Colima VM: python3 -m pytest bench/test_b34.py"""
import json
import os
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))

import report  # noqa: E402
import run  # noqa: E402
from test_run import (CHELA_END, USAGE_ERR, _fake_homes, _stub_run_one, ctx, rec,  # noqa: E402,F401
                      sandbox_on)

SECRET = "sekrit-value-123"
END = json.dumps(CHELA_END)
PAIRED = ["chela-codex", "codex-sol"]
LOOP = "i=0; while [ $i -lt {n} ]; do echo \"{text} $i\"{redir}; i=$((i+1)); done"


def _go(tmp_path, monkeypatch, ctx, script, arm="chela-codex", secret=SECRET, **extra):
    d = tmp_path / f"run{len(list(tmp_path.glob('run*')))}"  # a test may start several runs
    d.mkdir()
    _fake_homes(d, monkeypatch)
    return _stub_run_one(d, monkeypatch, arm, {**ctx, "secrets": {"K": secret}},
                         script=script, **extra)


def _py(tmp_path, body):
    """A shell command running a small python fake harness."""
    f = tmp_path / "fake_harness.py"
    f.write_text(textwrap.dedent(body))
    return f"python3 {f}"


def _info(r):
    return {k: v for k, v in r.items() if k.startswith("stderr_")}


# --- the two streams are separate ------------------------------------------------------------------

def test_popen_gets_a_separate_stderr_pipe(tmp_path, monkeypatch, ctx):
    seen = {}
    real = subprocess.Popen

    def spy(*a, **kw):
        if kw.get("start_new_session"):  # the harness launch, not a git / verify call
            seen.update(kw)
        return real(*a, **kw)
    monkeypatch.setattr(run.subprocess, "Popen", spy)
    _go(tmp_path, monkeypatch, ctx, f"printf '%s\\n' '{END}'")
    assert seen["stderr"] == subprocess.PIPE and seen["stdout"] == subprocess.PIPE


@pytest.mark.parametrize("arm", ["chela-codex", "codex-sol"])
def test_stderr_lines_never_reach_the_stream_parser(tmp_path, monkeypatch, ctx, arm):
    script = (f"printf '%s\\n' '{END}'; "
              "printf '%s\\n' '[skills] discovered 3 skills: plan, implement' "
              "'[cost] model=m-1 pricing_source=registry' "
              f"'[chela] WARNING: token {SECRET} is about to expire' 'plain stderr text' >&2")
    r = _go(tmp_path, monkeypatch, ctx, script, arm=arm)
    for k in ("stream_parse_errors", "stream_parse_error_samples", "stream_noise_lines",
              "stream_info_lines", "stream_info_kinds", "stream_no_events"):
        assert k not in r, (arm, k)
    assert r["stderr_lines"] == 4
    assert r["stderr_warning_lines"] == 1
    kinds = r["stderr_kinds"]
    assert sum(k["count"] for k in kinds.values()) == 3  # the warning line is not a kind
    assert {k["sample"] for k in kinds.values()} == {
        "[skills] discovered 3 skills: plan, implement", "[cost] model=m-1 pricing_source=registry",
        "plain stderr text"}
    assert report.flags(rec(arm, 1, True, **_info(r))) == []


def test_stderr_secrets_are_redacted_in_the_record(tmp_path, monkeypatch, ctx):
    r = _go(tmp_path, monkeypatch, ctx,
            f"printf '%s\\n' '{END}'; echo 'WARNING: bad token {SECRET}' >&2; "
            f"echo '[skills] discovered 1 skills: {SECRET}' >&2")
    assert r["stderr_warning_lines"] == 1 and r["stderr_warning_samples"]
    assert SECRET not in json.dumps(_info(r))  # redacted at capture, not only at serialization
    assert SECRET not in run.serialize_record(r, {"K": SECRET})


def test_stderr_kinds_cap_bidi_strip_and_other(tmp_path, monkeypatch, ctx):
    lines = [f"kind-{chr(97 + i)} text" for i in range(25)] + ["bidi‮​ hidden text"]
    r = _go(tmp_path, monkeypatch, ctx,
            f"printf '%s\\n' '{END}'; " + "; ".join(f"echo '{x}' >&2" for x in lines))
    kinds = r["stderr_kinds"]
    assert len(kinds) <= run.INFO_KINDS_MAX + 1 and "_other" in kinds
    assert r["stderr_lines"] == 26 and sum(k["count"] for k in kinds.values()) == 26
    assert not any(c in json.dumps(kinds, ensure_ascii=False) for c in "‮​")


def test_no_stderr_records_nothing(tmp_path, monkeypatch, ctx):
    r = _go(tmp_path, monkeypatch, ctx, f"printf '%s\\n' '{END}'")
    assert not _info(r)


def test_stderr_warning_lines_are_info_only(tmp_path, monkeypatch, ctx):
    r = _go(tmp_path, monkeypatch, ctx,
            f"printf '%s\\n' '{END}'; echo 'warning: x' >&2; echo 'Error: y failed' >&2")
    assert r["stderr_warning_lines"] == 2 and len(r["stderr_warning_samples"]) == 2
    assert report.flags(rec("chela-codex", 1, True, **_info(r))) == []
    assert r["harness_exit_code"] == 0 and "stream_no_events" not in r


# --- big interleaved output, no deadlock -----------------------------------------------------------

def test_interleaved_output_over_64kb_per_stream_does_not_deadlock(tmp_path, monkeypatch, ctx):
    cmd = _py(tmp_path, """
        import json, sys
        pad = "x" * 80
        for i in range(3000):
            sys.stdout.write(json.dumps({"type": "assistant", "n": i, "pad": pad}) + "\\n")
            sys.stderr.write("[skills] discovered %d skills: %s\\n" % (i, pad[:20]))
            if i % 500 == 0:
                sys.stderr.write("warning: heavy %d\\n" % i)
        sys.stdout.write(__END__ + "\\n")
        """.replace("__END__", repr(END)))
    t0 = time.time()
    r = _go(tmp_path, monkeypatch, ctx, cmd, timeout_secs=60)
    assert time.time() - t0 < 30 and r["timed_out"] is False
    assert r["stream_event_counts"] == {"assistant": 3000, "process_end": 1}
    assert "stream_parse_errors" not in r and "stream_data_complete" not in r
    assert r["stderr_lines"] == 3006 and r["stderr_warning_lines"] == 6
    assert sum(k["count"] for k in r["stderr_kinds"].values()) == 3000


def test_a_large_stderr_alone_is_drained_and_capped(tmp_path, monkeypatch, ctx):
    monkeypatch.setattr(run, "STREAM_MAX_BYTES", 20000)
    cmd = _py(tmp_path, """
        import sys
        for i in range(20000):
            sys.stderr.write("noise line %d with some padding text\\n" % i)
        sys.stdout.write(__END__ + "\\n")
        """.replace("__END__", repr(END)))
    r = _go(tmp_path, monkeypatch, ctx, cmd, timeout_secs=60)
    assert r["stderr_truncated"] is True and r["timed_out"] is False
    assert 0 < r["stderr_lines"] < 20000
    assert "stream_data_complete" not in r  # the event stream (stdout) is complete


def test_stdout_over_the_cap_still_marks_the_stream_incomplete(tmp_path, monkeypatch, ctx):
    monkeypatch.setattr(run, "STREAM_MAX_BYTES", 5000)
    cmd = _py(tmp_path, """
        import json
        for i in range(2000):
            print(json.dumps({"type": "assistant", "n": i}))
        """)
    r = _go(tmp_path, monkeypatch, ctx, cmd, timeout_secs=60)
    assert r["stream_data_complete"] is False and "stderr_truncated" not in r


def test_a_flood_of_stderr_lines_is_bucketed_cheaply_and_still_adds_up(tmp_path, monkeypatch, ctx):
    n = run.STDERR_DETAIL_MAX + 500
    cmd = _py(tmp_path, f"""
        import sys
        for i in range({n}):
            sys.stderr.write("tick %d\\n" % i)
        """)
    r = _go(tmp_path, monkeypatch, ctx, cmd, timeout_secs=60)
    assert r["stderr_lines"] == n and sum(k["count"] for k in r["stderr_kinds"].values()) == n
    assert len(r["stderr_kinds"]) <= run.INFO_KINDS_MAX + 1


# --- timeout and stall paths -----------------------------------------------------------------------

def test_timeout_still_kills_and_records_stderr(tmp_path, monkeypatch, ctx):
    t0 = time.time()
    r = _go(tmp_path, monkeypatch, ctx,
            "echo 'warning: before the hang' >&2; echo '[skills] discovered 1 skills: a' >&2; sleep 60",
            timeout_secs=1)
    assert time.time() - t0 < 20
    assert r["timed_out"] is True and r["stream_data_complete"] is False
    assert r["harness_exit_code"] < 0
    assert r["stderr_lines"] == 2 and r["stderr_warning_lines"] == 1


JOIN_BOUND_SECS = 10  # main's end-to-end bound, now applied from the escapee's readiness onward


def _escaped_child_run(tmp_path, monkeypatch, ctx):
    """Run a harness whose child escapes into its own session and holds stderr open.

    Returns (record, total_secs, join_secs). join_secs runs from the escapee's ready marker
    (written AFTER setsid) to the end of the run: the stub exit, the wait and the stderr join.
    The fixture's own readiness wait is excluded, so host load cannot widen the join bound (#1195).
    """
    pidfile = tmp_path / "escaped.pid"
    ready = tmp_path / "escaped.ready"
    t0 = time.time()
    try:
        # B36: killpg ends a child left in the harness's group, so only one that escaped it (its own
        # session) can still hold the pipe when the join ends. The stub waits (30 s, polling) for the
        # child's own marker written AFTER setsid, so host load cannot let killpg reap it first (#1195).
        r = _go(tmp_path, monkeypatch, ctx,
                f"printf '%s\\n' '{END}'; echo 'warning: early' >&2; "
                f"python3 -c 'import os,time; os.setsid(); open(\"{ready}\", \"w\").close(); time.sleep(40)' & "
                f"echo $! > {pidfile}; i=0; while [ ! -e {ready} ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done; exit 0")
        end = time.time()
        assert ready.exists(), "the escapee never reported it had left the group"
        return r, end - t0, end - ready.stat().st_mtime
    finally:
        try:
            os.kill(int(pidfile.read_text()), signal.SIGKILL)
        except (OSError, ValueError):
            pass


def test_an_escaped_child_holding_stderr_does_not_hang_the_run(tmp_path, monkeypatch, ctx):
    r, total, join = _escaped_child_run(tmp_path, monkeypatch, ctx)
    assert join < JOIN_BOUND_SECS, f"the run took {join:.1f}s after the escapee was ready"
    assert total < 30  # the readiness wait plus the join; an unbounded join never gets here
    assert r["stderr_lines"] == 1 and r["stderr_incomplete"] is True
    r = _go(tmp_path, monkeypatch, ctx, f"printf '%s\\n' '{END}'; echo 'x' >&2")
    assert "stderr_incomplete" not in r


def test_the_join_bound_rejects_a_slow_stderr_join(tmp_path, monkeypatch, ctx):
    # Regression control for the bound above: a 12 s join (the escapee still holds the pipe)
    # must land outside JOIN_BOUND_SECS, so the test above cannot pass a join that slow.
    monkeypatch.setattr(run, "STDERR_JOIN_SECS", 12)
    r, _, join = _escaped_child_run(tmp_path, monkeypatch, ctx)
    assert join >= JOIN_BOUND_SECS, f"a 12s join measured {join:.1f}s"
    assert r["stderr_incomplete"] is True


def test_stderr_only_output_is_activity_for_stall_detection(tmp_path, monkeypatch, ctx):
    monkeypatch.setattr(run, "STALL_TIMEOUT", 2)
    # stdout is silent for 4 s, stderr ticks every 0.5 s: not a stall
    r = _go(tmp_path, monkeypatch, ctx,
            f"for i in 1 2 3 4 5 6 7 8; do echo tick$i >&2; sleep 0.5; done; printf '%s\\n' '{END}'",
            timeout_secs=60)
    assert r["stall_events"] == 0 and r["stderr_lines"] == 8


# --- every consumer of the former merged stream still sees stderr ----------------------------------

AUTH_ERR = "error: HTTP 401 unauthorized"


@pytest.mark.parametrize("arm", PAIRED)
def test_auth_failure_on_stderr_is_still_infra(tmp_path, monkeypatch, ctx, arm):
    r = _go(tmp_path, monkeypatch, ctx, f"echo '{AUTH_ERR}' >&2; exit 1", arm=arm)
    assert r["infra_signature"] == "auth" and r["error"] == "infra_error:auth"


@pytest.mark.parametrize("arm", PAIRED)
def test_auth_failure_on_stdout_is_still_infra(tmp_path, monkeypatch, ctx, arm):
    ev = json.dumps({"type": "error", "message": AUTH_ERR})
    r = _go(tmp_path, monkeypatch, ctx, f"printf '%s\\n' '{ev}'; exit 1", arm=arm)
    assert r["infra_signature"] == "auth"


@pytest.mark.parametrize("arm", PAIRED)
def test_auth_failure_at_the_end_of_a_long_stderr_is_found(tmp_path, monkeypatch, ctx, arm):
    loop = LOOP.format(n=400, text="progress line", redir=" >&2")
    r = _go(tmp_path, monkeypatch, ctx, f"{loop}; echo '{AUTH_ERR}' >&2; exit 1", arm=arm)
    assert r["infra_signature"] == "auth"


def test_auth_text_far_back_on_stdout_and_a_clean_exit_stay_not_infra(tmp_path, monkeypatch, ctx):
    loop = LOOP.format(n=200, text="agent talks about something else entirely", redir="")
    r = _go(tmp_path, monkeypatch, ctx,
            f"echo '{AUTH_ERR}'; {loop}; echo '[skills] discovered 1 skills: a' >&2; exit 1")
    assert "infra_signature" not in r  # agent text beyond the tail window is not an auth failure
    r = _go(tmp_path, monkeypatch, ctx, f"echo '{AUTH_ERR}' >&2; exit 0")
    assert "infra_signature" not in r


def test_plain_codex_has_no_auth_signature_but_records_its_stderr(tmp_path, monkeypatch, ctx):
    r = _go(tmp_path, monkeypatch, ctx, f"echo 'final answer'; echo '{AUTH_ERR}' >&2; exit 1", arm="codex")
    assert "infra_signature" not in r and r["stderr_lines"] == 1
    assert "stream_parse_errors" not in r and "stream_noise_lines" not in r  # plain: nothing parsed


@pytest.mark.parametrize("arm", ["codex-sol", "codex", "chela-codex"])
def test_usage_error_on_stderr_is_still_infra(tmp_path, monkeypatch, ctx, arm):
    r = _go(tmp_path, monkeypatch, ctx, f"printf \"{USAGE_ERR}\" >&2; exit 2", arm=arm,
            verify_cmd="test -f nope.txt")
    assert r["infra_signature"] == "harness_usage" and r["error"] == "infra_error:harness_usage"


def test_usage_error_sum_rule_each_stream_under_the_cap_but_the_sum_over(tmp_path, monkeypatch, ctx):
    out = LOOP.format(n=50, text="a stdout line of agent output ......", redir="")      # ~2.2 KB
    err = LOOP.format(n=50, text="a stderr line of progress text .......", redir=" >&2")  # ~2.3 KB
    r = _go(tmp_path, monkeypatch, ctx, f"{out}; {err}; printf \"{USAGE_ERR}\" >&2; exit 2",
            arm="codex", verify_cmd="test -f nope.txt")
    assert "infra_signature" not in r and r["stderr_lines"] == 51


def test_usage_error_with_a_small_stdout_is_infra_when_the_sum_is_under_the_cap(tmp_path, monkeypatch, ctx):
    out = LOOP.format(n=25, text="a stdout line of agent output ......", redir="")  # ~1 KB
    r = _go(tmp_path, monkeypatch, ctx, f"{out}; printf \"{USAGE_ERR}\" >&2; exit 2",
            arm="codex", verify_cmd="test -f nope.txt")
    assert r["infra_signature"] == "harness_usage"


def test_usage_error_is_not_infra_when_stderr_was_truncated(tmp_path, monkeypatch, ctx):
    monkeypatch.setattr(run, "STREAM_MAX_BYTES", 60)
    r = _go(tmp_path, monkeypatch, ctx,
            f"printf \"{USAGE_ERR}\" >&2; echo more more more more more more more more >&2; exit 2",
            arm="codex", verify_cmd="test -f nope.txt")
    assert r["stderr_truncated"] is True and "infra_signature" not in r


def test_codex_sol_usage_is_read_from_stdout_with_stderr_noise(tmp_path, monkeypatch, ctx):
    good = json.dumps({"type": "turn.completed", "usage": {"input_tokens": 5, "cached_input_tokens": 1, "output_tokens": 2}})
    bad = json.dumps({"type": "turn.completed", "usage": "nonsense"})
    r = _go(tmp_path, monkeypatch, ctx, f"printf '%s\\n' '{good}'; echo 'tracing noise' >&2", arm="codex-sol")
    assert r["codex_usage"] and "codex_usage_unparsed" not in r and r["stderr_lines"] == 1
    r = _go(tmp_path, monkeypatch, ctx, f"printf '%s\\n' '{bad}'; echo 'tracing noise' >&2", arm="codex-sol")
    assert r["codex_usage_unparsed"] is True and "codex_usage" not in r


def test_codex_sol_with_no_stdout_events_is_still_weakened(tmp_path, monkeypatch, ctx):
    r = _go(tmp_path, monkeypatch, ctx, "echo 'only stderr text' >&2", arm="codex-sol")
    assert r["stream_no_events"] is True and r["stderr_lines"] == 1
    assert "stream_noise_lines" not in r
    assert "stream_no_events" in report.flags(rec("codex-sol", 1, True, stream_no_events=True))


def test_codex_sol_stdout_noise_line_is_still_noise(tmp_path, monkeypatch, ctx):
    ev = json.dumps({"type": "turn.started"})
    r = _go(tmp_path, monkeypatch, ctx, f"echo 'plain stdout text'; printf '%s\\n' '{ev}'", arm="codex-sol")
    assert r["stream_noise_lines"] == 1 and "stream_parse_errors" not in r


def test_process_end_and_fatal_error_are_read_from_stdout(tmp_path, monkeypatch, ctx):
    fatal = json.dumps({"type": "error", "fatal": True, "code": "boom"})
    r = _go(tmp_path, monkeypatch, ctx, f"printf '%s\\n' '{fatal}'; echo 'x' >&2")
    assert r["harness_error"] == "error:boom"


# --- B32 stdout classifier stays as the fallback ---------------------------------------------------

def test_an_info_line_on_stdout_is_still_classified_by_b32(tmp_path, monkeypatch, ctx):
    r = _go(tmp_path, monkeypatch, ctx,
            f"echo '[skills] discovered 3 skills: plan'; printf '%s\\n' '{END}'")
    assert r["stream_info_lines"] == 1 and "stream_parse_errors" not in r
    assert "stderr_lines" not in r


def test_a_bad_or_unknown_non_json_line_on_stdout_is_still_a_parse_error(tmp_path, monkeypatch, ctx):
    r = _go(tmp_path, monkeypatch, ctx,
            f"echo '[skills] warning: x'; echo 'garbage'; printf '%s\\n' '{END}'")
    assert r["stream_parse_errors"] == 2 and "stream_info_lines" not in r


def test_the_same_info_line_on_stderr_is_not_a_stdout_info_line(tmp_path, monkeypatch, ctx):
    r = _go(tmp_path, monkeypatch, ctx,
            f"echo '[skills] discovered 3 skills: plan' >&2; printf '%s\\n' '{END}'")
    assert "stream_info_lines" not in r and r["stderr_lines"] == 1


# --- report validation -----------------------------------------------------------------------------

GOOD = {"stderr_lines": 3, "stderr_kinds": {"[a] x": {"count": 2, "sample": "[a] x"}},
        "stderr_warning_lines": 1, "stderr_warning_samples": ["warning: y"]}


def test_stderr_keys_are_info_keys():
    for k in ("stderr_lines", "stderr_kinds", "stderr_warning_lines", "stderr_warning_samples",
              "stderr_truncated"):
        assert k in report.INFO_KEYS and k not in report.WEAKENING_KEYS


def test_a_well_formed_stderr_record_is_clean_and_counted():
    assert report.flags(rec("chela-codex", 1, True, **GOOD)) == []
    assert report.flags(rec("chela-codex", 1, True, stderr_truncated=True, **GOOD)) == []


@pytest.mark.parametrize("patch,label", [
    ({"stderr_lines": -1}, "stderr_lines=malformed"),
    ({"stderr_lines": True}, "stderr_lines=malformed"),
    ({"stderr_lines": "3"}, "stderr_lines=malformed"),
    ({"stderr_lines": 10 ** 16}, "stderr_lines=malformed"),
    ({"stderr_lines": 4}, "stderr_kinds=malformed"),  # the counts do not add up
    ({"stderr_kinds": []}, "stderr_kinds=malformed"),
    ({"stderr_kinds": {"k": {"count": -1, "sample": "s"}}}, "stderr_kinds=malformed"),
    ({"stderr_kinds": {"k": {"count": 2}}}, "stderr_kinds=malformed"),
    ({"stderr_kinds": {"k": {"count": 2, "sample": 5}}}, "stderr_kinds=malformed"),
    ({"stderr_kinds": {f"k{i}": {"count": 0, "sample": "s"} for i in range(30)}},
     "stderr_kinds=malformed"),  # more than 20 + _other
    ({"stderr_warning_lines": "1"}, "stderr_warning_lines=malformed"),
    ({"stderr_warning_lines": -1}, "stderr_warning_lines=malformed"),
    ({"stderr_warning_samples": "x"}, "stderr_warning_lines=malformed"),
    ({"stderr_warning_samples": [1]}, "stderr_warning_lines=malformed"),
    ({"stderr_warning_samples": ["a", "b", "c", "d"]}, "stderr_warning_lines=malformed"),
    ({"stderr_truncated": False}, "stderr_truncated=malformed"),
])
def test_a_malformed_stderr_value_weakens_the_run_visibly(patch, label):
    assert label in report.flags(rec("chela-codex", 1, True, **{**GOOD, **patch}))


def test_stderr_kinds_without_a_count_weaken_the_run():
    r = {k: v for k, v in GOOD.items() if k != "stderr_lines"}
    assert "stderr_lines=malformed" in report.flags(rec("chela-codex", 1, True, **r))


# --- B34 fix round 1 ---------------------------------------------------------------------------------

FSECRET = "sk-live-AbCdEfGh9Xyz"
ZW, RLO = "\u200b", "\u202e"
VARIANTS = {"zwsp-1": FSECRET[:1] + ZW + FSECRET[1:], "zwsp-2": FSECRET[:2] + ZW + FSECRET[2:],
            "zwsp-n-2": FSECRET[:-2] + ZW + FSECRET[-2:], "zwsp-mid": FSECRET[:10] + ZW + FSECRET[10:],
            "rlo": FSECRET[:6] + RLO + FSECRET[6:],
            "two": FSECRET[:3] + ZW + FSECRET[3:12] + ZW + FSECRET[12:]}


@pytest.mark.parametrize("name", sorted(VARIANTS))
def test_an_invisible_char_inside_a_secret_never_leaks_via_stderr(tmp_path, monkeypatch, ctx, name):
    v = VARIANTS[name]
    cmd = _py(tmp_path, f"""
        import sys
        for line in ({("log: " + v + " done")!r}, {("warning: " + v + " here")!r}, {("[skills] discovered 2 skills: " + v)!r}):
            sys.stderr.buffer.write((line + "\\n").encode())
        """)
    r = _go(tmp_path, monkeypatch, ctx, f"printf '%s\\n' '{END}'; {cmd}", secret=FSECRET)
    assert r["stderr_lines"] == 3 and r["stderr_warning_lines"] == 1
    flat = run.serialize_record(r, {"K": FSECRET})
    for frag in (FSECRET, "AbCdEfGh", "CdEfGh9", "sk-live"):
        assert frag not in flat, (name, frag)
    assert all(frag not in json.dumps(_info(r), ensure_ascii=False) for frag in ("AbCdEfGh", FSECRET))


# a stderr-only failure is still weakened
@pytest.mark.parametrize("arm", ["chela-codex", "codex-sol"])
@pytest.mark.parametrize("err", ["[skills] warning: x", "thread 'main' panicked at src/main.rs:1", "[skills] discovered 1 skills: a"])
def test_exit_zero_with_no_stdout_events_is_weakened_whatever_stderr_holds(tmp_path, monkeypatch, ctx, arm, err):
    r = _go(tmp_path, monkeypatch, ctx, f"echo '{err}' >&2; exit 0", arm=arm)
    assert r["stream_no_events"] is True
    assert "stream_no_events" in report.flags(rec(arm, 1, True, stream_no_events=True))


def test_a_json_arm_with_events_is_not_flagged_no_events(tmp_path, monkeypatch, ctx):
    r = _go(tmp_path, monkeypatch, ctx, f"printf '%s\\n' '{END}'; echo 'panicked' >&2")
    assert "stream_no_events" not in r


# the reader thread
def test_a_reader_failure_is_recorded_flagged_and_does_not_hang_the_harness(tmp_path, monkeypatch, ctx):
    orig = run._StderrReader._read

    def flaky(self):
        if getattr(self, "_n", 0) >= 1:
            raise RuntimeError("synthetic reader failure")
        self._n = 1
        return orig(self)
    monkeypatch.setattr(run._StderrReader, "_read", flaky)
    cmd = _py(tmp_path, f"""
        import sys
        for i in range(8000):
            sys.stderr.write("padding padding padding padding line %d\\n" % i)
        sys.stderr.flush()
        sys.stdout.write({END!r} + "\\n")
        """)
    t0 = time.time()
    r = _go(tmp_path, monkeypatch, ctx, cmd, timeout_secs=60)
    assert time.time() - t0 < 30 and r["timed_out"] is False and r["harness_exit_code"] == 0
    assert r["stderr_read_error"] == "RuntimeError"
    assert "stderr_read_error=RuntimeError" in report.flags(rec("chela-codex", 1, True, stderr_read_error="RuntimeError"))


def test_stderr_read_error_weakens_the_report(tmp_path):
    with pytest.raises(SystemExit, match="1 counted run"):
        from test_run import render_recs
        render_recs(tmp_path, [rec("chela-codex", 1, True),
                               rec("chela-codex", 2, True, stderr_read_error="OSError[5]")], ["chela-codex"])


# auth tail
def test_auth_failure_is_found_in_the_real_end_of_a_stderr_longer_than_the_cap(tmp_path, monkeypatch, ctx):
    monkeypatch.setattr(run, "STREAM_MAX_BYTES", 3000)
    loop = LOOP.format(n=600, text="progress line", redir=" >&2")
    r = _go(tmp_path, monkeypatch, ctx, f"{loop}; echo '{AUTH_ERR}' >&2; exit 1")
    assert r["stderr_truncated"] is True and r["infra_signature"] == "auth"


def test_a_401_in_the_agents_result_text_is_not_infra_auth(tmp_path, monkeypatch, ctx):
    res = json.dumps({"type": "result", "result": "the API said HTTP 401 unauthorized, I gave up"})
    r = _go(tmp_path, monkeypatch, ctx, f"printf '%s\\n' '{res}'; echo '[skills] discovered 1 skills: a' >&2; exit 1")
    assert "infra_signature" not in r


# warning samples
def test_warning_samples_keep_the_first_and_the_last_two(tmp_path, monkeypatch, ctx):
    cmd = "; ".join(f"echo 'warning: number {c}' >&2" for c in "abcde")
    r = _go(tmp_path, monkeypatch, ctx, f"printf '%s\\n' '{END}'; {cmd}")
    assert r["stderr_warning_lines"] == 5
    assert r["stderr_warning_samples"] == ["warning: number a", "warning: number d", "warning: number e"]


# report
def test_withheld_and_other_kinds_fit_the_validator():
    kinds = {f"k{i}": {"count": 1, "sample": "s"} for i in range(20)}
    kinds["_other"] = {"count": 1, "sample": "s"}
    kinds["_withheld"] = {"count": 1, "sample": run.WITHHELD}
    assert report.flags(rec("chela-codex", 1, True, stderr_lines=22, stderr_kinds=kinds)) == []


def test_an_overlong_warning_sample_is_malformed():
    bad = {**GOOD, "stderr_warning_samples": ["x" * 201]}
    assert "stderr_warning_lines=malformed" in report.flags(rec("chela-codex", 1, True, **bad))


def test_stderr_incomplete_is_info_and_malformed_values_weaken():
    assert "stderr_incomplete" in report.INFO_KEYS and "stderr_incomplete" not in report.WEAKENING_KEYS
    assert report.flags(rec("chela-codex", 1, True, stderr_incomplete=True)) == []
    assert "stderr_incomplete=malformed" in report.flags(rec("chela-codex", 1, True, stderr_incomplete=1))


@pytest.mark.parametrize("key", ["stderr_truncated", "stderr_incomplete"])
def test_partial_stderr_is_listed_in_the_report_but_does_not_weaken(tmp_path, key):
    from test_run import render_recs
    md = render_recs(tmp_path, [rec("chela-codex", 1, True, **{key: True})], ["chela-codex"])
    assert "Stderr notes: 1" in md and key in md and "Weakened runs" not in md
