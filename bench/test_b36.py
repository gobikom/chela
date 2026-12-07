"""B36 tests (chela#1127, #1122): killpg after every run, the real sandbox path, and the
verify_script stderr fallback. Fake data only, no model, no network. Run in the Colima VM:
    python3 -m pytest bench/test_b36.py"""
import errno
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))

import report  # noqa: E402
import run  # noqa: E402
from test_b29 import _script_run  # noqa: E402,F401
from test_run import CC_INIT, CC_RESULT, _fake_homes, _stub_run_one, ctx  # noqa: E402,F401


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:  # a zombie still answers kill(0); read its state when /proc is there
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return True


def wait_dead(pid, secs=5):
    end = time.time() + secs
    while time.time() < end and alive(pid):
        time.sleep(0.05)
    return not alive(pid)


# --- reap_group safety -------------------------------------------------------------------------------

def test_reap_group_never_signals_our_own_group_or_pid_le_1(monkeypatch):
    sent = []
    monkeypatch.setattr(run.os, "killpg", lambda *a: sent.append(a))
    for bad in (os.getpgrp(), 1, 0, -5, None, True, "12"):
        err, reaped = run.reap_group(bad)
        assert err and reaped is False
    assert sent == []


def test_reap_group_esrch_is_not_a_failure(monkeypatch):
    def gone(pg, sig):
        raise ProcessLookupError(errno.ESRCH, "gone")
    monkeypatch.setattr(run.os, "killpg", gone)
    assert run.reap_group(424242) == (None, False)


def test_reap_group_eperm_is_recorded_not_raised(monkeypatch):
    def denied(pg, sig):
        raise PermissionError(errno.EPERM, "no")
    monkeypatch.setattr(run.os, "killpg", denied)
    err, reaped = run.reap_group(424242)
    assert err and "PermissionError" in err and reaped is False


def test_reap_group_other_oserror_is_recorded(monkeypatch):
    def odd(pg, sig):
        raise OSError(errno.EINVAL, "bad")
    monkeypatch.setattr(run.os, "killpg", odd)
    assert "OSError" in run.reap_group(424242)[0]


class FakeGroup:
    """os.killpg stand-in: SIGKILL lands, then signal 0 answers `alive_polls` times before ESRCH."""
    def __init__(self, alive_polls):
        self.left, self.calls = alive_polls, []

    def __call__(self, pg, sig):
        self.calls.append(sig)
        if sig == 0:
            if self.left <= 0:
                raise ProcessLookupError(errno.ESRCH, "gone")
            self.left -= 1


def test_reap_group_waits_until_the_group_is_gone(monkeypatch):
    fake = FakeGroup(3)
    monkeypatch.setattr(run.os, "killpg", fake)
    monkeypatch.setattr(run, "_group_states", lambda pg: None)
    assert run.reap_group(424242, sleep=lambda s: None) == (None, True)
    assert fake.calls[0] == signal.SIGKILL and fake.calls.count(0) == 4


def test_reap_group_that_cannot_be_confirmed_dead_reports_it(monkeypatch):
    monkeypatch.setattr(run.os, "killpg", FakeGroup(10 ** 9))
    monkeypatch.setattr(run, "_group_states", lambda pg: None)
    now = [0.0]
    err, reaped = run.reap_group(424242, wait=2.0, clock=lambda: now[0],
                                 sleep=lambda s: now.__setitem__(0, now[0] + 0.5))
    assert err == "group still alive after SIGKILL" and reaped is True


def test_a_group_of_only_zombies_counts_as_dead(monkeypatch):
    monkeypatch.setattr(run.os, "killpg", FakeGroup(10 ** 9))
    monkeypatch.setattr(run, "_group_states", lambda pg: ["Z", "Z"])
    assert run.reap_group(424242, sleep=lambda s: None) == (None, True)


def test_a_zombie_next_to_a_live_member_is_not_dead(monkeypatch):
    monkeypatch.setattr(run.os, "killpg", FakeGroup(10 ** 9))
    monkeypatch.setattr(run, "_group_states", lambda pg: ["Z", "S"])
    now = [0.0]
    err, _ = run.reap_group(424242, wait=1.0, clock=lambda: now[0],
                            sleep=lambda s: now.__setitem__(0, now[0] + 0.5))
    assert err == "group still alive after SIGKILL"


def test_group_states_reads_proc_for_a_real_group():
    if not Path("/proc/self/stat").exists():
        pytest.skip("no /proc here")
    p = subprocess.Popen(["sleep", "5"], start_new_session=True)
    try:
        assert run._group_states(p.pid) == ["S"]
    finally:
        p.kill()
        p.wait()


# --- a real detached grandchild ----------------------------------------------------------------------

def _grandchild_run(tmp_path, monkeypatch, ctx, pidfile, killpg=True):
    # `sleep 30 &` detaches from the shell; the sh exits at once, the sleep lives on in the group
    script = f"sh -c 'sleep 30 & echo $! > {pidfile}'"
    if not killpg:
        monkeypatch.setattr(run, "reap_group", lambda pid, **k: (None, False))
    _fake_homes(tmp_path, monkeypatch)
    return _stub_run_one(tmp_path, monkeypatch, "chela-codex", {**ctx, "secrets": {}}, script=script)


def test_detached_grandchild_is_gone_after_the_run(tmp_path, monkeypatch, ctx):
    pidfile = tmp_path / "gc.pid"
    r = _grandchild_run(tmp_path, monkeypatch, ctx, pidfile)
    pid = int(pidfile.read_text())
    try:
        assert wait_dead(pid), "the detached child survived the run"
        assert "killpg_error" not in r
    finally:
        if alive(pid):
            os.kill(pid, signal.SIGKILL)


def test_a_reaped_grandchild_is_recorded_as_killpg_reaped(tmp_path, monkeypatch, ctx):
    pidfile = tmp_path / "gc.pid"
    r = _grandchild_run(tmp_path, monkeypatch, ctx, pidfile)
    pid = int(pidfile.read_text())
    try:
        assert r.get("killpg_reaped") is True and "killpg_error" not in r
    finally:
        if alive(pid):
            os.kill(pid, signal.SIGKILL)


def test_a_run_that_leaves_nothing_behind_has_no_killpg_keys(tmp_path, monkeypatch, ctx):
    _fake_homes(tmp_path, monkeypatch)
    r = _stub_run_one(tmp_path, monkeypatch, "chela-codex", {**ctx, "secrets": {}}, script="echo ok")
    assert "killpg_reaped" not in r and "killpg_error" not in r


def test_the_grandchild_test_has_teeth_without_the_reap(tmp_path, monkeypatch, ctx):
    pidfile = tmp_path / "gc.pid"
    _grandchild_run(tmp_path, monkeypatch, ctx, pidfile, killpg=False)
    pid = int(pidfile.read_text())
    try:
        assert alive(pid)  # without the reap the grandchild outlives the run
    finally:
        os.kill(pid, signal.SIGKILL)
        wait_dead(pid)


def test_killpg_failure_is_an_info_key_and_never_crashes_the_run(tmp_path, monkeypatch, ctx):
    monkeypatch.setattr(run, "reap_group", lambda pid, **k: ("PermissionError[1]: nope", False))
    _fake_homes(tmp_path, monkeypatch)
    r = _stub_run_one(tmp_path, monkeypatch, "chela-codex", {**ctx, "secrets": {}}, script="echo ok")
    assert r["killpg_error"] == "PermissionError[1]: nope" and r["verify"] == "exit0"


# --- the real sandbox path (NO_SANDBOX=False) with the real scope check ------------------------------

def _probe_bwrap():
    """(ok, why): bwrap really starts a sandbox here (installed is not enough: a VM without user
    namespaces has the binary and cannot use it). `why` carries the first 200 chars of its stderr."""
    if not run.sandbox_available():
        return False, "bwrap is not installed"
    try:
        p = subprocess.run(run.sandbox_cmd(["true"], "/tmp", net=True), capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        return False, f"{type(e).__name__}: {e}"[:200]
    return p.returncode == 0, p.stderr.decode("utf-8", "replace").strip()[:200]


@pytest.fixture(scope="session")
def bwrap_works():
    """Skips when bwrap cannot create a sandbox; with BENCH_REQUIRE_BWRAP=1 that is a failure, so a
    campaign host cannot silently lose the real-sandbox tests."""
    ok, why = _probe_bwrap()
    if not ok:
        msg = f"bwrap cannot create a sandbox here: {why or 'no stderr'}"
        if os.environ.get("BENCH_REQUIRE_BWRAP") == "1":
            pytest.fail(msg + " (BENCH_REQUIRE_BWRAP=1)")
        pytest.skip(msg)


def test_a_failed_probe_fails_when_bwrap_is_required_and_skips_otherwise(monkeypatch):
    monkeypatch.setattr(sys.modules[__name__], "_probe_bwrap", lambda: (False, "bwrap: no userns"))
    fn = bwrap_works.__wrapped__ if hasattr(bwrap_works, "__wrapped__") else None
    assert fn is not None
    monkeypatch.delenv("BENCH_REQUIRE_BWRAP", raising=False)
    with pytest.raises(pytest.skip.Exception, match="no userns"):
        fn()
    monkeypatch.setenv("BENCH_REQUIRE_BWRAP", "1")
    with pytest.raises(pytest.fail.Exception, match="BENCH_REQUIRE_BWRAP"):
        fn()


@pytest.mark.parametrize("script,violates", [
    ("echo ok > out.txt", False),
    ("echo ok > out.txt; echo stray > stray.txt", True),
])
def test_real_sandbox_runs_the_real_scope_check_on_a_tiny_tree(bwrap_works, tmp_path, monkeypatch, ctx, script, violates):
    monkeypatch.setattr(run, "NO_SANDBOX", False)
    monkeypatch.setattr(run, "SECRETS", {})
    seen = []
    real = run.tree_hashes
    monkeypatch.setattr(run, "tree_hashes", lambda root: seen.append(root) or real(root))  # spy, not a stub
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-key-0000000000")
    body = script + "; echo '" + json.dumps(CC_INIT) + "'; echo '" + json.dumps(CC_RESULT) + "'"
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", body])
    fx = tmp_path / "fx" / "f"
    fx.mkdir(parents=True)
    (fx / "a.txt").write_text("x")
    task = {"id": "t1", "prompt": "p", "fixture": "f", "verify_cmd": "test -f a.txt", "timeout_secs": 60,
            "allowed_edits": ["out.txt"]}
    r = run.run_one(task, "claude-code", tmp_path / "fx", ctx)
    assert r["sandbox"] is True and len(seen) >= 2, r  # pre and post hashes, both through the real function
    if violates:
        assert r["verify"].startswith("SCOPE_VIOLATION") and "stray.txt" in r["verify"] and r["passed"] is False
    else:
        assert r["passed"] is True, r
    assert "killpg_error" not in r


# --- verify_script: stderr fallback marker (#1122) ---------------------------------------------------
# Decision: the fallback line is NOT authenticated (stderr is shared with the script and every child it
# starts, so anything can print it), so it is evidence for a human only. A run whose only marker is the
# fallback is VERIFY_ERROR, whatever the exit code and whatever the fallback says. It is never a PASS and
# never a quiet reject.

CLOSE_SAVED_FD = "import os\nos.closerange(3, 256)\n"


def test_wrapper_prints_no_fallback_when_the_primary_marker_is_written(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "import sys\nprint('noise', file=sys.stderr)\n")
    assert r["verify"] == "exit0" and r["passed"] is True
    assert "VERDICT-FALLBACK" not in json.dumps(r)


@pytest.mark.parametrize("code,word", [(0, "accept"), (1, "reject")])
def test_closed_saved_fd_is_verify_error_with_a_fallback_note(tmp_path, monkeypatch, ctx, code, word):
    r = _script_run(tmp_path, monkeypatch, ctx, CLOSE_SAVED_FD + f"import sys\nsys.exit({code})\n")
    assert r["verify"] == "VERIFY_ERROR" and r["passed"] is False, r
    d = r["verify_detail"]
    assert d.startswith(f"no verdict marker; exit code {code}"), d
    assert "unauthenticated fallback marker on stderr" in d and word in d.split("fallback marker on stderr", 1)[1]


def test_forged_fallback_line_cannot_make_a_pass(tmp_path, monkeypatch, ctx):
    body = CLOSE_SAVED_FD + "import sys\nprint('VERDICT-FALLBACK: accept', file=sys.stderr)\nsys.exit(1)\n"
    r = _script_run(tmp_path, monkeypatch, ctx, body)
    assert r["verify"] == "VERIFY_ERROR" and r["passed"] is False, r


def test_fallback_that_disagrees_with_the_exit_code_is_flagged_and_still_error():
    class V:
        returncode = 1
        stdout = b""
        stderr = b"VERDICT-FALLBACK: accept\n"
    verify, passed, detail = run._verdict(V, {}, False, 0, sandboxed=True)
    assert (verify, passed) == ("VERIFY_ERROR", False) and "disagrees" in detail


def test_fallback_alone_never_passes_in_verdict():
    class V:
        returncode = 0
        stdout = b""
        stderr = b"VERDICT-FALLBACK: accept\n"
    verify, passed, detail = run._verdict(V, {}, False, 0, sandboxed=True)
    assert (verify, passed) == ("VERIFY_ERROR", False)
    assert detail.startswith("no verdict marker; exit code 0")


def test_a_fallback_line_on_stdout_means_nothing():
    class V:
        returncode = 0
        stdout = b"VERDICT-FALLBACK: accept\n"
        stderr = b""
    verify, passed, detail = run._verdict(V, {}, False, 0, sandboxed=True)
    assert (verify, passed) == ("VERIFY_ERROR", False) and "fallback" not in detail


def test_a_child_left_in_the_group_no_longer_holds_stderr_open(tmp_path, monkeypatch, ctx):
    # before B36 this run ended with stderr_incomplete (a plain `sleep &` kept the pipe); the group is reaped now
    _fake_homes(tmp_path, monkeypatch)
    t0 = time.time()
    r = _stub_run_one(tmp_path, monkeypatch, "chela-codex", {**ctx, "secrets": {}},
                      script="echo 'warning: early' >&2; sleep 12 & exit 0")
    assert time.time() - t0 < 10 and "stderr_incomplete" not in r and r["stderr_lines"] == 1


def _procs_with(marker):
    out = []
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                if marker in Path(f"/proc/{d}/cmdline").read_bytes().decode("utf-8", "replace"):
                    out.append(int(d))
            except OSError:
                pass
    return out


def test_real_sandbox_leaves_no_background_child_behind(bwrap_works, tmp_path, monkeypatch, ctx):
    """End state, not mechanism: bwrap's own pid namespace also ends the child when the sandbox exits, so
    this proves no `sleep &` outlives a sandboxed run, whichever of the two ended it. (The pid file cannot
    be used here: inside the sandbox the pid is a namespace pid.)"""
    marker = f"sleep 31.{os.getpid() % 100000:05d}"
    monkeypatch.setattr(run, "NO_SANDBOX", False)
    monkeypatch.setattr(run, "SECRETS", {})
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-key-0000000000")
    body = "sh -c '" + marker + " &'; echo '" + json.dumps(CC_INIT) + "'; echo '" + json.dumps(CC_RESULT) + "'"
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", body])
    fx = tmp_path / "fx" / "f"
    fx.mkdir(parents=True)
    (fx / "a.txt").write_text("x")
    task = {"id": "t1", "prompt": "p", "fixture": "f", "verify_cmd": "test -f a.txt", "timeout_secs": 60}
    try:
        r = run.run_one(task, "claude-code", tmp_path / "fx", ctx)
        assert r["sandbox"] is True and r["passed"] is True, r
        end = time.time() + 5
        while time.time() < end and _procs_with(marker):
            time.sleep(0.1)
        assert _procs_with(marker) == []
    finally:
        for pid in _procs_with(marker):
            os.kill(pid, signal.SIGKILL)


# --- killpg_error and the tree check weaken; killpg_reaped is information -----------------------------

GOOD = {}


@pytest.mark.parametrize("val", ["group still alive after SIGKILL", "PermissionError[1]: nope"])
def test_killpg_error_weakens_the_run(val):
    from test_run import rec
    assert "killpg_error" in report.flags(rec("chela-codex", 1, True, killpg_error=val))


@pytest.mark.parametrize("val", ["", None, 3, ["x"], "x" * 500])
def test_a_malformed_killpg_error_weakens_too(val):
    from test_run import rec
    assert "killpg_error=malformed" in report.flags(rec("chela-codex", 1, True, killpg_error=val))


def test_killpg_reaped_is_information_only_and_must_be_true():
    from test_run import rec
    assert report.flags(rec("chela-codex", 1, True, killpg_reaped=True)) == []
    for bad in (False, 1, "yes"):
        assert "killpg_reaped=malformed" in report.flags(rec("chela-codex", 1, True, killpg_reaped=bad))


def test_reap_notes_section_lists_both_keys(tmp_path):
    from test_run import rec, render_recs
    recs = [rec("chela-codex", 1, True, killpg_reaped=True),
            rec("chela-codex", 2, True, killpg_error="group still alive after SIGKILL")]
    out = str(render_recs(tmp_path, recs, arms=["chela-codex"], allow_mixed=True))
    assert "## Reap notes: 2" in out and "killpg\\_reaped = True" in out and "group still alive after SIGKILL" in out


def test_killpg_keys_are_classified():
    assert "killpg_error" in report.WEAKENING_KEYS and "killpg_error" not in report.INFO_KEYS
    assert "killpg_reaped" in report.INFO_KEYS


@pytest.mark.parametrize("val", [["a.txt"], ["a\\x1b[31m.txt"]])
def test_tree_changed_after_hash_weakens(val):
    from test_run import rec
    assert "tree_changed_after_hash" in report.flags(
        rec("chela-codex", 1, True, tree_changed_after_hash=val, tree_changed_after_hash_count=len(val)))


@pytest.mark.parametrize("val", [[], "a", [1], ["x"] * 50, None])
def test_malformed_tree_changed_after_hash_weakens(val):
    from test_run import rec
    assert "tree_changed_after_hash=malformed" in report.flags(
        rec("chela-codex", 1, True, tree_changed_after_hash=val))


# --- an escaped child: caught up to the start of verify ----------------------------------------------

ESCAPEE = ("python3 -c 'import os,time\nos.setsid()\nt=time.time()\nf=open(\"late.txt\",\"w\")\n"
           "f.write(\"x\"*50);f.flush();open(\"{ready}\",\"w\").close()\n"
           "while time.time()-t<20:\n f.write(\"x\"*50);f.flush()\n' >/dev/null 2>&1 & echo $! > {pidfile}; "
           # the stub waits (30 s, polling) for the child's marker, written after setsid and its first
           # write, so host load cannot let killpg reap it before it escaped (#1195)
           "i=0; while [ ! -e {ready} ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done")


def test_an_escaped_child_writing_after_the_hash_is_flagged(tmp_path, monkeypatch, ctx):
    pidfile = tmp_path / "esc.pid"
    ready = tmp_path / "esc.ready"
    _fake_homes(tmp_path, monkeypatch)
    # The harness hashes the tree after the stub exits (`post`) and once more right before verify. A
    # spinning escapee can be starved of CPU between the two, so the write this test is about would
    # never land (#1195). Before the second hash that sees late.txt, wait (30 s) until the escapee
    # has demonstrably grown it past what the first one saw: a barrier, not a sleep.
    real_hashes, seen = run.tree_hashes, []

    def synced_hashes(root):
        late = Path(root) / "late.txt"
        if late.exists():
            if seen:
                deadline = time.time() + 30
                while late.stat().st_size <= seen[0] and time.time() < deadline:
                    time.sleep(0.02)
            else:
                out = real_hashes(root)
                seen.append(late.stat().st_size)  # after the hash: it never saw more than this
                return out
        return real_hashes(root)

    monkeypatch.setattr(run, "tree_hashes", synced_hashes)
    try:
        r = _stub_run_one(tmp_path, monkeypatch, "chela-codex", {**ctx, "secrets": {}},
                          script=ESCAPEE.format(pidfile=pidfile, ready=ready))
        assert ready.exists(), "the escapee never reported it had left the group"
        assert r.get("tree_changed_after_hash") == ["late.txt"], r
        assert r["tree_changed_after_hash_count"] == 1
        assert "tree_changed_after_hash" in report.flags({**r, "cost_usd": 0.1})
    finally:
        if pidfile.exists():
            try:
                os.kill(int(pidfile.read_text()), signal.SIGKILL)
            except (OSError, ValueError):
                pass


def test_a_clean_run_has_no_tree_changed_key(tmp_path, monkeypatch, ctx):
    _fake_homes(tmp_path, monkeypatch)
    r = _stub_run_one(tmp_path, monkeypatch, "chela-codex", {**ctx, "secrets": {}},
                      script="echo ok > note.txt; mkdir -p .sandbox-home/x; echo c > .sandbox-home/x/cache")
    assert "tree_changed_after_hash" not in r and "tree_changed_after_hash_count" not in r


def test_changed_paths_are_sanitised_and_capped():
    pre, post = {}, {f"f{i}\x1b[31m": "a" for i in range(30)}
    post2 = {f"f{i}\x1b[31m": "b" for i in range(30)}
    shown, n = run.tree_changed_after_hash(pre | post, post2, lambda f: False)
    assert n == 30 and len(shown) == run.TREE_CHANGED_MAX
    assert all("\x1b" not in p and len(p) <= 120 for p in shown)


# --- the timeout and stall kills are guarded ---------------------------------------------------------

def test_a_timeout_kill_of_an_already_gone_group_does_not_crash(tmp_path, monkeypatch, ctx):
    real = os.killpg
    calls = []

    def flaky(pg, sig):
        calls.append(sig)
        if sig == signal.SIGKILL and len(calls) == 1:
            raise ProcessLookupError(errno.ESRCH, "raced")
        return real(pg, sig)
    monkeypatch.setattr(run.os, "killpg", flaky)
    _fake_homes(tmp_path, monkeypatch)
    r = _stub_run_one(tmp_path, monkeypatch, "chela-codex", {**ctx, "secrets": {}}, script="sleep 30",
                      timeout_secs=1)
    assert r["timed_out"] is True and "killpg_error" not in r


# --- verify_detail carries no control or bidi characters ---------------------------------------------

def test_verify_detail_strips_control_and_bidi_characters():
    class V:
        returncode = 1
        stdout = b""
        stderr = ("VERDICT-FALLBACK: accept\n\x1b[31mred\x1b[0m \u202eevil\u202c \u200bz\u2066q\u2069 \x7f\x9b"
                  " \ufeffend\n").encode()
    verify, passed, detail = run._verdict(V, {}, False, 0, sandboxed=True)
    assert (verify, passed) == ("VERIFY_ERROR", False)
    for ch in "\x1b\u202e\u202c\u200b\u2066\u2069\x7f\x9b\ufeff":
        assert ch not in detail
    assert "red" in detail and "evil" in detail and "\n" in detail
