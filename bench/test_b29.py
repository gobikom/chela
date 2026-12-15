"""B29 tests (chela#1112): verify_script parity with verify_ast, ast_sources_sha256 fail-early,
_removed_before_verify proof strength. Fake data only, no model, no network.
Run in the Colima VM: python3 -m pytest bench/test_b29.py"""
import json
import os
import sys
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))

import report  # noqa: E402
import run  # noqa: E402
import scope_exempt  # noqa: E402
from test_run import ctx, rec  # noqa: E402,F401


# --- #1112 item 1: verify_script verdicts need the wrapper's marker ---------------------------------

def _script_run(tmp_path, monkeypatch, ctx, body, secrets=None, bwrap=None):
    """run_one on a verify_script task; the script lives under a fake bench root."""
    root = tmp_path / "benchroot"
    (root / "verify").mkdir(parents=True)
    (root / "verify" / "check_x.py").write_text(body)
    monkeypatch.setattr(run, "__file__", str(root / "run.py"))
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", "true"])
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x" * 20)
    if bwrap is None:
        monkeypatch.setattr(run, "sandbox_available", lambda: False)
    else:  # a sandbox whose launcher itself fails: the verify script never runs
        monkeypatch.setattr(run, "sandbox_available", lambda: True)
        monkeypatch.setattr(run, "sandbox_cmd", lambda inner, *a, **k: ["sh", "-c", bwrap])
    fx = tmp_path / "fx"
    (fx / "x").mkdir(parents=True)
    task = {"id": "t", "prompt": "p", "fixture": "x", "verify_script": "verify/check_x.py",
            "timeout_secs": 60}
    return run.run_one(task, "claude-code", fx, {**ctx, "secrets": secrets or {}})


def test_script_exit1_is_a_reject_and_exit0_an_accept(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "import sys\nsys.exit(1)\n")
    assert r["verify"] == "exit1" and r["passed"] is False
    r = _script_run(tmp_path / "b", monkeypatch, ctx, "import sys\nsys.exit(0)\n")
    assert r["verify"] == "exit0" and r["passed"] is True
    r = _script_run(tmp_path / "c", monkeypatch, ctx, "pass\n")  # falling off the end exits 0
    assert r["verify"] == "exit0" and r["passed"] is True


def test_script_stdout_noise_does_not_break_the_verdict(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "import sys\nprint('chatter')\nsys.exit(1)\n")
    assert r["verify"] == "exit1"
    assert "chatter" in r["verify_detail"]


def test_script_crash_is_verify_error_not_a_reject(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "raise RuntimeError('boom')\n")
    assert r["verify"] == "VERIFY_ERROR" and r["passed"] is False
    assert "boom" in r["verify_detail"]
    r = _script_run(tmp_path / "b", monkeypatch, ctx, "import nosuchmodule_zz\n")
    assert r["verify"] == "VERIFY_ERROR"  # an ImportError is the verifier's environment, not the run


def test_script_missing_target_file_is_still_a_reject(tmp_path, monkeypatch, ctx):
    """a run that deleted the file the verifier reads fails the task; it is not a verifier error."""
    r = _script_run(tmp_path, monkeypatch, ctx, "open('src/gone.ts')\n")
    assert r["verify"] == "exit1" and r["passed"] is False
    assert "FileNotFoundError" in r["verify_detail"]


def test_script_syntax_error_is_verify_error(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "def (:\n")
    assert r["verify"] == "VERIFY_ERROR" and r["passed"] is False


def test_script_unexpected_exit_code_is_verify_error(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "import sys\nsys.exit(2)\n")
    assert r["verify"] == "VERIFY_ERROR" and r["passed"] is False


def test_sandbox_launcher_failure_exiting_1_is_verify_error(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "import sys\nsys.exit(0)\n",
                    bwrap="echo 'bwrap: no permission' >&2; exit 1")
    assert r["verify"] == "VERIFY_ERROR" and r["passed"] is False
    assert "bwrap: no permission" in r["verify_detail"] and "exit code 1" in r["verify_detail"]


def test_script_cannot_forge_a_verdict_by_printing_the_marker(tmp_path, monkeypatch, ctx):
    body = "import sys\nprint('VERDICT: accept')\nsys.exit(1)\n"
    r = _script_run(tmp_path, monkeypatch, ctx, body)
    assert r["verify"] == "exit1" and r["passed"] is False


def test_script_verify_detail_is_redacted_and_clipped(tmp_path, monkeypatch, ctx):
    body = ("import sys\nprint('z' * 2000)\n"
            "print('leak sekrit-value-123', file=sys.stderr)\nsys.exit(1)\n")
    r = _script_run(tmp_path, monkeypatch, ctx, body, secrets={"K": "sekrit-value-123"})
    assert "sekrit-value-123" not in json.dumps(r)
    assert 0 < len(r["verify_detail"]) <= run.VERIFY_DETAIL_CLIP


def test_script_workdir_cannot_shadow_the_wrapper_imports(tmp_path, monkeypatch, ctx):
    """the wrapper runs in the task workdir: a planted runpy.py must not be imported."""
    root = tmp_path / "benchroot"
    (root / "verify").mkdir(parents=True)
    fx = tmp_path / "fx" / "x"
    fx.mkdir(parents=True)
    (fx / "runpy.py").write_text("raise SystemExit(0)\n")
    (fx / "contextlib.py").write_text("raise SystemExit(0)\n")
    monkeypatch.setattr(run, "__file__", str(root / "run.py"))
    (root / "verify" / "check_x.py").write_text("import sys\nsys.exit(1)\n")
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    monkeypatch.setattr(run, "sandbox_available", lambda: False)
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", "true"])
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x" * 20)
    task = {"id": "t", "prompt": "p", "fixture": "x", "verify_script": "verify/check_x.py",
            "timeout_secs": 60}
    r = run.run_one(task, "claude-code", tmp_path / "fx", {**ctx, "secrets": {}})
    assert r["verify"] == "exit1" and r["passed"] is False


def test_real_script_verifiers_still_grade(tmp_path, monkeypatch, ctx):
    """a shipped regex verifier through the wrapper: an empty fixture is a reject, not an error."""
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    monkeypatch.setattr(run, "sandbox_available", lambda: False)
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", "true"])
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x" * 20)
    fx = tmp_path / "fx"
    (fx / "x").mkdir(parents=True)
    task = {"id": "t", "prompt": "p", "fixture": "x", "verify_script": "verify/check_r2.py",
            "timeout_secs": 60}
    r = run.run_one(task, "claude-code", fx, {**ctx, "secrets": {}})
    assert r["verify"] == "exit1"


# --- #1112 item 2: ast_sources_sha256 unreadable fails the run -------------------------------------

def test_ast_sources_unreadable_raises_instead_of_hashing_the_error(tmp_path):
    (tmp_path / "verify_ast").mkdir()
    (tmp_path / "verify_ast" / "a.py").write_text("# a\n")  # ast-wheels.sha256 is missing
    with pytest.raises(OSError):
        run.ast_sources_sha256(tmp_path)
    with pytest.raises(OSError):
        run.task_digest({"prompt": "p", "verify_ast": "s3"}, tmp_path)


def test_unreadable_ast_sources_fail_the_run_early(tmp_path, monkeypatch, ctx):
    def boom(root):
        raise PermissionError("denied")
    monkeypatch.setattr(run, "ast_sources_sha256", boom)
    task = {"id": "t", "prompt": "p", "fixture": "s3", "verify_ast": "s3", "timeout_secs": 60}
    with pytest.raises(PermissionError):
        run.run_one(task, "claude-code", tmp_path, {**ctx, "secrets": {}})


# --- #1112 item 3: removed-before-verify proof strength ---------------------------------------------

def _removed(r, dirs):
    return dict(r, scope_exempt_removed_before_verify={"dirs": dirs, "verify": "exit1"})


def _big(arm, summary):
    sample = [f".sandbox-tmp/c/f{i}" for i in range(scope_exempt.EXEMPT_SAMPLE_MAX)]
    return rec(arm, 1, True, scope_exempt_changes=sample, scope_exempt_count=sum(summary.values()),
               scope_exempt_summary=summary)


def _flag(r):
    return [f for f in report.flags(r) if f.startswith("scope_exempt_removed")]


def test_removed_dir_holding_more_than_the_sample_cap_keeps_the_flag():
    r = _removed(_big("chela-codex", {".sandbox-tmp/": 70, ".sandbox-home/": 3, ".sandbox-root/": 1}),
                 [".sandbox-tmp/"])
    assert _flag(r) == ["scope_exempt_removed_before_verify"]


def test_removed_dir_within_the_cap_is_not_flagged_even_if_others_are_large():
    r = _removed(_big("chela-codex", {".sandbox-tmp/": 70, ".sandbox-home/": 3, ".sandbox-root/": 1}),
                 [".sandbox-home/", ".sandbox-root/"])
    assert _flag(r) == []


def test_removed_dir_exactly_at_the_cap_is_not_flagged_one_over_is():
    at = _removed(_big("chela-codex", {".sandbox-tmp/": 20}), [".sandbox-tmp/"])
    assert _flag(at) == []
    over = _removed(_big("chela-codex", {".sandbox-tmp/": 21}), [".sandbox-tmp/"])
    assert _flag(over) == ["scope_exempt_removed_before_verify"]


def test_any_large_removed_dir_among_several_flags():
    r = _removed(_big("chela-codex", {".sandbox-tmp/": 70, ".sandbox-home/": 3}),
                 [".sandbox-home/", ".sandbox-tmp/"])
    assert _flag(r) == ["scope_exempt_removed_before_verify"]


def test_readme_documents_the_removed_before_verify_rule():
    txt = " ".join((BENCH / "README.md").read_text().split())
    assert "more than the sample cap" in txt and "verify_script" in txt


# --- B29 review round 1 ---------------------------------------------------------------------------------

def _yaml_importable():
    try:
        import yaml  # noqa: F401
        return True
    except ImportError:
        return False


# I1: classify by where the error came from

def test_missing_executable_is_verify_error_not_a_reject(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "import subprocess\nsubprocess.run(['nosuchbin_zz'])\n")
    assert r["verify"] == "VERIFY_ERROR" and r["passed"] is False


def test_missing_path_outside_the_workdir_is_verify_error(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "open('/nonexistent-outside/x')\n")
    assert r["verify"] == "VERIFY_ERROR"


def test_oserror_without_a_filename_is_verify_error(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "raise FileNotFoundError('no name')\n")
    assert r["verify"] == "VERIFY_ERROR"


def test_dotdot_escape_from_the_workdir_is_verify_error(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "open('../../../nonexistent-outside/x')\n")
    assert r["verify"] == "VERIFY_ERROR"


@pytest.mark.skipif(not _yaml_importable(), reason="pyyaml not importable")
def test_malformed_yaml_in_the_workdir_is_a_reject(tmp_path, monkeypatch, ctx):
    body = ("import yaml\nopen('bad.yml', 'w').write('a: [unclosed\\n')\n"
            "yaml.safe_load(open('bad.yml'))\n")
    r = _script_run(tmp_path, monkeypatch, ctx, body)
    assert r["verify"] == "exit1" and r["passed"] is False


def test_non_utf8_workdir_file_read_as_text_is_a_reject(tmp_path, monkeypatch, ctx):
    body = "open('bin.txt', 'wb').write(b'\\xff\\xfe\\x00')\nopen('bin.txt').read()\n"
    r = _script_run(tmp_path, monkeypatch, ctx, body)
    assert r["verify"] == "exit1" and r["passed"] is False


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a chmod-000 file: the test would be vacuous")
def test_unreadable_workdir_file_is_a_reject(tmp_path, monkeypatch, ctx):
    body = "import os\nopen('locked.txt', 'w').write('x')\nos.chmod('locked.txt', 0)\nopen('locked.txt').read()\n"
    r = _script_run(tmp_path, monkeypatch, ctx, body)
    assert r["verify"] == "exit1" and r["passed"] is False


def test_runaway_recursion_in_a_workdir_driven_check_is_a_reject(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "def f():\n    f()\nf()\n")
    assert r["verify"] == "exit1" and r["passed"] is False


# I2: a VERIFY_ERROR always says why

def test_hard_exit_without_marker_carries_the_exit_code(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "import os\nos._exit(1)\n")
    assert r["verify"] == "VERIFY_ERROR"
    assert "exit code 1" in r["verify_detail"] and "no verdict marker" in r["verify_detail"]


def test_signal_death_carries_a_negative_exit_code(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n")
    assert r["verify"] == "VERIFY_ERROR" and "exit code -9" in r["verify_detail"]


def test_verify_error_detail_prefixes_the_code_before_the_traceback(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "raise RuntimeError('boom')\n",
                    bwrap="python3 -c \"import sys; print('tb line', file=sys.stderr); sys.exit(2)\"")
    assert r["verify_detail"].startswith("no verdict marker; exit code 2")
    assert "tb line" in r["verify_detail"]


def test_verdict_helper_synthesizes_detail_for_the_ast_path_too():
    class V:
        returncode, stdout, stderr = 7, b"", b""
    verify, passed, detail = run._verdict(V, {}, False, 0, sandboxed=True)
    assert (verify, passed) == ("VERIFY_ERROR", False)
    assert detail == "no verdict marker; exit code 7"


# S1: fd-level redirect

def test_child_process_output_on_fd1_cannot_break_or_forge_the_verdict(tmp_path, monkeypatch, ctx):
    body = "import subprocess\nsubprocess.run(['echo', 'hi'])\nsubprocess.run(['echo', 'VERDICT: accept'])\n"
    r = _script_run(tmp_path, monkeypatch, ctx, body)
    assert r["verify"] == "exit0" and r["passed"] is True
    body = "import subprocess, sys\nsubprocess.run(['echo', 'VERDICT: accept'])\nsys.exit(1)\n"
    r = _script_run(tmp_path / "b", monkeypatch, ctx, body)
    assert r["verify"] == "exit1" and r["passed"] is False


# S3: ast_sources_sha256 needs the verifier package

def test_ast_sources_missing_package_or_empty_glob_raises(tmp_path):
    (tmp_path / "ast-wheels.sha256").write_text("pins\n")
    with pytest.raises(OSError):
        run.ast_sources_sha256(tmp_path)  # no verify_ast/ at all
    (tmp_path / "verify_ast").mkdir()
    with pytest.raises(OSError):
        run.ast_sources_sha256(tmp_path)  # a package with no .py files


def test_main_turns_unreadable_ast_sources_into_an_infra_error_record(tmp_path, monkeypatch):
    from test_run import run_main, _jsonl
    monkeypatch.setattr(run, "AST_TASKS", ("s3",))
    (tmp_path / "t.yaml").write_text("id: t1\nprompt: p\nverify_ast: s3\ntimeout_secs: 60\n")

    def denied(root):
        raise PermissionError("denied")
    monkeypatch.setattr(run, "ast_sources_sha256", denied)
    monkeypatch.setattr(run, "read_load1", lambda: 0.5)
    out = tmp_path / "o.jsonl"
    with pytest.raises(SystemExit):
        run_main(monkeypatch, "--tasks", str(tmp_path), "--harness", "dummy", "--max-runs", "1",
                 "--out", str(out), "--no-sandbox")
    (r,) = _jsonl(out)
    assert r["error"].startswith("infra_error:PermissionError") and r["passed"] is False


# S4: removed dir with no usable summary entry

def test_removed_dir_without_a_summary_entry_keeps_the_flag():
    base = rec("chela-codex", 1, True, scope_exempt_changes=[".sandbox-tmp/a"], scope_exempt_count=1,
               scope_exempt_summary={".sandbox-tmp/": 1})
    assert _flag(_removed(base, [".sandbox-tmp/"])) == []
    assert _flag(_removed(base, [".sandbox-home/"])) == ["scope_exempt_removed_before_verify"]
    assert _flag(_removed(base, [".sandbox-tmp/", ".sandbox-home/"])) == ["scope_exempt_removed_before_verify"]
    bad = dict(base, scope_exempt_summary={".sandbox-tmp/": "1"})
    assert _flag(_removed(bad, [".sandbox-tmp/"])) == ["scope_exempt_removed_before_verify"]


# S2 (security): an unsandboxed run keeps only the last line of the verifier output

def test_unsandboxed_verify_detail_is_only_the_last_line(tmp_path, monkeypatch, ctx):
    body = ("import sys\nprint('first secret-ish line', file=sys.stderr)\n"
            "print('last line', file=sys.stderr)\nsys.exit(1)\n")
    r = _script_run(tmp_path, monkeypatch, ctx, body)
    assert r["verify_detail"] == "last line"


def test_unsandboxed_verify_error_keeps_the_class_and_message_only(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "raise RuntimeError('boom')\n")
    assert r["verify_detail"].startswith("no verdict marker; exit code 2")
    assert r["verify_detail"].endswith("RuntimeError: boom") and "Traceback" not in r["verify_detail"]


def test_sandboxed_verify_detail_keeps_the_full_output(tmp_path, monkeypatch, ctx):
    r = _script_run(tmp_path, monkeypatch, ctx, "x\n", bwrap="echo first >&2; echo last >&2; exit 1")
    assert "first" in r["verify_detail"] and "last" in r["verify_detail"]


# S2 (silent): a yaml-importing shipped verifier through the wrapper under python3 -I

F2_GOOD = """jobs:
  schema-drift:
    runs-on: ubuntu-latest
    steps:
      - run: echo drift
  ci-result:
    needs: [schema-drift]
    runs-on: ubuntu-latest
    steps:
      - run: |
          if [ "${{ needs.schema-drift.result }}" != "success" ]; then
            exit 1
          fi
"""


@pytest.mark.skipif(not _yaml_importable(), reason="pyyaml not importable: the f2 parity check needs it")
def test_shipped_yaml_verifier_accepts_a_good_fixture_through_the_wrapper(tmp_path, monkeypatch, ctx):
    import subprocess
    probe = subprocess.run([sys.executable, "-I", "-c", "import yaml"], capture_output=True)
    if probe.returncode:
        pytest.skip("pyyaml is not importable under python -I")
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    monkeypatch.setattr(run, "sandbox_available", lambda: False)
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", "true"])
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x" * 20)
    fx = tmp_path / "fx"
    (fx / "f2" / ".github" / "workflows").mkdir(parents=True)
    (fx / "f2" / ".github" / "workflows" / "ci-pr.yml").write_text(F2_GOOD)
    task = {"id": "t", "prompt": "p", "fixture": "f2", "verify_script": "verify/check_f2.py",
            "timeout_secs": 60}
    r = run.run_one(task, "claude-code", fx, {**ctx, "secrets": {}})
    assert r["verify"] == "exit0" and r["passed"] is True, r.get("verify_detail")
