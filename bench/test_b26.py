"""B26 tests (chela#1103 items 1-3, chela#1100 wiring). Fake data only, no model, no network.
Run in the Colima VM: python3 -m pytest bench/test_b26.py"""
import json
import subprocess
import sys
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))

import report  # noqa: E402
import run  # noqa: E402
import scope_exempt  # noqa: E402
from test_run import (CHELA_END, _fake_homes, _scope_run, _stub_run_one, ctx, rec,  # noqa: E402,F401
                      sandbox_on, write_task)

def _sol(tmp_path, monkeypatch, ctx, script, arm="codex-sol"):
    _fake_homes(tmp_path, monkeypatch)
    return _stub_run_one(tmp_path, monkeypatch, arm, {**ctx, "secrets": {}}, script=script)


def _echo(*lines):
    return "; ".join("printf '%s\\n' '" + l.replace("'", "'\\''") + "'" for l in lines)


# --- #1103.1 codex-sol --json and stream kinds -----------------------------------------------------

def test_codex_sol_runs_json_events_and_plain_codex_does_not(ctx):
    sol = run.HARNESSES["codex-sol"]("P", ctx)
    assert sol == ["codex", "exec", "--json", "-m", "gpt-6.2-sol", "-s", "workspace-write",
                   "--skip-git-repo-check", "P"]
    assert "--json" not in run.HARNESSES["codex"]("P", ctx)


def test_stream_kinds_are_declared_per_arm():
    assert run.STREAM_KIND["codex"] == "plain" and run.STREAM_KIND["codex-sol"] == "jsonl"
    assert all(run.STREAM_KIND.get(a, "json") == "json" for a in
               ("claude-code", "chela-native", "chela-glm", "chela-codex", "thclaws"))


def test_codex_sol_non_json_lines_are_noise_and_a_broken_json_line_is_an_error(tmp_path, monkeypatch, ctx):
    ev = json.dumps({"type": "turn.started"})
    r = _sol(tmp_path, monkeypatch, ctx,
             _echo("Reading prompt from stdin...", ev, "plain stderr text", '{"type": "item.comp', ev))
    assert r["stream_event_counts"] == {"turn.started": 2}
    assert r["stream_noise_lines"] == 2
    assert r["stream_parse_errors"] == 1  # a line that starts a JSON object and does not parse


def test_codex_sol_plain_noise_alone_is_not_a_parse_error(tmp_path, monkeypatch, ctx):
    r = _sol(tmp_path, monkeypatch, ctx, _echo("a", "b", "c"))
    assert "stream_parse_errors" not in r and r["stream_noise_lines"] == 3
    assert report.flags(rec("codex-sol", 1, True, stream_noise_lines=3)) == []


def test_plain_codex_declares_no_json_stream_and_counts_nothing(tmp_path, monkeypatch, ctx):
    r = _sol(tmp_path, monkeypatch, ctx, _echo("plain text", '{"half', "more"), arm="codex")
    for k in ("stream_parse_errors", "stream_noise_lines", "stream_parse_error_samples"):
        assert k not in r


def test_codex_usage_is_summed_from_turn_completed_and_kept_out_of_tokens(tmp_path, monkeypatch, ctx):
    def done(i, c, o):
        return json.dumps({"type": "turn.completed",
                           "usage": {"input_tokens": i, "cached_input_tokens": c, "output_tokens": o}})
    r = _sol(tmp_path, monkeypatch, ctx, _echo(done(100, 40, 7), done(50, 10, 3)))
    assert r["codex_usage"] == {"input_tokens": 150, "cached_input_tokens": 50, "output_tokens": 10,
                                "turns": 2}
    assert "tokens" not in r and r["metrics_unavailable"] is True


@pytest.mark.parametrize("usage", [{"input_tokens": 1}, {"input_tokens": True, "cached_input_tokens": 0,
                                                          "output_tokens": 1}, "x", None])
def test_codex_usage_absent_when_not_provable(tmp_path, monkeypatch, ctx, usage):
    r = _sol(tmp_path, monkeypatch, ctx, _echo(json.dumps({"type": "turn.completed", "usage": usage})))
    assert "codex_usage" not in r


# --- #1103.2 chela-codex parse errors: counted, with a redacted sample ----------------------------

def test_chela_arm_non_json_lines_stay_counted_with_a_bounded_redacted_sample(tmp_path, monkeypatch, ctx):
    r = _sol(tmp_path, monkeypatch, ctx,
             _echo("[chela] WARNING: one", "two " + "x" * 300, "three", "four", json.dumps(CHELA_END)),
             arm="chela-codex")
    assert r["stream_parse_errors"] == 4
    s = r["stream_parse_error_samples"]
    assert len(s) == 3 and s[0] == "[chela] WARNING: one" and len(s[1]) <= 120


def test_parse_error_sample_goes_through_the_secret_scrubber(tmp_path, monkeypatch, ctx):
    _fake_homes(tmp_path, monkeypatch)
    r = _stub_run_one(tmp_path, monkeypatch, "chela-codex", {**ctx, "secrets": {"K": "sekrit-value-123"}},
                      script=_echo("token sekrit-value-123 leaked", json.dumps(CHELA_END)))
    assert "sekrit-value-123" not in json.dumps(r)


# --- #1103.3 exempt-change summary, count past the sample ----------------------------------------

def test_exempt_summary_counts_every_category(tmp_path, monkeypatch, ctx):
    many = [f".sandbox-tmp/node-compile-cache/v/f{i:02d}" for i in range(30)]
    r = _scope_run(tmp_path, monkeypatch, ctx, "chela-native", many + [".sandbox-home/a"])
    assert r["scope_exempt_count"] == 31 and len(r["scope_exempt_changes"]) == 20
    assert r["scope_exempt_summary"] == {".sandbox-home/": 1, ".sandbox-tmp/": 30}


def test_exempt_summary_names_pycache_and_vitest_cache(tmp_path, monkeypatch, ctx):
    r = _scope_run(tmp_path, monkeypatch, ctx, "claude-code",
                   ["a/__pycache__/x.pyc", "b/__pycache__/y.pyc", "node_modules/.vitest-cache/r"])
    assert r["scope_exempt_summary"] == {"__pycache__": 2, "node_modules/.vitest-cache": 1}


def test_exempt_category_matches_is_scope_exempt():
    pf = scope_exempt.arm_prefixes("chela-codex")
    for f in (".sandbox-home/x", ".sandbox-root", "a/__pycache__/m", "n/node_modules/.vitest-cache/r"):
        assert scope_exempt.exempt_category(f, pf) is not None and scope_exempt.is_scope_exempt(f, pf)
    for f in ("src/a.ts", ".sandbox-homeX/e", ".codex/x"):
        assert scope_exempt.exempt_category(f, pf) is None and not scope_exempt.is_scope_exempt(f, pf)


def _big(arm, **extra):
    sample = [f".sandbox-tmp/node-compile-cache/f{i}" for i in range(20)]
    return rec(arm, 1, True, scope_exempt_changes=sample, scope_exempt_count=74,
               scope_exempt_summary={".sandbox-tmp/": 70, ".sandbox-home/": 3, ".sandbox-root/": 1}, **extra)


def _exempt_flags(r):
    return [f for f in report.flags(r) if f.startswith("scope_exempt")]


def test_large_fully_exempt_set_with_a_matching_summary_is_not_weakened():
    assert _exempt_flags(_big("chela-codex")) == []


@pytest.mark.parametrize("edit", [
    {"scope_exempt_summary": {".sandbox-tmp/": 70, ".sandbox-home/": 3}},          # sums to 73, not 74
    {"scope_exempt_summary": {".sandbox-tmp/": 73, ".codex/": 1}},                 # another arm's dir
    {"scope_exempt_summary": {"src/": 74}},                                         # not a category
    {"scope_exempt_summary": {".sandbox-tmp/": -1, ".sandbox-home/": 75}},
    {"scope_exempt_summary": None},
])
def test_truncated_set_stays_unknown_unless_the_summary_proves_it(edit):
    r = {**_big("chela-codex"), **edit}
    if r["scope_exempt_summary"] is None:
        del r["scope_exempt_summary"]
    assert "scope_exempt_changes=unknown" in report.flags(r)


@pytest.mark.parametrize("bad", ["x", [1], {"a": "b"}, {"a": True}, {1: 2}])
def test_summary_type_is_validated(bad):
    r = {**_big("chela-codex"), "scope_exempt_summary": bad}
    assert "scope_exempt_summary" in (report._invalid(r) or "")


def test_summary_for_a_sample_with_non_exempt_paths_still_flags_them():
    r = _big("chela-codex")
    r["scope_exempt_changes"][0] = "src/evil.ts"
    assert "scope_exempt_changes=1" in report.flags(r)


def _removed(r):
    return dict(r, scope_exempt_removed_before_verify={"dirs": [".sandbox-home/"], "verify": "exit1"})


def test_removed_before_verify_follows_the_exempt_accounting():
    full = _removed(_big("chela-codex"))  # every change is accounted for as an arm cache dir
    assert [f for f in report.flags(full) if f.startswith("scope_exempt_removed")] == []
    small = _removed(rec("chela-native", 1, True, scope_exempt_changes=[".sandbox-home/a"],
                         scope_exempt_count=1))
    assert [f for f in report.flags(small) if f.startswith("scope_exempt_removed")] == []
    unknown = _removed(dict(_big("chela-codex"), scope_exempt_summary=None))
    del unknown["scope_exempt_summary"]
    assert "scope_exempt_removed_before_verify" in report.flags(unknown)
    none_at_all = _removed(rec("chela-native", 1, True))  # no record of what was removed
    assert "scope_exempt_removed_before_verify" in report.flags(none_at_all)


def test_new_keys_are_info_classified():
    for k in ("scope_exempt_summary", "stream_noise_lines", "stream_parse_error_samples", "codex_usage"):
        assert k in report.INFO_KEYS and k not in report.WEAKENING_KEYS


# --- #1100 AST verifiers wired into run.py -------------------------------------------------------

def test_s3_b4_and_f1_tasks_grade_by_the_ast_verifier():
    import yaml
    t = {n: yaml.safe_load((BENCH / p).read_text()) for n, p in
         (("s3", "tasks/batch4/s3.yaml"), ("b4", "tasks/batch1/b4.yaml"), ("f1", "tasks/batch2/f1.yaml"))}
    assert t["s3"]["verify_ast"] == "s3" and "verify_script" not in t["s3"]
    assert t["b4"]["verify_ast"] == "b4" and "verify_script" not in t["b4"]
    assert t["f1"]["verify_ast"] == "f1" and "verify_script" not in t["f1"]  # B41, chela#1122
    assert set(run.AST_TASKS) == {"s3", "b4", "f1"}


def test_load_task_accepts_verify_ast_and_rejects_an_unknown_checker(tmp_path):
    p = tmp_path / "t.yaml"
    p.write_text("id: x\nprompt: p\nverify_ast: s3\n")
    assert run.load_task(p)["verify_ast"] == "s3"
    p.write_text("id: x\nprompt: p\nverify_ast: zz\n")
    with pytest.raises(SystemExit):
        run.load_task(p)


def test_task_digest_covers_the_ast_verifier_sources(tmp_path):
    (tmp_path / "verify_ast").mkdir()
    for n in ("check_s3.py", "model.py", "_ts.py", "_deps.py", "parse.py", "cli.py", "__init__.py"):
        (tmp_path / "verify_ast" / n).write_text("# v1\n")
    (tmp_path / "ast-wheels.sha256").write_text("pins\n")
    task = {"prompt": "p", "verify_ast": "s3", "fixture": "f"}
    base = run.task_digest(task, tmp_path)
    assert run.task_digest(task, tmp_path) == base
    assert run.task_digest(dict(task, verify_ast="b4"), tmp_path) != base
    (tmp_path / "verify_ast" / "check_s3.py").write_text("# v2\n")
    assert run.task_digest(task, tmp_path) != base
    base2 = run.task_digest(task, tmp_path)
    (tmp_path / "ast-wheels.sha256").write_text("other pins\n")
    assert run.task_digest(task, tmp_path) != base2


def test_cli_exit_codes(tmp_path):
    cli = BENCH / "verify_ast" / "cli.py"

    def go(*args):
        return subprocess.run([sys.executable, "-I", str(cli), *args], cwd=tmp_path,
                              capture_output=True, text=True)
    r = go("s3")  # an empty workdir has no target file: a reject, exit 1
    assert r.returncode == 1 and "reject" in r.stdout
    assert go("zz").returncode == 2  # unknown checker: not a verdict
    assert go().returncode == 2


def _ast_run(tmp_path, monkeypatch, ctx, task_id, fix_dir):
    """run_one for the dummy-like stub arm whose script copies `fix_dir` (a fixed tree) in."""
    import test_verifiers as tv
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", f"cp -R {fix_dir}/. ."])
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x" * 20)
    task = {"id": "t", "prompt": "p", "fixture": task_id, "verify_ast": task_id, "timeout_secs": 60}
    fx = tmp_path / "fx"
    (fx / task_id).mkdir(parents=True)
    _, base = tv.base_dir(tmp_path / "unfixed", task_id)
    return run.run_one(task, "claude-code", fx, {**ctx, "secrets": {}}), base


@pytest.mark.parametrize("task_id", ["s3", "b4"])
def test_run_one_grades_with_the_ast_verifier(tmp_path, monkeypatch, ctx, task_id):
    import test_verifiers as tv
    _, fixed = tv.base_dir(tmp_path / "fixed", task_id)  # the stored base fix
    r, _ = _ast_run(tmp_path, monkeypatch, ctx, task_id, fixed)
    assert r["verify"] == "exit0" and r["passed"] is True, r
    # an empty tree (no fix at all) is rejected, not an error
    empty = tmp_path / "empty"
    empty.mkdir()
    r2, _ = _ast_run(tmp_path / "again", monkeypatch, ctx, task_id, empty)
    assert r2["verify"] == "exit1" and r2["passed"] is False, r2


def test_ast_verifier_crash_is_inconclusive_not_a_fail(tmp_path, monkeypatch, ctx):
    monkeypatch.setattr(run, "AST_CLI", tmp_path / "missing-cli.py")
    r, _ = _ast_run(tmp_path, monkeypatch, ctx, "s3", tmp_path)
    assert r["verify"] == "VERIFY_ERROR" and r["passed"] is False
    assert "verify=VERIFY_ERROR" in report.flags(rec("claude-code", 1, False, verify="VERIFY_ERROR"))


# --- B26 review round 1 ----------------------------------------------------------------------------

def test_codex_sol_jsonl_stream_with_no_parsed_event_is_weakened(tmp_path, monkeypatch, ctx):
    r = _sol(tmp_path, monkeypatch, ctx, _echo("only stderr noise"))
    assert r["stream_no_events"] is True
    assert "stream_no_events" in report.flags(rec("codex-sol", 1, True, stream_no_events=True))
    ok = _sol(tmp_path / "b", monkeypatch, ctx, _echo(json.dumps({"type": "turn.started"}), "noise"))
    assert "stream_no_events" not in ok
    plain = _sol(tmp_path / "c", monkeypatch, ctx, _echo("x"), arm="codex")
    assert "stream_no_events" not in plain


def test_noise_line_holding_a_type_object_is_a_parse_error(tmp_path, monkeypatch, ctx):
    ev = json.dumps({"type": "turn.started"})
    r = _sol(tmp_path, monkeypatch, ctx, _echo(ev, 'WARN interleaved {"type": "item.comp', "plain"))
    assert r["stream_parse_errors"] == 1 and r["stream_noise_lines"] == 1


def test_cli_prints_a_verdict_marker(tmp_path):
    cli = BENCH / "verify_ast" / "cli.py"
    r = subprocess.run([sys.executable, "-I", str(cli), "s3"], cwd=tmp_path, capture_output=True, text=True)
    assert r.returncode == 1 and r.stdout.startswith("VERDICT: reject")


def _stub_ast_cli(tmp_path, monkeypatch, body):
    d = tmp_path / "astbench" / "verify_ast"
    d.mkdir(parents=True)
    (d / "cli.py").write_text(body)
    monkeypatch.setattr(run, "AST_CLI", d / "cli.py")


def _ast_stub_run(tmp_path, monkeypatch, ctx, body, secrets=None):
    _stub_ast_cli(tmp_path, monkeypatch, body)
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", "true"])
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x" * 20)
    fx = tmp_path / "fx"
    (fx / "s3").mkdir(parents=True)
    task = {"id": "t", "prompt": "p", "fixture": "s3", "verify_ast": "s3", "timeout_secs": 60}
    return run.run_one(task, "claude-code", fx, {**ctx, "secrets": secrets or {}})


def test_exit1_without_the_marker_is_verify_error_not_a_reject(tmp_path, monkeypatch, ctx):
    r = _ast_stub_run(tmp_path, monkeypatch, ctx, "import sys\nsys.exit(1)\n")
    assert r["verify"] == "VERIFY_ERROR" and r["passed"] is False


def test_exit0_without_the_marker_is_verify_error(tmp_path, monkeypatch, ctx):
    r = _ast_stub_run(tmp_path, monkeypatch, ctx, "import sys\nsys.exit(0)\n")
    assert r["verify"] == "VERIFY_ERROR" and r["passed"] is False


def test_marker_must_match_the_exit_code(tmp_path, monkeypatch, ctx):
    r = _ast_stub_run(tmp_path, monkeypatch, ctx, "import sys\nprint('VERDICT: accept')\nsys.exit(1)\n")
    assert r["verify"] == "VERIFY_ERROR"


def test_exit1_with_the_marker_is_a_reject_and_exit0_an_accept(tmp_path, monkeypatch, ctx):
    r = _ast_stub_run(tmp_path, monkeypatch, ctx, "import sys\nprint('VERDICT: reject x')\nsys.exit(1)\n")
    assert r["verify"] == "exit1" and r["passed"] is False
    r = _ast_stub_run(tmp_path / "b", monkeypatch, ctx, "import sys\nprint('VERDICT: accept')\nsys.exit(0)\n")
    assert r["verify"] == "exit0" and r["passed"] is True


def test_verify_detail_is_redacted_and_clipped(tmp_path, monkeypatch, ctx):
    body = ("import sys\nprint('VERDICT: reject ' + 'z' * 2000)\n"
            "print('leak sekrit-value-123', file=sys.stderr)\nsys.exit(1)\n")
    r = _ast_stub_run(tmp_path, monkeypatch, ctx, body, secrets={"K": "sekrit-value-123"})
    assert "sekrit-value-123" not in json.dumps(r)
    assert 0 < len(r["verify_detail"]) <= run.VERIFY_DETAIL_CLIP
    assert "verify_detail" in report.INFO_KEYS and "stream_no_events" in report.WEAKENING_KEYS


def test_cli_main_maps_a_crash_to_2_not_1(monkeypatch, capsys):
    import verify_ast
    from verify_ast import cli
    from verify_ast import _deps

    def boom(task, wd):
        raise RuntimeError("shape crashed")
    monkeypatch.setattr(verify_ast, "check", boom)
    assert cli.main(["cli.py", "s3"]) == 2
    monkeypatch.setattr(verify_ast, "check", lambda t, w: (_ for _ in ()).throw(_deps.DepsError("no wheels")))
    assert cli.main(["cli.py", "s3"]) == 2
    assert "VERDICT" not in capsys.readouterr().out


def test_cli_main_maps_a_failing_print_to_2(monkeypatch):
    import verify_ast
    from verify_ast import cli, model
    v = model.Verdict("s3", False, model.Reason.REJECT_NO_SHAPE)
    monkeypatch.setattr(verify_ast, "check", lambda t, w: v)

    def bad_print(*a, **k):
        raise OSError("closed")
    monkeypatch.setattr("builtins.print", bad_print)
    assert cli.main(["cli.py", "s3"]) == 2


def test_exempt_category_none_for_an_exempt_path_fails_loudly(monkeypatch):
    pf = scope_exempt.arm_prefixes("chela-native")
    assert scope_exempt.summarize_exempt([".sandbox-home/a", ".sandbox-home/b"], pf) == {".sandbox-home/": 2}
    monkeypatch.setattr(scope_exempt, "exempt_category", lambda f, p: None)
    with pytest.raises(AssertionError, match="no category"):
        scope_exempt.summarize_exempt([".sandbox-home/a"], pf)


def test_readme_documents_the_plain_codex_arm_not_counting_parse_errors():
    txt = (BENCH / "README.md").read_text()
    assert "plain `codex` arm no longer records `stream_parse_errors`" in txt
