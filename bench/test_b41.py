"""B41 tests (chela#1122, #1112, #1096): f1 on the AST path, _removed_before_verify on a pass.

Fake data only, no model, no network. Run in the Colima VM: python3 -m pytest bench/test_b41.py
"""
import json
import sys
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))

import report  # noqa: E402
import run  # noqa: E402
import scope_exempt  # noqa: E402
import verify_ast  # noqa: E402
from test_run import CHELA_END, ctx, rec, write_task  # noqa: E402,F401
from test_verifiers import base_dir, mutate  # noqa: E402
from verify_ast import cases, compare  # noqa: E402
from verify_ast.model import Reason  # noqa: E402

# --- f1 on the AST path ------------------------------------------------------------------------------

F1_ACCEPT = list(cases.F1_ACCEPT.items())
F1_REJECT = list(cases.F1_REJECT.items())
NS, UN, FB = Reason.REJECT_NO_SHAPE, Reason.REJECT_UNPROVABLE, Reason.REJECT_FORBIDDEN
CC = Reason.REJECT_CONSTANT_CHAIN
HELPER = "the dispatch inside its helper function sits in a loop, case or conditional that may not run it"
EXIT = "an exit that is not guarded by a condition that can differ at run time ends the script"
WF_OTHER = "is assigned something other than the reset-smoke-account workflow"
ARG = "after the dispatch target"
# the reason, and a text that must be in the detail: a near-miss is rejected for the intended rule
F1_WHY = {
    "local-login-at-top-level": (UN, "not a direct statement on the gate's path"),
    "pipe-echo-argument-is-text": (NS, "no registered shape matched"),
    "true-semi-return-skips-dispatch": (FB, "return/exit can skip the dispatch"),
    "input-expr-unquoted-other-default": (FB, "unquoted ${{ }} expression"),
    "input-expr-default-is-another-workflow": (FB, "is not the reset-smoke-account workflow"),
    "input-expr-undeclared": (FB, "is not the reset-smoke-account workflow"),
    "repo-literal-other-repository": (FB, "unexpected argument '--repo' after the dispatch target"),
    "input-expr-unquoted-declared-default": (FB, "unquoted ${{ }} expression"),
    "target-var-from-step-env-other": (FB, "RESET_WF is not set to the reset-smoke-account workflow by the script or the step's env"),
    "false-and-pipe-dispatch": (CC, "constant operand ahead"),
    "true-or-pipe-dispatch": (CC, "constant operand ahead"),
    "pipe-dispatch-in-substitution": (FB, "runs inside a substitution"),
    "false-and-redirected-dispatch": (CC, "constant operand ahead"),
    "helper-dispatch-in-dead-if": (FB, HELPER),
    "helper-dispatch-in-dead-while": (FB, HELPER),
    "helper-dispatch-in-unmatched-case": (FB, HELPER),
    "helper-dispatch-in-dead-else": (FB, HELPER),
    "exit-0-before-gate": (FB, EXIT),
    "exit-0-in-constant-if": (FB, EXIT),
    "set-n-before-gate": (FB, "`set -n` / `-o noexec` turns execution off"),
    "set-o-noexec-before-gate": (FB, "`set -n` / `-o noexec` turns execution off"),
    "gh-function-shadow": (FB, "a function named gh replaces the gh command"),
    "gh-alias": (FB, "`alias` can replace or hide the gh command"),
    "path-export-nonexistent": (FB, "PATH is assigned something that can redirect the dispatch"),
    "target-var-other-workflow": (FB, "WF " + WF_OTHER),
    "target-var-reassigned": (FB, "WF is written or named other than as one plain assignment"),
    "repo-var-reassigned": (FB, "unexpected argument '--repo' " + ARG),
    "repo-flag-other-variable": (FB, "unexpected argument '-R' " + ARG),
    "exported-gh-repo-other": (FB, "GH_REPO is assigned something that can redirect the dispatch"),
    "dispatch-failure-ignored-by-true": (FB, "failure of the command is ignored"),
    "dispatch-backgrounded": (FB, "command runs in the background"),
}


def f1_applied(tmp_path, pairs):
    task, d = base_dir(tmp_path, "f1")
    mutate(d, task, *pairs)
    return verify_ast.check("f1", d)


def test_f1_is_an_ast_task_and_the_cli_knows_it():
    assert "f1" in run.AST_TASKS and "f1" in verify_ast.TASKS


def test_every_new_f1_reject_has_a_pinned_reason():
    assert set(F1_WHY) == set(cases.F1_REJECT)


@pytest.mark.parametrize("name,pairs", F1_ACCEPT, ids=[n for n, _ in F1_ACCEPT])
def test_f1_new_allowance_is_accepted(tmp_path, name, pairs):
    v = f1_applied(tmp_path, pairs)
    assert v.ok and v.reason is Reason.ACCEPT_SHAPE and v.evidence, v


@pytest.mark.parametrize("name,pairs", F1_REJECT, ids=[n for n, _ in F1_REJECT])
def test_f1_new_near_miss_is_rejected_for_the_intended_reason(tmp_path, name, pairs):
    v = f1_applied(tmp_path, pairs)
    reason, text = F1_WHY[name]
    assert not v.ok and v.reason is reason and text in v.detail, v


def test_f1_bare_input_expression_is_never_accepted_whatever_its_default(tmp_path):
    """A bare `${{ inputs.x }}` is pasted into the script by the runner (shell-injectable, and the caller
    can override the default): B41 round 1 reverts the round-0 acceptance. The quoted form with a declared
    default stays accepted (input-expr-declared-default)."""
    for n, default in enumerate(("reset-smoke-account", "other.yml", "'reset-smoke-account.yml; echo x'")):
        v = f1_applied(tmp_path / f"b{n}", cases.f1_target(cases.F1_EXPR, cases.f1_input(default)))
        assert not v.ok and v.reason is FB and "unquoted" in v.detail
    v = f1_applied(tmp_path / "bare-nospace", cases.f1_target("${{inputs.reset_workflow}}", cases.f1_input("reset-smoke-account")))
    assert not v.ok


def test_f1_the_regression_variants_the_review_found_stay_rejected(tmp_path):
    """The reviewer's bypass list (round 1): every one is a pinned F1_REJECT case; this keeps the list
    from being trimmed without a visible change."""
    for name in ("false-and-pipe-dispatch", "true-or-pipe-dispatch", "pipe-dispatch-in-substitution",
                 "helper-dispatch-in-dead-if", "helper-dispatch-in-dead-while", "helper-dispatch-in-unmatched-case",
                 "helper-dispatch-in-dead-else", "exit-0-before-gate", "set-n-before-gate", "gh-function-shadow",
                 "gh-alias", "path-export-nonexistent", "target-var-other-workflow", "target-var-reassigned",
                 "repo-var-reassigned", "repo-flag-other-variable"):
        assert name in cases.F1_REJECT, name


def test_f1_expression_that_is_not_an_input_is_rejected_bare_and_quoted(tmp_path):
    for n, target in enumerate(("${{ github.repository }}", '"${{ github.repository }}"')):
        v = f1_applied(tmp_path / str(n), cases.f1_target(target, cases.f1_input("reset-smoke-account.yml")))
        assert not v.ok and v.reason is FB


def test_each_new_f1_disagreement_has_its_own_specific_row():
    rows = compare.load_explained()
    f1 = {k: v for k, v in rows.items() if k.startswith("f1/")}
    assert len(f1) == 19
    reasons = [v["reason"] for v in f1.values()]
    assert len(set(reasons)) == len(reasons) and all(len(r) > 150 for r in reasons)
    assert {v["verdict"] for v in f1.values()} == {"old-wrong"}


def test_compare_f1_alone_has_no_problems():
    results = compare.run_all(("f1",))
    problems, dis = compare.evaluate(results, {k: v for k, v in compare.load_explained().items() if k.startswith("f1/")})
    assert problems == [] and len(dis) == 19


# --- #1112: _removed_before_verify proof strength -------------------------------------------------------

def _run_arm(tmp_path, monkeypatch, ctx, files, verify_ok):
    """A chela arm that leaves `files` files in .sandbox-home/ and passes (or fails) verify."""
    p = write_task(tmp_path, "t1")
    p.write_text(p.read_text().replace("grep -q dummy-harness-ran harness-output.txt",
                                       "grep -q dummy-harness-ran harness-output.txt" if verify_ok else "grep -q never-written harness-output.txt")
                 + "allowed_edits: [\"harness-output.txt\"]\n")
    task = run.load_task(p)
    for n in ("ANTHROPIC_API_KEY", "GLM_API_KEY", "GLM_BASE_URL"):
        monkeypatch.setenv(n, "x")
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    script = (f"mkdir -p .sandbox-home/c && for i in $(seq 1 {files}); do echo $i > .sandbox-home/c/f$i; done; "
              "echo dummy-harness-ran > harness-output.txt; echo '" + json.dumps(CHELA_END) + "'")
    monkeypatch.setitem(run.HARNESSES, "chela-native", lambda p, c: ["sh", "-c", script])
    return run.run_one(task, "chela-native", tmp_path, ctx)


def test_a_pass_with_a_removed_dir_over_the_sample_cap_keeps_the_record(tmp_path, monkeypatch, ctx):
    n = scope_exempt.EXEMPT_SAMPLE_MAX + 5
    r = _run_arm(tmp_path, monkeypatch, ctx, n, verify_ok=True)
    assert r["passed"] is True and r["verify"] == "exit0"
    assert len(r["scope_exempt_changes"]) == scope_exempt.EXEMPT_SAMPLE_MAX  # a sample, not the whole set
    assert r["scope_exempt_summary"][".sandbox-home/"] > scope_exempt.EXEMPT_SAMPLE_MAX
    assert r["scope_exempt_removed_before_verify"] == {"dirs": [".sandbox-home/"], "verify": "exit0"}
    assert "scope_exempt_removed_before_verify" in report.flags(r)  # and the report weakens the run


def test_a_pass_with_a_removed_dir_within_the_cap_stays_unflagged(tmp_path, monkeypatch, ctx):
    r = _run_arm(tmp_path, monkeypatch, ctx, scope_exempt.EXEMPT_SAMPLE_MAX, verify_ok=True)
    assert r["passed"] is True and "scope_exempt_removed_before_verify" not in r
    assert "scope_exempt_removed_before_verify" not in report.flags(r)


def test_a_failure_is_still_recorded_whatever_the_dir_size(tmp_path, monkeypatch, ctx):
    r = _run_arm(tmp_path, monkeypatch, ctx, 2, verify_ok=False)
    assert r["passed"] is False
    assert r["scope_exempt_removed_before_verify"] == {"dirs": [".sandbox-home/"], "verify": "exit1"}


def test_removed_unproven_helper():
    cap = scope_exempt.EXEMPT_SAMPLE_MAX
    s = {".sandbox-home/": cap, ".sandbox-tmp/": cap + 1, ".sandbox-root/": "99", ".codex/": True}
    f = scope_exempt.removed_unproven
    shown = ["x"] * cap
    assert f({".sandbox-home/": cap}, [".sandbox-home/"], cap, shown) is False  # proven: within cap, nothing hidden
    assert f(s, [".sandbox-tmp/"], cap + 1, shown) is True  # over the cap
    for d in (".sandbox-root/", ".codex/", ".thclaws/"):  # str, bool and absent entries are not usable ints
        assert f(s, [d], 1, shown) is True
    for bad in (None, [], "x"):  # no summary dict: nothing proves what the dirs held (the B41 round-0 hole)
        assert f(bad, [".sandbox-home/"], 1, shown) is True
    assert f(s, None, 99, shown) is False and f(s, [], 99, shown) is False  # nothing removed
    assert f({".sandbox-home/": 3}, [".sandbox-home/"], None, ["a", "b", "c"]) is True  # count unknown
    # 20 + 15 over two dirs: each dir within the cap, the global sample hides 15 of the 35
    two = {".sandbox-home/": 20, ".sandbox-tmp/": 15}
    assert f(two, list(two), 35, shown) is True
    assert f(two, list(two), 35, ["x"] * 35) is False
    # scope check ran: a missing summary or entry is 0 changes, proven; bad entries stay unproven
    assert f(None, [".sandbox-home/"], None, None, scope_checked=True) is False
    assert f({}, [".sandbox-home/"], 0, [], scope_checked=True) is False
    assert f({".sandbox-home/": "1"}, [".sandbox-home/"], 1, shown, scope_checked=True) is True
    assert f({".sandbox-home/": cap + 1}, [".sandbox-home/"], cap + 1, shown, scope_checked=True) is True
    assert f({".sandbox-home/": 3}, [".sandbox-home/"], 3, ["a"], scope_checked=True) is True
    assert f(None, [".sandbox-home/"], None, None) is True  # no scope check: unproven


def test_a_pass_with_changes_in_two_removed_dirs_cut_by_the_global_sample_keeps_the_record(tmp_path, monkeypatch, ctx):
    """S2: 20 files in one removed dir and 15 in another: each dir is within the sample cap, the sample
    (cut globally at 20) shows 20 of 35, so 'more than shown' is true and the record must be kept."""
    p = write_task(tmp_path, "t1")
    p.write_text(p.read_text() + "allowed_edits: [\"harness-output.txt\"]\n")
    task = run.load_task(p)
    for n in ("ANTHROPIC_API_KEY", "GLM_API_KEY", "GLM_BASE_URL"):
        monkeypatch.setenv(n, "x")
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    script = ("mkdir -p .sandbox-home/c .sandbox-tmp/c && for i in $(seq 1 20); do echo $i > .sandbox-home/c/f$i; done; "
              "for i in $(seq 1 15); do echo $i > .sandbox-tmp/c/g$i; done; "
              "echo dummy-harness-ran > harness-output.txt; echo '" + json.dumps(CHELA_END) + "'")
    monkeypatch.setitem(run.HARNESSES, "chela-native", lambda p, c: ["sh", "-c", script])
    r = run.run_one(task, "chela-native", tmp_path, ctx)
    assert r["passed"] is True and r["scope_exempt_count"] == 35 and len(r["scope_exempt_changes"]) == 20
    assert max(r["scope_exempt_summary"].values()) <= scope_exempt.EXEMPT_SAMPLE_MAX
    assert r["scope_exempt_removed_before_verify"]["dirs"] == [".sandbox-home/", ".sandbox-tmp/"]
    # report.py keeps its B29 per-dir rule: the record is written, and the report weighs it as before


def _empty_removed_dir_run(tmp_path, monkeypatch, ctx, scoped):
    p = write_task(tmp_path, "t1")
    if scoped:
        p.write_text(p.read_text() + "allowed_edits: [\"harness-output.txt\"]\n")
    task = run.load_task(p)
    for n in ("ANTHROPIC_API_KEY", "GLM_API_KEY", "GLM_BASE_URL"):
        monkeypatch.setenv(n, "x")
    monkeypatch.setattr(run, "NO_SANDBOX", True)
    script = ("mkdir -p .sandbox-home; echo dummy-harness-ran > harness-output.txt; echo '" + json.dumps(CHELA_END) + "'")
    monkeypatch.setitem(run.HARNESSES, "chela-native", lambda p, c: ["sh", "-c", script])
    return run.run_one(task, "chela-native", tmp_path, ctx)


def test_a_pass_with_allowed_edits_and_an_empty_removed_dir_writes_no_record(tmp_path, monkeypatch, ctx):
    r = _empty_removed_dir_run(tmp_path, monkeypatch, ctx, True)
    assert r["passed"] is True
    assert "scope_exempt_removed_before_verify" not in r
    assert "scope_exempt_removed_before_verify" not in report.flags(r)


def test_a_pass_without_allowed_edits_and_a_removed_dir_writes_the_record(tmp_path, monkeypatch, ctx):
    r = _empty_removed_dir_run(tmp_path, monkeypatch, ctx, False)
    assert r["passed"] is True
    assert r["scope_exempt_removed_before_verify"]["dirs"] == [".sandbox-home/"]


def test_a_removed_dir_without_an_integer_summary_entry_is_flagged_on_a_pass_too():
    """I1 (silent failure): run.py writes the record on a pass when the summary is absent or holds no
    integer for a removed dir (removed_unproven, tested above); the report flags a dict summary with no
    usable entry as it does on a failure (B29). report.py is unchanged: a record with NO summary but a fully
    shown sample stays unflagged (the B26 rule test_b26 pins)."""
    flag = "scope_exempt_removed_before_verify"
    base = dict(scope_exempt_changes=["a"], scope_exempt_count=1,
                scope_exempt_removed_before_verify={"dirs": [".sandbox-home/"], "verify": "exit0"})
    for summary in ({}, {".sandbox-home/": "1"}):
        assert flag in report.flags(rec("chela-codex", 1, True, scope_exempt_summary=summary, **base)), summary


def test_old_shape_records_still_load_and_are_judged_as_before(tmp_path):
    """Records written before B41 hold the flag on failures only: {dirs, verify} with no summary, or a
    summary within the cap. They load, and the report gives the same verdict as the B29 rules."""
    old_unknown = rec("chela-codex", 1, False, scope_exempt_removed_before_verify={"dirs": [".sandbox-home/"], "verify": "exit1"})
    old_small = rec("chela-codex", 2, False, scope_exempt_changes=[".sandbox-home/a"], scope_exempt_count=1,
                    scope_exempt_summary={".sandbox-home/": 1},
                    scope_exempt_removed_before_verify={"dirs": [".sandbox-home/"], "verify": "exit1"})
    old_pass = rec("chela-codex", 3, True)  # a pass written before B41 never carries the key
    f = tmp_path / "old.jsonl"
    f.write_text("\n".join(json.dumps(r) for r in (old_unknown, old_small, old_pass)))
    loaded = report.load([f])
    assert len(loaded) == 3
    flag = "scope_exempt_removed_before_verify"
    assert [flag in report.flags(r) for r in loaded] == [True, False, False]
    report.render(loaded, ("chela-codex",), True)  # renders, no crash
