"""Tests for the regex-vs-AST compare tool (B24, chela#1060 part 2): the real run must leave 0
unexplained disagreements, and the tool must fail on each way an explained file can be wrong.
Run in the Colima VM:  python3 -m pytest bench/test_ast_compare.py
"""
import sys
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))

from verify_ast import compare  # noqa: E402


@pytest.fixture(scope="module")
def results():
    return compare.run_all()


def test_f1_is_covered_by_compare(results):
    """B41 (chela#1122): f1 is graded by the AST verifier, so compare covers it like s3 and b4."""
    assert "f1" in compare.TASKS and {r.case.task for r in results} == {"s3", "b4", "f1"}
    cats = {compare.category(r.case.id) for r in results if r.case.task == "f1"}
    assert cats == set(compare.CATEGORIES)
    assert compare.main(["--task", "f1"]) == 0


def test_every_case_is_compared(results):
    ids = [r.case.id for r in results]
    assert len(ids) == len(set(ids)) and len(ids) >= 150
    for task in ("s3", "b4", "f1"):
        assert any(i.startswith(f"{task}/probe/") for i in ids) and any(i.startswith(f"{task}/new-accept/") for i in ids)
    assert any(i.startswith("b4/split/probe/") for i in ids) and any("/run/" in i for i in ids)


def test_real_run_has_zero_unexplained_rows(results):
    problems, dis = compare.evaluate(results, compare.load_explained())
    assert problems == [], problems
    assert dis, "the allowance cases must show up as disagreements"


def test_ast_never_accepts_a_wrong_fix(results):
    assert [r.case.id for r in results if r.case.label == "wrong" and r.ast_ok] == []


def test_ast_accepts_every_valid_case_the_regex_accepts(results):
    assert [r.case.id for r in results if r.case.label == "valid" and r.regex_ok and not r.ast_ok] == []


def test_main_exit_codes(capsys):
    assert compare.main([]) == 0
    capsys.readouterr()


def test_unexplained_disagreement_fails(results):
    explained = compare.load_explained()
    victim = next(iter(explained))
    problems, _ = compare.evaluate(results, {k: v for k, v in explained.items() if k != victim})
    assert [(k, c) for k, c, _ in problems] == [("unexplained", victim)]


def test_stale_and_unknown_rows_fail(results):
    explained = compare.load_explained()
    agreeing = next(r.case.id for r in results if not r.disagree)
    rows = dict(explained)
    rows[agreeing] = {"case": agreeing, "verdict": "old-wrong", "reason": "x"}
    rows["s3/no-such-case"] = {"case": "s3/no-such-case", "verdict": "old-wrong", "reason": "x"}
    kinds = {(k, c) for k, c, _ in compare.evaluate(results, rows)[0]}
    assert kinds == {("stale-row", agreeing), ("stale-row", "s3/no-such-case")}


def test_verdict_must_match_the_label_and_carry_a_reason(results):
    explained = compare.load_explained()
    victim = next(iter(explained))
    rows = dict(explained)
    rows[victim] = {"case": victim, "verdict": "known-conservative", "reason": "x"}
    assert {(k, c) for k, c, _ in compare.evaluate(results, rows)[0]} == {("verdict-contradicts-label", victim)}
    rows[victim] = {"case": victim, "verdict": "old-wrong", "reason": "  "}
    assert {(k, c) for k, c, _ in compare.evaluate(results, rows)[0]} == {("no-reason", victim)}
    rows[victim] = {"case": victim, "verdict": "bogus", "reason": "x"}
    assert {(k, c) for k, c, _ in compare.evaluate(results, rows)[0]} == {("bad-verdict", victim)}


def test_ast_accept_of_a_wrong_fix_is_a_hard_failure(results):
    """A synthetic result: even an explained row cannot excuse the AST accepting a wrong fix."""
    base = next(r for r in results if r.case.label == "wrong" and not r.ast_ok)
    bad = compare.Result(base.case, False, True, "accept-shape", "")
    problems, _ = compare.evaluate([bad], {bad.case.id: {"case": bad.case.id, "verdict": "old-wrong", "reason": "x"}})
    assert ("ast-accepts-wrong-fix", bad.case.id) in {(k, c) for k, c, _ in problems}


def test_duplicate_explained_rows_are_an_error(tmp_path):
    f = tmp_path / "e.toml"
    f.write_text('[[row]]\ncase = "a"\nverdict = "old-wrong"\nreason = "r"\n[[row]]\ncase = "a"\nverdict = "old-wrong"\nreason = "r"\n')
    with pytest.raises(ValueError):
        compare.load_explained(f)


def test_explained_file_is_stdlib_parseable_and_complete():
    rows = compare.load_explained()
    assert rows and all(r["verdict"] in compare.VERDICTS and r["reason"].strip() for r in rows.values())


# --- F10 / F11: compare fails closed --------------------------------------------------------------
def _case(cid, label, regex_ok, ast_ok, task="s3"):
    c = compare.Case(cid, task, label, lambda tmp: tmp)
    return compare.Result(c, regex_ok, ast_ok, "accept-shape" if ast_ok else "reject-no-shape", "n")


def test_main_stale_row_exits_1(tmp_path, capsys):
    explained = tmp_path / "e.toml"
    explained.write_text(Path(compare.EXPLAINED).read_text()
                         + '\n[[row]]\ncase = "s3/no-such-case"\nverdict = "old-wrong"\nreason = "x"\n')
    assert compare.main(["--explained", str(explained)]) == 1
    assert "stale-row: s3/no-such-case" in capsys.readouterr().err


def test_main_unexplained_disagreement_exits_1(tmp_path, capsys):
    explained = tmp_path / "e.toml"
    text = Path(compare.EXPLAINED).read_text()
    head, _, rest = text.partition("[[row]]")
    # drop the first row: its case now disagrees without an explanation
    explained.write_text(head + "[[row]]".join(rest.split("[[row]]")[1:]) if "[[row]]" in rest else head)
    assert compare.main(["--explained", str(explained)]) == 1
    assert "unexplained" in capsys.readouterr().err


def test_main_empty_case_set_exits_1(monkeypatch, capsys):
    monkeypatch.setattr(compare, "run_all", lambda tasks=compare.TASKS: [])
    assert compare.main([]) == 1
    assert "no-cases" in capsys.readouterr().err


def test_main_task_filter_runs_only_that_task_and_exits_0(capsys):
    assert compare.main(["--task", "b4"]) == 0
    out = capsys.readouterr().out
    assert "| b4 |" in out and "| s3 |" not in out


def test_main_task_filter_still_reports_a_row_naming_no_task(tmp_path, capsys):
    explained = tmp_path / "e.toml"
    explained.write_text(Path(compare.EXPLAINED).read_text()
                         + '\n[[row]]\ncase = "zz/gone"\nverdict = "old-wrong"\nreason = "x"\n')
    assert compare.main(["--task", "b4", "--explained", str(explained)]) == 1
    assert "stale-row: zz/gone" in capsys.readouterr().err


def test_main_explained_option_is_used(tmp_path):
    explained = tmp_path / "empty.toml"
    explained.write_text("")
    assert compare.main(["--explained", str(explained)]) == 1


def test_counts_are_printed_per_category(capsys):
    compare.main([])
    out = capsys.readouterr().out
    assert "| task | unfixed | run | base | wrong | equivalent | probe | new-accept | new-reject |" in out


def test_every_category_is_non_empty_per_task(results):
    for task in compare.TASKS:
        have = {compare.category(r.case.id) for r in results if r.case.task == task}
        assert have == set(compare.CATEGORIES), (task, have)


def test_collect_raises_when_a_category_is_empty(monkeypatch):
    monkeypatch.setattr(compare.cases, "S3_REJECT", {})
    with pytest.raises(ValueError, match="no cases in"):
        compare.collect(("s3",))


def test_collect_raises_when_a_wrong_table_has_no_base(monkeypatch):
    monkeypatch.setattr(compare.tv, "WRONG", {**compare.tv.WRONG, "s3/ghost": {"x": []}})
    with pytest.raises(ValueError, match="no BASE entry"):
        compare.collect(("s3",))


def test_valid_fix_rejected_without_known_conservative_row_is_a_problem():
    r = _case("s3/equivalent/x", "valid", True, False)
    problems, _ = compare.evaluate([r], {})
    assert {k for k, _, _ in problems} >= {"ast-rejects-valid-fix", "unexplained"}


def test_known_conservative_row_excuses_a_valid_fix_the_ast_rejects():
    r = _case("s3/equivalent/x", "valid", True, False)
    row = {r.case.id: {"case": r.case.id, "verdict": "known-conservative", "reason": "cannot prove it"}}
    assert compare.evaluate([r], row)[0] == []


def test_known_conservative_row_without_reason_fails():
    r = _case("s3/equivalent/x", "valid", True, False)
    row = {r.case.id: {"case": r.case.id, "verdict": "known-conservative", "reason": " "}}
    assert "no-reason" in {k for k, _, _ in compare.evaluate([r], row)[0]}


def test_known_conservative_row_is_stale_when_the_ast_accepts():
    r = _case("s3/equivalent/x", "valid", True, True)
    row = {r.case.id: {"case": r.case.id, "verdict": "known-conservative", "reason": "x"}}
    assert [k for k, _, _ in compare.evaluate([r], row)[0]] == ["stale-row"]


def test_known_conservative_cannot_excuse_a_wrong_fix_the_ast_accepts():
    r = _case("s3/wrong/x", "wrong", False, True)
    row = {r.case.id: {"case": r.case.id, "verdict": "known-conservative", "reason": "x"}}
    kinds = {k for k, _, _ in compare.evaluate([r], row)[0]}
    assert "ast-accepts-wrong-fix" in kinds and "verdict-contradicts-label" in kinds
