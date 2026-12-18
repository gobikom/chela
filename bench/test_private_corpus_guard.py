"""Self-test for the private-corpus guard in bench/conftest.py (chela#164, D1).

The guard skips a corpus-dependent test only when bench/fixtures or bench/tasks is absent.
These tests pin both directions on scratch directories: present -> the guard reports present
(a mutation that makes the guard skip always fails here), absent -> the one skip reason.
"""
import sys
from pathlib import Path

BENCH = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))

import conftest  # noqa: E402


def _dirs(tmp_path, fixtures=True, tasks=True):
    f = tmp_path / "fixtures"
    t = tmp_path / "tasks"
    if fixtures:
        f.mkdir(parents=True)
    if tasks:
        t.mkdir(parents=True)
    return f, t


def test_guard_reports_present_when_the_directories_exist(tmp_path):
    assert conftest.private_corpus_present(*_dirs(tmp_path)) is True


def test_guard_reports_absent_when_either_directory_is_missing(tmp_path):
    for i, (fx, tk) in enumerate([(True, False), (False, True), (False, False)]):
        assert conftest.private_corpus_present(*_dirs(tmp_path / str(i), fx, tk)) is False


def test_guard_skip_reason_is_the_one_explicit_reason():
    assert conftest.PRIVATE_CORPUS_SKIP_REASON == (
        "private bench corpus not in this checkout (bench/fixtures or bench/tasks absent)"
    )


def test_skip_mark_condition_is_the_guard_result_for_this_checkout():
    mark = conftest.requires_private_corpus
    assert mark.args[0] is (not conftest.private_corpus_present())
    assert mark.kwargs["reason"] == conftest.PRIVATE_CORPUS_SKIP_REASON
