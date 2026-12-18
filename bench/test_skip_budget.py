"""Tests for the BENCH_MAX_SKIPS hook in bench/conftest.py (B44). Each case runs a throwaway pytest
session in a subprocess with a copy of the conftest, so this suite's own skips never count."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import PRIVATE_CORPUS_SKIP_REASON

CONFTEST = Path(__file__).resolve().parent / "conftest.py"
BENCH_WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "bench.yml"

EXACT_SKIP_TEST = "import pytest\n\n\ndef test_private_corpus_skip():\n    pytest.skip(%r)\n" % PRIVATE_CORPUS_SKIP_REASON
OTHER_SKIP_TEST = "import pytest\n\n\ndef test_other_skip():\n    pytest.skip('some other reason')\n"
GUARD_TEST = '''import conftest

@conftest.requires_private_corpus
def test_guard():
    assert conftest.private_corpus_present()
'''

TESTS = '''
import pytest

def test_ok():
    pass

def test_skip_one():
    pytest.skip("one")

@pytest.mark.skipif(True, reason="two")
def test_skip_two():
    pass

@pytest.mark.xfail(reason="not a skip")
def test_xfail():
    assert False
'''


def run(tmp_path, budget, *, allow_private=None, tests=TESTS, corpus=False):
    shutil.copy(CONFTEST, tmp_path / "conftest.py")
    (tmp_path / "test_sample.py").write_text(tests)
    if corpus:
        (tmp_path / "fixtures").mkdir()
        (tmp_path / "tasks").mkdir()
    env = {k: v for k, v in os.environ.items()
           if k not in ("BENCH_MAX_SKIPS", "BENCH_ALLOW_PRIVATE_CORPUS_SKIP")}
    if budget is not None:
        env["BENCH_MAX_SKIPS"] = budget
    if allow_private is not None:
        env["BENCH_ALLOW_PRIVATE_CORPUS_SKIP"] = allow_private
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rs"],
                          cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120)


def test_over_budget_fails_and_lists_the_skipped_ids(tmp_path):
    p = run(tmp_path, "1")
    assert p.returncode == 1, p.stdout
    assert "BENCH_MAX_SKIPS=1 exceeded: 2 test(s) skipped" in p.stdout
    assert "skipped: test_sample.py::test_skip_one" in p.stdout and "skipped: test_sample.py::test_skip_two" in p.stdout


def test_zero_budget_fails_on_any_skip(tmp_path):
    assert run(tmp_path, "0").returncode == 1


def test_at_budget_passes(tmp_path):
    p = run(tmp_path, "2")
    assert p.returncode == 0, p.stdout
    assert "exceeded" not in p.stdout


def test_unset_is_a_no_op(tmp_path):
    p = run(tmp_path, None)
    assert p.returncode == 0, p.stdout
    assert "exceeded" not in p.stdout


@pytest.mark.parametrize("bad", ["-1", "two", "1.5"])
def test_malformed_budget_is_a_usage_error_not_no_budget(tmp_path, bad):
    p = run(tmp_path, bad)
    assert p.returncode == 4 and "BENCH_MAX_SKIPS must be" in p.stderr + p.stdout


def test_private_corpus_skip_is_exempt_when_flag_is_set_and_corpus_is_absent(tmp_path):
    p = run(tmp_path, "0", allow_private="1", tests=EXACT_SKIP_TEST)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "exceeded" not in p.stdout
    assert PRIVATE_CORPUS_SKIP_REASON in p.stdout


@pytest.mark.parametrize("allow", [None, "", "0", "true"])
def test_private_corpus_skip_fails_without_the_public_flag(tmp_path, allow):
    p = run(tmp_path, "0", allow_private=allow, tests=EXACT_SKIP_TEST)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "BENCH_MAX_SKIPS=0 exceeded: 1 test(s) skipped" in p.stdout


def test_private_corpus_skip_fails_with_the_flag_when_the_corpus_is_present(tmp_path):
    p = run(tmp_path, "0", allow_private="1", tests=EXACT_SKIP_TEST, corpus=True)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "BENCH_MAX_SKIPS=0 exceeded: 1 test(s) skipped" in p.stdout


def test_other_skip_reason_still_fails_with_flag_and_absent_corpus(tmp_path):
    p = run(tmp_path, "0", allow_private="1", tests=OTHER_SKIP_TEST)
    assert p.returncode == 1, p.stdout + p.stderr
    assert "BENCH_MAX_SKIPS=0 exceeded: 1 test(s) skipped" in p.stdout


def test_guard_skips_with_the_exact_reason_when_the_corpus_is_absent(tmp_path):
    p = run(tmp_path, "0", allow_private="1", tests=GUARD_TEST)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "1 skipped" in p.stdout and PRIVATE_CORPUS_SKIP_REASON in p.stdout


def test_guard_reports_present_when_the_corpus_dirs_exist(tmp_path):
    p = run(tmp_path, "0", tests=GUARD_TEST, corpus=True)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "1 passed" in p.stdout and "skipped" not in p.stdout


def test_bench_workflow_sets_the_flag_only_in_the_public_repo():
    lines = [ln.strip() for ln in BENCH_WORKFLOW.read_text().splitlines()]
    hits = [ln for ln in lines if ln.startswith("BENCH_ALLOW_PRIVATE_CORPUS_SKIP:")]
    assert len(hits) == 1, hits
    assert "github.repository == 'gobikom/chela'" in hits[0]
    assert "&& '1' || ''" in hits[0]
