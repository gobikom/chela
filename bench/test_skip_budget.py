"""Tests for the BENCH_MAX_SKIPS hook in bench/conftest.py (B44). Each case runs a throwaway pytest
session in a subprocess with a copy of the conftest, so this suite's own skips never count."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

CONFTEST = Path(__file__).resolve().parent / "conftest.py"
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


def run(tmp_path, budget):
    shutil.copy(CONFTEST, tmp_path / "conftest.py")
    (tmp_path / "test_sample.py").write_text(TESTS)
    env = {k: v for k, v in os.environ.items() if k != "BENCH_MAX_SKIPS"}
    if budget is not None:
        env["BENCH_MAX_SKIPS"] = budget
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
