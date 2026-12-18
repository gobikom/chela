"""pytest hooks for the bench suite (B44, chela#1122).

Skip budget. A skip is a silent pass: a CI runner that loses bubblewrap, user namespaces, /proc or PyYAML
would skip the tests that need them and stay green. When BENCH_MAX_SKIPS is set, a session whose skipped
count is above it fails (exit status 1) and lists the skipped node ids. Unset (or empty): no change, so a
local run is unaffected. A value that is not a non-negative integer is a usage error, never "no budget".
xfail outcomes are not skips here.

Private corpus guard. bench/fixtures and bench/tasks are a private corpus not exported to the public repo.
Tests that read them carry requires_private_corpus, which skips with PRIVATE_CORPUS_SKIP_REASON when the
corpus is absent. Such a skip is exempt from the budget only when all three hold: the reason is exactly
PRIVATE_CORPUS_SKIP_REASON, the corpus really is absent, and BENCH_ALLOW_PRIVATE_CORPUS_SKIP=1. The bench
workflow sets that flag only when github.repository == 'gobikom/chela', so in the private repo any skip
still fails under budget 0.
"""
import os
from pathlib import Path

import pytest

_SKIPPED = []

BENCH = Path(__file__).resolve().parent
FIXTURES = BENCH / "fixtures"
TASKS = BENCH / "tasks"
PRIVATE_CORPUS_SKIP_REASON = (
    "private bench corpus not in this checkout (bench/fixtures or bench/tasks absent)"
)


def private_corpus_present():
    return FIXTURES.is_dir() and TASKS.is_dir()


requires_private_corpus = pytest.mark.skipif(
    not private_corpus_present(), reason=PRIVATE_CORPUS_SKIP_REASON
)


def _budget():
    raw = os.environ.get("BENCH_MAX_SKIPS", "")
    if raw == "":
        return None
    if not raw.isdigit():
        raise pytest.UsageError(f"BENCH_MAX_SKIPS must be a non-negative integer, got {raw!r}")
    return int(raw)


def pytest_configure(config):
    _budget()  # fail closed on a malformed value, before any test runs
    _SKIPPED.clear()


def _private_corpus_skip_exempt(report):
    if os.environ.get("BENCH_ALLOW_PRIVATE_CORPUS_SKIP") != "1" or private_corpus_present():
        return False
    lr = report.longrepr
    if not (isinstance(lr, tuple) and len(lr) == 3):
        return False
    reason = lr[2]
    if reason.startswith("Skipped: "):
        reason = reason[len("Skipped: "):]
    return reason == PRIVATE_CORPUS_SKIP_REASON


def pytest_runtest_logreport(report):
    if report.skipped and not hasattr(report, "wasxfail"):
        if not _private_corpus_skip_exempt(report):
            _SKIPPED.append(report.nodeid)


def pytest_sessionfinish(session, exitstatus):
    budget = _budget()
    if budget is None or len(_SKIPPED) <= budget:
        return
    lines = [f"BENCH_MAX_SKIPS={budget} exceeded: {len(_SKIPPED)} test(s) skipped"] + [f"  skipped: {n}" for n in _SKIPPED]
    tr = session.config.pluginmanager.get_plugin("terminalreporter")
    for line in lines:
        if tr is not None:
            tr.write_line(line, red=True)
        else:
            print(line)
    session.exitstatus = 1
