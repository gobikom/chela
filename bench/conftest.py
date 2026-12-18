"""pytest hooks for the bench suite (B44, chela#1122).

Skip budget. A skip is a silent pass: a CI runner that loses bubblewrap, user namespaces, /proc or PyYAML
would skip the tests that need them and stay green. When BENCH_MAX_SKIPS is set, a session whose skipped
count is above it fails (exit status 1) and lists the skipped node ids. Unset (or empty): no change, so a
local run is unaffected. A value that is not a non-negative integer is a usage error, never "no budget".
xfail outcomes are not skips here.
"""
import os
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent
FIXTURES = BENCH / "fixtures"
TASKS = BENCH / "tasks"
PRIVATE_CORPUS_SKIP_REASON = (
    "private bench corpus not in this checkout (bench/fixtures or bench/tasks absent)"
)


def private_corpus_present(fixtures=None, tasks=None):
    """True only when both private-corpus directories exist (chela#164, D1)."""
    fixtures = FIXTURES if fixtures is None else Path(fixtures)
    tasks = TASKS if tasks is None else Path(tasks)
    return fixtures.is_dir() and tasks.is_dir()


# A test that reads bench/fixtures or bench/tasks is skipped when the private corpus is not in
# this checkout (the public repo). Every other bench test runs in both checkouts.
requires_private_corpus = pytest.mark.skipif(
    not private_corpus_present(), reason=PRIVATE_CORPUS_SKIP_REASON
)

_SKIPPED = []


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


def pytest_runtest_logreport(report):
    if report.skipped and not hasattr(report, "wasxfail"):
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
