"""Every bench task stands on its synthetic fixture (see bench/fixtures/README.md).

For each task in bench/tasks: its fixture exists and holds every allowed_edits path; its verifier
REJECTS the unfixed fixture; the task's hand-written reference fix
(bench/result-samples/reference-fixes.jsonl) applies, edits only allowed paths, and its verifier
ACCEPTS the result. The fixtures name no real host (only reserved `.example` domains and a short list
of public tool hosts) and no committed bench data carries a home-directory path.

Needs pytest and pyyaml. No network.
"""
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import requires_private_corpus

yaml = pytest.importorskip("yaml")

BENCH = Path(__file__).resolve().parent
FIXTURES = BENCH / "fixtures"
REFERENCE = BENCH / "result-samples" / "reference-fixes.jsonl"
TASK_FILES = sorted(p for p in (BENCH / "tasks").glob("*/*.yaml"))
TASKS = {t["id"]: t for t in (yaml.safe_load(p.read_text()) for p in TASK_FILES)}
REFS = {r["task_id"]: r for r in map(json.loads, REFERENCE.read_text().splitlines())}
# A non-empty id keeps pytest from reporting an "empty parameter set" skip (a different
# reason, not exempt from the budget) when the corpus is absent; every test is skipped.
IDS = sorted(TASKS) or ["<private-corpus-absent>"]

pytestmark = requires_private_corpus


def workdir(tmp_path, task, diff=None):
    d = tmp_path / "w"
    shutil.copytree(FIXTURES / task["fixture"], d)
    if diff is not None:
        subprocess.run(["git", "apply", "--whitespace=nowarn", "-"], cwd=d, input=diff, text=True,
                       check=True, capture_output=True)
    return d


def verdict(task, d):
    """Exit code of the task's grader: 0 accept, 1 reject. Anything else (a crash, no verdict) is
    a test error, never a pass or a fail."""
    if "verify_ast" in task:
        cmd = [sys.executable, str(BENCH / "verify_ast" / "cli.py"), task["verify_ast"]]
    else:
        cmd = [sys.executable, str(BENCH / task["verify_script"])]
    p = subprocess.run(cmd, cwd=d, capture_output=True, text=True, timeout=120)
    assert "Traceback" not in p.stderr, p.stderr
    assert p.returncode in (0, 1), (p.returncode, p.stdout, p.stderr)
    return p.returncode


def diff_paths(diff):
    return [ln[len("+++ b/"):] for ln in diff.splitlines() if ln.startswith("+++ b/")]


def test_suite_has_nine_tasks_with_one_reference_fix_each():
    assert len(TASKS) == 9
    assert sorted(REFS) == IDS


@pytest.mark.parametrize("tid", IDS)
def test_fixture_holds_every_allowed_edit_path(tid):
    task = TASKS[tid]
    root = FIXTURES / task["fixture"]
    assert root.is_dir(), root
    for rel in task["allowed_edits"]:
        assert (root / rel).is_file(), rel


@pytest.mark.parametrize("tid", IDS)
def test_unfixed_fixture_is_rejected(tmp_path, tid):
    assert verdict(TASKS[tid], workdir(tmp_path, TASKS[tid])) == 1


@pytest.mark.parametrize("tid", IDS)
def test_reference_fix_edits_only_allowed_paths(tid):
    paths = diff_paths(REFS[tid]["edit_diff"])
    assert paths, "empty reference fix"
    assert set(paths) <= set(TASKS[tid]["allowed_edits"]), paths


@pytest.mark.parametrize("tid", IDS)
def test_reference_fix_is_accepted(tmp_path, tid):
    assert verdict(TASKS[tid], workdir(tmp_path, TASKS[tid], REFS[tid]["edit_diff"])) == 0


# Hosts a fixture may name: the reserved example domains, and public tool endpoints a CI file
# legitimately downloads from. Anything else would be a real deployment's host.
HOST_OK = re.compile(r"(^|\.)example(\.(com|org|net))?$|^(github\.com|raw\.githubusercontent\.com|"
                     r"localhost|127\.0\.0\.1)$")
URL = re.compile(r"\b(?:https?|postgres(?:ql)?|redis)://(?:[^@/\s\"']*@)?([A-Za-z0-9.-]+)")


def fixture_files():
    return [p for p in FIXTURES.rglob("*") if p.is_file() and p.name != "README.md"]


def test_fixtures_name_only_reserved_or_public_tool_hosts():
    bad = []
    for p in fixture_files():
        for host in URL.findall(p.read_text(errors="replace")):
            if not HOST_OK.search(host.lower()):
                bad.append(f"{p.relative_to(FIXTURES)}: {host}")
    assert bad == []


def test_no_committed_bench_data_carries_a_home_directory_path():
    roots = [FIXTURES, BENCH / "result-samples", BENCH / "tasks"]
    bad = [str(p.relative_to(BENCH)) for r in roots for p in r.rglob("*")
           if p.is_file() and re.search(r"/home/[a-z_][\w-]*/|/Users/[\w.-]+/", p.read_text(errors="replace"))]
    assert bad == []


def test_bench_data_carries_no_numeric_issue_references():
    """The bench data names issues only by invented tags (INC-7, OPS-107, PLAT-154, ...). A bare
    `#1234` in a fixture, a fix sample, a task or a probe would be a reference into some real tracker
    that a rebase carried along, so none may appear."""
    roots = [FIXTURES, BENCH / "result-samples", BENCH / "tasks"]
    ref = re.compile(r"(?:^|[^&0-9A-Za-z])#[0-9]{3,5}\b")
    bad = [f"{p.relative_to(BENCH)}: {m.group(0).strip()}" for r in roots for p in r.rglob("*") if p.is_file()
           for m in ref.finditer(p.read_text(errors="replace"))]
    assert bad == []
