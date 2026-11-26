"""B31 tests (chela#1070, #1096, #1099): scope check, report guards, loader pins, report info table.

No network, no real harness, fake secrets only. Run: python3 -m pytest bench/test_b31.py
"""
import ast
import hashlib
import re
import signal
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))
import report  # noqa: E402
import run  # noqa: E402
from scope_exempt import is_scope_exempt  # noqa: E402
from test_ast_deps import bash_pin, replace_bash_pin, staged  # noqa: E402,F401
from test_run import CC_INIT, CC_RESULT, ctx, rec, needs_bwrap  # noqa: E402,F401
from verify_ast import _deps  # noqa: E402
from verify_ast._deps import DepsError  # noqa: E402

REPO = BENCH.parent


@pytest.fixture(autouse=True)
def sandbox_on(monkeypatch):
    monkeypatch.setattr(run, "NO_SANDBOX", False)
    monkeypatch.setattr(run, "SECRETS", {})


# --- #1070 scope check: an empty dir that gains only an exempt child --------------------------------

def _exempt(prefixes=()):
    return lambda f: is_scope_exempt(f, prefixes)


def test_empty_dir_gaining_only_an_exempt_child_is_still_a_change():
    pre = {"d": "dir:empty", "keep": "h"}
    post = {"d/__pycache__": "dir:empty", "keep": "h"}
    changed = run._changed_entries(pre, post, _exempt())
    assert changed == {"d", "d/__pycache__"}  # run.py drops the exempt one; `d` stays a violation


def test_empty_dir_gaining_a_real_file_is_carried_by_the_file():
    pre, post = {"d": "dir:empty"}, {"d/x.py": "h", "d/__pycache__": "dir:empty"}
    assert run._changed_entries(pre, post, _exempt()) == {"d/x.py", "d/__pycache__"}


def test_dir_that_lost_only_exempt_children_is_still_a_change():
    pre, post = {"d/__pycache__": "dir:empty"}, {"d": "dir:empty"}
    assert run._changed_entries(pre, post, _exempt()) == {"d", "d/__pycache__"}


def test_old_two_argument_call_keeps_its_behaviour():
    assert run._changed_entries({"d": "dir:empty"}, {"d/x": "h"}) == {"d/x"}


# --- #1070 real tree hashing: FIFO, socket, directory mode ------------------------------------------

def test_fifo_and_socket_are_entries(tmp_path):
    root = tmp_path / "w"
    root.mkdir()
    pre = run.tree_hashes(root)
    os.mkfifo(root / "pipe")
    post = run.tree_hashes(root)
    assert post["pipe"].startswith("special:") and run._changed_entries(pre, post) == {"pipe"}
    short = tempfile.mkdtemp(prefix="b31s")  # AF_UNIX paths are short: not under the long tmp_path
    try:
        s = socket.socket(socket.AF_UNIX)
        s.bind(os.path.join(short, "s"))
        spost = run.tree_hashes(Path(short))
        s.close()
        assert spost["s"].startswith("special:") and run._changed_entries({}, spost) == {"s"}
    finally:
        shutil.rmtree(short, ignore_errors=True)


def test_tree_hash_never_opens_a_fifo(tmp_path):
    os.mkfifo(tmp_path / "pipe")  # a read-open with no writer would block forever
    assert run.tree_hashes(tmp_path)["pipe"].startswith("special:")


def test_directory_mode_change_is_visible_but_a_new_directory_is_not_a_dirmode_change(tmp_path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "f").write_text("x")
    os.chmod(tmp_path / "d", 0o755)
    pre = run.tree_hashes(tmp_path)
    os.chmod(tmp_path / "d", 0o775)
    post = run.tree_hashes(tmp_path)
    assert run._changed_entries(pre, post) == {"d/"}
    (tmp_path / "n").mkdir()
    (tmp_path / "n" / "g").write_text("y")
    post2 = run.tree_hashes(tmp_path)
    assert run._changed_entries(post, post2) == {"n/g"}  # creating a dir: its files carry it


# --- #1070 NO_SANDBOX=False with the real tree hashing ------------------------------------------------

def _real_scope_task(tmp_path):
    fx = tmp_path / "fx" / "f"
    (fx / "emptydir").mkdir(parents=True)
    (fx / "a.txt").write_text("x")
    task = {"id": "t1", "prompt": "p", "fixture": "f", "verify_cmd": "test -f a.txt", "timeout_secs": 60,
            "allowed_edits": ["harness-output.txt"]}
    return task, tmp_path / "fx"


@needs_bwrap
@pytest.mark.parametrize("script,violates", [
    ("echo ok > harness-output.txt", False),
    ("echo ok > harness-output.txt; mkdir emptydir/__pycache__", True),
    ("echo ok > harness-output.txt; mkfifo pipe", True),
])
def test_scope_check_with_the_real_sandbox_and_real_tree_hashes(tmp_path, monkeypatch, ctx, script, violates):
    assert run.NO_SANDBOX is False
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-key-0000000000")
    body = script + "; echo '" + json.dumps(CC_INIT) + "'; echo '" + json.dumps(CC_RESULT) + "'"
    monkeypatch.setitem(run.HARNESSES, "claude-code", lambda p, c: ["sh", "-c", body])
    task, fx_root = _real_scope_task(tmp_path)
    r = run.run_one(task, "claude-code", fx_root, ctx)
    assert r["sandbox"] is True, r
    if violates:
        assert r["verify"].startswith("SCOPE_VIOLATION") and r["passed"] is False, r
    else:
        assert r["passed"] is True, r


# --- #1070 clip cap guard ----------------------------------------------------------------------------

@pytest.mark.parametrize("cap", [True, False, 2.5, None, float("nan"), "3", [3]])
def test_a_cap_that_is_not_an_int_keeps_nothing(cap):
    assert run.redact_then_clip("abcdef", cap) == "<clip-cap-invalid>"
    assert run.redact_then_clip("abcdef", cap, tail=True) == "<clip-cap-invalid>"


def test_a_zero_or_negative_int_cap_still_keeps_nothing():
    assert run.redact_then_clip("abcdef", 0) == "" and run.redact_then_clip("abcdef", -2) == ""


def test_an_int_cap_still_clips():
    assert run.redact_then_clip("abcdef", 3) == "abc"
    assert run.redact_then_clip("abcdef", 3, tail=True) == "def"


# --- #1070 a bool is not a count -----------------------------------------------------------------------

def test_bool_api_calls_is_not_a_count_for_unpriced_expected():
    r = {"cost_unpriced_expected": True, "harness": "chela-codex", "tokens": {"input": 1},
         "api_calls": True, "unpriced_calls": 1}
    assert report._unpriced_expected(r) is False
    assert report._unpriced_expected({**r, "api_calls": 1}) is True


def test_bool_scope_unreadable_count_is_not_a_number():
    assert report._scope_unreadable(["a"], {"scope_unreadable_count": True}) == (
        "scope_unreadable>=1 (count malformed)")
    assert report._scope_unreadable(["a", "b"], {"scope_unreadable_count": "x"}) == (
        "scope_unreadable>=2 (count malformed)")
    assert report._scope_unreadable(["a"], {}) == "scope_unreadable=1"
    assert report._scope_unreadable(["a"], {"scope_unreadable_count": 4}) == "scope_unreadable=4"


# --- #1070 report exit code 4: no caller in the repo reads it ----------------------------------------

CALL = re.compile(r"(python3?\s+\S*report\.py|\./\S*report\.py|\bbash\s+\S*report\.py|subprocess|check_call|check_output)")


def test_no_repo_caller_reads_the_report_exit_code():
    callers = []
    files = [p for d in ("ci", ".github", "scripts", "tools") for p in (REPO / d).rglob("*") if p.is_file()]
    files += [p for p in BENCH.rglob("*") if p.is_file() and p.suffix in (".py", ".sh", ".yml", ".yaml")
              and not p.name.startswith("test_") and p.name != "report.py"
              and "results" not in p.relative_to(BENCH).parts[:1] and "__pycache__" not in p.parts]
    for p in files:
        for ln in p.read_text(errors="replace").splitlines():
            if "report.py" in ln and CALL.search(ln):
                callers.append(f"{p.relative_to(REPO)}: {ln.strip()[:80]}")
    assert callers == [], f"a caller of bench/report.py exists: read its exit-code handling ({callers})"


def test_readme_documents_the_exit_code_audit_and_the_empty_dir_audit():
    text = (BENCH / "README.md").read_text()
    assert "no caller in `ci/`, `.github/`, `scripts/` or `bench/` reads" in text
    assert "Open audit" in text and "empty directories" in text


# --- #1096 PyYAML pinned through the hash-verified loader --------------------------------------------

def test_pyyaml_is_pinned_and_loaded_from_the_verified_directory():
    assert "pyyaml" in {p.dist for p in _deps.read_pins()}
    mods = _deps.load()
    assert len(mods) == 4
    y = mods[3]
    assert y.__name__ == "yaml" and "chela-bench-ast-" in os.path.realpath(y.__file__)
    assert _deps.load_yaml().safe_load("a: [1, 2]") == {"a": [1, 2]}


def test_load_yaml_ignores_a_system_yaml_and_leaves_sys_modules_alone():
    marker = object()
    saved = sys.modules.get("yaml")
    sys.modules["yaml"] = marker  # an already-imported (system) yaml
    try:
        y = _deps.load_yaml()
        assert y is not marker and sys.modules["yaml"] is marker
    finally:
        if saved is None:
            sys.modules.pop("yaml", None)
        else:
            sys.modules["yaml"] = saved


def test_no_verifier_module_imports_yaml_directly():
    for p in (BENCH / "verify_ast").glob("*.py"):
        for node in ast.walk(ast.parse(p.read_text())):
            names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                     else [node.module or ""] if isinstance(node, ast.ImportFrom) and not node.level else [])
            assert not any(n.split(".")[0] == "yaml" for n in names), f"{p.name} imports yaml directly"


def test_the_verifier_runs_with_the_system_yaml_blocked():
    code = ("import sys; sys.modules['yaml'] = None; sys.path.insert(0, %r)\n"
            "from verify_ast import _deps\n"
            "print(_deps.load_yaml().safe_load('k: v'))" % str(BENCH))
    p = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
    assert p.returncode == 0 and "{'k': 'v'}" in p.stdout, p.stderr


def test_missing_yaml_pin_fails_closed(staged):
    wheels, pins = staged
    pins.write_text("".join(l for l in pins.read_text().splitlines(True) if "pyyaml" not in l))
    with pytest.raises(DepsError, match="no pinned wheel for pyyaml"):
        _deps.load(wheels, pins)


def test_check_f1_without_a_loadable_yaml_is_a_loader_failure_not_a_system_fallback(tmp_path, monkeypatch):
    from verify_ast import check_f1

    def boom():
        raise DepsError("no pinned wheel for pyyaml")
    monkeypatch.setattr(check_f1._deps, "load_yaml", boom)
    (tmp_path / ".github" / "actions" / "x").mkdir(parents=True)
    (tmp_path / check_f1.ACTION).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / check_f1.ACTION).write_text("name: x\nruns:\n  using: composite\n  steps: []\n")
    v = check_f1.check(tmp_path)
    assert v.ok is False and "pyyaml" in v.detail


# --- #1096 wheel members that overwrite each other ------------------------------------------------------

def _evil_bash(staged, bash_pin, members):
    wheels, pins = staged
    evil = wheels / bash_pin.filename
    with zipfile.ZipFile(evil, "w") as z:
        for name, data in members:
            z.writestr(name, data)
    replace_bash_pin(pins, evil)
    return wheels, pins


def test_duplicate_member_in_one_wheel_is_rejected(staged, bash_pin):
    wheels, pins = _evil_bash(staged, bash_pin, [("pkg/a.py", "1"), ("pkg/a.py", "2")])
    with pytest.raises(DepsError, match="more than once"):
        _deps.load(wheels, pins)


def test_a_member_that_another_wheel_already_wrote_is_rejected(staged, bash_pin):
    # tree_sitter's own wheel ships tree_sitter/__init__.py
    wheels, pins = _evil_bash(staged, bash_pin, [("tree_sitter/__init__.py", "evil = 1")])
    with pytest.raises(DepsError, match="more than once|overwrite"):
        _deps.load(wheels, pins)


def test_file_and_directory_of_the_same_path_are_rejected(staged, bash_pin):
    wheels, pins = _evil_bash(staged, bash_pin, [("pkg/x", "file"), ("pkg/x/y.py", "under a file")])
    with pytest.raises(DepsError, match="more than once|overwrite|file and a directory"):
        _deps.load(wheels, pins)


def test_a_failed_overwrite_check_leaves_nothing_behind(staged, bash_pin):
    wheels, pins = _evil_bash(staged, bash_pin, [("pkg/a.py", "1"), ("pkg/a.py", "2")])
    before = set(Path(tempfile.gettempdir()).glob("chela-bench-ast-*"))
    with pytest.raises(DepsError):
        _deps.load(wheels, pins)
    assert set(Path(tempfile.gettempdir()).glob("chela-bench-ast-*")) <= before


# --- #1096 platform pins: still fail closed, and name the host -------------------------------------------

def test_unsupported_platform_message_names_the_host(monkeypatch):
    monkeypatch.setattr(_deps.sys, "platform", "darwin")
    monkeypatch.setattr(_deps.platform, "machine", lambda: "arm64")
    with pytest.raises(DepsError) as e:
        _deps.load()
    m = str(e.value)
    assert "darwin/aarch64" in m and "CPython 3." in m and "linux/aarch64" in m and "cp312" in m


def test_unsupported_machine_message_names_the_host(monkeypatch):
    monkeypatch.setattr(_deps.sys, "platform", "linux")
    monkeypatch.setattr(_deps.platform, "machine", lambda: "riscv64")
    with pytest.raises(DepsError) as e:
        _deps.load()
    m = str(e.value)
    assert "linux/riscv64" in m and "CPython 3." in m
    assert "linux/aarch64" in m and "linux/x86_64" in m  # the pinned hosts are named


# --- #1096 the task digest covers the whole verify_ast package ----------------------------------------------

def _digest_root(tmp_path):
    (tmp_path / "verify_ast").mkdir()
    (tmp_path / "verify_ast" / "a.py").write_text("x = 1\n")
    (tmp_path / "ast-wheels.sha256").write_text("pins\n")
    return tmp_path


def test_digest_changes_with_a_non_py_file_or_a_subpackage_file_but_not_with_bytecode(tmp_path):
    root = _digest_root(tmp_path)
    base = run.ast_sources_sha256(root)
    (root / "verify_ast" / "__pycache__").mkdir()
    (root / "verify_ast" / "__pycache__" / "a.cpython-312.pyc").write_bytes(b"\0")
    assert run.ast_sources_sha256(root) == base
    (root / "verify_ast" / "explained.toml").write_text("[x]\n")
    d1 = run.ast_sources_sha256(root)
    assert d1 != base
    (root / "verify_ast" / "sub").mkdir()
    (root / "verify_ast" / "sub" / "b.py").write_text("y = 2\n")
    d2 = run.ast_sources_sha256(root)
    assert d2 != d1
    (root / "verify_ast" / "sub" / "b.py").write_text("y = 3\n")
    assert run.ast_sources_sha256(root) != d2


def test_digest_still_fails_on_a_missing_or_empty_package(tmp_path):
    (tmp_path / "ast-wheels.sha256").write_text("p\n")
    with pytest.raises(FileNotFoundError):
        run.ast_sources_sha256(tmp_path)
    (tmp_path / "verify_ast").mkdir()
    with pytest.raises(FileNotFoundError):
        run.ast_sources_sha256(tmp_path)


def test_the_digest_of_the_real_package_covers_the_loader_and_the_wheel_pins():
    names = [p.name for p in (BENCH / "verify_ast").glob("*.py")]
    assert "_deps.py" in names and "check_f1.py" in names


# --- #1099 report: auth write-back stats and codex usage -------------------------------------------------

def _usage(i, c, o, turns=1):
    return {"input_tokens": i, "cached_input_tokens": c, "output_tokens": o, "turns": turns}


def _render(tmp_path, recs, arms):
    f = tmp_path / "r.jsonl"
    f.write_text("\n".join(json.dumps(r) for r in recs))
    return str(report.render(report.load([f]), arms, True))


def _row(md, arm):
    sec = md.split("## Auth write-back and codex usage")[1].split("\n## ")[0]
    return [ln for ln in sec.splitlines() if ln.startswith(f"| {arm} |")][0]


def test_report_counts_auth_writeback_per_arm_and_sums_codex_usage(tmp_path):
    recs = [rec("codex-sol", 1, True, auth_writeback="written", codex_usage=_usage(100, 40, 7, 2)),
            rec("codex-sol", 2, True, auth_writeback="unchanged", codex_usage=_usage(50, 10, 3)),
            rec("codex-sol", 3, False, auth_writeback="rejected"),
            rec("chela-codex", 1, True, auth_writeback="unchanged"),
            rec("chela-codex", 2, True)]
    md = _render(tmp_path, recs, ["chela-codex", "codex-sol"])
    sol = [c.strip() for c in _row(md, "codex-sol").strip("|").split("|")]
    assert sol == ["codex-sol", "3", "1", "1", "1", "0", "0", "2/3", "150", "50", "10"]
    chela = [c.strip() for c in _row(md, "chela-codex").strip("|").split("|")]
    assert chela == ["chela-codex", "2", "0", "1", "0", "1", "0", "-", "-", "-", "-"]
    assert "information only" in md


def test_report_omits_the_section_when_no_record_has_the_data(tmp_path):
    md = _render(tmp_path, [rec("claude-code", 1, True)], ["claude-code"])
    assert "Auth write-back and codex usage" not in md


def test_report_ignores_malformed_usage_and_unknown_writeback_values(tmp_path):
    recs = [rec("codex-sol", 1, True, auth_writeback="exploded",
                codex_usage={"input_tokens": True, "cached_input_tokens": 0, "output_tokens": 1}),
            rec("codex-sol", 2, True, auth_writeback="written", codex_usage="x")]
    row = [c.strip() for c in _row(_render(tmp_path, recs, ["codex-sol"]), "codex-sol").strip("|").split("|")]
    assert row == ["codex-sol", "2", "1", "0", "0", "0", "1", "0/2", "-", "-", "-"]


# --- #1099 codex --json usage: defensive parse (absent or odd -> unchanged, unpriced) ---------------------

def test_codex_usage_ignores_extra_keys_and_rejects_floats_and_negatives():
    ok = {"input_tokens": 5, "cached_input_tokens": 1, "output_tokens": 2, "reasoning_output_tokens": 9}
    assert run.codex_usage([ok]) == {"input_tokens": 5, "cached_input_tokens": 1, "output_tokens": 2, "turns": 1}
    assert run.codex_usage([{**ok, "output_tokens": 2.5}]) is None
    assert run.codex_usage([{**ok, "input_tokens": -1}]) is None
    assert run.codex_usage([]) is None


# --- B31 fix round 1 ------------------------------------------------------------------------------------

# C1: a loader failure is no verdict (exit 2 -> VERIFY_ERROR), never an agent reject
def _cli_main(monkeypatch, tmp_path, task):
    from verify_ast import cli
    monkeypatch.chdir(tmp_path)
    return cli.main(["cli.py", task])


def test_f1_loader_failure_is_no_verdict_not_a_reject(monkeypatch, tmp_path, capsys):
    from verify_ast import check_f1

    def boom():
        raise DepsError("pyyaml hash mismatch")
    monkeypatch.setattr(_deps, "load_yaml", boom)
    (tmp_path / check_f1.ACTION).parent.mkdir(parents=True)
    (tmp_path / check_f1.ACTION).write_text("name: x\nruns:\n  using: composite\n  steps: []\n")
    rc = _cli_main(monkeypatch, tmp_path, "f1")
    out = capsys.readouterr()
    assert rc == 2 and "VERDICT" not in out.out and "pyyaml hash mismatch" in out.err


@pytest.mark.parametrize("task", ["f1", "s3", "b4"])
def test_any_loader_failure_verdict_becomes_exit_2(monkeypatch, tmp_path, capsys, task):
    import verify_ast
    from verify_ast import _ts
    monkeypatch.setattr(verify_ast, "check", lambda t, w: _ts.loader_failure_verdict(t, DepsError("x")))
    assert _cli_main(monkeypatch, tmp_path, task) == 2
    assert "VERDICT" not in capsys.readouterr().out


def test_exit_2_without_a_marker_is_a_verify_error_row():
    class V:
        returncode, stdout, stderr = 2, b"", b"DepsError: pyyaml hash mismatch"
    verify, passed, detail = run._verdict(V, {}, False, 0)
    assert verify == "VERIFY_ERROR" and passed is False and "pyyaml" in detail


def test_a_real_reject_is_still_a_reject(monkeypatch, tmp_path, capsys):
    import verify_ast
    from verify_ast.model import Reason, Verdict
    monkeypatch.setattr(verify_ast, "check", lambda t, w: Verdict(t, False, Reason.REJECT_UNPROVABLE, detail="nope"))
    assert _cli_main(monkeypatch, tmp_path, "f1") == 1
    assert capsys.readouterr().out.startswith("VERDICT: reject")


# I1: a file swapped to a FIFO (or a symlink to one) after lstat must not hang the hash
class _Timeout(Exception):
    pass


def _guard(seconds=5):
    def h(*a):
        raise _Timeout("tree_hashes hung")
    signal.signal(signal.SIGALRM, h)
    signal.alarm(seconds)


@pytest.mark.parametrize("swap", ["fifo", "symlink-to-fifo"])
def test_swap_after_lstat_to_a_fifo_does_not_hang(tmp_path, monkeypatch, swap):
    target = tmp_path / "w" / "f.txt"
    target.parent.mkdir()
    target.write_text("x")
    fifo = tmp_path / "elsewhere-fifo"
    os.mkfifo(fifo)
    real = os.lstat

    def lstat(p, *a, **k):
        st = real(p, *a, **k)
        if str(p) == str(target) and target.is_file() and not target.is_symlink():
            target.unlink()
            if swap == "fifo":
                os.mkfifo(target)
            else:
                os.symlink(fifo, target)
        return st
    monkeypatch.setattr(os, "lstat", lstat)
    _guard()
    try:
        out = run.tree_hashes(tmp_path / "w")
    finally:
        signal.alarm(0)
    assert out["f.txt"].startswith(("special:", "symlink:")), out


# I2: an edit past the first 64 KiB of an oversize file, same size, is detected
def test_oversize_file_edit_past_the_head_with_the_same_size_is_detected(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "TREE_HASH_MAX", 70_000)
    f = tmp_path / "big.bin"
    f.write_bytes(b"a" * 100_000)
    os.utime(f, ns=(1_000_000_000, 1_000_000_000))
    pre = run.tree_hashes(tmp_path)
    assert run.tree_hashes(tmp_path) == pre  # an untouched file hashes the same
    data = bytearray(f.read_bytes())
    data[90_000] = ord("b")
    f.write_bytes(bytes(data))
    os.utime(f, ns=(2_000_000_000, 2_000_000_000))
    assert run._changed_entries(pre, run.tree_hashes(tmp_path)) == {"big.bin"}


# I4: malformed values are visible
def test_codex_arm_always_gets_an_info_row_with_zero_of_n(tmp_path):
    md = _render(tmp_path, [rec("codex-sol", 1, True), rec("codex-sol", 2, True)], ["codex-sol"])
    row = [c.strip() for c in _row(md, "codex-sol").strip("|").split("|")]
    assert row == ["codex-sol", "2", "0", "0", "0", "2", "0", "0/2", "-", "-", "-"]


def test_codex_usage_unparsed_is_recorded_when_turns_existed(tmp_path, monkeypatch, ctx):
    from test_b26 import _echo, _sol
    for d in "abc":
        (tmp_path / d).mkdir()
    r = _sol(tmp_path / "a", monkeypatch, ctx, _echo(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 1}})))
    assert r.get("codex_usage_unparsed") is True and "codex_usage" not in r
    ok = {"input_tokens": 1, "cached_input_tokens": 0, "output_tokens": 1}
    r2 = _sol(tmp_path / "b", monkeypatch, ctx, _echo(json.dumps({"type": "turn.completed", "usage": ok})))
    assert "codex_usage_unparsed" not in r2 and "codex_usage" in r2
    r3 = _sol(tmp_path / "c", monkeypatch, ctx, _echo(json.dumps({"type": "turn.started"})))
    assert "codex_usage_unparsed" not in r3


def test_codex_usage_unparsed_is_a_classified_info_key():
    assert "codex_usage_unparsed" in report.INFO_KEYS


# suggestions
def test_dirmode_only_in_pre_is_not_a_change():
    assert run._changed_entries({"d/": "dirmode:755", "d/f": "h"}, {}) == {"d/f"}


def test_dirmode_change_under_an_exempt_prefix_is_exempt():
    pre, post = {".sandbox-home/x/": "dirmode:755"}, {".sandbox-home/x/": "dirmode:775"}
    ch = run._changed_entries(pre, post)
    assert ch == {".sandbox-home/x/"} and all(is_scope_exempt(f, (".sandbox-home/",)) for f in ch)
    pre, post = {"a/__pycache__/": "dirmode:755"}, {"a/__pycache__/": "dirmode:700"}
    assert all(is_scope_exempt(f, ()) for f in run._changed_entries(pre, post))


def test_codex_usage_report_rejects_out_of_range_and_negative():
    ok = {"input_tokens": 1, "cached_input_tokens": 1, "output_tokens": 1}
    assert report._codex_usage({"codex_usage": ok}) == ok
    assert report._codex_usage({"codex_usage": {**ok, "input_tokens": report.NUM_MAX + 1}}) is None
    assert report._codex_usage({"codex_usage": {**ok, "output_tokens": -1}}) is None


def test_dest_is_not_left_on_sys_path_after_a_successful_load():
    _deps.load()
    assert not [p for p in sys.path if "chela-bench-ast-" in p]
