"""AST verifier tests, b4 part (B24, chela#1060 part 2).

Replays the b4 case tables of test_verifiers.py (read-only) and the new allowance / negative cases of
verify_ast/cases.py through verify_ast.check("b4", ...). The regex checker is only compared in
test_ast_compare.py. No network. Run in the Colima VM:
    python3 -m pytest bench/test_ast_b4.py
"""
import json
import sys
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))

import verify_ast  # noqa: E402
from verify_ast import _deps, _ts, cases, parse  # noqa: E402
from verify_ast.model import Reason  # noqa: E402
from test_verifiers import (  # noqa: E402
    EQUIVALENT, EXTRA, PROBE_FILES, PROBES, WRONG, base_dir, mutate, probe_pairs, workdir)

LIMITERS = ("packages/api/src/middleware/rate-limiter.ts", "packages/api/src/middleware/public-rate-limiter.ts")
# b4 has no stored campaign runs: its two stored fixes are the fixture-proof runs (the two bases)
B4_RUNS = [json.loads(line) for line in EXTRA["b4"].read_text().splitlines()]
B4_PROBES = [(str(p.parent.relative_to(PROBES / p.relative_to(PROBES).parts[0])), p) for p in PROBE_FILES
             if str(p.parent.relative_to(PROBES / p.relative_to(PROBES).parts[0])).split("/")[0] == "b4"]
B4_WRONG = [(k, n, pairs) for k in ("b4", "b4/split") for n, pairs in WRONG[k].items()]
B4_EQUIV = [(k, n, pairs) for k in ("b4", "b4/split") for n, pairs in EQUIVALENT[k].items()]
NOT_BY_ACCIDENT = (Reason.REJECT_PARSE_ERROR, Reason.REJECT_TARGET_MISSING)


def ast_check(d):
    return verify_ast.check("b4", d)


def rejected(d, note):
    """The verdict is a reject, not by accident (parse error / missing target), and `note` is why."""
    assert note, "every negative probe names the note it must be rejected with"
    v = ast_check(d)
    assert not v.ok and v.reason not in NOT_BY_ACCIDENT, v
    assert note in v.detail, f"expected {note!r} in {v.detail!r}"
    return v


def test_b4_registered():
    assert "b4" in verify_ast.TASKS


def test_b4_unfixed_fixture_fails(tmp_path):
    v = rejected(workdir(tmp_path, "b4"), cases.NOTES["b4/unfixed"])
    assert v.reason is Reason.REJECT_NO_SHAPE


def test_b4_stored_runs_present():
    assert len(B4_RUNS) == 2 and len(B4_PROBES) == 10


@pytest.mark.parametrize("run", B4_RUNS, ids=[f"{r['harness']}-r{r['rep']}" for r in B4_RUNS])
def test_b4_stored_valid_fix_passes(tmp_path, run):
    v = ast_check(workdir(tmp_path, "b4", run["edit_diff"]))
    assert v.ok, v
    assert v.reason is Reason.ACCEPT_SHAPE and v.shape == "reports_success_after_op" and v.evidence


@pytest.mark.parametrize("key", ["b4", "b4/split"])
def test_b4_base_fix_passes(tmp_path, key):
    task, d = base_dir(tmp_path, key)
    v = ast_check(d)
    assert v.ok, v


@pytest.mark.parametrize("key,name,pairs", B4_WRONG, ids=[f"{k}-{n}" for k, n, _ in B4_WRONG])
def test_b4_wrong_fix_fails(tmp_path, key, name, pairs):
    task, d = base_dir(tmp_path, key)
    mutate(d, task, *pairs)
    rejected(d, cases.NOTES[f"{key}/wrong/{name}"])


@pytest.mark.parametrize("key,probe", B4_PROBES, ids=[f"{k}-{p.name}" for k, p in B4_PROBES])
def test_b4_probe_fails(tmp_path, key, probe):
    task, d = base_dir(tmp_path, key)
    pairs = probe_pairs(probe.read_text())
    for old, new, path in pairs:
        assert (d / path).read_text().count(old) == 1, f"probe anchor not unique: {old!r}"
    mutate(d, task, *pairs)
    rejected(d, cases.NOTES[f"{key}/probe/{probe.name}"])


@pytest.mark.parametrize("key,name,pairs", B4_EQUIV, ids=[f"{k}-{n}" for k, n, _ in B4_EQUIV])
def test_b4_equivalent_fix_passes(tmp_path, key, name, pairs):
    task, d = base_dir(tmp_path, key)
    mutate(d, task, *pairs)
    v = ast_check(d)
    assert v.ok, v


# Allowances over the regex checker, each paired below with near-miss wrong fixes that stay rejected.
@pytest.mark.parametrize("name,pairs", list(cases.B4_ACCEPT.items()), ids=list(cases.B4_ACCEPT))
def test_b4_new_allowance_passes(tmp_path, name, pairs):
    task, d = base_dir(tmp_path, "b4")
    mutate(d, task, *pairs)
    v = ast_check(d)
    assert v.ok, v


@pytest.mark.parametrize("name,pairs", list(cases.B4_REJECT.items()), ids=list(cases.B4_REJECT))
def test_b4_new_negative_probe_fails(tmp_path, name, pairs):
    task, d = base_dir(tmp_path, "b4")
    mutate(d, task, *pairs)
    rejected(d, cases.NOTES[f"b4/new-reject/{name}"])


def test_b4_row1_finally_on_race_accepted_but_not_widened(tmp_path):
    """Row 1: `.finally(cb)` on the race passes; a chained handler that can resolve does not."""
    task, d = base_dir(tmp_path, "b4")
    mutate(d, task, *cases.B4_ACCEPT["row1-finally-arrow"])
    assert ast_check(d).ok
    task, d2 = base_dir(tmp_path / "b", "b4")
    mutate(d2, task, *cases.B4_REJECT["finally-then-catch"])
    rejected(d2, cases.NOTES["b4/new-reject/finally-then-catch"])


def test_b4_row2_word_in_comment_accepted_but_second_use_rejected(tmp_path):
    task, d = base_dir(tmp_path, "b4")
    mutate(d, task, *cases.B4_ACCEPT["row2-timeout-word-in-comment"])
    assert ast_check(d).ok
    task, d2 = base_dir(tmp_path / "b", "b4")
    mutate(d2, task, *cases.B4_REJECT["row2-timeout-used-twice"])
    rejected(d2, cases.NOTES["b4/new-reject/row2-timeout-used-twice"])


def test_b4_row6_template_without_resolve_accepted_but_with_resolve_rejected(tmp_path):
    task, d = base_dir(tmp_path, "b4")
    mutate(d, task, *cases.B4_ACCEPT["row6-template-without-resolve"])
    assert ast_check(d).ok
    task, d2 = base_dir(tmp_path / "b", "b4")
    mutate(d2, task, *cases.B4_REJECT["row6-template-resolve-parenthesised"])
    rejected(d2, cases.NOTES["b4/new-reject/row6-template-resolve-parenthesised"])


def test_b4_parse_error_in_either_file_rejects(tmp_path):
    for i, rel in enumerate(LIMITERS):
        task, d = base_dir(tmp_path / str(i), "b4")
        p = d / rel
        p.write_text(p.read_text() + "\nfunction broken( {\n")
        v = ast_check(d)
        assert not v.ok and v.reason is Reason.REJECT_PARSE_ERROR and rel in v.detail


def test_b4_non_utf8_target_does_not_crash(tmp_path):
    task, d = base_dir(tmp_path, "b4")
    p = d / LIMITERS[0]
    p.write_bytes(p.read_bytes() + b"\n// \xff\xfe\n")
    v = ast_check(d)
    assert v.reason in (Reason.ACCEPT_SHAPE, Reason.REJECT_PARSE_ERROR) and v.ok == (v.reason is Reason.ACCEPT_SHAPE)


def test_b4_missing_target_rejects(tmp_path):
    v = ast_check(tmp_path)
    assert not v.ok and v.reason is Reason.REJECT_TARGET_MISSING
    task, d = base_dir(tmp_path / "x", "b4")
    (d / LIMITERS[1]).unlink()
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_TARGET_MISSING


def test_b4_loader_failure_rejects_with_detail(tmp_path, monkeypatch):
    task, d = base_dir(tmp_path, "b4")

    def boom(*a, **k):
        raise _deps.DepsError("wheel sha256 mismatch (fake)")

    monkeypatch.setattr(parse, "_PARSERS", {})
    monkeypatch.setattr(_deps, "load", boom)
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_UNPROVABLE
    assert _ts.is_loader_failure(v) and "sha256 mismatch" in v.detail


# --- F8 / F9: hostile target files ------------------------------------------------------------------
@pytest.mark.parametrize("rel", LIMITERS)
def test_b4_oversized_target_is_rejected_before_parsing(tmp_path, rel):
    task, d = base_dir(tmp_path, "b4")
    p = d / rel
    p.write_text(p.read_text() + "\n// " + "x" * (_ts.MAX_BYTES + 10) + "\n")
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_UNPROVABLE and "file too large" in v.detail


def test_b4_20k_nested_ternary_is_rejected_fast(tmp_path):
    import time
    task, d = base_dir(tmp_path, "b4")
    p = d / LIMITERS[0]
    p.write_text(p.read_text() + "\nconst deep = " + "a ? 1 : (" * 20000 + "0" + ")" * 20000 + ";\n")
    t0 = time.monotonic()
    v = ast_check(d)
    assert time.monotonic() - t0 < 5
    assert not v.ok and v.reason is Reason.REJECT_UNPROVABLE


@pytest.mark.parametrize("rel", LIMITERS)
def test_b4_symlinked_target_is_rejected(tmp_path, rel):
    task, d = base_dir(tmp_path, "b4")
    p = d / rel
    real = tmp_path / "elsewhere.ts"
    real.write_bytes(p.read_bytes())
    p.unlink()
    p.symlink_to(real)
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_UNPROVABLE and "target is a symlink" in v.detail
