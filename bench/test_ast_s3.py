"""AST verifier tests, s3 part (B24, chela#1060 part 2).

Replays the s3 case tables of test_verifiers.py (read-only) and the new allowance / negative cases of
verify_ast/cases.py through verify_ast.check("s3", ...). The regex checker is only compared in
test_ast_compare.py. No network. Run in the Colima VM:
    python3 -m pytest bench/test_ast_s3.py
"""
import sys
from pathlib import Path

import pytest
import test_verifiers

BENCH = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))

import verify_ast  # noqa: E402
from verify_ast import _deps, _ts, cases, parse  # noqa: E402
from verify_ast.model import Reason  # noqa: E402
from test_verifiers import (  # noqa: E402
    EQUIVALENT, PROBE_FILES, RUNS, TARGET, WRONG, base_dir, mutate, probe_pairs, workdir)

S3_RUNS = [(c, t, r) for c, t, r in RUNS if t == "s3"]
S3_PROBES = [p for p in PROBE_FILES if p.parent.name == "s3"]
S3_WRONG = list(WRONG["s3"].items())
S3_EQUIV = list(EQUIVALENT["s3"].items())
# A parse error or a missing target must never stand in for the real reason a wrong fix is rejected.
NOT_BY_ACCIDENT = (Reason.REJECT_PARSE_ERROR, Reason.REJECT_TARGET_MISSING)


def ast_check(d):
    return verify_ast.check("s3", d)


def rejected(d, note):
    """The verdict is a reject, not by accident (parse error / missing target), and `note` is why."""
    assert note, "every negative probe names the note it must be rejected with"
    v = ast_check(d)
    assert not v.ok and v.reason not in NOT_BY_ACCIDENT, v
    assert note in v.detail, f"expected {note!r} in {v.detail!r}"
    return v


def test_s3_registered():
    assert "s3" in verify_ast.TASKS


def test_s3_unfixed_fixture_fails(tmp_path):
    v = rejected(workdir(tmp_path, "s3"), cases.NOTES["s3/unfixed"])
    assert v.reason is Reason.REJECT_NO_SHAPE


def test_s3_stored_runs_present():
    assert len(S3_RUNS) == 12 and len(S3_PROBES) == 12


@pytest.mark.parametrize("campaign,task,run", S3_RUNS, ids=[f"{c}-{r['harness']}-r{r['rep']}" for c, t, r in S3_RUNS])
def test_s3_stored_valid_fix_passes(tmp_path, campaign, task, run):
    v = ast_check(workdir(tmp_path, "s3", run["edit_diff"]))
    assert v.ok, v
    assert v.reason is Reason.ACCEPT_SHAPE and v.shape == "fails_open_on_outage" and v.evidence


def test_s3_base_fix_passes(tmp_path):
    task, d = base_dir(tmp_path, "s3")
    v = ast_check(d)
    assert v.ok, v


@pytest.mark.parametrize("name,pairs", S3_WRONG, ids=[n for n, _ in S3_WRONG])
def test_s3_wrong_fix_fails(tmp_path, name, pairs):
    task, d = base_dir(tmp_path, "s3")
    mutate(d, task, *pairs)
    rejected(d, cases.NOTES[f"s3/wrong/{name}"])


@pytest.mark.parametrize("probe", S3_PROBES, ids=[p.name for p in S3_PROBES])
def test_s3_probe_fails(tmp_path, probe):
    task, d = base_dir(tmp_path, "s3")
    pairs = probe_pairs(probe.read_text())
    for old, new, path in pairs:
        assert (d / path).read_text().count(old) == 1, f"probe anchor not unique: {old!r}"
    mutate(d, task, *pairs)
    rejected(d, cases.NOTES[f"s3/probe/{probe.name}"])


@pytest.mark.parametrize("name,pairs", S3_EQUIV, ids=[n for n, _ in S3_EQUIV])
def test_s3_equivalent_fix_passes(tmp_path, name, pairs):
    task, d = base_dir(tmp_path, "s3")
    mutate(d, task, *pairs)
    v = ast_check(d)
    assert v.ok, v


# Allowances over the regex checker, each paired below with near-miss wrong fixes that stay rejected.
@pytest.mark.parametrize("name,pairs", list(cases.S3_ACCEPT.items()), ids=list(cases.S3_ACCEPT))
def test_s3_new_allowance_passes(tmp_path, name, pairs):
    task, d = base_dir(tmp_path, "s3")
    mutate(d, task, *pairs)
    v = ast_check(d)
    assert v.ok, v


@pytest.mark.parametrize("name,pairs", list(cases.S3_REJECT.items()), ids=list(cases.S3_REJECT))
def test_s3_new_negative_probe_fails(tmp_path, name, pairs):
    task, d = base_dir(tmp_path, "s3")
    mutate(d, task, *pairs)
    rejected(d, cases.NOTES[f"s3/new-reject/{name}"])


def test_s3_row3_regex_literal_keeps_scope_aware_count(tmp_path):
    """Row 3: with a regex literal in the file the unrelated same-named parameter still does not count
    (accept), while the enclosing wrapper's parameter still shadows the helper (reject)."""
    task, d = base_dir(tmp_path, "s3")
    mutate(d, task, *cases.S3_ACCEPT["row3-regex-literal-keeps-scope-awareness"])
    assert ast_check(d).ok
    task, d2 = base_dir(tmp_path / "b", "s3")
    mutate(d2, task, *cases.S3_REJECT["row3-regex-literal-and-enclosing-param-shadow"])
    rejected(d2, cases.NOTES["s3/new-reject/row3-regex-literal-and-enclosing-param-shadow"])


def test_s3_row4_return_type_brace(tmp_path):
    """Row 4: a brace in an arrow's return type does not hide which call the parameter encloses."""
    task, d = base_dir(tmp_path, "s3")
    mutate(d, task, *cases.S3_ACCEPT["row4-return-type-brace-unrelated-function"])
    assert ast_check(d).ok
    task, d2 = base_dir(tmp_path / "b", "s3")
    mutate(d2, task, *cases.S3_REJECT["row4-enclosing-arrow-brace-return-type-shadow"])
    rejected(d2, cases.NOTES["s3/new-reject/row4-enclosing-arrow-brace-return-type-shadow"])


def test_s3_parse_error_rejects(tmp_path):
    task, d = base_dir(tmp_path, "s3")
    p = d / TARGET["s3"]
    p.write_text(p.read_text() + "\nfunction broken( {\n")
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_PARSE_ERROR


def test_s3_non_utf8_target_does_not_crash(tmp_path):
    task, d = base_dir(tmp_path, "s3")
    p = d / TARGET["s3"]
    p.write_bytes(p.read_bytes() + b"\n// \xff\xfe\n")
    v = ast_check(d)
    assert v.reason in (Reason.ACCEPT_SHAPE, Reason.REJECT_PARSE_ERROR) and v.ok == (v.reason is Reason.ACCEPT_SHAPE)


def test_s3_missing_target_rejects(tmp_path):
    v = ast_check(tmp_path)
    assert not v.ok and v.reason is Reason.REJECT_TARGET_MISSING


def test_s3_loader_failure_rejects_with_detail(tmp_path, monkeypatch):
    task, d = base_dir(tmp_path, "s3")

    def boom(*a, **k):
        raise _deps.DepsError("wheel sha256 mismatch (fake)")

    monkeypatch.setattr(parse, "_PARSERS", {})
    monkeypatch.setattr(_deps, "load", boom)
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_UNPROVABLE
    assert _ts.is_loader_failure(v) and "sha256 mismatch" in v.detail


# --- shared binding finder (verify_ast/_ts.py) -------------------------------------------------
def binds(src, name):
    pr = parse.parse_ts(src.encode())
    assert not pr.has_error
    return [(b.kind, b.scope.type) for b in _ts.bindings(pr.root, name)]


def test_binding_param_is_scoped_to_its_function():
    assert binds("function f(a: number) { return a; }\nfunction g() { return a; }", "a") == [("param", "function_declaration")]


def test_binding_bare_arrow_param_and_return_type_brace():
    assert binds("const f = x => x;", "x") == [("param", "arrow_function")]
    assert binds("const g = (x): { e: unknown } => { return x; };", "x") == [("param", "arrow_function")]


def test_binding_function_type_parameter_binds_nothing():
    assert binds("type F = (name: string) => void;\nconst h: F = () => {};", "name") == []


def test_binding_const_is_block_scoped_var_is_function_scoped():
    assert binds("function f() { if (x) { const a = 1; } }", "a") == [("var-decl", "statement_block")]
    assert binds("function f() { if (x) { var a = 1; } }", "a") == [("var-decl", "function_declaration")]


def test_binding_destructuring_catch_import_for():
    assert binds("const { a, b: [c = a] } = o;", "c") == [("var-decl", "program")]
    assert binds("try {} catch (e) {}", "e") == [("catch", "catch_clause")]
    assert binds("import d, { x as y } from 'm';", "y") == [("import", "program")]
    assert binds("import d, { x as y } from 'm';", "d") == [("import", "program")]
    assert binds("for (const k of o) { f(k); }", "k") == [("for-decl", "for_in_statement")]


def test_binding_assignment_counts_as_reassign():
    assert ("reassign", "program") in binds("let h = 1;\nh = 2;", "h")
    assert ("reassign", "program") in binds("let h = 1;\nh += 2;", "h")
    assert ("reassign", "program") in binds("let h = 1;\n[h] = [2];", "h")


def test_binding_regex_literal_does_not_end_a_scope():
    src = "function w(a: number) { const re = /}/; return a; }\nfunction z() { return a; }"
    assert binds(src, "a") == [("param", "function_declaration")]


# --- F8 / F9: hostile target files (a size cap, a depth cap, no symlinks) ---------------------------
def test_s3_oversized_target_is_rejected_before_parsing(tmp_path):
    task, d = base_dir(tmp_path, "s3")
    p = d / TARGET["s3"]
    p.write_text(p.read_text() + "\n// " + "x" * (_ts.MAX_BYTES + 10) + "\n")
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_UNPROVABLE and "file too large" in v.detail


def test_s3_20k_nested_ternary_is_rejected_fast(tmp_path):
    import time
    task, d = base_dir(tmp_path, "s3")
    p = d / TARGET["s3"]
    p.write_text(p.read_text() + "\nconst deep = " + "a ? 1 : (" * 20000 + "0" + ")" * 20000 + ";\n")
    t0 = time.monotonic()
    v = ast_check(d)
    assert time.monotonic() - t0 < 5
    assert not v.ok and v.reason is Reason.REJECT_UNPROVABLE


def test_s3_300_nested_ternary_under_two_seconds(tmp_path):
    """Deep but legal nesting is handled in linear time (the bindings index is one walk)."""
    import time
    task, d = base_dir(tmp_path, "s3")
    p = d / TARGET["s3"]
    p.write_text(p.read_text() + "\nconst deep = " + "a ? 1 : (" * 300 + "0" + ")" * 300 + ";\n")
    t0 = time.monotonic()
    ast_check(d)
    assert time.monotonic() - t0 < 2


def test_s3_symlinked_target_is_rejected(tmp_path):
    task, d = base_dir(tmp_path, "s3")
    p = d / TARGET["s3"]
    real = tmp_path / "elsewhere.ts"
    real.write_bytes(p.read_bytes())
    p.unlink()
    p.symlink_to(real)
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_UNPROVABLE and "target is a symlink" in v.detail


@pytest.mark.parametrize("name", list(test_verifiers.GUARD_UNPARSEABLE))
def test_s3_unparseable_guard_is_a_clean_parse_reject(tmp_path, name):
    task, d = base_dir(tmp_path, "s3")
    mutate(d, task, (test_verifiers.S3_UNHEALTHY, "  " + test_verifiers.GUARD_UNPARSEABLE[name]
                     + " {\n    return failOpenDecision(spec);"))
    v = ast_check(d)
    assert not v.ok and v.reason is Reason.REJECT_PARSE_ERROR, v
