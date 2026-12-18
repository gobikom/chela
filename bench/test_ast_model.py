"""Verdict model and parse layer tests for the AST verifiers (B22, chela#1060). No network.

Run in the Colima VM: python3 -m pytest bench/test_ast_model.py
"""
import json
import sys
import time
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))

from conftest import requires_private_corpus  # noqa: E402
from verify_ast import parse  # noqa: E402
from verify_ast.model import Evidence, Forbidden, Reason, Shape, Verdict, decide  # noqa: E402

EV = Evidence("x", 1, 0, 1, "x")


# ---- verdict model --------------------------------------------------------------------

def test_verdict_model_fails_closed():
    """Only ACCEPT_SHAPE may carry ok=True, and ACCEPT_SHAPE must carry ok=True."""
    for reason in Reason:
        if reason is Reason.ACCEPT_SHAPE:
            assert Verdict("t", True, reason, "s", (EV,)).ok
            with pytest.raises(ValueError):
                Verdict("t", False, reason, "s", (EV,))
        else:
            assert not Verdict("t", False, reason).ok
            with pytest.raises(ValueError):
                Verdict("t", True, reason, "s", (EV,))


def test_ok_requires_shape_and_evidence():
    with pytest.raises(ValueError):
        Verdict("t", True, Reason.ACCEPT_SHAPE, None, (EV,))
    with pytest.raises(ValueError):
        Verdict("t", True, Reason.ACCEPT_SHAPE, "s", ())


def test_evidence_text_is_clipped():
    assert len(Evidence("k", 1, 0, 500, "y" * 500).text) == 80


def test_verdict_is_hashable_and_serialisable():
    v = Verdict("f1", True, Reason.ACCEPT_SHAPE, "s", [EV])
    assert hash(v) == hash(Verdict("f1", True, Reason.ACCEPT_SHAPE, "s", (EV,)))
    row = json.loads(json.dumps(v.as_row()))
    assert row["ok"] is True and row["reason"] == "accept-shape" and row["evidence"][0][0] == "x"
    assert Verdict("f1", False, Reason.REJECT_NO_SHAPE).as_row()["shape"] is None


def shape(name="s", match=lambda pr: (EV,), forbid=()):
    return Shape(name, "t", "bash", match, tuple(forbid))


def test_parse_error_precedes_shapes():
    called = []
    pr = parse.parse_bash(b"if [ x ]; then\n")  # no `fi`
    assert pr.has_error
    v = decide("t", pr, [shape(match=lambda p: called.append(1) or (EV,))])
    assert (v.ok, v.reason) == (False, Reason.REJECT_PARSE_ERROR) and not called


def test_no_shape_matched_rejects():
    pr = parse.parse_bash(b"echo hi\n")
    assert decide("t", pr, [shape(match=lambda p: ())]).reason is Reason.REJECT_NO_SHAPE
    assert decide("t", pr, []).reason is Reason.REJECT_NO_SHAPE


def test_matching_shape_accepts():
    v = decide("t", parse.parse_bash(b"echo hi\n"), [shape("proof")])
    assert v.ok and v.shape == "proof" and v.evidence == (EV,)


def test_forbid_hit_rejects_even_when_shape_matches():
    pr = parse.parse_bash(b"echo hi\n")
    v = decide("t", pr, [shape(forbid=[lambda p, e: Forbidden((EV,), detail="nope")])])
    assert (v.ok, v.reason, v.detail) == (False, Reason.REJECT_FORBIDDEN, "nope")
    v = decide("t", pr, [shape(forbid=[lambda p, e: Forbidden((EV,), Reason.REJECT_CONSTANT_CHAIN)])])
    assert v.reason is Reason.REJECT_CONSTANT_CHAIN


def test_forbid_hit_is_final_a_later_shape_is_not_tried():
    pr = parse.parse_bash(b"echo hi\n")
    v = decide("t", pr, [shape("a", forbid=[lambda p, e: Forbidden((EV,))]), shape("b")])
    assert not v.ok and v.shape == "a"


def test_forbid_that_returns_none_lets_the_shape_through():
    assert decide("t", parse.parse_bash(b"echo hi\n"), [shape(forbid=[lambda p, e: None])]).ok


def test_forbidden_cannot_accept():
    with pytest.raises(ValueError):
        Forbidden((EV,), Reason.ACCEPT_SHAPE)


def test_exception_in_a_shape_propagates():
    def boom(pr):
        raise RuntimeError("crash")
    with pytest.raises(RuntimeError):
        decide("t", parse.parse_bash(b"echo hi\n"), [shape(match=boom)])


# ---- parse layer ------------------------------------------------------------------------

def types(pr):
    return {n.type for n in parse.walk(pr.root)}


def test_parse_ts_regex_literal_with_brace_is_a_regex_node():
    src = b"function f(x: string) {\n  return /}/.test(x);\n}\nconst after = 1;\n"
    pr = parse.parse_ts(src)
    assert not pr.has_error and "regex" in types(pr)
    fn = next(n for n in parse.walk(pr.root) if n.type == "function_declaration")
    assert fn.end_byte == src.index(b"}\nconst") + 1  # the body is not cut at the `}` inside the regex


def test_parse_ts_template_substitution_holds_a_call():
    pr = parse.parse_ts(b"const s = `t${_(0)}`;\n")
    sub = next(n for n in parse.walk(pr.root) if n.type == "template_substitution")
    assert not pr.has_error and any(n.type == "call_expression" for n in parse.walk(sub))


def test_parse_ts_arrow_return_type_object_type():
    pr = parse.parse_ts(b"const g = (f): { e: unknown } => { return 1; };\n")
    ta = next(n for n in parse.walk(pr.root) if n.type == "type_annotation")
    assert not pr.has_error and any(n.type == "object_type" for n in parse.walk(ta))


def test_parse_truncated_file_has_error():
    assert parse.parse_ts(b"function f( {\n  return 1").has_error
    assert parse.parse_bash(b"if true; then\n  echo x\n").has_error


def test_parse_empty_and_crlf_inputs():
    assert not parse.parse_ts(b"").has_error and not parse.parse_bash(b"").has_error
    assert not parse.parse_ts(b"const a = 1;\r\nconst b = 2;\r\n").has_error
    assert isinstance(parse.parse_bash(b"echo a\r\necho b\r\n"), parse.ParseResult)  # must not crash


def test_parse_takes_bytes_and_survives_non_utf8():
    with pytest.raises(TypeError):
        parse.parse_ts("const a = 1;")
    assert isinstance(parse.parse_ts(b"const a = '\xff\xfe';\n"), parse.ParseResult)


def test_parse_bash_case7_line_is_a_nested_list_without_error():
    pr = parse.parse_bash(b'false || : && false || env GH_REPO="$GH_REPO" gh workflow run "$WF"\n')
    assert not pr.has_error
    assert sum(1 for n in parse.walk(pr.root) if n.type == "list") == 3


def test_parse_helpers_text_named_children_ancestors():
    pr = parse.parse_bash(b"if true; then echo hi; fi\n")
    echo = next(n for n in parse.walk(pr.root) if n.type == "command" and parse.text(n).startswith("echo"))
    assert "if_statement" in [a.type for a in parse.ancestors(echo)]
    assert [parse.text(c) for c in parse.named_children(echo)] == ["echo", "hi"]
    e = parse.evidence(echo)
    assert (e.kind, e.line, e.text) == ("command", 1, "echo hi")


def test_parse_mask_gha_expressions_keeps_offsets_and_removes_errors():
    raw = b'API_BASE="${{ inputs.api_url }}"\necho "$API_BASE"\n'
    masked = parse.mask_gha_expressions(raw)
    assert len(masked) == len(raw) and b"${{" not in masked
    assert not parse.parse_bash(masked).has_error


def test_parse_walk_is_recursion_free_on_deep_nesting():
    src = b"echo " + b"$(echo " * 300 + b"x" + b")" * 300 + b"\n"
    t0 = time.time()
    pr = parse.parse_bash(src)
    assert sum(1 for _ in parse.walk(pr.root)) > 300
    assert time.time() - t0 < 60


FIXTURES = BENCH / "fixtures"


@requires_private_corpus
@pytest.mark.parametrize("pattern", ["b5/**/use-privacy-settings.ts"])
def test_parse_real_ts_fixtures_have_no_error(pattern):
    files = sorted(FIXTURES.glob(pattern))
    assert files, pattern
    for f in files:
        assert not parse.parse_ts(f.read_bytes()).has_error, f


@requires_private_corpus
def test_parse_real_smoke_action_run_blocks_have_no_error():
    import yaml
    doc = yaml.safe_load((FIXTURES / "b6/.github/actions/smoke-test-web/action.yml").read_text())
    runs = [s["run"] for s in doc["runs"]["steps"] if s.get("run")]
    assert len(runs) == 2
    for r in runs:
        assert not parse.parse_bash(parse.mask_gha_expressions(r.encode())).has_error
