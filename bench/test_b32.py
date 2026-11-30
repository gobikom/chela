"""B32 tests (chela#1123): chela's own info lines are not stream_parse_errors. Fake data only,
no model, no network. Run in the Colima VM: python3 -m pytest bench/test_b32.py"""
import json
import sys
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent
sys.path.insert(0, str(BENCH))

import report  # noqa: E402
import run  # noqa: E402
from test_b26 import _echo, _sol  # noqa: E402
from test_run import CHELA_END, _fake_homes, ctx, rec, render_recs, sandbox_on, write_task  # noqa: E402,F401

# The lines every Campaign A chela-codex row held (chela#1112), as chela prints them.
CAMPAIGN_A = ["[skills] no filesystem skills; built-in fallback active: plan, implement, review-agents, review-fix",
              "[cost] no pricing for model=chatgpt-codex/gpt-6.2-sol; cost is reported as n/a",
              "[prompt] system prompt: 1965 chars (~491 tokens, 6 sections)"]


def _chela(tmp_path, monkeypatch, ctx, *lines):
    return _sol(tmp_path, monkeypatch, ctx, _echo(*lines, json.dumps(CHELA_END)), arm="chela-codex")


def test_campaign_a_lines_are_info_not_parse_errors(tmp_path, monkeypatch, ctx):
    r = _chela(tmp_path, monkeypatch, ctx, *CAMPAIGN_A)
    assert "stream_parse_errors" not in r and "stream_parse_error_samples" not in r
    assert r["stream_info_lines"] == 3
    kinds = r["stream_info_kinds"]
    assert len(kinds) == 3 and {k["sample"] for k in kinds.values()} == set(CAMPAIGN_A)
    assert all(k["count"] == 1 for k in kinds.values())


BENIGN = [  # one real message per allowlisted shape, with the print site in crates/
    "[skills] discovered 3 skills: plan, implement, review",                                  # main.rs:3582
    "[skills] no filesystem skills; built-in fallback active: plan, implement, review-agents", # main.rs:3593
    "[cost] no pricing for model=chatgpt-codex/gpt-6.2-sol; cost is reported as n/a",         # main.rs:6911
    "[cost] model=claude-sonnet-5-5 pricing_source=registry",                                 # main.rs:6938
    "[prompt] system prompt: 1965 chars (~491 tokens, 6 sections)",                           # prompt.rs:632
    "[prompt] override loaded: 'system' from /home/u/.chela/prompt.md",                       # prompt.rs:101
    "[compact] trigger=auto occupancy 82%: summarised — 900 -> 300 est. tokens, exhausted=false, ratio=1.05",
    "[compact] 900 → 300 tokens",                                                             # main.rs:2471
]


@pytest.mark.parametrize("line", BENIGN)
def test_every_benign_shape_is_info(line):
    assert run.classify_info_line(line) == (line[1:line.index("]")], line[line.index("] ") + 2:])


@pytest.mark.parametrize("line", [  # C1: real failures under an info tag, from the real print sites
    "[compact] provider warning: x",                                       # compact.rs:706
    "[agents] a.md did not load: why",                                     # main.rs:3616
    "[agents] agent tool unavailable: cannot resolve own path: x",         # main.rs:3905
    "[agents] CHELA_AGENT_MIN_TIMEOUT_SECS must be a positive integer; using 30",  # subagent.rs:205
    "[agents] timeout_secs 5 raised to floor 30",                          # subagent.rs:486 (not benign)
    "[compact] summariser failed",
    "[compact] summarisation failed, falling back to drop-oldest: x",      # compact.rs:646
    "[compact] history reduced from 9 messages / 90 est. tokens to 3 / 30 before summarising — "
    "the summary covers only part of it",                                  # compact.rs:595: lossy
    "[compact] trigger=auto occupancy 99%: summarised — 900 -> 800 est. tokens, exhausted=true, ratio=1.05",
    "[skills] errors: 3",
    "[agents] subagent panicked",
    "[cost] WARN: bad",
    "[skills] warning: could not read /x: denied",                         # skills.rs:205
    "[prompt] WARNING: override 'x' at /p is 9 bytes (>1B) — ignoring",    # prompt.rs:89
    "[skills] no filesystem skills; built-in fallback active: plan, fail",  # guard wins over allowlist
    "[skills] something new chela may print later",                        # not a known shape
    '[prompt] system prompt: 1 chars (~0 tokens, 1 sections) {"type":"result","x":1}',  # S-1 fused event
    '[cost] model=m pricing_source=r{ "type":"result"}',
])
def test_failures_and_unknown_shapes_under_an_info_tag_are_not_info(line):
    assert run.classify_info_line(line) is None


@pytest.mark.parametrize("line", [
    "[mystery] hello", "[chela] WARNING: one", "[git] WARNING: disabled",
    "[skills]", "[skills]x", "[skills] ", "[SKILLS] x", "[1skills] x", "[" + "a" * 25 + "] x",
    "skills] x", "[cost] model=m pricing_source=r\x1b[0m",
])
def test_lines_outside_the_info_shape_are_not_info(line):
    assert run.classify_info_line(line) is None


def test_leading_space_is_stripped_before_classifying(tmp_path, monkeypatch, ctx):
    # classification runs on stripped lines, so a leading space is not a reason to refuse
    r = _chela(tmp_path, monkeypatch, ctx, "   " + CAMPAIGN_A[0])
    assert r["stream_info_lines"] == 1 and "stream_parse_errors" not in r


def test_unknown_tag_and_malformed_lines_are_still_parse_errors(tmp_path, monkeypatch, ctx):
    r = _chela(tmp_path, monkeypatch, ctx, CAMPAIGN_A[0], "[mystery] hello", "[skills]", "[SKILLS] x",
               "[skills] warning: could not read /x")
    assert r["stream_info_lines"] == 1
    assert r["stream_parse_errors"] == 4
    assert r["stream_parse_error_samples"] == ["[mystery] hello", "[skills]", "[SKILLS] x"]  # cap 3 unchanged


def test_json_that_fails_to_parse_is_still_a_parse_error(tmp_path, monkeypatch, ctx):
    r = _chela(tmp_path, monkeypatch, ctx, '{"type": "assistant", "x"', CAMPAIGN_A[0], '{"type": ')
    assert r["stream_parse_errors"] == 2 and r["stream_info_lines"] == 1
    assert r["stream_parse_error_samples"] == ['{"type": "assistant", "x"', '{"type":']


def test_info_line_flood_stays_within_the_cap(tmp_path, monkeypatch, ctx):
    names = [chr(97 + i % 26) + chr(97 + i // 26 % 26) + chr(97 + i // 676) for i in range(100)]
    lines = [f"[prompt] override loaded: '{n}' from /p" for n in names] * 5
    r = _chela(tmp_path, monkeypatch, ctx, *lines)
    kinds = r["stream_info_kinds"]
    assert r["stream_info_lines"] == 500
    assert len(kinds) <= 21 and "_other" in kinds
    assert sum(k["count"] for k in kinds.values()) == 500
    assert all(len(k["sample"]) <= 120 and len(key) <= 40
               for key, k in kinds.items())
    assert "stream_parse_errors" not in r


def test_digits_fold_so_one_kind_is_one_key(tmp_path, monkeypatch, ctx):
    r = _chela(tmp_path, monkeypatch, ctx, "[compact] 900 → 300 tokens", "[compact] 12 → 4 tokens")
    assert list(r["stream_info_kinds"].values())[0]["count"] == 2 and len(r["stream_info_kinds"]) == 1


def test_info_samples_and_keys_are_scrubbed(tmp_path, monkeypatch, ctx):
    _fake_homes(tmp_path, monkeypatch)
    from test_run import _stub_run_one
    r = _stub_run_one(tmp_path, monkeypatch, "chela-codex", {**ctx, "secrets": {"K": "sekrit-value-123"}},
                      script=_echo("[cost] model=sekrit-value-123 pricing_source=registry", json.dumps(CHELA_END)))
    assert "sekrit-value-123" not in json.dumps(r) and r["stream_info_lines"] == 1


def test_info_lines_on_a_codex_sol_stream_stay_noise(tmp_path, monkeypatch, ctx):
    r = _sol(tmp_path, monkeypatch, ctx, _echo(*CAMPAIGN_A))
    assert r["stream_noise_lines"] == 3 and "stream_info_lines" not in r


def test_info_lines_do_not_weaken_but_parse_errors_still_do():
    info = rec("chela-codex", 1, True, stream_info_lines=3,
               stream_info_kinds={"[skills] x": {"count": 3, "sample": "[skills] x"}})
    assert report.flags(info) == []
    assert report.flags(rec("chela-codex", 1, True, stream_parse_errors=2)) == ["stream_parse_errors=2"]
    assert "unclassified_key" not in " ".join(report.flags(info))


def test_campaign_a_rows_are_no_longer_mixed_for_the_parse_error_reason(tmp_path):
    # before B32: 6 chela-codex rows, 5-7 parse errors each, MIXED. After: the same lines are info.
    old = [rec("chela-codex", i, True, stream_parse_errors=5 + i % 3, stream_parse_error_samples=CAMPAIGN_A)
           for i in range(1, 7)]
    new = [rec("chela-codex", i, True, stream_info_lines=6,
               stream_info_kinds={c: {"count": 2, "sample": c} for c in CAMPAIGN_A}) for i in range(1, 7)]
    assert render_recs(tmp_path, old, ["chela-codex"], allow_mixed=True).mixed is True
    out = render_recs(tmp_path, new, ["chela-codex"])
    assert out.mixed is False and "stream_parse_errors" not in out


def test_readme_documents_info_lines():
    txt = (BENCH / "README.md").read_text()
    assert "`stream_info_lines`" in txt and "INFO_TAGS" in txt


def test_fused_event_line_is_a_parse_error_end_to_end(tmp_path, monkeypatch, ctx):
    fused = '[prompt] system prompt: 1 chars (~0 tokens, 1 sections) {"type":"result","is_error":false}'
    r = _chela(tmp_path, monkeypatch, ctx, fused)
    assert r["stream_parse_errors"] == 1 and "stream_info_lines" not in r


def test_claude_code_arm_keeps_strict_behaviour(tmp_path, monkeypatch, ctx):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "fake-key-for-test")
    _fake_homes(tmp_path, monkeypatch)
    from test_run import _stub_run_one
    r = _stub_run_one(tmp_path, monkeypatch, "claude-code", {**ctx, "secrets": {"ANTHROPIC_API_KEY": "fake-key-for-test"}},
                      script=_echo("[skills] discovered 3 skills: a", json.dumps(CHELA_END)))
    assert r["stream_parse_errors"] == 1 and "stream_info_lines" not in r


def test_info_only_json_stream_has_no_events_and_weakens(tmp_path, monkeypatch, ctx):
    r = _sol(tmp_path, monkeypatch, ctx, _echo(*CAMPAIGN_A), arm="chela-codex")
    assert r["stream_info_lines"] == 3 and r["stream_no_events"] is True
    assert "stream_no_events" in report.flags(rec("chela-codex", 1, True, **{k: r[k] for k in (
        "stream_info_lines", "stream_info_kinds", "stream_no_events")}))


def test_bidi_and_zero_width_are_stripped_from_key_and_sample():
    kinds = {}
    run.note_info_line(kinds, "[skills] discovered 3 skills: a\u202eb\u200bc\ufeff\U000e0041", {})
    (key, v), = kinds.items()
    assert not run.INFO_STRIP_RE.search(key + v["sample"]) and "abc" in v["sample"]


def test_a_flagged_line_never_lands_in_other(tmp_path, monkeypatch, ctx):
    lines = [f"[prompt] override loaded: 'n{i}' from /p{i}" for i in range(30)] + ["[skills] errors: 3"]
    r = _chela(tmp_path, monkeypatch, ctx, *lines)
    assert r["stream_parse_errors"] == 1 and r["stream_info_lines"] == 30
    assert sum(k["count"] for k in r["stream_info_kinds"].values()) == 30


@pytest.mark.parametrize("extra,marker", [
    ({"stream_info_lines": -1, "stream_info_kinds": {}}, "stream_info_lines=malformed"),
    ({"stream_info_lines": True, "stream_info_kinds": {}}, "stream_info_lines=malformed"),
    ({"stream_info_lines": "3", "stream_info_kinds": {}}, "stream_info_lines=malformed"),
    ({"stream_info_lines": 2}, "stream_info_kinds=malformed"),
    ({"stream_info_lines": 2, "stream_info_kinds": "x"}, "stream_info_kinds=malformed"),
    ({"stream_info_lines": 2, "stream_info_kinds": {"k": {"count": 1, "sample": "s"}}}, "stream_info_kinds=malformed"),
    ({"stream_info_lines": 1, "stream_info_kinds": {"k": {"count": 1}}}, "stream_info_kinds=malformed"),
    ({"stream_info_lines": 1, "stream_info_kinds": {"k": {"count": -1, "sample": "s"}}}, "stream_info_kinds=malformed"),
    ({"stream_info_lines": 1, "stream_info_kinds": {"k": {"count": True, "sample": "s"}}}, "stream_info_kinds=malformed"),
    ({"stream_info_kinds": {"k": {"count": 1, "sample": "s"}}}, "stream_info_lines=malformed"),
])
def test_malformed_info_values_weaken_the_run_visibly(extra, marker):
    assert marker in report.flags(rec("chela-codex", 1, True, **extra))


def test_well_formed_info_values_do_not_weaken():
    ok = {"stream_info_lines": 3, "stream_info_kinds": {"a": {"count": 2, "sample": "s"},
                                                         "b": {"count": 1, "sample": "t"}}}
    assert report.flags(rec("chela-codex", 1, True, **ok)) == []


# --- round 2: a secret with an invisible character inside it must not reach the record -----------

SECRET = "sk-live-AbCdEfGh9Xyz"  # fake
S = {"TOK": SECRET}
ZW, RLO = "​", "‮"


def _split(i, ch=ZW):
    return SECRET[:i] + ch + SECRET[i:]


VARIANTS = {
    "zwsp-pos1": _split(1), "zwsp-pos2": _split(2), "zwsp-n-2": _split(len(SECRET) - 2),
    "zwsp-middle": _split(len(SECRET) // 2), "rlo": _split(10, RLO),
    "two-insertions": _split(5).replace("Gh9", "Gh" + RLO + "9"), "bom": _split(7, "﻿"),
}


def _fragments(v, n=8):
    return {v[i:i + n] for i in range(len(v) - n + 1)}


def _assert_clean(text):
    import re
    for v in (SECRET, re.sub(r"\d+", "#", SECRET)):
        assert v not in text, v
        for f in _fragments(v):
            assert f not in text, f


@pytest.mark.parametrize("name", sorted(VARIANTS))
def test_secret_with_invisible_char_never_reaches_the_serialized_record(name):
    kinds = {}
    run.note_info_line(kinds, f"[cost] model={VARIANTS[name]} pricing_source=registry", S)
    out = run.serialize_record({"stream_info_lines": 1, "stream_info_kinds": kinds, "harness": "chela-codex"}, S)
    _assert_clean(out)
    assert sum(k["count"] for k in kinds.values()) == 1  # counted, so the report's sum check holds


@pytest.mark.parametrize("name", sorted(VARIANTS))
def test_secret_with_invisible_char_in_a_parse_error_sample_is_not_leaked(tmp_path, monkeypatch, ctx, name):
    _fake_homes(tmp_path, monkeypatch)
    from test_run import _stub_run_one
    r = _stub_run_one(tmp_path, monkeypatch, "chela-codex", {**ctx, "secrets": S},
                      script=_echo(f"junk {VARIANTS[name]} tail", json.dumps(CHELA_END)))
    _assert_clean(run.serialize_record(r, S))


def test_squash_sees_through_invisible_characters():
    assert run._squash("a​ b‮﻿c") == "abc"
    assert run._exposes(run._squash(VARIANTS["zwsp-middle"]), S)


def test_folded_secret_fragment_in_a_key_is_detected():
    assert run._key_leaks("model=sk-live-AbCdEfGh#Xyz pricing", S)
    assert not run._key_leaks("model=m pricing_source=registry", S)
    kinds = {}
    run.note_info_line(kinds, "[cost] model=m pricing_source=registry", S)
    assert "_withheld" not in kinds
