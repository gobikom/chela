#!/usr/bin/env python3
"""Summarise bench campaign JSONL into markdown (chela#766).

    python3 bench/report.py results/<campaign>.jsonl [...] [--arms claude-code] [--allow-mixed]

Per task x arm pass counts, per-arm totals, wall median/p95, tokens, cost and cache-hit %, and
the paired deltas between each pair of neighbouring --arms (labelled harness or model gap only
for a known pair). Skipped runs and runs that errored before the harness started (load gate,
env_missing) are excluded from the counts, counted per arm and listed; an error or skip once it
started (harness_started, or an exit code) is a counted fail and weakens the run, and a record
with an error or skip must have passed false.

Input is validated per line and fails with file:line: passed, task_id, rep, harness and the
numeric fields; the comparison keys by type (turn_cap a positive integer, the timeout a finite
positive number, hashes 64 hex digits, sandbox and stream_data_complete booleans, models
non-empty strings; null means unknown and weakens the run); no duplicate key and no bare
NaN/Infinity; a row holding campaign_end must be exactly run.py's trailer, counts consistent. A
record with no rep (files before November 2026) is counted but never paired. A file that does
not end with a complete campaign_end trailer and records whose diff was withheld or redacted are
warned about at the top. An arm with no counted run stops the report; with --allow-mixed it is
warned about at the top and the exit code is still non-zero.

Exit codes: 0 a clean report was printed (not MIXED, no WARNING line); 1 the report stopped (any
refusal, with a message; also an arm with no counted run under --allow-mixed); 2 a command-line
error (argparse); 3 a MIXED report was printed under --allow-mixed; 4 a report that is not MIXED
was printed with WARNING lines at the top (an incomplete campaign, a missing campaign_end, legacy
records, withheld / redacted fields), which must be read. Precedence: 1 > 3 > 4 > 0, so a script
can tell each printed report from a clean one.

Fair-comparison invariant (chela#777): (a) all counted runs agree on turn_cap and sandbox, and
counted runs of one task agree on its timeout, task hash and fixture hash; (b) within an arm,
counted runs agree on harness_sha256, model and model_reported (an absent key differs from a
null one); (c) no counted run carries a weakening signal or a key this file does not classify; a
claude-code* or chela* run without both model identities is weakened. Otherwise the report stops (exit
non-zero); --allow-mixed prints it under a MIXED banner with the weakened runs and the keys that
differ listed. The gate applies to every report, one arm included.
"""
import argparse
import json
import math
import re
import statistics
import sys
from pathlib import Path

from fixture_version import FIXTURE_DIGEST_VERSION
from scope_exempt import EXEMPT_SAMPLE_MAX, arm_prefixes, exempt_categories, is_scope_exempt

DEFAULT_ARMS = ["claude-code", "chela-native", "chela-glm"]
# A delta is labelled only for a pair that differs in exactly one known thing.
GAP_LABELS = {("claude-code", "chela-native"): "harness gap",
              ("claude-code-glm", "chela-glm"): "harness gap",
              ("chela-native", "chela-glm"): "model gap",
              ("claude-code", "claude-code-glm"): "model gap",
              ("chela-codex", "codex-sol"): "harness gap",
              ("chela-openai", "codex-openai"): "harness gap"}
# Mirrors run.py FAIR_ARMS / PAIRED_ARMS (a test pins the equality): a report must not put the
# paired arms (codex has no turn cap, no usage stream) next to the fair arms by accident.
FAIR_ARMS = {"claude-code", "chela-native", "chela-glm", "claude-code-glm"}
PAIRED_ARMS = {"chela-codex", "codex-sol"}
PAIRED_ORDER = ["chela-codex", "codex-sol"]  # PAIRED_ARMS order for the default --arms
OPENAI_ORDER = ["chela-openai", "codex-openai"]
OPENAI_ARMS = set(OPENAI_ORDER)
NUMERIC_FIELDS = ("wall_secs", "cost_usd", "subagent_cost_usd", "stall_events")
NUM_MAX = 10 ** 15  # as run.py: a larger value is malformed (it would overflow float sums)
NOISE_BAND_PP, NOISE_BAND_REPS = 6, 3  # measured in chela#766

# Every key run.py writes into a run record is in exactly one class (chela#775 R2, #777), so a
# new driver signal cannot be dropped silently: an unclassified key on a counted run weakens it.
METRIC_KEYS = {"passed", "wall_secs", "tokens", "cost_usd", "subagent_cost_usd", "cache_hit_pct",
               "api_calls", "cost_estimated_usd", "cost_reserve_charged_usd"}
EXCLUSION_KEYS = {"skipped", "error"}  # the run leaves the counts and is listed
# infra_attempt, infra_rerun_of, rerun_of_rep (here) and infra_signature (WEAKENING) are not
# written by run.py: only a one-off phase-1 merge script added them to the archived campaigns (both
# since removed). They stay classified so records in that format (bench/result-samples/campaigns keeps such
# records) do not report `unclassified_key`.
INFO_KEYS = {"run_id", "task_id", "harness", "rep", "started", "baseline", "harness_version",
             "harness_started", "load1_at_start", "fixture_claude_files", "edit_diff",
             "stream_event_counts", "heartbeat_max_interval_s", "scope_exempt_count", "scope_unreadable_count",
             "scope_exempt_removed", "mcp_server_count", "metrics_source", "api_calls_kind", "permission_denials", "traceback", "edit_diff_withheld",
             "withheld_fields", "redacted_env", "infra_attempt", "infra_rerun_of", "rerun_of_rep",
             "auth_writeback", "cost_unpriced_expected", "metrics_unavailable",
             "turn_cap_unsupported", "scope_exempt_summary", "stream_noise_lines",
             "stream_info_kinds", "stderr_lines", "stderr_kinds", "stderr_warning_lines",
             "stderr_warning_samples", "stderr_truncated", "stderr_incomplete", "killpg_reaped",
             "tree_changed_after_hash_count",
             "stream_parse_error_samples", "codex_usage", "codex_usage_unparsed", "verify_detail"}


def _set(label):
    return lambda v, r: label if v else None


def _valued(label):
    return lambda v, r: f"{label}={v}" if v else None


def _known(label):
    return lambda v, r: f"{label}=unknown" if v is None else None


def _exit_code(v, r):
    if isinstance(v, int) and not isinstance(v, bool) and v == 0:
        return None
    return f"harness_exit_code={'unknown' if v is None else v}"  # negative = killed by signal


def _sandbox(v, r):
    # True = sandboxed; False ran without it (--no-sandbox); missing = unknown. Only the dummy
    # arm runs unsandboxed by design.
    if v is True or (v is False and r.get("harness") == "dummy"):
        return None
    return f"sandbox={'unknown' if v is None else v}"


def _sha(v, r):
    return "harness_sha256=unknown" if not v and r.get("harness") != "dummy" else None


# The fixture digest algorithm run.py writes (fixture_digest_version; one constant in
# fixture_version.py). A digest of another or no version is never read as agreeing with a current
# one.


def _digest_version(v, r):
    if r.get("fixture_sha256") is None or v == FIXTURE_DIGEST_VERSION and _int(v):
        return None
    return f"fixture_digest_version={'missing' if v is None else v}"


def _model_arm(r):
    """cc and chela arms run a configured model, so both identities are required there."""
    return r.get("harness", "").startswith(("claude-code", "chela"))


def _model(v, r):
    return "model=missing" if v is None and _model_arm(r) else None


def _model_reported(v, r):
    if v is None:  # absent or null
        if r.get("metrics_unavailable") is True:  # Codex JSONL doesn't report the served model
            return None
        return "model_reported=missing" if _model_arm(r) or r.get("model") is not None else None
    m = r.get("model")
    # type-strict: load() admits only strings here, and True == 1 must never read as agreement
    return None if type(v) is type(m) and v == m else f"model_reported={v}"


def _summary_proves(r):
    """scope_exempt_summary accounts for every exempt change of the run: a dict of non-negative ints
    whose keys are all categories exempt for this arm and whose total is scope_exempt_count. Then a
    sample cut at 20 hides nothing the summary does not name (B26, chela#1103 item 3)."""
    s, n = r.get("scope_exempt_summary"), r.get("scope_exempt_count")
    if not isinstance(s, dict) or not _int(n) or not s:
        return False
    allowed = exempt_categories(arm_prefixes(r.get("harness")))
    return all(k in allowed and _int(c) and c >= 0 for k, c in s.items()) and sum(s.values()) == n


def _exempt_unaccounted(v, r):
    """True when a recorded exempt change is not shown to be exempt: the sample holds one outside
    the declared list, or it is truncated (or its count missing) and the summary cannot prove the rest."""
    v = v or []
    if any(not is_scope_exempt(f, arm_prefixes(r.get("harness"))) for f in v):
        return True
    n = r.get("scope_exempt_count")
    if n is None:
        return bool(v)
    return n > len(v) and not _summary_proves(r)


def _exempt_changes(v, r):
    # changes the scope check skipped: a by-product run.py declares for this arm
    # (scope_exempt.py: the arm's own state dirs, __pycache__, node_modules/.vitest-cache) is
    # normal; any other recorded change is surfaced. The list is a sample of scope_exempt_count
    # changes (load() checks both types, and no duplicates): a change the sample does not show,
    # an empty or absent sample included, is unknown, unless scope_exempt_summary names every
    # category and adds up to the count.
    v = v or []
    other = [f for f in v if not is_scope_exempt(f, arm_prefixes(r.get("harness")))]
    if other:
        return f"scope_exempt_changes={len(other)}"
    return "scope_exempt_changes=unknown" if _exempt_unaccounted(v, r) else None


def _removed_before_verify(v, r):
    """run.py deletes the arm's own state dirs before verify (chela#779); verify runs with HOME at
    the workdir and never reads them, so the deletion can only matter for a change nobody can
    account for. It weakens the run while the exempt set is not fully accounted for (B26), and, even
    when the summary accounts for it, while a removed dir held more than the sample cap or has no
    integer summary entry: the summary proves how the changes are categorised, not that verify did not
    need that much removed state (B29)."""
    if not v:
        return None
    flag = "scope_exempt_removed_before_verify"
    if r.get("scope_exempt_count") is None and not r.get("scope_exempt_changes"):
        return flag  # no record of what was removed
    if _exempt_unaccounted(r.get("scope_exempt_changes"), r):
        return flag
    summary = r.get("scope_exempt_summary")
    if isinstance(summary, dict) and isinstance(v, dict):
        for d in v.get("dirs") or ():
            n = summary.get(d)
            if not _int(n) or n > EXEMPT_SAMPLE_MAX:  # no usable count for a removed dir: not proven
                return flag
    return None


def _info_lines_bad(r):
    """stream_info_lines is a non-negative int and stream_info_kinds a dict of {count: int >= 0,
    sample: str} whose counts add up to it; a malformed value weakens the run, visibly (B32)."""
    n, kinds = r.get("stream_info_lines"), r.get("stream_info_kinds")
    if n is None and kinds is None:
        return None
    if not _int(n) or n < 0 or n > NUM_MAX:
        return "stream_info_lines=malformed"
    if (not isinstance(kinds, dict) or not all(
            isinstance(k, dict) and _int(k.get("count")) and 0 <= k["count"] <= NUM_MAX
            and isinstance(k.get("sample"), str) for k in kinds.values())
            or sum(k["count"] for k in kinds.values()) != n):
        return "stream_info_kinds=malformed"
    return None


KILLPG_ERROR_MAX, TREE_CHANGED_LIST_MAX, TREE_CHANGED_PATH_MAX = 200, 10, 120  # clips run.py applies


def _killpg_error(v, r):
    """`killpg_error` (B36): a child may still be writing into the tree, or killpg itself failed. It weakens
    the run; a value that is not one short string is malformed, visibly."""
    if "killpg_error" not in r:
        return None
    if not isinstance(v, str) or not 0 < len(v) <= KILLPG_ERROR_MAX:
        return "killpg_error=malformed"
    return "killpg_error"


def _tree_changed(v, r):
    """`tree_changed_after_hash` (B36): paths that changed between the scope-check hash and the start of
    verify (a detached child outside the process group). A short non-empty list of short strings, and a
    count that agrees, else malformed."""
    if "tree_changed_after_hash" not in r:
        return None
    n = r.get("tree_changed_after_hash_count")
    if (not isinstance(v, list) or not 0 < len(v) <= TREE_CHANGED_LIST_MAX
            or not all(isinstance(p, str) and len(p) <= TREE_CHANGED_PATH_MAX for p in v)
            or (n is not None and (not _int(n) or n < len(v)))):
        return "tree_changed_after_hash=malformed"
    return "tree_changed_after_hash"


def _reap_info_bad(r):
    if "killpg_reaped" in r and r["killpg_reaped"] is not True:
        return "killpg_reaped=malformed"
    return None


STDERR_KINDS_MAX, STDERR_SAMPLES_MAX, STDERR_SAMPLE_LEN = 22, 3, 200  # 20 kinds + `_other` + `_withheld`; first + last two; clip + marker


def _stderr_bad(r):
    """The stderr_* information keys (B34) are well formed, else a label naming the first bad one.
    Information only when valid; a malformed value weakens the run, visibly (as B32 stream_info_*)."""
    keys = ("stderr_lines", "stderr_kinds", "stderr_warning_lines", "stderr_warning_samples",
            "stderr_truncated", "stderr_incomplete")
    if not any(k in r for k in keys):
        return None
    n, kinds, w = r.get("stderr_lines"), r.get("stderr_kinds"), r.get("stderr_warning_lines", 0)
    samples = r.get("stderr_warning_samples", [])
    for flag in ("stderr_truncated", "stderr_incomplete"):
        if flag in r and r[flag] is not True:
            return f"{flag}=malformed"
    if not any(k in r for k in keys[:-2]):  # a flag alone: the stderr held no text
        return None
    if not _int(n) or not 0 <= n <= NUM_MAX:
        return "stderr_lines=malformed"
    if (not isinstance(kinds, dict) or len(kinds) > STDERR_KINDS_MAX or not all(
            isinstance(k, dict) and _int(k.get("count")) and 0 <= k["count"] <= NUM_MAX
            and isinstance(k.get("sample"), str) for k in kinds.values())):
        return "stderr_kinds=malformed"
    if (not _int(w) or not 0 <= w <= n or not isinstance(samples, list)
            or len(samples) > STDERR_SAMPLES_MAX or not all(isinstance(x, str) and len(x) <= STDERR_SAMPLE_LEN for x in samples)
            or (samples and not w)):
        return "stderr_warning_lines=malformed"
    if sum(k["count"] for k in kinds.values()) + w != n:
        return "stderr_kinds=malformed"
    return None


def _scope_unreadable(v, r):
    # paths the scope check could not read before or after the run (so it could not compare
    # them): the run's scope is not fully verified. v is a sample; the count is the total. A count
    # that is present but malformed is said so, never silently replaced by the sample size.
    if not v:
        return None
    n = r.get("scope_unreadable_count")
    if n is None:
        return f"scope_unreadable={len(v)}"
    if _int(n) and n >= len(v):
        return f"scope_unreadable={n}"
    return f"scope_unreadable>={len(v)} (count malformed)"


def _chela_skills(v, r):
    # chela runs with a clean $CHELA_HOME, so a skill there is config; Claude Code bundles skills
    return f"skill_count={v}" if v and str(r.get("harness", "")).startswith("chela") else None


VERIFY_INCONCLUSIVE = ("VERIFY_TIMEOUT", "REJECTED_CMD", "UNREADABLE_AFTER_RUN",
                       "EXEMPT_DIR_NOT_REMOVED", "VERIFY_ERROR")

# Signals that a run, or a comparison, may not be fair. One table, four scopes: "run" entries
# weaken the single record (check(value, record) -> label or None); "arm" entries take one value
# across an arm's counted runs; "shared" entries one value across all counted runs; "task"
# entries one value across the counted runs of one task.
WEAKENING = [
    ("config_not_empty", "run", _set("config_not_empty")),
    ("config_unverified", "run", _set("config_unverified")),
    ("init_malformed", "run", _set("init_malformed")),
    ("metrics_partial", "run", _set("metrics_partial")),
    ("metrics_missing", "run", _set("metrics_missing")),
    ("usage_missing_calls", "run", _valued("usage_missing_calls")),
    ("unpriced_calls", "run", _valued("unpriced_calls")),
    ("subagent_cost_missing", "run", _valued("subagent_cost_missing")),
    ("timed_out", "run", _set("timed_out")),
    ("stall_events", "run", _valued("stall_events")),
    ("harness_error", "run", _valued("harness_error")),
    ("harness_exit_code", "run", _exit_code),
    ("harness_reported_exit_code", "run",
     lambda v, r: None if v in (None, 0) else f"harness_reported_exit_code={v}"),
    ("harness_version_error", "run", _valued("harness_version_error")),
    ("harness_sha256", "run", _sha),
    ("stream_data_complete", "run", lambda v, r: "stream_incomplete" if v is False else None),
    ("stream_parse_errors", "run", _valued("stream_parse_errors")),
    ("stream_info_lines", "run", lambda v, r: _info_lines_bad(r)),
    ("stream_drain_error", "run", _set("stream_drain_error")),
    ("stderr_read_error", "run", _valued("stderr_read_error")),
    ("killpg_error", "run", _killpg_error),
    ("tree_changed_after_hash", "run", _tree_changed),
    ("stream_no_events", "run", _set("stream_no_events")),
    ("sandbox", "run", _sandbox),
    ("verify", "run", lambda v, r: f"verify={v}" if isinstance(v, str)
     and v.startswith(VERIFY_INCONCLUSIVE) else None),
    ("model", "run", _model),
    ("model_reported", "run", _model_reported),
    ("turn_cap", "run", lambda v, r: None if r.get("turn_cap_unsupported") is True
     else _known("turn_cap")(v, r)),
    ("task_timeout_secs", "run", _known("task_timeout_secs")),
    ("task_sha256", "run", _known("task_sha256")),
    ("fixture_sha256", "run", _known("fixture_sha256")),
    ("fixture_digest_version", "run", _digest_version),
    ("fixture_hash_incomplete", "run", _valued("fixture_hash_incomplete")),
    ("scope_exempt_removed_before_verify", "run", _removed_before_verify),
    ("unserializable_keys", "run", _set("unserializable_keys")),
    ("unserializable_error", "run", _valued("unserializable_error")),
    ("infra_signature", "run", _set("infra_signature")),
    ("scope_exempt_changes", "run", _exempt_changes),
    ("scope_unreadable", "run", _scope_unreadable),
    ("skill_count", "run", _chela_skills),
    ("harness_sha256", "arm", None),
    ("model", "arm", None),
    ("model_reported", "arm", None),
    ("turn_cap", "shared", None),
    ("sandbox", "shared", None),
    ("task_timeout_secs", "task", None),
    ("task_sha256", "task", None),
    ("fixture_sha256", "task", None),
    ("fixture_digest_version", "task", None),
]
WEAKENING_KEYS = {k for k, _, _ in WEAKENING}
CLASSIFIED = METRIC_KEYS | EXCLUSION_KEYS | INFO_KEYS | WEAKENING_KEYS


def _is_num(v):
    return (isinstance(v, (int, float)) and not isinstance(v, bool)
            and (isinstance(v, int) or math.isfinite(v)) and abs(v) <= NUM_MAX)


def _usd(v):
    return type(v) in (int, float) and 0 <= v <= sys.float_info.max


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _pos_int(v):
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


HEX64 = re.compile(r"[0-9a-f]{64}")
# What a comparison key holds when present and not null (null = unknown: a weakening, not a
# stop). Equality alone is not enough: two runs that agree on "80" or "" agree on nothing.
SCHEMA = {"turn_cap": (_pos_int, "a positive integer"),
          "task_timeout_secs": (lambda v: _is_num(v) and v > 0, "a finite positive number"),
          "task_sha256": (lambda v: isinstance(v, str) and HEX64.fullmatch(v), "64 hex digits"),
          "fixture_sha256": (lambda v: isinstance(v, str) and HEX64.fullmatch(v),
                             "64 hex digits"),
          "fixture_digest_version": (_pos_int, "a positive integer"),
          "harness_sha256": (lambda v: isinstance(v, str) and HEX64.fullmatch(v),
                             "64 hex digits"),
          "sandbox": (lambda v: isinstance(v, bool), "true or false"),
          # run.py writes these only as ints (a bool would pass a == 0 test as a clean exit)
          "harness_exit_code": (_int, "an integer"),
          "harness_reported_exit_code": (_int, "an integer"),
          "model": (lambda v: isinstance(v, str) and v.strip(), "a non-empty string"),
          "model_reported": (lambda v: isinstance(v, str) and v.strip(), "a non-empty string")}


def _invalid(rec):
    """Why a record cannot be counted, or None. Without this a missing `passed` counts as a fail
    and a missing task_id or a list rep is a traceback (chela#776)."""
    if not isinstance(rec.get("harness"), str):
        return "'harness' must be a string"
    tid = rec.get("task_id")
    if not isinstance(tid, (str, int)) or isinstance(tid, bool):
        return "'task_id' must be a string or an integer"
    rep = rec.get("rep")  # absent in the pre-November archives: unpaired, never invented
    if rep is not None and (not isinstance(rep, int) or isinstance(rep, bool)):
        return "'rep' must be an integer"
    if not isinstance(rec.get("passed"), bool):
        return "'passed' must be true or false"
    for k in NUMERIC_FIELDS:
        if rec.get(k) is not None and not _is_num(rec[k]):
            return f"'{k}' must be a number"
    for k in ("cost_reserve_charged_usd", "cost_estimated_usd"):
        if k in rec and not _usd(rec[k]):
            return f"'{k}' must be a finite non-negative number"
    if "cost_estimated_usd" in rec and (rec["harness"] != "codex-openai" or rec.get("cost_usd") is not None):
        return "'cost_estimated_usd' is only for codex-openai and cannot accompany measured cost"
    tok = rec.get("tokens")
    if tok is not None and (not isinstance(tok, dict)
                            or any(v is not None and not _is_num(v) for v in tok.values())):
        return "'tokens' must be an object of numbers"
    for k, (ok, what) in SCHEMA.items():
        if rec.get(k) is not None and not ok(rec[k]):
            return f"'{k}' must be {what} (or null)"
    if "stream_data_complete" in rec and not isinstance(rec["stream_data_complete"], bool):
        return "'stream_data_complete' must be true or false"
    if "harness_started" in rec and rec["harness_started"] is not True:
        return "'harness_started' must be true"
    sample, n = rec.get("scope_exempt_changes"), rec.get("scope_exempt_count")
    if sample is not None and (not isinstance(sample, list)
                               or not all(isinstance(f, str) for f in sample)):
        return "'scope_exempt_changes' must be a list of strings"
    if sample is not None and len(set(sample)) != len(sample):
        # run.py samples distinct paths: a repeat would stand in for an unsampled change
        return "'scope_exempt_changes' repeats a path"
    if n is not None and (not isinstance(n, int) or isinstance(n, bool) or n < 0):
        return "'scope_exempt_count' must be an integer >= 0"
    if n is not None and sample is not None and n < len(sample):
        return "'scope_exempt_count' is smaller than its sample 'scope_exempt_changes'"
    summ = rec.get("scope_exempt_summary")
    if summ is not None and (not isinstance(summ, dict) or not all(
            isinstance(k, str) and _int(c) and c >= 0 for k, c in summ.items())):
        return "'scope_exempt_summary' must be an object of counts >= 0"
    su, sn = rec.get("scope_unreadable"), rec.get("scope_unreadable_count")
    if su is not None and (not isinstance(su, list) or not all(isinstance(f, str) for f in su)):
        return "'scope_unreadable' must be a list of strings"
    if sn is not None and (not isinstance(sn, int) or isinstance(sn, bool) or sn < 0):
        return "'scope_unreadable_count' must be an integer >= 0"
    if sn is not None and isinstance(sn, int) and sn > 0 and not su:
        return "'scope_unreadable_count' has no sample 'scope_unreadable'"
    if sn is not None and su is not None and sn < len(su):
        return "'scope_unreadable_count' is smaller than its sample 'scope_unreadable'"
    if (rec.get("error") or rec.get("skipped")) and rec["passed"] is not False:
        # run.py writes passed false with every error or skip; a pass beside one is a
        # contradiction that would count as a pass once it is a counted fail (chela#777 item 6)
        return "a record with an 'error' or 'skipped' must have 'passed' false"
    return None


TRAILER_COUNTS = ("planned", "attempted", "counted", "skipped", "errored")
TRAILER_ABORT_KEYS = ("aborted_at", "error")  # run.py adds both, or neither, when an exception ended the campaign
TRAILER_KEYS = {"campaign_end", "complete", *TRAILER_COUNTS, *TRAILER_ABORT_KEYS, "spent_usd", "stopped"}


def _bad_trailer(t):
    """Why a row holding campaign_end is not exactly run.py's trailer, or None. A row is a
    trailer only on an exact match: anything else (a run row with campaign_end added, a key a
    future driver adds) stops, since skipping it would drop a run or a signal unseen."""
    extra = sorted(set(t) - TRAILER_KEYS)
    if extra:
        return f"campaign_end row has keys a trailer does not: {', '.join(extra)}"
    if t.get("campaign_end") is not True or not isinstance(t.get("complete"), bool):
        return "campaign_end trailer needs campaign_end true and complete true or false"
    if not all(isinstance(t.get(k), int) and not isinstance(t[k], bool) and t[k] >= 0
               for k in TRAILER_COUNTS):
        return f"campaign_end trailer needs {', '.join(TRAILER_COUNTS)} as integers >= 0"
    if (t["attempted"] != t["counted"] + t["skipped"] + t["errored"]
            or t["attempted"] > t["planned"]):
        return "campaign_end trailer counts do not add up"
    if t["complete"] != (t["attempted"] == t["planned"]):
        return "campaign_end trailer 'complete' contradicts its counts"
    abort = [k for k in TRAILER_ABORT_KEYS if k in t]
    if abort and (len(abort) != 2 or not all(isinstance(t[k], str) and t[k] for k in abort)
                  or t["complete"]):
        return "campaign_end trailer needs aborted_at and error together, as strings, on an incomplete campaign"
    if "spent_usd" in t and not _usd(t["spent_usd"]):
        return "campaign_end trailer needs finite non-negative spent_usd"
    if "stopped" in t and (t["stopped"] not in ("cost_cap", "unknown_cost")
                           or "spent_usd" not in t or t["complete"] or abort):
        return "campaign_end trailer needs a valid cost stop on an incomplete campaign with spent_usd"
    return None


def _driver_category(rec):
    """The trailer category run.py counts a written row under (its campaign loop): not the
    report's own view, which counts a late error as a run."""
    return "skipped" if rec.get("skipped") else "errored" if rec.get("error") else "counted"


def _unreconciled(t, seg):
    """Why a trailer does not describe the rows since the previous trailer in its file, or None.
    run.py writes one row per attempted run and then the trailer, so they must agree: a trailer
    that claims rows the file lacks, or other categories, would certify runs nobody can see."""
    if all(t[k] == seg[k] for k in seg):
        return None
    got = ", ".join(f"{k} {seg[k]}" for k in seg)
    want = ", ".join(f"{k} {t[k]}" for k in seg)
    return (f"campaign_end trailer claims {want}, but the rows since the previous trailer are "
            f"{got} (rows missing, edited, or from an interrupted campaign without a trailer)")


class _Ambiguous(ValueError):
    pass


def _no_dup_keys(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:  # json.loads keeps the last value: the first would vanish unseen
            raise _Ambiguous(f"duplicate key {k!r}")
        seen.add(k)
    return dict(pairs)


def _no_constant(name):
    raise _Ambiguous(f"non-standard JSON constant {name}")


def load(paths, notes=None):
    """Records from campaign JSONL. The campaign_end trailer run.py writes is not a record; when a
    file lacks it or it shows fewer runs attempted than planned, a line is added to notes."""
    recs = []
    for p in paths:
        first = len(recs)
        trailers, last_is_trailer, seg = [], False, dict.fromkeys(TRAILER_COUNTS[1:], 0)
        paid_segment = False
        for n, line in enumerate(Path(p).read_text().splitlines(), 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line, object_pairs_hook=_no_dup_keys,
                                 parse_constant=_no_constant)
            except _Ambiguous as e:
                sys.exit(f"report: {p}:{n}: {e}")
            except ValueError as e:  # JSONDecodeError, or an integer past the parser's limit
                sys.exit(f"report: {p}:{n}: bad JSON: {e}")
            if not isinstance(rec, dict):
                sys.exit(f"report: {p}:{n}: not a JSON object")
            last_is_trailer = "campaign_end" in rec
            if last_is_trailer:
                why = _bad_trailer(rec) or _unreconciled(rec, seg)
                if not why and paid_segment and "spent_usd" not in rec:
                    why = "campaign_end trailer needs spent_usd for a segment with a paid arm"
                if why:
                    sys.exit(f"report: {p}:{n}: {why}")
                trailers.append(rec)
                seg = dict.fromkeys(seg, 0)
                paid_segment = False
                continue
            why = _invalid(rec)
            if why:
                sys.exit(f"report: {p}:{n}: {why}")
            rec["task_id"] = str(rec["task_id"])  # 1 and "1" are one task everywhere below
            recs.append(rec)
            paid_segment |= rec["harness"] in OPENAI_ARMS
            seg["attempted"] += 1
            seg[_driver_category(rec)] += 1
        if notes is None:
            continue
        if not trailers:
            notes.append(f"{p}: no campaign_end trailer, so the campaign may have been "
                         "interrupted (or the file predates the trailer)")
        elif not last_is_trailer:  # a campaign appended after a complete one, then killed
            notes.append(f"{p}: records after the last campaign_end trailer, so the last "
                         "campaign may have been interrupted")
        if any("cost_reserve_charged_usd" in rec for rec in recs[first:]):
            notes.append(f"{p}: a run's cost is not fully known, so spent_usd is what was charged to the cap, not the real bill")
        for t in trailers:
            if not t["complete"]:
                notes.append(f"{p}: campaign incomplete: {t.get('attempted')} of "
                             f"{t.get('planned')} planned runs attempted"
                             + (f" (aborted at {t['aborted_at'][:80]!r}: {t['error'][:80]!r})"
                                if "aborted_at" in t else "")
                             + (f" ({t['stopped']}, charged ${t['spent_usd']:.4f})" if "stopped" in t else ""))
    return recs


MD_SPECIAL = "\\`*_[]|#"


def _md(v):
    """Record text in a markdown cell or list item, literal: no pipes, line breaks, HTML, links,
    code or emphasis."""
    s = "".join("\\" + c if c in MD_SPECIAL else c for c in str(v))
    return s.replace("\r", " ").replace("\n", " ").replace("<", "&lt;").replace(">", "&gt;")


FLAGS = (("edit_diff_withheld", "had a watched file holding an env_pass value; diff withheld"),
         ("withheld_fields", "had a text field holding a split env_pass value; field withheld"),
         ("redacted_env", "had env_pass values redacted"))


UNPRICED_LABELS = ("metrics_partial", "metrics_missing", "unpriced_calls")


def _unpriced_expected(r):
    """chela-codex with every call unpriced and nothing else wrong with its usage: cost is
    `unpriced` (the model has no price), not a weakened run. run.py sets the marker; it is
    honoured only when the record's own numbers agree with it."""
    t, n = r.get("tokens"), r.get("api_calls")
    return (r.get("cost_unpriced_expected") is True and r.get("harness") == "chela-codex"
            and isinstance(t, dict) and _int(n) and n > 0
            and r.get("unpriced_calls") == n and not r.get("usage_missing_calls")
            and not r.get("subagent_cost_missing") and "cost_usd" not in r)


def flags(r):
    """The record's own signals that the run may not be a fair measurement."""
    out = [label for key, scope, check in WEAKENING if scope == "run"
           for label in [check(r.get(key), r)] if label]
    if _stderr_bad(r):
        out.append(_stderr_bad(r))
    if _reap_info_bad(r):
        out.append(_reap_info_bad(r))
    if _unpriced_expected(r):  # only the expected "model has no price" signals are dropped
        out = [x for x in out if not x.startswith(UNPRICED_LABELS)]
    if _start_unknown(r):
        out.append("redaction_failed_start_unknown")
    elif r.get("error") and not _excluded(r):
        out.append("error_after_harness_start")
    if r.get("skipped") and not _excluded(r):
        out.append("skipped_after_harness_start")
    return out + [f"unclassified_key={k}" for k in r if k not in CLASSIFIED]


ABSENT = "<absent>"  # not json.dumps output, so never equal to a null or any value


def _vals(runs, k):
    return sorted({json.dumps(r[k], sort_keys=True) if k in r else ABSENT for r in runs})


def mixed_arms(counted, arms):
    """{arm: {key: values}} for each arm-scoped key with more than one value in the arm."""
    out = {}
    for a in arms:
        runs = [r for r in counted if r["harness"] == a]
        for k in (k for k, scope, _ in WEAKENING if scope == "arm"):
            if len(_vals(runs, k)) > 1:
                out.setdefault(a, {})[k] = _vals(runs, k)
    return out


def shared_mixed(counted):
    """{key: values} for each shared key with more than one value across all counted runs, and
    each task key with more than one value across one task's counted runs."""
    out = {}
    for k, scope, _ in WEAKENING:
        if scope == "shared":  # an arm with no turn cap (codex) has no value to disagree with
            runs = [r for r in counted if not (k == "turn_cap" and r.get("turn_cap_unsupported"))]
            if len(_vals(runs, k)) > 1:
                out[k] = _vals(runs, k)
        elif scope == "task":
            for t in sorted({r["task_id"] for r in counted}, key=str):
                vals = _vals([r for r in counted if r["task_id"] == t], k)
                if len(vals) > 1:
                    out[f"{k} (task {t})"] = vals
    return out


def empty_arms(recs, arms):
    """Arms in arms with no counted run: their cells carry no measurement."""
    return [a for a in arms if not any(r.get("harness") == a and not _excluded(r) for r in recs)]


def _started(r):
    # run.py sets harness_started once Popen returns, before anything else can fail; an exit
    # code also proves it (records written before harness_started existed)
    return r.get("harness_started") is True or "harness_exit_code" in r


def _start_unknown(r):
    # run.py's redaction_failed fallback replaces a record that would leak a value; it keeps the
    # start and exit markers, but a fallback without them may still be a run that started
    # (an older driver dropped them). Never excluded: a counted fail that weakens the run.
    return r.get("error") == "redaction_failed" and not _started(r)


def _excluded(r):
    """Skipped, or errored, before the harness started. Once it started, an error (or a skip)
    is a counted fail with a weakening flag: excluding it would hide a failure. So is a
    redaction_failed record that does not show whether it started."""
    if r.get("infra_signature") in ("auth", "harness_usage") and r.get("error"):
        return True  # a dead login after the harness started is infra, not a failed task (B23)
    return ((bool(r.get("skipped")) or bool(r.get("error"))) and not _started(r)
            and not _start_unknown(r))


def _cost(r):
    c = r.get("cost_usd")
    if not isinstance(c, (int, float)) or isinstance(c, bool):
        return None
    s = r.get("subagent_cost_usd")
    return c + (s if isinstance(s, (int, float)) and not isinstance(s, bool) else 0)


def _excluded_partial(r):
    """The excluded cost is a lower bound: the full cost is not known, or it comes only from
    subagent_cost_usd and a subagent cost is missing. Marked with the same `*` as the
    counted-cost column."""
    if "cost_reserve_charged_usd" in r:
        return True
    if _cost(r) is not None:
        return not _cost_complete(r)
    s = r.get("subagent_cost_usd")
    m = r.get("subagent_cost_missing")
    return (isinstance(s, (int, float)) and not isinstance(s, bool)
            and isinstance(m, (int, float)) and not isinstance(m, bool) and m > 0)


def _excluded_cost(r):
    """What an excluded (errored before start) run reported. A partial record can hold only a
    subagent cost; that is shown here and nowhere else, so counted runs never present a partial
    cost as a full one."""
    c = _cost(r)
    if c is not None:
        return c
    s = r.get("subagent_cost_usd")
    return s if isinstance(s, (int, float)) and not isinstance(s, bool) else None


PARTIAL_COST = ("subagent_cost_missing", "metrics_partial", "usage_missing_calls",
                "unpriced_calls")


def _cost_complete(r):
    return (_cost(r) is not None and "cost_reserve_charged_usd" not in r
            and not any(r.get(k) for k in PARTIAL_COST) and r.get("stream_data_complete") is not False)


def _p95(xs):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(0.95 * (len(xs) - 1))))]


def _passed(runs):
    return sum(1 for r in runs if r.get("passed"))


class Report(str):
    """The rendered Markdown; `mixed` says whether it carries the MIXED banner, `warnings`
    whether it carries a WARNING line."""
    mixed = False
    warnings = False


WRITEBACK = ("written", "unchanged", "rejected")  # finish_auth's results (run.py)
CODEX_ARMS = ("codex", "codex-sol", "codex-openai")
USAGE_KEYS = ("input_tokens", "cached_input_tokens", "output_tokens")


def _codex_usage(r):
    """The run's codex_usage when it holds all three counts as plain non-negative ints, else None: a
    partial or odd usage is never summed (information only, it is not `tokens`)."""
    if r.get("codex_usage_unparsed"):
        return None  # a completed turn had no usable counts, so the sum covers only part of the run
    if r.get("harness") == "codex-openai" and r.get("metrics_missing"):
        return None  # a failed turn, a helper or a cut stream: the same
    u = r.get("codex_usage")
    return u if isinstance(u, dict) and all(_int(u.get(k)) and 0 <= u[k] <= NUM_MAX for k in USAGE_KEYS) else None


def _info_table(counted, arms):
    """Per-arm auth write-back counts (what finish_auth did with the staged login after each run) and
    the sum of codex `turn.completed` usage, for the arms where a counted run has either. Empty when
    none does."""
    rows = []
    for a in arms:
        runs = [r for r in counted if r["harness"] == a]
        codex = a in CODEX_ARMS  # always a row: 0/N says no usage parsed, not that nothing was looked for
        if not codex and not any(r.get("auth_writeback") is not None or r.get("codex_usage") is not None
                                 for r in runs):
            continue
        wb = [r.get("auth_writeback") for r in runs]
        known = [sum(1 for w in wb if w == k) for k in WRITEBACK]
        absent = sum(1 for w in wb if w is None)
        us = [u for u in map(_codex_usage, runs) if u]
        sums = [str(sum(u[k] for u in us)) for k in USAGE_KEYS] if us else ["-"] * 3
        rows.append(f"| {_md(a)} | {len(runs)} | " + " | ".join(map(str, known))
                    + f" | {absent} | {len(runs) - sum(known) - absent} | "
                    + (f"{len(us)}/{len(runs)}" if us or codex else "-")
                    + " | " + " | ".join(sums) + " |")
    if not rows:
        return []
    return ["", "## Auth write-back and codex usage (information only)", "",
            "Auth write-back is what the driver did with the staged login after each run (`written`: the "
            "refreshed login replaced the real one; `absent`: no record; `unknown`: a value finish_auth never writes). Codex usage is "
            "the sum of `turn.completed` usage from `codex exec --json` over the runs that reported all "
            "three counts; it is never `tokens`. Only codex-openai uses it for a cost estimate.", "",
            "| arm | runs | written | unchanged | rejected | absent | unknown | usage runs | input | cached input "
            "| output |", "|---" * 11 + "|"] + rows


def render(recs, arms, allow_mixed=False, notes=()):
    counted = [r for r in recs if not _excluded(r) and r.get("harness") in arms]
    excluded = [r for r in recs if _excluded(r) and r.get("harness") in arms]
    other = [r for r in recs if r.get("harness") not in arms]
    seen = set()
    # a rep must appear once, counted or excluded: an errored run and its re-run in one file
    # would otherwise be both counted and excluded
    # (a record with no rep has no rep identity to repeat: legacy files hold several such runs)
    for r in (r for r in recs if r.get("harness") in arms and r.get("rep") is not None):
        key = (r.get("task_id"), r["harness"], r.get("rep"))
        if key in seen:
            sys.exit(f"report: duplicate record for task {key[0]} / {key[1]} / rep {key[2]}; "
                     "a rep must appear once (did --out append two campaigns?)")
        seen.add(key)
    weakened = [r for r in counted if flags(r)]
    mixed, shared = mixed_arms(counted, arms), shared_mixed(counted)
    selected = set(arms)
    cross_pair = bool(selected & OPENAI_ARMS and selected & (PAIRED_ARMS | FAIR_ARMS))
    if cross_pair and not allow_mixed:
        sys.exit("report: OpenAI API-key arms mixed with OAuth or fair arms; pass --allow-mixed to report anyway")
    both = sorted(selected & PAIRED_ARMS) + sorted(selected & FAIR_ARMS)
    if set(arms) & PAIRED_ARMS and set(arms) & FAIR_ARMS and not allow_mixed:
        sys.exit(f"report: paired arms and fair arms in one report ({', '.join(both)}): codex has "
                 "no turn cap and no usage stream, so the arms are not comparable; pass "
                 "--allow-mixed to report anyway")
    if (weakened or mixed or shared) and not allow_mixed:
        # counts and key names only: a record value may hold anything the harness printed
        why = ([f"{len(weakened)} counted run(s) weakened"] if weakened else []) + [
            f"{a} runs disagree on {', '.join(ks)}" for a, ks in mixed.items()] + (
            [f"counted runs disagree on {', '.join(sorted({k.split(' ')[0] for k in shared}))}"]
            if shared else [])
        sys.exit("report: the fair-comparison invariant (chela#777) does not hold: "
                 + "; ".join(why) + "; pass --allow-mixed to report anyway")
    empty = empty_arms(recs, arms)
    if empty and not allow_mixed:  # no measurement to compare: no cross-arm table either
        sys.exit(f"report: no counted run for {', '.join(empty)}; nothing to compare (pass "
                 "--allow-mixed to see the report with the excluded runs listed)")
    tasks = sorted({r["task_id"] for r in counted} | {r["task_id"] for r in excluded}, key=str)
    by = {(t, a): [r for r in counted if r["task_id"] == t and r["harness"] == a]
          for t in tasks for a in arms}
    ex_by = {(t, a): sum(1 for r in excluded if r.get("task_id") == t and r.get("harness") == a)
             for t in tasks for a in arms}

    out = ["# Bench campaign report", ""]
    if cross_pair:
        out += ["**MIXED: OpenAI API-key arms shown with OAuth or fair arms. Do not compare across pairs.**", ""]
    if weakened or mixed or shared:
        out += [f"**MIXED: the fair-comparison invariant (chela#777) does not hold: "
                f"{len(weakened)} weakened run(s), {len(mixed)} mixed arm(s), {len(shared)} "
                "shared key(s) that differ; see the lists at the end. Do not publish these "
                "comparisons.**", ""]
    warnings = [f"WARNING: {a} has no counted run "
                f"({sum(1 for r in excluded if r['harness'] == a)} excluded)"
                for a in empty_arms(recs, arms)] + [f"WARNING: {n}" for n in notes]
    for key, what in FLAGS:
        n = sum(1 for r in recs if r.get(key) and r.get("harness") in arms)
        if n:
            warnings.append(f"WARNING: {n} run(s) {what} ({key})")
    legacy = sum(1 for r in counted if r.get("rep") is None)
    if legacy:
        warnings.append(f"WARNING: {legacy} counted run(s) have no rep (pre-November format); "
                        "they are counted but never paired in deltas")
    out += [f"**{_md(w)}**" for w in warnings] + ([""] if warnings else [])
    if "codex-sol" in arms:  # always printed: the pair is not equal in what it measures
        out += ["> Caveat: codex-sol: no turn cap, no token/cost metrics; chela-codex cost is "
                "`unpriced` until chela prices the model. Only pass rate and wall time compare.",
                ""]
    if "codex-openai" in arms:
        out += ["> Caveat: codex-openai has no turn cap; its cost is an estimate, not measured spend.", ""]
    out += ["## Pass counts (passed/counted runs, + excluded)", "",
            "| task | " + " | ".join(arms) + " |", "|---" * (len(arms) + 1) + "|"]
    for t in tasks:
        cells = []
        for a in arms:
            runs, x = by[(t, a)], ex_by[(t, a)]
            cell = f"{_passed(runs)}/{len(runs)}" if runs else "-"
            cells.append(cell + (f" (+{x} excluded)" if x else ""))
        out.append(f"| {_md(t)} | " + " | ".join(cells) + " |")

    cols = ["arm", "pass", "excluded", "weakened", "wall median s", "wall p95 s", "input",
            "output", "cache read", "cache creation", "cache hit %", "cost $", "$ per pass",
            "metrics missing", "excluded cost $"]
    out += ["", "## Per-arm totals", "",
            "Tokens and cost are sums of what runs reported; a run with missing metrics adds "
            "nothing and is counted under \"metrics missing\". `-` means no run reported a value. "
            "`*` means some runs did not report a full cost (parent or subagent): cost $ is a "
            "lower bound, and $ per pass uses only the runs with a full cost. \"excluded cost\" "
            "is what excluded (errored) runs reported before failing; it is not in \"cost\"."
            + (" An estimate is a price for reported tokens, not a bill; its `*` means some runs have "
               "no full price, and the sum is not a lower bound." if "codex-openai" in arms else ""), "",
            "| " + " | ".join(cols) + " |", "|---" * len(cols) + "|"]
    for a in arms:
        runs = [r for r in counted if r["harness"] == a]
        n_ex = sum(1 for r in excluded if r.get("harness") == a)
        ex_runs = [r for r in excluded if r.get("harness") == a and _excluded_cost(r) is not None]
        ex_costs = [_excluded_cost(r) for r in ex_runs]
        reserved = any("cost_reserve_charged_usd" in r for r in excluded if r.get("harness") == a)
        ex_star = "*" if reserved or any(_excluded_partial(r) for r in ex_runs) else ""
        ex_cell = f"{sum(ex_costs):.4f}{ex_star}" if ex_costs else "-*" if reserved else "-"
        if not runs:
            out.append(f"| {a} | 0/0 | {n_ex} | 0 |" + " - |" * (len(cols) - 5) + f" {ex_cell} |")
            continue
        walls = [r["wall_secs"] for r in runs if isinstance(r.get("wall_secs"), (int, float))]
        with_tok = [r["tokens"] for r in runs if isinstance(r.get("tokens"), dict)]
        tok = {k: sum(t.get(k) or 0 for t in with_tok)
               for k in ("input", "output", "cache_read", "cache_creation")}
        denom = tok["input"] + tok["cache_read"] + tok["cache_creation"]
        hit = f"{100.0 * tok['cache_read'] / denom:.1f}" if denom else "-"
        costs = [c for c in (_cost(r) for r in runs) if c is not None]
        full = [r for r in runs if _cost_complete(r)]
        star = "*" if len(full) < len(runs) else ""
        reserve_star = "*" if any("cost_reserve_charged_usd" in r for r in runs) else ""
        cost_cell = f"{sum(costs):.4f}{star}" if costs else f"-{reserve_star}"
        if not costs and all(_unpriced_expected(r) for r in runs):
            cost_cell = f"unpriced{reserve_star}"
        per_pass = (f"{sum(_cost(r) for r in full) / _passed(full):.4f}{star}"
                    if costs and _passed(full) else "-")
        estimates = [r["cost_estimated_usd"] for r in runs if r.get("cost_estimated_usd") is not None]
        if a == "codex-openai" and estimates:
            cost_cell = f"{sum(estimates):.4f}{reserve_star} (estimate; {len(estimates)}/{len(runs)} runs)"
        n_weak = sum(1 for r in runs if flags(r))
        missing = sum(1 for r in runs if r.get("metrics_missing") and not _unpriced_expected(r))
        part = f" ({len(walls)} of {len(runs)} runs)" if len(walls) < len(runs) else ""
        wall = (f"{statistics.median(walls):.1f}{part} | {_p95(walls):.1f}{part}" if walls
                else "- | -")
        tok_cells = (" | ".join(str(tok[k]) for k in ("input", "output", "cache_read",
                                                     "cache_creation"))
                     if with_tok else "- | - | - | -")
        out.append(f"| {a} | {_passed(runs)}/{len(runs)} | {n_ex} | {n_weak} | {wall} | "
                   f"{tok_cells} | {hit} | {cost_cell} | {per_pass} | {missing} | {ex_cell} |")

    out += _info_table(counted, arms)

    if len(arms) >= 2:
        pairs = [(i, i + 1, GAP_LABELS.get((arms[i], arms[i + 1]))
                  or GAP_LABELS.get((arms[i + 1], arms[i]))) for i in range(len(arms) - 1)]
        heads = [f"{arms[i]} − {arms[j]} ({what + ', ' if what else ''}pp)" for i, j, what in pairs]
        out += ["", "## Paired deltas per task", "",
                "Each delta compares the two arms on the reps where both have a counted run; "
                "n is that number of reps.", "",
                "| task | " + " | ".join(heads) + " |", "|---" * (len(heads) + 1) + "|"]
        ns = []
        for t in tasks:
            cells = []
            for i, j, _ in pairs:
                ra = {r["rep"]: r for r in by[(t, arms[i])] if r.get("rep") is not None}
                rb = {r["rep"]: r for r in by[(t, arms[j])] if r.get("rep") is not None}
                reps = sorted(set(ra) & set(rb), key=str)
                if not reps:
                    cells.append("n/a (n=0)")
                    continue
                ns.append(len(reps))
                d = 100.0 * (sum(bool(ra[k].get("passed")) for k in reps)
                             - sum(bool(rb[k].get("passed")) for k in reps)) / len(reps)
                cells.append(f"{d:+.1f} (n={len(reps)})")
            out.append(f"| {_md(t)} | " + " | ".join(cells) + " |")
        if ns:
            span = str(min(ns)) if min(ns) == max(ns) else f"{min(ns)}–{max(ns)}"
            out += ["", f"The ±{NOISE_BAND_PP}pp noise band (chela#766) was measured at "
                    f"{NOISE_BAND_REPS} reps per task; these deltas pair {span} rep(s) per task. "
                    "Inside the band, read a delta as no difference"
                    + ("; with fewer reps the band is wider." if min(ns) < NOISE_BAND_REPS
                       else ".")]

    if weakened:
        out += ["", f"## Weakened runs: {len(weakened)}", ""]
        out += [f"- {_md(r['task_id'])} / {_md(r['harness'])} / rep {r.get('rep')}: "
                + _md(", ".join(flags(r))) for r in weakened]
    cut = [r for r in counted if r.get("stderr_truncated") is True or r.get("stderr_incomplete") is True]
    if cut:  # information only: not weakened, but a reader should see the stderr record is partial
        out += ["", f"## Stderr notes: {len(cut)}", ""]
        out += [f"- {_md(r['task_id'])} / {_md(r['harness'])} / rep {r.get('rep')}: "
                + ", ".join(k for k in ("stderr_truncated", "stderr_incomplete") if r.get(k) is True)
                for r in cut]
    reap = [r for r in counted if "killpg_error" in r or "killpg_reaped" in r]
    if reap:  # killpg_error also weakens the run (listed above); this shows the values next to each other
        out += ["", f"## Reap notes: {len(reap)}", ""]
        out += [f"- {_md(r['task_id'])} / {_md(r['harness'])} / rep {r.get('rep')}: "
                + _md(", ".join(f"{k} = {r[k]}" for k in ("killpg_reaped", "killpg_error") if k in r))
                for r in reap]
    if mixed:
        out += ["", f"## Mixed arms: {len(mixed)}", ""]
        out += [f"- {_md(a)}: " + "; ".join(f"{_md(k)} = {_md(' / '.join(v))}"
                                            for k, v in ks.items()) for a, ks in mixed.items()]
    if shared:
        out += ["", f"## Shared keys that differ: {len(shared)}", ""]
        out += [f"- {_md(k)} = {_md(' / '.join(v))}" for k, v in shared.items()]

    out += ["", f"## Runs excluded from counts: {len(excluded)}", ""]
    for r in excluded:
        why = r.get("skipped") and f"skipped: {r['skipped']}" or f"error: {r.get('error')}"
        out.append(f"- {_md(r['task_id'])} / {_md(r['harness'])} / rep {r.get('rep')}: "
                   f"{_md(why)}")
    if other:
        names = sorted({_md(r["harness"]) for r in other})
        out += ["", f"## Runs of arms not in --arms: {len(other)} ({', '.join(names)})"]
    text = Report("\n".join(out) + "\n")
    text.mixed = bool(cross_pair or weakened or mixed or shared)
    text.warnings = bool(warnings)
    return text


# 3: a MIXED report was printed (--allow-mixed); 4: printed, not MIXED, with WARNING lines;
# 0 clean, 1 stopped, 2 argparse
EXIT_MIXED = 3
EXIT_WARNINGS = 4


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("files", nargs="+")
    ap.add_argument("--arms", default=None,
                    help=f"default {','.join(DEFAULT_ARMS)}; when the file has none of those, the "
                         "paired arms present in it")
    ap.add_argument("--allow-mixed", action="store_true",
                    help="report although the fair-comparison invariant (chela#777) does not "
                         "hold; the report is marked MIXED and lists why")
    a = ap.parse_args()
    notes = []
    recs = load(a.files, notes)
    if a.arms is None:
        arms = list(DEFAULT_ARMS)
        present = {r.get("harness") for r in recs}
        if present & OPENAI_ARMS and present & (PAIRED_ARMS | FAIR_ARMS):
            sys.exit("report: file contains OpenAI API-key arms and OAuth or fair arms; select --arms explicitly")
        if not present & set(arms):
            for order in (PAIRED_ORDER, OPENAI_ORDER):
                if present & set(order) and present <= set(order) | {None}:
                    arms = [x for x in order if x in present]
                    print(f"report: arms chosen: {','.join(arms)} (no default arm present)",
                          file=sys.stderr)
                    missing = [x for x in order if x not in present]
                    if missing:
                        notes.append(f"only {','.join(arms)} has records; no records for "
                                     f"{','.join(missing)}, so there are no paired deltas")
                    break
    else:
        arms = [x for x in a.arms.split(",") if x]
    if not any(r.get("harness") in arms for r in recs):  # never exit 0 here
        sys.exit(f"report: no record matches --arms {','.join(arms)}; pass --arms with the arms "
                 "in the file (e.g. --arms chela-codex,codex-sol or --arms chela-openai,codex-openai)")
    text = render(recs, arms, a.allow_mixed, notes)
    print(text, end="")
    empty = empty_arms(recs, arms)
    if empty:
        sys.exit(f"report: no counted run for {', '.join(empty)}; see the warnings at the top")
    if text.mixed:
        sys.exit(EXIT_MIXED)
    if text.warnings:
        sys.exit(EXIT_WARNINGS)


if __name__ == "__main__":
    main()
