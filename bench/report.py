#!/usr/bin/env python3
"""Summarise bench campaign JSONL into markdown (chela#766).

    python3 bench/report.py results/<campaign>.jsonl [...] [--arms claude-code] [--allow-unfair]

Per task x arm pass counts, per-arm totals, wall median/p95, tokens, cost and cache-hit %, and
the paired deltas between each pair of neighbouring --arms (labelled harness or model gap only
for a known pair). Skipped and errored runs (load gate, env_missing, harness error) are excluded
from the counts, counted per arm and listed.

Input is validated per line (passed, task_id, rep, harness, numeric fields) and fails with
file:line. A record with no rep (files before November 2026) is counted but never paired. An arm
with no counted run, a file that does not end with a complete campaign_end trailer, and records
whose diff was withheld or redacted are warned about at the top; an arm with no counted run also
makes the exit code non-zero.

The report does not yet check that a comparison is fair (that the arms agree on caps, models
and binaries, and that no run was weakened). That gate is chela#777. Until it ships, a report
over two or more arms stops unless --allow-unfair is given, and every report starts with a
banner saying its comparisons are unverified.
"""
import argparse
import json
import math
import statistics
import sys
from pathlib import Path

DEFAULT_ARMS = ["claude-code", "chela-native", "chela-glm"]
# A delta is labelled only for a pair that differs in exactly one known thing.
GAP_LABELS = {("claude-code", "chela-native"): "harness gap",
              ("claude-code-glm", "chela-glm"): "harness gap",
              ("chela-native", "chela-glm"): "model gap",
              ("claude-code", "claude-code-glm"): "model gap"}
NUMERIC_FIELDS = ("wall_secs", "cost_usd", "subagent_cost_usd", "stall_events")
NUM_MAX = 10 ** 15  # as run.py: a larger value is malformed (it would overflow float sums)
NOISE_BAND_PP, NOISE_BAND_REPS = 6, 3  # measured in chela#766
BANNER = ("**UNVERIFIED: fairness checks are not implemented (chela#777). Runs are not checked "
          "for matching caps, models or binaries, or for weakened measurements. Do not publish "
          "these comparisons.**")


def _is_num(v):
    return (isinstance(v, (int, float)) and not isinstance(v, bool)
            and (isinstance(v, int) or math.isfinite(v)) and abs(v) <= NUM_MAX)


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
    tok = rec.get("tokens")
    if tok is not None and (not isinstance(tok, dict)
                            or any(v is not None and not _is_num(v) for v in tok.values())):
        return "'tokens' must be an object of numbers"
    return None


def load(paths, notes=None):
    """Records from campaign JSONL. The campaign_end trailer run.py writes is not a record; when a
    file lacks it or it shows fewer runs attempted than planned, a line is added to notes."""
    recs = []
    for p in paths:
        trailers, last_is_trailer = [], False
        for n, line in enumerate(Path(p).read_text().splitlines(), 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                sys.exit(f"report: {p}:{n}: bad JSON: {e}")
            if not isinstance(rec, dict):
                sys.exit(f"report: {p}:{n}: not a JSON object")
            last_is_trailer = rec.get("campaign_end") is True
            if last_is_trailer:
                trailers.append(rec)
                continue
            why = _invalid(rec)
            if why:
                sys.exit(f"report: {p}:{n}: {why}")
            recs.append(rec)
        if notes is None:
            continue
        if not trailers:
            notes.append(f"{p}: no campaign_end trailer, so the campaign may have been "
                         "interrupted (or the file predates the trailer)")
        elif not last_is_trailer:  # a campaign appended after a complete one, then killed
            notes.append(f"{p}: records after the last campaign_end trailer, so the last "
                         "campaign may have been interrupted")
        for t in trailers:
            if not isinstance(t.get("planned"), int) or t.get("attempted") != t.get("planned"):
                notes.append(f"{p}: campaign incomplete: {t.get('attempted')} of "
                             f"{t.get('planned')} planned runs attempted")
    return recs


MD_SPECIAL = "\\`*_[]|#"


def _md(v):
    """Record text in a markdown cell or list item, literal: no pipes, line breaks, HTML, links,
    code or emphasis."""
    s = "".join("\\" + c if c in MD_SPECIAL else c for c in str(v))
    return s.replace("\r", " ").replace("\n", " ").replace("<", "&lt;").replace(">", "&gt;")


FLAGS = (("edit_diff_withheld", "had a watched file holding an env_pass value; diff withheld"),
         ("withheld_fields", "had a text field holding a split env_pass value; field withheld"),
         ("redacted_env", "had env_pass values redacted"),
         ("scope_exempt_removed_before_verify", "failed verify after the exempt dirs were removed"))


def empty_arms(recs, arms):
    """Arms in arms with no counted run: their cells carry no measurement."""
    return [a for a in arms if not any(r.get("harness") == a and not _excluded(r) for r in recs)]


def _excluded(r):
    return bool(r.get("skipped")) or bool(r.get("error"))


def _cost(r):
    c = r.get("cost_usd")
    if not isinstance(c, (int, float)) or isinstance(c, bool):
        return None
    s = r.get("subagent_cost_usd")
    return c + (s if isinstance(s, (int, float)) and not isinstance(s, bool) else 0)


def _p95(xs):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(0.95 * (len(xs) - 1))))]


def _passed(runs):
    return sum(1 for r in runs if r.get("passed"))


def render(recs, arms, allow_unfair=False, notes=()):
    if len(arms) >= 2 and not allow_unfair:
        sys.exit("report: comparing arms needs the fairness checks of chela#777, which are not "
                 "implemented; pass --allow-unfair for an unverified report, or --arms <one arm>")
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
    tasks = sorted({r["task_id"] for r in counted} | {r["task_id"] for r in excluded}, key=str)
    by = {(t, a): [r for r in counted if r["task_id"] == t and r["harness"] == a]
          for t in tasks for a in arms}
    ex_by = {(t, a): sum(1 for r in excluded if r.get("task_id") == t and r.get("harness") == a)
             for t in tasks for a in arms}

    out = ["# Bench campaign report", "", BANNER, ""]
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
    out += ["## Pass counts (passed/counted runs, + excluded)", "",
            "| task | " + " | ".join(arms) + " |", "|---" * (len(arms) + 1) + "|"]
    for t in tasks:
        cells = []
        for a in arms:
            runs, x = by[(t, a)], ex_by[(t, a)]
            cell = f"{_passed(runs)}/{len(runs)}" if runs else "-"
            cells.append(cell + (f" (+{x} excluded)" if x else ""))
        out.append(f"| {_md(t)} | " + " | ".join(cells) + " |")

    cols = ["arm", "pass", "excluded", "wall median s", "wall p95 s", "input", "output",
            "cache read", "cache creation", "cache hit %", "cost $", "metrics missing",
            "excluded cost $"]
    out += ["", "## Per-arm totals", "",
            "Tokens and cost are sums of what runs reported; a run with missing metrics adds "
            "nothing and is counted under \"metrics missing\". `-` means no run reported a value. "
            "Whether a reported cost is complete is not checked (chela#777). \"excluded cost\" "
            "is what excluded (errored) runs reported before failing; it is not in \"cost\".", "",
            "| " + " | ".join(cols) + " |", "|---" * len(cols) + "|"]
    for a in arms:
        runs = [r for r in counted if r["harness"] == a]
        n_ex = sum(1 for r in excluded if r.get("harness") == a)
        ex_costs = [c for c in (_cost(r) for r in excluded if r.get("harness") == a)
                    if c is not None]
        ex_cell = f"{sum(ex_costs):.4f}" if ex_costs else "-"
        if not runs:
            out.append(f"| {a} | 0/0 | {n_ex} |" + " - |" * (len(cols) - 4) + f" {ex_cell} |")
            continue
        walls = [r["wall_secs"] for r in runs if isinstance(r.get("wall_secs"), (int, float))]
        with_tok = [r["tokens"] for r in runs if isinstance(r.get("tokens"), dict)]
        tok = {k: sum(t.get(k) or 0 for t in with_tok)
               for k in ("input", "output", "cache_read", "cache_creation")}
        denom = tok["input"] + tok["cache_read"] + tok["cache_creation"]
        hit = f"{100.0 * tok['cache_read'] / denom:.1f}" if denom else "-"
        costs = [c for c in (_cost(r) for r in runs) if c is not None]
        cost_cell = f"{sum(costs):.4f}" if costs else "-"
        missing = sum(1 for r in runs if r.get("metrics_missing"))
        part = f" ({len(walls)} of {len(runs)} runs)" if len(walls) < len(runs) else ""
        wall = (f"{statistics.median(walls):.1f}{part} | {_p95(walls):.1f}{part}" if walls
                else "- | -")
        tok_cells = (" | ".join(str(tok[k]) for k in ("input", "output", "cache_read",
                                                     "cache_creation"))
                     if with_tok else "- | - | - | -")
        out.append(f"| {a} | {_passed(runs)}/{len(runs)} | {n_ex} | {wall} | {tok_cells} | "
                   f"{hit} | {cost_cell} | {missing} | {ex_cell} |")

    if len(arms) >= 2:
        pairs = [(i, i + 1, GAP_LABELS.get((arms[i], arms[i + 1]))) for i in range(len(arms) - 1)]
        heads = [f"{arms[i]} − {arms[j]} ({what + ', ' if what else ''}pp)" for i, j, what in pairs]
        out += ["", "## Paired deltas per task (unverified, chela#777)", "",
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

    out += ["", f"## Runs excluded from counts: {len(excluded)}", ""]
    for r in excluded:
        why = r.get("skipped") and f"skipped: {r['skipped']}" or f"error: {r.get('error')}"
        out.append(f"- {_md(r['task_id'])} / {_md(r['harness'])} / rep {r.get('rep')}: "
                   f"{_md(why)}")
    if other:
        names = sorted({_md(r["harness"]) for r in other})
        out += ["", f"## Runs of arms not in --arms: {len(other)} ({', '.join(names)})"]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("files", nargs="+")
    ap.add_argument("--arms", default=",".join(DEFAULT_ARMS))
    ap.add_argument("--allow-unfair", action="store_true",
                    help="compare two or more arms although the fairness checks (chela#777) "
                         "are not implemented; the report is marked unverified")
    a = ap.parse_args()
    arms = [x for x in a.arms.split(",") if x]
    notes = []
    recs = load(a.files, notes)
    if not any(r.get("harness") in arms for r in recs):
        sys.exit(f"report: no record matches --arms {','.join(arms)}")
    print(render(recs, arms, a.allow_unfair, notes), end="")
    empty = empty_arms(recs, arms)
    if empty:
        sys.exit(f"report: no counted run for {', '.join(empty)}; see the warnings at the top")


if __name__ == "__main__":
    main()
