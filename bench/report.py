#!/usr/bin/env python3
"""Summarise bench campaign JSONL into markdown (chela#766).

    python3 bench/report.py results/<campaign>.jsonl [...] [--arms claude-code] [--allow-unfair]

Per task x arm pass counts, per-arm totals, wall median/p95, tokens, cost and cache-hit %, and
the paired deltas arm1-arm2 (harness gap) and arm2-arm3 (model gap). Skipped and errored runs
(load gate, env_missing, harness error) are excluded from the counts, counted per arm and listed.

The report does not yet check that a comparison is fair (that the arms agree on caps, models
and binaries, and that no run was weakened). That gate is chela#777. Until it ships, a report
over two or more arms stops unless --allow-unfair is given, and every report starts with a
banner saying its comparisons are unverified.
"""
import argparse
import json
import statistics
import sys
from pathlib import Path

DEFAULT_ARMS = ["claude-code", "chela-native", "chela-glm"]
NOISE_BAND_PP, NOISE_BAND_REPS = 6, 3  # measured in chela#766
BANNER = ("**UNVERIFIED: fairness checks are not implemented (chela#777). Runs are not checked "
          "for matching caps, models or binaries, or for weakened measurements. Do not publish "
          "these comparisons.**")


def load(paths):
    recs = []
    for p in paths:
        for n, line in enumerate(Path(p).read_text().splitlines(), 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                sys.exit(f"report: {p}:{n}: bad JSON: {e}")
            if not isinstance(rec, dict):
                sys.exit(f"report: {p}:{n}: not a JSON object")
            recs.append(rec)
    return recs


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


def render(recs, arms, allow_unfair=False):
    if len(arms) >= 2 and not allow_unfair:
        sys.exit("report: comparing arms needs the fairness checks of chela#777, which are not "
                 "implemented; pass --allow-unfair for an unverified report, or --arms <one arm>")
    counted = [r for r in recs if not _excluded(r) and r.get("harness") in arms]
    excluded = [r for r in recs if _excluded(r)]
    other = [r for r in recs if not _excluded(r) and r.get("harness") not in arms]
    seen = set()
    # a rep must appear once, counted or excluded: an errored run and its re-run in one file
    # would otherwise be both counted and excluded
    for r in (r for r in recs if r.get("harness") in arms):
        key = (r.get("task_id"), r["harness"], r.get("rep"))
        if key in seen:
            sys.exit(f"report: duplicate record for task {key[0]} / {key[1]} / rep {key[2]}; "
                     "a rep must appear once (did --out append two campaigns?)")
        seen.add(key)
    tasks = sorted({r["task_id"] for r in counted} | {r.get("task_id") for r in excluded
                                                       if r.get("harness") in arms})
    by = {(t, a): [r for r in counted if r["task_id"] == t and r["harness"] == a]
          for t in tasks for a in arms}
    ex_by = {(t, a): sum(1 for r in excluded if r.get("task_id") == t and r.get("harness") == a)
             for t in tasks for a in arms}

    out = ["# Bench campaign report", "", BANNER, ""]
    out += ["## Pass counts (passed/counted runs, + excluded)", "",
            "| task | " + " | ".join(arms) + " |", "|---" * (len(arms) + 1) + "|"]
    for t in tasks:
        cells = []
        for a in arms:
            runs, x = by[(t, a)], ex_by[(t, a)]
            cell = f"{_passed(runs)}/{len(runs)}" if runs else "-"
            cells.append(cell + (f" (+{x} excluded)" if x else ""))
        out.append(f"| {t} | " + " | ".join(cells) + " |")

    cols = ["arm", "pass", "excluded", "wall median s", "wall p95 s", "input", "output",
            "cache read", "cache creation", "cache hit %", "cost $", "metrics missing"]
    out += ["", "## Per-arm totals", "",
            "Tokens and cost are sums of what runs reported; a run with missing metrics adds "
            "nothing and is counted under \"metrics missing\". `-` means no run reported a value. "
            "Whether a reported cost is complete is not checked (chela#777).", "",
            "| " + " | ".join(cols) + " |", "|---" * len(cols) + "|"]
    for a in arms:
        runs = [r for r in counted if r["harness"] == a]
        n_ex = sum(1 for r in excluded if r.get("harness") == a)
        if not runs:
            out.append(f"| {a} | 0/0 | {n_ex} |" + " - |" * (len(cols) - 3))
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
        wall = f"{statistics.median(walls):.1f} | {_p95(walls):.1f}" if walls else "- | -"
        tok_cells = (" | ".join(str(tok[k]) for k in ("input", "output", "cache_read",
                                                     "cache_creation"))
                     if with_tok else "- | - | - | -")
        out.append(f"| {a} | {_passed(runs)}/{len(runs)} | {n_ex} | {wall} | {tok_cells} | "
                   f"{hit} | {cost_cell} | {missing} |")

    if len(arms) >= 2:
        pairs = [(0, 1, "harness gap")] + ([(1, 2, "model gap")] if len(arms) >= 3 else [])
        heads = [f"{arms[i]} − {arms[j]} ({what}, pp)" for i, j, what in pairs]
        out += ["", "## Paired deltas per task (unverified, chela#777)", "",
                "Each delta compares the two arms on the reps where both have a counted run; "
                "n is that number of reps.", "",
                "| task | " + " | ".join(heads) + " |", "|---" * (len(heads) + 1) + "|"]
        ns = []
        for t in tasks:
            cells = []
            for i, j, _ in pairs:
                ra = {r.get("rep"): r for r in by[(t, arms[i])]}
                rb = {r.get("rep"): r for r in by[(t, arms[j])]}
                reps = sorted(set(ra) & set(rb), key=str)
                if not reps:
                    cells.append("n/a (n=0)")
                    continue
                ns.append(len(reps))
                d = 100.0 * (sum(bool(ra[k].get("passed")) for k in reps)
                             - sum(bool(rb[k].get("passed")) for k in reps)) / len(reps)
                cells.append(f"{d:+.1f} (n={len(reps)})")
            out.append(f"| {t} | " + " | ".join(cells) + " |")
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
        out.append(f"- {r.get('task_id')} / {r.get('harness')} / rep {r.get('rep')}: {why}")
    if other:
        names = sorted({str(r.get("harness")) for r in other})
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
    recs = load(a.files)
    if not any(r.get("harness") in arms for r in recs):
        sys.exit(f"report: no record matches --arms {','.join(arms)}")
    print(render(recs, arms, a.allow_unfair), end="")


if __name__ == "__main__":
    main()
