"""Side-by-side compare of the regex verifiers (bench/verify/check_<task>.py) and the AST verifiers
(bench/verify_ast) over every case the bench has (B24, chela#1060 part 2; DESIGN-ast-verifiers.md 3.3 step 4: side by side, zero unexplained
disagreements before the regex verifier can be removed).

Cases: the unfixed fixture, every stored run, the base fixes, the WRONG / EQUIVALENT tables and the
PROBE_FILES of test_verifiers.py (read-only), and the allowance / negative tables of verify_ast/cases.py.
Each case carries a ground-truth label (`valid` or `wrong`), fixed by the table it comes from.

A disagreement is a case where the two verifiers differ. It must be listed in explained.toml with a
verdict and a reason:
    old-wrong           the regex verifier is wrong on it (accepts a wrong fix / rejects a valid one)
    known-conservative  the AST rejects a valid fix on purpose (it cannot prove the shape); the reason says why
    both-acceptable     neither is wrong: the case has no settled label (label `either`)
and the verdict must agree with the ground-truth label. An AST accept of a wrong fix is never
explainable (a hard failure). An AST reject of a valid fix is a problem (`ast-rejects-valid-fix`) unless a
known-conservative row with a reason excuses it.

Fail-closed: collect() raises when a category (unfixed, run, base, wrong, equivalent, probe, new-accept,
new-reject) has no case for a task, or a WRONG / EQUIVALENT table has no BASE entry (the cases would be
silently skipped); an empty result list exits 1; per-category counts are printed.

Exit status is nonzero on: an unexplained disagreement, an explained row that no longer applies or
names no case (stale; a `--task` run still reports rows that name no known task), a verdict contradicting
the label, a row without a reason, an AST accept of a wrong fix, an AST reject of a valid fix with no
known-conservative row, or no cases at all. s3, b4 (B26) and f1 (B41) are wired to run.py. Run in the Colima VM (the wheels load on Linux only):
    cd bench && python3 -m verify_ast.compare [--task s3 --task b4 --task f1] [--table]
"""
import argparse
import json
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional

BENCH = Path(__file__).resolve().parent.parent
if str(BENCH) not in sys.path:
    sys.path.insert(0, str(BENCH))

import verify_ast  # noqa: E402
from verify_ast import cases  # noqa: E402
import test_verifiers as tv  # noqa: E402

EXPLAINED = Path(__file__).resolve().parent / "explained.toml"
VERDICTS = ("old-wrong", "known-conservative", "both-acceptable")
CATEGORIES = ("unfixed", "run", "base", "wrong", "equivalent", "probe", "new-accept", "new-reject")
TASKS = ("s3", "b4", "f1")


@dataclass(frozen=True)
class Case:
    id: str
    task: str
    label: str  # valid | wrong | either
    build: Callable  # (Path) -> workdir with the case applied


@dataclass(frozen=True)
class Result:
    case: Case
    regex_ok: bool
    ast_ok: bool
    ast_reason: str
    ast_detail: str

    @property
    def disagree(self):
        return self.regex_ok != self.ast_ok


def _applied(key, pairs):
    def build(tmp):
        task, d = tv.base_dir(tmp, key)
        tv.mutate(d, task, *pairs)
        return d
    return build


def _diffed(task, diff):
    return lambda tmp: tv.workdir(tmp, task, diff)


def _probe(key, probe):
    def build(tmp):
        task, d = tv.base_dir(tmp, key)
        tv.mutate(d, task, *tv.probe_pairs(probe.read_text()))
        return d
    return build


def _base(key):
    return lambda tmp: tv.base_dir(tmp, key)[1]


def _probe_key(p):
    return str(p.parent.relative_to(tv.PROBES / p.relative_to(tv.PROBES).parts[0]))


def category(case_id: str) -> str:
    """unfixed | run | base | wrong | equivalent | probe | new-accept | new-reject, from a case id."""
    return next((seg for seg in case_id.split("/")[1:] if seg in CATEGORIES), "?")


def collect(tasks=TASKS) -> List[Case]:
    out: List[Case] = []
    for t in tasks:
        out.append(Case(f"{t}/unfixed", t, "wrong", lambda tmp, t=t: tv.workdir(tmp, t)))
    for campaign, t, r in tv.RUNS:
        if t in tasks:
            out.append(Case(f"{t}/run/{campaign}-{r['harness']}-r{r['rep']}", t, "valid", _diffed(t, r["edit_diff"])))
    if "b4" in tasks:
        for line in tv.EXTRA["b4"].read_text().splitlines():
            r = json.loads(line)
            out.append(Case(f"b4/run/fixture-proof-{r['harness']}-r{r['rep']}", "b4", "valid", _diffed("b4", r["edit_diff"])))
    for key in tv.BASE:
        if key.split("/")[0] in tasks:
            out.append(Case(f"{key}/base", key.split("/")[0], "valid", _base(key)))
    for name, tables in (("WRONG", tv.WRONG), ("EQUIVALENT", tv.EQUIVALENT)):
        missing = [k for k in tables if k.split("/")[0] in tasks and k not in tv.BASE]
        if missing:
            raise ValueError(f"{name} keys with no BASE entry (their cases would be skipped): {missing}")
    for key, table in tv.WRONG.items():
        if key.split("/")[0] in tasks:
            out += [Case(f"{key}/wrong/{n}", key.split("/")[0], "wrong", _applied(key, p)) for n, p in table.items()]
    for key, table in tv.EQUIVALENT.items():
        if key.split("/")[0] in tasks:
            out += [Case(f"{key}/equivalent/{n}", key.split("/")[0], "valid", _applied(key, p)) for n, p in table.items()]
    for p in tv.PROBE_FILES:
        key = _probe_key(p)
        if key.split("/")[0] in tasks:
            out.append(Case(f"{key}/probe/{p.name}", key.split("/")[0], "wrong", _probe(key, p)))
    for t, acc, rej in (("s3", cases.S3_ACCEPT, cases.S3_REJECT), ("b4", cases.B4_ACCEPT, cases.B4_REJECT),
                        ("f1", cases.F1_ACCEPT, cases.F1_REJECT)):
        if t in tasks:
            out += [Case(f"{t}/new-accept/{n}", t, "valid", _applied(t, p)) for n, p in acc.items()]
            out += [Case(f"{t}/new-reject/{n}", t, "wrong", _applied(t, p)) for n, p in rej.items()]
    ids = [c.id for c in out]
    for t in tasks:
        have = {category(i) for i in ids if i.split("/")[0] == t}
        empty = [c for c in CATEGORIES if c not in have]
        if empty:
            raise ValueError(f"task {t}: no cases in {empty} (the case tables moved or were emptied)")
    dup = {i for i in ids if ids.count(i) > 1}
    if dup:
        raise ValueError(f"duplicate case ids: {sorted(dup)}")
    return out


def run_case(case: Case) -> Result:
    with tempfile.TemporaryDirectory(prefix="verify-compare-") as tmp:
        d = case.build(Path(tmp))
        regex_ok = tv.verify(case.task, d) == 0
        v = verify_ast.check(case.task, d)
    return Result(case, regex_ok, v.ok, v.reason.value, v.detail)


def run_all(tasks=TASKS) -> List[Result]:
    return [run_case(c) for c in collect(tasks)]


def load_explained(path=EXPLAINED) -> Dict[str, dict]:
    with open(path, "rb") as f:
        doc = tomllib.load(f)
    rows: Dict[str, dict] = {}
    for row in doc.get("row", []):
        cid = row.get("case", "")
        if cid in rows:
            raise ValueError(f"explained.toml lists {cid!r} twice")
        rows[cid] = row
    return rows


def derived_verdict(r: Result) -> Optional[str]:
    """Which verifier is wrong on a disagreement, from the case's ground-truth label."""
    if r.case.label == "either":
        return "both-acceptable"
    truth = r.case.label == "valid"
    if r.regex_ok != truth and r.ast_ok == truth:
        return "old-wrong"
    if truth and not r.ast_ok and r.regex_ok:
        return "known-conservative"  # only a valid fix the AST rejects can be excused (a wrong fix it accepts is not)
    return None


def evaluate(results: List[Result], explained: Dict[str, dict]):
    """(problems, disagreements): problems is a list of (kind, case id, message)."""
    problems, by_id = [], {r.case.id: r for r in results}
    dis = [r for r in results if r.disagree]
    for r in results:
        if r.case.label == "wrong" and r.ast_ok:
            problems.append(("ast-accepts-wrong-fix", r.case.id, "the AST verifier accepts a wrong fix"))
    for r in dis:
        row = explained.get(r.case.id)
        if row is None:
            problems.append(("unexplained", r.case.id, f"regex={'accept' if r.regex_ok else 'reject'} "
                             f"ast={'accept' if r.ast_ok else 'reject'} ({r.ast_reason}) label={r.case.label}"))
            continue
        if row.get("verdict") not in VERDICTS:
            problems.append(("bad-verdict", r.case.id, f"verdict must be one of {VERDICTS}, got {row.get('verdict')!r}"))
        elif row["verdict"] != derived_verdict(r):
            problems.append(("verdict-contradicts-label", r.case.id,
                             f"row says {row['verdict']} but the label {r.case.label} makes it {derived_verdict(r)}"))
        if not str(row.get("reason", "")).strip():
            problems.append(("no-reason", r.case.id, "an explained row needs a reason"))
    for r in results:
        if r.case.label == "valid" and not r.ast_ok:
            row = explained.get(r.case.id)
            if row is None or row.get("verdict") != "known-conservative":
                problems.append(("ast-rejects-valid-fix", r.case.id,
                                 f"the AST verifier rejects a valid fix ({r.ast_reason}: {r.ast_detail[:120]}); "
                                 "excuse it only with a known-conservative row and a reason"))
            elif not str(row.get("reason", "")).strip() and r.disagree is False:
                problems.append(("no-reason", r.case.id, "an explained row needs a reason"))
    disagreeing = {r.case.id for r in dis}
    for cid, row in explained.items():
        r = by_id.get(cid)
        if r is None:
            problems.append(("stale-row", cid, "names no case"))
        elif cid in disagreeing:
            continue
        elif row.get("verdict") == "known-conservative" and r.case.label == "valid" and not r.ast_ok:
            continue
        else:
            problems.append(("stale-row", cid, "the verifiers no longer disagree on it"))
    return problems, dis


def counts(results: List[Result]) -> str:
    rows = ["| task | " + " | ".join(CATEGORIES) + " |", "|---|" + "---|" * len(CATEGORIES)]
    for t in sorted({r.case.task for r in results}):
        n = [sum(1 for r in results if r.case.task == t and category(r.case.id) == c) for c in CATEGORIES]
        rows.append(f"| {t} | " + " | ".join(map(str, n)) + " |")
    return "\n".join(rows)


def table(results: List[Result]) -> str:
    rows = ["| case | label | regex | ast | ast reason |", "|---|---|---|---|---|"]
    for r in results:
        rows.append(f"| {r.case.id} | {r.case.label} | {'accept' if r.regex_ok else 'reject'} | "
                    f"{'accept' if r.ast_ok else 'reject'} | {r.ast_reason} |")
    return "\n".join(rows)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--task", action="append", choices=TASKS, help="limit to a task (repeatable)")
    ap.add_argument("--explained", default=str(EXPLAINED))
    ap.add_argument("--table", action="store_true", help="print every case, not just the disagreements")
    a = ap.parse_args(argv)
    results = run_all(tuple(a.task or TASKS))
    explained = load_explained(a.explained)
    if a.task:  # a partial run owns the rows of its tasks; a row naming no known task stays, so it is reported stale
        explained = {k: v for k, v in explained.items() if k.split("/")[0] in a.task or k.split("/")[0] not in TASKS}
    problems, dis = evaluate(results, explained)
    print(table(results if a.table else dis))
    print("\n" + counts(results))
    print(f"\n{len(results)} cases, {len(dis)} disagreements, {len(dis) - sum(p[0] == 'unexplained' for p in problems)} explained")
    if not results:
        problems.append(("no-cases", "-", "the case set is empty: nothing was compared"))
    for kind, cid, msg in problems:
        print(f"PROBLEM {kind}: {cid}: {msg}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
