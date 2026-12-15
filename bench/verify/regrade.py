#!/usr/bin/env python3
"""Offline re-grade: tally or re-run checkers on recorded JSONL results.

Two modes:
  --tally   Read JSONL, report per-task and aggregate scores from the recorded
            `passed` field. Fast, no fixture setup. Use when checkers are frozen.
  --regrade Apply each entry's edit_diff to the task fixture, run the checker,
            report the NEW score. Use when a checker changed — grades both v0
            and v1 with the same checker version.

Usage:
  python3 bench/verify/regrade.py --tally bench/results/<campaign>/
  python3 bench/verify/regrade.py --tally bench/results/<campaign>/campaign.jsonl
  python3 bench/verify/regrade.py --regrade bench/results/<campaign>/ --fixture-root bench/
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import shutil
from collections import defaultdict
from pathlib import Path


def load_jsonl_entries(path: str) -> list[dict]:
    p = Path(path)
    files = sorted(p.glob("*.jsonl")) if p.is_dir() else [p]
    if not files:
        print(f"ERROR: no .jsonl files in {path}", file=sys.stderr)
        sys.exit(2)
    entries = []
    for f in files:
        with open(f) as fh:
            for line in fh:
                line = line.strip()
                if line:
                    e = json.loads(line)
                    if e.get("campaign_end") is True:  # run.py's trailer, not a run
                        continue
                    entries.append(e)
    return entries


def task_id_to_checker(task_id: str) -> str | None:
    parts = task_id.split("-", 2)
    if len(parts) < 2:
        return None
    short = parts[1]
    checker = Path(f"bench/verify/check_{short}.py")
    return str(checker) if checker.exists() else None


def tally(entries: list[dict]) -> None:
    per_task: dict[str, list[bool]] = defaultdict(list)
    for e in entries:
        per_task[e["task_id"]].append(e.get("passed", False))

    total_pass = 0
    total_runs = 0
    print(f"{'Task':<45} {'Pass':>4} {'Runs':>4} {'Rate':>6}")
    print("-" * 65)
    for task_id in sorted(per_task):
        results = per_task[task_id]
        passes = sum(results)
        runs = len(results)
        rate = passes / runs * 100 if runs else 0
        total_pass += passes
        total_runs += runs
        print(f"{task_id:<45} {passes:>4} {runs:>4} {rate:>5.0f}%")

    print("-" * 65)
    overall = total_pass / total_runs * 100 if total_runs else 0
    print(f"{'TOTAL':<45} {total_pass:>4} {total_runs:>4} {overall:>5.1f}%")
    print(f"\nVerdict: {'PASS' if overall >= 80 else 'FAIL'} ({total_pass}/{total_runs} = {overall:.1f}%, bar = 80%)")


def regrade(entries: list[dict], fixture_root: str) -> None:
    per_task: dict[str, list[tuple[str, bool]]] = defaultdict(list)

    for e in entries:
        task_id = e["task_id"]
        edit_diff = e.get("edit_diff", "")
        checker = task_id_to_checker(task_id)

        if not checker:
            per_task[task_id].append((e["run_id"], e.get("passed", False)))
            continue

        if not edit_diff:
            per_task[task_id].append((e["run_id"], False))
            continue

        task_yaml = None
        for candidate in Path("bench/tasks").rglob("*.yaml"):
            with open(candidate) as f:
                try:
                    import yaml
                    data = yaml.safe_load(f)
                except Exception:
                    data = {}
                if data and data.get("id") == task_id:
                    task_yaml = candidate
                    break

        if not task_yaml:
            per_task[task_id].append((e["run_id"], False))
            continue

        with tempfile.TemporaryDirectory(prefix="regrade-") as tmpdir:
            with open(task_yaml) as f:
                import yaml
                task_data = yaml.safe_load(f)

            fixture_dir = task_data.get("fixture")
            if fixture_dir:
                fixture_path = Path(fixture_root) / fixture_dir
                if fixture_path.is_dir():
                    shutil.copytree(fixture_path, tmpdir, dirs_exist_ok=True)

            diff_file = os.path.join(tmpdir, "edit.diff")
            with open(diff_file, "w") as f:
                f.write(edit_diff)

            subprocess.run(
                ["git", "apply", "--allow-empty", diff_file],
                cwd=tmpdir, capture_output=True
            )

            result = subprocess.run(
                ["python3", os.path.abspath(checker)],
                cwd=tmpdir, capture_output=True, timeout=30
            )
            passed = result.returncode == 0
            per_task[task_id].append((e["run_id"], passed))

    total_pass = 0
    total_runs = 0
    print(f"{'Task':<45} {'Pass':>4} {'Runs':>4} {'Rate':>6}")
    print("-" * 65)
    for task_id in sorted(per_task):
        results = per_task[task_id]
        passes = sum(1 for _, p in results if p)
        runs = len(results)
        rate = passes / runs * 100 if runs else 0
        total_pass += passes
        total_runs += runs
        print(f"{task_id:<45} {passes:>4} {runs:>4} {rate:>5.0f}%")

    print("-" * 65)
    overall = total_pass / total_runs * 100 if total_runs else 0
    print(f"{'TOTAL':<45} {total_pass:>4} {total_runs:>4} {overall:>5.1f}%")
    print(f"\nVerdict: {'PASS' if overall >= 80 else 'FAIL'} ({total_pass}/{total_runs} = {overall:.1f}%, bar = 80%)")


def main():
    parser = argparse.ArgumentParser(description="Offline re-grade bench results")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--tally", action="store_true", help="Tally from recorded passed field")
    group.add_argument("--regrade", action="store_true", help="Re-run checkers on edit_diffs")
    parser.add_argument("path", help="JSONL file or directory of JSONL files")
    parser.add_argument("--fixture-root", default="bench/", help="Root for fixture directories")
    args = parser.parse_args()

    entries = load_jsonl_entries(args.path)
    print(f"Loaded {len(entries)} entries from {args.path}\n")

    if args.tally:
        tally(entries)
    else:
        regrade(entries, args.fixture_root)


if __name__ == "__main__":
    main()
