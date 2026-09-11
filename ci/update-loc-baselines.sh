#!/usr/bin/env bash
# Sync LOC baseline assertions with the real counts from scripts/loc-gate.sh (chela#223).
#
# Patches exactly two places:
#   1. ci/test-loc-gate.sh   — every `expect_line "<crate> = P / B (excluded T test LOC…"`
#   2. loc-budget.toml       — `<crate> = T` lines under [test_loc_baseline] ONLY.
#      [budgets] uses the same `<crate> = N` shape for PRODUCTION budgets and is never touched.
# The delta fixture in ci/test-loc-gate.sh derives its count from loc-budget.toml (chela#378),
# so it needs no patching.
#
# Safety: edits are staged in a temp dir; the real files are replaced only after the staged
# copies exist, then `ci/test-loc-gate.sh` is run — on failure the originals are restored.
#
# Usage:
#   bash ci/update-loc-baselines.sh          # check only: report drift, write nothing;
#   bash ci/update-loc-baselines.sh --check  #   exit 3 if out of sync (run by the CI `check` job)
#   bash ci/update-loc-baselines.sh --apply  # patch both files, then verify with ci/test-loc-gate.sh
# Writing requires an explicit --apply so an argument-less invocation (e.g. by
# ci/test-gate-dependencies.sh, which runs every gate under an import shim) is side-effect-free.
set -euo pipefail
cd "$(dirname "$0")/.."

CHECK=1
case "${1:-}" in
  --apply) CHECK=0 ;;
  --check|"") CHECK=1 ;;
  *) echo "usage: $0 [--check|--apply]" >&2; exit 64 ;;
esac

TEST_FILE="ci/test-loc-gate.sh"
BUDGET_FILE="loc-budget.toml"
for f in "$TEST_FILE" "$BUDGET_FILE" scripts/loc-gate.sh; do
  [ -f "$f" ] || { echo "ERROR: $f not found (run from the repo root)" >&2; exit 1; }
done

if ! GATE_OUTPUT=$(scripts/loc-gate.sh 2>&1); then
  echo "ERROR: scripts/loc-gate.sh failed — fix the budget violation before re-baselining:" >&2
  printf '%s\n' "$GATE_OUTPUT" >&2
  exit 1
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/loc-baselines-XXXXXX")
trap 'rm -rf "$TMP"' EXIT
printf '%s\n' "$GATE_OUTPUT" > "$TMP/gate.txt"

# Parse + patch into staged copies. Exit 2 = gate output unparseable (format drift).
python3 - "$TMP/gate.txt" "$TEST_FILE" "$BUDGET_FILE" "$TMP" <<'PY'
import re
import sys

gate_path, test_path, budget_path, tmp = sys.argv[1:5]

# `LOC-GATE ok:   chela = 4369 / 4380 (excluded 2020 test LOC, test LOC +13 vs baseline 2007 …)`
GATE_RE = re.compile(
    r"^LOC-GATE ok:\s+([a-z][a-z0-9-]*) = (\d+) / (\d+) \(excluded (\d+) test LOC"
)
counts: dict[str, tuple[int, int, int]] = {}
with open(gate_path, encoding="utf-8") as fh:
    for line in fh:
        m = GATE_RE.match(line)
        if m:
            counts[m.group(1)] = (int(m.group(2)), int(m.group(3)), int(m.group(4)))
if not counts:
    print(
        "ERROR: no 'LOC-GATE ok: <crate> = P / B (excluded T test LOC' lines parsed — "
        "scripts/loc-gate.sh output format changed? Update GATE_RE in ci/update-loc-baselines.sh.",
        file=sys.stderr,
    )
    sys.exit(2)

changes: list[tuple[str, str, str, str]] = []

# 1. expect_line assertions. Keep whatever follows "test LOC" (`"` or `)"`) untouched.
EXP_RE = re.compile(
    r'^(expect_line ")([a-z][a-z0-9-]*) = (\d+) / (\d+) \(excluded (\d+) test LOC(.*)$'
)
seen_expect: set[str] = set()
out: list[str] = []
with open(test_path, encoding="utf-8") as fh:
    for line in fh:
        m = EXP_RE.match(line.rstrip("\n"))
        if m and m.group(2) in counts:
            crate = m.group(2)
            prod, budget, test = counts[crate]
            seen_expect.add(crate)
            new = f"{m.group(1)}{crate} = {prod} / {budget} (excluded {test} test LOC{m.group(6)}\n"
            if new != line:
                changes.append((test_path, crate, line.rstrip("\n"), new.rstrip("\n")))
                line = new
        out.append(line)
with open(f"{tmp}/test-loc-gate.sh", "w", encoding="utf-8") as fh:
    fh.writelines(out)

# 2. [test_loc_baseline] section only. Preserve trailing comments.
SEC_RE = re.compile(r"^\[([^\]]+)\]")
KV_RE = re.compile(r"^([a-z][a-z0-9-]*) = (\d+)(.*)$")
section = None
seen_baseline: set[str] = set()
out = []
with open(budget_path, encoding="utf-8") as fh:
    for line in fh:
        s = SEC_RE.match(line)
        if s:
            section = s.group(1)
        elif section == "test_loc_baseline":
            m = KV_RE.match(line.rstrip("\n"))
            if m and m.group(1) in counts:
                crate = m.group(1)
                test = counts[crate][2]
                seen_baseline.add(crate)
                new = f"{crate} = {test}{m.group(3)}\n"
                if new != line:
                    changes.append((budget_path, crate, line.rstrip("\n"), new.rstrip("\n")))
                    line = new
        out.append(line)
with open(f"{tmp}/loc-budget.toml", "w", encoding="utf-8") as fh:
    fh.writelines(out)

for crate in sorted(set(counts) - seen_expect):
    print(f"WARN: {crate} is in loc-gate output but has no expect_line in {test_path} — add one manually", file=sys.stderr)
for crate in sorted(set(counts) - seen_baseline - {"total"}):
    print(f"WARN: {crate} has no entry under [test_loc_baseline] in {budget_path} — add one manually", file=sys.stderr)

for path, crate, old, new in changes:
    print(f"  {path}: {old}")
    print(f"  {'':>{len(path)}}  -> {new}")
    if path == budget_path:
        print(
            f"  NOTE: test-LOC baseline for {crate} moved — confirm the growth is tests, and add a "
            f"'# old -> new (chela#NNN): why' comment above it per loc-budget.toml convention."
        )
with open(f"{tmp}/nchanges", "w", encoding="utf-8") as fh:
    fh.write(str(len(changes)))
print(f"{len(changes)} line(s) to change")
PY

n=$(cat "$TMP/nchanges")
if [ "$CHECK" -eq 1 ]; then
  if [ "$n" -eq 0 ]; then
    echo "--check: LOC baselines in sync"
    exit 0
  fi
  # Exit 3 = drift. Wired into CI so a PR that moves LOC without re-baselining
  # fails here with the exact command to run, instead of in the expect_line
  # assertions of ci/test-loc-gate.sh with no hint.
  echo "--check: $n line(s) out of sync — run: bash ci/update-loc-baselines.sh --apply (nothing written)" >&2
  exit 3
fi
if [ "$n" -eq 0 ]; then
  echo "Baselines already in sync — nothing to do"
  exit 0
fi

mkdir -p "$TMP/backup"
cp "$TEST_FILE" "$TMP/backup/test-loc-gate.sh"
cp "$BUDGET_FILE" "$TMP/backup/loc-budget.toml"
cp "$TMP/test-loc-gate.sh" "$TEST_FILE"
cp "$TMP/loc-budget.toml" "$BUDGET_FILE"

echo "Verifying: bash ci/test-loc-gate.sh …"
if bash ci/test-loc-gate.sh; then
  echo "✅ $n line(s) updated in $TEST_FILE / $BUDGET_FILE and the gate self-test passes"
else
  cp "$TMP/backup/test-loc-gate.sh" "$TEST_FILE"
  cp "$TMP/backup/loc-budget.toml" "$BUDGET_FILE"
  echo "❌ ci/test-loc-gate.sh failed after re-baselining — original files restored, nothing changed" >&2
  exit 1
fi
