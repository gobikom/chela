#!/usr/bin/env bash
# The package partition of ci.yml's `linux-repeat-shard` jobs (chela#43, CI wall time).
#
# Each `linux-repeat` pass is `cargo test --workspace -- --exact` on the threaded libtest
# runner, which has no partition flag, so a pass is split by PACKAGE into PARTS parts that run
# as parallel jobs. This file is the single table of which package is in which part, and the
# proof that the table is complete.
#
#   ci-test-parts.sh check [--metadata FILE]
#       Completeness (the Invariant): every workspace member is in exactly one part, every part
#       has a package, the part numbers are exactly 1..PARTS, and the table names no package
#       that is not a member. Exit 1 on any gap, listing each. A new crate therefore fails CI
#       until it is placed in a part: it cannot silently fall out of every part. Packaging by
#       `-p` runs every target of a package (lib, bins, integration tests, doctests), so
#       package-level completeness is target-level completeness: a new test file inside a
#       listed package is run by its part without touching this table.
#   ci-test-parts.sh packages K/N [--metadata FILE]
#       Runs `check`, then prints the cargo package selection of part K, one argument per line
#       (`-p`, <name>, ...). N must be PARTS and 1 <= K <= N. A malformed or out-of-range part
#       prints nothing and exits 2, so a step cannot fall through to "no -p" (cargo would then
#       test the whole workspace in every part).
#
# `--metadata FILE` reads `cargo metadata --no-deps --format-version 1` output from FILE instead
# of running cargo; the self-test (ci/test-ci-test-parts.sh) uses it, ci.yml never does.
#
# The `-p` selection alone would change the build: cargo unifies features over the SELECTED
# packages, so `-p chela-policy` compiles it without the `test-support` feature its dependents
# enable, and tests gated on such a feature vanish from a part without a failure. ci.yml sets
# CARGO_RESOLVER_FEATURE_UNIFICATION=workspace on the shard job (cargo >= 1.85) so a part builds
# exactly the artifacts `--workspace` does. ci/test-runs-on-split.sh (G8) pins that variable.
#
# Balance: the table below splits the measured per-package test time (one local pass,
# 765 s: chela-tools 243, chela 230, chela-context 113, chela-transport 91, chela-kernel 48,
# chela-providers 18, the rest under 10 each) into 370 s and 395 s. Re-measure on the hosted
# runner and move a package here if the parts drift; ci/test-ci-test-parts.sh pins the shape,
# not the membership, so a rebalance is a one-line change to this table.
#
# Exit codes: 0 = ok, 1 = the table is incomplete or inconsistent, 2 = usage / cannot run.
# Self-test: ci/test-ci-test-parts.sh
set -euo pipefail
cd "$(dirname "$0")/.."

PARTS=2
# part number, then the packages in it.
PART_TABLE='
1 chela-tools chela-transport chela-providers chela-policy chela-rpc chela-tui
2 chela chela-context chela-kernel chela-hooks chela-orchestrate chela-store
'

usage() {
  echo "usage: ci-test-parts.sh check [--metadata FILE] | packages K/N [--metadata FILE]" >&2
  exit 2
}

[ $# -ge 1 ] || usage
cmd=$1
shift
part=""
if [ "$cmd" = packages ]; then
  [ $# -ge 1 ] || usage
  part=$1
  shift
elif [ "$cmd" != check ]; then
  usage
fi
metadata_file=""
if [ $# -gt 0 ]; then
  [ "$1" = --metadata ] && [ $# -eq 2 ] || usage
  metadata_file=$2
fi

if [ -n "$metadata_file" ]; then
  [ -r "$metadata_file" ] || { echo "CI-TEST-PARTS FAIL: cannot read $metadata_file" >&2; exit 2; }
  metadata=$(cat "$metadata_file")
else
  # No dependencies are resolved or fetched: the workspace members are all that is read.
  metadata=$(cargo metadata --no-deps --locked --format-version 1)
fi

PARTS_ENV=$PARTS TABLE_ENV=$PART_TABLE CMD_ENV=$cmd PART_ENV=$part META_ENV=$metadata \
  python3 -I - <<'PY'
import json, os, re, sys

parts_n = int(os.environ["PARTS_ENV"])
cmd, part = os.environ["CMD_ENV"], os.environ["PART_ENV"]


def fail(lines):
    # `packages` output is captured by the workflow step, so its diagnostics go to stderr.
    out = sys.stderr if cmd == "packages" else sys.stdout
    print("CI-TEST-PARTS FAIL: the package partition is not a partition of the workspace:", file=out)
    for line in lines:
        print(f"  {line}", file=out)
    sys.exit(1)


try:
    members = sorted(p["name"] for p in json.loads(os.environ["META_ENV"])["packages"])
except (ValueError, KeyError, TypeError) as err:
    print(f"CI-TEST-PARTS FAIL: cannot read the workspace members from cargo metadata: {err}")
    sys.exit(2)

table = {}
errors = []
placed = {}
for raw in os.environ["TABLE_ENV"].splitlines():
    fields = raw.split()
    if not fields:
        continue
    if not re.fullmatch(r"[0-9]+", fields[0]):
        errors.append(f"table row {raw!r} is not '<part number> <package>...'")
        continue
    number = int(fields[0])
    if number in table:
        errors.append(f"part {number} has two table rows")
    table.setdefault(number, [])
    for name in fields[1:]:
        table[number].append(name)
        if name in placed and placed[name] != number:
            errors.append(f"package {name} is in part {placed[name]} and part {number}")
        elif name in placed:
            errors.append(f"package {name} is listed twice in part {number}")
        placed.setdefault(name, number)

if sorted(table) != list(range(1, parts_n + 1)):
    errors.append(f"the parts are {sorted(table)}, must be exactly 1..{parts_n}")
for number, names in sorted(table.items()):
    if not names:
        errors.append(f"part {number} has no package")
for name in members:
    if name not in placed:
        errors.append(f"workspace member {name} is in no part (add it to PART_TABLE)")
for name in sorted(placed):
    if name not in members:
        errors.append(f"PART_TABLE names {name}, which is not a workspace member")
if errors:
    fail(errors)

if cmd == "check":
    summary = "; ".join(f"part {n}/{parts_n} = {len(v)} packages" for n, v in sorted(table.items()))
    print(f"CI-TEST-PARTS ok: {len(members)} workspace members, each in exactly one part ({summary})")
    sys.exit(0)

m = re.fullmatch(r"([1-9][0-9]{0,2})/([1-9][0-9]{0,2})", part)
if not m or int(m.group(2)) != parts_n or not 1 <= int(m.group(1)) <= parts_n:
    print(f"CI-TEST-PARTS FAIL: part {part!r} is not K/{parts_n} with 1 <= K <= {parts_n}", file=sys.stderr)
    sys.exit(2)
for name in table[int(m.group(1))]:
    print("-p")
    print(name)
PY
