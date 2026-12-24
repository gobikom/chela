#!/usr/bin/env bash
# The target-kind split of ci.yml's `linux-repeat-shard` parts (chela#43, CI wall time).
#
# Each `linux-repeat` pass is `cargo test --workspace -- --exact` on the threaded libtest
# runner, which has no partition flag, so a pass is split by TARGET KIND into PARTS parts that run
# as parallel jobs. Every invocation keeps `--workspace`, so the feature set (of the members AND
# of every external crate) and the build are exactly what plain `cargo test --workspace` uses;
# only the selection of which test binaries run differs. (An earlier version split by package
# with `-p`; cargo unifies features over the SELECTED packages only, so a part resolved tokio,
# time and serde_json features differently from `--workspace`. The knob that would unify them,
# CARGO_RESOLVER_FEATURE_UNIFICATION, is nightly-only. A kind split cannot have this problem.)
# This file is the single table of which part runs which target kinds, and the proof that the
# table covers every target kind `cargo test --workspace` runs.
#
#   ci-test-parts.sh check [--metadata FILE]
#       Completeness (the Invariant), from `cargo metadata --no-deps` (no build, no resolution):
#         - the table is well formed: parts numbered exactly 1..PARTS, each with an invocation,
#           every invocation made only of --lib --bins --examples --test '*' or --doc (and --doc
#           alone), no flag used twice (nothing runs twice) and `--doc` exactly once;
#         - every target of every workspace member that `cargo test --workspace` builds or
#           runs has its kind selected by some part: lib-like kinds by --lib, bin by --bins,
#           test by --test '*', example by --examples, a bench with test=true by none (so it
#           FAILS: add it to the table), doctests by --doc. A new target kind therefore fails
#           CI until it is placed in a part: it cannot silently fall out of every part.
#         - no target has `required-features` (#164 chela#429): plain `cargo test --workspace`
#           skips such a target when its features are off, while a kind flag names it and cargo
#           stops. Refused rather than modelled (exit 1, the target named).
#       Exit 1 on any gap, listing each.
#   ci-test-parts.sh invocations K/N
#       Runs `check`, then prints the cargo target-selection arguments of part K, one
#       invocation per line (`--lib --bins`). N must be PARTS and 1 <= K <= N. A malformed or
#       out-of-range part prints nothing and exits 2, so a step cannot fall through to "no
#       selection" (cargo would then test everything in every part). The caller runs
#       `cargo test --workspace --locked --no-fail-fast <line> -- --exact` per line.
#
# `--metadata FILE` reads `cargo metadata --no-deps --format-version 1` output from FILE instead
# of running cargo; the self-test (ci/test-ci-test-parts.sh) uses it, ci.yml never does.
#
# Why these flags: `cargo test --workspace` runs lib and bin unit tests, integration tests and
# doctests, and builds examples. `--lib --bins` is the unit tests; `--test '*'` the integration
# tests; `--doc` cannot be combined with another target flag, so it is its own invocation, in
# part 2. (`--tests` would NOT do: it also selects the lib and bin unit-test targets, which would
# then run in both parts.) ci/test-ci-test-parts.sh C9 pins on the real workspace that the union
# of the parts' `--list` equals the `--workspace` list.
#
# Balance (one local pass, 765 s, 6515 tests): unit tests (lib + bins) 399 s, integration tests
# 364 s, doctests 2 s: part 1 = 399 s, part 2 = 366 s (52% / 48%). Re-measure on the hosted
# runner; a rebalance moves a flag between the rows of this table (e.g. `--bins` to part 2).
#
# Exit codes: 0 = ok, 1 = the table is incomplete or inconsistent, 2 = usage / cannot run.
# Self-test: ci/test-ci-test-parts.sh
set -euo pipefail
cd "$(dirname "$0")/.."

PARTS=2
# part number, then the cargo target-selection flags of ONE invocation (`--test` takes `*`).
PART_TABLE='
1 --lib --bins
2 --test * --examples
2 --doc
'

usage() {
  echo "usage: ci-test-parts.sh check [--metadata FILE] | invocations K/N [--metadata FILE]" >&2
  exit 2
}

[ $# -ge 1 ] || usage
cmd=$1
shift
part=""
if [ "$cmd" = invocations ]; then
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
  # No dependencies are resolved or fetched: the workspace members' targets are all that is read.
  metadata=$(cargo metadata --no-deps --locked --format-version 1)
fi

PARTS_ENV=$PARTS TABLE_ENV=$PART_TABLE CMD_ENV=$cmd PART_ENV=$part META_ENV=$metadata \
  python3 -I - <<'PY'
import json, os, re, sys

parts_n = int(os.environ["PARTS_ENV"])
cmd, part = os.environ["CMD_ENV"], os.environ["PART_ENV"]


def fail(lines):
    # `invocations` output is captured by the workflow step, so its diagnostics go to stderr.
    out = sys.stderr if cmd == "invocations" else sys.stdout
    print("CI-TEST-PARTS FAIL: the target-kind split does not cover what `cargo test --workspace` runs:", file=out)
    for line in lines:
        print(f"  {line}", file=out)
    sys.exit(1)


def required_features(target):
    rf = target.get("required-features", [])  # absent = none; any other non-list (null, {}, 0) is refused
    if not isinstance(rf, list) or not all(isinstance(f, str) for f in rf):
        raise TypeError(f"required-features of {target.get('name')!r} is not a list of feature names")
    return tuple(rf)


try:
    packages = json.loads(os.environ["META_ENV"])["packages"]
    targets = [(p["name"], t["name"], tuple(t["kind"]), bool(t.get("test", False)), required_features(t))
               for p in packages for t in p["targets"]]
except (ValueError, KeyError, TypeError) as err:
    print(f"CI-TEST-PARTS FAIL: cannot read the workspace targets from cargo metadata: {err}")
    sys.exit(2)
if not packages:
    print("CI-TEST-PARTS FAIL: the workspace has no member (never an ok over nothing)")
    sys.exit(1)

# What each selection flag runs: the cargo target kinds it selects.
FLAG_KINDS = {
    "--lib": {"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"},
    "--bins": {"bin"},
    "--examples": {"example"},
    "--test *": {"test"},
    "--doc": set(),  # doctests: required once, by name
}

table = {}
errors = []
used = {}
for raw in os.environ["TABLE_ENV"].splitlines():
    fields = raw.split()
    if not fields:
        continue
    if not re.fullmatch(r"[0-9]+", fields[0]) or len(fields) < 2:
        errors.append(f"table row {raw!r} is not '<part number> <flag>...'")
        continue
    number = int(fields[0])
    flags, i, bad = [], 1, False
    while i < len(fields):
        tok = fields[i]
        if tok == "--test":
            if i + 1 >= len(fields) or fields[i + 1] != "*":
                errors.append(f"table row {raw!r}: --test must be followed by '*' (every integration test)")
                bad = True
                break
            flags.append("--test *")
            i += 2
        elif tok in FLAG_KINDS:
            flags.append(tok)
            i += 1
        else:
            errors.append(f"table row {raw!r}: {tok!r} is not one of --lib --bins --examples --test '*' --doc "
                          "(a --skip or --package here would run less than the workspace)")
            bad = True
            break
    if bad:
        continue
    if "--doc" in flags and len(flags) != 1:
        errors.append(f"table row {raw!r}: --doc cannot be combined with another target flag (cargo refuses)")
    for flag in flags:
        if flag in used:
            errors.append(f"flag {flag} is in part {used[flag]} and part {number}: it would run twice"
                          if used[flag] != number else f"flag {flag} is listed twice in part {number}")
        else:
            used[flag] = number
    table.setdefault(number, []).append(flags)

if sorted(table) != list(range(1, parts_n + 1)):
    errors.append(f"the parts are {sorted(table)}, must be exactly 1..{parts_n}")
if "--doc" not in used:
    errors.append("no part runs the doctests (--doc): `cargo test --workspace` runs them")

covered = set()
for flag in used:
    covered |= FLAG_KINDS[flag]
for pkg, name, kind, tests, rf in sorted(targets):
    if rf:
        # #164 (chela#429): plain `cargo test --workspace` silently skips a target whose required
        # features are off, but `--test '*'` (and the other kind flags) name it and cargo stops
        # ("requires the features"), so a part would go red; with the features on by default the
        # two would agree today and drift with the next feature edit. Refused, not modelled.
        errors.append(f"target {name} of {pkg} has required-features {list(rf)}: the kind split cannot "
                      "reproduce how `cargo test --workspace` skips it (remove required-features, or "
                      "extend this script to handle it, in review)")
    for k in kind:
        if k == "custom-build":
            continue  # a build script is built, never run as a test
        if k == "bench" and not tests:
            continue  # `cargo test` does not build a bench with test = false
        if k not in covered:
            errors.append(f"target {name} of {pkg} has kind {k!r}, which no part selects "
                          "(add the flag that selects it to PART_TABLE)")
if errors:
    fail(errors)

if cmd == "check":
    kinds = sorted({k for _, _, kind, _, _ in targets for k in kind if k != "custom-build"})
    summary = "; ".join(f"part {n}/{parts_n} = " + " + ".join(" ".join(f) for f in v) for n, v in sorted(table.items()))
    print(f"CI-TEST-PARTS ok: {len(targets)} targets of {len(packages)} members, kinds {', '.join(kinds)} all selected, "
          f"each flag once, doctests once ({summary})")
    sys.exit(0)

m = re.fullmatch(r"([1-9][0-9]{0,2})/([1-9][0-9]{0,2})", part)
if not m or int(m.group(2)) != parts_n or not 1 <= int(m.group(1)) <= parts_n:
    print(f"CI-TEST-PARTS FAIL: part {part!r} is not K/{parts_n} with 1 <= K <= {parts_n}", file=sys.stderr)
    sys.exit(2)
for flags in table[int(m.group(1))]:
    print(" ".join(flags))
PY
