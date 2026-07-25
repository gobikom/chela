#!/usr/bin/env bash
# Self-test (Plan A T2 / AC2 + PR #20 review R3-1): prove loc-gate.sh exits nonzero on
# every violation class it claims to catch. Generates fixtures, asserts failure, cleans up
# via trap. Never leaves artifacts.
#
# R3-1 background: the gate's degrade-to-PASS fix (an unreadable crate counting as 0 LOC
# and passing its budget) shipped with NO regression test — reverting the fix left this
# self-test still printing ok. A fix to a gate is not done until the gate's own test would
# catch its removal.
#
# NOTE: this file runs a gate that exits non-zero on purpose. Under `pipefail`,
# `gate | grep -q` reports the GATE's status, not grep's — always capture output into a
# variable with `|| true` and match against a here-string.
set -euo pipefail
cd "$(dirname "$0")/.."

DUMMY=crates/chela-transport/src/__locgate_dummy.rs
FIXTURE_CRATE=crates/__locgate_fixture
BUDGET_BACKUP=$(mktemp)
cp loc-budget.toml "$BUDGET_BACKUP"

cleanup() {
  rm -f "$DUMMY"
  chmod -R u+rwX "$FIXTURE_CRATE" 2>/dev/null || true
  rm -rf "$FIXTURE_CRATE"
  cp "$BUDGET_BACKUP" loc-budget.toml
  rm -f "$BUDGET_BACKUP"
}
trap cleanup EXIT

# The fixture needs BOTH a crate dir AND a loc-budget.toml entry: without the entry the
# gate trips its not-in-allowlist branch and we would be testing the wrong thing.
add_fixture_budget() {
  python3 - <<'PY'
import re
text = open("loc-budget.toml").read()
text = re.sub(r"(\[budgets\]\n)", r"\1__locgate_fixture = 1000\n", text, count=1)
open("loc-budget.toml", "w").write(text)
PY
}

# 1. Over-budget crate must fail.
seq 1 2000 | sed 's/^/const _X/;s/$/: u8 = 0;/' > "$DUMMY"
if scripts/loc-gate.sh > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: gate passed an over-budget crate"; exit 1
fi
rm -f "$DUMMY"

# 2. R3-1(a): a budgeted crate with no src/ must FAIL, not silently read as 0 LOC.
mkdir -p "$FIXTURE_CRATE"
add_fixture_budget
if scripts/loc-gate.sh > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: gate passed a crate with no src/ (a missing path must not read as 0 LOC)"
  exit 1
fi
# Capture first: the gate exits non-zero here by design, and under `pipefail` that would
# make `gate | grep -q` report failure even when grep matched. Same trap as the SIGPIPE one
# fixed in scripts/vendor-audit.sh.
missing_src_output=$(scripts/loc-gate.sh 2>&1 || true)
if ! grep -q "has no src/ directory" <<<"$missing_src_output"; then
  echo "SELF-TEST FAIL: missing-src failure must name the crate and the reason, got:"
  printf '%s\n' "$missing_src_output"; exit 1
fi

# 3. R3-1(b): an unreadable source must fail CLEANLY and must not abort the run — every
#    remaining crate and the total check still have to be evaluated, or one permission
#    error masks a second real breach.
mkdir -p "$FIXTURE_CRATE/src"
echo 'const _A: u8 = 0;' > "$FIXTURE_CRATE/src/lib.rs"
chmod 000 "$FIXTURE_CRATE/src/lib.rs"
if [ -r "$FIXTURE_CRATE/src/lib.rs" ]; then
  # Running as root ignores file permissions, so this case cannot be exercised.
  echo "SELF-TEST note: skipping unreadable-source case (running with permission override)"
else
  output=$(scripts/loc-gate.sh 2>&1 || true)
  if ! grep -q "could not be counted" <<<"$output"; then
    echo "SELF-TEST FAIL: unreadable source must fail with a clean named message, got:"
    printf '%s\n' "$output"; exit 1
  fi
  # Crates sorting after the fixture must still be evaluated — proof the run did not abort.
  if ! grep -q "chela-transport" <<<"$output"; then
    echo "SELF-TEST FAIL: run aborted early; later crates were never evaluated"; exit 1
  fi
  if ! grep -q "total not evaluated" <<<"$output"; then
    echo "SELF-TEST FAIL: a partial total must not be reported as ok"; exit 1
  fi
  if scripts/loc-gate.sh > /dev/null 2>&1; then
    echo "SELF-TEST FAIL: gate passed despite an uncountable crate"; exit 1
  fi
fi

# Each case must leave a clean tree for the next one: the chmod-000 file and the fixture
# budget entry would otherwise break later cases that copy crates/ or read the allowlist.
chmod -R u+rwX "$FIXTURE_CRATE" 2>/dev/null || true
rm -rf "$FIXTURE_CRATE"
cp "$BUDGET_BACKUP" loc-budget.toml

# 4. S1 regression: an empty crates/ must FAIL with a named reason and must NOT print an
#    "ok" total. The original guard counted crates inside the loop it guarded, so it could
#    never see zero — dead code that shipped as a claim.
EMPTY_TREE=$(mktemp -d)
mkdir -p "$EMPTY_TREE/scripts" "$EMPTY_TREE/crates"
cp scripts/loc-gate.sh "$EMPTY_TREE/scripts/"
cp loc-budget.toml "$EMPTY_TREE/"
empty_output=$(cd "$EMPTY_TREE" && scripts/loc-gate.sh 2>&1 || true)
if (cd "$EMPTY_TREE" && scripts/loc-gate.sh > /dev/null 2>&1); then
  rm -rf "$EMPTY_TREE"
  echo "SELF-TEST FAIL: gate passed a tree with no crates"; exit 1
fi
if ! grep -q "no crates found" <<<"$empty_output"; then
  rm -rf "$EMPTY_TREE"
  echo "SELF-TEST FAIL: empty tree must fail with a named reason, got:"
  printf '%s\n' "$empty_output"; exit 1
fi
if grep -q "LOC-GATE ok:   total" <<<"$empty_output"; then
  rm -rf "$EMPTY_TREE"
  echo "SELF-TEST FAIL: gate printed an ok total for a zero measurement:"
  printf '%s\n' "$empty_output"; exit 1
fi
rm -rf "$EMPTY_TREE"

# 5. S1 regression, SECOND guard. Case 4 exercises the PRE-loop no-crate-directories
#    branch; this exercises the POST-loop zero-total branch. They are separate guards and a
#    revert of either must be caught on its own: with only the post-loop check removed, this
#    tree printed "LOC-GATE ok:   total = 0 / 25000" at exit 0 — green on a tree where
#    nothing was measured — while case 4 still passed.
#
#    THE CONSTRUCTION MATTERS. It must be a budgeted crate with src/ present and NO .rs
#    files in it. That is the only shape where count_loc SUCCEEDS returning 0, which is the
#    precondition the post-loop guard exists for.
#
#    A src/lib.rs containing only blank lines does NOT work and is the trap: `grep -c -v`
#    exits 1 when it matches nothing, `pipefail` propagates that, count_loc FAILS, and the
#    crate takes the could-not-be-counted branch instead. On that tree the reverted gate
#    still exits 1 — via "total not evaluated" — so the fixture would pass while proving the
#    UNCOUNTED branch rather than the guard under test. A fixture that passes for the wrong
#    reason tells you nothing and looks identical to one that works.
#
#    Boundary deliberately NOT crossed: a single crate at 0 LOC beside populated ones is
#    legitimate (chela-policy/rpc/transport are near-empty stubs) and must keep printing
#    per-crate ok. What has to fail is the AGGREGATE being zero, so this tree totals zero
#    rather than holding one empty crate among others. Do not "tighten" that into failing
#    per-crate zeros.
ZERO_TREE=$(mktemp -d)
mkdir -p "$ZERO_TREE/scripts" "$ZERO_TREE/crates/chela-kernel/src"
cp scripts/loc-gate.sh "$ZERO_TREE/scripts/"
cp loc-budget.toml "$ZERO_TREE/"
# src/ exists and is empty: find matches nothing, grep never runs, count_loc returns 0.
zero_output=$(cd "$ZERO_TREE" && scripts/loc-gate.sh 2>&1 || true)
if (cd "$ZERO_TREE" && scripts/loc-gate.sh > /dev/null 2>&1); then
  rm -rf "$ZERO_TREE"
  echo "SELF-TEST FAIL: gate passed a tree measuring 0 LOC in total"; exit 1
fi
# Assert the guard under test fired, not a neighbouring one.
if ! grep -q "totalling 0 LOC" <<<"$zero_output"; then
  rm -rf "$ZERO_TREE"
  echo "SELF-TEST FAIL: zero-total guard did not fire; got:"
  printf '%s\n' "$zero_output"; exit 1
fi
if grep -q "could not be counted" <<<"$zero_output"; then
  rm -rf "$ZERO_TREE"
  echo "SELF-TEST FAIL: fixture reached the uncountable branch, so it is testing the wrong guard:"
  printf '%s\n' "$zero_output"; exit 1
fi
# Exit code alone is insufficient — the blank-lines tree also exits 1, for another reason.
if grep -q "LOC-GATE ok:   total" <<<"$zero_output"; then
  rm -rf "$ZERO_TREE"
  echo "SELF-TEST FAIL: gate printed an ok total for a zero measurement:"
  printf '%s\n' "$zero_output"; exit 1
fi
rm -rf "$ZERO_TREE"

# 6. C1 regression: a crate with a budget but NO directory must fail. Deleting
#    crates/chela-policy left the gate printing every remaining crate ok and
#    "total = 7960 / 25000" at exit 0 — a budgeted crate vanished and the gate said fine.
#    The loop enumerates what exists, so only a check driven from the DECLARED set catches
#    absence. A zero-guard is not a completeness guard.
DECLARED_TREE=$(mktemp -d)
mkdir -p "$DECLARED_TREE/scripts"
cp scripts/loc-gate.sh "$DECLARED_TREE/scripts/"
cp loc-budget.toml "$DECLARED_TREE/"
cp -r crates "$DECLARED_TREE/"
rm -rf "$DECLARED_TREE/crates/chela-policy"
declared_output=$(cd "$DECLARED_TREE" && scripts/loc-gate.sh 2>&1 || true)
if (cd "$DECLARED_TREE" && scripts/loc-gate.sh > /dev/null 2>&1); then
  rm -rf "$DECLARED_TREE"
  echo "SELF-TEST FAIL: gate passed with a budgeted crate missing from the tree"; exit 1
fi
if ! grep -q "chela-policy" <<<"$declared_output"; then
  rm -rf "$DECLARED_TREE"
  echo "SELF-TEST FAIL: failure must name the missing budgeted crate, got:"
  printf '%s\n' "$declared_output"; exit 1
fi
rm -rf "$DECLARED_TREE"

# 7. M1 regression: a .rs file of only blank lines must COUNT ZERO and pass — an empty
#    placeholder module is legitimate (chela-policy/rpc/transport are near-empty stubs).
#    It must NOT be reported as unreadable: `grep -c -v` exits 1 when nothing matches, and
#    inferring "cannot read" from that exit code blamed the filesystem for a valid file.
BLANK_TREE=$(mktemp -d)
mkdir -p "$BLANK_TREE/scripts" "$BLANK_TREE/crates/chela-policy/src" "$BLANK_TREE/crates/chela-rpc/src"
cp scripts/loc-gate.sh "$BLANK_TREE/scripts/"
cp loc-budget.toml "$BLANK_TREE/"
# Every budgeted crate needs a directory now (see case 6), so mirror the allowlist.
python3 - "$BLANK_TREE" <<'PY'
import re, sys, os
root = sys.argv[1]
text = open("loc-budget.toml").read()
body = text.split("[budgets]", 1)[1].split("[", 1)[0]
for name in re.findall(r"^([A-Za-z0-9_-]+)\s*=", body, re.M):
    os.makedirs(os.path.join(root, "crates", name, "src"), exist_ok=True)
PY
printf '\n\n\n' > "$BLANK_TREE/crates/chela-policy/src/lib.rs"
printf 'const REAL: u8 = 0;\n' > "$BLANK_TREE/crates/chela-rpc/src/lib.rs"
blank_output=$(cd "$BLANK_TREE" && scripts/loc-gate.sh 2>&1 || true)
if grep -q "could not be counted" <<<"$blank_output"; then
  rm -rf "$BLANK_TREE"
  echo "SELF-TEST FAIL: a blank-lines .rs file must count zero, not read as unreadable:"
  printf '%s\n' "$blank_output"; exit 1
fi
if ! grep -q "chela-policy = 0 /" <<<"$blank_output"; then
  rm -rf "$BLANK_TREE"
  echo "SELF-TEST FAIL: blank-lines crate should report 0 LOC and pass, got:"
  printf '%s\n' "$blank_output"; exit 1
fi
# Paths must render once: "crates/x/src", never "crates/x//src".
if grep -q '//src' <<<"$blank_output"; then
  rm -rf "$BLANK_TREE"
  echo "SELF-TEST FAIL: malformed doubled-slash path in output:"
  printf '%s\n' "$blank_output"; exit 1
fi
rm -rf "$BLANK_TREE"

# 8. Clean tree must pass.
cleanup
trap - EXIT
scripts/loc-gate.sh > /dev/null
echo "SELF-TEST ok: gate fails over-budget, missing-src, unreadable-source, empty tree, zero-total tree, and a budgeted-crate-deleted tree; counts blank-lines files as zero without claiming unreadable; and passes a clean tree"
