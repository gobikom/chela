#!/usr/bin/env bash
# Self-test of scripts/ci-test-parts.sh, the package partition behind ci.yml's
# `linux-repeat-shard` parts (chela#43, Invariant I3: the partition is checked, not assumed).
#
#   C1  the real workspace (cargo metadata, no fixture) is a complete partition, and the
#       parts printed by `packages` are disjoint and add up to every workspace member
#   C2  a new workspace member in no part fails (exit 1, names the member)
#   C3  a workspace member that was removed while the table still names it fails (exit 1)
#   C4  a package dropped from the table fails against the REAL workspace (the simulation of
#       "a target is dropped": the table is edited, the metadata is real)
#   C5  a package in two parts, a package twice in one part, an empty part, a missing or extra
#       part number, a malformed row each fail (exit 1)
#   C6  `packages` refuses every part that is not K/PARTS with 1 <= K <= PARTS (exit 2, prints
#       nothing on stdout), and refuses to print for a table that is not a partition
#   C7  unreadable, missing or empty metadata fails (never an "ok" over zero members)
#   C9  a feature edge crossing parts (a member's features under `-p` differ from `--workspace`)
#       fails; fixtures; the check's own mutation proof
#   C8  mutation proof: the script itself is weakened one check at a time; each weakened copy
#       must FAIL the negative case that the check exists for (a check no row notices is dead)
#
# Needs bash, python3 (standard library) and cargo. No network, no third-party module.
# Exit codes: 0 = all rows pass, 1 = a row failed, 2 = this test could not run.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=$(pwd -P)
SCRIPT="$REPO/scripts/ci-test-parts.sh"
SCRATCH=$(mktemp -d "${TMPDIR:-/tmp}/ci-test-parts.XXXXXX")
trap 'rm -rf "$SCRATCH"' EXIT
FAILS=0
CASES=0
fail() { echo "CI-TEST-PARTS-TEST FAIL: $*"; FAILS=$((FAILS + 1)); }
pass() { echo "CI-TEST-PARTS-TEST ok:   $*"; }
cant_run() { echo "CI-TEST-PARTS-TEST FAILED: $*"; exit 2; }

command -v cargo >/dev/null 2>&1 || cant_run "cargo is not on PATH: the real workspace cannot be read"
command -v python3 >/dev/null 2>&1 || cant_run "python3 is not on PATH"
[ -f "$SCRIPT" ] || cant_run "scripts/ci-test-parts.sh is missing"

REAL_META="$SCRATCH/real.json"
cargo metadata --no-deps --locked --format-version 1 > "$REAL_META" 2>/dev/null ||
  cant_run "cargo metadata failed on the real workspace"
MEMBERS=$(python3 -I -c 'import json,sys; print("\n".join(sorted(p["name"] for p in json.load(open(sys.argv[1]))["packages"])))' "$REAL_META")
[ -n "$MEMBERS" ] || cant_run "the real workspace has no member"

# run <script> <want-exit> <args...>: stdout in $OUT; stderr is dropped (the tests read stdout).
run() {
  local script=$1 want=$2 got=0
  shift 2
  CASES=$((CASES + 1))
  OUT=$(bash "$script" "$@" 2>/dev/null) || got=$?
  [ "$got" -eq "$want" ] || { RUN_GOT=$got; return 1; }
  return 0
}
# A copy of the script with one edit (and its `cd` pointed at the real repo).
mutant() { # mutant <name> <python-expression over s>
  local dir="$SCRATCH/mut-$1"
  mkdir -p "$dir/scripts"
  python3 -I - "$SCRIPT" "$dir/scripts/ci-test-parts.sh" "$2" "$REPO" <<'PY'
import sys
src, dst, expr, repo = sys.argv[1:]
s = open(src).read()
# The copy lives in a scratch dir: point its `cd` back at the real repo so a run without
# --metadata reads the REAL workspace.
s = s.replace('cd "$(dirname "$0")/.."', 'cd "' + repo + '"', 1)
t = eval(expr, {"s": s})
if t == s:
    sys.exit("the edit changed nothing: " + expr)
open(dst, "w").write(t)
PY
  MUT="$dir/scripts/ci-test-parts.sh"
}
meta_edit() { # meta_edit <out> <python statements over d>
  python3 -I - "$REAL_META" "$1" "$2" <<'PY'
import json, sys
src, dst, code = sys.argv[1:]
d = json.load(open(src))
exec(code)
json.dump(d, open(dst, "w"))
PY
}

# --- C1: the real workspace ---------------------------------------------------------------
if run "$SCRIPT" 0 check; then
  if grep -q '^CI-TEST-PARTS ok: ' <<<"$OUT"; then pass "C1 check: the real workspace is a complete partition ($OUT)"
  else fail "C1 check: exit 0 without the ok line: $OUT"; fi
else fail "C1 check: the real workspace is not a partition (exit $RUN_GOT): $OUT"; fi
ALLP=""
for k in 1 2; do
  if run "$SCRIPT" 0 packages "$k/2"; then
    names=$(awk 'NR % 2 == 0' <<<"$OUT"); flags=$(awk 'NR % 2 == 1' <<<"$OUT" | sort -u)
    if [ "$flags" != "-p" ]; then fail "C1 packages $k/2: not -p/<name> pairs: $OUT"; continue; fi
    ALLP="$ALLP$names"$'\n'
  else fail "C1 packages $k/2: exit $RUN_GOT: $OUT"; fi
done
if [ "$(printf '%s' "$ALLP" | grep -c .)" -eq "$(printf '%s\n' "$ALLP" | grep . | sort -u | wc -l | tr -d ' ')" ] \
  && [ "$(printf '%s\n' "$ALLP" | grep . | sort)" = "$MEMBERS" ]; then
  pass "C1 packages: parts 1/2 and 2/2 are disjoint and together are exactly the $(wc -l <<<"$MEMBERS" | tr -d ' ') workspace members"
else fail "C1 packages: the parts do not add up to the workspace members: got [$(echo $ALLP)] want [$(echo $MEMBERS)]"; fi

# --- C2/C3/C7: metadata gaps ---------------------------------------------------------------
meta_edit "$SCRATCH/new.json" 'd["packages"].append(dict(d["packages"][0], name="chela-newcrate"))'
if run "$SCRIPT" 1 check --metadata "$SCRATCH/new.json"; then
  if grep -q 'chela-newcrate is in no part' <<<"$OUT"; then pass "C2 a new workspace member in no part fails and is named"
  else fail "C2 wrong message: $OUT"; fi
else fail "C2 a new member did not fail (exit $RUN_GOT): $OUT"; fi
meta_edit "$SCRATCH/gone.json" 'd["packages"] = [p for p in d["packages"] if p["name"] != "chela-kernel"]'
if run "$SCRIPT" 1 check --metadata "$SCRATCH/gone.json"; then
  if grep -q 'names chela-kernel, which is not a workspace member' <<<"$OUT"; then pass "C3 a table package that left the workspace fails and is named"
  else fail "C3 wrong message: $OUT"; fi
else fail "C3 a removed member did not fail (exit $RUN_GOT): $OUT"; fi
echo '{"packages": []}' > "$SCRATCH/empty.json"
if run "$SCRIPT" 1 check --metadata "$SCRATCH/empty.json"; then pass "C7 zero workspace members fails (never an ok over nothing)"
else fail "C7 empty metadata: exit $RUN_GOT, expected 1: $OUT"; fi
echo 'not json' > "$SCRATCH/bad.json"
if run "$SCRIPT" 2 check --metadata "$SCRATCH/bad.json"; then pass "C7 unreadable metadata fails closed (exit 2)"
else fail "C7 unreadable metadata: exit $RUN_GOT, expected 2"; fi
if run "$SCRIPT" 2 check --metadata "$SCRATCH/does-not-exist.json"; then pass "C7 a missing metadata file fails closed (exit 2)"
else fail "C7 a missing metadata file: exit $RUN_GOT, expected 2"; fi

# --- C4: a package dropped from the table, real workspace -----------------------------------
mutant drop 's.replace("chela-context chela-kernel chela-hooks", "chela-context chela-hooks", 1)'
if run "$MUT" 1 check; then
  if grep -q 'workspace member chela-kernel is in no part' <<<"$OUT"; then pass "C4 a package dropped from the table fails against the real workspace"
  else fail "C4 wrong message: $OUT"; fi
else fail "C4 dropping chela-kernel from the table did not fail (exit $RUN_GOT): $OUT"; fi
DROP_MUT=$MUT

# Every package moved into part 1, so the only thing wrong with the table is the empty part 2.
EMPTY_PART_EDIT='s.replace("2 chela chela-context chela-kernel chela-hooks chela-orchestrate chela-store", "2", 1).replace("1 chela-tools", "1 chela chela-context chela-kernel chela-hooks chela-orchestrate chela-store chela-tools", 1)'

# --- C5: table shapes -----------------------------------------------------------------------
case_table() { # case_table <name> <python expr> <expected text>
  mutant "$1" "$2"
  if run "$MUT" 1 check --metadata "$REAL_META"; then
    if grep -qF -- "$3" <<<"$OUT"; then pass "C5 $1 fails: $3"
    else fail "C5 $1: wrong message (wanted '$3'): $OUT"; fi
  else fail "C5 $1 did not fail (exit $RUN_GOT): $OUT"; fi
}
case_table two-parts 's.replace("2 chela chela-context", "2 chela chela-tools chela-context", 1)' 'chela-tools is in part 1 and part 2'
case_table twice-in-part 's.replace("1 chela-tools ", "1 chela-tools chela-tools ", 1)' 'package chela-tools is listed twice in part 1'
case_table empty-part "$EMPTY_PART_EDIT" 'part 2 has no package'
case_table part-number-gap 's.replace("\n2 chela ", "\n3 chela ", 1)' 'the parts are [1, 3], must be exactly 1..2'
case_table extra-part 's.replace("\n2 chela ", "\n3 chela-newx\n2 chela ", 1)' 'the parts are [1, 2, 3], must be exactly 1..2'
case_table malformed-row 's.replace("\n2 chela ", "\nx chela ", 1)' "is not '<part number> <package>...'"
case_table unknown-package 's.replace("1 chela-tools ", "1 chela-tools chela-ghost ", 1)' 'names chela-ghost, which is not a workspace member'

# --- C6: `packages` refuses a bad part and a bad table ------------------------------------
for bad in 0/2 3/2 1/3 1/1 2/3 "" 1 /2 1/ a/b 01/2 1/02 -1/2 "1/2 " "1/2/2" 1.0/2 "1 /2" '$(id)/2'; do
  CASES=$((CASES + 1))
  got=0
  OUT=$(bash "$SCRIPT" packages "$bad" 2>/dev/null) || got=$?
  if [ "$got" -ne 2 ] || [ -n "$OUT" ]; then fail "C6 part '$bad': exit $got with stdout [$OUT], expected exit 2 and no stdout"; fi
done
pass "C6 packages refuses 0/2 3/2 1/3 1/1 2/3 '' 1 /2 1/ a/b 01/2 1/02 -1/2 '1/2 ' 1/2/2 1.0/2 and a command substitution: exit 2, nothing on stdout"
CASES=$((CASES + 1))
got=0
OUT=$(bash "$DROP_MUT" packages 1/2 2>/dev/null) || got=$?
if [ "$got" -eq 1 ] && [ -z "$OUT" ]; then pass "C6 packages prints nothing for a table that is not a partition (exit 1)"
else fail "C6 packages over a broken table: exit $got, stdout [$OUT]"; fi
CASES=$((CASES + 1))
got=0
OUT=$(bash "$SCRIPT" 2>/dev/null) || got=$?
[ "$got" -eq 2 ] && pass "C6 no argument is a usage error (exit 2)" || fail "C6 no argument: exit $got"
got=0
OUT=$(bash "$SCRIPT" bogus 2>/dev/null) || got=$?
[ "$got" -eq 2 ] && pass "C6 an unknown command is a usage error (exit 2)" || fail "C6 unknown command: exit $got"

# --- C8: mutation proof of the script's own checks -----------------------------------------
# Each weakened copy removes one check; the negative case that check exists for must then
# PASS (exit 0) where the real script fails it. A mutant that still fails means no row notices.
weak() { # weak <name> <python expr> <negative: table|new|gone> <what the check does>
  mutant "weak-$1" "$2"
  local meta=$REAL_META
  case "$3" in
    new) meta="$SCRATCH/new.json" ;;
    gone) meta="$SCRATCH/gone.json" ;;
    empty) meta="$SCRATCH/empty.json" ;;
  esac
  CASES=$((CASES + 1))
  got=0
  OUT=$(bash "$MUT" check --metadata "$meta" 2>/dev/null) || got=$?
  if [ "$got" -eq 0 ]; then pass "C8 mutation '$1' (removes: $4) is caught: the negative case now passes where the real script fails"
  else fail "C8 mutation '$1' is NOT caught: the weakened script still fails the negative case (exit $got): $OUT"; fi
}
weak no-unassigned-check 's.replace("if name not in placed:", "if False:", 1)' new "member in no part"
weak no-unknown-check 's.replace("if name not in members:", "if False:", 1)' gone "table package that is not a member"
# The drop case on the real workspace, with the unassigned check removed from the dropped copy.
mutant weak-drop 's.replace("chela-context chela-kernel chela-hooks", "chela-context chela-hooks", 1).replace("if name not in placed:", "if False:", 1)'
CASES=$((CASES + 1))
got=0
OUT=$(bash "$MUT" check 2>/dev/null) || got=$?
if [ "$got" -eq 0 ]; then pass "C8 mutation 'no-unassigned-check' is caught by the real-workspace drop case (C4)"
else fail "C8 the real-workspace drop case (C4) does not notice a removed unassigned check (exit $got)"; fi
# The table-shape checks: each weakened copy gets the table edit its C5 case uses, so the one
# check removed is the only thing that could still fail it.
weak_table() { # weak_table <name> <table-edit python> <weakening python> <what is removed>
  mutant "weak-$1" "($2).replace($3)"
  CASES=$((CASES + 1))
  got=0
  OUT=$(bash "$MUT" check --metadata "$REAL_META" 2>/dev/null) || got=$?
  if [ "$got" -eq 0 ]; then pass "C8 mutation '$1' (removes: $4) is caught by its C5 case"
  else fail "C8 mutation '$1' is NOT caught (exit $got): $OUT"; fi
}
weak_table dup-check 's.replace("2 chela chela-context", "2 chela chela-tools chela-context", 1).replace("elif name in placed:", "elif False:", 1)' \
  '"if name in placed and placed[name] != number:", "if False:", 1' "a package in two parts"
weak_table twice-in-part 's.replace("1 chela-tools ", "1 chela-tools chela-tools ", 1).replace("if name in placed and placed[name] != number:", "if False:", 1)' \
  '"elif name in placed:", "elif False:", 1' "a package twice in one part"
weak_table part-numbers 's.replace("\n2 chela ", "\n3 chela ", 1)' \
  '"if sorted(table) != list(range(1, parts_n + 1)):", "if False:", 1' "part numbers other than 1..PARTS"
weak_table empty-part "$EMPTY_PART_EDIT" '"if not names:", "if False:", 1' "a part with no package"
weak_table unknown-package 's.replace("1 chela-tools ", "1 chela-tools chela-ghost ", 1)' \
  '"if name not in members:", "if False:", 1' "a table package that is not a member"
# The -p refusal: weakening the K/PARTS validation must change `packages 3/2` from exit 2.
mutant weak-part-range 's.replace("int(m.group(2)) != parts_n or not 1 <= int(m.group(1)) <= parts_n", "False", 1)'
CASES=$((CASES + 1))
got=0
OUT=$(bash "$MUT" packages 3/2 2>/dev/null) || got=$?
if [ "$got" -ne 2 ]; then pass "C8 mutation 'part-range' (removes: the K/PARTS range check) is caught: 3/2 no longer exits 2 (exit $got)"
else fail "C8 mutation 'part-range' is NOT caught: 3/2 still exits 2"; fi

# --- C9: features (chela#43 review): a part must resolve each member's features as --workspace does ---
# `CARGO_RESOLVER_FEATURE_UNIFICATION=workspace` is nightly-only (a no-op on the pinned stable
# cargo), so a `-p` part unifies features over its own selection. A feature edge that crosses parts
# would build a crate without the feature and drop the tests gated on it, silently. `check` compares
# `cargo tree -e features` per member under `--workspace` and under each part's `-p` selection.
if run "$SCRIPT" 0 check; then
  if grep -q "every member's features match --workspace in its part" <<<"$OUT"; then pass "C9 the real workspace: every member's features under its part's -p equal --workspace"
  else fail "C9 the real check did not report the feature comparison: $OUT"; fi
else fail "C9 real check: exit $RUN_GOT: $OUT"; fi
# A real feature edge crossing parts: chela-rpc needs a feature (test-support) that chela-policy
# or chela-tools in part 1 enables for it; moved to part 2 alone it loses the feature.
CROSS_EDIT='s.replace("chela-policy chela-rpc chela-tui", "chela-policy chela-tui", 1).replace("2 chela chela-context", "2 chela-rpc chela chela-context", 1)'
mutant cross "$CROSS_EDIT"
CROSS_MUT=$MUT
if run "$CROSS_MUT" 1 check; then
  if grep -q "chela-rpc resolves different features under -p than under --workspace (missing \['test-support'\]" <<<"$OUT"; then pass "C9 a feature edge crossing parts (chela-rpc moved away from its enabler) fails and names the member and feature"
  else fail "C9 wrong message: $OUT"; fi
else fail "C9 a crossing feature edge did not fail (exit $RUN_GOT): $OUT"; fi
# Fixtures (no cargo): equal passes; a feature missing in a part fails; a vacuous tree fails closed.
mkdir -p "$SCRATCH/trees"
printf '%s\n' 'chela-policy v1.0.0 (/x)' 'chela-policy feature "test-support"' 'chela-rpc v1.0.0 (/x)' 'chela-rpc feature "default" (command-line)' > "$SCRATCH/trees/ws.txt"
cp "$SCRATCH/trees/ws.txt" "$SCRATCH/trees/part1.txt"
cp "$SCRATCH/trees/ws.txt" "$SCRATCH/trees/part2.txt"
if run "$SCRIPT" 0 check --metadata "$REAL_META" --tree-dir "$SCRATCH/trees"; then pass "C9 fixture: identical feature sets pass"
else fail "C9 fixture: identical feature sets: exit $RUN_GOT: $OUT"; fi
grep -v 'feature "test-support"' "$SCRATCH/trees/ws.txt" > "$SCRATCH/trees/part1.txt"
if run "$SCRIPT" 1 check --metadata "$REAL_META" --tree-dir "$SCRATCH/trees"; then
  if grep -q "part 1/2: chela-policy resolves different features" <<<"$OUT"; then pass "C9 fixture: a feature a part loses is named (exit 1)"
  else fail "C9 fixture: wrong message: $OUT"; fi
else fail "C9 fixture: a lost feature did not fail (exit $RUN_GOT): $OUT"; fi
printf '%s\n' 'chela-policy v1.0.0 (/x)' > "$SCRATCH/trees/ws.txt"
if run "$SCRIPT" 2 check --metadata "$REAL_META" --tree-dir "$SCRATCH/trees"; then pass "C9 fixture: a tree that lists no member feature fails closed (exit 2), never empty = empty"
else fail "C9 fixture: vacuous tree: exit $RUN_GOT: $OUT"; fi
# Mutation proof of this check: with the comparison removed, the crossing case goes green.
mutant weak-features "($CROSS_EDIT).replace('if got[name] != whole[name]:', 'if False:', 1)"
CASES=$((CASES + 1))
got=0
OUT=$(bash "$MUT" check 2>/dev/null) || got=$?
if [ "$got" -eq 0 ]; then pass "C9 mutation 'no-feature-compare' is caught: the crossing case passes where the real script fails"
else fail "C9 mutation 'no-feature-compare' is NOT caught (exit $got): $OUT"; fi
# And with the whole stage switched off.
mutant weak-feature-stage "($CROSS_EDIT).replace('if cmd == \"check\" and os.environ[\"FEAT_ENV\"]:', 'if False:', 1)"
CASES=$((CASES + 1))
got=0
OUT=$(bash "$MUT" check 2>/dev/null) || got=$?
if [ "$got" -eq 0 ]; then pass "C9 mutation 'no-feature-stage' is caught: the crossing case passes where the real script fails"
else fail "C9 mutation 'no-feature-stage' is NOT caught (exit $got): $OUT"; fi

if [ "$FAILS" -ne 0 ]; then
  echo "CI-TEST-PARTS-TEST FAILED: $FAILS of $CASES case(s)"
  exit 1
fi
echo "CI-TEST-PARTS-TEST ok: $CASES case(s) — real workspace, metadata gaps, table shapes, part refusals, features, mutation proof"
