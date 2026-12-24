#!/usr/bin/env bash
# Self-test of scripts/ci-test-parts.sh, the target-kind split behind ci.yml's
# `linux-repeat-shard` parts (chela#43, Invariant I3: the split is checked, not assumed).
#
#   C1  the real workspace (cargo metadata, no fixture) is covered by the table, and `invocations`
#       prints, over both parts, exactly --lib --bins / --test * --examples / --doc, each once
#   C2  a new target of a kind no part selects (a bench with test=true, a made-up kind) fails and
#       is named; a bench with test=false and a build script do not
#   C3  a table that drops a flag the workspace needs fails against the REAL metadata:
#       `--bins` dropped (the simulation of "a target kind is dropped"), `--lib`, `--test *`
#   C4  a table that runs something twice or less than the workspace fails: --doc doubled, a flag in
#       two parts, a flag twice in one part, no --doc, --doc combined with another flag, --skip or
#       --package or `--test foo` in the table, an empty part, a part-number gap, a malformed row
#   C5  `invocations` refuses every part that is not K/PARTS with 1 <= K <= PARTS (exit 2, nothing
#       on stdout), and prints nothing for a table that is not a cover
#   C6  unreadable, missing or empty metadata fails (never an "ok" over zero members)
#   C7  mutation proof: the script itself is weakened one check at a time; each weakened copy must
#       PASS the negative case that the check exists for (a check no row notices is dead)
#   C9  a target with required-features (a real fixture crate's [[test]], and a bin) is refused and
#       named; a malformed required-features fails closed (#164 chela#429)
#   C8  the union of the parts' selections is the whole of `cargo test --workspace`: the test
#       lists (`-- --list`) of plain --workspace and of the three invocations are the same multiset
#       (count and names), with no overlap. Slow (it builds the test binaries): runs only with
#       CI_TEST_PARTS_LISTS=1, which is how the numbers in the PR were measured.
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
  if grep -q '^CI-TEST-PARTS ok: ' <<<"$OUT"; then pass "C1 check: the real workspace is covered ($OUT)"
  else fail "C1 check: exit 0 without the ok line: $OUT"; fi
else fail "C1 check: the real workspace is not covered (exit $RUN_GOT): $OUT"; fi
ALL=""
for k in 1 2; do
  if run "$SCRIPT" 0 invocations "$k/2"; then ALL="$ALL$OUT"$'\n'
  else fail "C1 invocations $k/2: exit $RUN_GOT: $OUT"; fi
done
if [ "$ALL" = "$(printf '%s\n' '--lib --bins' '--test * --examples' '--doc')"$'\n' ]; then
  pass "C1 invocations: the parts print --lib --bins, --test * --examples and --doc, each once, in order"
else fail "C1 invocations: unexpected selections: [$ALL]"; fi

# --- C2: a target kind no part selects ----------------------------------------------------
meta_edit "$SCRATCH/bench.json" 'd["packages"][0]["targets"].append({"name": "newbench", "kind": ["bench"], "test": True})'
if run "$SCRIPT" 1 check --metadata "$SCRATCH/bench.json"; then
  if grep -q "target newbench of .* has kind 'bench', which no part selects" <<<"$OUT"; then pass "C2 a bench with test=true (run by cargo test, selected by no part) fails and is named"
  else fail "C2 wrong message: $OUT"; fi
else fail "C2 an unselected bench did not fail (exit $RUN_GOT): $OUT"; fi
meta_edit "$SCRATCH/kind.json" 'd["packages"][0]["targets"].append({"name": "odd", "kind": ["frobnicate"], "test": True})'
if run "$SCRIPT" 1 check --metadata "$SCRATCH/kind.json"; then
  if grep -q "has kind 'frobnicate'" <<<"$OUT"; then pass "C2 a made-up target kind fails and is named (a new kind cannot silently fall out)"
  else fail "C2 wrong message: $OUT"; fi
else fail "C2 an unknown kind did not fail (exit $RUN_GOT): $OUT"; fi
meta_edit "$SCRATCH/ok-extra.json" 'd["packages"][0]["targets"] += [{"name": "b", "kind": ["bench"], "test": False}, {"name": "build-script-build", "kind": ["custom-build"], "test": False}, {"name": "ex", "kind": ["example"], "test": False}, {"name": "pm", "kind": ["proc-macro"], "test": True}]'
if run "$SCRIPT" 0 check --metadata "$SCRATCH/ok-extra.json"; then pass "C2 a bench with test=false, a build script, an example and a proc-macro need no flag beyond the table"
else fail "C2 extra benign targets: exit $RUN_GOT: $OUT"; fi

# --- C9: a target with required-features (#164 chela#429) ---------------------------------
# Plain `cargo test --workspace` skips a target whose required features are off; `--test '*'`
# names it by kind and cargo stops ("requires the features"), so part 2 would go red (or, for a
# default-on feature, the parts and plain --workspace would differ in what they build). The split
# refuses any required-features target explicitly. A real fixture crate, read by cargo metadata.
RF="$SCRATCH/rf-crate"
mkdir -p "$RF/src" "$RF/tests"
printf '%s\n' '[package]' 'name = "rf-fixture"' 'version = "0.1.0"' 'edition = "2021"' 'publish = false' '' \
  '[workspace]' '' '[features]' 'extra = []' > "$RF/Cargo.toml"
echo 'pub fn f() {}' > "$RF/src/lib.rs"
echo '#[test] fn t() {}' > "$RF/tests/plain.rs"
echo '#[test] fn t() {}' > "$RF/tests/needs_extra.rs"
cargo metadata --no-deps --offline --format-version 1 --manifest-path "$RF/Cargo.toml" > "$SCRATCH/rf-plain.json" 2>/dev/null ||
  cant_run "cargo metadata failed on the required-features fixture crate"
if run "$SCRIPT" 0 check --metadata "$SCRATCH/rf-plain.json"; then pass "C9 the fixture crate without required-features is covered (the fixture itself is sound)"
else fail "C9 the plain fixture crate: exit $RUN_GOT: $OUT"; fi
printf '%s\n' '' '[[test]]' 'name = "needs_extra"' 'required-features = ["extra"]' >> "$RF/Cargo.toml"
cargo metadata --no-deps --offline --format-version 1 --manifest-path "$RF/Cargo.toml" > "$SCRATCH/rf.json" 2>/dev/null ||
  cant_run "cargo metadata failed on the required-features fixture crate"
if run "$SCRIPT" 1 check --metadata "$SCRATCH/rf.json"; then
  if grep -qF "target needs_extra of rf-fixture has required-features ['extra']" <<<"$OUT"; then pass "C9 a [[test]] with required-features (fixture crate) is refused and named"
  else fail "C9 required-features [[test]]: wrong message: $OUT"; fi
else fail "C9 a [[test]] with required-features was not refused (exit $RUN_GOT): $OUT"; fi
meta_edit "$SCRATCH/rf-bin.json" 'd["packages"][0]["targets"].append({"name": "rfbin", "kind": ["bin"], "test": True, "required-features": ["x"]})'
if run "$SCRIPT" 1 check --metadata "$SCRATCH/rf-bin.json" && grep -qF "target rfbin of" <<<"$OUT"; then
  pass "C9 a bin with required-features is refused too (any selected kind)"
else fail "C9 a bin with required-features: exit ${RUN_GOT:-0}: $OUT"; fi
# Truthy and falsy malformed values alike (#164 round 2, A-L6/B-L6): only a list of names is read.
rf_bad=0
for bad in '"x"' '{}' '0' 'False' '""' 'None' '[1]'; do
  meta_edit "$SCRATCH/rf-bad.json" 'd["packages"][0]["targets"].append({"name": "rfbad", "kind": ["test"], "test": True, "required-features": '"$bad"'})'
  if run "$SCRIPT" 2 check --metadata "$SCRATCH/rf-bad.json"; then :
  else fail "C9 malformed required-features $bad: exit $RUN_GOT, expected 2: $OUT"; rf_bad=1; fi
done
[ "$rf_bad" -ne 0 ] || pass "C9 required-features that is not a list of names (\"x\", {}, 0, false, \"\", null, [1]) fails closed (exit 2)"
meta_edit "$SCRATCH/rf-empty.json" 'd["packages"][0]["targets"].append({"name": "rfempty", "kind": ["test"], "test": True, "required-features": []})'
if run "$SCRIPT" 0 check --metadata "$SCRATCH/rf-empty.json"; then pass "C9 an empty required-features list is no requirement (ok)"
else fail "C9 required-features []: exit $RUN_GOT, expected 0: $OUT"; fi

# --- C3: a flag dropped from the table, real metadata -------------------------------------
mutant drop 's.replace("1 --lib --bins\n", "1 --lib\n", 1)'
if run "$MUT" 1 check; then
  if grep -q "has kind 'bin', which no part selects" <<<"$OUT"; then pass "C3 --bins dropped from the table fails against the real workspace and names the bin targets"
  else fail "C3 wrong message: $OUT"; fi
else fail "C3 dropping --bins did not fail (exit $RUN_GOT): $OUT"; fi
DROP_MUT=$MUT
mutant drop-lib 's.replace("1 --lib --bins\n", "1 --bins\n", 1)'
if run "$MUT" 1 check && grep -q "has kind 'lib', which no part selects" <<<"$OUT"; then pass "C3 --lib dropped fails (lib unit tests would never run)"
else fail "C3 dropping --lib: exit $RUN_GOT: $OUT"; fi
mutant drop-test 's.replace("2 --test * --examples\n", "2 --examples\n", 1)'
if run "$MUT" 1 check && grep -q "has kind 'test', which no part selects" <<<"$OUT"; then pass "C3 --test '*' dropped fails (integration tests would never run)"
else fail "C3 dropping --test: exit $RUN_GOT: $OUT"; fi

# --- C4: a table that runs something twice or less ------------------------------------------
case_table() { # case_table <name> <python expr> <expected text>
  mutant "$1" "$2"
  if run "$MUT" 1 check --metadata "$REAL_META"; then
    if grep -qF -- "$3" <<<"$OUT"; then pass "C4 $1 fails: $3"
    else fail "C4 $1: wrong message (wanted '$3'): $OUT"; fi
  else fail "C4 $1 did not fail (exit $RUN_GOT): $OUT"; fi
}
case_table doc-doubled 's.replace("2 --doc\n", "2 --doc\n1 --doc\n", 1)' 'flag --doc is in part 2 and part 1: it would run twice'
case_table doc-twice-in-part 's.replace("2 --doc\n", "2 --doc\n2 --doc\n", 1)' 'flag --doc is listed twice in part 2'
case_table bins-twice 's.replace("2 --doc\n", "2 --doc\n2 --bins\n", 1)' 'flag --bins is in part 1 and part 2: it would run twice'
case_table no-doc 's.replace("2 --doc\n", "", 1)' 'no part runs the doctests (--doc)'
case_table doc-combined 's.replace("2 --doc\n", "2 --doc --examples\n", 1).replace("2 --test * --examples", "2 --test *", 1)' '--doc cannot be combined with another target flag'
case_table skip-in-table 's.replace("1 --lib --bins\n", "1 --lib --bins --skip\n", 1)' "'--skip' is not one of"
case_table package-in-table 's.replace("1 --lib --bins\n", "1 --lib --bins --package\n", 1)' "'--package' is not one of"
case_table test-named 's.replace("2 --test * --examples", "2 --test foo --examples", 1)' "--test must be followed by '*'"
case_table empty-part 's.replace("2 --test * --examples\n2 --doc\n", "", 1)' 'the parts are [1], must be exactly 1..2'
case_table part-number-gap 's.replace("\n2 --test", "\n3 --test", 1).replace("\n2 --doc", "\n3 --doc", 1)' 'the parts are [1, 3], must be exactly 1..2'
case_table malformed-row 's.replace("\n2 --test", "\nx --test", 1)' "is not '<part number> <flag>...'"
case_table all-in-one-part 's.replace("\n2 --test * --examples\n2 --doc\n", "\n1 --test * --examples\n1 --doc\n", 1)' 'the parts are [1], must be exactly 1..2'

# --- C5: `invocations` refuses a bad part and a bad table ------------------------------------
for bad in 0/2 3/2 1/3 1/1 2/3 "" 1 /2 1/ a/b 01/2 1/02 -1/2 "1/2 " "1/2/2" 1.0/2 "1 /2" '$(id)/2'; do
  CASES=$((CASES + 1))
  got=0
  OUT=$(bash "$SCRIPT" invocations "$bad" 2>/dev/null) || got=$?
  if [ "$got" -ne 2 ] || [ -n "$OUT" ]; then fail "C5 part '$bad': exit $got with stdout [$OUT], expected exit 2 and no stdout"; fi
done
pass "C5 invocations refuses 0/2 3/2 1/3 1/1 2/3 '' 1 /2 1/ a/b 01/2 1/02 -1/2 '1/2 ' 1/2/2 1.0/2 and a command substitution: exit 2, nothing on stdout"
CASES=$((CASES + 1))
got=0
OUT=$(bash "$DROP_MUT" invocations 1/2 2>/dev/null) || got=$?
if [ "$got" -eq 1 ] && [ -z "$OUT" ]; then pass "C5 invocations prints nothing for a table that does not cover the workspace (exit 1)"
else fail "C5 invocations over a broken table: exit $got, stdout [$OUT]"; fi
got=0
OUT=$(bash "$SCRIPT" 2>/dev/null) || got=$?
[ "$got" -eq 2 ] && pass "C5 no argument is a usage error (exit 2)" || fail "C5 no argument: exit $got"
got=0
OUT=$(bash "$SCRIPT" bogus 2>/dev/null) || got=$?
[ "$got" -eq 2 ] && pass "C5 an unknown command is a usage error (exit 2)" || fail "C5 unknown command: exit $got"
got=0
OUT=$(bash "$SCRIPT" packages 1/2 2>/dev/null) || got=$?
[ "$got" -eq 2 ] && pass "C5 the old package command is gone (exit 2)" || fail "C5 packages still accepted: exit $got"

# --- C6: metadata gaps ----------------------------------------------------------------------
echo '{"packages": []}' > "$SCRATCH/empty.json"
if run "$SCRIPT" 1 check --metadata "$SCRATCH/empty.json"; then pass "C6 zero workspace members fails (never an ok over nothing)"
else fail "C6 empty metadata: exit $RUN_GOT, expected 1: $OUT"; fi
echo 'not json' > "$SCRATCH/bad.json"
if run "$SCRIPT" 2 check --metadata "$SCRATCH/bad.json"; then pass "C6 unreadable metadata fails closed (exit 2)"
else fail "C6 unreadable metadata: exit $RUN_GOT, expected 2"; fi
if run "$SCRIPT" 2 check --metadata "$SCRATCH/does-not-exist.json"; then pass "C6 a missing metadata file fails closed (exit 2)"
else fail "C6 a missing metadata file: exit $RUN_GOT, expected 2"; fi

# --- C7: mutation proof of the script's own checks -----------------------------------------
# Each weakened copy removes one check; the negative case that check exists for must then PASS
# (exit 0) where the real script fails it. A mutant that still fails means no row notices.
weak() { # weak <name> <negative-table python expr> <weakening python: old, new> <what the check does>
  mutant "weak-$1" "($2).replace($3)"
  CASES=$((CASES + 1))
  got=0
  OUT=$(bash "$MUT" check --metadata "$REAL_META" 2>/dev/null) || got=$?
  if [ "$got" -eq 0 ]; then pass "C7 mutation '$1' (removes: $4) is caught by its C4 case"
  else fail "C7 mutation '$1' is NOT caught (exit $got): $OUT"; fi
}
weak no-kind-coverage 's.replace("1 --lib --bins\n", "1 --lib\n", 1)' '"if k not in covered:", "if False:", 1' "the check that every target kind is selected"
weak no-doc-required 's.replace("2 --doc\n", "", 1)' '"if \"--doc\" not in used:", "if False:", 1' "the doctests-run check"
weak no-twice-check 's.replace("2 --doc\n", "2 --doc\n1 --doc\n", 1)' '"if flag in used:", "if False:", 1' "the run-once check (flag in two parts)"
weak no-doc-alone 's.replace("2 --doc\n", "2 --doc --examples\n", 1).replace("2 --test * --examples", "2 --test *", 1)' '"if \"--doc\" in flags and len(flags) != 1:", "if False:", 1' "--doc alone"
weak no-flag-allowlist 's.replace("1 --lib --bins\n", "1 --lib --bins --skip\n", 1)' '"elif tok in FLAG_KINDS:", "elif True:", 1).replace("covered |= FLAG_KINDS[flag]", "covered |= FLAG_KINDS.get(flag, set())", 1' "the allowed-flag list (a --skip in the table)"
weak no-part-numbers 's.replace("\n2 --test", "\n3 --test", 1).replace("\n2 --doc", "\n3 --doc", 1)' '"if sorted(table) != list(range(1, parts_n + 1)):", "if False:", 1' "part numbers other than 1..PARTS"
mutant weak-rf 's.replace("    if rf:\n", "    if False:\n", 1)'
CASES=$((CASES + 1))
got=0
OUT=$(bash "$MUT" check --metadata "$SCRATCH/rf.json" 2>/dev/null) || got=$?
if [ "$got" -eq 0 ]; then pass "C7 mutation 'no-required-features-refusal' is caught by its C9 case"
else fail "C7 mutation 'no-required-features-refusal' is NOT caught (exit $got): $OUT"; fi
# The real-workspace drop case (C3): with the kind-coverage check removed it must pass.
mutant weak-drop 's.replace("1 --lib --bins\n", "1 --lib\n", 1).replace("if k not in covered:", "if False:", 1)'
CASES=$((CASES + 1))
got=0
OUT=$(bash "$MUT" check 2>/dev/null) || got=$?
if [ "$got" -eq 0 ]; then pass "C7 mutation 'no-kind-coverage' is caught by the real-workspace drop case (C3)"
else fail "C7 the real-workspace drop case (C3) does not notice a removed coverage check (exit $got)"; fi
# The -p refusal: weakening the K/PARTS validation must change `invocations 3/2` from exit 2.
mutant weak-part-range 's.replace("int(m.group(2)) != parts_n or not 1 <= int(m.group(1)) <= parts_n", "False", 1)'
CASES=$((CASES + 1))
got=0
OUT=$(bash "$MUT" invocations 3/2 2>/dev/null) || got=$?
if [ "$got" -ne 2 ]; then pass "C7 mutation 'part-range' (removes: the K/PARTS range check) is caught: 3/2 no longer exits 2 (exit $got)"
else fail "C7 mutation 'part-range' is NOT caught: 3/2 still exits 2"; fi

# --- C8: the union of the parts is `cargo test --workspace` (slow; opt-in) -------------------
if [ "${CI_TEST_PARTS_LISTS:-}" = 1 ]; then
  lists() { # lists <out> <cargo test args...>: "<binary>: <test>" lines of `-- --list`
    local out=$1
    shift
    cargo test --workspace --locked --no-fail-fast "$@" -- --list 2>&1 |
      awk '/^ +(Running|Doc-tests) /{b=$0; next} /: (test|benchmark)$/{print b "|" $0}' | sort > "$out"
  }
  lists "$SCRATCH/l-ws.txt"
  lists "$SCRATCH/l-1.txt" --lib --bins
  lists "$SCRATCH/l-2.txt" --test '*' --examples
  lists "$SCRATCH/l-3.txt" --doc
  sort "$SCRATCH/l-1.txt" "$SCRATCH/l-2.txt" "$SCRATCH/l-3.txt" > "$SCRATCH/l-union.txt"
  CASES=$((CASES + 1))
  n_ws=$(wc -l < "$SCRATCH/l-ws.txt" | tr -d ' ')
  n_u=$(wc -l < "$SCRATCH/l-union.txt" | tr -d ' ')
  if [ "$n_ws" -gt 0 ] && cmp -s "$SCRATCH/l-ws.txt" "$SCRATCH/l-union.txt"; then
    pass "C8 the union of the three invocations lists exactly the $n_ws tests of cargo test --workspace (same names, none doubled)"
  else fail "C8 the union lists $n_u tests, cargo test --workspace lists $n_ws"; fi
fi

if [ "$FAILS" -ne 0 ]; then
  echo "CI-TEST-PARTS-TEST FAILED: $FAILS of $CASES case(s)"
  exit 1
fi
echo "CI-TEST-PARTS-TEST ok: $CASES case(s) — real workspace, target kinds, table shapes, part refusals, mutation proof"
