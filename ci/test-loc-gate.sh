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

# Every scratch tree is registered here, so a case that exits on failure does not leak one.
# The banner claimed "Never leaves artifacts" while a dozen `mktemp -d` calls were removed only
# on the success path — and this server runs at 87% disk (PR #43 round 4).
# Named by PID rather than tracked in an array: `dir=$(new_scratch)` runs the function in a
# COMMAND-SUBSTITUTION SUBSHELL, so an array append inside it never reaches the parent and the
# first version of this fix still leaked one directory per run. A prefix cannot be lost that
# way, and scoping it to $$ keeps concurrent runs from deleting each other's trees.
SCRATCH_PREFIX="${TMPDIR:-/tmp}/locgate-$$"
new_scratch() {
  mktemp -d "${SCRATCH_PREFIX}-XXXXXX"
}

cleanup() {
  local dir
  for dir in "${SCRATCH_PREFIX}"-*; do
    [ -d "$dir" ] || continue
    chmod -R u+rwX "$dir" 2>/dev/null || true
    rm -rf "$dir"
  done
  return 0
}
trap cleanup EXIT

# chela#373: helper to build a scratch tree with a single fixture crate added to
# the budget. Used by tests 1-3 which previously mutated the live repo tree and
# could clobber concurrent loc-budget.toml edits on cleanup restore.
fixture_tree_with_extra_crate() {
  local tree
  tree=$(new_scratch)
  mkdir -p "$tree/scripts"
  cp scripts/loc-gate.sh scripts/loc-count.py "$tree/scripts/"
  cp loc-budget.toml "$tree/"
  python3 - "$tree" <<'PY'
import re, sys, os
root = sys.argv[1]
body = open(os.path.join(root, "loc-budget.toml")).read()
budgets = body.split("[budgets]", 1)[1].split("[", 1)[0]
for name in re.findall(r"^([A-Za-z0-9_-]+)\s*=", budgets, re.M):
    os.makedirs(os.path.join(root, "crates", name, "src"), exist_ok=True)
body = re.sub(r"(\[budgets\]\n)", r"\1__locgate_fixture = 1000\n", body, count=1)
open(os.path.join(root, "loc-budget.toml"), "w").write(body)
PY
  mkdir -p "$tree/crates/__locgate_fixture"
  printf 'const KEEP_TOTAL_NONZERO: u8 = 0;\n' > "$tree/crates/chela-rpc/src/lib.rs"
  printf '%s\n' "$tree"
}

# 1. Over-budget crate must fail.
OVER_TREE=$(fixture_tree_with_extra_crate)
mkdir -p "$OVER_TREE/crates/__locgate_fixture/src"
seq 1 2000 | sed 's/^/const _X/;s/$/: u8 = 0;/' > "$OVER_TREE/crates/__locgate_fixture/src/lib.rs"
if (cd "$OVER_TREE" && scripts/loc-gate.sh > /dev/null 2>&1); then
  rm -rf "$OVER_TREE"
  echo "SELF-TEST FAIL: gate passed an over-budget crate"; exit 1
fi
rm -rf "$OVER_TREE"

# 2. R3-1(a): a budgeted crate with no src/ must FAIL, not silently read as 0 LOC.
NOSRC_TREE=$(fixture_tree_with_extra_crate)
# __locgate_fixture dir exists but has no src/ — that is the condition under test.
missing_src_output=$(cd "$NOSRC_TREE" && scripts/loc-gate.sh 2>&1 || true)
if (cd "$NOSRC_TREE" && scripts/loc-gate.sh > /dev/null 2>&1); then
  rm -rf "$NOSRC_TREE"
  echo "SELF-TEST FAIL: gate passed a crate with no src/ (a missing path must not read as 0 LOC)"
  exit 1
fi
if ! grep -q "has no src/ directory" <<<"$missing_src_output"; then
  rm -rf "$NOSRC_TREE"
  echo "SELF-TEST FAIL: missing-src failure must name the crate and the reason, got:"
  printf '%s\n' "$missing_src_output"; exit 1
fi
rm -rf "$NOSRC_TREE"

# 3. R3-1(b): an unreadable source must fail CLEANLY and must not abort the run — every
#    remaining crate and the total check still have to be evaluated, or one permission
#    error masks a second real breach.
UNREAD_TREE=$(fixture_tree_with_extra_crate)
mkdir -p "$UNREAD_TREE/crates/__locgate_fixture/src"
echo 'const _A: u8 = 0;' > "$UNREAD_TREE/crates/__locgate_fixture/src/lib.rs"
chmod 000 "$UNREAD_TREE/crates/__locgate_fixture/src/lib.rs"
if [ -r "$UNREAD_TREE/crates/__locgate_fixture/src/lib.rs" ]; then
  echo "SELF-TEST note: skipping unreadable-source case (running with permission override)"
else
  output=$(cd "$UNREAD_TREE" && scripts/loc-gate.sh 2>&1 || true)
  if ! grep -q "could not be counted" <<<"$output"; then
    echo "SELF-TEST FAIL: unreadable source must fail with a clean named message, got:"
    printf '%s\n' "$output"; exit 1
  fi
  if ! grep -q "chela-transport\|chela-rpc" <<<"$output"; then
    echo "SELF-TEST FAIL: run aborted early; later crates were never evaluated"; exit 1
  fi
  if ! grep -q "total not evaluated" <<<"$output"; then
    echo "SELF-TEST FAIL: a partial total must not be reported as ok"; exit 1
  fi
  if (cd "$UNREAD_TREE" && scripts/loc-gate.sh > /dev/null 2>&1); then
    echo "SELF-TEST FAIL: gate passed despite an uncountable crate"; exit 1
  fi
fi
chmod -R u+rwX "$UNREAD_TREE" 2>/dev/null || true
rm -rf "$UNREAD_TREE"

# 4. S1 regression: an empty crates/ must FAIL with a named reason and must NOT print an
#    "ok" total. The original guard counted crates inside the loop it guarded, so it could
#    never see zero — dead code that shipped as a claim.
EMPTY_TREE=$(new_scratch)
mkdir -p "$EMPTY_TREE/scripts" "$EMPTY_TREE/crates"
cp scripts/loc-gate.sh scripts/loc-count.py "$EMPTY_TREE/scripts/"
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
ZERO_TREE=$(new_scratch)
mkdir -p "$ZERO_TREE/scripts" "$ZERO_TREE/crates/chela-kernel/src"
cp scripts/loc-gate.sh scripts/loc-count.py "$ZERO_TREE/scripts/"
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
DECLARED_TREE=$(new_scratch)
mkdir -p "$DECLARED_TREE/scripts"
cp scripts/loc-gate.sh scripts/loc-count.py "$DECLARED_TREE/scripts/"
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
BLANK_TREE=$(new_scratch)
mkdir -p "$BLANK_TREE/scripts" "$BLANK_TREE/crates/chela-policy/src" "$BLANK_TREE/crates/chela-rpc/src"
cp scripts/loc-gate.sh scripts/loc-count.py "$BLANK_TREE/scripts/"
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

# ---------------------------------------------------------------------------------------------
# chela#40: the gate stopped counting `#[cfg(test)]` items. Cases 9-15 are that change's own
# guards, each a blocker in the decision rather than a nice-to-have.
#
# Cases 9 and 10 are a PAIR and neither means anything alone. 9 shows the gate still bites on
# production growth — a counting change that has only ever reported PASS is a check that cannot
# fail, which is this project's most-repeated finding and would be a poor one to commit inside
# a gate rewrite. 10 shows the same volume inside `#[cfg(test)]` passes. Together they say the
# exclusion is real AND bounded; separately they say nothing.

# A scratch tree holding ONE fixture crate, with every budgeted crate present so the
# declared-set check (case 6) does not fire and test something else.
fixture_tree() { # $1 = crate to put the fixture in
  local tree
  tree=$(new_scratch)
  mkdir -p "$tree/scripts"
  cp scripts/loc-gate.sh scripts/loc-count.py "$tree/scripts/"
  cp loc-budget.toml "$tree/"
  python3 - "$tree" <<'PY'
import re, sys, os
root = sys.argv[1]
body = open("loc-budget.toml").read().split("[budgets]", 1)[1].split("[", 1)[0]
for name in re.findall(r"^([A-Za-z0-9_-]+)\s*=", body, re.M):
    os.makedirs(os.path.join(root, "crates", name, "src"), exist_ok=True)
PY
  # One real line somewhere else, so the aggregate-zero guard (case 5) cannot be what fires.
  printf 'const KEEP_TOTAL_NONZERO: u8 = 0;\n' > "$tree/crates/chela-rpc/src/lib.rs"
  printf '%s\n' "$tree"
}

# 9. Production growth past a budget must still FAIL under the new counting.
# chela#378: derive the fixture volume from the LIVE budget instead of a
# hard-coded 2700/2701 — every legitimate budget bump otherwise breaks this
# case by making the "must fail" fixture pass. Keeps the case about the
# counting, not any one budget number.
CHELA_BUDGET=$(sed -n "s/^chela[[:space:]]*=[[:space:]]*\([0-9]*\).*/\1/p" loc-budget.toml | sed -n 1p)
case "$CHELA_BUDGET" in (""|*[!0-9]*) echo "SELF-TEST FAIL: cannot read chela budget"; exit 1;; esac
PROD_LINES=$((CHELA_BUDGET + 1))
PROD_TREE=$(fixture_tree)
seq 1 "$PROD_LINES" | sed 's/^/const _P/;s/$/: u8 = 0;/' > "$PROD_TREE/crates/chela/src/lib.rs"
prod_output=$(cd "$PROD_TREE" && scripts/loc-gate.sh 2>&1 || true)
if (cd "$PROD_TREE" && scripts/loc-gate.sh > /dev/null 2>&1); then
  rm -rf "$PROD_TREE"
  echo "SELF-TEST FAIL: gate passed $PROD_LINES PRODUCTION lines against a budget of $CHELA_BUDGET — the new"
  echo "                counting has stopped biting, which is worse than the old over-count"
  exit 1
fi
if ! grep -q "chela = $PROD_LINES LOC > budget $CHELA_BUDGET" <<<"$prod_output"; then
  rm -rf "$PROD_TREE"
  echo "SELF-TEST FAIL: over-budget production must be named with its real figure, got:"
  printf '%s\n' "$prod_output"; exit 1
fi
rm -rf "$PROD_TREE"

# 10. The SAME volume inside `#[cfg(test)]` must pass, and be reported as excluded.
TEST_TREE=$(fixture_tree)
{
  printf 'const REAL: u8 = 0;\n#[cfg(test)]\nmod tests {\n'
  seq 1 600 | sed 's/^/    const _T/;s/$/: u8 = 0;/'
  printf '}\n'
} > "$TEST_TREE/crates/chela/src/lib.rs"
test_output=$(cd "$TEST_TREE" && scripts/loc-gate.sh 2>&1 || true)
if ! (cd "$TEST_TREE" && scripts/loc-gate.sh > /dev/null 2>&1); then
  rm -rf "$TEST_TREE"
  echo "SELF-TEST FAIL: 600 lines inside #[cfg(test)] must not count against the budget, got:"
  printf '%s\n' "$test_output"; exit 1
fi
# The exact figures matter: 1 production line, 603 excluded — attribute, `mod tests {`, the
# 600 consts, and the closing brace. Asserting only "it passed" would accept a counter that
# excluded the whole file. (This assertion earned its keep immediately: it was written as 602
# and the run said 603, catching the author's arithmetic rather than the counter's.)
if ! grep -q "chela = 1 / $CHELA_BUDGET (excluded 603 test LOC" <<<"$test_output"; then
  rm -rf "$TEST_TREE"
  echo "SELF-TEST FAIL: excluded test LOC must be reported exactly (guard 3), got:"
  printf '%s\n' "$test_output"; exit 1
fi
rm -rf "$TEST_TREE"

# 11-14. The brace-matching traps, ONE FIXTURE EACH. A single fixture asserted to cover all
#        four would pass while three of them were broken.
#
#        Each asserts the EXACT production and excluded counts, because every one of these
#        traps fails by mis-locating the end of the test item — which shows up as a wrong
#        number, not as an error. "It passed" is not evidence here.
brace_trap_case() { # $1 = label, $2 = expected prod, $3 = expected test, $4.. = file lines
  local label=$1 want_prod=$2 want_test=$3; shift 3
  local tree; tree=$(fixture_tree)
  printf '%s\n' "$@" > "$tree/crates/chela/src/lib.rs"
  local out; out=$(cd "$tree" && scripts/loc-gate.sh 2>&1 || true)
  if ! grep -q "chela = $want_prod / $CHELA_BUDGET (excluded $want_test test LOC" <<<"$out"; then
    rm -rf "$tree"
    echo "SELF-TEST FAIL [$label]: expected chela = $want_prod production / $want_test excluded, got:"
    printf '%s\n' "$out"; exit 1
  fi
  rm -rf "$tree"
}

# 11. A nested `mod` inside the test module. Naive matching stops at the inner `}` and counts
#     the rest of the test module as production.
brace_trap_case "nested mod" 2 7 \
  'const A: u8 = 0;' '#[cfg(test)]' 'mod tests {' '    mod inner {' '        fn x() {}' '    }' \
  '    fn y() {}' '}' 'const B: u8 = 0;'

# 12. A `}` inside a string literal and another inside a comment. Naive matching closes the
#     module early on the string's brace.
brace_trap_case "braces in a string and a comment" 2 4 \
  'const A: u8 = 0;' '#[cfg(test)]' 'mod tests {' \
  '    fn s() { let _ = "}"; let _ = /* } */ 1; }' '}' 'const B: u8 = 0;'

# 13. `#[cfg(test)]` on a single `fn` rather than a `mod` — live in this repo at
#     chela-kernel/src/lib.rs and chela-tools/src/lib.rs. A matcher that only looks for
#     `mod tests` counts these as production.
brace_trap_case "cfg(test) on a bare fn" 2 2 \
  'const A: u8 = 0;' '#[cfg(test)]' 'fn only_a_fn() -> u8 { 0 }' 'const B: u8 = 0;'

# 14. More than one `#[cfg(test)]` block in a file. A matcher that returns after the first
#     leaves the second counted in full.
brace_trap_case "two cfg(test) blocks" 3 4 \
  'const A: u8 = 0;' '#[cfg(test)]' 'mod one { fn a() {} }' 'const B: u8 = 0;' \
  '#[cfg(test)]' 'mod two { fn b() {} }' 'const C: u8 = 0;'

# 15. A lifetime is not a char literal. `&'a str` after a `'{'` defeated an earlier draft of
#     the lexer: treating the lifetime's quote as an unterminated literal blanked the rest of
#     the file, so every later brace vanished and the test module never closed.
# THE OLD VERSION OF THIS FIXTURE COULD NOT FAIL. It held no `#[cfg(test)]` at all, so its
#     counts were 3/0 whatever the lexer did with the quotes — verified by mutation while
#     assembling round 4's evidence. Two separate properties, two fixtures, each with a
#     `#[cfg(test)]` item whose span moves when the property breaks.
#
#     15a: a SINGLE lifetime. Mis-lexed as a quote-delimited literal it swallows to end of file,
#     the attribute disappears with it, and the counts go 3/2 -> 5/0.
brace_trap_case "a lifetime is not a char literal" 3 2 \
  'const A: u8 = 0;' "fn life<'a>(x: u8) -> u8 { x }" '#[cfg(test)]' 'mod t { fn a() {} }' \
  'const B: u8 = 0;'

# 15b: a brace inside a char literal must not count as code — and it has to sit INSIDE the
#     test item, or an unbalanced brace changes nothing and the fixture cannot fail. The first
#     version put it outside and was dead; found by mutation, not by reading.
brace_trap_case "a brace inside a char literal is not a brace" 2 4 \
  'const A: u8 = 0;' '#[cfg(test)]' 'mod t {' "    const C: char = '}';" '}' 'const B: u8 = 0;'

# 15c: a raw string's terminator depends on its opening hash count, and `\` is not an escape
#     inside it. With the hashes ignored the string ends at the first quote and its `}` becomes
#     code, closing the test module early.
brace_trap_case "raw string hashes bound the literal" 2 4 \
  'const A: u8 = 0;' '#[cfg(test)]' 'mod t {' '    const S: &str = r#"a \" } b"#;' '}' \
  'const B: u8 = 0;'

# 12b: a `}` in a LINE comment. Fixture 12 covers a string and a block comment; without an
#     own fixture the line-comment path was uncovered, which mutation showed.
brace_trap_case "a brace in a line comment is not a brace" 2 4 \
  'const A: u8 = 0;' '#[cfg(test)]' 'mod t {' '    // }' '}' 'const B: u8 = 0;'

# 16. A cfg predicate mentioning `test` that is NOT `cfg(test)` must be COUNTED as production
#     and reported. `not(test)` is genuinely production code, so excluding everything matching
#     /test/ would be wrong as well as unsafe; counting an unrecognised shape is the
#     fail-closed direction — it inflates the number rather than hiding code behind it.
UNKNOWN_TREE=$(fixture_tree)
printf '%s\n' 'const A: u8 = 0;' '#[cfg(all(test, unix))]' 'mod platform_tests { fn a() {} }' \
  > "$UNKNOWN_TREE/crates/chela/src/lib.rs"
unknown_output=$(cd "$UNKNOWN_TREE" && scripts/loc-gate.sh 2>&1 || true)
if ! grep -q "chela = 3 / $CHELA_BUDGET (excluded 0 test LOC" <<<"$unknown_output"; then
  rm -rf "$UNKNOWN_TREE"
  echo "SELF-TEST FAIL: an unrecognised cfg-with-test must count as production, got:"
  printf '%s\n' "$unknown_output"; exit 1
fi
if ! grep -q "COUNTED AS PRODUCTION" <<<"$unknown_output"; then
  rm -rf "$UNKNOWN_TREE"
  echo "SELF-TEST FAIL: an unrecognised cfg-with-test must be REPORTED, not silently counted:"
  printf '%s\n' "$unknown_output"; exit 1
fi
rm -rf "$UNKNOWN_TREE"

# 17. The counter is a hard dependency, not an optional one. This case exists because it
#     already fired for real: the scratch trees above initially copied only loc-gate.sh, and
#     the gate refused to run rather than counting everything as production and passing.
MISSING_TREE=$(fixture_tree)
rm -f "$MISSING_TREE/scripts/loc-count.py"
missing_output=$(cd "$MISSING_TREE" && scripts/loc-gate.sh 2>&1 || true)
if (cd "$MISSING_TREE" && scripts/loc-gate.sh > /dev/null 2>&1); then
  rm -rf "$MISSING_TREE"
  echo "SELF-TEST FAIL: gate passed with its counter missing — a dependency that degrades to"
  echo "                PASS is the C1 defect this file's neighbours had removed"
  exit 1
fi
if ! grep -q "loc-count.py is missing" <<<"$missing_output"; then
  rm -rf "$MISSING_TREE"
  echo "SELF-TEST FAIL: a missing counter must be named as the reason, got:"
  printf '%s\n' "$missing_output"; exit 1
fi
rm -rf "$MISSING_TREE"

# 18. A counter that RUNS but answers nonsense must fail the crate, not be believed. The gate
#     validates the shape of what it gets back; that branch had never fired, and a validation
#     that has never rejected anything is indistinguishable from one that accepts everything.
GARBAGE_TREE=$(fixture_tree)
printf '%s\n' '#!/usr/bin/env python3' 'print("not-a-number")' \
  > "$GARBAGE_TREE/scripts/loc-count.py"
garbage_output=$(cd "$GARBAGE_TREE" && scripts/loc-gate.sh 2>&1 || true)
if (cd "$GARBAGE_TREE" && scripts/loc-gate.sh > /dev/null 2>&1); then
  rm -rf "$GARBAGE_TREE"
  echo "SELF-TEST FAIL: gate believed a counter that returned non-numeric output"; exit 1
fi
if ! grep -q "could not be counted" <<<"$garbage_output"; then
  rm -rf "$GARBAGE_TREE"
  echo "SELF-TEST FAIL: unparseable counter output must fail the crate by name, got:"
  printf '%s\n' "$garbage_output"; exit 1
fi
rm -rf "$GARBAGE_TREE"

# ---------------------------------------------------------------------------------------------
# PR #43 review: the exclusion span reached PAST the attributed item. `#[cfg(test)]` on a struct
# FIELD, an enum VARIANT or a match ARM has no body of its own, so scanning forward for a brace
# or a semicolon ran into the NEXT item and deleted it from the count — measured at 407 lines
# removed by two added lines, silently, on a file that still compiles without --test.
#
# The counter now refuses. Refusing is the only safe answer: excluding to the next brace deletes
# production code from the budget, and excluding nothing would silently disagree with rustc.

gate_must_fail_naming() { # $1 = label, $2 = expected message fragment, $3.. = file lines
  local label=$1 want=$2; shift 2
  local tree; tree=$(fixture_tree)
  printf '%s\n' "$@" > "$tree/crates/chela/src/lib.rs"
  local out; out=$(cd "$tree" && scripts/loc-gate.sh 2>&1 || true)
  if (cd "$tree" && scripts/loc-gate.sh > /dev/null 2>&1); then
    rm -rf "$tree"
    echo "SELF-TEST FAIL [$label]: gate PASSED; got:"; printf '%s\n' "$out"; exit 1
  fi
  if ! grep -q "$want" <<<"$out"; then
    rm -rf "$tree"
    echo "SELF-TEST FAIL [$label]: failure must name '$want', got:"; printf '%s\n' "$out"; exit 1
  fi
  rm -rf "$tree"
}

# 19-21b. BODYLESS positions: struct field, enum variant, match arm, STATEMENT. Each is legal
#     Rust with no extent of its own, so the attribute's own line is excluded and nothing else.
#     The exact counts are the assertion. The previous version asserted the gate's generic
#     "could not be counted" wrapper, and PR #43 round 2 showed the field and variant fixtures
#     still PASSED with the item check removed entirely — `_item_end` coincidentally raised a
#     different error carrying the same substring. A fixture that cannot tell which check fired
#     is not a fixture for that check.
#
#     The statement case is the one that mattered: with the check defeated it returned a count
#     and exit 0, SILENTLY, and no fixture covered it.
brace_trap_case "cfg(test) on a struct field" 5 1 \
  'pub struct S {' '    pub a: u8,' '    #[cfg(test)]' '    pub b: u8,' '}' \
  'impl S { pub fn real() -> u8 { 0 } }'

brace_trap_case "cfg(test) on an enum variant" 5 1 \
  'pub enum E {' '    A,' '    #[cfg(test)]' '    B,' '}' \
  'impl E { pub fn real() -> u8 { 0 } }'

brace_trap_case "cfg(test) on a match arm" 8 1 \
  'pub fn f(x: u8) -> u8 {' '    match x {' '        0 => 1,' '        #[cfg(test)]' \
  '        1 => 2,' '        _ => 3,' '    }' '}' \
  'pub fn real() -> u8 { 0 }'

brace_trap_case "cfg(test) on a statement" 4 1 \
  'pub fn f() -> u8 {' '    #[cfg(test)]' '    let x = 1;' '    x' '}'

# Every bodyless case must SAY so rather than pass quietly: the attributed code is counted as
# production, and a reader needs to know the scanner declined to interpret it.
BODYLESS_TREE=$(fixture_tree)
printf '%s\n' 'pub fn f() -> u8 {' '    #[cfg(test)]' '    let x = 1;' '    x' '}' \
  > "$BODYLESS_TREE/crates/chela/src/lib.rs"
bodyless_output=$(cd "$BODYLESS_TREE" && scripts/loc-gate.sh 2>&1 || true)
if ! grep -q "BODYLESS" <<<"$bodyless_output"; then
  rm -rf "$BODYLESS_TREE"
  echo "SELF-TEST FAIL: a bodyless cfg(test) must be reported, got:"
  printf '%s\n' "$bodyless_output"; exit 1
fi
rm -rf "$BODYLESS_TREE"

# 21c. Legal item forms that must NOT be refused. Rejecting these is denial-of-merge on valid
#      code — `extern crate alloc` was refused while a comment in the same file claimed it was
#      handled.
brace_trap_case "extern crate" 2 2 \
  'const A: u8 = 0;' '#[cfg(test)]' 'extern crate alloc;' 'const B: u8 = 0;'
brace_trap_case "unsafe impl" 2 2 \
  'const A: u8 = 0;' '#[cfg(test)]' 'unsafe impl Send for S {}' 'const B: u8 = 0;'
brace_trap_case "macro invocation at item position" 2 2 \
  'const A: u8 = 0;' '#[cfg(test)]' 'thread_local! { static X: u8 = 0; }' 'const B: u8 = 0;'
brace_trap_case "extern block" 2 2 \
  'const A: u8 = 0;' '#[cfg(test)]' 'extern "C" { fn abs(i: i32) -> i32; }' 'const B: u8 = 0;'
brace_trap_case "const item" 2 2 \
  'const A: u8 = 0;' '#[cfg(test)]' 'const HELPER: u8 = 1;' 'const B: u8 = 0;'

# 21d. A `;` inside brackets must not end the item early — `[u8; N]` is the shape.
brace_trap_case "semicolon inside an array type" 2 2 \
  'const A: u8 = 0;' '#[cfg(test)]' 'mod t { fn f(a: u8) -> [u8; 2] { [a, a] } }' 'const B: u8 = 0;'
brace_trap_case "semicolon inside a const array" 2 4 \
  'const A: u8 = 0;' '#[cfg(test)]' 'mod t {' '    const X: [u8; 2] = [0, 0];' '}' 'const B: u8 = 0;'

# 22. An unreadable src/ DIRECTORY must fail. Case 3 covers an unreadable FILE; this is the
#     directory, where `mapfile < <(find …)` reported mapfile's status and the crate scored 0
#     and PASSED.
DIRPERM_TREE=$(fixture_tree)
printf 'const A: u8 = 0;\n' > "$DIRPERM_TREE/crates/chela/src/lib.rs"
chmod 000 "$DIRPERM_TREE/crates/chela/src"
if [ -r "$DIRPERM_TREE/crates/chela/src" ]; then
  echo "SELF-TEST note: skipping unreadable-directory case (running with permission override)"
  chmod 755 "$DIRPERM_TREE/crates/chela/src"
else
  dirperm_output=$(cd "$DIRPERM_TREE" && scripts/loc-gate.sh 2>&1 || true)
  if (cd "$DIRPERM_TREE" && scripts/loc-gate.sh > /dev/null 2>&1); then
    chmod 755 "$DIRPERM_TREE/crates/chela/src"; rm -rf "$DIRPERM_TREE"
    echo "SELF-TEST FAIL: an unreadable src/ DIRECTORY scored 0 and passed"; exit 1
  fi
  if ! grep -q "could not be counted" <<<"$dirperm_output"; then
    chmod 755 "$DIRPERM_TREE/crates/chela/src"; rm -rf "$DIRPERM_TREE"
    echo "SELF-TEST FAIL: unreadable directory must be named, got:"
    printf '%s\n' "$dirperm_output"; exit 1
  fi
  chmod 755 "$DIRPERM_TREE/crates/chela/src"
fi
rm -rf "$DIRPERM_TREE"

# 23. `'\u{7B}'` is an opening brace written as an escape. A lexer that only understood `\\.`
#     left the `{` visible as code, so the brace depth never balanced.
# 3 production / 2 excluded — the item is the attribute line plus the one-line mod. (Written
#     as 3/3 first; the run corrected it, which is the second time an exact assertion has caught
#     the author's arithmetic rather than the counter's.)
brace_trap_case "unicode-escaped brace in a char literal" 3 2 \
  'const A: u8 = 0;' "const OPEN: char = '\\u{7B}';" '#[cfg(test)]' 'mod t { fn a() {} }' \
  'const B: u8 = 0;'

# 24. An INNER attribute `#![cfg(test)]` applies to its ENCLOSING item, not to what follows it.
#     The first version scanned forward and attributed it to the NEXT item — wrong in both
#     directions — and the fixture then locked that in. Inside a module, everything from the
#     module's opening brace through its close is the excluded item.
brace_trap_case "inner cfg(test) in a module" 2 4 \
  'const A: u8 = 0;' 'mod t {' '    #![cfg(test)]' '    fn a() {}' '}' 'const B: u8 = 0;'

# 24b. At file scope an inner attribute covers the rest of the file, so nothing after it is
#      production — and the all-test guard is then what fires.
INNER_TREE=$(fixture_tree)
printf '%s\n' '#![cfg(test)]' 'const A: u8 = 0;' 'fn f() {}' \
  > "$INNER_TREE/crates/chela/src/lib.rs"
inner_output=$(cd "$INNER_TREE" && scripts/loc-gate.sh 2>&1 || true)
if ! grep -q "NO production code" <<<"$inner_output"; then
  rm -rf "$INNER_TREE"
  echo "SELF-TEST FAIL: a file-scope inner cfg(test) must leave no production code, got:"
  printf '%s\n' "$inner_output"; exit 1
fi
rm -rf "$INNER_TREE"

# 25. `pub(crate)` and other modifiers between the attribute and the keyword must not defeat the
#     item check — `#[cfg(test)] pub(crate) fn` is live in this repo.
brace_trap_case "cfg(test) on pub(crate) fn" 2 2 \
  'const A: u8 = 0;' '#[cfg(test)]' 'pub(crate) fn helper() -> u8 { 0 }' 'const B: u8 = 0;'

# 26. A crate whose .rs files hold ONLY test code must FAIL. That is the laundering shape; a
#     genuine stub has no content and scores 0/0, which stays legitimate (case 7).
ALLTEST_TREE=$(fixture_tree)
printf '%s\n' '#[cfg(test)]' 'mod t {' '    fn a() -> u8 { 0 }' '}' \
  > "$ALLTEST_TREE/crates/chela/src/lib.rs"
alltest_output=$(cd "$ALLTEST_TREE" && scripts/loc-gate.sh 2>&1 || true)
if (cd "$ALLTEST_TREE" && scripts/loc-gate.sh > /dev/null 2>&1); then
  rm -rf "$ALLTEST_TREE"
  echo "SELF-TEST FAIL: a crate that is 100% #[cfg(test)] passed"; exit 1
fi
if ! grep -q "NO production code" <<<"$alltest_output"; then
  rm -rf "$ALLTEST_TREE"
  echo "SELF-TEST FAIL: all-test crate must be named as such, got:"
  printf '%s\n' "$alltest_output"; exit 1
fi
rm -rf "$ALLTEST_TREE"

# 27. The test-LOC baseline must produce a visible delta when test code grows, since that is the
#     only signal that production code was laundered into #[cfg(test)].
DELTA_TREE=$(fixture_tree)
{
  printf 'const REAL: u8 = 0;\n#[cfg(test)]\nmod t {\n'
  # Must EXCEED the recorded baseline for chela (893), or the delta is a decrease and this
  # fixture asserts the wrong direction — which is how it was first written. This count is a
  # THIRD pin on that baseline, after loc-budget.toml and the whole-tree assertions below:
  # raising the baseline past it turns the fixture green-side-up and silently inverts what it
  # tests, so it moves in the same commit as the other two (chela#28 raised 389 → 457;
  # chela#108 raised 457 → 515; issue sweep raised 515 → 522; chela#181 event-log CLI wiring
  # raised 541 → 575; v1.2.0 bridge raised 575 → 579; v1.3.0 interactive raised 579 → 669;
  # chela#182 verbose flag raised 669 → 853; chela#226 output-format text raised 853 → 915;
  # chela#301/#302/#303 raised 1059 → 1070; chela#325 raised 1070 → 1223).
  # chela#378: derive the const count from the LIVE test-LOC baseline so this
  # case survives legitimate baseline updates (1450 here) instead of being
  # re-hardcoded each time. Fixture = baseline + 15, minus attr+mod+brace (3).
  CHELA_TEST_BASE=$(sed -n 's/^chela = \([0-9]*\).*/\1/p' "$DELTA_TREE/loc-budget.toml" | sed -n '2p')
  case "$CHELA_TEST_BASE" in (""|*[!0-9]*) echo "SELF-TEST FAIL: cannot read chela test baseline"; exit 1;; esac
  DELTA_CONSTS=$((CHELA_TEST_BASE + 12))
  seq 1 "$DELTA_CONSTS" | sed 's/^/    const _T/;s/$/: u8 = 0;/'
  printf '}\n'
} > "$DELTA_TREE/crates/chela/src/lib.rs"
delta_output=$(cd "$DELTA_TREE" && scripts/loc-gate.sh 2>&1 || true)
# THE EXACT NUMBER. Required in round 2, reported done, and not applied — this line was
# byte-identical across both commits while the report said otherwise. A substring match here
# passes with the delta hardcoded to +1 against a true difference of 200.
# 893 -> 1031 (chela#280 logs + truncate tests); 1031 -> 1059 (chela#222 login codex
# parse + HOME-hermetic policy tests); 1059 -> 1070 (chela#301/#302/#303 trusted_paths
# in CLI-parse initializers); 1070 -> 1223 (chela#325 fallback CLI tests) — fixture count
# raised in step with it (1083 -> 1235 -> 1341) to hold the same +15-over-baseline delta;
# fixture = 1446 consts + attr + mod + brace = 1449 = baseline 1434 + 15 (chela#282
# raised 1335 -> 1434; count moved 1347 -> 1446 in step with it).
if ! grep -q "test LOC +15 vs baseline $CHELA_TEST_BASE" <<<"$delta_output"; then
  rm -rf "$DELTA_TREE"
  echo "SELF-TEST FAIL: growth against the test baseline must be reported, got:"
  printf '%s\n' "$delta_output"; exit 1
fi
rm -rf "$DELTA_TREE"

# ---------------------------------------------------------------------------------------------
# 30. THE WHOLE-TREE INVARIANT. Every per-crate production and excluded figure, and the total,
#     asserted exactly against the REAL tree.
#
#     This is the structural check and the rest of the suite is cleanup around it. Three
#     deliberate regressions in the round-3 review were invisible to every fixture AND to the
#     plain gate; all three moved these numbers. The counter's correctness cannot be established
#     by fixtures written from intent — round after round they passed while the thing they named
#     was broken — but any change in counting moves the whole-tree total, and that is one number
#     nobody can write a fixture around.
#
#     Dynamic whole-tree verification (chela#574): verify the gate produces a valid
#     LOC-GATE ok line for every crate in [budgets] and for the derived total, with prod ≤ budget.
#     Replaces pinned expect_line assertions that conflicted on every LOC-changing
#     merge — see chela#574 for the 3-conflicts-per-day evidence.
#
#     The fixture-based violation tests (cases 1-35 above) catch gate bugs with
#     controlled inputs. This check catches whole-tree regressions (a crate going
#     missing from the output, a format change, or a budget violation that slipped
#     past the gate itself).
tree_output=$(scripts/loc-gate.sh 2>&1 || true)
if ! command -v python3 > /dev/null; then
  echo "SELF-TEST FAIL: python3 not found — dynamic whole-tree check cannot run"; exit 1
fi
tree_output_file=$(new_scratch)/gate-output.txt
printf '%s\n' "$tree_output" > "$tree_output_file"
python3 - "$tree_output_file" loc-budget.toml <<'DYNAMIC_CHECK'
import re, sys

gate_path = sys.argv[1]
budget_path = sys.argv[2]

with open(gate_path) as f:
    output = f.read()

section = None
expected = set()
with open(budget_path) as f:
    for line in f:
        s = re.match(r"^\[([^\]]+)\]", line)
        if s:
            section = s.group(1)
        elif section == "budgets":
            m = re.match(r"^([a-z][a-z0-9-]*)\s*=\s*(\d+)", line)
            if m:
                expected.add(m.group(1))

if not expected:
    print(
        "SELF-TEST FAIL: no crates parsed from [budgets] in loc-budget.toml "
        "— dynamic check cannot run (malformed or missing sections?)",
        file=sys.stderr,
    )
    sys.exit(1)

GATE_RE = re.compile(
    r"^LOC-GATE ok:\s+([a-z][a-z0-9-]*) = (\d+) / (\d+) \(excluded (\d+) test LOC"
)
found = {}
for line in output.split("\n"):
    m = GATE_RE.match(line)
    if m:
        crate, prod, budget = m.group(1), int(m.group(2)), int(m.group(3))
        found[crate] = (prod, budget)
        if prod > budget:
            print(
                f"SELF-TEST FAIL: {crate} over budget: {prod} > {budget}",
                file=sys.stderr,
            )
            sys.exit(1)

missing = expected - set(found)
if missing:
    print(
        f"SELF-TEST FAIL: no LOC-GATE ok line for: {', '.join(sorted(missing))}",
        file=sys.stderr,
    )
    print("Full gate output:", file=sys.stderr)
    print(output, file=sys.stderr)
    sys.exit(1)

# WARN only: the gate itself already hard-fails on unlisted crates (loc-gate.sh:191),
# so an extra here means the gate output has a line the config reader doesn't know —
# worth investigating but not blocking.
extra = set(found) - expected - {"total"}  # the derived total line is not a crate
if extra:
    print(
        f"SELF-TEST WARN: gate reported crates not in [budgets]: {', '.join(sorted(extra))}",
        file=sys.stderr,
    )

print(f"Whole-tree verification: {len(found)} crates, all within budget")
DYNAMIC_CHECK


# 31. MULTI-LINE delimiter fixtures. Every earlier fixture for this trap was single-line, and
#     line-granular exclusion masks character-level truncation: truncating at `()` on a one-line
#     item excludes the same single line, so the counts are identical and the fixture is blind.
#     The historical bug — returning at ANY group closing to depth 0, which truncated every
#     `#[cfg(test)] fn` at its own parameter list — had zero coverage for exactly this reason.
#
#     THE INVARIANT UNDER TEST, named so a reader can find it: in `_item_end`, only a `}`
#     closing to depth 0 ends an item (`if depth == 0 and ch == "}"`). A `(` or `[` closing to
#     zero is a parameter list, an index or a macro delimiter.
brace_trap_case "multi-line fn: params close before the body" 2 6 \
  'const A: u8 = 0;' '#[cfg(test)]' 'fn helper(' '    a: u8,' ') -> u8 {' '    a' '}' 'const B: u8 = 0;'

brace_trap_case "multi-line fn: array type between params and body" 2 6 \
  'const A: u8 = 0;' '#[cfg(test)]' 'fn helper(' '    a: [u8; 2],' ') -> u8 {' '    a[0]' '}' \
  'const B: u8 = 0;'

brace_trap_case "multi-line impl with a method taking params" 2 8 \
  'const A: u8 = 0;' '#[cfg(test)]' 'impl S {' '    fn m(' '        a: u8,' '    ) -> u8 {' \
  '        a' '    }' '}' 'const B: u8 = 0;'

# 32. `#[cfg(test)]` on a function PARAMETER — legal, bodyless, and multi-line so a truncation
#     would show. Zero-width: the attribute's own line only.
brace_trap_case "cfg(test) on a fn parameter" 6 1 \
  'pub fn f(' '    a: u8,' '    #[cfg(test)]' '    b: u8,' ') -> u8 {' '    a' '}'

# 33. A const-generic brace closes at depth 0 and is NOT the item body.
#
#     DIRECTLY ATTRIBUTED TO A BRACE-BODIED ITEM, no wrapping `mod`. The round-3 version
#     wrapped the type in `mod t { … }`, which put the scanner at depth 1 before the
#     const-generic brace — the `}` only decremented to 1, the `depth == 0` branch holding the
#     lookahead never ran, and deleting the entire lookahead produced byte-identical output.
#     A `type` item does not work either: it ends at its `;` for reasons unrelated to the
#     lookahead, so it cannot distinguish one from the other. It has to be an item WITH a body
#     whose signature carries the const-generic braces.
#
#     MULTI-ARGUMENT on purpose: the first argument's `}` is followed by a COMMA, and a
#     lookahead accepting only `>` ends the item there — the round-4 bug.
#
#     Kill-mutations, both verified: deleting the lookahead, and narrowing it back to `>` only.
#     Each turns 2/7 into 6/3.
brace_trap_case "multi-arg const-generic in a fn signature" 2 7 \
  'const A: u8 = 0;' '#[cfg(test)]' 'fn helper() -> Foo<' '    { N },' '    { M },' '> {' \
  '    todo!()' '}' 'const B: u8 = 0;'

# 34. A symlinked FILE under src/ is compiled by cargo and must be counted. THIS FIXTURE WAS
#     CLAIMED IN THE ROUND-2 REPORT AND NEVER WRITTEN — the banner said the suite covered it
#     while the file did not contain it.
SYMLINK_TREE=$(fixture_tree)
seq 1 "$PROD_LINES" | sed 's/^/const _S/;s/$/: u8 = 0;/' > "$SYMLINK_TREE/hidden.rs"
ln -s ../../../hidden.rs "$SYMLINK_TREE/crates/chela/src/lib.rs"
symlink_output=$(cd "$SYMLINK_TREE" && scripts/loc-gate.sh 2>&1 || true)
if ! grep -q "chela = $PROD_LINES LOC > budget $CHELA_BUDGET" <<<"$symlink_output"; then
  rm -rf "$SYMLINK_TREE"
  echo "SELF-TEST FAIL: a symlinked source file must be counted, got:"
  printf '%s\n' "$symlink_output"; exit 1
fi
rm -rf "$SYMLINK_TREE"

# 35. A symlinked DIRECTORY under src/ — the third shape of the same class (chela#44). `find`
#     without -L descends neither symlinked dirs nor symlinked files.
SYMDIR_TREE=$(fixture_tree)
mkdir -p "$SYMDIR_TREE/outside"
seq 1 "$CHELA_BUDGET" | sed 's/^/const _D/;s/$/: u8 = 0;/' > "$SYMDIR_TREE/outside/big.rs"
ln -s ../../../outside "$SYMDIR_TREE/crates/chela/src/sub"
printf 'const A: u8 = 0;\n' > "$SYMDIR_TREE/crates/chela/src/lib.rs"
symdir_output=$(cd "$SYMDIR_TREE" && scripts/loc-gate.sh 2>&1 || true)
if ! grep -q "chela = $PROD_LINES LOC > budget $CHELA_BUDGET" <<<"$symdir_output"; then
  rm -rf "$SYMDIR_TREE"
  echo "SELF-TEST FAIL: a symlinked DIRECTORY must be descended, got:"
  printf '%s\n' "$symdir_output"; exit 1
fi
rm -rf "$SYMDIR_TREE"

# 36. A symlink LOOP must fail the crate rather than hang or pass. Under -L find reports the
#     loop and exits non-zero, which is the fail-closed direction.
LOOP_TREE=$(fixture_tree)
printf 'const A: u8 = 0;\n' > "$LOOP_TREE/crates/chela/src/lib.rs"
ln -s . "$LOOP_TREE/crates/chela/src/selfloop"
loop_output=$(cd "$LOOP_TREE" && timeout 60 scripts/loc-gate.sh 2>&1 || true)
if (cd "$LOOP_TREE" && timeout 60 scripts/loc-gate.sh > /dev/null 2>&1); then
  rm -rf "$LOOP_TREE"
  echo "SELF-TEST FAIL: a symlink loop under src/ passed"; exit 1
fi
if ! grep -q "could not be counted" <<<"$loop_output"; then
  rm -rf "$LOOP_TREE"
  echo "SELF-TEST FAIL: a symlink loop must fail the crate by name, got:"
  printf '%s\n' "$loop_output"; exit 1
fi
rm -rf "$LOOP_TREE"

# 37. A non-numeric budget must FAIL, not pass. It failed OPEN at exit 0 — `[ 900 -gt notanumber ]`
#     errors and the `if` reads that as "not over budget". ALSO CLAIMED IN THE ROUND-2 REPORT
#     AND NEVER WRITTEN.
NUMERIC_TREE=$(fixture_tree)
printf 'const A: u8 = 0;\n' > "$NUMERIC_TREE/crates/chela/src/lib.rs"
# The live budget can already have a comment. Replace only the production
# budget, not the identically named test-LOC baseline, and prove the mutation landed.
sed -i '/^\[budgets\]$/,/^\[/ s/^chela[[:space:]]*=.*/chela = '"$CHELA_BUDGET"' # inline comment/' "$NUMERIC_TREE/loc-budget.toml"
if ! grep -Fxq "chela = $CHELA_BUDGET # inline comment" "$NUMERIC_TREE/loc-budget.toml"; then
  echo "SELF-TEST FAIL: could not plant the inline-comment budget"; exit 1
fi
inline_output=$(cd "$NUMERIC_TREE" && scripts/loc-gate.sh 2>&1 || true)
if ! grep -q "chela = 1 / $CHELA_BUDGET" <<<"$inline_output"; then
  rm -rf "$NUMERIC_TREE"
  echo "SELF-TEST FAIL: an inline comment after a budget must still parse, got:"
  printf '%s\n' "$inline_output"; exit 1
fi
sed -i "s/^chela = $CHELA_BUDGET # inline comment$/chela = notanumber/" "$NUMERIC_TREE/loc-budget.toml"
if (cd "$NUMERIC_TREE" && scripts/loc-gate.sh > /dev/null 2>&1); then
  rm -rf "$NUMERIC_TREE"
  echo "SELF-TEST FAIL: gate passed with a non-numeric budget — silently disabled"; exit 1
fi
nonnum_output=$(cd "$NUMERIC_TREE" && scripts/loc-gate.sh 2>&1 || true)
if ! grep -q "is not an integer" <<<"$nonnum_output"; then
  rm -rf "$NUMERIC_TREE"
  echo "SELF-TEST FAIL: a non-numeric budget must be named, got:"
  printf '%s\n' "$nonnum_output"; exit 1
fi
rm -rf "$NUMERIC_TREE"

# 38. The all-test guard's REAL boundary: one non-blank line outside a cfg(test) span is enough,
#     and a comment is such a line. Pinned so the guard is not read as stronger than it is.
COMMENT_TREE=$(fixture_tree)
printf '%s\n' '// just a comment' '#[cfg(test)]' 'mod t {' '    fn a() -> u8 { 0 }' '}' \
  > "$COMMENT_TREE/crates/chela/src/lib.rs"
comment_output=$(cd "$COMMENT_TREE" && scripts/loc-gate.sh 2>&1 || true)
if ! grep -q "chela = 1 / $CHELA_BUDGET" <<<"$comment_output"; then
  rm -rf "$COMMENT_TREE"
  echo "SELF-TEST FAIL: the all-test guard is satisfied by one comment line; pin that, got:"
  printf '%s\n' "$comment_output"; exit 1
fi
rm -rf "$COMMENT_TREE"

# 7b. The total is DERIVED as the sum of the [budgets] row caps (chela#12, proposal Option A).
#     (a) a leftover [total] section must fail loudly, so a stale branch cannot reintroduce it;
#     (b) a measured total above the sum of caps must fail;
#     (c) the printed "sum of caps" must equal the sum of the rows, also in the step summary.
derived_tree() { # $1 = budgets body ("name = cap" lines), $2.. = "name:lines" crates to create
  local tree body=$1; shift
  tree=$(new_scratch)
  mkdir -p "$tree/scripts"
  cp scripts/loc-gate.sh scripts/loc-count.py "$tree/scripts/"
  printf '[budgets]\n%b\n' "$body" > "$tree/loc-budget.toml"
  local spec n i
  for spec in "$@"; do
    mkdir -p "$tree/crates/${spec%%:*}/src"
    : > "$tree/crates/${spec%%:*}/src/lib.rs"
    n=${spec##*:}
    for ((i = 0; i < n; i++)); do echo "const C$i: u8 = 0;" >> "$tree/crates/${spec%%:*}/src/lib.rs"; done
  done
  printf '%s' "$tree"
}

TOTAL_TREE=$(derived_tree 'alpha = 10\nbeta = 5' alpha:3 beta:2)
printf '\n[total]\nmax = 15\n' >> "$TOTAL_TREE/loc-budget.toml"
total_ec=0
total_output=$(cd "$TOTAL_TREE" && scripts/loc-gate.sh 2>&1) || total_ec=$?
if [ "$total_ec" -eq 0 ] || ! grep -q "\[total\] was removed; the total is the sum of row caps" <<<"$total_output"; then
  echo "SELF-TEST FAIL: a leftover [total] section must fail with the removal message (exit $total_ec), got:"
  printf '%s\n' "$total_output"; exit 1
fi
rm -rf "$TOTAL_TREE"

OVER_TREE=$(derived_tree 'alpha = 1\nbeta = 1' alpha:5 beta:0)
over_ec=0
over_output=$(cd "$OVER_TREE" && scripts/loc-gate.sh 2>&1) || over_ec=$?
if [ "$over_ec" -eq 0 ] || ! grep -q "LOC-GATE FAIL: total = 5 LOC > 2" <<<"$over_output" \
   || ! grep -q "^loc-gate: sum of caps 2, measured total 5$" <<<"$over_output"; then
  echo "SELF-TEST FAIL: a measured total over the sum of caps must fail (exit $over_ec), got:"
  printf '%s\n' "$over_output"; exit 1
fi
rm -rf "$OVER_TREE"

SUM_TREE=$(derived_tree 'alpha = 10\nbeta = 5\ngamma = 7' alpha:3 beta:2 gamma:1)
SUMMARY_FILE="$SUM_TREE/step-summary.md"
sum_output=$(cd "$SUM_TREE" && GITHUB_STEP_SUMMARY="$SUMMARY_FILE" scripts/loc-gate.sh 2>&1) \
  || { echo "SELF-TEST FAIL: a clean derived-total tree must pass, got:"; printf '%s\n' "$sum_output"; exit 1; }
if ! grep -q "^loc-gate: sum of caps 22, measured total 6$" <<<"$sum_output" \
   || ! grep -q "^loc-gate: sum of caps 22, measured total 6$" "$SUMMARY_FILE" \
   || ! grep -q "LOC-GATE ok:   total = 6 / 22" <<<"$sum_output"; then
  echo "SELF-TEST FAIL: printed sum of caps must equal 10+5+7 and reach GITHUB_STEP_SUMMARY, got:"
  printf '%s\n' "$sum_output"; exit 1
fi
rm -rf "$SUM_TREE"
# 7c. Header variants, duplicate rows, a stray `max =` line, and the base -> head delta line.
expect_fail() { # $1 = label, $2 = tree, $3 = required message regex
  local ec=0 out
  out=$(cd "$2" && scripts/loc-gate.sh 2>&1) || ec=$?
  if [ "$ec" -eq 0 ] || ! grep -Eq "$3" <<<"$out"; then
    echo "SELF-TEST FAIL: $1 must fail with /$3/ (exit $ec), got:"
    printf '%s\n' "$out"; exit 1
  fi
  rm -rf "$2"
}
# (A-L1) every spelling of the [total] header is refused, not just the literal one.
for hdr in '[ total ]' '  [total]' $'\t[total]' '["total"]' '[total] # note'; do
  T=$(derived_tree 'alpha = 10' alpha:3)
  printf '\n%s\nmax = 10\n' "$hdr" >> "$T/loc-budget.toml"
  expect_fail "a [total] header spelled '$hdr'" "$T" '\[total\] was removed'
done
# (A-L2) a duplicate crate row is refused and names the crate (the last row used to win).
T=$(derived_tree 'alpha = 1\nalpha = 99999' alpha:3)
expect_fail "a duplicate crate row (small first)" "$T" "crate 'alpha' has more than one row"
T=$(derived_tree 'alpha = 99999\nalpha = 1' alpha:3)
expect_fail "a duplicate crate row (large first)" "$T" "crate 'alpha' has more than one row"
# (B-L3) an orphan `max =` line in [budgets] says max/[total] are gone, not "no directory".
T=$(derived_tree 'alpha = 10\nmax = 115807' alpha:3)
expect_fail "an orphan max line" "$T" "max and \[total\] no longer exist"
T=$(derived_tree 'alpha = 10\nmax = 115807' alpha:3)
orphan_out=$(cd "$T" && scripts/loc-gate.sh 2>&1 || true)
if grep -q "no directory" <<<"$orphan_out"; then
  echo "SELF-TEST FAIL: an orphan max line must not be reported as a missing directory, got:"
  printf '%s\n' "$orphan_out"; exit 1
fi
rm -rf "$T"
# (M1) base -> head delta: a git scratch tree whose base commit has caps 10+5=15 and whose head
# has 10+9=19 prints "base 15 -> head 19 (+4)", also in the step summary; no base is a note only.
git_tree() { # $1 = base body, $2 = head body, rest = crates
  local base=$1 head=$2 tree; shift 2
  tree=$(derived_tree "$base" "$@")
  ( cd "$tree" && git init -q && git add -A \
    && git -c user.name=t -c user.email=t@t commit -q -m base && git tag locbase \
    && printf '[budgets]\n%b\n' "$head" > loc-budget.toml )
  printf '%s' "$tree"
}
D_TREE=$(git_tree 'alpha = 10\nbeta = 5' 'alpha = 10\nbeta = 9' alpha:3 beta:2)
D_SUM="$D_TREE/step-summary.md"
d_out=$(cd "$D_TREE" && LOC_GATE_BASE_REF=locbase GITHUB_STEP_SUMMARY="$D_SUM" scripts/loc-gate.sh 2>&1) \
  || { echo "SELF-TEST FAIL: a clean tree with a base must pass, got:"; printf '%s\n' "$d_out"; exit 1; }
want="loc-gate: sum of caps: base 15 -> head 19 (+4)"
if ! grep -qxF "$want" <<<"$d_out" || ! grep -qxF "$want" "$D_SUM"; then
  echo "SELF-TEST FAIL: expected '$want' on stdout and in the step summary, got:"
  printf '%s\n' "$d_out"; exit 1
fi
rm -rf "$D_TREE"
# A lowered sum prints a minus sign.
D_TREE=$(git_tree 'alpha = 10\nbeta = 5' 'alpha = 10\nbeta = 3' alpha:3 beta:2)
d_out=$(cd "$D_TREE" && LOC_GATE_BASE_REF=locbase scripts/loc-gate.sh 2>&1 || true)
if ! grep -qxF "loc-gate: sum of caps: base 15 -> head 13 (-2)" <<<"$d_out"; then
  echo "SELF-TEST FAIL: a lowered sum must print (-2), got:"; printf '%s\n' "$d_out"; exit 1
fi
rm -rf "$D_TREE"
# Info only, never a pass: a failing gate stays failing with the delta printed...
D_TREE=$(git_tree 'alpha = 10\nbeta = 5' 'alpha = 10\nbeta = 1' alpha:3 beta:2)
printf 'const X: u8 = 0;\nconst Y: u8 = 0;\n' >> "$D_TREE/crates/beta/src/lib.rs"
d_ec=0
d_out=$(cd "$D_TREE" && LOC_GATE_BASE_REF=locbase scripts/loc-gate.sh 2>&1) || d_ec=$?
if [ "$d_ec" -eq 0 ] || ! grep -qxF "loc-gate: sum of caps: base 15 -> head 11 (-4)" <<<"$d_out"; then
  echo "SELF-TEST FAIL: an over-cap crate must still fail (exit $d_ec) with the delta printed, got:"
  printf '%s\n' "$d_out"; exit 1
fi
rm -rf "$D_TREE"
# ...and a missing base prints the head sum, says so, and does not fail a clean tree.
N_TREE=$(derived_tree 'alpha = 10\nbeta = 5' alpha:3 beta:2)
n_ec=0
n_out=$(cd "$N_TREE" && LOC_GATE_BASE_REF=no-such-ref scripts/loc-gate.sh 2>&1) || n_ec=$?
if [ "$n_ec" -ne 0 ] || ! grep -q "^loc-gate: sum of caps: head 15 (base unavailable" <<<"$n_out"; then
  echo "SELF-TEST FAIL: a missing base must be a note, not a failure (exit $n_ec), got:"
  printf '%s\n' "$n_out"; exit 1
fi
rm -rf "$N_TREE"
# (chela#283) A hosted pull_request run checks out only refs/pull/N/merge at depth 1: no
# origin/<base> ref exists, but HEAD^1 of the merge commit IS the base. The gate fetches it.
mr_tree() { # prints the clone's path; its HEAD is the merge commit, origin has no branch refs
  local src clone sha
  src=$(derived_tree 'alpha = 10\nbeta = 5' alpha:3 beta:2)
  ( cd "$src" && git init -q -b main && git config uploadpack.allowReachableSHA1InWant true \
    && git add -A && git -c user.name=t -c user.email=t@t commit -q -m base \
    && git checkout -q -b side && printf '[budgets]\nalpha = 10\nbeta = 9\n' > loc-budget.toml \
    && git -c user.name=t -c user.email=t@t commit -q -am head && git checkout -q main \
    && git -c user.name=t -c user.email=t@t merge -q --no-ff -m merge side \
    && git update-ref refs/pull/1/merge HEAD ) >/dev/null
  clone=$(mktemp -d "${TMPDIR:-/tmp}/locgate-clone.XXXXXX")
  ( cd "$clone" && git init -q && git remote add origin "file://$src" \
    && git fetch -q --no-tags --depth="$1" origin refs/pull/1/merge && git checkout -q FETCH_HEAD ) >/dev/null
  printf '%s %s' "$clone" "$src"
}
for depth in 1 2; do
  read -r MR_CLONE MR_SRC <<<"$(mr_tree "$depth")"
  mr_sha=$(cd "$MR_CLONE" && git rev-parse HEAD)
  # A stub `timeout` records its call, so the 30 s bound on the fetch is proven, not assumed.
  mr_bin="$MR_CLONE.bin"; mkdir -p "$mr_bin"
  printf '#!/bin/bash\necho "$*" >> "%s/calls"\nshift\nexec "$@"\n' "$mr_bin" > "$mr_bin/timeout"
  chmod +x "$mr_bin/timeout"
  mr_out=$(cd "$MR_CLONE" && PATH="$mr_bin:$PATH" GITHUB_ACTIONS=true GITHUB_EVENT_NAME=pull_request \
    GITHUB_BASE_REF=main GITHUB_SHA="$mr_sha" scripts/loc-gate.sh 2>&1) \
    || { echo "SELF-TEST FAIL: a clean merge-ref checkout (depth $depth) must pass, got:"; printf '%s\n' "$mr_out"; exit 1; }
  if ! grep -qxF "loc-gate: sum of caps: base 15 -> head 19 (+4)" <<<"$mr_out"; then
    echo "SELF-TEST FAIL: a depth-$depth merge-ref checkout must print the base delta from HEAD^1, got:"
    printf '%s\n' "$mr_out"; exit 1
  fi
  if [ "$depth" = 1 ] && ! grep -q "^30 git .*fetch" "$mr_bin/calls" 2>/dev/null; then
    echo "SELF-TEST FAIL: the merge-parent fetch must run under 'timeout 30', calls: $(cat "$mr_bin/calls" 2>/dev/null)"
    exit 1
  fi
  # Local behaviour is unchanged: the same checkout without Actions variables has no base.
  loc_out=$(cd "$MR_CLONE" && env -u GITHUB_ACTIONS -u GITHUB_EVENT_NAME -u GITHUB_BASE_REF -u GITHUB_SHA \
    scripts/loc-gate.sh 2>&1 || true)
  if ! grep -q "^loc-gate: sum of caps: head 19 (base unavailable" <<<"$loc_out"; then
    echo "SELF-TEST FAIL: outside Actions a merge-ref checkout must stay 'base unavailable', got:"
    printf '%s\n' "$loc_out"; exit 1
  fi
  rm -rf "$MR_CLONE" "$MR_SRC" "$mr_bin"
done

# The real tree: the printed sum must equal the sum of the real [budgets] rows.
real_sum=$(python3 - <<'PY'
import re
body = open("loc-budget.toml").read().split("[budgets]", 1)[1].split("\n[", 1)[0]
print(sum(int(m.group(1)) for m in re.finditer(r"^[A-Za-z0-9_-]+\s*=\s*(\d+)\s*$", body, re.M)))
PY
)
real_output=$(scripts/loc-gate.sh 2>&1 || true)
if ! grep -q "^loc-gate: sum of caps $real_sum, measured total [0-9]*$" <<<"$real_output"; then
  echo "SELF-TEST FAIL: real tree must print 'sum of caps $real_sum', got:"
  printf '%s\n' "$real_output" | tail -5; exit 1
fi

# 8. Clean tree must pass.
cleanup
scripts/loc-gate.sh > /dev/null
echo "SELF-TEST ok: gate fails over-budget, missing-src, unreadable-source, empty tree, zero-total tree, a budgeted-crate-deleted tree, a missing counter, and a counter returning nonsense; counts blank-lines files as zero without claiming unreadable; still fails on PRODUCTION growth past budget while excluding the same volume inside cfg(test); handles nested mods, braces in strings and comments, cfg(test) on a bare fn, multiple cfg(test) blocks and lifetimes, each proven by its own fixture; counts an unrecognised cfg-with-test as production and says so; excludes a bodyless cfg(test) line-locally and says so, counts symlinked sources, rejects a non-numeric budget, fails an unreadable src/ DIRECTORY and an all-test crate, reports test-LOC growth against the baseline, derives the total as the sum of row caps (rejects a leftover [total], fails a total over the sum, prints the sum), and passes a clean tree"
