#!/usr/bin/env bash
# LOC gate: per-crate budgets + total + crate allowlist (loc-budget.toml).
# Exit 1 on any violation. Uses non-blank .rs line count (tokei-compatible approximation).
set -euo pipefail
cd "$(dirname "$0")/.."

# nullglob so an empty crates/ yields ZERO iterations instead of one iteration with the
# literal pattern `crates/*/`. The previous vacuity guard counted crates inside the loop it
# was guarding, so it incremented before it could ever test zero — dead code (review S1).
# A guard cannot live inside the thing it guards.
shopt -s nullglob

FAIL=0
UNCOUNTED=0
declare -A BUDGET
while IFS='=' read -r k v; do
  k=$(echo "$k" | tr -d ' "'); v=$(echo "$v" | tr -d ' ')
  [ -n "$k" ] && BUDGET[$k]=$v
done < <(sed -n '/^\[budgets\]/,/^\[/p' loc-budget.toml | grep '=')
TOTAL_MAX=$(grep -A2 '^\[total\]' loc-budget.toml | grep 'max' | tr -d ' ' | cut -d= -f2)

count_loc() { # $1 = crate dir; prints LOC on success, returns 1 if a file cannot be read
  local dir=${1%/}          # strip the glob's trailing slash, or paths render as "x//src"
  local file lines total=0
  local -a files=()

  # find failing is a real error (src/ vanished mid-run, permissions on the directory).
  mapfile -t files < <(find "$dir/src" -name '*.rs' -not -path '*/tests/*' \
                       -not -path '*/benches/*' -type f) || return 1

  for file in "${files[@]}"; do
    [ -n "$file" ] || continue
    # Readability is checked explicitly rather than inferred from an exit code.
    [ -r "$file" ] || return 1
    # `grep -c -v` exits 1 when NOTHING matches, which for this pattern means "the file has
    # no non-blank lines" — a legitimate zero, not a failure. Inferring "unreadable" from
    # that exit code made the gate reject a blank placeholder module and blame the
    # filesystem for it. A real grep error prints nothing on stdout, which the numeric
    # check below catches.
    lines=$(grep -c -v '^[[:space:]]*$' "$file" 2>/dev/null || true)
    [[ "$lines" =~ ^[0-9]+$ ]] || return 1
    total=$((total + lines))
  done

  printf '%s\n' "$total"
}

TOTAL=0
CRATES_SEEN=0

# Checked BEFORE the loop, so it cannot be satisfied by the loop's own bookkeeping.
CRATE_DIRS=(crates/*/)
if [ "${#CRATE_DIRS[@]}" -eq 0 ]; then
  echo "LOC-GATE FAIL: no crates found under crates/ — nothing was measured"
  exit 1
fi

# C1: the loop below enumerates what EXISTS. That direction alone cannot notice a budgeted
# crate that has VANISHED — deleting crates/chela-policy left every remaining crate ok and a
# total of 7960, exit 0. A vacuity guard asks "did I measure zero?"; it never asks "did I
# measure everything I was declared to measure?", and incompleteness is the failure that
# looks exactly like success. So the declared set is checked first, independently.
for declared in "${!BUDGET[@]}"; do
  if [ ! -d "crates/$declared" ]; then
    echo "LOC-GATE FAIL: crate '$declared' has a budget in loc-budget.toml but no directory under crates/"
    FAIL=1
  fi
done

for dir in "${CRATE_DIRS[@]}"; do
  name=$(basename "$dir")
  CRATES_SEEN=$((CRATES_SEEN + 1))
  if [ -z "${BUDGET[$name]:-}" ]; then
    echo "LOC-GATE FAIL: crate '$name' not in loc-budget.toml allowlist"; FAIL=1; continue
  fi
  if [ ! -d "$dir/src" ]; then
    echo "LOC-GATE FAIL: crate '$name' has no src/ directory (a missing path must not read as 0 LOC)"; FAIL=1; continue
  fi
  # Counting inside an `if` keeps `set -e` from aborting the whole run on one unreadable
  # file. Aborting mid-loop would skip every remaining crate AND the total check, so a
  # single permission error could mask a second, real budget breach.
  if ! loc=$(count_loc "$dir" 2>/dev/null); then
    echo "LOC-GATE FAIL: crate '$name' could not be counted (unreadable source under ${dir%/}/src)"
    FAIL=1; UNCOUNTED=1; continue
  fi
  TOTAL=$((TOTAL + loc))
  if [ "$loc" -gt "${BUDGET[$name]}" ]; then
    echo "LOC-GATE FAIL: $name = $loc LOC > budget ${BUDGET[$name]}"; FAIL=1
  else
    echo "LOC-GATE ok:   $name = $loc / ${BUDGET[$name]}"
  fi
done
# Second vacuity check: even with crate directories present, a total of 0 across all of
# them means nothing was actually measured. Reported as a failure rather than as an "ok"
# total, which is what the old dead guard was supposed to prevent.
if [ "$CRATES_SEEN" -eq 0 ] || [ "$TOTAL" -eq 0 ]; then
  echo "LOC-GATE FAIL: measured $CRATES_SEEN crate(s) totalling 0 LOC — nothing was counted"
  exit 1
fi
if [ "$UNCOUNTED" -ne 0 ]; then
  # Printing an "ok" total here would be the gate lying in the safe direction: the sum is
  # missing at least one crate, so it understates the real figure by an unknown amount.
  echo "LOC-GATE FAIL: total not evaluated — $TOTAL excludes crates that could not be counted"
  FAIL=1
elif [ "$TOTAL" -gt "$TOTAL_MAX" ]; then
  echo "LOC-GATE FAIL: total = $TOTAL LOC > $TOTAL_MAX"; FAIL=1
else
  echo "LOC-GATE ok:   total = $TOTAL / $TOTAL_MAX"
fi
exit $FAIL
