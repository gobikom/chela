#!/usr/bin/env bash
# LOC gate: per-crate budgets + total + crate allowlist (loc-budget.toml).
# Exit 1 on any violation. Uses non-blank .rs line count (tokei-compatible approximation).
set -euo pipefail
cd "$(dirname "$0")/.."
FAIL=0
declare -A BUDGET
while IFS='=' read -r k v; do
  k=$(echo "$k" | tr -d ' "'); v=$(echo "$v" | tr -d ' ')
  [ -n "$k" ] && BUDGET[$k]=$v
done < <(sed -n '/^\[budgets\]/,/^\[/p' loc-budget.toml | grep '=')
TOTAL_MAX=$(grep -A2 '^\[total\]' loc-budget.toml | grep 'max' | tr -d ' ' | cut -d= -f2)

count_loc() { # $1 = crate dir
  find "$1/src" -name '*.rs' -not -path '*/tests/*' -not -path '*/benches/*' 2>/dev/null \
    -exec grep -c -v '^[[:space:]]*$' {} + 2>/dev/null | awk -F: '{s+=$NF} END {print s+0}' || true
}

TOTAL=0
for dir in crates/*/; do
  name=$(basename "$dir")
  if [ -z "${BUDGET[$name]:-}" ]; then
    echo "LOC-GATE FAIL: crate '$name' not in loc-budget.toml allowlist"; FAIL=1; continue
  fi
  loc=$(count_loc "$dir")
  TOTAL=$((TOTAL + loc))
  if [ "$loc" -gt "${BUDGET[$name]}" ]; then
    echo "LOC-GATE FAIL: $name = $loc LOC > budget ${BUDGET[$name]}"; FAIL=1
  else
    echo "LOC-GATE ok:   $name = $loc / ${BUDGET[$name]}"
  fi
done
if [ "$TOTAL" -gt "$TOTAL_MAX" ]; then
  echo "LOC-GATE FAIL: total = $TOTAL LOC > $TOTAL_MAX"; FAIL=1
else
  echo "LOC-GATE ok:   total = $TOTAL / $TOTAL_MAX"
fi
exit $FAIL
