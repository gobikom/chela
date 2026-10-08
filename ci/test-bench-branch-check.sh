#!/usr/bin/env bash
# Self-test for scripts/bench-branch-check.sh (Goodhart guard 3, rule B — chela#647).
# Pure data in a scratch dir: no git, no network, the working tree is never touched.
set -euo pipefail
cd "$(dirname "$0")/.."
GATE="$PWD/scripts/bench-branch-check.sh"
SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT
T=$'\t'

files() { # $@ = lines; writes the tsv and prints its path
  local f="$SCRATCH/files.$RANDOM.tsv"
  : > "$f"
  for line in "$@"; do printf '%s\n' "$line" >> "$f"; done
  printf '%s' "$f"
}
expect_ok() { # $1 = case, then gate args
  local name=$1; shift
  if ! out=$("$GATE" "$@" 2>&1); then
    echo "SELF-TEST FAIL [$name]: gate rejected a valid PR:"; printf '%s\n' "$out"; exit 1
  fi
}
expect_fail() { # $1 = case, $2 = message the rejection must carry, then gate args
  local name=$1 want=$2; shift 2
  if out=$("$GATE" "$@" 2>&1); then
    echo "SELF-TEST FAIL [$name]: gate accepted a PR it must reject:"; printf '%s\n' "$out"; exit 1
  fi
  # The rejection must come from THIS case's rule — not a usage error or another rule.
  if ! grep -qF -- "$want" <<<"$out"; then
    echo "SELF-TEST FAIL [$name]: rejected for the wrong reason (want '$want'):"; printf '%s\n' "$out"; exit 1
  fi
}

# 1. no bench/ from a feature branch: allowed.
expect_ok no-bench "$(files "crates/a.rs${T}" "README.md${T}")" 2 feat/x
# 2. bench/ from a bench/* branch: allowed.
expect_ok bench-branch "$(files "bench/verify/a.py${T}")" 1 bench/tune
# 3. bench/ from a feature branch: rejected.
expect_fail feature-branch "which is not bench/*" "$(files "bench/verify/a.py${T}" "README.md${T}")" 2 feat/sneaky
# 4. a rename OUT of bench/ counts (previous_filename column).
expect_fail rename-out "which is not bench/*" "$(files "tools/a.py${T}bench/verify/a.py")" 1 feat/move
# 5. incomplete list (count mismatch): rejected even with no bench/ visible.
expect_fail incomplete "the list is incomplete" "$(files "README.md${T}")" 2 feat/x
# 6. at/over the 3000-file listing cap: rejected even when the list is complete (3000 lines,
#    so only the cap rule — not the count check — can reject it).
CAPPED="$SCRATCH/capped.tsv"
seq -f "docs/f%g.md${T}" 1 3000 > "$CAPPED"
expect_fail cap "lists at most" "$CAPPED" 3000 feat/x
# 7. non-numeric or overflowing expected count: rejected.
expect_fail bad-count "is not a number" "$(files "README.md${T}")" "1; echo" feat/x
expect_fail overflow "is not a number" "$(files "README.md${T}")" 99999999999999999999 feat/x
# 8. missing or unreadable list: rejected, never read as "no files".
expect_fail missing-list "missing or unreadable" "$SCRATCH/nope.tsv" 0 feat/x
expect_fail dir-list "missing or unreadable" "$SCRATCH" 5 feat/x
# 9. branch names are DATA: metacharacters never make a non-bench branch look like bench/*,
#    and are never executed.
printf 'bench/x' > "$SCRATCH/x"
for evil in '$(<x)' '`cat x`' '$(cat x)' 'feat/$(echo bench/y)'; do
  (cd "$SCRATCH" && expect_fail "metachar $evil" "which is not bench/*" "$(files "bench/verify/a.py${T}")" 1 "$evil") || exit 1
done
rm -f "$SCRATCH/pwned"
"$GATE" "$(files "bench/verify/a.py${T}")" 1 "\$(touch $SCRATCH/pwned)" > /dev/null 2>&1 || true
if [ -e "$SCRATCH/pwned" ]; then
  echo "SELF-TEST FAIL: branch name was evaluated as code"; exit 1
fi

echo "SELF-TEST ok: bench-branch-check allows clean cases, rejects bench/ from non-bench branches (incl. renames out), fails closed on incomplete or capped file lists, and treats branch names as data"
