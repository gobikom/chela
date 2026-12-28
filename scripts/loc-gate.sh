#!/usr/bin/env bash
# LOC gate: per-crate budgets + total (sum of the row caps) + crate allowlist (loc-budget.toml).
# Exit 1 on any violation. Counts non-blank .rs lines OUTSIDE `#[cfg(test)]` items.
#
# WHY TESTS ARE NOT COUNTED (chela#40, decided by นุด 2026-07-26).
# The budget exists to stop scope creep back to a monolith (`docs/DESIGN.md` risks table), and
# every number in loc-budget.toml was sized from PRODUCTION projections (approved plan line
# 114). The gate counted production + in-src tests, which was 36% test code by the time it
# first bound — so it was enforcing numbers against a quantity they were never chosen for.
# Two perverse incentives followed, both found by the gate binding on real work rather than
# predicted: unit tests were pushed out of `src/` into `tests/`, where they cannot reach
# private items and therefore test less; and narrowing a doc comment that a security review had
# proven false COST budget, because the honest scoped claim needs more words than the confident
# wrong one. Budgets are unchanged — only the quantity being measured is.
#
# Excluded test LOC is REPORTED per crate, not silently dropped: production code hidden inside
# `#[cfg(test)]` is free under this rule and nothing detects it, so the number stays visible
# (chela#40 guard 3).
set -euo pipefail
# #164 round 2 (A-I1): python 3.11+ (CI) keeps the cwd and a script's own directory off
# sys.path, so a PR-planted json.py / yaml.py / re.py cannot replace a module the python in
# this file imports. Not -I: -I also drops PYTHONPATH, which the gate-dependency self-test uses to
# simulate a missing PyYAML, and the user site, where a local PyYAML may live.
export PYTHONSAFEPATH=1
cd "$(dirname "$0")/.."

# python3 is REQUIRED, and a missing one is a failure rather than a skip. The counter needs a
# real lexer — nesting block comments, raw-string delimiters, and `'{'` versus `&'a str` all
# defeat brace matching done with grep — and a gate that degrades to PASS on a missing
# dependency is the exact defect PR #20 review C1 removed from this file's neighbours.
if ! command -v python3 > /dev/null; then
  echo "LOC-GATE FAIL: python3 not found — scripts/loc-count.py cannot run, so nothing was measured"
  exit 2
fi
COUNTER=$(dirname "$0")/loc-count.py
if [ ! -r "$COUNTER" ]; then
  echo "LOC-GATE FAIL: $COUNTER is missing or unreadable — nothing was measured"
  exit 2
fi

# nullglob so an empty crates/ yields ZERO iterations instead of one iteration with the
# literal pattern `crates/*/`. The previous vacuity guard counted crates inside the loop it
# was guarding, so it incremented before it could ever test zero — dead code (review S1).
# A guard cannot live inside the thing it guards.
shopt -s nullglob

FAIL=0
UNCOUNTED=0
# EVERY value is validated as an integer here. `[ "$loc" -gt "$budget" ]` with a non-numeric
# budget errors, the `if` reads that as "not over budget", and the crate PASSES — so a typo, a
# quoted value, an inline `# comment` or `5_000` silently disables a budget while the output
# still looks ordinary. Reproduced at `chela = 900 / notanumber`, exit 0 (chela#45).
declare -A BUDGET
numeric_or_die() { # $1 = key, $2 = raw value, $3 = section
  # Bounded to nine digits: bash arithmetic is 64-bit and a longer literal compares as garbage
  # rather than erroring, which is the fail-open direction this check exists to remove.
  if [[ ! "$2" =~ ^[0-9]{1,9}$ ]]; then
    echo "LOC-GATE FAIL: [$3] $1 = '$2' is not an integer — a budget that cannot be compared"
    echo "               passes everything, so this is refused rather than skipped"
    exit 1
  fi
}
strip_value() { # drop an inline comment, surrounding quotes and whitespace
  local raw=${1%%#*}
  raw=${raw//\"/}
  printf '%s' "$raw" | tr -d ' \t'
}
# The total is DERIVED: the sum of every [budgets] row cap (proposal Option A, chela#12). A
# stored [total] duplicated that sum and was the one line every concurrent PR edited, so it is
# gone. A stale branch that reintroduces it is refused rather than silently ignored. Every
# header spelling TOML accepts for the same table is refused (`[ total ]`, an indented
# `[total]`, a quoted `["total"]`), not just the literal one.
if grep -Eq '^[[:space:]]*\[[[:space:]]*["'\'']?total["'\'']?[[:space:]]*\]' loc-budget.toml; then
  echo "LOC-GATE FAIL: [total] was removed; the total is the sum of row caps"
  echo "               (delete the [total] section from loc-budget.toml and bump only the crate row)"
  exit 1
fi
while IFS='=' read -r k v; do
  k=$(echo "$k" | tr -d ' "'); v=$(strip_value "$v")
  [ -n "$k" ] || continue
  if [ "$k" = max ]; then
    # What a bad merge leaves behind when the [total] header is dropped but its `max =` line is
    # kept: it would otherwise be read as a crate named "max" and reported as a missing directory.
    echo "LOC-GATE FAIL: a 'max =' line in [budgets] — max and [total] no longer exist;"
    echo "               the total is derived as the sum of row caps (delete the stray max line)"
    exit 1
  fi
  if [ -n "${BUDGET[$k]+set}" ]; then
    # An associative array overwrites silently, so the last duplicate row would win and the
    # earlier cap would vanish from the sum without a trace.
    echo "LOC-GATE FAIL: crate '$k' has more than one row in [budgets] — one cap per crate"
    exit 1
  fi
  numeric_or_die "$k" "$v" budgets
  BUDGET[$k]=$v
done < <(sed -n '/^\[budgets\]/,/^\[/p' loc-budget.toml | grep '=')
if [ "${#BUDGET[@]}" -eq 0 ]; then
  echo "LOC-GATE FAIL: no budgets parsed from loc-budget.toml — nothing could be enforced"
  exit 1
fi
# Per-PR cap raises (chela#43). A PR that raises a crate cap adds its OWN file under
# loc-budget.d/ instead of editing the shared row, so two open PRs never touch the same line.
# Format: loc-budget.d/<NNN>-<slug>.toml holding at least one comment line, then `[budgets]`,
# then `crate = N` rows. Each N is a non-negative DELTA added to that crate's base row; lowering
# a cap stays an edit of the base file. Effective cap = base row + every fragment row for it.
# Fail closed: anything this parser does not recognise fails the gate, so a malformed fragment
# can only refuse a PR, never raise a cap silently or hide a crate. One validator serves the
# worktree and the merge-base so the two cannot drift.
# Character classes are spelled out, not written as ranges: a range such as [0-9] or [a-z] means
# whatever the active locale's collation says, and must not admit other scripts' digits or letters.
FRAG_DIG=0123456789
FRAG_LOW=abcdefghijklmnopqrstuvwxyz
FRAG_UPP=ABCDEFGHIJKLMNOPQRSTUVWXYZ
FRAG_NAME_RE="^[${FRAG_DIG}]+-[${FRAG_LOW}${FRAG_DIG}][${FRAG_LOW}${FRAG_DIG}-]*\\.toml\$"
FRAG_KEY_RE="[${FRAG_UPP}${FRAG_LOW}${FRAG_DIG}_-]+"
# Space and tab only: [[:space:]] would also accept a carriage return and leave it in the value.
WS=$' \t'
FRAG_ROWS=()    # "crate delta" lines of the last frag_check
FRAG_REASON=""  # why the last frag_check failed
frag_name_ok() { # $1 = file name without its directory
  [[ "$1" =~ $FRAG_NAME_RE ]]
}
frag_check() { # $1 = path of a regular file; fills FRAG_ROWS, or sets FRAG_REASON and returns 1
  local f=$1 line key val comments=0 inhdr=0
  local -A seen=()
  FRAG_ROWS=(); FRAG_REASON=""
  # NUL bytes are dropped by `read`, so the text checked would differ from the bytes on disk.
  if [ "$(LC_ALL=C tr -d '\0' < "$f" | wc -c)" -ne "$(wc -c < "$f")" ]; then
    FRAG_REASON="contains a NUL byte"; return 1
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ "$line" =~ ^[${WS}]*$ ]]; then continue; fi
    if [[ "$line" =~ ^[${WS}]*# ]]; then
      if [[ "$line" == *=* || "$line" == *\[* ]]; then
        FRAG_REASON="a comment contains '=' or '[' (it would be read as a row or header)"; return 1
      fi
      comments=$((comments + 1)); continue
    fi
    if [[ "$line" =~ ^\[budgets\][${WS}]*$ ]]; then
      if [ "$inhdr" -eq 1 ]; then FRAG_REASON="more than one [budgets] header"; return 1; fi
      inhdr=1; continue
    fi
    if [[ "$line" =~ ^${FRAG_KEY_RE}[${WS}]*=[${WS}]*[${FRAG_DIG}]{1,9}[${WS}]*$ ]]; then
      if [ "$inhdr" -ne 1 ]; then FRAG_REASON="a row before the [budgets] header"; return 1; fi
      key=${line%%=*}; val=${line#*=}
      key=$(printf '%s' "$key" | tr -d ' \t'); val=$(printf '%s' "$val" | tr -d ' \t')
      if [ "$key" = max ] || [ "$key" = total ]; then
        FRAG_REASON="'$key' is not a crate (max and [total] no longer exist)"; return 1
      fi
      if [ -n "${seen[$key]+set}" ]; then
        FRAG_REASON="crate '$key' has more than one row in this fragment"; return 1
      fi
      seen[$key]=1; FRAG_ROWS+=("$key $val"); continue
    fi
    FRAG_REASON="unrecognised line (only comments, one [budgets] header and 'crate = N' rows are allowed)"
    return 1
  done < "$f"
  if [ "$comments" -eq 0 ]; then FRAG_REASON="no comment line (state the issue, reason and measured LOC)"; return 1; fi
  if [ "${#FRAG_ROWS[@]}" -eq 0 ]; then FRAG_REASON="no rows"; return 1; fi
  return 0
}
FRAG_NOTES=()  # one printable line per applied fragment row
load_fragments() { # adds every loc-budget.d/*.toml delta into BUDGET; exits 1 on any problem
  [ -e loc-budget.d ] || [ -L loc-budget.d ] || return 0
  if [ -L loc-budget.d ] || [ ! -d loc-budget.d ]; then
    echo "LOC-GATE FAIL: loc-budget.d exists but is not a plain directory"; exit 1
  fi
  local path name row k v
  while IFS= read -r -d '' path; do
    name=${path#loc-budget.d/}
    if [ -L "$path" ]; then echo "LOC-GATE FAIL: loc-budget.d/$name is a symlink"; exit 1; fi
    if [ -d "$path" ]; then echo "LOC-GATE FAIL: loc-budget.d/$name is a subdirectory"; exit 1; fi
    if [ ! -f "$path" ]; then echo "LOC-GATE FAIL: loc-budget.d/$name is not a regular file"; exit 1; fi
    if ! frag_name_ok "$name"; then
      echo "LOC-GATE FAIL: loc-budget.d/$name does not match <NNN>-<slug>.toml"; exit 1
    fi
    if ! frag_check "$path"; then
      echo "LOC-GATE FAIL: loc-budget.d/$name: $FRAG_REASON"; exit 1
    fi
    for row in "${FRAG_ROWS[@]}"; do
      k=${row% *}; v=${row#* }
      if [ -z "${BUDGET[$k]+set}" ]; then
        echo "LOC-GATE FAIL: loc-budget.d/$name: crate '$k' has no row in loc-budget.toml (a new crate adds a base row)"
        exit 1
      fi
      # 10# so a leading zero (010) is read as decimal ten, never as octal eight.
      BUDGET[$k]=$((10#${BUDGET[$k]} + 10#$v))
      FRAG_NOTES+=("loc-gate: fragment $name: $k +$v")
    done
  done < <(LC_ALL=C find loc-budget.d -mindepth 1 -maxdepth 1 -print0 | LC_ALL=C sort -z)
}
load_fragments

# chela#283: a hosted pull_request run checks out only refs/pull/N/merge at depth 1, so no
# origin/<base> ref exists, yet HEAD^1 of that merge commit is the base. Prints "HEAD^1" when this
# is such a run (mirrors merge_diff in ci-selftest-scope.sh) and the parent can be had, else
# nothing. Best effort: a failed fetch leaves "base unavailable"; it never changes pass or fail.
merge_parent_ref() {
  local sha parents
  [ "${GITHUB_ACTIONS:-}" = true ] && [ "${GITHUB_EVENT_NAME:-}" = pull_request ] || return 0
  sha=$(git rev-parse HEAD 2>/dev/null) || return 0
  [ -n "${GITHUB_SHA:-}" ] && [ "$sha" = "$GITHUB_SHA" ] || return 0
  parents=$(git cat-file commit HEAD 2>/dev/null | awk '/^$/ {exit} /^parent / {n++} END {print n+0}') || return 0
  [ "$parents" = 2 ] || return 0
  if ! git cat-file -e 'HEAD^1^{commit}' 2>/dev/null; then
    # Hard 30 s bound where `timeout` exists (a stalled connect or DNS is not covered by the
    # http.lowSpeed* limits); macOS has none, and only runs outside Actions, which never get here.
    local bound=()
    if command -v timeout > /dev/null 2>&1; then bound=(timeout 30); fi
    GIT_TERMINAL_PROMPT=0 ${bound[@]+"${bound[@]}"} git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=20 \
      fetch --no-tags --quiet --depth=2 origin "$sha" > /dev/null 2>&1 || true
  fi
  if git cat-file -e 'HEAD^1^{commit}' 2>/dev/null; then echo 'HEAD^1'; fi
  return 0
}
# Prints the "sum of caps: base B -> head H (+D)" line. Base = merge-base of HEAD and the first
# resolvable ref of: $LOC_GATE_BASE_REF, origin/$GITHUB_BASE_REF, the PR merge commit's first
# parent, origin/main. Always prints one line and returns 0; the caller must treat it as display
# only.
base_delta_line() { # $1 = head sum
  local head=$1 ref="" cand mb body base=0 line k v n=0
  for cand in "${LOC_GATE_BASE_REF:-}" "${GITHUB_BASE_REF:+origin/$GITHUB_BASE_REF}" @merge-parent origin/main; do
    [ -n "$cand" ] || continue
    [ "$cand" != @merge-parent ] || cand=$(merge_parent_ref)
    [ -n "$cand" ] || continue
    if git rev-parse --verify --quiet "$cand^{commit}" > /dev/null 2>&1; then ref=$cand; break; fi
  done
  if [ -z "$ref" ]; then
    echo "loc-gate: sum of caps: head $head (base unavailable: no base ref found, shallow checkout?)"; return 0
  fi
  mb=$(git merge-base HEAD "$ref" 2>/dev/null) || mb=""
  if [ -z "$mb" ]; then
    echo "loc-gate: sum of caps: head $head (base unavailable: no merge-base with $ref)"; return 0
  fi
  body=$(git show "$mb:loc-budget.toml" 2>/dev/null) || body=""
  if [ -z "$body" ]; then
    echo "loc-gate: sum of caps: head $head (base unavailable: no loc-budget.toml at $ref)"; return 0
  fi
  local -A mbrow=()
  while IFS= read -r line; do
    k=${line%%=*}; v=${line#*=}; k=$(echo "$k" | tr -d ' "'); v=$(strip_value "$v")
    [ -n "$k" ] || continue
    if [[ ! "$v" =~ ^[0-9]{1,9}$ ]]; then
      echo "loc-gate: sum of caps: head $head (base unavailable: unparseable row '$k' at $ref)"; return 0
    fi
    mbrow[$k]=$(( 10#${mbrow[$k]:-0} + 10#$v )); base=$((base + v)); n=$((n + 1))
  done < <(printf '%s\n' "$body" | sed -n '/^\[budgets\]/,/^\[/p' | grep '=' || true)
  if [ "$n" -eq 0 ]; then
    echo "loc-gate: sum of caps: head $head (base unavailable: no rows at $ref)"; return 0
  fi
  # The merge-base's fragments count too, read through the same validator as the worktree's. A
  # fragment that is not a plain file, or does not validate, makes the base unavailable (display
  # only), never a guess.
  local mode type sha path tmp lst row
  tmp=$(mktemp "${TMPDIR:-/tmp}/locgate-mb.XXXXXX") || {
    echo "loc-gate: sum of caps: head $head (base unavailable: no scratch file)"; return 0; }
  lst="$tmp.ls"
  # Plain (not -z) output, read from a file: git quotes a path with a newline or other odd byte
  # in double quotes, which the name check below then refuses.
  git ls-tree "$mb" loc-budget.d/ > "$lst" 2>/dev/null || : > "$lst"
  while IFS= read -r line; do
    mode=${line%% *}; line=${line#* }; type=${line%% *}; line=${line#* }; sha=${line%%$'\t'*}; path=${line#*$'\t'}
    if [ "$type" != blob ] || { [ "$mode" != 100644 ] && [ "$mode" != 100755 ]; } \
       || ! frag_name_ok "${path#loc-budget.d/}"; then
      rm -f "$tmp" "$lst"; echo "loc-gate: sum of caps: head $head (base unavailable: bad fragment '$path' at $ref)"; return 0
    fi
    if ! git cat-file blob "$sha" > "$tmp" 2>/dev/null || ! frag_check "$tmp"; then
      rm -f "$tmp" "$lst"; echo "loc-gate: sum of caps: head $head (base unavailable: invalid fragment '$path' at $ref)"; return 0
    fi
    for row in "${FRAG_ROWS[@]}"; do
      k=${row% *}; v=${row#* }
      if [ -z "${mbrow[$k]+set}" ]; then
        rm -f "$tmp" "$lst"; echo "loc-gate: sum of caps: head $head (base unavailable: fragment '$path' names unknown crate at $ref)"; return 0
      fi
      base=$((base + 10#$v))
    done
  done < "$lst"
  rm -f "$tmp" "$lst"
  local d=$((head - base)) sign=+
  [ "$d" -ge 0 ] || { sign=-; d=$((-d)); }
  echo "loc-gate: sum of caps: base $base -> head $head ($sign$d)"
}

TOTAL_MAX=0
for k in "${!BUDGET[@]}"; do
  TOTAL_MAX=$((TOTAL_MAX + BUDGET[$k]))
done

# Recorded test LOC per crate. Excluded test code is not budgeted — that would be Option B,
# which chela#40 declined because nobody has sized a second number — so growth is REPORTED
# against this baseline rather than enforced. The point is that production code laundered into
# `#[cfg(test)]` shows up as a jump here instead of as silence. Update with the printed figures
# when a change legitimately adds tests.
declare -A TEST_BASELINE
while IFS='=' read -r k v; do
  k=$(echo "$k" | tr -d ' "'); v=$(strip_value "$v")
  [ -n "$k" ] || continue
  if [ -n "${TEST_BASELINE[$k]+set}" ]; then
    # As in [budgets]: the last duplicate would win, so a second row could hide the growth.
    echo "LOC-GATE FAIL: crate '$k' has more than one row in [test_loc_baseline] — one baseline per crate"
    exit 1
  fi
  numeric_or_die "$k" "$v" test_loc_baseline
  TEST_BASELINE[$k]=$v
done < <(sed -n '/^\[test_loc_baseline\]/,/^\[/p' loc-budget.toml | grep '=' || true)

count_loc() { # $1 = crate dir; prints "<production> <test>", returns 1 if a file cannot be read
  local dir=${1%/}          # strip the glob's trailing slash, or paths render as "x//src"
  local file counted
  local -a files=()

  # THE DIRECTORY ITSELF MUST BE LISTABLE. `mapfile < <(find …)` reports MAPFILE's status, not
  # find's, so an unreadable src/ made find fail, the array come back empty, and the crate score
  # 0 and PASS — the degrade-to-PASS outcome the guards forbid, reached through the new
  # empty-files shortcut (PR #43 review). Reading a directory needs both -r and -x.
  if [ ! -r "$dir/src" ] || [ ! -x "$dir/src" ]; then
    echo "  reason: $dir/src is not readable and listable (needs -r and -x)" >&2
    return 1
  fi
  # `-xtype f` resolves symlinks: cargo compiles a symlinked module and `-type f` skipped it,
  # so a 900-line file could be laundered out of the budget with no signal at all (chela#44).
  # The `*/tests/*` and `*/benches/*` filters are gone from UNDER src/ — cargo excludes neither,
  # so they only ever hid compiled code. The gate's own `crates/<name>/tests/` remains outside
  # src/ and therefore outside this find by construction.
  # `-L` so symlinked DIRECTORIES are descended, not just symlinked files resolved. cargo
  # compiles through both; `find` without -L descends neither, which hid 800 lines behind
  # `src/sub -> ../outside` with the gate printing ok (chela#44, third shape of that class).
  # A symlink LOOP makes find exit non-zero under -L, which fails the crate — fail-closed.
  local found
  found=$(find -L "$dir/src" -name '*.rs' -type f) || {
    echo "  reason: find failed under $dir/src — a symlink loop or an unreadable subdirectory" >&2
    return 1
  }
  # A broken symlink is skipped by -L rather than counted. cargo would not compile it either,
  # but silence about a dangling module is how a file goes missing unnoticed.
  local dangling
  dangling=$(find "$dir/src" -name '*.rs' -xtype l 2>/dev/null || true)
  if [ -n "$dangling" ]; then
    echo "  note: broken symlink(s) under $dir/src, not counted:" >&2
    printf '    %s\n' "$dangling" >&2
  fi
  if [ -n "$found" ]; then
    mapfile -t files <<< "$found"
  fi

  # Readability is checked explicitly rather than inferred from an exit code: the counter
  # reports its own failures, but an unreadable file must fail the CRATE, not be skipped.
  for file in "${files[@]}"; do
    [ -n "$file" ] || continue
    if [ ! -r "$file" ]; then
      echo "  reason: $file is not readable" >&2
      return 1
    fi
  done

  # No .rs files is a legitimate zero (chela-policy and chela-rpc are near-empty stubs), and
  # the post-loop aggregate guard is what catches a tree where EVERYTHING measured zero.
  if [ "${#files[@]}" -eq 0 ]; then
    printf '0 0\n'
    return 0
  fi

  # Bounded: the counter is a lexer over untrusted-shaped input, and a pathological file must
  # fail the crate rather than hang the job. `timeout` returns 124, which is a non-zero exit
  # like any other here.
  local status=0
  counted=$(timeout 120 python3 "$COUNTER" "${files[@]}") || status=$?
  if [ "$status" -eq 124 ]; then
    echo "  reason: the counter TIMED OUT after 120s" >&2
    return 1
  elif [ "$status" -ne 0 ]; then
    echo "  reason: the counter refused to count this crate (see its message above)" >&2
    return 1
  fi
  if [[ ! "$counted" =~ ^[0-9]{1,18}\ [0-9]{1,18}$ ]]; then
    echo "  reason: the counter returned malformed output: '$counted'" >&2
    return 1
  fi
  printf '%s\n' "$counted"
}

TOTAL=0
TOTAL_TEST=0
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
  if ! counted=$(count_loc "$dir"); then
    echo "LOC-GATE FAIL: crate '$name' could not be counted (unreadable source under ${dir%/}/src)"
    FAIL=1; UNCOUNTED=1; continue
  fi
  loc=${counted% *}
  test_loc=${counted#* }
  TOTAL=$((TOTAL + loc))
  TOTAL_TEST=$((TOTAL_TEST + test_loc))
  # A crate whose .rs files hold ONLY test code is the laundering shape, not a stub: a stub
  # has no content at all and scores 0/0, which stays legitimate (chela-policy, chela-rpc).
  #
  # STATED HONESTLY: this tests for at least one non-blank line OUTSIDE a cfg(test) span. A
  # single comment satisfies it, so it catches the careless case and not a determined one. A
  # ratio would be a second budget nobody has sized, which chela#40 declined.
  if [ "$loc" -eq 0 ] && [ "$test_loc" -gt 0 ]; then
    echo "LOC-GATE FAIL: $name has $test_loc test LOC and NO production code — every line is"
    echo "               inside #[cfg(test)], which is how production code becomes free"
    FAIL=1
  fi
  baseline=${TEST_BASELINE[$name]:-}
  if [ -z "$baseline" ]; then
    delta=", no test baseline recorded"
  elif [ "$test_loc" -gt "$baseline" ]; then
    delta=", test LOC +$((test_loc - baseline)) vs baseline $baseline — verify it is tests"
  elif [ "$test_loc" -lt "$baseline" ]; then
    delta=", test LOC -$((baseline - test_loc)) vs baseline $baseline"
  else
    delta=""
  fi
  if [ "$loc" -gt "${BUDGET[$name]}" ]; then
    echo "LOC-GATE FAIL: $name = $loc LOC > budget ${BUDGET[$name]} (excluded $test_loc test LOC$delta)"; FAIL=1
  else
    echo "LOC-GATE ok:   $name = $loc / ${BUDGET[$name]} (excluded $test_loc test LOC$delta)"
  fi
done
# Second vacuity check: even with crate directories present, a total of 0 across all of
# them means nothing was actually measured. Reported as a failure rather than as an "ok"
# total, which is what the old dead guard was supposed to prevent.
if [ "$CRATES_SEEN" -eq 0 ] || [ "$TOTAL" -eq 0 ]; then
  echo "LOC-GATE FAIL: measured $CRATES_SEEN crate(s) totalling 0 LOC — nothing was counted"
  exit 1
fi
if [ "${#FRAG_NOTES[@]}" -gt 0 ]; then
  printf '%s\n' "${FRAG_NOTES[@]}"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then printf '%s\n' "${FRAG_NOTES[@]}" >> "$GITHUB_STEP_SUMMARY" || true; fi
fi
SUM_LINE="loc-gate: sum of caps $TOTAL_MAX, measured total $TOTAL"
echo "$SUM_LINE"
# INFORMATION ONLY: the base -> head change in the sum of caps, which is the number the removed
# `max =` diff line used to show the Merger (envelope_raise is measured on it). Nothing below
# reads it, it cannot turn a failure into a pass, and an unresolvable base is a note, not a failure.
DELTA_LINE=$(base_delta_line "$TOTAL_MAX" 2>/dev/null) || DELTA_LINE="loc-gate: sum of caps: head $TOTAL_MAX (base unavailable)"
echo "$DELTA_LINE"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  { echo "$SUM_LINE"; echo "$DELTA_LINE"; } >> "$GITHUB_STEP_SUMMARY" || true
fi
if [ "$UNCOUNTED" -ne 0 ]; then
  # Printing an "ok" total here would be the gate lying in the safe direction: the sum is
  # missing at least one crate, so it understates the real figure by an unknown amount.
  echo "LOC-GATE FAIL: total not evaluated — $TOTAL excludes crates that could not be counted"
  FAIL=1
elif [ "$TOTAL" -gt "$TOTAL_MAX" ]; then
  echo "LOC-GATE FAIL: total = $TOTAL LOC > $TOTAL_MAX"; FAIL=1
else
  echo "LOC-GATE ok:   total = $TOTAL / $TOTAL_MAX (excluded $TOTAL_TEST test LOC)"
fi
exit $FAIL
