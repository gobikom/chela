#!/usr/bin/env bash
# Vendor governance audit (AC1/AC2 instrument).
#
# Five independent checks:
#   1. PRISTINE  — every file under vendor/<upstream>-<sha>/ still matches the blob SHA
#                  recorded in that snapshot's BLOBS.sha, and nothing sits in the snapshot
#                  unrecorded. Always enforced, upstream repo or not. When the upstream
#                  repo IS present, BLOBS.sha is itself re-verified against the pin.
#   2. MAPPED    — every .rs under crates/*/src is accounted for in vendor/MANIFEST.md:
#                  either it has a per-file mapping row, or it is listed as written fresh.
#   3. DEST      — every mapping row's destination path exists (no rows for files that
#                  were moved or deleted without updating the manifest).
#   4. COPY      — every mapping row whose Treatment is COPY is byte-identical to its
#                  recorded upstream source under the vendored snapshot. A COPY row is a
#                  mechanically checkable claim; chela#39 found one that had been false and
#                  unnoticed since M2 because nothing compared the bytes.
#   5. VERDICTS  — every support module named in the plan's support/stub map has a verdict
#                  recorded in PATCHES.md, and every modified vendored file has a dated
#                  PATCHES entry. No dated entry of the base may disappear while its file stays
#                  (#164).
#
# Exit 1 on any violation.
#
# NOTE: pipefail is on, and `grep -q` exits on its first match — so `producer | grep -q`
# reports the producer's SIGPIPE (141) as a pipeline failure even when the match
# succeeded. That made this gate flake. Use `grep -q PATTERN <<<"$var"` instead of piping.
set -uo pipefail
cd "$(dirname "$0")/.."

MANIFEST=vendor/MANIFEST.md
PATCHES=PATCHES.md
CLAW_SHA=6b5331576e8f2d2246205cc6587e22e3ea2fbd8e
CLAW_REPO="${CLAW_CODE_REPO:-$HOME/repos/agents/claw-code}"
VENDOR_DIR=vendor/claw-code-f77886a
FAIL=0
# chela#362 fix r1: names (comma list: `claw-code`, `thclaws`) whose upstream repo MUST be present.
# CI sets it for the upstreams it can fetch (scripts/ci-fetch-upstreams.sh), so an absent
# upstream fails closed there instead of being a log note. Honoured only inside GitHub Actions
# (GITHUB_ACTIONS=true): a local run (tools/local-gates.sh runs the same step) on a machine
# without the clones keeps the note, as before.
REQUIRE_UPSTREAM=","
[ "${GITHUB_ACTIONS:-}" = true ] && REQUIRE_UPSTREAM=",${VENDOR_AUDIT_REQUIRE_UPSTREAM:-},"
require_upstream() { case "$REQUIRE_UPSTREAM" in *",$1,"*) return 0 ;; *) return 1 ;; esac; }

fail() { echo "VENDOR-AUDIT FAIL: $*"; FAIL=1; }
ok()   { echo "VENDOR-AUDIT ok:   $*"; }

for required in "$MANIFEST" "$PATCHES" NOTICE vendor/LICENSE-MIT-clawcode; do
  [ -f "$required" ] || fail "missing required governance file: $required"
done

# ------------------------------------------------------------ 0. PATCHES LOG
# chela#419 (refs #43): a new PATCHES row is a per-PR fragment `patches.d/<NNN>-<slug>.md`, not an
# append to the end of PATCHES.md's table, so two open PRs never touch the same line. PATCHES.md
# keeps its history. Every check below reads ONE log: PATCHES.md followed by every fragment in
# sorted order (PATCHES_LOG), so no reader can see fewer rows than a single file would give.
# A fragment is exactly one table row `| YYYY-MM-DD | file | change | why |` and nothing else.
# Fail closed: a fragment this check does not recognise fails the audit and is NOT added to the
# log, so a malformed one can only refuse a PR, never supply a verdict or a dated entry.
# Character classes are spelled out (no [0-9] / [a-z] ranges): a range means whatever the active
# locale's collation says.
P_DIG=0123456789
P_LOW=abcdefghijklmnopqrstuvwxyz
P_CELL="[^| ]([^|]*[^| ])?"  # one cell: never empty, never whitespace-only, no inner '|'
# chela#164 c4.3 / 430.6: bounded input. The number is at most P_MAX_DIGITS digits, so
# `$((10#...))` can never overflow; a fragment is at most P_MAX_BYTES bytes (the longest real row,
# legacy rows included, is under 2 KiB) and patches.d/ holds at most P_MAX_FRAGS entries. Anything
# over a cap fails the audit with the cap named; nothing past the count cap is read at all.
P_MAX_DIGITS=6
P_MAX_BYTES=4096
P_MAX_FRAGS=1000
P_NAME_RE="^[${P_DIG}]{1,${P_MAX_DIGITS}}-[${P_LOW}${P_DIG}][${P_LOW}${P_DIG}-]*\\.md\$"
P_ROW_RE="^\\| 20[${P_DIG}]{2}-(0[1-9]|1[012])-(0[1-9]|[12][${P_DIG}]|3[01]) \\| ${P_CELL} \\| ${P_CELL} \\| ${P_CELL} \\|\$"
PATCHES_DIR=patches.d
PATCHES_LOG=""  # PATCHES.md only (legacy rows; read by exact cells since chela#164 c4.2)
PATCHES_FRAG_ROWS=""   # newline list: the row of every valid fragment (read by the record check, #164)
PATCHES_FRAG_PATHS=""  # newline list: the plain (non-removed:) file-cell tokens of every valid fragment
[ -f "$PATCHES" ] && PATCHES_LOG=$(cat "$PATCHES")
# Day number of a proleptic Gregorian date (plain bash arithmetic: no GNU/BSD `date` arithmetic).
p_day_number() { # $1 year, $2 month, $3 day
  local a=$(((14 - $2) / 12)); local y=$(($1 + 4800 - a)) m=$(($2 + 12 * a - 3))
  echo $(($3 + (153 * m + 2) / 5 + 365 * y + y / 4 - y / 100 + y / 400 - 32045))
}
# chela#164 430.4: a fragment may not be dated after today. Today is the runner clock in UTC,
# read once. One day of skew is allowed, so a writer east of UTC (chela is written from UTC+7)
# may date a row by the local calendar before UTC has reached that day. There is deliberately no
# override variable; ci/test-vendor-audit.sh fakes the clock with a `date` stub on PATH. That is
# not a trust boundary: this audit trusts its runner environment (PATH, `date`, `head`, `base64`,
# bash itself and the checkout). In CI a PR's build.rs or proc-macro runs earlier in the same job
# (cargo clippy/test) and can plant a stub in a PATH directory the runner user can write, or
# rewrite the checkout, before this step runs. Tracked on chela#164.
P_TODAY=$(date -u +%Y-%m-%d 2>/dev/null || true)
P_LATEST_DAY=""
if [[ "$P_TODAY" =~ ^20[${P_DIG}]{2}-(0[1-9]|1[012])-(0[1-9]|[12][${P_DIG}]|3[01])$ ]]; then
  P_LATEST_DAY=$(( $(p_day_number $((10#${P_TODAY:0:4})) $((10#${P_TODAY:5:2})) $((10#${P_TODAY:8:2}))) + 1 ))
fi
P_WHY=""   # reason set by patches_frag_check when it returns 1
P_LINE=""  # the one row of the fragment, set by patches_frag_check when it returns 0
# chela#164 430.7: each fragment is read from disk ONCE, by the loader (bounded `head -c`,
# base64 so a NUL byte survives into memory); this check and the merge below both work on that
# same in-memory copy, so the bytes validated are the bytes merged.
patches_frag_check() { # $1 = base64 of the fragment's bytes (at most P_MAX_BYTES + 1 of them)
  local b64=$1 text n tok y m d dim size pad
  # Size from the base64 text itself (pure arithmetic, no decode): 4 chars per 3 bytes, less padding.
  b64=${b64//$'\n'/}; pad=${b64##*[!=]}; size=$(( ${#b64} * 3 / 4 - ${#pad} ))
  if [ "$size" -gt "$P_MAX_BYTES" ]; then P_WHY="is larger than $P_MAX_BYTES bytes"; return 1; fi
  # NUL bytes are dropped by command substitution, so the text checked would differ from the bytes.
  # One pass strips NUL and every other control byte except the newline; a shortfall is a refusal.
  if [ "$(printf '%s' "$b64" | base64 -d | LC_ALL=C tr -d '\000-\011\013-\037\177' | wc -c)" -ne "$size" ]; then
    if [ "$(printf '%s' "$b64" | base64 -d | LC_ALL=C tr -d '\0' | wc -c)" -ne "$size" ]; then P_WHY="contains a NUL byte"; return 1; fi
    P_WHY="contains a control character (a tab or carriage return counts)"; return 1
  fi
  text=$(printf '%s' "$b64" | base64 -d; printf x); text=${text%x}
  n=${text//[!$'\n']/}; n=${#n}
  [ -n "$text" ] && [ "${text: -1}" != $'\n' ] && n=$((n + 1))
  if [ "$n" -ne 1 ]; then P_WHY="must hold exactly one row, found $n line(s)"; return 1; fi
  P_LINE=${text%$'\n'}
  local line=$P_LINE
  if [[ ! "$line" =~ $P_ROW_RE ]]; then
    P_WHY="not a '| YYYY-MM-DD | file | change | why |' row (exactly four non-blank cells, no '|' inside a cell)"; return 1
  fi
  # A real calendar date (the row regex only bounds the month and day separately). Plain bash
  # arithmetic, so there is no dependency on GNU or BSD `date`.
  y=$((10#${line:2:4})); m=$((10#${line:7:2})); d=$((10#${line:10:2}))
  case $m in 4|6|9|11) dim=30 ;; 2) dim=28; if [ $((y % 4)) -eq 0 ] && { [ $((y % 100)) -ne 0 ] || [ $((y % 400)) -eq 0 ]; }; then dim=29; fi ;; *) dim=31 ;; esac
  if [ "$d" -gt "$dim" ]; then P_WHY="${line:2:10} is not a real calendar date"; return 1; fi
  if [ "$(p_day_number "$y" "$m" "$d")" -gt "$P_LATEST_DAY" ]; then
    P_WHY="${line:2:10} is in the future (today is $P_TODAY UTC on the runner clock; one day of skew is allowed)"; return 1
  fi
  # File cell: comma-separated tokens, each a plain repo-relative path that exists, or
  # `removed:<repo-relative path>` that no longer exists. No spaces, no leading '/', no '..'
  # or empty segment, no other ':'. Paths use [A-Za-z0-9_./-] only.
  # `removed:` is checked against git history when this tree has full history (a repository whose
  # history is not shallow): the path must have existed once, so a typo cannot pass as "removed".
  # FALLBACK, documented: with no .git or a shallow clone (CI checks out depth 1, and the scratch
  # trees of ci/test-vendor-audit.sh are not repositories) only non-existence is required.
  # Why absence-only is acceptable in CI (chela#419 r3, decision recorded; ci.yml is deliberately
  # NOT changed to fetch full history): a `removed:` token grants NOTHING. The dated-entry check
  # below counts only the plain, exact-path tokens of a fragment (PATCHES_FRAG_PATHS), so a row
  # naming a ghost path as `removed:` cannot satisfy any check for an existing file. The history
  # test is therefore a typo guard run where history exists, not a control CI depends on.
  # History is read from HEAD (`git log HEAD`), not `--all`: a path that exists only on an
  # unmerged branch or a stray ref does not count as having existed in this tree.
  local cell=${line:15} toks path removed have_hist=0
  cell=${cell%% | *}
  if [ -e .git ] && [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" = false ]; then have_hist=1; fi
  IFS=',' read -ra toks <<<"$cell,"
  for tok in ${toks[@]+"${toks[@]}"}; do
    tok=${tok#"${tok%%[! ]*}"}; tok=${tok%"${tok##*[! ]}"}
    removed=0; path=$tok
    case $tok in removed:*) removed=1; path=${tok#removed:} ;; esac
    if [[ ! "$path" =~ ^[A-Za-z0-9_.][A-Za-z0-9_./-]*$ ]] || [[ "$path" == */ || "$path" == *//* || "/$path/" == */../* || "/$path/" == */./* ]]; then
      P_WHY="file cell token '$tok' is not a repo-relative path or removed:<path> (no spaces, leading '/', '..', empty token or other ':')"; return 1
    fi
    if [ "$removed" -eq 0 ]; then
      [ -e "$path" ] || { P_WHY="file cell names '$path', which does not exist (write removed:$path for a deleted file)"; return 1; }
    else
      [ ! -e "$path" ] && [ ! -L "$path" ] || { P_WHY="file cell says removed:$path but it still exists"; return 1; }
      if [ "$have_hist" -eq 1 ] && [ -z "$(git log HEAD -1 --format=%H -- "$path" 2>/dev/null)" ]; then
        P_WHY="file cell says removed:$path but that path never existed in git history"; return 1
      fi
    fi
  done
  return 0
}
patches_load_fragments() { # appends every valid fragment row to PATCHES_LOG; fail()s on any problem
  [ -e "$PATCHES_DIR" ] || [ -L "$PATCHES_DIR" ] || return 0
  if [ -L "$PATCHES_DIR" ] || [ ! -d "$PATCHES_DIR" ]; then
    fail "$PATCHES_DIR exists but is not a plain directory"; return 0
  fi
  local path name nnn why n=0 line cell toks tok b64 entries=() sorted lrc=0
  local seen_nnn=" "  # ' <number>:<name> ...', an associative array would need bash 4
  # chela#164 r503a M1: an unlistable directory must not read as "0 fragments". The listing is
  # taken into a variable so find's status is checked (a process substitution would lose it).
  # A valid name never holds a newline; a name that does splits into pieces that each fail below.
  if [ ! -r "$PATCHES_DIR" ] || [ ! -x "$PATCHES_DIR" ]; then
    fail "$PATCHES_DIR exists but cannot be listed or read (permissions); no fragment was read"; return 0
  fi
  # pipefail is on, so a failing find fails the whole capture.
  sorted=$(LC_ALL=C find "$PATCHES_DIR" -mindepth 1 -maxdepth 1 | LC_ALL=C sort) || lrc=$?
  if [ "$lrc" -ne 0 ]; then fail "$PATCHES_DIR could not be listed (find | sort exited $lrc); no fragment was read"; return 0; fi
  if [ -n "$sorted" ]; then while IFS= read -r path; do entries+=("$path"); done <<<"$sorted"; fi
  # Fail closed on the count before any fragment is read: none is merged.
  if [ "${#entries[@]}" -gt "$P_MAX_FRAGS" ]; then
    fail "$PATCHES_DIR holds ${#entries[@]} entries, more than the cap of $P_MAX_FRAGS; no fragment was read"; return 0
  fi
  if [ -z "$P_LATEST_DAY" ] && [ "${#entries[@]}" -gt 0 ]; then
    fail "cannot read today's UTC date from the runner clock ('date -u' gave '$P_TODAY'), so no fragment date can be checked; no fragment was read"; return 0
  fi
  for path in ${entries[@]+"${entries[@]}"}; do
    name=${path#"$PATCHES_DIR"/}
    if [ -L "$path" ]; then fail "$PATCHES_DIR/$name is a symlink"; continue; fi
    if [ -d "$path" ]; then fail "$PATCHES_DIR/$name is a subdirectory"; continue; fi
    if [ ! -f "$path" ]; then fail "$PATCHES_DIR/$name is not a regular file"; continue; fi
    if [[ "$name" =~ ^[${P_DIG}]{$((P_MAX_DIGITS + 1)),}- ]]; then
      fail "$PATCHES_DIR/$name: the number has more than $P_MAX_DIGITS digits"; continue
    fi
    if [[ ! "$name" =~ $P_NAME_RE ]]; then fail "$PATCHES_DIR/$name does not match <NNN>-<slug>.md"; continue; fi
    nnn=$((10#${name%%-*}))
    case $seen_nnn in
      *" $nnn:"*) why=${seen_nnn#* $nnn:}; fail "$PATCHES_DIR/$name: number $nnn is already used by ${why%% *}"; continue ;;
    esac
    seen_nnn+="$nnn:$name "
    # The one disk read of this fragment: at most one byte past the cap, so a huge file costs
    # nothing and is still seen as over the cap.
    if ! b64=$(LC_ALL=C head -c $((P_MAX_BYTES + 1)) "$path" | base64); then
      fail "$PATCHES_DIR/$name could not be read"; continue
    fi
    if ! patches_frag_check "$b64"; then fail "$PATCHES_DIR/$name: $P_WHY"; continue; fi
    # Fragment rows are NOT appended to PATCHES_LOG: every read of a fragment is by exact token
    # (PATCHES_FRAG_PATHS, for the dated check), never
    # by substring over the merged text. `removed:` tokens are skipped everywhere: they grant nothing.
    # The file cell was validated above, so each token is a strict path or removed:<path>.
    line=$P_LINE
    PATCHES_FRAG_ROWS+=$line$'\n'
    cell=${line:15}; cell=${cell%% | *}
    IFS=',' read -ra toks <<<"$cell"
    for tok in ${toks[@]+"${toks[@]}"}; do
      tok=${tok#"${tok%%[! ]*}"}; tok=${tok%"${tok##*[! ]}"}
      case $tok in removed:*) ;; *) PATCHES_FRAG_PATHS+=$tok$'\n' ;; esac
    done
    n=$((n + 1))
  done
  ok "patches.d: $n fragment(s) validated and merged into the PATCHES log"
}
patches_load_fragments

# ---------------------------------------------------------------- 1. PRISTINE
# Checked against the recorded blob list, so this works with no upstream repo (CI).
#
# VENDOR_BLOBS_CONTENT_B64 (chela#84): when SET — tested with `${VAR+x}`, not `${VAR:-x}`,
# so a set-but-EMPTY value is never silently treated the same as unset — this script never
# opens vendor/claw-code-f77886a/BLOBS.sha itself; every read below goes through `blobs_cat`
# instead, which just re-emits the SAME captured (base64-decoded) bytes.
# scripts/vendor-blobs-digest.sh honours the same variable, and the merged "vendor verify" CI
# step reads the live file's bytes into it exactly once, before calling either script — see
# .github/workflows/ci.yml.
#
# This is deliberately CONTENT, not a path to a fresh on-disk copy. Two earlier versions of
# this fix got that "exactly once" property wrong in two different ways, both caught by
# review: first, freezing the bytes into a new file under `mktemp -d` and pointing both
# scripts at THAT path instead (via VENDOR_BLOBS_OVERRIDE) — which does not close the window
# it claims to, because each of this script's several reads of BLOBS.sha is its OWN
# independent disk read, and a same-uid PR-authored background process (started in an
# earlier, ordinary `run:` step — background processes are not torn down between steps of
# the same job, which is exactly why this repo runs a `runner-orphan-cleanup.sh` cron on its
# self-hosted runners) can race a swap into the gap between any two of them. Then, a
# plain-text capture plus a SEPARATE read to detect embedded NUL-byte loss — itself a second,
# independent open of the live path, reintroducing the same shape the first fix closed. Base64
# encoding the file in ONE read is NUL-safe by construction, so it needs neither a frozen copy
# nor a second read to detect corruption. `blobs_cat` below re-emits the one in-memory read
# taken once by the caller, through `<(...)`/pipe rather than a filesystem path, so there is
# no second disk read left for a race to land in. Unset (the default, and every self-test
# invocation in ci/test-vendor-audit.sh) this is byte-for-byte the prior behaviour: read the
# real path directly, once per call site, same as before this existed.
#
# `grep -q ... <(blobs_cat)` rather than `blobs_cat | grep -q ...` at early-exit call sites:
# this file's own top-of-file NOTE warns that `producer | grep -q` can report the producer's
# SIGPIPE as pipeline failure under `pipefail` even when the match succeeded. `<(...)` runs
# the producer as a detached process substitution whose exit status is not part of this
# pipeline, so it is not subject to that flake — same reasoning as the NOTE, applied to a
# producer this file did not have before.
# chela#1024: this script's own count, set before anything reads it — a `declared_blobs`
# inherited from the caller's environment must not stand in for it when BLOBS.sha is missing
# and the count below is never taken.
declared_blobs=0
if [ -n "${VENDOR_BLOBS_CONTENT_B64+x}" ]; then
  blobs_cat() { printf '%s' "$VENDOR_BLOBS_CONTENT_B64" | base64 -d; }
  BLOBS_EXISTS=1
  BLOBS_LABEL="BLOBS.sha (content captured once by the caller)"
else
  BLOBS="$VENDOR_DIR/BLOBS.sha"
  if [ -f "$BLOBS" ]; then BLOBS_EXISTS=1; else BLOBS_EXISTS=0; fi
  # Suppress `cat`'s own stderr ONLY when $BLOBS is already known missing — the "missing
  # $BLOBS_LABEL" fail() below already names that, so a repeated "No such file" from every
  # later call site would just be noise. When $BLOBS DOES exist, a `cat` failure here is a
  # genuine, unexpected I/O error (a mid-run race, a permission change) that earlier code
  # never suppressed — swallowing it uniformly would turn "the read failed" into the far
  # less useful "records no blobs" / "not recorded", which sends the reader to check
  # vendor/ and MANIFEST.md instead of to whatever is actually wrong with the filesystem.
  if [ "$BLOBS_EXISTS" -eq 1 ]; then
    blobs_cat() { cat "$BLOBS"; }
  else
    blobs_cat() { cat "$BLOBS" 2>/dev/null; }
  fi
  BLOBS_LABEL="$BLOBS"
fi
if [ "$BLOBS_EXISTS" -ne 1 ]; then
  fail "missing $BLOBS_LABEL — cannot verify vendor snapshot integrity"
else
  # C2: this loop enumerates what BLOBS.sha RECORDS. With the snapshot deleted and the file
  # truncated to its header, it recorded nothing, printed "pristine: 0 vendored files match
  # their recorded blobs" and exited 0 — the whole vendored-code governance passing on an
  # empty tree, while the same run printed "BLOBS.sha still enforced". Enumerating what
  # exists can never detect that everything is absent, so the declared set is checked first.
  declared_blobs=$(blobs_cat | grep -c '^[0-9a-f]' || true)
  if [ "$declared_blobs" -eq 0 ]; then
    fail "$BLOBS_LABEL records no blobs — the snapshot cannot be verified against an empty list"
  fi

  recorded=0
  while read -r sha rel; do
    [ -n "$rel" ] || continue
    if [ ! -f "$VENDOR_DIR/$rel" ]; then
      fail "BLOBS.sha lists $rel but the file is missing from $VENDOR_DIR"
      continue
    fi
    actual=$(git hash-object "$VENDOR_DIR/$rel")
    if [ "$actual" != "$sha" ]; then
      fail "vendor copy modified (must stay pristine): $VENDOR_DIR/$rel"
    fi
    recorded=$((recorded + 1))
  done < <(blobs_cat | grep '^[0-9a-f]')

  # Nothing may sit in the snapshot without being recorded.
  while IFS= read -r vendored; do
    rel=${vendored#"$VENDOR_DIR"/}
    [ "$rel" = "BLOBS.sha" ] && continue
    grep -qF "  $rel" <(blobs_cat) || fail "vendor file not recorded in BLOBS.sha: $vendored"
  done < <(find "$VENDOR_DIR" -type f | sort)
  # An "ok" line on a zero denominator is the L1 shape: it reports success having compared
  # nothing, and printed one line below a FAIL saying the list is empty it reads as
  # reassurance. When there is nothing recorded, the failure above is the whole story.
  if [ "$recorded" -gt 0 ]; then
    ok "pristine: $recorded vendored files match their recorded blobs"
  fi

  # When the upstream repo is present, re-verify the recorded list against the pin so a
  # forged BLOBS.sha entry is caught too. Absent upstream (hosted CI), the list stands.
  if [ -d "$CLAW_REPO/.git" ] && git -C "$CLAW_REPO" cat-file -e "$CLAW_SHA^{commit}" 2>/dev/null; then
    upstream_verified=0
    while read -r sha rel; do
      [ -n "$rel" ] || continue
      upstream_blob=$(git -C "$CLAW_REPO" rev-parse "$CLAW_SHA:$rel" 2>/dev/null)
      if [ -z "$upstream_blob" ]; then
        fail "BLOBS.sha lists $rel but it does not exist at $CLAW_SHA"
      elif [ "$upstream_blob" != "$sha" ]; then
        fail "BLOBS.sha records a blob that is not the pinned one: $rel"
      else
        upstream_verified=$((upstream_verified + 1))
      fi
    done < <(blobs_cat | grep '^[0-9a-f]')
    if [ "$upstream_verified" -gt 0 ]; then
      ok "upstream: $upstream_verified recorded blobs match claw-code@${CLAW_SHA:0:7}"
    fi
  else
    if require_upstream claw-code; then
      fail "claw-code upstream is required (VENDOR_AUDIT_REQUIRE_UPSTREAM) but absent or lacks the pin at $CLAW_REPO"
    fi
    # Bounded degradation, not a skip-to-green: BLOBS.sha is still fully enforced above.
    # NOTE: chela#21 moved the digest binding's expected value to a repository variable
    # (vars.EXPECTED_BLOBS_SHA256, outside any PR-head checkout), closing the specific
    # literal-rewrite vector this note used to describe — a PR can no longer regenerate
    # BLOBS.sha and paste a matching digest into ci.yml, because there is no literal there
    # left to paste. That alone does NOT close the general same-PR laundering problem: a PR
    # could still insert extra steps around the digest check that swap
    # vendor/claw-code-f77886a/BLOBS.sha between the digest step and this audit, so each
    # validated a different file that was never simultaneously true — confirmed executable
    # during chela#21's own review. chela#84 closes THAT specific attack: the digest check
    # and this audit now run as one CI step (the "vendor verify" step in
    # .github/workflows/ci.yml), and VENDOR_BLOBS_CONTENT_B64 above makes both consume the same
    # bytes, read off disk exactly once, by construction — not a second re-openable copy
    # either script could independently race against. It does not close the wider class — a
    # `shell:` override, a `needs:` chain that skips the job, or a substituted runner remain
    # untouched by this, and human review of `.github/**` is still the compensating control
    # for those.
    echo "VENDOR-AUDIT note:  upstream cross-check skipped — claw-code repo not at $CLAW_REPO"
    # "BLOBS.sha still enforced" is true in the normal case and FALSE in a run where the
    # list is empty — and it was being printed as reassurance next to the failure proving it
    # false. Conditional on there being something to enforce.
    if [ "$declared_blobs" -gt 0 ]; then
      echo "                    (BLOBS.sha still enforced; no digest literal is readable as"
      echo "                     the workflow's anchor value any more (chela#21), and the CI"
      echo "                     'vendor verify' step now reads BLOBS.sha once for both this"
      echo "                     check and the digest step, closing step-ordering laundering"
      echo "                     between them for that one attack (chela#84 — not the wider"
      echo "                     class; see this script's own comment above for what remains"
      echo "                     open). Set CLAW_CODE_REPO to additionally re-verify against"
      echo "                     the upstream pin.)"
    else
      echo "                    (BLOBS.sha records nothing, so NOTHING is enforced here — see"
      echo "                     the failure above. Set CLAW_CODE_REPO to verify against the pin.)"
    fi
  fi
fi

# Declared-vs-present, the other direction: every upstream source path the MANIFEST claims
# to have vendored must actually appear in the recorded snapshot. This catches a deleted
# snapshot even if BLOBS.sha were regenerated to match it, because the MANIFEST still
# declares what should be there.
mapped_sources=$(awk -F'|' 'NF>=6 && $5 ~ /^ *(COPY|SLIM|MODIFIED|PARTIAL) *$/ {gsub(/ /,"",$2); print $2}' \
                 "$MANIFEST" | grep -E '^rust/|^rusty-' | sort -u)
declared_sources=0
present_sources=0
for src in $mapped_sources; do
  declared_sources=$((declared_sources + 1))
  if grep -qF "  $src" <(blobs_cat); then
    present_sources=$((present_sources + 1))
  else
    fail "MANIFEST maps $src but it is not recorded in the snapshot"
  fi
done
if [ "$declared_sources" -eq 0 ]; then
  fail "MANIFEST declares no vendored source files — the mapping table is empty or unparsed"
# Count what was FOUND, not what was declared. Reporting the declared total as "present"
# printed "16 MANIFEST-mapped sources present" in the same run that reported 16 of them
# missing — an ok line contradicting the failures directly above it.
elif [ "$present_sources" -eq "$declared_sources" ]; then
  ok "declared: $present_sources/$declared_sources MANIFEST-mapped sources present in the snapshot"
fi

# ------------------------------------------------------- 2/3. MANIFEST <-> TREE
# Mapping rows are 5-column: | <src> | `<sha>` | <dest> | TREATMENT | notes |
# Read the dest from column 4 specifically — matching `crates/...` anywhere on the line
# also hits the upstream source path (rust/crates/...), which is a different file.
mapping_rows=$(awk -F'|' 'NF>=6 && $5 ~ /^ *(COPY|SLIM|MODIFIED|PARTIAL|REWRITE|STUB|DELETE) *$/' "$MANIFEST")
mapped_dests=$(printf '%s\n' "$mapping_rows" | awk -F'|' '{gsub(/ /,"",$4); print $4}' \
               | grep -E '^crates/.*\.rs$' | sort -u)
# Fresh-file rows are 2-column: | <dest> | purpose |
fresh_dests=$(awk -F'|' 'NF==4 {gsub(/ /,"",$2); print $2}' "$MANIFEST" \
              | grep -E '^crates/.*\.rs$' | sort -u)
accounted=$(printf '%s\n%s\n' "$mapped_dests" "$fresh_dests" | grep -v '^$' | sort -u)

tree_files=$(find crates -path '*/src/*' -name '*.rs' | sort)

for f in $tree_files; do
  if ! grep -qxF "$f" <<<"$accounted"; then
    fail "crates file has no MANIFEST row (mapped or written-fresh): $f"
  fi
done
mapped_count=$(printf '%s\n' "$tree_files" | grep -c . || true)
accounted_count=$(printf '%s\n' "$accounted" | grep -c . || true)
# L1: same shape as C1/C2 — "mapped: 0 ... ok" would report success having compared nothing.
# Currently backstopped by the DEST check below, but that is luck rather than design.
if [ "$mapped_count" -eq 0 ]; then
  fail "found no .rs files under crates/*/src — nothing was checked against the MANIFEST"
elif [ "$accounted_count" -eq 0 ]; then
  fail "MANIFEST lists no destinations — every crates file would be unaccounted for"
else
  ok "mapped: $mapped_count crates files all accounted for in MANIFEST"
fi

for d in $mapped_dests; do
  [ -f "$d" ] || fail "MANIFEST maps to a path that does not exist: $d"
done
ok "dest:   $(printf '%s\n' "$mapped_dests" | grep -c .) mapping destinations exist"

# --------------------------------------------------------------- 4. COPY
# A row marked COPY asserts the destination is byte-identical to the recorded upstream
# source under the pinned snapshot. That is directly checkable, so cmp it — do not just
# trust the row. Fail (not warn) on, in the order checked below: the upstream source
# missing under the snapshot, the destination missing, or bytes differing — an
# unverifiable COPY claim is the same defect class as a MANIFEST row citing a file that
# does not exist.
copy_rows=$(printf '%s\n' "$mapping_rows" | awk -F'|' '{
  t=$5; gsub(/ /,"",t)
  if (t=="COPY") { s=$2; d=$4; gsub(/ /,"",s); gsub(/ /,"",d); print s "|" d }
}')
copy_declared=0
copy_verified=0
# A row with blank src/dest columns is indistinguishable, FIELD BY FIELD, from the sentinel
# blank line `<(printf '%s\n' "$copy_rows")` emits when copy_rows is itself empty — both
# read as src='' dest=''. Gate on copy_rows being empty BEFORE the loop, once, so that gate
# owns the "genuinely zero COPY rows" case entirely; every line the loop body then reaches
# is a real row from awk and MUST be counted, even one with BOTH fields blank (a corrupt
# row is not the same claim as "no rows exist" and must not be able to hide behind that
# sentinel — silently dropping it would let copy_declared stay above zero from OTHER valid
# rows while this unverifiable one vanishes with no trace, the "claim outruns check" shape
# chela#39 is filed about).
if [ -n "$copy_rows" ]; then
  while IFS='|' read -r src dest; do
    copy_declared=$((copy_declared + 1))
    if [ -z "$src" ] || [ -z "$dest" ]; then
      fail "COPY row has a blank src or dest column: src='$src' dest='$dest'"
      continue
    fi
    # The source column is MANIFEST-supplied text, not trusted input: bound it to the shape
    # every other check in this file already requires (mapped_sources' own
    # '^rust/|^rusty-' filter, DEST's '^crates/.*\.rs$'). Without this, a row could be
    # re-pointed at its own destination (cmp trivially "verifies" a file against itself) or
    # at an arbitrary path outside the snapshot/tree (an existence oracle via which fail
    # message comes back).
    case "$src" in
      rust/*|rusty-*) ;;
      *) fail "COPY row's source path is not a recognised vendor-mapped path: $src"; continue ;;
    esac
    case "$src" in
      *..*) fail "COPY row's source path contains a path-traversal segment: $src"; continue ;;
    esac
    case "$dest" in
      crates/*.rs) ;;
      *) fail "COPY row's destination is not a recognised crates path: $dest"; continue ;;
    esac
    case "$dest" in
      *..*) fail "COPY row's destination contains a path-traversal segment: $dest"; continue ;;
    esac
    upstream="$VENDOR_DIR/$src"
    if [ ! -f "$upstream" ]; then
      fail "COPY row's upstream source missing under the snapshot: $upstream (dest $dest)"
      continue
    fi
    if [ ! -f "$dest" ]; then
      fail "COPY row's destination missing (src=$src): $dest"
      continue
    fi
    cmp -s "$upstream" "$dest"
    cmp_rc=$?
    if [ "$cmp_rc" -eq 0 ]; then
      copy_verified=$((copy_verified + 1))
    elif [ "$cmp_rc" -eq 1 ]; then
      fail "COPY row claims byte-identical but differs: $dest vs $upstream"
    else
      fail "COPY row could not be compared (cmp exited $cmp_rc — check permissions/IO): $dest vs $upstream"
    fi
  done < <(printf '%s\n' "$copy_rows")
fi
# Same zero-denominator shape as every other guard above: "0 ... ok" would report success
# having cmp'd nothing — the exact summary-outruns-check defect chela#39 is filed about.
if [ "$copy_declared" -eq 0 ]; then
  fail "found no COPY rows in MANIFEST — the byte-identity check compared nothing"
elif [ "$copy_verified" -eq "$copy_declared" ]; then
  ok "copy:   $copy_verified/$copy_declared COPY rows verified byte-identical against the snapshot"
fi

# ------------------------------------------------------------- 5. VERDICTS
# Support modules from the approved plan's support/stub dependency map.
SUPPORT_MODULES="runtime/config.rs runtime/hooks.rs runtime/compact.rs runtime/permissions.rs
runtime/usage.rs runtime/session.rs runtime/sandbox.rs runtime/json.rs"

# A module must appear on a line that ALSO carries one of the recognised verdicts.
#
# Matching the module name anywhere in PATCHES.md would accept a passing mention in prose,
# and the old companion check — "does the word REWRITE appear in the file" — was outright
# vacuous: the single sentence documenting "COPY / REWRITE / STUB / DELETE" satisfied all
# four, so every verdict could be deleted and the audit stayed green. Verified by stripping
# every verdict row and watching it pass. Requiring name AND verdict on the same line is
# what the check always claimed to be doing.
# chela#164 c4.2 / 430.1: a closed grammar, exact cells only. A legacy verdict is read only from a
# PATCHES.md verdict table: a table whose header row's first cell is `Module (upstream)` and which
# has a `Verdict` column. The row's first cell must BE the module, and its Verdict cell must be
# exactly one allowed token, optionally in bold: no negation ("not a DELETE"), no extra words.
# chela#164 430.2: a fragment supplies NO verdict. The route (exact module token + a bare verdict
# change cell) was nearly unreachable, so it was removed; a support-module verdict is read only
# from the PATCHES.md verdict table, and a fragment row (its change or why cell) grants nothing.
VERDICT_TOKENS='REWRITE DELETE STUB COPY RE-POINTED'
LEGACY_VERDICT_TOKENS="${VERDICT_TOKENS// /|}|COPY (slimmed)|COPY (partial)"  # '|'-separated, closed list
p_trim() { local v=$1; v=${v#"${v%%[! ]*}"}; v=${v%"${v##*[! ]}"}; printf '%s' "$v"; }
p_is_verdict_token() { # $1 = Verdict cell (trimmed): one allowed token, optionally in **bold**
  local cell=$1 tok IFS='|'
  if [[ "$cell" == '**'*'**' ]] && [ "${#cell}" -gt 4 ]; then cell=${cell:2:${#cell}-4}; fi
  for tok in $LEGACY_VERDICT_TOKENS; do [ "$cell" = "$tok" ] && return 0; done
  return 1
}
# One pass over PATCHES.md: "<module cell><TAB><verdict cell>" for every row of a verdict table.
# A table starts at a '|' line after a non-'|' line and ends at the next non-'|' line. Trailing
# spaces or tabs after a line's closing '|' sit outside every cell and are dropped first (r503b
# L4). A verdict table is malformed, fails the audit naming the line, and is not read, when:
#   - its header is not followed by a separator row (every cell `---`, optionally with ':'
#     alignment) with the header's cell count;
#   - a row has a cell count other than the header's (a stray '|'), or holds a control character
#     (a tab, CR, ...) anywhere, so no cell can differ from what is compared by an invisible byte
#     (r503a M2). Only that row is skipped.
P_CTRL=$(printf '\001\002\003\004\005\006\007\010\011\013\014\015\016\017\020\021\022\023\024\025\026\027\030\031\032\033\034\035\036\037\177')
P_WS=$' \t'
LEGACY_VERDICT_ROWS=""
p_in_table=0; p_vcol=-1; p_ncells=0; p_want_sep=0; p_ln=0
p_sep_missing() { fail "PATCHES.md line $1: the verdict table headed there has no separator row (|---|, $p_ncells cells) right below its header; the table is not read"; }
while IFS= read -r p_l; do
  p_ln=$((p_ln + 1))
  p_l=${p_l%"${p_l##*[!"$P_WS"]}"}
  if [[ "$p_l" != '|'*'|' ]]; then
    [ "$p_want_sep" -eq 1 ] && p_sep_missing $((p_ln - 1))
    p_in_table=0; p_vcol=-1; p_want_sep=0; continue
  fi
  IFS='|' read -ra p_c <<<"${p_l:1:${#p_l}-2}"
  if [ "$p_in_table" -eq 0 ]; then  # header row of a new table
    p_in_table=1; p_vcol=-1; p_ncells=${#p_c[@]}
    if [ "$(p_trim "${p_c[0]}")" = "Module (upstream)" ]; then
      for p_i in "${!p_c[@]}"; do [ "$(p_trim "${p_c[$p_i]}")" = Verdict ] && p_vcol=$p_i; done
      [ "$p_vcol" -ge 0 ] && p_want_sep=1
    fi
    continue
  fi
  if [ "$p_want_sep" -eq 1 ]; then
    p_want_sep=0; p_sep_ok=1
    [ "${#p_c[@]}" -eq "$p_ncells" ] || p_sep_ok=0
    for p_x in ${p_c[@]+"${p_c[@]}"}; do [[ "$(p_trim "$p_x")" =~ ^:?-+:?$ ]] || p_sep_ok=0; done
    if [ "$p_sep_ok" -ne 1 ]; then p_sep_missing $((p_ln - 1)); p_vcol=-1; fi
    continue
  fi
  [ "$p_vcol" -ge 0 ] || continue
  if [[ "$p_l" == *["$P_CTRL"]* ]] || [ "${#p_c[@]}" -ne "$p_ncells" ]; then
    fail "PATCHES.md line $p_ln: a verdict-table row holding a control character (a tab counts) or a cell count other than the header's $p_ncells is not read"
    continue
  fi
  LEGACY_VERDICT_ROWS+="$(p_trim "${p_c[0]}")"$'\t'"$(p_trim "${p_c[$p_vcol]}")"$'\n'
done <<<"$PATCHES_LOG"
[ "$p_want_sep" -eq 1 ] && p_sep_missing "$p_ln"
verdict_count=0
for module in $SUPPORT_MODULES; do
  named=0; legacy_verdict=0
  while IFS=$'\t' read -r lmod lverdict; do
    [ "$lmod" = "$module" ] || continue
    named=1
    if p_is_verdict_token "$lverdict"; then legacy_verdict=1; break; fi
  done <<<"$LEGACY_VERDICT_ROWS"
  if [ "$legacy_verdict" -eq 1 ]; then
    verdict_count=$((verdict_count + 1))
  elif [ "$named" -eq 0 ]; then
    fail "support module absent from PATCHES.md: $module (no verdict-table row names it exactly)"
  else
    fail "support module named in PATCHES.md but with no verdict on that line: $module (the Verdict cell must be exactly one of: ${LEGACY_VERDICT_TOKENS//|/, })"
  fi
done
ok "verdicts: $verdict_count support modules each carry a verdict on their own line"

# A dated row inside a code fence or an HTML comment is not a record (chela#545 w10-13):
# only a row in the table counts. Reads PATCHES.md text on stdin and prints its dated rows
# that sit outside both. A comment is read only when it opens at the start of a line;
# patches_md_open_comments refuses every other unclosed one. A backtick fence has no backtick
# after its opening run, so an inline code span hides no row.
patches_md_rows() {
  local l fence="" fence_len=0 in_comment=0 f c
  local COMMENT_OPEN='^ {0,3}<!--' FENCE_OPEN='^ {0,3}(`{3,}[^`]*$|~{3,})' FENCE_CLOSE='^ {0,3}([`~]{3,})[[:space:]]*$'
  while IFS= read -r l || [ -n "$l" ]; do
    if [ -n "$fence" ]; then
      if [[ "$l" =~ $FENCE_CLOSE ]]; then
        c=${BASH_REMATCH[1]}
        if [ "${c:0:1}" = "$fence" ] && [ "${#c}" -ge "$fence_len" ]; then fence=""; fence_len=0; fi
      fi
      continue
    fi
    if [ "$in_comment" -eq 1 ] || [[ "$l" =~ $COMMENT_OPEN ]]; then
      in_comment=1
      case $l in *'-->'*) in_comment=0 ;; esac
      continue
    fi
    if [[ "$l" =~ $FENCE_OPEN ]]; then
      f=${BASH_REMATCH[1]}; fence=${f:0:1}; f=${f%%[!"$fence"]*}; fence_len=${#f}; continue
    fi
    [[ "$l" =~ ^\|\ 20[0-9]{2}-[0-9]{2}-[0-9]{2}\ \|\  ]] && printf '%s\n' "$l"
  done
}
# Markdown also lets a comment open in the middle of a line and run on, and whether it does depends
# on code spans. That is not parsed here: such a line is refused. Prints the line numbers.
patches_md_open_comments() {
  LC_ALL=C awk '{
    rest = $0; n = 0
    while ((i = index(rest, "<!--")) > 0) { n++; rest = substr(rest, i + 4) }
    if (n > 0 && index(rest, "-->") == 0 && !(n == 1 && $0 ~ /^ ? ? ?<!--/)) print NR
  }'
}
p_open_comments=$(patches_md_open_comments <<<"$PATCHES_LOG") || fail "PATCHES.md: awk could not check for open HTML comments"
while IFS= read -r p_ln; do
  [ -z "$p_ln" ] || fail "PATCHES.md line $p_ln: an HTML comment opens inside the line and does not close there; write it at the start of a line"
done <<<"$p_open_comments"
# chela#545 w10-15: a file cell or a token holding only spaces or tabs is not read as empty
# (the row could be deleted unnoticed); it is refused, and so is an empty token (fail closed).
validate_dated_row() { # $1 = dated row, $2 = log name for the message
  local cell ws tok toks
  [[ "$1" =~ ^\|\ 20[0-9]{2}-[0-9]{2}-[0-9]{2}\ \|\  ]] || return 0
  cell=${1:15}
  [[ "$cell" == *' | '* ]] || return 0
  cell=${cell%% | *}
  if [ -z "$cell" ] || [[ "$cell" == '|'* ]]; then
    fail "$2 dated row has an empty file cell: ${1:0:120}"; return 0
  fi
  ws=${cell// /}; ws=${ws//$'\t'/}
  if [ -z "$ws" ]; then
    fail "$2 dated row has a file cell or token holding only spaces or tabs: ${1:0:120}"; return 0
  fi
  IFS=',' read -ra toks <<<"$cell,"
  for tok in ${toks[@]+"${toks[@]}"}; do
    tok=${tok//$'\t'/ }
    tok=${tok#"${tok%%[! ]*}"}; tok=${tok%"${tok##*[! ]}"}
    if [ -z "$tok" ]; then
      fail "$2 dated row has an empty or whitespace-only file-cell token: ${1:0:120}"; return 0
    fi
  done
}

# Every MODIFIED/SLIM/PARTIAL destination needs a dated PATCHES row naming the file.
modified_dests=$(printf '%s\n' "$mapping_rows" \
                 | awk -F'|' '$5 ~ /(MODIFIED|SLIM|PARTIAL)/ {gsub(/ /,"",$4); print $4}' \
                 | grep -E '^crates/.*\.rs$' | sort -u)
# chela#164 c4.2: legacy PATCHES.md rows count the same way fragment rows do, through an EXACT
# file-cell token: the file cell (second cell) of a dated row, split on ',', each token trimmed.
# Neither a prefix (`usage.rs.old`), a mention in another cell, nor a `removed:` token stands in.
LEGACY_DATED_PATHS=""
while IFS= read -r p_l || [ -n "$p_l" ]; do
  validate_dated_row "$p_l" "PATCHES.md"
  [[ "$p_l" =~ ^\|\ 20[0-9]{2}-[0-9]{2}-[0-9]{2}\ \|\ (.*)$ ]] || continue
  p_cell=${BASH_REMATCH[1]}
  [[ "$p_cell" == *' | '* ]] || continue
  p_cell=${p_cell%% | *}
  IFS=',' read -ra p_toks <<<"$p_cell"
  for p_t in ${p_toks[@]+"${p_toks[@]}"}; do
    p_t=$(p_trim "$p_t")
    case $p_t in ''|removed:*) ;; *) LEGACY_DATED_PATHS+=$p_t$'\n' ;; esac
  done
done < <(patches_md_rows <<<"$PATCHES_LOG")
for d in $modified_dests; do
  if ! grep -qxF "$d" <<<"$LEGACY_DATED_PATHS" && ! grep -qxF "$d" <<<"$PATCHES_FRAG_PATHS"; then
    fail "modified vendored file has no dated PATCHES entry: $d"
  fi
done
ok "patches: $(printf '%s\n' "$modified_dests" | grep -c .) modified files each have a dated entry"

# #164: a dated record may not disappear. Every dated row of the base (PATCHES.md and patches.d/) is
# split into one entry per file-cell token: the token, plus the row's date, change and why. Each
# entry must still be there, in either place and at least as often. The exceptions follow the file:
#   - the path is in the base and gone from this tree: the entry may go too, or become `removed:<path>`;
#   - git sees the path as renamed: keep the entry or name the new path (unless it starts with `removed:`);
#   - an entry written `removed:<path>` may name the path again;
#   - a token starting with `removed:removed:` must stay;
#   - the path is neither in the base nor in this tree: the entry may become `removed:<path>`, with the
#     same date, change and reason. This is one way to keep a record when two changes cross, one adding
#     a row that names a file and the other deleting that file.
# Any other entry has to stay: a `removed:<path>`, a path that was gone before, a token that is not a
# plain path (old rows hold some). Editing the text of a row counts as deleting it: the log is
# append-only. Limits: a file moved with more than half of it rewritten is not seen as a rename (a
# MODIFIED destination still needs its own dated entry, above), nor is a move onto a path of the base
# whose old content was small or similar; a directory token is not followed through a rename;
# a new name that git quotes, or a letter-case-only rename on a disk that folds case, is refused as
# a rename edit (keep the old row); a file replaced by a directory is still there (keep the row).
# A row in an HTML comment or a code fence does NOT count (chela#545 w10-13): only a dated row in
# the table is a record. Only dated rows are compared: the verdict table and the MANIFEST have
# their own checks.
#
# False reds, and the edit that passes. All of them keep the record, so none hides a removal:
#   - a file is deleted and a similar one is added or rewritten, so git reports a rename: name both, the
#     old path as `removed:<old>` in a fragment (`removed:<old>, <new>`);
#   - a chain (b becomes c, a becomes b): the row of b keeps b, which still exists, and may add c.
#
# The base in GitHub Actions is HEAD^1 of the commit under test: for a pull request (a fork's too)
# the base branch, as HEAD is GitHub's merge commit; for a push to main, main before its last commit;
# for a manual run, the commit before. A depth-1 checkout lacks it, so it is fetched as in
# scripts/loc-gate.sh (public repo, no credential). No base is a FAILURE there. Locally the base is
# the merge-base with origin/main, and without one the check says that it was skipped.
R_BASE="" R_WHY=""
records_base() { # sets R_BASE, or R_WHY and returns 1
  local sha parents bound=()
  [ -e .git ] || { R_WHY="this tree is not a git checkout"; return 1; }
  sha=$(git rev-parse --verify --quiet HEAD) || { R_WHY="git cannot read HEAD"; return 1; }
  if [ "${GITHUB_ACTIONS:-}" != true ]; then
    R_BASE=$(git merge-base HEAD refs/remotes/origin/main 2>/dev/null) || { R_WHY="no merge-base with origin/main (run: git fetch origin main)"; return 1; }
    return 0
  fi
  [ "$sha" = "${GITHUB_SHA:-}" ] || { R_WHY="HEAD is not GITHUB_SHA"; return 1; }
  parents=$(git cat-file commit HEAD | awk '/^$/ {exit} /^parent / {n++} END {print n+0}')
  if [ "${GITHUB_EVENT_NAME:-}" = pull_request ] && [ "$parents" != 2 ]; then
    R_WHY="HEAD of a pull_request run is not a merge commit"; return 1
  fi
  if ! git cat-file -e 'HEAD^1^{commit}' 2>/dev/null; then
    if command -v timeout > /dev/null 2>&1; then bound=(timeout 60); fi
    GIT_TERMINAL_PROMPT=0 ${bound[@]+"${bound[@]}"} git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=20 \
      fetch --no-tags --quiet --depth=2 origin "$sha" > /dev/null 2>&1 || true
  fi
  R_BASE=$(git rev-parse --verify --quiet 'HEAD^1^{commit}') || { R_WHY="the first parent of HEAD could not be fetched"; return 1; }
}
record_entries() { # stdin: rows; prints `token<TAB>date | change | why |` per file-cell token of a dated row
  local l rest cell tok toks
  while IFS= read -r l || [ -n "$l" ]; do
    l=${l//$'\t'/ } # The entry separator is a tab.
    [[ "$l" =~ ^\|\ 20[0-9]{2}-[0-9]{2}-[0-9]{2}\ \|\ .*\ \|\  ]] || continue
    rest=${l:15}; cell=${rest%% | *}; rest="${l:2:10} | ${rest#* | }"
    IFS=',' read -ra toks <<<"$cell"
    for tok in ${toks[@]+"${toks[@]}"}; do
      tok=${tok#"${tok%%[! ]*}"}; tok=${tok%"${tok##*[! ]}"}
      [ -z "$tok" ] || printf '%s\t%s\n' "$tok" "$rest"
    done
  done
}
base_rows() { # $1 = base PATCHES.md text; its dated rows plus every fragment at R_BASE
  local names name
  patches_md_rows <<<"$1"
  names=$(git ls-tree --name-only "$R_BASE" "$PATCHES_DIR/") || return 1
  while IFS= read -r name; do
    [ -z "$name" ] || { echo; git cat-file blob "$R_BASE:$name"; } || return 1
  done <<<"$names"
}
record_count() { # $1 = entries, $2 = path, $3 = date | change | why |: how many, `removed:` or not
  grep -cxF -e "$2"$'\t'"$3" -e "removed:$2"$'\t'"$3" <<<"$1"
}
record_count_kept() { # $1 = base, $2 = head, $3 = path, $4 = rest
  local count
  count=$(record_count "$1" "$3" "$4")
  [ "$count" -gt 0 ] && [ "$(record_count "$2" "$3" "$4")" -ge "$count" ]
}
check_records() {
  local rows base head renames missing tok rest path new n base_md
  base_md=$(git cat-file blob "$R_BASE:$PATCHES" 2>/dev/null) || { fail "records: cannot read $PATCHES and $PATCHES_DIR/ at the base $R_BASE"; return; }
  while IFS= read -r rows || [ -n "$rows" ]; do validate_dated_row "$rows" "base $PATCHES"; done < <(patches_md_rows <<<"$base_md")
  rows=$(base_rows "$base_md" 2>/dev/null) || { fail "records: cannot read $PATCHES and $PATCHES_DIR/ at the base $R_BASE"; return; }
  base=$(record_entries <<<"$rows" | LC_ALL=C sort)
  [ -n "$base" ] || { fail "records: the base $R_BASE holds no dated row, so nothing can be compared"; return; }
  head=$({ patches_md_rows <<<"$PATCHES_LOG"; printf '%s' "$PATCHES_FRAG_ROWS"; } | record_entries | LC_ALL=C sort)
  # Twice: -B also sees a move onto a path that existed, but may pair a plain rename differently.
  renames=$(git diff --no-ext-diff -M -l0 --diff-filter=R --name-status "$R_BASE" -- \
    && git diff --no-ext-diff -B -M -l0 --diff-filter=R --name-status "$R_BASE" --) \
    || { fail "records: git cannot compare this tree with the base $R_BASE"; return; }
  missing=$(LC_ALL=C comm -23 <(printf '%s\n' "$base") <(printf '%s\n' "$head")) \
    || { fail "records: comm cannot compare the rows with the base $R_BASE"; return; }
  n=$(grep -c . <<<"$base")
  while IFS=$'\t' read -r tok rest; do
    [ -n "$tok" ] || continue
    path=${tok#removed:}
    if [[ "$path" != "$tok" && "$path" != removed:* ]] && record_count_kept "$base" "$head" "$path" "$rest"; then
      continue
    fi
    if [ "$path" = "$tok" ] && [[ "$path" =~ ^[A-Za-z0-9_.][A-Za-z0-9_./-]*$ ]] \
      && [ ! -e "$path" ] && [ ! -L "$path" ] && ! git cat-file -e "$R_BASE:$path" 2>/dev/null; then
      if record_count_kept "$base" "$head" "$path" "$rest"; then continue; fi
      fail "a dated record of the base is gone or was edited, and its file was already gone (the one edit accepted is removed:$path with the same date, change and reason): $tok: ${rest:0:90}"
      continue
    fi
    if [[ "$path" =~ ^[A-Za-z0-9_.][A-Za-z0-9_./-]*$ ]] && [ ! -e "$path" ] && [ ! -L "$path" ] \
      && git cat-file -e "$R_BASE:$path" 2>/dev/null; then
      new=$(awk -F'\t' -v p="$path" '$2 == p { print $3; exit }' <<<"$renames")
      [ -n "$new" ] || continue
      if [[ "$new" != removed:* ]] && grep -qxF -- "$new"$'\t'"$rest" <<<"$head"; then continue; fi
      fail "a dated record is gone, but its file was only renamed: $path is now $new (keep the row, or name the new path in it; a new path starting with removed: cannot be named): ${rest:0:90}"
      continue
    fi
    fail "a dated record of the base is gone or was edited, and this change does not remove its file: $tok: ${rest:0:90}"
  done <<<"$missing"
  ok "records: $n dated entries of the base ${R_BASE:0:12} compared"
}
if records_base; then
  check_records
elif [ "${GITHUB_ACTIONS:-}" = true ]; then
  fail "records: no base to compare the dated records with: $R_WHY"
else
  echo "VENDOR-AUDIT note:  deleted dated records NOT checked: $R_WHY"
fi

# NOTICE must name both upstreams with their verified licences.
grep -q '6b5331576e8f2d2246205cc6587e22e3ea2fbd8e' NOTICE || fail "NOTICE missing claw-code pin"
# Both pins are literals here rather than read from the MANIFEST, so that editing the
# MANIFEST alone cannot make NOTICE agree with it. Re-pinning therefore means changing this
# line in the same commit — which is the intended cost, not an obstacle. Bumped for M3
# (chela#108): the previous thclaws pin d1830221… is not obtainable from any reachable
# remote, so it could not be what NOTICE attributed the vendored code to. See MANIFEST F2.
grep -q '2f7e253b4b71a854c581532a58fca9e16717a93e' NOTICE || fail "NOTICE missing thclaws pin"
grep -q 'MIT OR Apache-2.0' NOTICE || fail "NOTICE missing thclaws licence"
if grep -qE 'claw-code.*MIT (OR|/) Apache' NOTICE; then
  fail "NOTICE claims a dual licence for claw-code, which upstream never granted (MIT only)"
fi
ok "notice: both pins present, claw-code recorded as MIT only"

# -------------------------------------------------- 6. PIN RESOLUTION (chela#120)
# Every SHA in the MANIFEST "Upstream pins" table must resolve against its
# declared local repo, when that repo is present. This is the cheap intermediate
# that would have caught the d1830221 ghost pin: no snapshot, no BLOBS.sha, just
# "does this commit exist?"
pin_checked=0
pin_resolved=0
pin_skipped=0
pin_resolved_names=","
while IFS='|' read -r _ name repo sha _ _; do
  name=$(echo "$name" | xargs)
  sha=$(echo "$sha" | sed 's/`//g' | xargs)
  [ ${#sha} -ge 40 ] || continue
  # chela#1024: sed -E, not `grep -oP` — macOS grep has no -P, so the hint was always empty
  # there and no pin was ever checked or reported.
  local_hint=$(printf '%s\n' "$repo" | sed -nE 's/.*local: ([^)]+).*/\1/p' | xargs)
  [ -n "$local_hint" ] || continue
  # chela#1056: MANIFEST text is repository content, so it is never executed: only a
  # leading `~/` or `$HOME/` is expanded, by hand, and an absolute path is taken as it is.
  # Any other form fails the audit: a pin that cannot be checked is not a skip.
  case "$local_hint" in
    "~/"*) local_repo="$HOME/${local_hint#"~/"}" ;;
    '$HOME/'*) local_repo="$HOME/${local_hint#'$HOME/'}" ;;
    /*) local_repo="$local_hint" ;;
    *)
      fail "MANIFEST pin for $name has an unsupported local hint (accepted: ~/path, \$HOME/path or an absolute path)"
      continue
      ;;
  esac
  pin_checked=$((pin_checked + 1))
  if [ ! -d "$local_repo/.git" ]; then
    if require_upstream "$name"; then
      fail "pin check for $name is required (VENDOR_AUDIT_REQUIRE_UPSTREAM) but $local_repo is not present"
    fi
    echo "VENDOR-AUDIT note:  pin check skipped for $name — $local_repo not present"
    pin_skipped=$((pin_skipped + 1))
  elif git -C "$local_repo" cat-file -e "${sha}^{commit}" 2>/dev/null; then
    pin_resolved=$((pin_resolved + 1))
    pin_resolved_names="$pin_resolved_names,$name,"
  else
    fail "MANIFEST pin for $name ($sha) does not resolve at $local_repo"
  fi
done < <(awk '/^\| *[a-z]/ && /`[0-9a-f]{40}`/ && /local:/' "$MANIFEST")
if [ "$pin_checked" -gt 0 ]; then
  pin_present=$((pin_checked - pin_skipped))
  if [ "$pin_present" -eq 0 ]; then
    # chela#874: same rule as the skipped-upstream note in section 1 -- claim enforcement only
    # when BLOBS.sha records something. chela#1024: declared_blobs is 0 both when BLOBS.sha
    # is empty and when it is missing; the line says which.
    if [ "$declared_blobs" -gt 0 ]; then
      ok "pins:   all $pin_checked pin(s) skipped (upstream repos not present; BLOBS.sha still enforced)"
    elif [ "$BLOBS_EXISTS" -ne 1 ]; then
      ok "pins:   all $pin_checked pin(s) skipped (upstream repos not present; BLOBS.sha is missing, see the failure above)"
    else
      ok "pins:   all $pin_checked pin(s) skipped (upstream repos not present; BLOBS.sha records nothing, see the failure above)"
    fi
  elif [ "$pin_resolved" -eq "$pin_present" ]; then
    if [ "$pin_skipped" -gt 0 ]; then
      ok "pins:   $pin_resolved/$pin_present present MANIFEST pins resolve ($pin_skipped skipped — repo not present)"
    else
      ok "pins:   $pin_resolved/$pin_checked MANIFEST pins resolve at their declared repos"
    fi
  elif [ "$pin_resolved" -gt 0 ]; then
    ok "pins:   $pin_resolved/$pin_present present MANIFEST pins resolved (see notes/failures above)"
  fi
fi

# chela#362 fix r2: a REQUIRED upstream must have been cross-checked, whatever the MANIFEST says.
# The per-row check above never runs for a row with no `local:` hint (or no row, or a short
# pin), so the requirement is settled here, against what was actually resolved.
if [ "$REQUIRE_UPSTREAM" != "," ]; then
  for req in $(printf '%s' "${REQUIRE_UPSTREAM#,}" | tr ',' ' '); do
    case "$pin_resolved_names" in
      *",$req,"*) ;;
      *) fail "required upstream $req was not cross-checked: no MANIFEST pin row with a local hint resolved for it (VENDOR_AUDIT_REQUIRE_UPSTREAM)" ;;
    esac
  done
fi

if [ "$FAIL" -eq 0 ]; then
  echo "VENDOR-AUDIT PASS"
else
  echo "VENDOR-AUDIT FAILED"
fi
exit $FAIL
