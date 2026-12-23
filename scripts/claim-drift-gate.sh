#!/usr/bin/env bash
# Keep corrected claims corrected.
#
# Four times in this PR a gate or comment asserted a property the code did not have (the
# F4 "no readable window" line, the F6 "out-of-band anchor", the vendor self-test printing
# that it "defeats laundering", and the sdist pin's fewer-artifacts reasoning). Each was
# corrected by hand, and each time only human review caught the drift. Nothing mechanical
# stopped the false version coming back.
#
# This gate is that mechanism, in both directions:
#   BANNED   — a disproven phrasing must not reappear anywhere in the scanned set, which is
#              every top-level entry of the repository except those listed in NOT_SCANNED.
#   REQUIRED — the correction must still be present in the file that carries it, so the
#              claim cannot be quietly deleted instead of maintained.
#
# "Anywhere" is a claim this gate makes about itself, and for the whole M1 arc it was false:
# SEARCH_PATHS omitted README.md, PROJECT.md, CLAUDE.md and docs/ — the four surfaces a
# reader is most likely to treat as current fact (review F3, found independently by two
# reviewers). Widening the list alone would leave the next omission to be found the same way,
# so the list is now checked against the tree: every declared path must exist, and every
# top-level entry must be classified as scanned or explicitly not scanned. A file cannot be
# added to this repository and go unclassified.
#
# Deleting the correction is as much a regression as restoring the false claim, which is
# why REQUIRED exists: without it, "fixing" this gate would just mean removing the text.
#
# A banned phrase must not appear even inside a quotation explaining that it was wrong —
# a grep cannot distinguish a quoted claim from an asserted one, and a gate that tries to
# would be guessing. Paraphrase instead.
#
# Exit codes: 0 = clean, 1 = drift found, 2 = gate could not run.
set -uo pipefail
cd "$(dirname "$0")/.."

FAIL=0

# Scanned, recursively: the places a reviewer or CI reader actually looks, which is where a
# false claim does damage — executable gates, source comments, workflow files, and the
# governance docs that are read as current fact.
#
# Every entry must EXIST. A declared path that has been renamed or deleted means this gate
# covered less than it says it did, and the run would still print ok — incompleteness is the
# failure that looks exactly like success, so it is checked rather than assumed.
SEARCH_PATHS=(
  .github
  ci
  crates
  docs
  scripts
  test-support
  tools
  CLAUDE.md
  Cargo.toml
  clippy.toml
  NOTICE
  PROJECT.md
  README.md
  loc-budget.toml
  vendor/MANIFEST.md
)

# Scanned when present, absent tolerated: loc-budget.d holds per-PR LOC cap raises and does not
# exist while none is pending (scripts/loc-gate.sh treats a missing directory as no fragments).
# Unlike SEARCH_PATHS, a missing entry here is not coverage lost, because nothing is there to
# scan. It still counts as classified, so the directory cannot arrive unscanned.
OPTIONAL_PATHS=(
  loc-budget.d
)

# Deliberately NOT scanned, each for a stated reason. Absence is tolerated here — these are
# exclusions, not coverage — but an UNLISTED top-level entry is a hard failure, because that
# is how README.md and docs/ went unscanned for an entire review arc without anyone noticing.
#
#   PATCHES.md    a dated changelog MUST be able to record "this previously claimed X, which
#                 was false" — that is the correction, not a relapse.
#   patches.d     the same dated log, one row per file (chela#419): new rows land here
#                 instead of at the end of PATCHES.md, so it is excluded for the same reason.
#   .prp-output   review artifacts are verbatim copies of external documents.
#   vendor        pristine upstream snapshots, not ours to edit. vendor/MANIFEST.md IS ours
#                 and IS scanned, above.
#   bench         the executor is forbidden to modify bench/** (CLAUDE.md), so a correction
#                 planted there could not be maintained by the party this gate governs; and
#                 bench/fixtures + bench/results hold an external corpus and captured model
#                 output, which may quote anything at all.
#   .agents .claude .claude-plugin .codex .gemini .opencode .prp .thclaws
#                 agent-harness configuration, not claims about this code.
#   .sandbox-*    transient test sandbox directories created by integration tests.
#   .githooks     local git hooks (pre-commit, LOC updater); dev tooling.
#   assets        branding assets (logo SVG); no prose claims.
#   AGENTS.md     PRP-framework generic adapter symlink (install.sh); not editable here.
#   target Cargo.lock
#                 generated.
#   LICENSE-*     upstream licence text.
NOT_SCANNED=(
  .agents
  .claude
  .claude-plugin
  .codex
  .gemini
  .git
  .githooks
  .gitignore
  .opencode
  .prp
  .prp-output
  .sandbox-home
  .sandbox-root
  .sandbox-tmp
  .serena
  .thclaws
  AGENTS.md
  assets
  bench
  target
  Cargo.lock
  LICENSE-APACHE
  LICENSE-MIT
  PATCHES.md
  patches.d
)

# Files inside the scanned set that HOLD the phrases rather than ASSERT them:
#   this file       the BANNED table has to name the phrases to ban them.
#   its self-test   ci/test-claim-drift.sh plants the phrases as fixtures; a gate whose test
#                   cannot reference what it tests is untestable.
#
# That distinction — holding versus asserting — is what makes these exemptions safe rather
# than a hole, and they are listed explicitly so widening the set requires an edit here.
EXEMPT=(
  "scripts/claim-drift-gate.sh"
  "ci/test-claim-drift.sh"
)

is_exempt() {
  local candidate=$1
  for exempt in "${EXEMPT[@]}"; do
    [ "$candidate" = "$exempt" ] && return 0
  done
  return 1
}

# --- Coverage, checked before anything is scanned -----------------------------------------
#
# A guard against ZERO is not a guard against INCOMPLETENESS. Every vacuity guard in this
# repository asked "did I measure nothing?"; none asked "did I measure everything I was
# declared to measure?" — and a scan that covers eleven of twelve declared paths prints the
# same green line as one that covers all twelve.

absent_declared=()
for declared in "${SEARCH_PATHS[@]}"; do
  [ -e "$declared" ] || absent_declared+=("$declared")
done
if [ "${#absent_declared[@]}" -gt 0 ]; then
  echo "CLAIM-DRIFT FAILED: declared search path(s) do not exist, so this gate would have"
  echo "  scanned less than it claims. Update SEARCH_PATHS in the same commit as the move."
  printf '    %s\n' "${absent_declared[@]}"
  exit 2
fi

# Partition: every top-level entry is scanned or explicitly excluded. Nothing may be neither.
# This is what stops the omission class rather than the one instance of it — a new
# ARCHITECTURE.md at the root fails this gate until someone decides which side it is on.
covered_root() {
  local entry=$1 declared
  for declared in "${SEARCH_PATHS[@]}" "${OPTIONAL_PATHS[@]}" "${NOT_SCANNED[@]}"; do
    [ "$entry" = "${declared%%/*}" ] && return 0
  done
  return 1
}

unclassified=()
while IFS= read -r found; do
  found=${found#./}
  [ -n "$found" ] || continue
  covered_root "$found" || unclassified+=("$found")
done < <(find . -mindepth 1 -maxdepth 1 | sort)

if [ "${#unclassified[@]}" -gt 0 ]; then
  echo "CLAIM-DRIFT FAILED: top-level entr(ies) are neither scanned nor excluded:"
  printf '    %s\n' "${unclassified[@]}"
  echo "  A claim-bearing file must not be able to enter this repository unclassified."
  echo "  Add each to SEARCH_PATHS, or to NOT_SCANNED with the reason it carries no claim."
  exit 2
fi

# The exemption list is a declared set too: an entry naming a file that no longer exists is
# a hole nobody is watching, and it silently widens the day a new file takes that path.
absent_exempt=()
for exempt in "${EXEMPT[@]}"; do
  [ -f "$exempt" ] || absent_exempt+=("$exempt")
done
if [ "${#absent_exempt[@]}" -gt 0 ]; then
  echo "CLAIM-DRIFT FAILED: exempt file(s) do not exist, so the exemption protects nothing:"
  printf '    %s\n' "${absent_exempt[@]}"
  exit 2
fi

# Disproven phrasings. Format: <phrase>
BANNED=(
  "defeats BLOBS.sha laundering"
  "never world-readable, not even"
  "cannot quietly rewrite"
  "one artifact to verify instead of"
  "This literal is the out-of-band anchor"
  "closed out-of-band"
  # A workflow STEP NAME is the most-read surface there is — it appears in the CI UI next
  # to a green tick. This one survived four rounds of correcting the same claim in comments,
  # because nobody greps step names.
  "out-of-band binding"
  "out-of-band anchor for the vendor"
)

# Corrections that must remain. Format: <file>::<phrase>
REQUIRED=(
  "scripts/vendor-blobs-digest.sh::the PR-head checkout cannot supply its own value"
  "ci/test-vendor-audit.sh::the PR-head checkout cannot supply its own value"
  ".github/workflows/ci.yml::the PR-head checkout cannot supply its own value"
  "scripts/vendor-audit.sh::NOT close the"
  "crates/chela-tools/src/bash.rs::NOT a credential boundary"
  "ci/gate-requirements.txt::unverified surface it claimed to shrink"
  "crates/chela-providers/src/oauth.rs::PR #20 review F4"
)

# What is actually grepped: every declared path (all verified present above) plus each optional
# path that exists.
SCAN_PATHS=("${SEARCH_PATHS[@]}")
for optional in "${OPTIONAL_PATHS[@]}"; do
  [ ! -e "$optional" ] || SCAN_PATHS+=("$optional")
done

STDERR=$(mktemp)
trap 'rm -f "$STDERR"' EXIT

# Counters name what was VERIFIED, never what was attempted — a summary line is a claim about
# the check that produced it, and "8 phrasings checked" reads as "8 phrasings absent" to
# every operator who sees it beside a green tick.
banned_verified=0
required_verified=0

for phrase in "${BANNED[@]}"; do
  # -i, because case is not the claim. The step name this gate was extended to catch came
  # back as "vendor snapshot digest (Out-Of-Band Binding)" under a case-only edit and -F
  # alone waved it through (review F4): a reader sees the same false assertion either way.
  #
  # -R, not -r. `grep -r` does not follow symlinked DIRECTORIES, so a claim reachable at
  # docs/linked/NOTES.md — where docs/linked points at a tree this gate does not scan — was
  # invisible while the run printed the same ok line (PR #47 review). A reader following the
  # link sees the false claim; the gate did not. Same incompleteness class as F3, one
  # mechanism further down: the coverage question is not only WHICH paths are declared but
  # whether the tool traverses what they contain.
  raw_hits=$(grep -RilF -- "$phrase" "${SCAN_PATHS[@]}" 2>"$STDERR")
  rc=$?
  if [ "$rc" -gt 1 ]; then
    # grep: 0 = matched, 1 = no match, >1 = could not read something. The old form sent that
    # to /dev/null, so an unreadable path counted as a clean one.
    echo "CLAIM-DRIFT FAILED: the scan for \"$phrase\" could not complete (grep exit $rc):"
    sed 's/^/    /' "$STDERR"
    exit 2
  fi
  hits=""
  while IFS= read -r candidate; do
    [ -n "$candidate" ] || continue
    is_exempt "$candidate" || hits="$hits$candidate"$'\n'
  done <<<"$raw_hits"
  hits=$(printf '%s' "$hits")
  if [ -n "$hits" ]; then
    echo "CLAIM-DRIFT FAIL:  a disproven claim has reappeared: \"$phrase\""
    printf '  %s\n' $hits
    echo "  This wording was corrected because it was false. If the underlying property"
    echo "  genuinely changed, update scripts/claim-drift-gate.sh in the same commit and say"
    echo "  why in PATCHES.md."
    FAIL=1
  else
    # Per-check, not per-run: a phrase that genuinely passed prints its own ok line, so the
    # output shows WHICH checks ran rather than only how many were intended.
    echo "CLAIM-DRIFT ok:    absent   \"$phrase\""
    banned_verified=$((banned_verified + 1))
  fi
done

for entry in "${REQUIRED[@]}"; do
  file=${entry%%::*}
  phrase=${entry#*::}
  # Case-SENSITIVE here, unlike the banned scan above, and deliberately: the capitals in
  # "does NOT stop" and "NOT a credential boundary" are the correction. Lowercasing them
  # leaves a sentence that reads as a hedge, so it should not satisfy the requirement.
  if [ ! -f "$file" ]; then
    echo "CLAIM-DRIFT FAIL:  $file is missing, so its correction cannot be verified"
    FAIL=1
  elif ! grep -qF -- "$phrase" "$file"; then
    echo "CLAIM-DRIFT FAIL:  $file no longer carries its correction: \"$phrase\""
    echo "  Deleting a correction is the same regression as restoring the false claim."
    FAIL=1
  else
    echo "CLAIM-DRIFT ok:    present  $file :: \"$phrase\""
    required_verified=$((required_verified + 1))
  fi
done

# Declared versus verified, not zero versus non-zero. An empty table still fails here, but so
# does a table of which only part was reached — which is the case a zero-check cannot see.
if [ "$banned_verified" -ne "${#BANNED[@]}" ] || [ "$required_verified" -ne "${#REQUIRED[@]}" ]; then
  FAIL=1
fi
if [ "${#BANNED[@]}" -eq 0 ] || [ "${#REQUIRED[@]}" -eq 0 ]; then
  echo "CLAIM-DRIFT FAILED: the BANNED or REQUIRED table is empty — nothing was verified"
  exit 2
fi

if [ "$FAIL" -eq 0 ]; then
  echo "CLAIM-DRIFT ok: ${#SEARCH_PATHS[@]} declared paths present and every top-level entry" \
       "classified; $banned_verified/${#BANNED[@]} disproven phrasings verified absent" \
       "(case-insensitively), $required_verified/${#REQUIRED[@]} corrections verified present"
else
  echo "CLAIM-DRIFT FAILED: $banned_verified/${#BANNED[@]} phrasings verified absent," \
       "$required_verified/${#REQUIRED[@]} corrections verified present"
fi
exit $FAIL
