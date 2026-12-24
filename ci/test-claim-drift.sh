#!/usr/bin/env bash
# Self-test: prove the claim-drift gate catches BOTH regression directions, on every surface
# it claims to cover.
#
# Direction 1: a disproven claim reappearing in an executable/CI-visible file.
# Direction 2: a correction being deleted rather than maintained — which is the sneakier
#              one, because removing text looks like cleanup.
#
# Every phrase below is written out LITERALLY rather than read from the gate's own tables.
# That is the whole point of this file: a fixture that sources its expectation from the thing
# under test cannot detect the thing under test being emptied. Reverting the commit that
# added the workflow step-name entries used to leave both the gate and this self-test green,
# because the only place the phrase existed was the table that had just been reverted
# (review T1). If a BANNED entry below is removed, the matching fixture here goes red.
#
# Operates on a scratch copy; the real tree is never modified.
set -euo pipefail
# #164 round 2 (A-I1): python 3.11+ (CI) keeps the cwd and a script's own directory off
# sys.path, so a PR-planted json.py / yaml.py / re.py cannot replace a module the python in
# this file imports. Not -I: -I also drops PYTHONPATH, which the gate-dependency self-test uses to
# simulate a missing PyYAML, and the user site, where a local PyYAML may live.
export PYTHONSAFEPATH=1
cd "$(dirname "$0")/.."
REPO=$(pwd)
SCRATCH=$(mktemp -d)
# Somewhere to park a directory that must leave the scanned tree entirely; see fixture 11.
STASH=$(mktemp -d)
trap 'rm -rf "$SCRATCH" "$STASH"' EXIT

# The gate documents 0 = clean, 1 = drift, 2 = could not run. Coverage failures must surface
# as 2, not 1: "this repository has drifted" and "this gate cannot see the whole repository"
# are different facts and an operator acts on them differently.
gate_rc() {
  local rc=0
  (cd "$SCRATCH" && scripts/claim-drift-gate.sh > /dev/null 2>&1) || rc=$?
  printf '%s' "$rc"
}

expect_rc() {
  local want=$1 desc=$2 got
  got=$(gate_rc)
  if [ "$got" != "$want" ]; then
    echo "SELF-TEST FAIL: $desc — expected exit $want, got $got"
    (cd "$SCRATCH" && scripts/claim-drift-gate.sh) || true
    exit 1
  fi
}

# Mirror everything the gate declares it reads. Kept in step with SEARCH_PATHS by the gate
# itself: a path declared there and missing here makes the baseline below exit 2.
mkdir -p "$SCRATCH"
cp -r scripts ci crates .github docs test-support tools "$SCRATCH/"
# loc-budget.d is declared in SEARCH_PATHS and may be absent (no pending raise): mirror it when present.
[ ! -d loc-budget.d ] || cp -r loc-budget.d "$SCRATCH/"
cp CLAUDE.md Cargo.toml clippy.toml NOTICE PROJECT.md README.md loc-budget.toml "$SCRATCH/"
mkdir -p "$SCRATCH/vendor"
cp vendor/MANIFEST.md "$SCRATCH/vendor/"

# 0. Baseline: the scratch copy must pass, or the later assertions prove nothing.
expect_rc 0 "baseline copy does not pass the drift gate"

# 1. A disproven phrase reappearing in a gate must fail.
printf '\n# This binding defeats BLOBS.sha laundering.\n' \
  >> "$SCRATCH/scripts/vendor-blobs-digest.sh"
expect_rc 1 "gate allowed a disproven claim to reappear in a shell gate"
cp "$REPO/scripts/vendor-blobs-digest.sh" "$SCRATCH/scripts/"

# 2. A disproven phrase reappearing in Rust source must fail too (not just shell).
printf '\n// The token is never world-readable, not even for an instant.\n' \
  >> "$SCRATCH/crates/chela-providers/src/oauth.rs"
expect_rc 1 "gate did not scan Rust sources for disproven claims"
cp "$REPO/crates/chela-providers/src/oauth.rs" "$SCRATCH/crates/chela-providers/src/"

# 3. Deleting a correction must fail — otherwise "fixing" the gate means erasing the text.
python3 - "$SCRATCH/crates/chela-tools/src/bash.rs" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read().replace("NOT a credential boundary", "a hardening step")
open(path, "w").write(text)
PY
expect_rc 1 "gate allowed a required correction to be deleted"
cp "$REPO/crates/chela-tools/src/bash.rs" "$SCRATCH/crates/chela-tools/src/"

# 4. Restored copy passes again.
expect_rc 0 "restored copy should pass"

# 4b. loc-budget.d (per-PR LOC cap raises) is optional but scanned when present. The baseline
#     above has none and passed, so absence is tolerated; a clean fragment passes; a disproven
#     phrase inside one fails, so the directory cannot become an unscanned surface.
rm -rf "$SCRATCH/loc-budget.d"
mkdir "$SCRATCH/loc-budget.d"
printf '# chela#100: raise alpha.\n[budgets]\nalpha = 1\n' > "$SCRATCH/loc-budget.d/100-x.toml"
expect_rc 0 "a clean loc-budget.d fragment should pass"
printf '# This binding defeats BLOBS.sha laundering.\n' >> "$SCRATCH/loc-budget.d/100-x.toml"
expect_rc 1 "gate did not scan loc-budget.d for disproven claims"
rm -rf "$SCRATCH/loc-budget.d"
expect_rc 0 "removing loc-budget.d again should pass"

# 5. T1 — the workflow-YAML surface, in the BANNED direction. A step NAME is the most-read
#    text in CI: it is printed beside the green tick, and nobody greps it. The phrase is
#    spelled out here rather than taken from the gate's table, so emptying that table turns
#    this fixture red instead of silently agreeing with it.
python3 - "$SCRATCH/.github/workflows/ci.yml" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
marker = "      - name: vendor verify"
assert text.count(marker) == 1, "fixture anchor moved; update this self-test"
line_end = text.index("\n", text.index(marker))
text = text[:text.index(marker)] + "      - name: vendor snapshot digest (out-of-band binding)" + text[line_end:]
open(path, "w").write(text)
PY
expect_rc 1 "gate did not catch a disproven claim in a workflow STEP NAME"
cp "$REPO/.github/workflows/ci.yml" "$SCRATCH/.github/workflows/"

# 6. T1 — the workflow-YAML surface, in the REQUIRED direction. The correction that lives in
#    ci.yml can be deleted as easily as it can be contradicted.
python3 - "$SCRATCH/.github/workflows/ci.yml" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
phrase = "the PR-head checkout cannot supply its own value"
assert phrase in text, "fixture anchor moved; update this self-test"
open(path, "w").write(text.replace(phrase, "is a strong control"))
PY
expect_rc 1 "gate allowed a correction to be deleted from a workflow file"
cp "$REPO/.github/workflows/ci.yml" "$SCRATCH/.github/workflows/"

# 7. F4 — case. The gate exists to stop a reader meeting a false assertion, and a reader does
#    not read case-sensitively. `grep -F` alone let the exact step name it was written to
#    catch back in under one capital letter.
python3 - "$SCRATCH/.github/workflows/ci.yml" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
marker = "      - name: vendor verify"
line_end = text.index("\n", text.index(marker))
text = text[:text.index(marker)] + "      - name: vendor snapshot digest (Out-Of-Band Binding)" + text[line_end:]
open(path, "w").write(text)
PY
expect_rc 1 "gate missed a disproven claim that differs only in capitalisation"
cp "$REPO/.github/workflows/ci.yml" "$SCRATCH/.github/workflows/"

# 8. F3 — README.md. Omitted from SEARCH_PATHS for the whole M1 arc while the header claimed
#    the scan covered anywhere. It is the first file a human opens.
printf '\nThe pin cannot quietly rewrite itself.\n' >> "$SCRATCH/README.md"
expect_rc 1 "gate did not scan README.md"
cp "$REPO/README.md" "$SCRATCH/"

# 9. F3 — docs/. Same omission, and DESIGN.md is read as current fact by every reviewer.
printf '\nThis literal is the out-of-band anchor.\n' >> "$SCRATCH/docs/DESIGN.md"
expect_rc 1 "gate did not scan docs/"
cp "$REPO/docs/DESIGN.md" "$SCRATCH/docs/"

# 10. F3 — CLAUDE.md and PROJECT.md, the two instruction surfaces an agent reads as binding.
printf '\nOne artifact to verify instead of two.\n' >> "$SCRATCH/CLAUDE.md"
expect_rc 1 "gate did not scan CLAUDE.md"
cp "$REPO/CLAUDE.md" "$SCRATCH/"
printf '\nThe question was closed out-of-band.\n' >> "$SCRATCH/PROJECT.md"
expect_rc 1 "gate did not scan PROJECT.md"
cp "$REPO/PROJECT.md" "$SCRATCH/"

# 10a. tools/ — scanned since chela#631: tools/local-gates.sh states the invariants an
#      executor reports against, so its header is a claim surface like any gate's.
printf '\n# This binding defeats BLOBS.sha laundering.\n' >> "$SCRATCH/tools/local-gates.sh"
expect_rc 1 "gate did not scan tools/"
cp "$REPO/tools/local-gates.sh" "$SCRATCH/tools/"

# 10b. A banned phrase behind a SYMLINKED DIRECTORY inside a declared path. `grep -r` does
#      not descend a symlinked directory; `grep -R` does. The target is placed under bench/,
#      which is classified as NOT_SCANNED — so the phrase is unreachable by any path the gate
#      walks except through the link, and a reader following docs/linked meets a claim the
#      gate reported absent. Declaring a path is not the same as traversing what it contains.
mkdir -p "$SCRATCH/bench/leak"
printf 'The pin cannot quietly rewrite itself.\n' > "$SCRATCH/bench/leak/NOTES.md"
ln -s ../bench/leak "$SCRATCH/docs/linked"
expect_rc 1 "gate did not follow a symlinked directory inside a declared search path"
rm -f "$SCRATCH/docs/linked"
rm -rf "$SCRATCH/bench"
expect_rc 0 "removing the symlinked phrase should pass again"

# 11. A DECLARED path that no longer exists must be exit 2, not a quietly narrower scan.
#     This is the incompleteness case: the gate would otherwise cover eleven of twelve paths
#     and print the same line as a run that covered all twelve.
#
#     Stashed OUTSIDE the scratch tree, not renamed inside it. A renamed directory is still a
#     top-level entry, so the partition check would fire and this fixture would pass whether
#     or not the declared-path check existed — proving a property the neighbouring guard
#     happens to cover rather than the one it names.
mv "$SCRATCH/docs" "$STASH/docs"
expect_rc 2 "a declared-but-absent search path must stop the gate, not shrink it"
mv "$STASH/docs" "$SCRATCH/docs"
expect_rc 0 "restoring the declared path should pass"

# 12. An UNCLASSIFIED top-level entry must be exit 2. Widening the declared list one omission
#     at a time is how F3 happened; this makes the next new file announce itself.
printf 'A new governance document making a claim.\n' > "$SCRATCH/ARCHITECTURE.md"
expect_rc 2 "a new top-level file must be classified as scanned or excluded, not ignored"
rm -f "$SCRATCH/ARCHITECTURE.md"

# 13. An exemption naming a file that does not exist protects nothing and must be exit 2.
#     Deleted rather than renamed: a rename leaves the phrase-bearing file inside the scanned
#     set under a path the exemption no longer matches, so the gate would exit 1 on the drift
#     it now sees and this fixture would pass without the coverage check existing at all.
rm -f "$SCRATCH/ci/test-claim-drift.sh"
expect_rc 2 "a stale EXEMPT entry must stop the gate"
cp "$REPO/ci/test-claim-drift.sh" "$SCRATCH/ci/"

# 14. Restored copy passes again, so every failure above was the fixture and not the tree.
expect_rc 0 "restored copy should pass"

# 14b. chela#419: patches.d/ is the same dated log as PATCHES.md, one row per file, so it is OUT of
#      scope for the same reason. Superset: a quotation of a disproven phrase passes whether it
#      sits in PATCHES.md or in a fragment; and the gate still classifies the directory (deleting
#      its NOT_SCANNED entry must stop the gate, exit 2, instead of scanning or ignoring it).
PHRASE_ROW='| 2026-01-02 | README.md | corrected: it said "This binding defeats BLOBS.sha laundering." | false claim |'
printf '%s\n' "$PHRASE_ROW" > "$SCRATCH/PATCHES.md"
expect_rc 0 "a disproven phrase quoted in PATCHES.md must stay out of scope"
rm -f "$SCRATCH/PATCHES.md"
mkdir "$SCRATCH/patches.d"; printf '%s\n' "$PHRASE_ROW" > "$SCRATCH/patches.d/100-x.md"
expect_rc 0 "the same row in a patches.d fragment must give the same result as in PATCHES.md"
python3 - "$SCRATCH/scripts/claim-drift-gate.sh" <<'PY'
import sys
p = sys.argv[1]
t = open(p).read()
if "  PATCHES.md\n  patches.d\n)" not in t:
    sys.exit("patches.d is not in NOT_SCANNED of the gate")
open(p, "w").write(t.replace("  PATCHES.md\n  patches.d\n)", "  PATCHES.md\n)"))
PY
expect_rc 2 "patches.d must be classified by the gate (unclassified top-level entry)"
cp "$REPO/scripts/claim-drift-gate.sh" "$SCRATCH/scripts/"
rm -rf "$SCRATCH/patches.d"
expect_rc 0 "restored copy should pass"

# 15. PATCHES.md must stay OUT of scope: a dated log has to be able to quote the old claim.
#     (The real PATCHES.md does exactly that, and the gate passes on the real tree.)
if ! scripts/claim-drift-gate.sh > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: the real tree must pass, PATCHES.md quotations included"; exit 1
fi

echo "SELF-TEST ok: claim-drift gate catches a reappearing false claim (shell, Rust, workflow step names, README, docs/, CLAUDE.md, PROJECT.md, tools/), catches it under a case-only edit, catches a deleted correction (Rust and workflow), refuses a declared-but-absent path, an unclassified top-level entry and a stale exemption, and tolerates PATCHES.md history and patches.d fragments (same result as PATCHES.md, classified by the gate)"
