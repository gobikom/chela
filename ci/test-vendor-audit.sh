#!/usr/bin/env bash
# Self-test (M1/AC1): prove vendor-audit.sh actually fails on each violation class.
# A governance gate that cannot fail proves nothing. Restores every fixture on exit.
set -euo pipefail
# #164 round 2 (A-I1): python 3.11+ (CI) keeps the cwd and a script's own directory off
# sys.path, so a PR-planted json.py / yaml.py / re.py cannot replace a module the python in
# this file imports. Not -I: -I also drops PYTHONPATH, which the gate-dependency self-test uses to
# simulate a missing PyYAML, and the user site, where a local PyYAML may live.
export PYTHONSAFEPATH=1
cd "$(dirname "$0")/.."

PRISTINE=vendor/claw-code-f77886a/rust/crates/api/src/error.rs
BACKUP=$(mktemp)
STRAY=crates/chela-transport/src/__vendor_audit_stray.rs
cp "$PRISTINE" "$BACKUP"

# chela#1056: every scratch directory is registered here and removed by whichever EXIT trap
# is armed, so no case leaks one (each trap below calls cleanup_tmp_dirs). A name-setting
# helper, not `$(...)`: a subshell could not append to the list.
TMP_DIRS=()
mk_tmp_dir() { # $1 = name of the variable that receives the path
  local dir
  dir=$(mktemp -d) || exit 1
  TMP_DIRS+=("$dir")
  printf -v "$1" '%s' "$dir"
}
cleanup_tmp_dirs() {
  local dir
  for dir in ${TMP_DIRS[@]+"${TMP_DIRS[@]}"}; do rm -rf "$dir"; done
  return 0
}
trap 'cp "$BACKUP" "$PRISTINE"; rm -f "$BACKUP" "$STRAY"; cleanup_tmp_dirs' EXIT

# chela#1024: in-place sed that runs on GNU and on macOS (BSD sed needs a suffix with -i).
# chela#1056: and it fails when the script changed nothing, so a fixture that no longer
# matches the MANIFEST cannot turn a case into a silent no-op.
sed_i() { # $1 = script, $2 = file
  sed -i.sedbak "$1" "$2"
  if cmp -s "$2" "$2.sedbak"; then
    rm -f "$2.sedbak"
    echo "sed_i: pattern did not match in $2" >&2
    exit 1
  fi
  rm -f "$2.sedbak"
}

expect_fail() { # $1 = description
  if scripts/vendor-audit.sh > /dev/null 2>&1; then
    echo "SELF-TEST FAIL: audit passed despite $1"; exit 1
  fi
}

# 1. A tampered pristine vendor copy must be caught.
printf '\n// tampered\n' >> "$PRISTINE"
expect_fail "a modified vendor/ copy"
cp "$BACKUP" "$PRISTINE"

# 2. A crates file absent from MANIFEST must be caught.
echo '//! stray file with no MANIFEST row' > "$STRAY"
expect_fail "an unmapped crates/ file"
rm -f "$STRAY"

# 3. F6 regression — laundering a tampered vendored file by regenerating BLOBS.sha must
#    NOT pass. The audit alone cannot catch this (BLOBS.sha ships in the same PR), so the
#    workflow pins the expected SHA-256 of BLOBS.sha out-of-band. Simulate the laundering
#    attack: tamper a vendored file, regenerate BLOBS.sha, confirm the audit is fooled but
#    the digest binding is not.
BLOBS=vendor/claw-code-f77886a/BLOBS.sha
BLOBS_BACKUP=$(mktemp)
cp "$BLOBS" "$BLOBS_BACKUP"
# The anchor comes from the ENVIRONMENT first — `.github/workflows/ci.yml` passes the resolved
# `vars.EXPECTED_BLOBS_SHA256` into this step. The workflow parse below is the fallback, and it
# is now only reachable for a workflow that still carries a literal.
#
# It used to be the ONLY path, which broke the moment chela#21 moved the digest out of the
# workflow and into a repository variable: `yaml.safe_load` returns the uninterpolated text
# `${{ vars.EXPECTED_BLOBS_SHA256 }}`, which is non-empty, so the `-z` guard below waved it
# through and every digest assertion in this file then ran against a garbage anchor.
ANCHOR_SOURCE="the EXPECTED_BLOBS_SHA256 environment variable"
PINNED=${EXPECTED_BLOBS_SHA256:-}
if [ -z "$PINNED" ]; then
ANCHOR_SOURCE="a literal in a workflow file"
PINNED=$(python3 - <<'PYEOF'
import glob, sys
try:
    import yaml
except ImportError:
    # Hard fail with a readable message rather than an unhandled traceback. This script
    # already aborted under `set -e`, so behaviour is unchanged — but a gate should say
    # why it could not run.
    #
    # The PROPERTY this upholds: a gate must never degrade to a silent pass when a
    # dependency is missing. On this record that property is upheld here by hand, per
    # script; the mechanism that verifies it across every gate lands on record two
    # (chela#22). Nothing on this record checks it for you.
    print("PyYAML is unavailable, so the pinned digest could not be read", file=sys.stderr)
    sys.exit(2)

for path in glob.glob(".github/workflows/*.yml"):
    doc = yaml.safe_load(open(path))
    for job in (doc.get("jobs") or {}).values():
        for step in (job.get("steps") or []):
            value = (step.get("env") or {}).get("EXPECTED_BLOBS_SHA256")
            if value:
                print(value)
                raise SystemExit
PYEOF
)
fi
if [ -z "$PINNED" ]; then
  cp "$BLOBS_BACKUP" "$BLOBS"; rm -f "$BLOBS_BACKUP"
  echo "SELF-TEST FAIL: no EXPECTED_BLOBS_SHA256 supplied by the environment and none pinned"
  echo "  in any workflow. Set the repository variable, or pass the value into this step."
  exit 1
fi

# An UNRESOLVED `${{ … }}` template is not an anchor. It is non-empty, so nothing above
# rejects it, and every digest assertion downstream would then run against text that cannot
# match any file — including the NEGATIVE one in case 3, which asserts the binding REJECTS a
# laundered BLOBS.sha. That assertion passes trivially when the anchor is garbage, so it would
# have gone green while testing nothing. A guard that cannot fail proves nothing; a guard that
# passes for a reason other than the one it names is worse, because its green tick is read as
# evidence. Refused explicitly rather than tolerated.
DIGEST_ANCHOR_AVAILABLE=1
case "$PINNED" in
  *'${{'*)
    if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
      cp "$BLOBS_BACKUP" "$BLOBS"; rm -f "$BLOBS_BACKUP"
      echo "SELF-TEST FAIL: the anchor resolved to an uninterpolated template from"
      echo "  ${ANCHOR_SOURCE}:"
      echo "      $PINNED"
      echo "  In CI this means the workflow step did not pass vars.EXPECTED_BLOBS_SHA256 into"
      echo "  this script, or the repository variable is unset. Skipping the digest assertions"
      echo "  here would leave the laundering check green while testing nothing, so this is a"
      echo "  hard failure — CI is exactly where this must not be waved through."
      exit 1
    fi
    DIGEST_ANCHOR_AVAILABLE=0
    echo "SELF-TEST note: digest-binding assertions SKIPPED — no anchor is available locally."
    echo "                ${ANCHOR_SOURCE} yielded an uninterpolated template, which only CI"
    echo "                resolves. Cases 3 and 8 below verify NOTHING about the digest on"
    echo "                this run. Everything else still runs. Set EXPECTED_BLOBS_SHA256 to"
    echo "                the value from Settings > Actions > Variables to exercise them."
    ;;
esac
# #164: from here on every audit run is a local one unless a case sets GITHUB_ACTIONS itself. The scratch
# trees below are not git checkouts, which the record check refuses in Actions.
unset GITHUB_ACTIONS

trap 'cp "$BACKUP" "$PRISTINE"; cp "$BLOBS_BACKUP" "$BLOBS"; rm -f "$BACKUP" "$BLOBS_BACKUP" "$STRAY"; cleanup_tmp_dirs' EXIT

printf '\n// laundered\n' >> "$PRISTINE"
# Regenerate BLOBS.sha so the audit's own list agrees with the tampered file.
{
  head -5 "$BLOBS_BACKUP"
  ( cd vendor/claw-code-f77886a && find . -type f ! -name BLOBS.sha | sed 's|^\./||' | sort \
    | while read -r f; do printf '%s  %s\n' "$(git hash-object "$f")" "$f"; done )
} > "$BLOBS"

if ! scripts/vendor-audit.sh > /dev/null 2>&1; then
  echo "SELF-TEST note: audit also caught the laundered snapshot (belt and braces)"
fi
if [ "$DIGEST_ANCHOR_AVAILABLE" = 1 ]; then
  if scripts/vendor-blobs-digest.sh "$PINNED" > /dev/null 2>&1; then
    echo "SELF-TEST FAIL: regenerated BLOBS.sha passed the out-of-band digest binding"; exit 1
  fi
fi
cp "$BACKUP" "$PRISTINE"
cp "$BLOBS_BACKUP" "$BLOBS"

# 4. C2 regression: an EMPTY recorded list must refuse, not report success. With the
#    snapshot deleted and BLOBS.sha truncated to its header, the audit printed
#    "pristine: 0 vendored files match their recorded blobs" and exited 0 — the whole
#    vendored-code governance passing on nothing, while the same run printed "BLOBS.sha
#    still enforced". Enumerating what exists cannot detect that everything is absent.
mk_tmp_dir C2_TREE
mkdir -p "$C2_TREE"
cp -r scripts ci crates vendor NOTICE PATCHES.md "$C2_TREE/" 2>/dev/null
rm -rf "$C2_TREE/vendor/claw-code-f77886a/rust"
head -5 "$BLOBS" > "$C2_TREE/vendor/claw-code-f77886a/BLOBS.sha"
c2_output=$(cd "$C2_TREE" && scripts/vendor-audit.sh 2>&1 || true)
if (cd "$C2_TREE" && scripts/vendor-audit.sh > /dev/null 2>&1); then
  rm -rf "$C2_TREE"
  echo "SELF-TEST FAIL: audit passed on an empty snapshot with an empty recorded list"; exit 1
fi
if ! grep -q "records no blobs" <<<"$c2_output"; then
  rm -rf "$C2_TREE"
  echo "SELF-TEST FAIL: empty recorded list must be named as the reason, got:"
  printf '%s\n' "$c2_output"; exit 1
fi
# The declared-vs-present check must independently notice the missing sources, so the
# refusal does not rest on one guard.
if ! grep -q "not recorded in the snapshot" <<<"$c2_output"; then
  rm -rf "$C2_TREE"
  echo "SELF-TEST FAIL: MANIFEST-declared sources must be reported missing, got:"
  printf '%s\n' "$c2_output"; exit 1
fi
rm -rf "$C2_TREE"

# 4b. No "ok" line may appear on a zero denominator, and none may contradict a FAIL in the
#     same run. In the C2 tree the audit printed "pristine: 0 vendored files match" and
#     "upstream: 0 recorded blobs match" one line below the FAIL saying the list was empty,
#     plus "16 MANIFEST-mapped sources present" in the run reporting 16 of them missing.
#     Exit code was right; the output reassured while failing.
mk_tmp_dir C2B_TREE
cp -r scripts ci crates vendor NOTICE PATCHES.md "$C2B_TREE/" 2>/dev/null
rm -rf "$C2B_TREE/vendor/claw-code-f77886a/rust"
head -5 "$BLOBS" > "$C2B_TREE/vendor/claw-code-f77886a/BLOBS.sha"
# chela#1024: an empty HOME, so no MANIFEST pin repo (`local: ~/...`) is present and every pin
# is skipped on any machine — the pins line below is then printed on goko too, where the pin
# repos exist and it used to be skipped.
mk_tmp_dir NO_PINS_HOME
c2b_output=$(cd "$C2B_TREE" && HOME="$NO_PINS_HOME" scripts/vendor-audit.sh 2>&1 || true)
while IFS= read -r line; do
  case "$line" in
    *"ok:"*": 0 "*|*"ok:"*" 0/"*)
      echo "SELF-TEST FAIL: an ok line reports a zero denominator: $line"; exit 1 ;;
  esac
done <<<"$(grep 'ok:' <<<"$c2b_output" || true)"
if grep -q 'ok:.*sources present' <<<"$c2b_output"; then
  echo "SELF-TEST FAIL: 'sources present' reported ok while sources were missing"; exit 1
fi
# And the skipped-upstream note must not claim enforcement when nothing is recorded.
if grep -q 'BLOBS.sha still enforced' <<<"$c2b_output"; then
  echo "SELF-TEST FAIL: note claims BLOBS.sha is enforced while it records nothing"; exit 1
fi
# chela#1024: the pins line must be there and say so — the whole line, so a reworded line
# fails here instead of turning the check into a no-op.
PINS_SKIPPED='^VENDOR-AUDIT ok:   pins:   all [1-9][0-9]* pin\(s\) skipped \(upstream repos not present; '
if ! grep -Eq "${PINS_SKIPPED}BLOBS\.sha records nothing, see the failure above\)\$" <<<"$c2b_output"; then
  echo "SELF-TEST FAIL: with every pin skipped and an empty BLOBS.sha, the pins line must say it records nothing, got:"
  printf '%s\n' "$c2b_output"; exit 1
fi
# T-A1 (chela#1024): BLOBS.sha MISSING, and a `declared_blobs=1` inherited from the caller's
# environment. The audit must fail, must not print "still enforced" anywhere (the inherited
# count used to reach the pins line), and the pins line must say the file is missing, not
# that it "records nothing".
rm -f "$C2B_TREE/vendor/claw-code-f77886a/BLOBS.sha"
a1_rc=0
a1_output=$(cd "$C2B_TREE" && env -u VENDOR_BLOBS_CONTENT_B64 HOME="$NO_PINS_HOME" declared_blobs=1 scripts/vendor-audit.sh 2>&1) || a1_rc=$?
rm -rf "$C2B_TREE"
if [ "$a1_rc" -ne 1 ]; then
  echo "SELF-TEST FAIL: a missing BLOBS.sha must exit 1, got $a1_rc:"; printf '%s\n' "$a1_output"; exit 1
fi
if grep -q 'still enforced' <<<"$a1_output"; then
  echo "SELF-TEST FAIL: declared_blobs=1 from the environment made a run with no BLOBS.sha claim it is enforced:"
  printf '%s\n' "$a1_output"; exit 1
fi
if ! grep -Eq "${PINS_SKIPPED}BLOBS\.sha is missing, see the failure above\)\$" <<<"$a1_output"; then
  echo "SELF-TEST FAIL: with BLOBS.sha missing the pins line must say it is missing, got:"
  printf '%s\n' "$a1_output"; exit 1
fi
# 4c. chela#874, the other direction: on the real tree BLOBS.sha records blobs, so when every
#     pin is skipped (no upstream repos, e.g. off the goko runner) the pins line must still say
#     the list is enforced. Guards against "fixing" the C2B note by dropping the clause, which
#     would make the normal off-goko run understate what is checked. chela#1024: run with the
#     empty HOME so every pin is skipped on every runner; the line must appear, whole.
real_output=$(HOME="$NO_PINS_HOME" scripts/vendor-audit.sh 2>&1 || true)
rmdir "$NO_PINS_HOME" 2>/dev/null || true
if ! grep -Eq "${PINS_SKIPPED}BLOBS\.sha still enforced\)\$" <<<"$real_output"; then
  echo "SELF-TEST FAIL: all pins skipped on the real tree, but the pins line does not say BLOBS.sha is enforced:"
  printf '%s\n' "$real_output"; exit 1
fi

# 5. L1 regression: "mapped: 0 ... ok" would report success having compared nothing. It was
#    backstopped by the DEST check, which is luck rather than design.
mk_tmp_dir L1_TREE
mkdir -p "$L1_TREE/crates"
cp -r scripts vendor NOTICE PATCHES.md "$L1_TREE/" 2>/dev/null
l1_output=$(cd "$L1_TREE" && scripts/vendor-audit.sh 2>&1 || true)
if grep -q "mapped: 0" <<<"$l1_output"; then
  rm -rf "$L1_TREE"
  echo "SELF-TEST FAIL: audit reported 'mapped: 0' as ok:"
  printf '%s\n' "$l1_output"; exit 1
fi
if ! grep -q "found no .rs files" <<<"$l1_output"; then
  rm -rf "$L1_TREE"
  echo "SELF-TEST FAIL: an empty crates tree must be named as the reason, got:"
  printf '%s\n' "$l1_output"; exit 1
fi
rm -rf "$L1_TREE"

# 6. chela#39: a COPY row must be VERIFIED byte-identical, not merely declared so. Perturb
#    the DESTINATION file, not the vendor/ copy — perturbing vendor/ trips PRISTINE first,
#    so the test would pass for a reason unrelated to the new COPY check. Assert PRISTINE
#    stays green while the new check fails.
COPY_DEST=crates/chela-providers/src/sse.rs
COPY_DEST_BACKUP=$(mktemp)
cp "$COPY_DEST" "$COPY_DEST_BACKUP"
trap 'cp "$COPY_DEST_BACKUP" "$COPY_DEST"; rm -f "$COPY_DEST_BACKUP" "$BACKUP" "$BLOBS_BACKUP"; cleanup_tmp_dirs' EXIT
printf '\n// vendor-audit self-test perturbation\n' >> "$COPY_DEST"
copy_output=$(scripts/vendor-audit.sh 2>&1 || true)
# The remaining assertion branches deliberately do NOT disarm the trap before exiting — the
# still-armed trap restores COPY_DEST *and* cleans up $BACKUP/$BLOBS_BACKUP in one place, so
# a failure here doesn't leak the earlier cases' temp files (round-2 finding: the old inline
# restores disarmed the trap first, so those two files were never cleaned on this path).
if scripts/vendor-audit.sh > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: audit passed despite a perturbed COPY destination"; exit 1
fi
if ! grep -q "COPY row claims byte-identical but differs" <<<"$copy_output"; then
  echo "SELF-TEST FAIL: a perturbed COPY destination must be named as the reason, got:"
  printf '%s\n' "$copy_output"; exit 1
fi
if ! grep -q "ok:.*pristine:" <<<"$copy_output" || grep -q "vendor copy modified" <<<"$copy_output"; then
  echo "SELF-TEST FAIL: PRISTINE must stay green when only the destination is perturbed, got:"
  printf '%s\n' "$copy_output"; exit 1
fi
cp "$COPY_DEST_BACKUP" "$COPY_DEST"

# 6b. The destination-missing branch is a distinct code path from "differs" (6) and
#     "upstream missing" (7) — a dev can delete/move a mapped dest without touching the
#     MANIFEST. The pre-existing DEST check also fires here with a different message, so
#     this asserts the COPY-specific message, not just a non-zero exit.
rm -f "$COPY_DEST"
missing_dest_output=$(scripts/vendor-audit.sh 2>&1 || true)
if scripts/vendor-audit.sh > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: audit passed despite a missing COPY destination"; exit 1
fi
if ! grep -q "COPY row's destination missing" <<<"$missing_dest_output"; then
  echo "SELF-TEST FAIL: a missing COPY destination must be named as the reason, got:"
  printf '%s\n' "$missing_dest_output"; exit 1
fi
cp "$COPY_DEST_BACKUP" "$COPY_DEST"; rm -f "$COPY_DEST_BACKUP"; trap 'cleanup_tmp_dirs' EXIT

# 7. A COPY row whose upstream source does not exist under the snapshot must fail too — an
#    unverifiable claim is not a pass. Retarget the row at a path that never existed rather
#    than touching any file under vendor/, so this stays isolated from PRISTINE (it does
#    also incidentally trip the pre-existing declared-vs-present check, since the retargeted
#    path won't appear in BLOBS.sha either — the assertion below checks for the COPY check's
#    OWN message specifically, not just a non-zero exit, so that overlap doesn't weaken it).
MANIFEST_BACKUP=$(mktemp)
cp vendor/MANIFEST.md "$MANIFEST_BACKUP"
trap 'cp "$MANIFEST_BACKUP" vendor/MANIFEST.md; rm -f "$MANIFEST_BACKUP" "$BACKUP" "$BLOBS_BACKUP"; cleanup_tmp_dirs' EXIT
sed_i 's#| rust/crates/api/src/sse\.rs |#| rust/crates/api/src/sse-does-not-exist.rs |#' vendor/MANIFEST.md
missing_output=$(scripts/vendor-audit.sh 2>&1 || true)
if scripts/vendor-audit.sh > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: audit passed despite a COPY row citing a missing upstream source"; exit 1
fi
if ! grep -q "COPY row's upstream source missing under the snapshot" <<<"$missing_output"; then
  echo "SELF-TEST FAIL: a missing upstream source must be named as the reason, got:"
  printf '%s\n' "$missing_output"; exit 1
fi
cp "$MANIFEST_BACKUP" vendor/MANIFEST.md; rm -f "$MANIFEST_BACKUP"; trap 'cleanup_tmp_dirs' EXIT

# 7c. A blank src or dest column (a MANIFEST formatting defect) must be counted and failed,
#     never silently dropped — dropping it would let copy_declared stay above zero from
#     the OTHER valid COPY rows while this unverifiable one vanishes with no trace, which is
#     the exact "claim outruns check" shape chela#39 is filed about.
BLANK_BACKUP=$(mktemp)
cp vendor/MANIFEST.md "$BLANK_BACKUP"
trap 'cp "$BLANK_BACKUP" vendor/MANIFEST.md; rm -f "$BLANK_BACKUP" "$BACKUP" "$BLOBS_BACKUP"; cleanup_tmp_dirs' EXIT
sed_i 's#| rust/crates/api/src/sse\.rs |#|  |#' vendor/MANIFEST.md
blank_output=$(scripts/vendor-audit.sh 2>&1 || true)
if scripts/vendor-audit.sh > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: audit passed despite a COPY row with a blank source column"; exit 1
fi
if ! grep -q "COPY row has a blank src or dest column" <<<"$blank_output"; then
  echo "SELF-TEST FAIL: a blank COPY source column must be named as the reason, got:"
  printf '%s\n' "$blank_output"; exit 1
fi
cp "$BLANK_BACKUP" vendor/MANIFEST.md; rm -f "$BLANK_BACKUP"; trap 'cleanup_tmp_dirs' EXIT

# 7d. The source column is MANIFEST text, not trusted input. Re-pointing it at the row's OWN
#     destination would make cmp tautologically "verify" a file against itself; re-pointing
#     it outside the recognised rust/|rusty- prefix is a path-traversal-shaped existence
#     oracle. This case exercises the PREFIX rejection specifically — the path used here
#     (`../../...`) never reaches the dedicated `*..*` check below it (case 7e2 does).
REPOINT_BACKUP=$(mktemp)
cp vendor/MANIFEST.md "$REPOINT_BACKUP"
trap 'cp "$REPOINT_BACKUP" vendor/MANIFEST.md; rm -f "$REPOINT_BACKUP" "$BACKUP" "$BLOBS_BACKUP"; cleanup_tmp_dirs' EXIT
sed_i 's#| rust/crates/api/src/sse\.rs |#| ../../crates/chela-providers/src/sse.rs |#' vendor/MANIFEST.md
repoint_output=$(scripts/vendor-audit.sh 2>&1 || true)
if scripts/vendor-audit.sh > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: audit passed despite a COPY row re-pointed outside the vendor snapshot"; exit 1
fi
if ! grep -q "COPY row's source path is not a recognised vendor-mapped path" <<<"$repoint_output"; then
  echo "SELF-TEST FAIL: a re-pointed COPY source must be named as the reason, got:"
  printf '%s\n' "$repoint_output"; exit 1
fi
cp "$REPOINT_BACKUP" vendor/MANIFEST.md; rm -f "$REPOINT_BACKUP"; trap 'cleanup_tmp_dirs' EXIT

# 7e. The prefix check (7d) and the traversal check are two DIFFERENT guards — a src that
#     starts with the recognised `rust/` prefix but still contains a `..` segment reaches the
#     prefix check's `;;` no-op and would sail through if the dedicated `*..*` check below it
#     were ever dropped in a refactor. `../../...` (case 7d) never exercises this second
#     guard at all, so it is otherwise completely unpinned by CI.
TRAVERSAL_BACKUP=$(mktemp)
cp vendor/MANIFEST.md "$TRAVERSAL_BACKUP"
trap 'cp "$TRAVERSAL_BACKUP" vendor/MANIFEST.md; rm -f "$TRAVERSAL_BACKUP" "$BACKUP" "$BLOBS_BACKUP"; cleanup_tmp_dirs' EXIT
sed_i 's#| rust/crates/api/src/sse\.rs |#| rust/../../../etc/passwd |#' vendor/MANIFEST.md
traversal_output=$(scripts/vendor-audit.sh 2>&1 || true)
if scripts/vendor-audit.sh > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: audit passed despite a COPY row source containing a traversal segment"; exit 1
fi
if ! grep -q "COPY row's source path contains a path-traversal segment" <<<"$traversal_output"; then
  echo "SELF-TEST FAIL: a traversal segment in a prefix-passing COPY source must be named as the reason, got:"
  printf '%s\n' "$traversal_output"; exit 1
fi
cp "$TRAVERSAL_BACKUP" vendor/MANIFEST.md; rm -f "$TRAVERSAL_BACKUP"; trap 'cleanup_tmp_dirs' EXIT

# 7f. The two round-1 self-test cases (7c) only exercised ONE column blank at a time. A COPY
#     row with BOTH src and dest blank is a distinct case: field-by-field it is indistinguishable
#     from the "copy_rows is itself empty" sentinel the zero-rows guard (7b) relies on, so the
#     loop must gate on that emptiness ONCE, before iterating — not by re-testing blankness
#     per row — or this exact row silently vanishes the same way the round-1 Critical did.
BOTHBLANK_BACKUP=$(mktemp)
cp vendor/MANIFEST.md "$BOTHBLANK_BACKUP"
trap 'cp "$BOTHBLANK_BACKUP" vendor/MANIFEST.md; rm -f "$BOTHBLANK_BACKUP" "$BACKUP" "$BLOBS_BACKUP"; cleanup_tmp_dirs' EXIT
sed_i 's#| rust/crates/api/src/sse\.rs | `d7334cd5e4379b254828eec21bc7189c5eac740c` | crates/chela-providers/src/sse\.rs |#|  | `d7334cd5e4379b254828eec21bc7189c5eac740c` |  |#' vendor/MANIFEST.md
if grep -q '| rust/crates/api/src/sse\.rs |' vendor/MANIFEST.md; then
  echo "SELF-TEST FAIL: fixture setup did not blank both columns of the sse.rs COPY row"; exit 1
fi
bothblank_output=$(scripts/vendor-audit.sh 2>&1 || true)
if scripts/vendor-audit.sh > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: audit passed despite a COPY row with BOTH columns blank"; exit 1
fi
if ! grep -q "COPY row has a blank src or dest column" <<<"$bothblank_output"; then
  echo "SELF-TEST FAIL: a both-columns-blank COPY row must be named as the reason, got:"
  printf '%s\n' "$bothblank_output"; exit 1
fi
if grep -q "ok:.*copy:.*2/2" <<<"$bothblank_output"; then
  echo "SELF-TEST FAIL: the vanished both-blank row must not let copy: silently report a reduced denominator as ok, got:"
  printf '%s\n' "$bothblank_output"; exit 1
fi
cp "$BOTHBLANK_BACKUP" vendor/MANIFEST.md; rm -f "$BOTHBLANK_BACKUP"; trap 'cleanup_tmp_dirs' EXIT

# 7b. L1/C2-shaped vacuity guard, specific to this check: if every COPY row disappeared from
#     the MANIFEST (typo'd treatment column, a bad edit, a future refactor), the audit must
#     refuse — not silently report success having cmp'd nothing. Retype all 3 current COPY
#     rows to MODIFIED in a scratch copy of the tree, so no COPY rows survive parsing (this
#     also incidentally trips the pre-existing dated-PATCHES-entry check, since the retyped
#     rows now read as MODIFIED with no PATCHES row — the assertion below checks for the
#     vacuity guard's own message specifically, so that overlap doesn't weaken it).
mk_tmp_dir COPY_ZERO_TREE
cp -r scripts ci crates vendor NOTICE PATCHES.md "$COPY_ZERO_TREE/" 2>/dev/null
sed_i 's/| COPY |/| MODIFIED |/g' "$COPY_ZERO_TREE/vendor/MANIFEST.md"
if grep -q '| COPY |' "$COPY_ZERO_TREE/vendor/MANIFEST.md"; then
  rm -rf "$COPY_ZERO_TREE"
  echo "SELF-TEST FAIL: fixture setup did not retype all COPY rows — test is not exercising a zero-COPY-rows tree"; exit 1
fi
copy_zero_output=$(cd "$COPY_ZERO_TREE" && scripts/vendor-audit.sh 2>&1 || true)
if (cd "$COPY_ZERO_TREE" && scripts/vendor-audit.sh > /dev/null 2>&1); then
  rm -rf "$COPY_ZERO_TREE"
  echo "SELF-TEST FAIL: audit passed on a tree with zero COPY rows"; exit 1
fi
if ! grep -q "found no COPY rows in MANIFEST" <<<"$copy_zero_output"; then
  rm -rf "$COPY_ZERO_TREE"
  echo "SELF-TEST FAIL: a zero-COPY-rows tree must be named as the reason, got:"
  printf '%s\n' "$copy_zero_output"; exit 1
fi
if grep -q "ok:.*copy:.*0/0" <<<"$copy_zero_output"; then
  rm -rf "$COPY_ZERO_TREE"
  echo "SELF-TEST FAIL: an ok line reports a zero denominator for the copy check"; exit 1
fi
rm -rf "$COPY_ZERO_TREE"

# 7g. chela#1056: a MANIFEST local-repo hint is repository text and is never executed. A
#     backtick command in the hint of a throwaway tree must not run (the marker file it would
#     create must not exist afterwards), and a hint the audit cannot interpret fails the audit:
#     a pin that cannot be checked is not a skip. 7g-b: a relative hint fails the same way.
#     7g-c (control): a supported hint to an absent repository is still only a skip.
mk_tmp_dir HINT_TREE
mk_tmp_dir HINT_HOME
cp -r scripts ci crates vendor NOTICE PATCHES.md "$HINT_TREE/" 2>/dev/null
HINT_MARKER="$HINT_TREE/hint-command-ran"
printf '%s\n' "| hint-probe | probe repo (local: \`touch $HINT_MARKER\`) | \`0123456789abcdef0123456789abcdef01234567\` | MIT | none |" >> "$HINT_TREE/vendor/MANIFEST.md"
hint_rc=0
hint_output=$(cd "$HINT_TREE" && HOME="$HINT_HOME" scripts/vendor-audit.sh 2>&1) || hint_rc=$?
if [ -e "$HINT_MARKER" ]; then
  echo "SELF-TEST FAIL: a command in a MANIFEST local-repo hint was executed (marker file created)"; exit 1
fi
if [ "$hint_rc" -eq 0 ]; then
  echo "SELF-TEST FAIL: audit passed with a MANIFEST pin whose local hint is a command, got:"
  printf '%s\n' "$hint_output"; exit 1
fi
if ! grep -q "VENDOR-AUDIT FAIL: .*hint-probe.*unsupported local hint" <<<"$hint_output"; then
  echo "SELF-TEST FAIL: a hint with a command must fail as unsupported, got:"
  printf '%s\n' "$hint_output"; exit 1
fi
if grep -q "pin check skipped for hint-probe" <<<"$hint_output"; then
  echo "SELF-TEST FAIL: an unsupported hint must not be reported as a skipped pin, got:"
  printf '%s\n' "$hint_output"; exit 1
fi

# 7g-b. A relative hint is unsupported too.
mk_tmp_dir HINT_REL_TREE
cp -r scripts ci crates vendor NOTICE PATCHES.md "$HINT_REL_TREE/" 2>/dev/null
printf '%s\n' "| hint-probe | probe repo (local: repos/hint-probe) | \`0123456789abcdef0123456789abcdef01234567\` | MIT | none |" >> "$HINT_REL_TREE/vendor/MANIFEST.md"
hint_rel_rc=0
hint_rel_output=$(cd "$HINT_REL_TREE" && HOME="$HINT_HOME" scripts/vendor-audit.sh 2>&1) || hint_rel_rc=$?
if [ "$hint_rel_rc" -eq 0 ]; then
  echo "SELF-TEST FAIL: audit passed with a MANIFEST pin whose local hint is relative, got:"
  printf '%s\n' "$hint_rel_output"; exit 1
fi
if ! grep -q "VENDOR-AUDIT FAIL: .*hint-probe.*unsupported local hint" <<<"$hint_rel_output"; then
  echo "SELF-TEST FAIL: a relative hint must fail as unsupported, got:"
  printf '%s\n' "$hint_rel_output"; exit 1
fi

# 7g-c. Control: a supported hint to a repository that is absent stays a skip, adds no failure.
mk_tmp_dir HINT_ABS_TREE
mk_tmp_dir HINT_ABS_HOME
cp -r scripts ci crates vendor NOTICE PATCHES.md "$HINT_ABS_TREE/" 2>/dev/null
hint_base_rc=0
(cd "$HINT_ABS_TREE" && HOME="$HINT_ABS_HOME" scripts/vendor-audit.sh > /dev/null 2>&1) || hint_base_rc=$?
printf '%s\n' "| hint-probe | probe repo (local: ~/no-such-repo-hint-probe) | \`0123456789abcdef0123456789abcdef01234567\` | MIT | none |" >> "$HINT_ABS_TREE/vendor/MANIFEST.md"
hint_abs_rc=0
hint_abs_output=$(cd "$HINT_ABS_TREE" && HOME="$HINT_ABS_HOME" scripts/vendor-audit.sh 2>&1) || hint_abs_rc=$?
if ! grep -q "pin check skipped for hint-probe — .* not present" <<<"$hint_abs_output"; then
  echo "SELF-TEST FAIL: a supported hint to an absent repository must be reported as a skip, got:"
  printf '%s\n' "$hint_abs_output"; exit 1
fi
if grep -q "VENDOR-AUDIT FAIL:.*hint-probe" <<<"$hint_abs_output"; then
  echo "SELF-TEST FAIL: a supported hint to an absent repository must not fail, got:"
  printf '%s\n' "$hint_abs_output"; exit 1
fi
if [ "$hint_abs_rc" -ne "$hint_base_rc" ]; then
  echo "SELF-TEST FAIL: the absent-repository pin changed the exit code ($hint_base_rc -> $hint_abs_rc), got:"
  printf '%s\n' "$hint_abs_output"; exit 1
fi

# 7h. chela#362 fix r1: VENDOR_AUDIT_REQUIRE_UPSTREAM turns an absent upstream into a failure
#     (CI sets it, so the pin cross-check cannot silently vanish on a hosted runner). It must
#     fail for a required name whose repo is absent, and must not fail for an unrelated name
#     (control: the same tree and HOME without the variable stays a skip).
mk_tmp_dir REQ_TREE
mk_tmp_dir REQ_HOME
cp -r scripts ci crates vendor NOTICE PATCHES.md "$REQ_TREE/" 2>/dev/null
req_base_rc=0
(cd "$REQ_TREE" && HOME="$REQ_HOME" scripts/vendor-audit.sh > /dev/null 2>&1) || req_base_rc=$?
req_rc=0
req_output=$(cd "$REQ_TREE" && HOME="$REQ_HOME" GITHUB_ACTIONS=true VENDOR_AUDIT_REQUIRE_UPSTREAM=thclaws scripts/vendor-audit.sh 2>&1) || req_rc=$?
if [ "$req_rc" -eq 0 ] || ! grep -q "VENDOR-AUDIT FAIL: pin check for thclaws is required" <<<"$req_output"; then
  echo "SELF-TEST FAIL: a required thclaws upstream that is absent must fail the audit, got rc=$req_rc:"
  printf '%s\n' "$req_output"; exit 1
fi
req_other_rc=0
req_other_output=$(cd "$REQ_TREE" && HOME="$REQ_HOME" GITHUB_ACTIONS=true VENDOR_AUDIT_REQUIRE_UPSTREAM=no-such-name scripts/vendor-audit.sh 2>&1) || req_other_rc=$?
if [ "$req_other_rc" -eq 0 ] || ! grep -q "required upstream no-such-name was not cross-checked" <<<"$req_other_output"; then
  echo "SELF-TEST FAIL: a required name with no pin row at all must fail, got rc=$req_other_rc"; exit 1
fi
req_claw_rc=0
req_claw_output=$(cd "$REQ_TREE" && HOME="$REQ_HOME" GITHUB_ACTIONS=true VENDOR_AUDIT_REQUIRE_UPSTREAM=claw-code scripts/vendor-audit.sh 2>&1) || req_claw_rc=$?
if [ "$req_claw_rc" -eq 0 ] || ! grep -q "VENDOR-AUDIT FAIL: claw-code upstream is required" <<<"$req_claw_output"; then
  echo "SELF-TEST FAIL: a required claw-code upstream that is absent must fail the audit, got rc=$req_claw_rc:"
  printf '%s\n' "$req_claw_output"; exit 1
fi

req_local_rc=0
(cd "$REQ_TREE" && HOME="$REQ_HOME" env -u GITHUB_ACTIONS VENDOR_AUDIT_REQUIRE_UPSTREAM=thclaws scripts/vendor-audit.sh > /dev/null 2>&1) || req_local_rc=$?
if [ "$req_local_rc" -ne "$req_base_rc" ]; then
  echo "SELF-TEST FAIL: outside GitHub Actions the REQUIRE variable must be ignored ($req_base_rc -> $req_local_rc)"; exit 1
fi

# 7i. chela#362 fix r2: the requirement must not depend on MANIFEST text. Strip the thclaws
#     row's `local:` hint (no per-row check then runs for it); a required thclaws must still
#     fail, because no pin for it was cross-checked. Control: without the requirement it passes
#     as before.
mk_tmp_dir REQ2_TREE
cp -r scripts ci crates vendor NOTICE PATCHES.md "$REQ2_TREE/" 2>/dev/null
sed_i 's# (local: ~/repos/agents/thclaws)##' "$REQ2_TREE/vendor/MANIFEST.md"
req2_base_rc=0
(cd "$REQ2_TREE" && HOME="$REQ_HOME" scripts/vendor-audit.sh > /dev/null 2>&1) || req2_base_rc=$?
req2_rc=0
req2_output=$(cd "$REQ2_TREE" && HOME="$REQ_HOME" GITHUB_ACTIONS=true VENDOR_AUDIT_REQUIRE_UPSTREAM=thclaws scripts/vendor-audit.sh 2>&1) || req2_rc=$?
if [ "$req2_rc" -eq 0 ] || ! grep -q "VENDOR-AUDIT FAIL: required upstream thclaws was not cross-checked" <<<"$req2_output"; then
  echo "SELF-TEST FAIL: a required upstream whose MANIFEST hint is stripped must fail, got rc=$req2_rc (control rc=$req2_base_rc):"
  printf '%s\n' "$req2_output"; exit 1
fi

# 7j. chela#419 (refs #43): PATCHES rows may live in per-PR fragments `patches.d/<NNN>-<slug>.md`.
#     (a) SUPERSET: today's rows give the same audit result whether they sit in PATCHES.md or are
#     split across fragments; (b) every verdict / dated-entry reader sees fragment rows, so
#     removing the row everywhere still fails; (c) every fragment-shape check fails on its mutation.
mk_tmp_dir PT_TREE
cp -r scripts ci crates vendor NOTICE "$PT_TREE/"
cp PATCHES.md "$PT_TREE/PATCHES.base.md"
[ ! -d patches.d ] || cp -r patches.d "$PT_TREE/patches.real.d"
# The real fragments name files the audit checks for existence (a tree without them would refuse
# the fragment, which is the check working); seed every tree that holds them with those files.
pt_seed() { # $1 = tree directory
  python3 - "$1" <<'PY'
import glob, os, re, shutil, sys
dest = sys.argv[1]
for f in sorted(glob.glob("patches.d/*.md")):
    row = open(f, encoding="utf-8").read().rstrip("\n")
    for t in (x.strip() for x in row[15:].split(" | ")[0].split(",")):
        if re.match(r"^[A-Za-z0-9_.][A-Za-z0-9_./-]*$", t) and os.path.exists(t) and not os.path.exists(os.path.join(dest, t)):
            os.makedirs(os.path.dirname(os.path.join(dest, t)) or dest, exist_ok=True)
            shutil.copy(t, os.path.join(dest, t))
PY
}
pt_seed "$PT_TREE"
pt_run() { (cd "$PT_TREE" && scripts/vendor-audit.sh 2>&1) || true; }  # output + status line in the text
pt_rc() { local rc=0; (cd "$PT_TREE" && scripts/vendor-audit.sh > /dev/null 2>&1) || rc=$?; printf '%s' "$rc"; }
pt_reset() { # PATCHES.md = real history, patches.d = the real fragments (absent when there are none)
  cp "$PT_TREE/PATCHES.base.md" "$PT_TREE/PATCHES.md"; rm -rf "$PT_TREE/patches.d"
  if [ -d "$PT_TREE/patches.real.d" ]; then cp -r "$PT_TREE/patches.real.d" "$PT_TREE/patches.d"; fi
}
pt_expect_fail() { # $1 = description, $2 = text the failure must name
  local out rc=0
  out=$(cd "$PT_TREE" && scripts/vendor-audit.sh 2>&1) || rc=$?
  if [ "$rc" -eq 0 ] || ! grep -qF "$2" <<<"$out"; then
    echo "SELF-TEST FAIL: patches.d: $1 must fail naming '$2', got rc=$rc:"; printf '%s\n' "$out" | tail -8; exit 1
  fi
}
pt_reset
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: patches.d: control tree (real PATCHES.md + real fragments) must pass"; pt_run; exit 1; fi

# (a) Superset. Tree ONE: every row in PATCHES.md (the real fragments' rows appended to it).
#     Tree TWO: the same rows, every splittable dated row moved into its own fragment.
PT_ONE=$(mktemp -d); PT_TWO=$(mktemp -d); TMP_DIRS+=("$PT_ONE" "$PT_TWO")
for t in "$PT_ONE" "$PT_TWO"; do cp -r "$PT_TREE"/scripts "$PT_TREE"/ci "$PT_TREE"/crates "$PT_TREE"/vendor "$PT_TREE"/NOTICE "$t/"; pt_seed "$t"; done
PT_SPLIT=$(python3 - "$PT_TREE" "$PT_ONE" "$PT_TWO" <<'PY'
import os, re, sys, glob
src, one, two = sys.argv[1:4]
base = open(os.path.join(src, "PATCHES.base.md"), encoding="utf-8").read().split("\n")
real = sorted(glob.glob(os.path.join(src, "patches.real.d", "*.md")))
real_rows = [open(f, encoding="utf-8").read().rstrip("\n") for f in real]
def splittable(l):
    if not re.match(r"^\| 20\d\d-\d\d-\d\d \| ", l) or l.count("|") != 5 or not l.endswith(" |"):
        return False
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", l) or "\t" in l:
        return False
    cell = l.split(" | ")[1]
    for t in (x.strip() for x in cell.split(",")):
        if not re.match(r"^[A-Za-z0-9_.][A-Za-z0-9_./-]*$", t) or ".." in t.split("/") or not os.path.exists(os.path.join(two, t)):
            return False
    return all(c.strip() for c in l.split(" | ")) and re.match(r"^\| 20\d\d-(0[1-9]|1[012])-(0[1-9]|[12]\d|3[01]) ", l) is not None
keep, moved = [], []
for l in base:
    (moved if splittable(l) else keep).append(l)
if len(moved) < 20:
    sys.exit("superset test would be vacuous: only %d splittable rows" % len(moved))
open(os.path.join(one, "PATCHES.md"), "w", encoding="utf-8").write("\n".join(base) + "\n" + "\n".join(real_rows) + "\n")
open(os.path.join(two, "PATCHES.md"), "w", encoding="utf-8").write("\n".join(keep))
os.makedirs(os.path.join(two, "patches.d"))
for i, l in enumerate(moved):
    open(os.path.join(two, "patches.d", "%d-split-row.md" % (5000 + i)), "w", encoding="utf-8").write(l + "\n")
for j, l in enumerate(real_rows):
    open(os.path.join(two, "patches.d", "%d-real-row.md" % (6000 + j)), "w", encoding="utf-8").write(l + "\n")
print(len(moved))
PY
)
echo "SELF-TEST note: patches.d superset split $PT_SPLIT dated rows into fragments"
one_out=$(cd "$PT_ONE" && scripts/vendor-audit.sh 2>&1; echo "rc=$?")
two_out=$(cd "$PT_TWO" && scripts/vendor-audit.sh 2>&1; echo "rc=$?")
# The only line allowed to differ is the fragment count line itself.
one_cmp=$(grep -v 'patches.d:' <<<"$one_out"); two_cmp=$(grep -v 'patches.d:' <<<"$two_out")
if [ "$one_cmp" != "$two_cmp" ] || ! grep -q '^rc=0$' <<<"$two_out"; then
  echo "SELF-TEST FAIL: patches.d superset: the audit differs between rows in PATCHES.md and the same rows split into fragments"
  diff <(printf '%s\n' "$one_cmp") <(printf '%s\n' "$two_cmp") | head -20; exit 1
fi
grep -Eq 'patches.d: [0-9]{2,} fragment' <<<"$two_out" || { echo "SELF-TEST FAIL: patches.d superset: the split tree merged no fragments"; exit 1; }
rm -rf "$PT_ONE" "$PT_TWO"

# (b) Fragment rows ARE what the readers see. Move every row naming a MODIFIED vendored file
#     out of PATCHES.md into ONE fragment (the control), then drop that fragment (the mutation).
pt_reset
python3 - "$PT_TREE" <<'PY'
import os, re, sys
t = sys.argv[1]
path = os.path.join(t, "PATCHES.md")
rows = open(path, encoding="utf-8").read().split("\n")
# a dated single-file row naming a MODIFIED destination that no other dated row names, so
# removing it must make the dated-entry check fail (otherwise (b) would prove nothing)
dated = [l for l in rows if l.startswith("| 20")]
# ... counting the fragment rows too: a fragment may add a second dated row for the same file
pd = os.path.join(t, "patches.d")
for f in sorted(os.listdir(pd)) if os.path.isdir(pd) else []:
    if f.endswith(".md"):
        dated += [l for l in open(os.path.join(pd, f), encoding="utf-8").read().split("\n") if l.startswith("| 20")]
manifest = open(os.path.join(t, "vendor", "MANIFEST.md"), encoding="utf-8").read()
target = None
for l in rows:
    m = re.match(r"^\| 20\d\d-\d\d-\d\d \| (crates/[^ ,|]+\.rs) \| [^|]+ \| [^|]+ \|$", l)
    if m and l.count("|") == 5 and sum(1 for d in dated if m.group(1) in d) == 1 \
       and re.search(r"\|\s*" + re.escape(m.group(1)) + r"\s*\|[^\n]*(MODIFIED|SLIM|PARTIAL)", manifest):
        target = l; break
if not target: sys.exit("no single-file dated row to use as a (b) probe")
open(os.path.join(t, "probe-row.txt"), "w", encoding="utf-8").write(target + "\n")
open(os.path.join(t, "probe-file.txt"), "w", encoding="utf-8").write(target.split(" | ")[1] + "\n")
PY
PROBE_FILE=$(cat "$PT_TREE/probe-file.txt")
python3 - "$PT_TREE" <<'PY'
import os, sys
t = sys.argv[1]
row = open(os.path.join(t, "probe-row.txt"), encoding="utf-8").read().rstrip("\n")
p = os.path.join(t, "PATCHES.md")
lines = open(p, encoding="utf-8").read().split("\n")
lines.remove(row)
open(p, "w", encoding="utf-8").write("\n".join(lines))
PY
pt_expect_fail "a modified vendored file whose only dated row was deleted" "no dated PATCHES entry: $PROBE_FILE"
mkdir -p "$PT_TREE/patches.d"; cp "$PT_TREE/probe-row.txt" "$PT_TREE/patches.d/8000-probe.md"
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: patches.d (b): the dated row moved into a fragment must satisfy the dated-entry check"; pt_run; exit 1; fi
rm -f "$PT_TREE/patches.d/8000-probe.md"
pt_expect_fail "the dated row dropped from the fragment too" "no dated PATCHES entry: $PROBE_FILE"
# Verdict reader: strip the verdict row of runtime/hooks.rs, restore it as a dated fragment row.
pt_reset
python3 - "$PT_TREE" <<'PY'
import os, sys
p = os.path.join(sys.argv[1], "PATCHES.md")
lines = open(p, encoding="utf-8").read().split("\n")
n = [i for i, l in enumerate(lines) if "runtime/hooks.rs" in l]
if not n: sys.exit("no runtime/hooks.rs line to use as a verdict probe")
for i in reversed(n): del lines[i]
open(p, "w", encoding="utf-8").write("\n".join(lines))
PY
pt_expect_fail "runtime/hooks.rs with no verdict anywhere" "support module absent from PATCHES.md: runtime/hooks.rs"
# r4 (r427b M), narrowed by 430.2 below: no fragment form supplies a verdict. The token must exist, so the
# probe tree carries a runtime/hooks.rs file (and an xruntime/hooks.rs.bak look-alike).
mkdir -p "$PT_TREE/patches.d" "$PT_TREE/runtime" "$PT_TREE/xruntime"
: > "$PT_TREE/runtime/hooks.rs"; : > "$PT_TREE/xruntime/hooks.rs.bak"
pt_vfrag() { printf '%s\n' "$1" > "$PT_TREE/patches.d/8001-hooks.md"; }
pt_vfrag '| 2026-01-02 | runtime/hooks.rs | mentioned here with no verdict word | probe |'
pt_expect_fail "runtime/hooks.rs as a token with no verdict" "support module absent from PATCHES.md: runtime/hooks.rs"
pt_vfrag '| 2026-01-02 | vendor/MANIFEST.md | runtime/hooks.rs verdict: DELETE | probe |'
pt_expect_fail "module and verdict only in the change text, not the file cell" "support module absent from PATCHES.md: runtime/hooks.rs"
pt_vfrag '| 2026-01-02 | runtime/hooks.rs | changed | not a STUB |'
pt_expect_fail "verdict word only in the why cell" "support module absent from PATCHES.md: runtime/hooks.rs"
pt_vfrag '| 2026-01-02 | xruntime/hooks.rs.bak | REWRITE | probe |'
pt_expect_fail "xruntime/hooks.rs.bak with REWRITE (module only as a substring)" "support module absent from PATCHES.md: runtime/hooks.rs"
pt_vfrag '| 2026-01-02 | runtime/hooks.rs | the hooks were DELETED here | probe |'
pt_expect_fail "DELETED is not the whole word DELETE" "support module absent from PATCHES.md: runtime/hooks.rs"
pt_vfrag '| 2026-01-02 | runtime/hooks.rs | UNSTUBBED again | probe |'
pt_expect_fail "UNSTUBBED is not the whole word STUB" "support module absent from PATCHES.md: runtime/hooks.rs"
rm -f "$PT_TREE/runtime/hooks.rs"
pt_vfrag '| 2026-01-02 | removed:runtime/hooks.rs | DELETE | probe |'
pt_expect_fail "removed:<module> carrying a verdict word" "support module absent from PATCHES.md: runtime/hooks.rs"
: > "$PT_TREE/runtime/hooks.rs"
# chela#164 430.1: extra words, a negation or bold around a verdict word grant nothing either.
pt_vfrag '| 2026-01-02 | runtime/hooks.rs | verdict: DELETE (call sites stripped) | probe |'
pt_expect_fail "a verdict word with extra words around it in the change cell" "support module absent from PATCHES.md: runtime/hooks.rs"
pt_vfrag '| 2026-01-02 | runtime/hooks.rs | not a DELETE | probe |'
pt_expect_fail "a negated verdict (not a DELETE)" "support module absent from PATCHES.md: runtime/hooks.rs"
pt_vfrag '| 2026-01-02 | runtime/hooks.rs | DELETE? | probe |'
pt_expect_fail "a verdict word with punctuation (DELETE?)" "support module absent from PATCHES.md: runtime/hooks.rs"
pt_vfrag '| 2026-01-02 | runtime/hooks.rs | **DELETE** | probe |'
pt_expect_fail "a bold verdict in a fragment (fragments take the bare token only)" "support module absent from PATCHES.md: runtime/hooks.rs"
# chela#164 430.2: a fragment supplies NO verdict at all, not even the exact module token with a bare
# verdict token in the change cell (that route was removed); only the PATCHES.md verdict table counts.
pt_vfrag '| 2026-01-02 | runtime/hooks.rs | DELETE | probe |'
pt_expect_fail "an exact module token with a bare DELETE in a fragment (fragments grant no verdict)" "support module absent from PATCHES.md: runtime/hooks.rs"
# Dates follow the legacy reader's 20xx rule.
pt_vfrag '| 1999-01-02 | vendor/MANIFEST.md | runtime/hooks.rs DELETE | probe |'
pt_expect_fail "a 1999 date" "not a '| YYYY-MM-DD"
pt_vfrag '| 2100-01-02 | vendor/MANIFEST.md | c | w |'
pt_expect_fail "a 2100 date" "not a '| YYYY-MM-DD"
rm -rf "$PT_TREE/runtime" "$PT_TREE/xruntime"

# (c) Fragment shape. Each case plants ONE defect in an otherwise valid fragment.
GOOD_ROW='| 2026-01-02 | vendor/MANIFEST.md | change text | why text |'
pt_frag() { # $1 = file name, $2 = printf-format content; resets the tree first
  pt_reset; mkdir -p "$PT_TREE/patches.d"; printf "$2" > "$PT_TREE/patches.d/$1"
}
pt_frag 9000-ok.md "$GOOD_ROW\n"
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: patches.d (c): a valid fragment must pass"; pt_run; exit 1; fi
pt_frag 9000-ok.md '| 2026-01-02 | removed:crates/gone/src/x.rs, vendor/MANIFEST.md | change | why |\n'
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: patches.d (c): a removed:<path> token must be accepted"; pt_run; exit 1; fi
pt_reset; mkdir -p "$PT_TREE/patches.d"
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: patches.d (c): an empty patches.d/ must pass"; exit 1; fi
pt_frag 9000-two.md "$GOOD_ROW\n$GOOD_ROW\n";            pt_expect_fail "two rows in one fragment" "must hold exactly one row"
pt_frag 9000-blank.md "$GOOD_ROW\n\n";                    pt_expect_fail "a trailing blank line" "must hold exactly one row"
pt_frag 9000-empty.md "";                                 pt_expect_fail "an empty fragment" "must hold exactly one row"
pt_frag 9000-hdr.md '| Date | file | change | why |\n';    pt_expect_fail "a table header instead of a row" "not a '| YYYY-MM-DD"
pt_frag 9000-sep.md '|---|---|---|---|\n';                 pt_expect_fail "a table separator" "not a '| YYYY-MM-DD"
pt_frag 9000-date.md '| 2026-13-02 | vendor/MANIFEST.md | c | w |\n'; pt_expect_fail "month 13" "not a '| YYYY-MM-DD"
pt_frag 9000-cells.md '| 2026-01-02 | vendor/MANIFEST.md | c | w | extra |\n'; pt_expect_fail "a fifth cell" "not a '| YYYY-MM-DD"
pt_frag 9000-empty-cell.md '| 2026-01-02 | vendor/MANIFEST.md |  | w |\n'; pt_expect_fail "an empty cell" "not a '| YYYY-MM-DD"
pt_frag 9000-nopipe.md '2026-01-02 | vendor/MANIFEST.md | c | w\n'; pt_expect_fail "no leading/trailing pipe" "not a '| YYYY-MM-DD"
pt_frag 9000-tab.md '| 2026-01-02 | vendor/MANIFEST.md | c\tx | w |\n'; pt_expect_fail "a tab" "control character"
pt_frag 9000-cr.md '| 2026-01-02 | vendor/MANIFEST.md | c | w |\r\n'; pt_expect_fail "a carriage return" "control character"
pt_frag 9000-nul.md '| 2026-01-02 | vendor/MANIFEST.md | c\0x | w |\n'; pt_expect_fail "a NUL byte" "NUL byte"
pt_frag 9000-ghost.md '| 2026-01-02 | crates/nope/src/ghost.rs | c | w |\n'; pt_expect_fail "a file that does not exist" "crates/nope/src/ghost.rs"
# Round 2 (r427 A L2/M1, B Low): the file cell is strict, `removed:` is checked against history,
# dates are real calendar dates, and a blank cell is refused in every column.
pt_frag 9000-sp.md '| 2026-01-02 | vendor/MANIFEST.md (new) | c | w |\n'; pt_expect_fail "a space inside a file token" "file cell"
pt_frag 9000-prose.md '| 2026-01-02 | monthly review | c | w |\n'; pt_expect_fail "prose in the file cell" "file cell"
pt_frag 9000-abs.md '| 2026-01-02 | /etc/hosts | c | w |\n'; pt_expect_fail "an absolute path" "file cell"
pt_frag 9000-dd.md '| 2026-01-02 | crates/../NOTICE | c | w |\n'; pt_expect_fail "a .. segment (the target exists, so only the segment rule can refuse it)" "is not a repo-relative path"
pt_frag 9000-colon.md '| 2026-01-02 | http:vendor/MANIFEST.md | c | w |\n'; pt_expect_fail "a colon token that is not removed:" "file cell"
pt_frag 9000-rmempty.md '| 2026-01-02 | removed: | c | w |\n'; pt_expect_fail "removed: with no path" "file cell"
pt_frag 9000-rmabs.md '| 2026-01-02 | removed:/tmp/x | c | w |\n'; pt_expect_fail "removed: with an absolute path" "file cell"
pt_frag 9000-rmdd.md '| 2026-01-02 | removed:a/../b.md | c | w |\n'; pt_expect_fail "removed: with a .. segment" "file cell"
pt_frag 9000-comma.md '| 2026-01-02 | vendor/MANIFEST.md,, NOTICE | c | w |\n'; pt_expect_fail "an empty token in the file cell" "file cell"
pt_frag 9000-plain.md '| 2026-01-02 | Makefile.nope | c | w |\n'; pt_expect_fail "a plain path that does not exist (no extension, no slash)" "does not exist"
pt_frag 9000-b1.md '| 2026-01-02 |   | c | w |\n'; pt_expect_fail "a whitespace-only file cell" "not a '| YYYY-MM-DD"
pt_frag 9000-b2.md '| 2026-01-02 | vendor/MANIFEST.md |   | w |\n'; pt_expect_fail "a whitespace-only change cell" "not a '| YYYY-MM-DD"
pt_frag 9000-b3.md '| 2026-01-02 | vendor/MANIFEST.md | c |   |\n'; pt_expect_fail "a whitespace-only why cell" "not a '| YYYY-MM-DD"
pt_frag 9000-d1.md '| 2026-02-31 | vendor/MANIFEST.md | c | w |\n'; pt_expect_fail "2026-02-31" "not a real calendar date"
pt_frag 9000-d2.md '| 2025-02-29 | vendor/MANIFEST.md | c | w |\n'; pt_expect_fail "2025-02-29 (not a leap year)" "not a real calendar date"
pt_frag 9000-d3.md '| 2026-04-31 | vendor/MANIFEST.md | c | w |\n'; pt_expect_fail "2026-04-31" "not a real calendar date"
pt_frag 9000-d4.md '| 2024-02-29 | vendor/MANIFEST.md | c | w |\n'
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: patches.d (c): 2024-02-29 is a real date and must pass"; pt_run; exit 1; fi
# removed:<path> with NO git history available (these scratch trees are not repositories): the
# documented fallback is non-existence only.
pt_frag 9000-rm1.md '| 2026-01-02 | removed:never/was/here.md | c | w |\n'
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: patches.d (c): without git history removed:<absent path> must pass (fallback)"; pt_run; exit 1; fi
pt_frag 9000-rm2.md '| 2026-01-02 | removed:vendor/MANIFEST.md | c | w |\n'; pt_expect_fail "removed: naming a file that still exists" "still exists"
# With history: a real repository holding one probe file that was added and then deleted.
pt_frag 9000-rm3.md '| 2026-01-02 | removed:probe/gone.txt | c | w |\n'
mkdir -p "$PT_TREE/probe"; echo x > "$PT_TREE/probe/gone.txt"
PT_GIT=(git -C "$PT_TREE" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false)
"${PT_GIT[@]}" init -q . && "${PT_GIT[@]}" add probe/gone.txt && "${PT_GIT[@]}" commit -q -m add \
  && "${PT_GIT[@]}" rm -q probe/gone.txt && "${PT_GIT[@]}" commit -q -m remove || { echo "SELF-TEST FAIL: could not build the probe repository"; exit 1; }
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: patches.d (c): removed:<path> that existed in history must pass"; pt_run; exit 1; fi
pt_frag 9000-rm4.md '| 2026-01-02 | removed:never/was/here.md | c | w |\n'; pt_expect_fail "removed: naming a path that never existed in history" "never existed in git history"
# r3 B Low: history is HEAD's, not --all: a path that only ever existed on an unmerged branch is a ghost.
PT_MAIN=$("${PT_GIT[@]}" symbolic-ref --short HEAD)
"${PT_GIT[@]}" checkout -q -b side && mkdir -p "$PT_TREE/probe" && echo y > "$PT_TREE/probe/branch-only.txt" \
  && "${PT_GIT[@]}" add probe/branch-only.txt && "${PT_GIT[@]}" commit -q -m side \
  && "${PT_GIT[@]}" rm -q probe/branch-only.txt && "${PT_GIT[@]}" commit -q -m side-rm && "${PT_GIT[@]}" checkout -q "$PT_MAIN" \
  || { echo "SELF-TEST FAIL: could not build the side-branch probe"; exit 1; }
pt_frag 9000-rm5.md '| 2026-01-02 | removed:probe/branch-only.txt | c | w |\n'
pt_expect_fail "removed: naming a path that exists only on an unmerged branch" "never existed in git history"
rm -rf "$PT_TREE/.git" "$PT_TREE/probe"
pt_reset

# Round 3 (r427a M1): a fragment grants a dated entry only to a file named by EXACT path in a
# plain (non-removed:) token (and, since chela#164 c4.2, so does a legacy PATCHES.md row). Drop
# every dated row for usage.rs from PATCHES.md, then try to satisfy the check from a fragment.
UF=crates/chela-context/src/usage.rs
pt_usage_reset() {
  pt_reset
  python3 - "$PT_TREE/PATCHES.md" "$UF" <<'PY'
import sys
p, f = sys.argv[1:3]
lines = open(p, encoding="utf-8").read().split("\n")
keep = [l for l in lines if not (l.startswith("| 20") and f in l)]
if len(keep) == len(lines): sys.exit("no dated row names " + f)
open(p, "w", encoding="utf-8").write("\n".join(keep))
PY
  mkdir -p "$PT_TREE/patches.d"
  # A real fragment may name usage.rs as well: drop those rows, and a fragment left empty.
  python3 - "$PT_TREE/patches.d" "$UF" <<'PY'
import os, sys
d, f = sys.argv[1:3]
for name in os.listdir(d):
    p = os.path.join(d, name)
    lines = open(p, encoding="utf-8").read().splitlines(True)
    keep = [l for l in lines if f not in l]
    if len(keep) == len(lines): continue
    if "".join(keep).strip(): open(p, "w", encoding="utf-8").write("".join(keep))
    else: os.remove(p)
PY
}
pt_usage_reset; pt_expect_fail "usage.rs with no dated row anywhere" "no dated PATCHES entry: $UF"
pt_usage_reset; printf '| 2026-01-02 | removed:%s.old | c | w |\n' "$UF" > "$PT_TREE/patches.d/9100-probe.md"
pt_expect_fail "a fragment row removed:usage.rs.old (reviewer probe) standing in for usage.rs" "no dated PATCHES entry: $UF"
pt_usage_reset; printf '| 2026-01-02 | vendor/MANIFEST.md | mentions %s in the change text only | w |\n' "$UF" > "$PT_TREE/patches.d/9100-prose.md"
pt_expect_fail "a fragment that names usage.rs only in its change text" "no dated PATCHES entry: $UF"
pt_usage_reset; printf '| 2026-01-02 | %s.bak, removed:%s | c | w |\n' "$UF" "$UF" > "$PT_TREE/patches.d/9100-sub.md"
pt_expect_fail "a fragment whose tokens only contain usage.rs as a prefix or in removed:" "$UF"
pt_usage_reset; printf '| 2026-01-02 | %s | c | w |\n' "$UF" > "$PT_TREE/patches.d/9100-exact.md"
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: patches.d (c): an exact plain token for usage.rs must satisfy the dated check"; pt_run; exit 1; fi
pt_reset

pt_frag Bad_Name.md "$GOOD_ROW\n";                        pt_expect_fail "an upper-case name" "does not match <NNN>-<slug>.md"
pt_frag no-number.md "$GOOD_ROW\n";                        pt_expect_fail "a name with no number" "does not match <NNN>-<slug>.md"
pt_frag 9000-x.txt "$GOOD_ROW\n";                          pt_expect_fail "a non-.md name" "does not match <NNN>-<slug>.md"
pt_frag 9000-a.md "$GOOD_ROW\n"; printf '%s\n' "$GOOD_ROW" > "$PT_TREE/patches.d/09000-b.md"
pt_expect_fail "a duplicate number (9000 and 09000)" "number 9000 is already used by"
pt_frag 9000-sub.md "$GOOD_ROW\n"; mkdir "$PT_TREE/patches.d/9001-dir.md"; pt_expect_fail "a subdirectory" "is a subdirectory"
pt_frag 9000-ln.md "$GOOD_ROW\n"; printf '%s\n' "$GOOD_ROW" > "$PT_TREE/elsewhere.md"; ln -s ../elsewhere.md "$PT_TREE/patches.d/9001-link.md"
pt_expect_fail "a symlink" "is a symlink"
pt_reset; rm -rf "$PT_TREE/patches.d"; printf 'x\n' > "$PT_TREE/patches.d"; pt_expect_fail "patches.d as a file" "is not a plain directory"
pt_reset; rm -rf "$PT_TREE/patches.d"; mkdir "$PT_TREE/real-dir"; ln -s real-dir "$PT_TREE/patches.d"; pt_expect_fail "patches.d as a symlink" "is not a plain directory"
rm -f "$PT_TREE/patches.d"

# 7k. chela#164 P13. Every case below failed on main before this change (red runs logged with the
#     PR). (A) legacy dated rows count by exact file-cell token; (B) legacy verdicts are read from
#     verdict tables only, exact module cell, Verdict cell exactly one allowed token; (D) caps on
#     number digits, fragment bytes and fragment count; (E) no fragment dated after today (UTC,
#     runner clock, one day of skew), the clock faked with a `date` stub on PATH so the case does
#     not depend on the real date and the audit needs no override knob; (F) a fragment is read
#     once, so content swapped after validation is never what gets merged.
p13_append() { printf '%s\n' "$1" >> "$PT_TREE/PATCHES.md"; }
# (A) Legacy dated rows: exact token, not substring.
pt_usage_reset; p13_append "| 2026-01-02 | $UF.old | c | w |"
pt_expect_fail "a legacy row naming usage.rs.old (prefix of the token)" "no dated PATCHES entry: $UF"
pt_usage_reset; p13_append "| 2026-01-02 | vendor/MANIFEST.md | touches $UF | w |"
pt_expect_fail "a legacy row naming usage.rs only in its change cell" "no dated PATCHES entry: $UF"
pt_usage_reset; p13_append "| 2026-01-02 | x/$UF | c | w |"
pt_expect_fail "a legacy row naming x/usage.rs (suffix match)" "no dated PATCHES entry: $UF"
pt_usage_reset; p13_append "| 2026-01-02 | NOTICE, $UF | c | w |"
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: 7k (A): a legacy row whose file cell lists usage.rs exactly must satisfy the dated check"; pt_run; exit 1; fi
# (B) Legacy verdicts: the runtime/hooks.rs row of the verdict table, mutated one cell at a time.
P13_HOOKS='| runtime/hooks.rs | 349 | conversation | **DELETE** | — (call sites stripped) |'
p13_hooks() { # $1 = replacement line ('' deletes the row); $2 = optional line appended at the end
  pt_reset
  python3 - "$PT_TREE/PATCHES.md" "$P13_HOOKS" "$1" "${2:-}" <<'PY'
import sys
p, old, new, extra = sys.argv[1:5]
lines = open(p, encoding="utf-8").read().split("\n")
if lines.count(old) != 1: sys.exit("7k (B): the runtime/hooks.rs verdict row is not in PATCHES.md exactly once")
i = lines.index(old)
if new: lines[i] = new
else: del lines[i]
if extra: lines.append(extra)
open(p, "w", encoding="utf-8").write("\n".join(lines))
PY
}
p13_hooks '| runtime/hooks.rs | 349 | conversation | not a **DELETE** | — (call sites stripped) |'
pt_expect_fail "a negated legacy verdict (not a **DELETE**)" "no verdict on that line: runtime/hooks.rs"
p13_hooks '| runtime/hooks.rs | 349 | conversation | **DELETE** (maybe) | — (call sites stripped) |'
pt_expect_fail "extra words after a legacy verdict" "no verdict on that line: runtime/hooks.rs"
p13_hooks '| runtime/hooks.rs | 349 | conversation | **DELETED** | — (call sites stripped) |'
pt_expect_fail "DELETED in the legacy Verdict cell" "no verdict on that line: runtime/hooks.rs"
p13_hooks '| runtime/hooks.rs | 349 | DELETE | **TBD** | — (call sites stripped) |'
pt_expect_fail "a verdict word in a non-Verdict column" "no verdict on that line: runtime/hooks.rs"
p13_hooks '| runtime/hooks.rs | 349 | conversation | **COPY (renamed)** | — (call sites stripped) |'
pt_expect_fail "a qualifier outside the closed list" "no verdict on that line: runtime/hooks.rs"
p13_hooks '| runtime/hooks.rs (old) | 349 | conversation | **DELETE** | — |'
pt_expect_fail "the module only as a prefix of the first cell" "support module absent from PATCHES.md: runtime/hooks.rs"
p13_hooks '| xruntime/hooks.rs | 349 | conversation | **DELETE** | — |'
pt_expect_fail "the module only as a suffix of the first cell" "support module absent from PATCHES.md: runtime/hooks.rs"
p13_hooks '| runtime/hooks.rs | 349 | conversation | **DELETE** | — | extra |'
pt_expect_fail "a verdict row with a stray extra cell" "support module absent from PATCHES.md: runtime/hooks.rs"
p13_hooks '' 'Prose: runtime/hooks.rs is a DELETE.'
pt_expect_fail "module and verdict only in prose" "support module absent from PATCHES.md: runtime/hooks.rs"
p13_hooks '' '| 2026-01-02 | runtime/hooks.rs | DELETE | w |'
pt_expect_fail "module and verdict in a dated row, not a verdict table" "support module absent from PATCHES.md: runtime/hooks.rs"
p13_hooks '| runtime/hooks.rs | 349 | conversation | DELETE | — (call sites stripped) |'
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: 7k (B): a bare DELETE in the Verdict cell must count"; pt_run; exit 1; fi
p13_hooks '| runtime/hooks.rs | 349 | conversation | **COPY (partial)** | — (call sites stripped) |'
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: 7k (B): **COPY (partial)** in the Verdict cell must count"; pt_run; exit 1; fi
# (D) Caps.
pt_frag 1234567-seven.md "$GOOD_ROW\n"; pt_expect_fail "a 7-digit number" "the number has more than 6 digits"
pt_frag 99999999999999999999-huge.md "$GOOD_ROW\n"; pt_expect_fail "a number that overflows bash arithmetic" "the number has more than 6 digits"
pt_frag 123456-six.md "$GOOD_ROW\n"
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: 7k (D): a 6-digit number must pass"; pt_run; exit 1; fi
p13_sized() { # $1 = total bytes of the fragment (newline included)
  local pre='| 2026-01-02 | vendor/MANIFEST.md | ' post=' | w |' fill
  fill=$(head -c $(($1 - ${#pre} - ${#post} - 1)) < /dev/zero | tr '\0' 'a')
  pt_reset; mkdir -p "$PT_TREE/patches.d"; printf '%s%s%s\n' "$pre" "$fill" "$post" > "$PT_TREE/patches.d/9300-sized.md"
  [ "$(wc -c < "$PT_TREE/patches.d/9300-sized.md")" -eq "$1" ] || { echo "SELF-TEST FAIL: 7k (D): could not build a $1-byte fragment"; exit 1; }
}
p13_sized 4097; pt_expect_fail "a 4097-byte fragment" "is larger than 4096 bytes"
p13_sized 4096
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: 7k (D): a 4096-byte fragment must pass"; pt_run; exit 1; fi
# r503b L6: the count cap at its exact boundary, without the real fragments (they would add to
# the count). 1000 pass; 1001 fail, and nothing is read once the cap has failed: the 1001st
# fragment is malformed, so a read would name it, and no "validated" line may appear.
pt_reset; rm -rf "$PT_TREE/patches.d"; mkdir "$PT_TREE/patches.d"
for i in $(seq 1 1000); do printf '%s\n' "$GOOD_ROW" > "$PT_TREE/patches.d/$((20000 + i))-n.md"; done
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: 7k (D): exactly 1000 fragments must pass"; pt_run | tail -5; exit 1; fi
printf '%s\n' '| 2026-13-02 | vendor/MANIFEST.md | c | w |' > "$PT_TREE/patches.d/21001-bad.md"
pt_expect_fail "1001 fragments" "holds 1001 entries, more than the cap of 1000"
p13_out=$(pt_run)
if grep -qF 'patches.d/' <<<"$p13_out" || grep -qF 'fragment(s) validated' <<<"$p13_out"; then
  echo "SELF-TEST FAIL: 7k (D): over the count cap, no fragment may be read"; grep -F 'patches.d' <<<"$p13_out" | head -3; exit 1
fi
pt_reset
# (E) Future dates. Real clock first: 2099-12-31 is after today until 2099.
pt_frag 9400-future.md '| 2099-12-31 | vendor/MANIFEST.md | c | w |\n'; pt_expect_fail "a fragment dated 2099-12-31" "is in the future"
mk_tmp_dir P13_BIN
# shellcheck disable=SC2016  # the stub expands $P13_FAKE_TODAY when it runs, not here
# r503b L6: the stub answers only `date -u ...`, so a clock read without -u (local time) fails.
printf '#!/bin/sh\n[ "$1" = -u ] || exit 3\nprintf "%%s\\n" "$P13_FAKE_TODAY"\n' > "$P13_BIN/date"; chmod +x "$P13_BIN/date"
p13_clock() { # $1 = fake today, $2 = fragment date, $3 = pass|fail
  local rc=0 out
  # Without the real fragments: their dates are real-clock dates, unrelated to the fake today.
  pt_reset; rm -rf "$PT_TREE/patches.d"; mkdir "$PT_TREE/patches.d"
  printf '| %s | vendor/MANIFEST.md | c | w |\n' "$2" > "$PT_TREE/patches.d/9400-clock.md"
  out=$(cd "$PT_TREE" && P13_FAKE_TODAY=$1 PATH="$P13_BIN:$PATH" scripts/vendor-audit.sh 2>&1) || rc=$?
  if [ "$3" = pass ] && [ "$rc" -ne 0 ]; then echo "SELF-TEST FAIL: 7k (E): today $1, a row dated $2 must pass"; printf '%s\n' "$out" | tail -5; exit 1; fi
  if [ "$3" = fail ] && { [ "$rc" -eq 0 ] || ! grep -qF "$2 is in the future" <<<"$out"; }; then
    echo "SELF-TEST FAIL: 7k (E): today $1, a row dated $2 must fail as future, got rc=$rc"; printf '%s\n' "$out" | tail -5; exit 1
  fi
}
p13_clock 2026-06-15 2026-06-15 pass; p13_clock 2026-06-15 2026-06-16 pass; p13_clock 2026-06-15 2026-06-17 fail
p13_clock 2026-12-31 2027-01-01 pass; p13_clock 2026-12-31 2027-01-02 fail
p13_clock 2028-02-28 2028-02-29 pass; p13_clock 2028-02-28 2028-03-01 fail
p13_clock 2028-02-28 2029-02-28 fail
pt_frag 9400-clock.md "$GOOD_ROW\n"
for p13_bad in garbage 2026-13-01 ''; do
  p13_out=$(cd "$PT_TREE" && P13_FAKE_TODAY=$p13_bad PATH="$P13_BIN:$PATH" scripts/vendor-audit.sh 2>&1) && p13_rc=0 || p13_rc=$?
  if [ "$p13_rc" -eq 0 ] || ! grep -qF "cannot read today's UTC date" <<<"$p13_out"; then
    echo "SELF-TEST FAIL: 7k (E): a clock reading '$p13_bad' must fail closed"; printf '%s\n' "$p13_out" | tail -5; exit 1
  fi
done
pt_reset
# (F) Read once. A `git` stub swaps the fragment's bytes on the audit's first git call after it
#     read the fragment (the history probe in the fragment check), to a row naming usage.rs. The
#     validated row names vendor/MANIFEST.md, so a dated entry for usage.rs may only come from a
#     second read of the file.
P13_REAL_GIT=$(command -v git)
mk_tmp_dir P13_GIT_BIN
cat > "$P13_GIT_BIN/git" <<'SH'
#!/bin/sh
if [ "$1" = rev-parse ] && [ "$2" = --is-shallow-repository ] && [ ! -e "$P13_SWAP_DONE" ]; then
  : > "$P13_SWAP_DONE"; printf '%s\n' "$P13_SWAP_ROW" > "$P13_SWAP_FILE"
fi
exec "$P13_REAL_GIT" "$@"
SH
chmod +x "$P13_GIT_BIN/git"
pt_usage_reset
: > "$PT_TREE/p13-seed.txt"
if ! { "${PT_GIT[@]}" init -q . && "${PT_GIT[@]}" add p13-seed.txt && "${PT_GIT[@]}" commit -q -m seed; }; then
  echo "SELF-TEST FAIL: 7k (F): could not build the probe repository"; exit 1
fi
# Only the probe fragment, so the stub's first `git rev-parse` call is the one after ITS read.
rm -rf "$PT_TREE/patches.d"; mkdir "$PT_TREE/patches.d"
printf '%s\n' '| 2026-01-02 | vendor/MANIFEST.md | c | w |' > "$PT_TREE/patches.d/9500-swap.md"
p13_rc=0
p13_out=$(cd "$PT_TREE" && P13_REAL_GIT=$P13_REAL_GIT P13_SWAP_DONE="$P13_GIT_BIN/done" P13_SWAP_FILE="$PT_TREE/patches.d/9500-swap.md" \
  P13_SWAP_ROW="| 2026-01-02 | $UF | c | w |" PATH="$P13_GIT_BIN:$PATH" scripts/vendor-audit.sh 2>&1) || p13_rc=$?
[ -e "$P13_GIT_BIN/done" ] || { echo "SELF-TEST FAIL: 7k (F): the swap never ran, so this case tested nothing"; exit 1; }
if [ "$p13_rc" -eq 0 ] || ! grep -qF "no dated PATCHES entry: $UF" <<<"$p13_out"; then
  echo "SELF-TEST FAIL: 7k (F): a fragment swapped after validation must not supply a dated entry (rc=$p13_rc)"; printf '%s\n' "$p13_out" | tail -5; exit 1
fi
rm -rf "$PT_TREE/.git" "$PT_TREE/p13-seed.txt"
pt_reset

# 7l. chela#503 round 2. Each case is red against the round-1 head or against its rule removed.
# (M1) An unlistable patches.d/ fails closed instead of reading as "0 fragments".
if [ "$(id -u)" = 0 ]; then
  echo "SELF-TEST note: 7l (M1) chmod case skipped: running as root, permissions do not bind"
else
  pt_reset; chmod 000 "$PT_TREE/patches.d"
  pt_expect_fail "an unreadable patches.d/" "patches.d exists but cannot be listed or read"
  chmod 755 "$PT_TREE/patches.d"
fi
# ... and a failing find is not lost in a process substitution (a stub that lists, then exits 1).
P13_REAL_FIND=$(command -v find)
mk_tmp_dir P13_FIND_BIN
printf '#!/bin/sh\n"%s" "$@"\nexit 1\n' "$P13_REAL_FIND" > "$P13_FIND_BIN/find"; chmod +x "$P13_FIND_BIN/find"
pt_reset
p13_rc=0; p13_out=$(cd "$PT_TREE" && PATH="$P13_FIND_BIN:$PATH" scripts/vendor-audit.sh 2>&1) || p13_rc=$?
if [ "$p13_rc" -eq 0 ] || ! grep -qF "patches.d could not be listed" <<<"$p13_out"; then
  echo "SELF-TEST FAIL: 7l (M1): a failing find must fail the fragment listing (rc=$p13_rc)"; printf '%s\n' "$p13_out" | tail -5; exit 1
fi
# (M2) No control character in a verdict-table row: a tab around the verdict or the module.
p13_hooks $'| runtime/hooks.rs | 349 | conversation | **DELETE**\t| — (call sites stripped) |'
pt_expect_fail "a tab after the legacy verdict" "a verdict-table row holding a control character"
p13_hooks $'| \truntime/hooks.rs | 349 | conversation | **DELETE** | — (call sites stripped) |'
pt_expect_fail "a tab before the module" "a verdict-table row holding a control character"
p13_hooks $'| runtime/hooks.rs\t| 349 | conversation | **DELETE** | — (call sites stripped) |'
pt_expect_fail "a tab after the module" "support module absent from PATCHES.md: runtime/hooks.rs"
# (M3) The two structural rules. A table must be headed `Module (upstream)` to be a verdict table,
#      and a table ends at the first non-table line, so a later table is never read under an
#      earlier table's header.
p13_hooks '' $'\n| Module | LOC | Needed by | Verdict | Where it landed |\n|---|---|---|---|---|\n| runtime/hooks.rs | 349 | conversation | DELETE | — |'
pt_expect_fail "a verdict row under a header that is not Module (upstream)" "support module absent from PATCHES.md: runtime/hooks.rs"
p13_hooks ''
python3 - "$PT_TREE/PATCHES.md" <<'PY'
import sys
p = sys.argv[1]
lines = open(p, encoding="utf-8").read().split("\n")
h = next(i for i, l in enumerate(lines) if l.startswith("| Module (upstream) | LOC |"))
end = next(i for i in range(h, len(lines)) if not lines[i].startswith("|"))
lines[end:end] = ["", "Prose between two tables.", "| runtime/hooks.rs | 349 | conversation | DELETE | — |", "|---|---|---|---|---|"]
open(p, "w", encoding="utf-8").write("\n".join(lines))
PY
pt_expect_fail "a 5-cell table after prose, read under the earlier verdict table's header" "support module absent from PATCHES.md: runtime/hooks.rs"
# (L4) Trailing whitespace after a table line's closing '|' is outside every cell; a missing or
#      malformed separator row under a verdict header fails the audit naming the line.
p13_sep() { # $1 = replacement for the first verdict table's separator line ('' deletes it)
  pt_reset
  python3 - "$PT_TREE/PATCHES.md" "$1" <<'PY'
import sys
p, new = sys.argv[1:3]
lines = open(p, encoding="utf-8").read().split("\n")
h = next(i for i, l in enumerate(lines) if l.startswith("| Module (upstream) | LOC |"))
if not lines[h + 1].startswith("|---"): sys.exit("7l (L4): no separator under the verdict header")
if new: lines[h + 1] = new
else: del lines[h + 1]
open(p, "w", encoding="utf-8").write("\n".join(lines))
PY
}
p13_sep '|---|---|---|---|---|  '
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: 7l (L4): trailing spaces on the separator must be tolerated"; pt_run | tail -5; exit 1; fi
p13_sep $'| --- | :--- | ---: | :-: | --- |\t'
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: 7l (L4): an aligned separator with a trailing tab must be tolerated"; pt_run | tail -5; exit 1; fi
p13_sep ''
pt_expect_fail "a verdict table with no separator row" "has no separator row"
p13_sep '|---|---|---|---|'
pt_expect_fail "a separator row with too few cells" "has no separator row"
p13_sep '|---|---|-x-|---|---|'
pt_expect_fail "a separator cell that is not dashes" "has no separator row"
# (L6) The legacy dated parse needs a cell after the file cell: an unterminated row is not read.
pt_usage_reset; p13_append "| 2026-01-02 | $UF"
pt_expect_fail "an unterminated legacy dated row" "no dated PATCHES entry: $UF"
pt_reset

# chela#545 w10-13: a dated row inside a code fence or an HTML comment is not a record.
for hidden in fence comment; do
  pt_usage_reset
  [ "$hidden" = fence ] && { p13_append '```'; p13_append "| 2026-01-02 | $UF | hidden in fence | w |"; p13_append '```'; }
  [ "$hidden" = comment ] && { p13_append '<!--'; p13_append "| 2026-01-02 | $UF | hidden in comment | w |"; p13_append '-->'; }
  pt_expect_fail "a dated row hidden in a code $hidden" "no dated PATCHES entry: $UF"
done
# A comment that opens inside a line and stays open is refused, in a code span too.
for opener in 'See <!--' 'Notes on `<!--` in a line.' '<!-- a --> <!--'; do
  pt_usage_reset; p13_append "$opener"; p13_append "| 2026-01-02 | $UF | maybe hidden | w |"; p13_append '-->'
  pt_expect_fail "a comment opened inside a line: $opener" "an HTML comment opens inside the line"
done
# A closed inline comment does not turn its dated row into a comment; a fence mention hides no row.
pt_usage_reset
p13_append "| 2026-01-02 | $UF | Notes on \`<!-- x -->\` in a line. | w |"
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: a dated row with a closed inline comment must count"; pt_run | tail -5; exit 1; fi
pt_usage_reset; p13_append '```x``` in a line.'; p13_append "| 2026-01-02 | $UF | after a mention | w |"
if [ "$(pt_rc)" != 0 ]; then echo "SELF-TEST FAIL: a dated row below a fence marker mention must count"; pt_run | tail -5; exit 1; fi
echo "SELF-TEST ok:   a dated row with an inline comment or below a fence marker mention counts"

# chela#545 w10-15: a file cell or token holding only a tab, or only a space, is not read as
# empty; the row is refused instead of vanishing with no trace.
pt_reset; p13_append '| 2026-01-02 | | c | w |'
pt_expect_fail "an empty file cell" "empty file cell"
for bad_cell in tab space; do
  pt_reset
  if [ "$bad_cell" = tab ]; then p13_append "| 2026-01-02 | "$'\t'" | c | w |"
  else p13_append '| 2026-01-02 |   | c | w |'; fi
  pt_expect_fail "a $bad_cell-only file cell" "file cell or token holding only spaces or tabs"
done
for bad_tok in tab space; do
  pt_reset
  if [ "$bad_tok" = tab ]; then p13_append "| 2026-01-02 | vendor/MANIFEST.md,"$'\t'" | c | w |"
  else p13_append '| 2026-01-02 | vendor/MANIFEST.md,   | c | w |'; fi
  pt_expect_fail "a $bad_tok-only file-cell token" "whitespace-only file-cell token"
done
pt_reset

# 7m. #164: a dated record of the base may not disappear while its file stays. RB_TREE is a git repo
#     whose base commit is the real log plus one fragment (two files) and one legacy row. Each case
#     changes the tree in place (as a local run sees it) and is undone by rb_reset.
mk_tmp_dir RB_TREE
cp -r scripts crates vendor NOTICE PATCHES.md "$RB_TREE/"
[ ! -d patches.d ] || cp -r patches.d "$RB_TREE/"
pt_seed "$RB_TREE"
RB_A=docs/rb-a.txt RB_B=docs/rb-b.txt
mkdir -p "$RB_TREE/docs" "$RB_TREE/patches.d"
seq 1 60 > "$RB_TREE/$RB_A"; seq 1000 1200 > "$RB_TREE/$RB_B"
RB_FRAG="$RB_TREE/patches.d/900001-rb.md"
RB_ROW="| 2026-01-02 | $RB_A, $RB_B | rb change | rb why |"
RB_ONLY_B="| 2026-01-02 | $RB_B | rb change | rb why |"
RB_OLD="| 2026-01-03 | $RB_A | rb legacy | rb why |"
printf '%s\n' "$RB_ROW" > "$RB_FRAG"
printf '\n%s\n%s\n%s\n' "$RB_OLD" "| 2026-01-04 | a note, not a path | rb prose | rb why |" \
  "| 2026-01-04 | a note / not a path | rb slash | rb why |" >> "$RB_TREE/PATCHES.md"
rb_git() { git -C "$RB_TREE" -c user.name=t -c user.email=t@t -c commit.gpgsign=false -c core.hooksPath=/dev/null "$@"; }
rb_git init -q
rb_git symbolic-ref HEAD refs/heads/main
rb_git add -f -A; rb_git commit -q -m base
RB_BASE=$(rb_git rev-parse HEAD)
rb_git update-ref refs/remotes/origin/main "$RB_BASE"
rb_reset() { rb_git reset -q --hard "$RB_BASE"; rb_git clean -fdxq; }
RB_OUT="" RB_RC=0
rb_run() { # rb_run [NAME=value...]: the audit in RB_TREE
  RB_RC=0
  RB_OUT=$(cd "$RB_TREE" && env ${@+"$@"} scripts/vendor-audit.sh 2>&1) || RB_RC=$?
}
rb_check() { # $1 = description, $2 = ok | the text the failure must name
  if [ "$2" = ok ]; then
    if [ "$RB_RC" -ne 0 ] || ! grep -q 'VENDOR-AUDIT ok:   records: [1-9]' <<<"$RB_OUT"; then
      echo "SELF-TEST FAIL: 7m: $1 must pass with the records compared, got rc=$RB_RC:"; grep -E 'FAIL|record' <<<"$RB_OUT"; exit 1
    fi
  elif [ "$RB_RC" -eq 0 ] || ! grep -F 'VENDOR-AUDIT FAIL:' <<<"$RB_OUT" | grep -qF -- "$2"; then
    echo "SELF-TEST FAIL: 7m: $1 must fail naming '$2', got rc=$RB_RC:"; grep -E 'FAIL|record' <<<"$RB_OUT"; exit 1
  fi
}
rb_case() { rb_git add -f -A; rb_run; rb_check "$1" "$2"; rb_reset; }
rb_drop() { grep -vF -- "$1" "$RB_TREE/PATCHES.md" > "$RB_TREE/P.new"; mv "$RB_TREE/P.new" "$RB_TREE/PATCHES.md"; }
RB_GONE="a dated record of the base is gone or was edited"
rb_run; rb_check "the unchanged tree" ok
rm "$RB_FRAG";                                       rb_case "a deleted fragment" "$RB_GONE"
rb_drop 'rb legacy';                                 rb_case "a deleted legacy row" "$RB_GONE"
rb_drop 'rb prose';                                  rb_case "a deleted row whose cell is not a path" "$RB_GONE"
rb_drop 'rb slash';                                  rb_case "a deleted row whose cell has a slash but is not a path" "$RB_GONE"
sed_i 's/rb change/rb other/' "$RB_FRAG";            rb_case "an edited row" "$RB_GONE"
sed_i 's/2026-01-02/2026-01-01/' "$RB_FRAG";         rb_case "a row whose date alone changed" "$RB_GONE"
sed_i 's/rb why/rb other why/' "$RB_FRAG";           rb_case "a row whose why alone changed" "$RB_GONE"
printf '%s\n' "$RB_ONLY_B" > "$RB_FRAG"
rb_case "a file dropped from a row that stays" "$RB_GONE"
rm "$RB_FRAG"; printf '%s\n' "$RB_ROW" >> "$RB_TREE/PATCHES.md"
rb_case "a row moved from its fragment to PATCHES.md" ok
rm "$RB_FRAG" "$RB_TREE/$RB_A" "$RB_TREE/$RB_B"; rb_drop 'rb legacy'
rb_case "rows deleted with every file they name" ok
rm "$RB_FRAG" "$RB_TREE/$RB_A"
rb_case "a row deleted while one of its two files stays" "$RB_GONE, and this change does not remove its file: $RB_B"
rm "$RB_TREE/$RB_A"; printf '%s\n' "| 2026-01-02 | removed:$RB_A, $RB_B | rb change | rb why |" > "$RB_FRAG"
rb_case "a deleted file rewritten as removed:" ok
rm "$RB_TREE/$RB_A"; ln -s no-such-file "$RB_TREE/$RB_A"; rb_drop 'rb legacy'; printf '%s\n' "$RB_ONLY_B" > "$RB_FRAG"
rb_case "a row deleted while its file became a dangling symlink" "$RB_GONE, and this change does not remove its file: $RB_A"
rb_git mv "$RB_A" docs/rb-c.txt; sed_i 's/^30$/x/' "$RB_TREE/docs/rb-c.txt"
printf '%s\n' "$RB_ONLY_B" > "$RB_FRAG"
rb_case "a row that drops a file renamed with an edit" "its file was only renamed: $RB_A is now docs/rb-c.txt"
mv "$RB_TREE/$RB_A" "$RB_TREE/$RB_B"; rb_drop 'rb legacy'; printf '%s\n' "$RB_ONLY_B" > "$RB_FRAG"
rb_case "a row that drops a file moved onto another one" "its file was only renamed: $RB_A is now $RB_B"
rb_git mv "$RB_A" docs/rb-c.txt; printf '%s\n' "| 2026-01-02 | docs/rb-c.txt, $RB_B | rb change | rb why |" > "$RB_FRAG"
rb_case "a row that names the new path of a renamed file" ok
rm "$RB_TREE/$RB_A"; mkdir "$RB_TREE/$RB_A"; echo d > "$RB_TREE/$RB_A/new.txt"; rb_drop 'rb legacy'
rb_case "a row deleted while its file became a directory" "$RB_GONE, and this change does not remove its file: $RB_A"
rb_git mv "$RB_A" docs/rb-c.txt; printf '%s\n' "| 2026-01-02 | removed:$RB_A, $RB_B | rb change | rb why |" > "$RB_FRAG"
rb_case "a renamed file written as removed: without its new path" "its file was only renamed: $RB_A is now docs/rb-c.txt"
# The documented edits for a red that is not a lost record. A deleted file that git pairs with a
# rewritten one: name both. A chain of renames: the row keeps the path that still exists.
rm "$RB_TREE/$RB_A"; { seq 1 59; echo x; } > "$RB_TREE/$RB_B"; printf '%s\n' "| 2026-01-02 | removed:$RB_A, $RB_B | rb change | rb why |" > "$RB_FRAG"
rb_case "a deleted file that git pairs with a rewritten one, both named" ok
rb_git mv "$RB_B" docs/rb-c.txt; rb_git mv "$RB_A" "$RB_B"; printf '%s\n' "| 2026-01-02 | $RB_B, docs/rb-c.txt | rb change | rb why |" > "$RB_FRAG"
rb_case "a chain of renames, the row naming what exists" ok
ln -s . "$RB_TREE/docs/rb-link"
printf '%s\n' '| 2026-01-07 | docs/rb-link | rb symlink | rb why |' >> "$RB_TREE/PATCHES.md"
rb_git add -f -A; rb_git commit -q -m symlink; rb_git update-ref refs/remotes/origin/main HEAD
rm "$RB_TREE/docs/rb-link"; mkdir "$RB_TREE/docs/rb-link"; echo d > "$RB_TREE/docs/rb-link/new.txt"; rb_drop 'rb symlink'
rb_case "a row deleted while its symlink became a directory" "$RB_GONE, and this change does not remove its file: docs/rb-link"
rb_git update-ref refs/remotes/origin/main "$RB_BASE"
# #545 668-1: two changes crossed. The fragment still names RB_A, which another change deleted.
# One way to keep the record is `removed:` with the same date, change and reason.
rb_git rm -q "$RB_A"; rb_git commit -q -m crossed; rb_git update-ref refs/remotes/origin/main HEAD; RB_CROSS=$(rb_git rev-parse HEAD)
rb_cross() { rb_git reset -q --hard "$RB_CROSS"; }
RB_REMOVED="| 2026-01-02 | removed:$RB_A, $RB_B | rb change | rb why |"
RB_WAY="its file was already gone (the one edit accepted is removed:$RB_A with"
rb_case "a crossed main as it is" "file cell names '$RB_A', which does not exist (write removed:$RB_A"
rb_cross; printf '%s\n' "$RB_REMOVED" > "$RB_FRAG"; rb_case "crossed: the path rewritten as removed:" ok
rb_cross; printf '%s\n' "$RB_ONLY_B" > "$RB_FRAG";  rb_case "crossed: the path dropped" "$RB_WAY"
rb_cross; rm "$RB_FRAG";                             rb_case "crossed: the row deleted" "$RB_WAY"
rb_cross; printf '%s\n' "${RB_REMOVED/rb why/rb other}" > "$RB_FRAG"; rb_case "crossed: removed: with another why" "$RB_WAY"
rb_cross; printf '%s\n' "${RB_REMOVED/01-02/01-01}" > "$RB_FRAG"; rb_case "crossed: removed: with another date" "$RB_WAY"
rb_cross; printf '%s\n' "$RB_ONLY_B" > "$RB_FRAG"; seq 1 60 > "$RB_TREE/$RB_A"; printf '%s\n' "$RB_REMOVED" >> "$RB_TREE/PATCHES.md"
rb_case "crossed: removed: while the file is back" "$RB_GONE, and this change does not remove its file: $RB_A"
# One entry never stands in for two, whichever spelling each has.
rb_cross; printf '%s\n' "$RB_REMOVED" >> "$RB_TREE/PATCHES.md"; rb_git add -f -A; rb_git commit -q -m both; rb_git update-ref refs/remotes/origin/main HEAD
RB_BOTH=$(rb_git rev-parse HEAD)
printf '%s\n' "$RB_ONLY_B" > "$RB_FRAG";             rb_case "crossed: the path dropped while an equal removed: entry stays" "$RB_WAY"
rb_git reset -q --hard "$RB_BOTH"; rb_drop "removed:$RB_A"; printf '%s\n' "$RB_ONLY_B" >> "$RB_TREE/PATCHES.md"
printf '%s\n' "$RB_ROW" > "$RB_FRAG"; seq 1 60 > "$RB_TREE/$RB_A"
rb_case "a removed: entry dropped while an equal plain entry stays" "$RB_GONE, and this change does not remove its file: removed:$RB_A"
rb_git update-ref refs/remotes/origin/main "$RB_BASE"
# Two counted spellings must not overlap with the legacy double-prefix spelling.
printf '%s\n' '| 2026-01-08 | docs/rb-absent.txt | rb overlap | rb why |' \
  '| 2026-01-08 | removed:removed:docs/rb-absent.txt | rb overlap | rb why |' >> "$RB_TREE/PATCHES.md"
rb_git add -f -A; rb_git commit -q -m overlap; rb_git update-ref refs/remotes/origin/main HEAD
rb_drop 'rb overlap'
printf '%s\n' '| 2026-01-08 | removed:docs/rb-absent.txt | rb overlap | rb why |' >> "$RB_TREE/PATCHES.md"
rb_case "one removed: row replacing a plain and a double-prefix row" "$RB_GONE"
rb_git update-ref refs/remotes/origin/main "$RB_BASE"
RB_PLAIN="| 2026-01-08 | docs/rb-absent.txt | rb overlap | rb why |"
RB_SINGLE=${RB_PLAIN/docs\//removed:docs\/}
RB_DOUBLE=${RB_SINGLE/removed:/removed:removed:}
printf '%s\n' "$RB_PLAIN" "$RB_DOUBLE" "$RB_DOUBLE" >> "$RB_TREE/PATCHES.md"
rb_git add -f -A; rb_git commit -q -m overlap-twice; rb_git update-ref refs/remotes/origin/main HEAD
rb_drop 'rb overlap'; printf '%s\n' "$RB_SINGLE" "$RB_SINGLE" >> "$RB_TREE/PATCHES.md"
rb_case "two removed: rows replacing a plain and two equal double-prefix rows" "$RB_GONE, and this change does not remove its file: removed:removed:docs/rb-absent.txt"
rb_git update-ref refs/remotes/origin/main "$RB_BASE"
printf '%s\n' "$RB_DOUBLE" >> "$RB_TREE/PATCHES.md"
rb_git add -f -A; rb_git commit -q -m double-prefix; rb_git update-ref refs/remotes/origin/main HEAD
rb_drop 'rb overlap'; printf '%s\n' "$RB_SINGLE" >> "$RB_TREE/PATCHES.md"
rb_case "a double-prefix row rewritten to one prefix" "$RB_GONE, and this change does not remove its file: removed:removed:docs/rb-absent.txt"
rb_git update-ref refs/remotes/origin/main "$RB_BASE"
# The marker spelling cannot serve as both a crossed rewrite and the destination of a rename:
# two spellings of the same path cannot share one count.
RB_OLD_PATH=docs/rb-old.txt
seq 2000 2200 > "$RB_TREE/$RB_OLD_PATH"
printf '%s\n' "$RB_PLAIN" "${RB_PLAIN/docs\/rb-absent.txt/$RB_OLD_PATH}" >> "$RB_TREE/PATCHES.md"
rb_git add -f -A; rb_git commit -q -m rename-marker; rb_git update-ref refs/remotes/origin/main HEAD
mkdir -p "$RB_TREE/removed:docs"; rb_git mv "$RB_OLD_PATH" removed:docs/rb-absent.txt
rb_drop 'rb overlap'; printf '%s\n' "$RB_SINGLE" >> "$RB_TREE/PATCHES.md"
rb_case "one removed: row replacing an absent path and a renamed path" \
  "its file was only renamed: $RB_OLD_PATH is now removed:docs/rb-absent.txt (keep the row, or name the new path in it; a new path starting with removed: cannot be named)"
rb_git update-ref refs/remotes/origin/main "$RB_BASE"
# A legacy tab neither hides a missing entry nor makes one replacement count twice.
RB_TAB=${RB_PLAIN/docs\//$'\t'docs\/}
printf '%s\n' "${RB_TAB/rb overlap/rb tab absent}" \
  "| 2026-01-08 | removed:$RB_A"$'\t'" | rb tab present | rb why |" \
  "$RB_PLAIN" "$RB_TAB" >> "$RB_TREE/PATCHES.md"
rb_git add -f -A; rb_git commit -q -m legacy-tabs; rb_git update-ref refs/remotes/origin/main HEAD
RB_TABS=$(rb_git rev-parse HEAD)
rb_drop 'rb tab absent'; rb_case "a deleted leading-tab row whose file was already absent" "its file was already gone (the one edit accepted is removed:docs/rb-absent.txt with"
rb_git reset -q --hard "$RB_TABS"; rb_drop 'rb tab present'
rb_case "a deleted trailing-tab removed: row whose file stayed" "$RB_GONE, and this change does not remove its file: removed:$RB_A"
rb_git reset -q --hard "$RB_TABS"; rb_drop 'rb overlap'; printf '%s\n' "$RB_SINGLE" >> "$RB_TREE/PATCHES.md"
rb_case "one removed: row replacing a plain and a leading-tab row" "its file was already gone (the one edit accepted is removed:docs/rb-absent.txt with"
rb_git update-ref refs/remotes/origin/main "$RB_BASE"
# A base with rows whose file is not there: only a file that THIS change removes frees its row.
cp "$RB_TREE/$RB_A" "$RB_TREE/docs/rb-0.txt"
printf '%s\n' "| 2026-01-06 | removed:docs/rb-d.txt | rb back | rb why |" "| 2026-01-06 | docs/rb-never.txt | rb never | rb why |" \
  "| 2026-01-06 | rb-word | rb word | rb why |" "| 2026-01-06 | docs/x/../rb-b.txt | rb dots | rb why |" \
  "| 2026-01-06 | docs//rb-b.txt | rb double | rb why |" >> "$RB_TREE/PATCHES.md"
rb_git add -f -A; rb_git commit -q -m removed; rb_git update-ref refs/remotes/origin/main HEAD
RB_ABSENT=$(rb_git rev-parse HEAD)
rb_absent() { rb_git reset -q --hard "$RB_ABSENT"; }
rb_drop 'rb back';                                   rb_case "a deleted removed: row" "$RB_GONE"
rb_absent; rb_drop 'rb never';                       rb_case "a deleted row whose path the base did not have" "$RB_GONE"
rb_absent; rb_drop 'rb word';                        rb_case "a deleted row whose root file the base did not have" "$RB_GONE"
# git finds a file under another spelling of its path; the disk and the rename list do not.
rb_absent; rb_drop 'rb dots';                        rb_case "a deleted row that spells its file with .." "$RB_GONE"
rb_absent; rb_git mv "$RB_B" docs/rb-e.txt; rb_drop 'rb double'; sed_i 's/docs\/rb-b/docs\/rb-e/' "$RB_FRAG"
rb_case "a deleted row that spells its renamed file with //" "$RB_GONE, and its file was already gone (the one edit accepted is removed:docs//rb-b.txt with"
rb_absent; rb_git mv "$RB_A" docs/rb-c.txt; seq 5000 5300 > "$RB_TREE/docs/rb-0.txt"; rb_drop 'rb legacy'; printf '%s\n' "$RB_ONLY_B" > "$RB_FRAG"
rb_case "a row that drops a renamed file while its copy is rewritten" "its file was only renamed: $RB_A is now docs/rb-c.txt"
# A `removed:` row may name its path again once the file is back.
rb_absent
echo d > "$RB_TREE/docs/rb-d.txt"; sed_i 's/removed:docs\/rb-d/docs\/rb-d/' "$RB_TREE/PATCHES.md"
rb_case "a removed: row that names its restored file" ok
rb_git update-ref refs/remotes/origin/main "$RB_BASE"
# chela#545 w10-13: a dated row inside a code fence or an HTML comment is not a record.
for rb_wrap in fence comment; do
  rb_git reset -q --hard "$RB_BASE"; rb_git update-ref refs/remotes/origin/main "$RB_BASE"
  python3 - "$RB_TREE/PATCHES.md" "$RB_OLD" "$rb_wrap" <<'PY'
import sys
p, row, kind = sys.argv[1:4]
t = open(p, encoding="utf-8").read()
if t.count(row) != 1: sys.exit("w10-13 fixture row missing")
o, c = ("```\n", "\n```") if kind == "fence" else ("<!--\n", "\n-->")
open(p, "w", encoding="utf-8").write(t.replace(row, o + row + c))
PY
  rb_case "a dated row hidden in a code $rb_wrap is not a record" "$RB_GONE"
done
rb_git update-ref refs/remotes/origin/main "$RB_BASE"
# chela#545 w10-16: a tab and a space in a row count as equal.
rb_git reset -q --hard "$RB_BASE"
printf '%s\n' "| 2026-01-02 | $RB_A | rb"$'\t'"space | rb why |" >> "$RB_TREE/PATCHES.md"
rb_git add -f -A; rb_git commit -q -m tab-space; rb_git update-ref refs/remotes/origin/main HEAD
python3 - "$RB_TREE/PATCHES.md" <<'PY'
import sys
p = sys.argv[1]
t = open(p, encoding="utf-8").read()
old = "| 2026-01-02 | docs/rb-a.txt | rb\tspace | rb why |"
new = "| 2026-01-02 | docs/rb-a.txt | rb space | rb why |"
if t.count(old) != 1: sys.exit("w10-16 fixture tab row missing")
open(p, "w", encoding="utf-8").write(t.replace(old, new))
PY
rb_case "a tab and a space in a row count as equal" ok
# chela#545 w10-16: a record count reading zero is not a kept record (the guard requires > 0).
mk_tmp_dir RB_ZERO
printf '#!/bin/sh\nif [ "$1" = -cxF ]; then echo 0; exit 0; fi\nexec "%s" "$@"\n' "$(command -v grep)" > "$RB_ZERO/grep"
chmod +x "$RB_ZERO/grep"
rb_git reset -q --hard "$RB_ABSENT"; rb_git update-ref refs/remotes/origin/main "$RB_ABSENT"
rb_drop 'rb never'
rb_git add -f -A
rb_run PATH="$RB_ZERO:$PATH"
rb_check "a zero record count is not a kept record" "its file was already gone"
rb_reset
rb_git update-ref refs/remotes/origin/main "$RB_BASE"
# A comparison that cannot run is a failure.
mk_tmp_dir RB_STUB; printf '#!/bin/sh\nexit 1\n' > "$RB_STUB/comm"; chmod +x "$RB_STUB/comm"
rm "$RB_FRAG"; rb_run PATH="$RB_STUB:$PATH"; rb_check "a comm that fails" "comm cannot compare the rows"; rb_reset
# Two equal rows: one of them may not go.
printf '%s\n' "$RB_OLD" >> "$RB_TREE/PATCHES.md"; rb_git add -f -A; rb_git commit -q -m twice
rb_git update-ref refs/remotes/origin/main HEAD
awk -v r="$RB_OLD" '$0 == r && !d { d = 1; next } { print }' "$RB_TREE/PATCHES.md" > "$RB_TREE/P.new"; mv "$RB_TREE/P.new" "$RB_TREE/PATCHES.md"
rb_case "one of two equal rows deleted" "$RB_GONE"
# A base with no row to compare is refused.
printf 'empty\n' > "$RB_TREE/PATCHES.md"; rm -rf "$RB_TREE/patches.d"; rb_git add -f -A; rb_git commit -q -m empty
rb_git update-ref refs/remotes/origin/main HEAD
rb_case "a base without any dated row" "holds no dated row"
# Locally, no origin/main is a skip that says so.
rb_git update-ref -d refs/remotes/origin/main
rm "$RB_FRAG"; rb_run
if [ "$RB_RC" -ne 0 ] || ! grep -q 'note:  deleted dated records NOT checked: no merge-base with origin/main' <<<"$RB_OUT"; then
  echo "SELF-TEST FAIL: 7m: a local run without origin/main must pass and say that the check was skipped, got rc=$RB_RC:"; grep -E 'FAIL|record' <<<"$RB_OUT"; exit 1
fi
rb_reset
# In Actions. A PR that deletes the fragment, as GitHub's merge commit; main has moved on meanwhile and
# added a row the PR branch never had. RB_SHALLOW is the depth-1 checkout of a commit, as CI has it.
rb_git checkout -q -b pr; rm "$RB_FRAG"; rb_git add -f -A; rb_git commit -q -m drop; RB_PR=$(rb_git rev-parse HEAD)
rb_git checkout -q -B good "$RB_BASE"; echo x > "$RB_TREE/docs/other.txt"; rb_git add -f -A; rb_git commit -q -m good
rb_git checkout -q main
printf '%s\n' "| 2026-01-05 | $RB_B | rb later | rb why |" > "$RB_TREE/patches.d/900002-rb.md"; rb_git add -f -A; rb_git commit -q -m later
RB_MAIN=$(rb_git rev-parse HEAD)
rb_git checkout -q --detach main; rb_git merge -q --no-ff -m m pr; RB_BAD_MERGE=$(rb_git rev-parse HEAD)
rb_git checkout -q --detach main; rb_git merge -q --no-ff -m m good; RB_GOOD_MERGE=$(rb_git rev-parse HEAD)
rb_git update-ref refs/remotes/origin/main "$RB_MAIN"; rb_git checkout -q good
rb_run; rb_check "a local branch behind origin/main" ok
RB_FULL=$RB_TREE
rb_shallow() { # $1 = commit: RB_TREE becomes a depth-1 checkout of it
  mk_tmp_dir RB_TREE
  rb_git init -q; rb_git remote add origin "file://$RB_FULL"
  rb_git fetch -q --depth=1 origin "$1"; rb_git checkout -q --detach FETCH_HEAD
  if rb_git cat-file -e 'HEAD^1^{commit}' 2>/dev/null; then echo "SELF-TEST FAIL: 7m: the depth-1 fixture holds its parent"; exit 1; fi
}
RB_CI=(GITHUB_ACTIONS=true VENDOR_AUDIT_REQUIRE_UPSTREAM= GITHUB_EVENT_NAME=pull_request)
rb_shallow "$RB_GOOD_MERGE"; rb_run "${RB_CI[@]}" GITHUB_SHA="$RB_GOOD_MERGE"; rb_check "a pull request behind main that deletes nothing" ok
rb_shallow "$RB_BAD_MERGE"
rb_git remote set-url origin "file://$RB_FULL/no-such-repo"
rb_run "${RB_CI[@]}" GITHUB_SHA="$RB_BAD_MERGE"; rb_check "a base that cannot be fetched" "the first parent of HEAD could not be fetched"
rb_git remote set-url origin "file://$RB_FULL"
rb_run "${RB_CI[@]}" GITHUB_SHA="$RB_BAD_MERGE"; rb_check "a pull request that deletes a fragment" "$RB_GONE"
rb_run "${RB_CI[@]}" GITHUB_SHA="$RB_MAIN"; rb_check "a HEAD that is not GITHUB_SHA" "HEAD is not GITHUB_SHA"
rb_shallow "$RB_PR"; rb_run "${RB_CI[@]}" GITHUB_SHA="$RB_PR"; rb_check "a pull_request run not on a merge commit" "is not a merge commit"
rb_run GITHUB_ACTIONS=true GITHUB_EVENT_NAME=push GITHUB_SHA="$RB_PR"; rb_check "a push whose last commit deletes a fragment" "$RB_GONE"
rb_shallow "$RB_MAIN"; rb_run GITHUB_ACTIONS=true GITHUB_EVENT_NAME=push GITHUB_SHA="$RB_MAIN"; rb_check "a push that adds a row" ok
rm -rf "$RB_TREE/.git"; rb_run GITHUB_ACTIONS=true GITHUB_EVENT_NAME=push GITHUB_SHA="$RB_MAIN"
rb_check "a tree that is not a git checkout" "this tree is not a git checkout"

# 8. Clean tree must pass both the audit and the digest binding.
rm -f "$BACKUP" "$BLOBS_BACKUP"; trap 'cleanup_tmp_dirs' EXIT
rm -f "$STRAY"
clean_output=$(scripts/vendor-audit.sh)
# stdout was discarded here, which is why a failing anchor surfaced in CI as a bare
# `exit code 1` with no output at all — the digest script's diagnostic names the exact cause
# (missing anchor vs. genuine mismatch) and it was being thrown away at the one moment anyone
# needed it. Let it through.
if [ "$DIGEST_ANCHOR_AVAILABLE" = 1 ]; then
  scripts/vendor-blobs-digest.sh "$PINNED"
fi
if ! grep -q "copy:.*2/2 COPY rows verified" <<<"$clean_output"; then
  echo "SELF-TEST FAIL: clean tree did not report the COPY check's positive result, got:"
  printf '%s\n' "$clean_output"; exit 1
fi
# Deliberately does NOT claim to defeat laundering: what this run exercised is the POST-HOC
# case — it regenerated BLOBS.sha WITHOUT updating the pinned digest. The same-PR path is a
# separate matter, and since #83 it is no longer the open hole this comment used to describe.
# The expected digest is read from the EXPECTED_BLOBS_SHA256 repository variable rather than
# a literal in the tree, so the PR-head checkout cannot supply its own value for it, leaving
# a same-PR tamper nothing to paste a matching digest into. That is a claim about ACCESS, and
# NOT a claim that the variable resolves correctly on any given run, which only the CI step
# itself going green can establish. Neither claim is established by THIS run, which never
# consults the variable at all. (There is no "case 3b" in this file, despite an
# earlier — now corrected — comment elsewhere in this repo claiming one mechanically checks
# this; see PATCHES.md's chela#84 entry.)
# A gate that prints a false reassurance on success is worse than a silent one, because the
# operator reads the green line and not the markdown.
if [ "$DIGEST_ANCHOR_AVAILABLE" = 1 ]; then
  DIGEST_VERDICT="digest binding catches a BLOBS.sha regenerated WITHOUT a matching pinned digest (post-hoc tampering; the same-PR path is addressed by the repository variable, which this run does not exercise — see #21)"
else
  DIGEST_VERDICT="digest binding NOT EXERCISED on this run (no anchor available locally — cases 3 and 8 skipped, see the note above)"
fi
echo "SELF-TEST ok: vendor audit catches tampered copies, unmapped files, an empty recorded list, an empty crates tree, a perturbed COPY destination (PRISTINE stays green), a missing COPY destination, a patches.d fragment that is malformed (two rows, header, bad date, extra cell, tab, CR, NUL, missing file, bad or duplicate number, symlink, subdirectory, over-long number, over-size, too many, future-dated, swapped after validation), legacy verdict and dated rows read by exact cell (no negation, no extra words) while rows split into fragments audit identically to the same rows in PATCHES.md, a COPY row citing a missing upstream source, a COPY row with a blank source column, a COPY row re-pointed outside the vendor snapshot (prefix rejection), a COPY row source containing a traversal segment (dedicated *..* rejection), a COPY row with BOTH columns blank, and a tree with zero COPY rows; ${DIGEST_VERDICT}; clean tree passes"
