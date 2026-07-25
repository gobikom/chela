#!/usr/bin/env bash
# Digest check for the vendor snapshot (PR #20 review F6, scope corrected by R3).
#
# vendor-audit.sh verifies every snapshot file against vendor/<pin>/BLOBS.sha. But
# BLOBS.sha is committed in the same PR it validates, so on its own it is self-certifying:
# edit a vendored file, regenerate BLOBS.sha, and the audit goes green.
#
# This script compares BLOBS.sha against an expected SHA-256 held in
# .github/workflows/ci.yml.
#
# ## What that does and does NOT buy — read before trusting it
#
# It catches ACCIDENTAL DRIFT and POST-HOC tampering (someone edits a vendored file later
# without updating the digest).
#
# It does NOT stop SAME-PR laundering. For `pull_request` events GitHub runs the workflow
# from the PR head, so this literal is PR-controlled: one PR can tamper a vendored file,
# regenerate BLOBS.sha, recompute the digest, and paste it into ci.yml — all gates then
# pass with the tamper in the tree. A reviewer executed exactly that end-to-end.
#
# A real out-of-band anchor (repo variable outside PR reach, branch-protection required
# check, or CODEOWNERS on .github/**) is tracked in issue #21. Until then the compensating
# control is human review of the .github/** diff, which is executable gate logic and is
# never safe-class.
#
# Usage: vendor-blobs-digest.sh [expected-sha256]
#   With an argument: verify BLOBS.sha hashes to it (exit 1 on mismatch).
#   Without:          print the current digest, for updating the workflow literal.
set -euo pipefail
cd "$(dirname "$0")/.."

BLOBS=vendor/claw-code-f77886a/BLOBS.sha
[ -f "$BLOBS" ] || { echo "BLOBS-DIGEST FAIL: missing $BLOBS"; exit 1; }

ACTUAL=$(sha256sum "$BLOBS" | cut -d' ' -f1)

if [ "$#" -eq 0 ]; then
  echo "$ACTUAL"
  exit 0
fi

EXPECTED=$1
if [ "$EXPECTED" = "PLACEHOLDER_BLOBS_SHA256" ]; then
  echo "BLOBS-DIGEST FAIL: workflow still holds the placeholder digest."
  echo "  Set it to: $ACTUAL"
  exit 1
fi

if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "BLOBS-DIGEST FAIL: $BLOBS does not match the digest pinned in the workflow."
  echo "  expected (workflow literal): $EXPECTED"
  echo "  actual   ($BLOBS): $ACTUAL"
  echo
  echo "  If a vendored file changed, that is the problem — vendor/ copies are pristine by"
  echo "  construction. Only update the workflow literal when the vendor PIN itself changes,"
  echo "  and say so in PATCHES.md."
  exit 1
fi

echo "BLOBS-DIGEST ok:   $BLOBS matches the digest pinned in the workflow"
