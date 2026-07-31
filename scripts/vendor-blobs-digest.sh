#!/usr/bin/env bash
# Digest check for the vendor snapshot (PR #20 review F6, scope corrected by R3, anchor
# made real by chela#21).
#
# vendor-audit.sh verifies every snapshot file against vendor/<pin>/BLOBS.sha. But
# BLOBS.sha is committed in the same PR it validates, so on its own it is self-certifying:
# edit a vendored file, regenerate BLOBS.sha, and the audit goes green.
#
# This script compares BLOBS.sha against an expected SHA-256 that the CI workflow reads
# from the EXPECTED_BLOBS_SHA256 repository variable (`.github/workflows/ci.yml`), not
# from a literal anywhere in this tree.
#
# ## What that does and does NOT buy — read before trusting it
#
# It catches ACCIDENTAL DRIFT and POST-HOC tampering (someone edits a vendored file later
# without updating the digest) — unchanged from before.
#
# It now ALSO closes the specific same-PR laundering path this same section used to
# describe as open — a rewritable literal: the PR-head checkout cannot supply its own value
# for EXPECTED_BLOBS_SHA256, because that value lives in a repository variable, not in any
# file a PR can touch. One PR can still tamper a vendored file and regenerate BLOBS.sha, but
# it has nothing left to paste a matching digest into. That is a claim about ACCESS: no
# digest literal is read anywhere as the live EXPECTED_BLOBS_SHA256 value, and none exists
# anywhere under `.github/workflows/` at all — checked mechanically by
# `ci/test-vendor-audit.sh` case 3b, which also confirms the digest step actually consumes
# the variable by reference (not merely declaring it beside a hardcoded value, and not
# reassigning it in the same script) and carries neither `continue-on-error` nor `if:`. It
# is NOT a claim that `vars.EXPECTED_BLOBS_SHA256` resolves correctly on any given run —
# that is verified by the CI step itself going green on an actual run, which this script
# cannot check locally.
#
# Residual 1: anyone with repo-settings access can still change the variable directly. That
# is a different threat model (insider / compromised maintainer, not a PR author), addressed
# by CODEOWNERS on `.github/**` (review-routing, not enforcement — see PATCHES.md) rather
# than by this mechanism.
#
# Residual 2 (confirmed during this change's own review, NOT closed by anything in this
# script, and wider than first thought): a PR can insert extra steps around the digest check
# in ci.yml that swap vendor/claw-code-f77886a/BLOBS.sha between this check and
# vendor-audit.sh's read of the same file, so each validates different bytes that were never
# simultaneously true — one instance of a wider class (a PR-controlled workflow file can
# also override the shell, skip the whole job via an unrelated job's `needs:` chain, or
# substitute the runner/container, none of which this script can see from inside its own
# process). This script only ever sees whatever BLOBS.sha contains, hashed by whatever
# sha256sum its environment provides, at the moment something chooses to run it — it has no
# way to know any of that is trustworthy. Filed as chela#84, which now also records what four
# rounds of review found trying to close this from the CI-configuration side.
#
# Usage: vendor-blobs-digest.sh [expected-sha256]
#   With an argument: verify BLOBS.sha hashes to it. Exits 1 on a mismatch, and exits 1 with
#   a DIFFERENT message when the argument is missing or empty — a missing anchor points the
#   reader at repository settings, a mismatch points them at vendor/, and conflating the two
#   sends them to the wrong place.
#   Without:          print the current digest, for setting the repository variable.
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
if [ -z "$EXPECTED" ]; then
  echo "BLOBS-DIGEST FAIL: no anchor supplied — EXPECTED_BLOBS_SHA256 is unset or empty."
  echo "  This is a MISSING ANCHOR, not a digest mismatch: check the EXPECTED_BLOBS_SHA256"
  echo "  repository variable in gobikom/chela Settings > Actions > Variables. There is"
  echo "  nothing wrong with vendor/ to look for here."
  exit 1
fi

if [ "$EXPECTED" = "PLACEHOLDER_BLOBS_SHA256" ]; then
  echo "BLOBS-DIGEST FAIL: the anchor still holds the placeholder digest."
  echo "  Set the EXPECTED_BLOBS_SHA256 repository variable to: $ACTUAL"
  exit 1
fi

if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "BLOBS-DIGEST FAIL: $BLOBS does not match the supplied EXPECTED_BLOBS_SHA256 anchor."
  echo "  expected (EXPECTED_BLOBS_SHA256): $EXPECTED"
  echo "  actual   ($BLOBS): $ACTUAL"
  echo
  echo "  If a vendored file changed, that is the problem — vendor/ copies are pristine by"
  echo "  construction. Only update the repository variable when the vendor PIN itself"
  echo "  changes, and say so in PATCHES.md."
  exit 1
fi

echo "BLOBS-DIGEST ok:   $BLOBS matches the supplied EXPECTED_BLOBS_SHA256 anchor"
