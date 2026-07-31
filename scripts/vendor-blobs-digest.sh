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
# anywhere under `.github/workflows/` at all. It is NOT a claim that
# `vars.EXPECTED_BLOBS_SHA256` resolves correctly on any given run — that is verified by the
# CI step itself going green on an actual run, which this script cannot check locally.
#
# Residual 1: anyone with repo-settings access can still change the variable directly. That
# is a different threat model (insider / compromised maintainer, not a PR author), addressed
# by CODEOWNERS on `.github/**` (review-routing, not enforcement — see PATCHES.md) rather
# than by this mechanism.
#
# Residual 2, NARROWED (chela#84): a PR used to be able to insert extra `run:` steps around
# the digest check in ci.yml that swapped vendor/claw-code-f77886a/BLOBS.sha between this
# check and vendor-audit.sh's read of the same file, so each validated different bytes that
# were never simultaneously true — demonstrated end-to-end during chela#21's own review.
# Closed for THAT specific attack: the digest check and the audit now run as one CI step
# (see the "vendor verify" step in .github/workflows/ci.yml), and VENDOR_BLOBS_CONTENT_B64
# below makes both scripts consume the SAME bytes, read off disk exactly once, by
# construction — see its own comment for why this has to be content, not merely a path to a
# frozen copy, to actually close the window.
#
# This is a claim about that one demonstrated attack, not about the wider class: a PR still
# controls the whole workflow file, so a `shell:` override, a `needs:` chain that skips the
# job via an unrelated job, or a substituted runner/container remain untested by anything in
# this script or the merged step, exactly as before. This script only ever sees whatever
# bytes it was given, hashed by whatever sha256sum its environment provides, at the moment
# something chooses to run it — it has no way to know any of that is trustworthy. chela#84
# records what four rounds of review found trying to close the wider class from the
# CI-configuration side; the wider class is still open.
#
# Usage: vendor-blobs-digest.sh [expected-sha256]
#   With an argument: verify BLOBS.sha hashes to it. Exits 1 on a mismatch, and exits 1 with
#   a DIFFERENT message when the argument is missing or empty — a missing anchor points the
#   reader at repository settings, a mismatch points them at vendor/, and conflating the two
#   sends them to the wrong place.
#   Without:          print the current digest, for setting the repository variable.
set -euo pipefail
cd "$(dirname "$0")/.."

# VENDOR_BLOBS_CONTENT_B64 (chela#84): when SET — tested with `${VAR+x}`, not `${VAR:-x}`,
# so a set-but-EMPTY value is never silently treated the same as unset — read BLOBS.sha's
# bytes (base64-decoded) from this variable instead of opening
# vendor/claw-code-f77886a/BLOBS.sha at all. scripts/vendor-audit.sh honours the same
# variable, and the merged "vendor verify" CI step reads the live file's bytes into it
# exactly once, before calling either script — see .github/workflows/ci.yml.
#
# This is deliberately CONTENT held in this process's own memory, not a path to a fresh
# on-disk copy. Two earlier versions of this fix got that "exactly once" property wrong in
# two different ways, both caught by review: first, freezing the bytes into a new file under
# `mktemp -d` and pointing both scripts at THAT path instead — which does not close the
# window it claims to, because each script still performs its OWN independent read of that
# path, and a same-uid PR-authored background process (started in an earlier, ordinary
# `run:` step — background processes are not torn down between steps of the same job, which
# is exactly why this repo runs a `runner-orphan-cleanup.sh` cron on its self-hosted runners)
# can still race a swap into the gap between those two reads. Then, a plain-text capture plus
# a SEPARATE read to detect embedded NUL-byte loss (bash variables cannot hold NUL bytes, and
# a captured copy that silently lost bytes would still look like a string) — itself a second,
# independent open of the live path, reintroducing the same shape the first fix closed. Base64
# encoding the file in ONE read is NUL-safe by construction, so it needs neither a frozen copy
# nor a second read to detect corruption. Handing every consumer that same base64 text (see
# `<(...)` process substitution in scripts/vendor-audit.sh, or the straight pipe below)
# rather than a filesystem path removes the second read a race needs a window to land in.
# Unset (the default, and every self-test invocation below) this is byte-for-byte the prior
# behaviour: read the real path directly.
if [ -n "${VENDOR_BLOBS_CONTENT_B64+x}" ]; then
  ACTUAL=$(printf '%s' "$VENDOR_BLOBS_CONTENT_B64" | base64 -d | sha256sum | cut -d' ' -f1)
  BLOBS_LABEL="BLOBS.sha (content captured once by the caller)"
else
  BLOBS=vendor/claw-code-f77886a/BLOBS.sha
  [ -f "$BLOBS" ] || { echo "BLOBS-DIGEST FAIL: missing $BLOBS"; exit 1; }
  ACTUAL=$(sha256sum "$BLOBS" | cut -d' ' -f1)
  BLOBS_LABEL="$BLOBS"
fi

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
  echo "BLOBS-DIGEST FAIL: $BLOBS_LABEL does not match the supplied EXPECTED_BLOBS_SHA256 anchor."
  echo "  expected (EXPECTED_BLOBS_SHA256): $EXPECTED"
  echo "  actual   ($BLOBS_LABEL): $ACTUAL"
  echo
  echo "  If a vendored file changed, that is the problem — vendor/ copies are pristine by"
  echo "  construction. Only update the repository variable when the vendor PIN itself"
  echo "  changes, and say so in PATCHES.md."
  exit 1
fi

echo "BLOBS-DIGEST ok:   $BLOBS_LABEL matches the supplied EXPECTED_BLOBS_SHA256 anchor"
