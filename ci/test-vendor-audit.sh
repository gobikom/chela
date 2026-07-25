#!/usr/bin/env bash
# Self-test (M1/AC1): prove vendor-audit.sh actually fails on each violation class.
# A governance gate that cannot fail proves nothing. Restores every fixture on exit.
set -euo pipefail
cd "$(dirname "$0")/.."

PRISTINE=vendor/claw-code-f77886a/rust/crates/api/src/error.rs
BACKUP=$(mktemp)
STRAY=crates/chela-transport/src/__vendor_audit_stray.rs
cp "$PRISTINE" "$BACKUP"
trap 'cp "$BACKUP" "$PRISTINE"; rm -f "$BACKUP" "$STRAY"' EXIT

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
if [ -z "$PINNED" ]; then
  cp "$BLOBS_BACKUP" "$BLOBS"; rm -f "$BLOBS_BACKUP"
  echo "SELF-TEST FAIL: no EXPECTED_BLOBS_SHA256 pinned in any workflow"; exit 1
fi

trap 'cp "$BACKUP" "$PRISTINE"; cp "$BLOBS_BACKUP" "$BLOBS"; rm -f "$BACKUP" "$BLOBS_BACKUP" "$STRAY"' EXIT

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
if scripts/vendor-blobs-digest.sh "$PINNED" > /dev/null 2>&1; then
  echo "SELF-TEST FAIL: regenerated BLOBS.sha passed the out-of-band digest binding"; exit 1
fi
cp "$BACKUP" "$PRISTINE"
cp "$BLOBS_BACKUP" "$BLOBS"

# 4. C2 regression: an EMPTY recorded list must refuse, not report success. With the
#    snapshot deleted and BLOBS.sha truncated to its header, the audit printed
#    "pristine: 0 vendored files match their recorded blobs" and exited 0 — the whole
#    vendored-code governance passing on nothing, while the same run printed "BLOBS.sha
#    still enforced". Enumerating what exists cannot detect that everything is absent.
C2_TREE=$(mktemp -d)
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
C2B_TREE=$(mktemp -d)
cp -r scripts ci crates vendor NOTICE PATCHES.md "$C2B_TREE/" 2>/dev/null
rm -rf "$C2B_TREE/vendor/claw-code-f77886a/rust"
head -5 "$BLOBS" > "$C2B_TREE/vendor/claw-code-f77886a/BLOBS.sha"
c2b_output=$(cd "$C2B_TREE" && scripts/vendor-audit.sh 2>&1 || true)
rm -rf "$C2B_TREE"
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

# 5. L1 regression: "mapped: 0 ... ok" would report success having compared nothing. It was
#    backstopped by the DEST check, which is luck rather than design.
L1_TREE=$(mktemp -d)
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

# 6. Clean tree must pass both the audit and the digest binding.
rm -f "$BACKUP" "$BLOBS_BACKUP"; trap - EXIT
rm -f "$STRAY"
scripts/vendor-audit.sh > /dev/null
scripts/vendor-blobs-digest.sh "$PINNED" > /dev/null
# Deliberately does NOT claim to defeat laundering: this run regenerated BLOBS.sha WITHOUT
# updating the workflow digest, which is the post-hoc case. Same-PR laundering updates both
# together and passes — see #21. A gate that prints a false reassurance on success is worse
# than a silent one, because the operator reads the green line and not the markdown.
echo "SELF-TEST ok: vendor audit catches tampered copies, unmapped files, an empty recorded list, and an empty crates tree; digest binding catches a BLOBS.sha regenerated WITHOUT a matching workflow digest (post-hoc tampering only — same-PR laundering is NOT covered, see #21); clean tree passes"
