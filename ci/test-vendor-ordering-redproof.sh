#!/usr/bin/env bash
# Falsifiable red-proof for chela#84 (step-ordering laundering).
#
# The attack: the digest check (scripts/vendor-blobs-digest.sh) and vendor-audit.sh used to
# be two SEPARATE CI steps, each independently reading vendor/claw-code-f77886a/BLOBS.sha.
# Nothing enforced they read the same bytes, so a PR could insert ordinary `run:` steps
# around them that swapped BLOBS.sha in between: a pristine copy (matching the anchor) for
# the digest check, then a laundered copy (matching a tampered vendor tree) for the audit.
#
# This script proves both halves mechanically, not by assertion:
#   RED  — reproduces the exact two-step shape from the issue and shows the attack SUCCEEDS.
#          If this half does not go red, the rest of this file is proving nothing, so it is
#          treated as a setup failure, not a pass.
#   GREEN — extracts the ACTUAL "vendor verify" step text from .github/workflows/ci.yml (not
#          a hand-copied re-implementation of it, which could silently drift from what CI
#          runs) and executes it against the same tampered tree, under both static choices of
#          BLOBS.sha available to a PR that no longer has a `run:`-step seam to insert a swap
#          into. Both choices must be rejected, and rejected for the reason this script names
#          — a pass/fail decided only by exit code cannot tell "correctly rejected" from
#          "broke for an unrelated reason", which is the same "guard that passes for a reason
#          other than the one it names" shape ci/test-vendor-audit.sh's own case 3 refuses.
#
# Restores every fixture on exit, same discipline as ci/test-vendor-audit.sh — and the same
# way: cleanup failures are named loudly, not swallowed, because a silently-failed restore
# here leaves a tampered vendor/ file in the tracked tree for every gate that runs after this
# one.
set -euo pipefail
cd "$(dirname "$0")/.."

PRISTINE=vendor/claw-code-f77886a/rust/crates/api/src/error.rs
BLOBS=vendor/claw-code-f77886a/BLOBS.sha

FILE_BACKUP=$(mktemp)
BLOBS_BACKUP=$(mktemp)
PRISTINE_SHA=$(mktemp)
LAUNDERED_SHA=$(mktemp)
STEP_SCRIPT=$(mktemp)
cp "$PRISTINE" "$FILE_BACKUP"
cp "$BLOBS" "$BLOBS_BACKUP"
cp "$BLOBS" "$PRISTINE_SHA"
restore() {
  local status=0
  cp "$FILE_BACKUP" "$PRISTINE" || {
    echo "RED-PROOF CLEANUP FAIL: could not restore $PRISTINE — a tampered fixture may remain" \
      "in the tracked tree" >&2
    status=1
  }
  cp "$BLOBS_BACKUP" "$BLOBS" || {
    echo "RED-PROOF CLEANUP FAIL: could not restore $BLOBS — a tampered fixture may remain" \
      "in the tracked tree" >&2
    status=1
  }
  rm -f "$FILE_BACKUP" "$BLOBS_BACKUP" "$PRISTINE_SHA" "$LAUNDERED_SHA" "$STEP_SCRIPT"
  return $status
}
# Under `set -e` (line 27), a plain `trap restore EXIT` already propagates a non-zero
# `return` from `restore` to the script's own exit status — verified empirically, and this is
# NOT the general case: without `-e`, the same `return` is silently discarded, taking effect
# only if the trap explicitly calls `exit`. The explicit `|| exit 1` below is kept anyway: it
# makes the enforcement local to the trap itself rather than dependent on `-e` staying set (a
# `set +e` anywhere upstream, or a future edit to this file's own top-of-file flags, would
# silently reopen the "printed loudly but not enforced" gap this trap exists to close), and
# it means the same idiom is safe to copy into a script that does not set `-e`.
trap 'restore || exit 1' EXIT

# The anchor this script tests against is the hash of the CURRENT, untampered BLOBS.sha —
# not the real EXPECTED_BLOBS_SHA256 repository variable. This proof is about the SWAP
# WINDOW between two checks, not about whether the repository variable itself is correct
# (that is chela#21's claim, exercised separately by ci/test-vendor-audit.sh case 3/8), so it
# is self-contained: it works identically with or without the real anchor available locally.
ANCHOR=$(sha256sum "$PRISTINE_SHA" | cut -d' ' -f1)

# --- MECHANISM (scripts): prove the fix is the in-memory read itself, not merely today's two
# RED/GREEN outcomes below. Both of those exercise ONLY the extracted step's own internal
# capture — they would pass identically if some future edit quietly dropped
# VENDOR_BLOBS_CONTENT_B64 and went back to each script reading
# vendor/claw-code-f77886a/BLOBS.sha directly, because the two static choices tested are
# exactly what a direct re-read would also see. This case pins the SCRIPTS' half of the
# mechanism: on the CURRENT, untampered tree, set VENDOR_BLOBS_CONTENT_B64 directly to the
# pristine (anchor-matching) bytes, corrupt the on-disk BLOBS.sha to something neither script
# has been shown, and confirm both scripts still pass. If a future change makes either script
# fall back to reading the live path even once, this is the case that goes red. (It does NOT
# pin the ci.yml WIRING that sets this variable in the first place — see the separate wiring
# check after the step is extracted, below.)
PRISTINE_CONTENT_B64=$(base64 -w0 "$PRISTINE_SHA") || {
  echo "RED-PROOF SETUP FAIL: could not read $PRISTINE_SHA to build the mechanism check" >&2
  exit 1
}
printf 'GARBAGE-NOT-ON-DISK-ANYWHERE-CHELA84-MECHANISM-CHECK' > "$BLOBS"
mechanism_out=""
mechanism_rc=0
mechanism_out=$(VENDOR_BLOBS_CONTENT_B64="$PRISTINE_CONTENT_B64" EXPECTED_BLOBS_SHA256="$ANCHOR" \
  bash -c 'scripts/vendor-blobs-digest.sh "$EXPECTED_BLOBS_SHA256" && scripts/vendor-audit.sh' \
  2>&1) || mechanism_rc=$?
cp "$BLOBS_BACKUP" "$BLOBS"
if [ "$mechanism_rc" -ne 0 ]; then
  echo "RED-PROOF FAIL: with VENDOR_BLOBS_CONTENT_B64 set to the pristine bytes and the"
  echo "  on-disk BLOBS.sha corrupted to something neither script has been shown, both"
  echo "  scripts should still pass — proving they consume the captured content, not the"
  echo "  disk. They did not, which means at least one of them is reading the live path"
  echo "  again. Captured output:"
  printf '%s\n' "$mechanism_out"
  exit 1
fi
echo "RED-PROOF ok: both scripts pass against a pristine VENDOR_BLOBS_CONTENT_B64 while the"
echo "              on-disk BLOBS.sha holds bytes neither script has ever been shown —"
echo "              confirms the scripts' half of the mechanism (content, not path) is what"
echo "              is under test below, not just today's two outcomes"

# Tamper a vendored file FIRST, then regenerate BLOBS.sha to match the now-tampered tree,
# exactly as the issue's PoC does — LAUNDERED_SHA must record the tampered file's hash, not
# the pristine one. git hash-object's exit status is checked explicitly rather than left
# inside a command-substitution argument to printf, which would report printf's exit status
# (near-always 0) instead of a failed hash-object's — silently writing a blank/malformed hash
# line into this script's own LAUNDERED_SHA fixture.
printf '\n// chela-84 red-proof tamper\n' >> "$PRISTINE"
{
  head -5 "$BLOBS_BACKUP"
  ( cd vendor/claw-code-f77886a && find . -type f ! -name BLOBS.sha | sed 's|^\./||' | sort \
    | while read -r f; do
        sha=$(git hash-object "$f") || {
          echo "RED-PROOF SETUP FAIL: git hash-object failed for $f" >&2
          exit 1
        }
        printf '%s  %s\n' "$sha" "$f"
      done )
} > "$LAUNDERED_SHA"

# --- RED: reproduce the pre-fix two-step CI shape, attacker steps interposed ---------------
cp "$PRISTINE_SHA" "$BLOBS"                         # attacker's first extra `run:` step
old_digest_ok=0
scripts/vendor-blobs-digest.sh "$ANCHOR" > /dev/null 2>&1 && old_digest_ok=1
cp "$LAUNDERED_SHA" "$BLOBS"                         # attacker's second extra `run:` step
old_audit_ok=0
# The pre-fix attack ran where the audit's UPSTREAM cross-check (BLOBS.sha vs the pinned
# claw-code commit) had nothing to compare against: the old pin was unreachable. Once the pin
# is reachable (the CI fetch-upstreams step puts it under $HOME/repos/agents),
# that cross-check independently rejects a laundered BLOBS.sha, so the audit-alone half of the
# RED reproduction fails for a reason that has nothing to do with the step-ordering seam under
# test (chela#375). Point CLAW_CODE_REPO at a path with no repo and clear the require-upstream
# list so this reproduction isolates exactly the BLOBS.sha-only shape chela#84 describes. The
# GREEN cases below run with the environment as-is (upstream present), unchanged.
CLAW_CODE_REPO=/nonexistent-chela375-no-upstream VENDOR_AUDIT_REQUIRE_UPSTREAM= \
  scripts/vendor-audit.sh > /dev/null 2>&1 && old_audit_ok=1

if [ "$old_digest_ok" != 1 ] || [ "$old_audit_ok" != 1 ]; then
  echo "RED-PROOF SETUP FAIL: the pre-fix two-step shape must itself be attackable, or this"
  echo "  is not reproducing chela#84 — digest_ok=$old_digest_ok audit_ok=$old_audit_ok"
  exit 1
fi
echo "RED-PROOF ok: the pre-fix two-separate-step shape passes BOTH checks against a"
echo "              tampered vendor tree (digest against the pristine BLOBS.sha, audit"
echo "              against the laundered one swapped in between) — this is the chela#84"
echo "              attack, reproduced end-to-end"

# --- GREEN: extract and execute the ACTUAL merged step from ci.yml -------------------------
python3 - "$STEP_SCRIPT" <<'PY'
import sys

try:
    import yaml
except ImportError:
    # HARD FAIL, never a skip — same reasoning as ci/test-vendor-audit.sh and every gate in
    # this repo that depends on PyYAML: a check that cannot parse the workflow has verified
    # nothing, and exiting past that as though it had is a silent skip wearing a pass.
    print("RED-PROOF SETUP FAIL: PyYAML is unavailable, so the 'vendor verify' step could",
          file=sys.stderr)
    print("  not be extracted from .github/workflows/ci.yml. Install PyYAML and re-run.",
          file=sys.stderr)
    sys.exit(2)

out_path = sys.argv[1]
try:
    with open(".github/workflows/ci.yml") as handle:
        doc = yaml.safe_load(handle)
except (OSError, yaml.YAMLError) as error:
    print(f"RED-PROOF SETUP FAIL: .github/workflows/ci.yml could not be read/parsed: "
          f"{type(error).__name__}: {error}", file=sys.stderr)
    sys.exit(2)

# chela#43 split the old `check` job: the gates live in `check-gates`, `check` is only an aggregate.
# The step is searched in EVERY job (a copy left behind in another job, or a rename, is not
# silently ignored) and must be exactly one, and it must live in the gates job: the job whose
# result the required `check` context aggregates.
GATES_JOB = "check-gates"
matches = []
for job_id, job in (doc.get("jobs") or {}).items():
    for s in (job.get("steps") or []) if isinstance(job, dict) else []:
        if isinstance(s, dict) and str(s.get("name", "")).startswith("vendor verify"):
            matches.append((job_id, s))
if len(matches) != 1:
    print(f"RED-PROOF SETUP FAIL: expected exactly one 'vendor verify' step in ci.yml, "
          f"found {len(matches)}", file=sys.stderr)
    sys.exit(1)
job_id, step = matches[0]
if job_id != GATES_JOB:
    print(f"RED-PROOF SETUP FAIL: the 'vendor verify' step is in job {job_id!r}, expected "
          f"{GATES_JOB!r} (the gates job the required `check` aggregate needs)", file=sys.stderr)
    sys.exit(1)
if doc["jobs"][job_id].get("continue-on-error"):
    print(f"RED-PROOF SETUP FAIL: job {job_id!r} carries `continue-on-error`, so a failing "
          f"'vendor verify' would not fail it", file=sys.stderr)
    sys.exit(1)

# A step-level `if:` can disable this gate on PRs entirely (e.g. `if:
# github.event_name == 'push'`) while every case below, which only ever executes the
# extracted `run:` TEXT, stays green — extraction never sees the condition that decides
# whether that text runs at all. Not fixable by extraction (this is the same "a PR author
# controls the entire workflow file" residual chela#84 already documents — a `needs:` chain
# or a job-level `if:` has the identical effect), but an step-level `if:` on THIS step
# specifically is at least detectable here, so it is refused rather than silently ignored.
if "if" in step:
    print(f"RED-PROOF SETUP FAIL: the 'vendor verify' step carries a step-level `if:` "
          f"({step['if']!r}) that could skip it on some runs — this script only proves "
          f"the step's run: text is sound, not that the step always executes. Refusing "
          f"rather than proving something narrower than it claims.", file=sys.stderr)
    sys.exit(1)
if step.get("shell") != "bash":
    print(f"RED-PROOF SETUP FAIL: the 'vendor verify' step's shell is {step.get('shell')!r}, "
          f"not the pinned 'bash' this script's --noprofile --norc -eo pipefail invocation "
          f"below assumes — extraction would silently test the wrong shell semantics.",
          file=sys.stderr)
    sys.exit(1)
if step.get("continue-on-error"):
    # `continue-on-error: true` lets the step FAIL and the job still go green — disarming the
    # gate as completely as an `if:` that skips it, and just as invisible to anything that
    # only examines run: text.
    print("RED-PROOF SETUP FAIL: the 'vendor verify' step carries `continue-on-error: true` "
          "— a real failure here would not fail the job, which this script cannot detect by "
          "examining run: text alone. Refusing rather than proving something narrower than "
          "it claims.", file=sys.stderr)
    sys.exit(1)

run_text = step.get("run")
if not run_text or not isinstance(run_text, str):
    print("RED-PROOF SETUP FAIL: the 'vendor verify' step has no run: text to extract",
          file=sys.stderr)
    sys.exit(1)

with open(out_path, "w") as handle:
    handle.write(run_text)
PY

# --- MECHANISM (wiring): the two GREEN cases below only need the two CI steps to be MERGED —
# that alone already blocks the exact two-`cp` attack they exercise, with or without the
# in-memory capture. A PR that quietly unwired the capture from this step (deleted the
# export, renamed it, or inserted an `unset`/`env -u` between the two script calls) would
# leave both GREEN cases (and the scripts-side MECHANISM case above) green, because neither
# one is sensitive to whether the capture is actually WIRED into the step CI runs — the
# scripts-side case invokes the scripts directly, bypassing this step entirely, and the RED
# reproduction's own presence isn't affected either way. This is the gap devlead's own
# perturbation testing found (a deleted export line stayed green everywhere else in this
# file); a first attempt at closing it here (grepping the extracted text for the export
# string) was itself defeated by round-4 review in five different ways — a comment
# containing the string, a differently-named export, an `unset` between the two calls, and
# others — because matching TEXT proves nothing about what actually executes.
#
# Checked BEHAVIORALLY instead: temporarily replace both scripts (backed up, restored below
# regardless of outcome) with stubs that record the RAW VALUE of VENDOR_BLOBS_CONTENT_B64
# (not decoded — the check below compares it against an equally-undecoded expected value) AT
# THE MOMENT EACH SCRIPT WOULD HAVE RUN, then execute the real, unmodified extracted step
# text against those stubs and check the record against the CURRENT on-disk BLOBS.sha (reset
# to pristine just above, so this specific check does not distinguish "captured once" from "a
# fresh read that happens to see the same bytes"). This catches every bypass found so far —
# a comment containing the export string, a rename, an `unset`/`env -u` on just one call — by
# observing the real runtime environment at the real call site rather than the source text.
# It does NOT catch every conceivable bypass: round 5 review found this exact construction
# (fixing $BLOBS to match the expected value before running) can't distinguish a genuine
# single capture from a step edited to plausibly-innocuously re-read the live path with the
# SAME content still on disk, and a step could in principle detect it is being run against
# stub scripts and wire the capture only then. Closing those needs mutation-testing the
# on-disk file mid-step, not a static "does it end up right" check — filed as chela#96 rather
# than attempted under the review-round cap. This check is a real, meaningful improvement
# over the text-based one it replaces, not a complete proof against every future edit.
DIGEST_SCRIPT=scripts/vendor-blobs-digest.sh
AUDIT_SCRIPT=scripts/vendor-audit.sh
DIGEST_SCRIPT_BACKUP=$(mktemp)
AUDIT_SCRIPT_BACKUP=$(mktemp)
WIRING_MARKER=$(mktemp)
cp "$DIGEST_SCRIPT" "$DIGEST_SCRIPT_BACKUP"
cp "$AUDIT_SCRIPT" "$AUDIT_SCRIPT_BACKUP"
restore_scripts() {
  local status=0
  cp "$DIGEST_SCRIPT_BACKUP" "$DIGEST_SCRIPT" || {
    echo "RED-PROOF CLEANUP FAIL: could not restore $DIGEST_SCRIPT — a stub may remain in" \
      "the tracked tree" >&2
    status=1
  }
  cp "$AUDIT_SCRIPT_BACKUP" "$AUDIT_SCRIPT" || {
    echo "RED-PROOF CLEANUP FAIL: could not restore $AUDIT_SCRIPT — a stub may remain in" \
      "the tracked tree" >&2
    status=1
  }
  rm -f "$DIGEST_SCRIPT_BACKUP" "$AUDIT_SCRIPT_BACKUP" "$WIRING_MARKER"
  return $status
}
# Both cleanups must run regardless of either one's outcome — `restore_scripts || exit 1`
# alone would skip `restore` entirely on a failed script restore, leaving the PRISTINE/BLOBS
# fixtures (a still-tampered vendored file) unrestored in the tracked tree, which is the same
# "cleanup failure not enforced" shape this trap exists to close in the first place.
trap 'cleanup_status=0; restore_scripts || cleanup_status=1; restore || cleanup_status=1; \
  [ "$cleanup_status" -eq 0 ] || exit 1' EXIT

cat > "$DIGEST_SCRIPT" <<STUB
#!/usr/bin/env bash
printf 'digest:%s\n' "\${VENDOR_BLOBS_CONTENT_B64:-<UNSET>}" >> "$WIRING_MARKER"
STUB
cat > "$AUDIT_SCRIPT" <<STUB
#!/usr/bin/env bash
printf 'audit:%s\n' "\${VENDOR_BLOBS_CONTENT_B64:-<UNSET>}" >> "$WIRING_MARKER"
STUB
chmod +x "$DIGEST_SCRIPT" "$AUDIT_SCRIPT"

# The RED section above left $BLOBS holding the laundered fixture. Reset it to the known,
# pristine content before running the step's OWN capture against it — this check verifies
# the wiring, not the content-choice logic already covered by the GREEN cases below, so what
# is on disk here only needs to be KNOWN, matching what EXPECTED_B64 is computed from.
cp "$BLOBS_BACKUP" "$BLOBS"
EXPECTED_B64=$(base64 -w0 "$BLOBS_BACKUP")
EXPECTED_BLOBS_SHA256="$ANCHOR" bash --noprofile --norc -eo pipefail "$STEP_SCRIPT" \
  > /dev/null 2>&1 || true

cp "$DIGEST_SCRIPT_BACKUP" "$DIGEST_SCRIPT"
cp "$AUDIT_SCRIPT_BACKUP" "$AUDIT_SCRIPT"

marker_content=$(cat "$WIRING_MARKER" 2>/dev/null || true)
if ! grep -qF "digest:$EXPECTED_B64" <<<"$marker_content"; then
  echo "RED-PROOF FAIL: at the moment scripts/vendor-blobs-digest.sh actually ran, the merged"
  echo "  step's VENDOR_BLOBS_CONTENT_B64 was not the expected pristine content — the capture"
  echo "  is not correctly wired into what CI runs. Recorded:"
  printf '%s\n' "$marker_content"
  exit 1
fi
if ! grep -qF "audit:$EXPECTED_B64" <<<"$marker_content"; then
  echo "RED-PROOF FAIL: at the moment scripts/vendor-audit.sh actually ran, the merged step's"
  echo "  VENDOR_BLOBS_CONTENT_B64 was not the expected pristine content — either it was never"
  echo "  wired to this call, or something (an unset, an env -u) desynced it between the two"
  echo "  script calls, which is precisely the split-view chela#84 describes. Recorded:"
  printf '%s\n' "$marker_content"
  exit 1
fi
echo "RED-PROOF ok: BOTH scripts observed the correct, expected VENDOR_BLOBS_CONTENT_B64 at"
echo "              their actual call sites inside the real extracted step text — the capture"
echo "              is behaviorally wired, not merely textually present"

# The step declares `shell: bash` explicitly (see .github/workflows/ci.yml), which GitHub
# Actions runs as `bash --noprofile --norc -eo pipefail {0}` — `-e` included. Invoking the
# extracted text with plain `bash` would let a failing first command (the digest check) get
# masked by a later command's exit status (the audit), which is not what CI actually does
# and would make this proof pass for the wrong reason.
#
# Output is captured, not discarded: a non-zero exit alone does not tell "the merged step
# correctly rejected a tampered tree" apart from "mktemp/cp/python broke for an unrelated
# reason" — both look identical as a bare exit code. The caller checks the captured text for
# the specific script that is supposed to have caught the tamper.
run_extracted_step() {
  EXPECTED_BLOBS_SHA256="$ANCHOR" bash --noprofile --norc -eo pipefail "$STEP_SCRIPT" 2>&1
}

# Choice 1: BLOBS.sha holds the LAUNDERED value (matches the tampered tree). The merged
# step's single read feeds this same value to the digest check too — it must reject, and
# specifically the DIGEST script must be the one naming the reason, since the audit never
# gets to run when the digest check (the first command in the step) fails under `-e`.
cp "$LAUNDERED_SHA" "$BLOBS"
laundered_out=""
laundered_rc=0
laundered_out=$(run_extracted_step) || laundered_rc=$?
if [ "$laundered_rc" -eq 0 ]; then
  echo "RED-PROOF FAIL: the merged 'vendor verify' step PASSED with BLOBS.sha holding the"
  echo "  laundered value — step-ordering laundering is NOT closed"
  exit 1
fi
if ! grep -q "BLOBS-DIGEST FAIL" <<<"$laundered_out"; then
  echo "RED-PROOF FAIL: the merged step rejected the laundered BLOBS.sha, but not because the"
  echo "  digest check caught it (no 'BLOBS-DIGEST FAIL' in its output) — this proves nothing"
  echo "  about step-ordering laundering. Captured output:"
  printf '%s\n' "$laundered_out"
  exit 1
fi

# Choice 2: BLOBS.sha holds the PRISTINE value (matches the anchor). The merged step's
# single read feeds this same value to the audit too — it must reject, specifically because
# the audit's PRISTINE check catches the still-tampered vendored file against the
# un-tampered recorded hash (the digest check passes first here, so this failure MUST come
# from vendor-audit.sh, not vendor-blobs-digest.sh).
cp "$PRISTINE_SHA" "$BLOBS"
pristine_out=""
pristine_rc=0
pristine_out=$(run_extracted_step) || pristine_rc=$?
if [ "$pristine_rc" -eq 0 ]; then
  echo "RED-PROOF FAIL: the merged 'vendor verify' step PASSED with BLOBS.sha holding the"
  echo "  pristine value while the vendored file stayed tampered — step-ordering laundering"
  echo "  is NOT closed"
  exit 1
fi
if ! grep -q "vendor copy modified" <<<"$pristine_out"; then
  echo "RED-PROOF FAIL: the merged step rejected the pristine-BLOBS.sha/tampered-tree choice,"
  echo "  but not because vendor-audit.sh's PRISTINE check caught it (no 'vendor copy"
  echo "  modified' in its output) — this proves nothing about step-ordering laundering."
  echo "  Captured output:"
  printf '%s\n' "$pristine_out"
  exit 1
fi

echo "RED-PROOF ok: the merged 'vendor verify' step (extracted verbatim from"
echo "              .github/workflows/ci.yml) rejects a tampered vendor tree under BOTH"
echo "              static choices of BLOBS.sha, each for the specific reason this script"
echo "              names — there is no longer a run:-step seam for the chela#84 attack to"
echo "              land in. Step-ordering laundering is closed for this specific attack"
echo "              (see the step's own comment for the residual scope this does NOT close)."
