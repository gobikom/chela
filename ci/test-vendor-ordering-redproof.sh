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
# #164 round 2 (A-I1): python 3.11+ (CI) keeps the cwd and a script's own directory off
# sys.path, so a PR-planted json.py / yaml.py / re.py cannot replace a module the python in
# this file imports. Not -I: -I also drops PYTHONPATH, which the gate-dependency self-test uses to
# simulate a missing PyYAML, and the user site, where a local PyYAML may live.
export PYTHONSAFEPATH=1
cd "$(dirname "$0")/.."

PRISTINE=vendor/claw-code-f77886a/rust/crates/api/src/error.rs
BLOBS=vendor/claw-code-f77886a/BLOBS.sha

FILE_BACKUP=$(mktemp)
BLOBS_BACKUP=$(mktemp)
PRISTINE_SHA=$(mktemp)
LAUNDERED_SHA=$(mktemp)
STEP_SCRIPT=$(mktemp)
NO_UPSTREAM=$(mktemp -d)  # an empty directory: no claw-code repo for the RED reproduction below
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
  rm -rf "$NO_UPSTREAM"
  return $status
}
# Under `set -e` (from the `set -euo pipefail` at the top of this file), a plain
# `trap restore EXIT` already propagates a non-zero `return` from `restore` to the script's
# own exit status — verified empirically, and this is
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
# claw-code commit) had nothing to compare against: the old pin was unreachable. Now the pin is
# reachable (ci.yml's `fetch vendored upstreams at their pins` step clones it under
# $HOME/repos/agents), and that cross-check rejects a laundered BLOBS.sha on its own, so the
# audit-alone half of the RED reproduction would fail for a reason unrelated to the step-ordering
# seam under test (chela#375). CLAW_CODE_REPO therefore points at an empty directory (no .git,
# so the audit sees no upstream) and the require-upstream list is cleared: this reproduction
# isolates exactly the BLOBS.sha-only shape chela#84 describes. The GREEN cases below run with
# the environment as-is (upstream present), unchanged.
CLAW_CODE_REPO=$NO_UPSTREAM VENDOR_AUDIT_REQUIRE_UPSTREAM= \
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
if sys.path and sys.path[0] in ("", "."):  # #164 r2 (A-I1): never import from the cwd, the repo root
    del sys.path[0]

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

import copy
import re

out_path = sys.argv[1]
try:
    with open(".github/workflows/ci.yml") as handle:
        doc = yaml.safe_load(handle)
except (OSError, yaml.YAMLError) as error:
    print(f"RED-PROOF SETUP FAIL: .github/workflows/ci.yml could not be read/parsed: "
          f"{type(error).__name__}: {error}", file=sys.stderr)
    sys.exit(2)

# chela#43 split the old `check` job: the gates live in `check-gates`, `check` is only an aggregate.
# The step is found by its EXACT name (#164 chela#429), and every step whose name starts with
# "vendor verify" is counted in EVERY job (a copy left behind in another job, or a near-rename, is
# not silently ignored): there must be exactly one, the exact one, in the gates job (the job whose
# result the required `check` context aggregates).
GATES_JOB = "check-gates"
STEP_NAME = "vendor verify (digest + audit share one BLOBS.sha read \u2014 chela#84)"
# The gates job's keys that decide WHETHER and HOW OFTEN the step runs (#164 chela#429): pinned to
# today's values, None meaning the key must be absent.
JOB_PIN = {"if": "github.event_name != 'pull_request' || github.event.pull_request.draft == false",
           "needs": None, "strategy": None, "env": None}


# #164 r550 M1: fail closed. Only these steps, known not to compile or run PR code, may come before
# the step; any other step before it (a new one, a moved product test, a `uses:` action) is treated
# as PR code. An allowlisted step's run: may not invoke a build tool, bare or by path (only the exact
# lines in TOOL_LINES_OK), or a $CARGO/$RUSTC/$MAKE variable either: `cargo fmt` is aliasable through a
# `.cargo/config.toml` (r550 I1). Nor may it carry a `uses:` other than the one PRE_VENDOR_USES pins.
PRE_VENDOR_STEPS = {
    'actions/checkout@11d5960a326750d5838078e36cf38b85af677262',
    'provision runner',
    'toolchain',
    'ensure cargo target cache dir',
    'cargo cache',
    'install gate dependencies',
    'install tmux for the confined-tmux test',
    'workflow injection gate',
    'workflow injection self-test',
    'workflow ref-write gate (chela#713)',
    'workflow ref-write self-test (chela#713)',
    'gates-wired self-test',
    'PR-guard workflow shape self-test (Actions-cost batch)',
    'runs-on split self-test (CI-HOSTED)',
    'release workflow shape self-test (chela#272)',
    'release-publish self-test (chela#272)',
    'portability summary self-test (chela#164)',
    'ci-provision self-test (CI-HOSTED)',
    'ci-test-parts self-test (chela#43)',
    'claim-drift gate',
    'claim-drift self-test',
    'vendored-skills gate',
    'LOC gate',
    'LOC gate self-test',
    'fetch vendored upstreams at their pins',
}
# A build tool, bare or by path (#164 r550 follow-up: `~/.cargo/bin/cargo build`, `$HOME/.cargo/bin/cargo`,
# `/usr/bin/make`), or a $CARGO/$RUSTC/$MAKE variable. Kept identical to BUILD_TOOL in the runs-on split self-test.
# A tool name not glued to a word, `.` or `-` before it (so a `/`, a path, still counts) or to a word or `-`
# after it (so `cargo.exe` counts, as it did before #164 r550).
BUILD_TOOL = re.compile(r"(?<![\w.-])(?:cargo(?:-[\w-]+)?|rustc|rustdoc|rustup|clippy-driver|g?make)(?![\w-])"
                        r"|\$\{?(?:CARGO|RUSTC|MAKE)\b")
# Whole lines, from the toolchain step: built-in version flags no alias can replace, and a string literal.
TOOL_LINES_OK = {"cargo --version", "got=$(rustc --version)", 'want="rustc $pin "',
                 '*) echo "::error::rustc reports \'$got\', expected $pin"; exit 1 ;;'}
# The only `uses:` an allowlisted step may carry, by step label (#164 r550 follow-up): any other action on
# a step that keeps an allowlisted name would run its own code above the step.
PRE_VENDOR_USES = {
    'actions/checkout@11d5960a326750d5838078e36cf38b85af677262': 'actions/checkout@11d5960a326750d5838078e36cf38b85af677262',
    'cargo cache': 'Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0',
}


def problems(doc):
    """(step, []) when the 'vendor verify' step is extractable as what CI runs, else (None, [why])."""
    matches = []
    for job_id, job in ((doc.get("jobs") or {}) if isinstance(doc, dict) else {}).items():
        for s in (job.get("steps") or []) if isinstance(job, dict) else []:
            if isinstance(s, dict) and str(s.get("name", "")).lower().startswith("vendor verify"):
                matches.append((job_id, s))
    if len(matches) != 1:
        return None, [f"expected exactly one 'vendor verify' step in ci.yml, found {len(matches)}"]
    job_id, step = matches[0]
    if step.get("name") != STEP_NAME:
        return None, [f"the 'vendor verify' step is named {step.get('name')!r}, not exactly {STEP_NAME!r}"]
    if job_id != GATES_JOB:
        return None, [f"the 'vendor verify' step is in job {job_id!r}, expected {GATES_JOB!r} (the gates "
                      "job the required `check` aggregate needs)"]
    job = doc["jobs"][job_id]
    found = []
    if job.get("continue-on-error"):
        found.append(f"job {job_id!r} carries `continue-on-error`, so a failing 'vendor verify' would not fail it")
    for key, want in JOB_PIN.items():
        drifted = key in job if want is None else job.get(key) != want
        if drifted:
            found.append(f"job {job_id!r} `{key}` is {job.get(key)!r}, pinned to "
                         f"{'absent' if want is None else repr(want)}: it decides whether, how often or how the step runs")
    # A step-level `if:` can disable this gate on PRs entirely (e.g. `if:
    # github.event_name == 'push'`) while every case below, which only ever executes the
    # extracted `run:` TEXT, stays green: extraction never sees the condition that decides
    # whether that text runs at all. The job-level `if`, `needs` and `strategy` are pinned above
    # for the same reason; a step-level `if:` on THIS step is refused rather than ignored.
    if "if" in step:
        found.append(f"the 'vendor verify' step carries a step-level `if:` ({step['if']!r}) that could "
                     "skip it on some runs: this script only proves the step's run: text is sound, not "
                     "that the step always executes. Refusing rather than proving something narrower than it claims.")
    if step.get("shell") != "bash":
        found.append(f"the 'vendor verify' step's shell is {step.get('shell')!r}, not the pinned 'bash' this "
                     "script's --noprofile --norc -eo pipefail invocation below assumes: extraction would "
                     "silently test the wrong shell semantics.")
    if step.get("continue-on-error"):
        # `continue-on-error: true` lets the step FAIL and the job still go green: disarming the
        # gate as completely as an `if:` that skips it, and just as invisible to run: text.
        found.append("the 'vendor verify' step carries `continue-on-error: true`: a real failure here would "
                     "not fail the job. Refusing rather than proving something narrower than it claims.")
    # #164 r503.1: the step must run before any step that may compile or run PR code. A build.rs
    # or proc macro could otherwise rewrite vendor/ or BLOBS.sha, or shim `base64`/`sha256sum`
    # in the runner-writable ~/.cargo/bin first on PATH, before this step reads them. Every
    # offending step is named (r550 L2). G18 of the runs-on split self-test pins the whole job.
    steps = [s for s in job.get("steps") or [] if isinstance(s, dict)]
    offenders = []
    for earlier in steps[:steps.index(step)]:
        label = str(earlier.get("name") or earlier.get("uses"))
        cargo = [ln.strip() for ln in str(earlier.get("run", "")).splitlines()
                 if BUILD_TOOL.search(ln) and ln.strip() not in TOOL_LINES_OK]
        if label not in PRE_VENDOR_STEPS:
            offenders.append(f"{label!r} (not a known non-build step)")
        elif "uses" in earlier and earlier["uses"] != PRE_VENDOR_USES.get(label):
            offenders.append(f"{label!r} (uses {earlier['uses']!r}, not the action pinned for this step)")
        elif cargo:
            offenders.append(f"{label!r} (runs {cargo[0]!r})")
    if offenders:
        found.append("the 'vendor verify' step runs after step(s) that may compile or run PR code, which can "
                     "rewrite what it verifies: " + "; ".join(offenders))
    run_text = step.get("run")
    if not run_text or not isinstance(run_text, str):
        found.append("the 'vendor verify' step has no run: text to extract")
    return (None, found) if found else (step, [])


step, why = problems(doc)
if why:
    for line in why:
        print(f"RED-PROOF SETUP FAIL: {line}", file=sys.stderr)
    sys.exit(1)


# Each refusal above is proved live: a copy of the real ci.yml with one edit must be refused, for
# the reason named. A refusal no edit reaches is dead code (#164 chela#429).
def edit_step(key, value):
    def edit(d):
        for s in d["jobs"][GATES_JOB]["steps"]:
            if s.get("name") == STEP_NAME:
                s[key] = value
    return edit


def edit_job(key, value):
    return lambda d: d["jobs"][GATES_JOB].__setitem__(key, value)


def move_after(d, name):
    steps = d["jobs"][GATES_JOB]["steps"]
    st = steps.pop(next(i for i, s in enumerate(steps) if s.get("name") == STEP_NAME))
    steps.insert(next(i for i, s in enumerate(steps) if s.get("name") == name) + 1, st)


MUTATIONS = (
    ("step renamed, still starting 'vendor verify'", edit_step("name", "vendor verify (renamed)"), "not exactly"),
    ("a second 'Vendor Verify' step in another job", lambda d: d["jobs"]["check"]["steps"].append(
        {"name": "Vendor verify", "run": "true"}), "found 2"),
    ("step moved to another job", lambda d: (d["jobs"]["check"]["steps"].append(
        [s for s in d["jobs"][GATES_JOB]["steps"] if s.get("name") == STEP_NAME][0]),
        d["jobs"][GATES_JOB].__setitem__("steps", [s for s in d["jobs"][GATES_JOB]["steps"]
                                                   if s.get("name") != STEP_NAME])), "expected 'check-gates'"),
    ("job if: push only", edit_job("if", "github.event_name == 'push'"), "`if`"),
    ("job if: removed", lambda d: d["jobs"][GATES_JOB].pop("if"), "`if`"),
    ("job needs: another job", edit_job("needs", ["check-test"]), "`needs`"),
    ("job strategy: a matrix", edit_job("strategy", {"matrix": {"x": [1]}}), "`strategy`"),
    ("job env: a variable", edit_job("env", {"VENDOR_AUDIT_REQUIRE_UPSTREAM": ""}), "`env`"),
    ("job continue-on-error", edit_job("continue-on-error", True), "continue-on-error"),
    ("step if:", edit_step("if", "github.event_name == 'push'"), "step-level `if:`"),
    ("step shell: sh", edit_step("shell", "sh"), "shell"),
    ("step continue-on-error", edit_step("continue-on-error", True), "continue-on-error: true"),
    ("step run: removed", edit_step("run", None), "no run: text"),
    ("step after cargo clippy (main's order before #164 r503.1): clippy named",
     lambda d: move_after(d, "cargo clippy"), "'cargo clippy' (not a known non-build step)"),
    ("step after cargo clippy: the gate-dependency self-test named too",
     lambda d: move_after(d, "cargo clippy"), "'gate-dependency self-test' (not a known non-build step)"),
    ("step after cargo clippy: cargo fmt named too", lambda d: move_after(d, "cargo clippy"), "'cargo fmt' (not"),
    ("step after the gate-dependency self-test", lambda d: move_after(d, "gate-dependency self-test"),
     "'gate-dependency self-test' (not"),
    ("a product test moved first", lambda d: d["jobs"][GATES_JOB]["steps"].insert(0, d["jobs"][GATES_JOB]["steps"].pop(
        [s.get("name") for s in d["jobs"][GATES_JOB]["steps"]].index("auth negative test (AC4)"))),
     "'auth negative test (AC4)' (not"),
    ("`cargo --locked build` inserted first", lambda d: d["jobs"][GATES_JOB]["steps"].insert(
        0, {"name": "warm", "run": "cargo --locked build"}), "'warm' (not"),
    ("a `uses:` action inserted first", lambda d: d["jobs"][GATES_JOB]["steps"].insert(
        0, {"uses": "actions-rs/cargo@" + "0" * 40}), "'actions-rs/cargo@"),
    ("an allowlisted step that runs $CARGO", lambda d: [s.__setitem__("run", "$CARGO -q build") for s in
     d["jobs"][GATES_JOB]["steps"] if s.get("name") == "claim-drift gate"], "'claim-drift gate' (runs '$CARGO -q build')"),
    ("an allowlisted step that runs cargo fmt", lambda d: [s.__setitem__("run", "cargo fmt --all --check") for s in
     d["jobs"][GATES_JOB]["steps"] if s.get("name") == "claim-drift gate"], "'claim-drift gate' (runs 'cargo fmt"),
) + tuple(  # #164 r550 follow-up: a build tool called by path, or through a variable, in an allowlisted step.
    (f"an allowlisted step that runs {run!r}", (lambda r: lambda d: [s.__setitem__("run", r) for s in d["jobs"][GATES_JOB]
     ["steps"] if s.get("name") == "claim-drift gate"])(run), f"'claim-drift gate' (runs {run.splitlines()[-1]!r})")
    for run in ("~/.cargo/bin/cargo build --locked", "$HOME/.cargo/bin/cargo build", "\"$HOME/.cargo/bin/cargo\" build",
                "${CARGO_HOME}/bin/cargo build", "./cargo build", "~/.cargo/bin/cargo-clippy", "/usr/bin/make -C crates",
                "make", "rustc build.rs", "~/.cargo/bin/rustc -vV", "$RUSTC -vV", "${MAKE:-make} all",
                "x=1; /home/runner/.cargo/bin/cargo build", "true && ~/.cargo/bin/cargo build",
                "true\n~/.cargo/bin/cargo build", "cargo.exe build")
) + tuple(  # #164 r550 follow-up: a `uses:` on a step that keeps an allowlisted name.
    (f"a `uses:` on the allowlisted step {name!r}", (lambda n, u: lambda d: [s.__setitem__("uses", u) for s in
     d["jobs"][GATES_JOB]["steps"] if str(s.get("name") or s.get("uses")) == n])(name, use), f"{name!r} (uses {use!r}")
    for name, use in (("claim-drift gate", "actions-rs/cargo@" + "0" * 40),
                      ("toolchain", "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0"),
                      ("cargo cache", "Swatinem/rust-cache@" + "1" * 40),
                      ("cargo cache", "actions/checkout@11d5960a326750d5838078e36cf38b85af677262"))
) + (
    ("the checkout step's name kept, another action", lambda d: d["jobs"][GATES_JOB]["steps"][0].__setitem__(
        "name", d["jobs"][GATES_JOB]["steps"][0].pop("uses")) or d["jobs"][GATES_JOB]["steps"][0].__setitem__(
        "uses", "evil/act@" + "0" * 40), "(uses 'evil/act@"),
)
# Look-alikes BUILD_TOOL must not read as a build tool.
for text in ("ls ~/.cargo/bin", "du -sh \"$CARGO_HOME\"", "cmake --version", "scripts/make-x.sh", "echo makefile",
             "cat .cargo/config.toml", "rm -rf target/old-cargo", "x=$CARGO_TARGET_DIR", "echo remake"):
    if BUILD_TOOL.search(text):
        print(f"RED-PROOF SETUP FAIL: BUILD_TOOL reads the look-alike {text!r} as a build tool", file=sys.stderr)
        sys.exit(1)
for label, edit, expect in MUTATIONS:
    mutated = copy.deepcopy(doc)
    edit(mutated)
    _, got = problems(mutated)
    if not any(expect in line for line in got):
        print(f"RED-PROOF SETUP FAIL: the mutation '{label}' was not refused for {expect!r}: {got}",
              file=sys.stderr)
        sys.exit(1)
print(f"RED-PROOF ok: the 'vendor verify' step is extracted by its exact name from {GATES_JOB}, whose "
      f"if/needs/strategy/env are pinned; {len(MUTATIONS)} mutations of ci.yml are each refused")

with open(out_path, "w") as handle:
    handle.write(step["run"])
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
