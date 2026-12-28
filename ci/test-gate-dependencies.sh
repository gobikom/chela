#!/usr/bin/env bash
# No gate may degrade to a pass when a dependency is missing.
#
# Four times now the same lesson, one level deeper each time:
#   1. a gate that cannot fail proves nothing         -> every gate got a self-test
#   2. a gate that never runs proves nothing          -> ci/test-gates-wired.sh
#   3. a gate that no-ops on a missing dep proves     -> this file
#      nothing AND looks green
#   4. a gate DISCOVERED by pattern-matching is only  -> the inverted design below
#      as good as the pattern
#   5. inverting import-shape discovery to PATH-shape  -> recursive enumeration + a
#      discovery is the same bug in a new costume         reverse check from the workflows
#
# ## Why this is inverted
#
# The first version of this file grepped for `import yaml` to decide which gates to test.
# That is an arms race lost by construction, and it did not even take `importlib` to lose
# it: `import glob, yaml` — a comma — already slipped past, so `ci/test-vendor-audit.sh`
# was silently excluded from the check while this script's own output claimed full
# coverage. Partial discovery is more dangerous than none, because the non-vacuity guard
# below catches ZERO discovery, not PARTIAL discovery.
#
# So there is no discovery any more. EVERY gate and self-test runs under the shim and must
# either hard-fail or be named in NO_DEPS_ALLOWLIST. Adding a gate that silently passes now
# requires editing that allowlist — a reviewed change, the same discipline as
# loc-budget.toml. Evasion by import style is impossible because import style is no longer
# consulted.
#
# One exception: on a pull_request whose merge diff touches no gate path, an allowlisted
# script that this same job also runs as its own unconditional step is skipped here and
# reported as `--` (see pr_scope). Push to main and any doubt run everything.
#
# Exit codes: 0 = clean, 1 = a gate degrades to a pass, 2 = this check could not run.
set -euo pipefail
# #164 round 2 (A-I1): python 3.11+ (CI) keeps the cwd and a script's own directory off
# sys.path, so a PR-planted json.py / yaml.py / re.py cannot replace a module the python in
# this file imports. Not -I: -I also drops PYTHONPATH, which the gate-dependency self-test uses to
# simulate a missing PyYAML, and the user site, where a local PyYAML may live.
export PYTHONSAFEPATH=1
cd "$(dirname "$0")/.."
REPO=$(pwd)
# #63: children (and their bare `mktemp -d`) use the same scratch base as this harness,
# so on the goko runner nothing lands in /tmp, where the host cleaner runs.
export TMPDIR="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
SHIM=$(mktemp -d "$TMPDIR/gatedeps.XXXXXX")
TOOL_SHIM=$(mktemp -d "$TMPDIR/gatedeps.XXXXXX")
PROBE_TREE=$(mktemp -d "$TMPDIR/gatedeps.XXXXXX")
LOC_FIXTURE=$(mktemp -d "$TMPDIR/gatedeps.XXXXXX")
# One cleanup, registered once. The previous form reassigned `trap` four times as new
# temporaries appeared, so each new resource depended on every later reassignment being
# remembered — and an early `exit` between two of them leaked whatever had not been added yet.
cleanup() { rm -rf "$SHIM" "$TOOL_SHIM" "$PROBE_TREE" "$LOC_FIXTURE"; }
trap cleanup EXIT

# Third-party Python modules the gates may rely on. Standard library is not shimmed: a
# broken stdlib is not a failure mode we can defend against.
#
# Listed rather than hardcoded to one name so a gate adopting a new module is covered by
# adding it here — and the review below is what catches a gate that quietly adopts one
# without updating this list.
THIRD_PARTY_MODULES="yaml tomllib toml jsonschema requests"

# External (non-Python) tools a gate might shell out to. Simulated by shadowing them with a
# stub that exits 127 like a missing command.
#
# LIMIT, stated because a half-understood control is worse than none: shadowing defeats
# INVOCATION (`jq ...` fails) but not PROBING (`command -v jq` still succeeds, since the
# stub is on PATH). A gate written as `command -v jq >/dev/null || exit 0` therefore still
# slips through. No gate uses these today; this is forward coverage, and closing the probe
# gap needs a PATH jail that is not worth its fragility yet.
EXTERNAL_TOOLS="jq yq"

# Gates that genuinely need no third-party Python module, so passing under the shim is
# correct rather than a silent no-op. Keep this SHORT and justify every entry — an
# unjustified addition is how this check gets hollowed out.
#
#   loc-gate.sh                  pure bash/awk/find
#   vendor-audit.sh              bash + python, nothing YAML-related
#   vendor-blobs-digest.sh       pure bash/sha256sum
#   test-loc-gate.sh             wraps loc-gate.sh
#   test-bench-separation.sh     wraps bench-separation-gate.sh, pure bash + git
#   claim-drift-gate.sh          pure bash + grep over fixed strings
#   test-claim-drift.sh          bash + a python3 string replace, nothing YAML-related
#   test-auth-negative.sh        bash + cargo + jq-free JSON via python3 stdlib; no third-party
#                                module. Landed on main after this allowlist was written
#                                (record one, AC4), so it arrived unclassified and the loop
#                                below reported it as hard-failing on a missing dependency —
#                                which was true only on a host without cargo, and for that
#                                reason instead. See the indeterminate branch below.
#   test-policy-headless-enforcement.sh   bash + cargo + grep only, no python at all. Same
#                                shape as test-auth-negative.sh above (chela#103 M1b).
#   test-gate-rules-guard.sh     wraps gate-rules-guard.sh, pure bash + git (chela#417)
#   test-ci-integrity-guard.sh   pure bash + git, no third-party module (chela#426)
#   test-orchestrate.sh          pure bash, invokes stub-chela-orchestrate.sh (chela#412 P3)
#   stub-chela-orchestrate.sh    pure bash, writes canned JSON — no cargo/python
#   update-loc-baselines.sh      bash + python3 stdlib (re/sys) over loc-gate.sh output; no
#                                third-party module. No-arg run is check-only (exit 3 on
#                                drift, never writes), so running it under the shim here is
#                                side-effect-free (chela#223 / #462). Run from a SYNCED
#                                FIXTURE, not the tree — see LOC_FIXTURE below (chela#635).
#   test-vendored-skills.sh      bash + git + coreutils (sed/wc/tr) only: asserts nothing is
#                                tracked under .claude/ or .codex/ and both stay gitignored
#                                (B2-P0; it ran the vendored gate tests under bun before).
#                                No python, no jq/yq, no network.
#   test-bench-branch-check.sh   wraps bench-branch-check.sh: pure bash + grep/tr over a
#                                scratch tsv, no git, no python, no network (chela#647).
#   test-session-dir.sh          bash + cargo + grep/stat + python3 STANDARD LIBRARY only
#                                (hmac, hashlib, base64, json — to sign the detach case's
#                                end frame). No third-party module, no jq/yq, so it passes
#                                under the shim for the right reason — the same shape as
#                                test-auth-negative.sh above. A missing cargo or python3
#                                exits 2 (harness), never a silent pass (chela#651 P1a).
#   ci-target-dir.sh             pure bash + mkdir: picks the cargo target dir for a gate run
#                                (chela#708). No-arg run outside Actions is its local arm,
#                                which checks CARGO_TARGET_DIR is unset — no module, no tool.
#   test-ci-target-dir.sh        its self-test: bash + env/mktemp/grep, both arms and every
#                                refusal against scratch dirs; no python, no network.
#   test-prepush-fast.sh         bash + git only: --dry-run of tools/prepush-fast.sh in a
#                                scratch repo. No python, no third-party module.
#   test-plan-mode.sh            bash + cargo + python3 STANDARD LIBRARY only (http.server
#                                mock provider, hmac/hashlib/base64/json frame signing,
#                                subprocess). No third-party module, no jq/yq; a missing
#                                cargo or python3 exits 2 (harness) (chela#651 P1d).
#   test-ci-selftest-scope.sh    bash + git + coreutils/awk over scratch repos and ci.yml read
#                                as text; no python, no jq/yq, no network (batch BCI).
#   ci-provision.sh              bash: provisions a GitHub-hosted runner (CI-HOSTED). A no-arg
#                                run outside a hosted runner is its no-op arm — no module, no
#                                tool. (ci/test-runs-on-split.sh is NOT listed: it needs PyYAML
#                                and hard-fails without it.)
#   provision-toolchain.sh       bash + rustup: installs the toolchain pinned by
#                                ci/rust-toolchain.version and exports RUSTUP_TOOLCHAIN; a
#                                no-arg run outside GitHub Actions is its no-op arm — no
#                                third-party module (chela#146).
#   refuse-cargo-config.sh       bash + git (ls-files) + head: refuses a tracked .cargo (#164). A
#                                clean tree passes; no python, no jq/yq, no network. A failing
#                                git is a refusal, tested by CC10 in ci/test-ci-provision.sh.
#   test-release-publish.sh     bash + coreutils over a fake `gh` in a scratch dir; no python, no
#                                network (chela#272). (ci/test-release-workflow.sh needs PyYAML
#                                and hard-fails without it, so it is not listed.)
#   test-ci-provision.sh         its self-test: bash + coreutils (sed, grep, awk) over stubs in
#                                scratch dirs; no python, no network, no sudo.
#   test-ci-test-parts.sh        self-test of the linux-repeat target-kind split (chela#43):
#                                bash + cargo + python3 STANDARD LIBRARY only (json over
#                                `cargo metadata --no-deps` output). No third-party module, no
#                                jq/yq, no network; a missing cargo or python3 exits 2 (harness),
#                                never a silent pass — the same shape as test-session-dir.sh.
NO_DEPS_ALLOWLIST="
scripts/loc-gate.sh
scripts/vendor-audit.sh
scripts/vendor-blobs-digest.sh
ci/test-loc-gate.sh
ci/test-bench-separation.sh
scripts/claim-drift-gate.sh
ci/test-claim-drift.sh
ci/test-auth-negative.sh
ci/test-policy-headless-enforcement.sh
ci/test-gate-rules-guard.sh
ci/test-ci-integrity-guard.sh
ci/test-orchestrate.sh
ci/stub-chela-orchestrate.sh
ci/update-loc-baselines.sh
ci/test-vendored-skills.sh
ci/test-bench-branch-check.sh
ci/test-session-dir.sh
scripts/ci-target-dir.sh
ci/test-ci-target-dir.sh
ci/test-plan-mode.sh
ci/test-prepush-fast.sh
scripts/repro-busy-paste.sh
ci/test-ci-selftest-scope.sh
scripts/ci-provision.sh
ci/test-ci-provision.sh
ci/provision-toolchain.sh
ci/refuse-cargo-config.sh
ci/test-release-publish.sh
ci/test-ci-test-parts.sh
"
# chela#876 PR-A: repro-busy-paste.sh is a repro TOOL, not a gate — it exits 0 by
# design when any prerequisite (CHELA_REPRO=1 opt-in, tmux, a built CHELA_BIN) is
# missing, which covers the CI case AND any host that has not opted into a live
# model run. Pure bash, no third-party module.

# Gates that cannot be dependency-tested by invocation because they REQUIRE arguments, so
# they exit non-zero for that reason alone. Counting those as "hard-fails on a missing
# dependency" would inflate coverage with a result the shim never influenced — the same
# overclaiming this file exists to stamp out. Every entry below is pure bash and touches no
# third-party module, so there is nothing to test.
#
#   bench-separation-gate.sh  needs <base-ref> <head-ref>; pure bash + git
#   gate-rules-guard.sh       needs <base-ref> <head-ref>; pure bash + git (chela#417)
#   bench-branch-check.sh     needs <files.tsv> <count> <branch>; pure bash + grep/tr (chela#647)
#   ci-fetch-upstreams.sh     fetches the vendored upstream pins over the network into
#                             $HOME/repos/agents (CI only): a probe run would touch the network
#                             and the caller's home; exercised by the ci.yml step itself and
#                             the vendor-audit REQUIRE test in ci/test-vendor-audit.sh
#   ci-test.sh                runs the workspace tests (cargo test / nextest): invoking it
#                             would run the whole suite, not probe a dependency; exercised by
#                             ci/test-ci-provision.sh (P15-P17)
#   ci-selftest-scope.sh      needs a command (no-arg run is a usage error, exit 2); bash + git
#                             + coreutils/awk; exercised by ci/test-ci-selftest-scope.sh (batch BCI)
#   ci-test-parts.sh          needs a command (no-arg run is a usage error, exit 2); bash + cargo
#                             + python3 stdlib, no third-party module; exercised by
#                             ci/test-ci-test-parts.sh (chela#43)
NOT_DEPENDENCY_TESTABLE="
scripts/ci-fetch-upstreams.sh
scripts/ci-selftest-scope.sh
scripts/ci-test-parts.sh
scripts/ci-test.sh
scripts/bench-separation-gate.sh
scripts/gate-rules-guard.sh
scripts/bench-branch-check.sh
"

for module in $THIRD_PARTY_MODULES; do
  printf 'raise ImportError("simulated missing dependency: %s")\n' "$module" \
    > "$SHIM/$module.py"
done

for tool in $EXTERNAL_TOOLS; do
  printf '#!/bin/sh\necho "%s: command not found" >&2\nexit 127\n' "$tool" > "$TOOL_SHIM/$tool"
  chmod +x "$TOOL_SHIM/$tool"
done

allowlisted() { grep -qxF "$1" <<<"$NO_DEPS_ALLOWLIST"; }
not_testable() { grep -qxF "$1" <<<"$NOT_DEPENDENCY_TESTABLE"; }

checked=0
hard_failed=0
allowed=0
skipped=0
failures=0

# Enumerate RECURSIVELY. `ls scripts/*.sh ci/*.sh` is non-recursive, so a real gate at
# ci/lib/sneaky-gate.sh — wired into ci.yml as a step — was never tested while both
# harnesses printed unqualified full coverage. That was import-shape discovery replaced by
# path-shape discovery: the same bug wearing a different costume (review R4-4).
#
# Taking a root argument so the recursion can be TESTED. It was not: reverting this to a flat
# glob left the harness printing full coverage, because the nested gate that would expose the
# regression only ever existed in the review that found it (review T2).
#
# -L, because recursion was not enough. `find` does not descend a symlinked DIRECTORY without
# it, and the search roots here are scripts/ and ci/ rather than the whole repository — so a
# gate whose real home is elsewhere in the tree, reachable as ci/lib/sneaky-gate.sh through a
# link, was runnable by CI and never dependency-tested, while this harness printed full
# coverage (PR #47 review). `-type f` still matches, because -L stats the target.
#
# find -L reports a filesystem loop on stderr and exits non-zero rather than looping forever,
# so a cycle surfaces through the caller's error branch instead of hanging CI.
enumerate_scripts() { (cd "$1" && find -L scripts ci -name '*.sh' -type f | sort); }

# Following links means they can also leave the repository, and a *.sh out there is not this
# project's gate to test. Reported and refused, never dropped: CI would still run whatever a
# workflow names under scripts/ or ci/, so "invocable but unexaminable" is exactly the state
# this harness exists to surface.
confinement_escapes() {
  local root=$1 script real escapes=""
  while IFS= read -r script; do
    [ -n "$script" ] || continue
    real=$(readlink -f "$root/$script") || { escapes="$escapes$script (unresolvable)"$'\n'; continue; }
    case "$real" in
      "$(readlink -f "$root")"/*) ;;
      *) escapes="$escapes$script -> $real"$'\n' ;;
    esac
  done <<<"$2"
  printf '%s' "$escapes"
}

# T2. Plant the nested gate this enumeration is supposed to reach. In a temp tree, never in
# the repository: a probe that creates and deletes paths inside the working tree has already
# cost this project real files, and "I only delete what I made" stops being true the moment
# an `rm -rf` takes a parent.
mkdir -p "$PROBE_TREE/scripts/deep" "$PROBE_TREE/ci/lib" "$PROBE_TREE/elsewhere/linked-lib"
: > "$PROBE_TREE/scripts/top-gate.sh"
: > "$PROBE_TREE/scripts/deep/buried-gate.sh"
: > "$PROBE_TREE/ci/lib/sneaky-gate.sh"
# A gate whose real home is OUTSIDE scripts/ and ci/, reachable only through a symlinked
# directory — invocable by CI as ci/lib/linked/…, and invisible without -L.
: > "$PROBE_TREE/elsewhere/linked-lib/behind-a-symlink-gate.sh"
ln -s "$PROBE_TREE/elsewhere/linked-lib" "$PROBE_TREE/ci/lib/linked"
DISCOVERY_WANT=$(printf '%s\n' \
  ci/lib/linked/behind-a-symlink-gate.sh ci/lib/sneaky-gate.sh \
  scripts/deep/buried-gate.sh scripts/top-gate.sh)
DISCOVERY_GOT=$(enumerate_scripts "$PROBE_TREE") || {
  echo "GATE-DEPS FAILED: enumerating the probe tree failed (a filesystem loop, or a"
  echo "  path find could not read). Enumeration must not be assumed to have succeeded."
  exit 2
}
if [ "$DISCOVERY_GOT" != "$DISCOVERY_WANT" ]; then
  echo "GATE-DEPS FAILED: enumeration does not reach every gate."
  echo "  planted:"; printf '    %s\n' $DISCOVERY_WANT
  echo "  found:";   printf '    %s\n' $DISCOVERY_GOT
  echo "  A gate in a subdirectory, or behind a symlinked directory, would go untested"
  echo "  while this harness printed full coverage — which is what a flat glob did to"
  echo "  ci/lib/sneaky-gate.sh, and what find without -L did to a gate whose real home"
  echo "  is outside scripts/ and ci/."
  exit 2
fi

ALL_SCRIPTS=$(enumerate_scripts "$REPO") || {
  echo "GATE-DEPS FAILED: enumerating scripts/ and ci/ failed (a filesystem loop, or a path"
  echo "  find could not read). A partial listing here would understate what needs testing."
  exit 2
}

ESCAPES=$(confinement_escapes "$REPO" "$ALL_SCRIPTS")
if [ -n "$ESCAPES" ]; then
  echo "GATE-DEPS FAILED: symlinked script(s) under scripts/ or ci/ leave the repository:"
  printf '    %s\n' $ESCAPES
  echo "  CI would run these, and they are not this project's code to dependency-test."
  exit 2
fi

# The allowlists are declared sets, so they are checked against the tree rather than trusted.
# An entry naming a script that no longer exists is a standing exemption nobody is watching:
# it protects nothing today and starts applying again the day a file takes that path. Renames
# are exactly when this rots, and a rename is exactly when nobody re-reads this file.
STALE_ENTRIES=""
for entry in $NO_DEPS_ALLOWLIST $NOT_DEPENDENCY_TESTABLE; do
  grep -qxF "$entry" <<<"$ALL_SCRIPTS" || STALE_ENTRIES="$STALE_ENTRIES$entry"$'\n'
done
if [ -n "$STALE_ENTRIES" ]; then
  echo "GATE-DEPS FAILED: allowlist entr(ies) name scripts that do not exist:"
  printf '    %s\n' $STALE_ENTRIES
  echo "  Remove the entry, or fix the path it was meant to cover."
  exit 2
fi

# ...and cross-check from the other direction, which is what closes it by construction
# rather than by a wider pattern: whatever a workflow actually INVOKES must have been
# exercised here. A gate that enumeration misses but CI runs is exactly the dangerous case.
#
# Takes a root so the S2 behaviour can be TESTED against a deliberately broken workflow,
# rather than only asserted in this comment. The real tree parses, so nothing here would
# ever exercise the failure path on its own.
reverse_check() { (cd "$1" && python3 - <<'PY'
import glob
import os
import re
import sys

try:
    import yaml
except ImportError:
    print("__PYYAML_MISSING__")
    sys.exit(0)

workflows = sorted(
    glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml")
)

# Drive the check from the DECLARED set — every workflow discovered — and fail on a
# declared-but-unreadable one. Swallowing the parse error made a script invoked from a broken
# workflow invisible to BOTH directions of this check at once: the forward pass never sees it
# if enumeration also misses it, and the reverse pass that exists to catch precisely that
# case had just discarded the only evidence. The harness then printed full coverage over the
# workflows it happened to be able to read (review S2).
unreadable = []
invoked = set()
for path in workflows:
    try:
        with open(path) as handle:
            doc = yaml.safe_load(handle)
    except (OSError, yaml.YAMLError) as error:
        unreadable.append(f"{path}: {type(error).__name__}: {error}")
        continue
    if not isinstance(doc, dict):
        continue
    for job in (doc.get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        for step in (job.get("steps") or []):
            if not isinstance(step, dict) or not step.get("run"):
                continue
            for line in step["run"].splitlines():
                if line.lstrip().startswith("#"):
                    continue
                for token in re.split(r"[\s;|&()]+", line):
                    token = token.strip("\"'").lstrip("./")
                    if token.endswith(".sh") and os.path.isfile(token):
                        invoked.add(token)

if unreadable:
    print("__UNPARSEABLE__")
    for detail in unreadable:
        print(detail)
    sys.exit(0)

print(f"__WORKFLOWS__ {len(workflows)}")
for path in sorted(invoked):
    print(path)
PY
); }

# S2. Prove the reverse check REFUSES an unparseable workflow instead of skipping it. The
# swallowed `except (OSError, yaml.YAMLError): continue` was invisible on a healthy tree —
# every run parsed cleanly, so the branch that mattered never executed and the harness
# reported full coverage either way.
mkdir -p "$PROBE_TREE/.github/workflows"
cat > "$PROBE_TREE/.github/workflows/broken.yml" <<'YAML'
name: broken
jobs:
  check:
   steps:
    - run: "unterminated
YAML
PROBE_REVERSE=$(reverse_check "$PROBE_TREE")
case "$PROBE_REVERSE" in
  __UNPARSEABLE__*) : ;;
  *)
    echo "GATE-DEPS FAILED: the reverse check did not report an unparseable workflow."
    echo "  It returned: ${PROBE_REVERSE%%$'\n'*}"
    echo "  A workflow it cannot read is a workflow whose invocations it cannot see, and"
    echo "  treating that as an empty workflow is how full coverage gets printed over a"
    echo "  script CI runs and nothing here ever examined."
    exit 2
    ;;
esac
rm -rf "$PROBE_TREE/.github"

INVOKED_SCRIPTS=$(reverse_check "$REPO")

# PR scoping. Allowlisted scripts re-run here under the shim only to confirm they need no
# third-party module. On a PR whose diff touches no gate-bearing path, for a script that the
# CI job running this harness also runs as its own unconditional step, that repeat tells us
# nothing new (~6 of ~7.5 min).
#
# Invariant: every push to main, every run outside Actions, and every PR touching a
# gate-bearing path (or whose diff cannot be computed) still runs EVERY script under the
# shim. Any uncertainty is FULL. A skip is reported as `--` and counted apart from `allowed`;
# it is never evidence that the script passed.
#
# Gate-bearing = where gate CODE lives: the scripts, the workflows that run them, the agent
# roots .claude/ and .codex/ (no tree is tracked since B2-P0, so a PR adding one stays
# gate-bearing), the vendored tree, the lockfile and budgets they read, and the cargo
# build configuration (.cargo/, rust-toolchain*, clippy/rustfmt config). Data that
# allowlisted scripts merely read (crates/, docs/, bench/, CLAUDE.md, README.md, the root
# Cargo.toml) is deliberately outside it: which modules and tools a script needs is fixed by
# its code, and the script's own CI step still checks that data on the real runner.
# Accepted residual: if crate code driven by a cargo-running allowlisted script starts
# shelling out to a new tool, that script's own step catches it on the real runner, not this
# shim repeat.
GATE_PATH_RE='^(scripts|ci|tools|\.github|\.githooks|\.claude|\.codex|\.cargo|vendor|loc-budget\.d|patches\.d)/|^(Cargo\.lock|loc-budget\.toml|PATCHES\.md|\.?clippy\.toml|\.?rustfmt\.toml)$|^rust-toolchain'
SCOPE_DIFF="$PROBE_TREE/scope-diff"
SCOPE_ERR="$PROBE_TREE/scope-err"   # git stderr of the last fetch/diff, for the scope note

# Prints `SCOPED` or `FULL <reason>`. Reads GITHUB_ACTIONS and GITHUB_EVENT_NAME, which the
# runner sets and a PR cannot change.
pr_scope() {
  local repo=$1 parents sha path
  : >"$SCOPE_ERR"
  [ "${GITHUB_ACTIONS:-}" = true ] || { echo "FULL not-actions"; return; }
  [ "${GITHUB_EVENT_NAME:-}" = pull_request ] || { echo "FULL event=${GITHUB_EVENT_NAME:-unset}"; return; }
  # Parents are read from the raw commit object: a shallow checkout (the Actions default)
  # hides them from rev-list, which would make every real PR look like not-a-merge.
  parents=$(git -C "$repo" cat-file commit HEAD 2>/dev/null \
    | awk '/^$/ {exit} /^parent / {n++} END {print n+0}') || parents=""
  [ "$parents" = 2 ] || { echo "FULL not-a-merge parents=${parents:-unknown}"; return; }
  # A shallow checkout lacks HEAD^1: deepen by SHA. The outcome is judged only by the one
  # check after this block, so every way it can fail (no SHA, no network, an origin without
  # the parent) reaches the same FULL branch.
  if ! git -C "$repo" cat-file -e 'HEAD^1^{commit}' 2>/dev/null; then
    sha=$(git -C "$repo" rev-parse HEAD 2>/dev/null) \
      && git -C "$repo" fetch --no-tags --quiet --depth=2 origin "$sha" >/dev/null 2>"$SCOPE_ERR" \
      || true
  fi
  git -C "$repo" cat-file -e 'HEAD^1^{commit}' 2>/dev/null || { echo "FULL fetch"; return; }
  # -z: no path is C-quoted (a quoted name starts with `"` and would match no prefix).
  # --no-renames: a rename lists its source too, so moving a file OUT of a gate path counts.
  git -C "$repo" -c core.quotePath=false diff -z --no-renames --name-only HEAD^1 HEAD \
    >"$SCOPE_DIFF" 2>"$SCOPE_ERR" || { echo "FULL diff-failed"; return; }
  [ -s "$SCOPE_DIFF" ] || { echo "FULL diff-empty"; return; }
  while IFS= read -r -d '' path; do
    case "$path" in *[[:cntrl:]]*) echo "FULL control-char-path"; return ;; esac
    if [[ $path =~ $GATE_PATH_RE ]]; then echo "FULL gate-path $path"; return; fi
  done <"$SCOPE_DIFF"
  echo SCOPED
}

# own_step_scripts <root>: the scripts the CI job that runs THIS harness also runs as their
# own step, so a skip here still leaves them a run in the same job on the same runner.
# Counted only when the step has no `if:`, `continue-on-error`, `working-directory`, `shell`
# or `env`, and its `run:` is one
# command line that starts with the script (optionally after `bash`/`sh`), with no `|`, `;`
# or `&`. A script a workflow merely mentions (`echo`, `shellcheck`), runs conditionally,
# runs in another job or workflow, or runs behind `|| true` is not counted. Prints
# `__OWNSTEP__ ok` then the paths, or one `__OWNSTEP__ <reason>` line and nothing else.
# Batch BCI: a step behind scripts/ci-selftest-scope.sh resolves to that wrapper, so the
# self-tests it wraps are not listed here and are never skipped by this harness. The wrapper
# runs this harness on a PR when the diff matches GATE_PATH_RE (the two regexes are asserted
# identical by ci/test-ci-selftest-scope.sh), so pr_scope is then FULL, or when it matches the
# wrapper's .gitmodules/.gitattributes rule, where a SCOPED skip of own-step scripts stays safe.
own_step_scripts() { (cd "$1" && python3 - <<'PY'
import glob
import os
import shlex
import sys

try:
    import yaml
except ImportError:
    print("__OWNSTEP__ no-yaml")
    sys.exit(0)

HARNESS = "ci/test-gate-dependencies.sh"
try:
    jobs = []
    for path in sorted(glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml")):
        with open(path) as handle:
            doc = yaml.safe_load(handle)
        if not isinstance(doc, dict):
            continue
        for job in (doc.get("jobs") or {}).values():
            if not isinstance(job, dict):
                continue
            steps = [s for s in (job.get("steps") or []) if isinstance(s, dict)]
            if any(HARNESS in str(s.get("run") or "") for s in steps):
                jobs.append(steps)
    if len(jobs) != 1:
        print(f"__OWNSTEP__ harness-jobs={len(jobs)}")
        sys.exit(0)
    found = set()
    for step in jobs[0]:
        run = step.get("run")
        if not isinstance(run, str) or HARNESS in run:
            continue
        if any(k in step for k in ("if", "continue-on-error", "working-directory", "shell", "env")):
            continue
        lines = [l.strip() for l in run.splitlines() if l.strip() and not l.strip().startswith("#")]
        if len(lines) != 1 or any(c in lines[0] for c in "|;&"):
            continue
        words = shlex.split(lines[0])
        if words and words[0] in ("bash", "sh"):
            words = words[1:]
        if not words:
            continue
        script = words[0][2:] if words[0].startswith("./") else words[0]
        if script.endswith(".sh") and os.path.isfile(script):
            found.add(script)
except Exception as error:  # any doubt: no skip set at all
    print(f"__OWNSTEP__ error {type(error).__name__}")
    sys.exit(0)
print("__OWNSTEP__ ok")
for script in sorted(found):
    print(script)
PY
); }

# skip_set <scope> <own-step listing>: the scripts that may be skipped. Empty unless the
# scope is exactly SCOPED and the listing is a real `__OWNSTEP__ ok` listing (B6); only
# ALLOWLISTED names in it are returned, so a non-allowlisted gate is never skipped whatever
# the listing says (B7: a script with no own step is never in it).
skip_set() {
  local script
  [ "$1" = SCOPED ] || return 0
  [ "${2%%$'\n'*}" = "__OWNSTEP__ ok" ] || return 0
  case "$2" in *$'\n'*) ;; *) return 0 ;; esac
  while IFS= read -r script; do
    [ -n "$script" ] && allowlisted "$script" && printf '%s\n' "$script"
  done <<<"${2#*$'\n'}"
  return 0
}

# Scope self-test: one fixture per boundary case, in a scratch repo (never the tree). Each
# FULL branch of pr_scope must be reachable by a case that fails if the branch is removed.
scope_g() { local d=$1; shift; git -C "$d" -c user.name=t -c user.email=t@t -c commit.gpgsign=false "$@"; }
scope_repo() {  # $1 = dir, $2 = path the branch touches ("" = single-parent history)
  local d=$1
  mkdir -p "$d" && git -C "$d" init -q && git -C "$d" symbolic-ref HEAD refs/heads/main
  : > "$d/base" && scope_g "$d" add base && scope_g "$d" commit -q -m base
  if [ -z "$2" ]; then echo y > "$d/other" && scope_g "$d" add other && scope_g "$d" commit -q -m second; fi
  if [ -n "$2" ]; then
    scope_g "$d" checkout -q -b br
    mkdir -p "$d/$(dirname "$2")" && echo x > "$d/$2" && scope_g "$d" add -- "$2" && scope_g "$d" commit -q -m branch
    scope_g "$d" checkout -q main
    echo y > "$d/other" && scope_g "$d" add other && scope_g "$d" commit -q -m main2
    scope_g "$d" merge -q --no-ff -m merge br
  fi
}
scope_case() {  # $1 = case id, $2 = dir, $3 = event ("" = unset), $4 = expected prefix, $5 = GITHUB_ACTIONS (default true)
  local got
  got=$(export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
        if [ -n "$3" ]; then export GITHUB_EVENT_NAME=$3; else unset GITHUB_EVENT_NAME; fi
        if [ -n "${5-true}" ]; then export GITHUB_ACTIONS=${5-true}; else unset GITHUB_ACTIONS; fi
        pr_scope "$2")
  # One line only: a function that prints FULL and then keeps going and prints SCOPED has
  # not failed closed, whatever its first word says.
  case "$got" in
    *$'\n'*) echo "GATE-DEPS FAILED: pr_scope case $1 printed more than one verdict:"
             printf '    %s\n' "$got"; exit 2 ;;
    "$4"*) echo "GATE-DEPS ok:   pr_scope case $1 -> $got" ;;
    *) echo "GATE-DEPS FAILED: pr_scope case $1 expected $4 got ${got:-nothing}"
       echo "  pr_scope must fail closed: any case it cannot prove SCOPED has to run every script."
       exit 2 ;;
  esac
}
SCOPE_ROOT="$PROBE_TREE/scope"
scope_repo "$SCOPE_ROOT/crates" crates/x/src/lib.rs
scope_repo "$SCOPE_ROOT/single" ""
scope_case B1 "$SCOPE_ROOT/crates" push FULL
scope_case B3 "$SCOPE_ROOT/crates" pull_request SCOPED
# B2: every gate-path alternative gives FULL, and look-alikes outside them stay SCOPED, so a
# dropped prefix or a widened anchor fails here (not only `ci/`).
n=0
for p in ci/a.sh scripts/a.sh tools/a.sh .github/workflows/a.yml .githooks/a .claude/a .codex/a \
         vendor/a Cargo.lock loc-budget.toml loc-budget.d/a.toml patches.d/a.md PATCHES.md .cargo/config.toml rust-toolchain.toml \
         clippy.toml .rustfmt.toml 'ci/a"b.sh' "scripts/$(printf '\303\251').sh"; do
  n=$((n + 1)); scope_repo "$SCOPE_ROOT/gate$n" "$p"
  scope_case "B2[$p]" "$SCOPE_ROOT/gate$n" pull_request "FULL gate-path $p"
done
for p in Cargo.toml docs/PATCHES.md crates/a/ci/x.sh ciX/a docs/Cargo.lock docs/rust-toolchain.toml \
         crates/a/clippy.toml PATCHES.md.orig patches.dx/a.md docs/patches.d/a.md; do
  n=$((n + 1)); scope_repo "$SCOPE_ROOT/gate$n" "$p"
  scope_case "B3[$p]" "$SCOPE_ROOT/gate$n" pull_request SCOPED
done
# B2-rename: a gate file moved OUT of a gate path still counts (rename detection would list
# only the destination).
d="$SCOPE_ROOT/rename"; mkdir -p "$d/ci" && git -C "$d" init -q && git -C "$d" symbolic-ref HEAD refs/heads/main
seq 1 50 > "$d/ci/moved.sh" && : > "$d/base" && scope_g "$d" add -A && scope_g "$d" commit -q -m base
scope_g "$d" checkout -q -b br && mkdir -p "$d/docs" && scope_g "$d" mv ci/moved.sh docs/moved.sh \
  && scope_g "$d" commit -q -m mv && scope_g "$d" checkout -q main && echo y > "$d/other" \
  && scope_g "$d" add other && scope_g "$d" commit -q -m main2 && scope_g "$d" merge -q --no-ff -m merge br \
  || { echo "GATE-DEPS FAILED: could not build the B2-rename fixture"; exit 2; }
scope_case B2-rename "$d" pull_request "FULL gate-path ci/moved.sh"
# B2-cntrl: a path with a control character fails closed whatever directory it is in.
scope_repo "$SCOPE_ROOT/cntrl" "docs/a$(printf '\t')b"
scope_case B2-cntrl "$SCOPE_ROOT/cntrl" pull_request "FULL control-char-path"
# B4: HEAD is a 2-parent merge whose parents are absent (shallow) and origin is unreachable.
(export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
 git clone -q --depth=1 "file://$SCOPE_ROOT/crates" "$SCOPE_ROOT/shallow" 2>/dev/null
 git -C "$SCOPE_ROOT/shallow" remote set-url origin "$SCOPE_ROOT/does-not-exist") \
  || { echo "GATE-DEPS FAILED: could not build the B4 shallow fixture"; exit 2; }
scope_case B4 "$SCOPE_ROOT/shallow" pull_request "FULL fetch"
scope_case B5 "$SCOPE_ROOT/crates" "" FULL
scope_case B5-local "$SCOPE_ROOT/crates" pull_request "FULL not-actions" ""
scope_case B9 "$SCOPE_ROOT/single" pull_request "FULL not-a-merge parents=1"
# B9-octopus: three parents is not the merge GitHub makes either.
d="$SCOPE_ROOT/octopus"; mkdir -p "$d" && git -C "$d" init -q && git -C "$d" symbolic-ref HEAD refs/heads/main
: > "$d/base" && scope_g "$d" add base && scope_g "$d" commit -q -m base \
  && scope_g "$d" checkout -q -b b1 && echo 1 > "$d/f1" && scope_g "$d" add f1 && scope_g "$d" commit -q -m b1 \
  && scope_g "$d" checkout -q main && scope_g "$d" checkout -q -b b2 && echo 2 > "$d/f2" && scope_g "$d" add f2 \
  && scope_g "$d" commit -q -m b2 && scope_g "$d" checkout -q main && scope_g "$d" merge -q --no-ff -m m b1 b2 \
  || { echo "GATE-DEPS FAILED: could not build the B9-octopus fixture"; exit 2; }
scope_case B9-octopus "$d" pull_request "FULL not-a-merge parents=3"
# B10-empty: a merge whose tree equals parent 1 (`-s ours`) has an empty diff: nothing proved.
d="$SCOPE_ROOT/empty"; scope_repo "$d" crates/x/src/lib.rs
scope_g "$d" reset -q --hard HEAD^1 && scope_g "$d" merge -q --no-ff -s ours -m ours br \
  || { echo "GATE-DEPS FAILED: could not build the B10-empty fixture"; exit 2; }
scope_case B10-empty "$d" pull_request "FULL diff-empty"
# B10-diff: the parent commit is present but its tree object is not, so the diff itself fails.
d="$SCOPE_ROOT/difffail"; scope_repo "$d" crates/x/src/lib.rs
t=$(git -C "$d" rev-parse 'HEAD^1^{tree}') && [ -f "$d/.git/objects/${t:0:2}/${t:2}" ] \
  && chmod u+w "$d/.git/objects/${t:0:2}/${t:2}" && rm -f "$d/.git/objects/${t:0:2}/${t:2}" \
  || { echo "GATE-DEPS FAILED: could not build the B10-diff fixture"; exit 2; }
scope_case B10-diff "$d" pull_request "FULL diff-failed"
# Happy path of a real Actions checkout: shallow, parents deepened by SHA from origin.
(export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
 git clone -q --depth=1 "file://$SCOPE_ROOT/crates" "$SCOPE_ROOT/shallow-ok" 2>/dev/null) \
  || { echo "GATE-DEPS FAILED: could not build the shallow-checkout fixture"; exit 2; }
scope_case B3-shallow "$SCOPE_ROOT/shallow-ok" pull_request SCOPED

# B6 / B7: the skip set is empty for any sentinel listing or non-SCOPED scope, and holds only
# allowlisted names from a real own-step listing. ci/test-plan-mode.sh is allowlisted;
# ci/not-allowlisted-probe.sh is not, and must never be skipped.
SKIP_PROBE=$(printf '__OWNSTEP__ ok\nci/test-plan-mode.sh\nci/not-allowlisted-probe.sh')
for bad in "__OWNSTEP__ no-yaml" "__OWNSTEP__ harness-jobs=0" "__OWNSTEP__ error"$'\n'"ci/test-plan-mode.sh" \
           "__OWNSTEP__ ok" "__WORKFLOWS__ 2"$'\n'"ci/test-plan-mode.sh" ""; do
  if [ -n "$(skip_set SCOPED "$bad")" ]; then
    echo "GATE-DEPS FAILED: skip_set case B6 returned scripts for the listing '${bad%%$'\n'*}'."
    echo "  With no valid own-step listing nothing may be skipped."
    exit 2
  fi
done
for scope in "FULL gate-path ci/x" "SCOPED " "FULL"; do
  if [ -n "$(skip_set "$scope" "$SKIP_PROBE")" ]; then
    echo "GATE-DEPS FAILED: skip_set returned scripts for the scope '$scope'"; exit 2
  fi
done
if [ "$(skip_set SCOPED "$SKIP_PROBE")" != ci/test-plan-mode.sh ]; then
  echo "GATE-DEPS FAILED: skip_set case B7 must return only allowlisted scripts from the"
  echo "  listing; a non-allowlisted gate is never skipped."
  exit 2
fi
# B8: own_step_scripts counts only an unconditional, single-command own step in the job that
# runs this harness. Built in a scratch tree with its own workflow.
OWN="$PROBE_TREE/own"
mkdir -p "$OWN/.github/workflows" "$OWN/ci" "$OWN/scripts"
for s in ci/test-gate-dependencies.sh scripts/ci-selftest-scope.sh ci/a.sh ci/b.sh ci/c.sh ci/d.sh ci/e.sh \
         ci/f.sh ci/g.sh ci/h.sh ci/i.sh ci/j.sh ci/k.sh ci/l.sh; do : > "$OWN/$s"; done
cat > "$OWN/.github/workflows/ci.yml" <<'YML'
on: [pull_request]
jobs:
  check:
    if: github.event_name != 'x'
    steps:
      - run: bash scripts/ci-selftest-scope.sh ci/test-gate-dependencies.sh
      - run: ci/a.sh
      - run: bash ./ci/b.sh --flag
      - run: echo ci/c.sh
      - if: always()
        run: ci/d.sh
      - continue-on-error: true
        run: ci/e.sh
      - working-directory: sub
        run: ci/j.sh
      - env:
          MODE: x
        run: ci/k.sh
      - shell: sh
        run: ci/l.sh
      - run: ci/f.sh || true
      - run: |
          ci/g.sh
          ci/h.sh
  other:
    steps:
      - run: ci/i.sh
YML
OWN_GOT=$(own_step_scripts "$OWN")
if [ "$OWN_GOT" != "$(printf '__OWNSTEP__ ok\nci/a.sh\nci/b.sh')" ]; then
  echo "GATE-DEPS FAILED: own_step_scripts case B8 must list exactly ci/a.sh and ci/b.sh; got:"
  printf '    %s\n' "$OWN_GOT"
  exit 2
fi
printf 'on: [pull_request]\njobs:\n  x:\n    steps:\n      - run: ci/a.sh\n' > "$OWN/.github/workflows/ci.yml"
case "$(own_step_scripts "$OWN")" in
  "__OWNSTEP__ harness-jobs=0") ;;
  *) echo "GATE-DEPS FAILED: own_step_scripts case B8 must refuse a tree where no job runs the harness"; exit 2 ;;
esac
echo "GATE-DEPS ok:   skip_set and own_step_scripts cases B6, B7, B8"

SCOPE=$(pr_scope "$REPO")
echo "GATE-DEPS scope: $SCOPE"
case "$SCOPE" in
  "FULL fetch"|"FULL diff-failed")
    [ -s "$SCOPE_ERR" ] && echo "GATE-DEPS scope-note: $(head -n 1 "$SCOPE_ERR")" ;;
esac
OWN_STEP=$(own_step_scripts "$REPO")
echo "GATE-DEPS own-step listing: ${OWN_STEP%%$'\n'*}"
SKIP_SET=$(skip_set "$SCOPE" "$OWN_STEP")
pr_skipped=0

# chela#635. ci/update-loc-baselines.sh reports on DATA as well as code: with no argument it
# exits 3 when the tree's [test_loc_baseline] pins have drifted from the real test LOC. Run
# against the tree, that made this harness's verdict depend on the tree's baseline state —
# drift read here as "allowlisted as dependency-free but exits non-zero … its environment is
# incomplete", a dependency failure that was not one, while the drift step itself (advisory)
# passed. So the script's dependency behaviour is tested where the data cannot drift: a
# minimal tree holding the REAL scripts (copied byte for byte, so it is the code under test)
# over one synthetic crate whose baseline is derived from the real counter, then proven in
# sync, and proven able to see drift. Every non-zero exit from it under the shim is then a
# dependency or environment finding again, with no exception carved out for exit 3; drift in
# the tree is the drift step's to name, not this harness's.
LOC_SYNCED_SCRIPT=ci/update-loc-baselines.sh
mkdir -p "$LOC_FIXTURE/scripts" "$LOC_FIXTURE/ci" "$LOC_FIXTURE/crates/probe/src"
for f in scripts/loc-gate.sh scripts/loc-count.py ci/update-loc-baselines.sh ci/test-loc-gate.sh; do
  cp -p "$REPO/$f" "$LOC_FIXTURE/$f"
done
cat > "$LOC_FIXTURE/crates/probe/src/lib.rs" <<'RS'
pub fn probe() -> u32 {
    1
}

#[cfg(test)]
mod tests {
    #[test]
    fn probe() {
        assert_eq!(super::probe(), 1);
    }
}
RS
loc_fixture_budget() {  # $1 = test-LOC baseline for the probe crate
  printf '[budgets]\nprobe = 1000\n\n[test_loc_baseline]\nprobe = %s\n' "$1" \
    > "$LOC_FIXTURE/loc-budget.toml"
}
loc_fixture_budget 0
LOC_FIXTURE_TEST=$("$LOC_FIXTURE/scripts/loc-gate.sh" 2>&1 \
  | sed -n 's/^LOC-GATE ok: *probe = [0-9]* \/ [0-9]* (excluded \([0-9][0-9]*\) test LOC.*/\1/p') || true
if [ -z "$LOC_FIXTURE_TEST" ] || [ "$LOC_FIXTURE_TEST" -eq 0 ]; then
  echo "GATE-DEPS FAILED: could not derive the synced fixture's test LOC from scripts/loc-gate.sh"
  echo "  (got '${LOC_FIXTURE_TEST}'). Without it $LOC_SYNCED_SCRIPT cannot be run where its"
  echo "  result depends only on its code, so its dependency behaviour cannot be tested."
  exit 2
fi
# Sensitivity first: one line of drift must read as drift (exit 3), or "in sync" below means
# nothing.
loc_fixture_budget $((LOC_FIXTURE_TEST + 1))
loc_ec=0; "$LOC_FIXTURE/$LOC_SYNCED_SCRIPT" > /dev/null 2>&1 || loc_ec=$?
if [ "$loc_ec" -ne 3 ]; then
  echo "GATE-DEPS FAILED: $LOC_SYNCED_SCRIPT exits $loc_ec on a fixture with planted drift,"
  echo "  expected 3. The synced fixture cannot be shown to be synced by a check that does not"
  echo "  see drift."
  exit 2
fi
loc_fixture_budget "$LOC_FIXTURE_TEST"
loc_ec=0; loc_out=$("$LOC_FIXTURE/$LOC_SYNCED_SCRIPT" 2>&1) || loc_ec=$?
if [ "$loc_ec" -ne 0 ]; then
  echo "GATE-DEPS FAILED: the synced fixture for $LOC_SYNCED_SCRIPT is not in sync"
  echo "  (exit $loc_ec with every dependency present). This is a harness problem, not drift"
  echo "  in the tree — the tree's loc-budget.toml is never read here."
  printf '%s\n' "$loc_out" | tail -15
  exit 2
fi

for script in $ALL_SCRIPTS; do
  # This file is the harness, not a gate under test.
  [ "$script" = "ci/test-gate-dependencies.sh" ] && continue

  if not_testable "$script"; then
    echo "GATE-DEPS --:   $script not dependency-testable (requires arguments; no third-party module)"
    skipped=$((skipped + 1))
    continue
  fi

  # PR-scoped skip. Only an ALLOWLISTED script that this same CI job also runs as its own
  # unconditional step is
  # ever skipped (SKIP_SET is empty unless SCOPE=SCOPED), so hard_failed, which counts
  # non-allowlisted scripts only, can never be reduced by a skip. Not counted in `allowed`
  # or `checked`: a skip is not a pass.
  if allowlisted "$script" && grep -qxF "$script" <<<"$SKIP_SET"; then
    echo "GATE-DEPS --:   $script skipped on this PR (allowlisted; no gate-path change; own unconditional step in this job)"
    pr_skipped=$((pr_skipped + 1))
    continue
  fi

  checked=$((checked + 1))
  run_root=$REPO
  [ "$script" = "$LOC_SYNCED_SCRIPT" ] && run_root=$LOC_FIXTURE
  script_out=$(PYTHONPATH="$SHIM" PATH="$TOOL_SHIM:$PATH" "$run_root/$script" 2>&1) && script_ec=0 || script_ec=$?
  if [ "$script_ec" -eq 0 ]; then
    if allowlisted "$script"; then
      echo "GATE-DEPS ok:   $script passes without third-party modules (allowlisted)"
      allowed=$((allowed + 1))
    else
      echo "GATE-DEPS FAIL: $script exits 0 with a dependency missing, and is not allowlisted."
      echo "  A gate that silently no-ops is worse than no gate: CI goes green having"
      echo "  checked nothing. Either make it hard-fail, or add it to NO_DEPS_ALLOWLIST"
      echo "  with a justification if it genuinely needs no third-party module."
      failures=$((failures + 1))
    fi
  elif allowlisted "$script"; then
    # An allowlisted script asserts "I need no third-party module, so I pass under the shim".
    # It did not pass, so the shim proved nothing about it — and the line this loop would
    # otherwise print, "hard-fails when a dependency is missing", is a claim about a cause
    # the harness never established. That is how ci/test-auth-negative.sh read as verified
    # on a host with no cargo: it failed for an unrelated reason and was counted as a pass
    # of this check. Refuse rather than narrate a cause that was not observed.
    echo "GATE-DEPS FAILED: $script is allowlisted as dependency-free but exits non-zero"
    [ "$run_root" = "$REPO" ] || echo "  (run from the synced fixture $run_root, so baseline drift in the tree cannot cause this)"
    echo "  under the shim, so nothing was learned about its dependency behaviour. Either"
    echo "  its environment is incomplete (it may need a tool this harness does not shim),"
    echo "  or the allowlist entry is wrong. Both are answers this run cannot pick between."
    echo "  --- script output (last 30 lines) ---"
    printf '%s\n' "$script_out" | tail -30
    echo "  --- end ---"
    exit 2
  else
    echo "GATE-DEPS ok:   $script hard-fails when a dependency is missing"
    hard_failed=$((hard_failed + 1))
  fi
done

# Reverse check: everything the workflows invoke must have been examined above.
if [ "$INVOKED_SCRIPTS" = "__PYYAML_MISSING__" ]; then
  echo "GATE-DEPS FAILED: PyYAML unavailable, so the reverse workflow check could not run."
  exit 2
fi
case "$INVOKED_SCRIPTS" in
  __UNPARSEABLE__*)
    echo "GATE-DEPS FAILED: a workflow could not be parsed, so the reverse check saw only"
    echo "  part of what CI actually runs. This is not a skip that costs coverage of one"
    echo "  file: a script invoked from a broken workflow is invisible to BOTH directions"
    echo "  of this check, which is the single case the reverse direction exists for."
    printf '%s\n' "${INVOKED_SCRIPTS#__UNPARSEABLE__$'\n'}" | while IFS= read -r line; do
      [ -n "$line" ] && echo "    $line"
    done
    exit 2
    ;;
esac

WORKFLOW_COUNT=${INVOKED_SCRIPTS%%$'\n'*}
WORKFLOW_COUNT=${WORKFLOW_COUNT#__WORKFLOWS__ }
case "$INVOKED_SCRIPTS" in
  *$'\n'*) INVOKED_SCRIPTS=${INVOKED_SCRIPTS#*$'\n'} ;;
  *)       INVOKED_SCRIPTS="" ;;   # the count line was the only line: nothing invoked
esac
if [ "$WORKFLOW_COUNT" -eq 0 ]; then
  echo "GATE-DEPS FAILED: no workflow files were found, so the reverse check verified"
  echo "  nothing. A green result here would describe an empty search."
  exit 2
fi
if [ -z "$INVOKED_SCRIPTS" ]; then
  echo "GATE-DEPS FAILED: $WORKFLOW_COUNT workflow file(s) parsed but not one of them"
  echo "  invokes a shell script. The reverse check would then agree with any enumeration"
  echo "  at all, including a broken one."
  exit 2
fi
REVERSE_CHECKED=$(printf '%s\n' "$INVOKED_SCRIPTS" | grep -c .)

for invoked in $INVOKED_SCRIPTS; do
  if ! grep -qxF "$invoked" <<<"$ALL_SCRIPTS"; then
    echo "GATE-DEPS FAIL: $invoked is invoked by a workflow but was not enumerated here."
    echo "  Enumeration missed a script CI actually runs — widen the search, do not"
    echo "  allowlist it."
    failures=$((failures + 1))
  fi
done

# Non-vacuity: if nothing hard-failed, either every gate got allowlisted or the shim stopped
# working. Both make this check meaningless while still printing ok.
if [ "$hard_failed" -eq 0 ]; then
  echo "GATE-DEPS FAIL: no gate hard-failed under the shim."
  echo "  Either the shim is not taking effect or everything has been allowlisted."
  echo "  A green result here would then prove nothing."
  exit 1
fi

if [ "$failures" -gt 0 ]; then
  echo "GATE-DEPS FAILED: $failures of $checked gates degrade to a pass"
  exit 1
fi

# Self-check: plant a gate that imports lazily AND swallows the failure — the exact shape
# the old grep-based discovery could not see (importlib, no top-level `import yaml`) — and
# confirm this runner would flag it. Without this, a regression back to pattern discovery
# would go unnoticed.
#
# Written into the temp tree, not into scripts/. The probe used to be created at
# scripts/.gate-deps-probe.sh and deleted on the way out, which put a stray executable in the
# working tree for the duration and left one behind on any early exit — where the two
# harnesses that enumerate scripts/ recursively would then report it as an unwired gate.
# Nothing about the probe needs to live in the repository (CLAUDE.md: probes run in scratch).
PROBE="$PROBE_TREE/gate-deps-probe.sh"
{
  printf '#!/usr/bin/env bash\nset -euo pipefail\n'
  printf 'python3 -c '\''\nimport importlib\ntry:\n    importlib.import_module("yaml")\nexcept ImportError:\n    raise SystemExit(0)\n'\''\n'
} > "$PROBE"
chmod +x "$PROBE"

if PYTHONPATH="$SHIM" PATH="$TOOL_SHIM:$PATH" "$PROBE" > /dev/null 2>&1; then
  # Exits 0 with the dependency missing and is not allowlisted, so the loop above would
  # have counted it as a failure. That is the property being asserted.
  if allowlisted "$PROBE"; then
    echo "GATE-DEPS FAIL: the probe must not be allowlisted, or this check proves nothing"
    exit 1
  fi
  echo "GATE-DEPS ok:   a lazily-importing silent-skip gate would be flagged"
else
  echo "GATE-DEPS FAIL: the probe did not exit 0 under the shim — the shim is not taking effect,"
  echo "  which would make every 'hard-fails' result above meaningless."
  exit 1
fi

# #63 self-check: a child's bare `mktemp -d` lands under the scratch base (TMPDIR), not /tmp.
# The probe lives in $PROBE_TREE (not scripts/ or ci/), so enumeration is unaffected.
TMP_PROBE="$PROBE_TREE/tmpdir-probe.sh"
printf '#!/usr/bin/env bash\nset -eu\nd=$(mktemp -d)\nrmdir "$d"\nprintf "%%s" "$(cd "$(dirname "$d")" && pwd -P)"\n' > "$TMP_PROBE"
chmod 0700 "$TMP_PROBE"
want=$(cd "$TMPDIR" && pwd -P)
got=$(PYTHONPATH="$SHIM" PATH="$TOOL_SHIM:$PATH" "$TMP_PROBE") || { echo "GATE-DEPS FAILED: tmpdir probe could not run"; exit 2; }
[ "$got" = "$want" ] || { echo "GATE-DEPS FAIL: a child's bare mktemp -d lands in $got, not the scratch base $want"; exit 1; }
echo "GATE-DEPS ok:   a child's bare mktemp -d lands under the scratch base"

# Declared versus examined. `checked + skipped` must account for every enumerated script bar
# this harness itself; if it does not, the loop above silently stopped short of the list it
# was driven from — the incompleteness that a zero-check cannot see, because the count it
# guards is not zero.
ENUMERATED=$(printf '%s\n' "$ALL_SCRIPTS" | grep -c .)
ACCOUNTED=$((checked + skipped + pr_skipped + 1))
if [ "$ACCOUNTED" -ne "$ENUMERATED" ]; then
  echo "GATE-DEPS FAILED: $ENUMERATED script(s) enumerated but $ACCOUNTED accounted for."
  echo "  Some enumerated script was neither run under the shim nor recorded as skipped,"
  echo "  so this run covered less than the set it was driven from."
  exit 2
fi
# A skip outside a SCOPED run means skip_set leaked: the accounting above balances either way.
if [ "$pr_skipped" -ne 0 ] && [ "$SCOPE" != SCOPED ]; then
  echo "GATE-DEPS FAILED: $pr_skipped script(s) skipped although the scope is '$SCOPE'."
  exit 2
fi

# The summary names what was VERIFIED — every enumerated script reached, every workflow
# parsed, every invoked script cross-checked — rather than what was attempted.
echo "GATE-DEPS ok: $checked of $ENUMERATED enumerated gates checked under the shim" \
     "($hard_failed hard-fail, $allowed allowlisted as dependency-free, $skipped not testable," \
     "$pr_skipped PR-scoped skip(s) NOT counted as passes; scope: ${SCOPE%% *});" \
     "enumeration verified recursive and symlink-following with no escapes; $WORKFLOW_COUNT workflow(s) parsed, all readable;" \
     "$REVERSE_CHECKED workflow-invoked script(s) confirmed enumerated"
