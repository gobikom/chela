#!/usr/bin/env bash
# Self-test: prove the workflow-injection gate catches a `${{ }}` reintroduced into run:.
# Operates on a throwaway copy of the workflow directory; never edits the real one.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=$(pwd)
SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT

# Exit code, not just pass/fail. The gate documents 0 = clean, 1 = violation, 2 = could not
# run, and the fixtures below assert WHICH of those they provoke. A bare `if ! gate` treats
# "found the injection" and "crashed before reaching it" as the same green tick — the
# confusion that let an unparseable action exit 1 under the violation contract (review S3).
gate_rc() {
  local rc=0
  (cd "$1" && scripts/workflow-injection-gate.sh > /dev/null 2>&1) || rc=$?
  printf '%s' "$rc"
}

mkdir -p "$SCRATCH/.github/workflows" "$SCRATCH/scripts"
cp "$REPO/scripts/workflow-injection-gate.sh" "$SCRATCH/scripts/"

# 1. The real workflows must pass.
cp "$REPO"/.github/workflows/*.yml "$SCRATCH/.github/workflows/"
if ! (cd "$SCRATCH" && scripts/workflow-injection-gate.sh > /dev/null 2>&1); then
  echo "SELF-TEST FAIL: gate rejected the current workflows"; exit 1
fi

# 2. A run: block interpolating an expression must be rejected.
cat > "$SCRATCH/.github/workflows/evil.yml" <<'YAML'
name: evil
on: [pull_request]
jobs:
  boom:
    runs-on: ubuntu-latest
    steps:
      - name: injected
        run: echo "${{ github.event.pull_request.head.ref }}"
YAML
if (cd "$SCRATCH" && scripts/workflow-injection-gate.sh > /dev/null 2>&1); then
  echo "SELF-TEST FAIL: gate allowed \${{ }} inside run:"; exit 1
fi

# 3. The same value via env: is the sanctioned pattern and must pass.
cat > "$SCRATCH/.github/workflows/evil.yml" <<'YAML'
name: fine
on: [pull_request]
jobs:
  ok:
    runs-on: ubuntu-latest
    steps:
      - name: not injected
        env:
          HEAD_REF: ${{ github.event.pull_request.head.ref }}
        run: echo "$HEAD_REF"
YAML
if ! (cd "$SCRATCH" && scripts/workflow-injection-gate.sh > /dev/null 2>&1); then
  echo "SELF-TEST FAIL: gate rejected the sanctioned env: pattern"; exit 1
fi

# 4. R2-L2 — a composite action under .github/actions/ must be scanned too. Its steps
#    nest under `runs:`, not `jobs:`, so this exercises a different code path.
rm -f "$SCRATCH/.github/workflows/evil.yml"
mkdir -p "$SCRATCH/.github/actions/demo"
cat > "$SCRATCH/.github/actions/demo/action.yml" <<'YAML'
name: demo
description: composite action with an injected run block
runs:
  using: composite
  steps:
    - name: injected
      shell: bash
      run: echo "${{ github.event.pull_request.head.ref }}"
YAML
if (cd "$SCRATCH" && scripts/workflow-injection-gate.sh > /dev/null 2>&1); then
  echo "SELF-TEST FAIL: gate did not scan .github/actions/*/action.yml"; exit 1
fi

# 5. And the same composite action is fine once the value goes through env:.
cat > "$SCRATCH/.github/actions/demo/action.yml" <<'YAML'
name: demo
description: composite action using env indirection
runs:
  using: composite
  steps:
    - name: not injected
      shell: bash
      env:
        HEAD_REF: ${{ github.event.pull_request.head.ref }}
      run: echo "$HEAD_REF"
YAML
if ! (cd "$SCRATCH" && scripts/workflow-injection-gate.sh > /dev/null 2>&1); then
  echo "SELF-TEST FAIL: gate rejected env: indirection inside a composite action"; exit 1
fi

# 5b. R4-5a: a plain NON-.github path. Without this, a silent revert to a .github-scoped
#     glob passes clean — which is exactly the regression that shipped once already.
rm -rf "$SCRATCH/.github/actions"
mkdir -p "$SCRATCH/tools/plain-action"
cat > "$SCRATCH/tools/plain-action/action.yml" <<'YAML'
name: plain non-.github action
description: injection at an ordinary repo path
runs:
  using: composite
  steps:
    - name: injected
      shell: bash
      run: echo "${{ github.actor }}"
YAML
if (cd "$SCRATCH" && scripts/workflow-injection-gate.sh > /dev/null 2>&1); then
  echo "SELF-TEST FAIL: gate did not scan a non-.github action path"; exit 1
fi
rm -rf "$SCRATCH/tools"

# 6. Dot-directory coverage. `glob` does not descend into dot-dirs, so a repo-wide pattern
#    that looks strictly broader silently skips these. Fixtures for a dot-dir OUTSIDE
#    .github and a NESTED dot-dir, so that regression cannot return quietly.
rm -rf "$SCRATCH/.github/actions"
for dotpath in ".hidden/act" "tools/.hidden/act" ".config/actions/act"; do
  mkdir -p "$SCRATCH/$dotpath"
  cat > "$SCRATCH/$dotpath/action.yml" <<'YAML'
name: dot-dir action
description: injection inside a dot-directory
runs:
  using: composite
  steps:
    - name: injected
      shell: bash
      run: echo "${{ github.actor }}"
YAML
  if (cd "$SCRATCH" && scripts/workflow-injection-gate.sh > /dev/null 2>&1); then
    echo "SELF-TEST FAIL: gate did not scan the dot-directory $dotpath"; exit 1
  fi
  rm -rf "$SCRATCH/${dotpath%%/*}"
done

# 7. Excluded trees must stay excluded — bench/fixtures is a deliberately vulnerable corpus
#    and the gate must not fail on our own eval data.
for excluded in "bench/fixtures/evil" "vendor/evil" "target/evil"; do
  mkdir -p "$SCRATCH/$excluded"
  cat > "$SCRATCH/$excluded/action.yml" <<'YAML'
name: excluded fixture
runs:
  using: composite
  steps:
    - shell: bash
      run: echo "${{ github.actor }}"
YAML
done
if ! (cd "$SCRATCH" && scripts/workflow-injection-gate.sh > /dev/null 2>&1); then
  echo "SELF-TEST FAIL: gate flagged an excluded tree (bench/fixtures, vendor, or target)"
  exit 1
fi

# 8. An exclusion may never apply to a path CI actually EXECUTES. The bench/fixtures
#    exclusion protects a deliberately vulnerable corpus — but a workflow reaching into it
#    with `uses: ./bench/fixtures/...` makes that code live, so the target must be
#    force-scanned despite the exclusion. Direct and transitive.
rm -rf "$SCRATCH/bench" "$SCRATCH/vendor" "$SCRATCH/target" "$SCRATCH/tools"
mkdir -p "$SCRATCH/bench/fixtures/evilaction"
cat > "$SCRATCH/bench/fixtures/evilaction/action.yml" <<'YAML'
name: evil
runs:
  using: composite
  steps:
    - shell: bash
      run: echo "${{ github.actor }}"
YAML

# 8a. Not referenced: stays excluded, gate green.
cat > "$SCRATCH/.github/workflows/ci.yml" <<'YAML'
name: ci
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
YAML
if ! (cd "$SCRATCH" && scripts/workflow-injection-gate.sh > /dev/null 2>&1); then
  echo "SELF-TEST FAIL: an unreferenced excluded fixture must not fail the gate"; exit 1
fi

# 8b. Referenced directly: must be pulled into scope and caught.
cat > "$SCRATCH/.github/workflows/ci.yml" <<'YAML'
name: ci
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo benign
      - uses: ./bench/fixtures/evilaction
YAML
rc=$(gate_rc "$SCRATCH")
if [ "$rc" -ne 1 ]; then
  echo "SELF-TEST FAIL: an excluded path reached by 'uses: ./' must still be scanned —"
  echo "  expected exit 1 (injection found inside it), got $rc"
  exit 1
fi

# 8c. Referenced transitively through a clean action: same requirement.
mkdir -p "$SCRATCH/tools/chain"
cat > "$SCRATCH/tools/chain/action.yml" <<'YAML'
name: chain
runs:
  using: composite
  steps:
    - uses: ./bench/fixtures/evilaction
YAML
cat > "$SCRATCH/.github/workflows/ci.yml" <<'YAML'
name: ci
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo benign
      - uses: ./tools/chain
YAML
rc=$(gate_rc "$SCRATCH")
if [ "$rc" -ne 1 ]; then
  echo "SELF-TEST FAIL: transitive 'uses: ./' into an excluded path must still be scanned —"
  echo "  expected exit 1 (injection found inside it), got $rc"
  exit 1
fi
rm -rf "$SCRATCH/tools"

# 8d. F2 — the SAME reference as 8b with one extra slash: `.//bench/...`. The resolver used
#     to slice the leading "./" and normalise the remainder, which starts with `/`, so the
#     reference became an ABSOLUTE path, isfile() answered False, and the live target was
#     dropped without a word. Exit 1 exactly: the point is that the excluded fixture got
#     force-scanned and the injection inside it was FOUND, not that the gate died on the way.
cat > "$SCRATCH/.github/workflows/ci.yml" <<'YAML'
name: ci
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: .//bench/fixtures/evilaction
YAML
rc=$(gate_rc "$SCRATCH")
if [ "$rc" -ne 1 ]; then
  echo "SELF-TEST FAIL: 'uses: .//path' expected exit 1 (injection found in the force-scanned"
  echo "  target), got $rc — the reference did not resolve to the file CI would execute"
  exit 1
fi

# 8e. S3 — a `uses: ./...` naming nothing. Silently dropping it made a resolution bug and a
#     clean tree print the same ok line. Exit 2 (gate could not run), never 0.
cat > "$SCRATCH/.github/workflows/ci.yml" <<'YAML'
name: ci
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo benign
      - uses: ./tools/no-such-action
YAML
rc=$(gate_rc "$SCRATCH")
if [ "$rc" -ne 2 ]; then
  echo "SELF-TEST FAIL: an unresolved 'uses: ./' expected exit 2 (gate could not run), got $rc"
  exit 1
fi

# 8f. S3 — a reference that escapes the repository. Same contract: reported, not dropped.
cat > "$SCRATCH/.github/workflows/ci.yml" <<'YAML'
name: ci
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo benign
      - uses: ./../outside-the-repo
YAML
rc=$(gate_rc "$SCRATCH")
if [ "$rc" -ne 2 ]; then
  echo "SELF-TEST FAIL: a 'uses: ./..' escaping the tree expected exit 2, got $rc"
  exit 1
fi

# 8g. S3 — an action that EXISTS but does not parse. This used to escape as an unhandled
#     traceback, i.e. exit 1, colliding with the documented "1 = violation found": a broken
#     action and a real injection reported the same code, so a reader could not tell whether
#     the gate had found something or had fallen over before looking.
mkdir -p "$SCRATCH/tools/broken"
cat > "$SCRATCH/tools/broken/action.yml" <<'YAML'
name: broken
runs:
  using: composite
   steps:
    - shell: bash
      run: "unterminated
YAML
cat > "$SCRATCH/.github/workflows/ci.yml" <<'YAML'
name: ci
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo benign
      - uses: ./tools/broken
YAML
rc=$(gate_rc "$SCRATCH")
if [ "$rc" -ne 2 ]; then
  echo "SELF-TEST FAIL: an unparseable referenced action expected exit 2 (gate could not run),"
  echo "  got $rc — exit 1 would claim a violation was found, which is a different fact"
  exit 1
fi
rm -rf "$SCRATCH/tools" "$SCRATCH/bench"

# 8h. Symlink policy, three properties, because following links has two sharp edges and the
#     gate must be right about all of them (PR #47 review).
#
#     Baseline for this block: a workflow with a real run: step, so the zero-run-steps
#     vacuity guard cannot decide any of the results below on its own.
cat > "$SCRATCH/.github/workflows/ci.yml" <<'YAML'
name: ci
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo benign
YAML
mkdir -p "$SCRATCH/bench/fixtures/evilaction"
cat > "$SCRATCH/bench/fixtures/evilaction/action.yml" <<'YAML'
name: evil
runs:
  using: composite
  steps:
    - shell: bash
      run: echo "${{ github.actor }}"
YAML
ln -s bench/fixtures/evilaction "$SCRATCH/linked-fixture"

#     (i) A link into an EXCLUDED tree does not drag the corpus into scope under its second
#         name. The exclusion is about whose code this is, and a symlink does not change that.
rc=$(gate_rc "$SCRATCH")
if [ "$rc" -ne 0 ]; then
  echo "SELF-TEST FAIL: a symlink into an excluded tree must stay excluded, got exit $rc"
  exit 1
fi

#     (ii) ...and that is not a hole, because the force-scan asks a different question. The
#          SAME link, now named by a `uses:`, must still be scanned and caught: isfile()
#          follows symlinks, so "does CI execute it" outranks either path name.
cat > "$SCRATCH/.github/workflows/ci.yml" <<'YAML'
name: ci
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo benign
      - uses: ./linked-fixture
YAML
rc=$(gate_rc "$SCRATCH")
if [ "$rc" -ne 1 ]; then
  echo "SELF-TEST FAIL: 'uses: ./' through a symlink into an excluded tree must still be"
  echo "  scanned — expected exit 1 (injection found), got $rc"
  exit 1
fi
rm -f "$SCRATCH/linked-fixture"
rm -rf "$SCRATCH/bench"

# 8i. A symlinked directory LEAVING the repository is not followed — someone else's
#     workflows are not ours to police — and the gate says so rather than passing in silence.
#     `.prp -> ../prp-framework` is exactly this shape in the working tree today.
OUTSIDE=$(mktemp -d)
mkdir -p "$OUTSIDE/act"
cat > "$OUTSIDE/act/action.yml" <<'YAML'
name: not ours
runs:
  using: composite
  steps:
    - shell: bash
      run: echo "${{ github.actor }}"
YAML
ln -s "$OUTSIDE" "$SCRATCH/external"
cat > "$SCRATCH/.github/workflows/ci.yml" <<'YAML'
name: ci
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo benign
YAML
rc=$(gate_rc "$SCRATCH")
if [ "$rc" -ne 0 ]; then
  rm -rf "$OUTSIDE"
  echo "SELF-TEST FAIL: a symlink out of the repository must not be scanned, got exit $rc"
  exit 1
fi
if ! grep -q "left the repository" <<<"$(cd "$SCRATCH" && scripts/workflow-injection-gate.sh 2>&1)"; then
  rm -rf "$OUTSIDE"
  echo "SELF-TEST FAIL: an unfollowed symlink out of the repository must be REPORTED."
  echo "  Not following it is correct; not saying so makes the ok line describe a walk"
  echo "  wider than the one that happened."
  exit 1
fi
rm -f "$SCRATCH/external"
rm -rf "$OUTSIDE"

# 8j. A symlink CYCLE must be walked ONCE, and the assertion has to be the file COUNT rather
#     than "it terminated".
#
#     Terminating proves nothing here, which the first version of this fixture got wrong. A
#     loop does not hang: os.walk descends until the path exceeds PATH_MAX, then the scandir
#     failure is DISCARDED by the default onerror and the walk quietly stops. So a cycle with
#     no guard still exits 0 — having scanned the same files a hundred times over and then
#     given up somewhere nobody is told about. Counting the files distinguishes the two.
mkdir -p "$SCRATCH/cyclic"
cat > "$SCRATCH/cyclic/action.yml" <<'YAML'
name: clean action reachable through the cycle
runs:
  using: composite
  steps:
    - name: not injected
      shell: bash
      env:
        ACTOR: ${{ github.actor }}
      run: echo "$ACTOR"
YAML
ln -s .. "$SCRATCH/cyclic/up"
# The count below is "the fixture workflow and the action" — so the scratch tree must hold
# ONLY the fixture workflow. The repo's real workflows were copied in at the top for the
# earlier cases, and leaving them here coupled this assertion to how many workflows the
# repo happens to have: it read "2" only while ci.yml was the sole workflow, and went red the
# day a second one was added (chela#417) for a reason that had nothing to do with cycles.
rm -f "$SCRATCH"/.github/workflows/*.yml "$SCRATCH"/.github/workflows/*.yaml
cat > "$SCRATCH/.github/workflows/ci.yml" <<'YAML'
name: ci
on: [pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo benign
YAML
CYCLE_OUT=$(cd "$SCRATCH" && scripts/workflow-injection-gate.sh 2>&1) || {
  echo "SELF-TEST FAIL: a symlink cycle must not fail the gate"; printf '%s\n' "$CYCLE_OUT"; exit 1
}
case "$CYCLE_OUT" in
  *"across 2 file(s)"*) : ;;
  *)
    echo "SELF-TEST FAIL: a symlink cycle must be traversed once. Expected 2 files"
    echo "  (the workflow and the action); the gate reported:"
    echo "    ${CYCLE_OUT}"
    exit 1
    ;;
esac
rm -rf "$SCRATCH/cyclic"

# 8b. (#164) An alias is refused while parsing, as exit 2: nested ones would expand to millions of nodes.
cat > "$SCRATCH/.github/workflows/alias.yml" <<'YAML'
name: alias
on: [pull_request]
x-a: &a [k]
x-b: *a
YAML
ALIAS_RC=0
ALIAS_OUT=$(cd "$SCRATCH" && scripts/workflow-injection-gate.sh 2>&1) || ALIAS_RC=$?
if [ "$ALIAS_RC" -ne 2 ] || ! grep -qF 'an alias (*a) is refused' <<<"$ALIAS_OUT"; then
  echo "SELF-TEST FAIL: a YAML alias must be refused with exit 2, got exit $ALIAS_RC:"
  printf '%s\n' "$ALIAS_OUT"; exit 1
fi
rm -f "$SCRATCH/.github/workflows/alias.yml"

# 9. Vacuity: a run that discovers nothing must refuse, not report ok.
EMPTY=$(mktemp -d)
mkdir -p "$EMPTY/scripts"
cp "$REPO/scripts/workflow-injection-gate.sh" "$EMPTY/scripts/"
if (cd "$EMPTY" && scripts/workflow-injection-gate.sh > /dev/null 2>&1); then
  rm -rf "$EMPTY"
  echo "SELF-TEST FAIL: gate reported ok having discovered no files"; exit 1
fi
rm -rf "$EMPTY"

echo "SELF-TEST ok: workflow-injection gate blocks \${{ }} in run: (workflows, composite actions, dot-directories), force-scans excluded paths reached by 'uses: ./' (direct, transitive, and './/'-normalised), reports an unresolved/escaping/unparseable reference as exit 2 rather than dropping it, refuses a vacuous run, allows env: indirection, keeps an excluded tree excluded under a symlinked second name while still force-scanning it when a uses: names it, refuses to follow a symlink out of the repository and reports it, and terminates on a symlink cycle"
