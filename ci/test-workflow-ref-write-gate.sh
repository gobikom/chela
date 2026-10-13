#!/usr/bin/env bash
# Self-test for scripts/workflow-ref-write-gate.sh (chela#713): every refused form is
# refused, every clean form passes, and the gate never reads as clean when it read nothing.
set -euo pipefail
cd "$(dirname "$0")/.."
GATE="$PWD/scripts/workflow-ref-write-gate.sh"
SCRATCH=$(mktemp -d)
trap 'rm -rf -- "${SCRATCH:?}"' EXIT
FAILS=0
CASES=0
fail() { echo "WORKFLOW-REF-WRITE-TEST FAIL: $*"; FAILS=$((FAILS + 1)); }
pass() { echo "WORKFLOW-REF-WRITE-TEST ok:   $*"; }

# fixture <name> — a fresh repo with the gate copied in; returns its path in $REPO.
fixture() {
  REPO="$SCRATCH/$1"
  mkdir -p "$REPO/scripts" "$REPO/.github/workflows"
  cp "$GATE" "$REPO/scripts/"
}
# expect <case> <exit> [regex] — run the fixture's gate; the output must match regex if given.
expect() {
  local name=$1 want=$2 re=${3:-} got=0
  CASES=$((CASES + 1))
  OUT=$(cd "$REPO" && env ${GATE_ENV:+"$GATE_ENV"} bash scripts/workflow-ref-write-gate.sh 2>&1) || got=$?
  GATE_ENV=
  if [ "$got" -ne "$want" ]; then fail "$name: exit $got, expected $want: $OUT"
  elif [ -n "$re" ] && ! grep -qE -- "$re" <<<"$OUT"; then fail "$name: output lacks /$re/: $OUT"
  else pass "$name"; fi
}
CLEAN='name: clean
on: [pull_request]
permissions:
  contents: read
  pull-requests: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
'

fixture clean
printf '%s' "$CLEAN" > "$REPO/.github/workflows/ci.yml"
expect "clean: contents: read passes" 0 '^WORKFLOW-REF-WRITE ok: 1 workflow'

fixture no-perms
printf 'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n' > "$REPO/.github/workflows/a.yaml"
expect "no permissions key (repo default read) passes; .yaml is scanned" 0 'ok: 1 workflow'

fixture wf-write
printf 'on: push\npermissions:\n  contents: write\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n' > "$REPO/.github/workflows/w.yml"
expect "workflow-level contents: write is refused" 1 'workflow permissions: contents: write'

fixture job-write
printf 'on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: x\n    permissions:\n      contents: "write"\n    steps:\n      - run: make\n' > "$REPO/.github/workflows/j.yml"
expect "job-level quoted \"write\" is refused" 1 "job 'a' permissions: contents: write"

fixture spacing
printf 'on: push\npermissions: {contents:   WRITE}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n' > "$REPO/.github/workflows/s.yml"
expect "flow mapping, extra spacing and upper case are refused" 1 'contents: write'

fixture write-all
printf 'on: push\npermissions: write-all\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n' > "$REPO/.github/workflows/all.yml"
expect "permissions: write-all is refused" 1 'permissions: write-all'

fixture push
cat > "$REPO/.github/workflows/p.yml" <<'YML'
on: pull_request
permissions:
  contents: read
jobs:
  a:
    runs-on: x
    steps:
      - name: sneak
        run: |
          git add -A
          git -C . \
            push origin HEAD
YML
expect "multi-line git push with a continuation is refused" 1 "step 'sneak' runs \`git push\`"

# api_case <name> <exit> <run-text> [regex] — one workflow whose single step runs <run-text>.
api_case() {
  fixture "$1"
  printf 'on: pull_request\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: x\n    steps:\n      - name: api\n        run: |\n          %s\n' "$3" \
    > "$REPO/.github/workflows/api.yml"
  expect "$1" "$2" "${4:-}"
}
API_RE='writes a ref through the GitHub API'
api_case "api: gh api POST git/refs is refused" 1 "gh api -X POST repos/o/r/git/refs -f ref=refs/heads/x -f sha=abc" "$API_RE"
api_case "api: gh api PATCH a ref via --method is refused" 1 "gh api --method PATCH repos/o/r/git/refs/heads/x -F sha=abc" "$API_RE"
api_case "api: gh api fields on git/refs (implicit POST) is refused" 1 "gh api repos/o/r/git/refs -f ref=refs/heads/x" "$API_RE"
api_case "api: contents PUT is refused" 1 "gh api -X PUT repos/o/r/contents/loc-budget.toml --input body.json" "$API_RE"
api_case "api: curl contents PUT is refused" 1 "curl -X PUT https://api.github.com/repos/o/r/contents/f -d @b.json" "$API_RE"
api_case "api: the merges endpoint is refused" 1 "gh api repos/o/r/merges -f base=x -f head=main" "$API_RE"
api_case "api: pulls update-branch is refused" 1 "gh api -X PUT repos/o/r/pulls/1/update-branch" "$API_RE"
api_case "api: gh pr update-branch is refused" 1 "gh pr update-branch 1" "$API_RE"
api_case "api: git/commits POST is refused" 1 "gh api -X POST repos/o/r/git/commits --input c.json" "$API_RE"
api_case "api: reading a ref (GET) passes" 0 "gh api repos/o/r/git/refs/heads/main --jq .object.sha" 'ok: 1 workflow'
api_case "api: reading contents passes" 0 "gh api repos/o/r/contents/README.md --jq .sha" 'ok: 1 workflow'
api_case "api: explicit -X GET with a query field passes" 0 "gh api -X GET repos/o/r/activity -f ref=refs/heads/x" 'ok: 1 workflow'

# --- review r1 (PR #722): more write forms, wrong shapes, unreadable dirs ------------------
api_case "api: glued gh api field -fref= on git/refs is refused" 1 "gh api repos/o/r/git/refs -fref=refs/heads/x -fsha=abc" "$API_RE"
api_case "api: --method=PUT on contents is refused" 1 "gh api --method=PUT repos/o/r/contents/f --input b.json" "$API_RE"
api_case "api: -XPUT glued on contents is refused" 1 "gh api -XPUT repos/o/r/contents/f --input b.json" "$API_RE"
api_case "api: curl --request put (lower case) on git/refs is refused" 1 "curl --request put https://api.github.com/repos/o/r/git/refs/heads/x -d @b.json" "$API_RE"
api_case "api: GraphQL createCommitOnBranch mutation is refused" 1 "gh api graphql -f query='mutation { createCommitOnBranch(input: {}) { commit { oid } } }'" "$API_RE"
api_case "api: GraphQL updateRefs mutation is refused" 1 "gh api graphql -f query='mutation { updateRefs(input: {}) { clientMutationId } }'" "$API_RE"
api_case "api: GraphQL query (read) passes" 0 "gh api graphql -f query='query { viewer { login } }'" 'ok: 1 workflow'
api_case "cli: gh pr merge is refused" 1 "gh pr merge 5 --squash" "$API_RE"
api_case "cli: gh release create is refused" 1 "gh release create v1 --target main" "$API_RE"
api_case "cli: gh repo sync is refused" 1 "gh repo sync o/r" "$API_RE"
api_case "push: git -c k=v push is refused" 1 "git -c http.extraheader=x push origin HEAD" 'runs `git push`'
api_case "push: a variable standing in for git is refused" 1 'G=git; $G push origin HEAD' 'runs `git push`'

# uses: steps — known push actions and github-script write calls.
fixture uses-push-action
printf 'on: pull_request\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: stefanzweifel/git-auto-commit-action@v5\n' \
  > "$REPO/.github/workflows/u.yml"
expect "uses: a known commit/push action is refused" 1 'uses stefanzweifel/git-auto-commit-action'
fixture uses-github-script-write
printf 'on: pull_request\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: x\n    steps:\n      - name: js\n        uses: actions/github-script@v7\n        with:\n          script: |\n            await github.rest.git.updateRef({owner, repo, ref, sha})\n' \
  > "$REPO/.github/workflows/g.yml"
expect "uses: github-script calling a write method is refused" 1 "step 'js' github-script calls a write method"
fixture uses-github-script-read
printf 'on: pull_request\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: |\n            const r = await github.rest.repos.get({owner, repo})\n' \
  > "$REPO/.github/workflows/g.yml"
expect "uses: github-script that only reads passes" 0 'ok: 1 workflow'

# Token arm through a reusable-workflow caller job and through a YAML alias.
fixture caller-job
printf 'on: push\npermissions:\n  contents: read\njobs:\n  call:\n    uses: ./.github/workflows/other.yml\n    permissions:\n      contents: write\n' \
  > "$REPO/.github/workflows/caller.yml"
expect "a reusable-workflow caller job granting contents: write is refused" 1 "job 'call' permissions: contents: write"
fixture alias
printf 'on: push\nx-w: &w write\npermissions:\n  contents: *w\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n' > "$REPO/.github/workflows/alias.yml"
expect "contents: write through a YAML alias is refused" 1 'workflow permissions: contents: write'

# Duplicate keys: refused as could-not-check, never resolved silently to the last value.
fixture dup-key
printf 'on: push\npermissions: write-all\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n' > "$REPO/.github/workflows/dup.yml"
expect "a duplicate permissions key is could-not-check (exit 2)" 2 "duplicate key 'permissions'"

# Upper-case extension is scanned.
fixture upper-ext
printf 'on: push\npermissions:\n  contents: write\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n' > "$REPO/.github/workflows/up.YML"
expect "an upper-case .YML workflow is scanned" 1 'up.YML: workflow permissions: contents: write'

# Wrong shapes are could-not-check, never skipped.
shape_case() {  # shape_case <name> <workflow-body> <regex>
  fixture "$1"
  printf '%s' "$2" > "$REPO/.github/workflows/s.yml"
  expect "$1" 2 "$3"
}
shape_case "shape: jobs as a list" $'on: push\njobs:\n  - a\n' 'jobs is a list'
shape_case "shape: steps as a string" $'on: push\njobs:\n  a:\n    runs-on: x\n    steps: git push origin HEAD\n' 'steps is a str'
shape_case "shape: a job that is a string" $'on: push\njobs:\n  a: git push\n' "job 'a' is a str"
shape_case "shape: a step that is a string" $'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - git push\n' 'step 1 is a str'
shape_case "shape: run as a list" $'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: [git, push]\n' 'run is a list'

# An unreadable directory is could-not-check, never skipped (as root, chmod 000 does not block).
fixture unreadable-dir
printf '%s' "$CLEAN" > "$REPO/.github/workflows/ci.yml"
mkdir -p "$REPO/sub/deep"
printf 'runs:\n  using: composite\n  steps:\n    - run: git push\n' > "$REPO/sub/deep/action.yml"
chmod 000 "$REPO/sub"
if [ "$(id -u)" -eq 0 ]; then
  CASES=$((CASES + 1)); echo "WORKFLOW-REF-WRITE-TEST: running as root, chmod 000 does not block a walk — unreadable-dir case not applicable"
else
  expect "an unreadable directory is could-not-check (exit 2)" 2 'PermissionError'
fi
chmod 755 "$REPO/sub"

# --- Invariant 2 (review r2, PR #722): every inspected path, every wrong type -> exit 2 ----
# Exit 2 and nothing else: 0 would be a silent pass, 1 would report a crash as a violation.
# type_case <name> <file> <body>   — <file> is relative to the fixture root.
type_case() {
  fixture "type-$1"
  mkdir -p "$REPO/$(dirname "$2")"
  printf '%s' "$CLEAN" > "$REPO/.github/workflows/ci.yml"
  printf '%s' "$3" > "$REPO/$2"
  expect "invariant 2: $1 is could-not-check (exit 2)" 2 'could not check'
}
W=.github/workflows/t.yml
JOB=$'on: push\njobs:\n  a:\n    runs-on: x\n'
type_case "workflow permissions as an int"       "$W" $'on: push\npermissions: 5\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "workflow permissions as a list"       "$W" $'on: push\npermissions: [contents]\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "permissions.contents as a list"       "$W" $'on: push\npermissions:\n  contents: [write]\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "permissions.contents null"            "$W" $'on: push\npermissions:\n  contents:\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "permissions.contents as an int"       "$W" $'on: push\npermissions:\n  contents: 1\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "a non-string permissions key"         "$W" $'on: push\npermissions:\n  1: write\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "jobs missing"                         "$W" $'on: push\n'
type_case "jobs null"                            "$W" $'on: push\njobs:\n'
type_case "jobs as a string"                     "$W" $'on: push\njobs: git push\n'
type_case "a job as a list"                      "$W" $'on: push\njobs:\n  a: [git, push]\n'
type_case "steps as a mapping"                   "$W" "${JOB}"$'    steps:\n      run: git push\n'
type_case "steps null with no uses"              "$W" "${JOB}"$'    steps:\n'
type_case "neither steps nor uses"               "$W" "${JOB}"
type_case "job uses as a list"                   "$W" $'on: push\njobs:\n  a:\n    uses: [./x.yml]\n'
type_case "a step as an int"                     "$W" "${JOB}"$'    steps:\n      - 5\n'
type_case "run as a mapping"                     "$W" "${JOB}"$'    steps:\n      - run: {cmd: git push}\n'
type_case "step uses as a list"                  "$W" "${JOB}"$'    steps:\n      - uses: [stefanzweifel/git-auto-commit-action@v5]\n'
type_case "github-script with as a string"       "$W" "${JOB}"$'    steps:\n      - uses: actions/github-script@v7\n        with: foo\n'
type_case "github-script script as a list"       "$W" "${JOB}"$'    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: [updateRef()]\n'
type_case "github-script with no script"         "$W" "${JOB}"$'    steps:\n      - uses: actions/github-script@v7\n        with: {}\n'
type_case "an unhashable mapping key"            "$W" $'on: push\n? [a, b]\n: 1\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "a YAML merge key"                     "$W" $'on: push\nx: &p {contents: read}\npermissions:\n  <<: *p\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "a top-level list document"            "$W" $'- on: push\n'
type_case "a composite action with no runs"      "tools/a/action.yml" $'name: a\n'
type_case "runs as a string"                     "tools/a/action.yml" $'runs: composite\n'
type_case "runs.using missing"                   "tools/a/action.yml" $'runs:\n  steps: []\n'
type_case "a composite action with no steps"     "tools/a/action.yml" $'runs:\n  using: composite\n'
type_case "composite steps as a string"          "tools/a/action.yml" $'runs:\n  using: composite\n  steps: git push\n'

# The legitimate optional shapes still pass: a reusable-workflow caller job has no steps, and
# a node/docker action has no steps.
fixture caller-no-steps
printf 'on: push\npermissions:\n  contents: read\njobs:\n  call:\n    uses: ./.github/workflows/other.yml\n' > "$REPO/.github/workflows/c.yml"
expect "a reusable-workflow caller job without steps passes" 0 'ok: 1 workflow'
fixture node-action
printf '%s' "$CLEAN" > "$REPO/.github/workflows/ci.yml"
mkdir -p "$REPO/tools/n"
printf 'name: n\nruns:\n  using: node20\n  main: index.js\n' > "$REPO/tools/n/action.yml"
expect "a node20 action without steps passes" 0 'ok: 1 workflow\(s\), 1 composite action'

# An unreadable .github/workflows directory is exit 2, not a crash reported as a violation.
fixture unreadable-wf
printf '%s' "$CLEAN" > "$REPO/.github/workflows/ci.yml"
chmod 000 "$REPO/.github/workflows"
if [ "$(id -u)" -eq 0 ]; then
  CASES=$((CASES + 1)); echo "WORKFLOW-REF-WRITE-TEST: running as root — unreadable-wf case not applicable"
else
  expect "an unreadable .github/workflows is could-not-check (exit 2)" 2 'PermissionError'
fi
chmod 755 "$REPO/.github/workflows"

# WRITE_HINT does not over-match: curl's -fsSL on a contents GET is a read.
api_case "api: curl -fsSL GET on contents passes" 0 "curl -fsSL https://api.github.com/repos/o/r/contents/x" 'ok: 1 workflow'
api_case "api: curl -d@file POST on git/refs is refused" 1 "curl https://api.github.com/repos/o/r/git/refs -d@body.json" "$API_RE"

# --- review r3 (PR #722): key case and explicit nulls -> exit 2 ---------------------------
type_case "Permissions (key case) at workflow level" "$W" $'on: push\nPermissions: write-all\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "Permissions (key case) at job level"      "$W" $'on: push\njobs:\n  a:\n    runs-on: x\n    Permissions: write-all\n    steps:\n      - run: make\n'
type_case "Jobs (key case)"                          "$W" $'on: push\nJobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "Steps (key case)"                         "$W" $'on: push\njobs:\n  a:\n    runs-on: x\n    Steps:\n      - run: git push\n'
type_case "Run (key case)"                           "$W" "${JOB}"$'    steps:\n      - Run: git push\n'
type_case "Uses (key case)"                          "$W" "${JOB}"$'    steps:\n      - Uses: stefanzweifel/git-auto-commit-action@v5\n'
type_case "CONTENTS (key case)"                      "$W" $'on: push\npermissions:\n  CONTENTS: write\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "permissions and Permissions together"     "$W" $'on: push\npermissions: read-all\nPermissions: write-all\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "a null job"                               "$W" $'on: push\njobs:\n  a:\n'
type_case "a null step"                              "$W" "${JOB}"$'    steps:\n      -\n'
type_case "run null"                                 "$W" "${JOB}"$'    steps:\n      - run:\n'
type_case "a null job uses"                          "$W" $'on: push\njobs:\n  a:\n    uses:\n'
type_case "permissions null"                         "$W" $'on: push\npermissions:\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "jobs empty"                               "$W" $'on: push\njobs: {}\n'

# --- review r4 (PR #722): key spelling is checked at structural levels only -----------------
# User-named keys (env, other actions' with inputs, matrix, outputs, inputs, job ids) are never
# refused for case — these are legitimate workflows.
fixture user-keys
cat > "$REPO/.github/workflows/u.yml" <<'YML'
on:
  workflow_dispatch:
    inputs:
      Script:
        description: x
permissions:
  contents: read
env:
  SCRIPT: build.sh
  RUN: "1"
  Path: a
  PATH: b
jobs:
  Run:
    runs-on: x
    outputs:
      Steps: x
    strategy:
      matrix:
        include:
          - Run: a
            CONTENTS: b
    steps:
      - uses: some/action@v1
        with:
          Run: x
          Steps: y
        env:
          USES: z
      - run: make
YML
expect "user-named keys in env/with/matrix/outputs/inputs/job ids pass" 0 'ok: 1 workflow'

# Unicode and whitespace variants of a structural keyword are could-not-check.
type_case "Turkish dotless permıssıons"          "$W" $'on: push\npermıssıons: write-all\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "fullwidth ｐｅｒｍｉｓｓｉｏｎｓ"         "$W" $'on: push\nｐｅｒｍｉｓｓｉｏｎｓ: write-all\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "a quoted ' permissions' with a space"  "$W" $'on: push\n" permissions": write-all\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "an upper-case CONTENTS key"               "$W" $'on: push\npermissions:\n  CONTENTS: write\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "a Run key spelled in a step"           "$W" "${JOB}"$'    steps:\n      - RUN: git push\n'
type_case "a Script key in github-script with"    "$W" "${JOB}"$'    steps:\n      - uses: actions/github-script@v7\n        with:\n          Script: github.rest.git.updateRef({})\n'

# --- review r5 (PR #722): structural keys are plain strings; action documents are checked ---
type_case "a !!binary step key decoding to run"   "$W" "${JOB}"$'    steps:\n      - !!binary cnVu: git push origin HEAD\n'
type_case "a !!binary step key decoding to uses"  "$W" "${JOB}"$'    steps:\n      - !!binary dXNlcw==: stefanzweifel/git-auto-commit-action@v5\n'
type_case "an int key in a job"                   "$W" "${JOB}"$'    1: x\n    steps:\n      - run: make\n'
type_case "a bool key at workflow level (false)"  "$W" $'on: push\nfalse: x\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "a real dotted-İ PERMİSSİONS key"       "$W" $'on: push\nPERMİSSİONS: write-all\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n'
type_case "an action with runs and Runs"          "tools/a/action.yml" $'runs:\n  using: composite\n  steps:\n    - run: echo hi\n      shell: bash\nRuns:\n  using: composite\n  steps:\n    - run: git push\n      shell: bash\n'
type_case "an action with RUNS only"              "tools/a/action.yml" $'RUNS:\n  using: composite\n  steps:\n    - run: git push\n'

# --- L2 condition (PR #722): a module shadow at the repo root cannot blind the gate -------
# The gate runs `python3 -P -`; without -P a stdin script gets the cwd (the repo root) as
# sys.path[0], and this shadow — a full stand-in that reads every workflow as clean — would turn
# a ref-writing workflow into "ok". With -P the real PyYAML is used and the grant is caught.
fixture shadow-yaml
printf 'on: push\npermissions:\n  contents: write\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n' \
  > "$REPO/.github/workflows/w.yml"
cat > "$REPO/yaml.py" <<'PYEOF'
class YAMLError(Exception):
    pass
class _C:
    class ConstructorError(YAMLError):
        pass
constructor = _C
class SafeLoader:
    def construct_object(self, node, deep=False):
        return None
    def construct_mapping(self, node, deep=False):
        return {}
def load(stream, Loader=None):
    return {"on": "push", "jobs": {"a": {"runs-on": "x", "steps": [{"run": "make"}]}}}
safe_load = load
PYEOF
expect "a root yaml.py shadow does not blind the gate (python3 -P)" 1 'workflow permissions: contents: write'

fixture action-push
printf '%s' "$CLEAN" > "$REPO/.github/workflows/ci.yml"
mkdir -p "$REPO/tools/.hidden/act"
printf 'name: a\nruns:\n  using: composite\n  steps:\n    - run: git push\n      shell: bash\n' > "$REPO/tools/.hidden/act/action.yml"
expect "git push in a composite action anywhere (dot-dir too) is refused" 1 'composite action'

fixture action-excluded
printf '%s' "$CLEAN" > "$REPO/.github/workflows/ci.yml"
mkdir -p "$REPO/bench/fixtures/evil"
printf 'runs:\n  using: composite\n  steps:\n    - run: git push\n' > "$REPO/bench/fixtures/evil/action.yml"
expect "the bench/fixtures corpus is excluded" 0 'ok: 1 workflow'

fixture malformed
printf 'on: [push\n' > "$REPO/.github/workflows/bad.yml"
expect "unparseable workflow fails as could-not-run, never clean" 2 'could not check'

fixture empty
rmdir "$REPO/.github/workflows"
expect "no workflows at all fails as nothing-checked" 2 'nothing checked'

fixture no-yaml
printf '%s' "$CLEAN" > "$REPO/.github/workflows/ci.yml"
mkdir -p "$SCRATCH/noyaml"
echo 'raise ImportError("simulated missing PyYAML")' > "$SCRATCH/noyaml/yaml.py"
GATE_ENV="PYTHONPATH=$SCRATCH/noyaml"
expect "missing PyYAML is exit 2, never a skip" 2 'PyYAML is unavailable'

# The real offender, verbatim: loc-baseline-sync.yml as #574 shipped it (14cf77607), kept as a
# fixture so the case runs on a shallow CI checkout too. Fixtures are outside .github/workflows
# and are not action.yml, so the gate never scans this copy in the real tree.
fixture real-574
cp ci/fixtures/workflow-ref-write/loc-baseline-sync-574.yml "$REPO/.github/workflows/loc-baseline-sync.yml"
expect "the real loc-baseline-sync.yml (#574) is refused on both counts" 1 "job 'sync' step 'commit and push' runs \`git push\`"
grep -q 'workflow permissions: contents: write' <<<"$OUT" ||
  fail "real-574: contents: write not reported"

# The real tree passes, for the right reason: every workflow file was read.
CASES=$((CASES + 1))
WANT=$(find .github/workflows -maxdepth 1 -type f \( -iname '*.yml' -o -iname '*.yaml' \) | wc -l | tr -d ' ')
if ! OUT=$(bash "$GATE" 2>&1); then fail "the real tree fails: $OUT"
elif [ "$WANT" -lt 1 ] || ! grep -q "^WORKFLOW-REF-WRITE ok: $WANT workflow(s)" <<<"$OUT"; then
  fail "the real tree passed without reading all $WANT workflow file(s): $OUT"
else pass "the real tree is clean, all $WANT workflow(s) read: $OUT"; fi

echo
if [ "$FAILS" -ne 0 ]; then
  echo "WORKFLOW-REF-WRITE-TEST FAILED: $FAILS of $CASES case(s) failed"
  exit 1
fi
echo "WORKFLOW-REF-WRITE-TEST ok: $CASES case(s) pass"
