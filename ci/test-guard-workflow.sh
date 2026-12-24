#!/usr/bin/env bash
# Golden test for .github/workflows/gate-rules-guard.yml after the Actions-cost batch (chela,
# 2026-11-25): the three hosted pull_request_target guards (gate-rules, ci-integrity,
# bench-branch) are steps of ONE job, so a PR event bills one hosted minute.
#
# Invariant: every PR event that triggered any of the three guards still runs all three checks
# with the same inputs; the job fails iff any check fails; no event can hide an earlier failure
# behind a passing or skipped check-run of the same name (no job-level `if:`).
#
# How it is pinned: the WHOLE parsed workflow (every key, every value, step order) is compared
# with deep == against the golden document below, so any edit to the workflow (a `|| true`, a
# `shell:` override, an env rewire, an extra step, continue-on-error, a job-level if, ...) must
# edit this golden copy in the same PR. The workflow needs `ci-change` + `gate-rules-change` (both
# guards list it); this test needs `ci-change` (ci-integrity GUARDED_FILES), so the change is
# visible to a reviewer. Mutation fixtures M1-M14 plus the text-level mutations below prove the comparison rejects each family.
#
# The loader accepts only a literal, plain, lowercase `on` as a boolean key: `true:`/`yes:`/`On:`/`off:` etc.
# parse as YAML 1.1 booleans here but are plain strings to GitHub (no trigger), so they fail to load (#1090).
# Plain `python3` (not -I) on purpose: ci/test-gate-dependencies.sh hides PyYAML with a
# PYTHONPATH shim, which -I would ignore. Missing PyYAML fails closed (exit 2).
# Plan: ~/.task-state/psak/plans/chela-actions-cost-guards.plan.md (Amendment v4, PR-A).
set -euo pipefail
# #164 round 2 (A-I1): python 3.11+ (CI) keeps the cwd and a script's own directory off
# sys.path, so a PR-planted json.py / yaml.py / re.py cannot replace a module the python in
# this file imports. Not -I: -I also drops PYTHONPATH, which the gate-dependency self-test uses to
# simulate a missing PyYAML, and the user site, where a local PyYAML may live.
export PYTHONSAFEPATH=1
cd "$(dirname "$0")/.."

python3 - <<'PY'
import sys
if sys.path and sys.path[0] in ("", "."):  # #164 r2 (A-I1): never import from the cwd, the repo root
    del sys.path[0]
import copy, difflib, json, os, re, subprocess, sys

try:
    import yaml
except ImportError:
    print("GUARD-WORKFLOW FAIL: PyYAML is required (fail closed, no text fallback)")
    sys.exit(2)

WORKFLOW = ".github/workflows/gate-rules-guard.yml"
CANCEL = "${{ !cancelled() }}"

GOLDEN = json.loads(r"""
{
 "name": "gate-rules-guard",
 "permissions": {
  "contents": "read",
  "pull-requests": "read"
 },
 "jobs": {
  "gate-rules-guard": {
   "runs-on": "ubuntu-latest",
   "timeout-minutes": 10,
   "steps": [
    {
     "uses": "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
     "with": {
      "fetch-depth": 0
     }
    },
    {
     "name": "fetch PR head (objects only \u2014 never checked out, never executed)",
     "env": {
      "HEAD_SHA": "${{ github.event.pull_request.head.sha }}"
     },
     "run": "git -c core.hooksPath=/dev/null fetch --no-tags --quiet origin \"$HEAD_SHA\""
    },
    {
     "name": "gate-rules guard",
     "env": {
      "BASE_SHA": "${{ github.event.pull_request.base.sha }}",
      "HEAD_SHA": "${{ github.event.pull_request.head.sha }}",
      "PR_NUMBER": "${{ github.event.pull_request.number }}",
      "GH_REPO": "${{ github.repository }}",
      "GH_TOKEN": "${{ github.token }}"
     },
     "shell": "bash",
     "run": "HAS_LABEL=$(gh pr view \"$PR_NUMBER\" -R \"$GH_REPO\" --json labels --jq 'any(.labels[]; .name == \"gate-rules-change\")')\ncase \"$HAS_LABEL\" in\n  true|false) ;;\n  *) echo \"GATE-RULES-GUARD FAIL: label lookup returned '$HAS_LABEL', expected true or false\"; exit 1 ;;\nesac\nHAS_LABEL=\"$HAS_LABEL\" scripts/gate-rules-guard.sh \"$BASE_SHA\" \"$HEAD_SHA\"\n"
    },
    {
     "name": "gate-rules guard self-test",
     "if": "${{ !cancelled() }}",
     "run": "ci/test-gate-rules-guard.sh"
    },
    {
     "name": "ci-integrity guard",
     "if": "${{ !cancelled() }}",
     "env": {
      "BASE_SHA": "${{ github.event.pull_request.base.sha }}",
      "HEAD_SHA": "${{ github.event.pull_request.head.sha }}",
      "PR_NUMBER": "${{ github.event.pull_request.number }}",
      "GH_REPO": "${{ github.repository }}",
      "GH_TOKEN": "${{ github.token }}"
     },
     "shell": "bash",
     "run": "if ! HAS_LABEL=$(gh pr view \"$PR_NUMBER\" -R \"$GH_REPO\" --json labels --jq 'any(.labels[]; .name == \"ci-change\")' 2>&1); then\n  echo \"CI-INTEGRITY-GUARD FAIL: label lookup failed for PR #$PR_NUMBER in $GH_REPO: $HAS_LABEL\"\n  exit 1\nfi\ncase \"$HAS_LABEL\" in\n  true|false) ;;\n  *) echo \"CI-INTEGRITY-GUARD FAIL: label lookup returned '$HAS_LABEL', expected true or false\"; exit 1 ;;\nesac\nHAS_LABEL=\"$HAS_LABEL\" scripts/ci-integrity-guard.sh \"$BASE_SHA\" \"$HEAD_SHA\"\n"
    },
    {
     "name": "ci-integrity guard self-test",
     "if": "${{ !cancelled() }}",
     "run": "ci/test-ci-integrity-guard.sh"
    },
    {
     "name": "bench/** only from a bench/* branch (chela#647)",
     "if": "${{ !cancelled() }}",
     "env": {
      "GH_TOKEN": "${{ github.token }}",
      "REPO": "${{ github.repository }}",
      "PR_NUMBER": "${{ github.event.pull_request.number }}",
      "HEAD_REF": "${{ github.event.pull_request.head.ref }}",
      "HEAD_SHA": "${{ github.event.pull_request.head.sha }}"
     },
     "run": "set -euo pipefail\n# A failed API call fails this step (set -e on each assignment) \u2014 never \"no files\".\n# The list is judged only if the PR still points at the head this run was triggered\n# for, before AND after reading it; a newer push gets its own run.\nsame_head() {\n  local now\n  now=$(gh api \"repos/$REPO/pulls/$PR_NUMBER\" --jq '.head.sha')\n  [ \"$now\" = \"$HEAD_SHA\" ] || {\n    echo \"BENCH-BRANCH FAIL: PR head moved ($HEAD_SHA -> $now) while reading; re-run on the new head\"\n    exit 1\n  }\n}\nsame_head\nexpected=$(gh api \"repos/$REPO/pulls/$PR_NUMBER\" --jq '.changed_files')\ngh api \"repos/$REPO/pulls/$PR_NUMBER/files\" --paginate \\\n  --jq '.[] | [.filename, (.previous_filename // \"\")] | @tsv' > \"$RUNNER_TEMP/files.tsv\"\nsame_head\nscripts/bench-branch-check.sh \"$RUNNER_TEMP/files.tsv\" \"$expected\" \"$HEAD_REF\"\n"
    },
    {
     "name": "guard-workflow golden self-test",
     "if": "${{ !cancelled() }}",
     "run": "ci/test-guard-workflow.sh"
    }
   ]
  }
 },
 "on": {
  "pull_request_target": {
   "types": [
    "opened",
    "synchronize",
    "reopened",
    "labeled",
    "unlabeled",
    "edited"
   ]
  }
 }
}
""")

class StrictLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys (safe_load keeps the last one silently)."""

def _no_dupes(loader, node, deep=False):
    seen = set()
    for k, _ in node.value:
        key = loader.construct_object(k, deep=True)
        # PyYAML (YAML 1.1) turns on/yes/true/off/no/false... into bools; GitHub reads only a literal
        # `on` as the trigger, so any other boolean-key spelling would pass here yet mean "no trigger".
        # The RAW source slice must be exactly `on` (a `!!bool on` tag makes the slice start at the tag);
        # no source buffer means we cannot prove it, so fail closed.
        if isinstance(key, bool):
            buf = k.start_mark.buffer
            raw = None if buf is None else buf[k.start_mark.index:k.end_mark.index]
            if raw != "on":
                raise yaml.constructor.ConstructorError(None, None,
                    f"boolean mapping key spelled {raw!r}; only a literal `on` is accepted", k.start_mark)
        if key in seen:
            raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", k.start_mark)
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)

StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_dupes)

def normalise(doc):
    # YAML 1.1: a bare `on` key parses as boolean True. Both spellings present = ambiguous.
    if isinstance(doc, dict) and True in doc:
        if "on" in doc:
            raise ValueError("both a bare `on` and a quoted 'on' key are present")
        doc = dict(doc)
        doc["on"] = doc.pop(True)
    return doc

def load_text(text):
    return normalise(yaml.load(text, Loader=StrictLoader))

def canon(doc):
    return json.dumps(doc, indent=1, sort_keys=True).splitlines()

def check(doc):
    """Return a list of failures; empty means the document is exactly the golden one."""
    fails = []
    if canon(doc) != canon(GOLDEN):
        fails.append("document differs from the golden copy:\n" + "\n".join(
            difflib.unified_diff(canon(GOLDEN), canon(doc), "golden", "workflow", lineterm="", n=2)))
    # Intent asserts on the DOCUMENT UNDER TEST, so they hold even if a PR edits the golden copy too.
    try:
        job = doc["jobs"]["gate-rules-guard"]
        steps = job["steps"]
        first = next(i for i, s in enumerate(steps) if s.get("name") == "gate-rules guard")
    except (KeyError, TypeError, StopIteration, AttributeError):
        return fails + ["document has no gate-rules-guard job with a 'gate-rules guard' step"]
    for i, s in enumerate(steps):
        if i <= first and "if" in s:
            fails.append(f"step {i} at or before the first guard has an if")
        if i > first and s.get("if") != CANCEL:
            fails.append(f"step {i} lacks if: {CANCEL}")
        if "uses" not in s and not s.get("run"):
            fails.append(f"step {i} has no run")
        if "${{" in str(s.get("run", "")):
            fails.append(f"step {i} interpolates an expression inside run:")
        if "ref" in (s.get("with") or {}):
            fails.append(f"step {i} checks out an explicit ref (PR head must never be checked out)")
    if job.get("runs-on") != "ubuntu-latest" or "if" in job:
        fails.append("job must be ubuntu-latest with no job-level if")
    if list((doc.get("on") or {}).keys()) != ["pull_request_target"]:
        fails.append("trigger must be exactly pull_request_target")
    if doc.get("permissions") != {"contents": "read", "pull-requests": "read"}:
        fails.append("workflow permissions must be contents: read, pull-requests: read")
    return fails

# --- the real workflow must equal the golden copy -------------------------------------------
real_text = open(WORKFLOW).read()
real = load_text(real_text)
bad = check(real)
if bad:
    print("GUARD-WORKFLOW FAIL: " + WORKFLOW)
    for b in bad:
        print(b)
    sys.exit(1)

# --- mutation fixtures: each mutated copy of the real workflow MUST be rejected --------------
def mutated(fn):
    d = copy.deepcopy(real)
    fn(d)
    # round-trip through YAML text, like a real edit would be
    return load_text(yaml.safe_dump(d, sort_keys=False))

def job(d):
    return d["jobs"]["gate-rules-guard"]

def step(d, name):
    return next(s for s in job(d)["steps"] if s.get("name") == name)

MUTANTS = {
    "M1 `|| true` on a self-test run": lambda d: step(d, "ci-integrity guard self-test").__setitem__("run", step(d, "ci-integrity guard self-test")["run"].rstrip("\n") + " || true\n"),
    "M2 `|| true` on the bench run": lambda d: step(d, "bench/** only from a bench/* branch (chela#647)").__setitem__("run", step(d, "bench/** only from a bench/* branch (chela#647)")["run"].rstrip("\n") + " || true\n"),
    "M3 shell: 'true {0}' on a guard step": lambda d: step(d, "ci-integrity guard self-test").__setitem__("shell", "true {0}"),
    "M4 BASE_SHA set to the head sha": lambda d: step(d, "gate-rules guard")["env"].__setitem__("BASE_SHA", "${{ github.event.pull_request.head.sha }}"),
    "M5 extra `exit 0` step before the first guard": lambda d: job(d)["steps"].insert(2, {"name": "x", "run": "exit 0"}),
    "M6 continue-on-error on a step": lambda d: step(d, "gate-rules guard").__setitem__("continue-on-error", True),
    "M7 job-level if (after steps)": lambda d: job(d).__setitem__("if", "${{ github.event.action == 'labeled' }}"),
    "M8 job permissions write-all": lambda d: job(d).__setitem__("permissions", "write-all"),
    "M9 step if: false": lambda d: step(d, "bench/** only from a bench/* branch (chela#647)").__setitem__("if", False),
    "M10 a step removed": lambda d: job(d)["steps"].pop(),
    "M11 trigger type dropped": lambda d: d["on"]["pull_request_target"].__setitem__("types", ["opened"]),
    "M13 PR head checked out (pwn-request)": lambda d: job(d)["steps"][0]["with"].__setitem__("ref", "${{ github.event.pull_request.head.sha }}"),
    "M14 trigger swapped to pull_request": lambda d: d.__setitem__("on", {"pull_request": d["on"]["pull_request_target"]}),
    "M12 timeout lowered": lambda d: job(d).__setitem__("timeout-minutes", 5),
}
# positive control: the identity round-trip must pass, so a rejection below means a real difference
assert not check(mutated(lambda d: None)), "harness: identity round-trip is rejected"
# duplicate keys (text-level mutations the dict round-trip cannot express) must fail to load
BK = "boolean mapping key"
def _on(spelling):
    return real_text.replace("\non:\n", "\n" + spelling + ":\n", 1)
TEXT_MUTANTS = (
    ("duplicate step key", real_text.replace("      - name: gate-rules guard\n", "      - name: gate-rules guard\n        name: gate-rules guard\n", 1), yaml.constructor.ConstructorError, "duplicate key"),
    ("duplicate on key", real_text + "\non:\n  push: null\n", yaml.constructor.ConstructorError, "duplicate key"),
    ("on and 'on' both present", real_text + "\n'on':\n  push: null\n", ValueError, "both a bare"),
    ("trigger key spelled `true`", _on("true"), yaml.constructor.ConstructorError, BK),
    ("trigger key spelled `yes`", _on("yes"), yaml.constructor.ConstructorError, BK),
    ("trigger key spelled `On`", _on("On"), yaml.constructor.ConstructorError, BK),
    ("trigger key spelled `ON`", _on("ON"), yaml.constructor.ConstructorError, BK),
    ("trigger key spelled `off`", _on("off"), yaml.constructor.ConstructorError, BK),
    ("trigger key tagged `!!bool on`", _on("!!bool on"), yaml.constructor.ConstructorError, BK),
)
for label, txt, want, why in TEXT_MUTANTS:
    if txt == real_text:
        print("GUARD-WORKFLOW FAIL: harness: text mutation '" + label + "' changed nothing")
        sys.exit(1)
    try:
        load_text(txt)
    except want as e:
        if why in str(e):
            continue
        print("GUARD-WORKFLOW FAIL: " + label + " rejected for the wrong reason: " + str(e).splitlines()[0])
        sys.exit(1)
    except Exception as e:
        print("GUARD-WORKFLOW FAIL: " + label + " rejected for the wrong reason: " + type(e).__name__)
        sys.exit(1)
    print("GUARD-WORKFLOW FAIL: loader accepted a " + label)
    sys.exit(1)
survivors = [name for name, fn in MUTANTS.items() if not check(mutated(fn))]
if survivors:
    print("GUARD-WORKFLOW FAIL: mutation(s) NOT rejected by the golden comparison:")
    for s in survivors:
        print("  -", s)
    sys.exit(1)

fails = []
# --- B5: the two old workflows are gone and nothing live refers to them ----------------------
for old in (".github/workflows/ci-integrity-guard.yml", ".github/workflows/bench-branch-guard.yml"):
    if os.path.exists(old):
        fails.append(f"B5: {old} still exists")
gr = subprocess.run(["git", "grep", "-n", "-E", r"ci-integrity-guard\.yml|bench-branch-guard",
                     "--", ".", ":!.prp-output", ":!ci/test-guard-workflow.sh"],
                    capture_output=True, text=True)
if gr.returncode not in (0, 1):
    fails.append(f"B5: git grep failed (rc {gr.returncode}): {gr.stderr.strip()}")
for line in gr.stdout.splitlines():
    fails.append(f"B5: live reference to a deleted workflow: {line}")

# --- B6: tui-matrix is weekly; its push/pull_request triggers are untouched -------------------
tmd = load_text(open(".github/workflows/tui-matrix.yml").read())
tmon = tmd.get("on") or {}
if tmon.get("schedule") != [{"cron": "0 20 * * 0"}]:
    fails.append("B6: tui-matrix must have exactly one cron, '0 20 * * 0' (weekly)")
if "push" not in tmon or "pull_request" not in tmon or "workflow_dispatch" not in tmon:
    fails.append("B6: tui-matrix push/pull_request/workflow_dispatch triggers changed")
_old = copy.deepcopy(tmd); _old["on"]["schedule"] = [{"cron": "0 20 * * *"}]
if _old["on"].get("schedule") == [{"cron": "0 20 * * 0"}]:
    fails.append("B6 harness: daily-cron negative control not distinguished")
if fails:
    print("GUARD-WORKFLOW FAIL:")
    for f in fails:
        print("  -", f)
    sys.exit(1)

print(f"SELF-TEST ok: gate-rules-guard.yml equals the golden document (one hosted job, all three guards, union of triggers); {len(MUTANTS)} mutations and {len(TEXT_MUTANTS)} text mutations rejected; the two old workflows are gone and unreferenced; tui-matrix is weekly")
PY
