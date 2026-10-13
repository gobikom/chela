#!/usr/bin/env bash
# Refuse workflows that let the bot identity write a git ref (chela#713).
#
# The self-hosted runner's job-started hook (/etc/actions-runner-hooks/
# job-started-gobikom-only.sh, gobikom/ops#138) audits EVERY actor that ever touched a PR's
# ref through the activity API and rejects the job when one is not allowlisted. A single
# github-actions[bot] push makes the branch unrunnable for good. loc-baseline-sync (#574)
# did exactly that to four branches on 2026-10-13 (#665 v1-v3, #710). The hook is right; a
# workflow that pushes as the bot is what has to go.
#
# Invariant 1 — github-actions[bot] never writes a git ref here. ENFORCED by the token arm: no
# workflow or job grants GITHUB_TOKEN `contents` anything but read/none, or `write-all`. With
# the repository default token `read` (checked 2026-10-13: `gh api repos/gobikom/chela/
# actions/permissions/workflow` -> "read"), that token cannot create, move or delete a ref,
# whatever a step runs.
#
# Invariant 2 — the gate reads fail-closed. Every value it inspects either has the type
# GitHub requires there or the run is "could not check" (exit 2); a missing required value
# (jobs; a job's steps or uses; a composite action's steps) is exit 2; an explicit null or an
# empty jobs mapping is exit 2; in the structural mappings (workflow, job, step, permissions,
# runs, github-script with) a non-ASCII key or a keyword spelled another way (case, width,
# spaces) is exit 2 — user-named keys (env, with inputs, matrix, outputs, job ids) are not
# touched; any exception is exit 2.
# Exit 1 means one thing only: a violation was found. Exit 0 means every file was read whole.
#
# Defense in depth, best-effort and textual — these catch the obvious shapes early, they do
# not carry Invariant 1: `git push`; ref-writing GitHub API calls (REST git/refs, contents
# PUT, git/commits, merges, update-branch; GraphQL ref/commit/merge mutations; `gh pr merge`,
# `gh pr update-branch`, `gh release create`, `gh repo sync`); `actions/github-script` calling
# a write method; and known commit/push actions.
#
# NOT seen, stated so nobody assumes more:
#   - a write with a PAT or App token passed in from a secret: the actor is the token's owner,
#     not the bot, and the runner hook judges it by its allowlist (this repo has no secrets);
#   - scripts or actions a step calls: only `run:` text and `uses:` names are read;
#   - REST/CLI write forms not in the list above (tags, trees, releases, branch rename, ...):
#     the token arm, not this list, keeps the bot from them;
#   - a repository default token flipped to write: invisible from the tree;
#   - a PR's own new workflow runs before this gate can fail it (pull_request uses the PR's
#     workflows) — the gate keeps such a workflow out of main, it cannot stop that one run;
#   - action.yml under bench/fixtures, target, vendor or .git, and directories reached only
#     through a symlink (the walk does not follow links).
# Over-matching is deliberate and fails closed (`git config push.default`, `$VAR push`, a
# commit message saying "push"); YAML merge keys (`<<`) and duplicate keys are exit 2. A
# workflow that truly must write a ref changes this gate in its own reviewed PR (ci-change
# label), never by rewording around it.
#
# Scope: `.github/workflows/*` with a .yml/.yaml extension, any case (GitHub loads no
# subdirectories), and every action.yml/action.yaml in the tree.
# Exit codes: 0 = clean, 1 = violation, 2 = gate could not run. Never a skip.
# Self-test: ci/test-workflow-ref-write-gate.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

# -P (safe path, Python >= 3.11): a stdin script would otherwise get the cwd — the repo root —
# as sys.path[0], so a PR-supplied root `yaml.py`/`re.py` would replace the real module and
# make this gate read ok (review r7 + L2). -P keeps PYTHONPATH, which the gate-dependency
# harness uses to simulate a missing PyYAML; -I would drop that and hide the hard-fail check.
python3 -P - <<'PY'
import os
import re
import sys
import unicodedata

try:
    import yaml
except ImportError:
    print("WORKFLOW-REF-WRITE FAILED: PyYAML is unavailable, so nothing was checked.")
    print("  Install ci/gate-requirements.txt and re-run; this gate never degrades to a skip.")
    sys.exit(2)


class UniqueKeyLoader(yaml.SafeLoader):
    """safe_load, but a duplicate key is an error: PyYAML keeps the LAST value, and if GitHub
    keeps the first, `permissions: write-all` followed by `permissions: {contents: read}`
    would read clean here and grant write there."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep)


# Key spelling at the STRUCTURAL levels only (review r3 + r4). The gate looks keys up exactly;
# if GitHub ever read `Permissions: write-all` as `permissions`, a grant would pass unseen. So
# in the mappings whose keys are GitHub keywords the gate reads — the workflow, a job, a step,
# a permissions block, a composite action's runs, github-script's with — a non-ASCII key, or a
# key that normalises (NFKC, casefold, strip, dotless i) to a keyword the gate reads but is not
# spelled that way, is could-not-check; so are two keys that normalise alike. User-named keys
# (env, other actions' with inputs, matrix, outputs, inputs, job ids) are never touched:
# `env: {SCRIPT: x, Path: a, PATH: b}` is a legitimate workflow.
LEVEL_KEYS = {
    "workflow": {"on", "permissions", "jobs"},
    "action": {"runs"},
    "job": {"permissions", "steps", "uses"},
    "step": {"run", "uses", "with"},
    "permissions": {"contents"},
    "runs": {"using", "steps"},
    "with": {"script"},
}


def normalise(key):
    return unicodedata.normalize("NFKC", key).replace("ı", "i").casefold().replace("i̇", "i").strip()


def check_keys(mapping, level, where):
    seen = set()
    for key in mapping:
        if not isinstance(key, str):
            # A structural key is a plain string (review r5: `!!binary cnVu` decodes to b'run'
            # and `.get("run")` would miss it). The one exception is YAML 1.1 reading the
            # workflow's `on` as True.
            if not (level == "workflow" and key is True):
                broken.append(f"{where} key {key!r} is a {type(key).__name__}, not a string")
            continue
        norm = normalise(key)
        if not key.isascii():
            broken.append(f"{where} key {key!r} is not ASCII")
        elif norm in LEVEL_KEYS[level] and key != norm:
            broken.append(f"{where} key {key!r} is {norm!r} spelled another way")
        if norm in LEVEL_KEYS[level]:
            if norm in seen:
                broken.append(f"{where} has {norm!r} twice (as {key!r})")
            seen.add(norm)


EXCLUDED = (("bench", "fixtures"), ("target",), ("vendor",), (".git",))
PUSH = re.compile(r"\bgit\b[^\n;&|]*\bpush\b|\$\{?\w+\}?\s+push\b")
API = re.compile(r"\bgh\s+api\b|api\.github\.com")
# `merges` and `update-branch` only ever write. `git/refs`, `contents/` and `git/commits` are
# also read, so they count when the call writes: an explicit POST/PATCH/PUT/DELETE, or a gh api
# field / curl data flag (separate `-f x=y`, `--field=x`, glued `-fref=x`, curl `-d@file`),
# which makes the request a POST.
ALWAYS_WRITE = re.compile(r"/merges\b|update-branch")
REF_PATHS = re.compile(r"git/refs|/contents/|git/commits")
WRITE_HINT = re.compile(
    r"(?:-X\s*|--method[ =]\s*|--request[ =]\s*)[\"']?(?:POST|PATCH|PUT|DELETE)\b"
    r"|\s(?:-f|-F|--field|--raw-field|--input|-d|--data(?:-raw|-binary)?)(?:\s|=)"
    r"|\s-[fF][A-Za-z_][\w.-]*="
    r"|\s-d@",
    re.I)
GRAPHQL_WRITE = re.compile(
    r"\bmutation\b[\s\S]*\b(?:createCommitOnBranch|createRef|updateRefs?|deleteRef|mergeBranch"
    r"|mergePullRequest|updatePullRequestBranch|enablePullRequestAutoMerge)\b")
CLI_REF_WRITE = re.compile(
    r"\bgh\s+(?:pr\s+(?:merge|update-branch)|release\s+create|repo\s+sync)\b")
GITHUB_SCRIPT = "actions/github-script"
JS_WRITE = re.compile(
    r"\b(?:createRef|updateRef|deleteRef|createCommit|createTree|createOrUpdateFileContents"
    r"|deleteFile|merge|updateBranch|createRelease|createTag|mergeUpstream)\s*\(|\bmutation\b")
PUSH_ACTIONS = {
    "stefanzweifel/git-auto-commit-action", "ad-m/github-push-action", "endbug/add-and-commit",
    "peter-evans/create-pull-request", "github-actions-x/commit", "actions-js/push",
    "planetscale/ghcommit-action", "swinton/commit",
}
MISSING = object()

files, violations, broken = [], [], []


def want(value, types, where, required=False):
    """Invariant 2 in one place: the value has the type GitHub requires, or the run is
    could-not-check. Returns the value, or None when absent (and allowed to be) or wrong.
    A key that is present with no value (YAML null) is never "absent": GitHub rejects it, and
    reading it as absent would let a half-written job or step pass as read (review r3)."""
    if value is MISSING:
        if required:
            broken.append(f"{where} is missing")
        return None
    if value is None:
        broken.append(f"{where} is null")
        return None
    if not isinstance(value, types):
        names = "/".join(t.__name__ for t in (types if isinstance(types, tuple) else (types,)))
        broken.append(f"{where} is a {type(value).__name__}, not a {names}")
        return None
    return value


def api_ref_write(text):
    if CLI_REF_WRITE.search(text):
        return True
    if not API.search(text):
        return False
    return bool(ALWAYS_WRITE.search(text) or GRAPHQL_WRITE.search(text)
                or (REF_PATHS.search(text) and WRITE_HINT.search(text)))


def excluded(rel):
    parts = tuple(p for p in rel.split(os.sep) if p)
    return any(parts[: len(e)] == e for e in EXCLUDED)


def walk_error(error):
    # os.walk drops a directory it cannot list unless told otherwise; an action.yml inside it
    # would never be scanned while the gate printed ok.
    broken.append(f"{getattr(error, 'filename', '?')}: {type(error).__name__}: {error}")


def discover():
    wf_dir = os.path.join(".github", "workflows")
    if os.path.isdir(wf_dir):
        try:
            names = sorted(os.listdir(wf_dir))
        except OSError as error:
            broken.append(f"{wf_dir}: {type(error).__name__}: {error}")
            names = []
        for name in names:
            if name.lower().endswith((".yml", ".yaml")):
                files.append(("workflow", os.path.join(wf_dir, name)))
    for root, dirs, names in os.walk(".", onerror=walk_error):
        rel_root = os.path.relpath(root, ".")
        dirs[:] = sorted(d for d in dirs if not excluded(os.path.normpath(os.path.join(rel_root, d))))
        for name in sorted(names):
            if name.lower() in ("action.yml", "action.yaml"):
                files.append(("action", os.path.normpath(os.path.join(rel_root, name))))


def check_permissions(where, perms):
    perms = want(perms, (str, dict), f"{where} permissions")
    if isinstance(perms, dict):
        check_keys(perms, "permissions", f"{where} permissions")
    if isinstance(perms, str):
        if perms.strip().lower() == "write-all":
            violations.append(f"{where} permissions: write-all")
    elif isinstance(perms, dict):
        for key, value in perms.items():
            if not isinstance(key, str):
                broken.append(f"{where} permissions key {key!r} is a {type(key).__name__}")
            elif key.strip().lower() == "contents":
                value = want(value, str, f"{where} permissions.contents", required=True)
                if value is not None and value.strip().lower() not in ("read", "none"):
                    violations.append(f"{where} permissions: contents: {value.strip().lower()}")


def check_steps(where, steps, required):
    steps = want(steps, list, f"{where} steps", required=required)
    for i, step in enumerate(steps or []):
        step = want(step, dict, f"{where} step {i + 1}")
        if step is None:
            continue
        check_keys(step, "step", f"{where} step {i + 1}")
        name = step.get("name") if isinstance(step.get("name"), str) else f"step {i + 1}"
        here = f"{where} step {name!r}"
        run = want(step.get("run", MISSING), str, f"{here} run")
        if run is not None:
            text = run.replace("\\\n", " ")
            if PUSH.search(text):
                violations.append(f"{here} runs `git push`")
            if api_ref_write(text):
                violations.append(f"{here} writes a ref through the GitHub API")
        uses = want(step.get("uses", MISSING), str, f"{here} uses")
        if uses is not None:
            action = uses.split("@", 1)[0].strip().lower()
            if action in PUSH_ACTIONS:
                violations.append(f"{here} uses {action}, which commits/pushes")
            if action == GITHUB_SCRIPT:
                # github-script requires `script`; without it there is nothing to judge.
                with_ = want(step.get("with", MISSING), dict, f"{here} with", required=True)
                if with_ is not None:
                    check_keys(with_, "with", f"{here} with")
                script = want((with_ or {}).get("script", MISSING), str, f"{here} with.script",
                              required=with_ is not None)
                if script is not None and JS_WRITE.search(script):
                    violations.append(f"{here} github-script calls a write method")


def check_file(kind, path):
    with open(path, encoding="utf-8") as fh:
        doc = yaml.load(fh, Loader=UniqueKeyLoader)
    doc = want(doc, dict, f"{path}", required=True)
    if doc is None:
        return
    check_keys(doc, kind, f"{path}: {kind}")
    if kind == "workflow":
        check_permissions(f"{path}: workflow", doc.get("permissions", MISSING))
        jobs = want(doc.get("jobs", MISSING), dict, f"{path}: jobs", required=True)
        for job_id, job in (jobs or {}).items():
            where = f"{path}: job {job_id!r}"
            job = want(job, dict, where)
            if job is None:
                continue
            check_keys(job, "job", where)
            check_permissions(where, job.get("permissions", MISSING))
            # A job runs steps or calls a reusable workflow; one of them must be there.
            check_steps(where, job.get("steps", MISSING), required="uses" not in job)
            want(job.get("uses", MISSING), str, f"{where} uses")
        if jobs is not None and not jobs:
            broken.append(f"{path}: jobs is empty")
    else:
        runs = want(doc.get("runs", MISSING), dict, f"{path}: runs", required=True)
        if runs is not None:
            check_keys(runs, "runs", f"{path}: runs")
            using = want(runs.get("using", MISSING), str, f"{path}: runs.using", required=True)
            check_steps(f"{path}: composite action", runs.get("steps", MISSING),
                        required=(using or "").strip().lower() == "composite")


def main():
    discover()
    for kind, path in files:
        try:
            check_file(kind, path)
        except Exception as error:  # Invariant 2: a file the gate cannot read whole is exit 2
            broken.append(f"{path}: {type(error).__name__}: {error}")
    if broken:
        print("WORKFLOW-REF-WRITE FAILED: could not check, so this is not a pass:")
        for line in broken:
            print("  " + line)
        sys.exit(2)
    if violations:
        print("WORKFLOW-REF-WRITE FAILED: a workflow can write a git ref as the bot (chela#713). A bot")
        print("  push makes the PR branch unrunnable on the self-hosted runner for good. Report drift")
        print("  instead and let the author push; a real need changes this gate in its own PR:")
        for line in violations:
            print("  " + line)
        sys.exit(1)
    workflows = sum(1 for k, _ in files if k == "workflow")
    if workflows == 0:
        print("WORKFLOW-REF-WRITE FAILED: no workflow found under .github/workflows — nothing checked.")
        sys.exit(2)
    print(f"WORKFLOW-REF-WRITE ok: {workflows} workflow(s), {len(files) - workflows} composite action(s);"
          " no contents: write, no write-all, no git push, no API ref write, no push action")


try:
    main()
except SystemExit:
    raise
except BaseException as error:  # Invariant 2: never exit 1 (violation) for a crash
    print(f"WORKFLOW-REF-WRITE FAILED: could not check, so this is not a pass: {type(error).__name__}: {error}")
    sys.exit(2)
PY
