#!/usr/bin/env bash
# Reject GitHub Actions expression injection: no `${{ ... }}` may appear inside a `run:`
# block in any workflow.
#
# GitHub substitutes `${{ }}` textually before bash starts, so any attacker-influenced
# value placed there is executed as code. Branch names, PR titles, and author names all
# qualify — a branch named `$(<x)` bypassed the bench-separation gate exactly this way
# (PR #20 review F1). The safe pattern is an `env:` block plus `"$VAR"` in the script,
# because bash then treats the value as data.
#
# `if:`, `env:`, and `with:` values are evaluated by GitHub rather than by bash and are
# therefore allowed to use expressions.
#
# ONE EXCEPTION worth knowing: `with.script` for `actions/github-script` is a JavaScript
# sink — an expression there is executed, exactly like one in `run:`. No workflow here uses
# that action today, so this gate does not check it; if one is ever added, extend the scan
# to `with.script` rather than assuming `with:` is uniformly safe.
#
# Exit codes: 0 = clean, 1 = violation found, 2 = gate could not run (missing dependency).
# A missing dependency is a FAILURE, never a skip — see the ImportError branch.
set -euo pipefail
# #164 round 2 (A-I1): python 3.11+ (CI) keeps the cwd and a script's own directory off
# sys.path, so a PR-planted json.py / yaml.py / re.py cannot replace a module the python in
# this file imports. Not -I: -I also drops PYTHONPATH, which the gate-dependency self-test uses to
# simulate a missing PyYAML, and the user site, where a local PyYAML may live.
export PYTHONSAFEPATH=1
cd "$(dirname "$0")/.."

python3 - "$@" <<'PY'
import sys
if sys.path and sys.path[0] in ("", "."):  # #164 r2 (A-I1): never import from the cwd, the repo root
    del sys.path[0]
import os
import sys

try:
    import yaml
except ImportError:
    # HARD FAIL, never a skip. This is a security gate: if it cannot parse the
    # workflows it has verified nothing, and exiting 0 would paint CI green over an
    # unchecked tree. Exit 2 distinguishes "gate is broken" from "gate found a
    # violation" (exit 1).
    print("WORKFLOW-INJECTION FAILED: PyYAML is unavailable, so the workflows could")
    print("  not be parsed. This gate must never degrade to a skip — install PyYAML")
    print("  (pip install pyyaml / apt-get install python3-yaml) and re-run.")
    sys.exit(2)

failures = []
checked = 0

# Composite actions have `run:` steps too, and a `${{ }}` there is just as executable.
#
# Scan action definitions ANYWHERE in the repo, not just `.github/actions/`. `uses: ./path`
# accepts any path, so a `tools/my-action/action.yml` is equally live — and scoping the glob
# to where actions usually live rather than where they CAN live left exactly that unscanned
# (review R2-L2, then R3 vector 2 which reproduced the miss).
# Paths excluded from the sweep:
#   bench/fixtures/  deliberately-vulnerable evaluation corpus. A repo-wide scan would fail
#                    the gate on our own test data — the fixtures are SUPPOSED to contain
#                    injections. (Executor must not touch bench/** anyway.)
#   target/          build output, never workflow input.
#   vendor/          pristine upstream snapshots, never executed by our CI.
#   .git/            object store; not source.
#
# Compared COMPONENT-WISE, not as string prefixes: ".github".startswith(".git") is True, so
# a naive prefix test prunes the workflows directory and the gate reports "0 run: steps" —
# a scan that checks nothing while printing ok. Same trap as `/workspace-evil` passing a
# naive `starts_with` in the path-confinement work.
EXCLUDED_PREFIXES = (
    ("bench", "fixtures"),
    ("target",),
    ("vendor",),
    (".git",),
)


def is_excluded(rel_path):
    parts = tuple(p for p in rel_path.split(os.sep) if p)
    return any(parts[: len(prefix)] == prefix for prefix in EXCLUDED_PREFIXES)


REPO_ROOT = os.path.realpath(".")
unreadable = []      # discovered-but-unparseable: the gate cannot see inside these
outside_tree = []    # symlinked directories leaving the repository: not followed, but SAID


def within_repo(path):
    real = os.path.realpath(path)
    return real == REPO_ROOT or real.startswith(REPO_ROOT + os.sep)


def excluded_either_way(rel_path, full_path):
    """Exclusion applies to the walked name AND to what that name really resolves to.

    A symlink gives a directory a second name, and the second name is not automatically
    inside an excluded prefix — so `link -> bench/fixtures/evilaction` would drag the
    deliberately-vulnerable eval corpus into scope under a clean path and fail the gate on
    our own test data. Resolving first keeps the exclusion about WHOSE CODE THIS IS, which is
    what it was always for.

    This does not reopen the hole the force-scan closes. That mechanism asks a different
    question — does CI EXECUTE this? — and a `uses: ./link` still pulls the target in
    regardless of either name, because isfile() follows symlinks. Verified both ways in
    ci/test-workflow-injection.sh.
    """
    if is_excluded(rel_path):
        return True
    if within_repo(full_path):
        return is_excluded(os.path.relpath(os.path.realpath(full_path), REPO_ROOT))
    return False

# Walk the tree instead of globbing.
#
# `glob` does not descend into dot-directories, so `**/action.yml` silently skips
# `.github/actions/**`, `.hidden/**`, `tools/.hidden/**` — i.e. a repo-wide pattern that
# LOOKS strictly broader is secretly narrower. Adding an explicit `.github/**` glob beside
# it only patches the one dot-directory you thought of; `uses: ./.hidden` is still valid.
#
# So the mechanism is replaced rather than its blind spots enumerated: os.walk yields
# dot-directories, and pruning happens explicitly against EXCLUDED_PREFIXES. Coverage no
# longer depends on a pattern's hidden-file policy — the same move that replaced
# import-pattern discovery in ci/test-gate-dependencies.sh.
#
# followlinks, with the two hazards that come with it handled rather than avoided:
#   cycles  — a link pointing at one of its own ancestors makes os.walk recurse forever, and
#             a link to an already-walked directory enumerates its contents twice under a
#             second name. Directories are keyed by (device, inode) and visited once.
#   escape  — a link out of the repository would scan somebody else's workflows as though
#             they were ours. `.prp -> ../prp-framework` exists in this very workspace. Those
#             are not followed, and they are REPORTED and counted in the summary line, so the
#             gate's claim describes the tree it actually walked.
#
# Note what followlinks does NOT buy here, stated so the next reader does not assume more:
# this walk starts at the repository root, so every real directory in the tree is already
# reached under its own name and no in-repo content hides behind a link. The value is that
# the policy is now explicit and tested instead of being an accident of the walk root.
def _walk_error(error):
    """os.walk swallows scandir failures unless given this.

    The default is `onerror=None`, which DISCARDS the exception and simply stops descending —
    a directory the gate could not list disappears from the scan and the run still prints ok.
    Found while testing the cycle guard: a symlink loop does not hang, it walks until the path
    exceeds PATH_MAX and then quietly ends, so "the walk terminated" and "the walk finished"
    looked identical. Permission-denied has the same shape and is the likelier one in practice.
    """
    unreadable.append((getattr(error, "filename", "?"), f"{type(error).__name__}: {error}"))


def discover_yaml_files():
    found = []
    visited = set()
    root_stat = os.stat(".")
    visited.add((root_stat.st_dev, root_stat.st_ino))
    for dirpath, dirnames, filenames in os.walk(
        ".", topdown=True, followlinks=True, onerror=_walk_error
    ):
        rel_dir = os.path.relpath(dirpath, ".")
        rel_dir = "" if rel_dir == "." else rel_dir
        # Prune in place so os.walk does not descend into excluded trees at all.
        keep = []
        for name in dirnames:
            full = os.path.join(dirpath, name)
            rel = os.path.join(rel_dir, name) if rel_dir else name
            if excluded_either_way(rel, full):
                continue
            if not within_repo(full):
                outside_tree.append(rel)
                continue
            try:
                stat = os.stat(full)
            except OSError as error:
                unreadable.append((rel, f"{type(error).__name__}: {error}"))
                continue
            key = (stat.st_dev, stat.st_ino)
            if key in visited:
                continue  # already walked under another name, or a link cycle closes here
            visited.add(key)
            keep.append(name)
        dirnames[:] = keep
        for name in filenames:
            rel = os.path.join(rel_dir, name) if rel_dir else name
            if excluded_either_way(rel, os.path.join(dirpath, name)):
                continue
            # Workflow definitions, plus action definitions wherever they live.
            if name in ("action.yml", "action.yaml"):
                found.append(rel)
            elif rel_dir == os.path.join(".github", "workflows") and name.endswith(
                (".yml", ".yaml")
            ):
                found.append(rel)
    return found


def local_uses_targets(doc):
    """Every `uses: ./...` reference in a parsed workflow or action document.

    Walks the whole document rather than known step locations, so reusable-workflow calls
    (`jobs.<id>.uses`) are picked up alongside step-level `uses`.
    """
    found = []

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "uses" and isinstance(value, str) and value.startswith("./"):
                    found.append(value)
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(doc)
    return found


def resolve_local_use(reference):
    """Map `./path` to the file(s) CI would actually execute.

    Returns [] when the reference cannot be confined to the tree; the caller reports
    that rather than dropping it (see the unresolved handling below).

    normpath is applied to the WHOLE reference, BEFORE any slicing. The previous order —
    slice off the leading "./", then normalise — turned `.//bench/fixtures/evilaction`
    into the ABSOLUTE path `/bench/fixtures/evilaction`, because after slicing two
    characters the remainder starts with `/`. `isfile()` then answered False for a target
    that CI runs happily, and the caller skipped it in silence (review F2). Normalising
    first collapses the duplicate separator instead, so the same reference resolves to
    `bench/fixtures/evilaction`.

    That specific variant is the one that was demonstrated, but it is not the bug. The bug
    was that ANY resolution mismatch degraded to a skip, so the fix is in two parts: get the
    order right here, and make an unresolved reference LOUD in the caller.
    """
    rel = os.path.normpath(reference)
    # Confinement. `uses: ./../x` normalises to `../x` and `uses: .//x` used to normalise
    # to an absolute path; neither is a path inside this repository, so neither can be
    # scanned. Returning [] routes them to the unresolved report instead of isfile().
    if os.path.isabs(rel) or rel == os.pardir or rel.startswith(os.pardir + os.sep):
        return []
    if rel == os.curdir:  # `uses: ./` — an action at the repository root.
        rel = ""
    if rel.endswith((".yml", ".yaml")):
        return [rel]
    if not rel:
        return ["action.yml", "action.yaml"]
    return [os.path.join(rel, "action.yml"), os.path.join(rel, "action.yaml")]


# An exclusion may never apply to a path CI actually executes.
#
# The bench/fixtures exclusion keeps the gate from failing on a deliberately vulnerable
# eval corpus — but it also meant a workflow could reach that corpus with
# `uses: ./bench/fixtures/evilaction` and run it unscanned. The exclusion was answering
# "is this file ours to police?" with a path test, when the real question is "does CI
# execute it?".
#
# So: resolve every local `uses:` in everything scanned, and force-scan the target even
# under an excluded prefix. Iterated to a fixpoint, since a forced action can reference
# further local actions.
candidates = sorted(discover_yaml_files())
forced = set()
queue = list(candidates)
seen_refs = set()
unresolved = []   # `uses: ./...` pointing at nothing this gate can scan


class NoAliasLoader(yaml.SafeLoader):
    """#164: refuses an alias as it is parsed. No workflow or action here uses one, and a few lines
    of nested aliases expand to millions of nodes in the walks below."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            event = self.peek_event()
            raise yaml.composer.ComposerError(
                None, None, f"an alias (*{event.anchor}) is refused: write the value out", event.start_mark)
        return super().compose_node(parent, index)


def load_yaml(path):
    """Parse `path`, or record WHY it could not be parsed. Never silently skips.

    A file this gate discovered and then failed to read is not a clean file — it is an
    UNCHECKED file, and the two must not produce the same green line. Both callers below
    treat a None here as a hard failure at exit 2.
    """
    try:
        with open(path) as handle:
            return yaml.load(handle, Loader=NoAliasLoader)
    except (OSError, yaml.YAMLError) as error:
        unreadable.append((path, f"{type(error).__name__}: {error}"))
        return None


while queue:
    current = queue.pop()
    doc = load_yaml(current)
    if not isinstance(doc, (dict, list)):
        continue
    for reference in local_uses_targets(doc):
        if reference in seen_refs:
            continue
        seen_refs.add(reference)
        targets = resolve_local_use(reference)
        existing = [target for target in targets if os.path.isfile(target)]
        if not existing:
            # An unresolved `uses:` was previously dropped here without a word, so a
            # resolution bug and a clean tree printed the same ok line (review S3). CI
            # executes what this reference names; if the gate cannot say which file that
            # is, it has not scanned the workflow — it has scanned part of it.
            unresolved.append((current, reference))
            continue
        for target in existing:
            if target not in candidates and target not in forced:
                forced.add(target)
                queue.append(target)

# Report both discovery failures before scanning, and exit 2 — "the gate could not run" —
# rather than 1, which the header reserves for "a violation was found". A referenced action
# that exists but does not parse used to escape as an unhandled traceback, i.e. exit 1,
# colliding with the violation contract (review S3).
if unreadable:
    print("WORKFLOW-INJECTION FAILED: discovered file(s) could not be parsed, so their")
    print("  run: steps were never examined. An unreadable file is unchecked, not clean.")
    for path, reason in unreadable:
        print(f"    {path}: {reason}")
if unresolved:
    print("WORKFLOW-INJECTION FAILED: `uses: ./...` reference(s) resolve to no file this")
    print("  gate can scan. CI runs what these name; the gate cannot, so it cannot report")
    print("  the tree clean. Fix the path, or the reference if it escapes the repository.")
    for source, reference in unresolved:
        print(f"    {source} -> {reference}")
if unreadable or unresolved:
    sys.exit(2)

if forced:
    candidates = sorted(set(candidates) | forced)

for path in candidates:
    doc = load_yaml(path)
    if unreadable:
        # Reachable only if a file parsed during discovery and fails now, but the contract
        # is the same: never scan past a file the gate could not read.
        print("WORKFLOW-INJECTION FAILED: a file became unparseable mid-scan:")
        for bad, reason in unreadable:
            print(f"    {bad}: {reason}")
        sys.exit(2)
    if not isinstance(doc, dict):
        continue
    # Workflows nest steps under jobs.<name>.steps; composite actions under runs.steps.
    step_groups = []
    for job_name, job in (doc.get("jobs") or {}).items():
        if isinstance(job, dict):
            step_groups.append((job_name, job.get("steps") or []))
    runs = doc.get("runs")
    if isinstance(runs, dict) and runs.get("steps"):
        step_groups.append(("runs (composite)", runs["steps"]))

    for job_name, steps in step_groups:
        for index, step in enumerate(steps):
            if not isinstance(step, dict) or "run" not in step:
                continue
            checked += 1
            script = step["run"] or ""
            if "${{" in script:
                label = step.get("name") or f"step {index}"
                offending = [
                    line.strip()
                    for line in script.splitlines()
                    if "${{" in line
                ]
                failures.append((path, job_name, label, offending))

for path, job, label, lines in failures:
    print(f"WORKFLOW-INJECTION FAIL: {path} job '{job}' step '{label}'")
    print("  `${{ }}` inside run: is executed as code, not read as data.")
    print("  Move the value into an `env:` block and reference it as \"$VAR\".")
    for line in lines:
        print(f"    {line}")

if failures:
    print("WORKFLOW-INJECTION FAILED")
    sys.exit(1)

# Vacuity guard. This gate once printed "ok: 0 run: steps" after an exclusion bug pruned
# the workflows directory — a scan that examined nothing while reporting success. The
# denominator was on screen and still nobody would have noticed, so the gate now refuses a
# zero. This repository always has at least .github/workflows/ci.yml with several run:
# steps; zero means the discovery broke, not that the tree is clean.
if not candidates:
    print("WORKFLOW-INJECTION FAILED: found no workflow or action files to scan.")
    print("  Discovery is broken (or everything was excluded) — a green result here would")
    print("  mean the gate examined nothing.")
    sys.exit(2)
if checked == 0:
    print(f"WORKFLOW-INJECTION FAILED: scanned {len(candidates)} file(s) but found 0 run: steps.")
    print("  Expected at least the CI workflow's own steps; a parser or structure change")
    print("  has silently emptied this gate.")
    sys.exit(2)

# The summary is a claim about the check that produced it, so it names what was VERIFIED,
# not what was attempted: every discovered file parsed (`unreadable` is empty or we exited
# 2 above) and every local `uses:` resolved to a scanned file (same for `unresolved`).
# Counting attempts here is how a partially-blind run prints a whole-tree assurance.
forced_note = f" ({len(forced)} pulled in by a local `uses:`)" if forced else ""
link_note = (
    f", {len(outside_tree)} symlinked director(ies) left the repository and were not"
    f" followed: {', '.join(sorted(outside_tree))}"
    if outside_tree
    else ""
)
print(
    f"WORKFLOW-INJECTION ok: {checked} run: steps across {len(candidates)} file(s)"
    f"{forced_note}, all parsed, {len(seen_refs)} local `uses:` reference(s) resolved,"
    f" no expression interpolation{link_note}"
)
PY
