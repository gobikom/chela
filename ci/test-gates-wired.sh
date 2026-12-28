#!/usr/bin/env bash
# Every gate and self-test in the repo must actually be INVOKED by a CI step.
#
# "Invoked", not "mentioned". The first version matched `os.path.basename(path)` against the
# concatenated `run:` text, so a workflow whose only reference was a COMMENT —
# `# scripts/loc-gate.sh is intentionally not executed` — satisfied it, and this file
# printed "all N gates/self-tests run in CI" while none of them ran. A gate whose whole job
# is verifying other gates was itself lying about its own coverage (PR #20 review, the
# fourth instance of the claim-exceeds-delivery pattern).
#
# The fix for that was comment stripping, and the docstring then claimed a COMMAND-position
# match that the code never performed: the matcher split each line on shell operators and
# accepted the name in ANY position, so a live `echo "run scripts/loc-gate.sh yourself"`
# counted as an invocation (review F1). A PR could delete every injection-gate step, leave
# one echo behind, and every meta-gate here would still report green. The position is now
# actually computed — see invokes() — and the fixtures below prove it on each shape.
#
# This exists because of a real miss: `scripts/workflow-injection-gate.sh` and
# `ci/test-workflow-injection.sh` were written, passed locally, and reported as green —
# but were never added as workflow steps, so the regression they guard was unenforced for
# a whole review round. A gate nobody runs is documentation, not a gate.
#
# Any scripts/*.sh or ci/*.sh must appear in a `run:` step, or this fails.
#
# Exit codes: 0 = clean, 1 = something is unwired, 2 = the check could not run.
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
import glob
import os
import re
import sys
import tempfile

try:
    import yaml
except ImportError:
    # HARD FAIL, never a skip — same reasoning as workflow-injection-gate.sh.
    print("GATES-WIRED FAILED: PyYAML is unavailable, so the workflows could not be")
    print("  parsed and wiring could not be verified. Install PyYAML and re-run.")
    sys.exit(2)

runs = []
workflows = sorted(
    glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml")
)
for path in workflows:
    # A workflow this check discovered and could not parse is a workflow whose steps were
    # never examined. Exiting 2 keeps that distinct from exit 1, "something is unwired" —
    # and stops an unhandled traceback reporting the parse failure under the latter code.
    try:
        with open(path) as handle:
            doc = yaml.safe_load(handle)
    except (OSError, yaml.YAMLError) as error:
        print(f"GATES-WIRED FAILED: {path} could not be parsed ({type(error).__name__}:"
              f" {error}).")
        print("  Its steps were not examined, so no statement about wiring can be made.")
        sys.exit(2)
    if not isinstance(doc, dict):
        continue
    for job in (doc.get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        for step in (job.get("steps") or []):
            if isinstance(step, dict) and step.get("run"):
                runs.append(step["run"])


_HEREDOC_OPEN = re.compile(r"<<-?\s*[\"']?([A-Za-z_][A-Za-z0-9_]*)[\"']?")


def strip_noncommand_text(script):
    """Drop text that cannot be a command: `#` comment lines and heredoc BODIES.

    Comment stripping is deliberately conservative — only whole-line comments are removed,
    because `#` inside a quoted string is not a comment and guessing shell lexing here would
    trade one wrong answer for another. A gate hidden behind a trailing comment on a live
    command line is still counted as invoked, which is true: that line does run.

    Heredoc bodies are removed because they are data, exactly like the argument to an echo.
    Without this, `cat <<'EOF'` followed by a line naming a gate reads as a command line and
    reopens the hole the command-position matcher closes.
    """
    kept = []
    terminator = None
    for line in script.splitlines():
        if terminator is not None:
            if line.strip() == terminator:
                terminator = None
            continue
        if line.lstrip().startswith("#"):
            continue
        kept.append(line)
        opener = _HEREDOC_OPEN.search(line)
        if opener:
            terminator = opener.group(1)
    return "\n".join(kept)


# A `run:` block is a sequence of COMMANDS, and these operators end one and start the next.
# The first word of each command is the thing being executed; every later word is an
# argument, which is data.
_COMMAND_SEPARATORS = re.compile(r"\|\||&&|\$\(|[;|&()`{}\n]")

# Words that may stand in front of the command without being it, for two distinct reasons:
#   shell keywords open a command context     — `if scripts/x.sh; then`
#   interpreters and prefixes run their argument — `bash scripts/x.sh` really does run it,
#                                                  so the script is still invoked
# `echo`, `printf` and friends are pointedly NOT here: their arguments are data. That is the
# entire distinction F1 was missing.
_TRANSPARENT_PREFIXES = {
    "!", ".", "bash", "command", "do", "elif", "else", "env", "eval", "exec", "if",
    "nohup", "sh", "source", "sudo", "then", "time", "until", "while", "xargs", "zsh",
}

_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

# Only these exact wrappers execute the next command (possibly through another
# wrapper). Still count the wrapper itself as an invoked script.
# scripts/ci-selftest-scope.sh (batch BCI) runs the self-test that follows it, or skips it on a
# PR that does not touch the paths it exercises; either way the step names it in command
# position and push to main runs it.
_COMMAND_WRAPPERS = {"scripts/ci-selftest-scope.sh"}

# `command` is transparent — `command scripts/x.sh` really does run the script — but
# `command -v X` and `command -V X` ask only WHERE X is and never execute it. Without this,
# the generic flag-skipping below steps over the `-v` and reads X as the command word, so a
# probe counts as an invocation: F1 again, in a new costume (PR #47 review). `type`, `which`
# and `hash` need no entry — they are not transparent, so they are read as the command word
# and their arguments are already treated as data.
_PROBE_FLAGS = {"-v", "-V"}


def invokes(script, path):
    """True when `path` appears in COMMAND position, not merely as a substring."""
    basename = os.path.basename(path)

    def names(token):
        return token == path or token.endswith("/" + basename) or token == basename

    for segment in _COMMAND_SEPARATORS.split(script):
        after_prefix = False
        probing = False
        for raw in segment.split():
            token = raw.strip("\"'")
            if not token:
                continue
            if _ASSIGNMENT.match(token):  # `FOO=bar scripts/x.sh` — still an invocation
                continue
            if token in _TRANSPARENT_PREFIXES:
                after_prefix = True
                probing = token == "command"
                continue
            if after_prefix and token.startswith("-"):  # `bash -x scripts/x.sh`
                if probing and token in _PROBE_FLAGS:
                    break  # `command -v X` locates X; nothing in this segment runs it
                continue
            if names(token):
                return True
            if token.removeprefix("./") in _COMMAND_WRAPPERS:
                after_prefix, probing = False, False
                continue
            break
    return False


blob = strip_noncommand_text("\n".join(runs))

# Self-check the matcher before trusting it. These run on every invocation, so the
# comment/substring/position properties are proven each time rather than asserted in prose.
_FIXTURES = [
    # (script text, path, expected invokes(), description)
    ("# scripts/loc-gate.sh is intentionally not executed\necho hello",
     "scripts/loc-gate.sh", False, "commented-out mention"),
    ("   #ci/test-loc-gate.sh\necho hi", "ci/test-loc-gate.sh", False, "indented comment"),
    ("echo \"see-scripts/loc-gate.sh-docs\"", "scripts/loc-gate.sh", False,
     "substring inside a larger word"),
    # F1. Each of these is a LIVE line that runs, naming a gate that does not.
    ("echo scripts/loc-gate.sh", "scripts/loc-gate.sh", False,
     "named as the argument of a live echo"),
    ("echo \"remember to run scripts/loc-gate.sh by hand\"", "scripts/loc-gate.sh", False,
     "named inside a live echo's quoted argument"),
    ("printf '%s\\n' ci/test-loc-gate.sh", "ci/test-loc-gate.sh", False,
     "named as the argument of a live printf"),
    ("ls -l scripts/loc-gate.sh", "scripts/loc-gate.sh", False,
     "named as the argument of a command that does not execute it"),
    ("git add ci/test-loc-gate.sh && echo done", "ci/test-loc-gate.sh", False,
     "named as an argument after a shell operator"),
    ("cat <<'EOF'\nscripts/loc-gate.sh\nEOF", "scripts/loc-gate.sh", False,
     "named inside a heredoc body"),
    ("command -v scripts/loc-gate.sh", "scripts/loc-gate.sh", False,
     "command -v probes, never executes"),
    ("command -v ci/test-loc-gate.sh >/dev/null || exit 1", "ci/test-loc-gate.sh", False,
     "command -v used as an existence check"),
    # ...and the shapes that genuinely do run it.
    ("scripts/loc-gate.sh", "scripts/loc-gate.sh", True, "bare invocation"),
    ("./scripts/loc-gate.sh --flag", "scripts/loc-gate.sh", True, "relative invocation"),
    ("\"$REPO/ci/test-loc-gate.sh\"", "ci/test-loc-gate.sh", True, "quoted with variable"),
    ("foo && scripts/loc-gate.sh", "scripts/loc-gate.sh", True, "after a shell operator"),
    ("scripts/loc-gate.sh  # trailing note", "scripts/loc-gate.sh", True,
     "live command with a trailing comment"),
    ("bash scripts/loc-gate.sh", "scripts/loc-gate.sh", True, "run through an interpreter"),
    ("bash -x scripts/loc-gate.sh", "scripts/loc-gate.sh", True, "interpreter with a flag"),
    ("bash scripts/ci-selftest-scope.sh ci/test-loc-gate.sh",
     "ci/test-loc-gate.sh", True, "PR-scope wrapper executes its self-test"),
    ("bash scripts/ci-selftest-scope.sh echo ci/test-loc-gate.sh",
     "ci/test-loc-gate.sh", False, "argument to a PR-scope-wrapped echo is still data"),
    ("if scripts/loc-gate.sh; then echo ok; fi", "scripts/loc-gate.sh", True,
     "as the condition of an if"),
    ("FOO=bar scripts/loc-gate.sh", "scripts/loc-gate.sh", True,
     "after an environment assignment"),
    ("command scripts/loc-gate.sh", "scripts/loc-gate.sh", True,
     "command without -v does execute its argument"),
    ("echo $(scripts/loc-gate.sh)", "scripts/loc-gate.sh", True,
     "inside a command substitution, which does execute it"),
]
for _text, _path, _want, _desc in _FIXTURES:
    _got = invokes(strip_noncommand_text(_text), _path)
    if _got != _want:
        print(f"GATES-WIRED FAIL: matcher self-check '{_desc}' expected {_want}, got {_got}")
        sys.exit(1)


def all_shell_scripts(base="."):
    """Every *.sh under scripts/ and ci/, RECURSIVELY and THROUGH SYMLINKS, relative to
    `base`.

    Recursive because a real gate at ci/lib/sneaky-gate.sh, wired into ci.yml as a step, was
    missed by a non-recursive `ls scripts/*.sh ci/*.sh` while this file printed unqualified
    full coverage (review R4-4). `base` exists so the property can be tested — see below.

    followlinks because recursion alone was not enough. os.walk does not descend a symlinked
    DIRECTORY by default, and the walk roots here are scripts/ and ci/ rather than the whole
    repository — so a gate whose real home is elsewhere in the tree, reachable as
    `ci/lib/sneaky-gate.sh` through a link, was invocable by CI and invisible to this
    enumeration. Demonstrated: with ci/lib -> ../docs/.gatelib planted, this file printed
    "all 14 verified invoked by a CI step" and never named the fifteenth (PR #47 review).

    Two hazards come with followlinks, and neither may be handled by ignoring it:
      cycles     — a link pointing at one of its own ancestors makes os.walk recurse forever.
                   Directories are identified by (device, inode) and visited once.
      escape     — a link out of the repository would enumerate someone else's *.sh files as
                   this project's gates. Those are collected and reported by the caller, not
                   silently dropped: an unenumerable path CI can still invoke is exactly the
                   case this harness exists to surface.
    """
    found = []
    visited = set()
    escaped = []
    root_real = os.path.realpath(base)

    def confined(path):
        real = os.path.realpath(path)
        return real == root_real or real.startswith(root_real + os.sep)

    for root in ("scripts", "ci"):
        start = os.path.join(base, root)
        # Seed the walk root itself. Without this a link back to it — scripts/deep/loop ->
        # scripts — is not yet in `visited` when it turns up as a child, so it is walked
        # once and every gate under it is enumerated a second time under the link's name.
        # The cycle terminates, but the enumeration is wrong, which is the quieter bug.
        try:
            root_stat = os.stat(start)
            visited.add((root_stat.st_dev, root_stat.st_ino))
        except OSError as error:
            escaped.append(f"{root} ({error})")
            continue
        # onerror, because os.walk's default DISCARDS a scandir failure and just stops
        # descending: an unreadable directory would drop out of the enumeration with the run
        # still printing full coverage. Same reason as workflow-injection-gate.sh.
        for dirpath, dirnames, filenames in os.walk(
            start, followlinks=True, onerror=lambda e: escaped.append(f"{getattr(e, 'filename', '?')} ({e})")
        ):
            keep = []
            for name in dirnames:
                full = os.path.join(dirpath, name)
                if not confined(full):
                    escaped.append(os.path.relpath(full, base))
                    continue
                try:
                    stat = os.stat(full)
                except OSError as error:
                    escaped.append(f"{os.path.relpath(full, base)} ({error})")
                    continue
                key = (stat.st_dev, stat.st_ino)
                if key in visited:
                    continue  # already walked under another name, or a link cycle closes here
                visited.add(key)
                keep.append(name)
            dirnames[:] = keep
            for name in filenames:
                if name.endswith(".sh"):
                    found.append(os.path.relpath(os.path.join(dirpath, name), base))
    return found, escaped


# T2. Nothing proved the recursion: reverting os.walk to a flat glob left every harness
# printing full coverage, because the gate that would have been missed did not exist to be
# missed. So build one. In a temp directory, never in the tree — a probe that creates and
# deletes paths inside the repository has already cost this project real files.
with tempfile.TemporaryDirectory() as _probe:
    os.makedirs(os.path.join(_probe, "scripts", "deep"))
    os.makedirs(os.path.join(_probe, "ci", "lib"))
    # A gate whose real home is OUTSIDE scripts/ and ci/, reachable only through a link —
    # the shape that was invocable by CI and invisible to this enumeration.
    os.makedirs(os.path.join(_probe, "elsewhere", "linked-lib"))
    os.symlink(
        os.path.join(_probe, "elsewhere", "linked-lib"),
        os.path.join(_probe, "ci", "lib", "linked"),
    )
    # ...and a cycle, which followlinks alone turns into an infinite walk.
    os.symlink(os.path.join(_probe, "scripts"), os.path.join(_probe, "scripts", "deep", "loop"))
    _planted = {
        "scripts/top-gate.sh",
        "scripts/deep/buried-gate.sh",
        "ci/lib/sneaky-gate.sh",
        "ci/lib/linked/behind-a-symlink-gate.sh",
    }
    for _rel in _planted:
        open(os.path.join(_probe, _rel), "w").close()
    _found, _escaped = all_shell_scripts(_probe)
    _found = set(_found)
    if _found != _planted:
        print("GATES-WIRED FAIL: discovery does not reach every gate.")
        print(f"  planted {sorted(_planted)}")
        print(f"  found   {sorted(_found)}")
        print("  A gate in a subdirectory, or behind a symlinked directory, would be")
        print("  unenumerated while this file printed full coverage — which is what a flat")
        print("  glob did to ci/lib/sneaky-gate.sh and what os.walk's default did to a gate")
        print("  whose real home is outside scripts/ and ci/.")
        sys.exit(1)
    if _escaped:
        print("GATES-WIRED FAIL: the probe tree reported an escape it does not contain:")
        print(f"  {_escaped}")
        sys.exit(1)

discovered, escaped = all_shell_scripts()
discovered = sorted(discovered)

# A symlinked directory under scripts/ or ci/ that leaves the repository cannot be
# enumerated as this project's code, but CI would still run whatever it holds. Reported and
# refused rather than skipped: that combination — invocable but unexaminable — is precisely
# what this harness exists to make visible.
if escaped:
    print("GATES-WIRED FAILED: symlinked path(s) under scripts/ or ci/ leave the repository:")
    for path in sorted(escaped):
        print(f"  {path}")
    print("  CI would execute what these contain, and this check cannot enumerate it.")
    sys.exit(2)

# Every *.sh under scripts/ and ci/ is a gate or self-test unless it is named here.
#
# Selection used to be a NAME PATTERN — `test-*`, `*gate*`, `vendor-*` — which is discovery
# by pattern-matching, the failure this whole arc keeps rediscovering one level down. A gate
# called scripts/injection-check.sh matches none of those and would simply not be checked,
# with nothing anywhere reporting an omission. Enumerate everything; carve out by name, in a
# reviewed edit, with the reason written down.
NOT_A_GATE = {
    # "ci/lib/common.sh": "sourced helper, has no entry point of its own",
}

# Invoked BY another gate rather than directly by CI.
INDIRECT = {
    "ci/stub-chela-orchestrate.sh": "invoked by ci/test-orchestrate.sh as CHELA_BIN stub",
    "ci/refuse-cargo-config.sh": "run first by scripts/ci-provision.sh and ci/provision-toolchain.sh (CC cases in ci/test-ci-provision.sh)",
}

# Both lists are declared sets, so both are checked against reality. An entry naming a file
# that no longer exists is not harmless: it is an exemption nobody is watching, and it starts
# applying again the day something takes that path.
stale = sorted(
    (set(NOT_A_GATE) | set(INDIRECT)) - set(discovered)
)
if stale:
    print("GATES-WIRED FAILED: NOT_A_GATE/INDIRECT name script(s) that do not exist:")
    for path in stale:
        print(f"  {path}")
    print("  Remove the entry, or fix the path it was meant to cover.")
    sys.exit(2)

expected = [path for path in discovered if path not in NOT_A_GATE]

# Vacuity guard: if discovery finds no gates, "all gates are wired" is trivially true.
if not expected:
    print("GATES-WIRED FAILED: found no gate or self-test scripts to check.")
    print("  Discovery is broken — a green result would mean nothing was verified.")
    sys.exit(2)
if not runs:
    print("GATES-WIRED FAILED: no `run:` steps found in any workflow.")
    print("  Nothing could be wired, so this check would pass vacuously.")
    sys.exit(2)

missing = [path for path in expected if path not in INDIRECT and not invokes(blob, path)]

for path in expected:
    if path in INDIRECT:
        state = "via "
    elif path in missing:
        state = "MISSING"
    else:
        state = "ok "
    print(f"GATES-WIRED {state}  {path}")

if missing:
    print()
    print("GATES-WIRED FAILED: the following are never executed by any workflow step:")
    for path in missing:
        print(f"  {path}")
    print("  Add a `run:` step for each, or delete it if it is genuinely redundant.")
    sys.exit(1)

# The summary states what was VERIFIED. The previous wording — "all N gates/self-tests are
# invoked by a CI step" — counted INDIRECT entries in N while exempting them from the check
# that sentence describes, so the number was larger than the claim it was carrying.
direct = len(expected) - len(INDIRECT)
print(
    f"GATES-WIRED ok: {len(_FIXTURES)} matcher self-checks pass, discovery verified"
    f" recursive and symlink-following with no escapes, over {len(workflows)} workflow"
    f" file(s); {direct} gate(s)/self-test(s)"
    f" verified invoked by a CI step in command position,"
    f" {len(INDIRECT)} invoked indirectly by another gate"
)
PY
