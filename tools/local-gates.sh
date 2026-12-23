#!/usr/bin/env bash
# Run the CI `check-gates` job's gates locally, in CI order, from the workflow itself.
#
# Why this exists: chela#545 was implemented by a remote (cloud) session that ran the gates it
# was told about and none of the others. `vendor-audit` was not on its list, so a missing
# vendor/MANIFEST.md row was first caught by CI — a round trip a local run would have saved.
# A hand-written list of "the gates to run" is the same mistake waiting to happen again: it
# drifts the first time a step is added to ci.yml and nobody remembers the list.
#
# So there is no list here. The steps are read from `.github/workflows/ci.yml` on every run
# (job `check-gates` plus the workspace tests by default, else `check`) and executed in order. `--list` prints the job's run steps as the
# workflow declares them, before any refusal check or `--skip` is applied.
#
# ## What a result means
#
#   I1  PASS for a step means it ran, and exited 0, with the workflow's command and shell and
#       an environment composed the way the runner composes it (below). A step that did
#       all that but also printed workflow-command annotations (`::notice::…`,
#       `::warning::…`, `::error::…`) reads ADVISORY instead, with each annotation listed
#       under it — the runner shows them on the run, and an advisory step's finding (e.g.
#       test-LOC baseline drift, chela#635) must not hide behind a bare PASS. ADVISORY is
#       PASS for every verdict below.
#   I2  Exit 0 means every run step of the job has I1, and the result is bound to the commit
#       CI would test: HEAD known and unmoved, `git status --porcelain --untracked-files=all`
#       empty at start and at the end (ignored files such as target/ are not seen), HEAD not
#       behind origin/main, and every step's PATH the workflow's own — not the caller's, not
#       widened with --caller-path. Anything less is exit 1 (a step failed), 3 (partial: not
#       everything was verified), 2 (refused) or 130 (interrupted).
#   I3  Once this script runs (the shell that starts it is the caller's to choose), and until
#       the first step starts, nothing inside the repository is executed or imported,
#       whichever path would lead there: the caller's PATH or PYTHONPATH, the workflow's PATH,
#       the current directory. Every program and module in that window is looked up through
#       absolute directories outside the repository only (trusted_entries below): python3,
#       its imports, git, gh, and the one program run from the workflow's PATH, `timeout
#       --version`, to check it is GNU. A refusal (exit 2) happens in that window, so the job
#       is either reproducible as a whole or not started.
#   I4  No variable of the caller reaches a step except the PASSTHROUGH names, LC_*, and
#       values the workflow asks for as `${{ vars.NAME }}`. Every value the workflow asks for
#       that came from outside it is named in the summary.
#
# ## The environment a step gets
#
# The runner's service environment is systemd's: identity, locale, PATH — no credentials.
# Steps get the same: the PASSTHROUGH names below (identity, shell, terminal, temp and
# runtime dirs, PATH, toolchain homes, RUSTUP_TOOLCHAIN) and LC_*, plus `CI=true` as the
# runner sets it, plus the workflow's `env:` layers (workflow, then job, then step).
# When the caller has not set RUSTUP_TOOLCHAIN, this script exports it from
# ci/rust-toolchain.version (same semver check as ci/provision-toolchain.sh) so local steps
# use the pinned toolchain: the workflow's provision step is a no-op outside Actions
# (chela#146 R1). A caller-set RUSTUP_TOOLCHAIN is kept. The first full run on goko
# inherited an interactive shell's OPENAI_API_KEY, and ci/test-policy-headless-enforcement.sh
# — which assumes no usable credential — failed locally while CI passes. A local red that CI
# never shows misleads as much as a local green it never shows.
#
# PATH is the workflow's, exactly, when a layer sets one — a tool missing from it is missing
# here too (chela#75: `pivot_root` lived in /usr/sbin, absent from the job PATH, and the
# confinement tests skipped for the wrong reason). A relative PATH entry is refused. On a host
# that is not the goko runner the workflow's tool dirs do not exist; `--caller-path` appends
# the caller's PATH, and the run can then be at most PARTIAL: a green found through a widened
# PATH is not CI's. A workflow that sets no PATH gets the caller's, and is at most PARTIAL for
# the same reason: the runner's own PATH is not knowable from here.
#
# `${{ vars.NAME }}` in an `env:` value is resolved from the caller's environment when the
# key is set there to a non-empty value — the result is then at most PARTIAL, since that
# value is not the one CI reads — else by `gh variable get NAME`, the repository variable. An empty `gh` result counts as unresolved, as does any other expression
# (`secrets.*`, `github.*`): the job is refused unless that step is `--skip`ped.
#
# GITHUB_*, RUNNER_* and ACTIONS_* are the runner's. A workflow that sets one is refused, and
# so is a step whose `run:` text mentions `$GITHUB_…`/`${RUNNER_…`: it would read empty here,
# and a script that exits 0 on an empty value would pass having done nothing. The check is
# textual and covers the `run:` text only — scripts a step calls are not inspected (e.g.
# ci/test-vendor-audit.sh branches on GITHUB_ACTIONS).
#
# This is NOT a security boundary. Steps run as you, with your HOME and your files. Running
# this on a PR branch runs that PR's code with your privileges; the scrub above exists for
# fidelity, not isolation. Run it only on code you would run anyway.
#
# ## What it does not reproduce
#
#   - the checkout. The working tree is used as-is. CI builds a pull request's MERGE with
#     main; a HEAD behind origin/main (as of your last fetch) is at most PARTIAL.
#   - the host. A step that fails only elsewhere (a cloud VM, macOS) is UNVERIFIED on the
#     runner, not "pre-existing" — run it on goko.
#   - `github.*` context and the GITHUB_*/RUNNER_* variables. None are set.
#   - the workspace tests in 3 parts. Since chela#43 CI runs them as the matrix job `check-test`
#     (nextest, `--partition hash:K/3`), which this script cannot read (it refuses `strategy:`).
#     The default run therefore borrows that job's one `cargo test` step (`bash scripts/ci-test.sh`,
#     CI_TEST_PARTITION dropped) and runs it once after the gates: off a hosted runner that is plain
#     `cargo test --workspace --locked`, what this script ran before the split. `--job check-gates`
#     runs the gates alone; `--skip 'cargo test'` skips the tests. CI's `check` aggregate needs both jobs.
#   - `uses: actions/checkout` with no other key — reported, never run. A checkout with
#     `with:`/`if:`, or any other `uses:` step, is refused. The one exception is the
#     `uses: Swatinem/rust-cache@<40-hex sha>` step from ci.yml (no `if:`), also reported,
#     never run: the cache is a hosted-runner service.
#   - background processes a step leaves behind. The runner reaps them at job end; this
#     script kills what is left in each step's process group after the last step, before it
#     exits. A process that left the group (setsid, a daemon) is not reached.
#
# Anything else the workflow asks for that cannot be honoured is refused: a step `if:` (the
# cache action included) or a job `if:` other than the
# literal CI draft guard,
# `continue-on-error`, `defaults:`, `container:`/`services:`/`strategy:`/`needs:`, a shell
# other than bash or sh, a non-string scalar where the runner reads a string (YAML turns
# `true` into "True"), `${{ }}` in `run:` or `working-directory:`, a working directory that
# does not exist, a duplicated step name, a `timeout-minutes` that is not a positive finite
# number. The job's `timeout-minutes` is enforced over the whole run.
#
# Shells match the runner: no `shell:` -> `bash -e`; `shell: bash` -> `bash --noprofile
# --norc -eo pipefail`; `shell: sh` -> `sh -e`.
#
# Usage: tools/local-gates.sh [--list] [--job NAME] [--skip STEP]... [--keep-going]
#                             [--caller-path] [--workflow PATH]
#   --list         print the job's run steps (index TAB name) and exit; runs no step
#   --job NAME     job to run (default: check-gates + the workspace tests when the workflow has
#                  check-gates, else check; an explicit --job runs only that job)
#   --skip STEP    skip the step with this exact name (repeatable); unknown name -> exit 2
#   --keep-going   run every step even after a failure (CI stops at the first one)
#   --caller-path  append the caller's PATH to the workflow's (off goko); result <= PARTIAL
#   --workflow P   read P instead of .github/workflows/ci.yml, relative to the repo root
#
# Exit codes: 0 = every run step executed and passed (I2)
#             1 = a step failed, or could not be started
#             2 = refused, no step ran (I3): prerequisite missing, workflow unreadable,
#                 unresolvable expression, unsupported key, unknown --skip. Also an internal
#                 error, which may come after steps ran: no verdict was reached either way
#             3 = partial: every executed step passed, but something is unverified — a step
#                 skipped, PATH not the workflow's, a `vars` value from the caller, HEAD
#                 unknown, moved or behind origin/main, a dirty tree at start, or the steps
#                 changed the tree
#           130 = interrupted (SIGINT, SIGTERM, SIGHUP); the running step's process group is
#                 killed and no later step starts
# Self-test: ci/test-local-gates.sh
set -euo pipefail
# Builtins only until python3 is resolved below: `dirname` would be looked up on the caller's
# PATH, and a relative entry there resolves inside the repository (I3).
case "${BASH_SOURCE[0]}" in */*) here="${BASH_SOURCE[0]%/*}" ;; *) here=. ;; esac
cd "$here/.." || { echo "LOCAL-GATES FAILED: cannot cd to the repo root"; exit 2; }
REPO_ROOT=$(pwd -P)

# chela#146 R1: pin the steps' toolchain locally. ci/provision-toolchain.sh is a no-op
# outside Actions, so without this a local run uses the host's default toolchain. Builtins
# only (I3): read the pin with $(<...), no command lookup.
if [ -z "${RUSTUP_TOOLCHAIN:-}" ] && [ -f "$REPO_ROOT/ci/rust-toolchain.version" ]; then
  pin=$(<"$REPO_ROOT/ci/rust-toolchain.version")
  pin=${pin%$'\r'}
  if ! [[ "$pin" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "LOCAL-GATES FAILED: ci/rust-toolchain.version does not pin an exact version (got '$pin')"
    exit 2
  fi
  export RUSTUP_TOOLCHAIN="$pin"
fi

# I3: the interpreter is found, and starts, outside the repository. `python3 -` puts the
# current directory first on the import path, and a branch that adds a yaml.py or tempfile.py
# at the repo root would otherwise run at import — before any refusal, with the caller's whole
# environment. python3 itself is looked up through absolute PATH entries outside the repo.
cd / || { echo "LOCAL-GATES FAILED: cannot leave the repo root"; exit 2; }
PYTHON3=
IFS=: read -r -a path_entries <<< "${PATH:-}"
for dir in ${path_entries[@]+"${path_entries[@]}"}; do
  case "$dir" in /*) ;; *) continue ;; esac
  real=$(cd "$dir" 2>/dev/null && pwd -P) || continue
  case "$real/" in "$REPO_ROOT"/*) continue ;; esac
  if [ -x "$real/python3" ]; then PYTHON3="$real/python3"; break; fi
done
if [ -z "$PYTHON3" ]; then
  echo "LOCAL-GATES FAILED: python3 is not on PATH (absolute entries outside the repository)."
  exit 2
fi
exec "$PYTHON3" - "$REPO_ROOT" "$@" <<'PY'
import sys

REPO_ROOT = sys.argv[1]
ARGV = sys.argv[2:]

import os  # already loaded by the interpreter's startup; not looked up on sys.path


def outside_repo(entry):
    """An absolute directory that is not the repository or inside it (after symlinks)."""
    if not entry or not os.path.isabs(entry):
        return False
    real = os.path.realpath(entry)
    return real != REPO_ROOT and not real.startswith(REPO_ROOT + os.sep)


def trusted_entries(path):
    """The part of a PATH-style string that can be searched before the first step (I3)."""
    return os.pathsep.join(p for p in (path or "").split(os.pathsep) if outside_repo(p))


sys.path[:] = [p for p in sys.path if outside_repo(p)]

import math
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time

try:
    import yaml
except ImportError:
    yaml = None

os.chdir(REPO_ROOT)
CALLER_TRUSTED_PATH = trusted_entries(os.environ.get("PATH"))
# None when absent: a bare name would be searched for again on the untrusted PATH.
GIT = shutil.which("git", path=CALLER_TRUSTED_PATH)
GH = shutil.which("gh", path=CALLER_TRUSTED_PATH)

EXPR = re.compile(r"\$\{\{.*?\}\}", re.S)
VARS_EXPR = re.compile(r"^\$\{\{\s*vars\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}$")
RUNNER_OWNED = re.compile(r"^(GITHUB|RUNNER|ACTIONS)_")
RUNNER_READ = re.compile(r"\$\{?(GITHUB|RUNNER|ACTIONS)_[A-Za-z0-9_]*")
SHELLS = {
    None: ["bash", "-e"],
    "bash": ["bash", "--noprofile", "--norc", "-eo", "pipefail"],
    "sh": ["sh", "-e"],
}
# Job keys that do not change what a step runs. Everything else is refused.
JOB_KEYS = {"name", "runs-on", "timeout-minutes", "steps", "env", "permissions"}
RUN_STEP_KEYS = {"name", "id", "run", "env", "shell", "working-directory"}
CHECKOUT = re.compile(r"^actions/checkout@")
# `shared-key` and `save-if` only change which remote cache entry is read or written.
CACHE_WITH_KEYS = {"cache-targets", "cache-directories", "cache-bin", "shared-key", "save-if"}
CACHE_ACTION = re.compile(r"^Swatinem/rust-cache@[0-9a-f]{40}$")
PASSTHROUGH = {"HOME", "USER", "LOGNAME", "SHELL", "LANG", "TERM", "TMPDIR", "PATH",
               "XDG_RUNTIME_DIR", "CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN"}

# A workflow command the runner turns into an annotation on the run (`::notice::text`,
# `::warning file=x::text`). A step that exits 0 but annotates is ADVISORY in the summary, with
# the text listed under it: an advisory step that drifted must not read as a bare PASS
# (chela#635 — test-LOC baseline drift was reported as PASS here and surfaced only as a
# confusing failure elsewhere).
# Properties may themselves hold `:` (`title=Step: foo`, `file=C:\x`), so they are matched
# non-greedily up to the first `::`.
ANNOTATION = re.compile(r"^::(notice|warning|error)(?: .*?)?::(.*)$")

# Signals set a flag and kill the running step's group; nothing is raised, so a signal cannot
# land in cleanup code and turn into a traceback, and a second signal is harmless.
STATE = {"signal": None, "pgid": None, "procs": [],
         # Steps whose output could not be copied to our stdout (relay_lost), whose relay
         # failed reading it (relay_broken), or whose relay was still open when this script
         # moved on (relay_open). Each is at most PARTIAL.
         "relay_lost": [], "relay_broken": [], "relay_open": []}


def on_signal(signum, _frame):
    if STATE["signal"] is None:
        STATE["signal"] = signal.Signals(signum).name
    if STATE["pgid"] is not None:
        kill_pgid(STATE["pgid"])


def kill_pgid(pgid):
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError as error:
        print(f"LOCAL-GATES: could not kill process group {pgid}: {error}", flush=True)


def die(message, code=2):
    if STATE["signal"]:  # a precheck killed by the signal is not a refusal
        print(f"LOCAL-GATES FAILED: interrupted ({STATE['signal']}) before any step ran.")
        sys.exit(130)
    print(f"LOCAL-GATES FAILED: {message}", flush=True)
    sys.exit(code)


def parse_args(argv):
    opts = {"list": False, "job": None, "skip": [], "keep_going": False,
            "caller_path": False, "workflow": ".github/workflows/ci.yml"}
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--list":
            opts["list"] = True
        elif arg == "--keep-going":
            opts["keep_going"] = True
        elif arg == "--caller-path":
            opts["caller_path"] = True
        elif arg in ("--job", "--skip", "--workflow"):
            if i + 1 >= len(argv):
                die(f"{arg} needs a value")
            i += 1
            if arg == "--skip":
                opts["skip"].append(argv[i])
            else:
                opts[arg[2:]] = argv[i]
        elif arg in ("-h", "--help"):
            print("usage: tools/local-gates.sh [--list] [--job NAME] [--skip STEP]..."
                  " [--keep-going] [--caller-path] [--workflow PATH]  (see this file's header)")
            sys.exit(0)
        else:
            die(f"unknown argument {arg!r}")
        i += 1
    return opts


def label(step):
    if isinstance(step.get("name"), str) and step["name"]:
        return step["name"]
    body = step["run"].strip() if isinstance(step.get("run"), str) else ""
    return "Run " + (body.splitlines()[0] if body else "")


def load_job(opts):
    if yaml is None:
        die("PyYAML is unavailable, so the workflow could not be read. Install it with\n"
            "  python3 -m pip install --require-hashes --only-binary :all: --no-deps"
            " -r ci/gate-requirements.txt")
    try:
        with open(opts["workflow"]) as handle:
            doc = yaml.safe_load(handle)
    except (OSError, yaml.YAMLError) as error:
        die(f"{opts['workflow']} could not be read ({type(error).__name__}: {error})")
    jobs = doc.get("jobs") if isinstance(doc, dict) else None
    defaulted = opts["job"] is None
    if defaulted:
        # chela#43: `check` is now an aggregate (needs: both jobs it summarises), which this
        # script refuses; the gates it ran before are the `check-gates` job. A workflow with no
        # `check-gates` job (a fixture, an older ref) keeps `check` as the default.
        opts["job"] = "check-gates" if isinstance(jobs, dict) and "check-gates" in jobs else "check"
    if not isinstance(jobs, dict) or not isinstance(jobs.get(opts["job"]), dict):
        names = ", ".join(sorted(map(str, jobs))) if isinstance(jobs, dict) else "none"
        die(f"job {opts['job']!r} not found in {opts['workflow']} (jobs: {names})")
    job = jobs[opts["job"]]
    steps = job.get("steps") if isinstance(job.get("steps"), list) else []
    run_steps = [s for s in steps if isinstance(s, dict) and "run" in s]
    if defaulted and opts["job"] == "check-gates":
        # The default run covers what `check` covered before the split: the gates AND the
        # workspace tests, once (not per partition). The tests are `check-test`'s ci-test.sh
        # step, a matrix job this script cannot read, so that one step is borrowed with the
        # matrix-only CI_TEST_PARTITION dropped (local ci-test.sh runs everything). It is a
        # step like any other: listed, and `--skip`pable by name. A workflow that has
        # `check-gates` but no such step is refused: a green must not silently omit the tests.
        test_job = jobs.get("check-test") if isinstance(jobs, dict) else None
        tsteps = [s for s in (test_job.get("steps") or [] if isinstance(test_job, dict) else [])
                  if isinstance(s, dict) and isinstance(s.get("run"), str)
                  and "scripts/ci-test.sh" in s["run"]]
        if len(tsteps) != 1:
            die("the default job check-gates must be run with the workspace tests, but"
                " check-test has no single `scripts/ci-test.sh` step to borrow"
                f" (found {len(tsteps)}); refusing to run gates without the tests."
                " Pass --job check-gates to run the gates alone.")
        borrowed = dict(tsteps[0])
        borrowed["env"] = {k: v for k, v in (borrowed.get("env") or {}).items()
                           if k != "CI_TEST_PARTITION"}
        run_steps.append(borrowed)
    # Vacuity guard: "all steps passed" over zero steps would be a green that checked nothing.
    if not run_steps:
        die(f"job {opts['job']!r} has no run steps; there is nothing to verify")
    return doc, job, steps, run_steps


def env_layer_problems(layer, where):
    if layer is None:
        return []
    if not isinstance(layer, dict):
        return [f"{where}: env is not a mapping"]
    found = []
    for key, value in layer.items():
        if not isinstance(key, str) or not isinstance(value, str):
            found.append(f"{where}: env {key!r} is not a string (quote it; YAML would"
                         f" hand the runner and this script different values)")
        elif RUNNER_OWNED.match(key):
            found.append(f"{where}: env {key} is the runner's to set")
        elif key == "PATH" and not EXPR.search(value):
            relative = [p for p in value.split(":") if not os.path.isabs(p)]
            if relative:
                found.append(f"{where}: PATH has relative entr(ies) {relative}; they would"
                             " resolve inside the branch")
    return found


def refusals(doc, job, steps, run_steps, skipped):
    """Everything this script cannot reproduce faithfully (I3)."""
    found = []
    if "defaults" in doc:
        found.append("workflow `defaults:` is not supported")
    allowed_job_keys = JOB_KEYS
    # A local run is never a draft pull_request event. Do not evaluate arbitrary expressions.
    if job.get("if") == "github.event_name != 'pull_request' || github.event.pull_request.draft == false":
        allowed_job_keys = JOB_KEYS | {"if"}
    for key in sorted(map(str, set(job) - allowed_job_keys)):
        found.append(f"job key {key!r} is not supported")
    timeout = job.get("timeout-minutes")
    if timeout is not None and (isinstance(timeout, bool)
                                or not isinstance(timeout, (int, float))
                                or not math.isfinite(timeout) or timeout <= 0):
        found.append(f"job timeout-minutes {timeout!r} is not a positive finite number")
    found += env_layer_problems(doc.get("env"), "workflow")
    found += env_layer_problems(job.get("env"), "job")
    for step in steps:
        if not isinstance(step, dict):
            found.append(f"step {step!r} is not a mapping")
        elif "run" not in step:
            uses = str(step.get("uses", ""))
            if CHECKOUT.match(uses):
                # `with: {persist-credentials: false}` only drops the token from .git/config,
                # which a local checkout never has: not a change this script has to reproduce.
                extra = set(step) - {"uses", "name", "id"}
                if step.get("with") == {"persist-credentials": False}:
                    extra -= {"with"}
                if extra:
                    found.append(f"step uses {step.get('uses')!r}: keys"
                                 f" {sorted(map(str, extra))} change"
                                 " the checkout, which this script does not reproduce")
            elif CACHE_ACTION.match(uses):
                # The hosted cargo cache: it is reported and never run. It must carry no `if:`
                # (it runs on every event), and its inputs are pinned, so a conditional or
                # differently shaped cache step cannot slip past this script.
                if "if" in step:
                    found.append(f"step uses {uses!r}: the cache step must not carry an `if:`"
                                 " (it runs on every event)")
                elif not isinstance(step.get("with"), dict):
                    found.append(f"step uses {uses!r}: with: is not a mapping")
                elif set(step) - {"uses", "name", "id", "with"}:
                    found.append(f"step uses {uses!r}: keys"
                                 f" {sorted(map(str, set(step) - {'uses', 'name', 'id', 'with'}))}"
                                 " are not supported")
                elif set(step["with"]) - CACHE_WITH_KEYS:
                    found.append(f"step uses {uses!r}: with keys"
                                 f" {sorted(map(str, set(step['with']) - CACHE_WITH_KEYS))}"
                                 " are not supported")
            elif uses.startswith("Swatinem/rust-cache@"):
                found.append(f"step uses {uses!r}: cache action must be pinned to a 40-hex"
                             " commit SHA")
            else:
                found.append(f"step uses {step.get('uses')!r}: only actions/checkout is"
                             " supported")
    labels = [label(s) for s in run_steps]
    for name in sorted({n for n in labels if labels.count(n) > 1}):
        found.append(f"step name {name!r} is used by more than one step")
    for step in run_steps:
        name = label(step)
        if name in skipped:
            continue
        for key in sorted(map(str, set(step) - RUN_STEP_KEYS)):
            found.append(f"step {name!r}: key {key!r} is not supported")
        for key in ("run", "name", "shell", "working-directory"):
            if key in step and not isinstance(step[key], str):
                found.append(f"step {name!r}: {key} is not a string")
        run = step.get("run")
        if isinstance(run, str):
            if EXPR.search(run):
                found.append(f"step {name!r}: `${{{{ }}}}` inside run: cannot be reproduced")
            read = RUNNER_READ.search(run)
            if read:
                found.append(f"step {name!r}: run: reads {read.group(0)}, which the runner"
                             " sets and this script does not")
        shell = step.get("shell")
        if not (shell is None or (isinstance(shell, str) and shell in SHELLS)):
            found.append(f"step {name!r}: shell {shell!r} is not supported")
        wd = step.get("working-directory")
        if isinstance(wd, str):
            if EXPR.search(wd):
                found.append(f"step {name!r}: `${{{{ }}}}` in working-directory")
            elif not os.path.isdir(wd):
                found.append(f"step {name!r}: working-directory {wd!r} does not exist")
        found += env_layer_problems(step.get("env"), f"step {name!r}")
    return found


_gh = {}


def gh_variable(name):
    """(value, None) or (None, reason). Empty counts as unresolved."""
    if name not in _gh and GH is None:
        _gh[name] = (None, "gh not found on a trusted PATH (absolute, outside the repo)")
    if name not in _gh:
        try:
            out = subprocess.run([GH, "variable", "get", name], capture_output=True,
                                 text=True, errors="replace", timeout=60,
                                 stdin=subprocess.DEVNULL)
            value = out.stdout.rstrip("\n")
            if out.returncode != 0:
                _gh[name] = (None, f"gh: {out.stderr.strip() or 'exit ' + str(out.returncode)}")
            elif not value:
                _gh[name] = (None, "gh returned an empty value")
            else:
                _gh[name] = (value, None)
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            _gh[name] = (None, f"gh could not run ({type(error).__name__}: {error})")
    return _gh[name]


_repo = []


def gh_repo():
    if not _repo and GH is None:
        _repo.append("")
    if not _repo:
        try:
            out = subprocess.run([GH, "repo", "view", "--json", "nameWithOwner", "-q",
                                  ".nameWithOwner"], capture_output=True, text=True,
                                 errors="replace", timeout=60, stdin=subprocess.DEVNULL)
            _repo.append(out.stdout.strip() if out.returncode == 0 else "")
        except (OSError, ValueError, subprocess.TimeoutExpired):
            _repo.append("")
    return _repo[0] or "unknown"


def compose_env(layers, caller, opts, notes, unresolved, flags, where):
    """The runner-shaped base, then the workflow's env layers (I4)."""
    env = {k: v for k, v in caller.items() if k in PASSTHROUGH or k.startswith("LC_")}
    env["CI"] = "true"
    workflow_path = None
    for layer in layers:
        for key, value in (layer or {}).items():
            if not EXPR.search(value):
                env[key] = value
            else:
                match = VARS_EXPR.match(value.strip())
                if not match:
                    unresolved.append(f"{where}: {key}={value} — only `${{{{ vars.NAME }}}}`"
                                      " can be resolved locally")
                    continue
                if caller.get(key):
                    env[key] = caller[key]
                    flags.add("caller-var")
                    notes.add(f"{key} taken from the caller's environment, not from"
                              f" vars.{match.group(1)}")
                else:
                    got, reason = gh_variable(match.group(1))
                    if got is None:
                        unresolved.append(f"{where}: {key}={value} ({reason}; set {key} in"
                                          " the environment, or --skip the step)")
                        continue
                    env[key] = got
                    notes.add(f"{key} resolved via `gh variable get {match.group(1)}`"
                              f" (repository: {gh_repo()})")
            if key == "PATH":
                workflow_path = env["PATH"]
    if workflow_path is None:
        # The runner's own PATH would apply, which this host cannot know; the caller's is
        # the stand-in, so the result cannot be CI's.
        flags.add("no-workflow-path")
    elif opts["caller_path"] and caller.get("PATH"):
        env["PATH"] = workflow_path + ":" + caller["PATH"]
        flags.add("widened")
    return env


def missing_tools(envs):
    """cargo and GNU timeout on every distinct step PATH. Runs `timeout --version` from an
    absolute PATH entry only — the one program executed before the first step (I3)."""
    missing = set()
    for path, env in {e.get("PATH", ""): e for e in envs}.items():
        absolute = trusted_entries(path)
        if not shutil.which("cargo", path=absolute):
            missing.add(f"cargo, on PATH {path!r} (rustup: https://rustup.rs)")
        gnu = False
        timeout = shutil.which("timeout", path=absolute)
        if timeout:
            try:
                version = subprocess.run([timeout, "--version"], capture_output=True,
                                         text=True, errors="replace", timeout=10,
                                         stdin=subprocess.DEVNULL, env=env).stdout
                gnu = "GNU coreutils" in version
            except (OSError, ValueError, subprocess.TimeoutExpired):
                gnu = False
        if not gnu:
            missing.add(f"GNU timeout, on PATH {path!r} (coreutils; on macOS: brew install"
                        " coreutils and put its gnubin directory first on PATH)")
    return sorted(missing)


def missing_shells(run_steps, envs, skipped):
    found = []
    for step, env in zip(run_steps, envs):
        if label(step) in skipped:
            continue
        shell = SHELLS[step.get("shell")][0]
        if not shutil.which(shell, path=env.get("PATH", "")):
            found.append(f"step {label(step)!r}: {shell} is not on its PATH"
                         f" {env.get('PATH', '')!r}")
    return found


def git(*args):
    """git in this repository, whatever GIT_DIR/GIT_INDEX_FILE the caller had set — and never
    a repository above it (a checkout without .git must read as unknown, not as its parent)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CEILING_DIRECTORIES"] = os.path.dirname(REPO_ROOT)
    if GIT is None:
        raise OSError("git not found on a trusted PATH (absolute, outside the repo)")
    return subprocess.run([GIT, *args], capture_output=True, text=True, errors="replace",
                          check=True, env=env, stdin=subprocess.DEVNULL).stdout


def tree_state():
    """(sha, status) — both None when git cannot say; the reason is printed."""
    try:
        return (git("rev-parse", "--short=12", "HEAD").strip(),
                git("status", "--porcelain", "--untracked-files=all"))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        detail = (getattr(error, "stderr", "") or str(error)).strip()
        print(f"LOCAL-GATES note: git could not report the tree: {detail}", flush=True)
        return None, None


def behind_main():
    """(count, None) or (None, reason)."""
    try:
        if git("rev-parse", "--is-shallow-repository").strip() == "true":
            return None, "shallow clone"
        return int(git("rev-list", "--count", "HEAD..refs/remotes/origin/main").strip()), None
    except (OSError, ValueError, subprocess.CalledProcessError):
        return None, "no origin/main ref"


def wait_unreaped(pid, deadline):
    """Wait for the step's leader to exit WITHOUT reaping it. A zombie leader keeps its process
    group id reserved, so the end-of-run killpg of that group cannot reach a group the OS has
    since handed to an unrelated process. Returns the exit code (negative: killed by that
    signal), or None when the deadline passed first."""
    while True:
        info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if info is not None and info.si_pid:
            return info.si_status if info.si_code == os.CLD_EXITED else -info.si_status
        if deadline is not None and time.monotonic() >= deadline:
            return None
        time.sleep(0.05)


def relay(pipe, annotations, name):
    """Copy a step's output to ours line by line, as it comes, keeping its annotations. The
    step writes to a pipe, as it does on the runner, whose log is not a terminal either.

    If our stdout fails (a reader that went away, a closed terminal, a non-blocking stdout
    that is full), the pipe is still drained to EOF and annotations still collected: a relay
    that stopped reading would leave the step blocked on a full pipe until the job deadline,
    and the annotations after the failure would vanish without a word. The loss is recorded
    for the summary instead."""
    # Straight to the descriptor: a BufferedWriter over a non-blocking stdout can drop bytes
    # on EAGAIN without raising, which would hide exactly the failure recorded below. Every
    # print() of the main thread flushes, so nothing of ours is buffered ahead of this.
    out = sys.stdout.fileno()
    relaying = True
    try:
        for raw in iter(pipe.readline, b""):
            if relaying:
                try:
                    view = memoryview(raw)
                    while view:
                        view = view[os.write(out, view):]
                except OSError:
                    relaying = False
                    STATE["relay_lost"].append(name)
            match = ANNOTATION.match(raw.decode("utf-8", "replace").rstrip("\r\n"))
            if match:
                annotations.append(f"{match.group(1)}: {match.group(2)}")
    except BaseException as error:
        # Anything else — reading the pipe failed, a MemoryError on a huge line — would end
        # the thread silently: a step already done writing then reads as a bare PASS with
        # its later annotations gone. Record it, and drain what is left so a step still
        # writing does not block (or die of SIGPIPE) on a pipe nobody reads.
        STATE["relay_broken"].append(f"{name!r} ({type(error).__name__})")
        try:
            while pipe.read1(65536):
                pass
        except BaseException:
            pass
    finally:
        pipe.close()


def run_step(step, env, index, total, deadline, annotations):
    """Returns (status, seconds). Workflow-command annotations the step printed are appended
    to `annotations`."""
    if STATE["signal"]:  # arrived after the loop's check: this step must not start
        return "INTERRUPTED", 0.0
    cwd = os.path.join(os.getcwd(), step.get("working-directory") or ".")
    print(f"\n==> [{index}/{total}] {label(step)}", flush=True)
    started = time.monotonic()
    script = None
    reader = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False,
                                         encoding="utf-8") as handle:
            script = handle.name
            handle.write(step["run"])
        proc = subprocess.Popen(SHELLS[step.get("shell")] + [script], cwd=cwd, env=env,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, start_new_session=True)
        STATE["pgid"] = proc.pid
        STATE["procs"].append(proc)
        # Daemon: a background process the step left behind may hold the pipe open past the
        # step's end; it is killed after the last step, and must not hold up the exit.
        thread = threading.Thread(target=relay, args=(proc.stdout, annotations, label(step)),
                                  daemon=True)
        try:
            thread.start()
        except BaseException:
            # Not started (e.g. RuntimeError "can't start new thread"): nothing drains the
            # pipe, and the error ends the run before the end-of-run kill. Kill it here.
            kill_pgid(proc.pid)
            raise
        reader = thread
        if STATE["signal"]:  # arrived between Popen and the line above
            kill_pgid(proc.pid)
        code = wait_unreaped(proc.pid, deadline)
        if code is None:
            kill_pgid(proc.pid)
            return "TIMEOUT", time.monotonic() - started
    except OSError as error:
        print(f"LOCAL-GATES: could not start the step: {error}", flush=True)
        return "ERROR(start)", time.monotonic() - started
    finally:
        STATE["pgid"] = None
        if reader is not None:
            # The output the step itself wrote is in the pipe once it exits; a straggler that
            # keeps the pipe open is not waited for beyond this — but then what it (or the step)
            # printed later may carry annotations this run never sees, so it is recorded.
            reader.join(timeout=5)
            if reader.is_alive():
                STATE["relay_open"].append(label(step))
        if script:
            try:
                os.unlink(script)
            except OSError:
                pass
    if STATE["signal"]:
        return "INTERRUPTED", time.monotonic() - started
    if code < 0:
        try:
            name = signal.Signals(-code).name
        except ValueError:
            name = f"SIG{-code}"
        return f"KILLED({name})", time.monotonic() - started
    return ("PASS" if code == 0 else f"FAIL({code})"), time.monotonic() - started


def main():
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(sig) is not signal.SIG_IGN:
            signal.signal(sig, on_signal)
    opts = parse_args(ARGV)
    doc, job, steps, run_steps = load_job(opts)
    labels = [label(s) for s in run_steps]

    if opts["list"]:
        for index, name in enumerate(labels, 1):
            print(f"{index}\t{name}")
        return 0

    unknown = [name for name in opts["skip"] if name not in labels]
    if unknown:
        die("--skip names no step in job {!r}: {}. Names are exact; see --list.".format(
            opts["job"], ", ".join(repr(n) for n in unknown)))
    skipped = set(opts["skip"])

    problems = refusals(doc, job, steps, run_steps, skipped)
    if problems:
        die("the job cannot be reproduced faithfully; no step was run:\n  "
            + "\n  ".join(problems))

    caller = dict(os.environ)
    notes, unresolved, envs, flags = set(), [], [], set()
    for step in run_steps:
        envs.append(compose_env([doc.get("env"), job.get("env"), step.get("env")], caller,
                                opts, notes, unresolved, flags, f"step {label(step)!r}")
                    if label(step) not in skipped else None)
    live = [e for e in envs if e is not None]
    problems = unresolved + missing_shells(run_steps, envs, skipped) + missing_tools(live)
    if problems:
        die("the job cannot be reproduced faithfully; no step was run:\n  "
            + "\n  ".join(problems))
    if STATE["signal"]:
        print(f"LOCAL-GATES FAILED: interrupted ({STATE['signal']}) before any step ran.")
        return 130
    if "widened" in flags:
        notes.add("PATH widened with the caller's PATH (--caller-path): at most PARTIAL")
    if "no-workflow-path" in flags:
        notes.add("the workflow sets no PATH; steps used the caller's: at most PARTIAL")

    sha_before, tree_before = tree_state()
    minutes = job.get("timeout-minutes")
    deadline = time.monotonic() + minutes * 60 if minutes is not None else None

    results, failed, timed_out = [], False, False
    annotations = {}
    for index, (step, env) in enumerate(zip(run_steps, envs), 1):
        name = label(step)
        if name in skipped:
            results.append(("SKIPPED", None, name))
        elif STATE["signal"] or timed_out or (failed and not opts["keep_going"]):
            results.append(("NOT RUN", None, name))
        else:
            annotations[name] = []
            status, seconds = run_step(step, env, index, len(run_steps), deadline,
                                       annotations[name])
            results.append((status, seconds, name))
            failed = failed or status != "PASS"
            if status == "TIMEOUT":
                timed_out = True
                notes.add(f"job timeout-minutes ({minutes}) reached; the running step"
                          " was killed and the rest did not run")
    # What the steps left running, the runner reaps at job end; so does this, before the
    # tree is looked at again.
    # Every leader is still an unreaped zombie here, so each group id is still ours.
    for proc in STATE["procs"]:
        kill_pgid(proc.pid)
    for proc in STATE["procs"]:
        proc.wait()

    sha_after, tree_after = tree_state()
    behind, behind_why = behind_main()
    interrupted = STATE["signal"]  # read last: a signal during the final git calls counts
    unverified = []
    if sha_before is None or sha_after is None:
        unverified.append("HEAD unknown, so this result is bound to no commit")
    elif sha_before != sha_after:
        unverified.append(f"HEAD moved during the run ({sha_before} -> {sha_after})")
    elif tree_before:
        # Not bound to a commit; and a step rewriting an already-modified file would not
        # change `git status`, so "the steps left the tree alone" cannot be checked either.
        unverified.append("the working tree had uncommitted changes at start")
    elif tree_before != tree_after:
        unverified.append("the steps changed the working tree")
    if behind is None:
        unverified.append(f"distance to origin/main unknown ({behind_why})")
    elif behind:
        unverified.append(f"HEAD is {behind} commit(s) behind origin/main")
    if "widened" in flags:
        unverified.append("PATH was widened with --caller-path")
    if "no-workflow-path" in flags:
        unverified.append("the workflow sets no PATH, so steps used the caller's")
    if "caller-var" in flags:
        unverified.append("a `vars` value came from the caller, not the repository variable")
    if STATE["relay_lost"]:
        notes.add("step output could not be copied to this script's stdout for: "
                  + ", ".join(repr(n) for n in STATE["relay_lost"])
                  + "; the pipe was still drained and annotations still collected, but the"
                  " log above is incomplete")
        unverified.append(f"output of {len(STATE['relay_lost'])} step(s) could not be relayed")
    if STATE["relay_broken"]:
        notes.add("the output relay failed for: " + ", ".join(STATE["relay_broken"])
                  + "; the rest of that output was drained unread, and annotations after"
                  " the failure are missing")
        unverified.append(f"the output relay of {len(STATE['relay_broken'])} step(s) failed;"
                          " annotations may be missing")
    if STATE["relay_open"]:
        notes.add("output relay still open 5s after the step ended (a process it left holds"
                  " the pipe) for: " + ", ".join(repr(n) for n in STATE["relay_open"])
                  + "; later output and its annotations were not seen")
        unverified.append(f"output of {len(STATE['relay_open'])} step(s) was not read to the end;"
                          " annotations may be missing")
    skipped_steps = [r for r in results if r[0] == "SKIPPED"]
    if skipped_steps:
        unverified.append(f"{len(skipped_steps)} step(s) skipped by request")

    tree = "unknown" if tree_before is None else ("DIRTY" if tree_before else "clean")
    print(f"\nLOCAL-GATES summary — job {opts['job']!r} of {opts['workflow']}")
    print(f"  HEAD {sha_before or 'unknown'}, working tree {tree} at start"
          + ("" if tree != "DIRTY" else " (uncommitted changes: not comparable to CI)"))
    if behind is None:
        print(f"  behind origin/main: unknown ({behind_why}); CI tests the merge with main")
    else:
        print(f"  HEAD is {behind} commit(s) behind origin/main as of the last fetch; CI tests"
              " the merge with main")
    for step in steps:
        if isinstance(step, dict) and "run" not in step:
            how = ("the working tree is used as-is" if CHECKOUT.match(str(step.get("uses", "")))
                   else "hosted-runner cache; not run locally")
            print(f"  not run: uses {step.get('uses')} ({how})")
    for note in sorted(notes):
        print(f"  note: {note}")
    advisory = 0
    for status, seconds, name in results:
        took = f"{seconds:6.0f}s" if seconds is not None else " " * 7
        notes_here = annotations.get(name) or []
        # ADVISORY is a display of PASS, never a separate verdict: the step exited 0.
        shown = "ADVISORY" if status == "PASS" and notes_here else status
        advisory += shown == "ADVISORY"
        print(f"  {shown:<13} {took}  {name}")
        for text in notes_here:
            print(f"      {text}")
    if advisory:
        print(f"  {advisory} step(s) ADVISORY: exited 0 but annotated the run; the"
              " annotations above say what to act on. They do not change the verdict.")

    failures = [r for r in results if r[0] not in ("PASS", "SKIPPED", "NOT RUN", "INTERRUPTED")]
    not_run = sum(1 for r in results if r[0] in ("NOT RUN", "INTERRUPTED"))
    if interrupted:
        print(f"LOCAL-GATES FAILED: interrupted ({interrupted}); the running step was killed"
              " and the remaining steps did not run.")
        return 130
    if failures:
        print(f"LOCAL-GATES FAILED: {len(failures)} step(s) failed"
              + (f"; {not_run} not run" if not_run else ""))
        return 1
    if unverified:
        print("LOCAL-GATES PARTIAL: every executed step passed, but NOT verified: "
              + "; ".join(unverified) + ".")
        return 3
    print(f"LOCAL-GATES ok: all {len(results)} run step(s) of job {opts['job']!r} passed.")
    return 0


try:
    sys.exit(main())
except SystemExit:
    raise
except Exception as error:  # a crash must not read as exit 1, "a step failed"
    import traceback
    traceback.print_exc()
    print(f"LOCAL-GATES FAILED: internal error ({type(error).__name__}: {error});"
          " no verdict was reached.")
    sys.exit(2)
PY
