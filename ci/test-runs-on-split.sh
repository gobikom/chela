#!/usr/bin/env bash
# CI-HOSTED Invariant: no job a PR-derived event can start resolves to a self-hosted runner,
# ci.yml has no self-hosted runner AT ALL (every job is the literal `ubuntu-24.04` on pull_request,
# push and workflow_dispatch), and the three gate check names, their events and the draft guard
# are unchanged. bench.yml keeps its pull_request-hosted / push-goko split (benchmarks need
# stable hardware): G5 pins it.
#
# What this is: a guard against ACCIDENTAL regressions in this repo's own workflows (a later
# edit that puts a job back on goko, or adds a trigger the split does not cover). It is NOT
# a boundary against a hostile PR: for pull_request GitHub runs the workflow file from the PR's
# own merge ref, so a fork can rewrite runs-on, and its job starts on the runner it names before
# this self-test (a step of the same job) can run. The real control is outside this repo: the
# goko runner group restricted to push/workflow_dispatch use (no fork PR workflows on
# self-hosted runners) and "require approval for all outside collaborators" for fork workflows.
# Both are go-public preconditions owned by the operator (plan ci-hosted-plan.md §12).
#
# PR-derived events (can carry PR code or be raised from a PR): pull_request,
# pull_request_target, pull_request_review, pull_request_review_comment, merge_group,
# workflow_run. Every job of every workflow with any of them is judged. Fail closed: a shape
# not listed here is a failure, so a new shape has to be added here, in review, before it can
# ship.
#   S1  a literal label or list: every label must be GitHub-hosted (ubuntu-*, macos-*,
#       windows-*). `self-hosted` or a custom label fails.
#   S2  exactly ${{ github.event_name == 'pull_request' && '<hosted>' || fromJSON('<json>') }}:
#       the pull_request branch must be one hosted label (a non-empty literal, so `&&`
#       cannot fall through to the `||` side). <json> is what every OTHER event gets, so S2
#       is allowed only when the workflow's PR-derived triggers are exactly {pull_request};
#       with any other PR-derived trigger the job must use S1 or S3.
#   S3  ${{ matrix.<key> }}: the matrix value is a literal list (judged as S1) or an
#       expression that reads only github.event_name and the PR's label names, calls only
#       fromJSON/contains, and whose JSON-list literals are all hosted labels.
# A job-level `uses:` (reusable workflow) fails: its runner is not visible here.
# On top: the gate jobs keep their ids (= check names), events and guards (G1-G4), bench.yml's
# events (G6) and its pull_request-hosted / push-goko runs-on (G5) are pinned, as G2 pins ci.yml's.
# G7 pins ci.yml's cargo cache step: no `if:` and no `save-if:` (so it restores AND saves on
# every event, push to main being the cache-warming source), its SHA pin, its target shape and
# `cache-bin: "false"`.
# G8 pins the PR-only `linux-repeat` job (chela#43): the literal runner `ubuntu-24.04`, the
# pull_request-only `if:`, `permissions: {contents: read}`, a timeout, SHA-pinned actions, and
# no `secrets` anywhere in the job.
# G9 pins ci.yml as a whole: every job runs-on the literal `ubuntu-24.04` (so no self-hosted or
# goko label, and no expression), the string self-hosted / goko appears nowhere in the parsed
# workflow, the workflow and every job carry exactly `permissions: {contents: read}`, and no
# `secrets` or GITHUB_TOKEN reference exists anywhere (push to main runs the same jobs).
# Mutations M1-M50 below prove each rule rejects what it should.
# Plain `python3` (not -I), as in ci/test-guard-workflow.sh; missing PyYAML fails closed.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - <<'PY'
import copy, glob, json, re, sys

try:
    import yaml
except ImportError:
    print("RUNS-ON-SPLIT FAIL: PyYAML is required (fail closed)")
    sys.exit(2)

HOSTED = re.compile(r"^(ubuntu|macos|windows)-(latest|[0-9][0-9.]*)$")
S2 = re.compile(r"^\$\{\{ github\.event_name == 'pull_request' && '([^']*)' \|\| fromJSON\('([^']*)'\) \}\}$")
S3 = re.compile(r"^\$\{\{ matrix\.([A-Za-z_][A-Za-z0-9_-]*) \}\}$")
EXPR = re.compile(r"^\$\{\{(.*)\}\}$", re.S)
LITERAL = re.compile(r"'((?:[^']|'')*)'")
CONTEXT = re.compile(r"\b(github|vars|inputs|env|secrets|needs|steps|runner|matrix|strategy|job)\.[A-Za-z0-9_.*-]*")
CALL = re.compile(r"\b([A-Za-z]+)\(")
MATRIX_CONTEXTS = {"github.event_name", "github.event.pull_request.labels.*.name"}
MATRIX_CALLS = {"fromJSON", "contains"}
PR_EVENTS = {"pull_request", "pull_request_target", "pull_request_review",
             "pull_request_review_comment", "merge_group", "workflow_run"}
GOKO = ["self-hosted", "goko"]
CI_ON = {"pull_request": {"types": ["opened", "synchronize", "reopened", "ready_for_review"]},
         "push": {"branches": ["main"]}, "workflow_dispatch": None}
BENCH_PATHS = ["bench/**", "ci/**", "scripts/**", "tools/**", ".github/workflows/**"]
BENCH_ON = {"pull_request": {"paths": BENCH_PATHS},
            "push": {"branches": ["main"], "paths": BENCH_PATHS}}
DRAFT_GUARD = "github.event_name != 'pull_request' || github.event.pull_request.draft == false"
CACHE_USES = re.compile(r"^Swatinem/rust-cache@[0-9a-f]{40}$")
LR_ID = "linux-repeat"
LR_IF = "github.event_name == 'pull_request' && github.event.pull_request.draft == false"
LR_ACTION = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
CARGO_CMD = re.compile(r"\bcargo\s+(fmt|clippy|check|test)\b")


def triggers(doc):
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return set(on)
    return set(on or {})


def hosted_labels(value, where):
    labels = [value] if isinstance(value, str) else value
    if not isinstance(labels, list) or not labels:
        return [f"{where}: runs-on {value!r} is not a label or a non-empty list"]
    return [f"{where}: label {l!r} is not GitHub-hosted" for l in labels
            if not isinstance(l, str) or not HOSTED.match(l)]


def matrix_expr(expr, where):
    body = EXPR.match(expr)
    if not body:
        return [f"{where}: matrix value {expr!r} is neither a list nor an expression"]
    body = body.group(1)
    found = []
    for ctx in sorted(set(m.group(0) for m in CONTEXT.finditer(LITERAL.sub("''", body)))):
        if ctx not in MATRIX_CONTEXTS:
            found.append(f"{where}: matrix expression reads {ctx}")
    for fn in sorted(set(CALL.findall(LITERAL.sub("''", body)))):
        if fn not in MATRIX_CALLS:
            found.append(f"{where}: matrix expression calls {fn}()")
    lists = 0
    for lit in LITERAL.findall(body):
        if lit.startswith("["):
            lists += 1
            try:
                found += hosted_labels(json.loads(lit), where)
            except ValueError:
                found.append(f"{where}: matrix literal {lit!r} is not JSON")
    if not lists:
        found.append(f"{where}: matrix expression has no JSON list of labels")
    return found


def runs_on(job, where, pr_triggers):
    if "uses" in job:
        return [f"{where}: a reusable workflow job; its runner is not visible here"]
    value = job.get("runs-on")
    if isinstance(value, dict):
        return [f"{where}: runs-on group/labels form is not supported"]
    if isinstance(value, str) and "${{" in value:
        m = S2.match(value)
        if m:
            if pr_triggers != {"pull_request"}:
                return [f"{where}: S2 needs the PR-derived triggers to be exactly ['pull_request'],"
                        f" got {sorted(pr_triggers)}: every other event resolves to {m.group(2)}"]
            return hosted_labels(m.group(1), where + " (pull_request branch)")
        m = S3.match(value)
        if m:
            matrix = (job.get("strategy") or {}).get("matrix")
            if isinstance(matrix, str):
                return [f"{where}: the whole matrix is an expression"]
            if not isinstance(matrix, dict) or m.group(1) not in matrix:
                return [f"{where}: matrix.{m.group(1)} is not defined"]
            found = []
            for extra in ("include", "exclude"):
                if extra in matrix:
                    found.append(f"{where}: matrix {extra} is not supported")
            val = matrix[m.group(1)]
            if isinstance(val, str):
                return found + matrix_expr(val, where)
            return found + hosted_labels(val, where)
        return [f"{where}: runs-on expression {value!r} is not an allowed shape"]
    return hosted_labels(value, where)


def check(docs):
    found = []
    for path, doc in sorted(docs.items()):
        if not isinstance(doc, dict):
            found.append(f"{path}: not a mapping")
            continue
        pr_triggers = set(map(str, triggers(doc))) & PR_EVENTS
        if not pr_triggers:
            continue
        for jid, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                found.append(f"{path} job {jid}: not a mapping")
                continue
            found += runs_on(job, f"{path} job {jid}", pr_triggers)
    ci = docs.get(".github/workflows/ci.yml") or {}
    jobs = ci.get("jobs") or {}
    # G1: the gate jobs exist under their ids, which are their check names (no name: override).
    for path, jid in ((".github/workflows/ci.yml", "check"),
                      (".github/workflows/ci.yml", "bench-separation"),
                      (".github/workflows/gate-rules-guard.yml", "gate-rules-guard")):
        job = ((docs.get(path) or {}).get("jobs") or {}).get(jid)
        if not isinstance(job, dict):
            found.append(f"G1 {path}: gate job {jid} is missing")
        elif "name" in job:
            found.append(f"G1 {path}: gate job {jid} has a name: override ({job['name']!r})")
    # G2: ci.yml's events.
    on = ci.get("on", ci.get(True))
    if on != CI_ON:
        found.append(f"G2 ci.yml events changed: {on!r}")
    # G3: the draft guard and the bench-separation guard.
    if (jobs.get("check") or {}).get("if") != DRAFT_GUARD:
        found.append(f"G3 check draft guard changed: {(jobs.get('check') or {}).get('if')!r}")
    if (jobs.get("bench-separation") or {}).get("if") != "github.event_name == 'pull_request'":
        found.append("G3 bench-separation guard changed")
    # G4: gate-rules-guard keeps its one trusted trigger.
    grg = docs.get(".github/workflows/gate-rules-guard.yml") or {}
    if triggers(grg) != {"pull_request_target"}:
        found.append(f"G4 gate-rules-guard.yml events changed: {sorted(map(str, triggers(grg)))}")
    # G6: bench.yml's events, pinned like G2 pins ci.yml's.
    bench = docs.get(".github/workflows/bench.yml") or {}
    bon = bench.get("on", bench.get(True))
    if bon != BENCH_ON:
        found.append(f"G6 bench.yml events changed: {bon!r}")
    # G5: bench's trusted events stay on goko (ci.yml no longer has any goko run: G9).
    for path, jid in ((".github/workflows/bench.yml", "bench"),):
        value = (((docs.get(path) or {}).get("jobs") or {}).get(jid) or {}).get("runs-on")
        m = S2.match(value) if isinstance(value, str) else None
        if not m:
            found.append(f"G5 {path} job {jid}: runs-on is not the pull_request/goko split: {value!r}")
        elif json.loads(m.group(2)) != GOKO:
            found.append(f"G5 {path} job {jid}: push/workflow_dispatch runner is {m.group(2)}, not {GOKO}")
    # G7: the cargo cache step: present once, SHA-pinned, after the ensure-target-dir step and
    # before the first cargo command, with no `if:` and no `save-if:` so it runs and saves on
    # every event (push to main is the cache-warming source, rust-cache's default saves on any
    # event), caching CARGO_TARGET_DIR via cache-directories (an absolute workspaces target is
    # nested by path.join in v2.9.3) and leaving cache-bin off.
    check_job = jobs.get("check")
    check_steps = check_job.get("steps") if isinstance(check_job, dict) else None
    if not isinstance(check_steps, list):
        check_steps = []
    caches = [s for s in check_steps
              if isinstance(s, dict) and str(s.get("uses", "")).startswith("Swatinem/rust-cache@")]
    if len(caches) != 1:
        found.append(f"G7 ci.yml check: expected exactly one Swatinem/rust-cache step, found {len(caches)}")
    else:
        cstep = caches[0]
        if "if" in cstep:
            found.append(f"G7 ci.yml check cache step must have no `if:` (it must save on push to main), got {cstep.get('if')!r}")
        if "save-if" in (cstep.get("with") or {}):
            found.append(f"G7 ci.yml check cache step must have no `save-if:` (default saves on push to main), got {cstep['with']['save-if']!r}")
        if not CACHE_USES.match(str(cstep.get("uses", ""))):
            found.append(f"G7 ci.yml check cache step uses {cstep.get('uses')!r} is not a 40-hex commit SHA pin")
        ensure_at = next((i for i, s in enumerate(check_steps)
                          if isinstance(s, dict) and s.get("name") == "ensure cargo target cache dir"), None)
        cargo_at = next((i for i, s in enumerate(check_steps)
                         if isinstance(s, dict) and "run" in s
                         and CARGO_CMD.search(str(s.get("run", "")))), None)
        pos = check_steps.index(cstep)
        if ensure_at is None or pos < ensure_at:
            found.append("G7 ci.yml check cache step must come after 'ensure cargo target cache dir'")
        if cargo_at is None or pos > cargo_at:
            found.append("G7 ci.yml check cache step must come before the first cargo command")
        if (cstep.get("with") or {}).get("cache-directories") != "${{ env.CARGO_TARGET_DIR }}":
            found.append("G7 ci.yml check cache step must cache env.CARGO_TARGET_DIR")
        cwith = cstep.get("with") or {}
        if cwith.get("cache-targets") != "false":
            found.append(
                f"G7 ci.yml check cache step must keep cache-targets 'false', got {cwith.get('cache-targets')!r}")
        if "workspaces" in cwith:
            found.append("G7 ci.yml check cache step must not set workspaces (path.join nests an absolute target)")
        if cwith.get("cache-bin") != "false":
            found.append(f"G7 ci.yml check cache step must set cache-bin 'false', got {cwith.get('cache-bin')!r}")
    # G8: the PR-only linux-repeat job can only ever run on a GitHub-hosted VM, with read-only
    # token permissions, no secrets, a bounded runtime and SHA-pinned actions.
    lr = jobs.get(LR_ID)
    if not isinstance(lr, dict):
        found.append(f"G8 ci.yml: job {LR_ID} is missing")
    else:
        if lr.get("runs-on") != "ubuntu-24.04":
            found.append(f"G8 ci.yml {LR_ID}: runs-on must be the literal 'ubuntu-24.04', got {lr.get('runs-on')!r}")
        if lr.get("if") != LR_IF:
            found.append(f"G8 ci.yml {LR_ID}: if must be {LR_IF!r}, got {lr.get('if')!r}")
        if lr.get("permissions") != {"contents": "read"}:
            found.append(f"G8 ci.yml {LR_ID}: permissions must be exactly contents: read, got {lr.get('permissions')!r}")
        tm = lr.get("timeout-minutes")
        if not isinstance(tm, int) or isinstance(tm, bool) or not 0 < tm <= 60:
            found.append(f"G8 ci.yml {LR_ID}: timeout-minutes must be an int in 1..60, got {tm!r}")
        if "name" in lr:
            found.append(f"G8 ci.yml {LR_ID}: name: override ({lr['name']!r})")
        if re.search(r"\bsecrets\b|GITHUB_TOKEN", json.dumps(lr)):
            found.append(f"G8 ci.yml {LR_ID}: must not reference secrets or GITHUB_TOKEN")
        for step in lr.get("steps") or []:
            use = step.get("uses") if isinstance(step, dict) else None
            if use is not None and not LR_ACTION.match(str(use)):
                found.append(f"G8 ci.yml {LR_ID}: action {use!r} is not a 40-hex commit SHA pin")
    # G9: ci.yml has no self-hosted runner at all, on any event, and is read-only with no secrets.
    for jid, job in jobs.items():
        if not isinstance(job, dict):
            continue
        if job.get("runs-on") != "ubuntu-24.04":
            found.append(f"G9 ci.yml job {jid}: runs-on must be the literal 'ubuntu-24.04', got {job.get('runs-on')!r}")
        if job.get("permissions") != {"contents": "read"}:
            found.append(f"G9 ci.yml job {jid}: permissions must be exactly contents: read, got {job.get('permissions')!r}")
    if ci.get("permissions") != {"contents": "read"}:
        found.append(f"G9 ci.yml: workflow permissions must be exactly contents: read, got {ci.get('permissions')!r}")
    dump = json.dumps(ci)
    for word in ("self-hosted", "goko"):
        if word in dump:
            found.append(f"G9 ci.yml: `{word}` must not appear anywhere in the workflow")
    if re.search(r"\bsecrets\b|GITHUB_TOKEN", dump):
        found.append("G9 ci.yml: must not reference secrets or GITHUB_TOKEN (push to main runs these jobs)")
    return found


def load(path):
    with open(path) as handle:
        return yaml.safe_load(handle)


docs = {p: load(p) for p in sorted(glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml"))}
for p in (".github/workflows/ci.yml", ".github/workflows/bench.yml", ".github/workflows/gate-rules-guard.yml"):
    if p not in docs:
        print(f"RUNS-ON-SPLIT FAIL: {p} is missing")
        sys.exit(2)

fails = 0
real = check(docs)
if real:
    fails += 1
    print("RUNS-ON-SPLIT FAIL: the real workflows break the Invariant:")
    for line in real:
        print(f"  {line}")
else:
    print(f"RUNS-ON-SPLIT ok:   real workflows ({len(docs)} files): no job a PR-derived event starts can resolve to self-hosted; gates unchanged")


def mutate(name, path, edit, expect):
    global fails
    d = copy.deepcopy(docs)
    edit(d[path])
    got = check(d)
    if any(expect in line for line in got):
        print(f"RUNS-ON-SPLIT ok:   {name} rejected")
    else:
        fails += 1
        print(f"RUNS-ON-SPLIT FAIL: {name} was not rejected (wanted {expect!r}): {got}")


def set_job(jid, key, value):
    def edit(doc):
        doc["jobs"][jid][key] = value
    return edit


CI, BENCH = ".github/workflows/ci.yml", ".github/workflows/bench.yml"
SPLIT = "${{ github.event_name == 'pull_request' && 'ubuntu-24.04' || fromJSON('[\"self-hosted\",\"goko\"]') }}"
mutate("M1 check on [self-hosted, goko] (main's shape)", CI, set_job("check", "runs-on", GOKO), "not GitHub-hosted")
mutate("M2 bench on [self-hosted, goko] (main's shape)", BENCH, set_job("bench", "runs-on", GOKO), "not GitHub-hosted")
mutate("M3 branches swapped", CI, set_job("check", "runs-on",
       "${{ github.event_name != 'pull_request' && 'ubuntu-24.04' || fromJSON('[\"self-hosted\",\"goko\"]') }}"), "not an allowed shape")
mutate("M4 self-hosted on the pull_request branch", CI, set_job("check", "runs-on",
       "${{ github.event_name == 'pull_request' && 'self-hosted' || fromJSON('[\"self-hosted\",\"goko\"]') }}"), "not GitHub-hosted")
mutate("M5 empty pull_request branch (falls through to ||)", CI, set_job("check", "runs-on",
       "${{ github.event_name == 'pull_request' && '' || fromJSON('[\"self-hosted\",\"goko\"]') }}"), "not GitHub-hosted")
mutate("M6 runs-on read from vars", CI, set_job("check", "runs-on", "${{ vars.RUNNER }}"), "not an allowed shape")
mutate("M7 hosted label list with goko", CI, set_job("bench-separation", "runs-on", ["ubuntu-latest", "goko"]), "not GitHub-hosted")


def tui_vars(doc):
    doc["jobs"]["tui-matrix"]["strategy"]["matrix"]["os"] = "${{ fromJSON(vars.OS) }}"


def tui_self(doc):
    doc["jobs"]["tui-matrix"]["strategy"]["matrix"]["os"] = ["ubuntu-latest", "self-hosted"]


def grg_self(doc):
    doc["jobs"]["gate-rules-guard"]["runs-on"] = GOKO


def bench_push_hosted(doc):
    doc["jobs"]["bench"]["runs-on"] = SPLIT.replace('["self-hosted","goko"]', '["ubuntu-24.04"]')


mutate("M8 matrix read from vars", ".github/workflows/tui-matrix.yml", tui_vars, "reads vars.OS")
mutate("M9 matrix list with self-hosted", ".github/workflows/tui-matrix.yml", tui_self, "not GitHub-hosted")
mutate("M10 pull_request_target job on goko", ".github/workflows/gate-rules-guard.yml", grg_self, "not GitHub-hosted")
mutate("M11 draft guard dropped", CI, set_job("check", "if", "github.event_name != 'pull_request'"), "G3")
mutate("M12 check renamed", CI, set_job("check", "name", "Check"), "G1")
mutate("M13 bench push moved off goko", BENCH, bench_push_hosted, "G5")


def reusable(doc):
    doc["jobs"]["check"] = {"uses": "./.github/workflows/other.yml"}


mutate("M14 reusable workflow job", CI, reusable, "reusable workflow")


def add_trigger(event):
    def edit(doc):
        key = "on" if "on" in doc else True
        doc[key] = {**doc[key], event: None}
    return edit


def grg_split(doc):
    doc["jobs"]["gate-rules-guard"]["runs-on"] = SPLIT


mutate("M15 bench on S2 also triggered by pull_request_target", BENCH, add_trigger("pull_request_target"), "S2 needs")
mutate("M16 bench on S2 also triggered by pull_request_review", BENCH, add_trigger("pull_request_review"), "S2 needs")
mutate("M17 pull_request_target job on S2 (resolves to goko)", ".github/workflows/gate-rules-guard.yml", grg_split, "S2 needs")
mutate("M18 bench events changed (workflow_dispatch added)", BENCH, add_trigger("workflow_dispatch"), "G6")


def cache_step(doc):
    return next(s for s in doc["jobs"]["check"]["steps"]
                if str(s.get("uses", "")).startswith("Swatinem/rust-cache@"))


def cache_pr_only(doc):
    cache_step(doc)["if"] = "github.event_name == 'pull_request'"


def cache_save_if_off(doc):
    cache_step(doc)["with"]["save-if"] = "false"


def cache_save_if_pr_only(doc):
    cache_step(doc)["with"]["save-if"] = "${{ github.event_name == 'pull_request' }}"


def cache_broaden_if(doc):
    cache_step(doc)["if"] = "github.event_name != 'push'"


def cache_unpin(doc):
    cache_step(doc)["uses"] = "Swatinem/rust-cache@v2.9.3"


def cache_wrong_dir(doc):
    cache_step(doc)["with"]["cache-targets"] = "true"
    cache_step(doc)["with"]["cache-directories"] = ""


def cache_targets_flipped(doc):
    cache_step(doc)["with"]["cache-targets"] = "true"


def cache_bin_on(doc):
    cache_step(doc)["with"]["cache-bin"] = "true"


mutate("M19 cache step gated to pull_request (would not save on push to main)", CI, cache_pr_only, "G7")
mutate("M20 cache step condition broadened to all but push", CI, cache_broaden_if, "G7")
mutate("M21 cache action not SHA-pinned", CI, cache_unpin, "G7")
mutate("M22 cache step stops caching CARGO_TARGET_DIR", CI, cache_wrong_dir, "G7")
mutate("M23 cache-targets flipped alone", CI, cache_targets_flipped, "G7")
mutate("M24 cache-bin turned on", CI, cache_bin_on, "G7")
mutate("M34 cache save-if false", CI, cache_save_if_off, "G7")
mutate("M35 cache save-if pull_request only", CI, cache_save_if_pr_only, "G7")

def lr_set(key, value):
    def edit(doc):
        doc["jobs"][LR_ID][key] = value
    return edit


def lr_secret(doc):
    doc["jobs"][LR_ID]["steps"][0]["env"] = {"T": "${{ secrets.X }}"}


def lr_unpin(doc):
    doc["jobs"][LR_ID]["steps"][0]["uses"] = "actions/checkout@v4"


def lr_removed(doc):
    del doc["jobs"][LR_ID]


mutate("M25 linux-repeat on self-hosted", CI, lr_set("runs-on", GOKO), "not GitHub-hosted")
mutate("M26 linux-repeat on the goko split", CI, lr_set("runs-on", SPLIT), "G8")
mutate("M27 linux-repeat no longer PR-only", CI, lr_set("if", None), "G8")
mutate("M28 linux-repeat permissions widened", CI, lr_set("permissions", {"contents": "write"}), "G8")
mutate("M29 linux-repeat timeout dropped", CI, lr_set("timeout-minutes", None), "G8")
mutate("M30 linux-repeat references secrets", CI, lr_secret, "G8")
mutate("M31 linux-repeat action not SHA-pinned", CI, lr_unpin, "G8")
mutate("M32 linux-repeat removed", CI, lr_removed, "G8")
mutate("M33 linux-repeat reusable workflow", CI, lambda d: d["jobs"].__setitem__(LR_ID, {"uses": "./x.yml"}), "reusable workflow")



# G9: ci.yml has no self-hosted runner at all.
def add_job(runs_on, **extra):
    def edit(doc):
        doc["jobs"]["extra"] = {"runs-on": runs_on, "permissions": {"contents": "read"},
                                "steps": [{"run": "true"}], **extra}
    return edit


mutate("M36 check on the old pull_request/goko split", CI, set_job("check", "runs-on", SPLIT), "G9")
mutate("M37 check on [self-hosted, goko]", CI, set_job("check", "runs-on", GOKO), "G9")
mutate("M38 check on a hosted label plus self-hosted", CI, set_job("check", "runs-on", ["ubuntu-24.04", "self-hosted"]), "G9")
mutate("M39 check on ubuntu-latest (not the literal ubuntu-24.04)", CI, set_job("check", "runs-on", "ubuntu-latest"), "G9")
mutate("M40 bench-separation back on ubuntu-latest", CI, set_job("bench-separation", "runs-on", "ubuntu-latest"), "G9")
mutate("M41 new push-only job on [self-hosted, goko]", CI,
       add_job(GOKO, **{"if": "github.event_name == 'push'"}), "G9")
mutate("M42 new job on bare self-hosted", CI, add_job("self-hosted"), "not GitHub-hosted")
mutate("M43 new job on a custom self-hosted label", CI, add_job("goko-runner-chela"), "G9")
mutate("M44 new job with the goko split expression", CI, add_job(SPLIT), "G9")
mutate("M45 check permissions widened", CI, set_job("check", "permissions", {"contents": "write"}), "G9")
mutate("M46 check permissions dropped", CI, set_job("check", "permissions", None), "G9")
mutate("M47 workflow permissions widened", CI, lambda d: d.__setitem__("permissions", {"contents": "read", "id-token": "write"}), "G9")
mutate("M48 check step reads a secret", CI,
       lambda d: d["jobs"]["check"]["steps"][0].__setitem__("env", {"T": "${{ secrets.X }}"}), "G9")
mutate("M49 check step reads GITHUB_TOKEN", CI,
       lambda d: d["jobs"]["check"]["steps"][0].__setitem__("env", {"T": "${{ github.token }} GITHUB_TOKEN"}), "G9")
mutate("M50 self-hosted label hidden in a matrix", CI,
       lambda d: d["jobs"]["check"].__setitem__("strategy", {"matrix": {"os": ["self-hosted"]}}), "G9")

if fails:
    print(f"RUNS-ON-SPLIT FAILED: {fails} problem(s)")
    sys.exit(1)
print("RUNS-ON-SPLIT ok: Invariant holds and every mutation is rejected")
PY
