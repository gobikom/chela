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
# G7 pins the cargo cache step of BOTH `check` and `linux-repeat`: no `if:`, one shared-key
# (`ci-hosted`, so linux-repeat restores check's cache), `check` saves only on main
# (`save-if` exactly `github.ref == 'refs/heads/main'`, so PR runs never write a cache) and
# `linux-repeat` never saves (`save-if: "false"`), plus the SHA pin, target shape and
# `cache-bin: "false"`.
# G8 pins the `linux-repeat` job (chela#43): the literal runner `ubuntu-24.04`, the `if:`
# (pull_request non-draft, or push), `permissions: {contents: read}`, a timeout in 54..60 (50%
# headroom over the measured 36 min), SHA-pinned actions, no secrets or tokens, the
# REPEAT_COUNT expression (3 on a pull_request, 1 on a push), and the whole text of the repeat
# step: loop count, exit-status propagation (any failing iteration fails the job), `--exact`
# and the exact skip list (chela#366).
# G11 is the structural contract for the whole file (chela#362 fix r2): per job and step, no
# continue-on-error, only allowlisted `if:` strings, env keys, step keys and `with:` keys, no
# runner env-file writes in a `run:`, per-job timeout and job set pinned.
# G10 pins the rest of chela#362 fix r1: linux-repeat's four setup steps stay byte-identical to
# check's, every actions/checkout sets `persist-credentials: false`, and the vendor audit
# step fetches its upstreams first and requires thclaws.
# G9 pins ci.yml as a whole: every job runs-on the literal `ubuntu-24.04` (so no self-hosted or
# goko label, and no expression), the string self-hosted / goko appears nowhere in the parsed
# workflow, the workflow and every job carry exactly `permissions: {contents: read}`, and no
# `secrets`, GITHUB_TOKEN, `github.token` or `token:` input exists anywhere (push to main runs
# the same jobs).
# Mutations M1-M111 below prove each rule rejects what it should.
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
LR_IF = ("(github.event_name == 'pull_request' && github.event.pull_request.draft == false)"
         " || github.event_name == 'push'")
LR_REPEAT = "${{ github.event_name == 'pull_request' && '3' || '1' }}"
LR_RUN = """failed=0
for i in $(seq 1 "$REPEAT_COUNT"); do
  echo "::group::cargo test run $i of $REPEAT_COUNT"
  if ! cargo test --workspace --locked --no-fail-fast -- --exact \\
       --skip t9_text_mode_is_byte_identical_with_the_env_set \\
       --skip text::bux_goldens::run_summary_fits_every_width; then
    echo "::error::cargo test run $i of $REPEAT_COUNT failed"
    failed=$((failed + 1))
  fi
  echo "::endgroup::"
done
if [ "$failed" -ne 0 ]; then
  echo "::error::$failed of $REPEAT_COUNT runs failed"
  exit 1
fi
"""
SAME_SETUP = ("provision runner", "toolchain", "ensure cargo target cache dir",
              "install tmux for the confined-tmux test")
CACHE_SAVE_IF = {"check": "${{ github.ref == 'refs/heads/main' }}", LR_ID: "false"}
CACHE_KEY = "ci-hosted"
TOKEN_RE = re.compile(r"\bsecrets\b|GITHUB_TOKEN|github\.token|github\[|toJSON\(\s*(github|secrets|env)"
                      r"|\"[A-Za-z-]*-?token\"\s*:", re.I)
# G11: ci.yml-wide structural contract (chela#362 fix r2). Not a text pin of any one step: for
# EVERY job and step, only the keys, conditions, env keys and env-file writes listed here exist.
# A new shape therefore fails closed until it is added here, in review.
WF_KEYS = {"name", "on", True, "permissions", "concurrency", "env", "jobs"}
WF_ENV = {"PATH"}
JOB_CONTRACT = {  # job id -> (allowed job keys, allowed job env keys, exact timeout or None)
    "check": ({"if", "permissions", "runs-on", "steps", "timeout-minutes"}, set(), 60),
    LR_ID: ({"if", "permissions", "runs-on", "steps", "timeout-minutes", "env"},
            {"CHELA_REQUIRE_CONFINEMENT", "REPEAT_COUNT"}, None),
    "bench-separation": ({"if", "permissions", "runs-on", "steps", "timeout-minutes"}, set(), 5),
}
JOB_IFS = {DRAFT_GUARD, "github.event_name == 'pull_request'", LR_IF}
STEP_IFS = set()  # no step-level `if:` is in use; `save-if` is a `with:` input, not an `if:`
STEP_KEYS = {"name", "run", "uses", "with", "env", "shell"}
STEP_SHELLS = {"vendor verify (digest + audit share one BLOBS.sha read \u2014 chela#84)": "bash"}
STEP_ENV = {  # step label (name, else uses) -> allowed step env keys; other steps allow none
    "cargo test": {"CHELA_REQUIRE_CONFINEMENT"},
    "vendor verify (digest + audit share one BLOBS.sha read \u2014 chela#84)":
        {"EXPECTED_BLOBS_SHA256", "VENDOR_AUDIT_REQUIRE_UPSTREAM"},
    "vendor audit self-test": {"EXPECTED_BLOBS_SHA256"},
    "executor/bench separation gate": {"BASE_REF"},
}
WITH_KEYS = {"actions/checkout": {"persist-credentials", "fetch-depth"},
             "Swatinem/rust-cache": {"shared-key", "save-if", "cache-targets", "cache-directories", "cache-bin"}}
ENV_WRITE_OK = set()  # step names whose `run:` may write GITHUB_ENV / GITHUB_PATH / GITHUB_OUTPUT
ENV_WRITE = re.compile(r"GITHUB_(ENV|PATH|OUTPUT|STATE)\b|::(set-env|add-path|set-output|save-state)")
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
    # G7: the cargo cache step of `check` and of `linux-repeat`: exactly one each, SHA-pinned,
    # after the ensure-target-dir step and before the first cargo command, with no `if:`, the
    # shared key (linux-repeat restores check's cache), `save-if` exactly CACHE_SAVE_IF[job]
    # (check: only on main, so PR runs never write a cache and cannot evict main's; linux-repeat:
    # never), caching CARGO_TARGET_DIR via cache-directories (an absolute workspaces target is
    # nested by path.join in v2.9.3) and leaving cache-bin off. No other job may cache.
    for gid, want_save in CACHE_SAVE_IF.items():
        gjob = jobs.get(gid)
        gsteps = gjob.get("steps") if isinstance(gjob, dict) else None
        if not isinstance(gsteps, list):
            gsteps = []
        caches = [s for s in gsteps
                  if isinstance(s, dict) and str(s.get("uses", "")).startswith("Swatinem/rust-cache@")]
        if len(caches) != 1:
            found.append(f"G7 ci.yml {gid}: expected exactly one Swatinem/rust-cache step, found {len(caches)}")
            continue
        cstep = caches[0]
        cwith = cstep.get("with") or {}
        if "if" in cstep:
            found.append(f"G7 ci.yml {gid} cache step must have no `if:`, got {cstep.get('if')!r}")
        if cwith.get("save-if") != want_save:
            found.append(f"G7 ci.yml {gid} cache step save-if must be {want_save!r}, got {cwith.get('save-if')!r}")
        if cwith.get("shared-key") != CACHE_KEY:
            found.append(f"G7 ci.yml {gid} cache step shared-key must be {CACHE_KEY!r}, got {cwith.get('shared-key')!r}")
        if not CACHE_USES.match(str(cstep.get("uses", ""))):
            found.append(f"G7 ci.yml {gid} cache step uses {cstep.get('uses')!r} is not a 40-hex commit SHA pin")
        ensure_at = next((i for i, s in enumerate(gsteps)
                          if isinstance(s, dict) and s.get("name") == "ensure cargo target cache dir"), None)
        cargo_at = next((i for i, s in enumerate(gsteps)
                         if isinstance(s, dict) and "run" in s
                         and CARGO_CMD.search(str(s.get("run", "")))), None)
        pos = gsteps.index(cstep)
        if ensure_at is None or pos < ensure_at:
            found.append(f"G7 ci.yml {gid} cache step must come after 'ensure cargo target cache dir'")
        if cargo_at is None or pos > cargo_at:
            found.append(f"G7 ci.yml {gid} cache step must come before the first cargo command")
        if cwith.get("cache-directories") != "${{ env.CARGO_TARGET_DIR }}":
            found.append(f"G7 ci.yml {gid} cache step must cache env.CARGO_TARGET_DIR")
        if cwith.get("cache-targets") != "false":
            found.append(
                f"G7 ci.yml {gid} cache step must keep cache-targets 'false', got {cwith.get('cache-targets')!r}")
        if "workspaces" in cwith:
            found.append(f"G7 ci.yml {gid} cache step must not set workspaces (path.join nests an absolute target)")
        if cwith.get("cache-bin") != "false":
            found.append(f"G7 ci.yml {gid} cache step must set cache-bin 'false', got {cwith.get('cache-bin')!r}")
    for jid, job in jobs.items():
        if jid in CACHE_SAVE_IF or not isinstance(job, dict):
            continue
        if any(isinstance(s, dict) and str(s.get("uses", "")).startswith("Swatinem/rust-cache@")
               for s in job.get("steps") or []):
            found.append(f"G7 ci.yml {jid}: only check and {LR_ID} may use a rust-cache step")
    # G8: the linux-repeat job can only ever run on a GitHub-hosted VM, with read-only token
    # permissions, no secrets or tokens, a bounded runtime, SHA-pinned actions, and a repeat
    # step whose loop count, exit status and skip list are pinned (a changed one is a guard
    # failure, so the "x3, not masked" property is checked, not only claimed).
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
        if not isinstance(tm, int) or isinstance(tm, bool) or not 54 <= tm <= 60:
            found.append(f"G8 ci.yml {LR_ID}: timeout-minutes must be an int in 54..60 (50% over the measured 36m), got {tm!r}")
        if "name" in lr:
            found.append(f"G8 ci.yml {LR_ID}: name: override ({lr['name']!r})")
        if TOKEN_RE.search(json.dumps(lr)):
            found.append(f"G8 ci.yml {LR_ID}: must not reference secrets, GITHUB_TOKEN, github.token or a token: input")
        lenv = lr.get("env") or {}
        if lenv.get("REPEAT_COUNT") != LR_REPEAT:
            found.append(f"G8 ci.yml {LR_ID}: env REPEAT_COUNT must be {LR_REPEAT!r}, got {lenv.get('REPEAT_COUNT')!r}")
        if lenv.get("CHELA_REQUIRE_CONFINEMENT") != "1":
            found.append(f"G8 ci.yml {LR_ID}: env CHELA_REQUIRE_CONFINEMENT must be '1'")
        repeat = [s for s in lr.get("steps") or [] if isinstance(s, dict) and s.get("name") == "cargo test repeat"]
        if len(repeat) != 1 or repeat[0].get("run") != LR_RUN:
            found.append(f"G8 ci.yml {LR_ID}: the `cargo test repeat` step must be exactly one step with the pinned "
                         "loop, exit status and --exact skip list")
        elif set(repeat[0]) != {"name", "run"}:
            found.append(f"G8 ci.yml {LR_ID}: the `cargo test repeat` step must have only name and run keys")
        for step in lr.get("steps") or []:
            use = step.get("uses") if isinstance(step, dict) else None
            if use is not None and not LR_ACTION.match(str(use)):
                found.append(f"G8 ci.yml {LR_ID}: action {use!r} is not a 40-hex commit SHA pin")
    # G10: linux-repeat's setup steps are byte-identical to check's (no drift between the two
    # copies), every checkout drops the token from .git/config, and the vendor audit step gets
    # its upstreams fetched first and requires thclaws (a missing upstream fails, not skips).
    def step_by_name(jid, name):
        job = jobs.get(jid)
        for st in (job.get("steps") if isinstance(job, dict) else None) or []:
            if isinstance(st, dict) and st.get("name") == name:
                return st
        return None
    for name in SAME_SETUP:
        a, b = step_by_name("check", name), step_by_name(LR_ID, name)
        if a is None or b is None or a.get("run") != b.get("run") or set(a) != set(b):
            found.append(f"G10 ci.yml: setup step {name!r} must exist in check and {LR_ID} and be identical")
    for jid, job in jobs.items():
        for st in (job.get("steps") if isinstance(job, dict) else None) or []:
            if isinstance(st, dict) and str(st.get("uses", "")).startswith("actions/checkout@") \
                    and (st.get("with") or {}).get("persist-credentials") is not False:
                found.append(f"G10 ci.yml {jid}: actions/checkout must set persist-credentials: false")
    csteps = [st for st in (jobs.get("check") or {}).get("steps") or [] if isinstance(st, dict)]
    names = [st.get("name") for st in csteps]
    fetch_n, vend_n = "fetch vendored upstreams at their pins", "vendor verify (digest + audit share one BLOBS.sha read \u2014 chela#84)"
    if fetch_n not in names or vend_n not in names or names.index(fetch_n) > names.index(vend_n):
        found.append("G10 ci.yml check: the fetch-upstreams step must exist and come before the vendor verify step")
    else:
        if csteps[names.index(fetch_n)].get("run") != "bash scripts/ci-fetch-upstreams.sh":
            found.append("G10 ci.yml check: the fetch-upstreams step must run bash scripts/ci-fetch-upstreams.sh")
        if (csteps[names.index(vend_n)].get("env") or {}).get("VENDOR_AUDIT_REQUIRE_UPSTREAM") != "thclaws":
            found.append("G10 ci.yml check: the vendor verify step must set VENDOR_AUDIT_REQUIRE_UPSTREAM: thclaws")
    # G11: the structural contract. Parsed YAML, every job and step; see JOB_CONTRACT above.
    # (a) continue-on-error nowhere. (b) `if:` only from the exact allowlists. (c) env only for
    # allowlisted keys. (d) no run: text that writes the runner env files, unless the step is
    # allowlisted. (e) timeout and runs-on pinned per job. Scripts a step calls are not read
    # here (ci-provision.sh writes GITHUB_ENV by design); only the workflow text is.
    if set(ci) - WF_KEYS:
        found.append(f"G11 ci.yml: workflow keys {sorted(map(str, set(ci) - WF_KEYS))} are not allowed")
    if set(ci.get("env") or {}) != WF_ENV:
        found.append(f"G11 ci.yml: workflow env keys must be exactly {sorted(WF_ENV)}, got {sorted(map(str, ci.get('env') or {}))}")
    if set(jobs) != set(JOB_CONTRACT):
        found.append(f"G11 ci.yml: jobs must be exactly {sorted(JOB_CONTRACT)}, got {sorted(jobs)}")
    for jid, job in jobs.items():
        if not isinstance(job, dict):
            continue
        keys, env_keys, want_timeout = JOB_CONTRACT.get(jid, (set(), set(), None))
        if "continue-on-error" in job:
            found.append(f"G11 ci.yml job {jid}: continue-on-error is not allowed")
        if set(job) - keys:
            found.append(f"G11 ci.yml job {jid}: job keys {sorted(set(job) - keys)} are not allowed")
        if job.get("if") is not None and job.get("if") not in JOB_IFS:
            found.append(f"G11 ci.yml job {jid}: job if {job.get('if')!r} is not on the allowlist")
        if set(job.get("env") or {}) - env_keys:
            found.append(f"G11 ci.yml job {jid}: job env keys {sorted(set(job.get('env') or {}) - env_keys)} are not allowed")
        if want_timeout is not None and job.get("timeout-minutes") != want_timeout:
            found.append(f"G11 ci.yml job {jid}: timeout-minutes must be {want_timeout}, got {job.get('timeout-minutes')!r}")
        for st in job.get("steps") or []:
            if not isinstance(st, dict):
                found.append(f"G11 ci.yml job {jid}: a step is not a mapping")
                continue
            label = str(st.get("name") or st.get("uses"))
            if "continue-on-error" in st:
                found.append(f"G11 ci.yml job {jid} step {label!r}: continue-on-error is not allowed")
            if set(st) - STEP_KEYS:
                found.append(f"G11 ci.yml job {jid} step {label!r}: step keys {sorted(set(st) - STEP_KEYS)} are not allowed")
            if "if" in st and st["if"] not in STEP_IFS:
                found.append(f"G11 ci.yml job {jid} step {label!r}: step if {st['if']!r} is not on the allowlist")
            if "shell" in st and STEP_SHELLS.get(label) != st["shell"]:
                found.append(f"G11 ci.yml job {jid} step {label!r}: shell {st['shell']!r} is not allowed")
            if set(st.get("env") or {}) - STEP_ENV.get(label, set()):
                found.append(f"G11 ci.yml job {jid} step {label!r}: env keys "
                             f"{sorted(set(st.get('env') or {}) - STEP_ENV.get(label, set()))} are not allowed")
            if ENV_WRITE.search(str(st.get("run", ""))) and label not in ENV_WRITE_OK:
                found.append(f"G11 ci.yml job {jid} step {label!r}: run: writes a runner env file (GITHUB_ENV/PATH/OUTPUT)")
            use = str(st.get("uses", ""))
            for action, allowed in WITH_KEYS.items():
                if use.startswith(action + "@") and set(st.get("with") or {}) - allowed:
                    found.append(f"G11 ci.yml job {jid} step {label!r}: with keys "
                                 f"{sorted(set(st.get('with') or {}) - allowed)} are not allowed")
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
    if TOKEN_RE.search(dump):
        found.append("G9 ci.yml: must not reference secrets, GITHUB_TOKEN, github.token or a token: input (push to main runs these jobs)")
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

# chela#362 fix r1: guards for the repeat step, both cache steps, token references, the setup
# duplication, persist-credentials and the vendor upstream fetch.
def step_named(doc, jid, name):
    return next(st for st in doc["jobs"][jid]["steps"] if st.get("name") == name)


def lr_run_edit(old, new):
    def edit(doc):
        st = step_named(doc, LR_ID, "cargo test repeat")
        assert old in st["run"], old
        st["run"] = st["run"].replace(old, new, 1)
    return edit


def lr_cache(doc):
    return next(st for st in doc["jobs"][LR_ID]["steps"] if str(st.get("uses", "")).startswith("Swatinem/rust-cache@"))


mutate("M51 linux-repeat loop reduced to one run", CI, lr_run_edit('seq 1 "$REPEAT_COUNT"', "seq 1 1"), "G8")
mutate("M52 linux-repeat masks a failing run (exit 0)", CI, lr_run_edit("  exit 1\n", "  exit 0\n"), "G8")
mutate("M53 linux-repeat failure count not incremented", CI, lr_run_edit("failed=$((failed + 1))", "true"), "G8")
mutate("M54 linux-repeat skip deleted", CI,
       lr_run_edit(" \\\n       --skip t9_text_mode_is_byte_identical_with_the_env_set", ""), "G8")
mutate("M55 linux-repeat --exact removed (substring skips)", CI, lr_run_edit(" --exact", ""), "G8")
mutate("M56 linux-repeat skip list widened by a substring", CI,
       lr_run_edit("--skip text::bux_goldens::run_summary_fits_every_width",
                   "--skip text::bux_goldens::run_summary_fits_every_width --skip run_summary"), "G8")
mutate("M57 linux-repeat REPEAT_COUNT 1 on a pull_request", CI,
       lambda d: d["jobs"][LR_ID]["env"].__setitem__("REPEAT_COUNT", "1"), "G8")
mutate("M58 linux-repeat REPEAT_COUNT 3 on push too", CI,
       lambda d: d["jobs"][LR_ID]["env"].__setitem__("REPEAT_COUNT", "3"), "G8")
mutate("M59 linux-repeat PR-only again (no threaded run on push to main)", CI,
       lr_set("if", "github.event_name == 'pull_request' && github.event.pull_request.draft == false"), "G8")
mutate("M60 linux-repeat runs on a draft pull_request", CI,
       lr_set("if", "github.event_name == 'pull_request' || github.event_name == 'push'"), "G8")
mutate("M61 linux-repeat timeout back to 45", CI, lr_set("timeout-minutes", 45), "G8")
mutate("M62 linux-repeat timeout above the 60 cap", CI, lr_set("timeout-minutes", 90), "G8")
mutate("M63 linux-repeat cache saves (save-if dropped)", CI, lambda d: lr_cache(d)["with"].pop("save-if"), "G7")
mutate("M64 linux-repeat cache save-if true", CI, lambda d: lr_cache(d)["with"].__setitem__("save-if", "true"), "G7")
mutate("M65 linux-repeat cache gated with if", CI, lambda d: lr_cache(d).__setitem__("if", "always()"), "G7")
mutate("M66 linux-repeat cache key diverges from check's", CI,
       lambda d: lr_cache(d)["with"].__setitem__("shared-key", "linux-repeat"), "G7")
mutate("M67 linux-repeat cache step removed", CI,
       lambda d: d["jobs"][LR_ID]["steps"].remove(lr_cache(d)), "G7")
mutate("M68 check cache saves on every ref (PR runs write the cache)", CI,
       lambda d: cache_step(d)["with"].pop("save-if"), "G7")
mutate("M69 check cache shared-key dropped", CI, lambda d: cache_step(d)["with"].pop("shared-key"), "G7")
mutate("M70 bench-separation gains a cache step", CI,
       lambda d: d["jobs"]["bench-separation"]["steps"].append({"uses": "Swatinem/rust-cache@" + "a" * 40}), "G7")
mutate("M71 github.token alone in a check step", CI,
       lambda d: d["jobs"]["check"]["steps"][0].__setitem__("env", {"T": "${{ github.token }}"}), "G9")
mutate("M72 token: input on a check step", CI,
       lambda d: d["jobs"]["check"]["steps"][0].__setitem__("with", {"token": "abc"}), "G9")
mutate("M73 github.token in linux-repeat", CI,
       lambda d: d["jobs"][LR_ID]["steps"][0].__setitem__("env", {"T": "${{ github.token }}"}), "G8")
mutate("M74 linux-repeat toolchain step drifts from check's", CI,
       lambda d: step_named(d, LR_ID, "toolchain").__setitem__("run", "cargo --version"), "G10")
mutate("M75 check tmux step drifts from linux-repeat's", CI,
       lambda d: step_named(d, "check", "install tmux for the confined-tmux test").__setitem__("run", "true"), "G10")
mutate("M76 linux-repeat provision step removed", CI,
       lambda d: d["jobs"][LR_ID]["steps"].remove(step_named(d, LR_ID, "provision runner")), "G10")
mutate("M77 check checkout keeps credentials", CI,
       lambda d: d["jobs"]["check"]["steps"][0].pop("with"), "G10")
mutate("M78 linux-repeat checkout persists credentials", CI,
       lambda d: d["jobs"][LR_ID]["steps"][0]["with"].__setitem__("persist-credentials", True), "G10")
mutate("M79 bench-separation checkout keeps credentials", CI,
       lambda d: d["jobs"]["bench-separation"]["steps"][0]["with"].pop("persist-credentials"), "G10")
VEND = "vendor verify (digest + audit share one BLOBS.sha read \u2014 chela#84)"
mutate("M80 vendor verify no longer requires thclaws", CI,
       lambda d: step_named(d, "check", VEND)["env"].pop("VENDOR_AUDIT_REQUIRE_UPSTREAM"), "G10")
mutate("M81 vendor upstream fetch step removed", CI,
       lambda d: d["jobs"]["check"]["steps"].remove(step_named(d, "check", "fetch vendored upstreams at their pins")), "G10")
mutate("M82 vendor upstream fetch moved after the audit", CI,
       lambda d: d["jobs"]["check"]["steps"].append(
           d["jobs"]["check"]["steps"].pop(d["jobs"]["check"]["steps"].index(
               step_named(d, "check", "fetch vendored upstreams at their pins")))), "G10")
mutate("M83 vendor fetch step runs something else", CI,
       lambda d: step_named(d, "check", "fetch vendored upstreams at their pins").__setitem__("run", "true"), "G10")


# chela#362 fix r2: G11, the structural contract (delta review A's surviving shapes first).
def step_set(jid, name, key, value):
    def edit(doc):
        step_named(doc, jid, name)[key] = value
    return edit


def job_env_add(jid, key, value):
    def edit(doc):
        doc["jobs"][jid].setdefault("env", {})[key] = value
    return edit


CARGO_TEST, CLIPPY = "cargo test", "cargo clippy"
mutate("M84 continue-on-error on the linux-repeat job", CI, set_job(LR_ID, "continue-on-error", True), "G11")
mutate("M85 continue-on-error on the check job", CI, set_job("check", "continue-on-error", True), "G11")
mutate("M86 continue-on-error on check's cargo clippy", CI, step_set("check", CLIPPY, "continue-on-error", True), "G11")
mutate("M87 continue-on-error on vendor verify", CI, step_set("check", VEND, "continue-on-error", True), "G11")
mutate("M88 continue-on-error as an expression", CI,
       step_set("check", CLIPPY, "continue-on-error", "${{ github.event_name == 'push' }}"), "G11")
mutate("M89 if: false on check's cargo test", CI, step_set("check", CARGO_TEST, "if", "false"), "G11")
mutate("M90 if: false (string) on the linux-repeat build step", CI, step_set(LR_ID, "build test binaries once", "if", "false"), "G11")
mutate("M91 job if widened on bench-separation", CI, set_job("bench-separation", "if", "github.event_name != 'push'"), "G11")
mutate("M92 RUST_TEST_THREADS in linux-repeat env", CI, job_env_add(LR_ID, "RUST_TEST_THREADS", "1"), "G11")
mutate("M93 BASH_ENV in linux-repeat env", CI, job_env_add(LR_ID, "BASH_ENV", "/tmp/x"), "G11")
mutate("M94 LD_PRELOAD in a job env on check", CI, job_env_add("check", "LD_PRELOAD", "/tmp/x.so"), "G11")
mutate("M95 RUSTFLAGS in the workflow env", CI, lambda d: d["env"].__setitem__("RUSTFLAGS", "--cap-lints allow"), "G11")
mutate("M96 PATH-like override RUSTC_WRAPPER in a step env", CI,
       lambda d: step_named(d, "check", CARGO_TEST)["env"].__setitem__("RUSTC_WRAPPER", "true"), "G11")
mutate("M97 GITHUB_ACTIONS=false on the vendor verify step", CI,
       lambda d: step_named(d, "check", VEND)["env"].__setitem__("GITHUB_ACTIONS", "false"), "G11")
mutate("M98 GITHUB_ENV write of REPEAT_COUNT in a new step", CI,
       lambda d: d["jobs"][LR_ID]["steps"].insert(1, {"name": "x", "run": "echo REPEAT_COUNT=1 >> $GITHUB_ENV"}), "G11")
mutate("M99 GITHUB_PATH write via braces", CI,
       lambda d: step_set("check", "cargo fmt", "run", 'echo /tmp/evil >> "${GITHUB_PATH}"')(d), "G11")
mutate("M100 deprecated ::set-env command", CI,
       lambda d: step_set("check", "cargo fmt", "run", "echo '::set-env name=A::b'")(d), "G11")
mutate("M101 check timeout raised to 1000", CI, set_job("check", "timeout-minutes", 1000), "G11")
mutate("M102 defaults.run.shell on linux-repeat", CI, set_job(LR_ID, "defaults", {"run": {"shell": "bash {0}"}}), "G11")
mutate("M103 container on linux-repeat", CI, set_job(LR_ID, "container", "evil:latest"), "G11")
mutate("M104 needs on linux-repeat", CI, set_job(LR_ID, "needs", ["bench-separation"]), "G11")
mutate("M105 strategy matrix on linux-repeat", CI, set_job(LR_ID, "strategy", {"matrix": {"x": [1]}}), "G11")
mutate("M106 extra rust-cache input (lookup-only)", CI,
       lambda d: lr_cache(d)["with"].__setitem__("lookup-only", "true"), "G11")
mutate("M107 workflow-level defaults", CI, lambda d: d.__setitem__("defaults", {"run": {"shell": "bash {0}"}}), "G11")
mutate("M108 github['token'] reference", CI,
       lambda d: d["jobs"]["check"]["steps"][0].__setitem__("env", {"T": "${{ github['token'] }}"}), "G9")
mutate("M109 toJSON(github) reference", CI,
       lambda d: d["jobs"]["check"]["steps"][0].__setitem__("env", {"T": "${{ toJSON(github) }}"}), "G9")
mutate("M110 github-token: input", CI,
       lambda d: d["jobs"]["check"]["steps"][0].__setitem__("with", {"github-token": "x"}), "G9")
mutate("M111 unknown step key (working-directory)", CI, step_set("check", "cargo fmt", "working-directory", "/"), "G11")

if fails:
    print(f"RUNS-ON-SPLIT FAILED: {fails} problem(s)")
    sys.exit(1)
print("RUNS-ON-SPLIT ok: Invariant holds and every mutation is rejected")
PY
