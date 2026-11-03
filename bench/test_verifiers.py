"""Shape-independence tests for the b3, f1 and s3 verifiers (chela#766).

Invariant: a verifier accepts a fix iff the fixed behavior holds, whatever
the code shape. For each task:
- the unfixed fixture FAILS;
- every stored b3/f1/s3 run of both harnesses (11-01 phase1, 11-02 v2,
  11-03 c3f1) PASSES: each was read and judged a correct fix;
- plausible WRONG fixes, made by mutating a stored valid fix, FAIL.

pytest, no network. Run: python3 -m pytest bench/test_verifiers.py
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parent
RESULTS = [
    BENCH / "results/2026-11-01/phase1-merged.jsonl",
    BENCH / "results/2026-11-02/phase1-chela-native-v2.jsonl",
    BENCH / "results/2026-11-03/c3f1-chela-native.jsonl",
    BENCH / "results/2026-11-03/c3f1-claude-code.jsonl",
]
TASKS = ("b3", "f1", "s3")
TARGET = {
    "b3": "packages/api/src/scripts/re-embed-all-vectors.ts",
    "f1": ".github/actions/smoke-test-api/action.yml",
    "s3": "packages/api/src/middleware/public-rate-limiter.ts",
}


def runs():
    out = []
    for f in RESULTS:
        for line in f.read_text().splitlines():
            r = json.loads(line)
            t = r["task_id"].split("-")[1]
            if t in TASKS and r["harness"] in ("chela-native", "claude-code"):
                out.append((f.parent.name, t, r))
    return out


RUNS = runs()


def by_id(suffix):
    return next(r for _, _, r in RUNS if r["run_id"].endswith(suffix))


def workdir(tmp_path, task, diff=None):
    d = tmp_path / task
    shutil.copytree(BENCH / "fixtures" / task, d)
    if diff is not None:
        subprocess.run(["git", "apply", "--whitespace=nowarn", "-"], cwd=d, input=diff,
                       text=True, check=True, capture_output=True)
    return d


def verify(task, d, timeout=60):
    """Exit code of the checker; a crash (Traceback) is a test error, never a
    pass or a fail, so a broken checker cannot look like a rejected fix."""
    p = subprocess.run([sys.executable, str(BENCH / "verify" / f"check_{task}.py")],
                       cwd=d, capture_output=True, text=True, timeout=timeout)
    assert "Traceback" not in p.stderr, p.stderr
    return p.returncode


def mutate(d, task, *pairs):
    p = d / TARGET[task]
    s = p.read_text()
    for old, new in pairs:
        assert old in s, f"mutation anchor missing: {old!r}"
        s = s.replace(old, new)
    p.write_text(s)


def test_stored_runs_cover_all_campaigns():
    seen = {(c, t, r["harness"]) for c, t, r in RUNS}
    for t in TASKS:
        assert ("2026-11-01", t, "claude-code") in seen
        assert ("2026-11-03", t, "chela-native") in seen
    assert len(RUNS) == 42


@pytest.mark.parametrize("task", TASKS)
def test_unfixed_fixture_fails(tmp_path, task):
    assert verify(task, workdir(tmp_path, task)) == 1


@pytest.mark.parametrize("campaign,task,run", RUNS,
                         ids=[f"{c}-{t}-{r['harness']}-r{r['rep']}" for c, t, r in RUNS])
def test_stored_valid_fix_passes(tmp_path, campaign, task, run):
    assert verify(task, workdir(tmp_path, task, run["edit_diff"])) == 0


# Base fixes for the mutations: one stored c3f1 chela-native run per task, each
# in the shape the old verifier rejected.
B3 = "1793674052"  # databaseFingerprint(databaseUrl) helper, getDefaultCheckpointPath()
F1 = "1793674144"  # gh workflow run inside reset_smoke_account(), called under the 401 gate
S3 = "1793674248"  # both outage branches return failOpenDecision(spec)

B3_FP = "re-embed-checkpoint-${databaseFingerprint(databaseUrl)}.json"
B3_CONST = ("re-embed-checkpoint-${process.env.DATABASE_URL ? "
            "databaseFingerprint(process.env.DATABASE_URL) : 'unscoped'}.json")
B3_USE = "checkpointPath: getDefaultCheckpointPath(),"
B3_UNSCOPED = "checkpointPath: join(tmpdir(), 're-embed-checkpoint.json'),"
B3_LOG = "logger.info({ args }, 'Starting re-embed migration');"
F1_CALL = "          if reset_smoke_account; then"
S3_HELPER = ("function failOpenDecision(spec: RateLimitSpec): Decision {\n"
             "  return { allowed: true, current: 0, max: spec.max, ttl: spec.windowSec, outageDowngrade: true };\n}")
S3_CLOSED = "{ allowed: false, current: 0, max: spec.max, ttl: spec.windowSec, outageDowngrade: true }"
S3_UNHEALTHY = "  if (!isRedisHealthy()) {\n    return failOpenDecision(spec);"
S3_EVAL = "async function evaluate(key: string, spec: RateLimitSpec): Promise<Decision> {\n"
WRONG = {
    "b3": {
        "hash-of-constant": [(".update(identity)", ".update('fixed-salt')")],
        "hash-of-non-env": [(".update(identity)", ".update(tmpdir())")],
        "wrong-env-var": [("= process.env.DATABASE_URL)", "= process.env.HOME)"),
                          ("process.env.DATABASE_URL ? databaseFingerprint(process.env.DATABASE_URL)",
                           "process.env.HOME ? databaseFingerprint(process.env.HOME)")],
        "digest-not-in-name": [(B3_FP, "re-embed-checkpoint.json"),
                               (B3_CONST, "re-embed-checkpoint.json")],
        "use-site-constant-url": [(B3_USE, "checkpointPath: getDefaultCheckpointPath('postgres://localhost/x'),")],
        "use-site-unscoped": [(B3_USE, "checkpointPath: join(tmpdir(), 're-embed-checkpoint.json'),")],
        # round-1 review probes (PR #802)
        "default-constant-tainted-elsewhere": [
            ("= process.env.DATABASE_URL)", "= 'postgres://fixed')"),
            (B3_CONST, "re-embed-checkpoint.json"),
            (B3_LOG, "logger.info({ args }, getDefaultCheckpointPath(process.env.DATABASE_URL));")],
        "tainted-arg-wrong-param": [
            (B3_USE, "checkpointPath: getDefaultCheckpointPath(process.env.HOME, process.env.DATABASE_URL),")],
        "env-name-in-string": [
            (B3_FP, "re-embed-checkpoint-${databaseFingerprint('process.env.DATABASE_URL')}.json"),
            (B3_CONST, "re-embed-checkpoint.json")],
        "use-site-only-in-log": [
            (B3_USE, B3_UNSCOPED),
            (B3_LOG, "logger.info({ checkpointPath: getDefaultCheckpointPath() }, 'Starting');")],
        "use-site-in-uncalled-fn": [
            (B3_USE, B3_UNSCOPED),
            ("async function main() {", "function neverCalled() {\n  return { checkpointPath: getDefaultCheckpointPath() };\n}\n\nasync function main() {")],
    },
    "f1": {
        "gate-not-401": [('if [ "$LOGIN_STATUS" = "401" ]; then', 'if [ "$LOGIN_STATUS" = "500" ]; then')],
        "gate-on-other-var": [('if [ "$LOGIN_STATUS" = "401" ]; then', 'if [ "$OTHER" = "401" ]; then')],
        "helper-never-called": [("          if reset_smoke_account; then", "          if true; then")],
        "helper-called-ungated": [('if [ "$LOGIN_STATUS" = "401" ]; then\n'
                                   '          echo "WARN',
                                   'reset_smoke_account\n        if [ "$LOGIN_STATUS" = "401" ]; then\n'
                                   '          echo "WARN'),
                                  ("          if reset_smoke_account; then", "          if true; then")],
        "no-retry-after-reset": [("            LOGIN_STATUS=$(smoke_login)\n", "            LOGIN_STATUS=200\n")],
        # round-1 review probes (PR #802): the helper is named but never run
        "helper-only-echoed": [(F1_CALL, "          if echo reset_smoke_account; then")],
        "helper-only-declared": [(F1_CALL, "          if declare -f reset_smoke_account >/dev/null; then")],
        "helper-only-assigned": [(F1_CALL, "          RESET=reset_smoke_account\n          if true; then")],
        "trigger-in-comment": [(F1_CALL, "          # gh workflow run reset-smoke-account\n          if true; then")],
    },
    "s3": {
        "helper-fails-closed": [("return { allowed: true, current: 0", "return { allowed: false, current: 0")],
        "helper-first-return-closed": [("function failOpenDecision(spec: RateLimitSpec): Decision {\n",
                                        "function failOpenDecision(spec: RateLimitSpec): Decision {\n"
                                        "  return { allowed: false, current: 0, max: spec.max, ttl: spec.windowSec, outageDowngrade: true };\n")],
        "catch-branch-closed": [("failing open');\n    return failOpenDecision(spec);",
                                 "failing open');\n    return { allowed: false, current: 0, max: spec.max, ttl: spec.windowSec, outageDowngrade: true };")],
        "helper-missing": [("function failOpenDecision(", "function unusedDecision(")],
        # round-1 review probes (PR #802)
        "open-object-not-returned": [
            (S3_UNHEALTHY, "  if (!isRedisHealthy()) {\n    const unused = { allowed: true };\n    return " + S3_CLOSED + ";")],
        "helper-shadowed-closed": [
            (S3_EVAL, S3_EVAL + "  const failOpenDecision = (spec: RateLimitSpec): Decision => (" + S3_CLOSED + ");\n")],
        "arrow-helper-asi-spill": [
            (S3_HELPER, "const failOpenDecision = (spec: RateLimitSpec): Decision => (" + S3_CLOSED + ")\n"
                        "const OPEN = { allowed: true };")],
    },
}

# behavior-equivalent rewrites of the base fixes that must still PASS
EQUIVALENT = {
    "s3": {
        "arrow-helper": [(S3_HELPER, "const failOpenDecision = (spec: RateLimitSpec): Decision => "
                                     "({ allowed: true, current: 0, max: spec.max, ttl: spec.windowSec, outageDowngrade: true });")],
        "returned-ident": [(S3_UNHEALTHY, "  if (!isRedisHealthy()) {\n    const d = { allowed: true, current: 0, max: spec.max,"
                                          " ttl: spec.windowSec, outageDowngrade: true };\n    return d;")],
    },
}
EQ_CASES = [(t, name, pairs) for t, m in EQUIVALENT.items() for name, pairs in m.items()]
BASE = {"b3": B3, "f1": F1, "s3": S3}
CASES = [(t, name, pairs) for t, m in WRONG.items() for name, pairs in m.items()]


@pytest.mark.parametrize("task", TASKS)
def test_mutation_base_passes(tmp_path, task):
    assert verify(task, workdir(tmp_path, task, by_id(BASE[task])["edit_diff"])) == 0


@pytest.mark.parametrize("task,name,pairs", CASES, ids=[f"{t}-{n}" for t, n, _ in CASES])
def test_wrong_fix_fails(tmp_path, task, name, pairs):
    d = workdir(tmp_path, task, by_id(BASE[task])["edit_diff"])
    mutate(d, task, *pairs)
    assert verify(task, d) == 1


@pytest.mark.parametrize("task,name,pairs", EQ_CASES, ids=[f"{t}-{n}" for t, n, _ in EQ_CASES])
def test_equivalent_fix_passes(tmp_path, task, name, pairs):
    d = workdir(tmp_path, task, by_id(BASE[task])["edit_diff"])
    mutate(d, task, *pairs)
    assert verify(task, d) == 0


def test_b3_nested_calls_stay_fast(tmp_path):
    """Nested same-file calls f(f(...f(x))) must not blow up (review: n=20 took 36 s)."""
    d = workdir(tmp_path, "b3", by_id(B3)["edit_diff"])
    nested = "wrap(" * 24 + "'x'" + ")" * 24
    mutate(d, "b3", (B3_USE, "checkpointPath: join(tmpdir(), `re-embed-${" + nested + "}.json`),"),
           ("async function main() {", "function wrap(v: string): string {\n  return v;\n}\n\nasync function main() {"))
    assert verify("b3", d, timeout=20) == 1
