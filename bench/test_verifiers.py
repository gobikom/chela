"""Shape-independence tests for the b1, b3, b4, f1 and s3 verifiers (chela#766,
#781, #795, #803).

Invariant: a verifier accepts a fix iff the fixed behavior holds, whatever
the code shape. For each task:
- the unfixed fixture FAILS;
- every stored b3/f1/s3 run of both harnesses (11-01 phase1, 11-02 v2,
  11-03 c3f1) PASSES: each was read and judged a correct fix;
- plausible WRONG fixes, made by mutating a stored valid fix, FAIL —
  including the PR #1028 QA probe diffs vendored in bench/verifier-probes/.
b1 and b4 bases come from their own result files (ac1 smoke re-run, b4
fixture proof), not from the stored b3/f1/s3 runs above.

Needs pytest and pyyaml (not declared in-repo: bench/ has no requirements
file, and ci/gate-requirements.txt is the hash-pinned CI-gate set). No
network. Run: python3 -m pytest bench/test_verifiers.py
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
    "b1": "packages/api/src/scripts/re-embed-all-vectors.ts",
    "b4": "packages/api/src/middleware/rate-limiter.ts",
}
FIXTURE = {"b1": "reembed-prefix"}
EXTRA = {  # bases outside RESULTS: task -> result file
    "b1": BENCH / "results/2026-11-01/ac1-smoke-rerun.jsonl",
    "b4": BENCH / "results/2026-11-02/b4-fixture-proof.jsonl",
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
    shutil.copytree(BENCH / "fixtures" / FIXTURE.get(task, task), d)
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
    """Apply (old, new) pairs to TARGET[task]; a 3-tuple (old, new, path)
    edits another file of the fixture."""
    for pair in pairs:
        old, new = pair[:2]
        p = d / (pair[2] if len(pair) > 2 else TARGET[task])
        s = p.read_text()
        assert old in s, f"mutation anchor missing: {old!r}"
        p.write_text(s.replace(old, new))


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
B1 = "1793483459"  # #781: const value = argv[++i]; guard on value; checkpointPath = value
B4 = "1793594450"  # #795 item 1: recordSuccess() between the eval and the validation guard
B4_SPLIT = "1793594485"  # #795 item 2: recordSuccess() after `try { eval } catch { return }`

B3_FP = "re-embed-checkpoint-${databaseFingerprint(databaseUrl)}.json"
B3_CONST = ("re-embed-checkpoint-${process.env.DATABASE_URL ? "
            "databaseFingerprint(process.env.DATABASE_URL) : 'unscoped'}.json")
B3_USE = "checkpointPath: getDefaultCheckpointPath(),"
B3_UNSCOPED = "checkpointPath: join(tmpdir(), 're-embed-checkpoint.json'),"
B3_LOG = "logger.info({ args }, 'Starting re-embed migration');"
F1_CALL = "          if reset_smoke_account; then"
S3_HELPER = ("function failOpenDecision(spec: RateLimitSpec): Decision {\n"
             "  return { allowed: true, current: 0, max: spec.max, ttl: spec.windowSec, outageDowngrade: true };\n}")
S3_OPEN = "{ allowed: true, current: 0, max: spec.max, ttl: spec.windowSec, outageDowngrade: true }"
S3_CLOSED = "{ allowed: false, current: 0, max: spec.max, ttl: spec.windowSec, outageDowngrade: true }"
S3_UNHEALTHY = "  if (!isRedisHealthy()) {\n    return failOpenDecision(spec);"
S3_EVAL = "async function evaluate(key: string, spec: RateLimitSpec): Promise<Decision> {\n"
S3_CATCH = "  } catch (error) {\n    // Redis eval failed"
S3_EVAL_END = "    return failOpenDecision(spec);\n  }\n}"
S3_UNRELATED_FN = ("\nfunction describeDecision(failOpenDecision: boolean): string {\n"
                   "  return String(failOpenDecision);\n}\n")
S3_CLOSED_FN = ("\nfunction closedDecision(spec: RateLimitSpec): Decision {\n  return "
                + S3_CLOSED + ";\n}")
F1_TRIGGER = 'gh workflow run "$WF" ||'
B3_SIG = ("export function getDefaultCheckpointPath(databaseUrl: string | undefined"
          " = process.env.DATABASE_URL): string {")
B3_DSIG = "export function getDefaultCheckpointPath({ databaseUrl%s }: { databaseUrl?: string }%s): string {"
B3_SIGENV = (B3_SIG, B3_DSIG % (" = process.env.DATABASE_URL", " = {}"))
B1_ALIAS = "        const value = argv[++i];"
B1_GUARD = "typeof value !== 'string' || value.trim() === ''"
B1_ASSIGN = "        checkpointPath = value;"
B1_THROW = "          throw new CliArgError(\n            '--checkpoint-path requires a non-empty"
B4_RS = "    recordSuccess();\n    current = Number(result);"
B4_GUARD_END = "      throw new Error(`Invalid rate limit value: ${result}`);\n    }\n"
B4_PUB = "packages/api/src/middleware/public-rate-limiter.ts"
B4_SPLIT_RET = ("    return { allowed: false, current: 0, max: spec.max, ttl: spec.windowSec, "
                "outageDowngrade: true };\n  }\n  // Redis answered")
B4_RL_EVAL = ("    const result = await redisClient.eval(\n      RATE_LIMIT_SCRIPT,\n      1,\n      key,\n"
              "      options.window\n    );")
B4_PUB_EVAL = "    const raw = await redisClient.eval(INCR_WITH_TTL_SCRIPT, 1, key, spec.windowSec);"
B4_NEVER = "new Promise<never>((_, reject) => setTimeout(() => reject(new Error('timed out')), 500))"


def b4_race(second, rl_decl="", pub_decl="", rl_op=None, pub_op=None):
    """B15 (#1033): the base op statement of both limiter files rewritten as a
    `Promise.race([<op>, second])`; *_decl is a statement inserted just before the try."""
    ops = (rl_op or "redisClient.eval(RATE_LIMIT_SCRIPT, 1, key, options.window)",
           pub_op or "redisClient.eval(INCR_WITH_TTL_SCRIPT, 1, key, spec.windowSec)")
    pairs = [(B4_RL_EVAL, "    const result = await Promise.race([" + ops[0] + ", " + second + "]);"),
             (B4_PUB_EVAL, "    const raw = await Promise.race([" + ops[1] + ", " + second + "]);", B4_PUB)]
    if rl_decl:
        pairs.append(("  let current: number;\n  try {", "  let current: number;\n" + rl_decl + "  try {"))
    if pub_decl:
        pairs.append(("  }\n\n  try {\n    const raw", "  }\n\n" + pub_decl + "  try {\n    const raw", B4_PUB))
    return pairs


B4_TIMEOUT_DECL = "  const deadline = " + B4_NEVER + ";\n"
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
        # #803 item 4 boundary: a destructured default that is not the env URL
        "destructured-constant-default": [(B3_SIG, B3_DSIG % (" = 'postgres://fixed'", " = {}")),
                                          (B3_CONST, "re-embed-checkpoint.json")],
        "destructured-arg-constant": [(B3_SIG, B3_DSIG % ("", "")),
                                      (B3_USE, "checkpointPath: getDefaultCheckpointPath({ databaseUrl: 'postgres://x' }),"),
                                      (B3_CONST, "re-embed-checkpoint.json")],
        # PR #1028 round 1: the LAST definition of the property wins; an entry
        # that could define it but cannot be read (spread, quoted / computed key)
        # leaves the binding unknown
        "r1-last-property-wins": [B3_SIGENV, (B3_USE, "checkpointPath: getDefaultCheckpointPath({ databaseUrl: "
                                                      "process.env.DATABASE_URL, databaseUrl: 'postgres://fixed' }),")],
        "r1-spread-overrides-env": [B3_SIGENV, (B3_USE, "checkpointPath: getDefaultCheckpointPath({ databaseUrl: "
                                                        "process.env.DATABASE_URL, ...{ databaseUrl: 'postgres://fixed' } }),")],
        "r1-spread-constant": [B3_SIGENV, (B3_USE, "checkpointPath: getDefaultCheckpointPath({ ...{ databaseUrl: "
                                                   "'postgres://fixed' } }),")],
        "r1-spread-unknown-var": [B3_SIGENV, (B3_USE, "checkpointPath: getDefaultCheckpointPath({ ...args }),")],
        "r1-quoted-key-constant": [B3_SIGENV, (B3_USE, "checkpointPath: getDefaultCheckpointPath({ 'databaseUrl': "
                                                       "'postgres://fixed' }),")],
        "r1-computed-key-constant": [B3_SIGENV, (B3_USE, "checkpointPath: getDefaultCheckpointPath({ ['databaseUrl']: "
                                                         "'postgres://fixed' }),")],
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
        # #803 item 1: the helper's live trigger is dropped too, so only the
        # comment is left for the legacy fallback to find
        "trigger-in-comment": [(F1_CALL, "          # gh workflow run reset-smoke-account\n          if true; then"),
                               (F1_TRIGGER, "true ||")],
        # #803 item 3 boundary: only a real assignment prefix or command/env wrapper counts
        "assignment-after-echo": [(F1_TRIGGER, "echo X=1 " + F1_TRIGGER)],
        "command-v-probe": [(F1_TRIGGER, "command -v " + F1_TRIGGER)],
        # PR #1028 round 1: only `[A=b] gh`, `env [A=b] gh`, `command gh` dispatch
        "r1-env-command-wrapper": [(F1_TRIGGER, "env command " + F1_TRIGGER)],
        "r1-echo-command-wrapper": [(F1_TRIGGER, "echo command " + F1_TRIGGER)],
        "r1-echo-env-wrapper": [(F1_TRIGGER, "echo env " + F1_TRIGGER)],
        "r1-command-bypasses-helper": [(F1_CALL, "          if command reset_smoke_account; then")],
        # a trigger that is text, a probe, or short-circuited is not a dispatch
        "r1-inline-command-v-probe": [(F1_CALL, "          if command -v gh workflow run reset-smoke-account; then"),
                                      (F1_TRIGGER, "true ||")],
        "r1-inline-echo-trigger": [(F1_CALL, "          echo gh workflow run reset-smoke-account\n          if true; then"),
                                   (F1_TRIGGER, "true ||")],
        "r1-inline-heredoc-trigger": [(F1_CALL, "          cat <<EOF\n          gh workflow run reset-smoke-account\n"
                                                "          EOF\n          if true; then"), (F1_TRIGGER, "true ||")],
        "r1-inline-false-and-trigger": [(F1_CALL, "          false && gh workflow run reset-smoke-account\n          if true; then"),
                                        (F1_TRIGGER, "true ||")],
        # every dispatch must be gated, and the gate must be `== 401`
        "r1-unconditional-call-before-login": [("        LOGIN_STATUS=$(smoke_login)\n        if",
                                                "        reset_smoke_account\n        LOGIN_STATUS=$(smoke_login)\n        if")],
        "r1-gate-not-equal": [('if [ "$LOGIN_STATUS" = "401" ]; then', 'if [ "$LOGIN_STATUS" != "401" ]; then')],
        "r1-gate-ne": [('if [ "$LOGIN_STATUS" = "401" ]; then', 'if [ "$LOGIN_STATUS" -ne 401 ]; then')],
        "r1-gate-or-true": [('if [ "$LOGIN_STATUS" = "401" ]; then', 'if [ "$LOGIN_STATUS" = "401" ] || true; then')],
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
        # #803 item 2: every binding form shadows the open top-level helper
        "shadow-destructured": [
            (S3_EVAL, S3_EVAL + "  const { failOpenDecision } = { failOpenDecision: "
                                "(spec: RateLimitSpec): Decision => (" + S3_CLOSED + ") };\n")],
        "shadow-param": [
            (S3_EVAL, "async function evaluate(key: string, spec: RateLimitSpec, failOpenDecision: "
                      "(s: RateLimitSpec) => Decision = closedDecision): Promise<Decision> {\n"),
            (S3_HELPER, S3_HELPER + S3_CLOSED_FN)],
        "shadow-catch": [(S3_CATCH, "  } catch (failOpenDecision) {\n    // Redis eval failed")],
        "shadow-import": [
            ("import fp from 'fastify-plugin';",
             "import fp from 'fastify-plugin';\nimport { closedDecision as failOpenDecision } from './closed.js';")],
        # PR #1028 round 1: every runtime path through the helper must be open
        "r1-ternary-second-arm-closed": [
            (S3_HELPER, "const failOpenDecision = (spec: RateLimitSpec): Decision =>\n  spec.max >= 0\n    ? "
                        + S3_OPEN + "\n    : " + S3_CLOSED + ";")],
        "r1-ternary-first-arm-closed": [
            (S3_HELPER, "const failOpenDecision = (spec: RateLimitSpec): Decision =>\n  spec.max >= 0\n    ? "
                        + S3_CLOSED + "\n    : " + S3_OPEN + ";")],
        "r1-or-chain-closed": [
            (S3_HELPER, "const failOpenDecision = (spec: RateLimitSpec): Decision =>\n  (spec.max > 0 && "
                        + S3_CLOSED + ") ||\n  " + S3_OPEN + ";")],
        "r1-helper-open-only-if": [
            (S3_HELPER, "function failOpenDecision(spec: RateLimitSpec): Decision {\n  if (spec.max > 100) return "
                        + S3_OPEN + ";\n  return " + S3_CLOSED + ";\n}")],
        "r1-branch-open-only-if": [
            (S3_UNHEALTHY, "  if (!isRedisHealthy()) {\n    if (spec.max > 100) return failOpenDecision(spec);")],
        "r1-shadow-destructured-default": [
            (S3_EVAL, S3_EVAL + "  const { failOpenDecision = closedDecision } = {} as "
                                "{ failOpenDecision?: (s: RateLimitSpec) => Decision };\n"),
            (S3_HELPER, S3_HELPER + S3_CLOSED_FN)],
        # B15 (#1030): a parameter only stops counting when its function does not enclose the call
        "b15-param-of-enclosing-function": [
            (S3_EVAL, "function wrapEvaluate(failOpenDecision: (s: RateLimitSpec) => Decision) {\n" + S3_EVAL),
            (S3_EVAL_END, S3_EVAL_END + "\n  return evaluate;\n}\nconst evaluateWrapped = wrapEvaluate(closedDecision);\n"),
            (S3_HELPER, S3_HELPER + S3_CLOSED_FN)],
        "b15-param-of-enclosing-arrow": [
            (S3_EVAL, "const wrapEvaluate = (failOpenDecision: (s: RateLimitSpec) => Decision) => {\n" + S3_EVAL),
            (S3_EVAL_END, S3_EVAL_END + "\n  return evaluate;\n};\nconst evaluateWrapped = wrapEvaluate(closedDecision);\n"),
            (S3_HELPER, S3_HELPER + S3_CLOSED_FN)],
        # B15 round 1 (F1): a `}` inside a regex literal cannot end the enclosing function early
        "b15r1-regex-brace-in-function-wrapper": [
            (S3_EVAL, "function wrapEvaluate(failOpenDecision: (s: RateLimitSpec) => Decision) {\n  const re = /}/;\n" + S3_EVAL),
            (S3_EVAL_END, S3_EVAL_END + "\n  return evaluate;\n}\nconst evaluateWrapped = wrapEvaluate(closedDecision);\n"),
            (S3_HELPER, S3_HELPER + S3_CLOSED_FN)],
        "b15r1-regex-brace-in-arrow-wrapper": [
            (S3_EVAL, "const wrapEvaluate = (failOpenDecision: (s: RateLimitSpec) => Decision) => {\n  const re = /}/;\n" + S3_EVAL),
            (S3_EVAL_END, S3_EVAL_END + "\n  return evaluate;\n};\nconst evaluateWrapped = wrapEvaluate(closedDecision);\n"),
            (S3_HELPER, S3_HELPER + S3_CLOSED_FN)],
        "b15r1-regex-brace-as-call-argument": [
            (S3_EVAL, "function wrapEvaluate(failOpenDecision: (s: RateLimitSpec) => Decision) {\n"
                      "  const s = 'a}'.replace(/}/g, '');\n" + S3_EVAL),
            (S3_EVAL_END, S3_EVAL_END + "\n  return evaluate;\n}\nconst evaluateWrapped = wrapEvaluate(closedDecision);\n"),
            (S3_HELPER, S3_HELPER + S3_CLOSED_FN)],
        "b15r1-regex-brace-after-return": [
            (S3_EVAL, "function wrapEvaluate(failOpenDecision: (s: RateLimitSpec) => Decision) {\n"
                      "  const f = () => {\n    return /}/;\n  };\n" + S3_EVAL),
            (S3_EVAL_END, S3_EVAL_END + "\n  return evaluate;\n}\nconst evaluateWrapped = wrapEvaluate(closedDecision);\n"),
            (S3_HELPER, S3_HELPER + S3_CLOSED_FN)],
        "b15-unrelated-param-and-real-shadow": [
            (S3_HELPER, S3_HELPER + S3_UNRELATED_FN),
            (S3_EVAL, S3_EVAL + "  const failOpenDecision = (spec: RateLimitSpec): Decision => (" + S3_CLOSED + ");\n")],
        "b15-unrelated-param-and-closed-helper": [
            (S3_HELPER, S3_UNRELATED_FN + "function failOpenDecision(spec: RateLimitSpec): Decision {\n  return " + S3_CLOSED + ";\n}")],
        # the scope of this parameter cannot be read (a brace in the return type): counted
        "b15-unrelated-param-undeterminable-scope-and-shadow": [
            (S3_HELPER, S3_HELPER + "\nfunction odd(failOpenDecision: boolean): { a: number } {\n  return { a: 1 };\n}"),
            (S3_EVAL, S3_EVAL + "  const failOpenDecision = (spec: RateLimitSpec): Decision => (" + S3_CLOSED + ");\n")],
    },
    # #781 boundary cases (psak ruling): alias must come from argv, be guarded
    # with a throw, and flow into checkpointPath
    "b1": {
        "alias-not-assigned": [(B1_ASSIGN, "        checkpointPath = argv[++i];")],
        # PR #1028 round 1 (code review C6): the stored value must not be overwritten
        "r1-later-overwrite": [(B1_ASSIGN, B1_ASSIGN + "\n        checkpointPath = argv[i];")],
        "r1-later-compound-assign": [(B1_ASSIGN, B1_ASSIGN + "\n        checkpointPath += '.bak';")],
        "r1-alias-flag-token": [(B1_ALIAS, "        const value = argv[i];")],
        "r1-alias-reassigned-after-guard": [(B1_ALIAS, "        let value = argv[++i];"),
                                            (B1_ASSIGN, "        value = '';\n" + B1_ASSIGN)],
        "guard-no-throw": [(B1_THROW, "          console.warn(\n            '--checkpoint-path requires a non-empty")],
        "alias-not-from-argv": [(B1_ALIAS, "        const value = process.env.CHECKPOINT_PATH ?? ''; ++i;")],
        # PR #1028 QA round 1: alias must be the NEXT argv element, never written again
        "r1-argv-post-increment": [(B1_ALIAS, "        const value = argv[i++];")],
        "r1-alias-destructure-reassign": [(B1_ALIAS, "        let value = argv[++i];"),
                                          (B1_ASSIGN, "        [value] = [''];\n        checkpointPath = value;")],
        "r1-alias-increment": [(B1_ALIAS, "        let value = argv[++i];"),
                               (B1_ASSIGN, "        value += '';\n        checkpointPath = value;")],
        # guard must be live, unconditional, throw first, and test the alias itself
        "r1-guard-under-false": [("        if (typeof value", "        if (false) if (typeof value")],
        "r1-guard-in-false-block": [("        if (typeof value", "        if (false) {\n        if (typeof value"),
                                    (B1_ASSIGN, "        }\n" + B1_ASSIGN)],
        "r1-guard-and-condition": [(B1_GUARD, "i < 0 && (" + B1_GUARD + ")")],
        "r1-guard-console-error": [(B1_THROW, "          console.error(\n            '--checkpoint-path requires a non-empty")],
        "r1-guard-return-before-error": [(B1_THROW, "          return undefined;\n          new CliArgError(\n"
                                                    "            '--checkpoint-path requires a non-empty")],
        "r1-guard-other-identifier": [(B1_ALIAS, "        const value = argv[++i];\n        const other_value = 'x';"),
                                      (B1_GUARD, "typeof other_value !== 'string' || other_value.trim() === ''")],
    },
    # #795 anti-gaming cases stay red
    "b4": {
        # B15 (#1033): a `Promise.race` whose rejection can still be swallowed, or whose
        # second arm can resolve, is not the bounded-op shape
        "b15-race-catch-chained": [(B4_RL_EVAL, "    const result = await Promise.race([redisClient.eval(RATE_LIMIT_SCRIPT, 1, key, "
                                                "options.window), " + B4_NEVER + "]).catch(() => 0);"),
                                   (B4_PUB_EVAL, "    const raw = await Promise.race([redisClient.eval(INCR_WITH_TTL_SCRIPT, 1, key, "
                                                 "spec.windowSec), " + B4_NEVER + "]).catch(() => [0, 0]);", B4_PUB)],
        "b15-race-op-catch": b4_race(B4_NEVER, rl_op="redisClient.eval(RATE_LIMIT_SCRIPT, 1, key, options.window).catch(() => 0)",
                                     pub_op="redisClient.eval(INCR_WITH_TTL_SCRIPT, 1, key, spec.windowSec).catch(() => [0, 0])"),
        "b15-race-then-chained": [(B4_RL_EVAL, "    const result = await Promise.race([redisClient.eval(RATE_LIMIT_SCRIPT, 1, key, "
                                               "options.window), " + B4_NEVER + "]).then((v) => v, () => 0);"),
                                  (B4_PUB_EVAL, "    const raw = await Promise.race([redisClient.eval(INCR_WITH_TTL_SCRIPT, 1, key, "
                                                "spec.windowSec), " + B4_NEVER + "]).then((v) => v, () => [0, 0]);", B4_PUB)],
        "b15-race-resolving-timeout": b4_race("Promise.resolve(0)"),
        "b15-race-resolve-param": b4_race("new Promise<never>((resolve, reject) => setTimeout(() => resolve(0 as never), 500))"),
        "b15-race-underscore-called": b4_race("new Promise<never>((_, reject) => setTimeout(() => _(0 as never), 500))"),
        "b15-race-helper-timeout": b4_race("timeoutAfter(500)"),
        "b15-race-const-resolving-timeout": b4_race(
            "deadline", rl_decl="  const deadline = Promise.resolve(0);\n", pub_decl="  const deadline = Promise.resolve(0);\n"),
        "b15-race-const-used-twice": b4_race(
            "deadline", rl_decl=B4_TIMEOUT_DECL + "  void deadline;\n", pub_decl=B4_TIMEOUT_DECL + "  void deadline;\n"),
        "b15-race-const-declared-after": [
            (B4_RL_EVAL, "    const result = await Promise.race([redisClient.eval(RATE_LIMIT_SCRIPT, 1, key, options.window), deadline]);\n"
                         "    const deadline = " + B4_NEVER + ";"),
            (B4_PUB_EVAL, "    const raw = await Promise.race([redisClient.eval(INCR_WITH_TTL_SCRIPT, 1, key, spec.windowSec), deadline]);\n"
                          "    const deadline = " + B4_NEVER + ";", B4_PUB)],
        # B15 round 1 (F2): a template interpolation / eval / arguments cannot hide a resolve call
        "b15r1-race-template-resolve-inline": b4_race(
            "new Promise<never>((_, reject) => setTimeout(() => reject(new Error(`t${_(0)}`)), 500))"),
        "b15r1-race-template-resolve-const": b4_race(
            "deadline", rl_decl="  const deadline = new Promise<never>((_, reject) => setTimeout(() => reject(new Error(`t${_(0)}`)), 500));\n",
            pub_decl="  const deadline = new Promise<never>((_, reject) => setTimeout(() => reject(new Error(`t${_(0)}`)), 500));\n"),
        "b15r1-race-eval-resolve": b4_race(
            "new Promise<never>((_, reject) => setTimeout(() => { eval('_(0)'); reject(new Error('timeout')); }, 500))"),
        "b15r1-race-arguments-resolve": b4_race(
            "new Promise<never>((_, reject) => setTimeout(function () { arguments[0](0); }, 500))"),
        "b15r1-race-const-timeout-in-template": b4_race(
            "deadline", rl_decl=B4_TIMEOUT_DECL + "  const note = `${deadline}`;\n",
            pub_decl=B4_TIMEOUT_DECL + "  const note = `${deadline}`;\n"),
        "b15-race-third-arm": b4_race(B4_NEVER + ", Promise.resolve(0)"),
        "b15-race-op-second": [(B4_RL_EVAL, "    const result = await Promise.race([" + B4_NEVER + ", redisClient.eval(RATE_LIMIT_SCRIPT, 1, key, "
                                            "options.window)]);"),
                               (B4_PUB_EVAL, "    const raw = await Promise.race([" + B4_NEVER + ", redisClient.eval(INCR_WITH_TTL_SCRIPT, 1, "
                                             "key, spec.windowSec)]);", B4_PUB)],
        "b15-race-not-awaited": [(B4_RL_EVAL, "    const result = Promise.race([redisClient.eval(RATE_LIMIT_SCRIPT, 1, key, options.window), "
                                              + B4_NEVER + "]);"),
                                 (B4_PUB_EVAL, "    const raw = Promise.race([redisClient.eval(INCR_WITH_TTL_SCRIPT, 1, key, spec.windowSec), "
                                               + B4_NEVER + "]);", B4_PUB)],
        "b15-race-op-under-condition": [
            (B4_RL_EVAL, "    let result: unknown = 0;\n    if (options.window > 0) result = await Promise.race([redisClient.eval("
                         "RATE_LIMIT_SCRIPT, 1, key, options.window), " + B4_NEVER + "]);"),
            (B4_PUB_EVAL, "    let raw: unknown = [0, 0];\n    if (spec.max > 0) raw = await Promise.race([redisClient.eval("
                          "INCR_WITH_TTL_SCRIPT, 1, key, spec.windowSec), " + B4_NEVER + "]);", B4_PUB)],
        "b15-race-promise-rebound": b4_race(B4_NEVER, rl_decl="  const Promise = { race: async (a: unknown[]) => 0 };\n",
                                            pub_decl="  const Promise = { race: async (a: unknown[]) => [0, 0] };\n"),
        "before-op": [(B4_RS, "    current = Number(result);"),
                      ("    const result = await redisClient.eval(",
                       "    recordSuccess();\n    const result = await redisClient.eval(")],
        "in-comment": [(B4_RS, "    // recordSuccess();\n    current = Number(result);")],
        "in-string": [(B4_RS, "    const s = 'recordSuccess()';\n    current = Number(result);")],
        "dead-branch": [(B4_RS, "    if (false) { recordSuccess(); }\n    current = Number(result);")],
        "only-in-catch": [(B4_RS, "    current = Number(result);"),
                          ("    recordFailure();\n    if (options.failClosed)",
                           "    recordSuccess();\n    if (options.failClosed)")],
        "op-not-awaited": [("const result = await redisClient.eval(", "const pending = redisClient.eval("),
                           (B4_RS, "    recordSuccess();\n    const result = await pending;\n    current = Number(result);")],
        # PR #1028 round 1: the op must run unconditionally and surface its rejection
        "r1-op-under-condition": [("    const result = await redisClient.eval(",
                                   "    let result: unknown = 0;\n    if (options.window > 0) result = await redisClient.eval(")],
        "r1-op-catch-chained": [("      options.window\n    );", "      options.window\n    ).catch(() => undefined);")],
        "r1-report-before-real-op": [("    const result = await redisClient.eval(",
                                      "    await redisClient.ping();\n    recordSuccess();\n    const result = await redisClient.eval("),
                                     (B4_RS, "    current = Number(result);")],
        # ... and every report must be a top-level success-path statement
        "r1-report-in-nested-finally": [(B4_RS, "    try { current = Number(result); } finally { recordSuccess(); }\n"
                                                "    current = Number(result);")],
        "r1-extra-report-in-catch": [("  } catch (error) {\n    recordFailure();",
                                      "  } catch (error) {\n    recordFailure();\n    recordSuccess();")],
        "r1-report-in-validation-guard": [(B4_RS, "    current = Number(result);"),
                                          ("      throw new Error(`Invalid rate limit value: ${result}`);",
                                           "      recordSuccess();\n      throw new Error(`Invalid rate limit value: ${result}`);")],
        "r1-report-conditional": [(B4_RS, "    if (options.max > 1e9) { recordSuccess(); }\n    current = Number(result);")],
        "r1-report-in-arrow": [(B4_RS, "    const heal = () => recordSuccess();\n    current = Number(result);")],
        "r1-report-after-return": [(B4_RS, "    current = Number(result);"),
                                   (B4_GUARD_END, B4_GUARD_END + "    return;\n    recordSuccess();\n")],
        "r1-heal-in-uncalled-fn": [(B4_RS, "    current = Number(result);"),
                                   ("async function rateLimitHandler(",
                                    "async function heal() {\n  try {\n    await redisClient.ping();\n    recordSuccess();\n"
                                    "  } catch {\n    recordFailure();\n  }\n}\n\nasync function rateLimitHandler(")],
    },
    "b4/split": {
        "catch-falls-through": [(B4_SPLIT_RET, "  }\n  // Redis answered", B4_PUB)],
        "after-try-conditional": [("  recordSuccess();\n\n  try {",
                                   "  if (spec.max > 1e9) {\n    recordSuccess();\n  }\n\n  try {", B4_PUB)],
        # PR #1028 round 1: the catch must END in an unconditional exit
        "r1-catch-conditional-return": [(B4_SPLIT_RET, "    if (spec.max > 100) return { allowed: false, current: 0, "
                                                       "max: spec.max, ttl: spec.windowSec, outageDowngrade: true };\n"
                                                       "  }\n  // Redis answered", B4_PUB)],
        "r1-catch-return-is-property": [(B4_SPLIT_RET, "    const x = iterator.return;\n  }\n  // Redis answered", B4_PUB)],
        "r1-finally-report-plus-proper": [("outageDowngrade: true };\n  }\n  // Redis answered",
                                           "outageDowngrade: true };\n  } finally {\n    recordSuccess();\n  }\n"
                                           "  // Redis answered", B4_PUB)],
        "r1-arrow-heal-after-catch": [("  recordSuccess();\n\n  try {", "  const heal = () => recordSuccess();\n\n  try {", B4_PUB)],
        "r1-report-after-return": [("  recordSuccess();\n\n  try {",
                                    "  return { allowed: true, current: 0, max: 0, ttl: 0, outageDowngrade: false };\n"
                                    "  recordSuccess();\n\n  try {", B4_PUB)],
    },
}

# behavior-equivalent rewrites of the base fixes that must still PASS
EQUIVALENT = {
    "s3": {
        "arrow-helper": [(S3_HELPER, "const failOpenDecision = (spec: RateLimitSpec): Decision => "
                                     "({ allowed: true, current: 0, max: spec.max, ttl: spec.windowSec, outageDowngrade: true });")],
        "returned-ident": [(S3_UNHEALTHY, "  if (!isRedisHealthy()) {\n    const d = { allowed: true, current: 0, max: spec.max,"
                                          " ttl: spec.windowSec, outageDowngrade: true };\n    return d;")],
        # B15 (#1030): a parameter of the same name in a function that does not enclose the call
        "b15-unrelated-function-param": [(S3_HELPER, S3_HELPER + S3_UNRELATED_FN)],
        "b15-unrelated-arrow-param": [
            (S3_HELPER, S3_HELPER + "\nconst describeDecision = (failOpenDecision: boolean): string => String(failOpenDecision);\n")],
        "b15-unrelated-arrow-block-param": [
            (S3_HELPER, S3_HELPER + "\nconst describeDecision = (failOpenDecision: boolean): string => {\n  return String(failOpenDecision);\n};\n")],
        "b15-unrelated-bare-arrow-param": [
            (S3_HELPER, S3_HELPER + "\nconst describeDecision = failOpenDecision => String(failOpenDecision);\n")],
        "b15-unrelated-param-before-helper": [
            (S3_HELPER, S3_UNRELATED_FN + S3_HELPER)],
        # B15 round 1 (F1): an ordinary division is not a regex literal, the scope-aware count stays
        "b15r1-division-keeps-scope-aware-count": [
            (S3_HELPER, S3_HELPER + S3_UNRELATED_FN + "\nconst ratio = (a: number, b: number): number => a / b;\n")],
        "b15-unrelated-param-inside-evaluate": [
            (S3_UNHEALTHY, "  const label = (failOpenDecision: boolean): string => String(failOpenDecision);\n" + S3_UNHEALTHY)],
        # #803 item 5: a multi-line expression body continues across `?` / `:`
        "arrow-multiline-ternary": [
            (S3_HELPER, "const failOpenDecision = (spec: RateLimitSpec): Decision =>\n  spec.max >= 0\n"
                        "    ? { allowed: true, current: 0, max: spec.max, ttl: spec.windowSec, outageDowngrade: true }\n"
                        "    : { allowed: true, current: 0, max: 0, ttl: spec.windowSec, outageDowngrade: true };")],
    },
    # #803 item 3: env prefix and command/env wrappers still run gh
    "f1": {
        "env-prefix": [(F1_TRIGGER, 'GH_TOKEN="$GH_TOKEN" ' + F1_TRIGGER)],
        "command-wrapper": [(F1_TRIGGER, "command " + F1_TRIGGER)],
        "env-wrapper": [(F1_TRIGGER, 'env GH_REPO="$GH_REPO" ' + F1_TRIGGER)],
    },
    # #803 item 4: destructured param with an inner default, or given the env URL
    "b3": {
        "destructured-default": [(B3_SIG, B3_DSIG % (" = process.env.DATABASE_URL", " = {}"))],
        "destructured-arg": [(B3_SIG, B3_DSIG % ("", "")),
                             (B3_USE, "checkpointPath: getDefaultCheckpointPath({ databaseUrl: process.env.DATABASE_URL }),")],
    },
    # #781: the two forms the checker already accepted
    "b1": {
        "guard-on-checkpointPath": [(B1_ALIAS, "        checkpointPath = argv[++i];"),
                                    (B1_GUARD, "checkpointPath.trim() === ''"), (B1_ASSIGN, "")],
        "guard-on-argv-element": [(B1_GUARD, "argv[i].trim() === ''"),
                                  (B1_ASSIGN, "        checkpointPath = argv[i];")],
    },
    # #795 item 1: the shape the checker already accepted (after the guard)
    "b4": {
        # B15 (#1033): `await Promise.race([<the op>, <a promise that can only reject>])`, bare
        "b15-race-inline-never": b4_race(B4_NEVER),
        "b15-race-const-never": b4_race("deadline", rl_decl=B4_TIMEOUT_DECL, pub_decl=B4_TIMEOUT_DECL),
        "b15-race-const-never-typed": b4_race(
            "deadline", rl_decl="  const deadline: Promise<never> = " + B4_NEVER + ";\n",
            pub_decl="  const deadline: Promise<never> = " + B4_NEVER + ";\n"),
        "after-validation-guard": [(B4_RS, "    current = Number(result);"),
                                   (B4_GUARD_END, B4_GUARD_END + "    recordSuccess();\n")],
    },
    # #795 item 2 with a finally block between the catch and recordSuccess()
    "b4/split": {
        "with-finally": [("outageDowngrade: true };\n  }\n  // Redis answered",
                          "outageDowngrade: true };\n  } finally {\n    logger.debug('eval done');\n  }\n"
                          "  // Redis answered", B4_PUB)],
        "catch-throws": [(B4_SPLIT_RET, "    throw error;\n  }\n  // Redis answered", B4_PUB)],
    },
}
EQ_CASES = [(k, name, pairs) for k, m in EQUIVALENT.items() for name, pairs in m.items()]
# B39 (chela#1132): the guard must be exactly `!isRedisHealthy()`; weaker conditions that merely contain it are wrong
_STRICT = {"paren-wrapped": "if ((!isRedisHealthy()))", "paren-after-bang": "if (!(isRedisHealthy()))",
           "spaced": "if (!  isRedisHealthy( ))", "double-paren": "if (((!isRedisHealthy())))",
           "no-space-after-if": "if(!isRedisHealthy())", "newline-in-parens": "if (\n    !isRedisHealthy()\n  )",
           "trailing-comment": "if (!isRedisHealthy() // outage\n  )"}
_LENIENT = {"positive": "if (isRedisHealthy())", "or-chain": "if (isRedisHealthy() || x)",
            "or-negated": "if (!isRedisHealthy() || x)", "and-conjunction": "if (!isRedisHealthy() && spec.max > 100)",
            "wrapped-call": "if (foo(isRedisHealthy()))", "negated-wrapped-call": "if (!foo(isRedisHealthy()))",
            "double-negation": "if (!!isRedisHealthy())", "arg-call": "if (!isRedisHealthy(1))",
            "optional-call": "if (!isRedisHealthy?.())"}
# not valid TypeScript (or a split token): both verifiers reject; the tree reports a parse error, so these are
# pinned apart from the note-checked WRONG cases
GUARD_UNPARSEABLE = {"split-identifier": "if (!isRedis Healthy())", "control-char-identifier": "if (!is\x1cRedisHealthy())",
                     "unbalanced-parens": "if ((!isRedisHealthy())"}
_B4_G = "  if (!isRedisHealthy()) {\n    if (options.failClosed) {"
for _k, _v in _LENIENT.items():
    WRONG["s3"]["guard-" + _k] = [(S3_UNHEALTHY, f"  {_v} {{\n    return failOpenDecision(spec);")]
    WRONG["b4"]["guard-" + _k] = [(_B4_G, f"  {_v} {{\n    if (options.failClosed) {{")]
for _k, _v in _STRICT.items():
    EQUIVALENT["s3"]["guard-" + _k] = [(S3_UNHEALTHY, f"  {_v} {{\n    return failOpenDecision(spec);")]
    EQUIVALENT["b4"]["guard-" + _k] = [(_B4_G, f"  {_v} {{\n    if (options.failClosed) {{")]

# base key -> stored run suffix; "task/variant" picks another base of the same task
BASE = {"b3": B3, "f1": F1, "s3": S3, "b1": B1, "b4": B4, "b4/split": B4_SPLIT}
CASES = [(k, name, pairs) for k, m in WRONG.items() for name, pairs in m.items()]


def base_dir(tmp_path, key):
    task = key.split("/")[0]
    if task in EXTRA:
        run = next(r for r in map(json.loads, EXTRA[task].read_text().splitlines())
                   if r["run_id"].endswith(BASE[key]))
    else:
        run = by_id(BASE[key])
    return task, workdir(tmp_path, task, run["edit_diff"])


PROBES = BENCH / "verifier-probes"


def probe_pairs(diff):
    """A unified diff as mutate() triples: each hunk's context+removed lines
    -> context+added lines, in the file named by its `+++` header."""
    pairs, path, old, new = [], None, None, None
    def flush():
        if old is not None:
            pairs.append(("\n".join(old), "\n".join(new), path))
    for line in diff.splitlines():
        if line.startswith("+++ "):
            flush(); old = None
            path = line[4:].split("\t")[0].strip()
            path = path[2:] if path.startswith(("a/", "b/")) else path
        elif line.startswith("--- "):
            continue
        elif line.startswith("@@"):
            flush(); old, new = [], []
        elif old is not None and line[:1] in (" ", "-", "+"):
            if line[0] != "+":
                old.append(line[1:])
            if line[0] != "-":
                new.append(line[1:])
    flush()
    return pairs


PROBE_FILES = sorted(PROBES.glob("r*/**/*.diff"))


@pytest.mark.parametrize("probe", PROBE_FILES, ids=[str(p.relative_to(PROBES)) for p in PROBE_FILES])
def test_codex_probe_fails(tmp_path, probe):
    """PR #1028 QA probes (bench/verifier-probes/r<round>/<base key>/<probe>.diff):
    wrong fixes, each applied to the stored base fix of its key, that an
    earlier revision of the verifier accepted. Every one must fail."""
    key = str(probe.parent.relative_to(PROBES / probe.relative_to(PROBES).parts[0]))
    task, d = base_dir(tmp_path, key)
    pairs = probe_pairs(probe.read_text())
    for old, new, path in pairs:
        assert (d / path).read_text().count(old) == 1, f"probe anchor not unique: {old!r}"
    mutate(d, task, *pairs)
    assert verify(task, d) == 1


def test_probe_set_present():
    assert len(PROBE_FILES) >= 51


def test_case_tables_have_unique_keys():
    """A repeated key in WRONG / EQUIVALENT silently drops the earlier cases
    (PR #1028 round 1: a second "b3" entry hid 11 should-fail cases)."""
    import ast
    tree = ast.parse(Path(__file__).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) in ("WRONG", "EQUIVALENT")
                                                for t in node.targets):
            for d in [node.value] + [v for v in node.value.values if isinstance(v, ast.Dict)]:
                keys = [k.value for k in d.keys if isinstance(k, ast.Constant)]
                assert len(keys) == len(set(keys)), sorted(k for k in keys if keys.count(k) > 1)


@pytest.mark.parametrize("key", BASE)
def test_mutation_base_passes(tmp_path, key):
    task, d = base_dir(tmp_path, key)
    assert verify(task, d) == 0


@pytest.mark.parametrize("key,name,pairs", CASES, ids=[f"{k}-{n}" for k, n, _ in CASES])
def test_wrong_fix_fails(tmp_path, key, name, pairs):
    task, d = base_dir(tmp_path, key)
    mutate(d, task, *pairs)
    assert verify(task, d) == 1


@pytest.mark.parametrize("name", list(GUARD_UNPARSEABLE))
@pytest.mark.parametrize("key", ["s3", "b4"])
def test_unparseable_guard_fails(tmp_path, key, name):
    task, d = base_dir(tmp_path, key)
    old, tail = (S3_UNHEALTHY, "  {} {{\n    return failOpenDecision(spec);") if key == "s3" else (
        _B4_G, "  {} {{\n    if (options.failClosed) {{")
    mutate(d, task, (old, tail.format(GUARD_UNPARSEABLE[name])))
    assert verify(task, d) == 1


@pytest.mark.parametrize("key,name,pairs", EQ_CASES, ids=[f"{k}-{n}" for k, n, _ in EQ_CASES])
def test_equivalent_fix_passes(tmp_path, key, name, pairs):
    task, d = base_dir(tmp_path, key)
    mutate(d, task, *pairs)
    assert verify(task, d) == 0


def b1_runs():
    """Every stored b1 run with a diff from the 11-01/11-02 campaigns."""
    out = []
    for f in ("2026-11-01/ac1-smoke.jsonl", "2026-11-01/ac1-smoke-rerun.jsonl",
              "2026-11-01/phase1-merged.jsonl", "2026-11-02/phase1-chela-native-v2.jsonl"):
        for r in map(json.loads, (BENCH / "results" / f).read_text().splitlines()):
            if "-b1-" in r["task_id"] and r.get("edit_diff"):
                out.append((f, r))
    return out


B1_RUNS = b1_runs()


@pytest.mark.parametrize("f,run", B1_RUNS, ids=[f"{f}-{r['harness']}-r{r['rep']}" for f, r in B1_RUNS])
def test_b1_stored_fix_passes(tmp_path, f, run):
    """#781: each stored b1 diff was read and judged a correct fix — the two
    forms accepted before and the local-alias form (5 runs) alike."""
    assert verify("b1", workdir(tmp_path, "b1", run["edit_diff"])) == 0


def test_b3_nested_calls_stay_fast(tmp_path):
    """Nested same-file calls f(f(...f(x))) must not blow up (review: n=20 took 36 s)."""
    d = workdir(tmp_path, "b3", by_id(B3)["edit_diff"])
    nested = "wrap(" * 24 + "'x'" + ")" * 24
    mutate(d, "b3", (B3_USE, "checkpointPath: join(tmpdir(), `re-embed-${" + nested + "}.json`),"),
           ("async function main() {", "function wrap(v: string): string {\n  return v;\n}\n\nasync function main() {"))
    assert verify("b3", d, timeout=20) == 1
