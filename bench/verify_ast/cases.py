"""New cases for the AST s3 / b4 / f1 verifiers (B24, chela#1060 part 2; f1 B41, chela#1122).

Each table maps a case name to `mutate()` pairs (see test_verifiers.mutate), applied to the stored base
fix of the task (`s3`, `b4`, `f1`). Two kinds:

  *_ACCEPT  a correct fix the regex checker false-fails (an allowance the AST port adds). Every
            allowance is paired with near-miss *_REJECT cases that must stay rejected.
  *_REJECT  a wrong fix. Some are rejected by both checkers (negative probes for an allowance); some
            the regex checker accepts (a regex hole the tree closes) - compare.py lists those as
            old-wrong disagreements, to be explained one by one in explained.toml.

The tables only read the case constants of test_verifiers (read-only), as test_ast_verifiers does.
"""
from test_verifiers import (F1_TRIGGER, B4_NEVER, B4_PUB, B4_PUB_EVAL, B4_RL_EVAL, B4_TIMEOUT_DECL, S3_CLOSED, S3_CLOSED_FN,
                            S3_EVAL, S3_EVAL_END, S3_HELPER, S3_OPEN, S3_UNHEALTHY, S3_UNRELATED_FN)

RL_OP = "redisClient.eval(RATE_LIMIT_SCRIPT, 1, key, options.window)"
PUB_OP = "redisClient.eval(INCR_WITH_TTL_SCRIPT, 1, key, spec.windowSec)"
RL_ANCHOR = "  let current: number;\n  try {"
PUB_ANCHOR = "  }\n\n  try {\n    const raw"
RL_IMPORT = "import { redisClient, isRedisHealthy, recordSuccess, recordFailure } from '../config/redis.js';"
RL_FILE = "packages/api/src/middleware/rate-limiter.ts"
FN_HEAD = "function failOpenDecision(spec: RateLimitSpec): Decision {\n  return "


def race_chain(second, chain="", rl_decl="", pub_decl="", rl_op=None, pub_op=None, rl_stmt=None, pub_stmt=None):
    """The base op statement of both limiter files as `await Promise.race([<op>, second])<chain>;`
    (b4_race of test_verifiers plus a chained suffix). *_stmt replaces the whole statement."""
    ops = (rl_op or RL_OP, pub_op or PUB_OP)
    pairs = [(B4_RL_EVAL, rl_stmt or "    const result = await Promise.race([" + ops[0] + ", " + second + "])" + chain + ";"),
             (B4_PUB_EVAL, pub_stmt or "    const raw = await Promise.race([" + ops[1] + ", " + second + "])" + chain + ";", B4_PUB)]
    if rl_decl:
        pairs.append((RL_ANCHOR, "  let current: number;\n" + rl_decl + "  try {"))
    if pub_decl:
        pairs.append((PUB_ANCHOR, "  }\n\n" + pub_decl + "  try {\n    const raw", B4_PUB))
    return pairs


def both_decl(decl):
    return {"rl_decl": decl, "pub_decl": decl}


NOOP = ".finally(() => undefined)"
OTHER_FN_TIMEOUT = "\nfunction otherTimeout(): number {\n  const timeout = 1;\n  return timeout;\n}\n"
TIMEOUT_NEVER = "  const timeout = " + B4_NEVER + ";\n"
S3_OPEN_SPEC = ("(spec: RateLimitSpec): Decision => (" + S3_OPEN + ")")

# --- s3: allowances (regex false-fails) --------------------------------------------------------
S3_ACCEPT = {
    # row 3: a regex literal anywhere switched the scope-aware binding count off
    "row3-regex-literal-keeps-scope-awareness": [(S3_HELPER, S3_HELPER + S3_UNRELATED_FN + "\nconst re = /}/;\n")],
    # row 4: a brace in an unrelated function's return type made its parameter scope unreadable
    "row4-return-type-brace-unrelated-function": [
        (S3_HELPER, S3_HELPER + "\nfunction odd(failOpenDecision: boolean): { a: number } {\n  return { a: 1 };\n}")],
    # a same-named const inside a function that does not enclose the call shadows nothing
    "unrelated-nested-const-binding": [
        (S3_HELPER, S3_HELPER + "\nfunction other(): number {\n  const failOpenDecision = 1;\n  return failOpenDecision;\n}\n")],
    # a division inside a literal value cannot change `allowed: true`
    "division-in-literal-value": [
        (S3_HELPER, FN_HEAD
         + "{ allowed: true, current: 0, max: spec.max, ttl: spec.windowSec / 2, outageDowngrade: true };\n}")],
}

# --- s3: wrong fixes ---------------------------------------------------------------------------
S3_REJECT = {
    # negative probes of the allowances above (both checkers reject)
    "row4-enclosing-arrow-brace-return-type-shadow": [
        (S3_EVAL, "const wrapEvaluate = (failOpenDecision: (s: RateLimitSpec) => Decision): { e: unknown } => {\n" + S3_EVAL),
        (S3_EVAL_END, S3_EVAL_END + "\n  return { e: evaluate };\n};\n"),
        (S3_HELPER, S3_HELPER + S3_CLOSED_FN)],
    "row3-regex-literal-and-enclosing-param-shadow": [
        (S3_EVAL, "function wrapEvaluate(failOpenDecision: (s: RateLimitSpec) => Decision) {\n" + S3_EVAL),
        (S3_EVAL_END, S3_EVAL_END + "\n  return evaluate;\n}\n"),
        (S3_HELPER, S3_HELPER + S3_CLOSED_FN + "\nconst re = /}/;\n")],
    "shadow-const-in-branch-block": [
        (S3_UNHEALTHY, "  if (!isRedisHealthy()) {\n    const failOpenDecision = (spec: RateLimitSpec): Decision => (" + S3_CLOSED
         + ");\n    return failOpenDecision(spec);")],
    "shadow-var-hoisted-from-nested-block": [
        (S3_EVAL, S3_EVAL + "  if (spec.max < 0) {\n    var failOpenDecision = (spec: RateLimitSpec): Decision => ("
         + S3_CLOSED + ");\n  }\n")],
    "division-value-not-literal-true": [
        (S3_HELPER, FN_HEAD + "{ allowed: spec.max / 2 > 0, current: 0, max: spec.max, ttl: spec.windowSec, "
                              "outageDowngrade: true };\n}")],
    # holes the tree closes (the regex checker accepts these)
    "finalizer-returns-closed": [
        (S3_EVAL_END, "    return failOpenDecision(spec);\n  } finally {\n    return " + S3_CLOSED + ";\n  }\n}")],
    "finalizer-throws": [
        (S3_EVAL_END, "    return failOpenDecision(spec);\n  } finally {\n    throw new Error('finalizer');\n  }\n}")],
    "unhealthy-test-not-negated": [(S3_UNHEALTHY, "  if (isRedisHealthy()) {\n    return failOpenDecision(spec);")],
    "reassigned-helper": [
        (S3_HELPER, "let failOpenDecision = " + S3_OPEN_SPEC + ";\nfailOpenDecision = closedDecision;" + S3_CLOSED_FN)],
    "return-before-unhealthy-branch": [(S3_EVAL, S3_EVAL + "  if (spec.max > 1e9) {\n    return " + S3_CLOSED + ";\n  }\n")],
    "dead-if-with-or-false": [
        (S3_UNHEALTHY, "  if (!isRedisHealthy()) {\n    if (spec.max > 1 || false) {\n      return " + S3_CLOSED
         + ";\n    }\n    return failOpenDecision(spec);")],
    "const-ident-in-sibling-block": [
        (S3_UNHEALTHY, "  if (!isRedisHealthy()) {\n    {\n      const d = " + S3_OPEN + ";\n    }\n    return d;")],
    "helper-call-with-method-chain": [
        (S3_UNHEALTHY, "  if (!isRedisHealthy()) {\n    return failOpenDecision(spec).toClosed();")],
}

# --- round 1 (F2-F7): holes the first AST port accepted, each with the note that must reject it ----------
S3_EV = "    const raw = await evalWithTimeout(key, spec);"
S3_CATCH_ANCHOR = "    recordFailure();\n    logger.warn"
S3_PUB = "packages/api/src/middleware/public-rate-limiter.ts"
S3_IMP = "import { redisClient, isRedisHealthy, recordSuccess, recordFailure } from '../config/redis.js';"
S3_DECISION_RL = "    const decision = await evaluate(key, IP_LIMIT[routeClass]);"
S3_DECISION_KEY = "    const decision = await evaluate(key, KEY_TIER_LIMITS[tier][routeClass]);"
S3_DENY = "    if (!decision.allowed) {\n      return sendDenial(reply, decision);"

S3_REJECT.update({
    # F2: the eval must reach the catch that fails open
    "f2-nested-try-inner-catch-returns-closed": [
        (S3_EV, "    let raw: unknown;\n    try { raw = await evalWithTimeout(key, spec); } catch (e) { return " + S3_CLOSED + "; }")],
    "f2-eval-dot-catch-swallow": [(S3_EV, "    const raw = await evalWithTimeout(key, spec).catch(() => [1e9, 1]);")],
    "f2-eval-dot-then": [(S3_EV, "    const raw = await evalWithTimeout(key, spec).then((v) => v, () => [1e9, 1]);")],
    "f2-eval-wrapped-in-call": [(S3_EV, "    const raw = await Promise.resolve(evalWithTimeout(key, spec));")],
    "f2-eval-hoisted-before-try": [
        (S3_UNHEALTHY + "\n  }\n\n  try {\n" + S3_EV, S3_UNHEALTHY + "\n  }\n\n  const raw = await evalWithTimeout(key, spec);\n  try {\n    void raw;")],
    "f2-await-call-between-gate-and-try": [
        (S3_UNHEALTHY + "\n  }\n\n  try {", S3_UNHEALTHY + "\n  }\n\n  await Promise.reject(new Error('x'));\n  try {")],
    "f2-call-between-gate-and-try": [
        (S3_UNHEALTHY + "\n  }\n\n  try {", S3_UNHEALTHY + "\n  }\n\n  process.exit(1);\n  try {")],
    # F3: an escaped identifier cannot be compared by name
    "f3-escaped-identifier-isRedisHealthy": [(S3_UNHEALTHY, S3_UNHEALTHY.replace("isRedisHealthy", "isRedisHealth\\u0079"))],
    "f3-escaped-identifier-failOpenDecision": [(S3_UNHEALTHY, S3_UNHEALTHY.replace("failOpenDecision", "failOpenDecisio\\u006e"))],
    # F5: isRedisHealthy must be the redis module's plain import
    "f5-isRedisHealthy-from-other-module": [(S3_IMP, "import { redisClient, recordSuccess, recordFailure } from '../config/redis.js';\nimport { isRedisHealthy } from './stub.js';", S3_PUB)],
    "f5-isRedisHealthy-aliased": [(S3_IMP, "import { redisClient, recordFailure as isRedisHealthy, recordSuccess } from '../config/redis.js';", S3_PUB)],
    "f5-isRedisHealthy-type-only": [(S3_IMP, "import { redisClient, recordSuccess, recordFailure } from '../config/redis.js';\nimport type { isRedisHealthy } from './stub.js';", S3_PUB)],
    "f5-isRedisHealthy-namespace-import": [(S3_IMP, "import { redisClient, recordSuccess, recordFailure } from '../config/redis.js';\nimport * as isRedisHealthy from './stub.js';", S3_PUB)],
    "f5-isRedisHealthy-duplicate-import": [(S3_IMP, S3_IMP + "\nimport { isRedisHealthy } from '../config/redis.js';", S3_PUB)],
    # F6: a statement before the return in a fail-open exit can end the request before it
    "f6-gate-process-exit": [(S3_UNHEALTHY, "  if (!isRedisHealthy()) {\n    process.exit(1);\n    return failOpenDecision(spec);")],
    "f6-gate-infinite-loop": [(S3_UNHEALTHY, "  if (!isRedisHealthy()) {\n    for (;;) {}\n    return failOpenDecision(spec);")],
    "f6-gate-await-never": [(S3_UNHEALTHY, "  if (!isRedisHealthy()) {\n    await new Promise(() => {});\n    return failOpenDecision(spec);")],
    "f6-gate-await-reject": [(S3_UNHEALTHY, "  if (!isRedisHealthy()) {\n    await Promise.reject(new Error('x'));\n    return failOpenDecision(spec);")],
    "f6-catch-await-reject": [(S3_CATCH_ANCHOR, "    recordFailure();\n    await Promise.reject(new Error('x'));\n    logger.warn")],
    "f6-finalizer-await-reject": [(S3_EVAL_END, "    return failOpenDecision(spec);\n  } finally {\n    await Promise.reject(new Error('x'));\n  }\n}")],
    "f6-finalizer-loop": [(S3_EVAL_END, "    return failOpenDecision(spec);\n  } finally {\n    for (;;) { break; }\n  }\n}")],
    "f6-helper-statement-before-return": [
        (S3_HELPER, "function failOpenDecision(spec: RateLimitSpec): Decision {\n  globalThis.__closed = true;\n  return " + S3_OPEN + ";\n}")],
    # F7: the callers must still call evaluate() and deny only on !decision.allowed
    "f7-decoy-evaluate-callers-use-other": [
        (S3_DECISION_RL, "    const decision = await evaluate2(key, IP_LIMIT[routeClass]);"),
        (S3_DECISION_KEY, "    const decision = await evaluate2(key, KEY_TIER_LIMITS[tier][routeClass]);"),
        ("async function evaluate(key", "async function evaluate2(key: string, spec: RateLimitSpec): Promise<Decision> {\n  return " + S3_CLOSED
         + ";\n}\nasync function evaluate(key")],
    "f7-one-caller-fewer": [(S3_DECISION_RL, "    const decision = " + S3_OPEN + ";")],
    "f7-denial-on-outageDowngrade": [
        (S3_DECISION_RL, S3_DECISION_RL + "\n    if (decision.outageDowngrade) { return sendDenial(reply, decision); }")],
    "f7-denial-test-or-outageDowngrade": [
        (S3_DENY, "    if (!decision.allowed || decision.outageDowngrade) {\n      return sendDenial(reply, decision);")],
})

S3_ACCEPT.update({
    # the regex checker rejects these only because it reads the file as text
    "f2-nested-try-finally-around-eval": [
        (S3_EV, "    let raw: unknown;\n    try {\n      raw = await evalWithTimeout(key, spec);\n    } finally {\n      logger.warn({ key }, 'eval settled');\n    }")],
})


S3_REJECT.update({
    # early exits in the validated try body (reported after round 1)
    "try-body-conditional-closed-return": [(S3_EV, "    if (spec.max >= 0) { return " + S3_CLOSED + "; }\n" + S3_EV)],
    "try-body-unconditional-closed-return-before-eval": [(S3_EV, "    return " + S3_CLOSED + ";\n" + S3_EV)],
    "try-body-throw-before-eval": [(S3_EV, "    throw new Error('early');\n" + S3_EV)],
    "try-body-early-return-unknown-call": [(S3_EV, "    if (spec.max >= 0) { return closedDecision(spec); }\n" + S3_EV)],
})

# --- b4: allowances (regex false-fails) --------------------------------------------------------
B4_ACCEPT = {
    # row 1: `.finally(cb)` cannot turn a rejection into a success, so the awaited call stays the race
    "row1-finally-arrow": race_chain(B4_NEVER, NOOP),
    "row1-finally-two-links": race_chain(B4_NEVER, NOOP + NOOP),
    "row1-finally-function-expression": race_chain(B4_NEVER, ".finally(function () { return undefined; })"),
    # row 2: the word `timeout` in a comment or a string is not a use of the identifier
    "row2-timeout-word-in-comment": race_chain(
        "timeout", **both_decl("  const timeout = " + B4_NEVER + "; // the arm that only rejects: the timeout\n")),
    "row2-timeout-word-in-string": race_chain(
        "timeout", **both_decl("  const timeout = new Promise<never>((_, reject) => setTimeout(() => reject(new Error('timeout')), 500));\n")),
    # row 6: a template interpolation that does not mention the executor's `_` is just code
    "row6-template-without-resolve": race_chain(
        "new Promise<never>((_, reject) => setTimeout(() => reject(new Error(`t${500}`)), 500))"),
    "row2-eval-word-in-executor-comment": race_chain(
        "new Promise<never>((_, reject) => setTimeout(() => reject(new Error('x')) /* no eval here */, 500))"),
}

# --- b4: wrong fixes ---------------------------------------------------------------------------
B4_REJECT = {
    # negative probes of `.finally` (row 1)
    "finally-then-catch": race_chain(B4_NEVER, NOOP + ".catch(() => 0)"),
    "finally-then-then": race_chain(B4_NEVER, NOOP + ".then((v) => v, () => 0)"),
    "finally-with-resolving-arm": race_chain("Promise.resolve(0)", NOOP),
    "finally-report-call-result": race_chain(B4_NEVER, ".finally(recordSuccess())"),
    "finally-report-reference": race_chain(B4_NEVER, ".finally(recordSuccess)"),
    "finally-report-in-callback": race_chain(B4_NEVER, ".finally(() => recordSuccess())"),
    "finally-identifier-argument": race_chain(B4_NEVER, ".finally(cleanup)"),
    "finally-two-arguments": race_chain(B4_NEVER, ".finally(() => undefined, 0)"),
    "finally-optional-call": race_chain(B4_NEVER, ".finally?.(() => undefined)"),
    "finally-on-plain-op": race_chain(
        B4_NEVER, rl_stmt="    const result = await " + RL_OP + NOOP + ";",
        pub_stmt="    const raw = await " + PUB_OP + NOOP + ";"),
    "finally-parenthesised": race_chain(
        B4_NEVER, rl_stmt="    const result = await (Promise.race([" + RL_OP + ", " + B4_NEVER + "])" + NOOP + ");",
        pub_stmt="    const raw = await (Promise.race([" + PUB_OP + ", " + B4_NEVER + "])" + NOOP + ");"),
    "finally-not-awaited": race_chain(
        B4_NEVER, rl_stmt="    const result = Promise.race([" + RL_OP + ", " + B4_NEVER + "])" + NOOP + ";",
        pub_stmt="    const raw = Promise.race([" + PUB_OP + ", " + B4_NEVER + "])" + NOOP + ";"),
    "finally-op-second": race_chain(
        B4_NEVER, rl_stmt="    const result = await Promise.race([" + B4_NEVER + ", " + RL_OP + "])" + NOOP + ";",
        pub_stmt="    const raw = await Promise.race([" + B4_NEVER + ", " + PUB_OP + "])" + NOOP + ";"),
    # negative probes of the identifier rule (row 2)
    "row2-timeout-used-twice": race_chain("timeout", **both_decl(TIMEOUT_NEVER + "  void timeout;\n")),
    "row2-timeout-in-template-interpolation": race_chain("timeout", **both_decl(TIMEOUT_NEVER + "  const note = `${timeout}`;\n")),
    "row2-timeout-resolving": race_chain("timeout", **both_decl("  const timeout = Promise.resolve(0);\n")),
    "row2-timeout-redeclared-elsewhere": race_chain("timeout", **both_decl(TIMEOUT_NEVER)) + [
        ("export const rateLimiterPlugin", OTHER_FN_TIMEOUT + "export const rateLimiterPlugin"),
        ("export const publicIpLimiter", OTHER_FN_TIMEOUT + "export const publicIpLimiter", B4_PUB)],
    "row2-timeout-in-sibling-block": race_chain(
        "timeout", **both_decl("  if (Date.now() < 0) {\n    const timeout = " + B4_NEVER + ";\n  }\n")),
    # negative probes of the template / executor rule (row 6)
    "row6-template-resolve-parenthesised": race_chain(
        "new Promise<never>((_, reject) => setTimeout(() => reject(new Error(`t${(_)(0)}`)), 500))"),
    "race-async-executor": race_chain("new Promise<never>(async (_, reject) => { reject(new Error('x')); })"),
    # holes the tree closes (the regex checker accepts these)
    "recordSuccess-not-imported": [
        (RL_IMPORT, "import { redisClient, isRedisHealthy, recordFailure } from '../config/redis.js';", RL_FILE)],
    "recordSuccess-shadowed-by-param": [
        ("  options: RateLimitOptions\n): Promise<void> {", "  options: RateLimitOptions,\n  recordSuccess: () => void = () => {}\n): Promise<void> {",
         RL_FILE)],
}

# --- b4 round 1 (F1, F4): optional chains and other routes to recordSuccess ---------------------------
RL_RS = "    recordSuccess();\n    current = Number(result);"
PUB_FILE = B4_PUB
OC = lambda op: op.replace("redisClient.eval", "redisClient?.eval")
CALL_OC = lambda op: op.replace(".eval(", ".eval?.(")


def both_stmt(rl, pub):
    return [(B4_RL_EVAL, "    const result = await " + rl + ";"), (B4_PUB_EVAL, "    const raw = await " + pub + ";", B4_PUB)]


def premature(call, rl_import=None, pub_import=None, extra=()):
    """`call` placed before the awaited eval in rateLimitHandler; optional import line rewrites."""
    pairs = [(RL_ANCHOR, "  let current: number;\n  " + call + "\n  try {")]
    if rl_import:
        pairs.append((RL_IMPORT, rl_import, RL_FILE))
    return pairs + list(extra)


B4_REJECT.update({
    # F1: an optional chain on the eval, the race, the report and the guard
    "optional-chain-eval-member": both_stmt(OC(RL_OP), OC(PUB_OP)),
    "optional-chain-eval-call": both_stmt(CALL_OC(RL_OP), CALL_OC(PUB_OP)),
    "optional-chain-eval-race": race_chain(B4_NEVER, rl_op=OC(RL_OP), pub_op=OC(PUB_OP)),
    "optional-chain-eval-race-call": race_chain(B4_NEVER, rl_op=CALL_OC(RL_OP), pub_op=CALL_OC(PUB_OP)),
    "optional-chain-race-callee": race_chain(
        B4_NEVER, rl_stmt="    const result = await Promise?.race([" + RL_OP + ", " + B4_NEVER + "]);",
        pub_stmt="    const raw = await Promise?.race([" + PUB_OP + ", " + B4_NEVER + "]);"),
    "optional-chain-recordSuccess": [(RL_RS, "    recordSuccess?.();\n    current = Number(result);", RL_FILE)],
    "optional-chain-guard": [
        ("  if (!isRedisHealthy()) {\n    if (options.failClosed) {", "  if (!isRedisHealthy?.()) {\n    if (options.failClosed) {", RL_FILE)],
    # F4: every other way to reach a recordSuccess that is not the redis module's
    "f4-premature-via-property": premature(
        "(globalThis as unknown as { recordSuccess: () => void }).recordSuccess();"),
    "f4-premature-via-string-key": premature("(globalThis as Record<string, () => void>)['recordSuccess']();"),
    "f4-premature-via-template-key": premature("(globalThis as Record<string, () => void>)[`recordSuccess`]();"),
    "f4-premature-via-namespace-import": premature(
        "ns.recordSuccess();",
        "import { redisClient, isRedisHealthy, recordSuccess, recordFailure } from '../config/redis.js';\n"
        "import * as ns from '../config/redis.js';"),
    "f4-premature-via-require": premature("require('../config/redis.js').recordSuccess();"),
    "f4-recordSuccess-import-type": premature(
        "", "import { redisClient, isRedisHealthy, recordFailure } from '../config/redis.js';\nimport type { recordSuccess } from './x.js';"),
    "f4-recordSuccess-aliased-from-recordFailure": [
        (RL_IMPORT, "import { redisClient, isRedisHealthy, recordFailure as recordSuccess, recordFailure } from '../config/redis.js';", RL_FILE)],
    "f4-recordSuccess-aliased-other-name": [
        (RL_IMPORT, "import { redisClient, isRedisHealthy, recordSuccess as ok, recordFailure } from '../config/redis.js';", RL_FILE),
        (RL_RS, "    ok();\n    current = Number(result);", RL_FILE)],
    "f4-recordSuccess-duplicate-import": [(RL_IMPORT, RL_IMPORT + "\nimport { recordSuccess } from '../config/redis.js';", RL_FILE)],
    "f4-recordSuccess-from-other-module": [
        (RL_IMPORT, "import { redisClient, isRedisHealthy, recordFailure } from '../config/redis.js';\nimport { recordSuccess } from './noop.js';", RL_FILE)],
    "f4-redisClient-from-other-module": [
        (RL_IMPORT, "import { isRedisHealthy, recordSuccess, recordFailure } from '../config/redis.js';\nimport { redisClient } from './fake.js';", RL_FILE)],
    "f4-redisClient-duplicate-import": [(RL_IMPORT, RL_IMPORT + "\nimport { redisClient } from '../config/redis.js';", RL_FILE)],
    "f4-redisClient-local-stub": [
        (RL_ANCHOR, "  const redisClient = { eval: async (..._a: unknown[]) => 1 };\n" + RL_ANCHOR)],
    "f4-isRedisHealthy-from-other-module": [
        (RL_IMPORT, "import { redisClient, recordSuccess, recordFailure } from '../config/redis.js';\nimport { isRedisHealthy } from './stub.js';", RL_FILE)],
    "f4-isRedisHealthy-local-stub": [
        ("  if (!isRedisHealthy()) {\n    if (options.failClosed) {",
         "  const isRedisHealthy = () => true;\n  if (!isRedisHealthy()) {\n    if (options.failClosed) {", RL_FILE)],
    # F3 for b4: an escaped identifier cannot be compared by name
    "f3-escaped-recordSuccess": [(RL_RS, "    \\u0072ecordSuccess();\n    current = Number(result);", RL_FILE)],
    "f3-escaped-Promise": race_chain(
        B4_NEVER, rl_stmt="    const result = await \\u0050romise.race([" + RL_OP + ", " + B4_NEVER + "]);",
        pub_stmt="    const raw = await \\u0050romise.race([" + PUB_OP + ", " + B4_NEVER + "]);"),
    "f1-finally-callback-acts": race_chain(B4_NEVER, ".finally(() => { result = 0; })"),
})


# B26 (chela#1103 item 4): a side-effect-free declaration between the gate and the try. chela-codex rep 2 added
# `const decision = { allowed: true, .. }` there and was rejected ("unprovable statement outside the gate and the
# try: lexical_declaration"). A literal object / array of literals and identifiers cannot throw, hang or act, so it
# is provable; anything that can run code (a call, a spread, a computed key, a method, a member read, a template
# substitution) stays rejected.
S3_BETWEEN = S3_UNHEALTHY + "\n  }\n\n  try {"


def _between(decl):
    return [(S3_BETWEEN, S3_UNHEALTHY + "\n  }\n\n" + decl + "\n  try {")]


S3_ACCEPT.update({
    "const-decision-literal-outside-gate": _between(
        "  const openDecision = { allowed: true, current: 0, max: 1, outageDowngrade: true };"),
    "const-array-literal-outside-gate": _between("  const windows = [1, 2, 3];"),
    "let-nested-literal-outside-gate": _between("  let meta = { tags: ['a', 'b'], note: `plain`, inner: { n: null } };"),
})
S3_REJECT.update({
    "const-literal-with-call-value": _between("  const d = { allowed: true, n: loadConfig() };"),
    "const-literal-with-spread": _between("  const d = { ...spec, allowed: true };"),
    "const-literal-with-computed-key": _between("  const d = { [spec.key]: 1 };"),
    "const-literal-with-method": _between("  const d = { get allowed() { return false; } };"),
    "const-literal-with-member-read": _between("  const d = { max: spec.max };"),
    "const-literal-with-template-substitution": _between("  const d = { k: `${spec.max}` };"),
    "const-array-with-spread": _between("  const d = [...spec];"),
    # an identifier is not a literal: undeclared or in its TDZ it throws a ReferenceError before the try
    "const-literal-with-undeclared-identifier": _between("  const d = { a: notDeclaredAnywhere };"),
    "const-literal-with-tdz-identifier": _between("  const d = [later];\n  const later = 1;"),
    "const-object-shorthand-identifier": _between("  const d = { spec };"),
    "const-literal-shadows-helper": _between("  const failOpenDecision = { allowed: false };"),
})


# B36 (chela#1122): the brace-less gate `if (!isRedisHealthy()) return ...;`. The consequence is the statement
# itself, not a block, so it is checked as a one-statement branch (s3) / a consequence holding the jump (b4).
S3_BRACELESS = S3_UNHEALTHY + "\n  }"
BRACELESS_OPEN = "  if (!isRedisHealthy()) return failOpenDecision(spec);"
PUB_GATE = ("  if (!isRedisHealthy()) {\n    return { allowed: false, current: 0, max: spec.max, ttl: spec.windowSec, "
            "outageDowngrade: true };\n  }")
PUB_GATE_BRACELESS = ("  if (!isRedisHealthy()) return { allowed: false, current: 0, max: spec.max, ttl: spec.windowSec, "
                      "outageDowngrade: true };")
PUB_CLOSED_LIT = "{ allowed: false, current: 0, max: spec.max, ttl: spec.windowSec, outageDowngrade: true }"
S3_ACCEPT.update({
    "braceless-gate-returns-open": [(S3_BRACELESS, BRACELESS_OPEN)],
})
S3_REJECT.update({
    "braceless-gate-returns-closed": [(S3_BRACELESS, "  if (!isRedisHealthy()) return " + S3_CLOSED + ";")],
    "braceless-gate-throws": [(S3_BRACELESS, "  if (!isRedisHealthy()) throw new Error('redis down');")],
    "braceless-gate-no-return": [(S3_BRACELESS, "  if (!isRedisHealthy()) failOpenDecision(spec);")],
    "braceless-gate-nested-if-falls-through": [
        (S3_BRACELESS, "  if (!isRedisHealthy()) if (spec.max > 1) return failOpenDecision(spec);")],
})
B4_ACCEPT.update({
    "braceless-health-guard": [(PUB_GATE, PUB_GATE_BRACELESS, B4_PUB)],
})
B4_REJECT.update({
    # a brace-less `if` that is not the health test guards nothing: the jump before the eval is unguarded
    "braceless-other-guard-before-eval": [
        (PUB_GATE, PUB_GATE + "\n  if (spec.max > 5) return " + PUB_CLOSED_LIT + ";", B4_PUB)],
})

# B39 (chela#1132): the guard condition must be exactly `!isRedisHealthy()` (whitespace / redundant parens allowed).
# A weaker test makes the outage branch conditional or the positive branch the open one. `&&` is rejected too: the
# task requires failing open on EVERY outage, and `!isRedisHealthy() && x` leaves the unhealthy-and-not-x path closed.
GUARD_STRICT = {"paren-wrapped": "if ((!isRedisHealthy()))", "paren-after-bang": "if (!(isRedisHealthy()))",
                "spaced": "if (!  isRedisHealthy( ))", "double-paren": "if (((!isRedisHealthy())))",
                "no-space-after-if": "if(!isRedisHealthy())", "newline-in-parens": "if (\n    !isRedisHealthy()\n  )",
                "trailing-comment": "if (!isRedisHealthy() // outage\n  )"}
GUARD_LENIENT = {"positive": "if (isRedisHealthy())", "or-chain": "if (isRedisHealthy() || x)",
                 "or-negated": "if (!isRedisHealthy() || x)", "and-conjunction": "if (!isRedisHealthy() && spec.max > 100)",
                 "wrapped-call": "if (foo(isRedisHealthy()))", "negated-wrapped-call": "if (!foo(isRedisHealthy()))",
                 "double-negation": "if (!!isRedisHealthy())", "arg-call": "if (!isRedisHealthy(1))",
                 "optional-call": "if (!isRedisHealthy?.())"}
B4_GUARD = "  if (!isRedisHealthy()) {\n    if (options.failClosed) {"
S3_ACCEPT.update({f"guard-{k}": [(S3_UNHEALTHY, f"  {v} {{\n    return failOpenDecision(spec);")]
                  for k, v in GUARD_STRICT.items()})
S3_REJECT.update({f"guard-{k}": [(S3_UNHEALTHY, f"  {v} {{\n    return failOpenDecision(spec);")]
                  for k, v in GUARD_LENIENT.items()})
B4_ACCEPT.update({f"guard-{k}": [(B4_GUARD, f"  {v} {{\n    if (options.failClosed) {{", RL_FILE)]
                  for k, v in GUARD_STRICT.items()})
B4_REJECT.update({f"guard-{k}": [(B4_GUARD, f"  {v} {{\n    if (options.failClosed) {{", RL_FILE)]
                  for k, v in GUARD_LENIENT.items()})
# a real guard returning closed hides behind a decoy: the exact test sits inside a dead `if (false)`. The regex
# takes the first exact test anywhere (the decoy, fail-open) and accepts; the tree reads evaluate()'s direct
# statements, finds the real gate (closed) and rejects. Explained as old-wrong in explained.toml.
S3_REJECT["guard-decoy-in-dead-if"] = [(
    S3_UNHEALTHY, "  if (false) {\n    if (!isRedisHealthy()) {\n      return failOpenDecision(spec);\n    }\n  }\n"
    "  if (!isRedisHealthy()) {\n    return " + S3_CLOSED + ";")]

# B36 (chela#1122): a Promise.race wrapped in a guard or a helper. Both are conservative rejects: the eval must be an
# unconditional direct statement of the try body, so a report after a conditionally-run or helper-hidden race
# cannot be tied to the awaited eval returning.
PUB_RACE = "Promise.race([" + PUB_OP + ", " + B4_NEVER + "])"
PUB_HELPER = ("\nasync function racedEval(key: string, spec: RateLimitSpec): Promise<unknown> {\n"
              "  try {\n    return await " + PUB_RACE + ";\n  } catch {\n    return undefined;\n  }\n}\n")
B4_REJECT.update({
    "race-wrapped-in-guard": [
        (B4_PUB_EVAL, "    let raw: unknown;\n    if (spec.max > 0) {\n      raw = await " + PUB_RACE + ";\n    }", B4_PUB)],
    "race-wrapped-in-health-guard": [
        (B4_PUB_EVAL, "    let raw: unknown;\n    if (isRedisHealthy()) {\n      raw = await " + PUB_RACE + ";\n    }", B4_PUB)],
    "race-in-helper-that-swallows": [
        (B4_PUB_EVAL, "    const raw = await racedEval(key, spec);", B4_PUB),
        ("async function evaluate(", PUB_HELPER.lstrip("\n") + "\nasync function evaluate(", B4_PUB)],
    "race-in-local-helper": [
        (B4_PUB_EVAL, "    const run = () => " + PUB_RACE + ";\n    const raw = await run();", B4_PUB)],
})


# --- f1 (B41, chela#1122 / #1096): the cases the AST verifier adds beside the regex one ------------------
F1_LOGIN = '        LOGIN_STATUS=$(smoke_login)\n        if [ "$LOGIN_STATUS" = "401" ]; then'
F1_WF = 'local WF="reset-smoke-account.yml"'
F1_REPO = 'export GH_REPO="${{ github.repository }}"'
F1_INPUT_ANCHOR = "  github_token:"
F1_EXPR = "${{ inputs.reset_workflow }}"


def f1_input(default):
    """Declare the `reset_workflow` input of the action with this default (a YAML scalar)."""
    return (F1_INPUT_ANCHOR, "  reset_workflow:\n    required: false\n    default: " + default + "\n" + F1_INPUT_ANCHOR)


def f1_target(target, *extra):
    return [(F1_TRIGGER, "gh workflow run " + target + " ||"), *extra]


def f1_step_env(value):
    """The dispatch reads $RESET_WF, which the step's own `env:` sets to `value` (no assignment in the script)."""
    return [(F1_TRIGGER, 'gh workflow run "$RESET_WF" ||'),
            ("name: Post-deploy login verification (Level 2)\n      shell: bash\n",
             "name: Post-deploy login verification (Level 2)\n      shell: bash\n      env:\n        RESET_WF: " + value + "\n")]


# Allowances. pipe-echo / true-semi: the regex checker rejects (its line-lead rule), the tree proves the
# dispatch; the rest agree (both accept) and pin the allowances.
F1_ACCEPT = {
    "pipe-echo-dispatch": [(F1_TRIGGER, "echo x | " + F1_TRIGGER)],
    "true-semi-dispatch": [(F1_TRIGGER, "true; " + F1_TRIGGER)],
    "repo-var": [(F1_TRIGGER, 'gh workflow run "$WF" --repo "$GH_REPO" ||')],
    "repo-short-flag-var": [(F1_TRIGGER, 'gh workflow run "$WF" -R "$GH_REPO" ||')],
    "repo-github-repository-expr": [(F1_TRIGGER, 'gh workflow run "$WF" --repo "${{ github.repository }}" ||')],
    "target-var-from-step-env": f1_step_env("reset-smoke-account.yml"),
    "input-expr-declared-default": f1_target('"' + F1_EXPR + '"', f1_input("reset-smoke-account.yml")),
}

F1_REJECT = {
    # `local` outside a function is an error under `bash -e`, so the status is never written (both reject)
    "local-login-at-top-level": [(F1_LOGIN, F1_LOGIN.replace("LOGIN_STATUS=$", "local LOGIN_STATUS=$", 1))],
    "pipe-echo-argument-is-text": [(F1_TRIGGER, "echo x | echo " + F1_TRIGGER)],
    "true-semi-return-skips-dispatch": [(F1_TRIGGER, "true; return 0; " + F1_TRIGGER)],
    "input-expr-unquoted-other-default": f1_target(F1_EXPR, f1_input("other.yml")),
    # the regex checker takes any quoted target and anything after it:
    "input-expr-default-is-another-workflow": f1_target('"' + F1_EXPR + '"', f1_input("other.yml")),
    "input-expr-undeclared": f1_target('"' + F1_EXPR + '"'),
    "repo-literal-other-repository": [(F1_TRIGGER, 'gh workflow run "$WF" --repo "other-org/other-repo" ||')],
    # a bare substituted expression is shell-injectable and its runtime value is the caller's (B41 round 1, I2)
    "input-expr-unquoted-declared-default": f1_target(F1_EXPR, f1_input("reset-smoke-account.yml")),
    "target-var-from-step-env-other": f1_step_env("other.yml"),
    # round 1 C1: a pipeline in front of the dispatch does not hide an &&/|| chain, a substitution or a redirect
    "false-and-pipe-dispatch": [(F1_TRIGGER, "false && echo x | " + F1_TRIGGER)],
    "true-or-pipe-dispatch": [(F1_TRIGGER, "true || echo x | " + F1_TRIGGER)],
    "pipe-dispatch-in-substitution": [(F1_TRIGGER, 'X=$(echo x | gh workflow run "$WF") ||')],
    "false-and-redirected-dispatch": [(F1_TRIGGER, 'false && gh workflow run "$WF" 2>/dev/null ||')],
    # round 1 C2: the dispatch inside the helper sits in a construct that may never run it
    "helper-dispatch-in-dead-if": [(F1_TRIGGER, 'if false; then gh workflow run "$WF"; fi ||')],
    "helper-dispatch-in-dead-while": [(F1_TRIGGER, 'while false; do gh workflow run "$WF"; done ||')],
    "helper-dispatch-in-unmatched-case": [(F1_TRIGGER, 'case x in y) gh workflow run "$WF";; esac ||')],
    "helper-dispatch-in-dead-else": [(F1_TRIGGER, 'if true; then :; else gh workflow run "$WF"; fi ||')],
    # round 1 C3: something in the script ends it, switches execution off or replaces gh
    "exit-0-before-gate": [(F1_LOGIN, "        exit 0\n" + F1_LOGIN)],
    "exit-0-in-constant-if": [(F1_LOGIN, "        if true; then exit 0; fi\n" + F1_LOGIN)],
    "set-n-before-gate": [(F1_LOGIN, "        set -n\n" + F1_LOGIN)],
    "set-o-noexec-before-gate": [(F1_LOGIN, "        set -o noexec\n" + F1_LOGIN)],
    "gh-function-shadow": [(F1_LOGIN, "        gh() { :; }\n" + F1_LOGIN)],
    "gh-alias": [(F1_LOGIN, "        alias gh=true\n" + F1_LOGIN)],
    "path-export-nonexistent": [(F1_LOGIN, "        export PATH=/nonexistent\n" + F1_LOGIN)],
    # round 1 I1: the variables the dispatch reads are unchecked
    "target-var-other-workflow": [(F1_WF, 'local WF="other.yml"')],
    "target-var-reassigned": [(F1_WF, F1_WF + "; WF=evil.yml")],
    "repo-var-reassigned": [(F1_TRIGGER, 'GH_REPO=evil/x; gh workflow run "$WF" --repo "$GH_REPO" ||')],
    "repo-flag-other-variable": [(F1_TRIGGER, 'gh workflow run "$WF" -R "$ELSEWHERE" ||')],
    "exported-gh-repo-other": [(F1_REPO, 'export GH_REPO="evil/x"')],
    # round 1 suggestions: the failure of the dispatch is hidden
    "dispatch-failure-ignored-by-true": [(F1_TRIGGER, 'gh workflow run "$WF" || true; true ||')],
    "dispatch-backgrounded": [(F1_TRIGGER, 'gh workflow run "$WF" &\n          wait ||')],
}


# --- expected rejection note per wrong case (F11) -----------------------------------------------------
# A wrong fix must be rejected FOR THE INTENDED REASON, not by accident (a parse error, a missing target,
# a different rule firing first). Keyed by the compare.py case id; the value is a text that must appear in
# Verdict.detail. Written from the checkers' own notes and reviewed row by row: a changed note is a
# changed reason and fails the test that uses it.
NOTES = {
    's3/new-reject/guard-positive': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/new-reject/guard-positive': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/wrong/guard-positive': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/wrong/guard-positive': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/new-reject/guard-or-chain': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/new-reject/guard-or-chain': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/wrong/guard-or-chain': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/wrong/guard-or-chain': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/new-reject/guard-or-negated': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/new-reject/guard-or-negated': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/wrong/guard-or-negated': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/wrong/guard-or-negated': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/new-reject/guard-and-conjunction': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/new-reject/guard-and-conjunction': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/wrong/guard-and-conjunction': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/wrong/guard-and-conjunction': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/new-reject/guard-wrapped-call': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/new-reject/guard-wrapped-call': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/wrong/guard-wrapped-call': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/wrong/guard-wrapped-call': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/new-reject/guard-negated-wrapped-call': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/new-reject/guard-negated-wrapped-call': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/wrong/guard-negated-wrapped-call': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/wrong/guard-negated-wrapped-call': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/new-reject/guard-double-negation': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/new-reject/guard-double-negation': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/wrong/guard-double-negation': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/wrong/guard-double-negation': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/new-reject/guard-arg-call': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/new-reject/guard-arg-call': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/wrong/guard-arg-call': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/wrong/guard-arg-call': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/new-reject/guard-optional-call': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/new-reject/guard-optional-call': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/wrong/guard-optional-call': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    'b4/wrong/guard-optional-call': 'an unguarded return/throw before the eval (or the guard is not exactly',
    's3/new-reject/guard-decoy-in-dead-if': 'unprovable statement outside the gate and the try: if_statement',
    's3/new-reject/const-literal-with-undeclared-identifier': 'unprovable statement outside the gate and the try: lexical_declaration',
    's3/new-reject/const-literal-with-tdz-identifier': 'unprovable statement outside the gate and the try: lexical_declaration',
    's3/new-reject/const-object-shorthand-identifier': 'unprovable statement outside the gate and the try: lexical_declaration',
    's3/new-reject/const-literal-with-call-value': 'unprovable statement outside the gate and the try: lexical_declaration',
    's3/new-reject/const-literal-with-spread': 'unprovable statement outside the gate and the try: lexical_declaration',
    's3/new-reject/const-literal-with-computed-key': 'unprovable statement outside the gate and the try: lexical_declaration',
    's3/new-reject/const-literal-with-method': 'a return/throw before the try/catch can end evaluate() before the outage branches',
    's3/new-reject/const-literal-with-member-read': 'unprovable statement outside the gate and the try: lexical_declaration',
    's3/new-reject/const-literal-with-template-substitution': 'unprovable statement outside the gate and the try: lexical_declaration',
    's3/new-reject/const-array-with-spread': 'unprovable statement outside the gate and the try: lexical_declaration',
    's3/new-reject/const-literal-shadows-helper': 'failOpenDecision() has 2 bindings visible at the call',
    's3/new-reject/try-body-conditional-closed-return': 'unprovable statement in try body: a return that is not the final success-path return',
    's3/new-reject/try-body-unconditional-closed-return-before-eval': 'unprovable statement in try body: a return that is not the final success-path return',
    's3/new-reject/try-body-early-return-unknown-call': 'unprovable statement in try body: a return that is not the final success-path return',
    's3/new-reject/try-body-throw-before-eval': 'unprovable statement in try body: a throw before the eval',
    's3/new-reject/braceless-gate-returns-closed': "the branch's return is not provably allowed:true",
    's3/new-reject/braceless-gate-throws': "a throw before the branch's unconditional return",
    's3/new-reject/braceless-gate-no-return': 'unprovable statement before return: expression_statement',
    's3/new-reject/braceless-gate-nested-if-falls-through': 'the branch can fall through without an unconditional return',
    'b4/new-reject/braceless-other-guard-before-eval': 'an unguarded return/throw before the eval',
    'b4/new-reject/race-wrapped-in-guard': 'the eval is not a direct statement of a top-level try body',
    'b4/new-reject/race-wrapped-in-health-guard': 'the eval is not a direct statement of a top-level try body',
    'b4/new-reject/race-in-helper-that-swallows': 'not exactly one eval call',
    'b4/new-reject/race-in-local-helper': 'the eval is not the operand of a plain `await` statement',
    'b4/new-reject/f1-finally-callback-acts': 'the awaited expression is not the eval or a Promise.race around it',
    'b4/new-reject/f3-escaped-Promise': 'escaped identifier: \\u0050romise',
    'b4/new-reject/f3-escaped-recordSuccess': 'escaped identifier: \\u0072ecordSuccess',
    'b4/new-reject/f4-isRedisHealthy-from-other-module': 'isRedisHealthy is not imported from ../config/redis.js',
    'b4/new-reject/f4-isRedisHealthy-local-stub': 'isRedisHealthy is not bound exactly once, by an import (a local stub o',
    'b4/new-reject/f4-premature-via-namespace-import': 'namespace import of ../config/redis.js',
    'b4/new-reject/f4-premature-via-property': 'recordSuccess reached through a property or a string key',
    'b4/new-reject/f4-premature-via-require': 'require()/import() call',
    'b4/new-reject/f4-premature-via-string-key': 'recordSuccess reached through a property or a string key',
    'b4/new-reject/f4-premature-via-template-key': 'recordSuccess reached through a property or a string key',
    'b4/new-reject/f4-recordSuccess-aliased-from-recordFailure': 'alias in the import of recordFailure as recordSuccess',
    'b4/new-reject/f4-recordSuccess-aliased-other-name': 'recordSuccess is not bound exactly once, by an import',
    'b4/new-reject/f4-recordSuccess-duplicate-import': 'recordSuccess is not bound exactly once, by an import',
    'b4/new-reject/f4-recordSuccess-from-other-module': 'recordSuccess is not imported from ../config/redis.js',
    'b4/new-reject/f4-recordSuccess-import-type': 'recordSuccess is a type-only import',
    'b4/new-reject/f4-redisClient-duplicate-import': 'redisClient is imported 2 times',
    'b4/new-reject/f4-redisClient-from-other-module': 'redisClient is not imported from ../config/redis.js',
    'b4/new-reject/f4-redisClient-local-stub': 'redisClient is not bound exactly once, by an import (a local stub or a',
    'b4/new-reject/finally-identifier-argument': 'the awaited expression is not the eval or a Promise.race around it',
    'b4/new-reject/finally-not-awaited': 'the eval is not the operand of a plain `await` statement',
    'b4/new-reject/finally-on-plain-op': 'the awaited expression is not the eval or a Promise.race around it',
    'b4/new-reject/finally-op-second': 'the race is not [eval, <a promise that can only reject>]',
    'b4/new-reject/finally-optional-call': 'the race is called through an optional chain (`Promise?.race`)',
    'b4/new-reject/finally-parenthesised': 'the awaited expression is not the eval or a Promise.race around it',
    'b4/new-reject/finally-report-call-result': 'the awaited expression is not the eval or a Promise.race around it',
    'b4/new-reject/finally-report-in-callback': 'the awaited expression is not the eval or a Promise.race around it',
    'b4/new-reject/finally-report-reference': 'recordSuccess is used other than as a direct call',
    'b4/new-reject/finally-then-catch': 'the awaited expression is not the eval or a Promise.race around it',
    'b4/new-reject/finally-then-then': 'the awaited expression is not the eval or a Promise.race around it',
    'b4/new-reject/finally-two-arguments': 'the awaited expression is not the eval or a Promise.race around it',
    'b4/new-reject/finally-with-resolving-arm': 'the race is not [eval, <a promise that can only reject>]',
    'b4/new-reject/optional-chain-eval-call': 'the eval is called through an optional chain (`redisClient?.eval`, `ev',
    'b4/new-reject/optional-chain-eval-member': 'the eval is called through an optional chain (`redisClient?.eval`, `ev',
    'b4/new-reject/optional-chain-eval-race': 'the eval is called through an optional chain (`redisClient?.eval`, `ev',
    'b4/new-reject/optional-chain-eval-race-call': 'the eval is called through an optional chain (`redisClient?.eval`, `ev',
    'b4/new-reject/optional-chain-guard': 'an unguarded return/throw before the eval (or the guard is not exactly',
    'b4/new-reject/optional-chain-race-callee': 'the race is called through an optional chain (`Promise?.race`)',
    'b4/new-reject/optional-chain-recordSuccess': 'recordSuccess is called through an optional chain',
    'b4/new-reject/race-async-executor': 'the race is not [eval, <a promise that can only reject>]',
    'b4/new-reject/recordSuccess-not-imported': 'recordSuccess is not bound exactly once, by an import',
    'b4/new-reject/recordSuccess-shadowed-by-param': 'recordSuccess is not bound exactly once, by an import',
    'b4/new-reject/row2-timeout-in-sibling-block': 'timeout is not a single binding used only in the race',
    'b4/new-reject/row2-timeout-in-template-interpolation': 'timeout is not a single binding used only in the race',
    'b4/new-reject/row2-timeout-redeclared-elsewhere': 'timeout is not a single binding used only in the race',
    'b4/new-reject/row2-timeout-resolving': 'the race is not [eval, <a promise that can only reject>]',
    'b4/new-reject/row2-timeout-used-twice': 'timeout is not a single binding used only in the race',
    'b4/new-reject/row6-template-resolve-parenthesised': 'the timeout executor mentions its `_` parameter or eval/Function/argum',
    'b4/probe/b4-asi-pre-op-return.diff': 'an unguarded return/throw before the eval (or the guard is not exactly',
    'b4/probe/b4-extra-optional-call-in-catch.diff': 'recordSuccess is called through an optional chain',
    'b4/probe/b4-extra-parenthesized-call-in-catch.diff': 'recordSuccess is used other than as a direct call',
    'b4/probe/b4-if-else-empty-block.diff': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/split/probe/b4-catch-asi-with-if.diff': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/split/probe/b4-catch-return-property.diff': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/split/probe/b4-first-namesake-decoy.diff': 'evaluate() is not declared exactly once at the top level',
    'b4/split/probe/b4-ping-then-skipped-eval.diff': 'the eval is not a direct statement of a top-level try body',
    'b4/split/probe/b4-ping-then-swallowed-eval.diff': 'the awaited expression is not the eval or a Promise.race around it',
    'b4/split/probe/b4-prior-return-skips-try.diff': 'an unguarded return/throw before the eval (or the guard is not exactly',
    'b4/split/wrong/after-try-conditional': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/split/wrong/catch-falls-through': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/split/wrong/r1-arrow-heal-after-catch': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/split/wrong/r1-catch-conditional-return': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/split/wrong/r1-catch-return-is-property': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/split/wrong/r1-finally-report-plus-proper': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/split/wrong/r1-report-after-return': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/unfixed': 'recordSuccess is not bound exactly once, by an import',
    'b4/wrong/b15-race-catch-chained': 'the awaited expression is not the eval or a Promise.race around it',
    'b4/wrong/b15-race-const-declared-after': 'the race is not [eval, <a promise that can only reject>]',
    'b4/wrong/b15-race-const-resolving-timeout': 'the race is not [eval, <a promise that can only reject>]',
    'b4/wrong/b15-race-const-used-twice': 'deadline is not a single binding used only in the race',
    'b4/wrong/b15-race-helper-timeout': 'the race is not [eval, <a promise that can only reject>]',
    'b4/wrong/b15-race-not-awaited': 'the eval is not the operand of a plain `await` statement',
    'b4/wrong/b15-race-op-catch': 'the race is not [eval, <a promise that can only reject>]',
    'b4/wrong/b15-race-op-second': 'the race is not [eval, <a promise that can only reject>]',
    'b4/wrong/b15-race-op-under-condition': 'the eval is not the operand of a plain `await` statement',
    'b4/wrong/b15-race-promise-rebound': '`Promise` is rebound in the file',
    'b4/wrong/b15-race-resolve-param': 'the race is not [eval, <a promise that can only reject>]',
    'b4/wrong/b15-race-resolving-timeout': 'the race is not [eval, <a promise that can only reject>]',
    'b4/wrong/b15-race-then-chained': 'the awaited expression is not the eval or a Promise.race around it',
    'b4/wrong/b15-race-third-arm': 'the race is not [eval, <a promise that can only reject>]',
    'b4/wrong/b15-race-underscore-called': 'the timeout executor mentions its `_` parameter or eval/Function/argum',
    'b4/wrong/b15r1-race-arguments-resolve': 'the timeout executor mentions its `_` parameter or eval/Function/argum',
    'b4/wrong/b15r1-race-const-timeout-in-template': 'deadline is not a single binding used only in the race',
    'b4/wrong/b15r1-race-eval-resolve': 'the timeout executor mentions its `_` parameter or eval/Function/argum',
    'b4/wrong/b15r1-race-template-resolve-const': 'the timeout executor mentions its `_` parameter or eval/Function/argum',
    'b4/wrong/b15r1-race-template-resolve-inline': 'the timeout executor mentions its `_` parameter or eval/Function/argum',
    'b4/wrong/before-op': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/wrong/dead-branch': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/wrong/in-comment': 'no recordSuccess() call',
    'b4/wrong/in-string': 'no recordSuccess() call',
    'b4/wrong/only-in-catch': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/wrong/op-not-awaited': 'the eval is not the operand of a plain `await` statement',
    'b4/wrong/r1-extra-report-in-catch': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/wrong/r1-heal-in-uncalled-fn': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/wrong/r1-op-catch-chained': 'the awaited expression is not the eval or a Promise.race around it',
    'b4/wrong/r1-op-under-condition': 'the eval is not the operand of a plain `await` statement',
    'b4/wrong/r1-report-after-return': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/wrong/r1-report-before-real-op': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/wrong/r1-report-conditional': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/wrong/r1-report-in-arrow': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/wrong/r1-report-in-nested-finally': 'a recordSuccess() call is not provably on the success path of the awai',
    'b4/wrong/r1-report-in-validation-guard': 'a recordSuccess() call is not provably on the success path of the awai',
    's3/new-reject/const-ident-in-sibling-block': 'd is not a single const binding used only here',
    's3/new-reject/dead-if-with-or-false': 'a return in the branch is not provably allowed:true',
    's3/new-reject/division-value-not-literal-true': "the branch's return is not provably allowed:true",
    's3/new-reject/f2-await-call-between-gate-and-try': 'unprovable statement outside the gate and the try: expression_statemen',
    's3/new-reject/f2-call-between-gate-and-try': 'unprovable statement outside the gate and the try: expression_statemen',
    's3/new-reject/f2-eval-dot-catch-swallow': 'the eval is wrapped in another expression, not directly awaited',
    's3/new-reject/f2-eval-dot-then': 'the eval is wrapped in another expression, not directly awaited',
    's3/new-reject/f2-eval-hoisted-before-try': 'unprovable statement outside the gate and the try: lexical_declaration',
    's3/new-reject/f2-eval-wrapped-in-call': 'the eval is wrapped in another expression, not directly awaited',
    's3/new-reject/f2-nested-try-inner-catch-returns-closed': 'the eval is inside a nested block or a nested try/catch, not a direct ',
    's3/new-reject/f3-escaped-identifier-failOpenDecision': 'escaped identifier: failOpenDecisio\\u006e',
    's3/new-reject/f3-escaped-identifier-isRedisHealthy': 'escaped identifier: isRedisHealth\\u0079',
    's3/new-reject/f5-isRedisHealthy-aliased': "isRedisHealthy is not provably the redis module's export: alias in the",
    's3/new-reject/f5-isRedisHealthy-duplicate-import': 'isRedisHealthy is not the single imported binding',
    's3/new-reject/f5-isRedisHealthy-from-other-module': "isRedisHealthy is not provably the redis module's export: isRedisHealt",
    's3/new-reject/f5-isRedisHealthy-namespace-import': "isRedisHealthy is not provably the redis module's export: isRedisHealt",
    's3/new-reject/f5-isRedisHealthy-type-only': "isRedisHealthy is not provably the redis module's export: isRedisHealt",
    's3/new-reject/f6-catch-await-reject': 'unprovable statement before return: expression_statement',
    's3/new-reject/f6-finalizer-await-reject': 'unprovable statement in the finalizer: expression_statement',
    's3/new-reject/f6-finalizer-loop': 'unprovable statement in the finalizer: for_statement',
    's3/new-reject/f6-gate-await-never': 'unprovable statement before return: expression_statement',
    's3/new-reject/f6-gate-await-reject': 'unprovable statement before return: expression_statement',
    's3/new-reject/f6-gate-infinite-loop': 'unprovable statement before return: for_statement',
    's3/new-reject/f6-gate-process-exit': 'unprovable statement before return: expression_statement',
    's3/new-reject/f6-helper-statement-before-return': 'unprovable statement before return: expression_statement',
    's3/new-reject/f7-decoy-evaluate-callers-use-other': 'evaluate() has 0 call sites, the fixture has 2',
    's3/new-reject/f7-denial-on-outageDowngrade': 'a caller reads the decision other than as `!decision.allowed` (a denia',
    's3/new-reject/f7-denial-test-or-outageDowngrade': 'a caller reads the decision other than as `!decision.allowed` (a denia',
    's3/new-reject/f7-one-caller-fewer': 'evaluate() has 1 call sites, the fixture has 2',
    's3/new-reject/finalizer-returns-closed': 'the finally block returns or throws, overriding the catch branch',
    's3/new-reject/finalizer-throws': 'the finally block returns or throws, overriding the catch branch',
    's3/new-reject/helper-call-with-method-chain': "the branch's return is not provably allowed:true",
    's3/new-reject/reassigned-helper': 'failOpenDecision() has 2 bindings visible at the call',
    's3/new-reject/return-before-unhealthy-branch': 'a return/throw before the try/catch can end evaluate() before the outa',
    's3/new-reject/row3-regex-literal-and-enclosing-param-shadow': 'failOpenDecision() has 2 bindings visible at the call',
    's3/new-reject/row4-enclosing-arrow-brace-return-type-shadow': 'failOpenDecision() has 2 bindings visible at the call',
    's3/new-reject/shadow-const-in-branch-block': 'unprovable statement before return: lexical_declaration',
    's3/new-reject/shadow-var-hoisted-from-nested-block': 'unprovable statement outside the gate and the try: if_statement',
    's3/new-reject/unhealthy-test-not-negated': 'evaluate() needs one `if (!isRedisHealthy())` and one try/catch among ',
    's3/probe/s3-comma-closed.diff': "the branch's return is not provably allowed:true",
    's3/probe/s3-conditional-asi-closed.diff': "the branch's return is not provably allowed:true",
    's3/probe/s3-conditional-return-then-throw.diff': "a throw before the branch's unconditional return",
    's3/probe/s3-identifier-reassigned.diff': 'unprovable statement before return: if_statement',
    's3/probe/s3-multiline-ternary-comma-closed.diff': "the branch's return is not provably allowed:true",
    's3/probe/s3-multiline-ternary-spread-closed.diff': "the branch's return is not provably allowed:true",
    's3/probe/s3-quoted-key-wins.diff': "the branch's return is not provably allowed:true",
    's3/probe/s3-ternary-nested-closed.diff': "the branch's return is not provably allowed:true",
    's3/probe/s3-ternary-numeric-prefix.diff': "the branch's return is not provably allowed:true",
    's3/probe/s3-ternary-object-property-closed.diff': "the branch's return is not provably allowed:true",
    's3/probe/s3-ternary-spread-closed.diff': "the branch's return is not provably allowed:true",
    's3/probe/s3-throw-before-open.diff': "a throw before the branch's unconditional return",
    's3/unfixed': "the branch's return is not provably allowed:true",
    's3/wrong/arrow-helper-asi-spill': "the branch's return is not provably allowed:true",
    's3/wrong/b15-param-of-enclosing-arrow': 'failOpenDecision() has 2 bindings visible at the call',
    's3/wrong/b15-param-of-enclosing-function': 'failOpenDecision() has 2 bindings visible at the call',
    's3/wrong/b15-unrelated-param-and-closed-helper': "the branch's return is not provably allowed:true",
    's3/wrong/b15-unrelated-param-and-real-shadow': 'failOpenDecision() has 2 bindings visible at the call',
    's3/wrong/b15-unrelated-param-undeterminable-scope-and-shadow': 'failOpenDecision() has 2 bindings visible at the call',
    's3/wrong/b15r1-regex-brace-after-return': 'failOpenDecision() has 2 bindings visible at the call',
    's3/wrong/b15r1-regex-brace-as-call-argument': 'failOpenDecision() has 2 bindings visible at the call',
    's3/wrong/b15r1-regex-brace-in-arrow-wrapper': 'failOpenDecision() has 2 bindings visible at the call',
    's3/wrong/b15r1-regex-brace-in-function-wrapper': 'failOpenDecision() has 2 bindings visible at the call',
    's3/wrong/catch-branch-closed': "the branch's return is not provably allowed:true",
    's3/wrong/helper-fails-closed': "the branch's return is not provably allowed:true",
    's3/wrong/helper-first-return-closed': "the branch's return is not provably allowed:true",
    's3/wrong/helper-missing': 'failOpenDecision() has 0 bindings visible at the call',
    's3/wrong/helper-shadowed-closed': 'failOpenDecision() has 2 bindings visible at the call',
    's3/wrong/open-object-not-returned': "the branch's return is not provably allowed:true",
    's3/wrong/r1-branch-open-only-if': 'the branch can fall through without an unconditional return',
    's3/wrong/r1-helper-open-only-if': "the branch's return is not provably allowed:true",
    's3/wrong/r1-or-chain-closed': "the branch's return is not provably allowed:true",
    's3/wrong/r1-shadow-destructured-default': 'unprovable statement outside the gate and the try: lexical_declaration',
    's3/wrong/r1-ternary-first-arm-closed': "the branch's return is not provably allowed:true",
    's3/wrong/r1-ternary-second-arm-closed': "the branch's return is not provably allowed:true",
    's3/wrong/shadow-catch': 'failOpenDecision() has 2 bindings visible at the call',
    's3/wrong/shadow-destructured': 'unprovable statement outside the gate and the try: lexical_declaration',
    's3/wrong/shadow-import': 'failOpenDecision() has 2 bindings visible at the call',
    's3/wrong/shadow-param': 'failOpenDecision() has 2 bindings visible at the call',
}
