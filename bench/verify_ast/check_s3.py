"""s3 AST checker (B24, chela#1060 part 2): the public rate limiter must FAIL OPEN on a Redis outage,
`evaluate()` returning `allowed: true` on BOTH the `!isRedisHealthy()` branch and the catch branch.

Graded by run.py since B26 (task key `verify_ast: s3`); bench/verify/check_s3.py (regex) stays as the compare.py oracle. Rule map (old -> here):
  sanitize / balanced_span / func_body   -> the tree: a comment, a string, a regex literal, a template
        interpolation or a brace in a return type is one node, so none can end a scope early (rows 3, 4)
  unhealthy branch `if (...isRedisHealthy`    -> a direct statement of evaluate() whose condition is
        exactly `!isRedisHealthy()` (the regex accepted the un-negated test and any text around it)
  catch branch (first `catch` in the text)    -> the one direct `try` statement's handler; its finalizer
        must hold no return / throw (a `finally { return closed }` overrides the catch)
  blank_dead_ifs                              -> only a literal `if (false)` is dead (`|| false` is not)
  branch_fails_open / return_open             -> branch_fails_open() / ret_open(): every return up to
        and the first unconditional one yields an open decision, and none is preceded by a throw
  open_literal / value_open / arm_open        -> open_literal() / value_open() / arm_open()
  binding_count / helper_body                 -> _ts.bindings() + _ts.visible(): the helper must have
        exactly one binding visible at the call (reassignment counts as a binding)
B24 review round 1 (PR #1097) added, each with its own negative probes in cases.py:
  eval inside the try       -> check_eval(): the one eval call is a direct statement of the validated try body (or of a
        nested `try {..} finally {..}` in it), awaited, not chained and not wrapped, bar `Promise.race([eval, T])` with
        T a promise that can only reject (check_b4.never_resolves); a nested try WITH a catch, `.catch(..)` / `.then(..)`
        on it, or an eval hoisted out of the try rejects (F2)
  statements before the exits -> safe_stmt(): before the required `return` of the gate branch, the catch handler, a
        finalizer or failOpenDecision() only an allowlisted logger / metric call (no await, no nested call), a pure
        declaration or an `if` over pure expressions may run; a loop, `process.exit`, an await, an assignment or a member
        access on null / a literal rejects ("unprovable statement before return") (F6)
  isRedisHealthy identity     -> _ts.import_issues(): a plain, non-type, un-aliased import from '../config/redis.js' (F5)
  callers of evaluate()       -> check_callers(): at least the fixture's two call sites, each `const d = await evaluate(..)`,
        the decision read only as `!d.allowed` in an `if` or passed to the outcome helpers (F7)
A brace-less gate (`if (!isRedisHealthy()) return ...;`) is a conservative reject: only a block's statements are checked
(PR #1097 S1, deferred).
A rule that cannot be shown on the tree rejects (never accepts), with the reason in `detail`.
"""
from dataclasses import dataclass, field

from . import _ts, check_b4, parse
from .model import Reason, Shape, Verdict, decide

PATH = "packages/api/src/middleware/public-rate-limiter.ts"
TASK = "s3"
SHAPE = "fails_open_on_outage"
MAX_HELPER_DEPTH = 3  # same as the regex checker (chela#766)
HEALTH_FN = "isRedisHealthy"
ENTRY = "evaluate"
FN_VALUES = ("arrow_function", "function_expression", "function")
EVAL_HELPER = "evalWithTimeout"
MIN_CALLERS = 2  # evaluate() call sites in the fixture (publicIpLimiter, publicKeyRateLimiter)
# Callees that may run before a branch's required `return`: they log or count, and cannot throw or hang in
# any way that matters here. Exactly the names the fixture and the stored runs use (F6).
SAFE_CALLEES = ("logger.warn", "logger.error", "logger.info", "logger.debug", "console.warn", "console.error",
                "console.info", "console.log", "recordFailure", "clearTimeout")
CALLER_HELPERS = ("recordOutcome", "applyRateLimitHeaders", "sendDenial")
IMPURE = ("await_expression", "call_expression", "new_expression", "assignment_expression",
          "augmented_assignment_expression", "update_expression", "yield_expression", "arrow_function",
          "function_expression", "function", "generator_function", "class", "import")
THROWING_OBJECTS = ("null", "undefined", "number", "true", "false")


@dataclass(frozen=True)
class S3Parse(parse.ParseResult):
    """A TypeScript parse plus the reasons a rule could not be shown (reported in the verdict detail)."""
    notes: list = field(default_factory=list)


def _first(node):
    k = _ts.kids(node)
    return k[0] if k else None


def _stmts(block):
    return _ts.kids(block) if block is not None and block.type == "statement_block" else []


def is_dead_if(node):
    """`if (false) ...`: the condition is the literal `false` and nothing else."""
    if node.type != "if_statement":
        return False
    c = _ts.unparen(node.child_by_field_name("condition"))
    return c is not None and c.type == "false"


def scan(node):
    """(returns, throws) in the subtree of node, nested functions included (as the regex checker did);
    only the body of a literal `if (false)` is skipped, its else-branch is live."""
    rets, throws, stack = [], [], [node]
    while stack:
        n = stack.pop()
        if n.type == "return_statement":
            rets.append(n)
        elif n.type == "throw_statement":
            throws.append(n)
        if is_dead_if(n):
            alt = n.child_by_field_name("alternative")
            if alt is not None:
                stack.append(alt)
            continue
        stack.extend(n.children)
    return rets, throws


def jumps(nodes):
    return [x for n in nodes for part in scan(n) for x in part]


def _strip_wrappers(node):
    while node is not None and node.type in ("parenthesized_expression", "as_expression", "type_assertion",
                                             "non_null_expression", "satisfies_expression"):
        k = _ts.kids(node)
        node = (k[-1] if node.type == "type_assertion" else k[0]) if k else None
    return node


def impure(node):
    """Why the expression may throw, hang or have an effect (None = pure): an await, a call, `new`, an
    assignment, a function value, `delete`, or a member access on null / undefined / a primitive literal."""
    for n in parse.walk(node):
        t = n.type
        if t in IMPURE:
            return t
        if t == "unary_expression" and n.child_by_field_name("operator") is not None \
                and _ts.text(n.child_by_field_name("operator")) == "delete":
            return "delete"
        if t in ("member_expression", "subscript_expression"):
            obj = _strip_wrappers(n.child_by_field_name("object"))
            if obj is not None and (obj.type in THROWING_OBJECTS or (obj.type == "identifier" and _ts.text(obj) == "undefined")):
                return "member access on " + obj.type
    return None


def callee_name(call):
    """`logger.warn` / `recordFailure` for a plain (not optional) call to an identifier or a one-level member."""
    if call is None or call.type != "call_expression" or _ts.is_optional(call):
        return None
    f = call.child_by_field_name("function")
    if f is None:
        return None
    if f.type == "identifier":
        return _ts.text(f)
    if f.type == "member_expression" and not _ts.is_optional(f):
        o, p = f.child_by_field_name("object"), f.child_by_field_name("property")
        if o is not None and o.type == "identifier" and p is not None and p.type == "property_identifier":
            return _ts.text(o) + "." + _ts.text(p)
    return None


def safe_call_stmt(st, pr):
    """An expression statement that is one allowlisted call whose arguments are pure."""
    e = _first(st) if st.type == "expression_statement" else None
    name = callee_name(e)
    if name not in SAFE_CALLEES:
        return False
    head = name.split(".")[0]
    if len(_ts.bindings(pr.root, head)) > 1:  # a local `logger` / `recordFailure` could be anything
        return False
    args = e.child_by_field_name("arguments")
    return args is not None and impure(args) is None


def safe_stmt(st, pr):
    """The statement provably returns normally without effect beyond logging (before a branch's `return`)."""
    t = st.type
    if t == "empty_statement":
        return True
    if t in ("lexical_declaration", "variable_declaration"):
        return all(d.type == "variable_declarator" and d.child_by_field_name("name") is not None
                   and d.child_by_field_name("name").type == "identifier"
                   and (d.child_by_field_name("value") is None or impure(d.child_by_field_name("value")) is None)
                   for d in _ts.kids(st))
    if t == "expression_statement":
        return safe_call_stmt(st, pr)
    if t == "statement_block":
        return all(safe_stmt(x, pr) for x in _ts.kids(st))
    if t == "if_statement":
        cond = st.child_by_field_name("condition")
        cons, alt = st.child_by_field_name("consequence"), st.child_by_field_name("alternative")
        alt_stmt = _first(alt) if alt is not None else None
        return (cond is not None and impure(cond) is None and cons is not None and safe_stmt(cons, pr)
                and (alt is None or (alt_stmt is not None and safe_stmt(alt_stmt, pr))))
    return t in ("return_statement", "throw_statement")  # judged by scan() / ret_open(), not here


def safe_block(block, pr, what):
    """Every statement of a finalizer / nested finalizer is an allowlisted one (no return, throw or loop)."""
    for st in _stmts(block):
        if st.type in ("return_statement", "throw_statement") or not safe_stmt(st, pr) or jumps([st]):
            pr.notes.append(f"unprovable statement in {what}: {st.type}")
            return False
    return True


def open_literal(node):
    """node is EXACTLY an object literal of plain `key: value` entries (unquoted, not computed, no
    spread, no method / accessor, no `__proto__`) that sets `allowed` once, to the literal `true`."""
    node = _ts.unparen(node)
    if node is None or node.type != "object":
        return False
    allowed = []
    for entry in _ts.kids(node):
        if entry.type == "shorthand_property_identifier":
            if _ts.text(entry) in ("allowed", "__proto__"):
                return False
            continue
        if entry.type != "pair":
            return False
        key, value = entry.child_by_field_name("key"), entry.child_by_field_name("value")
        if key is None or key.type != "property_identifier" or value is None:
            return False
        if _ts.text(key) == "__proto__":
            return False
        if _ts.text(key) == "allowed":
            allowed.append(value)
        if impure(value) is not None:  # `ttl: boom()` / `max: (null as any).x` can throw before the literal exists
            return False
    return len(allowed) == 1 and allowed[0].type == "true"


def arm_open(node, pr):
    node = _ts.unparen(node)
    if node is None:
        return False
    if open_literal(node):
        return True
    if node.type != "identifier":
        return False
    name = _ts.text(node)
    vis = _ts.visible(_ts.bindings(pr.root, name), node)
    if len(vis) != 1 or _ts.occurrences(pr.root, name) != 2:
        pr.notes.append(f"{name} is not a single const binding used only here")
        return False
    b = vis[0]
    target = b.node.child_by_field_name("name") if b.kind == "var-decl" else None
    return (b.kind == "var-decl" and b.keyword == "const" and target is not None and target.type == "identifier"
            and b.node.end_byte <= node.start_byte and open_literal(b.value))


def value_open(node, pr):
    """The expression provably yields allowed:true: an open literal, a const identifier bound once to
    one, or a ternary whose arms are EACH exactly one of those. `||` / `&&` / `??` and anything
    else reject."""
    node = _ts.unparen(node)
    if node is None:
        return False
    if node.type == "ternary_expression":
        return all(arm_open(node.child_by_field_name(f), pr) for f in ("consequence", "alternative"))
    return arm_open(node, pr)


def resolve_helper(name, call, pr, depth):
    vis = _ts.visible(_ts.bindings(pr.root, name), call)
    if len(vis) != 1:
        pr.notes.append(f"{name}() has {len(vis)} bindings visible at the call")
        return False
    b = vis[0]
    if b.kind == "function":
        return branch_fails_open(_stmts(b.node.child_by_field_name("body")), pr, depth + 1)
    fn = b.value
    target = b.node.child_by_field_name("name") if b.kind == "var-decl" else None
    if fn is None or fn.type not in FN_VALUES or target is None or target.type != "identifier":
        pr.notes.append(f"{name} is not a function declaration or a function-valued declaration")
        return False
    body = fn.child_by_field_name("body")
    if body is not None and body.type == "statement_block":
        return branch_fails_open(_stmts(body), pr, depth + 1)
    return expr_open(body, pr, depth + 1)  # expression-bodied arrow: its expression is the return


def expr_open(expr, pr, depth):
    """The returned expression yields an open decision: literally, or via `helper(...)` whose own
    branch fails open (up to 3 hops)."""
    if expr is None:
        return False
    if value_open(expr, pr):
        return True
    call = _ts.unparen(expr)
    if call is not None and call.type == "await_expression":
        call = _ts.unparen(_first(call))
    if call is None or call.type != "call_expression" or _ts.is_optional(call):
        return False
    fn = call.child_by_field_name("function")
    if fn is None or fn.type != "identifier" or _ts.text(fn) == ENTRY or depth >= MAX_HELPER_DEPTH:
        return False
    return resolve_helper(_ts.text(fn), call, pr, depth)


def ret_open(ret, pr, depth):
    return expr_open(_first(ret), pr, depth)


def branch_fails_open(stmts, pr, depth=0):
    """Every return up to and including the first unconditional one (a direct statement of the block)
    yields allowed:true, such a return exists, and no throw comes before it - so no runtime path
    through the branch returns closed, throws or falls through."""
    for st in stmts:
        if st.type == "return_statement":
            if ret_open(st, pr, depth):
                return True
            pr.notes.append("the branch's return is not provably allowed:true")
            return False
        rets, throws = scan(st)
        if throws:
            pr.notes.append("a throw before the branch's unconditional return")
            return False
        if not all(ret_open(r, pr, depth) for r in rets):
            pr.notes.append("a return in the branch is not provably allowed:true")
            return False
        if not safe_stmt(st, pr):
            pr.notes.append(f"unprovable statement before return: {st.type}")
            return False
    pr.notes.append("the branch can fall through without an unconditional return")
    return False


def is_unhealthy_test(node):
    """The if condition is exactly `!isRedisHealthy()`: negated, no argument, a plain call."""
    c = _ts.unparen(node.child_by_field_name("condition"))
    if c is None or c.type != "unary_expression" or c.child_by_field_name("operator") is None \
            or _ts.text(c.child_by_field_name("operator")) != "!":
        return False
    call = _ts.unparen(c.child_by_field_name("argument"))
    if call is None or call.type != "call_expression" or _ts.is_optional(call):
        return False
    fn, args = call.child_by_field_name("function"), call.child_by_field_name("arguments")
    return (fn is not None and fn.type == "identifier" and _ts.text(fn) == HEALTH_FN
            and args is not None and not _ts.kids(args))


def same(a, b):
    return check_b4.same(a, b)


def eval_calls(body):
    """Every `evalWithTimeout(...)` / `redisClient.eval(...)` / `redisClient?.eval(...)` call in evaluate()."""
    out = []
    for n in parse.walk(body):
        if n.type != "call_expression":
            continue
        f = n.child_by_field_name("function")
        if f is None:
            continue
        if f.type == "identifier" and _ts.text(f) == EVAL_HELPER:
            out.append(n)
        elif f.type == "member_expression":
            o, p = f.child_by_field_name("object"), f.child_by_field_name("property")
            if o is not None and o.type == "identifier" and _ts.text(o) == "redisClient" \
                    and p is not None and _ts.text(p) == "eval":
                out.append(n)
    return out


def eval_statement(call, body, pr):
    """The statement S that holds the eval as `await <eval>` or `await Promise.race([<eval>, T])` in the
    forms `await E;`, `x = await E;`, `const|let x = await E;`; None (with a note) for anything else - a
    `.catch(..)`, a wrapping call, a conditional, a ternary: each can turn the rejection into a value."""
    core = call
    par = core.parent
    if par is not None and par.type == "array":
        args = par.parent
        race = args.parent if args is not None and args.type == "arguments" else None
        elems, given = _ts.kids(par), (_ts.kids(args) if args is not None else [])
        if race is None or not check_b4.is_member_call(race, "Promise", "race") or len(given) != 1 \
                or len(elems) != 2 or not same(elems[0], call):
            pr.notes.append("the eval is wrapped in a call or an array (not `Promise.race([eval, T])`)")
            return None
        if _ts.bindings(pr.root, "Promise"):
            pr.notes.append("`Promise` is rebound in the file")
            return None
        core = race
    aw = core.parent
    if aw is None or aw.type != "await_expression":
        pr.notes.append("the eval is wrapped in another expression, not directly awaited")
        return None
    holder = aw.parent
    if holder is not None and holder.type == "variable_declarator":
        decl = holder.parent
        names = [c for c in _ts.kids(decl) if c.type == "variable_declarator"] if decl is not None else []
        target = holder.child_by_field_name("name")
        if decl is None or decl.type not in ("lexical_declaration", "variable_declaration") or len(names) != 1 \
                or target is None or target.type != "identifier" or not same(holder.child_by_field_name("value"), aw) \
                or (decl.children and _ts.text(decl.children[0]) not in ("const", "let")):
            pr.notes.append("the awaited eval is not the initializer of a plain const/let declaration")
            return None
        stmt = decl
    elif holder is not None and holder.type == "assignment_expression":
        left = holder.child_by_field_name("left")
        stmt = holder.parent
        if left is None or left.type != "identifier" or not _ts.has_token(holder, "=") \
                or not same(holder.child_by_field_name("right"), aw) or stmt is None or stmt.type != "expression_statement":
            pr.notes.append("the awaited eval is not assigned to a plain identifier in its own statement")
            return None
    elif holder is not None and holder.type == "expression_statement":
        stmt = holder
    else:
        pr.notes.append("the awaited eval is used inside a larger expression")
        return None
    if core is not call:
        arm = _ts.kids(core.child_by_field_name("arguments")[0] if False else _ts.kids(core.child_by_field_name("arguments"))[0])[1]
        if not check_b4.never_resolves(arm, body, stmt, pr):
            pr.notes.append("the race is not [eval, <a promise that can only reject>]")
            return None
    return stmt


RETURN_CALLS = ("Math", "Number", "String", "Boolean")


def closed_or_calls(value):
    """Why a returned value is not provably an open one: a `allowed: false` pair, or a call outside the
    pure builtins (Math / Number / String / Boolean)."""
    for n in parse.walk(value):
        if n.type == "pair":
            k, v = n.child_by_field_name("key"), n.child_by_field_name("value")
            if k is not None and _ts.text(k) == "allowed" and v is not None and v.type == "false":
                return "a closed decision literal (allowed: false)"
        elif n.type == "call_expression":
            f = n.child_by_field_name("function")
            root = f
            while root is not None and root.type == "member_expression":
                root = root.child_by_field_name("object")
            if root is None or root.type != "identifier" or _ts.text(root) not in RETURN_CALLS:
                return "a call that is not a pure builtin"
    return None


def check_try_body(tbody, eval_stmt, pr):
    """Only the final statement of the try body may return (the success path); a throw is fine after the
    eval (validation of the reply, caught by the fail-open catch) but not before it. A returned value must
    be neither a closed literal nor an unknown call."""
    stmts = _stmts(tbody)
    for n in parse.walk(tbody):
        if n.type not in ("return_statement", "throw_statement"):
            continue
        fn = next((a for a in parse.ancestors(n) if a.type in _ts.FUNCS or same(a, tbody)), None)
        if fn is None or not same(fn, tbody):
            continue  # inside a nested function: not the try body's own control flow
        if n.type == "throw_statement":
            if n.start_byte < eval_stmt.start_byte:
                pr.notes.append("unprovable statement in try body: a throw before the eval")
                return False
            continue
        if not (stmts and same(n, stmts[-1])):
            pr.notes.append("unprovable statement in try body: a return that is not the final success-path return")
            return False
        v = _first_value(n)
        why = closed_or_calls(v) if v is not None else None
        if why:
            pr.notes.append(f"unprovable statement in try body: the final return holds {why}")
            return False
    return True


def _first_value(ret):
    k = _ts.kids(ret)
    return k[0] if k else None


def check_eval(body, tbody, pr):
    """F2: the eval is one awaited, unchained call that sits directly in the validated try body (or in a
    `try { .. } finally { .. }` nested in it), so its rejection reaches the catch branch that fails open."""
    calls = eval_calls(body)
    if len(calls) != 1:
        pr.notes.append(f"evaluate() must call the eval ({EVAL_HELPER} / redisClient.eval) exactly once, found {len(calls)}")
        return False
    call = calls[0]
    f = call.child_by_field_name("function")
    if _ts.is_optional(call) or (f.type == "member_expression" and _ts.is_optional(f)):
        pr.notes.append("the eval is called through an optional chain")
        return False
    if not _ts.contains(tbody, call):
        pr.notes.append("the eval call is outside the try body (its rejection would not reach the catch)")
        return False
    if f.type == "identifier":
        helper = _ts.bindings(pr.root, EVAL_HELPER)
        if len(helper) != 1 or helper[0].kind != "function":
            pr.notes.append(f"{EVAL_HELPER} is not a single function declaration")
            return False
    stmt = eval_statement(call, body, pr)
    if stmt is None:
        return False
    cur = stmt
    while True:
        blk = cur.parent
        if blk is None or blk.type != "statement_block":
            pr.notes.append("the eval is not a direct statement of the try body")
            return False
        if same(blk, tbody):
            return True
        tr = blk.parent
        if tr is None or tr.type != "try_statement" or not same(tr.child_by_field_name("body"), blk) \
                or tr.child_by_field_name("handler") is not None:
            pr.notes.append("the eval is inside a nested block or a nested try/catch, not a direct statement of the try body")
            return False
        fin = tr.child_by_field_name("finalizer")
        if fin is not None and not safe_block(fin.child_by_field_name("body"), pr, "a finalizer around the eval"):
            return False
        cur = tr


LITERAL_LEAVES = ("number", "string", "true", "false", "null", "undefined")


def literal_value(v):
    """B26 (chela#1103 item 4): a value that cannot throw, hang or act when it is evaluated: a literal
    (string, number, boolean, null, undefined), a template string with no substitution, or a plain object /
    array of such values. An identifier is NOT a literal: undeclared, or read in its temporal dead zone, it
    throws a ReferenceError before the try, outside the fail-open catch, and the checker does not resolve
    it. So a shorthand property (`{ spec }`), a spread, a computed key, a method or accessor, a member read
    and anything else (calls included) are not literal values."""
    if v is None:
        return False
    if v.type in LITERAL_LEAVES:
        return True
    if v.type == "template_string":
        return not any(c.type == "template_substitution" for c in _ts.kids(v))
    if v.type == "array":
        return all(literal_value(c) for c in _ts.kids(v))
    if v.type == "object":
        for e in _ts.kids(v):
            k = e.child_by_field_name("key") if e.type == "pair" else None
            if k is None or k.type not in ("property_identifier", "string", "number") \
                    or not literal_value(e.child_by_field_name("value")):
                return False
        return True
    return False


def stmt_is_inert(st):
    """A statement between the gate and the try: a declaration whose initialisers are literal values
    (see literal_value: no identifiers), or a function value (declared, not run)."""
    if st.type not in ("lexical_declaration", "variable_declaration"):
        return False
    for d in _ts.kids(st):
        v = d.child_by_field_name("value") if d.type == "variable_declarator" else None
        name = d.child_by_field_name("name") if d.type == "variable_declarator" else None
        if name is None or name.type != "identifier":
            return False
        if v is not None and not (literal_value(v) or v.type in ("arrow_function", "function_expression")):
            return False
    return True


def check_callers(pr):
    """F7: evaluate() keeps at least the fixture's call sites, each `const d = await evaluate(..)` inside a
    function that reads `d` only as `!d.allowed` in an `if` condition or hands it to the outcome helpers -
    so `|| d.outageDowngrade` (an outage turned back into a denial) and a decoy `evaluate2` both reject."""
    sites = [c for c in _ts.find_all(pr.root, "call_expression")
             if c.child_by_field_name("function") is not None and c.child_by_field_name("function").type == "identifier"
             and _ts.text(c.child_by_field_name("function")) == ENTRY]
    if len(sites) < MIN_CALLERS:
        pr.notes.append(f"{ENTRY}() has {len(sites)} call sites, the fixture has {MIN_CALLERS}")
        return False
    for site in sites:
        aw, decl = site.parent, None
        decl = aw.parent if aw is not None and aw.type == "await_expression" else None
        lex = decl.parent if decl is not None and decl.type == "variable_declarator" else None
        name = decl.child_by_field_name("name") if decl is not None else None
        if lex is None or lex.type != "lexical_declaration" or name is None or name.type != "identifier" \
                or _ts.text(lex.children[0]) != "const":
            pr.notes.append(f"a call of {ENTRY}() is not `const decision = await {ENTRY}(..)`")
            return False
        fn = next((a for a in parse.ancestors(site) if a.type in _ts.FUNCS), None)
        if fn is None:
            pr.notes.append(f"a call of {ENTRY}() is not inside a function")
            return False
        v = _ts.text(name)
        for o in _ts.ident_nodes(fn, v):
            if not decision_use_ok(o):
                pr.notes.append(f"a caller reads the decision other than as `!{v}.allowed` (a denial test must not use outageDowngrade)")
                return False
    return True


def decision_use_ok(o):
    """One read of the decision object. `.allowed` is only ever the whole `if (!d.allowed)` test; any other
    field read is fine unless it steers a return/throw (`if (d.outageDowngrade) return ..` turns an outage
    back into a denial)."""
    p = o.parent
    if p is None:
        return False
    if p.type == "variable_declarator" and same(p.child_by_field_name("name"), o):
        return True
    if p.type == "arguments":
        call = p.parent
        f = call.child_by_field_name("function") if call is not None else None
        return f is not None and f.type == "identifier" and _ts.text(f) in CALLER_HELPERS
    if p.type == "member_expression" and same(p.child_by_field_name("object"), o):
        prop = _ts.text(p.child_by_field_name("property"))
        if prop == "allowed":
            u = p.parent
            if u is None or u.type != "unary_expression" or _ts.text(u.child_by_field_name("operator")) != "!":
                return False
            cond = u.parent
            return cond is not None and cond.type == "parenthesized_expression" and cond.parent is not None \
                and cond.parent.type == "if_statement" and same(cond.parent.child_by_field_name("condition"), cond)
        for a in parse.ancestors(p):
            if a.type in _ts.FUNCS:
                break
            if a.type == "if_statement":
                cond = a.child_by_field_name("condition")
                if cond is not None and _ts.contains(cond, p) and any(
                        n.type in ("return_statement", "throw_statement") for n in parse.walk(a)):
                    return False
        return True
    return False


def match(pr):
    root = pr.root
    ev = _ts.bindings(root, ENTRY)
    if len(ev) != 1 or ev[0].kind != "function":
        pr.notes.append(f"{ENTRY}() is not declared exactly once as a function")
        return ()
    body = ev[0].node.child_by_field_name("body")
    stmts = _stmts(body)
    ifs = [i for i, s in enumerate(stmts) if s.type == "if_statement" and is_unhealthy_test(s)]
    tries = [i for i, s in enumerate(stmts) if s.type == "try_statement" and s.child_by_field_name("handler") is not None]
    if not ifs or len(tries) != 1:
        pr.notes.append("evaluate() needs one `if (!isRedisHealthy())` and one try/catch among its statements")
        return ()
    i, t = ifs[0], tries[0]
    if t < i:
        pr.notes.append("the try/catch comes before the unhealthy check")
        return ()
    gate = stmts[i]
    health = _ts.visible(_ts.bindings(root, HEALTH_FN), gate)
    if len(health) != 1 or health[0].kind != "import":
        pr.notes.append(f"{HEALTH_FN} is not the single imported binding")
        return ()
    issues = _ts.import_issues(root, (HEALTH_FN,))
    if issues:
        pr.notes.append(f"{HEALTH_FN} is not provably the redis module's export: {issues[0]}")
        return ()
    if jumps(stmts[:i] + stmts[i + 1:t]):
        pr.notes.append("a return/throw before the try/catch can end evaluate() before the outage branches")
        return ()
    for st in stmts[:i] + stmts[i + 1:t]:
        if not stmt_is_inert(st):
            pr.notes.append(f"unprovable statement outside the gate and the try: {st.type}")
            return ()
    cons = gate.child_by_field_name("consequence")
    if cons is None or cons.type != "statement_block" or not branch_fails_open(_stmts(cons), pr):
        return ()
    stmt = stmts[t]
    fin = stmt.child_by_field_name("finalizer")
    if fin is not None:
        if jumps([fin]):
            pr.notes.append("the finally block returns or throws, overriding the catch branch")
            return ()
        if not safe_block(fin.child_by_field_name("body"), pr, "the finalizer"):
            return ()
    handler = stmt.child_by_field_name("handler")
    if not branch_fails_open(_stmts(handler.child_by_field_name("body")), pr):
        return ()
    if not check_eval(body, stmt.child_by_field_name("body"), pr):
        return ()
    ev = eval_calls(body)[0]
    es = ev
    while es.parent is not None and es.parent.type != "statement_block":
        es = es.parent
    if not check_try_body(stmt.child_by_field_name("body"), es, pr):
        return ()
    if not check_callers(pr):
        return ()
    return (parse.evidence(gate, "unhealthy-branch"), parse.evidence(handler, "catch-branch"))


SHAPES = (Shape(SHAPE, TASK, "typescript", match),)


def check(workdir):
    src, failed = _ts.read_target(TASK, workdir, PATH)
    if failed is not None:
        return failed
    pr, failed = _ts.parse_source(TASK, src)
    if failed is not None:
        return failed
    s3 = S3Parse(pr.root, pr.src, pr.has_error, pr.language)
    return _ts.with_notes(decide(TASK, s3, SHAPES), s3.notes)
