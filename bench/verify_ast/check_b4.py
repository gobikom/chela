"""b4 AST checker (B24, chela#1060 part 2): the two rate limiters must report Redis-op success to the
circuit breaker, `recordSuccess()` running only on a path reached after the awaited `redisClient.eval`
returned without throwing, in BOTH limiter files (#795 invariant, fix #2091).

Side by side with bench/verify/check_b4.py (regex); nothing is wired to run.py. Rule map (old -> here):
  sanitize (comments / strings blanked)   -> the tree: a comment or a string is not a node, so the word
        `recordSuccess` or `timeout` in either is not an occurrence (row 2); a template substitution is
        code, so a `_` used in one IS an occurrence (row 6)
  func_body (declared once, top level)    -> _ts.bindings: exactly one binding of the limiter's name in
        the file, a function declaration whose scope is the program
  pre_op_exits_guarded                    -> guarded(): every return/throw before the op is inside the
        consequence (block or brace-less statement) of an `if (!isRedisHealthy())` (exactly the negated test)
  awaited_op_end / race_op_end            -> op_statement(): `[x =] await <eval>` or
        `[x =] await Promise.race([<eval>, T])` as a direct statement of a top-level try body, with
        `.finally(<function literal>)` links allowed on the race (row 1) and nothing else chained
  never_resolves / _executor_ok           -> never_resolves() / executor_ok(): T cannot resolve
  live_reports / catch_exits              -> valid_reports(): shape (a) statements after the op in the try
        body, shape (b) statements after a try whose catch ends in an unconditional return/throw
  file_ok                                 -> every `recordSuccess` identifier is the one import or the
        callee of a call that is a valid report; a `recordSuccess` that is not imported, or is rebound,
        does not count
A rule that cannot be shown on the tree rejects (never accepts), with the reason in `detail`.
"""
from dataclasses import dataclass, field

from . import _ts, parse
from .model import Reason, Shape, Verdict, decide

FILES = ("packages/api/src/middleware/rate-limiter.ts", "packages/api/src/middleware/public-rate-limiter.ts")
LIMITER_FN = {FILES[0]: "rateLimitHandler", FILES[1]: "evaluate"}
TASK = "b4"
SHAPE = "reports_success_after_op"
REPORT = "recordSuccess"
HEALTH_FN = "isRedisHealthy"
CALLBACKS = ("arrow_function", "function_expression", "function")
JUMPS = ("return_statement", "throw_statement")


@dataclass(frozen=True)
class B4Parse(parse.ParseResult):
    """Both limiter files parsed; `files` = ((path, ParseResult), ...) and `notes` what could not be shown."""
    files: tuple = ()
    notes: list = field(default_factory=list)


def same(a, b):
    return a is not None and b is not None and (a.type, a.start_byte, a.end_byte) == (b.type, b.start_byte, b.end_byte)


def _first(node):
    k = _ts.kids(node)
    return k[0] if k else None


def _stmts(block):
    return _ts.kids(block) if block is not None and block.type == "statement_block" else []


def member(node, obj, prop):
    """`obj.prop` as a plain (not optional) member expression with an identifier object."""
    if node is None or node.type != "member_expression" or _ts.is_optional(node):
        return False
    o, p = node.child_by_field_name("object"), node.child_by_field_name("property")
    return (o is not None and o.type == "identifier" and _ts.text(o) == obj
            and p is not None and _ts.text(p) == prop)


def is_member_call(node, obj, prop):
    if node is None or node.type != "call_expression" or _ts.is_optional(node):
        return False
    return member(node.child_by_field_name("function"), obj, prop)


def eval_calls(fn):
    """Every `redisClient.eval(...)` / `redisClient?.eval(...)` call inside the limiter function."""
    out = []
    for n in parse.walk(fn):
        if n.type == "call_expression":
            f = n.child_by_field_name("function")
            if f is not None and f.type == "member_expression":
                o, p = f.child_by_field_name("object"), f.child_by_field_name("property")
                if o is not None and o.type == "identifier" and _ts.text(o) == "redisClient" \
                        and p is not None and _ts.text(p) == "eval":
                    out.append(n)
    return out


def health_test(cond):
    """The condition is exactly the negated health check `!isRedisHealthy()`: no argument, a plain call, redundant
    parentheses allowed. The positive test, `||`/`&&` chains, a wrapping call and `isRedisHealthy?.()` all fail (B39)."""
    c = _ts.unparen(cond)
    if c is None or c.type != "unary_expression" or c.child_by_field_name("operator") is None \
            or _ts.text(c.child_by_field_name("operator")) != "!":
        return False
    call = _ts.unparen(c.child_by_field_name("argument"))
    if call is None or call.type != "call_expression" or _ts.is_optional(call):
        return False
    fn, args = call.child_by_field_name("function"), call.child_by_field_name("arguments")
    return (fn is not None and fn.type == "identifier" and _ts.text(fn) == HEALTH_FN
            and args is not None and not _ts.kids(args))


def guarded(fn_body, op):
    """Every return/throw before the op sits in the consequence of an `if (!isRedisHealthy())`."""
    for n in parse.walk(fn_body):
        if n.type not in JUMPS or n.start_byte >= op.start_byte:
            continue
        ok = False
        for a in parse.ancestors(n):
            if same(a, fn_body):
                break
            if a.type == "if_statement":
                cons, cond = a.child_by_field_name("consequence"), a.child_by_field_name("condition")
                # the consequence may be a block or, brace-less, the jump statement itself (B36, chela#1122)
                if cons is not None and _ts.contains(cons, n) and cond is not None and health_test(cond):
                    ok = True
                    break
        if not ok:
            return False
    return True


def executor_ok(new, first_param_text):
    """The executor never mentions its first parameter again, and no `eval` / `Function` / `arguments`."""
    mentions = sum(1 for n in _ts.ident_nodes(new, first_param_text))
    banned = [n for n in parse.walk(new)
              if n.type in ("identifier", "property_identifier") and _ts.text(n) in ("eval", "Function", "arguments")]
    return mentions == 1 and not banned


def inline_never(node, notes):
    """`new Promise<never>((_, reject) => ...)`: a promise that can only reject (or never settle)."""
    node = _ts.unparen(node)
    if node is None or node.type != "new_expression":
        return False
    ctor, args = node.child_by_field_name("constructor"), node.child_by_field_name("arguments")
    targs = node.child_by_field_name("type_arguments")
    if ctor is None or ctor.type != "identifier" or _ts.text(ctor) != "Promise" or args is None:
        return False
    if targs is not None and _ts.text(targs).replace(" ", "") != "<never>":
        return False
    ex = _ts.kids(args)
    if len(ex) != 1 or ex[0].type != "arrow_function" or _ts.has_token(ex[0], "async"):
        return False
    params = ex[0].child_by_field_name("parameters")
    ps = _ts.kids(params) if params is not None else []
    if len(ps) != 2 or any(p.type != "required_parameter" or p.child_by_field_name("type") is not None
                           or p.child_by_field_name("pattern") is None
                           or p.child_by_field_name("pattern").type != "identifier" for p in ps):
        return False
    first = _ts.text(ps[0].child_by_field_name("pattern"))
    if not first.startswith("_"):
        return False
    ok = executor_ok(node, first)
    if not ok:
        notes.append("the timeout executor mentions its `_` parameter or eval/Function/arguments")
    return ok


def never_resolves(t, fn_body, op_stmt, pr):
    t = _ts.unparen(t)
    if t is None:
        return False
    if t.type != "identifier":
        return inline_never(t, pr.notes)
    name = _ts.text(t)
    vis = _ts.visible(_ts.bindings(pr.root, name), t)
    if len(vis) != 1 or _ts.occurrences(pr.root, name) != 2:
        pr.notes.append(f"{name} is not a single binding used only in the race")
        return False
    b = vis[0]
    target = b.node.child_by_field_name("name") if b.kind == "var-decl" else None
    return (b.kind == "var-decl" and b.keyword == "const" and target is not None and target.type == "identifier"
            and _ts.contains(fn_body, b.node) and b.node.end_byte <= op_stmt.start_byte
            and inline_never(b.value, pr.notes))


def awaited_operand(stmt):
    """The expression awaited by `[const|let|var] [x[: T] =] await E;` / `x = await E;` / `await E;`."""
    node = None
    if stmt.type in ("lexical_declaration", "variable_declaration"):
        ds = [c for c in _ts.kids(stmt) if c.type == "variable_declarator"]
        if len(ds) == 1:
            n = ds[0].child_by_field_name("name")
            node = ds[0].child_by_field_name("value") if n is not None and n.type == "identifier" else None
    elif stmt.type == "expression_statement":
        e = _first(stmt)
        if e is not None and e.type == "assignment_expression":
            left = e.child_by_field_name("left")
            node = e.child_by_field_name("right") if left is not None and left.type == "identifier" \
                and _ts.has_token(e, "=") else None
        else:
            node = e
    if node is None or node.type != "await_expression":
        return None
    return _first(node)


INERT = ("identifier", "number", "string", "true", "false", "null", "undefined")


def inert_callback(cb):
    """A `.finally` callback whose body only yields a literal / identifier (or nothing): `() => undefined`,
    `function () { return undefined; }`, `() => {}`. Anything that acts (an assignment, a call) is not
    provable and is rejected, matching the regex checker."""
    body = cb.child_by_field_name("body")
    if body is None:
        return False
    if body.type != "statement_block":
        return body.type in INERT or (body.type == "unary_expression" and _ts.text(body.children[0]) == "void")
    for st in _ts.kids(body):
        if st.type != "return_statement":
            return False
        v = _first(st)
        if v is not None and v.type not in INERT:
            return False
    return True


def finally_link(node):
    """`<obj>.finally(<function literal>)` -> obj, else None. A callback cannot turn a rejection into a
    success; anything but a function literal (an identifier, a call, two arguments) is not provable.

    Assumption (documented): `.finally` ignores the callback's return value and a throw in it only rejects
    the race, so an inert body (inert_callback) cannot make the awaited eval look successful. A body that
    acts (an assignment, a call) is not inspected further: it is rejected."""
    if node is None or node.type != "call_expression" or _ts.is_optional(node):
        return None
    f, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
    if f is None or f.type != "member_expression" or _ts.is_optional(f) or args is None:
        return None
    p = f.child_by_field_name("property")
    a = _ts.kids(args)
    if p is None or _ts.text(p) != "finally" or len(a) != 1 or a[0].type not in CALLBACKS \
            or not inert_callback(a[0]):
        return None
    return f.child_by_field_name("object")


def op_statement(fn_body, op, pr):
    """The statement S holding THE eval call as an awaited, unchained, unconditional direct statement
    of a top-level try body; returns (S, try_statement) or None."""
    s = op
    while s.parent is not None and s.parent.type != "statement_block":
        s = s.parent
    block = s.parent
    if block is None or block.parent is None or block.parent.type != "try_statement" \
            or not same(block.parent.child_by_field_name("body"), block) or not same(block.parent.parent, fn_body):
        pr.notes.append("the eval is not a direct statement of a top-level try body")
        return None
    operand = awaited_operand(s)
    if operand is None:
        pr.notes.append("the eval is not the operand of a plain `await` statement")
        return None
    core, links = operand, 0
    while True:
        inner = finally_link(core)
        if inner is None:
            break
        core, links = inner, links + 1
    if same(core, op) and not links:
        return s, block.parent
    if not is_member_call(core, "Promise", "race"):
        callee = core.child_by_field_name("function") if core.type == "call_expression" else None
        if (core.type == "call_expression" and _ts.is_optional(core)) or (callee is not None and callee.type == "member_expression" and _ts.is_optional(callee)):
            pr.notes.append("the race is called through an optional chain (`Promise?.race`)")
        else:
            pr.notes.append("the awaited expression is not the eval or a Promise.race around it")
        return None
    if _ts.bindings(pr.root, "Promise"):
        pr.notes.append("`Promise` is rebound in the file")
        return None
    args = _ts.kids(core.child_by_field_name("arguments"))
    arr = args[0] if len(args) == 1 else None
    elems = _ts.kids(arr) if arr is not None and arr.type == "array" else []
    if len(elems) != 2 or not same(elems[0], op) or not never_resolves(elems[1], fn_body, s, pr):
        pr.notes.append("the race is not [eval, <a promise that can only reject>]")
        return None
    return s, block.parent


def report_stmt(st):
    """`recordSuccess(...)` as an expression statement of its own."""
    e = _first(st) if st.type == "expression_statement" else None
    if e is None or e.type != "call_expression" or _ts.is_optional(e):
        return None
    f = e.child_by_field_name("function")
    return e if f is not None and f.type == "identifier" and _ts.text(f) == REPORT else None


def live_reports(stmts):
    """Report statements before the first top-level return/throw (code after one is dead)."""
    out = []
    for st in stmts:
        if st.type in JUMPS:
            break
        r = report_stmt(st)
        if r is not None:
            out.append(r)
    return out


def catch_exits(handler):
    s = _stmts(handler.child_by_field_name("body"))
    return bool(s) and s[-1].type in JUMPS


def valid_reports(fn, pr):
    body = fn.child_by_field_name("body")
    ops = eval_calls(body)
    if len(ops) != 1:
        pr.notes.append("not exactly one eval call")
        return []
    if _ts.is_optional(ops[0]) or _ts.is_optional(ops[0].child_by_field_name("function")):
        pr.notes.append("the eval is called through an optional chain (`redisClient?.eval`, `eval?.()`)")
        return []
    if not guarded(body, ops[0]):
        pr.notes.append("an unguarded return/throw before the eval (or the guard is not exactly `!isRedisHealthy()`)")
        return []
    found = op_statement(body, ops[0], pr)
    if found is None:
        return []
    s, t = found
    tstmts = _stmts(t.child_by_field_name("body"))
    out = live_reports(tstmts[tstmts.index(next(x for x in tstmts if same(x, s))) + 1:])  # shape (a)
    handler = t.child_by_field_name("handler")
    if handler is not None and catch_exits(handler):
        fstmts = _stmts(body)
        out += live_reports(fstmts[fstmts.index(next(x for x in fstmts if same(x, t))) + 1:])  # shape (b)
    return out


def file_reports(pr, path):
    """The valid recordSuccess() calls of one limiter file, or None when the file does not qualify."""
    root, name = pr.root, LIMITER_FN[path]
    fns = _ts.bindings(root, name)
    if len(fns) != 1 or fns[0].kind != "function" or fns[0].scope.type != "program":
        pr.notes.append(f"{path}: {name}() is not declared exactly once at the top level")
        return None
    refs = list(_ts.ident_nodes(root, REPORT))
    imports = [b for b in _ts.bindings(root, REPORT)]
    if len(imports) != 1 or imports[0].kind != "import":
        pr.notes.append(f"{path}: {REPORT} is not bound exactly once, by an import")
        return None
    names = (REPORT, "redisClient", HEALTH_FN)
    issues = _ts.import_issues(root, names)
    if issues:
        pr.notes.append(f"{path}: {issues[0]}")
        return None
    for nm in ("redisClient", HEALTH_FN):
        bs = _ts.bindings(root, nm)
        if len(bs) != 1 or bs[0].kind != "import":
            pr.notes.append(f"{path}: {nm} is not bound exactly once, by an import (a local stub or a redeclaration)")
            return None
    for n in parse.walk(root):
        if (n.type == "property_identifier" and _ts.text(n) == REPORT) or \
                (n.type == "string_fragment" and _ts.text(n) == REPORT):
            if n.parent is not None and n.parent.type in ("import_specifier", "export_specifier"):
                continue
            pr.notes.append(f"{path}: {REPORT} reached through a property or a string key")
            return None
    calls = []
    for n in refs:
        par = n.parent
        if par.type == "import_specifier":
            continue
        if par.type == "call_expression" and same(par.child_by_field_name("function"), n):
            if _ts.is_optional(par):
                pr.notes.append(f"{path}: {REPORT} is called through an optional chain")
                return None
            calls.append(par)
        else:
            pr.notes.append(f"{path}: {REPORT} is used other than as a direct call")
            return None
    if not calls:
        pr.notes.append(f"{path}: no {REPORT}() call")
        return None
    valid = valid_reports(fns[0].node, pr)
    if not all(any(same(c, v) for v in valid) for c in calls):
        pr.notes.append(f"{path}: a {REPORT}() call is not provably on the success path of the awaited eval")
        return None
    return calls


def match(pr):
    ev = []
    for path, fpr in pr.files:
        sub = B4Parse(fpr.root, fpr.src, fpr.has_error, fpr.language, notes=pr.notes)
        calls = file_reports(sub, path)
        if calls is None:
            return ()
        ev += [parse.evidence(c, f"{REPORT}@{path}") for c in calls]
    return tuple(ev)


SHAPES = (Shape(SHAPE, TASK, "typescript", match),)


def check(workdir):
    parsed = []
    for rel in FILES:
        src, failed = _ts.read_target(TASK, workdir, rel)
        if failed is not None:
            return failed
        pr, failed = _ts.parse_source(TASK, src)
        if failed is not None:
            return failed
        if pr.has_error:
            return Verdict(TASK, False, Reason.REJECT_PARSE_ERROR, detail=f"{rel}: tree has ERROR or MISSING nodes")
        parsed.append((rel, pr))
    first = parsed[0][1]
    b4 = B4Parse(first.root, first.src, False, first.language, files=tuple(parsed))
    return _ts.with_notes(decide(TASK, b4, SHAPES), b4.notes)
