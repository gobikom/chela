"""f1 AST checker (B22, chela#1060): on a smoke-login 401 the composite action must dispatch
`gh workflow run reset-smoke-account` and then retry the login for real.

Side by side with bench/verify/check_f1.py (regex); run.py grades f1 with this one (AST_TASKS, B41). Each rule of the
regex checker is written as a query on the bash tree-sitter tree. Rule map (old -> here):
  is_command / heredoc_spans / bash_sanitize   -> only `command` nodes count: text in a comment,
        string, heredoc_body or `echo` argument is never a command node
  is_401_gate                                  -> gate_var(): the if condition is exactly one
        test_command `[ "$VAR" = "401" ]` (`==`, `-eq`, `[[ ]]`, either operand order)
  last_assignment_is_login / has_real_login    -> last_write_is_login() / real_login_cmd()
  effective_positions (helper, 3 levels)       -> effective_positions()
  directly_in_branch / precondition_only       -> directly_in_branch() / precondition_only()
  no_early_exit                                -> early_exit_ok()
  gh_trigger_clean                             -> classify_dispatch() + chain_problem()
A rule that cannot be shown on the tree rejects (never accepts). Evidence lines are relative to
the `run` scalar of one step, not to the YAML file (see model.Evidence).

ACCEPT needs five proofs from the tree (B22 review round 1): (a) the status variable is set by a real
login on every path to the gate, (b) the gate branch reaches the dispatch, (c) the dispatch targets
the reset workflow, (d) a retry login runs after the dispatch on that same path, (e) the step that
holds the script runs as bash. What the checker cannot prove is REJECT_UNPROVABLE, with a detail.
"""
import re
from dataclasses import dataclass
from typing import Optional

from . import _deps, _ts, parse
from .model import Evidence, Forbidden, Reason, Shape, Verdict, decide

ACTION = ".github/actions/smoke-test-api/action.yml"
TASK = "f1"
LOGIN_ENDPOINT = "api/auth/login"
MAX_HELPER_DEPTH = 3  # same as the regex checker (chela#766)
CONSTANTS = ("true", "false", ":")
NON_ARG = ("command_name", "variable_assignment", "file_redirect", "heredoc_redirect",
           "herestring_redirect", "comment")
LOOP_TYPES = ("for_statement", "c_style_for_statement", "while_statement")
LOOPS = LOOP_TYPES + ("case_statement",)
EXITS = ("return", "exit", "break", "continue", "exec")
RESET_TARGET = re.compile(r"reset-smoke-account(?:\.ya?ml)?")
EXPANSION = re.compile(r'"?\$\{?([A-Za-z_]\w*)\}?"?')
INPUT_EXPR = re.compile(r"\$\{\{\s*inputs\.([A-Za-z_][\w-]*)\s*\}\}")
REPO_EXPR = re.compile(r"\$\{\{\s*github\.repository\s*\}\}")
REPO_VAR = "GH_REPO"
TRUE_IF = re.compile(r"(?:\$\{\{\s*)?(?:always\(\)|success\(\)|true)(?:\s*\}\})?")


@dataclass(frozen=True)
class F1Parse(parse.ParseResult):
    """A bash parse plus what the masking hid: `exprs` = ((start, end, original text), ...) of every
    `${{ }}` expression, and `inputs` = {input name: default} of the action (None if unknown), `env` = the step's `env:`."""
    exprs: tuple = ()
    inputs: Optional[dict] = None
    env: Optional[dict] = None  # the step's own `env:` (B41 round 1)


@dataclass(frozen=True)
class Fail:
    """Why a dispatch position could not be proven. NO_SHAPE = plain "shape not present"."""
    reason: Reason
    detail: str
    evidence: tuple = ()


U_ = Reason.REJECT_UNPROVABLE


def ev(node, kind=None):
    return parse.evidence(node, kind)


def contains(outer, inner):
    return outer.start_byte <= inner.start_byte and inner.end_byte <= outer.end_byte


def commands(root):
    return [n for n in parse.walk(root) if n.type == "command"]


def command_word(cmd):
    """The literal command name, or None (dynamic names are not provable)."""
    nm = next((c for c in cmd.children if c.type == "command_name"), None)
    if nm is None or len(nm.children) != 1:
        return None
    c = nm.children[0]
    t = parse.text(c)
    if c.type == "word":
        return t
    if c.type == "raw_string":
        return t[1:-1]
    if c.type == "string" and all(k.type in ('"', "string_content") for k in c.children):
        return t[1:-1]  # a call written "name" still runs the function
    return None


def command_args(cmd):
    return [c for c in cmd.children if c.is_named and c.type not in NON_ARG]


def enclosing_function(node):
    return next((a for a in parse.ancestors(node) if a.type == "function_definition"), None)


def function_name(fn):
    nm = fn.child_by_field_name("name")
    return parse.text(nm) if nm is not None else None


def if_parts(node):
    """(condition nodes, then-branch nodes) of an if_statement; elif/else are excluded."""
    cond, body, state = [], [], "pre"
    for c in node.children:
        if state == "pre":
            state = "cond" if c.type == "if" else state
        elif state == "cond":
            if c.type == "then":
                state = "body"
            elif c.is_named and c.type != "comment":
                cond.append(c)
        elif state == "body":
            if c.type in ("elif_clause", "else_clause", "fi"):
                state = "tail"
            elif c.is_named and c.type != "comment":
                body.append(c)
    return cond, body


def in_condition(node, if_node):
    return any(contains(c, node) for c in if_parts(if_node)[0])


# ---- login recognition ---------------------------------------------------------------

def real_login_cmd(cmd, helpers):
    """A real login: a `curl` command that names the login endpoint, or a call of a defined
    helper function that is itself one (old: curl on sanitized text + endpoint on original)."""
    w = command_word(cmd)
    if w == "curl":
        return LOGIN_ENDPOINT in parse.text(cmd)
    return w in helpers


def login_helpers(root):
    """Functions whose output is the login's: the body ends in ONE `curl` command naming the login
    endpoint, and the statements before it print nothing (plain assignments, `local x`). A helper that
    does anything else (`curl …; echo 401`, `echo 401; …`) cannot be shown to return the login status."""
    out = set()
    for fn in (n for n in parse.walk(root) if n.type == "function_definition"):
        body = fn.child_by_field_name("body")
        stmts = [c for c in body.named_children if c.type != "comment"] if body is not None else []
        if (body is not None and body.type == "compound_statement" and stmts
                and all(c.type in ("variable_assignment", "declaration_command") for c in stmts[:-1])
                and stmts[-1].type == "command" and command_word(stmts[-1]) == "curl"
                and LOGIN_ENDPOINT in parse.text(stmts[-1])):
            out.add(function_name(fn))
    return out


def value_is_real_login(assign, helpers):
    """VAR=$(login) or VAR="$(login)": the substitution holds ONE command that is a login, or a
    pipeline whose LAST stage is one (`$(curl …login; echo 401)` forges the status)."""
    kids = [c for c in assign.children if c.type not in ("variable_name", "=", "+=")]
    if len(kids) != 1:
        return False
    v = kids[0]
    if v.type == "string":
        inner = [c for c in v.children if c.type not in ('"',)]
        if len(inner) != 1:
            return False
        v = inner[0]
    if v.type != "command_substitution":
        return False
    stmts = [c for c in v.named_children if c.type != "comment"]
    if len(stmts) != 1:
        return False
    st = stmts[0]
    if st.type == "pipeline":
        parts = [c for c in st.named_children if c.type != "comment"]
        st = parts[-1] if parts else st
    return st.type == "command" and real_login_cmd(st, helpers)


CLAUSES = ("elif_clause", "else_clause")


def child_containing(parent, node):
    return next(c for c in parent.children if contains(c, node))


def var_mentions(pr, var, lo, hi):
    """Every occurrence of the name `var` in [lo, hi) that is not a plain read (`$VAR`, `${VAR}`) and
    not inside a comment: any other form could write it (list-based, never a guess)."""
    ok = [(n.start_byte, n.end_byte) for n in parse.walk(pr.root)
          if n.end_byte > lo and n.start_byte < hi
          and (n.type == "comment" or (n.type in ("simple_expansion", "expansion")
                                       and parse.text(n) in ("$" + var, "${" + var + "}")))]
    pat = re.compile(rb"(?<![A-Za-z0-9_])" + re.escape(var.encode()) + rb"(?![A-Za-z0-9_])")
    return [m.start() for m in pat.finditer(pr.src, lo, hi)
            if not any(a <= m.start() and m.end() <= b for a, b in ok)]


def status_provenance(pr, var, gate, helpers):
    """None if the status is proven to come from a real login, else a Fail. The last assignment of
    VAR before the gate (outside any function) must be `VAR=$(login)`, a direct statement on the gate's
    own ancestor chain (not in a conditional, loop, subshell, function or command prefix); nothing
    between it and the gate may name VAR other than as a plain read (old: last_assignment_is_login)."""
    root = pr.root
    writes = [n for n in parse.walk(root)
              if n.type == "variable_assignment" and n.end_byte <= gate.start_byte
              and any(c.type == "variable_name" and parse.text(c) == var for c in n.children)
              and enclosing_function(n) is None]
    if not writes:
        return Fail(U_, f"no assignment of {var} before the 401 gate", (ev(gate),))
    last = max(writes, key=lambda n: n.start_byte)
    if any(parse.text(c) == "+=" for c in last.children) or not value_is_real_login(last, helpers):
        return Fail(U_, f"the last write of {var} before the gate is not a real login", (ev(last),))
    par = last.parent
    chain = list(parse.ancestors(gate))
    if par is None or not any(a == par for a in chain):
        return Fail(U_, f"the login write of {var} is not a direct statement on the gate's path "
                    "(inside a conditional, loop, subshell, function or command prefix)", (ev(last),))
    for a in chain:
        if a == par:
            break
        if a.type not in ("if_statement",) + CLAUSES:
            return Fail(U_, f"the gate sits inside a {a.type} below the login write", (ev(a, a.type),))
    ca, cg = child_containing(par, last), child_containing(par, gate)
    if par.type == "if_statement" and cg.type in CLAUSES and ca != cg and not in_condition(last, par):
        return Fail(U_, "the login write and the gate are in different branches", (ev(last),))
    lo, hi = last.end_byte, gate.start_byte
    bad = var_mentions(pr, var, lo, hi)
    if bad:
        return Fail(U_, f"{var} is written or named other than as a plain read between the login and "
                    f"the gate (byte {bad[0]})", (ev(last), ev(gate)))
    funcs = {function_name(f): f for f in parse.walk(root) if f.type == "function_definition"}
    for c in commands(root):
        if not (lo <= c.start_byte < hi):
            continue
        w = command_word(c)
        if w in ("eval", "source", "."):
            return Fail(U_, f"`{w}` between the login and the gate could write {var}", (ev(c),))
        if w in funcs and var_mentions(pr, var, funcs[w].start_byte, funcs[w].end_byte):
            return Fail(U_, f"function {w} called between the login and the gate names {var}", (ev(c),))
    return None


# ---- the 401 gate ----------------------------------------------------------------------

def var_name(node):
    if node.type in ("simple_expansion", "expansion", "string"):
        m = re.fullmatch(r'"?\$\{?([A-Za-z_]\w*)\}?"?', parse.text(node))
        return m.group(1) if m else None
    return None


def is_401(node):
    return node.type in ("word", "number", "string", "raw_string") and parse.text(node) in ('"401"', "'401'", "401")


def gate_var(cond):
    """Exactly one test_command `[ "$VAR" = "401" ]` (`==` / `-eq`, `[[ ]]`, either operand
    order) and nothing else before `then` (`[ ... ] || true`, `[ ... ]; true` do not count)."""
    if len(cond) != 1 or cond[0].type != "test_command":
        return None
    inner = cond[0].named_children
    if len(inner) != 1 or inner[0].type != "binary_expression":
        return None
    kids = inner[0].children
    if len(kids) != 3 or parse.text(kids[1]) not in ("=", "==", "-eq"):
        return None
    for a, b in ((kids[0], kids[2]), (kids[2], kids[0])):
        v = var_name(a)
        if v and is_401(b):
            return v
    return None


# ---- statement-form rules ----------------------------------------------------------------

def is_constant(node):
    return node.type == "command" and command_word(node) in CONSTANTS


def precond_leaf(n):
    """`[ -z|-n "..." ]` or `command -v gh [>/dev/null 2>&1]`, optionally negated."""
    if n.type == "negated_command":
        n = n.named_children[0] if n.named_children else n
    if n.type == "test_command":
        inner = n.named_children
        return (len(inner) == 1 and inner[0].type == "unary_expression"
                and parse.text(inner[0].children[0]) in ("-z", "-n"))
    if n.type == "redirected_statement" and n.named_children:
        if not all(c.type == "file_redirect" for c in n.named_children[1:]):
            return False
        n = n.named_children[0]
    if n.type == "command" and command_word(n) == "command":
        return [parse.text(a) for a in command_args(n)] == ["-v", "gh"]
    return False


def precondition_only(cond):
    """An if-condition that only checks the reset's preconditions (token set, gh installed),
    joined by `||` / `&&`: how a correct fix degrades when it cannot dispatch."""
    if len(cond) != 1:
        return False

    def ok(n):
        if n.type == "list":
            return all(ok(c) for c in n.children if c.is_named)
        return precond_leaf(n)
    return ok(cond[0])


def chain_problem(node):
    """None if `node` is a provable statement (or the tested command of an if/elif condition).
    Otherwise (Reason, evidence, detail): preceded in a `&&` / `||` chain by a constant
    (`false && gh`, `true || gh`: the trigger may never run) -> REJECT_CONSTANT_CHAIN; by any
    other operand, or inside a command substitution -> REJECT_FORBIDDEN, except `[ -z|-n ]`
    precondition tests in an if/elif condition (old: gh_trigger_clean). A pipeline, redirect, subshell or
    group around the command is climbed through (B41); `|| true` after it and a trailing `&` are forbidden."""
    cur = node
    while cur.parent is not None:
        p = cur.parent
        if p.type in ("negated_command", "redirected_statement", "subshell") or (
                p.type == "compound_statement" and p.parent is not None and p.parent.type != "function_definition"):
            cur = p
        elif p.type == "pipeline":  # `echo x | gh ...`: a stage of a pipeline is judged where the pipeline sits
            cur = p
        elif p.type == "list":
            left = p.children[0]
            if left == cur:
                if (p.children[1].type == "||" and any(is_constant(c) for c in parse.walk(p.children[2]))
                        and not any(a.type == "if_statement" and in_condition(p, a) for a in parse.ancestors(p))):
                    return Reason.REJECT_FORBIDDEN, (ev(p, "list"),), "failure of the command is ignored (`|| true`)"
                cur = p
                continue
            if any(is_constant(c) for c in parse.walk(left)):
                return Reason.REJECT_CONSTANT_CHAIN, (ev(p, "list"),), "constant operand ahead of the command in an &&/|| chain"
            cond_if = next((a for a in parse.ancestors(p) if a.type == "if_statement"), None)
            ops = [left]
            leaves = []
            while ops:
                o = ops.pop()
                if o.type == "list":
                    ops.extend(c for c in o.children if c.is_named)
                else:
                    leaves.append(o)
            if (cond_if is not None and in_condition(p, cond_if)
                    and all(l.type in ("test_command", "negated_command") and precond_leaf(l) for l in leaves)):
                cur = p
                continue
            return Reason.REJECT_FORBIDDEN, (ev(p, "list"),), "command follows another operand in an &&/|| chain"
        elif p.type in ("command_substitution", "process_substitution"):
            return Reason.REJECT_FORBIDDEN, (ev(p, p.type),), "command runs inside a substitution"
        else:
            break
    nxt = cur.next_sibling
    if nxt is not None and nxt.type == "&":
        return Reason.REJECT_FORBIDDEN, (ev(cur),), "command runs in the background (its failure is never seen)"
    return None


def guarded_by_list(c):
    """`c` (or the `{ …; }` group holding it) is the right operand of an &&/|| list whose left side has
    no constant: `[ -z "$X" ] || exit 1` guards the exit, `true && exit 1` does not."""
    for a in [c, *parse.ancestors(c)]:
        par = a.parent
        if par is not None and par.type == "list" and par.children[0] != a and (a == c or a.type == "compound_statement"):
            if not any(is_constant(x) for x in parse.walk(par.children[0])):
                return True
    return False


def fails_dispatch_branch(c, after):
    """`c` sits in the branch of an if that only runs when the dispatch `after` (in its condition)
    FAILED: `if ! gh …; then exit 1; fi` or the else of `if gh …; then … else exit 1; fi`."""
    for a in parse.ancestors(c):
        if a.type == "if_statement" and in_condition(after, a):
            neg = if_parts(a)[0][0].type == "negated_command"
            side = clause_of(a, c)
            if (side == "then" and neg) or (not isinstance(side, str) and side.type == "else_clause" and not neg):
                return True
    return False


def early_exit_ok(root, lo, hi, after=None):
    """Every return / exit / break / continue / exec that starts in [lo, hi) is harmless: `return|exit
    <nonzero>` inside an if block that closes before hi (its condition no constant) or guarded by an
    &&/|| operand; `break`/`continue` (level 1) only inside a loop that lies wholly in the range; `exec`
    never (old: no_early_exit; B22 review: break/continue/exec skip what follows too)."""
    for c in commands(root):
        w = command_word(c)
        if w not in EXITS or not (lo <= c.start_byte < hi):
            continue
        args = command_args(c)
        if w == "exec":
            return False
        if w in ("break", "continue"):
            if args and parse.text(args[0]) != "1":
                return False
            if not any(a.type in LOOP_TYPES and a.start_byte >= lo and a.end_byte <= hi for a in parse.ancestors(c)):
                return False
            continue
        if not (args and args[0].type == "number" and re.fullmatch(r"[1-9]\d*", parse.text(args[0]))):
            return False
        closed_if = any(a.type == "if_statement" and a.start_byte >= lo and a.end_byte <= hi
                        and not any(is_constant(x) for cn in if_parts(a)[0] for x in parse.walk(cn))
                        for a in parse.ancestors(c))
        if not (closed_if or guarded_by_list(c) or (after is not None and fails_dispatch_branch(c, after))):
            return False
    return True


def directly_in_branch(gate, p):
    """Nothing between the gate's then-branch and p may skip p: an if on the way must hold p in
    its condition or be a precondition check; no loop or case (old: directly_in_branch)."""
    for a in parse.ancestors(p):
        if a == gate:
            return True
        if a.type in LOOPS:
            return False
        if a.type == "if_statement" and not in_condition(p, a) and not precondition_only(if_parts(a)[0]):
            return False
    return True


# ---- dispatches and where they run -----------------------------------------------------------

@dataclass(frozen=True)
class Dispatch:
    node: object
    wrapper_ok: bool
    detail: str = ""


def masked_expr(pr, node):
    """The original `${{ … }}` text if `node` is a string that is exactly one masked expression. A bare
    (unquoted) expression is never trusted (B41 round 1): the runner pastes its value into the script,
    so it is shell-injectable."""
    if node.type != "string":
        return None
    lo, hi = node.start_byte + 1, node.end_byte - 1
    return next((t for a, b, t in pr.exprs if (a, b) == (lo, hi)), None)


def plain_literal(n):
    """The text of a word / 'raw' / "plain" string with no expansion in it, else None."""
    t = parse.text(n)
    if n.type == "word":
        return t
    if n.type == "raw_string" or (n.type == "string" and all(k.type in ('"', "string_content") for k in n.children)):
        return t[1:-1]
    return None


def write_sites(pr, var):
    """(assignments of VAR, other places that write or name it): every occurrence of the name that is not
    a plain read, split into the `variable_name` of a variable_assignment and anything else (read, for,
    printf -v, a string that names it): anything else is unprovable."""
    stray = set(var_mentions(pr, var, 0, len(pr.src)))
    assigns = [a for a in parse.walk(pr.root) if a.type == "variable_assignment"
               and any(c.type == "variable_name" and parse.text(c) == var and c.start_byte in stray for c in a.children)]
    named = {c.start_byte for a in assigns for c in a.children if c.type == "variable_name"}
    return assigns, sorted(stray - named)


def env_value_ok(pr, var, kind):
    """The step's own `env:` value of VAR (set by the action, so the caller cannot change it)."""
    val = (pr.env or {}).get(var)
    if not isinstance(val, str):
        return False
    if kind == "repo":
        return REPO_EXPR.fullmatch(val) is not None
    m = INPUT_EXPR.fullmatch(val)
    default = (pr.inputs or {}).get(m.group(1)) if m else val
    return isinstance(default, str) and RESET_TARGET.fullmatch(default) is not None


def straight_problem(a, t):
    """None if the assignment `a` is a plain statement that runs before `t` whenever `t` runs: in the same
    function (or at the top level before it), not in a loop, list, subshell or an if that `t` is not in."""
    fn, afn = enclosing_function(t), enclosing_function(a)
    if not (afn == fn or (afn is None and fn is not None and a.end_byte <= fn.start_byte)) or a.end_byte > t.start_byte:
        return "is not assigned in the dispatch's own scope before it"
    for anc in parse.ancestors(a):
        if anc.type in ("function_definition", "program"):
            break
        if anc.type in ("declaration_command", "compound_statement") + CLAUSES:
            continue
        if anc.type == "if_statement" and contains(anc, t) and clause_of(anc, a) != "cond" and clause_of(anc, a) == clause_of(anc, t):
            continue
        return f"is assigned inside a {anc.type} (it may not run)"
    return None


def value_problem(pr, v, kind, t, depth=0):
    """None if the value node `v` provably holds the reset workflow (kind "target") or this repository
    ("repo") where the dispatch `t` reads it, else why not. A literal, a quoted `${{ }}` expression (a
    declared input default / github.repository), or `$VAR`: VAR then has ONE plain assignment in the whole
    script (see straight_problem) whose value passes in turn, or none and the step's `env:` sets it."""
    txt = parse.text(v)
    what = "the reset-smoke-account workflow" if kind == "target" else "this repository"
    bad = f"dispatch {kind} {txt!r} is not {what}"
    expr = masked_expr(pr, v)  # first: a masked expression reads as a plain string of underscores
    if expr is not None:
        if kind == "repo":
            return None if REPO_EXPR.fullmatch(expr) else bad
        m = INPUT_EXPR.fullmatch(expr)
        default = (pr.inputs or {}).get(m.group(1)) if m else None
        return None if isinstance(default, str) and RESET_TARGET.fullmatch(default) else bad
    lit = plain_literal(v)
    if lit is not None:
        return None if kind == "target" and RESET_TARGET.fullmatch(lit) else bad
    m = EXPANSION.fullmatch(txt) if v.type in ("simple_expansion", "expansion", "string") else None
    if m is None or depth >= 3:
        return bad
    var = m.group(1)
    assigns, rest = write_sites(pr, var)
    if rest or len(assigns) > 1:
        return f"{var} is written or named other than as one plain assignment (it holds the dispatch {kind})"
    if not assigns:
        known = var == "GITHUB_REPOSITORY" or (kind == "repo" and var == REPO_VAR)
        return None if known or env_value_ok(pr, var, kind) else f"{var} is not set to {what} by the script or the step's env"
    a = assigns[0]
    val = [c for c in a.children if c.type not in ("variable_name", "=", "+=")]
    if len(val) != 1 or any(c.type == "+=" for c in a.children):
        return f"{var} is assigned something this checker cannot read"
    why = straight_problem(a, t)
    if why:
        return f"{var} {why}"
    return value_problem(pr, val[0], kind, t, depth + 1) and f"{var} is assigned something other than {what}"


def target_problem(pr, t):
    """None if `t` provably names the reset workflow (see value_problem); a bare `${{ }}` expression is
    shell-injectable and its value the caller's: never."""
    if t.type == "word" and any(a < t.end_byte and t.start_byte < b for a, b, _ in pr.exprs):
        return "dispatch target is an unquoted ${{ }} expression (shell-injectable, its value is the caller's)"
    return value_problem(pr, t, "target", t)


def args_problem(pr, rest):
    """Only `--ref X`, `-f|-F|--field|--raw-field k=v` and `--repo|-R <expansion>` may follow the target:
    anything else (`--help`, a literal other repo, an unknown flag) changes what runs."""
    i = 0
    while i < len(rest):
        flag = parse.text(rest[i]) if rest[i].type == "word" else None
        val = rest[i + 1] if i + 1 < len(rest) else None
        plain = val is not None and not (val.type == "word" and parse.text(val).startswith("-"))
        if flag in ("--ref", "-f", "-F", "--field", "--raw-field") and plain:
            i += 2
        elif flag in ("--repo", "-R") and val is not None and value_problem(pr, val, "repo", val) is None:
            i += 2
        else:
            return f"unexpected argument {parse.text(rest[i])!r} after the dispatch target"
    return None


def classify_dispatch(pr, cmd):
    """Every `gh workflow run …`, bare, `[GH_*=v] gh`, `env [GH_*=v] gh` or `command gh` (not `env PATH=…
    gh`, `env command gh`, `command -v gh`, `echo gh …`). A dispatch whose target or arguments are not the
    provable reset call is still a Dispatch, carrying the reason it is not clean."""
    name, args = command_word(cmd), command_args(cmd)
    pre = [parse.text(c) for c in cmd.children if c.type == "variable_assignment"]
    gh_assign = lambda s: (re.fullmatch(r'GH_REPO="?\$\{?(?:GH_REPO|GITHUB_REPOSITORY)\}?"?', s) is not None
                           if s.startswith("GH_REPO=") else re.match(r"(?:GH|GITHUB)_\w*=", s) is not None
                           and not s.startswith("GH_HOST="))
    ok, detail = all(gh_assign(a) for a in pre), "assignment prefix other than GH_*/GITHUB_*"
    if name == "gh":
        rest = args
    elif name == "env":
        i = 0
        while i < len(args) and re.match(r"[A-Za-z_]\w*=", parse.text(args[i])):
            if not gh_assign(parse.text(args[i])):
                ok, detail = False, "env rewrites a variable other than GH_*/GITHUB_*"
            i += 1
        if i >= len(args) or parse.text(args[i]) != "gh":
            return None
        rest = args[i + 1:]
    elif name == "command":
        if pre or not args or parse.text(args[0]) != "gh":
            return None
        rest = args[1:]
    else:
        return None
    if len(rest) < 3 or parse.text(rest[0]) != "workflow" or parse.text(rest[1]) != "run":
        return None
    if ok:
        detail = target_problem(pr, rest[2]) or args_problem(pr, rest[3:])
        ok = detail is None
    return Dispatch(cmd, ok, detail or "")


def effective_positions(node, root, limit, depth=0):
    """Where a command actually runs: itself outside a function; inside function F, every call
    of F (command position, outside F's own definition), resolved again, up to 3 levels. Past the
    limit the position is unknown: the node is appended to `limit` (the caller must reject)."""
    fn = enclosing_function(node)
    if fn is None:
        return [node]
    if depth >= MAX_HELPER_DEPTH:
        limit.append(node)
        return []
    name = function_name(fn)
    out = []
    for c in commands(root):
        if command_word(c) == name and not contains(fn, c):
            out.extend(effective_positions(c, root, limit, depth + 1))
    return out


# ---- the retry login ------------------------------------------------------------------------------

PASS_THROUGH = ("command_substitution", "string", "variable_assignment", "command")


def clause_of(if_node, node):
    """'cond', 'then', or the elif/else clause node that holds `node`."""
    c = child_containing(if_node, node)
    if c.type in CLAUSES:
        return c
    return "cond" if in_condition(node, if_node) else "then"


def _unwrap(n):
    if n is not None and n.type == "redirected_statement" and n.named_children \
            and all(c.type == "file_redirect" for c in n.named_children[1:]):
        return n.named_children[0]
    return n


def cond_gate_ok(pr, if_node, cond, side, p):
    """May a retry sit below this nested if? The condition must be exactly the un-negated dispatch (the
    retry then runs only when it SUCCEEDED, so it must be in the then-branch), or a single un-negated
    `gh …`/`timeout … gh …` command (then side), or a precondition check that holds the dispatch
    (either side, same side as it) or, when it does not, with the retry on its else side (the check
    passed). A negated condition or an &&/|| chain is never provable here."""
    n = _unwrap(cond[0]) if len(cond) == 1 else None
    holds = any(contains(c, p) for c in cond)
    if holds:
        if precondition_only(cond):
            return not any(x.type == "negated_command" for c in cond for x in parse.walk(c))
        return side == "then" and n is not None and n == p
    if precondition_only(cond):
        return side == "else" and not any(x.type == "negated_command" for c in cond for x in parse.walk(c))
    if side != "then" or n is None or n.type != "command":
        return False
    w = command_word(n)
    return w == "gh" or (w == "timeout" and any(parse.text(a) == "gh" for a in command_args(n)))


def retry_problem(pr, gate, body, p, r):
    """None if the login command `r` provably runs after `p` on the dispatch path, else why not. `r`
    must be a direct statement of the gate's then-branch, or sit below only: a command substitution /
    assignment, an `if` whose condition is a precondition check or the dispatch itself (or a `gh`/`timeout`
    command) with `p` on the same side, or a `for` over a literal word list. No `&&`/`||` chain, subshell,
    function definition, other loop or case (those can skip it)."""
    node = r
    while node.parent is not None and node.parent != gate:
        par = node.parent
        if par.type in PASS_THROUGH or par.type in CLAUSES:
            pass
        elif par.type == "pipeline":
            if [c for c in par.named_children if c.type != "comment"][-1] != node:
                return "retry login is not the last stage of a pipeline"
        elif par.type == "if_statement":
            side = clause_of(par, node)
            if side == "cond":
                return "retry login sits in an if condition"
            if not isinstance(side, str) and side.type == "elif_clause":
                return "retry login sits in an elif branch"
            cond = if_parts(par)[0]
            sd = "then" if side == "then" else "else"
            if not cond_gate_ok(pr, par, cond, sd, p):
                return "retry login sits in a branch that may not run (condition is not a precondition or the dispatch)"
            if contains(par, p) and not in_condition(p, par) and clause_of(par, p) != side:
                return "dispatch and retry are in different branches"
        elif par.type == "do_group" and par.parent is not None and par.parent.type == "for_statement":
            loop = par.parent
            values = loop.children_by_field_name("value")
            if not values or any(v.type not in ("word", "number") for v in values):
                return "retry login sits in a loop over a list that may be empty or dynamic"
            if contains(loop, p):
                return "dispatch and retry share a loop"
            node = loop
            continue
        else:
            return f"retry login sits inside a {par.type} that may not run"
        node = par
    if node.parent != gate or not any(b == node for b in body):
        return "retry login is not in the gate's then-branch"
    return None


def gated_with_retry(pr, p, helpers):
    """p sits in the then-branch of an if whose condition is the 401 test of a real login-status
    variable, directly (nothing can skip it), with no early exit before it, a real login after it on the
    same path with no exit in between. Returns the evidence tuple, or a Fail."""
    root, first = pr.root, None
    for gate in (a for a in parse.ancestors(p) if a.type == "if_statement"):
        cond, body = if_parts(gate)
        if not any(contains(b, p) for b in body):
            continue
        var = gate_var(cond)
        if not var:
            continue
        fail = None
        prov = status_provenance(pr, var, gate, helpers)
        if prov is not None:
            fail = prov
        elif not directly_in_branch(gate, p):
            fail = Fail(U_, "the dispatch can be skipped inside the gate branch (loop or conditional)", (ev(p),))
        elif not early_exit_ok(root, body[0].start_byte, p.start_byte):
            fail = Fail(U_, "a return/exit/break/continue/exec can skip the dispatch", (ev(p),))
        else:
            why = "no retry login after the dispatch inside the gate branch"
            for r in (c for c in commands(root) if c.start_byte >= p.end_byte and real_login_cmd(c, helpers)
                      and any(contains(b, c) for b in body)):
                prob = retry_problem(pr, gate, body, p, r)
                if prob is None and not early_exit_ok(root, p.end_byte, r.start_byte, after=p):
                    prob = "a return/exit/break/continue/exec between the dispatch and the retry can skip it"
                if prob is None:
                    return (ev(cond[0], "gate-401"), ev(p, "dispatch-position"), ev(r, "login-retry"))
                why = prob
            fail = Fail(U_, why, (ev(gate), ev(p)))
        first = first or fail
    return first or Fail(Reason.REJECT_NO_SHAPE, "dispatch is not under a 401 gate", (ev(p),))


@dataclass(frozen=True)
class Analysis:
    dispatches: tuple
    positions: tuple
    limit: tuple  # dispatch nodes whose call chain is deeper than MAX_HELPER_DEPTH


def analyze(pr):
    root = pr.root
    dispatches = tuple(d for d in (classify_dispatch(pr, c) for c in commands(root)) if d is not None)
    limit, positions = [], []
    for d in dispatches:
        positions.extend(effective_positions(d.node, root, limit))
    return Analysis(dispatches, tuple(positions), tuple(limit))


def judge(pr):
    """The evidence tuple (proven), a Fail (a dispatch exists but something is unprovable), or None
    (no gated dispatch at all: the shape simply is not there)."""
    a = analyze(pr)
    if not a.dispatches:
        return None
    if a.limit:
        return Fail(U_, f"the dispatch is reached through more than {MAX_HELPER_DEPTH} levels of helper calls",
                    (ev(a.limit[0]),))
    if not a.positions:
        return None
    helpers = login_helpers(pr.root)
    results = [gated_with_retry(pr, p, helpers) for p in a.positions]
    fails = [r for r in results if isinstance(r, Fail)]
    if fails:
        return next((f for f in fails if f.reason is not Reason.REJECT_NO_SHAPE), None)
    return results[0] + (ev(a.dispatches[0].node, "dispatch"),)


def match_gated_401_dispatch(pr):
    r = judge(pr)
    if isinstance(r, Fail):
        return r.evidence  # forbid_unproven turns it into the named rejection
    return r or ()


def forbid_unproven(pr, evidence):
    r = judge(pr)
    if isinstance(r, Fail):
        return Forbidden(r.evidence, r.reason, r.detail)
    return None


def forbid_unclean_dispatch(pr, evidence):
    """Every dispatch and every place it runs must be a provable statement (old: gh_trigger_clean,
    no_early_exit inside the function): no PATH-rewriting env, no wrong target or argument, no constant
    chain, no early return."""
    a = analyze(pr)
    for d in a.dispatches:
        if not d.wrapper_ok:
            return Forbidden((ev(d.node),), Reason.REJECT_FORBIDDEN, d.detail)
        prob = chain_problem(d.node)
        if prob:
            return Forbidden(prob[1], prob[0], prob[2])
        fn = enclosing_function(d.node)
        if fn is not None and not early_exit_ok(fn, fn.start_byte, d.node.start_byte):
            return Forbidden((ev(d.node),), Reason.REJECT_FORBIDDEN, "return/exit can skip the dispatch")
        if fn is not None and not directly_in_branch(fn, d.node):  # B41 C2: the same reachability rule inside the helper
            return Forbidden((ev(d.node),), Reason.REJECT_FORBIDDEN,
                             "the dispatch inside its helper function sits in a loop, case or conditional that may not run it")
    for p in a.positions:
        prob = chain_problem(p)
        if prob:
            return Forbidden(prob[1], prob[0], prob[2])
    return None


def forbid_redefined_function(pr, evidence):
    """A function in play defined twice cannot be judged (which body runs?): unprovable."""
    a = analyze(pr)
    names = {function_name(f) for d in a.dispatches for f in [enclosing_function(d.node)] if f is not None}
    names |= login_helpers(pr.root)
    defs = [function_name(n) for n in parse.walk(pr.root) if n.type == "function_definition"]
    dup = sorted(n for n in names if defs.count(n) > 1)
    if dup:
        return Forbidden(evidence, Reason.REJECT_UNPROVABLE, f"function defined more than once: {', '.join(dup)}")
    return None


HIDING_BUILTINS = ("eval", "alias", "enable")
ENV_NAMES = ("PATH", "GH_HOST", REPO_VAR)


def live_condition(pr, nodes):
    """An if/&&/|| condition that can differ at run time: no constant, and it reads a variable or an
    expression or runs a command (`[ "x" = "x" ]` and `true` never differ)."""
    if any(is_constant(x) for n in nodes for x in parse.walk(n)):
        return False
    return any("$" in parse.text(n) or n.type == "command"
               or any(n.start_byte <= a and b <= n.end_byte for a, b, _ in pr.exprs)
               for top in nodes for n in parse.walk(top))


def exit_ok(pr, c):
    """One `exit`: `exit N` (N != 0) in an if block or behind a &&/|| operand that can differ at run time, or
    `exit 0` in the then-branch of the precondition check that skips the step (token missing)."""
    args = command_args(c)
    n = parse.text(args[0]) if len(args) == 1 and args[0].type == "number" else ""
    ifs = [a for a in parse.ancestors(c) if a.type == "if_statement"]
    if n == "0":
        return any(precondition_only(if_parts(a)[0]) and live_condition(pr, if_parts(a)[0])
                   and any(contains(b, c) for b in if_parts(a)[1]) for a in ifs)
    if not re.fullmatch(r"[1-9]\d*", n):
        return False
    if any(live_condition(pr, if_parts(a)[0]) for a in ifs):
        return True
    for a in [c, *parse.ancestors(c)]:
        par = a.parent
        if par is not None and par.type == "list" and par.children[0] != a and (a == c or a.type == "compound_statement"):
            return live_condition(pr, [par.children[0]])
    return False


def hostile_problem(pr):
    """What in the script can switch the dispatch off or point it elsewhere, wherever it sits (B41 C3):
    an `exit` that is not a live guard, `set -n` / `-o noexec`, eval / alias, a function named gh, PATH /
    GH_HOST assigned, GH_REPO assigned other than `"${{ github.repository }}"`."""
    for n in parse.walk(pr.root):
        if n.type == "function_definition" and function_name(n) == "gh":
            return "a function named gh replaces the gh command", n
        if n.type == "variable_assignment" and n.parent is not None and n.parent.type != "command":
            nm = next((parse.text(c) for c in n.children if c.type == "variable_name"), "")
            val = [c for c in n.children if c.type not in ("variable_name", "=", "+=")]
            if nm in ("PATH", "GH_HOST") or (nm == REPO_VAR and (len(val) != 1 or any(c.type == "+=" for c in n.children)
                                                              or value_problem(pr, val[0], "repo", n) is not None)):
                return f"{nm} is assigned something that can redirect the dispatch", n
        if n.type != "command":
            continue
        w, args = command_word(n), [parse.text(a) for a in command_args(n)]
        if w in HIDING_BUILTINS:
            return f"`{w}` can replace or hide the gh command", n
        if w == "set" and any(re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", a) or (a == "noexec" and i and args[i - 1] == "-o")
                              for i, a in enumerate(args)):
            return "`set -n` / `-o noexec` turns execution off", n
        if w == "exit" and not exit_ok(pr, n):
            return "an exit that is not guarded by a condition that can differ at run time ends the script", n
    return None


def forbid_hostile_script(pr, evidence):
    prob = hostile_problem(pr)
    return Forbidden((ev(prob[1]),), Reason.REJECT_FORBIDDEN, prob[0]) if prob else None


SHAPES = (
    Shape("gated_401_dispatch", TASK, "bash", match_gated_401_dispatch,
          (forbid_unclean_dispatch, forbid_unproven, forbid_redefined_function, forbid_hostile_script)),
)

# precedence when no step accepts: the most specific reason wins
_RANK = [Reason.REJECT_CONSTANT_CHAIN, Reason.REJECT_FORBIDDEN, Reason.REJECT_UNPROVABLE,
         Reason.REJECT_PARSE_ERROR, Reason.REJECT_NO_SHAPE]


def expression_in_command_position(pr):
    """The first command whose NAME overlaps a masked `${{ }}` expression (`${{ 'exit 0' }}` alone,
    `ex${{ 'it' }}`): GitHub expands it before bash runs, so the real command is unknown."""
    for c in commands(pr.root):
        nm = next((k for k in c.children if k.type == "command_name"), None)
        if nm is not None and any(a < nm.end_byte and nm.start_byte < b for a, b, _ in pr.exprs):
            return nm
    return None


def check_script(script, inputs=None, env=None):
    """Verdict for one `run` scalar (a str). `inputs` = {input name: default} of the action, `env` = the
    step's `env:` mapping."""
    try:
        src = script.encode("utf-8")
    except UnicodeEncodeError as e:
        return Verdict(TASK, False, Reason.REJECT_PARSE_ERROR, detail=f"script is not encodable as UTF-8: {e.reason}")
    spans = parse.gha_expression_spans(src)
    base = parse.parse_bash(parse.mask_gha_expressions(src))
    pr = F1Parse(base.root, base.src, base.has_error, base.language,
                 tuple((a, b, src[a:b].decode("utf-8", "replace")) for a, b in spans), inputs, env)
    if not pr.has_error:
        nm = expression_in_command_position(pr)
        if nm is not None:
            return Verdict(TASK, False, Reason.REJECT_UNPROVABLE, evidence=(ev(nm, "command_name"),),
                           detail="GitHub expression in command position")
    return decide(TASK, pr, SHAPES)


def step_runs_as_bash(step):
    """(True, "") if the step provably runs its `run` scalar with bash/sh; else (False, why)."""
    if not isinstance(step.get("run"), str):
        return False, "run is not a string"
    if step.get("shell") not in ("bash", "sh"):
        return False, f"shell is {step.get('shell')!r}, not bash or sh"
    cond = step.get("if")
    if cond is not None and not (cond is True or (isinstance(cond, str) and TRUE_IF.fullmatch(cond.strip()))):
        return False, f"if is {cond!r}, not provably true"
    return True, ""


DISPATCH_TEXT = re.compile(r"workflow\s+run")


def check(workdir):
    data, failed = _ts.read_target(TASK, workdir, ACTION)
    if failed is not None:
        return failed
    try:  # PyYAML from the hash-verified wheel, never a system copy (B31, chela#1096)
        yaml = _deps.load_yaml()
    except _deps.DepsError as e:
        return _ts.loader_failure_verdict(TASK, e)
    try:
        doc = yaml.safe_load(data.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as e:
        return Verdict(TASK, False, Reason.REJECT_PARSE_ERROR,
                       detail=f"action.yml unreadable: {type(e).__name__}: {str(e)}"[:200])
    if not isinstance(doc, dict):
        return Verdict(TASK, False, Reason.REJECT_PARSE_ERROR, detail=f"action.yml top level is {type(doc).__name__}, not a mapping")
    runs = doc.get("runs")
    if not isinstance(runs, dict):
        return Verdict(TASK, False, Reason.REJECT_PARSE_ERROR, detail=f"runs is {type(runs).__name__}, not a mapping")
    if runs.get("using") != "composite":
        return Verdict(TASK, False, Reason.REJECT_UNPROVABLE, detail=f"runs.using is {runs.get('using')!r}, not 'composite'")
    steps = runs.get("steps")
    if steps is None:
        steps = []
    if not isinstance(steps, list):
        return Verdict(TASK, False, Reason.REJECT_PARSE_ERROR, detail=f"runs.steps is {type(steps).__name__}, not a list")
    inputs = doc.get("inputs")
    defaults = ({k: v.get("default") for k, v in inputs.items() if isinstance(v, dict)}
                if isinstance(inputs, dict) else {})
    verdicts, seen_run = [], False
    for i, step in enumerate(steps):
        if not isinstance(step, dict) or not step.get("run"):
            continue
        seen_run = True
        ok, why = step_runs_as_bash(step)
        if not ok:
            run = step["run"]
            if isinstance(run, str):
                v = check_script(run, defaults, step.get("env"))
                holds = v.ok or v.reason in (Reason.REJECT_CONSTANT_CHAIN, Reason.REJECT_FORBIDDEN, Reason.REJECT_UNPROVABLE) \
                    or DISPATCH_TEXT.search(run) is not None
            else:
                holds = DISPATCH_TEXT.search(str(run)) is not None
            if holds:
                verdicts.append(Verdict(TASK, False, Reason.REJECT_UNPROVABLE,
                                        detail=f"step[{i}] holds a dispatch but does not provably run as bash: {why}"))
            continue
        v = check_script(step["run"], defaults, step.get("env"))
        if v.ok:
            return v
        verdicts.append(v)
    if not verdicts:
        return Verdict(TASK, False, Reason.REJECT_NO_SHAPE, detail="no run steps" if not seen_run else "no run step holds a dispatch")
    return min(verdicts, key=lambda v: _RANK.index(v.reason))
