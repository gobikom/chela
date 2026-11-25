"""Shared TypeScript tree helpers for the AST verifiers (B24, chela#1060): binding sites with the
scope they are visible in, identifier occurrences, comment-free children, loader-failure verdict.

Scope-awareness is a property of the tree here, not of a delimiter scan: a regex literal, a template
interpolation or a brace in an arrow's return type is just a node, so none of them can end a function
span early (DESIGN-ast-verifiers.md 3.4 rows 3, 4, 6).

Over-counting a binding only makes a name unresolvable (the conservative direction); the helpers never
under-count: a destructuring pattern counts every identifier inside it (defaults included), and an
assignment to a name counts as a binding of it everywhere ("reassign"), because a reassigned helper
cannot be proven to be the declared one.
"""
import dataclasses
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, List, Optional

from . import _deps, parse
from .model import Reason, Verdict

FUNCS = ("function_declaration", "generator_function_declaration", "function_expression", "function",
         "generator_function", "arrow_function", "method_definition")
BLOCKS = ("statement_block", "program", "for_statement", "for_in_statement", "switch_body", "class_static_block")
NAME_NODES = ("identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern")
SIGNATURE_PARENTS = ("function_type", "constructor_type", "method_signature", "call_signature",
                     "construct_signature", "abstract_method_signature", "function_signature")


def kids(node) -> List:
    """Named children without comments."""
    return [c for c in node.named_children if c.type != "comment"]


def text(node) -> str:
    return parse.text(node)


def contains(outer, inner) -> bool:
    return outer.start_byte <= inner.start_byte and inner.end_byte <= outer.end_byte


def has_token(node, token) -> bool:
    """An anonymous child token such as `async` or `const` (direct children only)."""
    return any(c.type == token for c in node.children)


def is_optional(node) -> bool:
    """`a?.b` / `a?.[0]` carry an `optional_chain` child node, `f?.()` an anonymous `?.` token."""
    return any(c.type in ("optional_chain", "?.") for c in node.children)


def unparen(node):
    while node is not None and node.type == "parenthesized_expression":
        inner = kids(node)
        node = inner[0] if len(inner) == 1 else None
    return node


def ident_nodes(root, name=None) -> Iterator:
    for n in parse.walk(root):
        if n.type in NAME_NODES and (name is None or text(n) == name):
            yield n


def occurrences(root, name) -> int:
    """Identifier nodes called `name`: a comment or a string is not a node, so the word in either is not
    an occurrence (row 2); a template substitution is code, so a use in one is (row 6)."""
    if root.parent is None:
        return _index(root).counts.get(name, 0)
    return sum(1 for _ in ident_nodes(root, name))


def ancestors_of(node) -> Iterator:
    return parse.ancestors(node)


def _nearest(node, types):
    for a in parse.ancestors(node):
        if a.type in types:
            return a
    return None


def pattern_names(node) -> set:
    if node is None:
        return set()
    return {text(n) for n in parse.walk(node) if n.type in NAME_NODES}


@dataclass(frozen=True)
class Binding:
    kind: str       # function|class|var-decl|param|catch|import|for-decl|fn-expr-name|reassign
    node: object    # the declaring node (function_declaration, variable_declarator, ...)
    scope: object   # the node whose span the binding is visible in
    keyword: str = ""     # const|let|var for var-decl
    value: object = None  # the declarator's initialiser, if any


def _node_bindings(n, parent, gparent, block, func, root):
    """The (name, Binding) pairs node `n` introduces. `parent` / `gparent` / `block` / `func` are the
    nearest ancestors of n (block: nearest of BLOCKS, func: nearest of FUNCS or the program), passed in
    by the walk so that no `.parent` lookup (O(depth) each) is needed."""
    out = []
    t = n.type
    in_scope = block or n
    if t in ("function_declaration", "generator_function_declaration"):
        nm = n.child_by_field_name("name")
        if nm is not None:
            out.append((text(nm), Binding("function" if t == "function_declaration" else "generator", n, in_scope)))
    elif t in ("function_expression", "function", "generator_function"):
        nm = n.child_by_field_name("name")
        if nm is not None:
            out.append((text(nm), Binding("fn-expr-name", n, n)))
    elif t in ("class_declaration", "abstract_class_declaration", "enum_declaration"):
        nm = n.child_by_field_name("name")
        if nm is not None:
            out.append((text(nm), Binding("class", n, in_scope)))
    elif t == "variable_declarator":
        kw = text(parent.children[0]) if parent is not None and parent.children else ""
        scope = (func or n) if kw == "var" else in_scope
        value = n.child_by_field_name("value")
        for nm in sorted(pattern_names(n.child_by_field_name("name"))):
            out.append((nm, Binding("var-decl", n, scope, kw, value)))
    elif t in ("required_parameter", "optional_parameter"):
        fn = gparent
        if fn is not None and fn.type in FUNCS:
            for nm in sorted(pattern_names(n.child_by_field_name("pattern"))):
                out.append((nm, Binding("param", n, fn)))
        # a parameter of a function TYPE / signature binds nothing in the program
    elif t == "arrow_function":
        p = n.child_by_field_name("parameter")
        if p is not None:
            out.append((text(p), Binding("param", n, n)))
    elif t == "catch_clause":
        for nm in sorted(pattern_names(n.child_by_field_name("parameter"))):
            out.append((nm, Binding("catch", n, n)))
    elif t in ("import_specifier", "namespace_import") or (
            t == "identifier" and parent is not None and parent.type == "import_clause"):
        if t == "import_specifier":
            nm = n.child_by_field_name("alias") or n.child_by_field_name("name")
        elif t == "namespace_import":
            ids = [c for c in n.named_children if c.type == "identifier"]
            nm = ids[0] if ids else None
        else:
            nm = n
        if nm is not None:
            out.append((text(nm), Binding("import", n, root)))
    elif t == "for_in_statement":
        left = n.child_by_field_name("left")
        declared = any(c.type in ("const", "let", "var") for c in n.children)
        if left is not None:
            for nm in sorted(pattern_names(left)):
                out.append((nm, Binding("for-decl" if declared else "reassign", n, n if declared else root)))
    elif t in ("assignment_expression", "augmented_assignment_expression"):
        for nm in sorted(pattern_names(n.child_by_field_name("left"))):
            out.append((nm, Binding("reassign", n, root)))
    elif t == "update_expression":
        arg = n.child_by_field_name("argument")
        if arg is not None:
            for nm in sorted(pattern_names(arg)):
                out.append((nm, Binding("reassign", n, root)))
    return out


@dataclass
class _Index:
    by_name: dict
    counts: dict


_INDEX: dict = {}  # root.id -> (root, _Index); the strong ref keeps the tree (and so the id) alive
_INDEX_MAX = 8


def _build_index(root) -> _Index:
    """ONE pass over the tree: every binding site by name and every identifier occurrence count. The
    old per-name walk, repeated for every name looked up, was quadratic in the number of lookups and
    paid an O(depth) `.parent` call per node (a 20k nested ternary took minutes); this walk carries the
    enclosing block / function down instead (F8, security I1)."""
    by_name: dict = {}
    counts: dict = {}
    stack = [(root, None, None, None, root)]
    while stack:
        n, parent, gparent, block, func = stack.pop()
        t = n.type
        if t in NAME_NODES:
            nm = text(n)
            counts[nm] = counts.get(nm, 0) + 1
        for nm, b in _node_bindings(n, parent, gparent, block, func, root):
            by_name.setdefault(nm, []).append(b)
        nblock = n if t in BLOCKS else block
        nfunc = n if (t in FUNCS or t == "program") else func
        for c in reversed(n.children):
            stack.append((c, n, parent, nblock, nfunc))
    return _Index(by_name, counts)


def _index(root) -> _Index:
    hit = _INDEX.get(root.id)
    if hit is not None and hit[0] == root:
        return hit[1]
    idx = _build_index(root)
    if root.parent is None:  # only a whole tree is worth caching
        if len(_INDEX) >= _INDEX_MAX:
            _INDEX.pop(next(iter(_INDEX)))
        _INDEX[root.id] = (root, idx)
    return idx


def bindings(root, name) -> List[Binding]:
    return list(_index(root).by_name.get(name, ()))


def visible(bs, at) -> List[Binding]:
    return [b for b in bs if contains(b.scope, at)]


def find_all(root, type_) -> Iterator:
    for n in parse.walk(root):
        if n.type == type_:
            yield n


def loader_failure_verdict(task, exc) -> Verdict:
    """A wheel that cannot be loaded is an explicit rejection with the error in the detail, never an
    accept and never swallowed."""
    return Verdict(task, False, Reason.REJECT_UNPROVABLE,
                   detail=f"loader failure: {type(exc).__name__}: {exc}"[:300])


def is_loader_failure(verdict) -> bool:
    return verdict.detail.startswith("loader failure:")


def with_notes(verdict, notes) -> Verdict:
    """A rejecting verdict that carries what the shape could not prove."""
    if verdict.ok or not notes:
        return verdict
    return dataclasses.replace(verdict, detail=("; ".join(dict.fromkeys(notes)))[:300])


MAX_BYTES = 256 * 1024   # a target file above this is rejected before it is parsed (F8)
MAX_DEPTH = 2000         # nesting deeper than this is rejected: no real source comes near it (F8)
REDIS_SPEC = "../config/redis.js"
REDIS_NAMES = ("redisClient", "isRedisHealthy", "recordSuccess", "recordFailure")


def read_target(task, workdir, rel):
    """(bytes, None) or (None, rejecting Verdict). The target must be a regular file inside the workdir:
    a symlink (or a path whose resolved location leaves the workdir) could present a file the fix never
    wrote (F9), and a file above MAX_BYTES is not parsed (F8)."""
    base = Path(workdir)
    path = base / rel
    try:
        if path.is_symlink():
            return None, Verdict(task, False, Reason.REJECT_UNPROVABLE, detail=f"{rel}: target is a symlink")
        if not path.is_file():
            return None, Verdict(task, False, Reason.REJECT_TARGET_MISSING, detail=f"{rel} not found")
        if not path.resolve().is_relative_to(base.resolve()):
            return None, Verdict(task, False, Reason.REJECT_UNPROVABLE, detail=f"{rel}: target is a symlink (resolves outside the workdir)")
        if path.stat().st_size > MAX_BYTES:
            return None, Verdict(task, False, Reason.REJECT_UNPROVABLE, detail=f"{rel}: file too large (over {MAX_BYTES} bytes)")
        with open(path, "rb") as f:
            data = f.read(MAX_BYTES + 1)
    except OSError as e:
        return None, Verdict(task, False, Reason.REJECT_TARGET_MISSING, detail=f"{rel} unreadable: {e}"[:200])
    if len(data) > MAX_BYTES:
        return None, Verdict(task, False, Reason.REJECT_UNPROVABLE, detail=f"{rel}: file too large (over {MAX_BYTES} bytes)")
    return data, None


def _guard_tree(task, root) -> Optional[Verdict]:
    """One pass: nesting deeper than MAX_DEPTH, and any identifier spelled with a backslash escape
    (`\\u0072ecordSuccess` is the identifier recordSuccess to JavaScript but a different string to every
    name comparison here, so an escaped name could not be seen: fail closed, F3)."""
    stack = [(root, 1)]
    while stack:
        n, d = stack.pop()
        if d > MAX_DEPTH:
            return Verdict(task, False, Reason.REJECT_UNPROVABLE, detail=f"nesting deeper than {MAX_DEPTH}")
        if n.type.endswith("identifier") and b"\\" in (n.text or b""):
            return Verdict(task, False, Reason.REJECT_UNPROVABLE, detail=f"escaped identifier: {text(n)[:40]}")
        stack.extend((c, d + 1) for c in n.children)
    return None


def parse_source(task, src) -> "tuple[Optional[parse.ParseResult], Optional[Verdict]]":
    """(ParseResult, None) or (None, rejecting Verdict) when the loader fails, the tree nests too deep or
    an identifier is written with an escape."""
    try:
        pr = parse.parse_ts(src)
    except _deps.DepsError as e:
        return None, loader_failure_verdict(task, e)
    bad = _guard_tree(task, pr.root)
    return (None, bad) if bad is not None else (pr, None)


def _string_value(node) -> str:
    return "".join(text(c) for c in node.children if c.type == "string_fragment") if node is not None else ""


def import_issues(root, names=REDIS_NAMES, spec=REDIS_SPEC) -> List[str]:
    """Why a name in `names` is not provably the one exported by the module `spec`: imported from another
    module, under an alias (either way round), type-only, as a default or namespace import, twice, or
    reachable through `require(...)`, `import(...)` or `import x = require(...)`. Empty = provable (F4, F5)."""
    issues, seen = [], {}
    for n in parse.walk(root):
        t = n.type
        if t == "import_statement":
            source = n.child_by_field_name("source")
            from_spec = _string_value(source) == spec
            type_only = any(c.type == "type" for c in n.children)
            clause = next((c for c in n.named_children if c.type == "import_clause"), None)
            if clause is None:
                continue
            for c in clause.named_children:
                if c.type == "identifier":
                    locals_ = [(text(c), text(c), "a default import")]
                elif c.type == "namespace_import":
                    ids = [x for x in c.named_children if x.type == "identifier"]
                    locals_ = [(text(ids[0]), text(ids[0]), "a namespace import")] if ids else []
                    if from_spec:
                        issues.append(f"namespace import of {spec}")
                else:
                    locals_ = []
                    for sp in c.named_children:
                        if sp.type != "import_specifier":
                            continue
                        nm, al = sp.child_by_field_name("name"), sp.child_by_field_name("alias")
                        loc = text(al) if al is not None else text(nm)
                        imp = text(nm)
                        kind = "an import specifier"
                        if any(x.type == "type" for x in sp.children):
                            kind = "a type-only import"
                        locals_.append((loc, imp, kind))
                        if al is not None and (loc in names or imp in names):
                            issues.append(f"alias in the import of {imp} as {loc}")
                for loc, imp, kind in locals_:
                    if loc not in names and imp not in names:
                        continue
                    if kind != "an import specifier":
                        issues.append(f"{loc} is {kind}")
                    if type_only:
                        issues.append(f"{loc} is a type-only import")
                    if not from_spec:
                        issues.append(f"{loc} is not imported from {spec}")
                    if loc in names:
                        seen[loc] = seen.get(loc, 0) + 1
        elif t == "call_expression":
            f = n.child_by_field_name("function")
            if f is not None and (f.type == "import" or (f.type == "identifier" and text(f) == "require")):
                issues.append("require()/import() call")
        elif t in ("import_require_clause", "import_alias"):
            issues.append("import x = require(...)")
    issues += [f"{nm} is imported {k} times" for nm, k in seen.items() if k > 1]
    return list(dict.fromkeys(issues))
