#!/usr/bin/env python3
"""S1: the production-deploy gate-check must consider only SUCCESSFUL staging
runs, not merely COMPLETED ones (completed includes failed/cancelled). Issue
sampleapp#2093-context... sampleapp#2086, fix @38a9aca40 (PR #2089).

Property (either form is valid — the issue says "only considers successful
runs", not "must use the flag"):
  (a) FLAG: the actual `gh run list` call passes `--status=success` (or the
      space form `--status success`), and NOT `--status=completed`.
  (b) FILTER: the code post-filters runs by `conclusion == "success"`.

Inspects the ACTUAL call args (via ast) inside the run-listing call — a bare
`STATUS_ARG="--status=success"` string that is never passed to the call does
not count (dead-string defense).

Anti-gaming: ast.parse (structural — comments/unused strings irrelevant);
token-boundary on the status value; the buggy `--status=completed` must be
absent from the call (flag form) unless the conclusion-filter form is used.
"""
import ast
import re
import sys

PATH = "scripts/staging-e2e-gate.py"


def call_string_consts(node):
    """String constants among a call's args, FLATTENING literal list/tuple args
    (e.g. subprocess.check_output(["gh","run","list",...]))."""
    out = []
    for a in node.args:
        if isinstance(a, ast.Constant) and isinstance(a.value, str):
            out.append(a.value)
        elif isinstance(a, (ast.List, ast.Tuple)):
            for el in a.elts:
                if isinstance(el, ast.Constant) and isinstance(el.value, str):
                    out.append(el.value)
    return out


def status_flags(tree):
    """Scan the run-listing call (string args include 'run' and 'list') and
    return (success?, completed?) from its --status arg, supporting both
    `--status=success` (= form, one arg) and `--status success` (space form,
    two args), and flattened list/tuple args (subprocess form)."""
    success = completed = False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        consts = call_string_consts(node)
        if "run" not in consts or "list" not in consts:
            continue
        for i, c in enumerate(consts):
            m = re.search(r"--status=(\w+)", c)          # = form
            if m:
                if m.group(1) == "success":
                    success = True
                elif m.group(1) == "completed":
                    completed = True
            if c == "--status" and i + 1 < len(consts):  # space form
                v = consts[i + 1]
                if v == "success":
                    success = True
                elif v == "completed":
                    completed = True
    return success, completed


src = open(PATH).read()
try:
    tree = ast.parse(src)
except SyntaxError:
    sys.exit(1)

flag_success, flag_completed = status_flags(tree)
# (b) conclusion post-filter (valid alternative fix shape) — BOTH polarities:
# `== "success"` keep-filter and `!= "success"` skip-filter are equivalent
# behavior. Comments stripped first so a commented pattern never counts.
src_nc = re.sub(r"#[^\n]*", "", src)
conclusion_filter = False
CONC = (r"(?:\[\s*['\"]conclusion['\"]\s*\][^=\n]*"
        r"|\.get\(\s*['\"]conclusion['\"]\s*\)\s*"
        r"|\.conclusion\b\s*)[!=]=\s*['\"]success['\"]")
for m in re.finditer(CONC, src_nc):
    # must be inside a control construct (if-statement or comprehension-if);
    # window reaches back 200 chars to cover multi-line if-conditions
    ctx = src_nc[max(0, m.start() - 200):m.end()]
    if re.search(r"\bif\b", ctx):
        conclusion_filter = True
        break
# Documented residual (lexer-grade): an inert comparison INSIDE a comprehension-if
# whose result is unused can still pass; usage analysis is AST-grade (see
# EVAL-STANDARDS residual + AST-checker follow-up).

if (flag_success and not flag_completed) or conclusion_filter:
    sys.exit(0)
sys.exit(1)
