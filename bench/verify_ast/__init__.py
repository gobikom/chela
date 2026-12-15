"""AST verifier framework (B22, chela#1060): the tree-sitter loader (_deps.py), the parser (parse.py),
the verdict model (model.py) and the grading entry point run.py calls (cli.py).

Importing this package does not import tree-sitter: the wheels are loaded on the first parse (see
_deps.py). No task is graded by an AST checker at present: the f1, s3 and b4 checkers were retired with
their tasks for the public repository (bench/README.md, "Retired tasks"). A new checker registers here
and in run.AST_TASKS. `check(task, workdir)` returns a model.Verdict; `verdict.ok` is True only for
ACCEPT_SHAPE.
"""
from .model import Evidence, Forbidden, Reason, Shape, Verdict, decide

__all__ = ["check", "Evidence", "Forbidden", "Reason", "Shape", "Verdict", "decide"]

TASKS = ()


def check(task, workdir):
    raise ValueError(f"no AST checker for task {task!r} (implemented: {', '.join(TASKS) or 'none'})")
