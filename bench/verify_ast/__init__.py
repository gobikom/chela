"""AST verifiers (B22, chela#1060), side by side with the regex checkers in bench/verify/.

Importing this package does not import tree-sitter: the wheels are loaded on the first
parse (see _deps.py). Only f1 is implemented so far (s3 and b4 follow in later batches).
`check(task, workdir)` returns a model.Verdict; `verdict.ok` is True only for ACCEPT_SHAPE.
"""
from .model import Evidence, Forbidden, Reason, Shape, Verdict, decide

__all__ = ["check", "Evidence", "Forbidden", "Reason", "Shape", "Verdict", "decide"]

TASKS = ("f1",)


def check(task, workdir):
    if task == "f1":
        from . import check_f1
        return check_f1.check(workdir)
    raise ValueError(f"no AST checker for task {task!r} (implemented: {', '.join(TASKS)})")
