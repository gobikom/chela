"""AST verifiers (B22, chela#1060), side by side with the regex checkers in bench/verify/.

Importing this package does not import tree-sitter: the wheels are loaded on the first
parse (see _deps.py). f1 (B22), s3 and b4 (B24) are implemented.
`check(task, workdir)` returns a model.Verdict; `verdict.ok` is True only for ACCEPT_SHAPE.
"""
from .model import Evidence, Forbidden, Reason, Shape, Verdict, decide

__all__ = ["check", "Evidence", "Forbidden", "Reason", "Shape", "Verdict", "decide"]

TASKS = ("f1", "s3", "b4")


def check(task, workdir):
    if task == "f1":
        from . import check_f1
        return check_f1.check(workdir)
    if task == "s3":
        from . import check_s3
        return check_s3.check(workdir)
    if task == "b4":
        from . import check_b4
        return check_b4.check(workdir)
    raise ValueError(f"no AST checker for task {task!r} (implemented: {', '.join(TASKS)})")
