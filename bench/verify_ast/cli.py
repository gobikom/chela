"""Command line entry for run.py's grading path (B26, chela#1100): `python3 -I cli.py <task>`.

Runs with the workdir as cwd. The verdict is the first stdout line, `VERDICT: accept` or
`VERDICT: reject <reason>`, together with exit 0 / 1. Anything else is no verdict: exit 2, or any other
exit with no matching marker line (bwrap or interpreter start-up failure, a signal, an exception that
escaped). run.py takes exit 0/1 as a verdict ONLY when the matching marker is on stdout, so a crash that
happens to exit 1 is VERIFY_ERROR, never a reject. Every BaseException, a failing print included, is exit 2.
"""
import sys
from pathlib import Path

BENCH = Path(__file__).resolve().parent.parent


def _run(argv):
    if len(argv) != 2:
        print("usage: cli.py <task>", file=sys.stderr)
        return 2
    sys.path.insert(0, str(BENCH))
    import verify_ast
    if argv[1] not in verify_ast.TASKS:
        print(f"no AST checker for task {argv[1]!r} (implemented: {', '.join(verify_ast.TASKS)})",
              file=sys.stderr)
        return 2
    v = verify_ast.check(argv[1], Path.cwd())
    from verify_ast import _ts
    if _ts.is_loader_failure(v):  # the wheels did not load: no verdict on the agent's work (B31)
        print(f"loader failure, no verdict: {v.detail}", file=sys.stderr)
        return 2
    word = "accept" if v.ok else "reject"
    print(f"VERDICT: {word} {v.reason.value} {v.detail}"[:500], flush=True)
    return 0 if v.ok else 1


def main(argv):
    try:
        return _run(argv)
    except BaseException as e:  # DepsError, a crashing shape, a failing print: no verdict
        try:
            print(f"{type(e).__name__}: {e}", file=sys.stderr)
        except BaseException:
            pass
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
