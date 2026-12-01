"""Verdict model for the AST verifiers (B22, chela#1060; DESIGN-ast-verifiers.md 3.2, model A).

Invariant: `ok=True` only when a registered shape proved the required behaviour on a tree
that parsed without error. Every other outcome (parse error, no shape matched, shape matched
but a forbid predicate hit) is `ok=False`. Exceptions raised inside a shape propagate: a
crashing checker must never look like a rejected fix (same contract as test_verifiers.verify).
"""
import enum
from dataclasses import dataclass, field
from typing import Callable, Optional, Tuple

EVIDENCE_TEXT_MAX = 80


@dataclass(frozen=True)
class Evidence:
    """A located piece of source that supports a verdict.

    `kind` names the node type or the role (for f1: lines are relative to the `run`
    scalar of one step, not to the YAML file, because the bash is parsed per step)."""
    kind: str
    line: int
    start_byte: int
    end_byte: int
    text: str

    def __post_init__(self):
        if len(self.text) > EVIDENCE_TEXT_MAX:
            object.__setattr__(self, "text", self.text[:EVIDENCE_TEXT_MAX])


class Reason(enum.Enum):
    ACCEPT_SHAPE = "accept-shape"
    REJECT_PARSE_ERROR = "reject-parse-error"
    REJECT_NO_SHAPE = "reject-no-shape"
    REJECT_FORBIDDEN = "reject-forbidden"
    REJECT_CONSTANT_CHAIN = "reject-constant-chain"
    REJECT_UNPROVABLE = "reject-unprovable"
    REJECT_TARGET_MISSING = "reject-target-missing"


@dataclass(frozen=True)
class Verdict:
    task: str
    ok: bool
    reason: Reason
    shape: Optional[str] = None
    evidence: Tuple[Evidence, ...] = ()
    detail: str = ""

    def __post_init__(self):
        if self.ok != (self.reason is Reason.ACCEPT_SHAPE):
            raise ValueError(f"ok={self.ok} is inconsistent with reason {self.reason.name}: "
                             "only ACCEPT_SHAPE may carry ok=True")
        if self.ok and (self.shape is None or not self.evidence):
            raise ValueError("an accepting verdict needs a shape name and non-empty evidence")
        object.__setattr__(self, "evidence", tuple(self.evidence))

    def as_row(self):
        """Plain, JSON-serialisable dict for the side-by-side compare table."""
        return {"task": self.task, "ok": self.ok, "reason": self.reason.value, "shape": self.shape,
                "evidence": [[e.kind, e.line, e.start_byte, e.end_byte, e.text] for e in self.evidence],
                "detail": self.detail}


@dataclass(frozen=True)
class Forbidden:
    """What a forbid predicate returns on a hit (a predicate returns None when clear)."""
    evidence: Tuple[Evidence, ...] = ()
    reason: Reason = Reason.REJECT_FORBIDDEN
    detail: str = ""

    def __post_init__(self):
        if self.reason is Reason.ACCEPT_SHAPE:
            raise ValueError("a forbid hit cannot carry ACCEPT_SHAPE")


@dataclass(frozen=True)
class Shape:
    """A registered way a fix may prove the behaviour.

    match(parse_result) -> tuple of Evidence (empty/falsy = no match)
    forbid: predicates, each (parse_result, evidence) -> Optional[Forbidden]"""
    name: str
    task: str
    language: str
    match: Callable = field(compare=False)
    forbid: Tuple[Callable, ...] = field(default=(), compare=False)


def decide(task, tree_result, shapes):
    """First shape that matches decides. A matched shape with a forbid hit rejects at once
    (fail closed: a later shape is not tried, so a forbidden construct cannot be waved
    through by another shape). A parse error rejects before any shape runs."""
    if tree_result.has_error:
        return Verdict(task, False, Reason.REJECT_PARSE_ERROR, detail="tree has ERROR or MISSING nodes")
    for shape in shapes:
        evidence = tuple(shape.match(tree_result) or ())
        if not evidence:
            continue
        for pred in shape.forbid:
            hit = pred(tree_result, evidence)
            if hit is not None:
                return Verdict(task, False, hit.reason, shape.name, hit.evidence or evidence, hit.detail)
        return Verdict(task, True, Reason.ACCEPT_SHAPE, shape.name, evidence)
    return Verdict(task, False, Reason.REJECT_NO_SHAPE, detail="no registered shape matched")
