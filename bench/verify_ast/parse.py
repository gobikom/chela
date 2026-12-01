"""Parse layer: tree-sitter TypeScript and bash trees plus small node helpers (B22).

tree-sitter is imported lazily through _deps.load(), so importing verify_ast costs nothing
until a file is parsed. Parsing never executes the input. `has_error` is `root.has_error`,
which covers both ERROR and MISSING nodes: an error-tolerant tree must never be accepted.
"""
from dataclasses import dataclass
from typing import Iterator, List

from . import _deps
from .model import Evidence

_PARSERS = {}


@dataclass(frozen=True)
class ParseResult:
    root: object
    src: bytes
    has_error: bool
    language: str = ""


def _parser(language):
    if language not in _PARSERS:
        ts, ts_typescript, ts_bash, _yaml = _deps.load()
        lang = ts.Language(ts_typescript.language_typescript() if language == "typescript"
                           else ts_bash.language())
        _PARSERS[language] = ts.Parser(lang)
    return _PARSERS[language]


def _parse(language, src):
    if not isinstance(src, (bytes, bytearray)):
        raise TypeError("parse takes bytes (non-UTF8 input must not be decoded first)")
    src = bytes(src)
    root = _parser(language).parse(src).root_node
    return ParseResult(root, src, bool(root.has_error), language)


def parse_ts(src):
    return _parse("typescript", src)


def parse_bash(src):
    return _parse("bash", src)


def walk(node) -> Iterator:
    """Pre-order walk without recursion (deeply nested input must not hit the recursion limit)."""
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def text(node) -> str:
    return node.text.decode("utf-8", "replace") if node.text is not None else ""


def named_children(node) -> List:
    return list(node.named_children)


def ancestors(node) -> Iterator:
    p = node.parent
    while p is not None:
        yield p
        p = p.parent


def evidence(node, kind=None) -> Evidence:
    return Evidence(kind or node.type, node.start_point[0] + 1, node.start_byte, node.end_byte, text(node))


def gha_expression_spans(src):
    """Byte ranges (start, end) of every GitHub Actions `${{ ... }}` expression in `src`."""
    import re
    return [(m.start(), m.end()) for m in re.finditer(rb"\$\{\{.*?\}\}", src, flags=re.S)]


def mask_gha_expressions(src):
    """Blank GitHub Actions `${{ ... }}` expressions with same-length filler.

    A composite-action `run:` scalar holds GitHub expressions that GitHub expands BEFORE bash
    sees the script, so bash never sees `${{`; tree-sitter-bash reports an ERROR on every one.
    Same-length masking keeps all byte offsets (and so every Evidence span) valid; the spans
    themselves come from gha_expression_spans() so a caller can tell where one was."""
    out = bytearray(src)
    for a, b in gha_expression_spans(src):
        out[a:b] = b"_" * (b - a)
    return bytes(out)
