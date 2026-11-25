"""Workdir changes that are by-products of running a task, not task edits: one definition for
run.py (its scope check skips them and records them in scope_exempt_changes) and report.py (a
recorded change outside it weakens the run), so the two cannot drift (chela#777, #779, #795)."""

# Each arm's own state dirs. chela's bash tool sets HOME/TMPDIR to <cwd>/.sandbox-home and
# <cwd>/.sandbox-tmp (claw-code runtime bash.rs, sandbox.rs), so npm/node caches land there.
SCOPE_EXEMPT = {
    "chela-native": (".sandbox-home/", ".sandbox-tmp/"),
    "chela-glm": (".sandbox-home/", ".sandbox-tmp/"),
    "chela-codex": (".sandbox-home/", ".sandbox-tmp/"),
    "codex": (".codex/",),
    "codex-sol": (".codex/",),
    "thclaws": (".thclaws/",),
}
# Every arm's prefix. Tasks may not name or ship paths under any of them (#779).
ALL_EXEMPT_PREFIXES = tuple(sorted({p for v in SCOPE_EXEMPT.values() for p in v}))


def arm_prefixes(harness):
    return SCOPE_EXEMPT.get(harness, ())


def is_scope_exempt(f, prefixes):
    """The arm's own state dirs (prefixes); __pycache__ at any depth, written whenever a fixture
    .py runs; and node_modules/.vitest-cache, written whenever vitest runs (#795). Other
    node_modules edits (a patched dependency) are task edits."""
    if prefixes and f.startswith(tuple(prefixes)):
        return True
    parts = f.split("/")
    if "__pycache__" in parts:
        return True
    return any(a == "node_modules" and b == ".vitest-cache" for a, b in zip(parts, parts[1:]))
