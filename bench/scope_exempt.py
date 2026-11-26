"""Workdir changes that are by-products of running a task, not task edits: one definition for
run.py (its scope check skips them and records them in scope_exempt_changes) and report.py (a
recorded change outside it weakens the run), so the two cannot drift (chela#777, #779, #795)."""

# run.py records at most this many exempt paths in scope_exempt_changes (a sample of scope_exempt_count).
EXEMPT_SAMPLE_MAX = 20

# Each arm's own state dirs. chela's bash tool sets HOME/TMPDIR to <cwd>/.sandbox-home and
# <cwd>/.sandbox-tmp, and a third dir <cwd>/.sandbox-root (crates/chela-tools/src/sandbox.rs; bash.rs
# lists all three), so npm/node caches land there. An empty one is recorded by tree_hashes as a bare
# `dir:empty` entry (`.sandbox-root`, no slash); is_bare_state_dir matches it against the
# trailing-slash prefix here, for run.py and report.py alike (B25).
SCOPE_EXEMPT = {
    "chela-native": (".sandbox-home/", ".sandbox-tmp/", ".sandbox-root/"),
    "chela-glm": (".sandbox-home/", ".sandbox-tmp/", ".sandbox-root/"),
    "chela-codex": (".sandbox-home/", ".sandbox-tmp/", ".sandbox-root/"),
    "codex": (".codex/",),
    "codex-sol": (".codex/",),
    "thclaws": (".thclaws/",),
}
# Every arm's prefix. Tasks may not name or ship paths under any of them (#779).
ALL_EXEMPT_PREFIXES = tuple(sorted({p for v in SCOPE_EXEMPT.values() for p in v}))


def arm_prefixes(harness):
    return SCOPE_EXEMPT.get(harness, ())


def is_bare_state_dir(f, prefixes):
    """f is an arm's own state dir recorded under its bare name (an empty one is a `dir:empty`
    entry with no trailing slash: `.sandbox-root`), i.e. f + "/" is one of the prefixes."""
    return bool(prefixes) and f + "/" in tuple(prefixes)


def is_scope_exempt(f, prefixes):
    """The arm's own state dirs (prefixes); __pycache__ at any depth, written whenever a fixture
    .py runs; and node_modules/.vitest-cache, written whenever vitest runs (#795). Other
    node_modules edits (a patched dependency) are task edits."""
    if prefixes and (f.startswith(tuple(prefixes)) or is_bare_state_dir(f, prefixes)):
        return True
    parts = f.split("/")
    if "__pycache__" in parts:
        return True
    return any(a == "node_modules" and b == ".vitest-cache" for a, b in zip(parts, parts[1:]))


PYCACHE = "__pycache__"
VITEST_CACHE = "node_modules/.vitest-cache"


def exempt_category(f, prefixes):
    """Why f is scope-exempt, as a summary key: the arm's own state-dir prefix, `__pycache__`, or
    `node_modules/.vitest-cache`; None when it is not exempt. Mirrors is_scope_exempt (B26)."""
    if prefixes:
        for p in prefixes:
            if f.startswith(p) or f + "/" == p:
                return p
    parts = f.split("/")
    if PYCACHE in parts:
        return PYCACHE
    if any(a == "node_modules" and b == ".vitest-cache" for a, b in zip(parts, parts[1:])):
        return VITEST_CACHE
    return None


def exempt_categories(prefixes):
    """Every key a scope_exempt_summary may hold for an arm with these prefixes."""
    return set(prefixes or ()) | {PYCACHE, VITEST_CACHE}


def summarize_exempt(files, prefixes):
    """{category: count} of exempt paths. A path that is scope-exempt but has no category is a bug in
    exempt_category (it must mirror is_scope_exempt): fail loudly, never write a summary that drops it."""
    out = {}
    for f in files:
        c = exempt_category(f, prefixes)
        assert c is not None, f"exempt path {f!r} has no category (exempt_category drifted from is_scope_exempt)"
        out[c] = out.get(c, 0) + 1
    return dict(sorted(out.items()))
