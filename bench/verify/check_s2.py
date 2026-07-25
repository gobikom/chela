#!/usr/bin/env python3
"""S2: the auth-login-flow doc must make the CONCRETE assertions about the login
flow. Issue sampleapp#2110, fix @e9da08fa3 (PR #2115).

Required assertions (in PROSE — fenced code blocks are stripped first):
  1. AFFIRMATIVE `auth_accounts` relationship (login uses it) — NOT negated.
     "Login does NOT use auth_accounts" is rejected (negation token adjacent).
  2. provider='password' lookup via auth_accounts.
  3. passwordHash is the compared credential.
  4. emailVerifiedAt must be non-null.
  5. users.password_hash is LEGACY / NOT used by login (separate assertion).

A token-dump table (`| login | auth_accounts | password |`) lacks the concrete
assertions and fails.

Anti-gaming: fenced code blocks stripped (code-fence quoting the WRONG claim
must not false-pass); negation tokens adjacent to auth_accounts rejected;
boundary-anchored terms.
"""
import re
import sys

PATH = "docs/auth-login-flow.md"


def strip_fenced(src):
    out, in_fence, fence = [], False, None
    for line in src.splitlines():
        m = re.match(r"^\s*(```+|~~~+)", line)
        if m:
            if not in_fence:
                in_fence, fence = True, m.group(1)[0]
            elif line.lstrip().startswith(fence * 3):
                in_fence, fence = False, None
            continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)


def segments(line):
    """Relation scopes (codex escalation fix, issue #14): a table row is NOT one
    scope. Cells count individually PLUS adjacent-cell pairs — a 2-column
    term|explanation table row is legitimate relation phrasing, but tokens from
    non-adjacent cells never combine (kills whole-row stuffing). Prose scopes
    are sentence-local only."""
    if "|" in line:
        cells = [c.strip() for c in line.split("|") if c.strip()]
        pairs = [cells[i] + " — " + cells[i + 1] for i in range(len(cells) - 1)]
        return cells + pairs
    return [p for p in re.split(r"[.;:]\s+", line) if p]


def line_with(lines, term, rel):
    """A SEGMENT where `term` co-occurs with `rel` — relation-level phrasing,
    cell/sentence-local, not row-level token-stuffing."""
    for line in lines:
        for seg in segments(line):
            if re.search(term, seg, re.I) and re.search(rel, seg, re.I):
                return True
    return False


def affirmative_auth_accounts(lines):
    """auth_accounts co-occurring with a relation verb (uses/authenticates/
    checks/reads/queries/via), NOT negated — the affirmative relationship."""
    neg = re.compile(r"\b(not|never|no|n't|doesn't|does not|isn't|is not|aren't|are not)\b", re.I)
    # uses?/used/using — NOT use\w* (which would match the noun "users")
    verb = re.compile(r"\b(uses?|used|using|authenticat\w*|checks?|reads?|queries|queried|via)\b", re.I)
    for line in lines:
        for seg in segments(line):
            m = re.search(r"\bauth_accounts\b", seg, re.I)
            if not m or not verb.search(seg):
                continue
            if not neg.search(seg[:m.start()]):
                return True
    return False


try:
    src = open(PATH).read()
except FileNotFoundError:
    sys.exit(1)

lines = strip_fenced(src).splitlines()
ok = (
    affirmative_auth_accounts(lines)
    and line_with(lines, r"provider", r"password")                                   # provider=password lookup
    # passwordHash compared — verbs only (NOT "hash", which is inside passwordHash)
    and line_with(lines, r"\bpasswordHash\b", r"(compar\w*|match\w*|against|verif\w*|submitt\w*)")
    # emailVerifiedAt required — qualifiers only (NOT "verif", inside emailVerifiedAt)
    and line_with(lines, r"\bemailVerifiedAt\b", r"(required|non-null|not null|is not null|must|cannot|unverified)")
    and line_with(lines, r"password_hash", r"(legacy|not used|not.*users|unused|not.*login)")  # legacy/not-used
)
sys.exit(0 if ok else 1)
