#!/usr/bin/env bash
# Vendored agent trees stay OUT of this repo (B2-P0, chela public split).
#
# Until B2 the repo carried a soul-skills install under .claude/ and .codex/ (the gate skill,
# its rules and the Codex prompt pointers), and this test checked that copy (chela#465).
# Those trees reference private repositories and are not part of chela: agents use the skills
# installed for them (~/.claude/skills, ~/.codex/skills), never a copy committed here.
# Invariant: no path under .claude/ or .codex/ is tracked — no file, no symlink, no gitlink,
# and no blob AT .claude or .codex itself — and .gitignore still ignores both roots, so a
# local agent install cannot be swept into a commit by `git add -A`.
# A force-add (`git add -f`) bypasses .gitignore; the index check is what catches that.
# Dependencies: bash + git + grep only. Allowlisted in ci/test-gate-dependencies.sh.
# Operates on the repository in the current directory.
set -euo pipefail

fail() { echo "VENDORED-SKILLS FAIL: $*"; exit 1; }

# Excerpts use `sed -n '1,Np'`, never `head -N`: head exits early and, under pipefail, the
# writer's SIGPIPE would abort the script before fail() prints.
if ! index=$(git ls-files --cached -- .claude .codex 2>&1); then
  fail "git ls-files failed: $index"
fi
if [ -n "$index" ]; then
  printf '%s\n' "$index" | sed -n '1,10p'
  fail "$(printf '%s\n' "$index" | wc -l | tr -d ' ') path(s) under .claude/ or .codex/ are tracked; agent skill trees must not be committed (use the installed skills)"
fi

# .gitignore must keep ignoring both roots. check-ignore reads every ignore source; --no-index
# makes it answer for the path itself even if something is tracked.
for root in .claude .codex; do
  git check-ignore -q --no-index -- "$root/" || fail "$root/ is not ignored by .gitignore; a local agent install could be committed"
done

echo "VENDORED-SKILLS ok: nothing tracked under .claude/ or .codex/, both roots ignored"
