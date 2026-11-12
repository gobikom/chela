#!/usr/bin/env bash
# Vendored soul-skills integrity (chela#465 review). The gate skill under .claude/skills/gate
# (and its .codex mirror) is the config that constrains this repo's merges, and a skill sync
# replaces it wholesale. Nothing else in CI executes those files, so a sync that ships a
# broken script, drops the repo-local rules from one agent tree, or bakes a foreign checkout
# path into the .codex pointers would merge green. This test fails closed on each of those.
#
#   0. No symlink or gitlink committed anywhere under .claude or .codex (index), no disk
#      symlink at the .claude/.codex roots or inside the three vendored trees (.claude/skills,
#      .codex/skills, .codex/prompts) — dev-local untracked symlinks elsewhere are allowed
#      (#476) — and the three vendored trees are tracked.
#   1. The vendored gate tests run and pass (both agent trees), in a private TMPDIR.
#   2. .codex/skills/gate/rules/ is byte-identical to .claude/skills/gate/rules/ — the
#      Codex runtime resolves rules relative to ITS OWN script dir (detect-project.ts), so a
#      missing chela.yaml there silently degrades /gate to _default.
#   3. Every installed Codex skill has exactly one .codex/prompts/<skill>.md pointer whose
#      pointer line is EXACTLY the canonical one for that skill (the installer embeds
#      `process.cwd()`, so a sync run from a worktree or on another host points every
#      Codex skill at a foreign, unguarded file). Equality, not prefix: no traversal, no
#      appended second pointer, no pointer at a skill that does not exist.
#   4. The gate*/scripts and gate*/rules subtrees are identical between the two agent trees,
#      compared in BOTH directions without following symlinks; a symlink anywhere in them
#      is itself a failure.
# Dependencies: bun (hard-fails when absent — never skips), plus coreutils diff/find/grep/awk and git.
# No third-party Python module, no jq/yq: allowlisted in ci/test-gate-dependencies.sh.
# Operates on the repository in the current directory.
set -euo pipefail
shopt -s nullglob

fail() { echo "VENDORED-SKILLS FAIL: $*"; exit 1; }
# Excerpts use `sed -n '1,Np'`, never `head -N`: head exits after N lines, the writer then
# dies of SIGPIPE, and under pipefail + set -e the script aborts BEFORE fail() prints
# (round-5 review: 3000 committed symlinks produced exit 141 and no message).
# First YAML frontmatter block only (line 1 must be ---, closed by --- or the YAML `...`
# document-end marker); CR stripped so a CRLF file is parsed, not silently treated as
# frontmatter-less. A `hidden: true` in the prose body must not switch the pointer
# requirement off (round-4 review).
frontmatter() { awk '{ sub(/\r$/, "") } NR==1 && $0 != "---" {exit} NR>1 && ($0 == "---" || $0 == "...") {exit} NR>1' "$1"; }

CANON=/home/goko/repos/agents/chela
CLAUDE=.claude/skills
CODEX=.codex/skills
PROMPTS=.codex/prompts

for d in "$CLAUDE/gate" "$CODEX/gate" "$CLAUDE/gate/rules" "$CODEX/gate/rules" "$CLAUDE/gate/scripts/__tests__" "$CODEX/gate/scripts/__tests__" "$PROMPTS"; do
  [ -d "$d" ] || fail "$d missing — a check that would have covered it cannot run"
done
# 0. DISK: no symlink at the roots themselves (.claude/.codex) or inside the vendored trees
# (.claude/skills, .codex/skills, .codex/prompts). Dev-local untracked symlinks under
# .claude/agents/, .claude/commands/, .claude/hooks/ (PRP framework installs) are allowed —
# they are gitignored and never reach CI (chela#476).
# INDEX: full .claude/.codex scan (mode 120000/160000) — committed symlinks anywhere are bad.
for root in .claude .codex; do
  [ ! -L "$root" ] || fail "$root itself is a symlink"
done
if ! links=$(find "$CLAUDE" "$CODEX" "$PROMPTS" -type l 2>&1); then fail "find failed while scanning for symlinks: $links"; fi
[ -z "$links" ] || { printf '%s\n' "$links" | sed -n '1,5p'; fail "symlink inside a vendored skill tree"; }
if ! index=$(git ls-files -s -- .claude .codex 2>&1); then fail "git ls-files failed: $index"; fi
ilinks=$(printf '%s\n' "$index" | awk '$1 == "120000" || $1 == "160000" {print $4}' | sed -n '1,5p')
[ -z "$ilinks" ] || { printf '%s\n' "$ilinks"; fail "symlink or gitlink committed inside a vendored agent root"; }
# A blob at .claude or .codex empties every pathspec beneath it; absence must itself fail.
for p in "$CLAUDE" "$CODEX" "$PROMPTS"; do
  n=$(printf '%s\n' "$index" | awk -v p="$p/" 'index($4, p) == 1' | wc -l)
  [ "$n" -gt 0 ] || fail "$p has no tracked files — the vendored tree is not in the index"
done
command -v bun >/dev/null 2>&1 || fail "bun not on PATH — the vendored gate tests cannot run (add ~/.bun/bin to the CI PATH; do not skip)"

# 1. vendored gate tests, both trees, private TMPDIR (plan-walk.test.ts writes under $TMPDIR).
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
for tree in "$CLAUDE" "$CODEX"; do
  # Bun's default 5000 ms is a per-test wall-clock budget, not a CPU budget;
  # plan-walk --verify spawns a second Bun process. Allow 30 s under CI contention
  # while still failing a hung gate test rather than silently skipping it.
  out=$(TMPDIR="$scratch" bun test --timeout 30000 "./$tree/gate/scripts/__tests__/" 2>&1) || { echo "$out" | tail -20; fail "gate tests failed under $tree"; }
  grep -qE '^ *[1-9][0-9]* pass' <<<"$out" || { echo "$out" | tail -5; fail "no tests collected under $tree/gate/scripts/__tests__"; }
  grep -qE '^ *0 fail' <<<"$out" || { echo "$out" | tail -20; fail "gate tests reported failures under $tree"; }
done

# 2. rules mirror (no symlink following; both directions).
[ -f "$CLAUDE/gate/rules/chela.yaml" ] || fail "repo-local rules file $CLAUDE/gate/rules/chela.yaml missing (soul-skills#170)"
if ! out=$(diff -r --no-dereference "$CLAUDE/gate/rules" "$CODEX/gate/rules" 2>&1); then
  printf '%s\n' "$out" | sed -n '1,20p'
  fail "$CODEX/gate/rules differs from $CLAUDE/gate/rules (a Codex /gate would fall back to _default)"
fi

# 3. pointers: one per installed Codex skill, exactly the canonical line, target exists.
skills=("$CODEX"/*/)
[ "${#skills[@]}" -gt 0 ] || fail "no skill directories under $CODEX"
# Enumerated with find, not the glob: without dotglob a `.name.md` prompt would escape
# the audit entirely, and with dotglob `..md`/`...md` would satisfy `-d "$CODEX/.."`.
# Dot-named prompts are rejected outright below (round-5 security review).
mapfile -t prompts < <(find "$PROMPTS" -maxdepth 1 -name '*.md' \( -type f -o -type l \) | sort)
[ "${#prompts[@]}" -gt 0 ] || fail "no $PROMPTS/*.md found — the pointer check would verify nothing"
# The installer emits a prompt for every skill except those marked `hidden: true` in their
# frontmatter (ping-reply: invoked by the reply hook, not by a person).
visible=0
for dir in "${skills[@]}"; do
  n=$(basename "$dir")
  [ -f "$dir/SKILL.md" ] || fail "$dir/SKILL.md missing"
  if grep -qE '^hidden:[[:space:]]*true([[:space:]]*#.*)?[[:space:]]*$' <<<"$(frontmatter "$dir/SKILL.md")"; then
    [ ! -f "$PROMPTS/$n.md" ] || fail "$PROMPTS/$n.md exists for hidden skill '$n'"
    continue
  fi
  visible=$((visible + 1))
  [ -f "$PROMPTS/$n.md" ] || fail "$PROMPTS/$n.md missing — Codex cannot reach skill '$n'"
done
[ "$visible" -gt 0 ] || fail "every skill under $CODEX is hidden — frontmatter unreadable?"
for f in "${prompts[@]}"; do
  n=$(basename "$f" .md)
  case "$n" in .* | *[!A-Za-z0-9_-]*) fail "$f: illegal prompt name '$n' (skill names are [A-Za-z0-9_-])" ;; esac
  [ -d "$CODEX/$n" ] || fail "$f points at skill '$n' which is not installed under $CODEX"
  hits=$(grep -c 'Read the skill file at ' "$f" || true)
  [ "$hits" = 1 ] || fail "$f: expected exactly 1 pointer line, found $hits"
  grep -qxF "Read the skill file at $CANON/$CODEX/$n/SKILL.md and follow ALL instructions in it." "$f" \
    || fail "$f: pointer line is not the canonical one for skill '$n' ($CANON/$CODEX/$n/SKILL.md)"
done

# 4. gate*/scripts and gate*/rules identical across trees, both directions, symlinks refused.
for skill in gate gate-audit-artifact gate-update; do
  for sub in scripts rules; do
    a="$CLAUDE/$skill/$sub"; b="$CODEX/$skill/$sub"
    [ -e "$a" ] || [ -e "$b" ] || continue
    [ -d "$a" ] || fail "$a missing while $b exists"
    [ -d "$b" ] || fail "$b missing while $a exists"
    links=$(find "$a" "$b" -type l | sed -n '1,5p')
    [ -z "$links" ] || { echo "$links"; fail "symlink inside a vendored gate tree"; }
    if ! out=$(diff -r --no-dereference "$a" "$b" 2>&1); then
      printf '%s\n' "$out" | sed -n '1,10p'
      fail "$skill/$sub differs between $CLAUDE and $CODEX"
    fi
  done
done

echo "VENDORED-SKILLS ok: gate tests pass in both trees, rules mirrored, ${#prompts[@]} pointers canonical for ${#skills[@]} skills"
