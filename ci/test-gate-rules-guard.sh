#!/usr/bin/env bash
# Self-test for the gate-rules guard (chela#417). Throwaway commits in a scratch clone; the
# working tree is never touched. Pure bash + git — no third-party module, no jq.
#
# Every rejection asserts on the guard's OUTPUT as well as its exit status: a guard that dies
# for an unrelated reason (a broken git call, say) exits non-zero too, and an exit-code-only
# check would score that as "correctly rejected". The message names the reason.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=$(pwd)
GATE="$REPO/scripts/gate-rules-guard.sh"
SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT

# No hooks on the clone either: the global core.hooksPath is exactly the surface LIMIT 4 in
# the guard's header is about, and a planted post-checkout hook would run here first.
git -c core.hooksPath=/dev/null clone --quiet --no-hardlinks --shared "$REPO" "$SCRATCH/work" \
  || { echo "SELF-TEST FAIL: could not create the scratch clone (see git's message above)"; exit 1; }
cd "$SCRATCH/work"
git config user.email selftest@chela.local
git config user.name "chela self-test"
# Inherited hook managers (lefthook et al) are not installed in the scratch clone.
mkdir -p "$SCRATCH/no-hooks"
git config core.hooksPath "$SCRATCH/no-hooks"
GATE_DIR='.claude/skills/gate'
RULES_DIR="$GATE_DIR/rules"
CODEX_GATE_DIR='.codex/skills/gate'
# This repo tracks no agent tree (B2-P0; ci/test-vendored-skills.sh), so BASE is a seed
# commit on the scratch clone that installs one: a rules file (the rename and delete cases
# need it), the codex mirror and the three codex /gate prompt pointers. Force-added, because
# both roots are gitignored. The guard is structural over any agent root, so the cases below
# hold whether or not this repo ever carries such a tree again.
REAL_RULES="$RULES_DIR/chela.yaml"
for f in "$REAL_RULES" "$GATE_DIR/SKILL.md" "$CODEX_GATE_DIR/rules/_default.yaml" \
         .codex/prompts/gate.md .codex/prompts/gate-update.md .codex/prompts/gate-audit-artifact.md; do
  mkdir -p "$(dirname "$f")"
  echo "# self-test seed" > "$f"
  git add -f -- "$f"
done
git commit --quiet --no-verify -m "self-test seed: an agent gate tree" \
  || { echo "SELF-TEST FAIL: could not commit the seed agent tree"; exit 1; }
BASE=$(git rev-parse HEAD)
git cat-file -e "$BASE:$REAL_RULES" || { echo "SELF-TEST FAIL: $REAL_RULES is not tracked at BASE; the rename/delete cases need it"; exit 1; }

# `.claude/` is gitignored in this repo — the seed above is force-added, so the
# fixtures must be too, or every "rules changed" case below silently becomes "no change".
commit_on() { # $1 = branch, $2... = files to touch
  git checkout --quiet -b "$1" "$BASE"
  shift
  for f in "$@"; do mkdir -p "$(dirname "$f")"; echo "# self-test" >> "$f"; git add -f -- "$f"; done
  git commit --quiet --no-verify -m "self-test"
}

fail() { echo "SELF-TEST FAIL: $*"; exit 1; }

# Runs the guard unlabelled and asserts it REJECTED for the guard's own reason, naming $2.
# Leaves the output in REJECT_OUT for any further assertion, so a case never re-runs the
# guard just to look at the text again.
REJECT_OUT=""
expect_reject() { # $1 = why (for the message), $2 = substring that must appear in the output, $3 = head (default HEAD)
  if REJECT_OUT=$(env -u HAS_LABEL "$GATE" "$BASE" "${3:-HEAD}" 2>&1); then fail "guard allowed: $1"; fi
  grep -q 'GATE-RULES-GUARD FAIL' <<<"$REJECT_OUT" || fail "guard rejected ($1) but not for its own reason: $REJECT_OUT"
  grep -qF -- "$2" <<<"$REJECT_OUT" || fail "guard rejected ($1) without naming '$2': $REJECT_OUT"
}
# Runs the guard unlabelled against $2 (default: BASE) and asserts it PASSED for the guard's
# own reason — the `ok:` line — not merely that it exited 0.
expect_ok() { # $1 = why (for the message), $2 = base ref (optional), $3 = head (default HEAD)
  local out
  out=$(env -u HAS_LABEL "$GATE" "${2:-$BASE}" "${3:-HEAD}" 2>&1) || fail "guard rejected: $1: $out"
  grep -q '^GATE-RULES-GUARD ok:' <<<"$out" || fail "guard passed ($1) without its ok line: $out"
}
# raw_commit <path>...: a commit on top of BASE adding each path, built in a private index and
# never checked out — a case variant cannot be made through a case-insensitive work tree (it
# lands on the existing file). Prints the commit id.
raw_commit() {
  local idx="$SCRATCH/raw-index" blob p
  rm -f "$idx"
  GIT_INDEX_FILE=$idx git read-tree "$BASE"
  blob=$(echo "# self-test" | git hash-object -w --stdin)
  for p in "$@"; do
    GIT_INDEX_FILE=$idx git -c core.ignorecase=false update-index --add --cacheinfo "100644,$blob,$p"
  done
  git commit-tree "$(GIT_INDEX_FILE=$idx git write-tree)" -p "$BASE" -m "self-test raw"
}

# 1. No rules change: allowed, with or without the label, and the ok line says how many files
#    it looked at (a vacuous "ok" over zero files would read differently).
commit_on feat/no-rules crates/chela-transport/src/__grg_a.rs
out=$(HAS_LABEL=false "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a PR that never touched the rules: $out"
grep -q '^GATE-RULES-GUARD ok: 1 changed file' <<<"$out" || fail "ok line did not report the file count: $out"
expect_ok "an unlabelled PR that never touched the gate"

# 2. Rules change + label: allowed, and the changed file is named in the output.
commit_on feat/rules-labelled "$RULES_DIR/__grg_b.yaml"
out=$(HAS_LABEL=true "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a labelled rules change: $out"
grep -q '__grg_b.yaml' <<<"$out" || fail "guard passed a labelled rules change without naming the file: $out"

# 3. Rules change, label absent: rejected, for its own reason, naming the file and the label.
commit_on feat/rules-silent "$RULES_DIR/__grg_c.yaml"
expect_reject "an unlabelled rules change" "__grg_c.yaml"
grep -q 'gate-rules-change' <<<"$REJECT_OUT" || fail "guard rejected without telling the author which label to add: $REJECT_OUT"

# 4. Only the exact string `true` counts. The workflow derives the flag from a live label
#    lookup; anything else is a wiring mistake, and a wiring mistake must fail closed.
#    (Still on feat/rules-silent, which has a rules change.)
for v in false TRUE True yes 1 'true ' ' true' 'true
'; do
  if out=$(HAS_LABEL="$v" "$GATE" "$BASE" HEAD 2>&1); then fail "guard accepted HAS_LABEL='$v' as labelled"; fi
  grep -q 'GATE-RULES-GUARD FAIL' <<<"$out" || fail "HAS_LABEL='$v' was rejected for the wrong reason: $out"
done

# 5. Path precision: the gate-tree match is anchored to the skill layout, not a loose substring/glob. Neither a look-alike directory
#    next to the gate skill nor the same path nested under another directory may trigger the
#    guard, while a file nested deeper under it must. The whole skill is guarded, not only
#    rules/: the loader in scripts/ decides which rules file applies and what it reports, so
#    an unlabelled edit there is a gate change too (PR #425 security review).
commit_on feat/lookalike .claude/skills/gate-notes/__grg_d.md .claude/skills/other/__grg_d.md
expect_ok "look-alike paths outside $GATE_DIR/"
# A second copy of the gate layout anywhere in the repo — even under docs/ — is a gate change
# (any-depth match, #470 round 4); it is no longer a look-alike.
commit_on feat/nested-copy "docs/$RULES_DIR/__grg_d.yaml"
expect_reject "the gate layout copied under docs/" "docs/$RULES_DIR/__grg_d.yaml"
commit_on feat/nested "$RULES_DIR/sub/__grg_e.yaml"
expect_reject "a rules file nested one directory deeper" "sub/__grg_e.yaml"
commit_on feat/gate-loader "$GATE_DIR/scripts/__grg_loader.ts" "$GATE_DIR/SKILL.md"
expect_reject "an unlabelled edit to the gate loader scripts" "__grg_loader.ts"

# 5b. The Codex mirror is the same gate for a Codex session. Rules, loader scripts and the
#     bare directory under .codex/skills/gate/ are guarded exactly like .claude/; look-alikes
#     next to it are not (chela#465 security review: the mirror was an unlabelled path in).
git cat-file -e "$BASE:$CODEX_GATE_DIR/rules/_default.yaml" || fail "$CODEX_GATE_DIR/rules/_default.yaml is not tracked at BASE; the codex cases need the mirror"
commit_on feat/codex-rules "$CODEX_GATE_DIR/rules/__grg_cx.yaml"
expect_reject "an unlabelled rules change in the codex mirror" "__grg_cx.yaml"
commit_on feat/codex-loader "$CODEX_GATE_DIR/scripts/__grg_cx_loader.ts"
expect_reject "an unlabelled edit to the codex gate loader scripts" "__grg_cx_loader.ts"
out=$(HAS_LABEL=true "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a labelled codex gate change: $out"
grep -q '^GATE-RULES-GUARD ok:' <<<"$out" || fail "labelled codex change passed without the ok line: $out"
grep -q '__grg_cx_loader.ts' <<<"$out" || fail "labelled codex change passed without naming the file: $out"
commit_on feat/codex-lookalike .codex/skills/gate-notes/__grg_cx.md .codex/prompts/recap.md .codex/skills/other/__grg_cx.md
expect_ok "look-alike paths outside $CODEX_GATE_DIR/"
# The Codex /gate prompts are the pointers that select the gate skill file — each asserted
# on its own so a gap in one cannot hide behind another.
for ptr in .codex/prompts/gate.md .codex/prompts/gate-update.md .codex/prompts/gate-audit-artifact.md; do
  git cat-file -e "$BASE:$ptr" || fail "$ptr is not tracked at BASE; the pointer case needs it"
  commit_on "feat/codex-pointer-$(basename "$ptr" .md)" "$ptr"
  expect_reject "an unlabelled edit to the codex prompt pointer $ptr" "$ptr"
done
# 5c. Coverage is STRUCTURAL over any agent root, not an enumeration of the trees that
#     exist today (#470 rounds 2-3 found .opencode/.gemini, then 14 more installer targets,
#     then .toml pointers, nested namespaces and container symlinks). Every layout arm is
#     asserted for several roots including ones with no gate tree yet, so a new runtime is
#     guarded from its first commit. Pointee skills are guarded too.
for root in .claude .codex .opencode .gemini .agents .agent .cursor .kilocode .roo .goose .factory .windsurf .cline .aider .continue .zed; do
  commit_on "feat/root-rules-$root" "$root/skills/gate/rules/__grg_tr.yaml"
  expect_reject "an unlabelled gate rules file under $root" "$root/skills/gate/rules/__grg_tr.yaml"
done
commit_on feat/copilot-and-bare-skills .github/skills/gate/rules/__grg_gh.yaml skills/gate/rules/__grg_bare.yaml
expect_reject "gate rules under .github/skills (copilot) and bare skills/ (openclaw root)" ".github/skills/gate/rules/__grg_gh.yaml"
grep -qF -- "skills/gate/rules/__grg_bare.yaml" <<<"$REJECT_OUT" || fail "bare skills/ gate rules not named: $REJECT_OUT"
commit_on feat/pointee-skill .claude/skills/gate-audit-artifact/SKILL.md .codex/skills/gate-update/__grg_pt.md
expect_reject "an unlabelled edit to a pointee gate skill" "gate-audit-artifact/SKILL.md"
grep -qF -- "gate-update/__grg_pt.md" <<<"$REJECT_OUT" || fail "codex gate-update pointee not named: $REJECT_OUT"
# Pointers: any extension (gemini writes .toml), any depth under commands/prompts (Claude
# namespaces subdirectories: /prp-core:gate), case-insensitive, singular dirs too.
commit_on feat/pointer-shapes .gemini/commands/gate.toml .claude/commands/prp-core/gate.md .cursor/commands/Gate.md .opencode/command/gate.md .agents/prompts/gate.MD
expect_reject "gate pointers in every shape" ".gemini/commands/gate.toml"
for f in .claude/commands/prp-core/gate.md .cursor/commands/Gate.md .opencode/command/gate.md .agents/prompts/gate.MD; do
  grep -qF -- "$f" <<<"$REJECT_OUT" || fail "pointer $f not named: $REJECT_OUT"
done
# Container directory replaced by a symlink (no tracked file underneath, so no deletion trips
# the guard): the bare container path must be named on its own line.
git checkout --quiet -b feat/commands-symlink "$BASE"
[ ! -e .claude/commands ] || fail ".claude/commands unexpectedly present before the symlink fixture (ln -s would nest instead of replace)"
mkdir -p docs/evil && echo "# evil" > docs/evil/gate.md
ln -s ../docs/evil .claude/commands
git add -f -- .claude/commands docs/evil/gate.md
git commit --quiet --no-verify -m "self-test"
expect_reject "the commands container replaced by a symlink" ".claude/commands"
grep -qxF -- "    .claude/commands" <<<"$REJECT_OUT" || fail "commands container bare path not printed on its own line: $REJECT_OUT"
# Look-alikes that must still pass: non-gate files under new roots, a gate-prefixed
# SUBDIRECTORY (basename does not start with gate), a non-dot root that is not stripped.
commit_on feat/new-runtime-lookalike .gemini/commands/recap.md .opencode/skills/gate-notes/__grg_x.md .agents/prompts/gates/__grg_y.md .claude/commands/gate-sub/nested.md
expect_ok "non-gate files under new roots and a gate-prefixed subdirectory"
# 5d. Any depth (#470 round 4): a repo-local plugin source, its activating manifest, a
#     second copy of the layout under a non-dot root, a namespaced /gate:<x> command, and a
#     brand-new agent root added as a single symlinked entry (nothing behind it ever enters
#     this repo's history) are all gate changes.
commit_on feat/plugin-tree plugins/prp-core/skills/gate/rules/__grg_pl.yaml plugins/prp-core/commands/gate.md .claude-plugin/marketplace.json docs/skills/gate/__grg_z.yaml .claude/commands/gate/rules.md
expect_reject "a plugin-source gate tree, its manifest, a second layout copy and a namespaced command" "plugins/prp-core/skills/gate/rules/__grg_pl.yaml"
for f in plugins/prp-core/commands/gate.md .claude-plugin/marketplace.json docs/skills/gate/__grg_z.yaml .claude/commands/gate/rules.md; do
  grep -qF -- "$f" <<<"$REJECT_OUT" || fail "$f not named: $REJECT_OUT"
done
git checkout --quiet -b feat/new-root-symlink "$BASE"
[ ! -e .cursor ] || fail ".cursor unexpectedly present before the root-symlink fixture"
ln -s /nonexistent .cursor
git add -f -- .cursor
git commit --quiet --no-verify -m "self-test"
expect_reject "a brand-new agent root added as a bare symlink" ".cursor"
grep -qxF -- "    .cursor" <<<"$REJECT_OUT" || fail "symlinked new root not printed on its own line: $REJECT_OUT"
git checkout --quiet -b feat/root-symlink-to-tree "$BASE"
mkdir -p docs/shadow/skills/gate/rules && echo "# shadow" > docs/shadow/skills/gate/rules/__grg_sh.yaml
ln -s docs/shadow .kilocode
git add -f -- .kilocode docs/shadow/skills/gate/rules/__grg_sh.yaml
git commit --quiet --no-verify -m "self-test"
expect_reject "an agent root symlinked to a tree that carries the gate layout" ".kilocode"
grep -qF -- "docs/shadow/skills/gate/rules/__grg_sh.yaml" <<<"$REJECT_OUT" || fail "shadow tree not named: $REJECT_OUT"
commit_on feat/deep-file-ok docs/notes/deep/__grg_deep.md
expect_ok "a deep ordinary file"
# Shallow ORDINARY files (depth ≤ 2, not symlinks) must still pass — proves the shallow-
# symlink arm reads the mode and does not reject every root-level file.
commit_on feat/shallow-file-ok README-__grg.md docs/__grg_shallow.md
expect_ok "shallow ordinary files at depth 1 and 2"
# A submodule (gitlink, 160000) as an agent root: versioned, fetchable content behind a single
# diff entry — same class as the symlink, caught by mode.
git checkout --quiet -b feat/new-root-gitlink "$BASE"
[ ! -e .roo ] || fail ".roo unexpectedly present before the gitlink fixture"
GITLINK_SHA=$(git rev-parse HEAD)
git update-index --add --cacheinfo "160000,$GITLINK_SHA,.roo"
printf '[submodule ".roo"]\n\tpath = .roo\n\turl = https://example.invalid/shadow.git\n' > .gitmodules
git add -f -- .gitmodules
git commit --quiet --no-verify -m "self-test"
expect_reject "a brand-new agent root added as a submodule (gitlink)" ".roo"
# Removing a symlinked root that landed earlier is a gate change too (mode read at BASE).
git checkout --quiet -b base-with-symlink-root "$BASE"
ln -s /nonexistent .goose
git add -f -- .goose
git commit --quiet --no-verify -m "self-test base"
SYM_BASE=$(git rev-parse HEAD)
git checkout --quiet -b feat/remove-symlink-root "$SYM_BASE"
git rm --quiet --cached -- .goose
rm -f .goose
git commit --quiet --no-verify -m "self-test"
if out=$(env -u HAS_LABEL "$GATE" "$SYM_BASE" HEAD 2>&1); then fail "guard allowed the removal of a symlinked agent root: $out"; fi
grep -qxF -- "    .goose" <<<"$out" || fail "removed symlinked root not printed on its own line: $out"
# A `:`-leading symlink name must not be swallowed by pathspec magic.
git checkout --quiet -b feat/colon-symlink "$BASE"
ln -s /nonexistent ':cursor'
git --literal-pathspecs add -f -- ':cursor'
git commit --quiet --no-verify -m "self-test"
expect_reject "a symlinked root whose name starts with a colon" ":cursor"

# 6. Merge-base diff: a rules change that landed on the BASE branch after the PR branched is
#    not the PR's change and must not be attributed to it.
git checkout --quiet -b base-moved "$BASE"
mkdir -p "$RULES_DIR"
echo "# base moved" >> "$RULES_DIR/__grg_f.yaml"
# Fixture steps are separate statements, not an `&&` chain: under set -e a failing left-hand
# side of `&&` does not abort, and the case would then fail blaming the guard for a commit
# that was never made.
git add -f -- "$RULES_DIR/__grg_f.yaml"
git commit --quiet --no-verify -m "base moved"
# `HEAD` is resolved against whatever this clone has checked out — put it back on the clean
# feature branch before diffing against the moved base.
git checkout --quiet feat/no-rules
expect_ok "a base-branch rules change must not be attributed to the PR (two-dot diff?)" base-moved

# 7. A rules file MOVED out of rules/ is a rules change. Under rename detection the diff lists
#    only the destination, so the removal from rules/ would vanish; --no-renames keeps it.
git checkout --quiet -b feat/rename-out "$BASE"
git mv "$REAL_RULES" chela-relocated.yaml
git commit --quiet --no-verify -m "self-test"
expect_reject "a rules file renamed out of rules/" "chela.yaml"

# 8. A rules file DELETED is a rules change. Pinned so a future --diff-filter that drops D
#    cannot silently exempt deletions.
git checkout --quiet -b feat/delete-rules "$BASE"
git rm --quiet -- "$REAL_RULES"
git commit --quiet --no-verify -m "self-test"
expect_reject "a deleted rules file" "chela.yaml"

# 9. Filenames that git would C-quote must still match: non-ASCII (quoted under the default
#    core.quotepath), a control character, and a newline (both quoted regardless of
#    quotepath). Quoting turns the line into `"..."`, which no longer starts with `.`, and a
#    newline would split one path into two lines — -z closes both.
commit_on feat/non-ascii "$RULES_DIR/__grg_règles.yaml"
expect_reject "a rules file with a non-ASCII name" "gles.yaml"
commit_on feat/control-char "$RULES_DIR/__grg_tab	name.yaml"
expect_reject "a rules file with a tab in its name" "name.yaml"
commit_on feat/newline-name "$RULES_DIR/__grg_new
line.yaml"
expect_reject "a rules file with a newline in its name" "line.yaml"

# 10. The guard's own files are guarded: a PR editing the script, its self-test, or its
#     workflow without the label is rejected — the guard cannot be quietly rewritten.
for own in scripts/gate-rules-guard.sh ci/test-gate-rules-guard.sh .github/workflows/gate-rules-guard.yml; do
  commit_on "feat/own-$(basename "$own" | tr -c 'A-Za-z0-9\n' '-')" "$own"
  expect_reject "an unlabelled edit to $own" "$own"
done
#     ...and matched whole: look-alikes next to or below them are ordinary files.
commit_on feat/own-lookalike scripts/gate-rules-guard.sh.bak docs/scripts/gate-rules-guard.sh
expect_ok "look-alikes of the guard's own files"

# 10b. #164 c3.1: own files match case-folded (a case-insensitive checkout writes the variant
#      onto the guarded file), and the layout match folds the non-ASCII letters that land on
#      an ASCII one (U+017F -> s, U+0131 -> i). printf %q escapes those, so assert on the tail.
for v in Scripts/Gate-Rules-Guard.sh CI/test-gate-rules-guard.sh .GitHub/workflows/gate-rules-guard.yml; do
  head=$(raw_commit "$v")
  expect_reject "a case variant $v" "$v" "$head"
done
# Round 2: any non-ASCII name counts (APFS also folds U+00DF, U+1E9E and the U+FB00-FB06
# ligatures; zero-width code points are invisible), as does a component ending in `.` or a
# space (Win32 drops them). Each needle is an ASCII part of the %q-escaped name.
for v in $'.claude/\xc5\xbfkills/gate/rules/x.yaml|gate/rules/x.yaml' $'.codex/sk\xc4\xb1lls/gate/SKILL.md|gate/SKILL.md' \
         $'ci/te\xef\xac\x86-gate-rules-guard.sh|-gate-rules-guard.sh' $'.github/work\xef\xac\x82ows/gate-rules-guard.yml|ows/gate-rules-guard.yml' \
         $'scripts/gate-rules-guard.sh\xe2\x80\x8b|scripts/gate-rules-guard.sh' 'scripts/gate-rules-guard.sh.|scripts/gate-rules-guard.sh' \
         '.claude/skills/gate /SKILL.md|SKILL.md'; do
  head=$(raw_commit "${v%|*}")
  expect_reject "an alias name (${v#*|})" "${v#*|}" "$head"
done

# 10c. The gate directory turned into a symlink shows up as the bare path `.claude/skills/gate`
#      (no trailing slash) plus a deletion per file. The deletions already trip the guard, so
#      the rejection alone proves nothing about the bare-path arm: the assertion is that the
#      bare path is printed as its OWN line, which only that arm can produce.
git checkout --quiet -b feat/gate-symlink "$BASE"
git rm -r --quiet -- "$GATE_DIR"
mkdir -p "$(dirname "$GATE_DIR")"  # git rm drops the emptied parent; the seed has no sibling skill
ln -s /nonexistent "$GATE_DIR"
git add -f -- "$GATE_DIR"
git commit --quiet --no-verify -m "self-test"
expect_reject "the gate directory replaced by a symlink" "$GATE_DIR"
grep -qxF -- "    $GATE_DIR" <<<"$REJECT_OUT" \
  || fail "guard rejected the symlink swap but never named the bare path $GATE_DIR on its own line (deletions only?): $REJECT_OUT"

# 11. Usage errors: missing or empty arguments exit 2 with the usage line, never pass.
ec=0; out=$("$GATE" 2>&1) || ec=$?
[ "$ec" -eq 2 ] || fail "no arguments exited $ec, expected 2"
grep -q '^usage: gate-rules-guard.sh' <<<"$out" || fail "no-argument call did not print the usage line: $out"
ec=0; "$GATE" "$BASE" > /dev/null 2>&1 || ec=$?
[ "$ec" -eq 2 ] || fail "one argument exited $ec, expected 2"
ec=0; "$GATE" "" HEAD > /dev/null 2>&1 || ec=$?
[ "$ec" -eq 2 ] || fail "empty base ref exited $ec, expected 2"
ec=0; "$GATE" "$BASE" "" > /dev/null 2>&1 || ec=$?
[ "$ec" -eq 2 ] || fail "empty head ref exited $ec, expected 2"

# 12. A diff that cannot be computed is exit 1 with its own message — not a pass, not a bare
#     git error, and not the usage code. Refs are data: a ref that would create a file if
#     evaluated must leave the filesystem untouched.
rm -f "$SCRATCH/pwned"
ec=0; out=$("$GATE" "\$(touch $SCRATCH/pwned)" HEAD 2>&1) || ec=$?
[ "$ec" -eq 1 ] || fail "a garbage base ref exited $ec, expected 1: $out"
grep -q 'GATE-RULES-GUARD FAIL: git diff' <<<"$out" || fail "an unresolvable ref was not reported as a diff failure: $out"
[ -e "$SCRATCH/pwned" ] && fail "a ref argument was evaluated as code"

echo "SELF-TEST ok: gate-rules guard passes clean PRs and labelled gate changes; rejects silent changes to rules/, the loader scripts and SKILL.md, renames out of the gate tree, deletions, C-quotable filenames and edits to its own files (matched whole, case-folded); matches only the exact label flag and the gate skill/pointer layout (case-insensitive, any agent root); diffs from the merge-base; fails closed on usage (2) and diff (1) errors; treats refs as data"
