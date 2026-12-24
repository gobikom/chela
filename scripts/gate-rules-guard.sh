#!/usr/bin/env bash
# Gate-rules guard (chela#417) — the rules that gate this repo live INSIDE it.
#
# Since B2-P0 the repo tracks no agent tree at all: ci/test-vendored-skills.sh fails any
# commit that carries one, and agents use their installed gate skill. This guard stays as
# the labelled backstop: a PR that adds a gate layout anywhere still needs the label.
# The rest of this header describes the layout as it was when the tree was vendored.
#
# `<root>/skills/gate/` under any agent root (`.claude/`, `.codex/`, … — matched structurally, see is_gate_path) holds the rules (`rules/*.yaml`: `merge.required`, the LOC-budget
# policy, the review-artifact requirement) AND the code that loads and enforces them
# (`scripts/*.ts`, `SKILL.md`). All of it is force-added (`.claude/` is gitignored), so the
# same executor PR it constrains can edit it, and nothing mechanical noticed. This guard
# fails any PR that touches that tree — or the guard itself (see GUARDED_FILES) — unless the
# PR carries the `gate-rules-change` label: an explicit, visible acknowledgement on the PR,
# beside the diff, that a gate change is intended. The prose rule in `chela.yaml`
# (`merge.rules`: "any change to gate rules gets multi-agent review, never a review bypass")
# is the policy; this is its mechanical half.
#
# LIMITS, stated so nobody mistakes the control for more than it is:
#   1. It is an ACKNOWLEDGEMENT gate, not an independent-reviewer gate. The label is added by
#      whoever opens the PR. Code-owner review would be the independent control, and today it
#      cannot bite here for the reasons `.github/CODEOWNERS` already states: branch protection
#      on `main` is not enabled (`gh api repos/gobikom/chela/branches/main/protection` → 404),
#      and GitHub never requests review from a PR's own author, who is the sole author of every
#      PR in this repo. What this guard closes is the SILENT edit: a gate change riding along
#      in an unrelated PR without anyone saying so.
#   2. The check binds at merge only through safe-merge's CI-green gate, which an agent may
#      bypass with an audited `--skip-ci-check`. A label assertion inside safe-merge itself is
#      tracked as gobikom/ops#99; until then a red check costs one audited flag, not a merge.
#   3. The workflow file and this script are taken from the BASE branch (`pull_request_target`);
#      the PR's copy of either is never executed, and the guard's own files are in
#      GUARDED_FILES, so editing them is itself a gated change. The PR head is fetched as
#      objects only and read through `git diff --name-only`.
#   4. That base-branch guarantee is PROCESS-level. It holds only on an ephemeral runner: on
#      this repo's shared self-hosted runners a sibling ci.yml job executes head code as the
#      same user, in the same workspace and $HOME, and can plant a global git hook that fires
#      inside this job's own checkout. The workflow therefore runs on a GitHub-hosted runner,
#      and every git call below disables hooks and fsmonitor as belt-and-braces. Moving the
#      job back to `[self-hosted, openclaw]` reopens that hole (PR #425 security review).
#
# Usage: gate-rules-guard.sh <base-ref> <head-ref>
#   HAS_LABEL  env, "true" when the PR carries the label. The workflow computes it at RUN time
#              from the live PR (`gh pr view --json labels`), not from the event payload — a
#              `synchronize` run and a `labeled` run can race, and a payload snapshot taken
#              before the label was added reported `false` minutes after it existed (PR #425).
#              Anything other than the exact string `true` — unset, empty, `false`, `TRUE`,
#              `yes` — counts as NOT labelled.
# Diff is `base...head` (merge-base), so commits that landed on the base branch after the PR
# branched are not attributed to the PR. `--no-renames`: with rename detection a `git mv` out
# of the gate tree lists only the destination and the removal vanishes. `-z`: names arrive as
# raw NUL-terminated bytes (git never C-quotes under -z), so a non-ASCII or control-character
# filename cannot slip past the prefix match by being quoted (`"...\303\240..."` no longer
# starts with `.`). `core.quotepath=false` is belt-and-braces for the same property.
# No grep anywhere in the decision: the prefix match is a `case` and the own-files match is a
# string comparison, so there is no "no match" exit status to confuse with "grep failed".
# Operates on the git repository in the CURRENT directory.
set -euo pipefail
# Byte semantics for every match and fold below (#164 c3.1 round 2): `${x,,}` and glob classes
# follow LC_CTYPE, so without this the verdict would depend on the runner's locale (a Turkic
# locale lowercases `I` to U+0131; a UTF-8 one folds U+212A to `k`, C does not).
export LC_ALL=C

usage() { echo "usage: gate-rules-guard.sh <base-ref> <head-ref>   (env HAS_LABEL=true|false)" >&2; exit 2; }
[ $# -eq 2 ] || usage
BASE=$1
HEAD=$2
[ -n "$BASE" ] && [ -n "$HEAD" ] || usage

# STRUCTURAL match, not an enumeration of agent trees. Every runtime the skill installer
# can target (soul-skills src/cli/agents.ts: 19 trees today — .claude .codex .opencode
# .gemini .agents .agent .cursor .kilocode .roo .goose .factory .windsurf .cline .aider
# .continue .zed, .github/skills, bare skills/ …) lays the gate skill out as
# <root>/skills/<gate-skill>/ with an entry-point pointer <root>/commands/gate* or
# <root>/prompts/gate* (Codex: prompts/*.md; Gemini: commands/*.toml). Four review rounds
# (chela#465 → #470 r1 → r2 → r3) each found one more tree a hand-kept list had missed, so
# the list is gone: strip at most one leading root component and match the layout. Gate
# skills = the rules + loader (`gate`) and the skills that select/run the loader
# (`gate-update`, `gate-audit-artifact`). A pointer that picks the loader is the loader.
GATE_SKILLS=(gate gate-update gate-audit-artifact)
POINTER_DIRS=(commands command prompts prompt)
[ "${#GATE_SKILLS[@]}" -ge 1 ] && [ "${#POINTER_DIRS[@]}" -ge 1 ] \
  || { echo "GATE-RULES-GUARD FAIL: GATE_SKILLS/POINTER_DIRS built empty — refusing to run a guard with no coverage"; exit 1; }
GATE_PREFIX_LIST="**/skills/{$(IFS=,; echo "${GATE_SKILLS[*]}")}/, **/{commands,prompts}/**/gate*, .claude-plugin manifests, or a symlinked agent root/container"
LABEL='gate-rules-change'
# The guard's own files. A change to any of them is a change to what gets gated. Matched
# whole — `scripts/gate-rules-guard.sh.bak` or `docs/scripts/gate-rules-guard.sh` is not one.
GUARDED_FILES=(scripts/gate-rules-guard.sh ci/test-gate-rules-guard.sh .github/workflows/gate-rules-guard.yml)
# fold_path <path>: sets FOLDED to the path with ASCII A-Z folded to a-z (LC_ALL=C above makes
# `,,` ASCII-only). A default macOS or Windows checkout is case-insensitive, so `Tools/local-gates.sh`
# IS tools/local-gates.sh there and an exact compare would let the variant through (#164 c3.1).
# Non-ASCII aliases are not folded here, see is_alias_name. Kept byte-identical in both guards
# (ci/test-ci-integrity-guard.sh asserts it).
fold_path() {
  FOLDED=${1,,}
}
# is_alias_name <path>: true when a checkout may map the name onto a different, possibly
# guarded, file, so the path counts as guarded whatever it is called. Fail closed by structure,
# not by a per-character list (round 1 listed three letters; APFS also folds U+00DF, U+1E9E and the
# U+FB00-FB06 ligatures, so `ci/te<U+FB06>-loc-gate.sh` is ci/test-loc-gate.sh on a Mac):
#   - any non-ASCII byte (Unicode case folding and normalisation, HFS+ ignorable and other
#     zero-width code points). main tracks no non-ASCII path, so ordinary PRs never hit it.
#   - a component ending in `.` or a space (Win32 drops those: `PATCHES.md.` is PATCHES.md).
# Not covered: Windows 8.3 short names (`TOOLS~1`). Kept byte-identical in both guards.
is_alias_name() {
  case "$1" in *[![:ascii:]]*) return 0 ;; esac
  case "$1/" in *[.\ ]/*) return 0 ;; esac
  return 1
}
# Own files compared case-folded too: `Scripts/Gate-Rules-Guard.sh` is the guard on a
# case-insensitive checkout.
FOLDED_FILES=()
fold_guarded_files() {
  local g
  for g in "${GUARDED_FILES[@]}"; do fold_path "$g"; FOLDED_FILES+=("$FOLDED"); done
}
fold_guarded_files
is_guarded_file() {
  local g
  fold_path "$1"
  for g in "${FOLDED_FILES[@]}"; do [ "$FOLDED" = "$g" ] && return 0; done
  return 1
}
# LIMIT 4: no hooks, no fsmonitor, on every git call this script makes.
git_ro() { git -c core.hooksPath=/dev/null -c core.fsmonitor=false "$@"; }

LIST=$(mktemp)
trap 'rm -f "$LIST"' EXIT
if ! git_ro -c core.quotepath=false diff --no-renames --name-only -z "$BASE...$HEAD" > "$LIST"; then
  echo "GATE-RULES-GUARD FAIL: git diff $BASE...$HEAD failed — cannot tell whether the gate changed, so refusing"
  exit 1
fi

# is_gate_path <path>: suffix match at ANY depth (leading "/" added so one pattern covers
# the repo root and any nesting) — no root stripping. Why any depth: a repo-local Claude
# plugin source (`plugins/<n>/skills/gate/`, activated by `.claude-plugin/marketplace.json`
# `source:`) and the tree behind a symlinked agent root both sit deeper than one component
# (#470 round 4). Arms, all case-insensitive (fold_path; alias names are caught before this):
#   …/skills/<gate-skill>/…  and the bare …/skills/<gate-skill>   (directory → symlink swap)
#   …/skills | commands | command | prompts | prompt   bare containers (container → symlink)
#   …/{commands,command,prompts,prompt}/**/<basename gate*>   any depth, any extension
#   …/{commands,command,prompts,prompt}/<gate-skill>/…   a namespaced command (/gate:<x>)
#   …/.claude-plugin/{marketplace,plugin}.json          the manifest that activates a plugin tree
# Look-alikes that must NOT match: skills/gate-notes/, commands/gate-sub/nested.md,
# prompts/gates/. A second copy of the gate layout ANYWHERE in the repo is a gate change.
is_gate_path() {
  local p s d base
  fold_path "$1"; p=/$FOLDED
  for s in "${GATE_SKILLS[@]}"; do
    case "$p" in */skills/"$s"/?* | */skills/"$s") return 0 ;; esac
  done
  case "$p" in */skills) return 0 ;; esac
  for d in "${POINTER_DIRS[@]}"; do
    case "$p" in
      */"$d") return 0 ;;
      */"$d"/*)
        base=${p##*/}
        case "$base" in gate*) return 0 ;; esac
        for s in "${GATE_SKILLS[@]}"; do
          case "$p" in */"$d"/"$s"/*) return 0 ;; esac
        done
        ;;
    esac
  done
  case "$p" in */.claude-plugin/marketplace.json | */.claude-plugin/plugin.json) return 0 ;; esac
  return 1
}

# is_shallow_symlink <path>: a symlink (mode 120000 at HEAD) at depth ≤ 2 is a change to
# WHERE an agent loads skills from — a brand-new root added as a single symlinked entry
# (`ln -s /elsewhere .cursor`) produces a diff naming only `.cursor`, which no layout arm can
# see, and everything behind it never enters this repo's history (#470 round 4). Deleted
# paths are not at HEAD (ls-tree prints nothing) and fall through to the layout arms.
# A gitlink (submodule, 160000) counts too — versioned, fetchable content is strictly more
# functional than a link outside the repo. Read at HEAD, else at BASE, so REMOVING a
# symlinked/gitlinked root is a gate change as well. `--literal-pathspecs` + `--format`:
# no pathspec magic on a `:`-leading name, no line-splitting on a newline-bearing name.
# Depth ≤ 2 by design: every layout-bearing deeper symlink is caught by name (`…/skills/gate`),
# and chela loads instruction files from cwd ancestors, never descendant roots.
is_shallow_symlink() {
  case "$1" in */*/*) return 1 ;; esac
  local mode
  mode=$(git_ro --literal-pathspecs ls-tree -z --format='%(objectmode)' "$HEAD" -- "$1" 2>/dev/null | tr -d '\0')
  [ -n "$mode" ] || mode=$(git_ro --literal-pathspecs ls-tree -z --format='%(objectmode)' "$BASE" -- "$1" 2>/dev/null | tr -d '\0')
  case "$mode" in 120000 | 160000) return 0 ;; esac
  return 1
}

MATCHED=()
TOTAL=0
while IFS= read -r -d '' path; do
  TOTAL=$((TOTAL + 1))
  if is_alias_name "$path" || is_gate_path "$path" || is_guarded_file "$path" || is_shallow_symlink "$path"; then MATCHED+=("$path"); fi
done < "$LIST"

if [ "${#MATCHED[@]}" -eq 0 ]; then
  echo "GATE-RULES-GUARD ok: $TOTAL changed file(s) between $BASE and $HEAD, none under $GATE_PREFIX_LIST or among the guard's own files"
  exit 0
fi

if [ "${HAS_LABEL:-}" = "true" ]; then
  echo "GATE-RULES-GUARD ok: the gate changed and the PR carries the '$LABEL' label:"
  printf '    %q\n' "${MATCHED[@]}"
  exit 0
fi

echo "GATE-RULES-GUARD FAIL: this PR changes the gate that constrains this repo ($GATE_PREFIX_LIST or the guard itself) without the '$LABEL' label:"
printf '    %q\n' "${MATCHED[@]}"
echo "  (A non-ASCII name, or a path component ending in '.' or a space, always counts: a checkout"
echo "  can map it onto a gated file.)"
echo "  Gate rules and the code that enforces them are config that constrains the executor. A"
echo "  change to them must be visible as such on the PR, not ride along in an unrelated diff."
echo "  Either:"
echo "    - add the '$LABEL' label to the PR (the check re-runs on label events and reads the"
echo "      live label state), then make sure the multi-agent review artifact covers the gate"
echo "      diff — never a review bypass; or"
echo "    - move the gate change out of this PR."
exit 1
