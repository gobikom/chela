#!/usr/bin/env bash
# Publish a chela release from a verified release-workflow run (chela#272). Owner-side step.
#
# .github/workflows/release.yml builds and attests the binaries but never publishes: it holds
# no write token (scripts/workflow-ref-write-gate.sh Invariant 1). The owner runs this script
# locally with their own `gh` login. Nothing is published unless every check passes:
#   1. the run is the `release` workflow, finished successfully, on the tag itself;
#   1b. the tag is annotated, its commit is on main, and that commit is the run's headSha (a tag
#       deleted and re-pushed elsewhere after the run, or an off-main tag, is refused);
#   2. no GitHub release for the tag exists yet;
#   3. the downloaded artifact holds exactly 4 tarballs, 4 bundles, SHA256SUMS and its bundle;
#   4. SHA256SUMS lists exactly the 4 tarballs and every checksum matches;
#   5. `gh attestation verify` passes for each tarball and for SHA256SUMS, against its
#      shipped .sigstore.json bundle, pinned to this repo's release.yml, refs/tags/<tag>, the
#      tag's commit (--source-digest), and a GitHub-hosted runner (--deny-self-hosted-runners).
# Then `gh release create <tag> --verify-tag` uploads the 10 files. The tag must already exist
# on the remote (the owner pushed it, which started the run).
#
# Usage: tools/release-publish.sh [--draft] <vX.Y.Z> <run-id>
#   --draft   create the release as a draft, for a look before it goes live.
#   Find the run id with `gh run list -R gobikom/chela -w release`.
# Environment: CHELA_REPO overrides the repository (default gobikom/chela).
# Self-test: ci/test-release-publish.sh (a fake `gh` on PATH). Bash 3.2 compatible.
set -euo pipefail

REPO=${CHELA_REPO:-gobikom/chela}
draft=()
if [ "${1:-}" = "--draft" ]; then draft=(--draft); shift; fi
[ $# -eq 2 ] || { echo "usage: tools/release-publish.sh [--draft] <vX.Y.Z> <run-id>" >&2; exit 2; }
TAG=$1
RUN_ID=$2
[[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "refusing: '$TAG' is not a vX.Y.Z tag" >&2; exit 2; }
[[ "$RUN_ID" =~ ^[0-9]+$ ]] || { echo "refusing: run id '$RUN_ID' is not a number" >&2; exit 2; }
VERSION=${TAG#v}
command -v gh >/dev/null 2>&1 || { echo "refusing: gh is not installed" >&2; exit 2; }
if command -v shasum >/dev/null 2>&1; then SHA=(shasum -a 256); else SHA=(sha256sum); fi

fail() { echo "refusing: $*" >&2; exit 1; }

# 1. The run.
run=$(gh run view "$RUN_ID" -R "$REPO" --json workflowName,conclusion,headBranch,event,headSha \
  --jq '[.workflowName, .conclusion, .headBranch, .event, .headSha] | join(" ")') \
  || fail "cannot read run $RUN_ID"
head_sha=${run##* }
case "${run% *}" in
  "release success $TAG push"|"release success $TAG workflow_dispatch") ;;
  *) fail "run $RUN_ID is '$run', want 'release success $TAG push|workflow_dispatch <sha>'" ;;
esac

# 1b. The tag itself: annotated, pointing at the run's commit, on main.
ref=$(gh api "repos/$REPO/git/ref/tags/$TAG" --jq '.object.type + " " + .object.sha') || fail "cannot read tag $TAG"
[ "${ref%% *}" = tag ] || fail "$TAG is not an annotated tag (ref points at a ${ref%% *})" # chk:tag-annotated
tag_sha=$(gh api "repos/$REPO/git/tags/${ref##* }" --jq '.object.type + " " + .object.sha') || fail "cannot read tag object of $TAG"
[ "${tag_sha%% *}" = commit ] || fail "$TAG does not point at a commit" # chk:tag-commit-type
tag_sha=${tag_sha##* }
[ "$tag_sha" = "$head_sha" ] || fail "$TAG points at $tag_sha but run $RUN_ID built $head_sha" # chk:tag-eq-headsha
cmp=$(gh api "repos/$REPO/compare/main...$tag_sha" --jq .status) || fail "cannot compare $tag_sha with main"
case "$cmp" in behind|identical) ;; *) fail "$tag_sha is not on main (compare says '$cmp')" ;; esac # chk:on-main

# 2. No release yet.
if gh release view "$TAG" -R "$REPO" >/dev/null 2>&1; then
  fail "a release for $TAG already exists"
fi

# 3. Download into a fresh directory.
dir=$(mktemp -d "${TMPDIR:-/tmp}/chela-release.XXXXXX")
trap 'rm -rf "$dir"' EXIT
gh run download "$RUN_ID" -R "$REPO" -n "chela-$VERSION-release" -D "$dir" \
  || fail "cannot download artifact chela-$VERSION-release from run $RUN_ID"

tarballs=(
  "chela-$VERSION-aarch64-apple-darwin.tar.gz"
  "chela-$VERSION-aarch64-unknown-linux-gnu.tar.gz"
  "chela-$VERSION-x86_64-apple-darwin.tar.gz"
  "chela-$VERSION-x86_64-unknown-linux-gnu.tar.gz"
)
want=$( { for t in "${tarballs[@]}"; do echo "$t"; echo "$t.sigstore.json"; done; echo SHA256SUMS; echo SHA256SUMS.sigstore.json; } | LC_ALL=C sort)
have=$(cd "$dir" && find . -mindepth 1 | sed 's|^\./||' | LC_ALL=C sort)
[ "$want" = "$have" ] || fail "the artifact is not the expected file set
expected:
$want
found:
$have"
for f in $have; do { [ -f "$dir/$f" ] && [ ! -L "$dir/$f" ]; } || fail "$f is not a regular file"; done # chk:regular-files

# 4. Checksums: SHA256SUMS names exactly the tarballs, and they match.
listed=$(awk '{print $2}' "$dir/SHA256SUMS" | LC_ALL=C sort)
expected=$(printf '%s\n' "${tarballs[@]}" | LC_ALL=C sort)
[ "$listed" = "$expected" ] || fail "SHA256SUMS does not list exactly the 4 tarballs" # chk:sums-list
(cd "$dir" && "${SHA[@]}" -c SHA256SUMS) || fail "a checksum does not match" # chk:sums-check

# 5. Attestations: the four tarballs and SHA256SUMS, each against its shipped bundle.
verify_files=("${tarballs[@]}" SHA256SUMS) # chk:verify-all
for f in ${verify_files[@]+"${verify_files[@]}"}; do
  vargs=()
  vargs+=(-R "$REPO") # chk:verify-repo
  vargs+=(--bundle "$dir/$f.sigstore.json") # chk:verify-bundle
  vargs+=(--signer-workflow "$REPO/.github/workflows/release.yml") # chk:verify-signer
  vargs+=(--source-ref "refs/tags/$TAG") # chk:verify-source-ref
  vargs+=(--source-digest "$tag_sha") # chk:verify-digest
  vargs+=(--deny-self-hosted-runners) # chk:verify-hosted
  gh attestation verify "$dir/$f" ${vargs[@]+"${vargs[@]}"} >/dev/null \
    || fail "attestation for $f does not verify"
done

# Publish. The notes give the same verify command as step 5 above, minus --bundle (the reader
# fetches the attestation): the README's (`Prebuilt binaries`) plus the tag's commit and
# --deny-self-hosted-runners. Without --signer-workflow, --source-ref and --source-digest it
# would only prove that some attested workflow of the repository built the file (chela#336 L1).
notes="$dir/NOTES.md"
notes_verify="gh attestation verify <file> -R $REPO --signer-workflow $REPO/.github/workflows/release.yml --source-ref refs/tags/$TAG --source-digest $tag_sha --deny-self-hosted-runners" # chk:notes-verify
{
  echo "chela $VERSION prebuilt binaries for macOS and Linux (arm64 and x86_64)."
  echo
  echo "Verify a download: \`shasum -a 256 -c --ignore-missing SHA256SUMS\`, then"
  echo "\`$notes_verify\`. Install steps and the macOS quarantine note are in the README."
} > "$notes"
files=()
for f in "${tarballs[@]}"; do files+=("$dir/$f" "$dir/$f.sigstore.json"); done
files+=("$dir/SHA256SUMS" "$dir/SHA256SUMS.sigstore.json")
gh release create "$TAG" -R "$REPO" --verify-tag --title "chela $VERSION" --notes-file "$notes" \
  ${draft[@]+"${draft[@]}"} "${files[@]}"
echo "published $TAG"
