#!/usr/bin/env bash
# Refuse a tracked `.cargo` anywhere in the repo (#164, owner decision 2026-12-28: it has none and
# shall have none). Cargo reads `.cargo/config` and `.cargo/config.toml` from the working directory
# and every directory above it, and such a file can name a program that cargo starts (a rustc
# wrapper, a runner, a linker), so it must be refused before the first cargo call.
#
# The whole component is refused, not only the two file names, as ci/test-ci-provision.sh B4 already
# does later in one job: that covers a `.cargo` that is a symlink or a submodule, and any spelling of
# the file name. Any letter case counts (macOS and Windows fold it), and so does a trailing dot or
# space (Windows drops it); the pattern is wider than that, so a name such as `.cargo.md` is refused
# too. The git index is read, so an untracked local file is not seen, nor is a
# config above the repo root or in CARGO_HOME: neither can come from a pull request.
#
# Run by scripts/ci-provision.sh and ci/provision-toolchain.sh, one of which is the first step after
# checkout of every job that builds (P14 in ci/test-ci-provision.sh). Silent when there is nothing
# to refuse; a failing git is a refusal. Self-test: ci/test-ci-provision.sh (CC cases).
set -euo pipefail
unset CDPATH
cd "$(dirname "$0")/.."

if ! found=$(git --no-literal-pathspecs ls-files -- ':(top,glob,icase)**/.cargo' ':(top,glob,icase)**/.cargo/**' \
  ':(top,glob,icase)**/.cargo[. ]*' ':(top,glob,icase)**/.cargo[. ]*/**'); then
  echo "::error::refuse-cargo-config: git ls-files failed, so a tracked .cargo cannot be ruled out"
  exit 1
fi
if [ -n "$found" ]; then
  echo "::error::refuse-cargo-config: this repo tracks no .cargo (cargo would run what its config names); remove:"
  # Text before each name, and no `##[`: a name must not read as a workflow command to the runner.
  sed -n -e 's/##\[/#_[/g' -e '1,20s/^/refuse-cargo-config: tracked: /p' <<<"$found"
  exit 1
fi
