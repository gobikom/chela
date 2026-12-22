#!/usr/bin/env bash
# Fetch the vendored upstreams at the commits pinned in vendor/MANIFEST.md into
# $HOME/repos/agents/<name>, the path the MANIFEST "local:" hints and scripts/vendor-audit.sh
# read. A hosted runner has no such checkout, so before this step the audit's upstream
# cross-check and pin resolution were silently skipped (chela#362 review B, Important 1).
#
# The fetch is by commit SHA (shallow, depth 1): content-addressed, so what lands is exactly the
# pinned commit or the fetch fails. Public repos, no token needed.
#   thclaws, claw-code : both reachable, both required: a failed fetch fails the job.
#               (claw-code was re-pinned from the unreachable f77886a7... to a public main
#               commit with byte-identical vendored blobs; chela#367. No waiver remains.)
set -euo pipefail
cd "$(dirname "$0")/.."

# CI only: outside GitHub Actions the developer's own ~/repos/agents clones are the upstreams
# (tools/local-gates.sh runs this step too), and this script must never touch them.
if [ "${GITHUB_ACTIONS:-}" != true ]; then
  echo "ci-fetch-upstreams: not running in GitHub Actions; leaving any local upstream clones as they are"
  exit 0
fi

root="${HOME:?HOME is not set}/repos/agents"
manifest=vendor/MANIFEST.md

pin_of() { # $1 = name -> the 40-hex pinned SHA in the MANIFEST "Upstream pins" row
  awk -F'|' -v n="$1" '{ name=$2; gsub(/ /, "", name); if (name == n) { sha=$4; gsub(/[ `]/, "", sha); print sha; exit } }' "$manifest"
}

export GIT_TERMINAL_PROMPT=0

fetch_pin() { # $1 = name, $2 = clone URL (every upstream is required)
  local name=$1 url=$2 sha dir
  sha=$(pin_of "$name")
  if ! [[ $sha =~ ^[0-9a-f]{40}$ ]]; then
    echo "::error::ci-fetch-upstreams: no 40-hex pin for $name in $manifest"
    return 1
  fi
  dir="$root/$name"
  mkdir -p "$dir"
  git init -q "$dir"
  if timeout 120 git -C "$dir" fetch -q --depth=1 "$url" "$sha" 2>/dev/null && git -C "$dir" cat-file -e "${sha}^{commit}" 2>/dev/null; then
    echo "ci-fetch-upstreams: $name pinned commit ${sha:0:7} fetched into $dir"
  else
    echo "::error::ci-fetch-upstreams: could not fetch upstream $name at ${sha:0:7} from $url"
    return 1
  fi
}

fetch_pin thclaws https://github.com/thClaws/thClaws.git
fetch_pin claw-code https://github.com/instructkr/claw-code.git
