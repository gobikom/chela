#!/usr/bin/env bash
# Fetch the vendored upstreams at the commits pinned in vendor/MANIFEST.md into
# $HOME/repos/agents/<name>, the path the MANIFEST "local:" hints and scripts/vendor-audit.sh
# read. A hosted runner has no such checkout, so before this step the audit's upstream
# cross-check and pin resolution were silently skipped (chela#362 review B, Important 1).
#
# The fetch is by commit SHA (shallow, depth 1): content-addressed, so what lands is exactly the
# pinned commit or the fetch fails. Public repos, no token needed.
#   thclaws   : reachable. Required: a failed fetch fails the job.
#   claw-code : the pin f77886a7... is NOT reachable on any public ref of instructkr/claw-code
#               ("not our ref", GitHub API: no commit found; checked 2026-12-22; chela#367).
#               The waiver is tied to that exact SHA: a failed fetch of it is a ::warning::
#               naming the waiver, never silent. After a re-pin the new SHA is not waived, so
#               a failed fetch of it fails the job. The ci.yml vendor step requires thclaws only
#               (VENDOR_AUDIT_REQUIRE_UPSTREAM).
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

# The one pin that is known to be unreachable, and so the only one that may be waived.
WAIVED_SHA=f77886a712461a464bec546c0edf9ef46821d146
export GIT_TERMINAL_PROMPT=0

fetch_pin() { # $1 = name, $2 = clone URL, $3 = required (1/0)
  local name=$1 url=$2 required=$3 sha dir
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
  elif [ "$required" = 1 ] || [ "$sha" != "$WAIVED_SHA" ]; then
    echo "::error::ci-fetch-upstreams: could not fetch upstream $name at ${sha:0:7} from $url"
    return 1
  else
    rm -rf "$dir"
    echo "::warning::ci-fetch-upstreams: pinned commit ${sha:0:7} of $name is not fetchable from $url; its upstream cross-check is waived (BLOBS.sha digest still enforced)"
  fi
}

fetch_pin thclaws https://github.com/thClaws/thClaws.git 1
fetch_pin claw-code https://github.com/instructkr/claw-code.git 0
