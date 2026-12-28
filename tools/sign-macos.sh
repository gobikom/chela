#!/bin/sh
# Sign a chela or chela-tui binary with macOS hardened runtime (ad hoc, no entitlements), so that it
# can offer --approval-channel (chela) or --answer-approvals (chela-tui). A plain cargo build or download cannot. Run it again
# after every rebuild or update.
set -eu

fail() {
    echo "sign-macos: $*" >&2
    exit 1
}

[ "$(uname -s)" = Darwin ] || fail "macOS only"
[ "$#" -eq 1 ] || fail "usage: tools/sign-macos.sh <path to chela or chela-tui>"
bin=$1
case $bin in -*) bin=./$bin ;; esac
[ -f "$bin" ] || fail "no such file: $bin"
# codesign signs any file; only an executable program gets a runtime flag that means something.
/usr/bin/file -bL "$bin" | grep -q '^Mach-O .*executable' || fail "not a Mach-O executable: $bin"

/usr/bin/codesign --force --sign - --options runtime "$bin" || fail "codesign failed: $bin"
/usr/bin/codesign --verify --strict "$bin" || fail "the signature does not verify: $bin"
/usr/bin/codesign --display --verbose "$bin" 2>&1 |
    grep -Eq 'flags=0x[0-9a-f]+\(([a-z-]+,)*runtime[,)]' ||
    fail "signed, but the hardened runtime flag is missing: $bin"
echo "sign-macos: signed with hardened runtime: $bin"
