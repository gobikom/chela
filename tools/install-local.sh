#!/bin/sh
# Build chela and chela-tui from this checkout and install them, by default into ~/.local/bin.
# On macOS both are signed with tools/sign-macos.sh, and signed before they replace anything.
set -eu

fail() {
    echo "install-local: $*" >&2
    exit 1
}

[ "$#" -le 1 ] || fail "usage: tools/install-local.sh [destination directory]"
dest=${1:-${HOME:?}/.local/bin}
case $dest in /*) ;; *) dest=$PWD/$dest ;; esac
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo"

target=${CARGO_TARGET_DIR:-$repo/target}
built=$target/release
# Moved aside first, so that what is copied can only come from this build: CARGO_BUILD_TARGET
# or build.target would put the output elsewhere and leave older binaries here.
aside= stage=
cleanup() {
    for bin in chela chela-tui; do
        if [ -n "$aside" ] && [ -f "$aside/$bin" ] && [ ! -f "$built/$bin" ]; then
            mv -- "$aside/$bin" "$built/$bin"
        fi
    done
    rm -rf -- ${aside:+"$aside"} ${stage:+"$stage"}
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir -p -- "$built"
aside=$(mktemp -d "$built/.install-local.XXXXXX")
for bin in chela chela-tui; do
    [ ! -f "$built/$bin" ] || mv -- "$built/$bin" "$aside/$bin"
done
cargo build --release --locked --target-dir "$target" -p chela -p chela-tui
for bin in chela chela-tui; do
    [ -f "$built/$bin" ] ||
        fail "the build did not write $built/$bin (is CARGO_BUILD_TARGET or build.target set?); nothing was installed"
done

mkdir -p -- "$dest"
# Staged in the destination, so that each rename is atomic.
stage=$(mktemp -d "$dest/.install-local.XXXXXX")

for bin in chela chela-tui; do
    cp "$built/$bin" "$stage/$bin"
    chmod 755 "$stage/$bin"
    [ "$(uname -s)" != Darwin ] || sh "$repo/tools/sign-macos.sh" "$stage/$bin"
done
"$stage/chela" --version >/dev/null || fail "the new chela does not run; nothing was installed"
"$stage/chela-tui" --help >/dev/null || fail "the new chela-tui does not run; nothing was installed"

for bin in chela chela-tui; do
    mv -f "$stage/$bin" "$dest/$bin"
done

for bin in chela chela-tui; do
    [ "$(uname -s)" != Darwin ] || /usr/bin/codesign --verify --strict "$dest/$bin" ||
        fail "the signature does not verify: $dest/$bin"
done
echo "install-local: installed $("$dest/chela" --version) and chela-tui in $dest"
