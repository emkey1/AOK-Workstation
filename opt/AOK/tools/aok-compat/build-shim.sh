#!/bin/sh
# Build the aok-compat fallback binaries in a guest root (musl or glibc).
# Usage: build-shim.sh [DEST]   (default /usr/local/lib/aok-compat)
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
dest=${1:-/usr/local/lib/aok-compat}
mkdir -p "$dest"
${CC:-cc} -O2 -std=gnu11 -fPIC -shared -s -o "$dest/libaokcompat.so" \
    "$here/lib/compat_shim.c" "$here/lib/overlay_opts.c" -ldl
${CC:-cc} -O2 -std=gnu11 -s -o "$dest/aok-overlayfs" \
    "$here/lib/aok-overlayfs.c" "$here/lib/overlay_opts.c"
