#!/bin/sh
# Build the aok-compat fallback binaries for every guest target under
# opt/AOK/bundled/<libc>-<arch>/, following tools/build-bundled.sh.
#
# Usage: build-bundled-shims.sh [TARGET ...]
#   targets: glibc-{aarch64,x86_64,i386,riscv64} musl-{aarch64,x86_64,i386,riscv64}
#   default: all eight
#
# Uses zig cc (0.13+) for cross builds, or the host compiler when the host
# architecture and libc match the target. zig caches each target's libc on
# first use, so subsequent targets are fast.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
top=$(CDPATH='' cd -- "$here/../../../.." && pwd)
out=$top/opt/AOK/bundled
zig=${ZIG:-zig}

all_targets="glibc-aarch64 glibc-x86_64 glibc-i386 glibc-riscv64 musl-aarch64 musl-x86_64 musl-i386 musl-riscv64"
targets=${*:-$all_targets}

triple() {
    case $1 in
        musl-aarch64)   echo aarch64-linux-musl ;;
        musl-x86_64)    echo x86_64-linux-musl ;;
        musl-i386)      echo x86-linux-musl ;;
        musl-riscv64)   echo riscv64-linux-musl ;;
        glibc-aarch64)  echo aarch64-linux-gnu.2.17 ;;
        glibc-x86_64)   echo x86_64-linux-gnu.2.17 ;;
        glibc-i386)     echo i386-linux-gnu.2.17 ;;
        glibc-riscv64)  echo riscv64-linux-gnu.2.27 ;;
        *) return 1 ;;
    esac
}

build_one() {
    target=$1
    triple=$(triple "$target")
    mkdir -p "$out/$target"
    echo "== $target ($triple)"
    # Native build when host and target agree (fast on Alpine aarch64).
    host_arch=$(uname -m)
    host_libc=musl
    [ -e /lib/ld-musl-*.so.1 ] || host_libc=glibc
    if [ "$host_arch" = "${target#*-}" ] && [ "$host_libc" = "${target%%-*}" ] &&
            command -v cc >/dev/null 2>&1; then
        cc="${CC:-cc}"
        "$cc" -O2 -std=gnu11 -fPIC -shared -s -o "$out/$target/libaokcompat.so" \
            "$here/lib/compat_shim.c" "$here/lib/overlay_opts.c" -ldl
        "$cc" -O2 -std=gnu11 -s -o "$out/$target/aok-overlayfs" \
            "$here/lib/aok-overlayfs.c" "$here/lib/overlay_opts.c"
    else
        "$zig" cc -target "$triple" -O2 -std=gnu11 -fPIC -shared -s \
            -o "$out/$target/libaokcompat.so" \
            "$here/lib/compat_shim.c" "$here/lib/overlay_opts.c" -ldl
        "$zig" cc -target "$triple" -O2 -std=gnu11 -s \
            -o "$out/$target/aok-overlayfs" \
            "$here/lib/aok-overlayfs.c" "$here/lib/overlay_opts.c"
    fi
    chmod 755 "$out/$target/libaokcompat.so" "$out/$target/aok-overlayfs"
    ls -lh "$out/$target/libaokcompat.so" "$out/$target/aok-overlayfs"
}

for t in $targets; do
    build_one "$t"
done
