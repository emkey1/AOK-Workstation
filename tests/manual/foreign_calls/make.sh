#!/bin/sh
# Writes tests/manual/seccomp_foreign_elf.h from payload.c. Needs clang and
# lld for every target (Homebrew's llvm and lld; CLANG and LLD name others).
set -e
here=$(cd "$(dirname "$0")" && pwd)
clang=${CLANG:-/opt/homebrew/opt/llvm/bin/clang}
lld=${LLD:-/opt/homebrew/bin/ld.lld}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
out=$here/../seccomp_foreign_elf.h
{
    echo "// Made by tests/manual/foreign_calls/make.sh from payload.c there."
    for t in "amd64 x86_64-linux-gnu" "i386 i686-linux-gnu" "arm64 aarch64-linux-gnu" \
            "riscv64 riscv64-linux-gnu" "ppc64 powerpc64le-linux-gnu"; do
        name=${t%% *}
        page=4096
        [ "$name" = ppc64 ] && page=65536
        "$clang" --target="${t#* }" -Os -ffreestanding -fno-stack-protector -fno-pic \
            -fno-asynchronous-unwind-tables -nostdlib -static -fuse-ld="$lld" \
            -Wl,-z,max-page-size="$page" -Wl,-z,noseparate-code -Wl,--build-id=none -Wl,-s \
            -o "$work/$name" "$here/payload.c"
        echo "static const unsigned char payload_$name[] = {"
        od -An -v -tu1 "$work/$name" | tr -s ' ' | sed '/^ *$/d; s/ *$//; s/^ *//; s/ /,/g; s/^/    /; s/$/,/'
        echo "};"
    done
} > "$work/header"
cp "$work/header" "$out"
