#!/bin/bash
# Containers across a checkpoint and a restore: checkpoint_namespaces.c has what is
# checked and why.
#
#     tests/manual/checkpoint_namespaces.sh [root ...]
#
# The root needs a C compiler. The restored session is saved again and restored a second
# time, since what a restore made is not what a program did. ONCE=1 leaves that out.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
ISH=${ISH:-$REPO/build/ish}
if [ $# -eq 0 ]; then
    for a in i386 amd64 arm64 riscv64; do set -- "$@" "$REPO/build/alpine-$a-test"; done
fi
bad=0
# wait_image <pid> <image>: until it is written, then stop what wrote it.
wait_image() {
    local n=0
    while [ ! -s "$2" ] && [ ! -s "$2.log" ] && kill -0 "$1" 2>/dev/null && [ $n -lt 900 ]; do
        sleep 0.1; n=$((n+1))
    done
    [ -s "$2" ] || sleep 1
    kill -9 "$1" 2>/dev/null; wait "$1" 2>/dev/null
    [ -s "$2" ]
}
for ROOT in "$@"; do
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/ckptns.XXXXXX")
    cp "$HERE/checkpoint_namespaces.c" "$HERE/net_bridge_nat.c" "$HERE/nft_batch.h" "$WORK/"
    ISH_REAL_MNT=$WORK "$ISH" -f "$ROOT" /bin/sh -c 'rm -rf /tmp/ckns; cc -O1 -w -o /root/ckpt_ns /realmnt/checkpoint_namespaces.c -lrt' \
        < /dev/null > "$WORK/cc.log" 2>&1 || { echo "FAIL $ROOT: did not compile"; cat "$WORK/cc.log"; bad=1; continue; }
    ISH_REAL_MNT=$WORK ISH_CHECKPOINT_AFTER="@$WORK/ready:$WORK/img" \
        "$ISH" -f "$ROOT" /root/ckpt_ns < /dev/null > "$WORK/save.log" 2>&1 &
    wait_image $! "$WORK/img" ||
        { echo "FAIL $ROOT: no image: $(cat "$WORK/img.log" 2>/dev/null); logs in $WORK"; grep -E '^(BAD|FAIL)|errno' "$WORK/save.log"; bad=1; continue; }
    img=$WORK/img
    if [ -z "${ONCE:-}" ]; then
        ISH_REAL_MNT=$WORK ISH_RESTORE=$img ISH_CHECKPOINT_AFTER="1:$WORK/img2" \
            "$ISH" -f "$ROOT" < /dev/null > "$WORK/again.log" 2>&1 &
        wait_image $! "$WORK/img2" ||
            { echo "FAIL $ROOT: no second image: $(cat "$WORK/img2.log" 2>/dev/null); logs in $WORK"; tail "$WORK/again.log"; bad=1; continue; }
        img=$WORK/img2
    fi
    touch "$WORK/go"
    ISH_REAL_MNT=$WORK ISH_RESTORE=$img perl -e 'alarm 90; exec @ARGV' \
        "$ISH" -f "$ROOT" < /dev/null > "$WORK/run.log" 2>&1
    left=$(ISH_REAL_MNT=$WORK "$ISH" -f "$ROOT" /bin/sh -c 'ls -d /tmp/ckns 2>/dev/null; rm -rf /tmp/ckns /root/ckpt_ns' < /dev/null 2>&1)
    if grep -q "^DONE before" "$WORK/save.log" && grep -q "^DONE after" "$WORK/run.log" &&
            ! grep -hE "^(BAD|FAIL)" "$WORK/save.log" "$WORK/run.log" && [ -z "$left" ]; then
        echo "PASS $ROOT: $(grep "^DONE after" "$WORK/run.log" | cut -d' ' -f3) checks after the restore"
        rm -r "${WORK:?}"
    else
        echo "FAIL $ROOT: left behind: ${left:-nothing}; logs in $WORK"
        grep -E 'BAD|FAIL|errno' "$WORK/save.log"
        tail -5 "$WORK/run.log"
        bad=1
    fi
done
exit $bad
