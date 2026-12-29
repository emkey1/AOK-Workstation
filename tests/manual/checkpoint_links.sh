#!/bin/bash
# The machine's own links and packet-filter rules, after a checkpoint and a
# restore. checkpoint_links.c has what is checked and why.
#
#     tests/manual/checkpoint_links.sh [root ...]
#
# The root needs a C compiler. TWICE=1 saves the restored session again and
# checks the second restore.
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
    while [ ! -s "$2" ] && kill -0 "$1" 2>/dev/null && [ $n -lt 600 ]; do
        sleep 0.1; n=$((n+1))
    done
    kill -9 "$1" 2>/dev/null; wait "$1" 2>/dev/null
    [ -s "$2" ]
}
for ROOT in "$@"; do
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/ckptlinks.XXXXXX")
    cp "$HERE/checkpoint_links.c" "$HERE/net_bridge_nat.c" "$HERE/nft_batch.h" "$WORK/"
    ISH_REAL_MNT=$WORK "$ISH" -f "$ROOT" /bin/sh -c \
        'cc -O1 -w -o /root/ckpt_links /realmnt/checkpoint_links.c' < /dev/null > "$WORK/cc.log" 2>&1 ||
        { echo "FAIL $ROOT: did not compile"; cat "$WORK/cc.log"; bad=1; continue; }
    ISH_REAL_MNT=$WORK ISH_CHECKPOINT_AFTER="@$WORK/ready:$WORK/img" \
        "$ISH" -f "$ROOT" /root/ckpt_links < /dev/null > "$WORK/save.log" 2>&1 &
    wait_image $! "$WORK/img" || { echo "FAIL $ROOT: no image"; cat "$WORK/save.log"; bad=1; continue; }
    img=$WORK/img
    if [ -n "${TWICE:-}" ]; then
        ISH_REAL_MNT=$WORK ISH_RESTORE=$img ISH_CHECKPOINT_AFTER="1:$WORK/img2" \
            "$ISH" -f "$ROOT" < /dev/null > "$WORK/again.log" 2>&1 &
        wait_image $! "$WORK/img2" || { echo "FAIL $ROOT: no second image"; cat "$WORK/again.log"; bad=1; continue; }
        img=$WORK/img2
    fi
    touch "$WORK/go"
    ISH_REAL_MNT=$WORK ISH_RESTORE=$img perl -e 'alarm 60; exec @ARGV' \
        "$ISH" -f "$ROOT" < /dev/null > "$WORK/run.log" 2>&1
    ISH_REAL_MNT=$WORK "$ISH" -f "$ROOT" /bin/sh -c 'rm -f /root/ckpt_links' < /dev/null > /dev/null 2>&1
    if grep -q "^DONE" "$WORK/run.log"; then
        echo "PASS $ROOT"
        rm -r "${WORK:?}"
    else
        echo "FAIL $ROOT: logs in $WORK"
        cat "$WORK/save.log" "$WORK/run.log" | tail -8
        bad=1
    fi
done
exit $bad
