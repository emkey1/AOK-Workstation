#!/bin/bash
# An overlay after a checkpoint and a restore: mounted again, with its files and
# what was open in it. checkpoint_overlay.c has what is checked. Once with the
# layers on the root and once on a tmpfs.
#
#     tests/manual/checkpoint_overlay.sh [root ...]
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
guest() { ISH_REAL_MNT=$WORK "$ISH" -f "$ROOT" /bin/sh -c "$1" < /dev/null; }
for ROOT in "$@"; do
  for where in root tmpfs; do
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/ckptoverlay.XXXXXX")
    cp "$HERE/checkpoint_overlay.c" "$WORK/"
    guest 'rm -rf /root/ckpt_ovl; cc -O1 -w -o /root/ckpt_overlay /realmnt/checkpoint_overlay.c' > "$WORK/cc.log" 2>&1 ||
        { echo "FAIL $ROOT: did not compile"; cat "$WORK/cc.log"; bad=1; continue; }
    if [ $where = tmpfs ]; then
        at='mkdir -p /root/ckpt_ovl && mount -t tmpfs t /root/ckpt_ovl'
    else
        at='mkdir -p /root/ckpt_ovl'
    fi
    ISH_REAL_MNT=$WORK ISH_CHECKPOINT_AFTER="@$WORK/ready:$WORK/img" \
        "$ISH" -f "$ROOT" /bin/sh -c "$at && exec /root/ckpt_overlay /root/ckpt_ovl" < /dev/null > "$WORK/save.log" 2>&1 &
    wait_image $! "$WORK/img" || { echo "FAIL $ROOT $where: no image"; cat "$WORK/save.log"; bad=1; continue; }
    img=$WORK/img
    if [ -n "${TWICE:-}" ]; then
        ISH_REAL_MNT=$WORK ISH_RESTORE=$img ISH_CHECKPOINT_AFTER="1:$WORK/img2" \
            "$ISH" -f "$ROOT" < /dev/null > "$WORK/again.log" 2>&1 &
        wait_image $! "$WORK/img2" || { echo "FAIL $ROOT $where: no second image"; cat "$WORK/again.log"; bad=1; continue; }
        img=$WORK/img2
    fi
    touch "$WORK/go"
    ISH_REAL_MNT=$WORK ISH_RESTORE=$img perl -e 'alarm 60; exec @ARGV' \
        "$ISH" -f "$ROOT" < /dev/null > "$WORK/run.log" 2>&1
    before=$(grep -c "^OK .* before" "$WORK/save.log")
    after=$(grep -c "^OK .* after" "$WORK/run.log")
    guest 'rm -rf /root/ckpt_ovl /root/ckpt_overlay' > /dev/null 2>&1
    if grep -q "^DONE" "$WORK/run.log" && ! grep -hE "^(BAD|FAIL)" "$WORK/save.log" "$WORK/run.log" &&
            [ "$before" -eq 11 ] && [ "$after" -eq 18 ]; then
        echo "PASS $ROOT, layers on the $where: $after checks after the restore"
        rm -r "${WORK:?}"
    else
        echo "FAIL $ROOT, layers on the $where: $before before, $after after; logs in $WORK"
        tail -5 "$WORK/run.log"
        bad=1
    fi
  done
done
exit $bad
