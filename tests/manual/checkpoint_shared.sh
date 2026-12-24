#!/bin/bash
# Shared memory is still shared, and deleted files keep their contents, after a
# checkpoint and a restore. checkpoint_shared.c has what is checked and why.
#
#     tests/manual/checkpoint_shared.sh [root ...]
#
# The root needs a C compiler. TWICE=1 saves the restored session again and
# checks the second restore, which has to describe what the first one made.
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
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/ckptshared.XXXXXX")
    cp "$HERE/checkpoint_shared.c" "$WORK/"
    ISH_REAL_MNT=$WORK "$ISH" -f "$ROOT" /bin/sh -c \
        'cc -O1 -w -o /root/ckpt_shared /realmnt/checkpoint_shared.c' < /dev/null > "$WORK/cc.log" 2>&1 ||
        { echo "FAIL $ROOT: did not compile"; cat "$WORK/cc.log"; bad=1; continue; }
    mount='mkdir -p /run; mount -t tmpfs tmpfs /run; exec /root/ckpt_shared'
    ISH_REAL_MNT=$WORK ISH_CHECKPOINT_AFTER="@$WORK/ready:$WORK/img" \
        "$ISH" -f "$ROOT" /bin/sh -c "$mount" < /dev/null > "$WORK/save.log" 2>&1 &
    wait_image $! "$WORK/img" || { echo "FAIL $ROOT: no image"; cat "$WORK/save.log"; bad=1; continue; }
    img=$WORK/img
    if [ -n "${TWICE:-}" ]; then
        ISH_REAL_MNT=$WORK ISH_RESTORE=$img ISH_CHECKPOINT_AFTER="1:$WORK/img2" \
            "$ISH" -f "$ROOT" < /dev/null > "$WORK/again.log" 2>&1 &
        wait_image $! "$WORK/img2" || { echo "FAIL $ROOT: no second image"; cat "$WORK/again.log"; bad=1; continue; }
        img=$WORK/img2
    fi
    ISH_REAL_MNT=$WORK ISH_RESTORE=$img perl -e 'alarm 60; exec @ARGV' \
        "$ISH" -f "$ROOT" < /dev/null > "$WORK/run.log" 2>&1
    before=$(grep -c "^OK .* before" "$WORK/save.log")
    after=$(grep -c "^OK .* after" "$WORK/run.log")
    left=$(ISH_REAL_MNT=$WORK "$ISH" -f "$ROOT" /bin/sh -c \
        'rm -f /root/ckpt_shared /root/ckpt_shared.named /root/ckpt_shared.replaced /root/ckpt_shared.look; ls -a / /root /tmp | grep -e aok-restored -e ckpt_shared' < /dev/null 2>/dev/null)
    if grep -q "^DONE" "$WORK/run.log" && ! grep -hE "^(BAD|FAIL)" "$WORK/save.log" "$WORK/run.log" &&
            [ "$before" -eq 14 ] && [ "$after" -eq 27 ] && [ -z "$left" ]; then
        echo "PASS $ROOT: $after checks after the restore, $(($(wc -c < "$WORK/img") / 1024)) KB image"
        rm -r "${WORK:?}"
    else
        echo "FAIL $ROOT: $before before, $after after, left behind: ${left:-nothing}; logs in $WORK"
        tail -5 "$WORK/run.log"
        bad=1
    fi
done
exit $bad
