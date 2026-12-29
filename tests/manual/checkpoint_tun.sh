#!/bin/bash
# A tun of the machine's own network, and the sockets it reaches, come back from a
# checkpoint, and from a suspension.
# checkpoint_tun.c has what is checked and why.
#
#     tests/manual/checkpoint_tun.sh [root ...]
#
# The root needs a C compiler and `ip`. TWICE=1 saves the restored session again and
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
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/ckpttun.XXXXXX")
    cp "$HERE/checkpoint_tun.c" "$WORK/"
    ISH_REAL_MNT=$WORK "$ISH" -f "$ROOT" /bin/sh -c \
        'cc -O1 -w -o /root/ckpt_tun /realmnt/checkpoint_tun.c' < /dev/null > "$WORK/cc.log" 2>&1 ||
        { echo "FAIL $ROOT: did not compile"; cat "$WORK/cc.log"; bad=1; continue; }
    ISH_REAL_MNT=$WORK ISH_CHECKPOINT_AFTER="@$WORK/ready:$WORK/img" \
        "$ISH" -f "$ROOT" /root/ckpt_tun < /dev/null > "$WORK/save.log" 2>&1 &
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
    # And in a process that iOS suspends, which takes the host's sockets away.
    rm -f "$WORK/ready"
    ISH_REAL_MNT=$WORK ISH_SOCKRESTART_AFTER=3 ISH_SOCKRESTART_TEST_DESTROY=defunct perl -e 'alarm 60; exec @ARGV' \
        "$ISH" -f "$ROOT" /root/ckpt_tun < /dev/null > "$WORK/suspend.log" 2>&1
    grep -q "^sockrestart: rebuilt [1-9]" "$WORK/suspend.log" && [ "$(grep -c "^OK .* after" "$WORK/suspend.log")" -eq 12 ] ||
        { echo "FAIL $ROOT: after a suspension"; grep -h "^BAD" "$WORK/suspend.log"; bad=1; continue; }
    before=$(grep -c "^OK .* before" "$WORK/save.log")
    after=$(grep -c "^OK .* after" "$WORK/run.log")
    ISH_REAL_MNT=$WORK "$ISH" -f "$ROOT" /bin/sh -c 'rm -f /root/ckpt_tun' < /dev/null > /dev/null 2>&1
    if grep -q "^DONE" "$WORK/run.log" && ! grep -hE "^(BAD|FAIL)" "$WORK/save.log" "$WORK/run.log" &&
            [ "$before" -eq 15 ] && [ "$after" -eq 12 ]; then
        echo "PASS $ROOT: $after checks after the restore"
        rm -r "${WORK:?}"
    else
        echo "FAIL $ROOT: $before before, $after after; logs in $WORK"
        tail -5 "$WORK/run.log"
        bad=1
    fi
done
exit $bad
