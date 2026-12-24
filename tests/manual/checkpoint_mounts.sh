#!/bin/bash
# The mounts a session made, and the root and working directory of each of its
# processes, after a checkpoint and a restore. checkpoint_mounts.c has what is
# checked and why.
#
#     tests/manual/checkpoint_mounts.sh [root ...]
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
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/ckptmounts.XXXXXX")
    cp "$HERE/checkpoint_mounts.c" "$WORK/"
    guest 'cc -O1 -w -o /root/ckpt_mounts /realmnt/checkpoint_mounts.c' > "$WORK/cc.log" 2>&1 ||
        { echo "FAIL $ROOT: did not compile"; cat "$WORK/cc.log"; bad=1; continue; }
    ISH_REAL_MNT=$WORK ISH_CHECKPOINT_AFTER="@$WORK/ready:$WORK/img" \
        "$ISH" -f "$ROOT" /root/ckpt_mounts < /dev/null > "$WORK/save.log" 2>&1 &
    wait_image $! "$WORK/img" || { echo "FAIL $ROOT: no image"; cat "$WORK/save.log"; bad=1; continue; }
    # One process's root goes while the session is stopped.
    guest 'rmdir /root/ckpt_jail/gone' > /dev/null 2>&1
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
    before=$(grep -c "^OK .* before" "$WORK/save.log")
    after=$(grep -c "^OK .* after" "$WORK/run.log")
    # The rootfs holds none of what was in a mount, and is as it was.
    left=$(guest 'ls /root/ckpt_jail/a/shared /root/ckpt_jail/a/ram /root/ckpt_jail/a/proc /root/ckpt_jail/share/tmp | grep -v ":$" | grep .
        rm -r /root/ckpt_jail /root/ckpt_mounts' 2>&1)
    if grep -q "^DONE" "$WORK/run.log" && ! grep -hE "^(BAD|FAIL)" "$WORK/save.log" "$WORK/run.log" &&
            grep -q "^OK root-gone-killed" "$WORK/run.log" &&
            [ "$before" -eq 15 ] && [ "$after" -eq 15 ] && [ -z "$left" ]; then
        echo "PASS $ROOT: $after checks after the restore"
        rm -r "${WORK:?}"
    else
        echo "FAIL $ROOT: $before before, $after after, left behind: ${left:-nothing}; logs in $WORK"
        tail -5 "$WORK/run.log"
        bad=1
    fi
done
exit $bad
