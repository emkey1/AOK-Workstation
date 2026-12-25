#!/bin/sh
# checkpoint_forking.sh -- a save must not be refused, nor leave anyone parked, because
# the guest was making threads and processes, or because another save had just ended.
#     tests/manual/checkpoint_forking.sh [root]      (needs gcc in root)
# The freeze asked the tasks on a list it had taken first, so a child listed a moment
# later ran on through the save. And a task on its way out of the last save's freeze
# still said it was parked, and was believed. The save then found one running and was
# refused over "a Wayland desktop or GPU program", about programs that have no window.
#
# Both windows are a few instructions wide, so ISH_CHECKPOINT_TEST_PAUSE holds each one
# open: the build before the fix refuses a few of the saves of every leg but the first.
# Pairs of saves, back to back; then the program must get every child back.
set -e
REPO=$(cd "$(dirname "$0")/../.." && pwd)
ISH=${ISH:-$REPO/build/ish}
ROOT=${1:-$REPO/build/alpine-arm64-324}
ROUNDS=${ROUNDS:-20}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/aok-forking.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
cp "$REPO/tests/manual/checkpoint_forking.c" "$WORK/"
ISH_REAL_MNT=$WORK "$ISH" -f "$ROOT" /bin/sh -c \
    'gcc -O1 -pthread -o /realmnt/probe /realmnt/checkpoint_forking.c' \
    || { echo "FAIL: could not build the probe"; exit 1; }

want=$((ROUNDS * 2))
failed=0
for leg in none:0 birth:2000 wake:5000; do
    rm -f "$WORK/ready" "$WORK/stop" "$WORK/img" "$WORK/img.log"
    ISH_REAL_MNT=$WORK ISH_CHECKPOINT_AFTER="@$WORK/ready:$WORK/img" \
        ISH_CHECKPOINT_OVERLAP="$ROUNDS:0" ISH_CHECKPOINT_TEST_PAUSE=$leg \
        "$ISH" -f "$ROOT" /realmnt/probe /realmnt/ready /realmnt/stop \
        < /dev/null > "$WORK/out" 2>&1 &
    saver=$!
    n=0
    while [ "$(grep -c '^time' "$WORK/img.log" 2>/dev/null || true)" != "$want" ] &&
            kill -0 $saver 2>/dev/null && [ $n -lt 600 ]; do
        sleep 0.1; n=$((n+1))
    done
    : > "$WORK/stop"
    rc=0
    wait $saver || rc=$?
    written=$(grep -c '^written' "$WORK/img.log" || true)
    echo "  $leg: $written of $want saves written; the program: $(tail -1 "$WORK/out") (exit $rc)"
    grep '^refused' "$WORK/img.log" | sort | uniq -c | sed 's/^/    /' || true
    [ "$written" -eq "$want" ] || failed=1
    # 142 is its alarm: a child it never got back.
    [ "$rc" -eq 0 ] && grep -q '^DONE' "$WORK/out" || failed=1
done
[ $failed -eq 0 ] || { echo "FAIL: a save was refused over a forking program, or it lost a child"; exit 1; }
echo "PASS: every save of a forking program was written, and it got every child back"
