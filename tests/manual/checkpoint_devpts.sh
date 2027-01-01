#!/bin/sh
# checkpoint_devpts.sh -- a container's own terminals survive a checkpoint with the
# numbers and the names they had. See checkpoint_devpts.c.
#
#     tests/manual/checkpoint_devpts.sh [root]
#
# The root needs gcc: build/devuan-amd64-test by default.
set -e
REPO=$(cd "$(dirname "$0")/../.." && pwd)
ISH=${ISH:-$REPO/build/ish}
ROOT=${1:-$REPO/build/devuan-amd64-test}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/aok-devpts.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
cp "$REPO/tests/manual/checkpoint_devpts.c" "$WORK/"
ISH_REAL_MNT=$WORK "$ISH" -f "$ROOT" /bin/sh -c \
    'gcc -O1 -o /realmnt/devpts /realmnt/checkpoint_devpts.c' \
    || { echo "FAIL: could not build the probe"; exit 1; }

ISH_REAL_MNT=$WORK ISH_CHECKPOINT_AFTER="2:$WORK/img" "$ISH" -f "$ROOT" \
    /realmnt/devpts /realmnt/witness > "$WORK/save.out" 2>&1 || true
[ -s "$WORK/img" ] || { cat "$WORK/save.out"; echo "FAIL: no image written"; exit 1; }
# What is in it after this is the restored run's, which has the file open.
: > "$WORK/witness"

rc=0
ISH_REAL_MNT=$WORK ISH_RESTORE="$WORK/img" "$ISH" -f "$ROOT" \
    > "$WORK/restore.out" 2>&1 || rc=$?
sed 's/^/  restore | /' "$WORK/restore.out"
sed 's/^/  guest   | /' "$WORK/witness" 2>/dev/null || true
if [ $rc -ne 0 ] || ! grep -q '^devpts-done PASS' "$WORK/witness" || grep -q '^FAIL' "$WORK/witness"; then
    echo "FAIL (exit $rc)"
    exit 1
fi
echo "PASS: every devpts came back with its own terminals"
