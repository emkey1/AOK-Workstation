#!/bin/sh
# checkpoint_unix_names.sh -- see checkpoint_unix_names.c.
#     tests/manual/checkpoint_unix_names.sh [root]      (needs gcc in root)
set -e
REPO=$(cd "$(dirname "$0")/../.." && pwd)
ISH=${ISH:-$REPO/build/ish}
ROOT=${1:-$REPO/build/devuan-amd64-test}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/aok-unixnames.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
cp "$REPO/tests/manual/checkpoint_unix_names.c" "$WORK/"
ISH_REAL_MNT=$WORK "$ISH" -f "$ROOT" /bin/sh -c \
    'gcc -O1 -o /realmnt/probe /realmnt/checkpoint_unix_names.c' < /dev/null \
    || { echo "FAIL: could not build the probe"; exit 1; }
ISH_REAL_MNT=$WORK ISH_CHECKPOINT_AFTER="3:$WORK/img" "$ISH" -f "$ROOT" /bin/sh -c \
    'exec /realmnt/probe' < /dev/null > "$WORK/save.out" 2>&1 &
saver=$!
# The run that saved goes on to the end, with what was waiting still there.
n=0; while kill -0 $saver 2>/dev/null && [ $n -lt 300 ]; do sleep 0.1; n=$((n+1)); done
kill -9 $saver 2>/dev/null || true; wait $saver 2>/dev/null || true
[ -s "$WORK/img" ] || { sed 's/^/  save | /' "$WORK/save.out"; echo "FAIL: no image written"; exit 1; }
ISH_REAL_MNT=$WORK ISH_RESTORE="$WORK/img" "$ISH" -f "$ROOT" < /dev/null > "$WORK/restored.out" 2>&1 || true
fail=0
for run in save restored; do
    grep -qx END "$WORK/$run.out" || { echo "FAIL: $run: it did not get to the end"; fail=1; }
    if grep '^FAIL' "$WORK/$run.out" | sed "s/^/  $run | /" | grep .; then fail=1; fi
done
[ $fail -eq 0 ] || { grep -i warning "$WORK/restored.out" || true; echo "FAIL"; exit 1; }
echo "PASS: local sockets still know each other by name ($(grep -c '^OK' "$WORK/restored.out") checks)"
