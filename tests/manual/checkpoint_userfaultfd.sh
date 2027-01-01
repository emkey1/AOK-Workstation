#!/bin/sh
# checkpoint_userfaultfd.sh -- see checkpoint_userfaultfd.c.
#     tests/manual/checkpoint_userfaultfd.sh [root]      (needs gcc in root)
set -e
REPO=$(cd "$(dirname "$0")/../.." && pwd)
ISH=${ISH:-$REPO/build/ish}
ROOT=${1:-$REPO/build/devuan-amd64-test}
[ -d "$ROOT" ] || { echo "no root at $ROOT" >&2; exit 2; }
[ -x "$ISH" ] || { echo "build/ish first" >&2; exit 2; }
WORK=$(mktemp -d "${TMPDIR:-/tmp}/aok-userfaultfd.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
cp "$REPO/tests/manual/checkpoint_userfaultfd.c" "$WORK/"
ISH_REAL_MNT=$WORK "$ISH" -f "$ROOT" /bin/sh -c \
    'gcc -O1 -o /realmnt/probe /realmnt/checkpoint_userfaultfd.c' < /dev/null \
    || { echo "FAIL: could not build the probe"; exit 1; }

fail=0
# The image path is the HOST's.
ISH_REAL_MNT=$WORK ISH_GUEST_CHECKPOINT=1 "$ISH" -f "$ROOT" /realmnt/probe "$WORK/img" \
    < /dev/null > "$WORK/save.out" 2>&1 || true
sed "s/^/  saved    | /" "$WORK/save.out"
grep -q '^life: original' "$WORK/save.out" && grep -q '^RESULT: PASS' "$WORK/save.out" \
    || { echo "  FAIL    | the saving run did not pass"; fail=1; }
[ -s "$WORK/img" ] || { echo "FAIL: no image written"; exit 1; }
out=$(ISH_REAL_MNT=$WORK ISH_RESTORE="$WORK/img" "$ISH" -f "$ROOT" < /dev/null 2>&1 || true)
echo "$out" | sed "s/^/  restored | /"
case $out in
    *A-BEFORE-SAVE*) echo "  FAIL    | the restored guest re-ran rather than continued"; fail=1 ;;
esac
case $out in
    *"life: restored"*"RESULT: PASS"*) ;;
    *) echo "  FAIL    | the restored run did not pass"; fail=1 ;;
esac
[ $fail -eq 0 ] || { echo "FAIL"; exit 1; }
echo "PASS: what was watched for writes was saved, and is watched still"
