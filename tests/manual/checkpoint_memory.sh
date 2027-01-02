#!/bin/sh
# checkpoint_memory.sh -- see checkpoint_memory.c.
#     tests/manual/checkpoint_memory.sh [root]      (needs gcc in root)
set -e
REPO=$(cd "$(dirname "$0")/../.." && pwd)
ISH=${ISH:-$REPO/build/ish}
ROOT=${1:-$REPO/build/devuan-amd64-test}
[ -d "$ROOT" ] || { echo "no root at $ROOT" >&2; exit 2; }
[ -x "$ISH" ] || { echo "build/ish first" >&2; exit 2; }
WORK=$(mktemp -d "${TMPDIR:-/tmp}/aok-ckmem.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
cp "$REPO/tests/manual/checkpoint_memory.c" "$WORK/"
ISH_REAL_MNT=$WORK "$ISH" -f "$ROOT" /bin/sh -c \
    'gcc -O1 -pthread -o /realmnt/probe /realmnt/checkpoint_memory.c' < /dev/null \
    || { echo "FAIL: could not build the probe"; exit 1; }

fail=0
# Once with all of it in the compressed pool, once with most in the swap file.
for pool in 128 1; do
    rm -f "$WORK/img"
    # The image path is the HOST's.
    ISH_REAL_MNT=$WORK ISH_GUEST_CHECKPOINT=1 ISH_GUEST_SWAP_MB=256 ISH_GUEST_ZSWAP_MB=$pool \
        ISH_GUEST_MEM_PRESSURE=0 "$ISH" -f "$ROOT" /realmnt/probe "$WORK/img" \
        < /dev/null > "$WORK/save.out" 2>&1 || true
    sed "s/^/  saved, pool $pool | /" "$WORK/save.out"
    grep -q '^life: original' "$WORK/save.out" && grep -q '^RESULT: PASS' "$WORK/save.out" \
        || { echo "  FAIL    | the saving run did not pass"; fail=1; }
    [ -s "$WORK/img" ] || { echo "FAIL: no image written"; exit 1; }
    out=$(ISH_REAL_MNT=$WORK ISH_RESTORE="$WORK/img" "$ISH" -f "$ROOT" < /dev/null 2>&1 || true)
    echo "$out" | sed "s/^/  restored | /"
    case $out in
        *"life: restored"*"RESULT: PASS"*) ;;
        *) echo "  FAIL    | the restored run did not pass"; fail=1 ;;
    esac
done
[ $fail -eq 0 ] || { echo "FAIL"; exit 1; }
echo "PASS: a save left memory as it was, and all of it came back"
