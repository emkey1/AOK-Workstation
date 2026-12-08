#!/bin/sh
# test-root.sh -- fetch a Mac test root into build/.
#     tools/test-root.sh                    list the roots and where each is kept
#     tools/test-root.sh archarm64-test     restore build/archarm64-test
#
# The test roots are not in this repository. They are packed in the private
# repository emkey1/aok-test-roots (release assets, listed in its
# manifest.json), which this script expects beside this checkout, in
# ../aok-test-roots, or wherever AOK_TEST_ROOTS points; it clones it there
# with gh if it is missing. The suite roots normally stay in build/; the
# occasional ones (Arch with systemd, the desktops, the database root) are
# fetched when a test wants them.
#
# Nothing in build/ is replaced: if the root is already there the restore
# stops and says so.
set -e
top=$(cd "$(dirname "$0")/.." && pwd)
roots=${AOK_TEST_ROOTS:-$top/../aok-test-roots}

if [ ! -d "$roots" ]; then
    echo "test-root: cloning emkey1/aok-test-roots into $roots"
    gh repo clone emkey1/aok-test-roots "$roots"
fi

if [ $# -eq 0 ]; then
    exec python3 "$roots/manifest-tool.py" list
fi
mkdir -p "$top/build"
for name in "$@"; do
    AOK_ROOTS_DIR=$top/build "$roots/restore-root.sh" "$name"
done
