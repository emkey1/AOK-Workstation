#!/bin/bash
# Prove that a commit only moved code: build two commits the way Xcode builds
# the App Store app, and compare the machine code function by function.
#
#   tools/check-same-code.sh BEFORE AFTER         from your checkout; builds on MBP5
#   tools/check-same-code.sh --host H BEFORE AFTER   ... on another Mac
#   tools/check-same-code.sh --self-test          the comparator's own controls
#
# BEFORE and AFTER are anything git rev-parse takes, in this checkout. They
# need not be pushed: they go to the build Mac's own clone under
# refs/same-code/, never to GitHub. "SAME CODE" at the end, and exit status 0,
# mean every named function, gadget, table and Objective-C method list in the
# app, its File Provider and the meson libraries has the same machine code and
# points at the same things. See tools/same-code.py for what is compared and
# what is not, and docs/code_cleanup_plan.md ("Method") for why a move needs
# nothing more.
#
# The build Mac keeps one source tree and one DerivedData under
# ~/aok-same-code, so a check after the first costs two incremental builds.
# The submodules are copied once from ~/git/ish-stitch there (prepared zsh and
# dash trees included); a commit whose submodule pointers differ from that copy
# is refused. Rust, Metal and C++ (all of it vendored) are not compared.
#
# Each side's build is checked before it is believed: xcodebuild must say BUILD
# SUCCEEDED, and every C, Objective-C or assembly file that changed since the
# tree was last built must have an object newer than the build's start.

set -euo pipefail

host=MBP5.local
mode=remote
here=$(cd "$(dirname "$0")" && pwd)
ws="$HOME/aok-same-code"

die() { echo "check-same-code: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --host) host=$2; shift 2 ;;
        --here) mode=here; shift ;;
        --prepare) mode=prepare; shift ;;
        --self-test) exec python3 "$here/same-code.py" self-test ;;
        -h|--help) sed -n '2,27p' "$0"; exit 0 ;;
        --*) die "unknown option $1" ;;
        *) break ;;
    esac
done

# ---------------------------------------------------------------- build Mac
prepare() {
    # One clone of ish-stitch with its own .git (a worktree would share the
    # submodule git dirs), and a copy of its prepared submodule trees.
    local stitch="$HOME/git/ish-stitch"
    mkdir -p "$ws"
    if [[ ! -d "$ws/src/.git" ]]; then
        git clone -q --no-checkout "$stitch" "$ws/src"
    fi
    if [[ ! -f "$ws/deps.txt" ]]; then
        # With their git data: the build asks git for SmallCLUE's commit
        # (vcs_tag), and without it the answer was the outer commit.
        rsync -a "$stitch/deps/" "$ws/src/deps/"
        mkdir -p "$ws/src/.git/modules"
        rsync -a "$stitch/.git/modules/" "$ws/src/.git/modules/"
        git -C "$stitch" submodule foreach --quiet 'echo "$sm_path $(git rev-parse HEAD)"' | sort > "$ws/deps.txt"
    fi
}

gitlinks() {  # the submodule commits a commit records
    git -C "$ws/src" ls-tree -r "$1" -- deps | awk '$2 == "commit" { print $4, $3 }' | sort
}

objects() {  # every object the build linked, one path per line
    local dd=$1
    python3 - "$dd" <<'EOF'
import json, os, sys
dd = sys.argv[1]
meson = dd + '/Build/Products/Release-iphoneos/meson/arm64'
out = []
targets = {}
for e in json.load(open(meson + '/compile_commands.json')):
    if 'output' not in e:
        continue
    t = e['output'].split('.p/')[0]
    targets.setdefault(t, []).append(os.path.normpath(os.path.join(e['directory'], e['output'])))
# The database lists every target; the app build makes only some (not
# tools/unicornomatic, say). A target with no object at all is not part of
# this build; one with some objects missing is a build that went wrong.
for t, objs in sorted(targets.items()):
    have = [p for p in objs if os.path.exists(p)]
    if have and len(have) != len(objs):
        sys.exit('%s: %d of %d objects missing' % (t, len(objs) - len(have), len(objs)))
    out += have
inter = dd + '/Build/Intermediates.noindex/iSH-AOK.build/Release-iphoneos'
for t in ('libiSH-AOKApp', 'iSH-AOK.FileProvider', 'iSH-AOK'):
    lf = '%s/%s.build/Objects-normal/arm64/%s.LinkFileList' % (inter, t, t)
    out += [l.strip() for l in open(lf) if l.strip()]
missing = [p for p in out if not os.path.exists(p)]
if missing:
    sys.exit('listed but not built: ' + ', '.join(missing[:5]))
print('\n'.join(sorted(set(out))))
EOF
}

build_side() {  # build one commit; leave its object summary in $ws/<side>.json
    local side=$1 sha=$2 prev
    local dd="$ws/dd" log="$ws/$side.log" pins="$ws/bin/same-code-pins.h"
    [[ "$(gitlinks "$sha")" == "$(cat "$ws/deps.txt")" ]] ||
        die "$side ($sha) records other submodule commits than the copy in $ws/src/deps; remove $ws/deps.txt to recopy"
    prev=$(cat "$ws/built" 2>/dev/null || true)
    git -C "$ws/src" checkout -q -f --detach "$sha"
    rm -f "$ws/built"
    touch "$ws/stamp"
    echo "== $side: building $(git -C "$ws/src" log -1 --format='%h %s' "$sha" | cut -c1-70)"
    (cd "$ws/src" && xcodebuild build \
        -project iSH-AOK.xcodeproj -scheme iSH-AOK -configuration Release \
        -arch arm64 -sdk iphoneos -derivedDataPath "$dd" \
        CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO \
        OTHER_CFLAGS="\$(inherited) -include $pins" OTHER_CPLUSPLUSFLAGS= \
        AOK_FORCE_INCLUDE="$pins") > "$log" 2>&1 ||
        { grep -E 'error:|\*\* BUILD' "$log" | tail -20 >&2; die "$side: xcodebuild failed; see $host:$log"; }
    grep -q '\*\* BUILD SUCCEEDED \*\*' "$log" || die "$side: no BUILD SUCCEEDED; see $host:$log"
    echo "$sha" > "$ws/built"
    objects "$dd" > "$ws/$side.list"
    # The build really ran: whatever changed since the last build is newer.
    local changed
    if [[ -n "$prev" ]] && git -C "$ws/src" cat-file -e "$prev^{commit}" 2>/dev/null; then
        changed=$(git -C "$ws/src" diff --name-only --diff-filter=AMR "$prev" "$sha" -- '*.c' '*.m' '*.S')
    else
        changed=""
    fi
    python3 - "$ws/$side.list" "$ws/stamp" $changed <<'EOF'
import os, sys
objs, stamp, changed = sys.argv[1], sys.argv[2], sys.argv[3:]
t0 = os.path.getmtime(stamp)
paths = [l.strip() for l in open(objs) if l.strip()]
bad = []
seen = 0
for src in changed:
    meson = src.replace('/', '_') + '.o'          # libish.a.p/kernel_calls.c.o
    xcode = os.path.splitext(os.path.basename(src))[0] + '.o'
    hits = [p for p in paths if p.endswith('/' + meson) or os.path.basename(p) == xcode]
    if not hits:
        continue                                  # not part of this build (a test, a tool)
    seen += 1
    if not any(os.path.getmtime(p) >= t0 for p in hits):
        bad.append(src)
if bad:
    sys.exit('changed but not rebuilt: ' + ', '.join(bad))
print('   %d objects; %d changed sources in the build, all rebuilt' % (len(paths), seen))
EOF
    python3 "$ws/bin/same-code.py" summarize "$dd" --list "$ws/$side.list" > "$ws/$side.json"
}

if [[ $mode == prepare ]]; then
    prepare
    exit 0
fi

if [[ $mode == here ]]; then
    [[ $# -eq 2 ]] || die "usage: $0 --here BEFORE_SHA AFTER_SHA"
    export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$PATH"
    mkdir "$ws/lock" 2>/dev/null || die "another check is running on this Mac (or one died: rmdir $ws/lock)"
    trap 'rmdir "$ws/lock"' EXIT
    build_side before "$1"
    build_side after "$2"
    python3 "$ws/bin/same-code.py" compare "$ws/before.json" "$ws/after.json"
    exit 0   # a difference already left with compare's status, through set -e
fi

# ----------------------------------------------------------- your checkout
[[ $# -eq 2 ]] || die "usage: $0 [--host H] BEFORE AFTER"
before=$(git rev-parse --verify "$1^{commit}") || die "not a commit: $1"
after=$(git rev-parse --verify "$2^{commit}") || die "not a commit: $2"
ssh -o BatchMode=yes "$host" "mkdir -p aok-same-code/bin"
scp -q "$here/check-same-code.sh" "$here/same-code.py" "$here/same-code-pins.h" "$host:aok-same-code/bin/"
ssh -o BatchMode=yes "$host" "PATH=/opt/homebrew/bin:\$PATH aok-same-code/bin/check-same-code.sh --prepare"
git push -q "ssh://$host/~/aok-same-code/src" \
    "+$before:refs/same-code/before" "+$after:refs/same-code/after"
echo "== $(git log -1 --format='%h %s' "$before" | cut -c1-60)  ->  $(git log -1 --format='%h %s' "$after" | cut -c1-60)"
ssh -o BatchMode=yes "$host" "aok-same-code/bin/check-same-code.sh --here $before $after"
