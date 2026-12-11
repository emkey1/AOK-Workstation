#!/bin/sh
# Build the development IPA and publish it as the `dev-latest` pre-release.
#
#     tools/dev-ipa.sh build              # on a Mac with Xcode: prints the IPA's path
#     tools/dev-ipa.sh publish <ipa>      # anywhere gh is signed in to GitHub
#
# The dev IPA is built and published by hand, from 2026-12-11. GitHub's
# build-dev-ipa.yml did it on every push to `working`, until two pushes in a
# row were cancelled because no hosted Mac runner picked the job up within 15
# minutes. The workflow is kept, but runs only when started from the Actions
# tab. This script does exactly what it does, so the two stay interchangeable:
# change one, change the other.
#
# The two steps are separate because the Mac that builds need not be the one
# signed in to GitHub (MBP5 builds; the Air publishes).
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work_dir="${AOK_DEV_IPA_DIR:-$HOME/Library/Caches/aok-dev-ipa}"
repo="${AOK_DEV_IPA_REPO:-emkey1/AOK-Workstation}"

usage() {
    cat >&2 <<EOF
usage: $0 build
       $0 publish <path to iSH-AOK-dev-<sha>.ipa>

build    Build the unsigned Release app from HEAD, ad-hoc sign it so it carries
         its entitlements, and package it as an IPA under $work_dir.
         Refuses a tree with uncommitted changes to tracked files, because the
         IPA is named after the commit.
publish  Replace the IPA in the dev-latest pre-release of $repo
         and move its tag, title and notes to the IPA's commit. The commit
         must already be on origin/working.
EOF
    exit 2
}

note() { printf '%s\n' "$*"; }
fail() { printf 'dev-ipa.sh: %s\n' "$*" >&2; exit 1; }

retry() {
    for attempt in 1 2 3; do
        "$@" && return 0
        note "attempt $attempt of 3 failed: $1 $2 $3"
        [ "$attempt" = 3 ] || sleep 30
    done
    return 1
}

build() {
    cd "$repo_root"
    command -v xcodebuild >/dev/null || fail "xcodebuild not found: build on a Mac with Xcode"
    if [ -n "$(git status --porcelain --untracked-files=no --ignore-submodules=dirty)" ]; then
        git status --short --untracked-files=no --ignore-submodules=dirty >&2
        fail "uncommitted changes to tracked files: the IPA would not match its commit"
    fi
    # helix is Rust and compiled in (AOK_NATIVE_HELIX=YES), and meson only
    # finds out the iOS target is missing after it has enabled the program.
    # Ask the rustc that cargo will run, not rustup: rustup's cargo runs the
    # first rustc on PATH, so a Homebrew rust ahead of ~/.cargo/bin (MBP5,
    # 2026-12-11) fails with "can't find crate for `std`" although rustup
    # lists the target as installed.
    rust_sysroot=$(rustc --print sysroot 2>/dev/null) || fail "rustc not found"
    if [ ! -d "$rust_sysroot/lib/rustlib/aarch64-apple-ios" ]; then
        fail "$(command -v rustc) has no aarch64-apple-ios target: put ~/.cargo/bin first in PATH, or rustup target add aarch64-apple-ios"
    fi

    short_sha=$(git rev-parse --short HEAD)
    ipa_name="iSH-AOK-dev-${short_sha}.ipa"
    derived="$work_dir/dd"
    app_path="$derived/Build/Products/Release-iphoneos/iSH-AOK.app"
    mkdir -p "$work_dir"

    # The same preparation as build-dev-ipa.yml; see its comments for why each
    # is needed (a missing smallclue submodule builds a stub ssh and vi
    # without failing). Submodules are checked, never updated: updating them
    # here would throw away work in progress in a checkout that is also used
    # for development.
    note "== submodules"
    if git submodule status | grep -q '^-'; then
        git submodule status | grep '^-' >&2
        fail "uninitialised submodules: git submodule update --init"
    fi
    for sub in openssh nextvi libgit2; do
        if git -C deps/smallclue submodule status "third-party/$sub" | grep -q '^[-+]'; then
            fail "deps/smallclue/third-party/$sub is not checked out at its recorded commit: git -C deps/smallclue submodule update --init third-party/$sub"
        fi
    done
    note "== hterm_all.js"
    (cd deps/libapps/hterm && python3 bin/mkdist) > "$work_dir/mkdist.log" 2>&1 \
        || { tail -20 "$work_dir/mkdist.log" >&2; fail "hterm's mkdist failed; see $work_dir/mkdist.log"; }
    note "== deps/dash"
    (cd deps/dash && ../../tools/configure-dash.sh --quiet)

    # An IPA for sideloading, so port 62078 (lockdown) stays open: the App
    # Store build refuses it (AOK_REFUSE_LOCKDOWN in app/Project.xcconfig).
    log="$work_dir/xcodebuild.log"
    note "== xcodebuild (Release, unsigned) at $short_sha; log: $log"
    if ! xcodebuild build \
            -project iSH-AOK.xcodeproj \
            -scheme iSH-AOK \
            -configuration Release \
            -arch arm64 -sdk iphoneos \
            -derivedDataPath "$derived" \
            CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO \
            AOK_REFUSE_LOCKDOWN=NO > "$log" 2>&1; then
        grep -E 'error:|\*\* BUILD' "$log" | tail -20 >&2
        fail "xcodebuild failed; see $log"
    fi
    grep -q '\*\* BUILD SUCCEEDED \*\*' "$log" || fail "xcodebuild did not report BUILD SUCCEEDED; see $log"
    test -d "$app_path" || fail "no app at $app_path"

    note "== ad-hoc signature"
    "$repo_root/tools/adhoc-sign-app.sh" "$app_path"

    note "== package"
    stage=$(mktemp -d "$work_dir/stage.XXXXXX")
    trap 'rm -rf "$stage"' EXIT
    mkdir "$stage/Payload"
    cp -R "$app_path" "$stage/Payload/"
    rm -f "$work_dir/$ipa_name"
    (cd "$stage" && zip -qry "$work_dir/$ipa_name" Payload)
    # Check what was zipped, not what was built.
    unzip -l "$work_dir/$ipa_name" | grep -q ' Payload/iSH-AOK.app/iSH-AOK$' \
        || fail "$ipa_name has no Payload/iSH-AOK.app/iSH-AOK"
    note "built $work_dir/$ipa_name ($(du -h "$work_dir/$ipa_name" | cut -f1))"
}

publish() {
    ipa=${1:-}
    [ -n "$ipa" ] || usage
    [ -f "$ipa" ] || fail "no such file: $ipa"
    ipa_name=$(basename "$ipa")
    case $ipa_name in
        iSH-AOK-dev-*.ipa) ;;
        *) fail "expected a file named iSH-AOK-dev-<sha>.ipa, got $ipa_name" ;;
    esac
    short_sha=${ipa_name#iSH-AOK-dev-}
    short_sha=${short_sha%.ipa}
    command -v gh >/dev/null || fail "gh not found"
    gh auth status >/dev/null 2>&1 || fail "gh is not signed in"

    cd "$repo_root"
    git fetch -q origin working
    sha=$(git rev-parse --verify -q "${short_sha}^{commit}") || fail "commit $short_sha is not in this checkout"
    git merge-base --is-ancestor "$sha" origin/working || fail "$short_sha is not on origin/working: push it first"
    unzip -l "$ipa" | grep -q ' Payload/iSH-AOK.app/iSH-AOK$' || fail "$ipa_name has no Payload/iSH-AOK.app/iSH-AOK"

    published=$(date -u '+%Y-%m-%d %H:%M UTC')
    body="Unsigned development build from commit ${short_sha} on \`working\`, published ${published}. Re-sign with AltStore, SideStore, or Sideloadly before installing. This release is replaced by each new development build."

    # Add the new IPA before removing the old, so a failure part way still
    # leaves something to download.
    if gh release view dev-latest -R "$repo" >/dev/null 2>&1; then
        retry gh release upload dev-latest "$ipa" -R "$repo" --clobber
        # A published release's --target does not move its tag.
        retry gh api -X PATCH "repos/$repo/git/refs/tags/dev-latest" -f sha="$sha" -F force=true --silent \
            || note "warning: could not move the dev-latest tag to $short_sha"
        retry gh release edit dev-latest -R "$repo" \
            --title "Development Build (${short_sha})" --notes "$body" --prerelease
        gh release view dev-latest -R "$repo" --json assets --jq '.assets[].name' \
            | while IFS= read -r old_ipa; do
                  [ "$old_ipa" = "$ipa_name" ] || retry gh release delete-asset dev-latest "$old_ipa" -R "$repo" --yes
              done
    else
        retry gh release create dev-latest "$ipa" -R "$repo" \
            --title "Development Build (${short_sha})" --notes "$body" --prerelease --target "$sha"
    fi
    note "published $ipa_name as dev-latest: https://github.com/$repo/releases/tag/dev-latest"
}

case ${1:-} in
    build) build ;;
    publish) shift; publish "$@" ;;
    *) usage ;;
esac
