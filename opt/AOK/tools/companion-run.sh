#!/bin/sh
# companion-run.sh COMMAND [ARGS...]
# ---------------------------------------------------------------------------
# Run a command of a native root's companion filesystem, from the native root.
#
# This is what /usr/bin/apt, apt-get, apt-cache, apt-mark, dpkg and dpkg-query
# are in a native-mode root: a native root has no package manager, so those
# names hand off to the companion's own (setup-companion.sh,
# /AOK/docs/native-companion.md). With no companion yet, apt and apt-get offer
# to install one.
#
# Everything else the companion has needs no wrapper: its bin directories
# follow this root's on PATH (/etc/profile.d/20-aok-companion.sh), and a
# program named by its path there runs inside it.
# ---------------------------------------------------------------------------
set -u

. /AOK/tools/companion-root.sh

die() { printf '%s\n' "$*" >&2; exit 1; }

[ $# -ge 1 ] || die "usage: companion-run.sh COMMAND [ARGS...]"
cmd=$1
shift

aok_in_native_root || die "$cmd: this is for a native-mode root"

if ! aok_companion_root_find; then
    [ "$AOK_COMPANION_PROBLEM_KIND" = none ] || die "$cmd: $AOK_COMPANION_PROBLEM"
    case "$cmd" in
        apt|apt-get) ;;
        *) die "$cmd: $AOK_COMPANION_PROBLEM" ;;
    esac
    cat >&2 <<'NOTE'
A native filesystem has no packages of its own. apt works in its companion:
a Devuan filesystem beside this one, where packages are kept and run from
under emulation, found by name from here.
NOTE
    have=$(aok_companion_candidates)
    if [ -n "$have" ]; then
        printf '%s\n' "None is set up yet. A Devuan filesystem you have installed can be" \
            "used (you are asked which next), or a new one installed." >&2
        printf '%s\n' "$have" | while IFS= read -r r; do printf '    %s\n' "$r" >&2; done
    else
        printf '%s\n' "It is not installed yet (a download of a few hundred MB)." >&2
    fi
    [ "$(id -u)" = 0 ] || die "Set it up with: sudo sh /AOK/tools/setup-companion.sh"
    [ -t 0 ] || die "Set it up with: sh /AOK/tools/setup-companion.sh"
    printf 'Set it up now? [y/N] ' >&2
    IFS= read -r answer || answer=
    case "$answer" in
        y|Y|yes|Yes|YES) ;;
        *) die "Not set up. Later: sudo sh /AOK/tools/setup-companion.sh" ;;
    esac
    sh /AOK/tools/setup-companion.sh || exit $?
    aok_companion_root_find || die "$cmd: $AOK_COMPANION_PROBLEM"
    # Nothing but the install was asked for.
    [ $# -gt 0 ] || exit 0
fi

path=$(aok_companion_which "$AOK_COMPANION_DIR" "$cmd") ||
    die "$cmd: not in the companion filesystem (${AOK_COMPANION_DIR##*/})"
# A companion set up before AOK-Workstation had its own package source gets it
# here, once, at its first apt as root (aok-apt.sh, which says so when it does).
# One set up before accounts got ids for containers gets those, and one of the
# very first, which shared directories only, this root's DNS and host names.
case "$cmd" in
    apt|apt-get)
        if [ "$(id -u)" = 0 ]; then
            sh /AOK/tools/aok-apt.sh --root "$AOK_COMPANION_DIR" --once -q >&2
            ! aok_companion_binds_old "$AOK_COMPANION_DIR" || aok_companion_binds "$AOK_COMPANION_DIR"
            for login in $(awk -F: '$3 >= 1000 && $3 < 65000 { print $1 }' "$AOK_COMPANION_DIR/etc/passwd"); do
                aok_companion_subids "$AOK_COMPANION_DIR" "$login"
            done
        fi
        ;;
esac
aok_companion_env
exec "$path" "$@"
