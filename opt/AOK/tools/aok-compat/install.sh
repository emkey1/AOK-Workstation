#!/bin/sh
# ---------------------------------------------------------------------------
# Install the AOK kernel compatibility layer into ANY rootfs, mounted or not.
# Usage: install.sh [--root DIR] [--remove] [--dry-run] [--no-shim] [-q] [-h]
#   --root DIR   target rootfs (default: /, or companion root /AOK/roots/NAME)
#   --remove     remove only what this script installed (marker + stamp)
#   --dry-run    report what would change without touching the rootfs
#   --no-shim    do not install the optional LD_PRELOAD fallback library
#   -q           quiet
# Following /AOK/tools/aok-apt.sh: idempotent, stamps state in the root,
# never overwrites a non-empty user file, and prints "ok:" or "set:".
# ---------------------------------------------------------------------------
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$here/detect.sh"

root=/
remove=0
dry=0
shim=1
quiet=0
while [ "$#" -gt 0 ]; do
    case $1 in
        --root) root=${2:-/}; shift 2 ;;
        --root=*) root=${1#--root=}; shift ;;
        --remove) remove=1; shift ;;
        --dry-run) dry=1; shift ;;
        --no-shim) shim=0; shift ;;
        -q) quiet=1; shift ;;
        -h|--help)
            awk '/^# ------/ {n++; next} n == 1 {sub(/^# ?/, ""); print}' "$0"
            exit 0 ;;
        *) echo "install.sh: unknown option $1" >&2; exit 2 ;;
    esac
done

[ -n "$root" ] && root=${root%/}
[ -z "$root" ] && root=/
[ "$quiet" -eq 1 ] && exec >/dev/null

say() { [ "$quiet" -eq 0 ] && printf '%s\n' "$@" || :; }
note() { [ "$dry" -eq 1 ] && say "would: $*" || say "set: $*"; }
run() {
    if [ "$dry" -eq 1 ]; then
        say "would: $*"
        return 0
    fi
    "$@"
}

# A symlink is used for anything pointing into the payload so the package works
# when a rootfs is moved (hard links across /AOK fail EXDEV anyway).
install_file() {
    # $1 = source (relative to $here or absolute), $2 = destination relative to
    # $root, $3 = mode
    src=$1; dst=$2; mode=$3
    case $src in
        /*) src_path=$src ;;
        *)  src_path=$here/$src ;;
    esac
    [ -f "$src_path" ] || return 0
    target="$root/$dst"
    if [ -f "$target" ] && [ "$target" -nt "$src_path" ]; then
        # Never replace a file the user may have edited after installation.
        say "ok: kept $dst (newer than payload)"
        return 0
    fi
    if [ -f "$target" ] && cmp -s "$target" "$src_path"; then
        say "ok: $dst"
        return 0
    fi
    if [ -f "$target" ]; then
        [ -f "$target.bak" ] || run cp -p "$target" "$target.bak"
    fi
    run mkdir -p "$(dirname "$target")"
    run install -m "$mode" "$src_path" "$target"
    note "$dst"
}

install_link() {
    # $1 = link target as seen from $2, $2 = destination relative to $root
    link=$1; dst=$2
    target="$root/$dst"
    if [ -L "$target" ] && [ "$(readlink "$target")" = "$link" ]; then
        say "ok: $dst -> $link"
        return 0
    fi
    if [ -e "$target" ] || [ -L "$target" ]; then
        say "ok: kept existing $dst"
        return 0
    fi
    run mkdir -p "$(dirname "$target")"
    run ln -s "$link" "$target"
    say "set: $dst -> $link"
}

payload=usr/local/lib/aok-compat

if [ "$remove" -eq 1 ]; then
    stamp="$root/etc/aok-compat/installed"
    if [ ! -f "$stamp" ]; then
        say "Nothing to do -- aok-compat is not installed in $root."
        exit 0
    fi
    # Remove only paths recorded in the stamp, plus marker blocks we wrote.
    while IFS= read -r rel; do
        [ -z "$rel" ] && continue
        case $rel in
            */) run rmdir "$root/$rel" 2>/dev/null || true ;;
            etc/profile.d/30-aok-compat.sh) : ;; # marker block removed below
            *)  run rm -f "$root/$rel"
                if [ -f "$root/$rel.bak" ]; then
                    run mv "$root/$rel.bak" "$root/$rel"
                    say "set: restored $rel.bak"
                fi ;;
        esac
    done < "$stamp"
    profile="$root/etc/profile.d/30-aok-compat.sh"
    if [ -f "$profile" ] && grep -q 'aok-compat:profile' "$profile"; then
        awk '/# >>> aok-compat:profile >>>/,/# <<< aok-compat:profile <<</ {next} {print}' \
            "$profile" > "$profile.new"
        run mv "$profile.new" "$profile"
        [ -s "$profile" ] || run rm -f "$profile"
    fi
    run rm -f "$stamp"
    say "set: removed aok-compat from $root"
    exit 0
fi

if [ ! -d "$root" ]; then
    echo "ERROR: $root does not exist" >&2
    exit 1
fi

say "aok-compat: installing into $root (AOK: $(aok_version), arch: $(aok_guest_arch), libc: $(aok_guest_libc))"

install_file aok-compat              "$payload/aok-compat"             755
install_file aok-compat-cgroup2      "$payload/aok-compat-cgroup2"     755
install_file aok-compat-mount        "$payload/aok-compat-mount"       755
install_file detect.sh               "$payload/detect.sh"              644
install_file systemd/aok-compat.service etc/systemd/system/aok-compat.service 644
install_file openrc/aok-compat       etc/init.d/aok-compat             755
# Prebuilt per-(libc,arch) fallback binaries under /AOK/bundled, as in
# start-wayland.sh; fall back to locally built payload when absent.
bundled=${AOK_COMPAT_BUNDLED:-/AOK/bundled}
case $(aok_guest_arch) in
    aarch64|x86_64|i386|riscv64) bundle_target="$(aok_guest_libc)-$(aok_guest_arch)" ;;
    *) bundle_target= ;;
esac
if [ "$shim" -eq 1 ]; then
    if [ -n "$bundle_target" ] && [ -f "$bundled/$bundle_target/libaokcompat.so" ]; then
        install_file "$bundled/$bundle_target/libaokcompat.so" "$payload/lib/libaokcompat.so" 755
    elif [ -f "$here/lib/libaokcompat.so" ]; then
        install_file lib/libaokcompat.so "$payload/lib/libaokcompat.so"    755
    fi
fi
if [ -n "$bundle_target" ] && [ -f "$bundled/$bundle_target/aok-overlayfs" ]; then
    install_file "$bundled/$bundle_target/aok-overlayfs" "$payload/aok-overlayfs" 755
elif [ -f "$here/lib/aok-overlayfs" ]; then
    install_file lib/aok-overlayfs   "$payload/aok-overlayfs"          755
fi

# Target-root-specific config (never overwrite once created).
cfg="$root/$payload/config"
if [ ! -f "$cfg" ]; then
    run mkdir -p "$(dirname "$cfg")"
    if [ "$dry" -eq 1 ]; then
        say "would: create $payload/config"
    else
        cat >"$cfg.cfg" <<EOF
# Written by aok-compat/install.sh -- edit freely.
PROFILE_D="$root/etc/profile.d"
AOK_COMPAT_CGROUP2=/sys/fs/cgroup
AOK_COMPAT_CONTROLLERS="cpu io memory pids"
EOF
        run mv "$cfg.cfg" "$cfg"
        note "$payload/config"
    fi
else
    say "ok: $payload/config"
fi

install_link "../lib/aok-compat/aok-compat"          usr/local/bin/aok-compat
install_link "../lib/aok-compat/aok-compat-cgroup2"  usr/local/sbin/aok-compat-cgroup2
install_link "../usr/local/lib/aok-compat/aok-compat-mount" sbin/mount.overlay

# /etc/profile.d: PATH only. Never a global LD_PRELOAD; `aok-compat shim on`
# enables the per-login-shell preload explicitly and reversibly.
profile="$root/etc/profile.d/30-aok-compat.sh"
marker='# >>> aok-compat:profile >>>'
endmark='# <<< aok-compat:profile <<<'
if [ -f "$profile" ] && grep -q "$marker" "$profile"; then
    say "ok: etc/profile.d/30-aok-compat.sh"
else
    run mkdir -p "$(dirname "$profile")"
    if [ "$dry" -eq 1 ]; then
        say "would: append marker block to etc/profile.d/30-aok-compat.sh"
    else
        touch "$profile"
        cat >>"$profile" <<EOF
$marker
case ":\$PATH:" in
    *:/usr/local/lib/aok-compat:*) ;;
    *) PATH="\$PATH:/usr/local/lib/aok-compat" ;;
esac
$endmark
EOF
        note "etc/profile.d/30-aok-compat.sh"
    fi
fi

stamp="$root/etc/aok-compat/installed"
run mkdir -p "$(dirname "$stamp")"
if [ "$dry" -eq 1 ]; then
    say "would: write etc/aok-compat/installed"
else
    {
        echo "# aok-compat stamp: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "aok=$(aok_version)"
        echo "arch=$(aok_guest_arch) libc=$(aok_guest_libc)"
        echo "$payload/"
        echo "$payload/aok-compat"
        echo "$payload/aok-compat-cgroup2"
        echo "$payload/aok-compat-mount"
        echo "$payload/detect.sh"
        echo "$payload/config"
        echo "$payload/lib/"
        echo "$payload/lib/libaokcompat.so"
        echo "$payload/aok-overlayfs"
        echo "usr/local/bin/aok-compat"
        echo "usr/local/sbin/aok-compat-cgroup2"
        echo "sbin/mount.overlay"
        echo "etc/profile.d/30-aok-compat.sh"
        echo "etc/systemd/system/aok-compat.service"
        echo "etc/init.d/aok-compat"
    } > "$stamp.new"
    grep -v '^#' "$stamp" > "$stamp.old" 2>/dev/null || :
    grep -v '^#' "$stamp.new" > "$stamp.cmp"
    if cmp -s "$stamp.old" "$stamp.cmp"; then
        rm -f "$stamp.new" "$stamp.old" "$stamp.cmp"
        say "ok: etc/aok-compat/installed"
    else
        run mv "$stamp.new" "$stamp"
        rm -f "$stamp.old" "$stamp.cmp"
        note "etc/aok-compat/installed"
    fi
fi

if aok_kernel_has_overlay; then
    say "ok: kernel already provides native overlayfs"
else
    say "warn: kernel has no native overlayfs; apply kernel/apply.sh and rebuild AOK"
fi
say "Done. Try:  aok-compat doctor"
