# Sourced by install.sh and aok-compat. Probes capabilities, never versions.
# `uname -r` on AOK is a promise ("5.10.0-ish_aok"), not a feature list.

aok_is_present() {
    [ -d /proc/ish ] || [ -r /proc/ish/version ]
}

aok_version() {
    if [ -r /proc/ish/version ]; then
        cat /proc/ish/version
    else
        echo "unknown"
    fi
}

aok_guest_arch() {
    uname -m 2>/dev/null || echo unknown
}

aok_guest_libc() {
    if [ -e /lib/ld-musl-*.so.1 ]; then
        echo musl
    elif command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi 'GNU libc\|glibc'; then
        echo glibc
    else
        echo unknown
    fi
}

aok_kernel_has_overlay() {
    [ -r /proc/filesystems ] && grep -q '[[:space:]]overlay$' /proc/filesystems
}

aok_have_cgroup2_file() {
    # $1 = relative file name, $2 = cgroup2 mount (default /sys/fs/cgroup)
    _d=${2:-/sys/fs/cgroup}
    [ -f "$_d/$1" ]
}

aok_cgroup2_mounted() {
    [ -f /sys/fs/cgroup/cgroup.controllers ] || [ -f /sys/fs/cgroup/cgroup.procs ]
}

aok_cgroup2_base() {
    for _d in /sys/fs/cgroup /sys/fs/cgroup/unified; do
        [ -f "$_d/cgroup.procs" ] && [ -f "$_d/cgroup.controllers" ] && { echo "$_d"; return 0; }
    done
    return 1
}

aok_compat_hash() {
    # Portable short hash of a file (sha256sum/shasum/cksum).
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -c1-16
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -c1-16
    else
        cksum "$1" | cut -d' ' -f1
    fi
}
