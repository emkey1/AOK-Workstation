#!/bin/sh
# Everything install.sh inspects is a shim on a private PATH, so each scenario
# is exact and nothing outside the temporary rootfs is touched.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
installer=${AOK_COMPAT_INSTALLER:-"$here/install.sh"}
work=$(mktemp -d /tmp/aok-compat-test.XXXXXX)
trap 'rm -rf "$work"' EXIT INT TERM

mkdir -p "$work/bin" "$work/root/etc/profile.d" "$work/root/sbin"
cat >"$work/bin/uname" <<'EOF'
#!/bin/sh
case ${1:-} in
    -m) echo aarch64 ;;
    -r) echo 5.10.0-ish_aok ;;
    *) echo shim-uname ;;
esac
EOF
cat >"$work/bin/mount" <<'EOF'
#!/bin/sh
echo shim-mount "$@"
EOF
chmod 755 "$work/bin/uname" "$work/bin/mount"
export PATH="$work/bin:$PATH"

out=$work/log
run() { "$installer" "$@" >"$out" 2>&1; }

# 1. --dry-run changes nothing.
run --root "$work/root" --dry-run
[ ! -e "$work/root/usr/local/lib/aok-compat" ] || { echo "FAIL: dry-run wrote files"; exit 1; }
grep -q 'would:' "$out" || { echo "FAIL: dry-run said nothing"; cat "$out"; exit 1; }
echo "ok: --dry-run"

# 2. Install into an empty rootfs.
run --root "$work/root"
[ -x "$work/root/usr/local/lib/aok-compat/aok-compat" ] || { echo "FAIL: CLI missing"; exit 1; }
[ -L "$work/root/sbin/mount.overlay" ] || { echo "FAIL: mount.overlay missing"; exit 1; }
[ -f "$work/root/etc/aok-compat/installed" ] || { echo "FAIL: stamp missing"; exit 1; }
grep -q 'aok-compat:profile' "$work/root/etc/profile.d/30-aok-compat.sh" || { echo "FAIL: profile marker"; exit 1; }
echo "ok: install"

# 3. Idempotence: second run reports "Nothing to do" or "ok:" only.
run --root "$work/root"
! grep -q '^set:' "$out" || { echo "FAIL: second install changed files"; cat "$out"; exit 1; }
echo "ok: idempotent"

# 4. User edits to profile.d are preserved on re-install.
printf '\n# a user line\nexport MY_SETTING=1\n' >> "$work/root/etc/profile.d/30-aok-compat.sh"
run --root "$work/root"
grep -q 'MY_SETTING=1' "$work/root/etc/profile.d/30-aok-compat.sh" || { echo "FAIL: user line lost"; exit 1; }
echo "ok: user file preserved"

# 5. --remove cleans up only what was installed.
run --root "$work/root" --remove
[ ! -e "$work/root/usr/local/lib/aok-compat/aok-compat" ] || { echo "FAIL: payload left"; exit 1; }
[ ! -e "$work/root/etc/aok-compat/installed" ] || { echo "FAIL: stamp left"; exit 1; }
grep -q 'MY_SETTING=1' "$work/root/etc/profile.d/30-aok-compat.sh" || { echo "FAIL: user line lost on remove"; exit 1; }
echo "ok: --remove"

echo "install.sh: all checks passed"
