#!/bin/sh
# A boot script that looks below /AOK/roots while the app is still mounting the
# other roots waits for the one it names (mount_expect, kernel/fs.h). They used
# to be found empty: on the M4 an rc.local 0.3 s after the start saw nothing of
# a root that was there a second later.
#
# Runs on the host, against the emulator: ISH_LATE_MNT mounts a host directory
# on /latemnt/there two seconds after the start, and says all of /latemnt is
# there half a second after that.
#
#   ISH=path/to/ish sh tests/manual/mount_expected.sh ROOT
set -u
ISH=${ISH:-./build/ish}
ROOT=${1:?usage: mount_expected.sh ROOT}
dir=$(mktemp -d "${TMPDIR:-/tmp}/aok-late.XXXXXX") || exit 1
trap 'rm -rf "${dir:?}"' EXIT
echo from-the-host > "$dir/file"
cat > "$dir/run" <<'GUEST'
now() { read -r u _ < /proc/uptime; echo $(( ${u%.*} * 100 + 1${u#*.} - 100 )); }
began=$(now)
(ls -d /latemnt >/dev/null; echo "point $(( $(now) - began ))") &
(cat /latemnt/there/file; echo "file $(( $(now) - began ))") &
(echo "list $(ls /latemnt)"; echo "listed $(( $(now) - began ))") &
(cat /latemnt/nothing 2>/dev/null || echo "missing $(( $(now) - began ))") &
(sleep 60 & p=$!; kill $p; cat /latemnt/there/file > /dev/null & p=$!
 sleep 1; kill $p; wait $p; echo "killed $? $(( $(now) - began ))") &
wait
(began=$(now); cat /latemnt/there/file; echo "after $(( $(now) - began ))")
GUEST
out=$(ISH_LATE_MNT="$dir" ISH_REAL_MNT="$dir" perl -e 'alarm 60; exec @ARGV' \
    "$ISH" -f "$ROOT" /bin/sh /realmnt/run 2>&1 </dev/null)
printf '%s\n' "$out"
fails=0
check() { if [ "$2" "$3" "$4" ] 2>/dev/null; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }
val() { printf '%s\n' "$out" | awk -v k="$1" '$1 == k { print $NF }'; }
check "the directory itself is looked up at once" "$(val point)" -lt 120
check "the file is read, both times" "$(printf '%s\n' "$out" | grep -c from-the-host)" -eq 2
check "it waited for the mount" "$(val file)" -ge 120
check "and not for the rest" "$(val file)" -lt "$(val listed)"
check "listing waits for them all" "$(val listed)" -ge 170
check "and finds it" "$(printf '%s\n' "$out" | grep -c '^list there$')" -eq 1
check "a name that never comes ends with them" "$(val missing)" -ge 170
check "a signal ends the wait" "$(val killed)" -lt 170
check "nothing waits afterwards" "$(val after)" -lt 60
[ "$fails" = 0 ] && echo "mount_expected: PASS" || echo "mount_expected: FAIL"
exit "$fails"
