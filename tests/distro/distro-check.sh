#!/bin/sh
# distro-check.sh -- what works in this root, one line a check.
#
# Run inside a distribution's root, under AOK-Workstation and on real Linux;
# tools/distro-gap.py does both and compares them (docs/distro_gap_plan.md).
# Nothing here knows which of the two it is on, and nothing here is AOK's:
# a check asks what any user of the distribution could.
#
#   distro-check.sh tree              every file: type, mode, owner, link, size
#   distro-check.sh base              tools, kernel interfaces, packages
#   distro-check.sh boot              services, once an init is running
#   distro-check.sh one NAME          only the checks whose name contains NAME
#
# A result line is AREA<tab>CHECK<tab>pass|fail|skip<tab>DETAIL. `skip` means
# the root has not got the program. POSIX sh, dash and BusyBox included; needs
# `timeout`, which every distribution in the plan has.
#
# It installs and removes one small package and makes one user: run it on a
# copy of a root, never on one that matters.

LC_ALL=C; export LC_ALL
TAB=$(printf '\t')
only=
W=${TMPDIR:-/tmp}/distro-check.$$
LIMIT=${DISTRO_CHECK_LIMIT:-60} # seconds one check may take

have() { command -v "$1" >/dev/null 2>&1; }

say() { # AREA CHECK RESULT DETAIL
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$(printf '%s' "$4" | tr '\t\n\r' '   ' | cut -c1-200)"
}

# t AREA CHECK TOOLS SCRIPT: runs SCRIPT with sh -e in a directory of its own.
# TOOLS, separated by spaces, must exist or the check is skipped.
t() {
    case "$1 $2" in *"$only"*) ;; *) return 0 ;; esac
    for tool in $3; do
        have "$tool" || { say "$1" "$2" skip "no $tool"; return 0; }
    done
    d=$W/$1-$2; mkdir -p "$d"
    # To a file and not through a pipe, which a daemon the check left behind
    # would hold open.
    (cd "$d" && exec timeout "$LIMIT" sh -ec "$4") >"$d.out" 2>&1 </dev/null; rc=$?
    out=$(tail -n 3 "$d.out")
    if [ $rc = 0 ]; then
        say "$1" "$2" pass ""
    else
        [ $rc = 124 ] && out="timed out after ${LIMIT}s $out"
        say "$1" "$2" fail "rc=$rc $out"
    fi
}

# --- tree ------------------------------------------------------------------
tree() {
    # A directory's size and link count belong to the filesystem, not the root.
    find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /AOK \) -prune -o \
        \( -type d -exec stat -c 'd %a %u %g - - %n' {} + \) -o \
        \( -type l -exec stat -c 'l - %u %g - - %N' {} + \) -o \
        \( -type f -exec stat -c 'f %a %u %g %h %s %n' {} + \) -o \
        -exec stat -c 'o %a %u %g %h %t:%T %n' {} +
    # File capabilities (ping, for one) are an extended attribute.
    if have getcap; then getcap -r / 2>/dev/null | sed 's/^/cap /'; fi
}

# --- base ------------------------------------------------------------------
tools() {
    t use c "cc" 'printf "#include <stdio.h>\n#include <pthread.h>\nstatic void *f(void *a) { return a; }\nint main(void) { pthread_t t; void *r; pthread_create(&t, 0, f, \"x\"); pthread_join(t, &r); puts(r); return 0; }\n" > a.c; cc -O2 -pthread a.c -o a; [ "$(./a)" = x ]'
    t use c-asan "gcc" 'echo "int main(void) { return 0; }" > a.c; gcc -fsanitize=address a.c -o a; ./a'
    t use cxx "c++" 'printf "#include <iostream>\n#include <filesystem>\nint main() { try { throw 1; } catch (int) {} std::cout << std::filesystem::exists(\"/\"); }\n" > a.cc; c++ -std=c++17 a.cc -o a; [ "$(./a)" = 1 ]'
    t use make "make cc" 'printf "all: a b\na b:\n\techo int main\\(void\\){return 0\\;} > \$@.c; cc \$@.c -o \$@\n" > Makefile; make -j4; ./a; ./b'
    t use python "python3" 'python3 -c "import ssl, sqlite3, ctypes, hashlib, json; sqlite3.connect(\"x.db\").execute(\"create table t(a)\")"'
    t use python-subprocess "python3" 'python3 -c "import subprocess; assert subprocess.check_output([\"echo\", \"x\"]) == b\"x\\n\""'
    t use python-multiprocessing "python3" 'printf "%s\n" "import multiprocessing as m" "def f(x): return x * x" "if __name__ == \"__main__\":" "    for how in (\"fork\", \"spawn\", \"forkserver\"):" "        with m.get_context(how).Pool(2) as p: assert p.map(f, range(9))[8] == 64" > a.py; python3 a.py'
    t use python-asyncio "python3" 'python3 -c "
import asyncio
async def f():
    p = await asyncio.create_subprocess_exec(\"true\"); assert await p.wait() == 0
    s = await asyncio.start_server(lambda r, w: w.close(), \"127.0.0.1\", 0); s.close()
asyncio.run(f())"'
    t use python-venv "python3" 'python3 -c "import ensurepip" 2>/dev/null || { echo no ensurepip in this root; exit 0; }; python3 -m venv v; v/bin/python -c "import sys; assert sys.prefix != sys.base_prefix"'
    t use perl "perl" 'perl -MSocket -MPOSIX -e "fork // die; print strftime(q(%Y), gmtime)"'
    t use node "node" 'node -e "const w=require(\"worker_threads\"); new w.Worker(\"process.exit(0)\",{eval:true}); require(\"child_process\").execSync(\"true\")"'
    t use go "go" 'printf "package main\nimport \"os/exec\"\nfunc main() { if exec.Command(\"true\").Run() != nil { panic(1) } }\n" > a.go; HOME=$PWD GOFLAGS=-mod=mod go run a.go'
    t use rust "rustc" 'echo "fn main() { std::thread::spawn(|| ()).join().unwrap(); }" > a.rs; rustc a.rs; ./a'
    t use java "java" 'java -version'
    t use git "git" 'git init -q a; cd a; echo x > f; git add f; git -c user.name=a -c user.email=a@example.invalid commit -qm x; cd ..; git clone -q a b; [ "$(cat b/f)" = x ]; git -C b fsck --strict'
    t use tmux "tmux" 'tmux -L dc$$ -f /dev/null new-session -d -x 80 -y 24 "echo ready; sleep 30"; sleep 1; tmux -L dc$$ capture-pane -p | grep -q ready; tmux -L dc$$ kill-server'
    t use ssh "ssh ssh-keygen" 'S=$(command -v sshd || echo /usr/sbin/sshd); [ -x "$S" ] || { echo no sshd in this root; exit 0; }; mkdir -p /run/sshd; ssh-keygen -q -t ed25519 -N "" -f h; ssh-keygen -q -t ed25519 -N "" -f k; cp k.pub a; chmod 600 a; "$S" -p 22722 -h $PWD/h -o AuthorizedKeysFile=$PWD/a -o StrictModes=no -o PidFile=$PWD/pid -o ListenAddress=127.0.0.1; sleep 1; r=0; ssh -p 22722 -i k -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null 127.0.0.1 true || r=$?; kill $(cat pid); exit $r'
    t use gpg "gpg" 'mkdir -m 700 g; gpg --homedir g --batch --passphrase "" --quick-gen-key a@example.invalid ed25519; echo x > f; gpg --homedir g --batch --passphrase "" --pinentry-mode loopback -s f; gpg --homedir g --verify f.gpg; gpgconf --homedir g --kill all'
    t use tar "tar" 'mkdir a; echo x > a/f; ln a/f a/g; ln -s f a/s; chmod 4751 a/f; tar cf a.tar a; mkdir b; tar xpf a.tar -C b; [ "$(stat -c %a:%h b/a/f)" = 4751:2 ]; [ -L b/a/s ]'
    t use cp-attributes "cp" 'echo x > a; chmod 640 a; touch -d "2020-01-02 03:04:05" a; cp -a a b; [ "$(stat -c %a:%Y a)" = "$(stat -c %a:%Y b)" ]; mkdir d; cp -r /etc/passwd d; mv d e; rm -r e'
    t use coreutils "sort" 'seq 1 20000 | sort -R | sort -n | tail -1 | grep -qx 20000; ls -la / >/dev/null; df / >/dev/null; du -s /etc >/dev/null; id >/dev/null; date >/dev/null; nproc >/dev/null; uname -a >/dev/null; stat / >/dev/null; mktemp -p . >/dev/null; sha256sum /etc/passwd >/dev/null; truncate -s 10M z; sync; readlink -f /proc/self/exe >/dev/null'
    t use ps "ps" 'ps aux | grep -q "[p]s aux"; ps -eo pid,ppid,stat,comm >/dev/null'
    t use top "top" 'top -b -n 1 | head -5'
    t use free "free" 'free -m'
    t use lscpu "lscpu" 'lscpu'
    t use lsblk "lsblk" 'lsblk'
    t use findmnt "findmnt" 'findmnt / >/dev/null; findmnt --verify --tab-file /dev/null || true'
    t use lsof "lsof" 'lsof -p $$ >/dev/null'
    t use ip "ip" 'ip addr show lo; ip route; ip -6 addr >/dev/null; ip link show lo'
    t use ss "ss" 'ss -tlnp >/dev/null; ss -xa >/dev/null'
    t use ping "ping" 'ping -c 1 127.0.0.1'
    t use curl "curl" 'curl --version; curl -s file:///etc/passwd >/dev/null'
    t use strace "strace" 'strace -f -o o sh -c "true; ls / >/dev/null"; grep -q execve o'
    t use gdb "gdb" 'gdb -batch -ex "break main" -ex run -ex bt /bin/true 2>&1 | grep -q "exited\|main\|Breakpoint"'
    t use useradd "useradd userdel su" 'useradd -m dcuser; r=0; su dcuser -c "id -un; cd; touch x" | grep -qx dcuser || r=1; userdel -r dcuser 2>/dev/null || true; exit $r'
    t use sudo "sudo" 'sudo -n -u nobody id -un | grep -qx nobody'
    t use locale "locale" 'locale -a | grep -qi "c.utf"; LC_ALL=C.UTF-8 awk "BEGIN { print length(\"é\") }" >/dev/null'
    t use dmesg "dmesg" 'dmesg >/dev/null'
    t use flock "flock" 'flock l -c true; flock l sh -c "! flock -n l true"'
    t use at-exit-core "sh" 'ulimit -c 0; sh -c "kill -SEGV \$\$" || [ $? = 139 ]'
    t use dbus "dbus-run-session dbus-send" 'dbus-run-session -- dbus-send --session --print-reply --dest=org.freedesktop.DBus / org.freedesktop.DBus.ListNames'
}

kernel() {
    # What util-linux and container tools ask of a kernel. Each mount is in a
    # mount namespace of its own, so nothing is left behind.
    t kernel unshare-mount "unshare" 'unshare -m true'
    t kernel unshare-user "unshare" 'unshare -Ur id -u | grep -qx 0'
    t kernel unshare-pid "unshare" 'unshare -pf --mount-proc sh -c "echo \$\$" | grep -qx 1'
    t kernel unshare-net "unshare ip" 'unshare -n ip link show lo'
    t kernel unshare-uts "unshare" 'unshare -u sh -c "hostname dc 2>/dev/null || echo dc > /proc/sys/kernel/hostname; uname -n" | grep -qx dc'
    t kernel unshare-ipc "unshare" 'unshare -i true'
    t kernel unshare-cgroup "unshare" 'unshare -C true'
    t kernel unshare-time "unshare" 'unshare -T true'
    t kernel mount-tmpfs "unshare mount" 'mkdir m; unshare -m sh -ec "mount -t tmpfs -o size=1m,mode=700 x m; echo x > m/f; umount m"; [ ! -e m/f ]'
    t kernel mount-bind-ro "unshare mount" 'mkdir a b; unshare -m sh -ec "mount --bind a b; mount -o remount,bind,ro b; ! touch b/f"'
    t kernel mount-overlay "unshare mount" 'mkdir l m; echo x > l/f; unshare -m sh -ec "mount -t tmpfs x m; mkdir m/u m/w m/o; mount -t overlay o -o lowerdir=l,upperdir=m/u,workdir=m/w m/o; echo y > m/o/f; grep -qx y m/o/f"; grep -qx x l/f'
    t kernel mount-loop "unshare mount mkfs.ext4" 'truncate -s 8M i; mkfs.ext4 -q i; mkdir m; unshare -m mount -o loop i m'
    t kernel bwrap "bwrap" 'bwrap --unshare-all --ro-bind / / --proc /proc --dev /dev --tmpfs /tmp true'
    t kernel podman "podman" 'podman info >/dev/null'
    t kernel cgroup-freeze "mkdir" 'c=$(for d in /sys/fs/cgroup /sys/fs/cgroup/unified; do [ -f $d/cgroup.procs ] && [ -f $d/cgroup.controllers ] && echo $d && break; done); [ -n "$c" ] || { echo no cgroup2; exit 1; }; mkdir $c/dc$$; r=0; [ -f $c/dc$$/cgroup.freeze ] && [ -f $c/dc$$/cgroup.kill ] || r=1; rmdir $c/dc$$; exit $r'
    t kernel xattr "setfattr getfattr" 'echo x > f; setfattr -n user.a -v b f; getfattr -n user.a f'
    t kernel acl "setfacl getfacl" 'echo x > f; setfacl -m u:1:r f; getfacl f | grep -q "user:.*:r--"'
    t kernel setcap "setcap getcap" 'cp /bin/true f; setcap cap_net_raw+ep f; getcap f | grep -q cap_net_raw'
    t kernel chattr "chattr lsattr" 'echo x > f; lsattr f; chattr +i f; r=0; rm -f f 2>/dev/null && r=1; chattr -i f; exit $r'
    t kernel fallocate "fallocate" 'fallocate -l 1M f; fallocate -p -o 0 -l 4096 f; [ "$(stat -c %s f)" = 1048576 ]'
    t kernel prlimit "prlimit" 'prlimit --nofile=100 sh -c "ulimit -n" | grep -qx 100'
    t kernel setpriv "setpriv" 'setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs id -u | grep -qx 65534'
    t kernel chrt "chrt" 'chrt -p $$'
    t kernel ionice "ionice" 'ionice -c 3 true'
    t kernel nsenter "nsenter" 'nsenter -t $$ -m true'
    t kernel ipcs "ipcmk ipcs ipcrm" 'id=$(ipcmk -M 4096 | grep -o "[0-9]*$"); ipcs -m -i $id; ipcrm -m $id'
    t kernel inotify "inotifywait" '(sleep 1; echo x > f) & inotifywait -t 10 -e create .'
    t kernel fanotify "python3" 'python3 -c "
import ctypes, os
c = ctypes.CDLL(None, use_errno=True)
fd = c.fanotify_init(0x200, 0)
if fd < 0: raise SystemExit(\"fanotify_init: \" + os.strerror(ctypes.get_errno()))"'
}

# Names under /proc and /sys, so that the comparison can say what a program
# would look for and not find. Not a check: real Linux differs by version.
names() {
    for f in $(find /proc/sys -type f 2>/dev/null | sort) /proc/[a-z]* /proc/self/*; do
        case $f in /proc/sys/net/ipv[46]/*/*/*) continue ;; esac
        [ -e "$f" ] || [ -L "$f" ] && say names "$f" info ""
    done
}

# Downloads, so what a slow mirror takes is no verdict.
packages() {
    LIMIT=$((LIMIT * 4))
    if have apt-get; then
        t packages refresh apt-get 'apt-get update 2>&1 | tee o; ! grep -q "^E:\|^Err" o'
        t packages install apt-get 'DEBIAN_FRONTEND=noninteractive apt-get install -y hello; hello'
        t packages remove apt-get 'DEBIAN_FRONTEND=noninteractive apt-get purge -y hello; ! command -v hello'
        t packages verify dpkg 'dpkg --audit | tee o; [ ! -s o ]'
    elif have dnf; then
        t packages refresh dnf 'dnf -y makecache'
        t packages install dnf 'dnf -y install hello; hello'
        t packages remove dnf 'dnf -y remove hello; ! command -v hello'
        t packages verify rpm 'rpm -V glibc filesystem || rpm -V glibc'
    elif have zypper; then
        t packages refresh zypper 'zypper -n refresh'
        t packages install zypper 'zypper -n install hello; hello'
        t packages remove zypper 'zypper -n remove hello; ! command -v hello'
    elif have pacman; then
        t packages refresh pacman 'pacman -Sy --noconfirm'
        t packages keyring pacman-key 'pacman-key --init && pacman-key --populate'
        t packages install pacman 'pacman -S --noconfirm tree; tree --version'
        t packages remove pacman 'pacman -R --noconfirm tree; ! command -v tree'
        t packages verify pacman 'pacman -Qkq glibc | tee o; [ ! -s o ]'
    elif have xbps-install; then
        t packages refresh xbps-install 'xbps-install -Sy'
        t packages install xbps-install 'xbps-install -y hello; hello'
        t packages remove xbps-remove 'xbps-remove -y hello; ! command -v hello'
    elif have apk; then
        t packages refresh apk 'apk update'
        t packages install apk 'apk add hello || apk add tree'
        t packages remove apk 'apk del hello 2>/dev/null || apk del tree'
    fi
}

# --- boot ------------------------------------------------------------------
boot() {
    # This was started by the shell that then becomes the init, and systemd is
    # called "init" until it has set itself up.
    n=0
    while [ $n -lt 20 ]; do
        case $(cat /proc/1/comm) in sh | dash | bash | busybox) ;; systemd) break ;; *) have systemctl || break ;; esac
        sleep 1; n=$((n + 1))
    done
    if have systemctl && [ "$(cat /proc/1/comm)" = systemd ]; then
        n=0
        while :; do
            state=$(timeout 10 systemctl is-system-running 2>&1)
            case $state in running | degraded | maintenance) break ;; esac
            n=$((n + 2)); [ $n -ge "${DISTRO_CHECK_BOOT:-150}" ] && break
            sleep 2
        done
        case $state in running | degraded) say boot reached pass "" ;; *) say boot reached fail "$state after ${n}s" ;; esac
        # One line for each unit that was meant to run and each that failed, so
        # that the two machines' lists line up by unit.
        systemctl list-units --all --plain --no-legend --type=service,socket,mount,timer,path,target 2>/dev/null |
        while read -r unit load active sub rest; do
            [ "$load" = loaded ] || continue
            case $active in
                active) say unit "$unit" pass "" ;;
                failed) say unit "$unit" fail "$(systemctl show -p Result -p ExecMainStatus "$unit" | tr '\n' ' ') $(journalctl -b -u "$unit" -o cat -n 3 --no-pager 2>/dev/null)" ;;
                *) say unit "$unit" skip "$active $sub" ;;
            esac
        done
        t boot journal journalctl 'journalctl -b --no-pager | head -1 | grep -q .'
        t boot logind loginctl 'loginctl list-sessions'
        t boot run systemd-run 'systemd-run --wait --pipe -q true'
        t boot run-user "systemd-run runuser" 'systemd-run --wait --pipe -q -p User=nobody id -un | grep -qx nobody'
        t boot timer systemd-run 'systemd-run -q --unit=dct --on-active=1 --timer-property=AccuracySec=100ms touch /run/dct; for i in 1 2 3 4 5 6 7 8 9 10; do [ -e /run/dct ] && exit 0; sleep 1; done; exit 1'
        t boot stop systemd-run 'systemd-run -q --unit=dcs sleep 1000; systemctl kill dcs; sleep 1; ! systemctl is-active dcs'
        t boot freeze systemd-run 'systemd-run -q --unit=dcf sleep 1000; r=0; systemctl freeze dcf || r=1; systemctl thaw dcf || true; systemctl stop dcf; exit $r'
        # A sandbox option that quietly does nothing passes `true`, so each of
        # these looks for its effect.
        s() { t sandbox "$1" systemd-run "systemd-run --wait --pipe -q -p $2 sh -ec '$3'"; }
        s PrivateTmp PrivateTmp=yes '[ -z "$(ls -A /tmp)" ]'
        s ProtectSystem ProtectSystem=strict '! touch /etc/dc 2>/dev/null'
        s ProtectHome ProtectHome=yes '! ls /root 2>/dev/null | grep -q .'
        s PrivateNetwork PrivateNetwork=yes '[ "$(ls /sys/class/net | wc -l)" = 1 ]'
        s PrivateDevices PrivateDevices=yes '[ ! -e /dev/mem ]; [ -c /dev/null ]'
        s PrivateUsers PrivateUsers=yes '[ "$(wc -l < /proc/self/uid_map)" -gt 1 ]'
        s DynamicUser DynamicUser=yes '[ "$(id -u)" -ge 61184 ]'
        s SystemCallFilter SystemCallFilter=~chroot '! chroot / true 2>/dev/null'
        s NoNewPrivileges NoNewPrivileges=yes 'grep -q "NoNewPrivs:.1" /proc/self/status'
        s ProtectProc ProtectProc=invisible 'true'
        s ProtectKernelTunables ProtectKernelTunables=yes '! echo x 2>/dev/null > /proc/sys/kernel/domainname'
        s CapabilityBoundingSet CapabilityBoundingSet=CAP_CHOWN '! mount -t tmpfs x /mnt 2>/dev/null'
        s ReadOnlyPaths ReadOnlyPaths=/var '! touch /var/dc 2>/dev/null'
        s StateDirectory StateDirectory=dc '[ -d /var/lib/dc ]'
        s TasksMax TasksMax=5 'p=$(sed -n "s/^0:://p" /proc/self/cgroup); [ "$(cat /sys/fs/cgroup$p/pids.max)" = 5 ]; ! (for i in 1 2 3 4 5 6; do sleep 1 & done) 2>/dev/null'
        s MemoryMax MemoryMax=64M 'p=$(sed -n "s/^0:://p" /proc/self/cgroup); [ "$(cat /sys/fs/cgroup$p/memory.max)" = 67108864 ]'
        s CPUQuota CPUQuota=50% 'p=$(sed -n "s/^0:://p" /proc/self/cgroup); grep -q ^50000 /sys/fs/cgroup$p/cpu.max'
    else
        # sysvinit, OpenRC, runit: give the boot scripts time to finish.
        n=0
        while [ $n -lt 40 ]; do
            if have rc-status; then rc-status -r >/dev/null 2>&1 && break
            elif have runlevel; then case $(runlevel 2>/dev/null) in *[2-5]) break ;; esac
            elif [ -d /run/runit ] || [ -d /etc/runit ]; then [ $n -ge 10 ] && break
            else break
            fi
            n=$((n + 2)); sleep 2
        done
        say boot reached "$([ $n -lt 40 ] && echo pass || echo fail)" "pid 1 is $(cat /proc/1/comm)"
        t boot runlevel runlevel 'runlevel | grep -q "[2-5]$"'
        if have service && ! have rc-status; then
            service --status-all 2>/dev/null | while read -r _ mark _ name; do
                case $mark in +) say unit "$name" pass "" ;; -) say unit "$name" skip "not running" ;; esac
            done
        fi
        t boot openrc rc-status '! rc-status -a | grep crashed'
    fi
    t boot zombies ps 'sleep 2; ps -eo stat,comm | tee o | awk "/^Z/ { n++ } END { exit n > 0 }" || { grep ^Z o; exit 1; }'
}

mkdir -p "$W"
trap 'rm -rf "${W:?}"' EXIT
base() {
    # Side by side, since they do not touch each other's files. Each result is
    # one write, so the lines stay whole, in no particular order.
    for part in tools kernel names packages; do $part & done
    wait
}
case ${1:-base} in
    tree) tree ;;
    base) base ;;
    boot) boot ;;
    one) only=${2:?a check name}; tools; kernel; packages ;;
    *) sed -n '2,20p' "$0" >&2; exit 2 ;;
esac
