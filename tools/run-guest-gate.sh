#!/bin/sh
# Run the guest regression suite across every guest root, and report totals.
#
# This is the release gate. The rule it exists to enforce is that a release
# runs the full suite on EVERY architecture AND on real hardware -- and,
# since 552, on a glibc root as well as the musl ones.
#
# That last part is the lesson of the 552 cycle. build/alpine-*-test are four
# architectures but only ONE libc, and four kernel bugs shipped through that
# gap in a single release: glibc rewrites CLOCK_PROCESS_CPUTIME_ID into a
# dynamic clock id before the syscall while musl passes the constant, so
# timer_create, clock_nanosleep, clock_getcpuclockid and clock_getres(NULL)
# were all broken for glibc programs and green on every Alpine root. A fifth
# leg on build/devuan-arm64-test costs one more suite run and closes it.
#
# The SIXTH leg, build/devuan-amd64-test, is the lesson of that fix being
# half a fix. One glibc leg is one glibc leg on ONE guest architecture, and
# libc choice interacts with the execution engine: each guest has its own JIT
# frontend, so a glibc-only defect in the amd64 engine is invisible to a
# devuan-arm64 leg and an amd64-only defect is invisible to every Alpine leg.
# jit_writer_starvation was exactly that shape -- the amd64 frontend never
# checked jit->write_wanted, so a compute-bound thread held jetsam_lock for
# read across millions of blocks, and only glibc's pthread_create asked for
# the write lock often enough to show it. It failed 8/8 on this leg while the
# five-leg gate was green.
#
# The SEVENTH, build/alpine-ppc64-test, came in after 582. ppc64le had been a guest
# since October with no leg of its own, and by the time somebody ran the suite there,
# 14 tests failed: instructions gcc uses in plain loops, gamepads, and code written
# over code, which went on running as it was.
#
# A root that is not there is a leg that did not run, and that is a failure too: it
# used to be passed over without a word. tools/test-root.sh fetches them.
#
# Usage:
#   tools/run-guest-gate.sh                 # every local root, then e2e
#   tools/run-guest-gate.sh --no-e2e        # skip the end-to-end suite
#   tools/run-guest-gate.sh --only arm64    # one root, by name
#   tools/run-guest-gate.sh --parallel      # run the local legs at once
#   tools/run-guest-gate.sh --unpriv        # add an UNPRIVILEGED leg (see below)
#   tools/run-guest-gate.sh --only config   # just the opt-in passes, on every root
#   tools/run-guest-gate.sh --device m4pt --device-id <udid> [--device-root <name>]
#                                           # also run it on a device: over ssh, and
#                                           # relaunched over the cable for the opt-in
#                                           # passes. The root is the one to boot, and
#                                           # the default one is back up at the end.
#   tools/run-guest-gate.sh --only device --device ...      # that leg alone
#   tools/run-guest-gate.sh --only native   # just the native-mode leg
#
# The native leg (native mode, docs/native_mode_plan.md) runs in a root built
# from NOTHING each time -- no distribution at all, only what the kernel
# provisions -- so it needs no build/*-test root and always runs. It boots
# that root several times, because what it checks includes what a boot does:
# the provisioning, then SmallCLUE's init as pid 1 with /etc/rc and runit.
#
# --unpriv adds one leg that runs the suite as an ordinary user instead of
# root. Every other leg runs the CLI as uid 0, where a parent directory is
# always writable and an ownership check always passes -- so a whole class of
# permission-ORDERING bugs is unreachable from the gate as it stands. Two of
# them shipped: `mkdir -p` reporting EACCES where Linux reports EEXIST (2026-08),
# and `rm -f` on a missing name reporting EACCES where Linux reports ENOENT
# (2026-09), the latter killing the entire suite on the first cache miss with no
# diagnostic. Neither was subtle; both were simply invisible. The tests that
# cover those now drop privileges in-process, which is the durable fix, and this
# leg is the belt to that pair of braces: it also catches a test that FAILS
# rather than skips when it cannot have privilege.
#
# --parallel runs the seven local legs concurrently instead of one after
# another: roughly 45 minutes rather than three and a half hours on an 8-core
# Mac, and the way this project has run multi-arch sweeps historically. The cost is load, and
# load makes the timing-sensitive tests flake -- so treat a failure under
# --parallel as a question, not an answer, and re-run that leg on a quiet
# machine before believing it.
#
# Exits non-zero if any leg reports a failure, so it can gate a release script.

set -u

cd "$(dirname "$0")/.." || exit 1
REPO=$(pwd)
LOGDIR=${GATE_LOGDIR:-$REPO/build/gate-logs}
ISH=$REPO/build/ish
RUN_E2E=1
PARALLEL=0
UNPRIV=0
ONLY=
DEVICE=
DEVICE_PORT=${GATE_DEVICE_PORT:-1022}
DEVICE_ID=${GATE_DEVICE_ID:-}
DEVICE_ROOT=${GATE_DEVICE_ROOT:-}

while [ $# -gt 0 ]; do
    case "$1" in
        --no-e2e)  RUN_E2E=0 ;;
        --parallel|-j) PARALLEL=1 ;;
        --unpriv|--unprivileged) UNPRIV=1 ;;
        --only)    shift; ONLY=${1:-} ;;
        --device)  shift; DEVICE=${1:-} ;;
        --device-id) shift; DEVICE_ID=${1:-} ;;
        --device-root) shift; DEVICE_ROOT=${1:-} ;;
        --port)    shift; DEVICE_PORT=${1:-1022} ;;
        -h|--help) sed -n '2,/^set -u/p' "$0" | sed '$d'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

# The device leg runs the app that is on the device.
[ "$ONLY" = device ] || [ -x "$ISH" ] || { echo "no build/ish -- run: ninja -C build ish" >&2; exit 1; }
mkdir -p "$LOGDIR" || exit 1
# Stale logs from a previous run are worse than none: a summary that greps the
# directory will happily report yesterday's failures as today's.
rm -f "$LOGDIR"/*.log "$LOGDIR"/*.rc

fail_total=0
legs_run=0

# Is this leg wanted, and does its root exist?
leg_wanted() {
    if [ -n "$ONLY" ] && [ "$ONLY" != "$1" ] && [ "$ONLY" != config ]; then return 1; fi
    if [ ! -d "$2" ]; then
        echo "  $1: NOT RUN (no $2 -- tools/test-root.sh $(basename "$2"))"
        fail_total=$((fail_total + 1))
        return 1
    fi
    return 0
}

# The suite run itself, with its exit status left in $LOGDIR/<name>.rc so the
# parallel path can score it after waiting.
leg_run() {
    "$ISH" -f "$2" /bin/sh -c '/AOK/tests/setup-regressions.sh --run 2>&1' \
        > "$LOGDIR/$1.log" 2>&1
    echo $? > "$LOGDIR/$1.rc"
}

# Runs of just the tests that need the emulator started a particular way.
#
# Ten tests skip in a plain suite run, all for the same reason: the feature each
# covers is off by default. That is not a skip to tolerate -- it is the gate quietly
# declining to test swap, compressed memory, the accelerators, the memory guard and
# cross-device rename, while reporting a clean sweep. A skip is an untested claim
# wearing a pass's clothes.
#
# On EVERY root, and on the device (the maintainer's rule, 2026-12-24). These ran in
# one root until then, on the argument that the features are the kernel's and not an
# architecture's; the frame that is evicted under a JIT, and the syscall the
# accelerators add, are both.
#
# They cannot share one environment. swap_roundtrip needs a swap FILE and
# zram_refill needs there to be none, and both knobs are read once when the
# emulator boots. So each configuration is its own short run of only the tests it
# makes runnable.
#
# The memory budget is pinned rather than inherited. On a Mac the CLI's budget is
# whatever the host has, which makes "is the guard engaged" and "is there room to go
# cold" depend on what else is running; the compression tests need a known headroom
# to sit in, and mem_guard_small_growth needs the guard armed at all.
CONFIGS="zram zswap memguard features"
config_tests() {
    case "$1" in
        # A pool and NO file, so nothing can reach flash.
        zram)     echo zswap_roundtrip,zswap_fork_cow,zram_idle_reclaim,zram_refill,zswap_early,swap_thrash_guard,swap_learns,swap_code_page,swap_cow_pages,userfaultfd_writes,string_calls_restarted ;;
        # The compressed tier in front of a real swap file.
        zswap)    echo swap_roundtrip,zswap_roundtrip,zswap_fork_cow,zram_idle_reclaim,zswap_early,swap_thrash_guard,swap_learns,swap_code_page,swap_cow_pages,userfaultfd_writes,string_calls_restarted ;;
        # The growth guard only exists when there is a budget to be near the end of.
        memguard) echo mem_guard_small_growth ;;
        # A second fakefs mount, so rename across devices is really across; the two
        # accelerators; and a shared realfs mount, mounted the way the app mounts
        # /AOK/persist, which the CLI does not have.
        features) echo mount_cross_dev,aes_gcm_accel,pixman_accel,pixman_shim,realfs_shared_owner ;;
    esac
}
config_env() {
    case "${2:-}$1" in
        zram)     echo "ISH_GUEST_SWAP_MB=0 ISH_GUEST_ZSWAP_MB=128 ISH_GUEST_MEM_BUDGET_MB=1200 ISH_GUEST_MEM_HEADROOM_MB=100" ;;
        zswap)    echo "ISH_GUEST_SWAP_MB=256 ISH_GUEST_ZSWAP_MB=128 ISH_GUEST_MEM_BUDGET_MB=1200 ISH_GUEST_MEM_HEADROOM_MB=100" ;;
        memguard) echo "ISH_GUEST_MEM_BUDGET_MB=512 ISH_GUEST_MEM_HEADROOM_MB=256" ;;
        # "config_env <c> device". The app holds about 1.1 GB before the guest does
        # anything (an M4 iPad, 2026-12-25), so under the budgets above it starts with
        # the guard on, or too near it, and with the first of them its sshd never came
        # up. Not every boot is so big: Alpine's shell alone has under 100 MB, and the
        # guard's budget must leave the mark within its test's reach from there too.
        # Swap is named each time: left out, the device's own Settings decide.
        devicezram)     echo "ISH_GUEST_SWAP_MB=0 ISH_GUEST_ZSWAP_MB=128 ISH_GUEST_MEM_BUDGET_MB=2600 ISH_GUEST_MEM_HEADROOM_MB=100" ;;
        # 512 and not 256: on an M4 iPad Devuan's own idle memory has 100 MB of it, and
        # with zswap_early's the area was full.
        devicezswap)    echo "ISH_GUEST_SWAP_MB=512 ISH_GUEST_ZSWAP_MB=128 ISH_GUEST_MEM_BUDGET_MB=2600 ISH_GUEST_MEM_HEADROOM_MB=100" ;;
        devicememguard) echo "ISH_GUEST_SWAP_MB=0 ISH_GUEST_ZSWAP_MB=0 ISH_GUEST_MEM_BUDGET_MB=1600 ISH_GUEST_MEM_HEADROOM_MB=256" ;;
    esac
}

# leg_run_configs <leg> <root>: every configuration, in logs named config-<c>-<leg>.
#
# NOTE the variable names. POSIX sh functions have no locals, so `name=$1` here
# would clobber the `name` its caller is still using -- which it did, turning
# config-zram into config-config-zram and reading a log that does not exist.
leg_run_configs() {
    # The second root is made for this leg out of nothing, so that no two legs, and
    # no suite, have the same one open.
    _cfg_second=$LOGDIR/second-$1
    _cfg_shared=$LOGDIR/realmnt-$1
    rm -rf "${_cfg_second:?}"
    mkdir -p "$_cfg_shared"
    tar -cf "$LOGDIR/empty-$1.tar" -T /dev/null
    "$REPO/build/tools/fakefsify" "$LOGDIR/empty-$1.tar" "$_cfg_second" ||
        echo "no second root: build/tools/fakefsify is missing or failed -- run a BARE 'ninja -C build' once"
    for _cfg in $CONFIGS; do
        _cfg_guest=
        # The guest does not inherit the host's environment: this one is told where
        # the shared mount is on its command line.
        [ "$_cfg" = features ] && _cfg_guest=REALFS_SHARED=/realmnt
        (
            if [ "$_cfg" = features ]; then
                export ISH_FAKE_MNT2="$_cfg_second" ISH_CRYPTO_ACCEL=1 ISH_PIX_ACCEL=1 \
                    ISH_REAL_MNT="$_cfg_shared" ISH_REAL_MNT_SHARED=1
            fi
            # shellcheck disable=SC2046 # one word per variable, on purpose
            exec env $(config_env "$_cfg") "$ISH" -f "$2" /bin/sh -c \
                "$_cfg_guest /AOK/tests/setup-regressions.sh --run --only $(config_tests "$_cfg") 2>&1"
        ) > "$LOGDIR/config-$_cfg-$1.log" 2>&1
        echo $? > "$LOGDIR/config-$_cfg-$1.rc"
    done
}

# The names of the tests a log says were skipped, one line each. The runner prints
# two SKIP lines a test, its own and the test's.
skipped_in() {
    grep -hoE '^[a-z0-9_]+: SKIP' "$1" 2>/dev/null | cut -d: -f1 | sort -u
}

# ---- no test may end the run un-run -----------------------------------------
#
# A skip is counted as a failure, unless the same leg's own configuration passes ran
# the test.
#
# THE RULE IS NOT "PASSED SOMEWHERE", and the first version was, which is worth
# recording because it looked right and had a hole. Judged that way, bcd_adjust
# slipped through: it skipped on both amd64 legs with "BCD adjusts are invalid
# in 64-bit mode" and passed on i386, so "passed somewhere" was satisfied while
# the test had never run on amd64 at all. The second version took a configuration
# pass on ONE root as an excuse for every other, which is the same hole.
#
# The remedy for a name appearing below is one of two, never a third: give it an
# environment in the configuration passes, or take it off the list (the manifest's
# run=ARCHES) where it cannot run. A test that must not run is not a test.
#
# The unprivileged leg is a deliberately reduced environment whose whole point is
# that some tests cannot run, so its skips are not counted.
#
# leg_check_skips <leg> [tests that cannot run there]
leg_check_skips() {
    skipped_in "$LOGDIR/$1.log" > "$LOGDIR/.skipped"
    cat "$LOGDIR"/config-*-"$1".log 2>/dev/null | grep -oE '^[a-z0-9_]+: PASS' |
        cut -d: -f1 | sort -u > "$LOGDIR/.covered"
    for t in $(comm -23 "$LOGDIR/.skipped" "$LOGDIR/.covered"); do
        why=$(grep -hoE "^$t: SKIP.*" "$LOGDIR/$1.log" | head -1)
        case " ${2:-} " in
            *" $t "*) echo "  $1: cannot run here: $why"; continue ;;
        esac
        echo "  $1: NEVER RAN -- a skip is not a pass: $why"
        fail_total=$((fail_total + 1))
    done
}

# Score a leg's configuration passes. A test skipped in the pass made for it is a
# failure whatever ran elsewhere.
leg_report_configs() {
    for _cfg in $CONFIGS; do
        [ -f "$LOGDIR/config-$_cfg-$1.log" ] || continue
        leg_report "config-$_cfg-$1"
        for t in $(skipped_in "$LOGDIR/config-$_cfg-$1.log"); do
            echo "  config-$_cfg-$1: SKIPPED in the pass made for it:"
            grep -hoE "^$t: SKIP.*" "$LOGDIR/config-$_cfg-$1.log" | head -1 | sed 's/^/    /'
            fail_total=$((fail_total + 1))
        done
    done
}

# Score a finished leg from its log. Separated from leg_run so it is identical
# whether the leg ran alone or alongside four others.
leg_report() {
    name=$1
    log=$LOGDIR/$name.log
    rc=$(cat "$LOGDIR/$name.rc" 2>/dev/null || echo 1)
    # The runner stops at the first BUILD failure, so a short log is a leg that
    # never really ran -- count it as a failure rather than a clean sweep.
    p=$(grep -cE '^[a-z0-9_]+: PASS$' "$log")
    f=$(grep -cE '^[a-z0-9_]+: FAIL' "$log")
    s=$(skipped_in "$log" | grep -c .)
    # A leg with no passes AND no failures never really ran -- but only if it
    # had no SKIPS either. A pass whose one test skipped did run; calling that
    # a build failure both misnames it and counts one problem twice, since the
    # no-skips check below already reports it.
    if [ "$p" -eq 0 ] && [ "$f" -eq 0 ] && [ "$s" -eq 0 ]; then
        echo "  $name: NOTHING RAN (rc=$rc) -- almost certainly a build failure:"
        grep -E 'error:' "$log" | head -3
        f=1
    fi
    # The runner exits 0 only when every test passed, and a test that fails
    # says so in a FAIL line. So a leg that ended non-zero with no FAIL line
    # never finished: killed, stopped because a test hung, or cut short by a
    # build failure partway. Its passes are real, but the tests after them never
    # ran. That was reported as clean: the 571 gate's devuan-amd64 leg hung in
    # fuse_userns, was killed at 289 tests, and printed "GATE CLEAN".
    if [ "$f" -eq 0 ] && [ "$rc" != 0 ]; then
        echo "  $name: DID NOT FINISH (rc=$rc, no FAIL line); the last test it started:"
        grep -E '^==> ' "$log" | tail -1 | sed 's/^/    /'
        f=1
    fi
    echo "  $name  PASS=$p FAIL=$f SKIP=$s  (rc=$rc)"
    [ "$f" -gt 0 ] && grep -E '^[a-z0-9_]+: FAIL' "$log"
    fail_total=$((fail_total + f))
    legs_run=$((legs_run + 1))
    return 0
}

# The suite as an ordinary user. The guest CLI is always uid 0, so the drop has
# to happen inside the guest: make a user, make /tmp writable by it (some roots
# ship /tmp 0755), and su. `-s /bin/sh` because a freshly added user often has
# no shell set, and a uid well clear of 1000, which is usually taken.
#
# Tests needing privilege SKIP here, so the pass count is legitimately lower
# than a root leg's -- what this leg is looking for is a FAIL.
leg_run_unpriv() {
    "$ISH" -f "$2" /bin/sh -c '
        if ! id -u ishtester >/dev/null 2>&1; then
            adduser -D -u 1500 ishtester 2>/dev/null ||
                useradd -m -u 1500 ishtester 2>/dev/null || true
        fi
        id -u ishtester >/dev/null 2>&1 || { echo "cannot create an unprivileged user"; exit 1; }
        # Clear the scratch the ROOT legs left behind. /tmp is sticky, so an
        # unprivileged user cannot unlink a root-owned file there even when the
        # directory is 1777 -- and several tests use fixed /tmp paths and start
        # by unlinking their own leftovers. fcntl_lock is the sharp case: its
        # stale root-owned /tmp/fcntl_lock.done survives the unlink, the waiter
        # sees "done" immediately and reports "expected a conflict inside the
        # locked range", which looks like a locking regression and is a
        # permission on a leftover file. Safe here because this leg runs after
        # every root leg has finished.
        rm -rf /tmp/* /tmp/.[!.]* 2>/dev/null
        chmod 1777 /tmp
        # Its own work and cache directories. The default ones are left behind
        # root-owned by every other leg, and an unprivileged run cannot write
        # either -- the work dir fails outright, and the cache silently fails
        # every store (which is how the root-owned-cache trap was found).
        # A cwd the user owns. Several tests create scratch files RELATIVE to
        # cwd on purpose -- proc_pid_io wants storage I/O rather than tmpfs, so
        # it mkdtemps in place -- and the gate would otherwise leave them
        # standing in a root-owned "/", where they fail for want of a writable
        # directory rather than for anything about the kernel.
        rm -rf /tmp/unpriv-home
        mkdir -p /tmp/unpriv-home
        chown ishtester /tmp/unpriv-home 2>/dev/null || chown 1500 /tmp/unpriv-home
        su -s /bin/sh ishtester -c "
            cd /tmp/unpriv-home || exit 1
            HOME=/tmp/unpriv-home
            ISH_AOK_REGRESS_DIR=/tmp/ish-aok-regressions-unpriv
            ISH_AOK_REGRESS_CACHE=/tmp/ish-aok-regress-cache-unpriv
            export HOME ISH_AOK_REGRESS_DIR ISH_AOK_REGRESS_CACHE
            /AOK/tests/setup-regressions.sh --run" 2>&1
    ' > "$LOGDIR/$1.log" 2>&1
    echo $? > "$LOGDIR/$1.rc"
}

# The native-mode leg: a fresh root, provisioned by the kernel
# (ISH_NATIVE_ROOT=1), checked by tests/manual/native_mode.sh in its phases, and
# then the native shell suites, which have nothing else to run on there. The
# init boot is the one step that can hang -- init only returns when told to --
# so it is given two minutes before it is killed and reported.
leg_run_native() {
    _nroot=$LOGDIR/native-root
    rm -rf "$_nroot"
    tar -cf "$LOGDIR/empty.tar" -T /dev/null
    {
        if ! "$REPO/build/tools/fakefsify" "$LOGDIR/empty.tar" "$_nroot"; then
            echo "native_mode_root: FAIL fakefsify"
        else
            ISH_NATIVE_ROOT=1 ISH_NATIVE_USER=tester "$ISH" -f "$_nroot" \
                /bin/sh /AOK/tests/native_mode.sh --setup-reprovision
            ISH_NATIVE_ROOT=1 ISH_NATIVE_USER=tester2 ISH_NATIVE_PASSWORD=aok-test "$ISH" -f "$_nroot" /bin/sh /AOK/tests/native_mode.sh
            # Programs from another root: needs a glibc root to borrow from.
            if [ -d "$REPO/build/devuan-arm64-test" ]; then
                ISH_FAKE_MNT2="$REPO/build/devuan-arm64-test" ISH_NATIVE_ROOT=1 \
                    "$ISH" -f "$_nroot" /bin/sh /AOK/tests/native_mode.sh --foreign-exec
            fi
            # AOK-Workstation's apt source (aok-apt.sh), offline.
            ISH_NATIVE_ROOT=1 "$ISH" -f "$_nroot" /bin/sh /AOK/tests/native_mode.sh --aok-apt
            ISH_NATIVE_ROOT=1 "$ISH" -f "$_nroot" /bin/sh /AOK/tests/native_mode.sh --install-init
            ISH_NATIVE_ROOT=1 "$ISH" -f "$_nroot" /sbin/init > /dev/null 2>&1 &
            _ipid=$!
            _waited=0
            while kill -0 "$_ipid" 2>/dev/null && [ "$_waited" -lt 120 ]; do
                sleep 1
                _waited=$((_waited + 1))
            done
            if kill -0 "$_ipid" 2>/dev/null; then
                kill -9 "$_ipid" 2>/dev/null
                echo "native_mode_poweroff: FAIL init still running after 120 s"
            else
                echo "native_mode_poweroff: PASS"
            fi
            wait "$_ipid" 2>/dev/null
            ISH_NATIVE_ROOT=1 "$ISH" -f "$_nroot" /bin/sh -c 'cat /tmp/native_mode_init.log'
            # login records a session only on a terminal, so this one runs
            # under script(1), which gives the guest a pty. Matched anywhere in
            # the line: zsh's prompt marks (OSC 133) precede the first result.
            printf 'sh /AOK/tests/native_mode.sh --login-tty\nexit\n' |
                script -q /dev/null env ISH_NATIVE_ROOT=1 "$ISH" -f "$_nroot" /bin/login -f tester |
                tr -d '\r' | grep -o 'native_mode_[a-z_]*: [A-Z].*'
            for _t in native_zsh_fork_state native_stdio_redirect; do
                if ISH_NATIVE_ROOT=1 "$ISH" -f "$_nroot" /bin/sh "/AOK/tests/$_t.sh" \
                        > "$LOGDIR/native-$_t.out" 2>&1; then
                    echo "$_t: PASS"
                else
                    echo "$_t: FAIL (see $LOGDIR/native-$_t.out)"
                fi
            done
        fi
    } > "$LOGDIR/native.log" 2>&1
    echo 0 > "$LOGDIR/native.rc"
}

# One leg, start to finish: the suite, then the opt-in passes on the same root.
# --only config wants the passes alone.
leg_all() {
    [ "$ONLY" = config ] || leg_run "$1" "$2"
    leg_run_configs "$1" "$2"
}
leg_score() {
    [ "$ONLY" = config ] || leg_report "$1"
    leg_report_configs "$1"
    [ "$ONLY" = config ] || leg_check_skips "$1"
}
run_leg() {
    leg_wanted "$1" "$2" || return 0
    printf '########## %s ##########\n' "$1"
    leg_all "$1" "$2"
    leg_score "$1"
}

echo "logs: $LOGDIR"
echo

LEG_NAMES="arm64 i386 amd64 riscv64 ppc64 devuan-arm64 devuan-amd64"
leg_root() {
    case "$1" in
        arm64)        echo "$REPO/build/alpine-arm64-test" ;;
        i386)         echo "$REPO/build/alpine-i386-test" ;;
        amd64)        echo "$REPO/build/alpine-amd64-test" ;;
        riscv64)      echo "$REPO/build/alpine-riscv64-test" ;;
        ppc64)        echo "$REPO/build/alpine-ppc64-test" ;;
        devuan-arm64) echo "$REPO/build/devuan-arm64-test" ;;
        devuan-amd64) echo "$REPO/build/devuan-amd64-test" ;;
    esac
}

if [ "$PARALLEL" -eq 1 ]; then
    started=
    for name in $LEG_NAMES; do
        root=$(leg_root "$name")
        leg_wanted "$name" "$root" || continue
        printf '########## %s (started) ##########\n' "$name"
        leg_all "$name" "$root" > "$LOGDIR/$name.err" 2>&1 &
        started="$started $name"
    done
    wait
    for name in $started; do
        printf '########## %s ##########\n' "$name"
        cat "$LOGDIR/$name.err"
        leg_score "$name"
    done
else

# The architectures, on musl.
run_leg arm64   "$REPO/build/alpine-arm64-test"
run_leg i386    "$REPO/build/alpine-i386-test"
run_leg amd64   "$REPO/build/alpine-amd64-test"
run_leg riscv64 "$REPO/build/alpine-riscv64-test"
run_leg ppc64   "$REPO/build/alpine-ppc64-test"

# ...and the same kernel against a different libc. Not optional at release
# time: see the header. Needs a toolchain in the root --
#   build/ish -f build/devuan-arm64-test /bin/sh -c \
#       'apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev'
run_leg devuan-arm64 "$REPO/build/devuan-arm64-test"

# ...and glibc on the OTHER guest architecture that has its own JIT frontend.
# See the header: the amd64 engine's jetsam starvation was reachable only from
# this combination, and neither the Alpine amd64 leg nor the glibc arm64 leg
# could see it. Same toolchain requirement as the leg above.
run_leg devuan-amd64 "$REPO/build/devuan-amd64-test"

fi

# The unprivileged leg, on the glibc root: it is the one whose /tmp and user
# tooling match a real device session, which is where this class was found.
if [ "$UNPRIV" -eq 1 ] && [ -z "$ONLY" ]; then
    unpriv_root=$REPO/build/devuan-arm64-test
    [ -d "$unpriv_root" ] || unpriv_root=$REPO/build/alpine-arm64-test
    if [ -d "$unpriv_root" ]; then
        printf '########## unprivileged (%s) ##########\n' "$(basename "$unpriv_root")"
        leg_run_unpriv unpriv "$unpriv_root"
        leg_report unpriv
    else
        echo "  unpriv: SKIPPED (no root to run it in)"
    fi
fi

# Native mode: no root needed, so it runs unless another leg was asked for.
if [ -z "$ONLY" ] || [ "$ONLY" = native ]; then
    if [ -x "$REPO/build/tools/fakefsify" ]; then
        printf '########## native ##########\n'
        leg_run_native
        leg_report native
    else
        echo "  native: NOT RUN (no build/tools/fakefsify -- run a bare 'ninja -C build')"
        fail_total=$((fail_total + 1))
    fi
fi

# ---- the device -------------------------------------------------------------
#
# Under sudo, so every test actually runs: the ones needing privilege skip
# otherwise. An unprivileged device run is worth doing too and is now clean
# (the five tests that used to FAIL rather than skip were fixed in 554, one
# of them a real socket-ownership bug) -- but it exercises strictly less, so
# the gate's device leg takes the root path.
#
# The opt-in passes need the app launched with their variables, which only the Mac
# at the other end of the cable can do. What the CLI's `features` pass turns on, a
# device has already: another root under /AOK/roots, /AOK/persist, and the
# accelerators, which are Settings (/proc/ish/defaults/enable_crypto_accel and
# enable_pix_accel). One that is off is a skip, and so a failure.
device_ssh() {
    ssh -n -o BatchMode=yes -o ConnectTimeout=5 -p "$DEVICE_PORT" "$DEVICE" "$@"
}

# device_launch [VAR=value...]: start the app afresh, and wait for its sshd.
device_launch() {
    _dev_env='"ISH_SESSION_RESUME":"fresh"'
    for _dev_var in "$@"; do
        _dev_env="$_dev_env,\"${_dev_var%%=*}\":\"${_dev_var#*=}\""
    done
    xcrun devicectl device process launch --device "$DEVICE_ID" --terminate-existing \
        --environment-variables "{$_dev_env}" app.ish.iSH-AOK > "$LOGDIR/device-launch.txt" 2>&1 ||
        { cat "$LOGDIR/device-launch.txt"; return 1; }
    _dev_n=0
    until device_ssh true 2>/dev/null; do
        _dev_n=$((_dev_n + 1))
        [ "$_dev_n" -lt 30 ] || { echo "the device's sshd did not answer after the launch"; return 1; }
        sleep 2
    done
}

# device_run <log name> [tests]: detached on the device, so that a dropped link costs
# a poll and not the run; setsid and not nohup, whose ignored SIGHUP the tests of
# hangups inherit.
device_run() {
    _dev_only=
    [ -n "${2:-}" ] && _dev_only="--only $2"
    _dev_log=/var/tmp/aok-gate-$1.log
    device_ssh "sudo -n sh -c 'rm -f $_dev_log; setsid sh -c \"/AOK/tests/setup-regressions.sh --run $_dev_only > $_dev_log 2>&1; echo GATE-EXIT \\\$? >> $_dev_log\" < /dev/null > /dev/null 2>&1 &'" ||
        { echo 1 > "$LOGDIR/$1.rc"; : > "$LOGDIR/$1.log"; return; }
    _dev_n=0
    until device_ssh "sudo -n tail -n 1 $_dev_log" 2>/dev/null | grep -q '^GATE-EXIT'; do
        _dev_n=$((_dev_n + 1))
        [ "$_dev_n" -lt 1080 ] || break     # an hour and a half
        sleep 5
    done
    device_ssh "sudo -n cat $_dev_log" > "$LOGDIR/$1.log" 2>&1
    sed -n 's/^GATE-EXIT //p' "$LOGDIR/$1.log" | grep . > "$LOGDIR/$1.rc" || echo 1 > "$LOGDIR/$1.rc"
}

if [ -n "$DEVICE" ] && { [ -z "$ONLY" ] || [ "$ONLY" = device ]; }; then
    printf '########## device: %s ##########\n' "$DEVICE"
    dev_root=
    [ -n "$DEVICE_ROOT" ] && dev_root=ISH_BOOT_ROOT=$DEVICE_ROOT
    dev_up=1
    # shellcheck disable=SC2086 # nothing, or one word
    [ -z "$DEVICE_ID" ] || device_launch $dev_root || dev_up=0
    if [ "$dev_up" -eq 1 ]; then
        # A device that dims and locks stops the app under the tests.
        dimming=$(device_ssh 'cat /proc/ish/defaults/disable_dimming')
        device_ssh 'echo true | sudo -n tee /proc/ish/defaults/disable_dimming' > /dev/null
        device_run device
        if [ -n "$DEVICE_ID" ]; then
            for cfg in $CONFIGS; do
                [ "$cfg" = features ] && continue
                # shellcheck disable=SC2046,SC2086 # one word per variable
                if device_launch $dev_root $(config_env "$cfg" device); then
                    device_run "config-$cfg-device" "$(config_tests "$cfg")"
                else
                    fail_total=$((fail_total + 1))
                fi
            done
        else
            echo "  device: no --device-id, so no opt-in passes: their tests count as never run"
        fi
        case "$dimming" in
            true|false)
                # A pass whose launch failed leaves nothing to ssh to.
                # shellcheck disable=SC2086 # nothing, or one word
                [ -z "$DEVICE_ID" ] || device_launch $dev_root
                device_ssh "echo $dimming | sudo -n tee /proc/ish/defaults/disable_dimming" > /dev/null ||
                    { echo "  device: disable_dimming was not put back to $dimming"; fail_total=$((fail_total + 1)); } ;;
        esac
        leg_report device
        leg_report_configs device
        # iOS kills an app that branches to 0 before any handler of its runs, so
        # what this test checks cannot happen there (its header).
        leg_check_skips device jit_null_dispatch
        # Back on the root the owner uses.
        [ -z "$DEVICE_ID" ] || xcrun devicectl device process launch --device "$DEVICE_ID" \
            --terminate-existing --environment-variables '{"ISH_SESSION_RESUME":"fresh"}' \
            app.ish.iSH-AOK > /dev/null 2>&1
    else
        fail_total=$((fail_total + 1))
    fi
fi

# The gadget objects, read for a vector register held across a call that can
# reach C (a4e9b84fc: the A10X-only memset corruption). Seconds, and no guest.
if [ -z "$ONLY" ] && [ "$(uname -sm)" = "Darwin arm64" ]; then
    echo
    echo '########## gadget vector registers ##########'
    python3 "$REPO/tools/gadget-vreg-audit.py" --self-test > "$LOGDIR/gadget-vreg.log" 2>&1 &&
        python3 "$REPO/tools/gadget-vreg-audit.py" "$REPO/build/libish_emu.a.p" "$REPO/build/libish_emu_math.a.p" >> "$LOGDIR/gadget-vreg.log" 2>&1
    vreg_rc=$?
    tail -4 "$LOGDIR/gadget-vreg.log"
    [ "$vreg_rc" -ne 0 ] && fail_total=$((fail_total + 1))
    legs_run=$((legs_run + 1))
fi

if [ "$RUN_E2E" -eq 1 ] && [ -z "$ONLY" ]; then
    echo
    echo '########## e2e ##########'
    # From scratch: a stale e2e_out silently reuses a tree the current build
    # never produced.
    rm -rf "$REPO/build/e2e_out"
    # Capture the status of MESON, not of the tail at the end of the pipe.
    # `if meson test ... | tail -6` tests tail's exit status, which is always 0,
    # so a failed e2e leg never reached fail_total and the script signed off
    # "GATE CLEAN" with a red leg on the screen above it. That is the one thing
    # a release gate must never do.
    meson test -C "$REPO/build" e2e > "$LOGDIR/e2e.log" 2>&1
    e2e_rc=$?
    tail -6 "$LOGDIR/e2e.log"
    if [ "$e2e_rc" -ne 0 ]; then
        # A missing build/tools/fakefsify is a build-dir that never had a bare
        # `ninja -C build` run in it, not a regression -- say so, because the
        # meson output alone reads like a test failure.
        if grep -q "fakefsify: No such file" "$LOGDIR/e2e.log"; then
            echo "  e2e: build/tools/fakefsify missing -- run a BARE 'ninja -C build' once"
        fi
        fail_total=$((fail_total + 1))
    fi
    legs_run=$((legs_run + 1))
fi

if [ -n "$ONLY" ]; then
    echo
    echo "note: --only $ONLY. Run the full gate before believing a clean result."
fi

echo
echo "=================================================="
if [ "$fail_total" -eq 0 ]; then
    echo "GATE CLEAN -- $legs_run leg(s), no failures"
else
    echo "GATE FAILED -- $fail_total failure(s) across $legs_run leg(s)"
fi
echo "=================================================="
[ "$fail_total" -eq 0 ]
