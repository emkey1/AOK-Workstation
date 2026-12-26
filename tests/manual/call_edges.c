// Answers of older calls that were wrong in AOK, each found by asking Linux
// 6.18 the same thing (this passes there):
//
//   select, pselect6 and ppoll leave the time that was left in the timeout. AOK
//     left it alone, so a loop that waits again with it waited too long;
//   a closed descriptor in select's sets is EBADF even past the last open one;
//   getuid and its three relatives of an id over 65535 (amd64 cut it to 16 bits);
//   rt_sigaction of signal -1 is EINVAL (AOK used the memory before its table);
//   getgroups gives the groups in order;
//   statfs says how it is mounted (statvfs's f_flag was always 0), and a size of
//     block and of name for /proc;
//   umount2 of unknown flags is EINVAL, and of nothing ENOENT;
//   io_pgetevents was ENOSYS on amd64 and arm64.
#define _GNU_SOURCE
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <time.h>
#include "test_common.h"

static void ok(const char *what, long got, long want) {
    test_check(got == want, "%s: %ld (%s), wanted %ld", what, got, got == -1 ? strerror(errno) : "", want);
}
#define no test_check_errno

static void on_alarm(int sig) {
    (void) sig;
}
static void alarm_in_ms(int ms) {
    struct itimerval it = {.it_value = {ms / 1000, ms % 1000 * 1000}};
    setitimer(ITIMER_REAL, &it, NULL);
}

// The kernel's own timeout, a long and a long: the C library's select and ppoll
// give the kernel a copy of the caller's.
struct ts {
    long sec, nsec;
};
static int p[2];
static long waits(int which, struct ts *t) {
    fd_set r;
    FD_ZERO(&r);
    FD_SET(p[0], &r);
    struct pollfd pf = {p[0], POLLIN, 0};
    return which ? syscall(SYS_ppoll, &pf, 1L, t, NULL, 8L) : syscall(SYS_pselect6, (long) p[0] + 1, &r, NULL, NULL, t, NULL);
}
static void test_time_left(void) {
    static const char *const names[] = {"pselect6", "ppoll"};
    test_check(pipe(p) == 0, "pipe");
    struct sigaction sa = {.sa_handler = on_alarm}, old;
    sigaction(SIGALRM, &sa, &old);
    for (int i = 0; i < 2; i++) {
        struct ts t = {0, 20000000};
        ok(names[i], waits(i, &t), 0);
        test_check(t.sec == 0 && t.nsec == 0, "%s timed out, %ld.%09ld left", names[i], t.sec, t.nsec);
        t = (struct ts) {100, 0};
        alarm_in_ms(50);
        no(names[i], waits(i, &t), EINTR);
        test_check(t.sec < 100 && t.sec >= 30 && t.nsec >= 0 && t.nsec < 1000000000, "%s interrupted, %ld.%09ld left of 100",
                names[i], t.sec, t.nsec);
    }
    sigaction(SIGALRM, &old, NULL);
    alarm(test_watchdog_secs(30));
    test_check(write(p[1], "x", 1) == 1, "write");
    for (int i = 0; i < 2; i++) {
        struct ts t = {100, 0};
        ok(names[i], waits(i, &t), 1);
        test_check(t.sec < 100 && t.sec >= 30, "%s ready, %ld.%09ld left of 100", names[i], t.sec, t.nsec);
        t = (struct ts) {1, 2000000000};
        no(names[i], waits(i, &t), EINVAL);
        test_check(t.sec == 1 && t.nsec == 2000000000, "%s refused, and left alone", names[i]);
    }
#ifdef __x86_64__ // (elsewhere it is not there, or is i386's older one)
    fd_set r;
    FD_ZERO(&r);
    FD_SET(p[0], &r);
    struct ts tv = {100, 0};
    ok("select", syscall(SYS_select, (long) p[0] + 1, &r, NULL, NULL, &tv), 1);
    test_check(tv.sec < 100 && tv.sec >= 30, "select ready, %ld left of 100", tv.sec);
#endif
    fd_set bad;
    struct timeval zero = {0, 0};
    FD_ZERO(&bad);
    FD_SET(50, &bad);
    no("select of a closed descriptor", select(51, &bad, NULL, NULL, &zero), EBADF);
}

static void test_ids(void) {
    gid_t g[3] = {70005, 9, 70001};
    test_check(setgroups(3, g) == 0 && getgroups(3, g) == 3, "groups");
    test_check(g[0] == 9 && g[1] == 70001 && g[2] == 70005, "in order: %u %u %u", g[0], g[1], g[2]);
    test_check(setresgid(70001, 70002, 0) == 0 && setresuid(70003, 70004, 0) == 0, "set");
    ok("getuid", getuid(), 70003);
    ok("geteuid", geteuid(), 70004);
    ok("getgid", getgid(), 70001);
    ok("getegid", getegid(), 70002);
}

static void test_statfs(const char *top) {
    unsigned long all = ST_RDONLY | ST_NOSUID | ST_NODEV | ST_NOEXEC;
    struct statfs s;
    ok("statfs of /proc", statfs("/proc", &s), 0);
    test_check(s.f_bsize == 4096 && s.f_namelen == 255, "4096 and 255: %ld %ld", (long) s.f_bsize, (long) s.f_namelen);
    struct statvfs v;
    memset(&v, 0, sizeof(v));
    if (mount("edges", top, "tmpfs", MS_NOSUID, NULL) != 0)
        return;
    ok("statvfs", statvfs(top, &v), 0);
    test_check((v.f_flag & all) == ST_NOSUID, "nosuid: %lx", v.f_flag);
    ok("remount", mount(NULL, top, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NODEV | MS_NOEXEC, NULL), 0);
    ok("statvfs", statvfs(top, &v), 0);
    test_check((v.f_flag & all) == (ST_RDONLY | ST_NODEV | ST_NOEXEC), "read-only, nodev, noexec: %lx", v.f_flag);
    no("umount2 of unknown flags", umount2(top, 0x40), EINVAL);
    ok("umount", umount2(top, 0), 0);
    no("umount of nothing", umount("/nope/nope"), ENOENT);
    no("umount of no mount", umount(top), EINVAL);
}

static void test_sigaction(void) {
    // The kernel's struct is no larger than this.
    char act[256] = {0};
    no("rt_sigaction of -1", syscall(SYS_rt_sigaction, -1L, NULL, act, 8L), EINVAL);
    no("setting -1", syscall(SYS_rt_sigaction, -1L, act, NULL, 8L), EINVAL);
    no("of 0", syscall(SYS_rt_sigaction, 0L, NULL, act, 8L), EINVAL);
    no("of 65", syscall(SYS_rt_sigaction, 65L, NULL, act, 8L), EINVAL);
    ok("of 64", syscall(SYS_rt_sigaction, 64L, NULL, act, 8L), 0);
}

#if __SIZEOF_LONG__ == 8 && defined(SYS_io_pgetevents) && defined(SYS_io_setup)
static void test_pgetevents(void) {
    unsigned long ctx = 0;
    if (syscall(SYS_io_setup, 4L, &ctx) != 0) {
        test_check(0, "io_setup: %s", strerror(errno));
        return;
    }
    // struct iocb and struct io_event of <linux/aio_abi.h>.
    char data[8];
    int zero = open("/dev/zero", O_RDONLY);
    struct {
        uint64_t data;
        uint32_t key, rw_flags;
        uint16_t opcode, prio;
        uint32_t fd;
        uint64_t buf, bytes, offset, reserved;
        uint32_t flags, resfd;
    } cb = {.data = 7, .fd = zero, .buf = (uintptr_t) data, .bytes = 8}, *list = &cb;
    struct {
        uint64_t data, obj, res, res2;
    } ev[4];
    ok("io_submit", syscall(SYS_io_submit, ctx, 1L, &list), 1);
    struct {
        const void *mask;
        unsigned long size;
    } sig = {NULL, 8};
    struct timespec soon = {0, 20000000}, late = {20, 0};
    ok("io_pgetevents", syscall(SYS_io_pgetevents, ctx, 1L, 4L, ev, &late, &sig), 1);
    test_check(ev[0].data == 7 && ev[0].res == 8, "the read: %d", (int) ev[0].res);
    ok("none left", syscall(SYS_io_pgetevents, ctx, 1L, 4L, ev, &soon, NULL), 0);

    // A signal blocked outside the call and not by its mask ends it.
    struct sigaction sa = {.sa_handler = on_alarm};
    sigaction(SIGUSR1, &sa, NULL);
    sigset_t one, none;
    sigemptyset(&none);
    sigemptyset(&one);
    sigaddset(&one, SIGUSR1);
    sigprocmask(SIG_BLOCK, &one, NULL);
    raise(SIGUSR1);
    ok("with the signal blocked", syscall(SYS_io_pgetevents, ctx, 1L, 4L, ev, &soon, &sig), 0);
    sig.mask = &none;
    no("with it let in", syscall(SYS_io_pgetevents, ctx, 1L, 4L, ev, &late, &sig), EINTR);
    sigset_t now;
    sigprocmask(SIG_BLOCK, NULL, &now);
    ok("it is blocked again", sigismember(&now, SIGUSR1), 1);
    sig.size = 4;
    no("a mask of 4 bytes", syscall(SYS_io_pgetevents, ctx, 0L, 4L, ev, &soon, &sig), EINVAL);
    syscall(SYS_io_destroy, ctx);
}
#else
static void test_pgetevents(void) {
}
#endif

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(30));
    test_time_left();
    test_sigaction();
    test_pgetevents();
    if (geteuid() == 0) {
        char top[] = "/tmp/edgesXXXXXX";
        if (mkdtemp(top) != NULL) {
            test_statfs(top);
            rmdir(top);
        }
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            failures_total = 0;
            test_ids();
            fflush(stdout);
            _exit(failures_total != 0);
        }
        int status;
        test_check(waitpid(pid, &status, 0) == pid && status == 0, "ids over 65535: %x", status);
    }
    return finish_suite("call_edges");
}
