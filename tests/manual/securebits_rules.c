// securebits_rules.c -- prctl(PR_SET_SECUREBITS). The bits switch off the
// special treatment of uid 0 -- capabilities for root at exec (NOROOT), the
// fix-ups when it changes uid (NO_SETUID_FIXUP), raising ambient capabilities
// (NO_CAP_AMBIENT_RAISE) -- and each has a lock that makes its setting
// permanent. A sandbox sets them and relies on them, so a kernel that takes
// the call has to mean it: the bits read back, need CAP_SETPCAP, hold their
// locks, survive exec, and do what they say. Runs as the root of a user
// namespace of its own, where there are capabilities to lose. Measured on
// Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/capability.h>
#include "test_common.h"

#define SB_NOROOT 0x01
#define SB_NOROOT_LOCKED 0x02
#define SB_NO_SETUID_FIXUP 0x04
#define SB_KEEP_CAPS 0x10
#define SB_KEEP_CAPS_LOCKED 0x20
#define SB_NO_CAP_AMBIENT_RAISE 0x40

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
}

static int fails;
#define CBAD(...) do { printf("FAIL "); printf(__VA_ARGS__); printf("\n"); fails++; } while (0)

static int capget_(struct __user_cap_data_struct *d) {
    struct __user_cap_header_struct hdr = {_LINUX_CAPABILITY_VERSION_3, 0};
    return syscall(SYS_capget, &hdr, d);
}
static int capset_(struct __user_cap_data_struct *d) {
    struct __user_cap_header_struct hdr = {_LINUX_CAPABILITY_VERSION_3, 0};
    return syscall(SYS_capset, &hdr, d);
}

// The new image of exec_reports: effective and permitted (low word) and the
// securebits, down the pipe.
static int report(int fd) {
    struct __user_cap_data_struct d[2];
    unsigned out[3] = {0, 0, 0};
    if (capget_(d) == 0) {
        out[0] = d[0].effective;
        out[1] = d[0].permitted;
    }
    out[2] = (unsigned) prctl(PR_GET_SECUREBITS);
    return write(fd, out, sizeof(out)) == sizeof(out) ? 0 : 1;
}

// exec this program again from a child and read back what it holds
static int exec_reports(unsigned out[3]) {
    int p[2];
    if (pipe(p) < 0)
        return -1;
    pid_t pid = fork();
    if (pid == 0) {
        char a[16];
        close(p[0]);
        snprintf(a, sizeof(a), "%d", p[1]);
        execl("/proc/self/exe", "securebits_rules", "--report", a, (char *) NULL);
        _exit(9);
    }
    close(p[1]);
    int ok = read(p[0], out, 3 * sizeof(unsigned)) == 3 * sizeof(unsigned);
    close(p[0]);
    int st;
    waitpid(pid, &st, 0);
    return ok ? 0 : -1;
}

static void setbits(unsigned bits, int want_errno, const char *what) {
    errno = 0;
    int r = prctl(PR_SET_SECUREBITS, bits);
    test_logf("set %#04x (%s): %d errno %d\n", bits, what, r, errno);
    if (want_errno == 0 ? r != 0 : (r != -1 || errno != want_errno))
        CBAD("PR_SET_SECUREBITS %#x (%s): %d errno %d, want %s", bits, what, r, errno,
             want_errno == 0 ? "0" : strerror(want_errno));
}
static void wantbits(unsigned bits, const char *when) {
    int r = prctl(PR_GET_SECUREBITS);
    if (r != (int) bits)
        CBAD("PR_GET_SECUREBITS %s: %#x, want %#x", when, r, bits);
}

static int in_ns(void) {
    unsigned uid = getuid(), gid = getgid();
    if (unshare(CLONE_NEWUSER) < 0) {
        printf("SKIP unshare(CLONE_NEWUSER): %s\n", strerror(errno));
        return 77;
    }
    char map[64];
    int fd = open("/proc/self/setgroups", O_WRONLY);
    if (fd < 0 || write(fd, "deny", 4) != 4)
        CBAD("setgroups deny: %s", strerror(errno));
    close(fd);
    snprintf(map, sizeof(map), "0 %u 1", uid);
    fd = open("/proc/self/uid_map", O_WRONLY);
    if (fd < 0 || write(fd, map, strlen(map)) < 0)
        CBAD("uid_map: %s", strerror(errno));
    close(fd);
    snprintf(map, sizeof(map), "0 %u 1", gid);
    fd = open("/proc/self/gid_map", O_WRONLY);
    if (fd < 0 || write(fd, map, strlen(map)) < 0)
        CBAD("gid_map: %s", strerror(errno));
    close(fd);
    struct __user_cap_data_struct full[2], d[2];
    if (capget_(full) < 0 || full[0].effective == 0 || getuid() != 0) {
        CBAD("not the root of the new namespace: uid %u effective %#x", (unsigned) getuid(), full[0].effective);
        return 1;
    }
    unsigned out[3];

    wantbits(0, "at the start");
    // root's exec: everything, and the bits as they are
    if (exec_reports(out) < 0 || out[0] != full[0].effective || out[2] != 0)
        CBAD("plain exec as root: effective %#x permitted %#x bits %#x", out[0], out[1], out[2]);

    // only bits there are
    setbits(0x100, EPERM, "a bit that is not one");

    // CAP_SETPCAP in the effective set is what it takes
    memcpy(d, full, sizeof(d));
    d[0].effective &= ~(1u << CAP_SETPCAP);
    if (capset_(d) < 0)
        CBAD("capset dropping CAP_SETPCAP: %s", strerror(errno));
    setbits(SB_NOROOT, EPERM, "without CAP_SETPCAP");
    wantbits(0, "after the refused set");
    if (capset_(full) < 0)
        CBAD("capset back: %s", strerror(errno));

    // keep-caps is one of them
    setbits(SB_KEEP_CAPS, 0, "keep-caps");
    wantbits(SB_KEEP_CAPS, "after keep-caps");
    if (prctl(PR_GET_KEEPCAPS) != 1)
        CBAD("PR_GET_KEEPCAPS after the keep-caps securebit: %d", prctl(PR_GET_KEEPCAPS));
    if (prctl(PR_SET_KEEPCAPS, 0) < 0)
        CBAD("PR_SET_KEEPCAPS 0: %s", strerror(errno));
    wantbits(0, "after PR_SET_KEEPCAPS 0");

    // no ambient raise
    memcpy(d, full, sizeof(d));
    d[0].inheritable |= 1u << CAP_NET_BIND_SERVICE;
    if (capset_(d) < 0)
        CBAD("capset inheritable: %s", strerror(errno));
    setbits(SB_NO_CAP_AMBIENT_RAISE, 0, "no-cap-ambient-raise");
    errno = 0;
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_BIND_SERVICE, 0, 0) != -1 || errno != EPERM)
        CBAD("ambient raise with NO_CAP_AMBIENT_RAISE set: errno %d, want EPERM", errno);
    setbits(0, 0, "cleared");
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_BIND_SERVICE, 0, 0) != 0)
        CBAD("ambient raise with the bit clear: %s", strerror(errno));
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
    if (capset_(full) < 0)
        CBAD("capset back: %s", strerror(errno));

    // noroot: uid 0 is given nothing at exec; the bit is inherited, and
    // keep-caps, set beside it, is not
    setbits(SB_NOROOT | SB_KEEP_CAPS, 0, "noroot and keep-caps");
    if (exec_reports(out) < 0)
        CBAD("exec with NOROOT: no report");
    else {
        test_logf("exec with NOROOT: effective %#x permitted %#x bits %#x\n", out[0], out[1], out[2]);
        if (out[0] != 0 || out[1] != 0)
            CBAD("exec as root with NOROOT: effective %#x permitted %#x, want 0 0", out[0], out[1]);
        if (out[2] != SB_NOROOT)
            CBAD("securebits after exec: %#x, want %#x", out[2], SB_NOROOT);
    }
    setbits(0, 0, "cleared");

    // locks
    setbits(SB_KEEP_CAPS_LOCKED, 0, "keep-caps locked off");
    errno = 0;
    if (prctl(PR_SET_KEEPCAPS, 1) != -1 || errno != EPERM)
        CBAD("PR_SET_KEEPCAPS with keep-caps locked: errno %d, want EPERM", errno);
    setbits(SB_KEEP_CAPS_LOCKED | SB_KEEP_CAPS, EPERM, "changing a locked bit");
    setbits(0, EPERM, "clearing a lock");
    setbits(SB_KEEP_CAPS_LOCKED | SB_NOROOT | SB_NOROOT_LOCKED, 0, "adding noroot, locked");
    setbits(SB_KEEP_CAPS_LOCKED | SB_NOROOT_LOCKED, EPERM, "clearing locked noroot");
    wantbits(SB_KEEP_CAPS_LOCKED | SB_NOROOT | SB_NOROOT_LOCKED, "at the end");
    return fails ? 1 : 0;
}

// For root proper, which has another uid to become: leaving uid 0 empties the
// capability sets (cap_emulate_setxuid), unless NO_SETUID_FIXUP says they are
// the process's own business. The effective set after setresuid to 1000, in
// a child.
static long long effective_after_setuid(unsigned bits) {
    int p[2];
    if (pipe(p) < 0)
        return -1;
    pid_t pid = fork();
    if (pid == 0) {
        struct __user_cap_data_struct d[2];
        long long v = -1;
        if (prctl(PR_SET_SECUREBITS, bits) == 0 && setresuid(1000, 1000, 1000) == 0 && capget_(d) == 0)
            v = d[0].effective;
        (void) !write(p[1], &v, sizeof(v));
        _exit(0);
    }
    close(p[1]);
    long long v = -1;
    (void) !read(p[0], &v, sizeof(v));
    close(p[0]);
    int st;
    waitpid(pid, &st, 0);
    return v;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--report") == 0)
        return report(atoi(argv[2]));
    test_init(argc, argv);
    if (geteuid() == 0) {
        long long plain = effective_after_setuid(0), kept = effective_after_setuid(SB_NO_SETUID_FIXUP);
        test_logf("effective after setresuid: %#llx, with NO_SETUID_FIXUP %#llx\n", plain, kept);
        if (plain != 0)
            bad("root to uid 1000: effective set %#llx, want 0", plain);
        if (kept <= 0)
            bad("root to uid 1000 with NO_SETUID_FIXUP: effective set %#llx, want it kept", kept);
    }
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int f = in_ns();
        fflush(stdout);
        _exit(f);
    }
    int st;
    if (pid < 0 || waitpid(pid, &st, 0) != pid)
        bad("fork/waitpid: %s", strerror(errno));
    else if (WIFEXITED(st) && WEXITSTATUS(st) == 77)
        test_logf("skipped: no user namespaces here\n");
    else if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        bad("child status %#x", st);
    return finish_suite("securebits_rules");
}
