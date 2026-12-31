// Time namespaces (CLONE_NEWTIME): unshare -T, clone3 and setns, the offsets
// file, and every clock and deadline the offsets move or leave alone.
//
// Every value here was measured on Linux 6.18 (arm64), as root.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "test_common.h"

#define NEWTIME 0x80
#define OFFSETS "/proc/self/timens_offsets"
#define MONO 1000
#define BOOT 5000

static void ck(const char *label, long got, long want) {
    if (got != want)
        failf(label, (uint64_t) got, 0, 0, (uint64_t) want, 0, 0);
    test_logf("  %-52s got=%-8ld want=%ld\n", label, got, want);
}
static long rc(long r) { return r < 0 ? -errno : r; }

static long put(const char *path, const char *text) {
    int f = open(path, O_WRONLY | O_CLOEXEC);
    if (f < 0)
        return -errno;
    long r = rc(write(f, text, strlen(text)));
    close(f);
    return r;
}
static const char *get(const char *path) {
    static char buf[65536];
    int f = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n = f < 0 ? -1 : read(f, buf, sizeof buf - 1);
    if (f >= 0)
        close(f);
    buf[n < 0 ? 0 : n] = 0;
    return buf;
}
static void ck_offsets(const char *label, long long mono, long mono_ns, long boot, long boot_ns) {
    char want[128];
    snprintf(want, sizeof want, "monotonic  %10lld %9ld\nboottime   %10ld %9ld\n", mono, mono_ns, boot, boot_ns);
    const char *got = get(OFFSETS);
    if (strcmp(got, want) != 0) {
        failf(label, 0, 0, 0, 0, 0, 0);
        printf("  got:\n%s  want:\n%s", got, want);
    }
}

static struct timespec at(int clock) {
    struct timespec t = {0};
    clock_gettime(clock, &t);
    return t;
}
static long ms(struct timespec t) { return t.tv_sec * 1000 + t.tv_nsec / 1000000; }
static struct timespec after_ms(int clock, long more) {
    struct timespec t = at(clock);
    t.tv_sec += more / 1000;
    t.tv_nsec += more % 1000 * 1000000;
    t.tv_sec += t.tv_nsec / 1000000000;
    t.tv_nsec %= 1000000000;
    return t;
}

// The clocks that count from boot, in seconds, as things were before any
// namespace: kept across fork and exec.
enum { CLOCKS = 10, SYSINFO = 10, UPTIME, BTIME, STARTED, READINGS };
static long before[READINGS];

static void readings(long *v) {
    for (int c = 0; c < CLOCKS; c++)
        v[c] = at(c).tv_sec;
    struct sysinfo si;
    sysinfo(&si);
    v[SYSINFO] = si.uptime;
    v[UPTIME] = atol(get("/proc/uptime"));
    const char *b = strstr(get("/proc/stat"), "btime ");
    v[BTIME] = b != NULL ? atol(b + 6) : 0;
    // When this process started, against now: the same in any namespace.
    const char *p = strrchr(get("/proc/self/stat"), ')');
    for (int i = 0; i < 20 && p != NULL; i++)
        p = strchr(p + 1, ' ');
    v[STARTED] = v[7] - (p != NULL ? atol(p) / 100 : 0);
}
// Are the clocks where these offsets put them? (Within the time a loaded
// machine may take; the offsets are far larger.)
static void ck_clocks(const char *label, long mono, long boot) {
    static const char *const name[READINGS] = {"REALTIME", "MONOTONIC", 0, 0, "MONOTONIC_RAW",
        "REALTIME_COARSE", "MONOTONIC_COARSE", "BOOTTIME", "REALTIME_ALARM", "BOOTTIME_ALARM",
        "sysinfo uptime", "/proc/uptime", "btime", "time since its start"};
    long now[READINGS];
    readings(now);
    for (int i = 0; i < READINGS; i++) {
        if (name[i] == NULL)
            continue;
        long want = i == 1 || i == 4 || i == 6 ? mono : i == 7 || i == 9 || i == SYSINFO || i == UPTIME ? boot :
            i == BTIME ? -boot : 0;
        long moved = i == STARTED ? now[i] : now[i] - before[i];
        if (moved < want - 100 || moved > want + 200) {
            printf("FAIL %s: %s moved %ld s, want about %ld\n", label, name[i], moved, want);
            failures_total++;
        }
    }
}

static unsigned long inode_of(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 ? (unsigned long) st.st_ino : 0;
}
static unsigned long own_ns(void) { return inode_of("/proc/self/ns/time"); }
static unsigned long next_ns(void) { return inode_of("/proc/self/ns/time_for_children"); }

// A child's failures are its exit status, added to the parent's.
static void finish_child(void) {
    fflush(stdout);
    _exit(failures_total > 100 ? 100 : (int) failures_total);
}
static void reap(const char *label, pid_t pid) {
    int st = -1;
    if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st))
        failf(label, (uint64_t) st, 0, 0, 0, 0, 0);
    else
        failures_total += WEXITSTATUS(st);
}

static void check_parsing(void) {
    static const struct { const char *text; long want; long long mono; long mono_ns, boot, boot_ns; } w[] = {
        {"monotonic 1000 0\n", 17, 1000, 0, 0, 0},
        {"boottime 5000 500000000\n", 24, 1000, 0, 5000, 500000000},
        {"monotonic 1 2 3\n", 16, 1, 2, 5000, 500000000},
        {"monotonic 1\n", -EINVAL, 1, 2, 5000, 500000000},
        {"realtime 1 0\n", -EINVAL, 1, 2, 5000, 500000000},
        {"1 1000 0\n", 9, 1000, 0, 5000, 500000000},
        {"7 5000 0", 8, 1000, 0, 5000, 0},
        {"01 1 2\n", -EINVAL, 1000, 0, 5000, 0},
        {"MONOTONIC 1 2\n", -EINVAL, 1000, 0, 5000, 0},
        {"monotonic -100000000 0\n", -ERANGE, 1000, 0, 5000, 0},
        {"monotonic 99999999999 0\n", -ERANGE, 1000, 0, 5000, 0},
        {"monotonic 4611680000 0\n", 23, 4611680000ll, 0, 5000, 0},
        {"monotonic 1 1000000000\n", -EINVAL, 4611680000ll, 0, 5000, 0},
        {"monotonic 1 -1\n", -EINVAL, 4611680000ll, 0, 5000, 0},
        {"monotonic +5 1\n", -EINVAL, 4611680000ll, 0, 5000, 0},
        {"  monotonic   3    0  \n", 23, 3, 0, 5000, 0},
        {"monotonic 7 0\nbad 1 1\n", -EINVAL, 3, 0, 5000, 0},
        {"monotonic 7 0\nmonotonic 9 0\n", 28, 9, 0, 5000, 0},
        {"monotonic 7 0\n\n", -EINVAL, 9, 0, 5000, 0},
        {"monotonic\t1\t2\n", 14, 1, 2, 5000, 0},
        {"monotonic 1 0x10\n", 17, 1, 0, 5000, 0},
        {"monotonic 1000 0\nboottime 5000 0\n", 33, MONO, 0, BOOT, 0},
    };
    for (unsigned i = 0; i < sizeof w / sizeof *w; i++) {
        char label[80];
        snprintf(label, sizeof label, "offsets write %u", i);
        ck(label, put(OFFSETS, w[i].text), w[i].want);
        ck_offsets(label, w[i].mono, w[i].mono_ns, w[i].boot, w[i].boot_ns);
    }
}

// Absolute times on the moved clocks are this namespace's: 200 ms ahead is
// 200 ms ahead, not an hour and not already past.
static void ck_waited(const char *label, struct timespec since) {
    long waited = ms(at(CLOCK_REALTIME)) - ms(since);
    if (waited < 150 || waited > 20000)
        failf(label, (uint64_t) waited, 0, 0, 200, 0, 0);
}
static void check_deadlines(void) {
    static const int clocks[] = {CLOCK_MONOTONIC, CLOCK_BOOTTIME};
    for (int i = 0; i < 2; i++) {
        int c = clocks[i];
        struct timespec since = at(CLOCK_REALTIME), t = after_ms(c, 200);
        ck("clock_nanosleep to a deadline", clock_nanosleep(c, TIMER_ABSTIME, &t, NULL), 0);
        ck_waited("clock_nanosleep waited", since);

        int f = timerfd_create(c, TFD_CLOEXEC);
        since = at(CLOCK_REALTIME);
        struct itimerspec it = {.it_value = after_ms(c, 200)}, left;
        ck("timerfd_settime to a deadline", rc(timerfd_settime(f, TFD_TIMER_ABSTIME, &it, NULL)), 0);
        timerfd_gettime(f, &left);
        ck("what is left of it", ms(left.it_value) <= 200, 1);
        uint64_t n;
        ck("timerfd read", rc(read(f, &n, 8)), 8);
        ck_waited("timerfd waited", since);
        close(f);

        timer_t tm;
        struct sigevent ev = {.sigev_notify = SIGEV_NONE};
        ck("timer_create", rc(timer_create(c, &ev, &tm)), 0);
        it.it_value = after_ms(c, 100000);
        ck("timer_settime to a deadline", rc(timer_settime(tm, TIMER_ABSTIME, &it, NULL)), 0);
        timer_gettime(tm, &left);
        ck("what is left of that", left.it_value.tv_sec > 10 && left.it_value.tv_sec <= 100, 1);
        timer_delete(tm);
    }
#ifdef SYS_futex
    int word = 0;
    struct timespec since = at(CLOCK_REALTIME), t = after_ms(CLOCK_MONOTONIC, 200);
    if (sizeof(long) == sizeof t.tv_sec) {
        ck("futex wait to a deadline", rc(syscall(SYS_futex, &word, FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG, 0,
            &t, NULL, -1)), -ETIMEDOUT);
        ck_waited("futex waited", since);
    }
#endif
}

static void in_the_namespace(int outside) {
    ck("the child is in it", own_ns() == next_ns() && own_ns() != 0, 1);
    ck_clocks("child", MONO, BOOT);
    ck("offsets are fixed once it is used", put(OFFSETS, "monotonic 1 0\n"), -EACCES);
    ck_offsets("and as they were", MONO, 0, BOOT, 0);
    check_deadlines();
    pid_t pid = fork();
    if (pid == 0) {
        ck_clocks("grandchild", MONO, BOOT);
        finish_child();
    }
    reap("grandchild", pid);
    ck("setns back out", rc(setns(outside, 0)), 0);
    ck("own and next are the first again", own_ns() == next_ns(), 1);
    ck_clocks("back out", 0, 0);
}

static void *other_thread(void *arg) {
    int *stop = arg;
    ck("a thread's clocks are its process's", at(CLOCK_MONOTONIC).tv_sec - before[1] < 200, 1);
    while (!__atomic_load_n(stop, __ATOMIC_ACQUIRE))
        usleep(1000);
    return NULL;
}

static int vforked(void *arg) {
    (void) arg;
    return at(CLOCK_MONOTONIC).tv_sec - before[1] < 200 ? 0 : 1;
}

static void unshare_time(char **argv) {
    unsigned long first = own_ns();
    int outside = open("/proc/self/ns/time", O_RDONLY | O_CLOEXEC);
    ck("unshare(CLONE_NEWTIME)", rc(unshare(NEWTIME)), 0);
    ck("the caller stays", own_ns() == first, 1);
    ck("its children will not", next_ns() != first && next_ns() != 0, 1);
    char link[64] = "";
    ck("the link's name", readlink("/proc/self/ns/time_for_children", link, 63) > 0 &&
        strncmp(link, "time:[", 6) == 0, 1);
    ck_offsets("new offsets", 0, 0, 0, 0);
    check_parsing();
    ck_clocks("the one that unshared", 0, 0);

    int stop = 0;
    pthread_t t;
    pthread_create(&t, NULL, other_thread, &stop);
    ck("setns with another thread", rc(setns(outside, NEWTIME)), -EUSERS);
    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    pthread_join(t, NULL);

    // In its parent's address space a child is in its parent's namespace.
    // Through clone: musl's vfork is a fork where it has no assembly for one
    // (powerpc), and a fork does go to the new one.
    static char stack[65536] __attribute__((aligned(16)));
    pid_t pid = clone(vforked, stack + sizeof(stack), CLONE_VM | CLONE_VFORK | SIGCHLD, NULL);
    reap("vfork child's clock", pid);
    ck("a vfork does not use it", put(OFFSETS, "monotonic 1000 0\n"), 17);

    pid = fork();
    if (pid == 0) {
        in_the_namespace(outside);
        finish_child();
    }
    reap("child", pid);
    ck("nor may the parent write now", put(OFFSETS, "monotonic 1000 0\n"), -EACCES);

    int it = open("/proc/self/ns/time_for_children", O_RDONLY | O_CLOEXEC);
    ck("NS_GET_NSTYPE", rc(ioctl(it, 0xb703)), NEWTIME);
    ck("NS_GET_PARENT", rc(ioctl(it, 0xb702)), -EINVAL);
    unsigned long used = next_ns();
    ck("unshare again", rc(unshare(NEWTIME)), 0);
    ck("makes another", next_ns() != used, 1);
    ck_offsets("from where the last one was", MONO, 0, BOOT, 0);
    ck("setns(wrong type)", rc(setns(it, CLONE_NEWUTS)), -EINVAL);
    ck("setns into the used one", rc(setns(it, NEWTIME)), 0);
    ck("is in it", own_ns() == used && next_ns() == used, 1);
    ck_clocks("joined", MONO, BOOT);
    ck("setns out", rc(setns(outside, NEWTIME)), 0);

    // An exec has an address space of its own, so it enters.
    ck("unshare before an exec", rc(unshare(NEWTIME)), 0);
    ck("offsets for it", put(OFFSETS, "monotonic 1000 0\nboottime 5000 0\n"), 33);
    char *av[READINGS + 5], num[READINGS][24];
    int n = 0;
    av[n++] = argv[0];
    av[n++] = "--in";
    snprintf(num[2], sizeof num[2], "%ld", (long) failures_total);
    for (int i = 0; i < READINGS; i++) {
        if (i != 2)
            snprintf(num[i], sizeof num[i], "%ld", before[i]);
        av[n++] = num[i];
    }
    if (test_verbose)
        av[n++] = "-v";
    av[n] = NULL;
    fflush(stdout);
    execv("/proc/self/exe", av);
    failf("exec", (uint64_t) errno, 0, 0, 0, 0, 0);
}

static void check_clone3(void) {
#ifdef SYS_clone3
    struct { uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls,
        set_tid, set_tid_size, cgroup, later[3]; } a = {.flags = NEWTIME, .exit_signal = SIGCHLD};
    unsigned long first = own_ns();
    pid_t pid = (pid_t) syscall(SYS_clone3, &a, 88);
    if (pid == 0) {
        ck("clone3's child is in a new one", own_ns() != first && own_ns() == next_ns(), 1);
        ck_offsets("with no offsets", 0, 0, 0, 0);
        ck("which are fixed", put(OFFSETS, "monotonic 1 0\n"), -EACCES);
        finish_child();
    }
    ck("clone3(CLONE_NEWTIME)", pid > 0, 1);
    if (pid > 0)
        reap("clone3 child", pid);
    ck("and the parent is not", own_ns() == first && next_ns() == first, 1);
    // What else clone3 looks at in that byte, and past the fields it knows.
    static const struct { const char *label; uint64_t flags, signal, later; size_t size; long want; } c[] = {
        {"clone3 with a signal in flags", 17, SIGCHLD, 0, 88, -EINVAL},
        {"clone3 with signal 65", 0, 65, 0, 88, -EINVAL},
        {"clone3 with later fields zero", 0, SIGCHLD, 0, 112, 0},
        {"clone3 with one that is not", 0, SIGCHLD, 1, 112, -E2BIG},
        {"clone3 with too much", 0, SIGCHLD, 0, 5000, -E2BIG},
        {"clone3 with too little", 0, SIGCHLD, 0, 56, -EINVAL},
    };
    for (unsigned i = 0; i < sizeof c / sizeof *c; i++) {
        a.flags = c[i].flags;
        a.exit_signal = c[i].signal;
        a.later[1] = c[i].later;
        long r = rc(syscall(SYS_clone3, &a, c[i].size));
        if (r == 0)
            _exit(0);
        ck(c[i].label, r > 0 ? 0 : r, c[i].want);
        if (r > 0)
            waitpid((pid_t) r, NULL, 0);
    }
#endif
}

static void check_unprivileged(void) {
    pid_t pid = fork();
    if (pid == 0) {
        if (setresgid(65534, 65534, 65534) != 0 || setresuid(65534, 65534, 65534) != 0)
            _exit(99);
        ck("unshare without the right", rc(unshare(NEWTIME)), -EPERM);
        // With a user namespace, where the offsets are its owner's to set.
        if (unshare(CLONE_NEWUSER | NEWTIME) == 0) {
            int back = open("/proc/1/ns/time", O_RDONLY | O_CLOEXEC);
            ck("another's namespace file", back < 0, 1);
            ck("its own to write", access(OFFSETS, F_OK), 0);
        }
        finish_child();
    }
    reap("unprivileged", pid);
}

int main(int argc, char **argv) {
    if (argc >= READINGS + 2 && strcmp(argv[1], "--in") == 0) {
        for (int i = 0; i < READINGS; i++)
            before[i] = atol(argv[2 + i]);
        failures_total = (unsigned) before[2];
        ck("after an exec: in it", own_ns() == next_ns(), 1);
        ck_clocks("after an exec", MONO, BOOT);
        finish_child();
    }
    test_init(argc, argv);
    alarm(test_watchdog_secs(30));
    if (geteuid() != 0) {
        printf("time_namespace: SKIP (needs root)\n");
        return 0;
    }
    if (access("/proc/self/ns/time", F_OK) != 0) {
        printf("time_namespace: SKIP (a kernel without time namespaces)\n");
        return 0;
    }
    readings(before);
    ck_offsets("the first one's offsets", 0, 0, 0, 0);
    ck("cannot be written", put(OFFSETS, "monotonic 1 0\n"), -EACCES);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        unshare_time(argv);
        finish_child();
    }
    reap("unshare", pid);
    check_clone3();
    check_unprivileged();
    int self = (int) syscall(SYS_pidfd_open, getpid(), 0);
    ck("setns by pidfd", rc(setns(self, NEWTIME)), 0);
    return finish_suite("time_namespace");
}
