// sched_setattr and sched_getattr, which were ENOSYS: busybox's chrt -p asks
// with nothing else, and systemd sets CPUSchedulingPolicy= with them. And the
// rules they share with sched_setscheduler and sched_setparam: who may have a
// realtime policy (root was refused one), what a priority may be, and what
// SCHED_RESET_ON_FORK leaves a child. Passes on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test_common.h"

// i386's plain numbers are the 16-bit calls, which nothing uses any more.
#ifdef SYS_setresuid32
#undef SYS_setresuid
#define SYS_setresuid SYS_setresuid32
#endif

struct attr {
    uint32_t size, policy;
    uint64_t flags;
    int32_t nice;
    uint32_t priority;
    uint64_t runtime, deadline, period;
    uint32_t util_min, util_max;
};
enum { OTHER = 0, FIFO = 1, RR = 2, BATCH = 3, IDLE = 5, DEADLINE = 6 };
#define RESET 0x40000000

static long set(struct attr *a) { return syscall(SYS_sched_setattr, 0, a, 0); }
static long get(struct attr *a) {
    memset(a, 0xee, sizeof(*a));
    return syscall(SYS_sched_getattr, 0, a, sizeof(*a), 0);
}
static long setscheduler(int policy, int priority) {
    return syscall(SYS_sched_setscheduler, 0, policy, &priority);
}
static long getscheduler(void) { return syscall(SYS_sched_getscheduler, 0); }
static long setparam(int priority) { return syscall(SYS_sched_setparam, 0, &priority); }
static int getparam(void) {
    int priority = -1;
    return syscall(SYS_sched_getparam, 0, &priority) == 0 ? priority : -errno;
}
static int nice_now(void) { return 20 - (int) syscall(SYS_getpriority, PRIO_PROCESS, 0); }

static void in_child(void (*fn)(void)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        failures_total = 0;
        fn();
        fflush(stdout);
        _exit(failures_total != 0);
    }
    int st;
    if (pid < 0 || waitpid(pid, &st, 0) != pid || st != 0)
        failures_total++;
}

static void arguments(void) {
    struct attr a = {.size = sizeof(a)};
    test_check_errno("setattr of a negative pid", syscall(SYS_sched_setattr, -1, &a, 0), EINVAL);
    test_check_errno("setattr with flags", syscall(SYS_sched_setattr, 0, &a, 1), EINVAL);
    test_check_errno("setattr of nothing", syscall(SYS_sched_setattr, 0, NULL, 0), EINVAL);
    test_check_errno("setattr of a bad pointer", syscall(SYS_sched_setattr, 0, (void *) 8, 0), EFAULT);
    test_check_errno("setattr of no such process", syscall(SYS_sched_setattr, 0x3ffffffe, &a, 0), ESRCH);
    test_check_errno("getattr of a negative pid", syscall(SYS_sched_getattr, -1, &a, sizeof(a), 0), EINVAL);
    test_check_errno("getattr with flags", syscall(SYS_sched_getattr, 0, &a, sizeof(a), 1), EINVAL);
    test_check_errno("getattr of 47 bytes", syscall(SYS_sched_getattr, 0, &a, 47, 0), EINVAL);
    test_check_errno("getattr of 4097 bytes", syscall(SYS_sched_getattr, 0, &a, 4097, 0), EINVAL);
    test_check_errno("getattr of no such process", syscall(SYS_sched_getattr, 0x3ffffffe, &a, sizeof(a), 0), ESRCH);

    test_check_eq("getattr", get(&a), 0);
    test_check_eq("  size", a.size, sizeof(a));
    test_check_eq("  policy", a.policy, OTHER);
    test_check_eq("  flags", (long long) a.flags, 0);
    test_check_eq("  priority", a.priority, 0);
    memset(&a, 0xee, sizeof(a));
    test_check_eq("getattr of 48 bytes", syscall(SYS_sched_getattr, 0, &a, 48, 0), 0);
    test_check_eq("  size", a.size, 48);
    test_check_eq("  and nothing past them", a.util_min, 0xeeeeeeee);

    // A struct from a later kernel: what is past the end has to be zero.
    struct { struct attr a; uint64_t more; } longer = {.a = {.size = sizeof(longer)}};
    test_check_eq("setattr with zeros past the end", syscall(SYS_sched_setattr, 0, &longer, 0), 0);
    longer.more = 1;
    test_check_errno("setattr with something there", syscall(SYS_sched_setattr, 0, &longer, 0), E2BIG);
    test_check_eq("  is told the size it knows", longer.a.size >= 56 && longer.a.size < sizeof(longer), 1);
    a = (struct attr) {.size = 47};
    test_check_errno("setattr of 47 bytes", set(&a), E2BIG);
    a = (struct attr) {.size = 0};
    test_check_eq("setattr of size 0, which is the first version", set(&a), 0);
    a = (struct attr) {.size = sizeof(a), .policy = 4};
    test_check_errno("policy 4", set(&a), EINVAL);
    a = (struct attr) {.size = sizeof(a), .policy = RESET};
    test_check_errno("the reset flag in the policy", set(&a), EINVAL);
    a = (struct attr) {.size = sizeof(a), .flags = 0x100};
    test_check_errno("an unknown flag", set(&a), EINVAL);
    a = (struct attr) {.size = sizeof(a), .policy = BATCH, .priority = 1};
    test_check_errno("SCHED_BATCH with a priority", set(&a), EINVAL);
    a = (struct attr) {.size = sizeof(a), .policy = FIFO};
    test_check_errno("SCHED_FIFO without one", set(&a), EINVAL);
    a = (struct attr) {.size = sizeof(a), .policy = FIFO, .priority = 100};
    test_check_errno("SCHED_FIFO with 100", set(&a), EINVAL);
    a = (struct attr) {.size = sizeof(a), .policy = DEADLINE};
    test_check_errno("SCHED_DEADLINE with no times", set(&a), EINVAL);
    test_check_eq("priority_max(SCHED_DEADLINE)", syscall(SYS_sched_get_priority_max, DEADLINE), 0);

    int zero = 0;
    test_check_errno("setscheduler of a negative pid", syscall(SYS_sched_setscheduler, -1, OTHER, &zero), EINVAL);
    test_check_errno("setscheduler with no parameters", syscall(SYS_sched_setscheduler, 0, OTHER, NULL), EINVAL);
    test_check_errno("setscheduler of no such process, unknown policy", syscall(SYS_sched_setscheduler, 0x3ffffffe, 99, &zero), ESRCH);
    test_check_errno("getscheduler of a negative pid", syscall(SYS_sched_getscheduler, -1), EINVAL);
    test_check_errno("getparam with nowhere to put it", syscall(SYS_sched_getparam, 0, NULL), EINVAL);
}

static void ordinary(void) {
    struct attr a = {.size = sizeof(a), .policy = BATCH, .nice = 7};
    test_check_eq("SCHED_BATCH, nice 7", set(&a), 0);
    test_check_eq("  getpriority", nice_now(), 7);
    get(&a);
    test_check_eq("  policy", a.policy, BATCH);
    test_check_eq("  nice", a.nice, 7);
    a = (struct attr) {.size = sizeof(a), .nice = 99};
    test_check_eq("nice 99", set(&a), 0);
    test_check_eq("  is 19", nice_now(), 19);
    // KEEP_PARAMS: Linux keeps the policy too, whatever this one says.
    a = (struct attr) {.size = sizeof(a), .policy = BATCH, .flags = 0x10};
    test_check_eq("SCHED_BATCH, keeping the parameters", set(&a), 0);
    test_check_eq("  policy", getscheduler(), OTHER);
    test_check_eq("  nice", nice_now(), 19);
    // KEEP_POLICY: the parameters change and the policy does not.
    test_check_eq("SCHED_BATCH by setscheduler", setscheduler(BATCH, 0), 0);
    a = (struct attr) {.size = sizeof(a), .policy = IDLE, .flags = 0x08, .nice = 19};
    test_check_eq("nice 19, keeping the policy", set(&a), 0);
    test_check_eq("  policy", getscheduler(), BATCH);
    a = (struct attr) {.size = sizeof(a), .policy = IDLE, .nice = 3};
    test_check_eq("SCHED_IDLE", set(&a), 0);
    test_check_eq("  leaves the nice value", nice_now(), 19);
    test_check_eq("  policy", getscheduler(), IDLE);
}

static void unprivileged(void) {
    if (geteuid() == 0 && syscall(SYS_setresuid, 1000, 1000, 1000) != 0) {
        test_check(0, "setresuid: %s", strerror(errno));
        return;
    }
    struct rlimit none = {0, 0};
    setrlimit(RLIMIT_RTPRIO, &none);
    setrlimit(RLIMIT_NICE, &none);
    struct attr a = {.size = sizeof(a), .policy = RR, .priority = 1};
    test_check_errno("SCHED_RR for a user", set(&a), EPERM);
    test_check_errno("  by setscheduler", setscheduler(RR, 1), EPERM);
    a = (struct attr) {.size = sizeof(a), .nice = 5};
    test_check_eq("nice 5 for a user", set(&a), 0);
    a.nice = 4;
    test_check_errno("  then nice 4", set(&a), EPERM);
    a = (struct attr) {.size = sizeof(a), .policy = OTHER, .nice = 5, .flags = 1};
    test_check_eq("RESET_ON_FORK for a user", set(&a), 0);
    a.flags = 0;
    test_check_errno("  then without it", set(&a), EPERM);
    a = (struct attr) {.size = sizeof(a), .policy = IDLE, .flags = 1};
    test_check_eq("SCHED_IDLE for a user", set(&a), 0);
    test_check_errno("  then SCHED_BATCH", setscheduler(BATCH | RESET, 0), EPERM);
    test_check_errno("setattr of init", syscall(SYS_sched_setattr, 1, &a, 0), EPERM);
}

static void child_of_realtime(void) {
    test_check_eq("child of SCHED_RR|RESET_ON_FORK: policy", getscheduler(), OTHER);
    test_check_eq("  priority", getparam(), 0);
    test_check_eq("  nice", nice_now(), 0);
}
static void child_of_nice(void) {
    test_check_eq("child of SCHED_BATCH|RESET_ON_FORK, nice -3: policy", getscheduler(), BATCH);
    test_check_eq("  nice", nice_now(), 0);
}
static void child_inherits(void) {
    test_check_eq("child of SCHED_FIFO: policy", getscheduler(), FIFO);
    test_check_eq("  priority", getparam(), 9);
}

// Fields of /proc/self/stat: 18 priority, 19 nice, 40 rt_priority, 41 policy.
static void stat_is(const char *what, int prio, int nice, int rt, int policy) {
    char line[1024] = "";
    FILE *f = fopen("/proc/self/stat", "r");
    if (f == NULL || fgets(line, sizeof(line), f) == NULL)
        test_check(0, "/proc/self/stat");
    if (f != NULL)
        fclose(f);
    int field = 3, got[42] = {0};
    char *p = strrchr(line, ')');
    for (p = p != NULL ? strtok(p + 2, " ") : NULL; p != NULL && field < 42; p = strtok(NULL, " "), field++)
        got[field] = (int) strtol(p, NULL, 10);
    test_check(got[18] == prio && got[19] == nice && got[40] == rt && got[41] == policy,
               "%s in /proc/self/stat: %d %d %d %d, wanted %d %d %d %d", what,
               got[18], got[19], got[40], got[41], prio, nice, rt, policy);
}

static void root_realtime(void) {
    struct attr a = {.size = sizeof(a), .policy = RR, .priority = 5};
    test_check_eq("SCHED_RR for root", set(&a), 0);
    get(&a);
    test_check_eq("  policy", a.policy, RR);
    test_check_eq("  priority", a.priority, 5);
    test_check_eq("  getparam", getparam(), 5);
    test_check_eq("setparam(9)", setparam(9), 0);
    test_check_eq("  getparam", getparam(), 9);
    test_check_errno("setparam(0) under SCHED_RR", setparam(0), EINVAL);
    test_check_eq("SCHED_FIFO by setscheduler", setscheduler(FIFO, 9), 0);
    stat_is("SCHED_FIFO 9", -10, 0, 9, FIFO);
    in_child(child_inherits);
    test_check_eq("SCHED_RR|RESET_ON_FORK", setscheduler(RR | RESET, 9), 0);
    test_check_eq("  getscheduler", getscheduler(), RR | RESET);
    get(&a);
    test_check_eq("  getattr's flags", (long long) a.flags, 1);
    in_child(child_of_realtime);
    a = (struct attr) {.size = sizeof(a), .policy = BATCH, .flags = 1, .nice = -3};
    test_check_eq("SCHED_BATCH, nice -3", set(&a), 0);
    test_check_eq("  priority", getparam(), 0);
    stat_is("SCHED_BATCH, nice -3", 17, -3, 0, BATCH);
    in_child(child_of_nice);
}

// RLIMIT_RTPRIO and RLIMIT_NICE are the other way to have them.
static void by_limit(void) {
    struct rlimit rt = {10, 10}, ni = {25, 25};
    if (setrlimit(RLIMIT_RTPRIO, &rt) != 0 || setrlimit(RLIMIT_NICE, &ni) != 0 ||
            syscall(SYS_setresuid, 1000, 1000, 1000) != 0) {
        test_check(0, "setup: %s", strerror(errno));
        return;
    }
    test_check_eq("SCHED_FIFO 10 with RLIMIT_RTPRIO 10", setscheduler(FIFO, 10), 0);
    test_check_errno("  11", setparam(11), EPERM);
    test_check_eq("  back to SCHED_OTHER", setscheduler(OTHER, 0), 0);
    test_check_eq("nice -5 with RLIMIT_NICE 25", syscall(SYS_setpriority, PRIO_PROCESS, 0, -5), 0);
    test_check_errno("  -6", syscall(SYS_setpriority, PRIO_PROCESS, 0, -6), EACCES);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(30));
    in_child(arguments);
    in_child(ordinary);
    in_child(unprivileged);
    if (geteuid() == 0) {
        in_child(root_realtime);
        in_child(by_limit);
    }
    return finish_suite("sched_attr");
}
