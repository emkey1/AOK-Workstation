// What checkpoint_cgroup.sh saves and restores: cgroups, who is in them, and
// what they are doing to them.
//
//     parent   in /ck/run
//     counter  in /ck/cold, frozen: counts in a file, must stand still until thawed
//     hog      in /ck/small, whose memory.max is 24M: told after the restore to
//              use 64M, and has to be killed for it
//     dead     ended in /ck/run and not waited for, so pids.current counts it
//
//     spinner  in /ck/slow, whose cpu.max is 10%: has it before and after
//     pair     in /th, and its second thread in the threaded /th/t, which is
//              limited to that one: starts another there, and is refused
//
// /ck/run may not open /dev/full (1:7), which a device program says: its loader
// still has it open, and takes it off by that at the end.
//
// /ck/run may have 3 tasks and has them, and has refused one more. /ck/run/empty
// has a limit of none below it, and /ck a memory.high.
//
// "before" checks run, then the parent says it is ready (the file named by
// READY, on /realmnt) and waits for "go" there, which comes after the restore.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#define CG "/root/ckpt_cg"
#if defined(__x86_64__)
#define NR_bpf 321
#elif defined(__i386__)
#define NR_bpf 357
#elif defined(__powerpc64__)
#define NR_bpf 361
#else
#define NR_bpf 280
#endif
static const char *when = "before";
static volatile int *shared;
static pid_t dead;

static void check(const char *what, int ok, const char *got) {
    printf("%s %s %s%s%s\n", ok ? "OK" : "BAD", what, when, ok ? "" : ": ", ok ? "" : got);
    fflush(stdout);
}

static int put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -errno;
    ssize_t n = write(fd, text, strlen(text));
    int err = n < 0 ? -errno : 0;
    close(fd);
    return err;
}

static char *get(const char *path) {
    static char buf[4096];
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        snprintf(buf, sizeof(buf), "errno %d", errno);
        return buf;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    buf[n > 0 ? n : 0] = '\0';
    close(fd);
    return buf;
}

static void reads(const char *path, const char *want) {
    char *got = get(path);
    check(path + strlen(CG), strcmp(got, want) == 0, got);
}

static void checks(pid_t counter, pid_t hog, int held) {
    char want[64], path[128], attr[16] = "";
    reads(CG "/ck/cgroup.subtree_control", "cpu memory pids\n");
    reads(CG "/ck/slow/cpu.max", "10000 100000\n");
    reads(CG "/ck/slow/cpu.max.burst", "2000\n");
    reads(CG "/ck/slow/cpu.weight", "250\n");
    reads(CG "/ck/memory.high", "268435456\n");
    reads(CG "/ck/run/empty/cgroup.max.descendants", "0\n");
    reads(CG "/ck/run/empty/cgroup.max.depth", "7\n");
    reads(CG "/ck/run/pids.max", "3\n");
    reads(CG "/ck/run/pids.current", "2\n");
    reads(CG "/ck/run/pids.peak", "4\n");
    reads(CG "/ck/pids.current", "5\n");
    reads(CG "/ck/cold/cgroup.freeze", "1\n");
    reads(CG "/ck/cold/cgroup.events", "populated 1\nfrozen 1\n");
    reads(CG "/ck/run/cgroup.events", "populated 1\nfrozen 0\n");
    reads(CG "/ck/small/memory.max", "25165824\n");
    reads(CG "/ck/small/memory.oom.group", "1\n");
    snprintf(want, sizeof(want), "%d\n", (int) counter);
    reads(CG "/ck/cold/cgroup.procs", want);
    snprintf(want, sizeof(want), "%d\n", (int) hog);
    reads(CG "/ck/small/cgroup.procs", want);
    snprintf(path, sizeof(path), "/proc/%d/cgroup", (int) hog);
    char *got = get(path);
    check("proc-cgroup", strstr(got, "0::/ck/small\n") != NULL, got);
    reads(CG "/ck/run/empty/cgroup.events", "populated 0\nfrozen 0\n");
    struct stat st = {0};
    stat(CG "/ck/run/empty", &st);
    check("directory-owner", st.st_uid == 1234 && (st.st_mode & 07777) == 0750, "another");
    stat(CG "/ck/run/empty/cgroup.procs", &st);
    check("file-owner", st.st_uid == 1234 && (st.st_mode & 07777) == 0664, "another");
    getxattr(CG "/ck/run/empty", "trusted.delegate", attr, sizeof(attr) - 1);
    check("attribute", strcmp(attr, "1") == 0, attr);
    char text[64] = "";
    pread(held, text, sizeof(text) - 1, 0);
    check("held-file", strcmp(text, "populated 1\nfrozen 1\n") == 0, text);
    int was = shared[0];
    usleep(200000);
    check("stands-still", shared[0] == was, "it ran");
}

// A bpf(2) program that allows every device but 1:7, and the calls to put it on a
// cgroup (8) and take it off (9).
static int devices_load(void) {
    static const struct { unsigned char code, regs; short off; int imm; } prog[] = {
        {0x61, 0x12, 4, 0}, {0x61, 0x13, 8, 0}, {0xb7, 0, 0, 1},
        {0x55, 2, 2, 1}, {0x55, 3, 1, 7}, {0xb7, 0, 0, 0}, {0x95, 0, 0, 0}};
    struct { unsigned type, n; unsigned long long insns, license; unsigned rest[24]; } attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = 15, attr.n = 7, attr.insns = (unsigned long) prog, attr.license = (unsigned long) "GPL";
    return (int) syscall(NR_bpf, 5, &attr, sizeof(attr));
}
static int devices_put(int cmd, int prog) {
    int cg = open(CG "/ck/run", O_RDONLY);
    unsigned attr[32] = {cg, prog, 6, cmd == 8 ? 2 : 0};
    int r = (int) syscall(NR_bpf, cmd, attr, sizeof(attr));
    close(cg);
    return r;
}
static void check_devices(int refused) {
    int full = open("/dev/full", O_RDONLY), err = full < 0 ? errno : 0, zero = open("/dev/zero", O_RDONLY);
    char text[32];
    snprintf(text, sizeof(text), "%d (%d), %d", full, err, zero);
    check(refused ? "device-refused" : "device-allowed", refused ? err == EPERM : full >= 0, text);
    check("other-device", zero >= 0, text);
    close(full), close(zero);
}

static void *nothing(void *arg) {
    return arg;
}

// The pair's second thread: shared[4] is its number, and shared[5] what came of
// starting another each time shared[6] asks.
static void *second_thread(void *arg) {
    shared[4] = (int) syscall(SYS_gettid);
    for (;;) {
        if (shared[6]) {
            pthread_t t;
            shared[5] = pthread_create(&t, NULL, nothing, NULL);
            shared[6] = 0;
        }
        usleep(10000);
    }
    return arg;
}

static void check_pair(pid_t pair) {
    char want[64], path[128];
    reads(CG "/th/cgroup.type", "domain threaded\n");
    reads(CG "/th/t/cgroup.type", "threaded\n");
    reads(CG "/th/t/below/cgroup.type", "domain invalid\n");
    reads(CG "/th/t/pids.current", "1\n");
    snprintf(want, sizeof(want), "%d\n", shared[4]);
    reads(CG "/th/t/cgroup.threads", want);
    snprintf(want, sizeof(want), "%d\n", (int) pair);
    reads(CG "/th/cgroup.threads", want);
    reads(CG "/th/cgroup.procs", want);
    snprintf(path, sizeof(path), "/proc/%d/task/%d/cgroup", (int) pair, shared[4]);
    char *got = get(path);
    check("thread-cgroup", strstr(got, "0::/th/t\n") != NULL, got);
    shared[6] = 1;
    while (shared[6])
        usleep(10000);
    check("thread-limit", shared[5] == EAGAIN, "allowed");
}

static long cpu_stat(const char *key) {
    char *at = strstr(get(CG "/ck/slow/cpu.stat"), key);
    return at != NULL ? atol(at + strlen(key)) : -1;
}

// What the spinner has used and been denied is more than it was, and it still
// gets its tenth of a CPU. `was` is the usage when this was last asked.
static long check_quota(long was, long periods) {
    long used = cpu_stat("usage_usec ");
    check("cpu-kept", used >= was && cpu_stat("nr_throttled ") >= periods, "less");
    usleep(300000);
    used = cpu_stat("usage_usec ");
    usleep(1000000);
    long more = cpu_stat("usage_usec ") - used;
    char text[32];
    snprintf(text, sizeof(text), "%ld us in a second", more);
    check("cpu-held", more > 30000 && more < 200000, text);
    return used;
}

// One more fits, and a second does not.
static void fork_twice(void) {
    int hold[2];
    char c;
    pipe(hold);
    pid_t one = fork();
    if (one == 0) {
        close(hold[1]);
        read(hold[0], &c, 1);
        _exit(0);
    }
    errno = 0;
    pid_t two = fork();
    if (two == 0)
        _exit(0);
    check("fork-limit", one > 0 && two < 0 && errno == EAGAIN, "allowed");
    close(hold[0]);
    close(hold[1]);
    if (two > 0)
        waitpid(two, NULL, 0);
    waitpid(one, NULL, 0);
}

int main(void) {
    shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    mkdir(CG, 0755);
    if (mount("none", CG, "cgroup2", 0, NULL) < 0) {
        printf("BAD mount: %s\n", strerror(errno));
        return 1;
    }
    put(CG "/cgroup.subtree_control", "+cpu +memory +pids");
    mkdir(CG "/ck", 0755);
    put(CG "/ck/cgroup.subtree_control", "+cpu +memory +pids");
    put(CG "/ck/memory.high", "256M");
    mkdir(CG "/ck/slow", 0755);
    put(CG "/ck/slow/cpu.max", "10000 100000");
    put(CG "/ck/slow/cpu.max.burst", "2000");
    put(CG "/ck/slow/cpu.weight", "250");
    mkdir(CG "/ck/run", 0755);
    mkdir(CG "/ck/cold", 0755);
    mkdir(CG "/ck/small", 0755);
    mkdir(CG "/ck/run/empty", 0755);
    put(CG "/ck/run/empty/cgroup.max.descendants", "0");
    put(CG "/ck/run/empty/cgroup.max.depth", "7");
    chmod(CG "/ck/run/empty", 0750);
    chown(CG "/ck/run/empty", 1234, 1234);
    chown(CG "/ck/run/empty/cgroup.procs", 1234, 1234);
    chmod(CG "/ck/run/empty/cgroup.procs", 0664);
    setxattr(CG "/ck/run/empty", "trusted.delegate", "1", 1, 0);
    put(CG "/ck/small/memory.max", "24M");
    put(CG "/ck/small/memory.oom.group", "1");
    mkdir(CG "/th", 0755);
    mkdir(CG "/th/t", 0755);
    mkdir(CG "/th/t/below", 0755);
    put(CG "/th/t/cgroup.type", "threaded");
    put(CG "/th/cgroup.subtree_control", "+pids");
    put(CG "/th/t/pids.max", "1");
    pid_t pair = fork();
    if (pair == 0) {
        pthread_t t;
        put(CG "/th/cgroup.procs", "0");
        pthread_create(&t, NULL, second_thread, NULL);
        for (;;)
            pause();
    }
    while (shared[4] == 0)
        usleep(1000);
    put(CG "/ck/run/cgroup.procs", "0");

    pid_t counter = fork();
    if (counter == 0)
        for (;;) {
            shared[0]++;
            usleep(1000);
        }
    pid_t hog = fork();
    if (hog == 0) {
        while (!shared[1])
            usleep(20000);
        char *p = mmap(NULL, 64 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        memset(p, 1, 64 << 20);
        _exit(0);
    }
    pid_t spinner = fork();
    if (spinner == 0)
        for (;;)
            shared[2]++;
    char pid[16];
    snprintf(pid, sizeof(pid), "%d", shared[4]);
    put(CG "/th/t/cgroup.threads", pid);
    snprintf(pid, sizeof(pid), "%d", (int) spinner);
    put(CG "/ck/slow/cgroup.procs", pid);
    snprintf(pid, sizeof(pid), "%d", (int) counter);
    put(CG "/ck/cold/cgroup.procs", pid);
    snprintf(pid, sizeof(pid), "%d", (int) hog);
    put(CG "/ck/small/cgroup.procs", pid);
    usleep(50000);
    put(CG "/ck/cold/cgroup.freeze", "1");
    usleep(50000);
    int held = open(CG "/ck/cold/cgroup.events", O_RDONLY);
    dead = fork();
    if (dead == 0)
        _exit(5);
    put(CG "/ck/run/pids.max", "3");
    fork_twice();
    checks(counter, hog, held);
    check_pair(pair);
    int devices = devices_load();
    devices_put(8, devices);
    check_devices(1);
    long used = check_quota(1, 1), periods = cpu_stat("nr_throttled ");

    close(open("/realmnt/ready", O_WRONLY | O_CREAT, 0644));
    while (access("/realmnt/go", F_OK) < 0)
        usleep(100000);

    when = "after";
    checks(counter, hog, held);
    check_pair(pair);
    check_devices(1);
    check("device-program-kept", devices_put(9, devices) == 0, strerror(errno));
    check_devices(0);
    put(CG "/th/cgroup.kill", "1");
    check_quota(used, periods);
    put(CG "/ck/slow/cgroup.kill", "1");
    waitpid(spinner, NULL, 0);
    reads(CG "/ck/run/pids.events", "max 1\n");
    fork_twice();
    reads(CG "/ck/run/pids.events", "max 2\n");
    int dead_status = 0;
    waitpid(dead, &dead_status, 0);
    check("dead-status", WIFEXITED(dead_status) && WEXITSTATUS(dead_status) == 5, "another");
    reads(CG "/ck/run/pids.current", "1\n");
    int was = shared[0];
    put(CG "/ck/cold/cgroup.freeze", "0");
    usleep(200000);
    check("runs-again", shared[0] != was, "still");
    reads(CG "/ck/cold/cgroup.events", "populated 1\nfrozen 0\n");
    int status = 0;
    shared[1] = 1;
    waitpid(hog, &status, 0);
    check("limit-kills", WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "it lived");
    put(CG "/ck/cgroup.kill", "0");
    put(CG "/ck/cold/cgroup.kill", "1");
    waitpid(counter, &status, 0);
    check("kill-kills", WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "it lived");
    printf("DONE\n");
    return 0;
}
