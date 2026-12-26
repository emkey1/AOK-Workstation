// Threaded cgroups: cgroup.type=threaded, domain threaded parent, forced
// threaded descendants, cgroup.threads moves, refusal of domain controllers
// and cgroup.procs writes in threaded subtrees. Linux 6.12 semantics.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
#define check(cond, fmt, ...) do { \
    if (!(cond)) { failures++; fprintf(stderr, "FAIL: " fmt "\n", ##__VA_ARGS__); } \
} while (0)

static char *slurp(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    static char buf[2048];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n < 0) return NULL;
    buf[n] = '\0';
    return buf;
}
static int put(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return errno;
    ssize_t n = write(fd, s, strlen(s));
    int err = n < 0 ? errno : 0;
    close(fd);
    return err;
}
static bool contains(const char *text, const char *needle) {
    return text != NULL && strstr(text, needle) != NULL;
}

static volatile int hold;
static volatile pid_t other_tid;
static void *worker(void *arg) {
    (void) arg;
    other_tid = (pid_t) syscall(SYS_gettid);
    while (hold)
        usleep(1000);
    return NULL;
}

int main(void) {
    if (geteuid() != 0) { printf("cgroup_threaded: SKIP (needs root)\n"); return 0; }
    char mnt[128], base[256], thr[300], child[350], p[512];
    snprintf(mnt, sizeof(mnt), "/tmp/cgthr.%d", getpid());
    if (mkdir(mnt, 0755) < 0 || mount("cgroup2", mnt, "cgroup2", 0, NULL) < 0) {
        printf("cgroup_threaded: SKIP (cannot mount cgroup2: %s)\n", strerror(errno));
        return 0;
    }
    snprintf(base, sizeof(base), "%s/parent", mnt);
    snprintf(thr, sizeof(thr), "%s/thr", base);
    snprintf(child, sizeof(child), "%s/child", thr);
    snprintf(p, sizeof(p), "%s/cgroup.subtree_control", mnt);
    check(put(p, "+cpu") == 0, "enable +cpu at mount root");
    check(mkdir(base, 0755) == 0 && mkdir(thr, 0755) == 0 && mkdir(child, 0755) == 0,
            "create parent/thr/child");
    snprintf(p, sizeof(p), "%s/cgroup.subtree_control", base);
    check(put(p, "+cpu") == 0, "enable +cpu in parent");

    snprintf(p, sizeof(p), "%s/cgroup.type", thr);
    check(put(p, "threaded") == 0, "write threaded to thr/cgroup.type: %s", strerror(errno));
    char *type = slurp(p);
    check(type != NULL && strcmp(type, "threaded\n") == 0, "thr type is threaded: %s", type ? type : "NULL");
    snprintf(p, sizeof(p), "%s/cgroup.type", base);
    type = slurp(p);
    check(type != NULL && strcmp(type, "domain threaded\n") == 0, "parent type is domain threaded: %s",
            type ? type : "NULL");
    snprintf(p, sizeof(p), "%s/cgroup.type", child);
    type = slurp(p);
    check(type != NULL && strcmp(type, "threaded\n") == 0, "descendant forced threaded: %s",
            type ? type : "NULL");

    // Domain controllers cannot be enabled in a threaded subtree.
    snprintf(p, sizeof(p), "%s/cgroup.subtree_control", thr);
    check(put(p, "+memory") == EBUSY, "+memory in threaded subtree -> EBUSY: %s", strerror(errno));
    check(put(p, "+cpu") == 0, "+cpu in threaded subtree works");
    snprintf(p, sizeof(p), "%s/cpu.weight", child);
    check(access(p, F_OK) == 0, "threaded descendant has cpu.weight");
    snprintf(p, sizeof(p), "%s/memory.max", child);
    check(access(p, F_OK) < 0, "threaded descendant has no memory.max");
    snprintf(p, sizeof(p), "%s/cgroup.type", thr);
    check(put(p, "domain") == EBUSY, "threaded -> domain is EBUSY");

    // Put both threads of a process into the threaded cgroup.
    hold = 1;
    pthread_t tid;
    check(pthread_create(&tid, NULL, worker, NULL) == 0, "create second thread");
    while (other_tid == 0)
        usleep(1000);
    pid_t leader = getpid(), other = other_tid;
    char num[32];
    snprintf(p, sizeof(p), "%s/cgroup.threads", thr);
    snprintf(num, sizeof(num), "%d", leader);
    check(put(p, num) == 0, "cgroup.threads write leader: %s", strerror(errno));
    snprintf(num, sizeof(num), "%d", other);
    check(put(p, num) == 0, "cgroup.threads write non-leader: %s", strerror(errno));
    snprintf(p, sizeof(p), "%s/cgroup.threads", thr);
    char *threads = slurp(p);
    check(contains(threads, num), "cgroup.threads lists non-leader: %s", threads ? threads : "NULL");

    // cgroup.procs into a threaded cgroup is refused.
    snprintf(p, sizeof(p), "%s/cgroup.procs", thr);
    check(put(p, "0") == EBUSY, "cgroup.procs into threaded cgroup -> EBUSY: %s", strerror(errno));
    // A single non-leader thread can move into a threaded child.
    snprintf(p, sizeof(p), "%s/cgroup.threads", child);
    check(put(p, num) == 0, "move non-leader into threaded child: %s", strerror(errno));
    snprintf(p, sizeof(p), "/proc/%d/cgroup", other);
    char *cgrp = slurp(p);
    check(contains(cgrp, "/child\n"), "thread's /proc/<tid>/cgroup shows child: %s", cgrp ? cgrp : "NULL");

    hold = 0;
    pthread_join(tid, NULL);

    umount(mnt);
    rmdir(child);
    rmdir(thr);
    rmdir(base);
    rmdir(mnt);
    printf(failures ? "cgroup_threaded: FAIL failures=%d\n" : "cgroup_threaded: all checks passed\n", failures);
    return failures != 0;
}
