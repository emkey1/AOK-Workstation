// What cgroup_freeze_kill.c and cgroup_memory.c share: a cgroup2 mount with a
// cgroup of the test's own in it, reading and writing its files, and children
// that put themselves in a cgroup before they start on their work.
#ifndef CGROUP_COMMON_H
#define CGROUP_COMMON_H
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "test_common.h"

static char mnt[PATH_MAX / 2], base[PATH_MAX / 2 + 32];
// Counters the children keep for the test to read.
static volatile unsigned long *shared;

static void check(int cond, const char *fmt, ...) {
    va_list args;
    char what[512];
    va_start(args, fmt);
    vsnprintf(what, sizeof(what), fmt, args);
    va_end(args);
    if (cond) {
        test_logf("ok: %s\n", what);
    } else {
        printf("FAIL: %s\n", what);
        failures_total++;
    }
}

static void sleep_ms(unsigned ms) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000L};
    while (nanosleep(&t, &t) < 0 && errno == EINTR)
        ;
}

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000;
}

static const char *in_base(const char *rel) {
    static char bufs[4][PATH_MAX];
    static unsigned next;
    char *buf = bufs[next++ % 4];
    snprintf(buf, PATH_MAX, "%s/%s", base, rel);
    return buf;
}

// 0, or the errno.
static int put(const char *rel, const char *text) {
    int fd = open(in_base(rel), O_WRONLY);
    if (fd < 0)
        return errno;
    ssize_t n = write(fd, text, strlen(text));
    int err = n < 0 ? errno : 0;
    close(fd);
    return err;
}

static __attribute__((unused)) int put_pid(const char *rel, pid_t pid) {
    char text[16];
    snprintf(text, sizeof(text), "%d", (int) pid);
    return put(rel, text);
}

static void puts_to(const char *rel, const char *text, int want) {
    int got = put(rel, text);
    check(got == want, "write \"%s\" to %s: %s, want %s", text, rel, strerror(got), strerror(want));
}

static const char *get(const char *rel) {
    static char bufs[4][2048];
    static unsigned next;
    char *buf = bufs[next++ % 4];
    int fd = open(in_base(rel), O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof(bufs[0]) - 1);
    if (n < 0)
        n = snprintf(buf, sizeof(bufs[0]), "errno %d", errno);
    buf[n] = '\0';
    if (fd >= 0)
        close(fd);
    return buf;
}

static void reads(const char *rel, const char *want) {
    const char *got = get(rel);
    check(strcmp(got, want) == 0, "%s reads \"%s\", want \"%s\"", rel, got, want);
}

// The number after `key` in a file of "key number" lines, or -1.
static long field(const char *rel, const char *key) {
    const char *text = get(rel);
    size_t len = strlen(key);
    for (const char *line = text; line != NULL && *line != '\0'; line = strchr(line, '\n')) {
        line += *line == '\n';
        if (strncmp(line, key, len) == 0 && line[len] == ' ')
            return atol(line + len + 1);
    }
    return -1;
}

static int wait_field(const char *rel, const char *key, long want, unsigned ms) {
    for (long end = now_ms() + ms; field(rel, key) != want; sleep_ms(2))
        if (now_ms() > end)
            return 0;
    return 1;
}

static int wait_shared(unsigned slot, unsigned long want, unsigned ms) {
    for (long end = now_ms() + ms; shared[slot] != want; sleep_ms(2))
        if (now_ms() > end)
            return 0;
    return 1;
}

// A child in `cg`, already there when this returns.
static pid_t child_in(const char *cg, void (*work)(void)) {
    int ready[2];
    fflush(stdout);
    if (pipe(ready) != 0)
        return -1;
    pid_t pid = fork();
    if (pid == 0) {
        char procs[256];
        close(ready[0]);
        snprintf(procs, sizeof(procs), "%s/cgroup.procs", cg);
        if (put(procs, "0") != 0)
            _exit(90);
        close(ready[1]);
        work();
        _exit(0);
    }
    close(ready[1]);
    char c;
    read(ready[0], &c, 1);
    close(ready[0]);
    return pid;
}

// The child's status once it is gone, or -1 if it is still there after `ms`.
static int gone(pid_t pid, unsigned ms) {
    int status;
    pid_t got;
    for (long end = now_ms() + ms; (got = waitpid(pid, &status, WNOHANG)) == 0; sleep_ms(2))
        if (now_ms() > end)
            return -1;
    return got == pid ? status : -1;
}

static int killed_by(pid_t pid, int sig, unsigned ms) {
    int status = gone(pid, ms);
    return status != -1 && WIFSIGNALED(status) && WTERMSIG(status) == sig;
}

static __attribute__((unused)) char state_of(pid_t pid) {
    char path[64], text[512];
    snprintf(path, sizeof(path), "/proc/%d/stat", (int) pid);
    int fd = open(path, O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, text, sizeof(text) - 1);
    if (fd >= 0)
        close(fd);
    text[n > 0 ? n : 0] = '\0';
    char *paren = strrchr(text, ')');
    return paren != NULL ? paren[2] : '?';
}

static void work_pause(void) {
    for (;;)
        pause();
}

static int watch(const char *rel) {
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    inotify_add_watch(fd, in_base(rel), IN_MODIFY);
    return fd;
}

static int watched(int fd, unsigned ms) {
    struct pollfd p = {.fd = fd, .events = POLLIN};
    char drop[1024];
    int got = poll(&p, 1, (int) ms) == 1;
    while (read(fd, drop, sizeof(drop)) > 0)
        ;
    return got;
}

// The test's cgroup is `base`, with the test itself in base/me. False, having
// said so, if this machine cannot be asked.
static int cgroup_setup(const char *name) {
    if (geteuid() != 0) {
        printf("%s: SKIP (needs root)\n", name);
        return 0;
    }
    snprintf(mnt, sizeof(mnt), "/tmp/%s.%d", name, (int) getpid());
    if (mkdir(mnt, 0755) != 0 || mount("cgroup2", mnt, "cgroup2", 0, NULL) != 0) {
        printf("%s: SKIP (cannot mount cgroup2: %s)\n", name, strerror(errno));
        rmdir(mnt);
        return 0;
    }
    shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    snprintf(base, sizeof(base), "%s/%s.%d", mnt, name, (int) getpid());
    check(mkdir(base, 0755) == 0 && mkdir(in_base("me"), 0755) == 0, "make the test's cgroups");
    // Enable the controllers at the mount's root (offers files to `base`) and
    // in `base` (offers files to `me`), as Linux requires.
    static const char *const ctls[] = { "cpu", "io", "memory", "pids", NULL };
    for (unsigned i = 0; ctls[i] != NULL; i++) {
        char plus[32];
        snprintf(plus, sizeof(plus), "+%s", ctls[i]);
        char rootctl[PATH_MAX];
        snprintf(rootctl, sizeof(rootctl), "%s/cgroup.subtree_control", mnt);
        int fd = open(rootctl, O_WRONLY);
        if (fd >= 0) { (void) write(fd, plus, strlen(plus)); close(fd); }
        (void) put("cgroup.subtree_control", plus);
    }
    check(put("me/cgroup.procs", "0") == 0, "go into one");
    return 1;
}

static void cgroup_teardown(void) {
    check(put("../cgroup.procs", "0") == 0, "go back to the root cgroup");
    check(rmdir(in_base("me")) == 0, "rmdir me: %s", strerror(errno));
    check(rmdir(base) == 0, "rmdir the test's cgroup: %s", strerror(errno));
    umount(mnt);
    rmdir(mnt);
}
#endif
