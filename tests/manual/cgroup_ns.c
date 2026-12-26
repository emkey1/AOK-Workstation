// cgroup namespaces (CLONE_NEWCGROUP), /proc/<pid>/ns/cgroup, relative
// /proc/<pid>/cgroup, cgroup2 mount view, child inheritance, and clone3's
// CLONE_INTO_CGROUP. Measured against Linux 6.12 semantics.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CLONE_INTO_CGROUP
#define CLONE_INTO_CGROUP (1ULL << 58)
#endif
struct clone_args_local {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls, set_tid, set_tid_size, cgroup;
};

static int failures;
#define check(cond, fmt, ...) do { \
    if (!(cond)) { failures++; fprintf(stderr, "FAIL: " fmt "\n", ##__VA_ARGS__); } \
} while (0)

static char *slurp(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    static char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n < 0) return NULL;
    buf[n] = '\0';
    return buf;
}

static char *link_target(const char *path) {
    static char buf[256];
    ssize_t n = readlink(path, buf, sizeof(buf) - 1);
    if (n < 0) return NULL;
    buf[n] = '\0';
    return buf;
}

static void write_str(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) { perror(path); exit(1); }
    if (write(fd, s, strlen(s)) < 0) { perror("write"); exit(1); }
    close(fd);
}

static int clone_into(int cgroupfd, int (*fn)(void *)) {
    static char stack[65536];
    struct clone_args_local args = {
        .flags = CLONE_INTO_CGROUP,
        .exit_signal = SIGCHLD,
        .stack = (uint64_t) (stack + sizeof(stack)),
        .cgroup = (uint64_t) cgroupfd,
    };
    long ret = syscall(SYS_clone3, &args, sizeof(args));
    if (ret < 0) return -1;
    if (ret == 0) _exit(fn(NULL));
    return (int) ret;
}

int main(void) {
    if (geteuid() != 0) { printf("cgroup_ns: SKIP (needs root)\n"); return 0; }
    char mnt[128], cg[256], procs[256], ctl[256];
    snprintf(mnt, sizeof(mnt), "/tmp/cgns.%d", getpid());
    if (mkdir(mnt, 0755) < 0 || mount("cgroup2", mnt, "cgroup2", 0, NULL) < 0) {
        printf("cgroup_ns: SKIP (cannot mount cgroup2: %s)\n", strerror(errno));
        return 0;
    }
    snprintf(cg, sizeof(cg), "%s/inner", mnt);
    check(mkdir(cg, 0755) == 0, "create cgroup inner");
    snprintf(ctl, sizeof(ctl), "%s/cgroup.subtree_control", mnt);
    write_str(ctl, "+pids");
    snprintf(ctl, sizeof(ctl), "%s/cgroup.subtree_control", cg);
    write_str(ctl, "+pids");
    snprintf(procs, sizeof(procs), "%s/cgroup.procs", cg);
    write_str(procs, "0"); // move self into inner
    char *before = slurp("/proc/self/cgroup");
    check(before != NULL && strstr(before, "0::/inner\n") != NULL,
            "before unshare, cgroup path is nested: %s", before ? before : "NULL");
    check(access("/proc/self/ns/cgroup", F_OK) == 0, "/proc/self/ns/cgroup exists");
    char nsbefore[256] = "";
    { char *p = link_target("/proc/self/ns/cgroup"); if (p != NULL) snprintf(nsbefore, sizeof(nsbefore), "%s", p); }

    // clone3(CLONE_INTO_CGROUP) from the initial cgroup namespace.
    snprintf(procs, sizeof(procs), "%s/cgroup.procs", mnt);
    write_str(procs, "0");
    int cfd = open(cg, O_RDONLY | O_DIRECTORY);
    check(cfd >= 0, "open cgroupfd for inner");
    if (cfd >= 0) {
        pid_t child = clone_into(cfd, NULL);
        check(child > 0, "clone3(CLONE_INTO_CGROUP) succeeded: %s", strerror(errno));
        if (child > 0) {
            char path[128], line[256] = "";
            snprintf(path, sizeof(path), "/proc/%d/cgroup", child);
            char *p = slurp(path);
            if (p != NULL) snprintf(line, sizeof(line), "%s", p);
            check(strstr(line, "/inner\n") != NULL, "child is in inner: %s", line);
            kill(child, SIGKILL);
            waitpid(child, NULL, 0);
        }
        struct clone_args_local bad = {.flags = CLONE_INTO_CGROUP, .cgroup = 99999};
        check(syscall(SYS_clone3, &bad, sizeof(bad)) < 0 && errno == EBADF,
                "bad cgroupfd -> EBADF");
        close(cfd);
    }

    // Now unshare a cgroup namespace in a child, so the parent stays in the
    // initial namespace for the rest of the test.
    write_str(procs, "0"); // parent back to root
    snprintf(procs, sizeof(procs), "%s/cgroup.procs", cg);
    write_str(procs, "0"); // self into inner
    int pfd[2], ready[2];
    if (pipe(pfd) < 0 || pipe(ready) < 0) { perror("pipe"); return 1; }
    pid_t ns_child = fork();
    if (ns_child == 0) {
        close(pfd[1]);
        close(ready[0]);
        if (unshare(CLONE_NEWCGROUP) < 0) {
            failures++;
            fprintf(stderr, "FAIL: unshare(CLONE_NEWCGROUP): %s\n", strerror(errno));
            _exit(0);
        }
        char nsafter[256] = "";
        { char *p = link_target("/proc/self/ns/cgroup"); if (p != NULL) snprintf(nsafter, sizeof(nsafter), "%s", p); }
        check(strcmp(nsafter, nsbefore) != 0, "ns/cgroup inode changed: %s -> %s", nsbefore, nsafter);
        char *after = slurp("/proc/self/cgroup");
        check(after != NULL && strstr(after, "0::/\n") != NULL,
                "/proc/self/cgroup is now relative to namespace root: %s", after ? after : "NULL");
        char mnt2[128];
        snprintf(mnt2, sizeof(mnt2), "/tmp/cgns2.%d", getpid());
        check(mkdir(mnt2, 0755) == 0 && mount("cgroup2", mnt2, "cgroup2", 0, NULL) == 0,
                "mount cgroup2 inside cgroup namespace");
        char file[256];
        snprintf(file, sizeof(file), "%s/pids.max", mnt2);
        check(access(file, F_OK) == 0, "namespace root has pids.max");
        snprintf(file, sizeof(file), "%s/inner", mnt2);
        check(access(file, F_OK) < 0, "parent cgroup is not visible in namespace");
        int nsfd = open("/proc/self/ns/cgroup", O_RDONLY);
        check(nsfd >= 0, "open cgroup namespace fd");
        pid_t grand = fork();
        if (grand == 0) {
            if (nsfd >= 0 && setns(nsfd, CLONE_NEWCGROUP) == 0) {
                char *p = slurp("/proc/self/cgroup");
                _exit(p != NULL && strstr(p, "0::/\n") != NULL ? 0 : 1);
            }
            _exit(1);
        }
        if (nsfd >= 0) close(nsfd);
        int status = 0;
        waitpid(grand, &status, 0);
        check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "child inherits cgroup namespace");
        umount(mnt2);
        rmdir(mnt2);
        char go = 1;
        (void) write(ready[1], &go, 1); // tell parent the namespace is ready
        close(ready[1]);
        // Stay alive until the parent has joined this namespace via setns.
        char sync;
        (void) read(pfd[0], &sync, 1);
        exit(failures != 0);
    }
    close(pfd[0]);
    close(ready[1]);
    char ready_byte;
    (void) read(ready[0], &ready_byte, 1);
    close(ready[0]);
    // setns() from the initial namespace into ns_child's cgroup namespace.
    char nspath[128];
    snprintf(nspath, sizeof(nspath), "/proc/%d/ns/cgroup", ns_child);
    int nsfd = open(nspath, O_RDONLY);
    check(nsfd >= 0, "open ns_child's cgroup namespace fd");
    pid_t joiner = fork();
    if (joiner == 0) {
        if (nsfd >= 0 && setns(nsfd, CLONE_NEWCGROUP) == 0) {
            char *p = slurp("/proc/self/cgroup");
            _exit(p != NULL && strstr(p, "0::/\n") != NULL ? 0 : 1);
        }
        _exit(1);
    }
    if (nsfd >= 0) close(nsfd);
    int jstatus = 0;
    waitpid(joiner, &jstatus, 0);
    check(WIFEXITED(jstatus) && WEXITSTATUS(jstatus) == 0, "setns(CLONE_NEWCGROUP) joins the namespace");
    char go = 1;
    (void) write(pfd[1], &go, 1);
    close(pfd[1]);
    int status = 0;
    waitpid(ns_child, &status, 0);
    check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "cgroup namespace child checks passed");

    snprintf(procs, sizeof(procs), "%s/cgroup.procs", mnt);
    write_str(procs, "0");
    umount(mnt);
    rmdir(cg);
    rmdir(mnt);
    printf(failures ? "cgroup_ns: FAIL failures=%d\n" : "cgroup_ns: all checks passed\n", failures);
    return failures != 0;
}
