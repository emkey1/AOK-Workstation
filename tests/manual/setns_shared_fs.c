// setns_shared_fs.c -- joining a mount namespace moves the caller's root and
// working directory into it, and those are one record that clone(CLONE_FS)
// shares between processes. setns(fd, CLONE_NEWNS) refuses a caller whose
// record is shared (EINVAL): the other holder would be left in its own mount
// namespace with a root in someone else's. Asking for a second kind of
// namespace in the same call must not be a way round that. It was on Linux
// until the fix for CVE-2026-99844 -- 6.12.107 still joins, and moves the
// shared record -- so the combined form's EINVAL below is the fixed
// behaviour, not what that kernel measures; the rest is as measured.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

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

static int write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    int ok = write(fd, text, strlen(text)) == (ssize_t) strlen(text);
    close(fd);
    return ok ? 0 : -1;
}

static int sharer(void *arg) {
    (void) arg;
    pause();
    return 0;
}

static int in_ns(void) {
    unsigned uid = getuid(), gid = getgid();
    char map[64];
    if (unshare(CLONE_NEWUSER) < 0) {
        printf("SKIP unshare(CLONE_NEWUSER): %s\n", strerror(errno));
        return 77;
    }
    write_file("/proc/self/setgroups", "deny");
    snprintf(map, sizeof(map), "0 %u 1", uid);
    write_file("/proc/self/uid_map", map);
    snprintf(map, sizeof(map), "0 %u 1", gid);
    write_file("/proc/self/gid_map", map);

    // a process in a mount and a UTS namespace of its own, to join
    int ready[2];
    if (pipe(ready) < 0)
        return 1;
    pid_t target = fork();
    if (target == 0) {
        char c = unshare(CLONE_NEWNS | CLONE_NEWUTS) == 0 ? 'y' : 'n';
        (void) !write(ready[1], &c, 1);
        pause();
        _exit(0);
    }
    char c = 0;
    if (read(ready[0], &c, 1) != 1 || c != 'y') {
        CBAD("the target could not make its namespaces");
        kill(target, SIGKILL);
        return 1;
    }
    int pidfd = syscall(SYS_pidfd_open, target, 0);
    if (pidfd < 0) {
        printf("SKIP pidfd_open: %s\n", strerror(errno));
        kill(target, SIGKILL);
        return 77;
    }

    // someone to share the root and working directory with
    static char stack[65536];
    pid_t other = clone(sharer, stack + sizeof(stack), CLONE_FS | SIGCHLD, NULL);
    if (other < 0) {
        CBAD("clone(CLONE_FS): %s", strerror(errno));
        kill(target, SIGKILL);
        return 1;
    }
    char before[64] = "", after[64] = "";
    ssize_t n = readlink("/proc/self/ns/mnt", before, sizeof(before) - 1);
    (void) n;

    errno = 0;
    int r = setns(pidfd, CLONE_NEWNS);
    test_logf("shared, CLONE_NEWNS alone: %d errno %d\n", r, errno);
    if (r != -1 || errno != EINVAL)
        CBAD("setns(CLONE_NEWNS) with a shared fs record: %d errno %d, want -1 EINVAL", r, errno);
    errno = 0;
    r = setns(pidfd, CLONE_NEWNS | CLONE_NEWUTS);
    test_logf("shared, CLONE_NEWNS|CLONE_NEWUTS: %d errno %d\n", r, errno);
    if (r != -1 || errno != EINVAL)
        CBAD("setns(CLONE_NEWNS|CLONE_NEWUTS) with a shared fs record: %d errno %d, want -1 EINVAL", r, errno);
    n = readlink("/proc/self/ns/mnt", after, sizeof(after) - 1);
    if (strcmp(before, after) != 0)
        CBAD("the refused call moved the caller from %s to %s", before, after);
    // a kind that has nothing to do with the record is not refused for it
    errno = 0;
    r = setns(pidfd, CLONE_NEWUTS);
    if (r != 0)
        CBAD("setns(CLONE_NEWUTS) with a shared fs record: errno %d, want 0", errno);

    // and alone again, both go through
    kill(other, SIGKILL);
    int st;
    waitpid(other, &st, 0);
    errno = 0;
    r = setns(pidfd, CLONE_NEWNS | CLONE_NEWUTS);
    test_logf("unshared, CLONE_NEWNS|CLONE_NEWUTS: %d errno %d\n", r, errno);
    if (r != 0)
        CBAD("setns(CLONE_NEWNS|CLONE_NEWUTS) with the record its own: errno %d, want 0", errno);
    kill(target, SIGKILL);
    waitpid(target, &st, 0);
    return fails ? 1 : 0;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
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
        test_logf("skipped\n");
    else if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        bad("child status %#x", st);
    return finish_suite("setns_shared_fs");
}
