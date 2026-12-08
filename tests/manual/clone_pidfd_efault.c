// clone_pidfd_efault.c -- clone(CLONE_PIDFD) with nowhere to put the
// descriptor. Linux fails the call with EFAULT and leaves nothing behind: no
// child, no descriptor. The caller must get an answer, promptly. Measured on
// Linux 6.12.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

#ifndef CLONE_PIDFD
#define CLONE_PIDFD 0x00001000
#endif

static void bad(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    printf("FAIL ");
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    failures_total++;
}

static int open_fds(void) {
    int n = 0;
    DIR *d = opendir("/proc/self/fd");
    if (d == NULL)
        return -1;
    while (readdir(d) != NULL)
        n++;
    closedir(d);
    return n;
}

// fork-style clone (no new stack); the pidfd pointer is the third argument
// on every architecture
static long clone_pidfd(void *where) {
    long r = syscall(SYS_clone, (unsigned long) (CLONE_PIDFD | SIGCHLD), 0UL, where, 0UL, 0UL);
    if (r == 0)
        _exit(0); // a child, where one was made
    return r;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(30)); // the failure this guards against is a hang

    // the ordinary case first
    int pidfd = -1;
    long pid = clone_pidfd(&pidfd);
    if (pid <= 0 || pidfd < 0) {
        bad("clone(CLONE_PIDFD): returned %ld errno %d pidfd %d", pid, errno, pidfd);
    } else {
        int st = 0;
        if (waitpid((pid_t) pid, &st, 0) != pid || !WIFEXITED(st))
            bad("waiting for the ordinary child: %s", strerror(errno));
        close(pidfd);
    }

    // A read-only page, and beside it a page that is certainly not mapped:
    // the second of two, unmapped again. (This was "16 pages past the
    // mapping", which on an M4 iPad's Devuan root was somebody's writable
    // memory: the clone succeeded, as it should have, and the test failed.)
    char *ro = mmap(NULL, 2 * 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ro == MAP_FAILED || munmap(ro + 4096, 4096) < 0) {
        bad("mmap: %s", strerror(errno));
        return finish_suite("clone_pidfd_efault");
    }
    int before = open_fds();
    for (int i = 0; i < 3; i++) {
        errno = 0;
        pid = clone_pidfd(i == 0 ? (void *) ro : i == 1 ? (void *) 8 : (void *) (ro + 4096));
        if (pid != -1 || errno != EFAULT) {
            bad("clone(CLONE_PIDFD) with an unwritable pointer (%d): returned %ld errno %d, want EFAULT", i, pid, errno);
            if (pid > 0)
                waitpid((pid_t) pid, NULL, 0);
        }
    }
    errno = 0;
    if (waitpid(-1, NULL, WNOHANG) != -1 || errno != ECHILD)
        bad("a child exists after the failed clones (errno %d)", errno);
    int after = open_fds();
    if (after != before)
        bad("descriptors open: %d before the failed clones, %d after", before, after);
    return finish_suite("clone_pidfd_efault");
}
