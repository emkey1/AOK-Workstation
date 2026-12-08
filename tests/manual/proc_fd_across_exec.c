// proc_fd_across_exec.c -- a /proc/<pid> file that describes a process's
// memory belongs to the program image it was opened on. Linux ties maps,
// smaps, environ and auxv to the address space the process had at the open
// (proc_mem_open), which is also where the permission to look was decided:
// once the process execs, a descriptor opened before reads as empty, and the
// new image is shown only to a fresh open, which is asked again. The files
// that describe the process rather than its memory -- stat, status, cmdline
// -- follow it across the exec. Measured on Linux 6.12.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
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

static const char *const bound[] = {"maps", "smaps", "environ", "auxv"};
static const char *const follows[] = {"stat", "status", "cmdline"};
#define NBOUND 4
#define NFOLLOWS 3

static long read_from_start(int fd, char *buf, size_t size) {
    if (lseek(fd, 0, SEEK_SET) < 0)
        return -2;
    return read(fd, buf, size);
}

// For root, which can make one: the same with a set-user-ID image. What was
// opened on the process while it was the reader's own to inspect must not go
// on describing the set-id program it has become -- its I/O counters are
// asked for again at each read (EACCES), its memory files read empty, and a
// fresh open is refused. Runs as uid 1000, in a child. 0, or a count of what
// went wrong.
static int setid_case(const char *copy) {
    int fails = 0;
#define CBAD(...) do { printf("FAIL "); printf(__VA_ARGS__); printf("\n"); fails++; } while (0)
    int to_child[2], to_parent[2];
    if (pipe(to_child) < 0 || pipe(to_parent) < 0)
        return 1;
    pid_t pid = fork();
    if (pid == 0) {
        char c, a[16], b[16];
        close(to_child[1]);
        close(to_parent[0]);
        if (read(to_child[0], &c, 1) != 1)
            _exit(3);
        snprintf(a, sizeof(a), "%d", to_parent[1]);
        snprintf(b, sizeof(b), "%d", to_child[0]);
        execl(copy, "second-image-of-the-test", "--second-image", a, b, (char *) NULL);
        _exit(4);
    }
    close(to_child[0]);
    close(to_parent[1]);
    static char buf[65536];
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/io", (int) pid);
    int io = open(path, O_RDONLY);
    snprintf(path, sizeof(path), "/proc/%d/maps", (int) pid);
    int maps = open(path, O_RDONLY);
    if (io < 0 || maps < 0 || read_from_start(io, buf, sizeof(buf)) <= 0 ||
            read_from_start(maps, buf, sizeof(buf)) <= 0)
        CBAD("set-id case: io and maps of the caller's own child before its exec: errno %d", errno);
    char c = 'g';
    if (write(to_child[1], &c, 1) != 1 || read(to_parent[0], &c, 1) != 1) {
        CBAD("set-id case: the child did not reach its second image");
    } else {
        errno = 0;
        long n = read_from_start(io, buf, sizeof(buf));
        test_logf("set-id exec: io      %ld errno %d\n", n, errno);
        if (n != -1 || errno != EACCES)
            CBAD("io opened before a set-id exec reads %ld errno %d after it, want -1 EACCES", n, errno);
        errno = 0;
        n = read_from_start(maps, buf, sizeof(buf));
        test_logf("set-id exec: maps    %ld errno %d\n", n, errno);
        if (n > 0)
            CBAD("maps opened before a set-id exec reads %ld bytes after it", n);
        errno = 0;
        int fd = open(path, O_RDONLY);
        test_logf("set-id exec: reopen  %d errno %d\n", fd, errno);
        if (fd >= 0 || errno != EACCES)
            CBAD("maps of a set-id program opens for another user: %d errno %d, want -1 EACCES", fd, errno);
    }
    close(to_child[1]);
    int st;
    waitpid(pid, &st, 0);
    return fails;
}

// A set-user-ID root copy of this program somewhere uid 1000 can run it.
static int make_setid_copy(char *copy) {
    strcpy(copy, "/tmp/proc_fd_across_exec.XXXXXX");
    int out = mkstemp(copy);
    int in = open("/proc/self/exe", O_RDONLY);
    if (out < 0 || in < 0)
        return -1;
    static char buf[65536];
    ssize_t n;
    while ((n = read(in, buf, sizeof(buf))) > 0)
        if (write(out, buf, n) != n)
            return -1;
    close(in);
    if (n < 0 || fchown(out, 0, 0) < 0 || fchmod(out, 04755) < 0)
        return -1;
    close(out);
    return 0;
}

int main(int argc, char **argv) {
    // the child's second image: say so, and wait to be told to go
    if (argc == 4 && strcmp(argv[1], "--second-image") == 0) {
        int out = atoi(argv[2]), in = atoi(argv[3]);
        char c = 'x';
        if (write(out, &c, 1) != 1)
            return 2;
        (void) !read(in, &c, 1);
        return 0;
    }
    test_init(argc, argv);
    int to_child[2], to_parent[2];
    if (pipe(to_child) < 0 || pipe(to_parent) < 0) {
        bad("pipe: %s", strerror(errno));
        return finish_suite("proc_fd_across_exec");
    }
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        char c, a[16], b[16];
        close(to_child[1]);
        close(to_parent[0]);
        if (read(to_child[0], &c, 1) != 1)
            _exit(3);
        snprintf(a, sizeof(a), "%d", to_parent[1]);
        snprintf(b, sizeof(b), "%d", to_child[0]);
        execl("/proc/self/exe", "second-image-of-the-test", "--second-image", a, b, (char *) NULL);
        _exit(4);
    }
    close(to_child[0]);
    close(to_parent[1]);
    static char buf[65536], auxv_was[4096];
    long auxv_len = -1;
    int bfd[NBOUND], ffd[NFOLLOWS];
    char path[64];
    for (int i = 0; i < NBOUND; i++) {
        snprintf(path, sizeof(path), "/proc/%d/%s", (int) pid, bound[i]);
        bfd[i] = open(path, O_RDONLY);
        long n = bfd[i] < 0 ? -1 : read_from_start(bfd[i], buf, sizeof(buf));
        test_logf("before exec: %-8s %ld\n", bound[i], n);
        if (strcmp(bound[i], "auxv") == 0 && n > 0 && n <= (long) sizeof(auxv_was)) {
            memcpy(auxv_was, buf, n);
            auxv_len = n;
        }
        if (n <= 0)
            bad("%s before the exec: read %ld errno %d", bound[i], n, errno);
    }
    for (int i = 0; i < NFOLLOWS; i++) {
        snprintf(path, sizeof(path), "/proc/%d/%s", (int) pid, follows[i]);
        ffd[i] = open(path, O_RDONLY);
        long n = ffd[i] < 0 ? -1 : read_from_start(ffd[i], buf, sizeof(buf));
        if (n <= 0)
            bad("%s before the exec: read %ld errno %d", follows[i], n, errno);
    }

    // let it exec, and wait for the new image to say it is running
    char c = 'g';
    if (write(to_child[1], &c, 1) != 1 || read(to_parent[0], &c, 1) != 1) {
        bad("the child did not reach its second image");
    } else {
        for (int i = 0; i < NBOUND; i++) {
            errno = 0;
            long n = read_from_start(bfd[i], buf, sizeof(buf));
            test_logf("after exec:  %-8s %ld errno %d\n", bound[i], n, errno);
            // auxv is the one Linux can still answer, from the copy the old
            // image left: the old bytes or nothing, never the new image's.
            if (n != 0 && !(strcmp(bound[i], "auxv") == 0 && n == auxv_len && memcmp(buf, auxv_was, n) == 0))
                bad("%s opened before the exec reads %ld (errno %d) after it, want 0", bound[i], n, errno);
            // a fresh open is of the new image
            snprintf(path, sizeof(path), "/proc/%d/%s", (int) pid, bound[i]);
            int fd = open(path, O_RDONLY);
            n = fd < 0 ? -1 : read(fd, buf, sizeof(buf));
            if (n <= 0)
                bad("%s opened after the exec: read %ld errno %d", bound[i], n, errno);
            if (fd >= 0)
                close(fd);
        }
        for (int i = 0; i < NFOLLOWS; i++) {
            long n = read_from_start(ffd[i], buf, sizeof(buf) - 1);
            test_logf("after exec:  %-8s %ld\n", follows[i], n);
            if (n <= 0) {
                bad("%s opened before the exec reads %ld (errno %d) after it", follows[i], n, errno);
                continue;
            }
            buf[n] = '\0';
            if (strcmp(follows[i], "cmdline") == 0 && strcmp(buf, "second-image-of-the-test") != 0)
                bad("cmdline after the exec starts \"%s\"", buf);
        }
    }
    close(to_child[1]);
    int st;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        bad("child status %#x", st);
    // and once it is gone
    for (int i = 0; i < NFOLLOWS; i++) {
        errno = 0;
        long n = read_from_start(ffd[i], buf, sizeof(buf));
        test_logf("after reap:  %-8s %ld errno %d\n", follows[i], n, errno);
        if (n != -1 || errno != ESRCH)
            bad("%s of a reaped process reads %ld errno %d, want -1 ESRCH", follows[i], n, errno);
    }
    if (geteuid() == 0) {
        char copy[64];
        if (make_setid_copy(copy) < 0) {
            bad("making a set-user-ID copy: %s", strerror(errno));
        } else {
            fflush(stdout);
            pid_t reader = fork();
            if (reader == 0) {
                // (dumpable again: giving up root made this process one its
                // new user may not inspect, and its children with it)
                if (setgroups(0, NULL) < 0 || setgid(1000) < 0 || setuid(1000) < 0 ||
                        prctl(PR_SET_DUMPABLE, 1) < 0)
                    _exit(99);
                int f = setid_case(copy);
                fflush(stdout);
                _exit(f ? 1 : 0);
            }
            if (reader < 0 || waitpid(reader, &st, 0) != reader || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
                bad("set-id case: status %#x", st);
            unlink(copy);
        }
    } else {
        test_logf("not root: the set-id case is not run\n");
    }
    return finish_suite("proc_fd_across_exec");
}
