// When a file was made, which statx(2) says to who asks for it: of a file, a
// directory, a symlink, a FIFO and a memfd, and not of what no filesystem keeps (a
// pipe, /proc). Writing, renaming, linking and setting the mode leave it, and so do
// times set forwards.
//
// Not asked: times set to before it. Linux's filesystems leave it alone then, and a
// tmpfs of AOK's does; on iOS's own, which hold AOK's root, it moves back with them.
//
// AOK gave none until 2027-01-01, and stat(1) showed "Birth: -".
//
// Measured on Linux 6.18.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

#ifndef STATX_BTIME
#define STATX_BTIME 0x800
#endif
static int failures;
#define FAIL(...) (failures++, printf("FAIL " __VA_ARGS__), printf("\n"))

// The buffer's own shape, for a libc without it.
struct stx {
    unsigned mask, blksize;
    unsigned long long attributes;
    unsigned nlink, uid, gid;
    unsigned short mode, pad;
    unsigned long long ino, size, blocks, attributes_mask;
    struct { long long sec; unsigned nsec; int pad; } atime, btime, ctime, mtime;
    unsigned long long rest[16];
};

static double born(int at, const char *path, int flags, const char *what) {
    struct stx s;
    memset(&s, 0, sizeof(s));
    if (syscall(SYS_statx, at, path, flags, 0x7ff | STATX_BTIME, &s) != 0) {
        FAIL("statx of %s: %s", what, strerror(errno));
        return -1;
    }
    return s.mask & STATX_BTIME ? s.btime.sec + s.btime.nsec / 1e9 : -1;
}
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static void fresh(double when, double since, const char *what) {
    if (when < since - 2 || when > now() + 2)
        FAIL("%s was made at %.3f, not at about %.3f", what, when, since);
}
static void same(double when, double was, const char *what) {
    if (when != was)
        FAIL("%s moved it from %.9f to %.9f", what, was, when);
}

static void in(const char *dir) {
    char path[200], other[220], what[260];
    double start = now();
    snprintf(path, sizeof(path), "%s/birth.%d", dir, (int) getpid());
    snprintf(other, sizeof(other), "%s.2", path);
    unlink(path);
    unlink(other);
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        FAIL("%s: %s", path, strerror(errno));
        return;
    }
    double was = born(AT_FDCWD, path, 0, path);
    fresh(was, start, path);
    same(born(fd, "", AT_EMPTY_PATH, path), was, "asking the open file");

    // Only when it is asked for.
    struct stx s;
    memset(&s, 0, sizeof(s));
    syscall(SYS_statx, AT_FDCWD, path, 0, 0x7ff, &s);
    if ((s.mask & STATX_BTIME) || s.btime.sec != 0)
        FAIL("%s: a birth time unasked", path);

    struct timespec nap = {0, 30000000}, ahead[2] = {{now() + 100, 0}, {now() + 100, 0}};
    nanosleep(&nap, NULL);
    if (write(fd, "x", 1) != 1)
        FAIL("write: %s", strerror(errno));
    same(born(AT_FDCWD, path, 0, path), was, "a write");
    fchmod(fd, 0644);
    same(born(AT_FDCWD, path, 0, path), was, "chmod");
    futimens(fd, ahead);
    same(born(AT_FDCWD, path, 0, path), was, "later times");
    if (link(path, other) == 0) {
        same(born(AT_FDCWD, other, 0, other), was, "link");
        unlink(other);
    }
    rename(path, other);
    same(born(AT_FDCWD, other, 0, other), was, "rename");
    close(fd);
    unlink(other);

    snprintf(what, sizeof(what), "a directory in %s", dir);
    if (mkdir(path, 0700) == 0)
        fresh(born(AT_FDCWD, path, 0, what), start, what);
    rmdir(path);
    snprintf(what, sizeof(what), "a symlink in %s", dir);
    if (symlink("nowhere", path) == 0)
        fresh(born(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, what), start, what);
    unlink(path);
    snprintf(what, sizeof(what), "a FIFO in %s", dir);
    if (mkfifo(path, 0600) == 0)
        fresh(born(AT_FDCWD, path, 0, what), start, what);
    unlink(path);
}

int main(void) {
    in("/tmp");
    struct statfs fs;
    if (statfs("/dev/shm", &fs) == 0 && fs.f_type == 0x01021994 && access("/dev/shm", W_OK) == 0) {
        in("/dev/shm");
        // A tmpfs leaves it where it is whatever the times are set to.
        char path[100];
        snprintf(path, sizeof(path), "/dev/shm/birth.%d", (int) getpid());
        int fd = open(path, O_RDWR | O_CREAT, 0600);
        double was = born(AT_FDCWD, path, 0, path);
        struct timespec old[2] = {{5, 0}, {5, 0}};
        futimens(fd, old);
        struct stat st;
        if (fd < 0 || fstat(fd, &st) != 0 || st.st_mtime != 5)
            FAIL("%s: its times were not set", path);
        same(born(AT_FDCWD, path, 0, path), was, "times of long ago, in /dev/shm,");
        close(fd);
        unlink(path);
    }
    // AOK's native programs ask the same kernel, by a stat(2) of the host's shape.
    if (access("/AOK/native/smallclue", X_OK) == 0) {
        char path[60], command[200], line[300] = "";
        snprintf(path, sizeof(path), "/tmp/birth.%d.native", (int) getpid());
        close(open(path, O_RDWR | O_CREAT, 0600));
        snprintf(command, sizeof(command), "/AOK/native/smallclue ls -l --time=birth --time-style=+=%%s %s", path);
        FILE *ls = popen(command, "r");
        char *at = ls != NULL && fgets(line, sizeof(line), ls) != NULL ? strchr(line, '=') : NULL;
        if (at == NULL || atoll(at + 1) != (long long) born(AT_FDCWD, path, 0, path))
            FAIL("native ls --time=birth: %s", line);
        if (ls != NULL)
            pclose(ls);
        unlink(path);
    }
    int p[2], fd = open("/proc/version", O_RDONLY);
    if (pipe(p) != 0 || born(p[0], "", AT_EMPTY_PATH, "a pipe") != -1)
        FAIL("a pipe has a birth time");
    if (fd < 0 || born(fd, "", AT_EMPTY_PATH, "/proc/version") != -1)
        FAIL("/proc/version has a birth time");
#ifdef SYS_memfd_create
    double start = now();
    fd = (int) syscall(SYS_memfd_create, "birth", 0);
    if (fd >= 0)
        fresh(born(fd, "", AT_EMPTY_PATH, "a memfd"), start, "a memfd");
#endif
    printf(failures ? "file_birth_time: %d failures\n" : "file_birth_time: PASS\n", failures);
    return failures != 0;
}
