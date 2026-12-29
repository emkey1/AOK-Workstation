// Opening what an O_PATH descriptor holds, through its link in /proc: Linux
// opens the file, for whatever is asked now. runc reads /proc/self/setgroups,
// writes the sysctls and opens the FIFO it starts a container with this way, and
// systemd a terminal. And fsmount(2)'s own descriptor is an O_PATH one.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef SYS_fsopen
#define SYS_fsopen 430
#define SYS_fsconfig 431
#define SYS_fsmount 432
#endif

static int fails;
#define CHECK(ok, ...) do { int ok_ = (ok); if (!ok_) fails++; printf(ok_ ? "ok    " : "FAIL  "); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)

static int again(int handle, int flags) {
    char link[64];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", handle);
    int fd = open(link, flags | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}

// One file: its handle opens for `reads` and `writes` (0 or the error), and what
// is opened can be read: `bytes` of it, or a directory's.
static void look(const char *path, int reads, int writes, int bytes) {
    int handle = open(path, O_PATH | O_CLOEXEC);
    CHECK(handle >= 0, "%s: a handle", path);
    if (handle < 0)
        return;
    char c[4];
    CHECK(read(handle, c, 1) < 0 && errno == EBADF, "%s: which is not read", path);
    int fd = again(handle, O_RDONLY);
    CHECK(reads == 0 ? fd >= 0 : fd == reads, "%s: opened for reading (%d)", path, fd);
    if (fd >= 0) {
        int fl = fcntl(fd, F_GETFL);
        CHECK(!(fl & O_PATH) && (fl & O_ACCMODE) == O_RDONLY && !(fl & O_NOFOLLOW), "%s: is no handle (%#x)", path, fl);
        struct stat a, b;
        CHECK(fstat(handle, &a) == 0 && fstat(fd, &b) == 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino, "%s: the same file", path);
        if (bytes >= 0) {
            ssize_t n = read(fd, c, 1);
            CHECK(n == bytes, "%s: and read (%zd %s)", path, n, n < 0 ? strerror(errno) : "");
        }
        close(fd);
    }
    fd = again(handle, O_WRONLY);
    CHECK(writes == 0 ? fd >= 0 && (fcntl(fd, F_GETFL) & O_ACCMODE) == O_WRONLY : fd == writes, "%s: opened for writing (%d)", path, fd);
    if (fd >= 0)
        close(fd);
    fd = again(handle, O_RDONLY | O_DIRECTORY);
    struct stat st;
    fstat(handle, &st);
    CHECK(S_ISDIR(st.st_mode) ? fd >= 0 : fd == -ENOTDIR, "%s: as a directory (%d)", path, fd);
    if (fd >= 0)
        close(fd);
    close(handle);
}

int main(void) {
    look("/proc/self/status", 0, geteuid() == 0 ? 0 : -EACCES, 1);
    look("/proc/version", 0, geteuid() == 0 ? 0 : -EACCES, 1);
    look("/proc/self/comm", 0, 0, 1);
    look("/proc/self", 0, -EISDIR, -1);
    look("/proc/sys/kernel", 0, -EISDIR, -1);
    look("/proc", 0, -EISDIR, -1);
    look("/dev/zero", 0, 0, 1);
    look("/dev/null", 0, 0, 0);

    char dir[] = "/tmp/opath.XXXXXX", fifo[64];
    if (mkdtemp(dir) == NULL)
        return 1;
    snprintf(fifo, sizeof(fifo), "%s/fifo", dir);
    mkfifo(fifo, 0600);
    look(fifo, 0, -ENXIO, 0);
    // The FIFO itself: what goes in by one handle comes out of another.
    int handle = open(fifo, O_PATH), out = again(handle, O_RDONLY), in = again(handle, O_WRONLY);
    char text[8] = "";
    CHECK(in >= 0 && write(in, "start", 5) == 5 && read(out, text, sizeof(text)) == 5 && memcmp(text, "start", 5) == 0,
            "%s: carries what is written", fifo);
    close(in), close(out), close(handle);

    // What is written by way of a handle arrives.
    handle = open("/proc/self/comm", O_PATH);
    in = again(handle, O_WRONLY | O_TRUNC);
    CHECK(in >= 0 && write(in, "renamed", 7) == 7, "a /proc file is written by its handle (%d)", in);
    close(in);
    out = open("/proc/self/comm", O_RDONLY);
    CHECK(read(out, text, 7) == 7 && memcmp(text, "renamed", 7) == 0, "and says so (%.7s)", text);
    close(out), close(handle);

    // A device held for less than is wanted now.
    handle = open("/dev/null", O_RDONLY);
    in = again(handle, O_WRONLY);
    CHECK(in >= 0 && write(in, "x", 1) == 1, "one held for reading is opened for writing (%d)", in);
    close(in), close(handle);

    // The handle asks nothing of the file; the open does.
    if (geteuid() == 0) {
        chmod(dir, 0755), chmod(fifo, 0600);
        pid_t child = fork();
        if (child == 0) {
            if (setgid(1000) < 0 || setuid(1000) < 0)
                _exit(9);
            int h = open(fifo, O_PATH), p = open("/proc/sys/kernel/hostname", O_PATH);
            _exit(h < 0 || p < 0 ? 1 : again(h, O_RDONLY) != -EACCES ? 2 : again(p, O_WRONLY) != -EACCES ? 3 : again(p, O_RDONLY) < 0 ? 4 : 0);
        }
        int status;
        waitpid(child, &status, 0);
        CHECK(status == 0, "an ordinary user is asked for permission (%#x)", status);

        // But not for what the file is in, which the link does not pass: runc's
        // container starts as its own user by a FIFO in a directory of root's.
        chmod(dir, 0700), chmod(fifo, 0622);
        int held = open(fifo, O_PATH), read_end = open(fifo, O_RDONLY | O_NONBLOCK);
        child = fork();
        if (child == 0) {
            if (setgid(1000) < 0 || setuid(1000) < 0)
                _exit(9);
            char link[64], text[128] = "";
            snprintf(link, sizeof(link), "/proc/self/fd/%d", held);
            _exit(open(fifo, O_WRONLY | O_NONBLOCK) >= 0 || errno != EACCES ? 1 : again(held, O_WRONLY) < 0 ? 2 :
                    again(held, O_RDONLY) != -EACCES ? 3 :
                    readlink(link, text, sizeof(text) - 1) < 0 || strcmp(text, fifo) != 0 ? 4 : 0);
        }
        waitpid(child, &status, 0);
        CHECK(status == 0, "and not for the directories above it (%#x)", status);
        close(held), close(read_end);

        int context = syscall(SYS_fsopen, "proc", 1), made = -1;
        if (context >= 0 && syscall(SYS_fsconfig, context, 6, NULL, NULL, 0) == 0)
            made = syscall(SYS_fsmount, context, 1, 0);
        if (made < 0) {
            printf("      no fsmount here (%s)\n", strerror(errno));
        } else {
            CHECK(fcntl(made, F_GETFL) == O_PATH, "fsmount's descriptor is a handle (%#x)", fcntl(made, F_GETFL));
            CHECK(fcntl(made, F_GETFD) == FD_CLOEXEC || fcntl(made, F_GETFD) == 0, "with flags of its own");
            handle = openat(made, "self/setgroups", O_PATH | O_NOFOLLOW);
            out = again(handle, O_RDONLY);
            CHECK(out >= 0 && read(out, text, 5) == 5 && (!memcmp(text, "allow", 5) || !memcmp(text, "deny\n", 5)),
                    "a file of a mount in no tree, by its handle (%d)", out);
            handle = openat(made, "sys/kernel/hostname", O_PATH | O_NOFOLLOW);
            out = again(handle, O_WRONLY);
            CHECK(out >= 0, "and one of its settings, for writing (%d)", out);
        }
    }
    unlink(fifo), rmdir(dir);
    printf("opath_reopen: %s\n", fails ? "FAIL" : "PASS");
    return fails != 0;
}
