// name_to_handle_at(2) and open_by_handle_at(2): a file by its number.
//
// Both were EOPNOTSUPP. Written against Linux 6.18.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "test_common.h"

#if defined(__x86_64__)
#define NR_NAME 303
#define NR_OPEN 304
#elif defined(__i386__)
#define NR_NAME 341
#define NR_OPEN 342
#elif defined(__powerpc64__)
#define NR_NAME 345
#define NR_OPEN 346
#else
#define NR_NAME 264
#define NR_OPEN 265
#endif
#define FOLLOW 0x400
#define EMPTY 0x1000
#define FID 0x200
#define UNIQUE 1

struct handle { uint32_t bytes; int32_t type; unsigned char id[128]; };
static char top[] = "/tmp/file_handles.XXXXXX";

static long name_to(int dir, const char *path, struct handle *h, void *mnt, int flags) {
    h->bytes = sizeof(h->id);
    return syscall(NR_NAME, dir, path, h, mnt, flags);
}
static int open_by(int mnt, struct handle *h, int flags) {
    return (int) syscall(NR_OPEN, mnt, h, flags);
}
static int same(const struct handle *a, const struct handle *b) {
    return a->bytes == b->bytes && a->type == b->type && memcmp(a->id, b->id, a->bytes) == 0;
}
#define refused(what, call, want) do { errno = 0; long r_ = (call); \
    test_check(r_ < 0 && errno == (want), "%s: %ld %s, want %s", what, r_, strerror(errno), strerror(want)); } while (0)
static ino_t ino_of(int fd) {
    struct stat st = {0};
    fstat(fd, &st);
    return st.st_ino;
}
static ino_t ino_at(const char *path) {
    struct stat st = {0};
    lstat(path, &st);
    return st.st_ino;
}

// What is the same on every filesystem that opens its handles.
static void on(const char *where) {
    test_logf("on %s\n", where);
    test_check(chdir(where) == 0, "chdir %s", where);
    mkdir("d", 0755);
    close(open("d/x", O_CREAT | O_RDWR, 0644));
    link("d/x", "hard");
    symlink("d/x", "soft");
    int id = -1, id2 = -1;
    struct handle x, hard, soft, followed, dir, by_fd;
    test_check(name_to(AT_FDCWD, "d/x", &x, &id, 0) == 0, "%s: a file: %s", where, strerror(errno));
    test_check(x.bytes > 0 && x.bytes <= 128 && x.type > 0, "a handle: %u bytes, type %d", x.bytes, x.type);
    test_check(name_to(AT_FDCWD, "hard", &hard, &id2, 0) == 0 && same(&x, &hard) && id == id2, "its other name is the same file");
    test_check(name_to(AT_FDCWD, "soft", &soft, &id, 0) == 0 && !same(&x, &soft), "a link is its own");
    test_check(name_to(AT_FDCWD, "soft", &followed, &id, FOLLOW) == 0 && same(&x, &followed), "and is followed when asked");
    test_check(name_to(AT_FDCWD, "d", &dir, &id, 0) == 0 && !same(&x, &dir), "a directory");
    int fd = open("d/x", O_RDONLY);
    test_check(name_to(fd, "", &by_fd, &id, EMPTY) == 0 && same(&x, &by_fd), "by descriptor");
    test_check(name_to(fd, "", &by_fd, &id, EMPTY | FID) == 0 && by_fd.bytes == x.bytes, "for comparing only");
    char proc[40];
    snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
    test_check(name_to(AT_FDCWD, proc, &by_fd, &id, FOLLOW) == 0 && same(&x, &by_fd), "through /proc/self/fd");
    close(fd);
    uint64_t unique = 0;
    if (name_to(AT_FDCWD, "d/x", &by_fd, &unique, UNIQUE) == 0)
        test_check(unique > 0x7fffffff, "the mount's unique id: %llx", (unsigned long long) unique);

    int here = open(".", O_RDONLY | O_DIRECTORY);
    fd = open_by(here, &x, O_RDWR);
    test_check(fd >= 0 && ino_of(fd) == ino_at("d/x"), "opened by it: %s", strerror(errno));
    test_check(write(fd, "y", 1) == 1, "and written");
    close(fd);
    fd = open_by(AT_FDCWD, &x, O_RDONLY);
    test_check(fd >= 0 && ino_of(fd) == ino_at("d/x"), "from the working directory: %s", strerror(errno));
    close(fd);
    fd = open_by(here, &dir, O_RDONLY | O_DIRECTORY);
    test_check(fd >= 0 && ino_of(fd) == ino_at("d"), "a directory opened: %s", strerror(errno));
    close(fd);
    refused("a link opened", open_by(here, &soft, O_RDONLY), ELOOP);
    refused("a file as a directory", open_by(here, &x, O_RDONLY | O_DIRECTORY), ENOTDIR);
    rename("d/x", "moved");
    rename("d", "e");
    unlink("hard");
    fd = open_by(here, &x, O_RDONLY);
    test_check(fd >= 0 && ino_of(fd) == ino_at("moved"), "found where it went: %s", strerror(errno));
    close(fd);
    close(open("d", O_CREAT | O_RDWR, 0644));
    unlink("moved");
    refused("one that is gone", open_by(here, &x, O_RDONLY), ESTALE);
    unlink("d"), rmdir("e"), unlink("soft");
    close(here);
    chdir("/");
}

static void rules(void) {
    chdir(top);
    close(open("x", O_CREAT | O_RDWR, 0644));
    struct handle h;
    int id;
    h.bytes = 0;
    refused("no room", syscall(NR_NAME, AT_FDCWD, "x", &h, &id, 0), EOVERFLOW);
    test_check(h.bytes == 12, "what it needs: %u", h.bytes);
    h.bytes = 129;
    refused("more room than there can be", syscall(NR_NAME, AT_FDCWD, "x", &h, &id, 0), EINVAL);
    refused("no such file", name_to(AT_FDCWD, "none", &h, &id, 0), ENOENT);
    refused("an empty path", name_to(AT_FDCWD, "", &h, &id, 0), ENOENT);
    refused("a flag there is not", name_to(AT_FDCWD, "x", &h, &id, 0x100), EINVAL);
    refused("no descriptor", name_to(99, "x", &h, &id, 0), EBADF);
    refused("nowhere to put it", syscall(NR_NAME, AT_FDCWD, "x", (void *) 8, &id, 0), EFAULT);
    refused("nowhere for the mount", name_to(AT_FDCWD, "x", &h, (void *) 8, 0), EFAULT);
    refused("/proc has none", name_to(AT_FDCWD, "/proc/self/status", &h, &id, 0), EOPNOTSUPP);
    test_check(name_to(AT_FDCWD, "/proc/self/status", &h, &id, FID) == 0 && h.bytes > 0, "but one to compare: %s", strerror(errno));

    test_check(name_to(AT_FDCWD, "x", &h, &id, 0) == 0, "x");
    refused("no descriptor to open from", open_by(99, &h, O_RDONLY), EBADF);
    uint32_t bytes = h.bytes;
    h.bytes = 0;
    refused("an empty handle", open_by(AT_FDCWD, &h, O_RDONLY), EINVAL);
    h.bytes = 129;
    refused("too long a handle", open_by(AT_FDCWD, &h, O_RDONLY), EINVAL);
    h.bytes = bytes;
    refused("no handle", syscall(NR_OPEN, AT_FDCWD, (void *) 8, 0), EFAULT);

    // Through a bind, the file is on the bind.
    mkdir("b", 0755), mkdir("src", 0755);
    close(open("src/in", O_CREAT | O_RDWR, 0644));
    if (mount("src", "b", NULL, MS_BIND, NULL) == 0) {
        struct handle a, b;
        int ida, idb;
        test_check(name_to(AT_FDCWD, "src/in", &a, &ida, 0) == 0 && name_to(AT_FDCWD, "b/in", &b, &idb, 0) == 0 &&
                same(&a, &b) && ida != idb, "one file, on two mounts");
        int at = open("b", O_RDONLY | O_DIRECTORY), fd = open_by(at, &a, O_RDONLY);
        char proc[40], got[200] = "";
        snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
        ssize_t n = readlink(proc, got, sizeof(got) - 1);
        got[n > 0 ? n : 0] = '\0';
        test_check(n > 5 && strcmp(got + n - 5, "/b/in") == 0, "opened on the bind: %s", got);
        close(fd), close(at);
        umount("b");
    }
    pid_t child = fork();
    if (child == 0) {
        if (setgid(1000) != 0 || setuid(1000) != 0)
            _exit(9);
        struct handle mine;
        if (name_to(AT_FDCWD, "x", &mine, &id, 0) != 0)
            _exit(1);
        errno = 0;
        _exit(open_by(AT_FDCWD, &mine, O_RDONLY) < 0 && errno == EPERM ? 0 : 2);
    }
    int status = -1;
    waitpid(child, &status, 0);
    test_check(status == 0, "a user may ask for a handle and not open one: %x", status);
    chdir("/");
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    if (geteuid() != 0) {
        printf("file_handles: SKIP (needs root)\n");
        return 0;
    }
    if (mkdtemp(top) == NULL)
        return 1;
    chmod(top, 0755);
    char disk[] = "/var/file_handles.XXXXXX";
    if (mkdtemp(disk) != NULL) {
        struct handle h;
        int id;
        if (name_to(AT_FDCWD, disk, &h, &id, 0) == 0 || errno != EOPNOTSUPP)
            on(disk);
        rmdir(disk);
    }
    if (mount("t", top, "tmpfs", 0, NULL) != 0) {
        printf("file_handles: SKIP (cannot mount: %s)\n", strerror(errno));
        return 0;
    }
    on(top);
    rules();
    umount2(top, MNT_DETACH);
    rmdir(top);
    return finish_suite("file_handles");
}
