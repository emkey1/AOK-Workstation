// A file's flags, as lsattr and chattr use them: file_getattr and file_setattr
// (468, 469), and the ioctls FS_IOC_GETFLAGS, SETFLAGS, FSGETXATTR, FSSETXATTR.
//
// AOK answered ENOSYS and ENOTTY. It keeps no flags: every file has none, taking
// them all away works, and giving a file one is refused (EOPNOTSUPP, what a
// Linux filesystem without that flag says) rather than taken and not enforced.
// tmpfs does have a few, so that part is skipped where they work; the rest is
// what Linux 6.18 gave on tmpfs (this passes there).
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include "test_common.h"

#define EMPTY 0x1000
#define NOFOLLOW 0x100
#define GETFLAGS _IOR('f', 1, long)
#define SETFLAGS _IOW('f', 2, long)
#define NODUMP 0x40

struct attr {
    uint64_t xflags;
    uint32_t extsize, nextents, projid, cowextsize;
};
struct fsxattr_ {
    uint32_t xflags, extsize, nextents, projid, cowextsize;
    char pad[8];
};
#define FSGETXATTR_ _IOR('X', 31, struct fsxattr_)
#define FSSETXATTR_ _IOW('X', 32, struct fsxattr_)

static long get(int dir, const char *path, void *a, unsigned long size, unsigned at) {
    return syscall(468, dir, path, a, size, at);
}
static long set(int dir, const char *path, const void *a, unsigned long size, unsigned at) {
    return syscall(469, dir, path, a, size, at);
}
static void ok(const char *what, long got) {
    test_check(got == 0, "%s: %ld (%s)", what, got, got < 0 ? strerror(errno) : "");
}
#define no test_check_errno

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(30));
    char top[] = "/tmp/fflagsXXXXXX";
    if (mkdtemp(top) == NULL) {
        perror("mkdtemp");
        return 2;
    }
    int root = geteuid() == 0, mounted = root && mount("fflags", top, "tmpfs", 0, NULL) == 0;
    if (chdir(top) < 0)
        return 2;
    chmod(".", 0755);
    int f = open("f", O_CREAT | O_RDWR, 0644), path = open("f", O_PATH);
    test_check(symlink("f", "l") == 0 && mkdir("d", 0755) == 0 && mkfifo("ff", 0644) == 0, "set up");

    struct attr a;
    char big[64];
    memset(&a, 0x55, sizeof(a));
    ok("getattr of a file", get(AT_FDCWD, "f", &a, sizeof(a), 0));
    test_check(a.xflags == 0 && a.extsize == 0 && a.nextents == 0 && a.projid == 0 && a.cowextsize == 0,
            "it has none: %llx %u %u %u %u", (long long) a.xflags, a.extsize, a.nextents, a.projid, a.cowextsize);
    memset(&a, 0x55, sizeof(a));
    ok("of a directory", get(AT_FDCWD, "d", &a, sizeof(a), 0));
    test_check(a.xflags == 0, "it has none");
    ok("through a link", get(AT_FDCWD, "l", &a, sizeof(a), 0));
    ok("of a descriptor", get(f, "", &a, sizeof(a), EMPTY));
    ok("of a descriptor, with no path", get(f, NULL, &a, sizeof(a), EMPTY));
    no("of the link", get(AT_FDCWD, "l", &a, sizeof(a), NOFOLLOW), EOPNOTSUPP);
    no("of a fifo", get(AT_FDCWD, "ff", &a, sizeof(a), 0), EOPNOTSUPP);
    no("of a device", get(AT_FDCWD, "/dev/null", &a, sizeof(a), 0), EOPNOTSUPP);
    no("in /proc", get(AT_FDCWD, "/proc/self/status", &a, sizeof(a), 0), EOPNOTSUPP);
    no("of nothing", get(AT_FDCWD, "nope", &a, sizeof(a), 0), ENOENT);
    no("of an empty path", get(AT_FDCWD, "", &a, sizeof(a), 0), ENOENT);
    no("of an O_PATH descriptor", get(path, "", &a, sizeof(a), EMPTY), EBADF);
    no("of a bad descriptor", get(99, "f", &a, sizeof(a), 0), EBADF);
    no("with unknown flags", get(AT_FDCWD, "f", &a, sizeof(a), 0x200), EINVAL);
    no("into 0 bytes", get(AT_FDCWD, "f", &a, 0, 0), EINVAL);
    no("into 16 bytes", get(AT_FDCWD, "f", &a, 16, 0), EINVAL);
    no("into more than a page", get(AT_FDCWD, "f", &a, 70000, 0), E2BIG);
    no("into nothing", get(AT_FDCWD, "f", NULL, sizeof(a), 0), EFAULT);
    memset(big, 0x55, sizeof(big));
    ok("into a larger struct", get(AT_FDCWD, "f", big, 32, 0));
    test_check(big[28] == 0 && big[32] == 0x55, "the rest is 0, and no more than that");

    memset(&a, 0, sizeof(a));
    ok("setattr to none", set(AT_FDCWD, "f", &a, sizeof(a), 0));
    no("setattr of the link", set(AT_FDCWD, "l", &a, sizeof(a), NOFOLLOW), EOPNOTSUPP);
    no("setattr in /proc", set(AT_FDCWD, "/proc/self/status", &a, sizeof(a), 0), EOPNOTSUPP);
    no("setattr of 16 bytes", set(AT_FDCWD, "f", &a, 16, 0), EINVAL);
    no("setattr with unknown flags", set(AT_FDCWD, "f", &a, sizeof(a), 1), EINVAL);
    no("setattr of an O_PATH descriptor", set(path, "", &a, sizeof(a), EMPTY), EBADF);

    int fl = 0x55;
    ok("GETFLAGS", ioctl(f, GETFLAGS, &fl));
    test_check(fl == 0, "none: %x", fl);
    int d = open("d", O_RDONLY), proc = open("/proc/self/status", O_RDONLY), null = open("/dev/null", O_RDONLY);
    int fifo = open("ff", O_RDWR), pipes[2];
    ok("GETFLAGS of a directory", ioctl(d, GETFLAGS, &fl));
    test_check(fl == 0, "none: %x", fl);
    no("GETFLAGS into nothing", ioctl(f, GETFLAGS, NULL), EFAULT);
    no("GETFLAGS of an O_PATH descriptor", ioctl(path, GETFLAGS, &fl), EBADF);
    no("GETFLAGS in /proc", ioctl(proc, GETFLAGS, &fl), ENOTTY);
    no("GETFLAGS of a device", ioctl(null, GETFLAGS, &fl), ENOTTY);
    no("GETFLAGS of a fifo", ioctl(fifo, GETFLAGS, &fl), ENOTTY);
    test_check(pipe(pipes) == 0, "pipe");
    no("GETFLAGS of a pipe", ioctl(pipes[0], GETFLAGS, &fl), ENOTTY);
    if (sizeof(long) == 8)
        no("the 32-bit GETFLAGS", ioctl(f, _IOR('f', 1, int), &fl), ENOTTY);
    fl = 0;
    ok("SETFLAGS to none", ioctl(f, SETFLAGS, &fl));
    fl = 1;
    no("SETFLAGS to one nobody has", ioctl(f, SETFLAGS, &fl), EOPNOTSUPP);
    struct fsxattr_ x;
    memset(&x, 0x55, sizeof(x));
    ok("FSGETXATTR", ioctl(f, FSGETXATTR_, &x));
    test_check(x.xflags == 0 && x.projid == 0 && x.pad[7] == 0, "none: %x %u %x", x.xflags, x.projid, x.pad[7]);
    ok("FSSETXATTR to none", ioctl(f, FSSETXATTR_, &x));
    no("FSGETXATTR in /proc", ioctl(proc, FSGETXATTR_, &x), ENOTTY);

    // A flag is refused and not there afterwards, or it is taken and is there.
    fl = NODUMP;
    int r = ioctl(f, SETFLAGS, &fl), err = errno, now = 0x55;
    ok("GETFLAGS after setting one", ioctl(f, GETFLAGS, &now));
    test_check(r == 0 ? now == NODUMP : err == EOPNOTSUPP && now == 0, "nodump: %d (%s), then %x", r,
            r < 0 ? strerror(err) : "", now);
    fl = 0;
    ok("SETFLAGS back to none", ioctl(f, SETFLAGS, &fl));
    if (root) {
        a.xflags = 8;
        r = set(AT_FDCWD, "f", &a, sizeof(a), 0);
        err = errno;
        int w = open("f", O_WRONLY);
        test_check(r == 0 ? w < 0 : err == EOPNOTSUPP && w >= 0, "immutable: %d (%s), then opened to write: %d", r,
                r < 0 ? strerror(err) : "", w);
        ok("not immutable any more", ioctl(f, SETFLAGS, &fl));
        if (w >= 0)
            close(w);

        // Once a file has had a flag, AOK's access() looks at a file a second
        // time, by its path, which these have none of: it said there were no
        // such namespaces.
        const char *const ns[] = {"uts", "mnt", "pid", "ipc", "user"};
        for (int i = 0; i < 5; i++) {
            char path[32];
            snprintf(path, sizeof(path), "/proc/self/ns/%s", ns[i]);
            ok(path, access(path, F_OK));
            ok(path, access(path, R_OK));
            ok(path, faccessat(AT_FDCWD, path, F_OK, AT_EACCESS));
        }

        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            failures_total = 0;
            test_check(setgid(1000) == 0 && setuid(1000) == 0, "give up root");
            int g = open("f", O_RDONLY);
            fl = 0;
            no("SETFLAGS by another user", ioctl(g, SETFLAGS, &fl), EPERM);
            ok("GETFLAGS by another user", ioctl(g, GETFLAGS, &fl));
            a.xflags = 0;
            no("setattr by another user", set(AT_FDCWD, "f", &a, sizeof(a), 0), EPERM);
            ok("getattr by another user", get(AT_FDCWD, "f", &a, sizeof(a), 0));
            fflush(stdout);
            _exit(failures_total != 0);
        }
        int status;
        test_check(waitpid(pid, &status, 0) == pid && status == 0, "the other user's part: %x", status);
        if (mounted) {
            close(f); // (a mount with a file open to write does not go read-only)
            test_check(mount(NULL, top, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL) == 0, "read-only");
            int ro = open("f", O_RDONLY);
            no("SETFLAGS on a read-only mount", ioctl(ro, SETFLAGS, &fl), EROFS);
            memset(&a, 0, sizeof(a));
            no("setattr on a read-only mount", set(AT_FDCWD, "f", &a, sizeof(a), 0), EROFS);
            ok("GETFLAGS on a read-only mount", ioctl(ro, GETFLAGS, &fl));
            mount(NULL, top, NULL, MS_REMOUNT | MS_BIND, NULL);
        }
    }
    unlink("f"), unlink("l"), unlink("ff"), rmdir("d");
    if (chdir("/") == 0 && mounted)
        umount2(top, MNT_DETACH);
    rmdir(top);
    return finish_suite("file_flags");
}
