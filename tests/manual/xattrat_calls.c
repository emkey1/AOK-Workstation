// setxattrat, getxattrat, listxattrat and removexattrat, 463 to 466: extended
// attributes of a path under a directory descriptor, or of the descriptor.
//
// AOK answered ENOSYS. Every answer here is what Linux 6.18 gave (this passes
// there). Run in /tmp, and as root in a tmpfs of its own as well.
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include "test_common.h"

#define EMPTY 0x1000
#define NOFOLLOW 0x100
#define ACL "system.posix_acl_access"

struct xa {
    uint64_t value;
    uint32_t size, flags;
};

static char buf[70000];

static long set(int dir, const char *path, unsigned at, const char *name, const void *value, unsigned size, unsigned flags) {
    struct xa a = {(uintptr_t) value, size, flags};
    return syscall(463, dir, path, at, name, &a, sizeof(a));
}

static long get(int dir, const char *path, unsigned at, const char *name, unsigned size) {
    struct xa a = {(uintptr_t) (size ? buf : NULL), size, 0};
    memset(buf, 0, 128);
    return syscall(464, dir, path, at, name, &a, sizeof(a));
}

static long list(int dir, const char *path, unsigned at, unsigned long size) {
    return syscall(465, dir, path, at, buf, size);
}

static long del(int dir, const char *path, unsigned at, const char *name) {
    return syscall(466, dir, path, at, name);
}

static void ok(const char *what, long got, long want) {
    test_check(got == want, "%s: %ld (%s), wanted %ld", what, got, got < 0 ? strerror(errno) : "", want);
}
#define no test_check_errno

static void run(const char *top) {
    if (!test_check(chdir(top) == 0, "chdir to %s", top))
        return;
    int f = open("f", O_CREAT | O_RDWR, 0644);
    test_check(symlink("f", "l") == 0, "symlink");
    int path = open("f", O_PATH), dir = open(".", O_PATH);
    char abs[300];
    snprintf(abs, sizeof(abs), "%s/f", top);

    ok("set", set(AT_FDCWD, "f", 0, "user.a", "abc", 3, 0), 0);
    ok("get", get(AT_FDCWD, "f", 0, "user.a", 128), 3);
    test_check(memcmp(buf, "abc", 3) == 0, "the value is abc: %s", buf);
    ok("the size alone", get(AT_FDCWD, "f", 0, "user.a", 0), 3);
    no("too small a buffer", get(AT_FDCWD, "f", 0, "user.a", 1), ERANGE);
    no("no such attribute", get(AT_FDCWD, "f", 0, "user.zz", 8), ENODATA);

    no("XATTR_CREATE of one that is there", set(AT_FDCWD, "f", 0, "user.a", "x", 1, 1), EEXIST);
    no("XATTR_REPLACE of one that is not", set(AT_FDCWD, "f", 0, "user.b", "x", 1, 2), ENODATA);
    no("an unknown flag", set(AT_FDCWD, "f", 0, "user.b", "x", 1, 4), EINVAL);
    no("both", set(AT_FDCWD, "f", 0, "user.b", "x", 1, 3), ENODATA);
    no("too big a value", set(AT_FDCWD, "f", 0, "user.b", buf, 70000, 0), E2BIG);
    no("a bad value pointer", set(AT_FDCWD, "f", 0, "user.b", (void *) 8, 3, 0), EFAULT);

    // The struct's own size.
    char page[8192] = {0};
    struct xa a = {(uintptr_t) "abc", 3, 0};
    memcpy(page, &a, sizeof(a));
    no("a size of 0", syscall(463, AT_FDCWD, "f", 0, "user.c", page, 0L), EINVAL);
    no("a size of 15", syscall(463, AT_FDCWD, "f", 0, "user.c", page, 15L), EINVAL);
    no("no struct", syscall(463, AT_FDCWD, "f", 0, "user.c", NULL, 16L), EFAULT);
    no("a size over a page", syscall(463, AT_FDCWD, "f", 0, "user.c", page, 70000L), E2BIG);
    ok("a larger struct, the rest 0", syscall(463, AT_FDCWD, "f", 0, "user.c", page, 24L), 0);
    page[20] = 1;
    no("a larger struct, the rest not 0", syscall(463, AT_FDCWD, "f", 0, "user.c", page, 24L), E2BIG);
    no("get's too", syscall(464, AT_FDCWD, "f", 0, "user.c", page, 24L), E2BIG);
    a = (struct xa) {(uintptr_t) buf, 128, 1};
    no("get with flags", syscall(464, AT_FDCWD, "f", 0, "user.a", &a, sizeof(a)), EINVAL);

    // Which file.
    no("unknown at flags", set(AT_FDCWD, "f", 0x200, "user.b", "x", 1, 0), EINVAL);
    no("AT_NO_AUTOMOUNT", get(AT_FDCWD, "f", 0x800, "user.a", 8), EINVAL);
    no("the link itself", get(AT_FDCWD, "l", NOFOLLOW, "user.a", 8), ENODATA);
    ok("through the link", get(AT_FDCWD, "l", 0, "user.a", 8), 3);
    no("user.* on a link", set(AT_FDCWD, "l", NOFOLLOW, "user.a", "x", 1, 0), EPERM);
    no("a name that is not there", get(AT_FDCWD, "nope", 0, "user.a", 8), ENOENT);
    no("an empty path", get(AT_FDCWD, "", 0, "user.a", 8), ENOENT);
    no("no path", get(AT_FDCWD, NULL, 0, "user.a", 8), EFAULT);
    no("AT_EMPTY_PATH: the directory", get(AT_FDCWD, "", EMPTY, "user.a", 8), ENODATA);
    ok("AT_EMPTY_PATH: the descriptor", get(f, "", EMPTY, "user.a", 8), 3);
    ok("the same with no path", get(f, NULL, EMPTY, "user.a", 8), 3);
    ok("AT_EMPTY_PATH with a path", get(AT_FDCWD, "f", EMPTY, "user.a", 8), 3);
    no("an O_PATH descriptor", get(path, "", EMPTY, "user.a", 8), EBADF);
    no("setting on an O_PATH descriptor", set(path, "", EMPTY, "user.a", "x", 1, 0), EBADF);
    ok("under an O_PATH directory", get(dir, "f", 0, "user.a", 8), 3);
    no("under a file", get(f, "f", 0, "user.a", 8), ENOTDIR);
    no("under a bad descriptor", get(99, "f", 0, "user.a", 8), EBADF);
    no("a bad descriptor", get(99, "", EMPTY, "user.a", 8), EBADF);
    ok("an absolute path needs no descriptor", get(99, abs, 0, "user.a", 8), 3);
    no("the flags are looked at first", set(99, "f", 0, "user.a", "x", 1, 9), EINVAL);
    no("then the name", set(99, "f", 0, "", "x", 1, 0), ERANGE);

    ok("an empty ACL takes the ACL away", set(AT_FDCWD, "f", 0, ACL, NULL, 0, 0), 0);
    no("there is none", get(AT_FDCWD, "f", 0, ACL, 128), ENODATA);

    // Other kernels' security modules may have an attribute there too.
    long n = list(AT_FDCWD, "f", 0, 1000);
    test_check(n >= 14 && memmem(buf, n, "user.a", 7) && memmem(buf, n, "user.c", 7), "both names listed, in %ld", n);
    ok("the list's size", list(AT_FDCWD, "f", 0, 0), n);
    ok("the descriptor's list", list(f, "", EMPTY, 1000), n);
    no("too small for the list", list(AT_FDCWD, "f", 0, 2), ERANGE);
    no("list's unknown flags", list(AT_FDCWD, "f", 4, 100), EINVAL);

    no("remove what is not there", del(AT_FDCWD, "f", 0, "user.b"), ENODATA);
    ok("remove", del(AT_FDCWD, "f", 0, "user.c"), 0);
    no("remove again", del(AT_FDCWD, "f", 0, "user.c"), ENODATA);
    no("remove's unknown flags", del(AT_FDCWD, "f", 2, "user.a"), EINVAL);
    no("remove no name", del(AT_FDCWD, "f", 0, ""), ERANGE);
    ok("remove from the descriptor", del(f, "", EMPTY, "user.a"), 0);
    no("it is gone", get(f, "", EMPTY, "user.a", 8), ENODATA);

    if (geteuid() == 0) {
        long r = set(AT_FDCWD, "l", NOFOLLOW, "trusted.a", "x", 1, 0);
        if (r == 0 || errno != EPERM) { // (a container's root may not)
            ok("trusted.* on a link", r, 0);
            ok("read back", get(AT_FDCWD, "l", NOFOLLOW, "trusted.a", 8), 1);
            no("the file has none", get(AT_FDCWD, "l", 0, "trusted.a", 8), ENODATA);
        }
    }
    close(f);
    close(path);
    close(dir);
    unlink("f");
    unlink("l");
    test_check(chdir("/") == 0, "chdir /");
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(30));
    char top[] = "/tmp/xattratXXXXXX";
    if (mkdtemp(top) == NULL) {
        perror("mkdtemp");
        return 2;
    }
    run(top);
    if (geteuid() == 0 && mount("xattrat", top, "tmpfs", 0, NULL) == 0) {
        run(top);
        test_check(umount(top) == 0, "umount: %s", strerror(errno));
    }
    rmdir(top);
    return finish_suite("xattrat_calls");
}
