// statx(2) says of a file what fstatat(2) says of it, and refuses what that
// refuses, for the same reason.
//
// A 32-bit x86 program was told there is no statx until the end of 2026: with it,
// dpkg had once stopped finding files that were there, and its C library falls
// back to fstatat64 without it. What went wrong is not known, so this looks at
// every kind of file, by path, by descriptor and through a link, and at the ways
// to be refused.
//
// Both are called directly. A C library may use the one to provide the other.
//
// Build: gcc -O1 -static -o statx_same_as_fstatat statx_same_as_fstatat.c

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

struct sx_time { int64_t sec; uint32_t nsec; int32_t pad; };
struct sx {
    uint32_t mask, blksize; uint64_t attributes;
    uint32_t nlink, uid, gid; uint16_t mode, pad0;
    uint64_t ino, size, blocks, attributes_mask;
    struct sx_time atime, btime, ctime, mtime;
    uint32_t rdev_major, rdev_minor, dev_major, dev_minor;
    uint64_t spare[14];
};

struct seen {
    uint64_t ino, size, blocks, dev, rdev;
    uint32_t mode, nlink, uid, gid, blksize;
    int64_t mtime, ctime;
    uint32_t mtime_nsec, ctime_nsec;
};

#if defined(__i386__)
struct kernel_stat64 {
    uint64_t dev; uint32_t pad0, ino32, mode, nlink, uid, gid; uint64_t rdev; uint32_t pad3;
    int64_t size; uint32_t blksize; uint64_t blocks;
    uint32_t atime, atime_nsec, mtime, mtime_nsec, ctime, ctime_nsec; uint64_t ino;
} __attribute__((packed));
static int old_way(int at, const char *path, int flags, struct seen *out) {
    struct kernel_stat64 st;
    memset(&st, 0, sizeof(st));
    if (syscall(300 /* fstatat64 */, at, path, &st, flags) != 0)
        return errno;
    // (Its times end in 2038 and begin in 1901.)
    st.pad0 = 0;
    *out = (struct seen) {st.ino, st.size, st.blocks, st.dev, st.rdev, st.mode, st.nlink, st.uid, st.gid,
        st.blksize, (int32_t) st.mtime, (int32_t) st.ctime, st.mtime_nsec, st.ctime_nsec};
    return 0;
}
#else
#if defined(SYS_newfstatat)
#define SYS_OLD SYS_newfstatat
#elif defined(__x86_64__)
#define SYS_OLD 262
#else
#define SYS_OLD 79
#endif
static int old_way(int at, const char *path, int flags, struct seen *out) {
    struct stat st;
    memset(&st, 0, sizeof(st));
    if (syscall(SYS_OLD, at, path, &st, flags) != 0)
        return errno;
    *out = (struct seen) {st.st_ino, st.st_size, st.st_blocks, st.st_dev, st.st_rdev, st.st_mode, st.st_nlink,
        st.st_uid, st.st_gid, st.st_blksize, st.st_mtim.tv_sec, st.st_ctim.tv_sec,
        st.st_mtim.tv_nsec, st.st_ctim.tv_nsec};
    return 0;
}
#endif

static int new_way(int at, const char *path, int flags, struct seen *out) {
    struct sx x;
    memset(&x, 0, sizeof(x));
    if (syscall(SYS_statx, at, path, flags, 0x7ff, &x) != 0)
        return errno;
    *out = (struct seen) {x.ino, x.size, x.blocks, makedev(x.dev_major, x.dev_minor),
        makedev(x.rdev_major, x.rdev_minor), x.mode, x.nlink, x.uid, x.gid, x.blksize,
        x.mtime.sec, x.ctime.sec, x.mtime.nsec, x.ctime.nsec};
    return 0;
}

static long looked, differ;

static void one(int at, const char *path, int flags) {
    struct seen a, b;
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    looked++;
    int new_err = new_way(at, path, flags, &a), old_err = old_way(at, path, flags, &b);
    // (Something may have written to it in between: look again.)
    for (int i = 0; i < 3 && (new_err != old_err || memcmp(&a, &b, sizeof(a)) != 0); i++)
        new_err = new_way(at, path, flags, &a), old_err = old_way(at, path, flags, &b);
    if (new_err == old_err && memcmp(&a, &b, sizeof(a)) == 0)
        return;
    if (differ++ < 20)
        printf("  FAIL: (%d, \"%s\", %#x): errno %d and %d, ino %llu and %llu, mode %o and %o, size %llu and %llu, "
                "dev %llx and %llx, nlink %u and %u, blksize %u and %u, mtime %lld and %lld\n", at, path, flags,
                new_err, old_err, (unsigned long long) a.ino, (unsigned long long) b.ino, a.mode, b.mode,
                (unsigned long long) a.size, (unsigned long long) b.size, (unsigned long long) a.dev,
                (unsigned long long) b.dev, a.nlink, b.nlink, a.blksize, b.blksize,
                (long long) a.mtime, (long long) b.mtime);
}

static void all_in(const char *dir) {
    DIR *d = opendir(dir);
    if (d == NULL)
        return;
    struct dirent *e;
    char path[4096];
    while ((e = readdir(d)) != NULL) {
        snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
        one(AT_FDCWD, path, 0);
        one(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW);
        one(dirfd(d), e->d_name, AT_SYMLINK_NOFOLLOW);
    }
    closedir(d);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char dir[] = "/tmp/statx_same.XXXXXX";
    if (mkdtemp(dir) == NULL || chdir(dir) != 0) {
        printf("statx_same_as_fstatat: FAIL (no directory in /tmp: %s)\n", strerror(errno));
        return 1;
    }
    struct seen seen;
    if (new_way(AT_FDCWD, ".", 0, &seen) != 0) {
        printf("statx_same_as_fstatat: FAIL (statx of a directory: %s)\n", strerror(errno));
        rmdir(dir);
        return 1;
    }
    int fd = open("file", O_RDWR | O_CREAT, 0640);
    if (fd < 0 || write(fd, "hello", 5) != 5 || link("file", "second") != 0 || mkdir("sub", 01777) != 0 ||
            mkfifo("fifo", 0600) != 0 || symlink("file", "link") != 0 || symlink("nowhere", "dangling") != 0 ||
            symlink("loop", "loop") != 0) {
        printf("  FAIL: making the files: %s\n", strerror(errno));
        differ++;
    }
    int big = open("big", O_RDWR | O_CREAT, 04755);
    if (big < 0 || ftruncate(big, 0x123456789LL) != 0)
        printf("  (no file over 4 GB here: %s)\n", strerror(errno));
    struct timespec times[2] = {{.tv_sec = 1, .tv_nsec = 7}, {.tv_sec = 1000000000, .tv_nsec = 123456789}};
    utimensat(AT_FDCWD, "second", times, 0);
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = "sock"};
    bind(sock, (struct sockaddr *) &addr, sizeof(addr));

    all_in(".");
    all_in("/etc");
    all_in("/bin");
    all_in("/dev");
    all_in("/var/lib/dpkg/info");

    // By descriptor, one that only names its file included, and what has no name.
    int dirfd_ = open(".", O_PATH | O_DIRECTORY), named = open("file", O_PATH), ends[2];
    one(fd, "", AT_EMPTY_PATH);
    one(big, "", AT_EMPTY_PATH);
    one(named, "", AT_EMPTY_PATH);
    one(dirfd_, "", AT_EMPTY_PATH);
    one(dirfd_, "file", 0);
    one(dirfd_, "link", 0);
    one(dirfd_, "link", AT_SYMLINK_NOFOLLOW);
    one(AT_FDCWD, "", AT_EMPTY_PATH);
    one(sock, "", AT_EMPTY_PATH);
    if (pipe(ends) == 0)
        one(ends[0], "", AT_EMPTY_PATH);
    unlink("file");
    one(fd, "", AT_EMPTY_PATH);

    // And the ways to be refused.
    one(AT_FDCWD, "missing", 0);
    one(AT_FDCWD, "missing/below", 0);
    one(AT_FDCWD, "second/below", 0);
    one(AT_FDCWD, "second/", 0);
    one(AT_FDCWD, "loop", 0);
    one(AT_FDCWD, "", 0);
    one(99, "relative", 0);
    one(99, "/etc", 0);
    one(99, "", AT_EMPTY_PATH);
    one(fd, "below", 0);
    one(AT_FDCWD, "sub", 0x8000);

    const char *made[] = {"second", "fifo", "link", "dangling", "loop", "big", "sock", "file"};
    for (unsigned i = 0; i < sizeof(made) / sizeof(made[0]); i++)
        unlink(made[i]);
    rmdir("sub");
    if (chdir("/") == 0)
        rmdir(dir);
    printf("  %ld looked at both ways, %ld differ\n", looked, differ);
    printf("statx_same_as_fstatat: %s\n", differ != 0 ? "FAIL" : "PASS");
    return differ != 0;
}
