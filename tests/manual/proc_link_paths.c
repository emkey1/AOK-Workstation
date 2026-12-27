// A link in /proc that names a file and not a path (/proc/<pid>/fd/N, ns/*),
// reached every way there is: spelled out, from /proc/self/fd as the working
// directory or a dirfd, and through links of one's own. open, stat, access,
// chmod, utimensat and link each look at the path once and only then ask whether such
// a link was at the end of it, so each is asked each way, for a pipe (whose
// link reads "pipe:[N]", which is no path), a file whose name is gone, one
// whose name now belongs to another file, and a namespace. A chmod through a
// relative link used to reach the file that had taken the name.
//
// And fs.protected_symlinks counts for a link to one of these like any other:
// AOK opened the file without asking.
//
// Measured on Linux 6.18, arm64.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define TEST_NAME "proc_link_paths"
static int failures;
static void ck(const char *what, const char *how, long got, long want) {
    if (got == want)
        return;
    printf("  FAIL %s, %s: got %ld, want %ld\n", what, how, got, want);
    failures++;
}
static long rc(long r) { return r < 0 ? -errno : r; }

static char dir[64], one[128], two[160], own_dir[128];

// The ways to a descriptor's link (or, with `name`, to another of a process's).
enum { SPELLED, RELATIVE, DIRFD, LINK, LINK_TO_LINK, LINK_IN_DIR, WAYS };
static const char *const way_name[] = {"spelled out", "from the working directory", "from a dirfd",
    "through a link", "through two links", "through a link and a relative one"};

static int way(int how, const char *in_self, char *path, size_t size) {
    char full[96];
    snprintf(full, sizeof(full), "/proc/self/%s", in_self);
    unlink(one);
    unlink(two);
    if (chdir("/") < 0)
        exit(1);
    switch (how) {
        case RELATIVE:
            if (chdir("/proc/self") < 0)
                exit(1);
            snprintf(path, size, "%s", in_self);
            return AT_FDCWD;
        case DIRFD:
            snprintf(path, size, "%s", in_self);
            return open("/proc/self", O_RDONLY | O_DIRECTORY);
        case LINK:
            if (symlink(full, one) < 0)
                exit(1);
            snprintf(path, size, "%s", one);
            return AT_FDCWD;
        case LINK_TO_LINK:
            if (symlink(full, one) < 0 || symlink(one, two) < 0)
                exit(1);
            snprintf(path, size, "%s", two);
            return AT_FDCWD;
        case LINK_IN_DIR:
            // `two` is a name beside `one`, given relative to the directory.
            if (symlink(full, one) < 0 || symlink("one", two) < 0)
                exit(1);
            snprintf(path, size, "../%s/two", strrchr(dir, '/') + 1);
            if (chdir(own_dir) < 0)
                exit(1);
            return AT_FDCWD;
        default:
            snprintf(path, size, "%s", full);
            return AT_FDCWD;
    }
}

// What each call says of the file that `held` has open.
static void ask(const char *what, const char *in_self, const struct stat *held, bool file) {
    char path[192], label[160];
    for (int how = 0; how < WAYS; how++) {
        int at = way(how, in_self, path, sizeof(path));
        struct stat st = {0};
#define L(call) (snprintf(label, sizeof(label), "%s: %s", what, call), label)
        ck(L("stat"), way_name[how], rc(fstatat(at, path, &st, 0)), 0);
        ck(L("stat's inode"), way_name[how], st.st_ino == held->st_ino, 1);
        ck(L("lstat"), way_name[how], rc(fstatat(at, path, &st, AT_SYMLINK_NOFOLLOW)), 0);
        ck(L("lstat's type"), way_name[how], S_ISLNK(st.st_mode), 1);
        ck(L("access"), way_name[how], rc(faccessat(at, path, R_OK, 0)), 0);
        ck(L("open, not following"), way_name[how], rc(openat(at, path, O_RDONLY | O_NOFOLLOW)), -ELOOP);
        ck(L("open as a directory"), way_name[how], rc(openat(at, path, O_RDONLY | O_DIRECTORY)), -ENOTDIR);
        int fd = openat(at, path, O_RDONLY | O_NONBLOCK);
        ck(L("open"), way_name[how], fd < 0 ? -errno : 0, 0);
        ck(L("open's inode"), way_name[how], fstat(fd, &st) == 0 && st.st_ino == held->st_ino, 1);
        if (fd >= 0)
            close(fd);
        if (file) {
            mode_t mode = 0600 | (how & 7);
            struct timespec times[2] = {{1000 + how, 0}, {2000 + how, 0}};
            ck(L("chmod"), way_name[how], rc(fchmodat(at, path, mode, 0)), 0);
            ck(L("utimensat"), way_name[how], rc(utimensat(at, path, times, 0)), 0);
            ck(L("stat after"), way_name[how], rc(fstatat(at, path, &st, 0)), 0);
            ck(L("the mode"), way_name[how], st.st_mode & 0777, mode);
            ck(L("the time"), way_name[how], st.st_mtime, 2000 + how);
            // (A file whose names are all gone gets no other; to a file that
            // has taken its name none is to be given either.)
            char again[160];
            snprintf(again, sizeof(again), "%s/again", dir);
            long linked = rc(linkat(at, path, AT_FDCWD, again, AT_SYMLINK_FOLLOW));
            ck(L("link"), way_name[how], linked, held->st_nlink ? 0 : -ENOENT);
            ck(L("link's inode"), way_name[how], stat(again, &st) < 0 || st.st_ino == held->st_ino, 1);
            unlink(again);
        }
        if (at >= 0)
            close(at);
    }
}

static long put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -errno;
    long n = rc(write(fd, text, strlen(text)));
    close(fd);
    return n;
}

int main(void) {
    snprintf(dir, sizeof(dir), "/tmp/" TEST_NAME ".%d", (int) getpid());
    snprintf(one, sizeof(one), "%s/one", dir);
    snprintf(two, sizeof(two), "%s/two", dir);
    snprintf(own_dir, sizeof(own_dir), "%s.b", dir);
    if (mkdir(dir, 0755) < 0 || mkdir(own_dir, 0755) < 0) {
        printf(TEST_NAME ": FAIL (%s: %s)\n", dir, strerror(errno));
        return 1;
    }
    char name[128], self[64], path[192];
    struct stat st, other;

    int fds[2];
    if (pipe(fds) < 0 || fstat(fds[0], &st) < 0)
        return 1;
    snprintf(self, sizeof(self), "fd/%d", fds[0]);
    ask("a pipe", self, &st, false);

    snprintf(name, sizeof(name), "%s/gone", own_dir);
    int fd = open(name, O_RDWR | O_CREAT, 0600);
    if (fd < 0 || unlink(name) < 0 || fstat(fd, &st) < 0)
        return 1;
    snprintf(self, sizeof(self), "fd/%d", fd);
    ask("a file with no name", self, &st, true);

    // Its old name, and the text of the link, are another file's now.
    int taken = open(name, O_RDWR | O_CREAT, 0640);
    if (taken < 0 || fchmod(taken, 0640) < 0 || fstat(taken, &other) < 0)
        return 1;
    ask("a file whose name was taken", self, &st, true);
    ck("the file that took it", "mode", fstat(taken, &st) == 0 ? (long) (st.st_mode & 0777) : -1, 0640);
    ck("the file that took it", "time", st.st_mtime == other.st_mtime, 1);
    snprintf(self, sizeof(self), "fd/%d", taken);
    ask("a file by its name", self, &st, true);

    int ns = open("/proc/self/ns/uts", O_RDONLY);
    if (ns >= 0 && fstat(ns, &st) == 0)
        ask("a namespace", "ns/uts", &st, false);
    snprintf(path, sizeof(path), "task/%d/ns/uts", (int) getpid());
    if (ns >= 0 && fstat(ns, &st) == 0)
        ask("a thread's namespace", path, &st, false);

    // Links that lead to nothing there, and names that are no such link.
    for (int how = 0; how < WAYS; how++) {
        int at = way(how, "fd/987", path, sizeof(path));
        ck("no such descriptor: open", way_name[how], rc(openat(at, path, O_RDONLY)), -ENOENT);
        ck("no such descriptor: stat", way_name[how], rc(fstatat(at, path, &st, 0)), -ENOENT);
        ck("no such descriptor: access", way_name[how], rc(faccessat(at, path, F_OK, 0)), -ENOENT);
        if (at >= 0)
            close(at);
        at = way(how, "status", path, sizeof(path));
        int got = openat(at, path, O_RDONLY);
        ck("a file of /proc's own: open", way_name[how], got >= 0, 1);
        close(got);
        if (at >= 0)
            close(at);
    }

    // Somebody else's link in a directory like /tmp.
    char sticky[160], link[192];
    snprintf(sticky, sizeof(sticky), "%s/sticky", own_dir);
    snprintf(link, sizeof(link), "%s/link", sticky);
    snprintf(self, sizeof(self), "/proc/self/fd/%d", fds[0]);
    char was[8] = "";
    int key = open("/proc/sys/fs/protected_symlinks", O_RDWR);
    if (geteuid() != 0 || key < 0 || read(key, was, 1) != 1) {
        printf("  protected_symlinks: not asked (needs root)\n");
    } else if (mkdir(sticky, 0700) == 0 && chmod(sticky, 01777) == 0 && symlink(self, link) == 0 &&
            lchown(link, 1002, 1002) == 0) {
        for (int on = 0; on < 2; on++) {
            put("/proc/sys/fs/protected_symlinks", on ? "1" : "0");
            const char *how = on ? "protected" : "not protected";
            int got = open(link, O_RDONLY | O_NONBLOCK);
            ck("somebody's link to a pipe: open", how, got < 0 ? -errno : 0, on ? -EACCES : 0);
            if (got >= 0)
                close(got);
            ck("somebody's link to a pipe: stat", how, rc(stat(link, &st)), on ? -EACCES : 0);
            ck("somebody's link to a pipe: access", how, rc(access(link, R_OK)), on ? -EACCES : 0);
        }
        put("/proc/sys/fs/protected_symlinks", was);
    }

    if (chdir("/") < 0)
        return 1;
    unlink(link);
    rmdir(sticky);
    unlink(one);
    unlink(two);
    unlink(name);
    rmdir(own_dir);
    rmdir(dir);
    printf(TEST_NAME ": %s\n", failures ? "FAIL" : "PASS");
    return failures != 0;
}
