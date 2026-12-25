// overlayfs: reading through layers, copying up, whiteouts, renames, mounting.
//
// AOK had none, so container tools fell back to copying whole trees or to
// fuse-overlayfs. Every answer here is what Linux 6.12 gave (this passes
// there, with /tmp a tmpfs or a disk). Runs twice: with the layers in /tmp and on a
// tmpfs. Needs root to mount; skips otherwise.
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include "test_common.h"

#define LAYERS "lowerdir=l2:l1,upperdir=u,workdir=w"

static void put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, text, strlen(text)) != (ssize_t) strlen(text))
        test_check(0, "writing %s: %s", path, strerror(errno));
    if (fd >= 0)
        close(fd);
}

static const char *get_fd(int fd) {
    static char buf[4][256];
    static int k;
    char *b = buf[k++ & 3];
    ssize_t n = pread(fd, b, 255, 0);
    if (n < 0)
        snprintf(b, 256, "<%s>", strerror(errno));
    else
        b[n] = '\0';
    return b;
}

static const char *get(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return errno == ENOENT ? "<none>" : strerror(errno);
    const char *text = get_fd(fd);
    close(fd);
    return text;
}

static void reads(const char *path, const char *want) {
    const char *got = get(path);
    test_check(strcmp(got, want) == 0, "%s has \"%s\", want \"%s\"", path, got, want);
}

static struct stat st(const char *path) {
    struct stat s = {0};
    if (lstat(path, &s) < 0)
        s.st_mode = 0;
    return s;
}

static int is_whiteout(const char *path) {
    struct stat s = st(path);
    return S_ISCHR(s.st_mode) && s.st_rdev == makedev(0, 0);
}

static int by_name(const void *a, const void *b) {
    return strcmp(*(char *const *) a, *(char *const *) b);
}

// The names in a directory, sorted, and whether each d_ino is its st_ino.
static const char *names(const char *path) {
    static char out[4096];
    char *list[256];
    int n = 0;
    DIR *dir = opendir(path);
    if (dir == NULL)
        return strerror(errno);
    struct dirent *d;
    while ((d = readdir(dir)) != NULL && n < 256) {
        char full[512];
        snprintf(full, sizeof(full), "%s/%s", path, d->d_name);
        if (strcmp(d->d_name, "..") != 0)
            test_check(d->d_ino == st(full).st_ino, "d_ino of %s is its st_ino", full);
        if (d->d_name[0] != '.')
            list[n++] = strdup(d->d_name);
    }
    closedir(dir);
    qsort(list, (size_t) n, sizeof(*list), by_name);
    out[0] = '\0';
    for (int i = 0; i < n; i++) {
        strcat(strcat(out, i ? " " : ""), list[i]);
        free(list[i]);
    }
    return out;
}

static void lists(const char *path, const char *want) {
    const char *got = names(path);
    test_check(strcmp(got, want) == 0, "%s lists \"%s\", want \"%s\"", path, got, want);
}

static int has_flag(const char *path, const char *name) {
    char value[8];
    return lgetxattr(path, name, value, sizeof(value)) == 1 && value[0] == 'y';
}

static int remove_tree(const char *path) {
    pid_t pid = fork();
    if (pid == 0) {
        execlp("rm", "rm", "-rf", path, (char *) NULL);
        _exit(127);
    }
    int status = -1;
    waitpid(pid, &status, 0);
    return status;
}

static void make_layers(void) {
    static const char *const dirs[] = {"l1", "l2", "u", "w", "m", "l1/d", "l2/d", "l1/d/sub",
        "l1/op", "l2/op", "l1/gone", "l1/empty", "l1/full", "l1/big", "l1/big/a", "l1/moved"};
    for (unsigned i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++)
        mkdir(dirs[i], 0755);
    put("l1/a", "a1"); put("l1/f", "f1"); put("l2/f", "f2"); put("l1/b", "b1"); put("l1/hid", "h");
    put("l1/d/x", "x1"); put("l2/d/y", "y2"); put("l1/d/both", "1"); put("l2/d/both", "2");
    put("l1/op/under", "u"); put("l2/op/over", "o");
    put("l1/gone/q", "q"); put("l1/full/z", "z"); put("l1/big/a/f", "deep"); put("l1/moved/k", "k");
    put("l1/h1", "hard"); put("l1/keep", "kept"); put("l1/tr", "truncate me"); put("l1/un", "unlinked");
    link("l1/h1", "l1/h2");
    symlink("f", "l1/ln");
    mkfifo("l1/ff", 0644);
    put("l1/run", "#!/bin/sh\nexit 7\n");
    chmod("l1/run", 0755);
    chmod("l1/big/a", 0711);
    chown("l1/big/a", 5, 6);
    chmod("l1/keep", 0640);
    chown("l1/keep", 11, 22);
    setxattr("l1/keep", "user.k", "v", 1, 0);
    mknod("l2/hid", S_IFCHR, makedev(0, 0));
    setxattr("l2/op", "trusted.overlay.opaque", "y", 1, 0);
}

static int mount_it(const char *options) {
    return mount("overlay", "m", "overlay", 0, options);
}

static void check_reading(void) {
    lists("m", "a b big d empty f ff full gone h1 h2 keep ln moved op run tr un");
    lists("m/d", "both sub x y");
    lists("m/op", "over");
    reads("m/f", "f2");
    reads("m/a", "a1");
    reads("m/d/both", "2");
    reads("m/hid", "<none>");
    reads("m/op/under", "<none>");
    reads("m/ln", "f2");
    test_check(st("m/a").st_ino == st("l1/a").st_ino, "a lower file keeps its inode number");
    test_check(st("m/a").st_dev == st("m").st_dev && st("m/d").st_dev == st("m").st_dev,
            "everything is on the overlay's device");
    test_check_eq("st_nlink of a merged directory", st("m/d").st_nlink, 1);
    struct statfs fs;
    test_check(statfs("m", &fs) == 0 && fs.f_type == 0x794c7630, "statfs says overlayfs");
    char value[8];
    test_check_errno("an overlay's own attribute", getxattr("m/op", "trusted.overlay.opaque", value, 8), ENODATA);
    int status = system("m/run");
    test_check(WIFEXITED(status) && WEXITSTATUS(status) == 7, "a lower program runs, status %#x", status);
}

static void check_copy_up(void) {
    int reader = open("m/a", O_RDONLY);
    char c;
    test_check_eq("reading a byte before", read(reader, &c, 1), 1);
    ino_t ino = st("m/a").st_ino;
    int fd = open("m/a", O_RDONLY | O_CREAT, 0644);
    test_check(fd >= 0 && access("u/a", F_OK) != 0, "O_CREAT of an existing file copies nothing");
    close(fd);
    fd = open("m/a", O_RDWR);
    test_check(fd >= 0 && access("u/a", F_OK) == 0, "opening for writing copies up");
    test_check_eq("writing", pwrite(fd, "AB", 2, 0), 2);
    close(fd);
    reads("m/a", "AB"); reads("u/a", "AB"); reads("l1/a", "a1");
    test_check(st("m/a").st_ino == ino, "the inode number survives the copy");
    test_check(read(reader, &c, 1) == 1 && c == 'B', "a file open before reads on in the copy, got '%c'", c);
    struct stat s;
    test_check(fstat(reader, &s) == 0 && s.st_ino == ino, "and is the same file");
    close(reader);
    char value[64];
    test_check(listxattr("m/a", value, sizeof(value)) == 0, "what is noted on the copy is not shown");

    test_check_eq("chmod deep down", chmod("m/big/a/f", 0600), 0);
    s = st("u/big/a");
    test_check((s.st_mode & 07777) == 0711 && s.st_uid == 5 && s.st_gid == 6, "directories on the way keep what they are");
    test_check(has_flag("u/big/a", "trusted.overlay.impure"), "and are marked impure");
    reads("u/big/a/f", "deep");
    test_check_eq("chown", chown("m/keep", 33, 44), 0);
    s = st("u/keep");
    test_check((s.st_mode & 07777) == 0640 && s.st_uid == 33, "mode %o, owner %d", s.st_mode, (int) s.st_uid);
    test_check(getxattr("u/keep", "user.k", value, 8) == 1 && value[0] == 'v', "attributes are copied");
    test_check(s.st_mtime == st("l1/keep").st_mtime, "and the time of the last write");

    put("m/h1", "one");
    reads("m/h2", "hard");
    test_check_eq("st_nlink of a hard link copied up", st("m/h1").st_nlink, 1);
    test_check_eq("link of a lower file", link("m/h2", "m/h3"), 0);
    test_check(st("m/h2").st_nlink == 2 && st("m/h2").st_ino == st("m/h3").st_ino, "two names, one file");
    unlink("m/h3");
    test_check_eq("truncate", truncate("m/tr", 5), 0);
    reads("m/tr", "trunc");
    test_check_eq("lchown of a symlink", lchown("m/ln", 3, 4), 0);
    test_check(readlink("u/ln", value, 8) == 1 && value[0] == 'f' && st("m/ln").st_uid == 3, "is copied as one");

    test_check_eq("setting trusted.overlay.opaque", setxattr("m/b", "trusted.overlay.opaque", "z", 1, 0), 0);
    test_check(getxattr("m/b", "trusted.overlay.opaque", value, 8) == 1 && value[0] == 'z', "it reads back");
    test_check(getxattr("u/b", "trusted.overlay.overlay.opaque", value, 8) == 1, "kept under a name of its own");
    test_check_eq("removing it", removexattr("m/b", "trusted.overlay.opaque"), 0);
}

static void check_removing(void) {
    test_check_eq("unlink of a lower file", unlink("m/f"), 0);
    test_check(is_whiteout("u/f"), "leaves a whiteout");
    reads("m/f", "<none>"); reads("l2/f", "f2");
    put("m/f", "new");
    reads("m/f", "new");
    test_check(S_ISREG(st("u/f").st_mode), "a new file takes its place");
    put("m/up", "1");
    unlink("m/up");
    test_check(access("u/up", F_OK) != 0 && !is_whiteout("u/up"), "an upper file leaves nothing");
    test_check_errno("rmdir with a file in it", rmdir("m/gone"), ENOTEMPTY);
    unlink("m/gone/q");
    test_check_eq("rmdir once empty", rmdir("m/gone"), 0);
    test_check_eq("mkdir there again", mkdir("m/gone", 0755), 0);
    lists("m/gone", "");
    test_check(has_flag("u/gone", "trusted.overlay.opaque"), "it hides the lower directory");
    test_check_errno("mknod of a whiteout", mknod("m/wh", S_IFCHR, 0), EPERM);

    // A lower file without a name is read as ever, and has nowhere to be
    // copied to.
    int fd = open("m/un", O_RDONLY);
    unlink("m/un");
    test_check(strcmp(get_fd(fd), "unlinked") == 0, "an unlinked lower file is still read");
    test_check_errno("fchmod of it", fchmod(fd, 0600), EEXIST);
    close(fd);
    fd = open("m/f", O_RDWR);
    unlink("m/f");
    struct stat s = {0};
    test_check(fchmod(fd, 0600) == 0 && fstat(fd, &s) == 0, "fchmod of an unlinked upper file");
    test_check((s.st_mode & 07777) == 0600 && s.st_nlink == 0, "mode %o, %d links", s.st_mode, (int) s.st_nlink);
    close(fd);
    put("m/f", "new");
}

static int exchange(const char *a, const char *b) {
    return (int) syscall(SYS_renameat2, AT_FDCWD, a, AT_FDCWD, b, 2);
}

static void check_renaming(void) {
    test_check_eq("rename of a lower file", rename("m/b", "m/b9"), 0);
    reads("m/b9", "b1");
    test_check(is_whiteout("u/b"), "leaves a whiteout");
    test_check_errno("rename of a lower directory", rename("m/moved", "m/moved2"), EXDEV);
    test_check_errno("rename of a merged one", rename("m/d", "m/d9"), EXDEV);
    mkdir("m/n", 0755);
    put("m/n/k", "k");
    int fd = open("m/n/k", O_RDONLY);
    test_check_eq("rename of an upper directory", rename("m/n", "m/n2"), 0);
    char link[64], to[4096];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t len = readlink(link, to, sizeof(to) - 1);
    to[len > 0 ? len : 0] = '\0';
    test_check(len > 8 && strcmp(to + len - 7, "/m/n2/k") == 0, "a file open in it goes along: %s", to);
    close(fd);
    test_check_errno("over a lower directory with files", rename("m/n2", "m/full"), ENOTEMPTY);
    test_check_eq("over an empty lower directory", rename("m/n2", "m/empty"), 0);
    lists("m/empty", "k");
    test_check(has_flag("u/empty", "trusted.overlay.opaque"), "it hides that one");
    put("m/one", "1");
    mkdir("m/dir1", 0755);
    put("m/dir1/k", "k1");
    test_check_eq("RENAME_EXCHANGE with a lower file", exchange("m/one", "m/full/z"), 0);
    reads("m/one", "z"); reads("m/full/z", "1");
    test_check_eq("of a file and a directory", exchange("m/one", "m/dir1"), 0);
    reads("m/one/k", "k1"); reads("m/dir1", "z");
    test_check_errno("of a lower directory", exchange("m/moved", "m/one"), EXDEV);
    unlink("m/one/k"); rmdir("m/one"); unlink("m/dir1");
    test_check_errno("RENAME_WHITEOUT", syscall(SYS_renameat2, AT_FDCWD, "m/b9", AT_FDCWD, "m/b8", 4), EINVAL);
    test_check_errno("a file over a directory", rename("m/b9", "m/d"), EISDIR);
    test_check_errno("a directory over a file", rename("m/empty", "m/b9"), ENOTDIR);
}

static void *open_reader(void *arg) {
    return (void *) (long) open(arg, O_RDONLY);
}

static void check_fifo(void) {
    // One FIFO, before and after it is copied up.
    pthread_t thread;
    void *res;
    pthread_create(&thread, NULL, open_reader, "m/ff");
    int out = open("m/ff", O_WRONLY);
    pthread_join(thread, &res);
    int in = (int) (long) res;
    test_check(in >= 0 && out >= 0, "both ends open");
    test_check_eq("chmod of an open FIFO", chmod("m/ff", 0600), 0);
    int late = open("m/ff", O_WRONLY | O_NONBLOCK);
    test_check(late >= 0, "the copy's writer finds the reader");
    char buf[8] = "";
    test_check_eq("writing", write(late, "hi", 2), 2);
    struct pollfd p = {.fd = in, .events = POLLIN};
    test_check(poll(&p, 1, 2000) == 1 && read(in, buf, 8) == 2 && strcmp(buf, "hi") == 0, "it arrives: \"%s\"", buf);
    close(in); close(out); close(late);
}

static void check_mapping(void) {
    int fd = open("m/map", O_RDWR | O_CREAT, 0644);
    char *p = MAP_FAILED;
    if (ftruncate(fd, 8192) == 0)
        p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    test_check(p != MAP_FAILED, "a shared mapping: %s", strerror(errno));
    if (p != MAP_FAILED) {
        strcpy(p + 4096, "mapped");
        msync(p, 8192, MS_SYNC);
        char buf[8] = "";
        test_check(pread(fd, buf, 7, 4096) == 7 && strcmp(buf, "mapped") == 0, "is the file");
        munmap(p, 8192);
    }
    close(fd);
}

// Many at once: names made, moved and removed in one lower directory, while one
// large lower file is copied up by two writers and read throughout.
#define BIG (3 * 1024 * 1024)
static void check_together(void) {
    pid_t pids[7];
    for (int i = 0; i < 7; i++) {
        if ((pids[i] = fork()) != 0)
            continue;
        int bad = 0;
        char a[64], b[64];
        for (int n = 0; i < 4 && n < 40; n++) {
            snprintf(a, sizeof(a), "m/full/%d.%d", i, n);
            snprintf(b, sizeof(b), "m/full/%d.%d.moved", i, n);
            int fd = open(a, O_WRONLY | O_CREAT | O_EXCL, 0644);
            bad += fd < 0 || write(fd, "x", 1) != 1;
            close(fd);
            bad += rename(a, b) != 0 || access(a, F_OK) == 0 || access(b, F_OK) != 0;
            bad += n % 2 && unlink(b) != 0;
        }
        if (i == 4 || i == 5) {
            int fd = open("m/large", O_RDWR);
            bad += fd < 0 || pwrite(fd, i == 4 ? "4" : "5", 1, i) != 1;
        }
        if (i == 6) {
            static char buf[65536];
            int fd = open("m/large", O_RDONLY);
            for (int pass = 0; pass < 4; pass++) {
                off_t at = 0;
                for (ssize_t got; (got = pread(fd, buf, sizeof(buf), at)) > 0; at += got)
                    for (ssize_t k = 0; k < got; k += 512)
                        bad += buf[k] != (char) ('A' + ((at + k) / 512) % 26);
                bad += at != BIG;
            }
        }
        _exit(bad != 0);
    }
    for (int i = 0; i < 7; i++) {
        int status;
        waitpid(pids[i], &status, 0);
        test_check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "process %d of the crowd, status %#x", i, status);
    }
    int n = 0;
    DIR *dir = opendir("m/full");
    while (readdir(dir) != NULL)
        n++;
    closedir(dir);
    test_check_eq("names left", n, 4 * 20 + 3);
    int fd = open("m/large", O_RDONLY);
    char buf[8] = "";
    test_check(pread(fd, buf, 6, 0) == 6 && buf[4] == '4' && buf[5] == '5', "both writes are in: %s", buf);
    close(fd);
}

static void refused(const char *what, const char *options, int want) {
    int r = mount_it(options);
    test_check_errno(what, r, want);
    if (r == 0)
        umount("m");
}

static void check_mounting(void) {
    refused("no options", "", EINVAL);
    refused("one lower directory alone", "lowerdir=l1", EINVAL);
    refused("no workdir", "lowerdir=l1,upperdir=u", EINVAL);
    refused("workdir the same as upperdir", "lowerdir=l1,upperdir=u,workdir=u", EINVAL);
    refused("a lower directory that is not there", "lowerdir=nothere,upperdir=u,workdir=w", ENOENT);
    refused("a lower directory twice", "lowerdir=l1:l1,upperdir=u,workdir=w", ELOOP);
    refused("one inside another", "lowerdir=l1:l1/d,upperdir=u,workdir=w", ELOOP);
    refused("an option there is not", LAYERS ",nonsense=1", EINVAL);

    test_check_eq("lower directories alone", mount_it("lowerdir=l2:l1"), 0);
    reads("m/f", "f2");
    test_check_errno("creating there", open("m/new", O_CREAT | O_WRONLY, 0644), EROFS);
    test_check_errno("unlink there", unlink("m/a"), EROFS);
    test_check_errno("making it writable", mount("", "m", "", MS_REMOUNT, ""), EROFS);
    umount("m");

    // An overlay as a layer of one, and a directory with the characters options
    // are made of.
    mkdir("a:b,c", 0755);
    put("a:b,c/s", "special");
    mkdir("m2", 0755);
    test_check_eq("escapes", mount("overlay", "m2", "overlay", 0, "lowerdir=a\\:b\\,c:l1"), 0);
    reads("m2/s", "special");
    test_check_eq("an overlay below", mount_it("lowerdir=m2,upperdir=u,workdir=w"), 0);
    reads("m/s", "special");
    umount("m");
    umount("m2");

    // The mount a layer is on may go; the layer stays.
    mkdir("t", 0755);
    test_check_eq("a tmpfs", mount("t", "t", "tmpfs", 0, ""), 0);
    mkdir("t/l", 0755);
    put("t/l/on", "tmpfs");
    test_check_eq("with a layer on it", mount_it("lowerdir=t/l,upperdir=u,workdir=w"), 0);
    test_check_eq("is unmounted", umount("t"), 0);
    reads("m/on", "tmpfs");
    int fd = open("m/on", O_RDONLY);
    test_check_errno("umount with a file open", umount("m"), EBUSY);
    close(fd);
    test_check_eq("and without", umount("m"), 0);
}

static void check_redirects(void) {
    remove_tree("u"); remove_tree("w");
    mkdir("u", 0755); mkdir("w", 0755);
    test_check_eq("redirect_dir=on", mount_it(LAYERS ",redirect_dir=on"), 0);
    test_check_eq("rename of a merged directory", rename("m/d", "m/d9"), 0);
    lists("m/d9", "both sub x y");
    mkdir("m/d", 0755);
    lists("m/d", "");
    test_check_eq("into another directory", rename("m/big/a", "m/op/a"), 0);
    reads("m/op/a/f", "deep");
    umount("m");
    test_check_eq("mounted plainly", mount_it(LAYERS), 0);
    lists("m/d9", "both sub x y");
    reads("m/op/a/f", "deep");
    umount("m");
    char value[64] = "";
    getxattr("u/op/a", "trusted.overlay.redirect", value, sizeof(value) - 1);
    test_check(strcmp(value, "/big/a") == 0, "the redirect kept is \"%s\"", value);
}

static int run_on(const char *base, int tmpfs) {
    char dir[128];
    snprintf(dir, sizeof(dir), "%s.%d", base, (int) getpid());
    mkdir(dir, 0755);
    if (tmpfs && mount("t", dir, "tmpfs", 0, "") < 0) {
        rmdir(dir);
        return -1;
    }
    if (chdir(dir) < 0)
        return -1;
    make_layers();
    int fd = open("l1/large", O_WRONLY | O_CREAT, 0644);
    static char line[512];
    for (int i = 0; i < BIG / 512; i++) {
        memset(line, 'A' + i % 26, sizeof(line));
        if (write(fd, line, sizeof(line)) != sizeof(line))
            break;
    }
    close(fd);
    int res = 0;
    rename("l1/large", "large");
    if (mount_it(LAYERS) < 0) {
        res = -1;
        printf("overlayfs: no overlay on %s: %s\n", dir, strerror(errno));
    } else {
        check_reading();
        check_copy_up();
        check_removing();
        check_renaming();
        check_fifo();
        check_mapping();
        test_check_eq("umount", umount("m"), 0);
        // What was done is in the upper directory, for the next one.
        rename("large", "l1/large");
        test_check_eq("mounted again", mount_it(LAYERS), 0);
        reads("m/a", "AB"); reads("m/f", "new"); reads("m/b", "<none>"); reads("m/b9", "b1");
        lists("m/gone", ""); lists("m/empty", "k");
        check_together();
        test_check_eq("umount", umount("m"), 0);
        check_mounting();
        check_redirects();
    }
    if (chdir("/") == 0 && tmpfs)
        umount(dir);
    remove_tree(dir);
    return res;
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(test_watchdog_secs(90));
    umask(022);
    if (geteuid() != 0) {
        printf("overlayfs: SKIP (needs root to mount)\n");
        return 0;
    }
    // The upper directory cannot be on an overlay itself, which a container's
    // /tmp is.
    int tmp = run_on("/tmp/ovltest", 0);
    int mem = run_on("/tmp/ovltest-t", 1);
    if (mem < 0)
        test_check(0, "no overlay on a tmpfs");
    test_logf("layers in /tmp: %s\n", tmp < 0 ? "not possible here" : "done");
    return finish_suite("overlayfs");
}
