// open_tree, open_tree_attr and fspick (428, 467, 433), with move_mount: take a
// mount, or a copy of one that is nowhere yet, by descriptor, and put it
// somewhere. mount(8) works this way, and systemd sets up services with it.
//
// AOK answered ENOSYS, and both fell back to mount(2). Every answer here is what
// Linux 6.18 gave (this passes there). Needs root; skips otherwise.
//
// A bind mount also keeps its source's read-only, nosuid, nodev and noexec: in
// AOK a bind of a read-only mount could be written to.
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include "test_common.h"

#define CWD AT_FDCWD
#define CLONE 1
#define RECURSIVE 0x8000
#define EMPTY 0x1000
#define NOFOLLOW 0x100
#define FROM_EMPTY 4
#define TO_EMPTY 0x40

struct attr {
    uint64_t set, clear, propagation, userns;
};

static long tree(int dir, const char *path, unsigned flags) {
    return syscall(428, dir, path, flags);
}
static long move(int from, const char *path, int to, const char *to_path, unsigned flags) {
    return syscall(429, from, path, to, to_path, flags);
}
static long config(int fd, unsigned cmd, const char *key, const void *value, int aux) {
    return syscall(431, fd, cmd, key, value, aux);
}
static long pick(int dir, const char *path, unsigned flags) {
    return syscall(433, dir, path, flags);
}
static long setattr(int dir, const char *path, unsigned flags, struct attr a) {
    return syscall(442, dir, path, flags, &a, sizeof(a));
}
static long tree_attr(int dir, const char *path, unsigned flags, const void *a, unsigned long size) {
    return syscall(467, dir, path, flags, a, size);
}

static void ok(const char *what, long got) {
    test_check(got == 0, "%s: %ld (%s)", what, got, got < 0 ? strerror(errno) : "");
}
#define no test_check_errno

static int fd_of(const char *what, long got) {
    test_check(got >= 0, "%s: %ld (%s)", what, got, got < 0 ? strerror(errno) : "");
    return (int) got;
}
static int there(const char *path) {
    return access(path, F_OK) == 0;
}
static int create(int dir, const char *path) {
    int fd = openat(dir, path, O_CREAT | O_WRONLY, 0600);
    if (fd >= 0)
        close(fd);
    return fd < 0 ? -1 : 0;
}
static const char *link_of(int fd) {
    static char buf[300];
    char name[40];
    snprintf(name, sizeof(name), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(name, buf, sizeof(buf) - 1);
    buf[n < 0 ? 0 : n] = 0;
    return buf;
}
static char top[] = "/tmp/mtreeXXXXXX";
// The options (`which` 0) or the propagation (1) mountinfo shows for the last
// mount at top/path, or "" if there is none.
static const char *shown(const char *path, int which) {
    static char out[200];
    char want[200], line[1000], point[400], opts[200], tag[200];
    snprintf(want, sizeof(want), "%s/%s", top, path);
    out[0] = 0;
    FILE *f = fopen("/proc/self/mountinfo", "r");
    while (f != NULL && fgets(line, sizeof(line), f))
        if (sscanf(line, "%*s %*s %*s %*s %399s %199s %199s", point, opts, tag) == 3 && strcmp(point, want) == 0)
            snprintf(out, sizeof(out), "%s", which ? tag : opts);
    if (f != NULL)
        fclose(f);
    return out;
}
// The settings statvfs says a mount has, of `all`.
static unsigned long all = ST_RDONLY | ST_NOEXEC | ST_NOSUID | ST_NODEV;
static unsigned long settings(const char *path) {
    struct statvfs s;
    return statvfs(path, &s) == 0 ? s.f_flag & all : -1UL;
}
static void gone(const char *what, const char *path) {
    ok(what, umount2(path, MNT_DETACH));
}

// top/a holds af and the mounts a/s (with `in`) and nothing at a/d.
static void test_open(void) {
    int fd = fd_of("without CLONE", tree(CWD, "a", 0));
    test_check((fcntl(fd, F_GETFL) & O_PATH) && fcntl(fd, F_GETFD) == 0, "an O_PATH descriptor");
    char want[200];
    snprintf(want, sizeof(want), "%s/a", top);
    test_check(strcmp(link_of(fd), want) == 0, "of the directory: %s", link_of(fd));
    int e = fd_of("with CLOEXEC", tree(CWD, "a", O_CLOEXEC));
    test_check(fcntl(e, F_GETFD) == FD_CLOEXEC, "close on exec");
    close(e);
    no("RECURSIVE without CLONE", tree(CWD, "a", RECURSIVE), EINVAL);
    no("an unknown flag", tree(CWD, "a", 0x10000), EINVAL);
    no("another", tree(CWD, "a", 2), EINVAL);
    no("no such path", tree(CWD, "nope", CLONE), ENOENT);
    no("an empty path", tree(CWD, "", CLONE), ENOENT);
    no("a bad path pointer", tree(CWD, (char *) 1, CLONE), EFAULT);
    no("a bad descriptor", tree(-1, "", CLONE | EMPTY), EBADF);
    no("below a file", tree(CWD, "f/x", CLONE), ENOTDIR);
    close(fd_of("a clone of a descriptor", tree(fd, "", CLONE | EMPTY)));
    close(fd_of("the working directory", tree(CWD, "", EMPTY)));
    int l = fd_of("a link itself", tree(CWD, "la", NOFOLLOW));
    struct stat st;
    test_check(fstat(l, &st) == 0 && S_ISLNK(st.st_mode), "it is a link: %o", st.st_mode);
    close(l);
    close(fd);
    int p[2];
    test_check(pipe(p) == 0, "pipe");
    close(fd_of("a pipe", tree(p[0], "", EMPTY)));
    no("a clone of a pipe", tree(p[0], "", EMPTY | CLONE), EINVAL);
    close(p[0]);
    close(p[1]);
}

static void test_clone(void) {
    int c = fd_of("clone", tree(CWD, "a", CLONE | O_CLOEXEC));
    test_check(strcmp(link_of(c), "/") == 0, "it is nowhere: %s", link_of(c));
    test_check(faccessat(c, "af", F_OK, 0) == 0, "its files are there");
    test_check(faccessat(c, "s/in", F_OK, 0) < 0 && faccessat(c, "s/under", F_OK, 0) == 0, "what a/s covers is");
    ok("a file made in it", create(c, "new"));
    test_check(there("a/new"), "is in the original too");
    ok("fchdir", fchdir(c));
    test_check(there("af") && !there("../f"), ".. stays inside");
    test_check(chdir(top) == 0, "back");
    close(fd_of("a clone of it", tree(c, "", CLONE | EMPTY)));
    close(fd_of("a clone of a directory in it", tree(c, "d", CLONE)));

    no("a directory onto a file", move(c, "", CWD, "f", FROM_EMPTY), EINVAL);
    no("an empty path without the flag", move(c, "", CWD, "t", 0), ENOENT);
    no("onto nothing", move(c, "", CWD, "nope", FROM_EMPTY), ENOENT);
    no("onto a bad pointer", move(c, "", CWD, NULL, FROM_EMPTY), EFAULT);
    no("an unknown flag", move(c, "", CWD, "t", FROM_EMPTY | 0x80), EINVAL);
    no("another", move(c, "", CWD, "t", FROM_EMPTY | 0x400), EINVAL);
    no("an empty target without the flag", move(c, "", CWD, "", FROM_EMPTY), ENOENT);
    ok("put it at t", move(c, "", CWD, "t", FROM_EMPTY));
    test_check(there("t/af") && !there("t/s/in"), "there it is");
    test_check(strstr(link_of(c), "/t") != NULL, "the descriptor knows: %s", link_of(c));
    ok("move it on to u", move(c, "", CWD, "u", FROM_EMPTY));
    test_check(!there("t/af") && there("u/af"), "it moved");
    no("umount, with the descriptor open", umount("u"), EBUSY);
    close(c);
    ok("umount, with it closed", umount("u"));

    c = fd_of("clone", tree(CWD, "a", CLONE));
    int to = open("t", O_PATH), here = open(".", O_PATH);
    ok("onto a descriptor", move(c, "", to, "", FROM_EMPTY | TO_EMPTY));
    test_check(shown("t", 0)[0] != 0, "it is at t");
    close(c);
    close(to);
    gone("and away", "t");
    c = fd_of("clone", tree(CWD, "a", CLONE));
    ok("no path at all, onto one under a descriptor", move(c, NULL, here, "t", FROM_EMPTY));
    close(c);
    close(here);
    ok("umount", umount("t"));
}

static void test_recursive(void) {
    int c = fd_of("recursive clone", tree(CWD, "a", CLONE | RECURSIVE));
    int in = openat(c, "s/in", O_RDONLY);
    test_check(in >= 0, "a/s came with it");
    close(c);
    char b[8] = "";
    test_check(read(in, b, 8) == 2 && b[0] == 'i', "a file stays open when the clone is dropped");
    close(in);

    c = fd_of("recursive clone", tree(CWD, "a", CLONE | RECURSIVE));
    ok("all of it read-only", setattr(c, "", EMPTY | RECURSIVE, (struct attr) {.set = 1}));
    no("the top", create(c, "q"), EROFS);
    no("and the mount below", create(c, "s/q"), EROFS);
    ok("put it at t", move(c, "", CWD, "t", FROM_EMPTY));
    close(c);
    test_check(there("t/s/in") && strncmp(shown("t/s", 0), "ro", 2) == 0, "with the one below: %s", shown("t/s", 0));
    ok("the original is not", create(CWD, "a/s/q"));
    no("a mount into itself", move(CWD, "t", CWD, "t/d", 0), ELOOP);
    no("what is no mount", move(CWD, "a/d", CWD, "u", 0), EINVAL);
    no("a directory onto a file, by path", move(CWD, "t", CWD, "f", 0), EINVAL);
    ok("by path", move(CWD, "t", CWD, "u", 0));
    test_check(!there("t/af") && there("u/s/in"), "it moved with the one below");
    ok("the one below alone", move(CWD, "u/s", CWD, "t", 0));
    test_check(there("t/in") && !there("u/s/in"), "it moved");
    ok("umount", umount("t"));
    ok("umount", umount("u"));
}

static void test_files(void) {
    int c = fd_of("clone of a file", tree(CWD, "f", CLONE));
    no("a file onto a directory", move(c, "", CWD, "t", FROM_EMPTY), EINVAL);
    ok("a file onto a file", move(c, "", CWD, "g", FROM_EMPTY));
    close(c);
    char b[8] = "";
    int g = open("g", O_RDONLY);
    test_check(read(g, b, 7) >= 1 && b[0] == 'f', "g holds f's text: %s", b);
    close(g);
    ok("umount", umount("g"));
}

static void test_kinds(void) {
    ok("unbindable", mount(NULL, "a/s", NULL, MS_UNBINDABLE, NULL));
    no("a clone of that", tree(CWD, "a/s", CLONE), EINVAL);
    int c = fd_of("a clone of what is above", tree(CWD, "a", CLONE | RECURSIVE));
    test_check(faccessat(c, "s/in", F_OK, 0) < 0, "leaves it out");
    close(c);

    ok("shared", mount(NULL, "a/s", NULL, MS_SHARED, NULL));
    c = fd_of("a clone of that", tree(CWD, "a/s", CLONE));
    ok("at t", move(c, "", CWD, "t", FROM_EMPTY));
    close(c);
    char peer[200];
    snprintf(peer, sizeof(peer), "%s", shown("a/s", 1));
    test_check(strncmp(peer, "shared:", 7) == 0 && strcmp(shown("t", 1), peer) == 0, "is a peer: %s, %s", peer, shown("t", 1));
    ok("a directory", mkdir("a/s/k", 0755));
    ok("a mount in one", mount("deep", "a/s/k", "tmpfs", 0, NULL));
    test_check(shown("t/k", 0)[0] != 0, "is in the other");
    no("and cannot be moved out", move(CWD, "a/s/k", CWD, "u", 0), EINVAL);
    ok("umount in one", umount("a/s/k"));
    test_check(shown("t/k", 0)[0] == 0, "is for both");
    ok("umount", umount("t"));
    ok("private", mount(NULL, "a/s", NULL, MS_PRIVATE, NULL));
    rmdir("a/s/k");

    // What a mount is set to goes with its clone, and with a bind.
    unsigned long set = MS_RDONLY | MS_NOEXEC | MS_NOSUID | MS_NODEV;
    ok("read-only", mount(NULL, "a/s", NULL, MS_REMOUNT | MS_BIND | set, NULL));
    c = fd_of("clone", tree(CWD, "a/s", CLONE));
    ok("at t", move(c, "", CWD, "t", FROM_EMPTY));
    close(c);
    test_check_eq("a clone keeps them", settings("t"), all);
    ok("umount", umount("t"));
    ok("bind", mount("a/s", "t", NULL, MS_BIND, NULL));
    test_check_eq("a bind keeps them", settings("t"), all);
    no("writing to it", create(CWD, "t/x"), EROFS);
    ok("umount", umount("t"));
    ok("recursive bind", mount("a", "t", NULL, MS_BIND | MS_REC, NULL));
    test_check_eq("so does one below", settings("t/s"), all);
    test_check_eq("and the top has none", settings("t"), 0);
    gone("and away", "t");
    ok("read-write again", mount(NULL, "a/s", NULL, MS_REMOUNT | MS_BIND, NULL));

    c = fd_of("the mount itself", tree(CWD, "a/s", 0));
    no("umount, with that open", umount("a/s"), EBUSY);
    gone("a lazy umount", "a/s");
    no("it is not put back", move(c, "", CWD, "t", FROM_EMPTY), EINVAL);
    no("nor cloned", tree(c, "", CLONE | EMPTY), EINVAL);
    close(c);
    ok("another", mount("asub", "a/s", "tmpfs", 0, NULL));
}

static void test_attr(void) {
    struct attr a = {.set = 1};
    int c = fd_of("a read-only clone", tree_attr(CWD, "a", CLONE, &a, sizeof(a)));
    no("it is", create(c, "zz"), EROFS);
    ok("the original is not", create(CWD, "a/zz"));
    close(c);
    close(fd_of("a mount, made read-only", tree_attr(CWD, "a/s", 0, &a, sizeof(a))));
    no("it is", create(CWD, "a/s/zz"), EROFS);
    a = (struct attr) {.clear = 1};
    close(fd_of("and back", tree_attr(CWD, "a/s", 0, &a, sizeof(a))));
    ok("it is", create(CWD, "a/s/zz"));
    close(fd_of("no attributes", tree_attr(CWD, "a", CLONE, NULL, 0)));
    no("8 bytes of them", tree_attr(CWD, "a", CLONE, &a, 8), EINVAL);
    no("0 bytes of them", tree_attr(CWD, "a", CLONE, &a, 0), EINVAL);
    no("32 bytes of none", tree_attr(CWD, "a", CLONE, NULL, 32), EINVAL);
}

static void test_pick(void) {
    close(fd_of("pick", pick(CWD, "a/s", 0)));
    no("what is no mount", pick(CWD, "a", 0), EINVAL);
    no("a file", pick(CWD, "f", 0), EINVAL);
    no("an unknown flag", pick(CWD, "a/s", 16), EINVAL);
    no("no such path", pick(CWD, "nope", 0), ENOENT);
    no("an empty path", pick(CWD, "", 0), ENOENT);
    int s = open("a/s", O_PATH);
    close(fd_of("a descriptor", pick(s, "", 8)));
    int k = fd_of("pick", pick(CWD, "a/s", 1));
    test_check(strstr(link_of(k), "[fscontext]") != NULL && fcntl(k, F_GETFD) == FD_CLOEXEC, "it is a context: %s", link_of(k));
    no("it is made already", config(k, 6, NULL, NULL, 0), EBUSY);
    no("and mounted", syscall(432, k, 0, 0), EBUSY);
    ok("ro", config(k, 0, "ro", NULL, 0));
    ok("reconfigure", config(k, 7, NULL, NULL, 0));
    no("it is", create(s, "x"), EROFS);
    ok("rw", config(k, 0, "rw", NULL, 0));
    ok("reconfigure", config(k, 7, NULL, NULL, 0));
    ok("it is", create(s, "x"));
    no("an option it does not have", config(k, 1, "bogus", "1", 0), EINVAL);
    close(k);
    close(s);

    int q = fd_of("fsopen", syscall(430, "tmpfs", 0));
    ok("create", config(q, 6, NULL, NULL, 0));
    int m = fd_of("fsmount", syscall(432, q, 0, 0));
    close(fd_of("a clone of that", tree(m, "", EMPTY | CLONE)));
    ok("mkdir", mkdirat(m, "dd", 0755));
    no("a directory in it is not a mount", move(m, "dd", CWD, "t", 0), EINVAL);
    close(m);
    close(q);
}

static void test_unprivileged(void) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        failures_total = 0;
        test_check(setgid(1000) == 0 && setuid(1000) == 0, "give up root");
        close(fd_of("no clone, no privilege", tree(CWD, "a", 0)));
        no("a clone", tree(CWD, "a", CLONE), EPERM);
        no("bad flags come first", tree(CWD, "a", RECURSIVE), EINVAL);
        no("fspick", pick(CWD, "a/s", 0), EPERM);
        no("and nothing before that", pick(CWD, "nope", 99), EPERM);
        no("move_mount", move(CWD, "a/s", CWD, "t", 0), EPERM);
        fflush(stdout);
        _exit(failures_total != 0);
    }
    int status;
    test_check(waitpid(pid, &status, 0) == pid && status == 0, "the unprivileged part: %x", status);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    TEST_SKIP_IF_FOREIGN_PROC("mount_tree_calls");
    alarm(test_watchdog_secs(60));
    if (geteuid() != 0) {
        printf("mount_tree_calls: SKIP (needs root)\n");
        return 0;
    }
    if (mkdtemp(top) == NULL || mount("mtree", top, "tmpfs", 0, NULL) != 0 || chdir(top) != 0) {
        printf("mount_tree_calls: SKIP (cannot mount: %s)\n", strerror(errno));
        return 0;
    }
    ok("private", mount(NULL, top, NULL, MS_PRIVATE, NULL));
    chmod(".", 0755);
    mkdir("a", 0755), mkdir("a/s", 0755), mkdir("a/d", 0755), mkdir("t", 0755), mkdir("u", 0755);
    ok("files", create(CWD, "a/af") | create(CWD, "a/s/under") | create(CWD, "g") | symlink("a", "la"));
    ok("a mount in a", mount("asub", "a/s", "tmpfs", 0, NULL));
    int f = open("f", O_CREAT | O_WRONLY, 0644), in = open("a/s/in", O_CREAT | O_WRONLY, 0644);
    test_check(write(f, "f", 1) == 1 && write(in, "in", 2) == 2, "text");
    close(f);
    close(in);

    test_open();
    test_clone();
    test_recursive();
    test_files();
    test_kinds();
    test_attr();
    test_pick();
    test_unprivileged();

    test_check(chdir("/") == 0 && umount2(top, MNT_DETACH) == 0, "clean up: %s", strerror(errno));
    rmdir(top);
    return finish_suite("mount_tree_calls");
}
