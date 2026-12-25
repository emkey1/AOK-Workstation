// posix_acl.c -- POSIX access control lists: what setfacl and getfacl do.
//
// AOK answered EOPNOTSUPP for both of the attributes an ACL is kept in, so
// setfacl failed on every file and systemd-tmpfiles' a+ lines with it. Having
// them is mostly not about the attributes: an ACL is asked by every permission
// check, set by chmod, and given to what is created in a directory with a
// default one, in place of the umask.
//
// Every expectation was measured on Linux 6.12, as root, on ext4 and on tmpfs.
// The set runs in /tmp (fakefs in an AOK root) and in a tmpfs it mounts.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <stdint.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>
#include "test_common.h"

#define ACCESS "system.posix_acl_access"
#define DEFAULT "system.posix_acl_default"

enum { UOBJ = 1, USER = 2, GOBJ = 4, GROUP = 8, MASK = 0x10, OTHER = 0x20 };
#define NOID 0xffffffffu

// The people of the test: none need be in /etc/passwd.
#define OWNER 2001
#define ANN 2002
#define BOB 2003
#define TEAM 2101
#define CREW 2102
#define NOGROUP 2199

struct entry { uint16_t tag, perm; uint32_t id; };
struct acl { uint32_t version; struct entry e[12]; };
#define ACL(...) (struct acl) {2, {__VA_ARGS__}}

static size_t acl_size(const struct acl *a) {
    size_t n = 0;
    while (n < 12 && a->e[n].tag != 0)
        n++;
    return 4 + 8 * n;
}

static const char *where;
static char base[200];
static char paths[4][400];
static const char *P(int slot, const char *sub) {
    snprintf(paths[slot], sizeof(paths[slot]), "%s/%s", base, sub);
    return paths[slot];
}

static void ck(const char *what, long got, long want) {
    char label[200];
    snprintf(label, sizeof(label), "%s: %s", where, what);
    test_check_eq(label, got, want);
}

static long rv(long r) {
    return r < 0 ? -errno : r;
}

static long put(const char *path, const char *name, struct acl a) {
    return rv(setxattr(path, name, &a, acl_size(&a), 0));
}

static long mode_of(const char *path) {
    struct stat st;
    return lstat(path, &st) < 0 ? -errno : (long) (st.st_mode & 07777);
}

// 1 if the file's ACL is exactly this one, 0 if another, -errno for none.
static long has(const char *path, const char *name, struct acl a) {
    char buf[200];
    ssize_t n = getxattr(path, name, buf, sizeof(buf));
    if (n < 0)
        return -errno;
    return (size_t) n == acl_size(&a) && memcmp(buf, &a, (size_t) n) == 0;
}

static void make(const char *path, mode_t mode, uid_t uid, gid_t gid) {
    unlink(path);
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || write(fd, "#!/bin/sh\nexit 0\n", 17) != 17 || fchown(fd, uid, gid) < 0 || fchmod(fd, mode) < 0)
        test_check(0, "%s: could not make %s: %s", where, path, strerror(errno));
    close(fd);
}

static void make_dir(const char *path, mode_t mode, uid_t uid, gid_t gid) {
    if (mkdir(path, 0700) < 0 || chown(path, uid, gid) < 0 || chmod(path, mode) < 0)
        test_check(0, "%s: could not make %s: %s", where, path, strerror(errno));
}

// What `fn` returns to someone else, in one group of their own and maybe one
// more.
typedef long (*deed)(const char *path);
static long as(uid_t uid, gid_t extra, deed fn, const char *path) {
    int p[2];
    if (pipe(p) < 0)
        return -9999;
    pid_t pid = fork();
    if (pid == 0) {
        long r = -9998;
        if (setgroups(extra != 0, &extra) == 0 && setresgid(NOGROUP, NOGROUP, NOGROUP) == 0 &&
                setresuid(uid, uid, uid) == 0)
            r = fn(path);
        _exit(write(p[1], &r, sizeof(r)) == sizeof(r) ? 0 : 1);
    }
    close(p[1]);
    long r = -9997;
    if (read(p[0], &r, sizeof(r)) != sizeof(r))
        r = -9997;
    close(p[0]);
    waitpid(pid, NULL, 0);
    return r;
}

static long open_as(const char *path, int flags) {
    int fd = open(path, flags);
    if (fd < 0)
        return -errno;
    close(fd);
    return 0;
}
static long d_read(const char *path) { return open_as(path, O_RDONLY); }
static long d_write(const char *path) { return open_as(path, O_WRONLY); }
static long d_rdwr(const char *path) { return open_as(path, O_RDWR); }
static long d_access_r(const char *path) { return rv(access(path, R_OK)); }
static long d_access_w(const char *path) { return rv(access(path, W_OK)); }
static long d_eaccess_w(const char *path) { return rv(faccessat(AT_FDCWD, path, W_OK, AT_EACCESS)); }
static long d_access_rw(const char *path) { return rv(access(path, R_OK | W_OK)); }
static long d_chdir(const char *path) { return rv(chdir(path)); }
static long d_touch(const char *path) { return rv(utimensat(AT_FDCWD, path, NULL, 0)); }
static long d_truncate(const char *path) { return rv(truncate(path, 4)); }
static long d_mkdir(const char *path) { return rv(mkdir(path, 0700)); }
static long d_rmdir(const char *path) { return rv(rmdir(path)); }
static long d_creat(const char *path) { return open_as(path, O_WRONLY | O_CREAT | O_EXCL); }
static long d_unlink(const char *path) { return rv(unlink(path)); }
static long d_getacl(const char *path) { return rv(getxattr(path, ACCESS, NULL, 0)); }
static long d_setacl(const char *path) {
    return put(path, ACCESS, ACL({UOBJ, 6, NOID}, {USER, 7, ANN}, {GOBJ, 4, NOID}, {MASK, 7, NOID}, {OTHER, 0, NOID}));
}
static long d_rmacl(const char *path) { return rv(removexattr(path, ACCESS)); }
static long d_watch(const char *path) {
    int fd = inotify_init();
    int wd = inotify_add_watch(fd, path, IN_MODIFY);
    return wd < 0 ? -errno : 0;
}
static long d_exec(const char *path) {
    pid_t pid = fork();
    if (pid == 0) {
        execl(path, path, (char *) NULL);
        _exit(errno);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return -WEXITSTATUS(status);
}
static long d_connect(const char *path) {
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    return rv(connect(fd, (struct sockaddr *) &addr, sizeof(addr)));
}

static int listen_at(const char *path) {
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (bind(fd, (struct sockaddr *) &addr, sizeof(addr)) < 0 || listen(fd, 4) < 0)
        return -errno;
    return fd;
}

static void check_attribute(void) {
    const char *f = P(0, "f"), *d = P(1, "d"), *l = P(2, "l");
    make(f, 0640, OWNER, TEAM);
    make_dir(d, 0750, OWNER, TEAM);
    if (symlink("f", l) < 0)
        ck("symlink", -errno, 0);
    struct acl a = ACL({UOBJ, 6, NOID}, {USER, 7, ANN}, {GOBJ, 4, NOID}, {GROUP, 6, CREW}, {MASK, 6, NOID}, {OTHER, 0, NOID});
    char buf[200];

    ck("get none", rv(getxattr(f, ACCESS, buf, sizeof(buf))), -ENODATA);
    ck("get no default", rv(getxattr(d, DEFAULT, buf, sizeof(buf))), -ENODATA);
    ck("list none", rv(listxattr(f, buf, sizeof(buf))), 0);
    ck("remove one that is not there", rv(removexattr(f, ACCESS)), 0);
    ck("set", put(f, ACCESS, a), 0);
    ck("  is what was set", has(f, ACCESS, a), 1);
    ck("  its size alone", rv(getxattr(f, ACCESS, NULL, 0)), (long) acl_size(&a));
    ck("  in too small a buffer", rv(getxattr(f, ACCESS, buf, 20)), -ERANGE);
    ck("  the mode's group bits are the mask", mode_of(f), 0660);
    ck("  it is listed", rv(listxattr(f, buf, sizeof(buf))), sizeof(ACCESS));
    ck("  by that name", strcmp(buf, ACCESS), 0);
    ck("  and the size of the list", rv(listxattr(f, NULL, 0)), sizeof(ACCESS));
    ck("set with XATTR_CREATE, there", rv(setxattr(f, ACCESS, &a, acl_size(&a), XATTR_CREATE)), 0);
    ck("remove", rv(removexattr(f, ACCESS)), 0);
    ck("  gone", rv(getxattr(f, ACCESS, buf, sizeof(buf))), -ENODATA);
    ck("  the mode stays", mode_of(f), 0660);
    ck("set with XATTR_REPLACE, not there", rv(setxattr(f, ACCESS, &a, acl_size(&a), XATTR_REPLACE)), 0);
    ck("  is set", has(f, ACCESS, a), 1);
    ck("set nothing", rv(setxattr(f, ACCESS, "", 0, 0)), 0);
    ck("  removes", rv(getxattr(f, ACCESS, buf, sizeof(buf))), -ENODATA);
    put(f, ACCESS, a);
    ck("set a header alone", rv(setxattr(f, ACCESS, &a, 4, 0)), 0);
    ck("  removes", rv(getxattr(f, ACCESS, buf, sizeof(buf))), -ENODATA);

    // One that is no more than a mode is the mode.
    ck("set user, group, other", put(f, ACCESS, ACL({UOBJ, 7, NOID}, {GOBJ, 5, NOID}, {OTHER, 1, NOID})), 0);
    ck("  is a chmod", mode_of(f), 0751);
    ck("  and is not kept", rv(getxattr(f, ACCESS, buf, sizeof(buf))), -ENODATA);
    ck("set with a mask and no more", put(f, ACCESS, ACL({UOBJ, 7, NOID}, {GOBJ, 5, NOID}, {MASK, 1, NOID}, {OTHER, 1, NOID})), 0);
    ck("  is kept", rv(getxattr(f, ACCESS, buf, sizeof(buf))), 36);
    ck("  and its mask shows", mode_of(f), 0711);

    // Through a descriptor, and past a name the ids of the other tags have.
    int fd = open(f, O_RDONLY);
    ck("fsetxattr", rv(fsetxattr(fd, ACCESS, &a, acl_size(&a), 0)), 0);
    ck("fgetxattr", rv(fgetxattr(fd, ACCESS, buf, sizeof(buf))), (long) acl_size(&a));
    ck("fchmod", rv(fchmod(fd, 0604)), 0);
    ck("  narrows the mask", has(f, ACCESS, ACL({UOBJ, 6, NOID}, {USER, 7, ANN}, {GOBJ, 4, NOID}, {GROUP, 6, CREW},
            {MASK, 0, NOID}, {OTHER, 4, NOID})), 1);
    ck("fremovexattr", rv(fremovexattr(fd, ACCESS)), 0);
    close(fd);
    ck("ids given for the others", put(f, ACCESS, ACL({UOBJ, 6, 5}, {USER, 4, ANN}, {GOBJ, 4, 6}, {MASK, 4, 7}, {OTHER, 0, 8})), 0);
    ck("  read as none", has(f, ACCESS, ACL({UOBJ, 6, NOID}, {USER, 4, ANN}, {GOBJ, 4, NOID}, {MASK, 4, NOID}, {OTHER, 0, NOID})), 1);

    // What is no ACL.
    static const struct { const char *what; struct acl a; size_t size; long want; } bad[] = {
        {"3 bytes", {2, {{0}}}, 3, -EINVAL},
        {"version 1", {1, {{UOBJ, 6, NOID}, {GOBJ, 4, NOID}, {OTHER, 0, NOID}}}, 28, -EOPNOTSUPP},
        {"half an entry", {2, {{UOBJ, 6, NOID}, {GOBJ, 4, NOID}, {OTHER, 0, NOID}}}, 24, -EINVAL},
        {"no other", {2, {{UOBJ, 6, NOID}, {GOBJ, 4, NOID}}}, 0, -EINVAL},
        {"no owner", {2, {{GOBJ, 6, NOID}, {OTHER, 4, NOID}}}, 0, -EINVAL},
        {"a user and no mask", {2, {{UOBJ, 6, NOID}, {USER, 6, ANN}, {GOBJ, 4, NOID}, {OTHER, 0, NOID}}}, 0, -EINVAL},
        {"a group and no mask", {2, {{UOBJ, 6, NOID}, {GOBJ, 4, NOID}, {GROUP, 6, CREW}, {OTHER, 0, NOID}}}, 0, -EINVAL},
        {"out of order", {2, {{UOBJ, 6, NOID}, {GOBJ, 4, NOID}, {USER, 6, ANN}, {MASK, 7, NOID}, {OTHER, 0, NOID}}}, 0, -EINVAL},
        {"two owners", {2, {{UOBJ, 6, NOID}, {UOBJ, 6, NOID}, {GOBJ, 4, NOID}, {OTHER, 0, NOID}}}, 0, -EINVAL},
        {"more than rwx", {2, {{UOBJ, 8, NOID}, {GOBJ, 4, NOID}, {OTHER, 0, NOID}}}, 0, -EINVAL},
        {"an unknown tag", {2, {{UOBJ, 6, NOID}, {GOBJ, 4, NOID}, {0x40, 0, NOID}, {OTHER, 0, NOID}}}, 0, -EINVAL},
        {"a user that is nobody", {2, {{UOBJ, 6, NOID}, {USER, 6, NOID}, {GOBJ, 4, NOID}, {MASK, 7, NOID}, {OTHER, 0, NOID}}}, 0, -EINVAL},
    };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        size_t size = bad[i].size != 0 ? bad[i].size : acl_size(&bad[i].a);
        ck(bad[i].what, rv(setxattr(f, ACCESS, &bad[i].a, size, 0)), bad[i].want);
    }
    ck("  none of which changed the one there", has(f, ACCESS, ACL({UOBJ, 6, NOID}, {USER, 4, ANN}, {GOBJ, 4, NOID},
            {MASK, 4, NOID}, {OTHER, 0, NOID})), 1);

    // A default ACL is a directory's, and is only for what is made in it.
    ck("default on a file", put(f, DEFAULT, a), -EACCES);
    ck("remove it from a file", rv(removexattr(f, DEFAULT)), 0);
    ck("get it from a file", rv(getxattr(f, DEFAULT, buf, sizeof(buf))), -ENODATA);
    ck("default on a directory", put(d, DEFAULT, a), 0);
    ck("  is what was set", has(d, DEFAULT, a), 1);
    ck("  and changes no mode", mode_of(d), 0750);
    ck("  nor the access ACL", rv(getxattr(d, ACCESS, buf, sizeof(buf))), -ENODATA);
    ck("  a small one is kept", put(d, DEFAULT, ACL({UOBJ, 7, NOID}, {GOBJ, 5, NOID}, {OTHER, 0, NOID})), 0);
    ck("  as it is", has(d, DEFAULT, ACL({UOBJ, 7, NOID}, {GOBJ, 5, NOID}, {OTHER, 0, NOID})), 1);
    ck("  remove", rv(removexattr(d, DEFAULT)), 0);

    ck("get from a symlink", rv(lgetxattr(l, ACCESS, buf, sizeof(buf))), -EOPNOTSUPP);
    ck("set on a symlink", rv(lsetxattr(l, ACCESS, &a, acl_size(&a), 0)), -EOPNOTSUPP);
    ck("remove from a symlink", rv(lremovexattr(l, ACCESS)), -EOPNOTSUPP);
    ck("system.posix_acl", rv(setxattr(f, "system.posix_acl", &a, acl_size(&a), 0)), -EOPNOTSUPP);

    struct stat before, after;
    stat(f, &before);
    struct timespec nap = {0, 30 * 1000 * 1000};
    nanosleep(&nap, NULL);
    put(f, ACCESS, a);
    stat(f, &after);
    ck("ctime moves", before.st_ctim.tv_sec != after.st_ctim.tv_sec || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec, 1);

    ck("chown", rv(chown(f, ANN, CREW)), 0);
    ck("  keeps it", has(f, ACCESS, a), 1);
    ck("rename", rv(rename(f, P(3, "f2"))), 0);
    ck("  keeps it", has(paths[3], ACCESS, a), 1);
}

static void check_permission(void) {
    const char *f = P(0, "g");
    // The owner has read alone; ANN has rw by name, CREW rw, TEAM (the file's
    // group) read, and everyone else read.
    make(f, 0600, OWNER, TEAM);
    ck("set", put(f, ACCESS, ACL({UOBJ, 4, NOID}, {USER, 6, ANN}, {USER, 0, BOB}, {GOBJ, 4, NOID}, {GROUP, 2, CREW},
            {MASK, 6, NOID}, {OTHER, 4, NOID})), 0);
    ck("owner reads", as(OWNER, 0, d_read, f), 0);
    ck("owner may not write", as(OWNER, CREW, d_write, f), -EACCES);
    ck("a user writes", as(ANN, 0, d_rdwr, f), 0);
    ck("  says access", as(ANN, 0, d_access_rw, f), 0);
    ck("  says eaccess", as(ANN, 0, d_eaccess_w, f), 0);
    ck("  truncates", as(ANN, 0, d_truncate, f), 0);
    ck("  touches", as(ANN, 0, d_touch, f), 0);
    ck("  watches", as(ANN, 0, d_watch, f), 0);
    ck("a user refused by name", as(BOB, TEAM, d_read, f), -EACCES);
    ck("  whom others' bits would let", as(BOB, 0, d_access_r, f), -EACCES);
    ck("  may not watch", as(BOB, 0, d_watch, f), -EACCES);
    ck("the file's group reads", as(2050, TEAM, d_read, f), 0);
    ck("  and no more", as(2050, TEAM, d_write, f), -EACCES);
    ck("a group writes", as(2050, CREW, d_write, f), 0);
    ck("  says access", as(2050, CREW, d_access_w, f), 0);
    ck("  touches", as(2050, CREW, d_touch, f), 0);
    ck("  and may not read, as others may", as(2050, CREW, d_read, f), -EACCES);
    ck("others read", as(2050, 0, d_read, f), 0);
    ck("  and no more", as(2050, 0, d_write, f), -EACCES);
    ck("  nor touch", as(2050, 0, d_touch, f), -EACCES);
    ck("  nor truncate", as(2050, 0, d_truncate, f), -EACCES);

    // No one entry of two groups grants both, and they are not added up.
    int p = fork();
    if (p == 0) {
        gid_t both[] = {TEAM, CREW};
        _exit(setgroups(2, both) == 0 && setresgid(NOGROUP, NOGROUP, NOGROUP) == 0 && setresuid(2050, 2050, 2050) == 0 &&
                d_read(f) == 0 && d_write(f) == 0 && d_rdwr(f) == -EACCES ? 0 : 1);
    }
    int status = 0;
    waitpid(p, &status, 0);
    ck("two groups are not added up", status, 0);

    ck("chmod 0444", rv(chmod(f, 0444)), 0);
    ck("  narrows a user", as(ANN, 0, d_write, f), -EACCES);
    ck("  who still reads", as(ANN, 0, d_read, f), 0);
    ck("chmod 0404", rv(chmod(f, 0404)), 0);
    ck("  leaves a user to others' bits", as(ANN, 0, d_read, f), 0);
    ck("  even one refused by name", as(BOB, 0, d_read, f), 0);
    ck("chmod 0460", rv(chmod(f, 0460)), 0);
    ck("  gives it back", as(ANN, 0, d_rdwr, f), 0);
    ck("  and not to the file's group", as(2050, TEAM, d_write, f), -EACCES);
    ck("  the ACL is the first with this mask", has(f, ACCESS, ACL({UOBJ, 4, NOID}, {USER, 6, ANN}, {USER, 0, BOB},
            {GOBJ, 4, NOID}, {GROUP, 2, CREW}, {MASK, 6, NOID}, {OTHER, 0, NOID})), 1);

    ck("anyone reads the ACL", as(BOB, 0, d_getacl, f), 4 + 8 * 7);
    ck("a user may not set it", as(ANN, 0, d_setacl, f), -EPERM);
    ck("  nor remove it", as(ANN, 0, d_rmacl, f), -EPERM);
    ck("the owner may", as(OWNER, 0, d_setacl, f), 0);
    ck("  and remove it", as(OWNER, 0, d_rmacl, f), 0);
    ck("  which leaves its mask to the group", as(2050, TEAM, d_rdwr, f), 0);

    make(f, 02750, OWNER, TEAM);
    ck("an owner outside the group", as(OWNER, 0, d_setacl, f), 0);
    ck("  loses set-group-ID", mode_of(f), 0670);
    make(f, 02750, OWNER, TEAM);
    ck("one in it", as(OWNER, TEAM, d_setacl, f), 0);
    ck("  does not", mode_of(f), 02670);

    make(f, 0700, OWNER, TEAM);
    ck("may not run it", as(ANN, 0, d_exec, f), -EACCES);
    put(f, ACCESS, ACL({UOBJ, 7, NOID}, {USER, 5, ANN}, {GOBJ, 0, NOID}, {MASK, 5, NOID}, {OTHER, 0, NOID}));
    ck("runs it by the ACL", as(ANN, 0, d_exec, f), 0);
    ck("  which others may not", as(BOB, TEAM, d_exec, f), -EACCES);

    // A directory: search, and write.
    const char *d = P(0, "box"), *in = P(1, "box/in"), *new = P(2, "box/new");
    make_dir(d, 0700, OWNER, TEAM);
    make(in, 0644, OWNER, TEAM);
    ck("a closed directory", as(ANN, 0, d_read, in), -EACCES);
    put(d, ACCESS, ACL({UOBJ, 7, NOID}, {USER, 1, ANN}, {USER, 7, BOB}, {GOBJ, 0, NOID}, {MASK, 7, NOID}, {OTHER, 0, NOID}));
    ck("searched by the ACL", as(ANN, 0, d_read, in), 0);
    ck("  entered", as(ANN, 0, d_chdir, d), 0);
    ck("  not read", as(ANN, 0, d_read, d), -EACCES);
    ck("  not written", as(ANN, 0, d_creat, new), -EACCES);
    ck("  nor by mkdir", as(ANN, 0, d_mkdir, new), -EACCES);
    ck("  nor emptied", as(ANN, 0, d_unlink, in), -EACCES);
    ck("  closed to the rest", as(2050, TEAM, d_chdir, d), -EACCES);
    ck("written by the ACL", as(BOB, 0, d_creat, new), 0);
    ck("  and emptied", as(BOB, 0, d_unlink, new), 0);
    ck("  mkdir", as(BOB, 0, d_mkdir, new), 0);
    ck("  rmdir", as(BOB, 0, d_rmdir, new), 0);

    const char *s = P(1, "sock");
    int fd = listen_at(s);
    ck("a socket", fd >= 0, 1);
    chmod(s, 0600);
    ck("  closed to a user", as(ANN, 0, d_connect, s), -EACCES);
    put(s, ACCESS, ACL({UOBJ, 6, NOID}, {USER, 6, ANN}, {GOBJ, 0, NOID}, {MASK, 6, NOID}, {OTHER, 0, NOID}));
    ck("  opened by the ACL", as(ANN, 0, d_connect, s), 0);
    ck("  to them alone", as(BOB, 0, d_connect, s), -EACCES);
    close(fd);
}

static void check_default(void) {
    const char *d = P(0, "dir");
    char buf[200];
    make_dir(d, 0755, 0, 0);
    struct acl dflt = ACL({UOBJ, 7, NOID}, {USER, 7, ANN}, {GOBJ, 5, NOID}, {MASK, 7, NOID}, {OTHER, 0, NOID});
    ck("set default", put(d, DEFAULT, dflt), 0);
    umask(077);

    int fd = open(P(1, "dir/f"), O_CREAT | O_EXCL | O_RDWR, 0666);
    ck("create", fd >= 0, 1);
    close(fd);
    ck("  the ACL's mode, not the umask's", mode_of(paths[1]), 0660);
    ck("  its ACL, narrowed by the mode asked", has(paths[1], ACCESS, ACL({UOBJ, 6, NOID}, {USER, 7, ANN}, {GOBJ, 5, NOID},
            {MASK, 6, NOID}, {OTHER, 0, NOID})), 1);
    ck("  a user writes it", as(ANN, 0, d_rdwr, paths[1]), 0);
    ck("  others do not read it", as(BOB, 0, d_read, paths[1]), -EACCES);

    ck("mkdir", rv(mkdir(P(1, "dir/sub"), 0777)), 0);
    ck("  mode", mode_of(paths[1]), 0770);
    ck("  has it as its own", has(paths[1], ACCESS, dflt), 1);
    ck("  and as its default", has(paths[1], DEFAULT, dflt), 1);
    ck("mkdir in that", rv(mkdir(P(1, "dir/sub/sub"), 0700)), 0);
    ck("  mode", mode_of(paths[1]), 0700);
    ck("  has a narrowed one", has(paths[1], ACCESS, ACL({UOBJ, 7, NOID}, {USER, 7, ANN}, {GOBJ, 5, NOID}, {MASK, 0, NOID},
            {OTHER, 0, NOID})), 1);
    ck("  and the whole default", has(paths[1], DEFAULT, dflt), 1);

    ck("mkfifo", rv(mkfifo(P(1, "dir/p"), 0666)), 0);
    ck("  mode", mode_of(paths[1]), 0660);
    ck("  a user opens it", as(ANN, 0, d_rdwr, paths[1]), 0);
    fd = listen_at(P(1, "dir/s"));
    ck("bind", fd >= 0, 1);
    ck("  the umask as well, for once", mode_of(paths[1]), 0700);
    ck("  so its mask is empty", has(paths[1], ACCESS, ACL({UOBJ, 7, NOID}, {USER, 7, ANN}, {GOBJ, 5, NOID}, {MASK, 0, NOID},
            {OTHER, 0, NOID})), 1);
    ck("  and a user may not connect", as(ANN, 0, d_connect, paths[1]), -EACCES);
    close(fd);
    ck("symlink", rv(symlink("f", P(1, "dir/l"))), 0);
    ck("  has none", rv(lgetxattr(paths[1], ACCESS, buf, sizeof(buf))), -EOPNOTSUPP);
    ck("  and its usual mode", mode_of(paths[1]), 0777);

    ck("open of a file that is there", open_as(P(1, "dir/f"), O_RDWR | O_CREAT), 0);
    ck("  changes nothing", mode_of(paths[1]), 0660);

    // One no more than a mode: still in place of the umask, and not kept.
    put(d, DEFAULT, ACL({UOBJ, 7, NOID}, {GOBJ, 7, NOID}, {OTHER, 5, NOID}));
    close(open(P(1, "dir/f3"), O_CREAT | O_EXCL | O_RDWR, 0666));
    ck("a default that is a mode", mode_of(paths[1]), 0664);
    ck("  leaves no ACL", rv(getxattr(paths[1], ACCESS, buf, sizeof(buf))), -ENODATA);
    mkdir(P(1, "dir/d3"), 0777);
    ck("  a directory's mode", mode_of(paths[1]), 0775);
    ck("  and default", has(paths[1], DEFAULT, ACL({UOBJ, 7, NOID}, {GOBJ, 7, NOID}, {OTHER, 5, NOID})), 1);

    ck("without one again", rv(removexattr(d, DEFAULT)), 0);
    close(open(P(1, "dir/f4"), O_CREAT | O_EXCL | O_RDWR, 0666));
    ck("  the umask", mode_of(paths[1]), 0600);
    // The same thread, right after a create that did have one.
    mkdir(P(1, "plain"), 0777);
    ck("  and elsewhere", mode_of(paths[1]), 0700);
    umask(022);
}

// A user namespace sees ids as its own.
static long d_namespace(const char *path) {
    pid_t pid = fork();
    if (pid == 0) {
        prctl(PR_SET_DUMPABLE, 1);  // or the maps are root's to write
        if (unshare(CLONE_NEWUSER) < 0)
            _exit(77);
        const char *maps[][2] = {{"/proc/self/setgroups", "deny"}, {"/proc/self/uid_map", "0 2001 1"}, {"/proc/self/gid_map", "0 2199 1"}};
        for (int i = 0; i < 3; i++) {
            int fd = open(maps[i][0], O_WRONLY);
            if (fd < 0 || write(fd, maps[i][1], strlen(maps[i][1])) < 0)
                _exit(2);
            close(fd);
        }
        if (has(path, ACCESS, ACL({UOBJ, 6, NOID}, {USER, 6, 0}, {USER, 4, NOID}, {GOBJ, 4, NOID}, {MASK, 6, NOID}, {OTHER, 0, NOID})) != 1)
            _exit(3);
        if (put(path, ACCESS, ACL({UOBJ, 6, NOID}, {USER, 6, 5}, {GOBJ, 4, NOID}, {MASK, 6, NOID}, {OTHER, 0, NOID})) != -EINVAL)
            _exit(4);
        if (put(path, ACCESS, ACL({UOBJ, 6, NOID}, {USER, 5, 0}, {GOBJ, 4, NOID}, {MASK, 6, NOID}, {OTHER, 0, NOID})) != 0)
            _exit(5);
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WEXITSTATUS(status);
}

static void check_namespace(void) {
    const char *f = P(0, "n");
    make(f, 0600, OWNER, TEAM);
    put(f, ACCESS, ACL({UOBJ, 6, NOID}, {USER, 6, OWNER}, {USER, 4, ANN}, {GOBJ, 4, NOID}, {MASK, 6, NOID}, {OTHER, 0, NOID}));
    long r = as(OWNER, 0, d_namespace, f);
    if (r == 77) {
        printf("%s: no user namespaces here; that part is not run\n", where);
        return;
    }
    ck("in a user namespace", r, 0);
    ck("  what it set is ours", has(f, ACCESS, ACL({UOBJ, 6, NOID}, {USER, 5, OWNER}, {GOBJ, 4, NOID}, {MASK, 6, NOID}, {OTHER, 0, NOID})), 1);
}

static void run_in(const char *name, const char *dir) {
    where = name;
    snprintf(base, sizeof(base), "%s/acl.%d", dir, (int) getpid());
    if (mkdir(base, 0755) < 0) {
        ck("mkdir", -errno, 0);
        return;
    }
    check_attribute();
    check_permission();
    check_default();
    check_namespace();
    char cmd[300];
    snprintf(cmd, sizeof(cmd), "rm -r '%s'", base);
    if (system(cmd) != 0)
        ck("clean up", 1, 0);
}

// For checkpoint_tmpfs.sh: --give FILE sets an ACL and an attribute, --show
// FILE prints what there is.
static int one_file(const char *what, const char *path) {
    struct acl a = ACL({UOBJ, 6, NOID}, {USER, 6, ANN}, {GOBJ, 0, NOID}, {MASK, 6, NOID}, {OTHER, 0, NOID});
    struct stat st;
    char note[20] = "";
    if (strcmp(what, "--give") == 0) {
        if (stat(path, &st) == 0 && S_ISDIR(st.st_mode))
            return put(path, DEFAULT, a) != 0;
        return put(path, ACCESS, a) != 0 || setxattr(path, "user.note", "kept", 4, 0) != 0;
    }
    if (getxattr(path, "user.note", note, sizeof(note) - 1) < 0)
        strcpy(note, "none");
    printf("access %ld default %ld note %s mode %lo\n", has(path, ACCESS, a), has(path, DEFAULT, a), note,
            (unsigned long) mode_of(path));
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3)
        return one_file(argv[1], argv[2]);
    test_init(argc, argv);
    alarm(test_watchdog_secs(120));
    if (geteuid() != 0) {
        printf("posix_acl: SKIP (needs root, to be other users)\n");
        return 77;
    }
    umask(022);
    run_in("/tmp", "/tmp");
    char dir[] = "/tmp/acl-tmpfs.XXXXXX";
    if (mkdtemp(dir) != NULL) {
        if (mount("acl", dir, "tmpfs", 0, "mode=0755") == 0) {
            run_in("tmpfs", dir);
            umount(dir);
        } else {
            printf("posix_acl: no tmpfs could be mounted: %s\n", strerror(errno));
        }
        rmdir(dir);
    }
    return finish_suite("posix_acl");
}
