// Extended attributes and POSIX ACLs on a FUSE mount: which calls reach the
// daemon and as what, what the kernel decides without it, and that ACLs are
// enforced for a daemon that asked for that (FUSE_POSIX_ACL) and only then.
//
// AOK had none of it: every attribute call on a FUSE mount was EOPNOTSUPP, so
// setfacl and setcap failed there, cp -a and tar --xattrs lost attributes, and
// fuse-overlayfs could keep neither for a container.
//
// Speaks the raw protocol, so it needs no packages. Passes on Linux 6.12.
#define _GNU_SOURCE
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include "test_common.h"

enum { LOOKUP = 1, FORGET = 2, GETATTR = 3, SETATTR = 4, READLINK = 5, OPEN = 14, READ = 15, WRITE = 16, RELEASE = 18,
    SETXATTR = 21, GETXATTR = 22, LISTXATTR = 23, REMOVEXATTR = 24, FLUSH = 25, INIT = 26, INTERRUPT = 36, DESTROY = 38,
    BATCH_FORGET = 42, OPCODES = 64 };
#define POSIX_ACL (1u << 20)
#define SETXATTR_EXT (1u << 29)
#define FOREVER 1000000000ull
#define ACCESS "system.posix_acl_access"
#define DEFAULT "system.posix_acl_default"
#define CAPS "security.capability"

struct in_header { uint32_t len, opcode; uint64_t unique, nodeid; uint32_t uid, gid, pid, padding; };
struct out_header { uint32_t len; int32_t error; uint64_t unique; };
struct attr { uint64_t ino, size, blocks, atime, mtime, ctime; uint32_t atimensec, mtimensec, ctimensec,
    mode, nlink, uid, gid, rdev, blksize, flags; };
struct entry { uint64_t nodeid, generation, entry_valid, attr_valid; uint32_t entry_nsec, attr_nsec; struct attr attr; };

// The files: "f" 2, "d" 3 and "l" 4, a symlink to f. The test looks at them and
// changes them behind the kernel's back; only one side runs at a time.
enum { F = 2, D = 3, L = 4, NODES = 5, XATTRS = 8 };
static struct files {
    uint32_t offered, flags;        // what INIT offered, and what is answered
    uint32_t max_write, bufsize;
    uint64_t valid;
    int error;                      // what every attribute request is answered with
    int garbage;                    // 1: a list with no end; 2: more than was asked for
    uint32_t mode[NODES], uid[NODES], gid[NODES];
    struct { uint64_t node; char name[256]; uint32_t size; char value[65536]; } x[XATTRS];
    int count[OPCODES], acl_reads;  // of f's, by a GETXATTR
    struct { uint32_t opcode, args, size, flags, extra, uid; uint64_t node; char name[256]; } last; // attribute request
    int reply_errno;
} *t;

static char root[] = "/tmp/fusexattr.XXXXXX";
static int dev;

static void answer(uint64_t unique, int error, const void *body, size_t len) {
    static char out[70000];
    struct out_header h = {(uint32_t) (sizeof(h) + len), error, unique};
    memcpy(out, &h, sizeof(h));
    if (len > 0)
        memcpy(out + sizeof(h), body, len);
    t->reply_errno = 0;
    if (write(dev, out, h.len) < 0)
        t->reply_errno = errno;
}

static struct attr attr_of(uint64_t n) {
    return (struct attr) {.ino = n, .nlink = 1, .blksize = 4096, .size = n == L ? 1 : 0,
        .uid = t->uid[n], .gid = t->gid[n], .mode = t->mode[n]};
}

static int x_find(uint64_t node, const char *name) {
    for (int i = 0; i < XATTRS; i++)
        if (t->x[i].node == node && (name == NULL || strcmp(t->x[i].name, name) == 0))
            return i;
    return -1;
}

static int x_is(uint64_t node, const char *name, const void *value, uint32_t size) {
    int i = x_find(node, name);
    return i >= 0 && t->x[i].size == size && memcmp(t->x[i].value, value, size) == 0;
}

static void x_put(uint64_t node, const char *name, const void *value, uint32_t size) {
    int i = x_find(node, name);
    if (i < 0)
        i = x_find(0, NULL);
    if (i < 0)
        _exit(4);
    t->x[i].node = node;
    snprintf(t->x[i].name, sizeof(t->x[i].name), "%s", name);
    memcpy(t->x[i].value, value, size);
    t->x[i].size = size;
}

static void x_serve(struct in_header *in, char *arg) {
    uint32_t *u = (uint32_t *) arg;
    static char list[XATTRS * 256];
    uint64_t n = in->nodeid;
    memset(&t->last, 0, sizeof(t->last));
    t->last.opcode = in->opcode;
    t->last.args = in->len - sizeof(*in);
    t->last.node = n;
    t->last.uid = in->uid;
    char *name = arg;
    if (in->opcode == SETXATTR) {
        name += t->flags & SETXATTR_EXT ? 16 : 8;
        t->last.flags = u[1];
        t->last.extra = t->flags & SETXATTR_EXT ? u[2] : 0;
    } else if (in->opcode == GETXATTR) {
        name += 8;
    }
    if (in->opcode != REMOVEXATTR)
        t->last.size = u[0];
    if (in->opcode != LISTXATTR)
        strncpy(t->last.name, name, sizeof(t->last.name) - 1);
    t->acl_reads += in->opcode == GETXATTR && n == F && strcmp(name, ACCESS) == 0;
    if (t->error != 0) {
        answer(in->unique, -t->error, NULL, 0);
        return;
    }
    int i = in->opcode == LISTXATTR ? 0 : x_find(n, name);
    const char *value = NULL;
    uint32_t size = 0;
    switch (in->opcode) {
        case SETXATTR:
            if (u[1] == XATTR_CREATE && i >= 0)
                answer(in->unique, -EEXIST, NULL, 0);
            else if (u[1] == XATTR_REPLACE && i < 0)
                answer(in->unique, -ENODATA, NULL, 0);
            else {
                x_put(n, name, name + strlen(name) + 1, u[0]);
                answer(in->unique, 0, NULL, 0);
            }
            return;
        case REMOVEXATTR:
            if (i >= 0)
                t->x[i].node = 0;
            answer(in->unique, i >= 0 ? 0 : -ENODATA, NULL, 0);
            return;
        case GETXATTR:
            if (i < 0) {
                answer(in->unique, -ENODATA, NULL, 0);
                return;
            }
            value = t->x[i].value;
            size = t->x[i].size;
            break;
        case LISTXATTR:
            value = list;
            for (i = 0; i < XATTRS; i++)
                if (t->x[i].node == n) {
                    strcpy(list + size, t->x[i].name);
                    size += strlen(t->x[i].name) + 1;
                }
            if (t->garbage == 1)
                size--;
            break;
    }
    if (t->garbage == 2)
        answer(in->unique, 0, value, u[0] + 1);
    else if (u[0] == 0)
        answer(in->unique, 0, (uint32_t[]) {size, 0}, 8);
    else if (u[0] < size)
        answer(in->unique, -ERANGE, NULL, 0);
    else
        answer(in->unique, 0, value, size);
}

static void serve(void) {
    static char buf[128 * 1024 + 8192];
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    for (;;) {
        ssize_t len = read(dev, buf, t->bufsize != 0 ? t->bufsize : sizeof(buf));
        if (len < 0 && (errno == EINTR || errno == ENOENT))
            continue;
        if (len < 0)
            _exit(0);
        struct in_header *in = (struct in_header *) buf;
        char *arg = buf + sizeof(*in);
        uint32_t *u = (uint32_t *) arg;
        uint64_t n = in->nodeid;
        if (in->opcode < OPCODES)
            t->count[in->opcode]++;
        switch (in->opcode) {
            case INIT: {
                uint32_t out[16] = {7, 33, u[2], t->flags, 0, t->max_write};
                t->offered = u[3];
                answer(in->unique, 0, out, sizeof(out));
                break;
            }
            case LOOKUP: {
                uint64_t found = strcmp(arg, "f") == 0 ? F : strcmp(arg, "d") == 0 ? D : strcmp(arg, "l") == 0 ? L : 0;
                struct entry e = {.nodeid = found, .entry_valid = FOREVER, .attr_valid = t->valid, .attr = attr_of(found)};
                answer(in->unique, found ? 0 : -ENOENT, &e, found ? sizeof(e) : 0);
                break;
            }
            case SETATTR:
                if (u[0] & 1)
                    t->mode[n] = (t->mode[n] & S_IFMT) | (u[17] & 07777);
                // fallthrough
            case GETATTR: {
                struct { uint64_t valid, nsec; struct attr attr; } out = {t->valid, 0, attr_of(n)};
                answer(in->unique, 0, &out, sizeof(out));
                break;
            }
            case READLINK:
                answer(in->unique, 0, "f", 1);
                break;
            case OPEN:
                answer(in->unique, 0, (uint64_t[]) {0, 0}, 16);
                break;
            case WRITE:
                answer(in->unique, 0, (uint32_t[]) {u[4], 0}, 8);
                break;
            case SETXATTR: case GETXATTR: case LISTXATTR: case REMOVEXATTR:
                x_serve(in, arg);
                break;
            case READ: case RELEASE: case FLUSH:
                answer(in->unique, 0, NULL, 0);
                break;
            case FORGET: case BATCH_FORGET: case INTERRUPT: case DESTROY:
                break;
            default:
                answer(in->unique, -ENOSYS, NULL, 0);
        }
    }
}

// Each file has one, so that it lasts.
static const char *at(const char *name) {
    static char path[128][64];
    char *mine = path[(unsigned char) name[0] % 128];
    snprintf(mine, sizeof(path[0]), "%s/%s", root, name);
    return mine;
}

static pid_t start(uint32_t flags, uint64_t valid, uint32_t max_write, uint32_t bufsize) {
    char options[128];
    dev = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    snprintf(options, sizeof(options), "fd=%d,rootmode=40000,user_id=%d,group_id=%d,allow_other%s", dev, (int) getuid(),
            (int) getgid(), flags & POSIX_ACL ? "" : ",default_permissions");
    if (dev < 0 || mount("fuse_xattr", root, "fuse", 0, options) < 0)
        return -1;
    memset(t, 0, sizeof(*t));
    t->flags = flags;
    t->valid = valid;
    t->max_write = max_write;
    t->bufsize = bufsize;
    t->mode[1] = t->mode[D] = S_IFDIR | 0755;
    t->mode[F] = S_IFREG | 0644;
    t->mode[L] = S_IFLNK | 0777;
    pid_t pid = fork();
    if (pid == 0)
        serve();
    struct stat st;
    test_check(stat(at("f"), &st) == 0 && stat(at("d"), &st) == 0, "the mount serves: %s", strerror(errno));
    return pid;
}

static void stop(pid_t pid) {
    test_check_eq("umount", umount(root), 0);
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    close(dev);
}

// What a call answers: 0 or its size, or minus its errno.
#define R(call) ({ long _r = (call); _r < 0 ? -errno : _r; })

// The same, as somebody else.
static uid_t as_uid;
static gid_t as_gid;
#define AS(uid, gid, call) ({ \
    int _p[2]; long _v = -EIO; \
    as_uid = (uid); as_gid = (gid); \
    if (pipe(_p) < 0) _exit(5); \
    pid_t _pid = fork(); \
    if (_pid == 0) { \
        if (setgroups(0, NULL) < 0 || setresgid(as_gid, as_gid, as_gid) < 0 || setresuid(as_uid, as_uid, as_uid) < 0) _exit(1); \
        _v = R(call); \
        _exit(write(_p[1], &_v, sizeof(_v)) < 0); \
    } \
    close(_p[1]); \
    if (read(_p[0], &_v, sizeof(_v)) != sizeof(_v)) _v = -EIO; \
    close(_p[0]); waitpid(_pid, NULL, 0); \
    _v; })

static int asked(void) {
    int n = 0;
    for (int op = SETXATTR; op <= REMOVEXATTR; op++) {
        n += t->count[op];
        t->count[op] = 0;
    }
    return n;
}

static int acl_asked(void) {
    int n = t->acl_reads;
    t->acl_reads = 0;
    return n;
}

static int attrs_asked(void) {
    struct stat st;
    t->count[GETATTR] = 0;
    if (stat(at("f"), &st) < 0)
        return -1;
    return t->count[GETATTR];
}

// An ACL of up to six entries: tag, permissions, id.
struct acl { uint32_t version; struct { uint16_t tag, perm; uint32_t id; } e[6]; };
#define NOBODY ((uint32_t) -1)
#define ACL(...) ((struct acl) {2, {__VA_ARGS__}})
#define ACL_SIZE(n) (4 + (n) * 8)

static void plain(void) {
    char buf[256], big[65536];
    const char *f = at("f"), *l = at("l"), *d = at("d");
    attrs_asked();
    asked();

    test_check_eq("setxattr", R(setxattr(f, "user.a", "hello", 5, 0)), 0);
    test_check(t->last.opcode == SETXATTR && t->last.node == F && t->last.size == 5 && t->last.flags == 0 &&
            strcmp(t->last.name, "user.a") == 0 && t->last.args == 8 + 7 + 5,
            "reaches the daemon: op %u node %d size %u flags %u name %s, %u bytes", t->last.opcode, (int) t->last.node,
            t->last.size, t->last.flags, t->last.name, t->last.args);
    test_check(attrs_asked() == 1 && attrs_asked() == 0, "and the file's times are asked about after it, once");
    asked();
    test_check(R(getxattr(f, "user.a", buf, sizeof(buf))) == 5 && memcmp(buf, "hello", 5) == 0, "getxattr has it");
    test_check(t->last.size == sizeof(buf) && asked() == 1, "asked for once, by the size of the buffer: %u", t->last.size);
    test_check_eq("its size", R(getxattr(f, "user.a", NULL, 0)), 5);
    test_check(t->last.size == 0 && asked() == 1, "is asked for as 0 bytes: %u", t->last.size);
    test_check_eq("a short buffer", R(getxattr(f, "user.a", buf, 3)), -ERANGE);
    test_check_eq("which the daemon says", asked(), 1);
    test_check_eq("no such attribute", R(getxattr(f, "user.b", buf, sizeof(buf))), -ENODATA);
    test_check_eq("XATTR_CREATE", R(setxattr(f, "user.a", "x", 1, XATTR_CREATE)), -EEXIST);
    test_check_eq("is the daemon's to check", t->last.flags, XATTR_CREATE);
    test_check_eq("XATTR_REPLACE", R(setxattr(f, "user.b", "x", 1, XATTR_REPLACE)), -ENODATA);
    test_check_eq("an empty value", R(setxattr(f, "user.b", NULL, 0, 0)), 0);
    test_check_eq("is a value", R(getxattr(f, "user.b", buf, sizeof(buf))), 0);

    asked();
    test_check(R(listxattr(f, buf, sizeof(buf))) == 14 && memcmp(buf, "user.a\0user.b", 14) == 0, "listxattr has both");
    test_check(t->last.size == sizeof(buf) && asked() == 1, "asked for once, by the size of the buffer: %u", t->last.size);
    test_check_eq("their size", R(listxattr(f, NULL, 0)), 14);
    test_check_eq("a short buffer", R(listxattr(f, buf, 13)), -ERANGE);
    test_check_eq("no names", R(listxattr(d, buf, sizeof(buf))), 0);
    attrs_asked();
    test_check_eq("removexattr", R(removexattr(f, "user.b")), 0);
    test_check(t->last.opcode == REMOVEXATTR && t->last.args == 7 && strcmp(t->last.name, "user.b") == 0,
            "reaches the daemon: %s, %u bytes", t->last.name, t->last.args);
    test_check_eq("and the file's times are asked about after it", attrs_asked(), 1);
    test_check_eq("twice", R(removexattr(f, "user.b")), -ENODATA);

    // By descriptor, and of the link and not what it leads to.
    int fd = open(f, O_RDONLY);
    test_check_eq("fsetxattr", R(fsetxattr(fd, "user.fd", "xy", 2, 0)), 0);
    test_check_eq("fgetxattr", R(fgetxattr(fd, "user.fd", buf, sizeof(buf))), 2);
    test_check_eq("flistxattr", R(flistxattr(fd, buf, sizeof(buf))), 15);
    test_check_eq("fremovexattr", R(fremovexattr(fd, "user.fd")), 0);
    close(fd);
    test_check_eq("through a symlink", R(getxattr(l, "user.a", buf, sizeof(buf))), 5);
    test_check_eq("lsetxattr", R(lsetxattr(l, "trusted.l", "1", 1, 0)), 0);
    test_check_eq("is the link's", t->last.node, L);
    test_check_eq("lgetxattr", R(lgetxattr(l, "trusted.l", buf, sizeof(buf))), 1);
    test_check_eq("which the file has not", R(getxattr(f, "trusted.l", buf, sizeof(buf))), -ENODATA);
    test_check_eq("llistxattr", R(llistxattr(l, buf, sizeof(buf))), 10);
    asked();
    test_check_eq("a link has no user attributes", R(lsetxattr(l, "user.a", "1", 1, 0)), -EPERM);
    test_check_eq("which the daemon is not asked", asked(), 0);

    // Any name is the daemon's to take or refuse.
    static const char *const names[] = {"odd", "user.", "system.odd", "com.example", "security.odd"};
    for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        test_check(R(setxattr(f, names[i], "1", 1, 0)) == 0 && strcmp(t->last.name, names[i]) == 0, "set %s: %s", names[i], t->last.name);
        test_check_eq("get it", R(getxattr(f, names[i], buf, sizeof(buf))), 1);
        test_check_eq("remove it", R(removexattr(f, names[i])), 0);
    }

    // Who may.
    asked();
    test_check_eq("set by somebody who may not write", AS(1000, 1000, setxattr(f, "user.a", "1", 1, 0)), -EACCES);
    test_check_eq("trusted.* by one with no privilege", AS(1000, 1000, setxattr(f, "trusted.a", "1", 1, 0)), -EPERM);
    test_check_eq("security.* too", AS(1000, 1000, setxattr(f, "security.a", "1", 1, 0)), -EPERM);
    test_check_eq("or to read", AS(1000, 1000, getxattr(f, "trusted.a", buf, sizeof(buf))), -ENODATA);
    test_check_eq("none of which is asked", asked(), 0);
    test_check_eq("reading is anyone's who may read", AS(1000, 1000, getxattr(f, "user.a", buf, sizeof(buf))), 5);
    test_check_eq("and says who", t->last.uid, 1000);
    setxattr(f, "trusted.a", "1", 1, 0);
    test_check_eq("a list is as the daemon gives it", AS(1000, 1000, listxattr(f, buf, sizeof(buf))), 17);
    removexattr(f, "trusted.a");

    // Sizes.
    memset(big, 'v', sizeof(big));
    test_check_eq("64 KiB", R(setxattr(f, "user.big", big, sizeof(big), 0)), 0);
    memset(big, 0, sizeof(big));
    test_check(R(getxattr(f, "user.big", big, sizeof(big))) == sizeof(big) && big[0] == 'v' && big[sizeof(big) - 1] == 'v', "and back");
    test_check_eq("its size", R(getxattr(f, "user.big", NULL, 0)), sizeof(big));
    test_check_eq("removed", R(removexattr(f, "user.big")), 0);

    // Answers that are none.
    t->garbage = 1;
    test_check_eq("a list with no end", R(listxattr(f, buf, sizeof(buf))), -EIO);
    t->garbage = 2;
    test_check_eq("more than was asked for", R(getxattr(f, "user.a", buf, sizeof(buf))), -EIO);
    // (Once it has run again: its answer woke us.)
    for (int i = 0; i < 500 && t->reply_errno == 0; i++)
        usleep(10000);
    test_check_eq("which the daemon hears", t->reply_errno, EINVAL);
    test_check_eq("in a list", R(listxattr(f, buf, sizeof(buf))), -EIO);
    t->garbage = 0;
    t->error = EIO;
    test_check_eq("the daemon's own error", R(getxattr(f, "user.a", buf, sizeof(buf))), -EIO);
    t->error = EOPNOTSUPP;
    test_check_eq("EOPNOTSUPP", R(getxattr(f, "user.a", buf, sizeof(buf))), -EOPNOTSUPP);
    t->error = 0;
    test_check_eq("which is not remembered", R(getxattr(f, "user.a", buf, sizeof(buf))), 5);
}

static void capabilities(void) {
    char buf[64];
    const char *f = at("f");
    uint32_t caps[5] = {0x02000001, 1 << 10, 0, 0, 0};
    test_check_eq("setcap", R(setxattr(f, CAPS, caps, sizeof(caps), 0)), 0);
    test_check_eq("reaches the daemon", t->last.size, sizeof(caps));
    test_check_eq("getcap", R(getxattr(f, CAPS, buf, sizeof(buf))), sizeof(caps));
    test_check_eq("setcap of nonsense", R(setxattr(f, CAPS, caps, 7, 0)), -EINVAL);
    int fd = open(f, O_WRONLY);
    test_check_eq("write", R(write(fd, "x", 1)), 1);
    test_check_eq("which takes them away", R(getxattr(f, CAPS, buf, sizeof(buf))), -ENODATA);
    close(fd);
    setxattr(f, CAPS, caps, sizeof(caps), 0);
    test_check_eq("chown", R(chown(f, 0, 0)), 0);
    test_check_eq("does too", R(getxattr(f, CAPS, buf, sizeof(buf))), -ENODATA);
}

// ACLs for a daemon that did not ask for them: handed on, and nothing else.
static void acl_passed_on(void) {
    char buf[256];
    const char *f = at("f"), *d = at("d");
    struct acl same = ACL({1, 6, NOBODY}, {4, 4, NOBODY}, {0x20, 4, NOBODY});
    struct acl named = ACL({1, 6, NOBODY}, {2, 6, 1000}, {4, 4, NOBODY}, {0x10, 6, NOBODY}, {0x20, 0, NOBODY});
    attrs_asked();
    test_check_eq("an ACL that is only a mode", R(setxattr(f, ACCESS, &same, ACL_SIZE(3), 0)), 0);
    test_check(t->last.size == ACL_SIZE(3) && strcmp(t->last.name, ACCESS) == 0, "is handed on as it is: %u bytes", t->last.size);
    test_check_eq("with a user in it", R(setxattr(f, ACCESS, &named, ACL_SIZE(5), 0)), 0);
    test_check(x_is(F, ACCESS, &named, ACL_SIZE(5)), "too");
    test_check_eq("no mode is set", t->count[SETATTR], 0);
    test_check(R(getxattr(f, ACCESS, buf, sizeof(buf))) == ACL_SIZE(5) && memcmp(buf, &named, ACL_SIZE(5)) == 0, "and comes back");
    test_check_eq("its size", R(getxattr(f, ACCESS, NULL, 0)), ACL_SIZE(5));
    test_check_eq("a short buffer", R(getxattr(f, ACCESS, buf, 20)), -ERANGE);
    asked();
    test_check_eq("nonsense", R(setxattr(f, ACCESS, "nonsense", 8, 0)), -EOPNOTSUPP);
    struct acl bad = ACL({1, 6, NOBODY}, {0x20, 4, NOBODY});
    test_check_eq("an ACL with no group", R(setxattr(f, ACCESS, &bad, ACL_SIZE(2), 0)), -EINVAL);
    test_check_eq("somebody else's file", AS(1000, 1000, setxattr(f, ACCESS, &same, ACL_SIZE(3), 0)), -EPERM);
    test_check_eq("a default one on a file", R(setxattr(f, DEFAULT, &same, ACL_SIZE(3), 0)), -EACCES);
    test_check_eq("none of which is asked", asked(), 0);
    test_check_eq("on a directory", R(setxattr(d, DEFAULT, &named, ACL_SIZE(5), 0)), 0);
    test_check_eq("removed by an empty one", R(setxattr(d, DEFAULT, NULL, 0, 0)), 0);
    test_check_eq("which is a REMOVEXATTR", t->last.opcode, REMOVEXATTR);
    test_check_eq("again", R(removexattr(d, DEFAULT)), -ENODATA);
    test_check_eq("get what is not there", R(getxattr(d, DEFAULT, buf, sizeof(buf))), -ENODATA);

    // Nothing is enforced: the mode decides.
    t->mode[F] = S_IFREG | 0640;
    chmod(f, 0640);
    asked();
    test_check_eq("the user it names", AS(1000, 1000, open(f, O_RDONLY)), -EACCES);
    test_check_eq("is not looked for", asked(), 0);
}

static void acl_enforced(void) {
    char buf[256];
    const char *f = at("f"), *d = at("d");
    struct acl named = ACL({1, 6, NOBODY}, {2, 6, 1000}, {4, 0, NOBODY}, {0x10, 4, NOBODY}, {0x20, 0, NOBODY});
    test_check(t->offered & POSIX_ACL, "FUSE_POSIX_ACL is offered, %#x", t->offered);
    test_check(t->offered & SETXATTR_EXT, "FUSE_SETXATTR_EXT is offered");
    chmod(f, 0640);
    test_check_eq("no ACL: a stranger may not read", AS(1000, 1000, access(f, R_OK)), -EACCES);
    test_check_eq("setfacl", R(setxattr(f, ACCESS, &named, ACL_SIZE(5), 0)), 0);
    test_check_eq("does not set a mode", t->count[SETATTR], 1);
    test_check_eq("and the file's attributes are asked for again", attrs_asked(), 1);
    acl_asked();
    test_check_eq("the user it names may read", AS(1000, 1000, access(f, R_OK)), 0);
    test_check_eq("having asked for it", acl_asked(), 1);
    test_check_eq("and may open it", AS(1000, 1000, open(f, O_RDONLY) >= 0 ? 0 : -1), 0);
    test_check_eq("which does not ask again", acl_asked(), 0);
    test_check_eq("but not write, by its mask", AS(1000, 1000, access(f, W_OK)), -EACCES);
    test_check_eq("for which it is asked again", acl_asked(), 1);
    test_check_eq("another may not", AS(1001, 1001, access(f, R_OK)), -EACCES);
    test_check_eq("which is asked again too", acl_asked(), 1);

    // Until something may have changed it.
    struct acl none = ACL({1, 6, NOBODY}, {2, 0, 1000}, {4, 0, NOBODY}, {0x10, 4, NOBODY}, {0x20, 0, NOBODY});
    x_put(F, ACCESS, &none, ACL_SIZE(5));
    test_check_eq("changed by the daemon, unsaid", AS(1000, 1000, access(f, R_OK)), 0);
    struct { struct out_header h; uint64_t node; int64_t off, len; } inval = {{sizeof(inval), 2, 0}, F, -1, 0};
    test_check(write(dev, &inval, sizeof(inval)) > 0, "the daemon says so: %s", strerror(errno));
    test_check_eq("and it shows", AS(1000, 1000, access(f, R_OK)), -EACCES);
    test_check_eq("setfacl again", R(setxattr(f, ACCESS, &named, ACL_SIZE(5), 0)), 0);
    test_check_eq("shows", AS(1000, 1000, access(f, R_OK)), 0);
    asked();
    test_check_eq("chmod", R(chmod(f, 0600)), 0);
    test_check_eq("leaves the ACL to the daemon", t->count[SETXATTR] + t->count[REMOVEXATTR], 0);
    x_put(F, ACCESS, &none, ACL_SIZE(5));
    chmod(f, 0640);
    test_check_eq("and it is asked for after", AS(1000, 1000, access(f, R_OK)), -EACCES);
    test_check_eq("removexattr", R(removexattr(f, ACCESS)), 0);
    test_check_eq("leaves the mode", AS(1000, 0, access(f, R_OK)), 0);

    // One that is no ACL.
    x_put(F, ACCESS, "nonsense", 8);
    write(dev, &inval, sizeof(inval));
    test_check(AS(1000, 1000, access(f, R_OK)) < 0, "nonsense for an ACL grants nothing");
    test_check(R(getxattr(f, ACCESS, buf, sizeof(buf))) < 0, "and is not shown: %s", strerror(errno));
    removexattr(f, ACCESS);

    // A directory: search permission on the way to what is in it.
    t->mode[1] = S_IFDIR | 0750;
    chmod(root, 0750);
    test_check_eq("a closed directory", AS(1000, 1000, access(f, F_OK)), -EACCES);
    struct acl search = ACL({1, 7, NOBODY}, {2, 1, 1000}, {4, 5, NOBODY}, {0x10, 5, NOBODY}, {0x20, 0, NOBODY});
    test_check_eq("setfacl", R(setxattr(root, ACCESS, &search, ACL_SIZE(5), 0)), 0);
    test_check_eq("lets one user through", AS(1000, 1000, access(f, F_OK)), 0);
    test_check_eq("and not another", AS(1001, 1001, access(f, F_OK)), -EACCES);

    // setgid is lost to one who is not in the group, and the daemon does it.
    (void) d;
    removexattr(root, ACCESS);
    chmod(root, 0755);
    chown(f, 1000, 0);
    t->uid[F] = 1000;
    chmod(f, 02644);
    test_check_eq("setfacl by the owner, not in the group", AS(1000, 1000, setxattr(f, ACCESS, &named, ACL_SIZE(5), 0)), 0);
    test_check_eq("asks for S_ISGID to go", t->last.extra, t->flags & SETXATTR_EXT ? 1 : 0);
    test_check_eq("by the owner in the group", AS(1000, 0, setxattr(f, ACCESS, &named, ACL_SIZE(5), 0)), 0);
    test_check_eq("does not", t->last.extra, 0);
}

// Attributes that are not to be believed at all.
static void acl_not_kept(void) {
    const char *f = at("f");
    struct acl named = ACL({1, 6, NOBODY}, {2, 4, 1000}, {4, 0, NOBODY}, {0x10, 4, NOBODY}, {0x20, 0, NOBODY});
    chmod(f, 0640);
    setxattr(f, ACCESS, &named, ACL_SIZE(5), 0);
    test_check_eq("the user it names may read", AS(1000, 1000, access(f, R_OK)), 0);
    asked();
    named.e[1].perm = 0;
    x_put(F, ACCESS, &named, ACL_SIZE(5));
    test_check_eq("until the ACL changes", AS(1000, 1000, access(f, R_OK)), -EACCES);
    test_check(asked() > 0, "which is asked for each time");
}

// Nobody is refused by what was said a while ago.
static void asked_again(void) {
    const char *f = at("f");
    chmod(f, 0600);
    t->mode[F] = S_IFREG | 0644;
    test_check_eq("a mode changed by the daemon, unsaid, for reading", AS(1000, 1000, access(f, R_OK)), 0);
    chmod(f, 0600);
    t->mode[F] = S_IFREG | 0644;
    test_check_eq("for opening", AS(1000, 1000, open(f, O_RDONLY) >= 0 ? 0 : -1), 0);
    chmod(root, 0700);
    t->mode[1] = S_IFDIR | 0755;
    test_check_eq("and for what is on the way", AS(1000, 1000, access(f, R_OK)), 0);
    t->mode[F] = S_IFREG | 0600;
    test_check_eq("but one is let in by it", AS(1000, 1000, access(f, R_OK)), 0);
    t->count[GETATTR] = 0;
    test_check_eq("and refused by the answer", AS(1000, 1000, access(f, W_OK)), -EACCES);
    test_check_eq("which is asked for once", t->count[GETATTR], 1);
}

// ENOSYS says that the daemon has no such request, and is heard once.
static void refused(void) {
    char buf[64];
    const char *f = at("f"), *d = at("d");
    struct acl same = ACL({1, 6, NOBODY}, {4, 4, NOBODY}, {0x20, 4, NOBODY});
    t->error = ENOSYS;
    for (int i = 0; i < 2; i++) {
        test_check_eq("getxattr", R(getxattr(f, "user.a", buf, sizeof(buf))), -EOPNOTSUPP);
        test_check_eq("listxattr", R(listxattr(f, buf, sizeof(buf))), -EOPNOTSUPP);
        test_check_eq("setxattr", R(setxattr(f, "user.a", "1", 1, 0)), -EOPNOTSUPP);
        test_check_eq("removexattr", R(removexattr(f, "user.a")), -EOPNOTSUPP);
        test_check_eq("are asked once each", asked(), i == 0 ? 4 : 0);
    }
    test_check_eq("of any file", R(getxattr(d, "user.a", buf, sizeof(buf))), -EOPNOTSUPP);
    test_check_eq("no ACL", R(getxattr(f, ACCESS, buf, sizeof(buf))), -ENODATA);
    test_check_eq("can be set", R(setxattr(f, ACCESS, &same, ACL_SIZE(3), 0)), -EOPNOTSUPP);
    test_check_eq("which is not asked", asked(), 0);
    t->error = 0;
    test_check_eq("nor after", R(getxattr(f, "user.a", buf, sizeof(buf))), -EOPNOTSUPP);
}

// A daemon that reads into less than a request can need.
static void small_buffer(void) {
    char big[40000];
    memset(big, 'v', sizeof(big));
    test_check_eq("a value past the daemon's buffer", R(setxattr(at("f"), "user.big", big, sizeof(big), 0)), -E2BIG);
    test_check_eq("which it does not see", t->count[SETXATTR], 0);
    char least[8000];
    test_check_eq("nor may it read into less than any daemon must", R(read(dev, least, sizeof(least))), -EINVAL);
    test_check_eq("one that fits", R(setxattr(at("f"), "user.big", big, 3000, 0)), 0);
}

static int put_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    int ok = fd >= 0 && write(fd, text, strlen(text)) == (ssize_t) strlen(text);
    close(fd);
    return ok;
}

// Mounted in a user namespace, whose uid 0 is uid 1000 here.
static int in_namespace(uint32_t flags) {
    int ready[2], go[2], status;
    char c, path[64];
    if (pipe(ready) < 0 || pipe(go) < 0)
        return -1;
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        struct acl named = ACL({1, 6, NOBODY}, {2, 6, 0}, {4, 4, NOBODY}, {0x10, 6, NOBODY}, {0x20, 0, NOBODY});
        char buf[256];
        if (unshare(CLONE_NEWUSER | CLONE_NEWNS) < 0 || write(ready[1], "", 1) != 1 || read(go[0], &c, 1) != 1 ||
                setresgid(0, 0, 0) < 0 || setresuid(0, 0, 0) < 0)
            _exit(77);
        pid_t daemon = start(flags, FOREVER, 65536, 0);
        if (daemon < 0)
            _exit(77);
        unsigned before = failures_total;
        const char *f = at("f");
        test_check_eq("in a user namespace: setxattr", R(setxattr(f, "user.a", "1", 1, 0)), 0);
        uint32_t caps[5] = {0x02000001, 1 << 10, 0, 0, 0};
        test_check_eq("in a user namespace: setcap", R(setxattr(f, CAPS, caps, sizeof(caps), 0)), 0);
        test_check(x_is(F, CAPS, caps, sizeof(caps)),
                "the daemon sees them for its own root: %u bytes", t->last.size);
        test_check(R(getxattr(f, CAPS, buf, sizeof(buf))) == sizeof(caps) && memcmp(buf, caps, sizeof(caps)) == 0, "and so do we");
        if (flags & POSIX_ACL) {
            test_check_eq("in a user namespace: setfacl", R(setxattr(f, ACCESS, &named, ACL_SIZE(5), 0)), 0);
            test_check(x_is(F, ACCESS, &named, ACL_SIZE(5)), "the daemon sees its own ids");
            test_check(R(getxattr(f, ACCESS, buf, sizeof(buf))) == ACL_SIZE(5) && memcmp(buf, &named, ACL_SIZE(5)) == 0, "and so do we");
        } else {
            test_check_eq("no ACLs unless asked for: get", R(getxattr(f, ACCESS, buf, sizeof(buf))), -EOPNOTSUPP);
            test_check_eq("no ACLs unless asked for: set", R(setxattr(f, ACCESS, &named, ACL_SIZE(5), 0)), -EOPNOTSUPP);
        }
        stop(daemon);
        fflush(stdout);
        _exit(failures_total > before);
    }
    if (read(ready[0], &c, 1) == 1) {
        snprintf(path, sizeof(path), "/proc/%d/uid_map", (int) pid);
        put_file(path, "0 1000 1");
        snprintf(path, sizeof(path), "/proc/%d/gid_map", (int) pid);
        put_file(path, "0 1000 1");
        if (write(go[1], "", 1) != 1)
            return -1;
    }
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

// Somebody who listens to other files, by inotify and, where it may be had, by
// fanotify. A FUSE daemon is asked nothing more for that.
static void listen_elsewhere(void) {
    static int in = -1;
    if (in >= 0)
        return;
    in = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    test_check(in >= 0 && inotify_add_watch(in, "/", IN_ALL_EVENTS) > 0, "an inotify watch: %s", strerror(errno));
    int fan = (int) syscall(SYS_fanotify_init, 3, O_RDONLY);
    if (fan >= 0)
        test_check(syscall(SYS_fanotify_mark, fan, 1, 0x20ull, AT_FDCWD, "/") == 0, "a fanotify mark: %s", strerror(errno));
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    t = mmap(NULL, sizeof(*t), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (t == MAP_FAILED || mkdtemp(root) == NULL) {
        perror("set-up");
        return 1;
    }
    chmod(root, 0755);
    static const struct { const char *name; void (*run)(void); uint32_t flags; uint64_t valid; uint32_t max_write, bufsize; } sessions[] = {
        {"attributes", plain, 0, FOREVER, 65536, 0},
        {"capabilities", capabilities, 0, FOREVER, 65536, 0},
        {"ACLs handed on", acl_passed_on, 0, FOREVER, 65536, 0},
        {"ACLs enforced", acl_enforced, POSIX_ACL, FOREVER, 65536, 0},
        {"with FUSE_SETXATTR_EXT", acl_enforced, POSIX_ACL | SETXATTR_EXT, FOREVER, 65536, 0},
        {"attributes not believed", acl_not_kept, POSIX_ACL, 0, 65536, 0},
        {"refused by what is remembered", asked_again, 0, FOREVER, 65536, 0},
        {"ENOSYS", refused, 0, FOREVER, 65536, 0},
        {"a small buffer", small_buffer, 0, FOREVER, 4096, 16384},
    };
    unsigned n = sizeof(sessions) / sizeof(sessions[0]);
    for (unsigned round = 0; round < 2 * n; round++) {
        unsigned i = round % n;
        if (round >= n)
            listen_elsewhere();
        printf("-- %s%s\n", sessions[i].name, round >= n ? ", and somebody listens" : "");
        pid_t pid = start(sessions[i].flags, sessions[i].valid, sessions[i].max_write, sessions[i].bufsize);
        if (pid < 0) {
            printf("fuse_xattr: SKIP (no FUSE mount: %s)\n", strerror(errno));
            rmdir(root);
            return 0;
        }
        sessions[i].run();
        stop(pid);
    }
    test_check_eq("in a user namespace, ACLs not asked for", in_namespace(0), 0);
    test_check_eq("in a user namespace, ACLs asked for", in_namespace(POSIX_ACL), 0);
    rmdir(root);
    return finish_suite("fuse_xattr");
}
