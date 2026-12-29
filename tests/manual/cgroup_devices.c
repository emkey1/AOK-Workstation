// The devices a cgroup may use: bpf(2) with BPF_PROG_TYPE_CGROUP_DEVICE, which
// is how runc, crun and systemd say it on cgroup v2. A program is loaded, looked
// over, and attached to a cgroup's directory; opening a device or making its node
// asks every program attached there and, as the flags have it, above.
//
// Takes root and a cgroup v2 hierarchy. The rest of bpf(2) is not looked at.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__x86_64__)
#define NR_bpf 321
#elif defined(__i386__)
#define NR_bpf 357
#elif defined(__powerpc64__)
#define NR_bpf 361
#else
#define NR_bpf 280
#endif
enum { MAP_CREATE = 0, PROG_LOAD = 5, PROG_ATTACH = 8, PROG_DETACH = 9, PROG_GET_NEXT_ID = 11,
    PROG_GET_FD_BY_ID = 13, OBJ_GET_INFO_BY_FD = 15, PROG_QUERY = 16 };
enum { TYPE_DEVICE = 15, ATTACH_DEVICE = 6 };
enum { OVERRIDE = 1, MULTI = 2, REPLACE = 4 };

struct insn { uint8_t code, regs; int16_t off; int32_t imm; };
#define I(code, dst, src, off, imm) {code, (dst) | (src) << 4, off, imm}
#define MOV(dst, imm) I(0xb7, dst, 0, 0, imm)
#define MOVR(dst, src) I(0xbf, dst, src, 0, 0)
#define LDW(dst, off) I(0x61, dst, 1, off, 0)
#define JNE(dst, imm, off) I(0x55, dst, 0, off, imm)
#define EXIT I(0x95, 0, 0, 0, 0)

union attr {
    struct { uint32_t type, n; uint64_t insns, license; uint32_t log_level, log_size; uint64_t log;
        uint32_t kern_version, flags; char name[16]; uint32_t ifindex, attach_type; } load;
    struct { uint32_t target, prog, type, flags, replace; } attach;
    struct { uint32_t target, type, flags, attach_flags; uint64_t ids; uint32_t n, pad; uint64_t prog_flags; } query;
    struct { uint32_t id, next, flags; } id;
    struct { uint32_t fd, len; uint64_t info; } info;
    char bytes[160];
};
// One with nothing left over in the bytes its call does not have.
#define ATTR(call, ...) ({ union attr a_; memset(&a_, 0, sizeof(a_)); \
    a_.call = (__typeof__(a_.call)) {__VA_ARGS__}; a_; })

static int fails;
#define CHECK(ok, ...) do { int ok_ = (ok); if (!ok_) fails++; printf(ok_ ? "ok    " : "FAIL  "); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)
// A call's result as one number: what it returned, or -errno.
static int bpf_size(int cmd, union attr *a, unsigned size) {
    int r = syscall(NR_bpf, cmd, a, size);
    return r < 0 ? -errno : r;
}
static int bpf(int cmd, union attr *a) { return bpf_size(cmd, a, 128); }

static char verdict[4096];
static int load_as(int type, const struct insn *p, int n) {
    union attr a = ATTR(load, .type = type, .n = n, .insns = (uintptr_t) p, .license = (uintptr_t) "GPL",
        .log_level = 1, .log_size = sizeof(verdict), .log = (uintptr_t) verdict, .name = "devices");
    verdict[0] = 0;
    return bpf(PROG_LOAD, &a);
}
static int load(const struct insn *p, int n) { return load_as(TYPE_DEVICE, p, n); }
#define LOAD(...) ({ const struct insn p_[] = {__VA_ARGS__}; load(p_, sizeof(p_) / sizeof(*p_)); })

static int attach_as(int cg, int prog, int type, unsigned flags, int replace) {
    union attr a = ATTR(attach, cg, prog, type, flags, replace);
    return bpf(PROG_ATTACH, &a);
}
static int attach(int cg, int prog, unsigned flags) { return attach_as(cg, prog, ATTACH_DEVICE, flags, 0); }
static int detach(int cg, int prog) {
    union attr a = ATTR(attach, .target = cg, .prog = prog, .type = ATTACH_DEVICE);
    return bpf(PROG_DETACH, &a);
}
static uint32_t ids[8], flags_seen, count_seen;
static int query(int cg, unsigned how, unsigned room) {
    memset(ids, 0, sizeof(ids));
    union attr a = ATTR(query, .target = cg, .type = ATTACH_DEVICE, .flags = how, .attach_flags = 0xff,
        .ids = (uintptr_t) ids, .n = room);
    int r = bpf(PROG_QUERY, &a);
    flags_seen = a.query.attach_flags, count_seen = a.query.n;
    return r;
}
static uint32_t id_of(int prog) {
    uint32_t info[64] = {0};
    union attr a = ATTR(info, .fd = prog, .len = sizeof(info), .info = (uintptr_t) info);
    return bpf(OBJ_GET_INFO_BY_FD, &a) < 0 ? 0 : info[1];
}

static char dir[] = "/tmp/cgdev.XXXXXX", top[128], low[160], nodes[128];
static int put(const char *cgroup, const char *text) {
    char path[256];
    snprintf(path, sizeof(path), "%s/cgroup.procs", cgroup);
    int fd = open(path, O_WRONLY), r = write(fd, text, strlen(text)) < 0 ? -errno : 0;
    close(fd);
    return r;
}
// What a process in `cgroup` gets for one thing it does: 0 or -errno.
enum what { OPEN_R, OPEN_W, OPEN_RW, OPEN_PATH, ACCESS_R, ACCESS_W, ACCESS_F, MKNOD, MKNOD_BLOCK, MKNOD_FIFO,
    MKNOD_WHITEOUT, MKNOD_THERE, STAT, UNPRIV_OPEN };
static int from(const char *cgroup, enum what what, const char *name) {
    int pipes[2], r = -9999;
    if (pipe(pipes) < 0)
        return r;
    pid_t child = fork();
    if (child == 0) {
        char path[256], made[256];
        struct stat st;
        snprintf(path, sizeof(path), "%s/%s", nodes, name);
        snprintf(made, sizeof(made), "%s/made", nodes);
        r = put(cgroup, "0");
        if (r == 0) {
            errno = 0;
            if (what == UNPRIV_OPEN && setresuid(1000, 1000, 1000) < 0)
                _exit(1);
            int got = what == OPEN_R || what == UNPRIV_OPEN ? open(path, O_RDONLY) : what == OPEN_W ? open(path, O_WRONLY) :
                what == OPEN_RW ? open(path, O_RDWR) : what == OPEN_PATH ? open(path, O_PATH) :
                what == ACCESS_R ? access(path, R_OK) : what == ACCESS_W ? access(path, W_OK) :
                what == ACCESS_F ? access(path, F_OK) :
                what == MKNOD ? mknod(made, S_IFCHR | 0666, makedev(1, 3)) :
                what == MKNOD_BLOCK ? mknod(made, S_IFBLK | 0666, makedev(1, 3)) :
                what == MKNOD_FIFO ? mknod(made, S_IFIFO | 0666, 0) :
                what == MKNOD_WHITEOUT ? mknod(made, S_IFCHR | 0666, 0) :
                what == MKNOD_THERE ? mknod(path, S_IFCHR | 0666, makedev(1, 3)) : stat(path, &st);
            r = got < 0 ? -errno : 0;
            unlink(made);
        }
        if (write(pipes[1], &r, sizeof(r)) < 0)
            _exit(1);
        _exit(0);
    }
    close(pipes[1]);
    if (read(pipes[0], &r, sizeof(r)) != sizeof(r))
        r = -9998;
    close(pipes[0]);
    waitpid(child, NULL, 0);
    return r;
}
#define IS(want, call) do { int got_ = (call); CHECK(got_ == (want), "%s: %d (%d)", #call, got_, want); } while (0)

int main(void) {
    if (geteuid() != 0) {
        printf("cgroup_devices: SKIP not root\n");
        return 77;
    }
    // Its own mounts, so that nothing is left.
    if (unshare(CLONE_NEWNS) < 0 || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0 || mkdtemp(dir) == NULL ||
            mount("cgdev", dir, "tmpfs", 0, NULL) < 0) {
        printf("cgroup_devices: SKIP no mount namespace (%s)\n", strerror(errno));
        return 77;
    }
    char hierarchy[64];
    snprintf(hierarchy, sizeof(hierarchy), "%s/cg", dir);
    snprintf(nodes, sizeof(nodes), "%s/dev", dir);
    mkdir(hierarchy, 0755), mkdir(nodes, 0755), chmod(nodes, 0777), chmod(dir, 0755);
    if (mount("cg", hierarchy, "cgroup2", 0, NULL) < 0) {
        printf("cgroup_devices: SKIP no cgroup v2 (%s)\n", strerror(errno));
        return 77;
    }
    const struct { const char *name; int minor; } made[] = {{"null", 3}, {"zero", 5}, {"full", 7}};
    for (int i = 0; i < 3; i++) {
        char path[256];
        snprintf(path, sizeof(path), "%s/%s", nodes, made[i].name);
        umask(0);
        if (mknod(path, S_IFCHR | 0666, makedev(1, made[i].minor)) < 0) {
            printf("cgroup_devices: SKIP no device nodes (%s)\n", strerror(errno));
            return 77;
        }
    }
    snprintf(top, sizeof(top), "%s/cgdev.%d", hierarchy, getpid());
    snprintf(low, sizeof(low), "%s/low", top);
    mkdir(top, 0755), mkdir(low, 0755);
    int t = open(top, O_RDONLY | O_DIRECTORY), l = open(low, O_RDONLY | O_DIRECTORY), null = open("/dev/null", O_RDONLY);

    // ---- loading
    int yes = LOAD(MOV(0, 1), EXIT), no = LOAD(MOV(0, 0), EXIT);
    CHECK(yes >= 0 && no >= 0, "a program that allows and one that does not (%d, %d) %s", yes, no, verdict);
    if (yes < 0)
        return 1;
    CHECK(fcntl(yes, F_GETFD) == FD_CLOEXEC, "close-on-exec");
    char link[64], text[64] = "";
    snprintf(link, sizeof(link), "/proc/self/fd/%d", yes);
    if (readlink(link, text, sizeof(text) - 1) < 0)
        text[0] = 0;
    CHECK(strcmp(text, "anon_inode:bpf-prog") == 0, "called %s", text);
    errno = 0;
    CHECK(read(yes, text, 1) < 0 && errno == EINVAL, "not read (%s)", strerror(errno));
    CHECK(id_of(yes) != 0 && id_of(no) != 0 && id_of(yes) != id_of(no), "each has an id (%u, %u)", id_of(yes), id_of(no));
    {
        uint32_t info[64] = {0};
        struct insn back[8] = {0};
        info[5] = sizeof(back);
        *(uint64_t *) &info[8] = (uintptr_t) back;
        union attr a = ATTR(info, .fd = yes, .len = sizeof(info), .info = (uintptr_t) info);
        IS(0, bpf(OBJ_GET_INFO_BY_FD, &a));
        CHECK(info[0] == TYPE_DEVICE && info[5] == 16, "its type and size (%u, %u)", info[0], info[5]);
        CHECK(back[0].code == 0xb7 && back[0].imm == 1 && back[1].code == 0x95, "and its text");
        CHECK(info[12] == 0, "and whose (%u)", info[12]);
        CHECK(strcmp((char *) &info[16], "devices") == 0, "and its name (%.16s)", (char *) &info[16]);
        a = ATTR(id, .id = id_of(yes));
        int again = bpf(PROG_GET_FD_BY_ID, &a);
        CHECK(again >= 0 && id_of(again) == id_of(yes), "opened by its id");
        close(again);
        a = ATTR(id, .id = 0x7ffffff0);
        IS(-ENOENT, bpf(PROG_GET_FD_BY_ID, &a));
        a = ATTR(id, .id = id_of(yes) - 1);
        CHECK(bpf(PROG_GET_NEXT_ID, &a) == 0 && a.id.next == id_of(yes), "and found as the next (%u)", a.id.next);
        a = ATTR(id, .id = 0x7ffffff0);
        IS(-ENOENT, bpf(PROG_GET_NEXT_ID, &a));
    }
    IS(-EACCES, LOAD(EXIT));
    CHECK(strstr(verdict, "R0 !read_ok") != NULL, "says why: %.60s", verdict);
    IS(-EINVAL, LOAD(MOV(0, 2), EXIT));
    IS(-EINVAL, LOAD(MOV(0, 1)));
    IS(-EINVAL, LOAD(MOV(0, 1), I(0x05, 0, 0, 5, 0), EXIT));
    IS(-EINVAL, LOAD(MOV(0, 1), EXIT, MOV(0, 0), EXIT));
    IS(-EACCES, LOAD(MOVR(0, 5), EXIT));
    IS(-EACCES, LOAD(LDW(0, 12), MOV(0, 1), EXIT));
    IS(-EACCES, LOAD(LDW(0, -4), MOV(0, 1), EXIT));
    IS(-EACCES, LOAD(LDW(2, 2), MOV(0, 1), EXIT));
    IS(-EACCES, LOAD(I(0x69, 2, 1, 4, 0), MOV(0, 1), EXIT));
    IS(-EACCES, LOAD(I(0x63, 1, 0, 0, 0), MOV(0, 1), EXIT));
    IS(-EACCES, LOAD(MOV(2, 0), I(0x61, 0, 2, 0, 0), MOV(0, 1), EXIT));
    IS(-EINVAL, LOAD(MOV(0, 1), I(0x37, 0, 0, 0, 0), EXIT));
    IS(-EINVAL, LOAD(MOV(0, 1), I(0x67, 0, 0, 0, 64), EXIT));
    IS(-EINVAL, LOAD(I(0xb7, 0, 3, 0, 1), EXIT));
    IS(-EINVAL, LOAD(I(0xff, 0, 0, 0, 1), EXIT));
    IS(-EINVAL, LOAD(MOVR(0, 1), EXIT));
    {
        // What runc 1.1 asks to learn whether programs can be attached at all: one
        // for a cgroup's incoming traffic, and a cgroup that is not there.
        const struct insn nothing[] = {MOV(0, 0), EXIT};
        int traffic = load_as(8, nothing, 2);
        CHECK(traffic >= 0, "a program for a cgroup's traffic loads (%d)", traffic);
        IS(-EBADF, attach_as(-1, traffic, 0, 0, 0));
        IS(-EINVAL, attach_as(-1, traffic, ATTACH_DEVICE, 0, 0));
        IS(-EINVAL, attach_as(-1, yes, 0, 0, 0));
        close(traffic);
    }
    {
        static struct insn many[4] = {MOV(0, 1), EXIT};
        IS(-E2BIG, load(many, 0));
        IS(-EFAULT, load((void *) 16, 2));
        union attr a = ATTR(load, .type = TYPE_DEVICE, .n = 2, .insns = (uintptr_t) many, .license = (uintptr_t) "GPL");
        IS(-EFAULT, ({ union attr b = a; b.load.license = 16; bpf(PROG_LOAD, &b); }));
        IS(-EINVAL, ({ union attr b = a; b.load.flags = 1u << 30; bpf(PROG_LOAD, &b); }));
        IS(-EINVAL, ({ union attr b = a; memcpy(b.load.name, "a b", 4); bpf(PROG_LOAD, &b); }));
        int short_attr = bpf_size(PROG_LOAD, &a, 48);
        CHECK(short_attr >= 0, "a caller older than the names (%d)", short_attr);
        close(short_attr);
        char big[4096] = {0};
        memcpy(big, &a, sizeof(a));
        int long_attr = syscall(NR_bpf, PROG_LOAD, big, 1024);
        CHECK(long_attr >= 0, "one newer than the kernel, asking nothing new (%d)", long_attr);
        close(long_attr);
        big[1000] = 1;
        long_attr = syscall(NR_bpf, PROG_LOAD, big, 1024);
        CHECK(long_attr < 0 && errno == E2BIG, "and asking for more");
        IS(-EINVAL, ({ union attr b = ATTR(id, 0); bpf(9999, &b); }));
        pid_t child = fork();
        if (child == 0) {
            if (setresuid(1000, 1000, 1000) < 0)
                _exit(2);
            _exit(bpf(PROG_LOAD, &a) == -EPERM ? 0 : 1);
        }
        int status;
        waitpid(child, &status, 0);
        CHECK(status == 0, "an ordinary user may not");
    }

    // ---- attaching
    IS(0, query(l, 0, 8));
    CHECK(count_seen == 0 && flags_seen == 0, "none there (%u, %#x)", count_seen, flags_seen);
    IS(-EBADF, attach(null, yes, MULTI));
    IS(-EBADF, attach(l, 999, MULTI));
    IS(-EINVAL, attach(l, null, MULTI));
    IS(-EINVAL, attach(l, yes, OVERRIDE | MULTI));
    IS(-EINVAL, attach(l, yes, REPLACE));
    IS(-EINVAL, attach(l, yes, 1u << 20));
    IS(-EINVAL, attach_as(l, yes, 9999, MULTI, 0));
    IS(-EBADF, attach_as(null, yes, ATTACH_DEVICE, MULTI | REPLACE, yes));
    IS(-ENOENT, detach(l, yes));
    IS(0, attach(l, yes, MULTI));
    IS(-EINVAL, attach(l, yes, MULTI));
    IS(-EPERM, attach(l, no, 0));
    IS(-EPERM, attach(l, no, OVERRIDE));
    IS(0, from(low, OPEN_R, "null"));
    IS(0, attach(l, no, MULTI));
    IS(0, query(l, 0, 8));
    CHECK(count_seen == 2 && flags_seen == MULTI && ids[0] == id_of(yes) && ids[1] == id_of(no), "both listed (%u, %#x)",
            count_seen, flags_seen);
    IS(-ENOSPC, query(l, 0, 1));
    CHECK(count_seen == 2 && ids[0] == id_of(yes) && ids[1] == 0, "one of two (%u)", count_seen);
    IS(0, query(l, 0, 0));
    CHECK(count_seen == 2, "how many (%u)", count_seen);
    IS(-EPERM, from(low, OPEN_R, "null"));
    IS(0, from(top, OPEN_R, "null"));
    IS(-EINVAL, detach(l, 0));
    IS(0, detach(l, no));
    IS(-ENOENT, detach(l, no));
    IS(0, from(low, OPEN_R, "null"));
    IS(-EINVAL, attach_as(l, yes, ATTACH_DEVICE, MULTI | REPLACE, no));
    IS(-ENOENT, attach_as(t, yes, ATTACH_DEVICE, MULTI | REPLACE, no));
    IS(0, attach_as(l, no, ATTACH_DEVICE, MULTI | REPLACE, yes));
    IS(0, query(l, 0, 8));
    CHECK(count_seen == 1 && ids[0] == id_of(no), "one in place of the other (%u)", count_seen);

    // ---- what it is asked about: refuse everything, and see what is refused
    IS(-EPERM, from(low, OPEN_R, "zero"));
    IS(-EPERM, from(low, OPEN_W, "zero"));
    IS(0, from(low, OPEN_PATH, "zero"));
    IS(0, from(low, STAT, "zero"));
    IS(-EPERM, from(low, ACCESS_R, "zero"));
    IS(-EPERM, from(low, ACCESS_F, "zero"));
    IS(-EPERM, from(low, MKNOD, ""));
    IS(-EPERM, from(low, MKNOD_BLOCK, ""));
    IS(0, from(low, MKNOD_FIFO, ""));
    IS(0, from(low, MKNOD_WHITEOUT, ""));
    IS(-EEXIST, from(low, MKNOD_THERE, "zero"));
    chmod(({ static char p[256]; snprintf(p, sizeof(p), "%s/full", nodes); p; }), 0600);
    IS(-EACCES, from(low, UNPRIV_OPEN, "full"));
    IS(-EPERM, from(low, UNPRIV_OPEN, "zero"));
    IS(0, detach(l, no));

    // ---- what runc and crun say: character device 1:3 for reading, 1:5 for
    // anything, and any node may be made.
    int rules = LOAD(LDW(2, 0), I(0x54, 2, 0, 0, 0xffff), LDW(3, 0), I(0x74, 3, 0, 0, 16), LDW(4, 4), LDW(5, 8),
        JNE(2, 2, 7), I(0xbc, 1, 3, 0, 0), I(0x54, 1, 0, 0, 2), I(0x5d, 1, 3, 4, 0), JNE(4, 1, 3), JNE(5, 3, 2), MOV(0, 1), EXIT,
        JNE(2, 2, 4), JNE(4, 1, 3), JNE(5, 5, 2), MOV(0, 1), EXIT,
        I(0xbc, 1, 3, 0, 0), I(0x54, 1, 0, 0, 1), I(0x5d, 1, 3, 2, 0), MOV(0, 1), EXIT,
        MOV(0, 0), EXIT);
    CHECK(rules >= 0, "rules as a container runtime writes them (%d) %s", rules, verdict);
    IS(0, attach(l, rules, MULTI));
    IS(0, from(low, OPEN_R, "null"));
    IS(-EPERM, from(low, OPEN_W, "null"));
    IS(-EPERM, from(low, OPEN_RW, "null"));
    IS(0, from(low, ACCESS_R, "null"));
    IS(-EPERM, from(low, ACCESS_W, "null"));
    IS(0, from(low, OPEN_RW, "zero"));
    IS(-EPERM, from(low, OPEN_R, "full"));
    IS(0, from(low, MKNOD, ""));
    IS(0, from(low, MKNOD_BLOCK, ""));
    IS(0, detach(l, rules));
    // Halves of the first word, and each kind of arithmetic there is.
    int halves = LOAD(I(0x69, 2, 1, 0, 0), I(0x69, 3, 1, 2, 0), I(0x71, 4, 1, 0, 0), MOV(0, 0), JNE(2, 2, 3), JNE(3, 2, 2), JNE(4, 2, 1),
        MOV(0, 1), EXIT);
    CHECK(halves >= 0, "halves of the first word (%d) %s", halves, verdict);
    IS(0, attach(l, halves, MULTI));
    IS(0, from(low, OPEN_R, "full"));
    IS(-EPERM, from(low, OPEN_RW, "full"));
    IS(0, detach(l, halves));
    // 1:3 opened for reading: r5 = 3, r4 = 1. Every step is checked by the last.
    int sums = LOAD(LDW(4, 4), LDW(5, 8), MOV(0, 0),
        I(0x07, 5, 0, 0, -10), JNE(5, -7, 26),          // add, and a negative immediate
        I(0x77, 5, 0, 0, 32), I(0x18, 6, 0, 0, -1), {0, 0, 0, 0}, I(0x5d, 5, 6, 22, 0), // rsh, ld_imm64
        I(0x04, 5, 0, 0, 1), JNE(5, 0, 20),             // 32 bits wrap, and clear the rest
        MOV(5, -8), I(0xc7, 5, 0, 0, 1), JNE(5, -4, 17),// arsh
        I(0x37, 5, 0, 0, 2), I(0x77, 5, 0, 0, 62), JNE(5, 1, 14), // div is unsigned
        MOV(5, 7), I(0x9f, 5, 4, 0, 0), JNE(5, 0, 11),  // mod by a register: 7 % 1
        MOV(6, 0), MOV(5, 7), I(0x3f, 5, 6, 0, 0), JNE(5, 0, 7), // div by a zero there is 0
        MOV(5, 5), I(0xa7, 5, 0, 0, 1), I(0x47, 5, 0, 0, 3), I(0x27, 5, 0, 0, 3), I(0x67, 5, 0, 0, 1), // xor or mul lsh
        I(0x87, 5, 0, 0, 0), I(0xc5, 5, 0, 1, -41), EXIT, // neg, and jslt
        MOV(0, 1), EXIT);
    CHECK(sums >= 0, "arithmetic (%d) %s", sums, verdict);
    if (sums >= 0) {
        IS(0, attach(l, sums, MULTI));
        IS(0, from(low, OPEN_R, "null"));
        IS(-EPERM, from(low, OPEN_R, "zero"));
        IS(0, detach(l, sums));
    }

    // ---- above and below
    IS(0, attach(t, no, MULTI));
    IS(-EPERM, from(low, OPEN_R, "null"));
    IS(0, query(l, 0, 8));
    CHECK(count_seen == 0, "it is not the lower one's (%u)", count_seen);
    IS(0, query(l, 1, 8));
    CHECK(count_seen == 1 && ids[0] == id_of(no) && flags_seen == 0, "but it counts there (%u, %#x)", count_seen, flags_seen);
    IS(0, attach(l, yes, MULTI));
    IS(-EPERM, from(low, OPEN_R, "null"));
    IS(0, query(l, 1, 8));
    CHECK(count_seen == 2, "both do (%u)", count_seen);
    IS(0, detach(l, yes));
    IS(0, detach(t, no));
    IS(0, attach(t, no, 0));
    IS(-EPERM, attach(l, yes, 0));
    IS(-EPERM, attach(l, yes, MULTI));
    IS(-EPERM, from(low, OPEN_R, "null"));
    IS(0, attach(t, yes, 0));
    IS(0, from(low, OPEN_R, "null"));
    IS(0, detach(t, 0));
    IS(0, attach(t, no, OVERRIDE));
    IS(-EPERM, from(low, OPEN_R, "null"));
    IS(0, attach(l, yes, OVERRIDE));
    IS(0, from(low, OPEN_R, "null"));
    IS(-EPERM, from(top, OPEN_R, "null"));
    IS(0, detach(l, yes));
    IS(-EPERM, from(low, OPEN_R, "null"));

    // ---- it stays with the cgroup when its descriptor goes, and goes with it
    uint32_t id = id_of(no);
    close(no);
    IS(-EPERM, from(low, OPEN_R, "null"));
    IS(0, query(t, 0, 8));
    CHECK(count_seen == 1 && ids[0] == id, "still there (%u)", count_seen);
    close(l), close(t);
    CHECK(rmdir(low) == 0 && rmdir(top) == 0, "the cgroups go");
    int there = 0;
    for (int i = 0; i < 50; i++) {
        union attr a = {.id = {.id = id}};
        there = bpf(PROG_GET_FD_BY_ID, &a);
        if (there == -ENOENT)
            break;
        close(there);
        usleep(20000);
    }
    CHECK(there == -ENOENT, "and it with them (%d)", there);
    umount2(hierarchy, MNT_DETACH), umount2(dir, MNT_DETACH), rmdir(dir);
    printf("cgroup_devices: %s\n", fails ? "FAIL" : "PASS");
    return fails != 0;
}
