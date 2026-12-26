// statmount and listmount (457, 458): a mount's details by its unique id, and
// the ids of the mounts below one. They do what reading /proc/self/mountinfo
// does, a mount at a time; libmount uses them where they are.
//
// AOK answered ENOSYS. Every answer here is what Linux 6.18 gave (this passes
// there). Needs root; skips otherwise.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stddef.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include "test_common.h"

// 24 bytes, or 32 with the namespace.
struct request {
    uint32_t size, fd;
    uint64_t id, param, ns;
};
struct details {
    uint32_t size, opts;
    uint64_t mask;
    uint32_t major, minor;
    uint64_t magic;
    uint32_t sb_flags, fs_type;
    uint64_t id, parent;
    uint32_t old_id, old_parent;
    uint64_t attr, propagation, peer, master, from;
    uint32_t root, point;
    uint64_t ns;
    uint32_t subtype, source, opt_num, opt_array, sec_num, sec_array;
    uint64_t supported;
    uint32_t uidmaps, uidmap, gidmaps, gidmap;
    uint64_t spare[43];
    char str[4096];
};
struct statx_ {
    uint32_t mask, blksize;
    uint64_t attributes;
    uint32_t nlink, uid, gid;
    uint16_t mode, pad;
    uint64_t ino, size, blocks, attributes_mask;
    char times[64];
    uint32_t devs[4];
    uint64_t mnt_id;
    char rest[200];
};
_Static_assert(offsetof(struct details, str) == 512, "struct statmount");

#define ALL (~0ULL)
#define BASIC 3
#define NAMES 0x238

static struct details d;
static uint64_t list[64];
static struct request req;

static long details(uint64_t id, uint64_t mask, void *buf, unsigned long size, unsigned flags) {
    req = (struct request) {24, 0, id, mask, 0};
    return syscall(457, &req, buf, size, flags);
}
static long again(void) {
    return syscall(457, &req, &d, sizeof(d), 0);
}
static long mounts(uint64_t id, uint64_t after, unsigned long count, unsigned flags) {
    req = (struct request) {24, 0, id, after, 0};
    return syscall(458, &req, list, count, flags);
}
static uint64_t id_of(int dir, const char *path, unsigned flags, unsigned want) {
    struct statx_ s;
    memset(&s, 0, sizeof(s));
    if (syscall(SYS_statx, dir, path, flags, want, &s) != 0)
        return 0;
    return s.mask & want ? s.mnt_id : 0;
}
#define UNIQUE 0x4000
#define OLD 0x1000

static void ok(const char *what, long got) {
    test_check(got == 0, "%s: %ld (%s)", what, got, got < 0 ? strerror(errno) : "");
}
static void lists(const char *what, long got, int n, const uint64_t *want) {
    int same = got == n;
    for (int i = 0; same && i < n; i++)
        same = list[i] == want[i];
    test_check(same, "%s: %ld (%s)", what, got, got < 0 ? strerror(errno) : "");
}
#define no test_check_errno

static char top[] = "/tmp/mlistXXXXXX";
static uint64_t T, A, B, C;

static void test_statmount(void) {
    // No bit asked for: only the size.
    ok("nothing asked", details(T, 0, &d, sizeof(d), 0));
    test_check(d.mask == 0 && d.size == 512, "nothing said: %llx, %u", (long long) d.mask, d.size);
    memset(&d, 0x55, sizeof(d));
    ok("the basics", details(T, BASIC, &d, sizeof(d), 0));
    struct stat st;
    stat(top, &st);
    test_check(d.mask == BASIC && d.id == T && d.old_id == id_of(AT_FDCWD, top, 0, OLD), "both ids");
    test_check(d.parent == id_of(AT_FDCWD, "/tmp", 0, UNIQUE), "the parent's");
    test_check(d.major == major(st.st_dev) && d.minor == minor(st.st_dev), "the device");
    test_check(d.magic == 0x01021994, "tmpfs's magic: %llx", (long long) d.magic);
    test_check((d.attr & 0xf) == 6, "nosuid and nodev: %llx", (long long) d.attr);
    test_check(d.propagation == MS_PRIVATE && d.peer == 0 && d.master == 0, "private: %llx", (long long) d.propagation);

    char want[100];
    snprintf(want, sizeof(want), "%s/a b", top);
    ok("the names", details(B, NAMES | 0x10, &d, sizeof(d), 0));
    test_check(strcmp(d.str + d.fs_type, "tmpfs") == 0, "the type: %s", d.str + d.fs_type);
    test_check(strcmp(d.str + d.point, want) == 0, "the place, as it is: %s", d.str + d.point);
    test_check(strcmp(d.str + d.root, "/sub") == 0, "what of it: %s", d.str + d.root);
    test_check(strcmp(d.str + d.source, "src") == 0, "the source: %s", d.str + d.source);
    test_check(d.size > 512 && d.size < 700 && d.str[0] == 0, "the size with them: %u", d.size);
    uint32_t size = d.size;
    ok("room for just that", details(B, NAMES | 0x10, &d, size, 0));
    no("a byte less", details(B, NAMES | 0x10, &d, size - 1, 0), EOVERFLOW);

    ok("read-only", details(A, 2, &d, sizeof(d), 0));
    test_check(d.attr & 1, "a is: %llx", (long long) d.attr);
    ok("shared", details(C, 2, &d, sizeof(d), 0));
    test_check(d.propagation == MS_SHARED && d.peer != 0, "c is: %llx %llu", (long long) d.propagation, (long long) d.peer);
    ok("all there is", details(T, ALL, &d, sizeof(d), 0));
    test_check((d.mask & 0x7f) == 0x7f && (d.supported & 0x7f) == 0x7f, "%llx of %llx", (long long) d.mask, (long long) d.supported);

    // A buffer for part of the struct takes that part.
    memset(&d, 0x55, sizeof(d));
    ok("100 bytes", details(T, BASIC, &d, 100, 0));
    test_check(d.id == T && ((unsigned char *) &d)[100] == 0x55, "and no more");
    ok("8 bytes", details(T, BASIC, &d, 8, 0));

    no("the old id", details(id_of(AT_FDCWD, top, 0, OLD), BASIC, &d, sizeof(d), 0), EINVAL);
    no("no id", details(0, BASIC, &d, sizeof(d), 0), EINVAL);
    no("one nothing has", details(T | 1ULL << 40, BASIC, &d, sizeof(d), 0), ENOENT);
    no("flags", details(T, BASIC, &d, sizeof(d), 2), EINVAL);
    no("no buffer", details(T, BASIC, NULL, sizeof(d), 0), EFAULT);
    no("no request", syscall(457, NULL, &d, sizeof(d), 0), EFAULT);
    char page[8192] = {0};
    req = (struct request) {24, 0, T, BASIC, 0};
    req.size = 0;
    no("a request of 0 bytes", again(), EINVAL);
    req.size = 16;
    no("of 16", again(), EINVAL);
    req.size = 32;
    ok("of 32", again());
    req.ns = 5;
    no("another namespace", again(), ENOENT);
    memcpy(page, &req, sizeof(req));
    ((struct request *) page)->ns = 0;
    ((struct request *) page)->size = 40;
    ok("a larger request, the rest 0", syscall(457, page, &d, sizeof(d), 0));
    page[36] = 1;
    no("the rest not 0", syscall(457, page, &d, sizeof(d), 0), E2BIG);
    ((struct request *) page)->size = 70000;
    no("over a page", syscall(457, page, &d, sizeof(d), 0), E2BIG);

    ok("the namespace's id", details(T, 0x40, &d, sizeof(d), 0));
    uint64_t ns = 0;
    int fd = open("/proc/self/ns/mnt", O_RDONLY);
    ok("NS_GET_MNTNS_ID", ioctl(fd, _IOR(0xb7, 5, uint64_t), &ns));
    close(fd);
    test_check(ns == d.ns && ns != 0, "the same: %llx %llx", (long long) ns, (long long) d.ns);
    req = (struct request) {32, 0, T, BASIC, ns};
    ok("in this namespace by its id", again());
}

static void test_listmount(void) {
    uint64_t up[] = {A, B, C}, down[] = {C, B, A};
    lists("below the top", mounts(T, 0, 64, 0), 3, up);
    lists("the other way", mounts(T, 0, 64, 1), 3, down);
    lists("two", mounts(T, 0, 2, 0), 2, up);
    lists("after the second", mounts(T, B, 64, 0), 1, up + 2);
    lists("before the second", mounts(T, B, 64, 1), 1, down + 2);
    lists("room for none", mounts(T, 0, 0, 0), 0, up);
    lists("below one with none", mounts(A, 0, 64, 0), 0, up);
    lists("from the start, said with -1", mounts(T, ALL, 64, 0), 3, up);
    long n = mounts(ALL, 0, 64, 0);
    int found = 0, sorted = 1;
    for (long i = 0; i < n; i++) {
        found += list[i] == T || list[i] == A || list[i] == id_of(AT_FDCWD, "/", 0, UNIQUE);
        sorted &= i == 0 || list[i - 1] < list[i];
    }
    if (n < 64)
        test_check(found == 3 && sorted, "all of them, the root too: %d in %ld, %s", found, n, sorted ? "in order" : "not in order");
    no("flags", mounts(T, 0, 64, 2), EINVAL);
    no("no id", mounts(0, 0, 64, 0), EINVAL);
    no("a small one", mounts(99, 0, 64, 0), EINVAL);
    no("after a small one", mounts(T, 99, 64, 0), EINVAL);
    no("room for too many", mounts(T, 0, 2000000000, 0), EOVERFLOW);
    req = (struct request) {24, 0, T, 0, 0};
    no("a bad buffer", syscall(458, &req, (void *) 8, 64L, 0), EFAULT);
    req.size = 16;
    no("a request of 16 bytes", syscall(458, &req, list, 64L, 0), EINVAL);
}

static void test_chroot(void) {
    test_check(mkdir("c/in", 0755) == 0 && mount("deep", "c/in", "tmpfs", 0, NULL) == 0, "a mount in c");
    uint64_t in = id_of(AT_FDCWD, "c/in", 0, UNIQUE);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        failures_total = 0;
        test_check(chroot("c") == 0 && chdir("/") == 0, "chroot");
        uint64_t want[] = {C, in};
        lists("all in the chroot", mounts(ALL, 0, 64, 0), 2, want);
        ok("one there", details(in, NAMES, &d, sizeof(d), 0));
        test_check(strcmp(d.str + d.point, "/in") == 0, "its place there: %s", d.str + d.point);
        ok("one outside, as root", details(T, NAMES, &d, sizeof(d), 0));
        test_check(!(d.mask & 0x10), "with no place: %llx", (long long) d.mask);
        test_check(setgid(1000) == 0 && setuid(1000) == 0, "give up root");
        lists("all in the chroot", mounts(ALL, 0, 64, 0), 2, want);
        ok("one there", details(in, NAMES, &d, sizeof(d), 0));
        no("one outside", details(T, BASIC, &d, sizeof(d), 0), EPERM);
        no("below one outside", mounts(T, 0, 64, 0), EPERM);
        fflush(stdout);
        _exit(failures_total != 0);
    }
    int status;
    test_check(waitpid(pid, &status, 0) == pid && status == 0, "in a chroot: %x", status);
    ok("umount", umount("c/in"));
    no("one that is gone", details(in, BASIC, &d, sizeof(d), 0), ENOENT);

    int clone = syscall(428, AT_FDCWD, "a", 1);
    uint64_t id = id_of(clone, "", 0x1000, UNIQUE);
    test_check(clone >= 0 && id != 0 && id != A, "a clone that is nowhere has an id");
    no("it is not found", details(id, BASIC, &d, sizeof(d), 0), ENOENT);
    no("nor listed", mounts(id, 0, 64, 0), ENOENT);
    close(clone);
}

int main(int argc, char **argv) {
    test_init(argc, argv);
    alarm(test_watchdog_secs(60));
    if (geteuid() != 0) {
        printf("mount_list_calls: SKIP (needs root)\n");
        return 0;
    }
    if (mkdtemp(top) == NULL || mount("src", top, "tmpfs", MS_NOSUID | MS_NODEV, NULL) != 0 || chdir(top) != 0) {
        printf("mount_list_calls: SKIP (cannot mount: %s)\n", strerror(errno));
        return 0;
    }
    ok("private", mount(NULL, top, NULL, MS_PRIVATE, NULL));
    chmod(".", 0755);
    mkdir("a", 0755), mkdir("a b", 0755), mkdir("c", 0755), mkdir("sub", 0755);
    ok("a", mount("x", "a", "tmpfs", MS_RDONLY, NULL));
    ok("a b", mount("sub", "a b", NULL, MS_BIND, NULL));
    ok("c", mount("c", "c", NULL, MS_BIND, NULL));
    ok("c, shared", mount(NULL, "c", NULL, MS_SHARED, NULL));
    T = id_of(AT_FDCWD, top, 0, UNIQUE);
    A = id_of(AT_FDCWD, "a", 0, UNIQUE);
    B = id_of(AT_FDCWD, "a b", 0, UNIQUE);
    C = id_of(AT_FDCWD, "c", 0, UNIQUE);
    test_check(T > 0x7fffffff && T < A && A < B && B < C, "statx gives unique ids, in order");
    if (failures_total == 0) {
        test_statmount();
        test_listmount();
        test_chroot();
    }
    test_check(chdir("/") == 0 && umount2(top, MNT_DETACH) == 0, "clean up: %s", strerror(errno));
    rmdir(top);
    return finish_suite("mount_list_calls");
}
